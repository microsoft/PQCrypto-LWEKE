#!/usr/bin/env python3
"""Rebuild a statement-highlighted FrodoKEM PDF with concise, linked notes.

Inputs: two audited annotated editions (common publisher page streams), or the
unmodified publisher PDF, and the curated claim inventories. Nothing is fetched.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import math
import re
from urllib.parse import urlparse

import pymupdf as pdf
import pypandoc
import typst
from PIL import Image, ImageChops, ImageDraw

import matrix_layout

PAPER_PAGES = 54
PUBLISHER_SHA = '0db0ed4d6f19c3f90ab613819a717b6a9206098aa249764ab7d5af519ab9a2a4'
PACKAGED_BODY_SHA = 'be75280ed25ed38a4bf5dd5c53df30faf805258232b84c4e44884a5c93b7f9e8'
PRIOR_SHA = 'd01cf8ed5166d2e0386a38efdfd30ab67d4537c6f6f8fa52de1398672e1f7178'
AUDITED_EDITIONS = {
    '819aa85ec50503dc17adf28e4bafeb407b2a785497a1e63e19e298da39bc500e': 77,
    'e159c55a79f76afb54372cf56059a800a47147b5e22fdb391511dc80314136ec': 67,
}
BACK_HOST = 'frodo-paper-links.invalid'
STATUSES = {
    'verified': ('Verified', 'DEF1E3', '18573D', 'Matches the printed mathematical claim in its stated model.'),
    'minor': ('Verified with minor changes', 'DFEBFA', '224B7B', 'A local correction to a coefficient, endpoint, or conclusion; the game and proof scope are unchanged.'),
    'major': ('Verified with major changes', 'FDECC6', '78490F', 'The checked replacement changes the game, hypotheses, model, or main bound.'),
    'unverified': ('Unverified', 'F8DFE5', '853349', 'No matching proof in this archive. This includes open steps, empirical results, and heuristic estimates.'),
}
SECTIONS = (
    (19, 'Overview, correctness, and parameters'),
    (24, 'Classical and quantum reductions'),
    (32, 'Additional KEM properties'),
    (38, 'Appendix C: transforms, oracle models, and estimates'),
    (54, 'Appendix C: LWE and lattice reductions'),
)


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def stream(doc, i):
    return [doc.xref_stream(x) for x in doc[i].get_contents()]


def rgb(h):
    return tuple(int(h[i:i+2], 16)/255 for i in (0, 2, 4))


def restore(prior, current, destination):
    need(sha256(prior.read_bytes()).hexdigest() == PRIOR_SHA, 'Wrong original annotated edition')
    expected_length = AUDITED_EDITIONS.get(sha256(current.read_bytes()).hexdigest())
    need(expected_length, 'Wrong audited edition')
    with pdf.open(prior) as before, pdf.open(current) as after:
        need((len(before),len(after)) == (59,expected_length), 'Wrong reference editions')
        original_toc = [x for x in after.get_toc(simple=False) if 0 < x[2] <= PAPER_PAGES]
        need(len(original_toc) == 36, 'Unexpected original outline')
        for i in range(PAPER_PAGES):
            a = set(stream(before, i))
            keep = [x for x in after[i].get_contents() if after.xref_stream(x) in a]
            bodies = [after.xref_stream(x) for x in keep if len(after.xref_stream(x)) > 1000]
            need(len(bodies) == 1 and len(keep) in (1,3), f'Cannot isolate publication stream on p. {i+1}')
            if len(keep) == 3:
                need([after.xref_stream(keep[k]) for k in (0,2)] == [b'q\n',b'\nQ\n'], f'Unexpected wrapper p. {i+1}')
            after.xref_set_key(after[i].xref, 'Contents', '['+' '.join(f'{x} 0 R' for x in keep)+']')
            for lnk in after[i].get_links():
                if lnk.get('page', -1) >= PAPER_PAGES:
                    after[i].delete_link(lnk)
        after.delete_pages(PAPER_PAGES, len(after)-1)
        after.set_toc(original_toc, collapse=1)
        labels = [label for label in after.get_page_labels() if label['startpage'] < PAPER_PAGES]
        if labels:
            after.set_page_labels(labels)
        after.save(destination, garbage=3, deflate=True)
    print(f'Recovered and cross-checked {PAPER_PAGES} publication content streams.')


def inventory(paths):
    notes = {}
    marks = []
    for path in paths:
        source = json.loads(path.read_text())
        for row in source['notes']:
            key = row['id']
            need(re.fullmatch(r'[a-z][a-z_0-9]*', key) and key not in notes, f'Duplicate or invalid note {key}')
            need(row['status'] in STATUSES, f'Invalid status {row}')
            need(bool(row['title'].strip()) and bool(row['body'].strip()), f'No content for {key}')
            notes[key] = row | {'marks': []}
        marks.extend(source['marks'])
    for mark in marks:
        n = mark['note']
        need(n in notes and 1 <= mark['page'] <= PAPER_PAGES and mark['y0'] < mark['y1'], f'Invalid mark {mark}')
        notes[n]['marks'].append(mark)
    need(all(n['marks'] for n in notes.values()), 'Orphan note')
    for n in notes.values():
        n['marks'].sort(key=lambda a: (a['page'],a['y0'],a.get('x0',0)))
    ordered = sorted(notes.values(), key=lambda n: (n['marks'][0]['page'],n['marks'][0]['y0'],n['marks'][0].get('x0',0)))
    for i, n in enumerate(ordered,1): n['number'] = f'N{i:02d}'
    return ordered, marks


def lit(s):
    return json.dumps(s, ensure_ascii=False)


def prose(s):
    out = pypandoc.convert_text(s, 'typst', format='latex', extra_args=['--wrap=none']).strip()
    need(bool(out), 'LaTeX prose conversion produced no output')
    return out


def render_notes(ordered, matrix, work):
    groups = defaultdict(list)
    for n in ordered:
        which = next(i for i,(p,_) in enumerate(SECTIONS) if n['marks'][0]['page'] <= p)
        groups[which].append(n)
    typ = [r'''
#set document(title: "FrodoKEM — Lean verification notes", author: "Independent verification notes")
#let navy = rgb("152D43")
#let muted = rgb("475D70")
#let hairline = rgb("D5DEE7")
#let sans = "Libertinus Sans"
#let mono = "DejaVu Sans Mono"
#set page(paper: "a4", margin: (left: 24mm, right: 24mm, top: 23mm, bottom: 22mm),
  header: context {
    set text(font: sans, size: 8pt, fill: muted)
    grid(columns: (1fr,auto), [FRODOKEM / VERIFICATION NOTES], [LEAN 4.36.0])
    v(1mm)
    line(length: 100%, stroke: 0.45pt + hairline)
  },
  footer: context {
    set text(font: sans, size: 8.5pt, fill: muted)
    grid(columns: (1fr, auto), link(<guide>)[Color key and index], [Notes #counter(page).display("1")])
  })
#set text(font: "Libertinus Serif", size: 10.6pt, fill: navy)
#set par(leading: 0.59em, spacing: 0.76em)
#set heading(numbering: none)
#show heading.where(level: 1): it => block(above: 0.9em, below: 0.55em)[
  #text(font: sans, size: 15pt, weight: "bold", fill: navy, it.body)
]
#let swatch(name, fill, ink, desc) = block(width: 100%, height: 53pt, breakable: false, fill: rgb(fill), radius: 4pt, inset: (x: 9pt, y: 7pt))[
  #text(font: sans, size: 10pt, weight: "bold", fill: rgb(ink), name)
  #linebreak()
  #text(size: 9.8pt, desc)
]
#let reviewed(code, title, status, fill, ink, back, proof, body) = block(width: 100%, breakable: false, above: 0.66em, below: 0.36em)[
  #box(width: 100%, fill: rgb(fill), radius: 4pt, inset: (x: 7pt, y: 5pt))[
    #grid(columns: (auto, 1fr, auto), gutter: 7pt,
      text(font: mono, size: 8.5pt, weight: "bold", fill: rgb(ink), code),
      text(font: sans, size: 10.8pt, weight: "bold", fill: navy, title),
      align(right, text(font: sans, size: 8.2pt, fill: rgb(ink), status)))
  ]
  #v(0.32em)
  #body
  #if proof != "" [
    #v(0.28em)
    #text(font: sans, size: 8.5pt, fill: muted)[Lean: ]#text(font: mono, size: 8pt, fill: muted, proof)
  ]
  #v(0.25em)
  #back
]
#text(font: sans, size: 24pt, weight: "bold")[Verification notes] <guide>
#v(0.12em)
#text(font: sans, size: 13pt, fill: muted)[FrodoKEM · statement-by-statement audit]

Click a shaded statement in the paper to open its note. The paper text, equations, and original links are unchanged. Unshaded text has no status assigned in this audit.
''']
    typ.append('#grid(columns: (1fr, 1fr), column-gutter: 8pt, row-gutter: 8pt,\n'
        + '\n'.join(f'swatch({lit(label)},{lit(fill)},{lit(ink)},{lit(desc)}),' for label,fill,ink,desc in STATUSES.values())+'\n)\n')
    typ.append(r'''
A status is about the statement in the printed passage, not the security of fixed AES or SHAKE. “Unverified” does not mean false. The notes use $N = n_u n_c$, $M = |cal(M)|$, and $S = |cal(S)|$ when convenient; the role of any oracle idealization is stated where it affects the claim.

#text(font: sans, weight: "bold")[Find a note]
#v(0.15em)
''')
    for i in sorted(groups):
        pp = sorted({n['marks'][0]['page'] for n in groups[i]})
        label = f'pp. {pp[0]}–{pp[-1]}' if len(pp)>1 else f'p. {pp[0]}'
        typ.append(f'#grid(columns: (1fr, auto), link(<group{i}>, text({lit(SECTIONS[i][1])})), text(fill: muted, {lit(label)}))\n#v(0.12em)\n')
    source = matrix['source']
    typ.append(f'''
#v(0.3em)
#link(<matrix>)[Theorem comparison matrix: Figure 5 and the key-tagged scheme]
#v(0.7em)
#text(size: 9.5pt, fill: muted)[Based on the #link({lit(source['url'])})[checked Lean source]: {source['security_theorems']:,} security theorems and {source['declarations']:,} library declarations in {source['modules']:,} modules, with no admissions and only `propext`, `Classical.choice`, and `Quot.sound`.]

#text(size: 9.5pt, fill: muted)[Article © the authors (2025), CC BY 4.0. #link("https://doi.org/10.62056/ayivom2hd")[DOI 10.62056/ayivom2hd]. Highlights and notes are independent of the authors.]
#pagebreak()
''')
    latex = [r'''\documentclass[a4paper,11pt]{article}
\usepackage[a4paper,margin=25mm]{geometry}
\usepackage{amsmath,amssymb,booktabs,hyperref}
\setlength{\parindent}{0pt}
\setlength{\parskip}{5pt}
\begin{document}
\section*{FrodoKEM: verification notes}
Source for the independent statement-level annotations. Page numbers refer to the publication.
''']
    def tex_text(s):
        return ''.join({'_':r'\_', '%':r'\%', '&':r'\&', '#':r'\#', '$':r'\$', '{':r'\{', '}':r'\}'}.get(c,c) for c in s)
    typ.append(matrix_layout.for_typst(matrix, ordered, prose, lit))
    latex.append(matrix_layout.for_latex(matrix, ordered, tex_text))
    for i in sorted(groups):
        title=SECTIONS[i][1]
        typ.append(f'= {title} <group{i}>\n')
        latex.append(f'\\section{{{tex_text(title)}}}\n')
        for n in groups[i]:
            status, fill, ink, _ = STATUSES[n['status']]
            proof = '; '.join(s.replace('.', '.\u200b').replace('_','_\u200b') for s in n.get('lean',[]))
            page_tags = []
            for p in sorted({a['page'] for a in n['marks']}):
                link = f'https://{BACK_HOST}/paper/{n["id"]}/{p}'
                page_tags.append(f'#link({lit(link)})[p. {p}]')
            matrix_ref = ' · #link(<matrix>)[Theorem comparison]' if n['id'] in matrix['related_notes'] else ''
            back = f'#text(font: sans, size: 8.3pt, fill: muted)[Paper: {" · ".join(page_tags)}{matrix_ref}]'
            typ.append(f'#reviewed({lit(n["number"])},{lit(n["title"])},{lit(status)},{lit(fill)},{lit(ink)},[{back}],{lit(proof)},[{prose(n["body"])}]) <ref_{n["id"]}>\n')
            pagelist = ', '.join(str(p) for p in sorted({a['page'] for a in n['marks']}))
            latex.append(f'\\hypertarget{{ref-{n["id"]}}}{{}}\n\\subsection*{{{n["number"]}: {tex_text(n["title"])}}}\n\\textbf{{{status}}} (paper: {pagelist}). {n["body"]}\n')
            if n['id'] in matrix['related_notes']:
                latex.append(r'\hyperlink{verification-matrix}{Theorem comparison matrix.}' + '\n')
            if n.get('lean'):
                latex.append('\\par\\textit{Lean:} '+ '; '.join('\\texttt{'+tex_text(s)+'}' for s in n['lean'])+'.\n')
    latex.append('\\end{document}\n')
    typ_path = work/'notes.typ'
    typ_path.write_text('\n'.join(typ))
    (work/'notes.tex').write_text('\n'.join(latex))
    result = work/'notes.pdf'
    typst.compile(str(typ_path), str(result))
    return result


def mark_rects(page, mark, raw):
    x0 = mark.get('x0', 100.0)
    x1 = mark.get('x1', 496.0)
    y0,y1 = mark['y0'],mark['y1']
    if mark.get('kind') == 'area':
        box = pdf.Rect(x0,y0,x1,y1)
        need(bool(page.get_textbox(box).strip()), f'Empty table/area mark {mark}')
        return [box]
    out=[]
    for block in raw.get('blocks', []):
        for ln in block.get('lines', []):
            lrect = pdf.Rect(ln['bbox'])
            if not y0 <= (lrect.y0+lrect.y1)*0.5 < y1 or lrect.x1 <= x0 or lrect.x0 >= x1:
                continue
            glyphs=[]
            for span in ln['spans']:
                for char in span.get('chars', []):
                    cb = pdf.Rect(char['bbox'])
                    if char['c'].strip() and x0 <= (cb.x0+cb.x1)*0.5 < x1:
                        glyphs.append(cb)
            if glyphs:
                b = glyphs[0]
                for cb in glyphs[1:]: b |= cb
                # y0/y1 select line centers. Some are narrow anchors; never
                # clip the glyph box itself when limiting its exterior padding.
                out.append(pdf.Rect(max(x0,b.x0-1.15),min(b.y0,max(y0,b.y0-.7)),
                                     min(x1,b.x1+1.15),max(b.y1,min(y1,b.y1+.65))))
    need(bool(out), f'No matched line for {mark}')
    return out


def without_overlap(base, obstacle):
    overlap = base & obstacle
    if overlap.is_empty:
        return [base]
    parts=[pdf.Rect(base.x0,base.y0,base.x1,overlap.y0),pdf.Rect(base.x0,overlap.y1,base.x1,base.y1),
           pdf.Rect(base.x0,overlap.y0,overlap.x0,overlap.y1),pdf.Rect(overlap.x1,overlap.y0,base.x1,overlap.y1)]
    return [p for p in parts if p.width >= 2 and p.height >= 2]


def link_key(lnk):
    return (lnk['kind'], tuple(round(v,2) for v in lnk['from']), lnk.get('page'),lnk.get('uri'),lnk.get('nameddest'))


def as_image(page, scale):
    r=page.get_pixmap(matrix=pdf.Matrix(scale,scale), colorspace=pdf.csGRAY, annots=False)
    return Image.frombytes('L',(r.width,r.height),r.samples)


def check(paper, path, allowed, by_page, added_links, orig_toc, labels, scale):
    with pdf.open(path) as out:
        need(len(out) == PAPER_PAGES + labels, 'Output page count')
        need(out.get_toc()[:len(orig_toc)] == orig_toc, 'Article bookmark changed')
        for i in range(PAPER_PAGES):
            pg=out[i]
            need(set(stream(paper,i)) <= set(stream(out,i)), f'Publication stream lost on p. {i+1}')
            old_words=Counter(tuple(w[:5]) for w in paper[i].get_text('words'))
            new_words=Counter(tuple(w[:5]) for w in pg.get_text('words'))
            need(old_words <= new_words and (i == 0 or old_words == new_words), f'Article text changed on p. {i+1}')
            need({link_key(k) for k in paper[i].get_links()} <= {link_key(k) for k in pg.get_links()}, f'Article link lost on p. {i+1}')
            need(Counter(k.get('page') for k in pg.get_links() if k.get('page',-1) >= PAPER_PAGES) == added_links[i], f'Incorrect notes link on p. {i+1}')
            a,b=as_image(paper[i],scale),as_image(pg,scale)
            diff=ImageChops.difference(a,b)
            m=Image.new('L',a.size)
            d=ImageDraw.Draw(m)
            def pixels(box,pad=0):
                return (math.floor(box.x0*scale)-pad, math.floor(box.y0*scale)-pad,
                        math.ceil(box.x1*scale)+pad, math.ceil(box.y1*scale)+pad)
            for box in allowed[i]:d.rectangle(pixels(box,1),fill=255)
            need(not ImageChops.multiply(diff,ImageChops.invert(m)).getbbox(), f'Unintended rendering change on p. {i+1}')
            for key,rr in by_page[i]:
                need(any(diff.crop(pixels(box)).getbbox() for box in rr), f'Invisible highlight for {key} on p. {i+1}')
        pretty=Counter()
        for i in range(PAPER_PAGES,len(out)):
            for l in out[i].get_links():
                need(urlparse(l.get('uri','')).hostname != BACK_HOST, 'Unconverted back link')
                if l.get('page',-1) in range(PAPER_PAGES): pretty[l['page']+1]+=1
        need(pretty, 'No links from notes back to paper')
        print(f'Checked printable marks, unchanged outside pixels and all original links across {PAPER_PAGES} paper pages; {sum(pretty.values())} return links.')


def build(paper, notes, ordered, marks, matrix, output, work, scale):
    by_page = defaultdict(list)
    added_links = defaultdict(Counter)
    allowed = defaultdict(list)
    by_id = {n['id']:n for n in ordered}
    orig_toc = paper.get_toc()
    with pdf.open(str(paper.name)) as out, pdf.open(notes) as annex:
        note_target={}
        for n in ordered:
            # Heading code is set at 24 mm + 7 pt, not in the body/Lean names.
            locations=[(p.number,r) for p in annex for r in p.search_for(n['number'])
                       if abs(r.x0 - (24*72/25.4 + 7)) < 0.7]
            need(len(locations)==1, f'Expected one location for {n["number"]}: {locations}')
            p,r=locations[0];note_target[n['id']]=(p+PAPER_PAGES,max(0,r.y0-13))
        matrix_locations = [(pg.number, r) for pg in annex for r in pg.search_for(matrix['title'])]
        need(len(matrix_locations)==1, 'Expected one matrix heading in the notes')
        matrix_relative, matrix_box = matrix_locations[0]
        matrix_idx = matrix_relative + PAPER_PAGES
        grid_text = ' '.join(annex[matrix_relative].get_text().split())
        need(all(row['setting'] in grid_text for row in matrix['rows']), 'Matrix rows do not share a single page')
        out.insert_pdf(annex, links=False, annots=False)
        annex_names = annex.resolve_names()
        for pg in annex:
            for l in pg.get_links():
                address=urlparse(l.get('uri',''))
                if address.hostname == BACK_HOST:
                    m = re.fullmatch(r'/paper/([a-z0-9_]+)/([0-9]+)',address.path)
                    need(bool(m), f'Invalid return link {address}')
                    ident, printpg=m[1],int(m[2]); target=next(x for x in by_id[ident]['marks'] if x['page']==printpg)
                    d={'kind':pdf.LINK_GOTO,'page':printpg-1,'to':pdf.Point(0,max(0,target['y0']-20))}
                elif l['kind']==pdf.LINK_URI:
                    d={'kind':pdf.LINK_URI,'uri':l['uri']}
                elif l.get('nameddest') in annex_names:
                    name = annex_names[l['nameddest']]
                    target = name['page']
                    x, y = name['to']
                    d={'kind':pdf.LINK_GOTO,'page':target+PAPER_PAGES,'to':pdf.Point(x,max(0,annex[target].rect.height-y-6))}
                elif l['kind']==pdf.LINK_GOTO and l.get('page',-1)>=0:
                    d={'kind':pdf.LINK_GOTO,'page':l['page']+PAPER_PAGES,'to':l.get('to',pdf.Point(0,0))}
                else:
                    raise ValueError(f'Unresolved notes link {l}')
                out[PAPER_PAGES+pg.number].insert_link(d|{'from':l['from']})
        for p in range(PAPER_PAGES):
            choices=[m for m in marks if m['page']==p+1]
            if not choices: continue
            pg=out[p]; base=paper[p]
            raw=base.get_text('rawdict', flags=pdf.TEXTFLAGS_RAWDICT & ~pdf.TEXT_PRESERVE_IMAGES)
            old_boxes=[lnk['from'] for lnk in base.get_links()]
            shape=pg.new_shape()
            selections=[(m,mark_rects(base,m,raw)) for m in choices]
            # Glyph bounds of adjacent lines (especially superscripts) can
            # overlap by a point. Split just that fringe; never decide a
            # materially overlapping editorial range automatically.
            occupied=[]
            for mark, found in selections:
                for box in found:
                    for other, previous in occupied:
                        if previous == mark['note']:
                            continue
                        common=other & box
                        if common.is_empty or common.get_area() < 0.05:
                            continue
                        if common.height <= 2 and abs((other.y0+other.y1)-(box.y0+box.y1)) > 4:
                            above,below=sorted((other,box),key=lambda r:r.y0+r.y1)
                            cut=(above.y1+below.y0)*0.5
                            above.y1=cut; below.y0=cut
                        elif common.width <= 2 and abs((other.x0+other.x1)-(box.x0+box.x1)) > 4:
                            left,right=sorted((other,box),key=lambda r:r.x0+r.x1)
                            cut=(left.x1+right.x0)*0.5
                            left.x1=cut; right.x0=cut
                        else:
                            need(False,f'Overlapping claim ranges on p. {p+1}: {previous}, {mark["note"]}: {common}')
                    occupied.append((box,mark['note']))
            for mark,found in selections:
                ident=mark['note']; cat=by_id[ident]['status']
                _,fill,_,_=STATUSES[cat]
                by_page[p].append((ident,found))
                dest,y=note_target[ident]; links=0
                for box in found:
                    allowed[p].append(box)
                    shape.draw_rect(box);shape.finish(color=None,fill=rgb(fill))
                    free=[box]
                    for obstacle in old_boxes:
                        if not obstacle.intersects(box): continue
                        free=[q for r in free for q in without_overlap(r,obstacle)]
                    for click in free:
                        pg.insert_link({'kind':pdf.LINK_GOTO,'page':dest,'to':pdf.Point(0,y),'from':click})
                        added_links[p][dest]+=1; links+=1
                need(links>0, f'Unclickable statement on p. {p+1} for {ident}')
            shape.commit(overlay=False)
        # Only one on-paper legend. It sits above the journal header in a blank rectangle.
        pg=out[0]
        legend=pdf.Rect(103,37,493,60)
        blank=paper[0].get_pixmap(clip=legend,colorspace=pdf.csGRAY,annots=False)
        need(set(blank.samples)=={255}, 'Legend would cover publisher content')
        pg.insert_text(pdf.Point(104,43.4),'LEAN VERIFICATION  /  Select any shaded statement to open its note',fontsize=6.65,fontname='hebo',color=rgb('475D70'))
        x=104
        for title,fill,ink,_ in STATUSES.values():
            label=title
            w=pdf.get_text_length(label,fontname='hebo',fontsize=6.55)+10
            box=pdf.Rect(x,46,x+w,57.6)
            pg.draw_rect(box,color=None,fill=rgb(fill))
            pg.insert_text(pdf.Point(x+5,54.4),label,fontsize=6.55,fontname='hebo',color=rgb(ink))
            x+=w+5
        to=pdf.Rect(x+5,46,492,57.6)
        need(to.width>62, 'Legend labels do not fit')
        pg.insert_text(pdf.Point(to.x1-57,54.4),'Notes & index',fontsize=7.0,fontname='hebo',color=rgb('224B7B'))
        pg.insert_link({'kind':pdf.LINK_GOTO,'page':PAPER_PAGES,'to':pdf.Point(0,0),'from':to})
        added_links[0][PAPER_PAGES]+=1;allowed[0].append(legend)
        toc=paper.get_toc(simple=False)
        toc.append([1,'Verification notes and color key',PAPER_PAGES+1])
        toc.append([2,matrix['title'],matrix_idx+1,{'kind':pdf.LINK_GOTO,'page':matrix_idx,'to':pdf.Point(0,max(0,matrix_box.y0-12))}])
        for i,(_,name) in enumerate(SECTIONS):
            ns=[n for n in ordered if next(k for k,(p,_) in enumerate(SECTIONS) if n['marks'][0]['page'] <= p)==i]
            if ns:
                d,y=note_target[ns[0]['id']]
                toc.append([2,name,d+1,{'kind':pdf.LINK_GOTO,'page':d,'to':pdf.Point(0,max(0,y-19))}])
        out.set_toc(toc,collapse=1)
        page_labels=paper.get_page_labels() or [dict(startpage=0,prefix='',style='D',firstpagenum=1)]
        out.set_page_labels(page_labels+[dict(startpage=PAPER_PAGES,prefix='N',style='D',firstpagenum=1)])
        md=paper.metadata.copy()
        md.update(title='FrodoKEM — statement-level Lean verification',subject='Published paper with independent statement highlights and concise verification notes')
        out.set_metadata(md)
        out.save(output,garbage=4,deflate=True,deflate_fonts=True)
        n=len(annex)
    check(paper,output,allowed,by_page,added_links,orig_toc,n,scale)
    audit={'body_pages':PAPER_PAGES,'note_pages':n,'notes':len(ordered),'marked_ranges':len(marks),
           'status_counts':dict(Counter(row['status'] for row in ordered)),
           'matrix': {'page': matrix_idx+1, 'rows': len(matrix['rows']), 'theorem_columns': 4},
           'highlight_pages':sorted(p+1 for p,rr in by_page.items() if rr),
           'sha256':sha256(output.read_bytes()).hexdigest()}
    (work/'audit.json').write_text(json.dumps(audit,indent=2)+'\n')
    print(json.dumps(audit))


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--paper',type=Path)
    ap.add_argument('--prior',type=Path,help='Original annotated attachment (59 pages)')
    ap.add_argument('--current',type=Path,help='Pinned audited highlighted or margin edition')
    ap.add_argument('--matrix',type=Path,default=Path(__file__).with_name('theorem-matrix.json'))
    ap.add_argument('--claims',nargs='+',type=Path,required=True)
    ap.add_argument('--work',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--scale',type=float,default=1.5,help='Raster verification scale')
    args=ap.parse_args()
    args.work.mkdir(parents=True,exist_ok=True)
    if args.paper:
        paper=args.paper
        need(sha256(paper.read_bytes()).hexdigest() in (PUBLISHER_SHA,PACKAGED_BODY_SHA),'Wrong publisher PDF or packaged article body')
    else:
        need(args.prior and args.current,'Supply both reference editions or the unmodified publisher PDF')
        paper=args.work/'publication-body.pdf'
        restore(args.prior,args.current,paper)
    ordered,marks=inventory(args.claims)
    matrix=matrix_layout.load(args.matrix, ordered)
    notes=render_notes(ordered,matrix,args.work)
    with pdf.open(paper) as p:
        need(len(p)==PAPER_PAGES,'Wrong publisher page count')
        build(p,notes,ordered,marks,matrix,args.output,args.work,args.scale)


if __name__=='__main__':main()
