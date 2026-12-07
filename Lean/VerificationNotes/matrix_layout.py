"""Render the same theorem matrix into the PDF and the editable LaTeX notes."""

import json

COLUMNS = ('Users / targets', 'Theorem 1', 'Theorem 2', 'Theorem 1', 'Theorem 2')


def load(path, notes):
    matrix = json.loads(path.read_text())
    if len(matrix['groups']) != 2 or len(matrix['rows']) != 3:
        raise ValueError('The theorem matrix must have two schemes and three settings')
    if any(len(row['cells']) != 4 for row in matrix['rows']):
        raise ValueError('Each setting must have four theorem results')
    ids = {note['id'] for note in notes}
    if not set(matrix['related_notes']) <= ids:
        raise ValueError('A matrix link does not name an existing note')
    return matrix


def for_typst(matrix, notes, prose, lit):
    labels = ',\n'.join('[#strong(' + lit(s) + ')]' for s in COLUMNS)
    rows = []
    for row in matrix['rows']:
        rows.append('[#strong(' + lit(row['setting']) + ')]')
        rows.extend('[' + prose(cell) + ']' for cell in row['cells'])
    groups = ','.join(f'table.cell(colspan: 2)[#strong({lit(s)})]' for s in matrix['groups'])
    references = ' · '.join(f'#link(<ref_{n["id"]}>)[{n["number"]}]' for n in notes
                            if n['id'] in matrix['related_notes'])
    scope = '\n\n'.join(f'#strong({lit(n["lead"])}) {prose(n["body"])}' for n in matrix['scope'])
    return f'''= #text({lit(matrix['title'])}) <matrix>

The strongest checked results for each setting. An outer slot factor is a multiplier on the reduction, not an explicit collision term.

#[
#set text(font: sans, size: 8.5pt)
#table(
  columns: (0.76fr, 1fr, 1.12fr, 1.04fr, 1.22fr),
  inset: (x: 5pt, y: 6.5pt),
  stroke: 0.45pt + hairline,
  fill: (x,y) => if y < 2 {{ rgb("DFEBFA") }} else if x == 0 {{ rgb("F2F6F9") }} else {{ white }},
  table.header([], {groups}, {labels}),
  {','.join(rows)}
)
]

#v(0.5em)
{scope}

#text(font: sans, size: 9pt, fill: muted)[Linked statement notes: {references}.]
#pagebreak()
'''


def for_latex(matrix, notes, tex_text):
    head = [r'\clearpage', r'\hypertarget{verification-matrix}{}',
            r'\section*{' + tex_text(matrix['title']) + '}',
            'The strongest checked results for each setting. An outer slot factor is a multiplier on the reduction, not an explicit collision term.',
            r'\begingroup\small\renewcommand{\arraystretch}{1.18}',
            r'\begin{tabular}{@{}p{.14\linewidth}*{4}{p{.18\linewidth}}@{}}', r'\toprule',
            r' & ' + ' & '.join(r'\multicolumn{2}{c}{\textbf{' + tex_text(s) + '}}' for s in matrix['groups']) + r' \\',
            r'\cmidrule(lr){2-3}\cmidrule(lr){4-5}',
            ' & '.join(r'\textbf{' + tex_text(s) + '}' for s in COLUMNS) + r' \\', r'\midrule']
    for row in matrix['rows']:
        head.append(' & '.join([r'\textbf{' + tex_text(row['setting']) + '}', *row['cells']]) + r' \\[4pt]')
    head.extend([r'\bottomrule', r'\end{tabular}\endgroup', ''])
    for part in matrix['scope']:
        head.append(r'\textbf{' + tex_text(part['lead']) + '} ' + part['body'] + '\n')
    head.append('Linked statement notes: ' + ', '.join(r'\hyperlink{ref-' + n['id'] + '}{' + n['number'] + '}'
        for n in notes if n['id'] in matrix['related_notes']) + '.\n' + r'\clearpage')
    return '\n'.join(head) + '\n'
