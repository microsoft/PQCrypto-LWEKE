#!/usr/bin/env python3
"""Find conservative private-leaf deletion *candidates*, not an automatic DCE pass.

Supply the TSV from `lake env lean Tests/DeclarationDependencies.lean` and
run this from FrodoSecurity. Module paths come from the explicit audit list.
A candidate must have no elaborated users outside its own generated family,
be a top-level private declaration with a recorded source range and no
attribute, and have no source reference outside that range (including tests
and `open private`). Review the declarations and rebuild before removing any.
"""

import collections
import csv
import re
import sys
from pathlib import Path

IDENT = re.compile(r"[\w'₀-₉]+")
PRIVATE = re.compile(r"private\s+(?:noncomputable\s+)?(?:theorem|lemma|def|abbrev)\s+([^\s:{(\[]+)")


def blank_comments(text):
    """Blank nested Lean comments without changing offsets or line breaks."""
    token = re.compile(r'/\-|\-/|--|"(?:\\.|[^"\\])*"')
    chars = list(text)
    pos = depth = start = 0
    while match := token.search(text, pos):
        part = match[0]
        if part == '/-':
            if depth == 0:
                start = match.start()
            depth += 1
            pos = match.end()
        elif part == '-/' and depth:
            depth -= 1
            pos = match.end()
            if depth == 0:
                chars[start:pos] = ['\n' if c == '\n' else ' ' for c in text[start:pos]]
        elif depth:
            # Quotes and line-comment markers inside block comments do not hide nested delimiters.
            pos = match.start() + 1
        elif part == '--':
            pos = text.find('\n', match.end())
            if pos == -1:
                pos = len(text)
            chars[match.start():pos] = ' ' * (pos - match.start())
        else:
            pos = match.end()
    if depth:
        raise ValueError('unterminated block comment')
    return ''.join(chars)


def inventories(root):
    audit = root / 'Tests/AuditAllDeclarations.lean'
    names = re.findall(r'(?m)^\s+`([\w.]+)[,\]]', audit.read_text())
    paths = {}
    for name in names:
        file = '/'.join(name.split('.')) + '.lean'
        options = [base / file for base in (root, root.parent / 'FactoredFrodo', root.parent / 'VCVioCore')]
        matching = [path for path in options if path.is_file()]
        assert len(matching) == 1, (name, matching)
        paths[name] = matching[0]
    tests = sorted(root.glob('Tests/*.lean')) + sorted((root.parent / 'FactoredFrodo').glob('Tests/*.lean'))
    return paths, tests


def candidates(root, tsv):
    paths, tests = inventories(root)
    source = {p: blank_comments(p.read_text()).splitlines() for p in [*paths.values(), *tests]}
    words = {p: collections.Counter(IDENT.findall('\n'.join(lines))) for p, lines in source.items()}
    users = collections.defaultdict(set)
    with tsv.open(newline='') as f:
        rows = list(csv.DictReader(f, delimiter='\t'))
    for row in rows:
        assert row['module'] in paths, row['module']
        for dependency in row['dependencies'].split():
            users[dependency].add(row['declaration'])
    for row in rows:
        name = row['declaration']
        if row['visibility'] != 'private' or row['kind'] not in {'definition', 'theorem'}:
            continue
        if any(user != name and not user.startswith(name + '.') for user in users[name]):
            continue
        a,b = int(row['start']),int(row['end'])
        if not a or a > b:
            continue
        file = paths[row['module']]
        lines = source[file]
        block = '\n'.join(lines[a-1:b])
        # Only unadorned top-level commands. Accurate named-command boundary comes from Lean.
        m = PRIVATE.match(block)
        if not m:
            continue
        short = m[1]
        if short != name.split('.')[-1] or not IDENT.fullmatch(short):
            continue
        if a > 1 and lines[a-2].strip().startswith(('@[', 'local attribute', 'set_option', 'open ', 'omit ', 'include ')):
            continue
        if words[file][short] != len(re.findall(rf"(?<![\w']){re.escape(short)}(?![\w'])", block)):
            continue
        # Outside the defining file a private name needs an explicit private alias or qualified name.
        # This test also conservatively catches temporary exported aliases and quoted full names.
        if any(p != file and words[p][short] and any(
            ('open private' in l or '_private.' in l) for l in text) and
            (row['module'] in '\n'.join(text) or name in '\n'.join(text)) for p,text in source.items()):
            continue
        yield (row['module'], a, b, short, str(file.relative_to(root.parent)))


if __name__ == '__main__':
    root = Path.cwd().resolve()
    for module,a,b,name,path in sorted(candidates(root,Path(sys.argv[1]))):
        print(f'{module}\t{a}\t{b}\t{name}\t{path}')
