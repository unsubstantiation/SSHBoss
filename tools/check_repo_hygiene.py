#!/usr/bin/env python3
"""Check cross-platform repository hygiene and architectural boundaries.

During and after the Rust + Tauri v2 + TypeScript migration, SSHBoss targets
Linux, Windows, and Android from one shared codebase while preserving strict
isolation of OS-specific code and a single UI transport boundary:

  1. Upstream product-name allowlist across the entire repository.
  2. Obsolete historical artefacts stay absent.
  3. OS-specific Rust cfg gates and platform crates (windows-sys, jni, nix,
     libc, #[cfg(windows)], #[cfg(target_os = ...)], etc.) are allowed ONLY
     in crates/sshboss-platform/ and crates/sshboss-tauri/.
  4. Direct IPC primitives (__TAURI_INTERNALS__) in ui/src/ are allowed ONLY
     inside ui/src/transport/, so every UI component reaches the backend
     through the one native bridge.
  5. Every workflow under .github/workflows loads: every ${{ }} expression in
     the raw file - YAML, a shell comment inside a `run:` block, prose - is
     non-empty, closed and written with the expression syntax (the loader
     reads it wherever it appears, and refuses the whole file on a bad one),
     names only contexts and functions the workflow syntax defines, no shell
     comment in a `run:` block spells one out, a bash `run:` block has no
     `{{`/`}}` word (bash reads `{{` as a command name, not a brace group)
     and passes `bash -n`.

Usage:
    python3 tools/check_repo_hygiene.py
"""
import argparse
import pathlib
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_platform_conversion as legacy_check

ROOT = pathlib.Path(__file__).resolve().parents[1]

PLATFORM_ALLOWED_CRATES = {
    'sshboss-platform',
    'sshboss-tauri',
}

LINE_COMMENT = re.compile(r'//[^\n]*')
BLOCK_COMMENT = re.compile(r'/\*.*?\*/', re.S)
TOML_COMMENT = re.compile(r'(?m)#[^\n]*$')

RUST_OS_CFG = re.compile(
    r'#\s*!\s*\[\s*cfg|\#\s*\[\s*cfg(?:_attr)?\s*\([^]]*\b'
    r'(?:windows|unix|target_os|target_family)\b[^]]*\)\s*\]'
)
RUST_OS_USE = re.compile(
    r'\b(?:use|extern\s+crate)\s+(?:windows_sys|windows|jni|ndk|ndk_context|libc|nix)\b'
)
CARGO_OS_DEP = re.compile(
    r'(?m)^\s*(?:windows-sys|windows|jni|ndk|ndk-context|libc|nix)\s*='
    r'|^\s*\[target\.[^\]]+\.dependencies\]'
)

# A refusal is a message the code produces. `monitor.rs` parses a *server's*
# `not supported` out of a reply, and a test asserts one, so the wording alone
# does not make a site: the token walk below skips comments and the check skips
# assertions and comparisons.
RUST_TOKEN = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:[^"\\]|\\.)*"|\'(?:\\.|[^\'\\])\'', re.S)
RUST_STR_CONST = re.compile(
    r'(?:pub(?:\([^)]*\))?\s+)?const\s+(\w+)\s*:\s*&str\s*=\s*"((?:[^"\\]|\\.)*)"')
REFUSAL_WORDING = re.compile(
    r'not supported|unsupported|cannot|not applicable|is not available|not allowed|refus',
    re.I)
REFUSAL_COMPARISON = re.compile(r'assert|\.contains\(|\.starts_with\(|\.ends_with\(|==')
SERVICE_REFUSAL_SOURCES = pathlib.Path('crates') / 'sshboss-service' / 'src'

UI_RAW_TRANSPORT = re.compile(
    r'(?:\bwindow\s*\.\s*fetch\s*\(|\bglobalThis\s*\.\s*fetch\s*\('
    r'|(?<![.\w])fetch\s*\(|\b__TAURI_INTERNALS__\b)'
)


def _blank_lines(match):
    return '\n' * match.group(0).count('\n')


def strip_code_comments(text):
    text = BLOCK_COMMENT.sub(_blank_lines, text)
    return LINE_COMMENT.sub('', text)


def mask_rust_non_code(text):
    """Blank Rust comments and literals without changing offsets or line numbers.

    Counting braces in test modules must ignore format strings, URLs, raw
    strings, character literals, and nested block comments. A regex that strips
    `//` first can consume a closing brace inside a quoted URL.
    """
    out = list(text)
    length = len(text)
    i = 0
    raw_pattern = re.compile(r'(?:br|cr|r)(#{0,255})"')
    char_pattern = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])'")

    def blank(start, end):
        for k in range(start, end):
            if text[k] != '\n':
                out[k] = ' '

    while i < length:
        start = i
        if text.startswith('//', i):
            end = text.find('\n', i)
            i = length if end < 0 else end
        elif text.startswith('/*', i):
            i += 2
            depth = 1
            while i < length and depth:
                if text.startswith('/*', i):
                    depth += 1
                    i += 2
                elif text.startswith('*/', i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
        else:
            raw = raw_pattern.match(text, i) if text[i] in 'bcr' else None
            if raw and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == '_')):
                terminator = '"' + raw.group(1)
                end = text.find(terminator, raw.end())
                i = length if end < 0 else end + len(terminator)
            elif text[i] == '"':
                i += 1
                while i < length:
                    if text[i] == '\\':
                        i = min(length, i + 2)
                    elif text[i] == '"':
                        i += 1
                        break
                    else:
                        i += 1
            elif text[i] == "'":
                # A lifetime such as 'a is not a character literal.
                char = char_pattern.match(text, i)
                if not char:
                    i += 1
                    continue
                i = char.end()
            else:
                i += 1
                continue
        blank(start, i)
    return ''.join(out)


def _test_module_line_ranges(text):
    """Return line ranges of `#[cfg(test)] mod ...` blocks, excluding literals."""
    stripped = mask_rust_non_code(text)
    ranges = []
    for match in re.finditer(r'#\s*\[\s*cfg\(\s*test\s*\)\s*\]', stripped):
        start = stripped.count('\n', 0, match.start()) + 1
        # Attributes may intervene, but never cross a different Rust item:
        # a cfg(test) function must not exempt the next production module.
        mod = re.compile(r'\s*(?:#\s*\[[^]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{').match(stripped, match.end())
        if not mod:
            continue
        depth = 0
        for index, char in enumerate(stripped[mod.end() - 1:], start=mod.end() - 1):
            if char == '{':
                depth += 1
            elif char == '}':
                depth -= 1
                if depth == 0:
                    end = stripped.count('\n', 0, index) + 1
                    ranges.append((start, end))
                    break
    return ranges


def check_crate_boundaries(root=ROOT):
    """Ensure OS-specific gates and crates live only in platform/host crates."""
    findings = []
    crates_dir = root / 'crates'
    if not crates_dir.is_dir():
        return findings

    for crate_dir in sorted(crates_dir.iterdir()):
        if not crate_dir.is_dir():
            continue
        crate_name = crate_dir.name
        if crate_name in PLATFORM_ALLOWED_CRATES:
            continue

        manifest = crate_dir / 'Cargo.toml'
        if manifest.is_file():
            raw = manifest.read_text(encoding='utf-8')
            cleaned = TOML_COMMENT.sub('', raw)
            for match in CARGO_OS_DEP.finditer(cleaned):
                line = cleaned.count('\n', 0, match.start()) + 1
                findings.append((
                    manifest,
                    line,
                    'crate-os-dependency',
                    f'OS-specific dependency in {crate_name}; move OS bindings to sshboss-platform',
                    match.group(0).strip(),
                ))

        src_dir = crate_dir / 'src'
        if not src_dir.is_dir():
            continue
        for rs_path in sorted(src_dir.rglob('*.rs')):
            if any(part in legacy_check.SKIP_DIRECTORIES for part in rs_path.parts):
                continue
            original = rs_path.read_text(encoding='utf-8')
            cleaned = mask_rust_non_code(original)
            test_ranges = _test_module_line_ranges(original)
            for rule_name, regex, desc in (
                ('crate-os-cfg', RUST_OS_CFG,
                 f'OS-specific #[cfg] in {crate_name}; isolate OS branches in sshboss-platform'),
                ('crate-os-import', RUST_OS_USE,
                 f'OS-specific crate import in {crate_name}; isolate OS bindings in sshboss-platform'),
            ):
                for match in regex.finditer(cleaned):
                    line = cleaned.count('\n', 0, match.start()) + 1
                    if any(start <= line <= end for start, end in test_ranges):
                        continue
                    findings.append((
                        rs_path,
                        line,
                        rule_name,
                        desc,
                        ' '.join(match.group(0).split()),
                    ))
    return findings


def check_ui_transport_boundary(root=ROOT):
    """Ensure ui/src only touches fetch() or __TAURI_INTERNALS__ in transport/."""
    findings = []
    ui_src = root / 'ui' / 'src'
    if not ui_src.is_dir():
        return findings

    for ts_path in sorted(ui_src.rglob('*.ts')):
        rel_parts = ts_path.relative_to(ui_src).parts
        if rel_parts and rel_parts[0] == 'transport':
            continue
        cleaned = strip_code_comments(ts_path.read_text(encoding='utf-8'))
        for match in UI_RAW_TRANSPORT.finditer(cleaned):
            line = cleaned.count('\n', 0, match.start()) + 1
            findings.append((
                ts_path,
                line,
                'ui-raw-transport',
                'direct fetch() or __TAURI_INTERNALS__ outside ui/src/transport/; '
                'route requests through TransportClient',
                match.group(0).strip(),
            ))
    return findings


def _normalized_refusal(value):
    """One refusal's identity: its words, not its punctuation or its spacing."""
    return re.sub(r'\s+', ' ', value.strip().rstrip('.')).lower()


def check_refusal_wording(root=ROOT):
    """One wording per refusal in the service crate.

    Two ways a refusal stops being one answer, and neither is visible to a reader
    of the ledger: one sentence spelled two ways, so a case or a translation that
    matches one spelling misses the other; and a sentence that has a constant but
    is still written out at a site, so the constant is no longer the answer's only
    home. Sentences that differ by more than case and a trailing period are two
    refusals and are left alone - the granted-folder resume refusal has a short
    form for an endpoint that takes `resume` alone and a long one for the two that
    also take `append`, and collapsing them would name an option the first does
    not have.
    """
    findings = []
    sources = root / SERVICE_REFUSAL_SOURCES
    if not sources.is_dir():
        return findings

    spellings = {}
    constants = {}
    for rust in sorted(sources.glob('*.rs')):
        text = rust.read_text(encoding='utf-8')
        lines = text.split('\n')
        test_ranges = _test_module_line_ranges(text)
        defined = []
        for match in RUST_STR_CONST.finditer(text):
            line = text.count('\n', 0, match.start()) + 1
            if any(start <= line <= end for start, end in test_ranges):
                continue
            if '//' in lines[line - 1].split('const')[0]:
                continue
            value = match.group(2)
            if not REFUSAL_WORDING.search(value):
                continue
            defined.append((match.start(2), match.end(2)))
            constants.setdefault(_normalized_refusal(value), (match.group(1), rust, line))
        # One walk, so a `//` inside a literal is part of the literal and a quote
        # inside a comment is part of the comment: whichever starts first wins.
        for match in RUST_TOKEN.finditer(text):
            token = match.group(0)
            if not token.startswith('"'):
                continue
            start, end = match.start() + 1, match.end() - 1
            if any(start >= first and end <= last for first, last in defined):
                continue
            line = text.count('\n', 0, match.start()) + 1
            if any(first <= line <= last for first, last in test_ranges):
                continue
            value = token[1:-1]
            if len(value) < 12 or '{' in value or not REFUSAL_WORDING.search(value):
                continue
            if REFUSAL_COMPARISON.search(lines[line - 1]):
                continue
            by_spelling = spellings.setdefault(_normalized_refusal(value), {})
            by_spelling.setdefault(value, []).append((rust, line))

    for sentence, by_spelling in sorted(spellings.items()):
        if len(by_spelling) > 1:
            for value, sites in sorted(by_spelling.items()):
                for path, line in sites:
                    findings.append((
                        path,
                        line,
                        'refusal-two-spellings',
                        'this refusal is worded more than one way; one constant has to hold it, '
                        'or a case and a translation that match one spelling miss the other',
                        value,
                    ))
            continue
        owner = constants.get(sentence)
        if not owner:
            continue
        name, _, const_line = owner
        for value, sites in sorted(by_spelling.items()):
            for path, line in sites:
                findings.append((
                    path,
                    line,
                    'refusal-written-beside-its-constant',
                    f'{name} at line {const_line} is this refusal\'s only home; use the constant',
                    value,
                ))
    return findings


LOCKED_SITES = ('debian/rules', 'CMakeLists.txt', 'source/linux/Makefile')
CARGO_DIRECT = re.compile(r'(?<![\w-])cargo\s+(build|test)\b([^\n]*)')
LOCKED_FLAGS = ('--locked', '--frozen', '--offline')


def check_cargo_lockfile(root=ROOT):
    """The committed lockfile is there and every direct build/test is locked.

    The workspace pins its dependency graph by committing Cargo.lock, and CI
    commands through `tools/run_cargo_ci.py` get `--locked` injected (pinned by
    that tool's own cases). The direct invocation sites have no such wrapper,
    so each line that runs `cargo build` or `cargo test` has to carry the flag
    itself: without it the line re-resolves the graph silently, which is the
    drift the lockfile exists to prevent (audit C1). `cargo clean` and friends
    are not build/test commands and are left alone.
    """
    findings = []
    lock = root / 'Cargo.lock'
    if not lock.is_file():
        findings.append((lock, 0, 'cargo-lockfile',
                         'Cargo.lock is not in the tree, so the workspace graph is unpinned',
                         'missing'))
    else:
        text = lock.read_text(encoding='utf-8', errors='replace')
        if not re.search(r'(?m)^version = \d+$', text) or '[[package]]' not in text:
            findings.append((lock, 1, 'cargo-lockfile',
                             'Cargo.lock does not look cargo-generated '
                             '(no version line or no [[package]] records)',
                             ' '.join(text.split())[:100]))
    for relative in LOCKED_SITES:
        path = root / relative
        if not path.is_file():
            continue
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith('#'):
                continue
            # CMake and Make spell the tool through a variable; normalise the
            # spelling so the same rule reads the same in all three files.
            normalized = stripped.replace('${CARGO}', 'cargo').replace('$(CARGO)', 'cargo')
            for match in CARGO_DIRECT.finditer(normalized):
                if not any(flag in match.group(2) for flag in LOCKED_FLAGS):
                    findings.append((path, number, 'unlocked-cargo-command',
                                     f'`cargo {match.group(1)}` without --locked re-resolves '
                                     'the committed graph',
                                     stripped[:100]))
    return findings


# The named values a ${{ }} expression may begin with: the contexts the workflow
# syntax documents and the functions it names. GitHub's loader resolves the
# expression while it reads the file, and a name outside this set is
# "Unrecognized named-value" - the run shows its file path instead of its
# `name:`, employs no job and says only "workflow file issue" (audit f4bf01d).
EXPRESSION_HEADS = frozenset({
    'github', 'env', 'job', 'jobs', 'needs', 'runner', 'secrets', 'strategy',
    'matrix', 'steps', 'vars', 'inputs',
    'contains', 'startsWith', 'endsWith', 'format', 'join', 'toJSON', 'fromJson',
    'hashFiles', 'success', 'failure', 'cancelled', 'always',
})
EXPRESSION_HEAD = re.compile(r'\$\{\{\s*([A-Za-z_][A-Za-z0-9_-]*)')
RUN_KEY = re.compile(r'^\s*(?P<dash>-\s+)?run:\s*(?P<rest>.*)$')
JOB_KEY = re.compile(r'^ {2}(?P<name>[A-Za-z0-9_-]+):\s*$')
# `{{` as a word: bash reads it as a command named `{{`, never as a brace group.
# An expression's `${{` is excluded by the `$` in front of it.
BRACE_OPEN_WORD = re.compile(r'(?<![\w$\'"])\{\{(?![\w\'"])')
BASH_SHELLS = frozenset({'bash', 'sh'})

# The loader reads a ${{ ... }} expression wherever it appears in the file -
# in YAML, in a shell comment inside a `run:` block, in prose - and an empty
# or unreadable one is a syntax error that keeps the whole workflow from
# loading, with the same jobless run as an unknown named-value. E1's own
# explanation spelled the delimiter out to say it must not be used, and
# master runs 47612910819, 47612910007 and 47612909178 did not start:
# actionlint reads that comment as "unexpected end of input while parsing
# variable access ... expecting IDENT". EXPRESSION_HEAD cannot see the shape:
# it needs a name after the `${{`. This finds every opening delimiter in the
# raw text and reads on to its `}}`, over single-quoted strings, which may
# hold the delimiter.
EXPRESSION_OPEN = '${{'
EXPRESSION_CLOSE = '}}'
# What an expression is written with outside its strings: names, numbers,
# the operators, indexing and call arguments. A `#`, a double quote, a
# backtick, a semicolon or a brace has no use in the syntax.
EXPRESSION_SYNTAX = re.compile(r"[A-Za-z0-9_.+*/%()\[\]!<>=&|,' \t\n-]*")


def expression_problems(text):
    """(line, description) for every `${{` in `text` the loader cannot parse.

    `line` is the opening delimiter's. A `${{` with no `}}` is reported once
    and ends the scan: everything after it is inside that expression.
    """
    problems = []
    cursor = 0
    while True:
        start = text.find(EXPRESSION_OPEN, cursor)
        if start < 0:
            return problems
        line = text.count('\n', 0, start) + 1
        index = start + len(EXPRESSION_OPEN)
        close = -1
        outside = []  # the expression with its strings emptied
        while index < len(text):
            char = text[index]
            if char == "'":
                end = text.find("'", index + 1)
                if end < 0:
                    break
                outside.append("''")
                index = end + 1
                continue
            if text.startswith(EXPRESSION_CLOSE, index):
                close = index
                break
            outside.append(char)
            index += 1
        if close < 0:
            problems.append((line, "a `${{` with no `}}` after it: the loader reads the rest of "
                                   'the file as the expression and refuses it'))
            return problems
        body = ''.join(outside)
        if not body.strip():
            problems.append((line, "an empty `${{ }}`: the loader reads a syntax error "
                                   '("expecting IDENT") and the workflow does not load'))
        elif not EXPRESSION_SYNTAX.fullmatch(body):
            odd = next(char for char in body if not EXPRESSION_SYNTAX.fullmatch(char))
            problems.append((line, f'an expression written with {odd!r}, which the syntax has '
                                   'no use for, so the workflow does not load'))
        cursor = close + len(EXPRESSION_CLOSE)


def _indent(line):
    return len(line) - len(line.lstrip(' '))


def _quoted(value):
    return value.strip().strip('"\'').split()[0] if value.strip() else ''


def _run_block(lines, index, match, job, job_shells, workflow_shell, job_windows):
    """One `run:` entry: (first body line, shell, body)."""
    compact = bool(match.group('dash'))
    key_indent = _indent(lines[index]) + (2 if compact else 0)
    rest = match.group('rest').strip()
    shell = None
    # A sibling `shell:` sits at the key's indentation, anywhere between the
    # step's own `- ` line and the next entry; a compact `- run:` entry can
    # only have it after the body.
    start = index if compact else index
    while not compact and start > 0:
        candidate = lines[start - 1]
        if candidate.strip() and not candidate.lstrip().startswith('#') and _indent(candidate) < key_indent:
            break
        start -= 1
    end = index + 1
    while end < len(lines):
        candidate = lines[end]
        if candidate.strip() and not candidate.lstrip().startswith('#') and _indent(candidate) < key_indent:
            break
        end += 1
    for candidate in lines[start:end]:
        if _indent(candidate) == key_indent and candidate.strip().startswith('shell:'):
            shell = _quoted(candidate.split(':', 1)[1])
    if shell is None:
        shell = job_shells.get(job, workflow_shell)
    if shell is None:
        shell = 'pwsh' if job_windows.get(job) else 'bash'
    if rest and not rest[0] in '|>':
        return index + 1, shell, rest
    body = []
    cursor = index + 1
    while cursor < len(lines):
        candidate = lines[cursor]
        if candidate.strip() and _indent(candidate) <= key_indent:
            break
        body.append(candidate)
        cursor += 1
    leading = 0
    while body and not body[0].strip():
        body.pop(0)
        leading += 1
    while body and not body[-1].strip():
        body.pop()
    if not body:
        return None
    base = _indent(body[0])
    return index + 2 + leading, shell, '\n'.join(line[base:] if line.strip() else '' for line in body)


def workflow_run_blocks(text):
    """Every `run:` block of a workflow with the shell it runs under.

    Yields `(first_line, shell, body)` triples: `first_line` is the 1-based
    line of the first body line and `body` the dedented script text (a one-line
    scalar is a one-line body). The shell is the step's own `shell:` key, else
    the enclosing job's or the workflow's `defaults.run.shell`, else the
    runner's default: `pwsh` on a Windows runner and `bash` elsewhere. Only the
    layout GitHub's own files use is understood - two-space indentation, a
    `steps:` list, `runs-on:` and `defaults:` at the job's indentation - which
    is the layout every file here has and the synthetic files in the tests
    have; the point is the shell, not a YAML parser.
    """
    lines = text.splitlines()
    workflow_shell = None
    job_shells = {}
    job_windows = {}
    current_job = None
    under_jobs = False
    defaults = None  # (indent, shell, job or None for the workflow's own)
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        indent = _indent(line)
        if indent == 0:
            under_jobs = stripped == 'jobs:'
            current_job = None
        if defaults is not None:
            if indent > defaults[0]:
                if stripped.startswith('shell:'):
                    defaults = (defaults[0], _quoted(stripped.split(':', 1)[1]), defaults[2])
                continue
            if defaults[2] is None:
                workflow_shell = defaults[1]
            else:
                job_shells[defaults[2]] = defaults[1]
            defaults = None
        if stripped == 'defaults:':
            defaults = (indent, None, current_job)
            continue
        if under_jobs:
            job = JOB_KEY.match(line)
            if job:
                current_job = job.group('name')
            elif current_job and indent == 4 and stripped.startswith('runs-on:'):
                job_windows[current_job] = 'windows' in stripped
        match = RUN_KEY.match(line)
        if match:
            block = _run_block(lines, index, match, current_job, job_shells, workflow_shell, job_windows)
            if block is not None:
                yield block


def check_workflow_expressions(root=ROOT):
    """Every workflow loads, and every bash `run:` block is a bash script.

    The build workflows run only on master, so nothing exercises them before a
    merge, and a file GitHub cannot load is found by the product build failing
    to start. Five rules stand in for the loader where it can be read. The
    loader reads a ${{ ... }} expression wherever it appears in the file, a
    shell comment inside a `run:` block included, so: every expression in the
    raw text is non-empty, closed and written with the expression syntax
    (`expression_problems`); an expression begins only with a documented
    context or function; no shell comment in a `run:` block spells one out,
    since the loader substitutes it there and the comment is prose. A bash
    block contains no `{{` word, which bash runs as a command named `{{` and
    then runs the following lines unconditionally, and no `}}` line; and
    `bash -n` accepts the block. The last two rules skip steps that run under
    another shell. `bash -n` is skipped where no bash exists to run it; the
    Linux job that gates merges always has one.
    """
    findings = []
    bash = shutil.which('bash')
    directory = root / '.github/workflows'
    if not directory.is_dir():
        return findings
    for path in sorted(directory.glob('*.yml')):
        text = path.read_text(encoding='utf-8')
        lines = text.splitlines()
        for number, description in expression_problems(text):
            findings.append((path, number, 'workflow-expression-syntax', description,
                             lines[number - 1].strip()[:100]))
        for number, line in enumerate(lines, start=1):
            for match in EXPRESSION_HEAD.finditer(line):
                if match.group(1) not in EXPRESSION_HEADS:
                    findings.append((path, number, 'workflow-expression',
                                     "'${{ " + match.group(1) + " }}' names no context or function the "
                                     'workflow syntax defines, so the file does not load and no job starts',
                                     line.strip()[:100]))
        for first, shell, body in workflow_run_blocks(text):
            for offset, line in enumerate(body.splitlines()):
                stripped = line.strip()
                if stripped.startswith('#') and EXPRESSION_OPEN in line:
                    findings.append((path, first + offset, 'workflow-expression-in-comment',
                                     'a shell comment in a `run:` block spells out a workflow expression: '
                                     'the loader substitutes it there before the shell runs, a comment '
                                     'line included, and an empty or unknown one keeps the workflow from '
                                     'loading; name the delimiter in words',
                                     stripped[:100]))
            shell_name = _quoted(shell) or 'bash'
            if shell_name not in BASH_SHELLS:
                continue
            for offset, line in enumerate(body.splitlines()):
                stripped = line.strip()
                if stripped == '}}' or BRACE_OPEN_WORD.search(line):
                    findings.append((path, first + offset, 'workflow-brace-word',
                                     'a bash `run:` block has a brace word bash reads as a command name, '
                                     'not as a group; the lines after it run unconditionally',
                                     stripped[:100]))
            if bash is None:
                continue
            completed = subprocess.run([bash, '-n'], input=body, text=True, capture_output=True)
            if completed.returncode != 0:
                reason = (completed.stderr.strip().splitlines() or ['bash -n failed'])[0]
                findings.append((path, first, 'workflow-run-syntax',
                                 f'bash -n rejects this `run:` block: {reason[:80]}',
                                 body.splitlines()[0][:100]))
    return findings


def collect(root=ROOT):
    findings = []
    findings.extend(legacy_check.check_brand_references(root))
    findings.extend(legacy_check.check_former_name_absent(root))
    findings.extend(legacy_check.check_removed_artefacts(root))
    findings.extend(check_crate_boundaries(root))
    findings.extend(check_ui_transport_boundary(root))
    findings.extend(check_refusal_wording(root))
    findings.extend(check_cargo_lockfile(root))
    findings.extend(check_workflow_expressions(root))
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    findings = collect()
    if not findings:
        print('Repository hygiene check passed: brand allowlist, crate '
              'platform boundaries, UI transport boundaries, one wording per '
              'refusal in the service crate, a committed lockfile every '
              'direct cargo build/test is locked to, and workflows whose '
              'expressions parse, name known contexts and stay out of shell '
              'comments, and whose bash run blocks are bash are intact.')
        return 0
    for path, line, name, description, text in findings:
        where = f'{path.relative_to(ROOT)}:{line}' if line else str(path.relative_to(ROOT))
        print(f'{where}: {name}: {description} ({text})')
    print(f'{len(findings)} problem(s) found.')
    return 1


if __name__ == '__main__':
    sys.exit(main())
