"""Regressions for tools/check_repo_hygiene.py."""
import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import check_repo_hygiene as hygiene


class RepoHygieneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def names(self, findings):
        return [name for _, _, name, _, _ in findings]

    def test_real_repository_passes_hygiene(self):
        self.assertEqual(hygiene.collect(), [])

    def test_only_the_acknowledgement_names_the_upstream_project(self):
        """The name lives in NOTICE and nowhere else, checked against the tree.

        `test_real_repository_passes_hygiene` asks the checker whether any
        allowlisted span is out of place; this asks the weaker, more direct
        question a reader cares about - which files mention it at all - so that a
        new allowlist entry, or a file the checker skips, cannot quietly widen it.
        """
        import check_platform_conversion as conversion
        name = 'win' + 'scp'
        offenders = []
        for path in sorted(pathlib.Path(hygiene.ROOT).rglob('*')):
            if not path.is_file():
                continue
            relative = path.relative_to(hygiene.ROOT)
            if any(part in conversion.SKIP_DIRECTORIES for part in relative.parts):
                continue
            try:
                text = path.read_text(encoding='utf-8')
            except (OSError, UnicodeDecodeError):
                continue
            if name in text.lower():
                offenders.append(str(relative))
        self.assertEqual(offenders, ['NOTICE'])

    def test_the_retired_product_name_is_gone_from_the_tree(self):
        """The rename is complete only if nothing still carries the old name.

        The acknowledgement only excuses the upstream project; the name this
        program itself used to have has no allowlist and no exception.
        """
        import check_platform_conversion as conversion
        self.assertEqual(conversion.check_former_name_absent(hygiene.ROOT), [])

    def test_os_cfg_in_portable_crate_is_rejected(self):
        self.write(
            'crates/sshboss-proto/src/lib.rs',
            '#[cfg(target_os = "windows")]\npub fn bad() {}\n',
        )
        findings = hygiene.check_crate_boundaries(self.root)
        self.assertIn('crate-os-cfg', self.names(findings))

    def test_os_dependency_in_portable_crate_manifest_is_rejected(self):
        self.write(
            'crates/sshboss-engine/Cargo.toml',
            '[package]\nname = "sshboss-engine"\n[dependencies]\nwindows-sys = "0.59"\n',
        )
        findings = hygiene.check_crate_boundaries(self.root)
        self.assertIn('crate-os-dependency', self.names(findings))

    def test_os_cfg_and_deps_in_platform_and_tauri_crates_are_allowed(self):
        self.write(
            'crates/sshboss-platform/Cargo.toml',
            '[package]\nname = "sshboss-platform"\n'
            '[target.\'cfg(windows)\'.dependencies]\nwindows-sys = "0.59"\n',
        )
        self.write(
            'crates/sshboss-platform/src/lib.rs',
            '#[cfg(windows)]\npub mod windows;\n'
            '#[cfg(target_os = "android")]\npub mod android;\n',
        )
        self.write(
            'crates/sshboss-tauri/src/lib.rs',
            '#[cfg_attr(mobile, tauri::mobile_entry_point)]\npub fn run() {}\n',
        )
        self.assertEqual(hygiene.check_crate_boundaries(self.root), [])

    def test_os_fixture_inside_crate_unit_tests_is_allowed(self):
        # A unit test may build an OS-specific fixture (a FIFO, a symlink) to
        # prove a fail-closed path; that is not production OS code.
        self.write(
            'crates/sshboss-proto/src/s3.rs',
            'pub fn guarded() {}\n'
            '#[cfg(test)]\nmod tests {\n'
            '    #[cfg(unix)]\n    #[test]\n    fn rejects_fifo() {}\n'
            '}\n',
        )
        self.assertEqual(hygiene.check_crate_boundaries(self.root), [])

    def test_os_cfg_after_the_unit_test_module_is_still_rejected(self):
        self.write(
            'crates/sshboss-proto/src/s3.rs',
            '#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n'
            '#[cfg(target_os = "windows")]\npub fn shipped() {}\n',
        )
        self.assertIn('crate-os-cfg', self.names(hygiene.check_crate_boundaries(self.root)))

    def test_rust_literals_and_nested_comments_do_not_break_test_ranges(self):
        self.write(
            'crates/sshboss-proto/src/test.rs',
            '#[cfg(test)]\nmod tests {\n'
            '    const URL: &str = "https://example.test/{item}";\n'
            '    const RAW: &str = r##"raw \" } // still a string"##;\n'
            "    const BRACE: char = '}';\n"
            '    /* { /* nested } */ { */\n'
            '    #[cfg(unix)] fn fixture() {}\n'
            '}\n'
            '#[cfg(windows)] fn production() {}\n',
        )
        findings = hygiene.check_crate_boundaries(self.root)
        self.assertEqual(self.names(findings), ['crate-os-cfg'])
        self.assertIn('windows', findings[0][4])

    def test_test_function_does_not_exempt_following_production_module(self):
        self.write(
            'crates/sshboss-proto/src/test.rs',
            '#[cfg(test)] fn helper() {}\n'
            'mod production { #[cfg(unix)] fn shipped() {} }\n',
        )
        self.assertIn('crate-os-cfg', self.names(hygiene.check_crate_boundaries(self.root)))

    def test_raw_fetch_or_tauri_outside_ui_transport_is_rejected(self):
        self.write(
            'ui/src/components/pane.ts',
            'export async function load() { return fetch("/api/status"); }\n',
        )
        self.write(
            'ui/src/state/store.ts',
            'export const isNative = Boolean((window as any).__TAURI_INTERNALS__);\n',
        )
        findings = hygiene.check_ui_transport_boundary(self.root)
        self.assertEqual(self.names(findings), ['ui-raw-transport', 'ui-raw-transport'])

    def test_fetch_and_tauri_inside_ui_transport_are_allowed(self):
        self.write(
            'ui/src/transport/client.ts',
            'export function hasTauri() { return Boolean((window as any).__TAURI_INTERNALS__); }\n'
            'export function httpCall(u: string) { return fetch(u); }\n',
        )
        self.assertEqual(hygiene.check_ui_transport_boundary(self.root), [])

    def test_unlisted_brand_in_rust_or_ui_is_rejected(self):
        bad = 'Win' + 'SCP'
        self.write('crates/sshboss-types/src/lib.rs', f'// {bad} helper\n')
        findings = hygiene.collect(self.root)
        self.assertIn('brand-reference', self.names(findings))

    def test_a_missing_or_hand_written_lockfile_is_reported(self):
        """The lockfile rule guards the graph pin itself, not only its use."""
        self.write('debian/rules', '\tcargo test --locked --workspace --all-targets\n')
        findings = hygiene.check_cargo_lockfile(self.root)
        self.assertEqual(self.names(findings), ['cargo-lockfile'])
        self.write('Cargo.lock', 'version = 4\n\n[[package]]\nname = "x"\n')
        self.assertEqual(hygiene.check_cargo_lockfile(self.root), [])
        self.write('Cargo.lock', '# a hand-written stub\nname = "x"\n')
        self.assertEqual(self.names(hygiene.check_cargo_lockfile(self.root)), ['cargo-lockfile'])

    def test_an_unlocked_direct_cargo_command_is_reported_in_every_spelling(self):
        """Make, CMake and debian/rules spell the tool three ways; one rule reads all."""
        self.write('Cargo.lock', 'version = 4\n\n[[package]]\nname = "x"\n')
        self.write('debian/rules', '\tcargo test --workspace --all-targets\n\tcargo clean\n')
        self.write('CMakeLists.txt',
                   '  COMMAND ${CARGO} build --release -p sshboss-tauri\n'
                   'add_test(NAME rust-tests COMMAND ${CARGO} test --locked --workspace)\n'
                   '# cargo build in a comment is not a site\n')
        self.write('source/linux/Makefile',
                   '\tcd $(TOP) && $(CARGO) build --release -p sshboss-tauri\n')
        findings = hygiene.check_cargo_lockfile(self.root)
        self.assertEqual(self.names(findings), ['unlocked-cargo-command'] * 3)
        self.assertEqual([line for _, line, _, _, _ in findings], [1, 1, 1])
        for path, _, _, _, _ in findings:
            self.assertEqual(path.name in ('rules', 'CMakeLists.txt', 'Makefile'), True)

    def test_a_locked_tree_passes_the_lockfile_rule(self):
        self.write('Cargo.lock', 'version = 4\n\n[[package]]\nname = "x"\n')
        self.write('debian/rules', '\tcargo test --locked --workspace --all-targets\n')
        self.write('CMakeLists.txt', '  COMMAND ${CARGO} build --locked --release\n')
        self.write('source/linux/Makefile', '\t$(CARGO) test --frozen --workspace\n')
        self.assertEqual(hygiene.check_cargo_lockfile(self.root), [])

    WORKFLOW = """name: Build
on:
  push:
    branches: [master]
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - name: Stamp
        shell: bash
        run: |
          export SOURCE_DATE_EPOCH="$(git show -s --format=%ct)"
<<STEP>>
"""

    def workflow_findings(self, step_body, workflow=None):
        self.write('.github/workflows/build.yml', (workflow or self.WORKFLOW).replace('<<STEP>>', step_body))
        return hygiene.check_workflow_expressions(self.root)

    def test_a_workflow_expression_naming_an_undefined_value_is_reported(self):
        """The shape that stopped master's three builds: a shell value inside
        ${{ }} is a workflow expression naming nothing the syntax defines."""
        findings = self.workflow_findings(
            """          echo "got '${{SOURCE_DATE_EPOCH}}'"
          echo "${SOURCE_DATE_EPOCH}"
""")
        self.assertEqual(self.names(findings), ['workflow-expression'])
        self.assertEqual(findings[0][1], 13)
        self.assertEqual(findings[0][2], 'workflow-expression')
        self.assertIn("SOURCE_DATE_EPOCH", findings[0][3])
        self.assertEqual(findings[0][4], 'echo "got \'${{SOURCE_DATE_EPOCH}}\'"')
        for head in ('github.sha', 'runner.os', 'hashFiles(\'**/Cargo.lock\')', 'format(\'{0}\', matrix.os)',
                     '!contains(github.ref, \'x\')', 'steps.check.outputs.ok == \'yes\'', 'env.FOO || \'\''):
            with self.subTest(head=head):
                self.write('.github/workflows/build.yml',
                           'name: Build\non:\n  push:\njobs:\n  build:\n    runs-on: ubuntu-24.04\n'
                           '    steps:\n      - run: echo "${{ %s }}"\n' % head)
                self.assertEqual(hygiene.check_workflow_expressions(self.root), [])

    def test_a_bash_run_block_with_a_brace_word_is_reported_and_a_real_group_is_not(self):
        """bash reads `{{` as a command named `{{`; the lines after it then run
        unconditionally. The guard on master had exactly this shape."""
        brace = """          [[ "${SOURCE_DATE_EPOCH}" =~ ^[1-9][0-9]*$ ]] || {{
            echo "bad"
            exit 1
          }}"""
        findings = self.workflow_findings(brace)
        self.assertEqual(self.names(findings), ['workflow-brace-word'] * 2)
        self.assertEqual([line for _, line, _, _, _ in findings], [13, 16])
        group = """          [[ "${SOURCE_DATE_EPOCH}" =~ ^[1-9][0-9]*$ ]] || {
            echo "bad"
            exit 1
          }"""
        self.assertEqual(self.workflow_findings(group), [])
        # A quoted or templated double brace is not a command word.
        self.assertEqual(self.workflow_findings(
            '          echo "{{ not_a_group }}"\n          echo \'${{ github.sha }}\'\n'), [])

    def test_an_expression_the_loader_cannot_parse_is_reported_wherever_it_sits(self):
        """The shape that kept master's three builds from loading after E1:
        the guard's own explanation spelled the delimiter out, in a shell
        comment. GitHub reads an expression wherever it appears - a comment
        included - and an empty one is a syntax error to the loader, which
        actionlint reports as "unexpected end of input ... expecting IDENT".
        EXPRESSION_HEAD never saw it: it needs a name after the `${{`."""
        e1 = """          # quotes the value with shell expansion and the group is a real brace
          # group: a ${{ }} expression is GitHub's, not bash's, and the workflow
          # loader refuses an unknown named-value in one, so the build never
          # starts (audit f4bf01d, E1).
          [[ "${SOURCE_DATE_EPOCH}" =~ ^[1-9][0-9]*$ ]] || {
            echo "::error::git show did not name the commit epoch (got '${SOURCE_DATE_EPOCH}')"
            exit 1
          }
"""
        findings = self.workflow_findings(e1)
        self.assertEqual(self.names(findings), ['workflow-expression-syntax', 'workflow-expression-in-comment'])
        # The delimiter is on the comment's second line.
        self.assertEqual([line for _, line, _, _, _ in findings], [14, 14])
        self.assertEqual(findings[0][4], "# group: a ${{ }} expression is GitHub's, not bash's, and the workflow")
        self.assertIn('empty', findings[0][3])
        self.assertIn('substitutes', findings[1][3])
        # The same text with the delimiter named in words is what the repair
        # should have been, and is what the build workflows carry now.
        words = e1.replace("a ${{ }} expression is GitHub's", "a workflow expression is GitHub's")
        self.assertEqual(self.workflow_findings(words), [])
        # Outside any job, a YAML comment is read the same way.
        prose = 'name: Build\n# see ${{ }}\non:\n  push:\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo one\n'
        findings = self.workflow_findings('', workflow=prose)
        self.assertEqual([(kind, line) for _, line, kind, _, _ in findings], [('workflow-expression-syntax', 2)])
        # The loader reads to the first `}}`, across lines: a second `${{`
        # before it is inside the first expression, and a `#` there is not
        # a comment - one finding, at the first delimiter.
        spanning = self.workflow_findings(
            '', workflow='name: Build\n# see ${{ github.sha\n# and ${{ }}\non:\n  push:\njobs:\n  build:\n'
                         '    runs-on: ubuntu-24.04\n    steps:\n      - run: echo one\n')
        self.assertEqual([(kind, line) for _, line, kind, _, _ in spanning], [('workflow-expression-syntax', 2)])
        self.assertIn("'#'", spanning[0][3])
        # No closing delimiter anywhere after: one finding, and the scan ends.
        unterminated = self.workflow_findings(
            '', workflow='name: Build\non:\n  push:\njobs:\n  build:\n    runs-on: ubuntu-24.04\n'
                          '    steps:\n      - run: echo one\n# trailing ${{ github.sha\n')
        self.assertEqual([(kind, line) for _, line, kind, _, _ in unterminated], [('workflow-expression-syntax', 9)])
        self.assertIn('no `}}`', unterminated[0][3])
        # A character the syntax has no use for, and the shapes it does.
        odd = self.workflow_findings('          echo "${{ github.sha; }} ${{ github.event.commits[0].message }}"\n')
        self.assertEqual([(kind, line) for _, line, kind, _, _ in odd], [('workflow-expression-syntax', 13)])
        self.assertIn("';'", odd[0][3])
        for good in ('${{ github.sha }}', '${{env.FOO}}', '${{ format(\'}}\') }}', '${{ !contains(github.ref, \'x\') && github.sha || \'\' }}',
                     '${{ fromJson(needs.build.outputs.matrix).job }}', '${{\n            github.sha\n          }}'):
            with self.subTest(expression=good):
                self.assertEqual(self.workflow_findings('          echo "%s"\n' % good), [])

    def test_a_shell_comment_spelling_out_an_expression_is_reported_even_when_it_parses(self):
        """A well-formed expression in a shell comment loads, and the loader
        substitutes it there all the same: the comment is prose the loader
        reads as code, so it is reported under every shell. Code that passes
        a value into the script is what the delimiter is for and is not."""
        findings = self.workflow_findings(
            '          # The stamp is pinned to ${{ github.sha }} above.\n'
            '          # A plain comment names nothing.\n'
            '          echo "${{ github.sha }}"\n')
        self.assertEqual([(kind, line) for _, line, kind, _, _ in findings], [('workflow-expression-in-comment', 13)])
        self.assertEqual(findings[0][4], '# The stamp is pinned to ${{ github.sha }} above.')
        pwsh = """name: Build
on:
  push:
jobs:
  build:
    runs-on: windows-2022
    steps:
      - name: Probe
        shell: pwsh
        run: |
<<STEP>>
"""
        findings = self.workflow_findings("          # runner: ${{ runner.os }}\n          Write-Output ok\n", workflow=pwsh)
        self.assertEqual([kind for _, _, kind, _, _ in findings], ['workflow-expression-in-comment'])
        self.assertEqual(self.workflow_findings('          # runner: the runner is named in words\n          echo ok\n'), [])

    def test_a_bash_run_block_bash_rejects_is_reported(self):
        """`bash -n` stands in for the first thing a runner would say."""
        if shutil.which('bash') is None:
            self.skipTest('no bash to read the block with')
        findings = self.workflow_findings(
            '          if [ -f x ]; then\n            echo unclosed\n')
        self.assertEqual(self.names(findings), ['workflow-run-syntax'])
        self.assertEqual(findings[0][1], 12)
        self.assertEqual(findings[0][4], 'export SOURCE_DATE_EPOCH="$(git show -s --format=%ct)"')
        self.assertEqual(self.workflow_findings('          if [ -f x ]; then echo ok; fi\n'), [])

    def test_a_step_under_another_shell_is_not_read_as_bash(self):
        """PowerShell blocks are neither `bash -n`-ed nor read for brace words,
        and a step with no `shell:` on a Windows runner is PowerShell."""
        ps = """          if (-not (Test-Path $x)) {{
            Write-Output 'a hashtable literal is not a bash group'
          }}"""
        windows = """name: Build
on:
  push:
    branches: [master]
jobs:
  build:
    runs-on: windows-2022
    steps:
      - name: Probe
        run: |
<<STEP>>
      - name: Explicit
        shell: bash
        run: |
          if [ -f x ]; then
            echo unclosed
      - name: Defaults
        shell: pwsh
        run: |
          if (-not (Test-Path $x)) {
"""
        findings = self.workflow_findings(ps, workflow=windows)
        self.assertEqual(self.names(findings), ['workflow-run-syntax'] if shutil.which('bash') else [])
        self.assertEqual(findings[0][1], 17)
        linux_default = windows.replace('windows-2022', 'ubuntu-24.04').replace('shell: bash', 'shell: sh')
        findings = self.workflow_findings(ps, workflow=linux_default)
        # Both rules read it as bash then: the brace words, and `bash -n`
        # rejecting PowerShell - twice, once per bash block.
        self.assertEqual(self.names(findings),
                         ['workflow-brace-word', 'workflow-brace-word', 'workflow-run-syntax', 'workflow-run-syntax']
                         if shutil.which('bash') else ['workflow-brace-word', 'workflow-brace-word'])

    def test_the_shell_of_a_run_block_is_resolved_from_step_then_defaults_then_runner(self):
        """The shell decides which rules apply, so its resolution is pinned:
        the step's own key, else the job's `defaults.run.shell`, else the
        workflow's, else `pwsh` on a Windows runner and `bash` elsewhere."""
        text = """name: Build
on:
  push:
defaults:
  run:
    shell: bash
jobs:
  windows:
    runs-on: windows-2022
    steps:
      - run: echo one
      - shell: bash
        run: |
          echo two
      - run: |
          echo three
  linux:
    runs-on: ubuntu-24.04
    defaults:
      run:
        shell: sh
    steps:
      - run: echo four
      - name: Five
        run: ./tools/smoke.ps1
        shell: pwsh
"""
        blocks = list(hygiene.workflow_run_blocks(text))
        self.assertEqual([(first, shell) for first, shell, _ in blocks],
                         [(11, 'bash'), (14, 'bash'), (16, 'bash'), (23, 'sh'), (25, 'pwsh')])
        self.assertEqual([body for _, _, body in blocks],
                         ['echo one', 'echo two', 'echo three', 'echo four', './tools/smoke.ps1'])
        self.assertEqual(hygiene.check_workflow_expressions(self.write(
            '.github/workflows/build.yml', text).parents[2]), [])

    def test_a_refusal_worded_two_ways_is_rejected(self):
        """The shape D7 found: one answer, a period's difference between sites."""
        self.write(
            'crates/sshboss-service/src/lib.rs',
            'pub fn open() -> Result<(), String> {\n'
            '    Err("Wildcard SSH host keys are not supported".to_string())\n'
            '}\n'
            'pub fn validate() -> Result<(), String> {\n'
            '    Err("Wildcard SSH host keys are not supported.".to_string())\n'
            '}\n',
        )
        findings = hygiene.check_refusal_wording(self.root)
        self.assertEqual(self.names(findings), ['refusal-two-spellings'] * 2)

    def test_a_refusal_written_beside_its_constant_is_rejected(self):
        """Settling a refusal means the constant is the only place it is written."""
        self.write(
            'crates/sshboss-service/src/lib.rs',
            'pub(crate) const WILDCARD_SSH_HOST_KEYS_UNSUPPORTED: &str =\n'
            '    "Wildcard SSH host keys are not supported.";\n'
            'pub fn open() -> Result<(), String> {\n'
            '    Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string())\n'
            '}\n'
            'pub fn validate() -> Result<(), String> {\n'
            '    Err("Wildcard SSH host keys are not supported.".to_string())\n'
            '}\n',
        )
        findings = hygiene.check_refusal_wording(self.root)
        self.assertEqual(self.names(findings), ['refusal-written-beside-its-constant'])
        self.assertEqual(findings[0][1], 7, 'the finding names the site, not the constant')

    def test_a_refusal_only_its_constant_words_passes(self):
        """Uses by name, a quotation in a comment and an assertion are not sites."""
        self.write(
            'crates/sshboss-service/src/lib.rs',
            '/// Refuses a wildcard host key with\n'
            '/// "Wildcard SSH host keys are not supported." so the answer is one sentence.\n'
            'pub(crate) const WILDCARD_SSH_HOST_KEYS_UNSUPPORTED: &str =\n'
            '    "Wildcard SSH host keys are not supported.";\n'
            'pub fn open() -> Result<(), String> {\n'
            '    Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string())\n'
            '}\n'
            'pub fn validate() -> Result<(), String> {\n'
            '    Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string())\n'
            '}\n'
            '#[cfg(test)]\n'
            'mod tests {\n'
            '    #[test]\n'
            '    fn one_spelling() {\n'
            '        assert!("Wildcard SSH host keys are not supported.".len() > 0);\n'
            '    }\n'
            '}\n',
        )
        self.assertEqual(hygiene.check_refusal_wording(self.root), [])

    def test_a_server_reply_and_an_assertion_are_not_refusal_sites(self):
        """`monitor.rs` parses a server's words; that is a comparison, not an answer."""
        self.write(
            'crates/sshboss-service/src/monitor.rs',
            'pub fn parses(reply: &str) -> bool {\n'
            '    reply.to_ascii_lowercase().starts_with("not supported")\n'
            '}\n'
            'pub fn reports(reply: &str) -> bool {\n'
            '    reply.contains("the server cannot accept that command")\n'
            '}\n',
        )
        self.assertEqual(hygiene.check_refusal_wording(self.root), [])

    def test_two_refusals_that_differ_by_more_than_punctuation_are_left_alone(self):
        """The granted-folder resume refusal is two answers, not one spelled twice.

        The short form belongs to an endpoint that takes `resume` and has no append
        to refuse; the long form belongs to the two sites that take both. A rule
        that collapsed them would make one of the two say something false.
        """
        self.write(
            'crates/sshboss-service/src/lib.rs',
            'pub(crate) const VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS: &str =\n'
            '    "Verified resume is not supported for granted folders.";\n'
            'pub(crate) const VERIFIED_RESUME_OR_APPEND_UNSUPPORTED_FOR_GRANTED_FOLDERS: &str =\n'
            '    "Verified resume is not supported for granted folders; append is also unsupported.";\n'
            'pub fn download() -> Result<(), String> {\n'
            '    Err(VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS.to_string())\n'
            '}\n'
            'pub fn queue() -> Result<(), String> {\n'
            '    Err(VERIFIED_RESUME_OR_APPEND_UNSUPPORTED_FOR_GRANTED_FOLDERS.to_string())\n'
            '}\n',
        )
        self.assertEqual(hygiene.check_refusal_wording(self.root), [])

    def test_the_refusal_wording_rule_covers_the_whole_service_crate(self):
        """A duplicate in any module of the crate is a finding, not only lib.rs."""
        self.write(
            'crates/sshboss-service/src/queue.rs',
            'pub fn worker() -> Result<(), String> {\n'
            '    Err("Refusing to transfer a remote symlink.".to_string())\n'
            '}\n',
        )
        self.write(
            'crates/sshboss-service/src/tabs.rs',
            'pub fn tab() -> Result<(), String> {\n'
            '    Err("Refusing to transfer a remote symlink".to_string())\n'
            '}\n',
        )
        findings = hygiene.check_refusal_wording(self.root)
        self.assertEqual(self.names(findings), ['refusal-two-spellings'] * 2)
        self.assertEqual({str(path.name) for path, *_ in findings}, {'queue.rs', 'tabs.rs'})

if __name__ == '__main__':
    unittest.main()
