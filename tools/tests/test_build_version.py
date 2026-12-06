#!/usr/bin/env python3
"""The version scheme: one date-derived version, no bypassed hyphens.

SSHBoss dropped the arbitrary 0.1.0 / 1.0-7 version numbers for the date of
the build. This test keeps every place that carries a version on the scheme,
so a release cannot ship half a stale one:

* the user-visible build stamp (injected by ui/scripts/build.mjs into the
  page as window.SSHBossBuildVersion) is VYYYY-MM-DD-HH-MM, Alaska Standard
  Time (UTC-9, fixed), minutes precision - the minute the build ran, or the
  minute SOURCE_DATE_EPOCH names;
* the crate workspace, the Tauri bundle, the frontend package and the CMake
  project carry the same date-based semver (YYYY.M.D, no leading zeros);
* the Debian package carries the same date plus the HHMM of the top changelog
  entry, dots only - Debian's grammar allows exactly one hyphen, which the
  scheme does not consume, so the changelog is a native-style version.

What this test deliberately does not do is pin the *value*: the date moves.
It pins the shape, and that all the carriers agree with each other.
"""
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SEMVER_DATE = re.compile(r'^([1-9]\d*)\.(\d{1,2})\.(\d{1,2})$')
DEB_TOP = re.compile(r'^sshboss \((\d{4})\.(\d{1,2})\.(\d{1,2})\.(\d{2})(\d{2})\) unstable; urgency=', re.M)


def cargo_workspace_version():
    text = (ROOT / 'Cargo.toml').read_text(encoding='utf-8')
    match = re.search(r'(?m)^\[workspace\.package\]\s*\nversion = "([^"]+)"', text)
    assert match, 'Cargo.toml has no [workspace.package] version'
    return match.group(1)


def date_semver_parts(version):
    match = SEMVER_DATE.match(version)
    assert match, f'not a date-based semver (YYYY.M.D): {version!r}'
    year, month, day = (int(part) for part in match.groups())
    assert 1970 <= year and 1 <= month <= 12 and 1 <= day <= 31, version
    # Semver forbids leading zeros in numeric identifiers.
    assert match.group(2) == str(int(match.group(2))), f'leading zero in {version!r}'
    assert match.group(3) == str(int(match.group(3))), f'leading zero in {version!r}'
    return year, month, day


class BuildVersionTests(unittest.TestCase):
    def test_cargo_workspace_version_is_date_semver(self):
        date_semver_parts(cargo_workspace_version())

    def test_tauri_bundle_version_matches_cargo(self):
        config = json.loads((ROOT / 'crates/sshboss-tauri/tauri.conf.json').read_text(encoding='utf-8'))
        self.assertEqual(config['version'], cargo_workspace_version())

    def test_frontend_package_versions_match_cargo(self):
        package = json.loads((ROOT / 'ui/package.json').read_text(encoding='utf-8'))
        self.assertEqual(package['version'], cargo_workspace_version())
        lock = json.loads((ROOT / 'ui/package-lock.json').read_text(encoding='utf-8'))
        self.assertEqual(lock['version'], cargo_workspace_version())
        self.assertEqual(lock['packages']['']['version'], cargo_workspace_version())

    def test_cmake_project_version_matches_cargo(self):
        cmake = (ROOT / 'CMakeLists.txt').read_text(encoding='utf-8')
        match = re.search(r'project\(SSHBoss VERSION ([0-9.]+) LANGUAGES NONE\)', cmake)
        self.assertIsNotNone(match, 'CMake project() carries no version')
        self.assertEqual(match.group(1), cargo_workspace_version())

    def test_debian_changelog_top_is_date_dots_no_hyphen(self):
        changelog = (ROOT / 'debian/changelog').read_text(encoding='utf-8')
        top = changelog.split('\n\n', 1)[0] + '\n'
        self.assertNotIn('-', top.splitlines()[0].split('(', 1)[1].split(')', 1)[0],
                         "Debian's single hyphen is reserved and the scheme skips it")
        match = DEB_TOP.search(top)
        self.assertIsNotNone(match, 'the top changelog entry is not a date-stamped native version')
        year, month, day, hour, minute = (int(part) for part in match.groups())
        self.assertEqual((year, month, day), date_semver_parts(cargo_workspace_version()))
        self.assertLess(hour, 24)
        self.assertLess(minute, 60)

    def test_no_stale_placeholder_versions_remain(self):
        for relative in ('Cargo.toml', 'crates/sshboss-tauri/tauri.conf.json',
                         'ui/package.json', 'ui/package-lock.json'):
            text = (ROOT / relative).read_text(encoding='utf-8')
            for version in ('0.1.0', '1.0-7'):
                self.assertNotIn(f'"{version}"', text, f'{relative} still carries {version}')
        cmake = (ROOT / 'CMakeLists.txt').read_text(encoding='utf-8')
        self.assertNotIn('VERSION 1.0 ', cmake)


    def test_every_source_date_epoch_export_asserts_the_commit_epoch(self):
        """A broken `git show` substitution fails the exporting step, by name.

        `buildStamp()` fails closed on an empty SOURCE_DATE_EPOCH, but its
        error names neither the step nor the cause. The pin's own rule is that
        whatever exports the epoch exports the commit's, so every workflow
        site asserts the shape at the export and an empty value is refused
        there, where the reader is looking (audit C2).
        """
        marker = 'did not name the commit epoch'
        sites = 0
        for path in sorted((ROOT / '.github/workflows').glob('*.yml')):
            lines = path.read_text(encoding='utf-8').splitlines()
            for index, line in enumerate(lines):
                if 'export SOURCE_DATE_EPOCH=' not in line:
                    continue
                sites += 1
                # The assertion is the brace group that follows the export; the
                # window runs to that group's closing line, however long the
                # comment above it, and never past it.
                window = []
                for later in lines[index:index + 40]:
                    window.append(later)
                    if later.strip() == '}':
                        break
                self.assertIn(marker, '\n'.join(window),
                              f'{path.name}:{index + 1} exports the epoch without asserting it')
        self.assertGreaterEqual(sites, 4,
                                'the three build workflows export the epoch at four sites; '
                                'a removed export is a stamp that silently floats again')

    def test_a_broken_epoch_export_is_refused_before_the_bundle_build(self):
        """The guard the workflow carries, executed - not a retyped copy of it.

        The case this replaced typed the guard out again as
        `{ echo ...; exit 1; }`, ran that and passed, while every workflow
        carried `{{` ... `}}` and a `'${{SOURCE_DATE_EPOCH}}'` expression:
        bash reads `{{` as a command name and then runs the `exit 1` whatever
        the value was, and the loader refuses the expression, so master's
        three builds never started. Each workflow's step text is extracted
        here and run under bash with a `git` that yields each shape, and
        read for a `${{` in code and comment alike: the first repair's own
        comment spelled the delimiter out and the builds still did not load.
        """
        import os
        import shutil
        import subprocess
        import tempfile
        sys.path.insert(0, str(ROOT / 'tools'))
        import check_repo_hygiene as hygiene
        bash = shutil.which('bash')
        self.assertIsNotNone(bash, 'the guard runs under bash, and so does this case')
        guards = []
        for path in sorted((ROOT / '.github/workflows').glob('*.yml')):
            for _, _, body in hygiene.workflow_run_blocks(path.read_text(encoding='utf-8')):
                lines = body.splitlines()
                for index, line in enumerate(lines):
                    if 'export SOURCE_DATE_EPOCH=' not in line:
                        continue
                    closing = next((j for j in range(index + 1, len(lines)) if lines[j].strip() == '}'), None)
                    self.assertIsNotNone(closing, f'{path.name}: the export has no brace group after it')
                    guards.append((path.name, '\n'.join(lines[index:closing + 1])))
        self.assertGreaterEqual(len(guards), 4, 'the three build workflows export the epoch at four sites')
        with tempfile.TemporaryDirectory() as shim_dir:
            shim = Path(shim_dir) / 'git'
            base = {'PATH': shim_dir + os.pathsep + '/usr/bin:/bin', 'EPOCH_SHIM_VALUE': ''}
            for value, expected in [('', 1), ('0', 1), ('-5', 1), ('17x', 1), ('1700000000', 0)]:
                for name, guard in guards:
                    with self.subTest(workflow=name, value=value):
                        shim.write_text('#!/bin/sh\nprintf %s "$EPOCH_SHIM_VALUE"\n', encoding='utf-8')
                        shim.chmod(0o755)
                        completed = subprocess.run([bash, '-e', '-c', guard], cwd=ROOT,
                                                   env=dict(base, EPOCH_SHIM_VALUE=value),
                                                   capture_output=True, text=True)
                        self.assertEqual(completed.returncode, expected,
                                         f'{name}: exit {completed.returncode} for {value!r}: '
                                         f'{completed.stdout}{completed.stderr}')
                        # Comments included: GitHub reads a `${{` in a shell comment as
                        # readily as in code - E1's own explanation of the guard did
                        # that, and the three builds stopped loading - so the whole
                        # step text is read, not only its code.
                        self.assertNotIn('${{', guard,
                                        f'{name}: the step carries a workflow expression, in code or in a comment')
                        if expected:
                            self.assertIn('::error::git show did not name the commit epoch', completed.stdout)
                        else:
                            self.assertEqual(completed.stdout, '')
            # With the real git the exported value is this commit's own epoch.
            if shutil.which('git') and (ROOT / '.git').exists():
                shim.unlink()
                for name, guard in guards:
                    with self.subTest(workflow=name, value='real git'):
                        completed = subprocess.run([bash, '-e', '-c', guard], cwd=ROOT,
                                                   env={'PATH': os.environ['PATH']},
                                                   capture_output=True, text=True)
                        self.assertEqual(completed.returncode, 0, f'{name}: {completed.stderr}')

if __name__ == '__main__':
    unittest.main()
