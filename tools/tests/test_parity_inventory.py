"""Validate the inventory checker, including intentionally failing gates."""
import json
import copy
import contextlib
import io
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import check_upstream_parity as checker
from check_upstream_parity import (check_capabilities, check_verification,
                                   matrix_report, upstream_commands)


class InventoryTests(unittest.TestCase):
    def test_development_triage_covers_each_gap_once_without_promoting_it(self):
        inventory = json.loads((ROOT / 'docs/upstream-parity.json').read_text(encoding='utf-8'))
        gap_ids = {row['id'] for row in inventory['capabilities'] if row['status'] != 'verified'}
        triage = (ROOT / 'docs/feature-development-triage.md').read_text(encoding='utf-8')
        import re
        documented = re.findall(r'^\| \[`([^`]+)`\]', triage, re.MULTILINE)
        self.assertEqual(set(documented), gap_ids)
        self.assertEqual(len(documented), len(gap_ids))
        # Three retirements describe a surface or a promise this distribution
        # does not make, rather than a gap: desktop.launcher-prefix and
        # platform.prefix-lookup are a lookup for a separate core that does not
        # exist, and automation.upstream-xml-compatibility is a format promise
        # withdrawn when the XML log took SSHBoss's own namespace.
        # Each names the rows that carry the behaviour which does exist, so
        # retiring one is a decision a reviewer can check, not a deletion. The
        # four automation interfaces and transfer.curl-progress left this set
        # once the local automation channel and the terminal's transfer strip
        # existed; they are partial now, and their gap is evidence.
        self.assertEqual(sum(row['status'] == 'missing' for row in inventory['capabilities']), 3)
        for row in inventory['capabilities']:
            if row['status'] == 'missing':
                self.assertIn(f'`{row["id"]}`', triage)
                self.assertIn('Out of scope', next(line for line in triage.splitlines() if f'`{row["id"]}`' in line))

    def test_audited_plan_distinguishes_existing_code_and_missing_evidence(self):
        inventory = json.loads((ROOT / 'docs/upstream-parity.json').read_text(encoding='utf-8'))
        rows = {row['id']: row for row in inventory['capabilities']}
        gss = rows['security.gssapi-and-tunnels']
        self.assertEqual(gss['status'], 'partial')
        self.assertIn('SSPI', gss['notes'])
        self.assertIn('retired', gss['notes'])
        self.assertIn('existing Windows SSPI provider', ' '.join(gss['acceptance']))
        self.assertNotIn('GSSAPI-enabled libssh', ' '.join(gss['acceptance']))
        desktop = rows['desktop.remote']
        self.assertEqual(desktop['status'], 'partial')
        self.assertIn('existing experimental X2Go', ' '.join(desktop['acceptance']))
        self.assertIn('no longer advertises an unimplemented embedded RDP fallback', desktop['gap'])
        drop = rows['gui.native-path-drop']
        self.assertIn('tools/prepare_android_project.py', drop['source'])
        self.assertIn('existing generated Android', ' '.join(drop['acceptance']))
        self.assertTrue((ROOT / 'tools/prepare_android_project.py').read_text(encoding='utf-8').find('android.intent.action.SEND_MULTIPLE') >= 0)

    def test_literal_and_constant_registrations(self):
        script = 'FCommands->Register(L"get", x); FCommands->Register(EXIT_COMMAND, x);'
        header = '#define EXIT_COMMAND L"exit"'
        self.assertEqual(upstream_commands(script, header), {"get", "exit"})

    def test_fail_if_source_not_recognized(self):
        with self.assertRaises(ValueError):
            upstream_commands("not a script source file", "")
        with self.assertRaises(KeyError):
            upstream_commands("FCommands->Register(NEW_COMMAND, x);", "")

    def test_full_gate_fails_for_current_gaps(self):
        result = subprocess.run([sys.executable, str(ROOT / "tools/check_upstream_parity.py"),
                                 "--require-full"], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Full parity gate failed", result.stderr)

    def test_command_drift_detection(self):
        names = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))["commands"]
        script = "\n".join(f'FCommands->Register(L"{name}", x);' for name in names)
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "Script.cpp"
            header = pathlib.Path(tmp) / "Script.h"
            header.write_text("", encoding='utf-8')
            args = [sys.executable, str(ROOT / "tools/check_upstream_parity.py"),
                    "--upstream-script", str(path), "--upstream-header", str(header)]
            path.write_text(script, encoding='utf-8')
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            path.write_text(script + '\nFCommands->Register(L"newcommand", x);', encoding='utf-8')
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Untracked upstream command: newcommand", result.stderr)
            path.write_text(script.replace('FCommands->Register(L"get", x);', ''), encoding='utf-8')
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Command no longer registered upstream: get", result.stderr)

    def test_requires_both_files(self):
        result = subprocess.run([sys.executable, str(ROOT / "tools/check_upstream_parity.py"),
                                 "--upstream-script", "unused.cpp"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Supply both", result.stderr)


    def ledger_errors(self, entries, platforms=None, policy="cite evidence"):
        """Run just the verification rules over a fabricated inventory.

        The fabricated ledger has two platforms on purpose: SSHBoss ships on
        Linux alone, but the rule under test is the general one - an entry
        called verified has to cite every platform the ledger names - and a
        single-platform fixture could not tell that rule apart from 'cite
        anything'.
        """
        if platforms is None:
            platforms = {
                "linux": {"how": "make check", "date": "2026-10-14",
                          "suites": {"unit": "the C++ checks",
                                     "manual": "by hand, with the commands"}},
                "bsd": {"how": "ctest", "date": "2026-10-14",
                        "suites": {"unit": "the C++ checks"}},
            }
        errors = []
        check_verification({"verification": {"policy": policy,
                                             "platforms": platforms}},
                           entries, errors)
        return errors

    def test_verified_needs_evidence_from_every_platform(self):
        entry = {"name": "get", "status": "verified", "notes": "works"}
        self.assertTrue(any("cites no evidence" in e for e in
                            self.ledger_errors([entry])))
        entry["verified_on"] = {"linux": ["unit"]}
        errors = self.ledger_errors([entry])
        self.assertTrue(any("without evidence from: bsd" in e for e in errors))
        entry["verified_on"]["bsd"] = ["unit"]
        self.assertEqual(self.ledger_errors([entry]), [])

    def test_cited_suites_have_to_exist(self):
        """'manual' evidence exists on Linux only, so citing it for the second
        platform of the fabricated ledger is a claim nobody can reproduce."""
        entry = {"name": "put", "status": "partial", "notes": "works",
                 "verified_on": {"linux": ["unit"], "bsd": ["manual"]}}
        errors = self.ledger_errors([entry])
        self.assertTrue(any("'bsd' has no suite 'manual'" in e for e in errors))

        entry["verified_on"] = {"linux": ["unit"], "bsd": []}
        self.assertTrue(any("names no suite" in e for e in self.ledger_errors([entry])))
        entry["verified_on"] = {"linux": ["unit"], "beos": ["unit"]}
        self.assertTrue(any("unknown platform" in e for e in self.ledger_errors([entry])))

    def test_an_evidence_ledger_has_to_be_readable(self):
        """A platform that does not say how it produces evidence cannot be
        cited, so the record itself is checked."""
        errors = self.ledger_errors([], platforms={
            "linux": {"how": "", "date": "14/10/2026", "suites": {}}})
        self.assertTrue(any("'linux' has no 'how'" in e for e in errors), errors)
        self.assertTrue(any("is not YYYY-MM-DD" in e for e in errors), errors)
        self.assertTrue(any("lists no test suites" in e for e in errors), errors)

        errors = self.ledger_errors([], platforms={
            "linux": {"how": "make check", "date": "2026-10-14",
                      "suites": {"unit": ""}}})
        self.assertTrue(any("is not described" in e for e in errors), errors)

        self.assertTrue(any("'verification.policy' is empty" in e for e in
                            self.ledger_errors([], policy="")),
                        "a ledger with no policy is not a rule")
        self.assertTrue(any("no 'verification' block" in e for e in
                            self.ledger_errors_no_block()),
                        "a missing ledger has to be an error, not a pass")

    def ledger_errors_no_block(self):
        errors = []
        check_verification({}, [{"name": "get", "status": "verified",
                                 "notes": "works"}], errors)
        return errors

    def test_verified_cannot_cite_a_suite_that_does_not_run_there(self):
        """A suite flagged not runnable executes no case on that platform, so a
        verified entry may not cite it there. A partial entry may: that is how
        the ledger records which cases would cover it once the suite runs."""
        platforms = {
            "linux": {"how": "make check", "date": "2026-10-14",
                      "suites": {"unit": "the C++ checks"},
                      "not_runnable": {"unit": "no build target"}},
            "bsd": {"how": "ctest", "date": "2026-10-14",
                    "suites": {"unit": "the C++ checks"}},
        }
        verified = {"name": "get", "status": "verified", "notes": "works",
                    "verified_on": {"linux": ["unit"], "bsd": ["unit"]}}
        errors = self.ledger_errors([verified], platforms=platforms)
        self.assertTrue(any("'linux' suite 'unit'" in error and
                            "does not run" in error for error in errors),
                        errors)
        partial = dict(verified, status="partial")
        self.assertEqual(self.ledger_errors([partial], platforms=platforms), [])

    def test_not_runnable_flags_have_to_point_at_listed_suites(self):
        errors = self.ledger_errors(
            [], platforms={"linux": {"how": "make check", "date": "2026-10-14",
                                     "suites": {"unit": "the C++ checks"},
                                     "not_runnable": {"ghost": "no such suite",
                                                      "unit": ""}}})
        self.assertTrue(any("flags an unlisted suite" in error for error in errors),
                        errors)
        self.assertTrue(any("without a reason" in error for error in errors),
                        errors)

    def test_every_platform_citation_names_a_checked_suite(self):
        """Windows and Android are validated against the named cases the same
        way Linux is: a platform may cite a subset, but never a suite the row
        never names, and a named suite has to be cited somewhere."""
        base = {"id": "sftp.example", "area": "SFTP", "status": "verified",
                "notes": "A narrowly checked behavior",
                "source": ["crates/sshboss-proto/src/sftp.rs"],
                "checks": {"live-sftp": ["test_open_with_a_wrong_password_is_refused"]},
                "verified_on": {"linux": ["live-sftp"]}}
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}],
                            "capabilities": [base]}, errors)
        self.assertEqual(errors, [])
        row = dict(base, verified_on={"linux": ["live-sftp"],
                                      "windows": ["live-sftp", "unit"]})
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}],
                            "capabilities": [row]}, errors)
        self.assertTrue(any("verified_on.windows names suites without named "
                            "cases" in error for error in errors), errors)
        row = dict(
            base,
            checks={"live-sftp": ["test_open_with_a_wrong_password_is_refused"],
                    "unit": ["TestScpHeaderNamesCannotTraverse"]},
            verified_on={"linux": ["live-sftp", "unit"],
                         "windows": ["live-sftp"]})
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}],
                            "capabilities": [row]}, errors)
        self.assertEqual(errors, [])
        row = dict(row, verified_on={"linux": ["live-sftp"],
                                     "windows": ["live-sftp"]})
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}],
                            "capabilities": [row]}, errors)
        self.assertTrue(any("cited by no platform" in error for error in errors),
                        errors)

    def test_capability_matrix_cannot_lose_areas_or_invent_evidence(self):
        valid = {"id": "sftp.example", "area": "SFTP", "status": "verified",
                 "notes": "A narrowly checked behavior", "source": ["crates/sshboss-proto/src/sftp.rs"],
                 "checks": {"live-sftp": ["test_open_with_a_wrong_password_is_refused"]},
                 "verified_on": {"linux": ["live-sftp"]}}
        inventory = {"features": [{"name": "SFTP"}],
                     "capabilities": [valid]}
        errors = []
        self.assertEqual(check_capabilities(inventory, errors), [valid])
        self.assertEqual(errors, [])
        for changes, expected in (
                ({"id": "oops"}, "Invalid capability id"),
                ({"area": "made-up"}, "unknown feature area"),
                ({"source": ["../../etc/passwd"]}, "implementation source does not exist"),
                ({"checks": {"live-sftp": ["test_a_made_up_test"]}},
                 "has no test case"),
                ({"checks": {"script": ["test_batch_modes"]}},
                 "names suites without named cases"),
                ({"checks": {}}, "verified without a test case"),
                ({"status": "partial", "checks": {}, "verified_on": {}},
                 "needs a concrete gap"),
                ({"status": "missing", "gap": "implement this"},
                 "missing yet names an implementation")):
            with self.subTest(changes=changes):
                row = dict(valid, **changes)
                errors = []
                check_capabilities({"features": [{"name": "SFTP"}],
                                    "capabilities": [row]}, errors)
                self.assertIn(expected, " | ".join(errors))
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}, {"name": "SCP"}],
                            "capabilities": [valid, dict(valid)]}, errors)
        self.assertTrue(any("Duplicate capability id" in error for error in errors))
        self.assertTrue(any("Feature area has no capability rows: SCP" in error
                            for error in errors))
        errors = []
        check_capabilities({"features": [{"name": "SFTP"}]}, errors)
        self.assertIn("Inventory has no capability matrix", errors)

    def test_pinned_gaps_cannot_be_deleted_to_fake_full_parity(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        for capability in ("dav.locks", "gui.local-to-local", "sessions.workspaces"):
            with self.subTest(capability=capability):
                candidate = copy.deepcopy(inventory)
                candidate["capabilities"] = [row for row in candidate["capabilities"]
                                             if row["id"] != capability]
                errors = []
                check_capabilities(candidate, errors)
                self.assertIn("Pinned upstream gap was dropped from the inventory: " + capability,
                              errors)

    def test_baseline_review_is_recorded_with_evidence(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        upstream = inventory["upstream"]
        self.assertEqual(upstream["commit"],
                         upstream["latest_command_review"]["commit"])
        review = upstream["behavioral_drift_review"]
        self.assertGreater(review["compared_commits"], 0)
        self.assertTrue(review["relevant_changes"])
        evidence = set()
        for row in inventory["capabilities"]:
            for suite, cases in row.get("checks", {}).items():
                evidence.update("%s: %s" % (suite, case) for case in cases)
        for change in review["relevant_changes"]:
            self.assertRegex(change["commit"], r"^[0-9a-f]{40}$")
            self.assertTrue(change["evidence"])
            self.assertTrue(change["sshboss"])
            for item in change["evidence"]:
                self.assertIn(item, evidence)

    def test_pinned_gap_guard_survives_a_baseline_update(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        inventory["upstream"]["commit"] = "f" * 40
        candidate = copy.deepcopy(inventory)
        candidate["capabilities"] = [row for row in candidate["capabilities"]
                                     if row["id"] != "dav.locks"]
        errors = []
        check_capabilities(candidate, errors)
        self.assertIn("Pinned upstream gap was dropped from the inventory: dav.locks",
                      errors)

    def test_every_dispatcher_name_is_in_exactly_one_group(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        dispatched = checker.command_table((ROOT / "crates/sshboss-engine/src/script.rs").read_text(encoding='utf-8'))
        errors = []
        checker.check_command_coverage(inventory, dispatched, errors)
        self.assertEqual(errors, [])
        for change, expected in [
                (lambda j: j['sshboss_additions'][0]['commands'].append('open'), 'multiple ledger groups'),
                (lambda j: j['sshboss_additions'][0]['commands'].append('imaginary'), 'no dispatcher'),
                (lambda j: j['sshboss_additions'].pop(), 'absent from inventory'),
                (lambda j: j['sshboss_additions'][0].pop('commands'), 'explicit command names')]:
            candidate = copy.deepcopy(inventory)
            change(candidate)
            errors = []
            checker.check_command_coverage(candidate, dispatched, errors)
            self.assertIn(expected, ' | '.join(errors))

    def test_area_status_cannot_hide_known_gaps(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        errors = []
        checker.check_feature_rollups(inventory, errors)
        self.assertEqual(errors, [])
        next(f for f in inventory['features']
             if f['name'] == 'Security/authentication')['status'] = 'verified'
        checker.check_feature_rollups(inventory, errors)
        self.assertIn('verified area has tracked gaps', ' | '.join(errors))

    def test_every_gap_has_acceptance_criteria_and_appears_in_plan(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        plan = checker.plan_report(inventory)
        self.assertEqual((ROOT / 'docs/remaining-parity-plan.md').read_text(encoding='utf-8'), plan)
        for row in inventory['capabilities']:
            if row['status'] == 'verified':
                self.assertNotIn('## ' + row['id'] + '\n', plan)
            else:
                self.assertIn('## ' + row['id'] + '\n', plan)
                self.assertTrue(row['acceptance'])
                for value in (None, [], [' ']):
                    candidate = copy.deepcopy(inventory)
                    next(r for r in candidate['capabilities'] if r['id'] == row['id'])['acceptance'] = value
                    errors = []
                    check_capabilities(candidate, errors)
                    self.assertIn('needs acceptance criteria', ' | '.join(errors))

    def test_complete_report_contains_all_ledger_sections_and_source_links(self):
        inventory = json.loads((ROOT / 'docs/upstream-parity.json').read_text(encoding='utf-8'))
        report = matrix_report(inventory)
        for name in inventory['commands']:
            self.assertIn('| `' + name + '` |', report)
        for addition in inventory['sshboss_additions']:
            self.assertIn(addition['name'], report)
        for row in inventory['capabilities']:
            self.assertIn('| `' + row['id'] + '` |', report)
            for path in row.get('source', []):
                self.assertIn('(../' + path + ')', report)
        self.assertIn('UnitTest.cpp#L', report)
        self.assertIn('LiveSftpTest.py#L', report)
        self.assertIn('Evidence suite registry', report)

    def test_gap_plan_drift_fails_the_default_check(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            plan = pathlib.Path(tmp) / 'plan.md'
            plan.write_text('stale plan', encoding='utf-8')
            error_output = io.StringIO()
            with mock.patch.object(checker, 'PLAN_REPORT', plan), \
                 mock.patch.object(sys, 'argv', ['check_upstream_parity.py']), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(error_output):
                self.assertEqual(checker.main(), 1)
            self.assertIn('out of date', error_output.getvalue())

    def test_verified_rows_cite_only_suites_that_run_where_they_are_cited(self):
        """The B-suite triage guarantee: a verified row's citations are suites
        that execute on the citing platform, naming only checked cases."""
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        platforms = inventory["verification"]["platforms"]
        entries = (list(inventory["commands"].values()) + inventory["features"] +
                   inventory.get("sshboss_additions", []) +
                   inventory["capabilities"])
        for entry in entries:
            if entry["status"] != "verified":
                continue
            label = entry.get("name") or entry.get("id") or "?"
            for platform, cited in entry["verified_on"].items():
                flagged = platforms[platform].get("not_runnable", {})
                for suite in cited:
                    self.assertNotIn(
                        suite, flagged,
                        label + ": verified on " + platform + " via " + suite +
                        ", which does not run there")
            if "checks" in entry:
                checked = set(entry["checks"])
                for platform, cited in entry["verified_on"].items():
                    self.assertLessEqual(
                        set(cited), checked,
                        label + ": " + platform +
                        " cites suites with no named cases")

    def test_a_cited_case_must_be_a_test_and_not_merely_a_function(self):
        """A helper whose name reads like a case is not a case.

        gui.remote-delete cited `exercise_remote_delete` for a while. It takes
        arguments and returns a future - it is a helper called from
        live_webdav_gui_upload_download - but it matches a bare `fn` lookup, so
        the gate accepted it. The lookup now requires a test attribute.
        """
        import re
        source = ("#[cfg(target_os = \"linux\")]\n"
                  "#[tokio::test]\n"
                  "async fn real_case() { }\n"
                  "\n"
                  "async fn helper_taking_arguments(svc: &u8, id: u64) { }\n")

        def cited(name):
            return re.search(
                r"#\[(?:tokio::)?test[^\]]*\]"
                r"(?:\s*(?://[^\n]*|#\[[^\]]*\]))*"
                r"\s*(?:async\s+)?fn\s+" + re.escape(name) + r"\s*\(", source)

        self.assertIsNotNone(cited("real_case"), "a #[tokio::test] fn is a case")
        self.assertIsNone(cited("helper_taking_arguments"),
                          "a plain fn is not a case, however much it reads like one")

    def test_the_suite_registry_marks_what_does_not_run(self):
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        report = matrix_report(inventory)
        platforms = inventory["verification"]["platforms"]
        flagged = sum(len(record.get("not_runnable", {}))
                      for record in platforms.values())
        self.assertGreater(flagged, 0)
        self.assertEqual(report.count("Not runnable on"), flagged)
        # The suites the audit found unrunnable are flagged on every platform.
        # The Python GUI suites and `live-desktop` are absent: they drove the
        # retired HTTP host and its `sshboss_gui` shim, so they no longer exist
        # to be runnable or not.
        for suite in ("unit", "script", "live-sftp", "live-scp", "live-s3",
                      "live-dav", "live-curl", "live-tunnel"):
            for platform, record in platforms.items():
                self.assertIn(suite, record.get("not_runnable", {}),
                              suite + " reads as runnable on " + platform)

    def test_a_suite_that_runs_nowhere_can_only_be_a_pointer(self):
        """A citation is a claim that a suite ran somewhere.

        Eight registered suites are flagged not runnable on every platform the
        ledger ships on: the retired C++ and Python-CLI harnesses and the seven
        argv-driven `live-*` suites, which all need a `sshboss` binary this
        GUI-only distribution does not build. A row may still name their cases -
        that is how the ledger records what would cover it once a suite runs
        again - but its own text has to say the case never ran, because the
        generated plan prints the citation next to the notes and a reader cannot
        tell a pointer from evidence any other way.
        """
        import re
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        platforms = inventory["verification"]["platforms"]
        registered = set().union(*(set(record["suites"]) for record in platforms.values()))
        dead = {suite for suite in registered
                if all(suite in record.get("not_runnable", {}) or suite not in record["suites"]
                       for record in platforms.values())}
        self.assertEqual(sorted(dead), ["live-curl", "live-dav", "live-s3", "live-scp",
                                        "live-sftp", "live-tunnel", "script", "unit"])
        entries = (list(inventory["commands"].values()) + inventory["features"] +
                   inventory.get("sshboss_additions", []) + inventory["capabilities"])
        citing = 0
        for entry in entries:
            label = entry.get("name") or entry.get("id") or "?"
            cited = sorted(set(entry.get("checks", {})) & dead)
            if not cited:
                continue
            citing += 1
            self.assertTrue(
                re.search(r"pointer|not evidence|no runnable evidence|"
                          r"no platform has runnable evidence", str(entry.get("notes", ""))),
                label + " cites " + ", ".join(cited) + ", which run nowhere, "
                "without saying so in its own notes")
        # Five entries still cite one (nine before audit 376d5f5's O4 verified
        # the etag and lock additions, and seven before O12 replaced the two
        # live-dav preset pointers with engine-script); the floor leaves room
        # for the next verifications.
        self.assertGreaterEqual(citing, 5, "the retired suites stopped being cited at all")

    def test_the_kerberos_citation_points_at_a_step_the_job_really_runs(self):
        """A run number is not a citation, and the fixture that earned it exists.

        `security.gssapi-and-tunnels` used to record its live GSSAPI evidence as
        a GitHub Actions run number while citing three suites that run nowhere.
        The fixture behind that number is still in the tree and still runs -
        tools/live_kerberos_ci.sh builds a disposable loopback MIT realm and an
        OpenSSH server that accepts GSSAPI only, then runs the `#[ignore]`d case
        with --ignored - so it is a suite like any other, on Linux alone: the
        test file is `#![cfg(target_os = "linux")]` and no Windows or Android
        step builds the fixture.
        """
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        row = next(r for r in inventory["capabilities"]
                   if r["id"] == "security.gssapi-and-tunnels")
        self.assertEqual(row["checks"]["engine-kerberos"],
                         ["live_kerberos_authentication_and_delegation",
                          "live_kerberos_expired_ticket_and_cross_realm_trust"])
        self.assertIn("engine-kerberos", row["verified_on"]["linux"])
        platforms = inventory["verification"]["platforms"]
        for platform in ("windows", "android"):
            self.assertNotIn("engine-kerberos", row["verified_on"][platform])
            self.assertIn("engine-kerberos", platforms[platform]["not_runnable"],
                          platform + " compiles or skips the case, so say so")
        self.assertIn("live_kerberos_ci.sh", platforms["linux"]["how"])
        # The step is what makes the case evidence: without it the case is
        # #[ignore]d and every job skips it.
        workflow = (ROOT / ".github/workflows/debian-build.yml").read_text(encoding='utf-8')
        self.assertIn("tools/live_kerberos_ci.sh", workflow)
        script = (ROOT / "tools/live_kerberos_ci.sh").read_text(encoding='utf-8')
        self.assertIn("--ignored", script)
        self.assertIn("--test live_kerberos", script)

    def test_the_server_monitor_row_separates_the_fixture_from_the_server(self):
        """The monitor ships, so its row exists and its gap is the missing run.

        Nothing in the ledger tracked the multi-server monitor until chunk 9:
        the display, its four routes, the fixed read-only probe and the
        `monitor.json` the backup bundle carries all existed with no criterion
        anywhere, so no gap was tracked either. The row is partial because every
        polled host in the cited cases is a fixture, and Android runs no service
        suite at all, so the routes cannot be evidence there.
        """
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        monitor = rows["gui.server-monitor"]
        self.assertEqual(monitor["status"], "partial")
        self.assertEqual(monitor["area"], "GUI")
        self.assertIn("ui/src/components/monitor.ts", monitor["source"])
        self.assertIn("crates/sshboss-service/src/monitor.rs", monitor["source"])
        self.assertIn("ui-server-monitor", monitor["checks"])
        self.assertIn("service", monitor["checks"])
        for platform in ("linux", "windows"):
            self.assertIn("service", monitor["verified_on"][platform])
        self.assertNotIn("service", monitor["verified_on"]["android"],
                         "the `service` suite's own cases are the desktop hosts', "
                         "Linux-only ones included")
        self.assertIn("fixture", monitor["gap"])
        self.assertIn("real SSH server", " ".join(monitor["acceptance"]))

    def test_the_monitor_module_own_cases_are_registered_and_every_one_is_cited(self):
        """One crate, two suites: `service` maps to lib.rs and nothing else.

        The monitor's own module holds ten cases - the vendor parsers, the
        two-sample rules, the nonce that stops a polled host spoofing a builtin
        reading, the outage threshold and the probe's timeout - and until a second
        key existed for that file no row could cite any of them, so the row that
        tracks the monitor pointed at two dispatch cases in lib.rs and at the
        jsdom display instead. All three jobs run them: none carries a platform
        gate, Android's included, whose `cargo test -p sshboss-service --skip live_`
        executes them on the job's Linux host and so proves the code the APK
        carries rather than the runtime. The set is pinned complete because a
        partial citation is how a parser stops being anyone's evidence: an
        eleventh case has to be cited or deliberately left out, not overlooked.
        """
        module = (ROOT / "crates/sshboss-service/src/monitor.rs").read_text(encoding='utf-8')
        declared = re.findall(r"#\[test\]\s+fn (\w+)\(", module[module.index("#[cfg(test)]"):])
        self.assertEqual(len(declared), 10, "the module's case count changed")
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        monitor = rows["gui.server-monitor"]
        self.assertEqual(sorted(monitor["checks"]["service-monitor"]), sorted(declared),
                         "every case in the module is cited, or the omission is a decision")
        for platform in ("linux", "windows", "android"):
            self.assertIn("service-monitor", monitor["verified_on"][platform])
            verification = inventory["verification"]["platforms"][platform]
            self.assertIn("service-monitor", verification["suites"],
                          "a cited suite has to be described on the platform that cites it")
            self.assertIn("service-monitor", verification["how"],
                          "the how field names the step the citation points at")
            self.assertNotIn("service-monitor", verification["not_runnable"])
        # What the cases cannot supply stays in the gap: they parse recorded text.
        self.assertIn("fixture", monitor["gap"])
        self.assertEqual(monitor["status"], "partial")

    def test_the_queue_module_own_cases_are_cited_or_deliberately_left_out(self):
        """One crate, three suites: `service` maps to lib.rs and nothing else.

        Originally the queue module held twenty-one cases under nineteen names
        - two names carry a `cfg(not(windows))` and a `cfg(windows)` arm each, so
        every host runs one arm of its own - and until `service-queue` existed no
        row could cite any of them: four rows described the decisions in prose and
        a reader could not tell that evidence from a row that has none. Fifteen of
        the nineteen are cited now, by the rows whose stated claim each one
        carries: the 'only if newer' refusals and the ASCII upload site they
        guard, the local copy's own race, cancellation, tree-name and move-source
        decisions, the staging cleanup beside the granted-folder transfers, and
        the dropped XML-log record the service reports. All three jobs run them:
        no case is gated out of a job, the two cfg pairs are a `cfg(not(windows))`
        and a `cfg(windows)` arm of one name so each host runs its own, and the
        move-source case's symlink arm is `cfg(unix)` inside an otherwise ungated
        case, so Windows runs its two other arms. Android's run is its
        `cargo test -p sshboss-service --skip live_` on the job's Linux host, so it
        proves the code the APK carries rather than the runtime.

        Four are left out on purpose and pinned here, because an uncited case is
        only honest if the omission is a decision. Two are the sync planner's own
        reports - a failed sync's partial work and baseline-save errors, and an
        excluded item's baseline and kept parent directories - and the rows that
        state those claims cite the planner's suites; moving them onto
        `sync.exclusions-delete-guard`, whose claim is that a pruned subtree
        cannot be deleted, would attribute a different decision to that row. Two
        are the queue's server-side answers - the warning a cancelled task leaves
        about partial local work, and the unfinished-work listing that includes
        queued tasks and worker cleanup - while `gui.transfer-queue-controls`
        claims the rendered controls, so citing them there would say the page was
        exercised when it was not. A twentieth name has to be cited, or added to
        this list with its reason, not overlooked.

        Three later retry-eligibility cases (24 attributes / 22 names before
        the re-bind case) are also deliberately omitted: they check server
        predicate/snapshot consistency, not rendered GUI controls or actual
        runtime acceptance. The twenty-fifth, the reconnect's re-bind of every
        side of a tab's queued jobs (audit ed3ed0c, J2; 25 attributes / 23
        names), is cited by `transfer.desktop-queue`, whose claim is the
        queue's retry - so that row is the fifth resting on this module.
        """
        module = (ROOT / "crates/sshboss-service/src/queue.rs").read_text(encoding='utf-8')
        lines = module.split('\n')
        declared = []
        for index, line in enumerate(lines):
            if re.match(r"\s*#\[(?:tokio::)?test\b", line):
                for following in lines[index:index + 4]:
                    match = re.search(r"\bfn\s+(\w+)\s*\(", following)
                    if match:
                        declared.append(match.group(1))
                        break
        self.assertEqual(len(declared), 25, "the module's case count changed")
        names = sorted(set(declared))
        self.assertEqual(len(names), 23, "two names carry a Windows and a non-Windows arm each")

        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        entries = list(inventory["capabilities"]) + list(inventory["sshboss_additions"])
        cited = set()
        for entry in entries:
            cited.update((entry.get("checks") or {}).get("service-queue", []))
        left_out = {
            "sync_failure_reports_partial_work_and_baseline_save_errors",
            "filter_excluded_sync_items_preserves_baseline_and_kept_parent_dirs",
            "cancellation_preserves_error_and_warns_about_partial_local_work",
            "unfinished_work_includes_queued_tasks_and_worker_cleanup",
            # Retry API/snapshot state only, not rendered queue controls or
            # runtime evidence. Do not cite the GUI row just to absorb names.
            "retry_requires_failed_or_cancelled_status_and_untouched_cleanup",
            "owned_staging_must_still_exist_and_cleanup_cannot_be_reversed",
            "queue_snapshot_reports_the_same_lifecycle_eligibility",
        }
        self.assertEqual(sorted(left_out & cited), [], "a case is cited or left out, not both")
        self.assertEqual(names, sorted(cited | left_out),
                         "every case in the module is cited, or the omission is a decision")

        for platform in ("linux", "windows", "android"):
            verification = inventory["verification"]["platforms"][platform]
            self.assertIn("service-queue", verification["suites"],
                          "a cited suite has to be described on the platform that cites it")
            self.assertIn("service-queue", verification["how"],
                          "the how field names the step the citation points at")
            self.assertNotIn("service-queue", verification["not_runnable"],
                             "these cases run in every job, so the suite is evidence and not a pointer")
        citing = [entry for entry in entries if "service-queue" in (entry.get("checks") or {})]
        self.assertEqual(len(citing), 5, "five rows rest a claim on this module")
        for entry in citing:
            key = entry.get("id") or entry.get("name")
            for platform, suites in entry["verified_on"].items():
                self.assertIn("service-queue", suites,
                              f"{key} cites the module but records no run on {platform}")

    def test_the_android_share_phases_are_cases_the_ledger_can_cite(self):
        """A phase that is only a string in a dispatch has nothing to point at.

        `platform.android-share` carried a gap saying its two emulator phases were
        inline blocks rather than named verify cases, so the ledger could not cite
        them: the checker finds an emulator case by `async function <name>(`, and an
        inline `if (phase === 'share-fail')` block has no name to cite. Both phases
        now dispatch to one, and the row cites both on Android alone, because the
        emulator smoke runs in no other job. What they prove stays narrow - one
        ACTION_SEND that `am start` delivered with a real provider URI, a manifest
        publication blocked and then retried rather than forgotten, and the same
        offer still pending with its document readable after a force-stop - and the
        gap still says a multiple-document share is never exercised, since `am
        start` builds neither the parcelable ArrayList nor ClipData.
        """
        smoke = (ROOT / "tools/android_emulator_smoke.mjs").read_text(encoding='utf-8')
        for case in ("verifyAndroidFailedShareRetained", "verifyAndroidIncomingShareIntent"):
            self.assertRegex(smoke, r"async function %s\(" % case,
                             "the checker can only cite a named function")
        self.assertIn("'share-fail') return await verifyAndroidFailedShareRetained();", smoke)
        self.assertIn("'share-intent') return await verifyAndroidIncomingShareIntent();", smoke)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        share = rows["platform.android-share"]
        self.assertEqual(share["checks"]["android-emulator"],
                         ["verifyAndroidFailedShareRetained", "verifyAndroidIncomingShareIntent"])
        self.assertIn("android-emulator", share["verified_on"]["android"])
        for platform in ("linux", "windows"):
            self.assertNotIn("android-emulator", share["verified_on"][platform],
                             "the emulator smoke runs only in the Android job")
        self.assertNotIn("inline blocks rather than named verify cases", share["gap"])
        self.assertIn("ACTION_SEND_MULTIPLE", share["gap"])
        self.assertIn("ACTION_SEND_MULTIPLE", share["acceptance"][0],
                      "what remains is the multiple-document share, not the naming")
        self.assertNotIn("named verify cases", share["acceptance"][0])

    def test_the_interrupted_restore_recovery_the_emulator_runs_is_cited(self):
        """The row said interrupted recovery was unverified while a job ran it.

        `backup.full-export-import`'s gap listed "recovery from a valid interrupted
        transaction" beside cross-device portability as unverified, but the smoke
        force-stops the application mid-import and restarts it into a pending
        journal, and the phase that meets it asserts configuration gated, a wrong
        password refused and the original site set restored. It asserted that as an
        inline block, so no row could name it. Run 46373659761 is a green Android
        job whose watcher, fixture and restore journal are byte-identical to
        fe75acd's and whose only harness difference is a log annotation, and its
        step interrupts both restores twice - so the full transaction's recovery has
        been observed, just not in a run of the current workflow, and the gap now
        says which of the two that is instead of claiming neither happened.

        Master run 47552612091 on `287704f` - the last commit whose Android job
        loaded before audit 80f5367 - then ran the step green with both
        `interrupt_and_recover` calls in the harness, so the current-workflow run
        the gap asked for exists and is named beside the earlier one.
        """
        smoke = (ROOT / "tools/android_emulator_smoke.mjs").read_text(encoding='utf-8')
        self.assertRegex(smoke, r"async function verifyAndroidInterruptedImportRecovered\(")
        self.assertIn("'interruption-recover') return await verifyAndroidInterruptedImportRecovered();", smoke)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        backup = rows["backup.full-export-import"]
        self.assertIn("verifyAndroidInterruptedImportRecovered", backup["checks"]["android-emulator"])
        self.assertIn("android-emulator", backup["verified_on"]["android"])
        self.assertNotIn("recovery from a valid interrupted transaction", backup["gap"])
        self.assertIn("46373659761", backup["gap"],
                      "the run the full transaction's recovery was first observed in is named")
        self.assertIn("47552612091", backup["gap"],
                      "the current-workflow run that drove both interrupted restores is named")
        self.assertIn("green run of the Android job", backup["acceptance"][1])
        self.assertIn("47552612091", backup["acceptance"][1])
        description = inventory["verification"]["platforms"]["android"]["suites"]["android-emulator"]
        self.assertIn("mid-restore", description,
                      "the suite description has to say the smoke interrupts restores")

    def test_the_site_manager_phase_drives_filter_sort_and_openssh_import(self):
        """The row's remaining emulator behaviours are in the named phases.

        `sessions.site-manager` asked for the packaged smoke to drive site
        import and export and the list's filter and sort (audit 80f5367, F4).
        The phase that already drove rename, connection and deletion now
        drives the filter and sort through the page's own `renderSites()` and
        an OpenSSH-config import scanned first and committed under that
        scan's fingerprint. The key/session export and import live in their
        own phase, `backup-roundtrip`: the import is a restore-class route
        that refuses with 409 while a remote tab is connected, and the
        initial phase keeps remote tabs open - its first emulator run
        (master run 47619120453) returned exactly that 409. Pinned here
        because the phases run only in master's Android job.
        """
        smoke = (ROOT / "tools/android_emulator_smoke.mjs").read_text(encoding='utf-8')
        phase = smoke[smoke.index('async function verifyAndroidSiteManager()'):smoke.index('await verifyAndroidSiteManager();')]
        for needle in ["await loadSessions();", "renderSites();", "getElementById('siteSearchInput')",
                       "getElementById('siteSortSelect')", "sortBox.value = 'recent'", "filterBox.value = 'teamwork'",
                       "'No matching sessions.'", "scan_only: true", "fingerprint: record.fingerprint",
                       "names: ['imported-alpha', 'imported-beta']", "error.status === 409"]:
            self.assertIn(needle, phase, needle)
        # The restore-class routes stay out of the initial phase, where a
        # remote tab is connected by the time the site manager runs.
        self.assertNotIn("'/api/vault/import'", phase, 'the key/session import is a restore-class route')
        self.assertNotIn("'/api/vault/export'", phase, 'the export travels with its import')
        self.assertIn("siteFilterSort: true, siteImport: true", smoke, 'the summary names both behaviours')
        roundtrip = smoke[smoke.index('async function verifyAndroidKeySessionRoundTrip()'):]
        roundtrip = roundtrip[:roundtrip.index('\n  }\n')]
        for needle in ["vault !== 'locked'", "'/api/vault/export'", "'/api/vault/import'", "plain_text: false",
                       "error.status === 400", "'/api/tabs/open'", "error.status === 409", "'/api/tabs/close'",
                       "restored.imported !== 2", "restoredAlpha.port) !== 2222", "restoredBeta.port) !== 22",
                       "importRefusedWhileConnected: true"]:
            self.assertIn(needle, roundtrip, needle)
        # No backup bytes in a failure message: the export reply is reduced to
        # its keys before it is ever printed.
        self.assertNotIn('JSON.stringify(exported)', roundtrip)
        self.assertIn("=== 'backup-roundtrip') return await verifyAndroidKeySessionRoundTrip();", smoke, 'the phase is dispatched')
        self.assertIn("['backup-restore', 'backup-roundtrip', 'portable-export'", smoke, 'the phase gets the long evaluation timeout')
        self.assertIn("'backup-roundtrip'", smoke.splitlines()[16], 'the phase is in the accepted list')
        harness = (ROOT / "tools/android_emulator_smoke.sh").read_text(encoding='utf-8')
        self.assertIn("restart_and_run backup-roundtrip", harness, 'the backup path runs it in a restarted process')
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        row = next(r for r in inventory["capabilities"] if r["id"] == "sessions.site-manager")
        self.assertIn("verifyAndroidSiteManager", row["checks"]["android-emulator"])
        self.assertIn("verifyAndroidKeySessionRoundTrip", row["checks"]["android-emulator"])
        self.assertIn("filter and sort", row["gap"])
        self.assertIn("47619120453", row["gap"], 'the row names the run that refused the first placement')
        self.assertIn("F4", row["acceptance"][0])

    def test_the_windows_and_android_tree_audits_the_gui_api_token_row_names_exist(self):
        """The row says what runs on each platform; the scripts say the same.

        The `security.gui-api-token` row claimed nothing audited the Windows
        or Android process tree, while `check_windows_native_listeners.ps1`
        walked the GUI tree on every master push and the Android UID
        attribution covers every child by construction (audit 8d1cbc6, G2).
        Pinned: the Windows walk and its loopback refusal, the three call
        sites, the Android tool naming the processes that hold the UID, and
        the row naming both with the run.
        """
        windows = (ROOT / "tools/check_windows_native_listeners.ps1").read_text(encoding='utf-8')
        for needle in ["Win32_Process -Filter", "Get-NetTCPConnection -State Listen -OwningProcess",
                       "Listen -OwningProcess $treePid", "-notin @('127.0.0.1', '::1')", "listens on a routable address",
                       "Send-UnauthenticatedProbe", "ACTIVATE $wrong"]:
            self.assertIn(needle, windows, needle)
        # The checks live in one function that the audit and its self-test
        # both call (audit ed3ed0c, J1): the listener query appears exactly
        # twice - the GUI's own listener and the tree walk - and never in a
        # second copy of the checks. The self-test spawns stand-ins, binds
        # 0.0.0.0 for the tree-walk refusal, and the Windows job runs it as
        # its own step before the smoke's three call sites.
        self.assertEqual(windows.count("Get-NetTCPConnection -State Listen -OwningProcess"), 2, 'one copy of the checks')
        for needle in ["[switch]$SelfTest", "function Assert-GuiListeners", "function Invoke-SelfTest",
                       "[System.Net.IPAddress]::Any", "S-1-3-4", "Activation record inherits its DACL",
                       "Unauthenticated request received a reply: HTTP/1.1 200 OK*"]:
            self.assertIn(needle, windows, needle)
        smoke = (ROOT / "tools/windows_container_gui_smoke.ps1").read_text(encoding='utf-8')
        self.assertGreaterEqual(smoke.count("check_windows_native_listeners.ps1"), 3, 'the vault smoke audits the tree at three points')
        android = (ROOT / "tools/check_android_listeners.py").read_text(encoding='utf-8')
        for needle in ["def processes_with_uid", "'ps', '-A', '-o', 'PID,UID,NAME'", "held by {len(tree)} process(es)",
                       "no process on the device holds uid"]:
            self.assertIn(needle, android, needle)
        workflow = (ROOT / ".github/workflows/windows-build.yml").read_text(encoding='utf-8')
        self.assertIn("windows_container_gui_smoke.ps1", workflow, 'the Windows job runs the vault smoke')
        self.assertIn("check_windows_native_listeners.ps1 -SelfTest", workflow, 'the Windows job self-tests the audit')
        self.assertLess(workflow.index("check_windows_native_listeners.ps1 -SelfTest"), workflow.index("run: ./tools/windows_container_gui_smoke.ps1"),
                        'the self-test runs before the smoke calls the audit')
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        row = next(r for r in inventory["capabilities"] if r["id"] == "security.gui-api-token")
        self.assertIn("check_windows_native_listeners.ps1", row["gap"])
        self.assertIn("47619120481", row["gap"])
        self.assertIn("by construction", row["gap"])
        self.assertIn("windows-native-listeners", row["checks"])
        self.assertIn("windows-native-listeners", row["verified_on"]["windows"])
        self.assertIn("android-listeners", row["checks"])
        self.assertIn("android-listeners", row["verified_on"]["android"])
        # Every refusal the audit can reach is one of its cases, and every case
        # is the start of a refusal (after any interpolated value). The audit is
        # the one function the self-test also calls; the self-test's own
        # refusals - a stand-in that did not start, an outcome that did not
        # match - are not the product's and only the last of them is cited.
        audit = windows[windows.index("function Send-UnauthenticatedProbe"):windows.index("$StandInScript = @'")]
        throws = re.findall(r'throw ["\']([^"\']+)', audit)
        cases = [case for case in row["checks"]["windows-native-listeners"] if case != "Self-test: expected"]
        self.assertEqual(len(cases), len(throws), 'the row names exactly the audit\'s refusals')
        for case in cases:
            self.assertTrue(any(case in message for message in throws), f'no refusal carries "{case}"')
        self.assertIn("Self-test: expected", row["checks"]["windows-native-listeners"], "the self-test's own refusal is cited")
        self.assertIn('throw "Self-test: expected', windows)
        self.assertEqual(set(row["checks"]["android-listeners"]),
                         set(re.findall(r'def (test_[a-z_]+)\(', (ROOT / "tools/tests/test_android_listeners.py").read_text(encoding='utf-8'))),
                         'the row names every case of the Android tool')
        self.assertNotIn("still unaudited", row["gap"])
        self.assertNotIn("nothing audits Windows", row["gap"])

    def test_live_webdav_on_windows_the_watch_window_and_the_s3_drop_case_are_pinned(self):
        """Audit 23b3acc, K1-K3: what each runner now carries.

        K2: the three self-contained live WebDAV cases are portable - no
        Linux-only cfg, the fixture spawned through the shared `python3()` -
        and the Windows job's Rust step sets the gate that runs them; the GUI
        upload/download case keeps its Unix symlink arm and stays Linux-only.
        K3: the Windows listener audit samples its tree walk on a `-Watch`
        window with the one copy of its checks, the smoke's three call sites
        pass the window, and the self-test's late child is gated on a go-file
        so one call passes it and the window refuses it. K1: the S3 fixture
        has the delete hook and the ledger names the real-server drop case.
        Pinned: the cases' attributes, the helper, the workflow gate, the
        script's window, the smoke's call sites, and the rows saying so.
        """
        lib = (ROOT / "crates/sshboss-service/src/lib.rs").read_text(encoding="utf-8")
        # Every test-module function the three cases reach, directly or
        # through another helper, must be free of a target-os cfg: the first
        # Windows compile of this found the cross-server case calling a helper
        # that had kept its own (run 47738660683, E0425), which the Linux
        # lane could not see.
        definitions = {}
        for match in re.finditer(r'(?m)^((?:    #\[[^\n]*\]\n)*)    (?:async )?fn ([a-z_0-9]+)\(', lib[lib.index("\nmod tests {"):]):
            definitions[match.group(2)] = match.group(1)
        self.assertIn("python3", definitions)
        reached, pending = set(), ["live_webdav_cross_server_trees", "live_webdav_sync_encoding_and_interrupted_delete",
                                   "live_webdav_queued_delete_retries_on_the_same_session"]
        while pending:
            name = pending.pop()
            if name in reached or name not in definitions:
                continue
            reached.add(name)
            self.assertNotIn("cfg(", definitions[name], name + " is reachable from a portable case and must not carry a cfg")
            start = lib.index("fn " + name + "(")
            body = lib[start:lib.index("\n    }\n", start)]
            self.assertNotIn('Command::new("/usr/bin/python3")', body, name + " must spawn its fixture through python3()")
            pending.extend(set(re.findall(r'\b([a-z_0-9]+)\(', body)))
        self.assertIn("exercise_cross_move_destination", reached)
        self.assertEqual(lib.count("Command::new(python3())"), 6, "the three cases, their helper and the two proxy cases spawn through python3() (O5)")
        attributes = re.compile(r'((?:#\[[^\n]*\]\s*)+)async fn ')
        for name, gate in [("live_webdav_gui_upload_download", None),
                           ("live_s3_queued_delete_retries_on_the_same_session", 'std::env::var_os("SSHBOSS_LIVE_S3").is_none()')]:
            head = attributes.search(lib[:lib.index("async fn " + name + "(")][-400:] + "async fn ")
            self.assertIsNotNone(head, name)
            self.assertIn('cfg(target_os = "linux")', head.group(1), name + " stays Linux-only")
            if gate:
                self.assertIn(gate, lib[lib.index("async fn " + name + "("):][:400], name + " is gated")
        workflow = (ROOT / ".github/workflows/windows-build.yml").read_text(encoding="utf-8")
        rust_step = workflow[workflow.index("name: Run the Rust workspace unit tests"):workflow.index("name: Run the Python harness suite")]
        self.assertIn('SSHBOSS_LIVE_WEBDAV: "1"', rust_step, "the Windows Rust step gates the live WebDAV cases in")
        audit = (ROOT / "tools/check_windows_native_listeners.ps1").read_text(encoding="utf-8")
        for needle in ["[double]$Watch = 0", "function Get-ProcessTree", "Start-Sleep -Milliseconds 250",
                       "over $samples sample(s)", "[switch]$LateChild", "[switch]$LateStart",
                       "-Watch 8", "late.port.go", "Assert-GuiListeners -ProcessId $ProcessId -ConfigDir $ConfigDir -Watch $Watch"]:
            self.assertIn(needle, audit, needle)
        self.assertEqual(audit.count("Get-NetTCPConnection -State Listen -OwningProcess"), 2,
                         "one copy of the checks, inside the sampling loop")
        smoke = (ROOT / "tools/windows_container_gui_smoke.ps1").read_text(encoding="utf-8")
        self.assertEqual(smoke.count("-ConfigDir $configDir -Watch 3"), 3, "the three call sites pass the window")
        self.assertIn("SSHBOSS_TEST_DROP_DELETE", (ROOT / "source/linux/tests/TestS3Server.py").read_text(encoding="utf-8"))
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        for row_id in ("sync.one-way", "editing.non-utf8-encodings"):
            self.assertIn("SSHBOSS_LIVE_WEBDAV=1", rows[row_id]["gap"], row_id)
            self.assertIn("23b3acc", rows[row_id]["gap"], row_id)
            self.assertIn("live_webdav_sync_encoding_and_interrupted_delete", rows[row_id]["checks"]["service"], row_id)
            self.assertIn("service", rows[row_id]["verified_on"]["windows"], row_id)
        row = rows["security.gui-api-token"]
        for needle in ["-Watch", "go-file", "23b3acc", "47619120481"]:
            self.assertIn(needle, row["gap"], needle)
        row = rows["gui.remote-delete"]
        self.assertIn("live_s3_queued_delete_retries_on_the_same_session", row["checks"]["service"])
        self.assertIn("23b3acc", row["gap"])

    def test_an_emulator_phase_no_row_can_cite_is_declared_a_fixture(self):
        """The inline-phase blind spot is pinned shut rather than fixed one at a time.

        Two phases were uncitable for no reason but their shape: a block under
        `if (phase === 'share-fail')` has no name for the checker's `async function`
        pattern to find, so a real SEND intent, a blocked manifest retry and an
        interrupted-restore recovery all ran in every Android job and evidenced
        nothing. Naming them is the fix, but nothing then stops the next phase being
        added inline, so the phases that stay inline are listed here with the reason
        each is not a case: a fixture that stages state, or a phase whose own throw
        is the point because the harness kills the process around it.
        """
        text = (ROOT / "tools/android_emulator_smoke.mjs").read_text(encoding='utf-8')
        declared = re.search(r"assert\.ok\(\[(.*?)\]\.includes\(phase\)", text, re.S).group(1)
        phases = re.findall(r"'([a-z0-9-]+)'", declared)
        self.assertGreater(len(phases), 20, "the phase list changed shape")
        fixtures = {
            "initial": "the fall-through path: capability registration and the navigation guard",
            "backup-setup": "a fixture: it creates the vault and site later phases interrupt",
            "interruption-export": "a fixture: it stages the two bundles the import phases restore",
            "interruption-import": "its own throw is the point: the harness force-stops it mid-import",
            "full-interruption-import": "its own throw is the point: the harness force-stops it mid-import",
        }
        dispatch = "\n".join(line for line in text.splitlines() if "return await verify" in line)
        for phase in phases:
            if phase in fixtures:
                self.assertNotIn("'%s'" % phase, dispatch,
                                 "%s is declared a fixture but is dispatched to a case" % phase)
                continue
            if phase.startswith("bio-"):
                self.assertIn(".startsWith('bio-')", dispatch)
                continue
            self.assertIn("'%s'" % phase, dispatch,
                          "phase %s is an inline block, so no row can cite it" % phase)

    def test_the_rows_chunk_9_left_open_name_the_surface_they_ran_on(self):
        """Chunk 9's Done-when is a sentence each row has to be able to answer.

        "Each row names what ran, on which desktop or compositor, and what
        remains device-only" is prose, so it is easy to lose: these five rows
        cited evidence without ever saying whether a window manager, a
        compositor or a desktop session was involved. The fragments below are
        the answers, pinned so a later edit cannot quietly drop them.
        """
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        rows = {row["id"]: row for row in inventory["capabilities"]}
        surfaces = {
            "desktop.wayland-session": ("Chunk 9 names the two Linux surfaces",
                                        "headless-backend.so", "openbox", "device-only"),
            "desktop.scheme-handlers": ("xvfb-run -a", "openbox",
                                        "_NET_SUPPORTED", "device-only"),
            "gui.native-path-drop": ("Chunk 9 added no drop on any desktop surface",
                                     "/proc/<pid>/exe", "device-only"),
            "platform.terminal-and-console": ("None of this ran inside a desktop session",
                                              "synthetic frames", "device-only"),
            "platform.linux-file-events": ("What ran, and where:", "inotify",
                                           "watch budget", "device-only"),
            "platform.posix-runtime-services": ("as a pointer, not as evidence",
                                                "no compositor involved", "device-only"),
        }
        for row_id, fragments in surfaces.items():
            notes = rows[row_id]["notes"]
            for fragment in fragments:
                self.assertIn(fragment, notes, row_id + " no longer says " + fragment)

    def test_the_real_ledger_is_consistent(self):
        """The shipped inventory has to satisfy its own rules, and the evidence
        it claims has to be evidence the platform it ships on produces."""
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding='utf-8'))
        errors = []
        capabilities = check_capabilities(inventory, errors)
        entries = (list(inventory["commands"].values()) + inventory["features"] +
                   inventory.get("sshboss_additions", []) + capabilities)
        check_verification(inventory, entries, errors)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(len(capabilities), 80)
        self.assertEqual((ROOT / "docs/linux-feature-inventory.md").read_text(encoding='utf-8'),
                         matrix_report(inventory))
        # SSHBoss ships on Linux, Windows, and Android via Rust+Tauri: the
        # ledger names exactly those platforms, so no entry can cite evidence
        # from a host this client is not built for.
        platforms = inventory["verification"]["platforms"]
        self.assertEqual(sorted(platforms), ["android", "linux", "windows"])
        cited = [e for e in entries if e.get("verified_on")]
        self.assertTrue(cited, "no entry records any evidence at all")
        for entry in cited:
            self.assertTrue(set(entry["verified_on"]).issubset(set(platforms)),
                             str(entry.get("name")) + ": cites a platform the "
                             "ledger does not ship on")
        # Promotion is allowed only when every aspect of the claim is
        # accounted for: the platform the ledger ships on contributes at
        # least one suite that actually ran the behaviours the notes
        # describe, the notes say which suites those are, and no aspect
        # of the entry is still listed as missing inside the claim.
        verified = [e for e in entries if e["status"] == "verified"]
        for entry in verified:
            label = entry.get("name") or entry.get("id") or "?"
            cited = entry.get("verified_on")
            self.assertTrue(cited, label + ": verified with no evidence at all")
            self.assertEqual(sorted(cited), sorted(platforms),
                             label + ": a platform the ledger ships on has "
                             "no evidence for this entry")
            for platform, suites in cited.items():
                self.assertTrue(suites,
                                label + ": " + platform + " cites no suite")
            if entry in capabilities:
                # Unlike the broad ledger, these rows cite the exact cases;
                # a suite name alone is no longer enough for 'verified'.
                self.assertTrue(entry["checks"], label + ": no test cases")
                self.assertNotIn("gap", entry, label + ": still has a gap")
            else:
                self.assertRegex(
                    entry["notes"], r"(?i)covered by|covered on",
                    label + ": the notes never say which evidence covers which "
                    "behaviour")
                self.assertNotIn(
                    "Missing:", entry["notes"],
                    label + ": a verified claim still lists a missing aspect")


class SuiteRegistryTest(unittest.TestCase):
    """A suite key is a promise that a file can be run.

    Two keys used to name `automation/test_psmodule.py` and
    `automation/test_dotnet.py`; neither has ever been in this tree, and no row
    cited them, so nothing failed and the registry quietly implied the wrappers
    had a harness. A key without a file is now an error.
    """

    def test_every_suite_key_names_a_file_in_the_tree(self):
        for suite, relative in sorted(checker.CASE_SOURCES.items()):
            self.assertTrue((ROOT / relative).is_file(),
                            suite + " points at " + relative + ", which is not in the tree")


    def test_the_generated_plan_counts_uncitable_cases_per_crate(self):
        """The plan's per-crate table is the measuring tool's, not a second count.

        A case in a file no suite key names cannot be cited by any row, so an
        uncited row and an uncitable one look the same until something says how
        many of each a crate holds (audit C3). The table is generated from the
        same scanner `tools/uncitable_rust_cases.py` runs, and this case pins
        that agreement crate by crate, total by total.
        """
        import uncitable_rust_cases
        citable_files = {path.replace('\\', '/') for path in checker.CASE_SOURCES.values()
                         if path.startswith('crates/')}
        expected = {}
        for relative, names in uncitable_rust_cases.survey_by_file(citable_files).items():
            entry = expected.setdefault(uncitable_rust_cases.crate_of(relative), [0, 0])
            entry[0 if relative in citable_files else 1] += len(names)
        inventory = json.loads((ROOT / 'docs/upstream-parity.json').read_text(encoding='utf-8'))
        plan = checker.plan_report(inventory)
        self.assertIn('## Rust case citation by crate', plan)
        for crate, (citable, uncitable) in expected.items():
            self.assertIn(f'| `{crate}` | {citable + uncitable} | {citable} | {uncitable} (', plan,
                          f'{crate} is missing from the per-crate table or counted differently')
        total_citable = sum(v[0] for v in expected.values())
        total_uncitable = sum(v[1] for v in expected.values())
        self.assertIn(f'| **Total** | {total_citable + total_uncitable} | {total_citable} | '
                      f'{total_uncitable} (', plan)
        committed = (ROOT / 'docs/remaining-parity-plan.md').read_text(encoding='utf-8')
        self.assertIn('## Rust case citation by crate', committed,
                      'the committed plan was not regenerated after the table was added')

    def test_survey_by_file_and_survey_agree_on_every_case(self):
        import uncitable_rust_cases
        citable_files = {path.replace('\\', '/') for path in checker.CASE_SOURCES.values()
                         if path.startswith('crates/')}
        by_file = uncitable_rust_cases.survey_by_file(citable_files)
        citable, uncitable = uncitable_rust_cases.survey(citable_files)
        self.assertEqual(sorted(citable),
                         sorted(name for relative, names in by_file.items()
                                if relative in citable_files for name in names))
        self.assertEqual(dict(uncitable),
                         {relative: names for relative, names in by_file.items()
                          if relative not in citable_files})


    def test_the_staged_sftp_publish_resume_is_verified_against_the_local_source(self):
        """Audit 49700ea, L4: the acknowledged SFTP publish can resume, verified.

        The plain SFTP/FTP upload is refused outright and both acknowledged
        publish modes stage under a name a retry cannot find again, so the
        only place an upload partial can be continued is the SFTP publish
        asked to resume: it stages under `<destination>.filepart`, continues
        a found smaller stage only after the session's prefix verifier has
        compared every byte with the local source, under the explicit
        best-effort approval a download resume needs, and discards a stage
        of other bytes. SCP/SSH publishes and the FTP publish (whose stage
        is the server's STOU name) refuse a resume in their own words. A
        plain WebDAV/S3 upload never continues a stage but removes it. The
        mock SFTP server counts written bytes so the cases tell
        continuation from a rewrite, and the ledger row cites them.
        """
        engine = (ROOT / "crates/sshboss-engine/src/transfer.rs").read_text(encoding="utf-8")
        support = (ROOT / "crates/sshboss-test-support/src/lib.rs").read_text(encoding="utf-8")
        sftp_cases = (ROOT / "crates/sshboss-engine/tests/sftp_live_cases.rs").read_text(encoding="utf-8")
        ftp_cases = (ROOT / "crates/sshboss-engine/tests/ftp_staged_ascii.rs").read_text(encoding="utf-8")
        helper = engine[engine.index("async fn verify_partial_prefix("):engine.index("/// Resume a supported conditional download")]
        self.assertIn('let protocol = if session.scheme() == ProtocolScheme::Sftp { "sftp" } else { "ftp" };', helper)
        self.assertIn("let tag = format!(", helper)
        self.assertIn('{protocol}:{}:{}\\"", partial.size, partial.mtime);', helper)
        self.assertIn(".verify_prefix_if_match(partial_path, &tag, partial.size, partial.size, &mut source, None,", helper)
        upload = engine[engine.index("pub async fn upload_single_file("):engine.index("pub async fn download_directory_recursive(")]
        publish_start = upload.index("if flags.sftp_risky_publish {")
        first_refusal = upload.index("if flags.no_clobber || flags.overwrite_etag.is_some() {", publish_start)
        publish = upload[publish_start:upload.index("if flags.no_clobber || flags.overwrite_etag.is_some() {", first_refusal + 1)]
        self.assertIn('if flags.resume && session.scheme() != ProtocolScheme::Sftp {\n            return Err("Only an SFTP staged upload can resume; this session\'s cannot.".to_string());', publish)
        self.assertEqual(publish.count("remote_stage_path(remote_dest, None)"), 1, "a resume stages under the one name a retry can find again")
        self.assertEqual(publish.count("if !flags.allow_best_effort_resume {"), 1, "the continuation is the explicit call a download resume is")
        self.assertIn("FTP/SFTP upload resume cannot pin the remote partial; explicit best-effort resume approval is required.", publish)
        self.assertEqual(publish.count("verify_partial_prefix(session, &named, &found, local_src, flags)"), 1)
        self.assertEqual(publish.count("it is discarded and the upload starts over"), 2, "a foreign or unusable stage is discarded, and logged")
        self.assertIn("session.upload(&stage, req, &mut reader, Some(expected), progress).await", publish)
        self.assertIn("session.upload_exclusive(&stage, req, &mut reader, Some(expected), progress).await", publish)
        self.assertIn("if resume_offset + bytes != upload_size {", publish)
        plain = upload[upload.index("let (upload_path, resume_offset) = if let Some(ref sp) = stage_opt {"):]
        self.assertIn("if session.stat(sp).await.map_or(false, |found| found.is_some()) {\n            let _ = session.remove_file(sp).await;\n        }\n        (sp.clone(), 0u64)", plain)
        self.assertNotIn("can_resume_proto", engine, "no plain upload continues a stage")
        self.assertIn("guard.write_bytes += chunk.len() as u64;", support, "the mock SFTP server counts written bytes")
        self.assertIn("write_bytes - written_before, 5", sftp_cases)
        self.assertIn("write_bytes - written_before, 10", sftp_cases)
        self.assertIn("write_bytes - written_before, 0", sftp_cases)
        self.assertIn('refused.contains("explicit best-effort resume approval is required")', sftp_cases)
        self.assertIn('refused.contains("FTP staged upload requires a fresh copy")', ftp_cases)
        self.assertNotIn("ftp_fixture_counted", ftp_cases, "the FTP fixture stays what it was")
        ledger = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(c for c in ledger["capabilities"] if c["id"] == "transfer.filepart-resume")
        for name in ["test_staged_sftp_publish_resume_continues_a_stage_that_is_the_source_prefix",
                     "test_staged_sftp_publish_resume_discards_a_stage_that_is_not_the_source_prefix",
                     "test_staged_sftp_publish_resume_needs_the_explicit_approval"]:
            self.assertIn(name, row["checks"]["engine-sftp"])
        self.assertIn("staged_ftp_publish_resume_is_refused_because_the_server_names_the_stage", row["checks"]["engine-ftp-ascii"])
        self.assertIn("since audit 49700ea, L4", row["gap"])

    def test_the_ftp_console_acknowledgement_is_pinned(self):
        """Audit 376d5f5, O7: the FTP publish has an acknowledgement of its own.

        The FTP edit round trip found that the editor could not save an
        existing file over FTP: the engine refuses the SFTP acknowledgement
        by name on an FTP session, and neither the editor nor the console
        had an FTP switch to give. `ftp_risky_publish` on the editor and
        keep-up-to-date options, `option ftpriskypublish` threaded to put,
        edit, synchronize and keepuptodate like its SFTP twin, a guard
        refusal that names the switch, and the help and catalogs that say
        so landed together; the console put over the loopback FTP fixture
        and the option's parse case are cited by the ledger.
        """
        BS = chr(92)  # a backslash, as the Rust source spells an escape inside a literal
        NL = chr(10)  # a real newline, as the catalog keys and the file's own lines hold it
        root = ROOT
        read = lambda rel: (root / rel).read_text(encoding="utf-8")  # noqa: E731
        script = read("crates/sshboss-engine/src/script.rs")
        editor = read("crates/sshboss-engine/src/editor.rs")
        keep = read("crates/sshboss-engine/src/keepuptodate.rs")
        transfer = read("crates/sshboss-engine/src/transfer.rs")
        ftp_cases = read("crates/sshboss-engine/tests/ftp_staged_ascii.rs")
        # the interpreter: one option, four consumers, help that names it
        self.assertEqual(script.count('"ftpriskypublish",'), 1, "the option is in the OPTIONS list")
        self.assertIn('"ftpriskypublish" => {' + NL + '                self.ftp_risky_publish = parse_option_on_off(val, "ftpriskypublish")', script)
        self.assertIn('"ftpriskypublish" => (if self.ftp_risky_publish { "on" } else { "off" }).to_string(),', script)
        self.assertEqual(script.count("ftp_risky_publish: self.ftp_risky_publish,"), 4, "put/synchronize, keepuptodate and the two edit constructions pass it")
        self.assertEqual(script.count("sftpriskypublish, ftpriskypublish, reconnecttime"), 3, "the option list names it in every help line")
        self.assertIn("'option sftpriskypublish on' and over FTP 'option" + BS + "n  ftpriskypublish on', as a 'put' does.", script)
        self.assertIn("fn option_ftpriskypublish_takes_on_and_off_and_reads_back()", script)
        self.assertIn('refused.contains("must be ' + "'" + 'on' + "'" + ' or ' + "'" + 'off' + "'" + '")', script)
        # the editor and keep-up-to-date options
        self.assertIn("    pub ftp_risky_publish: bool," + NL + "}", editor, "EditOptions carries the FTP acknowledgement")
        self.assertEqual(editor.count("opts.ftp_risky_publish,"), 2, "both saves pass it")
        self.assertIn("        sftp_risky_publish," + NL + "        ftp_risky_publish," + NL + "        ..TransferFlags::default()", editor)
        self.assertIn("let refused = edit_remote_file(&ftp, " + '"' + "/notes.txt" + '"' + ", &opts, &mut logger(), |message| messages.push(message.to_string())).await;", ftp_cases + editor)
        self.assertIn('assert!(error.contains("The acknowledged staged publish is for SFTP/SCP sessions"), "{error}");', editor)
        self.assertIn("let opts = EditOptions { sftp_risky_publish: false, ftp_risky_publish: true, ..opts };", editor)
        self.assertIn("    pub ftp_risky_publish: bool,", keep, "KeepUpToDateOptions carries it too")
        sync = read("crates/sshboss-engine/src/sync_planner.rs")
        self.assertIn("    pub ftp_risky_publish: bool,", sync, "SyncOptions carries it: a synchronize over FTP publishes through the same guard")
        self.assertIn("        sftp_risky_publish: opts.sftp_risky_publish," + NL + "        ftp_risky_publish: opts.ftp_risky_publish," + NL
                      + "        cancel_flag: opts.cancel_flag.clone()," + NL + "        ..TransferFlags::default()", sync, "the plan's uploads carry it")
        self.assertIn("        ftp_risky_publish: opts.ftp_risky_publish," + NL, keep)
        # the guard names the switch the way it names the SFTP one
        self.assertIn("FTP: 'option ftpriskypublish on').", transfer)
        self.assertNotIn("accept the FTP rename risk", transfer)
        # the console case: an FTP session adopted into the interpreter
        case = ftp_cases[ftp_cases.index("async fn console_put_over_ftp_takes_its_acknowledgement_from_option_ftpriskypublish("):]
        self.assertIn("interp.adopt_session(ParsedSiteSpec::default(), Arc::new(ftp) as Arc<dyn RemoteSession>, ", case)
        self.assertIn('assert!(out.contains("option ftpriskypublish on"), "the refusal names the FTP switch: {out}");', case)
        self.assertIn('assert!(out.contains("ftpriskypublish = on"), "the option reads back: {out:?}");', case)
        self.assertIn('assert!(out.contains("The acknowledged staged publish is for SFTP/SCP sessions"), "{out}");', case)
        self.assertEqual(case.count('console(&mut interp, "put console.bin /dest.txt")'), 3, "refused, refused by name, published")
        head = ftp_cases[:ftp_cases.index("async fn console_put_over_ftp_takes_its_acknowledgement_from_option_ftpriskypublish(")][-120:]
        self.assertIn("#[tokio::test]" + NL, head)
        self.assertNotIn("cfg(", head, "the case runs on every platform")
        # the catalogs carry the new help key and the option list
        for loc in ("en", "es", "de", "fr"):
            catalog = json.loads(read(f"source/linux/locales/{loc}.json"))
            keys = [k for k in catalog if k.startswith("edit <file>") and "uploads it back when it changed." in k]
            self.assertEqual(len(keys), 1, loc)
            self.assertIn("and over FTP 'option" + NL + "  ftpriskypublish on', as a 'put' does.", keys[0])
            self.assertEqual(keys[0].count("'option" + NL + "  ftpriskypublish on'"), 1, loc)
            listed = [k for k in catalog if k.startswith("supported: echo, batch")]
            self.assertEqual(len(listed), 1, loc)
            self.assertIn("sftpriskypublish, ftpriskypublish, reconnecttime", listed[0])
            self.assertIn("sftpriskypublish, ftpriskypublish, reconnecttime", catalog[listed[0]], loc)
            if loc != "en":
                self.assertNotEqual(catalog[keys[0]], keys[0], f"the {loc} help is translated")
                self.assertIn("ftpriskypublish on", catalog[keys[0]], loc)
        # the suite registry and the ledger
        self.assertEqual(checker.CASE_SOURCES["engine-script-unit"], "crates/sshboss-engine/src/script.rs")
        self.assertEqual(checker.CASE_SOURCES["engine-ftp-ascii"], "crates/sshboss-engine/tests/ftp_staged_ascii.rs")
        ledger = json.loads(read("docs/upstream-parity.json"))
        row = next(c for c in ledger["capabilities"] if c["id"] == "editing.encoding-policy")
        self.assertIn("console_put_over_ftp_takes_its_acknowledgement_from_option_ftpriskypublish", row["checks"]["engine-ftp-ascii"])
        self.assertIn("option_ftpriskypublish_takes_on_and_off_and_reads_back", row["checks"]["engine-script-unit"])
        self.assertIn("live_edit_round_trips_a_windows_1252_file_through_ftp", row["checks"]["engine-editor"])
        for platform in ("linux", "windows", "android"):
            suites = ledger["verification"]["platforms"][platform]["suites"]
            self.assertIn("console_put_over_ftp_takes_its_acknowledgement_from_option_ftpriskypublish", suites["engine-ftp-ascii"])
            self.assertIn("option_ftpriskypublish_takes_on_and_off_and_reads_back", suites["engine-script-unit"])
            self.assertNotIn("engine-script-unit", ledger["verification"]["platforms"][platform].get("not_runnable", {}))
        option = ledger["commands"]["option"]
        self.assertIn("ftpriskypublish", option["notes"])
        self.assertNotIn("no platform has runnable evidence", option["notes"])
        for platform in ("linux", "windows", "android"):
            self.assertEqual(option["verified_on"][platform], ["engine-script", "engine-script-unit", "engine-ftp-ascii"])
        audit = read("docs/incomplete-feature-audit-376d5f5.md")
        self.assertIn("console_put_over_ftp_takes_its_acknowledgement_from_option_ftpriskypublish", audit)
        self.assertIn("option_ftpriskypublish_takes_on_and_off_and_reads_back", audit)

    def test_the_rust_cli_coverage_check_is_pinned(self):
        """Audit 376d5f5, O13: the console's messages are checked against the catalogs.

        The coverage check parsed C++ only and returned early in the Rust
        tree, so a help text could change without any catalog noticing -
        which is what happened to `edit`. It now reads the Rust console:
        the check has no early return, finds the two catalog users, and the
        ledger cites the two cases that pin the reading.
        """
        NL = chr(10)
        tools = ROOT / "tools"
        compile_translations = (tools / "compile_translations.py").read_text(encoding="utf-8")
        check = compile_translations[compile_translations.index("def check_cli_coverage(catalogs):"):]
        check = check[:check.index("\n\ndef ")]
        self.assertNotIn("skip CLI coverage", check, "the C++-only early return is gone")
        self.assertEqual(check.count("        return" + NL), 1, "only a tools-only checkout returns early")
        self.assertIn("if not (ROOT / 'crates').is_dir():" + NL
                      + "            # A checkout of the tools and catalogs alone (the round-trip test's" + NL
                      + "            # isolated clone) has no console to read; nothing to check here." + NL
                      + "            return" + NL, check)
        self.assertIn("    for message in rust_cli_messages():", check)
        self.assertIn("    rust_paths = rust_cli_paths()" + NL + "    if not cpp_paths and not rust_paths:", check)
        self.assertIn("if not (ROOT / 'crates').is_dir():", check, "a tools-only checkout has nothing to check and does not fail")
        self.assertIn("RUST_TR_CALL = re.compile(r'\\bself\\.trp?\\(", compile_translations)
        self.assertIn("CatalogDomain::Cli\\s*,\\s*[^,]+", compile_translations)
        self.assertIn("RUST_TESTS_MODULE = re.compile(r'\\n#\\[cfg\\(test\\)\\]\\s*\\n(?:pub )?mod ')", compile_translations)
        self.assertIn("source = RUST_TESTS_MODULE.split(source)[0]", compile_translations)
        update = (tools / "update_translations.py").read_text(encoding="utf-8")
        self.assertIn("check_cli_coverage(load_catalogs(ROOT / 'source/linux/locales'))", compile_translations)
        ledger = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(c for c in ledger["capabilities"] if c["id"] == "locale.translations")
        for name in ["test_rust_cli_messages_are_read_the_way_rustc_reads_them",
                     "test_the_rust_console_sources_are_found_and_all_their_messages_catalogued"]:
            self.assertIn(name, row["checks"]["translation-tests"])
        self.assertIn("O13", row["notes"])
        audit = (ROOT / "docs/incomplete-feature-audit-376d5f5.md").read_text(encoding="utf-8")
        self.assertIn("### O13 - the CLI coverage check reads the Rust console", audit)
        for locale in ("en", "es", "de", "fr"):
            catalog = json.loads((ROOT / f"source/linux/locales/{locale}.json").read_text(encoding="utf-8"))
            self.assertTrue(any(key.startswith("backup export <file> | import <file>\n  Encrypts portable backups") for key in catalog),
                            f"the {locale} catalog carries the backup help text")
            self.assertIn("The panel's session is closed by closing its tab.", catalog, locale)

    def test_the_plural_api_is_pinned(self):
        """Audit 376d5f5, O8: the six CLDR categories are selectable and expressible.

        The rule table is transcribed from CLDR's plurals.json, the operands
        follow UTS #35, the form table falls back other-then-one, the two-form
        shorthand is the same rules seen through `one`, and the ledger cites
        the cases through the crate's own suite on all three platforms.
        """
        lib = (ROOT / "crates/sshboss-i18n/src/lib.rs").read_text(encoding="utf-8")
        for needle in [
            "pub enum PluralCategory {",
            "    Zero,\n    One,\n    Two,\n    Few,\n    Many,\n    Other,\n}",
            "pub struct PluralOperands {\n    pub n: f64,\n    pub i: u64,\n    pub v: u32,\n    pub w: u32,\n    pub f: u64,\n    pub t: u64,\n}",
            "pub fn parse(decimal: &str) -> Option<Self> {",
            "pub fn plural_category(locale: &str, operands: &PluralOperands) -> PluralCategory {",
            "pub fn translate_plural_forms(",
            "pub fn is_singular(locale: &str, count: u64) -> bool {\n    plural_category(locale, &PluralOperands::integer(count)) == PluralCategory::One\n}",
            "fn is_million(o: &PluralOperands) -> bool {\n    o.i != 0 && o.i % 1_000_000 == 0 && o.v == 0\n}",
            "fn east_slavic(o: &PluralOperands) -> PluralCategory {",
            "\"ru\" | \"uk\" => east_slavic(operands),",
            "\"pl\" => polish(operands),",
            "\"cs\" | \"sk\" => czech(operands),",
            "\"ar\" => arabic(operands),",
            "\"he\" | \"iw\" => hebrew(operands),",
            "\"ro\" => romanian(operands),",
            "\"sl\" => slovenian(operands),",
            "\"cy\" => welsh(operands),",
            "\"lt\" => lithuanian(operands),",
            "\"ga\" => irish(operands),",
            "\"fr\" | \"pt\" => if operands.i <= 1 { PluralCategory::One } else if million { PluralCategory::Many } else { PluralCategory::Other },",
            ".or_else(|| forms.iter().find(|(named, _)| *named == PluralCategory::Other))",
            ".or_else(|| forms.iter().find(|(named, _)| *named == PluralCategory::One))",
            ".or_else(|| forms.first())",
            'assert_eq!(category("cy", 0), PluralCategory::Zero);',
            'assert_eq!(category("cy", 6), PluralCategory::Many);',
            'assert_eq!(category("ar", 2), PluralCategory::Two);',
            'assert_eq!(category("sl", 102), PluralCategory::Two);',
            'for n in [1u64, 21, 31, 101, 1001] {',
            'assert_eq!(category(locale, n), PluralCategory::One, "{locale} {n}");',
            'assert_eq!(forms(111), "111 файлов");',
            'assert_eq!(decimal("es", "1.0"), PluralCategory::One, "es counts 1.0 as one");',
            'assert_eq!(decimal(locale, "1.0"), PluralCategory::Other, "{locale}: 1.0 has v = 1");',
            'assert_eq!(category(locale, 1_000_000), PluralCategory::Many, "{locale}");',
            'assert_eq!(category("es", 1_000_000), PluralCategory::Many);',
        ]:
            self.assertIn(needle, lib, needle)
        # the four shipped languages keep their two-form behaviour
        for needle in ['("en", 0u64, false),', '("en", 1, true),', '("de", 1, true),', '("es", 0, false),', '("fr", 0, true),', '("fr", 1, true),', '("fr", 2, false),', '("ja", 1, false),', '("ru", 21, true),', '("ar", 0, false),']:
            self.assertIn(needle, lib, needle)
        self.assertEqual(checker.CASE_SOURCES["i18n-plurals"], "crates/sshboss-i18n/src/lib.rs")
        ledger = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(c for c in ledger["capabilities"] if c["id"] == "locale.translations")
        self.assertNotIn("cannot express every CLDR plural category", row["gap"])
        for name in ["shipped_languages_follow_their_cldr_rules",
                     "every_category_is_reachable_in_the_languages_that_use_it",
                     "slavic_forms_differ_on_the_same_numbers",
                     "operands_are_read_from_a_decimal_the_way_a_program_prints_it",
                     "category_names_round_trip_through_their_cldr_spelling",
                     "forms_are_chosen_by_category_with_other_then_one_as_the_fallback",
                     "is_singular_is_the_two_form_shorthand_of_the_category"]:
            self.assertIn(name, row["checks"]["i18n-plurals"])
            self.assertIn("fn " + name + "()", lib, name)
        for platform in ("linux", "windows", "android"):
            self.assertIn("i18n-plurals", ledger["verification"]["platforms"][platform]["suites"])
            self.assertIn("i18n-plurals", row["verified_on"][platform])
        android = (ROOT / ".github/workflows/android-build.yml").read_text(encoding="utf-8")
        self.assertEqual(android.count("cargo test -p sshboss-i18n -- --nocapture"), 2, "both host steps run the crate")
        audit = (ROOT / "docs/incomplete-feature-audit-376d5f5.md").read_text(encoding="utf-8")
        self.assertIn("### O8 - the plural API", audit)
        self.assertIn("unicode-org/cldr-json", audit)

    def test_the_container_lock_release_measurement_is_pinned(self):
        """Audit 49700ea, L6: the sidecar lock's release is measured, not guessed.

        One Debian run found the test module's last re-acquire blocked with
        no holder anywhere in the tree: the guard holds the lock file by
        value and drops release it, every test has its own tempdir, nothing
        clones the handle, and the child processes other tests spawn are the
        test binary under `--exact`, through `Command`, whose descriptors
        are close-on-exec. So the measurement is a case that runs the failed
        sequence and then cycles the guard thousands of times across
        threads, retrying each acquire for a bounded time and reporting any
        release that lagged with its attempts and delay.
        """
        source = (ROOT / "crates/sshboss-engine/src/container_credentials.rs").read_text(encoding="utf-8")
        attributes = re.compile(r"((?:#\[[^\n]*\]\s*)+)(?:async )?fn ")
        head = attributes.search(source[:source.index("fn container_lock_release_never_lags_across_many_parallel_cycles(")][-400:] + "fn ")
        self.assertIsNotNone(head)
        self.assertRegex(head.group(1), r"#\[test", "the measurement is a plain test")
        self.assertNotIn("cfg(", head.group(1), "it runs on every platform")
        case = source[source.index("fn container_lock_release_never_lags_across_many_parallel_cycles("):]
        self.assertIn("const THREADS: usize = 8;", case)
        self.assertIn("const CYCLES: usize = 2_000;", case)
        self.assertIn("Err(error) if attempts < 500 =>", case, "a blocked acquire is retried for about a second, then reported")
        self.assertIn('panic!("the lock was still held after {attempts} attempts: {error}")', case)
        self.assertIn('eprintln!("thread {thread}: the lock was released only after {attempts} attempts ({delay:?})");', case)
        self.assertIn('assert_eq!(lagging, 0, "{lagging} of {} releases lagged behind their guard\'s drop"', case)
        self.assertIn("assert!(CredentialContainer::acquire(&path).unwrap().unlock(\"wrong password\").is_err());", case, "the sequence the Debian run failed on is run first")
        audit = (ROOT / "docs/incomplete-feature-audit-49700ea.md").read_text(encoding="utf-8")
        self.assertIn("container_lock_release_never_lags_across_many_parallel_cycles", audit)

    def test_the_recursive_scp_stream_is_pinned(self):
        """Audit 49700ea, L1: what the recursive SCP stream is and where it runs.

        The proto's two drivers and the record rules have unit cases on every
        platform; the trait's defaults answer None so every other session
        keeps the listing walk; the engine's bridge and the queue's two tree
        walks offer the stream only at the root of a fresh stage in binary
        mode; the download is offered only after a `find -type l` check; the
        service case is Linux-only and gated on SSHBOSS_LIVE_SCP, which the
        PR lane and the Debian job set; the fixture reports its execs under
        SSHBOSS_TEST_EXEC_LOG; and the ledger row says so.
        """
        scp = (ROOT / "crates/sshboss-proto/src/scp.rs").read_text(encoding="utf-8")
        proto = (ROOT / "crates/sshboss-proto/src/lib.rs").read_text(encoding="utf-8")
        queue = (ROOT / "crates/sshboss-service/src/queue.rs").read_text(encoding="utf-8")
        engine = (ROOT / "crates/sshboss-engine/src/transfer.rs").read_text(encoding="utf-8")
        service = (ROOT / "crates/sshboss-service/src/lib.rs").read_text(encoding="utf-8")
        attributes = re.compile(r'((?:#\[[^\n]*\]\s*)+)(?:async )?fn ')
        for name in ["tree_download_plan_holds_the_untrusted_record_rules",
                     "tree_source_and_sink_round_trip_a_nested_tree_with_times",
                     "tree_source_skips_what_the_sink_refuses",
                     "tree_sink_stops_at_an_unsafe_record_and_leaves_nothing_outside",
                     "tree_upload_preflight_refuses_a_past_bounds_tree_before_anything_is_sent"]:
            head = attributes.search(scp[:scp.index("fn " + name + "(")][-400:] + "fn ")
            self.assertIsNotNone(head, name)
            self.assertRegex(head.group(1), r"#\[(?:tokio::)?test", name + " is a test")
            self.assertNotIn("cfg(", head.group(1), name + " runs on every platform")
        # Audit 6908e41, M2: the sink's directory time goes through the
        # platform's opener, which a directory can be given on Windows too,
        # and the round trip's fixture sets its time through a write handle.
        self.assertIn("sshboss_platform::terminal::apply_local_file_mtime(path, mtime);", scp)
        self.assertNotIn("File::open(path)", scp[scp.index("fn apply_directory_time"):scp.index("fn apply_directory_time") + 500])
        platform = (ROOT / "crates/sshboss-platform/src/terminal.rs").read_text(encoding="utf-8")
        self.assertIn("pub fn set_local_file_mtime(", platform)
        self.assertIn("pub fn apply_local_file_mtime(", platform)
        self.assertIn("let file = open_path_for_set_times(&target)?;", platform[platform.index("pub fn set_local_file_mtime("):])
        self.assertIn("fn a_modification_time_lands_on_a_file_and_on_a_directory()", platform)
        for name in ["download_tree_stream", "upload_tree_stream"]:
            self.assertIn("async fn " + name, proto, "the trait offers " + name)
            self.assertIn("async fn " + name, scp, "ScpSession overrides " + name)
            self.assertIn("pub async fn " + name, engine, "the engine bridges " + name)
        self.assertIn("pub async fn download_tree(", scp)
        self.assertIn("pub async fn upload_tree(", scp)
        # the session dials again per call, so a closed idle connection is no
        # loss; the service's lost-connection poll reads this answer
        self.assertIn("self.dest_cfg.is_none() && self.ssh.is_closed()", scp)
        # the tree is inspected before the remote is touched, so a refused
        # tree leaves no empty directory and no exec behind
        self.assertIn("preflight_local_tree(local_dir, &options.bounds)?;\n        RemoteSession::mkdir(self, remote_dir).await?;", scp)
        self.assertIn("find {} -type l", scp, "the download stream is offered only after a link check")
        record = scp[scp.index("pub fn record(&mut self, record: &ScpRecord)"):scp.index("fn count_entry(&mut self)")]
        self.assertEqual(record.count("validate_scp_received_name(name)?;"), 2, "every D and C record's name is validated")
        for walker, call in [("download_staged_remote_tree", "download_tree_stream("),
                             ("upload_new_remote_tree", "upload_tree_stream(")]:
            start = queue.index("async fn " + walker + "(")
            body = queue[start:queue.index("\n}\n", start)]
            self.assertIn(call, body, walker + " offers the stream")
            self.assertIn("depth == 0 && flags.transfer_mode == TransferMode::Binary", body, walker + " offers it only at the root, in binary mode")
        self.assertEqual(queue.count("download_tree_stream("), 1, "one dispatch per walk")
        self.assertEqual(queue.count("upload_tree_stream("), 1, "one dispatch per walk")
        for workflow in ["pull-request-checks.yml", "debian-build.yml"]:
            text = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
            self.assertIn('SSHBOSS_LIVE_SCP: "1"', text, workflow + " runs the live SCP case")
        name = "live_scp_recursive_streams_carry_trees_between_the_real_openssh_scp"
        head = attributes.search(service[:service.index("async fn " + name + "(")][-400:] + "async fn ")
        self.assertIsNotNone(head, name)
        self.assertIn('cfg(target_os = "linux")', head.group(1), name + " stays Linux-only")
        self.assertIn('std::env::var_os("SSHBOSS_LIVE_SCP").is_none()', service[service.index("async fn " + name + "("):][:400], name + " is gated")
        self.assertIn("SSHBOSS_TEST_EXEC_LOG", (ROOT / "source/linux/tests/TestSftpServer.py").read_text(encoding="utf-8"))
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(r for r in inventory["capabilities"] if r["id"] == "scp.curl-file-transfer")
        self.assertIn(name, row["checks"]["service"])
        self.assertIn("49700ea", row["gap"])
        self.assertIn("service", row["verified_on"]["linux"])
        self.assertNotIn("service", row["verified_on"]["windows"], "the live case is Linux-only")


    def test_the_socks4_proxy_server_is_pinned(self):
        """Audit 49700ea, L2: a real SOCKS4/4a server behind the carried-session case.

        The upstream fixture speaks SOCKS4 (IPv4 address, userid) and SOCKS4a
        (`0.0.0.1` plus the domain after the userid), answers CD 90/91 in the
        eight-byte reply a client reads, reports the name as the client sent
        it and refuses a wrong userid without a tunnel; the service case is
        Linux-only, gated on SSHBOSS_LIVE_PROXY (set by the PR lane and the
        Debian job), and drives a session through both forms; the ledger row
        names it.
        """
        fixture = (ROOT / "source/linux/tests/TestProxyServer.py").read_text(encoding="utf-8")
        for needle in ['elif self.kind == "socks4":', "def handle_socks4(self, client):",
                       "def read_until_nul(self, client", 'address == b"\\x00\\x00\\x00\\x01"',
                       'b"\\x00\\x5a"', 'b"\\x00\\x5b"', '"REJECT wrong-userid"', '"REJECT unsupported-command"']:
            self.assertIn(needle, fixture, needle)
        self.assertEqual(fixture.count("def handle_socks4("), 1)
        service = (ROOT / "crates/sshboss-service/src/lib.rs").read_text(encoding="utf-8")
        name = "live_proxy_sessions_are_carried_through_socks4_and_socks4a"
        attributes = re.compile(r'((?:#\[[^\n]*\]\s*)+)(?:async )?fn ')
        head = attributes.search(service[:service.index("async fn " + name + "(")][-400:] + "async fn ")
        self.assertIsNotNone(head, name)
        # Portable since audit 376d5f5 (O5): the Windows job sets the gate with
        # paramiko installed, so no cfg may hold the case back.
        self.assertNotIn('cfg(', head.group(1), name + " is portable since O5")
        windows = (ROOT / ".github/workflows/windows-build.yml").read_text(encoding="utf-8")
        self.assertIn('SSHBOSS_LIVE_PROXY: "1"', windows, "the Windows job sets the proxy gate")
        self.assertIn("pip install --quiet paramiko", windows, "and installs the SFTP fixture's dependency")
        body = service[service.index("async fn " + name + "("):][:8000]
        self.assertIn("Command::new(python3())", body, name + " spawns its fixtures through python3()")
        body = service[service.index("async fn " + name + "("):]
        body = body[:body.index("\n    }\n")]
        self.assertIn('std::env::var_os("SSHBOSS_LIVE_PROXY").is_none()', body[:400], name + " is gated")
        for needle in ['("SSHBOSS_TEST_PROXY_KIND", "socks4")', '"proxy_method": "socks4"', '"REJECT wrong-userid"',
                       '[("localhost", "localhost"), ("127.0.0.1", "127.0.0.1")]']:
            self.assertIn(needle, body, needle)
        for workflow in ["pull-request-checks.yml", "debian-build.yml"]:
            text = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
            self.assertIn('SSHBOSS_LIVE_PROXY: "1"', text, workflow + " runs the live proxy cases")
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(r for r in inventory["capabilities"] if r["id"] == "sessions.proxy-settings")
        self.assertIn(name, row["checks"]["service"])
        self.assertIn("49700ea", row["gap"])
        self.assertIn("service", row["verified_on"]["linux"])


    def test_the_action_log_redaction_is_pinned(self):
        """Audit 49700ea, L3: the action log's redaction is by name.

        The censor knows a secret setting by its name - the same markers the
        vault import applies to field names - in any spelling, with the value
        one word or one quoted string (two for an Authorization header), and
        the word after a bare secret switch; the old list of switch spellings
        is gone. A called command's output and error output go through the
        diagnostic redaction. The store's malformed-line refusal names the
        line's number and never repeats the line. The cases are plain unit
        tests on every platform, and the ledger row names them.
        """
        params = (ROOT / "crates/sshboss-engine/src/script_params.rs").read_text(encoding="utf-8")
        xml_log = (ROOT / "crates/sshboss-engine/src/xml_log.rs").read_text(encoding="utf-8")
        store = (ROOT / "crates/sshboss-engine/src/session_store.rs").read_text(encoding="utf-8")
        service = (ROOT / "crates/sshboss-service/src/lib.rs").read_text(encoding="utf-8")
        self.assertNotIn("SECRET_SWITCH_PREFIXES", params, "the list of switch spellings is gone")
        rule = params[params.index("fn secret_key_words("):params.index("struct SecretSetting")]
        for marker in ["password", "passwd", "passphrase", "secret", "token", "credential", "api_key"]:
            self.assertIn(marker, rule, "the censor knows " + marker)
        vault = service[service.index("fn is_sensitive_vault_field("):service.index("fn is_local_path_vault_field(")]
        for marker in ["password", "passphrase", "secret", "token"]:
            # what the vault import and the censor call a secret agree
            self.assertIn(marker, rule, marker)
            self.assertIn(marker, vault, marker)
        self.assertIn('return Some(2);', rule, "an Authorization header's value is scheme and credential")
        self.assertIn("const BARE_SECRET_SWITCHES", params)
        self.assertIn("censor_next = secret_words_after(&tok);", params, "the word after a bare switch is censored")
        record_call = xml_log[xml_log.index("pub fn record_call("):xml_log.index("pub fn record_ls(")]
        self.assertEqual(record_call.count("&redact_diagnostic_secrets("), 2, "a call's output and error output are redacted")
        self.assertNotIn("Malformed session store line: {trimmed}", store, "the refusal does not repeat the line")
        self.assertIn("Malformed session store line {}: a setting outside a section, or without '='", store)
        self.assertIn("index + 1", store[store.index("for (index, raw_line) in"):][:3000], "the line's number is named")
        self.assertIn("fn malformed_store_is_not_treated_as_empty_and_old_ftps_modes_migrate()", store)
        store_cases = store[store.index("fn malformed_store_is_not_treated_as_empty_and_old_ftps_modes_migrate()"):]
        self.assertIn('Password hunter2', store_cases[:4000], "the case feeds a credential the parser did not recognise")
        self.assertIn('!malformed.contains("hunter2")', store_cases[:4000], "and the refusal keeps it out")
        for name in ["secret_settings_are_redacted_by_their_key_name_in_every_spelling",
                     "a_bare_secret_switch_censors_the_next_word",
                     "xml_log_call_output_is_recorded_with_secret_settings_redacted"]:
            self.assertIn("fn " + name + "()", xml_log, name)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(r for r in inventory["capabilities"] if r["id"] == "automation.xml-action-log")
        for name in ["xml_log_call_output_is_recorded_with_secret_settings_redacted",
                     "secret_settings_are_redacted_by_their_key_name_in_every_spelling",
                     "a_bare_secret_switch_censors_the_next_word"]:
            self.assertIn(name, row["checks"]["engine-xml"], name)
        self.assertIn("49700ea (L3)", row["gap"])
        self.assertIn("engine-xml", row["verified_on"]["linux"])
        self.assertIn("engine-xml", row["verified_on"]["windows"])
        for source in ["crates/sshboss-engine/src/script_params.rs", "crates/sshboss-engine/src/session_store.rs"]:
            self.assertIn(source, row["source"], source)

    def test_the_utf16_edit_encoding_case_is_pinned(self):
        """Audit 6908e41, M4: an explicit UTF-16 encoding is not refused as binary.

        UTF-16 is the one encoding family in which NUL bytes are the text, so
        `edit_remote_file` lets the strict decode decide when the encoding is
        UTF-16 and reads the line-ending style from the decoded text; every
        other explicit encoding and the no-encoding path keep the heuristic.
        The case runs on Linux and Windows through the platform's editor
        double, and the ledger row cites it under engine-editor for both.
        """
        editor = (ROOT / "crates/sshboss-engine/src/editor.rs").read_text(encoding="utf-8")
        text_mode = (ROOT / "crates/sshboss-engine/src/text_mode.rs").read_text(encoding="utf-8")
        self.assertIn("pub fn is_utf16_label(", text_mode)
        for label in ['"utf-16"', '"utf-16le"', '"utf-16be"']:
            self.assertIn(label, text_mode[text_mode.index("pub fn is_utf16_label("):], label)
        self.assertIn("let utf16_explicit = is_utf16_label(explicit_encoding);", editor)
        self.assertIn(
            "if !opts.allow_binary && !utf16_explicit && !looks_like_text(&original_wire_bytes) {",
            editor, "the raw-byte heuristic yields only to an explicit UTF-16 encoding")
        self.assertIn("Some((text, _)) => uses_pure_crlf(text.as_bytes()),", editor,
                      "the line-ending style is read from the decoded text when there is one")
        head = editor[:editor.index("fn edit_reads_a_utf16_file_through_its_explicit_encoding(")][-300:]
        self.assertRegex(head, r"#\[cfg\(any\(unix, windows\)\)\]\s*#\[tokio::test\]")
        self.assertIn('b"c\\x00a\\x00f\\x00\\xe9\\x00\\r\\x00\\n\\x00x\\x00"', editor,
                      "the upload is asserted byte for byte as UTF-16LE with its CRLF")
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = [r for r in inventory["capabilities"] if r["id"] == "editing.non-utf8-encodings"][0]
        self.assertIn("edit_reads_a_utf16_file_through_its_explicit_encoding",
                      row["checks"]["engine-editor"])
        self.assertIn("engine-editor", row["verified_on"]["windows"])
        self.assertIn("engine-editor", row["verified_on"]["linux"])
        for needle in ("6908e41", "utf-16le", "read from the decoded text"):
            self.assertIn(needle, row["gap"], needle)

    def test_the_ca_directory_at_connect_time_is_pinned(self):
        """Audit 6908e41, M3: the CA directory and file are driven through a handshake.

        The engine's test starts a davs loopback server with the test PKI and
        opens the site through the GUI connect path with the raw setting
        applied: the signer in the directory or file carries the handshake to
        a listing, and an empty directory, another CA's directory and no
        setting are refused by the verifier. The ledger row cites the case
        under engine-url-raw for Linux, Windows and Android.
        """
        engine = (ROOT / "crates/sshboss-engine/src/url_and_raw.rs").read_text(encoding="utf-8")
        self.assertIn("async fn a_davs_site_connects_through_the_ca_directory_and_file_raw_settings()", engine)
        self.assertIn("async fn webdavs_with_pki(server_config: std::sync::Arc<rustls::ServerConfig>) -> u16 {", engine)
        self.assertIn("let Ok(mut tls) = acceptor.accept(stream).await else {", engine)
        self.assertIn("connect_gui_site_spec(&spec, config_dir, false, \"en\", None, vault).await", engine)
        for needle in ("CaCertificateDir=", "CaCertificateFile=", "\"certificate\""):
            self.assertIn(needle, engine[engine.index("async fn a_davs_site_connects_through"):], needle)
        manifest = (ROOT / "crates/sshboss-engine/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("tokio-rustls.workspace = true", manifest, "the TLS loopback needs the acceptor")
        self.assertIn("rustls.workspace = true", manifest)
        lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
        block = lock[lock.index('name = "sshboss-engine"'):]
        block = block[:block.index("\n[[package]]")]
        self.assertIn('"tokio-rustls",', block, "the lock names the engine's dev-dependency")
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = [r for r in inventory["capabilities"] if r["id"] == "sessions.rawsettings"][0]
        self.assertIn("a_davs_site_connects_through_the_ca_directory_and_file_raw_settings",
                      row["checks"]["engine-url-raw"])
        for platform in ("linux", "windows", "android"):
            self.assertIn("engine-url-raw", row["verified_on"][platform])
        for needle in ("6908e41", "TLS, not SSH", "another CA"):
            self.assertIn(needle, row["gap"], needle)

    def test_the_terminal_resize_repaint_is_pinned(self):
        """Audit 6908e41, M6: the page repaints the frame it holds on a resize.

        The jsdom case drives TerminalSession from a window resize to the
        screen: the PTY request carries the new grid, the canvas is the new
        width, and the synchronous calls after the event are the held frame's
        glyphs again over a clear as wide as the new container. The ledger row
        cites it under ui-terminal-renderer for Linux, Windows and Android.
        """
        test = (ROOT / "ui/tests/TerminalRenderer.test.mjs").read_text(encoding="utf-8")
        self.assertIn("test('a resize repaints the last frame at the new size before any new frame arrives'", test)
        body = test[test.index("test('a resize repaints the last frame"):test.index("test('ResizeObserver on the terminal container")]
        for needle in ("dom.dom.window.dispatchEvent(new dom.dom.window.Event('resize'));",
                       "const after = dom.calls.slice(drawn);",
                       "assert.ok(widths.includes(180)",
                       "assert.ok(!widths.includes(90)",
                       "[[10, 2], [20, 4]]",
                       "assert.equal(session.element.width, 180);"):
            self.assertIn(needle, body, needle)
        session = (ROOT / "ui/src/platform/terminal-session.ts").read_text(encoding="utf-8")
        handler = session[session.index("private readonly handleViewportChange"):]
        self.assertIn("this.renderer.resizeBackingStore();", handler[:600])
        self.assertLess(handler.index("void this.resize("), handler.index("this.renderer.repaint();"),
                        "the repaint follows the resize request in the handler")
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = [r for r in inventory["capabilities"] if r["id"] == "platform.terminal-and-console"][0]
        self.assertIn("a resize repaints the last frame at the new size before any new frame arrives",
                      row["checks"]["ui-terminal-renderer"])
        for platform in ("linux", "windows", "android"):
            self.assertIn("ui-terminal-renderer", row["verified_on"][platform])
        self.assertIn("6908e41", row["gap"])
        self.assertNotIn("remains the page's half", row["gap"])

    def test_the_telnet_and_command_proxy_kinds_are_pinned(self):
        """Audit 32e1974, N2: the Telnet and local-command proxy kinds meet a relay.

        The proto case drives the Telnet dialer's stream through a relay that
        reads the one line the dialer writes and compares it with the template;
        the other runs the LocalCommand kind through a relay the dialer spawns,
        and a destination with shell syntax in it is refused by the platform's
        substitution. The engine case opens a whole SFTP session to the mock
        SSH server through such a spawned command and has the interpreter list
        through it. The ledger row cites proto-proxy and engine-sftp on every
        platform.
        """
        proxy = (ROOT / "crates/sshboss-proto/src/proxy.rs").read_text(encoding="utf-8")
        telnet = proxy[proxy.index("async fn a_telnet_proxy_is_sent_the_connect_line_and_relays_both_ways"):
                       proxy.index("const COMMAND_RELAY")]
        for needle in ('None => format!("connect 127.0.0.1 {target_port}\\r\\n")',
                       ".replace(\"%host\", \"127.0.0.1\").replace(\"%port\", &target_port.to_string())",
                       "assert_eq!(line, expected);",
                       "assert_eq!(&heard, b\"through the line\");"):
            self.assertIn(needle, telnet, needle)
        command = proxy[proxy.index("async fn a_local_command_proxy_carries_the_stream_through_the_command_it_spawns"):
                        proxy.index("fn socks5_packet_round_trips_ipv4_domain_ipv6_and_rejects_wildcard")]
        for needle in ("kind: ProxyKind::LocalCommand",
                       "connect_stream_maybe_proxied(\"127.0.0.1\", target_port, Some(&config)",
                       "stream.write_all(b\"through the command\").await.unwrap();",
                       "assert_eq!(&heard, b\"through the command\");",
                       "\"127.0.0.1;id\"",
                       "Ok(_stream) => panic!(\"a destination with shell syntax in it is refused before anything is spawned\"),",
                       "assert!(refused.to_string().contains(\"unsafe\""):
            self.assertIn(needle, command, needle)
        engine = (ROOT / "crates/sshboss-engine/tests/sftp_live_cases.rs").read_text(encoding="utf-8")
        case = engine[engine.index("async fn test_an_sftp_session_runs_through_a_local_command_proxy"):]
        for needle in ("kind: ProxyKind::LocalCommand",
                       "SftpClientSession::connect(ProtocolScheme::Sftp, &cfg, None, 0)",
                       "run_line_captured(&mut interp, \"ls /home/tester/by-command\")",
                       "assert!(out.contains(\"through-the-command.txt\")"):
            self.assertIn(needle, case, needle)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = [r for r in inventory["capabilities"] if r["id"] == "sessions.proxy-settings"][0]
        for name in ("a_telnet_proxy_is_sent_the_connect_line_and_relays_both_ways",
                     "a_local_command_proxy_carries_the_stream_through_the_command_it_spawns"):
            self.assertIn(name, row["checks"]["proto-proxy"])
        self.assertIn("test_an_sftp_session_runs_through_a_local_command_proxy", row["checks"]["engine-sftp"])
        for platform in ("linux", "windows", "android"):
            self.assertIn("proto-proxy", row["verified_on"][platform])
            self.assertIn("engine-sftp", row["verified_on"][platform])
        self.assertIn("32e1974", row["gap"])
        self.assertNotIn("have no live server here", row["gap"])

    def test_the_sftp_edit_round_trip_is_pinned(self):
        """Audit 32e1974, N3: the edit round trip through a real SFTP session.

        The WebDAV round trip's twin connects a SftpClientSession to the mock
        SSH server, seeds the Windows-1252 CRLF file over SFTP, edits it with
        the UTF-8-appending editor, and a second session reads the encoded
        CRLF form back over SFTP. The ledger row cites it under engine-editor,
        which every platform already cites.
        """
        editor = (ROOT / "crates/sshboss-engine/src/editor.rs").read_text(encoding="utf-8")
        case = editor[editor.index("async fn edit_round_trips_a_windows_1252_file_through_sftp"):]
        for needle in ("SftpClientSession::connect(ProtocolScheme::Sftp, &connect(), None, 0)",
                       "sshboss_proto::upload_bytes(&session, \"/home/tester/notes.txt\", b\"caf\\xe9\\r\\n\"",
                       "encoding: \"windows-1252\".to_string()",
                       "eol: \"preserve\".to_string()",
                       "let refused = edit_remote_file(&session, \"/home/tester/notes.txt\", &opts",
                       'expect_err("without the acknowledgement the save is refused by the upload guard")',
                       'assert!(error.contains("Unguarded SFTP/FTP uploads are disabled"), "{error}");',
                       'assert!(error.contains("option sftpriskypublish on"), "the refusal says what to do: {error}");',
                       "let opts = EditOptions { sftp_risky_publish: true, ..opts };",
                       'assert_eq!(untouched, b\"caf\\xe9\\r\\n\".to_vec(), "the refusal left the file as it was");',
                       "expect(\"second SFTP session\")",
                       "assert_eq!(read_back, b\"caf\\xe9\\r\\nn\\xe9w\\r\\n\".to_vec());"):
            self.assertIn(needle, case, needle)
        # Saving an existing file over SFTP is a publish, and since L4 the
        # upload guard refuses one without the acknowledgement a put needs -
        # which the console edit had no way to give: the option is threaded
        # into the edit's upload flags, and a refused save names the kept copy.
        self.assertIn("    force: bool,\n    sftp_risky_publish: bool,\n    ftp_risky_publish: bool,\n    encode_edited: &E,", editor, "the save helper takes the acknowledgement")
        self.assertEqual(editor.count("opts.sftp_risky_publish,\n"), 2, "both saves - the first and the monitor's - pass it")
        self.assertIn("        sftp_risky_publish,\n        ftp_risky_publish,\n        ..TransferFlags::default()", editor, "the edit's upload flags carry it")
        self.assertIn(".map_err(|e| format!(\"{e}; the edited copy is kept at '{}'.\", temp_path.display()))?;",
                      editor, "a refused save says where the edited copy is")
        script = (ROOT / "crates/sshboss-engine/src/script.rs").read_text(encoding="utf-8")
        cmd_edit = script[script.index("async fn cmd_edit(&mut self"):script.index("async fn cmd_etag(&mut self")]
        self.assertIn("sftp_risky_publish: self.sftp_risky_publish,", cmd_edit, "the console edit passes the option through")
        self.assertIn("Saving an existing file over\\n  SFTP needs 'option sftpriskypublish on' and over FTP 'option\\n  ftpriskypublish on', as a 'put' does.", script)
        webdav = editor[editor.index("async fn edit_round_trips_a_windows_1252_file_through_webdav"):
                        editor.index("async fn edit_round_trips_a_windows_1252_file_through_sftp")]
        self.assertIn("assert_eq!(read_back, b\"caf\\xe9\\r\\nn\\xe9w\\r\\n\".to_vec());", webdav, "the WebDAV twin keeps its own read-back")
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = [r for r in inventory["capabilities"] if r["id"] == "editing.encoding-policy"][0]
        self.assertIn("edit_round_trips_a_windows_1252_file_through_sftp", row["checks"]["engine-editor"])
        for platform in ("linux", "windows", "android"):
            self.assertIn("engine-editor", row["verified_on"][platform])
        self.assertIn("32e1974", row["gap"])
        self.assertNotIn("SFTP/FTP/SCP edit round trips use the local session double", row["gap"])

    def test_the_console_command_wiring_is_pinned(self):
        """Audit 32e1974, N4: the interpreter's commands have cases, and the
        additions' notes say which.

        The aliases run through the interpreter (? compared with help, the
        exits read from the run loop's flag, delsession from the store), the
        session-backed aliases and attr against the mock server, lock/unlock/
        property/etag against the stdlib WebDAV fixture with the server's own
        423 as the witness, open-by-name to the mock server, and the editmaxsize
        refusal. The additions' entries cite the suites that run in every job
        and no longer say that no runnable suite drives them.
        """
        script = (ROOT / "crates/sshboss-engine/tests/script_engine_cases.rs").read_text(encoding="utf-8")
        aliases = script[script.index("async fn test_the_help_exit_and_delsession_aliases_and_the_show_answer"):
                         script.index("async fn test_lock_unlock_property_and_etag_run_against_a_webdav_server")]
        for needle in ("for alias in [\"?\", \"man\"] {", "assert_eq!(out, help, \"'{alias}' is 'help'\");",
                       "for alias in [\"quit\", \"end\", \"bye\"] {", "assert!(interp.should_exit(), \"'{alias}' is 'exit'\");",
                       "-password=hush-hush", "assert!(!text.contains(\"hush-hush\")",
                       "Some(\"hush-hush\"), \"the password comes back under sessions.key\"",
                       "assert!(store.find(\"demo\").is_none()", "run_line(&mut interp, \"show\").await",
                       "assert!(out.contains(\"SFTP subsystem\")"):
            self.assertIn(needle, aliases, needle)
        locks = script[script.index("async fn test_lock_unlock_property_and_etag_run_against_a_webdav_server"):]
        for needle in ("TestDavServer.py", "strip_prefix(\"READY \")",
                       "open dav://testuser:testpass@127.0.0.1:{port}/",
                       "lock /notes.txt -timeout=60", "assert!(out.contains(\"Locked /notes.txt with token\")",
                       ".expect_err(\"a tokenless write meets the lock\");", "assert!(refused.to_string().contains(\"423\")",
                       "assert!(ok, \"the upload under the lock carries the token: {out}\");",
                       "assert!(!ok, \"a second lock is refused: {out}\");",
                       "property /notes.txt -set=Colour=blue", "assert!(out.contains(\"Colour=blue\")",
                       "etag /notes.txt -get", "assert!(out.contains(\"No ETag\")",
                       "assert!(out.contains(\"Unlocked /notes.txt.\")",
                       ".expect(\"the unlocked path takes the stranger's write\");"):
            self.assertIn(needle, locks, needle)
        sftp = (ROOT / "crates/sshboss-engine/tests/sftp_live_cases.rs").read_text(encoding="utf-8")
        case = sftp[sftp.index("async fn test_the_md_del_and_sync_aliases_and_attr_run_against_a_server"):
                    sftp.index("async fn test_open_by_name_resolves_a_stored_site_to_the_mock_server")]
        for needle in ("\"md /home/tester/made-by-alias\"", "\"attr /home/tester/gone.txt\"",
                       "\"SizeBytes:   10\"", "\"del /home/tester/gone.txt\"",
                       "assert!(sftp.stat(\"/home/tester/gone.txt\").await.unwrap().is_none()",
                       "assert_eq!(alias, canonical, \"'sync' is 'synchronize'\");"):
            self.assertIn(needle, case, needle)
        by_name = sftp[sftp.index("async fn test_open_by_name_resolves_a_stored_site_to_the_mock_server"):]
        for needle in ("savesession mock sftp://tester@127.0.0.1:{port}/ -password=correct-horse-battery",
                       "assert!(!text.contains(\"correct-horse-battery\")",
                       "open mock -hostkey={host_sha256}", "\"ls /home/tester\"",
                       "\"open nowhere\""):
            self.assertIn(needle, by_name, needle)
        editor = (ROOT / "crates/sshboss-engine/src/editor.rs").read_text(encoding="utf-8")
        limit = editor[editor.index("async fn edit_refuses_a_file_over_editmaxsize_unless_forced"):]
        for needle in ("max_size: 4", "which exceeds 'editmaxsize' (4 bytes); pass '-force' to edit anyway.",
                       "the editor never ran: the file is as it was", "opts.force = true;",
                       "b\"caf\\xc3\\xa9\\nn\\xc3\\xa9w\\n\""):
            self.assertIn(needle, limit, needle)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        additions = {entry["name"]: entry for entry in inventory["sshboss_additions"]}
        for name in ("edit", "show", "del, md, sync, quit, end, ?, delsession", "attr", "backup",
                     "savesession / rmsession", "sessions", "presets / savepreset / rmspreset"):
            self.assertEqual(additions[name]["status"], "verified", name)
            self.assertTrue(additions[name].get("checks"), name)
            for platform in ("linux", "windows", "android"):
                self.assertTrue(additions[name]["verified_on"][platform], name)
        for name in ("lock / unlock / property", "etag"):
            # Verified since audit 376d5f5 (O4): the conditions reach the wire
            # through the command, locks hold deletes and moves, and a server
            # without them answers 405.
            self.assertEqual(additions[name]["status"], "verified", name)
            for case in ("test_lock_unlock_property_and_etag_run_against_a_webdav_server",
                         "test_etag_conditions_and_locks_reach_requests_and_a_server_without_locks_answers_405"):
                self.assertIn(case, additions[name]["checks"]["engine-script"], name)
            for platform in ("linux", "windows", "android"):
                for suite in additions[name]["verified_on"][platform]:
                    self.assertNotIn(suite, ("live-dav", "live-sftp", "unit"), (name, platform, suite))
            self.assertNotIn("What no runnable suite drives", additions[name]["notes"], name)
            self.assertNotIn("no platform has runnable evidence", additions[name]["notes"], name)
        self.assertIn("edit_round_trips_a_windows_1252_file_through_sftp",
                      additions["edit"]["checks"]["engine-editor"])
        # O3: a completed ordinary resume removes the checkpoint it consumed
        # only when the pathname still names the opened file, and the versionid
        # case shows the next resume starting from nothing.
        transfer = (ROOT / "crates/sshboss-engine/src/transfer.rs").read_text(encoding="utf-8")
        resume = transfer[transfer.index("async fn download_ordinary_resume("):transfer.index("pub async fn download_single_file(")]
        self.assertIn("if partial_path.as_os_str() != local_dest.as_os_str() {", resume)
        self.assertIn("consumed_checkpoint = sshboss_platform::file_identity(&input).map(|id| (partial_path, id));", resume)
        self.assertIn("sshboss_platform::remove_private_file_if_same(partial_path, id);", resume)
        self.assertLess(resume.index("Cannot publish resumed file"), resume.index("remove_private_file_if_same(partial_path, id)"))
        live = (ROOT / "crates/sshboss-engine/tests/sftp_live_cases.rs").read_text(encoding="utf-8")
        self.assertIn("the consumed checkpoint goes once the destination holds the whole file", live)
        # O4: the conditions, the locks' verbs and the 405 through the command.
        conditions = script[script.index("async fn test_etag_conditions_and_locks_reach_requests_and_a_server_without_locks_answers_405"):]
        for needle in ('command.env("SSHBOSS_TEST_NO_LOCK", "1")', 'etag /cond.txt -match=', 'a stale If-Match earns the server',
                       '"and on a delete: {out}"', 'Cleared ETag precondition on /cond.txt.',
                       '-nomatch={tag}', '"a stale If-None-Match allows it: {out}"',
                       '"mv /move.txt /moved.txt"', 'expect_err("a stranger\'s move under the lock")',
                       '"rm /theirs.txt"', '"and a move: {out}"',
                       '["lock /plain.txt", "unlock /plain.txt -token=opaquelocktoken:probe", "property /plain.txt -set=Colour=blue"]',
                       '"\'{line}\' meets the server\'s 405: {out}"'):
            self.assertIn(needle, conditions, needle)
        # O6: the interpreter's resume modes against a server that cuts.
        modes = script[script.index("async fn test_option_resume_modes_decide_staging_through_the_interpreter"):]
        for needle in ('.env("SSHBOSS_TEST_DROP_EVERY", "/photos/every.bin")', '"option resume off"', '"option resume 1024"',
                       '"option resume on"', '"off transfers without a staging file: {:?}", stages()',
                       '"a threshold above the size stages nothing: {:?}", stages()',
                       '"on stages under the checkpoint name: {kept:?}"', 'a resumed attempt cut again keeps the checkpoint: {kept:?}'):
            self.assertIn(needle, modes, needle)
        s3 = (ROOT / "source/linux/tests/TestS3Server.py").read_text(encoding="utf-8")
        self.assertIn('os.environ.get("SSHBOSS_TEST_DROP_EVERY", "")', s3)
        self.assertIn("status in (200, 206) and STORE.drop_every_get", s3)
        dav = (ROOT / "source/linux/tests/TestDavServer.py").read_text(encoding="utf-8")
        self.assertEqual(dav.count('os.environ.get("SSHBOSS_TEST_NO_LOCK") == "1"'), 3)
        resume_modes = next(c for c in inventory["capabilities"] if c["id"] == "transfer.resume-modes")
        self.assertIn("test_option_resume_modes_decide_staging_through_the_interpreter",
                      resume_modes["checks"]["engine-script"])
        # The backup command and the versions command had cases written after
        # the first push of this cycle: the backup password is passed to the
        # interpreter rather than through the shared process environment.
        backup = script[script.index("async fn backup_export_then_import_restores_the_stored_sites_under_the_backup_password"):
                        script.index("async fn versions_lists_an_s3_objects_versions_through_the_interpreter")]
        for needle in ('out.contains("Syntax: backup export <file> | import <file>.")',
                       'assert!(!ok, "without the independent password the export is refused: {out}");',
                       'interp.set_backup_password(Zeroizing::new("independent-backup-passphrase".to_string()));',
                       'Full backup exported to', 'bytes.windows(9).any(|window| window == b"hush-hush")',
                       'out.contains("Cannot restore backup from")', 'Full backup restored from',
                       'Some("hush-hush"), "with its password"'):
            self.assertIn(needle, backup, needle)
        self.assertNotIn("set_var(", script[-6000:], "the backup case does not touch the process environment")
        versions = script[script.index("async fn versions_lists_an_s3_objects_versions_through_the_interpreter"):]
        for needle in ('arg(tests.join("TestS3Server.py"))', '.env("SSHBOSS_TEST_SEED", "1")',
                       '"open s3://AKIDTEST:testsecret42@127.0.0.1:{port}/photos -hostkey=*"',
                       '"Syntax: versions [<object-or-prefix>]"',
                       "No S3 object versions found for '/photos/absent.bin'.",
                       'rows[0].starts_with("latest") && rows[0].contains("  14  ")',
                       'rows[1].starts_with("version") && rows[1].contains("  5  ")',
                       'assert_ne!(ids[0], ids[1]'):
            self.assertIn(needle, versions, needle)
        self.assertIn("backup_export_then_import_restores_the_stored_sites_under_the_backup_password",
                      additions["backup"]["checks"]["engine-script"])
        capabilities = {row["id"]: row for row in inventory["capabilities"]}
        self.assertIn("backup_export_then_import_restores_the_stored_sites_under_the_backup_password",
                      capabilities["backup.full-export-import"]["checks"]["engine-script"])
        # The -versionid= switch on get and rm, and the per-version staging
        # the S3 versions entry named: the fixture drops the first version's
        # download once, and the second version's download to the same
        # destination neither continues nor consumes that partial.
        staged = script[script.index("async fn get_and_rm_honour_versionid_and_two_versions_keep_separate_resume_stages"):]
        for needle in ('.env("SSHBOSS_TEST_DROP_ONCE", "/photos/big.bin")',
                       '"get /photos/notes.txt -versionid={older} {tmp_text}/old.txt"',
                       'assert_eq!(std::fs::read(tmp.path().join("old.txt")).unwrap(), b"first", "as it was")',
                       'assert_eq!(std::fs::read(tmp.path().join("new.txt")).unwrap(), b"second, longer"',
                       'assert!(!ok && out.contains("does not exist"), "{out}")',
                       '.filter(|name| name.starts_with("big.bin.filepart.v"))',
                       'assert!(kept_len > 0 && kept_len < 100 * 1024',
                       'assert_eq!(newest_bytes, vec![b\'b\'; 100 * 1024]',
                       'assert_eq!(stages(), kept,',
                       'assert_eq!(std::fs::read(tmp.path().join("big.bin")).unwrap(), vec![b\'a\'; 100 * 1024]',
                       'a completed resume leaves no checkpoint',
                       'assert!(ok, "the older version downloads again from nothing: {out}");',
                       '"rm /photos/notes.txt -versionid={newest}"',
                       'assert_eq!(left, vec![older.clone()]',
                       'rows[0].starts_with("delete marker") && rows[0].contains("  -  ")'):
            self.assertIn(needle, staged, needle)
        self.assertEqual(additions["S3 object versions"]["status"], "verified")
        self.assertEqual(additions["S3 object versions"]["checks"]["engine-script"],
                         ["versions_lists_an_s3_objects_versions_through_the_interpreter",
                          "get_and_rm_honour_versionid_and_two_versions_keep_separate_resume_stages"])
        for platform in ("linux", "windows", "android"):
            self.assertEqual(additions["S3 object versions"]["verified_on"][platform], ["engine-script", "proto-dav-s3"])
        self.assertNotIn("What no runnable suite drives", additions["S3 object versions"]["notes"])
        verified = [entry for entry in inventory["sshboss_additions"] if entry["status"] == "verified"]
        self.assertEqual(len(verified), 13, "every addition verified since audit 376d5f5 (O4)")
        partial = sorted(entry["name"] for entry in inventory["sshboss_additions"] if entry["status"] == "partial")
        self.assertEqual(partial, [])

    def test_the_live_scp_case_on_the_android_host_is_pinned(self):
        """Audit 32e1974, N5: the Android job's host runs the live SCP case.

        The host step skips every live_ case, so the SCP row had no Android
        evidence for the recursive tree streams. The signed job runs the one
        case the host can run - paramiko and the OpenSSH scp are both there -
        with --require-one-test, after its paramiko install; the row cites
        service under android, and Windows stays the platform citing the unit
        cases only.
        """
        workflow = (ROOT / ".github/workflows/android-build.yml").read_text(encoding="utf-8")
        step = workflow[workflow.index("Run the live SCP tree case against the real scp on this host"):]
        step = step[:step.index("- name: Enable emulator acceleration")]
        self.assertIn('SSHBOSS_LIVE_SCP: "1"', step)
        self.assertIn("--require-one-test cargo test -p sshboss-service --lib tests::live_scp_recursive_streams_carry_trees_between_the_real_openssh_scp -- --exact",
                      step)
        signed = workflow[workflow.index("name: Signed Android release APK"):]
        self.assertLess(signed.index("Install SSH fixture dependency"), signed.index("Run the live SCP tree case"),
                        "paramiko is installed before the case that needs it")
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(r for r in inventory["capabilities"] if r["id"] == "scp.curl-file-transfer")
        self.assertIn("service", row["verified_on"]["android"])
        for suite in ("engine-scp", "proto-scp", "proto-ssh"):
            self.assertIn(suite, row["verified_on"]["android"])
        self.assertNotIn("service", row["verified_on"]["windows"])
        self.assertIn("32e1974", row["gap"])
        self.assertNotIn("Windows and Android cite the unit cases only", row["gap"])

    def test_the_refused_drop_hand_off_is_pinned(self):
        """Audit 32e1974, N7: the drop hand-off's warning is produced by a case.

        The delivery and its warning are one function that takes the emit as an
        argument; the window handler passes its own, and the case one that
        refuses. The warning names the count and the reason and never a path.
        The ledger row cites the case under shell-bridge for Linux and Windows.
        """
        lib = (ROOT / "crates/sshboss-tauri/src/lib.rs").read_text(encoding="utf-8")
        deliver = lib[lib.index("pub fn deliver_drop_paths("):lib.index("#[cfg(test)]\nmod tests {")]
        for needle in ("emit: impl FnOnce(&str, serde_json::Value) -> Result<(), String>",
                       "emit(\"native:file-drop\", payload)",
                       "\"Warning: a drop of {} path(s) could not be handed to the page ({error}); nothing will be queued for it.\",",
                       "paths.len()"):
            self.assertIn(needle, deliver, needle)
        self.assertNotIn("to_string_lossy()", deliver[deliver.index("Err(error)"):], "the warning never carries a path")
        handler = lib[lib.index("tauri::DragDropEvent::Drop { paths, position }"):lib.index(".invoke_handler(")]
        self.assertIn("deliver_drop_paths(|name, payload| window.emit(name, payload).map_err(|e| e.to_string()), &paths, (position.x, position.y))", handler)
        self.assertIn("eprintln!(\"{warning}\");", handler)
        case = lib[lib.index("fn a_refused_drop_hand_off_is_reported_with_the_count_and_the_reason_and_never_a_path"):]
        for needle in ("deliver_drop_paths(|_, _| Err(\"webview gone\".to_string()), &paths, (10.0, 20.0))",
                       "assert!(!warning.contains(\"secret-plan\")",
                       "assert_eq!(payload[\"paths\"], json!([",
                       "assert!(delivered.is_none()"):
            self.assertIn(needle, case[:2500], needle)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(r for r in inventory["capabilities"] if r["id"] == "gui.native-path-drop")
        self.assertIn("a_refused_drop_hand_off_is_reported_with_the_count_and_the_reason_and_never_a_path",
                      row["checks"]["shell-bridge"])
        for platform in ("linux", "windows"):
            self.assertIn("shell-bridge", row["verified_on"][platform])
        self.assertIn("32e1974", row["gap"])
        self.assertNotIn("has never been produced", row["gap"])

    def test_the_proxy_isolation_end_to_end_is_pinned(self):
        """Audit 32e1974, N8: isolation observed through a real relay.

        The upstream proxy fixture runs as SOCKS5 and as HTTP CONNECT with the
        mock SSH server as the target. The policy's relay - build_proxy_config's
        ProxyConfig, what every SSH-family dialer is fed by - is used and the
        relay's report holds AUTH then CONNECT for the target; an excluded
        spelling gets a direct session and the relay hears nothing; the same
        spelling not excluded goes through the relay by name. The ledger row
        cites the case under engine-url-raw on every platform, and says why the
        reqwest-based protocols' HTTP leg is not this case.
        """
        source = (ROOT / "crates/sshboss-engine/src/url_and_raw.rs").read_text(encoding="utf-8")
        case = source[source.index("async fn a_proxied_sites_traffic_is_seen_by_the_relay_and_a_bypassed_spelling_is_not"):
                      source.index("fn invalid_proxy_policy_does_not_silently_choose_bypass_or_default_port")]
        for needle in ('start_mock_ssh_server_with(\n            0x82,',
                       '[("SSHBOSS_TEST_PROXY_KIND", kind), ("SSHBOSS_TEST_PROXY_AUTH", "proxyuser:proxypass")]',
                       'for (kind, method) in [("socks5", ProxyKind::Socks5), ("http", ProxyKind::HttpConnect)]',
                       'build_proxy_config(&policy("127.0.0.1")).expect("a valid policy").expect("the policy names the relay")',
                       'SftpClientSession::connect(ProtocolScheme::Sftp, &ssh_cfg("127.0.0.1", Some(through)), None, 0)',
                       'assert_eq!(line, format!("CONNECT 127.0.0.1:{ssh_port}"), "{kind}");',
                       'assert!(before.iter().any(|seen| seen == "AUTH proxyuser")',
                       'excluded.raw_fields.insert("proxy_exclude".into(), "localhost".into());',
                       'assert!(bypassed.is_none(), "{kind}: the exclude list names this spelling");',
                       'assert!(stray.is_empty(), "{kind}: nothing reached the relay for the bypassed spelling: {stray:?}");',
                       'assert_eq!(line, format!("CONNECT localhost:{ssh_port}"), "{kind}");'):
            self.assertIn(needle, case, needle)
        self.assertNotIn("TestDavServer.py", case, "the HTTP relay answers CONNECT only; a plain-http WebDAV target would not pass it")
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(r for r in inventory["capabilities"] if r["id"] == "security.proxy-isolation")
        self.assertIn("a_proxied_sites_traffic_is_seen_by_the_relay_and_a_bypassed_spelling_is_not",
                      row["checks"]["engine-url-raw"])
        for platform in ("linux", "windows", "android"):
            self.assertIn("engine-url-raw", row["verified_on"][platform])
        self.assertIn("32e1974", row["gap"])
        self.assertNotIn("What remains is isolation observed end to end", row["gap"])

    def test_the_synchronize_acknowledgement_is_pinned(self):
        """Audit 376d5f5, O14: a synchronize asks for the guard's acknowledgement.

        The guard, the service check and the GUI re-post read one scheme list
        (`staged_publish_for`), the run carries the family's own flag, the
        refusal sets `staged_publish_risk` like the granted-folder reply, and
        the page asks and posts again with `accept_staged_publish_risk`. The
        ledger cites the service cases through a suite that runs on linux and
        windows; the GUI string is in all four catalogs.
        """
        engine = (ROOT / "crates/sshboss-engine/src/transfer.rs").read_text(encoding="utf-8")
        service = (ROOT / "crates/sshboss-service/src/lib.rs").read_text(encoding="utf-8")
        gui = (ROOT / "source/gui/web/index.html").read_text(encoding="utf-8")
        self.assertIn("pub enum StagedPublish {\n    Sftp,\n    Ftp,\n}", engine)
        self.assertIn("pub fn staged_publish_for(scheme: ProtocolScheme) -> Option<StagedPublish> {", engine)
        self.assertIn("ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh => Some(StagedPublish::Sftp),", engine)
        self.assertIn("ProtocolScheme::Ftp | ProtocolScheme::Ftps | ProtocolScheme::Ftpes => Some(StagedPublish::Ftp),", engine)
        guard = engine[engine.index("pub async fn upload_single_file("):engine.index("pub async fn download_directory_recursive(")]
        self.assertIn("    if staged_publish_for(session.scheme()).is_some()" + chr(10) + "        && !flags.no_clobber && !flags.ftp_risky_publish && !flags.sftp_risky_publish {", guard, "the guard asks the one list")
        self.assertEqual(guard.count("staged_publish_for("), 1, "the guard asks it once")
        self.assertIn("if opts.mode != sshboss_engine::sync_planner::SyncMode::Local {" + chr(10)
                     + "            match Self::staged_publish_acknowledgement(&body, session.scheme()) {", service,
                  "a download never uploads, so it is not asked")
        self.assertEqual(service.count("fn staged_publish_acknowledgement("), 1)
        self.assertIn("let Some(publish) = sshboss_engine::transfer::staged_publish_for(scheme) else {", service)
        self.assertIn('if !body.get("accept_staged_publish_risk").and_then(Value::as_bool).unwrap_or(false) {', service)
        self.assertIn('"staged_publish_risk": true,', service)
        self.assertIn("fn a_synchronize_acknowledgement_follows_the_guards_scheme_list()", service)
        self.assertIn("fn a_gui_synchronize_over_sftp_is_acknowledged_once_then_publishes_through_the_guard()", service)
        self.assertIn('let download = svc.dispatch_async(run(json!({"tab": id, "local_dir": local, "remote_dir": "/sync", "mode": "local"}))).await;', service)
        self.assertIn("if (result && result.staged_publish_risk) {", gui)
        self.assertIn("settings.accept_staged_publish_risk = true;", gui)
        self.assertIn("async function runSynchronization() {", gui)
        run = gui[gui.index("async function runSynchronization() {"):]
        run = run[:run.index("\n  }\n")]
        self.assertEqual(run.count("apiPost('/api/sync/run', settings)"), 3, "one post, and a re-post per acknowledgement")
        for loc in ("en", "es", "fr", "de"):
            catalog = json.loads((ROOT / f"source/gui/locales/{loc}.json").read_text(encoding="utf-8"))
            self.assertIn("Publishing over SFTP, SCP, SSH or FTP replaces existing files through the server's staged mode; another file may be overwritten. Continue?", catalog, loc)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(c for c in inventory["capabilities"] if c["id"] == "sync.one-way")
        for name in ("a_synchronize_acknowledgement_follows_the_guards_scheme_list",
                     "a_gui_synchronize_over_sftp_is_acknowledged_once_then_publishes_through_the_guard"):
            self.assertIn(name, row["checks"]["service"], name)
        audit = (ROOT / "docs/incomplete-feature-audit-376d5f5.md").read_text(encoding="utf-8")
        self.assertIn("| O14 |", audit)
        self.assertIn("### O14 -", audit)

    def test_the_kerberos_expired_ticket_and_cross_realm_case_is_pinned(self):
        """Audit 376d5f5, O9: expired tickets and cross-realm trust in engine-kerberos."""
        script = (ROOT / "tools/live_kerberos_ci.sh").read_text(encoding="utf-8")
        for needle in (
            "partner_realm=PARTNER.TEST",
            "untrusted_realm=UNTRUSTED.TEST",
            'kadmin.local -r "$partner_realm" -q "addprinc -pw $xrealm_pw krbtgt/$realm@$partner_realm"',
            'kadmin.local -r "$realm" -q "addprinc -pw $xrealm_pw krbtgt/$realm@$partner_realm"',
            'krb5kdc -n -r "$realm" -r "$partner_realm" -r "$untrusted_realm"',
            'KRB5CCNAME="FILE:$root/expired.ccache" kinit -l 1s -k -t "$root/user.keytab"',
            'export SSHBOSS_KRB_EXPIRED_CACHE="FILE:$root/expired.ccache"',
            'export SSHBOSS_KRB_PARTNER_CACHE="FILE:$root/partner.ccache"',
            'export SSHBOSS_KRB_PARTNER_UNMAPPED_CACHE="FILE:$root/partner-other.ccache"',
            'export SSHBOSS_KRB_UNTRUSTED_CACHE="FILE:$root/untrusted.ccache"',
            "--test-threads=1",
        ):
            self.assertIn(needle, script, needle)
        self.assertNotIn("krbtgt/$realm@$untrusted_realm", script)
        rust = (ROOT / "crates/sshboss-engine/tests/live_kerberos.rs").read_text(encoding="utf-8")
        for needle in (
            "async fn live_kerberos_expired_ticket_and_cross_realm_trust()",
            '"expired credentials must not authenticate"',
            '"foreign realm without a shared krbtgt trust key must not authenticate"',
            '"unmapped principal of a trusted realm must not authenticate"',
            "krbtgt/PARTNER.TEST@PARTNER.TEST",
            "krbtgt/SSHBOSS.TEST@PARTNER.TEST",
            "host/sshboss-fixture.invalid@SSHBOSS.TEST",
        ):
            self.assertIn(needle, rust, needle)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(c for c in inventory["capabilities"] if c["id"] == "security.gssapi-and-tunnels")
        self.assertIn("live_kerberos_expired_ticket_and_cross_realm_trust", row["checks"]["engine-kerberos"])
        self.assertNotIn("Expired tickets, cross-realm trust", row["gap"])
        self.assertNotIn("no cross-realm trust and no expired ticket ran anywhere", row["notes"])
        audit = (ROOT / "docs/incomplete-feature-audit-376d5f5.md").read_text(encoding="utf-8")
        self.assertIn("| O9 |", audit)
        self.assertIn("### O9 -", audit)

    def test_o12_webdav_preset_round_trip_and_option_verified_are_pinned(self):
        """Audit 376d5f5, O12: WebDAV preset ASCII round trip and fail-closed site presets."""
        script_rs = (ROOT / "crates/sshboss-engine/src/script.rs").read_text(encoding="utf-8")
        for needle in (
            'if spec.preset_name.eq_ignore_ascii_case("off")',
            'store.match_transfer(',
            'fn parse_transfer_command_args_for_item(',
        ):
            self.assertIn(needle, script_rs, needle)
        cases = (ROOT / "crates/sshboss-engine/tests/script_engine_cases.rs").read_text(encoding="utf-8")
        self.assertIn(
            "async fn test_transfer_preset_drives_ascii_and_loads_with_the_site_over_webdav()",
            cases,
        )
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        self.assertEqual(inventory["commands"]["option"]["status"], "verified")
        for cid in ("transfer.ascii-automatic", "transfer.presets"):
            row = next(c for c in inventory["capabilities"] if c["id"] == cid)
            self.assertNotIn("live-dav", row["checks"])
            self.assertIn(
                "test_transfer_preset_drives_ascii_and_loads_with_the_site_over_webdav",
                row["checks"]["engine-script"],
            )
            for plat in ("linux", "windows", "android"):
                self.assertNotIn("live-dav", row["verified_on"][plat])
        audit = (ROOT / "docs/incomplete-feature-audit-376d5f5.md").read_text(encoding="utf-8")
        self.assertIn("### O12 -", audit)

    def test_o11_every_named_automation_action_case_is_pinned(self):
        """Audit 376d5f5, O11: every named action in ACTIONS is dispatched against its fixture."""
        service_rs = (ROOT / "crates/sshboss-service/src/lib.rs").read_text(encoding="utf-8")
        for needle in (
            "async fn every_named_automation_action_runs_against_its_fixture_and_answers_its_route()",
            "svc.dispatch_automation_async(&wire)",
            "crate::automation_script::ACTIONS",
            "seen_actions, expected",
        ):
            self.assertIn(needle, service_rs, needle)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(c for c in inventory["capabilities"] if c["id"] == "automation.literal-gui-command")
        self.assertIn(
            "every_named_automation_action_runs_against_its_fixture_and_answers_its_route",
            row["checks"]["service"],
        )
        self.assertNotIn("what is left is the per-command evidence", row["gap"])
        audit = (ROOT / "docs/incomplete-feature-audit-376d5f5.md").read_text(encoding="utf-8")
        self.assertIn("### O11 -", audit)

    def test_o10_saf_chunked_append_and_resume_refusal_are_pinned(self):
        """Audit 376d5f5, O10: chunked SAF append is wired while verified resume stays refused."""
        platform_rs = (ROOT / "crates/sshboss-platform/src/lib.rs").read_text(encoding="utf-8")
        for needle in (
            "fn supports_saf_append(&self) -> bool",
            "fn append_from_file(&self, staged_path: &Path, dest: &str) -> Result<u64, PlatformError>",
            "fn saf_chunked_append_streams_onto_existing_and_creates_missing_without_whole_reads()",
        ):
            self.assertIn(needle, platform_rs, needle)
        transfer_rs = (ROOT / "crates/sshboss-engine/src/transfer.rs").read_text(encoding="utf-8")
        self.assertIn("pub fn append_staged_file_to_saf(", transfer_rs)
        service_rs = (ROOT / "crates/sshboss-service/src/lib.rs").read_text(encoding="utf-8")
        self.assertIn(
            "async fn saf_session_append_downloads_in_binary_and_ascii_uploads_from_saf_and_enforces_risk_and_caps()",
            service_rs,
        )
        self.assertNotIn("VERIFIED_RESUME_OR_APPEND_UNSUPPORTED_FOR_GRANTED_FOLDERS", service_rs)
        inventory = json.loads((ROOT / "docs/upstream-parity.json").read_text(encoding="utf-8"))
        row = next(c for c in inventory["capabilities"] if c["id"] == "platform.android-saf-session-transfers")
        self.assertIn(
            "saf_chunked_append_streams_onto_existing_and_creates_missing_without_whole_reads",
            row["checks"]["platform-saf"],
        )
        self.assertIn(
            "saf_session_append_downloads_in_binary_and_ascii_uploads_from_saf_and_enforces_risk_and_caps",
            row["checks"]["service"],
        )
        audit = (ROOT / "docs/incomplete-feature-audit-376d5f5.md").read_text(encoding="utf-8")
        self.assertIn("### O10 -", audit)


if __name__ == "__main__":
    unittest.main()
