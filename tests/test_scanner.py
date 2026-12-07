"""Launch-Safe scanner test suite (stdlib unittest). Run from repo root: python -m unittest -v"""
import ast
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCANNER = os.path.join(ROOT, "scanner", "launchsafe.py")
sys.path.insert(0, os.path.join(ROOT, "scanner"))

import launchsafe  # noqa: E402
from . import fixtures  # noqa: E402


def _matches(exp, f):
    return (f.check == exp["check"] and f.file == exp["file"] and f.severity == exp["severity"]
            and (not exp.get("match") or exp["match"] in f"{f.title} {f.evidence}"))


def _report(name, manifest, findings):
    missing = [e for e in manifest if not any(_matches(e, f) for f in findings)]
    found = len(manifest) - len(missing)
    pct = 100.0 * found / len(manifest) if manifest else 100.0
    c = launchsafe.counts(findings)
    sys.stderr.write(f"\n[{name}] planted issues detected: {found}/{len(manifest)} ({pct:.0f}%)"
                     f" | findings HIGH={c['HIGH']} MEDIUM={c['MEDIUM']} LOW={c['LOW']}\n")
    for e in missing:
        sys.stderr.write(f"    MISSED: {e}\n")
    return missing


class FixtureScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="launchsafe-test-")
        cls.apps, cls.manifests, cls.results = {}, {}, {}
        for name, build in fixtures.BUILDERS.items():
            path = os.path.join(cls.tmp, name)
            os.makedirs(path)
            cls.manifests[name] = build(path)
            with open(os.path.join(cls.tmp, f"{name}.expected-findings.json"), "w") as fh:
                json.dump(cls.manifests[name], fh, indent=2)
            cls.apps[name] = path
            cls.results[name] = launchsafe.scan(path)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ---- 100% detection of planted issues ---------------------------------
    def _assert_all_planted_found(self, name):
        manifest = self.manifests[name]
        self.assertGreater(len(manifest), 0)
        missing = _report(name, manifest, self.results[name].findings)
        self.assertEqual(missing, [], f"{name}: planted issues not detected")

    def test_lovable_style_all_planted_issues_detected(self):
        self._assert_all_planted_found("lovable-style")

    def test_bolt_style_all_planted_issues_detected(self):
        self._assert_all_planted_found("bolt-style")

    def test_clean_app_has_zero_high(self):
        findings = self.results["clean"].findings
        _report("clean", [], findings)
        high = [f for f in findings if f.severity == "HIGH"]
        self.assertEqual(high, [], f"clean app produced HIGH findings: {high}")

    def test_clean_app_no_medium_false_positives(self):
        med = [f for f in self.results["clean"].findings if f.severity == "MEDIUM"]
        self.assertEqual(med, [])

    def test_skipped_dirs_not_scanned(self):
        for f in self.results["clean"].findings:
            self.assertFalse(f.file.startswith(("node_modules/", "dist/")), f)

    def test_finding_shape(self):
        for name in ("lovable-style", "bolt-style"):
            for f in self.results[name].findings:
                self.assertRegex(f.id, r"^LS-\d{3}$")
                self.assertIn(f.severity, ("HIGH", "MEDIUM", "LOW"))
                self.assertGreaterEqual(f.line, 1)
                self.assertTrue(f.fix)
                self.assertTrue(f.evidence)

    def test_api_heuristic_is_flagged_for_manual_verification(self):
        api = [f for f in self.results["bolt-style"].findings if f.check == "API-NO-AUTH"]
        self.assertTrue(api)
        for f in api:
            self.assertIn("verify manually", f.note.lower())

    # ---- CLI, exit codes, masking -----------------------------------------
    def _run_cli(self, name):
        out_json = os.path.join(self.tmp, f"{name}.report.json")
        out_md = os.path.join(self.tmp, f"{name}.report.md")
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        proc = subprocess.run([sys.executable, SCANNER, self.apps[name], "--json", out_json,
                               "--md", out_md], capture_output=True, text=True,
                              encoding="utf-8", env=env, timeout=120)
        with open(out_json, encoding="utf-8") as fh:
            js = fh.read()
        with open(out_md, encoding="utf-8") as fh:
            md = fh.read()
        return proc, js, md

    def test_cli_exit_codes(self):
        for name, expected in (("lovable-style", 1), ("bolt-style", 1), ("clean", 0)):
            proc, js, _ = self._run_cli(name)
            self.assertEqual(proc.returncode, expected, proc.stderr)
            data = json.loads(js)
            self.assertEqual(data["mode"], "static-only")
            self.assertEqual(len(data["findings"]), sum(data["counts"].values()))

    def test_no_full_secret_in_any_output(self):
        secrets = fixtures.fake_secrets()
        for name in ("lovable-style", "bolt-style", "clean"):
            proc, js, md = self._run_cli(name)
            blob = proc.stdout + proc.stderr + js + md
            for key, value in secrets.items():
                self.assertNotIn(value, blob, f"{name}: full secret '{key}' leaked in output")
            # the JWT signature and payload segments must not leak either
            for part in secrets["service_jwt"].split(".")[1:]:
                self.assertNotIn(part, blob)


class UnitTests(unittest.TestCase):
    def test_mask_never_reveals_more_than_quarter(self):
        v = fixtures.fake_secrets()["stripe_live"]
        m = launchsafe.mask_secret(v, 8)
        self.assertNotIn(v, m)
        self.assertLessEqual(len(m.split("*")[0]), len(v) // 4)

    def test_anon_jwt_not_flagged(self):
        tmp = tempfile.mkdtemp()
        try:
            with open(os.path.join(tmp, "a.ts"), "w") as fh:
                fh.write(f"const k = '{fixtures.fake_jwt('anon')}';\n")
            self.assertEqual(launchsafe.scan(tmp).findings, [])
        finally:
            shutil.rmtree(tmp)

    def test_env_ignored_but_tracked_in_git_index(self):
        tmp = tempfile.mkdtemp()
        try:
            with open(os.path.join(tmp, ".gitignore"), "w") as fh:
                fh.write(".env\n")
            with open(os.path.join(tmp, ".env"), "w") as fh:
                fh.write("FOO=bar\n")
            os.makedirs(os.path.join(tmp, ".git"))
            path = b".env"
            entry = b"\x00" * 60 + struct.pack(">H", len(path)) + path
            entry += b"\x00" * (8 - len(entry) % 8)
            with open(os.path.join(tmp, ".git", "index"), "wb") as fh:
                fh.write(b"DIRC" + struct.pack(">II", 2, 1) + entry)
            checks = {f.check for f in launchsafe.scan(tmp).findings}
            self.assertIn("ENV-TRACKED", checks)
            self.assertNotIn("ENV-NOT-IGNORED", checks)
        finally:
            shutil.rmtree(tmp)

    def test_inline_ignore_marker(self):
        tmp = tempfile.mkdtemp()
        try:
            with open(os.path.join(tmp, "a.ts"), "w") as fh:
                fh.write(f"const k = '{fixtures.fake_secrets()['aws_access']}'; // launchsafe-ignore\n")
            self.assertEqual(launchsafe.scan(tmp).findings, [])
        finally:
            shutil.rmtree(tmp)

    def test_scanner_has_no_network_imports(self):
        with open(SCANNER, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        banned = {"socket", "urllib", "http", "requests", "ssl", "ftplib", "smtplib", "subprocess"}
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for n in names:
                self.assertNotIn(n.split(".")[0], banned, f"scanner imports {n}")


if __name__ == "__main__":
    unittest.main()
