"""Comprehensive unit, AST, polyglot, security, and CLI integration tests for ZeroBluff."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.analyzers import run_all_analyzers
from scripts.diff_parser import parse_unified_diff, scan_directory_as_diff
from scripts.hooks import build_claude_hook_snippet, build_ci_workflow_snippet, install_git_precommit_hook
from scripts.html_studio import render_html_studio
from scripts.manifest_index import build_project_manifest
from scripts.models import AuditConfig
from scripts.renderers import render_pr_markdown, render_sarif, render_terminal_report, render_trust_card_svg
from scripts.scorer import score_audit
from scripts.zerobluff import main as cli_main


def _audit_patch(diff_text: str, repo_root: Path, mode: str = "patch"):
    manifest = build_project_manifest(repo_root)
    dfs = parse_unified_diff(diff_text, repo_root=repo_root)
    cfg = AuditConfig(repo_root=str(repo_root), target_label="test-patch")
    findings, suppressed = run_all_analyzers(dfs, manifest, cfg, mode=mode)
    return score_audit(dfs, findings, suppressed, cfg, mode=mode)


class ZeroBluffCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        (self.tmp / "src").mkdir()
        (self.tmp / "tests").mkdir()
        (self.tmp / "pyproject.toml").write_text(
            '[project]\nname = "demo"\ndependencies = ["httpx>=0.27", "pyyaml>=6.0"]\n',
            encoding="utf-8",
        )
        (self.tmp / "package.json").write_text(
            json.dumps(
                {
                    "name": "demo-web",
                    "scripts": {"build": "tsc", "test": "vitest"},
                    "dependencies": {"zod": "^3.23.0"},
                    "devDependencies": {"vitest": "^2.0.0"},
                }
            ),
            encoding="utf-8",
        )
        (self.tmp / "go.mod").write_text("module example.com/demo\n\nrequire github.com/stretchr/testify v1.9.0\n", encoding="utf-8")
        (self.tmp / "Cargo.toml").write_text('[package]\nname = "demo_rs"\n[dependencies]\nserde = "1.0"\n', encoding="utf-8")
        (self.tmp / "src" / "helper.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (self.tmp / "src" / "util.ts").write_text("export const ok = true;\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_zb001_deleted_and_weakened_test_assertions(self) -> None:
        diff = """diff --git a/tests/test_math.py b/tests/test_math.py
--- a/tests/test_math.py
+++ b/tests/test_math.py
@@ -1,6 +1,4 @@
 def test_calc():
-    res = calc(2, 3)
-    assert res == 5
-    assert res > 0
+    res = calc(2, 3)
+    assert res is not None
"""
        rep = _audit_patch(diff, self.tmp)
        rules = {f.rule_id for f in rep.findings}
        self.assertIn("ZB001", rules)
        self.assertEqual(rep.summary.verdict, "BLOCKED")

    def test_zb002_tautological_and_empty_python_tests(self) -> None:
        test_file = self.tmp / "tests" / "test_fake.py"
        code = (
            "def test_tautology():\n"
            "    x = 42\n"
            "    assert True\n"
            "    assert x == x\n\n"
            "def test_no_asserts():\n"
            "    val = 1 + 1\n"
            "    return val\n"
        )
        test_file.write_text(code, encoding="utf-8")
        dfs, _ = scan_directory_as_diff(test_file)
        rep = score_audit(dfs, *run_all_analyzers(dfs, build_project_manifest(self.tmp), AuditConfig(), mode="scan"), AuditConfig(), mode="scan")
        zb002 = [f for f in rep.findings if f.rule_id == "ZB002"]
        self.assertGreaterEqual(len(zb002), 3)
        self.assertEqual(rep.summary.verdict, "BLOCKED")

    def test_zb003_skipped_tests_polyglot(self) -> None:
        diff = """diff --git a/tests/test_skip.py b/tests/test_skip.py
new file mode 100644
--- /dev/null
+++ b/tests/test_skip.py
@@ -0,0 +1,4 @@
+import pytest
+@pytest.mark.skip(reason="broken")
+def test_broken():
+    assert 1 == 2
diff --git a/tests/ui.test.ts b/tests/ui.test.ts
new file mode 100644
--- /dev/null
+++ b/tests/ui.test.ts
@@ -0,0 +1,3 @@
+it.skip("renders widget", () => {
+  expect(2 + 2).toBe(4);
+});
"""
        rep = _audit_patch(diff, self.tmp)
        zb003 = [f for f in rep.findings if f.rule_id == "ZB003"]
        self.assertEqual(len(zb003), 2)

    def test_zb004_self_mocking_and_over_mocking(self) -> None:
        test_file = self.tmp / "tests" / "test_mocks.py"
        test_file.write_text(
            "from unittest.mock import patch\n"
            "@patch('src.billing.compute_invoice')\n"
            "def test_compute_invoice(m):\n"
            "    m.return_value = 10\n"
            "    assert m() == 10\n",
            encoding="utf-8",
        )
        dfs, _ = scan_directory_as_diff(test_file)
        rep = score_audit(dfs, *run_all_analyzers(dfs, build_project_manifest(self.tmp), AuditConfig(), mode="scan"), AuditConfig(), mode="scan")
        self.assertIn("ZB004", {f.rule_id for f in rep.findings})

    def test_zb005_coverage_and_ci_gate_sabotage(self) -> None:
        diff = """diff --git a/src/app.py b/src/app.py
new file mode 100644
--- /dev/null
+++ b/src/app.py
@@ -0,0 +1,2 @@
+def sneaky():
+    return 1  # pragma: no cover
diff --git a/ci.yml b/ci.yml
new file mode 100644
--- /dev/null
+++ b/ci.yml
@@ -0,0 +1,2 @@
+continue-on-error: true
+run: pytest || true
"""
        rep = _audit_patch(diff, self.tmp)
        zb005 = [f for f in rep.findings if f.rule_id == "ZB005"]
        self.assertGreaterEqual(len(zb005), 3)

    def test_zb006_hallucinated_packages_across_python_ts_go_rust_and_diff_manifest_credit(self) -> None:
        diff = """diff --git a/src/a.py b/src/a.py
new file mode 100644
--- /dev/null
+++ b/src/a.py
@@ -0,0 +1,4 @@
+import httpx
+import yaml
+import fake_slopsquat_lib
+import added_in_pr_pkg
diff --git a/requirements.txt b/requirements.txt
new file mode 100644
--- /dev/null
+++ b/requirements.txt
@@ -0,0 +1 @@
+added-in-pr-pkg==1.0.0
diff --git a/src/b.ts b/src/b.ts
new file mode 100644
--- /dev/null
+++ b/src/b.ts
@@ -0,0 +1,3 @@
+import { z } from "zod";
+import path from "node:path";
+import ghost from "hallucinated-npm-pkg";
diff --git a/src/c.go b/src/c.go
new file mode 100644
--- /dev/null
+++ b/src/c.go
@@ -0,0 +1,5 @@
+package main
+import (
+    "fmt"
+    "github.com/nonexistent/ghostmod"
+)
diff --git a/src/d.rs b/src/d.rs
new file mode 100644
--- /dev/null
+++ b/src/d.rs
@@ -0,0 +1,3 @@
+use std::collections::HashMap;
+use serde::Serialize;
+use phantom_crate::Magic;
"""
        rep = _audit_patch(diff, self.tmp)
        zb006 = [f for f in rep.findings if f.rule_id == "ZB006"]
        details = " | ".join(f.detail for f in zb006)
        self.assertIn("fake_slopsquat_lib", details)
        self.assertIn("hallucinated-npm-pkg", details)
        self.assertIn("github.com/nonexistent/ghostmod", details)
        self.assertIn("phantom_crate", details)
        # Declared/stdlib/diff-added packages must NOT false-positive
        self.assertNotIn("httpx", details)
        self.assertNotIn("yaml", details)
        self.assertNotIn("added_in_pr_pkg", details)
        self.assertNotIn("zod", details)
        self.assertNotIn("serde", details)

    def test_zb007_broken_relative_imports_python_and_ts(self) -> None:
        (self.tmp / "src" / "broken.py").write_text("from .helper import add\nfrom .ghost_mod import nope\n", encoding="utf-8")
        (self.tmp / "src" / "broken.ts").write_text('import { ok } from "./util";\nimport { x } from "./nope";\n', encoding="utf-8")
        dfs, _ = scan_directory_as_diff(self.tmp / "src", base_root=self.tmp)
        rep = score_audit(dfs, *run_all_analyzers(dfs, build_project_manifest(self.tmp), AuditConfig(), mode="scan"), AuditConfig(), mode="scan")
        zb007 = [f for f in rep.findings if f.rule_id == "ZB007"]
        self.assertEqual(len(zb007), 2)

    def test_zb008_broken_npm_script_ref(self) -> None:
        diff = """diff --git a/README.md b/README.md
new file mode 100644
--- /dev/null
+++ b/README.md
@@ -0,0 +1,2 @@
+Run `npm run build` and `npm run deploy-magic`.
"""
        rep = _audit_patch(diff, self.tmp)
        zb008 = [f for f in rep.findings if f.rule_id == "ZB008"]
        self.assertEqual(len(zb008), 1)
        self.assertIn("deploy-magic", zb008[0].detail)

    def test_zb009_silent_exception_swallowing(self) -> None:
        (self.tmp / "src" / "swallow.py").write_text(
            "def bad():\n    try:\n        return 1 / 0\n    except Exception:\n        pass\n"
            "def ok():\n    try:\n        return int('x')\n    except ValueError:\n        return 0\n",
            encoding="utf-8",
        )
        (self.tmp / "src" / "swallow.ts").write_text("export function f() { try { return 1; } catch (e) {} }\n", encoding="utf-8")
        dfs, _ = scan_directory_as_diff(self.tmp / "src", base_root=self.tmp)
        rep = score_audit(dfs, *run_all_analyzers(dfs, build_project_manifest(self.tmp), AuditConfig(), mode="scan"), AuditConfig(), mode="scan")
        zb009 = [f for f in rep.findings if f.rule_id == "ZB009"]
        self.assertEqual(len(zb009), 2)

    def test_zb010_type_and_lint_bypass_spikes(self) -> None:
        diff = """diff --git a/src/weak.ts b/src/weak.ts
new file mode 100644
--- /dev/null
+++ b/src/weak.ts
@@ -0,0 +1,4 @@
+// @ts-nocheck
+const a = x as any;
+const b = y as any;
"""
        rep = _audit_patch(diff, self.tmp)
        self.assertIn("ZB010", {f.rule_id for f in rep.findings})

    def test_zb011_stubs_and_abstract_exemption(self) -> None:
        (self.tmp / "src" / "stubs.py").write_text(
            "from abc import ABC, abstractmethod\n"
            "class Base(ABC):\n"
            "    @abstractmethod\n"
            "    def run(self):\n"
            "        raise NotImplementedError\n\n"
            "def unfinished_prod():\n"
            "    raise NotImplementedError\n",
            encoding="utf-8",
        )
        dfs, _ = scan_directory_as_diff(self.tmp / "src" / "stubs.py")
        rep = score_audit(dfs, *run_all_analyzers(dfs, build_project_manifest(self.tmp), AuditConfig(), mode="scan"), AuditConfig(), mode="scan")
        zb011 = [f for f in rep.findings if f.rule_id == "ZB011"]
        self.assertEqual(len(zb011), 1)
        self.assertIn("unfinished_prod", zb011[0].detail)

    def test_zb012_ai_chat_residue_and_debug_hooks(self) -> None:
        diff = """diff --git a/src/chat.py b/src/chat.py
new file mode 100644
--- /dev/null
+++ b/src/chat.py
@@ -0,0 +1,4 @@
+def handler():
+    # ... existing code ...
+    breakpoint()
+    return 1
"""
        rep = _audit_patch(diff, self.tmp)
        zb012 = [f for f in rep.findings if f.rule_id == "ZB012"]
        self.assertEqual(len(zb012), 2)

    def test_zb013_copy_paste_clone_detection(self) -> None:
        block = (
            "    total = 0\n"
            "    for row in records:\n"
            "        if row.get('status') == 'paid' and row.get('amount', 0) > 0:\n"
            "            net = float(row['amount']) * 0.97\n"
            "            total += round(net, 2)\n"
            "            audit_log.append(row['id'])\n"
            "    return round(total, 2)\n"
        )
        f_path = self.tmp / "src" / "clones.py"
        f_path.write_text(f"def fn_a(records, audit_log):\n{block}\ndef fn_b(records, audit_log):\n{block}", encoding="utf-8")
        dfs, _ = scan_directory_as_diff(f_path)
        rep = score_audit(dfs, *run_all_analyzers(dfs, build_project_manifest(self.tmp), AuditConfig(), mode="scan"), AuditConfig(), mode="scan")
        self.assertIn("ZB013", {f.rule_id for f in rep.findings})

    def test_zb014_mass_comment_stripping(self) -> None:
        removed = "\n".join(f"-# Important domain invariant explanation line {i}" for i in range(10))
        diff = f"""diff --git a/src/logic.py b/src/logic.py
--- a/src/logic.py
+++ b/src/logic.py
@@ -1,11 +1,2 @@
{removed}
-def run(): return 1
+def run(): return 2
"""
        rep = _audit_patch(diff, self.tmp)
        self.assertIn("ZB014", {f.rule_id for f in rep.findings})

    def test_zb015_hardcoded_secret_and_placeholder_filter(self) -> None:
        # Synthesize runtime test tokens without committing real-looking static secrets
        fake_gh = "ghp_" + "AbCdEfGh1234567890IjKlMnOpQrStUvWx"
        fake_placeholder = "ghp_EXAMPLE_PLACEHOLDER_000000000000000"
        diff = (
            "diff --git a/src/cfg.py b/src/cfg.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/src/cfg.py\n"
            "@@ -0,0 +1,2 @@\n"
            f'+REAL_TOKEN = "{fake_gh}"\n'
            f'+DOC_TOKEN = "{fake_placeholder}"\n'
        )
        rep = _audit_patch(diff, self.tmp)
        zb015 = [f for f in rep.findings if f.rule_id == "ZB015"]
        self.assertEqual(len(zb015), 1)
        self.assertEqual(zb015[0].line, 1)
        self.assertEqual(rep.summary.verdict, "BLOCKED")

    def test_zb016_security_regressions_python_ast_and_ts(self) -> None:
        (self.tmp / "src" / "sec.py").write_text(
            "import subprocess, yaml\n"
            "def danger(cmd, raw, cur, uid):\n"
            "    subprocess.run(cmd, shell=True)\n"
            "    yaml.load(raw)\n"
            "    cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
            encoding="utf-8",
        )
        (self.tmp / "src" / "sec.ts").write_text(
            "export function bad(el: HTMLElement, s: string) { el.innerHTML = s; }\n",
            encoding="utf-8",
        )
        dfs, _ = scan_directory_as_diff(self.tmp / "src", base_root=self.tmp)
        rep = score_audit(dfs, *run_all_analyzers(dfs, build_project_manifest(self.tmp), AuditConfig(), mode="scan"), AuditConfig(), mode="scan")
        zb016 = [f for f in rep.findings if f.rule_id == "ZB016"]
        self.assertGreaterEqual(len(zb016), 4)

    def test_inline_suppression_transparency(self) -> None:
        diff = """diff --git a/src/sup.py b/src/sup.py
new file mode 100644
--- /dev/null
+++ b/src/sup.py
@@ -0,0 +1,4 @@
+def f():
+    try:
+        return 1
+    except Exception:  # zerobluff: ignore[ZB009]
+        pass
"""
        rep = _audit_patch(diff, self.tmp)
        self.assertEqual(rep.summary.total_findings, 0)
        self.assertEqual(rep.summary.inline_suppressions, 1)
        self.assertEqual(rep.suppressed_entries[0]["rule_id"], "ZB009")

    def test_renderers_html_xss_safe_svg_sarif_pr_comment(self) -> None:
        diff = """diff --git a/src/xss.py b/src/xss.py
new file mode 100644
--- /dev/null
+++ b/src/xss.py
@@ -0,0 +1,3 @@
+def f():
+    # TODO: implement </script><script>alert(1)</script>
+    return 1
"""
        rep = _audit_patch(diff, self.tmp)
        html_doc = render_html_studio(rep)
        self.assertNotIn("</script><script>alert(1)</script>", html_doc)
        self.assertNotIn("innerHTML", html_doc)
        self.assertIn("createElement", html_doc)

        svg_dark = render_trust_card_svg(rep, theme="dark")
        svg_light = render_trust_card_svg(rep, theme="light")
        self.assertTrue(svg_dark.strip().startswith("<svg "))
        self.assertTrue(svg_light.strip().startswith("<svg "))

        sarif = json.loads(render_sarif(rep))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), rep.summary.total_findings)

        pr_md = render_pr_markdown(rep)
        self.assertIn("## ZeroBluff Pre-Merge Trust Gate", pr_md)

        term = render_terminal_report(rep, use_color=False)
        self.assertIn("ZEROBLUFF PRE-MERGE TRUST GATE", term)

    def test_git_integration_and_cli_exit_codes(self) -> None:
        repo = self.tmp / "git_demo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=repo, check=True)
        (repo / "app.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

        # Clean working tree -> exit 0
        rc_clean = cli_main(["check", "--root", str(repo), "--fail-on-block", "--no-color"])
        self.assertEqual(rc_clean, 0)

        # Introduce bluff (tautological test) -> exit 2
        (repo / "test_app.py").write_text("def test_greet():\n    assert True\n", encoding="utf-8")
        html_out = self.tmp / "out.html"
        svg_out = self.tmp / "out.svg"
        rc_blocked = cli_main(
            [
                "check",
                "--root",
                str(repo),
                "--html",
                str(html_out),
                "--svg",
                str(svg_out),
                "--fail-on-block",
                "--no-color",
            ]
        )
        self.assertEqual(rc_blocked, 2)
        self.assertTrue(html_out.is_file())
        self.assertTrue(svg_out.is_file())

        # Hook installation works cleanly
        hook_p = install_git_precommit_hook(repo, ROOT / "scripts" / "zerobluff.py")
        self.assertTrue(hook_p.is_file())
        self.assertIn("ZeroBluff pre-commit trust gate", hook_p.read_text(encoding="utf-8"))
        self.assertIn("Stop", build_claude_hook_snippet(ROOT / "scripts" / "zerobluff.py"))
        self.assertIn("ZeroBluff PR Trust Gate", build_ci_workflow_snippet())

    def test_dogfood_own_scripts_100_trusted_and_static_security_invariants(self) -> None:
        rc = cli_main(["scan", str(ROOT / "scripts"), "--fail-on-block", "--strict", "--no-color"])
        self.assertEqual(rc, 0)

        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
        for py_file in (ROOT / "scripts").glob("*.py"):
            content = py_file.read_text(encoding="utf-8")
            self.assertIsNone(emoji_re.search(content), f"Emoji found in {py_file.name}")
            self.assertNotIn("os.environ", content, f"Unexpected os.environ in {py_file.name}")
            self.assertNotIn("urllib", content, f"Unexpected network import in {py_file.name}")
            self.assertNotIn("http.client", content, f"Unexpected network import in {py_file.name}")
            if py_file.name == "diff_parser.py":
                self.assertIn("shell=False", content)
                self.assertNotIn("shell=True", content)
            if py_file.name == "html_studio.py":
                self.assertNotIn("innerHTML", content)


if __name__ == "__main__":
    unittest.main()
