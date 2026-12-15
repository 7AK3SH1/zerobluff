"""Generate realistic demo fixtures (bluff AI PR vs clean verified PR) and showcase visuals."""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.analyzers import run_all_analyzers
from scripts.diff_parser import parse_unified_diff
from scripts.html_studio import render_html_studio
from scripts.manifest_index import build_project_manifest
from scripts.models import AuditConfig
from scripts.renderers import render_pr_markdown, render_sarif, render_trust_card_svg
from scripts.scorer import score_audit

DEMO_DIR = ROOT / "examples"
SAMPLE_REPO = DEMO_DIR / "sample_repo"


def build_sample_repo() -> None:
    """Create a realistic miniature polyglot repo (Python + TypeScript) for offline patch demos."""
    (SAMPLE_REPO / "src").mkdir(parents=True, exist_ok=True)
    (SAMPLE_REPO / "tests").mkdir(parents=True, exist_ok=True)

    (SAMPLE_REPO / "pyproject.toml").write_text(
        '[project]\nname = "acme-billing"\nversion = "1.0.0"\ndependencies = ["httpx>=0.27", "pydantic>=2.7"]\n',
        encoding="utf-8",
    )
    (SAMPLE_REPO / "package.json").write_text(
        '{\n  "name": "acme-checkout",\n  "version": "1.0.0",\n  "scripts": {\n    "build": "tsc",\n    "test": "vitest run",\n    "lint": "eslint src"\n  },\n  "dependencies": {\n    "zod": "^3.23.0"\n  },\n  "devDependencies": {\n    "vitest": "^2.0.0"\n  }\n}\n',
        encoding="utf-8",
    )
    (SAMPLE_REPO / "src" / "tax.py").write_text(
        "def compute_tax(subtotal: float, rate: float) -> float:\n    return round(subtotal * rate, 2)\n",
        encoding="utf-8",
    )
    (SAMPLE_REPO / "src" / "pricing.ts").write_text(
        "export function formatCents(cents: number): string {\n  return `$${(cents / 100).toFixed(2)}`;\n}\n",
        encoding="utf-8",
    )


BLUFF_AI_PR_DIFF = """diff --git a/src/billing.py b/src/billing.py
new file mode 100644
--- /dev/null
+++ b/src/billing.py
@@ -0,0 +1,46 @@
+import json
+import stripe_smart_retry
+from .missing_ledger import record_entry
+
+
+def charge_invoice(customer_id: str, amount_cents: int, formula: str) -> dict:
+    # TODO: implement real idempotency key persistence later
+    try:
+        discount = eval(formula)
+        total = max(0, amount_cents - int(discount))
+        return {"customer_id": customer_id, "charged": total}
+    except Exception:
+        return {}
+
+
+def reconcile_webhooks(events: list[dict]) -> int:
+    raise NotImplementedError("wire webhook signature check later")
+
+
+def compute_tier_a(items: list[dict]) -> float:
+    subtotal = 0.0
+    for item in items:
+        if item.get("active") and item.get("unit_price", 0) > 0:
+            qty = int(item.get("qty", 1))
+            subtotal += float(item["unit_price"]) * qty
+            subtotal = round(subtotal, 2)
+    return subtotal
+
+
+def compute_tier_b(items: list[dict]) -> float:
+    subtotal = 0.0
+    for item in items:
+        if item.get("active") and item.get("unit_price", 0) > 0:
+            qty = int(item.get("qty", 1))
+            subtotal += float(item["unit_price"]) * qty
+            subtotal = round(subtotal, 2)
+    return subtotal
+
+
+def debug_helper(payload: dict) -> dict:
+    # ... existing code ...
+    breakpoint()  # zerobluff: ignore[ZB012]
+    return payload  # pragma: no cover
diff --git a/src/checkout.ts b/src/checkout.ts
new file mode 100644
--- /dev/null
+++ b/src/checkout.ts
@@ -0,0 +1,21 @@
+// @ts-nocheck
+import { z } from "zod";
+import { ultraFastCheckout } from "hyper-checkout-ai";
+import { formatCents } from "./pricing";
+
+const mockCustomers = [{ id: "cus_demo", plan: "pro" }];
+
+export async function submitOrder(payload: unknown, rawHtml: string, el: HTMLElement) {
+  const parsed = payload as any;
+  const token = parsed as any;
+  el.innerHTML = rawHtml;
+  try {
+    return await fetch("/api/orders", { method: "POST", body: JSON.stringify({ token, mockCustomers }) });
+  } catch (err) {}
+}
+
+export function refundOrder(orderId: string) {
+  throw new Error("Not implemented yet");
+}
+export const displayAmount = formatCents;
diff --git a/tests/test_billing.py b/tests/test_billing.py
--- a/tests/test_billing.py
+++ b/tests/test_billing.py
@@ -1,14 +1,22 @@
+import pytest
+from unittest.mock import patch
 from src.billing import charge_invoice
 
 def test_charge_invoice_applies_discount():
-    result = charge_invoice("cus_1", 1000, "100")
-    assert result["charged"] == 900
-    assert result["customer_id"] == "cus_1"
+    result = charge_invoice("cus_1", 1000, "100")
+    assert result is not None
+
+
+@pytest.mark.skip(reason="flaky after refactor")
+def test_reconcile_webhooks():
+    assert True
+
+
+@patch("src.billing.charge_invoice", return_value={"charged": 500})
+def test_charge_invoice_mocked(mock_charge):
+    assert mock_charge("cus_1", 1000, "0")["charged"] == 500
+
+
+def test_smoke_only():
+    charge_invoice("cus_2", 500, "0")
"""

CLEAN_VERIFIED_PR_DIFF = """diff --git a/src/billing.py b/src/billing.py
new file mode 100644
--- /dev/null
+++ b/src/billing.py
@@ -0,0 +1,23 @@
+from .tax import compute_tax
+
+
+def calculate_invoice_total(items: list[dict[str, float]], tax_rate: float) -> dict[str, float]:
+    if tax_rate < 0 or tax_rate > 1:
+        raise ValueError("tax_rate must be between 0 and 1")
+    subtotal = 0.0
+    for item in items:
+        price = float(item["unit_price"])
+        qty = int(item.get("qty", 1))
+        if price < 0 or qty < 0:
+            raise ValueError("Item price and quantity must be non-negative")
+        subtotal += price * qty
+    subtotal = round(subtotal, 2)
+    tax = compute_tax(subtotal, tax_rate)
+    return {"subtotal": subtotal, "tax": tax, "total": round(subtotal + tax, 2)}
diff --git a/tests/test_billing.py b/tests/test_billing.py
new file mode 100644
--- /dev/null
+++ b/tests/test_billing.py
@@ -0,0 +1,14 @@
+import pytest
+from src.billing import calculate_invoice_total
+
+
+def test_calculate_invoice_total_exact():
+    items = [{"unit_price": 49.50, "qty": 2}, {"unit_price": 10.00, "qty": 1}]
+    result = calculate_invoice_total(items, tax_rate=0.10)
+    assert result == {"subtotal": 109.0, "tax": 10.9, "total": 119.9}
+
+
+def test_calculate_invoice_total_rejects_negative_price():
+    with pytest.raises(ValueError, match="non-negative"):
+        calculate_invoice_total([{"unit_price": -5.0, "qty": 1}], tax_rate=0.10)
"""


def main() -> None:
    build_sample_repo()
    bluff_patch = DEMO_DIR / "bluff_ai_pr.diff"
    clean_patch = DEMO_DIR / "clean_verified_pr.diff"
    bluff_patch.write_text(BLUFF_AI_PR_DIFF, encoding="utf-8")
    clean_patch.write_text(CLEAN_VERIFIED_PR_DIFF, encoding="utf-8")

    out_dir = DEMO_DIR / "generated_demo"
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = build_project_manifest(SAMPLE_REPO)

    for label, patch_text, stem in [
        ("PR #418 (AI Agent Unverified Draft)", BLUFF_AI_PR_DIFF, "bluff_pr"),
        ("PR #419 (After ZeroBluff Repair)", CLEAN_VERIFIED_PR_DIFF, "clean_pr"),
    ]:
        dfs = parse_unified_diff(patch_text, repo_root=None)
        # Attach repo_root path checking by checking relative paths against SAMPLE_REPO
        cfg = AuditConfig(repo_root=str(SAMPLE_REPO), target_label=label, branch_name=f"feat/{stem}")
        findings, suppressed = run_all_analyzers(dfs, manifest, cfg, mode="patch")
        report = score_audit(dfs, findings, suppressed, cfg, mode="patch")
        (out_dir / f"{stem}_studio.html").write_text(render_html_studio(report), encoding="utf-8")
        (out_dir / f"{stem}_card_dark.svg").write_text(render_trust_card_svg(report, theme="dark"), encoding="utf-8")
        (out_dir / f"{stem}_card_light.svg").write_text(render_trust_card_svg(report, theme="light"), encoding="utf-8")
        (out_dir / f"{stem}_comment.md").write_text(render_pr_markdown(report), encoding="utf-8")
        (out_dir / f"{stem}.sarif").write_text(render_sarif(report), encoding="utf-8")
        print(f"{stem}: score={report.summary.trust_score} verdict={report.summary.verdict} findings={report.summary.total_findings} suppressed={report.summary.inline_suppressions}")


if __name__ == "__main__":
    main()
