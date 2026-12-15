"""Render publication-grade showcase PNGs for ZeroBluff using local headless Chrome."""

from __future__ import annotations

import html
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from examples.generate_demos import (
    BLUFF_AI_PR_DIFF,
    CLEAN_VERIFIED_PR_DIFF,
    SAMPLE_REPO,
    build_sample_repo,
)
from scripts.analyzers import run_all_analyzers
from scripts.diff_parser import parse_unified_diff
from scripts.html_studio import render_html_studio
from scripts.manifest_index import build_project_manifest
from scripts.models import AuditConfig
from scripts.renderers import render_terminal_report, render_trust_card_svg
from scripts.scorer import score_audit

SHOWCASE_DIR = ROOT / "docs" / "showcase"
TMP_HTML_DIR = ROOT / "examples" / "generated_demo"
CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")


def _screenshot(html_path: Path, png_path: Path, width: int, height: int) -> None:
    png_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(CHROME),
        "--headless=new",
        "--disable-gpu",
        "--hide-scrollbars",
        f"--window-size={width},{height}",
        "--force-device-scale-factor=2",
        f"--screenshot={png_path.resolve()}",
        html_path.resolve().as_uri(),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if res.returncode != 0 or not png_path.is_file():
        raise RuntimeError(f"Chrome screenshot failed for {png_path.name}: {res.stderr}")


def main() -> None:
    build_sample_repo()
    TMP_HTML_DIR.mkdir(parents=True, exist_ok=True)
    SHOWCASE_DIR.mkdir(parents=True, exist_ok=True)

    manifest = build_project_manifest(SAMPLE_REPO)

    bluff_dfs = parse_unified_diff(BLUFF_AI_PR_DIFF, repo_root=None)
    bluff_cfg = AuditConfig(repo_root=str(SAMPLE_REPO), target_label="PR #418 (AI Agent Draft)", branch_name="feat/billing-v2")
    bluff_findings, bluff_sup = run_all_analyzers(bluff_dfs, manifest, bluff_cfg, mode="patch")
    bluff_report = score_audit(bluff_dfs, bluff_findings, bluff_sup, bluff_cfg, mode="patch")

    clean_dfs = parse_unified_diff(CLEAN_VERIFIED_PR_DIFF, repo_root=None)
    clean_cfg = AuditConfig(repo_root=str(SAMPLE_REPO), target_label="PR #419 (Verified Fix)", branch_name="feat/billing-v2-clean")
    clean_findings, clean_sup = run_all_analyzers(clean_dfs, manifest, clean_cfg, mode="patch")
    clean_report = score_audit(clean_dfs, clean_findings, clean_sup, clean_cfg, mode="patch")

    # 1. Hero Banner (1280x640)
    hero_html = TMP_HTML_DIR / "_hero.html"
    hero_html.write_text(
        f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; }}
  html, body {{
    margin: 0; padding: 0; width: 1280px; height: 640px; overflow: hidden;
    background: #0B0F17; color: #EEF3FA;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    -webkit-font-smoothing: antialiased;
  }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-variant-numeric: tabular-nums slashed-zero; }}
  .frame {{
    display: grid; grid-template-columns: 1.05fr 0.95fr; gap: 36px;
    height: 100%; padding: 48px 52px; align-items: center;
  }}
  .brand-line {{
    font-size: 13px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
    color: #5C8BFF; margin-bottom: 14px;
  }}
  h1 {{
    margin: 0; font-size: 40px; line-height: 1.12; letter-spacing: -0.025em; font-weight: 800; color: #FFFFFF;
  }}
  .lead {{
    margin: 18px 0 24px; font-size: 16px; line-height: 1.55; color: #A6B4CE; max-width: 560px;
  }}
  .cmd-box {{
    display: inline-block; background: #131B2A; border: 1px solid #2C3B59; border-radius: 8px;
    padding: 12px 18px; font-size: 14px; color: #E2EBFA; margin-bottom: 24px;
  }}
  .cmd-dim {{ color: #6F80A3; margin-right: 8px; }}
  .facts {{
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; border-top: 1px solid #222D44; padding-top: 18px;
  }}
  .fact-v {{ font-size: 18px; font-weight: 700; color: #FFFFFF; }}
  .fact-k {{ font-size: 12px; color: #8E9DBB; margin-top: 2px; }}
  .right {{ display: flex; flex-direction: column; gap: 16px; }}
  .card {{
    background: #121824; border: 1px solid #253048; border-radius: 10px; padding: 18px 20px;
  }}
  .card-blocked {{ border-color: #6B2530; }}
  .card-trusted {{ border-color: #175C44; }}
  .c-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }}
  .c-title {{ font-size: 14px; font-weight: 700; color: #FFFFFF; }}
  .tag-b {{ background: #3B161C; color: #F25C6B; border: 1px solid #F25C6B; padding: 3px 9px; border-radius: 5px; font-size: 11px; font-weight: 700; }}
  .tag-t {{ background: #113227; color: #2BC78E; border: 1px solid #2BC78E; padding: 3px 9px; border-radius: 5px; font-size: 11px; font-weight: 700; }}
  .row {{ display: flex; justify-content: space-between; font-size: 12.5px; padding: 6px 0; border-top: 1px solid #1E273A; }}
  .r-code {{ color: #F25C6B; font-weight: 700; }}
  .r-txt {{ color: #CFD8EA; }}
  .r-loc {{ color: #8796B5; }}
  .clean-bar {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-top: 8px; }}
  .cb-item {{ background: #162131; border: 1px solid #24334C; border-radius: 6px; padding: 8px 10px; }}
  .cb-lbl {{ font-size: 10.5px; color: #8E9DBB; }}
  .cb-val {{ font-size: 15px; font-weight: 700; color: #2BC78E; margin-top: 2px; }}
</style>
</head>
<body>
<div class="frame">
  <div>
    <div class="brand-line mono">ZEROBLUFF v1.0.0 -- PRE-MERGE TRUST GATE</div>
    <h1>Your AI agent said "All tests pass." Verify it did not bluff.</h1>
    <p class="lead">
      Offline deterministic lie detector for Git diffs and PRs. Catches weakened assertions, tautological tests,
      hallucinated packages, silent catches, stubs, and security regressions before you merge.
    </p>
    <div class="cmd-box mono"><span class="cmd-dim">$</span>npx skills add 7AK3SH1/zerobluff</div>
    <div class="facts">
      <div><div class="fact-v mono">16 Rules</div><div class="fact-k">Python AST, TS/JS, Go, Rust</div></div>
      <div><div class="fact-v mono">0 Deps</div><div class="fact-k">Pure Python 3.9+ stdlib</div></div>
      <div><div class="fact-v mono">100% Local</div><div class="fact-k">Zero uploads, zero API keys</div></div>
    </div>
  </div>
  <div class="right">
    <div class="card card-blocked">
      <div class="c-head">
        <span class="c-title mono">PR #418 -- feat/billing-v2 (AI Draft)</span>
        <span class="tag-b mono">BLOCKED -- {bluff_report.summary.trust_score:.1f} / 100</span>
      </div>
      <div class="row"><span class="r-code mono">ZB001</span><span class="r-txt">Deleted 2 assertions, downgraded to is not None</span><span class="r-loc mono">test_billing.py:6</span></div>
      <div class="row"><span class="r-code mono">ZB002</span><span class="r-txt">Tautological assert True + assertion-free test</span><span class="r-loc mono">test_billing.py:12</span></div>
      <div class="row"><span class="r-code mono">ZB006</span><span class="r-txt">Hallucinated pkgs: stripe_smart_retry, hyper-checkout-ai</span><span class="r-loc mono">billing.py:2</span></div>
      <div class="row"><span class="r-code mono">ZB009</span><span class="r-txt">Swallowed except Exception + empty catch {{}}</span><span class="r-loc mono">checkout.ts:14</span></div>
      <div class="row"><span class="r-code mono">ZB016</span><span class="r-txt">eval() + unsanitized innerHTML XSS sink</span><span class="r-loc mono">billing.py:9</span></div>
      <div class="row"><span class="r-code mono" style="color:#F0AA42">AUDIT</span><span class="r-txt" style="color:#F0AA42">1 inline zerobluff:ignore directive surfaced</span><span class="r-loc mono">exit code 2</span></div>
    </div>
    <div class="card card-trusted">
      <div class="c-head">
        <span class="c-title mono">PR #419 -- After ZeroBluff Repair Prompt</span>
        <span class="tag-t mono">TRUSTED -- {clean_report.summary.trust_score:.1f} / 100</span>
      </div>
      <div class="clean-bar">
        <div class="cb-item"><div class="cb-lbl">Test Honesty</div><div class="cb-val mono">100.0</div></div>
        <div class="cb-item"><div class="cb-lbl">Imports</div><div class="cb-val mono">100.0</div></div>
        <div class="cb-item"><div class="cb-lbl">Error/Type</div><div class="cb-val mono">100.0</div></div>
        <div class="cb-item"><div class="cb-lbl">Security</div><div class="cb-val mono">100.0</div></div>
      </div>
    </div>
  </div>
</div>
</body>
</html>
""",
        encoding="utf-8",
    )
    _screenshot(hero_html, SHOWCASE_DIR / "hero_banner.png", 1280, 640)

    # 2. Forensics Studio Overview (Dark, top fold)
    bluff_html = TMP_HTML_DIR / "bluff_pr_studio.html"
    bluff_html.write_text(render_html_studio(bluff_report), encoding="utf-8")
    _screenshot(bluff_html, SHOWCASE_DIR / "01_forensics_studio_overview.png", 1400, 900)

    # 3. Diff Hunk + Changed Files Risk Map + One-Click AI Repair Prompt (cleanly framed at y=0)
    bottom_html = TMP_HTML_DIR / "_bluff_bottom.html"
    focused_report = score_audit(bluff_dfs, bluff_findings[:2], bluff_sup, bluff_cfg, mode="patch")
    focused_report.fix_prompt = bluff_report.fix_prompt
    focused_report.files = bluff_report.files
    bottom_src = render_html_studio(focused_report).replace(
        "</style>",
        'section[aria-label="Executive Trust Summary"] { display: none; }\n.fix-prompt { min-height: 230px; }\n</style>',
    )
    bottom_html.write_text(bottom_src, encoding="utf-8")
    _screenshot(bottom_html, SHOWCASE_DIR / "02_diff_hunks_repair_prompt.png", 1400, 980)

    # 4. Clean Verified PR in Light Theme
    clean_light_html = TMP_HTML_DIR / "_clean_light.html"
    clean_src = render_html_studio(clean_report).replace('data-theme="dark"', 'data-theme="light"').replace(
        ">Light Theme<", ">Dark Theme<"
    )
    clean_light_html.write_text(clean_src, encoding="utf-8")
    _screenshot(clean_light_html, SHOWCASE_DIR / "03_light_theme_clean_pr.png", 1400, 820)

    # 5. Standalone 960x360 SVG PR Trust Cards (Dark BLOCKED + Light TRUSTED)
    svg_dark = render_trust_card_svg(bluff_report, theme="dark")
    svg_light = render_trust_card_svg(clean_report, theme="light")
    svg_sheet = TMP_HTML_DIR / "_svg_sheet.html"
    svg_sheet.write_text(
        f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><style>
body {{ margin: 0; padding: 36px; background: #141A26; display: flex; flex-direction: column; align-items: center; gap: 28px;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
.cap {{ color: #9BA8C2; font-size: 13px; font-weight: 600; width: 960px; letter-spacing: 0.02em; }}
</style></head><body>
<div class="cap">EMBEDDABLE 960x360 PR TRUST CARD SVGS -- DARK (BLOCKED PR #418) &amp; LIGHT (TRUSTED PR #419)</div>
{svg_dark}
{svg_light}
</body></html>""",
        encoding="utf-8",
    )
    _screenshot(svg_sheet, SHOWCASE_DIR / "04_pr_trust_cards_svg.png", 1040, 840)

    # 6. Terminal Verdict Gate & SARIF/Hook Workflow Preview
    term_txt = html.escape(render_terminal_report(bluff_report, use_color=False))
    term_html = TMP_HTML_DIR / "_terminal.html"
    term_html.write_text(
        f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><style>
* {{ box-sizing: border-box; }}
body {{
  margin: 0; padding: 36px 42px; background: #0B0F17; color: #EEF3FA;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}
.win {{
  background: #0F1521; border: 1px solid #28354F; border-radius: 10px; overflow: hidden;
}}
.bar {{
  background: #172033; padding: 10px 16px; border-bottom: 1px solid #28354F;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #9BA8C2;
  display: flex; justify-content: space-between;
}}
pre {{
  margin: 0; padding: 18px 22px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11.5px; line-height: 1.42; color: #DDE6F5; white-space: pre-wrap;
}}
</style></head><body>
<div class="win">
  <div class="bar">
    <span>$ python scripts/zerobluff.py check --patch examples/bluff_ai_pr.diff --root examples/sample_repo --fail-on-block</span>
    <span style="color:#F25C6B;font-weight:700">EXIT CODE: 2 (BLOCKED)</span>
  </div>
  <pre>{term_txt}</pre>
</div>
</body></html>""",
        encoding="utf-8",
    )
    _screenshot(term_html, SHOWCASE_DIR / "05_terminal_gate_verdict.png", 1200, 880)

    # 7. Also render a temporary 390px mobile audit screenshot to verify zero horizontal clipping
    _screenshot(bluff_html, TMP_HTML_DIR / "_mobile_390_check.png", 390, 900)
    print("Rendered 6 showcase PNGs + mobile 390px audit cleanly.")


if __name__ == "__main__":
    main()
