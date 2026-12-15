# ZeroBluff -- Offline AI-Code Lie Detector & Pre-Merge Trust Gate

![ZeroBluff Hero Banner](docs/showcase/hero_banner.png)

> Your AI coding agent just said **"All tests pass, ready to merge."**
> Did it actually fix the bug -- or did it quietly delete 2 assertions, add `assert True`, mark a failing test `@pytest.mark.skip`, import a hallucinated package, wrap the failure in `except Exception: pass`, silence TypeScript with `@ts-nocheck`, and leave `raise NotImplementedError` behind?

**ZeroBluff** is a deterministic, 100% offline pre-merge trust gate for **Git diffs, pull requests, and repositories**. It runs on **Python 3.9+ standard library only** -- zero `pip install`, zero API keys, zero cloud uploads, and zero latency -- across **Python (full AST), TypeScript/JavaScript, Go, and Rust**.

---

## Install in 5 Seconds

### Universal AI Agent Skill (`Claude Code`, `Cursor`, `Codex`, `Antigravity`, `Windsurf`, `Copilot`, `Gemini CLI`)

```bash
npx skills add 7AK3SH1/zerobluff
```

### Direct Local Install (macOS / Linux / Windows)

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/7AK3SH1/zerobluff/main/install.sh | bash

# Windows PowerShell
irm https://raw.githubusercontent.com/7AK3SH1/zerobluff/main/install.ps1 | iex
```

### Standalone CLI (Zero Dependencies)

```bash
git clone https://github.com/7AK3SH1/zerobluff.git
cd zerobluff

# Audit current working tree (staged + unstaged + untracked)
python scripts/zerobluff.py check --fail-on-block

# Audit an entire PR branch vs main and generate HTML Studio + SVG Trust Card + PR Markdown + SARIF
python scripts/zerobluff.py check --base main \
  --html studio.html \
  --svg trust_card.svg \
  --pr-comment pr_review.md \
  --sarif zerobluff.sarif \
  --fix-prompt repair.md \
  --fail-on-block

# Try immediately on the bundled demo patches
python scripts/zerobluff.py check --patch examples/bluff_ai_pr.diff --root examples/sample_repo --fail-on-block
python scripts/zerobluff.py check --patch examples/clean_verified_pr.diff --root examples/sample_repo --fail-on-block
```

---

## Visual Tour

### 1. Interactive Offline HTML5 Diff Forensics Studio (`--html`)

Explore the 0--100 Trust Score ring, 4-pillar breakdown, inline suppression audit banner, and severity/pillar-filtered findings with `-` / `+` diff hunks -- zero CDNs, zero `innerHTML`, Light/Dark switcher:

![ZeroBluff Diff Forensics Studio Overview](docs/showcase/01_forensics_studio_overview.png)

### 2. Changed Files Risk Map + One-Click AI Agent Repair Prompt

Copy a structured, zero-fluff repair prompt citing exact `file:line` evidence and required fixes, then paste straight back into Claude Code, Cursor, Codex, or Antigravity:

![Diff Hunks, File Risk Map and Copyable Repair Prompt](docs/showcase/02_diff_hunks_repair_prompt.png)

### 3. Light Theme & Clean Verified Pull Request (`100.0 / 100 TRUSTED`)

![Light Theme Clean Verified Pull Request](docs/showcase/03_light_theme_clean_pr.png)

### 4. Standalone 960x360 Embeddable SVG PR Trust Cards (`--svg`)

Drop directly into GitHub PR descriptions, release notes, or CI summaries (Dark & Light themes):

![Standalone 960x360 PR Trust Card SVGs](docs/showcase/04_pr_trust_cards_svg.png)

### 5. Instant Terminal Trust Gate (`exit 0` TRUSTED / `exit 2` BLOCKED)

![Terminal Pre-Merge Verdict Gate](docs/showcase/05_terminal_gate_verdict.png)

---

## The 16 Deterministic Rules (`ZB001`--`ZB016`)

ZeroBluff scores every diff across **4 weighted trust pillars** (`0--100`) and hard-blocks any PR with a `CRITICAL` bluff:

| Pillar | Weight | Rules | What ZeroBluff Catches |
| :--- | :---: | :--- | :--- |
| **Test Honesty** | 35% | `ZB001`--`ZB005` | Deleted or downgraded assertions (`==` -> `is not None`), tautological (`assert True`, `assert x == x`, `expect(true).toBe(true)`) or assertion-free tests, newly added test skips (`@pytest.mark.skip`, `it.skip`, `t.Skip`, `#[ignore]`), self-mocking / 4+ stacked `@patch` or `vi.mock`, coverage & CI bypasses (`# pragma: no cover`, `istanbul ignore`, `--no-verify`, `\|\| true`, `continue-on-error: true`). |
| **Dependency & Path Reality** | 25% | `ZB006`--`ZB008` | **Slopsquatting defense**: undeclared/hallucinated Python, npm, Go, and Rust imports checked against stdlibs, local repo modules, PyPI-to-import mappings, `pyproject.toml`, `requirements*.txt`, `package.json`, `tsconfig.json` aliases, `go.mod`, `Cargo.toml`, AND dependencies added in the same diff. Plus broken relative imports (`ZB007`) and broken `npm run <script>` docs/CI references (`ZB008`). |
| **Error & Type Integrity** | 20% | `ZB009`--`ZB012` | Bare `except:` / broad `except Exception: pass`, empty JS/TS `catch {}` and `.catch(() => {})`, empty Go `if err != nil {}`, language-scoped type/lint bypass spikes (`@ts-nocheck`, `@ts-ignore`, `# type: ignore`, `# noqa`, `as any`, `// nolint`, `#[allow(warnings)]`), unfinished stubs (`NotImplementedError`, `todo!()`, `TODO: implement`, `mockCustomers` in prod), AI chat residue (`// ... existing code ...`), and debug hooks (`breakpoint()`, `debugger;`). |
| **Code Authenticity & Security** | 20% | `ZB013`--`ZB016` | Copy-paste duplicated code blocks (`>= 6` normalized lines) and pass-through wrappers, mass stripping of existing comments, hardcoded secrets/tokens/DB passwords (with placeholder filtering), and AST-verified security regressions (`eval()`, `exec()`, `subprocess(..., shell=True)`, `pickle.loads()`, unsafe `yaml.load()`, `verify=False`, `rejectUnauthorized: false`, `innerHTML`, `dangerouslySetInnerHTML`, SQL interpolation). |

### Inline Suppression Transparency (Anti-Mute Design)

Need to acknowledge a single intentional exception? Add `# zerobluff: ignore[ZB009]` or `// zerobluff: ignore[ZB010]`.
Unlike linters that let AI agents quietly hide warnings, ZeroBluff **counts and displays every inline suppression prominently** at the top of the terminal report, HTML Studio, SVG card, and GitHub PR comment so human reviewers always see what was muted.

---

## Automatic Enforcement Hooks (`install-hook`)

Prevent AI coding agents from committing or claiming completion before passing ZeroBluff:

```bash
# 1. Install a local Git pre-commit hook on staged diffs
python scripts/zerobluff.py install-hook --git

# 2. Print a ready-to-paste Claude Code Stop hook JSON block (.claude/settings.json)
python scripts/zerobluff.py install-hook --claude

# 3. Print a ready-to-paste GitHub Actions PR Trust Gate + SARIF workflow
python scripts/zerobluff.py install-hook --ci
```

---

## Dogfooding & Verification

ZeroBluff audits its own 10-module engine cleanly at **`100.0 / 100 TRUSTED / CLEAN`** (`0` findings):

```bash
python scripts/zerobluff.py scan scripts --fail-on-block --strict
python -m unittest discover -s tests -v
```

---

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
