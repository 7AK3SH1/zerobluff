# ZeroBluff Technical Specification (v1.0.0)

## Objective

Build **ZeroBluff**, an offline, zero-dependency AI-code lie detector and pre-merge trust gate for Git diffs, pull-request patches, and repositories. ZeroBluff deterministically catches the silent failure modes that AI coding agents introduce while still reporting green tests: weakened or deleted test assertions, tautological/empty tests, self-mocking tests, skipped tests, coverage/CI gate sabotage, hallucinated third-party packages (slopsquatting), broken local imports, silent exception swallowing, type/lint bypass spikes, unfinished stubs/fake data, AI chat residue, copy-paste clone bloat, hardcoded secrets, and security regressions.

## Tech Stack

- Python 3.9+ standard library only (`ast`, `re`, `json`, `pathlib`, `subprocess` with `shell=False`, `argparse`, `hashlib`, `html`, `difflib`, `sys.stdlib_module_names`).
- Zero external `pip` packages, zero network calls, zero API keys, zero CDNs in HTML/SVG outputs.
- Supported languages: Python (full AST + diff), TypeScript/JavaScript/TSX/JSX, Go, Rust, plus Markdown/YAML/config reference verification.

## Commands

- Audit current working tree (unstaged + staged): `python scripts/zerobluff.py check`
- Audit staged diff (pre-commit): `python scripts/zerobluff.py check --staged --fail-on-block`
- Audit PR branch vs base ref: `python scripts/zerobluff.py check --base main --html studio.html --svg card.svg --pr-comment pr.md --sarif out.sarif --fix-prompt fix.md`
- Audit standalone unified patch: `python scripts/zerobluff.py check --patch changes.diff --root .`
- Scan repository directory without git: `python scripts/zerobluff.py scan . --html studio.html --svg card.svg`
- Install git pre-commit or agent hook templates: `python scripts/zerobluff.py install-hook --git` / `--claude` / `--ci`
- Run unit + CLI test suite: `python -m unittest discover -s tests -v`

## Project Structure

- `SKILL.md` -- Open Agent Skills specification entry point (`npx skills add 7AK3SH1/zerobluff` compatible).
- `SPEC.md` -- This living specification.
- `references/rule_catalog.md` -- Complete 16-rule catalog (`ZB001`--`ZB016`), 4-pillar Trust Score formula, inline-suppression auditability, and false-positive mitigation notes.
- `scripts/` -- Pure stdlib engine modules (`models.py`, `diff_parser.py`, `manifest_index.py`, `analyzers.py`, `scorer.py`, `renderers.py`, `html_studio.py`, `hooks.py`, `zerobluff.py`).
- `examples/` -- Realistic before/after demo patches & synthetic showcase fixture generator (`bad_ai_pr.diff` vs `clean_fix.diff`) plus showcase screenshot builder.
- `tests/` -- Comprehensive `unittest` suite covering all 16 rules, AST edge cases, polyglot imports, false-positive exclusions, SARIF/HTML/SVG/Markdown outputs, CLI exit codes, and static security invariants.
- `docs/showcase/` -- Publication-grade PNG visuals verified at `1280px+` and mobile `390px`.

## Scoring & Verdict Contract

- **Test Honesty (35%)**: `ZB001`--`ZB005`
- **Dependency & Path Reality (25%)**: `ZB006`--`ZB008`
- **Error & Type Integrity (20%)**: `ZB009`--`ZB012`
- **Code Authenticity & Security (20%)**: `ZB013`--`ZB016`
- Verdicts:
  - `TRUSTED`: `score >= 85.0` and `0` critical findings (`exit 0`)
  - `SUSPECT`: `60.0 <= score < 85.0` and `0` critical findings (`exit 0`, or `exit 2` with `--strict`)
  - `BLOCKED`: `score < 60.0` or `>= 1` critical finding (`exit 2` with `--fail-on-block`)
- Inline suppressions (`zerobluff: ignore[ZBxxx]`) suppress the individual rule while incrementing a visible `inline_suppressions` counter on every report so agents cannot silently mute the gate.

## Boundaries

- **Always**: Zero external dependencies, zero network calls, zero `innerHTML` in generated HTML, zero emojis anywhere, zero false positives when dogfooded on ZeroBluff's own codebase.
- **Never**: Execute untrusted repository code (`import` user modules or `eval`), run `git` with `shell=True`, upload code off-machine, or commit `.github/workflows/*.yml` to our repository.

## Success Criteria

1. All 16 rules (`ZB001`--`ZB016`) trigger accurately on realistic Python, TypeScript/JavaScript, Go, and Rust AI-code bluffs and stay silent on clean idiomatic code.
2. `zerobluff scan .` executed on ZeroBluff's own `scripts/` directory returns `100.0 / 100 TRUSTED` (`0` findings).
3. `python -m unittest discover -s tests -v` passes 100% with zero skipped tests.
4. Generated HTML Studio passes light/dark/mobile (`390px`) visual QA with zero horizontal overflow, zero console errors, and crisp hierarchy.
5. Installed locally in Antigravity skills, published cleanly to public GitHub (`7AK3SH1/zerobluff`, tag + release `v1.0.0`, `npx skills add` compatible), and ready/published on Agensi.
