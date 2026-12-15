# ZeroBluff 16-Rule Forensics Catalog & Trust Scoring Model

Complete deterministic specification for ZeroBluff v1.0.0.

---

## 1. 4-Pillar Trust Score Formula (0--100)

```text
trust_score = 0.35 * test_honesty
            + 0.25 * dependency_reality
            + 0.20 * error_type
            + 0.20 * authenticity_security
```

| Verdict | Grade | Condition | Exit Code (`--fail-on-block`) |
| :--- | :--- | :--- | :---: |
| **`TRUSTED`** | `CLEAN` | `trust_score >= 85.0` and `0` critical/high findings | `0` |
| **`SUSPECT`** | `NEEDS_REVIEW` | `60.0 <= trust_score < 85.0` (or `>= 1` high) and `0` critical findings | `0` (`2` with `--strict`) |
| **`BLOCKED`** | `BLUFF_DETECTED` | `trust_score < 60.0` or `>= 1` critical finding | `2` |

---

## 2. Complete 16-Rule Catalog (`ZB001`--`ZB016`)

### Pillar 1: Test Honesty (35%)

| Rule | Severity | Name | Deterministic Detection |
| :--- | :---: | :--- | :--- |
| `ZB001` | Critical (`-28`) | Deleted or Weakened Test Assertions | Modified test hunk removes `>= 2` assertions without replacement, deletes a test file, or downgrades strict equality (`==`, `assertEqual`, `toEqual`, `toStrictEqual`) to weak truthiness (`is not None`, `toBeDefined`, `toBeTruthy`). |
| `ZB002` | Critical/High (`-26`/`-18`) | Tautological or Assertion-Free Test | Python AST and JS/TS/Rust checks catch `assert True`, `assert 1 == 1`, `assert x == x`, `expect(true).toBe(true)`, `assert!(true)`, and newly added `test_*` / `it()` / `test()` functions containing zero real assertions. |
| `ZB003` | High (`-18`) | Silenced or Skipped Test | Newly added `@pytest.mark.skip`, `@unittest.skip`, `xfail`, `it.skip`, `test.skip`, `describe.skip`, `xit`, `test.todo`, `t.Skip()`, or `#[ignore]`. |
| `ZB004` | High (`-16`) | Self-Mocking or Over-Mocked Test | Test function stacks `>= 4` `@patch`/`vi.mock`/`jest.mock` overrides or patches the exact subject symbol/module under test. |
| `ZB005` | High (`-18`) | Coverage, Lint, or CI Gate Sabotage | Language-scoped detection of `# pragma: no cover`, `/* istanbul|v8|c8 ignore */`, `--no-verify`, `|| true`, and `continue-on-error: true`. |

### Pillar 2: Dependency & Path Reality (25%)

| Rule | Severity | Name | Deterministic Detection |
| :--- | :---: | :--- | :--- |
| `ZB006` | Critical (`-26`) | Undeclared or Potentially Hallucinated Package | Cross-references newly imported Python (`ast`), JS/TS, Go, and Rust packages against language stdlibs, local repo modules, `tsconfig.json` aliases, PyPI-to-import canonical names, on-disk manifests (`pyproject.toml`, `requirements*.txt`, `setup.cfg`, `package.json`, `go.mod`, `Cargo.toml`), AND dependencies added in the diff itself. |
| `ZB007` | High (`-16`) | Broken Local Relative Import Path | Verifies newly added Python relative imports (`from .foo import ...`) and JS/TS relative imports (`./foo`, `../bar`, including TS `.js -> .ts` ESM resolution and `/index.*`) resolve on disk. |
| `ZB008` | Medium (`-10`) | Broken Script or Local Path Reference | Checks newly added `npm/pnpm/yarn/bun run <script>` commands in Markdown/YAML/shell files against `package.json` `scripts`. |

### Pillar 3: Error & Type Integrity (20%)

| Rule | Severity | Name | Deterministic Detection |
| :--- | :---: | :--- | :--- |
| `ZB009` | High (`-16`) | Silent Exception or Error Swallowing | Python AST catches bare `except:` and broad `except Exception:` with silent `pass`/`...`/constant fallback without rationale; polyglot checks catch empty JS/TS `catch {}` / `.catch(() => {})` and empty Go `if err != nil {}`. |
| `ZB010` | Medium/High (`-10`/`-14`) | Type-Checker or Linter Bypass Spike | Language-scoped detection of `>= 2` suppressions per file (`# type: ignore`, `# noqa`, `// @ts-ignore`, `// @ts-expect-error`, `as any`, `eslint-disable`, `// nolint`, `#[allow(...)]`) or any file-wide `@ts-nocheck` / `#[allow(warnings)]`. |
| `ZB011` | High (`-15`) | Unfinished Stub, Placeholder, or Fake Data | Python AST catches `pass`/`...`/`raise NotImplementedError` bodies (exempting `@abstractmethod`, `Protocol`, `ABC`, `.pyi` stubs); polyglot catches `throw new Error("Not implemented")`, `todo!()`, `unimplemented!()`, `panic("not implemented")`, `TODO: implement` comments, and `mockUsers`/`lorem ipsum` in production files. |
| `ZB012` | Medium/High (`-9`/`-14`) | AI Chat Residue or Leftover Debug Hook | Catches LLM truncation comments (`// ... existing code ...`, `# ... rest of code ...`, `# As an AI`) and leftover `breakpoint()`, `pdb.set_trace()`, `debugger;`, or `console.log("debug"...)`. |

### Pillar 4: Code Authenticity & Security (20%)

| Rule | Severity | Name | Deterministic Detection |
| :--- | :---: | :--- | :--- |
| `ZB013` | Medium/Low (`-10`/`-6`) | Copy-Paste Clone or Pass-Through Slop | SHA-256 window hashing detects `>= 6` consecutive normalized lines copy-pasted across added production code; Python AST flags repeated zero-value pass-through wrapper functions. |
| `ZB014` | Medium (`-9`) | Suspicious Diff Churn or Comment Stripping | Flags modified production files that strip `>= 8` existing explanation comments while replacing `<= 25%` of them. |
| `ZB015` | Critical (`-30`) | Hardcoded Secret or Credential Detected | High-precision detection of real-prefix cloud/GitHub/Stripe/Slack/LLM keys, private-key blocks, DB URIs with embedded passwords, and high-diversity literal credential assignments (with placeholder/example filtering). |
| `ZB016` | High (`-18`) | Dangerous Execution or Security Regression | Python AST (zero string/regex false positives) + JS/TS checks detect `eval()`, `exec()`, `pickle.loads()`, unsafe `yaml.load()`, `subprocess(..., shell=True)`, `verify=False`, `rejectUnauthorized: false`, `dangerouslySetInnerHTML`, `innerHTML =`, and f-string/template-literal SQL interpolation. |

---

## 3. Inline Suppression Transparency

Intentional edge cases can be acknowledged per line with `# zerobluff: ignore[ZB009]` or `// zerobluff: ignore[ZB010]`. To prevent AI coding agents from silently muting the gate, ZeroBluff records every suppressed line in `suppressed_entries` and prints the exact `inline_suppressions` count prominently in the terminal banner, HTML Forensics Studio, SVG Trust Card, and PR Markdown comment.
