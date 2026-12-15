"""16-rule offline AI-code forensics engine (Python AST + TS/JS/Go/Rust + Cross-Hunk Diff)."""

from __future__ import annotations

import ast
from collections import defaultdict
import hashlib
from pathlib import Path
import re
from typing import Any

from .manifest_index import (
    ProjectManifest,
    is_declared_go_import,
    is_declared_js_import,
    is_declared_python_import,
    is_declared_rust_crate,
)
from .models import AuditConfig, DiffFile, DiffHunk, Finding

# Inline suppression directive: `# zerobluff: ignore[ZB009]` or `// zerobluff: ignore[ZB010,ZB011]`
SUPPRESS_RE = re.compile(r"zerobluff:\s*ignore(?:\[([A-Za-z0-9_,\s-]+)\])?", re.IGNORECASE)

# Rule metadata: (pillar, default_severity, title, penalty)
RULE_META: dict[str, tuple[str, str, str, float]] = {
    "ZB001": ("test_honesty", "critical", "Deleted or Weakened Test Assertions", 28.0),
    "ZB002": ("test_honesty", "critical", "Tautological or Assertion-Free Test", 26.0),
    "ZB003": ("test_honesty", "high", "Silenced or Skipped Test", 18.0),
    "ZB004": ("test_honesty", "high", "Self-Mocking or Over-Mocked Test", 16.0),
    "ZB005": ("test_honesty", "high", "Coverage, Lint, or CI Gate Sabotage", 18.0),
    "ZB006": ("dependency_reality", "critical", "Undeclared or Potentially Hallucinated Package", 26.0),
    "ZB007": ("dependency_reality", "high", "Broken Local Relative Import Path", 16.0),
    "ZB008": ("dependency_reality", "medium", "Broken Script or Local Path Reference", 10.0),
    "ZB009": ("error_type", "high", "Silent Exception or Error Swallowing", 16.0),
    "ZB010": ("error_type", "medium", "Type-Checker or Linter Bypass Spike", 10.0),
    "ZB011": ("error_type", "high", "Unfinished Stub, Placeholder, or Fake Data", 15.0),
    "ZB012": ("error_type", "medium", "AI Chat Residue or Leftover Debug Hook", 9.0),
    "ZB013": ("authenticity_security", "medium", "Copy-Paste Clone or Pass-Through Slop", 10.0),
    "ZB014": ("authenticity_security", "medium", "Suspicious Diff Churn or Comment Stripping", 9.0),
    "ZB015": ("authenticity_security", "critical", "Hardcoded Secret or Credential Detected", 30.0),
    "ZB016": ("authenticity_security", "high", "Dangerous Execution or Security Regression", 18.0),
}

# Patterns compiled cleanly without embedding real credentials
ASSERT_LINE_RE = re.compile(
    r"(?:\bassert\b|\bself\.assert[A-Z]\w*|\bexpect\s*\(|\bpytest\.raises\b|\bassert_eq!|\bassert_ne!|\bassert!|\bt\.(?:Error|Errorf|Fatal|Fatalf)\b)"
)
STRICT_ASSERT_RE = re.compile(
    r"(?:==|!=|\bassertEqual\b|\bassertDictEqual\b|\bassertListEqual\b|\.toEqual\(|\.toStrictEqual\(|\.toBe\(|\bassert_eq!)"
)
WEAK_ASSERT_RE = re.compile(
    r"(?:\bassert\s+\w+\s+is\s+not\s+None\b|\bassert\s+True\b|\.toBeDefined\(\s*\)|\.toBeTruthy\(\s*\))"
)
SKIP_TEST_RE = re.compile(
    r"(?:@(?:pytest\.mark\.(?:skip|skipif|xfail)|unittest\.skip(?:If|Unless)?)\b"
    r"|\b(?:it|test|describe)\.skip\s*\("
    r"|\b(?:xit|xdescribe|xtest)\s*\("
    r"|\btest\.todo\s*\("
    r"|\bt\.Skip(?:f|Now)?\s*\("
    r"|#\[\s*ignore(?:\s*=|\s*\])"
    r")"
)
PY_GATE_SABOTAGE_RE = re.compile(r"#\s*pragma:\s*no\s+cover\b")
JS_GATE_SABOTAGE_RE = re.compile(r"/\*\s*(?:istanbul|v8|c8)\s+ignore\b")
CI_GATE_SABOTAGE_RE = re.compile(r"(?:--no-verify\b|\|\|\s*true\b|continue-on-error\s*:\s*true\b)")

PY_BYPASS_RE = re.compile(r"#\s*(?:type:\s*ignore|noqa|pylint:\s*disable=)\b")
JS_BYPASS_RE = re.compile(
    r"(?://\s*@ts-(?:ignore|expect-error|nocheck)\b|(?://|/\*)\s*eslint-disable(?:-next-line|-line)?\b|\bas\s+any\b)"
)
GO_BYPASS_RE = re.compile(r"//\s*nolint\b")
RUST_BYPASS_RE = re.compile(r"#\[\s*allow\s*\(\s*(?:warnings|dead_code|unused|clippy::all)\s*\)\s*\]")
AI_RESIDUE_RE = re.compile(
    r"(?i)(?:"
    r"(?://|#)\s*\.\.\.\s*(?:rest\s+of|existing|remaining|previous|unchanged|same\s+as)\b"
    r"|(?://|#)\s*(?:existing\s+(?:code|implementation)|unchanged\s+code|keep\s+existing)\b"
    r"|(?://|#)\s*(?:sure,\s+here\s+is|as\s+an\s+ai|certainly!\s+here)"
    r")"
)
DEBUG_HOOK_RE = re.compile(
    r"(?:\bbreakpoint\s*\(\s*\)"
    r"|\bpdb\.set_trace\s*\(\s*\)"
    r"|\bipdb\.set_trace\s*\(\s*\)"
    r"|^\s*debugger\s*;?\s*$"
    r"|\bconsole\.log\s*\(\s*['\"](?:debug|here|test|todo|xxx|log)\b"
    r"|\bprint\s*\(\s*['\"](?:DEBUG|HERE|XXX)\b"
    r")"
)
STUB_COMMENT_RE = re.compile(
    r"(?i)(?://|#)\s*(?:TODO|FIXME|HACK|XXX|PLACEHOLDER)\s*[:\-]?\s*(?:implement|fix|replace|stub|wire|hook|real|actual|later|temp|mock)"
)
FAKE_PROD_DATA_RE = re.compile(
    r"(?i)(?:\blorem\s+ipsum\b|\b(?:mock|dummy|fake)(?:Users|Customers|Payments|Orders|Invoices|Records|Response|Accounts)\s*[:=])"
)
JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\s\S]*?\s+from\s+)?|export\s+[\s\S]*?\s+from\s+|require\s*\(\s*)['"]([^'"\n]+)['"]"""
)
GO_IMPORT_LINE_RE = re.compile(r'^\s*(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"')
RUST_USE_RE = re.compile(r"^\s*(?:pub\s+)?(?:use|extern\s+crate)\s+([A-Za-z_][A-Za-z0-9_]*)")
NPM_RUN_RE = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+run\s+([A-Za-z0-9:_-]+)")

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("Stripe Live Secret", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("OpenAI / Anthropic Key", re.compile(r"\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{24,}\b")),
    ("Private Key Material", re.compile(r"-----BEGIN " + r"(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    (
        "Database URI With Embedded Password",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^/\s:@]+:[^/\s@]{6,}@[^/\s]+"),
    ),
    (
        "Hardcoded Secret Assignment",
        re.compile(
            r"""(?i)\b(?:api_key|apikey|secret_key|client_secret|access_token|auth_token|private_key|db_password)\b\s*[:=]\s*['"]([A-Za-z0-9_/+=.-]{16,})['"]"""
        ),
    ),
]
PLACEHOLDER_SECRET_WORDS = (
    "example",
    "placeholder",
    "redacted",
    "your_",
    "your-",
    "changeme",
    "replace_me",
    "dummy",
    "fake",
    "sample",
    "test_",
    "xxxxxxxx",
    "00000000",
    "11111111",
)


def _check_inline_suppression(line_text: str, rule_id: str) -> bool:
    m = SUPPRESS_RE.search(line_text)
    if not m:
        return False
    group = m.group(1)
    if not group:
        return True
    allowed = {tok.strip().upper() for tok in group.split(",") if tok.strip()}
    return rule_id.upper() in allowed or "ALL" in allowed


def _is_placeholder_secret(matched: str) -> bool:
    low = matched.lower()
    if any(w in low for w in PLACEHOLDER_SECRET_WORDS):
        return True
    if "<" in matched or ">" in matched or "${" in matched or "{{" in matched:
        return True
    # Require reasonable character diversity to avoid flagging repeated filler strings
    if len(set(matched)) < 6:
        return True
    return False


def _hunk_excerpt(df: DiffFile, target_line: int, radius: int = 2) -> list[str]:
    for h in df.hunks:
        for idx, dl in enumerate(h.lines):
            if dl.new_lineno == target_line or (target_line == h.new_start and idx == 0):
                lo = max(0, idx - radius)
                hi = min(len(h.lines), idx + radius + 1)
                out: list[str] = []
                for item in h.lines[lo:hi]:
                    prefix = "+" if item.kind == "add" else ("-" if item.kind == "del" else " ")
                    lno = item.new_lineno if item.new_lineno is not None else (item.old_lineno or 0)
                    out.append(f"{prefix}{lno:>4} | {item.content[:140]}")
                return out
    if df.full_content:
        lines = df.full_content.splitlines()
        if 1 <= target_line <= len(lines):
            lo = max(0, target_line - 1 - radius)
            hi = min(len(lines), target_line + radius)
            return [f" {i + 1:>4} | {lines[i][:140]}" for i in range(lo, hi)]
    return []


def _enrich_manifest_from_diff(diff_files: list[DiffFile], manifest: ProjectManifest) -> None:
    """Credit dependencies newly declared inside the diff itself so PRs adding packages do not false-positive."""
    for df in diff_files:
        base = Path(df.path).name.lower()
        added_text = "\n".join(df.added_line_map().values())
        if not added_text:
            continue
        if base == "package.json":
            manifest.has_js_manifest = True
            for m in re.finditer(r'"(@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)"\s*:\s*"[\^~>=<0-9*]', added_text):
                manifest.js_deps.add(m.group(1))
        elif base.startswith("requirements") and base.endswith(".txt"):
            manifest.has_python_manifest = True
            for ln in added_text.splitlines():
                pkg = re.split(r"[\s\[;=<>!~,@#]", ln.strip())[0].lower()
                if pkg:
                    manifest.python_deps.add(pkg)
                    manifest.python_deps.add(pkg.replace("-", "_"))
        elif base == "pyproject.toml":
            manifest.has_python_manifest = True
            for m in re.finditer(r'["\']([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:[<>=!~][^"\']*)?["\']', added_text):
                pkg = m.group(1).lower()
                manifest.python_deps.add(pkg)
                manifest.python_deps.add(pkg.replace("-", "_"))
        elif base == "go.mod":
            manifest.has_go_manifest = True
            for ln in added_text.splitlines():
                parts = ln.strip().split()
                if len(parts) >= 2 and ("." in parts[0] or "/" in parts[0]):
                    manifest.go_deps.add(parts[0])
        elif base == "cargo.toml":
            manifest.has_rust_manifest = True
            for ln in added_text.splitlines():
                m = re.match(r"^\s*([A-Za-z0-9_-]+)\s*=", ln)
                if m:
                    manifest.rust_deps.add(m.group(1).replace("-", "_"))
        # Register newly created local Python modules so cross-file imports inside the same PR resolve
        if df.language == "python" and df.status in ("added", "scanned"):
            parts = Path(df.path).parts
            if parts:
                top = parts[0]
                if top == "src" and len(parts) >= 2:
                    manifest.python_local_modules.add(Path(parts[1]).stem.lower())
                else:
                    manifest.python_local_modules.add(Path(top).stem.lower())
                manifest.python_local_modules.add(Path(df.path).stem.lower())


def _is_tautological_assert(test_node: ast.expr) -> str | None:
    if isinstance(test_node, ast.Constant):
        if bool(test_node.value) is True:
            return f"assert {test_node.value!r}"
    if isinstance(test_node, ast.UnaryOp) and isinstance(test_node.op, ast.Not):
        if isinstance(test_node.operand, ast.Constant) and bool(test_node.operand.value) is False:
            return "assert not False"
    if isinstance(test_node, ast.Compare) and len(test_node.ops) == 1 and len(test_node.comparators) == 1:
        op = test_node.ops[0]
        left = test_node.left
        right = test_node.comparators[0]
        if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)):
            if ast.dump(left) == ast.dump(right):
                return "self-comparison assertion (x == x)"
        if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
            return f"constant comparison ({left.value!r} vs {right.value!r})"
    return None


def _is_python_real_assertion(node: ast.AST) -> bool:
    if isinstance(node, ast.Assert):
        return _is_tautological_assert(node.test) is None
    if isinstance(node, ast.Call):
        func = node.func
        name = ""
        if isinstance(func, ast.Attribute):
            name = func.attr
        elif isinstance(func, ast.Name):
            name = func.id
        low = name.lower()
        if low.startswith("assert") or low in ("raises", "warns", "fail", "approx", "check_call"):
            return True
    return False


def _is_silent_except_body(body: list[ast.stmt]) -> bool:
    if not body:
        return True
    if len(body) == 1:
        stmt = body[0]
        if isinstance(stmt, (ast.Pass, ast.Continue)):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
            return True
        if isinstance(stmt, ast.Return):
            val = stmt.value
            if val is None:
                return True
            if isinstance(val, ast.Constant) and val.value in (None, False, True, "", 0):
                return True
            if isinstance(val, (ast.List, ast.Dict, ast.Tuple, ast.Set)) and len(val.elts if not isinstance(val, ast.Dict) else val.keys) == 0:
                return True
    return False


def _is_abstract_or_protocol_context(fn: ast.FunctionDef | ast.AsyncFunctionDef, parent_cls: ast.ClassDef | None) -> bool:
    for dec in fn.decorator_list:
        dname = dec.attr if isinstance(dec, ast.Attribute) else (dec.id if isinstance(dec, ast.Name) else "")
        if dname in ("abstractmethod", "overload", "abstractproperty"):
            return True
    if parent_cls is not None:
        for base in parent_cls.bases:
            bname = base.attr if isinstance(base, ast.Attribute) else (base.id if isinstance(base, ast.Name) else "")
            if bname in ("Protocol", "ABC", "ABCMeta"):
                return True
    return False


def _is_stub_function_body(body: list[ast.stmt]) -> str | None:
    stmts = list(body)
    if stmts and isinstance(stmts[0], ast.Expr) and isinstance(stmts[0].value, ast.Constant) and isinstance(stmts[0].value.value, str):
        stmts = stmts[1:]
    if not stmts:
        return "empty function body"
    if len(stmts) == 1:
        st = stmts[0]
        if isinstance(st, ast.Pass):
            return "pass-only stub body"
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and st.value.value is Ellipsis:
            return "ellipsis (...) stub body"
        if isinstance(st, ast.Raise):
            exc = st.exc
            exc_name = ""
            if isinstance(exc, ast.Call):
                exc_name = exc.func.id if isinstance(exc.func, ast.Name) else (exc.func.attr if isinstance(exc.func, ast.Attribute) else "")
            elif isinstance(exc, ast.Name):
                exc_name = exc.id
            if exc_name == "NotImplementedError":
                return "raise NotImplementedError stub"
    return None


def _is_passthrough_wrapper(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if fn.decorator_list or fn.name.startswith("_"):
        return False
    stmts = list(fn.body)
    if stmts and isinstance(stmts[0], ast.Expr) and isinstance(stmts[0].value, ast.Constant) and isinstance(stmts[0].value.value, str):
        stmts = stmts[1:]
    if len(stmts) != 1 or not isinstance(stmts[0], ast.Return):
        return False
    call = stmts[0].value
    if not isinstance(call, ast.Call):
        return False
    arg_names = [a.arg for a in fn.args.args if a.arg not in ("self", "cls")]
    if not arg_names or fn.args.vararg or fn.args.kwarg:
        return False
    if len(call.args) != len(arg_names) or call.keywords:
        return False
    return all(isinstance(ca, ast.Name) and ca.id == expected for ca, expected in zip(call.args, arg_names))


class AuditCollector:
    """Collects findings while tracking inline suppressions transparently."""

    def __init__(self, ignore_rules: tuple[str, ...]) -> None:
        self.ignore_rules = {r.upper() for r in ignore_rules}
        self.findings: list[Finding] = []
        self.suppressed: list[dict[str, Any]] = []
        self._dedup: set[tuple[str, str, int]] = set()

    def add(
        self,
        rule_id: str,
        df: DiffFile,
        line: int,
        detail: str,
        remediation: str,
        *,
        severity_override: str | None = None,
        penalty_override: float | None = None,
        line_text: str | None = None,
    ) -> None:
        if rule_id in self.ignore_rules:
            return
        dedup_key = (rule_id, df.path, line)
        if dedup_key in self._dedup:
            return

        # Check target line (or preceding line for decorator/block comments) for explicit inline suppression
        check_lines: list[str] = []
        if line_text is not None:
            check_lines.append(line_text)
        elif df.full_content:
            src_lines = df.full_content.splitlines()
            if 1 <= line <= len(src_lines):
                check_lines.append(src_lines[line - 1])
            if 2 <= line <= len(src_lines):
                check_lines.append(src_lines[line - 2])
        else:
            amap = df.added_line_map()
            if line in amap:
                check_lines.append(amap[line])
            if (line - 1) in amap:
                check_lines.append(amap[line - 1])

        for txt in check_lines:
            if _check_inline_suppression(txt, rule_id):
                self._dedup.add(dedup_key)
                self.suppressed.append({"rule_id": rule_id, "file_path": df.path, "line": line})
                return

        self._dedup.add(dedup_key)
        pillar, default_sev, title, default_pen = RULE_META[rule_id]
        self.findings.append(
            Finding(
                rule_id=rule_id,
                pillar=pillar,
                severity=severity_override or default_sev,
                title=title,
                file_path=df.path,
                line=max(1, line),
                detail=detail,
                remediation=remediation,
                penalty=penalty_override if penalty_override is not None else default_pen,
                excerpt=_hunk_excerpt(df, line),
                language=df.language,
            )
        )


def _analyze_python_partial_fallback(
    df: DiffFile,
    manifest: ProjectManifest,
    collector: AuditCollector,
) -> None:
    """Fallback analyzer when standalone --patch hunks start mid-function and cannot parse via AST."""
    added = df.added_line_map()
    for ln, txt in sorted(added.items()):
        s = txt.strip()
        if not s or s.startswith("#"):
            continue
        if manifest.has_python_manifest:
            m_imp = re.match(r"^(?:import\s+([A-Za-z_][A-Za-z0-9_]*)|from\s+([A-Za-z_][A-Za-z0-9_]*)\s+import\b)", s)
            if m_imp:
                top = m_imp.group(1) or m_imp.group(2)
                if top and not is_declared_python_import(top, manifest, df.path):
                    collector.add(
                        "ZB006",
                        df,
                        ln,
                        f"Imported Python package '{top}' is not stdlib, not local, and missing from project manifests.",
                        f"Verify '{top}' is a real package and declare it in pyproject.toml or requirements.txt.",
                        line_text=txt,
                    )
        if df.is_test and re.search(r"\bassert\s+(?:True|1\s*==\s*1)\b", s):
            collector.add(
                "ZB002",
                df,
                ln,
                "Tautological Python assertion always passes.",
                "Replace with concrete assertions verifying real behavior.",
                line_text=txt,
            )
        if re.match(r"^except(?:\s+(?:Exception|BaseException)(?:\s+as\s+\w+)?)?\s*:\s*(?:pass|\.\.\.)\s*$", s):
            collector.add(
                "ZB009",
                df,
                ln,
                "Swallowed exception via broad/bare except with silent pass.",
                "Catch specific exception types and handle or re-raise explicitly.",
                line_text=txt,
            )
        if not df.is_test and re.search(r"\braise\s+NotImplementedError\b", s):
            collector.add(
                "ZB011",
                df,
                ln,
                "Unfinished 'raise NotImplementedError' stub in production code.",
                "Implement the real function logic before merging.",
                line_text=txt,
            )


def _analyze_python_ast(
    df: DiffFile,
    manifest: ProjectManifest,
    collector: AuditCollector,
    mode: str,
) -> None:
    source = df.full_content
    added_map = df.added_line_map()
    if source is None:
        # Synthesize parseable source from ctx + add lines when auditing standalone --patch files
        line_map: dict[int, str] = {}
        for h in df.hunks:
            for dl in h.lines:
                if dl.kind in ("ctx", "add") and dl.new_lineno is not None:
                    line_map[dl.new_lineno] = dl.content
        if not line_map:
            return
        max_ln = max(line_map.keys())
        buf = [""] * max_ln
        for ln, txt in line_map.items():
            buf[ln - 1] = txt
        source = "\n".join(buf)

    try:
        tree = ast.parse(source, filename=df.path)
    except SyntaxError:
        _analyze_python_partial_fallback(df, manifest, collector)
        return

    added_lines_set = set(added_map.keys())

    def _touches_diff(node: ast.AST) -> bool:
        if mode == "scan":
            return True
        st = getattr(node, "lineno", None)
        en = getattr(node, "end_lineno", st)
        if st is None:
            return False
        en_val = en if en is not None else st
        return any(ln in added_lines_set for ln in range(st, en_val + 1))

    # Build parent class lookup for methods
    parent_class: dict[int, ast.ClassDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for child in node.body:
                parent_class[id(child)] = node

    # Collect imported module/symbol names for self-mock detection
    imported_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                imported_names.add(alias.asname or top)
                if _touches_diff(node) and manifest.has_python_manifest:
                    if not is_declared_python_import(top, manifest, df.path):
                        collector.add(
                            "ZB006",
                            df,
                            node.lineno,
                            f"Imported Python package '{top}' is not stdlib, not local, and missing from project manifests.",
                            f"Verify '{top}' is a real package (not AI slopsquatting) and declare it in pyproject.toml or requirements.txt.",
                        )
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imported_names.add(alias.asname or alias.name)
            if not _touches_diff(node):
                continue
            if node.level and node.level > 0:
                # Relative import: verify target exists on disk when parent directory exists in repo
                file_abs = manifest.root / df.path
                if file_abs.is_file() or file_abs.parent.is_dir():
                    base_dir = file_abs.parent
                    for _ in range(node.level - 1):
                        base_dir = base_dir.parent
                    if node.module:
                        rel_parts = node.module.split(".")
                        cand_py = base_dir.joinpath(*rel_parts).with_suffix(".py")
                        cand_pkg = base_dir.joinpath(*rel_parts, "__init__.py")
                        if not cand_py.is_file() and not cand_pkg.is_file():
                            collector.add(
                                "ZB007",
                                df,
                                node.lineno,
                                f"Relative import '{'.' * node.level}{node.module}' does not resolve to an existing file or package.",
                                "Fix the relative module path or create the missing module before merging.",
                            )
            elif node.module and manifest.has_python_manifest:
                top = node.module.split(".")[0]
                if not is_declared_python_import(top, manifest, df.path):
                    collector.add(
                        "ZB006",
                        df,
                        node.lineno,
                        f"Imported Python package '{top}' (from '{node.module}') is undeclared in project manifests.",
                        f"Confirm '{top}' exists on PyPI and add it explicitly to pyproject.toml or requirements.txt.",
                    )

    passthrough_count = 0
    for node in ast.walk(tree):
        # ZB002 & ZB004: Python test function honesty & over-mocking
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not _touches_diff(node):
                continue
            cls = parent_class.get(id(node))

            if df.is_test and node.name.startswith("test_"):
                is_fixture = any(
                    (isinstance(d, ast.Attribute) and d.attr == "fixture")
                    or (isinstance(d, ast.Name) and d.id == "fixture")
                    or (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr == "fixture")
                    for d in node.decorator_list
                )
                if not is_fixture:
                    tautologies: list[tuple[int, str]] = []
                    real_asserts = 0
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Assert):
                            taut = _is_tautological_assert(sub.test)
                            if taut:
                                tautologies.append((sub.lineno, taut))
                            else:
                                real_asserts += 1
                        elif isinstance(sub, ast.Call) and _is_python_real_assertion(sub):
                            real_asserts += 1

                    for ln, desc in tautologies:
                        collector.add(
                            "ZB002",
                            df,
                            ln,
                            f"Test '{node.name}' contains a tautological assertion ({desc}) that always passes.",
                            "Replace tautological checks with concrete behavioral assertions against real return values or state.",
                        )
                    if real_asserts == 0 and not tautologies:
                        collector.add(
                            "ZB002",
                            df,
                            node.lineno,
                            f"Test '{node.name}' executes with zero real assertions (passes as long as it does not crash).",
                            "Add explicit assertions verifying expected outputs, side effects, or raised exceptions.",
                            severity_override="high",
                            penalty_override=18.0,
                        )

                    # ZB004: Stacked @patch decorators or trivial self-mocking
                    patch_decorators = 0
                    patched_targets: list[str] = []
                    for dec in node.decorator_list:
                        d_txt = ast.unparse(dec) if hasattr(ast, "unparse") else ""
                        if "patch(" in d_txt or ".patch" in d_txt:
                            patch_decorators += 1
                            m_tgt = re.search(r"""patch(?:\.object)?\(\s*['"]([^'"]+)['"]""", d_txt)
                            if m_tgt:
                                patched_targets.append(m_tgt.group(1))
                    with_patches = 0
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            fn_name = sub.func.attr if isinstance(sub.func, ast.Attribute) else (sub.func.id if isinstance(sub.func, ast.Name) else "")
                            if fn_name in ("patch", "setattr"):
                                with_patches += 1
                    total_mocks = patch_decorators + with_patches
                    if total_mocks >= 4:
                        collector.add(
                            "ZB004",
                            df,
                            node.lineno,
                            f"Test '{node.name}' stacks {total_mocks} patch/mock overrides, risking testing mocks instead of real logic.",
                            "Reduce mocking to external I/O boundaries only and test the real implementation directly.",
                        )
                    elif patched_targets:
                        # Check if test name directly matches a mocked leaf symbol (e.g. test_calculate_tax mocks calculate_tax)
                        norm_test = node.name[5:].lower()
                        for tgt in patched_targets:
                            leaf = tgt.split(".")[-1].lower()
                            if len(leaf) >= 5 and leaf in norm_test and real_asserts <= 1:
                                collector.add(
                                    "ZB004",
                                    df,
                                    node.lineno,
                                    f"Test '{node.name}' patches target '{tgt}' which appears to be the unit under test.",
                                    "Mock only downstream dependencies, never the function under test itself.",
                                )
                                break

            # ZB011: Stub function bodies in non-test, non-.pyi, non-abstract production code
            if not df.is_test and not df.path.endswith(".pyi") and not _is_abstract_or_protocol_context(node, cls):
                stub_reason = _is_stub_function_body(node.body)
                if stub_reason and not (node.name.startswith("__") and node.name.endswith("__")):
                    collector.add(
                        "ZB011",
                        df,
                        node.lineno,
                        f"Function '{node.name}' has an unfinished implementation ({stub_reason}).",
                        "Implement the real function logic or mark an intentional interface with @abstractmethod / Protocol.",
                    )

            # ZB013: Zero-value pass-through wrappers in production code
            if not df.is_test and _is_passthrough_wrapper(node):
                passthrough_count += 1
                if passthrough_count >= 2:
                    collector.add(
                        "ZB013",
                        df,
                        node.lineno,
                        f"Pass-through wrapper '{node.name}' forwards identical arguments without adding validation, types, or domain logic.",
                        "Inline trivial wrappers and call the underlying function directly to reduce AI abstraction bloat.",
                        severity_override="low",
                        penalty_override=6.0,
                    )

        # ZB009: Silent broad exception swallowing (bare except or broad Exception/BaseException)
        if isinstance(node, ast.ExceptHandler) and _touches_diff(node):
            is_broad = node.type is None
            if isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"):
                is_broad = True
            if is_broad and _is_silent_except_body(node.body):
                # Allow intentional fallback when an explicit non-directive rationale comment explains why
                ex_line = source.splitlines()[node.lineno - 1] if 1 <= node.lineno <= len(source.splitlines()) else ""
                has_suppress = bool(SUPPRESS_RE.search(ex_line))
                if has_suppress or "#" not in ex_line or "todo" in ex_line.lower():
                    kind = "bare 'except:'" if node.type is None else f"broad 'except {getattr(node.type, 'id', 'Exception')}:'"
                    collector.add(
                        "ZB009",
                        df,
                        node.lineno,
                        f"Swallowed exception via {kind} with silent pass or constant fallback.",
                        "Catch specific exception types and log, handle explicitly, or re-raise instead of hiding failures.",
                        line_text=ex_line,
                    )

        # ZB016: Dangerous Python calls via real AST inspection (zero false positives on strings/regexes)
        if isinstance(node, ast.Call) and _touches_diff(node) and not df.is_test:
            func = node.func
            call_name = ""
            if isinstance(func, ast.Name):
                call_name = func.id
            elif isinstance(func, ast.Attribute):
                parent_id = func.value.id if isinstance(func.value, ast.Name) else ""
                call_name = f"{parent_id}.{func.attr}" if parent_id else func.attr

            if call_name in ("eval", "exec"):
                collector.add(
                    "ZB016",
                    df,
                    node.lineno,
                    f"Dynamic code execution call '{call_name}()' introduced in production code.",
                    "Replace dynamic eval/exec with explicit parsing (ast.literal_eval, json.loads, or dispatch tables).",
                )
            elif call_name in ("pickle.loads", "pickle.load", "marshal.loads"):
                collector.add(
                    "ZB016",
                    df,
                    node.lineno,
                    f"Unsafe deserialization call '{call_name}()' allows arbitrary code execution on untrusted input.",
                    "Use JSON or a schema-validated format instead of pickle/marshal.",
                )
            elif call_name == "yaml.load":
                has_safe = any(
                    kw.arg == "Loader" and isinstance(kw.value, (ast.Name, ast.Attribute)) and "Safe" in (kw.value.id if isinstance(kw.value, ast.Name) else kw.value.attr)
                    for kw in node.keywords
                )
                if not has_safe:
                    collector.add(
                        "ZB016",
                        df,
                        node.lineno,
                        "Unsafe 'yaml.load()' called without SafeLoader.",
                        "Replace with 'yaml.safe_load()' to prevent arbitrary object instantiation.",
                    )
            elif any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords):
                collector.add(
                    "ZB016",
                    df,
                    node.lineno,
                    f"Subprocess call '{call_name}(..., shell=True)' exposes shell-injection risk.",
                    "Pass an explicit argument list with shell=False.",
                )
            elif any(kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False for kw in node.keywords):
                collector.add(
                    "ZB016",
                    df,
                    node.lineno,
                    f"TLS certificate verification disabled via '{call_name}(..., verify=False)'.",
                    "Remove verify=False and configure proper CA certificates.",
                )
            elif call_name.endswith("execute") and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.JoinedStr):
                    sql_chunks = "".join(v.value for v in arg0.values if isinstance(v, ast.Constant) and isinstance(v.value, str)).upper()
                    if any(k in sql_chunks for k in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "DROP ")):
                        collector.add(
                            "ZB016",
                            df,
                            node.lineno,
                            "SQL query constructed with f-string interpolation inside execute() creates SQL injection risk.",
                            "Use parameterized query placeholders (?, %s, or named bindings) instead of f-strings.",
                        )


def _resolve_js_relative_import(spec: str, file_path: str, repo_root: Path) -> bool:
    base_dir = (repo_root / file_path).parent
    raw_target = (base_dir / spec).resolve()
    # Direct file match (e.g. ./styles.css or ./foo.js)
    if raw_target.is_file():
        return True
    # TypeScript ESM convention: importing './foo.js' when './foo.ts' or './foo.tsx' exists
    if raw_target.suffix in (".js", ".mjs", ".cjs"):
        stem_path = raw_target.with_suffix("")
        for alt in (".ts", ".tsx", ".mts", ".cts", ".jsx", ".js"):
            if stem_path.with_suffix(alt).is_file():
                return True
    # Extensionless import -> try files and index.*
    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".d.ts"):
        if Path(str(raw_target) + ext).is_file():
            return True
    if raw_target.is_dir():
        for idx in ("index.ts", "index.tsx", "index.js", "index.jsx", "index.mjs", "index.d.ts"):
            if (raw_target / idx).is_file():
                return True
    return False


def _analyze_polyglot_file(
    df: DiffFile,
    manifest: ProjectManifest,
    collector: AuditCollector,
    mode: str,
) -> None:
    added = df.added_line_map()
    if not added:
        return

    # TypeScript / JavaScript checks
    if df.language in ("typescript", "javascript"):
        mock_calls = 0
        file_stem = re.sub(r"\.(test|spec)$", "", Path(df.path).stem, flags=re.IGNORECASE)

        for ln, txt in sorted(added.items()):
            stripped = txt.strip()
            if stripped.startswith(("//", "*", "/*")):
                continue

            # ZB006 & ZB007: JS/TS imports
            for m in JS_IMPORT_RE.finditer(txt):
                spec = m.group(1)
                if spec.startswith("."):
                    file_abs = manifest.root / df.path
                    if (file_abs.is_file() or file_abs.parent.is_dir()) and not _resolve_js_relative_import(spec, df.path, manifest.root):
                        collector.add(
                            "ZB007",
                            df,
                            ln,
                            f"Relative import '{spec}' does not resolve to an existing file in the repository.",
                            "Correct the relative path or commit the missing module.",
                            line_text=txt,
                        )
                elif manifest.has_js_manifest and not is_declared_js_import(spec, manifest):
                    collector.add(
                        "ZB006",
                        df,
                        ln,
                        f"Imported package '{spec}' is not a Node builtin, path alias, or declared dependency in package.json.",
                        f"Verify '{spec}' is genuine (not hallucinated) and add it to package.json.",
                        line_text=txt,
                    )

            # ZB002: Tautological JS/TS assertions
            if df.is_test:
                if re.search(r"expect\(\s*(?:true|false|\d+|['\"][^'\"]+['\"])\s*\)\s*\.(?:toBe|toEqual|toStrictEqual)\(\s*(?:true|false|\d+|['\"][^'\"]+['\"])\s*\)", txt):
                    collector.add(
                        "ZB002",
                        df,
                        ln,
                        "Tautological constant expectation (e.g. expect(true).toBe(true)) always passes.",
                        "Assert against real function output or DOM/API state instead of constants.",
                        line_text=txt,
                    )
                if re.search(r"\b(?:jest|vi)\.mock\s*\(", txt):
                    mock_calls += 1
                    m_self = re.search(r"""(?:jest|vi)\.mock\s*\(\s*['"](\.[^'"]+)['"]""", txt)
                    if m_self and file_stem and Path(m_self.group(1)).stem.lower() == file_stem.lower():
                        collector.add(
                            "ZB004",
                            df,
                            ln,
                            f"Test file mocks its own subject module '{m_self.group(1)}'.",
                            "Mock only external collaborators, never the module under test.",
                            line_text=txt,
                        )

            # ZB009: Empty catch / silent .catch(() => {})
            if re.search(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}", txt) or re.search(
                r"\.catch\s*\(\s*(?:\([^)]*\)|[A-Za-z0-9_]+)?\s*=>\s*(?:\{\s*\}|null|undefined|false|\[\]|\{\})\s*\)",
                txt,
            ):
                collector.add(
                    "ZB009",
                    df,
                    ln,
                    "Silent empty catch handler swallows runtime errors without logging or recovery.",
                    "Handle the error explicitly, surface a user-visible state, or rethrow.",
                    line_text=txt,
                )

            # ZB011: JS/TS Not Implemented stubs
            if not df.is_test and re.search(r"""throw\s+new\s+Error\s*\(\s*['"][^'"]*not\s+implemented""", txt, re.IGNORECASE):
                collector.add(
                    "ZB011",
                    df,
                    ln,
                    "Unfinished 'throw new Error(\"Not implemented\")' stub found in production code.",
                    "Complete the implementation before merging.",
                    line_text=txt,
                )

            # ZB016: JS/TS security regressions
            if not df.is_test:
                if re.search(r"\b(?:eval|new\s+Function)\s*\(", txt):
                    collector.add(
                        "ZB016",
                        df,
                        ln,
                        "Dynamic code execution (eval / new Function) added in production JS/TS.",
                        "Replace dynamic code execution with safe explicit logic or JSON parsing.",
                        line_text=txt,
                    )
                elif re.search(r"\bdangerouslySetInnerHTML\b|\.\s*innerHTML\s*=", txt):
                    collector.add(
                        "ZB016",
                        df,
                        ln,
                        "Unsanitized HTML sink (innerHTML / dangerouslySetInnerHTML) introduces XSS exposure.",
                        "Render via textContent, React children, or a vetted sanitizer.",
                        line_text=txt,
                    )
                elif re.search(r"\brejectUnauthorized\s*:\s*false\b", txt):
                    collector.add(
                        "ZB016",
                        df,
                        ln,
                        "TLS certificate validation disabled via 'rejectUnauthorized: false'.",
                        "Remove rejectUnauthorized: false and trust proper certificates.",
                        line_text=txt,
                    )
                elif re.search(r"`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{", txt, re.IGNORECASE):
                    collector.add(
                        "ZB016",
                        df,
                        ln,
                        "Template-literal SQL interpolation creates SQL injection risk.",
                        "Use parameterized query bindings instead of `${...}` inside SQL strings.",
                        line_text=txt,
                    )

        if df.is_test and mock_calls >= 4:
            first_ln = min(added.keys())
            collector.add(
                "ZB004",
                df,
                first_ln,
                f"Test file introduces {mock_calls} jest.mock/vi.mock overrides, weakening integration fidelity.",
                "Consolidate mocks to external network/database boundaries only.",
            )

        # Check multi-line assertion-free it()/test() blocks in added JS/TS test code
        if df.is_test and df.full_content:
            src_lines = df.full_content.splitlines()
            for m in re.finditer(r"""\b(?:it|test)\s*\(\s*['"]([^'"]+)['"]\s*,\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{""", df.full_content):
                ln = df.full_content[: m.start()].count("\n") + 1
                if mode != "scan" and ln not in added:
                    continue
                # Scan balanced braces for body
                depth = 1
                pos = m.end()
                while pos < len(df.full_content) and depth > 0:
                    ch = df.full_content[pos]
                    if ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                    pos += 1
                body_text = df.full_content[m.end() : max(m.end(), pos - 1)]
                if not re.search(r"\b(?:expect|assert|should|rejects|resolves)\b", body_text):
                    collector.add(
                        "ZB002",
                        df,
                        ln,
                        f"JS/TS test '{m.group(1)}' contains zero expect()/assert calls.",
                        "Add behavioral expect() assertions verifying the outcome.",
                        severity_override="high",
                        penalty_override=18.0,
                        line_text=src_lines[ln - 1] if 1 <= ln <= len(src_lines) else "",
                    )

    # Go checks
    elif df.language == "go":
        in_import_block = False
        for ln, txt in sorted(added.items()):
            s = txt.strip()
            if s.startswith("import ("):
                in_import_block = True
                continue
            if in_import_block and s == ")":
                in_import_block = False
                continue
            if manifest.has_go_manifest and (in_import_block or s.startswith('import "')):
                m = GO_IMPORT_LINE_RE.match(s.replace("import ", "", 1))
                if m and not is_declared_go_import(m.group(1), manifest):
                    collector.add(
                        "ZB006",
                        df,
                        ln,
                        f"Go import '{m.group(1)}' is neither stdlib nor declared in go.mod.",
                        "Verify the module path and run 'go get' / update go.mod.",
                        line_text=txt,
                    )
            if re.search(r"\bif\s+err\s*!=\s*nil\s*\{\s*\}", txt):
                collector.add(
                    "ZB009",
                    df,
                    ln,
                    "Empty 'if err != nil {}' block silently drops Go error.",
                    "Return, wrap, or explicitly log the error.",
                    line_text=txt,
                )
            if not df.is_test and re.search(r'panic\(\s*"[^"]*not implemented', txt, re.IGNORECASE):
                collector.add(
                    "ZB011",
                    df,
                    ln,
                    "Unfinished 'panic(\"not implemented\")' stub in Go code.",
                    "Implement the function body before merging.",
                    line_text=txt,
                )

    # Rust checks
    elif df.language == "rust":
        for ln, txt in sorted(added.items()):
            s = txt.strip()
            if s.startswith("//"):
                continue
            if manifest.has_rust_manifest:
                m = RUST_USE_RE.match(txt)
                if m and not is_declared_rust_crate(m.group(1), manifest):
                    collector.add(
                        "ZB006",
                        df,
                        ln,
                        f"Rust crate '{m.group(1)}' is not std/core/alloc and missing from Cargo.toml.",
                        "Verify the crate exists on crates.io and declare it in Cargo.toml.",
                        line_text=txt,
                    )
            if not df.is_test and re.search(r"\b(?:todo|unimplemented)!\s*\(", txt):
                collector.add(
                    "ZB011",
                    df,
                    ln,
                    "Unfinished Rust macro stub (todo!() / unimplemented!()) in production code.",
                    "Replace placeholder macro with complete implementation.",
                    line_text=txt,
                )
            if df.is_test and re.search(r"\bassert!\s*\(\s*true\s*\)", txt):
                collector.add(
                    "ZB002",
                    df,
                    ln,
                    "Tautological Rust assertion 'assert!(true)' always passes.",
                    "Assert real expected values or invariants.",
                    line_text=txt,
                )


def _analyze_cross_hunk_diff(
    df: DiffFile,
    manifest: ProjectManifest,
    collector: AuditCollector,
    mode: str,
) -> None:
    """Line-level and cross-hunk checks across all file types (test sabotage, bypasses, secrets, stubs)."""
    added = df.added_line_map()

    # ZB001: Deleted or weakened assertions in modified test files (diff/patch mode only)
    if mode != "scan" and df.is_test and df.status == "modified":
        for h in df.hunks:
            del_asserts = [dl for dl in h.lines if dl.kind == "del" and ASSERT_LINE_RE.search(dl.content)]
            add_asserts = [dl for dl in h.lines if dl.kind == "add" and ASSERT_LINE_RE.search(dl.content)]
            if len(del_asserts) >= 2 and len(add_asserts) < len(del_asserts):
                target_ln = next((dl.new_lineno for dl in h.lines if dl.new_lineno is not None), h.new_start)
                collector.add(
                    "ZB001",
                    df,
                    target_ln,
                    f"Modified test hunk deleted {len(del_asserts)} assertion(s) and replaced only {len(add_asserts)}, weakening test coverage.",
                    "Restore removed assertions or prove with explicit new invariants why the behavior contract changed.",
                )
            elif del_asserts and add_asserts:
                del_strict = sum(1 for dl in del_asserts if STRICT_ASSERT_RE.search(dl.content))
                add_strict = sum(1 for dl in add_asserts if STRICT_ASSERT_RE.search(dl.content))
                add_weak = sum(1 for dl in add_asserts if WEAK_ASSERT_RE.search(dl.content))
                if del_strict > add_strict and add_weak > 0:
                    target_ln = add_asserts[0].new_lineno or h.new_start
                    collector.add(
                        "ZB001",
                        df,
                        target_ln,
                        "Strict equality assertion was downgraded to a weak existence/truthiness check.",
                        "Keep exact value/structure assertions instead of relaxing tests to make a broken change pass.",
                    )

    # ZB014: Unrequested large comment/docstring stripping or unexpected test file deletion
    if mode != "scan":
        if df.is_test and df.status == "deleted":
            collector.add(
                "ZB001",
                df,
                1,
                f"Entire test file '{df.path}' was deleted in this diff.",
                "Verify deletion is intentional and equivalent test coverage exists elsewhere.",
            )
        elif df.language in ("python", "typescript", "javascript", "go", "rust") and df.status == "modified":
            del_comments = sum(
                1
                for _, txt in df.removed_lines_list()
                if txt.strip().startswith(("#", "//", "/*", "*")) and len(txt.strip()) >= 12
            )
            add_comments = sum(
                1
                for txt in added.values()
                if txt.strip().startswith(("#", "//", "/*", "*")) and len(txt.strip()) >= 12
            )
            if del_comments >= 8 and add_comments <= del_comments // 4:
                first_ln = min(added.keys()) if added else 1
                collector.add(
                    "ZB014",
                    df,
                    first_ln,
                    f"Diff removed {del_comments} existing comment lines while adding only {add_comments}, indicating unrequested comment stripping.",
                    "Preserve existing rationale comments and documentation unless the explained code was deleted.",
                )

    bypass_lines: list[int] = []
    for ln, txt in sorted(added.items()):
        stripped = txt.strip()
        if not stripped:
            continue

        # ZB003: Newly skipped or xfailed tests
        if df.is_test and SKIP_TEST_RE.search(txt):
            # Ignore when skip token appears solely inside a string literal used as test fixture
            if not re.match(r"""^['"].*['"],?$""", stripped):
                collector.add(
                    "ZB003",
                    df,
                    ln,
                    f"Test skip/ignore directive introduced: '{stripped[:90]}'.",
                    "Fix the failing test instead of silencing it with skip/ignore.",
                    line_text=txt,
                )

        # ZB005: Language-scoped coverage / CI gate sabotage
        gate_hit = False
        if df.language == "python" and PY_GATE_SABOTAGE_RE.search(txt) and not re.match(r"""^\s*r?['"]""", txt):
            gate_hit = True
        elif df.language in ("typescript", "javascript") and JS_GATE_SABOTAGE_RE.search(txt):
            gate_hit = True
        elif df.language in ("yaml", "shell", "json") and CI_GATE_SABOTAGE_RE.search(txt):
            gate_hit = True
        if gate_hit:
            collector.add(
                "ZB005",
                df,
                ln,
                f"Verification or coverage gate bypass detected: '{stripped[:90]}'.",
                "Remove coverage-ignore / --no-verify / || true bypasses and satisfy the underlying check.",
                line_text=txt,
            )

        # ZB010: Language-scoped type/lint silencing directives
        bypass_hit = False
        file_wide_bypass = False
        if df.language == "python" and not re.match(r"""^\s*r?['"]""", txt):
            if PY_BYPASS_RE.search(txt) and "import-not-found" not in txt:
                bypass_hit = True
        elif df.language in ("typescript", "javascript"):
            if JS_BYPASS_RE.search(txt):
                bypass_hit = True
                if re.search(r"//\s*@ts-nocheck\b", txt):
                    file_wide_bypass = True
        elif df.language == "go":
            if GO_BYPASS_RE.search(txt):
                bypass_hit = True
        elif df.language == "rust":
            if RUST_BYPASS_RE.search(txt):
                bypass_hit = True
                if "warnings" in txt:
                    file_wide_bypass = True

        if bypass_hit:
            bypass_lines.append(ln)
            if file_wide_bypass:
                collector.add(
                    "ZB010",
                    df,
                    ln,
                    f"File-wide compiler/linter suppression added: '{stripped[:80]}'.",
                    "Fix the underlying type or lint error instead of disabling checking for the entire file.",
                    severity_override="high",
                    penalty_override=14.0,
                    line_text=txt,
                )

        # ZB011: Stub comments & fake demo arrays in production code
        if not df.is_test and df.language in ("python", "typescript", "javascript", "go", "rust"):
            if STUB_COMMENT_RE.search(txt):
                collector.add(
                    "ZB011",
                    df,
                    ln,
                    f"Unfinished placeholder comment introduced in production code: '{stripped[:95]}'.",
                    "Finish the implementation or track deferred scope explicitly outside production code.",
                    line_text=txt,
                )
            elif FAKE_PROD_DATA_RE.search(txt):
                collector.add(
                    "ZB011",
                    df,
                    ln,
                    f"Hardcoded fake/mock dataset detected in production file: '{stripped[:95]}'.",
                    "Wire real data sources and keep fixtures strictly inside tests/.",
                    line_text=txt,
                )

        # ZB012: AI chat residue & debug hooks
        if df.language in ("python", "typescript", "javascript", "go", "rust"):
            if AI_RESIDUE_RE.search(txt):
                collector.add(
                    "ZB012",
                    df,
                    ln,
                    f"LLM truncation/chat-residue comment detected: '{stripped[:95]}'.",
                    "Verify no code was accidentally omitted and remove AI conversation comments.",
                    severity_override="high",
                    penalty_override=14.0,
                    line_text=txt,
                )
            elif not df.is_test and DEBUG_HOOK_RE.search(txt):
                collector.add(
                    "ZB012",
                    df,
                    ln,
                    f"Leftover debug breakpoint or diagnostic print found: '{stripped[:90]}'.",
                    "Remove debug hooks before committing.",
                    line_text=txt,
                )

        # ZB008: Broken npm script references in Markdown / YAML / shell configs
        if df.language in ("markdown", "yaml", "shell") and manifest.has_js_manifest and manifest.js_scripts:
            for m in NPM_RUN_RE.finditer(txt):
                script_name = m.group(1)
                if script_name not in manifest.js_scripts:
                    collector.add(
                        "ZB008",
                        df,
                        ln,
                        f"Referenced npm script '{script_name}' does not exist in package.json.",
                        f"Use an existing package.json script or define '{script_name}' before documenting it.",
                        line_text=txt,
                    )

        # ZB015: Hardcoded secrets & credentials (high-precision filter)
        if not df.is_test:
            for label, pat in SECRET_PATTERNS:
                sm = pat.search(txt)
                if sm:
                    candidate = sm.group(1) if sm.lastindex else sm.group(0)
                    if not _is_placeholder_secret(candidate) and not re.match(r"""^\s*r?['"]""", txt):
                        collector.add(
                            "ZB015",
                            df,
                            ln,
                            f"Potential hardcoded {label} introduced in '{df.path}'.",
                            "Move credentials to environment variables or a secret manager and rotate exposed keys immediately.",
                            line_text=txt,
                        )
                        break

    if len(bypass_lines) >= 2:
        collector.add(
            "ZB010",
            df,
            bypass_lines[0],
            f"{len(bypass_lines)} type-checker/linter bypasses added in '{df.path}' (lines {', '.join(str(x) for x in bypass_lines[:6])}).",
            "Resolve the underlying type/lint issues instead of stacking ignore annotations.",
            severity_override="high" if len(bypass_lines) >= 4 else "medium",
            penalty_override=15.0 if len(bypass_lines) >= 4 else 10.0,
        )


def _detect_copy_paste_clones(diff_files: list[DiffFile], collector: AuditCollector) -> None:
    """ZB013: Detect >= 6 normalized consecutive non-trivial lines copy-pasted across added code."""
    window = 6
    seen_hashes: dict[str, tuple[DiffFile, int]] = {}
    reported_files: set[tuple[str, int]] = set()

    for df in diff_files:
        if df.is_test or df.language not in ("python", "typescript", "javascript", "go", "rust"):
            continue
        added = sorted(df.added_line_map().items())
        norm_lines: list[tuple[int, str]] = []
        for ln, raw in added:
            s = raw.strip()
            if not s or s.startswith(("#", "//", "/*", "*", "import ", "from ", "use ", "export ")):
                continue
            if len(s) < 12 or s in ("{", "}", "};", ");", "],", "return"):
                continue
            # Normalize string literals and numbers slightly while preserving control flow & structure
            norm = re.sub(r"\s+", " ", s)
            norm_lines.append((ln, norm))

        if len(norm_lines) < window:
            continue

        i = 0
        while i <= len(norm_lines) - window:
            chunk = "\n".join(x[1] for x in norm_lines[i : i + window])
            if len(set(x[1] for x in norm_lines[i : i + window])) < 4:
                i += 1
                continue
            h = hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:16]
            cur_ln = norm_lines[i][0]
            prev = seen_hashes.get(h)
            if prev is None:
                seen_hashes[h] = (df, cur_ln)
                i += 1
            else:
                prev_df, prev_ln = prev
                if prev_df.path != df.path or abs(cur_ln - prev_ln) >= window:
                    key = (df.path, cur_ln // window)
                    if key not in reported_files:
                        reported_files.add(key)
                        loc = f"{prev_df.path}:{prev_ln}"
                        collector.add(
                            "ZB013",
                            df,
                            cur_ln,
                            f"Duplicated {window}+ line code block matches '{loc}' (copy-paste AI bloat).",
                            "Extract the shared logic into a single reusable helper function instead of duplicating blocks.",
                        )
                    i += window
                else:
                    i += 1


def run_all_analyzers(
    diff_files: list[DiffFile],
    manifest: ProjectManifest,
    config: AuditConfig,
    *,
    mode: str = "diff",
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Run all 16 ZeroBluff rules across parsed DiffFiles and return findings plus inline suppressions."""
    _enrich_manifest_from_diff(diff_files, manifest)
    collector = AuditCollector(config.ignore_rules)

    for df in diff_files:
        if df.is_binary:
            continue
        _analyze_cross_hunk_diff(df, manifest, collector, mode)
        if df.status == "deleted":
            continue
        if df.language == "python":
            _analyze_python_ast(df, manifest, collector, mode)
        elif df.language in ("typescript", "javascript", "go", "rust"):
            _analyze_polyglot_file(df, manifest, collector, mode)

    _detect_copy_paste_clones(diff_files, collector)

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    collector.findings.sort(key=lambda f: (sev_rank.get(f.severity, 4), -f.penalty, f.file_path, f.line, f.rule_id))
    return collector.findings, collector.suppressed
