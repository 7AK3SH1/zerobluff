"""Unified diff parser, safe git reader (shell=False), and repository scanner for ZeroBluff."""

from __future__ import annotations

import fnmatch
from pathlib import Path
import re
import subprocess
from typing import Iterable

from .models import DiffFile, DiffHunk, DiffLine

MAX_DIFF_BYTES = 16 * 1024 * 1024
MAX_SCAN_FILES = 1500
MAX_FILE_BYTES = 1024 * 1024

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        ".turbo",
        "coverage",
        "vendor",
        ".tox",
        "out",
    }
)

LANG_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".go": "go",
    ".rs": "rust",
    ".md": "markdown",
    ".mdx": "markdown",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".sh": "shell",
    ".bash": "shell",
    ".ps1": "shell",
}

HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def detect_language(path: str) -> str:
    ext = Path(path).suffix.lower()
    return LANG_BY_EXT.get(ext, "other")


def is_test_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    parts = [p for p in norm.split("/") if p]
    name = parts[-1] if parts else norm
    if any(p in ("test", "tests", "__tests__", "spec", "specs", "e2e", "integration") for p in parts[:-1]):
        return True
    if name.startswith("test_") or name.endswith("_test.py") or name.endswith("_test.go"):
        return True
    if re.search(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$", name):
        return True
    if name in ("conftest.py", "jest.setup.js", "jest.setup.ts", "vitest.setup.ts"):
        return True
    return False


def is_excluded(path: str, exclude_globs: Iterable[str]) -> bool:
    norm = path.replace("\\", "/")
    for pat in exclude_globs:
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(Path(norm).name, pat):
            return True
    return False


def _clean_diff_path(raw: str) -> str:
    p = raw.strip()
    if p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    if p.startswith("a/") or p.startswith("b/"):
        return p[2:]
    return p


def parse_unified_diff(
    diff_text: str,
    *,
    repo_root: Path | None = None,
    exclude_globs: tuple[str, ...] = (),
) -> list[DiffFile]:
    """Parse a standard git unified diff into structured DiffFile and DiffHunk records."""
    if not diff_text or not diff_text.strip():
        return []

    lines = diff_text.replace("\r\n", "\n").split("\n")
    files: list[DiffFile] = []
    cur: DiffFile | None = None
    cur_hunk: DiffHunk | None = None
    old_ln = 0
    new_ln = 0

    def _finalize(df: DiffFile | None) -> None:
        if df is None:
            return
        if is_excluded(df.path, exclude_globs):
            return
        if repo_root is not None and df.status != "deleted" and not df.is_binary:
            disk_p = repo_root / df.path
            if disk_p.is_file():
                try:
                    if disk_p.stat().st_size <= MAX_FILE_BYTES:
                        df.full_content = disk_p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    df.full_content = None
        files.append(df)

    for line in lines:
        if line.startswith("diff --git "):
            _finalize(cur)
            cur_hunk = None
            m = re.match(r'^diff --git (?:"?a/(.+?)"?) (?:"?b/(.+?)"?)$', line)
            if m:
                old_p, new_p = m.group(1), m.group(2)
            else:
                parts = line.split()
                old_p = _clean_diff_path(parts[2]) if len(parts) > 2 else ""
                new_p = _clean_diff_path(parts[3]) if len(parts) > 3 else old_p
            cur = DiffFile(
                path=new_p,
                old_path=old_p,
                status="modified",
                language=detect_language(new_p),
                is_test=is_test_path(new_p),
            )
            continue

        if cur is None:
            # Handle plain unified diffs without "diff --git" header (e.g., diff -u)
            if line.startswith("--- "):
                old_p = _clean_diff_path(line[4:].split("\t")[0])
                cur = DiffFile(
                    path=old_p,
                    old_path=old_p,
                    status="modified",
                    language=detect_language(old_p),
                    is_test=is_test_path(old_p),
                )
            continue

        if line.startswith("new file mode "):
            cur.status = "added"
            continue
        if line.startswith("deleted file mode "):
            cur.status = "deleted"
            continue
        if line.startswith("rename from "):
            cur.old_path = line[len("rename from ") :].strip()
            cur.status = "renamed"
            continue
        if line.startswith("rename to "):
            cur.path = line[len("rename to ") :].strip()
            cur.language = detect_language(cur.path)
            cur.is_test = is_test_path(cur.path)
            cur.status = "renamed"
            continue
        if line.startswith("Binary files ") or line == "GIT binary patch":
            cur.is_binary = True
            continue
        if line.startswith("--- "):
            raw_old = line[4:].split("\t")[0].strip()
            if raw_old == "/dev/null":
                cur.status = "added"
            else:
                cur.old_path = _clean_diff_path(raw_old)
            continue
        if line.startswith("+++ "):
            raw_new = line[4:].split("\t")[0].strip()
            if raw_new == "/dev/null":
                cur.status = "deleted"
            else:
                cur.path = _clean_diff_path(raw_new)
                cur.language = detect_language(cur.path)
                cur.is_test = is_test_path(cur.path)
            continue

        hm = HUNK_HEADER_RE.match(line)
        if hm:
            old_start = int(hm.group(1))
            old_count = int(hm.group(2)) if hm.group(2) is not None else 1
            new_start = int(hm.group(3))
            new_count = int(hm.group(4)) if hm.group(4) is not None else 1
            cur_hunk = DiffHunk(
                old_start=old_start,
                old_count=old_count,
                new_start=new_start,
                new_count=new_count,
                header=hm.group(5).strip(),
            )
            cur.hunks.append(cur_hunk)
            old_ln = old_start
            new_ln = new_start
            continue

        if cur_hunk is None:
            continue

        if line.startswith("+"):
            cur_hunk.lines.append(DiffLine(kind="add", content=line[1:], old_lineno=None, new_lineno=new_ln))
            cur.added_lines += 1
            new_ln += 1
        elif line.startswith("-"):
            cur_hunk.lines.append(DiffLine(kind="del", content=line[1:], old_lineno=old_ln, new_lineno=None))
            cur.removed_lines += 1
            old_ln += 1
        elif line.startswith(" "):
            cur_hunk.lines.append(DiffLine(kind="ctx", content=line[1:], old_lineno=old_ln, new_lineno=new_ln))
            old_ln += 1
            new_ln += 1
        elif line.startswith("\\ No newline at end of file"):
            continue

    _finalize(cur)
    return files


def _run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run an allowlisted read-only git command safely without shell interpolation."""
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=30,
    )


def detect_git_root(start_path: Path) -> Path | None:
    try:
        res = _run_git(["rev-parse", "--show-toplevel"], start_path)
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return None
    if res.returncode != 0:
        return None
    top = res.stdout.strip()
    return Path(top) if top else None


def current_git_branch(repo_root: Path) -> str:
    try:
        res = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], repo_root)
        if res.returncode == 0:
            return res.stdout.strip()
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        pass
    return ""


def collect_git_diff(
    repo_root: Path,
    *,
    staged: bool = False,
    base_ref: str = "",
    commit_range: str = "",
    include_untracked: bool = True,
    exclude_globs: tuple[str, ...] = (),
) -> tuple[list[DiffFile], str, list[str]]:
    """Collect DiffFiles from git diff plus untracked source files when auditing working tree."""
    warnings: list[str] = []
    if commit_range:
        cmd = ["diff", "--unified=3", "--no-color", "--no-ext-diff", commit_range]
        label = commit_range
    elif base_ref:
        # Three-dot merge-base comparison mimics GitHub PR diffs accurately
        cmd = ["diff", "--unified=3", "--no-color", "--no-ext-diff", f"{base_ref}...HEAD"]
        label = f"{base_ref}...HEAD"
    elif staged:
        cmd = ["diff", "--cached", "--unified=3", "--no-color", "--no-ext-diff"]
        label = "staged"
    else:
        # Compare working tree against HEAD (combines staged + unstaged cleanly)
        head_check = _run_git(["rev-parse", "--verify", "HEAD"], repo_root)
        if head_check.returncode == 0:
            cmd = ["diff", "--unified=3", "--no-color", "--no-ext-diff", "HEAD"]
            label = "working-tree"
        else:
            cmd = ["diff", "--cached", "--unified=3", "--no-color", "--no-ext-diff"]
            label = "initial-staged"

    res = _run_git(cmd, repo_root)
    if res.returncode != 0:
        # Fallback to two-dot diff when merge-base fails (e.g., shallow clone or orphan branch)
        if base_ref:
            res = _run_git(["diff", "--unified=3", "--no-color", "--no-ext-diff", f"{base_ref}..HEAD"], repo_root)
        if res.returncode != 0:
            raise ValueError(f"git diff failed: {res.stderr.strip() or 'unknown git error'}")

    diff_text = res.stdout
    if len(diff_text.encode("utf-8", errors="ignore")) > MAX_DIFF_BYTES:
        warnings.append(f"Diff exceeded {MAX_DIFF_BYTES // (1024 * 1024)} MiB safety cap and was truncated.")
        diff_text = diff_text[:MAX_DIFF_BYTES]

    diff_files = parse_unified_diff(diff_text, repo_root=repo_root, exclude_globs=exclude_globs)
    seen_paths = {f.path for f in diff_files}

    # Include untracked new source/test files in working-tree mode so brand-new AI files aren't missed
    if include_untracked and not staged and not base_ref and not commit_range:
        untracked = _run_git(["ls-files", "--others", "--exclude-standard"], repo_root)
        if untracked.returncode == 0:
            for raw_rel in untracked.stdout.splitlines():
                rel = raw_rel.strip().replace("\\", "/")
                if not rel or rel in seen_paths or is_excluded(rel, exclude_globs):
                    continue
                lang = detect_language(rel)
                if lang == "other":
                    continue
                full_p = repo_root / rel
                if not full_p.is_file():
                    continue
                try:
                    if full_p.stat().st_size > MAX_FILE_BYTES:
                        continue
                    text = full_p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                df = _file_as_added_diff(rel, text, status="added")
                diff_files.append(df)
                seen_paths.add(rel)

    return diff_files, label, warnings


def _file_as_added_diff(rel_path: str, text: str, *, status: str = "scanned") -> DiffFile:
    file_lines = text.replace("\r\n", "\n").split("\n")
    diff_lines = [DiffLine(kind="add", content=ln, old_lineno=None, new_lineno=idx + 1) for idx, ln in enumerate(file_lines)]
    hunk = DiffHunk(old_start=0, old_count=0, new_start=1, new_count=len(file_lines), lines=diff_lines)
    return DiffFile(
        path=rel_path,
        old_path=rel_path,
        status=status,
        language=detect_language(rel_path),
        is_test=is_test_path(rel_path),
        added_lines=len(file_lines),
        removed_lines=0,
        hunks=[hunk],
        full_content=text,
    )


def scan_directory_as_diff(
    root: Path,
    *,
    base_root: Path | None = None,
    exclude_globs: tuple[str, ...] = (),
) -> tuple[list[DiffFile], list[str]]:
    """Scan a directory tree directly (no git required) into synthetic DiffFiles."""
    warnings: list[str] = []
    if not root.exists():
        raise FileNotFoundError(f"Target path not found: {root}")

    targets: list[Path] = []
    if root.is_file():
        targets = [root]
        base = base_root if (base_root and root.resolve().is_relative_to(base_root.resolve())) else root.parent
    else:
        base = base_root if (base_root and root.resolve().is_relative_to(base_root.resolve())) else root
        for p in sorted(root.rglob("*")):
            if len(targets) >= MAX_SCAN_FILES:
                warnings.append(f"Reached safety limit of {MAX_SCAN_FILES} scanned source files.")
                break
            if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
                continue
            if not p.is_file():
                continue
            rel = p.resolve().relative_to(base.resolve()).as_posix()
            if is_excluded(rel, exclude_globs):
                continue
            if detect_language(rel) in ("python", "typescript", "javascript", "go", "rust"):
                targets.append(p)

    diff_files: list[DiffFile] = []
    for fp in targets:
        try:
            if fp.stat().st_size > MAX_FILE_BYTES:
                continue
            raw_bytes = fp.read_bytes()
            if b"\x00" in raw_bytes[:4096]:
                continue
            text = raw_bytes.decode("utf-8-sig", errors="replace")
        except OSError:
            continue
        rel = fp.resolve().relative_to(base.resolve()).as_posix()
        diff_files.append(_file_as_added_diff(rel, text, status="scanned"))

    return diff_files, warnings
