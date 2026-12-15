"""Typed data models for ZeroBluff diff forensics and pre-merge trust gating."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class DiffLine:
    kind: str  # "add", "del", "ctx"
    content: str
    old_lineno: int | None
    new_lineno: int | None


@dataclass
class DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str = ""
    lines: list[DiffLine] = field(default_factory=list)


@dataclass
class DiffFile:
    path: str
    old_path: str
    status: str  # "added", "modified", "deleted", "renamed", "scanned"
    language: str  # "python", "typescript", "javascript", "go", "rust", "markdown", "yaml", "json", "other"
    is_test: bool
    is_binary: bool = False
    added_lines: int = 0
    removed_lines: int = 0
    hunks: list[DiffHunk] = field(default_factory=list)
    full_content: str | None = None

    def added_line_map(self) -> dict[int, str]:
        out: dict[int, str] = {}
        for h in self.hunks:
            for dl in h.lines:
                if dl.kind == "add" and dl.new_lineno is not None:
                    out[dl.new_lineno] = dl.content
        return out

    def removed_lines_list(self) -> list[tuple[int | None, str]]:
        out: list[tuple[int | None, str]] = []
        for h in self.hunks:
            for dl in h.lines:
                if dl.kind == "del":
                    out.append((dl.old_lineno, dl.content))
        return out


@dataclass
class Finding:
    rule_id: str
    pillar: str  # "test_honesty", "dependency_reality", "error_type", "authenticity_security"
    severity: str  # "critical", "high", "medium", "low"
    title: str
    file_path: str
    line: int
    detail: str
    remediation: str
    penalty: float
    excerpt: list[str] = field(default_factory=list)
    language: str = "other"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FileSummary:
    path: str
    language: str
    status: str
    is_test: bool
    added_lines: int
    removed_lines: int
    findings_count: int
    critical_count: int
    high_count: int
    risk_score: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditConfig:
    repo_root: str = "."
    target_label: str = "working-tree"
    branch_name: str = ""
    base_ref: str = ""
    max_file_bytes: int = 2 * 1024 * 1024
    strict: bool = False
    ignore_rules: tuple[str, ...] = ()
    exclude_globs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["ignore_rules"] = list(self.ignore_rules)
        d["exclude_globs"] = list(self.exclude_globs)
        return d


@dataclass
class AuditSummary:
    target_label: str
    branch_name: str
    base_ref: str
    mode: str  # "diff", "patch", "scan"
    files_analyzed: int
    test_files_analyzed: int
    lines_added: int
    lines_removed: int
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    inline_suppressions: int
    test_cheats_count: int
    phantom_imports_count: int
    error_type_bypasses_count: int
    stubs_security_count: int
    test_honesty_score: float
    dependency_reality_score: float
    error_type_score: float
    authenticity_security_score: float
    trust_score: float
    verdict: str  # "TRUSTED", "SUSPECT", "BLOCKED"
    grade: str  # "CLEAN", "NEEDS_REVIEW", "BLUFF_DETECTED"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    summary: AuditSummary
    config: AuditConfig
    findings: list[Finding]
    files: list[FileSummary]
    suppressed_entries: list[dict[str, Any]] = field(default_factory=list)
    fix_prompt: str = ""
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary.to_dict(),
            "config": self.config.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "files": [f.to_dict() for f in self.files],
            "suppressed_entries": list(self.suppressed_entries),
            "fix_prompt": self.fix_prompt,
            "warnings": list(self.warnings),
        }
