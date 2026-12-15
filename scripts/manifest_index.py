"""Project manifest indexer for zero-false-positive dependency and local import verification."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys

SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        "dist",
        "build",
        "target",
        ".next",
        ".turbo",
        "coverage",
        "vendor",
    }
)

# Canonical PyPI distribution name -> top-level import name(s)
PYPI_TO_IMPORT: dict[str, tuple[str, ...]] = {
    "pillow": ("pil",),
    "pyyaml": ("yaml",),
    "scikit-learn": ("sklearn",),
    "beautifulsoup4": ("bs4",),
    "python-dotenv": ("dotenv",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "opencv-contrib-python": ("cv2",),
    "pyjwt": ("jwt",),
    "python-dateutil": ("dateutil",),
    "attrs": ("attr", "attrs"),
    "psycopg2-binary": ("psycopg2",),
    "psycopg": ("psycopg",),
    "mysqlclient": ("mysqldb",),
    "gitpython": ("git",),
    "pycryptodome": ("crypto",),
    "pycryptodomex": ("cryptodome",),
    "python-multipart": ("multipart",),
    "python-jose": ("jose",),
    "python-slugify": ("slugify",),
    "python-magic": ("magic",),
    "python-docx": ("docx",),
    "python-pptx": ("pptx",),
    "pypdf": ("pypdf",),
    "pypdf2": ("pypdf2",),
    "pymupdf": ("fitz",),
    "google-genai": ("google",),
    "google-auth": ("google",),
    "google-api-python-client": ("googleapiclient",),
    "google-cloud-storage": ("google",),
    "protobuf": ("google",),
    "pydantic-settings": ("pydantic_settings",),
    "typing-extensions": ("typing_extensions",),
    "pytest-asyncio": ("pytest_asyncio",),
    "pytest-cov": ("pytest_cov",),
    "pytest-mock": ("pytest_mock",),
    "email-validator": ("email_validator",),
    "scikit-image": ("skimage",),
    "huggingface-hub": ("huggingface_hub",),
    "sentence-transformers": ("sentence_transformers",),
    "langchain-core": ("langchain_core",),
    "langchain-openai": ("langchain_openai",),
    "langchain-anthropic": ("langchain_anthropic",),
    "openai": ("openai",),
    "anthropic": ("anthropic",),
    "fastapi": ("fastapi",),
    "uvicorn": ("uvicorn",),
    "starlette": ("starlette",),
    "sqlalchemy": ("sqlalchemy",),
    "alembic": ("alembic",),
    "httpx": ("httpx",),
    "aiohttp": ("aiohttp",),
    "requests": ("requests",),
    "click": ("click",),
    "typer": ("typer",),
    "rich": ("rich",),
    "loguru": ("loguru",),
    "jinja2": ("jinja2",),
    "werkzeug": ("werkzeug",),
    "flask": ("flask",),
    "django": ("django",),
    "djangorestframework": ("rest_framework",),
    "celery": ("celery",),
    "redis": ("redis",),
    "pymongo": ("pymongo", "bson"),
    "boto3": ("boto3", "botocore"),
    "pandas": ("pandas",),
    "numpy": ("numpy",),
    "scipy": ("scipy",),
    "matplotlib": ("matplotlib",),
    "seaborn": ("seaborn",),
    "openpyxl": ("openpyxl",),
    "playwright": ("playwright",),
    "selenium": ("selenium",),
    "cryptography": ("cryptography",),
    "passlib": ("passlib",),
    "bcrypt": ("bcrypt",),
    "stripe": ("stripe",),
    "sentry-sdk": ("sentry_sdk",),
    "prometheus-client": ("prometheus_client",),
    "opentelemetry-api": ("opentelemetry",),
    "grpcio": ("grpc",),
    "websockets": ("websockets",),
    "tenacity": ("tenacity",),
    "orjson": ("orjson",),
    "ujson": ("ujson",),
    "toml": ("toml",),
    "tomli": ("tomli",),
    "packaging": ("packaging",),
    "setuptools": ("setuptools", "pkg_resources"),
}

NODE_BUILTINS = frozenset(
    {
        "assert",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "domain",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "inspector",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "repl",
        "stream",
        "string_decoder",
        "sys",
        "test",
        "timers",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
        "bun",
        "deno",
    }
)

RUST_BUILTINS = frozenset({"std", "core", "alloc", "proc_macro", "test", "crate", "self", "super"})

GO_STDLIB_PREFIXES = frozenset(
    {
        "archive",
        "bufio",
        "bytes",
        "cmp",
        "compress",
        "container",
        "context",
        "crypto",
        "database",
        "debug",
        "embed",
        "encoding",
        "errors",
        "expvar",
        "flag",
        "fmt",
        "go",
        "hash",
        "html",
        "image",
        "index",
        "io",
        "iter",
        "log",
        "maps",
        "math",
        "mime",
        "net",
        "os",
        "path",
        "plugin",
        "reflect",
        "regexp",
        "runtime",
        "slices",
        "sort",
        "strconv",
        "strings",
        "sync",
        "syscall",
        "testing",
        "text",
        "time",
        "unicode",
        "unique",
        "unsafe",
        "C",
    }
)


def _python_stdlib_names() -> frozenset[str]:
    base = set(getattr(sys, "stdlib_module_names", ()))
    base.update(sys.builtin_module_names)
    base.update(
        {
            "__future__",
            "typing_extensions",
            "pkg_resources",
            "setuptools",
            "distutils",
            "pytest",
            "unittest",
        }
    )
    return frozenset(m.lower() for m in base)


PYTHON_STDLIB = _python_stdlib_names()


@dataclass
class ProjectManifest:
    root: Path
    has_python_manifest: bool = False
    python_deps: set[str] = field(default_factory=set)
    python_local_modules: set[str] = field(default_factory=set)
    has_js_manifest: bool = False
    js_deps: set[str] = field(default_factory=set)
    js_scripts: set[str] = field(default_factory=set)
    js_path_aliases: set[str] = field(default_factory=set)
    has_go_manifest: bool = False
    go_module: str = ""
    go_deps: set[str] = field(default_factory=set)
    has_rust_manifest: bool = False
    rust_deps: set[str] = field(default_factory=set)
    rust_local_crates: set[str] = field(default_factory=set)


def _normalize_py_pkg(raw: str) -> list[str]:
    cleaned = re.split(r"[\s\[;=<>!~,@#]", raw.strip())[0].strip().lower()
    if not cleaned:
        return []
    out = {cleaned, cleaned.replace("-", "_")}
    if cleaned in PYPI_TO_IMPORT:
        out.update(PYPI_TO_IMPORT[cleaned])
    if cleaned.startswith("python-"):
        out.add(cleaned[len("python-") :].replace("-", "_"))
    if cleaned.startswith("py"):
        out.add(cleaned[2:].replace("-", "_"))
    return sorted(out)


def _parse_requirements_file(path: Path) -> set[str]:
    deps: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return deps
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://", ".")):
            continue
        deps.update(_normalize_py_pkg(line))
    return deps


def _parse_pyproject_toml(path: Path) -> set[str]:
    deps: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return deps
    # Try Python 3.11+ tomllib first for exact parsing
    try:
        import tomllib  # type: ignore[import-not-found]

        data = tomllib.loads(text)
        project = data.get("project", {})
        for dep in project.get("dependencies", []) or []:
            if isinstance(dep, str):
                deps.update(_normalize_py_pkg(dep))
        opt = project.get("optional-dependencies", {}) or {}
        for group_deps in opt.values():
            if isinstance(group_deps, list):
                for dep in group_deps:
                    if isinstance(dep, str):
                        deps.update(_normalize_py_pkg(dep))
        tool = data.get("tool", {}) or {}
        poetry = tool.get("poetry", {}) or {}
        for k in (poetry.get("dependencies", {}) or {}).keys():
            deps.update(_normalize_py_pkg(str(k)))
        for grp in (poetry.get("group", {}) or {}).values():
            if isinstance(grp, dict):
                for k in (grp.get("dependencies", {}) or {}).keys():
                    deps.update(_normalize_py_pkg(str(k)))
        for grp in (data.get("dependency-groups", {}) or {}).values():
            if isinstance(grp, list):
                for dep in grp:
                    if isinstance(dep, str):
                        deps.update(_normalize_py_pkg(dep))
        return deps
    except (ImportError, ValueError, OSError):
        pass

    # Fallback regex extraction for Python 3.9 / 3.10
    for m in re.finditer(r'["\']([A-Za-z0-9_.-]+(?:\[[^\]]+\])?(?:\s*[<>=!~][^"\']*)?)["\']', text):
        token = m.group(1)
        if any(op in token for op in ("==", ">=", "<=", "~=", "!=", ">", "<", "[")) or len(token) <= 32:
            deps.update(_normalize_py_pkg(token))
    return deps


def _parse_setup_cfg(path: Path) -> set[str]:
    deps: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return deps
    in_req = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            in_req = False
        elif s.startswith("install_requires"):
            in_req = True
            rhs = s.split("=", 1)[1].strip() if "=" in s else ""
            if rhs:
                deps.update(_normalize_py_pkg(rhs))
        elif in_req:
            if "=" in s and not any(op in s for op in ("==", ">=", "<=", "~=", "!=")):
                in_req = False
            elif s and not s.startswith("#"):
                deps.update(_normalize_py_pkg(s))
    return deps


def _parse_package_json(path: Path) -> tuple[set[str], set[str]]:
    deps: set[str] = set()
    scripts: set[str] = set()
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return deps, scripts
    if not isinstance(data, dict):
        return deps, scripts
    for sec in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        block = data.get(sec)
        if isinstance(block, dict):
            for k in block.keys():
                deps.add(str(k))
    sc = data.get("scripts")
    if isinstance(sc, dict):
        for k in sc.keys():
            scripts.add(str(k))
    return deps, scripts


def _parse_tsconfig_aliases(path: Path) -> set[str]:
    aliases: set[str] = set()
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return aliases
    # Strip single-line comments safely for JSONC
    cleaned = re.sub(r"(?m)^\s*//.*$", "", raw)
    for m in re.finditer(r'"([@~#][A-Za-z0-9_/-]*\*?|[A-Za-z0-9_-]+/\*)"\s*:\s*\[', cleaned):
        key = m.group(1).rstrip("*").rstrip("/")
        if key:
            aliases.add(key)
    return aliases


def _parse_go_mod(path: Path) -> tuple[str, set[str]]:
    mod_name = ""
    deps: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return mod_name, deps
    for line in text.splitlines():
        s = line.split("//", 1)[0].strip()
        if s.startswith("module "):
            mod_name = s[len("module ") :].strip()
        elif s.startswith("require "):
            rest = s[len("require ") :].strip()
            if rest and rest != "(":
                deps.add(rest.split()[0])
        elif s and not s.startswith(("go ", "toolchain ", "replace ", "exclude ", "retract ", ")", "(")):
            parts = s.split()
            if len(parts) >= 2 and ("." in parts[0] or "/" in parts[0]):
                deps.add(parts[0])
    return mod_name, deps


def _parse_cargo_toml(path: Path) -> tuple[set[str], set[str]]:
    deps: set[str] = set()
    local_crates: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return deps, local_crates
    section = ""
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if section == "package" and line.startswith("name"):
            m = re.match(r'^name\s*=\s*["\']([^"\']+)["\']', line)
            if m:
                local_crates.add(m.group(1).replace("-", "_"))
        elif section in ("dependencies", "dev-dependencies", "build-dependencies", "workspace.dependencies"):
            m = re.match(r"^([A-Za-z0-9_-]+)\s*=", line)
            if m:
                deps.add(m.group(1).replace("-", "_"))
                pkg_m = re.search(r'package\s*=\s*["\']([^"\']+)["\']', line)
                if pkg_m:
                    deps.add(pkg_m.group(1).replace("-", "_"))
    return deps, local_crates


def build_project_manifest(repo_root: Path) -> ProjectManifest:
    """Index declared dependencies, scripts, aliases, and local modules across a repository."""
    manifest = ProjectManifest(root=repo_root)
    if not repo_root.exists():
        return manifest

    # Scan top-level and 1-level nested manifests (supports monorepos & packages/*)
    candidate_dirs = [repo_root]
    for child in sorted(repo_root.iterdir()):
        if child.is_dir() and child.name not in SKIP_DIRS:
            candidate_dirs.append(child)
            if child.name in ("packages", "apps", "services", "libs", "backend", "frontend", "src"):
                for sub in sorted(child.iterdir()):
                    if sub.is_dir() and sub.name not in SKIP_DIRS:
                        candidate_dirs.append(sub)

    for d in candidate_dirs:
        pyproj = d / "pyproject.toml"
        if pyproj.is_file():
            manifest.has_python_manifest = True
            manifest.python_deps.update(_parse_pyproject_toml(pyproj))
        for req_p in d.glob("requirements*.txt"):
            if req_p.is_file():
                manifest.has_python_manifest = True
                manifest.python_deps.update(_parse_requirements_file(req_p))
        setup_cfg = d / "setup.cfg"
        if setup_cfg.is_file():
            manifest.has_python_manifest = True
            manifest.python_deps.update(_parse_setup_cfg(setup_cfg))
        pkg_json = d / "package.json"
        if pkg_json.is_file():
            manifest.has_js_manifest = True
            jdeps, jscripts = _parse_package_json(pkg_json)
            manifest.js_deps.update(jdeps)
            manifest.js_scripts.update(jscripts)
        for ts_name in ("tsconfig.json", "jsconfig.json"):
            ts_p = d / ts_name
            if ts_p.is_file():
                manifest.js_path_aliases.update(_parse_tsconfig_aliases(ts_p))
        go_mod = d / "go.mod"
        if go_mod.is_file():
            manifest.has_go_manifest = True
            mod_name, gdeps = _parse_go_mod(go_mod)
            if mod_name and not manifest.go_module:
                manifest.go_module = mod_name
            manifest.go_deps.update(gdeps)
        cargo = d / "Cargo.toml"
        if cargo.is_file():
            manifest.has_rust_manifest = True
            rdeps, rlocal = _parse_cargo_toml(cargo)
            manifest.rust_deps.update(rdeps)
            manifest.rust_local_crates.update(rlocal)

    # Index local Python top-level modules/packages (repo root, src/, and immediate subdirs)
    search_bases = [repo_root]
    src_dir = repo_root / "src"
    if src_dir.is_dir():
        search_bases.append(src_dir)
    for base in search_bases:
        try:
            for item in base.iterdir():
                if item.name in SKIP_DIRS or item.name.startswith("."):
                    continue
                if item.is_file() and item.suffix == ".py":
                    manifest.python_local_modules.add(item.stem.lower())
                elif item.is_dir():
                    if (item / "__init__.py").is_file() or any(item.glob("*.py")):
                        manifest.python_local_modules.add(item.name.lower())
        except OSError:
            continue

    return manifest


def is_declared_python_import(top_module: str, manifest: ProjectManifest, file_path: str) -> bool:
    mod = top_module.strip().lower()
    if not mod:
        return True
    if mod in PYTHON_STDLIB:
        return True
    if mod in manifest.python_local_modules:
        return True
    if mod in manifest.python_deps:
        return True
    # Also check sibling .py file or package beside current file
    cur_dir = (manifest.root / file_path).parent
    if (cur_dir / f"{top_module}.py").is_file() or (cur_dir / top_module).is_dir():
        return True
    # Check parent directory of file (common in tests/ importing scripts/ or app/)
    parent_dir = cur_dir.parent
    if (parent_dir / f"{top_module}.py").is_file() or (parent_dir / top_module).is_dir():
        return True
    return False


def is_declared_js_import(specifier: str, manifest: ProjectManifest) -> bool:
    spec = specifier.strip()
    if not spec or spec.startswith((".", "/", "http://", "https://", "data:", "virtual:", "cloudflare:")):
        return True
    if spec.startswith("node:"):
        return True
    # Path aliases like @/components, ~/utils, #internal
    if spec.startswith(("@/", "~/", "#")):
        return True
    for alias in manifest.js_path_aliases:
        if spec == alias or spec.startswith(alias + "/"):
            return True
    # Package root name: @scope/pkg/subpath -> @scope/pkg ; pkg/subpath -> pkg
    if spec.startswith("@"):
        parts = spec.split("/")
        pkg = "/".join(parts[:2]) if len(parts) >= 2 else spec
    else:
        pkg = spec.split("/", 1)[0]
    if pkg in NODE_BUILTINS:
        return True
    if pkg in manifest.js_deps:
        return True
    # Common ambient type packages or framework aliases
    if pkg.startswith("@types/"):
        return True
    return False


def is_declared_go_import(import_path: str, manifest: ProjectManifest) -> bool:
    imp = import_path.strip()
    if not imp:
        return True
    first = imp.split("/", 1)[0]
    if "." not in first:
        return first in GO_STDLIB_PREFIXES
    if manifest.go_module and (imp == manifest.go_module or imp.startswith(manifest.go_module + "/")):
        return True
    for dep in manifest.go_deps:
        if imp == dep or imp.startswith(dep + "/"):
            return True
    return False


def is_declared_rust_crate(crate_name: str, manifest: ProjectManifest) -> bool:
    crate = crate_name.strip().replace("-", "_")
    if not crate or crate in RUST_BUILTINS:
        return True
    if crate in manifest.rust_deps or crate in manifest.rust_local_crates:
        return True
    return False
