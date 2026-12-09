"""Count meaningful first-party lines of code across SecureSphere modules.

Uses `cloc` when available on PATH, and also provides an exact per-subsystem
and per-language breakdown excluding dependencies, build outputs, and caches.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "dist",
    "build",
    ".vite",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "coverage",
    "htmlcov",
    "playwright-report",
    "test-results",
}

EXCLUDED_FILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
}

LANGUAGE_MAP = {
    ".py": "Python",
    ".ts": "TypeScript",
    ".tsx": "TSX",
    ".js": "JavaScript",
    ".jsx": "JSX",
    ".css": "CSS",
    ".html": "HTML",
    ".sql": "SQL",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".ps1": "PowerShell",
    ".sh": "Shell",
    ".ini": "INI",
    ".toml": "TOML",
    ".json": "JSON",
}


def classify_subsystem(rel_path: Path) -> str:
    """Classify a repository file path into its SecureSphere reporting bucket."""
    parts = rel_path.parts
    if not parts:
        return "other"
    if parts[0] == "backend":
        if len(parts) > 1 and parts[1] == "tests":
            return "tests"
        if "engines" in parts or "ml" in parts:
            return "ml_and_engines"
        return "backend"
    if parts[0] == "frontend":
        if "test" in parts or rel_path.name.endswith((".test.ts", ".test.tsx", ".spec.ts")):
            return "tests"
        return "frontend"
    if parts[0] in {"infrastructure", "scripts", ".github"} or rel_path.name in {"docker-compose.yml"}:
        return "infra_and_scripts"
    return "other"


def count_non_blank_lines(file_path: Path) -> int:
    """Count non-blank source lines in a UTF-8 text file."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return 0
    return sum(1 for line in text.splitlines() if line.strip())


def run_cloc_if_available() -> dict | None:
    """Execute cloc --json if cloc is installed and runnable."""
    cloc_bin = shutil.which("cloc")
    if not cloc_bin:
        return None
    exclude_arg = ",".join(sorted(EXCLUDED_DIRS))
    try:
        proc = subprocess.run(
            [cloc_bin, ".", f"--exclude-dir={exclude_arg}", "--json", "--quiet"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None
    return None


def main() -> int:
    """Collect and print language-wise and subsystem-wise LOC statistics."""
    by_language: dict[str, int] = defaultdict(int)
    by_subsystem: dict[str, int] = defaultdict(int)
    file_count = 0

    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if path.name in EXCLUDED_FILES or any(part in EXCLUDED_DIRS for part in rel.parts):
            continue
        lang = LANGUAGE_MAP.get(path.suffix.lower())
        if not lang:
            continue
        loc = count_non_blank_lines(path)
        file_count += 1
        by_language[lang] += loc
        by_subsystem[classify_subsystem(rel)] += loc

    report = {
        "files_counted": file_count,
        "total_code_loc": sum(by_language.values()),
        "by_subsystem": dict(sorted(by_subsystem.items())),
        "by_language": dict(sorted(by_language.items(), key=lambda item: item[1], reverse=True)),
        "cloc_verified": run_cloc_if_available(),
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
