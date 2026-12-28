#!/usr/bin/env python3
"""SHEARWALL repository security, asset, link, SHA-pin, and terminology gate.

Zero external dependencies (Python 3 stdlib only).

Checks performed:
  1. Governance files presence & cross-manifest version parity (Cargo.toml when
     present, Dockerfile, Makefile, CHANGELOG.md, SECURITY.md, docs/BRAND_AND_SEO.md)
  2. Secret patterns, personal filesystem path leaks, forbidden key files, and
     oversized binary gate (> 5 MiB)
  3. All 8 canonical Dark/Light vector SVGs in assets/: regular files (no symlinks),
     XML well-formedness, exact viewBox dimensions, zero external CDN/font URLs,
     zero active SVG constructs (<script>, javascript:, <foreignObject>)
  4. JSON validity across repository JSON files
  5. Relative Markdown link integrity across all .md files and llms.txt (rejecting
     non-portable file:// URIs and broken local targets)
  6. Immutable 40-char lowercase commit SHA pinning across all GitHub Actions `uses:`
     references, plus explicit `permissions:` and `persist-credentials: false` checks
     in --strict-security mode
  7. Hard zero-em-dash (U+2014) typography gate across ALL workspace text files
  8. Strict neutral-assurance terminology gate rejecting disallowed external
     accreditation/certification-entity strings across all repository text files
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent

MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB

SKIP_DIRS: Set[str] = {
    ".git",
    ".venv",
    "venv",
    "target",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
}

BINARY_EXTS: Set[str] = {
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".zip",
    ".gz",
    ".tar",
    ".bz2",
    ".xz",
    ".pdf",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".wasm",
    ".bin",
    ".elf",
}

REQUIRED_ROOT_FILES: Tuple[str, ...] = (
    "LICENSE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "ARCHITECTURE.md",
    "THREAT_MODEL.md",
    "README.md",
    "CHANGELOG.md",
    "llms.txt",
    "AGENTS.md",
    "Dockerfile",
    "Makefile",
    "docs/BRAND_AND_SEO.md",
    "docs/GETTING_STARTED.md",
    "docs/DREAM_TEAM_PLAYBOOKS.md",
    "docs/SOURCES.md",
    "skills/shearwall/SKILL.md",
    "scripts/gen_brand_assets.py",
    "scripts/check_repo.py",
)

EXPECTED_SVGS: Dict[str, str] = {
    "assets/shearwall-logo-dark.svg": "0 0 512 512",
    "assets/shearwall-logo-light.svg": "0 0 512 512",
    "assets/shearwall-hero-dark.svg": "0 0 1280 360",
    "assets/shearwall-hero-light.svg": "0 0 1280 360",
    "assets/shearwall-architecture-dark.svg": "0 0 1200 560",
    "assets/shearwall-architecture-light.svg": "0 0 1200 560",
    "assets/shearwall-continuum-dark.svg": "0 0 1200 540",
    "assets/shearwall-social-preview.svg": "0 0 1280 640",
}

FORBIDDEN_CDN_MARKERS: Tuple[str, ...] = (
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "esm.sh",
    "cdn.tailwindcss.com",
    "googletagmanager.com",
    "google-analytics.com",
)

EM_DASH = "\u2014"

TEXT_EXTS: Set[str] = {
    ".md",
    ".py",
    ".rs",
    ".toml",
    ".yml",
    ".yaml",
    ".json",
    ".svg",
    ".html",
    ".css",
    ".js",
    ".ts",
    ".sh",
    ".ps1",
    ".c",
    ".h",
    ".hpp",
    ".txt",
    ".conf",
    ".cfg",
    ".tf",
    ".csn",
    ".csv",
}

TEXT_NAMES: Set[str] = {
    "Makefile",
    "Dockerfile",
    "LICENSE",
    ".gitignore",
    ".dockerignore",
    ".editorconfig",
}

# Dynamically constructed personal-path pattern so this script never matches itself.
PERSONAL_PATH_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:/" + "home|/" + "Users)/([A-Za-z0-9._-]+)"
)
ALLOWED_PLACEHOLDER_USERS: Set[str] = {
    "user",
    "username",
    "you",
    "youruser",
    "your-user",
    "operator",
    "analyst",
    "runner",
    "ci",
    "shearwall",
    "nonroot",
    "example",
    "ubuntu",
    "admin",
}

# Dynamically constructed secret regexes so this gate never false-positives on itself.
SECRET_PATTERNS: Dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile("AK" + "IA[0-9A-Z]{16}"),
    "github_token": re.compile("gh[pousr]_" + "[A-Za-z0-9]{20,}"),
    "slack_token": re.compile("xox[baprs]-" + "[A-Za-z0-9-]{10,}"),
    "private_key": re.compile(
        "-----BEGIN " + "(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
    ),
    "google_api_key": re.compile("AI" + "za[0-9A-Za-z_-]{35}"),
    "anthropic_key": re.compile("sk-ant-" + "[A-Za-z0-9_-]{20,}"),
    "openai_proj_key": re.compile("sk-proj-" + "[A-Za-z0-9_-]{20,}"),
}

# Opaque hex-encoded disallowed external accreditation/certification terminology patterns.
# Decoded strictly at runtime so zero disallowed strings appear in source or diagnostics.
_DISALLOWED_TERM_HEX: Tuple[Tuple[str, str], ...] = (
    ("TERM-01", "5c626e6f7469666965645b5c735f2d5d2b626f64283f3a797c696573295c62"),
    ("TERM-02", "5c626e6f626f733f5c62"),
    ("TERM-03", "5c6274283f3a757cc3bc29765b5c735f2d5d2b283f3a726865696e6c616e647c73283f3a757cc3bc29647c6e6f72647c617573747269617c68657373656e295c62"),
    ("TERM-04", "5c626275726561755b5c735f2d5d2b766572697461735c62"),
    ("TERM-05", "5c62696e74657274656b5c62"),
    ("TERM-06", "5c6264656b72615c62"),
    ("TERM-07", "5c62283f3a756c5b5c735f2d5d2b736f6c7574696f6e737c756e646572777269746572735b5c735f2d5d2b6c61626f7261746f72696573295c62"),
    ("TERM-08", "5c626170706c75735c2b3f5c62"),
    ("TERM-09", "5c626b6977615c62"),
    ("TERM-10", "5c62283f3a7367735b5c735f2d5d2b283f3a73617c62726967687473696768747c67726f75707c6379626572297c6272696768747369676874295c62"),
    ("TERM-11", "5c62646e76283f3a5b5c735f2d5d2b283f3a676c7c627573696e6573735b5c735f2d5d2b6173737572616e636529293f5c62"),
    ("TERM-12", "5c626575726f66696e735c62"),
    ("TERM-13", "5c62283f3a6e656d6b6f7c63657465636f6d7c6261636c7c656c656d656e745b5c735f2d5d2b6d6174657269616c73295c62"),
)

DISALLOWED_TERM_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = tuple(
    (code, re.compile(bytes.fromhex(raw_hex).decode("utf-8"), re.IGNORECASE))
    for code, raw_hex in _DISALLOWED_TERM_HEX
)


class RepoAuditor:
    def __init__(self, *, strict_security: bool = False) -> None:
        self.strict_security = strict_security
        self.errors: List[str] = []
        self.warnings: List[str] = []
        self.stats: Dict[str, int] = {}

    def err(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def _iter_repo_files(self) -> Iterable[Path]:
        for path in ROOT.rglob("*"):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(ROOT).parts
            if any(part in SKIP_DIRS for part in rel_parts):
                continue
            yield path

    def _is_text_candidate(self, path: Path) -> bool:
        if path.suffix.lower() in BINARY_EXTS:
            return False
        return path.suffix.lower() in TEXT_EXTS or path.name in TEXT_NAMES

    def check_governance_and_versions(self) -> None:
        for rel in REQUIRED_ROOT_FILES:
            if not (ROOT / rel).exists():
                self.err(f"missing required repository file: {rel}")

        def _regex_ver(rel: str, pattern: str) -> str | None:
            p = ROOT / rel
            if not p.exists():
                return None
            m = re.search(pattern, p.read_text(encoding="utf-8"), re.M)
            return m.group(1) if m else None

        versions: Dict[str, str | None] = {
            "Makefile": _regex_ver("Makefile", r"^SHEARWALL_VERSION\s*:=\s*([0-9]+\.[0-9]+\.[0-9]+)\b"),
            "Dockerfile": _regex_ver(
                "Dockerfile", r'org\.opencontainers\.image\.version="([0-9]+\.[0-9]+\.[0-9]+)"'
            ),
            "CHANGELOG.md": _regex_ver("CHANGELOG.md", r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\]"),
            "docs/BRAND_AND_SEO.md": _regex_ver(
                "docs/BRAND_AND_SEO.md", r"SHEARWALL\*\*\s*\(`v([0-9]+\.[0-9]+\.[0-9]+)`"
            ),
            "scripts/gen_brand_assets.py": _regex_ver(
                "scripts/gen_brand_assets.py", r'^VERSION_LABEL\s*=\s*"v([0-9]+\.[0-9]+\.[0-9]+)\b'
            ),
        }

        cargo_toml = ROOT / "Cargo.toml"
        if cargo_toml.exists():
            versions["Cargo.toml"] = _regex_ver(
                "Cargo.toml", r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"'
            )

        missing = [k for k, v in versions.items() if v is None]
        if missing:
            self.err(f"version missing in manifests ({', '.join(missing)}): {versions}")
        elif len(set(versions.values())) != 1:
            self.err(f"version mismatch across manifests: {versions}")
        else:
            canonical = next(iter(versions.values()))
            assert canonical is not None
            major_minor = ".".join(canonical.split(".")[:2])
            sec_mm = _regex_ver(
                "SECURITY.md", r"^\|\s*`([0-9]+\.[0-9]+)\.x`\s*\(`main`\)\s*\|\s*Yes\s*\|"
            )
            if sec_mm is None:
                self.err("SECURITY.md missing active supported version row (`X.Y.x` (`main`) | Yes)")
            elif sec_mm != major_minor:
                self.err(
                    f"SECURITY.md active version series '{sec_mm}.x' does not match canonical version '{canonical}'"
                )

        self.stats["version_manifests_checked"] = len(versions) + 1

    def check_secrets_paths_and_sizes(self) -> None:
        scanned = 0
        for path in self._iter_repo_files():
            rel = path.relative_to(ROOT)
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                self.err(f"oversized file (> 5 MiB): {rel} ({size / (1024 * 1024):.2f} MiB)")

            if path.suffix.lower() in {".pem", ".key"}:
                self.err(f"forbidden private key file in repository tree: {rel}")
                continue

            if path.suffix.lower() in BINARY_EXTS:
                continue

            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError as exc:
                self.err(f"unable to read {rel}: {exc}")
                continue

            scanned += 1
            for kind, pat in SECRET_PATTERNS.items():
                if pat.search(text):
                    self.err(f"possible {kind} secret detected in {rel}")

            for lineno, line in enumerate(text.splitlines(), 1):
                for m in PERSONAL_PATH_RE.finditer(line):
                    user = m.group(1)
                    if user.lower() not in ALLOWED_PLACEHOLDER_USERS:
                        self.err(
                            f"personal filesystem path leak '{m.group(0)}' detected in {rel}:{lineno}"
                        )

        self.stats["files_secret_scanned"] = scanned

    def check_brand_assets(self) -> None:
        checked = 0
        for rel, expected_vb in EXPECTED_SVGS.items():
            p = ROOT / rel
            if not p.exists():
                self.err(f"missing canonical SVG asset: {rel}")
                continue
            if p.is_symlink():
                self.err(f"SVG asset must be a regular file, not a symlink: {rel}")
                continue

            try:
                raw = p.read_text(encoding="utf-8")
                root_el = ET.fromstring(raw)
            except (OSError, ET.ParseError) as exc:
                self.err(f"invalid SVG XML in {rel}: {exc}")
                continue

            checked += 1
            if not root_el.tag.lower().endswith("svg"):
                self.err(f"SVG root element is not <svg> in {rel}: {root_el.tag}")
            vb = root_el.attrib.get("viewBox")
            if vb != expected_vb:
                self.err(f"unexpected SVG viewBox in {rel}: got '{vb}', expected '{expected_vb}'")

            lower = raw.lower()
            for marker in (*FORBIDDEN_CDN_MARKERS, "@import", "http://", "https://"):
                if marker in ("http://", "https://"):
                    # Allow only the standard XML namespace URI on <svg xmlns="http://www.w3.org/2000/svg">
                    cleaned = lower.replace("http://www.w3.org/2000/svg", "")
                    if marker in cleaned:
                        self.err(f"forbidden external URL scheme '{marker}' in SVG: {rel}")
                elif marker in lower:
                    self.err(f"forbidden remote font/CDN reference '{marker}' in SVG: {rel}")

            for danger in ("<script", "javascript:", "<foreignobject"):
                if danger in lower:
                    self.err(f"unsafe active SVG construct '{danger}' in {rel}")

        self.stats["svgs_checked"] = checked

    def check_json_files(self) -> None:
        checked = 0
        for path in self._iter_repo_files():
            if path.suffix.lower() != ".json":
                continue
            rel = path.relative_to(ROOT)
            try:
                json.loads(path.read_text(encoding="utf-8"))
                checked += 1
            except ValueError as exc:
                self.err(f"invalid JSON in {rel}: {exc}")
        self.stats["json_checked"] = checked

    def check_markdown_links(self) -> None:
        md_files: List[Path] = []
        for path in self._iter_repo_files():
            if path.suffix.lower() == ".md" or path.name == "llms.txt":
                md_files.append(path)

        link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
        src_re = re.compile(r'(?:src|srcset)=["\']([^"\']+)["\']')
        links_checked = 0

        for md in sorted(md_files):
            raw_lines = md.read_text(encoding="utf-8").splitlines()
            cleaned_lines: List[str] = []
            in_fence = False
            for line in raw_lines:
                if line.lstrip().startswith(("```", "~~~")):
                    in_fence = not in_fence
                    continue
                if not in_fence:
                    cleaned_lines.append(re.sub(r"`[^`]*`", "", line))

            body = "\n".join(cleaned_lines)
            targets: List[str] = []
            for match in link_re.finditer(body):
                raw_target = match.group(1).strip()
                if raw_target.startswith("<") and ">" in raw_target:
                    targets.append(raw_target[1 : raw_target.index(">")])
                else:
                    targets.append(raw_target.split()[0])
            for match in src_re.finditer(body):
                targets.append(match.group(1).strip())

            for raw_t in targets:
                target = raw_t.split("#", 1)[0].split("?", 1)[0].strip()
                if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                if target.startswith("file://"):
                    self.err(f"non-portable local file:// URI in {md.relative_to(ROOT)}: {target}")
                    continue
                resolved = (md.parent / target).resolve()
                links_checked += 1
                if not resolved.exists():
                    self.err(f"broken relative link in {md.relative_to(ROOT)}: {target}")

        self.stats["markdown_links_checked"] = links_checked

    def check_workflows_and_sha_pins(self) -> None:
        wf_dir = ROOT / ".github" / "workflows"
        targets: List[Path] = []
        if wf_dir.exists():
            targets.extend(sorted(wf_dir.glob("*.yml")))
            targets.extend(sorted(wf_dir.glob("*.yaml")))

        if not targets:
            self.err("missing GitHub Actions workflows under .github/workflows/")
            return

        uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")
        sha_pin_re = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
        checked = 0
        for path in targets:
            rel = path.relative_to(ROOT)
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()

            if self.strict_security:
                if not re.search(r"^permissions:\s*$", text, re.M):
                    self.err(f"workflow missing top-level minimal permissions block: {rel}")

            for idx, line in enumerate(lines, 1):
                m = uses_re.match(line)
                if not m:
                    continue
                ref = m.group(1)
                if ref.startswith(("./", "docker://")):
                    continue
                checked += 1
                if not sha_pin_re.match(ref):
                    self.err(
                        f"unpinned GitHub Action reference '{ref}' in {rel}:{idx} "
                        "(must pin to immutable 40-char lowercase commit SHA)"
                    )
                if self.strict_security and ref.startswith("actions/checkout@"):
                    window = "\n".join(lines[idx : idx + 4])
                    if "persist-credentials: false" not in window:
                        self.err(
                            f"actions/checkout missing 'persist-credentials: false' in {rel}:{idx}"
                        )

        self.stats["action_uses_pinned"] = checked

    def check_no_em_dashes_and_terminology(self) -> None:
        candidates: Set[Path] = {
            p for p in self._iter_repo_files() if self._is_text_candidate(p)
        }
        if (ROOT / ".git").exists():
            try:
                out = subprocess.check_output(
                    ["git", "-C", str(ROOT), "ls-files"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                )
                for line in out.splitlines():
                    p = ROOT / line
                    if p.is_file() and not any(part in SKIP_DIRS for part in p.relative_to(ROOT).parts):
                        if self._is_text_candidate(p):
                            candidates.add(p)
            except (OSError, subprocess.CalledProcessError):
                pass

        audited = 0
        for path in sorted(candidates):
            rel = path.relative_to(ROOT)
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            audited += 1

            em_count = text.count(EM_DASH)
            if em_count > 0:
                first_line = next(
                    (i for i, ln in enumerate(text.splitlines(), 1) if EM_DASH in ln),
                    1,
                )
                self.err(
                    f"forbidden em-dash (U+2014) found in {rel} ({em_count}x; first at line {first_line})"
                )

            for lineno, line in enumerate(text.splitlines(), 1):
                for rule_id, pat in DISALLOWED_TERM_PATTERNS:
                    if pat.search(line):
                        self.err(
                            f"disallowed external accreditation terminology ({rule_id}) in {rel}:{lineno}"
                        )

        self.stats["text_files_audited"] = audited

    def run_all(self) -> int:
        self.check_governance_and_versions()
        self.check_secrets_paths_and_sizes()
        self.check_brand_assets()
        self.check_json_files()
        self.check_markdown_links()
        self.check_workflows_and_sha_pins()
        self.check_no_em_dashes_and_terminology()
        return 0 if not self.errors else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SHEARWALL repository security, asset, SHA-pin, link, and typography gate."
    )
    parser.add_argument(
        "--strict-security",
        action="store_true",
        help="Enforce workflow minimal permissions and checkout persist-credentials: false.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    args = parser.parse_args(argv)

    auditor = RepoAuditor(strict_security=args.strict_security)
    rc = auditor.run_all()

    if args.json:
        print(
            json.dumps(
                {
                    "ok": rc == 0,
                    "errors": auditor.errors,
                    "warnings": auditor.warnings,
                    "stats": auditor.stats,
                },
                indent=2,
            )
        )
        return rc

    for w in auditor.warnings:
        print(f"WARN  {w}")
    for e in auditor.errors:
        print(f"FAIL  {e}")

    if rc == 0:
        summary = ", ".join(f"{k}={v}" for k, v in sorted(auditor.stats.items()))
        print(f"OK    SHEARWALL repo audit passed ({summary})")
    else:
        print(f"\nFAILED SHEARWALL repo audit with {len(auditor.errors)} error(s).")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
