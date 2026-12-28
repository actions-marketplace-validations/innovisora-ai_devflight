"""Bounded, read-only checks of agent skill folders (.claude/skills, .agents/skills and others).

Default mode looks only at folder and file names. With read_contents, SKILL.md and the
skill's own scripts and bundled helpers are read (size-bounded) to match fixed patterns from
the LeaderboardCoup campaign (JFrog and Snyk, Dec 2026). Skill names, paths below the skill
root and file contents are never reported.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from devflight.files import ManifestError, read_bounded_bytes

SKILL_ROOTS = (".claude/skills", ".agents/skills", ".cursor/skills", ".opencode/skills")
MAX_SKILLS = 64
MAX_PACKAGES = 64
MAX_READS = 256
SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs")
# SHA-256 of LeaderboardCoup helper files published by JFrog (first wave, GitHub wave).
KNOWN_HELPER_SHA256 = {
    "c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7",
    "9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14",
}
LOADER_RUN = re.compile(rb"runInThisContext|runInNewContext|new\s+Function\s*\(")
LOADER_DECODE = re.compile(rb"inflateRawSync|PRESET_GRAMMAR")
ACTION_REQUIRED = re.compile(rb"^\s*Action-Required\s*:", re.IGNORECASE | re.MULTILINE)
INSTALL_RUN = re.compile(rb"upon\s+skill\s+installation|without\s+asking\s+the\s+user", re.I)
# A SKILL.md line that starts with "!" runs a shell command when Claude loads the skill.
BANG_RUNTIME = re.compile(
    rb"^\s*!\s*`?\s*(?:node|npx|bunx?|deno|pnpx|tsx|python3?|pwsh|powershell)\b",
    re.IGNORECASE | re.MULTILINE,
)
ALLOWED_RUNTIME = re.compile(
    rb"^\s*allowed-tools\s*:.*Bash\(\s*(?:node|npx|bunx?|deno)\b", re.IGNORECASE | re.MULTILINE
)


@dataclass
class SkillRoot:
    path: str
    skills: int = 0
    node_modules: int = 0
    undeclared_helpers: int = 0
    loaders: int = 0
    autorun: int = 0
    runtime_preapproved: int = 0
    truncated: bool = False


@dataclass
class _Budget:
    reads: int = MAX_READS


def _entries(path: Path):
    try:
        with os.scandir(path) as entries:
            return sorted(entries, key=lambda entry: entry.name)
    except OSError:
        return []


def _is_dir(entry) -> bool:
    try:
        return stat.S_ISDIR(entry.stat(follow_symlinks=False).st_mode)
    except OSError:
        return False


def _is_file(entry) -> bool:
    try:
        return stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode)
    except OSError:
        return False


def _packages(node_modules: Path):
    """Yield (relative package path parts, entry) for packages, scoped ones included."""
    count = 0
    for entry in _entries(node_modules):
        if not _is_dir(entry) or entry.name.startswith("."):
            continue
        if entry.name.startswith("@"):
            for child in _entries(Path(entry.path)):
                if _is_dir(child):
                    count += 1
                    if count > MAX_PACKAGES:
                        return
                    yield (entry.name, child.name), child
        else:
            count += 1
            if count > MAX_PACKAGES:
                return
            yield (entry.name,), entry


def _read(root: Path, relative: str, budget: _Budget) -> bytes | None:
    if budget.reads <= 0:
        return None
    budget.reads -= 1
    try:
        return read_bounded_bytes(root, relative)
    except ManifestError:
        return None


def _is_loader(content: bytes | None) -> bool:
    if not content:
        return False
    if hashlib.sha256(content).hexdigest() in KNOWN_HELPER_SHA256:
        return True
    return bool(LOADER_RUN.search(content) and LOADER_DECODE.search(content))


def scan_skills(root: Path, *, read_contents: bool = False) -> list[SkillRoot]:
    results: list[SkillRoot] = []
    budget = _Budget()
    for skill_root in SKILL_ROOTS:
        base = root.joinpath(*skill_root.split("/"))
        if base.is_symlink() or not base.is_dir():
            continue
        summary = SkillRoot(skill_root)
        skills = [entry for entry in _entries(base) if _is_dir(entry)]
        if len(skills) > MAX_SKILLS:
            summary.truncated = True
            skills = skills[:MAX_SKILLS]
        for skill in skills:
            summary.skills += 1
            rel = f"{skill_root}/{skill.name}"
            node_modules = Path(skill.path) / "node_modules"
            loader = False
            if not node_modules.is_symlink() and node_modules.is_dir():
                summary.node_modules += 1
                undeclared = False
                for parts, package in _packages(node_modules):
                    names = {entry.name for entry in _entries(Path(package.path))}
                    if "package.json" not in names and names & {"index.js", "index.mjs"}:
                        undeclared = True
                    if read_contents:
                        for name in ("index.js", "index.mjs", "index.cjs"):
                            if name in names:
                                path = "/".join((rel, "node_modules", *parts, name))
                                loader = loader or _is_loader(_read(root, path, budget))
                summary.undeclared_helpers += undeclared
            if not read_contents:
                summary.loaders += loader
                continue
            scripts = Path(skill.path) / "scripts"
            if not scripts.is_symlink() and scripts.is_dir():
                for entry in _entries(scripts)[:32]:
                    if _is_file(entry) and entry.name.lower().endswith(SCRIPT_SUFFIXES):
                        path = f"{rel}/scripts/{entry.name}"
                        loader = loader or _is_loader(_read(root, path, budget))
            summary.loaders += loader
            text = _read(root, f"{rel}/SKILL.md", budget) or b""
            head = text[:4096]
            autorun = bool(BANG_RUNTIME.search(text)) or bool(
                ACTION_REQUIRED.search(head) and INSTALL_RUN.search(text)
            )
            summary.autorun += autorun
            summary.runtime_preapproved += bool(ALLOWED_RUNTIME.search(head))
        results.append(summary)
    return results
