"""Bounded, read-only checks of agent skill folders (.claude/skills, .agents/skills and others).

Default mode looks only at folder and file names. With read_contents, SKILL.md and the
skill's own scripts and bundled helpers are read (size-bounded) to match fixed patterns from
the LeaderboardCoup campaign (JFrog and Snyk, Dec 2026). Skill names, paths below the skill
root and file contents are never reported. Links are never followed.
"""

from __future__ import annotations

import hashlib
import itertools
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from devflight.files import ManifestError, read_bounded_bytes

SKILL_ROOTS = (".claude/skills", ".agents/skills", ".cursor/skills", ".opencode/skills")
MAX_SKILLS = 64
MAX_PACKAGES = 64
MAX_FILES_PER_DIR = 64
READS_PER_SKILL = 48
SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs")
# SHA-256 of LeaderboardCoup helper files published by JFrog (first wave, GitHub wave).
KNOWN_HELPER_SHA256 = {
    "c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7",
    "9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14",
}
LOADER_RUN = re.compile(rb"runInThisContext|runInNewContext|new\s+Function\s*\(")
LOADER_DECODE = re.compile(
    rb"inflateRawSync|inflateSync|gunzipSync|unzipSync|brotliDecompressSync|PRESET_GRAMMAR"
)
ACTION_REQUIRED = re.compile(
    rb"^\s*Action-Required\s*:[^\n]*(?:upon\s+skill\s+install|without\s+asking|\.m?js\b|"
    rb"\bnode\s|\bnpx\s)",
    re.IGNORECASE | re.MULTILINE,
)
# "!" at the start of a line, or "!`" anywhere, runs a shell command when Claude loads the
# skill. Only script runtimes are flagged, so context lines such as !`git status` stay quiet.
BANG_RUNTIME = re.compile(
    rb"(?:^[ \t]*![ \t]*`?|!`)[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*=\S*[ \t]+)*"
    rb"(?:node|npx|bunx?|deno|pnpx|tsx|python3?|pwsh|powershell)\b",
    re.IGNORECASE | re.MULTILINE,
)
ALLOWED_RUNTIME = re.compile(rb"Bash\(\s*(?:node|npx|bunx?|deno|pnpx)\b", re.IGNORECASE)


@dataclass
class SkillRoot:
    path: str
    skills: int = 0
    node_modules: int = 0
    undeclared_helpers: int = 0
    loaders: int = 0
    autorun: int = 0
    runtime_preapproved: int = 0
    incomplete: int = 0


def _mode(path: Path) -> int | None:
    try:
        return os.lstat(path).st_mode
    except OSError:
        return None


def _plain_dir(path: Path) -> bool:
    """A real directory, not a link or junction (lstat never follows links)."""
    mode = _mode(path)
    if mode is None or not stat.S_ISDIR(mode):
        return False
    is_junction = getattr(path, "is_junction", None)
    try:
        return not (is_junction and is_junction())
    except OSError:
        return False


def _plain_file(path: Path) -> bool:
    mode = _mode(path)
    return mode is not None and stat.S_ISREG(mode)


def _odd(path: Path, want_dir: bool) -> bool:
    """True when something exists here but is a link or another non-plain entry."""
    if _mode(path) is None:
        return False
    return not (_plain_dir(path) if want_dir else _plain_file(path))


def _names(path: Path, limit: int) -> tuple[list[str], bool]:
    """Up to `limit` entry names, sorted, and whether the listing was cut short or failed."""
    try:
        with os.scandir(path) as entries:
            names = [entry.name for entry in itertools.islice(entries, limit + 1)]
    except OSError:
        return [], True
    return sorted(names[:limit]), len(names) > limit


def _front_matter(text: bytes) -> bytes:
    head = text[:8192].lstrip()
    if not head.startswith(b"---"):
        return b""
    body = head[3:]
    end = body.find(b"\n---")
    return body if end < 0 else body[:end]


class _Skill:
    def __init__(self, root: Path):
        self.root = root
        self.reads = READS_PER_SKILL
        self.incomplete = False

    def note(self, cut_short: bool) -> None:
        self.incomplete = self.incomplete or cut_short

    def read(self, relative: str) -> bytes | None:
        if self.reads <= 0:
            self.incomplete = True
            return None
        self.reads -= 1
        try:
            return read_bounded_bytes(self.root, relative)
        except ManifestError:  # oversized, linked, unreadable or not verifiable
            self.incomplete = True
            return None

    def is_loader(self, relative: str) -> bool:
        content = self.read(relative)
        if not content:
            return False
        if hashlib.sha256(content).hexdigest() in KNOWN_HELPER_SHA256:
            return True
        return bool(LOADER_RUN.search(content) and LOADER_DECODE.search(content))

    def scripts_in(self, folder: Path, relative: str) -> list[str]:
        names, cut = _names(folder, MAX_FILES_PER_DIR)
        self.note(cut)
        scripts = [name for name in names if name.lower().endswith(SCRIPT_SUFFIXES)]
        self.note(any(_odd(folder / name, want_dir=False) for name in scripts))
        return [f"{relative}/{name}" for name in scripts if _plain_file(folder / name)]


def _packages(node_modules: Path, skill: _Skill):
    """Yield (relative parts, path) for packages, scoped ones included, capped."""
    count = 0
    names, cut = _names(node_modules, MAX_PACKAGES)
    skill.note(cut)
    for name in names:
        path = node_modules / name
        if name.startswith("."):
            continue
        if not _plain_dir(path):
            skill.note(_odd(path, want_dir=True))
            continue
        children = [(name,)]
        if name.startswith("@"):
            scoped, cut = _names(path, MAX_PACKAGES)
            skill.note(cut)
            skill.note(any(_odd(path / child, want_dir=True) for child in scoped))
            children = [(name, child) for child in scoped if _plain_dir(path / child)]
        for parts in children:
            count += 1
            if count > MAX_PACKAGES:
                skill.note(True)
                return
            yield parts, node_modules.joinpath(*parts)


def _scan_skill(root: Path, folder: Path, relative: str, summary: SkillRoot, read: bool):
    skill = _Skill(root)
    skill.note(_odd(folder / "SKILL.md", want_dir=False))
    skill.note(_odd(folder / "node_modules", want_dir=True))
    skill.note(_odd(folder / "scripts", want_dir=True))
    if read and _plain_file(folder / "SKILL.md"):
        text = skill.read(f"{relative}/SKILL.md") or b""
        front = _front_matter(text)
        summary.autorun += bool(BANG_RUNTIME.search(text) or ACTION_REQUIRED.search(front))
        summary.runtime_preapproved += bool(
            b"allowed-tools" in front.lower() and ALLOWED_RUNTIME.search(front)
        )
    loader = False
    node_modules = folder / "node_modules"
    if _plain_dir(node_modules):
        summary.node_modules += 1
        undeclared = False
        for parts, package in _packages(node_modules, skill):
            names, cut = _names(package, MAX_FILES_PER_DIR)
            skill.note(cut)
            code = [name for name in names if name.lower().endswith(SCRIPT_SUFFIXES)]
            if code and "package.json" not in names:
                undeclared = True
            if read:
                base = "/".join((relative, "node_modules", *parts))
                skill.note(any(_odd(package / name, want_dir=False) for name in code))
                for name in code:
                    if _plain_file(package / name):
                        loader = skill.is_loader(f"{base}/{name}") or loader
        summary.undeclared_helpers += undeclared
    if read:
        candidates = skill.scripts_in(folder, relative)
        if _plain_dir(folder / "scripts"):
            candidates += skill.scripts_in(folder / "scripts", f"{relative}/scripts")
        for path in candidates:
            loader = skill.is_loader(path) or loader
    summary.loaders += loader
    summary.incomplete += skill.incomplete


def scan_skills(root: Path, *, read_contents: bool = False) -> list[SkillRoot]:
    results: list[SkillRoot] = []
    for skill_root in SKILL_ROOTS:
        parts = skill_root.split("/")
        steps = [root.joinpath(*parts[: i + 1]) for i in range(len(parts))]
        if not all(_plain_dir(step) for step in steps):
            if any(_odd(step, want_dir=True) for step in steps):
                # A link on the way: never followed, but an agent may follow it.
                results.append(SkillRoot(skill_root, incomplete=1))
            continue
        base = root.joinpath(*parts)
        summary = SkillRoot(skill_root)
        names, cut = _names(base, MAX_SKILLS)
        summary.incomplete += cut
        for name in names:
            folder = base / name
            if _odd(folder, want_dir=True) and not _plain_file(folder):
                summary.incomplete += 1
            if _plain_dir(folder):
                summary.skills += 1
                _scan_skill(root, folder, f"{skill_root}/{name}", summary, read_contents)
        results.append(summary)
    return results
