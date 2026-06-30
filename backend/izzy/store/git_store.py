"""Git operations on the config tree.

The config tree at ``/etc/izzy/config`` is its own git repo (separate from the
source repo). Git is the engine for commit-confirm, rollback, savepoints, and
export/import - students never see it; they see VyOS-style verbs.

Hard invariant enforced by design: this class deliberately does NOT expose a bare
``checkout`` to API code. Restores go through ``reset_to`` here, and every API
restore path then calls back into the apply pipeline to re-render and reapply, so
the tree and the live services can never silently diverge.
"""

from __future__ import annotations

import shutil
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import Path

from .. import config

_AUTHOR = ("Izzy Firewall", "izzy@localhost")
_GIT_IDENTITY = [
    "-c", f"user.name={_AUTHOR[0]}",
    "-c", f"user.email={_AUTHOR[1]}",
    "-c", "commit.gpgsign=false",
]

DEFAULT_TAG = "default"


@dataclass
class Commit:
    hash: str
    short: str
    message: str
    date: str


class GitError(RuntimeError):
    pass


class GitStore:
    def __init__(self, config_dir: Path | None = None):
        self.dir = Path(config_dir) if config_dir else config.CONFIG_DIR

    def _git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        proc = subprocess.run(
            ["git", *_GIT_IDENTITY, *args],
            cwd=self.dir,
            capture_output=True,
            text=True,
        )
        if check and proc.returncode != 0:
            raise GitError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
        return proc

    # --- lifecycle ----------------------------------------------------------
    def initialized(self) -> bool:
        return (self.dir / ".git").exists()

    def init_if_needed(self, defaults_dir: Path | None = None) -> None:
        """Ensure the tree exists and is a git repo tagged 'default'.

        Seeds from the shipped defaults if the tree is empty, then commits and
        tags the baseline that reset-to-defaults restores to.
        """
        self.dir.mkdir(parents=True, exist_ok=True)
        seed = Path(defaults_dir) if defaults_dir else config.CONFIG_DEFAULTS_DIR
        if not any(self.dir.glob("*.csv")) and seed.exists():
            for item in seed.iterdir():
                if item.is_file():
                    shutil.copy2(item, self.dir / item.name)
        if not self.initialized():
            self._git("init", "-q")
            self._git("add", "-A")
            self._git("commit", "-q", "-m", "Initial config (brand-new router)")
            self._git("tag", "-f", DEFAULT_TAG)

    # --- staging / commit ---------------------------------------------------
    def add_all(self) -> None:
        self._git("add", "-A")

    def is_dirty(self) -> bool:
        return bool(self._git("status", "--porcelain").stdout.strip())

    def commit(self, message: str) -> str:
        self.add_all()
        if not self.is_dirty() and self._has_head():
            return self.head()  # nothing to commit
        self._git("commit", "-q", "--allow-empty", "-m", message)
        return self.head()

    def _has_head(self) -> bool:
        return self._git("rev-parse", "--verify", "-q", "HEAD", check=False).returncode == 0

    def head(self) -> str:
        return self._git("rev-parse", "HEAD").stdout.strip()

    # --- inspection ---------------------------------------------------------
    def diff(self, ref: str = "HEAD") -> str:
        """Diff of the working tree (staged + unstaged) against a ref."""
        self.add_all()
        return self._git("diff", "--cached", ref).stdout

    def log(self, limit: int = 50) -> list[Commit]:
        out = self._git(
            "log", f"-n{limit}", "--pretty=format:%H%x1f%h%x1f%s%x1f%cI"
        ).stdout
        commits = []
        for line in out.splitlines():
            h, short, msg, date = (line.split("\x1f") + ["", "", "", ""])[:4]
            commits.append(Commit(hash=h, short=short, message=msg, date=date))
        return commits

    # --- savepoints ---------------------------------------------------------
    def tag(self, name: str, message: str | None = None) -> None:
        args = ["tag", "-f", name]
        if message:
            args = ["tag", "-f", "-a", name, "-m", message]
        self._git(*args)

    def list_tags(self) -> list[str]:
        return [t for t in self._git("tag").stdout.split() if t]

    # --- restore (callers must re-render+reapply afterwards) ----------------
    def reset_to(self, ref: str) -> str:
        self._git("reset", "-q", "--hard", ref)
        return self.head()

    def reset_to_default(self, wipe_history: bool = True) -> str:
        """Restore the brand-new-router baseline by re-seeding from the CURRENT
        shipped defaults (config.CONFIG_DEFAULTS_DIR), so a reset matches a fresh
        install even when the defaults have changed since this box was first set
        up. (The 'default' tag captured the original install tree, which goes
        stale the moment config-defaults is updated.)"""
        seed = config.CONFIG_DEFAULTS_DIR
        for item in self.dir.glob("*.csv"):
            item.unlink()
        if seed.exists():
            for item in seed.iterdir():
                if item.is_file():
                    shutil.copy2(item, self.dir / item.name)
        if wipe_history:
            # Re-root history at the freshly seeded tree so old commits are gone.
            self._git("checkout", "-q", "--orphan", "_reset")
            self._git("add", "-A")
            self._git("commit", "-q", "-m", "Reset to defaults (brand-new router)")
            self._git("branch", "-M", "main")
            self._git("tag", "-f", DEFAULT_TAG)
        else:
            self._git("add", "-A")
            self._git("commit", "-q", "--allow-empty", "-m", "Reset to defaults (brand-new router)")
            self._git("tag", "-f", DEFAULT_TAG)
        return self.head()

    # --- export / import ----------------------------------------------------
    def archive_zip(self, out_path: Path, ref: str = "HEAD") -> Path:
        # git archive writes binary (zip) to stdout, so run it in binary mode -
        # never through the text-mode _git helper.
        out_path = Path(out_path)
        proc = subprocess.run(
            ["git", *_GIT_IDENTITY, "archive", "--format=zip", ref],
            cwd=self.dir,
            capture_output=True,
        )
        if proc.returncode != 0:
            raise GitError(f"git archive failed: {proc.stderr.decode().strip()}")
        out_path.write_bytes(proc.stdout)
        return out_path

    def import_zip(self, zip_path: Path) -> None:
        """Replace the working tree's CSVs from an exported zip (no commit)."""
        with zipfile.ZipFile(zip_path) as zf:
            names = zf.namelist()
            allowed = {"VERSION"} | {f"{n}.csv" for n in
                       ["settings", "interfaces", "rules", "zones", "dhcp", "dns", "routes", "users"]}
            for name in names:
                base = Path(name).name
                if base in allowed:
                    (self.dir / base).write_bytes(zf.read(name))
