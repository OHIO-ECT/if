"""Small CLI used by setup.sh: initialise the config tree and apply it once.

    izzy-ctl init          # ensure /etc/izzy/config is a git repo seeded + tagged 'default'
    izzy-ctl apply         # validate -> render -> apply the current tree to live services
    izzy-ctl import <zip>  # load a config tree from an exported zip, commit, and apply
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .apply import ApplyError
from .models import ConfigValidationError
from .store import GitStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="izzy-ctl")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="initialise the git config tree")
    sub.add_parser("apply", help="render + apply the current tree to live services")
    imp = sub.add_parser("import",
                         help="load a config tree from an exported zip, commit, and apply")
    imp.add_argument("zip", help="path to an exported izzy-config .zip")
    sub.add_parser("detect-interfaces", help="populate interfaces.csv from the system NICs")
    sub.add_parser("remap-interfaces",
                   help="re-pin interface devices to the present NICs (keeps addressing)")
    args = parser.parse_args(argv)

    if args.cmd == "detect-interfaces":
        from .netdetect import build_interfaces_from_nics
        from .store import CsvStore
        items = build_interfaces_from_nics()
        if not items:
            print("No NICs detected; left interfaces.csv unchanged.")
            return 0
        CsvStore().save_interfaces(items)
        print("Interfaces populated: " + ", ".join(f"{i.name}={i.device}" for i in items))
        return 0

    if args.cmd == "remap-interfaces":
        from .netdetect import build_interfaces_from_nics, remap_interface_devices
        from .store import CsvStore
        store = CsvStore()
        existing = store.load_interfaces()
        if not existing:
            # Fresh box with no interfaces yet: fall back to a full detect.
            existing = build_interfaces_from_nics()
            if not existing:
                print("No NICs detected; left interfaces.csv unchanged.")
                return 0
        remapped, changed = remap_interface_devices(existing)
        if not changed:
            print("Interfaces already match the present NICs; nothing to do.")
            return 0
        store.save_interfaces(remapped)
        # Commit so the boot-time remap does not leave the tree dirty (a spuriously
        # lit Commit badge on a fresh clone).
        git = GitStore()
        git.init_if_needed()
        git.add_all()
        git.commit("auto: remap interface devices to present NICs")
        print("Interfaces remapped: " + ", ".join(f"{i.name}={i.device}" for i in remapped))
        return 0

    GitStore().init_if_needed()
    if args.cmd == "init":
        print("Izzy config tree initialised and tagged 'default'.")
        return 0
    if args.cmd == "import":
        zip_path = Path(args.zip)
        if not zip_path.is_file():
            print(f"import failed: no such file: {zip_path}", file=sys.stderr)
            return 1
        from .apply import get_engine
        git = GitStore()
        git.import_zip(zip_path)          # overwrite the tree's CSVs from the zip
        git.commit("Import config")       # record the imported tree as a revision
        try:
            get_engine().reapply_from_tree()
        except (ConfigValidationError, ApplyError) as e:
            print(f"import apply failed: {e}", file=sys.stderr)
            return 1
        print(f"Imported config from {zip_path} and applied to live services.")
        return 0
    if args.cmd == "apply":
        from .apply import get_engine
        try:
            get_engine().reapply_from_tree()
        except (ConfigValidationError, ApplyError) as e:
            print(f"apply failed: {e}", file=sys.stderr)
            return 1
        print("Applied config tree to live services.")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
