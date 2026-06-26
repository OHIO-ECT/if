# Izzy Firewall (IF) - permanent memory

This file is the permanent working memory for the Izzy Firewall project (`~/if`,
github.com/OHIO-ECT/if). It is auto-loaded by Claude Code when working in this repo and
is git-tracked, so it travels with every clone. Read and follow it on every session.

## Hard rules

### Never use em dashes or en dashes (applies everywhere, not just this repo)
Never use em dashes or en dashes anywhere: chat responses, code, comments, docstrings,
UI strings, commit messages, docs. Use a plain hyphen "-", a comma, a colon, or
parentheses instead. The user stated this as a hardcore rule: NEVER, EVER. Write only
ASCII punctuation (a middle dot and arrow glyphs are acceptable; em and en dashes are
not). Before saving any file or sending any message, scrub for the two forbidden
characters and replace them.

### Every fix must be durable in setup.sh AND live on the box
Every change must land in TWO places:
1. The repo / `setup.sh`, so a fresh `git clone` + `sudo ./setup.sh` reproduces it.
2. The running copy on the box, so it is live immediately.

Never leave a change in only one place.

How to apply:
- Put config/service fixes in `deploy/` artifacts; put backend/frontend fixes in the
  source tree (repo durability).
- Push to the running copy with `sudo ./setup.sh --update` (syncs code + UI to
  `/opt/izzy/app`, editable pip install, reinstalls unit + nginx, restarts
  izzy-backend, reloads nginx; no network/firewall/DNS changes).
- The live box runs from `/opt/izzy/app` (not `~/if`), so a repo edit alone is NOT live
  until pushed.
- On THIS box `itsclass` has passwordless sudo, so Claude runs `sudo ./setup.sh --update`
  itself as part of the change. Do not hand the command to the user. If a box ever lacks
  passwordless sudo (`sudo -n true` fails), fall back to giving the user the exact
  command.

### If IF is installed on this machine, update the running copy too
When you change the software AND the project is also installed (running) on the machine
you are working on, updating the running/test copy is PART of the change, not an
optional follow-up. A change that lands only in the `~/if` repo is not done.

How to apply:
- Detect the install: `/opt/izzy/app` exists (the live box runs from there, not `~/if`),
  and `izzy-backend` is a systemd service. If present, the running copy must be updated
  in the same task.
- Push frontend/backend code with `sudo ./setup.sh --update`. Changes that touch
  packages or the network/renderer need a full `sudo ./setup.sh` (see the NetworkManager
  note below).
- `itsclass` has passwordless sudo on this box, so Claude runs the push itself (do not
  hand the user a command), then confirms the running copy reflects the change (e.g.
  re-check the file under `/opt/izzy/app`, or `systemctl status izzy-backend`). The
  change is not done until the live copy is updated. Fall back to handing the user the
  command only if `sudo -n true` fails.
- This sharpens the "durable in setup.sh AND live" rule above: repo for durability,
  running copy so it works on THIS box now. (Docs like this file are repo-only; they are
  never read from `/opt/izzy/app`, so they need no push.)

### Networking uses NetworkManager
This project manages host network and interface configuration with NetworkManager,
not systemd-networkd.

Implemented 2026-06-25:
- Renderer `backend/izzy/renderers/networkmanager.py` (`render_networkmanager`)
  compiles interfaces.csv + routes.csv into NetworkManager keyfiles. DHCP maps to
  `method=auto`, a static CIDR to `method=manual` + `address1=`, IPv6 to `ignore`.
- `apply.py` writes the keyfiles to `/etc/NetworkManager/system-connections`
  (`IZZY_NM_CONN_DIR`) at mode 0600, then runs `nmcli connection reload` and
  `nmcli connection up <id>` per connection.
- `setup.sh` installs `network-manager` and flips the renderer to NetworkManager via
  `deploy/netplan/00-izzy-nm.yaml` + `netplan apply`, disabling systemd-networkd
  unless `--keep-networkd` is passed.

Implemented 2026-06-26:
- NM is stopped from auto-creating "Wired connection N" defaults:
  `deploy/NetworkManager/conf.d/00-izzy.conf` sets `[main] no-auto-default=*`, and
  both `setup.sh` and `apply.py` (`_delete_auto_wired`) delete any existing
  `Wired connection *`. Reason: a saved auto-profile pins to the NIC MAC, which
  changes on every GNS3 clone, so it renumbers itself and competes with
  izzy-wan/izzy-lan. izzy's keyfiles are the only wired profiles on the box.
- `setup.sh` prints a startup warning before the confirm prompt: live WAN/LAN device
  names (read from `/sys/class/net`, since predictable names vary with the VM's
  hardware/PCI layout), the `Wired connection *` deletion, the LAN DHCP pool, and NAT.
- NAT: `render_nft` emits a `postrouting` masquerade chain out the WAN device when
  the `nat_enabled` setting is on (default true), scoped to IPv4 via `meta nfproto
  ipv4`. This makes the box a router that NATs (LAN/OPT clients reach the uplink),
  not a pure router. Toggle in the Web UI Settings, then Apply. The `nat_enabled`
  setting mirrors `ipv6_enabled` across schemas.py, settings.csv, settings API, and
  system status.

Per the durability rule, a live box needs `sudo ./setup.sh` (full run, not just
`--update`) to pick up the package install and the renderer flip, because `--update`
makes no network changes. See the "durable in setup.sh AND live" rule above.
