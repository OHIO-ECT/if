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
- Claude cannot sudo non-interactively, so when a push is needed, give the user the
  exact `sudo ./setup.sh --update` command to run.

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

Per the durability rule, a live box needs `sudo ./setup.sh` (full run, not just
`--update`) to pick up the package install and the renderer flip, because `--update`
makes no network changes. See the "durable in setup.sh AND live" rule above.
