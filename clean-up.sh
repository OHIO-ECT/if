#!/bin/bash
#
# clean-up.sh - Strip developer, Claude, and GitHub/VCS artifacts off the box so
# it can be saved as a clean GNS3 template (P8 in TODO.md).
#
# GOAL: leave a SELF-CONTAINED, RUNNABLE box - one that boots and runs IF on its
# own, with no re-clone and no network needed. So it deliberately KEEPS setup.sh
# and the installed app at /opt/izzy/app (only their VCS artifacts are stripped):
# the appliance keeps running from /opt/izzy/app, and setup.sh can still rebuild /
# reconfigure the box in place. It does NOT keep .git, so the retained setup.sh is
# frozen (untracked) at its state when this script runs - that is intentional for a
# template you clone in GNS3 rather than re-pull from GitHub.
#
# This is DESTRUCTIVE and intended to be run ONCE on a throwaway template box,
# never on a development machine. It removes:
#   - VCS artifacts in the repo + live install (.git, .gitignore, git-go.sh,
#     CLAUDE.md, .github, .gitattributes)
#   - Exported config bundles      (the configs/ dir in the repo + live install,
#                                  e.g. dev-izzy-config.zip - a dev artifact that
#                                  may carry a specific lab setup; the live config
#                                  tree /etc/izzy/config is separate and KEPT)
#   - Claude Code state          ($HOME/.claude, $HOME/.claude.json, caches)
#   - Developer tool caches/cfg   ($HOME/.cache, dev-tool dirs under $HOME/.config
#                                  such as Code and github-copilot, $HOME/.copilot,
#                                  $HOME/.dotnet - the rest of $HOME/.config, incl.
#                                  the GNOME desktop settings, is KEPT)
#   - Browser / desktop identity  (GNOME keyring, Evolution mail, Trash,
#                                  $HOME/.wget-hsts - Firefox / $HOME/.mozilla is
#                                  NOT touched; a reminder to clear it by hand
#                                  prints at the end instead)
#   - GitHub credentials/config   ($HOME/.config/gh, $HOME/.gitconfig,
#                                  $HOME/.git-credentials)
#   - Admin sudo drop-in          (/etc/sudoers.d/izzy - the scoped passwordless
#                                  live-push grant; names the admin user, so it is
#                                  stripped from the template. setup.sh reinstalls
#                                  it on the next run.)
#   - VS Code Remote-SSH server   ($HOME/.vscode-server*, $HOME/.vscode)
#                                  (if these cannot be removed because VS Code is
#                                  still connected, it prompts to close VS Code
#                                  and retry; run from a plain SSH/console shell,
#                                  not VS Code's integrated terminal)
#   - Shell history               ($HOME/.bash_history and friends)
#
# It does NOT touch the izzy config tree, the running services, the installed app
# at /opt/izzy/app, setup.sh, README.md, TODO.md, or $HOME/.ssh - so the box stays
# runnable after cleanup.
#
# Usage:
#   ./clean-up.sh              prompt, then clean
#   ./clean-up.sh --yes        clean without prompting (-y)
#   ./clean-up.sh --dry-run    show what would be removed, change nothing (-n)
#   ./clean-up.sh --keep-self  do not delete this script at the end
#
set -uo pipefail
shopt -s nullglob dotglob

DRY_RUN=false
ASSUME_YES=false
KEEP_SELF=false

for arg in "$@"; do
  case "$arg" in
    -n|--dry-run)   DRY_RUN=true ;;
    -y|--yes)       ASSUME_YES=true ;;
    --keep-self)    KEEP_SELF=true ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *)
      echo "Unknown option: $arg (try --help)" >&2
      exit 2 ;;
  esac
done

SCRIPT_PATH="$(readlink -f "$0")"
SCRIPT_DIR="$(dirname "$SCRIPT_PATH")"
HOME_DIR="${HOME:-$(getent passwd "$(id -un)" | cut -d: -f6)}"

# Locations that may hold a copy of the repo / VCS artifacts.
REPO_DIRS=("$SCRIPT_DIR" "/opt/izzy/app")

# Remove a path (file, dir, or symlink) if it exists, honoring --dry-run and
# falling back to sudo when the user cannot remove it directly.
purge() {
  local target="$1"
  [ -e "$target" ] || [ -L "$target" ] || return 0
  if $DRY_RUN; then
    echo "  [dry-run] would remove: $target"
    return 0
  fi
  if rm -rf -- "$target" 2>/dev/null; then
    echo "  removed: $target"
  elif command -v sudo >/dev/null 2>&1 && sudo rm -rf -- "$target" 2>/dev/null; then
    echo "  removed (sudo): $target"
  else
    echo "  WARN could not remove: $target" >&2
  fi
}

# Truncate a file to empty if it exists (for shell history), honoring --dry-run.
truncate_file() {
  local target="$1"
  [ -f "$target" ] || return 0
  if $DRY_RUN; then
    echo "  [dry-run] would clear: $target"
    return 0
  fi
  if : > "$target" 2>/dev/null; then
    echo "  cleared: $target"
  else
    echo "  WARN could not clear: $target" >&2
  fi
}

# True only while a VS Code window is actually attached. The Remote-SSH *server*
# keeps running after you close the window (so "is a vscode-server process alive"
# is NOT a connection test - it stays true after you disconnect). What drops on
# disconnect is the ESTABLISHED loopback socket of the SSH tunnel feeding the
# server, so we test for that: a vscode-server process with a 127.0.0.1 ESTAB
# socket. Needs ss (iproute2, stock on Ubuntu); without it we cannot tell an idle
# server from a live window, so we assume connected (safer than wiping under one).
vscode_connected() {
  command -v pgrep >/dev/null 2>&1 || return 1
  local pids p
  pids=$(pgrep -f "\.vscode-server/" 2>/dev/null)
  [ -n "$pids" ] || return 1
  command -v ss >/dev/null 2>&1 || return 0
  for p in $pids; do
    # Match the loopback tunnel by FAMILY, not by port: ports are picked fresh on
    # every connection, but the live data channel is always an ESTABLISHED socket
    # on a loopback address (IPv4 127.0.0.1 or IPv6 [::1]) owned by this process.
    if ss -tnp state established 2>/dev/null | grep "pid=$p," | grep -Eq '127\.0\.0\.1|\[::1\]'; then
      return 0
    fi
  done
  return 1
}

echo "=================================================================="
echo " IF GNS3 template clean-up"
echo "=================================================================="
echo " Home:        $HOME_DIR"
echo " Repo dirs:   ${REPO_DIRS[*]}"
$DRY_RUN && echo " Mode:        DRY RUN (nothing will be deleted)"
echo
echo " This will permanently delete Claude, GitHub, VS Code Remote-SSH,"
echo " and Git/VCS artifacts from this machine. Run it only on a box you"
echo " are about to template - NOT on a development machine."
echo

# First test: a live VS Code Remote-SSH session holds ~/.vscode-server open and
# keeps recreating files, which breaks a clean wipe. Ask the user to disconnect
# manually BEFORE anything is deleted, and re-check until they have (or override).
if ! $DRY_RUN && vscode_connected; then
  echo " VS Code Remote-SSH appears to be CONNECTED to this box."
  echo " It holds ~/.vscode-server open and will recreate files mid-wipe, leaving"
  echo " the box dirty. Disconnect it MANUALLY first: close the VS Code window or"
  echo " run 'Remote-SSH: Close Remote Connection', then continue here."
  echo " Tip: run clean-up.sh from a plain SSH or console session, NOT VS Code's"
  echo " integrated terminal, so closing VS Code does not kill this script."
  echo
  if $ASSUME_YES; then
    echo " WARN --yes set; continuing with VS Code still connected. Its files may"
    echo "      not be fully removed - re-run clean-up.sh after disconnecting." >&2
  else
    while vscode_connected; do
      if ! read -r -p " Disconnect VS Code, then press Enter to re-check (or 'skip' to continue): " ans </dev/tty 2>/dev/tty; then
        echo " WARN no terminal to prompt; continuing with VS Code possibly connected." >&2
        break
      fi
      [ "$ans" = "skip" ] && { echo " Continuing with VS Code still connected." >&2; break; }
    done
    vscode_connected || echo " VS Code disconnected. Proceeding."
    echo
  fi
fi

if ! $DRY_RUN && ! $ASSUME_YES; then
  read -r -p " Type 'yes' to proceed: " reply
  if [ "$reply" != "yes" ]; then
    echo "Aborted - nothing removed."
    exit 1
  fi
fi

echo
echo "[1/8] VCS / repo + developer artifacts"
for loc in "${REPO_DIRS[@]}"; do
  [ -d "$loc" ] || continue
  purge "$loc/.git"
  purge "$loc/.gitignore"
  purge "$loc/.gitattributes"
  purge "$loc/.github"
  purge "$loc/git-go.sh"
  purge "$loc/CLAUDE.md"
  # Exported config bundles (configs/*.zip, e.g. the dev-izzy-config.zip used by
  # `setup.sh --dev-config`) are a developer convenience that may carry a specific
  # dev setup (static WAN IP, SSH-on, lab addressing). Strip the whole directory so
  # it does not travel into a clean template. The live config tree (/etc/izzy/config)
  # is separate and is NOT touched.
  purge "$loc/configs"
done

echo
echo "[2/8] Claude Code state"
purge "$HOME_DIR/.claude"
for f in "$HOME_DIR"/.claude.json "$HOME_DIR"/.claude.json.backup "$HOME_DIR"/.claude.json.*; do
  purge "$f"
done
purge "$HOME_DIR/.config/claude"
for d in "$HOME_DIR"/.cache/claude*; do
  purge "$d"
done

echo
echo "[3/8] Developer tool caches / config"
purge "$HOME_DIR/.cache"
# Do NOT wipe all of $HOME/.config: it holds the GNOME desktop config (dconf
# settings, monitors.xml, and gnome-initial-setup-done). Removing it throws away
# every desktop setting and re-triggers the first-login "new user" setup wizard.
# Strip only the developer-tool config subdirs; the GNOME/desktop config stays.
# ($HOME/.config/claude and $HOME/.config/gh are removed in [2/8] and [5/8].)
purge "$HOME_DIR/.config/github-copilot"
purge "$HOME_DIR/.config/Code"
purge "$HOME_DIR/.config/Code - OSS"
purge "$HOME_DIR/.copilot"
purge "$HOME_DIR/.dotnet"

echo
echo "[4/8] Browser / desktop identity"
# Firefox ($HOME/.mozilla) is intentionally NOT removed here - automated profile
# wiping has broken Firefox on the box ("already running / not responding"). A
# reminder to clear it by hand prints at the end of this script instead.
purge "$HOME_DIR/.local/share/keyrings"
purge "$HOME_DIR/.local/share/evolution"
purge "$HOME_DIR/.local/share/Trash"
purge "$HOME_DIR/.wget-hsts"

echo
echo "[5/8] GitHub credentials / config"
purge "$HOME_DIR/.config/gh"
purge "$HOME_DIR/.gitconfig"
purge "$HOME_DIR/.git-credentials"

echo
echo "[6/8] Admin passwordless-sudo drop-in"
# The scoped NOPASSWD live-push grant names the admin user (filled in at install
# time), so it must not travel into a template. purge() falls back to sudo, which
# the admin still has interactively. setup.sh reinstalls it on the next run.
purge "/etc/sudoers.d/izzy"

echo
echo "[7/8] VS Code Remote-SSH server + state"
purge "$HOME_DIR/.vscode-server"
purge "$HOME_DIR/.vscode-server-insiders"
purge "$HOME_DIR/.vscode"

# Disconnection was requested up front, so this should be clean. If VS Code came
# back (or was overridden with 'skip'/--yes) it will have recreated files and/or
# still be running; warn so the operator knows the box is not template-clean.
if ! $DRY_RUN && vscode_connected; then
  echo "  WARN VS Code Remote-SSH is still connected; its files may have been recreated." >&2
  echo "       Disconnect it and re-run clean-up.sh before saving the template." >&2
fi

echo
echo "[8/8] Shell history"
truncate_file "$HOME_DIR/.bash_history"
truncate_file "$HOME_DIR/.python_history"
truncate_file "$HOME_DIR/.lesshst"
# Drop the current shell's in-memory history so it is not rewritten on exit.
history -c 2>/dev/null || true

echo
if $KEEP_SELF || $DRY_RUN; then
  echo "Done. (clean-up.sh kept.)"
  $DRY_RUN && echo "Dry run only - nothing was deleted."
else
  echo "Done. Removing clean-up.sh itself and any deployed copies..."
  for loc in "${REPO_DIRS[@]}"; do
    [ "$loc/clean-up.sh" = "$SCRIPT_PATH" ] && continue
    purge "$loc/clean-up.sh"
  done
  rm -f -- "$SCRIPT_PATH" 2>/dev/null \
    && echo "  removed: $SCRIPT_PATH" \
    || echo "  WARN could not remove: $SCRIPT_PATH" >&2
fi

echo
echo "REMINDER: Firefox data ($HOME_DIR/.mozilla) was left untouched. To strip"
echo "browser identity (history, logins, bookmarks) from the template, close"
echo "Firefox first, then remove it by hand:  rm -rf \"$HOME_DIR/.mozilla\""
echo
echo "The box is clean. Power off and save it as a GNS3 template."
