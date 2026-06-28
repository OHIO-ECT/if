#!/bin/bash
#
# clean-up.sh - Strip developer, Claude, and GitHub/VCS artifacts off the box so
# it can be saved as a clean GNS3 template (P8 in TODO.md).
#
# This is DESTRUCTIVE and intended to be run ONCE on a throwaway template box,
# never on a development machine. It removes:
#   - VCS artifacts in the repo + live install (.git, .gitignore, git-go.sh,
#     CLAUDE.md, .github, .gitattributes)
#   - Claude Code state          ($HOME/.claude, $HOME/.claude.json, caches)
#   - Developer tool caches/cfg   ($HOME/.cache, $HOME/.config, $HOME/.copilot,
#                                  $HOME/.dotnet)
#   - Browser / desktop identity  ($HOME/.mozilla, GNOME keyring, Evolution mail,
#                                  Trash, $HOME/.wget-hsts)
#   - GitHub credentials/config   ($HOME/.config/gh, $HOME/.gitconfig,
#                                  $HOME/.git-credentials)
#   - VS Code Remote-SSH server   ($HOME/.vscode-server*, $HOME/.vscode)
#   - Shell history               ($HOME/.bash_history and friends)
#
# It does NOT touch the izzy config tree, the running services, README.md,
# TODO.md, or $HOME/.ssh.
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

if ! $DRY_RUN && ! $ASSUME_YES; then
  read -r -p " Type 'yes' to proceed: " reply
  if [ "$reply" != "yes" ]; then
    echo "Aborted - nothing removed."
    exit 1
  fi
fi

echo
echo "[1/7] VCS / repo artifacts"
for loc in "${REPO_DIRS[@]}"; do
  [ -d "$loc" ] || continue
  purge "$loc/.git"
  purge "$loc/.gitignore"
  purge "$loc/.gitattributes"
  purge "$loc/.github"
  purge "$loc/git-go.sh"
  purge "$loc/CLAUDE.md"
done

echo
echo "[2/7] Claude Code state"
purge "$HOME_DIR/.claude"
for f in "$HOME_DIR"/.claude.json "$HOME_DIR"/.claude.json.backup "$HOME_DIR"/.claude.json.*; do
  purge "$f"
done
purge "$HOME_DIR/.config/claude"
for d in "$HOME_DIR"/.cache/claude*; do
  purge "$d"
done

echo
echo "[3/7] Developer tool caches / config"
purge "$HOME_DIR/.cache"
purge "$HOME_DIR/.config"
purge "$HOME_DIR/.copilot"
purge "$HOME_DIR/.dotnet"

echo
echo "[4/7] Browser / desktop identity"
purge "$HOME_DIR/.mozilla"
purge "$HOME_DIR/.local/share/keyrings"
purge "$HOME_DIR/.local/share/evolution"
purge "$HOME_DIR/.local/share/Trash"
purge "$HOME_DIR/.wget-hsts"

echo
echo "[5/7] GitHub credentials / config"
purge "$HOME_DIR/.config/gh"
purge "$HOME_DIR/.gitconfig"
purge "$HOME_DIR/.git-credentials"

echo
echo "[6/7] VS Code Remote-SSH server + state"
purge "$HOME_DIR/.vscode-server"
purge "$HOME_DIR/.vscode-server-insiders"
purge "$HOME_DIR/.vscode"

echo
echo "[7/7] Shell history"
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
echo "The box is clean. Power off and save it as a GNS3 template."
