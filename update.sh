#!/usr/bin/env bash
# Fast-forward a clean main checkout from origin, then refresh the user install.
set -Eeuo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WITH_CONFIRM=0

say()  { printf '[*] %s\n' "$*"; }
ok()   { printf '[+] %s\n' "$*"; }
die()  { printf '[-] %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
XSSion updater

Usage: bash update.sh [--with-confirm]

Fetches recent commits from origin/main, fast-forwards a clean main checkout, and
reinstalls the current version for your user. It never switches branches or resets
local changes.

Options:
  --with-confirm  Also refresh Playwright and Chromium confirmation dependencies.
  -h, --help      Show this help and exit.
EOF
}

for arg in "$@"; do
    case "$arg" in
        --with-confirm) WITH_CONFIRM=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $arg (run 'bash update.sh --help')." ;;
    esac
done

command -v git >/dev/null 2>&1 || die 'Git is required to update from the remote repository.'
cd "$ROOT_DIR"
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || \
    die 'Run update.sh from a Git checkout of XSSion.'

BRANCH="$(git branch --show-current)"
[[ "$BRANCH" == "main" ]] || \
    die "Current branch is '$BRANCH'. This updater only fast-forwards main and will not switch branches."

if [[ -n "$(git status --porcelain)" ]]; then
    git status --short
    die 'Working tree has local changes. Save or commit them before updating.'
fi

ORIGIN_URL="$(git remote get-url origin 2>/dev/null || true)"
[[ -n "$ORIGIN_URL" ]] || die 'No Git remote named origin is configured.'
case "$ORIGIN_URL" in
    *alham-rizvi/XSSion*) ;;
    *) die "The origin remote does not look like alham-rizvi/XSSion: $ORIGIN_URL" ;;
esac

say 'Checking for recent commits on origin/main...'
git fetch --prune origin
REMOTE_REF="refs/remotes/origin/main"
git show-ref --verify --quiet "$REMOTE_REF" || \
    die 'origin/main was not found after fetching. Check the configured remote.'
LOCAL_HEAD="$(git rev-parse HEAD)"
REMOTE_HEAD="$(git rev-parse "$REMOTE_REF")"

if [[ "$LOCAL_HEAD" == "$REMOTE_HEAD" ]]; then
    ok "Already at latest main commit $(git rev-parse --short "$REMOTE_HEAD")."
elif git merge-base --is-ancestor "$LOCAL_HEAD" "$REMOTE_HEAD"; then
    say 'New commits available:'
    git log --oneline -20 "$LOCAL_HEAD..$REMOTE_HEAD"
    git merge --ff-only "$REMOTE_REF"
    ok "Updated checkout to $(git rev-parse --short HEAD)."
else
    die 'Local main is ahead of or diverged from origin/main. Refusing to reset or overwrite commits.'
fi

say 'Refreshing the installed XSSion command and dependencies...'
if [[ "$WITH_CONFIRM" -eq 1 ]]; then
    bash "$ROOT_DIR/setup.sh" --with-confirm
else
    bash "$ROOT_DIR/setup.sh"
fi

COMMAND="$HOME/.local/bin/xssion"
[[ -x "$COMMAND" ]] || die "Setup completed but the user command was not found at $COMMAND."
INSTALLED_VERSION="$("$COMMAND" --version 2>/dev/null || true)"
[[ -n "$INSTALLED_VERSION" ]] || die 'The installed xssion command failed its version check.'
ok "Latest checkout: $(git rev-parse --short HEAD)"
ok "Installed command: $COMMAND ($INSTALLED_VERSION)"
say 'Try: xssion --help'
