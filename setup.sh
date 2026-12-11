#!/usr/bin/env bash
# Install XSSion into an isolated per-user environment and expose `xssion` on PATH.
set -Eeuo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WITH_CONFIRM=0
OS_KIND=""
OS_LABEL=""
PYTHON=""
PYTHON_VERSION=""
STAGING_DIR=""

cleanup() {
    if [[ -n "${STAGING_DIR:-}" && -d "$STAGING_DIR" ]]; then
        rm -rf "$STAGING_DIR"
    fi
}
trap cleanup EXIT

say()  { printf '[*] %s\n' "$*"; }
ok()   { printf '[+] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die()  { printf '[-] %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
XSSion user installer

Usage: bash setup.sh [option]

Options:
  --with-confirm  Also install Playwright, Chromium, and Linux browser libraries.
  -h, --help      Show this help and exit.

The installer detects Linux or macOS, creates an isolated environment under your
home directory, and installs a user-wide `xssion` command in ~/.local/bin. If Python
is missing on Linux/macOS, it uses the detected system package manager to install it.
Native Windows shells should use WSL and run this script there.
EOF
}

for arg in "$@"; do
    case "$arg" in
        --with-confirm) WITH_CONFIRM=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $arg (run 'bash setup.sh --help')." ;;
    esac
done

[[ -n "${HOME:-}" ]] || die 'HOME is not set; run the installer from a user shell.'

UNAME_S="$(uname -s 2>/dev/null || printf 'unknown')"
case "$UNAME_S" in
    Linux*)
        OS_KIND="linux"
        if [[ -r /etc/os-release ]]; then
            # shellcheck disable=SC1091
            . /etc/os-release
            OS_LABEL="${PRETTY_NAME:-Linux}"
        else
            OS_LABEL="Linux"
        fi
        ;;
    Darwin*)
        OS_KIND="macos"
        OS_LABEL="macOS $(sw_vers -productVersion 2>/dev/null || true)"
        OS_LABEL="${OS_LABEL% }"
        ;;
    MINGW*|MSYS*|CYGWIN*)
        die 'Native Windows shell detected. Run this installer inside WSL; see README.md for the supported setup steps.'
        ;;
    *)
        die "Unsupported operating system: $UNAME_S. Supported environments are Linux, macOS, and WSL."
        ;;
esac

say "Detected OS: $OS_LABEL"

run_as_root() {
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        die "Need elevated permissions to install Python packages: $* (install sudo or run as root)."
    fi
}

install_linux_python() {
    if [[ "${ID:-}" == "termux" ]] || { command -v pkg >/dev/null 2>&1 && [[ "${PREFIX:-}" == *"com.termux"* ]]; }; then
        command -v pkg >/dev/null 2>&1 || die 'Termux package manager `pkg` was not found.'
        pkg update -y
        pkg install -y python
    elif command -v apt-get >/dev/null 2>&1; then
        run_as_root apt-get update
        run_as_root apt-get install -y python3 python3-pip python3-venv
    elif command -v dnf >/dev/null 2>&1; then
        run_as_root dnf install -y python3 python3-pip
    elif command -v yum >/dev/null 2>&1; then
        run_as_root yum install -y python3 python3-pip
    elif command -v pacman >/dev/null 2>&1; then
        run_as_root pacman -Sy --needed --noconfirm python python-pip
    elif command -v zypper >/dev/null 2>&1; then
        run_as_root zypper --non-interactive install python3 python3-pip python3-virtualenv
    elif command -v apk >/dev/null 2>&1; then
        run_as_root apk add python3 py3-pip py3-virtualenv
    else
        die 'No supported Linux package manager found (apt, dnf, yum, pacman, zypper, apk, or Termux pkg). Install Python 3.6+ and rerun.'
    fi
}

install_macos_python() {
    if command -v brew >/dev/null 2>&1; then
        brew install python
    else
        die 'Python 3 was not found and Homebrew is not installed. Install Homebrew from https://brew.sh, then rerun setup.sh.'
    fi
}

find_python() {
    local candidate
    for candidate in python3 python; do
        if ! command -v "$candidate" >/dev/null 2>&1; then
            continue
        fi
        if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' \
                >/dev/null 2>&1; then
            PYTHON="$candidate"
            PYTHON_VERSION="$("$candidate" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
            return 0
        fi
    done
    return 1
}

probe_venv() {
    local probe_dir
    probe_dir="$(mktemp -d "${TMPDIR:-/tmp}/xssion-setup.XXXXXX")" || return 1
    if "$PYTHON" -m venv "$probe_dir/env" >/dev/null 2>&1; then
        rm -rf "$probe_dir"
        return 0
    fi
    rm -rf "$probe_dir"
    return 1
}

if ! find_python; then
    say 'Python 3.6+ was not found; installing Python with the OS package manager.'
    if [[ "$OS_KIND" == "linux" ]]; then
        install_linux_python
    else
        install_macos_python
    fi
    find_python || die 'Python installation completed, but no supported Python 3 interpreter is on PATH. Open a new terminal and rerun setup.sh.'
fi

if ! probe_venv; then
    say 'Python virtual-environment support is missing; installing its OS package.'
    if [[ "$OS_KIND" == "linux" ]]; then
        install_linux_python
        find_python || die 'Could not find Python after installing its virtual-environment package.'
    else
        die 'Could not create a Python virtual environment. Reinstall Python 3 with its venv/ensurepip support, then rerun setup.sh.'
    fi
    probe_venv || die 'Python still cannot create virtual environments after package installation.'
fi

if [[ "$WITH_CONFIRM" -eq 1 ]] && ! "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
    die 'The optional Playwright confirmation extra requires Python 3.8 or newer. Install a newer Python and rerun setup.sh --with-confirm.'
fi

if [[ "$OS_KIND" == "macos" ]]; then
    DEFAULT_APP_HOME="$HOME/Library/Application Support/xssion"
else
    DEFAULT_APP_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/xssion"
fi
APP_HOME="${XSSION_HOME:-$DEFAULT_APP_HOME}"
BIN_DIR="$HOME/.local/bin"
VENV_DIR="$APP_HOME/venv"
VENV_PYTHON="$VENV_DIR/bin/python"
VENV_COMMAND="$VENV_DIR/bin/xssion"

say "Using Python $PYTHON_VERSION ($PYTHON)"
say "Creating user environment at: $VENV_DIR"
mkdir -p "$APP_HOME"
if [[ ! -x "$VENV_PYTHON" ]]; then
    "$PYTHON" -m venv "$VENV_DIR" || die 'Could not create the XSSion virtual environment.'
fi

"$VENV_PYTHON" -m pip --version >/dev/null 2>&1 || \
    "$VENV_PYTHON" -m ensurepip --upgrade || die 'Could not bootstrap pip in the virtual environment.'
"$VENV_PYTHON" -m pip install --upgrade pip setuptools wheel

# Build from a disposable copy so pip/setuptools do not leave build artifacts in
# the user's checkout. Only runtime package files and packaging metadata are needed.
STAGING_DIR="$(mktemp -d "$APP_HOME/.setup-source.XXXXXX")"
cp "$ROOT_DIR/setup.py" "$ROOT_DIR/requirements.txt" "$ROOT_DIR/xssion.py" "$STAGING_DIR/"
cp -R "$ROOT_DIR/utils" "$STAGING_DIR/"

if [[ "$WITH_CONFIRM" -eq 1 ]]; then
    say 'Installing XSSion and optional Playwright confirmation dependencies.'
    "$VENV_PYTHON" -m pip install --upgrade "${STAGING_DIR}[confirm]"
else
    say 'Installing XSSion and its core dependencies.'
    "$VENV_PYTHON" -m pip install --upgrade "$STAGING_DIR"
fi

mkdir -p "$BIN_DIR"
LINK="$BIN_DIR/xssion"
if [[ -e "$LINK" || -L "$LINK" ]]; then
    EXISTING_TARGET="$(readlink "$LINK" 2>/dev/null || true)"
    if [[ "$EXISTING_TARGET" != "$VENV_COMMAND" ]]; then
        die "Refusing to overwrite an existing command at $LINK. Remove or move it, then rerun setup.sh."
    fi
else
    ln -s "$VENV_COMMAND" "$LINK"
fi

PATH_CHANGED=0
case ":${PATH:-}:" in
    *":$BIN_DIR:"*) ;;
    *)
        PATH_CHANGED=1
        SHELL_NAME="${SHELL:-bash}"
        SHELL_NAME="${SHELL_NAME##*/}"
        case "$SHELL_NAME" in
            zsh) RC_FILE="$HOME/.zshrc" ;;
            bash)
                if [[ "$OS_KIND" == "macos" ]]; then
                    RC_FILE="$HOME/.bash_profile"
                else
                    RC_FILE="$HOME/.bashrc"
                fi
                ;;
            fish) RC_FILE="$HOME/.config/fish/config.fish" ;;
            *) RC_FILE="$HOME/.profile" ;;
        esac
        MARKER="# XSSion setup adds the user command directory"
        if [[ ! -f "$RC_FILE" ]] || ! grep -Fq "$MARKER" "$RC_FILE"; then
            mkdir -p "$(dirname "$RC_FILE")"
            {
                printf '\n%s\n' "$MARKER"
                if [[ "$SHELL_NAME" == "fish" ]]; then
                    cat <<'EOF'
if not contains -- "$HOME/.local/bin" $PATH
    set -gx PATH "$HOME/.local/bin" $PATH
end
EOF
                else
                    cat <<'EOF'
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) export PATH="$HOME/.local/bin:$PATH" ;;
esac
EOF
                fi
            } >> "$RC_FILE"
            say "Added ~/.local/bin to PATH in $RC_FILE"
        fi
        PATH="$BIN_DIR:${PATH:-}"
        export PATH
        ;;
esac

if [[ "$WITH_CONFIRM" -eq 1 ]]; then
    if [[ "$OS_KIND" == "linux" ]]; then
        say 'Installing Linux libraries needed by Playwright Chromium (may request sudo).'
        "$VENV_PYTHON" -m playwright install-deps chromium
    fi
    say 'Installing Playwright Chromium.'
    "$VENV_PYTHON" -m playwright install chromium
fi

[[ -x "$VENV_COMMAND" ]] || die 'The xssion entry point was not created by pip.'
INSTALLED_VERSION="$("$VENV_COMMAND" --version 2>/dev/null | awk '{print $2}')"
[[ -n "$INSTALLED_VERSION" ]] || die 'The installed xssion command did not respond to --version.'

ok "OS detected: $OS_LABEL"
ok "Python: $PYTHON_VERSION"
ok "Dependencies installed in: $VENV_DIR"
ok "Global user command: $LINK (XSSion $INSTALLED_VERSION)"
if [[ "$PATH_CHANGED" -eq 1 ]]; then
    say 'Open a new terminal (or source your shell config) before using `xssion` by name.'
fi
say 'Try: xssion --help'
