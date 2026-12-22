#!/bin/sh
# Builds and installs beskar plus every tool it drives, newest versions.
# Run it again any time to update the lot.
set -e

OFFICIAL_REMOTE="https://github.com/B3SK4RR/amban2.git"
BIN_DIR=/usr/local/bin
BIN="$BIN_DIR/beskar"
CONFIG_DIR="$HOME/.config/beskar"

BUILD_APT="build-essential git curl ca-certificates"
# Every catalog tool whose first route is apt (a test checks this list), plus what the other routes need.
TOOLS_APT="golang-go pipx tmux bubblewrap
  naabu nmap exploitdb gowitness feroxbuster ffuf nuclei dnsx subfinder curl bind9-dnsutils whois netexec
  smbclient enum4linux-ng ldap-utils snmp rsync wget redis-tools trufflehog seclists"

usage() {
  cat <<'USAGE'
usage: ./install.sh [--no-tools | --build-only | --record-only]
  (none)          build, install, then install or update every tool
  --no-tools      just beskar
  --build-only    compile, install nothing ('beskar update' uses this)
  --record-only   you moved the clone: tell 'beskar update' where it is
env: BESKAR_UPDATE_REMOTE, BESKAR_UPDATE_BRANCH   where updates come from
     BESKAR_INSTALL_AS_ROOT=1                     build as root, for boxes where root is the user
USAGE
}

MODE=full
TOOLS=1
[ "$#" -le 1 ] || { usage >&2; exit 2; }
case "${1:-}" in
  "") ;;
  --no-tools) TOOLS=0 ;;
  --build-only) MODE=build ;;
  --record-only) MODE=record ;;
  -h|--help) usage; exit 0 ;;
  *) echo "install.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
esac

cd "$(dirname "$0")"
SCRIPT="$(pwd -P)/$(basename "$0")"

have() { command -v "$1" >/dev/null 2>&1; }
die() { echo "error: $*" >&2; exit 1; }

# Started with sudo: hand the run back to the user, so git and cargo never run as root.
if [ "$(id -u)" = 0 ] && [ "${SUDO_UID:-0}" != 0 ] && [ -z "${BESKAR_INSTALL_AS_ROOT:-}" ] && have sudo; then
  exec sudo -H -u "#$SUDO_UID" -- sh "$SCRIPT" "$@"
fi

if [ -t 1 ]; then
  TTY=1 GREEN=$(printf '\033[32m') RED=$(printf '\033[31m') DIM=$(printf '\033[2m') OFF=$(printf '\033[0m')
else
  TTY=0 GREEN="" RED="" DIM="" OFF=""
fi

# try LABEL cmd...: a spinner while it runs, its output only when it fails
try() {
  label="$1"; shift
  log="$(mktemp)"
  if [ "$TTY" = 1 ]; then
    set -m   # a process group of its own, so Ctrl-C can stop all of it
    "$@" >"$log" 2>&1 </dev/null &
    pid=$!
    set +m
    while kill -0 "$pid" 2>/dev/null; do
      for f in '⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏'; do
        printf '\r  %s%s%s %s ' "$DIM" "$f" "$OFF" "$label"
        sleep 0.08 2>/dev/null || sleep 1
      done
    done
    if wait "$pid"; then rc=0; else rc=$?; fi
    pid=""
    printf '\r\033[K'
  else
    echo "  .. $label"
    if "$@" >"$log" 2>&1 </dev/null; then rc=0; else rc=$?; fi
  fi
  if [ "$rc" = 0 ]; then
    echo "  ${GREEN}✓${OFF} $label"
  else
    echo "  ${RED}✗${OFF} $label"
    tail -n 40 "$log"
  fi
  rm -f "$log"
  return "$rc"
}
step() { try "$@" || exit 1; }

# Ctrl-C: a background step doesn't get it, so stop the step too and wait for it
stop() {
  trap '' INT TERM
  if [ -n "$pid" ]; then
    printf '\r\033[K  stopping: %s\n' "$label"
    # the group can hold your processes and root's
    kill -TERM -- "-$pid" 2>/dev/null || true
    sudo -n kill -TERM -- "-$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    n=0
    while [ "$n" -lt 100 ] && { kill -0 -- "-$pid" || sudo -n kill -0 -- "-$pid"; } 2>/dev/null; do sleep 0.1; n=$((n + 1)); done
  fi
  [ -z "$log" ] || rm -f "$log"
  exit 130
}
pid="" log="" label=""
trap stop INT TERM

SUDO=""
ensure_sudo() {
  [ "$(id -u)" != 0 ] && [ -z "$SUDO" ] || return 0
  have sudo || die "needs root for packages and $BIN_DIR, and sudo isn't installed"
  sudo -n true 2>/dev/null || sudo -v || die "no sudo, no install"
  # keep the ticket alive during a long build
  ( while kill -0 "$$" 2>/dev/null; do sudo -n true 2>/dev/null || true; sleep 5; done ) >/dev/null 2>&1 &
  trap 'kill '"$!"' 2>/dev/null || true' EXIT
  SUDO="sudo"
}

# --- packages -----------------------------------------------------------------

# apt_newest LABEL pkg...: install or upgrade the ones this distro has
apt_newest() {
  label="$1"; shift
  pkgs=""; none=""
  for p in "$@"; do
    if apt-cache policy "$p" 2>/dev/null | grep -q 'Candidate: [^(]'; then pkgs="$pkgs $p"; else none="$none $p"; fi
  done
  [ -z "$none" ] || echo "  ${DIM}- not in this distro's repos:$none${OFF}"
  # shellcheck disable=SC2086
  try "$label" $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y -q $pkgs
}

build_packages() {
  if [ "$MODE" = build ] && have cc && have git; then return 0; fi
  ensure_sudo
  if have apt-get; then
    # shellcheck disable=SC2086
    step "refreshing the package list" $SUDO apt-get update -q
    # shellcheck disable=SC2086
    apt_newest "build packages" $BUILD_APT || exit 1
  elif have dnf; then
    # shellcheck disable=SC2086
    step "build packages" $SUDO dnf install -y gcc make git curl ca-certificates golang pipx tmux bubblewrap
  elif have pacman; then
    # shellcheck disable=SC2086
    step "build packages" $SUDO pacman -S --needed --noconfirm base-devel git curl go python-pipx tmux bubblewrap
  else
    { have cc && have git && have curl; } || die "no apt, dnf or pacman here: install a C compiler, git and curl, then run this again"
  fi
}

# --- Rust: the newest stable, without touching your default toolchain ---------

rust_ok() {
  need="$(sed -n 's/^rust-version = "1\.\([0-9]*\).*/\1/p' Cargo.toml)"
  got="$(cargo --version 2>/dev/null | sed -n 's/^cargo 1\.\([0-9]*\).*/\1/p')"
  [ "${got:-0}" -ge "${need:-0}" ]
}

rust() {
  CARGO_BIN="${CARGO_HOME:-$HOME/.cargo}/bin"
  [ ! -x "$CARGO_BIN/cargo" ] || PATH="$CARGO_BIN:$PATH"
  if [ "$MODE" = build ] && rust_ok; then return 0; fi
  if ! have rustup; then
    if rust_ok; then echo "  ${GREEN}✓${OFF} $(cargo --version | cut -d' ' -f1,2)"; return 0; fi
    init="$(mktemp)"
    step "downloading rustup" curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o "$init"
    step "installing Rust" sh "$init" -y --no-modify-path --default-toolchain stable --profile minimal
    rm -f "$init"
    PATH="$CARGO_BIN:$PATH"
  else
    step "newest stable Rust" rustup toolchain install stable --profile minimal --no-self-update
    export RUSTUP_TOOLCHAIN=stable
  fi
  rust_ok || die "$(cargo --version 2>&1 | head -n 1) is too old for this build"
}

# --- beskar -------------------------------------------------------------------

BUILT="${CARGO_TARGET_DIR:-target}/release/beskar"

build() { step "building beskar (takes a few minutes)" cargo build --release --locked; }

# The old binary stays as beskar.prev for 'beskar update --rollback'. The new one is renamed into place.
# shellcheck disable=SC2086
install_binary() {
  $SUDO mkdir -p "$BIN_DIR" || return 1
  if [ -f "$BIN" ]; then
    $SUDO install -m 0755 "$BIN" "$BIN_DIR/.beskar.prev.new" || return 1
    $SUDO mv -f "$BIN_DIR/.beskar.prev.new" "$BIN.prev" || return 1
  fi
  $SUDO install -m 0755 "$BUILT" "$BIN_DIR/.beskar.new" || return 1
  $SUDO mv -f "$BIN_DIR/.beskar.new" "$BIN"
}

# A TOML string takes anything but control characters.
toml() {
  case "$1" in *'
'*) die "a line break in the clone path, remote or branch" ;; esac
  [ -z "$(printf '%s' "$1" | LC_ALL=C tr -d '\t -~\200-\377')" ] || die "a control character in the clone path, remote or branch"
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

# record [rotate]: write install.toml. 'rotate' keeps the old one next to beskar.prev.
record() {
  if ! have git || ! git rev-parse --git-dir >/dev/null 2>&1; then
    echo "  not a git clone, so 'beskar update' won't work here"
    return 0
  fi
  checkout="$(toml "$(pwd -P)")" || exit 1
  remote="$(toml "${BESKAR_UPDATE_REMOTE:-$OFFICIAL_REMOTE}")" || exit 1
  branch="$(toml "${BESKAR_UPDATE_BRANCH:-$(git symbolic-ref --quiet --short HEAD 2>/dev/null || echo main)}")" || exit 1
  mkdir -p "$CONFIG_DIR"
  rec="$CONFIG_DIR/install.toml"
  if [ "${1:-}" = rotate ]; then
    rm -f "$CONFIG_DIR/install.prev.toml"
    if [ "$KEPT_PREV" = 1 ] && [ -f "$rec" ]; then cp -f "$rec" "$CONFIG_DIR/install.prev.toml"; fi
  fi
  {
    echo "# written by install.sh, read by 'beskar update'"
    printf 'checkout = "%s"\nremote = "%s"\nbranch = "%s"\n' "$checkout" "$remote" "$branch"
    printf 'installed_commit = "%s"\n' "$(git rev-parse HEAD)"
  } >"$rec.tmp.$$"
  mv -f "$rec.tmp.$$" "$rec"
}

# --- the tools beskar drives. A failure here never undoes the install. --------

tools() {
  if have apt-get; then
    # shellcheck disable=SC2086
    apt_newest "recon tools (big download the first time)" $TOOLS_APT || echo "  carrying on without the ones that failed"
  fi
  "$BIN" doctor --heal --yes || true
}

case "$MODE" in
  record)
    record
    echo "recorded in $CONFIG_DIR/install.toml"
    ;;
  build)
    build_packages
    rust
    build
    ;;
  full)
    ensure_sudo
    build_packages
    rust
    build
    KEPT_PREV=0
    if [ -f "$BIN" ]; then KEPT_PREV=1; fi
    step "installing $BIN" install_binary
    record rotate
    if [ "$TOOLS" = 1 ]; then tools; fi
    echo
    echo "  done. try it: beskar <ip>"
    case ":$PATH:" in *":$BIN_DIR:"*) ;; *) echo "  $BIN_DIR isn't on your PATH, so add it first" ;; esac
    ;;
esac
