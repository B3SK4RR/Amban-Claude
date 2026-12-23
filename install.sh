#!/bin/sh
# Builds and installs beskar plus every tool it drives, newest versions.
# Run it again any time to update the lot. Asks for sudo once, up front.
set -e

OFFICIAL_REMOTE="https://github.com/B3SK4RR/amban2.git"
BIN_DIR=/usr/local/bin
BIN="$BIN_DIR/beskar"
CONFIG_DIR="$HOME/.config/beskar"

BUILD_APT="build-essential git curl ca-certificates"
# Every catalog tool whose first route is apt (a test checks this list), plus what the other routes need.
TOOLS_APT="golang-go pipx tmux bubblewrap
  rustscan naabu nmap exploitdb gowitness feroxbuster ffuf nuclei dnsx subfinder curl bind9-dnsutils whois netexec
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
  # the parts of a full run that belong to you, not to root
  _build) MODE=mybuild ;;
  _record) MODE=myrecord ;;
  -h|--help) usage; exit 0 ;;
  *) echo "install.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
esac

cd "$(dirname "$0")"
SCRIPT="$(pwd -P)/$(basename "$0")"

have() { command -v "$1" >/dev/null 2>&1; }
die() { echo "error: $*" >&2; exit 1; }

# A full run gets root here and keeps it, so nothing asks again halfway.
if [ "$MODE" = full ] && [ "$(id -u)" != 0 ]; then
  have sudo || die "needs root for packages and $BIN_DIR, and sudo isn't installed"
  echo "  sudo, once: for packages and $BIN_DIR"
  set -- sh "$SCRIPT" "$@"
  # sudo drops these
  for v in PATH CARGO_HOME RUSTUP_HOME CARGO_TARGET_DIR BESKAR_HOME BESKAR_UPDATE_REMOTE BESKAR_UPDATE_BRANCH \
    BESKAR_INSTALL_AS_ROOT http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy; do
    eval "x=\${$v-}"
    [ -z "$x" ] || set -- "$v=$x" "$@"
  done
  exec sudo env "$@"
fi

# Root packages and installs. Git, cargo and the config belong to the user behind sudo.
ME=""
if [ "$(id -u)" = 0 ] && [ "${SUDO_UID:-0}" != 0 ] && [ -z "${BESKAR_INSTALL_AS_ROOT:-}" ]; then
  ME="$SUDO_UID"
  MY_NAME="$(getent passwd "$ME" | cut -d: -f1)"
  MY_HOME="$(getent passwd "$ME" | cut -d: -f6)"
  { [ -n "$MY_NAME" ] && [ -d "$MY_HOME" ]; } || die "user $ME has no home directory"
fi
as_me() {
  [ -n "$ME" ] || { "$@"; return; }
  setpriv --reuid "$ME" --regid "${SUDO_GID:-$ME}" --init-groups \
    env -u SUDO_UID -u SUDO_GID -u SUDO_USER -u SUDO_COMMAND HOME="$MY_HOME" USER="$MY_NAME" LOGNAME="$MY_NAME" "$@"
}
if [ -n "$ME" ] && [ "$MODE" != full ]; then
  as_me sh "$SCRIPT" "$@"
  exit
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
  SUDO="sudo"
}

# --- packages -----------------------------------------------------------------

# apt_newest LABEL pkg...: install or upgrade the ones this distro has. beskar gets the rest another way.
apt_newest() {
  label="$1"; shift
  pkgs=""
  for p in "$@"; do
    if apt-cache policy "$p" 2>/dev/null | grep -q 'Candidate: [^(]'; then pkgs="$pkgs $p"; fi
  done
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
    browser=chromium   # for gowitness
    for b in chromium chromium-browser google-chrome google-chrome-stable; do if have "$b"; then browser=""; fi; done
    # shellcheck disable=SC2086
    apt_newest "recon tools (big download the first time)" $TOOLS_APT $browser || echo "  carrying on without the ones that failed"
  fi
  # as root it still runs everything but apt as you
  env HOME="${MY_HOME:-$HOME}" "$BIN" doctor --heal --yes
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
  mybuild)
    rust
    build
    ;;
  myrecord)
    record rotate
    ;;
  full)
    build_packages
    as_me sh "$SCRIPT" _build
    KEPT_PREV=0
    if [ -f "$BIN" ]; then KEPT_PREV=1; fi
    step "installing $BIN" install_binary
    as_me env KEPT_PREV="$KEPT_PREV" sh "$SCRIPT" _record
    ok=1
    if [ "$TOOLS" = 1 ]; then tools || ok=0; fi
    echo
    if [ "$ok" = 1 ]; then
      echo "  ${GREEN}done.${OFF} try it: beskar <ip>"
    else
      echo "  ${RED}beskar works, but not every tool made it${OFF} (list above). lanes that need one are skipped."
      echo "  try again: beskar doctor --heal      what went wrong: beskar doctor --log"
    fi
    case ":$PATH:" in *":$BIN_DIR:"*) ;; *) echo "  $BIN_DIR isn't on your PATH, so add it first" ;; esac
    ;;
esac
