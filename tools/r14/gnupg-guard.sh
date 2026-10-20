#!/usr/bin/env bash
# R14-only guard: refuse GnuPG unless all state is rooted in the task-owned private home.
set -euo pipefail

readonly ROOT=/root/wsnet-r14-isolated-20261015
readonly PRIVATE_HOME="$ROOT/tools/gnupg"
readonly CALL_LOG="$PRIVATE_HOME/calls.raw.log"

fail() { printf 'R14_GNUPG_GUARD_DENY: %s\n' "$*" >&2; exit 125; }

[[ $# -ge 1 ]] || fail 'usage: gnupg-guard.sh gpg|gpgv <arguments...>'
kind=$1
shift
case "$kind" in
  gpg) binary=/usr/bin/gpg ;;
  gpgv) binary=/usr/bin/gpgv ;;
  *) fail 'only gpg or gpgv is permitted; gpgconf and all other tools are forbidden' ;;
esac

[[ "${HOME-}" == "$PRIVATE_HOME" ]] || fail 'HOME must equal the canonical private home'
[[ "${GNUPGHOME-}" == "$PRIVATE_HOME" ]] || fail 'GNUPGHOME must equal the canonical private home'
[[ -d "$PRIVATE_HOME" && ! -L "$PRIVATE_HOME" ]] || fail 'private home must exist and must not be a symlink'
[[ "$(realpath -e -- "$PRIVATE_HOME")" == "$PRIVATE_HOME" ]] || fail 'private home is not canonical'
[[ "$(stat -c '%u:%a' -- "$PRIVATE_HOME")" == '0:700' ]] || fail 'private home must be root-owned mode 0700'
[[ -x "$binary" && ! -L "$binary" ]] || fail 'expected system binary is absent, non-executable, or a symlink'
[[ "$(realpath -e -- "$binary")" == "$binary" ]] || fail 'binary path is not canonical'

if [[ -e "$CALL_LOG" || -L "$CALL_LOG" ]]; then
  [[ -f "$CALL_LOG" && ! -L "$CALL_LOG" ]] || fail 'call log must be a regular non-symlink file'
  [[ "$(stat -c '%u:%a' -- "$CALL_LOG")" == '0:600' ]] || fail 'call log must be root-owned mode 0600'
fi

homedir_seen=0
no_options_seen=0
no_autostart_seen=0
batch_seen=0
no_tty_seen=0
status_fd_seen=0
signed_input_seen=0
dearmor_seen=0
output_seen=0
keyring_seen=0
previous=''
for arg in "$@"; do
  if [[ "$previous" == --homedir ]]; then
    [[ "$arg" == "$PRIVATE_HOME" ]] || fail '--homedir must be followed by the exact private home'
    homedir_seen=1
  elif [[ "$previous" == --output ]]; then
    [[ "$arg" == "$PRIVATE_HOME/"* ]] || fail '--output must be located under the private GnuPG home'
    output_seen=1
  elif [[ "$previous" == --keyring ]]; then
    [[ "$arg" == "$PRIVATE_HOME/nginx-signing.gpg" ]] || fail '--keyring must be the verified official nginx keyring'
    keyring_seen=1
  elif [[ "$previous" == --status-fd ]]; then
    [[ "$arg" == 1 ]] || fail 'gpgv status output must use file descriptor 1'
    status_fd_seen=1
  fi
  case "$arg" in
    --homedir) previous=--homedir ;;
    --homedir="$PRIVATE_HOME") homedir_seen=1 ;;
    --homedir=*) fail '--homedir must name the exact private home' ;;
    --output) previous=--output ;;
    --output="$PRIVATE_HOME/"*) output_seen=1 ;;
    --keyring) previous=--keyring ;;
    --keyring="$PRIVATE_HOME/nginx-signing.gpg") keyring_seen=1 ;;
    --keyring=*) fail '--keyring must be the verified official nginx keyring' ;;
    --status-fd) previous=--status-fd ;;
    --status-fd=1) status_fd_seen=1 ;;
    --status-fd=*) fail 'gpgv status output must use file descriptor 1' ;;
    --options|--options=*) fail 'explicit alternate configuration files are forbidden' ;;
    --dearmor) dearmor_seen=1 ;;
    --verify) fail 'gpgv uses the signed-file operand and does not accept --verify' ;;
    --auto-key-retrieve|--keyserver|--keyserver=*|--keyserver-options|--keyserver-options=*|--recv-keys|--send-keys|--search-keys|--refresh-keys|--import|--import-options|--export|--export-ownertrust|--edit-key|--quick-*|--list-keys|--show-keys|--check-trustdb|--update-trustdb)
      fail "operation can alter/query trust state or use network retrieval and is forbidden: $arg" ;;
    --no-options)
      [[ "$kind" == gpg ]] || fail 'gpgv has no configuration files and does not support --no-options'
      no_options_seen=1 ;;
    --no-autostart) no_autostart_seen=1 ;;
    --batch)
      [[ "$kind" == gpg ]] || fail 'gpgv does not support --batch'
      batch_seen=1 ;;
    --no-tty)
      [[ "$kind" == gpg ]] || fail 'gpgv does not support --no-tty'
      no_tty_seen=1 ;;
    "$PRIVATE_HOME"|"$PRIVATE_HOME/nginx-signing.gpg"|1) : ;;
    "$ROOT/tools/nginx-official/jammy-InRelease") signed_input_seen=1 ;;
    --*) [[ "$kind" == gpg ]] || fail "unsupported gpgv option: $arg" ;;
    *) [[ "$kind" == gpg ]] || fail "unexpected gpgv argument: $arg" ;;
  esac
  if [[ "$previous" == --homedir && "$arg" != --homedir ]]; then previous='';
  elif [[ "$previous" == --output && "$arg" != --output ]]; then previous='';
  elif [[ "$previous" == --keyring && "$arg" != --keyring ]]; then previous='';
  elif [[ "$previous" == --status-fd && "$arg" != --status-fd ]]; then previous=''; fi
done
[[ "$previous" != --homedir && "$previous" != --output && "$previous" != --keyring && "$previous" != --status-fd ]] || fail 'option is missing its explicit private-path argument'
[[ $homedir_seen -eq 1 ]] || fail 'argv must include --homedir followed by the exact private home, or --homedir=<private home>'
if [[ "$kind" == gpg ]]; then
  [[ $batch_seen -eq 1 && $no_tty_seen -eq 1 ]] || fail 'gpg argv must include --batch and --no-tty'
  [[ $no_options_seen -eq 1 ]] || fail 'gpg argv must include --no-options'
  [[ $no_autostart_seen -eq 1 ]] || fail 'gpg argv must include --no-autostart to prevent agent autostart'
  [[ $dearmor_seen -eq 1 && $output_seen -eq 1 ]] || fail 'gpg is restricted to --dearmor with --output inside the private home'
else
  [[ $keyring_seen -eq 1 ]] || fail 'gpgv requires explicit verified nginx --keyring'
  [[ $status_fd_seen -eq 1 && $signed_input_seen -eq 1 ]] || fail 'gpgv requires --status-fd 1 and the pinned Jammy InRelease input'
fi

# Record actual non-secret argv and required per-process environment before execution.
{
  printf 'START kind=%s binary=%s HOME=%q GNUPGHOME=%q argv=' "$kind" "$binary" "$HOME" "$GNUPGHOME"
  printf ' %q' "$@"
  printf '\n'
} >>"$CALL_LOG"
chmod 0600 "$CALL_LOG"
set +e
"$binary" "$@"
rc=$?
set -e
printf 'EXIT kind=%s status=%s\n' "$kind" "$rc" >>"$CALL_LOG"
exit "$rc"
