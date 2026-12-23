#!/usr/bin/env bash
# Run on the original key holder's machine. Requires an interactive SSH login
# with administrative access to the standard /var/lib/arbor installation.
set -euo pipefail
umask 077

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 user@host PRIMARY_FINGERPRINT [protected-backup.pgp]" >&2
  exit 2
fi
host=$1
fingerprint=$2
remote_home=${ARBOR_REMOTE_HOME:-/var/lib/arbor}
[[ "$host" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@-]*$ ]] || { echo "Use an SSH hostname or configured alias" >&2; exit 2; }
[[ "$fingerprint" =~ ^([a-fA-F0-9]{40}|[a-fA-F0-9]{64})$ ]] || { echo "Expected a full v4 or v6 primary fingerprint" >&2; exit 2; }
[[ "$remote_home" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo "Use a simple absolute signer directory" >&2; exit 2; }
[[ -t 0 ]] || { echo "Run in an interactive terminal to enter the primary passphrase" >&2; exit 2; }
ssh_opts=(-o StrictHostKeyChecking=yes -o ForwardAgent=no -o ClearAllForwardings=yes)
client=${ARBOR_BIN:-arbor}
if [[ -z ${ARBOR_BIN:-} ]] && ! command -v arbor >/dev/null; then
  client="$(cd "$(dirname "$0")"/.. && pwd)/target/release/arbor"
fi
"$client" --version
work=$(mktemp -d "${TMPDIR:-/tmp}/arbor-import.XXXXXXXX")
remote=''
cleanup() {
  if [[ $remote =~ ^/run/arbor-import\.[a-zA-Z0-9]{12}$ ]]; then
    ssh "${ssh_opts[@]}" -n -o BatchMode=yes "$host" "rm -f -- '$remote'" || echo "Check for remaining encrypted bundle at $host:$remote" >&2
  fi
  rm -f -- "$work/primary.pgp"
  rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [[ $# -eq 3 ]]; then
  "$client" prepare-primary --primary "$fingerprint" --file "$3" --out "$work/primary.pgp"
else
  export GPG_TTY
  GPG_TTY=$(tty)
  gpg --export-secret-keys "$fingerprint" |
    "$client" prepare-primary --primary "$fingerprint" --file /dev/stdin --out "$work/primary.pgp"
fi
# Transfer exactly one encrypted primary with public subkeys over SSH.
# The remote host provisions a private temporary file under /run (tmpfs).
remote=$(ssh "${ssh_opts[@]}" -n "$host" 'umask 077; mktemp /run/arbor-import.XXXXXXXXXXXX')
[[ $remote =~ ^/run/arbor-import\.[a-zA-Z0-9]{12}$ ]] || { echo "Unexpected remote temporary path" >&2; exit 1; }
ssh "${ssh_opts[@]}" -T "$host" "cat >'$remote'" <"$work/primary.pgp"
ssh "${ssh_opts[@]}" -t "$host" "trap 'rm -f -- $remote' EXIT; /usr/local/bin/arbord --home '$remote_home' import --primary $fingerprint --file $remote"
remote=''
echo "Imported and locked. Use arbord unlock on the signer when ready to issue keys."
