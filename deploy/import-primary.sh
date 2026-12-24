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
[[ -t 0 ]] || { echo "Run in an interactive terminal to enter local passphrases" >&2; exit 2; }
client=${ARBOR_BIN:-arbor}
if [[ -z ${ARBOR_BIN:-} ]] && ! command -v arbor >/dev/null; then
  client="$(cd "$(dirname "$0")"/.. && pwd)/target/release/arbor"
fi
"$client" --version
# Older clients sent the original OpenPGP passphrase on first import.
if [[ $("$client" admin import --help) != *--signer-pass-file* ]]; then
  echo "Upgrade arbor to 0.4.0 or later before importing keys" >&2
  exit 2
fi
args=(admin --ssh "$host" --server-home "$remote_home" import --primary "$fingerprint")
if [[ $# -eq 3 ]]; then
  args+=(--file "$3")
else
  args+=(--from-gpg)
fi
exec "$client" "${args[@]}"
