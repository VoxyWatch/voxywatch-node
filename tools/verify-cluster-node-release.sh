#!/usr/bin/env bash
# Verify an exact, already downloaded Node archive into a private empty stage.
# This helper has no network, package-manager, SQL, systemd or deploy operation.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077

usage() {
  printf '%s\n' 'Usage: verify-cluster-node-release.sh LOCAL_DIR VERSION ARCH SOURCE_COMMIT ARCHIVE_SHA256 SIG_SHA256 EMPTY_STAGE'
}
die() { printf 'Node verification refused: %s\n' "$1" >&2; exit 1; }
if [ "${1:-}" = '--help' ] && [ "$#" -eq 1 ]; then usage; exit 0; fi
[ "$#" -eq 7 ] || { usage >&2; exit 2; }
local_dir=$1 version=$2 arch=$3 source_commit=$4 expected=$5 expected_signature=$6 destination=$7
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9]+([.-][a-z0-9]+)*)?$ && ${#version} -le 64 ]] || die VERSION
[[ "$arch" =~ ^(x64|arm64)$ && "$source_commit" =~ ^[0-9a-f]{40}$ ]] || die IDENTITY
[[ "$expected" =~ ^[0-9a-f]{64}$ && "$expected_signature" =~ ^[0-9a-f]{64}$ ]] || die PINS
[[ "$local_dir" = /* && "$destination" = /* ]] || die ABSOLUTE_PATHS
[ "$(realpath -e "$local_dir")" = "$local_dir" ] && [ -d "$local_dir" ] || die LOCAL_DIR
[ "$(realpath -e "$destination")" = "$destination" ] && [ -d "$destination" ] || die STAGE
[ "$(stat -c '%u:%a' "$destination")" = "$EUID:700" ] || die PRIVATE_STAGE

here=$(dirname -- "$(realpath -e "${BASH_SOURCE[0]}")")
anchor="$here/../packaging/node-standalone/voxywatch-release-key.asc"
implementation="$here/cluster-node-bundle.py"
anchor_sha=99296bb0282d5effbe3f7fdd237ee0c3901fabc8e55585bf9da66583a5d2ac0d
anchor_primary=80EDE2523760E622FB97BC154B21BBC5F21526E3
sha() { sha256sum -- "$1" | cut -d' ' -f1; }
[ "$(sha "$anchor")" = "$anchor_sha" ] || die TRUST_ANCHOR

# Copy candidate inputs to a newly-created directory before evaluating
# the pins; mutable download paths may not change what gets verified or read.
private=$(mktemp -d /var/tmp/voxywatch-node-verifier.XXXXXX)
trap 'find "$private" -depth -delete' EXIT
artifact="voxywatch-node-v$version-linux-$arch.tar.gz"
python3 -I "$implementation" snapshot --source "$local_dir" --destination "$private" \
  --version "$version" --arch "$arch" --source-commit "$source_commit" || die INPUT_SNAPSHOT
[ "$(sha "$private/$artifact")" = "$expected" ] || die ARCHIVE_HASH
[ "$(sha "$private/$artifact.asc")" = "$expected_signature" ] || die SIGNATURE_HASH
# The armor has already passed its exact pinned SHA. Decode it into the
# binary public keyring format directly; a fresh Debian image only needs gpgv.
python3 -I - "$anchor" > "$private/trust.gpg" <<'PY' || die KEYRING
import base64
from pathlib import Path
import sys
lines = Path(sys.argv[1]).read_bytes().splitlines()
if (lines[0] != b"-----BEGIN PGP PUBLIC KEY BLOCK-----" or lines[1] != b"" or
        not lines[-2].startswith(b"=") or lines[-1] != b"-----END PGP PUBLIC KEY BLOCK-----"):
    sys.exit(1)
sys.stdout.buffer.write(base64.b64decode(b"".join(lines[2:-2]), validate=True))
PY
gpgv --homedir "$private" --keyring "$private/trust.gpg" --status-fd 1 \
  "$private/$artifact.asc" "$private/$artifact" > "$private/gpg-status" 2>/dev/null || die GPG_SIGNATURE
awk -v key="$anchor_primary" '
  $1=="[GNUPG:]" && $2=="VALIDSIG" { count++; if ($3==key || $NF==key) matched++ }
  END { exit !(count==1 && matched==1) }
' "$private/gpg-status" || die GPG_SIGNER
python3 -I "$implementation" stage --archive "$private/$artifact" --destination "$destination" \
  --version "$version" --arch "$arch" --source-commit "$source_commit" || die INVENTORY
printf '%s\n' 'Node artifact: signature, pins and inventory verified; nothing installed.'
