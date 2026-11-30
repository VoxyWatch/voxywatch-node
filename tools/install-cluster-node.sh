#!/usr/bin/env bash
# Fresh, signed, file-only install of a VoxyWatch Node. SQL and activation are
# separate so this cannot take over a Portal or an existing PostgreSQL cluster.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077

usage() {
  printf '%s\n' 'Usage: install-cluster-node.sh --fresh-local LOCAL_DIR VERSION ARCH SOURCE_COMMIT ARCHIVE_SHA256 SIG_SHA256'
  printf '%s\n' 'Installs files only; does not start Node/HEP, configure PostgreSQL, or install Portal.'
}
die() { printf 'Node installation refused: %s\n' "$1" >&2; exit 1; }
if [ "${1:-}" = '--help' ] && [ "$#" -eq 1 ]; then usage; exit 0; fi
[ "$#" -eq 7 ] && [ "$1" = --fresh-local ] || { usage >&2; exit 2; }
shift
[ "$EUID" -eq 0 ] || die ROOT_REQUIRED
[ -d /run/systemd/system ] && [ -d /etc/systemd/system ] || die SYSTEMD_REQUIRED
here=$(dirname -- "$(realpath -e "${BASH_SOURCE[0]}")")
case "$(uname -m):$3" in x86_64:x64|aarch64:arm64) ;; *) die NATIVE_ARCHITECTURE_REQUIRED ;; esac

install_path=/opt/voxywatch-node
unit_path=/etc/systemd/system
service=voxywatch-node.service
hep_service=voxywatch-node-hep.service

# Take no ownership over other install paths or manual systemd units, even
# if they are disabled. Fresh-only is not an upgrade or cleanup command.
check_fresh() {
  for path in "$install_path" /opt/voxywatch /etc/voxywatch-node /var/lib/voxywatch /var/lib/voxywatch-cluster-config \
    "$unit_path/$service" "$unit_path/$hep_service"; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || die "EXISTING_INSTALL:$path"
  done
  for name in voxywatch.service "$service" "$hep_service" voxywatch-sniffer.service; do
    state=$(systemctl show "$name" --property=LoadState --value 2>/dev/null) || die SYSTEMD_QUERY_FAILED
    [ "$state" = not-found ] || die "EXISTING_UNIT:$name"
  done
}
check_fresh

# mkdir is atomic and this run is the only owner of the lock. A stale lock is
# not removed automatically; it may identify a partial install.
lock=/run/voxywatch-node-install.lock
mkdir -m 0700 "$lock" 2>/dev/null || die BUSY_OR_RECOVERY_REQUIRED
stage=
incoming=
finish() {
  [ -z "$stage" ] || find "$stage" -depth -delete
  [ -z "$incoming" ] || find "$incoming" -depth -delete
  rmdir "$lock"
}
trap finish EXIT
stage=$(mktemp -d /var/tmp/voxywatch-node-stage.XXXXXX)
bash "$here/verify-cluster-node-release.sh" "$@" "$stage"
version=$2
[ "$(env -i PATH=/usr/bin:/bin timeout 5 "$stage/voxywatch-node" --version 2>/dev/null)" = "$version" ] \
  || die BAKED_VERSION_MISMATCH
check_fresh

incoming=$(mktemp -d /opt/.voxywatch-node-stage.XXXXXX)
cp -a -- "$stage/." "$incoming/"
chown -R root:root "$incoming"
chmod 0755 "$incoming"
find "$incoming/db" -type d -exec chmod 0755 '{}' +
publish_new() {
  # Never clobber an existing inode, even if it appears during this run.
  mv -T --no-clobber -- "$1" "$2" || die RECOVERY_REQUIRED
  [ ! -e "$1" ] || die RECOVERY_REQUIRED
}
publish_new "$incoming" "$install_path"
incoming=
for name in "$service" "$hep_service"; do
  # Stage the final inode beside the unit for an exclusive rename.
  unit_stage=$(mktemp "$unit_path/.$name.XXXXXX")
  install -o root -g root -m 0644 "$install_path/$name" "$unit_stage"
  publish_new "$unit_stage" "$unit_path/$name"
done
systemctl daemon-reload || die RECOVERY_REQUIRED
for name in "$service" "$hep_service"; do
  enabled=$(systemctl is-enabled "$name" 2>/dev/null || true)
  active=$(systemctl is-active "$name" 2>/dev/null || true)
  [ "$enabled" = disabled ] && [ "$active" = inactive ] || die RECOVERY_REQUIRED
done
printf '%s\n' 'INSTALLED_NOT_CONFIGURED: Node and HEP installed, both disabled and inactive. No SQL or Portal changes.'
