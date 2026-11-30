#!/bin/bash
# Fresh SIP Node only. Never run against the Portal cluster. The root approval
# binds one running PG17 cluster and one already signature-verified payload.
# Each line is literal, in order, followed by a newline:
#   version=1
#   purpose=standalone-sip-node-fresh
#   system_identifier=<decimal pg_control_system().system_identifier>
#   socket_identity=<stat -c '%d:%i' /var/run/postgresql/.s.PGSQL.5433>
#   hba_sha256=<sha256sum of dedicated pg_hba.conf>
#   payload_sha256=<sha256sum of sha256sum output from payload dir: schema.sql migrate.sh migrations/*.sql (LC_ALL=C)>
#   timescaledb_version=<installed 2.x.y extension default, explicitly approved>
# Required HBA (no includes/maps): local postgres postgres peer; local
# voxywatch postgres peer; local voxywatch voxywatch peer. No TCP rules.

NODE_DB_PAYLOAD=/opt/voxywatch-node/db
NODE_DB_APPROVAL=/etc/voxywatch-node/db-preparation.approval
NODE_DB_DATA=/var/lib/postgresql/17/voxywatch-node
NODE_DB_HBA=/etc/postgresql/17/voxywatch-node/pg_hba.conf
NODE_DB_SOCKET=/var/run/postgresql
NODE_DB_PORT=5433
NODE_DB_PSQL=/usr/lib/postgresql/17/bin/psql

node_fail() { printf 'node_db status=%s phase=%s\n' "$1" "$2" >&2; }

node_root_path() {
  local path=$1 kind=$2 mode
  [[ ! -L $path && $(realpath -e -- "$path") == "$path" ]] || return 1
  [[ $(stat -c %u -- "$path") == 0 ]] || return 1
  mode=$(stat -c %a -- "$path") || return 1
  (( (8#$mode & 8#7022) == 0 )) || return 1
  if [[ $kind == dir ]]; then [[ -d $path ]];
  else [[ -f $path && -s $path && $(stat -c %h -- "$path") == 1 ]]; fi
}

node_payload() {
  local path file name digest hashes='' prev=0 version fence_present=0
  for path in /opt /opt/voxywatch-node "$NODE_DB_PAYLOAD" "$NODE_DB_PAYLOAD/migrations"; do
    node_root_path "$path" dir || return 1
  done
  node_root_path "$NODE_DB_PAYLOAD/schema.sql" file && node_root_path "$NODE_DB_PAYLOAD/migrate.sh" file || return 1
  local files=("$NODE_DB_PAYLOAD"/migrations/*) dotfiles=("$NODE_DB_PAYLOAD"/migrations/.[!.]* "$NODE_DB_PAYLOAD"/migrations/..?*)
  [[ ${#dotfiles[@]} == 0 && ${#files[@]} -gt 0 && ${#files[@]} -le 256 ]] || return 1
  for file in "${files[@]}"; do
    node_root_path "$file" file || return 1
    name=${file##*/}
    [[ $name =~ ^([0-9]{4})_[a-z0-9_]+\.sql$ ]] || return 1
    version=$((10#${BASH_REMATCH[1]}))
    (( version > prev )) || return 1
    prev=$version
    [[ $name != 0011_packet_commit_fence.sql ]] || fence_present=1
    read -r digest _ < <(sha256sum -- "$file") || return 1
    name=${name#*_}; name=${name%.sql}
    hashes+="($version,'$name','$digest'),"
  done
  [[ $fence_present == 1 ]] || return 1
  migration_version=$prev
  migration_values=${hashes%,}
  # Hash names and bytes with relative paths so approval is portable to the
  # fixed install prefix. This is binding, not an alternative signature check.
  digest=$(cd "$NODE_DB_PAYLOAD" && sha256sum -- schema.sql migrate.sh migrations/*.sql | sha256sum) || return 1
  [[ ${digest%% *} == "$approved_payload" ]]
}

node_approval() {
  local lines=()
  node_root_path /etc/voxywatch-node dir && node_root_path "$NODE_DB_APPROVAL" file || return 1
  [[ $(stat -c %a -- "$NODE_DB_APPROVAL") == 600 && $(stat -c %s -- "$NODE_DB_APPROVAL") -le 400 ]] || return 1
  mapfile -t lines < "$NODE_DB_APPROVAL"
  [[ ${#lines[@]} == 7 && ${lines[0]} == version=1 && ${lines[1]} == purpose=standalone-sip-node-fresh &&
    ${lines[2]} =~ ^system_identifier=([1-9][0-9]{17,19})$ ]] || return 1
  approved_system=${BASH_REMATCH[1]}
  [[ ${lines[3]} =~ ^socket_identity=([0-9]+:[0-9]+)$ ]] || return 1
  approved_socket=${BASH_REMATCH[1]}
  [[ ${lines[4]} =~ ^hba_sha256=([a-f0-9]{64})$ ]] || return 1
  approved_hba=${BASH_REMATCH[1]}
  [[ ${lines[5]} =~ ^payload_sha256=([a-f0-9]{64})$ ]] || return 1
  approved_payload=${BASH_REMATCH[1]}
  [[ ${lines[6]} =~ ^timescaledb_version=(2\.[0-9]{1,3}\.[0-9]{1,3})$ ]] || return 1
  approved_timescale=${BASH_REMATCH[1]}
  # mapfile discards newlines; compare exact bytes also rejects NULs/CRLF.
  printf '%s\n' "${lines[@]}" | cmp -s -- - "$NODE_DB_APPROVAL"
}

node_socket() {
  local endpoint=$NODE_DB_SOCKET/.s.PGSQL.$NODE_DB_PORT digest listening hba_uid hba_mode hba_links declared_pid
  local lock=()
  [[ $(realpath -e -- "$NODE_DB_SOCKET") == /run/postgresql && -S $endpoint && ! -L $endpoint &&
    $(stat -c '%u:%d:%i' -- "$endpoint") == "$pg_uid:$approved_socket" ]] || return 1
  # Reject an unrelated/Portal socket before even attempting authentication.
  [[ -f $endpoint.lock && ! -L $endpoint.lock && $(stat -c %u -- "$endpoint.lock") == "$pg_uid" &&
    $(stat -c %s -- "$endpoint.lock") -le 2048 && -f $NODE_DB_DATA/postmaster.pid && ! -L $NODE_DB_DATA/postmaster.pid &&
    $(stat -c %u -- "$NODE_DB_DATA/postmaster.pid") == "$pg_uid" ]] || return 1
  mapfile -tn 4 lock < "$endpoint.lock" || return 1
  read -r declared_pid < "$NODE_DB_DATA/postmaster.pid" || return 1
  [[ ${#lock[@]} == 4 && ${lock[0]} =~ ^[1-9][0-9]{0,9}$ && ${lock[0]} == "$declared_pid" &&
    ${lock[1]} == "$NODE_DB_DATA" && ${lock[3]} == "$NODE_DB_PORT" &&
    $(stat -c %u -- "/proc/$declared_pid") == "$pg_uid" &&
    $(readlink -- "/proc/$declared_pid/exe") == /usr/lib/postgresql/17/bin/postgres ]] || return 1
  [[ $(realpath -e -- "$NODE_DB_HBA") == "$NODE_DB_HBA" && -f $NODE_DB_HBA ]] || return 1
  read -r hba_uid hba_mode hba_links < <(stat -c '%u %a %h' -- "$NODE_DB_HBA") || return 1
  [[ ( $hba_uid == 0 || $hba_uid == "$pg_uid" ) && $hba_links == 1 ]] && (( (8#$hba_mode & 8#7022) == 0 )) || return 1
  read -r digest _ < <(sha256sum -- "$NODE_DB_HBA") || return 1
  [[ $digest == "$approved_hba" ]] || return 1
  listening=$(/usr/bin/ss -H -ltn "sport = :$NODE_DB_PORT") || return 1
  [[ -z $listening ]]
}

node_prepare_host() {
  local portal
  for portal in /opt/voxywatch/voxywatch-portal /etc/systemd/system/voxywatch.service \
    /run/systemd/system/voxywatch.service /run/systemd/transient/voxywatch.service \
    /usr/local/lib/systemd/system/voxywatch.service /usr/lib/systemd/system/voxywatch.service /lib/systemd/system/voxywatch.service; do
    [[ ! -e $portal && ! -L $portal ]] || return 1
  done
  node_uid=$(id -u voxywatch) && node_gid=$(id -g voxywatch) &&
    pg_uid=$(id -u postgres) && pg_gid=$(id -g postgres) || return 1
  [[ $node_uid != 0 && $node_gid != 0 && $pg_uid != 0 && $pg_gid != 0 && $node_uid != "$pg_uid" ]] || return 1
  [[ -x $NODE_DB_PSQL && -x /usr/bin/setpriv && -x /usr/bin/ss && -x /usr/bin/timeout &&
    $(realpath -e -- "$NODE_DB_DATA") == "$NODE_DB_DATA" && -d $NODE_DB_DATA ]] || return 1
  node_approval && node_payload && node_socket &&
    node_as "$node_uid" "$node_gid" 5s /bin/bash --noprofile --norc -c \
    'for file; do [[ -r $file ]] || exit 1; done' -- "$NODE_DB_PAYLOAD/migrate.sh" "$NODE_DB_PAYLOAD"/migrations/*.sql
}

node_as() {
  local uid=$1 gid=$2 duration=$3; shift 3
  /usr/bin/timeout --kill-after=5s "$duration" /usr/bin/setpriv --reuid="$uid" --regid="$gid" \
    --clear-groups --no-new-privs -- /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C PGCONNECT_TIMEOUT=5 \
    PGOPTIONS='-c lock_timeout=5000 -c statement_timeout=120000 -c idle_in_transaction_session_timeout=10000' "$@"
}

node_psql_args() {
  psql_args=(-X -w -qAt -v ON_ERROR_STOP=1 -h "$NODE_DB_SOCKET" -p "$NODE_DB_PORT")
}

node_gate() {
  local apply=$1 result
  node_socket || return 1
  node_psql_args
  result=$(node_as "$pg_uid" "$pg_gid" 40s "$NODE_DB_PSQL" "${psql_args[@]}" -U postgres -d postgres \
    -v apply="$apply" -v sys="$approved_system" -v datadir="$NODE_DB_DATA" -v hba="$NODE_DB_HBA" \
    -v start="${approved_postmaster:-}" -v timescale="$approved_timescale" -f - 2>/dev/null <<'SQL'
\if :apply
SELECT pg_catalog.pg_try_advisory_lock(185332019,1) AS locked \gset
\if :locked
\else
\quit
\endif
\endif
SELECT session_user='postgres' AND current_user='postgres' AND current_database()='postgres'
  AND inet_client_addr() IS NULL AND inet_server_addr() IS NULL AND NOT pg_is_in_recovery()
  AND current_setting('server_version_num')::int BETWEEN 170000 AND 179999
  AND current_setting('data_directory')=:'datadir' AND current_setting('hba_file')=:'hba'
  AND (:'start'='' OR extract(epoch FROM pg_postmaster_start_time())::text=:'start')
  AND current_setting('port')='5433' AND current_setting('listen_addresses')=''
  AND current_setting('unix_socket_directories') IN ('/var/run/postgresql','/run/postgresql')
  AND NOT EXISTS(SELECT 1 FROM pg_settings WHERE pending_restart)
  AND 'timescaledb'=ANY(regexp_split_to_array(current_setting('shared_preload_libraries'), '\s*,\s*'))
  AND (SELECT system_identifier::text=:'sys' FROM pg_control_system())
  AND EXISTS(SELECT 1 FROM pg_available_extensions WHERE name='timescaledb' AND default_version=:'timescale')
  AND (pg_stat_file(:'hba')).modification<=pg_conf_load_time()
  AND (SELECT count(*)=3 AND bool_and(error IS NULL AND file_name=:'hba' AND type='local' AND auth_method='peer' AND coalesce(cardinality(options),0)=0)
       AND count(*) FILTER (WHERE database=ARRAY['postgres'] AND user_name=ARRAY['postgres'])=1
       AND count(*) FILTER (WHERE database=ARRAY['voxywatch'] AND user_name=ARRAY['postgres'])=1
       AND count(*) FILTER (WHERE database=ARRAY['voxywatch'] AND user_name=ARRAY['voxywatch'])=1 FROM pg_hba_file_rules)
  AND (SELECT count(*)=3 AND bool_and(datname IN ('postgres','template0','template1')) FROM pg_database)
  AND NOT EXISTS(SELECT 1 FROM pg_roles WHERE oid>=16384 OR rolname='voxywatch')
  AND NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','pg_toast','public','information_schema'))
  AND NOT EXISTS(SELECT 1 FROM pg_class WHERE relnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND backend_type='client backend')
  AND NOT EXISTS(SELECT 1 FROM pg_extension WHERE extname<>'plpgsql') AS fresh \gset
\if :fresh
\else
\quit
\endif
\if :apply
CREATE ROLE voxywatch LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE voxywatch OWNER voxywatch TEMPLATE template0;
\endif
SELECT extract(epoch FROM pg_postmaster_start_time())::text;
SQL
  ) || return 1
  [[ $result =~ ^[0-9]+\.[0-9]{6}$ ]] && node_socket || return 1
  approved_postmaster=$result
}

node_deny_peer_mismatch() {
  local os_uid=$1 os_gid=$2 sql_role=$3 db=$4 outcome=0
  node_socket || return 1
  node_psql_args
  node_as "$os_uid" "$os_gid" 10s "$NODE_DB_PSQL" "${psql_args[@]}" -U "$sql_role" -d "$db" \
    -c 'SELECT 1' >/dev/null 2>&1 || outcome=$?
  # psql uses 2 for connection failure; do not accept command or timeout
  # failure. The positive probe in the adjacent phase proves reachability.
  [[ $outcome == 2 ]] && node_socket
}

node_extension() {
  local result
  node_socket || return 1
  node_psql_args
  result=$(node_as "$pg_uid" "$pg_gid" 135s "$NODE_DB_PSQL" "${psql_args[@]}" -U postgres -d voxywatch \
    -v sys="$approved_system" -v start="$approved_postmaster" -v datadir="$NODE_DB_DATA" -v timescale="$approved_timescale" -f - 2>/dev/null <<'SQL'
BEGIN;
SELECT session_user='postgres' AND current_user='postgres' AND current_database()='voxywatch'
  AND inet_client_addr() IS NULL AND inet_server_addr() IS NULL AND NOT pg_is_in_recovery()
  AND current_setting('data_directory')=:'datadir' AND current_setting('listen_addresses')=''
  AND extract(epoch FROM pg_postmaster_start_time())::text=:'start'
  AND (SELECT system_identifier::text=:'sys' FROM pg_control_system())
  AND (SELECT pg_get_userbyid(datdba)='voxywatch' FROM pg_database WHERE datname=current_database())
  AND (SELECT rolcanlogin AND rolpassword IS NULL AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
       FROM pg_authid WHERE rolname='voxywatch')
  AND EXISTS(SELECT 1 FROM pg_available_extensions WHERE name='timescaledb' AND default_version=:'timescale')
  AND NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','pg_toast','public','information_schema'))
  AND NOT EXISTS(SELECT 1 FROM pg_class WHERE relnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_extension WHERE extname<>'plpgsql')
  AND NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend') AS fresh \gset
\if :fresh
CREATE EXTENSION timescaledb VERSION :'timescale';
COMMIT;
\echo extension-confirmed
\else
ROLLBACK;
\endif
SQL
  ) || return 1
  [[ $result == extension-confirmed ]] && node_socket
}

# Fixed identity before application SQL (the service role cannot inspect
# pg_control_system). The same psql session gates and applies the baseline.
node_peer_gate_sql() {
  cat <<'SQL'
SELECT session_user='voxywatch' AND current_user='voxywatch' AND current_database()='voxywatch'
 AND inet_client_addr() IS NULL AND inet_server_addr() IS NULL AND NOT pg_is_in_recovery()
 AND current_setting('port')='5433' AND current_setting('listen_addresses')=''
 AND extract(epoch FROM pg_postmaster_start_time())::text=:'start'
 AND (SELECT pg_get_userbyid(datdba)='voxywatch' FROM pg_database WHERE datname=current_database())
 AND (SELECT count(*)=1 FROM pg_extension WHERE extname='timescaledb' AND extversion=:'timescale' AND pg_get_userbyid(extowner)='postgres')
 AND NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend') AS peer_ready \gset
\if :peer_ready
\else
\quit
\endif
SQL
}

node_baseline() {
  local result
  node_socket && node_payload || return 1
  node_psql_args
  result=$({
    node_peer_gate_sql
    cat <<'SQL'
-- The signed baseline has a legacy no-op DROP; refuse any application
-- relation, including that old view, before allowing the file to run.
SELECT NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='public'::regnamespace
  AND NOT EXISTS (SELECT 1 FROM pg_depend d JOIN pg_extension e ON e.oid=d.refobjid
    WHERE d.classid='pg_class'::regclass AND d.objid=c.oid AND d.refclassid='pg_extension'::regclass
      AND e.extname='timescaledb' AND d.deptype='e'))
  AND to_regclass('public.pkt_stats_1m') IS NULL AS blank \gset
\if :blank
\else
\quit
\endif
BEGIN;
\o /dev/null
SQL
    cat -- "$NODE_DB_PAYLOAD/schema.sql" || exit 1
    printf '\nCOMMIT;\n\\o\n\\echo baseline-confirmed\n'
  } | node_as "$node_uid" "$node_gid" 180s "$NODE_DB_PSQL" "${psql_args[@]}" -U voxywatch -d voxywatch \
      -v start="$approved_postmaster" -v timescale="$approved_timescale" -f - 2>/dev/null) || return 1
  [[ $result == baseline-confirmed ]] && node_socket
}

node_migrate() {
  local result
  node_socket && node_payload || return 1
  node_psql_args
  result=$({ node_peer_gate_sql; printf '\\echo peer-confirmed\n'; } |
    node_as "$node_uid" "$node_gid" 20s "$NODE_DB_PSQL" "${psql_args[@]}" -U voxywatch -d voxywatch \
      -v start="$approved_postmaster" -v timescale="$approved_timescale" -f - 2>/dev/null) || return 1
  [[ $result == peer-confirmed ]] && node_socket || return 1
  # Use the signed runner, including the immutable migration 0017 bridge.
  node_as "$node_uid" "$node_gid" 300s /usr/bin/env VW_MIGRATIONS_DIR="$NODE_DB_PAYLOAD/migrations" \
    VW_PSQL_BIN="$NODE_DB_PSQL" /bin/bash "$NODE_DB_PAYLOAD/migrate.sh" "${psql_args[@]}" -U voxywatch -d voxywatch >/dev/null 2>&1 && node_socket
}

node_verify() {
  local result
  node_socket && node_payload || return 1
  node_psql_args
  result=$({
    node_peer_gate_sql
    printf 'WITH expected(version,name,checksum) AS (VALUES %s), actual AS (SELECT version,name,checksum FROM public.schema_migrations)\n' "$migration_values"
    cat <<'SQL'
SELECT NOT EXISTS ((SELECT * FROM expected EXCEPT SELECT * FROM actual) UNION ALL (SELECT * FROM actual EXCEPT SELECT * FROM expected))
 AND (SELECT value=:'version' FROM public.meta WHERE key='schema_version')
 AND (SELECT value='postgresql+timescaledb' FROM public.meta WHERE key='backend')
 AND (SELECT count(*)=5 AND bool_and(pg_get_userbyid(c.relowner)='voxywatch') FROM pg_class c
      WHERE c.relnamespace='public'::regnamespace AND c.relname IN ('packets','rtp_packets','packets_id_seq','meta','schema_migrations'))
 AND (SELECT count(*)=2 AND bool_and(owner='voxywatch') FROM timescaledb_information.hypertables
      WHERE hypertable_schema='public' AND hypertable_name IN ('packets','rtp_packets'))
 AND NOT EXISTS(SELECT 1 FROM public.packets LIMIT 1) AND NOT EXISTS(SELECT 1 FROM public.rtp_packets LIMIT 1)
 AND (SELECT NOT is_called AND last_value=1 FROM public.packets_id_seq)
 AND to_regnamespace('vw_cluster_packet_source') IS NULL
 AND EXISTS(SELECT 1 FROM pg_sequence s JOIN pg_attribute a ON a.attrelid='public.packets'::regclass AND a.attname='id'
    JOIN pg_trigger t ON t.tgrelid=a.attrelid AND t.tgname='vw_packets_insert_fence'
    JOIN pg_proc p ON p.oid=t.tgfoid JOIN pg_language l ON l.oid=p.prolang
    WHERE s.seqrelid='public.packets_id_seq'::regclass AND pg_get_serial_sequence('public.packets','id')::regclass=s.seqrelid
     AND s.seqcache=1 AND s.seqincrement=1 AND NOT s.seqcycle AND s.seqmin>=1 AND a.attidentity='a' AND NOT a.attisdropped
     AND p.oid=to_regprocedure('public.vw_packets_insert_fence()') AND t.tgtype=6 AND t.tgenabled='A' AND NOT t.tgisinternal
     AND t.tgnargs=0 AND t.tgqual IS NULL AND NOT p.prosecdef AND l.lanname='plpgsql' AND pg_get_userbyid(p.proowner)='voxywatch'
     AND p.proconfig=ARRAY['search_path=pg_catalog'] AND btrim(regexp_replace(p.prosrc,'\s+',' ','g'))=
       'BEGIN PERFORM pg_catalog.pg_advisory_xact_lock_shared(88440003::bigint); RETURN NULL; END;') AS verified \gset
\if :verified
\echo bootstrap-verified
\endif
SQL
  } | node_as "$node_uid" "$node_gid" 35s "$NODE_DB_PSQL" "${psql_args[@]}" -U voxywatch -d voxywatch \
      -v start="$approved_postmaster" -v timescale="$approved_timescale" -v version="$migration_version" -f - 2>/dev/null) || return 1
  [[ $result == bootstrap-verified ]] && node_socket
}

node_workflow() {
  local mode=$1
  node_prepare_host || { node_fail refused host-approval-payload; return 1; }
  node_deny_peer_mismatch "$node_uid" "$node_gid" postgres postgres || { node_fail refused peer-boundary; return 1; }
  node_gate off || { node_fail refused dedicated-fresh-cluster; return 1; }
  if [[ $mode == --preflight ]]; then printf 'node_db status=preflight-ok mode=read-only\n'; return 0; fi
  # No retries or cleanup: each subsequent step may already have committed.
  node_gate on || { node_fail reconciliation-required role-database; return 1; }
  node_deny_peer_mismatch "$pg_uid" "$pg_gid" voxywatch voxywatch || { node_fail reconciliation-required peer-boundary; return 1; }
  node_extension || { node_fail reconciliation-required timescaledb; return 1; }
  node_baseline || { node_fail reconciliation-required baseline; return 1; }
  node_migrate || { node_fail reconciliation-required migrations; return 1; }
  node_verify || { node_fail reconciliation-required ownership-ledger-fence; return 1; }
  printf 'node_db status=prepared owner=voxywatch raw_fence=0 source_cursor=not-initialized\n'
}

node_main() {
  local mode=${1:-}
  [[ $# == 1 && ( $mode == --preflight || $mode == --apply ) && $EUID == 0 ]] || { node_fail refused invocation; return 2; }
  node_workflow "$mode"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  set +x
  set -euo pipefail
  export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
  shopt -s nullglob
  umask 077
  node_main "$@"
fi
