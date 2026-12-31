#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase21_hardening360_dbsafe_forense_ssh.sh
# Validación Fase 21 (ADR-017) — 100% Sandbox (cero sudo real):
#   1. MT-21.1: Anti-PID-reuse (/proc/<PID>/stat starttime + cmdline) y cuota
#      de jobs por UID (CG_MAX_JOBS_PER_UID -> rc=29)
#   2. MT-21.2: Política DB-Safe (db_safe_alert) en /home (SQLite3 magic,
#      .sqlite-wal, DuckDB, PG_VERSION, descriptor abierto) en scan y on-access
#   3. MT-21.3: Poda automática de montajes de red (nfs4, cifs, fuse.sshfs),
#      bloqueo en watch_dir y guarda de capacidad/inodos (/var/quarantine rc=28)
#   4. MT-21.4: Sidecar forense .meta (0600, MACB + xattrs), restore/delete de
#      .meta, flock -s/fsync y libro mayor threats.tsv inmune a rotación 50 filas
#   5. MT-21.5: Hardening logrotate (su root adm) y sandboxing systemd en install
#   6. MT-21.6: Canary check post-fangfrisch con rollback automático ante .ndb rota
#   7. MT-21.7: Verificación criptográfica SSH allowed_signers en clamguard update
#      (llave ed25519 real vs atacante vs sin firma vs --allow-unsigned)
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"
ONACCESS="${REPO_ROOT}/bin/clamguard-onaccess"
TRAY="${REPO_ROOT}/desktop/clamguard-tray"

SANDBOX="$(mktemp -d /tmp/cg_fase21_test.XXXXXX)"
trap 'rm -rf "$SANDBOX"' EXIT

PASS_COUNT=0
FAIL_COUNT=0

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [[ "$expected" == "$actual" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (esperado=%q, actual=%q)\n' "$msg" "$expected" "$actual" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_contains() {
  local hay="$1" needle="$2" msg="$3"
  if [[ "$hay" == *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (no contiene %q)\n' "$msg" "$needle" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_not_contains() {
  local hay="$1" needle="$2" msg="$3"
  if [[ "$hay" != *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (contiene indebidamente %q)\n' "$msg" "$needle" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_file_exists() {
  local p="$1" msg="$2"
  if [[ -f "$p" && ! -L "$p" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (archivo faltante: %s)\n' "$msg" "$p" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_file_not_exists() {
  local p="$1" msg="$2"
  if [[ ! -e "$p" && ! -L "$p" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (archivo existe indebidamente: %s)\n' "$msg" "$p" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

export CG_ROOT_PREFIX="${SANDBOX}/root"
export CG_ALLOW_NONROOT_SANDBOX=1
export HOME="${CG_ROOT_PREFIX}/home/alice"
export CG_SANDBOX_USER_HOME="${CG_ROOT_PREFIX}/home/alice"
export CG_SANDBOX_CALLER_USER="alice"
export NO_COLOR=1
export XDG_CURRENT_DESKTOP="X-Cinnamon"

MOCK_BIN="${SANDBOX}/mock_bin"
NOTIFY_LOG="${SANDBOX}/notify.log"
CLAMDSCAN_LOG="${SANDBOX}/clamdscan.log"
mkdir -p "$MOCK_BIN" \
  "${CG_ROOT_PREFIX}/proc" \
  "${CG_ROOT_PREFIX}/sys/class/power_supply" \
  "${CG_ROOT_PREFIX}/etc/clamguard" \
  "${CG_ROOT_PREFIX}/etc/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/fangfrisch" \
  "${CG_ROOT_PREFIX}/var/lib/clamguard" \
  "${CG_ROOT_PREFIX}/var/log/clamav" \
  "${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs" \
  "${CG_ROOT_PREFIX}/var/quarantine/clamguard/blobs" \
  "${CG_ROOT_PREFIX}/run/user/1000" \
  "${CG_ROOT_PREFIX}/home/alice/Descargas" \
  "${CG_ROOT_PREFIX}/home/alice/nas_nfs" \
  "${CG_ROOT_PREFIX}/mnt/smb_share" \
  "${CG_ROOT_PREFIX}/tmp"

cat > "${CG_ROOT_PREFIX}/proc/meminfo" <<'EOF'
MemTotal:        8192000 kB
EOF
cat > "${CG_ROOT_PREFIX}/etc/clamav/clamd.conf" <<'EOF'
LocalSocket /run/clamav/clamd.ctl
User clamav
EOF
touch "${CG_ROOT_PREFIX}/run/user/1000/bus"

# Mocks del sistema
cat > "${MOCK_BIN}/apt-get" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "is-active" ]]; then
  echo "inactive"
  exit 3
fi
exit 0
EOF
cat > "${MOCK_BIN}/udevadm" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MOCK_BIN}/nproc" <<'EOF'
#!/usr/bin/env bash
echo 4
EOF
cat > "${MOCK_BIN}/loginctl" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  list-sessions) printf 'c2 1000 alice seat0 tty7 active no -\n' ;;
  show-session)  printf 'Type=x11\nState=active\nDisplay=:0\n' ;;
esac
EOF
cat > "${MOCK_BIN}/notify-send" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${NOTIFY_LOG}"
exit 0
EOF
cat > "${MOCK_BIN}/clamdscan" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${CLAMDSCAN_LOG}"
exit 0
EOF
cat > "${MOCK_BIN}/clamscan" <<'EOF'
#!/usr/bin/env bash
db_dir=""
file_list=""
target=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -d) shift; db_dir="${1:-}" ;;
    --file-list=*) file_list="${1#--file-list=}" ;;
    -*) ;;
    *) target="$1" ;;
  esac
  shift
done

# Modo canary: si existe archivo .ndb con marca CORRUPT_DB devolver rc=2
if [[ -n "$db_dir" && -d "$db_dir" ]]; then
  if grep -q "CORRUPT_DB" "${db_dir}"/*.ndb 2>/dev/null; then
    echo "LibClamAV Error: Malformed database" >&2
    exit 2
  fi
  exit 0
fi

found=0
scan_one() {
  local f="$1"
  [[ -f "$f" ]] || return 0
  if grep -qa "EICAR_TRIGGER" "$f" 2>/dev/null; then
    printf '%s: Eicar-Test-Signature FOUND\n' "$f"
    found=1
  else
    printf '%s: OK\n' "$f"
  fi
}
if [[ -n "$file_list" && -f "$file_list" ]]; then
  while IFS= read -r f; do
    [[ -n "$f" ]] && scan_one "$f"
  done < "$file_list"
elif [[ -f "$target" ]]; then
  scan_one "$target"
fi
exit "$found"
EOF
cat > "${MOCK_BIN}/fangfrisch" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == *"refresh"* ]]; then
  if [[ "${MOCK_FF_INJECT_CORRUPT:-0}" == "1" ]]; then
    printf 'CORRUPT_DB_PAYLOAD\n' > "${CG_ROOT_PREFIX}/var/lib/clamav/bad_feed.ndb"
  else
    printf 'GOOD_FEED_V2\n' > "${CG_ROOT_PREFIX}/var/lib/clamav/urlhaus.ndb"
  fi
fi
exit 0
EOF
chmod +x "${MOCK_BIN}"/*
export PATH="${MOCK_BIN}:${PATH}"

# ==============================================================================
# [1/7] MT-21.1: Anti-PID-Reuse (/proc/<PID>/stat + cmdline) y Cuota por UID
# ==============================================================================
printf '\n=== [1/7] MT-21.1: Anti-PID-Reuse y Cuota de Jobs por UID ===\n'

FAKE_PROC="${SANDBOX}/fake_proc"
mkdir -p "${FAKE_PROC}/4242" "${FAKE_PROC}/4343"
# Campo 22 = starttime (a[20] tras ') '):
# 4242 -> clamscan con starttime 999001
printf '4242 (clamscan) S 1 4242 4242 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 999001 0 0\n' > "${FAKE_PROC}/4242/stat"
printf '/usr/bin/clamscan\0--no-summary\0' > "${FAKE_PROC}/4242/cmdline"
# 4343 -> proceso ajeno (sshd) que recicló PID con distinto cmdline
printf '4343 (sshd) S 1 4343 4343 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 888002 0 0\n' > "${FAKE_PROC}/4343/stat"
printf '/usr/sbin/sshd\0-D\0' > "${FAKE_PROC}/4343/cmdline"

PID_TEST_OUT="$(CG_TEST_PROC_DIR="$FAKE_PROC" bash -c '
  source "'"${REPO_ROOT}/lib/core.sh"'"
  source "'"${REPO_ROOT}/lib/jobs.sh"'"
  rc_ok=0; cg_job_signal_engine STOP 4242 999001 >/dev/null 2>&1 || rc_ok=$?
  rc_st=0; cg_job_signal_engine STOP 4242 111111 >/dev/null 2>&1 || rc_st=$?
  rc_cmd=0; cg_job_signal_engine TERM 4343 888002 >/dev/null 2>&1 || rc_cmd=$?
  printf "ok=%d st=%d cmd=%d\n" "$rc_ok" "$rc_st" "$rc_cmd"
')"
assert_contains "$PID_TEST_OUT" "ok=0" "cg_job_signal_engine acepta PID con starttime y cmdline clamscan válidos"
assert_contains "$PID_TEST_OUT" "st=1" "cg_job_signal_engine bloquea PID reciclado con starttime distinto"
assert_contains "$PID_TEST_OUT" "cmd=1" "cg_job_signal_engine bloquea PID cuyo cmdline no es motor ClamGuard (sshd)"

QUOTA_OUT="$(CG_MAX_JOBS_PER_UID_OVERRIDE=2 bash -c '
  source "'"${REPO_ROOT}/lib/core.sh"'"
  source "'"${REPO_ROOT}/lib/jobs.sh"'"
  r1=0; cg_job_create "scanning" "path" "10" "1000" "/home/alice" "/home/alice/a" "$$" "t1" >/dev/null 2>&1 || r1=$?
  r2=0; cg_job_create "queued"   "path" "10" "1000" "/home/alice" "/home/alice/b" "$$" "t2" >/dev/null 2>&1 || r2=$?
  r3=0; cg_job_create "preparing" "path" "10" "1000" "/home/alice" "/home/alice/c" "$$" "t3" >/dev/null 2>&1 || r3=$?
  r_root=0; cg_job_create "scanning" "full" "10" "0" "/home,/tmp" "" "$$" "root" >/dev/null 2>&1 || r_root=$?
  printf "r1=%d r2=%d r3=%d r_root=%d\n" "$r1" "$r2" "$r3" "$r_root"
')"
assert_contains "$QUOTA_OUT" "r1=0 r2=0 r3=29 r_root=0" "Cuota CG_MAX_JOBS_PER_UID=2 bloquea 3.er job de UID 1000 (rc=29) y permite root"
rm -f "${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs/"J-* "${HOME}/.cache/clamguard/jobs/"J-* 2>/dev/null || true

# ==============================================================================
# [2/7] MT-21.2: Política DB-Safe (db_safe_alert) en /home (scan y on-access)
# ==============================================================================
printf '\n=== [2/7] MT-21.2: Política DB-Safe en /home ===\n'

SQLITE_F="${HOME}/places.sqlite"
WAL_F="${HOME}/app.sqlite-wal"
DUCK_F="${HOME}/analytics.bin"
PG_DIR="${HOME}/pgdata/base"
OPEN_F="${HOME}/custom_live.dat"
NORMAL_MAL="${HOME}/payload.exe"
mkdir -p "$PG_DIR"
printf '16\n' > "${HOME}/pgdata/PG_VERSION"
printf 'SQLite format 3\0EICAR_TRIGGER\n' > "$SQLITE_F"
printf '\x37\x7f\x06\x82EICAR_TRIGGER\n' > "$WAL_F"
printf '\x00\x00\x00\x00\x00\x00\x00\x00DUCKEICAR_TRIGGER\n' > "$DUCK_F"
printf 'EICAR_TRIGGER_PG_HEAP\n' > "${PG_DIR}/16384"
printf 'EICAR_TRIGGER_OPEN_DB\n' > "$OPEN_F"
printf 'EICAR_TRIGGER_REAL_MALWARE\n' > "$NORMAL_MAL"

: > "$NOTIFY_LOG"
SCAN_DB_RC=0
CG_TEST_DB_OPEN_FILES="$OPEN_F" "$CLI" scan path "$SQLITE_F" "$WAL_F" "$DUCK_F" "${PG_DIR}/16384" "$OPEN_F" "$NORMAL_MAL" >/dev/null 2>&1 || SCAN_DB_RC=$?
assert_eq "1" "$SCAN_DB_RC" "scan path con bases de datos y malware devuelve rc=1"
assert_file_exists "$SQLITE_F" "DB-Safe preserva SQLite3 (magic) sin mover"
assert_file_exists "$WAL_F" "DB-Safe preserva SQLite WAL sin mover"
assert_file_exists "$DUCK_F" "DB-Safe preserva archivo con magic DuckDB sin mover"
assert_file_exists "${PG_DIR}/16384" "DB-Safe preserva archivo dentro de cluster PG_VERSION sin mover"
assert_file_exists "$OPEN_F" "DB-Safe preserva archivo con descriptor abierto de BD sin mover"
assert_file_not_exists "$NORMAL_MAL" "Malware normal en /home/alice/payload.exe SÍ se aísla en cuarentena"
assert_contains "$(cat "$NOTIFY_LOG")" "DB-Safe" "Notificación crítica DB-Safe emitida"
assert_contains "$(cat "${CG_ROOT_PREFIX}/var/lib/clamguard/threats.tsv")" "db_safe_alert" "threats.tsv registra acción db_safe_alert"

# Probar DB-Safe también en clamguard-onaccess --process-stream
printf '%s: Eicar-Test-Signature FOUND\n' "$SQLITE_F" | "$ONACCESS" --process-stream >/dev/null 2>&1
assert_file_exists "$SQLITE_F" "clamguard-onaccess preserva SQLite3 en /home (DB-Safe)"
assert_contains "$(cat "${CG_ROOT_PREFIX}/var/log/clamav/clamonacc.log")" "REALTIME-DB-SAFE-ALERT" "clamonacc.log registra REALTIME-DB-SAFE-ALERT"

# ==============================================================================
# [3/7] MT-21.3: Poda de Montajes de Red y Capacidad/Inodos en /var/quarantine
# ==============================================================================
printf '\n=== [3/7] MT-21.3: Guarda de Montajes de Red y Capacidad de Cuarentena ===\n'

cat > "${CG_ROOT_PREFIX}/proc/mounts" <<EOF
/dev/sda1 / ext4 rw,relatime 0 0
nas:/export ${CG_ROOT_PREFIX}/home/alice/nas_nfs nfs4 rw 0 0
//srv/share ${CG_ROOT_PREFIX}/mnt/smb_share cifs rw 0 0
user@host:/data ${CG_ROOT_PREFIX}/home/alice/sshfs_mnt fuse.sshfs rw 0 0
EOF

printf 'EICAR_TRIGGER_ON_NFS\n' > "${CG_ROOT_PREFIX}/home/alice/nas_nfs/remote_bad.bin"
printf 'clean_local\n' > "${CG_ROOT_PREFIX}/home/alice/local_ok.txt"
"$CLI" scan full --force-battery >/dev/null 2>&1 || true
assert_file_exists "${CG_ROOT_PREFIX}/home/alice/nas_nfs/remote_bad.bin" "scan full poda montaje nfs4 (no toca archivos remotos)"

NET_WATCH_RC=0
"$CLI" paths rt-add "/home/alice/nas_nfs" >/dev/null 2>&1 || NET_WATCH_RC=$?
assert_eq "1" "$NET_WATCH_RC" "paths rt-add rechaza directorio sobre montaje de red (nfs4)"

# Guarda de espacio libre e inodos en /var/quarantine (rc=28 -> alert_no_space)
NOSPACE_MAL="${HOME}/nospace_mal.bin"
printf 'EICAR_TRIGGER_NOSPACE\n' > "$NOSPACE_MAL"
NS_RC=0
CG_SIMULATE_QUARANTINE_AVAIL_KB=100 "$CLI" scan path "$NOSPACE_MAL" >/dev/null 2>&1 || NS_RC=$?
assert_eq "1" "$NS_RC" "scan path con cuarentena sin espacio devuelve rc=1 (Solo-Alerta)"
assert_file_exists "$NOSPACE_MAL" "Sin espacio en /var/quarantine el archivo no se mueve ni trunca"
assert_contains "$(cat "${CG_ROOT_PREFIX}/var/lib/clamguard/threats.tsv")" "alert_no_space" "threats.tsv registra alert_no_space"

INODE_RC=0
CG_SIMULATE_QUARANTINE_AVAIL_INODES=2 bash -c '
  source "'"${REPO_ROOT}/lib/core.sh"'"
  source "'"${REPO_ROOT}/lib/quarantine.sh"'"
  cg_quarantine_isolate "'"$NOSPACE_MAL"'" "Test-Threat" "manual"
' >/dev/null 2>&1 || INODE_RC=$?
assert_eq "28" "$INODE_RC" "cg_quarantine_isolate aborta con rc=28 si inodos libres < 16"
assert_file_exists "$NOSPACE_MAL" "Archivo intacto tras bloqueo por inodos insuficientes"

# ==============================================================================
# [4/7] MT-21.4: Sidecar Forense .meta (MACB + xattrs) y threats.tsv Inmune
# ==============================================================================
printf '\n=== [4/7] MT-21.4: Preservación Forense (.meta) y threats.tsv Inmune ===\n'

FORENSIC_F="${HOME}/downloaded_mal.bin"
printf 'EICAR_TRIGGER_FORENSIC\n' > "$FORENSIC_F"
touch -d '2026-06-15T12:34:56Z' "$FORENSIC_F"
ORIG_MTIME="$(stat -c '%Y' "$FORENSIC_F")"
XATTR_SUPPORTED="false"
if command -v setfattr >/dev/null 2>&1 && setfattr -n user.xdg.origin.url -v "https://evil.example/drop.bin" "$FORENSIC_F" 2>/dev/null; then
  XATTR_SUPPORTED="true"
fi

FQID="$(bash -c '
  source "'"${REPO_ROOT}/lib/core.sh"'"
  source "'"${REPO_ROOT}/lib/quarantine.sh"'"
  cg_quarantine_isolate --print-qid "'"$FORENSIC_F"'" "Trojan.Forensic" "local"
')"
META_F="${CG_ROOT_PREFIX}/var/quarantine/clamguard/blobs/${FQID}.meta"
assert_file_exists "$META_F" "Aislamiento crea sidecar forense blobs/${FQID}.meta"
assert_eq "600" "$(stat -c '%a' "$META_F")" "Permisos de sidecar .meta son 0600"
assert_contains "$(cat "$META_F")" "MTIME_EPOCH=\"${ORIG_MTIME}\"" "Sidecar .meta captura MTIME_EPOCH exacto"
if [[ "$XATTR_SUPPORTED" == "true" ]]; then
  ORIG_URL_B64="$(printf '%s' 'https://evil.example/drop.bin' | base64 -w0)"
  assert_contains "$(cat "$META_F")" "XATTR_ORIGIN_URL_B64=\"${ORIG_URL_B64}\"" "Sidecar .meta preserva user.xdg.origin.url en Base64"
fi

"$CLI" quarantine restore "$FQID" >/dev/null 2>&1
assert_file_exists "$FORENSIC_F" "Restauración recupera archivo forense"
assert_file_not_exists "$META_F" "Restauración limpia sidecar .meta"
assert_eq "$ORIG_MTIME" "$(stat -c '%Y' "$FORENSIC_F")" "Restauración recupera MTIME original desde .meta"
if [[ "$XATTR_SUPPORTED" == "true" ]]; then
  REST_URL="$(getfattr --only-values -n user.xdg.origin.url "$FORENSIC_F" 2>/dev/null || true)"
  assert_eq "https://evil.example/drop.bin" "$REST_URL" "Restauración recupera xattr user.xdg.origin.url"
fi

# Rotar >55 eventos benignos en history.tsv y verificar que threats.tsv sigue íntegro y sin rutas privadas crudas
bash -c '
  source "'"${REPO_ROOT}/lib/core.sh"'"
  source "'"${REPO_ROOT}/lib/activity.sh"'"
  for i in $(seq 1 55); do
    cg_activity_record_history "path" "/home/alice" "1" "0" "clean" "1000"
  done
'
TH_OUT="$("$CLI" history --threats --limit 20)"
assert_contains "$TH_OUT" "db_safe_alert" "clamguard history --threats muestra incidentes inmunes a rotación de 50 filas"
assert_not_contains "$(cat "${CG_ROOT_PREFIX}/var/lib/clamguard/threats.tsv")" "places.sqlite" "threats.tsv (0644) no expone rutas privadas crudas"
ST_JSON="$("$CLI" status --json)"
assert_contains "$ST_JSON" '"threats_ledger":' "status --json incluye objeto threats_ledger"

# ==============================================================================
# [5/7] MT-21.5: Hardening logrotate (su root adm) y Sandboxing systemd
# ==============================================================================
printf '\n=== [5/7] MT-21.5: Hardening logrotate y sandboxing systemd ===\n'

"$CLI" install --profile ligero --role dev --yes >/dev/null 2>&1
LR_TXT="$(cat "${CG_ROOT_PREFIX}/etc/logrotate.d/clamguard")"
assert_contains "$LR_TXT" "su root adm" "logrotate incluye directiva su root adm"
assert_contains "$LR_TXT" "system-*.log" "logrotate cubre system-*.log"
assert_contains "$LR_TXT" "self-update.log" "logrotate cubre self-update.log"

for unit in clamguard-incremental.service clamguard-weekly.service clamguard-usb@.service; do
  U_TXT="$(cat "${CG_ROOT_PREFIX}/etc/systemd/system/${unit}")"
  assert_contains "$U_TXT" "PrivateNetwork=yes" "${unit} declara PrivateNetwork=yes"
  assert_contains "$U_TXT" "ProtectKernelModules=yes" "${unit} declara ProtectKernelModules=yes"
  assert_contains "$U_TXT" "RestrictNamespaces=yes" "${unit} declara RestrictNamespaces=yes"
  assert_not_contains "$U_TXT" "PrivateTmp=yes" "${unit} NO usa PrivateTmp=yes (preserva /tmp y socket X11)"
  assert_not_contains "$U_TXT" "ProtectHome=yes" "${unit} NO usa ProtectHome=yes (escanea /home)"
done
assert_file_exists "${CG_ROOT_PREFIX}/usr/local/share/clamguard/allowed_signers" "install despliega allowed_signers en share/"
assert_file_exists "${CG_ROOT_PREFIX}/etc/clamguard/allowed_signers" "install despliega allowed_signers en /etc/clamguard/"

# ==============================================================================
# [6/7] MT-21.6: Canary Check Post-Fangfrisch con Rollback Automático
# ==============================================================================
printf '\n=== [6/7] MT-21.6: Canary Check Post-Fangfrisch con Rollback ===\n'

printf 'GOOD_PREV_FEED_V1\n' > "${CG_ROOT_PREFIX}/var/lib/clamav/urlhaus.ndb"
: > "$CLAMDSCAN_LOG"
FF_BAD_RC=0
MOCK_FF_INJECT_CORRUPT=1 "$CLI" signatures fangfrisch-sync >/dev/null 2>&1 || FF_BAD_RC=$?
assert_eq "2" "$FF_BAD_RC" "fangfrisch-sync devuelve rc=2 cuando canary check detecta base corrupta"
assert_file_not_exists "${CG_ROOT_PREFIX}/var/lib/clamav/bad_feed.ndb" "Rollback elimina la base .ndb corrupta inyectada"
assert_contains "$(cat "${CG_ROOT_PREFIX}/var/lib/clamav/urlhaus.ndb")" "GOOD_PREV_FEED_V1" "Rollback restaura la base .ndb sana previa"
assert_contains "$(cat "${CG_ROOT_PREFIX}/var/lib/clamguard/history.tsv")" "canary_rollback" "history.tsv registra canary_rollback"

FF_OK_RC=0
MOCK_FF_INJECT_CORRUPT=0 "$CLI" signatures fangfrisch-sync >/dev/null 2>&1 || FF_OK_RC=$?
assert_eq "0" "$FF_OK_RC" "fangfrisch-sync sano supera canary check con rc=0"
assert_contains "$(cat "${CG_ROOT_PREFIX}/var/lib/clamav/urlhaus.ndb")" "GOOD_FEED_V2" "Base sana v2 conservada tras canary OK"

# ==============================================================================
# [7/7] MT-21.7: Verificación Criptográfica SSH allowed_signers en update
# ==============================================================================
printf '\n=== [7/7] MT-21.7: Verificación SSH allowed_signers en clamguard update ===\n'

KEY_DIR="${SANDBOX}/ssh_keys"
mkdir -p "$KEY_DIR"
ssh-keygen -q -t ed25519 -N "" -f "${KEY_DIR}/maintainer_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "${KEY_DIR}/attacker_ed25519"

REMOTE_SSH="${SANDBOX}/remote_ssh_repo"
mkdir -p "$REMOTE_SSH"
cp -a "${REPO_ROOT}/bin" "${REPO_ROOT}/lib" "${REPO_ROOT}/etc" "${REPO_ROOT}/desktop" "${REPO_ROOT}/LICENSE" "$REMOTE_SSH/"
(
  cd "$REMOTE_SSH"
  git init -q -b main
  git config user.email "maintainer@clamguard.test"
  git config user.name "Maintainer"
  git add -A
  git commit -q -m "unsigned initial commit"
)

# 7.1 Sin claves activas y sin --allow-unsigned -> fail-closed rc=65
RC_NOKEY=0
CG_REPO_GIT_URL="$REMOTE_SSH" "$CLI" update --apply >/dev/null 2>&1 || RC_NOKEY=$?
assert_eq "65" "$RC_NOKEY" "update sin claves en allowed_signers rechaza fail-closed (rc=65)"

# Enrolar clave pública del mantenedor en /etc/clamguard/allowed_signers
printf 'maintainer@clamguard.test namespaces="git" %s\n' "$(cat "${KEY_DIR}/maintainer_ed25519.pub")" \
  > "${CG_ROOT_PREFIX}/etc/clamguard/allowed_signers"

CHK_SSH_JSON="$(CG_REPO_GIT_URL="$REMOTE_SSH" "$CLI" update --check --json)"
assert_contains "$CHK_SSH_JSON" '"ssh_signers_configured": true' "update --check --json reporta ssh_signers_configured=true"

# 7.2 Commit sin firma con allowed_signers activo -> rechazado (rc=65)
RC_UNSIG=0
CG_REPO_GIT_URL="$REMOTE_SSH" "$CLI" update --apply >/dev/null 2>&1 || RC_UNSIG=$?
assert_eq "65" "$RC_UNSIG" "update rechaza commit sin firma SSH (rc=65)"

# 7.3 Commit firmado por llave atacante NO autorizada -> rechazado (rc=65)
(
  cd "$REMOTE_SSH"
  printf '# attacker change\n' >> LICENSE
  git add LICENSE
  git -c gpg.format=ssh -c "user.signingkey=${KEY_DIR}/attacker_ed25519" commit -q -S -m "attacker signed commit"
)
RC_ATK=0
CG_REPO_GIT_URL="$REMOTE_SSH" "$CLI" update --apply >/dev/null 2>&1 || RC_ATK=$?
assert_eq "65" "$RC_ATK" "update rechaza commit firmado por llave SSH no autorizada (rc=65)"

# 7.4 Commit firmado por llave del mantenedor autorizada -> PASA (rc=0) sin --allow-unsigned
(
  cd "$REMOTE_SSH"
  printf '# maintainer verified release\n' >> LICENSE
  git add LICENSE
  git -c gpg.format=ssh -c "user.signingkey=${KEY_DIR}/maintainer_ed25519" commit -q -S -m "maintainer signed release"
)
SIGNED_SHA="$(git -C "$REMOTE_SSH" rev-parse HEAD)"
RC_SIGNED=0
CG_REPO_GIT_URL="$REMOTE_SSH" "$CLI" update --apply >/dev/null 2>&1 || RC_SIGNED=$?
assert_eq "0" "$RC_SIGNED" "update acepta e instala commit firmado con llave SSH autorizada (rc=0)"
assert_contains "$(cat "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO")" "$SIGNED_SHA" "BUILD_INFO actualizado al commit firmado verificado"

# 7.5 Commit sin firma con bandera explícita --allow-unsigned -> PASA (rc=0)
(
  cd "$REMOTE_SSH"
  printf '# unsigned override\n' >> LICENSE
  git add LICENSE
  git commit -q -m "unsigned commit"
)
UNSIG_SHA="$(git -C "$REMOTE_SSH" rev-parse HEAD)"
RC_OVR=0
CG_REPO_GIT_URL="$REMOTE_SSH" "$CLI" update --apply --allow-unsigned >/dev/null 2>&1 || RC_OVR=$?
assert_eq "0" "$RC_OVR" "update --allow-unsigned permite instalar bajo confirmación explícita de administrador (rc=0)"
assert_contains "$(cat "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO")" "$UNSIG_SHA" "BUILD_INFO actualizado tras --allow-unsigned"

# 7.6 Verificar self-check headless de GUI (desktop/clamguard-tray)
GUI_SC_OUT="$("$TRAY" --self-check)"
assert_contains "$GUI_SC_OUT" '"ok": true' "desktop/clamguard-tray --self-check en verde tras Fase 21"

printf '\n==============================================================================\n'
printf 'Resumen Fase 21 (Hardening 360°): PASS=%d | FAIL=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '==============================================================================\n'
(( FAIL_COUNT == 0 ))
