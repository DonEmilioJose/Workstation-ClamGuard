#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase3_scanner_systemd.sh — Suite de pruebas en sandbox (Fase 003)
# Valida escaneo incremental por timestamp persistente, defer en batería,
# exclusiones de rol, cuarentena automática TSV v1, notificaciones multi-sesión
# loginctl (CG_USER_NOTIFY_LEVEL), firmas, self-test EICAR y unidades systemd.
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"

TEST_TMP="$(mktemp -d)"
trap 'rm -rf "$TEST_TMP"' EXIT

MOCK_BIN="${TEST_TMP}/mock_bin"
MOCK_LOG_DIR="${TEST_TMP}/mock_logs"
RESULTS_FILE="${TEST_TMP}/results.log"
mkdir -p "$MOCK_BIN" "$MOCK_LOG_DIR"
: > "$RESULTS_FILE"

# ------------------------------------------------------------------------------
# Utilidades de aserción
# ------------------------------------------------------------------------------
pass() {
  printf 'PASS\n' >> "$RESULTS_FILE"
  printf '[✔] %s\n' "$1"
}

fail() {
  printf 'FAIL\n' >> "$RESULTS_FILE"
  printf '[❌] %s\n' "$1" >&2
}

assert_eq() {
  local expected="$1"
  local actual="$2"
  local label="$3"
  if [[ "$expected" == "$actual" ]]; then
    pass "${label} (=${actual})"
  else
    fail "${label}: esperado='${expected}', obtenido='${actual}'"
  fi
}

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    pass "${label}"
  else
    fail "${label}: no se encontró '${needle}'"
  fi
}

assert_not_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    pass "${label}"
  else
    fail "${label}: no debería contener '${needle}'"
  fi
}

assert_file_contains() {
  local filepath="$1"
  local pattern="$2"
  local label="$3"
  if [[ -f "$filepath" ]] && grep -Fq -- "$pattern" "$filepath"; then
    pass "${label}"
  else
    fail "${label}: patrón '${pattern}' ausente en ${filepath}"
  fi
}

assert_file_not_contains() {
  local filepath="$1"
  local pattern="$2"
  local label="$3"
  if [[ ! -f "$filepath" ]] || ! grep -Fq -- "$pattern" "$filepath"; then
    pass "${label}"
  else
    fail "${label}: patrón '${pattern}' no debería aparecer en ${filepath}"
  fi
}

assert_file_exists() {
  local filepath="$1"
  local label="$2"
  if [[ -e "$filepath" ]]; then
    pass "${label}"
  else
    fail "${label}: no existe ${filepath}"
  fi
}

assert_file_not_exists() {
  local filepath="$1"
  local label="$2"
  if [[ ! -e "$filepath" ]]; then
    pass "${label}"
  else
    fail "${label}: todavía existe ${filepath}"
  fi
}

# ------------------------------------------------------------------------------
# Mocks aislados en PATH (clamscan, freshclam, fangfrisch, loginctl, notify-send, systemctl, apt-get, nproc)
# ------------------------------------------------------------------------------
setup_mocks() {
  cat > "${MOCK_BIN}/clamscan" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/clamscan_cmd.log"
filelist=""
for arg in "$@"; do
  case "$arg" in
    --file-list=*) filelist="${arg#*=}" ;;
  esac
done

infected=0
if [[ -n "$filelist" && -r "$filelist" ]]; then
  while IFS= read -r f || [[ -n "$f" ]]; do
    [[ -n "$f" ]] || continue
    printf '%s\n' "$f" >> "${MOCK_LOG_DIR}/clamscan_files.log"
    if [[ -r "$f" ]] && grep -qE 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE|MOCK-VIRUS-SIG' "$f" 2>/dev/null; then
      printf '%s: Eicar-Test-Signature FOUND\n' "$f"
      infected=1
    fi
  done < "$filelist"
fi
exit "$infected"
EOF

  cat > "${MOCK_BIN}/freshclam" <<'EOF'
#!/usr/bin/env bash
printf 'freshclam %s\n' "$*" >> "${MOCK_LOG_DIR}/freshclam.log"
exit 0
EOF

  cat > "${MOCK_BIN}/fangfrisch" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/fangfrisch.log"
for arg in "$@"; do
  if [[ "$arg" == "initdb" ]]; then
    mkdir -p "${CG_ROOT_PREFIX}/var/lib/fangfrisch"
    touch "${CG_ROOT_PREFIX}/var/lib/fangfrisch/db.sqlite"
  fi
done
exit 0
EOF

  cat > "${MOCK_BIN}/loginctl" <<'EOF'
#!/usr/bin/env bash
cmd="${1:-}"
shift || true
case "$cmd" in
  list-sessions)
    cat <<'SESS'
s1 1000 alice seat0
s2 1001 bob seat0
s3 1002 carol seat0
s4 1003 dave
SESS
    ;;
  show-session)
    sid="${1:-}"
    case "$sid" in
      s1) printf 'Type=x11\nState=active\nDisplay=:0\n' ;;
      s2) printf 'Type=wayland\nState=active\nDisplay=\n' ;;
      s3) printf 'Type=x11\nState=active\nDisplay=:1\n' ;;
      s4) printf 'Type=tty\nState=active\nDisplay=\n' ;;
    esac
    ;;
esac
EOF

  cat > "${MOCK_BIN}/notify-send" <<'EOF'
#!/usr/bin/env bash
printf 'USER=%s UID=%s ARGS=%s\n' "${CG_NOTIFY_USER:-unknown}" "${CG_NOTIFY_UID:-unknown}" "$*" >> "${MOCK_LOG_DIR}/notify-send.log"
exit 0
EOF

  cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/systemctl.log"
cmd="${1:-}"
case "$cmd" in
  is-active)
    printf 'inactive\n'
    exit 3
    ;;
  *)
    exit 0
    ;;
esac
EOF

  cat > "${MOCK_BIN}/apt-get" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/apt-get.log"
exit 0
EOF

  cat > "${MOCK_BIN}/nproc" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${MOCK_NPROC:-2}"
EOF

  chmod +x \
    "${MOCK_BIN}/clamscan" \
    "${MOCK_BIN}/freshclam" \
    "${MOCK_BIN}/fangfrisch" \
    "${MOCK_BIN}/loginctl" \
    "${MOCK_BIN}/notify-send" \
    "${MOCK_BIN}/systemctl" \
    "${MOCK_BIN}/apt-get" \
    "${MOCK_BIN}/nproc"
}

setup_mocks
export PATH="${MOCK_BIN}:${PATH}"
export MOCK_LOG_DIR
export NO_COLOR=1

# ------------------------------------------------------------------------------
# Preparar sandbox multi-usuario con batería/AC y sesiones D-Bus simuladas
# ------------------------------------------------------------------------------
SB="${TEST_TMP}/sb"
mkdir -p \
  "${SB}/proc" \
  "${SB}/sys/class/power_supply/BAT0" \
  "${SB}/sys/class/power_supply/AC0" \
  "${SB}/etc/clamguard" \
  "${SB}/var/lib/clamguard" \
  "${SB}/var/lib/clamav" \
  "${SB}/tmp" \
  "${SB}/home/alice/.config/clamguard" \
  "${SB}/home/alice/proyecto/node_modules" \
  "${SB}/home/bob/.config/clamguard" \
  "${SB}/home/carol/.config/clamguard" \
  "${SB}/home/dave/.config/clamguard" \
  "${SB}/run/user/1000" \
  "${SB}/run/user/1001" \
  "${SB}/run/user/1002" \
  "${SB}/run/user/1003"

printf 'MemTotal:       8192000 kB\n' > "${SB}/proc/meminfo"
printf 'Battery\n' > "${SB}/sys/class/power_supply/BAT0/type"
printf 'Charging\n' > "${SB}/sys/class/power_supply/BAT0/status"
printf 'Mains\n' > "${SB}/sys/class/power_supply/AC0/type"
printf '1\n' > "${SB}/sys/class/power_supply/AC0/online"

# Buses D-Bus simulados para las 4 sesiones
touch "${SB}/run/user/1000/bus" "${SB}/run/user/1001/bus" "${SB}/run/user/1002/bus" "${SB}/run/user/1003/bus"

# Preferencias Zero-Trust por usuario
printf 'CG_USER_NOTIFY_LEVEL="all"\n' > "${SB}/home/alice/.config/clamguard/user.conf"
printf 'CG_USER_NOTIFY_LEVEL="threats-only"\n' > "${SB}/home/bob/.config/clamguard/user.conf"
printf 'CG_USER_NOTIFY_LEVEL="silent"\n' > "${SB}/home/carol/.config/clamguard/user.conf"
printf 'CG_USER_NOTIFY_LEVEL="all"\n' > "${SB}/home/dave/.config/clamguard/user.conf"

# Configurar rol dev en el sandbox
cp "${REPO_ROOT}/etc/config.conf" "${SB}/etc/clamguard/config.conf"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" role apply dev >/dev/null

# ------------------------------------------------------------------------------
# [1/5] Escaneo incremental por timestamp persistente + exclusiones de rol + cuarentena + notificaciones
# ------------------------------------------------------------------------------
printf '\n=== [1/5] Incremental por marca de tiempo persistente (last_incremental.ts), rol dev y cuarentena ===\n'

OLD_FILE="${SB}/home/alice/antiguo_limpio.txt"
NEW_CLEAN="${SB}/home/alice/nuevo_limpio.txt"
NEW_INFECTED="${SB}/home/alice/nuevo: infectado.exe"
EXCLUDED_INFECTED="${SB}/home/alice/proyecto/node_modules/ignorado.js"
REF_TS="${SB}/var/lib/clamguard/last_incremental.ts"

printf 'archivo antiguo\n' > "$OLD_FILE"
printf 'archivo nuevo limpio\n' > "$NEW_CLEAN"
printf 'MOCK-VIRUS-SIG-001\n' > "$NEW_INFECTED"
printf 'MOCK-VIRUS-SIG-IGNORED\n' > "$EXCLUDED_INFECTED"
printf '2026-12-23T10:00:00Z\n' > "$REF_TS"

touch -d '2026-12-20T10:00:00Z' "$OLD_FILE"
touch -d '2026-12-23T10:00:00Z' "$REF_TS"
touch -d '2026-12-24T10:00:00Z' "$NEW_CLEAN" "$NEW_INFECTED" "$EXCLUDED_INFECTED"

: > "${MOCK_LOG_DIR}/clamscan_files.log"
: > "${MOCK_LOG_DIR}/notify-send.log"

CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" scan incremental >/dev/null

assert_file_not_contains "${MOCK_LOG_DIR}/clamscan_files.log" "$OLD_FILE" "Incremental omite archivo anterior a last_incremental.ts"
assert_file_not_contains "${MOCK_LOG_DIR}/clamscan_files.log" "$EXCLUDED_INFECTED" "Incremental respeta exclusión node_modules del rol dev"
assert_file_contains "${MOCK_LOG_DIR}/clamscan_files.log" "$NEW_CLEAN" "Incremental escanea archivo limpio posterior al timestamp"
assert_file_contains "${MOCK_LOG_DIR}/clamscan_files.log" "$NEW_INFECTED" "Incremental escanea archivo infectado (con ':' en nombre)"
assert_file_not_exists "$NEW_INFECTED" "Archivo infectado fue movido a cuarentena TSV v1"

MANIFEST="${SB}/var/quarantine/clamguard/manifest.tsv"
assert_file_exists "$MANIFEST" "manifest.tsv creado tras detección incremental"
assert_eq "1" "$(awk -F'\t' 'NR>1 && $12=="quarantined"{c++} END{print c+0}' "$MANIFEST")" "1 amenaza activa registrada en manifest.tsv"

# Verificar actualización de last_incremental.ts y reflejo en status --json
assert_not_contains "$(cat "$REF_TS")" "2026-12-23T10:00:00Z" "last_incremental.ts actualizado tras escaneo exitoso"
STATUS_JSON="$(CG_ROOT_PREFIX="$SB" "$CLI" status --json)"
assert_not_contains "$STATUS_JSON" '"last_scan": "never"' "status --json reporta marca temporal del último escaneo"

# Verificar notificaciones multi-sesión loginctl en evento de amenaza
assert_file_contains "${MOCK_LOG_DIR}/notify-send.log" "USER=alice UID=1000" "Notificación amenaza enviada a alice (x11, all)"
assert_file_contains "${MOCK_LOG_DIR}/notify-send.log" "USER=bob UID=1001" "Notificación amenaza enviada a bob (wayland, threats-only)"
assert_file_contains "${MOCK_LOG_DIR}/notify-send.log" "USER=carol UID=1002" "Notificación crítica de amenaza entregada a carol incluso en silent (HotFix 020 / ADR-017)"
assert_file_not_contains "${MOCK_LOG_DIR}/notify-send.log" "USER=dave" "Sesión TTY no gráfica (dave) ignorada"

# ------------------------------------------------------------------------------
# [2/5] Notificaciones en escaneo limpio (solo USER_NOTIFY_LEVEL=all)
# ------------------------------------------------------------------------------
printf '\n=== [2/5] Filtrado CG_USER_NOTIFY_LEVEL en escaneo limpio ===\n'

: > "${MOCK_LOG_DIR}/notify-send.log"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" scan incremental >/dev/null

assert_file_contains "${MOCK_LOG_DIR}/notify-send.log" "USER=alice UID=1000" "Notificación informativa enviada a alice (all)"
assert_file_not_contains "${MOCK_LOG_DIR}/notify-send.log" "USER=bob" "Notificación informativa suprimida para bob (threats-only)"
assert_file_not_contains "${MOCK_LOG_DIR}/notify-send.log" "USER=carol" "Notificación informativa suprimida para carol (silent)"

# ------------------------------------------------------------------------------
# [3/5] Aplazamiento automático en batería (ON_BATTERY_DEFER=true + ON_AC=false)
# ------------------------------------------------------------------------------
printf '\n=== [3/5] Aplazamiento automático en batería y recuperación al conectar AC ===\n'

printf 'Discharging\n' > "${SB}/sys/class/power_supply/BAT0/status"
printf '0\n' > "${SB}/sys/class/power_supply/AC0/online"
printf '2026-12-23T12:00:00Z\n' > "$REF_TS"
touch -d '2026-12-23T12:00:00Z' "$REF_TS"

DEFERRED_FILE="${SB}/home/alice/pendiente_bateria.txt"
printf 'archivo creado en bateria\n' > "$DEFERRED_FILE"
touch -d '2026-12-24T15:00:00Z' "$DEFERRED_FILE"

: > "${MOCK_LOG_DIR}/clamscan_files.log"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" scan incremental >/dev/null

assert_eq "0" "$(wc -l < "${MOCK_LOG_DIR}/clamscan_files.log" | tr -d ' ')" "En batería no se invoca clamscan"
assert_eq "2026-12-23T12:00:00Z" "$(cat "$REF_TS")" "En batería no se sobrescribe last_incremental.ts"

# Conectar AC y re-ejecutar
printf 'Charging\n' > "${SB}/sys/class/power_supply/BAT0/status"
printf '1\n' > "${SB}/sys/class/power_supply/AC0/online"

CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" scan incremental >/dev/null
assert_file_contains "${MOCK_LOG_DIR}/clamscan_files.log" "$DEFERRED_FILE" "Al conectar AC se escanea el archivo que había quedado pendiente"

# ------------------------------------------------------------------------------
# [4/5] Gestión de firmas (`signatures`) y Autoprueba E2E (`self-test`)
# ------------------------------------------------------------------------------
printf '\n=== [4/5] Firmas (status/update/fangfrisch-sync) y Self-Test EICAR E2E ===\n'

printf 'FAKECVD\n' > "${SB}/var/lib/clamav/main.cvd"
printf 'FAKECLD\n' > "${SB}/var/lib/clamav/daily.cld"

SIG_OUT="$(CG_ROOT_PREFIX="$SB" "$CLI" signatures status)"
assert_contains "$SIG_OUT" "main.cvd" "signatures status (sin root) lista main.cvd"
assert_contains "$SIG_OUT" "daily.cld" "signatures status (sin root) lista daily.cld"

: > "${MOCK_LOG_DIR}/freshclam.log"
: > "${MOCK_LOG_DIR}/fangfrisch.log"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" signatures update >/dev/null
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" signatures fangfrisch-sync >/dev/null
assert_file_contains "${MOCK_LOG_DIR}/freshclam.log" "freshclam" "signatures update invoca freshclam"
assert_file_contains "${MOCK_LOG_DIR}/fangfrisch.log" "refresh" "signatures fangfrisch-sync invoca fangfrisch refresh"

BEFORE_ACTIVE="$(awk -F'\t' 'NR>1 && $12=="quarantined"{c++} END{print c+0}' "$MANIFEST")"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" self-test >/dev/null
AFTER_ACTIVE="$(awk -F'\t' 'NR>1 && $12=="quarantined"{c++} END{print c+0}' "$MANIFEST")"
RESTORED_COUNT="$(awk -F'\t' 'NR>1 && $12=="restored"{c++} END{print c+0}' "$MANIFEST")"

assert_eq "$BEFORE_ACTIVE" "$AFTER_ACTIVE" "self-test no deja blobs activos en cuarentena"
if (( RESTORED_COUNT >= 1 )); then
  pass "self-test EICAR registró ciclo completo isolate -> verify -> restore (${RESTORED_COUNT} restaurado)"
else
  fail "self-test EICAR no registró estado restored en manifest.tsv"
fi

# ------------------------------------------------------------------------------
# [5/5] Renderizado adaptativo de unidades systemd en install y limpieza en uninstall
# ------------------------------------------------------------------------------
printf '\n=== [5/5] Unidades systemd adaptativas (Mini-PC 2 cores -> CPUQuota=25%%) ===\n'

SB_SYS="${TEST_TMP}/sb_sys"
mkdir -p "${SB_SYS}/proc" "${SB_SYS}/sys/class/power_supply"
printf 'MemTotal:       4194304 kB\n' > "${SB_SYS}/proc/meminfo"

: > "${MOCK_LOG_DIR}/systemctl.log"
CG_ROOT_PREFIX="$SB_SYS" CG_ALLOW_NONROOT_SANDBOX=1 MOCK_NPROC=2 \
  "$CLI" install --profile ligero --role office --yes >/dev/null

INC_SVC="${SB_SYS}/etc/systemd/system/clamguard-incremental.service"
WK_SVC="${SB_SYS}/etc/systemd/system/clamguard-weekly.service"
INC_TMR="${SB_SYS}/etc/systemd/system/clamguard-incremental.timer"
WK_TMR="${SB_SYS}/etc/systemd/system/clamguard-weekly.timer"

assert_file_exists "$INC_SVC" "install despliega clamguard-incremental.service"
assert_file_exists "$WK_SVC" "install despliega clamguard-weekly.service"
assert_file_exists "$INC_TMR" "install despliega clamguard-incremental.timer"
assert_file_exists "$WK_TMR" "install despliega clamguard-weekly.timer"
assert_file_contains "$INC_SVC" "CPUQuota=25%" "incremental.service renderizado con CPUQuota=25% (Mini-PC 2 cores)"
assert_file_contains "$INC_SVC" "Nice=19" "incremental.service renderizado con Nice=19"
assert_file_contains "$INC_SVC" "IOSchedulingClass=idle" "incremental.service renderizado con IOSchedulingClass=idle"
assert_file_contains "${MOCK_LOG_DIR}/systemctl.log" "enable --now clamguard-incremental.timer clamguard-weekly.timer" "install habilita ambos timers systemd"

CG_ROOT_PREFIX="$SB_SYS" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" uninstall >/dev/null
assert_file_not_exists "$INC_SVC" "uninstall elimina clamguard-incremental.service"
assert_file_not_exists "$WK_TMR" "uninstall elimina clamguard-weekly.timer"

TESTS_RUN="$(wc -l < "$RESULTS_FILE" | tr -d ' ')"
TESTS_FAILED="$(grep -c '^FAIL$' "$RESULTS_FILE" || true)"

printf '\n------------------------------------------------------------\n'
printf 'Resumen Fase 003 Sandbox Tests: %d ejecutados, %d fallidos\n' "$TESTS_RUN" "$TESTS_FAILED"
printf -- '------------------------------------------------------------\n'

if (( TESTS_FAILED > 0 )); then
  exit 1
fi
exit 0
