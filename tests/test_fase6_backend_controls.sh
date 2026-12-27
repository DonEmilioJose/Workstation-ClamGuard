#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase6_backend_controls.sh — Suite Sandbox Fase 006 (Zero-sudo)
# Valida: Telemetría viva X/N + DAC + historial 50 filas, Pausa multinivel,
#         Whitelist criptográfica .fp, Caducidad firmas 72h, User Policy tray,
#         Doble Polkit (auth_self_keep + auth_admin_keep) y pkg_manager.
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX="$(mktemp -d /tmp/cg_fase6_sandbox.XXXXXX)"
MOCK_BIN="${SANDBOX}/mock_bin"
RESULTS_FILE="${SANDBOX}/results.log"
: > "$RESULTS_FILE"

cleanup() {
  rm -rf "$SANDBOX"
}
trap cleanup EXIT

pass() {
  printf 'PASS\t%s\n' "$1" >> "$RESULTS_FILE"
  printf '  [PASS] %s\n' "$1"
}

fail() {
  printf 'FAIL\t%s\n' "$1" >> "$RESULTS_FILE"
  printf '  [FAIL] %s\n' "$1" >&2
}

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [[ "$expected" == "$actual" ]]; then
    pass "$msg"
  else
    fail "$msg (esperado='${expected}', obtenido='${actual}')"
  fi
}

assert_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    pass "$msg"
  else
    fail "$msg (no contiene '${needle}')"
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    pass "$msg"
  else
    fail "$msg (contiene cadena prohibida '${needle}')"
  fi
}

# ------------------------------------------------------------------------------
# Preparar entorno sandbox y mocks
# ------------------------------------------------------------------------------
mkdir -p "$MOCK_BIN" \
  "${SANDBOX}/etc/clamguard" \
  "${SANDBOX}/etc/clamav" \
  "${SANDBOX}/var/lib/clamav" \
  "${SANDBOX}/var/lib/clamguard/quarantine/vault" \
  "${SANDBOX}/var/log/clamguard" \
  "${SANDBOX}/var/tmp/clamguard" \
  "${SANDBOX}/run/lock" \
  "${SANDBOX}/home/alice/Documentos" \
  "${SANDBOX}/home/alice/.config/clamguard" \
  "${SANDBOX}/home/alice/.cache/clamguard" \
  "${SANDBOX}/media/alice/MI_USB" \
  "${SANDBOX}/tmp"

cp "${REPO_ROOT}/etc/config.conf" "${SANDBOX}/etc/clamguard/config.conf"

SYSTEMCTL_LOG="${SANDBOX}/systemctl.log"
SYSTEMDRUN_LOG="${SANDBOX}/systemd_run.log"
: > "$SYSTEMCTL_LOG"
: > "$SYSTEMDRUN_LOG"

cat > "${MOCK_BIN}/systemctl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${SYSTEMCTL_LOG}"
case "\${1:-}" in
  is-active)
    echo "inactive"
    exit 3
    ;;
  is-enabled)
    echo "enabled"
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
EOF
chmod +x "${MOCK_BIN}/systemctl"

cat > "${MOCK_BIN}/systemd-run" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${SYSTEMDRUN_LOG}"
exit 0
EOF
chmod +x "${MOCK_BIN}/systemd-run"

cat > "${MOCK_BIN}/clamscan" <<'EOF'
#!/usr/bin/env bash
# Mock clamscan controlable por variables de entorno:
# MOCK_CLAMSCAN_SLEEP: segundos por archivo
# MOCK_CLAMSCAN_DETECT_PATTERN: substring que dispara FOUND
sleep_sec="${MOCK_CLAMSCAN_SLEEP:-0}"
detect_pat="${MOCK_CLAMSCAN_DETECT_PATTERN:-EICAR_TRIGGER}"
target=""
file_list=""
for arg in "$@"; do
  case "$arg" in
    --file-list=*) file_list="${arg#--file-list=}" ;;
    -*) ;;
    *) target="$arg" ;;
  esac
done

found=0
scan_one() {
  local f="$1"
  [[ -f "$f" ]] || return 0
  if [[ "$sleep_sec" != "0" ]]; then
    sleep "$sleep_sec"
  fi
  if grep -q "$detect_pat" "$f" 2>/dev/null; then
    printf '%s: Eicar-Signature FOUND\n' "$f"
    found=1
  else
    printf '%s: OK\n' "$f"
  fi
}

if [[ -n "$file_list" && -f "$file_list" ]]; then
  while IFS= read -r f; do
    [[ -n "$f" ]] && scan_one "$f"
  done < "$file_list"
elif [[ -d "$target" ]]; then
  while IFS= read -r -d '' f; do
    scan_one "$f"
  done < <(find "$target" -type f -print0 2>/dev/null)
elif [[ -f "$target" ]]; then
  scan_one "$target"
fi

exit "$found"
EOF
chmod +x "${MOCK_BIN}/clamscan"

cat > "${MOCK_BIN}/notify-send" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${MOCK_BIN}/notify-send"

cat > "${MOCK_BIN}/apt-get" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${MOCK_BIN}/apt-get"

cat > "${MOCK_BIN}/dpkg-query" <<'EOF'
#!/usr/bin/env bash
echo "install ok installed"
exit 0
EOF
chmod +x "${MOCK_BIN}/dpkg-query"

cat > "${MOCK_BIN}/udevadm" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${MOCK_BIN}/udevadm"

export PATH="${MOCK_BIN}:${PATH}"
export CG_ROOT_PREFIX="$SANDBOX"
export CG_ALLOW_NONROOT_SANDBOX="1"
export HOME="${SANDBOX}/home/alice"
export CG_SANDBOX_USER_HOME="${SANDBOX}/home/alice"

# shellcheck source=lib/core.sh
source "${REPO_ROOT}/lib/core.sh"
# shellcheck source=lib/activity.sh
source "${REPO_ROOT}/lib/activity.sh"
# shellcheck source=lib/pause.sh
source "${REPO_ROOT}/lib/pause.sh"
# shellcheck source=lib/whitelist.sh
source "${REPO_ROOT}/lib/whitelist.sh"
# shellcheck source=lib/user_policy.sh
source "${REPO_ROOT}/lib/user_policy.sh"
# shellcheck source=lib/quarantine.sh
source "${REPO_ROOT}/lib/quarantine.sh"
# shellcheck source=lib/scanner.sh
source "${REPO_ROOT}/lib/scanner.sh"
# shellcheck source=lib/usb_guard.sh
source "${REPO_ROOT}/lib/usb_guard.sh"

cg_init_paths
cg_load_config

printf '=== Test 1: Telemetria viva X/N, Privacidad DAC e Historial 50 filas ===\n'

printf 'documento limpio 1\n' > "${SANDBOX}/home/alice/Documentos/privado_secreto_1.txt"
printf 'documento limpio 2\n' > "${SANDBOX}/home/alice/Documentos/privado_secreto_2.txt"
printf 'documento limpio 3\n' > "${SANDBOX}/home/alice/Documentos/privado_secreto_3.txt"

MY_UID="$(id -u)"
cg_activity_start "scanning" "path" 3 "$MY_UID" "" "${SANDBOX}/home/alice/Documentos/privado_secreto_1.txt" "$$"
CG_ACT_CUR_PRIVATE_TARGET="${SANDBOX}/home/alice/Documentos/privado_secreto_2.txt"
cg_activity_progress 2 3 "$$"

PUB_CONTENT="$(cat "$CG_ACTIVITY_STATE_FILE")"
PRIV_FILE="${SANDBOX}/home/alice/.cache/clamguard/activity.state"
PRIV_CONTENT="$(cat "$PRIV_FILE")"
PUB_MODE="$(stat -c '%a' "$CG_ACTIVITY_STATE_FILE")"
PRIV_MODE="$(stat -c '%a' "$PRIV_FILE")"

assert_eq "644" "$PUB_MODE" "activity.state publico tiene permisos 0644"
assert_eq "600" "$PRIV_MODE" "activity.state privado tiene permisos 0600"
assert_contains "$PUB_CONTENT" 'CG_ACT_STATE="scanning"' "activity.state publico refleja estado scanning"
assert_contains "$PUB_CONTENT" 'CG_ACT_PUBLIC_SCOPE="/home/alice"' "activity.state publico sanitiza scope a /home/alice"
assert_not_contains "$PUB_CONTENT" "privado_secreto" "activity.state publico NO expone nombres de archivos privados"
assert_contains "$PUB_CONTENT" 'CG_ACT_CURRENT="2"' "activity.state registra CG_ACT_CURRENT=2"
assert_contains "$PUB_CONTENT" 'CG_ACT_TOTAL="3"' "activity.state registra CG_ACT_TOTAL=3"
assert_contains "$PRIV_CONTENT" "privado_secreto_2.txt" "activity.state privado 0600 SI contiene ruta privada"

cg_activity_finish "path" "/home/alice" 3 0 "clean" "$MY_UID"
PUB_AFTER="$(cat "$CG_ACTIVITY_STATE_FILE")"
assert_contains "$PUB_AFTER" 'CG_ACT_STATE="idle"' "activity.state vuelve a idle tras finalizar"

# Verificar ring buffer de 50 eventos
for i in $(seq 1 55); do
  cg_activity_record_history "path" "/home/alice" "$i" 0 "clean" "$MY_UID"
done
HIST_LINES="$(wc -l < "$CG_HISTORY_FILE")"
assert_eq "51" "$HIST_LINES" "history.tsv mantiene exactamente 50 eventos + 1 cabecera (51 lineas)"

printf '=== Test 2: Pausa Multinivel, Auto-expiracion, Aborto y Escaneo Manual ===\n'

# 2a. Pausa temporal con duracion corta y auto-expiracion
CG_PAUSE_CUSTOM_SECONDS=2 cg_pause_set "all" "15m" >/dev/null 2>&1
if cg_pause_is_active "all" && cg_pause_is_active "usb"; then
  pass "pause all activo cubre all y usb"
else
  fail "pause all deberia cubrir all y usb"
fi
sleep 3
if ! cg_pause_is_active "all"; then
  pass "pause temporal auto-expira correctamente al cumplirse epoch"
else
  fail "pause temporal debio expirar tras 3s"
fi

# 2b. Pausa scheduled until-reboot -> systemctl stop (NO disable), bloquea incremental, permite path manual
: > "$SYSTEMCTL_LOG"
cg_pause_set "scheduled" "until-reboot" >/dev/null 2>&1
SC_LOG="$(cat "$SYSTEMCTL_LOG")"
assert_contains "$SC_LOG" "stop clamguard-incremental.timer" "until-reboot usa systemctl stop sobre timer incremental"
assert_not_contains "$SC_LOG" "disable --now" "until-reboot NO usa systemctl disable --now"

# Guardar timestamp previo de incremental y verificar que no cambia al estar pausado
INC_TS_FILE="${CG_STATE_DIR}/last_incremental.ts"
mkdir -p "$CG_STATE_DIR"
printf '1700000000\n' > "$INC_TS_FILE"
touch -d '@1700000000' "$INC_TS_FILE"
cg_scan_incremental >/dev/null 2>&1
TS_AFTER="$(stat -c '%Y' "$INC_TS_FILE")"
assert_eq "1700000000" "$TS_AFTER" "scan incremental pausado NO altera last_incremental.ts"

# Escaneo manual bajo pausa scheduled DEBE ejecutarse sin bloqueo
rc_manual=0
MOCK_CLAMSCAN_SLEEP=0 cg_scan_path "${SANDBOX}/home/alice/Documentos/privado_secreto_1.txt" >/dev/null 2>&1 || rc_manual=$?
assert_eq "0" "$rc_manual" "scan path manual sigue permitido durante pausa scheduled"

# 2c. Pausa realtime permanent -> systemctl disable --now y persistencia en pause.conf
: > "$SYSTEMCTL_LOG"
cg_pause_set "realtime" "permanent" >/dev/null 2>&1
SC_LOG_PERM="$(cat "$SYSTEMCTL_LOG")"
assert_contains "$SC_LOG_PERM" "disable --now clamav-daemon" "permanent usa systemctl disable --now en clamav-daemon"
assert_contains "$(cat "$CG_PAUSE_PERSIST_FILE")" 'CG_PERM_PAUSE_REALTIME="true"' "permanent persiste en /etc/clamguard/pause.conf"

# 2d. Pausa usb bloquea cg_usb_scan
cg_pause_set "usb" "15m" >/dev/null 2>&1
printf 'EICAR_TRIGGER\n' > "${SANDBOX}/media/alice/MI_USB/test_usb.txt"
rc_usb=0
cg_usb_scan "${SANDBOX}/media/alice/MI_USB" >/dev/null 2>&1 || rc_usb=$?
assert_eq "0" "$rc_usb" "cg_usb_scan se omite limpiamente cuando usb esta pausado"
if [[ -f "${SANDBOX}/media/alice/MI_USB/test_usb.txt" ]]; then
  pass "archivo USB no fue tocado durante pausa usb"
else
  fail "archivo USB no debio cuarentenarse durante pausa usb"
fi

# 2e. Aborto inmediato de escaneo automatico al pausar all
cg_pause_resume "all" >/dev/null 2>&1
printf '1700000000\n' > "$INC_TS_FILE"
touch -d '@1700000000' "$INC_TS_FILE"
MOCK_CLAMSCAN_SLEEP=2 cg_scan_incremental --force-battery >/dev/null 2>&1 &
INC_PID=$!
sleep 0.6
cg_pause_set "all" "15m" >/dev/null 2>&1
rc_inc_wait=0
wait "$INC_PID" 2>/dev/null || rc_inc_wait=$?
TS_AFTER_ABORT="$(stat -c '%Y' "$INC_TS_FILE")"
assert_eq "1700000000" "$TS_AFTER_ABORT" "aborto de incremental por pausa NO actualiza last_incremental.ts"

# 2f. Resume restaura todo
cg_pause_resume "all" >/dev/null 2>&1
if ! cg_pause_is_active "all" && ! cg_pause_is_active "realtime" && ! cg_pause_is_active "usb" && ! cg_pause_is_active "scheduled"; then
  pass "pause resume all limpia pausas temporales y permanentes"
else
  fail "pause resume all dejo alguna pausa activa"
fi

printf '=== Test 3: Whitelist Criptografica SHA-256 (.fp) y Re-cuarentena tras mutacion ===\n'

FP_TEST_FILE="${SANDBOX}/home/alice/Documentos/falso_positivo.bin"
printf 'EICAR_TRIGGER_ORIGINAL_CONTENT\n' > "$FP_TEST_FILE"
ORIG_SHA="$(sha256sum "$FP_TEST_FILE" | awk '{print $1}')"
ORIG_SIZE="$(stat -c '%s' "$FP_TEST_FILE")"

QID_OUT="$(cg_quarantine_isolate "$FP_TEST_FILE" "Eicar-Signature" 2>&1 || true)"
QID="$(printf '%s\n' "$QID_OUT" | sed -n 's/.*QID=\([A-Za-z0-9-]*\).*/\1/p' | tail -n1)"
if [[ ! -f "$FP_TEST_FILE" && -n "$QID" ]]; then
  pass "archivo aislado en cuarentena con QID=${QID}"
else
  fail "fallo aislamiento previo a whitelist trust-qid"
fi

cg_whitelist_trust_qid "$QID" "MiFalsoPositivo" >/dev/null 2>&1
if [[ -f "$FP_TEST_FILE" ]]; then
  pass "whitelist trust-qid restaura el archivo original"
else
  fail "whitelist trust-qid no restauro el archivo original"
fi

FP_LINE="$(cat "$CG_CLAMAV_FP_FILE" 2>/dev/null || true)"
assert_eq "${ORIG_SHA}:${ORIG_SIZE}:Eicar-Signature" "$FP_LINE" "clamguard-local.fp contiene formato nativo <SHA256>:<SIZE>:<LABEL>"

# Re-escaneo del archivo intacto: debe ser omitido (no re-cuarentenado)
rc_wl=0
MOCK_CLAMSCAN_SLEEP=0 cg_scan_path "$FP_TEST_FILE" >/dev/null 2>&1 || rc_wl=$?
if [[ -f "$FP_TEST_FILE" ]]; then
  pass "re-escaneo de archivo intacto en whitelist NO re-cuarentena"
else
  fail "archivo en whitelist fue re-cuarentenado indebidamente"
fi

# Modificar 1 byte -> hash cambia -> re-cuarentena inmediata
printf 'X' >> "$FP_TEST_FILE"
rc_mut=0
MOCK_CLAMSCAN_SLEEP=0 cg_scan_path "$FP_TEST_FILE" >/dev/null 2>&1 || rc_mut=$?
if [[ ! -f "$FP_TEST_FILE" ]]; then
  pass "modificar 1 byte invalida whitelist y re-cuarentena inmediatamente"
else
  fail "archivo modificado 1 byte debio ser re-cuarentenado"
fi

# Revocar de whitelist
cg_whitelist_remove "$ORIG_SHA" >/dev/null 2>&1
if [[ ! -f "$CG_CLAMAV_FP_FILE" ]] && ! cg_whitelist_is_trusted_sha256 "$ORIG_SHA"; then
  pass "whitelist remove revoca hash y elimina .fp vacio"
else
  fail "whitelist remove no revoco correctamente el hash"
fi

printf '=== Test 4: Caducidad de Firmas (72h) en status --json ===\n'

# 4a. 0 archivos de firmas -> stale: true
rm -f "${SANDBOX}/var/lib/clamav/"*.cvd "${SANDBOX}/var/lib/clamav/"*.cld
JSON_EMPTY="$("${REPO_ROOT}/bin/clamguard" status --json)"
assert_contains "$JSON_EMPTY" '"stale": true' "status --json reporta stale:true sin bases de firmas"
assert_contains "$JSON_EMPTY" '"max_age_hours": 72' "status --json reporta max_age_hours:72"

# 4b. Firma con >72h (80 horas atras) -> stale: true
printf 'dummy-db\n' > "${SANDBOX}/var/lib/clamav/daily.cld"
touch -d '80 hours ago' "${SANDBOX}/var/lib/clamav/daily.cld"
JSON_OLD="$("${REPO_ROOT}/bin/clamguard" status --json)"
assert_contains "$JSON_OLD" '"stale": true' "status --json reporta stale:true con daily.cld >72h"

# 4c. Firma fresca -> stale: false
touch "${SANDBOX}/var/lib/clamav/daily.cld"
JSON_FRESH="$("${REPO_ROOT}/bin/clamguard" status --json)"
assert_contains "$JSON_FRESH" '"stale": false' "status --json reporta stale:false con daily.cld reciente"
assert_contains "$JSON_FRESH" '"pause": {' "status --json incluye bloque pause"
assert_contains "$JSON_FRESH" '"activity": {' "status --json incluye bloque activity"

printf '=== Test 5: Preferencias de Usuario (user_policy.sh) ===\n'

rm -f "${SANDBOX}/home/alice/.config/clamguard/user.conf"
cg_user_policy_load "$HOME"
assert_eq "always" "$CG_EFF_USER_TRAY_MODE" "valor por defecto CG_EFF_USER_TRAY_MODE=always"
assert_eq "color" "$CG_EFF_USER_TRAY_ICON_STYLE" "valor por defecto CG_EFF_USER_TRAY_ICON_STYLE=color"

cg_user_policy_save_key "$HOME" "CG_USER_TRAY_MODE" "activity-only"
cg_user_policy_save_key "$HOME" "CG_USER_TRAY_ICON_STYLE" "symbolic"
cg_user_policy_save_key "$HOME" "CG_USER_NOTIFY_LEVEL" "threats-only"
UP_MODE="$(stat -c '%a' "${SANDBOX}/home/alice/.config/clamguard/user.conf")"
assert_eq "600" "$UP_MODE" "user.conf se guarda con permisos 0600"

cg_user_policy_load "$HOME"
assert_eq "activity-only" "$CG_EFF_USER_TRAY_MODE" "CG_USER_TRAY_MODE=activity-only persistido y recargado"
assert_eq "symbolic" "$CG_EFF_USER_TRAY_ICON_STYLE" "CG_USER_TRAY_ICON_STYLE=symbolic persistido y recargado"
assert_eq "threats-only" "$CG_EFF_USER_NOTIFY_LEVEL" "CG_USER_NOTIFY_LEVEL=threats-only persistido y recargado"

printf '=== Test 6: Doble Polkit (pkexec usuario + admin-pkexec + policy + pkg_manager) ===\n'

# 6a. Verificar XML de Polkit
POLICY_XML="$(cat "${REPO_ROOT}/etc/polkit/org.clamguard.policy")"
assert_contains "$POLICY_XML" 'org.clamguard.pkexec' "policy XML declara accion usuario org.clamguard.pkexec"
assert_contains "$POLICY_XML" 'auth_self_keep' "policy XML usa auth_self_keep para accion usuario"
assert_contains "$POLICY_XML" 'org.clamguard.admin' "policy XML declara accion admin org.clamguard.admin"
assert_contains "$POLICY_XML" 'auth_admin_keep' "policy XML usa auth_admin_keep para accion admin"
assert_contains "$POLICY_XML" 'clamguard-admin-pkexec' "policy XML enlaza clamguard-admin-pkexec"

# 6b. clamguard-pkexec: quarantine-isolate-own con Base64URL
OWN_FILE="${SANDBOX}/home/alice/Documentos/mi_archivo_sospechoso.txt"
printf 'contenido sospechoso\n' > "$OWN_FILE"
OWN_UID="$(stat -c '%u' "$OWN_FILE")"
OTHER_UID="$((OWN_UID + 1))"
B64_OWN="$(cg_b64url_encode "$OWN_FILE")"

# Bloquear usuario distinto (126)
rc_other=0
PKEXEC_UID="$OTHER_UID" "${REPO_ROOT}/bin/clamguard-pkexec" quarantine-isolate-own "$B64_OWN" "ManualSuspect" >/dev/null 2>&1 || rc_other=$?
assert_eq "126" "$rc_other" "clamguard-pkexec bloquea quarantine-isolate-own para UID distinto (126)"

# Permitir propietario real (0)
rc_own=0
PKEXEC_UID="$OWN_UID" "${REPO_ROOT}/bin/clamguard-pkexec" quarantine-isolate-own "$B64_OWN" "ManualSuspect" >/dev/null 2>&1 || rc_own=$?
assert_eq "0" "$rc_own" "clamguard-pkexec permite quarantine-isolate-own al propietario real (0)"

# 6c. clamguard-pkexec: scan-cancel-own bloquea cancelar escaneo activo de UID 0
sleep 15 &
LIVE_ROOT_PID=$!
cg_activity_start "scanning" "incremental" 10 "0" "/home,/tmp" "" "$LIVE_ROOT_PID"
rc_cancel_other=0
PKEXEC_UID="$OTHER_UID" "${REPO_ROOT}/bin/clamguard-pkexec" scan-cancel-own >/dev/null 2>&1 || rc_cancel_other=$?
assert_eq "126" "$rc_cancel_other" "clamguard-pkexec bloquea scan-cancel-own de escaneo ajeno/root (126)"

# Inyeccion .. rechazada (64 = EX_USAGE)
rc_inj=0
PKEXEC_UID="$OWN_UID" "${REPO_ROOT}/bin/clamguard-pkexec" quarantine-isolate-own "../etc/passwd" >/dev/null 2>&1 || rc_inj=$?
assert_eq "64" "$rc_inj" "clamguard-pkexec rechaza argumentos con .. (64)"

# 6d. clamguard-admin-pkexec: acciones administrativas
rc_adm_pause=0
PKEXEC_UID="$OWN_UID" "${REPO_ROOT}/bin/clamguard-admin-pkexec" pause-set usb 15m >/dev/null 2>&1 || rc_adm_pause=$?
assert_eq "0" "$rc_adm_pause" "clamguard-admin-pkexec ejecuta pause-set usb 15m"

rc_adm_resume=0
PKEXEC_UID="$OWN_UID" "${REPO_ROOT}/bin/clamguard-admin-pkexec" pause-resume all >/dev/null 2>&1 || rc_adm_resume=$?
assert_eq "0" "$rc_adm_resume" "clamguard-admin-pkexec ejecuta pause-resume all"

rc_adm_role=0
PKEXEC_UID="$OWN_UID" "${REPO_ROOT}/bin/clamguard-admin-pkexec" role-apply dev >/dev/null 2>&1 || rc_adm_role=$?
assert_eq "0" "$rc_adm_role" "clamguard-admin-pkexec ejecuta role-apply dev"

rc_adm_cancel=0
PKEXEC_UID="$OWN_UID" "${REPO_ROOT}/bin/clamguard-admin-pkexec" scan-cancel-any >/dev/null 2>&1 || rc_adm_cancel=$?
assert_eq "0" "$rc_adm_cancel" "clamguard-admin-pkexec permite scan-cancel-any sobre escaneo root"
kill "$LIVE_ROOT_PID" 2>/dev/null || true
wait "$LIVE_ROOT_PID" 2>/dev/null || true

rc_adm_bad=0
PKEXEC_UID="$OWN_UID" "${REPO_ROOT}/bin/clamguard-admin-pkexec" pause-set "all;id" 15m >/dev/null 2>&1 || rc_adm_bad=$?
assert_eq "64" "$rc_adm_bad" "clamguard-admin-pkexec rechaza inyeccion de caracteres (64)"

# 6e. pkg_manager.sh despliega y limpia clamguard-admin-pkexec
# shellcheck source=lib/pkg_manager.sh
source "${REPO_ROOT}/lib/pkg_manager.sh"
cg_pkg_install --yes --profile ligero --role dev >/dev/null 2>&1
if [[ -x "${SANDBOX}/usr/local/libexec/clamguard/clamguard-admin-pkexec" ]]; then
  pass "pkg_manager instala clamguard-admin-pkexec con permiso ejecutable"
else
  fail "pkg_manager no instalo clamguard-admin-pkexec"
fi
cg_pkg_uninstall >/dev/null 2>&1
if [[ ! -e "${SANDBOX}/usr/local/libexec/clamguard/clamguard-admin-pkexec" ]]; then
  pass "pkg_manager uninstall elimina clamguard-admin-pkexec"
else
  fail "pkg_manager uninstall no elimino clamguard-admin-pkexec"
fi

# Resumen
PASS_COUNT="$(grep -c '^PASS' "$RESULTS_FILE" || true)"
FAIL_COUNT="$(grep -c '^FAIL' "$RESULTS_FILE" || true)"
TOTAL_COUNT="$((PASS_COUNT + FAIL_COUNT))"

printf '\n==================================================\n'
printf 'Fase 006 Resultado: %d/%d PASS (%d FAIL)\n' "$PASS_COUNT" "$TOTAL_COUNT" "$FAIL_COUNT"
printf '==================================================\n'

(( FAIL_COUNT == 0 ))
