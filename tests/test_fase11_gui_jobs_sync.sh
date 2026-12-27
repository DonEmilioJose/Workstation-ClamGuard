#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase11_gui_jobs_sync.sh — Suite Sandbox Fase 011 (Zero-sudo, Headless)
# Valida: --self-check, --dump-jobs, badge multi-job X/N (+1), estado En pausa X/N
#         en escudo azul scanning, retencion visual completed (100%) y expiracion,
#         constructores Polkit 3-niveles (ops vs pkexec vs admin), preferencia
#         CG_USER_LIGHT_PARALLEL, reconexion tras crear /run/clamguard y Nemo %F.
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX="$(mktemp -d /tmp/cg_fase11_sandbox.XXXXXX)"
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

mkdir -p "$MOCK_BIN" \
  "${SANDBOX}/proc" \
  "${SANDBOX}/sys/class/power_supply" \
  "${SANDBOX}/etc/clamguard" \
  "${SANDBOX}/var/lib/clamav" \
  "${SANDBOX}/var/lib/clamguard" \
  "${SANDBOX}/var/tmp" \
  "${SANDBOX}/var/quarantine/clamguard/blobs" \
  "${SANDBOX}/home/alice/.config/clamguard" \
  "${SANDBOX}/home/alice/.cache/clamguard/jobs" \
  "${SANDBOX}/media/alice/USB_TEST" \
  "${SANDBOX}/mnt/disco_secundario"

printf 'MemTotal:       8192000 kB\n' > "${SANDBOX}/proc/meminfo"
cp "${REPO_ROOT}/etc/config.conf" "${SANDBOX}/etc/clamguard/config.conf"
printf 'fresh-db\n' > "${SANDBOX}/var/lib/clamav/daily.cld"
touch "${SANDBOX}/var/lib/clamav/daily.cld"

for cmd in systemctl systemd-run udevadm notify-send; do
  cat > "${MOCK_BIN}/${cmd}" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  is-active) echo "inactive"; exit 3 ;;
  *) exit 0 ;;
esac
EOF
  chmod +x "${MOCK_BIN}/${cmd}"
done

export PATH="${MOCK_BIN}:${PATH}"
export CG_ROOT_PREFIX="$SANDBOX"
export CG_ALLOW_NONROOT_SANDBOX="1"
export HOME="${SANDBOX}/home/alice"
export CG_SANDBOX_USER_HOME="${SANDBOX}/home/alice"
export CG_SANDBOX_CALLER_USER="alice"
export CG_SKIP_PID_CHECK="1"

CLI="${REPO_ROOT}/bin/clamguard"
TRAY="${REPO_ROOT}/desktop/clamguard-tray"
MY_UID="$(id -u)"

printf '=== Test 1: py_compile, --self-check y Nemo %%F ===\n'

if python3 -m py_compile "$TRAY"; then
  pass "python3 -m py_compile desktop/clamguard-tray limpio"
else
  fail "py_compile fallo"
fi

SELF_OUT="$(DISPLAY="" WAYLAND_DISPLAY="" "$CLI" tray --self-check)"
assert_contains "$SELF_OUT" '"ok": true' "--self-check reporta ok: true sin DISPLAY"
assert_contains "$SELF_OUT" '"control_center_tabs": 5' "--self-check mantiene 5 pestanas"

NEMO_TXT="$(cat "${REPO_ROOT}/desktop/clamguard.nemo_action")"
assert_contains "$NEMO_TXT" "Exec=/usr/local/bin/clamguard scan path %F" "nemo_action usa scan path %F sin --alert-only"

printf '=== Test 2: Creacion tardia de /run/clamguard/jobs y --dump-jobs ===\n'

# Notese que /run/clamguard NO existe al principio -> estado debe ser active y listar dispositivos
DUMP_INIT="$("$CLI" tray --dump-jobs)"
assert_contains "$DUMP_INIT" '"shield_state": "active"' "estado inicial active aun sin existir /run/clamguard"
assert_contains "$DUMP_INIT" "USB_TEST" "--dump-jobs lista USB_TEST montado"
assert_contains "$DUMP_INIT" "disco_secundario" "--dump-jobs lista disco_secundario en /mnt"

# Ahora simular aparicion tardia de /run/clamguard/jobs (como udev tras boot) con 2 jobs
mkdir -p "${SANDBOX}/var/tmp/clamguard/jobs"
NOW_EP="$(date -u '+%s')"
cat > "${SANDBOX}/var/tmp/clamguard/jobs/J-20261225120001-aaaaaa.state" <<EOF
CG_JOB_SCHEMA="1"
CG_JOB_ID="J-20261225120001-aaaaaa"
CG_JOB_STATE="scanning"
CG_JOB_PHASE_LABEL="Escaneando"
CG_JOB_SCAN_TYPE="usb"
CG_JOB_CURRENT="45"
CG_JOB_TOTAL="120"
CG_JOB_SUPER_PID="$$"
CG_JOB_ENGINE_PID="$$"
CG_JOB_OWNER_UID="0"
CG_JOB_SESSION_USER="alice"
CG_JOB_PUBLIC_SCOPE="USB:USB_TEST"
CG_JOB_STARTED_ISO="2026-12-25T12:00:01Z"
CG_JOB_STARTED_EPOCH="$((NOW_EP - 5))"
CG_JOB_UPDATED_EPOCH="${NOW_EP}"
CG_JOB_PAUSED_EPOCH="0"
CG_JOB_HOLD_UNTIL_EPOCH="0"
CG_JOB_RESULT=""
EOF
cat > "${SANDBOX}/var/tmp/clamguard/jobs/J-20261225120002-bbbbbb.state" <<EOF
CG_JOB_SCHEMA="1"
CG_JOB_ID="J-20261225120002-bbbbbb"
CG_JOB_STATE="queued"
CG_JOB_PHASE_LABEL="En cola"
CG_JOB_SCAN_TYPE="path"
CG_JOB_CURRENT="0"
CG_JOB_TOTAL="10"
CG_JOB_SUPER_PID="$$"
CG_JOB_ENGINE_PID="0"
CG_JOB_OWNER_UID="${MY_UID}"
CG_JOB_SESSION_USER=""
CG_JOB_PUBLIC_SCOPE="/home/alice"
CG_JOB_STARTED_ISO="2026-12-25T12:00:02Z"
CG_JOB_STARTED_EPOCH="$((NOW_EP - 2))"
CG_JOB_UPDATED_EPOCH="${NOW_EP}"
CG_JOB_PAUSED_EPOCH="0"
CG_JOB_HOLD_UNTIL_EPOCH="0"
CG_JOB_RESULT=""
EOF

DUMP_MULTI="$("$CLI" tray --dump-jobs)"
assert_contains "$DUMP_MULTI" '"shield_state": "scanning"' "multi-job activa escudo azul scanning"
assert_contains "$DUMP_MULTI" '"label": "45/120 (+1)"' "etiqueta de bandeja muestra 45/120 (+1) con 2 tareas"

printf '=== Test 3: Estado En pausa X/N (escudo azul) y retencion visual 100%% ===\n'

rm -f "${SANDBOX}/var/tmp/clamguard/jobs/J-20261225120002-bbbbbb.state"
sed -i 's/^CG_JOB_STATE=.*/CG_JOB_STATE="scan_paused"/' "${SANDBOX}/var/tmp/clamguard/jobs/J-20261225120001-aaaaaa.state"
sed -i 's/^CG_JOB_PHASE_LABEL=.*/CG_JOB_PHASE_LABEL="En pausa"/' "${SANDBOX}/var/tmp/clamguard/jobs/J-20261225120001-aaaaaa.state"

DUMP_PAUSED="$("$CLI" tray --dump-jobs)"
assert_contains "$DUMP_PAUSED" '"shield_state": "scanning"' "analisis en pausa mantiene escudo azul scanning"
assert_contains "$DUMP_PAUSED" '"label": "En pausa 45/120"' "etiqueta muestra En pausa 45/120"

# Simular retencion visual completed (hold vigente 60s en futuro -> label 100%, escudo scanning)
NOW_EP="$(date -u '+%s')"
sed -i 's/^CG_JOB_STATE=.*/CG_JOB_STATE="completed"/' "${SANDBOX}/var/tmp/clamguard/jobs/J-20261225120001-aaaaaa.state"
sed -i "s/^CG_JOB_HOLD_UNTIL_EPOCH=.*/CG_JOB_HOLD_UNTIL_EPOCH=\"$((NOW_EP + 60))\"/" "${SANDBOX}/var/tmp/clamguard/jobs/J-20261225120001-aaaaaa.state"
DUMP_HOLD="$("$CLI" tray --dump-jobs)"
assert_contains "$DUMP_HOLD" '"shield_state": "scanning"' "retencion visual completed mantiene escudo scanning"
assert_contains "$DUMP_HOLD" '"label": "100%"' "retencion visual completed muestra 100%"

# Simular expiracion de hold -> vuelve a active
sed -i "s/^CG_JOB_HOLD_UNTIL_EPOCH=.*/CG_JOB_HOLD_UNTIL_EPOCH=\"$((NOW_EP - 5))\"/" "${SANDBOX}/var/tmp/clamguard/jobs/J-20261225120001-aaaaaa.state"
DUMP_EXPIRED="$("$CLI" tray --dump-jobs)"
assert_contains "$DUMP_EXPIRED" '"shield_state": "active"' "al expirar hold visual vuelve a active"

printf '=== Test 4: Constructores Polkit 3-Niveles y preferencia CG_USER_LIGHT_PARALLEL ===\n'

PY_CHECK="$(python3 - "$TRAY" "$MY_UID" <<'PY'
import importlib.util, importlib.machinery, sys, os
path, my_uid = sys.argv[1], int(sys.argv[2])
loader = importlib.machinery.SourceFileLoader("tray_mod", path)
spec = importlib.util.spec_from_loader("tray_mod", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

paths = mod.GuardPaths()
# 1. Propio USB de alice -> ops-pkexec (Nivel 1 sin contrasena)
cmd_usb_own = mod.build_job_control_command(paths, "pause", {"job_id": "J-20261225120001-aaaaaa", "owner_uid": 0, "scan_type": "usb", "session_user": "alice"})
assert "clamguard-ops-pkexec" in cmd_usb_own[1] and cmd_usb_own[2] == "job-pause", f"USB propio fallo: {cmd_usb_own}"

# 2. Escaneo de sistema (root, no USB de alice) -> admin-pkexec (Nivel 3)
cmd_sys = mod.build_job_control_command(paths, "pause", {"job_id": "J-20261225120001-aaaaaa", "owner_uid": 0, "scan_type": "incremental", "session_user": ""})
assert "clamguard-admin-pkexec" in cmd_sys[1] and cmd_sys[2] == "job-pause-any", f"Sistema fallo: {cmd_sys}"

# 3. Guardar preferencia CG_USER_LIGHT_PARALLEL=true y recargar
mod.save_user_prefs(paths, {"CG_USER_LIGHT_PARALLEL": "true"})
prefs = mod.parse_user_prefs(paths)
assert prefs["light_parallel"] is True, f"light_parallel no persistio: {prefs}"
print("PY_POLKIT_PREFS_OK")
PY
)"
assert_contains "$PY_CHECK" "PY_POLKIT_PREFS_OK" "constructores Polkit 3-niveles y persistencia CG_USER_LIGHT_PARALLEL verificados"

# Resumen
PASS_COUNT="$(grep -c '^PASS' "$RESULTS_FILE" || true)"
FAIL_COUNT="$(grep -c '^FAIL' "$RESULTS_FILE" || true)"
TOTAL_COUNT="$((PASS_COUNT + FAIL_COUNT))"

printf '\n==================================================\n'
printf 'Fase 011 Resultado: %d/%d PASS (%d FAIL)\n' "$PASS_COUNT" "$TOTAL_COUNT" "$FAIL_COUNT"
printf '==================================================\n'

(( FAIL_COUNT == 0 ))
