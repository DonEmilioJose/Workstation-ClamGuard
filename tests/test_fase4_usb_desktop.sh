#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase4_usb_desktop.sh — Suite de pruebas en sandbox (Fase 004)
# Valida Guardián Hotplug USB/LUKS, diálogo Zenity (confirmar / timeout / cancelar),
# límite de tamaño USB, aborto limpio al desmontar y despliegue condicional Nemo/udev.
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
# Mocks aislados (lsblk, zenity, udevadm, clamscan, loginctl, notify-send, systemctl, apt-get, nproc, fangfrisch)
# ------------------------------------------------------------------------------
setup_mocks() {
  cat > "${MOCK_BIN}/lsblk" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/lsblk.log"
if [[ -n "${MOCK_LSBLK_MOUNTPOINT:-}" ]]; then
  printf '%s\n' "$MOCK_LSBLK_MOUNTPOINT"
fi
exit 0
EOF

  cat > "${MOCK_BIN}/zenity" <<'EOF'
#!/usr/bin/env bash
printf 'USER=%s UID=%s ARGS=%s\n' "${CG_ZENITY_USER:-unknown}" "${CG_ZENITY_UID:-unknown}" "$*" >> "${MOCK_LOG_DIR}/zenity.log"
exit "${MOCK_ZENITY_RC:-0}"
EOF

  cat > "${MOCK_BIN}/udevadm" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/udevadm.log"
exit 0
EOF

  cat > "${MOCK_BIN}/clamscan" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/clamscan_cmd.log"
if [[ -n "${MOCK_CLAMSCAN_SLEEP:-}" ]]; then
  sleep "${MOCK_CLAMSCAN_SLEEP}"
fi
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
    if [[ -r "$f" ]] && grep -qE 'MOCK-USB-VIRUS|EICAR-STANDARD-ANTIVIRUS-TEST-FILE' "$f" 2>/dev/null; then
      printf '%s: Win.USB.Autorun.Test FOUND\n' "$f"
      infected=1
    fi
  done < "$filelist"
fi
exit "$infected"
EOF

  cat > "${MOCK_BIN}/loginctl" <<'EOF'
#!/usr/bin/env bash
if [[ "${MOCK_LOGINCTL_EMPTY:-0}" == "1" ]]; then
  exit 0
fi
cmd="${1:-}"
shift || true
case "$cmd" in
  list-sessions)
    printf 's1 1000 alice seat0\n'
    ;;
  show-session)
    printf 'Type=x11\nState=active\nDisplay=:0\n'
    ;;
esac
EOF

  cat > "${MOCK_BIN}/notify-send" <<'EOF'
#!/usr/bin/env bash
printf 'USER=%s ARGS=%s\n' "${CG_NOTIFY_USER:-unknown}" "$*" >> "${MOCK_LOG_DIR}/notify-send.log"
exit 0
EOF

  cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/systemctl.log"
[[ "${1:-}" == "is-active" ]] && { printf 'inactive\n'; exit 3; }
exit 0
EOF

  cat > "${MOCK_BIN}/apt-get" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

  cat > "${MOCK_BIN}/nproc" <<'EOF'
#!/usr/bin/env bash
printf '4\n'
EOF

  cat > "${MOCK_BIN}/fangfrisch" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

  chmod +x \
    "${MOCK_BIN}/lsblk" \
    "${MOCK_BIN}/zenity" \
    "${MOCK_BIN}/udevadm" \
    "${MOCK_BIN}/clamscan" \
    "${MOCK_BIN}/loginctl" \
    "${MOCK_BIN}/notify-send" \
    "${MOCK_BIN}/systemctl" \
    "${MOCK_BIN}/apt-get" \
    "${MOCK_BIN}/nproc" \
    "${MOCK_BIN}/fangfrisch"
}

setup_mocks
export PATH="${MOCK_BIN}:${PATH}"
export MOCK_LOG_DIR
export NO_COLOR=1

# Sandbox principal USB/LUKS
SB="${TEST_TMP}/sb_usb"
mkdir -p \
  "${SB}/proc" \
  "${SB}/sys/class/power_supply" \
  "${SB}/dev" \
  "${SB}/etc/clamguard" \
  "${SB}/run/user/1000" \
  "${SB}/home/alice/.config/clamguard" \
  "${SB}/media/alice/LUKS_SECRETO" \
  "${SB}/media/alice/USB_SOLO_ALERTA" \
  "${SB}/media/alice/USB_SIZE" \
  "${SB}/media/alice/USB_EXTRACT"

printf 'MemTotal:       8192000 kB\n' > "${SB}/proc/meminfo"
cp "${REPO_ROOT}/etc/config.conf" "${SB}/etc/clamguard/config.conf"
touch "${SB}/run/user/1000/bus" "${SB}/dev/dm-0"
printf 'CG_USER_NOTIFY_LEVEL="all"\n' > "${SB}/home/alice/.config/clamguard/user.conf"

# ------------------------------------------------------------------------------
# [1/5] Volumen USB/LUKS (dm-0) con confirmación Zenity (rc=0) -> cuarentena ORIGIN_TYPE=usb
# ------------------------------------------------------------------------------
printf '\n=== [1/5] USB/LUKS (dm-0) + Confirmación Zenity (rc=0) -> Cuarentena ORIGIN_TYPE=usb ===\n'

LUKS_CLEAN="${SB}/media/alice/LUKS_SECRETO/contrato.pdf"
LUKS_INF="${SB}/media/alice/LUKS_SECRETO/autorun_malicioso.exe"
printf 'documento limpio\n' > "$LUKS_CLEAN"
printf 'MOCK-USB-VIRUS-LUKS\n' > "$LUKS_INF"

: > "${MOCK_LOG_DIR}/zenity.log"
: > "${MOCK_LOG_DIR}/notify-send.log"

CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 \
  MOCK_LSBLK_MOUNTPOINT="${SB}/media/alice/LUKS_SECRETO" \
  MOCK_ZENITY_RC=0 \
  CG_USB_MOUNT_WAIT_TRIES=2 CG_USB_MOUNT_POLL_SEC=0.1 \
  "$CLI" scan usb dm-0 >/dev/null

MANIFEST="${SB}/var/quarantine/clamguard/manifest.tsv"
assert_file_contains "${MOCK_LOG_DIR}/zenity.log" "--timeout=60" "Zenity invocado con timeout configurado (60s)"
assert_file_contains "${MOCK_LOG_DIR}/zenity.log" "USER=alice" "Zenity lanzado en la sesión gráfica de alice"
assert_file_exists "$LUKS_CLEAN" "Archivo limpio en volumen LUKS permanece intacto"
assert_file_not_exists "$LUKS_INF" "Archivo infectado en LUKS movido a cuarentena tras confirmar Zenity"
assert_file_exists "$MANIFEST" "manifest.tsv creado tras cuarentena USB"
assert_eq "usb" "$(awk -F'\t' 'NR==2{print $5}' "$MANIFEST")" "ORIGIN_TYPE registrado como 'usb' en manifest.tsv"
assert_eq "quarantined" "$(awk -F'\t' 'NR==2{print $12}' "$MANIFEST")" "STATUS registrado como 'quarantined'"

# ------------------------------------------------------------------------------
# [2/5] Timeout Zenity (rc=5) y Cancelación (rc=1) -> Degradación segura a solo-alerta
# ------------------------------------------------------------------------------
printf '\n=== [2/5] Timeout Zenity (rc=5) y Cancelación (rc=1) -> Degradación segura solo-alerta ===\n'

USB_ALERT_INF="${SB}/media/alice/USB_SOLO_ALERTA/virus_no_tocar.exe"
printf 'MOCK-USB-VIRUS-ALERT\n' > "$USB_ALERT_INF"

# 2A: Timeout Zenity (rc=5)
: > "${MOCK_LOG_DIR}/notify-send.log"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 MOCK_ZENITY_RC=5 \
  "$CLI" scan usb "${SB}/media/alice/USB_SOLO_ALERTA" >/dev/null

USB_LOG="${SB}/var/log/clamav/usb-$(date -u '+%Y-%m-%d').log"
assert_file_exists "$USB_ALERT_INF" "Timeout Zenity (rc=5) deja archivo intacto en USB (solo-alerta)"
assert_file_contains "$USB_LOG" "[ALERT-ONLY-USB]" "Timeout Zenity registra [ALERT-ONLY-USB] en log"
assert_file_contains "${MOCK_LOG_DIR}/notify-send.log" "Solo Alerta" "Timeout Zenity dispara notificación crítica solo-alerta"

# 2B: Cancelación de usuario (rc=1)
: > "${MOCK_LOG_DIR}/notify-send.log"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 MOCK_ZENITY_RC=1 \
  "$CLI" scan usb "${SB}/media/alice/USB_SOLO_ALERTA" >/dev/null
assert_file_exists "$USB_ALERT_INF" "Cancelación Zenity (rc=1) deja archivo intacto en USB"

# 2C: Entorno Headless (sin sesiones loginctl) -> degradación solo-alerta
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 MOCK_LOGINCTL_EMPTY=1 \
  "$CLI" scan usb "${SB}/media/alice/USB_SOLO_ALERTA" >/dev/null
assert_file_exists "$USB_ALERT_INF" "Entorno Headless sin Zenity degrada limpiamente a solo-alerta"

# ------------------------------------------------------------------------------
# [3/5] Límite de tamaño por archivo USB (CG_USB_MAX_FILE_MB=1)
# ------------------------------------------------------------------------------
printf '\n=== [3/5] Límite de tamaño por archivo USB (CG_USB_MAX_FILE_MB=1 MiB) ===\n'

SMALL_USB="${SB}/media/alice/USB_SIZE/pequeno.txt"
BIG_USB="${SB}/media/alice/USB_SIZE/grande_2mb.iso"
printf 'archivo pequeno limpio\n' > "$SMALL_USB"
truncate -s 2M "$BIG_USB"

(
  export CG_ROOT_PREFIX="$SB"
  source "${REPO_ROOT}/lib/core.sh"
  cg_set_config_key "${SB}/etc/clamguard/config.conf" "CG_USB_MAX_FILE_MB" "1"
)

: > "${MOCK_LOG_DIR}/clamscan_files.log"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 \
  "$CLI" scan usb "${SB}/media/alice/USB_SIZE" >/dev/null

assert_file_contains "${MOCK_LOG_DIR}/clamscan_files.log" "$SMALL_USB" "Archivo <= 1 MiB es analizado en USB"
assert_file_not_contains "${MOCK_LOG_DIR}/clamscan_files.log" "$BIG_USB" "Archivo de 2 MiB es excluido por CG_USB_MAX_FILE_MB=1"

# ------------------------------------------------------------------------------
# [4/5] Aborto limpio ante desmontaje/extracción en caliente durante escaneo
# ------------------------------------------------------------------------------
printf '\n=== [4/5] Watchdog de aborto limpio al desmontar/extraer USB en caliente ===\n'

EXTRACT_FILE="${SB}/media/alice/USB_EXTRACT/datos.bin"
printf 'datos de prueba\n' > "$EXTRACT_FILE"

: > "${MOCK_LOG_DIR}/clamscan_cmd.log"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 \
  MOCK_CLAMSCAN_SLEEP=8 \
  CG_USB_WATCHDOG_INTERVAL_SEC=0.1 \
  "$CLI" scan usb "${SB}/media/alice/USB_EXTRACT" >/dev/null &
SCAN_PID=$!

for _i in $(seq 1 60); do
  [[ -s "${MOCK_LOG_DIR}/clamscan_cmd.log" ]] && break
  sleep 0.05
done
START_SEC="$(date +%s)"
rm -rf "${SB}/media/alice/USB_EXTRACT"

ABORT_RC=0
wait "$SCAN_PID" || ABORT_RC=$?
END_SEC="$(date +%s)"
ELAPSED=$(( END_SEC - START_SEC ))

assert_eq "0" "$ABORT_RC" "Escaneo USB retorna código 0 tras aborto limpio por extracción"
if (( ELAPSED < 6 )); then
  pass "Watchdog interrumpió clamscan inmediatamente tras desmontaje (${ELAPSED}s < 8s)"
else
  fail "Watchdog tardó demasiado (${ELAPSED}s); parece no haber interrumpido clamscan"
fi
assert_file_contains "$USB_LOG" "[ABORTED-UNMOUNT]" "Log registra [ABORTED-UNMOUNT] al extraer USB"

# ------------------------------------------------------------------------------
# [5/5] Despliegue condicional .nemo_action + udev + clamguard-usb@.service
# ------------------------------------------------------------------------------
printf '\n=== [5/5] Despliegue condicional .nemo_action (Cinnamon vs XFCE vs Headless) y reglas udev ===\n'

# 5A: Cinnamon/Nemo -> instala udev + usb@.service + .nemo_action
SB_NEMO="${TEST_TMP}/sb_nemo"
mkdir -p "${SB_NEMO}/proc" "${SB_NEMO}/sys/class/power_supply"
printf 'MemTotal:       8192000 kB\n' > "${SB_NEMO}/proc/meminfo"

: > "${MOCK_LOG_DIR}/udevadm.log"
CG_ROOT_PREFIX="$SB_NEMO" CG_ALLOW_NONROOT_SANDBOX=1 XDG_CURRENT_DESKTOP="X-Cinnamon" \
  "$CLI" install --profile ligero --role office --yes >/dev/null

UDEV_RULE="${SB_NEMO}/etc/udev/rules.d/99-clamguard-usb.rules"
USB_SVC="${SB_NEMO}/etc/systemd/system/clamguard-usb@.service"
NEMO_ACT="${SB_NEMO}/usr/share/nemo/actions/clamguard.nemo_action"

assert_file_exists "$UDEV_RULE" "Cinnamon: install despliega 99-clamguard-usb.rules"
assert_file_contains "$UDEV_RULE" 'ENV{DEVTYPE}=="partition"' "Regla udev cubre particiones USB"
assert_file_contains "$UDEV_RULE" 'ENV{DEVTYPE}=="disk"' "Regla udev cubre discos USB sin tabla de particiones"
assert_file_contains "$UDEV_RULE" 'ENV{DM_UUID}=="CRYPT-LUKS*"' "Regla udev cubre volúmenes cifrados LUKS"
assert_file_exists "$USB_SVC" "Cinnamon: install despliega clamguard-usb@.service"
assert_file_exists "$NEMO_ACT" "Cinnamon: install despliega clamguard.nemo_action"
assert_file_contains "${MOCK_LOG_DIR}/udevadm.log" "control --reload-rules" "install recarga reglas udevadm"

# Uninstall limpia todo
CG_ROOT_PREFIX="$SB_NEMO" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" uninstall >/dev/null
assert_file_not_exists "$UDEV_RULE" "uninstall elimina 99-clamguard-usb.rules"
assert_file_not_exists "$USB_SVC" "uninstall elimina clamguard-usb@.service"
assert_file_not_exists "$NEMO_ACT" "uninstall elimina clamguard.nemo_action"

# 5B: XFCE/Thunar -> degrada limpiamente sin .nemo_action
SB_XFCE="${TEST_TMP}/sb_xfce"
mkdir -p "${SB_XFCE}/proc" "${SB_XFCE}/sys/class/power_supply"
printf 'MemTotal:       4194304 kB\n' > "${SB_XFCE}/proc/meminfo"

CG_ROOT_PREFIX="$SB_XFCE" CG_ALLOW_NONROOT_SANDBOX=1 XDG_CURRENT_DESKTOP="XFCE" DESKTOP_SESSION="xfce" \
  "$CLI" install --profile ligero --role office --yes >/dev/null
assert_file_exists "${SB_XFCE}/etc/udev/rules.d/99-clamguard-usb.rules" "XFCE: install despliega regla udev USB"
assert_file_not_exists "${SB_XFCE}/usr/share/nemo/actions/clamguard.nemo_action" "XFCE: omite .nemo_action (degradación limpia)"

# 5C: Headless -> degrada limpiamente sin .nemo_action
SB_HEADLESS="${TEST_TMP}/sb_headless"
mkdir -p "${SB_HEADLESS}/proc" "${SB_HEADLESS}/sys/class/power_supply"
printf 'MemTotal:       8192000 kB\n' > "${SB_HEADLESS}/proc/meminfo"

env -u XDG_CURRENT_DESKTOP -u DESKTOP_SESSION -u DISPLAY -u WAYLAND_DISPLAY \
  CG_ROOT_PREFIX="$SB_HEADLESS" CG_ALLOW_NONROOT_SANDBOX=1 \
  "$CLI" install --profile ligero --role office --yes >/dev/null
assert_file_not_exists "${SB_HEADLESS}/usr/share/nemo/actions/clamguard.nemo_action" "Headless: omite .nemo_action (degradación limpia)"

TESTS_RUN="$(wc -l < "$RESULTS_FILE" | tr -d ' ')"
TESTS_FAILED="$(grep -c '^FAIL$' "$RESULTS_FILE" || true)"

printf '\n------------------------------------------------------------\n'
printf 'Resumen Fase 004 Sandbox Tests: %d ejecutados, %d fallidos\n' "$TESTS_RUN" "$TESTS_FAILED"
printf -- '------------------------------------------------------------\n'

if (( TESTS_FAILED > 0 )); then
  exit 1
fi
exit 0
