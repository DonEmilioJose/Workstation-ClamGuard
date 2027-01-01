#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase1_core.sh — Suite de pruebas automatizadas en sandbox (Fase 001)
# Valida 4 perfiles de hardware, gobierno APT/systemd, roles, status --json y
# desinstalación SIN sudo y SIN mutar el sistema host (CG_ROOT_PREFIX + mocks).
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"

TEST_TMP="$(mktemp -d)"
trap 'rm -rf "$TEST_TMP"' EXIT

MOCK_BIN="${TEST_TMP}/mock_bin"
MOCK_LOG_DIR="${TEST_TMP}/mock_logs"
mkdir -p "$MOCK_BIN" "$MOCK_LOG_DIR"

RESULTS_FILE="${TEST_TMP}/results.log"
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
# Construcción de mocks aislados en PATH (apt-get, systemctl, nproc, fangfrisch)
# ------------------------------------------------------------------------------
setup_mocks() {
  cat > "${MOCK_BIN}/apt-get" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/apt-get.log"
exit 0
EOF

  cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/systemctl.log"
state_dir="${CG_ROOT_PREFIX:-/tmp}/.mock_systemd"
mkdir -p "$state_dir"

cmd="${1:-}"
shift || true

case "$cmd" in
  enable)
    now="false"
    if [[ "${1:-}" == "--now" ]]; then
      now="true"
      shift
    fi
    for u in "$@"; do
      [[ "$now" == "true" ]] && printf 'active\n' > "${state_dir}/${u}.state"
    done
    exit 0
    ;;
  disable)
    now="false"
    if [[ "${1:-}" == "--now" ]]; then
      now="true"
      shift
    fi
    for u in "$@"; do
      [[ "$now" == "true" ]] && printf 'inactive\n' > "${state_dir}/${u}.state"
    done
    exit 0
    ;;
  start)
    for u in "$@"; do
      printf 'active\n' > "${state_dir}/${u}.state"
    done
    exit 0
    ;;
  stop)
    for u in "$@"; do
      printf 'inactive\n' > "${state_dir}/${u}.state"
    done
    exit 0
    ;;
  is-active)
    unit="${1:-}"
    if [[ -f "${state_dir}/${unit}.state" ]]; then
      st="$(cat "${state_dir}/${unit}.state")"
      printf '%s\n' "$st"
      [[ "$st" == "active" ]] && exit 0 || exit 3
    else
      printf 'inactive\n'
      exit 3
    fi
    ;;
  daemon-reload)
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
EOF

  cat > "${MOCK_BIN}/nproc" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${MOCK_NPROC:-4}"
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

  chmod +x "${MOCK_BIN}/apt-get" "${MOCK_BIN}/systemctl" "${MOCK_BIN}/nproc" "${MOCK_BIN}/fangfrisch"
}

create_sandbox() {
  local name="$1"
  local mem_kb="$2"
  local sb="${TEST_TMP}/sb_${name}"
  mkdir -p "${sb}/proc" "${sb}/sys/class/power_supply" "${sb}/usr/bin"
  printf 'MemTotal:       %s kB\n' "$mem_kb" > "${sb}/proc/meminfo"
  printf '%s\n' "$sb"
}

setup_mocks
export PATH="${MOCK_BIN}:${PATH}"
export MOCK_LOG_DIR
export NO_COLOR=1

printf '\n=== [1/5] Hardware Simulado 1: Portátil 8 GiB + 4 cores + BAT0 + Cinnamon/Nemo ===\n'
SB1="$(create_sandbox laptop8g 8192000)"
mkdir -p "${SB1}/sys/class/power_supply/BAT0" "${SB1}/sys/class/power_supply/AC0"
printf 'Battery\n' > "${SB1}/sys/class/power_supply/BAT0/type"
printf 'Discharging\n' > "${SB1}/sys/class/power_supply/BAT0/status"
printf 'Mains\n' > "${SB1}/sys/class/power_supply/AC0/type"
printf '0\n' > "${SB1}/sys/class/power_supply/AC0/online"
(
  export CG_ROOT_PREFIX="$SB1"
  export MOCK_NPROC=4
  export XDG_CURRENT_DESKTOP="X-Cinnamon"
  export DESKTOP_SESSION="cinnamon"
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/hw_detect.sh"
  source "${REPO_ROOT}/lib/profiles.sh"
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  assert_eq "cinnamon" "$CG_HW_DESKTOP" "Laptop 8G: escritorio cinnamon"
  assert_eq "nemo" "$CG_HW_FILE_MANAGER" "Laptop 8G: gestor nemo"
  assert_eq "true" "$CG_HW_SUPPORTS_NEMO_ACTION" "Laptop 8G: soporta .nemo_action"
  assert_eq "true" "$CG_HW_HAS_BATTERY" "Laptop 8G: batería detectada"
  assert_eq "false" "$CG_HW_ON_AC" "Laptop 8G: descargando (no AC)"
  assert_eq "ligero" "$CG_RECOMMENDED_PROFILE" "Laptop 8G: recomienda perfil ligero"
  assert_eq "true" "$CG_EFF_ON_BATTERY_DEFER" "Laptop 8G: ON_BATTERY_DEFER=true"
  assert_eq "urlhaus" "$CG_EFF_FANGFRISCH_FEEDS" "Laptop 8G: fangfrisch liviano (urlhaus)"
)

printf '\n=== [2/5] Hardware Simulado 2: Workstation 32 GiB + 16 cores + sin batería + Cinnamon/Nemo ===\n'
SB2="$(create_sandbox workstation32g 33554432)"
(
  export CG_ROOT_PREFIX="$SB2"
  export MOCK_NPROC=16
  export XDG_CURRENT_DESKTOP="X-Cinnamon"
  export DESKTOP_SESSION="cinnamon"
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/hw_detect.sh"
  source "${REPO_ROOT}/lib/profiles.sh"
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  assert_eq "false" "$CG_HW_HAS_BATTERY" "Workstation 32G: sin batería"
  assert_eq "true" "$CG_HW_ON_AC" "Workstation 32G: alimentación AC"
  assert_eq "cinnamon" "$CG_HW_DESKTOP" "Workstation 32G: escritorio cinnamon"
  assert_eq "true" "$CG_HW_SUPPORTS_NEMO_ACTION" "Workstation 32G: soporta .nemo_action"
  assert_eq "realtime" "$CG_RECOMMENDED_PROFILE" "Workstation 32G: recomienda perfil realtime"
  assert_eq "false" "$CG_EFF_ON_BATTERY_DEFER" "Workstation 32G: ON_BATTERY_DEFER=false"
  assert_eq "urlhaus,sanesecurity" "$CG_EFF_FANGFRISCH_FEEDS" "Workstation 32G: fangfrisch completo (urlhaus,sanesecurity)"
  assert_eq "150%" "$CG_EFF_CPU_QUOTA" "Workstation 32G: cuota CPU workstation"
)

printf '\n=== [3/5] Hardware Simulado 3: Mini-PC 4 GiB + 2 cores + sin batería + XFCE/Thunar ===\n'
SB3="$(create_sandbox minipc4g 4194304)"
(
  export CG_ROOT_PREFIX="$SB3"
  export MOCK_NPROC=2
  export XDG_CURRENT_DESKTOP="XFCE"
  export DESKTOP_SESSION="xfce"
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/hw_detect.sh"
  source "${REPO_ROOT}/lib/profiles.sh"
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  assert_eq "xfce" "$CG_HW_DESKTOP" "Mini-PC 4G: escritorio xfce"
  assert_eq "thunar" "$CG_HW_FILE_MANAGER" "Mini-PC 4G: gestor thunar"
  assert_eq "false" "$CG_HW_SUPPORTS_NEMO_ACTION" "Mini-PC 4G: degradación limpia sin .nemo_action"
  assert_eq "ligero" "$CG_RECOMMENDED_PROFILE" "Mini-PC 4G: recomienda perfil ligero"
  assert_eq "25%" "$CG_EFF_CPU_QUOTA" "Mini-PC 4G: cuota CPU conservadora (25%)"
  assert_eq "urlhaus" "$CG_EFF_FANGFRISCH_FEEDS" "Mini-PC 4G: fangfrisch liviano (urlhaus)"
)

printf '\n=== [4/5] Hardware Simulado 4: Servidor/Workstation Headless sin escritorio ===\n'
SB4="$(create_sandbox headless8g 8192000)"
(
  export CG_ROOT_PREFIX="$SB4"
  export MOCK_NPROC=4
  unset XDG_CURRENT_DESKTOP DESKTOP_SESSION DISPLAY WAYLAND_DISPLAY || true
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/hw_detect.sh"
  source "${REPO_ROOT}/lib/profiles.sh"
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  assert_eq "headless" "$CG_HW_DESKTOP" "Headless: detecta escritorio headless"
  assert_eq "none" "$CG_HW_FILE_MANAGER" "Headless: gestor de archivos none"
  assert_eq "false" "$CG_HW_SUPPORTS_NEMO_ACTION" "Headless: sin .nemo_action"
  assert_eq "ligero" "$CG_RECOMMENDED_PROFILE" "Headless 8G: recomienda perfil ligero"
)

printf '\n=== [5/5] Flujo CLI pkg_manager: install, gobierno systemd, profile/role apply, status --json y uninstall ===\n'
SB5="$(create_sandbox pkgflow 8192000)"
mkdir -p "${SB5}/sys/class/power_supply/BAT0"
printf 'Battery\n' > "${SB5}/sys/class/power_supply/BAT0/type"
printf 'Charging\n' > "${SB5}/sys/class/power_supply/BAT0/status"

# 5.1 Verificar rechazo sin privilegios cuando CG_ALLOW_NONROOT_SANDBOX no está activo
if [[ $EUID -ne 0 ]]; then
  set +e
  CG_ROOT_PREFIX="$SB5" MOCK_NPROC=4 XDG_CURRENT_DESKTOP="X-Cinnamon" "$CLI" install --profile ligero --yes >/dev/null 2>&1
  rc_nonroot=$?
  set -e
  if [[ "$rc_nonroot" -ne 0 ]]; then
    pass "Guardia de privilegios: install sin root aborta limpiamente (rc=${rc_nonroot})"
  else
    fail "Guardia de privilegios: install sin root debió fallar"
  fi
fi

# 5.2 Instalación completa con perfil ligero y rol dev en sandbox
: > "${MOCK_LOG_DIR}/apt-get.log"
: > "${MOCK_LOG_DIR}/systemctl.log"
: > "${MOCK_LOG_DIR}/fangfrisch.log"

CG_ROOT_PREFIX="$SB5" CG_ALLOW_NONROOT_SANDBOX=1 MOCK_NPROC=4 XDG_CURRENT_DESKTOP="X-Cinnamon" \
  "$CLI" install --profile ligero --role dev --yes >/dev/null

for pkg in clamav clamav-freshclam clamav-daemon clamdscan libclamunrar fangfrisch clamav-testfiles; do
  assert_file_contains "${MOCK_LOG_DIR}/apt-get.log" "$pkg" "APT instala paquete '${pkg}'"
done
if grep -Fq "clamtk" "${MOCK_LOG_DIR}/apt-get.log"; then
  fail "APT no debe instalar clamtk (ADR-022)"
else
  pass "APT omite clamtk (ADR-022)"
fi

assert_file_contains "${MOCK_LOG_DIR}/systemctl.log" "disable --now clamav-daemon clamav-daemon.socket clamav-clamonacc" \
  "Post-APT ligero detiene y deshabilita clamav-daemon, socket y clamav-clamonacc"
assert_file_contains "${MOCK_LOG_DIR}/systemctl.log" "enable --now clamav-freshclam" \
  "Post-APT ligero mantiene activo clamav-freshclam"

assert_file_contains "${SB5}/etc/clamguard/config.conf" 'CG_ACTIVE_PROFILE="ligero"' "config.conf guarda perfil ligero"
assert_file_contains "${SB5}/etc/clamguard/config.conf" 'CG_ACTIVE_ROLE="dev"' "config.conf guarda rol dev"
assert_file_contains "${SB5}/etc/fangfrisch/fangfrisch.conf" "enabled = yes" "fangfrisch.conf activa urlhaus"
assert_file_contains "${SB5}/etc/fangfrisch/fangfrisch.conf" "enabled = no" "fangfrisch.conf mantiene desactivado sanesecurity en 8 GiB"

# 5.3 Verificar status --json en perfil ligero
JSON_LIGERO="$(CG_ROOT_PREFIX="$SB5" MOCK_NPROC=4 XDG_CURRENT_DESKTOP="X-Cinnamon" "$CLI" status --json)"
assert_contains "$JSON_LIGERO" '"installed": true' "status --json reporta installed=true"
assert_contains "$JSON_LIGERO" '"effective": "ligero"' "status --json reporta perfil efectivo ligero"
assert_contains "$JSON_LIGERO" '"active": "dev"' "status --json reporta rol activo dev"
assert_contains "$JSON_LIGERO" '"clamav_daemon": "inactive"' "status --json reporta clamav_daemon inactive"
assert_contains "$JSON_LIGERO" '"clamav_freshclam": "active"' "status --json reporta clamav_freshclam active"

# 5.4 Cambio en caliente a perfil realtime
: > "${MOCK_LOG_DIR}/systemctl.log"
CG_ROOT_PREFIX="$SB5" CG_ALLOW_NONROOT_SANDBOX=1 MOCK_NPROC=4 XDG_CURRENT_DESKTOP="X-Cinnamon" \
  "$CLI" profile apply realtime >/dev/null

assert_file_contains "${MOCK_LOG_DIR}/systemctl.log" "enable --now clamav-daemon" "profile apply realtime habilita clamav-daemon"
assert_file_contains "${MOCK_LOG_DIR}/systemctl.log" "enable --now clamav-clamonacc" "profile apply realtime habilita clamav-clamonacc"
assert_file_contains "${SB5}/etc/clamguard/config.conf" 'CG_ACTIVE_PROFILE="realtime"' "config.conf actualizado a realtime"

JSON_RT="$(CG_ROOT_PREFIX="$SB5" MOCK_NPROC=4 XDG_CURRENT_DESKTOP="X-Cinnamon" "$CLI" status --json)"
assert_contains "$JSON_RT" '"effective": "realtime"' "status --json reporta perfil efectivo realtime"
assert_contains "$JSON_RT" '"clamav_daemon": "active"' "status --json reporta clamav_daemon active"

# 5.5 Cambio de rol a strict
CG_ROOT_PREFIX="$SB5" CG_ALLOW_NONROOT_SANDBOX=1 MOCK_NPROC=4 XDG_CURRENT_DESKTOP="X-Cinnamon" \
  "$CLI" role apply strict >/dev/null
assert_file_contains "${SB5}/etc/clamguard/config.conf" 'CG_ACTIVE_ROLE="strict"' "role apply strict actualiza rol"
assert_file_contains "${SB5}/etc/clamguard/config.conf" 'CG_ROLE_EXCLUDE_PATTERNS=""' "role apply strict vacía exclusiones"

# 5.6 Desinstalación preservando config y cuarentena, luego purga total
CG_ROOT_PREFIX="$SB5" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" uninstall >/dev/null
assert_file_not_exists "${SB5}/usr/local/bin/clamguard" "uninstall elimina binario instalado"
assert_file_exists "${SB5}/etc/clamguard/config.conf" "uninstall preserva config por defecto"
assert_file_exists "${SB5}/var/quarantine/clamguard" "uninstall preserva cuarentena por defecto"

CG_ROOT_PREFIX="$SB5" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" uninstall --purge-config --purge-quarantine >/dev/null
assert_file_not_exists "${SB5}/etc/clamguard" "uninstall --purge-config elimina configuración"
assert_file_not_exists "${SB5}/var/quarantine/clamguard" "uninstall --purge-quarantine elimina cuarentena"

TESTS_RUN="$(wc -l < "$RESULTS_FILE" | tr -d ' ')"
TESTS_FAILED="$(grep -c '^FAIL$' "$RESULTS_FILE" || true)"

printf '\n------------------------------------------------------------\n'
printf 'Resumen Fase 001 Sandbox Tests: %d ejecutados, %d fallidos\n' "$TESTS_RUN" "$TESTS_FAILED"
printf -- '------------------------------------------------------------\n'

if (( TESTS_FAILED > 0 )); then
  exit 1
fi
exit 0
