#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase9_tray_paths_tab.sh — Suite Sandbox Fase 009 (Zero-sudo, Headless)
# Valida: 5.ª pestaña GTK3 "Rutas y Exclusiones", --self-check (5 tabs),
#         --dump-paths, --test-path, flujo Polkit Base64URL completo y
#         propagación de aviso Descargas excluida al escudo/tooltip de bandeja.
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX="$(mktemp -d /tmp/cg_fase9_sandbox.XXXXXX)"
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
# Preparar sandbox y mocks
# ------------------------------------------------------------------------------
mkdir -p "$MOCK_BIN" \
  "${SANDBOX}/proc" \
  "${SANDBOX}/sys/class/power_supply" \
  "${SANDBOX}/etc/clamguard" \
  "${SANDBOX}/etc/clamav" \
  "${SANDBOX}/etc/systemd/system" \
  "${SANDBOX}/var/lib/clamav" \
  "${SANDBOX}/var/lib/clamguard" \
  "${SANDBOX}/var/quarantine/clamguard/blobs" \
  "${SANDBOX}/var/tmp/clamguard" \
  "${SANDBOX}/run/lock" \
  "${SANDBOX}/tmp" \
  "${SANDBOX}/media" \
  "${SANDBOX}/home/alice/.config/clamguard" \
  "${SANDBOX}/home/alice/.cache/clamguard" \
  "${SANDBOX}/home/alice/Descargas" \
  "${SANDBOX}/home/alice/Proyectos" \
  "${SANDBOX}/home/bob/Downloads"

printf 'MemTotal:       8192000 kB\n' > "${SANDBOX}/proc/meminfo"
printf 'XDG_DOWNLOAD_DIR="$HOME/Descargas"\n' > "${SANDBOX}/home/alice/.config/user-dirs.dirs"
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
export CG_SKIP_PID_CHECK="1"

CLI="${REPO_ROOT}/bin/clamguard"
TRAY="${REPO_ROOT}/desktop/clamguard-tray"
ADMIN_PK="${REPO_ROOT}/bin/clamguard-admin-pkexec"

printf '=== Test 1: py_compile y --self-check headless (5 pestañas) ===\n'

if python3 -m py_compile "$TRAY"; then
  pass "python3 -m py_compile desktop/clamguard-tray limpio"
else
  fail "py_compile falló"
fi

SELF_JSON="$(DISPLAY="" WAYLAND_DISPLAY="" "$CLI" tray --self-check)"
assert_contains "$SELF_JSON" '"ok": true' "--self-check reporta ok: true sin DISPLAY"
assert_contains "$SELF_JSON" '"svg_count": 10' "--self-check valida 10 SVGs"
assert_contains "$SELF_JSON" '"control_center_tabs": 5' "--self-check confirma Centro de Control de 5 pestañas"

printf '=== Test 2: --dump-paths (preset ingress, XDG Descargas/Downloads y Rol dev) ===\n'

"$CLI" role apply dev >/dev/null 2>&1
DUMP_P1="$("$CLI" tray --dump-paths)"
assert_contains "$DUMP_P1" '"realtime_preset": "ingress"' "--dump-paths reporta preset ingress"
assert_contains "$DUMP_P1" '"/home/alice/Descargas"' "--dump-paths lista Descargas de alice"
assert_contains "$DUMP_P1" '"/home/bob/Downloads"' "--dump-paths lista Downloads de bob"
assert_contains "$DUMP_P1" '"role": "dev"' "--dump-paths incluye exclusiones heredadas del rol dev"
assert_contains "$DUMP_P1" '*/node_modules/*' "--dump-paths muestra patron */node_modules/* del rol dev"

printf '=== Test 3: Flujo Polkit Base64URL completo verificado vía --dump-paths ===\n'

# shellcheck source=lib/core.sh
source "${REPO_ROOT}/lib/core.sh"
MY_UID="$(id -u)"

PKEXEC_UID="$MY_UID" "$ADMIN_PK" paths-rt-add "$(cg_b64url_encode '/home/alice/Proyectos')" >/dev/null 2>&1
PKEXEC_UID="$MY_UID" "$ADMIN_PK" paths-onaccess-max-mb 80 >/dev/null 2>&1
PKEXEC_UID="$MY_UID" "$ADMIN_PK" exclusions-add all "$(cg_b64url_encode '*.iso')" "$(cg_b64url_encode 'ImagenesISO')" >/dev/null 2>&1
PKEXEC_UID="$MY_UID" "$ADMIN_PK" exclusions-add realtime "$(cg_b64url_encode '/home/alice/Proyectos')" "$(cg_b64url_encode 'SoloRT')" >/dev/null 2>&1

DUMP_P2="$("$CLI" tray --dump-paths)"
assert_contains "$DUMP_P2" '"/home/alice/Proyectos"' "--dump-paths refleja nueva carpeta RT /home/alice/Proyectos"
assert_contains "$DUMP_P2" '"onaccess_max_file_mb": 80' "--dump-paths refleja limite 80 MiB"
assert_contains "$DUMP_P2" '"pattern": "*.iso"' "--dump-paths lista regla personalizada *.iso"
assert_contains "$DUMP_P2" '"label": "ImagenesISO"' "--dump-paths preserva etiqueta ImagenesISO"
assert_contains "$DUMP_P2" '"scope": "realtime"' "--dump-paths preserva alcance realtime"

printf '=== Test 4: Verificador visual de rutas (--test-path) ===\n'

TEST_ISO="$("$CLI" tray --test-path "/home/alice/Descargas/imagen.iso")"
assert_contains "$TEST_ISO" '"verdict": "excluded"' "--test-path reporta excluded para imagen.iso"
assert_contains "$TEST_ISO" '"verdict": "always_scan"' "--test-path reporta always_scan en manual_file"

TEST_NODE="$("$CLI" tray --test-path "/home/alice/Proyectos/app/node_modules/pkg/index.js")"
assert_contains "$TEST_NODE" 'role:dev:*/node_modules/*' "--test-path identifica coincidencia con rol dev"

printf '=== Test 5: Propagación de aviso Descargas excluida al escudo y tooltip ===\n'

DUMP_CLEAN="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_CLEAN" '"shield_state": "active"' "escudo inicial es active con firmas frescas"
assert_not_contains "$DUMP_CLEAN" 'Descargas excluida' "tooltip limpio no muestra aviso de Descargas"

DL_OUT="$("$CLI" exclusions add "/home/alice/Descargas" --scope all --label "TestDL" 2>&1)"
DL_ID="$(printf '%s\n' "$DL_OUT" | sed -n 's/.*\(EX-[0-9]\{14\}-[a-f0-9]\{6\}\).*/\1/p' | tail -n1)"

DUMP_WARN="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_WARN" '"shield_state": "warning"' "excluir Descargas cambia shield_state a warning"
assert_contains "$DUMP_WARN" 'clamguard-warning.svg' "resuelve escudo ambar clamguard-warning.svg"
assert_contains "$DUMP_WARN" 'Descargas excluida' "tooltip advierte que la carpeta Descargas esta excluida"

# Desactivar regla con switch toggle false -> debe restaurar escudo active
PKEXEC_UID="$MY_UID" "$ADMIN_PK" exclusions-toggle "$DL_ID" false >/dev/null 2>&1
DUMP_RESTORED="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_RESTORED" '"shield_state": "active"' "desactivar regla (toggle false) restaura shield_state a active"
assert_not_contains "$DUMP_RESTORED" 'Descargas excluida' "tooltip limpia el aviso tras desactivar la regla"

# Resumen
PASS_COUNT="$(grep -c '^PASS' "$RESULTS_FILE" || true)"
FAIL_COUNT="$(grep -c '^FAIL' "$RESULTS_FILE" || true)"
TOTAL_COUNT="$((PASS_COUNT + FAIL_COUNT))"

printf '\n==================================================\n'
printf 'Fase 009 Resultado: %d/%d PASS (%d FAIL)\n' "$PASS_COUNT" "$TOTAL_COUNT" "$FAIL_COUNT"
printf '==================================================\n'

(( FAIL_COUNT == 0 ))
