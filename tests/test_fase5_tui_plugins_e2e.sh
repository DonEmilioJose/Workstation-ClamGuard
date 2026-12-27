#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase5_tui_plugins_e2e.sh — Suite E2E integral (Fase 005 / v1.0)
# Valida seguridad y resiliencia del bus plugins.d/, emisión real de los 5 eventos,
# navegación TUI ANSI por entrada estándar, logrotate 30d + purga 90d y ciclo E2E.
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
# Mocks aislados
# ------------------------------------------------------------------------------
setup_mocks() {
  cat > "${MOCK_BIN}/clamscan" <<'EOF'
#!/usr/bin/env bash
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
    if [[ -r "$f" ]] && grep -qE 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE|MOCK-E2E-VIRUS' "$f" 2>/dev/null; then
      printf '%s: Eicar-E2E-Test FOUND\n' "$f"
      infected=1
    fi
  done < "$filelist"
fi
exit "$infected"
EOF

  cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
[[ "${1:-}" == "is-active" ]] && { printf 'inactive\n'; exit 3; }
exit 0
EOF

  cat > "${MOCK_BIN}/apt-get" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

  cat > "${MOCK_BIN}/udevadm" <<'EOF'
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

  cat > "${MOCK_BIN}/loginctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

  cat > "${MOCK_BIN}/notify-send" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

  chmod +x \
    "${MOCK_BIN}/clamscan" \
    "${MOCK_BIN}/systemctl" \
    "${MOCK_BIN}/apt-get" \
    "${MOCK_BIN}/udevadm" \
    "${MOCK_BIN}/nproc" \
    "${MOCK_BIN}/fangfrisch" \
    "${MOCK_BIN}/loginctl" \
    "${MOCK_BIN}/notify-send"
}

setup_mocks
export PATH="${MOCK_BIN}:${PATH}"
export MOCK_LOG_DIR
export NO_COLOR=1

SB="${TEST_TMP}/sb_e2e"
mkdir -p \
  "${SB}/proc" \
  "${SB}/sys/class/power_supply" \
  "${SB}/etc/clamguard/plugins.d" \
  "${SB}/home/alice" \
  "${SB}/media/alice/USB_E2E" \
  "${SB}/tmp"

printf 'MemTotal:       8192000 kB\n' > "${SB}/proc/meminfo"
cp "${REPO_ROOT}/etc/config.conf" "${SB}/etc/clamguard/config.conf"
# Timeout acotado a 1s para validar corte por timeout en la prueba
(
  export CG_ROOT_PREFIX="$SB"
  source "${REPO_ROOT}/lib/core.sh"
  cg_set_config_key "${SB}/etc/clamguard/config.conf" "CG_PLUGIN_TIMEOUT_SEC" "1"
)

PLUGIN_EVENTS_LOG="${TEST_TMP}/plugin_events.log"
: > "$PLUGIN_EVENTS_LOG"

# ------------------------------------------------------------------------------
# [1/4] Seguridad, orden lexicográfico, tolerancia a fallos/timeout y contrato v1 de plugins.d/
# ------------------------------------------------------------------------------
printf '\n=== [1/4] Bus plugins.d/: seguridad anti-escalación, orden, timeout y contrato v1 ===\n'

PLUGDIR="${SB}/etc/clamguard/plugins.d"

cat > "${PLUGDIR}/10-first-valid.sh" <<EOF
#!/usr/bin/env bash
printf '10|ev=%s|v=%s|prof=%s|scan=%s|qid=%s|threat=%s|sha=%s|manifest=%s\n' \
  "\${CG_EVENT}" "\${CG_SCHEMA_VERSION}" "\${CG_PROFILE}" "\${CG_SCAN_TYPE}" \
  "\${CG_QUARANTINE_ID}" "\${CG_THREAT_NAME}" "\${CG_SHA256}" "\${CG_MANIFEST_PATH}" >> "${PLUGIN_EVENTS_LOG}"
EOF
chmod 0755 "${PLUGDIR}/10-first-valid.sh"

cat > "${PLUGDIR}/20-failing.sh" <<EOF
#!/usr/bin/env bash
printf '20|ran|%s\n' "\${CG_EVENT}" >> "${PLUGIN_EVENTS_LOG}"
exit 1
EOF
chmod 0755 "${PLUGDIR}/20-failing.sh"

cat > "${PLUGDIR}/25-timeout.sh" <<'EOF'
#!/usr/bin/env bash
sleep 5
EOF
chmod 0700 "${PLUGDIR}/25-timeout.sh"

cat > "${PLUGDIR}/30-second-valid.sh" <<EOF
#!/usr/bin/env bash
printf '30|ev=%s\n' "\${CG_EVENT}" >> "${PLUGIN_EVENTS_LOG}"
EOF
chmod 0700 "${PLUGDIR}/30-second-valid.sh"

# Hooks inseguros que DEBEN ser rechazados
cat > "${PLUGDIR}/40-world-writable.sh" <<EOF
#!/usr/bin/env bash
printf '40|SHOULD_NOT_RUN\n' >> "${PLUGIN_EVENTS_LOG}"
EOF
chmod 0777 "${PLUGDIR}/40-world-writable.sh"

cat > "${PLUGDIR}/45-group-writable.sh" <<EOF
#!/usr/bin/env bash
printf '45|SHOULD_NOT_RUN\n' >> "${PLUGIN_EVENTS_LOG}"
EOF
chmod 0775 "${PLUGDIR}/45-group-writable.sh"

ln -s "${PLUGDIR}/10-first-valid.sh" "${PLUGDIR}/50-symlink.sh"

cat > "${PLUGDIR}/badname.sh" <<EOF
#!/usr/bin/env bash
printf 'BADNAME|SHOULD_NOT_RUN\n' >> "${PLUGIN_EVENTS_LOG}"
EOF
chmod 0755 "${PLUGDIR}/badname.sh"

# Emitir evento de prueba con timeout 1s
START_S="$(date +%s)"
(
  export CG_ROOT_PREFIX="$SB"
  export CG_ALLOW_NONROOT_SANDBOX=1
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/plugins.sh"
  cg_load_config
  cg_plugins_emit "on_profile_switch" "PROFILE=ligero" "EXIT_CODE=0"
)
END_S="$(date +%s)"

PLUGINS_LOG="${SB}/var/log/clamav/plugins.log"
assert_file_contains "$PLUGIN_EVENTS_LOG" "10|ev=on_profile_switch|v=1|prof=ligero" "Hook 10 recibe contrato v1 completo"
assert_file_contains "$PLUGIN_EVENTS_LOG" "20|ran|on_profile_switch" "Hook 20 con exit 1 ejecutado sin abortar el núcleo"
assert_file_contains "$PLUGIN_EVENTS_LOG" "30|ev=on_profile_switch" "Hook 30 ejecutado tras fallo y timeout previos"

ORDER_10="$(grep -n '^10|' "$PLUGIN_EVENTS_LOG" | head -n1 | cut -d: -f1)"
ORDER_30="$(grep -n '^30|' "$PLUGIN_EVENTS_LOG" | head -n1 | cut -d: -f1)"
if (( ORDER_10 < ORDER_30 )); then
  pass "Orden lexicográfico estricto verificado (10 antes que 30)"
else
  fail "Orden lexicográfico incorrecto (10=${ORDER_10}, 30=${ORDER_30})"
fi

assert_file_not_contains "$PLUGIN_EVENTS_LOG" "40|SHOULD_NOT_RUN" "Hook 0777 (world-writable) rechazado"
assert_file_not_contains "$PLUGIN_EVENTS_LOG" "45|SHOULD_NOT_RUN" "Hook 0775 (group-writable) rechazado"
assert_file_not_contains "$PLUGIN_EVENTS_LOG" "BADNAME|SHOULD_NOT_RUN" "Archivo sin prefijo [0-9][0-9]-* ignorado"
assert_file_contains "$PLUGINS_LOG" "[SECURITY-SKIP] permisos escribibles" "Rechazo de permisos inseguros auditado en plugins.log"
assert_file_contains "$PLUGINS_LOG" "[SECURITY-SKIP] symlink rechazado" "Rechazo de symlink auditado en plugins.log"
assert_file_contains "$PLUGINS_LOG" "[PLUGIN-TIMEOUT]" "Timeout de hook 25 auditado en plugins.log"
if (( END_S - START_S < 4 )); then
  pass "Hook lento cortado por timeout 1s sin bloquear (${END_S}-${START_S}s)"
else
  fail "Hook lento tardó demasiado ($((END_S - START_S))s)"
fi

# Validar rechazo de propietario no-root simulando expected UID=0
if [[ $EUID -ne 0 ]]; then
  : > "$PLUGIN_EVENTS_LOG"
  (
    export CG_ROOT_PREFIX="$SB"
    export CG_ALLOW_NONROOT_SANDBOX=1
    export CG_SANDBOX_EXPECTED_HOOK_UID=0
    export CG_SANDBOX_EXPECTED_HOOK_GID=0
    source "${REPO_ROOT}/lib/core.sh"
    source "${REPO_ROOT}/lib/plugins.sh"
    cg_load_config
    cg_plugins_emit "on_profile_switch" "PROFILE=ligero"
  )
  assert_file_not_contains "$PLUGIN_EVENTS_LOG" "10|ev=on_profile_switch" "Validación root:root rechaza hooks de usuario no privilegiado"
  assert_file_contains "$PLUGINS_LOG" "[SECURITY-SKIP] propietario inseguro" "Rechazo de propietario inseguro auditado en plugins.log"
fi

# Retirar el hook lento para acelerar los pasos E2E siguientes
rm -f "${PLUGDIR}/25-timeout.sh"

# ------------------------------------------------------------------------------
# [2/4] Emisión real de los 5 eventos oficiales en flujos CLI
# ------------------------------------------------------------------------------
printf '\n=== [2/4] Emisión real de los 5 eventos oficiales (profile, quarantine, threat, scan, usb) ===\n'

: > "$PLUGIN_EVENTS_LOG"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" profile apply ligero >/dev/null
assert_file_contains "$PLUGIN_EVENTS_LOG" "10|ev=on_profile_switch|" "profile apply emite on_profile_switch"

INF_FILE="${SB}/home/alice/malware_e2e.exe"
printf 'MOCK-E2E-VIRUS\n' > "$INF_FILE"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" scan incremental >/dev/null

assert_file_contains "$PLUGIN_EVENTS_LOG" "10|ev=on_quarantine_change|" "Aislamiento emite on_quarantine_change"
assert_file_contains "$PLUGIN_EVENTS_LOG" "10|ev=on_threat_detected|" "Escaneo emite on_threat_detected"
assert_file_contains "$PLUGIN_EVENTS_LOG" "10|ev=on_scan_complete|v=1|prof=ligero|scan=incremental|" "Escaneo incremental emite on_scan_complete"
assert_file_not_exists "$INF_FILE" "Archivo infectado aislado sin contaminación de stdout por plugins"

USB_CLEAN="${SB}/media/alice/USB_E2E/leeme.txt"
printf 'archivo usb limpio\n' > "$USB_CLEAN"
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" scan usb "${SB}/media/alice/USB_E2E" >/dev/null
assert_file_contains "$PLUGIN_EVENTS_LOG" "10|ev=on_usb_mount|" "Guardián USB emite on_usb_mount"
assert_file_contains "$PLUGIN_EVENTS_LOG" "10|ev=on_scan_complete|v=1|prof=ligero|scan=usb|" "Guardián USB emite on_scan_complete"

# ------------------------------------------------------------------------------
# [3/4] Menú interactivo TUI ANSI (`clamguard tui`) vía entrada estándar
# ------------------------------------------------------------------------------
printf '\n=== [3/4] Menú interactivo TUI ANSI (navegación automatizada por pipe) ===\n'

TUI_OUT="$(printf '1\n2\n4\n1\n7\n1\n0\n' | CG_ROOT_PREFIX="$SB" "$CLI" tui)"
assert_contains "$TUI_OUT" "Consola Interactiva TUI" "TUI despliega cabecera interactiva"
assert_contains "$TUI_OUT" "Estado del Sistema" "TUI opción 1 ejecuta status"
assert_contains "$TUI_OUT" "Perfiles de Motor" "TUI opción 2 lista perfiles"
assert_contains "$TUI_OUT" "Roles Globales de Seguridad" "TUI opción 4->1 lista roles"
assert_contains "$TUI_OUT" "Estado de Firmas ClamAV" "TUI opción 7->1 muestra firmas"
assert_contains "$TUI_OUT" "Saliendo de Workstation-ClamGuard TUI" "TUI opción 0 sale limpiamente"

# ------------------------------------------------------------------------------
# [4/4] Higiene (logrotate 30d + purga semanal 90d) y ciclo E2E install -> self-test -> uninstall
# ------------------------------------------------------------------------------
printf '\n=== [4/4] Higiene automática (logrotate 30d + purga 90d) y ciclo E2E completo ===\n'

SB_FULL="${TEST_TMP}/sb_full"
mkdir -p "${SB_FULL}/proc" "${SB_FULL}/sys/class/power_supply"
printf 'MemTotal:       8192000 kB\n' > "${SB_FULL}/proc/meminfo"

CG_ROOT_PREFIX="$SB_FULL" CG_ALLOW_NONROOT_SANDBOX=1 XDG_CURRENT_DESKTOP="X-Cinnamon" DESKTOP_SESSION="cinnamon" \
  "$CLI" install --profile auto --role dev --yes >/dev/null

LOGROTATE_FILE="${SB_FULL}/etc/logrotate.d/clamguard"
WEEKLY_SVC="${SB_FULL}/etc/systemd/system/clamguard-weekly.service"

assert_file_exists "$LOGROTATE_FILE" "install despliega /etc/logrotate.d/clamguard"
assert_file_contains "$LOGROTATE_FILE" "rotate 30" "logrotate configurado con retención de 30 días"
assert_file_contains "$WEEKLY_SVC" "ExecStartPost=-/usr/local/bin/clamguard quarantine purge" "weekly.service incluye purga automática de cuarentena (90d)"

# Self-test E2E sobre el entorno instalado
CG_ROOT_PREFIX="$SB_FULL" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" self-test >/dev/null
pass "Ciclo E2E self-test EICAR completado en entorno instalado"

# Uninstall con purga total
CG_ROOT_PREFIX="$SB_FULL" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" uninstall --purge-config --purge-quarantine >/dev/null
assert_file_not_exists "$LOGROTATE_FILE" "uninstall elimina /etc/logrotate.d/clamguard"
assert_file_not_exists "${SB_FULL}/usr/local/bin/clamguard" "uninstall elimina binario principal"
assert_file_not_exists "${SB_FULL}/etc/clamguard" "uninstall --purge-config elimina configuración"
assert_file_not_exists "${SB_FULL}/var/quarantine/clamguard" "uninstall --purge-quarantine elimina cuarentena"

TESTS_RUN="$(wc -l < "$RESULTS_FILE" | tr -d ' ')"
TESTS_FAILED="$(grep -c '^FAIL$' "$RESULTS_FILE" || true)"

printf '\n------------------------------------------------------------\n'
printf 'Resumen Fase 005 E2E Tests: %d ejecutados, %d fallidos\n' "$TESTS_RUN" "$TESTS_FAILED"
printf -- '------------------------------------------------------------\n'

if (( TESTS_FAILED > 0 )); then
  exit 1
fi
exit 0
