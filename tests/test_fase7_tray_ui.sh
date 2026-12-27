#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase7_tray_ui.sh — Suite Sandbox Fase 007 (Zero-sudo, Headless-safe)
# Valida: 10 SVG XML, py_compile, --self-check GI, máquina de 5 estados de escudo
#         + privacidad DAC en tooltip, preferencias mode/style, guardrail RAM <16G,
#         despliegue XDG/iconos en pkg_manager.sh y degradación limpia Headless.
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX="$(mktemp -d /tmp/cg_fase7_sandbox.XXXXXX)"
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
# Preparar sandbox y mocks sin sudo
# ------------------------------------------------------------------------------
mkdir -p "$MOCK_BIN" \
  "${SANDBOX}/proc" \
  "${SANDBOX}/sys/class/power_supply" \
  "${SANDBOX}/etc/clamguard" \
  "${SANDBOX}/var/lib/clamav" \
  "${SANDBOX}/var/lib/clamguard" \
  "${SANDBOX}/var/quarantine/clamguard/blobs" \
  "${SANDBOX}/var/tmp/clamguard" \
  "${SANDBOX}/run/lock" \
  "${SANDBOX}/home/alice/.config/clamguard" \
  "${SANDBOX}/home/alice/.cache/clamguard"

printf 'MemTotal:       8192000 kB\n' > "${SANDBOX}/proc/meminfo"
cp "${REPO_ROOT}/etc/config.conf" "${SANDBOX}/etc/clamguard/config.conf"

for cmd in apt-get dpkg-query systemctl systemd-run udevadm gtk-update-icon-cache notify-send; do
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

printf '=== Test 1: Validación de sintaxis Python y 10 iconos SVG XML ===\n'

if python3 -m py_compile "$TRAY"; then
  pass "python3 -m py_compile desktop/clamguard-tray limpio"
else
  fail "py_compile falló en desktop/clamguard-tray"
fi

SVG_VALID="$(python3 -c '
import sys, xml.etree.ElementTree as ET
from pathlib import Path
icons_dir = Path(sys.argv[1])
states = ("active", "scanning", "paused", "warning", "threat")
ok = 0
for st in states:
    for suf in ("", "-symbolic"):
        p = icons_dir / f"clamguard-{st}{suf}.svg"
        if not p.is_file():
            continue
        root = ET.parse(p).getroot()
        if root.tag.endswith("svg") and root.attrib.get("viewBox") == "0 0 24 24":
            ok += 1
print(ok)
' "${REPO_ROOT}/desktop/icons")"
assert_eq "10" "$SVG_VALID" "los 10 iconos SVG (5 color + 5 simbolicos) son XML validos con viewBox 24x24"

printf '=== Test 2: Self-check headless (sin DISPLAY requerido) ===\n'

SELF_OUT="$(DISPLAY="" WAYLAND_DISPLAY="" "$CLI" tray --self-check)"
assert_contains "$SELF_OUT" '"ok": true' "clamguard tray --self-check reporta ok: true sin DISPLAY"
assert_contains "$SELF_OUT" '"svg_count": 10' "clamguard tray --self-check valida svg_count: 10"
if [[ "$SELF_OUT" == *'"tray_backend": "xapp"'* || "$SELF_OUT" == *'"tray_backend": "ayatana"'* ]]; then
  pass "clamguard tray --self-check detecta backend GI nativo (xapp o ayatana)"
else
  fail "clamguard tray --self-check no detecto backend GI nativo"
fi

printf '=== Test 3: Máquina de 5 estados de escudo y privacidad DAC en tooltip ===\n'

# 3a. Estado active (firmas frescas, sin pausa, sin amenazas)
printf 'fresh-db\n' > "${SANDBOX}/var/lib/clamav/daily.cld"
touch "${SANDBOX}/var/lib/clamav/daily.cld"
DUMP_ACTIVE="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_ACTIVE" '"shield_state": "active"' "estado active con firmas frescas"
assert_contains "$DUMP_ACTIVE" '"visible": true' "visible: true por defecto (always)"
assert_contains "$DUMP_ACTIVE" 'clamguard-active.svg' "resuelve icono clamguard-active.svg"
assert_contains "$DUMP_ACTIVE" '"label": ""' "etiqueta vacia en estado active"

# 3b. Estado warning (firmas >72h)
touch -d '80 hours ago' "${SANDBOX}/var/lib/clamav/daily.cld"
DUMP_WARN="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_WARN" '"shield_state": "warning"' "estado warning cuando firmas >72h"
assert_contains "$DUMP_WARN" 'clamguard-warning.svg' "resuelve icono clamguard-warning.svg"

# 3c. Estado paused (prioriza sobre warning)
"$CLI" pause set usb 15m >/dev/null 2>&1
DUMP_PAUSED="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_PAUSED" '"shield_state": "paused"' "estado paused prioriza sobre warning"
assert_contains "$DUMP_PAUSED" '"label": "Pausa"' "etiqueta Pausa cuando proteccion pausada"
assert_contains "$DUMP_PAUSED" 'clamguard-paused.svg' "resuelve icono clamguard-paused.svg"

# 3d. Estado threat (evento reciente con THREATS_FOUND=1 en history.tsv), no enmascarado por signatures, y ack
printf 'TIMESTAMP_ISO\tEVENT_TYPE\tOWNER_UID\tPUBLIC_SCOPE\tFILES_SCANNED\tTHREATS_FOUND\tDURATION_SEC\tRESULT\n' > "${SANDBOX}/var/lib/clamguard/history.tsv"
printf '2099-01-01T12:00:00Z\tpath\t%s\t/home/alice\t3\t1\t2\tthreat\n' "$(id -u)" >> "${SANDBOX}/var/lib/clamguard/history.tsv"
printf '2099-01-01T13:00:00Z\tsignatures\t0\tfreshclam-auto\t0\t0\t1\tupdated\n' >> "${SANDBOX}/var/lib/clamguard/history.tsv"
DUMP_THREAT="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_THREAT" '"shield_state": "threat"' "estado threat ante amenaza reciente no reconocida (no ocultada por signatures)"
assert_contains "$DUMP_THREAT" 'clamguard-threat.svg' "resuelve icono clamguard-threat.svg"

# Reconocer alerta -> debe volver a paused
printf '4102444800\n' > "${SANDBOX}/home/alice/.cache/clamguard/threat_ack.epoch"
DUMP_ACK="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_ACK" '"shield_state": "paused"' "threat_ack.epoch limpia alerta y vuelve a paused"

# Evento sintético self-test nunca debe disparar estado threat (incluso sin ack)
printf 'TIMESTAMP_ISO\tEVENT_TYPE\tOWNER_UID\tPUBLIC_SCOPE\tFILES_SCANNED\tTHREATS_FOUND\tDURATION_SEC\tRESULT\n' > "${SANDBOX}/var/lib/clamguard/history.tsv"
printf '2099-01-02T12:00:00Z\tself-test\t0\tself-test\t1\t1\t1\tok\n' >> "${SANDBOX}/var/lib/clamguard/history.tsv"
rm -f "${SANDBOX}/home/alice/.cache/clamguard/threat_ack.epoch"
DUMP_ST_NO_THREAT="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_ST_NO_THREAT" '"shield_state": "paused"' "evento sintético self-test nunca activa estado threat"

# 3e. Estado scanning (prioridad máxima) + DAC tooltip privacy
MY_UID="$(id -u)"
cat > "${SANDBOX}/var/tmp/clamguard/activity.state" <<EOF
CG_ACT_SCHEMA="1"
CG_ACT_STATE="scanning"
CG_ACT_SCAN_TYPE="path"
CG_ACT_CURRENT="7"
CG_ACT_TOTAL="20"
CG_ACT_PID="$$"
CG_ACT_OWNER_UID="${MY_UID}"
CG_ACT_PUBLIC_SCOPE="/home/alice"
EOF
cat > "${SANDBOX}/home/alice/.cache/clamguard/activity.state" <<EOF
CG_ACT_SCHEMA="1"
CG_ACT_STATE="scanning"
CG_ACT_SCAN_TYPE="path"
CG_ACT_CURRENT="7"
CG_ACT_TOTAL="20"
CG_ACT_PID="$$"
CG_ACT_OWNER_UID="${MY_UID}"
CG_ACT_PUBLIC_SCOPE="/home/alice"
CG_ACT_PRIVATE_TARGET="/home/alice/Secreto/contrato_privado.pdf"
EOF
DUMP_SCAN_OWN="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_SCAN_OWN" '"shield_state": "scanning"' "estado scanning tiene prioridad maxima"
assert_contains "$DUMP_SCAN_OWN" '"label": "7/20"' "etiqueta muestra progreso vivo 7/20"
assert_contains "$DUMP_SCAN_OWN" 'clamguard-scanning.svg' "resuelve icono clamguard-scanning.svg"
assert_contains "$DUMP_SCAN_OWN" 'contrato_privado.pdf' "propietario del escaneo ve su ruta privada en tooltip"

# Escaneo ajeno (OWNER_UID=0): NO debe mostrar ruta privada del cache
sed -i 's/^CG_ACT_OWNER_UID=.*/CG_ACT_OWNER_UID="0"/' "${SANDBOX}/var/tmp/clamguard/activity.state"
DUMP_SCAN_OTHER="$("$CLI" tray --dump-state)"
assert_not_contains "$DUMP_SCAN_OTHER" 'contrato_privado.pdf' "escaneo de otro UID (0) NO filtra ruta privada en tooltip"
assert_contains "$DUMP_SCAN_OTHER" '/home/alice' "escaneo de otro UID muestra unicamente public_scope sanitizado"

# Volver a idle limpio
rm -f "${SANDBOX}/var/tmp/clamguard/activity.state" "${SANDBOX}/home/alice/.cache/clamguard/activity.state"
"$CLI" pause resume all >/dev/null 2>&1
touch "${SANDBOX}/var/lib/clamav/daily.cld"

printf '=== Test 4: Preferencias de usuario (mode/style) y Guardrail RAM <16 GiB ===\n'

"$CLI" tray style symbolic >/dev/null 2>&1
DUMP_SYM="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_SYM" 'clamguard-active-symbolic.svg' "tray style symbolic resuelve variante -symbolic.svg"

"$CLI" tray mode activity-only >/dev/null 2>&1
DUMP_ACTONLY_IDLE="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_ACTONLY_IDLE" '"visible": false' "tray mode activity-only oculta icono en estado active"

"$CLI" pause set usb 15m >/dev/null 2>&1
DUMP_ACTONLY_PAUSED="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_ACTONLY_PAUSED" '"visible": true' "tray mode activity-only muestra icono cuando hay pausa/actividad"

"$CLI" tray mode disabled >/dev/null 2>&1
DUMP_DISABLED="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_DISABLED" '"visible": false' "tray mode disabled mantiene icono oculto"
"$CLI" pause resume all >/dev/null 2>&1
"$CLI" tray mode always >/dev/null 2>&1
"$CLI" tray style color >/dev/null 2>&1

# Guardrail RAM: 8 GiB -> true; 32 GiB -> false
DUMP_8G="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_8G" '"ram_warning_required": true' "equipo 8 GiB activa ram_warning_required: true"

printf 'MemTotal:      33554432 kB\n' > "${SANDBOX}/proc/meminfo"
DUMP_32G="$("$CLI" tray --dump-state)"
assert_contains "$DUMP_32G" '"ram_warning_required": false' "equipo 32 GiB desactiva ram_warning_required: false"

printf '=== Test 5: Despliegue pkg_manager (Cinnamon vs Headless) y desinstalación ===\n'

# 5a. Instalación en Cinnamon
XDG_CURRENT_DESKTOP="X-Cinnamon" DESKTOP_SESSION="cinnamon" \
  "$CLI" install --profile ligero --role dev --yes >/dev/null 2>&1

if [[ -x "${SANDBOX}/usr/local/libexec/clamguard/clamguard-tray" ]]; then
  pass "install despliega /usr/local/libexec/clamguard/clamguard-tray ejecutable"
else
  fail "install no desplego clamguard-tray"
fi

INSTALLED_SVGS="$(find "${SANDBOX}/usr/share/icons/hicolor/scalable/status" -name 'clamguard-*.svg' 2>/dev/null | wc -l)"
assert_eq "10" "$INSTALLED_SVGS" "install despliega los 10 SVG en hicolor/scalable/status"

if [[ -f "${SANDBOX}/usr/share/icons/hicolor/scalable/apps/clamguard-active.svg" ]]; then
  pass "install despliega icono de aplicacion en hicolor/scalable/apps"
else
  fail "install no desplego icono de aplicacion"
fi

if [[ -f "${SANDBOX}/usr/share/applications/clamguard-tray.desktop" && -f "${SANDBOX}/etc/xdg/autostart/clamguard-tray.desktop" ]]; then
  pass "install despliega .desktop en applications y xdg/autostart en Cinnamon"
else
  fail "install no desplego ambos archivos .desktop en Cinnamon"
fi

# 5b. Uninstall limpia todo
"$CLI" uninstall >/dev/null 2>&1
if [[ ! -e "${SANDBOX}/usr/share/applications/clamguard-tray.desktop" && ! -e "${SANDBOX}/etc/xdg/autostart/clamguard-tray.desktop" && ! -e "${SANDBOX}/usr/share/icons/hicolor/scalable/status/clamguard-active.svg" ]]; then
  pass "uninstall elimina lanzadores .desktop e iconos SVG desplegados"
else
  fail "uninstall dejo artefactos de bandeja/iconos residuales"
fi

# 5c. Degradación limpia en Headless (omite autostart XDG)
XDG_CURRENT_DESKTOP="" DESKTOP_SESSION="" DISPLAY="" WAYLAND_DISPLAY="" \
  "$CLI" install --profile ligero --role dev --yes >/dev/null 2>&1
if [[ -x "${SANDBOX}/usr/local/libexec/clamguard/clamguard-tray" && ! -e "${SANDBOX}/etc/xdg/autostart/clamguard-tray.desktop" ]]; then
  pass "install en headless omite autostart XDG limpiamente"
else
  fail "install en headless no degrado limpiamente"
fi

# Resumen
PASS_COUNT="$(grep -c '^PASS' "$RESULTS_FILE" || true)"
FAIL_COUNT="$(grep -c '^FAIL' "$RESULTS_FILE" || true)"
TOTAL_COUNT="$((PASS_COUNT + FAIL_COUNT))"

printf '\n==================================================\n'
printf 'Fase 007 Resultado: %d/%d PASS (%d FAIL)\n' "$PASS_COUNT" "$TOTAL_COUNT" "$FAIL_COUNT"
printf '==================================================\n'

(( FAIL_COUNT == 0 ))
