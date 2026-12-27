#!/usr/bin/env bash
# ==============================================================================
# tests/test_hotfix18_polkit_fallback_and_github_report.sh
# Validación HotFix 18 (ADR-015) — 100% Sandbox (cero sudo real):
#   1. Fallback reactivo Polkit ('No session for cookie') -> sudo sin imprimir
#      'This incident has been reported.'
#   2. Detección preventiva de ausencia de session-*.scope en TTY (1 sola
#      contraseña vía sudo para admin; Nivel 1 ops mantiene pkexec)
#   3. Cancelación voluntaria y contraseña incorrecta sin falso reporte ni spam
#      de GitHub Issues
#   4. Error técnico inesperado recomienda GitHub Issues con diagnóstico limpio
#      y rutas privadas enmascaradas (~)
#   5. Pruebas unitarias Python de desktop/clamguard-tray (--self-check,
#      sanitize_error_text, classify_elevation_failure, build_sudo_askpass_command,
#      format_diagnostic_report) y <vendor_url> en org.clamguard.policy
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"
TRAY="${REPO_ROOT}/desktop/clamguard-tray"
POLICY="${REPO_ROOT}/etc/polkit/org.clamguard.policy"

SANDBOX="$(mktemp -d /tmp/cg_hotfix18_test.XXXXXX)"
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

export CG_ROOT_PREFIX="${SANDBOX}/root"
export HOME="${SANDBOX}/home_alice"
export NO_COLOR=1
export XDG_CURRENT_DESKTOP="X-Cinnamon"
export XDG_SESSION_TYPE="x11"

MOCK_BIN="${SANDBOX}/mock_bin"
PKEXEC_LOG="${SANDBOX}/pkexec.log"
SUDO_LOG="${SANDBOX}/sudo.log"
mkdir -p "$MOCK_BIN" "$HOME" \
  "${CG_ROOT_PREFIX}/etc/clamguard" \
  "${CG_ROOT_PREFIX}/etc/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/clamguard" \
  "${CG_ROOT_PREFIX}/var/tmp/clamguard" \
  "${CG_ROOT_PREFIX}/usr/local/share/clamguard" \
  "${CG_ROOT_PREFIX}/proc"

cat > "${CG_ROOT_PREFIX}/proc/meminfo" <<'EOF'
MemTotal:        8192000 kB
EOF
cat > "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO" <<'EOF'
CG_BUILD_VERSION="1.0.0"
CG_BUILD_COMMIT="abcdef1234567890"
EOF
cat > "${CG_ROOT_PREFIX}/etc/clamav/clamd.conf" <<'EOF'
LocalSocket /run/clamav/clamd.ctl
User clamav
EOF

# Mocks mínimos de sistema
cat > "${MOCK_BIN}/apt-get" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MOCK_BIN}/fangfrisch" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MOCK_BIN}/nproc" <<'EOF'
#!/usr/bin/env bash
echo 4
EOF
cat > "${MOCK_BIN}/freshclam" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

# Mock pkexec configurable por MOCK_PKEXEC_MODE
cat > "${MOCK_BIN}/pkexec" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$PKEXEC_LOG"
case "${MOCK_PKEXEC_MODE:-pass}" in
  no_session)
    cat >&2 <<'ERR'
==== AUTHENTICATING FOR org.clamguard.admin ====
Administrator authentication is required to change system-wide Workstation-ClamGuard settings.
Authenticating as: Alice (alice)
polkit-agent-helper-1: error response to PolicyKit daemon: GDBus.Error:org.freedesktop.PolicyKit1.Error.Failed: No session for cookie
==== AUTHENTICATION FAILED ====
Error executing command as another user: Not authorized

This incident has been reported.
ERR
    exit 127
    ;;
  dismissed)
    cat >&2 <<'ERR'
Error executing command as another user: Request dismissed

This incident has been reported.
ERR
    exit 126
    ;;
  unexpected)
    cat >&2 <<'ERR'
[❌] Fallo inesperado leyendo /home/alice/secreto.txt (EIO)

This incident has been reported.
ERR
    exit 1
    ;;
  pass|*)
    export PKEXEC_UID="${MOCK_CALLER_UID:-1000}"
    export CG_ALLOW_NONROOT_SANDBOX=1
    exec "$@"
    ;;
esac
EOF

# Mock sudo configurable por MOCK_SUDO_MODE
cat > "${MOCK_BIN}/sudo" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$SUDO_LOG"
case "${MOCK_SUDO_MODE:-pass}" in
  wrong_pw)
    cat >&2 <<'ERR'
sudo: 3 incorrect password attempts
This incident will be reported.
ERR
    exit 1
    ;;
  pass|*)
    export CG_ALLOW_NONROOT_SANDBOX=1
    exec "$@"
    ;;
esac
EOF

chmod +x "${MOCK_BIN}/apt-get" "${MOCK_BIN}/fangfrisch" "${MOCK_BIN}/systemctl" "${MOCK_BIN}/nproc" "${MOCK_BIN}/freshclam" "${MOCK_BIN}/pkexec" "${MOCK_BIN}/sudo"
export PATH="${MOCK_BIN}:${PATH}"
export PKEXEC_LOG SUDO_LOG

# Instalar en sandbox para poblar config y helpers
CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" install --profile ligero --role dev --yes >/dev/null 2>&1
cat > "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO" <<'EOF'
CG_BUILD_VERSION="1.0.0"
CG_BUILD_COMMIT="abcdef1234567890"
EOF

printf '=== Test 1: Fallback reactivo Polkit (No session for cookie) -> sudo ===\n'
: > "$PKEXEC_LOG"
: > "$SUDO_LOG"
OUT1=""
RC1=0
OUT1="$(MOCK_PKEXEC_MODE=no_session MOCK_SUDO_MODE=pass CG_TEST_ALLOW_SUDO_FALLBACK=1 "$CLI" profile apply auto 2>&1)" || RC1=$?
assert_eq "0" "$RC1" "profile apply auto tiene éxito mediante fallback reactivo a sudo"
assert_contains "$(cat "$PKEXEC_LOG")" "profile-apply auto" "pkexec fue intentado primero"
assert_contains "$(cat "$SUDO_LOG")" "PKEXEC_UID=" "sudo fue invocado preservando PKEXEC_UID"
assert_contains "$(cat "$SUDO_LOG")" "profile-apply auto" "sudo ejecutó clamguard-admin-pkexec profile-apply auto"
assert_not_contains "$OUT1" "This incident has been reported" "No se filtró 'This incident has been reported.'"
assert_not_contains "$OUT1" "github.com/DonEmilioJose/Workstation-ClamGuard/issues" "No muestra recomendación GitHub cuando fallback tuvo éxito"

printf '\n=== Test 2: Detección preventiva sin session-*.scope en TTY ===\n'
CGROUP_VTE="${SANDBOX}/cgroup_vte"
printf '0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-1234.scope\n' > "$CGROUP_VTE"
: > "$PKEXEC_LOG"
: > "$SUDO_LOG"
OUT2=""
RC2=0
OUT2="$(CG_TEST_CGROUP_FILE="$CGROUP_VTE" CG_TEST_POLKIT_SESSION_MODE=1 CG_TEST_FORCE_TTY=1 MOCK_PKEXEC_MODE=no_session MOCK_SUDO_MODE=pass "$CLI" profile apply ligero 2>&1)" || RC2=$?
assert_eq "0" "$RC2" "profile apply ligero tiene éxito por detección preventiva"
assert_eq "" "$(cat "$PKEXEC_LOG")" "pkexec NO fue invocado en TTY sin session-*.scope (evita doble contraseña)"
assert_contains "$(cat "$SUDO_LOG")" "profile-apply ligero" "sudo fue invocado directamente para admin"

# Verificar que Nivel 1 ops mantiene pkexec (no pide sudo)
: > "$PKEXEC_LOG"
: > "$SUDO_LOG"
RC2_OPS=0
CG_TEST_CGROUP_FILE="$CGROUP_VTE" CG_TEST_POLKIT_SESSION_MODE=1 CG_TEST_FORCE_TTY=1 MOCK_PKEXEC_MODE=pass MOCK_SUDO_MODE=pass "$CLI" signatures update >/dev/null 2>&1 || RC2_OPS=$?
assert_eq "0" "$RC2_OPS" "signatures update (ops Nivel 1) tiene éxito"
assert_contains "$(cat "$PKEXEC_LOG")" "signatures-update" "Nivel 1 ops sigue usando pkexec sin contraseña"
assert_eq "" "$(cat "$SUDO_LOG")" "Nivel 1 ops no invoca sudo"

printf '\n=== Test 3: Cancelación voluntaria y contraseña incorrecta (sin falso reporte ni GitHub) ===\n'
: > "$PKEXEC_LOG"
: > "$SUDO_LOG"
OUT3A=""
RC3A=0
OUT3A="$(MOCK_PKEXEC_MODE=dismissed "$CLI" profile apply realtime 2>&1)" || RC3A=$?
assert_eq "126" "$RC3A" "Cancelación voluntaria devuelve rc=126"
assert_not_contains "$OUT3A" "This incident" "Cancelación suprime 'This incident has been reported.'"
assert_not_contains "$OUT3A" "github.com/DonEmilioJose/Workstation-ClamGuard/issues" "Cancelación no sugiere abrir Issue en GitHub"

OUT3B=""
RC3B=0
OUT3B="$(CG_TEST_CGROUP_FILE="$CGROUP_VTE" CG_TEST_POLKIT_SESSION_MODE=1 CG_TEST_FORCE_TTY=1 MOCK_SUDO_MODE=wrong_pw "$CLI" profile apply realtime 2>&1)" || RC3B=$?
assert_eq "1" "$RC3B" "Contraseña incorrecta en sudo devuelve rc=1"
assert_not_contains "$OUT3B" "This incident" "Contraseña incorrecta suprime 'This incident will be reported.'"
assert_not_contains "$OUT3B" "github.com/DonEmilioJose/Workstation-ClamGuard/issues" "Contraseña incorrecta no sugiere abrir Issue en GitHub"

printf '\n=== Test 4: Error técnico inesperado recomienda GitHub Issues sin datos privados ===\n'
OUT4=""
RC4=0
OUT4="$(MOCK_PKEXEC_MODE=unexpected "$CLI" profile apply realtime 2>&1)" || RC4=$?
assert_eq "1" "$RC4" "Error técnico inesperado propaga rc=1"
assert_not_contains "$OUT4" "This incident has been reported" "Error técnico suprime 'This incident has been reported.'"
assert_contains "$OUT4" "https://github.com/DonEmilioJose/Workstation-ClamGuard/issues" "Error técnico recomienda GitHub Issues"
assert_contains "$OUT4" "Diagnóstico: Workstation-ClamGuard v1.0.0 (abcdef123456)" "Incluye bloque diagnóstico compacto"
assert_contains "$OUT4" "acción=profile-apply" "Incluye acción fallida en el diagnóstico"
assert_not_contains "$OUT4" "/home/alice" "Enmascara rutas privadas /home/<user> en el diagnóstico"
assert_contains "$OUT4" "~/secreto.txt" "Reemplaza ruta privada por ~"

printf '\n=== Test 5: GUI (desktop/clamguard-tray) y política org.clamguard.policy ===\n'
assert_contains "$(cat "$POLICY")" "<vendor_url>https://github.com/DonEmilioJose/Workstation-ClamGuard</vendor_url>" "org.clamguard.policy tiene vendor_url oficial"

SELF_JSON="$(python3 "$TRAY" --self-check)"
assert_contains "$SELF_JSON" '"ok": true' "clamguard-tray --self-check pasa en verde"

PY_OUT="$(python3 - "$TRAY" <<'PY'
import importlib.machinery
import importlib.util
import os
import sys
from pathlib import Path

tray_path = sys.argv[1]
loader = importlib.machinery.SourceFileLoader("tray_mod", tray_path)
spec = importlib.util.spec_from_loader("tray_mod", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

# 1. sanitize_error_text
home = str(Path.home())
raw = (
    "==== AUTHENTICATING FOR org.clamguard.admin ====\n"
    "Authenticating as: Alice (alice)\n"
    f"Error leyendo {home}/doc.txt y /home/bob/priv.txt\n"
    "\n"
    "This incident has been reported.\n"
    "This incident will be reported.\n"
)
clean = mod.sanitize_error_text(raw)
assert "incident" not in clean.lower(), f"No filtró incident: {clean!r}"
assert "AUTHENTICATING" not in clean, f"No filtró cabecera Polkit: {clean!r}"
assert home not in clean and "/home/bob" not in clean, f"No enmascaró HOME: {clean!r}"
assert "~/doc.txt" in clean and "~/priv.txt" in clean, f"No reemplazó con ~: {clean!r}"

# 2. classify_elevation_failure
assert mod.classify_elevation_failure(127, "polkit-agent-helper-1: ... No session for cookie") == "polkit_no_session"
assert mod.classify_elevation_failure(127, "Error executing command as another user: No authentication agent found.") == "polkit_no_session"
assert mod.classify_elevation_failure(126, "Error executing command as another user: Request dismissed") == "user_cancelled"
assert mod.classify_elevation_failure(1, "sudo: 3 incorrect password attempts") == "auth_denied"
assert mod.classify_elevation_failure(1, "[❌] fallo interno del motor") == "unexpected_error"

# 3. build_sudo_askpass_command
paths = mod.GuardPaths()
argv, env = mod.build_sudo_askpass_command(paths, ["pkexec", "/usr/local/libexec/clamguard/clamguard-admin-pkexec", "profile-apply", "auto"])
assert argv[:4] == ["sudo", "-A", "-p", "[clamguard-askpass] "], f"argv inválido: {argv}"
assert f"PKEXEC_UID={os.getuid()}" in argv, f"falta PKEXEC_UID: {argv}"
assert argv[-2:] == ["profile-apply", "auto"], f"args faltantes: {argv}"
assert Path(env["SUDO_ASKPASS"]).resolve() == Path(tray_path).resolve(), f"SUDO_ASKPASS inesperado: {env['SUDO_ASKPASS']}"

# 4. format_diagnostic_report sin datos privados
diag = mod.format_diagnostic_report(paths, action="profile-apply", rc=1, detail=f"Fallo en {home}/file")
assert "Workstation-ClamGuard v1.0.0 (abcdef123456)" in diag, f"versión/commit faltante: {diag}"
assert "Acción: profile-apply" in diag, f"acción faltante: {diag}"
assert "Código de salida: 1" in diag, f"rc faltante: {diag}"
assert home not in diag, f"HOME expuesto en diagnóstico: {diag}"
assert mod.ISSUES_URL == "https://github.com/DonEmilioJose/Workstation-ClamGuard/issues"

print("PY_HOTFIX18_OK")
PY
)"
assert_contains "$PY_OUT" "PY_HOTFIX18_OK" "Funciones Python GUI de HotFix 18 verificadas"

printf '\n====================================================================\n'
printf 'Resumen HotFix 18: %d PASS, %d FAIL\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '====================================================================\n'
(( FAIL_COUNT == 0 ))
