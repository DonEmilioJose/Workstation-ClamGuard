#!/usr/bin/env bash
# ==============================================================================
# tests/test_hotfix19_gui_selfupdate_signatures_and_milestones.sh
# Validación HotFix 19 (ADR-016) — 100% Sandbox (cero sudo real):
#   1. Anti-SIGPIPE y reapertura de --control-center + notificación D-Bus en
#      self-update cuando el lector del pipe (clamguard-tray) muere al parar tray
#   2. Fallback PKEXEC_UID en _cg_pkg_list_graphical_sessions cuando loginctl
#      no devuelve sesión gráfica
#   3. Estado dual real de firmas tras freshclam up-to-date (base 6h + verif <1m)
#      y alerta stale >72h ligada estrictamente a la base real en disco
#   4. Persistencia de 5 hitos en milestones.tsv fuera del anillo de 50 filas
#      de history.tsv + fallback inicial sin milestones.tsv + incremental 0 archivos
#   5. Verificación headless desktop/clamguard-tray --self-check y --dump-state
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"
TRAY="${REPO_ROOT}/desktop/clamguard-tray"

SANDBOX="$(mktemp -d /tmp/cg_hotfix19_test.XXXXXX)"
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
export CG_ALLOW_NONROOT_SANDBOX=1
export CG_TEST_ENABLE_TRAY_LIFECYCLE=1
export HOME="${SANDBOX}/home_alice"
export NO_COLOR=1
export XDG_CURRENT_DESKTOP="X-Cinnamon"
export XDG_SESSION_TYPE="x11"

MOCK_BIN="${SANDBOX}/mock_bin"
RUNUSER_LOG="${SANDBOX}/runuser.log"
NOTIFY_LOG="${SANDBOX}/notify.log"
mkdir -p "$MOCK_BIN" "$HOME" \
  "${CG_ROOT_PREFIX}/etc/clamguard" \
  "${CG_ROOT_PREFIX}/etc/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/fangfrisch" \
  "${CG_ROOT_PREFIX}/var/lib/clamguard" \
  "${CG_ROOT_PREFIX}/var/log/clamav" \
  "${CG_ROOT_PREFIX}/var/tmp/clamguard" \
  "${CG_ROOT_PREFIX}/usr/local/share/clamguard" \
  "${CG_ROOT_PREFIX}/run/user/1000" \
  "${CG_ROOT_PREFIX}/home/alice" \
  "${CG_ROOT_PREFIX}/tmp" \
  "${CG_ROOT_PREFIX}/proc"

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
cat > "${MOCK_BIN}/freshclam" <<'EOF'
#!/usr/bin/env bash
echo "daily.cld database is up-to-date"
exit 0
EOF
cat > "${MOCK_BIN}/fangfrisch" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MOCK_BIN}/clamscan" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MOCK_BIN}/runuser" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${RUNUSER_LOG}"
exit 0
EOF
cat > "${MOCK_BIN}/notify-send" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${NOTIFY_LOG}"
exit 0
EOF
cat > "${MOCK_BIN}/loginctl" <<'EOF'
#!/usr/bin/env bash
if [[ "${MOCK_LOGINCTL_EMPTY:-0}" == "1" ]]; then
  exit 0
fi
case "${1:-}" in
  list-sessions)
    printf 'c2 1000 alice seat0 tty7 active no -\n'
    ;;
  show-session)
    printf 'Type=x11\nState=active\nDisplay=:0\n'
    ;;
esac
EOF
cat > "${MOCK_BIN}/getent" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "passwd" && "${2:-}" == "1000" ]]; then
  printf 'alice:x:1000:1000:Alice:/home/alice:/bin/bash\n'
  exit 0
fi
/usr/bin/getent "$@"
EOF
chmod +x "${MOCK_BIN}"/*
export PATH="${MOCK_BIN}:${PATH}"

# ==============================================================================
# CASO 1: Anti-SIGPIPE y reapertura de --control-center en self-update desde GUI
# ==============================================================================
printf '\n=== [1] Anti-SIGPIPE y reapertura --control-center en self-update ===\n'

REMOTE_REPO="${SANDBOX}/remote_repo"
mkdir -p "$REMOTE_REPO"
cp -a "${REPO_ROOT}/bin" "${REPO_ROOT}/lib" "${REPO_ROOT}/etc" "${REPO_ROOT}/desktop" "${REPO_ROOT}/LICENSE" "$REMOTE_REPO/"
(
  cd "$REMOTE_REPO"
  git init -q -b main
  git config user.email "test@example.com"
  git config user.name "Test"
  git add -A
  git commit -q -m "snapshot hotfix19"
)
REMOTE_SHA="$(git -C "$REMOTE_REPO" rev-parse HEAD)"

# Simular proceso clamguard-tray vivo que sostiene el extremo lector del pipe de self-update
# y muere al recibir SIGTERM de _cg_pkg_stop_active_trays (cerrando el pipe -> SIGPIPE si no hay blindaje)
TRAY_LOCK="${CG_ROOT_PREFIX}/run/user/1000/clamguard-tray-1000.lock"
CC_FLAG="${CG_ROOT_PREFIX}/run/user/1000/clamguard-cc-open-1000.flag"
printf '1\n' > "$CC_FLAG"

: > "$RUNUSER_LOG"
: > "$NOTIFY_LOG"

SELFUPD_RC=0
python3 - "$CLI" "$REMOTE_REPO" "$TRAY_LOCK" <<'PY' || SELFUPD_RC=$?
import os, signal, subprocess, sys, time

cli, remote_repo, lock_path = sys.argv[1], sys.argv[2], sys.argv[3]
r_fd, w_fd = os.pipe()

# Proceso hijo que simula clamguard-tray leyendo el pipe hasta recibir SIGTERM
tray_pid = os.fork()
if tray_pid == 0:
    os.close(w_fd)
    def _bye(_sig, _frm):
        try:
            os.close(r_fd)
        except OSError:
            pass
        os._exit(0)
    signal.signal(signal.SIGTERM, _bye)
    while True:
        try:
            chunk = os.read(r_fd, 4096)
            if not chunk:
                break
        except OSError:
            break
    os._exit(0)

os.close(r_fd)
with open(lock_path, "w", encoding="utf-8") as fh:
    fh.write(f"{tray_pid}\n")

env = dict(os.environ)
env["CG_REPO_GIT_URL"] = remote_repo
env["CG_REPO_BRANCH"] = "main"
env["PKEXEC_UID"] = "1000"

proc = subprocess.Popen([cli, "update", "--apply", "--allow-unsigned"], stdout=w_fd, stderr=w_fd, env=env)
os.close(w_fd)
rc = proc.wait()
try:
    os.waitpid(tray_pid, os.WNOHANG)
except ChildProcessError:
    pass
sys.exit(rc)
PY

assert_eq "0" "$SELFUPD_RC" "cg_update_apply sobrevive al cierre del pipe tras matar clamguard-tray (sin SIGPIPE)"
BUILD_INFO_CONTENT="$(cat "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO" 2>/dev/null || true)"
assert_contains "$BUILD_INFO_CONTENT" "$REMOTE_SHA" "BUILD_INFO refleja el nuevo commit tras self-update"
RUNUSER_CONTENT="$(cat "$RUNUSER_LOG" 2>/dev/null || true)"
NOTIFY_CONTENT="$(cat "$NOTIFY_LOG" 2>/dev/null || true)"
assert_contains "$RUNUSER_CONTENT" "tray start --control-center" "install relanzó clamguard tray start --control-center"
assert_contains "$NOTIFY_CONTENT" "Workstation-ClamGuard actualizado" "self-update emitió notificación D-Bus al finalizar"
assert_eq "0" "$( [[ -f "$CC_FLAG" ]] && echo 1 || echo 0 )" "flag cc-open consumido tras captura en _cg_pkg_stop_active_trays"

# ==============================================================================
# CASO 2: Fallback PKEXEC_UID en _cg_pkg_list_graphical_sessions sin loginctl
# ==============================================================================
printf '\n=== [2] Fallback PKEXEC_UID en _cg_pkg_list_graphical_sessions ===\n'

PK_SESS_OUT="$(
  MOCK_LOGINCTL_EMPTY=1 PKEXEC_UID=1000 SUDO_UID="" SUDO_USER="" \
  bash -c '
    source "'"${REPO_ROOT}/lib/core.sh"'"
    source "'"${REPO_ROOT}/lib/hw_detect.sh"'"
    source "'"${REPO_ROOT}/lib/profiles.sh"'"
    source "'"${REPO_ROOT}/lib/pkg_manager.sh"'"
    _cg_pkg_list_graphical_sessions
  '
)"
assert_contains "$PK_SESS_OUT" $'1000\talice\t' "Fallback PKEXEC_UID resuelve sesión gráfica de usuario 1000 (alice)"

# ==============================================================================
# CASO 3: Estado dual real de firmas (base 6h + verificado <1m; stale >72h)
# ==============================================================================
printf '\n=== [3] Estado dual de firmas tras freshclam up-to-date y alerta >72h ===\n'

rm -f "${CG_ROOT_PREFIX}/var/lib/clamguard/milestones.tsv" "${CG_ROOT_PREFIX}/var/lib/clamguard/history.tsv"
printf 'dummy-daily-db\n' > "${CG_ROOT_PREFIX}/var/lib/clamav/daily.cld"
touch -d '6 hours ago' "${CG_ROOT_PREFIX}/var/lib/clamav/daily.cld"

"$CLI" signatures update >/dev/null 2>&1

STATUS_JSON_6H="$("$CLI" status --json)"
python3 - "$STATUS_JSON_6H" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
s = d["signatures"]
assert s["age_hours"] == 6, f"age_hours esperado 6, actual {s['age_hours']}"
assert s["stale"] is False, f"stale esperado False, actual {s['stale']}"
assert s["checked_age_minutes"] in (0, 1), f"checked_age_minutes esperado 0..1, actual {s['checked_age_minutes']}"
assert s["last_checked"] != "not_found", "last_checked no debe ser not_found"
assert d["milestones"]["signatures"]["result"] == "updated", f"milestone signatures inesperado: {d['milestones']['signatures']}"
PY
assert_eq "0" "$?" "status --json refleja base 6h + verificación <1m (stale=false)"

DUMP_6H="$(python3 "$TRAY" --dump-state)"
python3 - "$DUMP_6H" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert "base hace 6h" in d["tooltip"], f"tooltip sin 'base hace 6h': {d['tooltip']}"
assert "verificado hace <1m" in d["tooltip"] or "verificado hace 1m" in d["tooltip"], f"tooltip sin verificado reciente: {d['tooltip']}"
assert "[OK]" in d["tooltip"], f"tooltip sin [OK]: {d['tooltip']}"
assert "milestones" in d and d["milestones"]["signatures"]["result"] == "updated"
PY
assert_eq "0" "$?" "clamguard-tray --dump-state expone texto dual (base 6h + verif <1m) y milestones"

# Ahora envejecer daily.cld a 80h y ejecutar freshclam up-to-date -> stale DEBE ser true
touch -d '80 hours ago' "${CG_ROOT_PREFIX}/var/lib/clamav/daily.cld"
"$CLI" signatures update >/dev/null 2>&1
STATUS_JSON_80H="$("$CLI" status --json)"
python3 - "$STATUS_JSON_80H" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
s = d["signatures"]
assert s["age_hours"] >= 79, f"age_hours esperado >=79, actual {s['age_hours']}"
assert s["stale"] is True, f"stale esperado True para base >72h aunque se verificó, actual {s['stale']}"
assert s["checked_age_minutes"] in (0, 1), f"checked_age_minutes esperado 0..1, actual {s['checked_age_minutes']}"
PY
assert_eq "0" "$?" "Alerta stale (>72h) sigue ligada a la antigüedad real de la base en disco"

# ==============================================================================
# CASO 4: 5 Hitos persistentes fuera del anillo de 50 filas + fallback sin milestones.tsv
# ==============================================================================
printf '\n=== [4] 5 Hitos en milestones.tsv (fallback + rotación >50 filas + incremental 0 archivos) ===\n'

# 4.1 Fallback sin milestones.tsv leyendo history.tsv y mtimes existentes
rm -f "${CG_ROOT_PREFIX}/var/lib/clamguard/milestones.tsv"
touch -d '2 hours ago' "${CG_ROOT_PREFIX}/var/lib/clamav/daily.cld"
touch -d '3 hours ago' "${CG_ROOT_PREFIX}/var/lib/fangfrisch/db.sqlite"
cat > "${CG_ROOT_PREFIX}/var/lib/clamguard/history.tsv" <<'EOF'
TIMESTAMP_ISO	EVENT_TYPE	OWNER_UID	PUBLIC_SCOPE	FILES_SCANNED	THREATS_FOUND	DURATION_SEC	RESULT
2026-12-26T10:00:00Z	full	0	/home,/tmp	120	0	12	clean
2026-12-26T12:00:00Z	system	0	/	500	0	45	clean
EOF

FB_JSON="$("$CLI" status --json)"
python3 - "$FB_JSON" <<'PY'
import json, sys
ms = json.loads(sys.argv[1])["milestones"]
assert ms["full"]["timestamp"] == "2026-12-26T10:00:00Z" and ms["full"]["result"] == "clean"
assert ms["system"]["timestamp"] == "2026-12-26T12:00:00Z" and ms["system"]["result"] == "clean"
assert ms["signatures"]["timestamp"] != "never" and ms["signatures"]["result"] == "updated"
assert ms["fangfrisch"]["timestamp"] != "never" and ms["fangfrisch"]["result"] == "updated"
PY
assert_eq "0" "$?" "Fallback sin milestones.tsv recupera datos previos de history.tsv y mtimes en disco"

# 4.2 Registrar los 5 hitos (incluyendo incremental con 0 archivos nuevos) y rotar history.tsv con 55 eventos path
"$CLI" signatures update >/dev/null 2>&1
"$CLI" signatures fangfrisch-sync >/dev/null 2>&1
# Incremental con 0 archivos nuevos
"$CLI" scan incremental --force-battery >/dev/null 2>&1 || true

bash -c '
  source "'"${REPO_ROOT}/lib/core.sh"'"
  source "'"${REPO_ROOT}/lib/activity.sh"'"
  cg_activity_record_history "full" "/home,/tmp" "42" "0" "clean" "0"
  cg_activity_record_history "system" "/" "100" "0" "clean" "0"
  for i in $(seq 1 55); do
    cg_activity_record_history "path" "/home/alice" "1" "0" "clean" "1000"
  done
'

ROTATED_JSON="$("$CLI" status --json)"
python3 - "$ROTATED_JSON" <<'PY'
import json, sys
ms = json.loads(sys.argv[1])["milestones"]
for key in ("signatures", "fangfrisch", "incremental", "full", "system"):
    assert ms[key]["timestamp"] != "never", f"Hito {key} perdido tras rotar history.tsv"
    assert ms[key]["epoch"] > 0, f"Hito {key} sin epoch válido"
assert ms["incremental"]["result"] == "clean", f"Incremental 0 archivos inesperado: {ms['incremental']}"
assert ms["full"]["result"] == "clean"
assert ms["system"]["result"] == "clean"
PY
assert_eq "0" "$?" "Los 5 hitos sobreviven en milestones.tsv tras rotar las 50 filas de history.tsv"

# Verificar salida humana de status y cabecera TUI
STATUS_TXT="$("$CLI" status)"
assert_contains "$STATUS_TXT" "[Últimas Ejecuciones]" "status texto incluye sección [Últimas Ejecuciones]"
assert_contains "$STATUS_TXT" "Feeds Fangfrisch:" "status texto lista Feeds Fangfrisch"
assert_contains "$STATUS_TXT" "Sistema (/):" "status texto lista Sistema (/)"

TUI_OUT="$(printf '0\n' | "$CLI" tui 2>&1 || true)"
assert_contains "$TUI_OUT" "Fangfrisch=" "Cabecera TUI muestra resumen compacto de hitos"

# ==============================================================================
# CASO 5: Verificación headless de desktop/clamguard-tray --self-check
# ==============================================================================
printf '\n=== [5] Verificación headless desktop/clamguard-tray --self-check ===\n'

SC_OUT="$(python3 "$TRAY" --self-check)"
python3 - "$SC_OUT" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
assert r["ok"] is True, f"self-check falló: {r['errors']}"
PY
assert_eq "0" "$?" "desktop/clamguard-tray --self-check pasa sin errores"

printf '\n============================================================\n'
printf 'Resultado HotFix 19: %d PASS, %d FAIL\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '============================================================\n'
(( FAIL_COUNT == 0 ))
