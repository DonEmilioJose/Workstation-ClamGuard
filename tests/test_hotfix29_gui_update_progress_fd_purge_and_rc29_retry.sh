#!/usr/bin/env bash
# ==============================================================================
# Suite de Pruebas HotFix 29 (ADR-026 / v1.0.3):
#   1) release_foreign_lock_fds(): cierra en memoria FDs .lock ajenos (liberando
#      flock de self-update.lock) mientras preserva clamguard-tray-<uid>.lock
#   2) has_active_self_update_job(): discrimina tarea self-update activa vs inactiva
#   3) build_detached_update_recovery_cmd():
#      - 3A: éxito en pkexec -> ejecuta tray stop + pkexec (sin doble tray start)
#      - 3B: fallo en pkexec -> ejecuta tray stop + pkexec + fallback tray start --control-center + notify-send
#   4) Validación GTK3 --self-check (0 errores, 5 pestañas)
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TRAY_BIN="${REPO_ROOT}/desktop/clamguard-tray"

PASS_COUNT=0
FAIL_COUNT=0
SB=""

cleanup() {
  local rc=$?
  if [[ -n "${SB:-}" && -d "$SB" ]]; then
    rm -rf "$SB"
  fi
  return "$rc"
}
trap cleanup EXIT

pass() { PASS_COUNT=$((PASS_COUNT + 1)); printf '  [PASS] %s\n' "$1"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf '  [FAIL] %s\n' "$1" >&2; }

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [[ "$expected" == "$actual" ]]; then pass "$msg"; else fail "$msg (esperado='${expected}', actual='${actual}')"; fi
}

assert_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" == *"$needle"* ]]; then pass "$msg"; else fail "$msg (no contiene '${needle}')"; fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" != *"$needle"* ]]; then pass "$msg"; else fail "$msg (contiene '${needle}' inesperadamente)"; fi
}

SB="$(mktemp -d)"
mkdir -p "${SB}/var/tmp/clamguard/locks" "${SB}/run_user" "${SB}/mockbin"

# ==============================================================================
printf '\n=== [1/4] release_foreign_lock_fds(): purga self-update.lock preservando tray lock ===\n'
# ==============================================================================
PY1_OUT="$(
  XDG_RUNTIME_DIR="${SB}/run_user" \
  CG_ROOT_PREFIX="$SB" \
  python3 - "$TRAY_BIN" "${SB}/var/tmp/clamguard/locks/self-update.lock" <<'PY'
import fcntl, importlib.machinery, importlib.util, os, subprocess, sys

tray_path, foreign_lock = sys.argv[1], sys.argv[2]
loader = importlib.machinery.SourceFileLoader("clamguard_tray_mod", tray_path)
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

paths = mod.GuardPaths()
paths.lock_file.parent.mkdir(parents=True, exist_ok=True)
own_fd = os.open(str(paths.lock_file), os.O_CREAT | os.O_RDWR, 0o600)
fcntl.flock(own_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

foreign_fd = os.open(foreign_lock, os.O_CREAT | os.O_RDWR, 0o600)
fcntl.flock(foreign_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

# Antes de purgar, flock externo sobre self-update.lock debe fallar (rc=1)
pre_rc = subprocess.run(["flock", "-n", foreign_lock, "true"]).returncode

closed = mod.release_foreign_lock_fds(paths)

# Tras purgar, flock externo sobre self-update.lock debe triunfar (rc=0)
post_rc = subprocess.run(["flock", "-n", foreign_lock, "true"]).returncode

# El candado propio de clamguard-tray DEBE seguir abierto y bloqueado (rc=1 externo)
own_rc = subprocess.run(["flock", "-n", str(paths.lock_file), "true"]).returncode

os.close(own_fd)
print(f"PRE={pre_rc} POST={post_rc} OWN={own_rc} CLOSED_CNT={len(closed)}")
PY
)"

assert_contains "$PY1_OUT" "PRE=1" "1A: self-update.lock bloqueado antes de release_foreign_lock_fds()"
assert_contains "$PY1_OUT" "POST=0" "1B: release_foreign_lock_fds() libera flock sobre self-update.lock en memoria"
assert_contains "$PY1_OUT" "OWN=1" "1C: candado propio clamguard-tray-<uid>.lock permanece abierto e intacto"
assert_contains "$PY1_OUT" "CLOSED_CNT=1" "1D: exactamente 1 descriptor ajeno cerrado"

# ==============================================================================
printf '\n=== [2/4] has_active_self_update_job(): discriminación de tarea activa ===\n'
# ==============================================================================
PY2_OUT="$(
  CG_ROOT_PREFIX="$SB" \
  python3 - "$TRAY_BIN" <<'PY'
import importlib.machinery, importlib.util, sys
loader = importlib.machinery.SourceFileLoader("clamguard_tray_mod", sys.argv[1])
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
paths = mod.GuardPaths()
r_idle = mod.has_active_self_update_job(paths, {"jobs": []})
r_scan = mod.has_active_self_update_job(paths, {"jobs": [{"scan_type": "path", "state": "scanning"}]})
r_done = mod.has_active_self_update_job(paths, {"jobs": [{"scan_type": "self-update", "state": "completed"}]})
r_act  = mod.has_active_self_update_job(paths, {"jobs": [{"scan_type": "self-update", "state": "updating"}]})
print(f"IDLE={r_idle} SCAN={r_scan} DONE={r_done} ACT={r_act}")
PY
)"

assert_contains "$PY2_OUT" "IDLE=False" "2A: sin jobs retorna False"
assert_contains "$PY2_OUT" "SCAN=False" "2B: job de escaneo path no se confunde con self-update"
assert_contains "$PY2_OUT" "DONE=False" "2C: job self-update completed retorna False"
assert_contains "$PY2_OUT" "ACT=True" "2D: job self-update updating retorna True"

# ==============================================================================
printf '\n=== [3/4] build_detached_update_recovery_cmd(): éxito y fallback de reapertura ===\n'
# ==============================================================================
LOG3="${SB}/recovery.log"
cat > "${SB}/mockbin/clamguard_mock" <<EOF
#!/usr/bin/env bash
printf 'CLI:%s\n' "\$*" >> "${LOG3}"
exit 0
EOF
cat > "${SB}/mockbin/pkexec" <<EOF
#!/usr/bin/env bash
printf 'PKEXEC:%s\n' "\$*" >> "${LOG3}"
exit "\${MOCK_PKEXEC_RC:-0}"
EOF
cat > "${SB}/mockbin/notify-send" <<EOF
#!/usr/bin/env bash
printf 'NOTIFY:%s\n' "\$*" >> "${LOG3}"
exit 0
EOF
chmod +x "${SB}/mockbin/clamguard_mock" "${SB}/mockbin/pkexec" "${SB}/mockbin/notify-send"

# 3A: Éxito (pkexec rc=0) -> tray stop + pkexec self-update-signed, SIN fallback tray start ni notify
: > "$LOG3"
PATH="${SB}/mockbin:${PATH}" MOCK_PKEXEC_RC=0 python3 - "$TRAY_BIN" "${SB}/mockbin/clamguard_mock" <<'PY'
import importlib.machinery, importlib.util, subprocess, sys
loader = importlib.machinery.SourceFileLoader("clamguard_tray_mod", sys.argv[1])
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
paths = mod.GuardPaths()
paths.cli_bin = sys.argv[2]
cmd = mod.build_detached_update_recovery_cmd(paths, reopen_cc=True, use_signed_ops=True)
subprocess.run(cmd, check=True)
PY

LOG3A="$(cat "$LOG3")"
assert_contains "$LOG3A" "CLI:tray stop" "3A-1: recuperación detiene primero el applet (tray stop)"
assert_contains "$LOG3A" "self-update-signed" "3A-2: recuperación invoca pkexec self-update-signed"
assert_not_contains "$LOG3A" "CLI:tray start" "3A-3: en éxito no duplica tray start (lo hace install)"
assert_not_contains "$LOG3A" "NOTIFY:" "3A-4: en éxito no envía notificación de error"

# 3B: Fallo (pkexec rc=1) -> tray stop + pkexec + fallback tray start --control-center + notify-send
: > "$LOG3"
PATH="${SB}/mockbin:${PATH}" MOCK_PKEXEC_RC=1 python3 - "$TRAY_BIN" "${SB}/mockbin/clamguard_mock" <<'PY'
import importlib.machinery, importlib.util, subprocess, sys
loader = importlib.machinery.SourceFileLoader("clamguard_tray_mod", sys.argv[1])
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
paths = mod.GuardPaths()
paths.cli_bin = sys.argv[2]
cmd = mod.build_detached_update_recovery_cmd(paths, reopen_cc=True, use_signed_ops=True)
subprocess.run(cmd, check=True)
PY

LOG3B="$(cat "$LOG3")"
assert_contains "$LOG3B" "CLI:tray stop" "3B-1: fallback detiene applet previo"
assert_contains "$LOG3B" "CLI:tray start --control-center" "3B-2: ante fallo de red reabre automáticamente --control-center"
assert_contains "$LOG3B" "NOTIFY:" "3B-3: ante fallo de red notifica al usuario por D-Bus"

# ==============================================================================
printf '\n=== [4/4] Validación GTK3 --self-check ===\n'
# ==============================================================================
SELF_CHK="$("$TRAY_BIN" --self-check 2>/dev/null || true)"
assert_contains "$SELF_CHK" '"errors": []' "4A: clamguard-tray --self-check sin errores"
assert_contains "$SELF_CHK" '"control_center_tabs": 5' "4B: Centro de Control mantiene 5 pestañas"

printf '\n==============================================================\n'
printf 'Resumen HotFix 29: PASS=%d | FAIL=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '==============================================================\n'
[[ "$FAIL_COUNT" -eq 0 ]]
