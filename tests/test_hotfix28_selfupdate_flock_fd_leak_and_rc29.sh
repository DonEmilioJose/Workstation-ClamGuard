#!/usr/bin/env bash
# ==============================================================================
# Suite de Pruebas HotFix 28 (ADR-026 / v1.0.2):
#   1) Cero fuga de descriptor flock (self-update.lock) hacia clamguard-tray +
#      dos self-update consecutivos exitosos (rc=0) con el applet vivo
#   2) Auto-recuperación (self-healing) ante candado huérfano de v1.0.0/v1.0.1
#      (padre muerto + hijo reteniendo flock en /proc/locks)
#   3) Contención legítima (otro self-update vivo) -> rc=29 con mensaje claro en stderr
#   4) Helper cg_close_extra_fds y validación GTK3 --self-check
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"

PASS_COUNT=0
FAIL_COUNT=0
SB=""
BG_PIDS=()

cleanup() {
  local rc=$?
  local p
  for p in "${BG_PIDS[@]:-}"; do
    [[ -n "$p" ]] && kill -KILL "$p" 2>/dev/null || true
  done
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
mkdir -p \
  "${SB}/proc" \
  "${SB}/sys/class/power_supply/AC0" \
  "${SB}/etc/clamguard/roles" \
  "${SB}/etc/clamav" \
  "${SB}/etc/fangfrisch" \
  "${SB}/etc/systemd/system" \
  "${SB}/etc/udev/rules.d" \
  "${SB}/etc/logrotate.d" \
  "${SB}/etc/tmpfiles.d" \
  "${SB}/etc/xdg/autostart" \
  "${SB}/etc/xdg/Thunar" \
  "${SB}/usr/local/bin" \
  "${SB}/usr/local/lib/clamguard" \
  "${SB}/usr/local/libexec/clamguard" \
  "${SB}/usr/local/share/clamguard" \
  "${SB}/usr/share/polkit-1/actions" \
  "${SB}/usr/share/applications" \
  "${SB}/usr/share/icons/hicolor/scalable/apps" \
  "${SB}/usr/share/nemo/actions" \
  "${SB}/usr/share/kservices5/ServiceMenus" \
  "${SB}/usr/share/kio/servicemenus" \
  "${SB}/lib/systemd/system-sleep" \
  "${SB}/var/lib/clamguard" \
  "${SB}/var/lib/clamav" \
  "${SB}/var/log/clamguard" \
  "${SB}/var/tmp/clamguard/jobs" \
  "${SB}/var/tmp/clamguard/locks" \
  "${SB}/var/quarantine/clamguard/blobs" \
  "${SB}/run/lock" \
  "${SB}/run/user/1000" \
  "${SB}/home/alberto/.config/clamguard" \
  "${SB}/home/alberto/.cache/clamguard" \
  "${SB}/mockbin" \
  "${SB}/keys" \
  "${SB}/serve/etc"

printf 'MemTotal:       8192000 kB\nMemAvailable:   4096000 kB\n' > "${SB}/proc/meminfo"
printf '1\n' > "${SB}/sys/class/power_supply/AC0/online"
printf 'alberto:x:1000:1000:Alberto:/home/alberto:/bin/bash\n' > "${SB}/etc/passwd"
printf '# clamd.conf base\nLogTime true\n' > "${SB}/etc/clamav/clamd.conf"
touch "${SB}/var/lib/clamav/main.cvd" "${SB}/var/lib/clamav/daily.cvd" "${SB}/run/user/1000/bus"

for tool in apt-get systemctl udevadm notify-send; do
  cat > "${SB}/mockbin/${tool}" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "${SB}/mockbin/${tool}"
done

# Mock loginctl + runuser para simular sesión gráfica activa y relanzamiento de clamguard-tray
cat > "${SB}/mockbin/loginctl" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "list-sessions" ]]; then
  printf '10 1000 alberto seat0\n'
elif [[ "${1:-}" == "show-session" ]]; then
  printf 'Type=x11\nDisplay=:0\nState=active\nDesktop=cinnamon\n'
fi
exit 0
EOF
cat > "${SB}/mockbin/runuser" <<'EOF'
#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "--" ]]; then
    shift
    break
  fi
  shift
done
exec "$@"
EOF
chmod +x "${SB}/mockbin/loginctl" "${SB}/mockbin/runuser"

# Generar llave SSH efímera y árbol firmado v1
ssh-keygen -t ed25519 -N "" -f "${SB}/keys/test_ed25519" -C "test-signer@example.local" >/dev/null 2>&1
PUB_KEY="$(awk '{print $1 " " $2}' "${SB}/keys/test_ed25519.pub")"
cat > "${SB}/etc/clamguard/allowed_signers" <<EOF
test-signer@example.local namespaces="git" ${PUB_KEY}
test-signer@example.local namespaces="clamguard-release@workstation-clamguard,clamguard-tree@workstation-clamguard" ${PUB_KEY}
EOF

build_signed_tree() {
  local ver="$1"
  local out_tgz="$2"
  local src="${SB}/tree_${ver}"
  rm -rf "$src"
  mkdir -p "$src"
  cp -a "${REPO_ROOT}/bin" "${REPO_ROOT}/lib" "${REPO_ROOT}/etc" "${REPO_ROOT}/desktop" "${REPO_ROOT}/plugins.d" "${REPO_ROOT}/LICENSE" "${REPO_ROOT}/README.md" "${REPO_ROOT}/install.sh" "$src/"
  sed -i -E "s/CG_VERSION=\"\\\$\{CG_VERSION:-[^}]+\}\"/CG_VERSION=\"\${CG_VERSION:-${ver}}\"/" "${src}/lib/core.sh"

  # Reemplazar desktop/clamguard-tray en el staging de prueba por un demonio ligero (sleep 45) que escribe su PID
  cat > "${src}/desktop/clamguard-tray" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
lock_f="${XDG_RUNTIME_DIR:-/tmp}/clamguard-tray-${EUID:-$(id -u)}.lock"
printf '%s\n' "$$" > "$lock_f"
exec sleep 45
EOF
  chmod +x "${src}/desktop/clamguard-tray"
  # Mantener sintaxis Python válida? En cg_update_apply se corre py_compile sobre desktop/clamguard-tray!
  # Usar un script Python minimalista de 5 líneas para que py_compile pase limpio y actúe como demonio real.
  cat > "${src}/desktop/clamguard-tray" <<'EOF'
#!/usr/bin/env python3
import os, pathlib, time
lf = pathlib.Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / f"clamguard-tray-{os.getuid()}.lock"
lf.write_text(f"{os.getpid()}\n", encoding="utf-8")
time.sleep(45)
EOF
  chmod +x "${src}/desktop/clamguard-tray"

  "${src}/bin/clamguard" sign-tree --version "$ver" --sign-key "${SB}/keys/test_ed25519" >/dev/null
  cp "${src}/etc/RELEASE_INFO" "${SB}/serve/etc/RELEASE_INFO"
  tar -czf "$out_tgz" -C "$SB" "tree_${ver}"
}

# Instalar base inicial en sandbox
PATH="${SB}/mockbin:${PATH}" CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 \
  "$CLI" install --profile ligero --role office --yes >/dev/null

# ==============================================================================
printf '\n=== [1/4] Cero fuga FD self-update.lock hacia clamguard-tray + 2 self-updates seguidos ===\n'
# ==============================================================================
build_signed_tree "1.0.2" "${SB}/serve/tree_v1.tar.gz"

PATH="${SB}/mockbin:${PATH}" \
XDG_CURRENT_DESKTOP="X-Cinnamon" \
CG_ROOT_PREFIX="$SB" \
CG_ALLOW_NONROOT_SANDBOX=1 \
CG_TEST_ENABLE_TRAY_LIFECYCLE=1 \
CG_TREE_RAW_BASE_URL="file://${SB}/serve" \
CG_TREE_ARCHIVE_URL="file://${SB}/serve/tree_v1.tar.gz" \
  "$CLI" update --apply >/dev/null

# Esperar brevemente a que el mock tray escriba su PID
TRAY_LOCK_1="${SB}/run/user/1000/clamguard-tray-$(id -u).lock"
TRAY_PID_1=""
for _i in 1 2 3 4 5 6 7 8 9 10; do
  if [[ -r "$TRAY_LOCK_1" ]]; then
    TRAY_PID_1="$(tr -cd '0-9' < "$TRAY_LOCK_1" 2>/dev/null || true)"
    [[ -n "$TRAY_PID_1" ]] && break
  fi
  sleep 0.1
done

assert_eq "true" "$([[ -n "$TRAY_PID_1" ]] && kill -0 "$TRAY_PID_1" 2>/dev/null && echo true || echo false)" "1A: mock clamguard-tray arrancó tras 1er self-update (PID=${TRAY_PID_1:-none})"
[[ -n "$TRAY_PID_1" ]] && BG_PIDS+=("$TRAY_PID_1")

LEAKED_FDS="$(ls -l "/proc/${TRAY_PID_1}/fd" 2>/dev/null | grep "self-update.lock" || true)"
assert_eq "" "$LEAKED_FDS" "1B: clamguard-tray NO heredó ningún descriptor hacia self-update.lock"

# Con el mock tray AÚN VIVO, lanzar un 2do self-update consecutivo -> debe pasar rc=0 sin rc=29
build_signed_tree "1.0.3" "${SB}/serve/tree_v2.tar.gz"

set +e
UPD2_OUT="$(
  PATH="${SB}/mockbin:${PATH}" \
  XDG_CURRENT_DESKTOP="X-Cinnamon" \
  CG_ROOT_PREFIX="$SB" \
  CG_ALLOW_NONROOT_SANDBOX=1 \
  CG_TEST_ENABLE_TRAY_LIFECYCLE=1 \
  CG_TREE_RAW_BASE_URL="file://${SB}/serve" \
  CG_TREE_ARCHIVE_URL="file://${SB}/serve/tree_v2.tar.gz" \
    "$CLI" update --apply 2>&1
)"
UPD2_RC=$?
set -e

assert_eq "0" "$UPD2_RC" "1C: 2do self-update consecutivo con tray vivo finaliza rc=0 (sin rc=29)"
assert_contains "$(cat "${SB}/usr/local/share/clamguard/BUILD_INFO")" 'CG_BUILD_VERSION="1.0.3"' "1D: BUILD_INFO actualizado a 1.0.3 en 2do self-update"

# Registrar nuevo tray PID para limpieza
if [[ -r "$TRAY_LOCK_1" ]]; then
  TRAY_PID_2="$(tr -cd '0-9' < "$TRAY_LOCK_1" 2>/dev/null || true)"
  [[ -n "$TRAY_PID_2" ]] && BG_PIDS+=("$TRAY_PID_2")
fi

# ==============================================================================
printf '\n=== [2/4] Auto-recuperación (self-healing) de candado huérfano estilo v1.0.0 ===\n'
# ==============================================================================
LOCK_FILE="${SB}/var/tmp/clamguard/locks/self-update.lock"
rm -f "$LOCK_FILE"
ORPHAN_PID_FILE="${SB}/orphan_child.pid"

# Simular exactamente el bug de v1.0.0: padre abre self-update.lock (0 bytes), toma flock,
# lanza un hijo sleep 45 heredando el FD y el padre muere inmediatamente.
bash -c '
  exec {lfd}>"'"$LOCK_FILE"'"
  flock -n "$lfd"
  sleep 45 </dev/null >/dev/null 2>&1 &
  printf "%s\n" "$!" > "'"$ORPHAN_PID_FILE"'"
'
ORPHAN_CHILD_PID="$(cat "$ORPHAN_PID_FILE")"
BG_PIDS+=("$ORPHAN_CHILD_PID")

# Confirmar que el candado SÍ está tomado actualmente en el kernel antes de la auto-recuperación
set +e
flock -n "$LOCK_FILE" true
PRE_FLOCK_RC=$?
set -e
assert_eq "1" "$PRE_FLOCK_RC" "2A: candado huérfano bloquea flock -n convencional antes del self-healing"

build_signed_tree "1.0.4" "${SB}/serve/tree_v3.tar.gz"
set +e
HEAL_OUT="$(
  PATH="${SB}/mockbin:${PATH}" \
  CG_ROOT_PREFIX="$SB" \
  CG_ALLOW_NONROOT_SANDBOX=1 \
  CG_TREE_RAW_BASE_URL="file://${SB}/serve" \
  CG_TREE_ARCHIVE_URL="file://${SB}/serve/tree_v3.tar.gz" \
    "$CLI" update --apply 2>&1
)"
HEAL_RC=$?
set -e

assert_eq "0" "$HEAL_RC" "2B: cg_update_apply auto-recupera candado huérfano (padre muerto) y completa rc=0"
assert_contains "$HEAL_OUT" "candado huérfano" "2C: registra aviso claro de regeneración de inodo huérfano"
assert_contains "$(cat "${SB}/usr/local/share/clamguard/BUILD_INFO")" 'CG_BUILD_VERSION="1.0.4"' "2D: BUILD_INFO actualizado a 1.0.4 tras self-healing"

# ==============================================================================
printf '\n=== [3/4] Contención legítima (otro self-update vivo) -> rc=29 con mensaje en stderr ===\n'
# ==============================================================================
LIVE_HOLDER_PID_FILE="${SB}/live_holder.pid"
bash -c '
  exec {lfd}<>"'"$LOCK_FILE"'"
  flock -n "$lfd"
  printf "CG_UPD_LOCK_PID=\"%s\"\nCG_UPD_LOCK_STARTTIME=\"0\"\n" "$$" > "'"$LOCK_FILE"'"
  printf "%s\n" "$$" > "'"$LIVE_HOLDER_PID_FILE"'"
  sleep 45
' </dev/null >/dev/null 2>&1 &
LIVE_HOLDER_PID=$!
BG_PIDS+=("$LIVE_HOLDER_PID")

for _i in 1 2 3 4 5 6 7 8 9 10; do
  [[ -s "$LIVE_HOLDER_PID_FILE" ]] && break
  sleep 0.1
done

set +e
RC29_ERR="$(
  PATH="${SB}/mockbin:${PATH}" \
  CG_ROOT_PREFIX="$SB" \
  CG_ALLOW_NONROOT_SANDBOX=1 \
  CG_TREE_RAW_BASE_URL="file://${SB}/serve" \
  CG_TREE_ARCHIVE_URL="file://${SB}/serve/tree_v3.tar.gz" \
    "$CLI" update --apply >/dev/null 2>&1
)"
# Capturar stderr limpio separando stdout
RC29_STDERR_FILE="${SB}/rc29.stderr"
PATH="${SB}/mockbin:${PATH}" \
CG_ROOT_PREFIX="$SB" \
CG_ALLOW_NONROOT_SANDBOX=1 \
CG_TREE_RAW_BASE_URL="file://${SB}/serve" \
CG_TREE_ARCHIVE_URL="file://${SB}/serve/tree_v3.tar.gz" \
  "$CLI" update --apply >/dev/null 2>"$RC29_STDERR_FILE"
RC29=$?
set -e

assert_eq "29" "$RC29" "3A: contención con actualizador vivo retorna exactamente rc=29"
assert_contains "$(cat "$RC29_STDERR_FILE")" "Ya existe una actualización de Workstation-ClamGuard en curso" "3B: rc=29 emite diagnóstico legible por stderr"

# ==============================================================================
printf '\n=== [4/4] Helper cg_close_extra_fds y GTK3 --self-check ===\n'
# ==============================================================================
EXTRA_FD_CHECK="$(
  bash -c '
    source "'"${REPO_ROOT}/lib/core.sh"'"
    exec 11>"'"${SB}/fd11.tmp"'"
    exec 12>"'"${SB}/fd12.tmp"'"
    (
      cg_close_extra_fds
      ls /proc/self/fd | tr "\n" " "
    )
    exec 11>&- 12>&-
  '
)"
assert_not_contains " ${EXTRA_FD_CHECK} " " 11 " "4A: cg_close_extra_fds cierra fd 11"
assert_not_contains " ${EXTRA_FD_CHECK} " " 12 " "4B: cg_close_extra_fds cierra fd 12"

if command -v python3 >/dev/null 2>&1; then
  SELF_CHK="$("${REPO_ROOT}/desktop/clamguard-tray" --self-check 2>/dev/null || true)"
  assert_contains "$SELF_CHK" '"errors": []' "4C: clamguard-tray --self-check sin errores"
  assert_contains "$SELF_CHK" '"control_center_tabs": 5' "4D: Centro de Control mantiene 5 pestañas"
fi

printf '\n==============================================================\n'
printf 'Resumen HotFix 28: PASS=%d | FAIL=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '==============================================================\n'
[[ "$FAIL_COUNT" -eq 0 ]]
