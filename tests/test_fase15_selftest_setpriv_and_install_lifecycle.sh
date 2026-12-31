#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase15_selftest_setpriv_and_install_lifecycle.sh
# Validación Fase 15 (ADR-013):
#   1. Sonda setpriv --securebits=+no_setuid_fixup,+no_setuid_fixup_locked
#   2. Filtro streaming awk por exclusión (descarta : OK / : Empty file; conserva
#      FOUND y errores : Access denied / : Can't open + detalle en self-test)
#   3. self-test E2E unificado en /var/tmp/clamguard/.tmp (1 sola fila
#      'self-test' en history.tsv, 0 filas 'path' colaterales)
#   4. Ciclo de vida determinista en install: cancelación de jobs activos,
#      parada/arranque de servicios systemd (respetando pause.conf permanente),
#      parada/arranque automático de clamguard-tray, reapertura de
#      --control-center y respeto a tray mode disabled / headless
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS_COUNT=0
FAIL_COUNT=0

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [[ "$expected" == "$actual" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (esperado="%s", actual="%s")\n' "$msg" "$expected" "$actual" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (no contiene "%s")\n' "$msg" "$needle" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (contiene indebidamente "%s")\n' "$msg" "$needle" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

SANDBOX="$(mktemp -d /tmp/cg-test-fase15.XXXXXX)"
trap 'rm -rf "$SANDBOX"' EXIT

export CG_ROOT_PREFIX="${SANDBOX}/root"
export CG_ALLOW_NONROOT_SANDBOX=1
export HOME="${CG_ROOT_PREFIX}/home/alice"
export CG_SANDBOX_USER_HOME="${CG_ROOT_PREFIX}/home/alice"
export XDG_CURRENT_DESKTOP="X-Cinnamon"
export NO_COLOR=1

MOCK_BIN="${SANDBOX}/mock_bin"
SYSCTL_LOG="${SANDBOX}/systemctl.log"
RUNUSER_LOG="${SANDBOX}/runuser.log"
mkdir -p "$MOCK_BIN" \
  "${CG_ROOT_PREFIX}/proc" \
  "${CG_ROOT_PREFIX}/sys/class/power_supply" \
  "${CG_ROOT_PREFIX}/etc/clamguard" \
  "${CG_ROOT_PREFIX}/etc/clamav" \
  "${CG_ROOT_PREFIX}/etc/systemd/system" \
  "${CG_ROOT_PREFIX}/var/lib/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/clamguard" \
  "${CG_ROOT_PREFIX}/var/quarantine/clamguard/blobs" \
  "${CG_ROOT_PREFIX}/var/log/clamav" \
  "${CG_ROOT_PREFIX}/home/alice/.config/clamguard" \
  "${CG_ROOT_PREFIX}/run/user/1000" \
  "${CG_ROOT_PREFIX}/tmp"

printf 'MemTotal:       33554432 kB\n' > "${CG_ROOT_PREFIX}/proc/meminfo"
cp "${REPO_ROOT}/etc/config.conf" "${CG_ROOT_PREFIX}/etc/clamguard/config.conf"
printf 'LocalSocket /run/clamav/clamd.ctl\n' > "${CG_ROOT_PREFIX}/etc/clamav/clamd.conf"
printf 'fresh-db\n' > "${CG_ROOT_PREFIX}/var/lib/clamav/daily.cld"
touch "${CG_ROOT_PREFIX}/run/user/1000/bus"

cat > "${MOCK_BIN}/systemctl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${SYSCTL_LOG}"
case "\${1:-}" in
  is-active) echo "inactive"; exit 3 ;;
  *) exit 0 ;;
esac
EOF
chmod +x "${MOCK_BIN}/systemctl"

cat > "${MOCK_BIN}/loginctl" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  list-sessions)
    printf 's1 1000 alice seat0\n'
    ;;
  show-session)
    printf 'Type=x11\nState=active\nDisplay=:0\n'
    ;;
esac
EOF
chmod +x "${MOCK_BIN}/loginctl"

cat > "${MOCK_BIN}/runuser" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${RUNUSER_LOG}"
exit 0
EOF
chmod +x "${MOCK_BIN}/runuser"

for cmd in apt-get systemd-run udevadm notify-send gtk-update-icon-cache freshclam fangfrisch; do
  printf '#!/usr/bin/env bash\nexit 0\n' > "${MOCK_BIN}/${cmd}"
  chmod +x "${MOCK_BIN}/${cmd}"
done
printf '#!/usr/bin/env bash\necho "install ok installed"\nexit 0\n' > "${MOCK_BIN}/dpkg-query"
chmod +x "${MOCK_BIN}/dpkg-query"

cat > "${MOCK_BIN}/clamscan" <<'EOF'
#!/usr/bin/env bash
fl=""
for a in "$@"; do
  case "$a" in
    --file-list=*) fl="${a#--file-list=}" ;;
  esac
done
if [[ "${MOCK_CLAMSCAN_MODE:-normal}" == "access_denied" ]]; then
  while IFS= read -r f || [[ -n "$f" ]]; do
    [[ -n "$f" ]] || continue
    printf '%s: Access denied\n' "$f"
  done < "$fl"
  exit 2
fi
inf=0
while IFS= read -r f || [[ -n "$f" ]]; do
  [[ -n "$f" ]] || continue
  if grep -q 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' "$f" 2>/dev/null; then
    printf '%s: Eicar-Signature FOUND\n' "$f"
    inf=1
  elif [[ ! -s "$f" ]]; then
    printf '%s: Empty file\n' "$f"
  else
    printf '%s: OK\n' "$f"
  fi
done < "$fl"
exit "$inf"
EOF
chmod +x "${MOCK_BIN}/clamscan"

export PATH="${MOCK_BIN}:${PATH}"
CLI="${REPO_ROOT}/bin/clamguard"

# ------------------------------------------------------------------------------
# [1/4] Verificación de setpriv --securebits=+no_setuid_fixup y filtro awk
# ------------------------------------------------------------------------------
printf '=== [1/4] Confinamiento setpriv no_setuid_fixup y filtro streaming por exclusión ===\n'

JOBS_SRC="$(cat "${REPO_ROOT}/lib/jobs.sh")"
assert_contains "$JOBS_SRC" "--securebits=+no_setuid_fixup,+no_setuid_fixup_locked" "lib/jobs.sh usa --securebits=+no_setuid_fixup,+no_setuid_fixup_locked"
assert_contains "$JOBS_SRC" "_cg_can_run_confined_clamscan" "lib/jobs.sh valida confinamiento con sonda real 0600/0700"

# Probar filtro awk directamente con mezcla de : OK, : Empty file, : Access denied y FOUND
OUT_TEST="${SANDBOX}/stream_out.txt"
CNT_TEST="${SANDBOX}/stream_cnt.txt"
bash -c '
  source "'"${REPO_ROOT}/lib/jobs.sh"'"
  fl="'"${SANDBOX}/fl_err.txt"'"
  printf "/tmp/a.txt\n" > "$fl"
  MOCK_CLAMSCAN_MODE="access_denied" cg_spawn_clamscan_engine "'"$OUT_TEST"'" "'"$CNT_TEST"'" --file-list="$fl"
  wait "$CG_SPAWNED_ENGINE_PID" || true
  cg_wait_engine_stream_flush "'"$CNT_TEST"'"
'
assert_contains "$(cat "$OUT_TEST")" ": Access denied" "filtro awk por exclusión conserva ': Access denied' en out_tmp"

# Probar que self-test propaga el motivo exacto del fallo (rc=2: ... Access denied)
set +e
ST_ERR_OUT="$(MOCK_CLAMSCAN_MODE="access_denied" "$CLI" self-test 2>&1)"
ST_ERR_RC=$?
set -e
assert_eq "1" "$ST_ERR_RC" "self-test retorna 1 cuando clamscan devuelve rc=2"
assert_contains "$ST_ERR_OUT" "Access denied" "self-test incluye el diagnóstico exacto ': Access denied' en el error"

# ------------------------------------------------------------------------------
# [2/4] self-test E2E unificado sin fila duplicada 'path' en history.tsv
# ------------------------------------------------------------------------------
printf '\n=== [2/4] self-test E2E unificado (1 sola fila self-test, 0 filas path) ===\n'

rm -f "${CG_ROOT_PREFIX}/var/lib/clamguard/history.tsv"
ST_OK_OUT="$(CG_JOB_HOLD_SEC=0 "$CLI" self-test 2>&1)"
ST_OK_RC=$?
assert_eq "0" "$ST_OK_RC" "self-test E2E exitoso retorna 0"
assert_contains "$ST_OK_OUT" "/var/tmp/clamguard/.tmp/selftest." "self-test usa sandbox en /var/tmp/clamguard/.tmp (sin /tmp)"

HIST_FILE="${CG_ROOT_PREFIX}/var/lib/clamguard/history.tsv"
ST_ROWS="$(awk -F'\t' 'NR>1 && $2=="self-test" && $8=="ok"{c++} END{print c+0}' "$HIST_FILE")"
ST_FILES="$(awk -F'\t' 'NR>1 && $2=="self-test" && $8=="ok"{print $5; exit}' "$HIST_FILE")"
ST_THREATS="$(awk -F'\t' 'NR>1 && $2=="self-test" && $8=="ok"{print $6; exit}' "$HIST_FILE")"
PATH_ROWS="$(awk -F'\t' 'NR>1 && $2=="path"{c++} END{print c+0}' "$HIST_FILE")"
assert_eq "1" "$ST_ROWS" "history.tsv registra exactamente 1 evento self-test (ok)"
assert_eq "1" "$ST_FILES" "history.tsv registra FILES_SCANNED=1 para self-test"
assert_eq "0" "$ST_THREATS" "history.tsv registra THREATS_FOUND=0 para self-test (sin falsa amenaza)"
assert_eq "0" "$PATH_ROWS" "history.tsv NO registra ninguna fila duplicada 'path'"

if command -v python3 >/dev/null 2>&1; then
  DUMP_AFTER_ST="$("$CLI" tray --dump-state 2>/dev/null || true)"
  assert_contains "$DUMP_AFTER_ST" '"shield_state": "active"' "tras self-test exitoso el escudo vuelve a active (no threat)"
fi

# ------------------------------------------------------------------------------
# [3/4] Ciclo de vida en install: servicios, jobs previos y arranque automático GUI
# ------------------------------------------------------------------------------
printf '\n=== [3/4] Ciclo de vida en install (primera instalación + actualización + CC abierto) ===\n'

# 3a. Primera instalación con sesión gráfica activa (sin tray previo): debe iniciar tray
: > "$SYSCTL_LOG"
: > "$RUNUSER_LOG"
CG_TEST_ENABLE_TRAY_LIFECYCLE=1 "$CLI" install --profile ligero --role dev --yes >/dev/null 2>&1

SYS_TXT="$(cat "$SYSCTL_LOG")"
RUN_TXT="$(cat "$RUNUSER_LOG")"
assert_contains "$SYS_TXT" "stop clamguard-incremental.timer" "install detiene servicios/timers previos antes de desplegar"
assert_contains "$SYS_TXT" "daemon-reload" "install ejecuta daemon-reload tras desplegar unidades y drop-ins"
assert_contains "$SYS_TXT" "enable --now clamav-freshclam" "install inicia clamav-freshclam tras daemon-reload"
assert_contains "$SYS_TXT" "enable --now clamguard-incremental.timer clamguard-weekly.timer" "install habilita e inicia timers"
assert_contains "$RUN_TXT" "-u alice -- env" "install arranca automáticamente la app gráfica para sesión activa alice"
assert_contains "$RUN_TXT" "clamguard tray start" "install invoca clamguard tray start"
assert_not_contains "$RUN_TXT" "--control-center" "sin ventana previa abierta, install inicia solo en bandeja"

# 3b. Actualización con tray corriendo + ventana Centro de Control abierta + job activo
sleep 15 &
FAKE_TRAY_PID=$!
printf '%s\n' "$FAKE_TRAY_PID" > "${CG_ROOT_PREFIX}/run/user/1000/clamguard-tray-1000.lock"
printf '1\n' > "${CG_ROOT_PREFIX}/run/user/1000/clamguard-cc-open-1000.flag"

# ADR-017 (Fase 21): simular proceso de motor clamscan válido para la guarda anti-PID-reuse
bash -c 'exec -a clamscan sleep 15' &
FAKE_JOB_PID=$!
cat > "${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs/J-20261226220000-abcdef.state" <<EOF
CG_JOB_SCHEMA="1"
CG_JOB_ID="J-20261226220000-abcdef"
CG_JOB_STATE="scanning"
CG_JOB_PHASE_LABEL="Escaneando"
CG_JOB_SCAN_TYPE="path"
CG_JOB_CURRENT="1"
CG_JOB_TOTAL="10"
CG_JOB_SUPER_PID="${FAKE_JOB_PID}"
CG_JOB_ENGINE_PID="${FAKE_JOB_PID}"
CG_JOB_OWNER_UID="0"
CG_JOB_SESSION_USER=""
CG_JOB_PUBLIC_SCOPE="/home/alice"
CG_JOB_STARTED_ISO="2026-12-26T22:00:00Z"
CG_JOB_STARTED_EPOCH="1798322400"
CG_JOB_UPDATED_EPOCH="1798322400"
CG_JOB_PAUSED_EPOCH="0"
CG_JOB_HOLD_UNTIL_EPOCH="0"
CG_JOB_RESULT=""
EOF

: > "$RUNUSER_LOG"
CG_TEST_ENABLE_TRAY_LIFECYCLE=1 "$CLI" install --profile ligero --role dev --yes >/dev/null 2>&1
sleep 0.2

assert_eq "dead" "$(kill -0 "$FAKE_TRAY_PID" 2>/dev/null && echo alive || echo dead)" "install detiene instancia previa de clamguard-tray"
assert_eq "dead" "$(kill -0 "$FAKE_JOB_PID" 2>/dev/null && echo alive || echo dead)" "install cancela job de escaneo activo antes de actualizar"
assert_contains "$(cat "$RUNUSER_LOG")" "clamguard tray start --control-center" "install reabre --control-center cuando la ventana estaba abierta"

# ------------------------------------------------------------------------------
# [4/4] Respeto a tray mode disabled y pausas permanentes durante install
# ------------------------------------------------------------------------------
printf '\n=== [4/4] Respeto a tray mode disabled y pausas permanentes ===\n'

printf 'CG_USER_TRAY_MODE="disabled"\n' > "${CG_ROOT_PREFIX}/home/alice/.config/clamguard/user.conf"
printf 'CG_PERM_PAUSE_REALTIME="true"\nCG_PERM_PAUSE_SCHEDULED="true"\n' > "${CG_ROOT_PREFIX}/etc/clamguard/pause.conf"

: > "$SYSCTL_LOG"
: > "$RUNUSER_LOG"
CG_TEST_ENABLE_TRAY_LIFECYCLE=1 "$CLI" install --profile realtime --role dev --yes >/dev/null 2>&1

SYS_PAUSED="$(cat "$SYSCTL_LOG")"
RUN_DISABLED="$(cat "$RUNUSER_LOG")"
assert_not_contains "$RUN_DISABLED" "tray start" "install respeta CG_USER_TRAY_MODE=disabled"
assert_not_contains "$SYS_PAUSED" "enable --now clamav-daemon" "install respeta pausa permanente realtime (no enciende clamd)"
assert_not_contains "$SYS_PAUSED" "enable --now clamguard-incremental.timer" "install respeta pausa permanente scheduled (no enciende timers)"

TRAY_SRC="$(cat "${REPO_ROOT}/desktop/clamguard-tray")"
assert_contains "$TRAY_SRC" "clamguard-cc-open-" "desktop/clamguard-tray mantiene marcador clamguard-cc-open-<uid>.flag"

printf '\n============================================================\n'
printf 'Resultado Fase 15: %d PASS | %d FAIL\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '============================================================\n'
(( FAIL_COUNT == 0 ))
