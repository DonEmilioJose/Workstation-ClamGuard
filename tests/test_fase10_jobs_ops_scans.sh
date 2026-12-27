#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase10_jobs_ops_scans.sh — Suite Sandbox Fase 010 (Zero-sudo)
# Valida: tmpfiles.d, clamguard-freshclam-mon --process-stream, multi-job DAC,
#         cola FIFO en ligero vs paralelo max=2, pausa SIGSTOP/reanudación SIGCONT,
#         cancelación pausado, auto-cancelación timeout pausa, desmontaje USB pausado,
#         Polkit 3-niveles (ops-pkexec + quarantine-isolate-verified + UID/USB),
#         scan path multi-ruta (%F), scan device, scan system OS-Safe y activating_realtime.
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX="$(mktemp -d /tmp/cg_fase10_sandbox.XXXXXX)"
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

mkdir -p "$MOCK_BIN" \
  "${SANDBOX}/proc" \
  "${SANDBOX}/sys/class/power_supply" \
  "${SANDBOX}/dev" \
  "${SANDBOX}/var/tmp/clamguard/jobs" \
  "${SANDBOX}/run/lock" \
  "${SANDBOX}/etc/clamguard" \
  "${SANDBOX}/etc/clamav" \
  "${SANDBOX}/etc/systemd/system" \
  "${SANDBOX}/var/lib/clamav" \
  "${SANDBOX}/var/lib/clamguard" \
  "${SANDBOX}/var/quarantine/clamguard/blobs" \
  "${SANDBOX}/var/log/clamav" \
  "${SANDBOX}/home/alice/Documentos" \
  "${SANDBOX}/home/alice/.config/clamguard" \
  "${SANDBOX}/home/alice/.cache/clamguard/jobs" \
  "${SANDBOX}/media/alice/PENDRIVE_A" \
  "${SANDBOX}/mnt/datos_ext" \
  "${SANDBOX}/usr/bin" \
  "${SANDBOX}/tmp"

printf 'MemTotal:       8192000 kB\n' > "${SANDBOX}/proc/meminfo"
cp "${REPO_ROOT}/etc/config.conf" "${SANDBOX}/etc/clamguard/config.conf"
printf 'fresh-db\n' > "${SANDBOX}/var/lib/clamav/daily.cld"

cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  is-active) echo "inactive"; exit 3 ;;
  *) exit 0 ;;
esac
EOF
chmod +x "${MOCK_BIN}/systemctl"

for cmd in apt-get dpkg-query systemd-run udevadm notify-send zenity gtk-update-icon-cache; do
  cat > "${MOCK_BIN}/${cmd}" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
  chmod +x "${MOCK_BIN}/${cmd}"
done
chmod +x "${MOCK_BIN}/notify-send"
printf '#!/usr/bin/env bash\nexit 0\n' > "${MOCK_BIN}/notify-send"
printf '#!/usr/bin/env bash\nexit 0\n' > "${MOCK_BIN}/apt-get"
printf '#!/usr/bin/env bash\nexit 0\n' > "${MOCK_BIN}/udevadm"
printf '#!/usr/bin/env bash\nexit 0\n' > "${MOCK_BIN}/systemd-run"
printf '#!/usr/bin/env bash\nexit 0\n' > "${MOCK_BIN}/gtk-update-icon-cache"
printf '#!/usr/bin/env bash\necho "install ok installed"\nexit 0\n' > "${MOCK_BIN}/dpkg-query"

cat > "${MOCK_BIN}/clamscan" <<'EOF'
#!/usr/bin/env bash
sleep_sec="${MOCK_CLAMSCAN_SLEEP:-0}"
detect_pat="${MOCK_CLAMSCAN_DETECT_PATTERN:-EICAR_TRIGGER}"
file_list=""
target=""
for arg in "$@"; do
  case "$arg" in
    --file-list=*) file_list="${arg#--file-list=}" ;;
    -*) ;;
    *) target="$arg" ;;
  esac
done

found=0
scan_one() {
  local f="$1"
  [[ -f "$f" ]] || return 0
  [[ "$sleep_sec" != "0" ]] && sleep "$sleep_sec"
  if grep -q "$detect_pat" "$f" 2>/dev/null; then
    printf '%s: Eicar-Test-Signature FOUND\n' "$f"
    found=1
  else
    printf '%s: OK\n' "$f"
  fi
}

if [[ -n "$file_list" && -f "$file_list" ]]; then
  while IFS= read -r f; do
    [[ -n "$f" ]] && scan_one "$f"
  done < "$file_list"
elif [[ -f "$target" ]]; then
  scan_one "$target"
fi
exit "$found"
EOF
chmod +x "${MOCK_BIN}/clamscan"

cat > "${MOCK_BIN}/freshclam" <<'EOF'
#!/usr/bin/env bash
echo "ClamAV update process started"
echo "Database updated"
exit 0
EOF
chmod +x "${MOCK_BIN}/freshclam"

export PATH="${MOCK_BIN}:${PATH}"
export CG_ROOT_PREFIX="$SANDBOX"
export CG_ALLOW_NONROOT_SANDBOX="1"
export HOME="${SANDBOX}/home/alice"
export CG_SANDBOX_USER_HOME="${SANDBOX}/home/alice"
export CG_SANDBOX_CALLER_USER="alice"

CLI="${REPO_ROOT}/bin/clamguard"
OPS_PK="${REPO_ROOT}/bin/clamguard-ops-pkexec"
ADM_PK="${REPO_ROOT}/bin/clamguard-admin-pkexec"
FC_MON="${REPO_ROOT}/bin/clamguard-freshclam-mon"

# shellcheck source=lib/core.sh
source "${REPO_ROOT}/lib/core.sh"
# shellcheck source=lib/jobs.sh
source "${REPO_ROOT}/lib/jobs.sh"

printf '=== Test 1: tmpfiles.d, Polkit 3-Niveles XML y despliegue pkg_manager ===\n'

POLICY_XML="$(cat "${REPO_ROOT}/etc/polkit/org.clamguard.policy")"
assert_contains "$POLICY_XML" 'org.clamguard.ops' "policy XML declara accion Nivel 1 org.clamguard.ops"
assert_contains "$POLICY_XML" '<allow_active>yes</allow_active>' "org.clamguard.ops permite sesion local activa sin contrasena"
assert_contains "$POLICY_XML" '<allow_any>yes</allow_any>' "org.clamguard.ops permite sesion remota/any sin bloqueo Not authorized"
assert_contains "$POLICY_XML" '<allow_inactive>yes</allow_inactive>' "org.clamguard.ops permite sesion inactive sin bloqueo Not authorized"
assert_not_contains "$POLICY_XML" '<allow_any>no</allow_any>' "policy XML elimina bloqueos duros allow_any=no (HotFix 012)"
assert_not_contains "$POLICY_XML" '<allow_inactive>no</allow_inactive>' "policy XML elimina bloqueos duros allow_inactive=no (HotFix 012)"
assert_contains "$POLICY_XML" 'clamguard-ops-pkexec' "policy XML enlaza clamguard-ops-pkexec"

(umask 0077 && "$CLI" install --profile ligero --role dev --yes >/dev/null 2>&1)
LIBEXEC_MODE="$(stat -c '%a' "${SANDBOX}/usr/local/libexec/clamguard")"
assert_eq "755" "$LIBEXEC_MODE" "install garantiza permisos 0755 en libexec incluso bajo umask 0077"
if [[ -f "${SANDBOX}/etc/tmpfiles.d/clamguard.conf" ]]; then
  pass "install despliega /etc/tmpfiles.d/clamguard.conf"
else
  fail "install no desplego tmpfiles.d/clamguard.conf"
fi
if [[ -x "${SANDBOX}/usr/local/libexec/clamguard/clamguard-ops-pkexec" && -x "${SANDBOX}/usr/local/libexec/clamguard/clamguard-freshclam-mon" ]]; then
  pass "install despliega clamguard-ops-pkexec y clamguard-freshclam-mon"
else
  fail "install no desplego ops-pkexec o freshclam-mon"
fi
if [[ -f "${SANDBOX}/etc/systemd/system/clamav-freshclam.service.d/clamguard.conf" ]]; then
  pass "install despliega drop-in reversible clamav-freshclam.service.d/clamguard.conf"
else
  fail "install no desplego drop-in freshclam"
fi

printf '=== Test 2: Wrapper freshclam-mon (--process-stream) ===\n'

printf 'ClamAV update process started\nDownloading daily-123.cdiff\nDatabase updated\n' | "$FC_MON" --process-stream
HIST_FC="$(cat "${SANDBOX}/var/lib/clamguard/history.tsv" 2>/dev/null || true)"
assert_contains "$HIST_FC" "freshclam-auto" "freshclam-mon registra actualizacion automatica freshclam-auto en history.tsv"

printf '=== Test 3: scan path multi-ruta (%F) y Polkit quarantine-isolate-verified ===\n'

F1="${SANDBOX}/home/alice/Documentos/limpio_a.txt"
F2="${SANDBOX}/home/alice/Documentos/limpio_b.txt"
F_INF="${SANDBOX}/home/alice/Documentos/malware_real.txt"
printf 'archivo limpio A\n' > "$F1"
printf 'archivo limpio B\n' > "$F2"
printf 'EICAR_TRIGGER payload\n' > "$F_INF"

rc_multi=0
"$CLI" scan path "$F1" "$F2" >/dev/null 2>&1 || rc_multi=$?
assert_eq "0" "$rc_multi" "scan path acepta multiples rutas (%F) y retorna 0 si estan limpias"

MY_UID="$(id -u)"
B64_CLEAN="$(cg_b64url_encode "$F1")"
B64_INF="$(cg_b64url_encode "$F_INF")"

rc_clean_iso=0
PKEXEC_UID="$MY_UID" "$OPS_PK" quarantine-isolate-verified "$B64_CLEAN" >/dev/null 2>&1 || rc_clean_iso=$?
assert_eq "126" "$rc_clean_iso" "quarantine-isolate-verified rechaza aislar archivo limpio (126)"
if [[ -f "$F1" ]]; then
  pass "archivo limpio permanece intacto tras rechazo de quarantine-isolate-verified"
else
  fail "archivo limpio fue borrado indebidamente"
fi

rc_inf_iso=0
PKEXEC_UID="$MY_UID" "$OPS_PK" quarantine-isolate-verified "$B64_INF" >/dev/null 2>&1 || rc_inf_iso=$?
assert_eq "0" "$rc_inf_iso" "quarantine-isolate-verified aisla archivo infectado verificado (0)"
if [[ ! -f "$F_INF" ]]; then
  pass "archivo infectado fue movido a cuarentena TSV v1"
else
  fail "archivo infectado no fue movido a cuarentena"
fi

QLIST_OUT="$(PKEXEC_UID="$MY_UID" "$OPS_PK" quarantine-list 2>&1 || true)"
assert_contains "$QLIST_OUT" "Q-" "ops-pkexec quarantine-list lista elementos propios del UID sin contrasena"

printf '=== Test 4: scan device (--list --json y escaneo con politica segura) ===\n'

printf 'archivo usb limpio\n' > "${SANDBOX}/media/alice/PENDRIVE_A/doc.txt"
printf 'archivo mnt limpio\n' > "${SANDBOX}/mnt/datos_ext/data.txt"

DEV_JSON="$("$CLI" scan device --list --json)"
assert_contains "$DEV_JSON" "PENDRIVE_A" "scan device --list --json detecta volumen en /media/alice/PENDRIVE_A"
assert_contains "$DEV_JSON" "datos_ext" "scan device --list --json detecta volumen en /mnt/datos_ext"

rc_dev=0
"$CLI" scan device "${SANDBOX}/media/alice/PENDRIVE_A" >/dev/null 2>&1 || rc_dev=$?
assert_eq "0" "$rc_dev" "scan device analiza volumen montado correctamente"

printf '=== Test 5: scan system (/) con Cuarentena Hibrida OS-Safe ===\n'

HOME_MAL="${SANDBOX}/home/alice/Documentos/troyano_home.bin"
SYS_MAL="${SANDBOX}/usr/bin/falso_positivo_sistema"
printf 'EICAR_TRIGGER home\n' > "$HOME_MAL"
printf 'EICAR_TRIGGER sys\n' > "$SYS_MAL"

rc_sys=0
"$CLI" scan system >/dev/null 2>&1 || rc_sys=$?
assert_eq "1" "$rc_sys" "scan system retorna rc=1 al hallar amenazas"
if [[ ! -f "$HOME_MAL" ]]; then
  pass "OS-Safe: amenaza en /home/alice/ fue aislada automaticamente en cuarentena"
else
  fail "OS-Safe: amenaza en /home/alice/ debio aislarse automaticamente"
fi
if [[ -f "$SYS_MAL" ]]; then
  pass "OS-Safe: amenaza en /usr/bin/ fue preservada intacta en modo Solo-Alerta"
else
  fail "OS-Safe: amenaza en /usr/bin/ NO debio moverse a cuarentena"
fi
SYS_LOG="$(cat "${SANDBOX}/var/log/clamav/system-$(date -u '+%Y-%m-%d').log" 2>/dev/null || true)"
assert_contains "$SYS_LOG" "OS-SAFE-ALERT-ONLY" "log de scan system registra [OS-SAFE-ALERT-ONLY] para /usr/bin/"

printf '=== Test 6: Pausa SIGSTOP, Reanudacion SIGCONT, Permisos UID/USB y Cancelacion Pausado ===\n'

rm -f "${SANDBOX}/var/tmp/clamguard/jobs/"* "${SANDBOX}/home/alice/.cache/clamguard/jobs/"*
printf 'a\n' > "${SANDBOX}/media/alice/PENDRIVE_A/f1.txt"
printf 'b\n' > "${SANDBOX}/media/alice/PENDRIVE_A/f2.txt"
printf 'c\n' > "${SANDBOX}/media/alice/PENDRIVE_A/f3.txt"

MOCK_CLAMSCAN_SLEEP=1.5 "$CLI" scan usb "${SANDBOX}/media/alice/PENDRIVE_A" >/dev/null 2>&1 &
USB_BG_PID=$!
JID_USB=""
for _w in $(seq 1 25); do
  JOBS_LIVE="$("$CLI" jobs list --json)"
  if [[ "$JOBS_LIVE" == *'"state": "scanning"'* ]]; then
    JID_USB="$(printf '%s\n' "$JOBS_LIVE" | grep '"state": "scanning"' | sed -n 's/.*"job_id": "\(J-[0-9]\{14\}-[a-f0-9]\{6\}\)".*/\1/p' | head -n1)"
    break
  fi
  sleep 0.15
done
if [[ -n "$JID_USB" ]]; then
  pass "escaneo USB crea job activo en /run/clamguard/jobs/ (${JID_USB})"
else
  fail "no se detecto job activo para escaneo USB"
fi

# Otro usuario (bob) NO debe poder pausar USB de alice (126)
rc_bob_pause=0
CG_SANDBOX_CALLER_USER="bob" PKEXEC_UID="$((MY_UID + 50))" "$OPS_PK" job-pause "$JID_USB" >/dev/null 2>&1 || rc_bob_pause=$?
assert_eq "126" "$rc_bob_pause" "ops-pkexec job-pause deniega pausar USB de otra sesion (126)"

# alice SI puede pausar su propio USB montado en /media/alice/ sin admin (0)
rc_alice_pause=0
CG_SANDBOX_CALLER_USER="alice" PKEXEC_UID="$MY_UID" "$OPS_PK" job-pause "$JID_USB" >/dev/null 2>&1 || rc_alice_pause=$?
assert_eq "0" "$rc_alice_pause" "ops-pkexec job-pause permite a alice pausar su USB (SIGSTOP)"

JOBS_PAUSED="$("$CLI" jobs list --json)"
assert_contains "$JOBS_PAUSED" '"state": "scan_paused"' "job USB transiciona a estado scan_paused"

# Reanudar SIGCONT
rc_alice_res=0
CG_SANDBOX_CALLER_USER="alice" PKEXEC_UID="$MY_UID" "$OPS_PK" job-resume "$JID_USB" >/dev/null 2>&1 || rc_alice_res=$?
assert_eq "0" "$rc_alice_res" "ops-pkexec job-resume reanuda job pausado (SIGCONT)"

# Volver a pausar y cancelar estando pausado (SIGTERM + SIGCONT)
CG_SANDBOX_CALLER_USER="alice" PKEXEC_UID="$MY_UID" "$OPS_PK" job-pause "$JID_USB" >/dev/null 2>&1 || true
rc_cancel_p=0
CG_SANDBOX_CALLER_USER="alice" PKEXEC_UID="$MY_UID" "$OPS_PK" job-cancel "$JID_USB" >/dev/null 2>&1 || rc_cancel_p=$?
assert_eq "0" "$rc_cancel_p" "ops-pkexec job-cancel cancela limpiamente un analisis en SIGSTOP"
wait "$USB_BG_PID" 2>/dev/null || true

printf '=== Test 7: Auto-cancelacion por timeout en pausa y Cola FIFO vs Paralelo en perfil ligero ===\n'

# 7a. Auto-cancelacion rapida con CG_JOB_MAX_PAUSE_SEC_OVERRIDE=1
rm -f "${SANDBOX}/var/tmp/clamguard/jobs/"* "${SANDBOX}/home/alice/.cache/clamguard/jobs/"*
MOCK_CLAMSCAN_SLEEP=3 CG_JOB_MAX_PAUSE_SEC_OVERRIDE=1 "$CLI" scan path "$F1" "$F2" >/dev/null 2>&1 &
PAU_BG_PID=$!
JID_TO=""
for _w in $(seq 1 25); do
  _jout="$("$CLI" jobs list --json)"
  if [[ "$_jout" == *'"state": "scanning"'* ]]; then
    JID_TO="$(printf '%s\n' "$_jout" | grep '"state": "scanning"' | sed -n 's/.*"job_id": "\(J-[0-9]\{14\}-[a-f0-9]\{6\}\)".*/\1/p' | head -n1)"
    break
  fi
  sleep 0.15
done
if [[ -n "$JID_TO" ]]; then
  PKEXEC_UID="$MY_UID" "$ADM_PK" job-pause-any "$JID_TO" >/dev/null 2>&1 || true
fi
wait "$PAU_BG_PID" 2>/dev/null || true
HIST_TO="$(cat "${SANDBOX}/var/lib/clamguard/history.tsv" 2>/dev/null || true)"
assert_contains "$HIST_TO" "auto_cancelled_pause_timeout" "supervisor auto-cancela job tras exceder CG_JOB_MAX_PAUSE_SEC"

# 7b. Cola FIFO en perfil ligero (max_slots=1) vs --light-parallel (max_slots=2)
SLOTS_DEFAULT="$(cg_job_max_slots --owner-uid "$MY_UID")"
SLOTS_PAR="$(cg_job_max_slots --light-parallel --owner-uid "$MY_UID")"
assert_eq "1" "$SLOTS_DEFAULT" "perfil ligero usa cola FIFO (max_slots=1) por defecto"
assert_eq "2" "$SLOTS_PAR" "perfil ligero con --light-parallel habilita tope seguro max_slots=2"

# 7c. HotFix 012: ops-pkexec soporta scan-incremental y TUI muestra [0-12]
rc_ops_inc=0
PKEXEC_UID="$MY_UID" "$OPS_PK" scan-incremental --force-battery >/dev/null 2>&1 || rc_ops_inc=$?
assert_eq "0" "$rc_ops_inc" "ops-pkexec soporta scan-incremental --force-battery (HotFix 012)"
assert_contains "$(cat "${REPO_ROOT}/lib/tui.sh")" "[0-14]" "TUI muestra rango actualizado [0-14]"

# Resumen
PASS_COUNT="$(grep -c '^PASS' "$RESULTS_FILE" || true)"
FAIL_COUNT="$(grep -c '^FAIL' "$RESULTS_FILE" || true)"
TOTAL_COUNT="$((PASS_COUNT + FAIL_COUNT))"

printf '\n==================================================\n'
printf 'Fase 010 Resultado: %d/%d PASS (%d FAIL)\n' "$PASS_COUNT" "$TOTAL_COUNT" "$FAIL_COUNT"
printf '==================================================\n'

(( FAIL_COUNT == 0 ))
