#!/usr/bin/env bash
# ==============================================================================
# tests/test_hotfix20_security_lpe_toctou_zenity_xdg_notify_bidi.sh
# Validación Ofensiva HotFix 20 (ADR-017) — 100% Sandbox (cero sudo real):
#   1. MT-20.1: Bloqueo LPE por symlink de directorio padre, ruta crítica SO
#      y propietario de directorio padre en quarantine-restore (+ restore legítimo)
#   2. MT-20.2: Bloqueo hardlinks (nlink>1), OWNER_UID != CALLER_UID y staging
#      privado anti-TOCTOU con rollback limpio en quarantine-isolate-verified / -own
#   3. MT-20.3: Protección Pango Markup (--no-markup) y Bidi en Zenity USB
#   4. MT-20.4: Confinamiento XDG_DOWNLOAD_DIR a /home/<user>/, anti-señuelo
#      Descargas/Downloads y bloqueo /etc, /usr, /bin, /sbin, /lib*, /boot + symlink
#   5. MT-20.5: Integridad anti-silencio (category=threat ignora silent -> critical)
#      y prioridad de escudo threat sobre jobs no confiables en ~/.cache/clamguard/jobs/
#   6. MT-20.6: Filtro transversal Unicode Bidi (RTLO U+202E) en CLI, manifest y GUI
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"
OPS_PK="${REPO_ROOT}/bin/clamguard-ops-pkexec"
USER_PK="${REPO_ROOT}/bin/clamguard-pkexec"
TRAY="${REPO_ROOT}/desktop/clamguard-tray"

SANDBOX="$(mktemp -d /tmp/cg_hotfix20_test.XXXXXX)"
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

assert_ne() {
  local unexpected="$1" actual="$2" msg="$3"
  if [[ "$unexpected" != "$actual" ]]; then
    printf '  [PASS] %s (rc=%s)\n' "$msg" "$actual"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (no debía ser %q)\n' "$msg" "$unexpected" >&2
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

assert_file_exists() {
  local p="$1" msg="$2"
  if [[ -f "$p" && ! -L "$p" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (no existe archivo regular: %s)\n' "$msg" "$p" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_file_not_exists() {
  local p="$1" msg="$2"
  if [[ ! -e "$p" && ! -L "$p" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (existe indebidamente: %s)\n' "$msg" "$p" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

export CG_ROOT_PREFIX="${SANDBOX}/root"
export CG_ALLOW_NONROOT_SANDBOX=1
export HOME="${CG_ROOT_PREFIX}/home/alice"
export CG_SANDBOX_USER_HOME="${CG_ROOT_PREFIX}/home/alice"
export CG_SANDBOX_CALLER_USER="alice"
export NO_COLOR=1

MOCK_BIN="${SANDBOX}/mock_bin"
ZENITY_LOG="${SANDBOX}/zenity.log"
NOTIFY_LOG="${SANDBOX}/notify.log"
mkdir -p "$MOCK_BIN" \
  "${CG_ROOT_PREFIX}/etc/clamguard" \
  "${CG_ROOT_PREFIX}/etc/clamav" \
  "${CG_ROOT_PREFIX}/etc/cron.d" \
  "${CG_ROOT_PREFIX}/var/lib/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/clamguard" \
  "${CG_ROOT_PREFIX}/var/log/clamav" \
  "${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs" \
  "${CG_ROOT_PREFIX}/var/quarantine/clamguard/blobs" \
  "${CG_ROOT_PREFIX}/run/user/1000" \
  "${CG_ROOT_PREFIX}/home/alice/.config/clamguard" \
  "${CG_ROOT_PREFIX}/home/alice/.cache/clamguard/jobs" \
  "${CG_ROOT_PREFIX}/home/alice/Descargas" \
  "${CG_ROOT_PREFIX}/home/alice/Downloads" \
  "${CG_ROOT_PREFIX}/home/alice/.decoy" \
  "${CG_ROOT_PREFIX}/home/alice/pwn/sub_borrado" \
  "${CG_ROOT_PREFIX}/home/bob/privado" \
  "${CG_ROOT_PREFIX}/tmp" \
  "${CG_ROOT_PREFIX}/var/tmp" \
  "${CG_ROOT_PREFIX}/proc"

printf 'MemTotal:        8192000 kB\n' > "${CG_ROOT_PREFIX}/proc/meminfo"
cp "${REPO_ROOT}/etc/config.conf" "${CG_ROOT_PREFIX}/etc/clamguard/config.conf"
touch "${CG_ROOT_PREFIX}/var/lib/clamav/daily.cld"
touch "${CG_ROOT_PREFIX}/run/user/1000/bus"
cat > "${CG_ROOT_PREFIX}/etc/clamav/clamd.conf" <<'EOF'
LocalSocket /run/clamav/clamd.ctl
User clamav
EOF

# Mocks del sistema
cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "is-active" ]]; then
  echo "inactive"
  exit 3
fi
exit 0
EOF

cat > "${MOCK_BIN}/clamscan" <<'EOF'
#!/usr/bin/env bash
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
  if grep -q "EICAR_TRIGGER" "$f" 2>/dev/null; then
    printf '%s: Eicar.Test.Payload FOUND\n' "$f"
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

cat > "${MOCK_BIN}/zenity" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${ZENITY_LOG}"
has_no_markup="false"
for a in "\$@"; do
  [[ "\$a" == "--no-markup" ]] && has_no_markup="true"
  if [[ "\$a" == *\$'\xe2\x80\xae'* ]]; then
    echo "ERROR: Bidi RTLO encontrado en argumentos de zenity" >&2
    exit 2
  fi
done
if [[ "\$has_no_markup" != "true" ]]; then
  echo "ERROR: falta --no-markup en zenity" >&2
  exit 1
fi
exit 0
EOF

cat > "${MOCK_BIN}/notify-send" <<EOF
#!/usr/bin/env bash
printf 'USER=%s UID=%s ARGS=%s\n' "\${CG_NOTIFY_USER:-unknown}" "\${CG_NOTIFY_UID:-unknown}" "\$*" >> "${NOTIFY_LOG}"
exit 0
EOF

cat > "${MOCK_BIN}/mountpoint" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

cat > "${MOCK_BIN}/nproc" <<'EOF'
#!/usr/bin/env bash
echo 4
EOF

chmod +x "${MOCK_BIN}/"*
export PATH="${MOCK_BIN}:${PATH}"

# shellcheck source=lib/core.sh
source "${REPO_ROOT}/lib/core.sh"
# shellcheck source=lib/quarantine.sh
source "${REPO_ROOT}/lib/quarantine.sh"
# shellcheck source=lib/notify.sh
source "${REPO_ROOT}/lib/notify.sh"

MANIFEST="${CG_ROOT_PREFIX}/var/quarantine/clamguard/manifest.tsv"
MY_UID="$(id -u)"

# ------------------------------------------------------------------------------
# [1/6] MT-20.1: Anti-LPE por symlink padre, rutas SO y propietario padre en restore
# ------------------------------------------------------------------------------
printf '=== [1/6] MT-20.1: Anti-LPE en quarantine-restore ===\n'

PWN_FILE="${CG_ROOT_PREFIX}/home/alice/pwn/sub_borrado/payload.sh"
printf 'EICAR_TRIGGER_LPE_TEST\n' > "$PWN_FILE"
chmod 0640 "$PWN_FILE"
PWN_SHA="$(sha256sum -- "$PWN_FILE" | awk '{print $1}')"

QID_LPE="$(
  CG_SANDBOX_FORCE_OWNER_UID=1000 CG_SANDBOX_FORCE_OWNER_USER=alice \
    cg_quarantine_isolate --print-qid "$PWN_FILE" "LPE.Test.Payload" "local"
)"
BLOB_LPE="${CG_ROOT_PREFIX}/var/quarantine/clamguard/blobs/${QID_LPE}.quar"

# Vector 1a: reemplazar /home/alice/pwn por symlink hacia /etc/cron.d
rm -rf "${CG_ROOT_PREFIX}/home/alice/pwn"
ln -s "${CG_ROOT_PREFIX}/etc/cron.d" "${CG_ROOT_PREFIX}/home/alice/pwn"

rc_sym_lpe=0
PKEXEC_UID=1000 "$OPS_PK" quarantine-restore "$QID_LPE" >/dev/null 2>&1 || rc_sym_lpe=$?
assert_eq "126" "$rc_sym_lpe" "restore rechaza symlink en directorio ancestro con rc=126"
assert_file_not_exists "${CG_ROOT_PREFIX}/etc/cron.d/sub_borrado/payload.sh" "archivo no fue escrito dentro de /etc/cron.d"
assert_eq "0" "$(stat -c '%a' -- "$BLOB_LPE")" "blob conserva permisos inertes 000 tras rechazo anti-LPE"
assert_eq "quarantined" "$(awk -F'\t' -v q="$QID_LPE" '$1==q{print $12}' "$MANIFEST")" "STATUS permanece quarantined tras rechazo anti-LPE"

# Vector 1b: ruta en /etc/cron.d directa o directorio padre propiedad de root (UID 0)
rm -f "${CG_ROOT_PREFIX}/home/alice/pwn"
mkdir -p "${CG_ROOT_PREFIX}/home/alice/pwn"
rc_parent_root=0
CG_SANDBOX_PARENT_OWNER_UID=0 PKEXEC_UID=1000 "$OPS_PK" quarantine-restore "$QID_LPE" >/dev/null 2>&1 || rc_parent_root=$?
assert_eq "126" "$rc_parent_root" "restore rechaza directorio padre propiedad de UID 0 con rc=126"

ETC_ORIG="${CG_ROOT_PREFIX}/etc/cron.d/cron_payload"
printf 'EICAR_TRIGGER_CRON\n' > "$ETC_ORIG"
QID_ETC="$(
  CG_SANDBOX_FORCE_OWNER_UID=1000 CG_SANDBOX_FORCE_OWNER_USER=alice \
    cg_quarantine_isolate --print-qid "$ETC_ORIG" "Cron.Test" "local"
)"
rc_os_path=0
PKEXEC_UID=1000 "$OPS_PK" quarantine-restore "$QID_ETC" >/dev/null 2>&1 || rc_os_path=$?
assert_eq "126" "$rc_os_path" "restore no-root rechaza ruta crítica del SO (/etc/cron.d) con rc=126"

BOB_ORIG="${CG_ROOT_PREFIX}/home/bob/privado/bob_target.txt"
printf 'EICAR_TRIGGER_BOB\n' > "$BOB_ORIG"
QID_BOB_DIR="$(
  CG_SANDBOX_FORCE_OWNER_UID=1000 CG_SANDBOX_FORCE_OWNER_USER=alice \
    cg_quarantine_isolate --print-qid "$BOB_ORIG" "BobDir.Test" "local"
)"
rc_bob_dir=0
PKEXEC_UID=1000 "$OPS_PK" quarantine-restore "$QID_BOB_DIR" >/dev/null 2>&1 || rc_bob_dir=$?
assert_eq "126" "$rc_bob_dir" "restore rechaza restauración de alice dentro de /home/bob con rc=126"

# Restauración legítima recreando sub_borrado sin symlinks
rc_legit=0
PKEXEC_UID=1000 "$OPS_PK" quarantine-restore "$QID_LPE" >/dev/null 2>&1 || rc_legit=$?
assert_eq "0" "$rc_legit" "restore legítimo recrea subdirectorios faltantes sin symlinks (rc=0)"
assert_file_exists "$PWN_FILE" "archivo restaurado en ruta legítima de alice"
assert_eq "$PWN_SHA" "$(sha256sum -- "$PWN_FILE" | awk '{print $1}')" "SHA-256 restaurado coincide exactamente"
assert_eq "restored" "$(awk -F'\t' -v q="$QID_LPE" '$1==q{print $12}' "$MANIFEST")" "STATUS actualizado a restored"

# ------------------------------------------------------------------------------
# [2/6] MT-20.2: Anti-TOCTOU, Hardlinks y OWNER_UID en isolate-verified / -own
# ------------------------------------------------------------------------------
printf '\n=== [2/6] MT-20.2: Hardlinks, OWNER_UID y staging en isolate-verified / -own ===\n'

HL_A="${CG_ROOT_PREFIX}/home/alice/hl_malware_a.bin"
HL_B="${CG_ROOT_PREFIX}/home/alice/hl_malware_b.bin"
printf 'EICAR_TRIGGER_HARDLINK\n' > "$HL_A"
ln "$HL_A" "$HL_B"
B64_HL="$(cg_b64url_encode "$HL_A")"

rc_hl_ops=0
PKEXEC_UID="$MY_UID" "$OPS_PK" quarantine-isolate-verified "$B64_HL" >/dev/null 2>&1 || rc_hl_ops=$?
assert_eq "126" "$rc_hl_ops" "ops-pkexec quarantine-isolate-verified rechaza hardlink (nlink=2, rc=126)"

rc_hl_user=0
PKEXEC_UID="$MY_UID" "$USER_PK" quarantine-isolate-own "$B64_HL" "HardlinkTest" >/dev/null 2>&1 || rc_hl_user=$?
assert_eq "126" "$rc_hl_user" "clamguard-pkexec quarantine-isolate-own rechaza hardlink (nlink=2, rc=126)"
assert_file_exists "$HL_A" "archivo con hardlink permanece intacto tras rechazo"
rm -f "$HL_B"

OTHER_INF="${CG_ROOT_PREFIX}/home/alice/ajeno_inf.bin"
printf 'EICAR_TRIGGER_OTHER_UID\n' > "$OTHER_INF"
B64_OTHER="$(cg_b64url_encode "$OTHER_INF")"
rc_other_uid=0
CG_SANDBOX_FILE_OWNER_UID=1002 PKEXEC_UID=1000 "$OPS_PK" quarantine-isolate-verified "$B64_OTHER" >/dev/null 2>&1 || rc_other_uid=$?
assert_eq "126" "$rc_other_uid" "ops-pkexec quarantine-isolate-verified rechaza OWNER_UID != CALLER_UID (rc=126)"
assert_file_exists "$OTHER_INF" "archivo de otro UID permanece intacto"

CLEAN_OWN="${CG_ROOT_PREFIX}/home/alice/limpio_rollback.txt"
printf 'contenido limpio de rollback\n' > "$CLEAN_OWN"
B64_CLEAN="$(cg_b64url_encode "$CLEAN_OWN")"
rc_clean_stage=0
PKEXEC_UID="$MY_UID" "$OPS_PK" quarantine-isolate-verified "$B64_CLEAN" >/dev/null 2>&1 || rc_clean_stage=$?
assert_eq "126" "$rc_clean_stage" "ops-pkexec quarantine-isolate-verified rechaza archivo limpio tras staging (rc=126)"
assert_file_exists "$CLEAN_OWN" "archivo limpio fue revertido limpiamente desde staging a su ruta original"

INF_OWN="${CG_ROOT_PREFIX}/home/alice/infectado_propio.bin"
printf 'EICAR_TRIGGER_STAGE_OK\n' > "$INF_OWN"
B64_INF_OWN="$(cg_b64url_encode "$INF_OWN")"
QID_VER="$(PKEXEC_UID="$MY_UID" "$OPS_PK" quarantine-isolate-verified "$B64_INF_OWN" | tail -n1)"
assert_file_not_exists "$INF_OWN" "archivo infectado propio aislado tras staging verificado"
DEC_VER_PATH="$(awk -F'\t' -v q="$QID_VER" '$1==q{print $10}' "$MANIFEST" | base64 -d)"
assert_eq "$INF_OWN" "$DEC_VER_PATH" "ORIG_PATH_B64 conserva la ruta original real (no el directorio de staging)"

# ------------------------------------------------------------------------------
# [3/6] MT-20.3: Protección Pango Markup (--no-markup) y Bidi en Zenity USB
# ------------------------------------------------------------------------------
printf '\n=== [3/6] MT-20.3: Zenity --no-markup y sanitización Bidi en USB ===\n'

USB_DIR="${CG_ROOT_PREFIX}/media/alice/USB_<span&malformed"
mkdir -p "$USB_DIR"
USB_INF="${USB_DIR}/factura_"$'\xe2\x80\xae'"fdp.exe"
printf 'EICAR_TRIGGER_USB_MARKUP\n' > "$USB_INF"
: > "$ZENITY_LOG"

"$CLI" scan usb "$USB_DIR" >/dev/null 2>&1
ZEN_OUT="$(cat "$ZENITY_LOG")"
assert_contains "$ZEN_OUT" "--no-markup" "Zenity USB invocado con --no-markup"
assert_not_contains "$ZEN_OUT" $'\xe2\x80\xae' "Zenity USB elimina carácter Bidi RTLO (U+202E)"
assert_file_not_exists "$USB_INF" "Amenaza USB aislada en cuarentena sin fallo de Pango Markup"

# ------------------------------------------------------------------------------
# [4/6] MT-20.4: Blindaje XDG_DOWNLOAD_DIR y bloqueo de rutas SO en watch_dir
# ------------------------------------------------------------------------------
printf '\n=== [4/6] MT-20.4: Confinamiento XDG_DOWNLOAD_DIR y bloqueo de rutas SO ===\n'

# 4a. Envenenamiento hacia /etc
printf 'XDG_DOWNLOAD_DIR="/etc"\n' > "${CG_ROOT_PREFIX}/home/alice/.config/user-dirs.dirs"
P_ETC="$("$CLI" paths status --json)"
assert_not_contains "$P_ETC" '"/etc"' "XDG_DOWNLOAD_DIR=/etc rechazado en preset ingress"
assert_contains "$P_ETC" '"/home/alice/Descargas"' "Descargas real permanece vigilada ante XDG envenenado"

# 4b. Traversal y symlink fuera de /home/alice
printf 'XDG_DOWNLOAD_DIR="$HOME/../../etc"\n' > "${CG_ROOT_PREFIX}/home/alice/.config/user-dirs.dirs"
P_TRAV="$("$CLI" paths status --json)"
assert_not_contains "$P_TRAV" '"/etc"' "XDG_DOWNLOAD_DIR con traversal .. rechazado"

ln -s "${CG_ROOT_PREFIX}/etc" "${CG_ROOT_PREFIX}/home/alice/sym_etc"
printf 'XDG_DOWNLOAD_DIR="$HOME/sym_etc"\n' > "${CG_ROOT_PREFIX}/home/alice/.config/user-dirs.dirs"
P_SYM="$("$CLI" paths status --json)"
assert_not_contains "$P_SYM" 'sym_etc' "XDG_DOWNLOAD_DIR symlink hacia /etc rechazado"

# 4c. Carpeta señuelo: debe vigilar .decoy + Descargas + Downloads simultáneamente
printf 'XDG_DOWNLOAD_DIR="$HOME/.decoy"\n' > "${CG_ROOT_PREFIX}/home/alice/.config/user-dirs.dirs"
P_DECOY="$("$CLI" paths status --json)"
assert_contains "$P_DECOY" '"/home/alice/.decoy"' "XDG personalizado legítimo dentro de HOME se vigila"
assert_contains "$P_DECOY" '"/home/alice/Descargas"' "Anti-señuelo: ~/Descargas sigue vigilada"
assert_contains "$P_DECOY" '"/home/alice/Downloads"' "Anti-señuelo: ~/Downloads sigue vigilada"

# 4d. Bloqueo de rutas del SO y symlink en rt-add / sched-add
for bad_w in "/etc" "/etc/cron.d" "/usr" "/usr/local" "/bin" "/sbin" "/lib" "/lib64" "/boot" "/home/alice/sym_etc"; do
  rc_rt=0
  "$CLI" paths rt-add "$bad_w" >/dev/null 2>&1 || rc_rt=$?
  assert_ne "0" "$rc_rt" "paths rt-add bloquea ruta prohibida/symlink: ${bad_w}"
  rc_sc=0
  "$CLI" paths sched-add "$bad_w" >/dev/null 2>&1 || rc_sc=$?
  assert_ne "0" "$rc_sc" "paths sched-add bloquea ruta prohibida/symlink: ${bad_w}"
done

# ------------------------------------------------------------------------------
# [5/6] MT-20.5: Anti-Silencio en notify.sh y prioridad de escudo threat en GUI
# ------------------------------------------------------------------------------
printf '\n=== [5/6] MT-20.5: Anti-Silencio de amenazas y prioridad de escudo threat ===\n'

printf 'CG_USER_NOTIFY_LEVEL="silent"\n' > "${CG_ROOT_PREFIX}/home/alice/.config/clamguard/user.conf"
: > "$NOTIFY_LOG"

cg_notify_send "low" "info" "Evento informativo" "No debe mostrarse en silent"
assert_not_contains "$(cat "$NOTIFY_LOG")" "Evento informativo" "notify.sh respeta silent para category=info"

cg_notify_send "low" "threat" "Amenaza crítica" "Malware detectado"
NOTIF_THREAT="$(cat "$NOTIFY_LOG")"
assert_contains "$NOTIF_THREAT" "Amenaza crítica" "notify.sh ignora silent cuando category=threat"
assert_contains "$NOTIF_THREAT" "-u critical" "notify.sh fuerza urgencia critical en category=threat"

# Escudo threat no enmascarado por job falso en ~/.cache/clamguard/jobs/
printf 'TIMESTAMP_ISO\tEVENT_TYPE\tOWNER_UID\tPUBLIC_SCOPE\tFILES_SCANNED\tTHREATS_FOUND\tDURATION_SEC\tRESULT\n' > "${CG_ROOT_PREFIX}/var/lib/clamguard/history.tsv"
printf '2099-01-01T12:00:00Z\tpath\t1000\t/home/alice\t1\t1\t1\tthreats_isolated\n' >> "${CG_ROOT_PREFIX}/var/lib/clamguard/history.tsv"
rm -f "${CG_ROOT_PREFIX}/home/alice/.cache/clamguard/threat_ack.epoch"

FAKE_CACHE_JOB="${CG_ROOT_PREFIX}/home/alice/.cache/clamguard/jobs/J-20990101000000-abcdef.state"
cat > "$FAKE_CACHE_JOB" <<EOF
CG_JOB_ID="J-20990101000000-abcdef"
CG_JOB_STATE="scanning"
CG_JOB_PHASE_LABEL="Fake"
CG_JOB_SCAN_TYPE="path"
CG_JOB_CURRENT="1"
CG_JOB_TOTAL="100"
CG_JOB_SUPER_PID="$$"
CG_JOB_ENGINE_PID="$$"
CG_JOB_OWNER_UID="${MY_UID}"
CG_JOB_PUBLIC_SCOPE="/home/alice"
CG_JOB_STARTED_EPOCH="1800000000"
EOF

DUMP_FAKE="$("$TRAY" --dump-state)"
assert_contains "$DUMP_FAKE" '"shield_state": "threat"' "Job falso solo en ~/.cache/clamguard/jobs/ NO enmascara escudo threat"

# Job legítimo respaldado por root en /var/tmp/clamguard/jobs/ SÍ muestra scanning
REAL_JOB="${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs/J-20990101000001-123456.state"
cp "$FAKE_CACHE_JOB" "$REAL_JOB"
sed -i 's/J-20990101000000-abcdef/J-20990101000001-123456/g' "$REAL_JOB"
DUMP_REAL="$("$TRAY" --dump-state)"
assert_contains "$DUMP_REAL" '"shield_state": "scanning"' "Job legítimo en /var/tmp/clamguard/jobs/ muestra scanning"
rm -f "$FAKE_CACHE_JOB" "$REAL_JOB"

# ------------------------------------------------------------------------------
# [6/6] MT-20.6: Filtro Unicode Bidi (RTLO U+202E) en CLI, manifest y GUI
# ------------------------------------------------------------------------------
printf '\n=== [6/6] MT-20.6: Filtro transversal Unicode Bidi (RTLO U+202E) ===\n'

BIDI_FILE="${CG_ROOT_PREFIX}/home/alice/factura_"$'\xe2\x80\xae'"fdp.exe"
printf 'EICAR_TRIGGER_BIDI\n' > "$BIDI_FILE"
BIDI_THREAT="Trojan_"$'\xe2\x80\xae'"Safe.PDF"
QID_BIDI="$(
  CG_SANDBOX_FORCE_OWNER_UID=1000 CG_SANDBOX_FORCE_OWNER_USER=alice \
    cg_quarantine_isolate --print-qid "$BIDI_FILE" "$BIDI_THREAT" "local"
)"

MANIFEST_THREAT="$(awk -F'\t' -v q="$QID_BIDI" '$1==q{print $6}' "$MANIFEST")"
assert_not_contains "$MANIFEST_THREAT" $'\xe2\x80\xae' "THREAT_NAME en manifest.tsv elimina RTLO (U+202E)"

QLIST_OUT="$(cg_quarantine_list --all-users)"
assert_not_contains "$QLIST_OUT" $'\xe2\x80\xae' "cg_quarantine_list elimina RTLO (U+202E) en rutas y amenazas"
assert_contains "$QLIST_OUT" "factura_fdp.exe" "cg_quarantine_list expone la extensión real .exe sin inversión visual"

SELF_CHECK="$("$TRAY" --self-check)"
assert_contains "$SELF_CHECK" '"ok": true' "desktop/clamguard-tray --self-check en verde (incluye pruebas HotFix 20)"

printf '\n============================================================\n'
printf 'Resultado HotFix 20: %d PASS | %d FAIL\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '============================================================\n'
(( FAIL_COUNT == 0 ))
