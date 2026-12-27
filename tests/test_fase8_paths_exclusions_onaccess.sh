#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase8_paths_exclusions_onaccess.sh — Suite Sandbox Fase 008 (Zero-sudo)
# Valida: Presets Real-Time + XDG Descargas/Downloads, Guardrails Zero-Trust,
#         Exclusiones persistentes 4 alcances (all|realtime|scheduled|usb) + toggle
#         + persistencia tras cambiar rol, --no-excludes vs archivo puntual,
#         paths test, bloque reversible clamd.conf, wrapper On-Access -> TSV v1,
#         y Polkit admin Base64URL.
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX="$(mktemp -d /tmp/cg_fase8_sandbox.XXXXXX)"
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
  "${SANDBOX}/var/log/clamav" \
  "${SANDBOX}/var/tmp/clamguard" \
  "${SANDBOX}/run/lock" \
  "${SANDBOX}/tmp" \
  "${SANDBOX}/var/tmp" \
  "${SANDBOX}/media/alice/MI_USB" \
  "${SANDBOX}/run/media/alice" \
  "${SANDBOX}/home/alice/.config" \
  "${SANDBOX}/home/alice/Descargas" \
  "${SANDBOX}/home/alice/Proyectos" \
  "${SANDBOX}/home/alice/VMs" \
  "${SANDBOX}/home/bob/Downloads"

printf 'MemTotal:      33554432 kB\n' > "${SANDBOX}/proc/meminfo"
printf 'XDG_DOWNLOAD_DIR="$HOME/Descargas"\n' > "${SANDBOX}/home/alice/.config/user-dirs.dirs"
cp "${REPO_ROOT}/etc/config.conf" "${SANDBOX}/etc/clamguard/config.conf"

# clamd.conf realista (igual que Linux Mint 22.3)
ORIG_CLAMD="${SANDBOX}/orig_clamd.conf"
cat > "${SANDBOX}/etc/clamav/clamd.conf" <<'EOF'
LocalSocket /run/clamav/clamd.ctl
User clamav
LogFile /var/log/clamav/clamav.log
OnAccessMaxFileSize 5M
EOF
cp "${SANDBOX}/etc/clamav/clamd.conf" "$ORIG_CLAMD"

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

export PATH="${MOCK_BIN}:${PATH}"
export CG_ROOT_PREFIX="$SANDBOX"
export CG_ALLOW_NONROOT_SANDBOX="1"
export HOME="${SANDBOX}/home/alice"
export CG_SANDBOX_USER_HOME="${SANDBOX}/home/alice"

CLI="${REPO_ROOT}/bin/clamguard"
ADMIN_PK="${REPO_ROOT}/bin/clamguard-admin-pkexec"
ONACCESS="${REPO_ROOT}/bin/clamguard-onaccess"

printf '=== Test 1: Presets Real-Time y Descubrimiento XDG Descargas/Downloads ===\n'

PSTAT_ING="$("$CLI" paths status --json)"
assert_contains "$PSTAT_ING" '"realtime_preset": "ingress"' "preset inicial Real-Time es ingress"
assert_contains "$PSTAT_ING" '"/home/alice/Descargas"' "preset ingress descubre XDG Descargas de alice"
assert_contains "$PSTAT_ING" '"/home/bob/Downloads"' "preset ingress descubre Downloads de bob"
assert_contains "$PSTAT_ING" '"/tmp"' "preset ingress incluye /tmp"
assert_contains "$PSTAT_ING" '"/media"' "preset ingress incluye /media"
assert_contains "$PSTAT_ING" '"onaccess_max_file_mb": 50' "limite por defecto OnAccessMaxFileSize es 50 MiB"

"$CLI" paths rt-preset full >/dev/null 2>&1
PSTAT_FULL="$("$CLI" paths status --json)"
assert_contains "$PSTAT_FULL" '"realtime_preset": "full"' "rt-preset full cambia a full"
assert_contains "$PSTAT_FULL" '"/home"' "preset full incluye /home"

"$CLI" paths rt-preset ingress >/dev/null 2>&1
"$CLI" paths rt-add "/home/alice/Proyectos" >/dev/null 2>&1
PSTAT_ADD="$("$CLI" paths status --json)"
assert_contains "$PSTAT_ADD" '"/home/alice/Proyectos"' "rt-add agrega /home/alice/Proyectos"

# Quitar una carpeta de preset materializa en custom
"$CLI" paths rt-remove "/var/tmp" >/dev/null 2>&1
PSTAT_REM="$("$CLI" paths status --json)"
assert_contains "$PSTAT_REM" '"realtime_preset": "custom"' "rt-remove sobre ruta de preset transiciona a custom"
assert_not_contains "$PSTAT_REM" '"/var/tmp"' "/var/tmp eliminado de vigilancia Real-Time"
"$CLI" paths rt-preset ingress >/dev/null 2>&1

printf '=== Test 2: Guardrails Zero-Trust y Aviso de Descargas ===\n'

for bad_dir in "/" "/proc" "/sys/kernel" "/dev" "/run" "/var/quarantine/clamguard" "/home/../etc"; do
  rc_bad=0
  "$CLI" paths rt-add "$bad_dir" >/dev/null 2>&1 || rc_bad=$?
  assert_eq "1" "$rc_bad" "guardrail rechaza ruta Real-Time prohibida: ${bad_dir}"
done

# /run/media/alice SI debe permitirse
rc_run_media=0
"$CLI" paths rt-add "/run/media/alice" >/dev/null 2>&1 || rc_run_media=$?
assert_eq "0" "$rc_run_media" "guardrail permite /run/media/alice"

for bad_excl in "/" "/home" "/tmp" "/media" "*" "/home/*" "/tmp/*"; do
  rc_be=0
  "$CLI" exclusions add "$bad_excl" >/dev/null 2>&1 || rc_be=$?
  assert_eq "1" "$rc_be" "guardrail rechaza exclusion ciega: ${bad_excl}"
done

# Excluir Descargas dispara aviso downloads_excluded_warning: true
DL_RULE_OUT="$("$CLI" exclusions add "/home/alice/Descargas" --scope all --label "TempTest" 2>&1)"
DL_RULE_ID="$(printf '%s\n' "$DL_RULE_OUT" | sed -n 's/.*\(EX-[0-9]\{14\}-[a-f0-9]\{6\}\).*/\1/p' | tail -n1)"
STAT_DL="$("$CLI" status --json)"
assert_contains "$STAT_DL" '"downloads_excluded_warning": true' "status --json advierte cuando Descargas esta excluida"
"$CLI" exclusions remove "$DL_RULE_ID" >/dev/null 2>&1
STAT_DL2="$("$CLI" status --json)"
assert_contains "$STAT_DL2" '"downloads_excluded_warning": false' "al eliminar exclusion de Descargas el aviso vuelve a false"

printf '=== Test 3: Exclusiones Persistentes 4 Alcances, Toggle, Roles y --no-excludes ===\n'

# Añadir exclusiones con distintos alcances
R_RT_OUT="$("$CLI" exclusions add "/home/alice/Proyectos" --scope realtime --label "SoloRT" 2>&1)"
R_RT_ID="$(printf '%s\n' "$R_RT_OUT" | sed -n 's/.*\(EX-[0-9]\{14\}-[a-f0-9]\{6\}\).*/\1/p' | tail -n1)"
R_SC_OUT="$("$CLI" exclusions add "/home/alice/VMs" --scope scheduled --label "SoloSched" 2>&1)"
R_SC_ID="$(printf '%s\n' "$R_SC_OUT" | sed -n 's/.*\(EX-[0-9]\{14\}-[a-f0-9]\{6\}\).*/\1/p' | tail -n1)"
R_ALL_OUT="$("$CLI" exclusions add "*.iso" --scope all --label "ImagenesISO" 2>&1)"
R_ALL_ID="$(printf '%s\n' "$R_ALL_OUT" | sed -n 's/.*\(EX-[0-9]\{14\}-[a-f0-9]\{6\}\).*/\1/p' | tail -n1)"
R_USB_OUT="$("$CLI" exclusions add "*.bak" --scope usb --label "BackupUSB" 2>&1)"
R_USB_ID="$(printf '%s\n' "$R_USB_OUT" | sed -n 's/.*\(EX-[0-9]\{14\}-[a-f0-9]\{6\}\).*/\1/p' | tail -n1)"

# Cambiar entre dev -> strict -> office NO debe borrar exclusions.tsv
"$CLI" role apply dev >/dev/null 2>&1
"$CLI" role apply strict >/dev/null 2>&1
"$CLI" role apply office >/dev/null 2>&1
EXCL_JSON="$("$CLI" exclusions list --json)"
assert_contains "$EXCL_JSON" "$R_ALL_ID" "exclusiones personalizadas sobreviven cambios de rol dev->strict->office"
assert_contains "$EXCL_JSON" '"pattern": "*.iso"' "patron *.iso preservado tras cambios de rol"

# Crear archivos con EICAR_TRIGGER para probar alcances
printf 'EICAR_TRIGGER\n' > "${SANDBOX}/home/alice/VMs/vm_ignorable.img"
printf 'EICAR_TRIGGER\n' > "${SANDBOX}/home/alice/Proyectos/rt_only_test.txt"
printf 'EICAR_TRIGGER\n' > "${SANDBOX}/home/alice/Descargas/distro.iso"

# Escaneo incremental (scheduled):
# - VMs (scope=scheduled) -> EXCLUIDO (permanece intacto)
# - distro.iso (scope=all) -> EXCLUIDO (permanece intacto)
# - Proyectos/rt_only_test.txt (scope=realtime) -> NO excluido en scheduled (debe aislarse!)
"$CLI" scan incremental --force-battery >/dev/null 2>&1
if [[ -f "${SANDBOX}/home/alice/VMs/vm_ignorable.img" ]]; then
  pass "scan incremental omite carpeta excluida con scope=scheduled"
else
  fail "scan incremental debio omitir VMs (scope=scheduled)"
fi
if [[ -f "${SANDBOX}/home/alice/Descargas/distro.iso" ]]; then
  pass "scan incremental omite *.iso excluido con scope=all"
else
  fail "scan incremental debio omitir distro.iso (scope=all)"
fi
if [[ ! -f "${SANDBOX}/home/alice/Proyectos/rt_only_test.txt" ]]; then
  pass "scan incremental SI analiza carpeta excluida solo en scope=realtime"
else
  fail "scan incremental no debio excluir scope=realtime"
fi

# Toggle false desactiva temporalmente *.iso; toggle true reactiva
"$CLI" exclusions toggle "$R_ALL_ID" false >/dev/null 2>&1
assert_contains "$("$CLI" exclusions list --json)" '"enabled": false' "exclusions toggle false desactiva regla"
"$CLI" exclusions toggle "$R_ALL_ID" true >/dev/null 2>&1

# scan path sobre CARPETA respeta exclusiones; --no-excludes las ignora
rc_dir_excl=0
"$CLI" scan path "${SANDBOX}/home/alice/VMs" --alert-only >/dev/null 2>&1 || rc_dir_excl=$?
assert_eq "0" "$rc_dir_excl" "scan path sobre carpeta respeta exclusion (0 amenazas)"

rc_dir_noexcl=0
"$CLI" scan path "${SANDBOX}/home/alice/VMs" --alert-only --no-excludes >/dev/null 2>&1 || rc_dir_noexcl=$?
assert_eq "1" "$rc_dir_noexcl" "scan path --no-excludes sobre carpeta analiza archivos excluidos (rc=1)"

# scan path sobre ARCHIVO PUNTUAL siempre analiza aunque coincida con *.iso (scope=all)
rc_single=0
"$CLI" scan path "${SANDBOX}/home/alice/Descargas/distro.iso" --alert-only >/dev/null 2>&1 || rc_single=$?
assert_eq "1" "$rc_single" "scan path sobre archivo puntual SIEMPRE lo analiza pese a exclusion *.iso"

# USB con scope=usb (*.bak omitido, normal detectado)
printf 'EICAR_TRIGGER\n' > "${SANDBOX}/media/alice/MI_USB/respaldo.bak"
# Mock mountpoint para usb_guard en sandbox
CG_USB_MOCK_MOUNTED="${SANDBOX}/media/alice/MI_USB" "$CLI" scan usb "${SANDBOX}/media/alice/MI_USB" >/dev/null 2>&1 || true
if [[ -f "${SANDBOX}/media/alice/MI_USB/respaldo.bak" ]]; then
  pass "scan usb respeta exclusion *.bak con scope=usb"
else
  fail "scan usb no respeto exclusion *.bak"
fi

printf '=== Test 4: Verificador de Rutas (paths test --json) ===\n'

TEST_ISO="$("$CLI" paths test "/home/alice/Descargas/distro.iso" --json)"
assert_contains "$TEST_ISO" '"verdict": "excluded"' "paths test reporta excluded para distro.iso"
assert_contains "$TEST_ISO" '"verdict": "always_scan"' "paths test reporta manual_file always_scan"
assert_contains "$TEST_ISO" "$R_ALL_ID" "paths test identifica el RULE_ID exacto que coincide"

TEST_RT_ONLY="$("$CLI" paths test "/home/alice/Proyectos/app.py" --json)"
assert_contains "$TEST_RT_ONLY" "$R_RT_ID" "paths test identifica regla scope=realtime en Proyectos"

printf '=== Test 5: Bloque Reversible clamd.conf, Drop-in y Wrapper On-Access -> TSV v1 ===\n'

"$CLI" paths onaccess-max-mb 75 >/dev/null 2>&1
CLAMD_SYNCED="$(cat "${SANDBOX}/etc/clamav/clamd.conf")"
assert_contains "$CLAMD_SYNCED" '# BEGIN CLAMGUARD MANAGED BLOCK' "clamd.conf contiene marcador BEGIN"
assert_contains "$CLAMD_SYNCED" '# [CG-ORIG] OnAccessMaxFileSize 5M' "clamd.conf preserva linea original OnAccessMaxFileSize 5M"
assert_contains "$CLAMD_SYNCED" 'OnAccessMaxFileSize 75M' "clamd.conf aplica OnAccessMaxFileSize 75M"
assert_contains "$CLAMD_SYNCED" 'OnAccessPrevention yes' "clamd.conf activa OnAccessPrevention yes"
assert_contains "$CLAMD_SYNCED" 'OnAccessIncludePath /home/alice/Descargas' "clamd.conf incluye OnAccessIncludePath Descargas"
assert_contains "$CLAMD_SYNCED" 'ExcludePath ^.*\.iso$' "clamd.conf traduce glob *.iso a ExcludePath ERE"
assert_contains "$(cat "${SANDBOX}/etc/systemd/system/clamav-clamonacc.service.d/clamguard.conf")" 'clamguard-onaccess' "drop-in systemd apunta a clamguard-onaccess"

# Wrapper On-Access (--process-stream): respeta whitelist .fp y aísla amenaza real en manifest.tsv (ORIGIN_TYPE=realtime)
WL_FILE="${SANDBOX}/home/alice/Descargas/confiable.bin"
BAD_FILE="${SANDBOX}/home/alice/Descargas/trojan_rt.bin"
printf 'safe-fp-content\n' > "$WL_FILE"
printf 'evil-rt-content\n' > "$BAD_FILE"
"$CLI" whitelist add "$WL_FILE" "ConfiableRT" >/dev/null 2>&1

printf '%s: Fake.FP FOUND\n%s: Win.Trojan.RT FOUND\n' "$WL_FILE" "$BAD_FILE" | "$ONACCESS" --process-stream

if [[ -f "$WL_FILE" ]]; then
  pass "clamguard-onaccess omite archivo en lista blanca SHA-256 (.fp)"
else
  fail "clamguard-onaccess aislo archivo en lista blanca"
fi
if [[ ! -f "$BAD_FILE" ]] && grep -q $'\trealtime\tWin.Trojan.RT\t' "${SANDBOX}/var/quarantine/clamguard/manifest.tsv"; then
  pass "clamguard-onaccess aisla amenaza en manifest.tsv con ORIGIN_TYPE=realtime"
else
  fail "clamguard-onaccess no aislo amenaza en manifest.tsv"
fi
if grep -q $'\trealtime\t' "${SANDBOX}/var/lib/clamguard/history.tsv"; then
  pass "clamguard-onaccess registra evento realtime en history.tsv"
else
  fail "clamguard-onaccess no registro evento en history.tsv"
fi

# Uninstall restaura clamd.conf byte-a-byte y elimina drop-in
"$CLI" install --profile ligero --role office --yes >/dev/null 2>&1
if [[ -x "${SANDBOX}/usr/local/libexec/clamguard/clamguard-onaccess" ]]; then
  pass "pkg_manager instala clamguard-onaccess ejecutable"
else
  fail "pkg_manager no instalo clamguard-onaccess"
fi
"$CLI" uninstall >/dev/null 2>&1
if cmp -s "$ORIG_CLAMD" "${SANDBOX}/etc/clamav/clamd.conf"; then
  pass "uninstall restaura /etc/clamav/clamd.conf byte-a-byte al estado original"
else
  fail "uninstall no restauro clamd.conf identico al original"
fi
if [[ ! -e "${SANDBOX}/etc/systemd/system/clamav-clamonacc.service.d/clamguard.conf" ]]; then
  pass "uninstall elimina drop-in clamav-clamonacc.service.d/clamguard.conf"
else
  fail "uninstall dejo drop-in residual"
fi

printf '=== Test 6: Polkit Admin Base64URL (clamguard-admin-pkexec) ===\n'

# shellcheck source=lib/core.sh
source "${REPO_ROOT}/lib/core.sh"
B64_PAT="$(cg_b64url_encode '*.vmdk')"
B64_LBL="$(cg_b64url_encode 'DiscosVM')"
B64_DIR="$(cg_b64url_encode '/home/alice/Proyectos')"
MY_UID="$(id -u)"

rc_pk1=0
PKEXEC_UID="$MY_UID" "$ADMIN_PK" exclusions-add all "$B64_PAT" "$B64_LBL" >/dev/null 2>&1 || rc_pk1=$?
assert_eq "0" "$rc_pk1" "clamguard-admin-pkexec ejecuta exclusions-add con Base64URL"

rc_pk2=0
PKEXEC_UID="$MY_UID" "$ADMIN_PK" paths-rt-add "$B64_DIR" >/dev/null 2>&1 || rc_pk2=$?
assert_eq "0" "$rc_pk2" "clamguard-admin-pkexec ejecuta paths-rt-add con Base64URL"

rc_pk3=0
PKEXEC_UID="$MY_UID" "$ADMIN_PK" paths-onaccess-max-mb 64 >/dev/null 2>&1 || rc_pk3=$?
assert_eq "0" "$rc_pk3" "clamguard-admin-pkexec ejecuta paths-onaccess-max-mb 64"

rc_pk_bad=0
PKEXEC_UID="$MY_UID" "$ADMIN_PK" paths-onaccess-max-mb "64;rm" >/dev/null 2>&1 || rc_pk_bad=$?
assert_eq "64" "$rc_pk_bad" "clamguard-admin-pkexec rechaza inyeccion en paths-onaccess-max-mb (64)"

# Resumen
PASS_COUNT="$(grep -c '^PASS' "$RESULTS_FILE" || true)"
FAIL_COUNT="$(grep -c '^FAIL' "$RESULTS_FILE" || true)"
TOTAL_COUNT="$((PASS_COUNT + FAIL_COUNT))"

printf '\n==================================================\n'
printf 'Fase 008 Resultado: %d/%d PASS (%d FAIL)\n' "$PASS_COUNT" "$TOTAL_COUNT" "$FAIL_COUNT"
printf '==================================================\n'

(( FAIL_COUNT == 0 ))
