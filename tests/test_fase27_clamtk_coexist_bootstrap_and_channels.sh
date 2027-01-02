#!/usr/bin/env bash
# ==============================================================================
# Suite de Pruebas Fase 27 (ADR-025):
#   1) Convivencia respetuosa con ClamTk (default keep_both, crontab solo lectura)
#   2) Instalación interactiva con elección unify_menu + texto neutral + reversión Polkit
#   3) Protección mutua de ~/.clamtk/viruses y ~/.clamtk/db + degradación alert-only
#   4) Canales duales HTTPS firmados (stable vs beta) + Polkit Nivel 3
#   5) Instalador bootstrap verificable ./install.sh (sin root, TTY, beta, fail-closed rc=65)
#   6) Validación GTK3 --self-check
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"
ADMIN_HELPER="${REPO_ROOT}/bin/clamguard-admin-pkexec"
BOOTSTRAP="${REPO_ROOT}/install.sh"

PASS_COUNT=0
FAIL_COUNT=0
SANDBOXES=()

cleanup() {
  local rc=$?
  local sb
  for sb in "${SB1:-}" "${SB2:-}" "${SB5:-}" "${SANDBOXES[@]}"; do
    if [[ -n "$sb" && -d "$sb" ]]; then
      rm -rf "$sb"
    fi
  done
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

assert_file_exists() {
  local path="$1" msg="$2"
  if [[ -e "$path" ]]; then pass "$msg"; else fail "$msg (no existe: ${path})"; fi
}

assert_file_missing() {
  local path="$1" msg="$2"
  if [[ ! -e "$path" ]]; then pass "$msg"; else fail "$msg (sigue existiendo: ${path})"; fi
}

make_sandbox() {
  local sb
  sb="$(mktemp -d)"
  SANDBOXES+=("$sb")
  mkdir -p \
    "${sb}/proc" \
    "${sb}/sys/class/power_supply/AC0" \
    "${sb}/etc/clamguard/roles" \
    "${sb}/etc/clamav" \
    "${sb}/etc/fangfrisch" \
    "${sb}/etc/systemd/system" \
    "${sb}/etc/udev/rules.d" \
    "${sb}/etc/logrotate.d" \
    "${sb}/etc/tmpfiles.d" \
    "${sb}/etc/xdg/autostart" \
    "${sb}/etc/xdg/Thunar" \
    "${sb}/usr/bin" \
    "${sb}/usr/local/bin" \
    "${sb}/usr/local/share/clamguard" \
    "${sb}/usr/share/polkit-1/actions" \
    "${sb}/usr/share/applications" \
    "${sb}/usr/share/icons/hicolor/scalable/apps" \
    "${sb}/usr/share/nemo/actions" \
    "${sb}/usr/share/Thunar/sendto" \
    "${sb}/usr/share/kservices5/ServiceMenus" \
    "${sb}/usr/share/kio/servicemenus" \
    "${sb}/lib/systemd/system-sleep" \
    "${sb}/var/lib/clamguard" \
    "${sb}/var/lib/clamav" \
    "${sb}/var/log/clamguard" \
    "${sb}/var/tmp/clamguard/jobs" \
    "${sb}/var/quarantine/clamguard/blobs" \
    "${sb}/var/spool/cron/crontabs" \
    "${sb}/run/lock" \
    "${sb}/home/alberto/.clamtk/viruses" \
    "${sb}/home/alberto/.clamtk/db" \
    "${sb}/home/alberto/Descargas" \
    "${sb}/mockbin"

  printf 'MemTotal:       8192000 kB\nMemAvailable:   4096000 kB\n' > "${sb}/proc/meminfo"
  printf '1\n' > "${sb}/sys/class/power_supply/AC0/online"
  printf 'alberto:x:1000:1000:Alberto:/home/alberto:/bin/bash\n' > "${sb}/etc/passwd"
  printf '# clamd.conf base\nLogTime true\n' > "${sb}/etc/clamav/clamd.conf"
  touch "${sb}/var/lib/clamav/main.cvd" "${sb}/var/lib/clamav/daily.cvd"

  cat > "${sb}/mockbin/apt-get" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${sb}/apt.log"
exit 0
EOF
  cat > "${sb}/mockbin/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  cat > "${sb}/mockbin/udevadm" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  cat > "${sb}/mockbin/notify-send" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  cat > "${sb}/mockbin/crontab" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${sb}/crontab.log"
if [[ "\${1:-}" == "-l" ]]; then
  printf '0 3 * * * /usr/bin/clamscan -r /home/alberto # clamtk-scan\n'
  printf '0 2 * * * /usr/bin/freshclam # clamtk-defs\n'
  exit 0
fi
exit 99
EOF
  chmod +x "${sb}/mockbin/apt-get" "${sb}/mockbin/systemctl" "${sb}/mockbin/udevadm" "${sb}/mockbin/notify-send" "${sb}/mockbin/crontab"

  printf '%s' "$sb"
}

seed_clamtk() {
  local sb="$1"
  printf '#!/usr/bin/env bash\nexit 0\n' > "${sb}/usr/bin/clamtk"
  chmod +x "${sb}/usr/bin/clamtk"
  printf '[Nemo Action]\nName=Scan with ClamTk\n' > "${sb}/usr/share/nemo/actions/nemo-sendto-clamtk.nemo_action"
  printf '[Desktop Entry]\nName=ClamTk\n' > "${sb}/usr/share/Thunar/sendto/thunar-sendto-clamtk.desktop"
  printf 'sample.bin\t/home/alberto/Descargas/sample.bin\n' > "${sb}/home/alberto/.clamtk/restore"
  printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\n' > "${sb}/home/alberto/.clamtk/viruses/sample.bin"
  touch "${sb}/home/alberto/.clamtk/db/main.cvd"
  cat > "${sb}/var/spool/cron/crontabs/alberto" <<'EOF'
0 3 * * * /usr/bin/clamscan -r /home/alberto # clamtk-scan
0 2 * * * /usr/bin/freshclam # clamtk-defs
EOF
}

# ==============================================================================
printf '\n=== [1/6] Convivencia por defecto keep_both y crontab solo lectura ===\n'
# ==============================================================================
SB1="$(make_sandbox)"
seed_clamtk "$SB1"

PATH="${SB1}/mockbin:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 \
  "$CLI" install --profile ligero --role office --yes >/dev/null

assert_contains "$(cat "${SB1}/etc/clamguard/config.conf")" 'CG_CLAMTK_COEXIST_MODE="keep_both"' "1A: install --yes persiste keep_both por defecto"
assert_file_exists "${SB1}/usr/share/nemo/actions/nemo-sendto-clamtk.nemo_action" "1B: modo keep_both preserva menú Nemo de ClamTk"
assert_file_exists "${SB1}/usr/share/Thunar/sendto/thunar-sendto-clamtk.desktop" "1C: modo keep_both preserva menú Thunar de ClamTk"
assert_not_contains "$(cat "${SB1}/apt.log" 2>/dev/null || true)" "remove" "1D: install nunca ejecuta apt remove"
assert_not_contains "$(cat "${SB1}/apt.log" 2>/dev/null || true)" "clamtk" "1E: install nunca toca el paquete clamtk"

CTK_JSON="$(PATH="${SB1}/mockbin:${PATH}" CG_ROOT_PREFIX="$SB1" "$CLI" clamtk-coexist status --json)"
assert_contains "$CTK_JSON" '"installed": true' "1F: clamtk-coexist status detecta ClamTk instalado"
assert_contains "$CTK_JSON" '"coexist_mode": "keep_both"' "1G: clamtk-coexist status reporta keep_both"
assert_contains "$CTK_JSON" '"diverted": false' "1H: clamtk-coexist status reporta diverted=false"
assert_contains "$CTK_JSON" '"cron_scan": true' "1I: detección solo lectura de # clamtk-scan en crontab"
assert_contains "$CTK_JSON" '"cron_defs": true' "1J: detección solo lectura de # clamtk-defs en crontab"
assert_not_contains "$(cat "${SB1}/crontab.log" 2>/dev/null || true)" "-e" "1K: crontab nunca fue invocado en modo escritura (-e)"
assert_not_contains "$(cat "${SB1}/crontab.log" 2>/dev/null || true)" "-r" "1L: crontab nunca fue invocado en modo borrado (-r)"

ST1_JSON="$(PATH="${SB1}/mockbin:${PATH}" CG_ROOT_PREFIX="$SB1" "$CLI" status --json)"
assert_contains "$ST1_JSON" '"clamtk": {' "1M: status --json incluye bloque clamtk"
assert_contains "$ST1_JSON" '"channel": "stable"' "1N: status --json incluye canal stable por defecto"

# ==============================================================================
printf '\n=== [2/6] Instalación interactiva unify_menu + tono neutral + reversión Polkit ===\n'
# ==============================================================================
SB2="$(make_sandbox)"
seed_clamtk "$SB2"

INTERACTIVE_OUT="$(
  printf '2\ns\n' | \
  PATH="${SB2}/mockbin:${PATH}" CG_ROOT_PREFIX="$SB2" CG_ALLOW_NONROOT_SANDBOX=1 CG_TEST_FORCE_INTERACTIVE=1 \
    "$CLI" install --profile ligero --role office 2>&1
)"

assert_contains "$INTERACTIVE_OUT" "ClamTk" "2A: comparativa interactiva menciona ClamTk"
assert_contains "$INTERACTIVE_OUT" "Workstation-ClamGuard" "2B: comparativa interactiva menciona Workstation-ClamGuard"
assert_not_contains "${INTERACTIVE_OUT,,}" "desinstalar clamtk" "2C: tono respetuoso nunca sugiere desinstalar ClamTk"
assert_contains "$(cat "${SB2}/etc/clamguard/config.conf")" 'CG_CLAMTK_COEXIST_MODE="unify_menu"' "2D: elección interactiva [2] persiste unify_menu"
assert_file_missing "${SB2}/usr/share/nemo/actions/nemo-sendto-clamtk.nemo_action" "2E: unify_menu oculta duplicado Nemo de ClamTk"
assert_file_exists "${SB2}/var/lib/clamguard/diverts/nemo-sendto-clamtk.nemo_action" "2F: copia reversible guardada en diverts/"

# Revertir a keep_both vía helper Polkit Nivel 3
PATH="${SB2}/mockbin:${PATH}" CG_ROOT_PREFIX="$SB2" CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1000 \
  "$ADMIN_HELPER" clamtk-coexist-mode keep_both >/dev/null

assert_contains "$(cat "${SB2}/etc/clamguard/config.conf")" 'CG_CLAMTK_COEXIST_MODE="keep_both"' "2G: Polkit Nivel 3 cambia convivencia a keep_both"
assert_file_exists "${SB2}/usr/share/nemo/actions/nemo-sendto-clamtk.nemo_action" "2H: reversión a keep_both restaura menú Nemo de ClamTk"

# ==============================================================================
printf '\n=== [3/6] Protección mutua ~/.clamtk/viruses y ~/.clamtk/db + alert-only ===\n'
# ==============================================================================
TEST_V="$(CG_ROOT_PREFIX="$SB1" "$CLI" paths test /home/alberto/.clamtk/viruses/sample.bin --json)"
assert_contains "$TEST_V" "builtin:clamtk-coexist" "3A: paths test excluye ~/.clamtk/viruses con builtin:clamtk-coexist"

TEST_DB="$(CG_ROOT_PREFIX="$SB1" "$CLI" paths test /home/alberto/.clamtk/db/main.cvd --json)"
assert_contains "$TEST_DB" "builtin:clamtk-coexist" "3B: paths test excluye ~/.clamtk/db con builtin:clamtk-coexist"

CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" paths sync >/dev/null
assert_contains "$(cat "${SB1}/etc/clamav/clamd.conf")" 'ExcludePath /\.clamtk/(viruses|db)(/|$)' "3C: clamd.conf incluye ExcludePath para ~/.clamtk/viruses y ~/.clamtk/db"

# Mock clamscan que reporta amenaza en ~/.clamtk/viruses/sample.bin
cat > "${SB1}/mockbin/clamscan" <<'EOF'
#!/usr/bin/env bash
for arg in "$@"; do
  if [[ -f "$arg" ]]; then
    printf '%s: Eicar-Test-Signature FOUND\n' "$arg"
    exit 1
  fi
done
exit 0
EOF
chmod +x "${SB1}/mockbin/clamscan"

set +e
SCAN_OUT="$(PATH="${SB1}/mockbin:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 \
  "$CLI" scan path "${SB1}/home/alberto/.clamtk/viruses/sample.bin" 2>&1)"
SCAN_RC=$?
set -e

assert_eq "0" "$SCAN_RC" "3D: escaneo explícito sobre ~/.clamtk/viruses finaliza sin error fatal"
assert_contains "$SCAN_OUT" "solo-alerta" "3E: escaneo explícito sobre ~/.clamtk/viruses degrada a solo-alerta"
assert_file_exists "${SB1}/home/alberto/.clamtk/viruses/sample.bin" "3F: archivo en cuarentena de ClamTk permanece intacto (no movido)"
assert_file_exists "${SB1}/home/alberto/.clamtk/restore" "3G: índice ~/.clamtk/restore permanece intacto"

# ==============================================================================
printf '\n=== [4/6] Canales duales HTTPS firmados (stable vs beta) y Polkit Nivel 3 ===\n'
# ==============================================================================
CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1000 "$ADMIN_HELPER" update-set-channel beta >/dev/null
assert_contains "$(cat "${SB1}/etc/clamguard/config.conf")" 'CG_UPDATE_CHANNEL="beta"' "4A: Polkit Nivel 3 cambia canal a beta"

ST_BETA="$(PATH="${SB1}/mockbin:${PATH}" CG_ROOT_PREFIX="$SB1" "$CLI" status --json)"
assert_contains "$ST_BETA" '"channel": "beta"' "4B: status --json refleja channel=beta"

# Simular servidor local file:// con Release más reciente que beta, para confirmar que canal beta ignora Releases
HTTP_MOCK="${SB1}/http_mock"
mkdir -p "${HTTP_MOCK}/rel" "${HTTP_MOCK}/beta/etc"
cat > "${HTTP_MOCK}/rel/RELEASE_INFO" <<'EOF'
CG_REL_VERSION="1.0.9"
CG_REL_COMMIT="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
CG_REL_DATE_ISO="2099-01-01T00:00:00Z"
CG_REL_TARBALL="workstation-clamguard-1.0.9.tar.gz"
EOF
cat > "${HTTP_MOCK}/beta/etc/RELEASE_INFO" <<'EOF'
CG_REL_VERSION="1.0.2-beta.1"
CG_REL_COMMIT="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
CG_REL_DATE_ISO="2026-06-01T00:00:00Z"
CG_REL_TARBALL="branch:beta"
EOF

CHK_BETA="$(
  CG_ROOT_PREFIX="$SB1" \
  CG_TREE_RAW_BASE_URL="file://${HTTP_MOCK}/beta" \
  "$CLI" update --check --json
)"
assert_contains "$CHK_BETA" '"channel": "beta"' "4C: update --check --json reporta channel=beta"
assert_contains "$CHK_BETA" '"remote_commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"' "4D: canal beta consulta rama beta directamente"

CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" update --channel stable >/dev/null
assert_contains "$(cat "${SB1}/etc/clamguard/config.conf")" 'CG_UPDATE_CHANNEL="stable"' "4E: clamguard update --channel stable restaura canal estable"

# ==============================================================================
printf '\n=== [5/6] Instalador bootstrap verificable ./install.sh (SSH Ed25519 Fail-Closed) ===\n'
# ==============================================================================
SB5="$(make_sandbox)"
KEY_DIR="${SB5}/keys"
TREE_SRC="${SB5}/tree_src"
TREE_SERVE="${SB5}/serve"
mkdir -p "$KEY_DIR" "$TREE_SRC" "${TREE_SERVE}/etc"

ssh-keygen -t ed25519 -N "" -f "${KEY_DIR}/test_ed25519" -C "test-signer@example.local" >/dev/null 2>&1
PUB_KEY="$(awk '{print $1 " " $2}' "${KEY_DIR}/test_ed25519.pub")"
cat > "${KEY_DIR}/allowed_signers" <<EOF
test-signer@example.local namespaces="clamguard-release@workstation-clamguard,clamguard-tree@workstation-clamguard" ${PUB_KEY}
EOF

cp -a "${REPO_ROOT}/bin" "${REPO_ROOT}/lib" "${REPO_ROOT}/etc" "${REPO_ROOT}/desktop" "${REPO_ROOT}/plugins.d" "${REPO_ROOT}/LICENSE" "${REPO_ROOT}/README.md" "${REPO_ROOT}/install.sh" "$TREE_SRC/"
"${TREE_SRC}/bin/clamguard" sign-tree --version 1.0.1 --sign-key "${KEY_DIR}/test_ed25519" >/dev/null
cp "${TREE_SRC}/etc/RELEASE_INFO" "${TREE_SERVE}/etc/RELEASE_INFO"
tar -czf "${TREE_SERVE}/beta.tar.gz" -C "$SB5" "tree_src"

SUDO_LOG="${SB5}/sudo_calls.log"
cat > "${SB5}/mockbin/sudo_mock" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${SUDO_LOG}"
"\$@"
EOF
chmod +x "${SB5}/mockbin/sudo_mock"

TTY_MOCK="${SB5}/tty_input"
printf 's\n' > "$TTY_MOCK"

# 5A: Bootstrap válido en canal beta con elevación tardía y reconexión TTY
PATH="${SB5}/mockbin:${PATH}" \
CG_ROOT_PREFIX="$SB5" \
CG_ALLOW_NONROOT_SANDBOX=1 \
CG_TREE_RAW_BASE_URL="file://${TREE_SERVE}" \
CG_TREE_ARCHIVE_URL="file://${TREE_SERVE}/beta.tar.gz" \
CG_BOOTSTRAP_SIGNERS_FILE="${KEY_DIR}/allowed_signers" \
CG_BOOTSTRAP_SUDO_CMD="${SB5}/mockbin/sudo_mock" \
CG_BOOTSTRAP_TTY_FILE="$TTY_MOCK" \
  bash "$BOOTSTRAP" --channel beta --profile ligero --role dev >/dev/null

assert_contains "$(cat "$SUDO_LOG")" "bin/clamguard install --profile ligero --role dev" "5A: bootstrap invoca sudo solo para bin/clamguard install"
assert_contains "$(cat "$SUDO_LOG")" "bin/clamguard update --channel beta" "5B: bootstrap persiste canal beta tras instalar"
assert_contains "$(cat "${SB5}/etc/clamguard/config.conf")" 'CG_UPDATE_CHANNEL="beta"' "5C: config.conf refleja canal beta tras bootstrap"
assert_contains "$(cat "${SB5}/etc/clamguard/config.conf")" 'CG_ACTIVE_ROLE="dev"' "5D: config.conf refleja rol dev reenviado desde bootstrap"

# 5B: Tarball manipulado -> Fail-Closed rc=65 y 0 llamadas a sudo
: > "$SUDO_LOG"
printf '\n# tampered\n' >> "${TREE_SRC}/lib/core.sh"
tar -czf "${TREE_SERVE}/beta_tampered.tar.gz" -C "$SB5" "tree_src"

set +e
PATH="${SB5}/mockbin:${PATH}" \
CG_ROOT_PREFIX="$SB5" \
CG_ALLOW_NONROOT_SANDBOX=1 \
CG_TREE_RAW_BASE_URL="file://${TREE_SERVE}" \
CG_TREE_ARCHIVE_URL="file://${TREE_SERVE}/beta_tampered.tar.gz" \
CG_BOOTSTRAP_SIGNERS_FILE="${KEY_DIR}/allowed_signers" \
CG_BOOTSTRAP_SUDO_CMD="${SB5}/mockbin/sudo_mock" \
  bash "$BOOTSTRAP" --channel beta --yes >/dev/null 2>&1
TAMP_RC=$?
set -e

assert_eq "65" "$TAMP_RC" "5E: bootstrap rechaza paquete manipulado con rc=65 (Fail-Closed)"
assert_eq "" "$(cat "$SUDO_LOG")" "5F: bootstrap manipulado nunca invoca sudo"

# 5C: Sin ssh-keygen en entorno no interactivo -> Fail-Closed rc=65 y 0 llamadas a sudo
: > "$SUDO_LOG"
NO_SSH_BIN="${SB5}/no_ssh_bin"
mkdir -p "$NO_SSH_BIN"
for tool in bash awk sed grep tr cat cp mv rm mkdir mktemp chmod tar sha256sum curl find head id; do
  if command -v "$tool" >/dev/null 2>&1; then
    ln -sf "$(command -v "$tool")" "${NO_SSH_BIN}/${tool}"
  fi
done

set +e
PATH="${NO_SSH_BIN}" \
CG_ROOT_PREFIX="$SB5" \
CG_ALLOW_NONROOT_SANDBOX=1 \
CG_TREE_RAW_BASE_URL="file://${TREE_SERVE}" \
CG_TREE_ARCHIVE_URL="file://${TREE_SERVE}/beta.tar.gz" \
CG_BOOTSTRAP_SIGNERS_FILE="${KEY_DIR}/allowed_signers" \
CG_BOOTSTRAP_SUDO_CMD="${SB5}/mockbin/sudo_mock" \
CG_BOOTSTRAP_TTY_FILE="${SB5}/missing_tty" \
  bash "$BOOTSTRAP" --channel beta >/dev/null 2>&1
NO_SSH_RC=$?
set -e

assert_eq "65" "$NO_SSH_RC" "5G: bootstrap sin ssh-keygen aborta Fail-Closed con rc=65"
assert_eq "" "$(cat "$SUDO_LOG")" "5H: bootstrap sin ssh-keygen nunca invoca sudo"

# ==============================================================================
printf '\n=== [6/6] Validación GTK3 --self-check ===\n'
# ==============================================================================
if command -v python3 >/dev/null 2>&1; then
  SELF_CHK="$("${REPO_ROOT}/desktop/clamguard-tray" --self-check 2>/dev/null || true)"
  assert_contains "$SELF_CHK" '"errors": []' "6A: clamguard-tray --self-check sin errores"
  assert_contains "$SELF_CHK" '"control_center_tabs": 5' "6B: Centro de Control mantiene 5 pestañas"
fi

printf '\n==============================================================\n'
printf 'Resumen Fase 27: PASS=%d | FAIL=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '==============================================================\n'
[[ "$FAIL_COUNT" -eq 0 ]]
