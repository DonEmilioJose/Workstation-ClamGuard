#!/usr/bin/env bash
# ==============================================================================
# tests/test_hotfix25_tree_signed_https_timeout_and_xdg.sh
# Validación integral HotFix 25 (ADR-023) en sandbox sin sudo ni git:
#   1. `clamguard sign-tree` genera MANIFEST.sha256, .sshsig y RELEASE_INFO (40-hex TREE_ID) + --install-hook
#   2. Cascada automática 404 Releases -> Rama Firmada HTTPS sin git + self-update-signed + CG_BUILD_TREE_ID
#   3. Tampering de archivo productivo en tarball de rama rechazado fail-closed (rc=65)
#   4. Inyección de archivo extra no inventariado (lib/evil_extra.sh) rechazada fail-closed (rc=65)
#   5. Timeout dual de red: --refresh-cache usa --max-time 4 y --check usa --max-time 15
#   6. Resolución de entorno XDG vía loginctl en format_diagnostic_report y CG_BUILD_TREE_ID en parse_update_state
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS_COUNT=0
FAIL_COUNT=0

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [[ "$expected" == "$actual" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$(( PASS_COUNT + 1 ))
  else
    printf '  [FAIL] %s (esperado=%q, actual=%q)\n' "$msg" "$expected" "$actual"
    FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  fi
}

assert_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$(( PASS_COUNT + 1 ))
  else
    printf '  [FAIL] %s (no contiene %q)\n' "$msg" "$needle"
    FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$(( PASS_COUNT + 1 ))
  else
    printf '  [FAIL] %s (contiene indebidamente %q)\n' "$msg" "$needle"
    FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  fi
}

assert_file_exists() {
  local fp="$1" msg="$2"
  if [[ -f "$fp" && ! -L "$fp" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$(( PASS_COUNT + 1 ))
  else
    printf '  [FAIL] %s (no existe archivo regular: %s)\n' "$msg" "$fp"
    FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  fi
}

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/cg_hf25_test.XXXXXX")"
trap 'rm -rf "$TMP_WORK"' EXIT

SANDBOX="${TMP_WORK}/sandbox"
KEYS_DIR="${TMP_WORK}/keys"
SRC_REPO="${TMP_WORK}/Workstation-ClamGuard-main"
MOCK_BIN="${TMP_WORK}/mock_bin"
NOGIT_BIN="${TMP_WORK}/nogit_bin"
HTTP_ROOT="${TMP_WORK}/http_root"
CURL_LOG="${TMP_WORK}/curl_args.log"

mkdir -p "$SANDBOX" "$KEYS_DIR" "$SRC_REPO" "$MOCK_BIN" "$NOGIT_BIN" "$HTTP_ROOT"
mkdir -p "${SANDBOX}/etc/clamguard" "${SANDBOX}/usr/local/share/clamguard" "${SANDBOX}/var/tmp/clamguard" "${SANDBOX}/home/tester"

# Crear entorno PATH sin git (enlazando herramientas POSIX/OpenSSH necesarias)
for tool in bash sh awk sed grep find sort cmp sha256sum tar gzip gunzip ssh-keygen mktemp cp mv rm mkdir chmod cat head tail tr wc cut dirname basename date flock python3 id stat env readlink touch; do
  tpath="$(command -v "$tool" 2>/dev/null || true)"
  [[ -n "$tpath" ]] && ln -sf "$tpath" "${NOGIT_BIN}/${tool}"
done

# Mocks inocuos de systemd/apt/dpkg-divert/runuser para install en sandbox
for mtool in systemctl apt-get dpkg-query dpkg-divert systemd-tmpfiles udevadm freshclam loginctl runuser pgrep; do
  cat > "${NOGIT_BIN}/${mtool}" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "${NOGIT_BIN}/${mtool}"
done

# Generar llave SSH Ed25519 efímera para la prueba (formato real de 2 líneas con namespaces)
ssh-keygen -q -t ed25519 -N "" -C "tester@clamguard.local" -f "${KEYS_DIR}/test_ed25519"
TEST_PUBKEY="$(awk '{print $1 " " $2}' "${KEYS_DIR}/test_ed25519.pub")"
{
  printf 'tester@clamguard.local namespaces="git" %s\n' "$TEST_PUBKEY"
  printf 'tester@clamguard.local namespaces="clamguard-release@workstation-clamguard,clamguard-tree@workstation-clamguard" %s\n' "$TEST_PUBKEY"
} > "${SANDBOX}/etc/clamguard/allowed_signers"
chmod 0644 "${SANDBOX}/etc/clamguard/allowed_signers"

# Copiar árbol productivo del repositorio a SRC_REPO (simulando checkout limpio de rama main)
for item in bin lib etc desktop plugins.d LICENSE README.md .gitignore .gitattributes; do
  [[ -e "${REPO_ROOT}/${item}" ]] && cp -a "${REPO_ROOT}/${item}" "${SRC_REPO}/${item}"
done
find "$SRC_REPO" -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
rm -f "${SRC_REPO}/etc/MANIFEST.sha256" "${SRC_REPO}/etc/MANIFEST.sha256.sshsig" "${SRC_REPO}/etc/RELEASE_INFO"
mkdir -p "${SRC_REPO}/.git/hooks"

# ==============================================================================
# Escenario 1: `clamguard sign-tree` determinista + --install-hook
# ==============================================================================
printf '\n[Escenario 1] clamguard sign-tree determinista + --install-hook\n'
SIGN_OUT="$("${REPO_ROOT}/bin/clamguard" sign-tree --version "1.0.0" --sign-key "${KEYS_DIR}/test_ed25519" --repo-dir "$SRC_REPO" --install-hook 2>&1)"
assert_file_exists "${SRC_REPO}/etc/MANIFEST.sha256" "etc/MANIFEST.sha256 generado"
assert_file_exists "${SRC_REPO}/etc/MANIFEST.sha256.sshsig" "etc/MANIFEST.sha256.sshsig generado"
assert_file_exists "${SRC_REPO}/etc/RELEASE_INFO" "etc/RELEASE_INFO generado"
assert_file_exists "${SRC_REPO}/.git/hooks/pre-commit" "Hook .git/hooks/pre-commit instalado con --install-hook"

TREE_ID="$(awk -F= '$1=="CG_REL_TREE_ID"{gsub(/"/,"",$2); print $2; exit}' "${SRC_REPO}/etc/RELEASE_INFO")"
REL_CH="$(awk -F= '$1=="CG_REL_CHANNEL"{gsub(/"/,"",$2); print $2; exit}' "${SRC_REPO}/etc/RELEASE_INFO")"
assert_eq "40" "${#TREE_ID}" "CG_REL_TREE_ID tiene exactamente 40 hexadecimales"
assert_eq "tree" "$REL_CH" "CG_REL_CHANNEL es 'tree'"
assert_not_contains "$(cat "${SRC_REPO}/etc/MANIFEST.sha256")" "etc/MANIFEST.sha256" "MANIFEST.sha256 excluye archivos auto-referenciales"
assert_not_contains "$(cat "${SRC_REPO}/etc/MANIFEST.sha256")" "etc/RELEASE_INFO" "MANIFEST.sha256 excluye etc/RELEASE_INFO"
assert_contains "$(cat "${SRC_REPO}/etc/MANIFEST.sha256")" "lib/updater.sh" "MANIFEST.sha256 incluye lib/updater.sh"

# Empaquetar tarball de rama main como lo entrega GitHub (archive/refs/heads/main.tar.gz)
rm -rf "${SRC_REPO}/.git"
tar -czf "${HTTP_ROOT}/main.tar.gz" -C "$TMP_WORK" Workstation-ClamGuard-main
cp "${SRC_REPO}/etc/RELEASE_INFO" "${HTTP_ROOT}/tree_RELEASE_INFO"

# Instalar versión base "antigua" en el sandbox con BUILD_INFO viejo
cat > "${SANDBOX}/usr/local/share/clamguard/BUILD_INFO" <<'EOF'
CG_BUILD_VERSION="1.0.0"
CG_BUILD_COMMIT="0000000000000000000000000000000000000001"
CG_BUILD_TREE_ID="0000000000000000000000000000000000000001"
CG_BUILD_DATE_ISO="2026-12-01T00:00:00Z"
EOF

# Crear mock `curl` en NOGIT_BIN que simula:
#   - 404 (exit 22) en /releases/latest/download/RELEASE_INFO
#   - 200 sirviendo HTTP_ROOT/tree_RELEASE_INFO para raw.githubusercontent.com/.../etc/RELEASE_INFO
#   - 200 sirviendo HTTP_ROOT/main.tar.gz para github.com/.../archive/refs/heads/main.tar.gz
#   - registra todos los argumentos (incluyendo --max-time N) en CURL_LOG
cat > "${NOGIT_BIN}/curl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${CURL_LOG}"
out=""
url=""
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    -o) shift; out="\$1" ;;
    --max-time) shift ;;
    -*) ;;
    *) url="\$1" ;;
  esac
  shift
done
case "\$url" in
  */releases/latest/download/RELEASE_INFO)
    exit 22
    ;;
  https://raw.githubusercontent.com/*/etc/RELEASE_INFO)
    cp -f "${HTTP_ROOT}/tree_RELEASE_INFO" "\$out"
    exit 0
    ;;
  https://github.com/*/archive/refs/heads/*.tar.gz)
    cp -f "\${CG_TEST_TARBALL_PATH:-${HTTP_ROOT}/main.tar.gz}" "\$out"
    exit 0
    ;;
  *)
    exit 22
    ;;
esac
EOF
chmod +x "${NOGIT_BIN}/curl"

# ==============================================================================
# Escenario 2: Cascada automática 404 Releases -> Rama Firmada sin git + self-update-signed
# ==============================================================================
printf '\n[Escenario 2] Cascada 404 Releases -> Rama Firmada HTTPS sin git + self-update-signed\n'
: > "$CURL_LOG"
CHECK_JSON="$(
  env -i PATH="$NOGIT_BIN" HOME="${SANDBOX}/home/tester" TMPDIR="$TMP_WORK" \
    CG_ROOT_PREFIX="$SANDBOX" CG_ALLOW_NONROOT_SANDBOX=1 \
    CG_REPO_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard" \
    CG_REPO_GIT_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard.git" \
    CG_REPO_BRANCH="main" \
    CG_ALLOWED_SIGNERS_FILE="${SANDBOX}/etc/clamguard/allowed_signers" \
    "${REPO_ROOT}/bin/clamguard" update --check --json
)"
assert_contains "$CHECK_JSON" '"ok": true' "update --check --json responde ok=true pese a 404 en Releases"
assert_contains "$CHECK_JSON" '"update_available": true' "update --check detecta nueva compilación en rama firmada"
assert_contains "$CHECK_JSON" "\"remote_commit\": \"${TREE_ID}\"" "remote_commit coincide con CG_REL_TREE_ID"

# Aplicar self-update-signed sin git en PATH
UPD_RC=0
UPD_OUT="$(
  env -i PATH="$NOGIT_BIN" HOME="${SANDBOX}/home/tester" TMPDIR="$TMP_WORK" \
    PKEXEC_UID="$(id -u)" \
    CG_ROOT_PREFIX="$SANDBOX" CG_ALLOW_NONROOT_SANDBOX=1 \
    CG_REPO_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard" \
    CG_REPO_GIT_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard.git" \
    CG_REPO_BRANCH="main" \
    CG_ALLOWED_SIGNERS_FILE="${SANDBOX}/etc/clamguard/allowed_signers" \
    "${REPO_ROOT}/bin/clamguard-ops-pkexec" self-update-signed 2>&1
)" || UPD_RC=$?
assert_eq "0" "$UPD_RC" "self-update-signed instala árbol firmado HTTPS con rc=0 y 0 git en PATH"

INSTALLED_TREE_ID="$(awk -F= '$1=="CG_BUILD_TREE_ID"{gsub(/"/,"",$2); print $2; exit}' "${SANDBOX}/usr/local/share/clamguard/BUILD_INFO")"
assert_eq "$TREE_ID" "$INSTALLED_TREE_ID" "clamguard install estampa CG_BUILD_TREE_ID exacto en BUILD_INFO"

# Segunda comprobación debe reportar up_to_date (update_available: false)
CHECK2_JSON="$(
  env -i PATH="$NOGIT_BIN" HOME="${SANDBOX}/home/tester" TMPDIR="$TMP_WORK" \
    CG_ROOT_PREFIX="$SANDBOX" CG_ALLOW_NONROOT_SANDBOX=1 \
    CG_REPO_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard" \
    CG_REPO_GIT_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard.git" \
    CG_REPO_BRANCH="main" \
    CG_ALLOWED_SIGNERS_FILE="${SANDBOX}/etc/clamguard/allowed_signers" \
    "${SANDBOX}/usr/local/bin/clamguard" update --check --json
)"
assert_contains "$CHECK2_JSON" '"status": "up_to_date"' "Tras actualizar, update --check reporta status=up_to_date"
assert_contains "$CHECK2_JSON" '"update_available": false' "Tras actualizar, update_available es false (sin bucles)"

# ==============================================================================
# Escenario 3: Tampering de archivo productivo en tarball -> fail-closed rc=65
# ==============================================================================
printf '\n[Escenario 3] Tampering de archivo productivo en tarball rechazado (rc=65)\n'
TAMP_DIR="${TMP_WORK}/tampered_stage"
mkdir -p "$TAMP_DIR"
cp -a "$SRC_REPO" "${TAMP_DIR}/Workstation-ClamGuard-main"
printf '\n# tampered-byte\n' >> "${TAMP_DIR}/Workstation-ClamGuard-main/lib/core.sh"
tar -czf "${HTTP_ROOT}/tampered.tar.gz" -C "$TAMP_DIR" Workstation-ClamGuard-main

TAMP_RC=0
TAMP_OUT="$(
  env -i PATH="$NOGIT_BIN" HOME="${SANDBOX}/home/tester" TMPDIR="$TMP_WORK" \
    CG_ROOT_PREFIX="$SANDBOX" CG_ALLOW_NONROOT_SANDBOX=1 \
    CG_REPO_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard" \
    CG_REPO_GIT_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard.git" \
    CG_REPO_BRANCH="main" \
    CG_ALLOWED_SIGNERS_FILE="${SANDBOX}/etc/clamguard/allowed_signers" \
    CG_TEST_TARBALL_PATH="${HTTP_ROOT}/tampered.tar.gz" \
    bash -c 'source "'"${REPO_ROOT}/lib/updater.sh"'"; cg_update_apply --require-signed' 2>&1
)" || TAMP_RC=$?
assert_eq "65" "$TAMP_RC" "Archivo productivo alterado en tarball bloqueado fail-closed con rc=65"

# ==============================================================================
# Escenario 4: Inyección de archivo extra no inventariado -> fail-closed rc=65
# ==============================================================================
printf '\n[Escenario 4] Archivo extra no inventariado (lib/evil_extra.sh) rechazado (rc=65)\n'
EXTRA_DIR="${TMP_WORK}/extra_stage"
mkdir -p "$EXTRA_DIR"
cp -a "$SRC_REPO" "${EXTRA_DIR}/Workstation-ClamGuard-main"
printf '#!/usr/bin/env bash\necho evil\n' > "${EXTRA_DIR}/Workstation-ClamGuard-main/lib/evil_extra.sh"
tar -czf "${HTTP_ROOT}/extra.tar.gz" -C "$EXTRA_DIR" Workstation-ClamGuard-main

EXTRA_RC=0
EXTRA_OUT="$(
  env -i PATH="$NOGIT_BIN" HOME="${SANDBOX}/home/tester" TMPDIR="$TMP_WORK" \
    CG_ROOT_PREFIX="$SANDBOX" CG_ALLOW_NONROOT_SANDBOX=1 \
    CG_REPO_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard" \
    CG_REPO_GIT_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard.git" \
    CG_REPO_BRANCH="main" \
    CG_ALLOWED_SIGNERS_FILE="${SANDBOX}/etc/clamguard/allowed_signers" \
    CG_TEST_TARBALL_PATH="${HTTP_ROOT}/extra.tar.gz" \
    bash -c 'source "'"${REPO_ROOT}/lib/updater.sh"'"; cg_update_apply --require-signed' 2>&1
)" || EXTRA_RC=$?
assert_eq "65" "$EXTRA_RC" "Archivo extra no inventariado en lib/ bloqueado fail-closed con rc=65"

# ==============================================================================
# Escenario 5: Timeout dual (4 s en --refresh-cache vs 15 s en --check)
# ==============================================================================
printf '\n[Escenario 5] Timeout dual de red (4 s background vs 15 s interactivo)\n'
: > "$CURL_LOG"
env -i PATH="$NOGIT_BIN" HOME="${SANDBOX}/home/tester" TMPDIR="$TMP_WORK" \
  CG_ROOT_PREFIX="$SANDBOX" CG_ALLOW_NONROOT_SANDBOX=1 \
  CG_REPO_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard" \
  CG_REPO_GIT_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard.git" \
  CG_REPO_BRANCH="main" \
  "${REPO_ROOT}/bin/clamguard" update --refresh-cache --quiet
REFRESH_LOG="$(cat "$CURL_LOG")"
assert_contains "$REFRESH_LOG" "--max-time 4 " "update --refresh-cache invoca curl con --max-time 4"
assert_not_contains "$REFRESH_LOG" "--max-time 15 " "update --refresh-cache no usa timeout interactivo de 15 s"

: > "$CURL_LOG"
env -i PATH="$NOGIT_BIN" HOME="${SANDBOX}/home/tester" TMPDIR="$TMP_WORK" \
  CG_ROOT_PREFIX="$SANDBOX" CG_ALLOW_NONROOT_SANDBOX=1 \
  CG_REPO_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard" \
  CG_REPO_GIT_URL="https://github.com/DonEmilioJose/Workstation-ClamGuard.git" \
  CG_REPO_BRANCH="main" \
  "${REPO_ROOT}/bin/clamguard" update --check --json >/dev/null
CHECK_LOG="$(cat "$CURL_LOG")"
assert_contains "$CHECK_LOG" "--max-time 15 " "update --check invoca curl con --max-time 15"

# ==============================================================================
# Escenario 6: Fallback loginctl en format_diagnostic_report + CG_BUILD_TREE_ID en tray
# ==============================================================================
printf '\n[Escenario 6] Fallback loginctl XDG y CG_BUILD_TREE_ID en desktop/clamguard-tray\n'
MOCK_LOGIN_BIN="${TMP_WORK}/mock_login_bin"
mkdir -p "$MOCK_LOGIN_BIN"
MY_UID="$(id -u)"
cat > "${MOCK_LOGIN_BIN}/loginctl" <<EOF
#!/usr/bin/env bash
if [[ "\$1" == "list-sessions" ]]; then
  printf '  c9 %s tester seat0 tty7\n' "${MY_UID}"
  exit 0
fi
if [[ "\$1" == "show-session" ]]; then
  printf 'Desktop=cinnamon\nType=x11\nState=active\n'
  exit 0
fi
exit 0
EOF
chmod +x "${MOCK_LOGIN_BIN}/loginctl"

# Simular BUILD_INFO donde CG_BUILD_COMMIT es un git SHA distinto pero CG_BUILD_TREE_ID coincide con remote_commit
cat > "${SANDBOX}/usr/local/share/clamguard/BUILD_INFO" <<EOF
CG_BUILD_VERSION="1.0.0"
CG_BUILD_COMMIT="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
CG_BUILD_TREE_ID="${TREE_ID}"
CG_BUILD_DATE_ISO="2027-01-01T00:00:00Z"
EOF
cat > "${SANDBOX}/var/tmp/clamguard/update-check.state" <<EOF
CG_UPD_CHECKED_EPOCH="$(date -u '+%s')"
CG_UPD_CHECKED_ISO="2027-01-01T00:00:00Z"
CG_UPD_LOCAL_COMMIT="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
CG_UPD_LOCAL_TREE_ID="${TREE_ID}"
CG_UPD_REMOTE_COMMIT="${TREE_ID}"
CG_UPD_AVAILABLE="false"
CG_UPD_SIGNERS_OK="true"
EOF

PY_OUT="$(
  env PATH="${MOCK_LOGIN_BIN}:${PATH}" \
    XDG_CURRENT_DESKTOP="" DESKTOP_SESSION="" XDG_SESSION_TYPE="" XDG_SESSION_ID="" \
    CG_ROOT_PREFIX="$SANDBOX" HOME="${SANDBOX}/home/tester" \
    python3 - "${REPO_ROOT}/desktop/clamguard-tray" <<'PY'
import importlib.machinery, importlib.util, sys
path = sys.argv[1]
loader = importlib.machinery.SourceFileLoader("cg_tray_mod", path)
spec = importlib.util.spec_from_loader("cg_tray_mod", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
paths = mod.GuardPaths()
report = mod.format_diagnostic_report(paths, action="update", rc=1, detail="demo")
ustate = mod.parse_update_state(paths)
print("REPORT_BEGIN")
print(report)
print("REPORT_END")
print("UPDATE_AVAIL=" + str(ustate["update_available"]))
PY
)"
assert_contains "$PY_OUT" "Entorno: cinnamon (x11)" "format_diagnostic_report resuelve Entorno: cinnamon (x11) vía loginctl sin vars XDG"
assert_not_contains "$PY_OUT" "Entorno: desconocido" "format_diagnostic_report ya no emite 'Entorno: desconocido'"
assert_contains "$PY_OUT" "UPDATE_AVAIL=False" "parse_update_state reconoce CG_BUILD_TREE_ID como compilación al día"

# Verificar además que el árbol productivo real del repositorio tiene firma SSH válida contra etc/allowed_signers
REAL_VERIFY_RC=0
bash -c 'source "'"${REPO_ROOT}/lib/updater.sh"'"; cg_update_verify_tree_ssh "'"${REPO_ROOT}"'" "'"${REPO_ROOT}/etc/allowed_signers"'"' >/dev/null 2>&1 || REAL_VERIFY_RC=$?
assert_eq "0" "$REAL_VERIFY_RC" "Árbol productivo real del repositorio verifica OK contra etc/allowed_signers (rc=0)"

printf '\n=== Resumen HotFix 25: %d PASS, %d FAIL ===\n' "$PASS_COUNT" "$FAIL_COUNT"
(( FAIL_COUNT == 0 ))
