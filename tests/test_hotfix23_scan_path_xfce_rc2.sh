#!/usr/bin/env bash
# ==============================================================================
# tests/test_hotfix23_scan_path_xfce_rc2.sh
# Validación Integral HotFix 23 (ADR-022) — 100% Sandbox (cero sudo real):
#   1. MT-23.3a: Subarchivo 0000 en carpeta legible delega a clamguard-ops-pkexec
#   2. MT-23.3b: Fallback sin Polkit (CG_FORCE_NO_POLKIT=1) usa -readable + aviso
#   3. MT-23.4a: Temporal desaparecido (ENOENT) tras find degrada rc=2 -> 0
#   4. MT-23.4b: Error real de motor conserva rc=2 y propaga detalle en stderr
#   5. MT-23.3c: Zero-Trust quarantine-caller-uid (propio aísla, ajeno/SO preservados)
#   6. MT-23.1 & MT-23.2: release-1.0.0 sin truncar y fase UX RAM local (sin red)
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"
OPS_PK="${REPO_ROOT}/bin/clamguard-ops-pkexec"
TRAY="${REPO_ROOT}/desktop/clamguard-tray"

SANDBOX="$(mktemp -d /tmp/cg_hotfix23_test.XXXXXX)"
cleanup() {
  chmod -R u+rwX "$SANDBOX" 2>/dev/null || true
  rm -rf "$SANDBOX"
}
trap cleanup EXIT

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

assert_file_exists() {
  local p="$1" msg="$2"
  if [[ -e "$p" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (no existe %s)\n' "$msg" "$p" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_file_missing() {
  local p="$1" msg="$2"
  if [[ ! -e "$p" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (aún existe %s)\n' "$msg" "$p" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

# Preparar entorno sandbox aislado
MOCK_BIN="${SANDBOX}/mock_bin"
FAKE_HOME="${SANDBOX}/home/alberto"
mkdir -p \
  "$MOCK_BIN" \
  "$FAKE_HOME" \
  "${SANDBOX}/home/otro" \
  "${SANDBOX}/usr/bin" \
  "${SANDBOX}/usr/local/share/clamguard" \
  "${SANDBOX}/etc/clamguard/roles" \
  "${SANDBOX}/var/lib/clamguard" \
  "${SANDBOX}/var/tmp/clamguard" \
  "${SANDBOX}/var/log/clamav" \
  "${SANDBOX}/var/quarantine/clamguard/blobs" \
  "${SANDBOX}/proc" \
  "${SANDBOX}/sys/class/power_supply"

printf 'MemTotal:       8192000 kB\nMemAvailable:   4096000 kB\n' > "${SANDBOX}/proc/meminfo"
cp "${REPO_ROOT}/etc/config.conf" "${SANDBOX}/etc/clamguard/config.conf"
printf '\nCG_EPHEMERAL_CLAMD_ENABLED="false"\n' >> "${SANDBOX}/etc/clamguard/config.conf"
cp "${REPO_ROOT}/etc/roles/"*.conf "${SANDBOX}/etc/clamguard/roles/"

# Mock cgroup con session-*.scope para que cg_exec_elevated use pkexec
FAKE_CGROUP="${SANDBOX}/proc/self_cgroup"
printf '0::/user.slice/user-1000.slice/session-2.scope\n' > "$FAKE_CGROUP"

# Mock notify-send silencioso
cat > "${MOCK_BIN}/notify-send" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${MOCK_BIN}/notify-send"

# Mock systemctl para aislar el sandbox del estado real de clamav-daemon en el host
cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "is-active" ]]; then
  printf 'inactive\n'
  exit 3
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/systemctl"

# Mock clamdscan para evitar contacto con /run/clamav/clamd.ctl real del host
cat > "${MOCK_BIN}/clamdscan" <<'EOF'
#!/usr/bin/env bash
exit 2
EOF
chmod +x "${MOCK_BIN}/clamdscan"

# Mock pkexec registrador
PKEXEC_LOG="${SANDBOX}/pkexec_calls.log"
cat > "${MOCK_BIN}/pkexec" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${PKEXEC_LOG}"
exit 0
EOF
chmod +x "${MOCK_BIN}/pkexec"

# Mock clamscan configurable vía variables de entorno
CLAMSCAN_SEEN="${SANDBOX}/clamscan_seen.log"
cat > "${MOCK_BIN}/clamscan" <<EOF
#!/usr/bin/env bash
set -euo pipefail
fl=""
for a in "\$@"; do
  case "\$a" in
    --file-list=*) fl="\${a#--file-list=}" ;;
  esac
done
if [[ -n "\${MOCK_CLAMSCAN_SLEEP:-}" ]]; then
  sleep "\${MOCK_CLAMSCAN_SLEEP}"
fi
if [[ -n "\$fl" && -r "\$fl" ]]; then
  cat "\$fl" >> "${CLAMSCAN_SEEN}"
fi
case "\${MOCK_CLAMSCAN_MODE:-clean}" in
  clean)
    if [[ -n "\$fl" && -r "\$fl" ]]; then
      while IFS= read -r f; do
        [[ -n "\$f" ]] && printf '%s: OK\n' "\$f"
      done < "\$fl"
    fi
    exit 0
    ;;
  vanished)
    if [[ -n "\${MOCK_VANISH_FILE:-}" ]]; then
      rm -f -- "\${MOCK_VANISH_FILE}"
      printf 'WARNING: Can'\''t open file %s: No such file or directory\n' "\${MOCK_VANISH_FILE}" >&2
    fi
    if [[ -n "\$fl" && -r "\$fl" ]]; then
      while IFS= read -r f; do
        [[ -n "\$f" && "\$f" != "\${MOCK_VANISH_FILE:-}" ]] && printf '%s: OK\n' "\$f"
      done < "\$fl"
    fi
    exit 2
    ;;
  real_err)
    printf 'LibClamAV Error: Malformed database /var/lib/clamav/daily.cld\n' >&2
    exit 2
    ;;
  found_all)
    if [[ -n "\$fl" && -r "\$fl" ]]; then
      while IFS= read -r f; do
        [[ -n "\$f" ]] && printf '%s: Eicar-Test-Signature FOUND\n' "\$f"
      done < "\$fl"
    fi
    exit 1
    ;;
esac
EOF
chmod +x "${MOCK_BIN}/clamscan"

export PATH="${MOCK_BIN}:${PATH}"
export CG_ROOT_PREFIX="$SANDBOX"
export HOME="$FAKE_HOME"
export CG_SANDBOX_USER_HOME="$FAKE_HOME"
export CG_TEST_CGROUP_FILE="$FAKE_CGROUP"
export NO_COLOR=1

# ------------------------------------------------------------------------------
# Escenario 1: Subarchivo 0000 en carpeta legible delega a clamguard-ops-pkexec
# ------------------------------------------------------------------------------
printf '=== Escenario 1: Sonda profunda y delegación Nivel 1 ===\n'
SCAN_DIR1="${FAKE_HOME}/carpeta_mixta"
mkdir -p "${SCAN_DIR1}/sub"
printf 'ok\n' > "${SCAN_DIR1}/legible.txt"
printf 'secret\n' > "${SCAN_DIR1}/sub/root_only.dat"
chmod 0000 "${SCAN_DIR1}/sub/root_only.dat"
: > "$PKEXEC_LOG"

RC1=0
CG_ALLOW_NONROOT_SANDBOX=0 "$CLI" scan path "$SCAN_DIR1" >/dev/null 2>&1 || RC1=$?
assert_eq "0" "$RC1" "scan path con subarchivo 0000 delega limpiamente (rc=0)"
PK_CONTENT="$(cat "$PKEXEC_LOG")"
assert_contains "$PK_CONTENT" "clamguard-ops-pkexec scan-path" "pkexec invoca clamguard-ops-pkexec scan-path"

# ------------------------------------------------------------------------------
# Escenario 2: Fallback sin Polkit usa -readable + aviso [⚠]
# ------------------------------------------------------------------------------
printf '=== Escenario 2: Fallback sin Polkit con -readable ===\n'
: > "$CLAMSCAN_SEEN"
RC2=0
OUT2="$(CG_ALLOW_NONROOT_SANDBOX=0 CG_FORCE_NO_POLKIT=1 "$CLI" scan path "$SCAN_DIR1" 2>&1)" || RC2=$?
assert_eq "0" "$RC2" "scan path sin Polkit sobre carpeta con archivo 0000 termina rc=0"
assert_contains "$OUT2" "Polkit no disponible" "emite aviso claro de rutas omitidas sin Polkit"
SEEN2="$(cat "$CLAMSCAN_SEEN")"
assert_contains "$SEEN2" "legible.txt" "clamscan analiza el archivo legible"
assert_not_contains "$SEEN2" "root_only.dat" "clamscan omite el archivo 0000 vía -readable"

# ------------------------------------------------------------------------------
# Escenario 3: Temporal desaparecido (ENOENT) tras find degrada rc=2 -> 0
# ------------------------------------------------------------------------------
printf '=== Escenario 3: Tolerancia ENOENT en caché efímera XFCE ===\n'
CACHE_DIR="${FAKE_HOME}/.cache/xfce4-live"
mkdir -p "$CACHE_DIR"
printf 'keep\n' > "${CACHE_DIR}/stable.dat"
VANISH_F="${CACHE_DIR}/xfce4-temp.bin"
printf 'ephemeral\n' > "$VANISH_F"

RC3=0
OUT3="$(CG_ALLOW_NONROOT_SANDBOX=0 MOCK_CLAMSCAN_MODE=vanished MOCK_VANISH_FILE="$VANISH_F" "$CLI" scan path "$CACHE_DIR" 2>&1)" || RC3=$?
assert_eq "0" "$RC3" "ENOENT sobre archivo efímero ya inexistente degrada rc=2 -> 0"
assert_file_missing "$VANISH_F" "archivo temporal realmente desapareció antes de clamscan"
assert_contains "$OUT3" "limpio" "reporta escaneo limpio tras omitir temporal desaparecido"

# ------------------------------------------------------------------------------
# Escenario 4: Error real rc=2 nunca mudo (propaga diagnóstico en stderr)
# ------------------------------------------------------------------------------
printf '=== Escenario 4: Error real rc=2 con diagnóstico explícito en stderr ===\n'
ERR_DIR="${FAKE_HOME}/carpeta_err"
mkdir -p "$ERR_DIR"
printf 'data\n' > "${ERR_DIR}/doc.txt"

ERR4_FILE="${SANDBOX}/err4.stderr"
RC4=0
CG_ALLOW_NONROOT_SANDBOX=0 MOCK_CLAMSCAN_MODE=real_err "$CLI" scan path "$ERR_DIR" >/dev/null 2>"$ERR4_FILE" || RC4=$?
ERR4="$(cat "$ERR4_FILE")"
assert_eq "2" "$RC4" "error real del motor conserva código de salida 2"
assert_contains "$ERR4" "Malformed database" "stderr propaga el detalle exacto del error del motor"

# ------------------------------------------------------------------------------
# Escenario 5: Zero-Trust quarantine-caller-uid en clamguard-ops-pkexec
# ------------------------------------------------------------------------------
printf '=== Escenario 5: Zero-Trust quarantine-caller-uid (propio vs ajeno vs SO) ===\n'
# Helper Base64URL inline
b64url() {
  printf '%s' "$1" | base64 -w0 | tr '+/' '-_' | tr -d '='
}

# 5a: Archivo propio en /home/alberto -> debe aislarse en cuarentena
OWN_MAL="${FAKE_HOME}/evil_own.bin"
printf '%s\n' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' > "$OWN_MAL"
RC5A=0
CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1000 CG_SANDBOX_FILE_OWNER_UID=1000 MOCK_CLAMSCAN_MODE=found_all \
  "$OPS_PK" scan-path "$(b64url "$OWN_MAL")" >/dev/null 2>&1 || RC5A=$?
assert_eq "1" "$RC5A" "5a: ops-pkexec scan-path sobre amenaza propia retorna rc=1"
assert_file_missing "$OWN_MAL" "5a: archivo propio fue aislado en cuarentena"
MANIFEST_TXT="$(cat "${SANDBOX}/var/quarantine/clamguard/manifest.tsv" 2>/dev/null || true)"
assert_contains "$MANIFEST_TXT" "quarantined" "5a: manifest.tsv registra fila quarantined"

# 5b: Archivo de otro usuario / root en /home/otro -> NO se mueve, alert_only
OTHER_MAL="${SANDBOX}/home/otro/root_file.bin"
printf 'malware_other_uid\n' > "$OTHER_MAL"
RC5B=0
CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1000 CG_SANDBOX_FILE_OWNER_UID=0 MOCK_CLAMSCAN_MODE=found_all \
  "$OPS_PK" scan-path "$(b64url "$OTHER_MAL")" >/dev/null 2>&1 || RC5B=$?
assert_eq "1" "$RC5B" "5b: ops-pkexec scan-path sobre archivo de UID=0 retorna rc=1"
assert_file_exists "$OTHER_MAL" "5b: archivo de otro UID permanece intacto sin mover (Zero-Trust)"
THREATS_TXT="$(cat "${SANDBOX}/var/lib/clamguard/threats.tsv" 2>/dev/null || true)"
assert_contains "$THREATS_TXT" "alert_only" "5b: threats.tsv registra alert_only para UID ajeno"

# 5c: Archivo en ruta crítica del SO (/usr/bin) -> NO se mueve, os_safe_alert
OS_MAL="${SANDBOX}/usr/bin/suspect_bin"
printf 'malware_os_path\n' > "$OS_MAL"
RC5C=0
CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1000 CG_SANDBOX_FILE_OWNER_UID=0 MOCK_CLAMSCAN_MODE=found_all \
  "$OPS_PK" scan-path "$(b64url "$OS_MAL")" >/dev/null 2>&1 || RC5C=$?
assert_eq "1" "$RC5C" "5c: ops-pkexec scan-path sobre /usr/bin retorna rc=1"
assert_file_exists "$OS_MAL" "5c: binario en /usr/bin permanece intacto (OS-Safe)"
THREATS_TXT="$(cat "${SANDBOX}/var/lib/clamguard/threats.tsv" 2>/dev/null || true)"
assert_contains "$THREATS_TXT" "os_safe_alert" "5c: threats.tsv registra os_safe_alert para ruta SO"

# ------------------------------------------------------------------------------
# Escenario 6: BUILD_INFO release-1.0.0 sin truncar y etiqueta UX RAM local
# ------------------------------------------------------------------------------
printf '=== Escenario 6: release-1.0.0 sin truncar y fase UX RAM local ===\n'
cat > "${SANDBOX}/usr/local/share/clamguard/BUILD_INFO" <<'EOF'
CG_BUILD_VERSION="1.0.0"
CG_BUILD_COMMIT="release-1.0.0"
CG_BUILD_DATE_ISO="2027-01-01T09:00:00Z"
EOF

# 6a: Helper Bash cg_format_short_commit y clamguard about
# shellcheck source=lib/core.sh
source "${REPO_ROOT}/lib/core.sh"
assert_eq "release-1.0.0" "$(cg_format_short_commit "release-1.0.0")" "cg_format_short_commit preserva release-1.0.0 íntegro"
assert_eq "0123456789ab" "$(cg_format_short_commit "0123456789abcdef0123456789abcdef01234567")" "cg_format_short_commit trunca SHA-1 de 40 hex a 12"

ABOUT_OUT="$("$CLI" about 2>&1)"
assert_contains "$ABOUT_OUT" "release-1.0.0" "clamguard about muestra release-1.0.0 completo"
assert_not_contains "$ABOUT_OUT" "release-1.0.)" "clamguard about no corta el último dígito"

# 6b: Helper Python en desktop/clamguard-tray
PY_CHECK="$(python3 - "$TRAY" "$SANDBOX" <<'PY'
import importlib.util, importlib.machinery, sys
from pathlib import Path

tray_path, sandbox = sys.argv[1], sys.argv[2]
loader = importlib.machinery.SourceFileLoader("clamguard_tray_mod", tray_path)
spec = importlib.util.spec_from_loader("clamguard_tray_mod", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

paths = mod.GuardPaths()
ver, com = mod.read_build_metadata(paths)
sha_short = mod.format_short_commit("abcdef1234567890abcdef1234567890abcdef12")
print(f"{ver}|{com}|{sha_short}")
PY
)"
assert_eq "1.0.0|release-1.0.0|abcdef123456" "$PY_CHECK" "desktop/clamguard-tray preserva release-1.0.0 y trunca SHA hex a 12"

# 6c: Fase UX 'Cargando firmas en RAM (local, sin red)…' visible en job vivo
PHASE_DIR="${FAKE_HOME}/carpeta_phase"
mkdir -p "$PHASE_DIR"
printf 'phase_test\n' > "${PHASE_DIR}/sample.txt"

rm -f "${FAKE_HOME}/.cache/clamguard/jobs/"*.state 2>/dev/null || true
CG_ALLOW_NONROOT_SANDBOX=0 CG_SCAN_PROGRESS_POLL_SEC=0.05 MOCK_CLAMSCAN_MODE=clean MOCK_CLAMSCAN_SLEEP=2.5 \
  "$CLI" scan path "$PHASE_DIR" >/dev/null 2>&1 &
BG_PID=$!

OBSERVED_PHASE=""
for _ in $(seq 1 120); do
  for jf in "${FAKE_HOME}/.cache/clamguard/jobs/"J-*.state; do
    [[ -f "$jf" ]] || continue
    p="$(awk -F= '$1=="CG_JOB_PHASE_LABEL"{gsub(/"/,"",$2); print $2; exit}' "$jf" 2>/dev/null || true)"
    if [[ "$p" == *"Cargando firmas en RAM"* ]]; then
      OBSERVED_PHASE="$p"
      break 2
    fi
  done
  sleep 0.05
done
wait "$BG_PID" || true
assert_eq "Cargando firmas en RAM (local, sin red)…" "$OBSERVED_PHASE" "job vivo publica fase clara 'Cargando firmas en RAM (local, sin red)…'"

printf '\n=== Resumen HotFix 23: %d PASS, %d FAIL ===\n' "$PASS_COUNT" "$FAIL_COUNT"
(( FAIL_COUNT == 0 ))
