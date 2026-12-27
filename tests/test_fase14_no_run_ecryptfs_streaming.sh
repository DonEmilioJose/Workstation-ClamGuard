#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase14_no_run_ecryptfs_streaming.sh
# Validación Fase 14 (ADR-012):
#   1. Cero uso de /run (/var/tmp/clamguard + ~/.cache) + saneamiento en install
#   2. Poda real find -prune de /home/.ecryptfs, */.Private y directorios excluidos
#   3. Protección de last_incremental.ts ante HOME eCryptfs desmontado vs montado
#   4. Ventana de 24h (-mtime -1) en primer scan incremental sin last_incremental.ts
#   5. Streaming sin líneas ': OK' en disco (solo FOUND + contador compacto)
#   6. Fallo Temprano limpio (rc=28) ante ENOSPC simulado sin .act.* huérfanos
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

SANDBOX="$(mktemp -d /tmp/cg-test-fase14.XXXXXX)"
trap 'rm -rf "$SANDBOX"' EXIT

export CG_ROOT_PREFIX="${SANDBOX}/root"
export CG_ALLOW_NONROOT_SANDBOX=1
export HOME="${CG_ROOT_PREFIX}/home/alice"
export CG_SANDBOX_USER_HOME="${CG_ROOT_PREFIX}/home/alice"
export NO_COLOR=1

MOCK_BIN="${SANDBOX}/mock_bin"
SCANNED_LOG="${SANDBOX}/scanned_files.log"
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
  "${CG_ROOT_PREFIX}/home/alice/Documentos" \
  "${CG_ROOT_PREFIX}/home/alice/proj/node_modules/pkg" \
  "${CG_ROOT_PREFIX}/home/alice/.Private" \
  "${CG_ROOT_PREFIX}/home/.ecryptfs/alice/.Private" \
  "${CG_ROOT_PREFIX}/tmp"

printf 'MemTotal:       8192000 kB\n' > "${CG_ROOT_PREFIX}/proc/meminfo"
: > "${CG_ROOT_PREFIX}/proc/mounts"
cp "${REPO_ROOT}/etc/config.conf" "${CG_ROOT_PREFIX}/etc/clamguard/config.conf"
printf 'LocalSocket /run/clamav/clamd.ctl\n' > "${CG_ROOT_PREFIX}/etc/clamav/clamd.conf"
printf 'fresh-db\n' > "${CG_ROOT_PREFIX}/var/lib/clamav/daily.cld"

# Crear directorio legado /run/clamguard/.tmp para probar saneamiento de install
mkdir -p "${CG_ROOT_PREFIX}/run/clamguard/.tmp"
printf 'legacy-giant-filelist\n' > "${CG_ROOT_PREFIX}/run/clamguard/.tmp/fl.legacy"

cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  is-active) echo "inactive"; exit 3 ;;
  *) exit 0 ;;
esac
EOF
chmod +x "${MOCK_BIN}/systemctl"

for cmd in apt-get systemd-run udevadm notify-send gtk-update-icon-cache freshclam; do
  printf '#!/usr/bin/env bash\nexit 0\n' > "${MOCK_BIN}/${cmd}"
  chmod +x "${MOCK_BIN}/${cmd}"
done
printf '#!/usr/bin/env bash\necho "install ok installed"\nexit 0\n' > "${MOCK_BIN}/dpkg-query"
chmod +x "${MOCK_BIN}/dpkg-query"

cat > "${MOCK_BIN}/clamscan" <<EOF
#!/usr/bin/env bash
fl=""
for a in "\$@"; do
  case "\$a" in
    --file-list=*) fl="\${a#--file-list=}" ;;
  esac
done
inf=0
if [[ -n "\$fl" && -r "\$fl" ]]; then
  while IFS= read -r f || [[ -n "\$f" ]]; do
    [[ -n "\$f" ]] || continue
    printf '%s\n' "\$f" >> "${SCANNED_LOG}"
    if grep -q 'EICAR_TRIGGER' "\$f" 2>/dev/null; then
      printf '%s: Test.Eicar FOUND\n' "\$f"
      inf=1
    else
      printf '%s: OK\n' "\$f"
    fi
  done < "\$fl"
fi
exit "\$inf"
EOF
chmod +x "${MOCK_BIN}/clamscan"

export PATH="${MOCK_BIN}:${PATH}"
CLI="${REPO_ROOT}/bin/clamguard"

# ------------------------------------------------------------------------------
# [1/5] Cero uso de /run + saneamiento automático en install + tmpfiles.d
# ------------------------------------------------------------------------------
printf '=== [1/5] Cero uso de /run y saneamiento en install ===\n'

"$CLI" install --profile ligero --role dev --yes >/dev/null 2>&1

assert_eq "no" "$( [[ -e "${CG_ROOT_PREFIX}/run/clamguard" ]] && echo yes || echo no )" "install elimina directorio legado /run/clamguard"
assert_eq "yes" "$( [[ -d "${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs" ]] && echo yes || echo no )" "install inicializa /var/tmp/clamguard/jobs en disco"
assert_eq "yes" "$( [[ -d "${CG_ROOT_PREFIX}/var/tmp/clamguard/.tmp" ]] && echo yes || echo no )" "install inicializa /var/tmp/clamguard/.tmp en disco"
TMPFILES_TXT="$(cat "${CG_ROOT_PREFIX}/etc/tmpfiles.d/clamguard.conf")"
assert_contains "$TMPFILES_TXT" "D! /var/tmp/clamguard 0755 root root -" "tmpfiles.d declara D! /var/tmp/clamguard para limpiar al arranque"
assert_contains "$TMPFILES_TXT" "R! /run/clamguard" "tmpfiles.d declara R! /run/clamguard"

"$CLI" signatures update >/dev/null 2>&1
assert_eq "no" "$( [[ -e "${CG_ROOT_PREFIX}/run/clamguard" ]] && echo yes || echo no )" "signatures update nunca recrea /run/clamguard"

# ------------------------------------------------------------------------------
# [2/5] Poda real find -prune (eCryptfs + node_modules) y protección eCryptfs desmontado
# ------------------------------------------------------------------------------
printf '\n=== [2/5] Poda eCryptfs/-prune y protección de last_incremental.ts desmontado ===\n'

RECENT_CLEAN="${CG_ROOT_PREFIX}/home/alice/Documentos/reciente.txt"
OLD_FILE="${CG_ROOT_PREFIX}/home/alice/Documentos/viejo_5dias.txt"
ECRYPT_RAW="${CG_ROOT_PREFIX}/home/.ecryptfs/alice/.Private/ECRYPTFS_FNEK_ENCRYPTED.FW123"
PRIV_RAW="${CG_ROOT_PREFIX}/home/alice/.Private/ECRYPTFS_FNEK_ENCRYPTED.FW456"
NM_FILE="${CG_ROOT_PREFIX}/home/alice/proj/node_modules/pkg/index.js"

printf 'limpio reciente\n' > "$RECENT_CLEAN"
printf 'archivo antiguo\n' > "$OLD_FILE"
touch -d '5 days ago' "$OLD_FILE"
printf 'EICAR_TRIGGER ciphertext\n' > "$ECRYPT_RAW"
printf 'EICAR_TRIGGER private\n' > "$PRIV_RAW"
printf 'EICAR_TRIGGER node_modules\n' > "$NM_FILE"

# 2a. Con proc/mounts vacío (alice eCryptfs DESMONTADO): incremental NO debe crear last_incremental.ts
: > "$SCANNED_LOG"
INC_OUT="$("$CLI" scan incremental --force-battery 2>&1)"
SCANNED="$(cat "$SCANNED_LOG")"

assert_contains "$SCANNED" "$RECENT_CLEAN" "primer incremental analiza archivo reciente (<24h)"
assert_not_contains "$SCANNED" "$OLD_FILE" "primer incremental sin last_incremental.ts acota a -mtime -1 (omite archivo de 5 días)"
assert_not_contains "$SCANNED" "$ECRYPT_RAW" "find -prune poda de raíz /home/.ecryptfs"
assert_not_contains "$SCANNED" "$PRIV_RAW" "find -prune poda de raíz */.Private"
assert_not_contains "$SCANNED" "$NM_FILE" "find -prune poda de raíz */node_modules"
assert_eq "no" "$( [[ -f "${CG_ROOT_PREFIX}/var/lib/clamguard/last_incremental.ts" ]] && echo yes || echo no )" "eCryptfs desmontado preserva (no crea/avanza) last_incremental.ts"
assert_contains "$INC_OUT" "eCryptfs desmontado" "scan incremental avisa cuando hay HOME eCryptfs desmontado"

# 2b. Ahora simular /home/alice montado como ecryptfs en proc/mounts -> sí avanza last_incremental.ts
printf '/home/alice/.Private /home/alice ecryptfs rw,relatime 0 0\n' > "${CG_ROOT_PREFIX}/proc/mounts"
"$CLI" scan incremental --force-battery >/dev/null 2>&1
assert_eq "yes" "$( [[ -f "${CG_ROOT_PREFIX}/var/lib/clamguard/last_incremental.ts" ]] && echo yes || echo no )" "con eCryptfs montado sí actualiza last_incremental.ts"

# ------------------------------------------------------------------------------
# [3/5] Streaming sin ': OK' en disco y aislamiento de amenazas FOUND
# ------------------------------------------------------------------------------
printf '\n=== [3/5] Streaming sin líneas : OK en disco y aislamiento FOUND ===\n'

STREAM_DIR="${CG_ROOT_PREFIX}/home/alice/stream_test"
mkdir -p "$STREAM_DIR"
for i in $(seq 1 15); do
  printf 'contenido limpio %d\n' "$i" > "${STREAM_DIR}/clean_${i}.txt"
done
INF_FILE="${STREAM_DIR}/virus_stream.txt"
printf 'EICAR_TRIGGER\n' > "$INF_FILE"

set +e
"$CLI" scan path "$STREAM_DIR" >/dev/null 2>&1
RC_STREAM=$?
set -e
assert_eq "1" "$RC_STREAM" "scan path con streaming preserva exit code 1 de clamscan ante amenaza"
assert_eq "no" "$( [[ -f "$INF_FILE" ]] && echo yes || echo no )" "amenaza FOUND capturada en streaming y aislada en cuarentena"

TODAY_LOG="${CG_ROOT_PREFIX}/var/log/clamav/path-$(date -u '+%Y-%m-%d').log"
LOG_TXT="$(cat "$TODAY_LOG" 2>/dev/null || true)"
assert_not_contains "$LOG_TXT" ": OK" "log de escaneo NO acumula líneas ': OK' en disco"
assert_contains "$LOG_TXT" "Test.Eicar FOUND" "log de escaneo sí conserva líneas FOUND"
assert_eq "no" "$( [[ -e "${CG_ROOT_PREFIX}/run/clamguard" ]] && echo yes || echo no )" "scan path tampoco toca /run/clamguard"

# ------------------------------------------------------------------------------
# [4/5] Fallo Temprano limpio ante ENOSPC simulado sin .act.* huérfanos
# ------------------------------------------------------------------------------
printf '\n=== [4/5] Fallo Temprano limpio (rc=28) sin .act.* huérfanos ===\n'

set +e
ENOSPC_OUT="$(CG_SIMULATE_ENOSPC_DIR="${CG_ROOT_PREFIX}/var/tmp/clamguard" bash -c '
  source "'"${REPO_ROOT}/lib/activity.sh"'"
  _cg_activity_write_atomic "'"${CG_ROOT_PREFIX}/var/tmp/clamguard/activity.state"'" 0644 "CG_ACT_STATE=\"scanning\""
' 2>&1)"
RC_ENOSPC=$?
set -e

assert_eq "28" "$RC_ENOSPC" "_cg_activity_write_atomic retorna 28 (ENOSPC) en Fallo Temprano"
assert_contains "$ENOSPC_OUT" "Fallo temprano" "mensaje explícito de Fallo temprano ante error de escritura"
ORPHAN_ACT="$(find "${CG_ROOT_PREFIX}/var/tmp/clamguard" -name '.act.*' 2>/dev/null | wc -l | tr -d ' ')"
assert_eq "0" "$ORPHAN_ACT" "cero archivos .act.* de 0 bytes huérfanos tras Fallo Temprano"

set +e
MK_OUT="$(CG_SIMULATE_ENOSPC_DIR="${CG_ROOT_PREFIX}/var/tmp/clamguard" bash -c '
  source "'"${REPO_ROOT}/lib/core.sh"'"
  cg_mktemp_work "probe" pvar
' 2>&1)"
RC_MK=$?
set -e
assert_eq "28" "$RC_MK" "cg_mktemp_work retorna 28 en sonda ENOSPC"
assert_contains "$MK_OUT" "Fallo temprano" "cg_mktemp_work reporta Fallo temprano limpio"
ORPHAN_PROBE="$(find "${CG_ROOT_PREFIX}/var/tmp/clamguard/.tmp" -name 'probe.*' 2>/dev/null | wc -l | tr -d ' ')"
assert_eq "0" "$ORPHAN_PROBE" "cero temporales probe.* huérfanos tras Fallo Temprano"

# ------------------------------------------------------------------------------
# [5/5] Verificación de clamd.conf gestionado y tray --self-check
# ------------------------------------------------------------------------------
printf '\n=== [5/5] clamd.conf excluye /var/tmp/clamguard y eCryptfs + tray ===\n'

CLAMD_TXT="$(cat "${CG_ROOT_PREFIX}/etc/clamav/clamd.conf")"
assert_contains "$CLAMD_TXT" "OnAccessExcludePath /var/tmp/clamguard" "clamd.conf excluye /var/tmp/clamguard"
assert_contains "$CLAMD_TXT" "OnAccessExcludePath /home/.ecryptfs" "clamd.conf excluye /home/.ecryptfs"
assert_contains "$CLAMD_TXT" 'ExcludePath /\.Private(/|$)' "clamd.conf excluye /.Private"

# Limpiar hold visual de jobs completados para validar el estado real del escudo
rm -f "${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs/"*.state "${HOME}/.cache/clamguard/jobs/"*.state 2>/dev/null || true
TRAY_DUMP="$("$CLI" tray --dump-state)"
assert_contains "$TRAY_DUMP" '"shield_state": "threat"' "tray --dump-state opera leyendo /var/tmp/clamguard y refleja la amenaza aislada"

printf '\n============================================================\n'
printf 'Resultado Fase 14: %d PASS | %d FAIL\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '============================================================\n'
(( FAIL_COUNT == 0 ))
