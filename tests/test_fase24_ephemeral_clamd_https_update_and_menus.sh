#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase24_ephemeral_clamd_https_update_and_menus.sh
# Validación Integral Fase 24 (ADR-022) — 100% Sandbox (cero sudo real):
#   Bloque 1: Worker clamd efímero en RAM (arranque >=1843 MiB, fallback <1843,
#             reutilización 0s, purga TTL 10m / <512 MiB / --on-sleep + parada
#             del timer 60s, protección perfil realtime)
#   Bloque 2: clamguard release-pack + Update HTTPS firmado sin 'git' en PATH
#             (verificación ssh-keygen -Y verify, rechazo rc=65 por tamper/tar
#             traversal, preservación de BUILD_INFO estampado)
#   Bloque 3: 5 Menús Contextuales (Nemo, Thunar uca.xml preservando usuario,
#             Caja, Nautilus, Dolphin) + retiro de clamtk en APT + divert
#             reversible de entradas de clamtk en install/uninstall
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"
OPS_PK="${REPO_ROOT}/bin/clamguard-ops-pkexec"

SANDBOX="$(mktemp -d /tmp/cg_fase24_test.XXXXXX)"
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
  if [[ -e "$p" || -L "$p" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (no existe %s)\n' "$msg" "$p" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_file_missing() {
  local p="$1" msg="$2"
  if [[ ! -e "$p" && ! -L "$p" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (aún existe %s)\n' "$msg" "$p" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

# ==============================================================================
# BLOQUE 1: Worker clamd Efímero en RAM (MT-24.1)
# ==============================================================================
printf '=== Bloque 1: Worker clamd Efímero en RAM (Perfil Ligero) ===\n'

SB1="${SANDBOX}/sb1"
MOCK1="${SANDBOX}/mock1"
SVC_STATE_DIR="${SANDBOX}/svc1"
mkdir -p \
  "$MOCK1" "$SVC_STATE_DIR" \
  "${SB1}/proc" "${SB1}/sys/class/power_supply" \
  "${SB1}/etc/clamguard/roles" \
  "${SB1}/var/lib/clamguard" "${SB1}/var/tmp/clamguard/jobs" "${SB1}/var/log/clamav" \
  "${SB1}/home/alice"

cp "${REPO_ROOT}/etc/config.conf" "${SB1}/etc/clamguard/config.conf"
cp "${REPO_ROOT}/etc/roles/"*.conf "${SB1}/etc/clamguard/roles/"
printf 'hola mundo\n' > "${SB1}/home/alice/doc.txt"

SYSCTL1_LOG="${SANDBOX}/sysctl1.log"
CLAMDSCAN1_LOG="${SANDBOX}/clamdscan1.log"
CLAMSCAN1_LOG="${SANDBOX}/clamscan1.log"
: > "$SYSCTL1_LOG"
: > "$CLAMDSCAN1_LOG"
: > "$CLAMSCAN1_LOG"

cat > "${MOCK1}/systemctl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${SYSCTL1_LOG}"
cmd="\${1:-}"
shift || true
case "\$cmd" in
  start)
    for u in "\$@"; do
      touch "${SVC_STATE_DIR}/\${u}.active"
    done
    exit 0
    ;;
  stop|disable)
    for u in "\$@"; do
      [[ "\$u" == --* ]] && continue
      rm -f "${SVC_STATE_DIR}/\${u}.active"
    done
    exit 0
    ;;
  is-active)
    u="\${1:-}"
    if [[ -f "${SVC_STATE_DIR}/\${u}.active" ]]; then
      echo "active"
      exit 0
    fi
    echo "inactive"
    exit 3
    ;;
esac
exit 0
EOF
chmod +x "${MOCK1}/systemctl"

cat > "${MOCK1}/clamdscan" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${CLAMDSCAN1_LOG}"
if [[ "\${1:-}" == "--ping" ]]; then
  [[ -f "${SVC_STATE_DIR}/clamav-daemon.active" ]] && { echo "PONG"; exit 0; }
  exit 2
fi
fl=""
for a in "\$@"; do
  case "\$a" in
    --file-list=*) fl="\${a#--file-list=}" ;;
  esac
done
if [[ -n "\$fl" && -r "\$fl" ]]; then
  while IFS= read -r f; do
    [[ -n "\$f" ]] && printf '%s: OK\n' "\$f"
  done < "\$fl"
fi
exit 0
EOF
chmod +x "${MOCK1}/clamdscan"

cat > "${MOCK1}/clamscan" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${CLAMSCAN1_LOG}"
fl=""
for a in "\$@"; do
  case "\$a" in
    --file-list=*) fl="\${a#--file-list=}" ;;
  esac
done
if [[ -n "\$fl" && -r "\$fl" ]]; then
  while IFS= read -r f; do
    [[ -n "\$f" ]] && printf '%s: OK\n' "\$f"
  done < "\$fl"
fi
exit 0
EOF
chmod +x "${MOCK1}/clamscan"

cat > "${MOCK1}/notify-send" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${MOCK1}/notify-send"

# 1A: MemAvailable < 1843 MiB (1024 MiB) -> NO arranca clamd, cae a clamscan
printf 'MemTotal:       4096000 kB\nMemAvailable:   1048576 kB\n' > "${SB1}/proc/meminfo"
PATH="${MOCK1}:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 HOME="${SB1}/home/alice" \
  "$CLI" scan path "${SB1}/home/alice/doc.txt" >/dev/null 2>&1
assert_eq "1" "$(wc -l < "$CLAMSCAN1_LOG" | tr -d ' ')" "1A: con MemAvailable < 1843 MiB usa clamscan puntual"
assert_file_missing "${SVC_STATE_DIR}/clamav-daemon.active" "1A: clamav-daemon permanece apagado con poca RAM"

# 1B: MemAvailable >= 1843 MiB (4096 MiB) -> levanta clamd + timer 60s y usa clamdscan
printf 'MemTotal:       8192000 kB\nMemAvailable:   4194304 kB\n' > "${SB1}/proc/meminfo"
: > "$SYSCTL1_LOG"
: > "$CLAMDSCAN1_LOG"
PATH="${MOCK1}:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 HOME="${SB1}/home/alice" \
  "$CLI" scan path "${SB1}/home/alice/doc.txt" >/dev/null 2>&1
assert_file_exists "${SVC_STATE_DIR}/clamav-daemon.active" "1B: con MemAvailable >= 1843 MiB levanta clamav-daemon efímero"
assert_file_exists "${SVC_STATE_DIR}/clamguard-ephemeral-clamd.timer.active" "1B: arranca timer watchdog 60s"
assert_contains "$(cat "$CLAMDSCAN1_LOG")" "--fdpass" "1B: escanea usando clamdscan --fdpass"

# 1C: 2.º escaneo consecutivo reutiliza clamd caliente sin volver a llamar systemctl start
: > "$SYSCTL1_LOG"
PATH="${MOCK1}:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 HOME="${SB1}/home/alice" \
  "$CLI" scan path "${SB1}/home/alice/doc.txt" >/dev/null 2>&1
assert_not_contains "$(cat "$SYSCTL1_LOG")" "start clamav-daemon" "1C: 2.º escaneo reutiliza clamd caliente (0 s arranque)"

# 1D: status --json reporta ephemeral_clamd.active=true
ST_JSON="$(PATH="${MOCK1}:${PATH}" CG_ROOT_PREFIX="$SB1" HOME="${SB1}/home/alice" "$CLI" status --json)"
assert_contains "$ST_JSON" '"ephemeral_clamd":' "1D: status --json expone bloque ephemeral_clamd"
assert_contains "$ST_JSON" '"active": true' "1D: ephemeral_clamd reporta active=true mientras está caliente"

# 1E: Watchdog por presión de memoria (< 512 MiB) detiene clamd Y el propio timer 60s
printf 'MemTotal:       8192000 kB\nMemAvailable:   300000 kB\n' > "${SB1}/proc/meminfo"
PATH="${MOCK1}:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 HOME="${SB1}/home/alice" \
  "$CLI" ephemeral-clamd watchdog >/dev/null 2>&1
assert_file_missing "${SVC_STATE_DIR}/clamav-daemon.active" "1E: watchdog < 512 MiB detiene clamav-daemon (0 MB RAM)"
assert_file_missing "${SVC_STATE_DIR}/clamguard-ephemeral-clamd.timer.active" "1E: watchdog auto-detiene timer 60s (0 wakeups)"

# 1F: Watchdog por TTL expirado (> 10 min) y --on-sleep
printf 'MemTotal:       8192000 kB\nMemAvailable:   4194304 kB\n' > "${SB1}/proc/meminfo"
PATH="${MOCK1}:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 HOME="${SB1}/home/alice" \
  "$CLI" ephemeral-clamd ensure >/dev/null 2>&1
assert_file_exists "${SVC_STATE_DIR}/clamav-daemon.active" "1F: ensure reactiva clamd efímero"
# Simular última actividad hace 700 s (> 600 s)
OLD_EP=$(( $(date -u '+%s') - 700 ))
sed -i "s/^CG_EPH_LAST_USED_EPOCH=.*/CG_EPH_LAST_USED_EPOCH=\"${OLD_EP}\"/" "${SB1}/var/tmp/clamguard/ephemeral-clamd.state"
PATH="${MOCK1}:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 HOME="${SB1}/home/alice" \
  "$CLI" ephemeral-clamd watchdog >/dev/null 2>&1
assert_file_missing "${SVC_STATE_DIR}/clamav-daemon.active" "1F: watchdog TTL 10m detiene clamav-daemon"

# --on-sleep
PATH="${MOCK1}:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 HOME="${SB1}/home/alice" \
  "$CLI" ephemeral-clamd ensure >/dev/null 2>&1
PATH="${MOCK1}:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 HOME="${SB1}/home/alice" \
  "$CLI" ephemeral-clamd watchdog --on-sleep >/dev/null 2>&1
assert_file_missing "${SVC_STATE_DIR}/clamav-daemon.active" "1F: --on-sleep libera RAM inmediatamente antes de suspender"

# 1G: Invariante de seguridad: en perfil realtime el watchdog JAMÁS detiene clamav-daemon
touch "${SVC_STATE_DIR}/clamav-daemon.active"
sed -i 's/^CG_ACTIVE_PROFILE=.*/CG_ACTIVE_PROFILE="realtime"/' "${SB1}/etc/clamguard/config.conf"
PATH="${MOCK1}:${PATH}" CG_ROOT_PREFIX="$SB1" CG_ALLOW_NONROOT_SANDBOX=1 HOME="${SB1}/home/alice" \
  "$CLI" ephemeral-clamd watchdog --on-sleep >/dev/null 2>&1
assert_file_exists "${SVC_STATE_DIR}/clamav-daemon.active" "1G: perfil realtime protege clamav-daemon frente al watchdog"

# ==============================================================================
# BLOQUE 2: release-pack + Update HTTPS Firmado SIN 'git' en PATH (MT-24.2 / MT-24.3)
# ==============================================================================
printf '\n=== Bloque 2: release-pack y Update HTTPS Firmado SIN git ===\n'

KEY_DIR="${SANDBOX}/ssh_keys"
REL_DIR="${SANDBOX}/releases"
SB2="${SANDBOX}/sb2"
NOGIT_BIN="${SANDBOX}/nogit_bin"
mkdir -p "$KEY_DIR" "$REL_DIR" "$NOGIT_BIN" \
  "${SB2}/proc" "${SB2}/sys/class/power_supply" \
  "${SB2}/etc/clamguard/roles" "${SB2}/usr/local/share/clamguard" \
  "${SB2}/var/lib/clamguard" "${SB2}/var/tmp/clamguard/jobs" "${SB2}/var/log/clamav" \
  "${SB2}/home/user"

ssh-keygen -q -t ed25519 -N "" -C "release-test@clamguard" -f "${KEY_DIR}/rel_ed25519"
PUB_KEY_CONTENT="$(awk '{print $1 " " $2}' "${KEY_DIR}/rel_ed25519.pub")"
printf 'release-test@clamguard %s\n' "$PUB_KEY_CONTENT" > "${SB2}/etc/clamguard/allowed_signers"
chmod 0644 "${SB2}/etc/clamguard/allowed_signers"

# Empaquetar release firmado con clamguard release-pack
PACK_RC=0
"$CLI" release-pack --version "1.1.0" --tag "v1.1.0" --out-dir "$REL_DIR" --sign-key "${KEY_DIR}/rel_ed25519" >/dev/null 2>&1 || PACK_RC=$?
assert_eq "0" "$PACK_RC" "2A: clamguard release-pack genera artefactos firmados (rc=0)"
assert_file_exists "${REL_DIR}/workstation-clamguard.tar.gz" "2A: genera workstation-clamguard.tar.gz"
assert_file_exists "${REL_DIR}/RELEASE_INFO" "2A: genera RELEASE_INFO"
assert_file_exists "${REL_DIR}/SHA256SUMS" "2A: genera SHA256SUMS"
assert_file_exists "${REL_DIR}/SHA256SUMS.sshsig" "2A: genera SHA256SUMS.sshsig"

TAR_LIST="$(tar -tzf "${REL_DIR}/workstation-clamguard.tar.gz")"
assert_not_contains "$TAR_LIST" ".dev_cache" "2A: tarball excluye estrictamente .dev_cache"
assert_not_contains "$TAR_LIST" ".agents" "2A: tarball excluye estrictamente .agents"
assert_not_contains "$TAR_LIST" ".git/" "2A: tarball excluye estrictamente .git"
assert_contains "$TAR_LIST" "Workstation-ClamGuard/BUILD_INFO" "2A: tarball incluye BUILD_INFO pre-estampado"

# Construir PATH limpio SIN el binario 'git' (simulando equipo de usuario final)
for tool in bash sh awk sed grep find sort cut tr head tail cat cp mv rm mkdir rmdir chmod chown stat mktemp date wc base64 sha256sum tar gzip gunzip flock timeout id ssh-keygen env dirname basename uname touch ln od seq readlink realpath; do
  tp="$(command -v "$tool" 2>/dev/null || true)"
  [[ -n "$tp" ]] && ln -sf "$tp" "${NOGIT_BIN}/${tool}"
done
cat > "${NOGIT_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
[[ "${1:-}" == "is-active" ]] && { echo "inactive"; exit 3; }
exit 0
EOF
cat > "${NOGIT_BIN}/apt-get" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${NOGIT_BIN}/dpkg-query" <<'EOF'
#!/usr/bin/env bash
echo "install ok installed"
exit 0
EOF
cat > "${NOGIT_BIN}/udevadm" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${NOGIT_BIN}/notify-send" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${NOGIT_BIN}/pkexec" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${NOGIT_BIN}/systemctl" "${NOGIT_BIN}/apt-get" "${NOGIT_BIN}/dpkg-query" "${NOGIT_BIN}/udevadm" "${NOGIT_BIN}/notify-send" "${NOGIT_BIN}/pkexec"

assert_eq "no" "$(PATH="$NOGIT_BIN" command -v git >/dev/null 2>&1 && echo yes || echo no)" "2B: entorno de usuario confirmado SIN binario git en PATH"

printf 'MemTotal:       8192000 kB\nMemAvailable:   4194304 kB\n' > "${SB2}/proc/meminfo"
cp "${REPO_ROOT}/etc/config.conf" "${SB2}/etc/clamguard/config.conf"
cp "${REPO_ROOT}/etc/roles/"*.conf "${SB2}/etc/clamguard/roles/"
cat > "${SB2}/usr/local/share/clamguard/BUILD_INFO" <<'EOF'
CG_BUILD_VERSION="1.0.0"
CG_BUILD_COMMIT="0000000000000000000000000000000000000000"
CG_BUILD_DATE_ISO="2026-12-31T00:00:00Z"
EOF

# 2B: update --check --json SIN git detecta actualización desde RELEASE_INFO
CHK2_JSON="$(PATH="$NOGIT_BIN" CG_ROOT_PREFIX="$SB2" CG_RELEASE_BASE_URL="file://${REL_DIR}" HOME="${SB2}/home/user" "$CLI" update --check --json)"
assert_contains "$CHK2_JSON" '"ok": true' "2B: update --check sin git responde ok=true"
assert_contains "$CHK2_JSON" '"update_available": true' "2B: detecta actualización disponible desde RELEASE_INFO"

# 2C: Tampering en .tar.gz es rechazado con rc=65 (fail-closed)
REL_TAMPER="${SANDBOX}/releases_tamper"
cp -a "$REL_DIR" "$REL_TAMPER"
printf 'corrupt_bytes' >> "${REL_TAMPER}/workstation-clamguard.tar.gz"
RC_TAMP=0
PATH="$NOGIT_BIN" CG_ROOT_PREFIX="$SB2" CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1000 CG_RELEASE_BASE_URL="file://${REL_TAMPER}" HOME="${SB2}/home/user" \
  "$OPS_PK" self-update-signed >/dev/null 2>&1 || RC_TAMP=$?
assert_eq "65" "$RC_TAMP" "2C: tarball adulterado rechazado fail-closed con rc=65"

# 2D: Path traversal (../evil) en tarball incluso con --allow-unsigned es rechazado con rc=65
REL_TRAV="${SANDBOX}/releases_trav"
mkdir -p "$REL_TRAV"
cp "${REL_DIR}/RELEASE_INFO" "${REL_TRAV}/RELEASE_INFO"
python3 - "${REL_TRAV}/workstation-clamguard.tar.gz" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as tf:
    info = tarfile.TarInfo("../evil_escape.sh")
    data = b"#!/bin/sh\necho pwn\n"
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))
PY
RC_TRAV=0
PATH="$NOGIT_BIN" CG_ROOT_PREFIX="$SB2" CG_ALLOW_NONROOT_SANDBOX=1 CG_RELEASE_BASE_URL="file://${REL_TRAV}" HOME="${SB2}/home/user" \
  "$CLI" update --apply --allow-unsigned >/dev/null 2>&1 || RC_TRAV=$?
assert_eq "65" "$RC_TRAV" "2D: tarball con path traversal (../) rechazado con rc=65"

# 2E: self-update-signed legítimo SIN git instala y preserva el BUILD_INFO estampado
EXPECTED_COMMIT="$(awk -F= '$1=="CG_REL_COMMIT"{gsub(/"/,"",$2); print $2; exit}' "${REL_DIR}/RELEASE_INFO")"
RC_UPD=0
PATH="$NOGIT_BIN" CG_ROOT_PREFIX="$SB2" CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1000 CG_RELEASE_BASE_URL="file://${REL_DIR}" HOME="${SB2}/home/user" \
  "$OPS_PK" self-update-signed >/dev/null 2>&1 || RC_UPD=$?
assert_eq "0" "$RC_UPD" "2E: self-update-signed sin git completa con rc=0"
INSTALLED_COMMIT="$(awk -F= '$1=="CG_BUILD_COMMIT"{gsub(/"/,"",$2); print $2; exit}' "${SB2}/usr/local/share/clamguard/BUILD_INFO" 2>/dev/null || true)"
assert_eq "$EXPECTED_COMMIT" "$INSTALLED_COMMIT" "2E: BUILD_INFO instalado preserva el commit SHA real del tarball firmado"

# ==============================================================================
# BLOQUE 3: 5 Menús Contextuales + Retiro/Divert Reversible de clamtk (MT-24.4)
# ==============================================================================
printf '\n=== Bloque 3: 5 Menús Contextuales y Divert Reversible de clamtk ===\n'

SB3="${SANDBOX}/sb3"
MOCK3="${SANDBOX}/mock3"
APT3_LOG="${SANDBOX}/apt3.log"
: > "$APT3_LOG"

mkdir -p \
  "$MOCK3" \
  "${SB3}/proc" "${SB3}/sys/class/power_supply" \
  "${SB3}/usr/bin" \
  "${SB3}/usr/share/nemo/actions" \
  "${SB3}/usr/share/Thunar/sendto" \
  "${SB3}/usr/share/kservices5" \
  "${SB3}/usr/share/kio/servicemenus" \
  "${SB3}/home/alberto/.config/Thunar"

printf 'MemTotal:       8192000 kB\nMemAvailable:   4194304 kB\n' > "${SB3}/proc/meminfo"

# Simular los 5 gestores presentes en el sandbox
for fm in nemo thunar caja nautilus dolphin; do
  printf '#!/bin/sh\nexit 0\n' > "${SB3}/usr/bin/${fm}"
  chmod +x "${SB3}/usr/bin/${fm}"
done

# Sembrar las entradas duplicadas de clamtk
printf '[Nemo Action]\nName[es]=Analizar en busca de amenazas…\n' > "${SB3}/usr/share/nemo/actions/nemo-sendto-clamtk.nemo_action"
printf '[Desktop Entry]\nName=ClamTk\n' > "${SB3}/usr/share/Thunar/sendto/thunar-sendto-clamtk.desktop"
printf '[Desktop Entry]\nName=ClamTk KDE\n' > "${SB3}/usr/share/kservices5/clamtk-kde.desktop"

# Sembrar uca.xml previo del usuario alberto en Thunar
cat > "${SB3}/home/alberto/.config/Thunar/uca.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<actions>
<action>
	<icon>utilities-terminal</icon>
	<name>Abrir terminal aquí</name>
	<unique-id>user-custom-term-1</unique-id>
	<command>exo-open --working-directory %f --launch TerminalEmulator</command>
	<directories/>
</action>
</actions>
EOF

cat > "${MOCK3}/apt-get" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${APT3_LOG}"
exit 0
EOF
cat > "${MOCK3}/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MOCK3}/udevadm" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "${MOCK3}/notify-send" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${MOCK3}/apt-get" "${MOCK3}/systemctl" "${MOCK3}/udevadm" "${MOCK3}/notify-send"

# 3A: Instalar y verificar retiro de clamtk, divert (modo unify_menu) y 5 gestores
PATH="${MOCK3}:${PATH}" CG_ROOT_PREFIX="$SB3" CG_ALLOW_NONROOT_SANDBOX=1 XDG_CURRENT_DESKTOP="XFCE" \
  "$CLI" install --profile ligero --role office --clamtk-coexist unify_menu --yes >/dev/null

assert_not_contains "$(cat "$APT3_LOG")" "clamtk" "3A: install NO solicita clamtk a APT"
assert_file_missing "${SB3}/usr/share/nemo/actions/nemo-sendto-clamtk.nemo_action" "3A: entrada Nemo de clamtk ocultada vía divert"
assert_file_missing "${SB3}/usr/share/Thunar/sendto/thunar-sendto-clamtk.desktop" "3A: entrada Thunar de clamtk ocultada vía divert"
assert_file_missing "${SB3}/usr/share/kservices5/clamtk-kde.desktop" "3A: entrada KDE de clamtk ocultada vía divert"
assert_file_exists "${SB3}/var/lib/clamguard/diverts/nemo-sendto-clamtk.nemo_action" "3A: copia revertible de clamtk guardada en /var/lib/clamguard/diverts/"

# Verificar los 5 gestores con Icon-Name=clamguard-active
assert_file_exists "${SB3}/usr/share/nemo/actions/clamguard.nemo_action" "3A: menú Nemo desplegado"
assert_contains "$(cat "${SB3}/usr/share/nemo/actions/clamguard.nemo_action")" "Icon-Name=clamguard-active" "3A: Nemo usa escudo clamguard-active"
assert_file_exists "${SB3}/etc/xdg/Thunar/uca.xml" "3A: Thunar global uca.xml desplegado"
USER_UCA="$(cat "${SB3}/home/alberto/.config/Thunar/uca.xml")"
assert_contains "$USER_UCA" "clamguard-scan-path-v1" "3A: Thunar de usuario recibe acción ClamGuard"
assert_contains "$USER_UCA" "user-custom-term-1" "3A: Thunar de usuario preserva su acción previa"
assert_file_exists "${SB3}/home/alberto/.config/caja/scripts/Escanear con Workstation-ClamGuard" "3A: script Caja instalado para usuario"
assert_file_exists "${SB3}/home/alberto/.local/share/nautilus/scripts/Escanear con Workstation-ClamGuard" "3A: script Nautilus instalado para usuario"
assert_file_exists "${SB3}/usr/share/kio/servicemenus/clamguard.desktop" "3A: ServiceMenu Dolphin (Plasma 6/kio) instalado"
assert_file_exists "${SB3}/usr/share/kservices5/ServiceMenus/clamguard.desktop" "3A: ServiceMenu Dolphin (Plasma 5) instalado"
assert_file_exists "${SB3}/lib/systemd/system-sleep/clamguard-ephemeral-clamd" "3A: hook system-sleep del worker efímero instalado"

# 3B: Desinstalar limpia los 5 gestores, preserva acción usuario Thunar y restaura diverts de clamtk
PATH="${MOCK3}:${PATH}" CG_ROOT_PREFIX="$SB3" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" uninstall >/dev/null

assert_file_missing "${SB3}/usr/share/nemo/actions/clamguard.nemo_action" "3B: uninstall elimina menú Nemo"
assert_file_missing "${SB3}/home/alberto/.config/caja/scripts/Escanear con Workstation-ClamGuard" "3B: uninstall elimina script Caja"
assert_file_missing "${SB3}/home/alberto/.local/share/nautilus/scripts/Escanear con Workstation-ClamGuard" "3B: uninstall elimina script Nautilus"
assert_file_missing "${SB3}/usr/share/kio/servicemenus/clamguard.desktop" "3B: uninstall elimina ServiceMenu Dolphin"
assert_file_missing "${SB3}/lib/systemd/system-sleep/clamguard-ephemeral-clamd" "3B: uninstall elimina hook system-sleep"
USER_UCA_AFTER="$(cat "${SB3}/home/alberto/.config/Thunar/uca.xml")"
assert_not_contains "$USER_UCA_AFTER" "clamguard-scan-path-v1" "3B: uninstall retira acción ClamGuard de Thunar usuario"
assert_contains "$USER_UCA_AFTER" "user-custom-term-1" "3B: uninstall preserva intacta acción previa de Thunar usuario"
assert_file_exists "${SB3}/usr/share/nemo/actions/nemo-sendto-clamtk.nemo_action" "3B: uninstall restaura entrada original Nemo de clamtk"
assert_file_exists "${SB3}/usr/share/Thunar/sendto/thunar-sendto-clamtk.desktop" "3B: uninstall restaura entrada original Thunar de clamtk"
assert_file_exists "${SB3}/usr/share/kservices5/clamtk-kde.desktop" "3B: uninstall restaura entrada original KDE de clamtk"

printf '\n=== Resumen Fase 24: %d PASS, %d FAIL ===\n' "$PASS_COUNT" "$FAIL_COUNT"
(( FAIL_COUNT == 0 ))
