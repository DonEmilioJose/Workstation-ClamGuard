#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Ejecuta este script como root (usa: sudo bash $0)"
  exit 1
fi

QUARANTINE_DIR="/var/quarantine/clamav"
LOG_DIR="/var/log/clamav"

echo "[1/6] Verificando dependencias (clamav y libnotify-bin)..."
apt-get update -qq
apt-get install -y -qq clamav clamav-freshclam libnotify-bin

echo "[2/6] Creando directorios de cuarentena y logs..."
mkdir -p "$QUARANTINE_DIR" "$LOG_DIR"
chmod 700 "$QUARANTINE_DIR"

echo "[3/6] Instalando helper de notificaciones de escritorio..."
cat << 'EOF' > /usr/local/bin/clamav-notify.sh
#!/usr/bin/env bash
# Uso: clamav-notify.sh <urgencia: low|normal|critical> <título> <mensaje>
URGENCY="${1:-normal}"
TITLE="${2:-ClamAV}"
BODY="${3:-}"

# Detecta sesiones gráficas activas
while read -r USER_NAME; do
  [[ -z "$USER_NAME" ]] && continue
  USER_ID=$(id -u "$USER_NAME")
  DBUS_PATH="/run/user/${USER_ID}/bus"
  if [[ -S "$DBUS_PATH" ]]; then
    sudo -u "$USER_NAME" \
      DISPLAY=":0" \
      DBUS_SESSION_BUS_ADDRESS="unix:path=${DBUS_PATH}" \
      notify-send -u "$URGENCY" -i security-high "$TITLE" "$BODY" || true
  fi
done < <(who | awk '{print $1}' | sort -u)
EOF
chmod +x /usr/local/bin/clamav-notify.sh

echo "[4/6] Instalando scripts de escaneo incremental y USB..."
# --- Script de escaneo diario incremental (últimas 24h en /home y /tmp) ---
cat << 'EOF' > /usr/local/bin/clamav-scan-incremental.sh
#!/usr/bin/env bash
set -uo pipefail

QUARANTINE_DIR="/var/quarantine/clamav"
LOG_FILE="/var/log/clamav/incremental-$(date +%F).log"
FILE_LIST=$(mktemp)
trap 'rm -f "$FILE_LIST"' EXIT

# Buscar archivos modificados en las últimas 24 horas (excluyendo cachés pesados)
find /home /tmp -type f -mtime -1 \
  -not -path "*/.cache/*" \
  -not -path "*/node_modules/*" \
  2>/dev/null > "$FILE_LIST"

if [[ ! -s "$FILE_LIST" ]]; then
  echo "$(date): Sin archivos nuevos o modificados en las últimas 24h." >> "$LOG_FILE"
  exit 0
fi

clamscan --infected --no-summary \
  --move="$QUARANTINE_DIR" \
  --file-list="$FILE_LIST" \
  --log="$LOG_FILE"
RC=$?

if [[ $RC -eq 1 ]]; then
  /usr/local/bin/clamav-notify.sh critical \
    "ClamAV: Amenaza detectada" \
    "Se movieron archivos infectados a ${QUARANTINE_DIR}. Revisa ${LOG_FILE}."
elif [[ $RC -ge 2 ]]; then
  /usr/local/bin/clamav-notify.sh normal \
    "ClamAV: Error en escaneo diario" \
    "El escaneo incremental terminó con código ${RC}. Revisa ${LOG_FILE}."
fi
exit 0
EOF
chmod +x /usr/local/bin/clamav-scan-incremental.sh

# --- Script de escaneo automático de USB ---
cat << 'EOF' > /usr/local/bin/clamav-scan-usb.sh
#!/usr/bin/env bash
set -uo pipefail

DEV="/dev/${1:-}"
QUARANTINE_DIR="/var/quarantine/clamav"
LOG_FILE="/var/log/clamav/usb-${1:-unknown}-$(date +%F_%H%M%S).log"

[[ -b "$DEV" ]] || exit 0

# Esperar hasta 15 segundos a que el entorno de escritorio monte el USB
MOUNT_POINT=""
for _ in $(seq 1 15); do
  MOUNT_POINT=$(lsblk -no MOUNTPOINT "$DEV" | head -n 1)
  [[ -n "$MOUNT_POINT" ]] && break
  sleep 1
done

[[ -z "$MOUNT_POINT" ]] && exit 0

/usr/local/bin/clamav-notify.sh low \
  "ClamAV: Escaneando USB" \
  "Analizando unidad montada en ${MOUNT_POINT}..."

clamscan -r --infected --no-summary \
  --move="$QUARANTINE_DIR" \
  --log="$LOG_FILE" \
  "$MOUNT_POINT"
RC=$?

if [[ $RC -eq 0 ]]; then
  /usr/local/bin/clamav-notify.sh low \
    "ClamAV: USB limpio" \
    "No se encontraron amenazas en ${MOUNT_POINT}."
elif [[ $RC -eq 1 ]]; then
  /usr/local/bin/clamav-notify.sh critical \
    "ClamAV: ¡USB INFECTADO!" \
    "Archivos maliciosos movidos a ${QUARANTINE_DIR}. Revisa ${LOG_FILE}."
else
  /usr/local/bin/clamav-notify.sh normal \
    "ClamAV: Error al escanear USB" \
    "Finalizó con código ${RC} en ${MOUNT_POINT}. Revisa ${LOG_FILE}."
fi
exit 0
EOF
chmod +x /usr/local/bin/clamav-scan-usb.sh

echo "[5/6] Configurando unidades systemd y regla udev..."
# --- Servicio + Timer incremental con límites de recursos ---
cat << 'EOF' > /etc/systemd/system/clamav-incremental.service
[Unit]
Description=ClamAV Escaneo Diario Incremental (/home y /tmp)
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/clamav-scan-incremental.sh
Nice=19
IOSchedulingClass=idle
CPUQuota=30%
EOF

cat << 'EOF' > /etc/systemd/system/clamav-incremental.timer
[Unit]
Description=Ejecuta ClamAV incremental diariamente (recupera ejecuciones perdidas)

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=5m

[Install]
WantedBy=timers.target
EOF

# --- Servicio plantilla para USB ---
cat << 'EOF' > /etc/systemd/system/clamav-usb-scan@.service
[Unit]
Description=ClamAV Escaneo Automático de USB (%I)

[Service]
Type=oneshot
ExecStart=/usr/local/bin/clamav-scan-usb.sh %I
Nice=10
IOSchedulingClass=best-effort
EOF

# --- Regla udev para disparar el servicio al insertar particiones USB ---
cat << 'EOF' > /etc/udev/rules.d/99-clamav-usb.rules
ACTION=="add", SUBSYSTEM=="block", ENV{ID_BUS}=="usb", ENV{DEVTYPE}=="partition", TAG+="systemd", ENV{SYSTEMD_WANTS}="clamav-usb-scan@%k.service"
EOF

echo "[6/6] Activando servicios y recargando reglas..."
systemctl daemon-reload
udevadm control --reload-rules
systemctl enable --now clamav-freshclam.service
systemctl enable --now clamav-incremental.timer

echo "------------------------------------------------------------"
echo "Implementación completada."
echo "- Timer diario:   systemctl status clamav-incremental.timer"
echo "- Logs:           ${LOG_DIR}"
echo "- Cuarentena:     ${QUARANTINE_DIR}"
echo "------------------------------------------------------------"
