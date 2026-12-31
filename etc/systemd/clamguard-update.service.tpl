[Unit]
Description=Workstation-ClamGuard — Verificación y Auto-Actualización Firmada Ultraligera
After=network-online.target local-fs.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/clamguard update --cron
Nice=19
IOSchedulingClass=idle
CPUQuota=25%
PrivateNetwork=no
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
