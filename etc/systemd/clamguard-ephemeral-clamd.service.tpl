[Unit]
Description=Workstation-ClamGuard — Watchdog de Worker clamd Efímero en RAM (ADR-022)
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/clamguard ephemeral-clamd watchdog
Nice=19
IOSchedulingClass=idle
CPUQuota=15%
PrivateNetwork=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
NoNewPrivileges=yes
