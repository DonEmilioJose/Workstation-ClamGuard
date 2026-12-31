[Unit]
Description=Workstation-ClamGuard — Guardián Hotplug USB/LUKS (%I)
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/clamguard scan usb %I
Nice={{CG_NICE_LEVEL}}
IOSchedulingClass=best-effort
CPUQuota={{CG_CPU_QUOTA}}
PrivateNetwork=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
