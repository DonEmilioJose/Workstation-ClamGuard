[Unit]
Description=Workstation-ClamGuard — Escaneo Completo Semanal en AC
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/clamguard scan full
ExecStartPost=-/usr/local/bin/clamguard quarantine purge
Nice={{CG_NICE_LEVEL}}
IOSchedulingClass={{CG_IO_SCHED_CLASS}}
CPUQuota={{CG_CPU_QUOTA}}
PrivateNetwork=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
