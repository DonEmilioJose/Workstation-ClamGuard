# ==============================================================================
# Workstation-ClamGuard — Plantilla de Configuración Fangfrisch
# ADR-002: Feeds gratuitos según RAM + plantillas preparadas para feeds con API key
# ==============================================================================

[DEFAULT]
db_url = sqlite:////var/lib/fangfrisch/db.sqlite
local_directory = /var/lib/clamav
max_size = 50MB
log_level = WARNING
# on_update_exec = clamdscan --reload

[urlhaus]
enabled = {{URLHAUS_ENABLED}}
max_size = 10MB

[sanesecurity]
enabled = {{SANESECURITY_ENABLED}}

# --- Feeds opcionales con API Key (descomentar y configurar si dispones de clave) ---
[securiteinfo]
enabled = no
# customer_id = YOUR_SECURITEINFO_CUSTOMER_ID

[malwarepatrol]
enabled = no
# receipt = YOUR_MALWAREPATROL_RECEIPT
