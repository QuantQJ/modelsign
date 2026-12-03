# Self-hosted deployment
Initialize a database with "modelsign control init" first. The bind-mounted
directory must be owned/writable by container UID/GID 10001, including SQLite WAL
files. Move bootstrap credentials into your secret store. Set
MODELSIGN_CONTROL_DATA and CONTROL_DOMAIN, then run:
docker compose -f deploy/control-plane/compose.yaml up --build -d

DNS must point to the host and ports 80/443 must be reachable for Caddy certificate
issuance. The application port is not published. Restrict administrative access
at your network boundary. See docs/control-plane.md for backup and threat model.
This template is not evidence of a live hosted or HA service.
