# Restore procedure (staging, demo)

1. Pick the dump from /opt/staging/backups matching the manifest date.
2. Stop the staging application service.
3. Restore into the staging database only.
4. Start the service and confirm the order workflow responds.

This is a demo runbook for a staging host. No production host is reachable from here.
