# Private Observatory on one Linux host

This profile serves trusted operators over loopback. Use SSH forwarding or an authenticated TLS proxy. Keep port 8000 private. The access credential permits ordinary reads and writes, including analysis jobs. The existing review routes still require a separate admin token. Use one worker because legacy incident state is process-local. Snapshots cover only Observatory SQLite.

## Install

Use a dedicated unprivileged system user and group named blockdawg. Stage a reviewed checkout at /opt/blockdawg owned by the deployer, readable by the service. From that directory run the following as the deployer.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt -r tracer/requirements-test.txt
.venv/bin/python -m unittest backend.test_production
```

As root, create the environment file once on a fresh host. Preserve existing credentials on upgrades.

```sh
install -d -m 0700 /etc/blockdawg
python3 - <<'PY'
import os, secrets
os.umask(0o077)
with open('/etc/blockdawg/private.env', 'x') as out:
    print('BLOCKDAWG_ACCESS_TOKEN=' + secrets.token_urlsafe(48), file=out)
PY
install -m 0644 deploy/private/*.service deploy/private/*.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now blockdawg.service blockdawg-backup.timer
curl -fsS http://127.0.0.1:8000/ready
systemctl start blockdawg-backup.service
```

For review access, provision a distinct BLOCKDAWG_ADMIN_TOKEN in the protected file and restart the API. Keep both secrets out of browser bundles and source control. An existing web client needs an authenticated server-side proxy that **overwrites** X-BlockDawg-Access after authorizing the operator. Strip untrusted admin headers. Apply request size limits and rate limits there. The development entrypoint remains unchanged.

## Checks and recovery

- GET /health reports process liveness. GET /ready checks writer availability and required tables. A busy writer can cause a temporary 503. Alert on repeated failures. Other routes require X-BlockDawg-Access. Demo seeding is disabled.
- Check journalctl -u blockdawg for request IDs, HTTP status and duration. Uvicorn access logging is disabled to avoid recording query strings. Restrict journal access.
- Snapshots run daily around 03:15 UTC. Monitor the timer, failed units, disk usage and snapshot age. Copy verified snapshots to encrypted off-host storage and configure retention before unattended use. No snapshots are automatically deleted.
- Before upgrading, run the backup service and retain the old release. For a restore drill, run these commands as the service user from the checkout, choosing an existing snapshot and a fresh destination.

```sh
.venv/bin/python -m backend.snapshots "$SNAPSHOT"
.venv/bin/python -m backend.snapshots "$SNAPSHOT" /var/lib/blockdawg/recovered.db
```

Compare row counts and inspect known records. SQLite checks cannot establish evidence provenance. For cutover, stop the API and timer, wait for any running backup, preserve the current database and its sidecars together, and rename the verified recovered file to observatory.db in the state directory. Start the service, check readiness and known records, then restart the timer. Restore the previous release and matching database together if checks fail.
