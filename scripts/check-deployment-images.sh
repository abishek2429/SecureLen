#!/bin/sh
# Smoke test only local images, with no external network or existing service data.
set -eu
backend_image=${BACKEND_IMAGE:-securelen-production-backend:local}
frontend_image=${FRONTEND_IMAGE:-securelen-production-frontend}

POSTGRES_PASSWORD=$(openssl rand -hex 32)
REDIS_PASSWORD=$(openssl rand -hex 32)
export POSTGRES_PASSWORD REDIS_PASSWORD
docker run --rm --pull=never -i --network none --read-only --tmpfs /tmp \
    --volume /var/lib/securelen/sync --cap-drop ALL --security-opt no-new-privileges:true \
    -e SYNC_ROOT=/var/lib/securelen/sync -e POSTGRES_PASSWORD -e REDIS_PASSWORD \
    -e ENVIRONMENT=production -e 'ALLOWED_HOSTS=["securelen.example.org"]' \
    -e 'ORIGINS=["https://securelen.example.org"]' --entrypoint python "$backend_image" - <<'PY'
import os
import subprocess
import time
import uuid

import httpx

from app.healthcheck import probe
from app.main import app
from app.sync.storage import Limits, Storage
from app.worker import worker

assert os.getuid() != 0
assert app.openapi_url is None
assert worker.conf.accept_content == ["json"]
assert not os.path.exists("/run/secrets/build_ca")
storage = Storage(Limits(), uuid.uuid4())
assert storage.root.stat().st_mode & 0o777 == 0o700
subprocess.run(["alembic", "heads"], check=True, timeout=15)
proc = subprocess.Popen([
    "uvicorn", "app.main:app", "--no-access-log", "--no-proxy-headers", "--host", "127.0.0.1",
])
try:
    with httpx.Client(trust_env=False, timeout=5) as client:
        for _ in range(40):
            assert proc.poll() is None
            try:
                response = client.send(probe())
                break
            except httpx.ConnectError:
                time.sleep(0.5)
        else:
            raise RuntimeError("API did not start")
        assert response.status_code == 200
        assert client.get(str(probe().url)).status_code == 400
        assert client.send(probe(ready=True)).status_code == 503
finally:
    proc.terminate()
    proc.wait(timeout=10)
print("Backend image checks passed")
PY
unset POSTGRES_PASSWORD REDIS_PASSWORD

logs=$(docker run --rm --pull=never --network none --read-only --tmpfs /tmp \
    --cap-drop ALL --security-opt no-new-privileges:true --add-host api:127.0.0.1 \
    --entrypoint /bin/sh "$frontend_image" -ec '
    test "$(id -u)" != 0
    nginx -t
    nginx
    wget -Y off -qO- "http://127.0.0.1:8080/?code=preflight-redaction-marker" | grep -q SecureLen
    test -r /usr/share/nginx/html/assets/revision-stack-*.svg
    # The upstream is intentionally absent. Exercise the error log as well.
    wget -Y off -qO- "http://127.0.0.1:8080/api/v1/health/live?code=preflight-redaction-marker" 2>/dev/null || true
' 2>&1) || { echo "Frontend image check failed" >&2; exit 1; }
case "$logs" in
    *preflight-redaction-marker*) echo "nginx logged a query string" >&2; exit 1 ;;
esac
echo "Frontend image checks passed"
