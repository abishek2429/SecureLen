# BuildKit supplies the locked installer, project sources and optional CA at build time.
FROM ghcr.io/astral-sh/uv:0.13.9@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d AS installer
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

# Preserve the checkout depth used to reject storage inside the application tree.
WORKDIR /opt/securelen/backend
RUN --mount=type=bind,from=installer,source=/uv,target=/bin/uv \
    --mount=type=bind,target=/src --mount=type=secret,id=build_ca,mode=0444 \
    set -eu; \
    if [ -f /run/secrets/build_ca ]; then \
        export SSL_CERT_FILE=/run/secrets/build_ca; \
        printf 'Acquire::https::CaInfo "%s";\n' "$SSL_CERT_FILE" > /etc/apt/apt.conf.d/99build-ca; \
    fi; \
    sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources; \
    apt-get update --error-on=any; \
    apt-get install -y --no-install-recommends git; \
    rm -rf /var/lib/apt/lists/* /etc/apt/apt.conf.d/99build-ca; \
    groupadd --system securelen; \
    useradd --system --gid securelen --home /opt/securelen/backend securelen; \
    install -d -m 0700 -o securelen -g securelen /var/lib/securelen/sync; \
    cp -R /src/app /src/migrations /src/alembic.ini /src/deploy.py /src/pyproject.toml /src/uv.lock .; \
    chmod -R a+rX app migrations alembic.ini deploy.py; \
    uv sync --locked --no-cache --no-dev --no-install-project; \
    rm pyproject.toml uv.lock

ENV PATH="/opt/securelen/backend/.venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER securelen
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers"]
