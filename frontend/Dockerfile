FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS builder
# The bind mount keeps sources out of reusable image layers.
RUN --mount=type=bind,target=/src --mount=type=secret,id=build_ca \
    if [ -f /run/secrets/build_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/build_ca; fi && \
    mkdir /app && cd /app && cp -R /src/. . \
    && npm ci --no-audit --no-fund --fetch-retries=1 --fetch-timeout=30000 \
    && npm run build && rm -rf node_modules

FROM nginxinc/nginx-unprivileged:stable-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03 AS runtime
COPY --from=builder /app/dist /usr/share/nginx/html
COPY --chmod=0644 nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
ENTRYPOINT ["nginx", "-g", "daemon off;"]
