# checkov:skip=CKV_DOCKER_2:ECS ignores Dockerfile HEALTHCHECK; the task definition and the ALB check /healthz.
# Base images are pinned by digest. Docker pulls by the digest; the tag is for
# people and for Dependabot, which updates both together.
FROM node:24-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7 AS build
WORKDIR /build
COPY package.json package-lock.json ./
# npm ci installs exactly the lock file and checks every package's integrity
# hash. --ignore-scripts: no install script from any dependency runs.
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY index.html vite.config.js ./
COPY src ./src
RUN npm test && npm run build

# Docker official nginx, mainline 1.31.11. nginx 1.31.11+ / 1.30.9+ fix the
# HTTP/2 and HTTP/3 use-after-free CVEs listed on nginx.org; the nginxinc
# unprivileged images were still on 1.30.6 / 1.31.7. Made unprivileged below.
FROM nginx:1.31.11-alpine@sha256:05bbdd396baa23e1a0d84ea5d8794b5fc2ff3f1039570159041fd859d7fec96e
# Security fixes published after the base image was built (Trivy blocks the
# build on fixable HIGH/CRITICAL findings). The default site is removed; ours
# is rendered from a template into conf.d at start.
RUN apk upgrade --no-cache \
 && rm -f /etc/nginx/conf.d/default.conf \
 && chown 101:101 /etc/nginx/conf.d /tmp
# Only render COGNITO_* variables into the nginx templates, nothing else.
ENV NGINX_ENVSUBST_FILTER=^COGNITO_
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx/*.template /etc/nginx/templates/
COPY --from=build /build/dist /usr/share/nginx/html
# uid 101 is the image's nginx user.
USER 101
# The only writable paths with a read-only root filesystem. On Fargate a
# task volume mounted here starts out owned by root (0755) unless the image
# declares the path as a VOLUME, owned by the user (ECS bind mount docs).
VOLUME ["/tmp", "/etc/nginx/conf.d"]
EXPOSE 8080
