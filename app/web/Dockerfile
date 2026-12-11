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

# nginx 1.30.6, built to run as uid 101 on port 8080
FROM nginxinc/nginx-unprivileged:stable-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03
# Security fixes published after the base image was built (Trivy blocks the
# build on fixable HIGH/CRITICAL findings). Needs root for this one step.
USER root
RUN apk upgrade --no-cache
# Only render COGNITO_* variables into the nginx templates, nothing else.
ENV NGINX_ENVSUBST_FILTER=^COGNITO_
COPY nginx/*.template /etc/nginx/templates/
COPY --from=build /build/dist /usr/share/nginx/html
USER 101
EXPOSE 8080
