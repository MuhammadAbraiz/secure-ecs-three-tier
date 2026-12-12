# checkov:skip=CKV_DOCKER_2:ECS ignores Dockerfile HEALTHCHECK; the task definition and the ALB check /healthz.
# Base images are pinned by digest. Docker pulls by the digest; the tag is for
# people and for Dependabot, which updates both together.
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt .
# Every package must match a SHA-256 in requirements.txt or the build fails.
RUN python -m venv /venv \
 && /venv/bin/pip install --require-hashes --no-deps -r requirements.txt \
 && /venv/bin/pip uninstall --yes pip

# AWS's CA bundle for RDS, so the API can verify the database's certificate
# (sslmode=verify-full). Pinned by SHA-256; a changed bundle fails the build.
ARG RDS_CA_URL=https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
ARG RDS_CA_SHA256=90a6f1a7978a1b1b096dca6c57511ca48d3b8cf052f8e704baf358f34ea2f21b
RUN python -c "import hashlib, sys, urllib.request; \
data = urllib.request.urlopen(sys.argv[1], timeout=30).read(); \
digest = hashlib.sha256(data).hexdigest(); \
sys.exit(f'RDS CA bundle checksum mismatch: {digest}') if digest != sys.argv[2] else open('rds.pem', 'wb').write(data)" \
  "$RDS_CA_URL" "$RDS_CA_SHA256"

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
# Security fixes published after the base image was built (Trivy blocks the
# build on fixable HIGH/CRITICAL findings). pip is removed: nothing installs
# packages at run time, and the base image's pip vendors its own old libraries.
RUN apt-get update \
 && apt-get upgrade --yes --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall --yes pip \
 && chown 10001:10001 /tmp
ENV PATH=/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY --from=build /venv /venv
COPY --from=build /build/rds.pem /app/certs/rds-global-bundle.pem
COPY taskapi /app/taskapi
WORKDIR /app
# A numeric user that exists nowhere: no shell, no home, no name to log in as.
# The task definition also sets readonlyRootFilesystem and drops all capabilities.
USER 10001:10001
# The only writable path with a read-only root filesystem; declared as a
# VOLUME so a Fargate task volume here is owned by this user, not root.
VOLUME ["/tmp"]
EXPOSE 8000
CMD ["uvicorn", "taskapi.asgi:app", "--host", "0.0.0.0", "--port", "8000", \
     "--no-server-header", "--timeout-graceful-shutdown", "20"]
