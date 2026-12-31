# syntax=docker/dockerfile:1
# Haltdog in one container: proxy + rules + dashboard + embedded SQLite.
#   docker build -t haltdog:0.5.4 .
#   docker run -d --name haltdog --restart unless-stopped --add-host=host.docker.internal:host-gateway \
#     -p 127.0.0.1:8787:8787 -v haltdog-data:/data haltdog:0.5.4
# Smaller image (about a third of the size) on Alpine:
#   docker build --build-arg PYTHON_IMAGE=python:3.13-alpine -t haltdog:0.5.4-alpine .
# Behind a TLS-inspecting corporate proxy, pass its CA without baking it into the image:
#   docker build --secret id=ca,src=/path/to/ca.crt -t haltdog:0.5.4 .
ARG PYTHON_IMAGE=python:3.13-slim

FROM ${PYTHON_IMAGE} AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN --mount=type=secret,id=ca,required=false \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi \
 && pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM ${PYTHON_IMAGE} AS runtime
# The licence is Haltdog's own; what else is in the image is listed, with its licence, in the image's SBOM (see NOTICE)
LABEL org.opencontainers.image.title="Haltdog" \
      org.opencontainers.image.description="Sleep-safe kill switch for AI agents." \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="LEAF GLOW PTY LTD" \
      org.opencontainers.image.source="https://github.com/haltdog/haltdog"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HALTDOG_HOST=0.0.0.0 \
    HALTDOG_PORT=8787 \
    HALTDOG_DATA_DIR=/data \
    HALTDOG_IN_CONTAINER=1 \
    OLLAMA_HOST=http://host.docker.internal:11434
# Exact versions with SHA-256 hashes (generated from uv.lock): a tampered package fails the install.
COPY requirements.lock.txt /tmp/requirements.lock.txt
RUN --mount=type=secret,id=ca,required=false \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi \
 && pip install --require-hashes --no-deps -r /tmp/requirements.lock.txt \
 && rm /tmp/requirements.lock.txt
COPY --from=build /wheels /wheels
RUN pip install --no-deps /wheels/*.whl && rm -rf /wheels \
 && (useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin haltdog 2>/dev/null \
     || adduser -S -u 10001 -h /data -s /sbin/nologin haltdog) \
 && mkdir -p /data && chown haltdog /data && chmod 700 /data
USER haltdog
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=4)"]
# Haltdog writes every answered call before it exits on SIGTERM (docker stop); give it the time (compose: 15 s).
STOPSIGNAL SIGTERM
ENTRYPOINT ["haltdog"]
CMD ["run"]
