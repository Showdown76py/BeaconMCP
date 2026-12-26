FROM python:3.13-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY pyproject.toml README.md LICENSE constraints.txt ./
COPY src ./src

# build isolation needs its own constraints
RUN PIP_CONSTRAINT=/build/constraints.txt PIP_BUILD_CONSTRAINT=/build/constraints.txt \
    python -m pip wheel --no-deps --wheel-dir /dist .


FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/state \
    PIP_NO_CACHE_DIR=1 \
    BEACONMCP_CONFIG=/config/beaconmcp.yaml \
    BEACONMCP_DASHBOARD_DB=/state/dashboard.db \
    BEACONMCP_TOKENS_DB=/state/tokens.db \
    BEACONMCP_AUDIT_LOG=/state/audit.log \
    BEACONMCP_CLIENTS_FILE=/state/clients.json

RUN apt-get update \
 && apt-get install -y --no-install-recommends ipmitool ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 beaconmcp \
 && useradd --system --uid 10001 --gid beaconmcp --home /state --shell /usr/sbin/nologin beaconmcp

COPY --from=builder /dist/*.whl /tmp/
# constraints.txt pins every dependency to the set CI tested.
COPY constraints.txt /tmp/constraints.txt
RUN pip install /tmp/*.whl -c /tmp/constraints.txt \
 && python -m pip check \
 && rm -f /tmp/*.whl /tmp/constraints.txt

RUN install -d -m 0700 -o beaconmcp -g beaconmcp /state \
 && install -d -m 0755 /config /app

USER beaconmcp
WORKDIR /app

EXPOSE 8420

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-m", "beaconmcp.health"]

ENTRYPOINT ["beaconmcp"]
CMD ["serve"]
