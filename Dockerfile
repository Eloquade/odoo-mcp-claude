# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
RUN pip install "uv==0.12.1"
WORKDIR /src
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# exact, hash-pinned dependency set from uv.lock; then the project itself without re-resolving
RUN uv export --frozen --no-dev --no-emit-project --no-hashes -o /tmp/requirements.txt \
 && pip install --prefix=/install -r /tmp/requirements.txt \
 && pip install --prefix=/install --no-deps .

FROM python:3.12-slim
COPY --from=build /install /usr/local
RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin odoomcp \
 && mkdir -p /data && chown odoomcp:odoomcp /data && chmod 700 /data
USER 10001:10001
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 ODOO_MCP_DATA_DIR=/data
WORKDIR /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=4s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=3).status==200 else 1)"
# 0.0.0.0 is safe ONLY because compose publishes the port on 127.0.0.1 and the proxy shares the compose network.
CMD ["odoo-mcp", "serve", "--host", "0.0.0.0", "--port", "8080", "--trusted-proxies", "*"]
