# DEP API and MCP gateway. Build context: repository root.
FROM python:3.13-slim

COPY --from=ghcr.io/astral-sh/uv:0.12.9 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/app/.venv PYTHONUNBUFFERED=1
WORKDIR /app

COPY apps/api/pyproject.toml apps/api/uv.lock apps/api/
RUN cd apps/api && uv sync --frozen --no-dev --no-install-project
COPY apps/api/src apps/api/src
COPY database database
RUN cd apps/api && uv sync --frozen --no-dev

RUN useradd --system --uid 10001 --no-create-home dep
USER dep
ENV PATH=/app/.venv/bin:$PATH \
    DEP_MIGRATIONS_DIR=/app/database/migrations \
    DEP_SEEDS_DIR=/app/database/seeds
EXPOSE 8000

# Migrations take an advisory lock, so several replicas can start at once.
CMD ["sh", "-c", "python -m dep_api.migrate --seed && exec uvicorn dep_api.main:app --factory --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips '*' --no-access-log"]
