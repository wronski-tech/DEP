from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine


def create_engine(database_url: str) -> AsyncEngine:
    # Accept plain postgres:// URLs (as Coolify and docker-compose provide) and use psycopg 3.
    url = database_url.replace("postgres://", "postgresql://", 1)
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    return create_async_engine(url, pool_size=5, max_overflow=5, pool_pre_ping=True)
