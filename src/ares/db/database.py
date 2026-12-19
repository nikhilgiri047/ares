"""Database connection and session management."""

from __future__ import annotations

import asyncio
import os
from functools import lru_cache
from pathlib import Path
from typing import AsyncGenerator

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import declarative_base

from . import metadata

Base = declarative_base()


class Database:
    """Async database manager for ARES."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._engine: AsyncEngine | None = None
        self._session_maker: async_sessionmaker | None = None

    @property
    def engine(self) -> AsyncEngine:
        """Get or create the database engine."""
        if self._engine is None:
            self._engine = create_async_engine(
                f"sqlite+aiosqlite:///{self.db_path}",
                echo=False,
                connect_args={"check_same_thread": False},
            )
            # Enable WAL mode for better concurrency
            event.listen(self._engine.sync_engine, "connect", self._enable_wal)
        return self._engine

    @staticmethod
    def _enable_wal(connection, _record) -> None:
        """Enable WAL mode for SQLite."""
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=30000")

    @property
    def session_maker(self) -> async_sessionmaker:
        """Get or create the session maker."""
        if self._session_maker is None:
            self._session_maker = async_sessionmaker(
                self.engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
            )
        return self._session_maker

    async def init_db(self) -> None:
        """Initialize the database schema."""
        async with self.engine.begin() as conn:
            await conn.run_sync(metadata.create_all)

    async def close(self) -> None:
        """Close the database connection."""
        if self._engine:
            await self._engine.dispose()
            self._engine = None
            self._session_maker = None

    def get_session(self) -> AsyncGenerator[AsyncSession, None]:
        """Get an async session for database operations."""
        async def _get_session() -> AsyncGenerator[AsyncSession, None]:
            session = self.session_maker()
            try:
                yield session
            finally:
                await session.close()

        return _get_session()


def default_db_path() -> Path:
    """Database path from the ARES_DATABASE_PATH environment variable."""
    return Path(os.environ.get("ARES_DATABASE_PATH", "ares.db"))


@lru_cache()
def get_database(db_path: Path | None = None) -> Database:
    """Get cached database instance."""
    if db_path is None:
        db_path = default_db_path()
    return Database(db_path)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Dependency injection for FastAPI to get database session."""
    db = get_database()
    async for session in db.get_session():
        yield session