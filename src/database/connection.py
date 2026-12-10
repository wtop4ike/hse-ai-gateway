"""Создание схемы базы данных SQLite."""

from __future__ import annotations

import aiosqlite

from src.config import get_config
from .key_storage import prepare_keys


async def init_db(db_path: str | None = None) -> None:
    """Готовит схему SQLite и атомарно переносит старые клиентские ключи.

    :raises aiosqlite.DatabaseError: Схема неизвестна или база недоступна.
    :param db_path: Путь к SQLite. По умолчанию берётся из конфигурации.
    :returns: None.
    """Создаёт недостающие таблицы при запуске шлюза.

    @param db_path: Путь к SQLite. По умолчанию берётся из конфигурации.
    """

    path = db_path if db_path is not None else get_config()["DB_PATH"]
    async with aiosqlite.connect(path) as db:
        await db.execute("PRAGMA secure_delete=ON")
        await db.execute("BEGIN IMMEDIATE")
        await prepare_keys(db)
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS secrets (
                secret TEXT PRIMARY KEY,
                disguise TEXT NOT NULL,
                last_used TEXT,
                count_use INTEGER NOT NULL DEFAULT 0,
                last_used_by TEXT
            )
        """
        )
        # В одной записи хранится весь набор правил маскировки.
        await db.execute(
            """
        """)
        # В одной записи хранится весь набор правил маскировки.
        await db.execute("""
            CREATE TABLE IF NOT EXISTS secret_rules (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                patterns TEXT NOT NULL
            )
        """
        )
        await db.commit()
        """)
        await db.commit()
