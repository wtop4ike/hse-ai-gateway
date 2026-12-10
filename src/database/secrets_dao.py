"""Хранение псевдонимов, статистики и правил поиска секретов."""

from datetime import datetime, timezone
from typing import Any

import aiosqlite

from src.config import get_required_env


def _db_path() -> str:
    """Читает путь к SQLite.

    :returns: Значение переменной DB_PATH.
    """
    """Возвращает путь к SQLite из окружения."""
    return get_required_env("DB_PATH")


async def use_secret(secret: str, user: str) -> None:
    """Обновляет статистику для существующей записи о секрете.

    :param secret: Идентификатор записи в таблице секретов.
    :param user: Идентификатор клиента.
    :returns: None.
    @param secret: Идентификатор записи в таблице секретов.
    @param user: Идентификатор клиента.
    """
    now = datetime.now(timezone.utc).isoformat()

    async with aiosqlite.connect(_db_path()) as db:
        await db.execute(
            """
            UPDATE secrets
            SET last_used = ?,
                count_use = count_use + 1,
                last_used_by = ?
            WHERE secret = ?
            """,
            (now, user, secret),
        )
        await db.commit()


async def register_secret(digest: str, disguise: str, user: str | None) -> str:
    """Записывает использование секрета и возвращает его псевдоним.

    :param digest: HMAC-хеш исходного значения.
    :param disguise: Псевдоним для новой записи.
    :param user: Идентификатор клиента, если известен.
    :returns: Новый или уже сохранённый псевдоним.
async def register_secret(
    digest: str, disguise: str, user: str | None
) -> str:
    """Записывает использование секрета и возвращает его псевдоним.

    @param digest: HMAC-хеш исходного значения.
    @param disguise: Псевдоним для новой записи.
    @param user: Идентификатор клиента, если известен.
    @return: Новый или уже сохранённый псевдоним.
    """
    now = datetime.now(timezone.utc).isoformat()
    async with aiosqlite.connect(_db_path()) as db:
        # При повторном использовании сохраняется прежний псевдоним.
        async with db.execute(
            """
            INSERT INTO secrets
                (secret, disguise, last_used, count_use, last_used_by)
            VALUES (?, ?, ?, 1, ?)
            ON CONFLICT(secret) DO UPDATE SET
                last_used = excluded.last_used,
                count_use = secrets.count_use + 1,
                last_used_by = excluded.last_used_by
            RETURNING disguise
            """,
            (digest, disguise, now, user),
        ) as cursor:
            row = await cursor.fetchone()
        await db.commit()
    return row[0]


async def get_all_secrets() -> dict[str, dict[str, Any]]:
    """Читает записи о секретах для админки.

    :returns: Записи БД, индексированные идентификаторами секретов.
    @return: Записи БД, индексированные идентификаторами секретов.
    """
    async with aiosqlite.connect(_db_path()) as db:
        db.row_factory = aiosqlite.Row

        async with db.execute("SELECT * FROM secrets") as cursor:
            rows = await cursor.fetchall()

    return {row["secret"]: dict(row) for row in rows}


async def get_secret_rules() -> str | None:
    """Читает сохранённые правила поиска секретов.

    :returns: Текст правил или ``None``, если их ещё не сохраняли.
async def get_secret_rules() -> str | None:
    """Читает сохранённые правила поиска секретов.

    @return: Текст правил или C{None}, если их ещё не сохраняли.
    """
    async with aiosqlite.connect(_db_path()) as db:
        async with db.execute(
            "SELECT patterns FROM secret_rules WHERE id=1"
        ) as cursor:
            row = await cursor.fetchone()
    return row[0] if row is not None else None


async def save_secret_rules(patterns: str) -> None:
    """Сохраняет весь набор правил одной операцией.

    :param patterns: Текст с одним регулярным выражением на строку.
    :returns: None.
    @param patterns: Текст с одним регулярным выражением на строку.
    """
    async with aiosqlite.connect(_db_path()) as db:
        await db.execute(
            "INSERT INTO secret_rules (id, patterns) VALUES (1, ?) "
            "ON CONFLICT(id) DO UPDATE SET patterns=excluded.patterns",
            (patterns,),
        )
        await db.commit()
