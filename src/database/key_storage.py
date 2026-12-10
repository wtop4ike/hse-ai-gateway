"""Идентификаторы клиентских токенов и переход со старой схемы SQLite."""

from hashlib import sha256

import aiosqlite


def fingerprint(token: str) -> str:
    """Вычисляет идентификатор случайного токена, выпущенного шлюзом.

    :param token: Полное значение Bearer-токена.
    :returns: SHA-256 от байтов UTF-8 в виде 64 шестнадцатеричных цифр.
    """
    return sha256(token.encode("utf-8")).hexdigest()


async def prepare_keys(db: aiosqlite.Connection) -> None:
    """Создаёт таблицу ключей или переносит записи старой схемы.

    Вызывается внутри транзакции с блокировкой записи. Имя столбца
    определяет версию схемы, поэтому перезапуск сохраняет идентификаторы.

    :param db: Соединение, на котором вызывающий код начал BEGIN IMMEDIATE.
    :returns: None.
    :raises aiosqlite.DatabaseError: Схема неизвестна или перенос не удался.
    """
    columns = {
        row[1] for row in await db.execute_fetchall("PRAGMA table_info(keys)")
    }
    metadata = {
        "tokens_used",
        "tokens_limits",
        "models_allow",
        "secret_used",
        "revoke",
    }
    if columns == metadata | {"key_id"}:
        return
    if columns:
        if columns != metadata | {"key"}:
            raise aiosqlite.DatabaseError("Неизвестная схема таблицы keys")
        await db.execute("ALTER TABLE keys RENAME TO keys_legacy")

    await db.execute(
        """
        CREATE TABLE keys (
            key_id TEXT PRIMARY KEY NOT NULL,
            tokens_used INTEGER NOT NULL DEFAULT 0,
            tokens_limits INTEGER NOT NULL DEFAULT -1,
            models_allow TEXT NOT NULL DEFAULT '[]',
            secret_used TEXT NOT NULL DEFAULT '[]',
            revoke INTEGER NOT NULL DEFAULT 0
        )
    """
    )
    if columns:
        await db.create_function("key_fingerprint", 1, fingerprint)
        await db.execute(
            """
            INSERT INTO keys
                (key_id, tokens_used, tokens_limits, models_allow,
                 secret_used, revoke)
            SELECT key_fingerprint(key), tokens_used, tokens_limits,
                   models_allow, secret_used, revoke FROM keys_legacy
        """
        )
        await db.execute("DROP TABLE keys_legacy")
