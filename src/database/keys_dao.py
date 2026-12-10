"""DAO для таблицы keys."""

from __future__ import annotations

import json
from typing import Any

import aiosqlite

from src.config import get_required_env
from .key_storage import fingerprint


async def _run(sql: str, params: tuple = ()) -> list[aiosqlite.Row]:
    """Выполняет SQL-запрос и фиксирует изменения.

    :param sql: SQL-запрос с заполнителями.
    :param params: Значения для подстановки.
    :returns: Строки результата или пустой список.
    @param sql: SQL-запрос с заполнителями.
    @param params: Значения для подстановки.
    @return: Строки результата или пустой список.
    """
    async with aiosqlite.connect(get_required_env("DB_PATH")) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(sql, params) as cur:
            rows = await cur.fetchall()
        await db.commit()
        return rows


async def create_key(
    key: str,
    *,
    tokens_limits: int = -1,
    models_allow: list[str] | None = None,
    secret_used: list[str] | None = None,
) -> None:
    """Добавляет клиентский ключ.

    :param key: Значение ключа.
    :param tokens_limits: Общая квота. ``-1`` означает безлимит.
    :param models_allow: Разрешённые модели.
    :param secret_used: Идентификаторы привязанных секретов.
    :returns: None.
    """
    await _run(
        "INSERT INTO keys (key_id, tokens_limits, models_allow, secret_used) "
        "VALUES (?,?,?,?)",
        (
            fingerprint(key),
            tokens_limits,
            json.dumps(models_allow or []),
            json.dumps(secret_used or []),
        ),
    )
async def create_key(key: str, *, tokens_limits: int = -1,
                     models_allow: list[str] | None = None,
                     secret_used: list[str] | None = None) -> None:
    """Добавляет клиентский ключ.

    @param key: Значение ключа.
    @param tokens_limits: Общая квота. C{-1} означает безлимит.
    @param models_allow: Разрешённые модели.
    @param secret_used: Идентификаторы привязанных секретов.
    """
    await _run("INSERT INTO keys (key, tokens_limits, models_allow, secret_used) VALUES (?,?,?,?)",
               (key, tokens_limits, json.dumps(models_allow or []), json.dumps(secret_used or [])))


async def get_models_allow(key: str) -> list[str]:
    """Читает разрешённые модели ключа.

    :param key: Клиентский ключ.
    :returns: Список моделей или пустой список.
    """
    r = await _run(
        "SELECT models_allow FROM keys WHERE key_id=?", (fingerprint(key),)
    )
    @param key: Клиентский ключ.
    @return: Список моделей или пустой список.
    """
    r = await _run("SELECT models_allow FROM keys WHERE key=?", (key,))
    return json.loads(r[0][0]) if r else []


async def set_models_allow(key: str, models: list[str]) -> None:
    """Обновляет разрешённые модели.

    :param key: Клиентский ключ.
    :param models: Новый список моделей.
    :returns: None.
    """
    await _run(
        "UPDATE keys SET models_allow=? WHERE key_id=?",
        (json.dumps(models), fingerprint(key)),
    )
    @param key: Клиентский ключ.
    @param models: Новый список моделей.
    """
    await _run("UPDATE keys SET models_allow=? WHERE key=?", (json.dumps(models), key))


async def get_secret_used(key: str) -> list[str]:
    """Читает привязки секретов.

    :param key: Клиентский ключ.
    :returns: Идентификаторы секретов или пустой список.
    """
    r = await _run(
        "SELECT secret_used FROM keys WHERE key_id=?", (fingerprint(key),)
    )
    @param key: Клиентский ключ.
    @return: Идентификаторы секретов или пустой список.
    """
    r = await _run("SELECT secret_used FROM keys WHERE key=?", (key,))
    return json.loads(r[0][0]) if r else []


async def set_secret_used(key: str, secrets: list[str]) -> None:
    """Обновляет привязки секретов.

    :param key: Клиентский ключ.
    :param secrets: Новый список идентификаторов секретов.
    :returns: None.
    """
    await _run(
        "UPDATE keys SET secret_used=? WHERE key_id=?",
        (json.dumps(secrets), fingerprint(key)),
    )
    @param key: Клиентский ключ.
    @param secrets: Новый список идентификаторов секретов.
    """
    await _run("UPDATE keys SET secret_used=? WHERE key=?", (json.dumps(secrets), key))


async def set_tokens_limit(key: str, limit: int) -> None:
    """Меняет квоту токенов.

    :param key: Клиентский ключ.
    :param limit: Общая квота. ``-1`` означает безлимит.
    :returns: None.
    """
    await _run(
        "UPDATE keys SET tokens_limits=? WHERE key_id=?",
        (limit, fingerprint(key)),
    )
    @param key: Клиентский ключ.
    @param limit: Общая квота. C{-1} означает безлимит.
    """
    await _run("UPDATE keys SET tokens_limits=? WHERE key=?", (limit, key))


async def revoke_key(key: str) -> None:
    """Помечает ключ отозванным, сохраняя его запись.

    :param key: Клиентский ключ.
    :returns: None.
    """
    await revoke_key_by_id(fingerprint(key))
    @param key: Клиентский ключ.
    """
    await _run("UPDATE keys SET revoke=1 WHERE key=?", (key,))


async def get_all_keys() -> dict[str, dict[str, Any]]:
    """Читает активные и отозванные ключи для админки.

    :returns: Записи БД, индексированные отпечатками SHA-256.
    @return: Записи БД, индексированные значениями клиентских ключей.
    """
    out = {}
    for row in await _run("SELECT * FROM keys"):
        d = dict(row)
        d["models_allow"] = json.loads(d["models_allow"])
        d["secret_used"] = json.loads(d["secret_used"])
        d["revoke"] = bool(d["revoke"])
        out[d["key_id"]] = d
    return out


        out[d["key"]] = d
    return out

async def update_key(
    key: str, limit: int, models: list[str], secrets: list[str]
) -> None:
    """Сохраняет настройки ключа одним запросом.

    :param key: Клиентский ключ.
    :param limit: Общая квота. ``-1`` означает безлимит.
    :param models: Разрешённые модели.
    :param secrets: Идентификаторы привязанных секретов.
    :returns: None.
    """
    await update_key_by_id(fingerprint(key), limit, models, secrets)


async def revoke_key_by_id(key_id: str) -> None:
    """Отзывает ключ из панели администратора.

    :param key_id: Публичный отпечаток ключа.
    :returns: None.
    """
    await _run("UPDATE keys SET revoke=1 WHERE key_id=?", (key_id,))


async def update_key_by_id(
    key_id: str, limit: int, models: list[str], secrets: list[str]
) -> None:
    """Сохраняет параметры ключа по административному идентификатору.

    :param key_id: Отпечаток ключа из списка администратора.
    :param limit: Квота токенов или -1 для безлимитного доступа.
    :param models: Разрешённые имена моделей.
    :param secrets: Список идентификаторов привязанных секретов.
    :returns: None.
    """
    await _run(
        "UPDATE keys SET tokens_limits=?, models_allow=?, secret_used=? "
        "WHERE key_id=?",
        (limit, json.dumps(models), json.dumps(secrets), key_id),
    @param key: Клиентский ключ.
    @param limit: Общая квота. C{-1} означает безлимит.
    @param models: Разрешённые модели.
    @param secrets: Идентификаторы привязанных секретов.
    """
    await _run(
        "UPDATE keys SET tokens_limits=?, models_allow=?, secret_used=? "
        "WHERE key=?",
        (limit, json.dumps(models), json.dumps(secrets), key),
    )


async def get_active_key(key: str) -> dict[str, Any] | None:
    """Читает параметры активного ключа для авторизации.

    :param key: Клиентский ключ из заголовка Authorization.
    :returns: Квота, расход и модели или ``None``.
    """
    rows = await _run(
        "SELECT tokens_used, tokens_limits, models_allow FROM keys "
        "WHERE key_id=? AND revoke=0",
        (fingerprint(key),),
    @param key: Клиентский ключ из заголовка Authorization.
    @return: Квота, расход и модели или C{None}.
    """
    rows = await _run(
        "SELECT tokens_used, tokens_limits, models_allow FROM keys "
        "WHERE key=? AND revoke=0",
        (key,),
    )
    if not rows:
        return None
    data = dict(rows[0])
    data["models_allow"] = json.loads(data["models_allow"])
    return data


async def add_tokens_used(key: str, tokens: int) -> None:
    """Увеличивает расход токенов непосредственно в SQLite.

    :param key: Клиентский ключ.
    :param tokens: Расход, полученный от провайдера.
    :returns: None.
    """
    await _run(
        "UPDATE keys SET tokens_used=tokens_used+? WHERE key_id=?",
        (tokens, fingerprint(key)),
    @param key: Клиентский ключ.
    @param tokens: Расход, полученный от провайдера.
    """
    await _run(
        "UPDATE keys SET tokens_used=tokens_used+? WHERE key=?",
        (tokens, key),
    )
