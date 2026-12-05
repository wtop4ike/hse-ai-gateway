"""Асинхронные запросы к OpenAI-совместимому API."""

from openai import APITimeoutError, AsyncOpenAI

from .prompt_secrets import redact_messages, restore_secrets, split_pending


async def generate_response(
    api_url: str,
    api_endpoint: str,
    api_key: str,
    model: str,
    messages: list[dict],
    *,
    user: str | None = None,
    stream: bool = True,
    options: dict | None = None,
    metadata: dict | None = None,
):
    """Генерирует ответ модели с поддержкой потоковой передачи.

    @param api_url: Базовый URL API.
    @param api_endpoint: Endpoint API.
    @param api_key: Ключ API.
    @param model: Название модели.
    @param messages: История сообщений.
    @param user: Идентификатор клиента для статистики секретов.
    @param stream: Запрашивать потоковый ответ провайдера.
    @param options: Дополнительные параметры генерации.
    @param metadata: Словарь для причины завершения и расхода токенов.
    @return: Части ответа модели.
    @raise TimeoutError: Провайдер не ответил вовремя.
    """
    base_url = api_url.rstrip("/")
    endpoint = api_endpoint.strip("/")

    if endpoint.endswith("chat/completions"):
        endpoint = endpoint[:-len("chat/completions")].rstrip("/")
        if endpoint:
            base_url = f"{base_url}/{endpoint}"

    messages, originals = await redact_messages(messages, user)

    options = options or {}
    metadata = {} if metadata is None else metadata

    try:
        async with AsyncOpenAI(
            base_url=base_url,
            api_key=api_key, timeout=120.0
        ) as client:
            if not stream:
                response = await client.chat.completions.create(
                    model=model, messages=messages, stream=False, **options
                )
                metadata["finish_reason"] = response.choices[0].finish_reason
                if response.usage:
                    metadata["usage"] = response.usage.model_dump()
                text = response.choices[0].message.content or ""
                yield restore_secrets(text, originals)
                return
            pending = ""
            emitted = False
            try:
                stream = await client.chat.completions.create(
                    model=model,
                    messages=messages,
                    stream=True,
                    stream_options={"include_usage": True},
                    **options,
                )
                async for chunk in stream:
                    if chunk.usage:
                        metadata["usage"] = chunk.usage.model_dump()
                    if chunk.choices:
                        if chunk.choices[0].finish_reason:
                            metadata["finish_reason"] = chunk.choices[0].finish_reason
                        content = chunk.choices[0].delta.content
                        if content:
                            text, pending = split_pending(
                                pending + content, originals
                            )
                            if text:
                                emitted = True
                                yield restore_secrets(text, originals)
                if pending:
                    yield pending
            except Exception:
                if emitted:
                    raise
                response = await client.chat.completions.create(
                    model=model,
                    messages=messages,
                    stream=False,
                    **options,
                )
                metadata["finish_reason"] = response.choices[0].finish_reason
                if response.usage:
                    metadata["usage"] = response.usage.model_dump()
                text = response.choices[0].message.content or ""
                yield restore_secrets(text, originals)
    except APITimeoutError:
        raise TimeoutError("Upstream timed out") from None
