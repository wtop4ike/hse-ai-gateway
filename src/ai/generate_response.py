"""Асинхронные запросы к OpenAI-совместимому API."""

from openai import AsyncOpenAI


async def generate_response(
    api_url: str,
    api_endpoint: str,
    api_key: str,
    model: str,
    messages: list[dict]
):
    """Генерирует ответ модели с поддержкой потоковой передачи.

    @param api_url: Базовый URL API.
    @param api_endpoint: Endpoint API.
    @param api_key: Ключ API.
    @param model: Название модели.
    @param messages: История сообщений.
    @return: Части ответа модели.
    """
    base_url = api_url.rstrip("/")
    endpoint = api_endpoint.strip("/")

    if endpoint.endswith("chat/completions"):
        endpoint = endpoint[:-len("chat/completions")].rstrip("/")
        if endpoint:
            base_url = f"{base_url}/{endpoint}"

    async with AsyncOpenAI(
        base_url=base_url,
        api_key=api_key
    ) as client:
        try:
            stream = await client.chat.completions.create(
                model=model,
                messages=messages,
                stream=True
            )

            async for chunk in stream:
                if chunk.choices:
                    content = chunk.choices[0].delta.content
                    if content:
                        yield content

        except Exception:
            response = await client.chat.completions.create(
                model=model,
                messages=messages,
                stream=False
            )
            yield response.choices[0].message.content or ""