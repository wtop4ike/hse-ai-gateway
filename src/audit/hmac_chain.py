"""Цепочка подписей HMAC-SHA256 для событий аудита."""

import hashlib
import hmac
import json
from pathlib import Path


class HMACChainManager:
    """Хранит состояние цепочки HMAC и подписывает события."""

    def __init__(self, master_key: bytes, log_file: Path):
        """Проверяет журнал и загружает последнюю подпись.

        :param master_key: Секретный ключ HMAC в байтах.
        :param log_file: Путь к журналу аудита в формате JSON Lines.
        :raises ValueError: Проверка целостности журнала завершилась ошибкой.
        """
        self.master_key = master_key
        self.log_file = log_file
        self.last_hmac = self.verify_chain()

    def verify_chain(self) -> str:
        """Проверяет подписи и порядок записей с первой строки журнала.

        :returns: Последняя проверенная подпись или genesis для пустого
            либо ещё не созданного журнала.
        :raises ValueError: Запись повреждена или нарушен порядок записей.
        :raises OSError: Журнал недоступен для чтения.
        """
        previous = "genesis"
        try:
            stream = self.log_file.open("rb")
        except FileNotFoundError:
            return previous

        with stream:
            for number, line in enumerate(stream, 1):
                try:
                    record = json.loads(line.decode("utf-8"))
                    if not isinstance(record, dict):
                        raise ValueError("ожидался объект JSON")

                    if record.get("prev_hmac") != previous:
                        raise ValueError(
                            "неверная ссылка на предыдущую запись"
                        )

                    signature = record.pop("hmac", None)
                    if (
                        not isinstance(signature, str)
                        or not signature.isascii()
                    ):
                        raise ValueError("некорректная подпись")

                    expected = self._digest(record)
                    if not hmac.compare_digest(signature, expected):
                        raise ValueError("подпись не совпадает")

                    previous = signature
                except ValueError as exc:
                    raise ValueError(f"Строка {number}: {exc}") from exc

        return previous

    def _digest(self, payload: dict) -> str:
        """Вычисляет HMAC-SHA256 события.

        :param payload: Поля события, включая prev_hmac и исключая hmac.
        :returns: Подпись в шестнадцатеричном представлении.
        """
        data = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        return hmac.new(
            self.master_key, data.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def sign(self, event_data: dict) -> dict:
        """Добавляет подпись к событию и обновляет состояние цепочки.

        :param event_data: Изменяемый словарь события.
        :returns: Тот же словарь с заполненными полями prev_hmac и hmac.
        """
        event_data["prev_hmac"] = self.last_hmac
        payload = {
            key: value for key, value in event_data.items() if key != "hmac"
        }
        signature = self._digest(payload)
        event_data["hmac"] = signature
        self.last_hmac = signature
        return event_data
