"""Цепочка подписей HMAC-SHA256 для событий аудита."""

import hashlib
import hmac
import json
from pathlib import Path


class HMACChainManager:
    """Хранит состояние цепочки HMAC и подписывает события."""

    def __init__(self, master_key: bytes, log_file: Path):
        """Загружает состояние цепочки из журнала.

        @param master_key: Ключ HMAC в байтах.
        @param log_file: Путь к журналу аудита.
        """
        self.master_key = master_key
        self.log_file = log_file
        self.last_hmac = self._load_last_hmac()

    def _load_last_hmac(self) -> str:
        """Читает подпись последней записи для продолжения цепочки.

        @return: Последняя подпись или genesis, если запись недоступна.
        """
        if not self.log_file.exists():

            return "genesis"
        try:
            with open(self.log_file, "r", encoding="utf-8") as f:
                lines = f.readlines()
            if len(lines) == 0:
                return "genesis"
            last_line = lines[-1]
            last_line = last_line.strip()
            if len(last_line) == 0:
                return "genesis"
            last_entry = json.loads(last_line)
            last_hmac_value = last_entry.get("hmac", "genesis")
            return last_hmac_value
        except Exception as e:
            print(e)
            return "genesis"

    def sign(self, event_data: dict) -> dict:
        """Добавляет подпись к событию и обновляет состояние цепочки.

        @param event_data: Изменяемый словарь события.
        @return: Исходный словарь с полями prev_hmac и hmac.
        """
        event_data["prev_hmac"] = self.last_hmac
        data_to_hash = {}
        for key, value in event_data.items():
            if key != "hmac":
                data_to_hash[key] = value
        canonical_json = json.dumps(
            data_to_hash,
            sort_keys=True,
            ensure_ascii=False
        )
        data_bytes = canonical_json.encode("utf-8")
        hmac_object = hmac.new(
            self.master_key,
            data_bytes,
            hashlib.sha256
        )
        hmac_hex = hmac_object.hexdigest()
        event_data["hmac"] = hmac_hex
        self.last_hmac = hmac_hex
        return event_data
