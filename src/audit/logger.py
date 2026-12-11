"""Файловые журналы приложения."""

from __future__ import annotations

import json
import logging
import uuid
from threading import Lock
from datetime import datetime, timezone
from pathlib import Path

from .hmac_chain import HMACChainManager


class AuditLogger:
    """Ведёт журналы аудита, безопасности и системных событий."""

    def __init__(self, master_key_path, log_dir):
        """Создаёт журналы и загружает ключ подписи.

        :param master_key_path: Путь к файлу ключа.
        :param log_dir: Каталог журналов.
        """
        self._audit_lock = Lock()
        self.master_key_path = Path(master_key_path)
        self.log_dir = Path(log_dir)
        audit_dir = self.log_dir / "audit"
        security_dir = self.log_dir / "security"
        system_dir = self.log_dir / "system"
        for d in (audit_dir, security_dir, system_dir):
            d.mkdir(parents=True, exist_ok=True)

        self._audit_path = audit_dir / "audit.log"
        self._security_path = security_dir / "security.log"
        self._system_path = system_dir / "system.log"
        master_key_bytes = self.master_key_path.read_bytes()
        if len(master_key_bytes) != 32:
            raise ValueError("Ключ аудита должен содержать 32 байта")
        self.chain_manager = HMACChainManager(
            master_key=master_key_bytes,
            log_file=self._audit_path,
        )
        json_fmt = logging.Formatter("%(message)s")
        uniq = uuid.uuid4().hex[:8]

        self.audit_logger = self._make_logger(
            f"audit.{uniq}", self._audit_path, json_fmt
        )
        self.security_logger = self._make_logger(
            f"security.{uniq}", self._security_path, json_fmt
        )
        self.system_logger = self._make_logger(
            f"system.{uniq}",
            self._system_path,
            logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"),
        )

    @staticmethod
    def _make_logger(
        name: str, path: Path, formatter: logging.Formatter
    ) -> logging.Logger:
        """Создаёт файловый логгер с указанным форматом.

        :param name: Имя логгера.
        :param path: Путь к файлу журнала.
        :param formatter: Формат записей.
        :returns: Настроенный логгер.
        """
        logger = logging.getLogger(name)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        for h in list(logger.handlers):
            logger.removeHandler(h)
            try:
                h.close()
            except Exception:
                pass
        handler = logging.FileHandler(path, encoding="utf-8")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        return logger

    def log_audit_event(self, actor, action, resource, **extra) -> str:
        """Записывает событие аудита с HMAC-подписью.

        :param actor: Инициатор действия.
        :param action: Выполненное действие.
        :param resource: Затронутый ресурс.
        :param extra: Дополнительные поля события.
        :returns: Идентификатор события.
        """
        event_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()

        data = {
            "timestamp": timestamp,
            "event_id": event_id,
            "actor": actor,
            "action": action,
            "resource": resource,
            **extra,
        }
        # Подпись и запись должны сохранять один порядок при обращении из потоков.
        with self._audit_lock:
            signed = self.chain_manager.sign(data)
            self.audit_logger.info(
                json.dumps(signed, sort_keys=True, ensure_ascii=False)
            )
        return event_id

    def log_security_event(
        self, level, threat_type, source_ip, details
    ) -> None:
        """Записывает событие безопасности в формате JSON.

        :param level: Уровень важности события.
        :param threat_type: Тип угрозы.
        :param source_ip: IP-адрес источника.
        :param details: Описание события.
        """
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "threat_type": threat_type,
            "source_ip": source_ip,
            "details": details,
        }
        msg = json.dumps(record, sort_keys=True, ensure_ascii=False)

        lvl = (level or "").upper()
        if lvl == "CRITICAL":
            self.security_logger.critical(msg)
        elif lvl == "ERROR":
            self.security_logger.error(msg)
        else:
            self.security_logger.warning(msg)

    def get_audit_log_path(self) -> Path:
        """Возвращает путь к журналу аудита.

        :returns: Путь к файлу audit.log.
        """
        return self._audit_path

    def close(self) -> None:
        """Освобождает файловые обработчики после остановки приложения."""
        for logger in (
            self.audit_logger, self.security_logger, self.system_logger
        ):
            for handler in list(logger.handlers):
                logger.removeHandler(handler)
                handler.close()
