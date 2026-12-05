import secrets
from datetime import datetime, timedelta, timezone

import jwt


class Session:
    """Подписывает и проверяет JWT для сессии администратора."""

    def __init__(self) -> None:
        """Создаёт случайный ключ подписи для этого экземпляра."""
        self._key = secrets.token_bytes(32)

    def sign(self) -> str:
        """Подписывает JWT со сроком действия 3600 секунд.

        @return: Подписанный JWT сессии администратора.
        """
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=3600)
        return jwt.encode(
            {"exp": expires_at, "is_admin": True},
            self._key,
            algorithm="HS256",
        )

    def verify(self, token: str) -> bool:
        """Проверяет подпись, срок действия JWT и признак администратора.

        @param token: JWT сессии администратора.
        @return: C{True}, для действующего JWT администратора, иначе C{False}.
        """
        try:
            claims = jwt.decode(
                token,
                self._key,
                algorithms=["HS256"],
                options={"require": ["exp", "is_admin"]},
            )
        except jwt.InvalidTokenError:
            return False

        return claims["is_admin"] is True
