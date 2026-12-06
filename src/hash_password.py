from getpass import getpass

import bcrypt


def generate_password_hash(password: str) -> str:
    """Генерирует bcrypt-хеш пароля со случайной солью.

    @param password: Пароль в виде строки.
    @return: bcrypt-хеш в виде строки ASCII.
    """
    password_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt()
    password_hash = bcrypt.hashpw(password_bytes, salt)
    return password_hash.decode("ascii")


password = getpass("Пароль админа: ")
password_hash = generate_password_hash(password)
print(password_hash)
