"""Завдання 1. Модель користувача, сеансу та журналу аудиту."""

import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import ClassVar

PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16
SESSION_TIMEOUT_SEC = 900

# Локальна частина: латинська літера + ще 2–63 символи [A-Za-z0-9_]
EMAIL_PATTERN = re.compile(
    r"[A-Za-z][A-Za-z0-9_]{2,63}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+"
)


def utc_now() -> datetime:
    """Поточний час UTC з часовим поясом."""
    return datetime.now(timezone.utc)


class User:
    """Користувач системи з захищеним зберіганням пароля."""

    def __init__(self, username: str, email: str, role: str = "user"):
        self.username = username
        self.email = email
        self.role = role
        self.active = True
        # Два підкреслення: name mangling, ззовні доступу немає
        self.__password_hash: bytes | None = None
        self.__password_salt: bytes | None = None

    @property
    def email(self) -> str:
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний email: {value!r}")
        self._email = value

    @staticmethod
    def _hash(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )

    def set_password(self, password: str) -> None:
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль не може бути порожнім")
        # Нова випадкова сіль для кожного пароля
        self.__password_salt = os.urandom(SALT_SIZE)
        self.__password_hash = self._hash(password, self.__password_salt)

    def check_password(self, password: str) -> bool:
        if self.__password_hash is None or self.__password_salt is None:
            return False
        candidate = self._hash(password, self.__password_salt)
        # Порівняння за сталий час, без витоку через таймінг
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        self.active = False

    def __str__(self) -> str:
        status = "активний" if self.active else "деактивований"
        return f"{self.username} <{self.email}> [{self.role}, {status}]"


class Admin(User):
    """Адміністратор: користувач із набором дозволів."""

    def __init__(
        self,
        username: str,
        email: str,
        permissions: set[str] | None = None,
    ):
        super().__init__(username, email, role="admin")
        # None замість set() у сигнатурі: змінюваний аргумент спільний
        self.permissions: set[str] = set(permissions or ())

    def grant_permission(self, permission: str) -> None:
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def __str__(self) -> str:
        perms = ", ".join(sorted(self.permissions)) or "немає"
        return f"{super().__str__()} права: {perms}"


class Session:
    """Сеанс користувача з часом входу та останньої активності."""

    def __init__(self, ip: str):
        self.ip = ip
        self.login_time = utc_now()
        self.last_activity = self.login_time

    def touch(self) -> None:
        self.last_activity = utc_now()

    def is_active(self, timeout_sec: int) -> bool:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним")
        idle = utc_now() - self.last_activity
        return idle <= timedelta(seconds=timeout_sec)


@dataclass(frozen=True)
class AuditEntry:
    """Один запис журналу аудиту."""

    username: str
    action: str
    timestamp: datetime = field(default_factory=utc_now)

    def __str__(self) -> str:
        time = self.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
        return f"{time} | {self.username:<8} | {self.action}"


class AuditLog:
    """Журнал подій безпеки (без паролів)."""

    def __init__(self):
        self.entries: list[AuditEntry] = []

    def add_log(self, username: str, action: str) -> None:
        self.entries.append(AuditEntry(username, action))

    def show_all(self) -> None:
        for entry in self.entries:
            print(f"  {entry}")


class UserAccount:
    """Обліковий запис: композиція User, Session та AuditLog."""

    # Дозволені ключі для account[...] і їхні типи
    _FIELDS: ClassVar[dict[str, type]] = {
        "user": User,
        "session": Session,
        "audit_log": AuditLog,
    }

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        audit_log: AuditLog | None = None,
    ):
        self.user = user
        self.session = session
        self.audit_log = audit_log if audit_log is not None else AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        ok = (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        )
        if not ok:
            self.audit_log.add_log(username, "login_failure")
            return False
        self.session = Session(ip)
        self.session.touch()
        self.audit_log.add_log(username, "login_success")
        return True

    def is_authenticated(self) -> bool:
        # Лише перевірка: touch() тут не викликаємо
        return self.session is not None and self.session.is_active(SESSION_TIMEOUT_SEC)

    def logout(self) -> None:
        if self.session is not None:
            self.session = None
            self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key: str):
        if key not in self._FIELDS:
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key: str, value) -> None:
        if key not in self._FIELDS:
            raise KeyError(key)
        expected = self._FIELDS[key]
        allow_none = key == "session" and value is None
        if not allow_none and not isinstance(value, expected):
            raise TypeError(f"{key} має бути {expected.__name__}")
        setattr(self, key, value)


def run_demo() -> None:
    """Сценарій демонстрації для команди `demo`."""
    print("=== 1. Користувач і вхід ===")
    alice = User("alice", "alice_dev@example.com")
    alice.set_password("Str0ng!Pass")
    account = UserAccount(alice)
    print(f"Створено: {alice}")
    print(f"Невірний пароль -> {account.login('alice', 'qwerty', '10.0.0.5')}")
    print(f"Вірний пароль   -> {account.login('alice', 'Str0ng!Pass', '10.0.0.5')}")
    print(f"Автентифікований: {account.is_authenticated()}")

    print("\n=== 2. Зміна email з валідацією ===")
    alice.email = "alice_new@corp.example.org"
    print(f"Новий email: {alice.email}")
    for bad in ("1alice@example.com", "al@example.com", "alice@localhost"):
        try:
            alice.email = bad
        except ValueError as error:
            print(f"Відхилено: {error}")

    print("\n=== 3. Права адміністратора ===")
    admin = Admin("root_adm", "root_adm@example.com", {"read_logs"})
    admin.grant_permission("manage_users")
    admin.grant_permission("delete_logs")
    admin.revoke_permission("delete_logs")
    print(admin)
    print(f"manage_users: {admin.has_permission('manage_users')}")
    print(f"delete_logs:  {admin.has_permission('delete_logs')}")

    print("\n=== 4. Доступ через account[...] ===")
    print(f"account['user'] -> {account['user']}")
    try:
        account["password_hash"]
    except KeyError as error:
        print(f"KeyError: {error} (хеш і сіль недоступні)")
    try:
        account["user"] = "not a user"
    except TypeError as error:
        print(f"TypeError: {error}")

    print("\n=== 5. Завершення сеансу за таймаутом ===")
    # Імітуємо простій 901 с, щоб не чекати 15 хвилин
    account.session.last_activity -= timedelta(seconds=SESSION_TIMEOUT_SEC + 1)
    print(f"Після 901 с простою автентифікований: {account.is_authenticated()}")

    print("\n=== 6. Повторний вхід і вихід ===")
    print(f"Вхід -> {account.login('alice', 'Str0ng!Pass', '10.0.0.5')}")
    account.logout()
    print(f"Після logout автентифікований: {account.is_authenticated()}")
    alice.deactivate()
    print(f"Вхід деактивованого -> {account.login('alice', 'Str0ng!Pass', '10.0.0.5')}")

    print("\n=== 7. Журнал аудиту ===")
    account.audit_log.show_all()
