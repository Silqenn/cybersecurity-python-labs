"""Завдання 3: хешування sha512, CSV-база та JSON-логування (варіант 4)."""

import csv
import functools
import hashlib
import json
import os
import sys
from datetime import datetime

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import STUDENT_NAME, VARIANT_NUMBER  # noqa: E402

# Параметри варіанту 4.
HASH_ALGORITHM = "sha512"
MIN_PASSWORD_LENGTH = 14

# Персональна сіль: номер варіанту, доповнений зліва нулями до 5 символів.
PERSONAL_SALT = str(VARIANT_NUMBER).zfill(5)

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
USERS_CSV = os.path.join(DATA_DIR, "users.csv")
LOG_JSON = os.path.join(DATA_DIR, "log.json")

# Десять користувачів для реєстрації. Паролі довші за MIN_PASSWORD_LENGTH,
# окрім останнього — він навмисно короткий для демонстрації ValidationError.
USERS_TO_REGISTER = (
    ("ciso_office", "Executive@Secur1ty"),
    ("threat_hunter", "Hunt1ng@Threats!"),
    ("junior_dev", "JuniorD3v@Code2023"),
    ("visitor_acc", "V1sitor@Portal777"),
    ("legacy_sys", "L3gacy@SystemKey1"),
    ("soc_analyst", "S0C@Analysis2023!"),
    ("net_engineer", "Netw0rk@Engineer1"),
    ("audit_lead", "Aud1t@LeadAccess9"),
    ("crypto_admin", "Crypt0@AdminKeys5"),
    ("short_user", "Short1@"),
)


class ValidationError(Exception):
    """Виняток порушення правил валідації пароля."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повернути шістнадцятковий sha512-хеш від пароля та солі."""
    if not password or not salt:
        raise ValueError("Пароль та сіль не можуть бути порожніми")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль коротший за {MIN_PASSWORD_LENGTH} символів"
        )
    hasher = hashlib.new(HASH_ALGORITHM)
    hasher.update((password + salt).encode("utf-8"))
    return hasher.hexdigest()


def create_user(username, password):
    """Створити запис користувача у форматі (логін, хеш)."""
    hash_value = generate_hash(password, PERSONAL_SALT)
    return (username, hash_value)


def create_users(users_list):
    """Зареєструвати користувачів і записати базу у CSV-файл."""
    os.makedirs(DATA_DIR, exist_ok=True)
    created = []
    for username, password in users_list:
        try:
            created.append(create_user(username, password))
        except ValidationError as error:
            print(f"  [ПРОПУЩЕНО] {username}: {error}")
        except ValueError as error:
            print(f"  [ПОМИЛКА] {username}: {error}")

    try:
        with open(USERS_CSV, "w", newline="", encoding="utf-8") as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(["username", "password_hash"])
            writer.writerows(created)
    except PermissionError as error:
        print(f"Немає прав на запис CSV: {error}")
    except OSError as error:
        print(f"Помилка запису CSV: {error}")

    return created


def read_users_db():
    """Зчитати базу користувачів із CSV у список кортежів."""
    users_db = []
    try:
        with open(USERS_CSV, newline="", encoding="utf-8") as csv_file:
            reader = csv.reader(csv_file)
            next(reader, None)  # Пропустити рядок заголовків.
            for row in reader:
                if len(row) == 2:
                    users_db.append((row[0], row[1]))
    except FileNotFoundError:
        print(f"Файл бази не знайдено: {USERS_CSV}")
    except PermissionError as error:
        print(f"Немає прав на читання CSV: {error}")
    except OSError as error:
        print(f"Помилка читання CSV: {error}")
    return users_db


def print_users_db(users_db):
    """Вивести базу користувачів у вигляді таблиці."""
    print(f"{'№':<4}{'Логін':<18}{'Хеш пароля (перші 48 символів)':<50}")
    print("-" * 72)
    for number, (username, hash_value) in enumerate(users_db, start=1):
        print(f"{number:<4}{username:<18}{hash_value[:48]}...")
    print("-" * 72)
    print(f"Всього записів: {len(users_db)}")


def write_log_entry(entry):
    """Дописати подію у JSON-журнал."""
    os.makedirs(DATA_DIR, exist_ok=True)
    events = []
    try:
        with open(LOG_JSON, encoding="utf-8") as json_file:
            events = json.load(json_file)
        if not isinstance(events, list):
            events = []
    except FileNotFoundError:
        events = []
    except json.JSONDecodeError:
        events = []
    except OSError as error:
        print(f"Помилка читання журналу: {error}")

    events.append(entry)

    try:
        with open(LOG_JSON, "w", encoding="utf-8") as json_file:
            json.dump(events, json_file, ensure_ascii=False, indent=2)
    except PermissionError as error:
        print(f"Немає прав на запис журналу: {error}")
    except OSError as error:
        print(f"Помилка запису журналу: {error}")


def log_event(func):
    """Декоратор: записати кожну спробу входу у файл log.json."""

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        username = args[0] if args else kwargs.get("username", "")
        try:
            result = func(*args, **kwargs)
        except (ValueError, ValidationError):
            write_log_entry(build_entry(username, "failure", args[1:], kwargs))
            raise
        write_log_entry(
            build_entry(
                username,
                "success" if result else "failure",
                args[1:],
                kwargs,
            )
        )
        return result

    return wrapper


def build_entry(username, result, args, kwargs):
    """Сформувати запис події для журналу."""
    return {
        "event": "login",
        "user": username,
        "result": result,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        # Паролі у журнал не потрапляють — зберігаємо лише їхню кількість.
        "args": ["***" for _ in args],
        "kwargs": {key: "***" for key in kwargs},
    }


@log_event
def login(username: str, password: str) -> bool:
    """Перевірити логін і пароль користувача за базою users_db."""
    if not username or not password:
        raise ValueError("Логін та пароль не можуть бути порожніми")

    users_db = read_users_db()
    stored_hash = None
    for db_username, db_hash in users_db:
        if db_username == username:
            stored_hash = db_hash
            break

    if stored_hash is None:
        return False

    return generate_hash(password, PERSONAL_SALT) == stored_hash


def demo_logins():
    """Продемонструвати успішні та невдалі спроби входу."""
    attempts = [
        ("ciso_office", "Executive@Secur1ty"),  # Правильний пароль.
        ("ciso_office", "WrongPassword123!"),  # Невірний пароль.
        ("unknown_user", "SomePassword2023!"),  # Немає в базі.
        ("junior_dev", "Short1@"),  # Закороткий пароль.
        ("", "JuniorD3v@Code2023"),  # Порожній логін.
    ]

    for username, password in attempts:
        label = username if username else "(порожній)"
        try:
            result = login(username, password)
            status = "УСПІХ" if result else "ВІДМОВА"
            print(f"  login({label:<14}) -> {status}")
        except ValidationError as error:
            print(f"  login({label:<14}) -> ValidationError: {error}")
        except ValueError as error:
            print(f"  login({label:<14}) -> ValueError: {error}")


def main():
    """Точка входу завдання 3."""
    print("=" * 72)
    print("ЗАВДАННЯ 3: ХЕШУВАННЯ, CSV-БАЗА ТА JSON-ЛОГУВАННЯ")
    print(f"Студент: {STUDENT_NAME} | Варіант: {VARIANT_NUMBER}")
    print(
        f"Алгоритм: {HASH_ALGORITHM} | Сіль: {PERSONAL_SALT} | "
        f"Мін. довжина: {MIN_PASSWORD_LENGTH}"
    )
    print("=" * 72)

    print("\n[1] Реєстрація користувачів:")
    created = create_users(USERS_TO_REGISTER)
    print(f"  Зареєстровано {len(created)} із {len(USERS_TO_REGISTER)}")

    print("\n[2] База користувачів із users.csv:")
    users_db = read_users_db()
    print_users_db(users_db)

    print("\n[3] Спроби автентифікації:")
    demo_logins()

    print(f"\n[4] Журнал подій записано у {LOG_JSON}")


if __name__ == "__main__":
    main()
