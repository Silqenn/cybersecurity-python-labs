"""Завдання 3: хешування, CSV-база та JSON-логування з винятками."""

import csv
import hashlib
import json
import os
import sys
import time

# Додаємо корінь проєкту, щоб спрацював імпорт shared.student.
sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import STUDENT_NAME, VARIANT_NUMBER

# Параметри варіанту 4: алгоритм sha512, мінімальна довжина пароля 14.
MIN_PASSWORD_LENGTH = 14

# Персональна сіль: zfill доповнює нулями зліва, 4 -> "00004".
SALT = str(VARIANT_NUMBER).zfill(5)

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
USERS_FILE = os.path.join(DATA_DIR, "users.csv")
LOG_FILE = os.path.join(DATA_DIR, "log.json")

# Кортеж із 10 користувачів. Усі паролі довші за 14 символів,
# інакше generate_hash викине ValidationError.
users_to_register = (
    ("admin_user", "Adm1n@Password2023"),
    ("ciso_office", "Execut1ve@Secure24"),
    ("threat_hunter", "Hunt1ng@Threats2023"),
    ("junior_dev", "Jun1orDev@Coding99"),
    ("visitor_acc", "V1sitor@Portal2023"),
    ("soc_analyst", "S0C@Analysis2023!!"),
    ("net_engineer", "Netw0rk@Engineer77"),
    ("audit_lead", "Aud1t@LeadAccess55"),
    ("crypto_admin", "Crypt0@AdminKeys33"),
    ("data_officer", "D4ta@OfficerSafe11"),
)

users_db = []


class ValidationError(Exception):
    """Виняток порушення правил валідації пароля."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повернути шістнадцятковий sha512-хеш від пароля та солі."""
    if not password or not salt:
        raise ValueError("Пароль або сіль не можуть бути порожніми")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль коротший за {MIN_PASSWORD_LENGTH} символів"
        )
    # Склеюємо пароль із сіллю, переводимо в байти, хешуємо.
    return hashlib.sha512((password + salt).encode("utf-8")).hexdigest()


def create_user(username, password):
    """Створити запис користувача у форматі (логін, хеш)."""
    return (username, generate_hash(password, SALT))


def create_users(users_list):
    """Створити базу користувачів та записати її у CSV-файл."""
    created = []
    for username, password in users_list:
        created.append(create_user(username, password))

    # exist_ok=True - тека data створюється автоматично.
    os.makedirs(DATA_DIR, exist_ok=True)
    # newline="" обов'язкове для csv на Windows.
    with open(USERS_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerows(created)
    return created


def read_users():
    """Зчитати базу користувачів із CSV та вивести її таблицею."""
    database = []
    with open(USERS_FILE, newline="", encoding="utf-8") as file:
        for row in csv.reader(file):
            if len(row) == 2:
                database.append((row[0], row[1]))

    print(f"{'Логін':<18}{'Хеш пароля':<50}")
    print("-" * 70)
    for username, password_hash in database:
        # Повний хеш sha512 має 128 символів, показуємо частину.
        print(f"{username:<18}{password_hash[:48]}...")
    print("-" * 70)
    return database


def log_event(func):
    """Декоратор: записати спробу входу у файл log.json.

    Логування винесене з login(), щоб функція входу займалася
    тільки входом. Щоб логувати іншу функцію - досить дописати
    над нею @log_event.
    """

    def wrapper(*args, **kwargs):
        username = args[0] if args else ""
        try:
            result = func(*args, **kwargs)
            status = "success" if result else "failure"
        except (ValueError, ValidationError):
            write_log(username, "failure")
            # raise - кидаємо виняток далі, щоб його зловив main.
            raise
        write_log(username, status)
        return result

    return wrapper


def write_log(username, result):
    """Дописати подію авторизації у JSON-журнал."""
    event = {
        "event": "login",
        "user": username,
        "result": result,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "args": [],
        "kwargs": {},
    }

    # Спочатку читаємо старі записи, бо json.dump перезаписує файл.
    events = []
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, encoding="utf-8") as file:
            events = json.load(file)

    events.append(event)
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(LOG_FILE, "w", encoding="utf-8") as file:
        json.dump(events, file, ensure_ascii=False, indent=2)


@log_event
def login(username: str, password: str) -> bool:
    """Перевірити логін та пароль користувача за базою users_db."""
    if not username or not password:
        raise ValueError("Логін або пароль не можуть бути порожніми")

    for db_username, db_hash in users_db:
        if db_username == username:
            # Порівнюємо хеш з хешем - пароль із бази не дістати.
            return generate_hash(password, SALT) == db_hash
    return False


def main():
    """Точка входу завдання 3."""
    global users_db

    print("=" * 70)
    print("ХЕШУВАННЯ, CSV-БАЗА ТА JSON-ЛОГУВАННЯ")
    print(f"Студент: {STUDENT_NAME}")
    print(f"Варіант: {VARIANT_NUMBER} | Алгоритм: sha512 | Сіль: {SALT}")
    print("=" * 70)

    # Ловимо конкретні винятки, а не загальний except Exception.
    try:
        created = create_users(users_to_register)
        print(f"Зареєстровано користувачів: {len(created)}\n")

        users_db = read_users()

        print("\nСпроби входу:")
        ok = login("admin_user", "Adm1n@Password2023")
        print(f"  admin_user (вірний пароль):  {ok}")
        wrong = login("admin_user", "WrongPassword2023")
        print(f"  admin_user (невірний):       {wrong}")
        missing = login("unknown", "SomePassword2023")
        print(f"  unknown (немає в базі):      {missing}")

        login("junior_dev", "Short1@")
    except FileNotFoundError as error:
        print(f"Файл не знайдено: {error}")
    except PermissionError as error:
        print(f"Немає прав доступу: {error}")
    except ValidationError as error:
        print(f"  junior_dev (закороткий):     ValidationError: {error}")
    except ValueError as error:
        print(f"Помилка значення: {error}")
    except OSError as error:
        print(f"Помилка вводу-виводу: {error}")

    try:
        login("", "Adm1n@Password2023")
    except ValueError as error:
        print(f"  порожній логін:              ValueError: {error}")

    print(f"\nЖурнал подій: {LOG_FILE}")


if __name__ == "__main__":
    main()
