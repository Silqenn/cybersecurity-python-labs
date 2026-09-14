"""Завдання 1: комплексний аналізатор надійності паролів (варіант 4)."""

import os
import random
import string
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import STUDENT_NAME, VARIANT_NUMBER  # noqa: E402

# Вхідні дані варіанту 4.
PASSWORDS = [
    "Security@2023",
    "pass",
    "MyStr0ng#Key",
    "root",
    "Advanc3d@Pass",
    "user",
    "Protec7!Pass",
    "1234",
    "Elite@Secur1ty",
    "admin123",
]

CRITERIA = {
    "min_length": 7,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}

FORBIDDEN_PASSWORDS = {"pass", "root", "user", "1234", "admin123", "password"}

SPECIAL_CHARS = set(string.punctuation)

# Кількість дублікатів, які додаються для імітації повторного використання.
DUPLICATES_COUNT = 3


def add_duplicates(passwords, count=DUPLICATES_COUNT):
    """Додати в кінець списку дублікати випадкових паролів."""
    extended = list(passwords)
    indexes = [random.randint(0, len(passwords) - 1) for _ in range(count)]
    for index in indexes:
        extended.append(passwords[index])
    return extended, indexes


def check_criteria(password):
    """Повернути словник виконаних критеріїв безпеки для пароля."""
    return {
        "length": len(password) >= CRITERIA["min_length"],
        "digit": any(char.isdigit() for char in password),
        "upper": any(char.isupper() for char in password),
        "special": any(char in SPECIAL_CHARS for char in password),
        "lower": any(char.islower() for char in password),
    }


def is_unique(password, passwords):
    """Перевірити, чи пароль трапляється у списку рівно один раз."""
    return passwords.count(password) == 1


def evaluate_password(password, passwords):
    """Оцінити надійність пароля за алгоритмом із методички."""
    if password in FORBIDDEN_PASSWORDS:
        return "Заборонений"
    if len(password) < CRITERIA["min_length"]:
        return "Заборонений"

    checks = check_criteria(password)
    # Основні критерії безпеки: довжина, цифра, велика літера, спецсимвол.
    main_checks = [
        checks["length"],
        checks["digit"],
        checks["upper"],
        checks["special"],
    ]

    if not all(main_checks):
        # Хоча б один критерій виконано — слабкий або середній пароль.
        if checks["length"] and any(main_checks[1:]):
            return "Середній"
        return "Слабкий"

    long_enough = len(password) >= CRITERIA["min_length"] + 4
    if long_enough and is_unique(password, passwords):
        return "Дуже сильний"
    return "Сильний"


def print_report(passwords, duplicate_indexes):
    """Вивести результат аналізу у табличному форматі."""
    print("=" * 72)
    print("ЗАВДАННЯ 1: АНАЛІЗАТОР НАДІЙНОСТІ ПАРОЛІВ")
    print(f"Студент: {STUDENT_NAME} | Варіант: {VARIANT_NUMBER}")
    print(f"Мінімальна довжина за критеріями: {CRITERIA['min_length']}")
    print(f"Продубльовано індекси: {duplicate_indexes}")
    print("=" * 72)

    header = f"{'№':<4}{'Пароль':<20}{'Дов.':<6}{'Крит.':<8}{'Оцінка':<16}"
    print(header)
    print("-" * 72)

    for number, password in enumerate(passwords, start=1):
        checks = check_criteria(password)
        flags = ""
        flags += "D" if checks["digit"] else "-"
        flags += "U" if checks["upper"] else "-"
        flags += "S" if checks["special"] else "-"
        flags += "L" if checks["lower"] else "-"
        verdict = evaluate_password(password, passwords)
        print(
            f"{number:<4}{password:<20}{len(password):<6}{flags:<8}{verdict:<16}"
        )

    print("-" * 72)
    print(
        "Позначки критеріїв: D - цифра, U - велика літера, "
        "S - спецсимвол, L - мала літера"
    )


def main():
    """Точка входу завдання 1."""
    extended_passwords, duplicate_indexes = add_duplicates(PASSWORDS)
    print_report(extended_passwords, duplicate_indexes)


if __name__ == "__main__":
    main()
