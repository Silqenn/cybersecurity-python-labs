"""Завдання 1: комплексний аналізатор надійності паролів."""

import os
import random
import string
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import STUDENT_NAME, VARIANT_NUMBER

# Вхідні дані варіанту 4.
passwords = [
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
criteria = {
    "min_length": 7,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
forbidden_passwords = {"pass", "root", "user", "1234", "admin123", "password"}


def add_duplicates(password_list):
    """Додати в кінець списку дублікати 3 випадкових паролів."""
    indexes = random.sample(range(len(password_list)), 3)
    for index in indexes:
        password_list.append(password_list[index])
    return password_list


def evaluate_password(password, password_list):
    """Оцінити надійність пароля за алгоритмом із завдання."""
    # Заборонений: у списку заборонених або закороткий.
    if password in forbidden_passwords:
        return "Заборонений"
    if len(password) < criteria["min_length"]:
        return "Заборонений"

    has_digit = any(char.isdigit() for char in password)
    has_upper = any(char.isupper() for char in password)
    has_special = any(char in string.punctuation for char in password)
    has_lower = any(char.islower() for char in password)

    # Всі критерії безпеки: довжина, цифра, велика літера, спецсимвол.
    all_criteria = has_digit and has_upper and has_special

    if all_criteria:
        # Дуже сильний: довгий та унікальний у всьому списку.
        is_long = len(password) >= criteria["min_length"] + 4
        is_unique = password_list.count(password) == 1
        if is_long and is_unique:
            return "Дуже сильний"
        return "Сильний"

    # Середній: відповідає довжині та деяким критеріям з різних груп.
    if has_digit or has_upper or has_special:
        return "Середній"

    # Слабкий: виконує хоча б один критерій безпеки.
    if has_lower:
        return "Слабкий"

    return "Слабкий"


def print_report(password_list):
    """Вивести результат аналізу у табличному форматі."""
    print("=" * 70)
    print("АНАЛІЗАТОР НАДІЙНОСТІ ПАРОЛІВ")
    print(f"Студент: {STUDENT_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("=" * 70)
    print(f"{'№':<4}{'Пароль':<20}{'Довжина':<10}{'Оцінка':<16}")
    print("-" * 70)

    for number, password in enumerate(password_list, start=1):
        verdict = evaluate_password(password, password_list)
        print(f"{number:<4}{password:<20}{len(password):<10}{verdict:<16}")

    print("-" * 70)


def main():
    """Точка входу завдання 1."""
    extended = add_duplicates(passwords)
    print_report(extended)


if __name__ == "__main__":
    main()
