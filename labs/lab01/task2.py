"""Завдання 2: багаторівнева система контролю доступу (варіант 4)."""

import os
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import STUDENT_NAME, VARIANT_NUMBER  # noqa: E402

# Вхідні дані варіанту 4.
USERS = {
    "ciso_office": {
        "role": "ciso",
        "clearance": 4,
        "department": "Executive",
        "active": True,
    },
    "threat_hunter": {
        "role": "threat_analyst",
        "clearance": 3,
        "department": "Threat Intel",
        "active": True,
    },
    "junior_dev": {
        "role": "junior_developer",
        "clearance": 2,
        "department": "Development",
        "active": True,
    },
    "visitor_acc": {
        "role": "visitor",
        "clearance": 1,
        "department": "Guest",
        "active": True,
    },
    "legacy_sys": {
        "role": "legacy",
        "clearance": 2,
        "department": "Legacy",
        "active": False,
    },
}

RESOURCES = [
    ("threat_intelligence", 4),
    ("malware_samples", 3),
    ("coding_guidelines", 2),
    ("visitor_wifi", 1),
    ("strategic_plans", 4),
    ("demo_environment", 1),
    ("risk_assessments", 3),
    ("crypto_keys", 4),
    ("api_documentation", 2),
    ("guest_portal", 1),
]

SECURITY_LEVELS = ("Guest", "Employee", "Privileged", "Executive")

BLOCKED_USERS = {"legacy_sys", "malicious_user", "expired_guest"}


def level_name(level):
    """Повернути текстову назву рівня безпеки за його номером (1-4)."""
    if 1 <= level <= len(SECURITY_LEVELS):
        return SECURITY_LEVELS[level - 1]
    return "Unknown"


def print_resources():
    """Вивести список ресурсів із текстовими рівнями безпеки."""
    print("=" * 72)
    print("РЕСУРСИ СИСТЕМИ")
    print("=" * 72)
    print(f"{'№':<4}{'Ресурс':<28}{'Рівень':<8}{'Назва рівня':<24}")
    print("-" * 72)
    for number, (name, level) in enumerate(RESOURCES, start=1):
        print(f"{number:<4}{name:<28}{level:<8}{level_name(level):<24}")
    print("-" * 72)


def check_access(username, resource_name, resource_level):
    """Перевірити доступ користувача до ресурсу.

    Повертає кортеж (рішення, причина).
    """
    user = USERS.get(username)
    if user is None:
        return "DENY", "User not found"
    if username in BLOCKED_USERS:
        return "DENY", "User is blocked"
    if not user["active"]:
        return "DENY", "Account inactive"
    if user["clearance"] >= resource_level:
        return "ALLOW", ""
    return "DENY", "Insufficient clearance"


def print_access_matrix():
    """Вивести результати перевірки доступу для всіх пар користувач-ресурс."""
    print()
    print("=" * 72)
    print("МАТРИЦЯ ДОСТУПУ")
    print("=" * 72)
    allowed = 0
    denied = 0
    for username in USERS:
        for resource_name, resource_level in RESOURCES:
            decision, reason = check_access(
                username, resource_name, resource_level
            )
            if decision == "ALLOW":
                allowed += 1
                suffix = "ALLOW"
            else:
                denied += 1
                suffix = f"DENY ({reason})"
            print(f"user={username} resource={resource_name} -> {suffix}")
        print("-" * 72)
    print(f"Разом: дозволено {allowed}, відмовлено {denied}")


def main():
    """Точка входу завдання 2."""
    print(f"Студент: {STUDENT_NAME} | Варіант: {VARIANT_NUMBER}")
    print_resources()
    print_access_matrix()


if __name__ == "__main__":
    main()
