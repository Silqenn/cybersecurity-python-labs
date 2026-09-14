"""Завдання 2: багаторівнева система контролю доступу."""

import os
import sys

# Додаємо корінь проєкту, щоб спрацював імпорт shared.student.
sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import STUDENT_NAME, VARIANT_NUMBER

# Вхідні дані варіанту 4.
# Словник словників: доступ за логіном за O(1).
users = {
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
resources = [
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
# Кортеж (tuple): рівні безпеки - константа, змінювати не можна.
security_levels = ("Guest", "Employee", "Privileged", "Executive")
# Множина (set): потрібна лише перевірка "чи є користувач у списку".
blocked_users = {"legacy_sys", "malicious_user", "expired_guest"}


def print_resources():
    """Вивести ресурси з текстовими назвами рівнів безпеки."""
    print("=" * 70)
    print("РЕСУРСИ СИСТЕМИ")
    print("=" * 70)
    for name, level in resources:
        # Рівні нумеруються з 1, індекси кортежу - з 0.
        print(f"{name:<28}{security_levels[level - 1]}")
    print("-" * 70)


def check_access(username, resource_level):
    """Перевірити доступ користувача до ресурсу заданого рівня."""
    # Порядок перевірок важливий: від найгіршого випадку до дозволу.
    if username not in users:
        return "DENY", "User not found"
    if username in blocked_users:
        return "DENY", "User is blocked"
    if not users[username]["active"]:
        return "DENY", "Account inactive"
    if users[username]["clearance"] >= resource_level:
        return "ALLOW", ""
    return "DENY", "Insufficient clearance"


def print_access_results():
    """Вивести результати перевірки доступу для всіх користувачів."""
    print()
    print("=" * 70)
    print("ПЕРЕВІРКА ДОСТУПУ")
    print("=" * 70)
    # Вкладений цикл: 5 користувачів x 10 ресурсів = 50 перевірок.
    for username in users:
        for resource_name, resource_level in resources:
            decision, reason = check_access(username, resource_level)
            if decision == "ALLOW":
                result = "ALLOW"
            else:
                result = f"DENY ({reason})"
            print(f"user={username} resource={resource_name} -> {result}")
        print("-" * 70)


def main():
    """Точка входу завдання 2."""
    print(f"Студент: {STUDENT_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print_resources()
    print_access_results()


if __name__ == "__main__":
    main()
