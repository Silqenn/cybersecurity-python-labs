"""Головний файл лабораторної роботи №1: демонстрація всіх трьох завдань."""

import os
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from labs.lab01 import task1, task2, task3  # noqa: E402
from shared.student import (  # noqa: E402
    GROUP_NAME,
    STUDENT_NAME,
    VARIANT_NUMBER,
)


def print_header():
    """Вивести шапку з даними студента."""
    print("#" * 72)
    print("ЛАБОРАТОРНА РОБОТА №1")
    print("Основи розробки на Python, Git та стандарти стилю коду")
    print(f"Виконав: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("#" * 72)


def main():
    """Послідовно запустити всі завдання лабораторної роботи."""
    print_header()

    print("\n\n>>> ЗАВДАННЯ 1 <<<\n")
    task1.main()

    print("\n\n>>> ЗАВДАННЯ 2 <<<\n")
    task2.main()

    print("\n\n>>> ЗАВДАННЯ 3 <<<\n")
    task3.main()

    print("\n" + "#" * 72)
    print("РОБОТУ ЗАВЕРШЕНО")
    print("#" * 72)


if __name__ == "__main__":
    main()
