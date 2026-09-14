"""Головний файл для демонстрації роботи лабораторної №1."""

import os
import sys

# Додаємо корінь проєкту, щоб спрацювали імпорти нижче.
sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from labs.lab01 import task1, task2, task3
from shared.student import (
    GROUP_NAME,
    STUDENT_NAME,
    VARIANT_NUMBER,
)


def main():
    """Запустити всі три завдання лабораторної роботи."""
    print("#" * 70)
    print("ЛАБОРАТОРНА РОБОТА №1")
    print(f"Виконав: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("#" * 70)

    print("\n>>> ЗАВДАННЯ 1 <<<\n")
    task1.main()

    print("\n>>> ЗАВДАННЯ 2 <<<\n")
    task2.main()

    print("\n>>> ЗАВДАННЯ 3 <<<\n")
    task3.main()


if __name__ == "__main__":
    main()
