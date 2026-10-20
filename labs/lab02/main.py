"""Лабораторна №2: команди demo (завдання 1) та analyze (завдання 2)."""

import argparse
import logging
import sys
from pathlib import Path

from labs.lab02 import task1, task2
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def positive_int(value: str) -> int:
    """Тип для argparse: ціле число більше нуля."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"не ціле число: {value!r}") from None
    if number <= 0:
        raise argparse.ArgumentTypeError(f"має бути > 0, отримано {number}")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description="ЛР №2: ООП і утиліта виявлення підбору паролів SSH",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("demo", help="демонстрація класів завдання 1")

    analyze = commands.add_parser(
        "analyze", help="аналіз auth.log (завдання 2, варіант 4)"
    )
    analyze.add_argument(
        "--auth-log", type=Path, required=True, help="шлях до auth.log"
    )
    analyze.add_argument(
        "--threshold",
        type=positive_int,
        default=5,
        help="тривога, якщо невдалих спроб більше за поріг (за замовч.: 5)",
    )
    analyze.add_argument(
        "--window-min",
        type=positive_int,
        default=5,
        help="часове вікно в хвилинах (за замовч.: 5)",
    )
    analyze.add_argument("--output-json", type=Path, help="куди зберегти JSON-звіт")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Вивід у stdout, щоб повідомлення не перемішувались зі звітом
    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
    )

    if args.command == "demo":
        print(f"{STUDENT_NAME}, {GROUP_NAME}, варіант {VARIANT_NUMBER}\n")
        task1.run_demo()
        return 0
    return task2.run_analysis(
        args.auth_log,
        args.threshold,
        args.window_min,
        args.output_json,
    )


if __name__ == "__main__":
    sys.exit(main())
