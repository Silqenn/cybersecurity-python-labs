"""Початкове заповнення порожньої бази з data/seed.json.

Запуск з кореня репозиторію:
    python -m labs.lab03.seed
"""

import json
import logging
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from labs.lab03.database import get_connection, initialize_database
from labs.lab03.repository import INSERT_RECORD
from labs.lab03.schemas import CategoryRead, RecordCreate

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"

logger = logging.getLogger(__name__)


class SeedData(BaseModel):
    """Структура seed.json: рівно 3 категорії та 8 записів."""

    model_config = ConfigDict(extra="forbid")

    categories: list[CategoryRead] = Field(min_length=3, max_length=3)
    records: list[RecordCreate] = Field(min_length=8, max_length=8)


def load_seed(path: Path = SEED_PATH) -> SeedData:
    """Прочитати JSON і перевірити його моделями Pydantic."""
    return SeedData.model_validate_json(path.read_text(encoding="utf-8"))


def is_empty(connection: sqlite3.Connection) -> bool:
    """У базі ще немає ні категорій, ні записів."""
    (total,) = connection.execute(
        "SELECT (SELECT COUNT(*) FROM categories) + (SELECT COUNT(*) FROM records)"
    ).fetchone()
    return total == 0


def seed() -> int:
    """Заповнити базу; повертає код завершення процесу."""
    initialize_database()
    try:
        data = load_seed()
    except (OSError, json.JSONDecodeError, ValidationError) as error:
        logger.error("seed.json не пройшов перевірку: %s", error)
        print("Помилка: початкові дані некоректні, базу не змінено.")
        return 1

    with closing(get_connection()) as connection:
        if not is_empty(connection):
            print("База вже містить дані — повторне заповнення пропущено.")
            return 0
        try:
            # одна транзакція: усі 3 категорії й 8 записів або нічого
            with connection:
                connection.executemany(
                    "INSERT INTO categories (id, name) VALUES (?, ?)",
                    [(c.id, c.name) for c in data.categories],
                )
                connection.executemany(
                    INSERT_RECORD,
                    [
                        (r.code, r.title, r.category_id, r.value, r.status)
                        for r in data.records
                    ],
                )
        except sqlite3.Error as error:
            logger.error("Заповнення скасовано: %s", error)
            print("Помилка: дані порушують обмеження бази, зміни скасовано.")
            return 1

    print(f"Додано категорій: {len(data.categories)}, записів: {len(data.records)}.")
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    sys.exit(seed())
