"""ЛР3, варіант 4: Web API обліку подій автентифікації.

Запуск з кореня репозиторію:
    uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import CATEGORY_NAMES, THRESHOLD, UNIT, VARIANT_TITLE
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

DESCRIPTION = (
    "Сервіс зберігає підсумки спостереження за автентифікацією. "
    "Один запис — кількість подій певного типу за навчальний інтервал.\n\n"
    f"- категорія — тип події: {', '.join(CATEGORY_NAMES)};\n"
    f"- value — кількість подій, ціле число >= 0, одиниця `{UNIT}`;\n"
    "- status — стан перевірки спостереження: new, in_progress, done;\n"
    f"- поріг: {THRESHOLD} {UNIT} за інтервал."
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """На старті створити відсутні таблиці; дані не змінюються."""
    initialize_database()
    yield


app = FastAPI(
    title=f"ЛР3, варіант {VARIANT_NUMBER}: {VARIANT_TITLE}",
    description=DESCRIPTION,
    lifespan=lifespan,
)
app.include_router(categories.router)
app.include_router(records.router)


@app.get("/ping", tags=["Службові"], summary="Перевірка доступності")
def ping() -> dict[str, str]:
    """Сервіс працює."""
    return {"status": "ok"}


@app.get("/student", tags=["Службові"], summary="Дані студента")
def student() -> dict[str, str | int]:
    """ПІБ, група й варіант з shared/student.py."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }
