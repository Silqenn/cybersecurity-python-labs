"""Pydantic-моделі тіла запитів і відповідей API."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03.config import BULK_MAX, BULK_MIN, INT_MAX, VALUE_MIN

Status = Literal["new", "in_progress", "done"]
PositiveId = Annotated[int, Field(gt=0, le=INT_MAX)]


class CategoryCreate(BaseModel):
    """Нова категорія: лише назва, id створює база."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=2, max_length=40, examples=["mfa_failure"])


class CategoryRead(CategoryCreate):
    """Категорія у відповіді API."""

    id: PositiveId


class RecordCreate(BaseModel):
    """Новий запис спостереження; id клієнт не передає."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    code: str = Field(min_length=3, max_length=40, examples=["V04-09"])
    title: str = Field(
        min_length=3,
        max_length=120,
        examples=["Інтервал автентифікації 09"],
    )
    category_id: PositiveId
    # strict: 1.5, 2.0, true чи "5" — помилка 422, лише ціле число
    value: int = Field(
        ge=VALUE_MIN,
        le=INT_MAX,
        strict=True,
        description="Кількість подій за інтервал, events",
    )
    status: Status


class RecordReplace(RecordCreate):
    """Повна заміна: усі п’ять змінюваних полів обов’язкові."""


class RecordRead(RecordCreate):
    """Запис у відповіді разом з id та назвою категорії."""

    id: int
    category_name: str


RecordBatch = Annotated[
    list[RecordCreate],
    Field(min_length=BULK_MIN, max_length=BULK_MAX),
]
