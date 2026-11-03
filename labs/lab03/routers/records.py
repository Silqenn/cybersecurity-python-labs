"""Маршрути /records."""

from typing import Annotated

from fastapi import APIRouter, Path, Query, Response, status

from labs.lab03 import repository
from labs.lab03.config import INT_MAX, LIMIT_DEFAULT, LIMIT_MAX, VALUE_MIN
from labs.lab03.routers import http_errors
from labs.lab03.schemas import (
    RecordBatch,
    RecordCreate,
    RecordRead,
    RecordReplace,
    Status,
)

router = APIRouter(prefix="/records", tags=["Записи"])

RecordId = Annotated[int, Path(gt=0, le=INT_MAX, description="id запису, ціле > 0")]

NOT_FOUND = {404: {"description": "Запис або категорію не знайдено"}}
CONFLICT = {409: {"description": "Запис з таким code уже існує"}}


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Список записів з фільтрами",
)
def list_records(
    category_id: Annotated[
        int | None,
        Query(gt=0, le=INT_MAX, description="Лише записи цієї категорії"),
    ] = None,
    record_status: Annotated[
        Status | None,
        Query(alias="status", description="Лише записи з цим статусом"),
    ] = None,
    min_value: Annotated[
        int | None,
        Query(
            ge=VALUE_MIN,
            le=INT_MAX,
            description="Мінімальна кількість подій (value >= min_value)",
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=120,
            description="Підрядок у title, з урахуванням регістру",
        ),
    ] = None,
    limit: Annotated[
        int, Query(ge=1, le=LIMIT_MAX, description="Скільки записів")
    ] = LIMIT_DEFAULT,
    offset: Annotated[int, Query(ge=0, description="Скільки записів пропустити")] = 0,
) -> list[dict]:
    """Записи за зростанням id; задані фільтри поєднуються через AND."""
    filters = {
        "category_id": category_id,
        "status": record_status,
        "min_value": min_value,
        "q": q,
    }
    with http_errors():
        return repository.list_records(filters, limit, offset)


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати запис за id",
    responses=NOT_FOUND,
)
def get_record(record_id: RecordId) -> dict:
    """Один запис разом з назвою категорії."""
    with http_errors():
        return repository.get_record(record_id)


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити запис",
    responses={**NOT_FOUND, **CONFLICT},
)
def create_record(record: RecordCreate) -> dict:
    """Додати запис; id призначає база."""
    with http_errors():
        return repository.create_record(record.model_dump())


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    summary="Пакетне створення записів (усі або жодного)",
    responses={**NOT_FOUND, **CONFLICT},
)
def create_records_bulk(records: RecordBatch) -> list[dict]:
    """Від 1 до 100 записів в одній транзакції."""
    with http_errors():
        return repository.create_records_bulk(
            [record.model_dump() for record in records]
        )


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю замінити запис",
    responses={**NOT_FOUND, **CONFLICT},
)
def replace_record(record_id: RecordId, record: RecordReplace) -> dict:
    """Замінити всі змінювані поля; id не змінюється."""
    with http_errors():
        return repository.replace_record(record_id, record.model_dump())


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
    responses=NOT_FOUND,
)
def delete_record(record_id: RecordId) -> Response:
    """Видалити запис; відповідь без тіла."""
    with http_errors():
        repository.delete_record(record_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
