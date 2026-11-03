"""Маршрути /categories."""

from typing import Annotated

from fastapi import APIRouter, Path, Response, status

from labs.lab03 import repository
from labs.lab03.config import INT_MAX
from labs.lab03.routers import http_errors
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Категорії"])

CategoryId = Annotated[
    int, Path(gt=0, le=INT_MAX, description="id категорії, ціле > 0")
]


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Список категорій",
)
def list_categories() -> list[dict]:
    """Усі категорії за зростанням id."""
    with http_errors():
        return repository.list_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити категорію",
    responses={409: {"description": "Категорія з такою назвою вже є"}},
)
def create_category(category: CategoryCreate) -> dict:
    """Додати категорію; id призначає база."""
    with http_errors():
        return repository.create_category(category.name)


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити порожню категорію",
    responses={
        404: {"description": "Категорію не знайдено"},
        409: {"description": "У категорії є записи"},
    },
)
def delete_category(category_id: CategoryId) -> Response:
    """Видалити категорію без записів; відповідь без тіла."""
    with http_errors():
        repository.delete_category(category_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
