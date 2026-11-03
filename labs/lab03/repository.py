"""Шар доступу до даних: параметризовані SQL-запити без ORM.

Модуль не знає про FastAPI. Про відсутні дані та конфлікти він
повідомляє власними винятками, а HTTP-коди з них робить шар API.
"""

import sqlite3
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from typing import Any

from labs.lab03.database import get_connection

Row = dict[str, Any]

SELECT_RECORDS = (
    "SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, "
    "c.name AS category_name "
    "FROM records AS r JOIN categories AS c ON c.id = r.category_id"
)
INSERT_RECORD = (
    "INSERT INTO records (code, title, category_id, value, status) "
    "VALUES (?, ?, ?, ?, ?)"
)
UPDATE_RECORD = (
    "UPDATE records SET code = ?, title = ?, category_id = ?, "
    "value = ?, status = ? WHERE id = ?"
)

# фрагменти WHERE лише з коду; значення йдуть окремо як параметри
RECORD_FILTERS = {
    "category_id": "r.category_id = ?",
    "status": "r.status = ?",
    "min_value": "r.value >= ?",
    "q": "instr(r.title, ?) > 0",
}


class RepositoryError(Exception):
    """Базовий виняток шару даних."""


class NotFoundError(RepositoryError):
    """Запис або категорія не існує."""


class ConflictError(RepositoryError):
    """Дублікат унікального значення або категорія не порожня."""


@contextmanager
def _open() -> Iterator[sqlite3.Connection]:
    """З’єднання на одну операцію; закривається завжди."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        yield connection


def _record_values(data: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        data["code"],
        data["title"],
        data["category_id"],
        data["value"],
        data["status"],
    )


def _require_category(connection: sqlite3.Connection, category_id: int) -> None:
    found = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?", (category_id,)
    ).fetchone()
    if found is None:
        raise NotFoundError(f"Категорію з id={category_id} не знайдено")


def _fetch_record(connection: sqlite3.Connection, record_id: int) -> Row:
    row = connection.execute(
        SELECT_RECORDS + " WHERE r.id = ?", (record_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError(f"Запис з id={record_id} не знайдено")
    return dict(row)


def _insert_record(connection: sqlite3.Connection, data: Mapping[str, Any]) -> int:
    try:
        cursor = connection.execute(INSERT_RECORD, _record_values(data))
    except sqlite3.IntegrityError as error:
        raise ConflictError(f"Запис з code «{data['code']}» уже існує") from error
    return cursor.lastrowid


# --- категорії ---


def list_categories() -> list[Row]:
    """Усі категорії за зростанням id."""
    with _open() as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id"
        ).fetchall()
    return [dict(row) for row in rows]


def create_category(name: str) -> Row:
    """Додати категорію; id призначає SQLite."""
    with _open() as connection:
        try:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)", (name,)
                )
        except sqlite3.IntegrityError as error:
            raise ConflictError(f"Категорія «{name}» уже існує") from error
    return {"id": cursor.lastrowid, "name": name}


def delete_category(category_id: int) -> None:
    """Видалити категорію, лише якщо в ній немає записів."""
    with _open() as connection, connection:
        _require_category(connection, category_id)
        (used,) = connection.execute(
            "SELECT COUNT(*) FROM records WHERE category_id = ?",
            (category_id,),
        ).fetchone()
        if used:
            raise ConflictError(
                f"Категорія містить записи ({used}), видалення заборонено"
            )
        connection.execute("DELETE FROM categories WHERE id = ?", (category_id,))


# --- записи ---


def list_records(filters: Mapping[str, Any], limit: int, offset: int) -> list[Row]:
    """Записи з фільтрами через AND, за зростанням id, посторінково."""
    clauses: list[str] = []
    params: list[Any] = []
    for name, clause in RECORD_FILTERS.items():
        if filters.get(name) is not None:
            clauses.append(clause)
            params.append(filters[name])
    sql = SELECT_RECORDS
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY r.id LIMIT ? OFFSET ?"
    params += [limit, offset]
    with _open() as connection:
        rows = connection.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def get_record(record_id: int) -> Row:
    """Один запис з назвою категорії (JOIN)."""
    with _open() as connection:
        return _fetch_record(connection, record_id)


def create_record(data: Mapping[str, Any]) -> Row:
    """Додати один запис."""
    with _open() as connection:
        with connection:
            _require_category(connection, data["category_id"])
            new_id = _insert_record(connection, data)
        return _fetch_record(connection, new_id)


def replace_record(record_id: int, data: Mapping[str, Any]) -> Row:
    """Замінити всі змінювані поля; id лишається тим самим."""
    with _open() as connection:
        with connection:
            _fetch_record(connection, record_id)  # 404 до UPDATE
            _require_category(connection, data["category_id"])
            try:
                connection.execute(UPDATE_RECORD, (*_record_values(data), record_id))
            except sqlite3.IntegrityError as error:
                raise ConflictError(
                    f"Запис з code «{data['code']}» уже існує"
                ) from error
        return _fetch_record(connection, record_id)


def delete_record(record_id: int) -> None:
    """Видалити запис за id."""
    with _open() as connection, connection:
        _fetch_record(connection, record_id)  # 404 до DELETE
        connection.execute("DELETE FROM records WHERE id = ?", (record_id,))


def create_records_bulk(items: list[Mapping[str, Any]]) -> list[Row]:
    """Пакет записів в одній транзакції: або всі, або жодного."""
    repeated = [
        code for code, count in Counter(i["code"] for i in items).items() if count > 1
    ]
    if repeated:
        raise ConflictError("Повторний code у пакеті: " + ", ".join(repeated))
    with _open() as connection:
        # with connection: один commit у кінці або rollback усього
        with connection:
            for category_id in sorted({i["category_id"] for i in items}):
                _require_category(connection, category_id)
            new_ids = [_insert_record(connection, i) for i in items]
        return [_fetch_record(connection, i) for i in new_ids]
