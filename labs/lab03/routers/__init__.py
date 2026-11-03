"""Маршрути API та спільне перетворення помилок на HTTP-коди."""

import logging
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

from fastapi import HTTPException, status

from labs.lab03.repository import ConflictError, NotFoundError

logger = logging.getLogger(__name__)


@contextmanager
def http_errors() -> Iterator[None]:
    """Винятки шару даних -> 404, 409 або 500 без деталей SQL."""
    try:
        yield
    except NotFoundError as error:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(error)) from error
    except ConflictError as error:
        raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from error
    except sqlite3.Error as error:
        # подробиці й трасування лише в журнал, клієнту — загальний текст
        logger.exception("Помилка SQLite")
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "Внутрішня помилка сервера",
        ) from error
