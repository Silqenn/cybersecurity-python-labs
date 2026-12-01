"""Спільні фікстури: без мережі, без успадкованого ключа, свіжі дані."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
SAMPLE: dict[str, Any] = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def payload() -> dict[str, Any]:
    """Нова глибока копія синтетичної відповіді для кожного тесту."""
    return copy.deepcopy(SAMPLE)


@pytest.fixture
def sample_path() -> Path:
    return SAMPLE_PATH
