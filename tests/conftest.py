"""Общая изоляция окружения для тестов: конфигурация не должна читать реальные секреты."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from packages.common.config import Settings
from tests.unit.property.row_generator import run_banner

# Переменные, которые не должны просачиваться в тесты из dev-оболочки.
_TBOT_ENV_PREFIX = "TBOT_"


def pytest_report_header(config: pytest.Config) -> list[str]:
    """Семя-фикстуру и границу числа прогонов property-генератора печатает сам прогон.

    Основание — `ADR-056` поправка 1 п. 5 (решение заказчика `own_seeded_generator`): числа
    «сколько случайных рядов и сколько прогонов» не должны жить только в доке — их обязан
    показывать прогон, иначе расхождение документа с покрытиями не заметить.

    Хук держится здесь, а не в `tests/unit/property/conftest.py`, по измеренному факту:
    pytest подгружает конфтесты начальных аргументов, а job `тесты и покрытие` запускает набор
    без позиционных аргументов (`testpaths = ["tests"]`), поэтому конфтест вложенного каталога
    к моменту печати заголовка ещё не загружен и строк бы не показал.

    Граница: заголовок сессии pytest печатается при обычной многословности — с `-q`
    он подавляется (замер 2026-12-05). CI запускает набор без `-q`, поэтому строки видны
    в журнале job'а; локальный запуск с `-q` их не покажет — это названо в поправке.
    """
    отметка = f"property-половина `TZ` §13.1: {config.rootpath / 'tests' / 'unit' / 'property'}"
    return [отметка, *run_banner()]


@pytest.fixture(autouse=True)
def clean_tbot_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Убрать все TBOT_* переменные, кроме явно заданных самим тестом."""
    for name in list(os.environ):
        if name.startswith(_TBOT_ENV_PREFIX):
            monkeypatch.delenv(name, raising=False)


@pytest.fixture
def secrets_dir(tmp_path: Path) -> Path:
    """Каталог секретов в временной директории (пустой; тесты кладут файлы сами)."""
    directory = tmp_path / "secrets"
    directory.mkdir()
    return directory


@pytest.fixture
def settings(secrets_dir: Path) -> Settings:
    """Конфигурация по умолчанию для контура песочницы."""
    return Settings(secrets_dir=secrets_dir, instance_name="test")
