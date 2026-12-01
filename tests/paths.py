"""Пути к файлам инфраструктуры и загрузка скриптовых модулей — общее для тестов разных уровней."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"
COMPOSE_BASE = DEPLOY / "compose.yaml"
COMPOSE_OVERRIDE = DEPLOY / "compose.override.yaml"
COMPOSE_PROD = DEPLOY / "compose.prod.yaml"
PROD_ENV = DEPLOY / "tbot.prod.env"
CADDYFILE = DEPLOY / "caddy" / "Caddyfile"
POSTGRES_CONF = DEPLOY / "postgres" / "tbot.conf"
DOCKERFILE = DEPLOY / "Dockerfile"
CONFIG_EXAMPLE = ROOT / "configs" / "tbot.example.yaml"
CA_FILE = DEPLOY / "ca" / "ru-trusted-root-ca.pem"
VPS = DEPLOY / "vps"
README = DEPLOY / "README.md"
SCRIPTS = ROOT / "scripts"


def load_script(name: str) -> ModuleType:
    """Загрузить модуль из `scripts/` так, как его запускает shell: файлом по пути.

    Скрипты не входят в пакет приложения и не установлены в окружение, поэтому обычный
    `import` их не найдёт. Каталог `scripts/` попадает в `sys.path`: скрипты импортируют соседей
    (`_bootstrap`, `ca_policy`) по имени. Модуль регистрируется в `sys.modules` до выполнения:
    на нём работают `@dataclass` и прочие конструкции, которые ищут свой модуль по имени.
    """
    directory = str(SCRIPTS)
    if directory not in sys.path:
        sys.path.insert(0, directory)
    path = SCRIPTS / f"{name}.py"

    # Скрипты импортируют соседей по простому имени (`deploy_check` импортирует `deploy_policy`),
    # поэтому один и тот же файл не должен существовать в двух объектах модуля: иначе подмены
    # `monkeypatch` уходят в один объект, а исполняемый код читает другой.
    for key in (name, f"tbot_scripts.{name}"):
        existing = sys.modules.get(key)
        existing_file = getattr(existing, "__file__", None)
        if existing is not None and existing_file is not None and Path(existing_file) == path:
            return existing

    spec = importlib.util.spec_from_file_location(f"tbot_scripts.{name}", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def run_text(
    argv: list[str],
    *,
    cwd: str | Path | None = None,
    check: bool = False,
    timeout: float | None = None,
    capture_output: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Запустить дочернюю программу и вернуть её текст в UTF-8 при любой локали хоста.

    Измерено 2026-12-01: без явной кодировки `text=True` берёт кодовую страницу консоли,
    а на Windows это cp866. Вывод `dev.py`, `backup.sh` и `restore-verify.sh` кириллический,
    и тогда `completed.stdout` становится `None` (декодирование падает внутри самого
    `subprocess.run`), а проверка `completed.stdout + completed.stderr` даёт `TypeError`:
    контрактные тесты краснеют не из-за кода, а из-за локали запуска. `AGENTS.md` предписывает
    `PYTHONUTF8=1` для запуска `pytest`, но падать из-за забытой переменной окружения тесты
    не должны. Приём тот же, что уже применяет `tests/unit/test_keys_setup_tool.py`.

    Дочерний процесс получает `PYTHONUTF8` и `PYTHONIOENCODING`: UTF-8 обязана быть и на стороне
    записи, и на стороне чтения — одна только `encoding` перекодирует кракозябры, а не читает их.
    Локаль-норма здесь не аргумент, а факт, поэтому `text`/`encoding` у функции не спрашиваются.
    Список параметров закрыт: он и есть перечень того, что тесты делают с дочерним процессом
    (подавления вместо точного типа добавлять нельзя — базовый уровень 14, `AGENTS.md`).
    """
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        capture_output=capture_output,
        text=True,
        encoding="utf-8",
        check=check,
        timeout=timeout,
    )


class _ComposeLoader(yaml.SafeLoader):
    """`SafeLoader`, знающий теги слияния compose: без них боевой файл не разобрать вовсе."""


def _compose_tag(loader: yaml.SafeLoader, node: yaml.nodes.Node) -> object:
    """Разобрать содержимое тега `!override` как обычное значение его формы."""
    if isinstance(node, yaml.nodes.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.nodes.MappingNode):
        return loader.construct_mapping(node)
    # Остальные формы в compose-файлах этого вида — скаляры (`!override null`, `!reset []` и т.п.).
    return loader.construct_scalar(cast(yaml.nodes.ScalarNode, node))


def _reset_tag(_loader: yaml.SafeLoader, _node: yaml.nodes.Node) -> None:
    """`!reset` (compose ≥2.24): содержимое тега compose игнорирует, значение сбрасывается.

    Возвращаемое значение — `None` (единственное тело — докстринг): именно так compose и
    трактует сброшенный атрибут.
    """


_ComposeLoader.add_constructor("!reset", _reset_tag)
_ComposeLoader.add_constructor("!override", _compose_tag)


def load_compose_yaml(path: Path) -> dict[str, Any]:
    """Разобрать compose-файл загрузчиком, который знает теги compose.

    Это подкласс `yaml.SafeLoader`, поэтому произвольные объекты он не создаёт: набор
    принимаемых тегов замкнут двумя конструкторами выше. `yaml.safe_load` вместо него не
    подходит — он падает на неизвестном теге `!reset` (его понимает только compose).
    """
    parser = _ComposeLoader(path.read_text(encoding="utf-8"))
    data = parser.get_single_data()
    assert isinstance(data, dict), f"{path.name}: ожидаем отображение верхнего уровня"
    return cast(dict[str, Any], data)
