"""Контракт на границу транзитивной зависимости продакшн-слоя и проба ASGI-запроса.

Повод появился сам: прогоны конвейера перестали сходиться на составе, которого не было в
локальном окружении. Причина — не код, а разрешённая версия **транзитивной** зависимости: с
`fastapi>=0.165` сам пакет требует `opentelemetry-api>=1.44`, а в ветке 1.46 сломался вызов
`opentelemetry._logs.get_logger(...)`, который телеметрия `fastapi` делает на каждом ASGI-запросе.

Что держат эти пробы, по отдельности:

1. потолок у `opentelemetry-api` объявлен в продакшн-списке (не в `dev`) и не пускает ветку 1.46 —
   иначе resolver CI снова поставит несовместимую версию, и отказ приедет в job'ы с живой базой;
2. объявление одно: второго экземпляра имени в `dev`-списке быть не может (тот же приём, что у
   «одного числа» в `ADR-031` и `ADR-036`);
3. основание границы названо в файле текстом — без него потолок выглядит вечным, а он временный;
4. поведенческая проба: запрос через телеметрию `fastapi` проходит с теми зависимостями, которые
   стоят в окружении. Она не привязана к версии и ловит ровно тот класс поломки, который иначе
   виден только в job'ах с базой: приложение отвечает не `500`, а телеметрийная обёртка не бросает.

Числа и замеры, на которые ссылается файл `pyproject.toml`: зелёный прогон `CI 47378856420`
(`opentelemetry-api 1.45.3`) и отказной `CI 47390719395` (тот же состав пакетов, но `1.46.0`).
"""

from __future__ import annotations

import re
import tomllib
from typing import Any, Final

from fastapi import FastAPI
from fastapi.testclient import TestClient
from packaging.specifiers import SpecifierSet

from tests.paths import ROOT

PYPROJECT: Final = ROOT / "pyproject.toml"
NAME: Final = "opentelemetry-api"
#: Версии-свидетели: 1.45.3 — та, на которой конвейер зелёный; 1.46.0 — та, на которой падает
#: каждый HTTP-запрос. Граница обязана различать ровно эту пару.
KNOWN_GOOD: Final = "1.45.3"
KNOWN_BAD: Final = "1.46.0"
#: Что обязано упоминаться в основании границы, иначе её снимают «за ненадобностью».
REASON_MARKERS: Final = (
    "get_logger",
    "telemetry",
    "47390719395",
    "47378856420",
    "транзитивн",
    "Потолок временный",
)


def _manifest() -> dict[str, Any]:
    return tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))


def _production_specs() -> list[str]:
    deps = _manifest()["project"].get("dependencies", [])
    assert isinstance(deps, list), "список зависимостей продакшн-слоя обязан быть списком"
    return [str(spec) for spec in deps]


def _dev_specs() -> list[str]:
    extras = _manifest()["project"].get("optional-dependencies", {})
    assert isinstance(extras, dict), "секция необязательных зависимостей обязана быть словарём"
    dev = extras.get("dev", [])
    assert isinstance(dev, list), "список dev-зависимостей обязан быть списком"
    return [str(spec) for spec in dev]


def _specs_named(specs: list[str], name: str) -> list[str]:
    found: list[str] = []
    for spec in specs:
        # Имя может быть отделено ограничителем или маркером окружения (`; python_version < …`).
        head = spec.split(";")[0].strip()
        if head.split(">=")[0].split("==")[0].split("<")[0].split(">")[0].strip().lower() == name:
            found.append(spec)
    return found


def _ceiling() -> SpecifierSet:
    declared = _specs_named(_production_specs(), NAME)
    assert len(declared) == 1, f"граница должна быть объявлена ровно один раз, найдено: {declared}"
    return SpecifierSet(declared[0].split(";")[0].partition(NAME)[2].strip())


def test_продакшн_список_держит_потолок_opentelemetry_api() -> None:
    spec = _ceiling()
    assert spec.contains(
        KNOWN_GOOD
    ), f"граница отсекает версию, на которой конвейер зелёный: {KNOWN_GOOD} не входит"
    assert not spec.contains(
        KNOWN_BAD
    ), f"граница пропускает версию, на которой каждый HTTP-запрос даёт отказ: {KNOWN_BAD}"


def test_потолок_объявлен_в_продакшн_списке_а_не_в_dev() -> None:
    """Ломается рантайм `web`, поэтому граница обязана попадать в образ, а не только в dev-окружение."""
    assert _specs_named(
        _production_specs(), NAME
    ), "граница стоит в dev-списке или отсутствует: боевой образ её не получит"
    assert not _specs_named(
        _dev_specs(), NAME
    ), "второе объявление имени в dev-списке: два места с нормой неизбежно разойдутся"


def test_основание_границы_названо_в_файле_оснований() -> None:
    """Потолок временный: без основания его снимают «за ненадобностью» и привозят тот же отказ."""
    text = PYPROJECT.read_text(encoding="utf-8")
    declaration = re.search(r'^[ 	]*"opentelemetry-api[^"]*"', text, re.MULTILINE)
    assert declaration, (
        "в pyproject.toml нет отдельной строки с ограничением на opentelemetry-api: норма обязана "
        "быть видна как элемент списка, а не только в чужом тексте"
    )
    window = text[max(0, declaration.start() - 2400) : declaration.end()]
    for marker in REASON_MARKERS:
        assert marker in window, f"в основании границы нет указателя на {marker!r}"


def test_разрешённая_ветка_не_пустая_и_отсекает_обе_плохие_ветки() -> None:
    """Проба против вырожденной границы: у диапазона обязан быть непустой набор версий."""
    spec = _ceiling()
    for version in ("1.44.0", "1.45.0", KNOWN_GOOD):
        assert spec.contains(version), f"диапазон пуст слева: {version} не разрешена"
    for version in (KNOWN_BAD, "1.47.0", "2.0.0"):
        assert not spec.contains(version), f"диапазон не отсекает {version}"


def test_запрос_проходит_через_телеметрию_fastapi() -> None:
    """Поведенческая проба, не привязанная к версии: обёртка телеметрии не должна бросать.

    Именно этот отказ приехал в CI не текстом зависимости, а `TypeError` внутри `fastapi` на
    первом же запросе: `get_logger() takes 1 positional argument but 3 positional arguments
    (and 1 keyword-only argument) were given`. Проба дешёвая и оффлайн: голое приложение,
    один GET, без базы и без сети.
    """
    app = FastAPI()

    @app.get("/probe")
    def probe() -> dict[str, str]:
        return {"status": "ok"}

    client = TestClient(app)
    response = client.get("/probe")

    assert response.status_code == 200, (
        "запрос через ASGI-обёртку телеметрии fastapi не прошёл: "
        f"статус {response.status_code}, тело {response.text[:200]!r}"
    )
    assert response.json() == {"status": "ok"}
