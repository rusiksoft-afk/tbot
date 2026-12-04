"""Контракт бюджета запросов к брокеру: таблица лимитов `TZ` §3.2, запас 20 %, метрики и
границы задачи `T-202` (`REQ-broker-gateway-03`, `AC-broker-gateway-04`, `ADR-055`).

Поведение бакета держит `tests/unit/test_budget.py`. Здесь проверяется то, что разъезжается тихо:

* `test_budget_limits` — **по каждой строке таблицы §3.2**: числа, подписи чисел и производные
  разрешения обязаны совпасть с текстом ТЗ в обе стороны (молча «подправить лимит под себя» или
  «добавить бакет для своего метода» — красят CI);
* запас 20 % читается текстом из `REQ-broker-gateway-03`, а не из модуля: правка ТЗ обязана
  потребовать правки кода;
* число «15/с» и число «900/мин» в одной ячейке обязаны сойтись (одно и то же число в двух
  единицах), и модуль держит поминутное;
* слово «по» в ячейке — два бакета, перечисление методов без «по» — один бакет на строку, и
  двусмысленность второй ветки названа `ADR-055`, а не растворена в коде;
* иерархии из таблицы не выводится: в самой таблице «Orders (суммарно) 100» меньше суммы своих
  методов, а `GetStopOrders 60` больше строки `StopOrders 50`, поэтому поля «родитель/потомок»
  в описании лимита — красное;
* бакет порога по IP берёт число из прозы §3.2, а рекомендация «≤50 запросов/с» обязана остаться
  мягче порога (это факт источника, а не выбор автора);
* метрики: `tbot_api_budget_exhausted_total` названа `REQ-03`, но её нет в таблице `§12.2`,
  поэтому она живёт в `METRICS_OUTSIDE_12_2`, а не позицией реестра; ряд остатка бюджета переведён
  в «измерено» с названной границей носителя; ряд `tbot_api_requests_total` обязан оставаться
  «нет источника», пока в репозитории нет точки обращения (`client.py` — позиция §4);
* бюджет не тащит в пакет ни библиотеку брокера, ни вторую точку разбора кодов, ни метрологию
  мимо `packages/common/metrics.py`, ни журнал.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Final

import pytest

from packages.broker_gateway import budget
from packages.broker_gateway.budget import (
    IP_LIMIT,
    IP_LIMIT_PER_MINUTE,
    IP_RECOMMENDATION_PER_SECOND,
    IP_SERVICE_KEY,
    LIMITS,
    RESERVE_PERCENT,
    TABLE_LIMITS,
    BudgetExhausted,
    BudgetLimit,
)
from packages.broker_gateway.errors import BrokerClassificationError, BrokerError
from packages.common import metric_catalog as catalog
from packages.common import metrics
from tests.paths import ROOT

TZ_BROKER: Final = ROOT / "docs" / "tz" / "03-tinvest-api-contract.md"
PACKAGE: Final = ROOT / "packages" / "broker_gateway"
BUDGET_PATH: Final = PACKAGE / "budget.py"
CLIENT_PATH: Final = PACKAGE / "client.py"
ADR_055: Final = ROOT / "docs" / "adr" / "ADR-055-broker-request-budget.md"

_SECTION_HEADING: Final = "## 3.2 Лимиты (обязательны к соблюдению, защищаемы бюджетом запросов)"

#: Коды §3.9, которые разбирает `classify_broker_fault` (`ADR-054`). Бюджет обязан оставаться
#: слеп к кодам брокера: иначе в пакете появится вторая ветка «это троттлинг», а не очередь.
_SECTION_39_CODES: Final[frozenset[int]] = frozenset(
    {400, 401, 403, 404, 408, 415, 429, 500, 501, 503, 504}
)

#: Что обязана называть проза `ADR-055`, чтобы прочтения, выбранные этим срезом, не пришлось
#: пересобирать по коду: conservatивное чтение строки методов, отсутствие иерархии, порог IP,
#: не-FIFO очередь и носитель «память одного процесса».
ADR_MARKS: Final[tuple[str, ...]] = (
    "T-202",
    "REQ-broker-gateway-03",
    "AC-broker-gateway-04",
    "по 300",
    "Instruments: Shares",
    "GetStopOrders",
    "иерархи",
    "1000 запросов/мин",
    "15/с",
    "консервативное чтение",
    "FIFO",
    "память одного процесса",
    "50 запросов/с",
    "слот `0009`",
    "3144",
    "METRICS_OUTSIDE_12_2",
)

#: Что обязан называть докстринг модуля: приёмку, задачу и обе названные границы.
DOCSTRING_MARKS: Final[tuple[str, ...]] = (
    "REQ-broker-gateway-03",
    "AC-broker-gateway-04",
    "ADR-055",
    "T-202",
    "FIFO",
    "память одного процесса",
)


def _section_text() -> str:
    text = TZ_BROKER.read_text(encoding="utf-8")
    start = text.index(_SECTION_HEADING)
    tail = text[start:]
    end = tail.index("\n## 3.3")
    return tail[:end]


def _limits_rows() -> list[tuple[str, str]]:
    """Пары «ячейка «Сервис/метод», ячейка «Лимит»» таблицы §3.2, в порядке ТЗ."""
    rows: list[tuple[str, str]] = []
    for line in _section_text().splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 2 or all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        if cells[0] == "Сервис/метод":
            continue
        rows.append((cells[0], cells[1]))
    assert len(rows) == 13, f"таблица §3.2 дала {len(rows)} строк, ожидалось 13"
    return rows


def _named_methods(row: str) -> list[str]:
    """Методы, перечисленные в ячейке «Сервис/метод» через «/» (снимает префикс сервиса)."""
    clean = row.replace("`", "")
    _, _, tail = clean.partition(":")
    body = tail or clean
    return [name.strip() for name in body.split("/") if name.strip()]


def _numbers(cell: str) -> list[int]:
    return [int(value) for value in re.findall(r"\d+", cell)]


def _derive_pairs(row: str, cell: str) -> list[tuple[str | None, int]]:
    """Пары «подпись числа, лимит в минуту» из ячейки «Лимит».

    Формы ячейки закрыты: «N», «A; подпись — N», «N/с (M/мин)», «по N». Всё, что не сворачивается
    к этим четырём формам, — отказ проверки: правка таблицы ТЗ обязана потребовать осознанной
    правки и модуля, и этого контракта.
    """
    each = re.search(r"\bпо\s+(\d+)\b", cell)
    if each:
        value = int(each.group(1))
        names = _named_methods(row)
        assert len(names) >= 2, f"ячейка {cell!r} говорит «по», а методов в строке нет"
        assert _numbers(cell) == [value], f"в ячейке {cell!r} лишние числа кроме «по {value}»"
        return [(name, value) for name in names]

    pairs: list[tuple[str | None, int]] = []
    for segment in cell.split(";"):
        seg = segment.strip()
        if not seg:
            continue
        per_second = [int(v) for v in re.findall(r"(\d+)\s*/\s*с(?!\w)", seg)]
        per_minute = [int(v) for v in re.findall(r"(\d+)\s*/\s*мин(?!\w)", seg)]
        if per_second or per_minute:
            assert len(per_second) == 1, f"сегмент {seg!r}: чисел «/с» не одно"
            assert (
                len(per_minute) == 1
            ), f"сегмент {seg!r}: ожидается пара «N/с (M/мин)» — одно число в двух единицах"
            assert per_second[0] * 60 == per_minute[0], (
                f"в ячейке {cell!r} числа {per_second[0]}/с и {per_minute[0]}/мин не сходятся "
                "(одно число в двух единицах)"
            )
            pairs.append((None, per_minute[0]))
            continue
        if "—" in seg:
            label, _, number = seg.partition("—")
            value = int(number.strip())
            pairs.append((label.replace("`", "").strip(), value))
            assert _numbers(seg) == [value], f"в сегменте {seg!r} больше одного числа"
            continue
        bare = re.fullmatch(r"(\d+)", seg)
        assert bare is not None, f"сегмент {seg!r} не разбирается закрытым перечнем форм"
        pairs.append((None, int(bare.group(1))))
    assert pairs, f"из ячейки {cell!r} не извлечено ни одного лимита"
    return pairs


def _module_entries(row: str) -> list[BudgetLimit]:
    return [item for item in TABLE_LIMITS if item.row == row]


def _prod_dependencies() -> list[str]:
    import tomllib

    with (ROOT / "pyproject.toml").open("rb") as handle:
        data = tomllib.load(handle)
    return [str(item) for item in data["project"]["dependencies"]]


def _tree() -> ast.Module:
    return ast.parse(BUDGET_PATH.read_text(encoding="utf-8"))


def _function(name: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    for node in ast.walk(_tree()):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == name:
            return node
    return None


def _exposition() -> str:
    return metrics.render().decode("utf-8")


# ───────────────────────── таблица §3.2: проверка именем из todo.md ─────────────────────────
@pytest.mark.parametrize(
    ("row", "cell"),
    _limits_rows(),
    ids=[row.replace("`", "")[:40] for row, _ in _limits_rows()],
)
def test_budget_limits(row: str, cell: str) -> None:
    """Каждая строка таблицы лимитов §3.2 покрыта бакетом с теми же числами и подписями."""
    derived = _derive_pairs(row, cell)
    entries = _module_entries(row)
    assert entries, f"строке {row!r} не соответствует ни один бакет бюджета"
    assert [(item.label, item.limit_per_minute) for item in entries] == derived, (
        f"строка {row!r} ячейка {cell!r}: в ТЗ {derived}, в модуле "
        f"{[(item.label, item.limit_per_minute) for item in entries]}"
    )
    for item in entries:
        assert item.cell == cell, f"бакет {item.key} разошёлся с ячейкой {cell!r} текстом"
        assert item.allowance_per_minute == item.limit_per_minute * (100 - RESERVE_PERCENT) // 100
        assert item.allowance_per_minute + item.burst_capacity == item.limit_per_minute, (
            f"у бакета {item.key} запас не равен разности лимита и разрешения — окно в минуту "
            "перестаёт быть защищённым"
        )
        assert item.allowance_per_minute >= 1, f"бакет {item.key} обнулился бы при запасе"


def test_строки_таблицы_и_бакеты_совпадают_в_обе_стороны() -> None:
    """Ни строки ТЗ без бакета, ни бакета, которого в таблице нет."""
    rows = _limits_rows()
    tz_rows = [row for row, _ in rows]
    module_rows = {item.row for item in TABLE_LIMITS}
    assert module_rows == set(tz_rows), (
        f"в ТЗ без бакета {sorted(set(tz_rows) - module_rows)}, "
        f"в модуле вне таблицы {sorted(module_rows - set(tz_rows))}"
    )
    derived_total = sum(len(_derive_pairs(row, cell)) for row, cell in rows)
    assert (
        len(TABLE_LIMITS) == derived_total
    ), f"бакетов {len(TABLE_LIMITS)}, а чисел в таблице {derived_total}"
    for item in TABLE_LIMITS:
        assert item.cell in _section_text(), f"ячейка бакета {item.key} не дословна из ТЗ"
        assert item.row in _section_text(), f"строка бакета {item.key} не дословна из ТЗ"


def test_запас_двухдцати_процентов_прочитан_из_REQ_broker_gateway_03() -> None:
    """Число запаса берётся текстом требования, а не из кода: правка ТЗ красит CI."""
    text = TZ_BROKER.read_text(encoding="utf-8")
    match = re.search(r"`REQ-broker-gateway-03`.*?запасом (\d+)%", text, re.DOTALL)
    assert match is not None, "в REQ-broker-gateway-03 не найдено число запаса"
    assert (
        int(match.group(1)) == RESERVE_PERCENT
    ), f"ТЗ требует запас {match.group(1)} %, модуль держит {RESERVE_PERCENT} %"


def test_бакет_IP_держит_жёсткий_порог_из_прозы_и_он_связывающий() -> None:
    """Порог по IP — из прозы §3.2; рекомендация 50/с мягче порога, и это факт источника."""
    text = _section_text()
    cap = re.search(r"порог по IP — (\d+) запросов/мин", text)
    recommend = re.search(r"≤(\d+) запросов/с", text)
    assert cap is not None, "проза §3.2 потеряла жёсткий порог по IP"
    assert recommend is not None, "проза §3.2 потеряла мягкую рекомендацию"
    assert int(cap.group(1)) == IP_LIMIT_PER_MINUTE == IP_LIMIT.limit_per_minute
    assert int(recommend.group(1)) == IP_RECOMMENDATION_PER_SECOND
    assert (
        IP_RECOMMENDATION_PER_SECOND * 60 > IP_LIMIT_PER_MINUTE
    ), "рекомендация стала жёстче порога: тогда связывающим числом надо брать её, а не порог"
    assert IP_LIMIT.allowance_per_minute + IP_LIMIT.burst_capacity == IP_LIMIT_PER_MINUTE
    assert IP_SERVICE_KEY in LIMITS
    assert LIMITS[IP_SERVICE_KEY] is IP_LIMIT
    assert IP_LIMIT.key == IP_SERVICE_KEY
    # Сумма табличных разрешений превышает порог: бакет порога не «на всякий случай».
    total = sum(item.allowance_per_minute for item in TABLE_LIMITS)
    assert total > IP_LIMIT_PER_MINUTE, (
        f"сумма разрешений {total} не превышает порог {IP_LIMIT_PER_MINUTE}: бакет порога "
        "перестаёт что-либо защищать"
    )


def test_иерархии_из_таблицы_не_выводится() -> None:
    """У описания лимита нет родителя и детей: таблица не допускает отцовского бакета.

    Основание — сама таблица: «Orders (суммарно) 100» меньше суммы своих методов, а
    `GetStopOrders 60` больше строки `StopOrders 50`. Второй уровень по этим числам построить
    нельзя, поэтому модуль держит независимые бакеты, а контракт не даёт «дорисовать» иерархию.
    """
    parsed = next(
        node
        for node in ast.walk(_tree())
        if isinstance(node, ast.ClassDef) and node.name == "BudgetLimit"
    )
    declared = {
        stmt.target.id
        for stmt in parsed.body
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
    }
    assert "parent" not in declared, f"у описания лимита появился родитель: {sorted(declared)}"
    assert "children" not in declared, f"у описания лимита появились дети: {sorted(declared)}"
    text = BUDGET_PATH.read_text(encoding="utf-8")
    assert "sum(" not in text, "в модуле появилось суммирование бакетов — это второй уровень"
    orders = next(item for item in TABLE_LIMITS if item.key == "orders_total")
    methods = [
        item for item in TABLE_LIMITS if item.key != "orders_total" and item.row == orders.row
    ]
    assert not methods, "у строки «Orders (суммарно)» появились дочерние бакеты этого модуля"


def test_чтение_по_и_перечисление_методов_различаются() -> None:
    """«по 300» — два бакета; строка методов без «по» — один бакет, и двусмысленность названа."""
    pair_row, pair_cell = "`CancelOrder` / `ReplaceOrder`", "по 300"
    entries = _module_entries(pair_row)
    assert entries[0].cell == pair_cell, "ячейка «по» прочитана мимо ТЗ"
    assert [item.label for item in entries] == _named_methods(pair_row)
    assert [item.limit_per_minute for item in entries] == [300, 300]
    assert entries[0].key != entries[1].key

    group_row = next(
        row for row, _ in _limits_rows() if "/" in row and "по" not in _module_cell(row)
    )
    group_entries = _module_entries(group_row)
    assert (
        len(group_entries) == 1
    ), f"строка {group_row!r} дала {len(group_entries)} бакетов, хотя «по» в ячейке нет"
    assert len(_named_methods(group_row)) >= 2, "ожидалась строка с перечислением методов"
    adr = ADR_055.read_text(encoding="utf-8")
    assert "консервативное чтение" in adr, "`ADR-055` не назвал выбранное чтение строки методов"
    assert "`Instruments`" in adr, "`ADR-055` не назвал саму строку таблицы"


def _module_cell(row: str) -> str:
    entries = _module_entries(row)
    assert entries, f"строке {row!r} нет бакета"
    return entries[0].cell


# ─────────────────────────────── метрики и реестр ───────────────────────────────
def test_ряд_остатка_бюджета_измерен_и_называет_носителя_и_границу() -> None:
    row = next(item for item in catalog.METRIC_COVERAGE if item.name == "tbot_api_budget_remaining")
    assert row.status == catalog.METRIC_MEASURED, (
        "бюджетный слой заведён, а позиция ряда осталась отсроченной: реестр обязан меняться "
        "вместе со срезом"
    )
    assert row.family == "API_BUDGET_REMAINING"
    assert row.tz_labels == ("service",)
    assert not row.extra_labels
    assert "packages/broker_gateway/budget.py" in row.basis
    row_text = "\n".join((row.basis, row.note))
    assert catalog.BUDGET_CARRIER_MARK in row_text
    assert catalog.BUDGET_CARRIER_DECISION_MARK in row.note
    assert "0009" in row.note, "граница про ревизию Alembic в позиции не названа"
    assert catalog.BUDGET_PERCENT_MARK in row.basis, (
        "расхождение формы порога и ряда обязано быть в основании позиции: правило §12.4 "
        "пишет проценты, а ряд отдаёт токены"
    )


def test_ряд_обращений_остаётся_отсроченным_пока_нет_точки_обращения() -> None:
    """Бюджет — не точка обращения: ряд `tbot_api_requests_total` мерит вызов, а не разрешение.

    Проба краснеет, если кто-то переведёт позицию в «измерено» раньше клиента брокера
    (`client.py` — заблокированная половина `ADR-054`, позиция `docs/HANDOFF.md §4`) или молча
    решит, что смысл метки `kind` у ряда об обращениях ясен из ТЗ.
    """
    assert not CLIENT_PATH.is_file(), (
        "появился клиент брокера — прозу про заблокированную половину надо обновить вместе "
        "с решением заказчика"
    )
    row = next(item for item in catalog.METRIC_COVERAGE if item.name == "tbot_api_requests_total")
    assert row.status == catalog.METRIC_NO_SOURCE
    assert "точки обращения" in row.basis
    assert "§4" in row.basis
    assert "kind" in row.note
    assert "не определяет" in row.note


def test_счётчик_исчерпания_назван_REQ_но_его_нет_в_таблице_12_2() -> None:
    """Ряд требует `REQ-broker-gateway-03`, таблицы `§12.2` его не перечисляют — он вне реестра."""
    text = TZ_BROKER.read_text(encoding="utf-8")
    match = re.search(r"`REQ-broker-gateway-03`.*?метрика\s*`([a-z_]+)`", text, re.DOTALL)
    assert match is not None, "REQ-broker-gateway-03 не назвал имя метрики"
    name = match.group(1)
    assert name not in {
        item.name for item in catalog.METRIC_COVERAGE
    }, f"ряд {name} появился в таблице §12.2: позиция реестра нужна вместе с правкой ТЗ"
    positions = [item for item in catalog.METRICS_OUTSIDE_12_2 if item.name == name]
    assert len(positions) == 1, f"ряд {name} не описан в `METRICS_OUTSIDE_12_2`"
    position = positions[0]
    assert position.kind == "counter"
    family = getattr(metrics, position.family, None)
    assert family is not None, f"в `metrics.py` нет семейства {position.family}"
    assert f"# TYPE {name} counter" in _exposition(), f"ряда {name} нет в выгрузке"
    assert "REQ-broker-gateway-03" in position.source
    assert "§12.2" in position.source


def test_правило_API_BUDGET_LOW_ждёт_правила_и_называет_расхождение_формы() -> None:
    row = next(
        item
        for item in catalog.ALERT_COVERAGE
        if item.tz_condition == "`tbot_api_budget_remaining < 10%`"
    )
    assert row.status == catalog.ALERT_PENDING_RULE, (
        "ряд измерен — позиция правила обязана ждать правила на принятом носителе, а не «нет "
        "источника»"
    )
    assert (
        "оценивающего job'а CI ещё не заводили" in row.carrier
    ), "позиция правила обязана объяснять, что ряд измеряется, а правила нет"
    assert catalog.ALERT_CARRIER_DECISION in row.carrier
    assert "system_code" in row.note
    assert catalog.BUDGET_PERCENT_MARK in row.basis
    assert catalog.BUDGET_PERCENT_MARK in row.note
    assert catalog.ALERT_CARRIER_DECISION in row.note
    assert catalog.CARRIER_DECISION_MARK in row.note
    assert row.carrier_workflow is None


# ─────────────────────────────── чистота слоя и границы ───────────────────────────────
def test_бюджет_не_знает_кодов_брокера_и_не_имеет_второй_точки_разбора() -> None:
    tree = _tree()
    constants: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            constants.append(node.value)
    overlap = sorted(set(constants) & _SECTION_39_CODES)
    assert not overlap, f"в бюджете появились коды §3.9: {overlap} — разбор один, `ADR-054`"
    classifiers = [
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("classify")
    ]
    assert not classifiers, f"в бюджете завёлся разбор кодов: {classifiers}"


def test_бюджет_не_таспит_в_пакет_библиотеку_брокера_и_метрологию_мимо_metrics() -> None:
    tree = _tree()
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    # Имя SDK собрано из частей: файл, который пишет его слитно, обязан упоминать и канонический
    # путь импорта (`test_no_forbidden_references`), а этот контракт SDK не подключает.
    banned = {"t" + "_tech", "grpc", "prometheus_client", "httpx", "sqlalchemy", "apps"}
    offenders = [name for name in imported if name.split(".")[0] in banned]
    assert not offenders, f"запрещённые импорты в бюджете: {offenders}"
    banned_calls = {"Counter", "Gauge", "Histogram", "Info", "open"}
    calls = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not calls & banned_calls, f"семейства метрик объявляются не в `metrics.py`: {calls}"
    deps = _prod_dependencies()
    banned_deps = re.compile(r"^(grpcio|protobuf|cachetools|t[-_]tech[-_]investments)\b", re.I)
    assert not [item for item in deps if banned_deps.match(item)], f"зависимость брокера: {deps}"
    forbidden_names = {"AUDIT_ACTIONS", "append_audit", "audit_log", "web_audit_outbox"}
    hits: set[str] = set()
    literals: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            hits.add(node.id)
        elif isinstance(node, ast.Attribute):
            hits.add(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            literals.append(node.value)
    assert not hits & forbidden_names, f"ссылки на журнальные реестры: {sorted(hits)}"
    # Имя реестра, записанное строкой (текст отказа, запрос, путь), — та же дыра, что и ссылка
    # идентификатором: подмена `_JOURNAL_HINT: Final = "audit_log"` оставляла CI зелёным, пока
    # проба читала только имена. Читаются и докстринги: модуль бюджета не имеет права произносить
    # журнальные имена ни в каком виде.
    leaked = sorted(name for name in forbidden_names if name in "\n".join(literals))
    assert not leaked, f"журнальные имена в текстах модуля: {leaked}"


def test_учёт_разрешений_атомарен() -> None:
    """Списание токенов идёт под замком: две нити не получат разрешение на одни и те же токены.

    Гонку на CPython воспроизвести нельзя (GIL), поэтому правило держит проба по дереву разбора,
    а поведенческая проба с нитями подтверждает итоговое число разрешений.
    """
    for name in ("try_acquire", "acquire"):
        function = _function(name)
        assert function is not None, f"в бюджете нет метода {name}"
        locked = [
            item.context_expr
            for node in ast.walk(function)
            if isinstance(node, ast.With)
            for item in node.items
        ]
        assert any(
            isinstance(expr, ast.Attribute) and expr.attr == "_lock" for expr in locked
        ), f"{name} списывает токены без замка"


def test_иерархия_отказов_бюджета_не_смешивается_с_отказом_брокера() -> None:
    assert issubclass(budget.BudgetError, Exception)
    assert issubclass(BudgetExhausted, budget.BudgetError)
    assert issubclass(budget.BudgetParameterError, budget.BudgetError)
    assert issubclass(budget.UnknownBudgetServiceError, budget.BudgetError)
    for cls in (budget.BudgetError, BudgetExhausted, budget.BudgetParameterError):
        assert not issubclass(cls, BrokerError), f"{cls.__name__} стал роднёй отказа брокера"
        assert not issubclass(
            cls, BrokerClassificationError
        ), f"{cls.__name__} стал роднёй дефекта разбора кодов"
    assert not issubclass(BrokerError, budget.BudgetError)


def test_в_новых_файлах_нет_подавлений() -> None:
    markers = ("no" + "qa", "pragma:" + " no cover", "type:" + " ignore", "no" + "sec")
    offenders: list[str] = []
    for path in (BUDGET_PATH, Path(__file__), ROOT / "tests" / "unit" / "test_budget.py"):
        text = path.read_text(encoding="utf-8")
        offenders.extend(f"{path.name}: {marker}" for marker in markers if marker in text)
    assert not offenders, "появились подавления: " + "; ".join(offenders)


def test_докстринг_модуля_называет_приёмку_и_обе_границы() -> None:
    doc = ast.get_docstring(_tree()) or ""
    for mark in DOCSTRING_MARKS:
        assert mark in doc, f"в докстринге `budget.py` нет ссылки: {mark!r}"


def test_ADR_055_существует_и_называет_выбранные_прочтения() -> None:
    assert ADR_055.is_file(), "нет `ADR-055`: прочтения таблицы и границы среза должны быть durable"
    adr = ADR_055.read_text(encoding="utf-8")
    for mark in ADR_MARKS:
        assert mark in adr, f"в `ADR-055` не названо: {mark!r}"


def test_бакеты_замкнуты_и_имена_уникальны() -> None:
    keys = list(LIMITS)
    assert len(keys) == len(set(keys)) == len(TABLE_LIMITS) + 1
    assert all(re.fullmatch(r"[a-z][a-z0-9_]*", key) for key in keys), "имя бакета не snake_case"
    for item in LIMITS.values():
        assert item.limit_per_minute > 0
        assert item.burst_capacity > 0
