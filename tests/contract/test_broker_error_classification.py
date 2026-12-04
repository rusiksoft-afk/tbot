"""Контракт классификации отказов брокера: имена и значения из ТЗ, закрытость наборов, чистота
слоя и честная граница среза (`TZ` §3.9, §7.2 п. 8, `REQ-broker-gateway-06`, `ADR-054`, `T-201` срез `R1`).

Поведение разбора держит `tests/unit/test_broker_errors.py`. Здесь проверяется то, что разъезжается
тихо и без падения кода:

* восемь значений `kind` обязаны оставаться скобкой из `REQ-broker-gateway-06`, а пять полей —
  полями из того же предложения ТЗ (правка ТЗ — работа заказчика, и контракт обязан её потребовать);
* справочник HTTP-кодов обязан быть ровно перечнем §3.9 — в обе стороны: и «все коды ТЗ разобраны»,
  и «в модуле нет кода, которого ТЗ не называет»;
* набор `mutation_safe = false` обязан быть ровно перечнем неизвестности §7.2 п. 8: «чинить
  осторожность» на весь набор 4xx нельзя, и «расширить unknown на 429» — тоже;
* слой не читает текст отказа и не имеет побочных эффектов: ни базы, ни метрик, ни журнала, ни сети;
* точка разбора одна;
* тексты нового среза без подавлений, реестры `ADR-025`/`ADR-028`/`ADR-039` этим срезом не тронуты:
  ряды реестра, владельцем которых назван `T-201`, обязаны оставаться «нет источника»;
* и главное: вторая половина `T-201` (async-клиенты, request-модели, gRPC-mock) **не** заведена,
  потому что упирается в новую зависимость и новый исходящий адрес — стоп-точку `TZ` §15.1. Пока
  решения заказчика нет, в репозитории не появляется ни `client.py`/`target.py`, ни импорт
  `t_tech.invest.grpc`, ни зависимость `grpcio` в продакшн-списке. Пакет при этом не заморожен:
  `budget.py` (`T-202`) и ряды `T-207` приходят своими срезами. Когда решение по библиотеке будет
  принято, этот контракт правится вместе со срезом клиентов — и только так: молча половина не
  появляется.
"""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path
from typing import Final

from packages.broker_gateway.errors import (
    ERROR_KINDS,
    FALLBACK_HTTP_KIND,
    GRPC_STATUS_KINDS,
    GRPC_STATUS_NAMES,
    HTTP_STATUS_KINDS,
    MUTATION_UNSAFE_KINDS,
    RETRYABLE_KINDS,
    BrokerError,
)
from packages.common.metric_catalog import METRIC_COVERAGE, METRIC_NO_SOURCE
from tests.paths import ROOT

TZ_BROKER: Final = ROOT / "docs" / "tz" / "03-tinvest-api-contract.md"
TZ_ORDER: Final = ROOT / "docs" / "tz" / "07-order-execution.md"
PACKAGE: Final = ROOT / "packages" / "broker_gateway"
ERRORS_PATH: Final = PACKAGE / "errors.py"
ADR_054: Final = ROOT / "docs" / "adr" / "ADR-054-broker-error-classification-layer.md"

#: Файлы заблокированной половины `T-201` (`tasks/todo.md`: `packages/broker_gateway/client.py`,
#: `target.py`). Они появляются только вместе с решением заказчика о библиотеке брокера
#: (`ADR-054` п. 3 контекста), и до этого решения в пакете не возникает ни одного импорта вендора.
#: Пакет при этом не заморожен: `budget.py` (`T-202`) и ряды `T-207` в этот запрет не входят.
BLOCKED_PACKAGE_FILES: Final[frozenset[str]] = frozenset({"client.py", "target.py"})

#: Файлы этого среза: правило чистости слоя относится к ним, а ко всему пакету — только запрет
#: второй точки разбора, импорта вендора и журнальных реестров.
SLICE_FILES: Final[tuple[str, ...]] = ("__init__.py", "errors.py")


def _package_modules() -> list[Path]:
    return sorted(path for path in PACKAGE.rglob("*.py") if "__pycache__" not in path.parts)


def _slice_modules() -> list[Path]:
    modules = [PACKAGE / name for name in SLICE_FILES]
    for path in modules:
        assert path.is_file(), f"срез `R1` потерял файл слоя: {path.relative_to(ROOT)}"
    return modules


def _req06_sentence() -> str:
    """Предложение `REQ-broker-gateway-06` целиком, как оно напечатано в §3.9."""
    text = TZ_BROKER.read_text(encoding="utf-8")
    match = re.search(r"`REQ-broker-gateway-06`.*?(?:\n\n|\Z)", text, re.DOTALL)
    assert match is not None, "в §3.9 не найдено предложение REQ-broker-gateway-06"
    return match.group(0)


def _tz_kinds() -> list[str]:
    clause = _req06_sentence()
    match = re.search(r"`kind` \(([^)]*)\)", clause)
    assert match is not None, "в REQ-broker-gateway-06 не найдена скобка значений kind"
    return [value.strip().strip("`").strip() for value in match.group(1).split("|")]


def _tz_field_names() -> list[str]:
    clause = _req06_sentence()
    tail = clause[clause.index("`kind`") :]
    return re.findall(r"`([a-z][a-z_]*)`", tail)


def _tz_http_codes() -> set[int]:
    """Все трёхзначные коды абзаца §3.9 про HTTP/gRPC-коды (включая группу `500/501/503/504`)."""
    text = TZ_BROKER.read_text(encoding="utf-8")
    match = re.search(r"HTTP/gRPC-коды, которые обязан различать слой:(.*?)\n\n", text, re.DOTALL)
    assert match is not None, "в §3.9 не найден абзац про HTTP/gRPC-коды"
    return {int(value) for value in re.findall(r"\b([45]\d{2})\b", match.group(1))}


def _tz_uncertain_codes() -> set[int]:
    """Коды пункта 8 §7.2 — перечня, после которого мутация уходит в `unknown` (§7.4)."""
    text = TZ_ORDER.read_text(encoding="utf-8")
    match = re.search(r"^8\.\s+(\d{3}(?:/\d{3})+)", text, re.MULTILINE)
    assert match is not None, "в §7.2 не найден пункт 8 с перечнем кодов неизвестности"
    return {int(value) for value in match.group(1).split("/")}


def _production_dependencies() -> list[str]:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        data = tomllib.load(handle)
    return [str(item) for item in data["project"]["dependencies"]]


def test_kind_значения_это_скобка_REQ_broker_gateway_06() -> None:
    assert set(_tz_kinds()) == set(ERROR_KINDS)
    assert len(_tz_kinds()) == len(ERROR_KINDS), "в скобке ТЗ дублируются значения"


def test_пять_полей_из_ТЗ_держатся_одним_именем_исключения() -> None:
    assert "BrokerError" in _req06_sentence()
    assert BrokerError.__name__ == "BrokerError"
    fields = set(_tz_field_names())
    assert fields == {"kind", "code", "request_id", "retryable", "mutation_safe"}
    exposed = {
        name
        for name in dir(BrokerError)
        if isinstance(getattr(BrokerError, name), property) and not name.startswith("_")
    }
    assert fields == exposed, f"публичные свойства исключения: {sorted(exposed)}"


def test_HTTP_справочник_ровно_перечень_кодов_3_9_в_обе_стороны() -> None:
    tz_codes = _tz_http_codes()
    assert tz_codes == set(HTTP_STATUS_KINDS), (
        f"в ТЗ: {sorted(tz_codes - set(HTTP_STATUS_KINDS))}, "
        f"вне ТЗ в модуле: {sorted(set(HTTP_STATUS_KINDS) - tz_codes)}"
    )


def test_набор_неизвестности_мутации_совпадает_с_перечнем_7_2_п8() -> None:
    uncertain = _tz_uncertain_codes()
    assert uncertain <= set(HTTP_STATUS_KINDS), f"§7.2 п. 8 называет код: {sorted(uncertain)}"
    for code, kind in HTTP_STATUS_KINDS.items():
        assert (kind in MUTATION_UNSAFE_KINDS) is (
            code in uncertain
        ), f"код {code} ({kind}) выпал из перечня неизвестности §7.2 п. 8"


def test_сетевые_обрывы_из_7_2_п8_живут_в_gRPC_и_не_живут_в_HTTP() -> None:
    """§7.2 п. 8 добавляет к кодам «сетевые обрывы»: у HTTP-справочника их нет, у gRPC — есть."""
    assert "transport" not in set(HTTP_STATUS_KINDS.values())
    break_codes = {code for code, kind in GRPC_STATUS_KINDS.items() if kind == "transport"}
    assert break_codes, "в gRPC-справочнике нет ни одного транспортного отказа"
    assert {GRPC_STATUS_KINDS[code] for code in break_codes} <= MUTATION_UNSAFE_KINDS


def test_значения_kind_в_модуле_замкнуты_а_таблицы_без_дублей_ключей() -> None:
    used = (
        set(HTTP_STATUS_KINDS.values())
        | set(GRPC_STATUS_KINDS.values())
        | set(RETRYABLE_KINDS)
        | set(MUTATION_UNSAFE_KINDS)
        | {FALLBACK_HTTP_KIND}
    )
    assert used <= set(ERROR_KINDS), f"вне набора §3.9: {sorted(used - set(ERROR_KINDS))}"

    kind_tables = {"_HTTP_STATUS_KINDS", "_GRPC_STATUS_KINDS"}
    all_tables = kind_tables | {"_GRPC_STATUS_NAMES"}
    parsed: dict[str, list[int]] = {}
    for node in ast.walk(ast.parse(ERRORS_PATH.read_text(encoding="utf-8"))):
        name: str | None = None
        value_node: ast.expr | None = None
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name, value_node = node.targets[0].id, node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name, value_node = node.target.id, node.value
        if name not in all_tables or not isinstance(value_node, ast.Dict):
            continue
        keys = [key for key in value_node.keys if isinstance(key, ast.Constant)]
        assert all(isinstance(key.value, int) for key in keys), f"{name}: ключ не число"
        numbers = [int(key.value) for key in keys]
        assert len(numbers) == len(set(numbers)), f"{name}: дубль ключа в таблице"
        parsed[name] = numbers
        values = [
            value.value
            for value in value_node.values
            if isinstance(value, ast.Constant) and isinstance(value.value, str)
        ]
        assert len(values) == len(value_node.values), f"{name}: значение не строка"
        if name in kind_tables:
            assert set(values) <= set(ERROR_KINDS), f"{name}: значение вне набора §3.9"
        else:
            assert set(values) == set(GRPC_STATUS_NAMES.values()), f"{name}: имена не эталонные"
    assert set(parsed) == all_tables, f"разобраны не все таблицы: {sorted(parsed)}"
    assert set(parsed["_GRPC_STATUS_KINDS"]) == set(
        range(1, 17)
    ), "набор кодов gRPC больше не замкнут спецификацией 1…16"


def test_разбор_не_читает_текст_отказа() -> None:
    tree = ast.parse(ERRORS_PATH.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "classify_broker_fault":
            attributes = {sub.attr for sub in ast.walk(node) if isinstance(sub, ast.Attribute)}
            assert (
                "detail" not in attributes
            ), "разбор читает detail: текст отказа влияет на вердикт"
        if isinstance(node, ast.ClassDef) and node.name == "BrokerError":
            stored = {
                sub.attr
                for sub in ast.walk(node)
                if isinstance(sub, ast.Attribute) and isinstance(sub.ctx, ast.Store)
            }
            assert (
                not {"detail", "raw", "response", "body"} & stored
            ), "BrokerError хранит текст отказа"


def test_слой_не_импортирует_прикладное_базу_метрики_журнал_сеть() -> None:
    forbidden = {
        "apps",
        "packages",
        "grpc",
        "t_tech",
        "httpx",
        "sqlalchemy",
        "structlog",
        "logging",
        "socket",
        "subprocess",
        "prometheus_client",
    }
    offenders: list[str] = []
    banned_calls = {"open", "Counter", "Histogram", "Gauge"}
    for path in _slice_modules():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules = [node.module]
            else:
                modules = []
            offenders.extend(
                f"{path.relative_to(ROOT)}: {name}"
                for name in modules
                if name.split(".")[0] in forbidden
            )
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in banned_calls
            ):
                offenders.append(f"{path.relative_to(ROOT)}: вызов {node.func.id}")
    assert not offenders, "слой не чистый: " + "; ".join(offenders)


def test_точка_разбора_одна() -> None:
    classifiers: list[str] = []
    for path in _package_modules():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name.startswith("classify"):
                classifiers.append(node.name)
    assert classifiers == ["classify_broker_fault"], f"веток разбора несколько: {classifiers}"


def test_библиотеки_брокера_в_репозитории_нет_и_клиентской_половины_тоже() -> None:
    """Пока решение заказчика о новой зависимости нет, половина `T-201` не появляется молча.

    Принятое решение правит этот контракт вместе со срезом клиентов: `REQ-broker-gateway-01`
    требует импортов `t_tech.invest.grpc`, а канонический путь сторожит
    `tests/contract/test_no_forbidden_references.py`.
    """
    deps = _production_dependencies()
    banned = re.compile(r"^(grpcio|protobuf|cachetools|t[-_]tech[-_]investments)\b", re.IGNORECASE)
    assert not [
        item for item in deps if banned.match(item)
    ], f"в продакшн-списке появилась зависимость брокера: {deps}"
    # Проверка по дереву разбора, а не по тексту: упоминать канонический путь импорта в докстринге
    # (как это делает `errors.py`, описывая заблокированную половину) — законно, а вот `import`
    # до решения заказчика — нет. Каноничность самого пути сторожит
    # `tests/contract/test_no_forbidden_references.py`.
    sdk_modules = ("t_tech", "grpc")
    offenders: list[str] = []
    for path in list((ROOT / "apps").rglob("*.py")) + list((ROOT / "packages").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            offenders.extend(
                f"{path.relative_to(ROOT)}: {name}"
                for name in names
                if name.split(".")[0] in sdk_modules
            )
    assert not offenders, "импорт библиотеки брокера до решения заказчика: " + "; ".join(offenders)
    present = {path.name for path in _package_modules()}
    assert not present & set(
        BLOCKED_PACKAGE_FILES
    ), f"заблокированная половина `T-201` появилась без решения заказчика: {sorted(present)}"
    assert (
        ADR_054.is_file()
    ), "ADR-054 обязан называть причину, по которой половина среза заблокирована"
    adr_text = ADR_054.read_text(encoding="utf-8")
    for mark in ("REQ-broker-gateway-01", "grpcio", "новая зависимость", "исходящ"):
        assert mark in adr_text, f"в ADR-054 не названа граница: {mark!r}"


def test_реестр_метрик_ADR_039_не_утверждает_что_счётчик_ошибок_уже_есть() -> None:
    """Ряды, владельцем которых назван `T-201`, остаются «нет источника»: слой ничего не мерит.

    Ряды `T-202` и `T-207` сюда не входят: их срез-владелец вправе перевести в «измерено» своим
    срезом, и этот контракт ему не мешает.
    """
    rows = [row for row in METRIC_COVERAGE if row.name.startswith("tbot_api")]
    assert rows, "реестр §12.2 потерял ряды брокерского контура"
    owned = [row for row in rows if "T-201" in row.owner]
    assert owned, "у брокерских рядов больше нет владельца `T-201`"
    for row in owned:
        assert (
            row.status == METRIC_NO_SOURCE
        ), f"ряд {row.name} назван {row.status!r}, хотя клиента брокера в репозитории нет"
    errors_rows = [row for row in rows if row.name == "tbot_api_errors_total"]
    assert len(errors_rows) == 1
    assert errors_rows[0].status == METRIC_NO_SOURCE
    assert "T-201" in errors_rows[0].owner
    assert errors_rows[0] in owned


def test_в_новом_срезе_нет_подавлений() -> None:
    # Список строится из частей, чтобы проверка не находила саму себя в собственном тексте.
    markers = ("no" + "qa", "pragma:" + " no cover", "type:" + " ignore", "no" + "sec")
    offenders: list[str] = []
    for path in _package_modules():
        text = path.read_text(encoding="utf-8")
        offenders.extend(
            f"{path.relative_to(ROOT)}: {marker}" for marker in markers if marker in text
        )
    for name in (
        "tests/unit/test_broker_errors.py",
        "tests/contract/test_broker_error_classification.py",
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        offenders.extend(f"{name}: {marker}" for marker in markers if marker in text)
    assert not offenders, "появились подавления проверок: " + "; ".join(offenders)


def test_реестры_журнала_и_оповещений_срез_не_трогает() -> None:
    """Новых имён `audit_log` (§8.7, `ADR-025`) и строк outbox (`ADR-028`) этот срез не заводит.

    Проверка — по дереву разбора: называть границы реестров словами в докстринге законно
    (`errors.py` обязана объяснять, почему журнал ведёт не она), а обращаться к слоям журнала,
    импортировать их или изобретать имя события — нет.
    """
    forbidden_names = {"AUDIT_ACTIONS", "append_audit", "audit_log", "web_audit_outbox"}
    hits: list[str] = []
    for path in _package_modules():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            found: set[str] = set()
            if isinstance(node, ast.Name):
                found.add(node.id)
            elif isinstance(node, ast.Attribute):
                found.add(node.attr)
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.add(node.module)
            hits.extend(
                f"{path.relative_to(ROOT)}: {name}" for name in sorted(found & forbidden_names)
            )
    assert not hits, "в слое брокера появились ссылки на журнальные реестры: " + "; ".join(hits)


def test_имя_класса_и_поля_совпадают_с_текстом_модуля() -> None:
    """Модуль обязан называть своё правило: `REQ-06` и `ADR-054` в докстринге — ссылки, на которые
    опирается следующая сессия, а не украшение."""
    doc = ast.get_docstring(ast.parse(ERRORS_PATH.read_text(encoding="utf-8"))) or ""
    for mark in ("REQ-broker-gateway-06", "ADR-054", "REQ-broker-gateway-01"):
        assert mark in doc, f"в докстринге модуля нет ссылки: {mark}"
