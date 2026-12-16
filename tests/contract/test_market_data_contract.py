"""Гейт среза `T-206` `R2`: реестр интервалов `§3.7` и range-загрузчик истории (`ADR-109`).

Носитель — `packages/market_data/history.py`. Гейт держит:

1. **Реестры интервалов, способов загрузки, потолков ответов и глубин одного запроса сверяются
   с текстом `TZ` §3.7 в обе стороны.** Выпавший токен, токен без текста, переставленный
   порядок, подменённое число потолка и снятая оговорка «глубина ≤200 минут» красят CI: реестр
   — единственный держатель ширины окна, а окно решает, сколько рядов влезет в один ответ.
2. **Граница «глубина одного запроса ↔ возраст рядов» названа разделением:** оговорки `≤` —
   реестр `INTERVAL_REQUEST_DEPTH_SECONDS`, а «до 1 дня / 3 недель / 3 месяцев / 6 лет / 10
   лет» — вне зоны слоя и не получают здесь второго перечня; тексты возраста не копируются
   в носитель (проба), а оформлением названы словами.
3. **Слова, перечни, отображения и открытая поверхность — закрытые реестры гейта:** имена
   сверяются составом, а не числом; `LOAD_REFUSAL_*_WORDS` остаются половинами чужих носителей
   (`ADR-098`, `ADR-099`), а не собственными копиями.
4. **Знаки ветвей охраны — закрытый перечень с полом (48), места ошибочного обращения — парой
   «функция → имя слова», отказов полей отчёта — числом (20).** Снятая ветвь красна даже
   когда поведение не меняется.
5. **Порядок загрузчика заперт отметками тела:** проверки аргументов до базы, переход в работу
   с коммитом до первой доставки, один `commit` на окно, шаг чекпойнта после записей окна,
   `finish` после цикла, откат перед каждой остановкой (семь откатов).
6. **Слой чист:** нет клиента брокера (`ADR-054`), нет бюджета (`ADR-055`), нет сна, времени
   процесса, метрик, DDL и сырого SQL; импорты — закрытый перечень корней. Живая половина
   вызывается ровно одним шагом job'а `миграции` с `-rs` после шага `ADR-099`, а оформление
   называет отметки и числа этого гейта.
"""

from __future__ import annotations

import ast
import inspect
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import yaml

from packages.market_data import history as carrier
from packages.storage import candles as candle_carrier
from packages.storage import history_jobs as job_carrier

CI_FILE = Path(".github/workflows/ci.yml")
TZ_FILE = Path("docs/tz/03-tinvest-api-contract.md")
ADR_FILE = Path("docs/adr/ADR-109-market-data-interval-registry-and-range-loader-gate.md")
UNIT_FILE = Path("tests/unit/test_history_loader.py")
LIVE_FILE = Path("tests/integration/test_history_loader_db.py")

CARRIER_SOURCE = inspect.getsource(carrier)
CARRIER_TREE = ast.parse(CARRIER_SOURCE)

# --- границы гейта: число каждой сверяется таблицей границ оформления (`ADR-099` приём) ---------

MIN_WORD_CONSTANTS_109: int = 30
MIN_GUARD_MARKS_109: int = 48
MIN_VALUE_ERROR_RAISES_109: int = 20
MIN_ARG_REFUSAL_WORDS_109: int = 7
MIN_INTERVAL_TOKENS_109: int = 16
MIN_TZ_LIMIT_GROUPS_109: int = 9
MIN_TZ_AGE_DEPTH_TOKENS_109: int = 5
MIN_SURFACE_NAMES_109: int = 61
MIN_OFFLINE_TEST_DEFS_109: int = 80
MIN_LIVE_TEST_DEFS_109: int = 9
MIN_LIVE_STEP_RUNS_109: int = 1
MIN_LIVE_MARKS_109: int = 8
MIN_ADR_109_MARKERS: int = 17
MIN_REFUSAL_WORDS_NAMED_109: int = 18
MIN_LOADER_ROLLBACKS_109: int = 7

FLOOR_FORMS_109: dict[str, int] = {
    "MIN_WORD_CONSTANTS_109": 30,
    "MIN_GUARD_MARKS_109": 48,
    "MIN_VALUE_ERROR_RAISES_109": 20,
    "MIN_ARG_REFUSAL_WORDS_109": 7,
    "MIN_INTERVAL_TOKENS_109": 16,
    "MIN_TZ_LIMIT_GROUPS_109": 9,
    "MIN_TZ_AGE_DEPTH_TOKENS_109": 5,
    "MIN_SURFACE_NAMES_109": 61,
    "MIN_OFFLINE_TEST_DEFS_109": 80,
    "MIN_LIVE_TEST_DEFS_109": 9,
    "MIN_LIVE_STEP_RUNS_109": 1,
    "MIN_LIVE_MARKS_109": 8,
    "MIN_ADR_109_MARKERS": 17,
    "MIN_REFUSAL_WORDS_NAMED_109": 18,
    "MIN_LOADER_ROLLBACKS_109": 7,
}

# --- разбор текста TZ §3.7: единственный эталон реестров ----------------------------------------

_INTERVALS_SENTENCE_RE: Final = re.compile(r"Интервалы свечей:\s*`([^`]+)`")
_LIMITS_SEGMENT_RE: Final = re.compile(
    r"Ограничения запроса:(.*?);\s*глубина выборки:(.*?)\.\s*Источник свечей:", re.DOTALL
)
_LIMIT_GROUP_RE: Final = re.compile(r"(\d+)\s*(?:свечей\s*)?\(([^)]*)\)")
_MEMBER_TOKEN_RE: Final = re.compile(r"^(\d*)(SEC|MIN|HOUR|DAY|WEEK|MONTH)$", re.IGNORECASE)
_MEMBER_DEPTH_RE: Final = re.compile(r"≤\s*(\d+)\s*(минут|часов)", re.IGNORECASE)
_AGE_MEMBER_RE: Final = re.compile(
    r"(?P<token>\d*(?:sec|min|hour|day|week|month))\s*—\s*до\s*\d+\s*"
    r"(?:дн[а-я]*|недел[а-я]*|месяц[а-я]*|лет)",
    re.IGNORECASE,
)
_SOURCE_TOKEN_RE: Final = re.compile(r"`([A-Z_]+)`")


def _tz_37() -> str:
    документ = TZ_FILE.read_text(encoding="utf-8")
    начало = документ.index("## 3.7 Исторические данные")
    конец = документ.index("## 3.8", начало)
    return документ[начало:конец]


def _tz_interval_tokens() -> tuple[str, ...]:
    написанное = _INTERVALS_SENTENCE_RE.search(_tz_37())
    assert написанное is not None, "текст §3.7 больше не перечисляет интервалы свечей"
    return tuple(item.strip() for item in написанное.group(1).split(","))


def _tz_source_tokens() -> tuple[str, ...]:
    раздел = _tz_37()
    начало = раздел.index("Источник свечей:")
    конец = раздел.find("\n\n", начало)
    assert конец != -1, "абзац про источник свечей не заканчивается в разделе §3.7"
    return tuple(_SOURCE_TOKEN_RE.findall(раздел[начало:конец]))


def _tz_limit_groups() -> list[tuple[int, tuple[str, ...], tuple[tuple[str, int], ...]]]:
    """Группы «число (перечень токенов[, оговорка глубины])» из текста `§3.7`."""
    написанное = _LIMITS_SEGMENT_RE.search(_tz_37())
    assert написанное is not None, "текст §3.7 больше не разделяет лимиты и глубину выборки"
    группы: list[tuple[int, tuple[str, ...], tuple[tuple[str, int], ...]]] = []
    for число, члены in _LIMIT_GROUP_RE.findall(написанное.group(1)):
        токены: list[str] = []
        оговорки: list[tuple[str, int]] = []
        for кусок in члены.replace("/", ",").split(","):
            кусок = кусок.strip()
            токен = _MEMBER_TOKEN_RE.match(кусок)
            if токен:
                токены.append(f"{токен.group(1)}{токен.group(2).upper()}")
                continue
            глубина = _MEMBER_DEPTH_RE.search(кусок)
            if глубина and токены:
                множитель = 60 if глубина.group(2).lower() == "минут" else 3600
                оговорки.append((токены[-1], int(глубина.group(1)) * множитель))
        группы.append((int(число), tuple(токены), tuple(оговорки)))
    return группы


def _tz_age_depth_tokens() -> tuple[str, ...]:
    написанное = _LIMITS_SEGMENT_RE.search(_tz_37())
    assert написанное is not None, "текст §3.7 больше не перечисляет глубину выборки по возрасту"
    return tuple(
        находка.group("token").upper() for находка in _AGE_MEMBER_RE.finditer(написанное.group(2))
    )


# --- закрытые реестры гейта -----------------------------------------------------------------------

CARRIER_WORD_NAMES: frozenset[str] = frozenset(
    {
        "LOAD_ALREADY_FINISHED",
        "LOAD_ALREADY_FINISHED_ROW_TERMINAL",
        "LOAD_ANSWER_INTERVAL_MISMATCH",
        "LOAD_ANSWER_OVER_INTERVAL_LIMIT",
        "LOAD_ANSWER_ROWS_HAVE_DUPLICATES",
        "LOAD_ANSWER_ROWS_NOT_SORTED",
        "LOAD_ANSWER_ROW_TYPE",
        "LOAD_ANSWER_TS_OUTSIDE_WINDOW",
        "LOAD_ANSWER_UID_MISMATCH",
        "LOAD_ARG_INTERVAL_UNKNOWN",
        "LOAD_ARG_INTERVAL_UNLOADABLE",
        "LOAD_ARG_PORT_SHAPE",
        "LOAD_ARG_RESUME_OUTSIDE_RANGE",
        "LOAD_ARG_SOURCE_NOT_GIVEN",
        "LOAD_ARG_SOURCE_NOT_LOADER",
        "LOAD_ARG_SOURCE_UNKNOWN",
        "LOAD_COMPLETED",
        "LOAD_COMPLETED_RANGE_COVERED",
        "LOAD_REFUSAL_ANSWER",
        "LOAD_REFUSAL_SOURCE",
        "LOAD_REFUSAL_STATE",
        "LOAD_REFUSAL_WRITE",
        "LOAD_STOPPED_ANSWER",
        "LOAD_STOPPED_ANSWER_REJECTED",
        "LOAD_STOPPED_SOURCE",
        "LOAD_STOPPED_SOURCE_PORT_FAILURE",
        "LOAD_STOPPED_STATE",
        "LOAD_STOPPED_STATE_CONCURRENT",
        "LOAD_STOPPED_WRITE",
        "LOAD_STOPPED_WRITE_ROW_REJECTED",
    }
)

CARRIER_REGISTRY_MEMBERS: dict[str, tuple[object, ...]] = {
    "MARKET_INTERVALS": (
        "5SEC",
        "10SEC",
        "30SEC",
        "1MIN",
        "2MIN",
        "3MIN",
        "5MIN",
        "10MIN",
        "15MIN",
        "30MIN",
        "HOUR",
        "2HOUR",
        "4HOUR",
        "DAY",
        "WEEK",
        "MONTH",
    ),
    "MARKET_SOURCE_TOKENS": ("UNSPECIFIED", "EXCHANGE", "INCLUDE_WEEKEND"),
    "INTERVAL_ROW_SECONDS_UNFIXED": ("MONTH",),
    "HISTORY_ARG_REFUSALS": (
        "LOAD_ARG_SOURCE_NOT_GIVEN",
        "LOAD_ARG_SOURCE_UNKNOWN",
        "LOAD_ARG_SOURCE_NOT_LOADER",
        "LOAD_ARG_INTERVAL_UNKNOWN",
        "LOAD_ARG_INTERVAL_UNLOADABLE",
        "LOAD_ARG_PORT_SHAPE",
        "LOAD_ARG_RESUME_OUTSIDE_RANGE",
    ),
    "HISTORY_ANSWER_REFUSALS": (
        "LOAD_ANSWER_ROW_TYPE",
        "LOAD_ANSWER_UID_MISMATCH",
        "LOAD_ANSWER_INTERVAL_MISMATCH",
        "LOAD_ANSWER_TS_OUTSIDE_WINDOW",
        "LOAD_ANSWER_ROWS_NOT_SORTED",
        "LOAD_ANSWER_ROWS_HAVE_DUPLICATES",
        "LOAD_ANSWER_OVER_INTERVAL_LIMIT",
    ),
    "LOAD_REPORT_VERDICTS": (
        "LOAD_COMPLETED",
        "LOAD_ALREADY_FINISHED",
        "LOAD_STOPPED_ANSWER",
        "LOAD_STOPPED_SOURCE",
        "LOAD_STOPPED_WRITE",
        "LOAD_STOPPED_STATE",
    ),
    "LOAD_STOPPED_VERDICTS": (
        "LOAD_STOPPED_ANSWER",
        "LOAD_STOPPED_SOURCE",
        "LOAD_STOPPED_WRITE",
        "LOAD_STOPPED_STATE",
    ),
    "HISTORY_LOAD_REASONS": (
        "LOAD_COMPLETED_RANGE_COVERED",
        "LOAD_ALREADY_FINISHED_ROW_TERMINAL",
        "LOAD_STOPPED_ANSWER_REJECTED",
        "LOAD_STOPPED_SOURCE_PORT_FAILURE",
        "LOAD_STOPPED_WRITE_ROW_REJECTED",
        "LOAD_STOPPED_STATE_CONCURRENT",
    ),
    "LOAD_REFUSAL_KINDS": (
        "LOAD_REFUSAL_SOURCE",
        "LOAD_REFUSAL_ANSWER",
        "LOAD_REFUSAL_WRITE",
        "LOAD_REFUSAL_STATE",
    ),
}

CARRIER_MAPPING_NAMES: frozenset[str] = frozenset(
    {
        "INTERVAL_SECONDS",
        "INTERVAL_BROKER_LIMITS",
        "INTERVAL_REQUEST_DEPTH_SECONDS",
        "LOAD_REPORT_REASON_BY_VERDICT",
    }
)

INTERVAL_SECONDS_EXPECTED: Mapping[str, int] = {
    "5SEC": 5,
    "10SEC": 10,
    "30SEC": 30,
    "1MIN": 60,
    "2MIN": 120,
    "3MIN": 180,
    "5MIN": 300,
    "10MIN": 600,
    "15MIN": 900,
    "30MIN": 1800,
    "HOUR": 3600,
    "2HOUR": 7200,
    "4HOUR": 14400,
    "DAY": 86400,
    "WEEK": 604800,
}

INTERVAL_LIMITS_EXPECTED: Mapping[str, int] = {
    "5SEC": 2500,
    "10SEC": 1250,
    "30SEC": 2500,
    "1MIN": 2400,
    "2MIN": 1200,
    "3MIN": 750,
    "5MIN": 2400,
    "10MIN": 1200,
    "15MIN": 2400,
    "30MIN": 1200,
    "HOUR": 2400,
    "2HOUR": 2400,
    "4HOUR": 700,
    "DAY": 2400,
    "WEEK": 300,
    "MONTH": 120,
}

INTERVAL_DEPTH_EXPECTED: Mapping[str, int] = {
    "5SEC": 200 * 60,
    "10SEC": 200 * 60,
    "30SEC": 20 * 3600,
}

#: Возраст рядов из текста §3.7 — вне зоны слоя, но назван: у этих токенов нет глубины
#: одного запроса, а возраст меряет не загрузчик, а источник данных (`T-207`).
TZ_AGE_TOKENS_EXPECTED: frozenset[str] = frozenset({"1MIN", "15MIN", "HOUR", "DAY", "MONTH"})

#: Места ошибочного обращения: функция носителя → имя слова, которым она отказывает.
ARG_RAISE_PAIRS: dict[str, str] = {
    "require_port_shape": "LOAD_ARG_PORT_SHAPE",
    "require_known_interval": "LOAD_ARG_INTERVAL_UNKNOWN",
    "require_loadable_interval": "LOAD_ARG_INTERVAL_UNLOADABLE",
    "build_window_plan": "LOAD_ARG_RESUME_OUTSIDE_RANGE",
}
SOURCE_GUARD_WORDS: frozenset[str] = frozenset(
    {
        "LOAD_ARG_SOURCE_NOT_GIVEN",
        "LOAD_ARG_SOURCE_UNKNOWN",
        "LOAD_ARG_SOURCE_NOT_LOADER",
    }
)

#: Закрытый перечень знаков ветвей охраны носителя (условие `if` целиком, `ast.unparse`).
CARRIER_GUARD_MARKS: tuple[str, ...] = (
    "not callable(getattr(source_port, 'fetch_window', None))",
    "not isinstance(interval, str) or interval not in MARKET_INTERVALS",
    "source is None",
    "not isinstance(source, str) or source not in MARKET_SOURCE_TOKENS",
    "source not in LOADER_SOURCE_TOKENS",
    "row_seconds is None",
    "not key.from_ts <= resume_ts <= key.to_ts",
    "depth_cap is not None",
    "not rows",
    "len(rows) > window.limit",
    "row is None",
    "open_result.row.state == HISTORY_JOB_FINISHED_STATE",
    "reason not in HISTORY_ANSWER_REFUSALS",
    "reason not in HISTORY_ARG_REFUSALS",
    "self.limit <= 0",
    "self.end <= self.start",
    "self.accepted",
    "self.reason is None or self.reason not in HISTORY_ANSWER_REFUSALS",
    "not self.detail.strip()",
    "not isinstance(row, CandleRow)",
    "row.uid != key.uid",
    "row.interval != key.interval",
    "not window.start <= row.ts < window.end",
    "previous_ts is not None",
    "self.inserted + self.replaced + self.kept_equal + self.kept_closed != self.delivered",
    "pair not in ((HISTORY_JOB_PROGRESS_MOVED, HISTORY_JOB_PROGRESS_MOVED_FORWARD), "
    "(HISTORY_JOB_PROGRESS_KEPT, HISTORY_JOB_PROGRESS_KEPT_EQUAL))",
    "self.verdict not in LOAD_REPORT_VERDICTS",
    "self.reason != LOAD_REPORT_REASON_BY_VERDICT[self.verdict]",
    "self.state_after not in HISTORY_JOB_STATES",
    "self.verdict in (LOAD_COMPLETED, LOAD_ALREADY_FINISHED)",
    "self.refusal_kind not in LOAD_REFUSAL_KINDS",
    "not self.failure_detail.strip()",
    "self.refusal_reason is None",
    "allowed is not None and self.refusal_reason not in allowed",
    "self.refusal_kind == LOAD_REFUSAL_SOURCE and (not self.refusal_reason.strip())",
    "not verdict.accepted",
    "advanced.verdict == HISTORY_JOB_PROGRESS_KEPT and "
    "advanced.reason == HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD",
    "self.reason is not None",
    "row.ts < previous_ts",
    "row.ts == previous_ts",
    "value < 0",
    "self.refusal_kind is not None or self.refusal_reason is not None",
    "self.verdict == LOAD_COMPLETED and self.state_after != HISTORY_JOB_FINISHED_STATE",
    "outcome.verdict == CANDLE_WRITTEN",
    "outcome.verdict == CANDLE_REPLACED",
    "outcome.verdict == CANDLE_KEPT",
    "outcome.reason == CANDLE_KEPT_EQUAL_REDELIVERY",
    "outcome.reason in (CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED, "
    "CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN)",
)

CARRIER_CLASS_NAMES: frozenset[str] = frozenset(
    {
        "HistoryDataError",
        "HistorySetupError",
        "CandleWindowSource",
        "WindowPlan",
        "AnswerVerdict",
        "WindowOutcome",
        "LoadReport",
    }
)

#: Корни импортов слоя: клиент брокера (`ADR-054`), бюджет (`ADR-055`), метрология
#: (`T-207`), сеть и сон — чужие носители, и «подкрутить их здесь» значило бы завести
#: второго держателя смысла.
CARRIER_ALLOWED_IMPORT_ROOTS: frozenset[str] = frozenset(
    {
        "__future__",
        "collections",
        "dataclasses",
        "datetime",
        "packages.storage.candles",
        "packages.storage.history_jobs",
        "packages.storage.models",
        "sqlalchemy",
        "types",
        "typing",
    }
)

CARRIER_FORBIDDEN_TOKENS: tuple[str, ...] = (
    "time.sleep",
    "asyncio",
    "subprocess",
    "socket",
    "httpx",
    "requests",
    "grpc",
    "t_tech",  # SDK живёт только каноническим путём `t_tech.invest.grpc` (`ADR-054`), в носителе его нет
    "prometheus",
    "metric_catalog",
    "broker_gateway",
    "datetime.now(",
    "datetime.utcnow(",
    "monotonic(",
    "psycopg2",
    "sqlalchemy.text",
    "GRANT ",
    "CREATE TABLE",
    "ALTER TABLE",
    "DROP ",
    "random",
    "budget",
    "30 * 86400",
)

#: Порядок загрузчика — отметки тела `load_history_range`, обязанные идти в этом порядке:
#: проверки аргументов до базы, объявление диапазона, переход в работу, план, первая
#: доставка, запись окна, шаг чекпойнта, завершение диапазона после цикла.
LOADER_ORDER_MARKS: tuple[str, ...] = (
    "require_port_shape(source_port)",
    "load_source_guard(source)",
    "require_loadable_interval(key.interval)",
    "open_history_job(session, key)",
    "begin_history_job(session, key)",
    "build_window_plan(key, resume_ts)",
    "fetch_window(",
    "upsert_candle(session, row)",
    "advance_history_job_checkpoint(session, key, window.end)",
    "finish_history_job(session, key)",
)

INSPECT_BODY_MARKS: tuple[str, ...] = (
    "window.start <= row.ts < window.end",
    "len(rows) > window.limit",
    "row.uid != key.uid",
    "row.interval != key.interval",
    "row.ts < previous_ts",
    "row.ts == previous_ts",
    "isinstance(row, CandleRow)",
)

#: Живая половина называет своими отметками то, чего оффлайн не доказывает: инвариант
#: «ряды покрыты чекпойнтом» вторым SQL-счётом, роль приложения на отдельном движке,
#: канареечный текст отказа порта, остановку словом партиции и откат половины окна.
LIVE_MARKS_109: tuple[str, ...] = (
    "_beyond_checkpoint",
    "ts >=",
    "SET ROLE",
    "canary-t206r2",
    "CANDLE_WRITE_NO_PARTITION",
    "LOAD_ANSWER_UID_MISMATCH",
    "201706",
    "LOAD_ALREADY_FINISHED",
)

LIVE_PROBE_NAMES_109: tuple[str, ...] = (
    "test_полный_диапазон_завершается_а_ряды_покрыты_чекпойнтом",
    "test_ряд_вне_наведённого_месяца_останавливает_словом_партиции_а_не_тихой_потерей",
    "test_отказ_записи_в_середине_окна_откатывает_всё_окно_целиком",
    "test_отказ_источника_оставляет_первое_окно_а_второе_не_записано",
)

SLICE_TEST_NAMES_109: tuple[str, ...] = (
    "test_месяц_из_тз_распознан_но_окно_по_нему_не_строится_словом",
    "test_глубина_запроса_режет_окно_ниже_рядового_потолка_для_5sec",
    "test_потолок_глубины_одного_запроса_только_у_трёх_токенов",
    "test_состояние_берётся_в_работу_коммитом_до_первого_обращения_к_порту",
    "test_продолжение_после_остановки_стартует_с_чекпойнта_а_не_с_начала",
    "test_отвергнутый_ответ_не_пишет_ни_одного_ряда_и_называет_слово_ответа",
    # находки матрицы подмен (`ADR-109` раздел 11): закрыты своими пробами —
    # `P2003` снятый return остановки чекпойнта и `R821` исчезнувшая строка задания
    "test_отказ_шага_чекпойнта_останавливает_родом_состояния_а_не_ведёт_окна_дальше",
    "test_исчезнувшая_строка_не_прячется_за_отчётом_об_остановке",
)

SLICE_TEST_FILES_109: tuple[str, ...] = (
    "tests/unit/test_history_loader.py",
    "tests/contract/test_market_data_contract.py",
    "tests/integration/test_history_loader_db.py",
)
MIN_SLICE_TEST_FILES_109: int = 3

LIVE_STEP_MARKS: tuple[str, ...] = (
    "TZ §3.7",
    "ADR-109",
    "T-206 R2",
    "range-загрузчик истории",
)
LIVE_JOB_ID = "migrations"
PRECESSION_STEP_MARK = "test_history_jobs_db.py"

ADR_109_MARKER_FLOORS: dict[str, int] = {
    "REQ-market-data-02": 2,
    "AC-market-data-02": 2,
    "§3.7": 4,
    "INTERVAL_BROKER_LIMITS": 2,
    "INTERVAL_REQUEST_DEPTH_SECONDS": 2,
    "INTERVAL_ROW_SECONDS_UNFIXED": 2,
    "LOAD_ARG_INTERVAL_UNLOADABLE": 1,
    "CANDLE_WRITE_NO_PARTITION": 1,
    "packages/market_data/history.py": 1,
    "tests/integration/test_history_loader_db.py": 1,
    "tests/unit/test_history_loader.py": 1,
    "ADR-098": 2,
    "ADR-099": 2,
    "ADR-108": 1,
    "ADR-054": 1,
    "ADR-055": 1,
    "T-206": 2,
}

ALL_REFUSAL_WORDS: frozenset[str] = frozenset(carrier.HISTORY_ARG_REFUSALS) | frozenset(
    carrier.HISTORY_ANSWER_REFUSALS
)


# --- разбор дерева ---------------------------------------------------------------------------------


def _module_str_constants() -> dict[str, str]:
    found: dict[str, str] = {}
    for node in CARRIER_TREE.body:
        value: ast.expr | None = None
        name: str | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name):
                name, value = node.targets[0].id, node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name, value = node.target.id, node.value
        if name is None or value is None:
            continue
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            found[name] = value.value
    return found


def _module_tuple_names() -> dict[str, tuple[object, ...]]:
    found: dict[str, tuple[object, ...]] = {}
    for node in CARRIER_TREE.body:
        value: ast.expr | None = None
        name: str | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name):
                name, value = node.targets[0].id, node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name, value = node.target.id, node.value
        if name is None or value is None or not isinstance(value, ast.Tuple):
            continue
        members: list[object] = []
        for element in value.elts:
            if isinstance(element, ast.Constant):
                members.append(element.value)
            elif isinstance(element, ast.Name):
                members.append(element.id)
            else:
                members.append(ast.unparse(element))
        found[name] = tuple(members)
    return found


def _module_mapping_names() -> set[str]:
    found: set[str] = set()
    for node in CARRIER_TREE.body:
        value: ast.expr | None = None
        name: str | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name):
                name, value = node.targets[0].id, node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name, value = node.target.id, node.value
        if (
            name is not None
            and value is not None
            and isinstance(value, ast.Call)
            and getattr(value.func, "id", "") == "MappingProxyType"
        ):
            found.add(name)
    return found


def _unparsed_conditions() -> list[str]:
    return [ast.unparse(node.test) for node in ast.walk(CARRIER_TREE) if isinstance(node, ast.If)]


def _value_error_raises() -> int:
    total = 0
    for node in ast.walk(CARRIER_TREE):
        if (
            isinstance(node, ast.Raise)
            and node.exc is not None
            and isinstance(node.exc, ast.Call)
            and getattr(node.exc.func, "id", "") == "ValueError"
        ):
            total += 1
    return total


def _import_roots() -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(CARRIER_TREE):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                roots.add(".".join(parts[:3]) if parts[0] == "packages" else parts[0])
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            parts = mod.split(".")
            roots.add(".".join(parts[:3]) if parts[0] == "packages" else parts[0])
    return roots


def _code_string_literals() -> list[str]:
    """Строковые литералы кода, кроме документригов: тексты `§3.7` в прозе допустимы."""
    документриги: set[int] = set()

    def снять(узел: ast.AST) -> None:
        тело = getattr(узел, "body", None)
        if (
            тело
            and isinstance(тело[0], ast.Expr)
            and isinstance(тело[0].value, ast.Constant)
            and isinstance(тело[0].value.value, str)
        ):
            документриги.add(id(тело[0].value))

    снять(CARRIER_TREE)
    for узел in ast.walk(CARRIER_TREE):
        if isinstance(узел, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            снять(узел)
    return [
        узел.value
        for узел in ast.walk(CARRIER_TREE)
        if isinstance(узел, ast.Constant)
        and isinstance(узел.value, str)
        and id(узел) not in документриги
    ]


def _class_defs() -> dict[str, ast.ClassDef]:
    return {node.name: node for node in CARRIER_TREE.body if isinstance(node, ast.ClassDef)}


def _ci_steps() -> list[tuple[str, int, str, str]]:
    """Шаги CI: (job, номер шага, имя, тело run) для шагов, запускающих тесты носителя."""
    данные = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    шаги: list[tuple[str, int, str, str]] = []
    for job_id, job in данные["jobs"].items():
        for index, step in enumerate(job.get("steps", [])):
            if isinstance(step, dict) and "test_history_loader_db.py" in str(step.get("run", "")):
                шаги.append((job_id, index, str(step.get("name", "")), str(step.get("run", ""))))
    return шаги


# --- пробы: тексты ТЗ как единственный эталон -------------------------------------------------------


def test_состав_и_порядок_токенов_сверяются_с_текстом_3_7_в_обе_стороны() -> None:
    эталон = _tz_interval_tokens()
    assert len(эталон) == MIN_INTERVAL_TOKENS_109, (
        f"текст §3.7 перечисляет {len(эталон)} интервалов, пол {MIN_INTERVAL_TOKENS_109}:"
        " правка перечня в ТЗ обязана дойти до реестра осознанно"
    )
    assert эталон == carrier.MARKET_INTERVALS, (
        f"реестр {carrier.MARKET_INTERVALS!r} разошёлся с текстом §3.7 {эталон!r}: состав"
        " или порядок токенов получил второго держателя"
    )
    assert len(set(carrier.MARKET_INTERVALS)) == len(
        carrier.MARKET_INTERVALS
    ), "в перечне токенов дубль: разбор ответа и планирование окон видят один токен дважды"


def test_потолки_ответов_сверяются_группами_из_текста_3_7() -> None:
    группы = _tz_limit_groups()
    assert len(группы) == MIN_TZ_LIMIT_GROUPS_109, (
        f"групп лимитов в тексте {len(группы)}, пол {MIN_TZ_LIMIT_GROUPS_109}: разбор"
        " «Ограничения запроса» изменился, и сверка чисел молча ослабла"
    )
    эталон: dict[str, int] = {}
    for число, токены, _ in группы:
        assert токены, f"группа {число} в тексте §3.7 не называет ни одного токена"
        for токен in токены:
            assert (
                токен in carrier.MARKET_INTERVALS
            ), f"лимит {число} приписан токену {токен}, которого нет в перечне §3.7"
            if токен in эталон:
                assert эталон[токен] == число, (
                    f"токен {токен} назван в двух группах с разными числами"
                    f" ({эталон[токен]} и {число})"
                )
            эталон[токен] = число
    собранный = dict(carrier.INTERVAL_BROKER_LIMITS)
    assert (
        собранный == эталон
    ), f"реестр потолков {собранный!r} разошёлся с разбором текста §3.7 {эталон!r}"
    assert set(собранный) == set(carrier.MARKET_INTERVALS), (
        "потолок ответа есть не у каждого токена: у окна без потолка нет границы разбора"
        " доставленного ответа"
    )
    for имя, ожидание in INTERVAL_LIMITS_EXPECTED.items():
        assert (
            carrier.INTERVAL_BROKER_LIMITS[имя] == ожидание
        ), f"потолок {имя} разошёлся с записанным ожиданием гейта"


def test_оговорки_глубины_запроса_из_текста_и_реестр_совпадают() -> None:
    эталон: dict[str, int] = {}
    for _, _, оговорки in _tz_limit_groups():
        for токен, секунд in оговорки:
            эталон[токен] = секунд
    assert эталон == dict(INTERVAL_DEPTH_EXPECTED), (
        f"оговорки глубины в тексте дали {эталон!r}, а гейт ожидает"
        f" {dict(INTERVAL_DEPTH_EXPECTED)!r}: снятая или подменённая оговорка меняет ширину"
        " окна доставки"
    )
    assert dict(carrier.INTERVAL_REQUEST_DEPTH_SECONDS) == эталон, (
        f"реестр глубин {dict(carrier.INTERVAL_REQUEST_DEPTH_SECONDS)!r} разошёлся с"
        f" оговорками текста {эталон!r}"
    )
    assert set(эталон) == {
        "5SEC",
        "10SEC",
        "30SEC",
    }, "состав токенов с оговоркой глубины изменился без пересъёмки гейта"


def test_возраст_рядов_не_становится_вторым_реестром_глубин() -> None:
    """«до 1 дня … до 10 лет» — вне зоны слоя: тексты возраста не копируются в носитель."""
    токены = _tz_age_depth_tokens()
    assert len(токены) == MIN_TZ_AGE_DEPTH_TOKENS_109, (
        f"токенов глубины по возрасту в тексте {len(токены)}, пол"
        f" {MIN_TZ_AGE_DEPTH_TOKENS_109}: перечень §3.7 изменился"
    )
    assert (
        set(токены) == TZ_AGE_TOKENS_EXPECTED
    ), f"перечень возраста в тексте {токены!r} разошёлся с ожиданием гейта"
    for токен in токены:
        assert токен not in carrier.INTERVAL_REQUEST_DEPTH_SECONDS, (
            f"у токена {токен} возраст из ТЗ превратился в глубину одного запроса: два"
            " разных ограничения одного числа"
        )
    литералы = _code_string_literals()
    for написанное in ("до 1 дня", "до 3 недель", "до 3 месяцев", "до 6 лет", "до 10 лет"):
        assert all(строка.find(написанное) == -1 for строка in литералы), (
            f"фраза текста §3.7 «{написанное}» стала значением в коде носителя: возраст"
            " рядов меряет не загрузчик, второго перечня глубин здесь быть не должно"
        )


def test_месяц_без_постоянной_длины_и_без_приблизительного_числа() -> None:
    assert "MONTH" in carrier.MARKET_INTERVALS, "MONTH выпал из перечня токенов"
    assert (
        "MONTH" not in carrier.INTERVAL_SECONDS
    ), "у MONTH появилось «постоянное» число длины ряда — его в природе нет"
    assert carrier.INTERVAL_ROW_SECONDS_UNFIXED == (
        "MONTH",
    ), "перечень токенов без постоянной длины разошёлся с замером"
    assert (
        carrier.INTERVAL_BROKER_LIMITS["MONTH"] == 120
    ), "потолок ответа MONTH разошёлся с текстом §3.7"
    assert "30 * 86400" not in CARRIER_SOURCE, (
        "в слое появилось приближённое число месяца через арифметику: «месяц ≈ 30 дней»"
        " здесь не заводится и не выводится"
    )


def test_длительности_ряда_выведены_из_написания_токена_в_обе_стороны() -> None:
    assert dict(carrier.INTERVAL_SECONDS) == dict(
        INTERVAL_SECONDS_EXPECTED
    ), f"длительности ряда разошлись с ожиданием гейта: {dict(carrier.INTERVAL_SECONDS)!r}"
    покрытые = set(carrier.INTERVAL_SECONDS) | set(carrier.INTERVAL_ROW_SECONDS_UNFIXED)
    assert покрытые == set(carrier.MARKET_INTERVALS), (
        f"токены без длительности ряда ({set(carrier.MARKET_INTERVALS) - покрытые!r}) или"
        " длительности без токена получились не сверены"
    )


def test_перечень_способов_выведен_из_полного_без_второго_списка() -> None:
    эталон = _tz_source_tokens()
    assert эталон == carrier.MARKET_SOURCE_TOKENS, (
        f"перечень источников {carrier.MARKET_SOURCE_TOKENS!r} разошёлся с текстом §3.7"
        f" {эталон!r}"
    )
    assert (
        "UNSPECIFIED" in carrier.MARKET_SOURCE_TOKENS
    ), "UNSPECIFIED выпал из полного перечня: текст §3.7 называет его явно"
    assert (
        "UNSPECIFIED" not in carrier.LOADER_SOURCE_TOKENS
    ), "UNSPECIFIED попал в управляющий диапазоном перечень: способ «все» окна не задаёт"
    assert set(carrier.LOADER_SOURCE_TOKENS) == set(carrier.MARKET_SOURCE_TOKENS) - {
        "UNSPECIFIED"
    }, "перечень способов загрузки разошёлся с полным перечнем: второго списка нет"
    assert (
        "item for item in MARKET_SOURCE_TOKENS" in CARRIER_SOURCE
    ), "вывод перечня способов из полного заменён копией: второй список токенов"
    assert "UNSPECIFIED" in inspect.getsource(
        carrier.load_source_guard
    ), "отсечка UNSPECIFIED исчезла из разбора способа: способ «все» дошёл бы до окна"


# --- пробы: закрытые реестры носителя ---------------------------------------------------------------


def test_слова_носителя_равняются_своим_именам_а_состав_их_заперт() -> None:
    измеренное = _module_str_constants()
    assert set(измеренное) == set(
        CARRIER_WORD_NAMES
    ), "состав строковых констант слова разошёлся с закрытым перечнем гейта"
    assert (
        len(измеренное) >= MIN_WORD_CONSTANTS_109
    ), f"слов-констант {len(измеренное)}, пол {MIN_WORD_CONSTANTS_109}"
    разошедшиеся = {имя: значение for имя, значение in измеренное.items() if имя != значение}
    assert not разошедшиеся, (
        f"имя слова больше не равняется его значению: {разошедшиеся!r} — подменное значение"
        " ломает разбор строк журнала и доклад"
    )


def test_перечни_сверяются_составом_и_не_получают_вторых_копий() -> None:
    измеренное = _module_tuple_names()
    assert set(измеренное) == set(CARRIER_REGISTRY_MEMBERS) | {
        "__all__"
    }, "состав кортежных перечней носителя разошёлся с закрытым реестром гейта"
    for имя, эталон in CARRIER_REGISTRY_MEMBERS.items():
        assert измеренное[имя] == эталон, f"перечень {имя} разошёлся с эталоном гейта"
    assert (
        carrier.LOAD_REFUSAL_ANSWER_WORDS is carrier.HISTORY_ANSWER_REFUSALS
    ), "слова отказа ответа скопированы вместо половины носителя `ADR-099`"
    assert (
        carrier.LOAD_REFUSAL_WRITE_WORDS is candle_carrier.CANDLE_WRITE_REFUSALS
    ), "слова отказа записи свечей скопированы вместо половины носителя `ADR-098`"
    assert set(carrier.LOAD_REFUSAL_STATE_WORDS) == set(job_carrier.HISTORY_JOB_ALL_REFUSALS) | set(
        job_carrier.HISTORY_JOB_ALL_REASONS
    ), "слова отказа состояния разошлись с носителем `ADR-099`: второго перечня быть не" " должно"


def test_отображения_слоя_перечислены_закрытым_списком_имён() -> None:
    измеренное = _module_mapping_names()
    assert измеренное == set(CARRIER_MAPPING_NAMES), (
        f"отображения носителя ({sorted(измеренное)!r}) разошлись с закрытым перечнем"
        f" гейта ({sorted(CARRIER_MAPPING_NAMES)!r}): «свой словарь» — второй держатель"
        " правила"
    )
    assert dict(carrier.LOAD_REPORT_REASON_BY_VERDICT) == {
        "LOAD_COMPLETED": "LOAD_COMPLETED_RANGE_COVERED",
        "LOAD_ALREADY_FINISHED": "LOAD_ALREADY_FINISHED_ROW_TERMINAL",
        "LOAD_STOPPED_ANSWER": "LOAD_STOPPED_ANSWER_REJECTED",
        "LOAD_STOPPED_SOURCE": "LOAD_STOPPED_SOURCE_PORT_FAILURE",
        "LOAD_STOPPED_WRITE": "LOAD_STOPPED_WRITE_ROW_REJECTED",
        "LOAD_STOPPED_STATE": "LOAD_STOPPED_STATE_CONCURRENT",
    }, "пара «вердикт → причина» отчёта разошлась с эталоном гейта"
    assert (
        tuple(carrier.LOAD_REPORT_REASON_BY_VERDICT) == carrier.LOAD_REPORT_VERDICTS
    ), "порядок вердиктов отчёта и их причин разошёлся"


def _defined_public_names() -> set[str]:
    имена: set[str] = set()
    for node in CARRIER_TREE.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            if not node.name.startswith("_"):
                имена.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and not target.id.startswith("_"):
                    имена.add(target.id)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and not node.target.id.startswith("_")
            and node.value is not None
        ):
            имена.add(node.target.id)
    return имена


def test_открытая_поверхность_сверяется_составом_а_не_числом() -> None:
    поверхности = list(carrier.__all__)
    assert len(поверхности) == len(set(поверхности)), "в __all__ дубль имени"
    assert (
        len(поверхности) >= MIN_SURFACE_NAMES_109
    ), f"публичных имён {len(поверхности)}, пол {MIN_SURFACE_NAMES_109}"
    отсутствующие = [имя for имя in поверхности if not hasattr(carrier, имя)]
    assert not отсутствующие, f"из __all__ выпало имя, которого нет в модуле: {отсутствующие!r}"
    скрытые = sorted(_defined_public_names() - set(поверхности))
    assert not скрытые, (
        f"из __all__ пропало публичное имя модуля: {скрытые!r}: молча выпавшее имя ломает"
        " публичную поверхность пакета"
    )


def test_знаки_ветвей_охраны_стоят_в_закрытом_перечне() -> None:
    измеренное = _unparsed_conditions()
    эталон = list(CARRIER_GUARD_MARKS)
    assert len(измеренное) >= MIN_GUARD_MARKS_109, (
        f"охран в носителе {len(измеренное)}, пол {MIN_GUARD_MARKS_109}: снятая ветвь"
        " красна даже когда поведение не меняется"
    )
    assert sorted(измеренное) == sorted(эталон), (
        "знак ветви охраны добавлен, снят или переписан вне закрытого перечня гейта:"
        f"\n  только в носителе: {sorted(set(измеренное) - set(эталон))!r}"
        f"\n  только в гейте: {sorted(set(эталон) - set(измеренное))!r}"
    )


def test_отказы_обращения_названы_парой_функция_имя_слова() -> None:
    слова: set[str] = set()
    for функция, слово in ARG_RAISE_PAIRS.items():
        тело = inspect.getsource(getattr(carrier, функция))
        assert слово in тело, f"функция {функция} больше не отказывает словом {слово}"
        слова.add(слово)
    тело = inspect.getsource(carrier.load_source_guard)
    for слово in SOURCE_GUARD_WORDS:
        assert слово in тело, f"разбор способа загрузки больше не знает слово {слово}"
        слова.add(слово)
    assert слова == set(
        carrier.HISTORY_ARG_REFUSALS
    ), "семь мест ошибочного обращения разошлись с перечнем отказов аргументов"
    assert (
        len(слова) == MIN_ARG_REFUSAL_WORDS_109
    ), f"слов ошибочного обращения {len(слова)}, пол {MIN_ARG_REFUSAL_WORDS_109}"
    for слово in слова:
        вызовов = len(re.findall(rf"HistorySetupError\(\s*{слово}\b", CARRIER_SOURCE))
        assert вызовов == 1, (
            f"слово {слово} поднимается в {вызовов} местах вместо одного: отказ аргумента"
            " обязан иметь единственную точку"
        )


def test_поля_отчёта_отказывают_охранами_в_числе() -> None:
    число = _value_error_raises()
    assert число >= MIN_VALUE_ERROR_RAISES_109, (
        f"охран полей отчёта/вердикта {число}, пол {MIN_VALUE_ERROR_RAISES_109}: снятая"
        " проверка поля отчёта выглядит как принятое значение"
    )


def test_слой_чист_по_импортам_и_запрещённым_приёмам() -> None:
    корни = _import_roots()
    assert корни == set(CARRIER_ALLOWED_IMPORT_ROOTS), (
        f"корни импортов {sorted(корни)!r} разошлись с закрытым перечнем:"
        " клиент брокера, бюджет, метрология, сеть и время — чужие носители"
        " (`ADR-054`, `ADR-055`, `T-207`)"
    )
    for приём in CARRIER_FORBIDDEN_TOKENS:
        assert приём not in CARRIER_SOURCE, f"в слое появился запрещённый приём {приём!r}"


def test_заглушек_источника_свечей_в_слое_не_есть() -> None:
    классы = _class_defs()
    assert set(классы) == set(
        CARRIER_CLASS_NAMES
    ), f"классы носителя {sorted(классы)!r} разошлись с закрытым перечнем гейта"
    определения = [
        node
        for node in ast.walk(CARRIER_TREE)
        if isinstance(node, ast.FunctionDef) and node.name == "fetch_window"
    ]
    assert len(определения) == 1, (
        f"реализаций `fetch_window` в слое {len(определения)}: заглушка источника свечей"
        " здесь не заводится (клиента брокера нет — `ADR-054`)"
    )
    основы = {ast.unparse(base) for base in классы["CandleWindowSource"].bases}
    assert (
        "Protocol" in основы
    ), "CandleWindowSource перестал быть протоколом: порт источника стал классом-заглушкой"


def test_порядок_загрузчика_заперт_отметками_тела() -> None:
    тело = inspect.getsource(carrier.load_history_range)
    курсор = 0
    for отметка in LOADER_ORDER_MARKS:
        позиция = тело.find(отметка, курсор)
        assert позиция != -1, (
            f"отметка порядка {отметка!r} пропала или встала раньше предыдущей:"
            " порядок «аргументы → объявление → работа → план → доставка → запись →"
            " чекпойнт → готово» — часть `AC-market-data-02`"
        )
        курсор = позиция + len(отметка)
    откатов = тело.count("session.rollback()")
    assert откатов >= MIN_LOADER_ROLLBACKS_109, (
        f"откатов в загрузчике {откатов}, пол {MIN_LOADER_ROLLBACKS_109}: остановка без"
        " отката окна оставила бы половину окна закоммиченной"
    )
    коммитов = тело.count("session.commit()")
    assert (
        коммитов >= len(LOADER_ORDER_MARKS) - 3
    ), f"коммитов в загрузчике {коммитов}: один commit на окно — атомарность окна"
    assert "except Exception as error" in тело, (
        "отказ источника перестал ловиться целиком: непрошенный класс ошибки порта"
        " сорвал бы прогон без слова рода"
    )


def test_разбор_ответа_держит_полуоткрытую_границу_и_потолок_рядов() -> None:
    тело = inspect.getsource(carrier.inspect_window_answer)
    for отметка in INSPECT_BODY_MARKS:
        assert отметка in тело, (
            f"разбор ответа больше не содержит {отметка!r}: граница окна полуоткрытая,"
            " порядок и дубли мерятся по рядам, а потолок — по токену интервала"
        )


# --- пробы: живая половина, шаг CI и оформление ------------------------------------------------------


def test_шаг_живой_половины_стоит_в_джобе_миграции_после_носителя_099() -> None:
    шаги = _ci_steps()
    assert len(шаги) == MIN_LIVE_STEP_RUNS_109, (
        f"шагов, запускающих тесты носителя загрузчика, {len(шаги)}:"
        " живой прогон обязан быть ровно одним шагом"
    )
    job_id, индекс, имя, тело = шаги[0]
    assert job_id == LIVE_JOB_ID, (
        f"живой шаг загрузчика уехал в job {job_id!r}: база с носителямиraise поднимается"
        " только в job'е `миграции`"
    )
    for отметка in LIVE_STEP_MARKS:
        assert отметка in имя, f"имя шага больше не называет {отметка!r}"
    assert "-rs" in тело, "шаг потерял -rs: пропущенная живая прогонка стала бы зелёной"
    данные = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    шаги_джоба = данные["jobs"][LIVE_JOB_ID]["steps"]
    предш = [
        номер
        for номер, шаг in enumerate(шаги_джоба)
        if isinstance(шаг, dict) and PRECESSION_STEP_MARK in str(шаг.get("run", ""))
    ]
    assert предш, "шаг носителя чекпойнтов `ADR-099` пропал из job'а `миграции`"
    assert индекс > min(предш), (
        "живой шаг загрузчика встал раньше шага чекпойнтов `ADR-099`:"
        " range-загрузчик не может измеряться раньше своего носителя состояния"
    )
    assert "миграции" in str(
        yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))["jobs"][LIVE_JOB_ID]["name"]
    )


def test_живая_половина_называет_свои_счёты_и_отметки_отказов() -> None:
    текст = LIVE_FILE.read_text(encoding="utf-8")
    present = [отметка for отметка in LIVE_MARKS_109 if отметка in текст]
    assert len(present) >= MIN_LIVE_MARKS_109, (
        f"живая половина называет {len(present)} отметок из закрытого перечня"
        f" {MIN_LIVE_MARKS_109}: пропала проба, доказывающая инвариант чекпойнта вторым"
        " счётом, канареечный отказ порта или остановку словом партиции"
    )
    for имя in LIVE_PROBE_NAMES_109:
        assert f"def {имя}" in текст, f"живая проба {имя} переименована или снята"
    defs = len(re.findall(r"^def test_", текст, re.MULTILINE))
    assert defs >= MIN_LIVE_TEST_DEFS_109, f"живых проб {defs}, пол {MIN_LIVE_TEST_DEFS_109}"


def test_файлы_проверок_среза_на_месте_а_имена_проб_заперты() -> None:
    present = [отношение for отношение in SLICE_TEST_FILES_109 if Path(отношение).exists()]
    assert (
        len(present) >= MIN_SLICE_TEST_FILES_109
    ), f"файлов проверок среза {len(present)} из {MIN_SLICE_TEST_FILES_109}"
    текст = UNIT_FILE.read_text(encoding="utf-8")
    defs = len(re.findall(r"^def test_", текст, re.MULTILINE))
    assert (
        defs >= MIN_OFFLINE_TEST_DEFS_109
    ), f"оффлайн проб в файле носителя {defs}, пол {MIN_OFFLINE_TEST_DEFS_109}"
    for имя in SLICE_TEST_NAMES_109:
        assert f"def {имя}" in текст, f"оффлайн проба {имя} переименована или снята"


def test_оформление_называет_отметки_и_числа_границ_этого_гейта() -> None:
    текст = ADR_FILE.read_text(encoding="utf-8")
    assert len(ADR_109_MARKER_FLOORS) == MIN_ADR_109_MARKERS, (
        f"отметок оформления в гейте {len(ADR_109_MARKER_FLOORS)}," f" пол {MIN_ADR_109_MARKERS}"
    )
    for отметка, пол in ADR_109_MARKER_FLOORS.items():
        число = текст.count(отметка)
        assert число >= пол, f"оформление называет {отметка!r} {число} раз(а), пол {пол}"
    свёренные: set[str] = set()
    for имя, значение in FLOOR_FORMS_109.items():
        строка = re.search(rf"^\|\s*`{имя}`\s*\|\s*(\d+)\s*\|", текст, re.MULTILINE)
        assert строка is not None, f"строки границы `{имя}` нет в таблице границ оформления"
        assert int(строка.group(1)) == значение, (
            f"число границы `{имя}` в оформлении {строка.group(1)} разошлось с гейтом"
            f" {значение}"
        )
        свёренные.add(имя)
    assert свёренные == set(FLOOR_FORMS_109), "не все границы гейта сверены таблицей оформления"


def test_слова_отказов_названы_в_оформлении() -> None:
    текст = ADR_FILE.read_text(encoding="utf-8")
    for слово in ALL_REFUSAL_WORDS:
        assert слово in текст, f"слово отказа {слово} не названо в оформлении среза"
    именованные = [
        слово
        for слово in (
            ALL_REFUSAL_WORDS
            | frozenset(carrier.LOAD_STOPPED_VERDICTS)
            | frozenset(carrier.LOAD_REFUSAL_KINDS)
            | frozenset(carrier.HISTORY_LOAD_REASONS)
        )
        if слово in текст
    ]
    assert len(именованные) >= MIN_REFUSAL_WORDS_NAMED_109, (
        f"слов вердиктов/отказов/родов названо в оформлении {len(именованные)},"
        f" пол {MIN_REFUSAL_WORDS_NAMED_109}"
    )
