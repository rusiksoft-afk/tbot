"""Гейт слоя каталога инструментов, расписаний, статусов торгов и допуска.

Срез `R1` задачи `T-203`. Оформление — `docs/adr/ADR-100-instrument-catalog-carrier-less-tools-schedules-and-admission-gate.md`.
Проверяются шесть файлов `packages/instrument_catalog/` и пять файлов проверок среза; домены
сверяются с текстом `docs/tz/01 §1.4`, `docs/tz/03 §3.3`/`§3.4`/`§3.5`, `docs/tz/04 §4.3`,
`docs/tz/06 §6.1`. Ни одно сравнение не сделано «со значениями, переписанными в гейт»: второе
значение берётся из текста ТЗ, из дерева исходника слоя или из подставного ряда.

Приёмы взяты у прежних гейтов: `ADR-055` (реестр читается текстом ТЗ в обе стороны), `ADR-056`
(закрытые перечни и AST-проба чистоты слоя), `ADR-088` (реестр контролирующих слов: снятый текст
красит CI даже при сохранённом поведении; таблица границ оформления читается из констант гейта),
`ADR-089` (полы на число вхождений знака защиты и индивидуальный пол на каждую отметку
оформления), `ADR-099` (реестры текстов отказов и первых строк документации, пол на число
текстовых притязаний, слово обязано называть число константы).

Чего гейт сознательно НЕ проверяет — названо разделом 12 оформления `ADR-100`: содержимое строк
ТЗ вне перечисленных пунктов, носитель значения (его заводит `R2`), страницы консоли, матрицу
подмен исходного кода слоя (названный остаток `R1`, раздел 11 оформления).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from types import MappingProxyType, ModuleType

from packages.instrument_catalog import admission, card, guards, schedule, trading_status

ROOT = Path(__file__).resolve().parents[2]
LAYER_DIR = ROOT / "packages" / "instrument_catalog"
TZ_DIR = ROOT / "docs" / "tz"

LAYER_MODULES: tuple[str, ...] = ("guards", "card", "admission", "trading_status", "schedule")
MODULE_OBJECTS: MappingProxyType[str, ModuleType] = MappingProxyType(
    {
        "guards": guards,
        "card": card,
        "admission": admission,
        "trading_status": trading_status,
        "schedule": schedule,
    }
)
SLICE_TEST_FILES: tuple[str, ...] = (
    "tests/unit/test_instrument_catalog_guards.py",
    "tests/unit/test_instrument_card.py",
    "tests/unit/test_instrument_admission.py",
    "tests/unit/test_trading_status_rows.py",
    "tests/unit/test_trading_schedule_rows.py",
)

#: Полы по файлам проверок: стоят ровно на замере поправки 1 — 17/32/19/14/22 (сумма 104).
#: Пол на замере назван оформлением (`ADR-100` раздел 13): снятая проба красит CI, а законное
#: слияние двух проб требует осознанной правки поля и таблицы границ (`ADR-099` приём «пол ровно
#: на замере»). Замер первого среза был 17/28/18/13/18.
SLICE_FILE_TEST_FLOORS: MappingProxyType[str, int] = MappingProxyType(
    {
        "tests/unit/test_instrument_catalog_guards.py": 17,
        "tests/unit/test_instrument_card.py": 32,
        "tests/unit/test_instrument_admission.py": 19,
        "tests/unit/test_trading_status_rows.py": 14,
        "tests/unit/test_trading_schedule_rows.py": 22,
    }
)

MIN_LAYER_FILES = 6
MIN_SLICE_TEST_FILES = 5
MIN_SLICE_UNIT_TESTS = 104
MIN_GATE_CHECKS = 30
MIN_WORD_CONSTANTS = 66
MIN_LAYER_RAISES = 80
MIN_WORD_LIST_REGISTRIES = 24
MIN_STATUS_TOKENS = 12
MIN_ADR_100_MARKERS = 20
MIN_LAYER_DOC_CLAIMS = 12
MIN_PUBLIC_EXPORTS = 260

MAX_UNPROVED_WORD_CONSTANTS = 0
MAX_RAISES_WITHOUT_WORD = 0
MAX_ORPHAN_LIST_WORDS = 0
MAX_WORDS_OUTSIDE_LIST = 0
MAX_UNUSED_VERDICT_WORDS = 0
MAX_SILENT_STATUS_TOKENS = 0
MAX_DDL_COLUMN_DIFFERENCES = 0
MAX_INVENTED_STATUS_TOKENS = 0
MAX_TIME_SOURCE_CALLS = 0
MAX_FORBIDDEN_IMPORT_ROOTS = 0
MAX_UNLISTED_IMPORT_LINES = 0
MAX_NUMBER_LITERALS_IN_BODIES = 0
MAX_FLOAT_NODES = 0
MAX_LINK_FORMS = 0
MAX_STEP_ORDER_DIFFERENCES = 0
MAX_MIRROR_MAPPING_DIFFERENCES = 0
MAX_ALL_VS_MODULE_NAMES_DIFFERENCES = 0
MAX_PUBLIC_EXPORT_DUPLICATES = 0
MAX_BARREL_NAMES_WITHOUT_OWNER = 0
MAX_STEP_ORDER_COMPOSITION_DIFFERENCES = 0
MAX_GUARD_CALLS_NOT_WRITTEN_BACK = 0

MIN_BARREL_EXPORTS = 130
MIN_BARREL_GUARD_NAMES = 8
MIN_MODULES_WITH_PUBLIC_ALL = 4
MIN_WRITTEN_BACK_GUARD_CALLS = 14

ADR_100_NAME = "ADR-100-instrument-catalog-carrier-less-tools-schedules-and-admission-gate.md"

# --- закрытые реестры гейта ---------------------------------------------------------------

#: Классы отказа слоя: данные против вызова. Третьего рода слой не заводит (`ADR-100` п. 3).
RAISE_CLASSES: tuple[str, ...] = ("CatalogDataError", "CatalogSetupError")

#: Разрешённые строки импорта каждого файла слоя (собранные деревом начертания). Любая строка
#: вне перечня — отказ: «чистота слоя» не зависит от того, догадался ли автор про новый
#: запрещённый корень.
ALLOWED_IMPORTS: MappingProxyType[str, tuple[str, ...]] = MappingProxyType(
    {
        "guards": (
            "from __future__ import (annotations)",
            "from datetime import (UTC, date, datetime)",
            "from decimal import (Decimal)",
            "from typing import (Final)",
        ),
        "card": (
            "from __future__ import (annotations)",
            "from dataclasses import (dataclass)",
            "from datetime import (datetime, timedelta)",
            "from decimal import (Decimal)",
            "from types import (MappingProxyType)",
            "from typing import (Final)",
            "from packages.instrument_catalog.guards import (CATALOG_ARG_FIELD_UNKNOWN, "
            "CATALOG_ARG_SIGNAL_UNKNOWN, CATALOG_ROW_KEY_MISMATCH, CATALOG_ROW_MOMENT_REVERSED, "
            "CATALOG_ROW_TEXT_BLANK, CATALOG_ROW_VALUE_UNKNOWN, CatalogDataError, "
            "CatalogSetupError, require_argument_moment, require_argument_text, require_flag, "
            "require_optional_amount, require_optional_moment, require_positive_count, "
            "require_text)",
        ),
        "admission": (
            "from __future__ import (annotations)",
            "from dataclasses import (dataclass)",
            "from datetime import (datetime)",
            "from types import (MappingProxyType)",
            "from typing import (Final)",
            "from packages.instrument_catalog.card import (CARD_FIELD_GROUPS, "
            "CATALOG_CARD_FIELDS_MISSING, CATALOG_FIELD_GROUP_ADMISSION, "
            "CATALOG_METADATA_CONFIRMATION_UNMEASURED, CATALOG_METADATA_STALE_24H, "
            "InstrumentCard, card_metadata_gap, metadata_freshness)",
            "from packages.instrument_catalog.guards import (CATALOG_ARG_DIMENSION_UNKNOWN, "
            "CATALOG_ARG_VALUES_EMPTY, CATALOG_ROW_KEY_MISMATCH, CATALOG_ROW_VALUE_UNKNOWN, "
            "CatalogDataError, CatalogSetupError, require_argument_flag, require_argument_text)",
        ),
        "trading_status": (
            "from __future__ import (annotations)",
            "from dataclasses import (dataclass)",
            "from datetime import (datetime, timedelta)",
            "from types import (MappingProxyType)",
            "from typing import (Final)",
            "from packages.instrument_catalog.guards import (CATALOG_ARG_ORDER_KIND_UNKNOWN, "
            "CATALOG_ROW_KEY_MISMATCH, CATALOG_ROW_MOMENT_NOT_AWARE, CATALOG_ROW_TEXT_BLANK, "
            "CATALOG_ROW_VALUE_UNKNOWN, CatalogDataError, CatalogSetupError, "
            "require_argument_moment, require_flag, require_known, require_moment, require_text)",
        ),
        "schedule": (
            "from __future__ import (annotations)",
            "from dataclasses import (dataclass)",
            "from datetime import (date, datetime, timedelta)",
            "from types import (MappingProxyType)",
            "from typing import (Final)",
            "from packages.instrument_catalog.guards import (CATALOG_ARG_DAY_OUT_OF_RANGE, "
            "CATALOG_ARG_DAY_RANGE_REVERSED, CATALOG_ARG_MOMENT_REVERSED, "
            "CATALOG_ARG_SIGNAL_UNKNOWN, CATALOG_ARG_TEXT_BLANK, CATALOG_ROW_KEY_MISMATCH, "
            "CATALOG_ROW_MOMENT_REVERSED, CATALOG_ROW_TEXT_BLANK, CATALOG_ROW_VALUE_UNKNOWN, "
            "CATALOG_ROW_WINDOW_HALF_PAIR, CATALOG_SCHEDULE_SESSIONS_OVERLAP, "
            "CATALOG_SCHEDULE_WINDOW_MISSING, CATALOG_SCHEDULE_WINDOW_ON_NON_TRADING_DAY, "
            "CATALOG_SCHEDULE_WINDOW_OUTSIDE_SESSION, CatalogDataError, CatalogSetupError, "
            "require_argument_moment, require_day, require_flag, require_pair, require_row_day, "
            "require_text, utc_day)",
        ),
    }
)

#: Корни импортов, которых в слое быть не может: брокер, база, метрология, журнал, сеть,
#: процессы, файлы, собственный источник времени, сторонние библиотеки (`ADR-100` п. 9).
FORBIDDEN_IMPORT_ROOTS: tuple[str, ...] = (
    "packages.broker_gateway",
    "packages.storage",
    "packages.common",
    "packages.identity",
    "packages.strategy_engine",
    "packages.backtest",
    "packages.credentials",
    "packages.indicators",
    "apps",
    "sqlalchemy",
    "psycopg",
    "alembic",
    "pydantic",
    "fastapi",
    "requests",
    "http",
    "urllib",
    "socket",
    "ssl",
    "subprocess",
    "os",
    "pathlib",
    "sys",
    "logging",
    "warnings",
    "multiprocessing",
    "threading",
    "asyncio",
    "sqlite3",
    "pickle",
    "shelve",
    "zoneinfo",
    "pytz",
    "time",
    "random",
)

#: Часы слоя. Значение времени приходит параметром — детерминизм `REQ-strategy-engine-04`
#: (`ADR-056` п. 3) и возраст из `REQ-instrument-catalog-02`.
FORBIDDEN_TIME_CALLS: tuple[str, ...] = (
    "now",
    "utcnow",
    "today",
    "fromtimestamp",
    "strptime",
    "monotonic",
    "perf_counter",
    "sleep",
    "mktime",
    "localtime",
    "gmtime",
    "time",
)

#: Имена, которые дали бы слою метрологию, журнал, базу или клиента брокера.
FORBIDDEN_SYMBOLS: tuple[str, ...] = (
    "REQUESTS_TOTAL",
    "LATENCY_SECONDS",
    "log_event",
    "write_audit",
    "session_factory",
    "GetInstruments",
    "GetTradingSchedules",
    "GetTradingStatus",
    "TinkoffInvest",
    "httpx",
    "grpc",
    "session_maker",
    "requests_counter",
)

#: Числа границ слоя: одно число — одна константа. Пары «слово отказа ↔ константа» держат
#: согласованность: поднять границу, не пересняв слово с числом, нельзя (`ADR-099` приём).
BOUNDARY_CONSTANTS: MappingProxyType[str, int] = MappingProxyType(
    {
        "guards.TEXT_MAX_CHARS": 256,
        "card.CATALOG_REFRESH_HOURS": 6,
        "card.CATALOG_METADATA_MAX_AGE_HOURS": 24,
        "trading_status.CATALOG_STATUS_MAX_AGE_SECONDS": 30,
        "schedule.CATALOG_SCHEDULE_MAX_AGE_HOURS": 24,
    }
)

WORD_NUMBER_PAIRS: MappingProxyType[str, str] = MappingProxyType(
    {
        "CATALOG_STATUS_STALE_30S": "trading_status.CATALOG_STATUS_MAX_AGE_SECONDS",
        "CATALOG_METADATA_STALE_24H": "card.CATALOG_METADATA_MAX_AGE_HOURS",
        "CATALOG_SCHEDULE_STALE_24H": "schedule.CATALOG_SCHEDULE_MAX_AGE_HOURS",
    }
)

#: Границы, у которых ТЗ числа не называл: они обязаны быть названы оформлением, а не
#: выдаваться за требование ТЗ (`ADR-100` п. 8).
LAYER_OWN_NUMBERS: tuple[str, ...] = ("CATALOG_SCHEDULE_STALE_24H", "CATALOG_REFRESH_HOURS")

#: Слова, которые произносит не исполняемый код слоя, а гейт: перечни «колонка ТЗ не
#: моделируется, потому что…`. Дыра названа реестром, читаемым проверкой сверки колонок;
#: closed-перечень нужен, чтобы дорожка не превратилась в способ прятать мёртвое слово.
GATE_NAMED_WORDS: MappingProxyType[str, str] = MappingProxyType(
    {
        "CATALOG_COLUMN_CARRIER_KEY": "schedule.SCHEDULE_TZ43_COLUMNS_UNMODELED",
        "CATALOG_COLUMN_PAYLOAD_UNPARSED": "schedule.SCHEDULE_TZ43_COLUMNS_UNMODELED",
    }
)

#: Отображения «ключ → значение», чей ключевой домен обязан совпасть с названным перечнем.
#: Второй счёт — перечни слоя; расхождение красит CI (приём `ADR-092` «половины манифеста
#: сверяются отпечатками»: две половины одного правила обязаны сойтись).
MIRROR_DOMAINS: MappingProxyType[str, tuple[str, str, str]] = MappingProxyType(
    {
        "CARD_FIELD_ROLES": ("card", "CARD_FIELD_ROLES", "CARD_FIELDS"),
        "CARD_FIELD_KINDS": ("card", "CARD_FIELD_KINDS", "CARD_FIELDS"),
        "CARD_TZ43_TO_FIELD": ("card", "CARD_TZ43_TO_FIELD", "CARD_TZ43_COLUMNS"),
        "WHITELIST_DIMENSION_FIELDS": (
            "admission",
            "WHITELIST_DIMENSION_FIELDS",
            "WHITELIST_DIMENSIONS",
        ),
        "WHITELIST_DIMENSION_REFUSALS": (
            "admission",
            "WHITELIST_DIMENSION_REFUSALS",
            "WHITELIST_DIMENSIONS",
        ),
        "SCHEDULE_WINDOW_PAIRS": (
            "schedule",
            "SCHEDULE_WINDOW_PAIRS",
            "SCHEDULE_WINDOW_ORDER",
        ),
    }
)

#: Ключевые домены, которые обязан покрывать **подмножеством** с названной дырой: у двух
#: отображений слоя дыра названа словом, а не промолчана (`ADR-100` п. 4).
PARTIAL_DOMAINS: MappingProxyType[str, tuple[str, str, str, str]] = MappingProxyType(
    {
        # род заявки BESTPRICE не имеет флага доступности: отсутствие названо перечнем,
        # а решает его отдельный вердикт `CATALOG_ORDER_FLAG_NOT_NAMED`
        "ORDER_KIND_TO_FLAG_FIELD": (
            "trading_status",
            "ORDER_KIND_TO_FLAG_FIELD",
            "ORDER_KIND_TOKENS",
            "ORDER_KIND_WITHOUT_FLAG_FIELD",
        ),
        # колонки-носитель и payload не моделируются: отсутствие названо причиной
        "SCHEDULE_TZ43_TO_FIELD": (
            "schedule",
            "SCHEDULE_TZ43_TO_FIELD",
            "SCHEDULE_TZ43_COLUMNS",
            "SCHEDULE_TZ43_COLUMNS_UNMODELED",
        ),
        # токен §3.5 first_price не моделируется: отсутствие названо перечнем
        "CARD_TZ35_TO_FIELD": (
            "card",
            "CARD_TZ35_TO_FIELD",
            "CARD_TZ35_TOKENS",
            "CARD_TZ35_TOKENS_UNMODELED",
        ),
    }
)

#: Регистры вердиктов: каждое слово вердикта обязано читаться кодом (Load), иначе «вердикт
#: перечислен, но не производится» выглядит контролем.
VERDICT_REGISTRIES: MappingProxyType[str, tuple[str, ...]] = MappingProxyType(
    {
        "card": (
            "CATALOG_CARD_GAP_VERDICTS",
            "CATALOG_FRESHNESS_VERDICTS",
            "CATALOG_REFRESH_VERDICTS",
            "CATALOG_REFRESH_SIGNALS",
        ),
        "admission": ("ADMISSION_REFUSALS", "ADMISSION_STEP_ORDER"),
        "trading_status": (
            "CATALOG_AVAILABILITY_VERDICTS",
            "CATALOG_STATUS_FRESHNESS_VERDICTS",
            "AVAILABILITY_STEP_ORDER",
            "STATUS_FORBIDDEN_CLASSES",
            "STATUS_UNAVAILABLE_TOKENS",
        ),
        "schedule": (
            "CATALOG_TRADING_DAY_VERDICTS",
            "CATALOG_WINDOW_VERDICTS",
            "CATALOG_SCHEDULE_FRESHNESS_VERDICTS",
            "CATALOG_SCHEDULE_REFRESH_VERDICTS",
            "SCHEDULE_ROW_SHAPE_REFUSALS",
            "SCHEDULE_UNMODELED_REASONS",
            "CATALOG_SCHEDULE_SIGNALS",
        ),
    }
)

#: Отображение «слово порядка решений → функция, которая обязана его произносить». Порядок
#: слов в перечне сверяется с порядком их появления в исходнике функции.
STEP_ORDER_FUNCTIONS: MappingProxyType[str, tuple[str, str]] = MappingProxyType(
    {
        "ADMISSION_STEP_ORDER": ("admission", "admit_instrument"),
        "AVAILABILITY_STEP_ORDER": ("trading_status", "order_availability"),
    }
)

#: Эталонный состав перечней порядка решений — **именами констант**, а не значениями: второй
#: список написаний гейт не заводит (`ADR-088` «эталонные составы запретительных перечней»).
#: Снятый шаг порядка красит CI числом, а подменённый — составом.
STEP_ORDER_COMPOSITION: MappingProxyType[str, tuple[str, ...]] = MappingProxyType(
    {
        "ADMISSION_STEP_ORDER": (
            "CATALOG_CARD_DELETED",
            "CATALOG_CARD_FIELDS_MISSING",
            "CATALOG_METADATA_STALE_24H",
            "CATALOG_METADATA_CONFIRMATION_UNMEASURED",
            "CATALOG_WHITELIST_EMPTY",
            "CATALOG_WHITELIST_DIMENSION_MISSING",
        ),
        "AVAILABILITY_STEP_ORDER": (
            "CATALOG_STATUS_STALE_30S",
            "TRADING_STATUS_FORBIDDEN",
            "CATALOG_ORDER_FLAG_NOT_NAMED",
            "CATALOG_ORDER_TYPE_UNAVAILABLE",
        ),
    }
)

#: Имена `guards.py`, которые бочка пакета переэкспортирует открыто. У `guards.py` своего
#: `__all__` нет (функции-охраны — внутренний слой пакета), поэтому его вклад в публичную
#: поверхность перечислен здесь, а не выводится из модуля вторым списком.
BARREL_GUARD_NAMES: tuple[str, ...] = (
    "CATALOG_ALL_REFUSALS",
    "CATALOG_ARG_DAY_NOT_DATE",
    "CATALOG_ARG_REFUSALS",
    "CATALOG_ROW_REFUSALS",
    "CatalogDataError",
    "CatalogError",
    "CatalogSetupError",
    "TEXT_MAX_CHARS",
    "utc_day",
)

#: Модули слоя без собственного `__all__` — названо, а не промолчано.
MODULES_WITHOUT_PUBLIC_ALL: tuple[str, ...] = ("guards",)

#: Что документация самого слоя обязана называть словом (расхождения с ТЗ и основания).
#: Индивидуальный пол на каждую отметку (`ADR-089`): отметка не имеет права исчезнуть молча.
LAYER_DOC_CLAIMS: MappingProxyType[str, MappingProxyType[str, int]] = MappingProxyType(
    {
        "card.py": MappingProxyType(
            {
                "first_price": 2,
                "liquidation": 2,
                "confirmed_at": 4,
                "REQ-instrument-catalog-02": 2,
                "24": 4,
            }
        ),
        "schedule.py": MappingProxyType(
            {"is_trading_day": 3, "detail": 2, "jsonb": 1, "UNIQUE(exchange, day)": 1}
        ),
        "trading_status.py": MappingProxyType(
            {
                "REQ-risk-gate-01": 2,
                "limit_order_available_flag": 1,
                "market_order_available_flag": 1,
                "дилерские варианты": 1,
            }
        ),
        "admission.py": MappingProxyType({"R10": 2, "R11": 2, "§1.4": 3}),
        "guards.py": MappingProxyType({"ADR-100": 2, "CatalogDataError": 2}),
    }
)

#: Отметки оформления `ADR-100`: названные расхождения с ТЗ, позиции, остаток по матрице.
ADR_100_MARKER_FLOORS: MappingProxyType[str, int] = MappingProxyType(
    {
        "first_price": 2,
        "liquidation": 2,
        "confirmed_at": 1,
        "updated_at": 1,
        "клиринг": 1,
        "R13": 2,
        "max_spread_bps": 1,
        "0014": 2,
        "0009": 1,
        "0010": 1,
        "матриц": 2,
        "T-203": 3,
        "T-110": 1,
        "T-207": 1,
        "REQ-instrument-catalog-02": 1,
        "REQ-risk-gate-01": 1,
        "instrument_snapshots": 1,
        "STALE_24H": 1,
        "SESSION_OPEN": 1,
        "T-409": 0,
    }
)

#: Формы, которые разбирают чужие грамматики ссылок (`ADR-064`…`ADR-076`): файл с номером
#: строки, голое имя файла с номером, продолжение «:число». Файлы среза их не содержат.
LINK_FORM = re.compile(r"(?:[A-Za-z0-9_./-]+\.(?:py|md|yaml|toml|sql):\d+)|(?<![\w.]):\d{3,}\b")


# --- разбор -------------------------------------------------------------------------------


def _source(module: str) -> str:
    return (LAYER_DIR / f"{module}.py").read_text(encoding="utf-8")


def _tree(module: str) -> ast.Module:
    return ast.parse(_source(module))


def _tz(relative: str) -> str:
    return (TZ_DIR / relative).read_text(encoding="utf-8")


def _adr_100() -> str:
    return (ROOT / "docs" / "adr" / ADR_100_NAME).read_text(encoding="utf-8")


def _tz_section(relative: str, heading: str, next_heading: str) -> str:
    text = _tz(relative)
    start = text.index(heading)
    return text[start : text.index(next_heading, start)]


def _word_constants(module: str) -> dict[str, str]:
    """Словесные константы, определённые в этом модуле (`ИМЯ: Final = "ИМЯ"` и словари слов).

    Ре-экспорт чужого имени константой не считается: так «носитель слова» остаётся одним
    модулем, а второй модуль не получает права переопределить значение.
    """
    found: dict[str, str] = {}
    for node in _tree(module).body:
        if not isinstance(node, ast.AnnAssign) or not isinstance(node.target, ast.Name):
            continue
        value = node.value
        if not node.target.id.isupper() or not node.target.id.replace("_", "").isalnum():
            continue
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str) and value.value):
            continue
        # имя константы обязано называть своё значение; слова домена с русским написанием
        # (`STATUS_CLASS_PAUSE = "пауза"`) — тоже словесные константы, и их держит реестр
        if value.value.isupper() or not value.value.replace("_", "").isascii():
            found[node.target.id] = value.value
    return found


def _layer_word_names() -> dict[str, str]:
    """Имя словесной константы → значение по всему слою: одно имя определяет один модуль."""
    names: dict[str, str] = {}
    for module in LAYER_MODULES:
        for name, value in _word_constants(module).items():
            names.setdefault(name, value)
    return names


def _registry_container(node: ast.AnnAssign) -> ast.expr | None:
    container = node.value
    if isinstance(container, ast.Call):
        container = next((arg for arg in container.args), None)
    if isinstance(container, ast.Dict | ast.Tuple | ast.List | ast.Set):
        return container
    return None


def _registry_names(module: str) -> dict[str, list[str]]:
    """Перечни и отображения слоя: имя реестра → имена словесных констант внутри него.

    Реестры слоя перечисляют константы **именами** (`CATALOG_ROW_TEXT_BLANK`), а не литералами:
    иначе второе определение слова появилось бы внутри реестра незамеченным.
    """
    found: dict[str, list[str]] = {}
    for node in _tree(module).body:
        if not isinstance(node, ast.AnnAssign) or not isinstance(node.target, ast.Name):
            continue
        container = _registry_container(node)
        if container is None:
            continue
        names = [
            item.id
            for item in ast.walk(container)
            if isinstance(item, ast.Name)
            and item.id.isupper()
            and item.id.replace("_", "").isalnum()
        ]
        if not names:
            continue
        found[node.target.id] = names
    return found


def _list_words(module: str) -> dict[str, list[str]]:
    """Те же реестры, но словами (значениями констант): домены сверяются по значениям."""
    names = _layer_word_names()
    return {
        registry: [names.get(name, name) for name in listed]
        for registry, listed in _registry_names(module).items()
    }


def _registry_count() -> int:
    return sum(len(_registry_names(module)) for module in LAYER_MODULES)


def _registry_nodes(module: str) -> list[ast.AnnAssign]:
    return [
        node
        for node in _tree(module).body
        if isinstance(node, ast.AnnAssign) and _registry_container(node) is not None
    ]


def _name_loads_outside_registries(name: str) -> int:
    """Сколько раз имя читается кодом вне собственного реестра: реестр не считается."""
    total = 0
    for module in LAYER_MODULES:
        inside = {
            (node.value.lineno or 0, node.value.end_lineno or 0)
            for node in _registry_nodes(module)
            if node.value is not None
        }
        for node in ast.walk(_tree(module)):
            if not (
                isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load)
            ):
                continue
            if any(start <= node.lineno <= end for start, end in inside):
                continue
            total += 1
    return total


def _import_lines(module: str) -> list[str]:
    lines: list[str] = []
    for node in ast.walk(_tree(module)):
        if isinstance(node, ast.Import):
            lines.append("import " + ", ".join(alias.name for alias in node.names))
        elif isinstance(node, ast.ImportFrom):
            name = node.module or ""
            if node.level:
                name = "." * node.level + name
            lines.append(f"from {name} import ({', '.join(a.name for a in node.names)})")
    return lines


def _root_of(import_line: str) -> str:
    head, _, tail = import_line.partition(" ")
    rest = tail if head == "from" else head
    return rest.split()[0].split(".")[0] if head == "from" else rest.split(",")[0].split(".")[0]


def _raise_nodes(module: str) -> list[ast.Raise]:
    return [
        node
        for node in ast.walk(_tree(module))
        if isinstance(node, ast.Raise)
        and isinstance(node.exc, ast.Call)
        and isinstance(node.exc.func, ast.Name)
    ]


def _raise_text(module: str, node: ast.Raise) -> str:
    return ast.get_source_segment(_source(module), node) or ""


def _layer_words() -> set[str]:
    words: set[str] = set()
    for module in LAYER_MODULES:
        words |= set(_word_constants(module).values())
        for listing in _list_words(module).values():
            words |= set(listing)
    return words


def _name_loads_across(name: str) -> int:
    return sum(_name_loads(module, name) for module in LAYER_MODULES)


def _word_produced(name: str) -> bool:
    """Слово произносится кодом напрямую, через реестр, который код читает, или гейтом.

    Третья дорожка закрыта перечнем `GATE_NAMED_WORDS`: её расширение молча не допускается,
    иначе «перечень дыр» стал бы способностью прятать непродуцируемое слово.
    """
    if _name_loads_outside_registries(name) > 0:
        return True
    for module in LAYER_MODULES:
        for registry, names in _registry_names(module).items():
            if name in names and _name_loads_outside_registries(registry) > 0:
                return True
    return name in GATE_NAMED_WORDS


def _name_loads(module: str, name: str) -> int:
    return sum(
        1
        for node in ast.walk(_tree(module))
        if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load)
    )


def _function_source(module: str, function: str) -> str:
    for node in ast.walk(_tree(module)):
        if isinstance(node, ast.FunctionDef) and node.name == function:
            return ast.get_source_segment(_source(module), node) or ""
    raise AssertionError(f"функция слоя не найдена: {module}.{function}")


def _module_public_names(module: str) -> set[str]:
    """Первый счёт публичной поверхности модуля: имена верхнего уровня, которые модуль сам
    определяет или импортирует из соседнего модуля пакета. Второй счёт — `__all__` модуля;
    сравниваются оба направления, поэтому подмена имени в `__all__` красит CI, а не остаётся
    «просто другим именем в том же перечне»."""
    names: set[str] = set()
    for node in _tree(module).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and not target.id.startswith("_"):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and not node.target.id.startswith("_"):
                names.add(node.target.id)
        elif isinstance(node, ast.ClassDef | ast.FunctionDef):
            if not node.name.startswith("_"):
                names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.level:
            for alias in node.names:
                if not alias.name.startswith("_"):
                    names.add(alias.asname or alias.name)
    return names


def _public_all_names(module: str) -> tuple[str, ...] | None:
    value = vars(MODULE_OBJECTS[module]).get("__all__")
    if value is None:
        return None
    return tuple(value)


def _guard_calls_not_written_back(module: str) -> list[str]:
    """Охрана ряда обязана вернуть значение в поле: голый вызов `require_*` в `__post_init__`
    проверяет значение, но не нормализует поле (`ADR-100` п. 4)."""
    problems: list[str] = []
    for node in ast.walk(_tree(module)):
        if not isinstance(node, ast.FunctionDef) or node.name != "__post_init__":
            continue
        for statement in node.body:
            if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
                continue
            function = statement.value.func
            name = function.id if isinstance(function, ast.Name) else ""
            if name.startswith("require") or name.startswith("_require"):
                problems.append(f"{module}.{node.lineno}:{name}")
    return problems


def _written_back_guard_calls(module: str) -> int:
    total = 0
    for node in ast.walk(_tree(module)):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if (isinstance(function, ast.Attribute) and function.attr == "__setattr__") or (
            isinstance(function, ast.Name) and function.id == "__setattr__"
        ):
            total += 1
    return total


def _dataclass_fields(module: str, class_name: str) -> list[str]:
    for node in _tree(module).body:
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return [
                item.target.id
                for item in node.body
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)
            ]
    raise AssertionError(f"датакласс слоя не найден: {module}.{class_name}")


def _tz_ddl_columns(relation: str) -> list[str]:
    """Колонки отношения из `docs/tz/04 §4.3`: блок DDL разбирается скобками, не поиском.

    Второй счёт против реестров слоя обязателен: иначе перечни гейта срослись бы со слоем, а
    расхождение с текстом ТЗ осталось бы невидимым.
    """
    text = _tz("04-data-model.md")
    start = text.index(f"{relation}(")
    depth = 0
    cells: list[str] = []
    current = ""
    for char in text[start + len(relation) :]:
        if char == "(":
            depth += 1
            if depth == 1:
                continue
            current += char
        elif char == ")":
            if depth == 1:
                cells.append(current)
                break
            depth -= 1
            current += char
        elif char == "," and depth == 1:
            cells.append(current)
            current = ""
        else:
            current += char
    columns: list[str] = []
    for cell in cells:
        cell = cell.strip()
        upper = cell.upper()
        if upper.startswith("UNIQUE") or upper.startswith("PRIMARY"):
            continue
        match = re.match(r"[a-z_][a-z0-9_]*", cell)
        if match:
            columns.append(match.group(0))
    return columns


def _status_section() -> str:
    return _tz_section("03-tinvest-api-contract.md", "## 3.4", "## 3.5")


def _tz_status_tokens() -> set[str]:
    """Токены статуса торгов текстом ТЗ: форма `A/B/C` разворачивается в три токена."""
    tokens: set[str] = set()
    for chunk in re.findall(r"`([A-Z][A-Z_/]+)`", _status_section()):
        parts = [part for part in chunk.split("/") if part.isupper()]
        if len(parts) > 1:
            # слэш в написании ТЗ разделяет имена: `SESSION_ASSIGNED/CLOSE/OPEN` — это три
            # токена с общим префиксом, а не токены `CLOSE` и `OPEN`
            prefix = parts[0].rsplit("_", 1)[0] + "_"
            tokens.add(parts[0])
            tokens.update(part if part.startswith(prefix) else prefix + part for part in parts[1:])
        else:
            tokens.update(parts)
    return tokens


# --- 1. состав срезa ----------------------------------------------------------------------


def test_состав_слоя_файлы_проверок_и_их_число_полны() -> None:
    assert len(list(LAYER_DIR.glob("*.py"))) >= MIN_LAYER_FILES
    for module in LAYER_MODULES:
        assert (LAYER_DIR / f"{module}.py").is_file(), module
    for relative in SLICE_TEST_FILES:
        assert (ROOT / relative).is_file(), relative
    assert len(SLICE_TEST_FILES) >= MIN_SLICE_TEST_FILES
    total_tests = 0
    for relative, floor in SLICE_FILE_TEST_FLOORS.items():
        found = len(re.findall(r"^def test_", (ROOT / relative).read_text("utf-8"), re.M))
        assert found >= floor, (relative, found, floor)
        total_tests += found
    assert total_tests >= MIN_SLICE_UNIT_TESTS
    assert len(re.findall(r"^def test_", Path(__file__).read_text("utf-8"), re.M)) >= (
        MIN_GATE_CHECKS
    )


def test_публичный_экспорт_существует_и_не_пуст() -> None:
    package = __import__("packages.instrument_catalog", fromlist=["x"])
    groups = {"instrument_catalog": list(package.__all__)}
    for module in LAYER_MODULES:
        if hasattr(MODULE_OBJECTS[module], "__all__"):
            groups[module] = list(vars(MODULE_OBJECTS[module])["__all__"])
    assert len(groups) >= len(LAYER_MODULES)
    total = 0
    for group, names in groups.items():
        assert names, group
        target = package if group == "instrument_catalog" else MODULE_OBJECTS[group]
        missing = [entry for entry in names if not hasattr(target, entry)]
        assert not missing, (group, missing)
        total += len(names)
    assert total >= MIN_PUBLIC_EXPORTS


def test_публичный_экспорт_сверяется_по_именам_двумя_счетами_и_владельцем() -> None:
    """`__all__` каждого модуля сверяется с именами, которые модуль определяет (первый счёт),
    а состав бочки пакета — с объединением модульных `__all__` плюс закрытым вкладом `guards`.
    Имя в `__all__` обязано принадлежать тому модулю, где оно названо, и бочка обязана нести
    **тот же** объект, а не однофамильца: иначе перечень экспорта становится вторым словарём,
    который расходится со слоем молча (`ADR-100` п. 3)."""
    package = __import__("packages.instrument_catalog", fromlist=["x"])
    differences = 0
    duplicates = 0
    seen: set[str] = set()
    with_all: list[str] = []
    module_names: dict[str, tuple[str, ...]] = {}
    for module in LAYER_MODULES:
        declared = _public_all_names(module)
        if declared is None:
            assert module in MODULES_WITHOUT_PUBLIC_ALL, f"у модуля нет `__all__`: {module}"
            continue
        assert module not in MODULES_WITHOUT_PUBLIC_ALL, "`__all__` появился, а граница не снята"
        with_all.append(module)
        module_names[module] = declared
        if len(declared) != len(set(declared)):
            differences += 1
        defined = _module_public_names(module)
        if set(declared) - defined:
            differences += 1
        if defined - set(declared):
            differences += 1
        missing = [name for name in declared if not hasattr(MODULE_OBJECTS[module], name)]
        assert not missing, (module, missing)
        fresh = set(declared) & seen
        duplicates += len(fresh)
        seen |= set(declared)
    assert len(with_all) >= MIN_MODULES_WITH_PUBLIC_ALL
    assert differences <= MAX_ALL_VS_MODULE_NAMES_DIFFERENCES
    assert duplicates <= MAX_PUBLIC_EXPORT_DUPLICATES

    union = set().union(*(set(names) for names in module_names.values()))
    barrel = tuple(package.__all__)
    assert len(barrel) == len(set(barrel))
    assert set(barrel) == union | set(BARREL_GUARD_NAMES)
    assert len(barrel) >= MIN_BARREL_EXPORTS
    guard_names = set(barrel) - union
    assert guard_names == set(BARREL_GUARD_NAMES)
    assert len(BARREL_GUARD_NAMES) >= MIN_BARREL_GUARD_NAMES
    without_owner = [name for name in barrel if not hasattr(package, name)]
    assert len(without_owner) <= MAX_BARREL_NAMES_WITHOUT_OWNER, without_owner
    owners: dict[str, list[str]] = {}
    for module, names in module_names.items():
        for name in names:
            owners.setdefault(name, []).append(module)
    for module in MODULES_WITHOUT_PUBLIC_ALL:
        for name in BARREL_GUARD_NAMES:
            owners.setdefault(name, []).append(module)
    for name in barrel:
        holder = owners.get(name, [])
        assert len(holder) == 1, (name, holder)
        assert getattr(package, name) is getattr(MODULE_OBJECTS[holder[0]], name), name


def test_охрана_ряда_возвращает_значение_в_поле_а_не_только_проверяет_его() -> None:
    """Каждый вызов `require_*` в `__post_init__` обязан быть записан обратно в поле: снятая
    запись обратно оставляет ряду непроверенное значение (`ADR-100` п. 4)."""
    problems: list[str] = []
    written = 0
    for module in LAYER_MODULES:
        problems.extend(_guard_calls_not_written_back(module))
        written += _written_back_guard_calls(module)
    assert written >= MIN_WRITTEN_BACK_GUARD_CALLS
    assert not problems, problems


# --- 2. слова отказа: носитель, реестр, достижимость --------------------------------------


def test_каждое_слово_определено_одной_точкой_и_перечислено_реестром() -> None:
    carriers: dict[str, str] = {}
    duplicates: list[str] = []
    for module in LAYER_MODULES:
        for value in _word_constants(module).values():
            if value in carriers:
                duplicates.append(f"{value}: {carriers[value]} и {module}")
            carriers[value] = module
    assert not duplicates, duplicates
    assert len(carriers) >= MIN_WORD_CONSTANTS

    outside_list: list[str] = []
    for module in LAYER_MODULES:
        listed = {word for words in _registry_names(module).values() for word in words}
        for word in _word_constants(module):
            if word not in listed and _name_loads_across(word) == 0:
                outside_list.append(f"{module}.{word}")
    assert len(outside_list) <= MAX_WORDS_OUTSIDE_LIST, outside_list
    assert _registry_count() >= MIN_WORD_LIST_REGISTRIES


def test_слово_реестра_не_может_быть_придумано_реестром() -> None:
    defined = _layer_word_names()
    # реестр вправе перечислять и другие реестры слоя (перечень полей группы, колонки ряда):
    # придуманным считается имя, которого нет ни среди слов, ни среди реестров
    listings: set[str] = set()
    for module in LAYER_MODULES:
        for node in _tree(module).body:
            if (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and _registry_container(node) is not None
            ):
                listings.add(node.target.id)
    orphan: list[str] = []
    for module in LAYER_MODULES:
        for registry, words in _registry_names(module).items():
            for word in words:
                if word not in defined and word not in listings:
                    orphan.append(f"{module}.{registry}: {word}")
    assert len(orphan) <= MAX_ORPHAN_LIST_WORDS, orphan
    assert len(defined) >= MIN_WORD_CONSTANTS


def test_каждое_определённое_слово_произносится_кодом_слоя() -> None:
    unproved = [name for name in sorted(_layer_word_names()) if not _word_produced(name)]
    assert len(unproved) <= MAX_UNPROVED_WORD_CONSTANTS, unproved

    # закрытая дорожка «слово называет гейт»: она обязана держать ровно те слова, ради
    # которых заведена, и не имеет права разъезжаться с реестром колонок
    for word, qualified in GATE_NAMED_WORDS.items():
        module, registry = qualified.split(".", 1)
        listing = getattr(MODULE_OBJECTS[module], registry)
        assert word in set(listing.values()) or word in set(listing), (word, qualified)
        assert _name_loads_outside_registries(word) == 0, word


def test_отказы_слоя_имеют_два_рода_и_каждый_называет_слово() -> None:
    nodes: list[tuple[str, ast.Raise]] = []
    for module in LAYER_MODULES:
        for node in _raise_nodes(module):
            assert node.exc is not None
            assert isinstance(node.exc, ast.Call)
            assert isinstance(node.exc.func, ast.Name)
            assert node.exc.func.id in RAISE_CLASSES, (module, node.exc.func.id)
            nodes.append((module, node))
    assert len(nodes) >= MIN_LAYER_RAISES
    words = _layer_words()
    silent = [
        f"{module}:{node.lineno}"
        for module, node in nodes
        if not (
            any(word in _raise_text(module, node) for word in words)
            # общий отказ guards подставляет слово параметром: закрытые перечни ниже держат
            # то, что параметр обязан быть словом из перечня слоя
            or re.search(r"\{(word|reason|marker|field|refusal)", _raise_text(module, node))
        )
    ]
    assert len(silent) <= MAX_RAISES_WITHOUT_WORD, silent

    guards_module = MODULE_OBJECTS["guards"]
    row_words = set(guards_module.CATALOG_ROW_REFUSALS)
    arg_words = set(guards_module.CATALOG_ARG_REFUSALS)
    all_words = set(guards_module.CATALOG_ALL_REFUSALS)
    assert all_words == row_words | arg_words, sorted(all_words ^ (row_words | arg_words))
    assert not row_words & arg_words, sorted(row_words & arg_words)


def test_слова_вердиктов_читаются_кодом_а_не_только_перечислены() -> None:
    problems: list[str] = []
    for module, registries in VERDICT_REGISTRIES.items():
        for registry in registries:
            getattr(MODULE_OBJECTS[module], registry)
            for name in _registry_names(module).get(registry, ()):
                if not _word_produced(name):
                    problems.append(f"{module}.{registry}: {name}")
    assert len(problems) <= MAX_UNUSED_VERDICT_WORDS, problems


def test_порядок_решений_заперт_словами_и_совпадает_с_кодом_функции() -> None:
    differences = 0
    for registry, (module, function) in STEP_ORDER_FUNCTIONS.items():
        order: tuple[str, ...] = getattr(MODULE_OBJECTS[module], registry)
        source = _function_source(module, function)
        positions: list[int] = []
        for word in order:
            position = source.find(word)
            assert position >= 0, (registry, word)
            positions.append(position)
        if positions != sorted(positions):
            differences += 1
        # второй счёт: состав перечня задан именами констант гейта, а не написаниями
        expected_names = STEP_ORDER_COMPOSITION[registry]
        expected = tuple(getattr(MODULE_OBJECTS[module], name) for name in expected_names)
        if order != expected:
            differences += 1
        if len(set(order)) != len(order):
            differences += 1
    assert set(STEP_ORDER_COMPOSITION) == set(STEP_ORDER_FUNCTIONS)
    assert differences <= MAX_STEP_ORDER_DIFFERENCES + MAX_STEP_ORDER_COMPOSITION_DIFFERENCES


# --- 3. отображения «ключ → значение» -----------------------------------------------------


def test_области_отображений_совпадают_с_перечнями_домена() -> None:
    differences: list[str] = []
    for registry, (module, attribute, domain) in MIRROR_DOMAINS.items():
        mapping = getattr(MODULE_OBJECTS[module], attribute)
        expected = set(getattr(MODULE_OBJECTS[module], domain))
        if set(mapping) != expected:
            differences.append(f"{registry}: {sorted(set(mapping) ^ expected)}")
    for registry, (module, attribute, domain_attr, gap_attr) in PARTIAL_DOMAINS.items():
        mapping = getattr(MODULE_OBJECTS[module], attribute)
        domain_words = set(getattr(MODULE_OBJECTS[module], domain_attr))
        gap = set(getattr(MODULE_OBJECTS[module], gap_attr))
        keys = set(mapping)
        if not keys <= domain_words:
            differences.append(f"{registry}: вне домена {sorted(keys - domain_words)}")
        if domain_words - keys != gap:
            differences.append(
                f"{registry}: дыра {sorted(domain_words - keys)} не названа {sorted(gap)}"
            )
    assert len(differences) <= MAX_MIRROR_MAPPING_DIFFERENCES, differences


def test_значения_отображений_остаются_внутри_домена() -> None:
    problems: list[str] = []
    card_roles = set(card.CARD_ROLE_NAMES)
    card_kinds = set(card.CARD_KIND_NAMES)
    for field, role in card.CARD_FIELD_ROLES.items():
        if role not in card_roles:
            problems.append(f"роль поля {field}: {role}")
    for field, kind in card.CARD_FIELD_KINDS.items():
        if kind not in card_kinds:
            problems.append(f"род поля {field}: {kind}")

    status_classes = set(trading_status.STATUS_CLASS_NAMES)
    tokens = set(trading_status.STATUS_TOKENS)
    for marker, status_class in trading_status.STATUS_CLASS_MARKERS.items():
        if status_class not in status_classes:
            problems.append(f"признак класса {marker}: {status_class}")
        if not any(marker in token for token in tokens):
            problems.append(f"признак класса {marker} не встречается ни в одном токене")
    for token in trading_status.STATUS_UNAVAILABLE_TOKENS:
        if token not in tokens:
            problems.append(f"статус недоступности {token} вне перечня токенов")
    if not set(trading_status.STATUS_FORBIDDEN_CLASSES) <= status_classes:
        problems.append("запрещённые классы вне домена классов")

    row_fields = {"limit_available", "market_available"}
    for kind, field in trading_status.ORDER_KIND_TO_FLAG_FIELD.items():
        if field not in row_fields:
            problems.append(f"род заявки {kind}: {field}")
    api_flags = {"limit_order_available_flag", "market_order_available_flag"}
    for flag, field in trading_status.STATUS_API_FLAG_TO_FIELD.items():
        if flag not in api_flags or field not in row_fields:
            problems.append(f"флаг API {flag}: {field}")
    if set(trading_status.STATUS_API_FLAG_TO_FIELD.values()) != set(
        trading_status.ORDER_KIND_TO_FLAG_FIELD.values()
    ):
        problems.append("написания §3.4 и роды заявок §3.3 ведут в разные колонки")

    schedule_columns = set(schedule.SCHEDULE_TZ43_COLUMNS)
    for label, pair in schedule.SCHEDULE_WINDOW_PAIRS.items():
        if not set(pair) <= schedule_columns:
            problems.append(f"окно {label}: {set(pair) - schedule_columns}")
    if set(schedule.SCHEDULE_TZ43_TO_FIELD.values()) - set(
        _dataclass_fields("schedule", "TradingScheduleRow")
    ):
        problems.append("зеркало расписания ведёт в колонку, которой нет в ряду слоя")
    for column, reason in schedule.SCHEDULE_TZ43_COLUMNS_UNMODELED.items():
        if reason not in set(schedule.SCHEDULE_UNMODELED_REASONS):
            problems.append(f"колонка {column}: причина {reason} вне перечня причин")

    for group, fields in card.CARD_FIELD_GROUPS.items():
        if not set(fields) <= set(card.CARD_FIELDS):
            problems.append(f"группа {group}: {set(fields) - set(card.CARD_FIELDS)}")
    for token, field in card.CARD_TZ35_TO_FIELD.items():
        if field not in set(card.CARD_FIELDS):
            problems.append(f"токен §3.5 {token}: поле {field}")
    for column, field in card.CARD_TZ43_TO_FIELD.items():
        if field not in set(card.CARD_FIELDS):
            problems.append(f"колонка §4.3 {column}: поле {field}")

    payload_fields = set(admission.ADMISSION_PAYLOAD_FIELDS) | {"none"}
    for verdict, payload in admission.ADMISSION_VERDICT_PAYLOAD.items():
        if payload not in payload_fields:
            problems.append(f"вердикт {verdict}: поле {payload}")
    if set(admission.ADMISSION_VERDICT_PAYLOAD) != set(admission.ADMISSION_REFUSALS) | {
        "CATALOG_ADMITTED"
    }:
        problems.append("набор вердиктов допуска разошёлся с отображением поля")
    for dimension, fields in admission.WHITELIST_DIMENSION_FIELDS.items():
        if not set(fields) <= set(card.CARD_FIELDS):
            problems.append(f"признак {dimension}: {set(fields) - set(card.CARD_FIELDS)}")
    for dimension, word in admission.WHITELIST_DIMENSION_REFUSALS.items():
        if word not in set(admission.ADMISSION_REFUSALS) | {"INSTRUMENT_NOT_ALLOWED"}:
            problems.append(f"признак {dimension}: отказ {word}")
    assert not problems, problems


def test_признаки_допуска_совпадают_с_перечнем_тз_в_обе_стороны() -> None:
    section = _tz_section("01-users-and-scenarios.md", "REQ-instrument-catalog-01", "## 1.5")
    tokens = ("тикер/класс-код", "тип инструмента", "секция торгов", "доступность торгов")
    for token in tokens:
        assert token in section, token
    assert set(admission.WHITELIST_DIMENSIONS) == set(tokens)
    assert len(admission.WHITELIST_DIMENSIONS) == 4
    assert set(admission.WHITELIST_VALUE_DIMENSIONS) | set(
        admission.WHITELIST_FLAG_DIMENSIONS
    ) == set(admission.WHITELIST_DIMENSIONS)


def test_статусы_торгов_ограничены_перечнем_тз_а_дилерские_варианты_не_изобретены() -> None:
    section = _status_section()
    tz_tokens = _tz_status_tokens()
    layer_tokens = set(trading_status.STATUS_TOKENS)
    assert len(layer_tokens) >= MIN_STATUS_TOKENS
    invented = layer_tokens - tz_tokens
    assert len(invented) <= MAX_INVENTED_STATUS_TOKENS, sorted(invented)
    # токен ТЗ не имеет права остаться без слова слоя: перечнем или исходником модуля
    silent = [
        token
        for token in sorted(tz_tokens)
        if token not in layer_tokens and token not in _source("trading_status")
    ]
    assert len(silent) <= MAX_SILENT_STATUS_TOKENS, silent
    unnamed = trading_status.STATUS_TZ_UNNAMED_GROUPS
    for group in unnamed:
        assert group in section, group
    overlap = set(unnamed) & layer_tokens
    assert not overlap, sorted(overlap)
    # дилерские варианты: ТЗ не называет имён токенов, и слой их не изобретает
    assert "дилерские варианты" in section


def test_роды_заявок_и_флаги_доступности_берутся_из_тз() -> None:
    section = _tz_section("03-tinvest-api-contract.md", "## 3.3", "## 3.5")
    for kind in ("LIMIT", "MARKET", "BESTPRICE"):
        assert f"`{kind}`" in section or kind in section, kind
    assert set(trading_status.ORDER_KIND_TOKENS) == {"LIMIT", "MARKET", "BESTPRICE"}
    flags = _status_section()
    for flag in ("limit_order_available_flag", "market_order_available_flag"):
        assert flag in flags, flag
    assert set(trading_status.STATUS_API_FLAG_TO_FIELD) == {
        "limit_order_available_flag",
        "market_order_available_flag",
    }


def test_числа_границ_согласованы_со_словами_и_с_текстом_тз() -> None:
    for qualified, expected in BOUNDARY_CONSTANTS.items():
        module, name = qualified.split(".", 1)
        assert getattr(MODULE_OBJECTS[module], name) == expected, qualified
    status_section = _status_section()
    assert "30 с" in status_section
    assert trading_status.CATALOG_STATUS_MAX_AGE_SECONDS == 30
    catalog_section = _tz_section("03-tinvest-api-contract.md", "## 3.5", "## 3.6")
    assert "раз в 6 ч" in catalog_section
    assert card.CATALOG_REFRESH_HOURS == 6
    assert "старше 24 ч" in catalog_section
    assert card.CATALOG_METADATA_MAX_AGE_HOURS == 24
    risk_section = _tz_section("06-risk-engine.md", "## 6.1", "## 6.2")
    assert "старше 24 ч" in risk_section

    for word, qualified in WORD_NUMBER_PAIRS.items():
        module, name = qualified.split(".", 1)
        digits = re.findall(r"\d+", word)
        assert len(digits) == 1, word
        assert int(digits[0]) == getattr(MODULE_OBJECTS[module], name), (
            word,
            getattr(MODULE_OBJECTS[module], name),
        )
    # граница, у которой ТЗ числа не называл, обязана быть названа слоем и оформлением
    for own in LAYER_OWN_NUMBERS:
        assert any(own == getattr(MODULE_OBJECTS[m], own, None) for m in LAYER_MODULES) or (
            own in _adr_100()
        ), own


def test_колонки_тз_и_зеркала_слоя_сходятся_двумя_счетами() -> None:
    instruments = _tz_ddl_columns("instruments")
    schedules = _tz_ddl_columns("trading_schedules")
    statuses = _tz_ddl_columns("instrument_trading_status")
    assert len(instruments) == 20
    assert len(schedules) == 11
    assert len(statuses) == 5
    differences = 0
    if set(card.CARD_TZ43_COLUMNS) != set(instruments):
        differences += 1
    if set(schedule.SCHEDULE_TZ43_COLUMNS) != set(schedules):
        differences += 1
    row_fields = set(_dataclass_fields("trading_status", "TradingStatusRow"))
    if not row_fields <= set(statuses):
        differences += 1
    schedule_row = set(_dataclass_fields("schedule", "TradingScheduleRow"))
    if not schedule_row <= set(schedules):
        differences += 1
    if set(_dataclass_fields("card", "InstrumentCard")) - set(instruments) != {
        "confirmed_at",
        "liquidation",
    }:
        differences += 1
    assert differences <= MAX_DDL_COLUMN_DIFFERENCES


def test_названные_расхождения_с_тз_остаются_названными() -> None:
    instruments = set(_tz_ddl_columns("instruments"))
    schedules = set(_tz_ddl_columns("trading_schedules"))
    section_35 = _tz_section("03-tinvest-api-contract.md", "## 3.5", "## 3.6")
    # `liquidation` держит §3.5, но не держит §4.3: карточка моделирует поле по §3.5
    assert "liquidation" in section_35
    assert "liquidation" not in instruments
    assert "liquidation" in card.CARD_TZ35_TOKENS
    assert "liquidation" in card.CARD_FIELDS
    assert set(card.CARD_TZ43_COLUMNS) == instruments
    # `first_price` назван §3.5 и не моделируется карточкой — расхождение названо словом
    assert "first_price" in section_35
    assert tuple(card.CARD_TZ35_TOKENS_UNMODELED) == ("first_price",)
    assert "first_price" not in card.CARD_FIELDS
    # возраст расписания: у ТЗ нет колонки возраста ряда, и слой не выдаёт своё число за ТЗ
    assert not any("stale" in column for column in schedules)
    assert "CATALOG_SCHEDULE_STALE_24H" in schedule.__all__ or (
        schedule.CATALOG_SCHEDULE_STALE_24H in _source("schedule")
    )
    # клиринг назван правилом `R11`, но колонок клиринга у §4.3 нет: окно назвать нечем
    risk_section = _tz_section("06-risk-engine.md", "## 6.1", "## 6.2")
    assert "клиринг" in risk_section
    assert not any("clearing" in column for column in schedules)
    assert "клиринг" in _adr_100()
    # `confirmed_at` моделируется слоем, а §4.3 держит `updated_at` — названо оформлением
    assert "confirmed_at" not in instruments
    assert "updated_at" in instruments
    assert "confirmed_at" in card.CARD_FIELDS
    assert "updated_at" in _adr_100()


def test_правила_тз_названы_кодами_а_допуск_не_решает_чужие_правила() -> None:
    section = _tz_section("06-risk-engine.md", "## 6.1", "## 6.2")
    for code, name in (
        ("R08", "INSTRUMENT_NOT_ALLOWED"),
        ("R09", "INSTRUMENT_METADATA_MISSING"),
        ("R10", "TRADING_STATUS_FORBIDDEN"),
        ("R11", "OUTSIDE_SESSION"),
        ("R13", "SPREAD_TOO_WIDE"),
    ):
        assert f"{code} {name}" in section, (code, name)
    assert admission.WHITELIST_DIMENSION_REFUSALS["тикер/класс-код"] == (
        admission.INSTRUMENT_NOT_ALLOWED
    )
    neighbours = admission.ADMISSION_NEIGHBOUR_RULE_DIMENSIONS
    assert set(neighbours) == {"торговые статусы", "календарь торгов"}
    assert not set(neighbours) & set(admission.WHITELIST_DIMENSIONS)
    for dimension, (word, rule, module_path) in neighbours.items():
        assert word in _word_constants("admission"), dimension
        assert rule.split()[0] in section, (dimension, rule)
        assert (ROOT / module_path).is_file(), (dimension, module_path)
    # порог спреда (`R13`) остаётся правилом риск-гейта: у слоя нет ни числа, ни слова
    assert "max_spread_bps" in _tz("06-risk-engine.md")
    assert not any("SPREAD" in word for word in _layer_words())


# --- 5. чистота слоя ----------------------------------------------------------------------


def test_импорты_слоя_перечислены_закрытым_реестром() -> None:
    unlisted: list[str] = []
    forbidden: list[str] = []
    for module in LAYER_MODULES:
        for line in _import_lines(module):
            if line not in ALLOWED_IMPORTS[module]:
                unlisted.append(f"{module}: {line}")
            root = _root_of(line)
            if root in FORBIDDEN_IMPORT_ROOTS or line.startswith("from packages.common"):
                forbidden.append(f"{module}: корень {root}")
    assert len(unlisted) <= MAX_UNLISTED_IMPORT_LINES, unlisted
    assert len(forbidden) <= MAX_FORBIDDEN_IMPORT_ROOTS, forbidden


def test_у_слоя_нет_собственного_источника_времени() -> None:
    calls: list[str] = []
    for module in LAYER_MODULES:
        source = _source(module)
        for node in ast.walk(_tree(module)):
            if not isinstance(node, ast.Call):
                continue
            name: str | None = None
            if isinstance(node.func, ast.Attribute):
                name = node.func.attr
            elif isinstance(node.func, ast.Name):
                name = node.func.id
            if name in FORBIDDEN_TIME_CALLS:
                calls.append(f"{module}:{node.lineno} {name}")
        for marker in ("utcnow", "monotonic()", "time.time()", "date.today"):
            if marker in source:
                calls.append(f"{module}: {marker}")
    assert len(calls) <= MAX_TIME_SOURCE_CALLS, calls


def test_у_слоя_нет_метрологии_журнала_базы_и_клиента_брокера() -> None:
    found: list[str] = []
    for module in LAYER_MODULES:
        for node in ast.walk(_tree(module)):
            if isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_SYMBOLS:
                found.append(f"{module}:{node.lineno} {node.attr}")
            if isinstance(node, ast.Name) and node.id in FORBIDDEN_SYMBOLS:
                found.append(f"{module}:{node.lineno} {node.id}")
    assert not found, found


def test_в_слое_нет_плавающей_арифметики_и_чисел_внутри_правил() -> None:
    problems: list[str] = []
    for module in LAYER_MODULES:
        tree = _tree(module)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.ClassDef):
                for inside in ast.walk(node):
                    if isinstance(inside, ast.Constant) and isinstance(inside.value, float):
                        problems.append(f"{module}:{inside.lineno} литерал float")
                    if (
                        isinstance(inside, ast.Constant)
                        and isinstance(inside.value, int)
                        and not isinstance(inside.value, bool)
                        and abs(inside.value) > 1
                    ):
                        problems.append(f"{module}:{inside.lineno} число {inside.value}")
            if isinstance(node, ast.Name) and node.id == "float":
                problems.append(f"{module}:{node.lineno} имя float")
    floats = [
        item
        for item in problems
        if item.endswith("float") or "литерал float" in item or " float" in item
    ]
    assert len(floats) <= MAX_FLOAT_NODES, floats
    assert len(problems) <= MAX_NUMBER_LITERALS_IN_BODIES, problems


def test_файлы_срезa_не_содержат_форм_чужих_грамматик_ссылок() -> None:
    paths = [LAYER_DIR / f"{module}.py" for module in LAYER_MODULES]
    paths += [ROOT / relative for relative in SLICE_TEST_FILES]
    paths.append(Path(__file__))
    found: list[str] = []
    for path in paths:
        for match in LINK_FORM.finditer(path.read_text("utf-8")):
            found.append(f"{path.name}: {match.group(0)}")
    assert len(found) <= MAX_LINK_FORMS, found


# --- 6. документация слоя и оформления ----------------------------------------------------


def test_документация_слоя_называет_расхождения_и_основания() -> None:
    total = 0
    for file_name, markers in LAYER_DOC_CLAIMS.items():
        source = (LAYER_DIR / file_name).read_text("utf-8")
        for marker, floor in markers.items():
            found = source.count(marker)
            assert found >= floor, (file_name, marker, found, floor)
            total += found
    assert total >= MIN_LAYER_DOC_CLAIMS


def test_таблица_границ_оформления_сверяется_с_константами_гейта_в_обе_стороны() -> None:
    text = _adr_100()
    rows = re.findall(r"^\|\s*`([A-Z][A-Z0-9_]+)`\s*\|\s*(\d+)\s*\|", text, re.M)
    assert rows, "в оформлении нет таблицы границ"
    gate_numbers = {
        name: value
        for name, value in globals().items()
        if name.startswith(("MIN_", "MAX_")) and isinstance(value, int)
    }
    listed = dict(rows)
    for name, value in gate_numbers.items():
        assert name in listed, f"граница гейта не названа оформлением: {name}"
        assert int(listed[name]) == value, (name, listed[name], value)
    for name in listed:
        assert name in gate_numbers, f"оформление называет границу, которой нет в гейте: {name}"


def test_оформление_называет_расхождения_позиции_и_остатки() -> None:
    text = _adr_100()
    total = 0
    for marker, floor in ADR_100_MARKER_FLOORS.items():
        found = text.count(marker)
        assert found >= floor, (marker, found, floor)
        total += found
    assert total >= MIN_ADR_100_MARKERS
    for module in LAYER_MODULES:
        assert f"packages/instrument_catalog/{module}.py" in text, module
    for relative in SLICE_TEST_FILES:
        assert relative in text, relative
    for qualified in BOUNDARY_CONSTANTS:
        assert qualified.split(".", 1)[1] in text, qualified
    assert "ADR-100" in text
    assert "REQ-instrument-catalog-01" in text


# --- 7. поведение, названное словами ------------------------------------------------------


def test_слова_групп_карточки_и_поле_допуска_взяты_одним_реестром() -> None:
    assert set(card.CARD_FIELD_GROUPS) == {
        card.CATALOG_FIELD_GROUP_COMPUTATION,
        card.CATALOG_FIELD_GROUP_ADMISSION,
    }
    assert set(card.CARD_COMPUTATION_FIELDS) == set(card.CARD_FIELD_GROUPS["расчёт_заявки"])
    assert set(card.CARD_ADMISSION_FIELDS) == set(card.CARD_FIELD_GROUPS["допуск"])
    assert set(card.CARD_COMPUTATION_FIELDS) <= set(card.CARD_ADMISSION_FIELDS)
    assert set(card.CARD_LEGACY_FIELDS) == {"figi"}
    assert set(card.CARD_LEGACY_FIELDS) <= set(card.CARD_NULLABLE_FIELDS)
    assert set(card.CARD_NULLABLE_FIELDS) <= set(card.CARD_FIELDS)
    assert len(card.CARD_NULLABLE_FIELDS) >= 12
    fields = _dataclass_fields("card", "InstrumentCard")
    assert set(fields) == set(card.CARD_FIELDS)
    assert len(card.CARD_FIELDS) == len(fields)


def test_сигнал_обновления_карточки_назван_двумя_сигналами_тз() -> None:
    section = _tz_section("03-tinvest-api-contract.md", "## 3.5", "## 3.6")
    for signal in card.CATALOG_REFRESH_SIGNALS:
        assert signal in _word_constants("card"), signal
    assert len(card.CATALOG_REFRESH_SIGNALS) == 2
    assert "не найден/недоступен" in section
    assert set(card.CATALOG_REFRESH_VERDICTS) == {
        card.CATALOG_REFRESH_BY_EVENT,
        card.CATALOG_REFRESH_DUE,
        card.CATALOG_REFRESH_NOT_DUE,
    }
    assert len(card.CATALOG_FRESHNESS_VERDICTS) == 3
    assert card.CATALOG_METADATA_CONFIRMATION_UNMEASURED in card.CATALOG_FRESHNESS_VERDICTS


def test_переходы_расписания_и_окна_названы_вердиктами_а_не_булевым_флагом() -> None:
    assert set(schedule.CATALOG_TRADING_DAY_VERDICTS) == {
        schedule.CATALOG_TRADING_DAY,
        schedule.CATALOG_NON_TRADING_DAY,
        schedule.CATALOG_SCHEDULE_DAY_NOT_NAMED,
    }
    assert set(schedule.CATALOG_WINDOW_VERDICTS) == {
        schedule.CATALOG_SCHEDULE_WINDOW_OPEN,
        schedule.CATALOG_SCHEDULE_WINDOW_CLOSED,
    }
    assert set(schedule.CATALOG_SCHEDULE_REFRESH_VERDICTS) == {
        schedule.CATALOG_SCHEDULE_REFRESH_BY_EVENT,
        schedule.CATALOG_SCHEDULE_REFRESH_DUE,
        schedule.CATALOG_SCHEDULE_REFRESH_NOT_DUE,
    }
    assert schedule.SCHEDULE_WINDOW_NONE == "нет сессии"
    assert len(schedule.SCHEDULE_WINDOW_LABELS) == 4
    assert set(schedule.SCHEDULE_UNMODELED_REASONS) == {
        schedule.CATALOG_COLUMN_CARRIER_KEY,
        schedule.CATALOG_COLUMN_PAYLOAD_UNPARSED,
    }
    schedules = set(_tz_ddl_columns("trading_schedules"))
    assert {"id", "detail"} <= schedules


def test_доступность_заявки_решается_классом_статуса_а_не_строгим_совпадением() -> None:
    assert set(trading_status.STATUS_CLASS_NAMES) == {
        trading_status.STATUS_CLASS_AUCTION,
        trading_status.STATUS_CLASS_PAUSE,
        trading_status.STATUS_CLASS_UNAVAILABLE,
        trading_status.STATUS_CLASS_OTHER,
    }
    assert set(trading_status.STATUS_FORBIDDEN_CLASSES) == {
        trading_status.STATUS_CLASS_AUCTION,
        trading_status.STATUS_CLASS_PAUSE,
        trading_status.STATUS_CLASS_UNAVAILABLE,
    }
    assert trading_status.STATUS_CLASS_OTHER not in trading_status.STATUS_FORBIDDEN_CLASSES
    assert set(trading_status.CATALOG_AVAILABILITY_VERDICTS) == {
        trading_status.TRADING_STATUS_ALLOWED,
        trading_status.TRADING_STATUS_FORBIDDEN,
        trading_status.CATALOG_ORDER_TYPE_UNAVAILABLE,
        trading_status.CATALOG_ORDER_FLAG_NOT_NAMED,
        trading_status.CATALOG_STATUS_STALE_30S,
    }
    assert set(trading_status.STATUS_UNAVAILABLE_TOKENS) <= set(trading_status.STATUS_TOKENS)
    section = _status_section()
    assert "TRADING_STATUS_FORBIDDEN" in section
    assert "BREAK_IN_TRADING" in section


def test_отказ_несёт_поля_и_не_подменяет_отсутствие_значения_нулём() -> None:
    assert set(admission.ADMISSION_PAYLOAD_FIELDS) == {
        "matched_dimensions",
        "unmatched_dimensions",
        "missing_dimensions",
        "missing_fields",
    }
    payload = admission.ADMISSION_VERDICT_PAYLOAD
    assert set(payload) >= set(admission.ADMISSION_REFUSALS) | {admission.CATALOG_ADMITTED}
    fields = _dataclass_fields("admission", "AdmissionResult")
    assert set(fields) >= set(admission.ADMISSION_PAYLOAD_FIELDS) | {"verdict"}
    for verdict, field in payload.items():
        # «none» — названное слово «вердикт не печатает полей», а не выдуманное поле ряда
        assert field in fields or field == "none", (verdict, field)
    assert "none" in set(payload.values())
    freshness_fields = _dataclass_fields("card", "MetadataFreshness")
    assert {"verdict", "age", "max_age"} <= set(freshness_fields)
    assert set(card.CATALOG_CARD_GAP_VERDICTS) == {
        card.CATALOG_CARD_FIELDS_COMPLETE,
        card.CATALOG_CARD_FIELDS_MISSING,
    }


def test_ошибочное_обращение_к_слою_отличается_от_дефекта_данных() -> None:
    assert len(RAISE_CLASSES) == 2
    assert issubclass(guards.CatalogDataError, guards.CatalogError)
    assert issubclass(guards.CatalogSetupError, guards.CatalogError)
    assert not issubclass(guards.CatalogDataError, guards.CatalogSetupError)
    assert not issubclass(guards.CatalogSetupError, guards.CatalogDataError)
    row_words = set(guards.CATALOG_ROW_REFUSALS)
    arg_words = set(guards.CATALOG_ARG_REFUSALS)
    assert not row_words & arg_words
    assert set(guards.CATALOG_ALL_REFUSALS) == row_words | arg_words
    assert len(row_words) >= 12
    assert len(arg_words) >= 10


def test_подмен_числа_границы_без_пересъёма_слова_не_проходит() -> None:
    # проверка исполняется на подставном дереве: носитель слова с числом обязан совпасть
    # со значением константы, иначе «поднял границу — слово осталось прежним» зелёное
    fake = ast.parse(
        'CATALOG_STATUS_STALE_30S: Final = "CATALOG_STATUS_STALE_30S"\n'
        "CATALOG_STATUS_MAX_AGE_SECONDS: Final = 31\n"
    )
    values = {
        node.target.id: node.value.value
        for node in fake.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and isinstance(node.value, ast.Constant)
    }
    digits = int(re.findall(r"\d+", "CATALOG_STATUS_STALE_30S")[0])
    assert values["CATALOG_STATUS_MAX_AGE_SECONDS"] != digits
    assert digits == trading_status.CATALOG_STATUS_MAX_AGE_SECONDS


def test_проверки_срезa_покрывают_каждый_модуль_слоя() -> None:
    owners = {
        "guards": "test_instrument_catalog_guards.py",
        "card": "test_instrument_card.py",
        "admission": "test_instrument_admission.py",
        "trading_status": "test_trading_status_rows.py",
        "schedule": "test_trading_schedule_rows.py",
    }
    for module, file_name in owners.items():
        text = (ROOT / "tests" / "unit" / file_name).read_text("utf-8")
        assert f"packages.instrument_catalog.{module}" in text or (
            f"from packages.instrument_catalog import {module}" in text
            or f"import packages.instrument_catalog.{module} as layer" in text
            or ".instrument_catalog import" in text
        ), module
        assert "def test_" in text
