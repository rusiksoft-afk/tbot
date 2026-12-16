"""Гейт двух носителей каталога инструментов (`T-203` срез `R2`, `ADR-107`).

Оффлайн-наборы (`tests/unit/test_instrument_store.py`,
`tests/unit/test_instrument_snapshot_store.py`) измеряют **поведение** носителей: форму
оператора, закрытые перечни исходов и отказов, слова, которые обязан назвать отказ. Здесь
держится то, чего оффлайн-набор измерить не может: что обещано схеме и правам, что читается
копией базы, какой шаг CI исполняет живую половину, и что оформление среза называет те же
числа и слова, что код.

Приёмы прежних срезов носителей: `ADR-105` (реестры знаков и слов, контрольные значения копий,
шаг job'а `миграции`), `ADR-099` (помощь `tests/unit/carrier_code.py`: запрет проверяется по
исполняемому коду, а проза обязана называть границу), `ADR-098` (тексты предикатов сверяются
целиком, а не по «упомянутым признакам»), `ADR-051` (счётчик подавлений и «шаг есть — файл
существует»).
"""

from __future__ import annotations

import ast
import inspect
import re
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Final, cast

import pytest
from sqlalchemy import Float, Table

from packages.instrument_catalog import card as card_layer
from packages.instrument_catalog import trading_status as status_layer
from packages.storage import instrument_snapshot_store as snapshot_carrier
from packages.storage import instrument_store as card_carrier
from packages.storage.base import APPEND_ONLY_TABLES, Base
from packages.storage.models import (
    INSTRUMENT_SNAPSHOTS_RELATION_NAME,
    INSTRUMENTS_RELATION_NAME,
    InstrumentRecord,
    InstrumentSnapshotRecord,
)
from tests.unit import carrier_code

ROOT: Final = Path(__file__).resolve().parents[2]
MIGRATIONS: Final = ROOT / "migrations" / "versions"
WORKFLOW: Final = ROOT / ".github" / "workflows" / "ci.yml"
ROLES: Final = ROOT / "deploy" / "postgres" / "roles.sql"
CONTROL_REGISTRY: Final = ROOT / "deploy" / "backup" / "control_queries.toml"
ADR_107: Final = (
    ROOT
    / "docs"
    / "adr"
    / ("ADR-107-instrument-catalog-row-carrier-and-append-only-card-history-gate.md")
)

LIVE_FILE: Final = "tests/integration/test_instrument_catalog_db.py"
UNIT_FILES: Final = (
    "tests/unit/test_instrument_store.py",
    "tests/unit/test_instrument_snapshot_store.py",
)

# Точная строка шага: имена job'ов и шагов держатся константами (`ADR-040` поправка 2), а
# подпись обязана называть основание, номер ADR, слот и задачу — иначе живой шаг нельзя
# опознать в отчёте job'а `миграции`.
LIVE_STEP_NAME: Final = (
    "карточка инструмента и история карточки на живой базе (TZ §4.3, ADR-107, T-203 R2)"
)
# Шаг живой половины риск-гейта: новый шаг обязан стоять **до** него, потому что карточки
# каталога не влияют на разрешения, решения гейта и журнал (намеренный порядок, `ADR-107` п. 12).
PREDECESSOR_STEP: Final = "ряды разрешений и журнал решений риск-гейта"

# Контрольные значения копии: имя → ярус. Три жёсткие страховки формы и два счётчика
# (`ADR-084`, `ADR-078`); в отпечатки значения секретов не берутся (`ADR-051` п. 9).
CONTROL_VALUES: Final[dict[str, str]] = {
    "instruments_key": "hard",
    "instruments_checks": "hard",
    "instrument_snapshots_checks": "hard",
    "instruments_count": "advisory",
    "instrument_snapshots_last_moment": "advisory",
}

# Числа замера оффлайн-половины: снятая проба красит гейт, а не остаётся незамеченной
# (приём `MIN_SLICE_UNIT_TESTS` из `ADR-102`).
MIN_CARD_TESTS: Final = 69
MIN_SNAPSHOT_TESTS: Final = 79
MIN_LIVE_TESTS: Final = 19

# Отметки оформления: оформление обязано называть закрытые слова и числа, иначе читатель
# ADR узнаёт о правиле меньше, чем код (приём `ADR_089_MARKER_FLOORS`).
ADR_107_MARKERS: Final = (
    "REQ-instrument-catalog-01",
    "REQ-instrument-catalog-02",
    "REQ-instrument-catalog-03",
    "`0015`",
    "п. 3.5",
    "п. 4.4",
    "INSTRUMENT_KEPT_CONFIRMATION_ERASE",
    "INSTRUMENT_KEPT_STALE_CONFIRMATION",
    "INSTRUMENT_KEPT_EQUAL_BODY",
    "SNAPSHOT_ENVELOPE_KIND_UNKNOWN",
    "SNAPSHOT_ROW_DIVERGED",
    "SNAPSHOT_WRITE_NO_PROVENANCE",
    "instrument-snapshot/1",
    "INSTRUMENT_ROW_VANISHED",
    "матрица подмен исходного кода",
    "REGISTRY_MIN_107",
    "предпроверки строк",
    "тексты аргументов",
    "сборка запросов",
    "числа границ",
    # поправка 2 (`T-203` `R4`): матрица подмен **текста** файлов проверок и самого гейта
    # вскрыла, что снятая охрана внутри проверки и снятая строка таблицы границ не красят
    # ничего. Отметки обязано называть оформление (`ADR-107` п. 13.6).
    "SELF_GUARD_CALLS_107",
    "MIN_SELF_GUARD_CALLS",
    "таблица границ",
    "единственный держатель ответа",
    "снятая проба без внесённого дефекта состояния",
    "матрица подмен текста",
)
MIN_ADR_107_MARKERS: Final = 26

# число проверок самого гейта — сверяется с таблицей границ оформления
MIN_GATE_CHECKS: Final = 38


# Охраны **самого гейта**: каждая проверка закрытых составов озвучивает сравнение вызовом
# `_сверить(...)`. Матрица подмен текста файлов проверок (`ADR-107` п. 13.6) показала, что
# снятый вызов внутри проверки молчит: тело остаётся (документация), число проверок не
# меняется, а сравнение исчезает. Поэтому состав вызовов заперт **текстом вызова вместе с
# именем функции** — снятый вызов, перенумерованный состав полей и перенос вызова в другую
# проверку красят CI (приём закрытых реестров вызовов охран из `ADR-105` раздел 15).
SELF_GUARD_CALLS_107: Final[tuple[str, ...]] = (
    "test_носитель_ряда_называет_свои_слова_перечни_и_отображения_составом::"
    '_сверить("CARD", card_carrier, ("WORDS", "SEQUENCES", "DICTS"))',
    "test_носитель_истории_называет_свои_слова_перечни_и_отображения_составом::"
    '_сверить("SNAPSHOT", snapshot_carrier, ("WORDS", "SEQUENCES", "DICTS"))',
    "test_места_отказа_перечислены_парой_функция_имя_слова::"
    '_сверить("CARD", card_carrier, ("RAISES",))',
    "test_места_отказа_перечислены_парой_функция_имя_слова::"
    '_сверить("SNAPSHOT", snapshot_carrier, ("RAISES",))',
    "test_охраняющие_условия_и_роды_отказа_перечислены_знаками::"
    '_сверить("CARD", card_carrier, ("IF",))',
    "test_охраняющие_условия_и_роды_отказа_перечислены_знаками::"
    '_сверить("SNAPSHOT", snapshot_carrier, ("IF",))',
    "test_связки_условий_и_фильтры_вычисляемых_перечней_перечислены::"
    '_сверить("CARD", card_carrier, ("BOOL", "COMPREHENSIONS"))',
    "test_связки_условий_и_фильтры_вычисляемых_перечней_перечислены::"
    '_сверить("SNAPSHOT", snapshot_carrier, ("BOOL", "COMPREHENSIONS"))',
    "test_предпроверки_строк_результата_перечислены_условиями::"
    '_сверить("CARD", card_carrier, ("RECORDS",))',
    "test_предпроверки_строк_результата_перечислены_условиями::"
    '_сверить("SNAPSHOT", snapshot_carrier, ("RECORDS",))',
    "test_вызовы_вспомогательных_охран_перечислены_числом_и_текстами_условий::"
    '_сверить("CARD", card_carrier, ("CALLS", "ARGS"))',
    "test_вызовы_вспомогательных_охран_перечислены_числом_и_текстами_условий::"
    '_сверить("SNAPSHOT", snapshot_carrier, ("CALLS", "ARGS"))',
    "test_коды_состояний_базы_и_состав_публичных_имён_перечислены::"
    '_сверить("CARD", card_carrier, ("SQLSTATE", "PUBLIC"))',
    "test_коды_состояний_базы_и_состав_публичных_имён_перечислены::"
    '_сверить("SNAPSHOT", snapshot_carrier, ("SQLSTATE", "PUBLIC"))',
    "test_сборка_запросов_перечислена_текстами_предикатов_и_числами_окна::"
    '_сверить("CARD", card_carrier, ("QUERY",))',
    "test_сборка_запросов_перечислена_текстами_предикатов_и_числами_окна::"
    '_сверить("SNAPSHOT", snapshot_carrier, ("QUERY",))',
    "test_числа_границ_носителя_перечислены_значениями::"
    '_сверить("CARD", card_carrier, ("NUMBERS",))',
    "test_числа_границ_носителя_перечислены_значениями::"
    '_сверить("SNAPSHOT", snapshot_carrier, ("NUMBERS",))',
)
MIN_SELF_GUARD_CALLS: Final = 18

# Высказывания самого помощника `_сверить`: сравнение состава с эталоном и сравнение с полом.
# Матрица подмен текста (п. 13.6) вскрыла, что заменённое на `True` высказывание помощника
# глушит **сразу все** проверки реестров: реестр вызовов этого не видит (вызовы на месте).
# Поэтому состав заперт текстами высказываний помощника (приём `ADR-099`: реестры текста
# красны на снятый отказ, а не молчание).
SELF_HELPER_ASSERTS_107: Final[tuple[str, ...]] = (
    "получено == ожидаемое",
    "len(получено) >= пол",
)
MIN_SELF_HELPER_ASSERTS: Final = 2

# Таблица границ оформления (`ADR-107` п. 11): клетка обязана называть то же число, что
# держит код. Матрица подмен текста вскрыла обратную сторону молчания: число в оформлении
# сдвигали (или снимали строку целиком), а ноги оставались зелёными — машиной клетка не
# сверялась (приём сверки таблицы границ с константами носителя: `ADR-067` `FLOOR_FORMS_067`,
# `ADR-070` `FLOOR_FORMS_070`).
DOC_CELLS_107: Final[dict[str, str]] = {
    "оффлайн-проб": "MIN_CARD_TESTS + MIN_SNAPSHOT_TESTS",
    "проверок гейта": "фактическое число `def test_` в файле гейта",
    "реестров закрытого состава у гейта": "len(ЭТАЛОНЫ_107[группа]) в сумме по группам",
    "границ-полов реестров": "len(REGISTRY_MIN_107)",
    "охран закрытых составов в самом гейте": "MIN_SELF_GUARD_CALLS",
    "отметок оформления": "MIN_ADR_107_MARKERS",
    "живых проб": "фактическое число `def test_` в живом файле",
    "контрольных значений копии": "len(CONTROL_VALUES)",
}
MIN_DOC_TABLE_ROWS_107: Final = 19

# Клетки таблицы границ, которые машиной **не** сверяются: их держит прогоновый водитель вне
# дерева (`ADR-089`: водитель матрицы в репозиторий не заводится) или чужой job. Названо, а не
# промолчано: без этой строки читатель решал бы, что сверяются все клетки.
DOC_CELLS_UNCHECKED_107: Final = (
    "рядов матрицы подмен исходного кода",
    "рядов матрицы подмен текста файлов проверок и гейта",
    "подавлений",
)

# Клетки, значение которых держат не константы этого гейта, а модель, оффлайн-наборы и чужие
# гейты. Перечень закрыт, чтобы проверка отвечала за состав всей таблицы, а не только за
# сверяемые клетки: пропажа, лишняк и переименованная строка красят CI.
DOC_CELLS_OTHER_107: Final = (
    "колонок `instruments`",
    "колонок `instrument_snapshots`",
    "охран `instruments`",
    "охран `instrument_snapshots`",
    "полей карточки",
    "слов отказов носителя ряда",
    "слов отказов носителя истории",
    "точек `raise`",
)


# ─── связки условий: второй независимый счётчик (`ADR-111`) ──────────────────────────

ADR_111: Final = (
    ROOT
    / "docs"
    / "adr"
    / ("ADR-111-instrument-carrier-link-second-count-probe-and-boundary-gate.md")
)

# Число связок (`ast.BoolOp`) у каждого носителя — замер головы. Состав держат **два**
# счётца: помощник `carrier_code.знаки_связок` (обход `ast.walk`, только начертания) и обход
# гейта с контекстом функции (пары «функция ↔ связка»). Число заперто equality по обоим
# счётцам, поэтому снятая охрана, перенос условия в другую функцию и переворот
# `or` ↔ `and` красят CI, а расхождение счётцев называется словом, а не молчанием.
LINK_COUNTS_111: Final[dict[str, int]] = {"CARD": 13, "SNAPSHOT": 18}

# Какие функции держат связки: `функция xN` в порядке сортировки. Общее число связок не
# меняется при переносе охраны между функциями — поэтому состав заперт отдельно.
LINK_FUNCTIONS_111: Final[dict[str, tuple[str, ...]]] = {
    "CARD": (
        "__post_init__ x2",
        "_db_error_words x2",
        "_kept_reason x2",
        "_require_length x1",
        "_require_moment x1",
        "_require_uid x1",
        "_write_refusal x1",
        "check_card x1",
        "count_instrument_cards x1",
        "read_instrument_cards x1",
    ),
    "SNAPSHOT": (
        "_db_error_words x2",
        "_moment_from_text x2",
        "_moment_text x1",
        "_require_uid x1",
        "_snapshot_row x1",
        "_write_refusal x1",
        "append_instrument_snapshot x2",
        "check_document x3",
        "count_instrument_snapshots x1",
        "count_instrument_snapshots_at x2",
        "read_instrument_snapshot_rows x2",
    ),
}

# Начертания связок (знак плюс операнды, со свёрткой `xN`) — эталон заголовка.
# Переворот `and` ↔ `or` не меняет ни числа связок, ни их распределения по функциям:
# он меняет только **текст**. Поэтому тексты заперты отдельно (приём `IF`/`ARGS`/
# `RECORDS`: ветвь и её условие называются текстом целиком), а поведение — пробами.
LINK_TEXTS_111: Final[dict[str, tuple[str, ...]]] = {
    "CARD": (
        "and (delivered is None | stored_confirmation is not None) x1",
        "and (isinstance(value, Decimal) | not value.is_finite()) x1",
        "and (isinstance(value, str) | len(value) > NAME_MAX_CHARS) x1",
        "and (self.verdict != INSTRUMENT_KEPT | self.reason) x1",
        "and (self.verdict == INSTRUMENT_KEPT | self.reason not in INSTRUMENT_KEPT_REASONS) x1",
        "and (stored_confirmation is not None | delivered is not None | stored_confirmation > delivered) x1",
        "or (constraint | 'не названа') x1",
        "or (getattr(diag, 'constraint_name', '') | '') x1",
        "or (getattr(orig, 'sqlstate', '') | getattr(diag, 'sqlstate', '') | '') x1",
        "or (not isinstance(uid, str) | not uid.strip()) x1",
        "or (session.scalar(select(func.count()).select_from(InstrumentRecord)) | 0) x1",
        "or (session.scalar(select(func.count()).select_from(InstrumentRecord).where(InstrumentRecord.uid.in_(wanted))) | 0) x1",
        "or (value.tzinfo is None | value.utcoffset() is None) x1",
    ),
    "SNAPSHOT": (
        "and (value is not None | isinstance(value, bool) or not isinstance(value, int)) x1",
        "or (captured.tzinfo is None | captured.utcoffset() is None) x1",
        "or (captured_at.tzinfo is None | captured_at.utcoffset() is None) x1",
        "or (constraint | 'не названа') x1",
        "or (getattr(diag, 'constraint_name', '') | '') x1",
        "or (getattr(orig, 'sqlstate', '') | getattr(diag, 'sqlstate', '') | '') x1",
        "or (isinstance(value, bool) | not isinstance(value, int)) x1",
        "or (moment.tzinfo is None | moment.utcoffset() is None) x1",
        "or (not isinstance(body, Mapping) | set(body.keys()) != set(CARD_FIELDS)) x1",
        "or (not isinstance(uid, str) | not uid.strip()) x1",
        "or (not isinstance(value, str) | not value) x1",
        "or (parsed.tzinfo is None | parsed.utcoffset() is None) x1",
        "or (returned[0][1] != uid | returned[0][2] != captured_at | returned[0][3] != payload) x1",
        "or (session.scalar(select(func.count()).select_from(InstrumentSnapshotRecord)) | 0) x1",
        "or (session.scalar(select(func.count()).select_from(InstrumentSnapshotRecord).where(*condition)) | 0) x1",
        "or (session.scalar(select(func.count()).select_from(InstrumentSnapshotRecord).where(InstrumentSnapshotRecord.uid == wanted, InstrumentSnapshotRecord.captured_at == captured_at)) | 0) x1",
        "or (stored.uid != uid | stored.captured_at != captured_at | dict(_as_mapping(stored.payload)) != payload) x1",
        "or (value.tzinfo is None | value.utcoffset() is None) x1",
    ),
}


# Проба по находке матрицы связок обязана быть названа и исполняться: закрытые пары
# «файл проверок ↔ имя пробы». Семь рядов матрицы оставались зелёными в юнит-половине —
# переворот связки не менял наблюдаемого поведения на поданном входе (наивный момент
# отвергали обе формы связки, а имя охраны прикрывал запасный поиск по тексту). Восьмая
# проба запирает **названную эквивалентность**: у `datetime.fromisoformat` `utcoffset()`
# не отвечает `None`, когда `tzinfo` задан, поэтому второй член связки в `_moment_from_text`
# недостижим (ряд `LSNAPSHOT006`, приём `ADR-102` — эквивалентность держится посылкой).
LINK_PROBE_SITES_111: Final[tuple[tuple[str, str], ...]] = (
    (UNIT_FILES[0], "test_пояс_без_смещения_в_моментной_колонке_называется_наивным"),
    (UNIT_FILES[0], "test_незнакомое_имя_охраны_из_диагноза_печатают_в_отказе"),
    (UNIT_FILES[1], "test_час_снимка_с_поясом_без_смещения_не_кодируют"),
    (UNIT_FILES[1], "test_границы_окна_с_поясом_без_смещения_отвергают"),
    (UNIT_FILES[1], "test_ряд_с_поясом_без_смещения_в_колонке_часа_отвергают"),
    (UNIT_FILES[1], "test_подсчёт_снимков_часа_с_поясом_без_смещения_отвергают"),
    (UNIT_FILES[1], "test_незнакомое_имя_охраны_из_диагноза_печатают_в_отказе"),
    (UNIT_FILES[1], "test_почасовой_текст_не_порождает_пояс_без_смещения"),
)
MIN_LINK_PROBE_SITES_111: Final = 8

# Состав ряда матрицы подмен связок: один `BoolOp` — один ряд, переворот `and` ↔ `or`.
# Число закрывает и перечень проб, и перечни гейта; клетка таблицы границ `ADR-111` обязана
# назвать то же число (водитель съёмки — вне дерева, `ADR-089`).
LINK_MATRIX_ROWS_111: Final = 31

# Отметки оформления `ADR-111`: срез обязан называть основание очереди, оба идентификатора
# названных границ и то, что матрица подмен **текста** файлов проверок не снималась.
ADR_111_MARKERS: Final[tuple[str, ...]] = (
    "второй независимый счётчик связок",
    "`ADR-107` п. 14.3",
    "LSNAPSHOT006",
    "матрица подмен **текста**",
    "`_OffsetlessZone`",
)
MIN_ADR_111_MARKERS: Final = 5

# Клетки таблицы границ `ADR-111` и их держатели в коде (приём `DOC_CELLS_107`): клетка
# обязана называть то же число, что держит код, а состав таблицы закрыт перечнем.
DOC_CELLS_111: Final[dict[str, str]] = {
    "связок в носителе ряда": "LINK_COUNTS_111[`CARD`]",
    "связок в носителе истории": "LINK_COUNTS_111[`SNAPSHOT`]",
    "функций со связками": "len(LINK_FUNCTIONS_111[носитель]) в сумме по носителям",
    "проб по находкам матрицы связок": "MIN_LINK_PROBE_SITES_111",
    "рядов матрицы подмен связок": "LINK_MATRIX_ROWS_111",
    "оффлайн-проб": "MIN_CARD_TESTS + MIN_SNAPSHOT_TESTS",
    "проверок гейта": "фактическое число `def test_` в файле гейта",
    "отметок оформления": "MIN_ADR_111_MARKERS",
}
MIN_DOC_TABLE_ROWS_111: Final = 8


# ─── закрытые перечни запретов подмены источника (`ADR-112`) ────────────────────────────
#
# Матрица подмен **текста** вскрыла молчание: восемь запретов живали литералами внутри тела
# проверки, и снятие любого из них оставляло оффлайн зелёным — у списка не было второго
# держателя (ряды `W005`…`W012`). Перечни живут закрытыми константами гейта, а тело проверки
# обязано их читать: снятие элемента красит граница числа, выпадение перечня из тела — состав
# имён, снятие высказывания — число высказываний (приём закрытых реестров `ADR-105`, `ADR-110`).
NETWORK_IMPORT_BANS_107: Final[tuple[str, ...]] = (
    "broker_gateway",
    "httpx",
    "requests",
    "socket",
    "grpc",
)
SOURCE_STUB_BANS_107: Final[tuple[str, ...]] = (
    "def stub",
    "fake_source",
    "заглушк",
)
MIN_NETWORK_IMPORT_BANS_107: Final = 5
MIN_SOURCE_STUB_BANS_107: Final = 3
MIN_STUB_CHECK_ASSERTS_107: Final = 2
MIN_REVISION_COLUMN_COMMENTS: Final = 25

# Названные эквивалентности двух рядов матрицы (`X025`, `X026`, `ADR-112`): рекурсия
# помощника `carrier_code._элементы` (значение снова обёрнуто в вызов с именем из четырёх)
# на домене этих двух носителей не достижима — посылка заперта счётцем, а не прозой
# (приём `ADR-102` п. 3: «посылки названных эквивалентностей каталогом»). Четыре имени
# помощника читаются этим же множеством, второго перечня в гейте нет.
_VALUE_WRAPPER_NAMES: Final[frozenset[str]] = frozenset({"tuple", "frozenset", "set", "list"})
MAX_NESTED_VALUE_WRAPPERS_112: Final = 0

# Границы, переведённые с «не меньше» на «ровно на замере» (`ADR-112`). Находка матрицы
# подмен **текста** файлов проверок: при `>=` снятие элемента из закрытого перечня, строки
# таблицы границ или живой пробы оставляло оффлайн зелёным (ряды `F006`, `F010`, `F014`,
# `F016`, `F024`, `W002`). Реестр имён держит сам приём: проверка перечитывает дерево гейта
# и требует, чтобы у каждой названной границы сравнение было `==`, а имя оставалось целой
# константой файла.
EQUALITY_FLOORS_112: Final[tuple[str, ...]] = (
    "MIN_LIVE_TESTS",
    "MIN_GATE_CHECKS",
    "MIN_SELF_HELPER_ASSERTS",
    "MIN_DOC_TABLE_ROWS_107",
    "MIN_DOC_TABLE_ROWS_111",
    "MIN_REVISION_COLUMN_COMMENTS",
    "MIN_NETWORK_IMPORT_BANS_107",
    "MIN_SOURCE_STUB_BANS_107",
    "MIN_STUB_CHECK_ASSERTS_107",
    "MIN_ADR_112_MARKERS",
    "MIN_DOC_TABLE_ROWS_112",
    "MAX_NESTED_VALUE_WRAPPERS_112",
)
MIN_EQUALITY_FLOORS_112: Final = 12

# Оформление `ADR-112`: срез обязан называть закрытые реестры, пять рядов-находок пола,
# ряд подмены источника, все четыре новые проверки и приём «пол стоит ровно на замере».
ADR_112: Final = (
    ROOT
    / "docs"
    / "adr"
    / ("ADR-112-instrument-check-text-substitution-matrix-and-equality-floor-gate.md")
)
ADR_112_MARKERS: Final[tuple[str, ...]] = (
    "NETWORK_IMPORT_BANS_107",
    "SOURCE_STUB_BANS_107",
    "MIN_NETWORK_IMPORT_BANS_107",
    "MIN_SOURCE_STUB_BANS_107",
    "MIN_STUB_CHECK_ASSERTS_107",
    "MIN_REVISION_COLUMN_COMMENTS",
    "EQUALITY_FLOORS_112",
    "MIN_EQUALITY_FLOORS_112",
    "MIN_DOC_TABLE_ROWS_112",
    "MIN_ADR_112_MARKERS",
    "DOC_CELLS_112",
    "MIN_GATE_CHECKS",
    "MIN_LIVE_TESTS",
    "MIN_SELF_HELPER_ASSERTS",
    "MIN_DOC_TABLE_ROWS_107",
    "MIN_DOC_TABLE_ROWS_111",
    "F006",
    "F010",
    "F014",
    "F016",
    "F024",
    "W002",
    "W005",
    "W012",
    "test_запреты_подмены_источника_держатся_закрытыми_реестрами",
    "test_границы_замеров_держатся_равенством_и_перечислены",
    "test_оформление_112_называет_слова_среза",
    "test_таблица_границ_оформления_112_сверяется_с_константами_носителя",
    "test_значения_носителей_не_обёрнуты_во_второй_вызов_с_именем_из_четырёх",
    "MAX_NESTED_VALUE_WRAPPERS_112",
)
MIN_ADR_112_MARKERS: Final = 30

# Клетки таблицы границ `ADR-112` и их держатели в коде (приём `DOC_CELLS_107` и
# `DOC_CELLS_111`). Числа самой съёмки матрицы в таблицу **не** вынесены: их держит
# прогоновый водитель вне дерева (`ADR-089`), они названы отдельным разделом оформления —
# иначе клетка выглядела бы сверяемой, хотя сверить её нечем.
DOC_CELLS_112: Final[dict[str, str]] = {
    "сетевых запретов импорта": "len(NETWORK_IMPORT_BANS_107)",
    "текстовых запретов подмены": "len(SOURCE_STUB_BANS_107)",
    "высказываний в проверке подмены источника": "MIN_STUB_CHECK_ASSERTS_107",
    "подписей колонок ревизии": "MIN_REVISION_COLUMN_COMMENTS",
    "границ, переведённых на равенство": "len(EQUALITY_FLOORS_112)",
    "вложенных обёрток значений у носителей": "MAX_NESTED_VALUE_WRAPPERS_112",
    "отметок оформления": "MIN_ADR_112_MARKERS",
    "проверок гейта": "фактическое число `def test_` в файле гейта",
}
MIN_DOC_TABLE_ROWS_112: Final = 8


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _module_code(модуль: ModuleType) -> tuple[str, ast.Module, str]:
    """(источник, дерево, код без документации) — запрет читается исполнителем (`ADR-099`).

    Путь модуля берётся `inspect.getsourcefile`: у загруженного модуля `__file__` объявлен как
    `str | None`, и подавления проверок в проекте нет (база 19).
    """
    путь = inspect.getsourcefile(модуль) or ""
    источник = _text(Path(путь))
    дерево = ast.parse(источник)
    return источник, дерево, carrier_code.code_without_docstrings(источник, дерево)


def _test_names(path: Path) -> list[str]:
    дерево = ast.parse(_text(path))
    return [
        узел.name
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef) and узел.name.startswith("test_")
    ]


def _gate_checks() -> list[str]:
    """Имена проверок самого гейта (тот же счёт, что у `MIN_GATE_CHECKS`)."""
    return _test_names(Path(__file__))


def _int_floors(дерево: ast.Module) -> set[str]:
    """Имена целочисленных аннотированных констант верхнего уровня файла."""
    имена: set[str] = set()
    for узел in дерево.body:
        if (
            isinstance(узел, ast.AnnAssign)
            and isinstance(узел.target, ast.Name)
            and isinstance(узел.value, ast.Constant)
            and isinstance(узел.value.value, int)
            and not isinstance(узел.value.value, bool)
        ):
            имена.add(узел.target.id)
    return имена


def _equality_compared(дерево: ast.Module) -> set[str]:
    """Имена, которые файл сверяет **равенством** (`==`), а не «не меньше»."""
    имена: set[str] = set()
    for узел in ast.walk(дерево):
        if isinstance(узел, ast.Compare) and len(узел.ops) == 1 and isinstance(узел.ops[0], ast.Eq):
            for компаратор in узел.comparators:
                if isinstance(компаратор, ast.Name):
                    имена.add(компаратор.id)
    return имена


def _doc_table_rows() -> dict[str, tuple[int, ...]]:
    """Строки таблицы границ п. 11: имя клетки → кортеж выделенных чисел клетки.

    Выделенным (``**28**``) считается ровно одно целое число: иначе клетка не отвечает на
    вопрос «какое число держит код» (`ADR-067` приём `FLOOR_FORMS_067`: число ищется
    структурно в строке таблицы границ, а вне таблицы не считается).
    """
    текст = _text(ADR_107)
    начало = текст.find("## 11. Границы среза")
    assert начало >= 0, "в оформлении нет раздела «11. Границы среза»"
    конец = текст.find("\n## ", начало + 5)
    участок = текст[начало : конец if конец > 0 else len(текст)]
    строки: dict[str, tuple[int, ...]] = {}
    for строка in участок.splitlines():
        if not строка.startswith("| "):
            continue
        клетки = [клетка.strip() for клетка in строка.strip().strip("|").split("|")]
        if len(клетки) < 3 or not клетки[0] or set(клетки[0]) <= {"-", " "}:
            continue
        if not re.search(r"\d", клетки[1]):  # шапка таблицы и разделитель — не строки границ
            continue
        строки[клетки[0]] = tuple(
            int(число) for число in re.findall(r"\*\*([0-9]{1,4})\*\*", клетки[1])
        )
    return строки


def _doc_table_rows_at(документ: Path, раздел: str) -> dict[str, tuple[int, ...]]:
    """Строки таблицы границ указанного раздела того же формата, что и п. 11 `ADR-107`.

    Второй документ (`ADR-111`) читается той же грамматикой, чтобы не плодить второй разбор
    (`ADR-064`…`ADR-082` держат один разбор зоны документов): выделенным считается ровно одно
    целое число в клетке.
    """
    текст = _text(документ)
    начало = текст.find(раздел)
    assert начало >= 0, f"в оформлении {документ.name} нет раздела «{раздел}»"
    конец = текст.find("\n## ", начало + 5)
    участок = текст[начало : конец if конец > 0 else len(текст)]
    строки: dict[str, tuple[int, ...]] = {}
    for строка in участок.splitlines():
        if not строка.startswith("| "):
            continue
        клетки = [клетка.strip() for клетка in строка.strip().strip("|").split("|")]
        if len(клетки) < 3 or not клетки[0] or set(клетки[0]) <= {"-", " "}:
            continue
        if not re.search(r"\d", клетки[1]):
            continue
        строки[клетки[0]] = tuple(
            int(число) for число in re.findall(r"\*\*([0-9]{1,4})\*\*", клетки[1])
        )
    return строки


def _связки_с_функциями(модуль: ModuleType) -> tuple[tuple[str, str], ...]:
    """Второй независимый счётчик связок: обход с контекстом функции, без `ast.walk`.

    Отличие от помощника `carrier_code.знаки_связок`: элемент — пара «имя функции ↔
    начертание связки», обход идёт `ast.iter_child_nodes` с рекурсией в сами связки, а знак
    и операнды собираются здесь же. Свёртка (`знак xN`) общая — это формат записи, а не
    способ найти связку (`ADR-111`).
    """
    _, дерево, _ = _module_code(модуль)
    связи: list[tuple[str, str]] = []

    def обход(узел: ast.AST, функция: str) -> None:
        for дитя in ast.iter_child_nodes(узел):
            if isinstance(дитя, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                обход(дитя, дитя.name)
            elif isinstance(дитя, ast.BoolOp):
                знак = "and" if isinstance(дитя.op, ast.And) else "or"
                части = " | ".join(ast.unparse(значение) for значение in дитя.values)
                связи.append((функция, f"{знак} ({части})"))
                обход(дитя, функция)
            else:
                обход(дитя, функция)

    обход(дерево, "<модуль>")
    return tuple(связи)


# ─── носители: поверхность, которой у них быть не может ────────────────────────────────


def test_у_носителей_нет_своего_источника_времени_и_своих_секретов() -> None:
    """Ни часа «сейчас», ни хэшей, ни материала секретов: момент приносит источник.

    Момент снимка и час подтверждения карточки — значения источника (`REQ-instrument-catalog-02`,
    `REQ-instrument-catalog-03`). Собственный источник времени сделал бы строку зависимой от
    часов процесса, а бэктест перестал бы воспроизводиться (`ADR-057` п. 5 — «у слоёв нет
    источника времени»). Цепочки хэшей у истории нет намеренно: `§4.3` её не объявляет, а
    защиту от правки держат права базы, а не самовычисление (`ADR-095` п. 6).
    """
    for модуль in (card_carrier, snapshot_carrier):
        _, _, код = _module_code(модуль)
        for запрет in (
            "datetime.now(",
            "date.today(",
            "time.time(",
            "utcnow(",
            "hash_prev",
            "hashlib",
            "password_hash",
            "token_hash",
            "code_hash",
            "secret_enc",
            "dedup_key",
        ):
            assert запрет not in код, f"{модуль.__name__}: в коде носителя стоит `{запрет}`"


def test_носитель_истории_не_правит_и_не_стирает_а_носитель_ряда_не_стирает() -> None:
    """`UPDATE`/`DELETE` у истории нет даже текстом оператора; у ряда есть замена, но нет стирания.

    Append-only держится правами базы (`roles.sql` п. 4.4), и слой не смеет иметь второй способ:
    иначе «правка запрещена» зависело бы от вежливости вызывающего (`ADR-105` п. 8, `ADR-095`
    п. 6). У ряда каталога `UPDATE` законен — порядок «обновлять раз в 6 ч» (`ADR-107` п. 5),
    поэтому проверяется ровно отсутствие стирания.
    """
    _, _, история = _module_code(snapshot_carrier)
    for запрет in ("update(", "delete(", "truncate", "delete from", "update instrument"):
        assert запрет not in история.lower(), f"носитель истории содержит глагол `{запрет}`"
    _, _, каталог = _module_code(card_carrier)
    assert "delete from" not in каталог.lower(), (
        "носитель ряда каталога содержит стирание: снятие инструмента — `deleted_at` из `§4.3`, "
        "а не удаление строки (`ADR-107` п. 6)"
    )
    assert "delete(" not in каталог.lower(), "в носителе ряда появилось стирание строки"
    assert (
        "on_conflict" in каталог.lower()
    ), "у носителя ряда пропал единственный оператор повторной доставки (`ADR-107` п. 5)"
    assert (
        "do_update" in каталог.lower()
    ), "правило «не трогали» перестало держаться предикатом (`ADR-098` п. 5)"


def test_слова_носителей_не_пересекаются_со_слоем_каталога_и_друг_с_другом() -> None:
    """Одно слово — одно утверждение: отказ слоя и отказ носителя различимы по имени.

    Слой `packages/instrument_catalog` (`ADR-100`) отвечает за допуск и карточку, носители — за
    ряд и строку истории. Склейка словарей означала бы, что читатель не различит «данные
    кривые» слоя и «база отказала» носителя (`ADR-101` п. 6 — тот же приём пересечения).
    """
    слова_носителей = {
        *card_carrier.INSTRUMENT_ALL_REFUSALS,
        *snapshot_carrier.SNAPSHOT_ALL_REFUSALS,
    }
    assert len(слова_носителей) == (
        len(card_carrier.INSTRUMENT_ALL_REFUSALS) + len(snapshot_carrier.SNAPSHOT_ALL_REFUSALS)
    ), "слова двух носителей пересеклись: отказ нельзя опознать по имени"

    слова_слоя: set[str] = set()
    for имя in card_layer.__all__:
        значение = getattr(card_layer, имя)
        if isinstance(значение, str) and (
            имя.startswith(("CARD_", "CATALOG_")) or значение.startswith(("CARD_", "CATALOG_"))
        ):
            слова_слоя.add(значение)
    совпавшие = sorted(слова_носителей & слова_слоя)
    assert not совпавшие, f"слово слоя и носителя неразличимы: {совпавшие}"


def _table(
    запись: type[InstrumentRecord] | type[InstrumentSnapshotRecord],
) -> Table:
    """`__table__` на классе mypy видит как `FromClause`: cast фиксирует, что это `Table`.

    Тот же приём, что `ADR-095` (`tests/contract/test_strategy_events_tape_contract.py`):
    подавлений проверок в проекте нет (база 19).
    """
    return cast("Table", запись.__table__)


def test_ключ_карточки_один_у_слоя_и_у_носителя() -> None:
    """`CARD_FIELDS` слоя — единственный перечень полей карточки: второго списка нет.

    `REQ-instrument-catalog-03` требует, чтобы снимок хранил карточку целиком, а `ADR-100` п. 6
    требует ответа на тот же `uid`, о котором спрашивают. Копия перечня в носителе разошлась бы
    со слоем при первой правке ТЗ, и конверт начал бы молча терять поле.
    """
    assert card_carrier.CARD_FIELDS == card_layer.CARD_FIELDS
    assert snapshot_carrier.CARD_FIELDS == card_layer.CARD_FIELDS
    assert len(card_layer.CARD_FIELDS) == 21
    assert (
        card_carrier.STATUS_TOKENS == status_layer.STATUS_TOKENS
    ), "домен статусов рядом с носителем имеет второй перечень (`ADR-100`)"


# ─── схема, права и append-only ───────────────────────────────────────────────────────


def test_история_пятое_имя_append_only_а_ряд_каталога_вне_реестра() -> None:
    """Реестр перечисляет снимок и не перечисляет карточку: различие названо, а не молчит.

    Строка снимка — доказательство («какой была карточка в этот час»), ряд каталога — рабочее
    состояние, которое источник обновляет (`REQ-instrument-catalog-02`). Если бы в реестр
    попала `instruments`, порядок «обновить раз в 6 ч» отказал бы `42501` (`ADR-107` п. 6).
    """
    assert INSTRUMENT_SNAPSHOTS_RELATION_NAME in APPEND_ONLY_TABLES
    assert INSTRUMENTS_RELATION_NAME not in APPEND_ONLY_TABLES


def test_права_роли_приложения_названы_по_объекту_и_совпадают_со_смыслом() -> None:
    """Выдача четырёх глаголов ряду и пяти отзывов снимку — в файле прав, а не в домысле.

    Раздача по умолчанию (`roles.sql` п. 5) не называет отношение словом, поэтому объект
    обязан быть назван явным перечнем: находки `credentials`, `candles`, `history_jobs` и
    `risk_limits` закрыты одинаково (`ADR-051` п. 5, `ADR-098` п. 3.2, `ADR-099` п. 3.3,
    `ADR-105` п. 8).
    """
    права = _text(ROLES)
    assert (
        "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE instruments TO tbot_app;" in права
    ), "ряду каталога не выдан полный DML явным перечнем: повторная доставка карточки отказала бы 42501"
    assert (
        "GRANT SELECT, INSERT ON TABLE instrument_snapshots TO tbot_app;" in права
    ), "истории карточки не выданы чтение и дописывание: носитель не смог бы опубликовать снимок"
    assert (
        "REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER "
        "ON TABLE instrument_snapshots FROM tbot_app;" in права
    ), "у истории карточки не отозвана правка: append-only держался бы вежливостью слоя"
    assert (
        "ALTER TABLE instrument_snapshots OWNER TO CURRENT_USER;" in права
    ), "история карточки не возвращена владельцу схемы: отзыв прав после оптовой выдачи не сработал бы"


def test_в_схеме_нет_расписаний_и_торговых_статусов() -> None:
    """Два отношения `§4.3` этим срезом не заводятся: отношение без писателя — второй носитель.

    `trading_schedules` и `instrument_trading_status` из той же строки ТЗ требуют клиента
    брокера (`ADR-054` — его нет) и слой расписаний `ADR-100` без носителя значения. Завести
    таблицу «под будущее» означало бы завести не сверяемый ничем способ записи (`ADR-107` п. 10).
    """
    for отсутствие in ("trading_schedules", "instrument_trading_status"):
        assert отсутствие not in Base.metadata.tables, f"{отсутствие} заведено раньше своего срез"
        ддл = _text(MIGRATIONS / "0015_instrument_rows_and_snapshot_history.py")
        assert (
            f'op.create_table(\n        "{отсутствие}"' not in ддл
        ), f"ревизия `0015` создаёт отношение `{отсутствие}` раньше его срез"


def test_денежные_колонки_не_вещественные_а_каждая_колонка_подписана() -> None:
    """`REQ-storage-02`: деньги — не `float`; каждая колонка и отношение обязаны быть подписаны.

    Подпись колонки — то, что читает человек без модели: `lot` и `min_price_increment` держат
    пустоту осознанно (`REQ-instrument-catalog-01` требует отказа заявке, а не строке), и без
    комментария пустое значение выглядело бы забытой колонкой (`ADR-098` п. 3, `ADR-105` п. 3).
    """
    for запись in (InstrumentRecord, InstrumentSnapshotRecord):
        таблица = _table(запись)
        for колонка in таблица.columns:
            assert not isinstance(
                колонка.type, Float
            ), f"{таблица.name}.{колонка.name}: вещественный тип для денежного значения"
            assert колонка.comment, f"{таблица.name}.{колонка.name}: колонка без комментария"
        assert таблица.comment, f"{таблица.name}: отношение без комментария"
    assert {i.name for i in _table(InstrumentRecord).indexes} == {"ix_instruments_updated_at"}
    assert {i.name for i in _table(InstrumentSnapshotRecord).indexes} == {
        "ix_instrument_snapshots_uid_captured_at"
    }


# ─── ревизия и копия ─────────────────────────────────────────────────────────────────


def test_ревизия_только_добавляющая_с_родителем_0014_и_подписями() -> None:
    """Операции `upgrade()` — только создающие, родство — `0015 → 0014` (`ADR-040`, `ADR-022`).

    Откат по digest требует, чтобы набор файлов ревизий пина отката лежал внутри набора
    нынешнего пина: сужающая операция в `upgrade()` сделала бы откат невозможным (`ADR-040`
    поправка 4). Подписанные колонки — половина «копия обязана объяснить, что восстановлено».
    """
    файл = MIGRATIONS / "0015_instrument_rows_and_snapshot_history.py"
    текст = _text(файл)
    assert 'revision = "0015"' in текст
    assert 'down_revision = "0014"' in текст
    дерево = ast.parse(текст)
    функция = next(
        узел for узел in дерево.body if isinstance(узел, ast.FunctionDef) and узел.name == "upgrade"
    )
    глаголы = {
        узел.func.attr
        for узел in ast.walk(функция)
        if isinstance(узел, ast.Call)
        and isinstance(узел.func, ast.Attribute)
        and isinstance(узел.func.value, ast.Name)
        and узел.func.value.id == "op"
    }
    assert глаголы <= {
        "create_table",
        "create_index",
        "f",
    }, f"в `upgrade()` появились операции вне добавляющих: {sorted(глаголы)}"
    assert {
        "create_table",
        "create_index",
    } <= глаголы, f"`upgrade()` перестал создавать отношения среза: {sorted(глаголы)}"
    assert '"instruments"' in текст
    assert '"instrument_snapshots"' in текст
    assert текст.count("comment=") == MIN_REVISION_COLUMN_COMMENTS, (
        f"ревизия подписала {текст.count('comment=')} колонок при замере "
        f"{MIN_REVISION_COLUMN_COMMENTS}: граница стоит ровно на замере (`ADR-112`)"
    )


def test_копия_доказывает_форму_обоих_отношений_и_не_читает_секреты() -> None:
    """Пять контрольных значений: три жёсткие формы и два счётчика, без материала секретов.

    Права на отзыв правки в дамп копии не попадают, поэтому форма отношения — то, что копия
    обязана доказать (`ADR-025` п. 6, `ADR-078`). В отпечатки не берутся `password_hash`,
    `token_hash`, `code_hash`, `secret_enc`, `dedup_key` — дыра закрыта пробой `ADR-051` п. 9.
    """
    реестр = tomllib.loads(_text(CONTROL_REGISTRY))
    прочитанные = {строка["name"]: строка["tier"] for строка in реестр["query"]}
    for имя, уровень in CONTROL_VALUES.items():
        assert имя in прочитанные, f"контрольное значение `{имя}` исчезло из реестра копии"
        assert (
            прочитанные[имя] == уровень
        ), f"`{имя}` сменил ярус: {прочитанные[имя]} вместо {уровень}"
    for строка in реестр["query"]:
        if строка["name"] in CONTROL_VALUES:
            for секрет in ("password_hash", "token_hash", "code_hash", "secret_enc", "dedup_key"):
                assert (
                    секрет not in строка["sql"]
                ), f"`{строка['name']}` читает материал секретов ({секрет})"
            assert (
                "instruments" in строка["sql"] or "instrument_snapshots" in строка["sql"]
            ), f"`{строка['name']}` не называет ни одно из двух отношений среза"


# ─── живая половина и оффлайн-половина ───────────────────────────────────────────────


def test_живой_файл_исполняется_шагом_ci_и_называет_свои_слова() -> None:
    """Шаг `миграции` исполняет живой файл; слова половины чтения названы в самом файле.

    Контракт `test_каждая_живая_проверка_базы_имеет_свой_шаг_в_ci` держит наличие шага, а здесь
    проверяется его подпись и порядок: шаг стоит до живой половины риск-гейта, потому что
    карточки каталога не влияют на разрешения и журнал (`ADR-107` п. 12).
    """
    улей = _text(WORKFLOW)
    assert LIVE_STEP_NAME in улей, f"шаг CI не назван точно: {LIVE_STEP_NAME}"
    assert (
        f"pytest {LIVE_FILE} -q -rs" in улей
    ), f"шаг не исполняет {LIVE_FILE} с `-rs`: отказ живой пробы не был бы виден в отчёте"
    assert улей.index(LIVE_STEP_NAME) < улей.index(PREDECESSOR_STEP), (
        "шаг каталога переехал после риск-гейта: порядок «карточки не влияют на разрешения» "
        "перестал соблюдаться"
    )
    живой = _text(ROOT / LIVE_FILE)
    for отметка in (
        "INSTRUMENT_KEPT_EQUAL_BODY",
        "INSTRUMENT_KEPT_CONFIRMATION_ERASE",
        "INSTRUMENT_KEPT_STALE_CONFIRMATION",
        "SNAPSHOT_ENVELOPE_KIND_UNKNOWN",
        "SNAPSHOT_ROW_DIVERGED",
        "42501",
        "23514",
    ):
        assert отметка in живой, f"живая половина перестала называть `{отметка}`"
    # Знаки подавлений собираются из частей: литерал этой же строки в файле проверок
    # сам попал бы в счётчик `scripts/count_suppressions.py` и поднял бы базу с 19 до 20.
    знаки = ("#" + " type:" + " ignore", "#" + " noqa", "#" + " pragma:" + " no cover")
    for знак in знаки:
        assert (
            знак not in живой
        ), f"живой файл добавляет подавление `{знак.strip()}` (база 19, job `quality / suppress-growth`)"


def test_в_репозитории_нет_фантомных_имён_файлов_проверок_среза() -> None:
    """Комментарий шага и документы называют ровно те файлы, которые есть на диске.

    Найденная дыра `ADR-106`: шаг читал `rev-before.txt`, которых никто не создаёт, и guard
    печатал строку безусловно. Тот же класс ошибки в комментариях: ссылка на несуществующий
    файл проверок создаёт видимость половины, которой нет (`ADR-064` — путь обязан лежать на
    диске или быть объявленным отсутствующим).
    """
    тексты = [_text(WORKFLOW)]
    if ADR_107.exists():
        тексты.append(_text(ADR_107))
    for текст in тексты:
        assert "test_instrument_card_store.py" not in текст, (
            "назван файл проверок, которого нет: оффлайн-половина носителя ряда — "
            "tests/unit/test_instrument_store.py"
        )
    for относительный in (LIVE_FILE, *UNIT_FILES):
        assert (ROOT / относительный).exists(), f"нет файла проверок среза: {относительный}"


def test_оффлайн_и_живая_половины_не_усыхают() -> None:
    """Числа проб замера: снятая проба красит гейт, а не остаётся незамеченной."""
    assert (
        len(_test_names(ROOT / UNIT_FILES[0])) >= MIN_CARD_TESTS
    ), f"оффлайн-набор носителя ряда усых ниже замера {MIN_CARD_TESTS}"
    assert (
        len(_test_names(ROOT / UNIT_FILES[1])) >= MIN_SNAPSHOT_TESTS
    ), f"оффлайн-набор носителя истории усых ниже замера {MIN_SNAPSHOT_TESTS}"
    live = len(_test_names(ROOT / LIVE_FILE))
    assert live == MIN_LIVE_TESTS, (
        f"живая половина насчитывает {live} при замере {MIN_LIVE_TESTS}: пол стоит ровно на "
        f"замере (`ADR-112`), поэтому снятая или лишняя живая проба обязана красить CI"
    )


# ─── закрытые реестры двух носителей: слова, перечни, места отказа, знаки ветвей ─────────
#
# Основание — матрица подмен исходного кода носителей (`ADR-107` п. 13, приём `ADR-105`
# раздел 15). Поведенческая проба краснеет не на каждой снятой ветви: снятый отказ может не
# менять вердикт (следующее условие называет то же слово), снятый элемент перечня — не менять
# исход, ослабленная связка — пропускать ряд, подменённое слово — оставаться в тексте
# причины. Поэтому гейт держит **закрытые составы**: имена слов, элементы перечней и
# отображений, пары «функция → имя слова», знаки охраняющих ветвей и связок, условия
# `__post_init__`, вызовы вспомогательных охран с текстами озвученных условий, коды состояний
# базы и публичные имена. Состав читается с дерева носителя помощниками `carrier_code` (одна
# реализация на гейт и оффлайн-набор), литерал гейта обязан ему совпадать: снятый отказ,
# снятый элемент перечня, подменённое слово и ослабленная связка красят CI, а не молчат.
# Границы `REGISTRY_MIN_107` стоят ровно на замере и держат ход «состав и литерал поправили
# вместе».

CARD_HELPERS_107: Final = (
    "_require_uid",
    "_require_status_known",
    "_require_length",
    "_require_moment",
    "check_card",
)
SNAPSHOT_HELPERS_107: Final = (
    "_require_uid",
    "_require_moment",
    "_require_decimal_fields",
    "_require_integer_fields",
    "_require_flag_fields",
    "_require_document",
    "check_document",
    "_moment_from_text",
    "_moment_text",
    "snapshot_document",
    "_as_mapping",
)

CARD_MODEL_NAMES_107: Final[tuple[str, ...]] = ("InstrumentRecord",)
SNAPSHOT_MODEL_NAMES_107: Final[tuple[str, ...]] = ("InstrumentSnapshotRecord",)
QUERY_METHODS_107: Final[tuple[str, ...]] = (
    "where",
    "order_by",
    "limit",
    "desc",
    "on_conflict_do_update",
    "values",
)

# --- CARD: закрытые составы носителя ряда
CARD_WORDS_107: Final[tuple[str, ...]] = (
    "INSTRUMENT_UID_BLANK",
    "INSTRUMENT_UID_TOO_LONG",
    "INSTRUMENT_TEXT_BLANK",
    "INSTRUMENT_TEXT_TOO_LONG",
    "INSTRUMENT_STATUS_UNKNOWN",
    "INSTRUMENT_MOMENT_NOT_AWARE",
    "INSTRUMENT_VALUE_TYPE_UNKNOWN",
    "INSTRUMENT_KEY_MISMATCH",
    "INSTRUMENT_CARD_REFUSAL",
    "INSTRUMENT_REPORT_SHAPE",
    "INSTRUMENT_WRITE_COUNT_DIVERGED",
    "INSTRUMENT_READ_COUNT_DIVERGED",
    "INSTRUMENT_CONSTRAINT_UNRECOGNIZED",
    "INSTRUMENT_WRITE_FAILED",
    "INSTRUMENT_ARG_UID_BLANK",
    "INSTRUMENT_ARG_UIDS_EMPTY",
    "INSTRUMENT_INSERTED",
    "INSTRUMENT_REPLACED",
    "INSTRUMENT_KEPT",
    "INSTRUMENT_KEPT_EQUAL_BODY",
    "INSTRUMENT_KEPT_STALE_CONFIRMATION",
    "INSTRUMENT_KEPT_CONFIRMATION_ERASE",
)

CARD_SEQUENCES_107: Final[tuple[str, ...]] = (
    "INSTRUMENT_KEY_COLUMNS::uid",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_UID_BLANK",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_UID_TOO_LONG",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_TEXT_BLANK",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_TEXT_TOO_LONG",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_STATUS_UNKNOWN",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_MOMENT_NOT_AWARE",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_VALUE_TYPE_UNKNOWN",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_KEY_MISMATCH",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_CARD_REFUSAL",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_WRITE_COUNT_DIVERGED",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_CONSTRAINT_UNRECOGNIZED",
    "INSTRUMENT_WRITE_REFUSALS::INSTRUMENT_WRITE_FAILED",
    "INSTRUMENT_READ_REFUSALS::INSTRUMENT_ARG_UID_BLANK",
    "INSTRUMENT_READ_REFUSALS::INSTRUMENT_STATUS_UNKNOWN",
    "INSTRUMENT_READ_REFUSALS::INSTRUMENT_MOMENT_NOT_AWARE",
    "INSTRUMENT_READ_REFUSALS::INSTRUMENT_VALUE_TYPE_UNKNOWN",
    "INSTRUMENT_READ_REFUSALS::INSTRUMENT_KEY_MISMATCH",
    "INSTRUMENT_READ_REFUSALS::INSTRUMENT_CARD_REFUSAL",
    "INSTRUMENT_READ_REFUSALS::INSTRUMENT_READ_COUNT_DIVERGED",
    "INSTRUMENT_SETUP_REFUSALS::INSTRUMENT_ARG_UIDS_EMPTY",
    "INSTRUMENT_SETUP_REFUSALS::INSTRUMENT_REPORT_SHAPE",
    "INSTRUMENT_WRITE_VERDICTS::INSTRUMENT_INSERTED",
    "INSTRUMENT_WRITE_VERDICTS::INSTRUMENT_REPLACED",
    "INSTRUMENT_WRITE_VERDICTS::INSTRUMENT_KEPT",
    "INSTRUMENT_KEPT_REASONS::INSTRUMENT_KEPT_EQUAL_BODY",
    "INSTRUMENT_KEPT_REASONS::INSTRUMENT_KEPT_STALE_CONFIRMATION",
    "INSTRUMENT_KEPT_REASONS::INSTRUMENT_KEPT_CONFIRMATION_ERASE",
    "INSTRUMENT_DB_REFUSALS::INSTRUMENT_CONSTRAINT_UNRECOGNIZED",
    "INSTRUMENT_DB_REFUSALS::INSTRUMENT_WRITE_FAILED",
)

CARD_DICTS_107: Final[tuple[str, ...]] = (
    "INSTRUMENT_CARD_TO_COLUMN::<вычисляемо>={field: column for column, field in CARD_TZ43_TO_FIELD.items()}",
    "INSTRUMENT_CARD_TO_COLUMN::'liquidation'='liquidation'",
    "INSTRUMENT_CONSTRAINT_WORDS::'pk_instruments'=INSTRUMENT_KEY_MISMATCH",
    "INSTRUMENT_CONSTRAINT_WORDS::'ck_instruments_uid_not_blank'=INSTRUMENT_UID_BLANK",
    "INSTRUMENT_CONSTRAINT_WORDS::'ck_instruments_lot_positive'=INSTRUMENT_VALUE_TYPE_UNKNOWN",
    "INSTRUMENT_CONSTRAINT_WORDS::'ck_instruments_min_price_increment_positive'=INSTRUMENT_VALUE_TYPE_UNKNOWN",
    "INSTRUMENT_CONSTRAINT_WORDS::<вычисляемо>={f'ck_instruments_{column}_not_blank': INSTRUMENT_TEXT_BLANK for column in INSTRUMENT_NOT_BLANK_COLUMNS if column not in INSTRUMENT_KEY_COLUMNS}",
)

CARD_RAISES_107: Final[tuple[str, ...]] = (
    "_require_uid=INSTRUMENT_UID_TOO_LONG",
    "_require_status_known=INSTRUMENT_STATUS_UNKNOWN",
    "_require_moment=INSTRUMENT_VALUE_TYPE_UNKNOWN",
    "_require_moment=INSTRUMENT_MOMENT_NOT_AWARE",
    "_require_length=INSTRUMENT_TEXT_TOO_LONG",
    "check_card=INSTRUMENT_VALUE_TYPE_UNKNOWN",
    "check_card=INSTRUMENT_VALUE_TYPE_UNKNOWN",
    "row_to_card=INSTRUMENT_CARD_REFUSAL",
    "write_instrument_card=INSTRUMENT_WRITE_COUNT_DIVERGED",
    "write_instrument_card=INSTRUMENT_WRITE_COUNT_DIVERGED",
    "write_instrument_card=INSTRUMENT_WRITE_COUNT_DIVERGED",
    "write_instrument_card=INSTRUMENT_WRITE_COUNT_DIVERGED",
    "read_instrument_card=INSTRUMENT_KEY_MISMATCH",
    "read_instrument_cards=INSTRUMENT_ARG_UIDS_EMPTY",
    "read_instrument_cards=INSTRUMENT_KEY_MISMATCH",
    "__post_init__=INSTRUMENT_REPORT_SHAPE",
    "__post_init__=INSTRUMENT_REPORT_SHAPE",
    "__post_init__=INSTRUMENT_REPORT_SHAPE",
    "__post_init__=INSTRUMENT_READ_COUNT_DIVERGED",
)

CARD_IF_107: Final[tuple[str, ...]] = (
    "_returned_body(returned[0]) == body_before x1",
    "any((card.uid not in wanted for card in report.cards)) x1",
    "card.uid != wanted x1",
    "constraint in INSTRUMENT_CONSTRAINT_WORDS x1",
    "delivered is None and stored_confirmation is not None x1",
    "isinstance(value, Decimal) and (not value.is_finite()) x1",
    "isinstance(value, float | bool) x1",
    "isinstance(value, str) and len(value) > NAME_MAX_CHARS x1",
    "len(self.cards) != self.counted x1",
    "len(uid) > NAME_MAX_CHARS x1",
    "not constraint x1",
    "not existed x1",
    "not isinstance(uid, str) or not uid.strip() x1",
    "not isinstance(value, datetime) x1",
    "not wanted x1",
    "orig is not None x1",
    "raise:InstrumentDataError x14",
    "raise:InstrumentSetupError x4",
    "raise:error x2",
    "record is None x1",
    "self.verdict != INSTRUMENT_KEPT and self.reason x1",
    "self.verdict == INSTRUMENT_KEPT and self.reason not in INSTRUMENT_KEPT_REASONS x1",
    "self.verdict not in INSTRUMENT_WRITE_VERDICTS x1",
    "sqlstate in (SQLSTATE_CHECK_VIOLATION, SQLSTATE_UNIQUE_VIOLATION) x1",
    "status is None x1",
    "status not in STATUS_TOKENS x1",
    "stored is not None x2",
    "stored_confirmation is not None and delivered is not None and (stored_confirmation > delivered) x1",
    "token in text x1",
    "touched != 1 x2",
    "touched == 0 x2",
    "value is None x1",
    "value.tzinfo is None or value.utcoffset() is None x1",
)

CARD_BOOL_107: Final[tuple[str, ...]] = (
    "and (delivered is None | stored_confirmation is not None) x1",
    "and (isinstance(value, Decimal) | not value.is_finite()) x1",
    "and (isinstance(value, str) | len(value) > NAME_MAX_CHARS) x1",
    "and (self.verdict != INSTRUMENT_KEPT | self.reason) x1",
    "and (self.verdict == INSTRUMENT_KEPT | self.reason not in INSTRUMENT_KEPT_REASONS) x1",
    "and (stored_confirmation is not None | delivered is not None | stored_confirmation > delivered) x1",
    "or (constraint | 'не названа') x1",
    "or (getattr(diag, 'constraint_name', '') | '') x1",
    "or (getattr(orig, 'sqlstate', '') | getattr(diag, 'sqlstate', '') | '') x1",
    "or (not isinstance(uid, str) | not uid.strip()) x1",
    "or (session.scalar(select(func.count()).select_from(InstrumentRecord)) | 0) x1",
    "or (session.scalar(select(func.count()).select_from(InstrumentRecord).where(InstrumentRecord.uid.in_(wanted))) | 0) x1",
    "or (value.tzinfo is None | value.utcoffset() is None) x1",
)

CARD_COMPREHENSIONS_107: Final[tuple[str, ...]] = (
    "for column if column not in INSTRUMENT_KEY_COLUMNS x1",
    "for column if column.name not in INSTRUMENT_KEY_COLUMNS x1",
)

CARD_RECORDS_107: Final[tuple[str, ...]] = (
    "InstrumentReadReport: len(self.cards) != self.counted x1",
    "InstrumentWriteReport: self.verdict != INSTRUMENT_KEPT and self.reason x1",
    "InstrumentWriteReport: self.verdict == INSTRUMENT_KEPT and self.reason not in INSTRUMENT_KEPT_REASONS x1",
    "InstrumentWriteReport: self.verdict not in INSTRUMENT_WRITE_VERDICTS x1",
)

CARD_CALLS_107: Final[tuple[str, ...]] = (
    "check_card=_require_length x1",
    "check_card=_require_moment x1",
    "check_card=_require_status_known x1",
    "check_card=_require_uid x1",
    "read_instrument_card=_require_uid x1",
    "read_instrument_cards=_require_uid x1",
    "row_to_card=_require_status_known x1",
    "write_instrument_card=_require_uid x1",
    "write_instrument_card=check_card x1",
)

CARD_ARGS_107: Final[tuple[str, ...]] = (
    "_require_length =  x1",
    "_require_moment = field=field x1",
    "_require_status_known =  x2",
    "_require_uid = word=INSTRUMENT_ARG_UID_BLANK | error=InstrumentSetupError x2",
    "_require_uid = word=INSTRUMENT_UID_BLANK x2",
    "check_card =  x1",
)

CARD_SQLSTATE_107: Final[tuple[str, ...]] = (
    "SQLSTATE_CHECK_VIOLATION=23514",
    "SQLSTATE_UNIQUE_VIOLATION=23505",
)

CARD_QUERY_107: Final[tuple[str, ...]] = (
    "InstrumentRecord.uid == uid x1",
    "InstrumentRecord.updated_at <= excluded.updated_at x1",
    "on_conflict_do_update =  x1",
    "order_by = InstrumentRecord.uid x1",
    "values =  x1",
    "where = InstrumentRecord.uid == uid x1",
    "where = InstrumentRecord.uid.in_(wanted) x2",
)

CARD_NUMBERS_107: Final[tuple[str, ...]] = ("NAME_MAX_CHARS=200",)

CARD_PUBLIC_107: Final[tuple[str, ...]] = (
    "INSTRUMENT_ALL_REFUSALS",
    "INSTRUMENT_BODY_COLUMNS",
    "INSTRUMENT_CARD_TO_COLUMN",
    "INSTRUMENT_CONSTRAINT_WORDS",
    "INSTRUMENT_DB_REFUSALS",
    "INSTRUMENT_INSERTED",
    "INSTRUMENT_KEPT",
    "INSTRUMENT_KEPT_REASONS",
    "INSTRUMENT_KEY_COLUMNS",
    "INSTRUMENT_READ_REFUSALS",
    "INSTRUMENT_REPLACED",
    "INSTRUMENT_WRITE_REFUSALS",
    "INSTRUMENT_WRITE_VERDICTS",
    "InstrumentCard",
    "InstrumentCarrierError",
    "InstrumentDataError",
    "InstrumentReadReport",
    "InstrumentSetupError",
    "InstrumentWriteReport",
    "NAME_MAX_CHARS",
    "build_upsert_statement",
    "card_to_values",
    "check_card",
    "count_instrument_cards",
    "read_instrument_card",
    "read_instrument_cards",
    "row_to_card",
    "write_instrument_card",
)

# --- SNAPSHOT: закрытые составы носителя истории
SNAPSHOT_WORDS_107: Final[tuple[str, ...]] = (
    "SNAPSHOT_UID_BLANK",
    "SNAPSHOT_UID_TOO_LONG",
    "SNAPSHOT_CAPTURED_AT_MISSING",
    "SNAPSHOT_MOMENT_NOT_AWARE",
    "SNAPSHOT_MOMENT_FORM",
    "SNAPSHOT_VALUE_TYPE_UNKNOWN",
    "SNAPSHOT_VALUE_NOT_DECIMAL",
    "SNAPSHOT_FLAG_EXPECTED",
    "SNAPSHOT_CARD_KEYS_DIVERGED",
    "SNAPSHOT_ENVELOPE_SHAPE",
    "SNAPSHOT_ENVELOPE_KIND_UNKNOWN",
    "SNAPSHOT_DOCUMENT_POLICY",
    "SNAPSHOT_CARD_REFUSAL",
    "SNAPSHOT_ID_EXPECTED",
    "SNAPSHOT_ROW_VANISHED",
    "SNAPSHOT_ROW_DIVERGED",
    "SNAPSHOT_WRITE_COUNT_DIVERGED",
    "SNAPSHOT_READ_COUNT_DIVERGED",
    "SNAPSHOT_CONSTRAINT_UNRECOGNIZED",
    "SNAPSHOT_WRITE_FAILED",
    "SNAPSHOT_ARG_UID_BLANK",
    "SNAPSHOT_WINDOW_REVERSED",
    "SNAPSHOT_LIMIT_OUT_OF_RANGE",
    "SNAPSHOT_ROW_UNREADABLE",
    "SNAPSHOT_APPENDED",
)

SNAPSHOT_SEQUENCES_107: Final[tuple[str, ...]] = (
    "SNAPSHOT_ENVELOPE_KEYS::SNAPSHOT_ENVELOPE_KIND_KEY",
    "SNAPSHOT_ENVELOPE_KEYS::SNAPSHOT_ENVELOPE_CARD_KEY",
    "SNAPSHOT_MOMENT_FIELDS::first_one_min_trading",
    "SNAPSHOT_MOMENT_FIELDS::deleted_at",
    "SNAPSHOT_MOMENT_FIELDS::confirmed_at",
    "SNAPSHOT_DECIMAL_FIELDS::min_price_increment",
    "SNAPSHOT_DECIMAL_FIELDS::price",
    "SNAPSHOT_INTEGER_FIELDS::lot",
    "SNAPSHOT_FLAG_FIELDS::tradable",
    "SNAPSHOT_FLAG_FIELDS::is_in_default_portfolio",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_UID_BLANK",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_UID_TOO_LONG",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_CAPTURED_AT_MISSING",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_MOMENT_NOT_AWARE",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_MOMENT_FORM",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_VALUE_TYPE_UNKNOWN",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_VALUE_NOT_DECIMAL",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_FLAG_EXPECTED",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_CARD_KEYS_DIVERGED",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_ENVELOPE_SHAPE",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_ENVELOPE_KIND_UNKNOWN",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_DOCUMENT_POLICY",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_ID_EXPECTED",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_ROW_VANISHED",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_ROW_DIVERGED",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_WRITE_COUNT_DIVERGED",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_CONSTRAINT_UNRECOGNIZED",
    "SNAPSHOT_WRITE_REFUSALS::SNAPSHOT_WRITE_FAILED",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_ARG_UID_BLANK",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_WINDOW_REVERSED",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_LIMIT_OUT_OF_RANGE",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_MOMENT_NOT_AWARE",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_MOMENT_FORM",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_VALUE_TYPE_UNKNOWN",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_VALUE_NOT_DECIMAL",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_FLAG_EXPECTED",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_CARD_KEYS_DIVERGED",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_ENVELOPE_SHAPE",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_ENVELOPE_KIND_UNKNOWN",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_DOCUMENT_POLICY",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_CARD_REFUSAL",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_ROW_UNREADABLE",
    "SNAPSHOT_READ_REFUSALS::SNAPSHOT_READ_COUNT_DIVERGED",
    "SNAPSHOT_WRITE_VERDICTS::SNAPSHOT_APPENDED",
)

SNAPSHOT_DICTS_107: Final[tuple[str, ...]] = (
    "SNAPSHOT_CONSTRAINT_WORDS::'pk_instrument_snapshots'=SNAPSHOT_ID_EXPECTED",
    "SNAPSHOT_CONSTRAINT_WORDS::'ck_instrument_snapshots_uid_not_blank'=SNAPSHOT_UID_BLANK",
)

SNAPSHOT_RAISES_107: Final[tuple[str, ...]] = (
    "_moment_text=SNAPSHOT_MOMENT_NOT_AWARE",
    "_moment_from_text=SNAPSHOT_MOMENT_FORM",
    "_moment_from_text=SNAPSHOT_MOMENT_NOT_AWARE",
    "_moment_from_text=SNAPSHOT_MOMENT_FORM",
    "snapshot_document=SNAPSHOT_VALUE_TYPE_UNKNOWN",
    "check_document=SNAPSHOT_ENVELOPE_SHAPE",
    "check_document=SNAPSHOT_ENVELOPE_SHAPE",
    "check_document=SNAPSHOT_ENVELOPE_KIND_UNKNOWN",
    "check_document=SNAPSHOT_CAPTURED_AT_MISSING",
    "check_document=SNAPSHOT_CARD_KEYS_DIVERGED",
    "check_document=SNAPSHOT_VALUE_NOT_DECIMAL",
    "check_document=SNAPSHOT_VALUE_TYPE_UNKNOWN",
    "check_document=SNAPSHOT_FLAG_EXPECTED",
    "check_document=SNAPSHOT_DOCUMENT_POLICY",
    "check_document=SNAPSHOT_VALUE_NOT_DECIMAL",
    "parse_snapshot_document=SNAPSHOT_CARD_REFUSAL",
    "_require_uid=SNAPSHOT_UID_TOO_LONG",
    "append_instrument_snapshot=SNAPSHOT_WRITE_COUNT_DIVERGED",
    "append_instrument_snapshot=SNAPSHOT_ID_EXPECTED",
    "append_instrument_snapshot=SNAPSHOT_ROW_DIVERGED",
    "append_instrument_snapshot=SNAPSHOT_ROW_VANISHED",
    "append_instrument_snapshot=SNAPSHOT_ROW_DIVERGED",
    "_as_mapping=SNAPSHOT_ROW_UNREADABLE",
    "read_instrument_snapshot_rows=SNAPSHOT_WINDOW_REVERSED",
    "read_instrument_snapshot_rows=SNAPSHOT_LIMIT_OUT_OF_RANGE",
    "read_instrument_snapshot_rows=SNAPSHOT_LIMIT_OUT_OF_RANGE",
    "read_instrument_snapshot_rows=SNAPSHOT_ROW_DIVERGED",
    "read_instrument_snapshot_rows=SNAPSHOT_VALUE_TYPE_UNKNOWN",
    "read_instrument_snapshot_rows=SNAPSHOT_MOMENT_NOT_AWARE",
    "_snapshot_row=SNAPSHOT_ROW_DIVERGED",
    "_snapshot_row=SNAPSHOT_MOMENT_NOT_AWARE",
    "_snapshot_row=SNAPSHOT_ROW_DIVERGED",
    "count_instrument_snapshots_at=SNAPSHOT_CAPTURED_AT_MISSING",
    "count_instrument_snapshots_at=SNAPSHOT_VALUE_TYPE_UNKNOWN",
    "count_instrument_snapshots_at=SNAPSHOT_MOMENT_NOT_AWARE",
    "__post_init__=SNAPSHOT_ROW_DIVERGED",
    "__post_init__=SNAPSHOT_ID_EXPECTED",
    "__post_init__=SNAPSHOT_READ_COUNT_DIVERGED",
)

SNAPSHOT_IF_107: Final[tuple[str, ...]] = (
    "_moment_from_text(document['captured_at'], field='captured_at') != captured x1",
    "any((row.uid != wanted for row in report.rows)) x1",
    "captured.tzinfo is None or captured.utcoffset() is None x1",
    "captured_at is None x1",
    "captured_at.tzinfo is None or captured_at.utcoffset() is None x1",
    "card.uid != record.uid x1",
    "constraint in SNAPSHOT_CONSTRAINT_WORDS x1",
    "counted > limit x1",
    "document['captured_at'] is None x1",
    "document[SNAPSHOT_ENVELOPE_KIND_KEY] != SNAPSHOT_ENVELOPE_NAME x1",
    "field in SNAPSHOT_DECIMAL_FIELDS x2",
    "field in SNAPSHOT_MOMENT_FIELDS x2",
    "keys != set(SNAPSHOT_ENVELOPE_KEYS) | {'captured_at'} x1",
    "len(self.rows) != self.counted x1",
    "len(uid) > NAME_MAX_CHARS x1",
    "moment.tzinfo is None or moment.utcoffset() is None x1",
    "not 0 < limit <= SNAPSHOT_WINDOW_ROWS_MAX x1",
    "not constraint x1",
    "not isinstance(body, Mapping) or set(body.keys()) != set(CARD_FIELDS) x1",
    "not isinstance(body[field], bool) x1",
    "not isinstance(captured_at, datetime) x2",
    "not isinstance(document, Mapping) x1",
    "not isinstance(moment, datetime) x1",
    "not isinstance(payload, Mapping) x1",
    "not isinstance(self.snapshot_id, UUID) x1",
    "not isinstance(snapshot_id, UUID) x1",
    "not isinstance(uid, str) or not uid.strip() x1",
    "not isinstance(value, str) x1",
    "not isinstance(value, str) or not value x1",
    "not since < until x1",
    "orig is not None x1",
    "parsed.tzinfo is None or parsed.utcoffset() is None x1",
    "raise:InstrumentSnapshotDataError x30",
    "raise:InstrumentSnapshotSetupError x7",
    "raise:error x2",
    "record is None x1",
    "returned[0][1] != uid or returned[0][2] != captured_at or returned[0][3] != payload x1",
    "self.verdict not in SNAPSHOT_WRITE_VERDICTS x1",
    "sqlstate in (SQLSTATE_CHECK_VIOLATION, SQLSTATE_UNIQUE_VIOLATION) x1",
    "stored is None x1",
    "stored.uid != uid or stored.captured_at != captured_at or dict(_as_mapping(stored.payload)) != payload x1",
    "token in text x1",
    "touched != 1 x1",
    "value is None x5",
    "value is not None x1",
    "value is not None and (isinstance(value, bool) or not isinstance(value, int)) x1",
    "value.tzinfo is None or value.utcoffset() is None x1",
)

SNAPSHOT_BOOL_107: Final[tuple[str, ...]] = (
    "and (value is not None | isinstance(value, bool) or not isinstance(value, int)) x1",
    "or (captured.tzinfo is None | captured.utcoffset() is None) x1",
    "or (captured_at.tzinfo is None | captured_at.utcoffset() is None) x1",
    "or (constraint | 'не названа') x1",
    "or (getattr(diag, 'constraint_name', '') | '') x1",
    "or (getattr(orig, 'sqlstate', '') | getattr(diag, 'sqlstate', '') | '') x1",
    "or (isinstance(value, bool) | not isinstance(value, int)) x1",
    "or (moment.tzinfo is None | moment.utcoffset() is None) x1",
    "or (not isinstance(body, Mapping) | set(body.keys()) != set(CARD_FIELDS)) x1",
    "or (not isinstance(uid, str) | not uid.strip()) x1",
    "or (not isinstance(value, str) | not value) x1",
    "or (parsed.tzinfo is None | parsed.utcoffset() is None) x1",
    "or (returned[0][1] != uid | returned[0][2] != captured_at | returned[0][3] != payload) x1",
    "or (session.scalar(select(func.count()).select_from(InstrumentSnapshotRecord)) | 0) x1",
    "or (session.scalar(select(func.count()).select_from(InstrumentSnapshotRecord).where(*condition)) | 0) x1",
    "or (session.scalar(select(func.count()).select_from(InstrumentSnapshotRecord).where(InstrumentSnapshotRecord.uid == wanted, InstrumentSnapshotRecord.captured_at == captured_at)) | 0) x1",
    "or (stored.uid != uid | stored.captured_at != captured_at | dict(_as_mapping(stored.payload)) != payload) x1",
    "or (value.tzinfo is None | value.utcoffset() is None) x1",
)

SNAPSHOT_COMPREHENSIONS_107: Final[tuple[str, ...]] = (
    "for field if field not in SNAPSHOT_MOMENT_FIELDS + SNAPSHOT_DECIMAL_FIELDS + SNAPSHOT_INTEGER_FIELDS + SNAPSHOT_FLAG_FIELDS x1",
)

SNAPSHOT_RECORDS_107: Final[tuple[str, ...]] = (
    "InstrumentSnapshotReadReport: len(self.rows) != self.counted x1",
    "InstrumentSnapshotReport: not isinstance(self.snapshot_id, UUID) x1",
    "InstrumentSnapshotReport: self.verdict not in SNAPSHOT_WRITE_VERDICTS x1",
)

SNAPSHOT_CALLS_107: Final[tuple[str, ...]] = (
    "_snapshot_row=_as_mapping x1",
    "_snapshot_row=_moment_from_text x1",
    "append_instrument_snapshot=_as_mapping x1",
    "append_instrument_snapshot=_require_uid x1",
    "append_instrument_snapshot=snapshot_document x1",
    "check_document=_moment_from_text x2",
    "count_instrument_snapshots_at=_require_uid x1",
    "parse_snapshot_document=_moment_from_text x1",
    "parse_snapshot_document=check_document x1",
    "read_instrument_snapshot_rows=_require_uid x1",
    "read_newest_instrument_snapshot=_require_uid x1",
    "snapshot_document=_moment_text x2",
    "snapshot_document=check_document x1",
)

SNAPSHOT_ARGS_107: Final[tuple[str, ...]] = (
    "_as_mapping =  x2",
    "_moment_from_text = field=captured_at x2",
    "_moment_from_text = field=field x2",
    "_moment_text = field=captured_at x1",
    "_moment_text = field=field x1",
    "_require_uid = word=SNAPSHOT_ARG_UID_BLANK | error=InstrumentSnapshotSetupError x3",
    "_require_uid = word=SNAPSHOT_UID_BLANK x1",
    "check_document =  x2",
    "snapshot_document = captured_at=captured_at x1",
)

SNAPSHOT_SQLSTATE_107: Final[tuple[str, ...]] = (
    "SQLSTATE_CHECK_VIOLATION=23514",
    "SQLSTATE_UNIQUE_VIOLATION=23505",
)

SNAPSHOT_QUERY_107: Final[tuple[str, ...]] = (
    "InstrumentSnapshotRecord.captured_at < until x1",
    "InstrumentSnapshotRecord.captured_at == captured_at x1",
    "InstrumentSnapshotRecord.captured_at >= since x1",
    "InstrumentSnapshotRecord.uid == wanted x3",
    "desc =  x2",
    "limit = 1 x1",
    "limit = limit x1",
    "order_by = InstrumentSnapshotRecord.captured_at | InstrumentSnapshotRecord.id x1",
    "order_by = InstrumentSnapshotRecord.captured_at.desc() | InstrumentSnapshotRecord.id.desc() x1",
    "values =  x1",
    "where = *condition x2",
    "where = InstrumentSnapshotRecord.uid == wanted x1",
    "where = InstrumentSnapshotRecord.uid == wanted | InstrumentSnapshotRecord.captured_at == captured_at x1",
)

SNAPSHOT_NUMBERS_107: Final[tuple[str, ...]] = (
    "NAME_MAX_CHARS=200",
    "SNAPSHOT_WINDOW_ROWS_MAX=500",
)

SNAPSHOT_PUBLIC_107: Final[tuple[str, ...]] = (
    "INSTRUMENT_SNAPSHOTS_RELATION_NAME",
    "InstrumentSnapshotCarrierError",
    "InstrumentSnapshotDataError",
    "InstrumentSnapshotReadReport",
    "InstrumentSnapshotReport",
    "InstrumentSnapshotRow",
    "InstrumentSnapshotSetupError",
    "SNAPSHOT_ALL_REFUSALS",
    "SNAPSHOT_APPENDED",
    "SNAPSHOT_CONSTRAINT_WORDS",
    "SNAPSHOT_DECIMAL_FIELDS",
    "SNAPSHOT_ENVELOPE_CARD_KEY",
    "SNAPSHOT_ENVELOPE_KEYS",
    "SNAPSHOT_ENVELOPE_KIND_KEY",
    "SNAPSHOT_ENVELOPE_NAME",
    "SNAPSHOT_FLAG_FIELDS",
    "SNAPSHOT_INTEGER_FIELDS",
    "SNAPSHOT_MOMENT_FIELDS",
    "SNAPSHOT_READ_REFUSALS",
    "SNAPSHOT_TEXT_FIELDS",
    "SNAPSHOT_WINDOW_ROWS_MAX",
    "SNAPSHOT_WRITE_REFUSALS",
    "SNAPSHOT_WRITE_VERDICTS",
    "append_instrument_snapshot",
    "check_document",
    "count_instrument_snapshots",
    "count_instrument_snapshots_at",
    "parse_snapshot_document",
    "read_instrument_snapshot_rows",
    "read_newest_instrument_snapshot",
    "snapshot_document",
)


def _реестры(модуль: ModuleType) -> dict[str, tuple[str, ...]]:
    """Составы реестров носителя, снятые с дерева его исходника, а не с документации."""
    _, дерево, _ = _module_code(модуль)
    помощники = CARD_HELPERS_107 if модуль is card_carrier else SNAPSHOT_HELPERS_107
    return {
        "WORDS": tuple(carrier_code.имена_слов(дерево)),
        "SEQUENCES": tuple(carrier_code.элементы_перечней(дерево)),
        "DICTS": tuple(carrier_code.элементы_отображений(дерево)),
        "RAISES": tuple(carrier_code.пары_возбуждений(дерево)),
        "IF": tuple(carrier_code.знаки_ветвей(дерево)),
        "BOOL": tuple(carrier_code.знаки_связок(дерево)),
        "COMPREHENSIONS": tuple(carrier_code.знаки_циклов(дерево)),
        "RECORDS": tuple(carrier_code.предпроверки_строк(дерево)),
        "CALLS": tuple(carrier_code.вызовы_помощей(дерево, помощники)),
        "ARGS": tuple(carrier_code.тексты_аргументов(дерево, помощники)),
        "SQLSTATE": tuple(carrier_code.имена_состояний_базы(дерево)),
        "PUBLIC": tuple(carrier_code.публичные_имена(дерево)),
        "QUERY": tuple(
            carrier_code.сборка_запросов(
                дерево,
                CARD_MODEL_NAMES_107 if модуль is card_carrier else SNAPSHOT_MODEL_NAMES_107,
                QUERY_METHODS_107,
            )
        ),
        "NUMBERS": tuple(carrier_code.числовые_константы(дерево)),
    }


ЭТАЛОНЫ_107: Final[dict[str, dict[str, tuple[str, ...]]]] = {
    "CARD": {
        "WORDS": CARD_WORDS_107,
        "SEQUENCES": CARD_SEQUENCES_107,
        "DICTS": CARD_DICTS_107,
        "RAISES": CARD_RAISES_107,
        "IF": CARD_IF_107,
        "BOOL": CARD_BOOL_107,
        "COMPREHENSIONS": CARD_COMPREHENSIONS_107,
        "RECORDS": CARD_RECORDS_107,
        "CALLS": CARD_CALLS_107,
        "ARGS": CARD_ARGS_107,
        "SQLSTATE": CARD_SQLSTATE_107,
        "PUBLIC": CARD_PUBLIC_107,
        "QUERY": CARD_QUERY_107,
        "NUMBERS": CARD_NUMBERS_107,
    },
    "SNAPSHOT": {
        "WORDS": SNAPSHOT_WORDS_107,
        "SEQUENCES": SNAPSHOT_SEQUENCES_107,
        "DICTS": SNAPSHOT_DICTS_107,
        "RAISES": SNAPSHOT_RAISES_107,
        "IF": SNAPSHOT_IF_107,
        "BOOL": SNAPSHOT_BOOL_107,
        "COMPREHENSIONS": SNAPSHOT_COMPREHENSIONS_107,
        "RECORDS": SNAPSHOT_RECORDS_107,
        "CALLS": SNAPSHOT_CALLS_107,
        "ARGS": SNAPSHOT_ARGS_107,
        "SQLSTATE": SNAPSHOT_SQLSTATE_107,
        "PUBLIC": SNAPSHOT_PUBLIC_107,
        "QUERY": SNAPSHOT_QUERY_107,
        "NUMBERS": SNAPSHOT_NUMBERS_107,
    },
}

# Пол каждого реестра — замер головы: снять элемент, не поправив границу, нельзя; равенство
# границы числу эталона красит и ход «литерал усох вместе с носителем».
REGISTRY_MIN_107: Final[dict[str, int]] = {
    "CARD_WORDS": 22,
    "CARD_SEQUENCES": 30,
    "CARD_DICTS": 7,
    "CARD_RAISES": 19,
    "CARD_IF": 33,
    "CARD_BOOL": 13,
    "CARD_COMPREHENSIONS": 2,
    "CARD_RECORDS": 4,
    "CARD_CALLS": 9,
    "CARD_ARGS": 6,
    "CARD_SQLSTATE": 2,
    "CARD_PUBLIC": 28,
    "CARD_QUERY": 7,
    "CARD_NUMBERS": 1,
    "SNAPSHOT_WORDS": 25,
    "SNAPSHOT_SEQUENCES": 44,
    "SNAPSHOT_DICTS": 2,
    "SNAPSHOT_RAISES": 38,
    "SNAPSHOT_IF": 47,
    "SNAPSHOT_BOOL": 18,
    "SNAPSHOT_COMPREHENSIONS": 1,
    "SNAPSHOT_RECORDS": 3,
    "SNAPSHOT_CALLS": 13,
    "SNAPSHOT_ARGS": 9,
    "SNAPSHOT_SQLSTATE": 2,
    "SNAPSHOT_PUBLIC": 31,
    "SNAPSHOT_QUERY": 13,
    "SNAPSHOT_NUMBERS": 2,
}


def _сверить(группа: str, модуль: ModuleType, поля: tuple[str, ...]) -> None:
    """Состав каждого названного реестра обязан совпасть с эталоном и не опуститься под пол."""
    реестры = _реестры(модуль)
    эталоны = ЭТАЛОНЫ_107[группа]
    for поле in поля:
        получено, ожидаемое = реестры[поле], эталоны[поле]
        assert получено == ожидаемое, (
            f"{группа}_{поле}: реестр разошёлся с замером ({len(получено)} против "
            f"{len(ожидаемое)}): {sorted(set(ожидаемое) ^ set(получено))}"
        )
        пол = REGISTRY_MIN_107[f"{группа}_{поле}"]
        assert (
            len(получено) >= пол
        ), f"{группа}_{поле}: реестр усох до {len(получено)} при поле {пол}"


# ─── проверки закрытых реестров ──────────────────────────────────────────────────────────


def test_носитель_ряда_называет_свои_слова_перечни_и_отображения_составом() -> None:
    """`CARD_*`: имена слов, элементы перечней и пар «ключ=значение» — закрытым составом.

    Снятый элемент перечня, подменённое слово и слитое отображение имён охран красят гейт:
    перечень описывает состояние носителя, а не подстраивается под него (`ADR-105` раздел 15).
    """
    _сверить("CARD", card_carrier, ("WORDS", "SEQUENCES", "DICTS"))


def test_носитель_истории_называет_свои_слова_перечни_и_отображения_составом() -> None:
    """`SNAPSHOT_*`: 25 слов, 44 элемента перечней и пары отображения имён охран — составом.

    Перечни родов карточки (`MOMENT`/`DECIMAL`/`INTEGER`/`FLAG`) держат разделение «момент,
    деньги, целое, признак»: снятый элемент перечня означает, что поле проверят меньше полов.
    """
    _сверить("SNAPSHOT", snapshot_carrier, ("WORDS", "SEQUENCES", "DICTS"))


def test_места_отказа_перечислены_парой_функция_имя_слова() -> None:
    """Каждый `raise` назван парой `функция=имя_слова`: снятая ветвь красит гейт.

    Прежняя оффлайн-половина не видела снятую ветвь «вставка не вернула строку» (ряд `R014`
    матрицы подмен): следующим условием стояла та же константа с другим текстом причины, и
    вердикт не менялся.
    """
    _сверить("CARD", card_carrier, ("RAISES",))
    _сверить("SNAPSHOT", snapshot_carrier, ("RAISES",))


def test_охраняющие_условия_и_роды_отказа_перечислены_знаками() -> None:
    """Знак каждого охраняющего условия и род отказа с текстом: ослабленная охрана различима.

    Тексты предикатов сверяются целиком, а не по «упомянутым признакам» (`ADR-098` п. 5,
    находка `ADR-098` п. 15): снятая охрана непустого перечня и инверсия «ряд не подтверждён»
    меняют знак, а не проходят молча.
    """
    _сверить("CARD", card_carrier, ("IF",))
    _сверить("SNAPSHOT", snapshot_carrier, ("IF",))


def test_связки_условий_и_фильтры_вычисляемых_перечней_перечислены() -> None:
    """Знаки `or`/`and` и условия фильтров: подмена связки меняет знак реестра.

    Запасы чтения диагностики (`getattr(orig, …) or getattr(diag, …) or ''`) и фильтр
    «колонка не ключ» в вычисляемом перечне имён охран — места, где инверсия связки молча
    превращает знакомую охрану в «нераспознанную» (приём `ADR-105` раздела 15).
    """
    _сверить("CARD", card_carrier, ("BOOL", "COMPREHENSIONS"))
    _сверить("SNAPSHOT", snapshot_carrier, ("BOOL", "COMPREHENSIONS"))


def test_предпроверки_строк_результата_перечислены_условиями() -> None:
    """`__post_init__` отчётов: вердикт вне перечня, пустой вердикт рядом с причиной, счётцы.

    Отчёт не вправе изобразить вердикт, которого у append-only отношения нет («заменено» и
    «оставлено» — ряд `R038` матрицы подмен), а «строк меньше, чем насчитано» обязано
    оставаться отказом строки, а не мягким усечением.
    """
    _сверить("CARD", card_carrier, ("RECORDS",))
    _сверить("SNAPSHOT", snapshot_carrier, ("RECORDS",))


def test_вызовы_вспомогательных_охран_перечислены_числом_и_текстами_условий() -> None:
    """Сколько раз охрана вызвана и какими озвученными условиями: снятый вызов красит гейт.

    `word=` и `field=` — способ, которым охрана называет своё слово и поле; снятый вызов и
    подменённое имя поля меняют реестр текстов, даже когда вердикт вызывающей функции не
    меняется (ряды `K` матрицы подмен).
    """
    _сверить("CARD", card_carrier, ("CALLS", "ARGS"))
    _сверить("SNAPSHOT", snapshot_carrier, ("CALLS", "ARGS"))


def test_коды_состояний_базы_и_состав_публичных_имён_перечислены() -> None:
    """`SQLSTATE_*` и `__all__`: закрытый состав; снятое имя носителя красит гейт.

    У обоих носителей по два кода: «нарушение `CHECK`» (23514) и «нарушен ключ» (23505);
    пустая текстовая колонка приходит тем же кодом 23514 и различается именем охран. Снятие
    одного из имён превращает знакомый отказ в «нераспознанны».
    """
    _сверить("CARD", card_carrier, ("SQLSTATE", "PUBLIC"))
    _сверить("SNAPSHOT", snapshot_carrier, ("SQLSTATE", "PUBLIC"))


def test_сборка_запросов_перечислена_текстами_предикатов_и_числами_окна() -> None:
    """Предикаты SQL (`uid == wanted`, `updated_at <= excluded.updated_at`) и `limit`/`order_by`
    — закрытым составом текстов и чисел.

    Подмена оператора в SQL-предикате и числа `limit(1)` — ряды `K`/`N`/`Z` матрицы подмен,
    которые оффлайн ничем не измерялись: носитель строит запрос текстами колонок отношения, и
    только текст предиката различает «окно по своему `uid`» и «окно по чужому `uid`». Живая
    половина этих рядов не переснимается (файл `*_db.py` исполняется только в job'е
    `миграции`), поэтому гейт держит их знаком реестра, а не молчанием (`ADR-107` п. 13.4).
    """
    _сверить("CARD", card_carrier, ("QUERY",))
    _сверить("SNAPSHOT", snapshot_carrier, ("QUERY",))


def test_числа_границ_носителя_перечислены_значениями() -> None:
    """`NAME_MAX_CHARS=200`, `SNAPSHOT_WINDOW_ROWS_MAX=500`: число границы — знак реестра.

    Сдвиг числа на единицу (`N`-ряд матрицы) меняет знак `ИМЯ=значение`: без реестра границы
    длины имени и потолка окна живут только в теле функций и в прозе оффлайна, и подмена
    проходила молча (ряды `N012`/`N013`).
    """
    _сверить("CARD", card_carrier, ("NUMBERS",))
    _сверить("SNAPSHOT", snapshot_carrier, ("NUMBERS",))


def test_границы_реестров_стоят_на_замере_а_реестров_не_меньше_двадцати_восьми() -> None:
    """Пол каждого реестра равен числу эталона: «литерал усох вместе с носителем» красен.

    Проверка держит и закрытость перечня реестров: у каждого носителя 14 реестров, всего 28 —
    пропажа реестра из гейта не оставляется зелёной (приём `ADR-102`: набор ног и перечни
    закрываются проверкой, а не молчанием).
    """
    границы = sorted(REGISTRY_MIN_107)
    эталонные = sorted(f"{группа}_{поле}" for группа in ЭТАЛОНЫ_107 for поле in ЭТАЛОНЫ_107[группа])
    assert (
        границы == эталонные
    ), f"перечень реестров разошёлся: {sorted(set(границы) ^ set(эталонные))}"
    assert len(границы) == 28, f"реестров границ должно быть 28, получено {len(границы)}"
    for ключ, пол in sorted(REGISTRY_MIN_107.items()):
        группа, поле = ключ.split("_", 1)
        длина = len(ЭТАЛОНЫ_107[группа][поле])
        assert пол == длина, f"{ключ}: пол {пол} не равен замеру {длина}"
    for группа, модуль in (("CARD", card_carrier), ("SNAPSHOT", snapshot_carrier)):
        реестры = _реестры(модуль)
        assert len(реестры) == 14, f"{группа}: у носителя обязано быть 14 реестров"
        for поле, значения in реестры.items():
            assert значения, f"{группа}_{поле}: пустой реестр"


# ─── оформление ──────────────────────────────────────────────────────────────────────


def test_оформление_называет_слова_и_границы_среза() -> None:
    """ADR среза обязан существовать и называть закрытые слова: обоснование отношения в `§4.1`
    читает реестр `tests/contract/test_identity_schema.py`, и без файла он краснеет сам.

    Отметка `INSTRUMENT_ROW_VANISHED` в списке — не обещание правила, а названный остаток:
    мёртвое слово из перечня было снято (итог оператора даёт `RETURNING`, перечитки нет), и
    оформление обязано это объяснять, иначе читатель ищет отказ, которого нет (`ADR-107` п. 8).
    """
    assert ADR_107.exists(), f"нет файла оформления: {ADR_107.relative_to(ROOT)}"
    текст = _text(ADR_107)
    найденные = [отметка for отметка in ADR_107_MARKERS if отметка in текст]
    assert len(найденные) >= MIN_ADR_107_MARKERS, (
        f"оформление перестало называть слова и границы среза: не хватает "
        f"{MIN_ADR_107_MARKERS - len(найденные)} из {len(ADR_107_MARKERS)} отметок"
    )


def test_гейт_знает_число_своих_проверок() -> None:
    """Сам гейт заперт числом: пропажа проверки среза не проходит молча (`ADR-105` п. 15).

    Число сверяется с таблицей границ `ADR-107` п. 11 — строка «проверок гейта» обязана
    совпасть с этим полом, иначе оформление обещает больше, чем исполняет. Сама эта проверка
    не может быть единственным держателем числа: матрица подмен текста (`ADR-107` п. 13.6)
    показала, что снятая проверка «числа своих проверок» не красит ноги (у снятой охраны нет
    собственного носителя). Ответ держит вторая точка —
    `test_таблица_границ_оформления_сверяется_с_константами_носителя`, которая сверяет клетку
    с **фактическим** числом `def test_`, а не только с полом.
    """
    проверки = [
        узл.name
        for узл in ast.parse(_text(Path(__file__))).body
        if isinstance(узл, ast.FunctionDef) and узл.name.startswith("test_")
    ]
    assert len(проверки) == MIN_GATE_CHECKS, (
        f"в файле гейта {len(проверки)} проверок, а граница — {MIN_GATE_CHECKS}: "
        "граница стоит ровно на замере (`ADR-112`), поэтому снятая, лишняя или "
        "переименованная проверка, а также оформление с другим числом красят CI"
    )
    assert len(проверки) == len(set(проверки)), "в гейте дубль имени проверки"


def test_охраны_самого_гейта_перечислены_текстами_вызовов() -> None:
    """Каждая проверка закрытых составов обязана озвучивать сравнение вызовом `_сверить`.

    Находка матрицы подмен **текста** файлов проверок (`ADR-107` п. 13.6, семья `B`):
    снятый вызов `_сверить(...)` внутри проверки оставлял зелёными **все** ноги — тело
    проверки никуда не делось (в нём остаётся документация), число проверок не изменилось, а
    сравнение исчезло. Знаменатель был одинаковый у 20 рядов, поэтому чинится не точечной
    пробой, а закрытым реестром: имя проверки + нормализованный текст вызова. Снят вызов,
    перенумерован состав полей или перенесён в другую проверку — краснеет состав (`ADR-105`
    раздел 15: реестры вызовов вспомогательных охран, а не молчание).
    """
    источник = _text(Path(__file__))
    дерево = ast.parse(источник)
    получено: list[str] = []
    for узел in дерево.body:
        if not isinstance(узел, ast.FunctionDef):
            continue
        for выражение in узел.body:
            if (
                isinstance(выражение, ast.Expr)
                and isinstance(выражение.value, ast.Call)
                and isinstance(выражение.value.func, ast.Name)
                and выражение.value.func.id == "_сверить"
            ):
                текст_вызова = ast.get_source_segment(источник, выражение.value) or ""
                получено.append(f"{узел.name}::{' '.join(текст_вызова.split())}")
    assert (
        len(получено) >= MIN_SELF_GUARD_CALLS
    ), f"охран в гейте {len(получено)} при поле {MIN_SELF_GUARD_CALLS}: снята охрана проверки"
    assert sorted(получено) == sorted(SELF_GUARD_CALLS_107), (
        "охраны самого гейта разошлись с реестром: "
        f"{sorted(set(SELF_GUARD_CALLS_107) ^ set(получено))}"
    )
    helper = next(
        (
            узел
            for узел in дерево.body
            if isinstance(узел, ast.FunctionDef) and узел.name == "_сверить"
        ),
        None,
    )
    assert helper is not None, "в гейте нет помощника `_сверить`, который озвучивает сравнение"
    утверждения = [
        " ".join((ast.get_source_segment(источник, у.test) or "").split())
        for у in ast.walk(helper)
        if isinstance(у, ast.Assert)
    ]
    assert len(утверждения) == MIN_SELF_HELPER_ASSERTS, (
        f"в помощнике `_сверить` {len(утверждения)} высказывания при замере "
        f"{MIN_SELF_HELPER_ASSERTS}: пол стоит ровно на замере (`ADR-112`)"
    )
    assert sorted(утверждения) == sorted(SELF_HELPER_ASSERTS_107), (
        "высказывания помощника `_сверить` разошлись с реестром: "
        f"{sorted(set(SELF_HELPER_ASSERTS_107) ^ set(утверждения))}"
    )


def test_таблица_границ_оформления_сверяется_с_константами_носителя() -> None:
    """Клетка таблицы границ обязана называть то же число, что держит код.

    Находка матрицы подмен текста (`ADR-107` п. 13.6, семья `M`): в оформлении сдвигали
    число (или снимали строку целиком), а ноги оставались зелёными — клетка машиной не
    сверялась, и читатель ADR получал обещание, которого код не даёт. Приём прежних срезов:
    `ADR-067` (`FLOOR_FORMS_067`), `ADR-070` (`FLOOR_FORMS_070`), `ADR-099` (реестры текста
    красны на снятую отметку).

    Сверяются восемь клеток; их значения берутся из констант и из **фактических** счётчиков
    (число `def test_` в файле гейта и в живом файле), поэтому снятая проверка или снятая
    живая проба красят и пол, и клетку. Остальные клетки закрыты перечнем: восемь держит
    модель, оффлайн-набор и чужие гейты (`DOC_CELLS_OTHER_107`), трое машиной не сверяются,
    потому что их число живёт в прогоновом водителе вне дерева или в чужом job'е
    (`DOC_CELLS_UNCHECKED_107`, `ADR-089`: водитель матрицы в репозиторий не заводится).
    Closedness — то есть закрытость состава таблицы — держит обе стороны: пропажа строки,
    лишняя строка и переименованная строка красят проверку.
    """
    строки = _doc_table_rows()
    assert len(строки) == MIN_DOC_TABLE_ROWS_107, (
        f"в таблице границ {len(строки)} строк при замере {MIN_DOC_TABLE_ROWS_107}: пол стоит "
        "ровно на замере (`ADR-112`), поэтому снятая, лишняя или переименованная строка "
        "красит CI"
    )
    ожидаемые = {
        "оффлайн-проб": MIN_CARD_TESTS + MIN_SNAPSHOT_TESTS,
        "проверок гейта": len(_gate_checks()),
        "реестров закрытого состава у гейта": sum(len(поле) for поле in ЭТАЛОНЫ_107.values()),
        "границ-полов реестров": len(REGISTRY_MIN_107),
        "охран закрытых составов в самом гейте": MIN_SELF_GUARD_CALLS,
        "отметок оформления": MIN_ADR_107_MARKERS,
        "живых проб": len(_test_names(ROOT / LIVE_FILE)),
        "контрольных значений копии": len(CONTROL_VALUES),
    }
    assert sorted(ожидаемые) == sorted(
        DOC_CELLS_107
    ), f"перечень сверяемых клеток разошёлся: {sorted(set(ожидаемые) ^ set(DOC_CELLS_107))}"
    for имя, значение in sorted(ожидаемые.items()):
        числа = строки.get(имя)
        assert числа is not None, f"в таблице границ нет строки «{имя}»"
        assert (
            len(числа) == 1
        ), f"клетка «{имя}» обязана называть ровно одно выделенное число, получено {числа}"
        assert числа[0] == значение, f"клетка «{имя}» называет {числа[0]}, а код держит {значение}"
    вне_сверки = set(DOC_CELLS_OTHER_107) | set(DOC_CELLS_UNCHECKED_107)
    for имя in вне_сверки:
        assert имя in строки, f"из таблицы границ пропала строка «{имя}»"
    лишние = sorted(set(строки) - set(ожидаемые) - вне_сверки)
    assert not лишние, f"в таблице границ появились клетки вне закрытых перечней: {лишние}"


def test_носители_не_подменяют_живую_половину_заглушкой() -> None:
    """В носителях нет подставного клиента брокера и нет «ответа источника».

    `REQ-instrument-catalog-01` говорит, что источник — `GetInstruments`/`GetAssetInfo`
    (`ADR-054` — клиента нет). Носитель пишет строки, которые ему подали; заглушка источника
    превратила бы отсутствующие данные в «данные есть» (`ADR-100` п. 12, `ADR-101` п. 12).
    """
    for модуль in (card_carrier, snapshot_carrier):
        _, дерево, код = _module_code(модуль)
        импорты = {
            (узл.module or "").split(".")[0]
            for узл in ast.walk(дерево)
            if isinstance(узл, ast.ImportFrom)
        } | {
            имя.name.split(".")[0]
            for узл in ast.walk(дерево)
            if isinstance(узл, ast.Import)
            for имя in узл.names
        }
        for запрет in NETWORK_IMPORT_BANS_107:
            assert запрет not in импорты, f"{модуль.__name__} обращается к сети: {запрет}"
        for запрет in SOURCE_STUB_BANS_107:
            assert запрет not in код, f"{модуль.__name__} содержит подмену источника: {запрет}"


def test_запреты_подмены_источника_держатся_закрытыми_реестрами() -> None:
    """Восемь запретов подмены источника — закрытые перечни, а не литералы в теле проверки.

    Находка матрицы подмен текста (`ADR-112`, ряды `W005`…`W012`): вычеркнутый запрет не
    отвергал будущую заглушку, а делал её невидимой, и оффлайн оставался зелёным. Приём —
    тот же, что `ADR-067` с `LINE_REF_SUFFIXES`: перечень живёт константой, а проверка
    обязана на неё ссылаться.
    """
    assert len(NETWORK_IMPORT_BANS_107) == MIN_NETWORK_IMPORT_BANS_107, (
        f"запретов сетевого импорта {len(NETWORK_IMPORT_BANS_107)} при замере "
        f"{MIN_NETWORK_IMPORT_BANS_107}: пол стоит ровно на замере"
    )
    assert len(SOURCE_STUB_BANS_107) == MIN_SOURCE_STUB_BANS_107, (
        f"запретов текста подмены {len(SOURCE_STUB_BANS_107)} при замере "
        f"{MIN_SOURCE_STUB_BANS_107}: пол стоит ровно на замере"
    )
    дерево = ast.parse(_text(Path(__file__)))
    тело = next(
        узл
        for узл in дерево.body
        if isinstance(узл, ast.FunctionDef)
        and узл.name == "test_носители_не_подменяют_живую_половину_заглушкой"
    )
    имена = {узл.id for узл in ast.walk(тело) if isinstance(узл, ast.Name)}
    assert {
        "NETWORK_IMPORT_BANS_107",
        "SOURCE_STUB_BANS_107",
    } <= имена, "проверка подмены источника перестала читать закрытые перечни запретов"
    высказывания = [узл for узл in ast.walk(тело) if isinstance(узл, ast.Assert)]
    assert len(высказывания) == MIN_STUB_CHECK_ASSERTS_107, (
        f"в проверке подмены источника {len(высказывания)} высказывания при замере "
        f"{MIN_STUB_CHECK_ASSERTS_107}: снятый контроль красит CI"
    )


def test_связки_условий_пересчитываются_вторым_независимым_счётом() -> None:
    """У состава связок носителя два держателя: помощник и обход самого гейта.

    Основание — `ADR-107` п. 14.3 п. 6 (очередь `docs/HANDOFF.md §2`): состав связок
    (`ast.BoolOp`) держался одним счётцем. Сверяются три вещи: мультимножества начертаний
    двух счётцев, число по носителю (`LINK_COUNTS_111`) и состав по функциям
    (`LINK_FUNCTIONS_111`). Расхождение называется словом: «связки разошлись».
    """
    for группа, модуль in (("CARD", card_carrier), ("SNAPSHOT", snapshot_carrier)):
        _, дерево, _ = _module_code(модуль)
        первый = carrier_code.знаки_связок(дерево)
        пары = _связки_с_функциями(модуль)
        второй = carrier_code.свёртка_знаков([начертание for _, начертание in пары])
        assert первый == второй, (
            f"{группа}: два счётца связок разошлись: {len(первый)} у помощника, "
            f"{len(второй)} у гейта; различие: {sorted(set(первый) ^ set(второй))[:3]}"
        )
        assert len(второй) == LINK_COUNTS_111[группа], (
            f"{группа}: связок {len(второй)}, а пол `LINK_COUNTS_111` — "
            f"{LINK_COUNTS_111[группа]}: охрана снята или перенесена"
        )
        состав = tuple(carrier_code.свёртка_знаков([функция for функция, _ in пары]))
        assert состав == LINK_FUNCTIONS_111[группа], (
            f"{группа}: функции со связками разошлись: {состав} против эталона "
            f"{LINK_FUNCTIONS_111[группа]}"
        )
        assert первый == list(LINK_TEXTS_111[группа]), (
            f"{группа}: начертания связок разошлись с эталоном заголовка — изменён знак или"
            "операнды (переворот `and` ↔ `or` меняет только текст)"
        )


def test_пробы_по_находкам_матрицы_связок_названы_и_исполняются() -> None:
    """Закрытый перечень проб, закрывающих зелёные ряды матрицы связок.

    Юнит-половина ряда краснеет только если проба различает обе формы связки: семь рядов
    матрицы (`ADR-111` п. 6) держались зелёными, потому что на поданном входе наивный момент
    отвергали обе формы, а имя охраны из диагностики прикрывал запасный поиск по тексту.
    Реестр пар «файл ↔ имя» красит CI, если проба снята или переименована: ряд матрицы
    снова остался бы без второго держателя.
    """
    пары = list(LINK_PROBE_SITES_111)
    assert len(пары) == MIN_LINK_PROBE_SITES_111, (
        f"реестр проб связок насчитывает {len(пары)} при полом "
        f"{MIN_LINK_PROBE_SITES_111}: состав реестра переснят без пересъёмки матрицы"
    )
    assert len(set(пары)) == len(пары), "в реестре проб связок дубль пары"
    имена = {файл: set(_test_names(ROOT / файл)) for файл in UNIT_FILES}
    for файл, имя in пары:
        assert (
            имя in имена[файл]
        ), f"{файл}: проба «{имя}» исчезла (ряд матрицы связок без второго держателя)"


def test_оформление_111_называет_слова_среза() -> None:
    """`ADR-111` обязан существовать и называть закрытые слова и идентификаторы границ."""
    assert ADR_111.exists(), f"нет файла оформления: {ADR_111.relative_to(ROOT)}"
    текст = _text(ADR_111)
    найденные = [отметка for отметка in ADR_111_MARKERS if отметка in текст]
    assert len(найденные) >= MIN_ADR_111_MARKERS, (
        f"оформление перестало называть слова среза: не хватает "
        f"{MIN_ADR_111_MARKERS - len(найденные)} из {len(ADR_111_MARKERS)} отметок"
    )


def test_таблица_границ_оформления_111_сверяется_с_константами_носителя() -> None:
    """Клетки таблицы границ `ADR-111` обязаны называть числа гейта, а состав — быть закрытым."""
    строки = _doc_table_rows_at(ADR_111, "## 5. Границы среза")
    assert len(строки) == MIN_DOC_TABLE_ROWS_111, (
        f"в таблице границ {len(строки)} строк при замере {MIN_DOC_TABLE_ROWS_111}: пол стоит "
        "ровно на замере (`ADR-112`), поэтому снятая, лишняя или переименованная строка "
        "красит CI"
    )
    ожидаемые = {
        "связок в носителе ряда": LINK_COUNTS_111["CARD"],
        "связок в носителе истории": LINK_COUNTS_111["SNAPSHOT"],
        "функций со связками": sum(map(len, LINK_FUNCTIONS_111.values())),
        "проб по находкам матрицы связок": MIN_LINK_PROBE_SITES_111,
        "рядов матрицы подмен связок": LINK_MATRIX_ROWS_111,
        "оффлайн-проб": MIN_CARD_TESTS + MIN_SNAPSHOT_TESTS,
        "проверок гейта": len(_gate_checks()),
        "отметок оформления": MIN_ADR_111_MARKERS,
    }
    assert sorted(ожидаемые) == sorted(
        DOC_CELLS_111
    ), f"перечень сверяемых клеток разошёлся: {sorted(set(ожидаемые) ^ set(DOC_CELLS_111))}"
    for имя, значение in sorted(ожидаемые.items()):
        числа = строки.get(имя)
        assert числа is not None, f"в таблице границ нет строки «{имя}»"
        assert (
            len(числа) == 1
        ), f"клетка «{имя}» обязана называть ровно одно выделенное число, получено {числа}"
        assert числа[0] == значение, f"клетка «{имя}» называет {числа[0]}, а код держит {значение}"
    лишние = sorted(set(строки) - set(ожидаемые))
    assert not лишние, f"в таблице границ появились клетки вне закрытого перечня: {лишние}"


def test_значения_носителей_не_обёрнуты_во_второй_вызов_с_именем_из_четырёх() -> None:
    """Ни одно значение двух носителей не обёрнуто в вызов с именем из четырёх второй раз.

    Ряды `X025` и `X026` матрицы подмен (`ADR-112`) зелёные по измеряемой причине: ветвь
    рекурсии помощника `carrier_code._элементы` на этом домене не достижима. Разрыв посылки
    обязан покраснеть CI, а не остаться прозой в оформлении (приём `ADR-102`).
    """
    обёртки: dict[str, int] = {}
    for модуль in (card_carrier, snapshot_carrier):
        _, дерево, _ = _module_code(модуль)
        найденные = 0
        for узел in ast.walk(дерево):
            if (
                isinstance(узел, ast.Call)
                and isinstance(узел.func, ast.Name)
                and узел.func.id in _VALUE_WRAPPER_NAMES
                and len(узел.args) == 1
                and isinstance(узел.args[0], ast.Call)
                and isinstance(узел.args[0].func, ast.Name)
                and узел.args[0].func.id in _VALUE_WRAPPER_NAMES
            ):
                найденные += 1
        обёртки[модуль.__name__] = найденные
    assert all(
        значение == MAX_NESTED_VALUE_WRAPPERS_112 for значение in обёртки.values()
    ), f"у носителей появились вложенные обёртки значений: {обёртки}"


def test_границы_замеров_держатся_равенством_и_перечислены() -> None:
    """Границы из `EQUALITY_FLOORS_112` обязаны сверяться равенством замера, а не «≥».

    Находка матрицы подмен текста (`ADR-112`): у границы, объявленной как «не меньше»,
    понижение пола и снятая строка таблицы не имели держателя — ряды `F006`, `F010`, `F014`,
    `F016`, `F024`, `W002` оставались зелёными. Приём «пол стоит ровно на замере» теперь
    держится реестром имён и разбором дерева гейта: снятое равенство или переименованная
    константа красят CI.
    """
    дерево = ast.parse(_text(Path(__file__)))
    assert len(EQUALITY_FLOORS_112) == MIN_EQUALITY_FLOORS_112, (
        f"в реестре равенственных границ {len(EQUALITY_FLOORS_112)} при замере "
        f"{MIN_EQUALITY_FLOORS_112}: пол стоит ровно на замере"
    )
    границы = _int_floors(дерево)
    вне_констант = sorted(set(EQUALITY_FLOORS_112) - границы)
    assert (
        not вне_констант
    ), f"реестр называет границу, которой нет среди целых констант гейта: {вне_констант}"
    сравнены = _equality_compared(дерево)
    мягкие = sorted(set(EQUALITY_FLOORS_112) - сравнены)
    assert not мягкие, (
        "граница перестала сверяться равенством замера (сравнение снято или заменено на "
        f"«не меньше»): {мягкие}"
    )


def test_оформление_112_называет_слова_среза() -> None:
    """`ADR-112` обязан существовать и называть реестры, ряды-находки и новые проверки."""
    assert ADR_112.exists(), f"нет файла оформления: {ADR_112.relative_to(ROOT)}"
    текст = _text(ADR_112)
    найденные = [отметка for отметка in ADR_112_MARKERS if отметка in текст]
    assert len(найденные) == MIN_ADR_112_MARKERS, (
        f"оформление называет {len(найденные)} отметок при замере {MIN_ADR_112_MARKERS}: "
        f"не хватает {sorted(set(ADR_112_MARKERS) - set(найденные))}"
    )


def test_таблица_границ_оформления_112_сверяется_с_константами_носителя() -> None:
    """Клетки таблицы границ `ADR-112` обязаны называть числа гейта, а состав — быть закрытым."""
    строки = _doc_table_rows_at(ADR_112, "## 6. Границы среза")
    assert len(строки) == MIN_DOC_TABLE_ROWS_112, (
        f"в таблице границ {len(строки)} строк при замере {MIN_DOC_TABLE_ROWS_112}: пол стоит "
        "ровно на замере, поэтому снятая, лишняя или переименованная строка красит CI"
    )
    ожидаемые = {
        "сетевых запретов импорта": len(NETWORK_IMPORT_BANS_107),
        "текстовых запретов подмены": len(SOURCE_STUB_BANS_107),
        "высказываний в проверке подмены источника": MIN_STUB_CHECK_ASSERTS_107,
        "подписей колонок ревизии": MIN_REVISION_COLUMN_COMMENTS,
        "границ, переведённых на равенство": len(EQUALITY_FLOORS_112),
        "вложенных обёрток значений у носителей": MAX_NESTED_VALUE_WRAPPERS_112,
        "отметок оформления": MIN_ADR_112_MARKERS,
        "проверок гейта": len(_gate_checks()),
    }
    assert sorted(ожидаемые) == sorted(
        DOC_CELLS_112
    ), f"перечень сверяемых клеток разошёлся: {sorted(set(ожидаемые) ^ set(DOC_CELLS_112))}"
    for имя, значение in sorted(ожидаемые.items()):
        числа = строки.get(имя)
        assert числа is not None, f"в таблице границ нет строки «{имя}»"
        assert (
            len(числа) == 1
        ), f"клетка «{имя}» обязана называть ровно одно выделенное число, получено {числа}"
        assert числа[0] == значение, f"клетка «{имя}» называет {числа[0]}, а код держит {значение}"
    лишние = sorted(set(строки) - set(ожидаемые))
    assert not лишние, f"в таблице границ появились клетки вне закрытого перечня: {лишние}"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
