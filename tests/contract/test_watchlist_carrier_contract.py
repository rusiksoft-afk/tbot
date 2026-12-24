"""Границы носителя строк набора наблюдения (TZ §4.3, страница §9.3 п. 18, `T-208` срез `R1`).

Основание — `docs/adr/ADR-132-watchlist-rows-carrier-pair-constraint-and-cascade-entry-gate.md`.

Смысл носителя:

1. **Пару «учётная запись + инструмент» держит ограничение базы.** Повторная доставка того же
   инструмента читается вердиктом `WATCHLIST_ENTRY_KEPT` от оператора
   `ON CONFLICT ON CONSTRAINT uq_watchlist_user_id_uid DO NOTHING`, а не вторым рядом и не
   проверкой в слое: между проверкой и оператором два сеанса плодят дубль (живая проба гонки).
2. **Момент добавления выставляет приложение.** У `added_at` нет заводского `now()`, и сам
   носитель время не берёт (ни `now`, ни `utcnow`, ни `func.now`): иначе «когда я внёс инструмент»
   стало бы временем прогона, а повтор доставки переснял бы тело ряда.
3. **Снятие наблюдения — законная операция**, поэтому отношение НЕ входит в реестр append-only, а
   права приложения — явные `SELECT/INSERT/UPDATE/DELETE` (п. 3.7 `deploy/postgres/roles.sql`),
   `TRUNCATE` не выдаётся.
4. **Журнала у среза нет.** Имя `§8.7` не заводится: `packages/identity/audit.py` сверяется с
   текстом ТЗ **в обе стороны** (`ADR-094`, `ADR-113`), поэтому реестр остаётся 43 имени, а
   живая половина обязана показать пустой перечень строк журнала, называющих наблюдение.

Гейт сверяет имена охран носителя имён с DDL ревизии `0018` и с моделью; держит закрытые составы
слов отказа, вердиктов и причин (снятое или переадресованное слово красит контракт, а не
поведение); держит цель `ON CONFLICT`, возвращающие операторы и запрет `rowcount`; держит
запрет на самовывод момента и порядок моментных ветвей; держит команду и порядок исполняемого
шага job'а `миграции`; держит пять контрольных значений копии, раздачу прав п. 3.7 и отсутствие
второй раздачи; держит числа обеих половин равенством. Числа границ перечислены таблицей раздела
4 оформления `ADR-132` и сверяются с константами гейта в обе стороны: пропажа строки таблицы,
её дубль или расхождение числа красят контракт.
"""

from __future__ import annotations

import ast
import pathlib
import re
import tomllib
from typing import Final

from packages.identity.audit import AUDIT_ACTIONS
from packages.storage import watchlist_names, watchlist_store
from packages.storage.base import APPEND_ONLY_TABLES

ROOT: Final = pathlib.Path(__file__).resolve().parents[2]

# --- файлы среза ----------------------------------------------------------------

SLICE_FILES_132: Final[tuple[str, ...]] = (
    "packages/storage/watchlist_names.py",
    "packages/storage/watchlist_store.py",
    "migrations/versions/0018_watchlist_rows.py",
    "tests/unit/test_watchlist_store.py",
    "tests/integration/test_watchlist_db.py",
    "tests/contract/test_watchlist_carrier_contract.py",
)
MIN_WL_SLICE_FILES: Final = 6

ADR_132_FILE: Final = (
    "docs/adr/" "ADR-132-watchlist-rows-carrier-pair-constraint-and-cascade-entry-gate.md"
)
ADR_132_MARKERS_132: Final[tuple[str, ...]] = (
    "packages/storage/watchlist_names.py",
    "packages/storage/watchlist_store.py",
    "migrations/versions/0018_watchlist_rows.py",
    "deploy/postgres/roles.sql",
    "deploy/backup/control_queries.toml",
    ".github/workflows/ci.yml",
    "uq_watchlist_user_id_uid",
    "ON DELETE CASCADE",
    "ix_watchlist_user_id_added_at",
    "WATCHLIST_ENTRY_KEPT",
)
MIN_ADR_132_MARKERS: Final = 10
MIN_ADR_132_SELF_MARKS: Final = 40

# --- модуль имён и имена охран ---------------------------------------------------

NAMES_MODULE_ALL_132: Final[tuple[str, ...]] = (
    "WATCHLIST_RELATION_NAME",
    "WATCHLIST_PRIMARY_KEY_NAME",
    "WATCHLIST_PAIR_UNIQUE_NAME",
    "WATCHLIST_USER_FK_NAME",
    "WATCHLIST_UID_CHECK_NAME",
    "WATCHLIST_UID_CHECK_TEXT",
    "WATCHLIST_ADDED_AT_INDEX_NAME",
    "WATCHLIST_GUARD_NAMES",
)
MIN_WL_NAMES_ALL: Final = 8

WL_RELATION_NAME: Final = "watchlist"
WL_PAIR_UNIQUE_NAME: Final = "uq_watchlist_user_id_uid"
WL_READ_INDEX_NAME: Final = "ix_watchlist_user_id_added_at"
WL_UID_CHECK_TEXT: Final = "uid <> ''"
WL_DDL_GUARD_NAMES_132: Final[tuple[str, ...]] = (
    "pk_watchlist",
    "uq_watchlist_user_id_uid",
    "fk_watchlist_user_id_users",
    "ck_watchlist_uid_not_blank",
)
WL_MODEL_GUARD_MARKS_132: Final[tuple[str, ...]] = (
    "uq_watchlist_user_id_uid",
    "fk_watchlist_user_id_users",
    "ck_watchlist_uid_not_blank",
    "ix_watchlist_user_id_added_at",
    "uid <> ''",
)
MIN_WL_DDL_GUARDS: Final = 4
MIN_WL_MODEL_GUARD_MARKS: Final = 5

# --- слова, вердикты, причины -----------------------------------------------------

WL_WORDS_132: Final[frozenset[str]] = frozenset(
    {
        "WATCHLIST_ABSENT_PAIR_NO_ROW",
        "WATCHLIST_ACCOUNT_ROW_ABSENT",
        "WATCHLIST_ADDED_NEW_ROW",
        "WATCHLIST_ARG_ACCOUNT_FORM",
        "WATCHLIST_ARG_LIMIT_FORM",
        "WATCHLIST_ARG_LIMIT_RANGE",
        "WATCHLIST_ARG_MOMENT_MISSING",
        "WATCHLIST_ARG_MOMENT_NOT_AWARE",
        "WATCHLIST_ARG_MOMENT_NOT_DATETIME",
        "WATCHLIST_ARG_UID_BLANK",
        "WATCHLIST_ARG_UID_FORM",
        "WATCHLIST_CONSTRAINT_UNRECOGNIZED",
        "WATCHLIST_ENTRY_ADDED",
        "WATCHLIST_ENTRY_KEPT",
        "WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN",
        "WATCHLIST_KEPT_SAME_BODY",
        "WATCHLIST_PAIR_CONFLICT_AT_OPERATOR",
        "WATCHLIST_PAIR_ROWS_MULTIPLIED",
        "WATCHLIST_READ_FAILED",
        "WATCHLIST_READ_ROW_FORM",
        "WATCHLIST_READ_ROW_OWNER_DIVERGED",
        "WATCHLIST_READ_ROW_UID_BLANK",
        "WATCHLIST_REMOVED_EXISTING_ROW",
        "WATCHLIST_REMOVE_ROW_STILL_THERE",
        "WATCHLIST_ROW_ABSENT",
        "WATCHLIST_ROW_BODY_DIVERGED",
        "WATCHLIST_ROW_ID_CONFLICT",
        "WATCHLIST_ROW_REMOVED",
        "WATCHLIST_ROW_UID_BLANK",
        "WATCHLIST_ROW_VANISHED",
        "WATCHLIST_WRITE_COUNT_DIVERGED",
        "WATCHLIST_WRITE_FAILED",
        "WATCHLIST_WRITE_OUTCOME_FORM",
    }
)
MIN_WL_WORDS: Final = 33

WL_REFUSALS_132: Final[frozenset[str]] = frozenset(
    {
        "WATCHLIST_ARG_ACCOUNT_FORM",
        "WATCHLIST_ARG_UID_FORM",
        "WATCHLIST_ARG_UID_BLANK",
        "WATCHLIST_ARG_MOMENT_MISSING",
        "WATCHLIST_ARG_MOMENT_NOT_DATETIME",
        "WATCHLIST_ARG_MOMENT_NOT_AWARE",
        "WATCHLIST_ACCOUNT_ROW_ABSENT",
        "WATCHLIST_ROW_UID_BLANK",
        "WATCHLIST_ROW_ID_CONFLICT",
        "WATCHLIST_PAIR_CONFLICT_AT_OPERATOR",
        "WATCHLIST_WRITE_COUNT_DIVERGED",
        "WATCHLIST_ROW_VANISHED",
        "WATCHLIST_PAIR_ROWS_MULTIPLIED",
        "WATCHLIST_REMOVE_ROW_STILL_THERE",
        "WATCHLIST_ROW_BODY_DIVERGED",
        "WATCHLIST_WRITE_OUTCOME_FORM",
        "WATCHLIST_CONSTRAINT_UNRECOGNIZED",
        "WATCHLIST_WRITE_FAILED",
        "WATCHLIST_ARG_LIMIT_FORM",
        "WATCHLIST_ARG_LIMIT_RANGE",
        "WATCHLIST_READ_ROW_UID_BLANK",
        "WATCHLIST_READ_ROW_OWNER_DIVERGED",
        "WATCHLIST_READ_ROW_FORM",
        "WATCHLIST_READ_FAILED",
    }
)
MIN_WL_REFUSALS: Final = 24
MIN_WL_WRITE_REFUSALS: Final = 18
MIN_WL_READ_REFUSALS: Final = 9

WL_SHARED_REFUSALS_132: Final[frozenset[str]] = frozenset(
    {
        "WATCHLIST_ARG_ACCOUNT_FORM",
        "WATCHLIST_ARG_UID_FORM",
        "WATCHLIST_ARG_UID_BLANK",
    }
)
MIN_WL_SHARED_REFUSALS: Final = 3

WL_REFUSAL_KIND_VALUES_132: Final[frozenset[str]] = frozenset({"чтение", "запись"})
MIN_WL_REFUSAL_KIND_VALUES: Final = 2

WL_VERDICT_VALUES_132: Final[tuple[str, ...]] = (
    "WATCHLIST_ENTRY_ADDED",
    "WATCHLIST_ENTRY_KEPT",
    "WATCHLIST_ROW_REMOVED",
    "WATCHLIST_ROW_ABSENT",
)
MIN_WL_VERDICTS: Final = 4

WL_REASON_VALUES_132: Final[tuple[str, ...]] = (
    "WATCHLIST_ADDED_NEW_ROW",
    "WATCHLIST_KEPT_SAME_BODY",
    "WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN",
    "WATCHLIST_REMOVED_EXISTING_ROW",
    "WATCHLIST_ABSENT_PAIR_NO_ROW",
)
MIN_WL_REASONS: Final = 5

WL_VERDICT_REASON_PAIRS_132: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    ("WATCHLIST_ENTRY_ADDED", ("WATCHLIST_ADDED_NEW_ROW",)),
    (
        "WATCHLIST_ENTRY_KEPT",
        ("WATCHLIST_KEPT_SAME_BODY", "WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN"),
    ),
    ("WATCHLIST_ROW_REMOVED", ("WATCHLIST_REMOVED_EXISTING_ROW",)),
    ("WATCHLIST_ROW_ABSENT", ("WATCHLIST_ABSENT_PAIR_NO_ROW",)),
)
MIN_WL_VERDICT_REASON_PAIRS: Final = 4

WL_GUARD_WORD_PAIRS_132: Final[tuple[tuple[str, str], ...]] = (
    ("ck_watchlist_uid_not_blank", "WATCHLIST_ROW_UID_BLANK"),
    ("fk_watchlist_user_id_users", "WATCHLIST_ACCOUNT_ROW_ABSENT"),
    ("pk_watchlist", "WATCHLIST_ROW_ID_CONFLICT"),
)
MIN_WL_GUARD_PAIRS: Final = 3

WL_SQLSTATE_VALUES_132: Final[frozenset[str]] = frozenset({"23502", "23503", "23505", "23514"})
MIN_WL_SQLSTATES: Final = 4

WL_MOMENT_GUARD_ORDER_132: Final[tuple[str, ...]] = (
    "WATCHLIST_ARG_MOMENT_MISSING",
    "WATCHLIST_ARG_MOMENT_NOT_DATETIME",
    "WATCHLIST_ARG_MOMENT_NOT_AWARE",
)
WL_MOMENT_BRANCH_WORDS_132: Final[tuple[str, ...]] = (
    "WATCHLIST_ARG_MOMENT_MISSING",
    "WATCHLIST_ARG_MOMENT_NOT_DATETIME",
    "WATCHLIST_ARG_MOMENT_NOT_DATETIME",
    "WATCHLIST_ARG_MOMENT_NOT_AWARE",
)
MIN_WL_MOMENT_WORDS: Final = 3
MIN_WL_TZINFO_SITES: Final = 2

# --- колонки, операторы, места отказа --------------------------------------------

WL_BODY_COLUMNS_132: Final[tuple[str, ...]] = ("user_id", "uid", "added_at")
WL_KEY_COLUMNS_132: Final[tuple[str, ...]] = ("user_id", "uid")
WL_ORDER_COLUMNS_132: Final[tuple[str, ...]] = ("added_at", "id")
MIN_WL_BODY_COLUMNS: Final = 3
MIN_WL_KEY_COLUMNS: Final = 2
MIN_WL_ORDER_COLUMNS: Final = 2

CONFLICT_TARGET_WRITING_132: Final = (
    ".on_conflict_do_nothing(constraint=WATCHLIST_PAIR_CONFLICT_TARGET_TEXT)"
)
BARE_CONFLICT_WRITING_132: Final = ".on_conflict_do_nothing()"
DO_UPDATE_WRITING_132: Final = "on_conflict_do_update"
MESSAGE_READING_132: Final = 'getattr(diag, "message_default"'
MIN_WL_CONFLICT_TARGETS: Final = 1
MIN_WL_RETURNING_SITES: Final = 3
MIN_WL_INSERT_BUILDERS: Final = 1
MIN_WL_DELETE_BUILDERS: Final = 1

WL_BUILDERS_132: Final[tuple[str, ...]] = (
    "watchlist_insert_statement",
    "watchlist_pair_statement",
    "watchlist_pair_count_statement",
    "watchlist_remove_statement",
    "watchlist_rows_statement",
)
WL_VERBS_132: Final[tuple[str, ...]] = (
    "add_watchlist_entry",
    "count_watchlist_rows",
    "remove_watchlist_entry",
    "watchlist_rows",
)
WL_BUILDER_CALLERS_135: Final[dict[str, tuple[str, ...]]] = {
    "watchlist_insert_statement": ("add_watchlist_entry",),
    "watchlist_pair_count_statement": ("_pair_row_count",),
    "watchlist_pair_statement": ("_read_pair",),
    "watchlist_remove_statement": ("remove_watchlist_entry",),
    "watchlist_rows_statement": ("count_watchlist_rows", "watchlist_rows"),
}
#: Тексты `where`/`order_by`/`limit`/`values`/`on_conflict`/`returning`
#: сборщиков — второй независимый счёт через
#: `ast.unparse` (приём `LINK_TEXTS_111` из `ADR-111`): перестановка
#: операндов и переворот знака внутри предикатов
#: красят состав (ряды `Z0002`…`Z0012`, `K0012`…`K0015`, `K0027`
#: матрицы `ADR-135`).
WL_PREDICATE_TEXTS_135: Final[tuple[str, ...]] = (
    "watchlist_insert_statement|on_conflict_do_nothing|",
    "watchlist_insert_statement|returning|WatchlistRecord.id",
    "watchlist_insert_statement|values|",
    "watchlist_pair_count_statement|where|WatchlistRecord.user_id == user_id,WatchlistRecord.uid == uid",
    "watchlist_pair_statement|where|WatchlistRecord.user_id == user_id,WatchlistRecord.uid == uid",
    "watchlist_remove_statement|returning|WatchlistRecord.id",
    "watchlist_remove_statement|where|WatchlistRecord.user_id == user_id,WatchlistRecord.uid == uid",
    "watchlist_rows_statement|limit|limit",
    "watchlist_rows_statement|order_by|WatchlistRecord.added_at.asc(),WatchlistRecord.id.asc()",
    "watchlist_rows_statement|where|WatchlistRecord.user_id == user_id",
)
#: Порядок и состав охран ревизии `0018`, как их
#: печатает разбор (ряд `X0002`).
WL_DDL_ORDER_135: Final[tuple[str, ...]] = (
    "pk_watchlist",
    "uq_watchlist_user_id_uid",
    "fk_watchlist_user_id_users",
    "ck_watchlist_uid_not_blank",
)
#: Числа границы окна чтения — второй счёт
#: литералом из дерева (ряды `M0001`/`M0003`).
WL_ROWS_LIMIT_VALUES_135: Final[tuple[int, int]] = (200, 1)


MIN_WL_BUILDERS: Final = 5
MIN_WL_VERBS: Final = 4
MIN_WL_CONSTRAINT_FALLBACK_WORDS: Final = 2

WL_RAISE_SITES_132: Final[dict[str, int]] = {
    "_require_account": 1,
    "_require_uid": 2,
    "_require_moment": 4,
    "_require_limit": 2,
    "_entry_of": 3,
    "_pair_row_count": 1,
    "add_watchlist_entry": 7,
    "remove_watchlist_entry": 4,
    "watchlist_rows": 1,
    "count_watchlist_rows": 1,
    "_read_pair": 2,
}
MIN_WL_RAISE_FUNCTIONS: Final = 11
MIN_WL_RAISE_CALLS: Final = 28

# --- публичная поверхность -------------------------------------------------------

WL_PUBLIC_CALLABLES_132: Final[frozenset[str]] = frozenset(
    {
        "WatchlistDataError",
        "WatchlistEntry",
        "WatchlistSetupError",
        "WatchlistWrite",
        "add_watchlist_entry",
        "count_watchlist_rows",
        "remove_watchlist_entry",
        "watchlist_insert_statement",
        "watchlist_pair_count_statement",
        "watchlist_pair_statement",
        "watchlist_remove_statement",
        "watchlist_rows",
        "watchlist_rows_statement",
    }
)
MIN_WL_STORE_ALL_NAMES: Final = 71
MIN_WL_PUBLIC_CALLABLES: Final = 13
MIN_WL_STORE_LINES: Final = 985

# --- половины доказательств ------------------------------------------------------

LIVE_PROBE_NAMES_132: Final[tuple[str, ...]] = (
    "test_форма_отношения_колонки_типы_и_отсутствие_заводских_значений",
    "test_охраны_стоят_в_каталоге_под_именами_из_носителя",
    "test_порядок_колонок_пары_первичного_ключа_и_индекса_мерится_вторым_счётом",
    "test_ссылка_на_учётную_запись_держит_cascade_это_названное_отступление",
    "test_пустой_uid_отвергает_база_именем_охраны",
    "test_второго_ряда_одной_пары_база_не_даёт_именем_ограничения",
    "test_наблюдения_без_учётной_записи_база_не_принимает",
    "test_разные_учётные_записи_добавляют_один_и_тот_же_инструмент",
    "test_добавление_рядом_одного_вызова_и_перечитка_носителем",
    "test_повтор_доставки_той_же_пары_не_плодит_дублей_и_не_двигает_момент",
    "test_гонка_двух_сеансов_не_плодит_второго_ряда",
    "test_снятие_наблюдения_снимает_ряд_и_называет_его_тело",
    "test_снятие_несуществующей_пары_вердикт_а_не_отказ",
    "test_добавление_без_учётной_записи_отсекается_слоем_до_оператора",
    "test_носитель_отсекает_кривые_аргументы_до_обращения_к_базе",
    "test_набор_одной_записи_не_виден_другой_и_читается_по_моменту",
    "test_агрегатный_счёт_носителя_сходится_с_счётом_базы",
    "test_архивация_учётной_записи_набор_не_снимает",
    "test_удаление_учётной_записи_снимает_набор_каскадом",
    "test_набор_правит_роль_приложения_четырьмя_глаголами_без_усечения",
    "test_носитель_не_правит_журнал_и_отношение_не_append_only",
    "test_повторный_roles_sql_ролью_владельцем_не_теряет_раздачи",
    "test_модель_номера_и_колонки_совпадают_с_каталогом",
)
MIN_WL_LIVE_TESTS: Final = 23
MIN_WL_LIVE_ASSERTS: Final = 108
MIN_WL_UNIT_TESTS: Final = 51
MIN_WL_UNIT_ASSERTS: Final = 178

WL_LIVE_MARKS_132: Final[dict[str, int]] = {
    "SET ROLE": 4,
    "confdeltype": 4,
    "pg_attribute": 5,
    "pg_index": 4,
    "pg_constraint": 7,
    "conkey": 3,
    "indkey": 3,
    "TRUNCATE": 2,
    "42501": 3,
    "_watchlist_journal_rows": 3,
    "ON CONFLICT ON CONSTRAINT": 2,
    "_ROLES_SQL": 3,
    "_APP_ROLE": 6,
}
MIN_WL_LIVE_MARK_NAMES: Final = 13

WL_UNIT_MARKS_132: Final[dict[str, int]] = {
    "ON CONFLICT ON CONSTRAINT": 1,
    "RETURNING watchlist.id": 2,
    "WATCHLIST_ENTRY_ADDED": 3,
    "WATCHLIST_ENTRY_KEPT": 6,
    "WATCHLIST_PAIR_CONFLICT_AT_OPERATOR": 3,
    "WATCHLIST_PAIR_ROWS_MULTIPLIED": 3,
    "WATCHLIST_PAIR_UNIQUE_NAME": 4,
    "WATCHLIST_ROW_REMOVED": 2,
    "count_watchlist_rows": 2,
    "WatchlistSetupError": 13,
    "WatchlistDataError": 26,
    "added_at": 30,
}
MIN_WL_UNIT_MARKS: Final = 12

# --- ряды матрицы `ADR-135`, закрытые срезом `ADR-136` ----------------------------
#
# Остаток `ADR-135` п. 10 называл одиннадцать зелёных рядов самого носителя: оба
# `except`-блока глагола снятия и ассерт отката в ветви расхождения счётчиков вставки.
# Срез закрывает семь из них оффлайн-пробами и держателями; носитель при этом не
# правился (запасные написания имени охраны живы и держатся пробами, а не сняты).

#: Пары «файл проверок ↔ имя пробы», закрывающей названный ряд матрицы `ADR-135`
#: (приём `LINK_PROBE_SITES_111` `ADR-111`, `ADR-115`): пропажа пробы красит контракт.
WL_FINDING_PROBE_SITES_136: Final[tuple[tuple[str, str], ...]] = (
    (
        "tests/unit/test_watchlist_store.py",
        "test_отказ_базы_при_снятии_разбирается_той_же_точкой_и_откатывает_попытку",
    ),
    (
        "tests/unit/test_watchlist_store.py",
        "test_счётчик_говорит_ряд_есть_а_перечитка_показала_пустоту",
    ),
    (
        "tests/unit/test_watchlist_store.py",
        "test_отказ_базы_без_охраны_называет_оператор_а_не_чтение",
    ),
)
MIN_WL_FINDING_PROBE_SITES: Final = 3

#: Какое слово носителя обязана произносить каждая названная проба: ряд закрыт только
#: тогда, когда проба читает именно это слово (иначе краснеет любой отказ другого рода).
WL_FINDING_WORD_CLAIMS_136: Final[tuple[tuple[str, str], ...]] = (
    (
        "test_отказ_базы_при_снятии_разбирается_той_же_точкой_и_откатывает_попытку",
        "WATCHLIST_ACCOUNT_ROW_ABSENT",
    ),
    ("test_счётчик_говорит_ряд_есть_а_перечитка_показала_пустоту", "WATCHLIST_ROW_VANISHED"),
    ("test_отказ_базы_без_охраны_называет_оператор_а_не_чтение", "WATCHLIST_WRITE_FAILED"),
)
MIN_WL_FINDING_WORD_CLAIMS: Final = 3

#: Сколько свидетелей отката (`rollbacks == 1`) обязано стоять внутри названных проб:
#: ровно три — по одному на каждую пробу, которая держит снятый `session.rollback()`
#: (ряды `X0020` и `X0036` матрицы `ADR-135` плюс соседняя ветвь отказа базы у вставки).
MIN_WL_FINDING_ROLLBACK_WITNESSES: Final = 3

#: Предпосылка названной эквивалентности ряда `B0007` (перевод `and` → `or` в предикате
#: «охрана знакома и у неё есть слово»): перечни имён охран и имён их слов совпадают,
#: поэтому второй операнд связки не может отсечь ничего. Перевод любого из двух множеств
#: красит и этот держатель, и матрицу.
MIN_WL_GUARD_NAME_SETS: Final = 2

#: Разбор отказа базы обязаны вызывать оба `except` глагола снятия (по имени охраны и по
#: коду состояния), а не один: иначе снятый вызов в ветви `DBAPIError` (ряд `X0037`)
#: оставался бы нечем не измерен. Реестр мест вызова держит шесть функций и восемь точек
#: (замер дерева носителя).
WL_DB_ERROR_CALL_SITES_136: Final[tuple[tuple[str, int], ...]] = (
    ("_pair_row_count", 1),
    ("add_watchlist_entry", 2),
    ("remove_watchlist_entry", 2),
    ("watchlist_rows", 1),
    ("count_watchlist_rows", 1),
    ("_read_pair", 1),
)
MIN_WL_DB_ERROR_CALL_FUNCTIONS: Final = 6
MIN_WL_DB_ERROR_CALLS: Final = 8

#: Оба запасных написания пустого имени охраны обязаны остаться в носителе (замер — две
#: точки: ветвь известного кода состояния и запасная ветвь): снятая клетка имени (ряд
#: `B0012`) обязана красить и оффлайн-пробу, и этот держатель.
WL_CONSTRAINT_FALLBACK_TEXT_136: Final = "без имени"
MIN_WL_CONSTRAINT_FALLBACK_SITES: Final = 2

# --- ряды матрицы `ADR-135`, закрытые срезом `ADR-137` ----------------------------
#
# Остаток `ADR-136` раздел 4 называл три зелёных контрольных ряда самого носителя:
# `Z0002` (`pairs == 0` в ветви «пары нет»), `Z0008` (`self.verdict ==
# WATCHLIST_ROW_ABSENT` в охране формы вердикта) и `Z0011` (`before.added_at ==
# moment` в ветви «повтор доставки с тем же телом»). Обе оффлайн-ноги на этих рядах
# зелёные: перестановка операндов равенства не меняет ответа слоя, и проба этого не
# замечает (прецедент `Z0126` `ADR-120` — там ноги тоже не держали такие сравнения
# текстовым реестром). Ответ держит нога-гейт: закрытый эталон начертаний (приём
# `LINK_TEXTS_111` `ADR-111`, `WL_PREDICATE_TEXTS_135` `ADR-135`, красный `Z710`
# `ADR-108`).

#: Начертания всех сравнений носителя с одной операцией `==`, ключом «функция ↔
#: начертание по `ast.unparse`» (мультимножество в порядке сортировки). Замер дерева
#: носителя — **12** сравнений: одиннадцать из них — ряды `Z` перечня матрицы
#: (`Z0002`…`Z0012`), двенадцатое (`after.body() == (account, ident, moment)`)
#: перечень не перечнялся и закрывается этим же реестром.
WL_STORE_EQ_WRITINGS_137: Final[tuple[str, ...]] = (
    "__post_init__|self.verdict == WATCHLIST_ROW_ABSENT",
    "_db_error_words|constraint == WATCHLIST_PAIR_UNIQUE_NAME",
    "add_watchlist_entry|after.body() == (account, ident, moment)",
    "add_watchlist_entry|before.added_at == moment",
    "add_watchlist_entry|pairs == 0",
    "watchlist_pair_count_statement|WatchlistRecord.uid == uid",
    "watchlist_pair_count_statement|WatchlistRecord.user_id == user_id",
    "watchlist_pair_statement|WatchlistRecord.uid == uid",
    "watchlist_pair_statement|WatchlistRecord.user_id == user_id",
    "watchlist_remove_statement|WatchlistRecord.uid == uid",
    "watchlist_remove_statement|WatchlistRecord.user_id == user_id",
    "watchlist_rows_statement|WatchlistRecord.user_id == user_id",
)
MIN_WL_EQ_WRITINGS: Final = 12

#: Три начертания, которые закрывают названные зелёные ряды `ADR-136` (раздел 4):
#: реестр не вправе их потерять — снятая клетка красит и этот держатель, и матрицу.
WL_GREEN_EQ_WRITINGS_137: Final[tuple[str, ...]] = (
    "__post_init__|self.verdict == WATCHLIST_ROW_ABSENT",
    "add_watchlist_entry|before.added_at == moment",
    "add_watchlist_entry|pairs == 0",
)
MIN_WL_EQ_ROWS_NAMED: Final = 3

#: Независимых счётов начертаний два: обход `ast.walk` по областям и итеративный спуск
#: со стеком, который `ast.walk` не использует вовсе (приём «два счётчика сходятся
#: числом» `ADR-134`, второй независимый счёт `ADR-111`).
MIN_WL_EQ_COUNTS: Final = 2

#: Двух помощников счёта обязано быть ровно два, и оба обязаны вызываться из проверяющей
#: функции: подмена `second = first` (или второй счёт тем же помощником) оставляла бы данные
#: равными, а счётцы переставали бы быть независимыми. Ни один класс подмен водителя матрицы
#: не правит правую часть присваивания, поэтому дыру закрывает структурная охрана самого
#: гейта (`ADR-137` раздел 1.1, находка волны 139).
MIN_WL_EQ_HELPERS: Final = 2
_EQ_WALK_HELPER: Final = "_eq_writings_walk"
_EQ_DESCENT_HELPER: Final = "_eq_writings_descent"

# --- шаг job'а «миграции» --------------------------------------------------------

WL_STEP_MARKER_132: Final = "строки набора наблюдения читаются живой базой"
WL_STEP_COMMAND_132: Final = "python -m pytest tests/integration/test_watchlist_db.py -q -rs"
WL_STEP_NAME_MARKS_132: Final[tuple[str, ...]] = ("ADR-132", "T-208 R1", "§4.3")
WL_STEP_PREDECESSOR_132: Final = "единственный ряд рубильника с колонкой уровня на живой базе"
WL_STEP_SUCCESSOR_132: Final = "подтверждения оператора закрывают предупреждения на живой базе"
MIN_WL_STEP_NAME_MARKS: Final = 3

# --- права и контрольные значения копий ------------------------------------------

WL_GRANT_LINE_132: Final = "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE watchlist TO tbot_app;"
WL_GRANT_VERBS_132: Final[tuple[str, ...]] = ("SELECT", "INSERT", "UPDATE", "DELETE")
WL_ROLES_SECTION_MARKS_132: Final[tuple[str, ...]] = (
    "ADR-132",
    "packages/storage/watchlist_store.py",
    "uq_watchlist_user_id_uid",
)
MIN_WL_GRANT_VERBS: Final = 4
MIN_WL_ROLES_SECTION_MARKS: Final = 3

WL_CONTROL_VALUES_132: Final[tuple[tuple[str, str], ...]] = (
    ("watchlist_pair_key", "hard"),
    ("watchlist_checks", "hard"),
    ("watchlist_read_index", "hard"),
    ("watchlist_count", "advisory"),
    ("watchlist_last_moment", "advisory"),
)
WL_CONTROL_HARD_NAMES_132: Final[tuple[str, ...]] = (
    "watchlist_pair_key",
    "watchlist_checks",
    "watchlist_read_index",
)
WL_CONTROL_ADVISORY_NAMES_132: Final[tuple[str, ...]] = (
    "watchlist_count",
    "watchlist_last_moment",
)
MIN_WL_CONTROL_VALUES: Final = 5
MIN_WL_CONTROL_HARD: Final = 3
MIN_WL_CONTROL_ADVISORY: Final = 2
MIN_WL_CONTROL_REGISTRY: Final = 59

MIN_WL_AUDIT_ACTIONS: Final = 43
MIN_WL_APPEND_ONLY_NAMES: Final = 6

# --- собственные счётцы гейта ----------------------------------------------------

WL_GATE_COUNTER_NAMES_132: Final[tuple[str, ...]] = (
    "MIN_WL_GATE_CHECKS",
    "MIN_WL_GATE_ASSERTS",
)
MIN_WL_GATE_COUNTER_NAMES: Final = 2
MIN_WL_GATE_CHECKS: Final = 24
MIN_WL_GATE_ASSERTS: Final = 269

# --- таблица границ оформления ---------------------------------------------------

FLOOR_FORMS_132: Final[frozenset[str]] = frozenset(
    {
        "MIN_WL_SLICE_FILES",
        "MIN_ADR_132_MARKERS",
        "MIN_ADR_132_SELF_MARKS",
        "MIN_WL_NAMES_ALL",
        "MIN_WL_DDL_GUARDS",
        "MIN_WL_MODEL_GUARD_MARKS",
        "MIN_WL_WORDS",
        "MIN_WL_REFUSALS",
        "MIN_WL_WRITE_REFUSALS",
        "MIN_WL_READ_REFUSALS",
        "MIN_WL_SHARED_REFUSALS",
        "MIN_WL_REFUSAL_KIND_VALUES",
        "MIN_WL_VERDICTS",
        "MIN_WL_REASONS",
        "MIN_WL_VERDICT_REASON_PAIRS",
        "MIN_WL_GUARD_PAIRS",
        "MIN_WL_SQLSTATES",
        "MIN_WL_MOMENT_WORDS",
        "MIN_WL_TZINFO_SITES",
        "MIN_WL_BODY_COLUMNS",
        "MIN_WL_KEY_COLUMNS",
        "MIN_WL_ORDER_COLUMNS",
        "MIN_WL_CONFLICT_TARGETS",
        "MIN_WL_RETURNING_SITES",
        "MIN_WL_INSERT_BUILDERS",
        "MIN_WL_DELETE_BUILDERS",
        "MIN_WL_CONSTRAINT_FALLBACK_WORDS",
        "MIN_WL_RAISE_FUNCTIONS",
        "MIN_WL_RAISE_CALLS",
        "MIN_WL_STORE_ALL_NAMES",
        "MIN_WL_PUBLIC_CALLABLES",
        "MIN_WL_STORE_LINES",
        "MIN_WL_LIVE_TESTS",
        "MIN_WL_LIVE_ASSERTS",
        "MIN_WL_UNIT_TESTS",
        "MIN_WL_UNIT_ASSERTS",
        "MIN_WL_LIVE_MARK_NAMES",
        "MIN_WL_UNIT_MARKS",
        "MIN_WL_STEP_NAME_MARKS",
        "MIN_WL_GRANT_VERBS",
        "MIN_WL_ROLES_SECTION_MARKS",
        "MIN_WL_CONTROL_VALUES",
        "MIN_WL_CONTROL_HARD",
        "MIN_WL_CONTROL_ADVISORY",
        "MIN_WL_CONTROL_REGISTRY",
        "MIN_WL_AUDIT_ACTIONS",
        "MIN_WL_APPEND_ONLY_NAMES",
        "MIN_WL_GATE_COUNTER_NAMES",
        "MIN_WL_GATE_CHECKS",
        "MIN_WL_GATE_ASSERTS",
    }
)
MIN_WL_FLOOR_ROWS: Final = 50

#: Границы, введённые этим срезом: их держатель читает таблицу оформления `ADR-136`,
#: а не таблицу `ADR-132` (приём `_doc_floor_mismatches_118` `ADR-118` — один гейт
#: читает таблицы двух оформлений).
ADR_136_FILE: Final = (
    "docs/adr/ADR-136-watchlist-carrier-green-row-closure-and-fallback-name-holder-gate.md"
)
FLOOR_FORMS_136: Final[frozenset[str]] = frozenset(
    {
        "MIN_WL_FINDING_PROBE_SITES",
        "MIN_WL_FINDING_WORD_CLAIMS",
        "MIN_WL_FINDING_ROLLBACK_WITNESSES",
        "MIN_WL_GUARD_NAME_SETS",
        "MIN_WL_DB_ERROR_CALL_FUNCTIONS",
        "MIN_WL_DB_ERROR_CALLS",
        "MIN_WL_CONSTRAINT_FALLBACK_SITES",
        "MIN_WL_FLOOR_REPORT_FIELDS",
        "MIN_WL_GATE_FLOOR_VALUES",
    }
)
MIN_WL_FLOOR_ROWS_136: Final = 9

#: Оформление этого среза: его таблица границ читается тем же разбором, что таблицы
#: `ADR-132` и `ADR-136` (приём `_doc_floor_mismatches_118` `ADR-118` — один гейт
#: читает таблицы трёх оформлений).
ADR_137_FILE: Final = (
    "docs/adr/" "ADR-137-watchlist-carrier-equality-writing-two-count-holders-and-resweep-gate.md"
)
FLOOR_FORMS_137: Final[frozenset[str]] = frozenset(
    {
        "MIN_WL_EQ_WRITINGS",
        "MIN_WL_EQ_ROWS_NAMED",
        "MIN_WL_EQ_COUNTS",
        "MIN_WL_FLOOR_ROWS_137",
        "MIN_WL_EQ_HELPERS",
    }
)
MIN_WL_FLOOR_ROWS_137: Final = 5

#: Полей в докладе о расхождении таблицы границ с константой гейта: имя, число таблицы,
#: число гейта. Кортеж строится **по всем** строкам таблицы, а форма сверяется равенством:
#: пустой список расхождений не делает форму проверяемой, и снятый элемент кортежа
#: проходил молча (ряды `C` матрицы этой проверки; приём `ADR-118` `K248` — стража
#: переведена с «не меньше» на «ровно», и `ADR-112` — граница держится равенством).
#: Само поле «расходящиеся» выбирается из тех же кортежей **имённой раскладкой**
#: (`for _name, doc_value, gate_value in reported`), а не подстрочным номером: сдвиг
#: номера (`row[1]` → `row[2]`) обессмыслил бы сравнение, оставив ряд зелёным — этот
#: пробел закрыт раскладкой (тот же род находки, что `ADR-122` `W1046`: проба, которая
#: подавала `EMPTY_WATCH_NAMES_117[0]` двумя отдельными индексами).
MIN_WL_FLOOR_REPORT_FIELDS: Final = 3

#: Именованных целых границ этого гейта. Счётцев два: отображение `globals()` и
#: объявления дерева (`ast.AnnAssign` с префиксом `MIN_`); они обязаны сойтись числом. Имит
#: перевода `and` → `or` в охране фильтра меняет только `globals()`-счёт — мусорные имена с
#: целыми значениями попадают в отображение, и расхождение красит контракт (приём `ADR-134`
#: «два счётчика сходятся числом», `ADR-111` — второй независимый счёт).
MIN_WL_GATE_FLOOR_VALUES: Final = 68

# --- помощники разбора -----------------------------------------------------------


def _src(rel: str) -> str:
    path = ROOT / rel
    assert path.is_file(), f"файл не найден: {rel}"
    return path.read_text(encoding="utf-8")


def _tree(rel: str) -> ast.Module:
    return ast.parse(_src(rel))


def _test_defs(tree: ast.Module) -> list[str]:
    return [
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    ]


def _asserts(tree: ast.AST) -> int:
    return sum(1 for node in ast.walk(tree) if isinstance(node, ast.Assert))


def _offline_counts(rel: str) -> tuple[int, int]:
    tree = _tree(rel)
    return len(_test_defs(tree)), _asserts(tree)


def _call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _attribute_chain(node: ast.AST) -> str:
    """Детерминированное начертание вызова вида `a.b.c`; пустая строка — не атрибут.

    Узел `Call` раскрывается в `func`, чтобы перечни `sa.Column(...)` и `op.create_index(...)`
    читались одинаково во всех вспомогательных обходах этого гейта.
    """
    parts: list[str] = []
    current: ast.AST = node.func if isinstance(node, ast.Call) else node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return ""


def _store_raise_sites(tree: ast.Module) -> dict[str, int]:
    """Функция верхнего уровня → число вызовов `_raise`/`_raise_setup` внутри неё."""
    sites: dict[str, int] = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        count = sum(
            1
            for sub in ast.walk(node)
            if isinstance(sub, ast.Call) and _call_name(sub) in {"_raise", "_raise_setup"}
        )
        if count:
            sites[node.name] = count
    return sites


def _word_names(node: ast.AST) -> set[str]:
    return {
        sub.id
        for sub in ast.walk(node)
        if isinstance(sub, ast.Name) and sub.id.startswith("WATCHLIST_")
    }


def _produced_words(tree: ast.Module) -> set[str]:
    """Слова, у которых есть производящая ветвь.

    Слово «производится», если оно стоит в аргументах `_raise`/`_raise_setup` (в том числе
    внутри тернарника), возвращается из функции носителя (тогда его поднимает вызывающий
    `_raise`), является значением закрытого отображения верхнего уровня или печатается внутри
    самого `raise`. Тот же приём, что `ADR-113` (писатель пустого реестра) и `ADR-107`
    (мёртвое слово снято): висящее в перечнях слово без ветви красит контракт.
    """
    words: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _call_name(node) in {"_raise", "_raise_setup"}:
            for argument in node.args:
                words |= _word_names(argument)
        if isinstance(node, ast.Raise):
            words |= _word_names(node)
        if isinstance(node, ast.Return) and node.value is not None:
            words |= _word_names(node.value)
    for node in tree.body:
        value = node.value if isinstance(node, ast.Assign) else getattr(node, "value", None)
        if isinstance(value, ast.Dict):
            for item in value.values:
                words |= _word_names(item)
    return words


def _self_word_names() -> frozenset[str]:
    """Имена констант носителя, значение которых — собственное слово (`ИМЯ = "ИМЯ"`)."""
    return frozenset(
        name
        for name, value in vars(watchlist_store).items()
        if isinstance(value, str) and name.startswith("WATCHLIST_") and value == name
    )


def _ddl_guard_names(tree: ast.AST) -> list[str]:
    """Имена охран ревизии, названные аргументом `name=op.f("...")`, по порядку обхода."""
    names: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg != "name":
                continue
            value = keyword.value
            if not (isinstance(value, ast.Call) and _call_name(value) == "f"):
                continue
            if len(value.args) != 1:
                continue
            argument = value.args[0]
            if (
                isinstance(argument, ast.Constant)
                and isinstance(argument.value, str)
                and "watchlist" in argument.value
            ):
                names.append(argument.value)
    return names


def _column_keywords(tree: ast.Module) -> list[tuple[str, set[str]]]:
    """Каждый `sa.Column(...)`: имя колонки и имена всех именованных аргументов."""
    columns: list[tuple[str, set[str]]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _attribute_chain(node) != "sa.Column":
            continue
        if not node.args:
            continue
        first = node.args[0]
        if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
            continue
        columns.append((first.value, {keyword.arg or "" for keyword in node.keywords}))
    return columns


def _constraint_name(node: ast.Call) -> str:
    """Значение `name=` у охраны DDL, снятое с обёртки `op.f(...)` (конвенция имён Alembic)."""
    for keyword in node.keywords:
        if keyword.arg != "name":
            continue
        value = keyword.value
        if isinstance(value, ast.Call) and _attribute_chain(value) == "op.f" and value.args:
            value = value.args[0]
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            return value.value
    return ""


def _create_index_columns(tree: ast.Module) -> dict[str, tuple[str, ...]]:
    """`op.create_index(...)`: имя индекса → кортеж колонок."""
    found: dict[str, tuple[str, ...]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _attribute_chain(node) != "op.create_index":
            continue
        if len(node.args) < 3:
            continue
        name_node, _table, columns_node = node.args[:3]
        if not (isinstance(name_node, ast.Constant) and isinstance(name_node.value, str)):
            continue
        columns: list[str] = []
        for element in getattr(columns_node, "elts", []):
            if isinstance(element, ast.Constant) and isinstance(element.value, str):
                columns.append(element.value)
        found[name_node.value] = tuple(columns)
    return found


def _revision_assignment(tree: ast.Module, name: str) -> str:
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id == name and isinstance(node.value, ast.Constant):
                return str(node.value.value)
            continue
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if (
                isinstance(target, ast.Name)
                and target.id == name
                and isinstance(node.value, ast.Constant)
            ):
                return str(node.value.value)
    raise AssertionError(f"в ревизии нет присваивания {name}")


def _builder_callers(tree: ast.Module) -> dict[str, set[str]]:
    """Сборщик текста → функции верхнего уровня, которые его вызывают."""
    callers: dict[str, set[str]] = {builder: set() for builder in WL_BUILDERS_132}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and _call_name(sub) in WL_BUILDERS_132:
                callers[_call_name(sub)].add(node.name)
    return callers


def _adr132_floor_pairs() -> list[tuple[str, int]]:
    """Строки таблицы границ оформления вида `| \\`ИМЯ\\` | число | ...`."""
    return _floor_pairs(ADR_132_FILE)


def _adr136_floor_pairs() -> list[tuple[str, int]]:
    """Строки таблицы границ оформления `ADR-136` (тот же разбор, другой документ)."""
    return _floor_pairs(ADR_136_FILE)


def _floor_pairs(rel: str) -> list[tuple[str, int]]:
    pairs: list[tuple[str, int]] = []
    for line in _src(rel).splitlines():
        match = re.match(r"^\|\s*`([A-Z][A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", line)
        if match:
            pairs.append((match.group(1), int(match.group(2))))
    return pairs


def _adr137_floor_pairs() -> list[tuple[str, int]]:
    """Строки таблицы границ оформления `ADR-137` (тот же разбор, третий документ)."""
    return _floor_pairs(ADR_137_FILE)


def _function_scopes(tree: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    """Области носителя, в которых живут сравнения: функции верхнего уровня и методы."""
    scopes: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            scopes.append(node)
        elif isinstance(node, ast.ClassDef):
            for sub in node.body:
                if isinstance(sub, ast.FunctionDef | ast.AsyncFunctionDef):
                    scopes.append(sub)
    return scopes


def _eq_writings_walk(tree: ast.Module) -> tuple[str, ...]:
    """Первый счёт: по областям обходом `ast.walk`; ключ «функция ↔ начертание»."""
    writings: list[str] = []
    for scope in _function_scopes(tree):
        for sub in ast.walk(scope):
            if (
                isinstance(sub, ast.Compare)
                and len(sub.ops) == 1
                and isinstance(sub.ops[0], ast.Eq)
            ):
                writings.append(f"{scope.name}|{ast.unparse(sub)}")
    return tuple(sorted(writings))


def _eq_writings_descent(tree: ast.Module) -> tuple[str, ...]:
    """Второй счёт: итеративный спуск со стеком; `ast.walk` и `_function_scopes` не зовёт."""
    writings: list[str] = []
    stack: list[tuple[ast.AST, str]] = [(node, "") for node in tree.body]
    stack.reverse()
    while stack:
        node, scope = stack.pop()
        children: list[ast.AST]
        if isinstance(node, ast.ClassDef):
            children = list(node.body)
        else:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and not scope:
                scope = node.name
            children = list(ast.iter_child_nodes(node))
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
            writings.append(f"{scope}|{ast.unparse(node)}")
        stack.extend((child, scope) for child in children[::-1])
    return tuple(sorted(writings))


# --- проверки --------------------------------------------------------------------


def test_файлы_среза_перечислены_и_лежат_на_диске() -> None:
    assert (
        len(SLICE_FILES_132) >= MIN_WL_SLICE_FILES
    ), f"файлов среза меньше {MIN_WL_SLICE_FILES}: {SLICE_FILES_132}"
    assert len(set(SLICE_FILES_132)) == len(
        SLICE_FILES_132
    ), "в перечне файлов среза дубликат — один файл проверяется два раза, другой ноль"
    for rel in SLICE_FILES_132:
        path = ROOT / rel
        assert path.is_file(), f"файл среза не на диске: {rel}"
        assert path.stat().st_size > 500, f"файл среза пустой ({path.stat().st_size} Б): {rel}"

    text = _src(ADR_132_FILE)
    assert (
        len(ADR_132_MARKERS_132) == MIN_ADR_132_MARKERS
    ), f"отметок оформления меньше {MIN_ADR_132_MARKERS}: {len(ADR_132_MARKERS_132)}"
    assert (
        ADR_132_MARKERS_132
        == (
            "packages/storage/watchlist_names.py",
            "packages/storage/watchlist_store.py",
            "migrations/versions/0018_watchlist_rows.py",
            "deploy/postgres/roles.sql",
            "deploy/backup/control_queries.toml",
            ".github/workflows/ci.yml",
            "uq_watchlist_user_id_uid",
            "ON DELETE CASCADE",
            "ix_watchlist_user_id_added_at",
            "WATCHLIST_ENTRY_KEPT",
        )
    ), "состав закрытого перечня отметок разошёлся с литералом гейта: снятие элемента красит ряды `C0177`…`C0181` матрицы `ADR-135`"
    for marker in ADR_132_MARKERS_132:
        assert marker in text, f"оформление не называет {marker}"
    assert (
        text.count("ADR-132") >= MIN_ADR_132_SELF_MARKS
    ), f"отметок «ADR-132» меньше {MIN_ADR_132_SELF_MARKS}: {text.count('ADR-132')}"
    for mark in ("T-208", "§4.3", "§9.3", "0018", "TZ"):
        assert mark in text, f"оформление не называет {mark}"


def test_модуль_имён_заперт_составом_а_имена_охран_совпадают_с_ddl_и_моделью() -> None:
    surface = tuple(watchlist_names.__all__)
    assert (
        len(surface) >= MIN_WL_NAMES_ALL
    ), f"публичных имён модуля имён меньше {MIN_WL_NAMES_ALL}: {surface}"
    assert set(surface) == set(NAMES_MODULE_ALL_132), (
        "состав `__all__` модуля имён разошёлся: "
        f"{sorted(set(surface) ^ set(NAMES_MODULE_ALL_132))}"
    )
    for name in NAMES_MODULE_ALL_132:
        assert getattr(watchlist_names, name), f"имя {name} пустое"

    assert (
        watchlist_names.WATCHLIST_RELATION_NAME == WL_RELATION_NAME
    ), "имя отношения переписано — контрольные значения копий и живые пробы разошлись бы молча"
    assert (
        watchlist_names.WATCHLIST_PAIR_UNIQUE_NAME == WL_PAIR_UNIQUE_NAME
    ), "имя охраны пары переписано — цель ON CONFLICT разъедется с реальной охраной"
    assert (
        watchlist_names.WATCHLIST_UID_CHECK_TEXT == WL_UID_CHECK_TEXT
    ), "текст CHECK непустого опознавателя переписан"
    assert set(watchlist_names.WATCHLIST_GUARD_NAMES) == {
        name for name, _word in WL_GUARD_WORD_PAIRS_132
    }, "перечень охран, разбор которых знает носитель, разошёлся со словами разбора"

    migration = _tree("migrations/versions/0018_watchlist_rows.py")
    ddl_names = _ddl_guard_names(migration)
    assert (
        len(ddl_names) >= MIN_WL_DDL_GUARDS
    ), f"именованных охран в DDL меньше {MIN_WL_DDL_GUARDS}: {ddl_names}"
    assert set(ddl_names) == set(WL_DDL_GUARD_NAMES_132), (
        f"имена охран в DDL разошлись с модулем имён: "
        f"{sorted(set(ddl_names) ^ set(WL_DDL_GUARD_NAMES_132))}"
    )
    pair_only = set(WL_DDL_GUARD_NAMES_132) - {name for name, _word in WL_GUARD_WORD_PAIRS_132}
    assert pair_only == {
        WL_PAIR_UNIQUE_NAME
    }, f"у охраны пары Появилось слово отказа: {sorted(pair_only)} — повтор пары стал бы отказом"

    model_src = _src("packages/storage/models.py")
    assert (
        len(WL_MODEL_GUARD_MARKS_132) >= MIN_WL_MODEL_GUARD_MARKS
    ), f"отметок модели меньше {MIN_WL_MODEL_GUARD_MARKS}"
    for mark in WL_MODEL_GUARD_MARKS_132:
        assert mark in model_src, f"модель не называет {mark} — ORM и база разошлись именами"
    assert model_src.count("class WatchlistRecord") == 1, "класс отношения в модели не один"
    assert WL_RELATION_NAME in model_src, "модель не называет имя отношения"


def test_ревизия_ноль_один_восемь_держит_пару_ссылку_каскадом_индекс_и_пол_без_заводских_значений() -> (
    None
):
    rel = "migrations/versions/0018_watchlist_rows.py"
    tree = _tree(rel)
    assert _revision_assignment(tree, "revision") == "0018", "ревизия перенумерована"
    assert (
        _revision_assignment(tree, "down_revision") == "0017"
    ), "родитель ревизии поехал: цепочка 0017 → 0018 обязательна (ADR-022)"

    columns = _column_keywords(tree)
    assert len(columns) >= 4, f"колонок в DDL меньше четырёх: {[name for name, _ in columns]}"
    for name, keywords in columns:
        assert "nullable" in keywords, f"у колонки {name} нет nullable=False — пустой ряд прошёл бы"
        assert (
            "server_default" not in keywords
        ), f"у колонки {name} появилось заводское значение момента — его выдала бы база"
        assert (
            "server_onupdate" not in keywords
        ), f"у колонки {name} появилось заводское обновление — момент перезаписала бы база"

    calls = [_attribute_chain(node) for node in ast.walk(tree) if isinstance(node, ast.Call)]
    assert (
        calls.count("sa.UniqueConstraint") == 1
    ), f"UNIQUE в DDL не один: {calls.count('sa.UniqueConstraint')} — вторую пару держал бы индекс"
    assert calls.count("sa.CheckConstraint") == 1, "CHECK в DDL не один"
    assert (
        calls.count("sa.Sequence") == 0
    ), "в DDL появился заводской счётчик: суррогатный ключ выдала бы база"
    assert (
        calls.count("sa.text") == 0
    ), "в DDL появился сырой SQL: форма охраны не читалась бы деревом"

    pair_columns: list[str] = []
    fk_ondelete: list[str] = []
    ddl_names: dict[str, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attribute_chain(node)
        if chain == "sa.UniqueConstraint":
            pair_columns = [arg.value for arg in node.args if isinstance(arg, ast.Constant)]
            ddl_names["sa.UniqueConstraint"] = _constraint_name(node)
        if chain == "sa.ForeignKeyConstraint":
            ddl_names["sa.ForeignKeyConstraint"] = _constraint_name(node)
            for keyword in node.keywords:
                if keyword.arg == "ondelete" and isinstance(keyword.value, ast.Constant):
                    fk_ondelete.append(str(keyword.value.value))
        if chain == "sa.CheckConstraint":
            ddl_names["sa.CheckConstraint"] = _constraint_name(node)
            check_texts = [arg.value for arg in node.args if isinstance(arg, ast.Constant)]
            assert check_texts == [
                WL_UID_CHECK_TEXT
            ], f"текст охраны пустого `uid` переписан: {check_texts} — ждём `{WL_UID_CHECK_TEXT}`"
        if chain == "sa.PrimaryKeyConstraint":
            ddl_names["sa.PrimaryKeyConstraint"] = _constraint_name(node)
    assert len(WL_DDL_GUARD_NAMES_132) >= 4, "перечень имён охран DDL усёкся"
    assert sorted(ddl_names) == [
        "sa.CheckConstraint",
        "sa.ForeignKeyConstraint",
        "sa.PrimaryKeyConstraint",
        "sa.UniqueConstraint",
    ], f"в DDL не четыре названные охраны: {sorted(ddl_names)}"
    named = sorted(ddl_names.values())
    assert named == sorted(WL_DDL_GUARD_NAMES_132), (
        f"имена охран DDL разошлись с модулем имён: {named} — база при `23514`/`23505` печатает "
        "именно их, и разбор отказа ищет их же"
    )
    assert (
        ddl_names["sa.UniqueConstraint"] == WL_PAIR_UNIQUE_NAME
    ), "уникальность объявлена без имени из модуля имён — разбор отказа пары не найдёт охрану"
    assert pair_columns == list(
        WL_KEY_COLUMNS_132
    ), f"колонки уникальности разошлись: {pair_columns}"
    assert fk_ondelete == [
        "CASCADE"
    ], f"поведение ссылки на учётную запись: {fk_ondelete} — ждём ровно CASCADE (ADR-132 п. 4)"

    indexes = _create_index_columns(tree)
    assert WL_READ_INDEX_NAME in indexes, f"индекса чтения {WL_READ_INDEX_NAME} в DDL нет"
    assert indexes[WL_READ_INDEX_NAME] == (
        "user_id",
        "added_at",
    ), f"колонки индекса чтения: {indexes[WL_READ_INDEX_NAME]} — ждём (user_id, added_at)"

    downgrade = next(
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "downgrade"
    )
    drop_calls = [
        _attribute_chain(sub)
        for sub in ast.walk(downgrade)
        if isinstance(sub, ast.Call) and _attribute_chain(sub).startswith("op.drop")
    ]
    assert drop_calls == [
        "op.drop_index",
        "op.drop_table",
    ], f"порядок downgrade: {drop_calls} — индекс создан отдельно, значит снимается тоже отдельно"
    assert (
        "op.drop_column" not in drop_calls
    ), "в downgrade появилась правка колонки вместо снятия отношения"
    assert (
        "op.alter_column" not in drop_calls
    ), "в downgrade появилась правка столбца вместо снятия отношения"


def test_слова_отказа_разделены_по_родам_а_перечни_заперты_составом() -> None:
    write_words = tuple(watchlist_store.WATCHLIST_WRITE_REFUSALS)
    read_words = tuple(watchlist_store.WATCHLIST_READ_REFUSALS)
    all_words = tuple(watchlist_store.WATCHLIST_ALL_REFUSALS)

    assert (
        len(write_words) >= MIN_WL_WRITE_REFUSALS
    ), f"слов отказа записи меньше {MIN_WL_WRITE_REFUSALS}: {len(write_words)}"
    assert (
        len(read_words) >= MIN_WL_READ_REFUSALS
    ), f"слов отказа чтения меньше {MIN_WL_READ_REFUSALS}: {len(read_words)}"
    assert (
        len(all_words) >= MIN_WL_REFUSALS
    ), f"слов отказа всего меньше {MIN_WL_REFUSALS}: {len(all_words)}"
    assert set(all_words) == set(WL_REFUSALS_132), (
        f"закрытый перечень отказов разошёлся с реестром гейта: "
        f"{sorted(set(all_words) ^ set(WL_REFUSALS_132))}"
    )
    assert len(set(all_words)) == len(all_words), "в перечне отказов дубль — счёт родов врёт"
    assert set(write_words) | set(read_words) == set(
        all_words
    ), "объединение двух родов не равно общему перечню — второй список живёт отдельно"

    shared = set(write_words) & set(read_words)
    assert shared == set(
        WL_SHARED_REFUSALS_132
    ), f"общих слов у двух родов не три: {sorted(shared)} — родовое различие потеряно"
    assert len(shared) >= MIN_WL_SHARED_REFUSALS, "общих слов меньше названной границы"

    kind_map = dict(watchlist_store.WATCHLIST_REFUSAL_KIND)
    assert set(kind_map) == set(
        all_words
    ), f"отображение рода не покрывает перечень: {sorted(set(kind_map) ^ set(all_words))}"
    assert set(kind_map.values()) == set(
        WL_REFUSAL_KIND_VALUES_132
    ), f"родов отказа не два: {sorted(set(kind_map.values()))}"
    assert len(set(kind_map.values())) >= MIN_WL_REFUSAL_KIND_VALUES, "родов меньше двух значений"
    assert (
        kind_map["WATCHLIST_ARG_MOMENT_MISSING"] == "запись"
    ), "отсутствие момента перестало быть ошибкой обращения к носителю"
    assert (
        kind_map["WATCHLIST_ARG_LIMIT_RANGE"] == "чтение"
    ), "выход потолка чтения перестал быть отказом чтения"


def test_слова_носителя_заперты_значениями_и_у_каждого_есть_производящая_ветвь() -> None:
    registry = _self_word_names()
    assert (
        len(registry) >= MIN_WL_WORDS
    ), f"самоназванных слов в носителе меньше {MIN_WL_WORDS}: {len(registry)}"
    assert registry == set(
        WL_WORDS_132
    ), f"состав слов носителя разошёлся с реестром гейта: {sorted(registry ^ set(WL_WORDS_132))}"
    for name in sorted(registry):
        assert getattr(watchlist_store, name) == name, f"слово {name} переадресовано"

    store_src = _src("packages/storage/watchlist_store.py")
    for name in sorted(WL_REFUSALS_132):
        assert (
            store_src.count(name) >= 2
        ), f"у слова {name} нет производящей ветви (встреч {store_src.count(name)})"

    tree = _tree("packages/storage/watchlist_store.py")
    produced = _produced_words(tree)
    silent = sorted(set(watchlist_store.WATCHLIST_ALL_REFUSALS) - produced)
    assert not silent, (
        f"слово отказа заявлено, но ни одной ветвью не выставляется: {silent} "
        "(тот же род находки, что мёртвое слово ADR-107 и пустой реестр ADR-113)"
    )
    declared = {
        sub.target.id
        for sub in tree.body
        if isinstance(sub, ast.AnnAssign)
        and isinstance(sub.target, ast.Name)
        and sub.target.id.startswith("WATCHLIST_")
        and isinstance(sub.value, ast.Constant)
        and sub.value.value == sub.target.id
    }
    assert (
        len(declared) >= MIN_WL_WORDS
    ), f"самоназванных объявлений в носителе меньше {MIN_WL_WORDS}: {len(declared)}"
    unproduced = sorted(declared - produced)
    assert not unproduced, f"объявленное слово не производится ни одной ветвью: {unproduced}"


def test_вердикты_причины_и_их_спаривание_заперты_написаниями() -> None:
    verdicts = tuple(watchlist_store.WATCHLIST_WRITE_VERDICTS)
    reasons = tuple(watchlist_store.WATCHLIST_WRITE_REASONS)
    assert len(verdicts) >= MIN_WL_VERDICTS, f"вердиктов меньше {MIN_WL_VERDICTS}: {verdicts}"
    assert set(verdicts) == set(WL_VERDICT_VALUES_132), f"вердикты переписаны: {verdicts}"
    assert len(reasons) >= MIN_WL_REASONS, f"причин меньше {MIN_WL_REASONS}: {reasons}"
    assert set(reasons) == set(WL_REASON_VALUES_132), f"причины переписаны: {reasons}"
    assert not (
        set(verdicts) & set(reasons)
    ), "вердикт и причина различимы именем — иначе разбор исхода врёт"

    pairs = {key: tuple(value) for key, value in watchlist_store.WATCHLIST_VERDICT_REASONS.items()}
    assert (
        len(pairs) >= MIN_WL_VERDICT_REASON_PAIRS
    ), f"вердиктов с причинами меньше {MIN_WL_VERDICT_REASON_PAIRS}: {sorted(pairs)}"
    assert pairs == dict(
        WL_VERDICT_REASON_PAIRS_132
    ), f"спаривание вердикт→причина разошлось: {pairs}"
    assert set(pairs) == set(verdicts), "у вердикта нет причины — исход нельзя разобрать"
    claimed = set().union(*(set(value) for value in pairs.values()))
    assert claimed == set(reasons), "причина заявлена, но ни к одному вердикту не привязана"
    for name in WL_VERDICT_VALUES_132 + WL_REASON_VALUES_132:
        assert getattr(watchlist_store, name) == name, f"написание {name} переписано"
    assert (
        "WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN" in pairs["WATCHLIST_ENTRY_KEPT"]
    ), "у повтора доставки пропала причина «момент не переписан» — повтор стал бы неотличим"


def test_охраны_колонки_тела_ключа_и_порядка_названы_поимённо() -> None:
    pairs = dict(watchlist_store.WATCHLIST_GUARD_WORD_BY_NAME)
    assert (
        len(pairs) >= MIN_WL_GUARD_PAIRS
    ), f"пар «имя → слово» меньше {MIN_WL_GUARD_PAIRS}: {sorted(pairs)}"
    assert pairs == dict(WL_GUARD_WORD_PAIRS_132), f"пара «имя → слово» разошлась: {pairs}"

    states = frozenset(watchlist_store.CONSTRAINT_SQLSTATES)
    assert (
        len(states) >= MIN_WL_SQLSTATES
    ), f"кодов состояний меньше {MIN_WL_SQLSTATES}: {sorted(states)}"
    assert states == WL_SQLSTATE_VALUES_132, f"коды состояний охран переписаны: {sorted(states)}"

    body = tuple(watchlist_store.WATCHLIST_BODY_COLUMNS)
    key = tuple(watchlist_store.WATCHLIST_KEY_COLUMNS)
    order = tuple(watchlist_store.WATCHLIST_ORDER_COLUMNS)
    assert len(body) >= MIN_WL_BODY_COLUMNS, f"колонок тела меньше {MIN_WL_BODY_COLUMNS}: {body}"
    assert body == WL_BODY_COLUMNS_132, f"колонки тела разошлись: {body}"
    assert len(key) >= MIN_WL_KEY_COLUMNS, f"колонок ключа меньше {MIN_WL_KEY_COLUMNS}: {key}"
    assert key == WL_KEY_COLUMNS_132, f"колонки ключа разошлись: {key}"
    assert (
        len(order) >= MIN_WL_ORDER_COLUMNS
    ), f"колонок порядка меньше {MIN_WL_ORDER_COLUMNS}: {order}"
    assert (
        order == WL_ORDER_COLUMNS_132
    ), f"порядок чтения разошёлся: {order} — ждём added_at и разрешающий id (ADR-132 п. 6)"
    assert set(key) <= set(
        body
    ), "ключ обязан быть подмножеством тела — иначе тело не отличает повтор"
    assert "id" in order, "ключ пары не упорядочен: `ON CONFLICT (user_id, uid)` не читается"
    assert "id" not in body, "суррогатный ключ попал в тело: повтор пары различался бы номером ряда"
    assert watchlist_store.WATCHLIST_PAIR_CONFLICT_TARGET_TEXT == (
        watchlist_names.WATCHLIST_PAIR_UNIQUE_NAME
    ), "цель ON CONFLICT обязана читаться тем же именем, что и охрана пары"
    assert "added_at" in body, "тела замены нет: повтор пары не описан вообще"
    assert (
        "added_at" not in key
    ), "момент вошёл в ключ пары: повтор доставки в другой час создал бы второй ряд"


def test_повтор_доставки_решается_целью_он_конфликт_а_не_правкой_и_не_голым_до_ничинг() -> None:
    store_src = _src("packages/storage/watchlist_store.py")
    assert (
        store_src.count(CONFLICT_TARGET_WRITING_132) >= MIN_WL_CONFLICT_TARGETS
    ), f"цель ON CONFLICT названа меньше {MIN_WL_CONFLICT_TARGETS} раза"
    assert store_src.count(BARE_CONFLICT_WRITING_132) == 0, (
        "появился `ON CONFLICT DO NOTHING` без имени: отказ другой охраны (CHECK, ссылка) "
        "прикрылся бы молчанием"
    )
    assert (
        store_src.count(DO_UPDATE_WRITING_132) == 0
    ), "появился `ON CONFLICT DO UPDATE`: повтор доставки переснял бы хранимый added_at"
    assert store_src.count(MESSAGE_READING_132) >= 1, (
        "текст диагностики базы перестал читаться — в отказ уехал бы кортеж аргументов "
        "(находка ADR-128 про B0024)"
    )
    assert (
        store_src.count("WATCHLIST_CONSTRAINT_UNRECOGNIZED") >= MIN_WL_CONSTRAINT_FALLBACK_WORDS
    ), (
        f"у чужого имени охраны осталось меньше {MIN_WL_CONSTRAINT_FALLBACK_WORDS} упоминаний: "
        "отказ подменился бы ближайшим словом"
    )
    assert (
        store_src.count(", read=True)") >= 2
    ), "разбор перестал различать род: отказ чтения доложил бы словом записи"
    assert store_src.count("read: bool = False") == 1, "рода разбора больше двух или их два входа"


def test_номера_рядов_возвращает_база_а_не_счётчик_результата() -> None:
    store_src = _src("packages/storage/watchlist_store.py")
    assert store_src.count(".returning(") >= MIN_WL_RETURNING_SITES, (
        f"возвращающих операторов меньше {MIN_WL_RETURNING_SITES}: счёт читался бы из rowcount "
        "(находка ADR-127 про ResourceClosedError)"
    )
    assert (
        store_src.count(".rowcount") == 0
    ), "носитель вернулся к Result.rowcount — закрытый переход ADR-127 п. 13 снят"
    assert (
        store_src.count("insert(WatchlistRecord)") >= MIN_WL_INSERT_BUILDERS
    ), "сборщик вставки не один: оффлайн и исполнитель видят разные операторы (приём ADR-098 п. 15)"
    assert (
        store_src.count("delete(WatchlistRecord)") >= MIN_WL_DELETE_BUILDERS
    ), "сборщик снятия не один: снятие ряда пары стало бы выбором по порядку"
    tree = _tree("packages/storage/watchlist_store.py")
    callers = _builder_callers(tree)
    assert len(WL_BUILDERS_132) == MIN_WL_BUILDERS, "реестр сборщиков текста усёкся"
    assert len(WL_VERBS_132) >= MIN_WL_VERBS, "реестр глаголов носителя усёкся"
    assert set(callers) == set(
        WL_BUILDERS_132
    ), f"сборщики текста разошлись с реестром гейта: {sorted(set(callers) ^ set(WL_BUILDERS_132))}"
    for builder, called_by in sorted(callers.items()):
        assert (
            called_by
        ), f"сборщик {builder} не вызывается ни одним глаголом: его текст не исполняется"
        assert called_by <= set(WL_VERBS_132) | {
            "_read_pair",
            "_pair_row_count",
        }, f"сборщик {builder} зовётся не из глагола носителя: {sorted(called_by)}"
        assert tuple(sorted(called_by)) == WL_BUILDER_CALLERS_135[builder], (
            f"кто вызывает сборщик {builder}, разошёлся с закрытым реестром: "
            f"{sorted(called_by)} — ряд `I0057` матрицы `ADR-135`"
        )
    assert (
        "add_watchlist_entry" in callers["watchlist_insert_statement"]
    ), "добавление строит оператор вставки само: оффлайн и исполнитель видят разный текст"
    assert (
        "remove_watchlist_entry" in callers["watchlist_remove_statement"]
    ), "снятие строит оператор само: у текста оператора два автора"
    assert (
        "count_watchlist_rows" in callers["watchlist_rows_statement"]
    ), "агрегатный счёт не сходится к сборщику окна: второй независимый счёт числа рядов пропадает"
    assert (
        "_read_pair" in callers["watchlist_pair_statement"]
    ), "перечитка ряда пары идёт мимо сборщика"


def test_момент_выставляет_приложение_в_запертом_порядке_ветвей() -> None:
    tree = _tree("packages/storage/watchlist_store.py")
    time_calls = [
        _call_name(node)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            _call_name(node) in {"now", "utcnow", "today", "fromtimestamp", "now_utc"}
            or _attribute_chain(node)
            in {"datetime.now", "datetime.utcnow", "func.now", "func.utc_timestamp"}
        )
    ]
    assert (
        not time_calls
    ), f"носитель сам выводит момент времени: {time_calls} — added_at обязан приходить аргументом"

    order = tuple(watchlist_store.WATCHLIST_MOMENT_GUARD_ORDER)
    assert (
        len(order) >= MIN_WL_MOMENT_WORDS
    ), f"моментных слов меньше {MIN_WL_MOMENT_WORDS}: {order}"
    assert (
        order == WL_MOMENT_GUARD_ORDER_132
    ), f"порядок моментных ветвей переписан: {order} — ждём «не datetime → нет пояса»"
    assert "WATCHLIST_ARG_MOMENT_MISSING" in set(
        watchlist_store.WATCHLIST_WRITE_REFUSALS
    ), "отсутствие момента перестало называться отдельным словом обращения к носителю"
    store_src = _src("packages/storage/watchlist_store.py")
    tz_sites = store_src.count("tzinfo is None")
    assert (
        tz_sites >= MIN_WL_TZINFO_SITES
    ), f"проверок пояса меньше {MIN_WL_TZINFO_SITES}: наивный момент прошёл бы в timestamptz"
    assert "fromisoformat" not in store_src, (
        "момент разбирается из текста: форма текстового момента обязана называться своим словом "
        "(прецедент ADR-110)"
    )

    add_fn = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "add_watchlist_entry"
    )
    moment_arguments = [
        argument.arg
        for argument in [*add_fn.args.args, *add_fn.args.kwonlyargs]
        if argument.arg in {"added_at", "at"}
    ]
    assert moment_arguments == [
        "added_at"
    ], f"момент добавления перестал называться своим аргументом глагола: {moment_arguments}"
    assert (
        not add_fn.args.defaults
    ), "у глагола добавления появился позиционный параметр по умолчанию"
    assert not any(
        default is not None for default in add_fn.args.kw_defaults
    ), "у глагола добавления появилось именованное значение по умолчанию — момент вывел бы сам носитель"
    remove_fn = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "remove_watchlist_entry"
    )
    assert not remove_fn.args.defaults, "у глагола снятия появился параметр по умолчанию"
    assert not any(
        default is not None for default in remove_fn.args.kw_defaults
    ), "у глагола снятия появилось именованное значение по умолчанию"
    moment_guard = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_require_moment"
    )
    words = [
        sub.args[0].id
        for sub in ast.walk(moment_guard)
        if isinstance(sub, ast.Call)
        and _call_name(sub) == "_raise_setup"
        and sub.args
        and isinstance(sub.args[0], ast.Name)
    ]
    assert words == list(WL_MOMENT_BRANCH_WORDS_132), (
        f"порядок или состав ветвей охраны момента переписан: {words} — ждём "
        f"{list(WL_MOMENT_BRANCH_WORDS_132)} (текстовая ветвь называет слово формы)"
    )


def test_разбор_отказа_ищет_имя_только_в_перечне_и_не_берёт_сообщение_из_аргументов() -> None:
    store_src = _src("packages/storage/watchlist_store.py")
    pair_branch = "if not read and constraint == WATCHLIST_PAIR_UNIQUE_NAME"
    guard_branch = "if constraint in WATCHLIST_GUARD_NAMES"
    assert (
        store_src.count(pair_branch) == 1
    ), f"ветви «охрана пары сработала на операторе» не ровно одна: {store_src.count(pair_branch)}"
    assert store_src.count(guard_branch) == 1, "ветвь перечня охран не одна"
    assert store_src.index(pair_branch) < store_src.index(
        guard_branch
    ), "порядок разбора переписан: отказ пары провалился бы в «имя вне перечня»"
    assert store_src.count("constraint_name") >= 1, "имя охраны читается не из диагностики базы"

    tree = _tree("packages/storage/watchlist_store.py")
    args_attrs = sum(
        1 for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "args"
    )
    assert (
        args_attrs == 0
    ), f"обращений к `.args` в носителе: {args_attrs} — диагностика базы скрылась бы за кортежом"
    assert args_attrs == 0, "аргументы отказа базы разбираются как атрибуты"
    assert (
        store_src.count(MESSAGE_READING_132) >= 1
    ), "носитель перестал доставлять сообщение базы в текст отказа"

    sites = _store_raise_sites(tree)
    assert (
        len(sites) >= MIN_WL_RAISE_FUNCTIONS
    ), f"функций с отказом меньше {MIN_WL_RAISE_FUNCTIONS}: {sorted(sites)}"
    assert sites == WL_RAISE_SITES_132, f"места отказа разошлись с реестром гейта: {sites}"
    assert (
        sum(sites.values()) >= MIN_WL_RAISE_CALLS
    ), f"вызовов отказа меньше {MIN_WL_RAISE_CALLS}: {sum(sites.values())}"


def test_начертания_сравнений_носителя_заперты_двумя_независимыми_счётами() -> None:
    """Держатель трёх зелёных рядов остатка `ADR-136` раздела 4 (срез `ADR-137`).

    Оффлайн-ноги матрицы на этих рядах зелёные: сравнение читается пробами, а пробы на
    перестановку операндов не меняются. Держатель — текстовый эталон начертаний ноги
    гейта, сверяемый с двумя независимыми обходами дерева.
    """
    tree = _tree("packages/storage/watchlist_store.py")
    first = _eq_writings_walk(tree)
    second = _eq_writings_descent(tree)
    assert first == second, (
        "счётцы начертаний разошлись — один из двух обходов перестал видеть сравнения: "
        f"walk {len(first)}, descent {len(second)}"
    )
    assert first == WL_STORE_EQ_WRITINGS_137, (
        "начертание сравнения носителя переписано (перестановка операндов, снятая "
        f"половина или новое сравнение): {sorted(set(first) ^ set(WL_STORE_EQ_WRITINGS_137))}"
    )
    assert second == WL_STORE_EQ_WRITINGS_137, "второй счёт начертаний не совпал с эталоном"
    assert len(set(first)) == len(first), "в эталоне начертаний дубль ключа — ряд неотличим"
    assert len(first) == MIN_WL_EQ_WRITINGS, (
        f"сравнений с операцией `==` в носителе обязано быть ровно {MIN_WL_EQ_WRITINGS}: "
        f"{len(first)}"
    )
    lost = [text for text in WL_GREEN_EQ_WRITINGS_137 if text not in first]
    assert not lost, (
        f"реестр потерял названный ряд остатка `ADR-136`: {lost} — держатель исчез вместе "
        "с начертанием (приём `LINK_PROBE_SITES_111` `ADR-111`)"
    )
    assert len(WL_GREEN_EQ_WRITINGS_137) == MIN_WL_EQ_ROWS_NAMED, (
        f"названных рядов остатка обязано быть {MIN_WL_EQ_ROWS_NAMED}: "
        f"{len(WL_GREEN_EQ_WRITINGS_137)}"
    )
    assert len(WL_STORE_EQ_WRITINGS_137) >= len(
        WL_GREEN_EQ_WRITINGS_137
    ), "реестр начертаний короче перечня названных рядов"
    assert MIN_WL_EQ_COUNTS == 2, f"независимых счётов начертаний обязано быть {MIN_WL_EQ_COUNTS}"

    # Структурная охрана раздельности двух счётов: данные равны и при `second = first`,
    # поэтому сверяется дерево этой же проверки, а не только числа (`ADR-137` раздел 1.1).
    own = _tree("tests/contract/test_watchlist_carrier_contract.py")
    helpers = [
        node
        for node in own.body
        if isinstance(node, ast.FunctionDef) and node.name in (_EQ_WALK_HELPER, _EQ_DESCENT_HELPER)
    ]
    assert len(helpers) == MIN_WL_EQ_HELPERS, (
        f"помощников счёта обязано быть {MIN_WL_EQ_HELPERS}: "
        f"{sorted(node.name for node in helpers)}"
    )
    this_check = [
        node
        for node in own.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "test_начертания_сравнений_носителя_заперты_двумя_независимыми_счётами"
    ]
    assert len(this_check) == MIN_WL_EQ_HELPERS - 1, (
        f"функция сверки начертаний обязана быть одна: {len(this_check)} — снятая или "
        "переименованная проверка оставляет реестр начертаний без держателя"
    )
    called = [
        node.func.id
        for node in ast.walk(this_check[0])
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in (_EQ_WALK_HELPER, _EQ_DESCENT_HELPER)
    ]
    assert len(called) == MIN_WL_EQ_HELPERS, (
        f"вызовов помощников счёта в сверке начертаний обязано быть {MIN_WL_EQ_HELPERS}: "
        f"{called} — присваивание второго счёта первому снимает один вызов"
    )
    assert len(set(called)) == MIN_WL_EQ_HELPERS, (
        "оба вызова обязаны принадлежать разным помощникам: "
        f"{sorted(set(called))} — второй счёт тем же помощником мнимо независим"
    )
    assigned_from = {
        node.value.func.id
        for node in ast.walk(this_check[0])
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name)
        and node.value.func.id in (_EQ_WALK_HELPER, _EQ_DESCENT_HELPER)
    }
    assert assigned_from == {_EQ_WALK_HELPER, _EQ_DESCENT_HELPER}, (
        "оба счёта обязаны приходить из вызова своего помощника в присваивании: "
        f"{sorted(assigned_from)}"
    )
    called_in = {
        node.name: {
            sub.func.id
            for sub in ast.walk(node)
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
        }
        for node in helpers
    }
    assert (
        _EQ_WALK_HELPER not in called_in[_EQ_DESCENT_HELPER]
    ), "второй счёт зовёт первого помощника — счётцы перестали быть независимыми"
    assert (
        _EQ_DESCENT_HELPER not in called_in[_EQ_WALK_HELPER]
    ), "первый счёт зовёт второго помощника — счётцы перестали быть независимыми"
    assert "walk" not in {
        sub.func.attr
        for sub in ast.walk(next(node for node in helpers if node.name == _EQ_DESCENT_HELPER))
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
    }, "второй счёт перешёл на `ast.walk` — второй обход стал копией первого"


def test_публичные_поверхности_заперты_составом_а_числа_носителя_на_замере() -> None:
    surface = tuple(watchlist_store.__all__)
    assert (
        len(surface) >= MIN_WL_STORE_ALL_NAMES
    ), f"публичных имён носителя меньше {MIN_WL_STORE_ALL_NAMES}: {len(surface)}"
    assert len(set(surface)) == len(
        surface
    ), "в `__all__` носителя дубль — поверхность не отвечает за состав"
    callables = {name for name in surface if callable(getattr(watchlist_store, name, None))}
    assert callables == set(
        WL_PUBLIC_CALLABLES_132
    ), f"публичные глаголы и типы разошлись: {sorted(callables ^ set(WL_PUBLIC_CALLABLES_132))}"
    assert (
        len(callables) >= MIN_WL_PUBLIC_CALLABLES
    ), f"глаголов и типов меньше {MIN_WL_PUBLIC_CALLABLES}: {sorted(callables)}"
    assert (
        len(surface) - len(callables) >= MIN_WL_WORDS
    ), "слов в поверхности меньше, чем самоназванных слов: имена слов исчезли из импорта"
    lines = len(_src("packages/storage/watchlist_store.py").splitlines())
    assert lines >= MIN_WL_STORE_LINES, f"носитель стал короче {MIN_WL_STORE_LINES} строк: {lines}"
    assert "SET ROLE" not in _src(
        "packages/storage/watchlist_store.py"
    ), "носитель лезет в роль сеанса — роль миграций принадлежит переносчику (ADR-018)"
    for banned in (
        "import psycopg",
        "from psycopg",
        "trading_schedules",
        "instrument_trading_status",
    ):
        assert banned not in _src(
            "packages/storage/watchlist_store.py"
        ), f"носитель ссылается на {banned} — клиента брокера и расписаний в этом срезе нет"


def test_оффлайн_половина_держит_числа_проб_и_утверждений_равенством() -> None:
    rel = "tests/unit/test_watchlist_store.py"
    checks, asserts = _offline_counts(rel)
    assert (
        checks == MIN_WL_UNIT_TESTS
    ), f"оффлайн-проб должно быть ровно {MIN_WL_UNIT_TESTS}: {checks} — снятая проба красит контракт"
    assert (
        asserts == MIN_WL_UNIT_ASSERTS
    ), f"утверждений оффлайн-половины должно быть ровно {MIN_WL_UNIT_ASSERTS}: {asserts}"
    assert len(_test_defs(_tree(rel))) == checks, "разбор оффлайн-половины потерял пробы"

    source = _src(rel)
    assert (
        len(WL_UNIT_MARKS_132) >= MIN_WL_UNIT_MARKS
    ), f"свидетелей оффлайн-половины меньше {MIN_WL_UNIT_MARKS}: {len(WL_UNIT_MARKS_132)}"
    for marker, floor in WL_UNIT_MARKS_132.items():
        assert (
            source.count(marker) >= floor
        ), f"свидетеля «{marker}» в оффлайн-половине меньше {floor}: {source.count(marker)}"
    assert (
        source.count(".rowcount") == 0
    ), "оффлайн-половина вернулась к rowcount — второй счёт числа рядов потерян"
    for banned in ("sessionmaker", "import psycopg", "psycopg.connect", "TRUNCATE"):
        assert (
            banned not in source
        ), f"оффлайн-половина ссылается на {banned}: живая половина подменяется заглушкой"
    assert (
        "create_engine(" in source
    ), "оффлайн-половина перестала строить движок: диалект базы не подставлен"
    assert ").dialect" in source, (
        "оффлайн-половина перестала компилировать операторы диалектом базы — "
        "тексты исполненных операторов не сверяются"
    )


def test_живая_половина_заперта_именами_проб_числом_и_свидетелями() -> None:
    rel = "tests/integration/test_watchlist_db.py"
    tree = _tree(rel)
    names = _test_defs(tree)
    assert len(names) >= MIN_WL_LIVE_TESTS, f"живых проб меньше {MIN_WL_LIVE_TESTS}: {len(names)}"
    assert (
        tuple(names) == LIVE_PROBE_NAMES_132
    ), f"имена живых проб разошлись с реестром: {sorted(set(names) ^ set(LIVE_PROBE_NAMES_132))}"
    asserts = _asserts(tree)
    assert (
        asserts >= MIN_WL_LIVE_ASSERTS
    ), f"утверждений живой половины меньше {MIN_WL_LIVE_ASSERTS}: {asserts}"
    source = _src(rel)
    assert (
        len(WL_LIVE_MARKS_132) >= MIN_WL_LIVE_MARK_NAMES
    ), "реестр свидетелей живой половины усёкся"
    for marker, floor in WL_LIVE_MARKS_132.items():
        assert (
            source.count(marker) >= floor
        ), f"свидетеля «{marker}» в живой половине меньше {floor}"
    assert "TBOT_DB_URL" in source, "живая половина не читает строку соединения job'а «миграции»"
    assert (
        "@pytest.mark.live_api" not in source
    ), "живая половина получила метку live_api и не исполняется в job'е «миграции»"
    assert "skipif" in source, "живая половина не объявляет честный отказ без базы"
    assert "SET ROLE" in source, (
        "роль приложения не ставится слушателем connect — права проверяются под чужой ролью "
        "(находка ADR-099)"
    )
    assert (
        "_ROLES_SQL" in source
    ), "живая половина не перечитывает deploy/postgres/roles.sql — раздача прав п. 3.7 не измеряется"


def test_шаг_job_а_миграции_держится_команды_и_стоит_после_живого_рубильника() -> None:
    source = _src(".github/workflows/ci.yml")
    assert (
        source.count(WL_STEP_MARKER_132) == 1
    ), f"шага «{WL_STEP_MARKER_132}» в workflow не ровно один: {source.count(WL_STEP_MARKER_132)}"
    assert source.count(WL_STEP_COMMAND_132) == 1, (
        f"команда живого шага разошлась: {source.count(WL_STEP_COMMAND_132)} вхождений — "
        "живая половина исполняется другой командой или не исполняется вовсе"
    )
    index = source.index(WL_STEP_MARKER_132)
    assert len(WL_STEP_NAME_MARKS_132) >= MIN_WL_STEP_NAME_MARKS, "реестр отметок имени шага усёкся"
    for mark in WL_STEP_NAME_MARKS_132:
        assert mark in source[index : index + 260], f"имя шага не называет {mark}"
    predecessor = source.index(WL_STEP_PREDECESSOR_132)
    successor = source.index(WL_STEP_SUCCESSOR_132)
    assert predecessor < index < successor, (
        "порядок живых шагов поехал: набор наблюдения обязан идти после рубильника и до "
        "подтверждений оператора (приём ADR-114 п. 10)"
    )


def test_контрольные_значения_копий_пять_с_закрытыми_ярусами_и_именами_охран() -> None:
    document = tomllib.loads(
        (ROOT / "deploy/backup/control_queries.toml").read_bytes().decode("utf-8")
    )
    entries = document["query"]
    tiers = {str(item["name"]): str(item["tier"]) for item in entries}
    expected = dict(WL_CONTROL_VALUES_132)
    assert (
        len(expected) >= MIN_WL_CONTROL_VALUES
    ), f"контрольных значений набора меньше {MIN_WL_CONTROL_VALUES}"
    assert set(expected) <= set(
        tiers
    ), f"позиций набора нет в реестре: {sorted(set(expected) - set(tiers))}"
    assert {name: tiers[name] for name in expected} == expected, (
        f"ярусы контрольных значений набора разошлись: "
        f"{ {name: tiers[name] for name in expected if name in tiers} }"
    )
    hard = [name for name, tier in expected.items() if tier == "hard"]
    advisory = [name for name, tier in expected.items() if tier == "advisory"]
    assert (
        len(hard) >= MIN_WL_CONTROL_HARD
    ), f"жёстких страховок меньше {MIN_WL_CONTROL_HARD}: {hard}"
    assert (
        len(advisory) >= MIN_WL_CONTROL_ADVISORY
    ), f"advisory-позиций меньше {MIN_WL_CONTROL_ADVISORY}: {advisory}"
    assert tuple(hard) == WL_CONTROL_HARD_NAMES_132, f"состав жёстких страховок поехал: {hard}"
    assert (
        tuple(advisory) == WL_CONTROL_ADVISORY_NAMES_132
    ), f"состав advisory-позиций поехал: {advisory}"

    sql_by_name = {str(item["name"]): str(item["sql"]) for item in entries}
    joined = " ".join(sql_by_name[name] for name in hard)
    for guard in (*WL_DDL_GUARD_NAMES_132, WL_READ_INDEX_NAME):
        assert guard in joined, f"жёсткая страховка не перечисляет охрану {guard}"
    for name in advisory:
        assert WL_RELATION_NAME in sql_by_name[name], f"позиция {name} не читает отношение"
    assert (
        len(entries) >= MIN_WL_CONTROL_REGISTRY
    ), f"реестр контрольных значений усох: {len(entries)} — позиция ADR-132 п. 9"
    assert len(tiers) == len(entries), "в реестре появились дубли имён контрольных значений"
    secret_tokens = ("token_cipher", "password_hash", "mask", "secret_enc", "dedup_key")
    watchlist_sql = " ".join(sql_by_name[name] for name in expected)
    for token in secret_tokens:
        assert token not in watchlist_sql, f"контрольное значение набора читает секрет {token}"


def test_раздача_прав_явная_четырьмя_глаголами_и_отношение_не_журнальное() -> None:
    source = _src("deploy/postgres/roles.sql")
    assert (
        source.count(WL_GRANT_LINE_132) == 1
    ), f"явной выдачи четырьмя глаголами нет ровно одной: {source.count(WL_GRANT_LINE_132)}"
    grant_line = next(line for line in source.splitlines() if line == WL_GRANT_LINE_132)
    verbs = [verb for verb in WL_GRANT_VERBS_132 if verb in grant_line]
    assert (
        len(verbs) >= MIN_WL_GRANT_VERBS
    ), f"глаголов раздачи меньше {MIN_WL_GRANT_VERBS}: {verbs}"
    assert len(WL_GRANT_VERBS_132) == MIN_WL_GRANT_VERBS, "реестр глаголов полного DML усёкся"
    assert (
        "TRUNCATE" not in grant_line
    ), "приложению выдан TRUNCATE рабочего состояния — файл прав отзывов не содержит"

    section_start = source.index("-- 3.7)")
    section = source[section_start : source.index("-- 4) Журнал")]
    assert (
        len(WL_ROLES_SECTION_MARKS_132) >= MIN_WL_ROLES_SECTION_MARKS
    ), "реестр отметок раздела 3.7 усёкся"
    for mark in WL_ROLES_SECTION_MARKS_132:
        assert mark in section, f"раздел 3.7 файла прав не называет {mark}"
    outside = source.replace(section, "")
    doubled = [
        line.strip()
        for line in outside.splitlines()
        if line.strip().startswith(("GRANT", "REVOKE")) and WL_RELATION_NAME in line
    ]
    assert not doubled, f"у набора появилось две раздачи прав: {doubled}"
    assert "REVOKE" not in grant_line, "у рабочего состояния появился отзыв прав"

    assert (
        WL_RELATION_NAME not in APPEND_ONLY_TABLES
    ), "наблюдение попало в реестр append-only — снятие наблюдения стало бы незаконным (ADR-132 п. 7)"
    assert (
        len(APPEND_ONLY_TABLES) >= MIN_WL_APPEND_ONLY_NAMES
    ), f"реестр append-only усох: {sorted(APPEND_ONLY_TABLES)}"


def test_срез_не_заводит_имён_журнала_а_реестр_остаётся_сорок_три() -> None:
    assert (
        len(AUDIT_ACTIONS) >= MIN_WL_AUDIT_ACTIONS
    ), f"имён журнала меньше {MIN_WL_AUDIT_ACTIONS}: {len(AUDIT_ACTIONS)}"
    assert len(AUDIT_ACTIONS) == MIN_WL_AUDIT_ACTIONS, (
        f"имён журнала должно быть ровно {MIN_WL_AUDIT_ACTIONS}: {len(AUDIT_ACTIONS)} — "
        "новое имя §8.7 заводится только правкой ТЗ заказчиком (прецедент ADR-094, ADR-113)"
    )
    for name in AUDIT_ACTIONS:
        assert (
            "watchlist" not in name
        ), f"в реестре появилось имя наблюдения {name} — порождающей ветви у него нет"
        assert (
            "наблюд" not in name
        ), f"в реестре появилось русское имя наблюдения {name} — порождающей ветви у него нет"
    store_src = _src("packages/storage/watchlist_store.py")
    names_src = _src("packages/storage/watchlist_names.py")
    for label, source in (("носитель", store_src), ("модуль имён", names_src)):
        assert (
            "append_audit" not in source
        ), f"{label} лезет в журнал: единственную точку закрепит ADR-025"
        assert (
            "packages.identity.audit" not in source
        ), f"{label} импортирует реестр имён журнала — писателя строк у среза нет"
    live_src = _src("tests/integration/test_watchlist_db.py")
    assert (
        "_watchlist_journal_rows" in live_src
    ), "живая половина перестала показывать, что срез не пишет журнал"
    store_tree = _tree("packages/storage/watchlist_store.py")
    imported = {
        alias.name
        for node in ast.walk(store_tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    } | {node.attr for node in ast.walk(store_tree) if isinstance(node, ast.Attribute)}
    assert (
        "APPEND_ONLY_TABLES" not in imported
    ), "носитель импортирует реестр append-only — отношение перестало быть рабочим состоянием"
    assert "packages.storage.base" not in {
        node.module or "" for node in ast.walk(store_tree) if isinstance(node, ast.ImportFrom)
    }, "носитель ссылается на base-слой журнальных реестров"
    assert (
        store_src.count("APPEND_ONLY_TABLES") == 1
    ), "упоминаний append-only в носителе не одно — проза обязана оставаться одной"
    model_src = _src("packages/storage/models.py")
    assert "class WatchlistRecord" in model_src, "модель набора наблюдения исчезла из модели"
    assert (
        "backtest_warning_closures" in model_src
    ), "модель подтверждений оператора исчезла из того же файла — чужой срез задет"


def test_таблица_границ_оформления_сверяется_с_константами_гейта_в_обе_стороны() -> None:
    pairs = _adr132_floor_pairs()
    assert (
        len(pairs) == MIN_WL_FLOOR_ROWS
    ), f"строк таблицы границ меньше {MIN_WL_FLOOR_ROWS}: {len(pairs)}"
    names = [name for name, _value in pairs]
    assert len(set(names)) == len(names), f"в таблице границ дубли имён: {names}"
    assert set(names) == set(FLOOR_FORMS_132), (
        f"строки таблицы границ разошлись с реестром гейта: "
        f"{sorted(set(names) ^ set(FLOOR_FORMS_132))}"
    )
    assert len(FLOOR_FORMS_132) >= MIN_WL_FLOOR_ROWS, "реестр границ усёкся"
    gate_values = {
        name: value
        for name, value in globals().items()
        if name.startswith("MIN_") and isinstance(value, int) and not isinstance(value, bool)
    }
    unknown = sorted(name for name in names if name not in gate_values)
    assert not unknown, f"строки таблицы ссылаются на несуществующие константы гейта: {unknown}"
    reported = [(name, value, gate_values[name]) for name, value in pairs]
    report_fields = {len(row) for row in reported}
    assert report_fields == {MIN_WL_FLOOR_REPORT_FIELDS}, (
        f"доклад о расхождении обязан держать {MIN_WL_FLOOR_REPORT_FIELDS} поля "
        f"(имя, число таблицы, число гейта): {sorted(report_fields)} — "
        "список пустой, поэтому форма сверяется по всем строкам таблицы, "
        "а не по расходящимся (приём `ADR-118` `K248`)"
    )
    diverged = [
        (doc_value, gate_value)
        for _name, doc_value, gate_value in reported
        if doc_value != gate_value
    ]
    assert not diverged, f"число в таблице границ не равно константе гейта: {diverged}"
    declared = sorted(
        node.target.id
        for node in _tree("tests/contract/test_watchlist_carrier_contract.py").body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id.startswith("MIN_")
    )
    missing = sorted(name for name in FLOOR_FORMS_132 if name not in declared)
    assert not missing, f"граница названа таблицей, но не объявлена константой: {missing}"
    assert len(gate_values) == len(declared) == MIN_WL_GATE_FLOOR_VALUES, (
        f"именованных границ гейта обязано быть ровно {MIN_WL_GATE_FLOOR_VALUES}: "
        f"отображение {len(gate_values)}, объявлений дерева {len(declared)} — "
        "снятая половина охраны фильтра расширяет отображение"
    )

    pairs_136 = _adr136_floor_pairs()
    assert len(pairs_136) == MIN_WL_FLOOR_ROWS_136, (
        f"строк таблицы границ `ADR-136` должно быть ровно {MIN_WL_FLOOR_ROWS_136}: "
        f"{len(pairs_136)} — снятая строка обнуляет держатель новой границы"
    )
    names_136 = [name for name, _value in pairs_136]
    assert len(set(names_136)) == len(names_136), f"в таблице границ дубли имён: {names_136}"
    assert set(names_136) == set(FLOOR_FORMS_136), (
        "строки таблицы границ `ADR-136` разошлись с реестром гейта: "
        f"{sorted(set(names_136) ^ set(FLOOR_FORMS_136))}"
    )
    assert not set(names_136) & set(
        FLOOR_FORMS_132
    ), "одна граница названа таблицами двух оформлений — переснять придётся не то число"
    gate_values = {
        name: value
        for name, value in globals().items()
        if name.startswith("MIN_") and isinstance(value, int) and not isinstance(value, bool)
    }
    unknown_136 = sorted(name for name in names_136 if name not in gate_values)
    assert (
        not unknown_136
    ), f"строки таблицы ссылаются на несуществующие константы гейта: {unknown_136}"
    reported_136 = [(name, value, gate_values[name]) for name, value in pairs_136]
    report_fields_136 = {len(row) for row in reported_136}
    assert report_fields_136 == {MIN_WL_FLOOR_REPORT_FIELDS}, (
        f"доклад о расхождении обязан держать {MIN_WL_FLOOR_REPORT_FIELDS} поля "
        f"(имя, число таблицы, число гейта): {sorted(report_fields_136)} — "
        "список пустой, поэтому форма сверяется по всем строкам таблицы, "
        "а не по расходящимся (приём `ADR-118` `K248`)"
    )
    diverged_136 = [
        (doc_value, gate_value)
        for _name, doc_value, gate_value in reported_136
        if doc_value != gate_value
    ]
    assert not diverged_136, f"число в таблице границ не равно константе гейта: {diverged_136}"
    missing_136 = sorted(name for name in FLOOR_FORMS_136 if name not in declared)
    assert not missing_136, f"граница названа таблицей, но не объявлена константой: {missing_136}"
    assert len(gate_values) == len(declared) == MIN_WL_GATE_FLOOR_VALUES, (
        f"именованных границ гейта обязано быть ровно {MIN_WL_GATE_FLOOR_VALUES}: "
        f"отображение {len(gate_values)}, объявлений дерева {len(declared)} — "
        "снятая половина охраны фильтра расширяет отображение"
    )

    pairs_137 = _adr137_floor_pairs()
    assert len(pairs_137) == MIN_WL_FLOOR_ROWS_137, (
        f"строк таблицы границ `ADR-137` должно быть ровно {MIN_WL_FLOOR_ROWS_137}: "
        f"{len(pairs_137)} — снятая строка обнуляет держатель новой границы"
    )
    names_137 = [name for name, _value in pairs_137]
    assert len(set(names_137)) == len(names_137), f"в таблице границ дубли имён: {names_137}"
    assert set(names_137) == set(FLOOR_FORMS_137), (
        "строки таблицы границ `ADR-137` разошлись с реестром гейта: "
        f"{sorted(set(names_137) ^ set(FLOOR_FORMS_137))}"
    )
    assert not set(names_137) & (
        set(FLOOR_FORMS_132) | set(FLOOR_FORMS_136)
    ), "одна граница названа таблицами трёх оформлений — переснять придётся не то число"
    gate_values_137 = {
        name: value
        for name, value in globals().items()
        if name.startswith("MIN_") and isinstance(value, int) and not isinstance(value, bool)
    }
    unknown_137 = sorted(name for name in names_137 if name not in gate_values_137)
    assert (
        not unknown_137
    ), f"строки таблицы ссылаются на несуществующие константы гейта: {unknown_137}"
    reported_137 = [(name, value, gate_values_137[name]) for name, value in pairs_137]
    report_fields_137 = {len(row) for row in reported_137}
    assert report_fields_137 == {MIN_WL_FLOOR_REPORT_FIELDS}, (
        f"доклад о расхождении обязан держать {MIN_WL_FLOOR_REPORT_FIELDS} поля "
        f"(имя, число таблицы, число гейта): {sorted(report_fields_137)} — "
        "список пустой, поэтому форма сверяется по всем строкам таблицы, "
        "а не по расходящимся (приём `ADR-118` `K248`)"
    )
    diverged_137 = [
        (doc_value, gate_value)
        for _name, doc_value, gate_value in reported_137
        if doc_value != gate_value
    ]
    assert not diverged_137, f"число в таблице границ не равно константе гейта: {diverged_137}"
    missing_137 = sorted(name for name in FLOOR_FORMS_137 if name not in declared)
    assert not missing_137, f"граница названа таблицей, но не объявлена константой: {missing_137}"
    assert len(gate_values_137) == len(declared) == MIN_WL_GATE_FLOOR_VALUES, (
        f"именованных границ гейта обязано быть ровно {MIN_WL_GATE_FLOOR_VALUES}: "
        f"отображение {len(gate_values_137)}, объявлений дерева {len(declared)} — "
        "снятая половина охраны фильтра расширяет отображение"
    )


def test_этот_гейт_держит_число_своих_проверок_и_утверждений() -> None:
    checks, asserts = _offline_counts("tests/contract/test_watchlist_carrier_contract.py")
    assert checks == MIN_WL_GATE_CHECKS, (
        f"проверок этого гейта должно быть ровно {MIN_WL_GATE_CHECKS}: {checks} — "
        "снятая или добавленная проверка обязана переснять границу и таблицу оформления"
    )
    assert asserts == MIN_WL_GATE_ASSERTS, (
        f"утверждений этого гейта должно быть ровно {MIN_WL_GATE_ASSERTS}: {asserts} — "
        "оглушённое или снятое утверждение красит контракт"
    )
    assert (
        len(WL_GATE_COUNTER_NAMES_132) >= MIN_WL_GATE_COUNTER_NAMES
    ), "реестр собственных счётцев гейта усёкся"


def test_второй_счёт_собственных_чисел_гейта_ведётся_по_дереву() -> None:
    tree = _tree("tests/contract/test_watchlist_carrier_contract.py")
    defs = _test_defs(tree)
    counted = sum(
        1
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
    )
    assert counted == len(defs), f"два счёта проверок разошлись: {counted} против {len(defs)}"
    assert (
        counted == MIN_WL_GATE_CHECKS
    ), f"второй счёт имени проверок не равен границе {MIN_WL_GATE_CHECKS}: {counted}"
    declared = sorted(
        node.target.id
        for node in tree.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id.startswith("MIN_")
    )
    used = sorted(
        {
            node.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Name) and node.id.startswith("MIN_WL_")
        }
        | {
            node.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Name) and node.id.startswith("MIN_ADR_")
        }
    )
    assert set(used) <= set(
        declared
    ), f"пол читается без объявления: {sorted(set(used) - set(declared))}"
    assert (
        len(declared) >= MIN_WL_FLOOR_ROWS
    ), f"полов объявлено меньше {MIN_WL_FLOOR_ROWS}: {len(declared)}"
    for name in WL_GATE_COUNTER_NAMES_132:
        assert name in declared, f"собственный счётец {name} не объявлен константой"


def test_тексты_предикатов_граница_окна_и_порядок_охран_заперты_вторым_счётом() -> None:
    """Второй независимый счёт против зелёных рядов матрицы `ADR-135`.

    Перестановка операндов (`Z0002`…`Z0012`) и переворот
    знака (`K0012`…`K0015`, `K0027`) внутри предикатов
    сборщиков на оффлайн-ногах зелёные: текст
    компилируется по-разному, но поведение
    подставного сеанса то же. Здесь тексты
    `where`/`order_by`/`limit`/`values`/`on_conflict`/`returning`
    собираются вторым счётом через `ast.unparse` и
    сверяются с закрытым эталоном (приём `LINK_TEXTS_111`
    из `ADR-111`). Числа границы окна чтения
    (`M0001`/`M0003`) читаются литералом из дерева,
    а не только константой. Порядок охран ревизии
    (`X0002`) и форма объявления ревизии (предпосылка
    ряда `K0389`: запасная ветвь `_revision_assignment`
    недостижима, пока `revision`/`down_revision` — `AnnAssign`)
    читаются тем же деревом.
    """
    tree = _tree("packages/storage/watchlist_store.py")
    found: list[str] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or node.name not in WL_BUILDERS_132:
            continue
        for sub in ast.walk(node):
            if (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and sub.func.attr
                in {
                    "where",
                    "order_by",
                    "limit",
                    "values",
                    "on_conflict_do_nothing",
                    "returning",
                }
            ):
                found.append(
                    f"{node.name}|{sub.func.attr}|"
                    + ",".join(ast.unparse(argument) for argument in sub.args)
                )
    assert tuple(sorted(found)) == WL_PREDICATE_TEXTS_135, (
        "тексты предикатов сборщиков "
        "разошлись с эталоном: " + str(sorted(set(found) ^ set(WL_PREDICATE_TEXTS_135)))
    )
    limits: dict[str, int] = {}
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id in {"WATCHLIST_ROWS_LIMIT_MAX", "WATCHLIST_ROWS_LIMIT_MIN"}
            and isinstance(node.value, ast.Constant)
        ):
            limits[node.target.id] = int(node.value.value)
    assert (
        limits["WATCHLIST_ROWS_LIMIT_MAX"],
        limits["WATCHLIST_ROWS_LIMIT_MIN"],
    ) == WL_ROWS_LIMIT_VALUES_135, (
        "числа границы окна в дереве носителя " "разошлись с замером: " + str(limits)
    )
    revision_tree = _tree("migrations/versions/0018_watchlist_rows.py")
    assert tuple(_ddl_guard_names(revision_tree)) == WL_DDL_ORDER_135, (
        "порядок или состав охран ревизии "
        "разошёлся с закрытым перечнем — "
        "разбор отказа носителем привязан "
        "к этим же именам (ряд `X0002` матрицы `ADR-135`)"
    )
    declared = {
        node.targets[0].id
        for node in revision_tree.body
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id in {"revision", "down_revision"}
    }
    annotated = {
        node.target.id
        for node in revision_tree.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id in {"revision", "down_revision"}
    }
    assert declared == {"revision", "down_revision"}, (
        "ревизия перестала объявлять "
        "`revision`/`down_revision` простым `Assign`: "
        "разбор носителя и `_revision_assignment` теряют имя"
    )
    assert annotated == set(), (
        "запертая посылка ряда `K0389` матрицы `ADR-135`: "
        "на нынешнем дереве ревизия объявляет имена простым "
        "`Assign`, поэтому ветвь `AnnAssign` в "
        "`_revision_assignment` недостижима — её снятие "
        "инертно ровно пока пуст этот набор"
    )


def test_остаток_матрицы_135_закрыт_пробами_а_эквивалентность_заперта_посылкой() -> None:
    # Названный остаток `ADR-135` п. 10: одиннадцать зелёных рядов самого носителя.
    # Семь закрываются пробами оффлайн-половины (оба `except` глагола снятия, ассерт
    # отката в ветви расхождения счётчиков, запасное имя охраны при отказе до разбора);
    # четыре остаются зелёными названными эквивалентностями, и одна из них держится
    # запертой посылкой о совпадении перечней имён охран.
    unit_tree = _tree("tests/unit/test_watchlist_store.py")
    bodies = {
        node.name: node
        for node in unit_tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    }
    sites = WL_FINDING_PROBE_SITES_136
    assert (
        len(sites) == MIN_WL_FINDING_PROBE_SITES
    ), f"пар «файл проверок ↔ проба» меньше {MIN_WL_FINDING_PROBE_SITES}: {sites}"
    for rel, name in sites:
        assert name in bodies, f"проба, закрывающая ряд матрицы `ADR-135`, пропала из {rel}: {name}"
    claims = WL_FINDING_WORD_CLAIMS_136
    assert {name for name, _word in claims} == {
        name for _rel, name in sites
    }, "реестр слов и реестр проб закрытых рядов разошлись составом"
    witnesses = 0
    for name, word in claims:
        body = bodies[name]
        read_word = [
            node
            for node in ast.walk(body)
            if isinstance(node, ast.Compare)
            and isinstance(node.left, ast.Call)
            and getattr(node.left.func, "id", None) == "_word"
            and any(isinstance(item, ast.Name) and item.id == word for item in node.comparators)
        ]
        assert read_word, (
            f"проба {name} не читает слово носителя {word}: закрытие ряда матрицы "
            "`ADR-135` ничем не держится"
        )
        witnesses += sum(
            1
            for node in ast.walk(body)
            if isinstance(node, ast.Compare)
            and isinstance(node.left, ast.Attribute)
            and node.left.attr == "rollbacks"
            and any(isinstance(item, ast.Constant) and item.value == 1 for item in node.comparators)
        )
    assert witnesses == MIN_WL_FINDING_ROLLBACK_WITNESSES, (
        f"свидетелей отката в названных пробах должно быть ровно "
        f"{MIN_WL_FINDING_ROLLBACK_WITNESSES}: снятый `session.rollback()` красит и матрицу, "
        "и этот держатель"
    )

    store_tree = _tree("packages/storage/watchlist_store.py")
    call_counts = {
        node.name: sum(
            1
            for inner in ast.walk(node)
            if isinstance(inner, ast.Call) and getattr(inner.func, "id", None) == "_db_error_words"
        )
        for node in store_tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    }
    measured = {name: count for name, count in call_counts.items() if count}
    assert measured == dict(WL_DB_ERROR_CALL_SITES_136), (
        f"места вызова разбора отказа базы разошлись: {sorted(measured.items())} против "
        f"{sorted(WL_DB_ERROR_CALL_SITES_136)} — снятый вызов во втором `except` глагола"
        " снятия (ряд `X0037` матрицы `ADR-135`) обязан красить контракт"
    )
    assert (
        len(measured) == MIN_WL_DB_ERROR_CALL_FUNCTIONS
    ), f"функций с разбором отказа должно быть {MIN_WL_DB_ERROR_CALL_FUNCTIONS}: {sorted(measured)}"
    assert (
        sum(measured.values()) == MIN_WL_DB_ERROR_CALLS
    ), f"точек вызова разбора отказа должно быть {MIN_WL_DB_ERROR_CALLS}"

    fallback = [
        node
        for node in ast.walk(store_tree)
        if isinstance(node, ast.Constant) and node.value == WL_CONSTRAINT_FALLBACK_TEXT_136
    ]
    assert len(fallback) == MIN_WL_CONSTRAINT_FALLBACK_SITES, (
        f"запасных написаний пустого имени охраны должно быть ровно "
        f"{MIN_WL_CONSTRAINT_FALLBACK_SITES}: снятая клетка имени (ряд `B0012`) обязана"
        " красить и пробу, и этот держатель"
    )

    guard_names = set(watchlist_names.WATCHLIST_GUARD_NAMES)
    word_names = set(watchlist_store.WATCHLIST_GUARD_WORD_BY_NAME)
    assert guard_names == word_names == {name for name, _word in WL_GUARD_WORD_PAIRS_132}, (
        "запертая посылка ряда `B0007` матрицы `ADR-135`: перечни имён охран и имён их слов"
        " совпадают, поэтому перевод `and` → `or` в предикате знакомства с охраной инертен"
        f" ровно пока совпадают эти {MIN_WL_GUARD_NAME_SETS} множества"
    )
