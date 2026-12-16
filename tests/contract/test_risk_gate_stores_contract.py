"""Гейт среза `T-303` `R5`: два носителя риск-гейта (`ADR-105`).

Носители — `packages/storage/risk_limit_store.py` (ряды разрешений `§6.5`) и
`packages/storage/risk_event_store.py` (журнал решений `§4.8`). Гейт держит шесть вещей:

1. **Слова названы значениями, а перечни — составами.** Подменённое значение слова
   (`RISK_LIMIT_ROW_INSERTED` = `"RISK_LIMIT_BATCH_EMPTY"`) офлайн-пробам не мешает: тесты
   сравнивают вердикт со значением той же константы. Поэтому имя обязано равняться значению
   (приём `ADR-099`), а исключения названы отдельным отображением.
2. **Места отказа названы словом, числом и функцией.** Счётчик ведётся по паре
   «квалифицированное имя функции → имя слова»: снятый `raise` в одной точке не прячется за
   таким же словом в другой (три счёта публикации и пара счётцов наличия — разные места).
3. **Ни одно объявленное слово не остаётся без ветви.** Находка матрицы подмен (`ADR-105`
   раздел 14 п. 2): `RISK_EVENT_RECORD_CODE_MISMATCH` был объявлен закрытым перечнем, но ни
   одной ветвью не выставлялся, а прежняя проба живого файла считала вхождения имени слова в
   **текст** файла — объявления и записи в перечень хватает на два вхождения. Гейт сверяет
   слова, выставленные `raise`, `return` или аргументом вызова, с перечнем; слова слоя без
   собственной ветви (`note.verdict` из `resolve_limits`) названы отдельно и держатся
   поведенческими пробами.
4. **Знаки ветвей охраны — закрытый перечень с полом.** Ослабление условия
   (`kind == EVENT_KIND_RELAXATION and code not in RELAXABLE_RULE_CODES`,
   `before_body == expected`) меняет поведение, но офлайн-набор может остаться зелёным.
5. **Вызовы охраны и тексты вызовов операторов заперты.** Число вызовов
   `_cross_guard_code_kind`, `_require_doc_keys`, `_triple_conditions` и полный перечень
   аргументов `where`/`values`/`on_conflict_do_update` — тем подмена оператора сравнения
   внутри `WHERE` отличается от «ничего не произошло».
6. **Схема, права, реестр копий, шаг CI и оформление сверяются с носителями.** Ряду
   разрешения — полный `DML`, журналу — `SELECT`/`INSERT` и полный отзыв (`ADR-025`);
   `APPEND_ONLY_TABLES` содержит `risk_events` и не содержит `risk_limits`.

Проверки читают исходный текст и дерево носителей, а не обращаются к базе: о правилах базы
говорит `tests/integration/test_risk_gate_db.py`.
"""

from __future__ import annotations

import ast
import collections
import inspect
import re
from pathlib import Path
from typing import Final

import yaml

from packages.risk_gate import HEURISTIC_RULE_CODES
from packages.risk_gate.checks import RELAXABLE_RULE_CODES as CARRIER_RELAXABLE_RULE_CODES
from packages.risk_gate.model import (
    RISK_ALL_REFUSALS as LAYER_ALL_REFUSALS,
)
from packages.risk_gate.model import (
    RISK_ARG_MOMENT_AS_TEXT,
    RISK_ARG_MOMENT_NOT_AWARE,
    RISK_ARG_MOMENT_NOT_DATETIME,
    RISK_ROW_MOMENT_AS_TEXT,
    RISK_ROW_MOMENT_NOT_AWARE,
    RISK_ROW_MOMENT_NOT_DATETIME,
)
from packages.risk_gate.model import RISK_EVENT_NAMED_CODES as CARRIER_EVENT_NAMED_CODES
from packages.storage import models
from packages.storage import risk_event_store as event_carrier
from packages.storage import risk_limit_store as limit_carrier
from packages.storage.base import APPEND_ONLY_TABLES
from packages.storage.risk_event_store import (
    ABSENCE_UNITS as CARRIER_ABSENCE_UNITS,
)
from packages.storage.risk_event_store import (
    EVENT_DOC_KEYS as CARRIER_EVENT_DOC_KEYS,
)
from packages.storage.risk_event_store import (
    EVENT_OPTIONAL_DOC_KEYS as CARRIER_EVENT_OPTIONAL_DOC_KEYS,
)
from packages.storage.risk_event_store import (
    EVENT_RECORD_KINDS as CARRIER_EVENT_RECORD_KINDS,
)
from packages.storage.risk_event_store import (
    READING_DOC_KEYS as CARRIER_READING_DOC_KEYS,
)
from packages.storage.risk_event_store import (
    RELAXATION_DOC_KEYS as CARRIER_RELAXATION_DOC_KEYS,
)
from packages.storage.risk_event_store import (
    RISK_EVENT_GUARD_NAMES as CARRIER_EVENT_GUARD_NAMES,
)
from packages.storage.risk_event_store import (
    RISK_EVENT_LAYER_REFUSALS as CARRIER_EVENT_LAYER_REFUSALS,
)
from packages.storage.risk_event_store import (
    RISK_EVENT_REFUSALS as CARRIER_EVENT_REFUSALS,
)
from packages.storage.risk_event_store import (
    RISK_EVENT_VERDICTS as CARRIER_EVENT_VERDICTS,
)
from packages.storage.risk_event_store import (
    SNAPSHOT_DOC_KEYS as CARRIER_SNAPSHOT_DOC_KEYS,
)
from packages.storage.risk_event_store import (
    VERDICT_DOC_KEYS as CARRIER_VERDICT_DOC_KEYS,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_ABSENT_CAUSE as CARRIER_LIMIT_ABSENT_CAUSE,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_BODY_COLUMNS as CARRIER_LIMIT_BODY_COLUMNS,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_DELETE_VERDICTS as CARRIER_LIMIT_DELETE_VERDICTS,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_GUARD_NAMES as CARRIER_LIMIT_GUARD_NAMES,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_INSERTED_CAUSE as CARRIER_LIMIT_INSERTED_CAUSE,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_KEPT_CAUSE as CARRIER_LIMIT_KEPT_CAUSE,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_KEY_COLUMNS as CARRIER_LIMIT_KEY_COLUMNS,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_LAYER_REFUSALS as CARRIER_LIMIT_LAYER_REFUSALS,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_REFUSALS as CARRIER_LIMIT_REFUSALS,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_REMOVED_CAUSE as CARRIER_LIMIT_REMOVED_CAUSE,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_REPLACED_CAUSE as CARRIER_LIMIT_REPLACED_CAUSE,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_VERDICT_CAUSES as CARRIER_LIMIT_VERDICT_CAUSES,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_WRITE_REFUSALS as CARRIER_LIMIT_WRITE_REFUSALS,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_WRITE_VERDICTS as CARRIER_LIMIT_WRITE_VERDICTS,
)

CI_FILE = Path(".github/workflows/ci.yml")
ROLES_FILE = Path("deploy/postgres/roles.sql")
CONTROL_FILE = Path("deploy/backup/control_queries.toml")
REVISION_FILE = Path("migrations/versions/0014_risk_gate_limit_rows_and_event_journal.py")
ADR_FILE = Path("docs/adr/ADR-105-risk-gate-limit-rows-and-event-journal-carrier-gate.md")
LIMIT_UNIT_FILE = Path("tests/unit/test_risk_limit_store.py")
EVENT_UNIT_FILE = Path("tests/unit/test_risk_event_store.py")
LIVE_FILE = Path("tests/integration/test_risk_gate_db.py")

LIMIT_SOURCE: Final = inspect.getsource(limit_carrier)
EVENT_SOURCE: Final = inspect.getsource(event_carrier)
_LIMIT_TREE: Final = ast.parse(LIMIT_SOURCE)
_EVENT_TREE: Final = ast.parse(EVENT_SOURCE)

# --- реестры: составы, места отказа, вызовы, тексты операторов ----------------------

CALL_NAMES: frozenset[str] = frozenset(
    {
        "delete",
        "filter_by",
        "group_by",
        "having",
        "on_conflict_do_nothing",
        "on_conflict_do_update",
        "order_by",
        "returning",
        "select",
        "update",
        "values",
        "where",
    }
)

LIMIT_PREFIXES: tuple[str, ...] = ("RISK_LIMIT_", "RISK_ROW_", "LIMIT_ROW_")
EVENT_PREFIXES: tuple[str, ...] = ("RISK_EVENT_", "RISK_ROW_")

# слова «имя = значение» (имя обязано равняться значению) и названные исключения
LIMIT_WORD_NAMES: frozenset[str] = frozenset(
    {
        "RISK_LIMIT_BATCH_EMPTY",
        "RISK_LIMIT_BODY_DIVERGED",
        "RISK_LIMIT_CONSTRAINT_UNRECOGNIZED",
        "RISK_LIMIT_CONSTRAINT_VIOLATION",
        "RISK_LIMIT_READ_COUNT_DIVERGED",
        "RISK_LIMIT_READ_FAILED",
        "RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL",
        "RISK_LIMIT_REPORT_CAUSE_UNKNOWN",
        "RISK_LIMIT_REPORT_VERDICT_UNKNOWN",
        "RISK_LIMIT_ROW_ABSENT",
        "RISK_LIMIT_ROW_DUPLICATE_RACE",
        "RISK_LIMIT_ROW_INSERTED",
        "RISK_LIMIT_ROW_KEPT_EQUAL",
        "RISK_LIMIT_ROW_MISSING_ACTOR",
        "RISK_LIMIT_ROW_MISSING_MOMENT",
        "RISK_LIMIT_ROW_REMOVED",
        "RISK_LIMIT_ROW_REPLACED",
        "RISK_LIMIT_TRIPLE_BLANK",
        "RISK_LIMIT_TRIPLE_VANISHED",
        "RISK_LIMIT_WRITE_COUNT_DIVERGED",
        "RISK_LIMIT_WRITE_FAILED",
    }
)

LIMIT_WORD_EXCEPTIONS: dict[str, str] = {
    "RISK_LIMIT_INSERTED_CAUSE": "RISK_LIMIT_ROW_NEW_TRIPLE",
    "RISK_LIMIT_REPLACED_CAUSE": "RISK_LIMIT_ROW_BODY_CHANGED",
    "RISK_LIMIT_KEPT_CAUSE": "RISK_LIMIT_ROW_BODY_IDENTICAL",
    "RISK_LIMIT_REMOVED_CAUSE": "RISK_LIMIT_ROW_DELETION_ONE_ROW",
    "RISK_LIMIT_ABSENT_CAUSE": "RISK_LIMIT_ROW_DELETION_NO_ROWS",
}

EVENT_WORD_NAMES: frozenset[str] = frozenset(
    {
        "RISK_EVENT_ABSENCE_FORM",
        "RISK_EVENT_CONSTRAINT_UNRECOGNIZED",
        "RISK_EVENT_CONSTRAINT_VIOLATION",
        "RISK_EVENT_DECIMAL_FORM",
        "RISK_EVENT_DOC_KEY_MISSING",
        "RISK_EVENT_DOC_KEY_UNKNOWN",
        "RISK_EVENT_DOC_SHAPE",
        "RISK_EVENT_ENVELOPE_UNKNOWN",
        "RISK_EVENT_FIELDS_SHAPE",
        "RISK_EVENT_ID_NOT_RETURNED",
        "RISK_EVENT_MOMENT_FORM",
        "RISK_EVENT_NAMED_CODE_UNKNOWN",
        "RISK_EVENT_PRESENCE_COUNT_DIVERGED",
        "RISK_EVENT_PUBLISHED",
        "RISK_EVENT_PUBLISH_COUNT_DIVERGED",
        "RISK_EVENT_READ_FAILED",
        "RISK_EVENT_RECORD_CODE_MISMATCH",
        "RISK_EVENT_RECORD_KIND_UNKNOWN",
        "RISK_EVENT_RELAXATION_FORBIDDEN",
        "RISK_EVENT_RELAXATION_REQUIRED",
        "RISK_EVENT_REREAD_MISMATCH",
        "RISK_EVENT_ROW_VANISHED",
        "RISK_EVENT_SNAPSHOT_FORBIDDEN",
        "RISK_EVENT_SNAPSHOT_REQUIRED",
        "RISK_EVENT_VALUE_FORM",
        "RISK_EVENT_WRITE_FAILED",
    }
)

EVENT_WORD_EXCEPTIONS: dict[str, str] = {
    "EVENT_ENVELOPE": "risk-event/1",
    "SNAPSHOT_ENVELOPE": "risk-snapshot/1",
    "EVENT_KIND_DENIAL": "denial",
    "EVENT_KIND_NAMED": "named",
    "EVENT_KIND_RELAXATION": "relaxation",
}

LIMIT_SQLSTATE_NAMES: dict[str, str] = {
    "SQLSTATE_CHECK_VIOLATION": "23514",
    "SQLSTATE_NOT_NULL_VIOLATION": "23502",
    "SQLSTATE_REFERRAL_VIOLATION": "23503",
    "SQLSTATE_UNIQUE_VIOLATION": "23505",
}

EVENT_SQLSTATE_NAMES: dict[str, str] = {
    "SQLSTATE_CHECK_VIOLATION": "23514",
    "SQLSTATE_NOT_NULL_VIOLATION": "23502",
    "SQLSTATE_UNIQUE_VIOLATION": "23505",
}

# закрытые перечни (литералы гейта, а не вычисление из носителя)
LIMIT_KEY_COLUMNS: tuple[str, ...] = ("scope", "ref_id", "key")

LIMIT_BODY_COLUMNS: tuple[str, ...] = (
    "value",
    "unit",
    "min_ok",
    "max_ok",
    "updated_by",
    "updated_at",
)

LIMIT_WRITE_VERDICTS: tuple[str, ...] = (
    "RISK_LIMIT_ROW_INSERTED",
    "RISK_LIMIT_ROW_REPLACED",
    "RISK_LIMIT_ROW_KEPT_EQUAL",
)

LIMIT_DELETE_VERDICTS: tuple[str, ...] = (
    "RISK_LIMIT_ROW_REMOVED",
    "RISK_LIMIT_ROW_ABSENT",
)

LIMIT_VERDICT_CAUSES: dict[str, tuple[str, ...]] = {
    "RISK_LIMIT_ROW_INSERTED": ("RISK_LIMIT_ROW_NEW_TRIPLE",),
    "RISK_LIMIT_ROW_REPLACED": ("RISK_LIMIT_ROW_BODY_CHANGED",),
    "RISK_LIMIT_ROW_KEPT_EQUAL": ("RISK_LIMIT_ROW_BODY_IDENTICAL",),
    "RISK_LIMIT_ROW_REMOVED": ("RISK_LIMIT_ROW_DELETION_ONE_ROW",),
    "RISK_LIMIT_ROW_ABSENT": ("RISK_LIMIT_ROW_DELETION_NO_ROWS",),
}

LIMIT_NOTE_SURFACE_WORDS: frozenset[str] = frozenset(
    {
        "RISK_ROW_LIMIT_DUPLICATE",
        "RISK_LIMIT_ROW_OUT_OF_RANGE",
        "RISK_LIMIT_ROW_ABOVE_CEILING",
    }
)

LIMIT_WRITE_REFUSALS: tuple[str, ...] = (
    "RISK_LIMIT_BATCH_EMPTY",
    "RISK_LIMIT_TRIPLE_BLANK",
    "RISK_LIMIT_ROW_MISSING_ACTOR",
    "RISK_LIMIT_ROW_MISSING_MOMENT",
    "RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL",
    "RISK_LIMIT_TRIPLE_VANISHED",
    "RISK_LIMIT_BODY_DIVERGED",
    "RISK_LIMIT_WRITE_COUNT_DIVERGED",
    "RISK_LIMIT_ROW_DUPLICATE_RACE",
    "RISK_LIMIT_CONSTRAINT_VIOLATION",
    "RISK_LIMIT_CONSTRAINT_UNRECOGNIZED",
    "RISK_LIMIT_WRITE_FAILED",
    "RISK_LIMIT_READ_FAILED",
    "RISK_LIMIT_READ_COUNT_DIVERGED",
    "RISK_LIMIT_REPORT_VERDICT_UNKNOWN",
    "RISK_LIMIT_REPORT_CAUSE_UNKNOWN",
)

LIMIT_LAYER_REFUSALS: tuple[str, ...] = (
    "RISK_ROW_LIMIT_DUPLICATE",
    "RISK_LIMIT_ROW_OUT_OF_RANGE",
    "RISK_LIMIT_ROW_ABOVE_CEILING",
    "RISK_ROW_EVENT_SCOPE_UNKNOWN",
)

EVENT_REFUSALS: tuple[str, ...] = (
    "RISK_EVENT_ENVELOPE_UNKNOWN",
    "RISK_EVENT_DOC_KEY_UNKNOWN",
    "RISK_EVENT_DOC_KEY_MISSING",
    "RISK_EVENT_DOC_SHAPE",
    "RISK_EVENT_RECORD_KIND_UNKNOWN",
    "RISK_EVENT_RECORD_CODE_MISMATCH",
    "RISK_EVENT_SNAPSHOT_REQUIRED",
    "RISK_EVENT_SNAPSHOT_FORBIDDEN",
    "RISK_EVENT_RELAXATION_REQUIRED",
    "RISK_EVENT_RELAXATION_FORBIDDEN",
    "RISK_EVENT_NAMED_CODE_UNKNOWN",
    "RISK_EVENT_FIELDS_SHAPE",
    "RISK_EVENT_DECIMAL_FORM",
    "RISK_EVENT_MOMENT_FORM",
    "RISK_EVENT_VALUE_FORM",
    "RISK_EVENT_ABSENCE_FORM",
    "RISK_EVENT_PUBLISH_COUNT_DIVERGED",
    "RISK_EVENT_ID_NOT_RETURNED",
    "RISK_EVENT_ROW_VANISHED",
    "RISK_EVENT_REREAD_MISMATCH",
    "RISK_EVENT_PRESENCE_COUNT_DIVERGED",
    "RISK_EVENT_CONSTRAINT_VIOLATION",
    "RISK_EVENT_CONSTRAINT_UNRECOGNIZED",
    "RISK_EVENT_WRITE_FAILED",
    "RISK_EVENT_READ_FAILED",
)

EVENT_LAYER_REFUSALS: tuple[str, ...] = (
    "RISK_ROW_EVENT_CODE_SHAPE",
    "RISK_ROW_EVENT_SCOPE_UNKNOWN",
)

EVENT_VERDICTS: tuple[str, ...] = ("RISK_EVENT_PUBLISHED",)

EVENT_RECORD_KINDS: tuple[str, ...] = (
    "denial",
    "named",
    "relaxation",
)

EVENT_NAMED_CODES: tuple[str, ...] = ("margin_enabled",)

EVENT_DOC_KEYS: tuple[str, ...] = (
    "envelope",
    "kind",
    "fields",
    "snapshot",
    "relaxation",
)

EVENT_OPTIONAL_DOC_KEYS: tuple[str, ...] = (
    "snapshot",
    "relaxation",
)

SNAPSHOT_DOC_KEYS: tuple[str, ...] = (
    "envelope",
    "readings",
    "limits",
    "rule_verdicts",
    "relaxations",
)

READING_DOC_KEYS: tuple[str, ...] = (
    "name",
    "value",
    "unit",
    "reason",
)

VERDICT_DOC_KEYS: tuple[str, ...] = (
    "code",
    "verdict",
    "reason",
    "metrics",
)

RELAXATION_DOC_KEYS: tuple[str, ...] = (
    "code",
    "limit_key",
    "before",
    "after",
)

ABSENCE_UNITS: tuple[str, ...] = (
    "RISK_METRIC_UNMEASURED",
    "RISK_METRIC_NOT_REACHED",
)

LIMIT_CHECK_NAMES: tuple[str, ...] = (
    "ck_risk_limits_key_not_blank",
    "ck_risk_limits_ref_id_pairing",
    "ck_risk_limits_scope",
    "uq_risk_limits_scope_ref_id_key",
)

LIMIT_UNIQUE_KEY_NAME: str = "uq_risk_limits_scope_ref_id_key"

EVENT_CHECK_NAMES: tuple[str, ...] = (
    "ck_risk_events_code_not_blank",
    "ck_risk_events_severity",
)

RELAXABLE_RULE_CODES_105: tuple[str, ...] = (
    "R12",
    "R13",
    "R24",
)

# знаки логики разбора отказа базы: запас чтения сообщения, ограничения и кода
LIMIT_DB_ERROR_MARKS: tuple[str, ...] = (
    "And: constraint in RISK_LIMIT_GUARD_NAMES | sqlstate in CONSTRAINT_SQLSTATES",
    "Eq: RISK_LIMIT_UNIQUE_KEY_NAME | constraint",
    "In: CONSTRAINT_SQLSTATES | sqlstate",
    "In: CONSTRAINT_SQLSTATES | sqlstate",
    "In: RISK_LIMIT_GUARD_NAMES | constraint",
    "Or: '' | getattr(diag, 'constraint_name', '')",
    "Or: '' | getattr(error.orig, 'sqlstate', '')",
    "Or: 'без имени' | constraint",
    "Or: 'без имени' | constraint",
    "Or: 'неизвестен' | sqlstate",
    "Or: getattr(diag, 'message_default', '') | getattr(error.orig, 'args', '')",
)

EVENT_DB_ERROR_MARKS: tuple[str, ...] = (
    "And: constraint in RISK_EVENT_GUARD_NAMES | sqlstate in CONSTRAINT_SQLSTATES",
    "In: CONSTRAINT_SQLSTATES | sqlstate",
    "In: CONSTRAINT_SQLSTATES | sqlstate",
    "In: RISK_EVENT_GUARD_NAMES | constraint",
    "Or: '' | getattr(diag, 'constraint_name', '')",
    "Or: '' | getattr(error.orig, 'sqlstate', '')",
    "Or: 'без имени' | constraint",
    "Or: 'без имени' | constraint",
    "Or: 'неизвестен' | sqlstate",
    "Or: getattr(diag, 'message_default', '') | getattr(error.orig, 'args', '')",
)

# знаки сравнений по колонкам ряда: предикат тройки, предикат наличия и чтения
LIMIT_RECORD_MARKS: tuple[str, ...] = (
    "Eq: RiskLimitRecord.key | key",
    "Eq: RiskLimitRecord.ref_id | ref_id",
    "Eq: RiskLimitRecord.scope | scope",
)

EVENT_RECORD_MARKS: tuple[str, ...] = (
    "Eq: RiskEventRecord.code | name",
    "Eq: RiskEventRecord.id | event_id",
    "Eq: RiskEventRecord.ref_id | ref_id",
    "Eq: RiskEventRecord.scope | scope",
)

# коды состояний, которые носитель называет охраной базы (состав у носителей разный)
LIMIT_SQLSTATE_CODES_105: tuple[str, ...] = ("23502", "23503", "23505", "23514")

EVENT_SQLSTATE_CODES_105: tuple[str, ...] = ("23502", "23505", "23514")

# слова, которыми предпроверка ряда называет свои проблемы (три, не меньше)
LIMIT_GUARD_APPEND_WORDS: tuple[str, ...] = (
    "RISK_LIMIT_PAIRING_CHECK_NAME",
    "RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL",
    "RISK_LIMIT_ROW_MISSING_ACTOR",
    "RISK_LIMIT_ROW_MISSING_MOMENT",
)

CONTROL_VALUES: tuple[tuple[str, str], ...] = (
    ("risk_limits_unique_key", "hard"),
    ("risk_limits_checks", "hard"),
    ("risk_events_checks", "hard"),
    ("risk_limits_count", "advisory"),
    ("risk_limits_scopes", "advisory"),
    ("risk_events_count", "advisory"),
    ("risk_events_last_moment", "advisory"),
)

# знаки ветвей охраны (полный состав, а не подмножество)
LIMIT_GUARD_MARKS: tuple[str, ...] = (
    "constraint in RISK_LIMIT_GUARD_NAMES and sqlstate in CONSTRAINT_SQLSTATES",
    "sqlstate in CONSTRAINT_SQLSTATES",
    "not isinstance(scope, str) or scope not in LIMIT_SCOPES",
    "not isinstance(key, str) or not key.strip()",
    "ref_id is not None and (not isinstance(ref_id, str) or not ref_id.strip())",
    "scope != 'global' and ref_id is None",
    "scope == 'global' and ref_id is not None",
    "row.updated_by is None or not str(row.updated_by).strip()",
    "row.updated_at is None",
    "row.scope == 'global' and row.ref_id is not None",
    "not rows",
    "problems",
    "after is not None or rowcount > 1",
    "rowcount == 1",
    "total != len(rows)",
    "constraint == RISK_LIMIT_UNIQUE_KEY_NAME",
    "note.key in delivered",
    "self.verdict not in RISK_LIMIT_WRITE_VERDICTS",
    "self.cause not in allowed",
    "self.verdict not in RISK_LIMIT_DELETE_VERDICTS",
    "self.cause not in allowed",
    "rowcount != 1",
    "after is None",
    "observed != expected",
    "not pre_existing",
    "before_body == expected",
)

EVENT_GUARD_MARKS: tuple[str, ...] = (
    "constraint in RISK_EVENT_GUARD_NAMES and sqlstate in CONSTRAINT_SQLSTATES",
    "sqlstate in CONSTRAINT_SQLSTATES",
    "value.tzinfo is None or value.tzinfo.utcoffset(value) is None",
    "spec.kind in {METRIC_KIND_AMOUNT, METRIC_KIND_SIGNED, METRIC_KIND_LEVEL}",
    "spec.kind == METRIC_KIND_MOMENT",
    "spec.kind in {METRIC_KIND_FLAG, METRIC_KIND_COUNT, METRIC_KIND_TEXT, METRIC_KIND_LIST}",
    "not isinstance(text, str)",
    "not isinstance(text, str)",
    "moment.tzinfo is None or moment.tzinfo.utcoffset(moment) is None",
    "spec is None",
    "kind == METRIC_KIND_FLAG",
    "kind == METRIC_KIND_COUNT",
    "kind in {METRIC_KIND_AMOUNT, METRIC_KIND_SIGNED, METRIC_KIND_LEVEL}",
    "kind == METRIC_KIND_MOMENT",
    "kind == METRIC_KIND_TEXT",
    "kind == METRIC_KIND_LIST",
    "unknown",
    "missing",
    "not isinstance(doc, Mapping)",
    "doc.get('envelope') != SNAPSHOT_ENVELOPE",
    "not isinstance(readings_doc, list)",
    "not isinstance(limits_doc, Mapping)",
    "not isinstance(verdicts_doc, list)",
    "not isinstance(relaxations_doc, list)",
    "code not in RISK_EVENT_NAMED_CODES",
    "len(code) != 3 or not code.startswith('R') or (not code[1:].isdigit())",
    "kind not in EVENT_RECORD_KINDS",
    "kind == EVENT_KIND_NAMED",
    "kind == EVENT_KIND_RELAXATION and code not in RELAXABLE_RULE_CODES",
    "kind == EVENT_KIND_DENIAL and snapshot is None",
    "kind != EVENT_KIND_DENIAL and snapshot is not None",
    "kind == EVENT_KIND_RELAXATION and relaxation is None",
    "kind != EVENT_KIND_RELAXATION and relaxation is not None",
    "snapshot is not None",
    "relaxation is not None",
    "not isinstance(details, Mapping)",
    "details.get('envelope') != EVENT_ENVELOPE",
    "kind not in EVENT_RECORD_KINDS",
    "not isinstance(fields_doc, Mapping) or not all((isinstance(key, str) and isinstance(value, str) for key, value in fields_doc.items()))",
    "relaxation_doc is not None",
    "kind == EVENT_KIND_DENIAL and snapshot is None",
    "kind != EVENT_KIND_DENIAL and snapshot is not None",
    "kind == EVENT_KIND_RELAXATION and relaxation is None",
    "kind != EVENT_KIND_RELAXATION and relaxation is not None",
    "rowcount != 1",
    "event_id is None",
    "observed != expected",
    "record is None",
    "scope not in LIMIT_SCOPES",
    "scope not in LIMIT_SCOPES",
    "exists_flag != (total > 0)",
    "reading.unit in ABSENCE_UNITS",
    "not isinstance(reading.value, datetime)",
    "not isinstance(value, bool)",
    "isinstance(value, bool) or not isinstance(value, int)",
    "not isinstance(value, str)",
    "not isinstance(value, list | tuple) or not all((isinstance(item, str) for item in value))",
    "not isinstance(item, Mapping)",
    "value is None",
    "not isinstance(item, Mapping)",
    "not isinstance(metrics, list) or not all((isinstance(m, str) for m in metrics))",
    "not isinstance(item, Mapping)",
    "self.kind not in EVENT_RECORD_KINDS",
    "not isinstance(relaxation_doc, Mapping)",
    "self.verdict not in RISK_EVENT_VERDICTS",
    "unit not in ABSENCE_UNITS or not isinstance(reason, str) or (not reason)",
)

# места отказа: (функция, слово) → число
LIMIT_RAISE_SITE_COUNTS: dict[tuple[str, str], int] = {
    ("RiskLimitDeleteReport.__post_init__", "RISK_LIMIT_DELETE_VERDICTS"): 1,
    ("RiskLimitDeleteReport.__post_init__", "RISK_LIMIT_REPORT_CAUSE_UNKNOWN"): 1,
    ("RiskLimitDeleteReport.__post_init__", "RISK_LIMIT_REPORT_VERDICT_UNKNOWN"): 1,
    ("RiskLimitWriteReport.__post_init__", "RISK_LIMIT_REPORT_CAUSE_UNKNOWN"): 1,
    ("RiskLimitWriteReport.__post_init__", "RISK_LIMIT_REPORT_VERDICT_UNKNOWN"): 1,
    ("RiskLimitWriteReport.__post_init__", "RISK_LIMIT_WRITE_VERDICTS"): 1,
    ("_require_rows_acceptable", "RISK_LIMIT_BATCH_EMPTY"): 1,
    ("_require_triple", "RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL"): 1,
    ("_require_triple", "RISK_LIMIT_TRIPLE_BLANK"): 3,
    ("_require_triple", "RISK_ROW_EVENT_SCOPE_UNKNOWN"): 1,
    ("delete_limit_row", "RISK_LIMIT_WRITE_COUNT_DIVERGED"): 1,
    ("read_effective_limits", "RISK_LIMIT_READ_COUNT_DIVERGED"): 1,
    ("read_effective_limits", "RISK_LIMIT_READ_FAILED"): 1,
    ("read_limit_rows", "RISK_LIMIT_READ_FAILED"): 1,
    ("write_limit_rows", "RISK_LIMIT_BODY_DIVERGED"): 1,
    ("write_limit_rows", "RISK_LIMIT_TRIPLE_VANISHED"): 1,
    ("write_limit_rows", "RISK_LIMIT_WRITE_COUNT_DIVERGED"): 1,
}

EVENT_RAISE_SITE_COUNTS: dict[tuple[str, str], int] = {
    ("RiskEventPublishReport.__post_init__", "RISK_EVENT_ENVELOPE_UNKNOWN"): 1,
    ("RiskEventPublishReport.__post_init__", "RISK_EVENT_VERDICTS"): 1,
    ("RiskEventRecordView.__post_init__", "RISK_EVENT_RECORD_KIND_UNKNOWN"): 1,
    ("_cross_guard_code_kind", "RISK_EVENT_RECORD_CODE_MISMATCH"): 1,
    ("_cross_guard_code_kind", "RISK_EVENT_RECORD_KIND_UNKNOWN"): 1,
    ("_moment_text", "RISK_EVENT_MOMENT_FORM"): 1,
    ("_parse_decimal", "RISK_EVENT_DECIMAL_FORM"): 2,
    ("_parse_moment", "RISK_EVENT_MOMENT_FORM"): 3,
    ("_parse_reading_value", "RISK_EVENT_VALUE_FORM"): 5,
    ("_reading_value_to_document", "RISK_EVENT_VALUE_FORM"): 2,
    ("_require_code_shape", "RISK_ROW_EVENT_CODE_SHAPE"): 1,
    ("_require_doc_keys", "RISK_EVENT_DOC_KEY_MISSING"): 1,
    ("_require_doc_keys", "RISK_EVENT_DOC_KEY_UNKNOWN"): 1,
    ("_require_named_code", "RISK_EVENT_NAMED_CODES"): 1,
    ("_require_named_code", "RISK_EVENT_NAMED_CODE_UNKNOWN"): 1,
    ("event_to_document", "RISK_EVENT_RELAXATION_FORBIDDEN"): 1,
    ("event_to_document", "RISK_EVENT_RELAXATION_REQUIRED"): 1,
    ("event_to_document", "RISK_EVENT_SNAPSHOT_FORBIDDEN"): 1,
    ("event_to_document", "RISK_EVENT_SNAPSHOT_REQUIRED"): 1,
    ("named_event_present", "RISK_EVENT_PRESENCE_COUNT_DIVERGED"): 1,
    ("named_event_present", "RISK_EVENT_READ_FAILED"): 1,
    ("named_event_present", "RISK_ROW_EVENT_SCOPE_UNKNOWN"): 1,
    ("named_event_row", "RISK_ROW_EVENT_SCOPE_UNKNOWN"): 1,
    ("parse_event_document", "RISK_EVENT_DOC_SHAPE"): 2,
    ("parse_event_document", "RISK_EVENT_ENVELOPE_UNKNOWN"): 1,
    ("parse_event_document", "RISK_EVENT_FIELDS_SHAPE"): 1,
    ("parse_event_document", "RISK_EVENT_RECORD_KIND_UNKNOWN"): 1,
    ("parse_event_document", "RISK_EVENT_RELAXATION_FORBIDDEN"): 1,
    ("parse_event_document", "RISK_EVENT_RELAXATION_REQUIRED"): 1,
    ("parse_event_document", "RISK_EVENT_SNAPSHOT_FORBIDDEN"): 1,
    ("parse_event_document", "RISK_EVENT_SNAPSHOT_REQUIRED"): 1,
    ("parse_snapshot_document", "RISK_EVENT_ABSENCE_FORM"): 1,
    ("parse_snapshot_document", "RISK_EVENT_DOC_SHAPE"): 8,
    ("parse_snapshot_document", "RISK_EVENT_ENVELOPE_UNKNOWN"): 1,
    ("parse_snapshot_document", "RISK_EVENT_VALUE_FORM"): 1,
    ("publish_risk_event", "RISK_EVENT_ID_NOT_RETURNED"): 1,
    ("publish_risk_event", "RISK_EVENT_PUBLISH_COUNT_DIVERGED"): 1,
    ("publish_risk_event", "RISK_EVENT_REREAD_MISMATCH"): 1,
    ("read_risk_event", "RISK_EVENT_READ_FAILED"): 1,
    ("read_risk_event", "RISK_EVENT_ROW_VANISHED"): 1,
}

LIMIT_CALL_COUNTS: dict[str, int] = {
    "_body_tuple": 2,
    "_db_error_words": 5,
    "_expected_body": 1,
    "_read_triple": 3,
    "_require_rows_acceptable": 1,
    "_require_triple": 2,
    "_row_guard_problems": 1,
    "_select_triple": 1,
    "_triple_conditions": 2,
    "delete": 1,
    "select": 3,
}

EVENT_CALL_COUNTS: dict[str, int] = {
    "_cross_guard_code_kind": 2,
    "_db_error_words": 3,
    "_moment_text": 1,
    "_parse_decimal": 6,
    "_parse_moment": 1,
    "_parse_reading_value": 1,
    "_reading_value_to_document": 1,
    "_record_view": 1,
    "_require_code_shape": 1,
    "_require_doc_keys": 6,
    "_require_named_code": 3,
    "exists": 1,
    "select": 3,
}

# тексты аргументов операторов: WHERE / VALUES / ON CONFLICT / RETURNING
LIMIT_CALL_ARG_TEXTS: tuple[str, ...] = (
    "on_conflict_do_update[index_elements]: list(RISK_LIMIT_KEY_COLUMNS)",
    "on_conflict_do_update[set_]: set_columns",
    "where: *_triple_conditions(scope, ref_id, key)",
    "returning: RiskLimitRecord.id",
    "values[None]: values",
    "select: RiskLimitRecord",
    "returning: RiskLimitRecord.id",
    "where: *_triple_conditions(checked_scope, checked_ref, checked_key)",
    "delete: RiskLimitRecord",
    "select: func.count()",
    "select: RiskLimitRecord",
)

EVENT_CALL_ARG_TEXTS: tuple[str, ...] = (
    "returning: RiskEventRecord.id",
    "values[ts]: row.ts",
    "values[scope]: row.scope",
    "values[code]: row.code",
    "values[message]: row.message",
    "values[severity]: row.severity",
    "values[ref_id]: row.ref_id",
    "values[details]: document",
    "where: *conditions",
    "select: exists().where(*conditions)",
    "where: *conditions",
    "where: RiskEventRecord.id == event_id",
    "select: func.count()",
    "select: RiskEventRecord",
)

# --- границы -----------------------------------------------------------------------

MIN_LIMIT_WORD_NAMES: Final = 21
MIN_EVENT_WORD_NAMES: Final = 26
MIN_LIMIT_GUARD_MARKS: Final = 26
MIN_EVENT_GUARD_MARKS: Final = 66
MIN_LIMIT_RAISE_SITES: Final = 19
MIN_EVENT_RAISE_SITES: Final = 56
MIN_LIMIT_CALL_SITES: Final = 22
MIN_EVENT_CALL_SITES: Final = 30
MIN_LIMIT_CALL_ARG_TEXTS: Final = 11
MIN_EVENT_CALL_ARG_TEXTS: Final = 14
MIN_LIMIT_DB_ERROR_MARKS: Final = 11
MIN_EVENT_DB_ERROR_MARKS: Final = 10
MIN_LIMIT_RECORD_MARKS: Final = 3
MIN_EVENT_RECORD_MARKS: Final = 4
MIN_LIMIT_SQLSTATE_CODES: Final = 4
MIN_EVENT_SQLSTATE_CODES: Final = 3
MIN_LIMIT_GUARD_APPEND_WORDS: Final = 4
MIN_LIMIT_UNIT_PROBES: Final = 41
MIN_EVENT_UNIT_PROBES: Final = 35
MIN_LIVE_PROBES: Final = 28
MIN_SLICE_TEST_FILES_105: Final = 4
MIN_LIVE_STEP_RUNS: Final = 1
ADR_105_REFUSAL_WORDS_MIN: Final = 14

#: Моментные слова слоя, которые **не** имеют права звучать из носителей: форму дефекта
#: называет слой, и второго слова о том же дефекте у проекта быть не может (`ADR-110`).
LAYER_MOMENT_WORDS: Final[tuple[str, ...]] = (
    RISK_ROW_MOMENT_AS_TEXT,
    RISK_ROW_MOMENT_NOT_DATETIME,
    RISK_ROW_MOMENT_NOT_AWARE,
    RISK_ARG_MOMENT_AS_TEXT,
    RISK_ARG_MOMENT_NOT_DATETIME,
    RISK_ARG_MOMENT_NOT_AWARE,
)
MAX_CARRIER_MOMENT_WORDS: Final = 0

#: Два собственных моментных слова носителей — названная граница, а не дубль слоя:
#: `RISK_EVENT_MOMENT_FORM` говорит о форме момента **в документе снимка** (текст там
#: законен, `ADR-105` п. 11), `RISK_LIMIT_ROW_MISSING_MOMENT` — об **отсутствии** момента.
#: Третьего слова о моменте у носителей нет; ни одно из этих двух не совпадает со словом слоя.
CARRIER_OWN_MOMENT_WORDS: Final[dict[str, tuple[str, ...]]] = {
    "risk_event_store": ("RISK_EVENT_MOMENT_FORM",),
    "risk_limit_store": ("RISK_LIMIT_ROW_MISSING_MOMENT",),
}

#: Ряды носителей собираются слоем: между носителем и базой стоит охрана формы момента
#: (`ADR-110`). Знак и число — место в тексте модуля-носителя.
CARRIER_LAYER_ROW_CALLS: Final[dict[str, tuple[str, int]]] = {
    "risk_event_store": ("RiskEventRow(", 2),
    "risk_limit_store": ("LimitRow(", 1),
}
MIN_CARRIER_LAYER_ROW_CALLS: Final = 3

SLICE_TEST_FILES_105: tuple[str, ...] = (
    "tests/unit/test_risk_limit_store.py",
    "tests/unit/test_risk_event_store.py",
    "tests/integration/test_risk_gate_db.py",
    "tests/contract/test_risk_gate_stores_contract.py",
)

# имена проб, заведённых этим срезом: переименование в не-тест снимает доказательство
SLICE_PROBE_NAMES_105: dict[str, tuple[str, ...]] = {
    "tests/unit/test_risk_limit_store.py": (
        "test_отказ_базы_при_счёте_до_называется_чтением_а_не_вердиктом",
        "test_отказ_базы_при_снятии_ряда_называется_снятием_а_не_отсутствием",
    ),
    "tests/unit/test_risk_event_store.py": (
        "test_relaxation_кода_который_нельзя_понизить_отказывается_словом_носителя",
        "test_relaxation_кода_R05_при_разборе_строки_базы_называется_тем_же_словом",
        "test_разбор_значения_метрики_по_роду_называет_слово_каждого_рода",
        "test_ряд_метрики_с_моментом_текстом_отсекает_слой_до_писателя_носителя",
        "test_отсутствие_метрики_обязано_быть_парой_с_причиной_тремя_половинами",
        "test_отказ_базы_при_чтении_строки_и_при_проверке_наличия_названы_одним_словом",
        "test_имя_метрики_вне_реестра_называется_словом_слоя_а_не_формой_значения",
    ),
}

ADR_105_GATE_MARKER_FLOORS: dict[str, int] = {
    "RISK_EVENT_RECORD_CODE_MISMATCH": 3,
    "RELAXABLE_RULE_CODES": 2,
    "MIN_EVENT_RAISE_SITES": 1,
    "MIN_LIMIT_RAISE_SITES": 1,
}

LIVE_STEP_MARKS: tuple[str, ...] = (
    "ADR-105",
    "T-303 R4",
)

FLOOR_FORMS_105: dict[str, int] = {
    "MIN_LIMIT_WORD_NAMES": MIN_LIMIT_WORD_NAMES,
    "MIN_EVENT_WORD_NAMES": MIN_EVENT_WORD_NAMES,
    "MIN_LIMIT_GUARD_MARKS": MIN_LIMIT_GUARD_MARKS,
    "MIN_EVENT_GUARD_MARKS": MIN_EVENT_GUARD_MARKS,
    "MIN_LIMIT_RAISE_SITES": MIN_LIMIT_RAISE_SITES,
    "MIN_EVENT_RAISE_SITES": MIN_EVENT_RAISE_SITES,
    "MIN_LIMIT_CALL_SITES": MIN_LIMIT_CALL_SITES,
    "MIN_EVENT_CALL_SITES": MIN_EVENT_CALL_SITES,
    "MIN_LIMIT_CALL_ARG_TEXTS": MIN_LIMIT_CALL_ARG_TEXTS,
    "MIN_EVENT_CALL_ARG_TEXTS": MIN_EVENT_CALL_ARG_TEXTS,
    "MIN_LIMIT_UNIT_PROBES": MIN_LIMIT_UNIT_PROBES,
    "MIN_EVENT_UNIT_PROBES": MIN_EVENT_UNIT_PROBES,
    "MIN_LIVE_PROBES": MIN_LIVE_PROBES,
    "MIN_SLICE_TEST_FILES_105": MIN_SLICE_TEST_FILES_105,
    "MIN_LIVE_STEP_RUNS": MIN_LIVE_STEP_RUNS,
    "MIN_LIMIT_DB_ERROR_MARKS": MIN_LIMIT_DB_ERROR_MARKS,
    "MIN_EVENT_DB_ERROR_MARKS": MIN_EVENT_DB_ERROR_MARKS,
    "MIN_LIMIT_RECORD_MARKS": MIN_LIMIT_RECORD_MARKS,
    "MIN_EVENT_RECORD_MARKS": MIN_EVENT_RECORD_MARKS,
    "MIN_LIMIT_SQLSTATE_CODES": MIN_LIMIT_SQLSTATE_CODES,
    "MIN_EVENT_SQLSTATE_CODES": MIN_EVENT_SQLSTATE_CODES,
    "MIN_LIMIT_GUARD_APPEND_WORDS": MIN_LIMIT_GUARD_APPEND_WORDS,
    "MAX_CARRIER_MOMENT_WORDS": MAX_CARRIER_MOMENT_WORDS,
    "MIN_CARRIER_LAYER_ROW_CALLS": MIN_CARRIER_LAYER_ROW_CALLS,
}


def _guard_marks(дерево: ast.Module) -> list[str]:
    return [ast.unparse(узел.test) for узел in ast.walk(дерево) if isinstance(узел, ast.If)]


def _raise_sites(дерево: ast.Module, префиксы: tuple[str, ...]) -> list[tuple[str, str]]:
    """Пары «квалифицированное имя функции → имя слова отказа» внутри всех `raise`."""
    пары: list[tuple[str, str]] = []

    def обход(узел: ast.AST, префикс: str) -> None:
        for ребёнок in ast.iter_child_nodes(узел):
            if isinstance(ребёнок, ast.ClassDef):
                обход(ребёнок, f"{префикс}{ребёнок.name}.")
            elif isinstance(ребёнок, ast.FunctionDef | ast.AsyncFunctionDef):
                имя = f"{префикс}{ребёнок.name}"
                for вложенный in ast.walk(ребёнок):
                    if isinstance(вложенный, ast.Raise) and вложенный.exc is not None:
                        for узел in ast.walk(вложенный.exc):
                            if isinstance(узел, ast.Name) and узел.id.startswith(префиксы):
                                пары.append((имя, узел.id))
                обход(ребёнок, префикс)

    обход(дерево, "")
    return пары


def _produced_words(дерево: ast.Module, префиксы: tuple[str, ...]) -> set[str]:
    """Слова, выставленные ветвью: `raise`, `return` или аргументом вызова."""
    выставлено: set[str] = set()
    for узел in ast.walk(дерево):
        корни: list[ast.expr] = []
        if isinstance(узел, ast.Raise) and узел.exc is not None:
            корни = [узел.exc]
        elif isinstance(узел, ast.Return) and узел.value is not None:
            корни = [узел.value]
        elif isinstance(узел, ast.Call):
            корни = [*узел.args, *(ключ.value for ключ in узел.keywords)]
        for корень in корни:
            for вложенный in ast.walk(корень):
                if isinstance(вложенный, ast.Name) and вложенный.id.startswith(префиксы):
                    выставлено.add(вложенный.id)
    return выставлено


def _call_counts(дерево: ast.Module) -> dict[str, int]:
    счёт: dict[str, int] = {}
    for узел in ast.walk(дерево):
        if not isinstance(узел, ast.Call):
            continue
        функция = узел.func
        имя = (
            функция.id
            if isinstance(функция, ast.Name)
            else (функция.attr if isinstance(функция, ast.Attribute) else None)
        )
        if имя and (
            имя.startswith("_")
            or имя in {"select", "insert", "delete", "update", "func", "exists", "cast"}
        ):
            счёт[имя] = счёт.get(имя, 0) + 1
    return счёт


def _call_arg_texts(дерево: ast.Module) -> list[str]:
    тексты: list[str] = []
    for узел in ast.walk(дерево):
        if not isinstance(узел, ast.Call):
            continue
        функция = узел.func
        имя = (
            функция.id
            if isinstance(функция, ast.Name)
            else (функция.attr if isinstance(функция, ast.Attribute) else None)
        )
        if имя in CALL_NAMES:
            тексты.extend(f"{имя}: {ast.unparse(аргумент)}" for аргумент in узел.args)
            тексты.extend(f"{имя}[{ключ.arg}]: {ast.unparse(ключ.value)}" for ключ in узел.keywords)
    return тексты


def _string_constants(дерево: ast.Module) -> tuple[dict[str, str], dict[str, str]]:
    """Строковые константы верхнего уровня: «имя = значение» и исключения из правила."""
    собственные: dict[str, str] = {}
    иные: dict[str, str] = {}
    for узел in дерево.body:
        цель: ast.expr | None = None
        значение: ast.expr | None = None
        if isinstance(узел, ast.Assign) and len(узел.targets) == 1:
            цель, значение = узел.targets[0], узел.value
        elif isinstance(узел, ast.AnnAssign) and узел.value is not None:
            цель, значение = узел.target, узел.value
        if (
            isinstance(цель, ast.Name)
            and isinstance(значение, ast.Constant)
            and isinstance(значение.value, str)
            and цель.id.isupper()
            and цель.id.split("_")[0] in {"RISK", "EVENT", "SNAPSHOT", "ABSENCE", "RELAXABLE"}
        ):
            (собственные if цель.id == значение.value else иные)[цель.id] = значение.value
    return собственные, иные


def _sqlstate_names(модуль: object) -> list[str]:
    return [
        имя
        for имя in dir(модуль)
        if имя.startswith("SQLSTATE_") and isinstance(getattr(модуль, имя), str)
    ]


def _logic_marks(дерево: ast.Module, имя_функции: str) -> list[str]:
    """Знаки логики внутри функции: сравнения и связки `and`/`or`.

    Порядок операндов в знак не входит, а оператор и связка — входят: перестановка операндов
    (контрольные ряды матрицы `Z`) обязана оставаться зелёной, а подмена `==` на `!=` или `or`
    на `and` — красить гейт.
    """
    for узел in ast.walk(дерево):
        if isinstance(узел, ast.FunctionDef) and узел.name == имя_функции:
            знаки: list[str] = []
            for вложенный in ast.walk(узел):
                if isinstance(вложенный, ast.Compare) and len(вложенный.ops) == 1:
                    части = sorted(
                        [ast.unparse(вложенный.left), ast.unparse(вложенный.comparators[0])]
                    )
                    знаки.append(f"{type(вложенный.ops[0]).__name__}: {' | '.join(части)}")
                elif isinstance(вложенный, ast.BoolOp):
                    связка = "Or" if isinstance(вложенный.op, ast.Or) else "And"
                    части = sorted(ast.unparse(значение) for значение in вложенный.values)
                    знаки.append(f"{связка}: {' | '.join(части)}")
            return sorted(знаки)
    raise AssertionError(f"функция {имя_функции} не найдена в носителе")


def _record_marks(дерево: ast.Module, имя_класса: str) -> list[str]:
    """Знаки сравнений, которые смотрят на колонки ряда: предикат тройки, чтения и наличия."""
    знаки: list[str] = []
    for узел in ast.walk(дерево):
        if (
            isinstance(узел, ast.Compare)
            and len(узел.ops) == 1
            and any(
                isinstance(вложенный, ast.Name) and вложенный.id == имя_класса
                for вложенный in ast.walk(узел)
            )
        ):
            части = sorted([ast.unparse(узел.left), ast.unparse(узел.comparators[0])])
            знаки.append(f"{type(узел.ops[0]).__name__}: {' | '.join(части)}")
    return sorted(знаки)


def _append_words(дерево: ast.Module) -> list[str]:
    """Слова, которыми предпроверка ряда называет проблему: `problems.append(f"{СЛОВО}: …")`."""
    слова: list[str] = []
    for узел in ast.walk(дерево):
        if (
            isinstance(узел, ast.Call)
            and isinstance(узел.func, ast.Attribute)
            and узел.func.attr == "append"
            and узел.args
        ):
            for вложенный in ast.walk(узел.args[0]):
                if isinstance(вложенный, ast.Name) and вложенный.id.startswith(
                    ("RISK_LIMIT_", "RISK_ROW_", "LIMIT_ROW_")
                ):
                    слова.append(вложенный.id)
    return sorted(слова)


# --- проверки -------------------------------------------------------------------------------


def test_слова_носителей_названы_значениями_а_исключения_перечислены() -> None:
    """Значение слова обязано равняться его имени; исключения названы по одному.

    Оффлайн-пробы сравнивают вердикт со значением константы носителя, поэтому подмена
    значения на другое слово того же носителя остаётся зелёной, пока это слово не названо
    литералом гейта.
    """
    for дерево, имена, исключения, метка in (
        (_LIMIT_TREE, LIMIT_WORD_NAMES, LIMIT_WORD_EXCEPTIONS, "risk_limit_store"),
        (_EVENT_TREE, EVENT_WORD_NAMES, EVENT_WORD_EXCEPTIONS, "risk_event_store"),
    ):
        собственные, иные = _string_constants(дерево)
        assert frozenset(собственные) == имена, f"{метка}: имена слов «имя=значение» разошлись"
        assert иные == исключения, f"{метка}: список исключений разошёлся"
        for имя, значение in собственные.items():
            assert имя == значение, f"{метка}: {имя} = {значение!r}"
        for имя, значение in иные.items():
            assert имя != значение, f"{метка}: {имя} названо исключением зря"


def test_коды_состояний_базы_названы_именами_и_значениями() -> None:
    """Разбор отказа базы читает коды состояниями: подмена кода молча меняет вердикт."""
    for имена, носитель, метка in (
        (LIMIT_SQLSTATE_NAMES, limit_carrier, "risk_limit_store"),
        (EVENT_SQLSTATE_NAMES, event_carrier, "risk_event_store"),
    ):
        for имя, значение in имена.items():
            assert getattr(носитель, имя) == значение, f"{метка}: {имя} разошёлся с гейтом"
        assert frozenset(_sqlstate_names(носитель)) == frozenset(
            имена
        ), f"{метка}: перечень кодов состояния базы разошёлся"


def test_перечни_слов_исходов_и_ключей_сверяются_составами() -> None:
    """Снятый элемент перечня или лишняя колонка — это снятая граница, а не рефакторинг."""
    assert CARRIER_LIMIT_KEY_COLUMNS == LIMIT_KEY_COLUMNS
    assert CARRIER_LIMIT_BODY_COLUMNS == LIMIT_BODY_COLUMNS
    assert CARRIER_LIMIT_WRITE_VERDICTS == LIMIT_WRITE_VERDICTS
    assert CARRIER_LIMIT_DELETE_VERDICTS == LIMIT_DELETE_VERDICTS
    assert CARRIER_LIMIT_WRITE_REFUSALS == LIMIT_WRITE_REFUSALS
    assert CARRIER_LIMIT_LAYER_REFUSALS == LIMIT_LAYER_REFUSALS
    assert CARRIER_LIMIT_REFUSALS == LIMIT_WRITE_REFUSALS + LIMIT_LAYER_REFUSALS
    assert frozenset(CARRIER_LIMIT_GUARD_NAMES) == frozenset(
        (*LIMIT_CHECK_NAMES, LIMIT_UNIQUE_KEY_NAME)
    )
    assert CARRIER_EVENT_REFUSALS == EVENT_REFUSALS
    assert CARRIER_EVENT_LAYER_REFUSALS == EVENT_LAYER_REFUSALS
    assert CARRIER_EVENT_VERDICTS == EVENT_VERDICTS
    assert CARRIER_EVENT_RECORD_KINDS == EVENT_RECORD_KINDS
    assert CARRIER_EVENT_NAMED_CODES == EVENT_NAMED_CODES
    assert CARRIER_EVENT_DOC_KEYS == EVENT_DOC_KEYS
    assert CARRIER_EVENT_OPTIONAL_DOC_KEYS == EVENT_OPTIONAL_DOC_KEYS
    assert CARRIER_SNAPSHOT_DOC_KEYS == SNAPSHOT_DOC_KEYS
    assert CARRIER_READING_DOC_KEYS == READING_DOC_KEYS
    assert CARRIER_VERDICT_DOC_KEYS == VERDICT_DOC_KEYS
    assert CARRIER_RELAXATION_DOC_KEYS == RELAXATION_DOC_KEYS
    assert CARRIER_ABSENCE_UNITS == ABSENCE_UNITS
    assert frozenset(CARRIER_EVENT_GUARD_NAMES) == frozenset(EVENT_CHECK_NAMES)
    assert not set(LIMIT_WRITE_REFUSALS) & set(LIMIT_LAYER_REFUSALS)
    assert not set(EVENT_REFUSALS) & set(EVENT_LAYER_REFUSALS)


def test_таблица_вердикт_причина_замкнута_литералами_гейта() -> None:
    """Причина вердикта называется значением, а не именем константы: подмена красна."""
    причины = {
        вердикт: tuple(значения) for вердикт, значения in CARRIER_LIMIT_VERDICT_CAUSES.items()
    }
    assert причины == LIMIT_VERDICT_CAUSES
    assert set(причины) == set(LIMIT_WRITE_VERDICTS) | set(LIMIT_DELETE_VERDICTS)
    assert (
        CARRIER_LIMIT_INSERTED_CAUSE,
        CARRIER_LIMIT_REPLACED_CAUSE,
        CARRIER_LIMIT_KEPT_CAUSE,
        CARRIER_LIMIT_REMOVED_CAUSE,
        CARRIER_LIMIT_ABSENT_CAUSE,
    ) == (
        "RISK_LIMIT_ROW_NEW_TRIPLE",
        "RISK_LIMIT_ROW_BODY_CHANGED",
        "RISK_LIMIT_ROW_BODY_IDENTICAL",
        "RISK_LIMIT_ROW_DELETION_ONE_ROW",
        "RISK_LIMIT_ROW_DELETION_NO_ROWS",
    )


def test_места_отказа_названы_словом_числом_и_функцией() -> None:
    """Счётчик ведётся по паре «функция → слово»: снятый `raise` виден по месту."""
    for дерево, префиксы, эталон, пол, метка in (
        (
            _LIMIT_TREE,
            LIMIT_PREFIXES,
            LIMIT_RAISE_SITE_COUNTS,
            MIN_LIMIT_RAISE_SITES,
            "risk_limit_store",
        ),
        (
            _EVENT_TREE,
            EVENT_PREFIXES,
            EVENT_RAISE_SITE_COUNTS,
            MIN_EVENT_RAISE_SITES,
            "risk_event_store",
        ),
    ):
        пары = collections.Counter(_raise_sites(дерево, префиксы))
        ожидаемо = collections.Counter(эталон)
        лишние = sorted((пары - ожидаемо).items(), key=lambda пара: str(пара[0]))
        пропущенные = sorted((ожидаемо - пары).items(), key=lambda пара: str(пара[0]))
        assert пары == ожидаемо, f"{метка}: места отказа разошлись: {лишние} / {пропущенные}"
        assert sum(пары.values()) >= пол, f"{метка}: точек отказа {sum(пары.values())}, пол {пол}"


def test_объявлённые_слова_выставлены_ветвью_а_безветровые_названы() -> None:
    """Закрытый перечень слов и реальная ветвь: мёртвое слово красит CI (`ADR-105` п. 14.2)."""
    выставлено = _produced_words(_LIMIT_TREE, LIMIT_PREFIXES)
    без_ветви = set(CARRIER_LIMIT_REFUSALS) - выставлено
    assert (
        без_ветви == LIMIT_NOTE_SURFACE_WORDS
    ), f"слова носителя разрешения без собственной ветви разошлись: {sorted(без_ветви)}"
    for слово in LIMIT_NOTE_SURFACE_WORDS:
        assert (
            слово in LIMIT_LAYER_REFUSALS
        ), f"{слово}: слово без ветви обязано быть переиспользованным словом слоя"
    отбор = _produced_words(_EVENT_TREE, EVENT_PREFIXES)
    for слово in EVENT_REFUSALS:
        assert слово in отбор, (
            f"слово {слово} объявлено перечнем носителя журнала, но ни одной ветвью не"
            " выставлено — находка, а не норма"
        )
    for слово in EVENT_LAYER_REFUSALS:
        assert слово in отбор, f"переиспользованное словом слоя {слово} не выставлено ветвью"


def test_кроссохрана_рода_понижения_стоит_на_своём_месте() -> None:
    """Ветвь «род relaxation ↔ закрытый перечень правил» заперта знаком, словом и числом."""
    знак = "kind == EVENT_KIND_RELAXATION and code not in RELAXABLE_RULE_CODES"
    assert EVENT_GUARD_MARKS.count(знак) == 1, "кроссохрана рода понижения пропала из носителя"
    assert (
        EVENT_RAISE_SITE_COUNTS[("_cross_guard_code_kind", "RISK_EVENT_RECORD_CODE_MISMATCH")] == 1
    ), "слово `RISK_EVENT_RECORD_CODE_MISMATCH` обязано выставляться этой ветвью"
    assert RELAXABLE_RULE_CODES_105 == CARRIER_RELAXABLE_RULE_CODES, (
        "reestr nositelya i sloya razoshsya",
    )
    assert (
        HEURISTIC_RULE_CODES == RELAXABLE_RULE_CODES_105
    ), "перечень понижаемых правил `§6.4` разошёлся со слоем"
    assert (
        _call_counts(_EVENT_TREE)["_cross_guard_code_kind"] == 2
    ), "кроссохрана обязана стоять в обеих половинах: запись и разбор строки базы"


def test_знаки_ветвей_охраны_сверяются_перечнем_и_полом() -> None:
    """Ослабление условия без смены поведения красит CI: перечень знаков полный."""
    for дерево, перечень, пол, метка in (
        (_LIMIT_TREE, LIMIT_GUARD_MARKS, MIN_LIMIT_GUARD_MARKS, "risk_limit_store"),
        (_EVENT_TREE, EVENT_GUARD_MARKS, MIN_EVENT_GUARD_MARKS, "risk_event_store"),
    ):
        факты = collections.Counter(_guard_marks(дерево))
        эталон = collections.Counter(перечень)
        assert факты == эталон, f"{метка}: ветви охраны разошлись"
        assert sum(факты.values()) >= пол, f"{метка}: ветвей {sum(факты.values())}, пол {пол}"


def test_вызовы_охраны_стоят_на_своих_местах() -> None:
    """Число вызовов вспомогательных охран — тем снятый вызов отличается от молчания."""
    for дерево, эталон, пол, метка in (
        (_LIMIT_TREE, LIMIT_CALL_COUNTS, MIN_LIMIT_CALL_SITES, "risk_limit_store"),
        (_EVENT_TREE, EVENT_CALL_COUNTS, MIN_EVENT_CALL_SITES, "risk_event_store"),
    ):
        факты = _call_counts(дерево)
        разошлось = sorted(set(факты.items()) ^ set(эталон.items()))
        assert факты == эталон, f"{метка}: вызовы охраны разошлись: {разошлось}"
        assert sum(факты.values()) >= пол, f"{метка}: вызовов {sum(факты.values())}, пол {пол}"


def test_тексты_вызовов_операторов_заперты_полностью() -> None:
    """`WHERE`, `VALUES`, `ON CONFLICT` и `RETURNING` сверяются текстом аргументов."""
    for дерево, перечень, пол, метка in (
        (
            _LIMIT_TREE,
            LIMIT_CALL_ARG_TEXTS,
            MIN_LIMIT_CALL_ARG_TEXTS,
            "risk_limit_store",
        ),
        (_EVENT_TREE, EVENT_CALL_ARG_TEXTS, MIN_EVENT_CALL_ARG_TEXTS, "risk_event_store"),
    ):
        факты = collections.Counter(_call_arg_texts(дерево))
        эталон = collections.Counter(перечень)
        assert факты == эталон, f"{метка}: тексты вызовов разошлись"
        assert sum(факты.values()) >= пол, f"{метка}: текстов {sum(факты.values())}, пол {пол}"
    сцепка = " | ".join(LIMIT_CALL_ARG_TEXTS)
    assert (
        "on_conflict_do_update[index_elements]: list(RISK_LIMIT_KEY_COLUMNS)" in сцепка
    ), "тройка ключей обязана приходить из закрытого перечня, а не из колонки тела"


def test_имена_охран_совпадают_с_моделью_и_ревизией() -> None:
    """Носитель разбирает отказы по имени охраны: разошлось имя — расходится и слово."""
    модель = (
        models.RISK_LIMIT_SCOPE_CHECK_NAME,
        models.RISK_LIMIT_PAIRING_CHECK_NAME,
        models.RISK_LIMIT_KEY_CHECK_NAME,
        models.RISK_LIMIT_UNIQUE_KEY_NAME,
        models.RISK_EVENT_SEVERITY_CHECK_NAME,
        models.RISK_EVENT_CODE_CHECK_NAME,
    )
    эталон = (*LIMIT_CHECK_NAMES, LIMIT_UNIQUE_KEY_NAME, *EVENT_CHECK_NAMES)
    for имя in эталон:
        assert имя in модель, f"{имя}: модель не печатает это имя ограничения"
    текст_ревизии = REVISION_FILE.read_text(encoding="utf-8")
    for имя in эталон:
        assert имя in текст_ревизии, f"{имя}: ревизия 0014 этого ограничения не заводит"


def test_права_роли_приложения_различают_ряд_разрешения_и_журнал() -> None:
    """Ряду разрешения — полный DML, журналу — добавление и полный отзыв (`ADR-025`)."""
    текст = ROLES_FILE.read_text(encoding="utf-8")
    assert (
        "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE risk_limits TO tbot_app;" in текст
    ), "без UPDATE повторная доставка ряда разрешения отказала бы `42501`"
    assert "GRANT SELECT, INSERT ON TABLE risk_events TO tbot_app;" in текст
    assert (
        "REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE risk_events FROM tbot_app;"
        in текст
    ), "журнал правке не поддаётся (`TZ` §4.7): отзыв обязан стоять отдельной строкой"
    assert "risk_events" in APPEND_ONLY_TABLES, "журнал обязан быть в закрытом реестре append-only"
    assert (
        "risk_limits" not in APPEND_ONLY_TABLES
    ), "ряд разрешения — рабочее состояние, а не доказательство (`ADR-105` п. 7)"


def test_контрольные_значения_копий_перечислены_а_уровни_заперты() -> None:
    """Семь значений реестра копий: три жёсткие страховки и четыре счётчика."""
    текст = CONTROL_FILE.read_text(encoding="utf-8")
    for имя, уровень in CONTROL_VALUES:
        метка = текст.index(f'name = "{имя}"')
        следующий = текст.find("name = ", метка + 1)
        хвост = текст[метка:следующий] if следующий != -1 else текст[метка:]
        assert f'tier = "{уровень}"' in хвост, f"{имя}: уровень {уровень} не назван в реестре копий"
    жёсткие = [имя for имя, уровень in CONTROL_VALUES if уровень == "hard"]
    счётчики = [имя for имя, уровень in CONTROL_VALUES if уровень == "advisory"]
    assert len(жёсткие) == 3, "жёстких страховок реестра копий должно быть три"
    assert len(счётчики) == 4, "счётчиков реестра копий должно быть четыре"


def test_шаг_живых_проверок_в_ci_назван_и_показывает_пропуски() -> None:
    """Живой файл без шага в job'е `миграции` — это покрытие, которого нет."""
    документ = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    шаги = документ["jobs"]["migrations"]["steps"]
    запуски = [str(шаг.get("run", "")) for шаг in шаги]
    позиции = [индекс for индекс, запуск in enumerate(запуски) if "test_risk_gate_db.py" in запуск]
    assert (
        len(позиции) >= MIN_LIVE_STEP_RUNS
    ), "шаг, исполняющий tests/integration/test_risk_gate_db.py, не найден в job'е `миграции`"
    for индекс in позиции:
        assert "pytest" in запуски[индекс], "шаг обязан исполнять файл проверок"
        assert "-rs" in запуски[индекс], "шаг живой проверки обязан показывать пропущенные пробы"
    имена_шагов = [str(шаг.get("name", "")) for шаг in шаги]
    текст = "\n".join(запуски) + "\n" + "\n".join(имена_шагов)
    for отметка in LIVE_STEP_MARKS:
        assert отметка in текст, f"шаг живых проверок не называет отметку {отметка!r}"


def test_файлы_проверок_среза_названы_а_имена_проб_заперты() -> None:
    """Число проб трёх файлов и имена проб этого среза: переименование красит CI."""
    файлы = [Path(имя) for имя in SLICE_TEST_FILES_105]
    assert (
        sum(1 for файл in файлы if файл.exists()) >= MIN_SLICE_TEST_FILES_105
    ), "файл проверок среза пропал"
    for файл, пол in (
        (LIMIT_UNIT_FILE, MIN_LIMIT_UNIT_PROBES),
        (EVENT_UNIT_FILE, MIN_EVENT_UNIT_PROBES),
        (LIVE_FILE, MIN_LIVE_PROBES),
    ):
        пробы = _probe_names(файл)
        assert len(пробы) >= пол, f"{файл.name}: проб {len(пробы)}, пол {пол}"
    for имя_файла, имена in SLICE_PROBE_NAMES_105.items():
        напечатано = set(_probe_names(Path(имя_файла)))
        for имя in имена:
            assert имя in напечатано, f"{имя_файла}: проба {имя} переименована или удалена"


def test_оформление_называет_свои_отметки_и_границы_этим_числам() -> None:
    """ADR-105 обязан называть слова, основания и числа этого гейта."""
    текст = ADR_FILE.read_text(encoding="utf-8")
    for отметка, пол in ADR_105_GATE_MARKER_FLOORS.items():
        встреч = текст.count(отметка)
        assert встреч >= пол, f"оформление называет {отметка!r} {встреч} раз(а), пол {пол}"
    названные = [слово for слово in EVENT_REFUSALS if слово in текст]
    assert len(названные) >= ADR_105_REFUSAL_WORDS_MIN, (
        f"слов отказа журнала названо в оформлении {len(названные)}, пол"
        f" {ADR_105_REFUSAL_WORDS_MIN}: перечень перестал быть перечисленным"
    )
    for имя, значение in FLOOR_FORMS_105.items():
        шаблон = re.compile(rf"^\|\s*`{имя}`\s*\|\s*{значение}\s*\|", re.MULTILINE)
        assert шаблон.search(текст), (
            f"таблица границ оформления не содержит строки `{имя}` | {значение} | — число гейта"
            " и документ разошлись"
        )


def test_момент_текстом_отсекается_слоем_а_носитель_своего_слова_не_произносит() -> None:
    """Носители строк `risk_limits` и `risk_events` не называют моментного слова сами.

    Находка живого прогона `49563505228` (`ADR-105` п. 15.4): `moment(text)` долетал до базы,
    и отказ давала база (`23514`, `ck_risk_events_ts_not_null`). Срез `ADR-110` перевёл
    границу в слой. Здесь заперты два следствия:

    - ни одного моментного слова слоя в текстах носителей — иначе в проекте завелось бы
      второе слово о том же дефекте и разбор строки базы снова начал бы спорить со слоем;
    - ряд журнала и ряд разрешения носители строят **слоем** (`RiskEventRow(`, `LimitRow(`),
      поэтому охрана формы момента стоит до всякого `INSERT`, а снятая точка отличается
        числом вызовов.
    """
    for источник, метка in ((LIMIT_SOURCE, "risk_limit_store"), (EVENT_SOURCE, "risk_event_store")):
        чужие = [слово for слово in LAYER_MOMENT_WORDS if слово in источник]
        assert not чужие, f"{метка}: носитель произносит моментное слово слоя: {чужие}"
    всего = 0
    for метка, (знак, ожидание) in CARRIER_LAYER_ROW_CALLS.items():
        источник = LIMIT_SOURCE if метка == "risk_limit_store" else EVENT_SOURCE
        факт = источник.count(знак)
        assert факт == ожидание, f"{метка}: `{знак}` — {факт}, ожидание {ожидание}"
        всего += факт
    assert всего >= MIN_CARRIER_LAYER_ROW_CALLS, всего
    assert len(LAYER_MOMENT_WORDS) == 6, LAYER_MOMENT_WORDS
    for метка, имена in CARRIER_OWN_MOMENT_WORDS.items():
        источник = LIMIT_SOURCE if метка == "risk_limit_store" else EVENT_SOURCE
        for имя in имена:
            assert имя in источник, f"{метка}: названного слова носителя нет — {имя}"
            assert имя not in LAYER_ALL_REFUSALS, f"{имя}: слово слоя и слово носителя совпали"
    собственные = {
        имя
        for источник in (LIMIT_SOURCE, EVENT_SOURCE)
        for имя in re.findall(r"^(?:RISK|LIMIT)[A-Z_0-9]*MOMENT[A-Z_0-9]*\b", источник, re.M)
    }
    эталон = {имя for имена in CARRIER_OWN_MOMENT_WORDS.values() for имя in имена}
    assert собственные == эталон, sorted(собственные ^ эталон)


def test_разбор_отказа_базы_держит_запас_чтения_закрытым_составом_знаков() -> None:
    """`_db_error_words` у обоих носителей: запас чтения сообщения, ограничения и кода.

    Находки матрицы подмен `B003`/`B005`/`B006`/`B007` (ряд разрешения) и `B020`/`B022`/
    `B023`/`B024` (журнал): подмена `or` на `and` в запасе чтения меняла текст отказа, но
    оффлайн-пробы её не видели — подставной отказ всегда приносит и сообщение, и имя охраны,
    поэтому запас включался лишь на испорченной диагностике (`ADR-105` п. 15.8).
    """
    for знаки, эталон, пол, имя in (
        (
            _logic_marks(_LIMIT_TREE, "_db_error_words"),
            LIMIT_DB_ERROR_MARKS,
            MIN_LIMIT_DB_ERROR_MARKS,
            "носитель ряда разрешения",
        ),
        (
            _logic_marks(_EVENT_TREE, "_db_error_words"),
            EVENT_DB_ERROR_MARKS,
            MIN_EVENT_DB_ERROR_MARKS,
            "носитель журнала",
        ),
    ):
        assert len(знаки) >= пол, f"{имя}: знаков логики {len(знаки)}, пол {пол}"
        assert (
            tuple(знаки) == эталон
        ), f"{имя}: разбор отказа разошёлся с закрытым составом: {set(знаки) ^ set(эталон)}"


def test_предикат_тройки_и_предикат_чтения_заперты_знаками_сравнений() -> None:
    """Сравнения по колонкам ряда — закрытый состав знаков: `!=` красит гейт.

    Находки матрицы `K020`…`K022` и `K095`…`K097`: инверсия `==` в предикате тройки (и в
    предикате наличия/чтения журнала) оффлайн не видна — подставной сеанс отвечает по скрипту,
    не исполняя `WHERE`, а живая половина мерит только вердикты (срез `R4`), поэтому знак
    заперт здесь, а перестановка операндов остаётся законной (ряды `Z`).
    """
    for знаки, эталон, пол, имя in (
        (
            _record_marks(_LIMIT_TREE, "RiskLimitRecord"),
            LIMIT_RECORD_MARKS,
            MIN_LIMIT_RECORD_MARKS,
            "носитель ряда разрешения",
        ),
        (
            _record_marks(_EVENT_TREE, "RiskEventRecord"),
            EVENT_RECORD_MARKS,
            MIN_EVENT_RECORD_MARKS,
            "носитель журнала",
        ),
    ):
        assert len(знаки) >= пол, f"{имя}: знаков сравнения {len(знаки)}, пол {пол}"
        assert (
            tuple(знаки) == эталон
        ), f"{имя}: предикат разошёлся с закрытым составом: {set(знаки) ^ set(эталон)}"


def test_коды_состояний_которые_носитель_называет_охраной_замкнуты_и_различие_названо() -> None:
    """Состав `CONSTRAINT_SQLSTATES` закрыт у обоих носителей и различен ровно на `23503`.

    Находка матрицы `T004`/`T019`: снятый элемент множества открывал чужое слово для знакомого
    отказа базы. Различие носителей названо как есть: у обоих отношений нет внешнего ключа
    (ревизия `0014` его не заводит), поэтому `SQLSTATE_REFERRAL_VIOLATION` стоит только у ряда
    разрешения как запас, и снятие этого элемента — отдельное решение, а не молчание гейта.
    """
    assert (
        tuple(sorted(limit_carrier.CONSTRAINT_SQLSTATES)) == LIMIT_SQLSTATE_CODES_105
    ), "носитель ряда разрешения: коды состояний охран разошлись с закрытым составом"
    assert (
        tuple(sorted(event_carrier.CONSTRAINT_SQLSTATES)) == EVENT_SQLSTATE_CODES_105
    ), "носитель журнала: коды состояний охран разошлись с закрытым составом"
    assert len(LIMIT_SQLSTATE_CODES_105) >= MIN_LIMIT_SQLSTATE_CODES
    assert len(EVENT_SQLSTATE_CODES_105) >= MIN_EVENT_SQLSTATE_CODES
    различие = set(LIMIT_SQLSTATE_CODES_105) ^ set(EVENT_SQLSTATE_CODES_105)
    assert различие == {"23503"}, (
        f"различие составов обязано быть ровно `23503`, а не {sorted(различие)} — иначе одна"
        " половина пары названий разошлась молча"
    )


def test_предпроверка_ряда_называет_три_проблемы_тремя_словами() -> None:
    """`_row_guard_problems`: автор, момент и pairing — три проблемы, каждая своим словом.

    Находка матрицы `X004`: снятие третьей ветви оффлайн не краснело, потому что pairing
    раньше называет `normalize_triple` (тот же слой, то же слово и имя охраны базы), так что
    ветвь носителя достижима только как защита второй половины. Она названа оформлением
    (`ADR-105` п. 15.8) и держится закрытым составом слов, а не поведенческой пробой.
    """
    слова = _append_words(_LIMIT_TREE)
    assert (
        len(слова) >= MIN_LIMIT_GUARD_APPEND_WORDS
    ), f"проблем предпроверки названо {len(слова)}, пол {MIN_LIMIT_GUARD_APPEND_WORDS}"
    assert (
        tuple(слова) == LIMIT_GUARD_APPEND_WORDS
    ), f"слова предпроверки разошлись с закрытым составом: {set(слова) ^ set(LIMIT_GUARD_APPEND_WORDS)}"


def _probe_names(файл: Path) -> list[str]:
    дерево = ast.parse(файл.read_text(encoding="utf-8"))
    return [
        узел.name
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef) and узел.name.startswith("test_")
    ]
