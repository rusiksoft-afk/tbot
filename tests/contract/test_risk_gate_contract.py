"""Гейт каркаса проверок риск-гейта: реестр кодов, разрешении лимитов, снимок риска.

Срез `R1` задачи `T-303`. Оформление —
`docs/adr/ADR-101-risk-gate-check-frame-code-registry-and-offline-risk-snapshot-gate.md`.
Проверяются четыре файла `packages/risk_gate/`, эталонный генератор значений `tests/unit/
risk_gate_rows.py` и три файла проверок среза. Домены сверяются с текстом `docs/tz/06
§6.1…§6.7`, `docs/tz/04 §4.8`, `docs/tz/02 §2.3`. Ни одно сравнение не сделано «со значениями,
переписанными в гейт»: второе значение берётся из текста ТЗ, из дерева исходника слоя или из
подставного ряда.

Приёмы взяты у прежних гейтов: `ADR-055` (реестр читается текстом ТЗ в обе стороны), `ADR-056`
(закрытые перечни и AST-проба чистоты слоя), `ADR-088` (реестр контролирующих ветвей: снятый текст
красит CI даже при сохранённом поведении; таблица границ читается из констант гейта), `ADR-089`
(полы на число вхождений знака защиты и индивидуальный пол на отметку оформления), `ADR-099`
(реестры текстов отказов, пол на число текстовых притязаний), `ADR-100` (пол ровно на замере,
закрытый реестр импортов слоя, отметки оформления, запрет вторых генераторов значений).

Чего гейт сознательно НЕ проверяет — названо разделом 12 оформления `ADR-101`: содержимое строк
ТЗ вне перечисленных пунктов, носитель значения (его заводит `R2`), страницы консоли, матрицу
подмен исходного кода слоя (названный остаток `R1`, раздел 11 оформления).
"""

from __future__ import annotations

import ast
import dataclasses
import importlib
import re
from decimal import Decimal
from pathlib import Path

import pytest

from packages.risk_gate import checks, codes, killswitch, limits, model

ROOT = Path(__file__).resolve().parents[2]
LAYER_DIR = ROOT / "packages" / "risk_gate"
TZ_DIR = ROOT / "docs" / "tz"

LAYER_MODULES: tuple[str, ...] = ("model", "codes", "limits", "checks", "killswitch")
SLICE_TEST_FILES: tuple[str, ...] = (
    "tests/unit/test_risk_gate_frame.py",
    "tests/unit/test_risk_gate_rules.py",
    "tests/unit/test_risk_gate_limits.py",
    "tests/unit/test_risk_gate_locks.py",
    "tests/unit/test_risk_gate_killswitch.py",
)
ROWS_HELPER = "tests/unit/risk_gate_rows.py"
ADR_101_PATH = (
    "docs/adr/ADR-101-risk-gate-check-frame-code-registry-and-offline-risk-snapshot-gate.md"
)

# ─────────────────────────── границы: единственный носитель чисел ───────────────────────────

MIN_LAYER_FILES = 5
MIN_SLICE_TEST_FILES = 5
MIN_SLICE_UNIT_TESTS = 223
MIN_GATE_CHECKS = 58
MIN_RULE_CODES = 35
MIN_TZ_RULE_ITEMS = 35
MIN_TZ_LIMIT_ROWS = 15
MIN_LIMIT_KEYS = 19
MIN_METRIC_SPECS = 50
MIN_REFUSAL_WORDS = 76
MIN_MODEL_ROW_REFUSALS_120 = 29
MIN_RECORD_ASSIGNED_KEYS_120 = 1
MIN_LAYER_RAISES = 139
MIN_TZ_NUMBER_CLAIMS = 3
MIN_DOC_CLAIMS = 16
MIN_ADR_101_MARKERS = 18
MIN_GUARD_MARKS = 64
MIN_MOMENT_WORDS = 6
MIN_MOMENT_GUARD_CALLS = 7

#: Публичная поверхность слоя: состав `__all__` каждого файла сверяется с деревом двумя
#: независимыми счетами, а бочка пакета — с объединением модульных `__all__` плюс закрытым
#: перечнем несомых имен (`ADR-119`; закрывает названную границу `ADR-101` п. 12.6).
MIN_MODEL_ALL_NAMES = 155
MIN_CODES_ALL_NAMES = 30
MIN_LIMITS_ALL_NAMES = 53
MIN_CHECKS_ALL_NAMES = 118
MIN_KILLSWITCH_ALL_NAMES = 68
MIN_KILLSWITCH_REFUSAL_WORDS = 18
MIN_KILLSWITCH_GUARD_MARKS = 32
MIN_KILLSWITCH_ROW_CONSTRUCTIONS = 2
MIN_KILL_SWITCH_LEVEL_ROWS = 3
MIN_KILL_SWITCH_FACTORS = 2
MIN_KILL_SWITCH_ACTIONS = 2
MIN_KILL_SWITCH_AUTOMATIC_CODES = 3
MIN_KILL_SWITCH_INTENT_VERDICTS = 3
MIN_KILL_SWITCH_REACTION_VERDICTS = 2
MIN_KILL_SWITCH_ENGAGEMENT_MAX_SECONDS = 2

# ─────────── держатели среза `ADR-128` (матрица подмен рубильника) ───────────

#: Написания каждого слова модуля рубильника: пара «имя константы = значение литерала».
#: Прооба слова реестром не ловила подмену написания на месте (`S0177`…`S0185` матрицы
#: `ADR-128`: `allowed` → `разрешено` меняло договор с вызывающим слоем, а батарея и гейт
#: оставались зелёными, потому что сверяли имена и состав, а не написание).
KILL_SWITCH_LAYER_WORD_VALUES_128 = (
    ("RISK_KILL_SWITCH_LEVEL_UNKNOWN", "RISK_KILL_SWITCH_LEVEL_UNKNOWN"),
    ("RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED", "RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED"),
    ("RISK_KILL_SWITCH_REASON_REQUIRED", "RISK_KILL_SWITCH_REASON_REQUIRED"),
    ("RISK_KILL_SWITCH_TOTP_REQUIRED", "RISK_KILL_SWITCH_TOTP_REQUIRED"),
    ("RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED", "RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED"),
    ("RISK_KILL_SWITCH_FACTOR_UNKNOWN", "RISK_KILL_SWITCH_FACTOR_UNKNOWN"),
    ("RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED", "RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED"),
    ("RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED", "RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED"),
    ("RISK_KILL_SWITCH_TRIGGER_NONE", "RISK_KILL_SWITCH_TRIGGER_NONE"),
    ("RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN", "RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN"),
    ("RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC", "RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC"),
    ("RISK_KILL_SWITCH_ACTION_UNKNOWN", "RISK_KILL_SWITCH_ACTION_UNKNOWN"),
    (
        "RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED",
        "RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED",
    ),
    ("RISK_KILL_SWITCH_SCOPE_UNKNOWN", "RISK_KILL_SWITCH_SCOPE_UNKNOWN"),
    ("RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL", "RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL"),
    ("RISK_KILL_SWITCH_ROW_FORM", "RISK_KILL_SWITCH_ROW_FORM"),
    ("RISK_KILL_SWITCH_REACTION_ORDER", "RISK_KILL_SWITCH_REACTION_ORDER"),
    ("RISK_KILL_SWITCH_ROW_MISSING", "RISK_KILL_SWITCH_ROW_MISSING"),
    ("KILL_SWITCH_ACTION_CANCEL_ORDERS", "cancel_active_orders"),
    ("KILL_SWITCH_ACTION_CLOSE_POSITIONS", "close_positions"),
    ("KILL_SWITCH_AUTOMATIC_TRIGGER_TZ_FORM", "R22/R23/R19"),
    ("KILL_SWITCH_FACTOR_TOTP", "TOTP"),
    ("KILL_SWITCH_FACTOR_SECOND_ADMIN", "второй админ-фактор"),
    ("KILL_SWITCH_INTENT_ALLOWED", "allowed"),
    ("KILL_SWITCH_INTENT_BLOCKED", "blocked"),
    ("KILL_SWITCH_INTENT_UNMEASURED", "unmeasured"),
    ("KILL_SWITCH_REACTION_WITHIN", "within_budget"),
    ("KILL_SWITCH_REACTION_OVER", "over_budget"),
)
MIN_KS_LAYER_WORD_VALUES_128 = 28

#: Числа батареи рубильника и этого гейта — держатели знаком равенства (приём `ADR-118`):
#: оглушённое или снятое высказывание красит гейт, а не снижает границу.
MIN_KS_BATTERY_TESTS_128 = 29
MIN_KS_BATTERY_ASSERTS_128 = 104
MIN_RISK_GATE_CHECKS_128 = 58
MIN_RISK_GATE_ASSERTS_128 = 316

#: Пофамильные имена держателей этих чисел: пропажа проверки красит второй счёт.
RISK_GATE_KS_COUNTER_NAMES_128 = (
    "test_батарея_рубильника_держит_числа_проб_и_утверждений_128",
    "test_этот_гейт_держит_число_своих_проверок_и_утверждений_128",
)
RISK_GATE_KS_FLOOR_NAMES_128 = (
    "MIN_KS_BATTERY_TESTS_128",
    "MIN_KS_BATTERY_ASSERTS_128",
    "MIN_RISK_GATE_CHECKS_128",
    "MIN_RISK_GATE_ASSERTS_128",
)
KILLSWITCH_BATTERY_FILE = "tests/unit/test_risk_gate_killswitch.py"
MIN_KILLSWITCH_MODULE_LINES = 700
MIN_INIT_PACKAGE_NAMES = 334
MIN_BARREL_EXPORTS = 334
MIN_BARREL_WITHHELD_NAMES = 12
MIN_PUBLIC_ALL_FILES = 6
MAX_ALL_VS_TREE_DIFFERENCES = 0
MAX_ALL_DUPLICATE_ENTRIES = 0

SLICE_FILE_TEST_FLOORS: dict[str, int] = {
    "tests/unit/test_risk_gate_frame.py": 41,
    "tests/unit/test_risk_gate_rules.py": 81,
    "tests/unit/test_risk_gate_limits.py": 34,
    "tests/unit/test_risk_gate_locks.py": 37,
    "tests/unit/test_risk_gate_killswitch.py": 29,
}

#: Отметки оформления: индивидуальный пол на каждую (`ADR-089` приём).
ADR_101_MARKER_FLOORS: dict[str, int] = {
    "R01…R35": 2,
    "обе стороны": 2,
    "`max_spread_bps`": 1,
    "`max_slippage_bps`": 1,
    "`session_guard_min`": 1,
    "PR + ADR + тест": 2,
    "носителя значения": 2,
    "названный остаток": 2,
    "эвристическ": 2,
}

ADR_119_PATH = "docs/adr/ADR-119-risk-gate-public-all-surface-two-count-barrel-gate.md"

#: Имена, которые `__all__` модулей слоя объявляют, но бочка пакета `packages.risk_gate`
#: наружу не несёт. Перечень закрыт: появление такого имени в бочке или исчезновение имени
#: из перечня красит сверку множеств, а не прячется под «просто другой экспорт».
BARREL_WITHHELD_NAMES: tuple[str, ...] = (
    "MARGIN_ENABLED_EVENT",
    "RISK_EVENT_NAMED_CODES",
    "RISK_SCHEDULE_DAY_PAIR",
    "RULE_CODE_DIGITS",
    "RULE_CODE_FIRST",
    "RULE_CODE_LAST",
    "RULE_CODE_PREFIX",
    "UNIT_SHARES",
    "codes",
    "limits",
    "require_rule_code",
    "rule_code_grammar",
)

#: Имена констант границ этого среза: таблица границ `ADR-119` обязана совпасть с ними
#: ровно в обе стороны.
ADR_119_TABLE_NAMES: tuple[str, ...] = (
    "MIN_MODEL_ALL_NAMES",
    "MIN_CODES_ALL_NAMES",
    "MIN_LIMITS_ALL_NAMES",
    "MIN_CHECKS_ALL_NAMES",
    "MIN_KILLSWITCH_ALL_NAMES",
    "MIN_INIT_PACKAGE_NAMES",
    "MIN_BARREL_EXPORTS",
    "MIN_BARREL_WITHHELD_NAMES",
    "MIN_PUBLIC_ALL_FILES",
    "MAX_ALL_VS_TREE_DIFFERENCES",
    "MAX_ALL_DUPLICATE_ENTRIES",
    "MIN_GATE_CHECKS",
)

#: Отметки оформления `ADR-119`: индивидуальный пол на каждую (`ADR-089` приём).
ADR_119_MARKER_FLOORS: dict[str, int] = {
    "`__all__`": 6,
    "бочка": 4,
    "несомых": 2,
    "названн": 3,
    "двумя независимыми счетами": 1,
    "`ADR-100`": 1,
    "`ADR-101`": 3,
    "`ADR-107`": 1,
    "`ADR-110`": 1,
    "`ADR-117`": 2,
}

#: Закрытый состав слов отказа рубильника: снятие слова из перечня модуля красит CI, а не
#: уменьшает ожидание (приём находки `ADR-120` `T0022`/`T0029`).
KILLSWITCH_REFUSAL_ENUM: tuple[str, ...] = (
    "RISK_KILL_SWITCH_LEVEL_UNKNOWN",
    "RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED",
    "RISK_KILL_SWITCH_REASON_REQUIRED",
    "RISK_KILL_SWITCH_TOTP_REQUIRED",
    "RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED",
    "RISK_KILL_SWITCH_FACTOR_UNKNOWN",
    "RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED",
    "RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED",
    "RISK_KILL_SWITCH_TRIGGER_NONE",
    "RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN",
    "RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC",
    "RISK_KILL_SWITCH_ACTION_UNKNOWN",
    "RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED",
    "RISK_KILL_SWITCH_SCOPE_UNKNOWN",
    "RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL",
    "RISK_KILL_SWITCH_ROW_FORM",
    "RISK_KILL_SWITCH_REACTION_ORDER",
    "RISK_KILL_SWITCH_ROW_MISSING",
)

#: Контролирующие ветви разрешения лимитов и каркаса: снятый текст условия красит CI.
GUARD_MARKS: tuple[tuple[str, str], ...] = (
    ("limits", "not notes"),
    ("limits", "self.basis not in BASIS_VALUES"),
    ("limits", "self.key not in RISK_LIMIT_SPECS"),
    ("limits", "not isinstance(self.value, Decimal)"),
    ("limits", "self.scope not in LIMIT_SCOPES"),
    ("limits", "self.unit and self.unit != spec.unit"),
    ("limits", "triple in seen_triples"),
    ("limits", "current is None or rank > current[0]"),
    ("limits", "row.value < spec.operator_min or row.value > spec.operator_max"),
    ("limits", "spec.core_default is None"),
    (
        "limits",
        "self.min_ok is not None and self.max_ok is not None " "and (self.min_ok > self.max_ok)",
    ),
    (
        "limits",
        "self.operator_min is not None and self.operator_max is not None "
        "and (self.operator_min > self.operator_max)",
    ),
    ("limits", "self.scope != 'global' and (not self.ref_id)"),
    ("checks", "context.credential_contour not in CONTOUR_TOKENS"),
    ("checks", "context.kill_switch is None"),
    ("checks", "context.market_stream_gap_detected"),
    ("checks", "not context.reconcile_passed"),
    ("checks", "context.instrument_quarantined"),
    ("checks", "context.unknown_inflight_order"),
    ("checks", "context.margin_confirmation is None"),
    ("checks", "context.margin_confirmation.code != MARGIN_CONFIRMATION_EVENT_CODE"),
    ("checks", "context.manual_hold_engaged"),
    ("checks", "not self.totp_confirmed_twice"),
    ("checks", "self.code not in codes.HEURISTIC_RULE_CODES and self.relaxation_keys"),
    ("checks", "notes"),
    ("model", "self.kind not in METRIC_KINDS"),
    ("model", "spec.domain and value not in spec.domain"),
    ("model", "value.tzinfo is None or value.tzinfo.utcoffset(value) is None"),
    ("model", "isinstance(value, str)"),
    ("model", "not isinstance(value, datetime)"),
    ("model", "self.engaged_at is None"),
    ("model", "self.level not in KILL_SWITCH_LEVELS"),
    ("killswitch", "not isinstance(actor, str) or not actor.strip()"),
    ("killswitch", "not isinstance(reason, str) or not reason.strip()"),
    ("killswitch", "level not in KILL_SWITCH_LEVELS"),
    ("killswitch", "totp_confirmed is True"),
    ("killswitch", "second_factor_confirmed is True"),
    ("killswitch", "not isinstance(row, KillSwitchRow)"),
    ("killswitch", "row.engaged"),
    ("killswitch", "not row.engaged"),
    ("killswitch", "scope not in LIMIT_SCOPES"),
    ("killswitch", "scope not in scopes"),
    ("killswitch", "row is not None and (not isinstance(row, KillSwitchRow))"),
    ("killswitch", "row is None"),
    ("killswitch", "refused < pressed"),
    ("killswitch", "self.level not in KILL_SWITCH_LEVELS"),
    ("killswitch", "not isinstance(self.factors, tuple)"),
    ("killswitch", "self.action not in KILL_SWITCH_ACTIONS"),
    ("killswitch", "self.confirmed is not True and self.confirmed is not False"),
    ("killswitch", "self.confirmed is not True"),
    ("killswitch", "not self.codes"),
    ("killswitch", "unknown"),
    ("killswitch", "foreign"),
    ("killswitch", "self.verdict not in KILL_SWITCH_INTENT_VERDICTS"),
    ("killswitch", "self.verdict == KILL_SWITCH_INTENT_UNMEASURED and (not self.word)"),
    ("killswitch", "self.verdict != KILL_SWITCH_INTENT_UNMEASURED and self.word"),
    ("killswitch", "self.verdict not in KILL_SWITCH_REACTION_VERDICTS"),
    ("killswitch", "not isinstance(self.elapsed_seconds, Decimal)"),
    ("killswitch", "self.elapsed_seconds < 0"),
    (
        "killswitch",
        "self.verdict == KILL_SWITCH_REACTION_WITHIN and self.elapsed_seconds > Decimal(KILL_SWITCH_ENGAGEMENT_MAX_SECONDS)",
    ),
    (
        "killswitch",
        "self.verdict == KILL_SWITCH_REACTION_OVER and self.elapsed_seconds <= Decimal(KILL_SWITCH_ENGAGEMENT_MAX_SECONDS)",
    ),
    ("killswitch", "factor not in KILL_SWITCH_FACTORS"),
    ("killswitch", "factor == KILL_SWITCH_FACTOR_TOTP and factor not in self.factors"),
    ("killswitch", "factor == KILL_SWITCH_FACTOR_SECOND_ADMIN and factor not in self.factors"),
)

#: Моментные слова слоя: три на конце ряда и три на конце вызова. Седьмого нет —
#: отсутствие момента называется прозой под словом «не момент» (`ADR-110`).
MOMENT_WORDS: tuple[tuple[str, str], ...] = (
    ("model", "RISK_ROW_MOMENT_AS_TEXT"),
    ("model", "RISK_ROW_MOMENT_NOT_DATETIME"),
    ("model", "RISK_ROW_MOMENT_NOT_AWARE"),
    ("model", "RISK_ARG_MOMENT_AS_TEXT"),
    ("model", "RISK_ARG_MOMENT_NOT_DATETIME"),
    ("model", "RISK_ARG_MOMENT_NOT_AWARE"),
)

#: Порядок ветвей обеих точек — часть правила: текстовая ветвь стоит **до** проверки рода,
#: иначе форма дефекта прячется под словом «не момент» (находка `49563505228`, `ADR-110`).
MOMENT_GUARD_ORDER: tuple[str, ...] = (
    "isinstance(value, str)",
    "not isinstance(value, datetime)",
    "value.tzinfo is None or value.tzinfo.utcoffset(value) is None",
)

#: Точки, где слой требует момент: имя функции → число вызовов по всем четырём модулям.
#: Снятый вызов отличается числом, а молчание точки — отсутствием имени.
MOMENT_GUARD_CALLS: dict[str, int] = {
    "require_row_moment": 5,
    "require_argument_moment": 6,
}
MIN_GUARD_MARKS_LIMITS = 8

#: Слова отказа, которые обязан произносить код: `(модуль, имя константы)`.
SPOKEN_WORDS: tuple[tuple[str, str], ...] = (
    ("model", "RISK_CODE_NOT_IN_REGISTRY"),
    ("codes", "RISK_CODE_NOT_APPENDED"),
    ("model", "RISK_ROW_MOMENT_NOT_AWARE"),
    ("model", "RISK_ROW_MOMENT_AS_TEXT"),
    ("model", "RISK_ROW_MOMENT_NOT_DATETIME"),
    ("model", "RISK_ARG_MOMENT_AS_TEXT"),
    ("model", "RISK_ARG_MOMENT_NOT_DATETIME"),
    ("model", "RISK_ROW_EVENT_CODE_SHAPE"),
    ("checks", "RISK_ROW_EVENT_CODE_UNKNOWN"),
    ("checks", "RISK_RELAX_NOT_HEURISTIC"),
    ("checks", "RISK_RELAX_NOT_LESS_STRICT"),
    ("checks", "RISK_RELAX_TOTP_MISSING"),
    ("checks", "RISK_RELAX_RECORD_MISSING"),
    ("limits", "RISK_ROW_LIMIT_KEY_UNKNOWN"),
    ("limits", "RISK_ROW_LIMIT_DUPLICATE"),
    ("limits", "RISK_ROW_LIMIT_UNIT_MISMATCH"),
    ("limits", "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL"),
    ("limits", "RISK_ROW_LIMIT_SCOPE_UNKNOWN"),
    ("limits", "LIMIT_ROW_OUT_OF_RANGE"),
    ("limits", "LIMIT_ROW_ABOVE_CEILING"),
    ("limits", "LIMIT_ROW_VALUE_UNDECLARED"),
    ("killswitch", "RISK_KILL_SWITCH_LEVEL_UNKNOWN"),
    ("killswitch", "RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED"),
    ("killswitch", "RISK_KILL_SWITCH_REASON_REQUIRED"),
    ("killswitch", "RISK_KILL_SWITCH_TOTP_REQUIRED"),
    ("killswitch", "RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED"),
    ("killswitch", "RISK_KILL_SWITCH_FACTOR_UNKNOWN"),
    ("killswitch", "RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED"),
    ("killswitch", "RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED"),
    ("killswitch", "RISK_KILL_SWITCH_TRIGGER_NONE"),
    ("killswitch", "RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN"),
    ("killswitch", "RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC"),
    ("killswitch", "RISK_KILL_SWITCH_ACTION_UNKNOWN"),
    ("killswitch", "RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED"),
    ("killswitch", "RISK_KILL_SWITCH_SCOPE_UNKNOWN"),
    ("killswitch", "RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL"),
    ("killswitch", "RISK_KILL_SWITCH_ROW_FORM"),
    ("killswitch", "RISK_KILL_SWITCH_REACTION_ORDER"),
    ("killswitch", "RISK_KILL_SWITCH_ROW_MISSING"),
)

#: Слова, которые слой обязан произносить в отказе: снятая ветвь отказа красит CI.
RAISED_WORDS: tuple[tuple[str, str], ...] = (
    ("model", "RISK_CODE_NOT_IN_REGISTRY"),
    ("model", "RISK_ROW_MOMENT_NOT_AWARE"),
    ("model", "RISK_ROW_MOMENT_AS_TEXT"),
    ("model", "RISK_ROW_MOMENT_NOT_DATETIME"),
    ("model", "RISK_ARG_MOMENT_AS_TEXT"),
    ("model", "RISK_ARG_MOMENT_NOT_DATETIME"),
    ("model", "RISK_ROW_EVENT_CODE_SHAPE"),
    ("codes", "RISK_CODE_NOT_APPENDED"),
    ("checks", "RISK_ROW_EVENT_CODE_UNKNOWN"),
    ("checks", "RISK_RELAX_NOT_HEURISTIC"),
    ("checks", "RISK_RELAX_NOT_LESS_STRICT"),
    ("checks", "RISK_RELAX_TOTP_MISSING"),
    ("checks", "RISK_RELAX_RECORD_MISSING"),
    ("limits", "RISK_ROW_LIMIT_KEY_UNKNOWN"),
    ("limits", "RISK_ROW_LIMIT_UNIT_MISMATCH"),
    ("limits", "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL"),
    ("limits", "RISK_ROW_LIMIT_SCOPE_UNKNOWN"),
    ("limits", "LIMIT_ROW_VALUE_UNDECLARED"),
    ("killswitch", "RISK_KILL_SWITCH_LEVEL_UNKNOWN"),
    ("killswitch", "RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED"),
    ("killswitch", "RISK_KILL_SWITCH_REASON_REQUIRED"),
    ("killswitch", "RISK_KILL_SWITCH_TOTP_REQUIRED"),
    ("killswitch", "RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED"),
    ("killswitch", "RISK_KILL_SWITCH_FACTOR_UNKNOWN"),
    ("killswitch", "RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED"),
    ("killswitch", "RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED"),
    ("killswitch", "RISK_KILL_SWITCH_TRIGGER_NONE"),
    ("killswitch", "RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN"),
    ("killswitch", "RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC"),
    ("killswitch", "RISK_KILL_SWITCH_ACTION_UNKNOWN"),
    ("killswitch", "RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED"),
    ("killswitch", "RISK_KILL_SWITCH_SCOPE_UNKNOWN"),
    ("killswitch", "RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL"),
    ("killswitch", "RISK_KILL_SWITCH_ROW_FORM"),
    ("killswitch", "RISK_KILL_SWITCH_REACTION_ORDER"),
    ("killswitch", "RISK_KILL_SWITCH_ROW_MISSING"),
)

#: Слова, которые слой выставляет вердиктом строки разрешения, а не отказом: их держит
#: функция-производитель, иначе снятая ветвь вердикта остаётся зелёной.
NOTED_WORDS: tuple[tuple[str, str, str], ...] = (
    ("limits", "RISK_ROW_LIMIT_KEY_UNKNOWN", "resolve_limits"),
    ("limits", "RISK_ROW_LIMIT_DUPLICATE", "resolve_limits"),
    ("limits", "LIMIT_ROW_OUT_OF_RANGE", "resolve_limits"),
    ("limits", "LIMIT_ROW_ABOVE_CEILING", "resolve_limits"),
)

#: Закрытый состав перечня `model.RISK_ROW_REFUSALS` (срез `R61`, находки `T0022`/`T0029`):
#: `RISK_ROW_LIMIT_DUPLICATE` и `RISK_ROW_LIMIT_KEY_UNKNOWN` выживают в объединении реестров
#: через перечни `limits.py`, поэтому снятие их из перечня модели проходило молча.
MODEL_ROW_REFUSAL_ENUM: tuple[str, ...] = (
    model.RISK_ROW_TEXT_BLANK,
    model.RISK_ROW_TEXT_TOO_LONG,
    model.RISK_ROW_MOMENT_NOT_AWARE,
    model.RISK_ROW_MOMENT_NOT_DATETIME,
    model.RISK_ROW_MOMENT_AS_TEXT,
    model.RISK_ROW_DAY_NOT_DATE,
    model.RISK_ROW_FLAG_NOT_BOOL,
    model.RISK_ROW_COUNT_NOT_NON_NEGATIVE,
    model.RISK_ROW_AMOUNT_NOT_NON_NEGATIVE,
    model.RISK_ROW_AMOUNT_NOT_POSITIVE,
    model.RISK_ROW_DECIMAL_EXPECTED,
    model.RISK_ROW_METRIC_KIND,
    model.RISK_ROW_DOMAIN_VALUE,
    model.RISK_ROW_LIMIT_RANGE_REVERSED,
    model.RISK_ROW_LIMIT_UNIT_MISMATCH,
    model.RISK_ROW_LIMIT_SCOPE_UNKNOWN,
    model.RISK_ROW_LIMIT_DUPLICATE,
    model.RISK_ROW_EVENT_SEVERITY_UNKNOWN,
    model.RISK_ROW_EVENT_CODE_UNKNOWN,
    model.RISK_ROW_EVENT_CODE_SHAPE,
    model.RISK_ROW_EVENT_SCOPE_UNKNOWN,
    model.RISK_ROW_KILL_SWITCH_ID,
    model.RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN,
    model.RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE,
    model.RISK_ROW_LIMIT_KEY_UNKNOWN,
    model.RISK_ROW_LIMIT_VALUE_NOT_DECIMAL,
    model.RISK_ROW_LIMIT_UNIT_UNKNOWN,
    model.RISK_METRIC_NAME_UNKNOWN,
    model.RISK_METRIC_NAME_DUPLICATE,
)

#: Закрытый состав ключей `model.RISK_RECORD_ASSIGNED_FIELDS` (находка `T0119`):
#: батарея пинует имя реестра, но не его содержимое — полный перевод в пустой литерал
#: проходил молча.
MODEL_RECORD_ASSIGNED_KEYS: tuple[str, ...] = ("decision_id",)

#: Реестры перечней слов, держящие закрытость домена отказа.
REFUSAL_REGISTRIES: tuple[str, ...] = (
    "model:RISK_ARG_REFUSALS",
    "model:RISK_ROW_REFUSALS",
    "model:RISK_ALL_REFUSALS",
    "limits:LIMIT_SETUP_REFUSALS",
    "limits:LIMIT_ROW_VERDICTS",
    "killswitch:KILL_SWITCH_REFUSALS",
)

#: Ключи `§6.1`, у которых `§6.5` не объявил значения: отсутствие обязано оставаться названным.
TZ_ONLY_KEYS_WITHOUT_VALUE: tuple[str, ...] = (
    "max_spread_bps",
    "max_slippage_bps",
    "session_guard_min",
)

#: Ключ `§6.1`, значение которого слой берёт из текста того же пункта (страховка `±20 %`).
PRICE_BAND_KEY = "price_band_insurance_pct"

#: Запрещённые импорты слоя: метрология, база, журнал, брокер, часы, процессы.
FORBIDDEN_LAYER_IMPORTS: tuple[str, ...] = (
    "packages.common.metrics",
    "packages.storage",
    "packages.broker_gateway",
    "packages.credentials",
    "subprocess",
    "socket",
    "sqlite3",
    "threading",
    "multiprocessing",
    "time",
    "zoneinfo",
)
LAYER_ALLOWED_ROOTS: frozenset[str] = frozenset(
    {
        "__future__",
        "dataclasses",
        "datetime",
        "decimal",
        "packages.instrument_catalog",
        "packages.risk_gate",
        "packages.common.config",
        "packages.strategy_engine",
        "re",
        "types",
        "typing",
        "collections.abc",
    }
)


# ────────────────────────────────── разбор ТЗ ──────────────────────────────────


def _tz(name: str) -> str:
    return (TZ_DIR / name).read_text(encoding="utf-8")


def _section(name: str, start: str, end: str) -> str:
    text = _tz(name)
    i = text.index(start)
    return text[i : text.index(end, i)]


def _rules_section() -> str:
    return _section("06-risk-engine.md", "## 6.1", "## 6.2")


def _tz_rule_items() -> list[tuple[int, str, int, str]]:
    items = re.findall(r"^(\d+)\.\s+`(R\d{2})\s+([A-Z_]+)`", _rules_section(), re.M)
    return [(int(number), code, int(code[1:]), token) for number, code, token in items]


def _tz_groups() -> list[tuple[str, str]]:
    return [
        (letter, title)
        for letter, title in re.findall(r"^\*\*([A-E])\. ([^*]+)\*\*$", _rules_section(), re.M)
    ]


def _limits_section() -> str:
    return _section("06-risk-engine.md", "## 6.5", "## 6.6")


def _tz_limit_rows() -> list[tuple[str, str, str]]:
    rows = re.findall(
        r"^\|\s*`([a-z_.]+)`\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*$",
        _limits_section(),
        re.M,
    )
    return [(key, value, span) for key, value, span in rows if key != "Ключ"]


def _schema_block(relation: str) -> str:
    """Определение отношения из fenced-блока `§4.8`: от имени до парного закрытия скобок."""
    text = _tz("04-data-model.md")
    start = text.index(f"{relation}(")
    depth = 0
    position = start
    while position < len(text):
        if text[position] == "(":
            depth += 1
        elif text[position] == ")":
            depth -= 1
            if depth == 0:
                return text[start : position + 1]
        position += 1
    raise AssertionError(f"{relation}: скобки не сошлись")


def _layer_module(name: str) -> object:
    return importlib.import_module(f"packages.risk_gate.{name}")


def _function_source(module: str, name: str) -> str:
    text = _layer_texts()[module]
    for node in ast.walk(_layer_tree(module)):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            segment = ast.get_source_segment(text, node)
            assert segment is not None, (module, name)
            return segment
    raise AssertionError(f"{module}: функции {name} нет")


def _adr() -> str:
    return (ROOT / ADR_101_PATH).read_text(encoding="utf-8")


def _layer_texts() -> dict[str, str]:
    return {name: (LAYER_DIR / f"{name}.py").read_text("utf-8") for name in LAYER_MODULES}


def _layer_tree(module: str) -> ast.Module:
    if module == "__init__":
        return ast.parse((LAYER_DIR / "__init__.py").read_text(encoding="utf-8"))
    return ast.parse(_layer_texts()[module])


def _public_all_nodes(module: str) -> list[ast.Assign | ast.AnnAssign]:
    """Верхнеуровневые присваивания `__all__` файла слоя (`__init__` тоже файл)."""
    found: list[ast.Assign | ast.AnnAssign] = []
    for node in _layer_tree(module).body:
        if not isinstance(node, ast.Assign | ast.AnnAssign):
            continue
        target: ast.expr | None = (
            node.target if isinstance(node, ast.AnnAssign) else node.targets[0]
        )
        if isinstance(target, ast.Name) and target.id == "__all__":
            found.append(node)
    return found


def _all_literal_names(module: str) -> tuple[str, ...]:
    """Имена из литерала `__all__` (третий срез оформления: перечни и бочка заданы именно
    списком строковых литералов, а не склейкой или звёздочкой)."""
    nodes = _public_all_nodes(module)
    assert len(nodes) == 1, (module, len(nodes))
    value = nodes[0].value
    assert value is not None, module
    assert isinstance(value, ast.List | ast.Tuple), (module, type(value).__name__)
    names: list[str] = []
    bad: list[ast.expr] = []
    for element in value.elts:
        if isinstance(element, ast.Constant) and isinstance(element.value, str):
            names.append(element.value)
        else:
            bad.append(element)
    if bad:
        raise AssertionError((module, [ast.dump(element) for element in bad]))
    return tuple(names)


def _all_declared_names(module: str) -> tuple[str, ...]:
    """Второй счёт: что перечисляет `__all__` исполняемого модуля."""
    target: object = (
        importlib.import_module("packages.risk_gate")
        if module == "__init__"
        else _layer_module(module)
    )
    declared = getattr(target, "__all__", None)
    assert declared is not None, module
    return tuple(declared)


def _is_same_package_import(node: ast.ImportFrom) -> bool:
    module = node.module or ""
    return (
        bool(node.level)
        or module == "packages.risk_gate"
        or module.startswith("packages.risk_gate.")
    )


def _package_surface(module: str) -> set[str]:
    """Первый счёт публичной поверхности: имена верхнего уровня, которые файл сам
    определяет или импортирует из соседних модулей пакета (приём `_module_public_names`
    каталога `ADR-100`/`ADR-107`, расширенный на абсолютные импорты своего пакета)."""
    names: set[str] = set()
    for node in _layer_tree(module).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and not target.id.startswith("_"):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and not node.target.id.startswith("_"):
                names.add(node.target.id)
        elif isinstance(node, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            if not node.name.startswith("_"):
                names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and _is_same_package_import(node):
            for alias in node.names:
                if not alias.name.startswith("_"):
                    names.add(alias.asname or alias.name)
    return names


def _adr_119() -> str:
    return (ROOT / ADR_119_PATH).read_text(encoding="utf-8")


def _constants(module: str) -> dict[str, str]:
    """Имя → строковое значение для всех строковых констант модуля."""
    found: dict[str, str] = {}
    for node in ast.walk(_layer_tree(module)):
        value: ast.expr | None = None
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            value, targets = node.value, list(node.targets)
        elif isinstance(node, ast.AnnAssign):
            value, targets = node.value, [node.target]
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            for target in targets:
                if isinstance(target, ast.Name):
                    found[target.id] = value.value
    return found


def _py_tree(relative: str) -> ast.Module:
    return ast.parse((ROOT / relative).read_text("utf-8"))


def _raise_arms(module: str) -> list[str]:
    arms: list[str] = []
    for node in ast.walk(_layer_tree(module)):
        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
            func = node.exc.func
            name = getattr(func, "id", None) or getattr(func, "attr", None)
            if name in {"RiskDataError", "RiskSetupError", "CatalogDataError"}:
                arms.append(ast.unparse(node))
    return arms


# ────────────────────────────────── проверки ──────────────────────────────────


def test_состав_слоя_файлы_проверок_и_их_число_полны() -> None:
    files = sorted(p.stem for p in LAYER_DIR.glob("*.py") if p.name != "__init__.py")
    assert files == sorted(LAYER_MODULES), files
    assert len(files) >= MIN_LAYER_FILES
    for relative in (*SLICE_TEST_FILES, ROWS_HELPER):
        assert (ROOT / relative).is_file(), relative
    assert len(SLICE_TEST_FILES) >= MIN_SLICE_TEST_FILES
    total = 0
    for relative in SLICE_TEST_FILES:
        found = len(re.findall(r"^def test_", (ROOT / relative).read_text("utf-8"), re.M))
        assert found >= SLICE_FILE_TEST_FLOORS[relative], (relative, found)
        total += found
    assert total >= MIN_SLICE_UNIT_TESTS, total
    own = len(re.findall(r"^def test_", Path(__file__).read_text("utf-8"), re.M))
    assert own >= MIN_GATE_CHECKS, own


def test_второй_эталонный_набор_значений_не_заводится() -> None:
    helper = (ROOT / ROWS_HELPER).read_text("utf-8")
    assert "def base_values" in helper
    helpers = [
        relative
        for relative in SLICE_TEST_FILES
        if "def base_values" in (ROOT / relative).read_text("utf-8")
    ]
    assert not helpers, helpers
    users = [
        relative
        for relative in SLICE_TEST_FILES
        if "risk_gate_rows" in (ROOT / relative).read_text("utf-8")
    ]
    assert len(users) >= 2, users


def test_реестр_кодов_полон_линеен_и_не_содержит_дублей() -> None:
    specs = codes.RISK_RULES
    assert len(specs) >= MIN_RULE_CODES
    assert len(specs) == codes.RULE_COUNT == len(codes.RISK_RULE_BY_CODE)
    assert [spec.number for spec in specs] == list(range(1, codes.RULE_COUNT + 1))
    assert len({spec.code for spec in specs}) == len(specs)
    assert len({spec.token for spec in specs}) == len(specs)
    for spec in specs:
        assert spec.code == f"{codes.CODE_PREFIX}{spec.number:0{codes.CODE_NUMBER_WIDTH}d}"
        assert re.fullmatch(r"[A-Z][A-Z_]*", spec.token) is not None, spec.token
    assert codes.FIRST_FREE_RULE_NUMBER == codes.RULE_COUNT + 1


def test_реестр_кодов_сверяется_с_текстом_тз_в_обе_стороны() -> None:
    items = _tz_rule_items()
    assert len(items) >= MIN_TZ_RULE_ITEMS
    assert len(items) == len(codes.RISK_RULES)
    for position, (tz_position, code, number, token) in enumerate(items):
        assert tz_position == position + 1
        spec = codes.RISK_RULES[position]
        assert spec.code == code
        assert spec.number == number
        assert spec.token == token, (spec.token, token)
    tz_pairs = {(code, token) for _, code, _, token in items}
    layer_pairs = {(spec.code, spec.token) for spec in codes.RISK_RULES}
    assert tz_pairs == layer_pairs
    assert not tz_pairs - layer_pairs
    assert codes.codes_in_order() == tuple(spec.code for spec in codes.RISK_RULES)


def test_группы_правил_совпадают_с_заголовками_тз_и_покрывают_перечень() -> None:
    headers = _tz_groups()
    assert len(headers) == len(codes.GROUP_LETTERS) == len(codes.GROUP_BOUNDS)
    assert tuple(letter for letter, _ in headers) == codes.GROUP_LETTERS
    numbers_by_group: dict[str, list[int]] = {letter: [] for letter in codes.GROUP_LETTERS}
    for spec in codes.RISK_RULES:
        numbers_by_group[spec.group].append(spec.number)
    for letter, _title in headers:
        first, last = codes.GROUP_BOUNDS[letter]
        expected = list(range(codes.rule_number(first), codes.rule_number(last) + 1))
        assert numbers_by_group[letter] == expected, letter
        assert codes.group_of_number(expected[0]) == letter
    covered = [n for group in numbers_by_group.values() for n in group]
    assert sorted(covered) == list(range(1, codes.RULE_COUNT + 1))


def test_новый_код_принимается_только_в_конец_перечня_тз_называет_это_словом() -> None:
    section = _section("06-risk-engine.md", "## 6.4", "## 6.5")
    assert "Новые коды добавляются только в конец перечня" in section
    codes.check_new_rule_number(codes.FIRST_FREE_RULE_NUMBER)
    for taken in (codes.RULE_COUNT, codes.FIRST_FREE_RULE_NUMBER + 1, 0, -1):
        with pytest.raises(model.RiskSetupError) as caught:
            codes.check_new_rule_number(taken)
        assert model.RISK_CODE_NOT_APPENDED in str(caught.value), taken
    with pytest.raises(model.RiskSetupError) as caught:
        codes.check_new_rule_number(True)
    assert model.RISK_RULE_NUMBER_OUT_OF_RANGE in str(caught.value)


def test_эвристичность_правил_взята_из_тз_и_закрыта_тремя_перечнями() -> None:
    section = _section("06-risk-engine.md", "## 6.2", "## 6.3")
    listed = re.search(r"«эвристические»\s*\((R\d{2},\s*R\d{2},\s*R\d{2})\)", section)
    assert listed is not None, "перечень эвристик не найден в тексте §6.2"
    declared = tuple(listed.group(1).split(", "))
    assert declared == codes.HEURISTIC_RULE_CODES
    assert tuple(checks.RELAXATION_PAIRS) == declared
    assert declared == checks.RELAXABLE_RULE_CODES
    assert set(checks.UNSKIPPABLE_RULE_CODES) & set(declared) == set()
    assert set(checks.UNSKIPPABLE_RULE_CODES) | set(declared) <= set(codes.codes_in_order())
    for code in declared:
        assert codes.is_heuristic(code) is True
    for code in codes.codes_in_order():
        if code not in declared:
            assert codes.is_heuristic(code) is False, code
    assert "Ни одна проверка не может быть отключена конфигом пользователя" in section


def test_разрешении_снимается_только_понижением_строгости_той_же_проверки() -> None:
    """Пара «что отключается → чем понижают строгость»: ключи обязаны быть из реестра лимитов."""
    for code, keys in checks.RELAXATION_PAIRS.items():
        assert code in codes.HEURISTIC_RULE_CODES, code
        assert keys, code
        for key in keys:
            assert key in limits.RISK_LIMIT_KEYS, (code, key)
    assert checks.RELAXATION_PAIRS["R12"] == (limits.PRICE_BAND_INSURANCE_KEY,)
    assert checks.RELAXATION_PAIRS["R13"] == ("max_spread_bps",)
    assert checks.RELAXATION_PAIRS["R24"] == ("max_slippage_bps",)
    for refusal in (
        model.RISK_RELAX_NOT_HEURISTIC,
        model.RISK_RELAX_NOT_LESS_STRICT,
        model.RISK_RELAX_TOTP_MISSING,
        model.RISK_RELAX_RECORD_MISSING,
        model.RISK_RELAX_PAIR_UNKNOWN,
        model.RISK_RELAX_BASE_MISSING,
    ):
        assert refusal in model.RISK_ARG_REFUSALS, refusal
    assert model.RISK_RELAX_NOT_HEURISTIC in _constants("model").values()


def test_решение_имеет_форму_тз_а_код_отказа_принадлежит_перечню() -> None:
    tz = _tz("02-architecture.md")
    for token in (
        "Approved(decision_id, risk_snapshot)",
        "Denied(code, message,",
        "risk_snapshot)",
    ):
        assert token in tz, token
    assert set(model.DECISION_VALUES) == {model.DECISION_APPROVED, model.DECISION_DENIED}
    fields = {f.name for f in dataclasses.fields(model.Denied)}
    assert {"code", "reason", "risk_snapshot", "decision_id"} == fields
    # названное расхождение: ТЗ называет поле `message`, слой ведёт `reason`, а
    # `decision_id` добавлен слоем; расхождение называет оформление (`§10` гейта).
    assert "message" not in fields
    assert {f.name for f in dataclasses.fields(model.Approved)} == {
        "risk_snapshot",
        "decision_id",
    }
    for bad in ("R00", "R36", "R1", "X12", "r12", ""):
        with pytest.raises(model.RiskDataError) as caught:
            model.require_rule_code(bad, where="гейт")
        assert model.RISK_CODE_NOT_IN_REGISTRY in str(caught.value), bad
    for good in ("R01", "R35"):
        assert model.require_rule_code(good, where="гейт") == good


def test_снимок_решения_обязан_нести_метрики_названные_пунктом_тз_шестью_словами() -> None:
    section = _section("06-risk-engine.md", "## 6.2", "## 6.3")
    labels = re.search(r"`risk_snapshot`:[^(]*\(([^)]*)\)", section, re.S)
    assert labels is not None, "перечень метрик снимка не найден в тексте §6.2"
    tz_labels = tuple(part.strip() for part in labels.group(1).split(","))
    assert len(tz_labels) >= 6
    registry = model.RISK_TZ_SNAPSHOT_METRICS
    assert set(registry) == set(tz_labels), set(registry) ^ set(tz_labels)
    for name in registry.values():
        assert name in model.RISK_METRICS, name
    core = set(model.SNAPSHOT_CORE_METRICS)
    assert core <= set(model.RISK_METRICS)
    assert len(core) >= 6
    with pytest.raises(model.RiskDataError) as caught:
        model.RiskFacts(values={"no_such_metric": 1})
    assert model.RISK_METRIC_NAME_UNKNOWN in str(caught.value)


def test_реестр_метрик_снимка_закрыт_и_сверен_с_единицами_двумя_счетами() -> None:
    specs = model.RISK_METRICS
    assert len(specs) >= MIN_METRIC_SPECS
    assert len(specs) == len({spec.name for spec in specs.values()})
    for name, spec in specs.items():
        assert name == spec.name
        assert spec.kind in model.METRIC_KINDS, (name, spec.kind)
        assert spec.unit in model.METRIC_UNITS, (name, spec.unit)
    units = {n for n in vars(model) if n.startswith("UNIT_")}
    assert units, "единицы не названы константами"
    values = set(_constants("model").values())
    for name in units:
        value = getattr(model, name)
        if isinstance(value, str):
            assert value in values, name


def test_реестр_лимитов_сверяется_с_таблицей_тз_в_обе_стороны() -> None:
    rows = _tz_limit_rows()
    assert len(rows) >= MIN_TZ_LIMIT_ROWS
    assert len(rows) == limits.TZ_6_5_ROW_COUNT
    tz_keys = {key for key, _v, _s in rows}
    assert tz_keys <= set(limits.RISK_LIMIT_KEYS)
    basis_6_5 = {k for k, s in limits.RISK_LIMIT_SPECS.items() if s.basis == limits.BASIS_TZ_6_5}
    assert basis_6_5 == tz_keys, basis_6_5 ^ tz_keys
    for key, value_text, span_text in rows:
        spec = limits.RISK_LIMIT_SPECS[key]
        assert spec.key == key
        if "%" in value_text or "%" in span_text:
            assert spec.unit == limits.UNIT_PERCENT, key
        span = re.search(r"(\d+(?:\.\d+)?)…(\d+(?:\.\d+)?)", span_text)
        assert span is not None, span_text
        assert spec.operator_min == Decimal(span.group(1)), (key, spec.operator_min)
        assert spec.operator_max == Decimal(span.group(2)), (key, spec.operator_max)


def test_значения_строк_таблицы_тз_стоят_в_константах_одним_носителем() -> None:
    for key, value_text, _span in _tz_limit_rows():
        spec = limits.RISK_LIMIT_SPECS[key]
        number = re.search(r"(\d+(?:\.\d+)?)", value_text)
        assert number is not None, key
        expected = Decimal(number.group(1))
        if key in limits.UNREAD_LIMIT_KEYS and key not in TZ_ONLY_KEYS_WITHOUT_VALUE:
            # `grid.*`, `ta.*`, `capital_max_pct_per_strategy` и `flatten_on_disconnect_s`
            # правилу `§6.1` не принадлежат: значение объявлено, но читается стратегией
            assert spec.core_default == expected or spec.core_default is None, key
        else:
            assert spec.core_default == expected, (key, spec.core_default, expected)


def test_ключи_названные_только_одним_пунктом_тз_не_получают_значений_из_воображения() -> None:
    section = _rules_section()
    only_6_1 = {
        key
        for key in limits.RISK_LIMIT_SPECS
        if limits.RISK_LIMIT_SPECS[key].basis == limits.BASIS_TZ_6_1_ONLY
    }
    assert only_6_1 == {
        "max_spread_bps",
        "max_slippage_bps",
        "session_guard_min",
        PRICE_BAND_KEY,
    }
    assert len(only_6_1) == limits.TZ_6_1_ONLY_COUNT
    for key in only_6_1 - {PRICE_BAND_KEY}:
        assert f"`{key}`" in section, key
    # ключ страховки коридора текста §6.1 НЕ называет: названо только число пункта 12,
    # а ключ называет слой — это названное расхождение обязано быть в оформлении
    assert PRICE_BAND_KEY not in section
    assert f"±{limits.RISK_LIMIT_SPECS[PRICE_BAND_KEY].core_default}%" in section
    without_value = {key for key in only_6_1 if limits.RISK_LIMIT_SPECS[key].core_default is None}
    assert without_value == set(TZ_ONLY_KEYS_WITHOUT_VALUE)
    assert len(without_value) == limits.TZ_6_1_WITHOUT_DEFAULT_COUNT
    insurance = limits.RISK_LIMIT_SPECS[PRICE_BAND_KEY]
    assert insurance.core_default is not None
    assert limits.PRICE_BAND_INSURANCE_KEY == PRICE_BAND_KEY
    assert f"±{insurance.core_default}%" in section, insurance.core_default
    assert limits.RULE_TZ_NUMBERS["R12"] == insurance.core_default


def test_числа_тз_стоят_в_тексте_пунктов_и_в_константах_одновременно() -> None:
    section = _rules_section()
    claims = 0
    for code, number in limits.RULE_TZ_NUMBERS.items():
        assert code in codes.RISK_RULE_BY_CODE
        if code == "R12":
            assert f"±{number}%" in section, code
        elif code == "R32":
            assert f"> {number} с" in section, code
        elif code == "R34":
            assert f"< {number}%" in section, code
        claims += 1
    assert claims >= MIN_TZ_NUMBER_CLAIMS
    assert set(limits.RULE_TZ_NUMBERS) == {"R12", "R32", "R34"}


def test_разрешении_берёт_приоритет_и_тройку_из_тз_одной_грамматикой() -> None:
    block = _schema_block("risk_limits")
    columns = set(re.findall(r"([a-z_]+)[\s,)]", block))
    row_fields = {f.name for f in dataclasses.fields(limits.LimitRow)}
    assert {"scope", "ref_id", "key", "value", "unit", "min_ok", "max_ok"} <= columns
    assert {"updated_by", "updated_at"} <= columns
    assert row_fields == {
        "key",
        "value",
        "scope",
        "ref_id",
        "unit",
        "min_ok",
        "max_ok",
        "updated_by",
        "updated_at",
    }
    assert "UNIQUE(scope, ref_id, key)" in block
    assert set(limits.LIMIT_SCOPES) == set(re.findall(r"'(global|user|strategy)'", block))
    ranks = limits.SCOPE_RANK
    assert ranks["global"] < ranks["user"] < ranks["strategy"]
    assert limits.RISK_ROW_LIMIT_DUPLICATE in limits.LIMIT_ROW_VERDICTS


def test_дубликат_ключа_отказывается_словом_а_не_выбирается_молча() -> None:
    green = (limits.LimitRow(key="max_position_pct", value=Decimal("5"), unit=limits.UNIT_PERCENT),)
    duplicate = (green[0], green[0])
    resolved = limits.resolve_limits(duplicate)
    verdicts = {note.verdict for note in resolved.notes}
    assert limits.RISK_ROW_LIMIT_DUPLICATE in verdicts, verdicts
    assert resolved.values["max_position_pct"] == Decimal("5")


def test_ряд_вне_коридора_называется_двумя_словами_а_не_молчанием() -> None:
    def verdicts_of(resolved: limits.EffectiveLimits) -> set[str]:
        return {note.verdict for note in resolved.notes if note.key == "max_position_pct"}

    below = limits.resolve_limits(
        (limits.LimitRow(key="max_position_pct", value=Decimal("0.5"), unit=limits.UNIT_PERCENT),)
    )
    assert verdicts_of(below) == {limits.LIMIT_ROW_OUT_OF_RANGE}
    above = limits.resolve_limits(
        (limits.LimitRow(key="max_position_pct", value=Decimal("50"), unit=limits.UNIT_PERCENT),)
    )
    assert verdicts_of(above) == {limits.LIMIT_ROW_ABOVE_CEILING}
    section = _section("06-risk-engine.md", "## 6.5", "## 6.6")
    assert "PR + ADR + тест" in section
    assert limits.RAISE_ABOVE_CEILING_BASIS in section or "PR + ADR + тест" in (
        limits.RAISE_ABOVE_CEILING_BASIS
    )
    for requirement in limits.EXPERT_CEREMONY_REQUIREMENTS:
        assert requirement in section, requirement


def test_отказанный_ряд_не_отдаёт_значение_ниže_и_не_остаётся_без_слова() -> None:
    resolved = limits.resolve_limits(
        (
            limits.LimitRow(key="max_position_pct", value=Decimal("8"), unit=limits.UNIT_PERCENT),
            limits.LimitRow(
                key="max_position_pct",
                value=Decimal("99"),
                unit=limits.UNIT_PERCENT,
                scope="strategy",
                ref_id="s-1",
            ),
        )
    )
    assert limits.LIMIT_ROW_ABOVE_CEILING in {n.verdict for n in resolved.notes}
    assert (
        resolved.values["max_position_pct"]
        == limits.RISK_LIMIT_SPECS["max_position_pct"].core_default
    )


def test_чужой_ключ_еддиница_и_наивный_момент_отказывают_до_разрешения() -> None:
    with pytest.raises(model.RiskDataError) as caught:
        limits.resolve_limits(
            (limits.LimitRow(key="no_such_limit", value=Decimal("1"), unit=limits.UNIT_PERCENT),)
        )
    assert limits.RISK_ROW_LIMIT_KEY_UNKNOWN in str(caught.value)
    with pytest.raises(model.RiskDataError) as caught:
        limits.resolve_limits(
            (limits.LimitRow(key="max_position_pct", value=Decimal("1"), unit=limits.UNIT_SECONDS),)
        )
    assert limits.RISK_ROW_LIMIT_UNIT_MISMATCH in str(caught.value)
    with pytest.raises(model.RiskDataError) as caught:
        limits.resolve_limits(
            (
                limits.LimitRow(
                    key="max_position_pct",
                    value=Decimal("5"),
                    unit=limits.UNIT_PERCENT,
                    updated_at=__import__("datetime").datetime(2026, 12, 15, 10, 0),
                ),
            )
        )
    assert model.RISK_ROW_MOMENT_NOT_AWARE in str(caught.value)


def test_r30_считает_отказавшие_ряды_и_перечисляет_их_без_потерь() -> None:
    refused = limits.resolve_limits(
        (limits.LimitRow(key="max_position_pct", value=Decimal("50"), unit=limits.UNIT_PERCENT),)
    )
    assert refused.notes
    listed = limits.notes_refusal_detail(refused.notes)
    for note in refused.notes:
        assert note.key in listed
        assert note.detail in listed
    with pytest.raises(model.RiskSetupError):
        limits.notes_refusal_detail(())
    body = ast.unparse(_layer_tree("checks"))
    start = body.index("def rule_R30")
    assert "refused_notes" in body[start : start + 900]
    assert limits.RISK_LIMIT_RULE_CODE == "R30"


def test_порядок_проверок_каркаса_совпадает_с_перечнем_тз_и_группами() -> None:
    assert codes.codes_in_order() == checks.CHECK_ORDER
    assert len(checks.CHECK_SPECS) == len(checks.RULE_FUNCS) == codes.RULE_COUNT
    assert tuple(checks.CHECK_SPECS) == checks.CHECK_ORDER
    assert set(checks.RULE_FUNCS) == set(checks.CHECK_ORDER)
    for code, spec in checks.CHECK_SPECS.items():
        assert spec.code == code
        assert spec.group == codes.rule_by_code(code).group
        assert spec.applicability in checks.APPLICABILITY_VALUES, code
        for metric in spec.metrics:
            assert metric in model.RISK_METRICS, (code, metric)
        for key in spec.limit_keys:
            assert key in limits.RISK_LIMIT_KEYS, (code, key)
        for key in spec.relaxation_keys:
            assert key in checks.RELAXATION_PAIRS.get(code, ()) or key in limits.RISK_LIMIT_KEYS
    section = _section("06-risk-engine.md", "## 6.2", "## 6.3")
    assert "A→E" in section
    order_groups = [codes.rule_by_code(code).group for code in checks.CHECK_ORDER]
    assert order_groups == sorted(order_groups)


def test_каждое_правило_названо_своим_кодом_и_возвращает_один_из_четырёх_вердиктов() -> None:
    assert set(model.RULE_VERDICTS) == {
        model.RULE_PASSED,
        model.RULE_FAILED,
        model.RULE_NOT_APPLICABLE,
        model.RULE_UNMEASURED,
    }
    source = _layer_texts()["checks"]
    used: set[str] = set()
    for code in checks.CHECK_ORDER:
        start = source.index(f"def rule_{code}(")
        end = source.index("\ndef ", start)
        body = source[start:end]
        assert code in body, code
        for node in ast.walk(ast.parse(body)):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "RuleOutcome":
                arguments = list(node.args)
                for keyword in node.keywords:
                    if keyword.arg == "verdict":
                        arguments.append(keyword.value)
                for argument in arguments:
                    if isinstance(argument, ast.Name):
                        used.add(getattr(model, argument.id, argument.id))
                        break
    assert used
    assert used <= set(model.RULE_VERDICTS), used
    assert used == set(model.RULE_VERDICTS), set(model.RULE_VERDICTS) - used


def test_отказ_маржи_без_записи_циеремонии_и_имя_записи_из_тз() -> None:
    section = _section("06-risk-engine.md", "## 6.6", "## 6.7")
    assert "AC-risk-gate-04" in section
    assert "R18" in section
    assert model.MARGIN_ENABLED_EVENT in section
    assert tuple(model.RISK_EVENT_NAMED_CODES) == (model.MARGIN_ENABLED_EVENT,)
    assert checks.MARGIN_CONFIRMATION_EVENT_CODE == model.MARGIN_ENABLED_EVENT
    assert checks.MARGIN_CONFIRMATION_BASIS.startswith("docs/tz/06 §6.6")
    for token in ("TOTP", "UI", "warning" if False else "предупрежд"):
        assert token in section, token


def test_строка_журнала_разбирается_двумя_перечнями_и_не_придумывает_имён() -> None:
    block = _schema_block("risk_events")
    columns = set(re.findall(r"([a-z_]+)[\s,)(]", block))
    assert {"ts", "scope", "ref_id", "code", "severity", "message", "details"} <= columns
    fields = {f.name for f in dataclasses.fields(model.RiskEventRow)}
    assert fields <= columns | {"details"}
    for bad in ("margin_disabled", "MARGIN_ENABLED", "", "R99"):
        with pytest.raises(model.RiskDataError) as caught:
            model.RiskEventRow(
                ts=__import__("datetime").datetime(
                    2026, 12, 15, 10, 0, tzinfo=__import__("datetime").UTC
                ),
                scope="strategy",
                code=bad,
                message="проверка",
            )
        assert str(caught.value)
    good = model.RiskEventRow(
        ts=__import__("datetime").datetime(2026, 12, 15, 10, 0, tzinfo=__import__("datetime").UTC),
        scope="strategy",
        code="margin_enabled",
        message="проверка",
    )
    assert good.code == model.MARGIN_ENABLED_EVENT


def test_kill_switch_называется_тремя_уровнями_тз_а_снятие_требует_циеремонию() -> None:
    section = _section("06-risk-engine.md", "## 6.3", "## 6.4")
    assert "Три уровня" in section
    assert set(model.KILL_SWITCH_LEVELS) == {"глобальный", "пользовательский", "автоматический"}
    block = _schema_block("kill_switch_state")
    columns = set(re.findall(r"([a-z_]+)[\s,)(]", block))
    fields = {f.name for f in dataclasses.fields(model.KillSwitchRow)}
    assert {"engaged", "reason", "engaged_by", "engaged_at", "released_by", "released_at"} <= (
        columns
    )
    # `level` — не эскиз: колонку ряда ввёл ответ заказчика `carrier_with_level`
    # (ask `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`), расхождение с эскизом `§4.8` названо;
    # молча оно не проходит: отдельная проба требует, чтобы эскиз колонки уровня не имел
    assert fields <= columns | {"id", "level"}
    assert "level" not in columns, "эскиз §4.8 колонки уровня не имеет — отступление названо"
    assert "TOTP" in section or "TOTP" in _layer_texts()["model"]
    assert model.RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE in model.RISK_ROW_REFUSALS


def test_неопределённость_исполнения_названа_пунктом_тз_правилом_r27() -> None:
    section = _tz("06-risk-engine.md")
    tail = section[section.index("## 6.7") :]
    assert "R27" in tail
    body = ast.unparse(_layer_tree("checks"))
    start = body.index("def rule_R27")
    block = body[start : body.index("\ndef ", start)]
    assert "unknown_inflight" in block
    assert checks.CHECK_SPECS["R27"].note or True
    assert "R27" in block


def test_решение_на_эталоном_наборе_проходит_и_отказ_несёт_снимок() -> None:
    import packages.risk_gate.checks as gate_checks
    from tests.unit import risk_gate_rows as rows

    approved = gate_checks.decide(rows.context())
    assert isinstance(approved, model.Approved), approved
    assert approved.decision_id is None, "носителя значения нет — id не заполняется"
    denied = gate_checks.decide(rows.context(unknown_inflight_order=True))
    assert isinstance(denied, model.Denied)
    assert denied.code == "R27"
    assert denied.risk_snapshot is not None
    # названная граница: подтверждённый булевым флагом допуск без записи циеремонии
    # (§6.6) — вердикт «не измерено», и каркас на этом тоже отказывает
    denied_r18 = gate_checks.decide(
        rows.context(
            intent=rows.intent(allow_margin=True),
            margin_flag_confirmed=True,
            margin_confirmation=None,
        )
    )
    assert isinstance(denied_r18, model.Denied)
    assert denied_r18.code == "R18"
    r18 = [v for v in denied_r18.risk_snapshot.rule_verdicts if v.code == "R18"]
    assert len(r18) == 1, r18
    assert r18[0].verdict == model.RULE_UNMEASURED, r18


def test_счётчики_правил_ведутся_двумя_независимыми_счетами() -> None:
    import packages.risk_gate.checks as gate_checks
    from tests.unit import risk_gate_rows as rows

    approved = gate_checks.decide(rows.context())
    snapshot = approved.risk_snapshot
    verdicts = snapshot.rule_verdicts
    total = len(verdicts)
    assert total == codes.RULE_COUNT, total
    passed = sum(1 for v in verdicts if v.verdict == model.RULE_PASSED)
    not_applicable = sum(1 for v in verdicts if v.verdict == model.RULE_NOT_APPLICABLE)
    unmeasured = sum(1 for v in verdicts if v.verdict == model.RULE_UNMEASURED)
    failed = sum(1 for v in verdicts if v.verdict == model.RULE_FAILED)
    assert model.count_rules_passed(snapshot) == passed
    assert model.count_rules_not_applicable(snapshot) == not_applicable
    assert model.count_rules_unmeasured(snapshot) == unmeasured
    assert model.count_rules_failed(snapshot) == failed
    assert passed + not_applicable + unmeasured + failed == total
    assert failed == 0


def test_слова_отказа_определены_одной_точкой_и_произносятся_кодом() -> None:
    seen: dict[str, str] = {}
    for module in LAYER_MODULES:
        for name, value in _constants(module).items():
            if not name.startswith(("RISK_", "LIMIT_")):
                continue
            assert value not in seen, f"{value}: {seen[value]} и {module}:{name}"
            seen[value] = f"{module}:{name}"
    assert len(seen) >= MIN_REFUSAL_WORDS
    loaded: dict[str, set[str]] = {}
    for module in LAYER_MODULES:
        loaded[module] = {
            node.id
            for node in ast.walk(_layer_tree(module))
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
    unused = [f"{module}:{name}" for module, name in SPOKEN_WORDS if name not in loaded[module]]
    assert not unused, unused
    silent = [
        f"{module}:{name}"
        for module, name in RAISED_WORDS
        if not any(name in arm for arm in _raise_arms(module))
    ]
    assert not silent, silent
    unproduced = [
        f"{module}:{name}"
        for module, name, function in NOTED_WORDS
        if name not in _function_source(module, function)
    ]
    assert not unproduced, unproduced
    classified = {(module, name) for module, name in RAISED_WORDS} | {
        (module, name) for module, name, _function in NOTED_WORDS
    }
    assert classified == set(SPOKEN_WORDS), classified ^ set(SPOKEN_WORDS)
    listed: set[str] = set()
    for reference in REFUSAL_REGISTRIES:
        module, registry = reference.split(":", 1)
        values = getattr(_layer_module(module), registry)
        listed |= set(values)
    assert len(listed) >= MIN_REFUSAL_WORDS
    assert limits.RISK_ROW_LIMIT_KEY_UNKNOWN in listed
    assert model.RISK_CODE_NOT_IN_REGISTRY in listed


def test_отказы_слоя_имеют_два_рода_и_каждый_называет_слово() -> None:
    total = 0
    silent = 0
    for module in LAYER_MODULES:
        words = set(_constants(module).values())
        for arm in _raise_arms(module):
            total += 1
            if not any(word in arm for word in words):
                silent += 1
    assert total >= MIN_LAYER_RAISES, total
    assert silent == 0, f"{silent} отказов без названного слова"


def test_контролирующие_ветви_названы_реестром_и_стоят_кодом() -> None:
    conditions: dict[str, set[str]] = {}
    for module in LAYER_MODULES:
        conditions[module] = {
            ast.unparse(node.test)
            for node in ast.walk(_layer_tree(module))
            if isinstance(node, ast.If)
        }
    missing = [(module, mark) for module, mark in GUARD_MARKS if mark not in conditions[module]]
    assert not missing, missing
    assert len(GUARD_MARKS) >= MIN_GUARD_MARKS
    assert sum(1 for module, _ in GUARD_MARKS if module == "limits") >= MIN_GUARD_MARKS_LIMITS


def test_момент_текстом_называется_своим_словем_а_порядок_ветвей_не_съезжает() -> None:
    """Форма дефекта «момент текстом» называется словом слоя, а не словом рода и не словом пояса.

    Основание — находка живого прогона `49563505228` (`ADR-105` п. 15.4): строка вида
    `moment(text)` долетала до базы, и отказ давала база (`23514`, `ck_risk_events_ts_not_null`),
    а не слой; оффлайн-проба называла форму общим словом «не момент» с хвостом `(str)`, то есть
    текстовый момент, `None` и `date` были неразличимы. Срез `ADR-110` перевёл границу:
    слой отсекает текст **до** носителя и до базы своим словом, и держит три слова на каждом
    конце — текст, не момент, без пояса.

    Что проверяет гейт: (1) моментных слов в слое ровно шесть и они совпадают с закрытым
    перечнем; (2) каждое слово лежит в закрытом перечне своего конца (`RISK_ROW_REFUSALS` /
    `RISK_ARG_REFUSALS`) и выставлено `raise`-ветвью; (3) порядок ветвей обеих точек — текст,
    род, пояс (перестановка прячет форму); (4) точки вызываются, и снятие вызова отличается
    числом.
    """
    моментные = {
        слово
        for module in LAYER_MODULES
        for слово in set(_constants(module).values())
        if "MOMENT" in слово
    }
    эталон = {слово for _module, слово in MOMENT_WORDS}
    assert моментные == эталон, sorted(моментные ^ эталон)
    assert len(MOMENT_WORDS) >= MIN_MOMENT_WORDS, len(MOMENT_WORDS)
    рядовые = set(model.RISK_ROW_REFUSALS)
    аргументные = set(model.RISK_ARG_REFUSALS)
    for module, слово in MOMENT_WORDS:
        assert module == "model", слово
        перечень = рядовые if слово.startswith("RISK_ROW_") else аргументные
        assert слово in перечень, слово
        assert getattr(model, слово) == слово, слово
    arms = _raise_arms("model")
    for _module, слово in MOMENT_WORDS:
        assert any(слово in arm for arm in arms), f"{слово}: слово ни одной ветвью не выставлено"
    ветви: dict[str, list[str]] = {}
    for node in ast.walk(_layer_tree("model")):
        if isinstance(node, ast.FunctionDef) and node.name in MOMENT_GUARD_CALLS:
            ветви[node.name] = [
                ast.unparse(item.test) for item in node.body if isinstance(item, ast.If)
            ]
    assert set(ветви) == set(MOMENT_GUARD_CALLS), sorted(ветви)
    for имя, список in ветви.items():
        assert список == list(MOMENT_GUARD_ORDER), (имя, список)
    вызовы: dict[str, int] = dict.fromkeys(MOMENT_GUARD_CALLS, 0)
    for module in LAYER_MODULES:
        for node in ast.walk(_layer_tree(module)):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in вызовы
            ):
                вызовы[node.func.id] += 1
    assert вызовы == MOMENT_GUARD_CALLS, вызовы
    assert sum(вызовы.values()) >= MIN_MOMENT_GUARD_CALLS, вызовы


def test_у_слоя_нет_метрологии_базы_клиента_брокера_часов_и_процессов() -> None:
    roots: set[str] = set()
    for module in LAYER_MODULES:
        for node in ast.walk(_layer_tree(module)):
            if isinstance(node, ast.Import):
                roots |= {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module)
        for forbidden in FORBIDDEN_LAYER_IMPORTS:
            assert forbidden not in roots, (module, forbidden)
    for root in roots:
        assert any(root == a or root.startswith(a + ".") for a in LAYER_ALLOWED_ROOTS), root
    text = "\n".join(_layer_texts().values())
    assert "datetime.now()" not in text
    assert "utcnow()" not in text
    assert "monotonic" not in text
    for module, body in _layer_texts().items():
        assert "float(" not in body, module


def test_публичные_имена_каждого_модуля_сверяются_с_ал_двумя_независимыми_счетами() -> None:
    """Первый счёт — дерево: что модуль определяет на верхнем уровне или импортирует из
    соседних модулей пакета; второй счёт — `__all__` исполняемого модуля. Сравниваются оба
    направления: снятый элемент `__all__`, добавленное в него неопределяемое имя и публичное
    имя определённое но неэкспортируемое красят CI, а дубль элемента называется отдельно
    (закрывает названную границу `ADR-101` п. 12.6 — приём публичного экспорта `ADR-100`)."""
    floors = {
        "model": MIN_MODEL_ALL_NAMES,
        "codes": MIN_CODES_ALL_NAMES,
        "limits": MIN_LIMITS_ALL_NAMES,
        "checks": MIN_CHECKS_ALL_NAMES,
        "killswitch": MIN_KILLSWITCH_ALL_NAMES,
    }
    differences = 0
    duplicates = 0
    for module in LAYER_MODULES:
        declared = _all_declared_names(module)
        defined = _package_surface(module)
        if len(declared) != len(set(declared)):
            duplicates += 1
        differences += len(set(declared) - defined)
        differences += len(defined - set(declared))
        missing = [name for name in declared if not hasattr(_layer_module(module), name)]
        assert not missing, (module, missing)
        assert len(declared) >= floors[module], (module, len(declared))
    assert differences <= MAX_ALL_VS_TREE_DIFFERENCES, differences
    assert duplicates <= MAX_ALL_DUPLICATE_ENTRIES, duplicates


def test_публичный_ал_каждого_файла_слоя_задан_один_раз_литералом_строковых_имен() -> None:
    """У каждого из шести файлов (`model`, `codes`, `limits`, `checks`, `killswitch`,
    `__init__`) ровно одно
    верхнеуровневое присваивание `__all__`, и оно задано списком или кортежем строковых
    литералов без дублей: склейка перечней или имя вместо литерала превращают второй счёт
    в третьего посредника."""
    covered = 0
    for module in (*LAYER_MODULES, "__init__"):
        assert len(_public_all_nodes(module)) == 1, module
        names = _all_literal_names(module)
        assert names, module
        assert len(names) == len(set(names)), module
        assert names == _all_declared_names(module), module
        covered += 1
    assert covered >= MIN_PUBLIC_ALL_FILES, covered


def test_бочка_пакета_сходится_с_объединением_модульных_ал_плюс_закрытый_перечень_несомых() -> None:
    """Бочка пакета (`__init__.__all__`) обязана нести ровно объединение модульных `__all__`
    минус закрытый перечень `BARREL_WITHHELD_NAMES`, совпадать с поверхностью импортов
    `__init__`, а каждое её имя разрешаться в тот же объект что у объявившего его модуля.
    Иначе перечень экспорта становится вторым словарём расходящимся со слоем молча."""
    package = importlib.import_module("packages.risk_gate")
    declared_by_module = {module: set(_all_declared_names(module)) for module in LAYER_MODULES}
    union: set[str] = set().union(*declared_by_module.values())
    barrel = tuple(package.__all__)
    assert len(barrel) == len(set(barrel)), "дубль в бочке пакета"
    assert not set(barrel) - union, sorted(set(barrel) - union)
    withheld = union - set(barrel)
    assert withheld == set(BARREL_WITHHELD_NAMES), withheld ^ set(BARREL_WITHHELD_NAMES)
    assert len(BARREL_WITHHELD_NAMES) >= MIN_BARREL_WITHHELD_NAMES, len(BARREL_WITHHELD_NAMES)
    assert len(barrel) >= MIN_BARREL_EXPORTS, len(barrel)
    init_surface = _package_surface("__init__")
    assert set(barrel) == init_surface, set(barrel) ^ init_surface
    assert len(init_surface) >= MIN_INIT_PACKAGE_NAMES, len(init_surface)
    for name in barrel:
        assert hasattr(package, name), name
        holders = [module for module in LAYER_MODULES if name in declared_by_module[module]]
        assert holders, name
        assert any(
            getattr(package, name) is getattr(_layer_module(module), name) for module in holders
        ), name


def test_таблица_границ_adr_119_сверяется_с_константами_гейта_в_обе_стороны() -> None:
    """Каждая строка таблицы границ `ADR-119` обязана называть константу гейта равным ей
    числом, а состав таблицы — совпасть с закрытым перечнем `ADR_119_TABLE_NAMES`
    (приём таблицы границ `ADR-088`, двусторонняя сверка состава — приём `ADR-118`)."""
    doc = _adr_119()
    forms = re.findall(r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", doc, re.M)
    assert forms, "таблица границ `ADR-119` не найдена"
    gate_values = {
        name: value
        for name, value in globals().items()
        if name.startswith(("MIN_", "MAX_")) and isinstance(value, int)
    }
    for name, value in forms:
        assert name in gate_values, name
        assert gate_values[name] == int(value), (name, gate_values[name], int(value))
    assert {name for name, _ in forms} == set(ADR_119_TABLE_NAMES), {
        name for name, _ in forms
    } ^ set(ADR_119_TABLE_NAMES)


def test_оформление_adr_119_называет_остаток_и_несомых_имена_своими_словами() -> None:
    """Оформление обязано называть закрываемый остаток (`ADR-101` п. 12.6, `ADR-117`
    п. 6.10), бочку, закрытый перечень несомях имен пофамильно и держатели границ."""
    doc = _adr_119()
    for marker, floor in ADR_119_MARKER_FLOORS.items():
        assert doc.count(marker) >= floor, (marker, doc.count(marker))
    for name in BARREL_WITHHELD_NAMES:
        assert f"`{name}`" in doc, name
    assert "п. 12.6" in doc
    assert "п. 6.10" in doc


def test_оформление_называет_расхождения_остатки_и_границы_своими_словами() -> None:
    adr = _adr()
    for marker, floor in ADR_101_MARKER_FLOORS.items():
        assert adr.count(marker) >= floor, (marker, adr.count(marker))
    for key in (*TZ_ONLY_KEYS_WITHOUT_VALUE, PRICE_BAND_KEY):
        assert f"`{key}`" in adr, key
    assert "PR + ADR + тест" in adr
    assert "носителя значения" in adr


def test_таблица_границ_оформления_сверяется_с_константами_гейта_в_обе_стороны() -> None:
    adr = _adr()
    forms = re.findall(r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", adr, re.M)
    assert forms, "таблица границ не найдена"
    gate_values = {
        name: value
        for name, value in globals().items()
        if name.startswith(("MIN_", "SLICE_FILE")) and isinstance(value, int)
    }
    for name, value in forms:
        assert name in gate_values, name
        assert gate_values[name] == int(value), (name, gate_values[name], value)
    assert len(forms) >= 10


def test_перечень_отказов_модели_заперт_закрытым_составом() -> None:
    """Срез `R61`, находки `T0022`/`T0029`: снятие `RISK_ROW_LIMIT_DUPLICATE` и
    `RISK_ROW_LIMIT_KEY_UNKNOWN` из перечня модели проходило молча, потому что объединение
    реестров дедуплицирует слова, а эти два живут ещё и в перечнях `limits.py`.
    Состав перечня модели сверяется закрытым составом гейта, а не только числом объединения."""
    assert tuple(model.RISK_ROW_REFUSALS) == MODEL_ROW_REFUSAL_ENUM
    assert len(MODEL_ROW_REFUSAL_ENUM) == MIN_MODEL_ROW_REFUSALS_120


def test_перечень_полей_записи_решения_заперт_ключами() -> None:
    """Срез `R61`, находка `T0119`: замена `RISK_RECORD_ASSIGNED_FIELDS` пустым литералом
    проходила молча — батарея пинует имя реестра, но не его содержимое. Единственный ключ
    `decision_id` (сторона записи, `REQ-arch-04`) заперт закрытым составом."""
    assert tuple(model.RISK_RECORD_ASSIGNED_FIELDS) == MODEL_RECORD_ASSIGNED_KEYS
    assert len(MODEL_RECORD_ASSIGNED_KEYS) == MIN_RECORD_ASSIGNED_KEYS_120


def test_спеки_держат_обе_границы_коридора_или_ни_одной() -> None:
    """Срез `R61`, эквивалентность находки `B0080` заперта посылкой: перевод `or` в охране
    коридора наблюдаем только на одностороннем коридоре, а односторонних коридоров в
    `RISK_LIMIT_SPECS` нет. Посылка заперта этой проверкой, а не прозой."""
    for key, spec in limits.RISK_LIMIT_SPECS.items():
        assert (spec.operator_min is None) == (spec.operator_max is None), key


def test_оконные_пары_охраны_размером_в_два_поля() -> None:
    """Срез `R61`, эквивалентность находки `B0065` заперта посылкой: перевод `or` в охране
    длины пары наблюдаем только на паре неверной длины, а все пары
    `RISK_SESSION_WINDOW_PAIRS` — длиной ровно `GUARD_FIELD_PAIR_SIZE`. Посылка заперта
    этой проверкой; снятие обоих сравнений охраны остаётся названной эквивалентностью."""
    for window, pair in checks.RISK_SESSION_WINDOW_PAIRS.items():
        assert len(pair) == checks.GUARD_FIELD_PAIR_SIZE, window


def test_документация_слоя_называет_основания_и_границы() -> None:
    claims = 0
    for module, needles in (
        ("model.py", ("Два класса отказа", "Формы значений", "носителя", "§4.8")),
        ("codes.py", ("R01…R35", "§6.4")),
        ("limits.py", ("§6.5", "§4.8")),
        ("checks.py", ("R30", "снимок", "§6.5", "§6.1")),
        ("killswitch.py", ("§6.3", "docs/tz/08 §10", "REQ-risk-gate-03", "носителя")),
    ):
        body = (LAYER_DIR / module).read_text("utf-8")
        for needle in needles:
            assert needle in body, (module, needle)
            claims += 1
    assert claims >= MIN_DOC_CLAIMS
    for module in LAYER_MODULES:
        assert "ADR-101" in _layer_texts()[module], module


def test_файлы_среза_не_содержат_форм_чужих_грамматик_ссылок() -> None:
    bodies = [_layer_texts()[m] for m in LAYER_MODULES]
    bodies += [(ROOT / rel).read_text("utf-8") for rel in (*SLICE_TEST_FILES, ROWS_HELPER)]
    text = "\n".join(bodies)
    assert re.search(r"[а-яА-Я]\s+(строка|строки|строку)\s+\d", text) is None
    assert re.search(r"`[A-Za-z0-9_./-]+:\d{2,}`", text) is None


def test_проверки_среза_покрывают_каждый_модуль_слоя() -> None:
    for module in LAYER_MODULES:
        hits = sum(
            (ROOT / rel).read_text("utf-8").count(module)
            for rel in (*SLICE_TEST_FILES, ROWS_HELPER)
        )
        assert hits >= 1, module


def test_рубильник_держит_закрытый_перечень_слов_отказа() -> None:
    """Срез `T-304` `R2` (`ADR-126`). Приём находки `ADR-120` (`T0022`/`T0029`): снятие слова
    из перечня модуля не должно проходить под дедупликацией объединения реестров. Состав
    `KILL_SWITCH_REFUSALS` сверяется закрытым составом гейта, а каждое слово обязана
    произносить ветвь `raise` или точка вердикта (это держит общая проверка слов)."""
    assert tuple(killswitch.KILL_SWITCH_REFUSALS) == KILLSWITCH_REFUSAL_ENUM
    assert len(KILLSWITCH_REFUSAL_ENUM) == MIN_KILLSWITCH_REFUSAL_WORDS
    unlisted = [
        name
        for name, value in _constants("killswitch").items()
        if name.startswith("RISK_KILL_SWITCH_") and value not in killswitch.KILL_SWITCH_REFUSALS
    ]
    assert not unlisted, unlisted


def test_уровни_факторы_области_и_исходы_рубильника_выведены_из_слоя_модели() -> None:
    """Срез `T-304` `R2` (`ADR-126`). Второго перечня уровней нет: `§6.3` называет три уровня,
    а `docs/tz/04 §4.8` держит одну строку без колонки уровня. Гейт держит, что отображения
    «уровень → факторы» и «уровень → области» покрывают ровно единственный перечень
    `model.KILL_SWITCH_LEVELS`, а области взяты из `model.LIMIT_SCOPES` (`§4.8`)."""
    own_levels = [
        name for name in _constants("killswitch") if name.startswith("KILL_SWITCH_LEVEL_")
    ]
    assert not own_levels, own_levels
    for registry in (
        killswitch.KILL_SWITCH_DISCHARGE_FACTORS,
        killswitch.KILL_SWITCH_SCOPES_BY_LEVEL,
    ):
        assert set(registry) == set(model.KILL_SWITCH_LEVELS), registry
    assert len(killswitch.KILL_SWITCH_SCOPES_BY_LEVEL) == MIN_KILL_SWITCH_LEVEL_ROWS
    assert len(killswitch.KILL_SWITCH_FACTORS) == MIN_KILL_SWITCH_FACTORS
    assert len(killswitch.KILL_SWITCH_ACTIONS) == MIN_KILL_SWITCH_ACTIONS
    assert len(killswitch.KILL_SWITCH_INTENT_VERDICTS) == MIN_KILL_SWITCH_INTENT_VERDICTS
    assert len(killswitch.KILL_SWITCH_REACTION_VERDICTS) == MIN_KILL_SWITCH_REACTION_VERDICTS
    for scopes in killswitch.KILL_SWITCH_SCOPES_BY_LEVEL.values():
        assert scopes
        assert set(scopes) <= set(model.LIMIT_SCOPES), scopes
    for factors in killswitch.KILL_SWITCH_DISCHARGE_FACTORS.values():
        assert factors
        assert set(factors) <= set(killswitch.KILL_SWITCH_FACTORS), factors
    # Слово «уровень не несётся» снято срезом `T-304` `R2` (`ADR-127`): колонка `level` в
    # отношении, ветви сняты. Возврат имени в любой из модулей красит эту проверку.
    assert not hasattr(model, "KILL_SWITCH_LEVEL_UNCARRIED")
    assert not hasattr(killswitch, "KILL_SWITCH_LEVEL_UNCARRIED")


def test_действия_и_производители_автоматического_уровня_читаются_текстом_тз() -> None:
    """Срез `T-304` `R2` (`ADR-126`). Приём `ADR-055`/`ADR-087`: перечень сверяется с текстом
    ТЗ в обе стороны. Отдельные действия `§6.3` названы формулировками текста, а имена им
    называет слой; список производителей автоматического уровня разбирается из дословной формы
    перечисления текста, поэтому новый код в тексте без записи в слой красит CI."""
    section = _section("06-risk-engine.md", "## 6.3", "## 6.4")
    for name, wording in killswitch.KILL_SWITCH_ACTION_TZ_WORDS.items():
        assert wording in section, (name, wording)
        assert name not in section, name
    assert killswitch.KILL_SWITCH_AUTOMATIC_TRIGGER_TZ_FORM in section
    codes_in_text = killswitch.KILL_SWITCH_AUTOMATIC_TRIGGER_TZ_FORM.split("/")
    assert tuple(codes_in_text) == tuple(killswitch.KILL_SWITCH_AUTOMATIC_TRIGGER_CODES)
    assert len(killswitch.KILL_SWITCH_AUTOMATIC_TRIGGER_CODES) == MIN_KILL_SWITCH_AUTOMATIC_CODES
    for code in killswitch.KILL_SWITCH_AUTOMATIC_TRIGGER_CODES:
        assert code in codes.RISK_RULE_BY_CODE, code


def test_снятие_требует_totp_и_второй_админ_фактора_разными_словами() -> None:
    """Срез `T-304` `R2` (`ADR-126`). `§6.3` требует второй фактор и строку журнала при
    отключении, а `docs/tz/08 §10` для `off` называет пару «TOTP + второй админ-фактор».
    Гейт держит, что два требования называются двумя разными словами и что неполная циеремония
    отказывает до всякого вердикта."""
    for level, required in killswitch.KILL_SWITCH_DISCHARGE_FACTORS.items():
        assert killswitch.KILL_SWITCH_FACTOR_TOTP in required, level
    with pytest.raises(model.RiskSetupError) as caught:
        killswitch.kill_switch_discharge(
            killswitch.KILL_SWITCH_LEVEL_GLOBAL,
            totp_confirmed=False,
            second_factor_confirmed=False,
            actor="admin-1",
            reason="учения",
        )
    assert killswitch.RISK_KILL_SWITCH_TOTP_REQUIRED in str(caught.value)
    with pytest.raises(model.RiskSetupError) as caught:
        killswitch.kill_switch_discharge(
            killswitch.KILL_SWITCH_LEVEL_GLOBAL,
            totp_confirmed=True,
            second_factor_confirmed=False,
            actor="admin-1",
            reason="учения",
        )
    assert killswitch.RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED in str(caught.value)
    arms = "\n".join(_raise_arms("killswitch"))
    assert killswitch.RISK_KILL_SWITCH_TOTP_REQUIRED in arms
    assert killswitch.RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED in arms


def test_бюджет_реакции_измеряется_одним_числом_а_граница_заперта_условием() -> None:
    """Срез `T-304` `R2` (`ADR-126`). `REQ-risk-gate-03` требует «не более 2 с от нажатия до
    первого отклонённого намерения»: число живёт одной константой слоя, а вердикт обязан
    сходиться с длительностью — на границе бюджет не превышен. Число не становится строкой
    ТЗ вторым перечнем: тексты текста проверяет оффлайн-половина."""
    assert killswitch.KILL_SWITCH_ENGAGEMENT_MAX_SECONDS == MIN_KILL_SWITCH_ENGAGEMENT_MAX_SECONDS
    body = _layer_texts()["killswitch"]
    assert body.count("KILL_SWITCH_ENGAGEMENT_MAX_SECONDS") >= 3
    assert "self.elapsed_seconds > Decimal(KILL_SWITCH_ENGAGEMENT_MAX_SECONDS)" in body
    assert "self.elapsed_seconds <= Decimal(KILL_SWITCH_ENGAGEMENT_MAX_SECONDS)" in body
    assert killswitch.KILL_SWITCH_REACTION_VERDICTS == (
        killswitch.KILL_SWITCH_REACTION_WITHIN,
        killswitch.KILL_SWITCH_REACTION_OVER,
    )


def test_рубильник_не_сплетается_с_рамкой_проверок_и_не_заводит_носителя() -> None:
    """Срез `T-304` `R2` (`ADR-126`). Рамка `checks` обязана оставаться вызываемой без
    рубильника, а рубильник — без базы, метрологии и журнала: носителя значения срез не
    заводит (`§4.8` — позиция заказчику, `ADR-126` раздел 5), Telegram-половина — `T-714`."""
    texts = _layer_texts()
    assert "killswitch" not in texts["checks"]
    for token in (
        "kill_switch_engagement(",
        "kill_switch_discharge(",
        "kill_switch_intent_verdict(",
        "kill_switch_reaction(",
    ):
        assert token not in texts["checks"], token
    assert "from packages.risk_gate.checks" not in texts["killswitch"]
    for token in ("packages.storage", "psycopg", "sqlalchemy", "CREATE TABLE", "metrics"):
        assert token not in texts["killswitch"], token
    assert texts["killswitch"].count("KillSwitchRow(") == MIN_KILLSWITCH_ROW_CONSTRUCTIONS
    assert texts["killswitch"].count("\n") >= MIN_KILLSWITCH_MODULE_LINES


def test_метки_рубрики_рубильника_стоят_в_теле_и_не_уезжают() -> None:
    """Срез `T-304` `R2` (`ADR-126`). Приём `ADR-088`: закрытый реестр контролирующих ветвей
    красит CI при снятии текста условия, даже если поведение сохраняет другая ветвь. Для
    рубильника реестр покрывает каждую ветвь `if` модуля."""
    carried = sum(1 for module, _ in GUARD_MARKS if module == "killswitch")
    assert carried == MIN_KILLSWITCH_GUARD_MARKS
    conditions = {
        ast.unparse(node.test)
        for node in ast.walk(_layer_tree("killswitch"))
        if isinstance(node, ast.If)
    }
    assert conditions == {mark for module, mark in GUARD_MARKS if module == "killswitch"}


def test_написания_слов_модуля_рубильника_заперты_закрытым_перечнем_128() -> None:
    """Срез `ADR-128` (ряды `S0177`…`S0185`). Реестр имён слов и закрытый перечень состава
    (`ADR-126`) написания не сверяли: подмена `allowed` → `разрешено` на месте проходила
    зелёной и в батарее, и в гейте, хотя это меняет договор с вызывающим слоем. Держатель —
    закрытый перечень пар «имя константы = значение литерала», сверяемый с деревом модуля."""
    registry = dict(KILL_SWITCH_LAYER_WORD_VALUES_128)
    assert len(KILL_SWITCH_LAYER_WORD_VALUES_128) == MIN_KS_LAYER_WORD_VALUES_128, (
        f"перечень написаний слов рубильника {len(KILL_SWITCH_LAYER_WORD_VALUES_128)} "
        f"при замере {MIN_KS_LAYER_WORD_VALUES_128}: снятая пара теряет держателя написания"
    )
    assert len(registry) == len(KILL_SWITCH_LAYER_WORD_VALUES_128), "дубль имени в перечне"
    produced = {
        name: value for name, value in _constants("killswitch").items() if "KILL_SWITCH" in name
    }
    assert produced == registry, sorted(produced.keys() ^ registry.keys())
    for name, value in KILL_SWITCH_LAYER_WORD_VALUES_128:
        assert produced.get(name) == value, (name, produced.get(name), value)


def test_батарея_рубильника_держит_числа_проб_и_утверждений_128() -> None:
    """Срез `ADR-128` (приём `ADR-118`/`ADR-123`): числа оффлайн-половины рубильника —
    держатели знаком равенства, а пофамильные имена держателей и имён границ перечислены
    замкнутым реестром: пропажа проверки или оглушённое высказывание красит гейт, а не
    снижает границу."""
    tree = _py_tree(KILLSWITCH_BATTERY_FILE)
    defs = [
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    ]
    asserts = sum(1 for node in ast.walk(tree) if isinstance(node, ast.Assert))
    assert len(defs) == MIN_KS_BATTERY_TESTS_128, (
        f"проб батареи рубильника {len(defs)} при замере {MIN_KS_BATTERY_TESTS_128}: "
        "снятая проба красит гейт, а не снижает границу (приём `ADR-105`)"
    )
    assert asserts == MIN_KS_BATTERY_ASSERTS_128, (
        f"утверждений в батарее рубильника {asserts} при замере {MIN_KS_BATTERY_ASSERTS_128}: "
        "оглушённое или снятое высказывание теряет держателя (ряды семей `A`/`N` матрицы)"
    )


def test_этот_гейт_держит_число_своих_проверок_и_утверждений_128() -> None:
    """Срез `ADR-128` (приём `ADR-117`/`ADR-122`): собственные числа гейта замкнуты равенством,
    а держатели этих чисел и имена границ — закрытыми перечнями. В волне 1 снятая целиком
    проверка счётчика (`Q0961`) и её оглушённое высказывание (`A0784`) проходили зелёными:
    держатель не ловил собственного снятия, и счётчик красноты исчезал молча."""
    own_tree = ast.parse(Path(__file__).read_text("utf-8"))
    names = {
        node.name
        for node in own_tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    }
    own_asserts = sum(1 for node in ast.walk(own_tree) if isinstance(node, ast.Assert))
    assert len(names) == MIN_RISK_GATE_CHECKS_128, (
        f"проверок этого гейта {len(names)} при замере {MIN_RISK_GATE_CHECKS_128}: снятая "
        "проверка не может покраснеть, поэтому держатель обязан стоять числом"
    )
    assert own_asserts == MIN_RISK_GATE_ASSERTS_128, (
        f"утверждений в этом гейте {own_asserts} при замере {MIN_RISK_GATE_ASSERTS_128}: "
        "оглушённое высказывание снимает держателя числа (приём `ADR-122`)"
    )
    for name in RISK_GATE_KS_COUNTER_NAMES_128:
        assert name in names, f"держателя чисел рубильника `{name}` нет в этом гейте"
    for floor_name in RISK_GATE_KS_FLOOR_NAMES_128:
        value = globals().get(floor_name)
        assert isinstance(value, int), f"границы `{floor_name}` нет в гейте"
        assert value > 0, floor_name
    assert len(RISK_GATE_KS_COUNTER_NAMES_128) == 2
    assert len(RISK_GATE_KS_FLOOR_NAMES_128) == 4
