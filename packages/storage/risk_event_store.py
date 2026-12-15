"""Носитель строк журнала решений риск-гейта: append-only строка, снимок — замкнутый конверт в `details`.

Задача `T-303`, срез `R3`. Основание —
`docs/adr/ADR-105-risk-gate-limit-rows-and-event-journal-carrier-gate.md`:
`TZ` §4.8 — `risk_events (id uuid pk, ts, scope, code, message, severity, ref_id, details
jsonb)`; `§6.4` — «код `RNN` — публичный протокол, перенумерации нет»; `§6.6` — запись
циеремонии называется именованным событием `margin_enabled`, а не кодом; `ADR-101` — строка
журнала разбирается **двумя** перечнями: грамматика `§6.4` и закрытый перечень именованных
событий `§6.6`.

Отношение **append-only**: `APPEND_ONLY_TABLES`, владелец и права `roles.sql` п. 2.1/4.3 —
тот же режим, что у `audit_log`, `web_audit_outbox` и ленты стратегии (`ADR-025` п. 6,
`ADR-095` п. 5). Публикация одна и однократная: `id` выдаёт приложение (`uuid7`, `§2.7`),
второй записи про то же решение база не плодит — повторный вызов создаёт **новую** строку
журнала, и это честный смысл журнала: каждое обращение к гейту оставляет след.

Форма содержимого `details` замкнута этим слоем, а не «jsonb как попало»:

- конверт строки — `risk-event/1` (константа `EVENT_ENVELOPE`); вложенный снимок —
  `risk-snapshot/1` (`SNAPSHOT_ENVELOPE`). Второй формы нет намеренно: `intents.risk_snapshot`
  (`§4.6`) уже хранит снимок в `jsonb`, и читатель страницы `§9.3` п. 7 обязан разбирать
  один и тот же конверт в обеих колонках (`ADR-105` п. 6);
- род записи называется закрытым перечнем `EVENT_RECORD_KINDS` — `denial` (отказ правила,
  снимок обязателен), `named` (именованное событие `§6.6`, снимка нет — поля в `fields`),
  `relaxation` (снятие разрешения понижением строгости, документ `relaxation` обязателен);
- кросс-охрана «код ↔ род» переснимает правила `ADR-101`: именованное событие обязано быть
  из `RISK_EVENT_NAMED_CODES` и обязано быть родом `named`; код формы `RNN` — родом
  `denial`/`relaxation`; код рода `relaxation` обязан входить в закрытый перечень
  `RELAXABLE_RULE_CODES` слоя (`§6.4`: понижают строгость только `R12`, `R13`, `R24`) —
  иначе строка называет снятие разрешения там, где слоям понижать нечего
  (`RISK_EVENT_RECORD_CODE_MISMATCH`); выдуманное имя и код вне перечня отказывают до
  записи словом, а не оседают в базе;
- значения снимка кодируются **по роду метрики** из `RISK_METRICS`: `flag` — `bool`,
  `count` — целое, `amount`/`signed`/`level` — строка `Decimal` (JSON-число отвергается:
  `float` в риск-слою запрещён `ADR-101`), `moment` — ISO-строка с поясом, `text`/`list` —
  строки; отсутствие значения — пара `unit=RISK_METRIC_UNMEASURED`/`RISK_METRIC_NOT_REACHED`
  с причиной, а не `null`-значение с единицей.

Дисциплина счёта публикации: `rowcount` оператора, `RETURNING id` и перечитывание строки по
`id` с `populate_existing` — три независимых наблюдения; расхождение называется словами
`RISK_EVENT_PUBLISH_COUNT_DIVERGED`, `RISK_EVENT_ID_NOT_RETURNED`,
`RISK_EVENT_ROW_VANISHED`, `RISK_EVENT_REREAD_MISMATCH`. Признаком `named_event_present`
служит пара «`count(*)` + `EXISTS`» (два счёта одного утверждения, отказ
`RISK_EVENT_PRESENCE_COUNT_DIVERGED`).

Чего этот срез **не** делает (и не изображает сделанным):

- **страницы `§9.3` п. 7 нет** — перечни за период, фильтр по коду и выгрузка относятся к
  разделу администратора (`T-111`/`T-116`), а их носитель значений — строки этого отношения
  (`ADR-105` п. 10 называет остаток: окно перечня по индексу `ix_risk_events_ts` заведено,
  обработчика маршрута нет);
- **имён `§8.7` не заводилось**: журнал риск-гейта — отдельное отношение `§4.8`, а не
  `audit_log`; реестр `AUDIT_ACTIONS` не тронут, и смешивать «почему не торговали» с
  журналом действий нельзя (`ADR-105` п. 8);
- **рубликатора строки нет**: `kill_switch_state` (`§4.8`, одна строка `id = 1`) —
  названный остаток (`ADR-105` п. 10), его писатель — контур исполнения заявок;
- **повтора публикации «по ключу» нет**: у строки журнала нет натурального ключа —
  `§4.8` его не объявляет, и дедупликация по «тому же решению» выдумала бы смысл, которого
  в тексте нет (две одинаковых причины за минуту — две строки, и обе настоящими);
- **`intents.risk_snapshot` этот модуль не пишет**: колонка `§4.6` — носитель решения
  намерения, её заводит контур заявок тем же конвертом (`ADR-105` п. 6 называет, что
  грамматика конверта одна и живёт здесь).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from types import MappingProxyType
from typing import Final
from uuid import UUID

from sqlalchemy import exists, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from packages.risk_gate.checks import RELAXABLE_RULE_CODES
from packages.risk_gate.model import (
    LIMIT_SCOPES,
    METRIC_KIND_AMOUNT,
    METRIC_KIND_COUNT,
    METRIC_KIND_FLAG,
    METRIC_KIND_LEVEL,
    METRIC_KIND_LIST,
    METRIC_KIND_MOMENT,
    METRIC_KIND_SIGNED,
    METRIC_KIND_TEXT,
    METRIC_NOT_REACHED,
    METRIC_UNMEASURED,
    RISK_EVENT_NAMED_CODES,
    RISK_METRICS,
    RISK_ROW_EVENT_CODE_SHAPE,
    RISK_ROW_EVENT_SCOPE_UNKNOWN,
    AppliedRelaxation,
    MetricReading,
    RiskEventRow,
    RiskSnapshot,
    RuleVerdict,
)
from packages.storage.models import (
    RISK_EVENT_CODE_CHECK_NAME,
    RISK_EVENT_SEVERITY_CHECK_NAME,
    RiskEventRecord,
)

# --- конверты и ключи документов -----------------------------------------------------------------

#: Грамматика конверта одна на репозиторий: её читает и запись, и чтение, и контракт.
EVENT_ENVELOPE: Final = "risk-event/1"
SNAPSHOT_ENVELOPE: Final = "risk-snapshot/1"

EVENT_DOC_KEYS: Final[tuple[str, ...]] = (
    "envelope",
    "kind",
    "fields",
    "snapshot",
    "relaxation",
)
EVENT_OPTIONAL_DOC_KEYS: Final[tuple[str, ...]] = ("snapshot", "relaxation")
SNAPSHOT_DOC_KEYS: Final[tuple[str, ...]] = (
    "envelope",
    "readings",
    "limits",
    "rule_verdicts",
    "relaxations",
)
READING_DOC_KEYS: Final[tuple[str, ...]] = ("name", "value", "unit", "reason")
VERDICT_DOC_KEYS: Final[tuple[str, ...]] = ("code", "verdict", "reason", "metrics")
RELAXATION_DOC_KEYS: Final[tuple[str, ...]] = ("code", "limit_key", "before", "after")

#: Род записи журнала: закрытый перечень, третьего способа назвать строку нет.
EVENT_KIND_DENIAL: Final = "denial"
EVENT_KIND_NAMED: Final = "named"
EVENT_KIND_RELAXATION: Final = "relaxation"
EVENT_RECORD_KINDS: Final[tuple[str, ...]] = (
    EVENT_KIND_DENIAL,
    EVENT_KIND_NAMED,
    EVENT_KIND_RELAXATION,
)

#: Слова отсутствия значения — те же, что называет слой (`ADR-101`), вторых слов нет.
ABSENCE_UNITS: Final[tuple[str, ...]] = (METRIC_UNMEASURED, METRIC_NOT_REACHED)

#: Охранные имена журнала, знакомые носителю при разборе отказа базы.
RISK_EVENT_GUARD_NAMES: Final[frozenset[str]] = frozenset(
    {
        RISK_EVENT_SEVERITY_CHECK_NAME,
        RISK_EVENT_CODE_CHECK_NAME,
    }
)

SQLSTATE_CHECK_VIOLATION: Final = "23514"
SQLSTATE_NOT_NULL_VIOLATION: Final = "23502"
SQLSTATE_UNIQUE_VIOLATION: Final = "23505"
CONSTRAINT_SQLSTATES: Final[frozenset[str]] = frozenset(
    {
        SQLSTATE_CHECK_VIOLATION,
        SQLSTATE_NOT_NULL_VIOLATION,
        SQLSTATE_UNIQUE_VIOLATION,
    }
)

# --- слова отказов -------------------------------------------------------------------------------

RISK_EVENT_ENVELOPE_UNKNOWN: Final = "RISK_EVENT_ENVELOPE_UNKNOWN"
RISK_EVENT_DOC_KEY_UNKNOWN: Final = "RISK_EVENT_DOC_KEY_UNKNOWN"
RISK_EVENT_DOC_KEY_MISSING: Final = "RISK_EVENT_DOC_KEY_MISSING"
RISK_EVENT_DOC_SHAPE: Final = "RISK_EVENT_DOC_SHAPE"
RISK_EVENT_RECORD_KIND_UNKNOWN: Final = "RISK_EVENT_RECORD_KIND_UNKNOWN"
RISK_EVENT_RECORD_CODE_MISMATCH: Final = "RISK_EVENT_RECORD_CODE_MISMATCH"
RISK_EVENT_SNAPSHOT_REQUIRED: Final = "RISK_EVENT_SNAPSHOT_REQUIRED"
RISK_EVENT_SNAPSHOT_FORBIDDEN: Final = "RISK_EVENT_SNAPSHOT_FORBIDDEN"
RISK_EVENT_RELAXATION_REQUIRED: Final = "RISK_EVENT_RELAXATION_REQUIRED"
RISK_EVENT_RELAXATION_FORBIDDEN: Final = "RISK_EVENT_RELAXATION_FORBIDDEN"
RISK_EVENT_NAMED_CODE_UNKNOWN: Final = "RISK_EVENT_NAMED_CODE_UNKNOWN"
RISK_EVENT_FIELDS_SHAPE: Final = "RISK_EVENT_FIELDS_SHAPE"
RISK_EVENT_DECIMAL_FORM: Final = "RISK_EVENT_DECIMAL_FORM"
RISK_EVENT_MOMENT_FORM: Final = "RISK_EVENT_MOMENT_FORM"
RISK_EVENT_VALUE_FORM: Final = "RISK_EVENT_VALUE_FORM"
RISK_EVENT_ABSENCE_FORM: Final = "RISK_EVENT_ABSENCE_FORM"
RISK_EVENT_PUBLISHED: Final = "RISK_EVENT_PUBLISHED"
RISK_EVENT_PUBLISH_COUNT_DIVERGED: Final = "RISK_EVENT_PUBLISH_COUNT_DIVERGED"
RISK_EVENT_ID_NOT_RETURNED: Final = "RISK_EVENT_ID_NOT_RETURNED"
RISK_EVENT_ROW_VANISHED: Final = "RISK_EVENT_ROW_VANISHED"
RISK_EVENT_REREAD_MISMATCH: Final = "RISK_EVENT_REREAD_MISMATCH"
RISK_EVENT_PRESENCE_COUNT_DIVERGED: Final = "RISK_EVENT_PRESENCE_COUNT_DIVERGED"
RISK_EVENT_CONSTRAINT_VIOLATION: Final = "RISK_EVENT_CONSTRAINT_VIOLATION"
RISK_EVENT_CONSTRAINT_UNRECOGNIZED: Final = "RISK_EVENT_CONSTRAINT_UNRECOGNIZED"
RISK_EVENT_WRITE_FAILED: Final = "RISK_EVENT_WRITE_FAILED"
RISK_EVENT_READ_FAILED: Final = "RISK_EVENT_READ_FAILED"

RISK_EVENT_REFUSALS: Final[tuple[str, ...]] = (
    RISK_EVENT_ENVELOPE_UNKNOWN,
    RISK_EVENT_DOC_KEY_UNKNOWN,
    RISK_EVENT_DOC_KEY_MISSING,
    RISK_EVENT_DOC_SHAPE,
    RISK_EVENT_RECORD_KIND_UNKNOWN,
    RISK_EVENT_RECORD_CODE_MISMATCH,
    RISK_EVENT_SNAPSHOT_REQUIRED,
    RISK_EVENT_SNAPSHOT_FORBIDDEN,
    RISK_EVENT_RELAXATION_REQUIRED,
    RISK_EVENT_RELAXATION_FORBIDDEN,
    RISK_EVENT_NAMED_CODE_UNKNOWN,
    RISK_EVENT_FIELDS_SHAPE,
    RISK_EVENT_DECIMAL_FORM,
    RISK_EVENT_MOMENT_FORM,
    RISK_EVENT_VALUE_FORM,
    RISK_EVENT_ABSENCE_FORM,
    RISK_EVENT_PUBLISH_COUNT_DIVERGED,
    RISK_EVENT_ID_NOT_RETURNED,
    RISK_EVENT_ROW_VANISHED,
    RISK_EVENT_REREAD_MISMATCH,
    RISK_EVENT_PRESENCE_COUNT_DIVERGED,
    RISK_EVENT_CONSTRAINT_VIOLATION,
    RISK_EVENT_CONSTRAINT_UNRECOGNIZED,
    RISK_EVENT_WRITE_FAILED,
    RISK_EVENT_READ_FAILED,
)

#: Слова, переиспользованные у слоя: кросс-охрана «код ↔ род» называет их теми же именами,
#: что названы `ADR-101` (`RISK_ROW_EVENT_CODE_SHAPE`) и доменом уровня (`§4.8`).
RISK_EVENT_LAYER_REFUSALS: Final[tuple[str, ...]] = (
    RISK_ROW_EVENT_CODE_SHAPE,
    RISK_ROW_EVENT_SCOPE_UNKNOWN,
)

RISK_EVENT_VERDICTS: Final[tuple[str, ...]] = (RISK_EVENT_PUBLISHED,)


class RiskEventStoreError(Exception):
    """Общий предок отказов носителя строк журнала риска."""


class RiskEventDataError(RiskEventStoreError):
    """Дефект данных: конверт, ряд или сверка счётцев не проходят."""


class RiskEventSetupError(RiskEventStoreError):
    """Ошибочное обращение к носителю: незнакомый род, чужой уровень, неименованный код."""


# --- разбор отказа базы --------------------------------------------------------------------------


def _db_error_words(error: DBAPIError) -> tuple[str, str, str]:
    sqlstate = str(getattr(error.orig, "sqlstate", "") or "")
    diag = getattr(error.orig, "diag", None)
    constraint = str(getattr(diag, "constraint_name", "") or "")
    message = str(getattr(diag, "message_default", "") or getattr(error.orig, "args", ""))
    if constraint in RISK_EVENT_GUARD_NAMES and sqlstate in CONSTRAINT_SQLSTATES:
        return RISK_EVENT_CONSTRAINT_VIOLATION, constraint, message.strip()
    if sqlstate in CONSTRAINT_SQLSTATES:
        return (
            RISK_EVENT_CONSTRAINT_UNRECOGNIZED,
            constraint or "без имени",
            f"код {sqlstate}: {message.strip()}",
        )
    return (
        RISK_EVENT_WRITE_FAILED,
        constraint or "без имени",
        f"код {sqlstate or 'неизвестен'}: {message.strip()}",
    )


# --- снимок: сериализация и разбор ---------------------------------------------------------------


def _moment_text(value: datetime) -> str:
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise RiskEventDataError(f"{RISK_EVENT_MOMENT_FORM}: наивный момент в снимке")
    return value.isoformat()


def snapshot_to_document(snapshot: RiskSnapshot) -> dict[str, object]:
    """Снимок → документ `risk-snapshot/1`; порядок рядов — по имени (детерминированный текст)."""
    readings: list[dict[str, object]] = []
    for name in sorted(snapshot.readings):
        reading = snapshot.readings[name]
        if reading.unit in ABSENCE_UNITS:
            readings.append(
                {
                    "name": reading.name,
                    "value": None,
                    "unit": reading.unit,
                    "reason": reading.reason,
                }
            )
            continue
        readings.append(
            {
                "name": reading.name,
                "value": _reading_value_to_document(reading),
                "unit": reading.unit,
                "reason": None,
            }
        )
    return {
        "envelope": SNAPSHOT_ENVELOPE,
        "readings": readings,
        "limits": {key: str(value) for key, value in sorted(snapshot.limits.items())},
        "rule_verdicts": [
            {
                "code": verdict.code,
                "verdict": verdict.verdict,
                "reason": verdict.reason,
                "metrics": list(verdict.metrics),
            }
            for verdict in snapshot.rule_verdicts
        ],
        "relaxations": [
            {
                "code": relaxation.code,
                "limit_key": relaxation.limit_key,
                "before": str(relaxation.before),
                "after": str(relaxation.after),
            }
            for relaxation in snapshot.relaxations
        ],
    }


def _reading_value_to_document(reading: MetricReading) -> object:
    spec = RISK_METRICS[reading.name]
    if spec.kind in {METRIC_KIND_AMOUNT, METRIC_KIND_SIGNED, METRIC_KIND_LEVEL}:
        return str(reading.value)
    if spec.kind == METRIC_KIND_MOMENT:
        if not isinstance(reading.value, datetime):
            raise RiskEventDataError(
                f"{RISK_EVENT_VALUE_FORM}: {reading.name} ждёт момент рода {spec.kind}"
            )
        return _moment_text(reading.value)
    if spec.kind in {METRIC_KIND_FLAG, METRIC_KIND_COUNT, METRIC_KIND_TEXT, METRIC_KIND_LIST}:
        return reading.value
    raise RiskEventDataError(f"{RISK_EVENT_VALUE_FORM}: род метрики {spec.kind} не кодируется")


def _parse_decimal(text: object, *, where: str) -> Decimal:
    if not isinstance(text, str):
        raise RiskEventDataError(
            f"{RISK_EVENT_DECIMAL_FORM}: {where} обязан быть строкой Decimal, а не "
            f"{type(text).__name__} (JSON-число = float, `ADR-101`)"
        )
    try:
        return Decimal(text)
    except InvalidOperation as error:
        raise RiskEventDataError(f"{RISK_EVENT_DECIMAL_FORM}: {where} ({text!r})") from error


def _parse_moment(text: object, *, where: str) -> datetime:
    if not isinstance(text, str):
        raise RiskEventDataError(f"{RISK_EVENT_MOMENT_FORM}: {where} обязан быть ISO-строкой")
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as error:
        raise RiskEventDataError(f"{RISK_EVENT_MOMENT_FORM}: {where} ({text!r})") from error
    if moment.tzinfo is None or moment.tzinfo.utcoffset(moment) is None:
        raise RiskEventDataError(f"{RISK_EVENT_MOMENT_FORM}: {where} без пояса")
    return moment


def _parse_reading_value(name: str, value: object) -> object:
    spec = RISK_METRICS.get(name)
    if (
        spec is None
    ):  # имя вне реестра метрик — дефект снимка; разбор обязан назвать его словом слоя
        from packages.risk_gate.model import RISK_METRIC_NAME_UNKNOWN

        raise RiskEventDataError(f"{RISK_METRIC_NAME_UNKNOWN}: {name}")
    kind = spec.kind
    if kind == METRIC_KIND_FLAG:
        if not isinstance(value, bool):
            raise RiskEventDataError(f"{RISK_EVENT_VALUE_FORM}: {name} (flag) ждёт bool")
        return value
    if kind == METRIC_KIND_COUNT:
        if isinstance(value, bool) or not isinstance(value, int):
            raise RiskEventDataError(f"{RISK_EVENT_VALUE_FORM}: {name} (count) ждёт целое")
        return value
    if kind in {METRIC_KIND_AMOUNT, METRIC_KIND_SIGNED, METRIC_KIND_LEVEL}:
        return _parse_decimal(value, where=name)
    if kind == METRIC_KIND_MOMENT:
        return _parse_moment(value, where=name)
    if kind == METRIC_KIND_TEXT:
        if not isinstance(value, str):
            raise RiskEventDataError(f"{RISK_EVENT_VALUE_FORM}: {name} (text) ждёт строку")
        return value
    if kind == METRIC_KIND_LIST:
        if not isinstance(value, list | tuple) or not all(isinstance(item, str) for item in value):
            raise RiskEventDataError(f"{RISK_EVENT_VALUE_FORM}: {name} (list) ждёт ряд строк")
        return tuple(value)
    raise RiskEventDataError(f"{RISK_EVENT_VALUE_FORM}: род метрики {kind} не читается")


def _require_doc_keys(doc: Mapping[str, object], required: Sequence[str], *, where: str) -> None:
    unknown = sorted(set(doc) - set(required))
    if unknown:
        raise RiskEventDataError(
            f"{RISK_EVENT_DOC_KEY_UNKNOWN}: {where}: ключи {unknown} вне закрытого перечня"
        )
    missing = sorted(set(required) - set(doc))
    if missing:
        raise RiskEventDataError(f"{RISK_EVENT_DOC_KEY_MISSING}: {where}: нет ключей {missing}")


def parse_snapshot_document(doc: object) -> RiskSnapshot:
    """Документ `details` → `RiskSnapshot`: форма проверяется строго, домен — слой."""
    if not isinstance(doc, Mapping):
        raise RiskEventDataError(f"{RISK_EVENT_DOC_SHAPE}: снимок обязан быть отображением")
    if doc.get("envelope") != SNAPSHOT_ENVELOPE:
        raise RiskEventDataError(
            f"{RISK_EVENT_ENVELOPE_UNKNOWN}: снимок {doc.get('envelope')!r} ждёт "
            f"{SNAPSHOT_ENVELOPE!r}"
        )
    _require_doc_keys(doc, SNAPSHOT_DOC_KEYS, where="снимок")
    readings_doc = doc["readings"]
    if not isinstance(readings_doc, list):
        raise RiskEventDataError(f"{RISK_EVENT_DOC_SHAPE}: readings обязан быть рядом")
    readings: dict[str, MetricReading] = {}
    for item in readings_doc:
        if not isinstance(item, Mapping):
            raise RiskEventDataError(
                f"{RISK_EVENT_DOC_SHAPE}: ряд readings обязан быть отображением"
            )
        _require_doc_keys(item, READING_DOC_KEYS, where="ряд readings")
        name = item["name"]
        unit = item["unit"]
        value = item["value"]
        reason = item["reason"]
        if value is None:
            if unit not in ABSENCE_UNITS or not isinstance(reason, str) or not reason:
                raise RiskEventDataError(
                    f"{RISK_EVENT_ABSENCE_FORM}: {name} — отсутствие обязано быть парой "
                    f"{'/'.join(ABSENCE_UNITS)} с причиной, а не {unit!r}"
                )
        else:
            value = _parse_reading_value(str(name), value)
        readings[str(name)] = MetricReading(
            name=str(name),
            value=value,
            unit=str(unit),
            reason=reason if isinstance(reason, str) else None,
        )
    limits_doc = doc["limits"]
    if not isinstance(limits_doc, Mapping):
        raise RiskEventDataError(f"{RISK_EVENT_DOC_SHAPE}: limits обязан быть отображением")
    limits = {
        str(key): _parse_decimal(value, where=f"лимит {key}") for key, value in limits_doc.items()
    }
    verdicts_doc = doc["rule_verdicts"]
    if not isinstance(verdicts_doc, list):
        raise RiskEventDataError(f"{RISK_EVENT_DOC_SHAPE}: rule_verdicts обязан быть рядом")
    verdicts: list[RuleVerdict] = []
    for item in verdicts_doc:
        if not isinstance(item, Mapping):
            raise RiskEventDataError(
                f"{RISK_EVENT_DOC_SHAPE}: ряд rule_verdicts обязан быть отображением"
            )
        _require_doc_keys(item, VERDICT_DOC_KEYS, where="ряд rule_verdicts")
        metrics = item["metrics"]
        if not isinstance(metrics, list) or not all(isinstance(m, str) for m in metrics):
            raise RiskEventDataError(f"{RISK_EVENT_VALUE_FORM}: metrics обязан быть рядом строк")
        verdicts.append(
            RuleVerdict(
                code=str(item["code"]),
                verdict=str(item["verdict"]),
                reason=str(item["reason"]),
                metrics=tuple(metrics),
            )
        )
    relaxations_doc = doc["relaxations"]
    if not isinstance(relaxations_doc, list):
        raise RiskEventDataError(f"{RISK_EVENT_DOC_SHAPE}: relaxations обязан быть рядом")
    relaxations: list[AppliedRelaxation] = []
    for item in relaxations_doc:
        if not isinstance(item, Mapping):
            raise RiskEventDataError(
                f"{RISK_EVENT_DOC_SHAPE}: ряд relaxations обязан быть отображением"
            )
        _require_doc_keys(item, RELAXATION_DOC_KEYS, where="ряд relaxations")
        relaxations.append(
            AppliedRelaxation(
                code=str(item["code"]),
                limit_key=str(item["limit_key"]),
                before=_parse_decimal(item["before"], where="до понижения"),
                after=_parse_decimal(item["after"], where="после понижения"),
            )
        )
    return RiskSnapshot(
        readings=readings,
        limits=limits,
        rule_verdicts=tuple(verdicts),
        relaxations=tuple(relaxations),
    )


# --- строка журнала: документ, кросс-охраны, публикация -----------------------------------------


@dataclass(frozen=True, slots=True)
class RiskEventRecordView:
    """Разобранная строка журнала: ряд слоя, род записи и приложенные документы."""

    row: RiskEventRow
    kind: str
    snapshot: RiskSnapshot | None
    relaxation: AppliedRelaxation | None

    def __post_init__(self) -> None:
        if self.kind not in EVENT_RECORD_KINDS:
            raise RiskEventSetupError(f"{RISK_EVENT_RECORD_KIND_UNKNOWN}: {self.kind}")


def _require_named_code(code: str) -> None:
    if code not in RISK_EVENT_NAMED_CODES:
        raise RiskEventSetupError(
            f"{RISK_EVENT_NAMED_CODE_UNKNOWN}: {code} (именованные события — "
            f"{RISK_EVENT_NAMED_CODES}, `§6.6`)"
        )


def _require_code_shape(code: str) -> None:
    if len(code) != 3 or not code.startswith("R") or not code[1:].isdigit():
        raise RiskEventDataError(
            f"{RISK_ROW_EVENT_CODE_SHAPE}: {code} (написание кода `§6.4` — буква и две цифры)"
        )


def _cross_guard_code_kind(code: str, kind: str) -> None:
    """Кросс-охрана «код ↔ род записи» (`ADR-101`: строка разбирается двумя перечнями).

    Род `relaxation` держит вторую половину охраны: понижать строгость слой позволяет только
    правилам закрытого перечня `RELAXABLE_RULE_CODES` (`§6.4`, пары `RELAXATION_PAIRS`),
    поэтому строка журнала с кодом иного правила и родом `relaxation` — дефект данных, а не
    законная запись: иначе «снятие разрешения» можно было бы приписать любому правилу.
    """
    if kind not in EVENT_RECORD_KINDS:
        raise RiskEventSetupError(f"{RISK_EVENT_RECORD_KIND_UNKNOWN}: {kind}")
    if kind == EVENT_KIND_NAMED:
        _require_named_code(code)
        return
    _require_code_shape(code)
    if kind == EVENT_KIND_RELAXATION and code not in RELAXABLE_RULE_CODES:
        raise RiskEventDataError(
            f"{RISK_EVENT_RECORD_CODE_MISMATCH}: {code} — род relaxation понижает строгость "
            f"только правил {RELAXABLE_RULE_CODES} (`§6.4`), а не любого кода `RNN`"
        )


def event_to_document(
    row: RiskEventRow,
    kind: str,
    *,
    snapshot: RiskSnapshot | None = None,
    relaxation: AppliedRelaxation | None = None,
) -> dict[str, object]:
    """Строка слоя → документ `details` с кросс-охранами рода.

    Порядок проверок заперт (`ADR-105` п. 6): сначала род, затем «код ↔ род», затем
    обязательность/запрет снимка и документа понижения. Отказ называется до всякого
    обращения к базе.
    """
    _cross_guard_code_kind(row.code, kind)
    if kind == EVENT_KIND_DENIAL and snapshot is None:
        raise RiskEventDataError(
            f"{RISK_EVENT_SNAPSHOT_REQUIRED}: отказ {row.code} обязан нести снимок `§6.2`"
        )
    if kind != EVENT_KIND_DENIAL and snapshot is not None:
        raise RiskEventDataError(
            f"{RISK_EVENT_SNAPSHOT_FORBIDDEN}: род {kind} не несёт снимок — поля в fields"
        )
    if kind == EVENT_KIND_RELAXATION and relaxation is None:
        raise RiskEventDataError(
            f"{RISK_EVENT_RELAXATION_REQUIRED}: род relaxation обязан назвать документ "
            "понижения строгости (`§6.4`, пары `RELAXATION_PAIRS` слоя)"
        )
    if kind != EVENT_KIND_RELAXATION and relaxation is not None:
        raise RiskEventDataError(
            f"{RISK_EVENT_RELAXATION_FORBIDDEN}: род {kind} не несёт документ понижения"
        )
    doc: dict[str, object] = {
        "envelope": EVENT_ENVELOPE,
        "kind": kind,
        "fields": {str(key): str(value) for key, value in row.details.items()},
    }
    if snapshot is not None:
        doc["snapshot"] = snapshot_to_document(snapshot)
    if relaxation is not None:
        doc["relaxation"] = {
            "code": relaxation.code,
            "limit_key": relaxation.limit_key,
            "before": str(relaxation.before),
            "after": str(relaxation.after),
        }
    return doc


def parse_event_document(
    details: object,
    *,
    ts: datetime,
    scope: str,
    code: str,
    message: str,
    severity: str,
    ref_id: str | None = None,
) -> RiskEventRecordView:
    """`details` базы + колонки строки → разобранная запись: конверт, род, кросс-охраны.

    Колонки (`ts`/`scope`/`code`/`message`/`severity`/`ref_id`) идут из самой базы: ряд слоя
    конструктором перепроверяет домен уровня, непустоту причины и грамматику кода —
    испорченная строка называется словом, а не уезжает на страницу `§9.3` п. 7
    (`ADR-105` п. 6: разбор обязана держать и половина чтения).
    """
    if not isinstance(details, Mapping):
        raise RiskEventDataError(f"{RISK_EVENT_DOC_SHAPE}: details обязан быть отображением")
    if details.get("envelope") != EVENT_ENVELOPE:
        raise RiskEventDataError(
            f"{RISK_EVENT_ENVELOPE_UNKNOWN}: строка {details.get('envelope')!r} ждёт "
            f"{EVENT_ENVELOPE!r}"
        )
    core = [key for key in EVENT_DOC_KEYS if key not in EVENT_OPTIONAL_DOC_KEYS]
    allowed = [*core, *(ключ for ключ in EVENT_OPTIONAL_DOC_KEYS if ключ in details)]
    _require_doc_keys(details, allowed, where="details строки")
    kind = details["kind"]
    if kind not in EVENT_RECORD_KINDS:
        raise RiskEventDataError(f"{RISK_EVENT_RECORD_KIND_UNKNOWN}: {kind!r}")
    fields_doc = details["fields"]
    if not isinstance(fields_doc, Mapping) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in fields_doc.items()
    ):
        raise RiskEventDataError(
            f"{RISK_EVENT_FIELDS_SHAPE}: fields обязан быть отображением строка→строка"
        )
    snapshot_doc = details.get("snapshot")
    relaxation_doc = details.get("relaxation")
    snapshot = parse_snapshot_document(snapshot_doc) if snapshot_doc is not None else None
    relaxation: AppliedRelaxation | None = None
    if relaxation_doc is not None:
        if not isinstance(relaxation_doc, Mapping):
            raise RiskEventDataError(f"{RISK_EVENT_DOC_SHAPE}: relaxation обязан быть отображением")
        _require_doc_keys(relaxation_doc, RELAXATION_DOC_KEYS, where="relaxation")
        relaxation = AppliedRelaxation(
            code=str(relaxation_doc["code"]),
            limit_key=str(relaxation_doc["limit_key"]),
            before=_parse_decimal(relaxation_doc["before"], where="до понижения"),
            after=_parse_decimal(relaxation_doc["after"], where="после понижения"),
        )
    row = RiskEventRow(
        ts=ts,
        scope=scope,
        code=code,
        message=message,
        severity=severity,
        ref_id=ref_id,
        details=MappingProxyType({str(k): str(v) for k, v in fields_doc.items()}),
    )
    _cross_guard_code_kind(row.code, kind)
    if kind == EVENT_KIND_DENIAL and snapshot is None:
        raise RiskEventDataError(
            f"{RISK_EVENT_SNAPSHOT_REQUIRED}: отказ {row.code} обязан нести снимок `§6.2`"
        )
    if kind != EVENT_KIND_DENIAL and snapshot is not None:
        raise RiskEventDataError(
            f"{RISK_EVENT_SNAPSHOT_FORBIDDEN}: род {kind} не несёт снимок — поля в fields"
        )
    if kind == EVENT_KIND_RELAXATION and relaxation is None:
        raise RiskEventDataError(
            f"{RISK_EVENT_RELAXATION_REQUIRED}: род relaxation обязан назвать документ "
            "понижения строгости"
        )
    if kind != EVENT_KIND_RELAXATION and relaxation is not None:
        raise RiskEventDataError(
            f"{RISK_EVENT_RELAXATION_FORBIDDEN}: род {kind} не несёт документ понижения"
        )
    return RiskEventRecordView(row=row, kind=kind, snapshot=snapshot, relaxation=relaxation)


# --- публикация и чтение -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RiskEventPublishReport:
    """Исход публикации: вердикт, идентификатор строки и счётчик оператора."""

    verdict: str
    event_id: UUID
    rowcount: int

    def __post_init__(self) -> None:
        if self.verdict not in RISK_EVENT_VERDICTS:
            raise RiskEventDataError(
                f"{RISK_EVENT_ENVELOPE_UNKNOWN}: вердикт публикации {self.verdict} вне "
                f"{RISK_EVENT_VERDICTS}"
            )


def _record_view(record: RiskEventRecord) -> RiskEventRecordView:
    return parse_event_document(
        record.details,
        ts=record.ts,
        scope=record.scope,
        code=record.code,
        message=record.message,
        severity=record.severity,
        ref_id=record.ref_id,
    )


def publish_risk_event(
    session: Session,
    row: RiskEventRow,
    kind: str,
    *,
    snapshot: RiskSnapshot | None = None,
    relaxation: AppliedRelaxation | None = None,
) -> RiskEventPublishReport:
    """Опубликовать одну строку журнала: документ собран до записи, строка перечитана после.

    Публикация однократная: второй строки оператор не плодит, `id` возвращает `RETURNING`,
    а третьим счётом служит перечитывание по `id` с `populate_existing` — сверяются шесть
    колонок и весь документ `details` (`ADR-105` п. 4). Транзакцию держит вызывающий слой.
    """
    document = event_to_document(row, kind, snapshot=snapshot, relaxation=relaxation)
    statement = (
        pg_insert(RiskEventRecord)
        .values(
            ts=row.ts,
            scope=row.scope,
            code=row.code,
            message=row.message,
            severity=row.severity,
            ref_id=row.ref_id,
            details=document,
        )
        .returning(RiskEventRecord.id)
    )
    try:
        result = session.execute(statement)
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error)
        raise RiskEventDataError(
            f"{word}: публикация строки журнала {row.code} не удалась ({constraint}): {message}"
        ) from error
    published_ids = list(result.scalars().all())
    rowcount = len(published_ids)
    if rowcount != 1:
        raise RiskEventDataError(
            f"{RISK_EVENT_PUBLISH_COUNT_DIVERGED}: оператор вставки вернул {rowcount} "
            "(ожидалась одна строка)"
        )
    event_id = published_ids[0]
    if event_id is None:
        raise RiskEventDataError(f"{RISK_EVENT_ID_NOT_RETURNED}: RETURNING id не отдал значения")
    view = read_risk_event(session, event_id)
    expected = (
        row.ts,
        row.scope,
        row.code,
        row.message,
        row.severity,
        row.ref_id,
        document,
    )
    observed = (
        view.row.ts,
        view.row.scope,
        view.row.code,
        view.row.message,
        view.row.severity,
        view.row.ref_id,
        document_of(view),
    )
    if observed != expected:
        raise RiskEventDataError(
            f"{RISK_EVENT_REREAD_MISMATCH}: перечитанная строка {event_id} разошлась с "
            "доставленной документом (оба счёта: ожидалось/получено)"
        )
    return RiskEventPublishReport(
        verdict=RISK_EVENT_PUBLISHED, event_id=event_id, rowcount=rowcount
    )


def document_of(view: RiskEventRecordView) -> dict[str, object]:
    """Документ разобранной строки — тем же писателем, что и при записи (один текст)."""
    return event_to_document(
        view.row, view.kind, snapshot=view.snapshot, relaxation=view.relaxation
    )


def read_risk_event(session: Session, event_id: UUID) -> RiskEventRecordView:
    """Прочитать и разобрать строку журнала по идентификатору.

    Разбор держит тот же слой, что и запись: кривой конверт, вымышленное имя и кривой
    уровень называются словами, а не доезжают до читателя (`ADR-105` п. 6).
    """
    try:
        record = (
            session.execute(
                select(RiskEventRecord)
                .where(RiskEventRecord.id == event_id)
                .execution_options(populate_existing=True)
            )
            .unique()
            .scalar_one_or_none()
        )
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error)
        raise RiskEventDataError(
            f"{RISK_EVENT_READ_FAILED}: чтение строки журнала {event_id} не удалось "
            f"({constraint}): {message}"
        ) from error
    if record is None:
        raise RiskEventDataError(f"{RISK_EVENT_ROW_VANISHED}: строка журнала {event_id} не найдена")
    return _record_view(record)


def named_event_row(
    name: str,
    *,
    ts: datetime,
    scope: str,
    message: str,
    ref_id: str | None = None,
    severity: str = "warn",
    details: Mapping[str, str] | None = None,
) -> tuple[RiskEventRow, str]:
    """Ряд именованного события `§6.6`: имя проверяется до конструктора ряда.

    Конструктор `RiskEventRow` примет и код формы `RNN` — здесь же имя обязано быть из
    перечня именованных событий, иначе род `named` получит неименованный код (отказ
    `RISK_EVENT_NAMED_CODE_UNKNOWN` до всякого вердикта и до базы).
    """
    _require_named_code(name)
    if scope not in LIMIT_SCOPES:
        raise RiskEventSetupError(
            f"{RISK_ROW_EVENT_SCOPE_UNKNOWN}: {scope!r} (уровень вне `LIMIT_SCOPES` §4.8)"
        )
    return (
        RiskEventRow(
            ts=ts,
            scope=scope,
            code=name,
            message=message,
            severity=severity,
            ref_id=ref_id,
            details=MappingProxyType(dict(details or {})),
        ),
        EVENT_KIND_NAMED,
    )


def named_event_present(
    session: Session, *, name: str, scope: str, ref_id: str | None = None
) -> tuple[bool, int]:
    """Есть ли уже запись именованного события: ответ — парой `count` + `EXISTS`.

    Имя обязано быть именованным (`RISK_EVENT_NAMED_CODE_UNKNOWN` — проверка вызова до
    всякого обращения к базе): «а было ли подтверждение маржи» нельзя задавать вымышленным
    именем и получить честный ноль. Два независимых счёта одного утверждения обязаны
    сойтись (`RISK_EVENT_PRESENCE_COUNT_DIVERGED`).
    """
    _require_named_code(name)
    if scope not in LIMIT_SCOPES:
        raise RiskEventSetupError(
            f"{RISK_ROW_EVENT_SCOPE_UNKNOWN}: {scope!r} (уровень вне `LIMIT_SCOPES` §4.8)"
        )
    conditions = (
        RiskEventRecord.code == name,
        RiskEventRecord.scope == scope,
        RiskEventRecord.ref_id == ref_id,
    )
    try:
        total = int(
            session.execute(
                select(func.count()).select_from(RiskEventRecord).where(*conditions)
            ).scalar_one()
        )
        exists_flag = bool(session.execute(select(exists().where(*conditions))).scalar_one())
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error)
        raise RiskEventDataError(
            f"{RISK_EVENT_READ_FAILED}: проверка наличия {name} не удалось ({constraint}): "
            f"{message}"
        ) from error
    if exists_flag != (total > 0):
        raise RiskEventDataError(
            f"{RISK_EVENT_PRESENCE_COUNT_DIVERGED}: exists={exists_flag}, а счётчик — {total}"
        )
    return exists_flag, total
