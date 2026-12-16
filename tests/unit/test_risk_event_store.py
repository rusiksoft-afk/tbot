"""Носитель строк `risk_events` — оффлайн-половина: конверт, род, кросс-охраны, слова отказа.

Срез `R3` задачи `T-303` (`ADR-105`). База подставная. Живой половины в этом срезе нет и
она не подменена: пробы на живой базе названы остатком следующего среза — `ADR-105`
раздел «что осталось названной границей».

Что держат эти проверки:

- документ `details` строки журнала строится **до** обращения к базе и в закрытой очерёдности:
  род записи → кросс-охрана «код ↔ род» → обязательность/запрет снимка → обязательность/запрет
  документа понижения; отказ называется до всякого `SELECT`/`INSERT` (приём `R063` из `ADR-100`);
- строка журнала разбирается **двумя** перечнями (`ADR-101`): грамматикой `RNN` (`§6.4`) и
  закрытым перечнем именованных событий `§6.6` — третьего способа назвать строку нет; род
  `denial` несёт снимок `§6.2`, роды `named` и `relaxation` — не несут, `relaxation` обязан
  назвать документ понижения; вымышленное имя `§6.6` и код `RNN` при роде `named` отказывают
  своими словами;
- конверты `risk-event/1` и `risk-snapshot/1`: чужой конверт, отсутствующий ключ и **лишний**
  ключ в документе — отказ, а не «продолжим без него»;
- `Decimal` в JSON не живёт числом: значения пишутся строкой и читаются только из строки
  (JSON-число = `float`, `ADR-101`); момент — ISO-строка с поясом, наивный момент отказывает
  с обеих сторон;
- отсутствие метрики различимо: `RISK_METRIC_UNMEASURED`/`RISK_METRIC_NOT_REACHED` с причиной,
  `value=None`; ноль вместо отсутствия — другой ряд и другой смысл;
- публикация однократна: `RETURNING id`, «оператор вернул не одну строку», «идентификатор не
  отдан», «строка не найдена после записи» — три отдельных слова; перечитка сверяет шесть
  колонок **и** весь документ (`RISK_EVENT_REREAD_MISMATCH`);
- права append-only у этой таблицы держит база (`roles.sql` п. 4.3), а **намерение** носителя —
  отсутствие у него любого `UPDATE`/`DELETE` и SQL-операторов в текстах (разбор дерева);
- `named_event_present` отвечает парой независимых счётов (`count` + `EXISTS`) и проверяет имя
  **до** базы: «было ли подтверждение маржи» нельзя спрашивать вымышленным именем и получить
  честный ноль.
"""

from __future__ import annotations

import ast
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any, Final, cast

import pytest
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ClauseElement

from packages.risk_gate.model import (
    MARGIN_ENABLED_EVENT,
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
    RISK_METRIC_NAME_UNKNOWN,
    RISK_METRICS,
    RISK_ROW_EVENT_CODE_SHAPE,
    RISK_ROW_EVENT_SCOPE_UNKNOWN,
    RISK_ROW_EVENT_SEVERITY_UNKNOWN,
    RISK_ROW_MOMENT_AS_TEXT,
    RISK_ROW_MOMENT_NOT_AWARE,
    AppliedRelaxation,
    MetricReading,
    RiskDataError,
    RiskEventRow,
    RiskSnapshot,
    RuleVerdict,
)
from packages.storage import risk_event_store as carrier
from packages.storage.models import (
    RISK_EVENT_CODE_CHECK_NAME,
    RISK_EVENT_SEVERITY_CHECK_NAME,
    RiskEventRecord,
)
from packages.storage.risk_event_store import (
    EVENT_DOC_KEYS,
    EVENT_ENVELOPE,
    EVENT_KIND_DENIAL,
    EVENT_KIND_NAMED,
    EVENT_KIND_RELAXATION,
    SNAPSHOT_ENVELOPE,
    RiskEventDataError,
    RiskEventSetupError,
)

STAMP: Final = datetime(2017, 3, 20, 12, 0, tzinfo=UTC)
CARRIER_SOURCE: Final = Path(carrier.__file__).read_text(encoding="utf-8")
_TREE: Final = ast.parse(CARRIER_SOURCE)


def as_session(подмена: object) -> Session:
    """Тип держит границу подмены (тот же `cast`-приём, что в этом файле у `ADR-099`)."""
    return cast("Session", подмена)


# --- эталонные значения ----------------------------------------------------------------------------


def reading(name: str, value: object, unit: str, reason: str | None = None) -> MetricReading:
    return MetricReading(name=name, value=value, unit=unit, reason=reason)


def snapshot(**extra: MetricReading) -> RiskSnapshot:
    readings: dict[str, MetricReading] = {
        "spread_bps": reading("spread_bps", Decimal("12"), "bps"),
        "market_data_age_ms": reading("market_data_age_ms", 400, "ms"),
        **extra,
    }
    return RiskSnapshot(
        readings=readings,
        limits={"max_spread_bps": Decimal("25")},
        rule_verdicts=(RuleVerdict(code="R06", verdict="passed", reason="спред в норме"),),
    )


def readings_of(doc: dict[str, object]) -> list[dict[str, object]]:
    rows = doc["readings"]
    assert isinstance(rows, list)
    narrowed: list[dict[str, object]] = []
    for row in rows:
        assert isinstance(row, dict)
        narrowed.append({str(key): value for key, value in row.items()})
    return narrowed


def denial_row(
    *,
    ts: datetime = STAMP,
    scope: str = "strategy",
    code: str = "R06",
    message: str = "спред выше разрешения",
    severity: str = "warn",
    ref_id: str | None = "instance-ci-t303",
    details: MappingProxyType[str, str] = MappingProxyType({"rule": "R06"}),
) -> RiskEventRow:
    return RiskEventRow(
        ts=ts,
        scope=scope,
        code=code,
        message=message,
        severity=severity,
        ref_id=ref_id,
        details=details,
    )


def named_row(name: str = MARGIN_ENABLED_EVENT) -> RiskEventRow:
    return RiskEventRow(
        ts=STAMP,
        scope="strategy",
        code=name,
        message="флаг маржи подтверждён двойным TOTP",
        severity="warn",
        ref_id="instance-ci-t303",
    )


def relaxation_doc() -> AppliedRelaxation:
    return AppliedRelaxation(
        code="R12",
        limit_key="max_spread_bps",
        before=Decimal("25"),
        after=Decimal("30"),
    )


# --- подставная база -------------------------------------------------------------------------------


class _OrigError(Exception):
    def __init__(self, sqlstate: str, message: str, constraint: str = "") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(message_default=message, constraint_name=constraint)


def db_error(sqlstate: str, message: str, constraint: str = "") -> DatabaseError:
    return DatabaseError("insert risk_events", {}, _OrigError(sqlstate, message, constraint))


class _Result:
    def __init__(
        self,
        *,
        ids: tuple[Any, ...] = (),
        record: RiskEventRecord | None = None,
        scalar: object = None,
    ) -> None:
        self._ids = ids
        self._record = record
        self._scalar = scalar

    def unique(self) -> _Result:
        return self

    def scalars(self) -> _Result:
        return self

    def all(self) -> list[Any]:
        return list(self._ids)

    def scalar_one_or_none(self) -> RiskEventRecord | None:
        return self._record

    def scalar_one(self) -> object:
        return self._scalar


class _ScriptedSession:
    def __init__(self, script: tuple[_Result | DatabaseError, ...]) -> None:
        self._script = list(script)
        self.statements: list[ClauseElement] = []

    def execute(self, statement: ClauseElement, *_args: object, **_kwargs: object) -> _Result:
        self.statements.append(statement)
        if not self._script:
            raise AssertionError("носитель сделал лишний вызов к базе")
        answer = self._script.pop(0)
        if isinstance(answer, DatabaseError):
            raise answer
        return answer

    def finished(self) -> bool:
        return not self._script


def record_from(view_row: RiskEventRow, document: dict[str, object]) -> RiskEventRecord:
    return RiskEventRecord(
        id=uuid.uuid4(),
        ts=view_row.ts,
        scope=view_row.scope,
        code=view_row.code,
        message=view_row.message,
        severity=view_row.severity,
        ref_id=view_row.ref_id,
        details=document,
    )


# --- конверт снимка -------------------------------------------------------------------------------


def test_снимок_пишется_и_читается_обратно_одинаково() -> None:
    src = snapshot(
        token_expires_at=reading("token_expires_at", STAMP, "none"),
        day_pnl=reading("day_pnl", Decimal("-250.05"), "currency"),
    )
    doc = carrier.snapshot_to_document(src)
    assert doc["envelope"] == SNAPSHOT_ENVELOPE
    back = carrier.parse_snapshot_document(doc)
    assert back == src, "круг снимка обязан сходиться"


def test_decimal_в_документе_строка_а_не_число() -> None:
    doc = carrier.snapshot_to_document(snapshot())
    rows = {row["name"]: row for row in readings_of(doc)}
    assert rows["spread_bps"]["value"] == "12", "Decimal пишется строкой (float в JSON = ложь)"
    limits = doc["limits"]
    assert isinstance(limits, dict)
    assert limits["max_spread_bps"] == "25"


def test_число_в_документе_decimal_отказывается_словом_формы() -> None:
    doc = carrier.snapshot_to_document(snapshot())
    assert isinstance(doc["readings"], list)
    спред = doc["readings"][1]  # sorted: market_data_age_ms, spread_bps
    assert isinstance(спред, dict)
    assert спред["name"] == "spread_bps"
    спред["value"] = 12  # JSON-число вместо строки
    with pytest.raises(RiskEventDataError) as поймано:
        carrier.parse_snapshot_document(doc)
    assert carrier.RISK_EVENT_DECIMAL_FORM in str(поймано.value)


def test_наивный_момент_отказывает_при_записи_и_при_чтении() -> None:
    naive = datetime.fromisoformat("2017-03-20T12:00:00")
    with pytest.raises(RiskDataError) as запись:
        reading("token_expires_at", naive, "none")
    assert RISK_ROW_MOMENT_NOT_AWARE in str(
        запись.value
    ), "наивное время отсекает слой ряда — до носителя оно не доезжает"
    doc = carrier.snapshot_to_document(
        snapshot(token_expires_at=reading("token_expires_at", STAMP, "none"))
    )
    assert isinstance(doc["readings"], list)
    for row in doc["readings"]:
        assert isinstance(row, dict)
        if row["name"] == "token_expires_at":
            row["value"] = "2017-03-20T12:00:00"
    with pytest.raises(RiskEventDataError) as чтение:
        carrier.parse_snapshot_document(doc)
    assert carrier.RISK_EVENT_MOMENT_FORM in str(чтение.value)


def test_имя_метрики_вне_реестра_называется_словом_слоя_а_не_формой_значения() -> None:
    """Имя ряда метрики вне реестра `§6.2` — дефект снимка, и он назван словом слоя.

    Находка матрицы подмен `R030` (`ADR-105` п. 15.8): без этой ветви незнакомое имя доезжало
    бы до разбора рода и сваливалось бы в чужое слово формы значения — «нет такой метрики» и
    «значение не по роду» стали бы неразличимы, а разбор строки, которую база приняла
    законной, потерял бы половину чтения.
    """
    doc = _doc_with_reading("spread_bps", Decimal("1.5"))
    строки = doc["readings"]
    assert isinstance(строки, list)
    assert len(строки) == 1
    ряд = строки[0]
    assert isinstance(ряд, dict)
    ряд["name"] = "spread_bpsx"
    with pytest.raises(RiskEventDataError) as поймано:
        carrier.parse_snapshot_document(doc)
    текст = str(поймано.value)
    assert RISK_METRIC_NAME_UNKNOWN in текст, "имя вне реестра названо своим словом"
    assert carrier.RISK_EVENT_VALUE_FORM not in текст, "чужое слово формы не подставляется"


def test_отсутствие_метрики_различимо_от_нуля_в_обе_стороны() -> None:
    src = snapshot(
        spread_bps=reading("spread_bps", None, METRIC_NOT_REACHED, reason="биржа не отвечала")
    )
    doc = carrier.snapshot_to_document(src)
    rows = readings_of(doc)
    assert any(row.get("unit") == METRIC_NOT_REACHED for row in rows)
    back = carrier.parse_snapshot_document(doc)
    recovered = back.metric("spread_bps")
    assert recovered is not None
    assert recovered.value is None
    assert recovered.unit == METRIC_NOT_REACHED


def test_чужой_конверт_лишний_и_отсутствующий_ключи_названы_словами() -> None:
    doc = carrier.snapshot_to_document(snapshot())
    чужой = dict(doc, envelope="risk-snapshot/0")
    with pytest.raises(RiskEventDataError) as конверт:
        carrier.parse_snapshot_document(чужой)
    assert carrier.RISK_EVENT_ENVELOPE_UNKNOWN in str(конверт.value)
    без_ключей = {ключ: значение for ключ, значение in doc.items() if ключ != "readings"}
    with pytest.raises(RiskEventDataError) as пропуск:
        carrier.parse_snapshot_document(без_ключей)
    assert carrier.RISK_EVENT_DOC_KEY_MISSING in str(пропуск.value)
    лишний = dict(doc, подозрительный=1)
    with pytest.raises(RiskEventDataError) as лишок:
        carrier.parse_snapshot_document(лишний)
    assert carrier.RISK_EVENT_DOC_KEY_UNKNOWN in str(лишок.value)


# --- кросс-охраны «код ↔ род» ---------------------------------------------------------------------


def test_порядок_охран_заперт_несуществующий_род_раньше_остального() -> None:
    with pytest.raises(RiskEventSetupError) as поймано:
        carrier.event_to_document(denial_row(), "void")
    assert carrier.RISK_EVENT_RECORD_KIND_UNKNOWN in str(поймано.value)
    # род denial с именованным именем — отказ грамматики кода, **до** требования снимка:
    with pytest.raises(RiskEventDataError) as код:
        carrier.event_to_document(named_row(), EVENT_KIND_DENIAL)
    assert RISK_ROW_EVENT_CODE_SHAPE in str(код.value)
    assert carrier.RISK_EVENT_SNAPSHOT_REQUIRED not in str(код.value)


def test_denial_без_снимка_отказывается_именованным_словом() -> None:
    with pytest.raises(RiskEventDataError) as поймано:
        carrier.event_to_document(denial_row(), EVENT_KIND_DENIAL)
    assert carrier.RISK_EVENT_SNAPSHOT_REQUIRED in str(поймано.value)


def test_именованное_и_relaxation_снимок_не_несут() -> None:
    with pytest.raises(RiskEventDataError) as поймано:
        carrier.event_to_document(named_row(), EVENT_KIND_NAMED, snapshot=snapshot())
    assert carrier.RISK_EVENT_SNAPSHOT_FORBIDDEN in str(поймано.value)


def test_relaxation_без_документа_понижения_и_чужой_документ_названы() -> None:
    with pytest.raises(RiskEventDataError) as нет:
        carrier.event_to_document(denial_row(code="R12"), EVENT_KIND_RELAXATION)
    assert carrier.RISK_EVENT_RELAXATION_REQUIRED in str(нет.value)
    with pytest.raises(RiskEventDataError) as лишок:
        carrier.event_to_document(named_row(), EVENT_KIND_NAMED, relaxation=relaxation_doc())
    assert carrier.RISK_EVENT_RELAXATION_FORBIDDEN in str(лишок.value)


def test_relaxation_с_документом_пишется_и_читается_обратно() -> None:
    row = RiskEventRow(
        ts=STAMP,
        scope="strategy",
        code="R12",
        message="эвристика понижена оператором",
        severity="warn",
        ref_id="instance-ci-t303",
    )
    relaxation = relaxation_doc()
    doc = carrier.event_to_document(row, EVENT_KIND_RELAXATION, relaxation=relaxation)
    view = carrier.parse_event_document(
        doc,
        ts=row.ts,
        scope=row.scope,
        code=row.code,
        message=row.message,
        severity=row.severity,
        ref_id=row.ref_id,
    )
    assert view.kind == EVENT_KIND_RELAXATION
    assert view.relaxation == relaxation
    assert view.snapshot is None


# --- разбор строки базы ---------------------------------------------------------------------------


def test_разбор_полного_denial_ряда_слоем_и_документом() -> None:
    row = denial_row()
    doc = carrier.event_to_document(row, EVENT_KIND_DENIAL, snapshot=snapshot())
    view = carrier.parse_event_document(
        doc,
        ts=row.ts,
        scope=row.scope,
        code=row.code,
        message=row.message,
        severity=row.severity,
        ref_id=row.ref_id,
    )
    assert view.kind == EVENT_KIND_DENIAL
    assert view.row == row
    assert view.snapshot is not None
    assert view.snapshot.metric("spread_bps") is not None
    assert carrier.document_of(view) == doc, "перечитка обязана сойтись с написанным документом"


def test_кривая_строка_базы_названа_словом_а_не_уезжает_читателю() -> None:
    row = denial_row()
    doc = carrier.event_to_document(row, EVENT_KIND_DENIAL, snapshot=snapshot())

    def разбор(испорченный: object, уровень: str = row.severity) -> None:
        carrier.parse_event_document(
            испорченный,
            ts=row.ts,
            scope=row.scope,
            code=row.code,
            message=row.message,
            severity=уровень,
            ref_id=row.ref_id,
        )

    with pytest.raises(RiskDataError) as уровень:
        разбор(doc, уровень="fatal")
    assert RISK_ROW_EVENT_SEVERITY_UNKNOWN in str(
        уровень.value
    ), "домен уровня держит конструктор ряда слоя — испорченная строка называется словом"
    assert isinstance(doc["fields"], dict)
    doc["fields"]["rule"] = 42
    with pytest.raises(RiskEventDataError) as поля:
        carrier.parse_event_document(
            doc,
            ts=row.ts,
            scope=row.scope,
            code=row.code,
            message=row.message,
            severity=row.severity,
            ref_id=row.ref_id,
        )
    assert carrier.RISK_EVENT_FIELDS_SHAPE in str(поля.value)
    with pytest.raises(RiskEventDataError) as форма:
        разбор("не отображение")
    assert carrier.RISK_EVENT_DOC_SHAPE in str(форма.value)


def _readings_named(doc: dict[str, object]) -> list[dict[str, object]]:
    rows = doc["readings"]
    assert isinstance(rows, list)
    out: list[dict[str, object]] = []
    for row in rows:
        assert isinstance(row, dict)
        out.append({str(key): value for key, value in row.items()})
    return out


def _doc_with_reading(
    имя: str, значение: object, единица: str | None = None, причина: str = "замер пробы"
) -> dict[str, object]:
    """Снимок из одной метрики, напечатанный писателем: правится только клетка `value`.

    Единицу берёт реестр слоя (`RISK_ROW_LIMIT_UNIT_MISMATCH` сторожит соответствие метрике),
    отсутствие печатается своей единицей — её подаёт вызов явно.
    """
    единица_ряда = RISK_METRICS[имя].unit if единица is None else единица
    эталон = RiskSnapshot(
        readings={имя: reading(имя, значение, единица_ряда, причина)},
        limits={},
        rule_verdicts=(),
    )
    return carrier.snapshot_to_document(эталон)


#: Род метрики → законное значение ряда (когда у метрики нет домена) и значение чужого рода.
ЗАКОННЫЕ_ПО_ROДУ: dict[str, object] = {
    METRIC_KIND_FLAG: True,
    METRIC_KIND_COUNT: 12,
    METRIC_KIND_AMOUNT: Decimal("10"),
    METRIC_KIND_SIGNED: Decimal("-3"),
    METRIC_KIND_LEVEL: Decimal("1"),
    METRIC_KIND_MOMENT: STAMP,
    METRIC_KIND_TEXT: "замер",
    METRIC_KIND_LIST: ("a", "b"),
}
ЧУЖИЕ_ЗНАЧЕНИЯ: dict[str, object] = {
    METRIC_KIND_FLAG: "истина",
    METRIC_KIND_COUNT: "12",
    METRIC_KIND_AMOUNT: True,
    METRIC_KIND_SIGNED: 7,
    METRIC_KIND_LEVEL: 1,
    METRIC_KIND_MOMENT: STAMP.replace(tzinfo=None),
    METRIC_KIND_TEXT: 5,
    METRIC_KIND_LIST: "одна строка",
}

#: Род → слово, которым половина чтения обязана назвать значение чужого рода.
СЛОВО_ПО_RODU: dict[str, str] = {
    METRIC_KIND_FLAG: carrier.RISK_EVENT_VALUE_FORM,
    METRIC_KIND_COUNT: carrier.RISK_EVENT_VALUE_FORM,
    METRIC_KIND_TEXT: carrier.RISK_EVENT_VALUE_FORM,
    METRIC_KIND_LIST: carrier.RISK_EVENT_VALUE_FORM,
    METRIC_KIND_AMOUNT: carrier.RISK_EVENT_DECIMAL_FORM,
    METRIC_KIND_SIGNED: carrier.RISK_EVENT_DECIMAL_FORM,
    METRIC_KIND_LEVEL: carrier.RISK_EVENT_DECIMAL_FORM,
    METRIC_KIND_MOMENT: carrier.RISK_EVENT_MOMENT_FORM,
}


def _эталон_значения(имя: str, kind: str) -> object:
    """Законное значение ряда: домен метрики важнее родового эталона (`RISK_ROW_DOMAIN_VALUE`)."""
    spec = RISK_METRICS[имя]
    if spec.domain:
        return spec.domain[0]
    return ЗАКОННЫЕ_ПО_ROДУ[kind]


def test_разбор_значения_метрики_по_роду_называет_слово_каждого_рода() -> None:
    """Восемь родов `§6.2` — восемь ветвей разбора, и у каждой своё слово.

    Значение не того рода уедет в `MetricReading` чужим типом, и страница `§9.3` п. 7
    напечатала бы число там, где флаг (`ADR-105` п. 6). Для `amount`/`signed`/`level` и
    `moment` словом рода служит отдельная ветвь (`DECIMAL_FORM`, `MOMENT_FORM`) —
    сопоставление заперто здесь, а не выводится из кода носителя.
    """
    первый_по_роду: dict[str, str] = {}
    for имя, spec in sorted(RISK_METRICS.items()):
        первый_по_роду.setdefault(spec.kind, имя)
    assert set(первый_по_роду) == set(
        СЛОВО_ПО_RODU
    ), f"реестр метрик слоя принёс роды вне закрытого набора: {sorted(первый_по_роду)}"
    for kind, имя in sorted(первый_по_роду.items()):
        эталон = _эталон_значения(имя, kind)
        чужое = ЧУЖИЕ_ЗНАЧЕНИЯ[kind]
        документ = _doc_with_reading(имя, эталон)
        разобранный = carrier.parse_snapshot_document(документ)
        assert разобранный.readings[имя].value == эталон or str(
            разобранный.readings[имя].value
        ) == str(эталон), f"{kind}: эталонное значение не читается обратно"
        ряд = _readings_named(документ)[0]
        ряд["value"] = чужое
        with pytest.raises(RiskEventDataError) as отказ:
            carrier.parse_snapshot_document({**документ, "readings": [ряд]})
        assert СЛОВО_ПО_RODU[kind] in str(отказ.value), f"{kind}: разбор назвал {отказ.value}"
        assert имя in str(отказ.value), f"{kind}: отказ не назвал имя метрики"


def test_ряд_метрики_с_моментом_текстом_отсекает_слой_до_писателя_носителя() -> None:
    """Ветвь `VALUE_FORM` у писателя момента достижима только сквозь охрану ряда.

    `MetricReading.__post_init__` зовёт `check_metric_value`, и текстовый момент отказывает
    слоем (`RISK_ROW_MOMENT_AS_TEXT`) ещё до того, как носитель успеет его напечатать.
    Это названная страховка носителя, а не мёртвая находка: порядок отказов заперт здесь —
    иначе «носитель назвал своё слово» и «слой назвал своё» были бы неразличимы. Слово
    именно `AS_TEXT`, а не `NOT_DATETIME`: находка живого прогона `49563505228` показала,
    что ISO-текст проходил слой и обоих носителей, и отказывала только база (`23514`,
    `ck_risk_events_ts_not_null`) — форма дефекта обязана называться словом слоя
    (`ADR-110`).
    """
    имя = next(имя for имя, spec in sorted(RISK_METRICS.items()) if spec.kind == METRIC_KIND_MOMENT)
    with pytest.raises(RiskDataError) as слой:
        reading(имя, "2026-12-15T00:00:00+00:00", RISK_METRICS[имя].unit, "замер пробы")
    assert RISK_ROW_MOMENT_AS_TEXT in str(слой.value)
    assert имя in str(слой.value)


def test_отсутствие_метрики_обязано_быть_парой_с_причиной_тремя_половинами() -> None:
    """Пара `unit` + причина охраняется одной ветвью, но проба мерит три её половины.

    `§6.2`: отсутствие значения — это `unit=RISK_METRIC_UNMEASURED`/`RISK_METRIC_NOT_REACHED`
    с причиной, а не `null` с единицей. Снять любую половину предиката — значит разрешить
    `null` с чужой единицей или отсутствие без объяснения.
    """
    документ = _doc_with_reading("spread_bps", None, METRIC_UNMEASURED, "брокер молчит")
    ряд = _readings_named(документ)[0]
    assert ряд["value"] is None, "писатель не напечатал отсутствие значением"
    for what, unit, reason in (
        ("единица не из перечня отсутствия", "percent", "брокер молчит"),
        ("причины нет вовсе", METRIC_UNMEASURED, ""),
        ("причина не строка", METRIC_NOT_REACHED, None),
    ):
        ряд["unit"] = unit
        ряд["reason"] = reason
        with pytest.raises(RiskEventDataError) as отказ:
            carrier.parse_snapshot_document({**документ, "readings": [ряд]})
        assert carrier.RISK_EVENT_ABSENCE_FORM in str(
            отказ.value
        ), f"{what}: разбор назвал {отказ.value}"
        assert "spread_bps" in str(отказ.value), f"{what}: отказ не назвал имя метрики"


def test_отказ_базы_при_чтении_строки_и_при_проверке_наличия_названы_одним_словом() -> None:
    """Две точки чтения (`select` строки и пара счётцов) не выезжают с чужим кодом состояния.

    Без ветви разбора `DBAPIError` читатель получил бы сырой `DatabaseError`: страница `§9.3`
    п. 7 упала бы, а не назвала отказ словом носителя.
    """
    session = _ScriptedSession((db_error("42601", "синтаксис запроса к risk_events"),))
    with pytest.raises(RiskEventDataError) as чтение:
        carrier.read_risk_event(as_session(session), uuid.uuid4())
    assert carrier.RISK_EVENT_READ_FAILED in str(чтение.value)
    session2 = _ScriptedSession((db_error("42883", "нет колонки code"),))
    with pytest.raises(RiskEventDataError) as наличие:
        carrier.named_event_present(
            as_session(session2), name=MARGIN_ENABLED_EVENT, scope="global", ref_id=None
        )
    assert carrier.RISK_EVENT_READ_FAILED in str(наличие.value)


def test_род_named_с_кодом_RNN_отказывается_до_вердикта() -> None:
    doc: dict[str, object] = {
        "envelope": EVENT_ENVELOPE,
        "kind": EVENT_KIND_NAMED,
        "fields": {"rule": "R05"},
    }
    with pytest.raises(RiskEventSetupError) as поймано:
        carrier.parse_event_document(
            doc,
            ts=STAMP,
            scope="global",
            code="R05",
            message="выдан код под родом имени",
            severity="warn",
            ref_id=None,
        )
    assert carrier.RISK_EVENT_NAMED_CODE_UNKNOWN in str(поймано.value)


def test_relaxation_кода_который_нельзя_понизить_отказывается_словом_носителя() -> None:
    """Род `relaxation` обязан называть правило из `RELAXABLE_RULE_CODES` (`§6.4`).

    Слово `RISK_EVENT_RECORD_CODE_MISMATCH` было объявлено закрытым перечнем, но ни одна
    ветвь его не выставляла (`ADR-105` раздел 14 п. 2): строка журнала с родом `relaxation`
    и кодом `R05` проходила молча, хотя слоя понижать строгость `R05` не позволяет.
    """
    with pytest.raises(RiskEventDataError) as отказ:
        carrier.event_to_document(
            denial_row(code="R05"), EVENT_KIND_RELAXATION, relaxation=relaxation_doc()
        )
    assert carrier.RISK_EVENT_RECORD_CODE_MISMATCH in str(отказ.value)
    assert "R05" in str(отказ.value)
    # законное понижение того же документа остаётся зелёным — отказывает именно код ряда
    doc = carrier.event_to_document(
        denial_row(code="R12"), EVENT_KIND_RELAXATION, relaxation=relaxation_doc()
    )
    assert doc["kind"] == EVENT_KIND_RELAXATION


def test_relaxation_кода_R05_при_разборе_строки_базы_называется_тем_же_словом() -> None:
    """Половина чтения отказывает тем же словом: база приняла бы такую строку законной."""
    with pytest.raises(RiskEventDataError) as отказ:
        carrier.parse_event_document(
            {
                "envelope": EVENT_ENVELOPE,
                "kind": EVENT_KIND_RELAXATION,
                "fields": {},
                "relaxation": {
                    "code": "R12",
                    "limit_key": "max_spread_bps",
                    "before": "25",
                    "after": "30",
                },
            },
            ts=STAMP,
            scope="user",
            code="R05",
            message="строка, которую база приняла без охраны рода",
            severity="warn",
            ref_id="u-1",
        )
    assert carrier.RISK_EVENT_RECORD_CODE_MISMATCH in str(отказ.value)


def test_документ_denial_содержит_конверт_и_обязательные_ключи() -> None:
    doc = carrier.event_to_document(denial_row(), EVENT_KIND_DENIAL, snapshot=snapshot())
    assert doc["envelope"] == EVENT_ENVELOPE
    for ключ in EVENT_DOC_KEYS:
        if ключ in carrier.EVENT_OPTIONAL_DOC_KEYS and ключ == "relaxation":
            assert ключ not in doc, "denial не несёт документ понижения"
            continue
        assert ключ in doc, f"ключ {ключ} вне напечатанного документа"


# --- публикация ----------------------------------------------------------------------------------


def test_публикация_возвращает_идентификатор_и_сверяет_перечитку() -> None:
    row = named_row()
    doc = carrier.event_to_document(row, EVENT_KIND_NAMED)
    stored = record_from(row, doc)
    session = _ScriptedSession((_Result(ids=(stored.id,)), _Result(record=stored)))
    report = carrier.publish_risk_event(as_session(session), row, EVENT_KIND_NAMED)
    assert report.verdict == carrier.RISK_EVENT_PUBLISHED
    assert report.rowcount == 1
    assert report.event_id == stored.id
    assert session.finished()


def test_отказ_сборки_документа_не_доходит_до_базы() -> None:
    session = _ScriptedSession(())
    with pytest.raises(RiskEventDataError):
        carrier.publish_risk_event(as_session(session), denial_row(), EVENT_KIND_DENIAL)
    assert session.statements == []


def test_оператор_вернул_не_одну_строку_и_идентификатор_без_значения_разные_слова() -> None:
    row = named_row()
    session = _ScriptedSession((_Result(),))
    with pytest.raises(RiskEventDataError) as ноль:
        carrier.publish_risk_event(as_session(session), row, EVENT_KIND_NAMED)
    assert carrier.RISK_EVENT_PUBLISH_COUNT_DIVERGED in str(ноль.value)
    session2 = _ScriptedSession((_Result(ids=(None,)),))
    with pytest.raises(RiskEventDataError) as идент:
        carrier.publish_risk_event(as_session(session2), row, EVENT_KIND_NAMED)
    assert carrier.RISK_EVENT_ID_NOT_RETURNED in str(идент.value)


def test_строка_не_найдена_после_вставки_и_разошлась_при_перечитке_разные_слова() -> None:
    row = named_row()
    session = _ScriptedSession((_Result(ids=(uuid.uuid4(),)), _Result()))
    with pytest.raises(RiskEventDataError) as vanish:
        carrier.publish_risk_event(as_session(session), row, EVENT_KIND_NAMED)
    assert carrier.RISK_EVENT_ROW_VANISHED in str(vanish.value)
    doc = carrier.event_to_document(row, EVENT_KIND_NAMED)
    altered = record_from(row, doc)
    altered.message = row.message + " (переписано)"
    session2 = _ScriptedSession((_Result(ids=(altered.id,)), _Result(record=altered)))
    with pytest.raises(RiskEventDataError) as mismatch:
        carrier.publish_risk_event(as_session(session2), row, EVENT_KIND_NAMED)
    assert carrier.RISK_EVENT_REREAD_MISMATCH in str(mismatch.value)


def test_разбор_отказа_база_имена_охран_и_чужой_код_состояния() -> None:
    row = named_row()
    session = _ScriptedSession(
        (db_error("23514", "violates check constraint", RISK_EVENT_SEVERITY_CHECK_NAME),)
    )
    with pytest.raises(RiskEventDataError) as поймано:
        carrier.publish_risk_event(as_session(session), row, EVENT_KIND_NAMED)
    text = str(поймано.value)
    assert carrier.RISK_EVENT_CONSTRAINT_VIOLATION in text
    assert RISK_EVENT_SEVERITY_CHECK_NAME in text
    session2 = _ScriptedSession((db_error("23514", "violates", "ck_чего_то_другого"),))
    with pytest.raises(RiskEventDataError) as чужая:
        carrier.publish_risk_event(as_session(session2), row, EVENT_KIND_NAMED)
    assert carrier.RISK_EVENT_CONSTRAINT_UNRECOGNIZED in str(чужая.value)
    session3 = _ScriptedSession((db_error("42501", "insufficient privilege"),))
    with pytest.raises(RiskEventDataError) as права:
        carrier.publish_risk_event(as_session(session3), row, EVENT_KIND_NAMED)
    assert carrier.RISK_EVENT_WRITE_FAILED in str(права.value)


def test_охраны_журнала_знакомые_носителю_это_имена_из_модели() -> None:
    assert frozenset({RISK_EVENT_SEVERITY_CHECK_NAME, RISK_EVENT_CODE_CHECK_NAME}) == (
        carrier.RISK_EVENT_GUARD_NAMES
    )


# --- чтение и наличие ---------------------------------------------------------------------------


def test_чтение_строки_разбирается_а_испорченный_конверт_назван() -> None:
    row = named_row()
    doc = carrier.event_to_document(row, EVENT_KIND_NAMED)
    stored = record_from(row, doc)
    session = _ScriptedSession((_Result(record=stored),))
    view = carrier.read_risk_event(as_session(session), stored.id)
    assert view.row == row
    assert carrier.document_of(view) == doc
    broken = record_from(row, {"envelope": "risk-event/9"})
    session2 = _ScriptedSession((_Result(record=broken),))
    with pytest.raises(RiskEventDataError) as поймано:
        carrier.read_risk_event(as_session(session2), broken.id)
    assert carrier.RISK_EVENT_ENVELOPE_UNKNOWN in str(поймано.value)


def test_наличие_именованного_события_отвечает_пара_счетов() -> None:
    session = _ScriptedSession((_Result(scalar=2), _Result(scalar=True)))
    flag, total = carrier.named_event_present(
        as_session(session),
        name=MARGIN_ENABLED_EVENT,
        scope="strategy",
        ref_id="instance-ci-t303",
    )
    assert flag is True
    assert total == 2
    session2 = _ScriptedSession((_Result(scalar=0), _Result(scalar=False)))
    flag2, total2 = carrier.named_event_present(
        as_session(session2),
        name=MARGIN_ENABLED_EVENT,
        scope="strategy",
        ref_id="instance-ci-t303",
    )
    assert flag2 is False
    assert total2 == 0
    session3 = _ScriptedSession((_Result(scalar=1), _Result(scalar=False)))
    with pytest.raises(RiskEventDataError) as разошлись:
        carrier.named_event_present(
            as_session(session3),
            name=MARGIN_ENABLED_EVENT,
            scope="strategy",
            ref_id="instance-ci-t303",
        )
    assert carrier.RISK_EVENT_PRESENCE_COUNT_DIVERGED in str(разошлись.value)


def test_вымышленное_имя_проверяется_до_базы() -> None:
    session = _ScriptedSession(())
    with pytest.raises(RiskEventSetupError) as поймано:
        carrier.named_event_present(as_session(session), name="margin_maybe", scope="global")
    assert carrier.RISK_EVENT_NAMED_CODE_UNKNOWN in str(поймано.value)
    assert session.statements == []
    with pytest.raises(RiskEventSetupError) as уровень:
        carrier.named_event_present(as_session(session), name=MARGIN_ENABLED_EVENT, scope="cosmic")
    assert RISK_ROW_EVENT_SCOPE_UNKNOWN in str(уровень.value)


def test_named_event_row_проверяет_имя_раньше_конструктора_ряда() -> None:
    row, kind = carrier.named_event_row(
        MARGIN_ENABLED_EVENT, ts=STAMP, scope="global", message="подтверждение маржи"
    )
    assert kind == EVENT_KIND_NAMED
    assert row.code == MARGIN_ENABLED_EVENT
    with pytest.raises(RiskEventSetupError) as поймано:
        carrier.named_event_row("R05", ts=STAMP, scope="global", message="код вместо имени")
    assert carrier.RISK_EVENT_NAMED_CODE_UNKNOWN in str(поймано.value)


# --- закрытые перечни и чистота ------------------------------------------------------------------


def _слова_выставленные_ветвью(tree: ast.Module, prefixes: tuple[str, ...]) -> set[str]:
    """Имена слов отказа, которые носитель реально выставляет: `raise`, `return`, аргумент вызова.

    Подсчёт вхождений в текст файла для этой цели не годится (`ADR-105` раздел 14 п. 2):
    объявление константы и запись в закрытый перечень уже дают два вхождения, поэтому
    объявленное, но никем не выставляемое слово оставалось зелёным.
    """
    выставлено: set[str] = set()
    for node in ast.walk(tree):
        корни: list[ast.expr] = []
        if isinstance(node, ast.Raise) and node.exc is not None:
            корни = [node.exc]
        elif isinstance(node, ast.Return) and node.value is not None:
            корни = [node.value]
        elif isinstance(node, ast.Call):
            корни = [*node.args, *(kw.value for kw in node.keywords)]
        for корень in корни:
            for inner in ast.walk(корень):
                if isinstance(inner, ast.Name) and inner.id.startswith(prefixes):
                    выставлено.add(inner.id)
    return выставлено


def test_каждое_слово_отказа_выставлено_ветвью_а_вердикт_публикации_один() -> None:
    выставлено = _слова_выставленные_ветвью(_TREE, ("RISK_EVENT_", "RISK_ROW_"))
    for word in carrier.RISK_EVENT_REFUSALS:
        assert word.isupper(), word
        assert word in выставлено, f"слово {word} объявлено, но ни одной ветвью не выставлено"
    assert (
        set(carrier.RISK_EVENT_LAYER_REFUSALS) <= выставлено
    ), "переиспользованные слоем слова обязан выставлять хотя бы один `raise` носителя"
    assert carrier.RISK_EVENT_VERDICTS == (carrier.RISK_EVENT_PUBLISHED,)
    assert set(carrier.EVENT_RECORD_KINDS) == {
        EVENT_KIND_DENIAL,
        EVENT_KIND_NAMED,
        EVENT_KIND_RELAXATION,
    }
    assert frozenset(carrier.ABSENCE_UNITS) == {METRIC_UNMEASURED, METRIC_NOT_REACHED}


def test_носитель_журнала_не_содержит_глаголов_правки_и_SQL_операторов() -> None:
    """Права append-only держит база, а намерение — отсутствие у носителя update/delete."""
    запрещённые_методы = {"commit", "flush", "now", "utcnow", "today"}
    for node in ast.walk(_TREE):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute):
                assert (
                    func.attr not in запрещённые_методы
                ), f"носитель вызывает запрещённый метод {func.attr}"
            if isinstance(func, ast.Name):
                assert func.id not in {
                    "update",
                    "delete",
                }, "для append-only отношения у носителя не должно быть ни update, ни delete"
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            head = node.value.strip().upper()
            assert not head.startswith(
                ("CREATE ", "ALTER ", "DROP ", "GRANT ", "REVOKE ", "UPDATE ", "DELETE FROM")
            ), f"носитель содержит SQL-оператор {head[:24]!r}"


def test_номинал_документа_заперт_константами() -> None:
    assert EVENT_ENVELOPE == "risk-event/1"
    assert SNAPSHOT_ENVELOPE == "risk-snapshot/1"
    assert {"envelope", "kind", "fields"} <= set(EVENT_DOC_KEYS)
