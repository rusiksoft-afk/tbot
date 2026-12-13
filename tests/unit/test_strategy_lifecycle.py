"""Поведение жизненного цикла экземпляра стратегии (`T-402` срез `R2`, `ADR-091`).

Проверки делятся на семь наборов:

- **домены и правила перехода** — девять состояний `§4.7`, три контура `§2.4` (их написание
  читается из `Contour`, а не из второго перечня), закрытые роды ленты и правило на каждый род;
  переход, которого в таблице нет, отвергается словом, а не молчанием;
- **правило `REQ-strategy-engine-01`** — правка параметров работающей (`running`/`armed` по коду
  `R04`) стратегии запрещена; порядок «перевод в `paused` → новая версия параметров → запуск»
  проверяется как порядок ленты, а не как рекомендация;
- **два носителя и `R29`** — лента событий обязана ссылаться на **опубликованную** версию
  параметров, каталоги двух носителей не имеют права пересекаться, а расхождение «лента называет
  версию, которой нет в каталоге» называется словом `R29 PARAMS_HASH_MISMATCH`;
- **контур (`REQ-arch-05`, `AC-arch-07`)** — смена контура отделена от версии параметров, требует
  TOTP и отвергается у живого экземпляра, а вход в `production` измеряется гейтом `REQ-arch-06` с **двумя**
  независимыми счётами дней;
- **лента как единственный носитель состояния** — состояние нигде не хранится и пересчитывается
  свёрткой; добавить можно только следующую запись; подмена клетки меняет отпечаток и имя файла;
  пропуск записи, незавершённая публикация, чужой экземпляр и rewind времени называются находками;
- **сводки** — счётчики свёртки вторые по отношению друг к другу, дни контура считаются по
  запускам этого контура, порог `REQ-arch-06` по умолчанию — 3 и 10;
- **гигиена слоя** — ни базы, ни HTTP, ни времени машины, ни `Decimal`/`float` в слое; иерархия
  отказов разделена (отказ операции отличается от сломанной предпосылки), а каждое слово отказа
  используется в слое не один раз.

Числа `§11.3` и числа площадки в этом файле не используются намеренно: гейт `REQ-arch-06`
измеряется только числом прогонов и числом суток контура.
"""

from __future__ import annotations

import ast
import dataclasses
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Final

import pytest

from packages.common.config import Contour
from packages.identity.audit import AUDIT_ACTIONS, validate_details
from packages.strategy_engine import lifecycle as lc
from packages.strategy_engine.contract import StrategyContractError
from packages.strategy_engine.params import (
    PARAMS_SCHEMA,
    StrategyConfig,
    StrategyParamsSetupError,
    config_versions,
    parse_params,
    write_config,
)

UID: Final = "strategy-ta-0001"
OTHER_UID: Final = "strategy-ta-0002"
CREATED_AT: Final = datetime(2026, 12, 9, 6, 0, tzinfo=UTC)
DAY: Final = timedelta(days=1)

#: Закрытый перечень имён журнала, которые слой обязан назвать при публикации записи ленты.
#: Сверяется с `AUDIT_ACTIONS` контрактом; здесь — что именно какой род ленты называет. Роды
#: `created`, `params_version` и шесть родов смены состояния получили имена дополнением к
#: редакции 1.0 §8.7 (решение заказчика от 12.12.2026, пакет `30838030-e0ee-461e-9c82-8f21e66bae20`,
#: ответ `add_contour_changed`, выбор `contour_plus_tape`; `ADR-094`).
AUDIT_BY_KIND: Final[dict[str, str]] = {
    "started": lc.AUDIT_STARTED,
    "paused": lc.AUDIT_PAUSED,
    "stopped": lc.AUDIT_STOPPED,
    "contour_change": lc.AUDIT_CONTOUR_CHANGED,
    "params_version": lc.AUDIT_PARAMS_VERSION_BUMPED,
    "created": lc.AUDIT_TAPE_APPENDED,
    "admitted": lc.AUDIT_STATE_CHANGED,
    "archived": lc.AUDIT_STATE_CHANGED,
    "risk_blocked": lc.AUDIT_STATE_CHANGED,
    "faulted": lc.AUDIT_STATE_CHANGED,
    "quarantined": lc.AUDIT_STATE_CHANGED,
    "released": lc.AUDIT_STATE_CHANGED,
}

#: Роды ленты с одиночной строкой журнала читаются у носителя: второй список того же свойства
#: разошёлся бы с правилом и перестал бы что-либо измерять.
AUDIT_TAPE_ONLY_KINDS: Final[tuple[str, ...]] = lc.AUDIT_TAPE_ONLY_KINDS


def declared_params(**overrides: object) -> dict[str, object]:
    """Полный объявленный набор параметров формы `strategy-params/1` (носитель — `ADR-087`)."""
    base: dict[str, object] = {
        "mode": "trend",
        "signal_timeframe": "15MIN",
        "execution_timeframe": "5MIN",
        "ema_fast": 12,
        "ema_slow": 26,
        "rsi_period": 14,
        "macd": {"fast": 12, "slow": 26, "signal_period": 9},
        "bb_period": 20,
        "bb_dev": Decimal("2"),
        "atr_period": 14,
        "stop_loss_pct": Decimal("1.5"),
        "take_profit_pct": Decimal("3"),
        "trail_atr_mult": Decimal("2.5"),
        "stop_execution": "broker_stop_order",
    }
    base.update(overrides)
    return base


def config_of(
    *, uid: str = UID, created_at: datetime = CREATED_AT, **overrides: object
) -> StrategyConfig:
    return StrategyConfig(
        strategy_uid=uid,
        created_at=created_at,
        params=parse_params(
            kind="ta", params_schema=PARAMS_SCHEMA, declared=declared_params(**overrides)
        ),
    )


@dataclass
class Carrier:
    """Два носителя значения: каталог версий параметров (`ADR-087`) и каталог ленты (`ADR-091`)."""

    configs: Path
    events: Path


def carrier_of(tmp_path: Path, *, uids: tuple[str, ...] = (UID,)) -> Carrier:
    """Каталоги носителей создаёт проверка: оба слоя отказывают, если каталога нет."""
    configs = tmp_path / "strategy-configs"
    events = tmp_path / "strategy-events"
    for uid in uids:
        (configs / uid).mkdir(parents=True, exist_ok=True)
        (events / uid).mkdir(parents=True, exist_ok=True)
    return Carrier(configs=configs, events=events)


def publish(
    carrier: Carrier, *, uid: str = UID, created_at: datetime = CREATED_AT, **overrides: object
) -> str:
    digest = config_of(uid=uid, created_at=created_at, **overrides).digest
    write_config(carrier.configs, config_of(uid=uid, created_at=created_at, **overrides))
    return digest


class Tape:
    """Построение ленты штатными планировщиками: после каждой записи состояние пересчитывается.

    Каждое состояние после каждого шага проверяется свёрткой, поэтому «носитель и планировщик
    расходятся» ловится любым набором проверок, а не только проверками свёртки.
    """

    def __init__(self, carrier: Carrier) -> None:
        self.carrier = carrier
        self.events: list[lc.StrategyEvent] = []
        self.facts: lc.InstanceFacts

    def create(
        self,
        *,
        digest: str,
        contour: object = Contour.SANDBOX.value,
        at: datetime = CREATED_AT,
        uid: str = UID,
    ) -> None:
        event = lc.plan_creation(
            strategy_uid=uid,
            strategy_kind="ta",
            contour=contour,
            params_digest=digest,
            config_root=self.carrier.configs,
            events_root=self.carrier.events,
            now_utc=at,
        )
        self._append(event)

    def step(self, kind: str, *, at: datetime, totp: bool = False) -> None:
        self._append(
            lc.plan_state_change(
                self.facts, self.events, kind=kind, now_utc=at, totp_confirmed=totp
            )
        )

    def params(self, digest: str, *, at: datetime) -> None:
        self._append(
            lc.plan_params_version(
                self.facts,
                self.events,
                new_digest=digest,
                config_root=self.carrier.configs,
                now_utc=at,
            )
        )

    def contour(
        self,
        target: str,
        *,
        at: datetime,
        totp: bool = True,
        runs: int = lc.MIN_GATE_BACKTEST_RUNS,
        days_measured: int | None = None,
    ) -> None:
        measured = days_measured
        if measured is None:
            measured = lc.paper_days_in_contour(
                self.events, contour=Contour.PAPER.value, now_utc=at
            )
        self._append(
            lc.plan_contour_change(
                self.facts,
                self.events,
                target_contour=target,
                totp_confirmed=totp,
                backtest_run_count=runs,
                paper_days_measured=measured,
                now_utc=at,
            )
        )

    def add(self, event: lc.StrategyEvent) -> None:
        """Добавить запись, собранную вне планировщика: так проверяются отказы свёртки."""
        self._append(event)

    def _append(self, event: lc.StrategyEvent) -> None:
        lc.append_event(self.carrier.events, event)
        self.events = list(lc.read_events(self.carrier.events, event.strategy_uid))
        self.facts = lc.fold_instance(self.events)


def running_tape(tmp_path: Path, *, contour: object = Contour.SANDBOX.value) -> Tape:
    """Черновик → допуск → запуск: экземпляр в состоянии `running` на опубликованной версии."""
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    tape = Tape(carrier)
    tape.create(digest=digest, contour=contour)
    tape.step("admitted", at=CREATED_AT + timedelta(minutes=5))
    tape.step("started", at=CREATED_AT + timedelta(minutes=10))
    return tape


def paper_tape(tmp_path: Path) -> Tape:
    """Экземпляр в контуре `paper`, торговавший десять суток и остановленный."""
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    tape = Tape(carrier)
    tape.create(digest=digest, contour=Contour.PAPER.value)
    tape.step("admitted", at=CREATED_AT + timedelta(minutes=5))
    tape.step("started", at=CREATED_AT + timedelta(days=1))
    tape.step("paused", at=CREATED_AT + timedelta(days=11, minutes=1))
    return tape


# --- домены и правила перехода ---------------------------------------------------------------


def test_домен_состояний_это_девять_значений_из_тз() -> None:
    assert lc.INSTANCE_STATES == (
        "draft",
        "armed",
        "running",
        "paused",
        "stopped",
        "blocked_by_risk",
        "error",
        "quarantined",
        "archived",
    )
    assert len(lc.INSTANCE_STATES) == lc.MIN_INSTANCE_STATES == 9


def test_контуры_читаются_из_Contour_а_не_из_второго_перечня() -> None:
    assert tuple(member.value for member in Contour) == lc.CONTOURS
    assert set(lc.CONTOURS) == {"sandbox", "paper", "production"}


def test_работающими_названы_running_и_armed_по_коду_R04(tmp_path: Path) -> None:
    assert lc.RUNNING_STATES == ("running", "armed")
    tape = running_tape(tmp_path)
    lc.require_running(tape.facts)
    tape.step("paused", at=CREATED_AT + timedelta(hours=1))
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        lc.require_running(tape.facts)
    assert "R04 STRATEGY_NOT_RUNNING" in str(excinfo.value)
    tape.step("stopped", at=CREATED_AT + timedelta(hours=2))
    with pytest.raises(lc.StrategyTransitionRefused):
        lc.require_running(tape.facts, where="отправка заявки")


def test_подвешенные_состояния_это_три_значения_разбора_оператором() -> None:
    assert lc.SUSPENDED_STATES == ("blocked_by_risk", "error", "quarantined")
    assert set(lc.SUSPENDED_STATES) <= set(lc.INSTANCE_STATES)


def test_роды_ленты_замкнуты_и_у_каждого_есть_правило() -> None:
    assert set(lc.EVENT_KINDS) == set(lc.TRANSITION_RULES)
    for kind, rule in lc.TRANSITION_RULES.items():
        assert rule.kind == kind
        assert rule.to_state == "__same__" or rule.to_state in lc.INSTANCE_STATES
        assert set(rule.from_states) <= set(lc.INSTANCE_STATES)
        assert (
            rule.basis.startswith("§") or rule.basis.startswith("`") or rule.basis.startswith("R")
        )


def test_каждое_состояние_достижимо_правилом_и_каждое_кроме_архива_имеет_выход() -> None:
    reachable = {
        rule.to_state for rule in lc.TRANSITION_RULES.values() if rule.to_state != "__same__"
    }
    assert reachable == set(lc.INSTANCE_STATES)
    outgoing = {state for rule in lc.TRANSITION_RULES.values() for state in rule.from_states}
    assert set(lc.INSTANCE_STATES) - outgoing == set(lc.TERMINAL_STATES)
    assert lc.TERMINAL_STATES == ("archived",)


@pytest.mark.parametrize("kind", sorted(lc.EVENT_KINDS))
def test_каждый_род_ленты_достижим_штатной_операцией(tmp_path: Path, kind: str) -> None:
    """Недостижимый род — то же самое, что снятая ветвь: его запрет нечем проверить."""
    if kind == "params_version":
        tape = running_tape(tmp_path)
        tape.step("paused", at=CREATED_AT + timedelta(hours=1))
        tape.params(
            publish(
                tape.carrier, created_at=CREATED_AT + timedelta(hours=1), stop_loss_pct=Decimal("3")
            ),
            at=CREATED_AT + timedelta(hours=1, minutes=30),
        )
        assert tape.facts.params_versions == 1
        return
    if kind == "contour_change":
        tape = paper_tape(tmp_path)
        tape.contour(Contour.PRODUCTION.value, at=CREATED_AT + timedelta(days=12))
        assert tape.facts.contour == Contour.PRODUCTION.value
        return
    if kind == "released":
        tape = running_tape(tmp_path)
        tape.step("risk_blocked", at=CREATED_AT + timedelta(hours=1))
        tape.step("released", at=CREATED_AT + timedelta(hours=2), totp=True)
        assert tape.facts.state == "paused"
        return
    tape = running_tape(tmp_path)
    if kind == "created":
        assert tape.events[0].kind == "created"
    if kind in ("admitted", "started"):
        assert tape.facts.state == "running"
    elif kind == "quarantined":
        tape.step("quarantined", at=CREATED_AT + timedelta(hours=1))
        assert tape.facts.state == "quarantined"
    elif kind == "faulted":
        tape.step("faulted", at=CREATED_AT + timedelta(hours=1))
        assert tape.facts.state == "error"
    elif kind == "risk_blocked":
        tape.step("risk_blocked", at=CREATED_AT + timedelta(hours=1))
        assert tape.facts.state == "blocked_by_risk"
    elif kind == "paused":
        tape.step("paused", at=CREATED_AT + timedelta(hours=1))
        assert tape.facts.state == "paused"
    elif kind == "stopped":
        tape.step("stopped", at=CREATED_AT + timedelta(hours=1))
        assert tape.facts.state == "stopped"
    elif kind == "archived":
        tape.step("stopped", at=CREATED_AT + timedelta(hours=1))
        tape.step("archived", at=CREATED_AT + timedelta(hours=2))
        assert tape.facts.state == "archived"


def test_переход_вне_правила_отвергается_словом_a_ne_molchaniem(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    tape.step("paused", at=CREATED_AT + timedelta(hours=1))
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        tape.step("started", at=CREATED_AT + timedelta(hours=2))
    assert lc.REFUSAL_TRANSITION in str(excinfo.value)
    assert tape.facts.state == "paused"


@pytest.mark.parametrize("state", ["running", "armed"])
def test_правка_параметров_работающей_стратегии_запрещена(tmp_path: Path, state: str) -> None:
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    tape = Tape(carrier)
    tape.create(digest=digest)
    tape.step("admitted", at=CREATED_AT + timedelta(minutes=5))
    if state == "running":
        tape.step("started", at=CREATED_AT + timedelta(minutes=10))
    assert tape.facts.state == state
    new_digest = publish(
        carrier, created_at=CREATED_AT + timedelta(hours=1), stop_loss_pct=Decimal("2")
    )
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        tape.params(new_digest, at=CREATED_AT + timedelta(hours=2))
    assert lc.REFUSAL_PARAM_PAUSE in str(excinfo.value)
    assert tape.facts.params_hash == digest


@pytest.mark.parametrize("state", ["draft", "paused"])
def test_новая_версия_параметров_законна_у_остановленной(tmp_path: Path, state: str) -> None:
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    tape = Tape(carrier)
    tape.create(digest=digest)
    if state == "paused":
        tape.step("admitted", at=CREATED_AT + timedelta(minutes=5))
        tape.step("started", at=CREATED_AT + timedelta(minutes=10))
        tape.step("paused", at=CREATED_AT + timedelta(minutes=20))
    new_digest = publish(
        carrier, created_at=CREATED_AT + timedelta(hours=1), stop_loss_pct=Decimal("2")
    )
    tape.params(new_digest, at=CREATED_AT + timedelta(hours=2))
    assert tape.facts.state == state
    assert tape.facts.params_hash == new_digest
    assert tape.facts.version == 2


def test_порядок_перевод_в_paused_затем_версия_затем_запуск_это_порядок_ленты(
    tmp_path: Path,
) -> None:
    tape = running_tape(tmp_path)
    at = CREATED_AT + timedelta(hours=1)
    tape.step("paused", at=at)
    tape.params(
        publish(tape.carrier, created_at=at, take_profit_pct=Decimal("5")),
        at=at + timedelta(minutes=1),
    )
    tape.step("started", at=at + timedelta(minutes=2))
    assert [event.kind for event in tape.events] == [
        "created",
        "admitted",
        "started",
        "paused",
        "params_version",
        "started",
    ]
    assert tape.facts.state == "running"
    assert tape.facts.version == 2
    assert tape.facts.params_versions == 1


def test_отказ_называет_основание_правила(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        tape.params(
            publish(tape.carrier, created_at=CREATED_AT + timedelta(hours=9), atr_period=21),
            at=CREATED_AT,
        )
    assert "REQ-strategy-engine-01" in str(excinfo.value)


@pytest.mark.parametrize("kind", sorted(lc.EVENT_KINDS))
def test_у_подвешенного_экземпляра_запрещены_переходы_кроме_разбора(
    tmp_path: Path, kind: str
) -> None:
    """Ни одно состояние не выглядит «все разрешения сняты»: у каждого состояния есть свой отказ."""
    tape = running_tape(tmp_path)
    tape.step("risk_blocked", at=CREATED_AT + timedelta(hours=1))
    assert tape.facts.state == "blocked_by_risk"
    allowed = lc.TRANSITION_RULES[kind].from_states
    if "blocked_by_risk" in allowed:
        return
    with pytest.raises(lc.StrategyTransitionRefused):
        tape.step(kind, at=CREATED_AT + timedelta(hours=2), totp=True)
    assert tape.facts.state == "blocked_by_risk"


# --- два носителя и `R29` --------------------------------------------------------------------


def test_версия_обязана_быть_опубликованной_до_записи_в_ленту(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    tape.step("paused", at=CREATED_AT + timedelta(hours=1))
    unpublished = config_of(created_at=CREATED_AT + timedelta(hours=1), atr_period=21).digest
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        tape.params(unpublished, at=CREATED_AT + timedelta(hours=2))
    assert lc.REFUSAL_PARAM_NOT_PUBLISHED in str(excinfo.value)
    assert tape.facts.version == 1


def test_совпавшая_версия_отвергается_отдельным_словом(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    tape.step("paused", at=CREATED_AT + timedelta(hours=1))
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        tape.params(tape.facts.params_hash, at=CREATED_AT + timedelta(hours=2))
    assert lc.REFUSAL_PARAM_UNCHANGED in str(excinfo.value)


@pytest.mark.parametrize("mode", ["same", "config_inside", "events_inside"])
def test_каталоги_двух_носителей_не_имеют_права_пересекаться(tmp_path: Path, mode: str) -> None:
    carrier = carrier_of(tmp_path)
    if mode == "same":
        with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo:
            lc.assert_carrier_roots_distinct(carrier.configs, carrier.configs)
    elif mode == "config_inside":
        (carrier.configs / "strategy-events").mkdir()
        with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo:
            lc.assert_carrier_roots_distinct(carrier.configs, carrier.configs / "strategy-events")
    else:
        (carrier.events / "strategy-configs").mkdir()
        with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo:
            lc.assert_carrier_roots_distinct(carrier.events / "strategy-configs", carrier.events)
    assert lc.REFUSAL_CARRIER_COLLIDE in str(excinfo.value)


def test_лента_внутри_каталога_конфигурации_сделала_бы_его_нечитаемым(tmp_path: Path) -> None:
    """Основание проверки носителей — физика, а не запрет: каталог версии отвергает посторонний файл."""
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    event = lc.plan_creation(
        strategy_uid=UID,
        strategy_kind="ta",
        contour=Contour.SANDBOX.value,
        params_digest=digest,
        config_root=carrier.configs,
        events_root=carrier.events,
        now_utc=CREATED_AT,
    )
    # физика: каталог версии отвергает посторонний файл, поэтому лента не имеет права лежать внутри
    target = carrier.configs / UID / event.file_name
    target.write_text(lc.event_text(event), encoding="utf-8")
    with pytest.raises(StrategyParamsSetupError) as excinfo:
        config_versions(carrier.configs, UID)
    assert "посторонний файл" in str(excinfo.value)
    with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo2:
        lc.plan_creation(
            strategy_uid=UID,
            strategy_kind="ta",
            contour=Contour.SANDBOX.value,
            params_digest=digest,
            config_root=carrier.configs,
            events_root=carrier.configs,
            now_utc=CREATED_AT,
        )
    assert lc.REFUSAL_CARRIER_COLLIDE in str(excinfo2.value)
    with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo3:
        lc.assert_carrier_roots_distinct(carrier.events, carrier.events / UID)
    assert lc.REFUSAL_CARRIER_COLLIDE in str(excinfo3.value)


def test_сверка_с_каталогом_версий_называет_R29(tmp_path: Path) -> None:
    carrier = carrier_of(tmp_path, uids=(UID, OTHER_UID))
    foreign = publish(carrier, uid=OTHER_UID, created_at=CREATED_AT, atr_period=21)
    tape = Tape(carrier)
    tape.create(digest=publish(carrier))
    tampered = dataclasses.replace(
        tape.events[0],
        seq=2,
        kind="params_version",
        recorded_at=CREATED_AT + timedelta(hours=1),
        state="draft",
        state_prev="draft",
        version=2,
        params_hash=foreign,
        params_hash_prev=tape.events[0].params_hash,
    )
    tape.add(tampered)
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        lc.reconcile_params(tape.facts, config_root=carrier.configs)
    assert "R29 PARAMS_HASH_MISMATCH" in str(excinfo.value)


def test_свёртка_считает_историю_версий_двумя_счётами(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    tape.step("paused", at=CREATED_AT + timedelta(hours=1))
    tape.params(
        publish(tape.carrier, created_at=CREATED_AT + timedelta(hours=1), atr_period=21),
        at=CREATED_AT + timedelta(hours=2),
    )
    assert len(tape.facts.params_history) == tape.facts.params_versions + 1
    lc.reconcile_params(tape.facts, config_root=tape.carrier.configs)


def test_повтор_того_же_отпечатка_законен_как_новая_версия(tmp_path: Path) -> None:
    """Откат значений новой версией законен: различаются версии, а не байты (`R29` про версии)."""
    tape = running_tape(tmp_path)
    first = tape.facts.params_hash
    tape.step("paused", at=CREATED_AT + timedelta(hours=1))
    tape.params(
        publish(tape.carrier, created_at=CREATED_AT + timedelta(hours=1), atr_period=21),
        at=CREATED_AT + timedelta(hours=2),
    )
    tape.params(first, at=CREATED_AT + timedelta(hours=3))
    assert tape.facts.version == 3
    assert tape.facts.params_hash == first
    lc.reconcile_params(tape.facts, config_root=tape.carrier.configs)


def test_расхождение_двух_счётов_истории_собирается_списком(tmp_path: Path) -> None:
    carrier = carrier_of(tmp_path, uids=(UID, OTHER_UID))
    tape = Tape(carrier)
    tape.create(digest=publish(carrier))
    foreign = publish(
        carrier, uid=OTHER_UID, created_at=CREATED_AT + timedelta(hours=5), atr_period=33
    )
    # отпечаток чужого экземпляра в этой ленте: `R29`; счёт истории при этом сходится
    tampered = dataclasses.replace(
        tape.events[0],
        seq=2,
        kind="params_version",
        recorded_at=CREATED_AT + timedelta(hours=1),
        state="draft",
        state_prev="draft",
        version=2,
        params_hash=foreign,
        params_hash_prev=tape.events[0].params_hash,
    )
    assert tape.events[0].params_hash in lc.published_digests(carrier.configs, UID)
    assert foreign not in lc.published_digests(carrier.configs, UID)
    tape.add(tampered)
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        lc.reconcile_params(tape.facts, config_root=carrier.configs)
    assert "R29 PARAMS_HASH_MISMATCH" in str(excinfo.value)


# --- контур: `REQ-arch-05`, `AC-arch-07`, `REQ-arch-06` --------------------------------------


def test_контур_фиксируется_при_создании_и_не_попадает_в_документ_параметров(
    tmp_path: Path,
) -> None:
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    tape = Tape(carrier)
    tape.create(digest=digest, contour=Contour.PRODUCTION.value)
    assert tape.facts.contour == Contour.PRODUCTION.value
    config_file = next((carrier.configs / UID).iterdir())
    payload = json.dumps(json.loads(config_file.read_text(encoding="utf-8")))
    assert "contour" not in payload
    assert "contour" in lc.INSTANCE_KEYS


@pytest.mark.parametrize(
    "state",
    [
        "running",
        "armed",
        "paused",
        "stopped",
        "draft",
        "blocked_by_risk",
        "error",
        "quarantined",
        "archived",
    ],
)
def test_смена_контура_живого_или_подвешенного_экземпляра_отвергается(
    tmp_path: Path, state: str
) -> None:
    """`AC-arch-07`: «тихий» переход запрещён; законны только `draft`, `paused`, `stopped`."""
    tape = _tape_at_state(tmp_path, state)
    target = (
        Contour.PAPER.value
        if tape.facts.contour != Contour.PAPER.value
        else Contour.PRODUCTION.value
    )
    if state in lc.CONTOUR_CHANGE_STATES:
        return
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        lc.plan_contour_change(
            tape.facts,
            tape.events,
            target_contour=target,
            totp_confirmed=True,
            backtest_run_count=lc.MIN_GATE_BACKTEST_RUNS,
            paper_days_measured=0,
            now_utc=CREATED_AT + timedelta(days=30),
        )
    assert lc.REFUSAL_CONTOUR_STATE in str(excinfo.value)


def _tape_at_state(tmp_path: Path, state: str) -> Tape:
    """Пройти лентой в названное состояние; переходы, которых в таблице нет, не имитируются."""
    tape = Tape(carrier_of(tmp_path))
    tape.create(digest=publish(tape.carrier))
    if state == "draft":
        return tape
    tape.step("admitted", at=CREATED_AT + timedelta(minutes=5))
    if state == "armed":
        return tape
    tape.step("started", at=CREATED_AT + timedelta(minutes=10))
    if state == "running":
        return tape
    if state in ("blocked_by_risk", "error", "quarantined"):
        kind = {
            "blocked_by_risk": "risk_blocked",
            "error": "faulted",
            "quarantined": "quarantined",
        }[state]
        tape.step(kind, at=CREATED_AT + timedelta(minutes=22))
        return tape
    tape.step("paused", at=CREATED_AT + timedelta(minutes=20))
    if state == "paused":
        return tape
    tape.step("stopped", at=CREATED_AT + timedelta(minutes=21))
    if state == "stopped":
        return tape
    if state == "archived":
        tape.step("archived", at=CREATED_AT + timedelta(minutes=22))
        return tape
    return tape


def test_смена_контура_без_totp_отвергается(tmp_path: Path) -> None:
    tape = _tape_at_state(tmp_path, "paused")
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        tape.contour(Contour.PRODUCTION.value, at=CREATED_AT + timedelta(days=12), totp=False)
    assert lc.REFUSAL_TOTP in str(excinfo.value)


def test_тот_же_контур_отвергается_отдельным_словом(tmp_path: Path) -> None:
    tape = _tape_at_state(tmp_path, "stopped")
    with pytest.raises(lc.StrategyContourRefused) as excinfo:
        tape.contour(Contour.SANDBOX.value, at=CREATED_AT + timedelta(days=12))
    assert lc.REFUSAL_CONTOUR_SAME in str(excinfo.value)


@pytest.mark.parametrize(("runs", "expected_ok"), [(0, False), (2, False), (3, True)])
def test_гейт_production_измеряется_числом_прогонов(
    tmp_path: Path, runs: int, expected_ok: bool
) -> None:
    tape = paper_tape(tmp_path)
    at = CREATED_AT + timedelta(days=12)
    if expected_ok:
        tape.contour(Contour.PRODUCTION.value, at=at, runs=runs)
        assert tape.facts.contour == Contour.PRODUCTION.value
        return
    with pytest.raises(lc.StrategyContourRefused) as excinfo:
        tape.contour(Contour.PRODUCTION.value, at=at, runs=runs)
    assert lc.REFUSAL_GATE_RUNS in str(excinfo.value)


@pytest.mark.parametrize(("shift", "expected_ok"), [(-1, False), (0, True)])
def test_гейт_production_измеряется_числом_суток_контура(
    tmp_path: Path, shift: int, expected_ok: bool
) -> None:
    tape = paper_tape(tmp_path)
    at = CREATED_AT + timedelta(days=11, minutes=1) + timedelta(days=shift) + timedelta(minutes=1)
    if expected_ok:
        tape.contour(Contour.PRODUCTION.value, at=at)
        return
    with pytest.raises(lc.StrategyContourRefused) as excinfo:
        tape.contour(Contour.PRODUCTION.value, at=at)
    assert lc.REFUSAL_GATE_DAYS in str(excinfo.value)


def test_дни_считаются_двумя_счётами_и_расхождение_названо(tmp_path: Path) -> None:
    tape = paper_tape(tmp_path)
    with pytest.raises(lc.StrategyContourRefused) as excinfo:
        lc.plan_contour_change(
            tape.facts,
            tape.events,
            target_contour=Contour.PRODUCTION.value,
            totp_confirmed=True,
            backtest_run_count=lc.MIN_GATE_BACKTEST_RUNS,
            paper_days_measured=99,
            now_utc=CREATED_AT + timedelta(days=12),
        )
    assert lc.REFUSAL_GATE_COUNTS in str(excinfo.value)


def test_расхождение_счётов_не_решается_большим_числом() -> None:
    with pytest.raises(lc.StrategyContourRefused) as excinfo:
        lc.ProductionGate(
            backtest_run_count=3,
            paper_days_measured=12,
            paper_days_tape=11,
            min_backtest_run_count=3,
            min_paper_days_kept=10,
        )
    assert lc.REFUSAL_GATE_COUNTS in str(excinfo.value)


def test_смена_контура_обязана_нести_свидетельство_измерения(tmp_path: Path) -> None:
    tape = paper_tape(tmp_path)
    ready = lc.plan_contour_change(
        tape.facts,
        tape.events,
        target_contour=Contour.PRODUCTION.value,
        totp_confirmed=True,
        backtest_run_count=lc.MIN_GATE_BACKTEST_RUNS,
        paper_days_measured=11,
        now_utc=CREATED_AT + timedelta(days=12),
    )
    with pytest.raises(lc.StrategyContourRefused) as excinfo:
        dataclasses.replace(ready, gate=None)
    assert lc.REFUSAL_GATE_COUNTS in str(excinfo.value)
    assert ready.gate is not None
    assert ready.gate.backtest_run_count == lc.MIN_GATE_BACKTEST_RUNS


def test_свидетельство_гейта_допустимо_только_у_смены_контура(tmp_path: Path) -> None:
    gate = lc.ProductionGate(
        backtest_run_count=3,
        paper_days_measured=11,
        paper_days_tape=11,
        min_backtest_run_count=3,
        min_paper_days_kept=10,
    )
    tape = paper_tape(tmp_path)
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        dataclasses.replace(tape.events[1], gate=gate)
    assert "contour_change" in str(excinfo.value)


def test_один_токен_не_обслуживает_песочницу_и_боевой_контур(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    lc.assert_contour_isolation(tape.facts, credential_kind="invest_sandbox")
    with pytest.raises(lc.StrategyContourRefused) as excinfo:
        lc.assert_contour_isolation(tape.facts, credential_kind="invest_prod")
    assert lc.REFUSAL_CREDENTIAL_CONTOUR in str(excinfo.value)
    with pytest.raises(lc.StrategyContourRefused) as excinfo:
        lc.assert_contour_isolation(tape.facts, credential_kind="invest_other")
    assert lc.REFUSAL_CREDENTIAL_CONTOUR in str(excinfo.value)


def test_контур_и_запись_токена_сверяются_по_реестру_кредитований() -> None:
    assert set(lc.CONTOUR_CREDENTIAL_KIND) == set(lc.CONTOURS)
    assert set(lc.CONTOUR_CREDENTIAL_KIND.values()) == {"invest_prod", "invest_sandbox"}
    from packages.credentials.vault import CREDENTIAL_KINDS

    assert set(lc.CONTOUR_CREDENTIAL_KIND.values()) <= set(CREDENTIAL_KINDS)


def test_paper_не_имеет_права_на_брокерскую_мутацию(tmp_path: Path) -> None:
    tape = paper_tape(tmp_path)
    with pytest.raises(lc.StrategyContourRefused) as excinfo:
        lc.assert_broker_mutation_allowed(tape.facts)
    assert lc.REFUSAL_PAPER_MUTATION in str(excinfo.value)
    other = running_tape(tmp_path / "песочница")
    lc.assert_broker_mutation_allowed(other.facts)


def test_несовпадение_контура_и_токена_переводит_экземпляр_в_error(tmp_path: Path) -> None:
    """`AC-arch-07`: явная ошибка контрагента плюс автосбой — переход рода `faulted`."""
    tape = running_tape(tmp_path)
    with pytest.raises(lc.StrategyContourRefused):
        lc.assert_contour_isolation(tape.facts, credential_kind="invest_prod")
    tape.step("faulted", at=CREATED_AT + timedelta(hours=1))
    assert tape.facts.state == "error"
    assert tape.facts.events_per_kind["faulted"] == 1


def test_разблокировка_требует_totp_и_не_возвращает_в_торговлю(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    tape.step("risk_blocked", at=CREATED_AT + timedelta(hours=1))
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        tape.step("released", at=CREATED_AT + timedelta(hours=2))
    assert lc.REFUSAL_TOTP in str(excinfo.value)
    tape.step("released", at=CREATED_AT + timedelta(hours=3), totp=True)
    assert tape.facts.state == "paused"
    assert tape.facts.state not in lc.RUNNING_STATES
    tape.step("admitted", at=CREATED_AT + timedelta(hours=4))
    tape.step("started", at=CREATED_AT + timedelta(hours=5))
    assert [event.kind for event in tape.events][-3:] == ["released", "admitted", "started"]


def test_подтверждение_totp_не_требующей_операции_отвергается(tmp_path: Path) -> None:
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    tape = Tape(carrier)
    tape.create(digest=digest)
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        dataclasses.replace(tape.events[0], totp_confirmed=True)
    assert lc.REFUSAL_TOTP_UNUSED in str(excinfo.value)
    assert tape.events[0].totp_confirmed is False
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo2:
        tape.step("admitted", at=CREATED_AT + timedelta(hours=1), totp=True)
    assert lc.REFUSAL_TOTP_UNUSED in str(excinfo2.value)
    assert tape.facts.state == "draft"


def test_имена_журнала_заданы_правилом_а_не_прозой() -> None:
    assert set(AUDIT_BY_KIND) == set(lc.EVENT_KINDS), (
        "перечень имён по родам разошёлся с доменом родов ленты:"
        f" без имени остались {sorted(set(lc.EVENT_KINDS) - set(AUDIT_BY_KIND))}"
    )
    for kind, action in AUDIT_BY_KIND.items():
        assert lc.kind_audit_name(kind) == action, kind
    assert set(AUDIT_BY_KIND.values()) == set(lc.AUDIT_REQUIRED_NAMES)
    # Порождённые имена пересчитаны правилом и отсортированы, поэтому сверяются множеством и
    # числом: сверка списком приравняла бы порядок перечня к порядку правила.
    assert set(lc.AUDIT_PRODUCED_NAMES) == set(lc.AUDIT_REQUIRED_NAMES), (
        "правило порождает имена не тот список, что требует §8.7:"
        f" без производителя {sorted(set(lc.AUDIT_REQUIRED_NAMES) - set(lc.AUDIT_PRODUCED_NAMES))},"
        f" лишние {sorted(set(lc.AUDIT_PRODUCED_NAMES) - set(lc.AUDIT_REQUIRED_NAMES))}"
    )
    assert len(lc.AUDIT_PRODUCED_NAMES) >= lc.MIN_AUDIT_PRODUCED_NAMES


def running_tape_all(tmp_path: Path) -> Tape:
    """Лента, прошёдшая **все** двенадцать родов записей: закрытое правило сверяется по домену.

    Порядок построен таблицей переходов: `released` требует `TOTP` и выходит из приостановленных
    состояний, `archived` — из `stopped`, `contour_change` и `params_version` — из `paused`.
    Смена контура ведена в `production`: это единственный переход, которому `ADR-091` п. 6 даёт
    свидетельство гейта (числа, которыми гейт измерял), и лента обязана нести это свидетельство.
    """
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    tape = Tape(carrier)
    tape.create(digest=digest, contour=Contour.PAPER.value)
    tape.step("admitted", at=CREATED_AT + timedelta(minutes=5))
    tape.step("started", at=CREATED_AT + timedelta(minutes=10))
    tape.step("paused", at=CREATED_AT + timedelta(minutes=20))
    day = timedelta(days=11)
    tape.params(publish(carrier, ema_slow=27), at=CREATED_AT + timedelta(minutes=25))
    tape.contour(
        Contour.PRODUCTION.value,
        at=day + CREATED_AT + timedelta(minutes=26),
        runs=lc.MIN_GATE_BACKTEST_RUNS,
    )
    # Каждый вход в `running` из `paused` требует новой версии параметров (`REQ-strategy-engine-01`):
    # пауза без новой версии не оправдывает допуск, и лента обязана строиться законным порядком.
    for index, fault in enumerate(("faulted", "risk_blocked", "quarantined"), start=28):
        shift = timedelta(minutes=28 + 30 * (index - 28))
        tape.params(publish(carrier, ema_slow=index), at=day + CREATED_AT + shift)
        tape.step("started", at=day + CREATED_AT + shift + timedelta(minutes=4))
        tape.step(fault, at=day + CREATED_AT + shift + timedelta(minutes=8))
        tape.step("released", at=day + CREATED_AT + shift + timedelta(minutes=12), totp=True)
    tail = timedelta(minutes=124)
    tape.params(publish(carrier, ema_slow=31), at=day + CREATED_AT + tail)
    tape.step("started", at=day + CREATED_AT + tail + timedelta(minutes=3))
    tape.step("stopped", at=day + CREATED_AT + tail + timedelta(minutes=7))
    tape.step("archived", at=day + CREATED_AT + tail + timedelta(minutes=11))
    return tape


def test_закрытое_правило_строк_журнала_ленты_покрывает_каждый_род(tmp_path: Path) -> None:
    """Каждая запись ленты обязана называть имена журнала, а не оставлять действие без следа.

    Слой не пишет в `audit_log` (реестр и запись живут в `identity`/`storage`, а плагину
    стратегии база и журнал запрещены, `REQ-strategy-engine-02`), но держит **правило**:
    публикация записи ленты порождает строку публикации ленты плюс строку рода, если §8.7
    назвал для него имя. Проверка идёт по всем двенадцати родам: снятая ветвь правила
    (например «для `stopped` имени не даём») красит пробу, а не остаётся prose в оформлении.
    """
    tape = running_tape_all(tmp_path)
    #: локальные перечни пробы обязаны совпадать с перечнями носителя: иначе проба
    #: ходила бы по сокращённому набору родов, а носитель под этой проверкой молчал бы
    assert (
        AUDIT_TAPE_ONLY_KINDS == lc.AUDIT_TAPE_ONLY_KINDS
    ), "локальный перечень родов с одиночной строкой журнала разошёлся с перечнем носителя"
    assert set(AUDIT_BY_KIND) == set(
        lc.EVENT_KINDS
    ), "локальная таблица имён перестала накрывать все роды ленты"
    named = {
        kind: name for kind, name in AUDIT_BY_KIND.items() if kind in lc.AUDIT_NAME_BY_EXTRA_KIND
    }
    assert named == dict(
        lc.AUDIT_NAME_BY_EXTRA_KIND
    ), "локальная таблица имён разошлась с закрытым словарём носителя по значениям"
    observed: dict[str, list[tuple[str, ...]]] = {}
    for event in tape.events:
        lines = lc.strategy_audit_lines(event)
        assert len(lines) >= lc.MIN_STRATEGY_AUDIT_LINES, event.kind
        actions = [line.action for line in lines]
        assert len(set(actions)) == len(actions), f"дубль имени у рода {event.kind}: {actions}"
        assert (
            actions[-1] == lc.AUDIT_TAPE_APPENDED
        ), f"строка публикации ленты у рода {event.kind} не последняя: {actions}"
        expected: list[str] = []
        kind_name = lc.kind_audit_name(event.kind)
        if kind_name is not None and kind_name != lc.AUDIT_TAPE_APPENDED:
            expected.append(kind_name)
        expected.append(lc.AUDIT_TAPE_APPENDED)
        assert actions == expected, f"род {event.kind}: правило дало {actions}, ждали {expected}"
        for line in lines:
            assert line.action in AUDIT_ACTIONS, f"имя вне закрытого реестра §8.7: {line.action}"
            assert line.action in lc.AUDIT_REQUIRED_NAMES
            assert (
                line.entity == lc.AUDIT_ENTITY_NAME == "strategy"
            ), "метка объекта журнала разошлась с той, что печатает §4.7"
            assert line.entity_id == event.strategy_uid
            assert type(line.details).__name__ == "mappingproxy", (
                f"`details` рода {event.kind} отдано изменяемым словарём: правка после построения"
                " записи разошлась бы с тем, что отдали в журнал"
            )
            assert (
                tuple(line.details) == lc.AUDIT_LINE_KEYS
            ), f"набор ключей `details` разошёлся с закрытым перечнем у рода {event.kind}"
            assert line.details["event_seq"] == event.seq
            assert line.details["event_kind"] == event.kind
            assert line.details["event_digest"] == event.digest
            # Политика значений журнала — общая с `identity`: имена и ключи обязан принять тот
            # же разбор, что у записей `web` и решений порога (`ADR-025`, `ADR-028` п. 2).
            validate_details(dict(line.details))
        observed.setdefault(event.kind, []).append(tuple(actions))
    assert set(observed) == set(lc.EVENT_KINDS), (
        "правило проверено не по всем родам ленты: не хватает "
        f"{sorted(set(lc.EVENT_KINDS) - set(observed))}"
    )
    for kind in AUDIT_TAPE_ONLY_KINDS:
        assert set(observed[kind]) == {
            (lc.AUDIT_TAPE_APPENDED,)
        }, f"роду {kind} приписано больше строк, чем одно имя: {observed[kind]}"
    for kind, action in AUDIT_BY_KIND.items():
        if kind in AUDIT_TAPE_ONLY_KINDS:
            continue
        assert set(observed[kind]) == {
            (action, lc.AUDIT_TAPE_APPENDED)
        }, f"род {kind}: правило дало {observed[kind]}, ждали [{action}, tape_appended]"


def test_строки_журнала_ленты_пересобираются_из_записи_а_не_из_памяти(tmp_path: Path) -> None:
    """Две одинаковые записи дают одинаковые строки; изменённое поле меняет `details`.

    Имена и `details` выводятся из самой записи ленты: их обязан породить и поднятй из
    носителя экземпляр (`read_events`), иначе «правило» жило бы в памяти вызывающего слоя.
    """
    tape = running_tape(tmp_path)
    original = tape.events[-1]
    reread = lc.read_events(tape.carrier.events, UID)[-1]
    assert lc.strategy_audit_lines(reread) == lc.strategy_audit_lines(original)
    shifted = dataclasses.replace(original, state="paused")
    first = lc.strategy_audit_lines(shifted)
    assert first[-1].details["state"] == "paused"
    assert first[-1].details["event_digest"] != original.digest
    assert lc.strategy_audit_lines(dataclasses.replace(original, seq=original.seq)) == (
        lc.strategy_audit_lines(original)
    )


# --- лента как единственный носитель состояния -----------------------------------------------


def test_в_носителе_нет_клетки_состояния_только_записи(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    files = sorted(item.name for item in (tape.carrier.events / UID).iterdir())
    assert len(files) == 3
    assert all(name.startswith(lc.EVENT_FILE_PREFIX) for name in files)
    assert lc.read_tape(tape.carrier.events, UID) == tape.facts


def test_добавить_можно_только_следующую_запись(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    jump = dataclasses.replace(tape.events[-1], seq=9, recorded_at=CREATED_AT + timedelta(days=2))
    with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo:
        lc.append_event(tape.carrier.events, jump)
    assert lc.REFUSAL_SEQ_JUMP in str(excinfo.value)
    reused = dataclasses.replace(
        tape.events[-1], kind="paused", seq=3, recorded_at=CREATED_AT + timedelta(days=2)
    )
    with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo:
        lc.append_event(tape.carrier.events, reused)
    assert lc.REFUSAL_SEQ_TAKEN in str(excinfo.value)


def test_пропуск_записи_назван_и_при_разборе_и_при_добавлении(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    middle = lc.events_dir(tape.carrier.events, UID) / tape.events[1].file_name
    middle.unlink()
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance(lc.read_events(tape.carrier.events, UID))
    assert lc.REFUSAL_TAPE_HOLE in str(excinfo.value)
    next_event = dataclasses.replace(
        tape.events[-1], seq=3, kind="paused", recorded_at=CREATED_AT + timedelta(hours=5)
    )
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.append_event(tape.carrier.events, next_event)
    assert lc.REFUSAL_TAPE_HOLE in str(excinfo.value)


def test_подмена_клетки_меняет_отпечаток_и_имя_файла(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    original = tape.events[-1]
    tampered = dataclasses.replace(original, state="running", kind="paused", state_prev="armed")
    assert tampered.digest != original.digest
    assert tampered.file_name != original.file_name
    directory = lc.events_dir(tape.carrier.events, UID)
    (directory / original.file_name).write_text(lc.event_text(tampered), encoding="utf-8")
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.read_events(tape.carrier.events, UID)
    assert lc.REFUSAL_NAME_MISMATCH in str(excinfo.value)


def test_клетка_digest_не_совпала_с_пересчитанным_отпечатком(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    payload = lc.encode_event(tape.events[-1])
    payload["digest"] = "0" * 64
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.decode_event(payload)
    assert "digest" in str(excinfo.value)


@pytest.mark.parametrize("drop", sorted(lc.ROOT_KEYS))
def test_пропавшая_клетка_корня_отвергается(tmp_path: Path, drop: str) -> None:
    tape = running_tape(tmp_path)
    payload = lc.encode_event(tape.events[-1])
    payload.pop(drop)
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.decode_event(payload)
    assert "набор клеток разошёлся" in str(excinfo.value)


@pytest.mark.parametrize(
    ("section", "drop"),
    [
        (section, key)
        for section, keys in (
            ("identity", lc.IDENTITY_KEYS),
            ("instance", lc.INSTANCE_KEYS),
            ("event", lc.EVENT_SECTION_KEYS),
        )
        for key in keys
    ],
)
def test_пропавшая_или_лишняя_клетка_раздела_отвергаются_одинаково(
    tmp_path: Path, section: str, drop: str
) -> None:
    tape = running_tape(tmp_path)
    payload = lc.encode_event(tape.events[-1])
    raw = payload[section]
    assert isinstance(raw, dict)
    block = dict(raw)
    block.pop(drop, None)
    block.setdefault("иностранная", 1)
    payload[section] = block
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.decode_event(payload)
    assert "набор клеток разошёлся" in str(excinfo.value)


def test_форма_документа_обязана_совпасть(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    payload = lc.encode_event(tape.events[-1])
    payload["event_schema"] = "strategy-event/2"
    with pytest.raises(lc.StrategyEventRecordError):
        lc.decode_event(payload)


def test_состояние_записи_не_совпадает_с_правилом_перехода(tmp_path: Path) -> None:
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    tape = Tape(carrier)
    tape.create(digest=digest)
    wrong = dataclasses.replace(
        lc.plan_state_change(
            tape.facts, tape.events, kind="admitted", now_utc=CREATED_AT + timedelta(hours=1)
        ),
        state="running",
    )
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([tape.events[0], wrong])
    assert lc.REFUSAL_TAPE_STATE in str(excinfo.value)


def test_версия_в_записи_не_совпадает_с_пересчётом(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    tampered = dataclasses.replace(tape.events[-1], version=7)
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([*tape.events[:-1], tampered])
    assert lc.REFUSAL_TAPE_VERSION in str(excinfo.value)


def test_прежнее_состояние_в_записи_не_совпадает_с_лентой(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    tampered = dataclasses.replace(tape.events[-1], state_prev="draft")
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([*tape.events[:-1], tampered])
    assert lc.REFUSAL_TAPE_STATE in str(excinfo.value)


def test_смена_отпечатка_без_записи_params_version_называет_R29(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    other = publish(tape.carrier, created_at=CREATED_AT + timedelta(hours=3), atr_period=44)
    tampered = dataclasses.replace(tape.events[-1], params_hash=other)
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([*tape.events[:-1], tampered])
    assert "R29 PARAMS_HASH_MISMATCH" in str(excinfo.value)


def test_контур_меняет_только_запись_смены_контура(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    tampered = dataclasses.replace(tape.events[-1], contour=Contour.PRODUCTION.value)
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([*tape.events[:-1], tampered])
    assert lc.REFUSAL_TAPE_STATE in str(excinfo.value)


def test_лента_без_записи_создания_и_с_повторным_созданием_отвергается(tmp_path: Path) -> None:
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    creation = lc.plan_creation(
        strategy_uid=UID,
        strategy_kind="ta",
        contour=Contour.SANDBOX.value,
        params_digest=digest,
        config_root=carrier.configs,
        events_root=carrier.events,
        now_utc=CREATED_AT,
    )
    admitted = lc.plan_state_change(
        lc.fold_instance([creation]),
        [creation],
        kind="admitted",
        now_utc=CREATED_AT + timedelta(hours=1),
    )
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([admitted])
    assert lc.REFUSAL_TAPE_CREATION in str(excinfo.value)
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance(
            [
                creation,
                admitted,
                dataclasses.replace(creation, seq=3, recorded_at=CREATED_AT + timedelta(hours=2)),
            ]
        )
    assert lc.REFUSAL_TAPE_CREATION in str(excinfo.value)


def test_создание_поверх_начатой_ленты_отвергается(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        lc.plan_creation(
            strategy_uid=UID,
            strategy_kind="ta",
            contour=Contour.SANDBOX.value,
            params_digest=tape.facts.params_hash,
            config_root=tape.carrier.configs,
            events_root=tape.carrier.events,
            now_utc=CREATED_AT + timedelta(days=1),
        )
    assert lc.REFUSAL_TAPE_CREATION in str(excinfo.value)


def test_создание_на_неопубликованной_версии_отвергается(tmp_path: Path) -> None:
    carrier = carrier_of(tmp_path)
    with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
        lc.plan_creation(
            strategy_uid=UID,
            strategy_kind="ta",
            contour=Contour.SANDBOX.value,
            params_digest=config_of(atr_period=99).digest,
            config_root=carrier.configs,
            events_root=carrier.events,
            now_utc=CREATED_AT,
        )
    assert lc.REFUSAL_PARAM_NOT_PUBLISHED in str(excinfo.value)


def test_запись_создания_не_имеет_права_на_предысторию(tmp_path: Path) -> None:
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    creation = lc.plan_creation(
        strategy_uid=UID,
        strategy_kind="ta",
        contour=Contour.SANDBOX.value,
        params_digest=digest,
        config_root=carrier.configs,
        events_root=carrier.events,
        now_utc=CREATED_AT,
    )
    tampered = dataclasses.replace(
        creation, state_prev="stopped", contour_prev=Contour.PRODUCTION.value, version=2
    )
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([tampered])
    assert lc.REFUSAL_TAPE_CREATION in str(excinfo.value)


def test_rewind_времени_назван(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    tampered = dataclasses.replace(tape.events[-1], recorded_at=CREATED_AT - timedelta(days=1))
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([*tape.events[:-1], tampered])
    assert lc.REFUSAL_TAPE_TIME in str(excinfo.value)


@pytest.mark.parametrize("bad_seq", [0, -1, True, 10**7, "2"])
def test_номер_записи_обязан_быть_натуральным_и_помещаться_в_имя(bad_seq: object) -> None:
    with pytest.raises(lc.StrategyEventRecordError):
        lc.require_event_seq(bad_seq)


def test_имя_файла_фиксирует_порядок_фиксированной_шириной(tmp_path: Path) -> None:
    names = [f"{i:0{lc.EVENT_SEQ_WIDTH}d}" for i in (9, 10)]
    assert sorted(names) == ["000009", "000010"]
    tape = running_tape(tmp_path)
    assert (
        tape.events[-1].file_name
        == f"{lc.EVENT_FILE_PREFIX}000003-{tape.events[-1].digest}{lc.EVENT_FILE_SUFFIX}"
    )


def test_незавершённая_публикация_и_чужой_файл_названы(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    directory = lc.events_dir(tape.carrier.events, UID)
    (directory / f"{tape.events[-1].file_name}{lc.EVENT_PART_SUFFIX}").write_text(
        "{", encoding="utf-8"
    )
    (directory / "заметка.txt").write_text("x", encoding="utf-8")
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.read_events(tape.carrier.events, UID)
    text = str(excinfo.value)
    assert lc.EVENT_PART_SUFFIX in text
    assert "заметка.txt" in text


def test_чужой_экземпляр_в_каталоге_назван(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    directory = lc.events_dir(tape.carrier.events, UID)
    target = directory / tape.events[-1].file_name
    other = dataclasses.replace(tape.events[-1], strategy_uid=OTHER_UID)
    target.write_text(lc.event_text(other), encoding="utf-8")
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.read_events(tape.carrier.events, UID)
    assert OTHER_UID in str(excinfo.value)


def test_каталоги_носителя_не_создаются_молча(tmp_path: Path) -> None:
    carrier = Carrier(configs=tmp_path / "нет", events=tmp_path / "тоже_нет")
    digest = config_of().digest
    with pytest.raises(lc.StrategyLifecycleSetupError):
        lc.plan_creation(
            strategy_uid=UID,
            strategy_kind="ta",
            contour=Contour.SANDBOX.value,
            params_digest=digest,
            config_root=carrier.configs,
            events_root=carrier.events,
            now_utc=CREATED_AT,
        )


def test_пустой_каталог_ленты_назван_а_не_зелён(tmp_path: Path) -> None:
    carrier = carrier_of(tmp_path)
    with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo:
        lc.read_events(carrier.events, UID)
    assert lc.REFUSAL_TAPE_CREATION in str(excinfo.value)


def test_выход_за_каталог_отвергается(tmp_path: Path) -> None:
    carrier = carrier_of(tmp_path)
    with pytest.raises(StrategyParamsSetupError):
        lc.events_dir(carrier.events, "../чужой")


def test_лента_одного_экземпляра_не_содержит_чужих_записей(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    foreign = dataclasses.replace(tape.events[-1], strategy_uid=OTHER_UID, seq=3)
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([*tape.events[:-1], foreign])
    assert OTHER_UID in str(excinfo.value)


# --- сводки и вторые счётки -------------------------------------------------------------------


def test_сводка_носителя_считается_по_двум_счётам(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    stats = lc.tape_stats(tape.carrier.events)
    assert stats["instances"] == 1
    per_instance = stats["per_instance"]
    assert isinstance(per_instance, Mapping)
    counts = [значение for значение in per_instance.values() if isinstance(значение, int)]
    assert len(counts) == len(per_instance)
    assert stats["events"] == sum(counts)
    assert stats["states"] == {"running": 1}
    assert stats["contours"] == {"sandbox": 1}


def test_список_экземпляров_пропускает_чужие_каталоги(tmp_path: Path) -> None:
    carrier = carrier_of(tmp_path, uids=(UID, OTHER_UID))
    (carrier.events / "не-идентификатор").mkdir()
    (carrier.events / "readme.txt").write_text("", encoding="utf-8")
    tape = Tape(carrier)
    tape.create(digest=publish(carrier))
    tape.create(
        digest=publish(carrier, uid=OTHER_UID), uid=OTHER_UID, at=CREATED_AT + timedelta(minutes=1)
    )
    assert lc.tape_instances(carrier.events) == (UID, OTHER_UID)


def test_счётчики_свёртки_вторые_по_отношению_друг_к_другу(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    tape.step("paused", at=CREATED_AT + timedelta(hours=1))
    tape.params(
        publish(tape.carrier, created_at=CREATED_AT + timedelta(hours=2), atr_period=41),
        at=CREATED_AT + timedelta(hours=3),
    )
    facts = tape.facts
    assert sum(facts.events_per_kind.values()) == facts.event_count == len(tape.events)
    assert facts.params_versions + 1 == len(facts.params_history)
    assert facts.contour_changes == 0


def test_моменты_запуска_и_остановки_берутся_из_ленты(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    started = CREATED_AT + timedelta(minutes=10)
    assert tape.facts.started_at == started
    assert tape.facts.stopped_at is None
    tape.step("stopped", at=CREATED_AT + timedelta(hours=4))
    assert tape.facts.stopped_at == CREATED_AT + timedelta(hours=4)
    assert tape.facts.created_at == CREATED_AT


def test_дни_контура_считаются_только_по_запускам_этого_контура(tmp_path: Path) -> None:
    tape = paper_tape(tmp_path)
    at = CREATED_AT + timedelta(days=11, minutes=1)
    assert lc.paper_days_in_contour(tape.events, contour=Contour.PAPER.value, now_utc=at) == 10
    assert lc.paper_days_in_contour(tape.events, contour=Contour.PRODUCTION.value, now_utc=at) == 0


def test_дни_контура_не_бывают_отрицательными(tmp_path: Path) -> None:
    tape = paper_tape(tmp_path)
    with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo:
        lc.paper_days_in_contour(tape.events, contour=Contour.PAPER.value, now_utc=CREATED_AT)
    assert lc.REFUSAL_FACTS_NEGATIVE in str(excinfo.value)


def test_пороги_гейта_по_умолчанию_это_числа_REQ_arch_06() -> None:
    assert lc.MIN_GATE_BACKTEST_RUNS == 3
    assert lc.MIN_GATE_PAPER_DAYS == 10


def test_состояние_не_хранится_в_поле_а_пересчитывается_из_ленты(tmp_path: Path) -> None:
    """Две независимые свёртки одной ленты обязаны сойтись: поля «текущее» в носителе нет."""
    tape = running_tape(tmp_path)
    directory = lc.events_dir(tape.carrier.events, UID)
    from_files = tuple(
        lc.parse_event_text(path.read_text(encoding="utf-8"))
        for path in sorted(directory.glob(f"{lc.EVENT_FILE_PREFIX}*{lc.EVENT_FILE_SUFFIX}"))
    )
    assert lc.fold_instance(from_files) == tape.facts == lc.fold_instance(tuple(from_files))


# --- гигиена слоя и иерархия отказов ---------------------------------------------------------

SOURCE: Final = Path("packages/strategy_engine/lifecycle.py")

BANNED_IMPORTS: Final[frozenset[str]] = frozenset(
    {
        "sqlalchemy",
        "alembic",
        "fastapi",
        "starlette",
        "httpx",
        "requests",
        "asyncio",
        "threading",
        "subprocess",
        "socket",
        "sqlite3",
        "os",
        "zoneinfo",
        "pytz",
        "packages.storage",
        "packages.identity",
        "packages.credentials",
        "packages.broker_gateway",
        "apps",
    }
)


def _tree() -> ast.Module:
    return ast.parse(SOURCE.read_text(encoding="utf-8"))


def test_в_слое_нет_базы_http_асинхронщины_и_чужих_слоёв() -> None:
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in {
                    name.split(".")[0] for name in BANNED_IMPORTS if "." not in name
                }, alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not any(node.module.startswith(prefix) for prefix in BANNED_IMPORTS), node.module


def test_в_слое_нет_источника_времени_и_денежной_арифметики() -> None:
    text = SOURCE.read_text(encoding="utf-8")
    assert "datetime.now" not in text
    assert "utcnow" not in text
    assert "time.time" not in text
    assert "Decimal(" not in text
    floats = [
        node
        for node in ast.walk(_tree())
        if isinstance(node, ast.Constant) and isinstance(node.value, float)
    ]
    assert not floats


def test_каждое_слово_отказа_используется_в_слое_не_один_раз() -> None:
    text = SOURCE.read_text(encoding="utf-8")
    for name in lc.REFUSAL_WORDS:
        assert text.count(name) >= 2, name
    assert len(lc.REFUSAL_WORDS) == len(set(lc.REFUSAL_WORDS))


def test_отказ_операции_отличим_от_сломанной_предпосылки() -> None:
    assert issubclass(lc.StrategyContourRefused, lc.StrategyTransitionRefused)
    assert issubclass(lc.StrategyTransitionRefused, lc.StrategyLifecycleError)
    assert not issubclass(lc.StrategyLifecycleSetupError, lc.StrategyTransitionRefused)
    assert not issubclass(lc.StrategyEventRecordError, lc.StrategyTransitionRefused)
    assert issubclass(lc.StrategyLifecycleError, ValueError)


def test_носитель_ленты_ничего_не_удаляет_и_не_создаёт_каталогов() -> None:
    text = SOURCE.read_text(encoding="utf-8")
    for banned in ("unlink(", "rmtree", "shutil", "mkdir(", "os.remove"):
        assert banned not in text, banned


def test_реестр_плагинов_и_импорт_хука_этим_срезом_не_заведены() -> None:
    """Граница `REQ-strategy-engine-02`: плагин не имеет доступа к `identity`/`storage`. Срез её не снимает."""
    text = SOURCE.read_text(encoding="utf-8")
    for name in ("importlib", "entry_point", "plugin", "register_strategy"):
        assert name not in text


# --- границы, измеряемые числом на самой границе (закрытые находки матрицы подмен) ----------


def test_потолок_номера_записи_меряется_на_самом_потолке() -> None:
    """Граница `EVENT_SEQ_MAX`: сравнение обязано стоять на значении, а не на значении плюс одно."""
    assert lc.require_event_seq(lc.EVENT_SEQ_MAX) == lc.EVENT_SEQ_MAX
    with pytest.raises(lc.StrategyEventRecordError):
        lc.require_event_seq(lc.EVENT_SEQ_MAX + 1)


def test_контур_принимает_только_Controur_и_только_свои_слова() -> None:
    """`Contour` — единственный источник значения: чужое слово и чужой тип отвергаются оба."""
    assert lc.require_contour(Contour.SANDBOX) == "sandbox"
    assert lc.require_contour("paper") == "paper"
    for bad in (5, None, "prod", "SANDBOX", Contour):
        with pytest.raises(lc.StrategyEventRecordError):
            lc.require_contour(bad)


@pytest.mark.parametrize(
    ("domain", "bad_word", "bad_type"),
    [
        (lc.require_state, "nope", 5),
        (lc.require_event_kind, "flying", 5),
        (lc.require_strategy_kind, "weird", "4"),
    ],
)
def test_домен_отверяет_и_чужое_слово_и_чужой_тип(
    domain: object, bad_word: str, bad_type: object
) -> None:
    """Чужое слово домена отличается от чужого типа: связка `или` измеряется обоими пробами."""
    check = domain if callable(domain) else None
    assert check is not None
    for bad in (bad_word, bad_type):
        with pytest.raises(lc.StrategyEventRecordError):
            check(bad)


def test_пустая_лента_не_сворачивается_в_нулевое_состояние() -> None:
    """Отсутствие записей — отказ, а не состояние «черновик с версией ноль»."""
    with pytest.raises(lc.StrategyLifecycleSetupError):
        lc.fold_instance(())


def test_планировщик_отверяет_переход_из_чужого_состояния_и_чужой_род(tmp_path: Path) -> None:
    """`plan_state_change` не обслуживает роды `created`/`params_version`/`contour_change`."""
    tape = running_tape(tmp_path)
    for kind in ("started", "released", "contour_change", "created", "params_version"):
        with pytest.raises(lc.StrategyTransitionRefused):
            lc.plan_state_change(
                tape.facts, tape.events, kind=kind, now_utc=CREATED_AT + timedelta(hours=3)
            )


def test_токен_второго_фактора_требуется_при_полных_доказательствах(tmp_path: Path) -> None:
    """Гейт `paper → production`: доказательства есть, а подтверждения нет — отказ."""
    tape = paper_tape(tmp_path)
    moment = CREATED_AT + timedelta(days=12)
    with pytest.raises(lc.StrategyTransitionRefused):
        lc.plan_contour_change(
            tape.facts,
            tape.events,
            target_contour=Contour.PRODUCTION.value,
            totp_confirmed=False,
            backtest_run_count=lc.MIN_GATE_BACKTEST_RUNS,
            paper_days_measured=11,
            now_utc=moment,
        )
    tape.contour(Contour.PRODUCTION.value, at=moment)
    assert tape.facts.contour == Contour.PRODUCTION.value


def test_одинаковый_момент_у_соседних_записей_законен_а_шаг_назад_нет(tmp_path: Path) -> None:
    """Строгость `recorded_at`: равные моменты — норма, более ранний — разрыв времени ленты."""
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    tape = Tape(carrier)
    tape.create(digest=digest, at=CREATED_AT)
    tape.step("admitted", at=CREATED_AT)
    tape.step("started", at=CREATED_AT)
    assert [event.recorded_at for event in tape.events] == [CREATED_AT] * 3
    with pytest.raises(lc.StrategyEventRecordError):
        tape.step("paused", at=CREATED_AT - timedelta(minutes=1))


@pytest.mark.parametrize(
    ("key", "bad"),
    [
        ("backtest_run_count", "12"),
        ("backtest_run_count", -1),
        ("backtest_run_count", True),
        ("paper_days_measured", None),
        ("min_paper_days_kept", 0.5),
    ],
)
def test_числа_свидетельства_гейта_отверяются_по_типу_и_по_границе(
    tmp_path: Path, key: str, bad: object
) -> None:
    tape = paper_tape(tmp_path)
    tape.contour(Contour.PRODUCTION.value, at=CREATED_AT + timedelta(days=12))
    payload = lc.encode_event(tape.events[-1])
    assert isinstance(payload["gate"], dict)
    payload["gate"][key] = bad
    with pytest.raises(lc.StrategyEventRecordError):
        lc.decode_event(payload)


@pytest.mark.parametrize(
    ("section", "key", "bad"),
    [
        ("instance", "state", "nope"),
        ("instance", "state", 5),
        ("instance", "version", True),
        ("instance", "version", -1),
        ("event", "kind", "flying"),
        ("identity", "seq", 0),
        ("identity", "seq", "2"),
        ("identity", "recorded_at", 5),
        ("identity", "recorded_at", 1_700_000_000),
    ],
)
def test_клетка_раздела_отвергается_по_значению_типу_или_границе(
    tmp_path: Path, section: str, key: str, bad: object
) -> None:
    tape = running_tape(tmp_path)
    payload = lc.encode_event(tape.events[-1])
    block = payload[section]
    assert isinstance(block, dict)
    block[key] = bad
    with pytest.raises(lc.StrategyEventRecordError):
        lc.decode_event(payload)


def test_повторная_публикация_той_же_записи_отвергается_и_ничего_не_перезаписывает(
    tmp_path: Path,
) -> None:
    """Однократность публикации: второй вызов отказывает, файл на носитителе остаётся один."""
    tape = running_tape(tmp_path)
    last = tape.events[-1]
    directory = lc.events_dir(tape.carrier.events, UID)
    before = sorted(item.name for item in directory.iterdir())
    with pytest.raises(lc.StrategyLifecycleSetupError):
        lc.append_event(tape.carrier.events, last)
    assert sorted(item.name for item in directory.iterdir()) == before


@pytest.mark.parametrize(
    "call",
    [
        lambda root: lc.read_events(root, UID),
        lambda root: lc.tape_instances(root),
        lambda root: lc.read_tape(root, UID),
    ],
)
def test_несуществующий_каталог_носителя_называется_отказом(tmp_path: Path, call: object) -> None:
    """«Каталога нет» — отказ, а не пустая лента и не нулевое состояние."""
    missing = tmp_path / "нет-носителя"
    check = call if callable(call) else None
    assert check is not None
    with pytest.raises(lc.StrategyLifecycleSetupError):
        check(missing)


# --- третий срез: снятая ветвь обязана называть слово причины, перечень — состав -------------


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        pytest.param("strategy_uid", "плохой uid", id="хозяин-не-по-форме"),
        pytest.param("seq", 0, id="номер-ноль"),
        pytest.param("recorded_at", CREATED_AT.replace(tzinfo=None), id="момент-без-пояса"),
        pytest.param("strategy_kind", "не-бывалый-вид", id="вид-чужой"),
        pytest.param("contour", "prod", id="контур-чужой"),
        pytest.param("contour_prev", "nope", id="прежний-контур-вне-домена"),
        pytest.param("state", "nope", id="состояние-вне-домена"),
        pytest.param("state_prev", "nope", id="прежнее-состояние-вне-домена"),
        pytest.param("params_hash", "zz", id="отпечаток-не-форма"),
        pytest.param("version", 0, id="версия-ноль"),
        pytest.param("version", True, id="версия-булево"),
    ],
)
def test_сама_запись_ленты_отвергает_каждую_клетку_вне_домена(
    tmp_path: Path, field: str, bad_value: object
) -> None:
    """Проверка не зависит от планировщиков: конструктор записи сам стоит на доменах."""
    base = running_tape(tmp_path).events[0]
    changes: dict[str, Any] = {field: bad_value}
    with pytest.raises(
        (lc.StrategyEventRecordError, StrategyParamsSetupError, StrategyContractError)
    ):
        dataclasses.replace(base, **changes)


GATE_LEGAL: Final[dict[str, Any]] = {
    "backtest_run_count": 3,
    "paper_days_measured": 11,
    "paper_days_tape": 11,
    "min_backtest_run_count": 3,
    "min_paper_days_kept": 10,
}


@pytest.mark.parametrize("key", sorted(lc.GATE_KEYS))
@pytest.mark.parametrize("bad_value", ["12", True, None, 1.5], ids=lambda v: type(v).__name__)
def test_свидетельство_гейта_отвергает_чужой_тип_в_каждой_клетке(
    key: str, bad_value: object
) -> None:
    numbers: dict[str, Any] = dict(GATE_LEGAL)
    numbers[key] = bad_value
    with pytest.raises(lc.StrategyEventRecordError):
        lc.ProductionGate(**numbers)


@pytest.mark.parametrize("key", sorted(lc.GATE_KEYS))
def test_отрицательное_число_гейта_называет_слово_причины(key: str) -> None:
    numbers: dict[str, Any] = dict(GATE_LEGAL)
    numbers[key] = -1
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.ProductionGate(**numbers)
    assert lc.REFUSAL_FACTS_NEGATIVE in str(excinfo.value)


def test_лента_без_записи_создания_называет_слово_причины(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    first = dataclasses.replace(tape.events[0], kind="admitted")
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([first, *tape.events[1:]])
    assert lc.REFUSAL_TAPE_CREATION in str(excinfo.value)


def test_смена_контура_несёт_свидетельство_и_цепочка_контуров_сверяется(
    tmp_path: Path,
) -> None:
    """Разрыв цепочки контуров ловится и свёрткой, и конструктором записи."""
    tape = paper_tape(tmp_path)
    tape.contour(
        Contour.PRODUCTION.value, at=CREATED_AT + timedelta(days=12), runs=3, days_measured=11
    )
    assert tape.events[-1].contour_prev == Contour.PAPER.value
    assert tape.facts.contour == Contour.PRODUCTION.value
    with pytest.raises((lc.StrategyContourRefused, lc.StrategyEventRecordError)) as excinfo:
        lc.fold_instance(
            [*tape.events[:-1], dataclasses.replace(tape.events[-1], contour_prev="sandbox")]
        )
    assert lc.REFUSAL_TAPE_STATE in str(excinfo.value) or lc.REFUSAL_GATE_COUNTS in str(
        excinfo.value
    )


def test_счётчик_смен_контура_пересчитывается_по_ленте(tmp_path: Path) -> None:
    """Снятие `contour_changes += 1` обнуляет счётчик; нуль без смены — норма."""
    plain = paper_tape(tmp_path / "без-смен")
    assert plain.facts.contour_changes == 0
    assert plain.facts.events_per_kind.get("contour_change", 0) == 0
    moved = paper_tape(tmp_path / "со-сменой")
    moved.contour(
        Contour.PRODUCTION.value, at=CREATED_AT + timedelta(days=12), runs=3, days_measured=11
    )
    assert moved.facts.contour_changes == 1
    assert moved.facts.events_per_kind["contour_change"] == 1
    assert moved.facts.events_per_kind["started"] == 1


def test_шаг_времени_называется_на_второй_записи_ленты(tmp_path: Path) -> None:
    events = running_tape(tmp_path).events
    broken = dataclasses.replace(events[1], recorded_at=events[0].recorded_at - DAY)
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.fold_instance([events[0], broken])
    assert lc.REFUSAL_TAPE_TIME in str(excinfo.value)


def test_двухшаговый_пропуск_номера_называет_seq_jump(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    planned = lc.plan_state_change(
        tape.facts,
        tape.events,
        kind="paused",
        now_utc=CREATED_AT + timedelta(days=2),
    )
    jumped = dataclasses.replace(planned, seq=tape.events[-1].seq + 2)
    with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo:
        lc.append_event(tape.carrier.events, jumped)
    assert lc.REFUSAL_SEQ_JUMP in str(excinfo.value)


def test_допуск_из_остановки_законен_как_и_из_черновика(tmp_path: Path) -> None:
    """Снятый элемент перечня исходных состояний правила меняет поведение."""
    tape = running_tape(tmp_path)
    tape.step("stopped", at=CREATED_AT + timedelta(days=2))
    assert tape.facts.state == "stopped"
    tape.step("admitted", at=CREATED_AT + timedelta(days=3))
    assert tape.facts.state == "armed"
    assert tape.facts.events_per_kind["admitted"] == 2


def test_чужой_текст_ленты_отвергается_как_неразобранный(tmp_path: Path) -> None:
    tape = running_tape(tmp_path)
    path = tape.carrier.events / UID / "00000000000000000000.json"
    path.write_text("это не JSON", encoding="utf-8")
    with pytest.raises(lc.StrategyEventRecordError):
        lc.parse_event_text(path.read_text(encoding="utf-8"))


def test_разбор_требует_каждую_клетку_свидетельства(tmp_path: Path) -> None:
    tape = paper_tape(tmp_path)
    tape.contour(
        Contour.PRODUCTION.value, at=CREATED_AT + timedelta(days=12), runs=3, days_measured=11
    )
    for key in sorted(lc.GATE_KEYS):
        payload = lc.encode_event(tape.events[-1])
        raw_gate = payload["gate"]
        assert isinstance(raw_gate, dict)
        gate_map = dict(raw_gate)
        gate_map.pop(key)
        payload["gate"] = gate_map
        with pytest.raises(lc.StrategyEventRecordError) as excinfo:
            lc.decode_event(payload)
        assert key in str(excinfo.value)


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda p: p.__setitem__("identity", "не словарь"), id="раздел-не-словарь"),
        pytest.param(lambda p: p.__setitem__("identity", 5), id="раздел-целое"),
        pytest.param(
            lambda p: p["event"].__setitem__("totp_confirmed", "true"), id="булево-строкой"
        ),
        pytest.param(lambda p: p["identity"].__setitem__("seq", 2.0), id="номер-вещественный"),
        pytest.param(lambda p: p["identity"].__setitem__("seq", None), id="номера-нет"),
        pytest.param(
            lambda p: p["instance"].__setitem__("params_hash", "zz"), id="отпечаток-кривой"
        ),
        pytest.param(lambda p: p["event"].__setitem__("digest", "zz"), id="сверка-кривая"),
        pytest.param(
            lambda p: p["event"].__setitem__("recorded_at", "2026-12-09T06:00:00"),
            id="момент-без-пояса",
        ),
        pytest.param(lambda p: p["instance"].__setitem__("contour_prev", 5), id="контур-числом"),
        pytest.param(lambda p: p["instance"].__setitem__("state_prev", 5), id="состояние-числом"),
    ],
)
def test_разбор_записи_отвергает_каждую_испорченную_клетку(tmp_path: Path, mutate: object) -> None:
    tape = paper_tape(tmp_path)
    tape.contour(
        Contour.PRODUCTION.value, at=CREATED_AT + timedelta(days=12), runs=3, days_measured=11
    )
    payload = lc.encode_event(tape.events[-1])
    apply_mutate = mutate if callable(mutate) else None
    assert apply_mutate is not None
    apply_mutate(payload)
    with pytest.raises(lc.StrategyEventRecordError):
        lc.decode_event(payload)


EXPORTED_CORE: Final[frozenset[str]] = frozenset(
    {
        "CONTOUR_BROKER_MUTATION",
        "CONTOUR_CHANGE_STATES",
        "CONTOUR_CREDENTIAL_KIND",
        "EVENT_FILE_PREFIX",
        "EVENT_FILE_SUFFIX",
        "EVENT_KINDS",
        "EVENT_PART_SUFFIX",
        "EVENT_SCHEMA",
        "EVENT_SEQ_MAX",
        "EVENT_SEQ_WIDTH",
        "REFUSAL_WORDS",
        "STRATEGY_KIND_NAMES",
    }
)


def test_открытый_список_слоя_держит_эталонный_состав_и_каждое_имя_живёт() -> None:
    """Ни элемента списка без имени в модуле, ни названного имени вне списка."""
    published = set(lc.__all__)
    missing = sorted(EXPORTED_CORE - published)
    assert not missing, f"элемент открытого списка исчез из него: {missing}"
    absent = sorted(name for name in published if not hasattr(lc, name))
    assert not absent, f"открытый список называет имя, которого модуль не определяет: {absent}"


def test_перечень_родов_без_имени_из_таблицы_переходов_совпадает_с_эталонным_составом() -> None:
    assert dict(lc.AUDIT_NAME_BY_EXTRA_KIND) == {
        "created": lc.AUDIT_TAPE_APPENDED,
        "params_version": lc.AUDIT_PARAMS_VERSION_BUMPED,
        "admitted": lc.AUDIT_STATE_CHANGED,
        "archived": lc.AUDIT_STATE_CHANGED,
        "risk_blocked": lc.AUDIT_STATE_CHANGED,
        "faulted": lc.AUDIT_STATE_CHANGED,
        "quarantined": lc.AUDIT_STATE_CHANGED,
        "released": lc.AUDIT_STATE_CHANGED,
    }
    assert lc.AUDIT_REQUIRED_NAMES == (
        lc.AUDIT_STARTED,
        lc.AUDIT_PAUSED,
        lc.AUDIT_STOPPED,
        lc.AUDIT_CONTOUR_CHANGED,
        lc.AUDIT_TAPE_APPENDED,
        lc.AUDIT_PARAMS_VERSION_BUMPED,
        lc.AUDIT_STATE_CHANGED,
    )
    assert lc.AUDIT_MISSING_NAMES == (), (
        "разрыв реестра `§8.7` закрыт решением заказчика (`ADR-094`): пустой перечень — это"
        " проверяемое состояние, а любое имя под ним значит, что реестр снова отстал от §4.7"
    )
    rule_named = {
        kind: rule.audit_action
        for kind, rule in lc.TRANSITION_RULES.items()
        if rule.audit_action is not None
    }
    assert set(rule_named) & set(lc.AUDIT_NAME_BY_EXTRA_KIND) == set(), (
        "имя рода живёт в двух носителях правила: "
        f"{sorted(set(rule_named) & set(lc.AUDIT_NAME_BY_EXTRA_KIND))}"
    )


# --- значения разбора и границы: снятый контроль обязан менять наблюдаемое число (`R4`) ------


def test_версия_на_входе_в_каждое_состояние_называется_построчно(tmp_path: Path) -> None:
    """`entry_versions` сверяется построчно: счётчики внутри разбора видны напрямую.

    До этой пробы числа внутри функции не сверялись ничем: снятое сравнение рода записи
    оставляло версию устаревшей или нулевой, а планировщик про это молчал.
    """
    tape = running_tape(tmp_path)
    tape.step("paused", at=CREATED_AT + timedelta(days=1))
    tape.params(publish(tape.carrier, ema_slow=27), at=CREATED_AT + timedelta(days=1, minutes=10))
    tape.step("started", at=CREATED_AT + timedelta(days=1, minutes=20))
    tape.step("stopped", at=CREATED_AT + timedelta(days=2))
    assert lc.entry_versions(tape.events) == {
        "draft": 1,
        "armed": 1,
        "running": 2,
        "paused": 1,
        "stopped": 2,
    }


def test_сутки_контура_называются_и_ровно_на_первом_запуске(tmp_path: Path) -> None:
    """Граница `now_utc` ровно на первом запуске контура — законный ноль, а не отказ."""
    tape = running_tape(tmp_path)
    first_start = tape.facts.started_at
    assert first_start is not None
    assert (
        lc.paper_days_in_contour(tape.events, contour=Contour.SANDBOX.value, now_utc=first_start)
        == 0
    )


@pytest.mark.parametrize("bad_value", ["3", True], ids=["версия-строкой", "версия-булево"])
def test_клетка_версии_отвергается_разбором_с_названием_типа(
    tmp_path: Path, bad_value: object
) -> None:
    """Клетку версии отсекает разбор до конструктора: в отказе называется тип, а не значение.

    Разбор и конструктор отказывают разными формулировками; проба сверяет форму «тип», иначе
    снятая целочисленная проверка разбора пряталась бы за более поздней проверкой конструктора.
    """
    payload = lc.encode_event(running_tape(tmp_path).events[0])
    instance = payload["instance"]
    assert isinstance(instance, dict)
    instance["version"] = bad_value
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.decode_event(payload)
    text = str(excinfo.value)
    assert "версия параметров" in text
    assert f"получено {type(bad_value).__name__}" in text


# --- названные пробелы набора проверок (`ADR-091` п. 14.5, срез `R5`) -----------------------
#
# Каждая проба ниже прощупывает охрану, снятие которой прежде не меняло ни одного запуска:
# к ней было не провести состояние, или к ней доходила соседняя охрана. Чекбокс `T-402` от
# этих проб не снимается: носителя состояния, отношения `strategy_events` и реестра плагинов
# срез не заводит.


@pytest.mark.parametrize(
    "raw_moment",
    ["2026-13-09T06:00:00+00:00", "шесть часов девятого декабря"],
    ids=["месяц-тринадцать", "не-дата-вовсе"],
)
def test_момент_который_не_разбирается_отвергается_ветвью_разбора(
    tmp_path: Path, raw_moment: str
) -> None:
    """Ветвь «момент не разобран» прощупана текстом, который `fromisoformat` не разбирает.

    Прежде до неё доходили только наивные моменты: их отсекает соседняя охрана «без часового
    пояса» (её снятие красно), и снятая ветвь разбора пряталась за ней. Отказ обязан назвать
    сам отклонённый текст: без него подмена клетки осталась бы необъяснённой.
    """
    tape = running_tape(tmp_path)
    payload = lc.encode_event(tape.events[-1])
    identity = payload["identity"]
    assert isinstance(identity, dict)
    identity["recorded_at"] = raw_moment
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.decode_event(payload)
    text = str(excinfo.value)
    assert "не разобран" in text
    assert raw_moment in text


def test_публикация_в_несуществующий_каталог_ленты_отвергается_до_записи(tmp_path: Path) -> None:
    """«Каталога ленты нет» прощупывает сама публикация, а не только чтение.

    Планировщику создания отсутствующий каталог легален: лента ещё не начата. `append_event`
    же не имеет права ни создать каталог, ни сорваться на обходе несуществующего — отказ
    сломанной предпосылки остаётся тем же классом, что и у других предпосылок.
    """
    carrier = carrier_of(tmp_path)
    digest = publish(carrier)
    (carrier.events / UID).rmdir()
    event = lc.plan_creation(
        strategy_uid=UID,
        strategy_kind="ta",
        contour=Contour.SANDBOX.value,
        params_digest=digest,
        config_root=carrier.configs,
        events_root=carrier.events,
        now_utc=CREATED_AT,
    )
    with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo:
        lc.append_event(carrier.events, event)
    text = str(excinfo.value)
    assert "каталога ленты" in text
    assert "не создаёт" in text
    assert not (carrier.events / UID).exists()


def test_занятое_имя_той_же_пары_номер_и_отпечаток_не_перезаписывается(tmp_path: Path) -> None:
    """Повтор той же пары «номер + отпечаток» отсекает охрана дубля, а не счётчик номеров.

    Повтор номера с другим отпечатком (`EVENT_SEQUENCE_TAKEN`) прощупан и раньше, поэтому
    снятая охрана `target.exists()` оставалась невидимой. Здесь занято ровно то же имя:
    счётчик опубликованных номеров считает только файлы, следующий номер законен, а
    перезапись занятого имени — отказ.
    """
    tape = running_tape(tmp_path)
    event = lc.plan_state_change(
        tape.facts, tape.events, kind="paused", now_utc=CREATED_AT + timedelta(hours=1)
    )
    directory = lc.events_dir(tape.carrier.events, UID)
    occupied = directory / event.file_name
    occupied.mkdir()
    before = sorted(item.name for item in directory.iterdir())
    with pytest.raises(lc.StrategyLifecycleSetupError) as excinfo:
        lc.append_event(tape.carrier.events, event)
    text = str(excinfo.value)
    assert "уже опубликована" in text
    assert event.file_name in text
    assert sorted(item.name for item in directory.iterdir()) == before


def test_второй_счёт_версий_сверяется_когда_версии_опубликованы(tmp_path: Path) -> None:
    """Второй счёт `R29` отверяет и тогда, когда первой причины нет: версия опубликована.

    Прежде пробы на расхождение счётчиков падали на первой причине — отпечатка нет среди
    опубликованных версий, и снятый второй счёт не красил ничего. Здесь отпечаток
    опубликован, а расхождение одно: лента называет на одну запись `params_version` больше
    (или на один отпечаток меньше), чем даёт история версий.
    """
    carrier = carrier_of(tmp_path)
    tape = Tape(carrier)
    tape.create(digest=publish(carrier))
    facts = tape.facts
    assert facts.params_hash in lc.published_digests(carrier.configs, UID)
    assert lc.reconcile_params(facts, config_root=carrier.configs) == (facts.params_hash,)
    for skewed in (
        dataclasses.replace(facts, params_versions=facts.params_versions + 1),
        dataclasses.replace(facts, params_history=facts.params_history[:-1]),
    ):
        assert skewed.params_hash in lc.published_digests(carrier.configs, UID)
        with pytest.raises(lc.StrategyTransitionRefused) as excinfo:
            lc.reconcile_params(skewed, config_root=carrier.configs)
        text = str(excinfo.value)
        assert lc.REFUSAL_PARAMS_HASH in text
        assert "второй счёт не сошёлся" in text


def test_подкаталог_с_именем_записи_назван_каталогом_а_не_файлом(tmp_path: Path) -> None:
    """Подкаталог внутри ленты называется каталогом, а не именем, не прошедшим грамматику.

    Имя подобрано по грамматике записи: без отдельной ветви каталог ушёл бы либо в находку
    «не является именем», либо в попытку прочесть каталог — и находка перестала бы отвечать,
    что именно лежит в каталоге экземпляра.
    """
    tape = running_tape(tmp_path)
    directory = lc.events_dir(tape.carrier.events, UID)
    shadow = f"{lc.EVENT_FILE_PREFIX}000004-{tape.events[-1].digest}{lc.EVENT_FILE_SUFFIX}"
    (directory / shadow).mkdir()
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.read_events(tape.carrier.events, UID)
    text = str(excinfo.value)
    assert f"каталог `{shadow}` внутри каталога ленты" in text
    assert "прочитан с находками" in text


@pytest.mark.parametrize("body", ["{}", "это не JSON"], ids=["пустой-объект", "не-json"])
def test_файл_ленты_с_нечитаемым_содержимым_назван_непрочитанным(tmp_path: Path, body: str) -> None:
    """Файл с именем записи, содержимое которого не разбирается, — находка «не прочитан».

    Отказ чтения файла ленты складывается из двух классов: `OSError` и отказа разбора. На
    тестовом носителе права не играются (dev-машина не выставляет POSIX-биты), поэтому
    проба ведёт второй, всегда измеримый путь, а находка обязана назвать сам файл: иначе
    «каталог прочитан с находками» не отвечал бы, где именно лежала находка.
    """
    tape = running_tape(tmp_path)
    directory = lc.events_dir(tape.carrier.events, UID)
    broken = (
        directory / f"{lc.EVENT_FILE_PREFIX}000004-{tape.events[-1].digest}{lc.EVENT_FILE_SUFFIX}"
    )
    broken.write_text(body, encoding="utf-8")
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.read_events(tape.carrier.events, UID)
    text = str(excinfo.value)
    assert f"файл `{broken.name}` не прочитан" in text
    assert "прочитан с находками" in text


def test_имя_файла_не_имеет_права_называть_чужой_номер(tmp_path: Path) -> None:
    """Файл переименован внутри грамматики: содержимое прежнее, а номер в имени — чужой.

    Прежние пробы меняли содержимое, и срабатывала сверка отпечатка в имени. Здесь отпечаток
    тот же, а номер другой — без отдельной сверки запись просто пропала бы из ленты:
    `read_events` вернул бы меньше записей и молчал.
    """
    tape = running_tape(tmp_path)
    directory = lc.events_dir(tape.carrier.events, UID)
    original = tape.events[-1]
    renamed = directory / f"{lc.EVENT_FILE_PREFIX}000004-{original.digest}{lc.EVENT_FILE_SUFFIX}"
    (directory / original.file_name).rename(renamed)
    with pytest.raises(lc.StrategyEventRecordError) as excinfo:
        lc.read_events(tape.carrier.events, UID)
    text = str(excinfo.value)
    assert lc.REFUSAL_NAME_MISMATCH in text
    assert renamed.name in text
    assert f"называет номер {original.seq}" in text
