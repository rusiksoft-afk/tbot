"""Жизненный цикл экземпляра стратегии: контур, состояние, смена версии параметров и лента событий.

Задача `T-402`, срез `R2`. Основания:

- `TZ` §4.7 — домен `strategies.state` (девять значений), `strategies.contour`, `strategies.version`,
  ленту событий стратегии (пункт §4.7 про события) и `REQ-strategy-engine-01` («изменение `params`
  работающей стратегии запрещено: нужен перевод в `paused`, новая версия параметров (`params_hash`)
  «с записью в ленту событий, затем запуск»);
- `TZ` §2.4 — `REQ-arch-05` (контур задаётся на экземпляре и фиксируется при создании; смена контура —
  отдельная операция с подтверждением TOTP и записью в журнал; смена не меняет идентификатор и историю),
  `REQ-arch-06` (переход `paper → production` только явным действием оператора и с проверкой
  «≥ N прогонов бэктеста и ≥ M дней в `paper`», значения N и M — конфигурация администратора,
  по умолчанию 3 и 10), `REQ-arch-07` и `AC-arch-07` (один токен не обслуживает одновременно песочницу
  и боевой контур; попытка отправить sandbox-заявку боевым токеном даёт явную ошибку и автосбой
  стратегии, а не «тихий» переход в другой контур);
- `TZ` §6.4 — коды `R04 STRATEGY_NOT_RUNNING` («состояние стратегии не `running`/`armed`») и
  `R29 PARAMS_HASH_MISMATCH` («параметры стратегии изменились „в обход“ UI»);
- `TZ` §2.5 п. 4 — неизвестные заявки дают изоляцию инструмента (`quarantine`);
- `TZ` §5.3 — сработавший `max_drawdown_pct` и отказ токена (401) переводят стратегии в
  `blocked_by_risk`, разблокировка — ручная и с TOTP.

**Носитель значения — файловый** (принятый ответ заказчика `file_carrier`, `docs/HANDOFF.md §4` п. 13;
по образцу `ADR-080`, `ADR-086`, `ADR-087`): отношения учётных записей стратегий и ленты событий из §4.7 этим
срезом **не заводятся**, ревизий Alembic нет, голова `0008`, слоты `0009`/`0010` (бронь `ADR-051`) и
разрешённый `0011` не занимались. Лента событий — единственный носитель состояния: записи публикуются
по одной и только добавляются, а **состояние нигде не хранится** — его пересчитывает свёртка ленты.
Запрет правки решает этот слой (охрана), а не база: таблицы нет, поэтому «правка в обход» обязана
читаться отказом здесь, а не отсутствием триггера там.

Чего этот срез **не** делает (и не изображает сделанным):

- маршрута консоли `PUT` параметров с ответом `409` (`AC-strategy-engine-01`) — здесь только то
  решение, которое маршрут обязан выдать: `StrategyTransitionRefused` со словом
  `PARAM_CHANGE_REQUIRES_PAUSE`;
  страница конфигурации стратегии (§9.3 п. 8) и мастер создания (`T-406`, `T-407`) не заводятся;
- писателя строк `audit_log`: имена журнала, которые обязана породить каждая смена состояния,
  заперты реестром `TRANSITION_RULES` и сверяются с `AUDIT_ACTIONS` контрактом, но строку пишет слой
  `apps/engine`/`apps/web` (его нет);
- клиента брокера (`T-201`) и канала `tgbot` (`T-714`): `AC-arch-07` и алерт `STRATEGY_BLOCKED` (§10.3)
  здесь имеют только доменное следствие — переход в `error`/`blocked_by_risk` и слово отказа;
- реестра плагинов и импорт-хука (`REQ-strategy-engine-02`) — `T-402` остаётся открытой;
- правил входа `§5.2` (`T-405`) и стратегии `grid` (`T-404`).

Слова отказа — закрытый перечень `REFUSAL_WORDS`; каждое обязано звучать в слое не один раз,
иначе снятая ветвь отказа остаётся зелёной:

- версии параметров: `PARAM_CHANGE_REQUIRES_PAUSE` (правка у работающего экземпляра),
  `PARAMS_VERSION_UNCHANGED` («новая» версия совпала с нынешней), `PARAMS_VERSION_NOT_PUBLISHED`
  (лента ссылается на неопубликованную конфигурацию), `R29 PARAMS_HASH_MISMATCH` (лента и каталог
  версий разошлись);
- переходы: `TRANSITION_FORBIDDEN` (перехода нет в `TRANSITION_RULES`; в том числе вход в `running`
  из `paused` без новой версии параметров) и `STRATEGY_KIND_UNKNOWN` (рода стратегии нет в
  закрытом перечне);
- подтверждение оператора: `TOTP_CONFIRMATION_REQUIRED` (операция ждёт TOTP) и
  `TOTP_CONFIRMATION_UNCALLED_FOR` (TOTP заявлен операцией, которая его не просила);
- контур: `CONTOUR_UNCHANGED` (целевой контур равен нынешнему), `CONTOUR_CHANGE_REQUIRES_STOP`
  (живой экземпляр контур не меняет), `CONTOUR_CREDENTIAL_MISMATCH` (кредитование не того контура),
  `PAPER_NO_BROKER_MUTATION` (§2.4: у `paper` нет права на брокерскую мутацию),
  `R04 STRATEGY_NOT_RUNNING` (намерение не живому экземпляру);
- гейт `paper → production` (`REQ-arch-06`): `PRODUCTION_GATE_RUNS_SHORT`,
  `PRODUCTION_GATE_PAPER_DAYS_SHORT`, `PRODUCTION_GATE_COUNTS_DIVERGED` (два независимых счёта дней
  разошлись) и `GATE_FACTS_NEGATIVE` (отрицательное число в свидетельстве);
- лента событий: `EVENT_SEQUENCE_TAKEN`, `EVENT_SEQUENCE_JUMP`, `TAPE_SEQUENCE_GAP`,
  `TAPE_STATE_DIVERGED`, `TAPE_VERSION_DIVERGED`, `TAPE_TIME_REWIND`, `TAPE_CREATION_MISSING`,
  `EVENT_NAME_MISMATCH` и `CARRIER_ROOTS_COLLIDE` (каталоги версий и ленты пересеклись).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Final

from packages.common.config import Contour
from packages.strategy_engine.contract import require_aware_moment
from packages.strategy_engine.params import (
    DIGEST_HEX_CHARS,
    STRATEGY_KINDS,
    StrategyParamsSetupError,
    config_versions,
    require_params_hash,
    require_strategy_uid,
)

# ─── формы записи ──────────────────────────────────────────────────────────────────────────────

#: Форма одной записи ленты событий стратегии. Отдельная от `strategy-config/1`: конфигурация
#: версии не знает ни о запуске, ни о контуре (`ADR-087` п. 9), и смешивать их — значит сделать
#: правку контура правкой параметров.
EVENT_SCHEMA: Final = "strategy-event/1"

#: Канонический материал, из которого считается отпечаток записи. Тот же приём, что у
#: `strategy-params-canonical/1`: отпечаток считается от смысла, а не от байтов документа.
CANONICAL_FORM: Final = "strategy-event-canonical/1"

EVENT_FILE_PREFIX: Final = "event-"
EVENT_FILE_SUFFIX: Final = ".json"
EVENT_PART_SUFFIX: Final = ".part"

#: Ширина числа в имени файла ленты. Разрешающий ключ порядка обязан быть фиксированной ширины,
#: иначе `event-10` отсортируется раньше `event-9` и лента читалась бы не по порядку событий.
EVENT_SEQ_WIDTH: Final = 6
EVENT_SEQ_MAX: Final = 999_999

ROOT_KEYS: Final[tuple[str, ...]] = (
    "event_schema",
    "identity",
    "instance",
    "event",
    "gate",
    "digest",
)
IDENTITY_KEYS: Final[tuple[str, ...]] = ("strategy_uid", "seq", "recorded_at")
INSTANCE_KEYS: Final[tuple[str, ...]] = (
    "strategy_kind",
    "contour",
    "contour_prev",
    "state",
    "state_prev",
    "version",
    "params_hash",
    "params_hash_prev",
)
EVENT_SECTION_KEYS: Final[tuple[str, ...]] = ("kind", "totp_confirmed")
GATE_KEYS: Final[tuple[str, ...]] = (
    "backtest_run_count",
    "paper_days_measured",
    "paper_days_tape",
    "min_backtest_run_count",
    "min_paper_days_kept",
)

#: Закрытый раздел «свидетельство гейта»: он обязан быть заполнен ровно на `contour_change` с
#: переходом в боевой контур, и обязан быть пустым (`null`) на остальных записях. Раздел не
#: хранит решение «разрешено/запрещено» — он хранит **числа**, которыми гейт измерял в момент
#: операции, чтобы повторный разбор не пересчитывал прошлое по нынешним настройкам.
GATE_KIND_MARK: Final = "contour_change"

# ─── домены: контур, состояние, род стратегии ─────────────────────────────────────────────────

#: Контуры — `TZ` §2.4. Единственный носитель написания — `Contour` из `packages/common/config.py`:
#: второй список разъехался бы с настройкой процесса молча, и контракт запрещает слою держеть
#: литералы контуров.
CONTOURS: Final[tuple[str, ...]] = tuple(member.value for member in Contour)

#: Домен состояния экземпляра — дословно проверочное ограничение `strategies.state` (§4.7).
#: Порядок сохранен тот же, что в тексте ТЗ, и контракт сверяет его с текстом `§4.7`, а не с памятью.
INSTANCE_STATES: Final[tuple[str, ...]] = (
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

#: «Работающая стратегия» в смысле `REQ-strategy-engine-01`. Основание — код `R04` из перечня §6.4:
#: «состояние стратегии не `running`/`armed`». Сужать до одного `running` слой не вправе: правка
#: параметров у `armed` тоже запрещена, и `armed` — состояние допуска к сигналам (§2.5 п. 6).
RUNNING_STATES: Final[tuple[str, ...]] = ("running", "armed")

#: Состояния, из которых смена контура законна. Основание — `AC-arch-07`: «тихий» переход в другой
#: контур запрещён, а торговля адресует заявки контуру; менять контур у экземпляра, который допущен
#: к сигналам или торгует, — значит переадресовать живые заявки без единого признака.
CONTOUR_CHANGE_STATES: Final[tuple[str, ...]] = ("draft", "paused", "stopped")

#: Состояния, в которых экземпляр ждёт разбора оператором (§5.3, §2.5 п. 4, §10.3
#: `STRATEGY_BLOCKED`). Из них выход — только ручная разблокировка (`released`) с TOTP.
SUSPENDED_STATES: Final[tuple[str, ...]] = ("blocked_by_risk", "error", "quarantined")

#: Терминальное состояние: исходящих переходов нет (`§4.7`: `archived`; уход записи в этом проекте —
#: архивированием, а не удалением, `ADR-020`). Перечень держит границу: «у состояния нет выхода»
#: обязано быть названным свойством домена, а не отсутствием правила по забывчивости.
TERMINAL_STATES: Final[tuple[str, ...]] = ("archived",)

#: Число состояний, названных ТЗ, и число состояний, в которых лента обязана иметь запись о входе.
#: Значение держит контракт как нижнюю границу домена.
MIN_INSTANCE_STATES: Final = 9

#: Род стратегии экземпляра читается тем же носителем, что и конфигурация параметров:
#: `params.STRATEGY_KINDS`. Второй список родов красит контракт `ADR-087`.
STRATEGY_KIND_NAMES: Final[tuple[str, ...]] = tuple(STRATEGY_KINDS)

# ─── роды записей ленты (закрытый перечень) ────────────────────────────────────────────────────

#: Роды записей ленты событий. Закрытый перечень: запись ленты обязана называть один из этих
#: родов, а род обязан иметь правило перехода — иначе «состояние изменилось» остаётся словом без
#: правила, и проверить его нечем.
EVENT_KINDS: Final[tuple[str, ...]] = (
    "created",
    "params_version",
    "contour_change",
    "admitted",
    "started",
    "paused",
    "stopped",
    "archived",
    "risk_blocked",
    "faulted",
    "quarantined",
    "released",
)

#: Имена журнала аудита, которые обязана породить лента событий стратегии (`TZ` §8.7 после
#: дополнения к редакции 1.0 от 12.12.2026 — `ADR-094`; `REQ-arch-05` «запись в audit log» при
#: смене контура). Слой этих имён **не импортирует**: реестр `AUDIT_ACTIONS` держит
#: `packages/identity`, а плагин стратегии не имеет доступа к модулям `identity`
#: (`REQ-strategy-engine-02`), поэтому имена заперты здесь текстом, а их существование
#: сверяет контрактом тест — тот же приём, что у кодов `R04`/`R29`.
AUDIT_STARTED: Final = "strategy.started"
AUDIT_PAUSED: Final = "strategy.paused"
AUDIT_STOPPED: Final = "strategy.stopped"
AUDIT_CONTOUR_CHANGED: Final = "strategy.contour_changed"
AUDIT_TAPE_APPENDED: Final = "strategy.tape_appended"
AUDIT_PARAMS_VERSION_BUMPED: Final = "strategy.params_version_bumped"
AUDIT_STATE_CHANGED: Final = "strategy.state_changed"

#: Имена журнала для родов записей ленты, у которых таблица переходов (`TRANSITION_RULES`)
#: имени не держит: `created` и `params_version` — служебные записи ленты, а `admitted`,
#: `archived`, `risk_blocked`, `faulted`, `quarantined`, `released` — смена состояния, не
#: названная в §8.7 по роду. Дополнение к редакции 1.0 §8.7 (срез `ADR-094`) дало этим родам
#: имя `strategy.state_changed` («смена состояния экземпляра стратегии, названная род записей
#: ленты, отличных от запуска, паузы и остановки»), публикации ленты — `strategy.tape_appended`,
#: а выпуску версии параметров — `strategy.params_version_bumped`. Второго словаря имён нет:
#: роды `started`, `paused`, `stopped` и `contour_change` держит имя таблица переходов, а этот
#: перечень покрывает ровно остальные роды `EVENT_KINDS`; замкнутость сверяет контракт, поэтому
#: новый род ленты не сможет молча остаться без имени журнала.
AUDIT_NAME_BY_EXTRA_KIND: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "created": AUDIT_TAPE_APPENDED,
        "params_version": AUDIT_PARAMS_VERSION_BUMPED,
        "admitted": AUDIT_STATE_CHANGED,
        "archived": AUDIT_STATE_CHANGED,
        "risk_blocked": AUDIT_STATE_CHANGED,
        "faulted": AUDIT_STATE_CHANGED,
        "quarantined": AUDIT_STATE_CHANGED,
        "released": AUDIT_STATE_CHANGED,
    }
)
MIN_AUDIT_NAME_BY_EXTRA_KIND: Final = 8

#: Имена, которые слой называет как обязательные для журнала: контракт сверяет каждое с
#: `AUDIT_ACTIONS`, и пропажа имени из реестра красит CI, а не остаётся «будет потом».
AUDIT_REQUIRED_NAMES: Final[tuple[str, ...]] = (
    AUDIT_STARTED,
    AUDIT_PAUSED,
    AUDIT_STOPPED,
    AUDIT_CONTOUR_CHANGED,
    AUDIT_TAPE_APPENDED,
    AUDIT_PARAMS_VERSION_BUMPED,
    AUDIT_STATE_CHANGED,
)
MIN_AUDIT_REQUIRED_NAMES: Final = 7

#: Число имён, которые обязано порождать закрытое правило. Сами имена перечислены ниже у
#: правила и пересчитываются им: перечень-алиас `AUDIT_PRODUCED_NAMES = AUDIT_REQUIRED_NAMES`
#: делал бы равенство «требует ⟺ порождает» тождеством, и снятая ветвь правила осталась бы
#: зелёной (`ADR-091` п. 6: значения пересчитываются, а не хранятся вторым полем).
MIN_AUDIT_PRODUCED_NAMES: Final = 7

#: Разрыв закрытого реестра `§8.7` был назван срезом `R2` задачи `T-402` (`ADR-091` п. 5):
#: ТЗ требует запись в журнал при смене контура («смена контура — отдельная операция с
#: подтверждением TOTP и записью в audit log») и при каждой публикации записи ленты (§4.7), но
#: закрытый перечень §8.7 имён для этих событий не называл, а правка закрытого перечня —
#: решение заказчика, не выбор агента. Слой не придумывал имя молча и не выдавал
#: несуществующее за существующее: он держал требуемое имя отдельным перечнем **разрыва**.
#: **Разрыв закрыт решением заказчика от 12.12.2026** (пакет ответов
#: `30838030-e0ee-461e-9c82-8f21e66bae20`, ответ `add_contour_changed`, выбор
#: `contour_plus_tape`): четыре имени вписаны в §8.7 пометкой к редакции 1.0 и в реестр
#: `AUDIT_ACTIONS` тем же срезом, оформленным `ADR-094`. Перечень остаётся в носителе пустым и
#: обязано быть пустым: контракт краснеет, если под ним снова появится любое имя — это значит,
#: что реестр §8.7 опять отстал от того, что требует §4.7, и молчать об этом нельзя.
AUDIT_MISSING_NAMES: Final[tuple[str, ...]] = ()


@dataclass(frozen=True)
class TransitionRule:
    """Правило перехода: из каких состояний, в какое, с TOTP, каким именем журнала и зачем.

    Правило не хранит число: `version` меняется только родом `params_version`, и это пересчитывает
    свёртка ленты, а не поле правила.
    """

    kind: str
    from_states: tuple[str, ...]
    to_state: str
    requires_totp: bool
    audit_action: str | None
    basis: str
    #: Исходные состояния, для которых переход законен только после **новой** версии параметров.
    #: Пауза без смены версии не может оправдать повторный вход в `running`: `REQ-strategy-engine-01`
    #: требует «перевод в `paused` → новая версия → запуск», и этот порядок обязан быть проверяемым.
    new_version_from: tuple[str, ...] = ()


def _transition_rules() -> MappingProxyType[str, TransitionRule]:
    """Закрытая таблица переходов (`TZ` §4.7 домен состояния + §5.3, §2.5 п. 4, §2.4).

    ТЗ задаёт **домен** состояний и несколько отдельных правил, но не таблицу переходов: таблица —
    оформление этого среза (`ADR-091` п. 4), и каждое её правило обязано называть основание.
    Переход, которого в таблице нет, отвергается словом `TRANSITION_FORBIDDEN`, а не молчанием.
    """
    rules = (
        TransitionRule(
            kind="created",
            from_states=(),
            to_state="draft",
            requires_totp=False,
            audit_action=None,
            basis="§4.7: `draft` — созданная конфигурация; §2.5 п. 6: допуск к сигналам отдельно",
        ),
        TransitionRule(
            kind="admitted",
            from_states=("draft", "paused", "stopped"),
            to_state="armed",
            requires_totp=False,
            audit_action=None,
            basis="§2.5 п. 6 «допуск стратегий к сигналам только после успешных шагов 1–5»; `R04` принимает `armed`; остановленный экземпляр допускается заново, а не «возобновляется» молча",
        ),
        TransitionRule(
            kind="started",
            from_states=("armed", "paused"),
            new_version_from=("paused",),
            to_state="running",
            requires_totp=False,
            audit_action=AUDIT_STARTED,
            basis="§8.7 «старт … стратегии»; §4.7 `started_at`; из `paused` вход в `running` законен только после новой версии параметров (`REQ-strategy-engine-01`): пауза без новой версии не оправдывает допуск",
        ),
        TransitionRule(
            kind="paused",
            from_states=("running", "armed"),
            to_state="paused",
            requires_totp=False,
            audit_action=AUDIT_PAUSED,
            basis="§8.7 «… пауза …»; `REQ-strategy-engine-01` требует перевод в `paused` до новой версии",
        ),
        TransitionRule(
            kind="stopped",
            from_states=("running", "armed", "paused"),
            to_state="stopped",
            requires_totp=False,
            audit_action=AUDIT_STOPPED,
            basis="§8.7 «… стоп стратегии»; §4.7 `stopped_at`",
        ),
        TransitionRule(
            kind="archived",
            from_states=("stopped",),
            to_state="archived",
            requires_totp=False,
            audit_action=None,
            basis="§4.7 домен состояния: `archived`; уход записи в этом проекте — архивированием, а не удалением (`ADR-020`)",
        ),
        TransitionRule(
            kind="params_version",
            from_states=("draft", "paused"),
            to_state="__same__",
            requires_totp=False,
            audit_action=None,
            basis="`REQ-strategy-engine-01`: новая версия параметров — у остановленной или черновика; запись обязана быть в ленте событий (§4.7)",
        ),
        TransitionRule(
            kind="contour_change",
            from_states=CONTOUR_CHANGE_STATES,
            to_state="__same__",
            requires_totp=True,
            audit_action=AUDIT_CONTOUR_CHANGED,
            basis="`REQ-arch-05`: смена контура — отдельная операция с подтверждением TOTP и записью в журнал; `AC-arch-07` запрещает «тихий» переход",
        ),
        TransitionRule(
            kind="risk_blocked",
            from_states=("running", "armed"),
            to_state="blocked_by_risk",
            requires_totp=False,
            audit_action=None,
            basis="§5.3: сработавший `max_drawdown_pct` и отказ токена (401) дают `blocked_by_risk`; §6.4 `R12`/`R01` — решение риск-гейта",
        ),
        TransitionRule(
            kind="faulted",
            from_states=("running", "armed"),
            to_state="error",
            requires_totp=False,
            audit_action=None,
            basis="`AC-arch-07`: автосбой стратегии при несовпадении контура и токена; §10.3 `STRATEGY_BLOCKED` называет `error` средью алерта",
        ),
        TransitionRule(
            kind="quarantined",
            from_states=("running", "armed"),
            to_state="quarantined",
            requires_totp=False,
            audit_action=None,
            basis="§2.5 п. 4: неизвестные заявки → изоляция инструмента (`quarantine`), торговля блокируется до разбора",
        ),
        TransitionRule(
            kind="released",
            from_states=SUSPENDED_STATES,
            to_state="paused",
            requires_totp=True,
            audit_action=None,
            basis="§5.3 «требуется ручная разблокировка (TOTP)»; возврат сразу в торговлю исключён — запуск остаётся отдельной операцией (`started`)",
        ),
    )
    return MappingProxyType({rule.kind: rule for rule in rules})


TRANSITION_RULES: Final[MappingProxyType[str, TransitionRule]] = _transition_rules()

#: Род записи, который не меняет состояние: лента обязана хранить то же состояние, что и до записи,
#: иначе «версия параметров изменилась» выглядела бы сменой состояния, а смена контура — правкой
#: параметров.
SAME_STATE_KINDS: Final[tuple[str, ...]] = ("params_version", "contour_change")

# ─── контур ↔ токен и контур ↔ мутации (`REQ-arch-07`, `AC-arch-07`, §2.4) ─────────────────────

#: Какой записи `credentials.kind` принадлежит токен контура. Перечень `kind` держит
#: `packages/credentials/vault.py` (`ADR-043`: AAD замкнут двумя значениями, третье — изменение
#: привязки существующих строк), поэтому здесь только **отображение контура на уже существующее
#: имя**, а не новый домен; равенство с `CREDENTIAL_KINDS` сверяет контракт.
#:
#: `paper` читает реальные котировки боевого контура (§2.4), поэтому его счёт — боевая запись,
#: а мутаций у `paper` нет вовсе (следующая таблица). `sandbox` — отдельная запись и отдельный
#: токен (`REQ-arch-07`).
CONTOUR_CREDENTIAL_KIND: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "sandbox": "invest_sandbox",
        "paper": "invest_prod",
        "production": "invest_prod",
    }
)

#: Разрешены ли контуру брокерские мутации. §2.4 таблицы: `paper` — «только внутренняя книга
#: (`order_executor.paper`)», `sandbox` — песочница брокера, `production` — боевой контур.
#: Запрет `paper` адресован мутациям, а не чтениям: котировки `paper` берёт боевые.
CONTOUR_BROKER_MUTATION: Final[MappingProxyType[str, bool]] = MappingProxyType(
    {"sandbox": True, "paper": False, "production": True}
)

#: Значения N и M гейта `paper → production` по умолчанию — числа `REQ-arch-06` («по умолчанию 3
#: и 10»). Это **не** настройки процесса: гейт принимает пороги параметром, чтобы администраторская
#: конфигурация не требовала второго носителя в этом срезе (названо `ADR-091` п. 8).
MIN_GATE_BACKTEST_RUNS: Final = 3
MIN_GATE_PAPER_DAYS: Final = 10

SECONDS_PER_DAY: Final = 86_400

# ─── слова отказов (закрытый перечень) ────────────────────────────────────────────────────────

REFUSAL_PARAM_PAUSE: Final = "PARAM_CHANGE_REQUIRES_PAUSE"
REFUSAL_PARAM_UNCHANGED: Final = "PARAMS_VERSION_UNCHANGED"
REFUSAL_PARAM_NOT_PUBLISHED: Final = "PARAMS_VERSION_NOT_PUBLISHED"
REFUSAL_PARAMS_HASH: Final = "R29 PARAMS_HASH_MISMATCH"
REFUSAL_TRANSITION: Final = "TRANSITION_FORBIDDEN"
REFUSAL_TOTP: Final = "TOTP_CONFIRMATION_REQUIRED"
REFUSAL_CONTOUR_SAME: Final = "CONTOUR_UNCHANGED"
REFUSAL_CONTOUR_STATE: Final = "CONTOUR_CHANGE_REQUIRES_STOP"
REFUSAL_GATE_RUNS: Final = "PRODUCTION_GATE_RUNS_SHORT"
REFUSAL_GATE_DAYS: Final = "PRODUCTION_GATE_PAPER_DAYS_SHORT"
REFUSAL_GATE_COUNTS: Final = "PRODUCTION_GATE_COUNTS_DIVERGED"
REFUSAL_CREDENTIAL_CONTOUR: Final = "CONTOUR_CREDENTIAL_MISMATCH"
REFUSAL_PAPER_MUTATION: Final = "PAPER_NO_BROKER_MUTATION"
REFUSAL_NOT_RUNNING: Final = "R04 STRATEGY_NOT_RUNNING"
REFUSAL_SEQ_TAKEN: Final = "EVENT_SEQUENCE_TAKEN"
REFUSAL_SEQ_JUMP: Final = "EVENT_SEQUENCE_JUMP"
REFUSAL_TAPE_HOLE: Final = "TAPE_SEQUENCE_GAP"
REFUSAL_TAPE_STATE: Final = "TAPE_STATE_DIVERGED"
REFUSAL_TAPE_VERSION: Final = "TAPE_VERSION_DIVERGED"
REFUSAL_TAPE_TIME: Final = "TAPE_TIME_REWIND"
REFUSAL_TAPE_CREATION: Final = "TAPE_CREATION_MISSING"
REFUSAL_NAME_MISMATCH: Final = "EVENT_NAME_MISMATCH"
REFUSAL_CARRIER_COLLIDE: Final = "CARRIER_ROOTS_COLLIDE"
REFUSAL_KIND_UNKNOWN: Final = "STRATEGY_KIND_UNKNOWN"
REFUSAL_FACTS_NEGATIVE: Final = "GATE_FACTS_NEGATIVE"
REFUSAL_TOTP_UNUSED: Final = "TOTP_CONFIRMATION_UNCALLED_FOR"

#: Закрытый перечень слов отказа: каждое обязано встречаться в слое хотя бы дважды (объявление и
#: использование), иначе снятая ветвь отказа остаётся зелёной (`ADR-088` приём `PLANNER_CONTROL_WORDS`).
REFUSAL_WORDS: Final[tuple[str, ...]] = (
    REFUSAL_PARAM_PAUSE,
    REFUSAL_PARAM_UNCHANGED,
    REFUSAL_PARAM_NOT_PUBLISHED,
    REFUSAL_PARAMS_HASH,
    REFUSAL_TRANSITION,
    REFUSAL_TOTP,
    REFUSAL_CONTOUR_SAME,
    REFUSAL_CONTOUR_STATE,
    REFUSAL_GATE_RUNS,
    REFUSAL_GATE_DAYS,
    REFUSAL_GATE_COUNTS,
    REFUSAL_CREDENTIAL_CONTOUR,
    REFUSAL_PAPER_MUTATION,
    REFUSAL_NOT_RUNNING,
    REFUSAL_SEQ_TAKEN,
    REFUSAL_SEQ_JUMP,
    REFUSAL_TAPE_HOLE,
    REFUSAL_TAPE_STATE,
    REFUSAL_TAPE_VERSION,
    REFUSAL_TAPE_TIME,
    REFUSAL_TAPE_CREATION,
    REFUSAL_NAME_MISMATCH,
    REFUSAL_CARRIER_COLLIDE,
    REFUSAL_KIND_UNKNOWN,
    REFUSAL_FACTS_NEGATIVE,
    REFUSAL_TOTP_UNUSED,
)

# ─── отказы ────────────────────────────────────────────────────────────────────────────────────


class StrategyLifecycleError(ValueError):
    """Отказ жизненного цикла экземпляра: причины читаемы и собираются списком."""


class StrategyLifecycleSetupError(StrategyLifecycleError):
    """Сломана предпосылка: нет каталога, каталоги носителей совпали, аргумент не того рода."""


class StrategyEventRecordError(StrategyLifecycleError):
    """Запись ленты не разобрана: чужая форма, пропавшая клетка, отпечаток не совпал с именем."""


class StrategyTransitionRefused(StrategyLifecycleError):
    """Охрана запретила операцию.

    Именно это ожидает маршрут консоли, чтобы ответить `409` с объяснением
    (`AC-strategy-engine-01`: «PUT параметров в `running` → 409 и объяснение в UI»). Слой не знает
    про HTTP и не держит код ответа: он держит решение и его слово, а перевод в `409` делает слой
    маршрута (`ADR-091` п. 7).
    """


class StrategyContourRefused(StrategyTransitionRefused):
    """Отказ, касающийся контура: гейт `paper → production`, токен контура, мутации `paper`."""


# ─── проверки доменов ─────────────────────────────────────────────────────────────────────────


def require_contour(value: object, *, where: str = "контур экземпляра") -> str:
    if not isinstance(value, Contour):
        if isinstance(value, str) and value in CONTOURS:
            return value
        raise StrategyEventRecordError(
            f"{where}: ожидается один из контуров §2.4 ({', '.join(CONTOURS)}), получено {value!r}"
        )
    return value.value


def require_state(value: object, *, where: str = "состояние экземпляра") -> str:
    if not isinstance(value, str) or value not in INSTANCE_STATES:
        raise StrategyEventRecordError(
            f"{where}: ожидается одно из состояний §4.7 ({', '.join(INSTANCE_STATES)}), "
            f"получено {value!r}"
        )
    return value


def require_event_kind(value: object, *, where: str = "род записи ленты") -> str:
    if not isinstance(value, str) or value not in TRANSITION_RULES:
        raise StrategyEventRecordError(
            f"{where}: ожидается один из родов ленты ({', '.join(EVENT_KINDS)}), получено {value!r}"
        )
    return value


def require_strategy_kind(value: object, *, where: str = "род стратегии") -> str:
    if not isinstance(value, str) or value not in STRATEGY_KIND_NAMES:
        raise StrategyEventRecordError(
            f"{where}: ожидается род стратегии, покрытый носителем параметров "
            f"({', '.join(STRATEGY_KIND_NAMES)}), получено {value!r}: {REFUSAL_KIND_UNKNOWN}"
        )
    return value


def require_event_seq(value: object, *, where: str = "номер записи ленты") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise StrategyEventRecordError(f"{where}: ожидается натуральное число, получено {value!r}")
    if value > EVENT_SEQ_MAX:
        raise StrategyEventRecordError(
            f"{where}: {value} не помещается в имя файла шириной {EVENT_SEQ_WIDTH} знаков "
            f"(потолок {EVENT_SEQ_MAX})"
        )
    return value


def _as_mapping(value: object, where: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise StrategyEventRecordError(
            f"{where}: ожидается набор именованных клеток, получено {type(value).__name__}"
        )
    return value


def _require_keys(payload: Mapping[str, object], keys: Sequence[str], *, where: str) -> None:
    missing = sorted(set(keys) - set(payload))
    extra = sorted(set(payload) - set(keys))
    if missing or extra:
        raise StrategyEventRecordError(
            f"{where}: набор клеток разошёлся: нет {missing}, лишнее {extra} — "
            f"незнакомая клетка и пропавшая клетка отказывают одинаково, пока запись не разобрана"
        )


def _as_bool(value: object, where: str) -> bool:
    if not isinstance(value, bool):
        raise StrategyEventRecordError(
            f"{where}: ожидается `true`/`false`, получено {type(value).__name__}"
        )
    return value


def _as_int(value: object, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise StrategyEventRecordError(
            f"{where}: ожидается целое число, получено {type(value).__name__}"
        )
    return value


def _optional_hash(value: object, where: str) -> str | None:
    if value is None:
        return None
    try:
        return require_params_hash(value)
    except StrategyParamsSetupError as exc:
        raise StrategyEventRecordError(f"{where}: {exc}") from exc


# ─── запись ленты ──────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ProductionGate:
    """Свидетельство гейта `paper → production`: числа, которыми гейт измерил в момент операции.

    Два счёта дней в `paper` держатся открыто: `paper_days_measured` подаёт вызывающий слой
    (например, по живым запускам процесса), `paper_days_tape` пересчитывает лента событий.
    Расхождение — отказ, а не «побеждает больший»: `REQ-arch-06` требует, чтобы дней было не меньше
    M, и какое из двух чисел настоящее, надо знать, а не угадывать.
    """

    backtest_run_count: int
    paper_days_measured: int
    paper_days_tape: int
    min_backtest_run_count: int
    min_paper_days_kept: int

    def __post_init__(self) -> None:
        for name, value in (
            ("backtest_run_count", self.backtest_run_count),
            ("paper_days_measured", self.paper_days_measured),
            ("paper_days_tape", self.paper_days_tape),
            ("min_backtest_run_count", self.min_backtest_run_count),
            ("min_paper_days_kept", self.min_paper_days_kept),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise StrategyEventRecordError(
                    f"гейт: клетка `{name}` ожидается целым числом, получено {type(value).__name__}"
                )
            if value < 0:
                raise StrategyEventRecordError(
                    f"гейт: клетка `{name}` отрицательная ({value}): {REFUSAL_FACTS_NEGATIVE}"
                )
        if self.paper_days_tape != self.paper_days_measured:
            raise StrategyContourRefused(
                f"{REFUSAL_GATE_COUNTS}: лента называет {self.paper_days_tape} дней в контуре "
                f"`paper`, вызывающий слой — {self.paper_days_measured}: второе независимое число "
                f"не совпало, а `REQ-arch-06` измеряется днями контура"
            )

    def encode(self) -> dict[str, object]:
        return {
            "backtest_run_count": self.backtest_run_count,
            "paper_days_measured": self.paper_days_measured,
            "paper_days_tape": self.paper_days_tape,
            "min_backtest_run_count": self.min_backtest_run_count,
            "min_paper_days_kept": self.min_paper_days_kept,
        }

    @property
    def shortfalls(self) -> tuple[str, ...]:
        reasons: list[str] = []
        if self.backtest_run_count < self.min_backtest_run_count:
            reasons.append(
                f"{REFUSAL_GATE_RUNS}: прогонов бэктеста {self.backtest_run_count}, требуется не меньше "
                f"{self.min_backtest_run_count} (`REQ-arch-06`)"
            )
        if self.paper_days_tape < self.min_paper_days_kept:
            reasons.append(
                f"{REFUSAL_GATE_DAYS}: дней в контуре `paper` {self.paper_days_tape}, требуется не "
                f"меньше {self.min_paper_days_kept} (`REQ-arch-06`)"
            )
        return tuple(reasons)


@dataclass(frozen=True)
class StrategyEvent:
    """Одна запись ленты событий стратегии: род, контур, состояние до и после, версия параметров.

    Состояние и версия **хранятся** в записи и одновременно **пересчитываются** свёрткой ленты:
    расхождение читается словом `TAPE_STATE_DIVERGED` / `TAPE_VERSION_DIVERGED`, а не тихой правкой
    истории. Отпечаток считается из смысла записи и попадает в имя файла, поэтому подмена клетки
    меняет имя, а не остаётся невидимой.
    """

    strategy_uid: str
    seq: int
    recorded_at: datetime
    kind: str
    strategy_kind: str
    contour: str
    contour_prev: str | None
    state: str
    state_prev: str | None
    version: int
    params_hash: str
    params_hash_prev: str | None
    totp_confirmed: bool
    gate: ProductionGate | None
    digest: str = ""

    def __post_init__(self) -> None:
        require_strategy_uid(self.strategy_uid)
        require_event_seq(self.seq)
        require_aware_moment(self.recorded_at, where="лента событий: recorded_at")
        kind = require_event_kind(self.kind)
        require_strategy_kind(self.strategy_kind)
        object.__setattr__(self, "contour", require_contour(self.contour))
        object.__setattr__(self, "contour_prev", require_contour_or_none(self.contour_prev))
        object.__setattr__(self, "state", require_state(self.state))
        object.__setattr__(self, "state_prev", require_state_or_none(self.state_prev))
        object.__setattr__(self, "params_hash", require_params_hash(self.params_hash))
        object.__setattr__(
            self, "params_hash_prev", _optional_hash(self.params_hash_prev, "`params_hash_prev`")
        )
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise StrategyEventRecordError(
                f"версия параметров ожидается натуральным числом, получено {self.version!r}"
            )
        rule = TRANSITION_RULES[kind]
        if rule.requires_totp and not self.totp_confirmed:
            raise StrategyTransitionRefused(
                f"{REFUSAL_TOTP}: род записи `{kind}` требует подтверждения TOTP ({rule.basis})"
            )
        if not rule.requires_totp and self.totp_confirmed:
            raise StrategyTransitionRefused(
                f"{REFUSAL_TOTP_UNUSED}: род записи `{kind}` не требует подтверждения TOTP, а "
                f"подтверждение заявлено: «подтверждено» не должно выглядеть следствием операции, "
                f"которая его не просила"
            )
        if kind == GATE_KIND_MARK:
            if self.gate is None:
                raise StrategyContourRefused(
                    f"{REFUSAL_GATE_COUNTS}: смена контура обязана нести свидетельство гейта "
                    f"(числа, которыми она измеряла), а не решение «разрешено»"
                )
        elif self.gate is not None:
            raise StrategyEventRecordError(
                f"свидетельство гейта допускается только у рода `{GATE_KIND_MARK}`, получено у `{kind}`"
            )
        object.__setattr__(self, "digest", event_digest(self))

    @property
    def file_name(self) -> str:
        return f"{EVENT_FILE_PREFIX}{self.seq:0{EVENT_SEQ_WIDTH}d}-{self.digest}{EVENT_FILE_SUFFIX}"


def require_contour_or_none(value: object) -> str | None:
    if value is None:
        return None
    return require_contour(value, where="прежний контур экземпляра")


def require_state_or_none(value: object) -> str | None:
    if value is None:
        return None
    return require_state(value, where="прежнее состояние экземпляра")


def canonical_event(event: StrategyEvent) -> str:
    """Канонический материал отпечатка: смысл записи без её отпечатка, в фиксированном порядке."""
    payload: dict[str, object] = {
        "canonical_form": CANONICAL_FORM,
        "strategy_uid": event.strategy_uid,
        "seq": event.seq,
        "recorded_at": event.recorded_at.isoformat(),
        "kind": event.kind,
        "strategy_kind": event.strategy_kind,
        "contour": event.contour,
        "contour_prev": event.contour_prev,
        "state": event.state,
        "state_prev": event.state_prev,
        "version": event.version,
        "params_hash": event.params_hash,
        "params_hash_prev": event.params_hash_prev,
        "totp_confirmed": event.totp_confirmed,
        "gate": None if event.gate is None else event.gate.encode(),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def event_digest(event: StrategyEvent) -> str:
    return hashlib.sha256(canonical_event(event).encode("utf-8")).hexdigest()


def encode_event(event: StrategyEvent) -> dict[str, object]:
    return {
        "event_schema": EVENT_SCHEMA,
        "identity": {
            "strategy_uid": event.strategy_uid,
            "seq": event.seq,
            "recorded_at": event.recorded_at.isoformat(),
        },
        "instance": {
            "strategy_kind": event.strategy_kind,
            "contour": event.contour,
            "contour_prev": event.contour_prev,
            "state": event.state,
            "state_prev": event.state_prev,
            "version": event.version,
            "params_hash": event.params_hash,
            "params_hash_prev": event.params_hash_prev,
        },
        "event": {
            "kind": event.kind,
            "totp_confirmed": event.totp_confirmed,
        },
        "gate": None if event.gate is None else event.gate.encode(),
        "digest": event.digest,
    }


def decode_event(payload: object, *, where: str = "запись ленты событий") -> StrategyEvent:
    """Прочитать запись целиком: незнакомая клетка и пропавшая клетка — один отказ."""
    root = _as_mapping(payload, where)
    _require_keys(root, ROOT_KEYS, where=where)
    if root["event_schema"] != EVENT_SCHEMA:
        raise StrategyEventRecordError(
            f"{where}: ожидается форма `{EVENT_SCHEMA}`, получено {root['event_schema']!r}: "
            f"документ другой версии формы с этим не сравнивается"
        )
    identity = _as_mapping(root["identity"], f"{where}: идентичность")
    _require_keys(identity, IDENTITY_KEYS, where=f"{where}: идентичность")
    instance = _as_mapping(root["instance"], f"{where}: экземпляр")
    _require_keys(instance, INSTANCE_KEYS, where=f"{where}: экземпляр")
    section = _as_mapping(root["event"], f"{where}: событие")
    _require_keys(section, EVENT_SECTION_KEYS, where=f"{where}: событие")

    raw_moment = identity["recorded_at"]
    if not isinstance(raw_moment, str):
        raise StrategyEventRecordError(
            f"{where}: момент ожидается текстом момента, получено {type(raw_moment).__name__}"
        )
    try:
        recorded_at = datetime.fromisoformat(raw_moment)
    except ValueError as exc:
        raise StrategyEventRecordError(f"{where}: момент `{raw_moment}` не разобран") from exc

    gate: ProductionGate | None = None
    gate_cell = root["gate"]
    if gate_cell is not None:
        gate_map = _as_mapping(gate_cell, f"{where}: свидетельство гейта")
        _require_keys(gate_map, GATE_KEYS, where=f"{where}: свидетельство гейта")
        gate = ProductionGate(
            backtest_run_count=_as_int(
                gate_map["backtest_run_count"], "гейт: `backtest_run_count`"
            ),
            paper_days_measured=_as_int(
                gate_map["paper_days_measured"], "гейт: `paper_days_measured`"
            ),
            paper_days_tape=_as_int(gate_map["paper_days_tape"], "гейт: `paper_days_tape`"),
            min_backtest_run_count=_as_int(
                gate_map["min_backtest_run_count"], "гейт: `min_backtest_run_count`"
            ),
            min_paper_days_kept=_as_int(
                gate_map["min_paper_days_kept"], "гейт: `min_paper_days_kept`"
            ),
        )

    event = StrategyEvent(
        strategy_uid=require_strategy_uid(identity["strategy_uid"]),
        seq=require_event_seq(identity["seq"]),
        recorded_at=require_aware_moment(recorded_at, where=f"{where}: recorded_at"),
        kind=require_event_kind(section["kind"]),
        strategy_kind=require_strategy_kind(instance["strategy_kind"]),
        contour=require_contour(instance["contour"]),
        contour_prev=require_contour_or_none(instance["contour_prev"]),
        state=require_state(instance["state"]),
        state_prev=require_state_or_none(instance["state_prev"]),
        version=_as_int(instance["version"], f"{where}: версия параметров"),
        params_hash=_require_hash(instance["params_hash"], f"{where}: `params_hash`"),
        params_hash_prev=_optional_hash(
            instance["params_hash_prev"], f"{where}: `params_hash_prev`"
        ),
        totp_confirmed=_as_bool(section["totp_confirmed"], f"{where}: `totp_confirmed`"),
        gate=gate,
    )
    stored = root["digest"]
    if not isinstance(stored, str) or stored != event.digest:
        raise StrategyEventRecordError(
            f"{where}: клетка `digest` не совпала с пересчитанным отпечатком записи: записано "
            f"{stored!r}, пересчитано {event.digest} — лента не вправе хранить решение, которого "
            f"её содержимое не подтверждает"
        )
    return event


def _require_hash(value: object, where: str) -> str:
    try:
        return require_params_hash(value)
    except StrategyParamsSetupError as exc:
        raise StrategyEventRecordError(f"{where}: {exc}") from exc


def event_text(event: StrategyEvent) -> str:
    return json.dumps(encode_event(event), sort_keys=True, indent=1, ensure_ascii=False) + "\n"


def parse_event_text(text: str) -> StrategyEvent:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise StrategyEventRecordError(f"запись ленты не разобрана как JSON: {exc}") from exc
    return decode_event(payload)


# ─── свёртка ленты: состояние нигде не хранится ───────────────────────────────────────────────


@dataclass(frozen=True)
class InstanceFacts:
    """Пересчитанное состояние экземпляра по ленте событий.

    Полей «текущее состояние» в носителе нет: есть лента и её свёртка. `events_per_kind` и
    `contour_changes` — второй счёт против `event_count`, а `version` — второй счёт против числа
    родов `params_version`.
    """

    strategy_uid: str
    strategy_kind: str
    contour: str
    state: str
    version: int
    params_hash: str
    created_at: datetime
    started_at: datetime | None
    stopped_at: datetime | None
    event_count: int
    params_versions: int
    contour_changes: int
    events_per_kind: MappingProxyType[str, int]
    params_history: tuple[str, ...]


def entry_versions(events: Sequence[StrategyEvent]) -> dict[str, int]:
    """Версия параметров на момент входа в каждое состояние: разбор одной ленты, один проход.

    Нужен и планировщику, и свёртке одним и тем же кодом: две реализации «версии на входе в
    `paused`» разъехались бы молча, а на них держит отказ целый порядок ленты.
    """
    versions: dict[str, int] = {}
    version = 0
    for event in events:
        rule = TRANSITION_RULES[event.kind]
        if event.kind == "created":
            version = event.version
        if event.kind in SAME_STATE_KINDS:
            if event.kind == "params_version":
                version = event.version
            continue
        versions[rule.to_state] = version
    return versions


def require_new_version_for_resume(
    rule: TransitionRule, state_prev: str, events: Sequence[StrategyEvent], version: int
) -> None:
    """Вход в `running` из `paused` требует новой версии параметров — словом `TRANSITION_FORBIDDEN`."""
    if not rule.new_version_from or state_prev not in rule.new_version_from:
        return
    entered = entry_versions(events).get(state_prev)
    if entered is None or version == entered:
        raise StrategyTransitionRefused(
            f"{REFUSAL_TRANSITION}: переход {rule.kind!r} из состояния {state_prev!r} требует новой "
            f"версии параметров (версия на входе в {state_prev!r} — {entered}, нынешняя — {version}): "
            "порядок `paused` → новая версия → запуск держит `REQ-strategy-engine-01`, а пауза без "
            "новой версии не оправдывает допуск"
        )


def fold_instance(events: Sequence[StrategyEvent]) -> InstanceFacts:
    """Развернуть ленту в состояние экземпляра: каждое состояние и каждая версия — пересчёт.

    Отказы свёртки — это находки ленты, а не «состояние неизвестно»:

    - лента пуста или начинается не с записи `created` — `{REFUSAL_TAPE_CREATION}`;
      номер записи обязан идти подряд — `{REFUSAL_TAPE_HOLE}`;
    - момент записи не раньше предыдущего — `{REFUSAL_TAPE_TIME}` (иначе «последний запуск» зависит
      от порядка чтения каталога);
      род записи разрешён только правилом перехода из **пересчитанного** состояния — `{REFUSAL_TRANSITION}`;
    - клетки `state`, `state_prev` и `version` обязаны совпасть с пересчётом — `{REFUSAL_TAPE_STATE}`
      и `{REFUSAL_TAPE_VERSION}`: иначе запись ленты была тихо переписана под нынешнее состояние;
    - клетка контура обязана совпасть с пересчётом: меняет её только род `contour_change`.
    """
    if not events:
        raise StrategyLifecycleSetupError(
            f"лента событий пуста: {REFUSAL_TAPE_CREATION} — экземпляр без записи создания не имеет "
            f"ни контура, ни версии параметров"
        )
    uid = events[0].strategy_uid
    contour: str | None = None
    state: str | None = None
    version = 0
    params_hash = ""
    created_at = events[0].recorded_at
    started_at: datetime | None = None
    stopped_at: datetime | None = None
    params_versions = 0
    contour_changes = 0
    per_kind: dict[str, int] = {}
    history: list[str] = []

    for index, event in enumerate(events):
        expected_seq = index + 1
        if event.strategy_uid != uid:
            raise StrategyEventRecordError(
                f"лента событий одного экземпляра обязана называть один идентификатор: запись "
                f"№{expected_seq} называет {event.strategy_uid!r}, лента — {uid!r}"
            )
        if index == 0 and event.kind != "created":
            raise StrategyEventRecordError(
                f"{REFUSAL_TAPE_CREATION}: первая запись ленты — род `{event.kind}`, а не "
                f"`created`: у экземпляра без записи создания нет ни контура, ни первой "
                "версии параметров, и идентификатор нечем заперт"
            )
        if event.seq != expected_seq:
            raise StrategyEventRecordError(
                f"{REFUSAL_TAPE_HOLE}: запись №{expected_seq} называется `{event.seq}` — лента "
                f"обязана идти подряд, иначе пропущенное событие нечем отличить от отсутствия"
            )
        if index > 0 and event.recorded_at < events[index - 1].recorded_at:
            raise StrategyEventRecordError(
                f"{REFUSAL_TAPE_TIME}: запись №{expected_seq} называет момент "
                f"{event.recorded_at.isoformat()} раньше предыдущей — порядок ленты читался бы по "
                f"именам файлов, а не по времени"
            )
        per_kind[event.kind] = per_kind.get(event.kind, 0) + 1
        rule = TRANSITION_RULES[event.kind]

        if event.kind == "created":
            if index != 0:
                raise StrategyEventRecordError(
                    f"{REFUSAL_TAPE_CREATION}: род `created` встречается повторно (запись №{expected_seq}) — "
                    f"идентификатор и история экземпляра не создаются заново (`REQ-arch-05`)"
                )
            if (
                event.contour_prev is not None
                or event.state_prev is not None
                or event.params_hash_prev is not None
                or event.version != 1
                or event.state != rule.to_state
            ):
                raise StrategyEventRecordError(
                    f"{REFUSAL_TAPE_CREATION}: запись создания №{expected_seq} называет предысторию "
                    f"(контур {event.contour_prev!r}, состояние {event.state_prev!r}, версия "
                    f"{event.version}): у создания предыстории нет, идентификатор и история "
                    f"экземпляра не создаются заново (`REQ-arch-05`)"
                )
            contour = event.contour
            state = rule.to_state
            version = 1
            params_hash = event.params_hash
            history.append(params_hash)
            created_at = event.recorded_at
        else:
            if state is None:
                raise StrategyEventRecordError(
                    f"{REFUSAL_TAPE_CREATION}: запись №{expected_seq} идёт до записи создания"
                )
            require_new_version_for_resume(rule, state, events[:index], version)
            if event.kind == "contour_change":
                if event.contour_prev != contour:
                    raise StrategyEventRecordError(
                        f"{REFUSAL_TAPE_STATE}: смена контура называет прежний контур "
                        f"{event.contour_prev!r}, лента к этой записи даёт {contour!r}"
                    )
                contour = event.contour
                contour_changes += 1
            elif event.contour != contour or event.contour_prev is not None:
                raise StrategyEventRecordError(
                    f"{REFUSAL_TAPE_STATE}: запись №{expected_seq} рода `{event.kind}` называет "
                    f"контур {event.contour!r} (прежний {event.contour_prev!r}), а пересчёт ленты "
                    f"даёт {contour!r}: контур меняет только `contour_change` (`REQ-arch-05`)"
                )
            if event.kind == "params_version":
                params_versions += 1
                version += 1
                params_hash = event.params_hash
                history.append(params_hash)
            else:
                if event.params_hash != params_hash:
                    raise StrategyEventRecordError(
                        f"{REFUSAL_PARAMS_HASH}: запись №{expected_seq} рода `{event.kind}` называет "
                        f"`params_hash`, которого лента к этому моменту не выдавала: правка параметров "
                        f"обязана быть записью `params_version` (`REQ-strategy-engine-01`)"
                    )

            expected_state = state if event.kind in SAME_STATE_KINDS else rule.to_state
            if event.state_prev != state:
                raise StrategyEventRecordError(
                    f"{REFUSAL_TAPE_STATE}: запись №{expected_seq} называет прежнее состояние "
                    f"{event.state_prev!r}, пересчёт ленты даёт {state!r}"
                )
            if event.state != expected_state:
                raise StrategyEventRecordError(
                    f"{REFUSAL_TAPE_STATE}: запись №{expected_seq} рода `{event.kind}` называет "
                    f"состояние {event.state!r}, правило перехода даёт {expected_state!r}"
                )
            if event.version != version:
                raise StrategyEventRecordError(
                    f"{REFUSAL_TAPE_VERSION}: запись №{expected_seq} называет версию параметров "
                    f"{event.version}, пересчёт по записям `params_version` даёт {version}"
                )
            if event.kind == "started":
                started_at = event.recorded_at
            elif event.kind == "stopped":
                stopped_at = event.recorded_at
            state = expected_state

    if state is None or contour is None:
        raise StrategyLifecycleSetupError(
            f"{REFUSAL_TAPE_CREATION}: свёртка ленты не дала состояния и контура экземпляра: "
            f"запись создания обязательна"
        )
    return InstanceFacts(
        strategy_uid=uid,
        strategy_kind=events[0].strategy_kind,
        contour=contour,
        state=state,
        version=version,
        params_hash=params_hash,
        created_at=created_at,
        started_at=started_at,
        stopped_at=stopped_at,
        event_count=len(events),
        params_versions=params_versions,
        contour_changes=contour_changes,
        events_per_kind=MappingProxyType(dict(sorted(per_kind.items()))),
        params_history=tuple(history),
    )


def paper_days_in_contour(
    events: Sequence[StrategyEvent], *, contour: str, now_utc: datetime
) -> int:
    """Целые сутки в контуре — от первого запуска в этом контуре до названного момента.

    Своего часа у слоя нет (`ADR-057` приём): `now_utc` подаёт вызывающий слой, иначе
    воспроизводимость `§13.3` п. 8 недостижима, а гейт `REQ-arch-06` зависел бы от времени машины.
    Моменты считаются по записям `started` названного контура: запуск в другом контуре днями
    контура не считается, а `stopped` не обнуляет накопленное (§4.7: `started_at`/`stopped_at` —
    моменты, а не счётчик).
    """
    target = require_contour(contour)
    moment = require_aware_moment(now_utc, where="гейт: now_utc")
    starts = [
        event.recorded_at for event in events if event.kind == "started" and event.contour == target
    ]
    if not starts:
        return 0
    if moment < starts[0]:
        raise StrategyLifecycleSetupError(
            f"{REFUSAL_FACTS_NEGATIVE}: `now_utc` {moment.isoformat()} раньше первого запуска в "
            f"контуре `{target}` ({starts[0].isoformat()}) — сутки не бывают отрицательными"
        )
    return int((moment - starts[0]).total_seconds() // SECONDS_PER_DAY)


# ─── охранные решения (то, что маршрут обязан превратить в `409`) ─────────────────────────────


def assert_params_edit_allowed(facts: InstanceFacts) -> None:
    """Правка параметров работающей стратегии запрещена (`REQ-strategy-engine-01`).

    Возвращает не «можно/нельзя», а отказ со словом: у `AC-strategy-engine-01` («`PUT` параметров в
    `running` → `409` и объяснение в UI») объяснение берётся из этого текста, а не из строки маршрута.
    """
    if facts.state in RUNNING_STATES:
        raise StrategyTransitionRefused(
            f"{REFUSAL_PARAM_PAUSE}: экземпляр `{facts.strategy_uid}` в состоянии `{facts.state}` — "
            f"правка параметров запрещена (`REQ-strategy-engine-01`): нужен перевод в `paused` "
            f"(род ленты `paused`), затем новая версия параметров и запуск"
        )


def published_digests(
    config_root: Path, strategy_uid: str, *, allow_empty: bool = False
) -> tuple[str, ...]:
    """Отпечатки опубликованных версий параметров экземпляра — одна точка обращения к носителям.

    Второй грамматики отбора версий в слое нет: `ADR-087` держит отбор, и своя копия «что считать
    версией» разъехалась бы с ним молча, а на двух носителях это выглядело бы как `R29` там, где
    расхождение только в читателе.
    """
    try:
        versions = config_versions(config_root, strategy_uid)
    except StrategyParamsSetupError as exc:
        if allow_empty and "пуст" in str(exc):
            return ()
        raise StrategyLifecycleSetupError(
            f"{REFUSAL_PARAMS_HASH}: каталог версий параметров экземпляра `{strategy_uid}` не "
            f"прочитан: {exc}"
        ) from exc
    return tuple(config.digest for config in versions)


def plan_creation(
    *,
    strategy_uid: str,
    strategy_kind: str,
    contour: object,
    params_digest: str,
    config_root: Path,
    events_root: Path,
    now_utc: datetime,
) -> StrategyEvent:
    """Собрать запись создания экземпляра: контур фиксируется при создании (`REQ-arch-05`).

    Версия параметров обязана быть **опубликованной** до создания: экземпляр не может стоять на
    конфигурации, которой нет на носителе, иначе прогон ссылается на значение, которого нет.
    Каталог ленты уже начат быть не может: идентификатор и история экземпляра не создаются заново.
    """
    uid = require_strategy_uid(strategy_uid)
    kind = require_strategy_kind(strategy_kind)
    target_contour = require_contour(contour, where="контур при создании")
    digest = require_params_hash(params_digest)
    assert_carrier_roots_distinct(config_root, events_root)
    published = published_digests(config_root, uid, allow_empty=True)
    if digest not in published:
        raise StrategyTransitionRefused(
            f"{REFUSAL_PARAM_NOT_PUBLISHED}: версии `{digest}` нет среди опубликованных версий "
            f"экземпляра `{uid}` ({len(published)} версий в каталоге) — запись создания обязана "
            "ссылаться на опубликованную конфигурацию, иначе лента ссылается на значение, "
            "которого нет на носителе версий"
        )
    directory = events_dir(events_root, uid)
    if directory.is_dir() and _last_published_seq(directory) != 0:
        raise StrategyTransitionRefused(
            f"{REFUSAL_TAPE_CREATION}: лента экземпляра `{uid}` уже начата — идентификатор и история "
            f"не создаются заново (`REQ-arch-05`)"
        )
    return StrategyEvent(
        strategy_uid=uid,
        seq=1,
        recorded_at=require_aware_moment(now_utc, where="лента событий: now_utc"),
        kind="created",
        strategy_kind=kind,
        contour=target_contour,
        contour_prev=None,
        state=TRANSITION_RULES["created"].to_state,
        state_prev=None,
        version=1,
        params_hash=digest,
        params_hash_prev=None,
        totp_confirmed=False,
        gate=None,
    )


def assert_new_params_version(facts: InstanceFacts, *, config_root: Path, new_digest: str) -> str:
    """Новая версия параметров обязана быть **опубликованной** и **отличаться** от нынешней.

    Здесь встречаются два носителя: каталог версий параметров (`ADR-087`) и лента событий этого
    среза. Расхождение называется двумя разными словами:

    - совпавший отпечаток — `PARAMS_VERSION_UNCHANGED`: «новая версия» без нового смысла была бы
      правкой текущей версии, а `R29` требует различать версии, а не байты файла;
    - отпечаток, которого нет в каталоге версий, — `PARAMS_VERSION_NOT_PUBLISHED`: лента не может
      ссылаться на несуществующую конфигурацию, иначе прогон ссылается на значение, которого нет.
      Пустой каталог версий — тот же случай: опубликованных версий ноль.
    """
    published = published_digests(config_root, facts.strategy_uid, allow_empty=True)
    digest = require_params_hash(new_digest)
    if digest == facts.params_hash:
        raise StrategyTransitionRefused(
            f"{REFUSAL_PARAM_UNCHANGED}: экземпляр `{facts.strategy_uid}` уже стоит на версии "
            f"`{digest}` — `REQ-strategy-engine-01` требует новую версию параметров"
        )
    if digest not in published:
        raise StrategyTransitionRefused(
            f"{REFUSAL_PARAM_NOT_PUBLISHED}: версии `{digest}` нет среди опубликованных версий "
            f"экземпляра ({len(published)} версий в каталоге) — лента событий не вправе ссылаться на "
            f"неопубликованную конфигурацию"
        )
    return digest


def reconcile_params(facts: InstanceFacts, *, config_root: Path) -> tuple[str, ...]:
    """Сверить версию экземпляра с каталогом версий: `R29 PARAMS_HASH_MISMATCH` с обеих сторон.

    Слой параметров (`ADR-087`) отказывает, когда файл называет одну версию, а содержимое — другую.
    Здесь проверяется обратная сторона: лента ссылается на версию, которой в каталоге нет, или
    ссылается на ту же версию, что и раньше, хотя записей `params_version` было несколько. Это и есть
    «параметры изменились в обход UI» (`TZ` §6.4 `R29`): файл конфигурации поправили, не опубликовав
    новую версию, или опубликовали, не записав в ленту.
    """
    published = published_digests(config_root, facts.strategy_uid)
    reasons: list[str] = []
    if facts.params_hash not in published:
        reasons.append(
            f"{REFUSAL_PARAMS_HASH}: лента ссылается на версию `{facts.params_hash}`, которой нет "
            f"среди {len(published)} опубликованных версий экземпляра"
        )
    if len(facts.params_history) != facts.params_versions + 1:
        reasons.append(
            f"{REFUSAL_PARAMS_HASH}: отпечатков в истории {len(facts.params_history)}, а записей "
            f"`params_version` {facts.params_versions} плюс запись создания — второй счёт не сошёлся. "
            f"Повторно опубликовать тот же отпечаток законно (откат значений новой версией), а вот "
            f"пропущенная или лишняя запись — нет"
        )
    if reasons:
        raise StrategyTransitionRefused("; ".join(reasons))
    return published


def require_running(facts: InstanceFacts, *, where: str = "запуск намерения") -> None:
    """Код `R04 STRATEGY_NOT_RUNNING` (§6.4): состояние не `running`/`armed` — отказ."""
    if facts.state not in RUNNING_STATES:
        raise StrategyTransitionRefused(
            f"{REFUSAL_NOT_RUNNING}: {where} требует состояния {' или '.join(RUNNING_STATES)}, "
            f"экземпляр `{facts.strategy_uid}` в состоянии `{facts.state}`"
        )


def assert_contour_isolation(facts: InstanceFacts, *, credential_kind: str) -> None:
    """Один токен не обслуживает одновременно песочницу и боевой контур (`REQ-arch-07`).

    Отказ — `{REFUSAL_CREDENTIAL_CONTOUR}`: та самая «явная ошибка контрагента» из `AC-arch-07` со стороны
    домена. Автосбой стратегии (`AC-arch-07`) — переход рода `faulted` в `error`; саму запись об
    отказе брокера и алерт `STRATEGY_BLOCKED` (§10.3) порождает слой клиента и канал алертов, которых
    в этом срезе нет (`T-201`, `T-714`).
    """
    if not isinstance(credential_kind, str) or credential_kind not in set(
        CONTOUR_CREDENTIAL_KIND.values()
    ):
        raise StrategyContourRefused(
            f"{REFUSAL_CREDENTIAL_CONTOUR}: запись `credentials.kind` называет {credential_kind!r}, а "
            f"контур экземпляра `{facts.contour}` имеет право только на "
            f"`{CONTOUR_CREDENTIAL_KIND[facts.contour]}` (`REQ-arch-07`, `ADR-043`)"
        )
    if credential_kind != CONTOUR_CREDENTIAL_KIND[facts.contour]:
        raise StrategyContourRefused(
            f"{REFUSAL_CREDENTIAL_CONTOUR}: контур экземпляра `{facts.contour}` требует записи токена "
            f"`{CONTOUR_CREDENTIAL_KIND[facts.contour]}`, подано `{credential_kind}`: «тихий» переход "
            f"в другой контур запрещён (`AC-arch-07`)"
        )


def assert_broker_mutation_allowed(facts: InstanceFacts) -> None:
    """`paper` не отправляет брокерских заявок: §2.4 — «только внутренняя книга»."""
    if not CONTOUR_BROKER_MUTATION[facts.contour]:
        raise StrategyContourRefused(
            f"{REFUSAL_PAPER_MUTATION}: контур `{facts.contour}` не имеет права на брокерскую "
            f"мутацию (§2.4: заявки идут только во внутреннюю книгу)"
        )


def assert_contour_change_allowed(
    facts: InstanceFacts,
    events: Sequence[StrategyEvent],
    *,
    target_contour: str,
    totp_confirmed: bool,
    backtest_run_count: int,
    paper_days_measured: int,
    now_utc: datetime,
    min_backtest_run_count: int = MIN_GATE_BACKTEST_RUNS,
    min_paper_days_kept: int = MIN_GATE_PAPER_DAYS,
) -> ProductionGate | None:
    """Смена контура: отдельная операция с TOTP (`REQ-arch-05`) и гейтом входа в `production` (`REQ-arch-06`).

    Порядок проверок — состоянием, потом целевым контуром, потом TOTP: у живого экземпляра отказ
    называется состоянием независимо от того, совпал ли целевой контур, потому что `AC-arch-07`
    запрещает «тихий» переход в другой контур, а живые заявки адресуются контуру.

    Отказ называется тремя разными словами: состояние — `CONTOUR_CHANGE_REQUIRES_STOP`, тот же
    контур — `CONTOUR_UNCHANGED` (`REQ-arch-05` описывает смену контура, а не её подтверждение),
    отсутствие подтверждения — `TOTP_CONFIRMATION_REQUIRED`.

    Пороги читаются аргументами: `REQ-arch-06` называет их «конфигурация администратора», а второго
    носителя настроек администратора в этом срезе нет (`ADR-091` п. 8). Дни в `paper` считаются
    **двумя** независимыми счётами — лентой событий (`paper_days_in_contour`) и числом вызывающего
    слоя: расхождение называется `PRODUCTION_GATE_COUNTS_DIVERGED` на построении свидетельства, а
    на совпавшем числе гейт проверяет только достаточность.
    """
    target = require_contour(target_contour, where="целевой контур")
    if facts.state not in CONTOUR_CHANGE_STATES:
        raise StrategyTransitionRefused(
            f"{REFUSAL_CONTOUR_STATE}: смена контура законна в состояниях "
            f"{' или '.join(CONTOUR_CHANGE_STATES)}, экземпляр `{facts.strategy_uid}` в "
            f"{facts.state}: `AC-arch-07` запрещает «тихий» переход в другой контур"
        )
    if target == facts.contour:
        raise StrategyContourRefused(
            f"{REFUSAL_CONTOUR_SAME}: экземпляр `{facts.strategy_uid}` уже в контуре `{target}` — "
            f"`REQ-arch-05` описывает смену контура, а не её подтверждение"
        )
    if not totp_confirmed:
        raise StrategyTransitionRefused(
            f"{REFUSAL_TOTP}: смена контура требует подтверждения TOTP (`REQ-arch-05`)"
        )
    if target != Contour.PRODUCTION.value:
        return None
    paper_days_tape = paper_days_in_contour(events, contour=Contour.PAPER.value, now_utc=now_utc)
    gate = ProductionGate(
        backtest_run_count=backtest_run_count,
        paper_days_measured=paper_days_measured,
        paper_days_tape=paper_days_tape,
        min_backtest_run_count=min_backtest_run_count,
        min_paper_days_kept=min_paper_days_kept,
    )
    shortfalls = gate.shortfalls
    if shortfalls:
        raise StrategyContourRefused("; ".join(shortfalls))
    return gate


def plan_contour_change(
    facts: InstanceFacts,
    events: Sequence[StrategyEvent],
    *,
    target_contour: str,
    totp_confirmed: bool,
    backtest_run_count: int,
    paper_days_measured: int,
    now_utc: datetime,
    min_backtest_run_count: int = MIN_GATE_BACKTEST_RUNS,
    min_paper_days_kept: int = MIN_GATE_PAPER_DAYS,
) -> StrategyEvent:
    """Собрать запись смены контура.

    Гейт измеряется **тем же вызовом**, что и охрана: второй, «упрощённый» путь к записи обходил бы
    `REQ-arch-06`, а различающиеся реализации двух путей нечем было бы измерить. Подтверждение
    оператора запирается словом `TOTP_CONFIRMATION_REQUIRED`, а подтверждение, которого операция не
    просила, — словом `TOTP_CONFIRMATION_UNCALLED_FOR`: «подтверждено» не должно быть decorative.
    """
    gate = assert_contour_change_allowed(
        facts,
        events,
        target_contour=target_contour,
        totp_confirmed=totp_confirmed,
        backtest_run_count=backtest_run_count,
        paper_days_measured=paper_days_measured,
        now_utc=now_utc,
        min_backtest_run_count=min_backtest_run_count,
        min_paper_days_kept=min_paper_days_kept,
    )
    last = events[-1]
    return StrategyEvent(
        strategy_uid=facts.strategy_uid,
        seq=last.seq + 1,
        recorded_at=require_aware_moment(now_utc, where="лента событий: now_utc"),
        kind="contour_change",
        strategy_kind=facts.strategy_kind,
        contour=require_contour(target_contour, where="целевой контур"),
        contour_prev=facts.contour,
        state=facts.state,
        state_prev=facts.state,
        version=facts.version,
        params_hash=facts.params_hash,
        params_hash_prev=None,
        totp_confirmed=totp_confirmed,
        gate=gate,
    )


def plan_params_version(
    facts: InstanceFacts,
    events: Sequence[StrategyEvent],
    *,
    new_digest: str,
    config_root: Path,
    now_utc: datetime,
) -> StrategyEvent:
    """Собрать запись новой версии параметров (`REQ-strategy-engine-01`).

    Порядок «перевод в `paused` → новая версия → запуск» — это порядок ленты, а не рекомендация:
    отказ по состоянию выдаётся до обращения к каталогу версий, а отпечаток проверяется тем же
    вызовом, что и отдельная охрана `assert_new_params_version` (публикация обязана предшествовать
    записи, иначе лента ссылается на несуществующую конфигурацию).
    """
    assert_params_edit_allowed(facts)
    rule = TRANSITION_RULES["params_version"]
    if facts.state not in rule.from_states:
        raise StrategyTransitionRefused(
            f"{REFUSAL_TRANSITION}: род `params_version` законен в состояниях "
            f"{' или '.join(rule.from_states)}, экземпляр `{facts.strategy_uid}` в {facts.state} "
            f"({rule.basis})"
        )
    digest = assert_new_params_version(facts, config_root=config_root, new_digest=new_digest)
    last = events[-1]
    return StrategyEvent(
        strategy_uid=facts.strategy_uid,
        seq=last.seq + 1,
        recorded_at=require_aware_moment(now_utc, where="лента событий: now_utc"),
        kind="params_version",
        strategy_kind=facts.strategy_kind,
        contour=facts.contour,
        contour_prev=None,
        state=facts.state,
        state_prev=facts.state,
        version=facts.version + 1,
        params_hash=digest,
        params_hash_prev=facts.params_hash,
        totp_confirmed=False,
        gate=None,
    )


def plan_state_change(
    facts: InstanceFacts,
    events: Sequence[StrategyEvent],
    *,
    kind: str,
    now_utc: datetime,
    totp_confirmed: bool = False,
) -> StrategyEvent:
    """Собрать запись смены состояния родом ленты `kind` (после правила перехода)."""
    checked_kind = require_event_kind(kind)
    rule = TRANSITION_RULES[checked_kind]
    if checked_kind in ("created", "params_version", "contour_change"):
        raise StrategyTransitionRefused(
            f"{REFUSAL_TRANSITION}: род `{checked_kind}` не является сменой состояния — у него свой "
            f"планировщик (`plan_params_version`, `plan_contour_change`) или запись создания"
        )
    if facts.state not in rule.from_states:
        raise StrategyTransitionRefused(
            f"{REFUSAL_TRANSITION}: род `{checked_kind}` законен из состояний "
            f"{' или '.join(rule.from_states)}, экземпляр в `{facts.state}` ({rule.basis})"
        )
    if rule.requires_totp and not totp_confirmed:
        raise StrategyTransitionRefused(
            f"{REFUSAL_TOTP}: род `{checked_kind}` требует подтверждения TOTP ({rule.basis})"
        )
    last = events[-1]
    return StrategyEvent(
        strategy_uid=facts.strategy_uid,
        seq=last.seq + 1,
        recorded_at=now_utc,
        kind=checked_kind,
        strategy_kind=facts.strategy_kind,
        contour=facts.contour,
        contour_prev=None,
        state=rule.to_state,
        state_prev=facts.state,
        version=facts.version,
        params_hash=facts.params_hash,
        params_hash_prev=None,
        totp_confirmed=totp_confirmed,
        gate=None,
    )


# ─── файловый носитель ленты ───────────────────────────────────────────────────────────────────

EVENT_NAME_RE: Final = re.compile(
    rf"^{re.escape(EVENT_FILE_PREFIX)}(\d{{{EVENT_SEQ_WIDTH}}})-"
    rf"([0-9a-f]{{{DIGEST_HEX_CHARS}}}){re.escape(EVENT_FILE_SUFFIX)}$"
)


def events_dir(carrier_dir: Path, strategy_uid: object) -> Path:
    root = _carrier_root(carrier_dir)
    uid = require_strategy_uid(strategy_uid)
    candidate = (root / uid).resolve()
    if candidate.parent != root.resolve():
        raise StrategyLifecycleSetupError(
            f"каталог ленты экземпляра `{uid}` обязан лежать прямо внутри носителя: выход за корень "
            f"каталога отвергается"
        )
    return candidate


def _carrier_root(carrier_dir: object) -> Path:
    if not isinstance(carrier_dir, str | Path):
        raise StrategyLifecycleSetupError(
            f"каталог ожидается путём, получено {type(carrier_dir).__name__}"
        )
    return Path(carrier_dir)


def event_path(carrier_dir: Path, strategy_uid: object, seq: int, digest: str) -> Path:
    root = events_dir(carrier_dir, strategy_uid)
    number = require_event_seq(seq)
    value = require_params_hash(digest)
    candidate = root / f"{EVENT_FILE_PREFIX}{number:0{EVENT_SEQ_WIDTH}d}-{value}{EVENT_FILE_SUFFIX}"
    if candidate.parent != root.resolve():
        raise StrategyLifecycleSetupError(
            "файл записи ленты обязан лежать внутри каталога экземпляра: выход за каталог отвергается"
        )
    return candidate


def assert_carrier_roots_distinct(config_root: Path, events_root: Path) -> None:
    """Два носителя обязаны лежать в разных каталогах.

    Каталог версий параметров (`ADR-087`) отказывает на постороннем файле внутри каталога
    экземпляра, поэтому лента событий в том же каталоге сделала бы носитель конфигурации
    нечитаемым — и наоборот. Проверка вызывается обоими планировщиками окна и тестами.
    """
    left = _carrier_root(config_root).resolve()
    right = _carrier_root(events_root).resolve()
    if left == right or left in right.parents or right in left.parents:
        raise StrategyLifecycleSetupError(
            f"{REFUSAL_CARRIER_COLLIDE}: каталог версий параметров ({left}) и каталог ленты событий "
            f"({right}) совпадают или вложены друг в друга: каталог экземпляра отвергает посторонние "
            f"файлы, и второй носитель сделал бы первый нечитаемым"
        )


def append_event(carrier_dir: Path, event: StrategyEvent) -> Path:
    """Опубликовать запись ленты ровно один раз, добавив её в конец.

    Каталог носителя и каталог экземпляра слой не создаёт и ничего не удаляет (`ADR-080` п. 6,
    `ADR-086` п. 8): лента, у которой «половина записи», — это отказ чтения, а не половина операции.
    Номер записи обязан оказаться следующим после уже опубликованных: правка истории через
    «перезаписать середину» исключена самим способом публикации.
    """
    if not isinstance(event, StrategyEvent):
        raise StrategyLifecycleSetupError(
            f"ожидается запись ленты событий, получено {type(event).__name__}"
        )
    directory = events_dir(carrier_dir, event.strategy_uid)
    if not directory.is_dir():
        raise StrategyLifecycleSetupError(
            f"каталога ленты `{event.strategy_uid}` нет ({directory}): слой не создаёт каталог "
            f"носителя и не начинает операцию за оператора"
        )
    last = _last_published_seq(directory)
    if event.seq != last + 1:
        raise StrategyLifecycleSetupError(
            f"{REFUSAL_SEQ_JUMP if event.seq > last + 1 else REFUSAL_SEQ_TAKEN}: лента экземпляра "
            f"`{event.strategy_uid}` содержит записи до №{last}, а запись называется №{event.seq}: "
            f"добавить можно только следующую запись, а перезаписать или пропустить — нет"
        )
    target = event_path(directory.parent, event.strategy_uid, event.seq, event.digest)
    if target.exists():
        raise StrategyLifecycleSetupError(
            f"запись №{event.seq} с отпечатком `{event.digest}` уже опубликована ({target})"
        )
    part = target.with_name(target.name + EVENT_PART_SUFFIX)
    part.write_text(event_text(event), encoding="utf-8")
    part.replace(target)
    return target


def _last_published_seq(directory: Path) -> int:
    """Число уже опубликованных записей и их самый свежий номер — двумя счётами, без чтения содержимого."""
    names = [item.name for item in directory.iterdir() if item.is_file()]
    published = 0
    newest = 0
    for name in names:
        if name.endswith(EVENT_PART_SUFFIX):
            continue
        match = EVENT_NAME_RE.match(name)
        if not match:
            continue
        published += 1
        newest = max(newest, int(match.group(1)))
    if published != newest:
        raise StrategyEventRecordError(
            f"{REFUSAL_TAPE_HOLE}: файлов ленты {published}, а самый свежий номер — {newest}: "
            f"пропущенная запись не отличима от отсутствующей"
        )
    return newest


def read_events(carrier_dir: Path, strategy_uid: object) -> tuple[StrategyEvent, ...]:
    """Прочитать ленту одного экземпляра: находки собираются списком, а не молчанием."""
    uid = require_strategy_uid(strategy_uid)
    directory = events_dir(carrier_dir, uid)
    if not directory.is_dir():
        raise StrategyLifecycleSetupError(f"каталога ленты `{uid}` нет ({directory})")
    events: list[StrategyEvent] = []
    findings: list[str] = []
    for item in sorted(directory.iterdir(), key=lambda entry: entry.name):
        if item.is_dir():
            findings.append(f"{uid}: каталог `{item.name}` внутри каталога ленты")
            continue
        if item.name.endswith(EVENT_PART_SUFFIX):
            findings.append(
                f"{uid}: незавершённая публикация `{item.name}` — запись видела бы мир наполовину"
            )
            continue
        match = EVENT_NAME_RE.match(item.name)
        if not match:
            findings.append(
                f"{uid}: файл `{item.name}` не является именем записи ленты "
                f"(`{EVENT_FILE_PREFIX}<номер>{EVENT_FILE_SUFFIX}` с отпечатком)"
            )
            continue
        try:
            event = parse_event_text(item.read_text(encoding="utf-8"))
        except (StrategyLifecycleError, OSError) as exc:
            findings.append(f"{uid}: файл `{item.name}` не прочитан: {exc}")
            continue
        if event.strategy_uid != uid:
            findings.append(
                f"{uid}: файл `{item.name}` называет экземпляр {event.strategy_uid!r} — лента одного "
                "экземпляра не может содержать чужие записи"
            )
            continue
        if event.digest != match.group(2):
            findings.append(
                f"{uid}: `{item.name}` содержит запись с отпечатком {event.digest}: "
                f"{REFUSAL_NAME_MISMATCH} — подмена клетки меняла бы имя файла, а не смысл"
            )
            continue
        if event.seq != int(match.group(1)):
            findings.append(
                f"{uid}: `{item.name}` называет номер {event.seq}: {REFUSAL_NAME_MISMATCH}"
            )
            continue
        events.append(event)
    if findings:
        raise StrategyEventRecordError(
            f"каталог ленты `{uid}` прочитан с находками: " + "; ".join(sorted(findings))
        )
    if not events:
        raise StrategyLifecycleSetupError(f"каталог ленты `{uid}` пуст: {REFUSAL_TAPE_CREATION}")
    events.sort(key=lambda entry: entry.seq)
    return tuple(events)


def tape_instances(carrier_dir: Path) -> tuple[str, ...]:
    """Экземпляры, у которых есть каталог ленты (без чтения содержимого)."""
    root = _carrier_root(carrier_dir)
    if not root.is_dir():
        raise StrategyLifecycleSetupError(f"каталога носителя нет ({root})")
    found: list[str] = []
    for item in sorted(root.iterdir(), key=lambda entry: entry.name):
        if not item.is_dir():
            continue
        try:
            found.append(require_strategy_uid(item.name))
        except StrategyParamsSetupError:
            continue
    return tuple(found)


def read_tape(carrier_dir: Path, strategy_uid: object) -> InstanceFacts:
    """Лента одного экземпляра, развёрнутая в состояние: самый частый вызов оператора."""
    return fold_instance(read_events(carrier_dir, strategy_uid))


def tape_stats(carrier_dir: Path) -> MappingProxyType[str, object]:
    """Сводка носителя: экземпляры, записи, версии, состояния. Ничего не меняет."""
    facts = [read_tape(carrier_dir, uid) for uid in tape_instances(carrier_dir)]
    states: dict[str, int] = {}
    contours: dict[str, int] = {}
    for fact in facts:
        states[fact.state] = states.get(fact.state, 0) + 1
        contours[fact.contour] = contours.get(fact.contour, 0) + 1
    return MappingProxyType(
        {
            "instances": len(facts),
            "events": sum(fact.event_count for fact in facts),
            "params_versions": sum(fact.params_versions for fact in facts),
            "contour_changes": sum(fact.contour_changes for fact in facts),
            "per_instance": MappingProxyType(
                {
                    fact.strategy_uid: fact.event_count
                    for fact in sorted(facts, key=lambda item: item.strategy_uid)
                }
            ),
            "states": MappingProxyType(dict(sorted(states.items()))),
            "contours": MappingProxyType(dict(sorted(contours.items()))),
        }
    )


@dataclass(frozen=True)
class StrategyAuditLine:
    """Одна строка журнала аудита, которую порождает запись ленты событий стратегии.

    Слой держит **правило именования** и набор идентификаторов, но не пишет в журнал: реестр
    `AUDIT_ACTIONS` и запись в `audit_log` живут в `packages/identity` и `packages/storage`, а
    плагин стратегии не имеет доступа к модулям `identity` и к базе (`REQ-strategy-engine-02`,
    `ADR-091` п. 2). Вызывающий слой (контур `engine`) отдаёт этот кортеж в `make_record` /
    `append_audit`, не переименовывая имя и не собирая `details` заново: иначе завёлся бы второй
    носитель правила, и расхождение имени с реестром §8.7 перестало бы чем-либо измеряться.

    `details` держит только идентификаторы, коды и целые счётчики — политика значений журнала
    (`ADR-025`, `ADR-028` п. 2, `ADR-019`): ни версий правил, ни значений параметров, ни чего
    либо похожего на секрет. Ключи и значения сверяются с политикой общей функцией
    `packages.identity.audit.validate_details` — пробой юнит-проверки, потому что импорт
    `identity` в этот слой запрещён.
    """

    action: str
    entity: str
    entity_id: str
    details: Mapping[str, object]


#: Имя `entity` и `details`-ключи строк журнала ленты событий. Один набор у обоих имён рода:
#: вторая копия перечня ключей разошлась бы с первой, а читающая половина (страница журнала,
#: `ADR-048`) опирается на те же имена клеток.
AUDIT_ENTITY_NAME: Final = "strategy"
AUDIT_LINE_KEYS: Final[tuple[str, ...]] = (
    "event_seq",
    "event_kind",
    "strategy_kind",
    "state_prev",
    "state",
    "contour_prev",
    "contour",
    "version",
    "params_hash",
    "params_hash_prev",
    "totp_confirmed",
    "event_digest",
)
MIN_AUDIT_LINE_KEYS: Final = 12
#: Строки журнала на одну запись ленты: минимум одна — строка публикации ленты, и ещё одна —
#: строка рода, если §8.7 назвал для него имя. Больше двух нет: `audit_log` append-only, и
#: дублировать одно действие двумя именами одного рода значило бы плодить два носителя правила.
MIN_STRATEGY_AUDIT_LINES: Final = 1


def kind_audit_name(kind: object) -> str | None:
    """Имя журнала, которое §8.7 назвал для рода записи ленты; `None` — если имени нет.

    Имя рода перехода берётся из таблицы переходов (`TRANSITION_RULES`), а не из прозы: та же
    таблица держит правило TOTP, и второе описание перехода разошлось бы с первым (`ADR-091`
    п. 4). Роды, которых в таблице переходов нет, получают имя из `AUDIT_NAME_BY_EXTRA_KIND`:
    их имена дал абзац к редакции 1.0 `§8.7` (`ADR-094`). Оба имени — из закрытого перечня
    `AUDIT_REQUIRED_NAMES`; третьего словаря имён у слоя нет.
    """
    key = require_event_kind(kind)
    if key in AUDIT_NAME_BY_EXTRA_KIND:
        return AUDIT_NAME_BY_EXTRA_KIND[key]
    return TRANSITION_RULES[key].audit_action


def audit_actions_for_kind(kind: object) -> tuple[str, ...]:
    """Имена журнала одной публикации ленты, в порядке строк: имя рода, затем публикация.

    Единственный носитель порядка: `strategy_audit_lines` строит клетки по этому же кортежу,
    поэтому «правило имён» и «правило строк» не могут разойтись. Имена берутся из закрытого
    перечня `AUDIT_REQUIRED_NAMES`; третьего словаря имён у слоя нет.
    """
    name = kind_audit_name(kind)
    if name is not None and name != AUDIT_TAPE_APPENDED:
        return (name, AUDIT_TAPE_APPENDED)
    return (AUDIT_TAPE_APPENDED,)


#: Имена, которые правило реально порождает по всем родам ленты. Пересчитываются правилом, а не
#: переписываются рукой: контракт сверяет их и с `AUDIT_REQUIRED_NAMES`, и с `AUDIT_ACTIONS`.
AUDIT_PRODUCED_NAMES: Final[tuple[str, ...]] = tuple(
    sorted({action for kind in EVENT_KINDS for action in audit_actions_for_kind(kind)})
)


#: Роды ленты, у которых имя рода совпадает с именем публикации: у них в журнал идёт ровно
#: одна строка (`created`), а не пара «имя рода + публикация». Перечень выводится из закрытого
#: отображения имён, а не переписывается вторым списком: второй перечень того же свойства
#: разошёлся бы с правилом и перестал бы что-либо измерять.
AUDIT_TAPE_ONLY_KINDS: Final[tuple[str, ...]] = tuple(
    kind for kind in EVENT_KINDS if kind_audit_name(kind) == AUDIT_TAPE_APPENDED
)


def strategy_audit_lines(event: StrategyEvent) -> tuple[StrategyAuditLine, ...]:
    """Закрытое правило: какие имена журнала порождает одна публикация записи ленты.

    Порядок фиксированный: сначала строка рода (если §8.7 назвал для него имя), затем строка
    публикации ленты. Оба имени обязаны быть в `AUDIT_REQUIRED_NAMES` — второго словаря имён
    у слоя нет и заводить его нельзя.
    """
    actions = audit_actions_for_kind(event.kind)
    lines: list[StrategyAuditLine] = []
    details: dict[str, object] = {
        "event_seq": event.seq,
        "event_kind": event.kind,
        "strategy_kind": event.strategy_kind,
        "state_prev": event.state_prev,
        "state": event.state,
        "contour_prev": event.contour_prev,
        "contour": event.contour,
        "version": event.version,
        "params_hash": event.params_hash,
        "params_hash_prev": event.params_hash_prev,
        "totp_confirmed": event.totp_confirmed,
        "event_digest": event.digest,
    }
    for action in actions:
        lines.append(
            StrategyAuditLine(
                action=action,
                entity=AUDIT_ENTITY_NAME,
                entity_id=event.strategy_uid,
                details=MappingProxyType(details),
            )
        )
    return tuple(lines)


__all__ = [
    "AUDIT_CONTOUR_CHANGED",
    "AUDIT_ENTITY_NAME",
    "AUDIT_LINE_KEYS",
    "AUDIT_MISSING_NAMES",
    "AUDIT_NAME_BY_EXTRA_KIND",
    "AUDIT_PARAMS_VERSION_BUMPED",
    "AUDIT_PAUSED",
    "AUDIT_PRODUCED_NAMES",
    "AUDIT_REQUIRED_NAMES",
    "AUDIT_STARTED",
    "AUDIT_STATE_CHANGED",
    "AUDIT_STOPPED",
    "AUDIT_TAPE_APPENDED",
    "AUDIT_TAPE_ONLY_KINDS",
    "CANONICAL_FORM",
    "CONTOURS",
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
    "INSTANCE_STATES",
    "MIN_AUDIT_LINE_KEYS",
    "MIN_AUDIT_NAME_BY_EXTRA_KIND",
    "MIN_AUDIT_PRODUCED_NAMES",
    "MIN_AUDIT_REQUIRED_NAMES",
    "MIN_GATE_BACKTEST_RUNS",
    "MIN_GATE_PAPER_DAYS",
    "MIN_INSTANCE_STATES",
    "MIN_STRATEGY_AUDIT_LINES",
    "REFUSAL_WORDS",
    "RUNNING_STATES",
    "SAME_STATE_KINDS",
    "STRATEGY_KIND_NAMES",
    "SUSPENDED_STATES",
    "TERMINAL_STATES",
    "TRANSITION_RULES",
    "InstanceFacts",
    "ProductionGate",
    "StrategyAuditLine",
    "StrategyContourRefused",
    "StrategyEvent",
    "StrategyEventRecordError",
    "StrategyLifecycleError",
    "StrategyLifecycleSetupError",
    "StrategyTransitionRefused",
    "append_event",
    "assert_broker_mutation_allowed",
    "assert_contour_change_allowed",
    "assert_contour_isolation",
    "assert_new_params_version",
    "assert_params_edit_allowed",
    "audit_actions_for_kind",
    "canonical_event",
    "decode_event",
    "encode_event",
    "event_digest",
    "event_path",
    "event_text",
    "events_dir",
    "fold_instance",
    "kind_audit_name",
    "paper_days_in_contour",
    "parse_event_text",
    "plan_contour_change",
    "plan_creation",
    "plan_params_version",
    "plan_state_change",
    "published_digests",
    "read_events",
    "read_tape",
    "reconcile_params",
    "require_contour",
    "require_event_kind",
    "require_running",
    "require_state",
    "require_strategy_kind",
    "strategy_audit_lines",
    "tape_instances",
    "tape_stats",
]
