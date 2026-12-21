"""Рубильник (`kill switch`) `docs/tz/06 §6.3`: заявка, циеремония и итог для намерения.

Срез `R1` задачи `T-304`. Оформление —
`docs/adr/ADR-126-risk-gate-kill-switch-ceremony-automatic-triggers-and-reaction-budget-gate.md`.

Модуль отвечает на четыре вопроса, которых нет у рамки проверок `checks.py`:

1. **Кто и с чем просит включить/выключить рубильник.** `§6.3`: включение называет актора и
   причину; отключение — «только вручную, с TOTP и указанием причины», а глобальный уровень по
   `docs/tz/08 §10` снимается ещё и вторым админ-фактором. Факторы подтверждения — закрытое
   отображение уровня в перечень факторов; второго перечня факторов в слое нет.
2. **Что просят сделать сверх запрета намерений.** `§6.3`: «снять активные заявки» и
   «закрыть позиции» — **отдельные** действия со **своими** подтверждениями; они не входят в
   включение рубильника и его подтверждением не покрываются.
3. **Кто порождает автоматический уровень.** `§6.3` называет производителей словом
   `R22/R23/R19`: перечень закрыт, каждый код обязан существовать в реестре `codes` и быть
   названным этим текстом — выдуманный код и код, который реестр знает, но который текст
   рубильника не называет, отказывают разными словами.
4. **Что отвечать намерению.** `§6.3`: включение «немедленно запрещает новые намерения всем
   стратегиям соответствующей области». Вердикт намерению — три значения, и «не измерено»
   отделено от «разрешено»: отсутствие несомого состояния и уровень, которого носитель не
   держит, называются разными словами, а не молчаливым допуском.

Плюс бюджет исполнения: `REQ-risk-gate-03` («Kill-switch исполняется за ≤2 с с момента
нажатия») — слой меряет промежуток между двумя поданными моментами и называет вердиктом, попал
ли он в бюджет; ровно на границе бюджет **не** превышен («≤»). Это **не** замер площадки: тот
же `REQ-risk-gate-03` прямо отсылает замеры в e2e-тест, живая половина остаётся названным
остатком (`ADR-126` раздел 6).

Чего здесь сознательно нет:

- **носителя значения**: отношения `kill_switch_state` (`docs/tz/04 §4.8`) срез не заводит и
  слот Alembic не занимает; модуль работает с формой ряда `KillSwitchRow` из `model` и со
  значением, которое подаёт вызывающий слой;
- **второго перечня уровней**: уровни берёт `model.KILL_SWITCH_LEVELS` — единственный перечень
  (гейт красит появление второго);
- **второго домена областей действия**: домен `scope` берётся `model.LIMIT_SCOPES` (`§4.8`), а
  связь уровня с допустимыми `scope` — одно закрытое отображение;
- **часов**: момент нажатия и момент отказа приходят параметрами (приём `ADR-056` п. 3),
  своего источника времени в модуле нет;
- **базы, метрологии, журнала, сети, клиента брокера, `float`**: носитель журнала `risk_events`
  держит `ADR-105`, строку `§8.7` срез не заводит; Telegram-половина (`/kill`, `/kill off`,
  `/flatten`, `/cancelall`) — половина `tgbot` (`T-704`/`T-714`), не заведена.

Закрытое этим рядом расхождение (`ADR-101` раздел 8, `ADR-126` раздел 5): `§6.3` описывает
**три** уровня рубильника, а эскиз `docs/tz/04 §4.8` держал **одну** строку `kill_switch_state`
без колонки уровня — из-за чего `user`/`auto` отвечались словом «не измерено»
(`KILL_SWITCH_LEVEL_UNCARRIED`). Носитель отношения с колонкой уровня заведён срезом `T-304`
`R2` (`ADR-127`, ревизия `0017`, ответ заказчика `carrier_with_level`, ask
`7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`), поэтому слово снято вместе с ветвями, которые его
произносили: ряд несёт уровень включения, и строка отвечает про рубильник **целиком** —
включённый ряд блокирует намерение на любом уровне, снятый ряд отвечает «разрешено», а отсутствующий
ряд остаётся «не измерено» словом `RISK_KILL_SWITCH_ROW_MISSING`. Молчаливого допуска без ряда
здесь нет: вердикт «разрешено» произносит только прочитанный снятый ряд (`ADR-127` раздел 4).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from decimal import Decimal
from types import MappingProxyType
from typing import Final

from packages.risk_gate.codes import RISK_RULE_BY_CODE
from packages.risk_gate.model import (
    KILL_SWITCH_LEVEL_AUTO,
    KILL_SWITCH_LEVEL_GLOBAL,
    KILL_SWITCH_LEVEL_USER,
    KILL_SWITCH_LEVELS,
    LIMIT_SCOPES,
    KillSwitchRow,
    RiskDataError,
    RiskSetupError,
    require_argument_moment,
)

# --- слова отказа и слова вердикта -----------------------------------------------------------

#: Уровня рубильника нет в единственном перечне `model.KILL_SWITCH_LEVELS`.
RISK_KILL_SWITCH_LEVEL_UNKNOWN: Final = "RISK_KILL_SWITCH_LEVEL_UNKNOWN"

#: Актор циеремонии не назван: `§6.3` требует указание того, кто включил или снял рубильник,
#: `kill_switch_state.engaged_by` / `released_by` держат значение (`§4.8`).
RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED: Final = "RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED"

#: Причина не названа: `§6.3` требует указание причины («отключение — только вручную, с TOTP и
#: указанием причины»), `kill_switch_state.reason` держит значение (`§4.8`).
RISK_KILL_SWITCH_REASON_REQUIRED: Final = "RISK_KILL_SWITCH_REASON_REQUIRED"

#: Фактор `TOTP` не подтверждён: `§6.3` требует его при **любом** отключении рубильника.
RISK_KILL_SWITCH_TOTP_REQUIRED: Final = "RISK_KILL_SWITCH_TOTP_REQUIRED"

#: Второй админ-фактор не подтверждён: `docs/tz/08 §10` для `off` называет
#: «TOTP + второй админ-фактор»; к пользовательскому и автоматическому уровням текст его не
#: относит (`ADR-126` раздел 4).
RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED: Final = "RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED"

#: Фактора нет в закрытом перечне `KILL_SWITCH_FACTORS`: выдуманное «подтверждение» не может
#: заменить названный текстом фактор.
RISK_KILL_SWITCH_FACTOR_UNKNOWN: Final = "RISK_KILL_SWITCH_FACTOR_UNKNOWN"

#: Рубильник уже включён: повтор нажатия обязан отличаться от первой команды словом, а не
#: молчать и не порождать второй включённый ряд.
RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED: Final = "RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED"

#: Рубильник не включён: снять то, чего не включали, — отказ, а не «успех без изменений».
RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED: Final = "RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED"

#: Автоматический уровень просят без производителя: пустой набор кодов обязан отказывать,
#: иначе «молчание» отличалось бы от «сработало» только числом (приём пустого набора `ADR-101`).
RISK_KILL_SWITCH_TRIGGER_NONE: Final = "RISK_KILL_SWITCH_TRIGGER_NONE"

#: Код производителя нет в реестре `R01…R35` (`codes`): выдуманный код уровень не порождает.
RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN: Final = "RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN"

#: Код есть в реестре, но `§6.3` не называет его производителем автоматического уровня:
#: «сработало R07» слой не вправе понимать как «включён автоматический уровень». Тот же код
#: держит отказ порядка перечисления — порядок текста является частью правила (`ADR-126` п. 3).
RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC: Final = "RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC"

#: Отдельного действия с таким именем `§6.3` не имеет: перечень закрыт двумя формулировками.
RISK_KILL_SWITCH_ACTION_UNKNOWN: Final = "RISK_KILL_SWITCH_ACTION_UNKNOWN"

#: Отдельное действие просят без его собственного подтверждения: `§6.3` держит «отдельные
#: действия со своими подтверждениями», поэтому подтверждения включения рубильника действие
#: не покрывает. Слово держит и не-флаг подтверждения (`ADR-126` п. 4).
RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED: Final = (
    "RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED"
)

#: `scope` нет в единственном домене `model.LIMIT_SCOPES` (`§4.8`).
RISK_KILL_SWITCH_SCOPE_UNKNOWN: Final = "RISK_KILL_SWITCH_SCOPE_UNKNOWN"

#: `scope` законен как домен, но к этому уровню не относится: «всем стратегиям соответствующей
#: области» — область у уровня своя, подставить чужую нельзя.
RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL: Final = "RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL"

#: Ряд рубильника или вердикт поданы не той формой: отказ называется слоем, а не базой.
RISK_KILL_SWITCH_ROW_FORM: Final = "RISK_KILL_SWITCH_ROW_FORM"

#: Момент отказа раньше момента нажатия: промежутка нет, и бюджет не измеряется.
RISK_KILL_SWITCH_REACTION_ORDER: Final = "RISK_KILL_SWITCH_REACTION_ORDER"

#: Несомого состояния рубильника нет: это вердикт «не измерено» со словом-основанием, а не
#: отказ и не допуск.
RISK_KILL_SWITCH_ROW_MISSING: Final = "RISK_KILL_SWITCH_ROW_MISSING"

#: Закрытый перечень слов модуля — отказов и слова вердикта «несомого нет». Гейт включает его
#: в объединение реестров отказов, поэтому снятое слово красит CI числом (`ADR-101` приём).
KILL_SWITCH_REFUSALS: Final[tuple[str, ...]] = (
    RISK_KILL_SWITCH_LEVEL_UNKNOWN,
    RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED,
    RISK_KILL_SWITCH_REASON_REQUIRED,
    RISK_KILL_SWITCH_TOTP_REQUIRED,
    RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED,
    RISK_KILL_SWITCH_FACTOR_UNKNOWN,
    RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED,
    RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED,
    RISK_KILL_SWITCH_TRIGGER_NONE,
    RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN,
    RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC,
    RISK_KILL_SWITCH_ACTION_UNKNOWN,
    RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED,
    RISK_KILL_SWITCH_SCOPE_UNKNOWN,
    RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL,
    RISK_KILL_SWITCH_ROW_FORM,
    RISK_KILL_SWITCH_REACTION_ORDER,
    RISK_KILL_SWITCH_ROW_MISSING,
)

# --- закрытые реестры --------------------------------------------------------------------------

#: Отдельные действия `docs/tz/06 §6.3`: имя действия → дословная формулировка текста. Гейт
#: сверяет пары **в обе стороны**: выдуманное действие и формулировка текста без имени красят
#: CI одинаково.
KILL_SWITCH_ACTION_CANCEL_ORDERS: Final = "cancel_active_orders"
KILL_SWITCH_ACTION_CLOSE_POSITIONS: Final = "close_positions"
KILL_SWITCH_ACTION_TZ_WORDS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        KILL_SWITCH_ACTION_CANCEL_ORDERS: "снять активные заявки",
        KILL_SWITCH_ACTION_CLOSE_POSITIONS: "закрыть позиции",
    }
)
KILL_SWITCH_ACTIONS: Final[tuple[str, ...]] = tuple(KILL_SWITCH_ACTION_TZ_WORDS)

#: Производители автоматического уровня текстом `§6.3` — «(срабатывание R22/R23/R19)». Порядок
#: — порядок перечисления текста; каждый код обязан существовать в реестре `codes` (`ADR-101`
#: держит перечень правил, новый код добавляется только в конец перечня).
KILL_SWITCH_AUTOMATIC_TRIGGER_CODES: Final[tuple[str, ...]] = ("R22", "R23", "R19")

#: Дословная форма перечисления текста `§6.3`; гейт сверяет её с составом выше.
KILL_SWITCH_AUTOMATIC_TRIGGER_TZ_FORM: Final = "R22/R23/R19"

#: Факторы подтверждения отключения — слова текстов `§6.3` и `docs/tz/08 §10`. Причина
#: фактором не является: она называется отдельным полем ряда (`reason` в `§4.8`) и своим
#: словом отказа, иначе «причина есть» и «причина названа рядом» стали бы одним и тем же.
KILL_SWITCH_FACTOR_TOTP: Final = "TOTP"
KILL_SWITCH_FACTOR_SECOND_ADMIN: Final = "второй админ-фактор"
KILL_SWITCH_FACTORS: Final[tuple[str, ...]] = (
    KILL_SWITCH_FACTOR_TOTP,
    KILL_SWITCH_FACTOR_SECOND_ADMIN,
)

#: Уровень → факторы, без которых отключение отказывает. Глобальный уровень держит второй
#: админ-фактор потому, что `docs/tz/08 §10` называет его для `off` (команда `off` относится к
#: глобальному рубильнику); пользовательский и автоматический остаются на факторе текста `§6.3`.
#: Отображение обязано покрывать все три уровня единственного перечня — второго перечня нет.
KILL_SWITCH_DISCHARGE_FACTORS: Final[MappingProxyType[str, tuple[str, ...]]] = MappingProxyType(
    {
        KILL_SWITCH_LEVEL_GLOBAL: (KILL_SWITCH_FACTOR_TOTP, KILL_SWITCH_FACTOR_SECOND_ADMIN),
        KILL_SWITCH_LEVEL_USER: (KILL_SWITCH_FACTOR_TOTP,),
        KILL_SWITCH_LEVEL_AUTO: (KILL_SWITCH_FACTOR_TOTP,),
    }
)

#: Уровень → допустимые `scope` («всем стратегиям соответствующей области» `§6.3`). Домен
#: значений — `model.LIMIT_SCOPES` (`§4.8`); второго домена областей срез не выдумывает. У
#: автоматического уровня два законных `scope`, потому что срабатывание относится к
#: пользователю или к конкретной стратегии (`R22`/`R23`/`R19`), а не только к глобальному ряду.
KILL_SWITCH_SCOPES_GLOBAL: Final[tuple[str, ...]] = ("global",)
KILL_SWITCH_SCOPES_USER: Final[tuple[str, ...]] = ("user",)
KILL_SWITCH_SCOPES_AUTO: Final[tuple[str, ...]] = ("user", "strategy")
KILL_SWITCH_SCOPES_BY_LEVEL: Final[MappingProxyType[str, tuple[str, ...]]] = MappingProxyType(
    {
        KILL_SWITCH_LEVEL_GLOBAL: KILL_SWITCH_SCOPES_GLOBAL,
        KILL_SWITCH_LEVEL_USER: KILL_SWITCH_SCOPES_USER,
        KILL_SWITCH_LEVEL_AUTO: KILL_SWITCH_SCOPES_AUTO,
    }
)

#: Бюджет исполнения рубильника текстом `REQ-risk-gate-03` («за ≤2 с с момента нажатия»):
#: ровно на границе бюджет не превышен. Число живёт одной константой слоя.
KILL_SWITCH_ENGAGEMENT_MAX_SECONDS: Final = 2

#: Вердикт намерению при рубильнике. «Не измерено» обязано быть отличимым от «разрешено».
KILL_SWITCH_INTENT_ALLOWED: Final = "allowed"
KILL_SWITCH_INTENT_BLOCKED: Final = "blocked"
KILL_SWITCH_INTENT_UNMEASURED: Final = "unmeasured"
KILL_SWITCH_INTENT_VERDICTS: Final[tuple[str, ...]] = (
    KILL_SWITCH_INTENT_ALLOWED,
    KILL_SWITCH_INTENT_BLOCKED,
    KILL_SWITCH_INTENT_UNMEASURED,
)

#: Вердикт бюджета исполнения: промежуток «нажатие → первое отклонённое намерение».
KILL_SWITCH_REACTION_WITHIN: Final = "within_budget"
KILL_SWITCH_REACTION_OVER: Final = "over_budget"
KILL_SWITCH_REACTION_VERDICTS: Final[tuple[str, ...]] = (
    KILL_SWITCH_REACTION_WITHIN,
    KILL_SWITCH_REACTION_OVER,
)

# --- формы значений ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class KillSwitchEngagement:
    """Запрос включения уровня рубильника (`§6.3`).

    Актор и причина обязательны: `kill_switch_state` держит `engaged_by` и `reason`, и
    `model.KillSwitchRow` уже отказывает включённому ряду без них. Своего момента у запроса
    нет: `engaged_at` подаёт вызывающий слой в `kill_switch_row_engaged`.
    """

    level: str
    actor: str
    reason: str

    def __post_init__(self) -> None:
        if self.level not in KILL_SWITCH_LEVELS:
            raise RiskSetupError(f"{RISK_KILL_SWITCH_LEVEL_UNKNOWN}: {self.level} (перечень §6.3)")
        require_actor_and_reason(self.actor, self.reason, where=f"{self.level}: включение")


@dataclass(frozen=True, slots=True)
class KillSwitchDischarge:
    """Запрос отключения уровня рубильника (`§6.3`, `docs/tz/08 §10`).

    Факторы проверяются по закрытому отображению `KILL_SWITCH_DISCHARGE_FACTORS`: отсутствие
    `TOTP` и отсутствие второго админ-фактора называются **разными** словами, иначе циеремония
    глобального уровня свелась бы к пользовательской.
    """

    level: str
    actor: str
    reason: str
    factors: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.level not in KILL_SWITCH_LEVELS:
            raise RiskSetupError(f"{RISK_KILL_SWITCH_LEVEL_UNKNOWN}: {self.level} (перечень §6.3)")
        require_actor_and_reason(self.actor, self.reason, where=f"{self.level}: отключение")
        if not isinstance(self.factors, tuple):
            raise RiskSetupError(
                f"{RISK_KILL_SWITCH_FACTOR_UNKNOWN}: {type(self.factors).__name__} — не кортеж"
            )
        for factor in self.factors:
            if factor not in KILL_SWITCH_FACTORS:
                raise RiskSetupError(
                    f"{RISK_KILL_SWITCH_FACTOR_UNKNOWN}: {factor} "
                    f"(перечень {list(KILL_SWITCH_FACTORS)})"
                )
        for factor in KILL_SWITCH_DISCHARGE_FACTORS[self.level]:
            if factor == KILL_SWITCH_FACTOR_TOTP and factor not in self.factors:
                raise RiskSetupError(
                    f"{RISK_KILL_SWITCH_TOTP_REQUIRED}: {self.level} "
                    "(§6.3: отключение только вручную, с TOTP)"
                )
            if factor == KILL_SWITCH_FACTOR_SECOND_ADMIN and factor not in self.factors:
                raise RiskSetupError(
                    f"{RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED}: {self.level} "
                    "(docs/tz/08 §10: TOTP + второй админ-фактор для off)"
                )


@dataclass(frozen=True, slots=True)
class KillSwitchActionRequest:
    """Отдельное действие `§6.3` («снять активные заявки», «закрыть позиции»).

    Подтверждение обязано быть своим и обязано быть флагом: включение рубильника действие не
    подтверждает, а `1`/`""` вместо флага — дефект вызова, а не «не подтверждено».
    """

    action: str
    confirmed: bool

    def __post_init__(self) -> None:
        if self.action not in KILL_SWITCH_ACTIONS:
            raise RiskSetupError(
                f"{RISK_KILL_SWITCH_ACTION_UNKNOWN}: {self.action} "
                f"(§6.3: {sorted(KILL_SWITCH_ACTION_TZ_WORDS.values())})"
            )
        if self.confirmed is not True and self.confirmed is not False:
            raise RiskSetupError(
                f"{RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED}: "
                f"подтверждение не флаг ({type(self.confirmed).__name__})"
            )
        if self.confirmed is not True:
            raise RiskSetupError(
                f"{RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED}: {self.action} "
                "(§6.3: отдельные действия со своими подтверждениями)"
            )


@dataclass(frozen=True, slots=True)
class KillSwitchAutomaticEngagement:
    """Автоматический уровень, порождённый срабатываниями (`§6.3`: `R22/R23/R19`).

    Пустой набор, чужой код и код вне реестра правил отказываются разными словами. Порядок
    полей фиксируется порядком перечисления текста (`§6.3`), а не порядком вызова: набор
    сработавших правил не имеет права выбирать себе порядок, иначе одно и то же состояние
    рубильника печаталось бы двумя строками (приём нормализации `RiskFacts.__post_init__`).
    """

    codes: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.codes:
            raise RiskSetupError(
                f"{RISK_KILL_SWITCH_TRIGGER_NONE}: §6.3 (срабатывание "
                f"{KILL_SWITCH_AUTOMATIC_TRIGGER_TZ_FORM})"
            )
        unknown = [code for code in self.codes if code not in RISK_RULE_BY_CODE]
        if unknown:
            raise RiskSetupError(f"{RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN}: {unknown}")
        foreign = [code for code in self.codes if code not in KILL_SWITCH_AUTOMATIC_TRIGGER_CODES]
        if foreign:
            raise RiskSetupError(
                f"{RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC}: {foreign} "
                f"(§6.3: {KILL_SWITCH_AUTOMATIC_TRIGGER_TZ_FORM})"
            )
        object.__setattr__(self, "codes", kill_switch_trigger_order(self.codes))


@dataclass(frozen=True, slots=True)
class KillSwitchIntentVerdict:
    """Ответ новому намерению: вердикт и слово, которое его объясняет.

    `blocked`/`allowed` идут без слова-основания, `unmeasured` обязан его иметь: иначе
    «не измерено» неотлично от «разрешено» (парная охрана — приём `ADR-101`).
    """

    verdict: str
    word: str = ""

    def __post_init__(self) -> None:
        if self.verdict not in KILL_SWITCH_INTENT_VERDICTS:
            raise RiskDataError(
                f"{RISK_KILL_SWITCH_ROW_FORM}: вердикт {self.verdict} "
                f"(перечень {list(KILL_SWITCH_INTENT_VERDICTS)})"
            )
        if self.verdict == KILL_SWITCH_INTENT_UNMEASURED and not self.word:
            raise RiskDataError(
                f"{RISK_KILL_SWITCH_ROW_MISSING}: вердикту «не измерено» нужно слово-основание"
            )
        if self.verdict != KILL_SWITCH_INTENT_UNMEASURED and self.word:
            raise RiskDataError(
                f"{RISK_KILL_SWITCH_ROW_FORM}: {self.verdict} не имеет слова-основания"
            )


@dataclass(frozen=True, slots=True)
class KillSwitchReactionVerdict:
    """Измеренный промежуток «момент нажатия → первый отказ».

    Секунды — `Decimal`, собранный из целых частей интервала (ни плывущей арифметики, ни
    перевода интервала к одному числу с плавающей точкой в слое нет), поэтому вердикт границы
    читается точно. Пара «вердикт ↔
    длительность» сверяется с бюджетом на самой границе: ряд, где вердикт не соответствует
    длительности, отказывает словом, а не живёт рядом с ней.
    """

    verdict: str
    elapsed_seconds: Decimal

    def __post_init__(self) -> None:
        if self.verdict not in KILL_SWITCH_REACTION_VERDICTS:
            raise RiskDataError(
                f"{RISK_KILL_SWITCH_ROW_FORM}: вердикт {self.verdict} "
                f"(перечень {list(KILL_SWITCH_REACTION_VERDICTS)})"
            )
        if not isinstance(self.elapsed_seconds, Decimal):
            raise RiskDataError(
                f"{RISK_KILL_SWITCH_ROW_FORM}: elapsed_seconds "
                f"({type(self.elapsed_seconds).__name__})"
            )
        if self.elapsed_seconds < 0:
            raise RiskDataError(
                f"{RISK_KILL_SWITCH_REACTION_ORDER}: {self.elapsed_seconds} с (< 0)"
            )
        if self.verdict == KILL_SWITCH_REACTION_WITHIN and (
            self.elapsed_seconds > Decimal(KILL_SWITCH_ENGAGEMENT_MAX_SECONDS)
        ):
            raise RiskDataError(
                f"{RISK_KILL_SWITCH_REACTION_ORDER}: {self.verdict} при "
                f"{self.elapsed_seconds} с (бюджет {KILL_SWITCH_ENGAGEMENT_MAX_SECONDS} с)"
            )
        if self.verdict == KILL_SWITCH_REACTION_OVER and (
            self.elapsed_seconds <= Decimal(KILL_SWITCH_ENGAGEMENT_MAX_SECONDS)
        ):
            raise RiskDataError(
                f"{RISK_KILL_SWITCH_REACTION_ORDER}: {self.verdict} при "
                f"{self.elapsed_seconds} с (бюджет {KILL_SWITCH_ENGAGEMENT_MAX_SECONDS} с)"
            )


# --- единственные точки правила ----------------------------------------------------------------


def require_actor_and_reason(actor: object, reason: object, *, where: str) -> tuple[str, str]:
    """Актор и причина названы непустыми строками — общим словом на каждый (`§6.3`, `§4.8`).

    Отказ называется словами модуля, а не словом «не строка» общего слоя: `§6.3` требует
    названного актора и названной причины, и именно это нарушение обязано называть отказ.
    """
    if not isinstance(actor, str) or not actor.strip():
        raise RiskSetupError(f"{RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED}: {where}")
    if not isinstance(reason, str) or not reason.strip():
        raise RiskSetupError(f"{RISK_KILL_SWITCH_REASON_REQUIRED}: {where}")
    return (actor.strip(), reason.strip())


def kill_switch_trigger_order(codes: Iterable[str]) -> tuple[str, ...]:
    """Коды производителей в порядке перечисления текста `§6.3`."""
    return tuple(code for code in KILL_SWITCH_AUTOMATIC_TRIGGER_CODES if code in set(codes))


def kill_switch_level_scopes(level: object) -> tuple[str, ...]:
    """Допустимые `scope` уровня; неизвестного уровня в единственном перечне нет."""
    if level not in KILL_SWITCH_LEVELS:
        raise RiskSetupError(f"{RISK_KILL_SWITCH_LEVEL_UNKNOWN}: {level} (перечень §6.3)")
    return KILL_SWITCH_SCOPES_BY_LEVEL[str(level)]


# --- точки вызова ------------------------------------------------------------------------------


def kill_switch_engagement(level: str, *, actor: str, reason: str) -> KillSwitchEngagement:
    """Запрос включения уровня: уровень из единственного перечня, актор и причина названы.

    Возвращает форму запроса, а не ряд: момент `engaged_at` подаёт вызывающий слой в
    `kill_switch_row_engaged`/`kill_switch_row_released`, потому что своего источника
    времени у слоя нет (`ADR-056` п. 3).
    """
    return KillSwitchEngagement(level=level, actor=actor, reason=reason)


def kill_switch_discharge(
    level: str,
    *,
    actor: str,
    reason: str,
    totp_confirmed: bool,
    second_factor_confirmed: bool = False,
) -> KillSwitchDischarge:
    """Запрос отключения уровня с факторами, которые требует текст.

    `second_factor_confirmed` по умолчанию `False`: снятие глобального рубильника без второго
    админ-фактора отказывает, а не принимается «по умолчанию».
    """
    factors: list[str] = []
    if totp_confirmed is True:
        factors.append(KILL_SWITCH_FACTOR_TOTP)
    if second_factor_confirmed is True:
        factors.append(KILL_SWITCH_FACTOR_SECOND_ADMIN)
    return KillSwitchDischarge(level=level, actor=actor, reason=reason, factors=tuple(factors))


def kill_switch_action(action: str, *, confirmed: bool) -> KillSwitchActionRequest:
    """Отдельное действие `§6.3` со своим подтверждением."""
    return KillSwitchActionRequest(action=action, confirmed=confirmed)


def kill_switch_automatic(codes: Iterable[str]) -> KillSwitchAutomaticEngagement:
    """Автоматический уровень по сработавшим кодам (`§6.3`: `R22/R23/R19`)."""
    return KillSwitchAutomaticEngagement(codes=tuple(codes))


def kill_switch_row_engaged(
    row: object, *, engagement: KillSwitchEngagement, at: object
) -> KillSwitchRow:
    """Новый включённый ряд `kill_switch_state`; прежний ряд не правится.

    Включение несёт `engaged_by`, `engaged_at`, причину **и уровень** (`§6.3`, `§4.8` в редакции
    колонки `level` — `ADR-127`): ряд один (`check (id=1)`), и уровень ряда — тот уровень, на
    котором рубильник включён. Отдельного отказа на `user`/`auto` больше нет: носитель держит
    уровень, и ветви, произносишие `KILL_SWITCH_LEVEL_UNCARRIED`, сняты этим срезом как
    неимеющие основания (`ADR-127` раздел 3).
    """
    moment = require_argument_moment(at, where="kill_switch.engaged_at (§6.3: момент нажатия)")
    if not isinstance(row, KillSwitchRow):
        raise RiskSetupError(f"{RISK_KILL_SWITCH_ROW_FORM}: ряд {type(row).__name__}")
    if row.engaged:
        raise RiskSetupError(
            f"{RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED}: {row.engaged_by} (§6.3: повтор нажатия)"
        )
    return KillSwitchRow(
        engaged=True,
        level=engagement.level,
        reason=engagement.reason,
        engaged_by=engagement.actor,
        engaged_at=moment,
    )


def kill_switch_row_released(
    row: object, *, discharge: KillSwitchDischarge, at: object
) -> KillSwitchRow:
    """Новый снятый ряд: пара `released_by`/`released_at` (`§4.8`) при неизменной причине ряда.

    Снятие рубильника, который не включён, — отказ словом, а не «успех без изменений»: иначе
    вызывающий слой не отличил бы команду `off` от повторной команды `off`. Уровень снятого ряда
    сохраняется: он говорит, на каком уровне рубильник стоял до отключения (`§6.3`: факторы
    отключения зависят от уровня — `KILL_SWITCH_DISCHARGE_FACTORS`).
    """
    moment = require_argument_moment(at, where="kill_switch.released_at (§6.3: момент отключения)")
    if not isinstance(row, KillSwitchRow):
        raise RiskSetupError(f"{RISK_KILL_SWITCH_ROW_FORM}: ряд {type(row).__name__}")
    if not row.engaged:
        raise RiskSetupError(f"{RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED}: §6.3 (снимать нечего)")
    return KillSwitchRow(
        engaged=False,
        level=row.level,
        reason=row.reason,
        engaged_by=row.engaged_by,
        engaged_at=row.engaged_at,
        released_by=discharge.actor,
        released_at=moment,
    )


def kill_switch_intent_verdict(
    level: str, scope: object, *, row: object = None
) -> KillSwitchIntentVerdict:
    """Ответ новому намерению: `blocked` / `allowed` / `unmeasured` со словом-основанием.

    Ряд `kill_switch_state` один (`check (id=1)`) и отвечает про рубильник целиком: включённый
    ряд блокирует намерение на любом уровне (колонка `level` называет уровень включения —
    `ADR-127`), прочитанный снятый ряд отвечает `allowed`, а отсутствующий ряд — `unmeasured`
    словом `RISK_KILL_SWITCH_ROW_MISSING`. Прежнее `unmeasured` словом `KILL_SWITCH_LEVEL_UNCARRIED`
    для `user`/`auto` снято вместе с расхождением, которое его порождает: носитель держит уровень
    (`ADR-127`). «Не измерено» обязано быть отличимым от «разрешено»: `allowed` произносит только
    прочитанный ряд, и молчаливого допуска без ряда здесь нет.
    """
    scopes = kill_switch_level_scopes(level)
    if scope not in LIMIT_SCOPES:
        raise RiskSetupError(f"{RISK_KILL_SWITCH_SCOPE_UNKNOWN}: {scope} (§4.8)")
    if scope not in scopes:
        raise RiskSetupError(
            f"{RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL}: {scope} при {level} (§6.3: своя область)"
        )
    if row is not None and not isinstance(row, KillSwitchRow):
        raise RiskSetupError(f"{RISK_KILL_SWITCH_ROW_FORM}: ряд {type(row).__name__}")
    if row is None:
        return KillSwitchIntentVerdict(
            verdict=KILL_SWITCH_INTENT_UNMEASURED,
            word=RISK_KILL_SWITCH_ROW_MISSING,
        )
    if row.engaged:
        return KillSwitchIntentVerdict(verdict=KILL_SWITCH_INTENT_BLOCKED)
    return KillSwitchIntentVerdict(verdict=KILL_SWITCH_INTENT_ALLOWED)


def kill_switch_reaction(*, pressed_at: object, refused_at: object) -> KillSwitchReactionVerdict:
    """Меряет промежуток «нажатие → первый отказ» против бюджета `REQ-risk-gate-03`.

    Оба момента обязаны быть моментами с поясом (приём `ADR-110`: текстовая ветвь до проверки
    рода). Порядок обязателен: отказ раньше нажатия — отказ словом, а не вердикт «в бюджете» от
    отрицательного промежутка.
    """
    pressed = require_argument_moment(pressed_at, where="kill_switch.pressed_at (нажатие)")
    refused = require_argument_moment(refused_at, where="kill_switch.refused_at (отказ)")
    if refused < pressed:
        raise RiskSetupError(f"{RISK_KILL_SWITCH_REACTION_ORDER}: {pressed} → {refused}")
    delta = refused - pressed
    elapsed = Decimal(delta.days * 86_400 + delta.seconds) + Decimal(delta.microseconds) / Decimal(
        1_000_000
    )
    verdict = (
        KILL_SWITCH_REACTION_WITHIN
        if elapsed <= Decimal(KILL_SWITCH_ENGAGEMENT_MAX_SECONDS)
        else KILL_SWITCH_REACTION_OVER
    )
    return KillSwitchReactionVerdict(verdict=verdict, elapsed_seconds=elapsed)


__all__ = [
    "KILL_SWITCH_ACTIONS",
    "KILL_SWITCH_ACTION_CANCEL_ORDERS",
    "KILL_SWITCH_ACTION_CLOSE_POSITIONS",
    "KILL_SWITCH_ACTION_TZ_WORDS",
    "KILL_SWITCH_AUTOMATIC_TRIGGER_CODES",
    "KILL_SWITCH_AUTOMATIC_TRIGGER_TZ_FORM",
    "KILL_SWITCH_DISCHARGE_FACTORS",
    "KILL_SWITCH_ENGAGEMENT_MAX_SECONDS",
    "KILL_SWITCH_FACTORS",
    "KILL_SWITCH_FACTOR_SECOND_ADMIN",
    "KILL_SWITCH_FACTOR_TOTP",
    "KILL_SWITCH_INTENT_ALLOWED",
    "KILL_SWITCH_INTENT_BLOCKED",
    "KILL_SWITCH_INTENT_UNMEASURED",
    "KILL_SWITCH_INTENT_VERDICTS",
    "KILL_SWITCH_LEVELS",
    "KILL_SWITCH_LEVEL_AUTO",
    "KILL_SWITCH_LEVEL_GLOBAL",
    "KILL_SWITCH_LEVEL_USER",
    "KILL_SWITCH_REACTION_OVER",
    "KILL_SWITCH_REACTION_VERDICTS",
    "KILL_SWITCH_REACTION_WITHIN",
    "KILL_SWITCH_REFUSALS",
    "KILL_SWITCH_SCOPES_AUTO",
    "KILL_SWITCH_SCOPES_BY_LEVEL",
    "KILL_SWITCH_SCOPES_GLOBAL",
    "KILL_SWITCH_SCOPES_USER",
    "LIMIT_SCOPES",
    "RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED",
    "RISK_KILL_SWITCH_ACTION_UNKNOWN",
    "RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED",
    "RISK_KILL_SWITCH_FACTOR_UNKNOWN",
    "RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED",
    "RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED",
    "RISK_KILL_SWITCH_LEVEL_UNKNOWN",
    "RISK_KILL_SWITCH_REACTION_ORDER",
    "RISK_KILL_SWITCH_REASON_REQUIRED",
    "RISK_KILL_SWITCH_ROW_FORM",
    "RISK_KILL_SWITCH_ROW_MISSING",
    "RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL",
    "RISK_KILL_SWITCH_SCOPE_UNKNOWN",
    "RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED",
    "RISK_KILL_SWITCH_TOTP_REQUIRED",
    "RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN",
    "RISK_KILL_SWITCH_TRIGGER_NONE",
    "RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC",
    # имена соседей, перенесённые этим модулём: счёт публичной поверхности `ADR-119`
    # считает импорты соседних модулей пакета объявленными здесь, поэтому оба имени
    # вынесены в реестр, а не спрятаны под `MAX_ALL_VS_TREE_DIFFERENCES`
    "RISK_RULE_BY_CODE",
    "KillSwitchActionRequest",
    "KillSwitchAutomaticEngagement",
    "KillSwitchDischarge",
    "KillSwitchEngagement",
    "KillSwitchIntentVerdict",
    "KillSwitchReactionVerdict",
    "KillSwitchRow",
    "RiskDataError",
    "RiskSetupError",
    "kill_switch_action",
    "kill_switch_automatic",
    "kill_switch_discharge",
    "kill_switch_engagement",
    "kill_switch_intent_verdict",
    "kill_switch_level_scopes",
    "kill_switch_reaction",
    "kill_switch_row_engaged",
    "kill_switch_row_released",
    "kill_switch_trigger_order",
    "require_actor_and_reason",
    "require_argument_moment",
]
