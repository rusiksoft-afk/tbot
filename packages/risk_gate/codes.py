"""Реестр кодов отказов `R01…R35`: порядок, группы и токен текста `docs/tz/06 §6.1`.

Срез `R1` задачи `T-303`. Оформление —
`docs/adr/ADR-101-risk-gate-check-frame-code-registry-and-offline-risk-snapshot-gate.md`.

`docs/tz/06 §6.4` требует, чтобы коды拒绝了 были **стабильными** и добавлялись **только в конец**
перечня. Значит у слоя обязан быть один закрытый перечень кодов, а не строка, собранная там, где
пишется отказ: иначе код мог бы измениться молча, и строки `intents.code` (`docs/tz/04 §4.6`)
перестали бы отвечать прошлому решению.

Реестр держит ровно то, что названо текстом:

- номер и код (`R01`…`R35`);
- токен правила (`CONTOUR_REQUIRED`, `STALE_DATA`, …) — тем же написанием, что и в `§6.1`;
- группу (`A`…`E`) и заголовок группы (`§6.1` задаёт порядок проверок «A→E»);
- краткое название правила из текста.

Контроль двусторонний (гейт `tests/contract/test_risk_gate_contract.py`): каждый токен реестра
обязан стоять в тексте `§6.1`, и каждый токен `RNN ВЕРХНИЙ_РЕГИСТР` текста обязан быть в реестре.
Новый код — только с номером `R36` и дальше: `check_new_rule_number` отказывает на номере,
вставленном в середину перечня, потому что вставка сдвигает смысл уже записанных строк журнала.

Чего здесь сознательно нет: текста причины отказа (он собирается правилом в `checks.py`, потому
что зависит от измеренных значений), носителя (таблица `risk_codes` не заведена), счётчика частоты
кодов, и ни одного числа правила — пороги живут в `limits.py`, а границы гейта — в его константах.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from packages.risk_gate.model import (
    RISK_CODE_NOT_APPENDED,
    RISK_CODE_NOT_IN_REGISTRY,
    RISK_RULE_GROUP_UNKNOWN,
    RISK_RULE_NUMBER_OUT_OF_RANGE,
    RiskSetupError,
)

# --- границы перечня --------------------------------------------------------------------------

#: Число правил перечня `docs/tz/06 §6.1` на момент среза: `R01`…`R35`. Число — граница закрытости
#: реестра (гейт красит и усохший перечень, и правило без записи), а не «настройка».
RULE_COUNT: Final = 35

#: Первый номер, который вправе занять **новое** правило (`§6.4`: новые коды добавляются только
#: в конец перечня). Вставка в середину красна даже при сохранённом числе записей.
FIRST_FREE_RULE_NUMBER: Final = RULE_COUNT + 1

#: Ширина номера в коде: `R01`, а не `R1` — иначе сравнение строк в логе и в базе расходится.
CODE_NUMBER_WIDTH: Final = 2

#: Префикс кода правила.
CODE_PREFIX: Final = "R"

# --- группы -----------------------------------------------------------------------------------

GROUP_LETTERS: Final[tuple[str, ...]] = ("A", "B", "C", "D", "E")

#: Заголовки групп текстом `§6.1` — порядок групп и есть порядок проверок («A→E», `§6.2`).
GROUP_TITLES: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "A": "Контекст и режим",
        "B": "Инструмент и биржа",
        "C": "Объём и покрытие",
        "D": "Убыток и темп",
        "E": "Целостность и безопасность",
    }
)

#: Границы групп текстом `§6.1` (первое и последнее правило группы). Гейт сверяет их с реестром:
#: правило, переложенное в другую группу, меняет порядок проверок и обязан быть назван.
GROUP_BOUNDS: Final[MappingProxyType[str, tuple[str, str]]] = MappingProxyType(
    {
        "A": ("R01", "R07"),
        "B": ("R08", "R14"),
        "C": ("R15", "R21"),
        "D": ("R22", "R27"),
        "E": ("R28", "R35"),
    }
)

# --- правила ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RiskRule:
    """Одно правило перечня: номер, код, токен текста, группа и название."""

    number: int
    code: str
    token: str
    group: str
    title: str

    def __post_init__(self) -> None:
        if not self.code.startswith(CODE_PREFIX) or len(self.code) != 1 + CODE_NUMBER_WIDTH:
            raise RiskSetupError(f"{RISK_CODE_NOT_IN_REGISTRY}: код {self.code}")
        if self.group not in GROUP_LETTERS:
            raise RiskSetupError(f"{RISK_RULE_GROUP_UNKNOWN}: {self.group}")
        if not self.token or not self.token.isupper():
            raise RiskSetupError(f"{RISK_CODE_NOT_IN_REGISTRY}: токен {self.token}")
        if not self.title.strip():
            raise RiskSetupError(f"{RISK_CODE_NOT_IN_REGISTRY}: название {self.code} пустое")


def _rule(number: int, token: str, group: str, title: str) -> RiskRule:
    return RiskRule(
        number=number,
        code=f"{CODE_PREFIX}{number:0{CODE_NUMBER_WIDTH}d}",
        token=token,
        group=group,
        title=title,
    )


#: Перечень правил `docs/tz/06 §6.1` целиком: `R01`…`R35` в порядке A→E.
RISK_RULES: Final[tuple[RiskRule, ...]] = (
    _rule(1, "CONTOUR_REQUIRED", "A", "контур стратегии явно задан и совпадает с контуром счёта"),
    _rule(2, "BOOT_INCOMPLETE", "A", "последовательность загрузки контура не завершена"),
    _rule(3, "KILL_SWITCH_ENGAGED", "A", "глобальный или пользовательский рубильник включён"),
    _rule(4, "STRATEGY_NOT_RUNNING", "A", "состояние стратегии не разрешает заявки"),
    _rule(5, "STALE_DATA", "A", "рыночные данные старше предела или есть разрыв потока"),
    _rule(6, "RECONCILE_DIRTY", "A", "последняя сверка позиций не пройдена"),
    _rule(7, "QUARANTINED_INSTRUMENT", "A", "инструмент в изоляции из-за неизвестной заявки"),
    _rule(8, "INSTRUMENT_NOT_ALLOWED", "B", "инструмента нет в белом списке стратегии"),
    _rule(9, "INSTRUMENT_METADATA_MISSING", "B", "карточка инструмента неполна или устарела"),
    _rule(10, "TRADING_STATUS_FORBIDDEN", "B", "статус торгов не разрешает данный род заявки"),
    _rule(11, "OUTSIDE_SESSION", "B", "вне торговой сессии, в клиринг или в защитный интервал"),
    _rule(12, "PRICE_BAND", "B", "цена вне допустимого коридора"),
    _rule(13, "SPREAD_TOO_WIDE", "B", "спред хуже предела ликвидности"),
    _rule(14, "TICK_SIZE_MISMATCH", "B", "цена не кратна шагу цены"),
    _rule(15, "QUANTITY_NOT_LOT", "C", "количество не кратно лоту или неположительное"),
    _rule(16, "INSUFFICIENT_FUNDS", "C", "покупка больше доступных средств"),
    _rule(17, "INSUFFICIENT_POSITION", "C", "продажа больше позиции без маржинальной торговли"),
    _rule(18, "MARGIN_NOT_ALLOWED", "C", "сделка создаёт непокрытую позицию без согласия"),
    _rule(19, "MARGIN_UNSAFE", "C", "маржинальная сделка приближает счёт к опасным порогам"),
    _rule(20, "POSITION_LIMIT", "C", "превышен лимит позиции или суммарного риска"),
    _rule(21, "MAX_ORDERS_PER_INSTRUMENT", "C", "слишком много активных заявок по инструменту"),
    _rule(22, "DAILY_LOSS_LIMIT", "D", "дневной убыток достиг лимита"),
    _rule(23, "MAX_DRAWDOWN_STRATEGY", "D", "просадка стратегии достигла предела"),
    _rule(24, "SLIPPAGE_GUARD", "D", "ожидаемое проскальзывание больше предела"),
    _rule(25, "ORDER_RATE_LIMIT", "D", "превышен темп заявок или бюджет API"),
    _rule(26, "DUPLICATE_INTENT", "D", "повторяющееся намерение в окне дедупликации"),
    _rule(27, "UNKNOWN_INFLIGHT", "D", "по инструменту есть заявка в состоянии неизвестности"),
    _rule(28, "INTENT_SCHEMA_INVALID", "E", "намерение не прошло схему и типы"),
    _rule(29, "PARAMS_HASH_MISMATCH", "E", "параметры стратегии изменились в обход интерфейса"),
    _rule(30, "RISK_CONFIG_OUT_OF_RANGE", "E", "значения лимитов вне разрешённого диапазона"),
    _rule(31, "TOKEN_INVALID_OR_EXPIRED", "E", "токен брокера недействителен или истёк"),
    _rule(32, "CLOCK_SKEW", "E", "расхождение часов превышает предел"),
    _rule(33, "DB_UNHEALTHY", "E", "база недоступна или в режиме только для чтения"),
    _rule(34, "DISK_FULL", "E", "свободное место на диске базы ниже предела"),
    _rule(35, "MANUAL_HOLD", "E", "оператор поставил ручной стоп торговли по счёту"),
)

#: Код → правило. Второй копии перечня в слое нет: `rule_by_code` читает только этот словарь.
RISK_RULE_BY_CODE: Final[MappingProxyType[str, RiskRule]] = MappingProxyType(
    {rule.code: rule for rule in RISK_RULES}
)

#: Токен текста `§6.1` → код. Нужен, чтобы отказ назывался и кодом, и именем, которым его
#: читает человек в ТЗ; обратную сверку «каждый токен текста в реестре» держит гейт.
RISK_CODE_BY_TOKEN: Final[MappingProxyType[str, str]] = MappingProxyType(
    {rule.token: rule.code for rule in RISK_RULES}
)

#: Правила, строгость которых вправе понижать эксперт (`§6.4`): ровно эти три кода, «остальные
#: правила — ядро, понижению не подлежат». Перечень закрыт числом и составом в гейте.
HEURISTIC_RULE_CODES: Final[tuple[str, ...]] = ("R12", "R13", "R24")

#: Основание понижения текстом `§6.2` (`REQ-risk-gate-02`) — строка вызывается отказом,
#: расходилось с перечнем.
CORE_RULES_BASIS: Final = (
    "остальные правила — ядро, понижению не подлежат (docs/tz/06 §6.2, REQ-risk-gate-02)"
)

#: Правила, которые проверяются даже без намерения (поломка предпосылок торговли): перечень
#: назван, а не выведен. «Нельзя понизить строгость» решает `HEURISTIC_RULE_CODES`, а не этот
#: список: второго перечня неотключаемых правил слой не заводит (`docs/tz/06 §6.2`).
ALWAYS_CHECKED_RULE_CODES: Final[tuple[str, ...]] = (
    "R01",
    "R02",
    "R03",
    "R04",
    "R30",
    "R32",
    "R33",
    "R34",
    "R35",
)

# --- доступ к реестру -------------------------------------------------------------------------


def rule_by_code(code: str) -> RiskRule:
    """Правило по коду; чужой код — отказ, а не `None` («неизвестный код» в логе — находка)."""
    try:
        token = code.strip()
    except AttributeError as error:  # не строка — тоже чужой код
        raise RiskSetupError(f"{RISK_CODE_NOT_IN_REGISTRY}: {code!r}") from error
    rule = RISK_RULE_BY_CODE.get(token)
    if rule is None:
        raise RiskSetupError(f"{RISK_CODE_NOT_IN_REGISTRY}: {token}")
    return rule


def rule_number(code: str) -> int:
    """Порядковый номер правила (1…RULE_COUNT) — он и есть порядок проверок A→E."""
    return rule_by_code(code).number


def rule_title(code: str) -> str:
    """Название правила текстом перечня — его печатает причина отказа."""
    return rule_by_code(code).title


def rule_token(code: str) -> str:
    """Токен правила, тем же написанием, что в тексте `docs/tz/06 §6.1`."""
    return rule_by_code(code).token


def rule_group(code: str) -> str:
    """Буква группы (`A`…`E`)."""
    return rule_by_code(code).group


def rule_title_by_number(number: int) -> RiskRule:
    """Правило по номеру: номер вне `1…RULE_COUNT` — отказ, а не `IndexError`."""
    if not isinstance(number, int) or isinstance(number, bool):
        raise RiskSetupError(f"{RISK_RULE_NUMBER_OUT_OF_RANGE}: {number!r}")
    if number < 1 or number > RULE_COUNT:
        raise RiskSetupError(f"{RISK_RULE_NUMBER_OUT_OF_RANGE}: {number}")
    return RISK_RULES[number - 1]


def codes_in_order() -> tuple[str, ...]:
    """Коды в порядке проверок (A→E, номером). Единственный источник порядка."""
    return tuple(rule.code for rule in RISK_RULES)


def codes_in_group(letter: str) -> tuple[str, ...]:
    """Коды группы; чужая буква — отказ, а не пустой перечень."""
    if letter not in GROUP_LETTERS:
        raise RiskSetupError(f"{RISK_RULE_GROUP_UNKNOWN}: {letter}")
    return tuple(rule.code for rule in RISK_RULES if rule.group == letter)


def group_of_number(number: int) -> str:
    """Группа по номеру правила."""
    return rule_title_by_number(number).group


def check_new_rule_number(number: int) -> None:
    """Новое правило обязано получить первый свободный номер (`§6.4`: только в конец перечня)."""
    if not isinstance(number, int) or isinstance(number, bool):
        raise RiskSetupError(f"{RISK_RULE_NUMBER_OUT_OF_RANGE}: {number!r}")
    if number != FIRST_FREE_RULE_NUMBER:
        raise RiskSetupError(
            f"{RISK_CODE_NOT_APPENDED}: номер {number}, свободный — {FIRST_FREE_RULE_NUMBER} "
            f"(новые коды добавляются только в конец перечня)"
        )


def is_heuristic(code: str) -> bool:
    """Правило из тройки понижаемых (`§6.4`) — иначе строгость не двигают."""
    return rule_by_code(code).code in HEURISTIC_RULE_CODES


__all__ = [
    "ALWAYS_CHECKED_RULE_CODES",
    "CODE_NUMBER_WIDTH",
    "CODE_PREFIX",
    "CORE_RULES_BASIS",
    "FIRST_FREE_RULE_NUMBER",
    "GROUP_BOUNDS",
    "GROUP_LETTERS",
    "GROUP_TITLES",
    "HEURISTIC_RULE_CODES",
    "RISK_CODE_BY_TOKEN",
    "RISK_CODE_NOT_APPENDED",
    "RISK_CODE_NOT_IN_REGISTRY",
    "RISK_RULES",
    "RISK_RULE_BY_CODE",
    "RISK_RULE_GROUP_UNKNOWN",
    "RISK_RULE_NUMBER_OUT_OF_RANGE",
    "RULE_COUNT",
    "RiskRule",
    "RiskSetupError",
    "check_new_rule_number",
    "codes_in_group",
    "codes_in_order",
    "group_of_number",
    "is_heuristic",
    "rule_by_code",
    "rule_group",
    "rule_number",
    "rule_title",
    "rule_title_by_number",
    "rule_token",
]
