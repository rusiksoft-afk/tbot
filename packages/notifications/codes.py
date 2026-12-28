"""Реестр кодов уведомлений `TZ` §10.3: код, адресат, приоритет, пометки таблицы.

Один источник: `ALERT_RULES` — закрытый реестр пятнадцати строк таблицы `§10.3`
(строка `TOKEN_EXPIRING / TOKEN_INVALID` даёт два кода, порядок соседний). Гейт
`tests/contract/test_notifications_contract.py` вторым независимым счётом разбирает
текст таблицы в `docs/tz/10-telegram-bot.md` и сверяет состав, порядок, адресатов,
приоритеты и пометки («агрегировать», «дублируется», смешённый приоритет `SYSTEM`)
в обе стороны: ни нового кода без правки ТЗ, ни молча выпавшей строки.

Двух классов отказа здесь ровно два (`NotificationsSetupError` — ошибочное обращение
к слою, `NotificationsDataError` — дефект данных ряда), и они же импортируются
соседними модулями пакета: второго способа сказать «это не тот случай» нет.

Чего в модуле нет: носителя строк (`notification_outbox` — следующий срез со слотом
Alembic), транспорта Telegram (§10.7, `tgbot`), выбора канала доставки (позиция
`ADR-039`: закрытый список `§10.3` против носителя `SYSTEM`-алертов CI-письмом —
расхождение названо там же и этим срезом не решается), имён `§8.7` (реестр
`AUDIT_ACTIONS` не дополнялся — писатель строки журнала придёт с носителем).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime
from types import MappingProxyType

__all__ = [
    "AGGREGATABLE_CODES",
    "AGGREGATE_MARKER",
    "ALERT_CODES",
    "ALERT_RULES",
    "AUDIENCE_TOKENS",
    "DROPPABLE_CODES",
    "DROPPABLE_PRIORITIES",
    "DUPLICATED_CODES",
    "DUPLICATE_MARKER",
    "NOTIF_ARG_DAY_NOT_DATE",
    "NOTIF_MOMENT_NOT_AWARE",
    "NOTIF_MOMENT_NOT_DATETIME",
    "PRIORITY_TOKENS",
    "TEMPLATE_FIELDS",
    "AlertCodeRule",
    "NotificationsDataError",
    "NotificationsSetupError",
    "code_is_aggregatable",
    "code_is_droppable",
    "droppable_priorities",
    "require_aware_moment",
    "require_date",
]


class NotificationsSetupError(Exception):
    """Ошибочное обращение к слою: имя вне реестра, аргумент не того рода."""


class NotificationsDataError(Exception):
    """Дефект данных ряда: момент без пояса, день не дата, пустое значение."""


#: Пометка клетки приоритета `§10.3` — однотипные события сводятся в одно сообщение.
AGGREGATE_MARKER = "агрегировать"
#: Пометка клетки приоритета `§10.3` — критичный алерт дублируется (S1/S2, §10.7).
DUPLICATE_MARKER = "дублируется"

#: Имена кодов в порядке строк таблицы `§10.3` — ровно пятнадцать.
ALERT_CODES: tuple[str, ...] = (
    "AUTH_NEW_DEVICE",
    "AUTH_LOCKED",
    "TOKEN_EXPIRING",
    "TOKEN_INVALID",
    "STREAM_DISCONNECTED",
    "ORDER_REJECTED",
    "RISK_DENIED_BURST",
    "KILL_SWITCH",
    "DAILY_LOSS_LIMIT",
    "POSITION_MISMATCH",
    "ORDER_UNKNOWN",
    "STRATEGY_BLOCKED",
    "EXEC_LATENCY",
    "SYSTEM",
    "MARKET_EVENT",
)

#: Домен адресата в именительном падеже; клетка таблицы (`§10.3`, столбец «Кому»)
#: стоит в дательном — перенос делает гейт отдельным словарём, второго списка нет.
AUDIENCE_TOKENS: tuple[str, ...] = (
    "все затронутые",
    "владелец",
    "оператор",
    "пользователь",
    "администратор",
)

#: Домен приоритета (`§10.3`, столбец «Приоритет»); у `SYSTEM` клетка смешённая —
#: «средний/высокий», поэтому приоритет правила — множество, а не одно слово.
PRIORITY_TOKENS: tuple[str, ...] = ("высокий", "критический", "средний")

#: Шаблон сообщения из преамбулы `§10.3` («код, время МСК, объект, что произошло,
#: что нужно сделать»). Текст полей перечисляет гейт; копия в тексте пакета запрещена.
TEMPLATE_FIELDS: tuple[str, ...] = (
    "код",
    "время МСК",
    "объект",
    "что произошло",
    "что нужно сделать",
)

#: Низкоприоритетные по смыслу `REQ-notifications-02` — только строго «средний»;
#: смешённый приоритет `SYSTEM` консервативно не считается сбрасываемым.
#: Производные перечни кодов (`AGGREGATABLE_CODES`, `DUPLICATED_CODES`,
#: `DROPPABLE_CODES`) выводятся из `ALERT_RULES` под ним — второго списка нет,
#: снятая пометка правила не переживает перечень.
DROPPABLE_PRIORITIES: frozenset[str] = frozenset({"средний"})

NOTIF_ARG_DAY_NOT_DATE = "NOTIF_ARG_DAY_NOT_DATE"
NOTIF_MOMENT_NOT_DATETIME = "NOTIF_MOMENT_NOT_DATETIME"
NOTIF_MOMENT_NOT_AWARE = "NOTIF_MOMENT_NOT_AWARE"


@dataclass(frozen=True)
class AlertCodeRule:
    """Строка таблицы `§10.3`: код, событие, адресаты, приоритеты, пометки."""

    code: str
    event_note: str
    audience: frozenset[str]
    priorities: frozenset[str]
    aggregatable: bool
    duplicated: bool

    def __post_init__(self) -> None:
        if not self.code or not self.code.strip():
            raise NotificationsSetupError("код правила обязан быть непустым")
        if not self.event_note or not self.event_note.strip():
            raise NotificationsSetupError(f"правило {self.code} обязано нести событие таблицы")
        if not self.audience or not self.audience <= frozenset(AUDIENCE_TOKENS):
            raise NotificationsSetupError(
                f"адресаты правила {self.code} вне домена AUDIENCE_TOKENS"
            )
        if not self.priorities or not self.priorities <= frozenset(PRIORITY_TOKENS):
            raise NotificationsSetupError(
                f"приоритеты правила {self.code} вне домена PRIORITY_TOKENS"
            )


def _rule(
    code: str,
    event_note: str,
    audience: frozenset[str],
    priorities: frozenset[str],
    *,
    aggregate: bool = False,
    duplicate: bool = False,
) -> AlertCodeRule:
    return AlertCodeRule(
        code=code,
        event_note=event_note,
        audience=audience,
        priorities=priorities,
        aggregatable=aggregate,
        duplicated=duplicate,
    )


_ADMIN = frozenset({"администратор"})
_OPERATOR = frozenset({"оператор"})

_RULE_LIST: tuple[AlertCodeRule, ...] = (
    _rule(
        "AUTH_NEW_DEVICE",
        "вход с нового IP/устройства",
        frozenset({"пользователь"}) | _ADMIN,
        frozenset({"высокий"}),
    ),
    _rule(
        "AUTH_LOCKED",
        "блокировка входа",
        frozenset({"пользователь"}) | _ADMIN,
        frozenset({"высокий"}),
    ),
    _rule(
        "TOKEN_EXPIRING",
        "токен истекает (14/7/3 дня)",
        frozenset({"владелец"}),
        frozenset({"высокий"}),
    ),
    _rule(
        "TOKEN_INVALID",
        "недействителен",
        frozenset({"владелец"}),
        frozenset({"высокий"}),
    ),
    _rule(
        "STREAM_DISCONNECTED",
        "стрим котировок/портфеля не восстановлен >60 с",
        _OPERATOR,
        frozenset({"высокий"}),
    ),
    _rule(
        "ORDER_REJECTED",
        "заявка отклонена брокером",
        _OPERATOR,
        frozenset({"средний"}),
        aggregate=True,  # пометка клетки приоритета «средний (агрегировать)»
    ),
    _rule(
        "RISK_DENIED_BURST",
        ">10 отказов риск-гейта за минуту",
        _OPERATOR | _ADMIN,
        frozenset({"высокий"}),
    ),
    _rule(
        "KILL_SWITCH",
        "включение/выключение kill-switch",
        frozenset({"все затронутые"}),
        frozenset({"высокий"}),
    ),
    _rule(
        "DAILY_LOSS_LIMIT",
        "достигнут дневной лимит убытка",
        frozenset({"владелец"}) | _ADMIN,
        frozenset({"высокий"}),
    ),
    _rule(
        "POSITION_MISMATCH",
        "расхождение позиции с брокером",
        _OPERATOR | _ADMIN,
        frozenset({"высокий"}),
    ),
    _rule(
        "ORDER_UNKNOWN",
        "заявка в состоянии unknown >30 с",
        _OPERATOR | _ADMIN,
        frozenset({"критический"}),
        duplicate=True,  # пометка клетки «критический (дублируется)» — S1/S2 §10.7
    ),
    _rule(
        "STRATEGY_BLOCKED",
        "стратегия в blocked_by_risk/error/quarantined",
        _OPERATOR,
        frozenset({"высокий"}),
    ),
    _rule(
        "EXEC_LATENCY",
        "p95 исполнения > целевого 10 минут",
        _ADMIN,
        frozenset({"средний"}),
    ),
    _rule(
        "SYSTEM",
        "диск >85%, БД недоступна, сбой задания, деплой",
        _ADMIN,
        frozenset({"средний", "высокий"}),
    ),
    _rule(
        "MARKET_EVENT",
        "инструмент стратегии остановлен/возобновлён торги, делистинг, сплит",
        _OPERATOR,
        frozenset({"средний"}),
    ),
)

ALERT_RULES: Mapping[str, AlertCodeRule] = MappingProxyType(
    {rule.code: rule for rule in _RULE_LIST}
)

if tuple(rule.code for rule in _RULE_LIST) != ALERT_CODES:  # предпосылка импорта
    raise NotificationsSetupError(
        "порядок ALERT_RULES расходится с ALERT_CODES — срез обязан переснять реестр"
    )

#: Коды с пометкой «агрегировать» / «дублируется» — выводятся из пометок правил
#: таблицы `§10.3` (ровно `ORDER_REJECTED` и `ORDER_UNKNOWN` на замере головы).
AGGREGATABLE_CODES: tuple[str, ...] = tuple(rule.code for rule in _RULE_LIST if rule.aggregatable)
DUPLICATED_CODES: tuple[str, ...] = tuple(rule.code for rule in _RULE_LIST if rule.duplicated)
#: Сбрасываемые при давлении очереди (`REQ-notifications-02`) — выводятся из
#: приоритета правил: строго «средний», смешённый `SYSTEM` не входит.
DROPPABLE_CODES: frozenset[str] = frozenset(
    rule.code for rule in _RULE_LIST if rule.priorities == DROPPABLE_PRIORITIES
)

_CODE_TOKEN_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def _require_known_code(code: object, caller: str) -> str:
    if not isinstance(code, str) or not _CODE_TOKEN_RE.match(code):
        raise NotificationsSetupError(
            f"{caller}: имя кода {code!r} не проходит грамматику токена кода"
        )
    if code not in ALERT_RULES:
        raise NotificationsSetupError(
            f"{caller}: код {code!r} вне реестра §10.3 — новый код требует правки ТЗ"
        )
    return code


def code_is_aggregatable(code: str) -> bool:
    """Есть ли у кода пометка «агрегировать» (`REQ-notifications-01`)."""
    return ALERT_RULES[_require_known_code(code, "code_is_aggregatable")].aggregatable


def code_is_droppable(code: str) -> bool:
    """Сбрасывается ли уведомление с этим кодом при давлении очереди (`REQ-02`)."""
    return (
        ALERT_RULES[_require_known_code(code, "code_is_droppable")].priorities
        == DROPPABLE_PRIORITIES
    )


def droppable_priorities() -> frozenset[str]:
    """Закрытое множество приоритетов, которые `REQ-02` называет низкоприоритетными."""
    return DROPPABLE_PRIORITIES


def require_aware_moment(moment: object, caller: str) -> datetime:
    """Тот же порядок ветвей, что приём `ADR-110`: не datetime → нет пояса."""
    if not isinstance(moment, datetime):
        raise NotificationsDataError(
            f"{caller}: момент {moment!r} — не datetime ({NOTIF_MOMENT_NOT_DATETIME})"
        )
    if moment.utcoffset() is None:
        raise NotificationsDataError(
            f"{caller}: момент {moment!r} без пояса ({NOTIF_MOMENT_NOT_AWARE})"
        )
    return moment


def require_date(day: object, caller: str) -> date:
    """День календаря дайджеста; datetime сюда заходить не должен — род проверяется."""
    if not isinstance(day, date) or isinstance(day, datetime):
        raise NotificationsDataError(
            f"{caller}: день {day!r} — не дата календаря ({NOTIF_ARG_DAY_NOT_DATE})"
        )
    return day
