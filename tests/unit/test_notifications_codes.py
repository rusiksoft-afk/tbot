"""Оффлайн-половина реестра кодов уведомлений `TZ` §10.3 (`T-408` срез `R1`, `ADR-144`).

Пинование состояния дерева: состав и порядок пятнадцати кодов, адресаты, приоритеты
и пометки каждой строки, выводность производных перечней из пометок правил, охрана
порядка импорта и guards аргументов. Сверку с текстом таблицы в `docs/` вторым
независимым счётом держит гейт `tests/contract/test_notifications_contract.py`;
этот файл документы не читает.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta, tzinfo
from typing import Any, cast

import pytest

from packages.notifications.codes import (
    AGGREGATABLE_CODES,
    AGGREGATE_MARKER,
    ALERT_CODES,
    ALERT_RULES,
    AUDIENCE_TOKENS,
    DROPPABLE_CODES,
    DROPPABLE_PRIORITIES,
    DUPLICATE_MARKER,
    DUPLICATED_CODES,
    NOTIF_ARG_DAY_NOT_DATE,
    NOTIF_MOMENT_NOT_AWARE,
    NOTIF_MOMENT_NOT_DATETIME,
    PRIORITY_TOKENS,
    TEMPLATE_FIELDS,
    AlertCodeRule,
    NotificationsDataError,
    NotificationsSetupError,
    code_is_aggregatable,
    code_is_droppable,
    droppable_priorities,
    require_aware_moment,
    require_date,
)


def _naive(year: int, month: int, day: int, hour: int, minute: int) -> datetime:
    """Наивный момент по конвенции репозитория: конструктор с поясом, затем снятие."""
    return datetime(year, month, day, hour, minute, tzinfo=UTC).replace(tzinfo=None)


class _OffsetlessZone(tzinfo):
    """Пояс без смещения: `tzinfo` задан, а `utcoffset()` отвечает `None` (`ADR-111`)."""

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str:
        return "offsetless"

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None


def _rule(code: str) -> AlertCodeRule:
    return ALERT_RULES[code]


def test_реестр_держит_пятнадцать_кодов_в_порядке_таблицы() -> None:
    expected = (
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
    assert expected == ALERT_CODES
    assert len(ALERT_CODES) == len(set(ALERT_CODES))


def test_ключи_правил_совпадают_с_кодами_в_том_же_порядке() -> None:
    assert tuple(ALERT_RULES) == ALERT_CODES
    assert set(ALERT_RULES) == set(ALERT_CODES)


def test_строка_token_ряда_даёт_два_кода_соседа_без_второй_строки() -> None:
    # строка таблицы одна, кода два: порядок соседний, третий код в ряд не вписан.
    assert ALERT_CODES[2:4] == ("TOKEN_EXPIRING", "TOKEN_INVALID")
    assert ALERT_RULES["TOKEN_EXPIRING"].event_note == "токен истекает (14/7/3 дня)"
    assert ALERT_RULES["TOKEN_INVALID"].event_note == "недействителен"


def test_каждое_правило_несёт_непустые_поля_из_своего_домена() -> None:
    for code, rule in ALERT_RULES.items():
        assert rule.code == code
        assert rule.event_note.strip()
        assert rule.audience
        assert rule.audience <= frozenset(AUDIENCE_TOKENS)
        assert rule.priorities
        assert rule.priorities <= frozenset(PRIORITY_TOKENS)


def test_адресат_kill_switch_всем_затронутым() -> None:
    assert _rule("KILL_SWITCH").audience == frozenset({"все затронутые"})


def test_адресат_exec_latency_только_администратор() -> None:
    assert _rule("EXEC_LATENCY").audience == frozenset({"администратор"})


def test_адресат_system_только_администратор() -> None:
    assert _rule("SYSTEM").audience == frozenset({"администратор"})


def test_смешённый_приоритет_system_средний_и_высокий() -> None:
    assert _rule("SYSTEM").priorities == frozenset({"средний", "высокий"})


def test_единственный_критический_код_order_unknown() -> None:
    critical = {code for code, rule in ALERT_RULES.items() if "критический" in rule.priorities}
    assert critical == {"ORDER_UNKNOWN"}


def test_пометка_агрегировать_ровно_у_order_rejected() -> None:
    assert AGGREGATE_MARKER == "агрегировать"
    assert AGGREGATABLE_CODES == ("ORDER_REJECTED",)


def test_пометка_дублируется_ровно_у_order_unknown() -> None:
    assert DUPLICATE_MARKER == "дублируется"
    assert DUPLICATED_CODES == ("ORDER_UNKNOWN",)


def test_сбрасываемые_коды_выведены_из_приоритета_правил() -> None:
    assert frozenset({"ORDER_REJECTED", "EXEC_LATENCY", "MARKET_EVENT"}) == DROPPABLE_CODES
    for code in DROPPABLE_CODES:
        assert ALERT_RULES[code].priorities == DROPPABLE_PRIORITIES


def test_смешённый_system_консервативно_не_сбрасывается() -> None:
    assert "SYSTEM" not in DROPPABLE_CODES
    assert not code_is_droppable("SYSTEM")


def test_признаки_согласованы_с_пометками_правил() -> None:
    for code, rule in ALERT_RULES.items():
        assert code_is_aggregatable(code) is rule.aggregatable
        assert code_is_droppable(code) is (rule.priorities == DROPPABLE_PRIORITIES)


def test_приоритеты_сброса_закрытым_множеством() -> None:
    assert droppable_priorities() == frozenset({"средний"})
    assert frozenset(PRIORITY_TOKENS) >= DROPPABLE_PRIORITIES


def test_поля_шаблона_из_преамбулы_десяти_пункта_три() -> None:
    assert TEMPLATE_FIELDS == (
        "код",
        "время МСК",
        "объект",
        "что произошло",
        "что нужно сделать",
    )


def test_неизвестный_код_отвергают_точки_признаков() -> None:
    with pytest.raises(NotificationsSetupError, match="вне реестра"):
        code_is_aggregatable("DATA_STALE")
    with pytest.raises(NotificationsSetupError, match="вне реестра"):
        code_is_droppable("DATA_STALE")


def test_чужое_написание_кода_отвергают_точки_признаков() -> None:
    for bad in ("", " data_stale ", "data_stale", "DATA-STALE", "2FA_ALERT"):
        with pytest.raises(NotificationsSetupError, match="грамматику токена"):
            code_is_aggregatable(bad)


def test_не_строка_отвергает_точки_признаков_до_грамматики() -> None:
    untyped_probe = cast(Any, code_is_droppable)
    for bad in (None, 7, ["SYSTEM"]):
        with pytest.raises(NotificationsSetupError, match="грамматику токена"):
            untyped_probe(bad)


def test_правило_без_кода_или_события_отвергает_конструктор() -> None:
    with pytest.raises(NotificationsSetupError, match="непустым"):
        AlertCodeRule(
            code="",
            event_note="x",
            audience=frozenset({"оператор"}),
            priorities=frozenset({"высокий"}),
            aggregatable=False,
            duplicated=False,
        )
    with pytest.raises(NotificationsSetupError, match="событие таблицы"):
        AlertCodeRule(
            code="AUTH_LOCKED",
            event_note="  ",
            audience=frozenset({"оператор"}),
            priorities=frozenset({"высокий"}),
            aggregatable=False,
            duplicated=False,
        )


def test_правило_с_чужим_адресатом_или_приоритетом_отвергает_конструктор() -> None:
    with pytest.raises(NotificationsSetupError, match="AUDIENCE_TOKENS"):
        AlertCodeRule(
            code="AUTH_LOCKED",
            event_note="x",
            audience=frozenset({"трейдер"}),
            priorities=frozenset({"высокий"}),
            aggregatable=False,
            duplicated=False,
        )
    with pytest.raises(NotificationsSetupError, match="PRIORITY_TOKENS"):
        AlertCodeRule(
            code="AUTH_LOCKED",
            event_note="x",
            audience=frozenset({"оператор"}),
            priorities=frozenset({"срочный"}),
            aggregatable=False,
            duplicated=False,
        )


def test_пустые_адресаты_или_приоритеты_отвергает_конструктор() -> None:
    with pytest.raises(NotificationsSetupError, match="AUDIENCE_TOKENS"):
        AlertCodeRule(
            code="AUTH_LOCKED",
            event_note="x",
            audience=frozenset(),
            priorities=frozenset({"высокий"}),
            aggregatable=False,
            duplicated=False,
        )


def test_реестр_неизменяем_после_импорта() -> None:
    untyped_registry = cast(Any, ALERT_RULES)
    with pytest.raises(TypeError):
        untyped_registry["MARKET_EVENT"] = _rule("SYSTEM")


def test_момент_без_пояса_и_не_datetime_называют_свои_слова() -> None:
    with pytest.raises(NotificationsDataError, match=NOTIF_MOMENT_NOT_DATETIME):
        require_aware_moment("2026-12-28T00:00:00+03:00", "проба")
    with pytest.raises(NotificationsDataError, match=NOTIF_MOMENT_NOT_AWARE):
        require_aware_moment(_naive(2026, 12, 28, 12, 0), "проба")
    with pytest.raises(NotificationsDataError, match=NOTIF_MOMENT_NOT_AWARE):
        require_aware_moment(datetime(2026, 12, 28, 12, 0, tzinfo=_OffsetlessZone()), "проба")


def test_осознанный_момент_проходит_охрану_без_изменения() -> None:
    moment = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
    assert require_aware_moment(moment, "проба") is moment


def test_дата_с_поясом_годится_а_datetime_в_дате_отвергается() -> None:
    assert require_date(date(2026, 12, 28), "проба") == date(2026, 12, 28)
    with pytest.raises(NotificationsDataError, match=NOTIF_ARG_DAY_NOT_DATE):
        require_date(_naive(2026, 12, 28, 20, 35), "проба")
    for bad in ("2026-12-28", 7, None):
        with pytest.raises(NotificationsDataError, match=NOTIF_ARG_DAY_NOT_DATE):
            require_date(bad, "проба")


def test_перечисления_домена_без_дублей() -> None:
    assert len(AUDIENCE_TOKENS) == len(set(AUDIENCE_TOKENS))
    assert len(PRIORITY_TOKENS) == len(set(PRIORITY_TOKENS))
    assert frozenset(AUDIENCE_TOKENS) & frozenset(PRIORITY_TOKENS) == frozenset()


def test_правило_всем_доменом_адресатов_и_приоритетов_законно() -> None:
    """Охрана правила — «подмножество или равно», и равенство домену не отказ.

    Ряды матрицы `K` (`ADR-145`) на двух сравнениях `__post_init__`: перевод `<=` в
    `<` красен на правиле, которое несёт ровно `AUDIENCE_TOKENS` и ровно
    `PRIORITY_TOKENS`; чужое написание по-прежнему отказывает отдельной пробой.
    """
    rule = AlertCodeRule(
        code="MATRIX_TAIL",
        event_note="правило только для пробы границ",
        audience=frozenset(AUDIENCE_TOKENS),
        priorities=frozenset(PRIORITY_TOKENS),
        aggregatable=False,
        duplicated=False,
    )
    assert rule.audience == frozenset(AUDIENCE_TOKENS)
    assert rule.priorities == frozenset(PRIORITY_TOKENS)


def test_охраны_непустоты_кода_и_события_одинаковы_на_всех_формах_пустоты() -> None:
    """Посылка названной эквивалентности `B` (`ADR-145`).

    В `AlertCodeRule.__post_init__` охранные пары «`not X` **или** `not X.strip()``»
    неразличимы на всём домене: пустая строка и строка из пробелов отвергаются в
    обоих написаниях, а непустое значение проходит в обоих. Запирается таблицей
    трёх форм для кода и для события; перевод связки без этой таблицы был бы
    зелёным рядом матрицы.
    """
    blank_forms = ("", "   ", "\t")
    for form in blank_forms:
        with pytest.raises(NotificationsSetupError, match="непустым"):
            AlertCodeRule(
                code=form,
                event_note="событие",
                audience=frozenset({"оператор"}),
                priorities=frozenset({"высокий"}),
                aggregatable=False,
                duplicated=False,
            )
        with pytest.raises(NotificationsSetupError, match="событие таблицы"):
            AlertCodeRule(
                code="MARKET_EVENT",
                event_note=form,
                audience=frozenset({"оператор"}),
                priorities=frozenset({"высокий"}),
                aggregatable=False,
                duplicated=False,
            )
    for form in ("X", " X ", "MARKET_EVENT"):
        rule = AlertCodeRule(
            code=form,
            event_note="событие",
            audience=frozenset({"оператор"}),
            priorities=frozenset({"высокий"}),
            aggregatable=False,
            duplicated=False,
        )
        assert rule.code == form
