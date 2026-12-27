"""Поведение сетки в девяти специфических ситуациях `TZ` §5.1 — оффлайн-слой без писателя.

Основание — подраздел «Поведение в специфических ситуациях (обязательное)» того же
реестра `§5.1`, которым оформлен `ADR-139`: строки таблицы ситуаций читаются этим
слоем в обе стороны, а гейт `tests/contract/test_grid_rules_contract.py` сверяет
реестр `GRID_RULE_TZ51_SITUATIONS` с текстом ТЗ вторым счётом. Остаток `ADR-139` п. 10
«девять ситуаций описаны в ТЗ, но не реализованы» настоящим срезом закрывается **для
оффлайн-половины**: каждая ситуация отвечает закрытым кортежем вердиктов и — где ТЗ
называет событие — отметкой (`gap_skipped`, `pause_by_volatility`, `cycle_closed`).

Границы среза (названы, а не скрыты):

- носителя значения нет: ни ревизии схемы (голова `0018`, слот `0019` не занимался),
  ни отношения `grid_levels` — отсечка `ADR-139` п. 9 держится гейтом;
- живой половины нет и заглушкой она не подменяется: контур `engine` не поднят
  (`ADR-054`);
- новых имён журнала `§8.7` срез не заводит (`AUDIT_ACTIONS` остаётся 43): отметки
  `gap_skipped`/`pause_by_volatility`/`cycle_closed` — события ленты `strategy-event/1`
  (`ADR-095`), а не строки `§8.7`, и писатель ленты здесь не заводится;
- `reconcile()` не исполняется: ситуация рестарта отвечает, **что делать** после сверки;
  заявок брокеру слой не отправляет, таблицу не строит (это `build_grid_table`),
  состояние экземпляра не меняет (это лента `ADR-091`);
- слово `TRADING_STATUS_FORBIDDEN` и домен торговых статусов принадлежат соседу
  `packages/instrument_catalog/trading_status.py` (`ADR-100`): слой называет запрет
  ссылкой в тексте вердикта и не выводит домен;
- `blocked_by_risk` — состояние жизненного цикла `§4.7` (`ADR-091`): слой называет его
  вердиктом «перейти в…», но не определяет класс состояния и не решает за носитель;
- ручная разблокировка после `max_drawdown_pct` — TOTP-церемония раздела `§9.3`
  (`ADR-027`): вердикт «требуется ручная разблокировка оператором» — отметка требования,
  а не проведённая церемония (прецедент `ceremony_required` у `parse_grid_params`);
- `cancel_before_clearing` и `one_cycle_only` объявлены таблицей ситуаций, но строки
  параметра в реестре `§5.1` нет, и разбор `ADR-139` их значение не несёт (п. 10):
  у `grid_trading_halt_plan` и `grid_cycle_plan` флаг подаёт вызывающий, а слой
  проверяет его форму — выдумывать заводское значение и заводить второй источник
  срез не вправе (заведение строк реестра — отдельный срез с решением заказчика).

Два класса отказа те же, что у двух прежних модулей пакета: `GridParamsDataError` —
дефект данных ситуации, `GridParamsSetupError` — ошибочное обращение к слою; третьего
рода нет (гейт пинит иерархию). Порядок внутри каждой функции заперт гейтом: проверки
обращения к слою — до всякого вердикта.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Final

from packages.common.config import Contour
from packages.instrument_catalog.trading_status import TRADING_STATUS_FORBIDDEN
from packages.strategy_grid.levels import entry_paused_by_move, entry_paused_by_rsi
from packages.strategy_grid.params import (
    GRID_PARAM_SPECS,
    GridParams,
    GridParamsDataError,
    GridParamsSetupError,
)

# --- вердикты девяти ситуаций (значение обязано совпадать с именем — гейт) -----------------

GRID_RULE_RESTART_FRESH_TABLE: Final = "GRID_RULE_RESTART_FRESH_TABLE"
GRID_RULE_RESTART_RECONCILE_FIRST: Final = "GRID_RULE_RESTART_RECONCILE_FIRST"
GRID_RULE_RESTART_TABLE_FROM_ORDERS: Final = "GRID_RULE_RESTART_TABLE_FROM_ORDERS"

GRID_RULE_GAP_FILL_AT_MARKET: Final = "GRID_RULE_GAP_FILL_AT_MARKET"
GRID_RULE_GAP_SHIFT_LEVELS: Final = "GRID_RULE_GAP_SHIFT_LEVELS"

GRID_RULE_HALT_NO_NEW_ORDERS: Final = "GRID_RULE_HALT_NO_NEW_ORDERS"
GRID_RULE_HALT_CANCEL_BEFORE_CLEARING: Final = "GRID_RULE_HALT_CANCEL_BEFORE_CLEARING"
GRID_RULE_HALT_KEEP_ACTIVE_ORDERS: Final = "GRID_RULE_HALT_KEEP_ACTIVE_ORDERS"

GRID_RULE_VOLATILITY_PAUSE_NEW_TABLES: Final = "GRID_RULE_VOLATILITY_PAUSE_NEW_TABLES"
GRID_RULE_VOLATILITY_KEEP_LEVELS: Final = "GRID_RULE_VOLATILITY_KEEP_LEVELS"
GRID_RULE_VOLATILITY_ENTRY_ALLOWED: Final = "GRID_RULE_VOLATILITY_ENTRY_ALLOWED"

GRID_RULE_CYCLE_CANCEL_REMAINING: Final = "GRID_RULE_CYCLE_CANCEL_REMAINING"
GRID_RULE_CYCLE_CLOSE_POSITION: Final = "GRID_RULE_CYCLE_CLOSE_POSITION"
GRID_RULE_CYCLE_STOP_AFTER_ONE: Final = "GRID_RULE_CYCLE_STOP_AFTER_ONE"
GRID_RULE_CYCLE_REBUILD_TABLE: Final = "GRID_RULE_CYCLE_REBUILD_TABLE"

GRID_RULE_DRAWDOWN_BLOCKED_BY_RISK: Final = "GRID_RULE_DRAWDOWN_BLOCKED_BY_RISK"
GRID_RULE_DRAWDOWN_CANCEL_ALL_ORDERS: Final = "GRID_RULE_DRAWDOWN_CANCEL_ALL_ORDERS"
GRID_RULE_DRAWDOWN_CLOSE_BY_STOP_ORDER: Final = "GRID_RULE_DRAWDOWN_CLOSE_BY_STOP_ORDER"
GRID_RULE_DRAWDOWN_CLOSE_BY_MARKET_ORDER: Final = "GRID_RULE_DRAWDOWN_CLOSE_BY_MARKET_ORDER"
GRID_RULE_DRAWDOWN_UNLOCK_MANUAL_OPERATOR: Final = "GRID_RULE_DRAWDOWN_UNLOCK_MANUAL_OPERATOR"

GRID_RULE_REJECTION_RETRY_FIXED_PRICE: Final = "GRID_RULE_REJECTION_RETRY_FIXED_PRICE"
GRID_RULE_REJECTION_STOP_WITH_ALERT: Final = "GRID_RULE_REJECTION_STOP_WITH_ALERT"

GRID_RULE_RECENTER_FORBIDDEN_FILLED: Final = "GRID_RULE_RECENTER_FORBIDDEN_FILLED"
GRID_RULE_RECENTER_SUPERSEDE_AND_PLAN: Final = "GRID_RULE_RECENTER_SUPERSEDE_AND_PLAN"

GRID_RULE_BROKER_ACCESS_BLOCKED_ALL_CONTOUR_STRATEGIES: Final = (
    "GRID_RULE_BROKER_ACCESS_BLOCKED_ALL_CONTOUR_STRATEGIES"
)
GRID_RULE_BROKER_ACCESS_NO_NEW_ORDERS: Final = "GRID_RULE_BROKER_ACCESS_NO_NEW_ORDERS"
GRID_RULE_BROKER_ACCESS_FLAG_NOT_FLAG: Final = "GRID_RULE_BROKER_ACCESS_FLAG_NOT_FLAG"
GRID_RULE_BROKER_ACCESS_NOT_LOST: Final = "GRID_RULE_BROKER_ACCESS_NOT_LOST"
GRID_RULE_BROKER_ACCESS_ARG_NOT_PARAMS: Final = "GRID_RULE_BROKER_ACCESS_ARG_NOT_PARAMS"
GRID_RULE_BROKER_ACCESS_ALERT_NEW_CREDENTIAL_REQUIRED: Final = (
    "GRID_RULE_BROKER_ACCESS_ALERT_NEW_CREDENTIAL_REQUIRED"
)

GRID_RULE_VERDICTS: Final[tuple[str, ...]] = (
    "GRID_RULE_RESTART_FRESH_TABLE",
    "GRID_RULE_RESTART_RECONCILE_FIRST",
    "GRID_RULE_RESTART_TABLE_FROM_ORDERS",
    "GRID_RULE_GAP_FILL_AT_MARKET",
    "GRID_RULE_GAP_SHIFT_LEVELS",
    "GRID_RULE_HALT_NO_NEW_ORDERS",
    "GRID_RULE_HALT_CANCEL_BEFORE_CLEARING",
    "GRID_RULE_HALT_KEEP_ACTIVE_ORDERS",
    "GRID_RULE_VOLATILITY_PAUSE_NEW_TABLES",
    "GRID_RULE_VOLATILITY_KEEP_LEVELS",
    "GRID_RULE_VOLATILITY_ENTRY_ALLOWED",
    "GRID_RULE_CYCLE_CANCEL_REMAINING",
    "GRID_RULE_CYCLE_CLOSE_POSITION",
    "GRID_RULE_CYCLE_STOP_AFTER_ONE",
    "GRID_RULE_CYCLE_REBUILD_TABLE",
    "GRID_RULE_DRAWDOWN_BLOCKED_BY_RISK",
    "GRID_RULE_DRAWDOWN_CANCEL_ALL_ORDERS",
    "GRID_RULE_DRAWDOWN_CLOSE_BY_STOP_ORDER",
    "GRID_RULE_DRAWDOWN_CLOSE_BY_MARKET_ORDER",
    "GRID_RULE_DRAWDOWN_UNLOCK_MANUAL_OPERATOR",
    "GRID_RULE_REJECTION_RETRY_FIXED_PRICE",
    "GRID_RULE_REJECTION_STOP_WITH_ALERT",
    "GRID_RULE_RECENTER_FORBIDDEN_FILLED",
    "GRID_RULE_RECENTER_SUPERSEDE_AND_PLAN",
    "GRID_RULE_BROKER_ACCESS_BLOCKED_ALL_CONTOUR_STRATEGIES",
    "GRID_RULE_BROKER_ACCESS_NO_NEW_ORDERS",
    "GRID_RULE_BROKER_ACCESS_ALERT_NEW_CREDENTIAL_REQUIRED",
)

# --- события ленты: отметки строк таблицы ситуаций (§5.1), не имена §8.7 --------------------

GRID_RULE_EVENT_MARKS: Final[tuple[str, ...]] = (
    "gap_skipped",
    "pause_by_volatility",
    "cycle_closed",
)

#: Число `5` («за 5 мин до окончания основной сессии») выводится текстом строки таблицы
#: ситуаций `§5.1` вторым счётом — гейт разбирает минуту из клетки и сверяет с константой;
#: второго написания числа в слое нет.
#: Домены токенов читаются реестром `§5.1` — второго перечня нет (приём
#: `GRID_TAKE_PROFIT_MODES` из `ADR-139`): носитель значения подаёт слою строки базы,
#: и токен вне домена обязан называться словом, а не падать в запасную ветвь «иначе».
GRID_RULE_RECENTER_MODES: Final[tuple[str, ...]] = GRID_PARAM_SPECS["recenter_mode"].domain
GRID_RULE_STOP_MODES: Final[tuple[str, ...]] = GRID_PARAM_SPECS["stop_mode"].domain

GRID_CLEARING_GUARD_MINUTES: Final = 5

#: `1 повтор` из строки `REJECTED` таблицы ситуаций — то же правило вторым счётом гейта.
GRID_RULE_REJECTION_REPEATS: Final = 1

#: Слово запрета и имя соседа выводятся из `packages/instrument_catalog/trading_status`
#: (`ADR-100`): второго домена торговых статусов у слоя нет, и выдуманного написания быть
#: не может — гейт сверяет значение тождеством с константой соседа.
GRID_RULE_HALT_TRADING_STATUS_FORBIDDEN: Final = TRADING_STATUS_FORBIDDEN
GRID_RULE_HALT_TRADING_STATUS_NAME: Final = "trading_status"
GRID_RULE_HALT_NEIGHBOUR_WORDS: Final[tuple[str, ...]] = (
    GRID_RULE_HALT_TRADING_STATUS_FORBIDDEN,
    GRID_RULE_HALT_TRADING_STATUS_NAME,
)

# --- отказывающие слова (значение обязано совпадать с именем — гейт) ------------------------

GRID_RULE_GAP_ARG_NOT_PARAMS: Final = "GRID_RULE_GAP_ARG_NOT_PARAMS"
GRID_RULE_VOLATILITY_ARG_NOT_PARAMS: Final = "GRID_RULE_VOLATILITY_ARG_NOT_PARAMS"
GRID_RULE_CYCLE_FLAG_NOT_FLAG: Final = "GRID_RULE_CYCLE_FLAG_NOT_FLAG"
GRID_RULE_DRAWDOWN_ARG_NOT_PARAMS: Final = "GRID_RULE_DRAWDOWN_ARG_NOT_PARAMS"
GRID_RULE_RECENTER_ARG_NOT_PARAMS: Final = "GRID_RULE_RECENTER_ARG_NOT_PARAMS"

GRID_RULE_RESTART_ACTIVE_FLAG_NOT_FLAG: Final = "GRID_RULE_RESTART_ACTIVE_FLAG_NOT_FLAG"
GRID_RULE_RESTART_DONE_FLAG_NOT_FLAG: Final = "GRID_RULE_RESTART_DONE_FLAG_NOT_FLAG"
GRID_RULE_HALT_FLAG_NOT_FLAG: Final = "GRID_RULE_HALT_FLAG_NOT_FLAG"
GRID_RULE_RECENTER_FLAG_NOT_FLAG: Final = "GRID_RULE_RECENTER_FLAG_NOT_FLAG"

GRID_RULE_GAP_LEVELS_NOT_NUMBER: Final = "GRID_RULE_GAP_LEVELS_NOT_NUMBER"
GRID_RULE_HALT_MINUTES_NOT_NUMBER: Final = "GRID_RULE_HALT_MINUTES_NOT_NUMBER"
GRID_RULE_REJECTION_REASON_NOT_FLAG: Final = "GRID_RULE_REJECTION_REASON_NOT_FLAG"
GRID_RULE_REJECTION_ATTEMPTS_NOT_NUMBER: Final = "GRID_RULE_REJECTION_ATTEMPTS_NOT_NUMBER"

GRID_RULE_SETUP_REFUSALS: Final[tuple[str, ...]] = (
    "GRID_RULE_GAP_ARG_NOT_PARAMS",
    "GRID_RULE_VOLATILITY_ARG_NOT_PARAMS",
    "GRID_RULE_CYCLE_FLAG_NOT_FLAG",
    "GRID_RULE_DRAWDOWN_ARG_NOT_PARAMS",
    "GRID_RULE_RECENTER_ARG_NOT_PARAMS",
    "GRID_RULE_RESTART_ACTIVE_FLAG_NOT_FLAG",
    "GRID_RULE_RESTART_DONE_FLAG_NOT_FLAG",
    "GRID_RULE_HALT_FLAG_NOT_FLAG",
    "GRID_RULE_RECENTER_FLAG_NOT_FLAG",
    "GRID_RULE_GAP_LEVELS_NOT_NUMBER",
    "GRID_RULE_HALT_MINUTES_NOT_NUMBER",
    "GRID_RULE_REJECTION_REASON_NOT_FLAG",
    "GRID_RULE_REJECTION_ATTEMPTS_NOT_NUMBER",
    "GRID_RULE_BROKER_ACCESS_FLAG_NOT_FLAG",
    "GRID_RULE_BROKER_ACCESS_NOT_LOST",
    "GRID_RULE_BROKER_ACCESS_ARG_NOT_PARAMS",
)

GRID_RULE_GAP_LEVELS_BELOW_ONE: Final = "GRID_RULE_GAP_LEVELS_BELOW_ONE"
GRID_RULE_REJECTION_ATTEMPTS_BELOW_ONE: Final = "GRID_RULE_REJECTION_ATTEMPTS_BELOW_ONE"
GRID_RULE_DRAWDOWN_STOP_MODE_CONFLICT: Final = "GRID_RULE_DRAWDOWN_STOP_MODE_CONFLICT"
GRID_RULE_GAP_RECENTER_MODE_UNKNOWN: Final = "GRID_RULE_GAP_RECENTER_MODE_UNKNOWN"
GRID_RULE_DRAWDOWN_STOP_MODE_UNKNOWN: Final = "GRID_RULE_DRAWDOWN_STOP_MODE_UNKNOWN"

GRID_RULE_DATA_REFUSALS: Final[tuple[str, ...]] = (
    "GRID_RULE_GAP_LEVELS_BELOW_ONE",
    "GRID_RULE_REJECTION_ATTEMPTS_BELOW_ONE",
    "GRID_RULE_DRAWDOWN_STOP_MODE_CONFLICT",
    "GRID_RULE_GAP_RECENTER_MODE_UNKNOWN",
    "GRID_RULE_DRAWDOWN_STOP_MODE_UNKNOWN",
)

#: Объединение двух родов отказа: закрытого перечня ошибочного обращения и закрытого
#: перечня дефектов данных. Третьего способа сказать «это не тот случай» у слоя нет.
GRID_RULE_REFUSALS: Final[tuple[str, ...]] = (
    *GRID_RULE_SETUP_REFUSALS,
    *GRID_RULE_DATA_REFUSALS,
)

# --- реестр девяти ситуаций: ключ сверяется с таблицей §5.1, функция — с деревом ------------

GRID_RULE_TZ51_SITUATIONS: Final[tuple[tuple[str, str, tuple[str, ...]], ...]] = (
    (
        "Рестарт ядра при активных уровнях",
        "grid_restart_plan",
        (),
    ),
    (
        "Гэп цены через несколько уровней",
        "grid_gap_plan",
        ("gap_skipped",),
    ),
    (
        "Остановка торгов/аукцион",
        "grid_trading_halt_plan",
        (),
    ),
    (
        "Выход за RSI/импульс",
        "grid_volatility_plan",
        ("pause_by_volatility",),
    ),
    (
        "Достижение цели по позиции",
        "grid_cycle_plan",
        ("cycle_closed",),
    ),
    (
        "Сработавший `max_drawdown_pct`",
        "grid_drawdown_plan",
        (),
    ),
    (
        "Цена ушла, таблица не начиналась",
        "grid_recenter_plan",
        (),
    ),
    (
        "Отказ брокера по заявке (`REJECTED`)",
        "grid_rejection_plan",
        (),
    ),
    (
        "Истёкший токен / ошибка 401",
        "grid_token_expired_plan",
        (),
    ),
)


# --- охранительные точки (порядок «ошибочное обращение → данные → вердикт» держит гейт) ----


def _refuse(word: str, detail: str) -> GridParamsDataError | GridParamsSetupError:
    """Отказ называется словом из закрытого перечня; третьего слова нет."""
    if word in GRID_RULE_DATA_REFUSALS:
        return GridParamsDataError(f"{word}: {detail}")
    return GridParamsSetupError(f"{word}: {detail}")


def _require_params(params: object, *, where: str) -> GridParams:
    if not isinstance(params, GridParams):
        raise _refuse(
            where,
            "ситуация читает параметры разбора `§5.1`, а получен другой род; "
            "второго способа передать конфигурацию у слоя нет",
        )
    return params


def _require_flag(value: object, *, word: str, where: str) -> bool:
    if not isinstance(value, bool):
        raise _refuse(
            word,
            f"флаг `{where}` должен быть `True`/`False`, а получен "
            f"{type(value).__name__}: «флаг не передан» отличается от «флаг сброшен»",
        )
    return value


def _require_count(value: object, *, word: str, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int | Decimal):
        raise _refuse(
            word,
            f"число `{where}` обязано быть целым, а получен {type(value).__name__}; "
            "`float` отказывает до всякого сравнения (приём `ADR-139`)",
        )
    if isinstance(value, Decimal) and value != value.to_integral_value():
        raise _refuse(word, f"число `{where}` не целое: {value}")
    return int(value)


# --- девять ситуаций ------------------------------------------------------------


def grid_restart_plan(
    *, active_levels_present: object, reconciliation_done: object
) -> tuple[str, ...]:
    """Рестарт ядра при активных уровнях (§5.1): после `reconcile()` таблица — по фактическим заявкам.

    Слой не исполняет `reconcile()` и не читает брокера: он отвечает, что делать, по двум
    поданным флагам. Пока сверка не завершена, новые уровни не создаются; при отсутствии
    активных уровней стартовая таблица строится заново (`GRID_RULE_RESTART_FRESH_TABLE`).
    """
    active = _require_flag(
        active_levels_present,
        word=GRID_RULE_RESTART_ACTIVE_FLAG_NOT_FLAG,
        where="active_levels_present",
    )
    done = _require_flag(
        reconciliation_done,
        word=GRID_RULE_RESTART_DONE_FLAG_NOT_FLAG,
        where="reconciliation_done",
    )
    if not active:
        return (GRID_RULE_RESTART_FRESH_TABLE,)
    if not done:
        return (GRID_RULE_RESTART_RECONCILE_FIRST,)
    return (GRID_RULE_RESTART_TABLE_FROM_ORDERS,)


def grid_gap_plan(params: GridParams, *, crossed_levels: object) -> tuple[str, ...]:
    """Гэп цены через несколько уровней (§5.1): `recenter_mode=always` — исполнение по рыночной цене.

    Иначе уровни переносятся, и факт возможного исполнения фиксируется в ленте отметкой
    `gap_skipped` (`ADR-095`: писатель ленты — не этот срез); при `always` уровни исполняются,
    а не переносятся, и отметки «пропущено» нет — ТЗ ставит её во вторую половину клетки.
    Значение `recenter_mode` читается разбором `§5.1`, а не строкой вызывающего.
    """
    checked = _require_params(params, where=GRID_RULE_GAP_ARG_NOT_PARAMS)
    count = _require_count(
        crossed_levels, word=GRID_RULE_GAP_LEVELS_NOT_NUMBER, where="crossed_levels"
    )
    if count < 1:
        raise _refuse(
            GRID_RULE_GAP_LEVELS_BELOW_ONE,
            "через гэп не пересечено ни одного уровня: гэпа нет, и вердикт гэпа выдавать нечего",
        )
    mode = checked.token("recenter_mode")
    if mode not in GRID_RULE_RECENTER_MODES:
        raise _refuse(
            GRID_RULE_GAP_RECENTER_MODE_UNKNOWN,
            f"значение `recenter_mode` {mode!r} вне домена реестра `§5.1` "
            f"{list(GRID_RULE_RECENTER_MODES)}: разбор таких строк не пропускает, а запасная "
            "ветвь «иначе» не имеет права решать за внедоменное значение",
        )
    if mode == "always":
        return (GRID_RULE_GAP_FILL_AT_MARKET,)
    return (GRID_RULE_GAP_SHIFT_LEVELS, "gap_skipped")


def grid_trading_halt_plan(
    *, minutes_to_clearing: object, cancel_before_clearing: object
) -> tuple[str, ...]:
    """Остановка торгов/аукцион (§5.1): новые заявки запрещены (`TRADING_STATUS_FORBIDDEN`).

    Домен торговых статусов и само имя запрета — сосед `trading_status` (`ADR-100`); слой
    называет их ссылкой и не решает допуск. Активные заявки снимаются до клиринга только
    при `cancel_before_clearing=true`. **Названная граница:** `ADR-139` п. 10 — это имя
    объявлено таблицей ситуаций, но строки параметра в реестре нет, и разбор его не несёт;
    поэтому флаг подаёт вызывающий (у слоя нет права выдумывать заводское значение), а слой
    проверяет форму флага и не заводит второго источника значения. Окно «за 5 мин до
    окончания основной сессии» — константа `GRID_CLEARING_GUARD_MINUTES`, её сверяет гейт
    текстом ТЗ; минуты до клиринга — факт момента, его тоже подаёт вызывающий.
    """
    minutes = _require_count(
        minutes_to_clearing, word=GRID_RULE_HALT_MINUTES_NOT_NUMBER, where="minutes_to_clearing"
    )
    cancel = _require_flag(
        cancel_before_clearing, word=GRID_RULE_HALT_FLAG_NOT_FLAG, where="cancel_before_clearing"
    )
    if cancel and minutes <= GRID_CLEARING_GUARD_MINUTES:
        return (GRID_RULE_HALT_NO_NEW_ORDERS, GRID_RULE_HALT_CANCEL_BEFORE_CLEARING)
    return (GRID_RULE_HALT_NO_NEW_ORDERS, GRID_RULE_HALT_KEEP_ACTIVE_ORDERS)


def grid_volatility_plan(
    params: GridParams,
    *,
    rsi: object,
    price_now: object,
    price_5m_ago: object,
) -> tuple[str, ...]:
    """Выход за RSI/импульс (§5.1): новые таблицы не создаются, уровни остаются.

    Порог держат пары `pause_rsi_low/high` и `pause_move_pct_5m` реестра `§5.1`, а факты
    RSI и движения цены сравнивает `entry_paused_by_rsi`/`entry_paused_by_move` — второй
    копии порогов и сравнений здесь нет. Оба факта читаются безусловно: отсутствующий факт
    отказывает словом уровня (`GRID_LEVEL_RSI_NOT_SUPPLIED`/`GRID_LEVEL_MOVE_FACT_REQUIRED`)
    и не превращается в «паузы нет» — отсутствующий факт отличается от не сработавшего
    порога. Отметка `pause_by_volatility` — событие ленты.
    """
    checked = _require_params(params, where=GRID_RULE_VOLATILITY_ARG_NOT_PARAMS)
    paused_by_rsi = entry_paused_by_rsi(checked, rsi=rsi)
    paused_by_move = entry_paused_by_move(checked, price_now=price_now, price_5m_ago=price_5m_ago)
    if paused_by_rsi or paused_by_move:
        return (
            GRID_RULE_VOLATILITY_PAUSE_NEW_TABLES,
            GRID_RULE_VOLATILITY_KEEP_LEVELS,
            "pause_by_volatility",
        )
    return (GRID_RULE_VOLATILITY_ENTRY_ALLOWED,)


def grid_cycle_plan(*, one_cycle_only: object) -> tuple[str, ...]:
    """Достижение цели по позиции (§5.1): снятие уровней → закрытие позиции → перестройка.

    `one_cycle_only=true` снимает перестройку. **Названная граница:** `ADR-139` п. 10 — имя
    объявлено таблицей ситуаций, строки параметра в реестре нет, разбором значение не
    несётся: флаг подаёт вызывающий, слой проверяет его форму и не выдумывает заводское
    значение. `cycle_closed` — событие ленты, а не строка `§8.7`. Порядок
    «снять → закрыть → событие → перестройка» заперт гейтом.
    """
    single = _require_flag(
        one_cycle_only, word=GRID_RULE_CYCLE_FLAG_NOT_FLAG, where="one_cycle_only"
    )
    tail = GRID_RULE_CYCLE_STOP_AFTER_ONE if single else GRID_RULE_CYCLE_REBUILD_TABLE
    return (
        GRID_RULE_CYCLE_CANCEL_REMAINING,
        GRID_RULE_CYCLE_CLOSE_POSITION,
        "cycle_closed",
        tail,
    )


def grid_drawdown_plan(params: GridParams) -> tuple[str, ...]:
    """Сработавший `max_drawdown_pct` (§5.1): `blocked_by_risk`, заявки сняты, позиция закрыта.

    Способ закрытия — `stop_mode` разбора `§5.1`; значение `off` противоречит сработавшему
    ограничению и отказывает словом (позиция `GRID_LEVEL_BOUNDARIES`). `blocked_by_risk` —
    состояние жизненного цикла (`§4.7`, `ADR-091`): слой называет переход, носитель
    состояния решает. Разблокировка — только ручная (TOTP, `§9.3`/`ADR-027): отметка
    требования, а не проведённая церемония.
    """
    checked = _require_params(params, where=GRID_RULE_DRAWDOWN_ARG_NOT_PARAMS)
    mode = checked.token("stop_mode")
    if mode == "off":
        raise _refuse(
            GRID_RULE_DRAWDOWN_STOP_MODE_CONFLICT,
            "ограничение `max_drawdown_pct` сработало, а `stop_mode=off` не задаёт способа "
            "закрытия: сетка не может «остаться без закрытия» после срабатывания",
        )
    if mode not in GRID_RULE_STOP_MODES:
        raise _refuse(
            GRID_RULE_DRAWDOWN_STOP_MODE_UNKNOWN,
            f"значение `stop_mode` {mode!r} вне домена реестра `§5.1` "
            f"{list(GRID_RULE_STOP_MODES)}: «off» назван отдельным словом конфликта, "
            "внедоменное — этим, и ни одно из них не является «закрытием рыночной заявкой»",
        )
    closing = (
        GRID_RULE_DRAWDOWN_CLOSE_BY_STOP_ORDER
        if mode == "stop_order"
        else GRID_RULE_DRAWDOWN_CLOSE_BY_MARKET_ORDER
    )
    return (
        GRID_RULE_DRAWDOWN_BLOCKED_BY_RISK,
        GRID_RULE_DRAWDOWN_CANCEL_ALL_ORDERS,
        closing,
        GRID_RULE_DRAWDOWN_UNLOCK_MANUAL_OPERATOR,
    )


def grid_rejection_plan(*, price_out_of_range: object, attempts_used: object) -> tuple[str, ...]:
    """Отказ брокера по заявке (`REJECTED`) (§5.1): один повтор с исправленной ценой.

    Повтор разрешён только когда причиной была цена вне диапазона (`code` отказа
    классифицирует сосед `packages/broker_gateway` — `ADR-054`, слой не читает текст
    отказа брокера). Число повторов — `GRID_RULE_REJECTION_REPEATS`, сверенная текстом
    ТЗ; дальше — остановка стратегии с алертом (канал алертов — не этот срез).
    """
    reason = _require_flag(
        price_out_of_range, word=GRID_RULE_REJECTION_REASON_NOT_FLAG, where="price_out_of_range"
    )
    attempts = _require_count(
        attempts_used, word=GRID_RULE_REJECTION_ATTEMPTS_NOT_NUMBER, where="attempts_used"
    )
    if attempts < 1:
        raise _refuse(
            GRID_RULE_REJECTION_ATTEMPTS_BELOW_ONE,
            "отказа ещё не было (`attempts_used=0`): ситуация `REJECTED` о состоявшемся "
            "отказе, и «повторов не было» — не ответ на неё",
        )
    if reason and attempts <= GRID_RULE_REJECTION_REPEATS:
        return (GRID_RULE_REJECTION_RETRY_FIXED_PRICE,)
    return (GRID_RULE_REJECTION_STOP_WITH_ALERT,)


def grid_recenter_plan(params: GridParams, *, executed_levels_present: object) -> tuple[str, ...]:
    """Цена ушла, таблица не начиналась (§5.1): `recenter` переносит уровни.

    Перенос — `superseded` + новые `planned` по строкам таблицы (`build_grid_table` их
    строит, слой только называет исход). При `recenter_allow_if_filled=false` и наличии
    исполненных уровней перестройка запрещена — вердикт, а не тихий отказ.
    """
    checked = _require_params(params, where=GRID_RULE_RECENTER_ARG_NOT_PARAMS)
    executed = _require_flag(
        executed_levels_present,
        word=GRID_RULE_RECENTER_FLAG_NOT_FLAG,
        where="executed_levels_present",
    )
    if executed and not checked.flag("recenter_allow_if_filled"):
        return (GRID_RULE_RECENTER_FORBIDDEN_FILLED,)
    return (GRID_RULE_RECENTER_SUPERSEDE_AND_PLAN,)


def grid_token_expired_plan(params: GridParams, *, broker_access_lost: object) -> tuple[str, ...]:
    """Истёкший токен / ошибка 401 (§5.1): контур решает объём остановки.

    Флаг `broker_access_lost` подаёт вызывающий: у слоя нет клиента брокера (`ADR-054`)
    и он не вправе решать, что токен истёк. Разделение «перепривязка в `sandbox`/
    `paper` против остановки всех стратегий экземпляра в боевом контуре» читается
    полем `contour` разбора `§5.1` — второго перечня контуров слой не заводит, имя
    боевого контура берётся у `packages/common/config.Contour` тем же импортом, что у
    `params.py`. Алерт «нужен новый токен» и запрет новых заявок — у обоих контуров;
    повторный вход не предпринимается (алерт — не повторный вход, граница `ADR-043`).
    """
    checked = _require_params(params, where=GRID_RULE_BROKER_ACCESS_ARG_NOT_PARAMS)
    lost = _require_flag(
        broker_access_lost,
        word=GRID_RULE_BROKER_ACCESS_FLAG_NOT_FLAG,
        where="broker_access_lost",
    )
    if not lost:
        raise _refuse(
            GRID_RULE_BROKER_ACCESS_NOT_LOST,
            "ситуация 401 о состоявшейся потере доступа: вызов с "
            "`broker_access_lost=False` — ошибочное обращение к ситуации, "
            "а не пустой вердикт",
        )
    common = (
        GRID_RULE_BROKER_ACCESS_NO_NEW_ORDERS,
        GRID_RULE_BROKER_ACCESS_ALERT_NEW_CREDENTIAL_REQUIRED,
    )
    if checked.contour == Contour.PRODUCTION.value:
        return (GRID_RULE_BROKER_ACCESS_BLOCKED_ALL_CONTOUR_STRATEGIES, *common)
    return common


__all__ = (
    "GRID_CLEARING_GUARD_MINUTES",
    "GRID_RULE_BROKER_ACCESS_ALERT_NEW_CREDENTIAL_REQUIRED",
    "GRID_RULE_BROKER_ACCESS_ARG_NOT_PARAMS",
    "GRID_RULE_BROKER_ACCESS_BLOCKED_ALL_CONTOUR_STRATEGIES",
    "GRID_RULE_BROKER_ACCESS_FLAG_NOT_FLAG",
    "GRID_RULE_BROKER_ACCESS_NOT_LOST",
    "GRID_RULE_BROKER_ACCESS_NO_NEW_ORDERS",
    "GRID_RULE_CYCLE_CANCEL_REMAINING",
    "GRID_RULE_CYCLE_CLOSE_POSITION",
    "GRID_RULE_CYCLE_FLAG_NOT_FLAG",
    "GRID_RULE_CYCLE_REBUILD_TABLE",
    "GRID_RULE_CYCLE_STOP_AFTER_ONE",
    "GRID_RULE_DATA_REFUSALS",
    "GRID_RULE_DRAWDOWN_ARG_NOT_PARAMS",
    "GRID_RULE_DRAWDOWN_BLOCKED_BY_RISK",
    "GRID_RULE_DRAWDOWN_CANCEL_ALL_ORDERS",
    "GRID_RULE_DRAWDOWN_CLOSE_BY_MARKET_ORDER",
    "GRID_RULE_DRAWDOWN_CLOSE_BY_STOP_ORDER",
    "GRID_RULE_DRAWDOWN_STOP_MODE_CONFLICT",
    "GRID_RULE_DRAWDOWN_STOP_MODE_UNKNOWN",
    "GRID_RULE_DRAWDOWN_UNLOCK_MANUAL_OPERATOR",
    "GRID_RULE_EVENT_MARKS",
    "GRID_RULE_GAP_ARG_NOT_PARAMS",
    "GRID_RULE_GAP_FILL_AT_MARKET",
    "GRID_RULE_GAP_LEVELS_BELOW_ONE",
    "GRID_RULE_GAP_LEVELS_NOT_NUMBER",
    "GRID_RULE_GAP_RECENTER_MODE_UNKNOWN",
    "GRID_RULE_GAP_SHIFT_LEVELS",
    "GRID_RULE_HALT_CANCEL_BEFORE_CLEARING",
    "GRID_RULE_HALT_FLAG_NOT_FLAG",
    "GRID_RULE_HALT_KEEP_ACTIVE_ORDERS",
    "GRID_RULE_HALT_MINUTES_NOT_NUMBER",
    "GRID_RULE_HALT_NEIGHBOUR_WORDS",
    "GRID_RULE_HALT_NO_NEW_ORDERS",
    "GRID_RULE_HALT_TRADING_STATUS_FORBIDDEN",
    "GRID_RULE_HALT_TRADING_STATUS_NAME",
    "GRID_RULE_RECENTER_ARG_NOT_PARAMS",
    "GRID_RULE_RECENTER_FLAG_NOT_FLAG",
    "GRID_RULE_RECENTER_FORBIDDEN_FILLED",
    "GRID_RULE_RECENTER_MODES",
    "GRID_RULE_RECENTER_SUPERSEDE_AND_PLAN",
    "GRID_RULE_REFUSALS",
    "GRID_RULE_REJECTION_ATTEMPTS_BELOW_ONE",
    "GRID_RULE_REJECTION_ATTEMPTS_NOT_NUMBER",
    "GRID_RULE_REJECTION_REASON_NOT_FLAG",
    "GRID_RULE_REJECTION_REPEATS",
    "GRID_RULE_REJECTION_RETRY_FIXED_PRICE",
    "GRID_RULE_REJECTION_STOP_WITH_ALERT",
    "GRID_RULE_RESTART_ACTIVE_FLAG_NOT_FLAG",
    "GRID_RULE_RESTART_DONE_FLAG_NOT_FLAG",
    "GRID_RULE_RESTART_FRESH_TABLE",
    "GRID_RULE_RESTART_RECONCILE_FIRST",
    "GRID_RULE_RESTART_TABLE_FROM_ORDERS",
    "GRID_RULE_SETUP_REFUSALS",
    "GRID_RULE_STOP_MODES",
    "GRID_RULE_TZ51_SITUATIONS",
    "GRID_RULE_VERDICTS",
    "GRID_RULE_VOLATILITY_ARG_NOT_PARAMS",
    "GRID_RULE_VOLATILITY_ENTRY_ALLOWED",
    "GRID_RULE_VOLATILITY_KEEP_LEVELS",
    "GRID_RULE_VOLATILITY_PAUSE_NEW_TABLES",
    "grid_cycle_plan",
    "grid_drawdown_plan",
    "grid_gap_plan",
    "grid_recenter_plan",
    "grid_rejection_plan",
    "grid_restart_plan",
    "grid_token_expired_plan",
    "grid_trading_halt_plan",
    "grid_volatility_plan",
)
