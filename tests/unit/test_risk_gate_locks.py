"""Батарея пиров риск-гейта: вердикты, причины и слова отказа закреплены снимком дерева.

Каждая строка таблиц — фактическое поведение головы на момент среза `T-303` `R2`
(`ADR-102`): носитель не правился, закреплены только наблюдаемые вердикты, причины,
кортежи проволочного разбора и слова отказов конструкторов. Мутация `packages/risk_gate`,
меняющая значение или семантику, обязана покраснеть здесь, даже если гейт `ADR-101`
и матрица подмен молчат.

Таблицы порождены съёмкой живого дерева вне репозитория (тот же приём, что матричный
водитель `ADR-085`…`ADR-101`): способ перегенерировать пины из рабочего дерева не
заводится намеренно — иначе поломанный носитель можно было бы молча переписать под
пины. Правка строки таблицы — осознанный акт, рецензируемый по диффу.
"""

import dataclasses
import re
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from types import MappingProxyType
from typing import Any, Final

import pytest

from packages.risk_gate import checks as gate
from packages.risk_gate import codes as gate_codes
from packages.risk_gate import limits as gate_limits
from packages.risk_gate import model as gate_model
from packages.risk_gate.checks import (
    DecisionContext,
    _looks_decimal,
    _looks_moment,
    _not_reached,
    _reading,
    _unit,
    _unmeasured,
)
from packages.risk_gate.model import RiskDataError, RiskSetupError
from packages.strategy_engine.contract import Intent
from tests.unit import risk_gate_rows as rows

# ── вердикты и причины правил: код, вариант, вердикт, причина ───────────────

RULE_CASES: tuple[tuple[str, str, str, str], ...] = (
    ("R01", "база", "passed", "контур paper назван и стратегией, и токеном"),
    ("R02", "база", "passed", "последовательность загрузки завершена"),
    ("R03", "база", "passed", "рубильник выключен"),
    ("R04", "база", "passed", "состояние running разрешает заявки"),
    (
        "R04",
        "значения не поданы",
        "failed",
        "R04 состояние None заявок не разрешает (§4.7; неизвестное состояние тоже — ADR-070 запрещает мутации до сверки)",
    ),
    ("R05", "база", "passed", "данные возрастом 500 мс свежее предела 3000"),
    ("R05", "значения нулевые", "passed", "данные возрастом 0 мс свежее предела 3000"),
    ("R05", "ряда лимита нет", "passed", "данные возрастом 500 мс свежее предела 3000"),
    ("R06", "база", "passed", "сверка позиций чиста"),
    ("R06", "значения нулевые", "passed", "сверка позиций чиста"),
    ("R07", "база", "passed", "инструмент не в изоляции"),
    ("R08", "база", "passed", "каталог допустил инструмент по списку администратора"),
    ("R09", "база", "passed", "карточка полна и подтверждена своевременно"),
    ("R10", "база", "passed", "статус NORMAL_TRADING разрешает заявку LIMIT"),
    ("R11", "база", "passed", "сессия основная сессия открыта, запас 190 мин не меньше 2"),
    (
        "R11",
        "ряда лимита нет",
        "unmeasured",
        "R11 окна открыты, но значения session_guard_min нет: §6.1 называет защитный интервал, а §6.5 значения ему не даёт",
    ),
    ("R12", "база", "passed", "цена 300 внутри коридора 240…360 (границы биржи/конфига)"),
    (
        "R12",
        "значения не поданы",
        "unmeasured",
        "R12 ни цены заявки, ни последней цены нет: коридор проверить нечем",
    ),
    (
        "R12",
        "ряда лимита нет",
        "passed",
        "цена 300 внутри коридора 240…360 (границы биржи/конфига)",
    ),
    ("R13", "база", "passed", "спред 5 бп в пределах 30"),
    (
        "R13",
        "значения не поданы",
        "unmeasured",
        "R13 спреда или предела max_spread_bps нет: §6.5 значения не даёт, нужен ряд risk_limits (§6.7: отсутствие ликвидности = отказ)",
    ),
    (
        "R13",
        "ряда лимита нет",
        "unmeasured",
        "R13 спреда или предела max_spread_bps нет: §6.5 значения не даёт, нужен ряд risk_limits (§6.7: отсутствие ликвидности = отказ)",
    ),
    ("R14", "база", "passed", "цена кратна шагу 0.01"),
    ("R15", "база", "passed", "10 штук кратно лотности 10, лотов 1"),
    (
        "R15",
        "значения нулевые",
        "failed",
        "R15 количество неположительное: лотов 1, штук 0 (§6.1 п. 15: «или ≤0»)",
    ),
    ("R16", "база", "passed", "доступно 100 лотов на покупку 1"),
    ("R16", "значения нулевые", "failed", "R16 покупка 1 лотов больше доступных 0 (buy_max_lots)"),
    (
        "R17",
        "база",
        "not_applicable",
        "R17 не встречная продажа без маржи — непокрытую позицию не проверять",
    ),
    (
        "R17",
        "значения не поданы",
        "not_applicable",
        "R17 не встречная продажа без маржи — непокрытую позицию не проверять",
    ),
    ("R18", "база", "passed", "сделка не создаёт непокрытую позицию — флаг не требуется"),
    (
        "R19",
        "база",
        "not_applicable",
        "R19 сделка без маржи — порог достаточности к ней не относится (§6.6 п. 5)",
    ),
    (
        "R19",
        "значения не поданы",
        "not_applicable",
        "R19 сделка без маржи — порог достаточности к ней не относится (§6.6 п. 5)",
    ),
    (
        "R19",
        "ряда лимита нет",
        "not_applicable",
        "R19 сделка без маржи — порог достаточности к ней не относится (§6.6 п. 5)",
    ),
    ("R20", "база", "passed", "позиция не больше 50000 и суммарный риск не больше 300000"),
    (
        "R20",
        "значения не поданы",
        "unmeasured",
        "R20 эквити, объёмов позиции/суммарного риска или порогов max_position_pct/max_total_exposure_pct не хватает",
    ),
    (
        "R20",
        "ряда лимита нет",
        "passed",
        "позиция не больше 50000 и суммарный риск не больше 300000",
    ),
    ("R21", "база", "passed", "активных заявок 0 при пределе 10"),
    ("R21", "значения нулевые", "passed", "активных заявок 0 при пределе 10"),
    ("R21", "ряда лимита нет", "passed", "активных заявок 0 при пределе 10"),
    ("R22", "база", "passed", "дневного убытка нет"),
    (
        "R22",
        "значения не поданы",
        "unmeasured",
        "R22 стартовой дневной эквити (или ненулевого её значения) либо предела daily_loss_limit_pct нет — долю убытка не посчитать",
    ),
    ("R22", "ряда лимита нет", "passed", "дневного убытка нет"),
    ("R23", "база", "passed", "просадка 0 % ниже предела 4"),
    (
        "R23",
        "значения не поданы",
        "unmeasured",
        "R23 просадки стратегии или предела grid.max_drawdown_pct нет",
    ),
    ("R23", "ряда лимита нет", "passed", "просадка 0 % ниже предела 4"),
    (
        "R24",
        "база",
        "not_applicable",
        "R24 у заявки `limit` проскальзывание не проверяется (§5.1: рынок идёт с max_slippage_bps)",
    ),
    (
        "R24",
        "значения не поданы",
        "not_applicable",
        "R24 у заявки `limit` проскальзывание не проверяется (§5.1: рынок идёт с max_slippage_bps)",
    ),
    (
        "R24",
        "ряда лимита нет",
        "not_applicable",
        "R24 у заявки `limit` проскальзывание не проверяется (§5.1: рынок идёт с max_slippage_bps)",
    ),
    ("R25", "база", "passed", "темп 1 при пределе 12, бюджет позволяет"),
    ("R25", "значения нулевые", "passed", "темп 0 при пределе 12, бюджет позволяет"),
    ("R25", "ряда лимита нет", "passed", "темп 1 при пределе 12, бюджет позволяет"),
    ("R26", "база", "passed", "повтора намерения в окне нет"),
    ("R26", "ряда лимита нет", "passed", "повтора намерения в окне нет"),
    ("R27", "база", "passed", "заявок в неизвестности по инструменту нет"),
    ("R28", "база", "passed", "намерение проходит схему §2.3 (проволочная форма собрана)"),
    ("R29", "база", "passed", "отпечаток параметров совпадает"),
    (
        "R29",
        "значения не поданы",
        "unmeasured",
        "R29 одного из отпечатков параметров нет: «менялись ли они» не измерить",
    ),
    ("R30", "база", "passed", "лимитов отказало 0: разрешение чисто"),
    ("R31", "база", "passed", "токен действующий"),
    ("R31", "значения не поданы", "passed", "токен действующий"),
    ("R32", "база", "passed", "расхождение часов 0.2 с в норме"),
    ("R32", "значения не поданы", "crash", "bad operand type for abs(): 'NoneType'"),
    ("R33", "база", "passed", "база доступна на запись"),
    ("R34", "база", "passed", "свободного места 40 % не ниже 10"),
    (
        "R34",
        "значения не поданы",
        "unmeasured",
        "R34 доли свободного места нет — запас не измерить",
    ),
    ("R35", "база", "passed", "ручного стопа нет"),
    ("R05", "метрика ровно у предела", "passed", "данные возрастом 3000 мс свежее предела 3000"),
    (
        "R05",
        "метрика на шаг за пределом",
        "failed",
        "R05 рыночные данные старше 3000 мс: возраст 3001 мс",
    ),
    ("R13", "метрика ровно у предела", "passed", "спред 30 бп в пределах 30"),
    ("R13", "метрика на шаг за пределом", "failed", "R13 спред 31 бп хуже предела 30 бп"),
    (
        "R21",
        "метрика ровно у предела",
        "failed",
        "R21 активных заявок 10 при пределе 10: новое размещение не оставляет места на отзыв (§6.1 п. 21)",
    ),
    (
        "R21",
        "метрика на шаг за пределом",
        "failed",
        "R21 активных заявок 11 при пределе 10: новое размещение не оставляет места на отзыв (§6.1 п. 21)",
    ),
    (
        "R22",
        "убыток ровно у предела",
        "failed",
        "R22 дневной убыток 3.00 % стартовой эквити достиг предела 3 % (дальше — блок до следующего торгового дня)",
    ),
    (
        "R22",
        "убыток на шаг за пределом",
        "failed",
        "R22 дневной убыток 3.000100 % стартовой эквити достиг предела 3 % (дальше — блок до следующего торгового дня)",
    ),
    (
        "R23",
        "метрика ровно у предела",
        "failed",
        "R23 просадка 4 % достигла предела 4 % (§6.1 п. 23; предел читается строкой grid.max_drawdown_pct, общего ключа §6.5 не держит)",
    ),
    (
        "R23",
        "метрика на шаг за пределом",
        "failed",
        "R23 просадка 5 % достигла предела 4 % (§6.1 п. 23; предел читается строкой grid.max_drawdown_pct, общего ключа §6.5 не держит)",
    ),
    (
        "R25",
        "метрика ровно у предела",
        "failed",
        "R25 заявок за минуту 12 при пределе 12 (защита от цикла самоподдержки, §6.1 п. 25)",
    ),
    (
        "R25",
        "метрика на шаг за пределом",
        "failed",
        "R25 заявок за минуту 13 при пределе 12 (защита от цикла самоподдержки, §6.1 п. 25)",
    ),
    (
        "R24",
        "проскальзывание у строгого предела",
        "passed",
        "проскальзывание 20 бп не больше 20 (объявлено 20, ряд 30)",
    ),
    (
        "R24",
        "проскальзывание за строгим пределом",
        "failed",
        "R24 ожидаемое проскальзывание 31 бп больше строгого предела 20 бп (объявлено стратегией 20, рядом 30)",
    ),
    (
        "R24",
        "ряда проскальзывания нет",
        "passed",
        "проскальзывание 1 бп не больше 20 (объявлено 20, ряд None)",
    ),
    ("R34", "места ровно у порога", "passed", "свободного места 10 % не ниже 10"),
    (
        "R34",
        "места на шаг ниже порога",
        "failed",
        "R34 свободного места 9 % ниже порога 10 % (дальше только чтение, §6.1 п. 34)",
    ),
    ("R32", "расхождение ровно у предела", "passed", "расхождение часов 2 с в норме"),
    (
        "R32",
        "расхождение на шаг за пределом",
        "failed",
        "R32 расхождение часов 3 с больше предела 2 с (критично и для TOTP)",
    ),
    (
        "R31",
        "срок токена истекает ровно в момент решения",
        "failed",
        "R31 срок токена 2026-12-15 10:00:00+00:00 истёк к моменту решения 2026-12-15 10:00:00+00:00",
    ),
    (
        "R11",
        "защитный интервал ровно у границы сессии",
        "passed",
        "сессия основная сессия открыта, запас 15 мин не меньше 2",
    ),
    (
        "R11",
        "защитный интервал на минуту ближе границы",
        "passed",
        "сессия основная сессия открыта, запас 14 мин не меньше 2",
    ),
    (
        "R11",
        "момент вне полного окна дня",
        "failed",
        "R11 момент вне окна торгов (нет сессии) — MOEX 2026-12-15",
    ),
    (
        "R11",
        "момент между сессиями (окно дня есть, сессии нет)",
        "failed",
        "R11 момент MOEX 2026-12-15: сессию ряда не накрывает (полное окно дня основная сессия есть, вечерняя сессия есть) — клиринг или пауза между сессиями (§6.1 п. 11)",
    ),
    (
        "R12",
        "цену биржи не подали — работает страховка",
        "passed",
        "цена 300 внутри коридора 240.0…360.0 (страховка ±20 % от последней цены)",
    ),
    (
        "R12",
        "ни цены заявки, ни последней цены",
        "unmeasured",
        "R12 ни цены заявки, ни последней цены нет: коридор проверить нечем",
    ),
    (
        "R12",
        "цена заявки вне биржевого коридора",
        "failed",
        "R12 цена 1000 вне коридора 90…110 (границы биржи/конфига)",
    ),
    (
        "R09",
        "лотности в карточке нет",
        "failed",
        "R09 карточке не хватает полей lot (§6.1 п. 9, REQ-instrument-catalog-01)",
    ),
    (
        "R09",
        "метаданные старше потолка",
        "failed",
        "R09 расчётные метаданные старше 24 ч (ADR-100 берёт потолок из REQ-instrument-catalog-02)",
    ),
    (
        "R09",
        "момента подтверждения нет",
        "unmeasured",
        "R09 момента подтверждения метаданных нет: «не измерено» не бывает «свежо» (§12.5)",
    ),
    (
        "R10",
        "статус не разрешает лимитную заявку",
        "failed",
        "R10 статус NORMAL_TRADING (класс иной) заявку LIMIT не разрешает: CATALOG_ORDER_TYPE_UNAVAILABLE",
    ),
    (
        "R16",
        "покупка больше доступных лотов",
        "failed",
        "R16 покупка 200 лотов больше доступных 100 (buy_max_lots)",
    ),
    ("R17", "продажа ровно на позиции", "passed", "продажи 10 лотов хватает позиции 10"),
    (
        "R17",
        "продажа больше позиции",
        "failed",
        "R17 продажа 11 лотов больше позиции 10 при allow_margin=false",
    ),
    (
        "R15",
        "ноль штук при годовых лотах",
        "failed",
        "R15 количество неположительное: лотов 1, штук 0 (§6.1 п. 15: «или ≤0»)",
    ),
    (
        "R15",
        "счёт в штуках не объявлен",
        "passed",
        "1 лотов больше нуля; кратность лотности 10 к штукам не применялась — количество в штуках не объявлено (§6.1 п. 15, названная граница)",
    ),
    (
        "R19",
        "средств не хватает",
        "not_applicable",
        "R19 сделка без маржи — порог достаточности к ней не относится (§6.6 п. 5)",
    ),
    (
        "R19",
        "уровень ровно у порога достаточности",
        "not_applicable",
        "R19 сделка без маржи — порог достаточности к ней не относится (§6.6 п. 5)",
    ),
    (
        "R19",
        "уровень на шаг ниже порога",
        "not_applicable",
        "R19 сделка без маржи — порог достаточности к ней не относится (§6.6 п. 5)",
    ),
    (
        "R20",
        "позиция ровно у потолка доли",
        "passed",
        "позиция не больше 50000 и суммарный риск не больше 300000",
    ),
    (
        "R20",
        "суммарный риск на шаг выше потолка доли",
        "failed",
        "R20 суммарный риск 300001 больше 30 % эквити (300000)",
    ),
    (
        "R18",
        "флаг маржи подтверждён без записи циеремонии",
        "unmeasured",
        "R18 флаг маржи подтверждён, а записи risk_events нет: §6.6 требует циеремонию (UI + TOTP + warning + запись), а не булево значение; docs/tz/06 §6.6: подтверждения флага без записи risk_events слой не принимает",
    ),
    (
        "R18",
        "циеремония названа строкой risk_events",
        "passed",
        "непокрытая позиция согласована флагом и записью risk_events",
    ),
    (
        "R26",
        "повтор намерения в окне",
        "failed",
        "R26 то же намерение (инструмент/сторона/объём/цена) уже есть в окна 5 с: повторять мутацию нельзя, сначала сверка (ADR-069)",
    ),
    (
        "R33",
        "база в режиме только чтение",
        "failed",
        "R33 база в режиме только для чтения: мутации запрещены (§6.1 п. 33)",
    ),
    (
        "R35",
        "ручной стоп оператора",
        "failed",
        "R35 оператор поставил ручной стоп торговли по счёту (§6.1 п. 35)",
    ),
    ("R03", "рубильник включён", "failed", "R03 рубильник включён: учения (кто включил: admin)"),
    (
        "R04",
        "состояние вне разрешающих",
        "failed",
        "R04 состояние paused заявок не разрешает (§4.7; неизвестное состояние тоже — ADR-070 запрещает мутации до сверки)",
    ),
    (
        "R02",
        "загрузка не завершена",
        "failed",
        "R02 загрузка контура не завершена — заявки шлёт не готовый контур (§2.5, ADR-030)",
    ),
    (
        "R29",
        "отпечатки параметров разошлись",
        "failed",
        "R29 отпечаток параметров hash-a не совпадает с текущим hash-b: параметры менялись мимо интерфейса (REQ-strategy-engine-01)",
    ),
    ("R30", "ряды разрешения отказали", "passed", "лимитов отказало 0: разрешение чисто"),
)


def _rule_variant(code: str, case: str) -> tuple[DecisionContext, gate.LimitView]:
    """Вариант вызова по паре/тегу: каждый обязан быть достижим прямо."""
    if (code, case) == ("R01", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R02", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R03", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R04", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R04", "значения не поданы"):
        return rows.context(strategy_state=None), rows.limit_view()
    if (code, case) == ("R05", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R05", "значения нулевые"):
        return rows.context(market_data_age_ms=0), rows.limit_view()
    if (code, case) == ("R05", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("max_price_age_ms"))
        )
    if (code, case) == ("R06", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R06", "значения нулевые"):
        return rows.context(position_mismatch_count=0), rows.limit_view()
    if (code, case) == ("R07", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R08", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R09", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R10", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R11", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R11", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("session_guard_min"))
        )
    if (code, case) == ("R12", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R12", "значения не поданы"):
        return rows.context(
            last_price=None, price_band_low=None, price_band_high=None
        ), rows.limit_view()
    if (code, case) == ("R12", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(
                row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("price_band_insurance_pct")
            )
        )
    if (code, case) == ("R13", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R13", "значения не поданы"):
        return rows.context(spread_bps=None), rows.limit_view()
    if (code, case) == ("R13", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("max_spread_bps"))
        )
    if (code, case) == ("R14", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R15", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R15", "значения нулевые"):
        return rows.context(requested_shares=0), rows.limit_view()
    if (code, case) == ("R16", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R16", "значения нулевые"):
        return rows.context(buy_max_lots=0, buy_max_market_lots=0), rows.limit_view()
    if (code, case) == ("R17", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R17", "значения не поданы"):
        return rows.context(position_lots=None), rows.limit_view()
    if (code, case) == ("R18", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R19", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R19", "значения не поданы"):
        return rows.context(
            funds_sufficiency_level=None, missing_funds_amount=None
        ), rows.limit_view()
    if (code, case) == ("R19", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("margin_safety_min"))
        )
    if (code, case) == ("R20", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R20", "значения не поданы"):
        return rows.context(
            equity=None, position_market_value=None, total_exposure_value=None
        ), rows.limit_view()
    if (code, case) == ("R20", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(
                row
                for row in rows.LIMIT_ROWS_GREEN
                if row.key not in ("max_position_pct", "max_total_exposure_pct")
            )
        )
    if (code, case) == ("R21", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R21", "значения нулевые"):
        return rows.context(active_orders_for_instrument=0), rows.limit_view()
    if (code, case) == ("R21", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(
                row
                for row in rows.LIMIT_ROWS_GREEN
                if row.key not in ("max_active_orders_per_instrument")
            )
        )
    if (code, case) == ("R22", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R22", "значения не поданы"):
        return rows.context(day_pnl=None, day_start_equity=None), rows.limit_view()
    if (code, case) == ("R22", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(
                row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("daily_loss_limit_pct")
            )
        )
    if (code, case) == ("R23", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R23", "значения не поданы"):
        return rows.context(strategy_drawdown_pct=None), rows.limit_view()
    if (code, case) == ("R23", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(
                row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("grid.max_drawdown_pct")
            )
        )
    if (code, case) == ("R24", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R24", "значения не поданы"):
        return rows.context(expected_slippage_bps=None), rows.limit_view()
    if (code, case) == ("R24", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("max_slippage_bps"))
        )
    if (code, case) == ("R25", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R25", "значения нулевые"):
        return rows.context(strategy_orders_last_minute=0), rows.limit_view()
    if (code, case) == ("R25", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(
                row
                for row in rows.LIMIT_ROWS_GREEN
                if row.key not in ("max_orders_per_min_per_strategy")
            )
        )
    if (code, case) == ("R26", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R26", "ряда лимита нет"):
        return rows.context(), rows.limit_view(
            rows=tuple(row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("dedup_window_s"))
        )
    if (code, case) == ("R27", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R28", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R29", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R29", "значения не поданы"):
        return rows.context(params_hash_declared=None, params_hash_current=None), rows.limit_view()
    if (code, case) == ("R30", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R31", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R31", "значения не поданы"):
        return rows.context(token_expires_at=None), rows.limit_view()
    if (code, case) == ("R32", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R32", "значения не поданы"):
        return rows.context(clock_skew_seconds=None), rows.limit_view()
    if (code, case) == ("R33", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R34", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R34", "значения не поданы"):
        return rows.context(db_disk_free_share_pct=None), rows.limit_view()
    if (code, case) == ("R35", "база"):
        return rows.context(), rows.limit_view()
    if (code, case) == ("R05", "метрика ровно у предела"):
        return rows.context(market_data_age_ms=3000), rows.limit_view()
    if (code, case) == ("R05", "метрика на шаг за пределом"):
        return rows.context(market_data_age_ms=3001), rows.limit_view()
    if (code, case) == ("R13", "метрика ровно у предела"):
        return rows.context(spread_bps=Decimal("30")), rows.limit_view()
    if (code, case) == ("R13", "метрика на шаг за пределом"):
        return rows.context(spread_bps=Decimal("31")), rows.limit_view()
    if (code, case) == ("R21", "метрика ровно у предела"):
        return rows.context(active_orders_for_instrument=10), rows.limit_view()
    if (code, case) == ("R21", "метрика на шаг за пределом"):
        return rows.context(active_orders_for_instrument=11), rows.limit_view()
    if (code, case) == ("R22", "убыток ровно у предела"):
        return rows.context(day_pnl=Decimal("-30000")), rows.limit_view()
    if (code, case) == ("R22", "убыток на шаг за пределом"):
        return rows.context(day_pnl=Decimal("-30001")), rows.limit_view()
    if (code, case) == ("R23", "метрика ровно у предела"):
        return rows.context(strategy_drawdown_pct=Decimal("4")), rows.limit_view()
    if (code, case) == ("R23", "метрика на шаг за пределом"):
        return rows.context(strategy_drawdown_pct=Decimal("5")), rows.limit_view()
    if (code, case) == ("R25", "метрика ровно у предела"):
        return rows.context(strategy_orders_last_minute=12), rows.limit_view()
    if (code, case) == ("R25", "метрика на шаг за пределом"):
        return rows.context(strategy_orders_last_minute=13), rows.limit_view()
    if (code, case) == ("R24", "проскальзывание у строгого предела"):
        return rows.context(
            intent=rows.intent(order_type="market", limit_price=None),
            expected_slippage_bps=Decimal("20"),
        ), rows.limit_view()
    if (code, case) == ("R24", "проскальзывание за строгим пределом"):
        return rows.context(
            intent=rows.intent(order_type="market", limit_price=None),
            expected_slippage_bps=Decimal("31"),
        ), rows.limit_view()
    if (code, case) == ("R24", "ряда проскальзывания нет"):
        return rows.context(
            intent=rows.intent(order_type="market", limit_price=None),
            expected_slippage_bps=Decimal("1"),
        ), rows.limit_view(
            rows=tuple(row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("max_slippage_bps"))
        )
    if (code, case) == ("R34", "места ровно у порога"):
        return rows.context(db_disk_free_share_pct=Decimal("10")), rows.limit_view()
    if (code, case) == ("R34", "места на шаг ниже порога"):
        return rows.context(db_disk_free_share_pct=Decimal("9")), rows.limit_view()
    if (code, case) == ("R32", "расхождение ровно у предела"):
        return rows.context(clock_skew_seconds=Decimal("2")), rows.limit_view()
    if (code, case) == ("R32", "расхождение на шаг за пределом"):
        return rows.context(clock_skew_seconds=Decimal("3")), rows.limit_view()
    if (code, case) == ("R31", "срок токена истекает ровно в момент решения"):
        return rows.context(token_expires_at=rows.MOMENT), rows.limit_view()
    if (code, case) == ("R11", "защитный интервал ровно у границы сессии"):
        return rows.context(now=datetime(2026, 12, 15, 16, 45, tzinfo=UTC)), rows.limit_view()
    if (code, case) == ("R11", "защитный интервал на минуту ближе границы"):
        return rows.context(now=datetime(2026, 12, 15, 16, 46, tzinfo=UTC)), rows.limit_view()
    if (code, case) == ("R11", "момент вне полного окна дня"):
        return rows.context(now=datetime(2026, 12, 15, 3, 0, tzinfo=UTC)), rows.limit_view()
    if (code, case) == ("R11", "момент между сессиями (окно дня есть, сессии нет)"):
        return rows.context(now=datetime(2026, 12, 15, 18, 0, tzinfo=UTC)), rows.limit_view()
    if (code, case) == ("R12", "цену биржи не подали — работает страховка"):
        return rows.context(price_band_low=None, price_band_high=None), rows.limit_view()
    if (code, case) == ("R12", "ни цены заявки, ни последней цены"):
        return rows.context(
            intent=rows.intent(order_type="market", limit_price=None),
            last_price=None,
            price_band_low=None,
            price_band_high=None,
        ), rows.limit_view()
    if (code, case) == ("R12", "цена заявки вне биржевого коридора"):
        return rows.context(
            intent=rows.intent(limit_price=Decimal("1000")),
            price_band_low=Decimal("90"),
            price_band_high=Decimal("110"),
        ), rows.limit_view()
    if (code, case) == ("R09", "лотности в карточке нет"):
        return rows.context(instrument_card=rows.instrument_card(lot=None)), rows.limit_view()
    if (code, case) == ("R09", "метаданные старше потолка"):
        return rows.context(
            instrument_card=rows.instrument_card(confirmed_at=rows.MOMENT - timedelta(hours=30))
        ), rows.limit_view()
    if (code, case) == ("R09", "момента подтверждения нет"):
        return rows.context(
            instrument_card=rows.instrument_card(confirmed_at=None)
        ), rows.limit_view()
    if (code, case) == ("R10", "статус не разрешает лимитную заявку"):
        return rows.context(
            trading_status_row=rows.trading_status_row(limit_available=False)
        ), rows.limit_view()
    if (code, case) == ("R16", "покупка больше доступных лотов"):
        return rows.context(
            intent=rows.intent(quantity_lots=200), buy_max_lots=100
        ), rows.limit_view()
    if (code, case) == ("R17", "продажа ровно на позиции"):
        return rows.context(intent=rows.intent(side="sell", quantity_lots=10)), rows.limit_view()
    if (code, case) == ("R17", "продажа больше позиции"):
        return rows.context(intent=rows.intent(side="sell", quantity_lots=11)), rows.limit_view()
    if (code, case) == ("R15", "ноль штук при годовых лотах"):
        return rows.context(
            intent=rows.intent(quantity_lots=1), requested_shares=0
        ), rows.limit_view()
    if (code, case) == ("R15", "счёт в штуках не объявлен"):
        return rows.context(requested_shares=None), rows.limit_view()
    if (code, case) == ("R19", "средств не хватает"):
        return rows.context(missing_funds_amount=Decimal("1")), rows.limit_view()
    if (code, case) == ("R19", "уровень ровно у порога достаточности"):
        return rows.context(funds_sufficiency_level=Decimal("1.35")), rows.limit_view()
    if (code, case) == ("R19", "уровень на шаг ниже порога"):
        return rows.context(funds_sufficiency_level=Decimal("0.35")), rows.limit_view()
    if (code, case) == ("R20", "позиция ровно у потолка доли"):
        return rows.context(
            position_market_value=Decimal("50000"), total_exposure_value=Decimal("0")
        ), rows.limit_view()
    if (code, case) == ("R20", "суммарный риск на шаг выше потолка доли"):
        return rows.context(
            position_market_value=Decimal("0"), total_exposure_value=Decimal("300001")
        ), rows.limit_view()
    if (code, case) == ("R18", "флаг маржи подтверждён без записи циеремонии"):
        return rows.context(
            intent=rows.intent(allow_margin=True),
            creates_uncovered_position=True,
            margin_flag_confirmed=True,
            margin_confirmation=None,
        ), rows.limit_view()
    if (code, case) == ("R18", "циеремония названа строкой risk_events"):
        return rows.context(
            intent=rows.intent(allow_margin=True),
            creates_uncovered_position=True,
            margin_flag_confirmed=True,
            margin_confirmation=rows.margin_confirmation(),
        ), rows.limit_view()
    if (code, case) == ("R26", "повтор намерения в окне"):
        return rows.context(duplicate_intent_in_window=True), rows.limit_view()
    if (code, case) == ("R33", "база в режиме только чтение"):
        return rows.context(db_read_only=True), rows.limit_view()
    if (code, case) == ("R35", "ручной стоп оператора"):
        return rows.context(manual_hold_engaged=True), rows.limit_view()
    if (code, case) == ("R03", "рубильник включён"):
        return rows.context(
            kill_switch=gate.KillSwitchRow(
                engaged=True, reason="учения", engaged_by="admin", engaged_at=rows.MOMENT
            )
        ), rows.limit_view()
    if (code, case) == ("R04", "состояние вне разрешающих"):
        return rows.context(strategy_state="paused"), rows.limit_view()
    if (code, case) == ("R02", "загрузка не завершена"):
        return rows.context(boot_complete=False), rows.limit_view()
    if (code, case) == ("R29", "отпечатки параметров разошлись"):
        return rows.context(params_hash_current="hash-b"), rows.limit_view()
    if (code, case) == ("R30", "ряды разрешения отказали"):
        return rows.context(), rows.limit_view(
            rows=tuple(row for row in rows.LIMIT_ROWS_GREEN if row.key not in ("max_price_age_ms"))
        )
    raise AssertionError("вариант не описан таблицей")


@pytest.mark.parametrize(("code", "case", "verdict", "reason"), RULE_CASES)
def test_вердикт_и_причина_каждой_ветви_правил_заперты_снимком(
    code: str, case: str, verdict: str, reason: str
) -> None:
    context, view = _rule_variant(code, case)
    if verdict == "crash":
        # названная граница: слой требует значение — вызов с пустотой отказывает типом
        with pytest.raises(TypeError, match=re.escape(reason)):
            gate.RULE_FUNCS[code](context, view)
        return
    outcome = gate.RULE_FUNCS[code](context, view)
    assert outcome.verdict == verdict
    assert outcome.reason == reason


def test_число_правил_порядок_и_полнота_списка_сверяются_с_реестром() -> None:
    assert len(RULE_CASES) >= 100, len(RULE_CASES)
    covered = {code for code, _case, _verdict, _reason in RULE_CASES}
    assert covered == set(gate.CHECK_ORDER), covered ^ set(gate.CHECK_ORDER)
    for code, _case, verdict, reason in RULE_CASES:
        assert code in gate_codes.RISK_RULE_BY_CODE, code
        if verdict != "crash":
            assert reason, (code, _case)


# ── проволочная форма намерения: разбор колонки payload ─────────────────────

PAYLOAD_CASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("база", ()),
    ("нет обязательного поля", ("нет поля side",)),
    ("нет срока (необязательное)", ()),
    ("количество флагом", ("quantity_lots обязано быть целым, а не bool",)),
    ("количество строкой", ("quantity_lots обязано быть целым, а не str",)),
    ("количество целым", ()),
    ("флаг маржи целым", ("allow_margin обязано быть флагом, а не int",)),
    ("проскальзывание дробным", ("max_slippage_bps обязано быть целым, а не float",)),
    ("проскальзывание целым", ()),
    ("проскальзывание нулём", ()),
    ("цена дробным float", ("limit_price обязано быть Decimal или строкой числа, а не float",)),
    ("цена не-числовой строкой", ("limit_price обязано быть Decimal или строкой числа, а не str",)),
    ("цена целым", ()),
    ("цена строкой числа", ()),
    ("причина пробелом", ("reason обязано быть непустой строкой",)),
    ("поле instrument_uid пустое", ("instrument_uid не может быть пустым",)),
    ("поле side пустое", ("side не может быть пустым",)),
    ("поле order_type пустое", ("order_type не может быть пустым",)),
    ("поле price_type пустое", ("price_type не может быть пустым",)),
    ("поле time_in_force пустое", ("time_in_force не может быть пустым",)),
    ("поле reason пустое", ("reason не может быть пустым",)),
    ("поле allow_margin пустое", ("allow_margin не может быть пустым",)),
    ("поле max_slippage_bps пустое", ("max_slippage_bps не может быть пустым",)),
    ("домен side", ("side='вне' вне перечня",)),
    ("домен order_type", ("order_type='вне' вне перечня",)),
    ("домен price_type", ("price_type='вне' вне перечня",)),
    ("домен time_in_force", ("time_in_force='вне' вне перечня",)),
    ("поле вне схемы", ("поле лишнее вне схемы §2.3",)),
    ("срок с поясом", ()),
    ("срок наивный", ("expires_at обязано быть моментом с поясом или ISO-строкой",)),
    ("срок ISO с поясом", ()),
    ("срок ISO без пояса", ("expires_at обязано быть моментом с поясом или ISO-строкой",)),
    ("срок числом", ("expires_at обязано быть моментом с поясом или ISO-строкой",)),
)


def _payload_variant(tag: str) -> dict[str, object]:
    """Вариант вызова по паре/тегу: каждый обязан быть достижим прямо."""
    if tag == "база":
        return rows.intent_payload()
    if tag == "нет обязательного поля":
        return rows.intent_payload(omit="side")
    if tag == "нет срока (необязательное)":
        return {k: v for k, v in rows.intent_payload().items() if k != "expires_at"}
    if tag == "количество флагом":
        return {**rows.intent_payload(), "quantity_lots": True}
    if tag == "количество строкой":
        return {**rows.intent_payload(), "quantity_lots": "x"}
    if tag == "количество целым":
        return {**rows.intent_payload(), "quantity_lots": 2}
    if tag == "флаг маржи целым":
        return {**rows.intent_payload(), "allow_margin": 1}
    if tag == "проскальзывание дробным":
        return {**rows.intent_payload(), "max_slippage_bps": 1.5}
    if tag == "проскальзывание целым":
        return {**rows.intent_payload(), "max_slippage_bps": 20}
    if tag == "проскальзывание нулём":
        return {**rows.intent_payload(), "max_slippage_bps": 0}
    if tag == "цена дробным float":
        return {**rows.intent_payload(), "limit_price": 1.5}
    if tag == "цена не-числовой строкой":
        return {**rows.intent_payload(), "limit_price": "abc"}
    if tag == "цена целым":
        return {**rows.intent_payload(), "limit_price": 300}
    if tag == "цена строкой числа":
        return {**rows.intent_payload(), "limit_price": "300"}
    if tag == "причина пробелом":
        return {**rows.intent_payload(), "reason": " "}
    if tag == "поле instrument_uid пустое":
        return {**rows.intent_payload(), "instrument_uid": None}
    if tag == "поле side пустое":
        return {**rows.intent_payload(), "side": None}
    if tag == "поле order_type пустое":
        return {**rows.intent_payload(), "order_type": None}
    if tag == "поле price_type пустое":
        return {**rows.intent_payload(), "price_type": None}
    if tag == "поле time_in_force пустое":
        return {**rows.intent_payload(), "time_in_force": None}
    if tag == "поле reason пустое":
        return {**rows.intent_payload(), "reason": None}
    if tag == "поле allow_margin пустое":
        return {**rows.intent_payload(), "allow_margin": None}
    if tag == "поле max_slippage_bps пустое":
        return {**rows.intent_payload(), "max_slippage_bps": None}
    if tag == "домен side":
        return {**rows.intent_payload(), "side": "вне"}
    if tag == "домен order_type":
        return {**rows.intent_payload(), "order_type": "вне"}
    if tag == "домен price_type":
        return {**rows.intent_payload(), "price_type": "вне"}
    if tag == "домен time_in_force":
        return {**rows.intent_payload(), "time_in_force": "вне"}
    if tag == "поле вне схемы":
        return {**rows.intent_payload(), "лишнее": 1}
    if tag == "срок с поясом":
        return {**rows.intent_payload(), "expires_at": datetime(2026, 12, 15, 18, 0, tzinfo=UTC)}
    if tag == "срок наивный":
        return {
            **rows.intent_payload(),
            "expires_at": datetime(2026, 12, 15, 18, 0, tzinfo=UTC).replace(tzinfo=None),
        }
    if tag == "срок ISO с поясом":
        return {**rows.intent_payload(), "expires_at": "2026-12-15T18:00:00+00:00"}
    if tag == "срок ISO без пояса":
        return {**rows.intent_payload(), "expires_at": "2026-12-15 18:00"}
    if tag == "срок числом":
        return {**rows.intent_payload(), "expires_at": 1765807200}
    raise AssertionError("вариант не описан таблицей")


@pytest.mark.parametrize(("tag", "expected"), PAYLOAD_CASES)
def test_проволочная_форма_намерения_заперта_таблицей(tag: str, expected: tuple[str, ...]) -> None:
    if expected and expected[0] == "crash":
        with pytest.raises(TypeError, match=re.escape(expected[1])):
            gate.intent_schema_problems(_payload_variant(tag))
        return
    assert gate.intent_schema_problems(_payload_variant(tag)) == expected


def test_эталонное_намерение_разбирается_проволокой_и_доменом_без_замечаний() -> None:
    assert gate.intent_schema_problems(rows.intent_payload()) == ()
    assert gate.intent_domain_problems(rows.intent()) == ()


# ── прямые таблицы проверки распознавателей формы ───────────────────────────────

LOOKS_DECIMAL_TABLE: tuple[tuple[object, bool], ...] = (
    (Decimal("1"), True),
    (1, True),
    (True, False),
    ("1", True),
    ("abc", False),
    (1.5, False),
    (None, False),
    ("1.25", True),
    ("", False),
    ("1_0", True),
    (False, False),
    ("3.50", True),
)

LOOKS_MOMENT_TABLE: tuple[tuple[object, bool], ...] = (
    (datetime(2026, 12, 15, 18, 0, tzinfo=UTC), True),
    (datetime(2026, 12, 15, 18, 0, tzinfo=UTC).replace(tzinfo=None), False),
    ("2026-12-15T18:00:00+00:00", True),
    ("2026-12-15T18:00:00Z", True),
    ("2026-12-15 18:00", False),
    ("abc", False),
    (None, False),
    (True, False),
    (1, False),
    ("2026-12-15T18:00:00+03:00", True),
)


@pytest.mark.parametrize(("value", "expected"), LOOKS_DECIMAL_TABLE)
def test_признак_десятичного_значения_заперт_таблицей(value: object, expected: bool) -> None:
    assert _looks_decimal(value) is expected


@pytest.mark.parametrize(("value", "expected"), LOOKS_MOMENT_TABLE)
def test_признак_момента_заперт_таблицей(value: object, expected: bool) -> None:
    assert _looks_moment(value) is expected


# ── отказные пары конструкторов: род и слово отказа закреплены ──────────────

CTOR_CASES: tuple[tuple[str, str], ...] = (
    ("причина включённого рубильника пустая", "RISK_ROW_TEXT_BLANK"),
    ("вторая строка рубильника", "RISK_ROW_KILL_SWITCH_ID"),
    ("имя метрики вне реестра (с пробелом)", "RISK_METRIC_NAME_UNKNOWN"),
    ("код правила не формы", "RISK_CODE_NOT_IN_REGISTRY"),
    ("правило не из реестра кодов", "RISK_CODE_NOT_IN_REGISTRY"),
    ("метрика правила вне реестра", "RISK_METRIC_NAME_UNKNOWN"),
    ("род метрики вне закрытых", "RISK_ROW_DOMAIN_VALUE"),
    ("флаг не флаг", "RISK_ROW_FLAG_NOT_BOOL"),
    ("момент аргумента без пояса", "RISK_ARG_MOMENT_NOT_AWARE"),
    ("намерение не намерение", "RISK_ARG_INTENT_SHAPE"),
    ("пустое разрешение", "RISK_ARG_VALUES_EMPTY"),
)


def _ctor_call(tag: str) -> object:
    """Вариант вызова по паре/тегу: каждый обязан быть достижим прямо."""
    if tag == "причина включённого рубильника пустая":
        return (
            lambda: gate_model.KillSwitchRow(
                engaged=True, reason=" ", engaged_by="admin", engaged_at=rows.MOMENT
            )
        )()
    if tag == "вторая строка рубильника":
        return (lambda: gate_model.KillSwitchRow(engaged=False, id=2))()
    if tag == "имя метрики вне реестра (с пробелом)":
        return (lambda: gate_model.MetricReading(name="дв а", value=1, unit="шт"))()
    if tag == "код правила не формы":
        return (
            lambda: gate_model.RuleVerdict(
                code="Q1", verdict=gate_model.RULE_VERDICTS[0], reason="x"
            )
        )()
    if tag == "правило не из реестра кодов":
        return (
            lambda: gate.RuleCheck(
                code="R99",
                group="A",
                applicability=gate.APPLICABILITY_VALUES[0],
                limit_keys=(),
                metrics=(),
            )
        )()
    if tag == "метрика правила вне реестра":
        return (
            lambda: gate.RuleCheck(
                code="R01",
                group="A",
                applicability=gate.APPLICABILITY_VALUES[0],
                limit_keys=(),
                metrics=("нет_такой",),
            )
        )()
    if tag == "род метрики вне закрытых":
        return (lambda: gate_model.MetricSpec(name="м", kind="вне", unit="шт"))()
    if tag == "флаг не флаг":
        return (lambda: gate_model.require_flag(1, where="тест"))()
    if tag == "момент аргумента без пояса":
        return (
            lambda: gate_model.require_argument_moment(
                datetime(2026, 12, 15, 18, 0, tzinfo=UTC).replace(tzinfo=None), where="тест"
            )
        )()
    if tag == "намерение не намерение":
        return (lambda: rows.context(intent="не намерение"))()
    if tag == "пустое разрешение":
        return (lambda: rows.context(resolved=None))()
    raise AssertionError("вариант не описан таблицей")


@pytest.mark.parametrize(("tag", "word"), CTOR_CASES)
def test_отказ_конструктора_называется_словом_реестра(tag: str, word: str) -> None:
    with pytest.raises(gate_model.RiskError, match=re.escape(word)):
        _ctor_call(tag)


def test_слова_отказов_конструкторов_стоят_в_закрытых_перечнях() -> None:
    locked = (
        set(gate_model.RISK_ROW_REFUSALS)
        | set(gate_model.RISK_ARG_REFUSALS)
        | {gate_codes.RISK_CODE_NOT_IN_REGISTRY}
    )
    for _tag, word in CTOR_CASES:
        assert word in locked, word


# ── снимок модульного уровня: слова, числа, списки отдачи, реестры ─────────────────
#
# Зелёные ряды матрицы `ADR-102` модульного уровня (слова констант, числа, элементы
# ``__all__``, литералы реестров) закрыты этим разделом: закреплены фактические значения
# головы целиком. Раздел порождён съёмкой головы вне репозитория — способ перегенерировать
# пины из рабочего дерева в репозитории не заводится (та же цена, что у таблиц выше).


def _slova_r_strok(module: object) -> dict[str, str]:
    return {
        key: value
        for key, value in vars(module).items()
        if isinstance(value, str) and not key.startswith("_") and key == key.upper()
    }


SLOVA_MODEL = {
    "RISK_ROW_TEXT_BLANK": "RISK_ROW_TEXT_BLANK",
    "RISK_ROW_TEXT_TOO_LONG": "RISK_ROW_TEXT_TOO_LONG",
    "RISK_ROW_MOMENT_NOT_AWARE": "RISK_ROW_MOMENT_NOT_AWARE",
    "RISK_ROW_MOMENT_NOT_DATETIME": "RISK_ROW_MOMENT_NOT_DATETIME",
    "RISK_ROW_MOMENT_AS_TEXT": "RISK_ROW_MOMENT_AS_TEXT",
    "RISK_ROW_DAY_NOT_DATE": "RISK_ROW_DAY_NOT_DATE",
    "RISK_ROW_FLAG_NOT_BOOL": "RISK_ROW_FLAG_NOT_BOOL",
    "RISK_ROW_COUNT_NOT_NON_NEGATIVE": "RISK_ROW_COUNT_NOT_NON_NEGATIVE",
    "RISK_ROW_AMOUNT_NOT_NON_NEGATIVE": "RISK_ROW_AMOUNT_NOT_NON_NEGATIVE",
    "RISK_ROW_AMOUNT_NOT_POSITIVE": "RISK_ROW_AMOUNT_NOT_POSITIVE",
    "RISK_ROW_DECIMAL_EXPECTED": "RISK_ROW_DECIMAL_EXPECTED",
    "RISK_ROW_METRIC_KIND": "RISK_ROW_METRIC_KIND",
    "RISK_ROW_DOMAIN_VALUE": "RISK_ROW_DOMAIN_VALUE",
    "RISK_ROW_LIMIT_RANGE_REVERSED": "RISK_ROW_LIMIT_RANGE_REVERSED",
    "RISK_ROW_LIMIT_UNIT_MISMATCH": "RISK_ROW_LIMIT_UNIT_MISMATCH",
    "RISK_ROW_LIMIT_SCOPE_UNKNOWN": "RISK_ROW_LIMIT_SCOPE_UNKNOWN",
    "RISK_ROW_LIMIT_DUPLICATE": "RISK_ROW_LIMIT_DUPLICATE",
    "RISK_ROW_EVENT_SEVERITY_UNKNOWN": "RISK_ROW_EVENT_SEVERITY_UNKNOWN",
    "RISK_ROW_EVENT_CODE_UNKNOWN": "RISK_ROW_EVENT_CODE_UNKNOWN",
    "RISK_ROW_EVENT_CODE_SHAPE": "RISK_ROW_EVENT_CODE_SHAPE",
    "RISK_ROW_KILL_SWITCH_ID": "RISK_ROW_KILL_SWITCH_ID",
    "RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN": "RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN",
    "RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE": "RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE",
    "RISK_ROW_EVENT_SCOPE_UNKNOWN": "RISK_ROW_EVENT_SCOPE_UNKNOWN",
    "RISK_ROW_LIMIT_KEY_UNKNOWN": "RISK_ROW_LIMIT_KEY_UNKNOWN",
    "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL": "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL",
    "RISK_ROW_LIMIT_UNIT_UNKNOWN": "RISK_ROW_LIMIT_UNIT_UNKNOWN",
    "RISK_METRIC_NAME_UNKNOWN": "RISK_METRIC_NAME_UNKNOWN",
    "RISK_METRIC_NAME_DUPLICATE": "RISK_METRIC_NAME_DUPLICATE",
    "RISK_FACT_NOT_SUPPLIED": "RISK_FACT_NOT_SUPPLIED",
    "RISK_CODE_NOT_IN_REGISTRY": "RISK_CODE_NOT_IN_REGISTRY",
    "RISK_RULE_NUMBER_OUT_OF_RANGE": "RISK_RULE_NUMBER_OUT_OF_RANGE",
    "RISK_CODE_NOT_APPENDED": "RISK_CODE_NOT_APPENDED",
    "RISK_RULE_GROUP_UNKNOWN": "RISK_RULE_GROUP_UNKNOWN",
    "RISK_RELAX_PAIR_UNKNOWN": "RISK_RELAX_PAIR_UNKNOWN",
    "RISK_RELAX_NOT_HEURISTIC": "RISK_RELAX_NOT_HEURISTIC",
    "RISK_RELAX_NOT_LESS_STRICT": "RISK_RELAX_NOT_LESS_STRICT",
    "RISK_RELAX_NOT_DISABLING": "RISK_RELAX_NOT_DISABLING",
    "RISK_RELAX_RECORD_MISSING": "RISK_RELAX_RECORD_MISSING",
    "RISK_RELAX_VALUE_NOT_DECIMAL": "RISK_RELAX_VALUE_NOT_DECIMAL",
    "RISK_RELAX_BASE_MISSING": "RISK_RELAX_BASE_MISSING",
    "RISK_RELAX_TOTP_MISSING": "RISK_RELAX_TOTP_MISSING",
    "RISK_ARG_TEXT_BLANK": "RISK_ARG_TEXT_BLANK",
    "RISK_ARG_MOMENT_NOT_AWARE": "RISK_ARG_MOMENT_NOT_AWARE",
    "RISK_ARG_MOMENT_AS_TEXT": "RISK_ARG_MOMENT_AS_TEXT",
    "RISK_ARG_MOMENT_NOT_DATETIME": "RISK_ARG_MOMENT_NOT_DATETIME",
    "RISK_ARG_VALUES_EMPTY": "RISK_ARG_VALUES_EMPTY",
    "RISK_ARG_DUPLICATE": "RISK_ARG_DUPLICATE",
    "RISK_ARG_ORDER_TYPE_UNKNOWN": "RISK_ARG_ORDER_TYPE_UNKNOWN",
    "RISK_ARG_SIDE_UNKNOWN": "RISK_ARG_SIDE_UNKNOWN",
    "RISK_ARG_INTENT_SHAPE": "RISK_ARG_INTENT_SHAPE",
    "RISK_ARG_RULE_SET_UNKNOWN": "RISK_ARG_RULE_SET_UNKNOWN",
    "DECISION_APPROVED": "approved",
    "DECISION_DENIED": "denied",
    "RULE_CODE_PREFIX": "R",
    "RULE_PASSED": "passed",
    "RULE_FAILED": "failed",
    "RULE_NOT_APPLICABLE": "not_applicable",
    "RULE_UNMEASURED": "unmeasured",
    "METRIC_UNMEASURED": "RISK_METRIC_UNMEASURED",
    "METRIC_NOT_REACHED": "RISK_METRIC_NOT_REACHED",
    "METRIC_KIND_FLAG": "flag",
    "METRIC_KIND_COUNT": "count",
    "METRIC_KIND_AMOUNT": "amount",
    "METRIC_KIND_LEVEL": "level",
    "METRIC_KIND_TEXT": "text",
    "METRIC_KIND_MOMENT": "moment",
    "METRIC_KIND_LIST": "list",
    "METRIC_KIND_SIGNED": "signed",
    "UNIT_NONE": "none",
    "UNIT_PERCENT": "percent",
    "UNIT_BASIS_POINTS": "bps",
    "UNIT_MILLISECONDS": "ms",
    "UNIT_SECONDS": "s",
    "UNIT_MINUTES": "min",
    "UNIT_HOURS": "h",
    "UNIT_LOTS": "lots",
    "UNIT_SHARES": "shares",
    "UNIT_ORDERS": "orders",
    "UNIT_MISMATCHES": "mismatches",
    "UNIT_CURRENCY": "currency",
    "UNIT_FACTOR": "factor",
    "UNIT_LEVELS": "levels",
    "UNIT_FIELDS": "fields",
    "UNIT_HANDLE": "handle",
    "UNIT_STATE": "state",
    "UNIT_LEVEL": "level",
    "KILL_SWITCH_LEVEL_GLOBAL": "глобальный",
    "KILL_SWITCH_LEVEL_USER": "пользовательский",
    "KILL_SWITCH_LEVEL_AUTO": "автоматический",
    "MARGIN_ENABLED_EVENT": "margin_enabled",
}

OTDACHA_MODEL = [
    "DECISION_APPROVED",
    "DECISION_DENIED",
    "DECISION_VALUES",
    "EVENT_CODE_SHAPE_RE",
    "EVENT_SEVERITIES",
    "KILL_SWITCH_LEVELS",
    "KILL_SWITCH_LEVEL_AUTO",
    "KILL_SWITCH_LEVEL_GLOBAL",
    "KILL_SWITCH_LEVEL_USER",
    "LIMIT_SCOPES",
    "MARGIN_ENABLED_EVENT",
    "MESSAGE_MAX_CHARS",
    "METRIC_KINDS",
    "METRIC_KIND_AMOUNT",
    "METRIC_KIND_COUNT",
    "METRIC_KIND_FLAG",
    "METRIC_KIND_LEVEL",
    "METRIC_KIND_LIST",
    "METRIC_KIND_MOMENT",
    "METRIC_KIND_SIGNED",
    "METRIC_KIND_TEXT",
    "METRIC_NOT_REACHED",
    "METRIC_UNITS",
    "METRIC_UNMEASURED",
    "ORDER_TYPES",
    "ORDER_TYPES_MARKET_LIKE",
    "PERCENT_BASE",
    "RISK_ALL_REFUSALS",
    "RISK_ARG_DUPLICATE",
    "RISK_ARG_INTENT_SHAPE",
    "RISK_ARG_MOMENT_AS_TEXT",
    "RISK_ARG_MOMENT_NOT_AWARE",
    "RISK_ARG_MOMENT_NOT_DATETIME",
    "RISK_ARG_ORDER_TYPE_UNKNOWN",
    "RISK_ARG_REFUSALS",
    "RISK_ARG_RULE_SET_UNKNOWN",
    "RISK_ARG_SIDE_UNKNOWN",
    "RISK_ARG_TEXT_BLANK",
    "RISK_ARG_VALUES_EMPTY",
    "RISK_CODE_NOT_APPENDED",
    "RISK_CODE_NOT_IN_REGISTRY",
    "RISK_EVENT_NAMED_CODES",
    "RISK_FACT_NOT_SUPPLIED",
    "RISK_METRICS",
    "RISK_METRIC_NAME_DUPLICATE",
    "RISK_METRIC_NAME_UNKNOWN",
    "RISK_RECORD_ASSIGNED_FIELDS",
    "RISK_RELAX_BASE_MISSING",
    "RISK_RELAX_NOT_DISABLING",
    "RISK_RELAX_NOT_HEURISTIC",
    "RISK_RELAX_NOT_LESS_STRICT",
    "RISK_RELAX_PAIR_UNKNOWN",
    "RISK_RELAX_RECORD_MISSING",
    "RISK_RELAX_TOTP_MISSING",
    "RISK_RELAX_VALUE_NOT_DECIMAL",
    "RISK_ROW_AMOUNT_NOT_NON_NEGATIVE",
    "RISK_ROW_AMOUNT_NOT_POSITIVE",
    "RISK_ROW_COUNT_NOT_NON_NEGATIVE",
    "RISK_ROW_DAY_NOT_DATE",
    "RISK_ROW_DECIMAL_EXPECTED",
    "RISK_ROW_DOMAIN_VALUE",
    "RISK_ROW_EVENT_CODE_SHAPE",
    "RISK_ROW_EVENT_CODE_UNKNOWN",
    "RISK_ROW_EVENT_SCOPE_UNKNOWN",
    "RISK_ROW_EVENT_SEVERITY_UNKNOWN",
    "RISK_ROW_FLAG_NOT_BOOL",
    "RISK_ROW_KILL_SWITCH_ID",
    "RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN",
    "RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE",
    "RISK_ROW_LIMIT_DUPLICATE",
    "RISK_ROW_LIMIT_KEY_UNKNOWN",
    "RISK_ROW_LIMIT_RANGE_REVERSED",
    "RISK_ROW_LIMIT_SCOPE_UNKNOWN",
    "RISK_ROW_LIMIT_UNIT_MISMATCH",
    "RISK_ROW_LIMIT_UNIT_UNKNOWN",
    "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL",
    "RISK_ROW_METRIC_KIND",
    "RISK_ROW_MOMENT_AS_TEXT",
    "RISK_ROW_MOMENT_NOT_AWARE",
    "RISK_ROW_MOMENT_NOT_DATETIME",
    "RISK_ROW_REFUSALS",
    "RISK_ROW_TEXT_BLANK",
    "RISK_ROW_TEXT_TOO_LONG",
    "RISK_RULE_GROUP_UNKNOWN",
    "RISK_RULE_NUMBER_OUT_OF_RANGE",
    "RISK_TZ_SNAPSHOT_METRICS",
    "RULE_CODE_DIGITS",
    "RULE_CODE_FIRST",
    "RULE_CODE_LAST",
    "RULE_CODE_PREFIX",
    "RULE_FAILED",
    "RULE_NOT_APPLICABLE",
    "RULE_PASSED",
    "RULE_UNMEASURED",
    "RULE_VERDICTS",
    "SECONDS_PER_DAY",
    "SECONDS_PER_HOUR",
    "SECONDS_PER_MINUTE",
    "SIDES",
    "SNAPSHOT_CORE_METRICS",
    "STRATEGY_STATES",
    "STRATEGY_STATES_ORDER_ALLOWED",
    "TEXT_MAX_CHARS",
    "UNIT_BASIS_POINTS",
    "UNIT_CURRENCY",
    "UNIT_FACTOR",
    "UNIT_FIELDS",
    "UNIT_HANDLE",
    "UNIT_HOURS",
    "UNIT_LEVEL",
    "UNIT_LEVELS",
    "UNIT_LOTS",
    "UNIT_MILLISECONDS",
    "UNIT_MINUTES",
    "UNIT_MISMATCHES",
    "UNIT_NONE",
    "UNIT_ORDERS",
    "UNIT_PERCENT",
    "UNIT_SECONDS",
    "UNIT_SHARES",
    "UNIT_STATE",
    "AppliedRelaxation",
    "Approved",
    "Decision",
    "Denied",
    "KillSwitchRow",
    "MetricReading",
    "MetricSpec",
    "RiskDataError",
    "RiskError",
    "RiskEventRow",
    "RiskFacts",
    "RiskSetupError",
    "RiskSnapshot",
    "RuleVerdict",
    "check_metric_value",
    "count_metrics_measured",
    "count_metrics_not_reached",
    "count_metrics_unmeasured",
    "count_rules_evaluated",
    "count_rules_failed",
    "count_rules_not_applicable",
    "count_rules_passed",
    "count_rules_unmeasured",
    "require_amount",
    "require_argument_moment",
    "require_argument_text",
    "require_flag",
    "require_known_value",
    "require_positive_amount",
    "require_row_day",
    "require_row_moment",
    "require_row_text",
    "require_rule_code",
    "rule_code_grammar",
]

SLOVA_CODES = {
    "RISK_CODE_NOT_APPENDED": "RISK_CODE_NOT_APPENDED",
    "RISK_CODE_NOT_IN_REGISTRY": "RISK_CODE_NOT_IN_REGISTRY",
    "RISK_RULE_GROUP_UNKNOWN": "RISK_RULE_GROUP_UNKNOWN",
    "RISK_RULE_NUMBER_OUT_OF_RANGE": "RISK_RULE_NUMBER_OUT_OF_RANGE",
    "CODE_PREFIX": "R",
    "CORE_RULES_BASIS": "остальные правила — ядро, понижению не подлежат (docs/tz/06 "
    "§6.2, REQ-risk-gate-02)",
}

OTDACHA_CODES = [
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

SLOVA_LIMITS = {
    "RISK_ROW_LIMIT_DUPLICATE": "RISK_ROW_LIMIT_DUPLICATE",
    "RISK_ROW_LIMIT_KEY_UNKNOWN": "RISK_ROW_LIMIT_KEY_UNKNOWN",
    "RISK_ROW_LIMIT_RANGE_REVERSED": "RISK_ROW_LIMIT_RANGE_REVERSED",
    "RISK_ROW_LIMIT_SCOPE_UNKNOWN": "RISK_ROW_LIMIT_SCOPE_UNKNOWN",
    "RISK_ROW_LIMIT_UNIT_MISMATCH": "RISK_ROW_LIMIT_UNIT_MISMATCH",
    "RISK_ROW_LIMIT_UNIT_UNKNOWN": "RISK_ROW_LIMIT_UNIT_UNKNOWN",
    "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL": "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL",
    "RISK_ROW_TEXT_BLANK": "RISK_ROW_TEXT_BLANK",
    "UNIT_BASIS_POINTS": "bps",
    "UNIT_FACTOR": "factor",
    "UNIT_LEVELS": "levels",
    "UNIT_MILLISECONDS": "ms",
    "UNIT_MINUTES": "min",
    "UNIT_ORDERS": "orders",
    "UNIT_PERCENT": "percent",
    "UNIT_SECONDS": "s",
    "BASIS_TZ_6_5": "tz-6.5",
    "BASIS_TZ_6_1_ONLY": "tz-6.1-only",
    "PRICE_BAND_INSURANCE_KEY": "price_band_insurance_pct",
    "RISK_LIMIT_RULE_CODE": "R30",
    "LIMIT_BASIS_UNKNOWN": "RISK_LIMIT_BASIS_UNKNOWN",
    "LIMIT_VERDICT_UNKNOWN": "RISK_LIMIT_VERDICT_UNKNOWN",
    "LIMIT_ROW_IN_RANGE": "RISK_LIMIT_ROW_IN_RANGE",
    "LIMIT_ROW_OUT_OF_RANGE": "RISK_LIMIT_ROW_OUT_OF_RANGE",
    "LIMIT_ROW_VALUE_UNDECLARED": "RISK_LIMIT_ROW_VALUE_UNDECLARED",
    "LIMIT_ROW_ABOVE_CEILING": "RISK_LIMIT_ROW_ABOVE_CEILING",
    "RAISE_ABOVE_CEILING_BASIS": "повышение выше верхней границы диапазона недоступно "
    "оператору: только изменение системной константы через "
    "PR + ADR + тест (docs/tz/06 §6.5)",
}

OTDACHA_LIMITS = [
    "BASIS_TZ_6_1_ONLY",
    "BASIS_TZ_6_5",
    "BASIS_VALUES",
    "CLOCK_SKEW_MAX_SECONDS",
    "DISK_FREE_SHARE_MIN_PERCENT",
    "EXPERT_CEREMONY_REQUIREMENTS",
    "LIMIT_BASIS_UNKNOWN",
    "LIMIT_ROW_ABOVE_CEILING",
    "LIMIT_ROW_IN_RANGE",
    "LIMIT_ROW_OUT_OF_RANGE",
    "LIMIT_ROW_VALUE_UNDECLARED",
    "LIMIT_ROW_VERDICTS",
    "LIMIT_SCOPES",
    "LIMIT_SETUP_REFUSALS",
    "LIMIT_VERDICT_UNKNOWN",
    "PRICE_BAND_INSURANCE_KEY",
    "RAISE_ABOVE_CEILING_BASIS",
    "READ_LIMIT_KEYS",
    "RISK_LIMIT_KEYS",
    "RISK_LIMIT_RULE_CODE",
    "RISK_LIMIT_SPECS",
    "RISK_ROW_LIMIT_DUPLICATE",
    "RISK_ROW_LIMIT_KEY_UNKNOWN",
    "RISK_ROW_LIMIT_RANGE_REVERSED",
    "RISK_ROW_LIMIT_SCOPE_UNKNOWN",
    "RISK_ROW_LIMIT_UNIT_MISMATCH",
    "RISK_ROW_LIMIT_UNIT_UNKNOWN",
    "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL",
    "RISK_ROW_TEXT_BLANK",
    "RULE_TZ_NUMBERS",
    "SCOPE_RANK",
    "TZ_6_1_ONLY_COUNT",
    "TZ_6_1_WITHOUT_DEFAULT_COUNT",
    "TZ_6_5_ROW_COUNT",
    "UNIT_BASIS_POINTS",
    "UNIT_FACTOR",
    "UNIT_LEVELS",
    "UNIT_MILLISECONDS",
    "UNIT_MINUTES",
    "UNIT_ORDERS",
    "UNIT_PERCENT",
    "UNIT_SECONDS",
    "UNREAD_LIMIT_KEYS",
    "EffectiveLimits",
    "LimitNote",
    "LimitRow",
    "LimitSpec",
    "RiskDataError",
    "RiskSetupError",
    "notes_refusal_detail",
    "require_row_moment",
    "require_row_text",
    "resolve_limits",
]

SLOVA_CHECKS = {
    "MARGIN_ENABLED_EVENT": "margin_enabled",
    "METRIC_NOT_REACHED": "RISK_METRIC_NOT_REACHED",
    "METRIC_UNMEASURED": "RISK_METRIC_UNMEASURED",
    "RISK_ARG_INTENT_SHAPE": "RISK_ARG_INTENT_SHAPE",
    "RISK_ARG_TEXT_BLANK": "RISK_ARG_TEXT_BLANK",
    "RISK_ARG_VALUES_EMPTY": "RISK_ARG_VALUES_EMPTY",
    "RISK_CODE_NOT_IN_REGISTRY": "RISK_CODE_NOT_IN_REGISTRY",
    "RISK_METRIC_NAME_UNKNOWN": "RISK_METRIC_NAME_UNKNOWN",
    "RISK_RELAX_BASE_MISSING": "RISK_RELAX_BASE_MISSING",
    "RISK_RELAX_NOT_DISABLING": "RISK_RELAX_NOT_DISABLING",
    "RISK_RELAX_NOT_HEURISTIC": "RISK_RELAX_NOT_HEURISTIC",
    "RISK_RELAX_NOT_LESS_STRICT": "RISK_RELAX_NOT_LESS_STRICT",
    "RISK_RELAX_PAIR_UNKNOWN": "RISK_RELAX_PAIR_UNKNOWN",
    "RISK_RELAX_RECORD_MISSING": "RISK_RELAX_RECORD_MISSING",
    "RISK_RELAX_TOTP_MISSING": "RISK_RELAX_TOTP_MISSING",
    "RISK_RELAX_VALUE_NOT_DECIMAL": "RISK_RELAX_VALUE_NOT_DECIMAL",
    "RISK_ROW_DOMAIN_VALUE": "RISK_ROW_DOMAIN_VALUE",
    "RISK_ROW_EVENT_CODE_UNKNOWN": "RISK_ROW_EVENT_CODE_UNKNOWN",
    "RISK_ROW_LIMIT_KEY_UNKNOWN": "RISK_ROW_LIMIT_KEY_UNKNOWN",
    "RULE_FAILED": "failed",
    "RULE_NOT_APPLICABLE": "not_applicable",
    "RULE_PASSED": "passed",
    "RULE_UNMEASURED": "unmeasured",
    "APPLICABILITY_ALWAYS": "всегда",
    "APPLICABILITY_ORDER_KIND_MARKET": "только заявка без цены",
    "APPLICABILITY_ORDER_KIND_WITH_PRICE": "только заявка с ценой",
    "APPLICABILITY_SIDE_BUY": "только покупка",
    "APPLICABILITY_SIDE_SELL_UNCOVERED": "только продажа без маржи",
    "APPLICABILITY_MARGIN_ONLY": "только маржинальная сделка",
    "MARGIN_CONFIRMATION_EVENT_CODE": "margin_enabled",
    "MARGIN_CONFIRMATION_BASIS": "docs/tz/06 §6.6: подтверждения флага без записи "
    "risk_events слой не принимает",
    "PAYLOAD_KIND_DECIMAL": "decimal",
    "PAYLOAD_KIND_COUNT": "count",
    "PAYLOAD_KIND_FLAG": "flag",
    "PAYLOAD_KIND_HANDLE": "handle",
    "PAYLOAD_KIND_MOMENT": "moment",
}

OTDACHA_CHECKS = [
    "APPLICABILITY_ALWAYS",
    "APPLICABILITY_MARGIN_ONLY",
    "APPLICABILITY_ORDER_KIND_MARKET",
    "APPLICABILITY_ORDER_KIND_WITH_PRICE",
    "APPLICABILITY_SIDE_BUY",
    "APPLICABILITY_SIDE_SELL_UNCOVERED",
    "APPLICABILITY_VALUES",
    "CHECK_ORDER",
    "CHECK_SPECS",
    "CONTOUR_TOKENS",
    "GUARD_FIELD_PAIR_SIZE",
    "MARGIN_CONFIRMATION_BASIS",
    "MARGIN_CONFIRMATION_EVENT_CODE",
    "MARGIN_ENABLED_EVENT",
    "METRIC_NOT_REACHED",
    "METRIC_UNMEASURED",
    "ORDER_TYPES",
    "ORDER_TYPES_MARKET_LIKE",
    "PAYLOAD_KINDS",
    "PAYLOAD_KIND_COUNT",
    "PAYLOAD_KIND_DECIMAL",
    "PAYLOAD_KIND_FLAG",
    "PAYLOAD_KIND_HANDLE",
    "PAYLOAD_KIND_MOMENT",
    "PERCENT_BASE",
    "RELAXABLE_RULE_CODES",
    "RELAXATION_PAIRS",
    "RISK_ARG_INTENT_SHAPE",
    "RISK_ARG_TEXT_BLANK",
    "RISK_ARG_VALUES_EMPTY",
    "RISK_CODE_NOT_IN_REGISTRY",
    "RISK_INTENT_PAYLOAD_DOMAINS",
    "RISK_INTENT_PAYLOAD_FIELDS",
    "RISK_INTENT_PAYLOAD_OPTIONAL",
    "RISK_METRIC_NAME_UNKNOWN",
    "RISK_ORDER_TYPE_TO_CATALOG",
    "RISK_RELAX_BASE_MISSING",
    "RISK_RELAX_NOT_DISABLING",
    "RISK_RELAX_NOT_HEURISTIC",
    "RISK_RELAX_NOT_LESS_STRICT",
    "RISK_RELAX_PAIR_UNKNOWN",
    "RISK_RELAX_RECORD_MISSING",
    "RISK_RELAX_TOTP_MISSING",
    "RISK_RELAX_VALUE_NOT_DECIMAL",
    "RISK_ROW_DOMAIN_VALUE",
    "RISK_ROW_EVENT_CODE_UNKNOWN",
    "RISK_ROW_LIMIT_KEY_UNKNOWN",
    "RISK_SCHEDULE_DAY_PAIR",
    "RISK_SESSION_WINDOW_PAIRS",
    "RULE_FAILED",
    "RULE_FUNCS",
    "RULE_NOT_APPLICABLE",
    "RULE_PASSED",
    "RULE_UNMEASURED",
    "SECONDS_PER_DAY",
    "SECONDS_PER_HOUR",
    "SECONDS_PER_MINUTE",
    "SIDES",
    "STRATEGY_STATES_ORDER_ALLOWED",
    "UNSKIPPABLE_RULE_CODES",
    "AppliedRelaxation",
    "Approved",
    "Decision",
    "DecisionContext",
    "Denied",
    "KillSwitchRow",
    "LimitView",
    "MetricReading",
    "RelaxationRecord",
    "RiskEventRow",
    "RiskSetupError",
    "RiskSnapshot",
    "RuleCheck",
    "RuleFunction",
    "RuleOutcome",
    "RuleVerdict",
    "build_limit_view",
    "codes",
    "decide",
    "intent_domain_problems",
    "intent_schema_problems",
    "limits",
    "require_argument_moment",
    "rule_R01",
    "rule_R02",
    "rule_R03",
    "rule_R04",
    "rule_R05",
    "rule_R06",
    "rule_R07",
    "rule_R08",
    "rule_R09",
    "rule_R10",
    "rule_R11",
    "rule_R12",
    "rule_R13",
    "rule_R14",
    "rule_R15",
    "rule_R16",
    "rule_R17",
    "rule_R18",
    "rule_R19",
    "rule_R20",
    "rule_R21",
    "rule_R22",
    "rule_R23",
    "rule_R24",
    "rule_R25",
    "rule_R26",
    "rule_R27",
    "rule_R28",
    "rule_R29",
    "rule_R30",
    "rule_R31",
    "rule_R32",
    "rule_R33",
    "rule_R34",
    "rule_R35",
]

CHISLA_SNIMOK = {
    "model": {
        "TEXT_MAX_CHARS": 512,
        "MESSAGE_MAX_CHARS": 240,
        "SECONDS_PER_MINUTE": 60,
        "SECONDS_PER_HOUR": 3600,
        "SECONDS_PER_DAY": 86400,
        "RULE_CODE_FIRST": 1,
        "RULE_CODE_LAST": 35,
        "RULE_CODE_DIGITS": 2,
    },
    "codes": {"RULE_COUNT": 35, "FIRST_FREE_RULE_NUMBER": 36, "CODE_NUMBER_WIDTH": 2},
    "limits": {"TZ_6_5_ROW_COUNT": 15, "TZ_6_1_ONLY_COUNT": 4, "TZ_6_1_WITHOUT_DEFAULT_COUNT": 3},
    "checks": {"GUARD_FIELD_PAIR_SIZE": 2},
}

PRAVILA_TABLE = [
    (1, "R01", "A", "CONTOUR_REQUIRED", "контур стратегии явно задан и совпадает с контуром счёта"),
    (2, "R02", "A", "BOOT_INCOMPLETE", "последовательность загрузки контура не завершена"),
    (3, "R03", "A", "KILL_SWITCH_ENGAGED", "глобальный или пользовательский рубильник включён"),
    (4, "R04", "A", "STRATEGY_NOT_RUNNING", "состояние стратегии не разрешает заявки"),
    (5, "R05", "A", "STALE_DATA", "рыночные данные старше предела или есть разрыв потока"),
    (6, "R06", "A", "RECONCILE_DIRTY", "последняя сверка позиций не пройдена"),
    (7, "R07", "A", "QUARANTINED_INSTRUMENT", "инструмент в изоляции из-за неизвестной заявки"),
    (8, "R08", "B", "INSTRUMENT_NOT_ALLOWED", "инструмента нет в белом списке стратегии"),
    (9, "R09", "B", "INSTRUMENT_METADATA_MISSING", "карточка инструмента неполна или устарела"),
    (10, "R10", "B", "TRADING_STATUS_FORBIDDEN", "статус торгов не разрешает данный род заявки"),
    (11, "R11", "B", "OUTSIDE_SESSION", "вне торговой сессии, в клиринг или в защитный интервал"),
    (12, "R12", "B", "PRICE_BAND", "цена вне допустимого коридора"),
    (13, "R13", "B", "SPREAD_TOO_WIDE", "спред хуже предела ликвидности"),
    (14, "R14", "B", "TICK_SIZE_MISMATCH", "цена не кратна шагу цены"),
    (15, "R15", "C", "QUANTITY_NOT_LOT", "количество не кратно лоту или неположительное"),
    (16, "R16", "C", "INSUFFICIENT_FUNDS", "покупка больше доступных средств"),
    (17, "R17", "C", "INSUFFICIENT_POSITION", "продажа больше позиции без маржинальной торговли"),
    (18, "R18", "C", "MARGIN_NOT_ALLOWED", "сделка создаёт непокрытую позицию без согласия"),
    (19, "R19", "C", "MARGIN_UNSAFE", "маржинальная сделка приближает счёт к опасным порогам"),
    (20, "R20", "C", "POSITION_LIMIT", "превышен лимит позиции или суммарного риска"),
    (21, "R21", "C", "MAX_ORDERS_PER_INSTRUMENT", "слишком много активных заявок по инструменту"),
    (22, "R22", "D", "DAILY_LOSS_LIMIT", "дневной убыток достиг лимита"),
    (23, "R23", "D", "MAX_DRAWDOWN_STRATEGY", "просадка стратегии достигла предела"),
    (24, "R24", "D", "SLIPPAGE_GUARD", "ожидаемое проскальзывание больше предела"),
    (25, "R25", "D", "ORDER_RATE_LIMIT", "превышен темп заявок или бюджет API"),
    (26, "R26", "D", "DUPLICATE_INTENT", "повторяющееся намерение в окне дедупликации"),
    (27, "R27", "D", "UNKNOWN_INFLIGHT", "по инструменту есть заявка в состоянии неизвестности"),
    (28, "R28", "E", "INTENT_SCHEMA_INVALID", "намерение не прошло схему и типы"),
    (29, "R29", "E", "PARAMS_HASH_MISMATCH", "параметры стратегии изменились в обход интерфейса"),
    (30, "R30", "E", "RISK_CONFIG_OUT_OF_RANGE", "значения лимитов вне разрешённого диапазона"),
    (31, "R31", "E", "TOKEN_INVALID_OR_EXPIRED", "токен брокера недействителен или истёк"),
    (32, "R32", "E", "CLOCK_SKEW", "расхождение часов превышает предел"),
    (33, "R33", "E", "DB_UNHEALTHY", "база недоступна или в режиме только для чтения"),
    (34, "R34", "E", "DISK_FULL", "свободное место на диске базы ниже предела"),
    (35, "R35", "E", "MANUAL_HOLD", "оператор поставил ручной стоп торговли по счёту"),
]

OBHOD_ORDER = [
    "R01",
    "R02",
    "R03",
    "R04",
    "R05",
    "R06",
    "R07",
    "R08",
    "R09",
    "R10",
    "R11",
    "R12",
    "R13",
    "R14",
    "R15",
    "R16",
    "R17",
    "R18",
    "R19",
    "R20",
    "R21",
    "R22",
    "R23",
    "R24",
    "R25",
    "R26",
    "R27",
    "R28",
    "R29",
    "R30",
    "R31",
    "R32",
    "R33",
    "R34",
    "R35",
]

GRAMMATIKA_KODOV = [
    "R01",
    "R02",
    "R03",
    "R04",
    "R05",
    "R06",
    "R07",
    "R08",
    "R09",
    "R10",
    "R11",
    "R12",
    "R13",
    "R14",
    "R15",
    "R16",
    "R17",
    "R18",
    "R19",
    "R20",
    "R21",
    "R22",
    "R23",
    "R24",
    "R25",
    "R26",
    "R27",
    "R28",
    "R29",
    "R30",
    "R31",
    "R32",
    "R33",
    "R34",
    "R35",
]

GRUPPY_LETTERS = ["A", "B", "C", "D", "E"]

GRUPPY_TITLES = {
    "A": "Контекст и режим",
    "B": "Инструмент и биржа",
    "C": "Объём и покрытие",
    "D": "Убыток и темп",
    "E": "Целостность и безопасность",
}

GRUPPY_BOUNDS = {
    "A": ["R01", "R07"],
    "B": ["R08", "R14"],
    "C": ["R15", "R21"],
    "D": ["R22", "R27"],
    "E": ["R28", "R35"],
}

GRUPPY_CODES = {
    "A": ["R01", "R02", "R03", "R04", "R05", "R06", "R07"],
    "B": ["R08", "R09", "R10", "R11", "R12", "R13", "R14"],
    "C": ["R15", "R16", "R17", "R18", "R19", "R20", "R21"],
    "D": ["R22", "R23", "R24", "R25", "R26", "R27"],
    "E": ["R28", "R29", "R30", "R31", "R32", "R33", "R34", "R35"],
}

VSEGDA_PROVERYAETSYA = ["R01", "R02", "R03", "R04", "R30", "R32", "R33", "R34", "R35"]

EVRISTIKI = ["R12", "R13", "R24"]

PONYZHENIE_PARI = {
    "R12": ["price_band_insurance_pct"],
    "R13": ["max_spread_bps"],
    "R24": ["max_slippage_bps"],
}

PRIMENENIE_ZNACH = [
    "всегда",
    "только заявка без цены",
    "только заявка с ценой",
    "только покупка",
    "только продажа без маржи",
    "только маржинальная сделка",
]

KONTURY_TOKENS = ["sandbox", "paper", "production"]

ROD_ZAYAVOK_KATALOG = {"limit": "LIMIT", "market": "MARKET", "bestprice": "BESTPRICE"}

KARTOCHKI_PRAVIL = {
    "R01": ("всегда", ["contour_strategy", "contour_credential"], [], []),
    "R02": ("всегда", ["boot_complete"], [], []),
    "R03": ("всегда", ["kill_switch_engaged", "kill_switch_reason"], [], []),
    "R04": ("всегда", ["strategy_state"], [], []),
    "R05": (
        "всегда",
        ["market_data_age_ms", "market_stream_gap_detected"],
        ["max_price_age_ms"],
        [],
    ),
    "R06": ("всегда", ["reconcile_passed", "position_mismatch_count"], [], []),
    "R07": ("всегда", ["instrument_quarantined"], [], []),
    "R08": ("всегда", ["catalog_admission_verdict"], [], []),
    "R09": ("всегда", ["metadata_missing_fields", "metadata_age_hours", "instrument_lot"], [], []),
    "R10": ("всегда", ["trading_status_token", "availability_verdict"], [], []),
    "R11": ("всегда", ["session_verdict"], ["session_guard_min"], []),
    "R12": (
        "всегда",
        ["last_price", "price_band_low", "price_band_high"],
        ["price_band_insurance_pct"],
        ["price_band_insurance_pct"],
    ),
    "R13": ("всегда", ["spread_bps"], ["max_spread_bps"], ["max_spread_bps"]),
    "R14": ("только заявка с ценой", ["min_price_increment"], [], []),
    "R15": ("всегда", ["instrument_lot", "quantity_lots_declared", "requested_shares"], [], []),
    "R16": (
        "только покупка",
        ["buy_max_lots", "buy_max_market_lots", "quantity_lots_declared"],
        [],
        [],
    ),
    "R17": ("только продажа без маржи", ["position_lots"], [], []),
    "R18": (
        "всегда",
        ["creates_uncovered_position", "margin_flag_confirmed", "margin_confirmation_recorded"],
        [],
        [],
    ),
    "R19": (
        "только маржинальная сделка",
        ["funds_sufficiency_level", "missing_funds_amount"],
        ["margin_safety_min"],
        [],
    ),
    "R20": (
        "всегда",
        ["equity", "position_market_value", "total_exposure_value"],
        ["max_position_pct", "max_total_exposure_pct"],
        [],
    ),
    "R21": ("всегда", ["active_orders_for_instrument"], ["max_active_orders_per_instrument"], []),
    "R22": (
        "всегда",
        ["day_pnl", "day_start_equity", "daily_block_engaged"],
        ["daily_loss_limit_pct"],
        [],
    ),
    "R23": ("всегда", ["strategy_drawdown_pct"], ["grid.max_drawdown_pct"], []),
    "R24": (
        "только заявка без цены",
        ["expected_slippage_bps"],
        ["max_slippage_bps"],
        ["max_slippage_bps"],
    ),
    "R25": (
        "всегда",
        ["strategy_orders_last_minute", "api_budget_allows"],
        ["max_orders_per_min_per_strategy"],
        [],
    ),
    "R26": ("всегда", ["duplicate_intent_in_window"], ["dedup_window_s"], []),
    "R27": ("всегда", ["unknown_inflight_order"], [], []),
    "R28": ("всегда", ["intent_schema_valid"], [], []),
    "R29": ("всегда", ["params_hash_declared", "params_hash_current"], [], []),
    "R30": ("всегда", ["limit_rows_refused"], [], []),
    "R31": ("всегда", ["token_valid", "token_expires_at"], [], []),
    "R32": ("всегда", ["clock_skew_seconds"], [], []),
    "R33": ("всегда", ["db_healthy", "db_read_only"], [], []),
    "R34": ("всегда", ["db_disk_free_share_pct"], [], []),
    "R35": ("всегда", ["manual_hold_engaged"], [], []),
}

METRIKI_REGISTRY = [
    ("contour_strategy", "text", "state", []),
    ("contour_credential", "text", "state", []),
    ("boot_complete", "flag", "none", []),
    ("kill_switch_engaged", "flag", "none", []),
    ("kill_switch_reason", "text", "none", []),
    ("strategy_state", "text", "state", []),
    ("market_data_age_ms", "count", "ms", []),
    ("market_stream_gap_detected", "flag", "none", []),
    ("reconcile_passed", "flag", "none", []),
    ("position_mismatch_count", "count", "mismatches", []),
    ("instrument_quarantined", "flag", "none", []),
    (
        "catalog_admission_verdict",
        "text",
        "state",
        [
            "CATALOG_ADMITTED",
            "CATALOG_CARD_DELETED",
            "CATALOG_CARD_FIELDS_MISSING",
            "CATALOG_METADATA_STALE_24H",
            "CATALOG_METADATA_CONFIRMATION_UNMEASURED",
            "CATALOG_WHITELIST_EMPTY",
            "CATALOG_WHITELIST_DIMENSION_MISSING",
            "INSTRUMENT_NOT_ALLOWED",
            "CATALOG_WRONG_INSTRUMENT_TYPE",
            "CATALOG_WRONG_TRADING_SECTION",
            "CATALOG_UNTRADABLE",
        ],
    ),
    ("metadata_missing_fields", "list", "fields", []),
    ("metadata_age_hours", "amount", "h", []),
    ("instrument_lot", "count", "lots", []),
    (
        "trading_status_token",
        "text",
        "state",
        [
            "NOT_AVAILABLE_FOR_TRADING",
            "OPENING_PERIOD",
            "CLOSING_PERIOD",
            "BREAK_IN_TRADING",
            "NORMAL_TRADING",
            "CLOSING_AUCTION",
            "DARK_POOL_AUCTION",
            "DISCRETE_AUCTION",
            "OPENING_AUCTION_PERIOD",
            "TRADING_AT_CLOSING_AUCTION_PRICE",
            "SESSION_ASSIGNED",
            "SESSION_CLOSE",
            "SESSION_OPEN",
            "STABILIZATION_AUCTION",
        ],
    ),
    (
        "availability_verdict",
        "text",
        "state",
        [
            "TRADING_STATUS_ALLOWED",
            "TRADING_STATUS_FORBIDDEN",
            "CATALOG_ORDER_TYPE_UNAVAILABLE",
            "CATALOG_ORDER_FLAG_NOT_NAMED",
            "CATALOG_STATUS_STALE_30S",
        ],
    ),
    (
        "session_verdict",
        "text",
        "state",
        ["CATALOG_SCHEDULE_WINDOW_OPEN", "CATALOG_SCHEDULE_WINDOW_CLOSED"],
    ),
    ("last_price", "amount", "currency", []),
    ("price_band_low", "amount", "currency", []),
    ("price_band_high", "amount", "currency", []),
    ("spread_bps", "amount", "bps", []),
    ("min_price_increment", "amount", "currency", []),
    ("requested_shares", "signed", "shares", []),
    ("quantity_lots_declared", "signed", "lots", []),
    ("buy_max_lots", "count", "lots", []),
    ("buy_max_market_lots", "count", "lots", []),
    ("position_lots", "signed", "lots", []),
    ("creates_uncovered_position", "flag", "none", []),
    ("margin_flag_confirmed", "flag", "none", []),
    ("margin_confirmation_recorded", "flag", "none", []),
    ("limit_rows_refused", "count", "none", []),
    ("funds_sufficiency_level", "level", "factor", []),
    ("missing_funds_amount", "amount", "currency", []),
    ("equity", "amount", "currency", []),
    ("day_pnl", "signed", "currency", []),
    ("day_start_equity", "amount", "currency", []),
    ("position_market_value", "amount", "currency", []),
    ("total_exposure_value", "amount", "currency", []),
    ("active_orders_for_instrument", "count", "orders", []),
    ("daily_block_engaged", "flag", "none", []),
    ("strategy_drawdown_pct", "amount", "percent", []),
    ("expected_slippage_bps", "amount", "bps", []),
    ("max_slippage_bps_declared", "amount", "bps", []),
    ("max_slippage_bps_row", "amount", "bps", []),
    ("strategy_orders_last_minute", "count", "orders", []),
    ("api_budget_allows", "flag", "none", []),
    ("duplicate_intent_in_window", "flag", "none", []),
    ("unknown_inflight_order", "flag", "none", []),
    ("intent_schema_valid", "flag", "none", []),
    ("params_hash_declared", "text", "handle", []),
    ("params_hash_current", "text", "handle", []),
    ("token_valid", "flag", "none", []),
    ("token_expires_at", "moment", "none", []),
    ("clock_skew_seconds", "amount", "s", []),
    ("db_healthy", "flag", "none", []),
    ("db_read_only", "flag", "none", []),
    ("db_disk_free_share_pct", "amount", "percent", []),
    ("manual_hold_engaged", "flag", "none", []),
]

LIMITY_REGISTRY = [
    ("capital_max_pct_per_strategy", "percent", "5", "1", "10", "tz-6.5"),
    ("capital_safety_factor", "factor", "0.9", "0.5", "1.0", "tz-6.5"),
    ("daily_loss_limit_pct", "percent", "3", "1", "5", "tz-6.5"),
    ("max_position_pct", "percent", "5", "1", "10", "tz-6.5"),
    ("max_total_exposure_pct", "percent", "30", "10", "50", "tz-6.5"),
    ("grid.levels_max", "levels", "6", "1", "6", "tz-6.5"),
    ("grid.volume_mult_max", "factor", "1.3", "1.0", "1.3", "tz-6.5"),
    ("grid.max_drawdown_pct", "percent", "4", "1", "15", "tz-6.5"),
    ("ta.risk_per_trade_pct", "percent", "0.5", "0.1", "2", "tz-6.5"),
    ("margin_safety_min", "factor", "1.35", "1.2", "3.0", "tz-6.5"),
    ("max_orders_per_min_per_strategy", "orders", "12", "1", "30", "tz-6.5"),
    ("max_active_orders_per_instrument", "orders", "10", "1", "20", "tz-6.5"),
    ("max_price_age_ms", "ms", "3000", "500", "60000", "tz-6.5"),
    ("dedup_window_s", "s", "5", "0", "60", "tz-6.5"),
    ("flatten_on_disconnect_s", "s", "0", "0", "300", "tz-6.5"),
    ("max_spread_bps", "bps", None, None, None, "tz-6.1-only"),
    ("max_slippage_bps", "bps", None, None, None, "tz-6.1-only"),
    ("session_guard_min", "min", None, None, None, "tz-6.1-only"),
    ("price_band_insurance_pct", "percent", "20", None, None, "tz-6.1-only"),
]

MELKIE_PERECHNI = {
    "model.METRIC_KINDS": ["flag", "count", "amount", "level", "text", "moment", "list", "signed"],
    "model.METRIC_UNITS": [
        "none",
        "percent",
        "bps",
        "ms",
        "s",
        "min",
        "h",
        "lots",
        "shares",
        "orders",
        "mismatches",
        "currency",
        "factor",
        "levels",
        "fields",
        "handle",
        "state",
        "level",
    ],
    "model.STRATEGY_STATES": [
        "draft",
        "armed",
        "running",
        "paused",
        "stopped",
        "blocked_by_risk",
        "error",
        "quarantined",
        "archived",
    ],
    "model.STRATEGY_STATES_ORDER_ALLOWED": ["armed", "running"],
    "model.EVENT_SEVERITIES": ["info", "warn", "error"],
    "model.ORDER_TYPES": ["limit", "market", "bestprice"],
    "model.ORDER_TYPES_MARKET_LIKE": ["market", "bestprice"],
    "model.SIDES": ["buy", "sell"],
    "model.LIMIT_SCOPES": ["global", "user", "strategy"],
    "model.DECISION_VALUES": ["approved", "denied"],
    "model.KILL_SWITCH_LEVELS": ["глобальный", "пользовательский", "автоматический"],
    "model.RISK_EVENT_NAMED_CODES": ["margin_enabled"],
    "model.RULE_VERDICTS": ["passed", "failed", "not_applicable", "unmeasured"],
    "checks.PAYLOAD_KINDS": ["decimal", "count", "flag", "handle", "moment"],
    "limits.BASIS_VALUES": ["tz-6.5", "tz-6.1-only"],
    "limits.LIMIT_ROW_VERDICTS": [
        "RISK_LIMIT_ROW_IN_RANGE",
        "RISK_LIMIT_ROW_OUT_OF_RANGE",
        "RISK_ROW_LIMIT_KEY_UNKNOWN",
        "RISK_LIMIT_ROW_VALUE_UNDECLARED",
        "RISK_ROW_LIMIT_DUPLICATE",
        "RISK_LIMIT_ROW_ABOVE_CEILING",
    ],
    "limits.SCOPE_RANK": {"global": 0, "user": 1, "strategy": 2},
    "limits.EXPERT_CEREMONY": [
        "двойным TOTP-подтверждением",
        "обязательной записью в `risk_events`",
    ],
}


def test_строковые_константы_слоя_заперты_значением_и_наличием() -> None:
    assert _slova_r_strok(gate_model) == SLOVA_MODEL
    assert _slova_r_strok(gate_codes) == SLOVA_CODES
    assert _slova_r_strok(gate_limits) == SLOVA_LIMITS
    assert _slova_r_strok(gate) == SLOVA_CHECKS


def test_списки_отдачи_заперты_порядком_и_без_повторов() -> None:
    for module, locked in (
        (gate_model, OTDACHA_MODEL),
        (gate_codes, OTDACHA_CODES),
        (gate_limits, OTDACHA_LIMITS),
        (gate, OTDACHA_CHECKS),
    ):
        names = list(module.__all__)
        assert len(names) == len(set(names)), names
        assert tuple(names) == tuple(locked), names


def test_числа_модульного_уровня_заперты() -> None:
    modules = {"model": gate_model, "codes": gate_codes, "limits": gate_limits, "checks": gate}
    for tag, values in CHISLA_SNIMOK.items():
        for name, value in values.items():
            assert getattr(modules[tag], name) == value, (tag, name)
    assert Decimal("100") == gate_model.PERCENT_BASE


def test_перечень_правил_заперт_строкой_а_функции_читают_его() -> None:
    assert [(r.number, r.code, r.group, r.token, r.title) for r in gate_codes.RISK_RULES] == (
        PRAVILA_TABLE
    )
    for number, code, group, token, title in PRAVILA_TABLE:
        assert gate_codes.rule_by_code(code).token == token, code
        assert gate_codes.rule_token(code) == token, code
        assert gate_codes.rule_title(code) == title, code
        assert gate_codes.rule_group(code) == group, code
        assert gate_codes.rule_number(code) == number, code
        assert gate_codes.rule_title_by_number(number).code == code, number


def test_группы_порядок_неснимаемые_и_эвристики_заперты() -> None:
    assert list(gate_codes.GROUP_LETTERS) == GRUPPY_LETTERS
    assert dict(gate_codes.GROUP_TITLES) == GRUPPY_TITLES
    assert {k: list(v) for k, v in gate_codes.GROUP_BOUNDS.items()} == GRUPPY_BOUNDS
    assert {
        letter: list(gate_codes.codes_in_group(letter)) for letter in gate_codes.GROUP_LETTERS
    } == GRUPPY_CODES
    assert list(gate_codes.ALWAYS_CHECKED_RULE_CODES) == VSEGDA_PROVERYAETSYA
    assert list(gate_codes.HEURISTIC_RULE_CODES) == EVRISTIKI
    assert tuple(VSEGDA_PROVERYAETSYA) == gate.UNSKIPPABLE_RULE_CODES
    assert gate.RELAXABLE_RULE_CODES == gate_codes.HEURISTIC_RULE_CODES
    assert {k: list(v) for k, v in gate.RELAXATION_PAIRS.items()} == PONYZHENIE_PARI
    assert list(gate.CHECK_ORDER) == OBHOD_ORDER
    assert list(gate_model.rule_code_grammar()) == GRAMMATIKA_KODOV


def test_карточки_правил_заперты_таблицей_а_метрики_из_реестра() -> None:
    got = {
        code: (s.applicability, list(s.metrics), list(s.limit_keys), list(s.relaxation_keys))
        for code, s in gate.CHECK_SPECS.items()
    }
    assert got == KARTOCHKI_PRAVIL
    assert list(gate.CHECK_SPECS) == list(KARTOCHKI_PRAVIL)
    assert list(gate.APPLICABILITY_VALUES) == PRIMENENIE_ZNACH
    assert list(gate.CONTOUR_TOKENS) == KONTURY_TOKENS
    assert dict(gate.RISK_ORDER_TYPE_TO_CATALOG) == ROD_ZAYAVOK_KATALOG
    assert set(KARTOCHKI_PRAVIL) == {row[1] for row in PRAVILA_TABLE}
    for _code, (_app, metrics, limit_keys, relax_keys) in KARTOCHKI_PRAVIL.items():
        for name in metrics:
            assert name in gate_model.RISK_METRICS, (_code, name)
        for key in limit_keys + relax_keys:
            assert key in gate_limits.RISK_LIMIT_SPECS, (_code, key)


def test_реестр_метрик_заперт_строкой_а_единицу_читает_слой() -> None:
    got = [(n, s.kind, s.unit, list(s.domain)) for n, s in gate_model.RISK_METRICS.items()]
    assert got == METRIKI_REGISTRY
    for name, _kind, unit, _domain in METRIKI_REGISTRY:
        assert _unit(name) == unit, name


def test_реестр_лимитов_заперт_строкой() -> None:
    got = [
        (
            k,
            s.unit,
            None if s.core_default is None else str(s.core_default),
            None if s.operator_min is None else str(s.operator_min),
            None if s.operator_max is None else str(s.operator_max),
            s.basis,
        )
        for k, s in gate_limits.RISK_LIMIT_SPECS.items()
    ]
    assert got == LIMITY_REGISTRY
    assert len(LIMITY_REGISTRY) == (
        CHISLA_SNIMOK["limits"]["TZ_6_5_ROW_COUNT"] + CHISLA_SNIMOK["limits"]["TZ_6_1_ONLY_COUNT"]
    )


def test_мелкие_перечни_заперты_составом() -> None:
    got = {
        "model.METRIC_KINDS": list(gate_model.METRIC_KINDS),
        "model.METRIC_UNITS": list(gate_model.METRIC_UNITS),
        "model.STRATEGY_STATES": list(gate_model.STRATEGY_STATES),
        "model.STRATEGY_STATES_ORDER_ALLOWED": list(gate_model.STRATEGY_STATES_ORDER_ALLOWED),
        "model.EVENT_SEVERITIES": list(gate_model.EVENT_SEVERITIES),
        "model.ORDER_TYPES": list(gate_model.ORDER_TYPES),
        "model.ORDER_TYPES_MARKET_LIKE": list(gate_model.ORDER_TYPES_MARKET_LIKE),
        "model.SIDES": list(gate_model.SIDES),
        "model.LIMIT_SCOPES": list(gate_model.LIMIT_SCOPES),
        "model.DECISION_VALUES": list(gate_model.DECISION_VALUES),
        "model.KILL_SWITCH_LEVELS": list(gate_model.KILL_SWITCH_LEVELS),
        "model.RISK_EVENT_NAMED_CODES": list(gate_model.RISK_EVENT_NAMED_CODES),
        "model.RULE_VERDICTS": list(gate_model.RULE_VERDICTS),
        "checks.PAYLOAD_KINDS": list(gate.PAYLOAD_KINDS),
        "limits.BASIS_VALUES": list(gate_limits.BASIS_VALUES),
        "limits.LIMIT_ROW_VERDICTS": list(gate_limits.LIMIT_ROW_VERDICTS),
        "limits.SCOPE_RANK": dict(gate_limits.SCOPE_RANK),
        "limits.EXPERT_CEREMONY": list(gate_limits.EXPERT_CEREMONY_REQUIREMENTS),
    }
    assert got == MELKIE_PERECHNI


# ── пробы конструкторов, домена намерения и состояний обхода ──────────────────────
#
# Красные ряды матрицы `ADR-102` семейств `R` (снятый отказ), `K` (оператор ветви), `N`
# (сдвиг числа) и `T` закрыты вызовами: отказ поднимается названным классом и называется
# словом рода до двоеточия. Половинки, где снятие ветви молча принимает значение, здесь же.

M_OMIT: Final = object()
ПЛОХИЕ_ЧТЕНИЯ: Final[dict[str, Any]] = {"a": "x"}
ПЛОХИЕ_ЛИМИТЫ: Final[dict[str, Any]] = {"max_spread_bps": 5}
ПЛОХОЙ_ФЛАГ: Final[Any] = "x"
ПЛОХИЕ_ДЕТАЛИ_КЛЮЧ: Final[Any] = {"": "v"}
ПЛОХИЕ_ДЕТАЛИ_ЗНАЧЕНИЕ: Final[Any] = {"k": " "}
ПЛОХОЕ_ЧИСЛО: Final[Any] = 5
ПЛОХАЯ_ЕДИНИЦА: Final[Any] = 1
ПЛОХАЯ_ОБЛАСТЬ: Final[dict[str, Any]] = {"max_spread_bps": 1}
M: Final = rows.MOMENT
NAIVE: Final = rows.MOMENT.replace(tzinfo=None)
# Момент текстом и момент датой: `Any` — те же приём, что `ПЛОХИЕ_ДЕТАЛИ_*`, иначе
# типизатор не даёт подать в конструктор заведомо чужой род (`ADR-110`).
ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ: Final[Any] = "2026-12-15T10:00:00+00:00"
ПЛОХОЙ_МОМЕНТ_ДАТОЙ: Final[Any] = date(2026, 12, 15)
SNAP: Final = gate.RiskSnapshot(readings={}, limits={}, rule_verdicts=())

CTOR2: dict[str, Callable[[], object]] = {
    # MetricSpec
    "MetricSpec: род вне закрытых": lambda: gate_model.MetricSpec(
        name="м", kind="вне", unit="none"
    ),
    "MetricSpec: домен у count": lambda: gate_model.MetricSpec(
        name="м", kind="count", unit="shares", domain=("а",)
    ),
    "MetricSpec: домен у flag": lambda: gate_model.MetricSpec(
        name="м", kind="flag", unit="none", domain=("а",)
    ),
    "MetricSpec: единица вне списка": lambda: gate_model.MetricSpec(
        name="м", kind="count", unit="метры"
    ),
    "MetricSpec: домен у amount": lambda: gate_model.MetricSpec(
        name="м", kind="amount", unit="none", domain=("а",)
    ),
    "MetricSpec: имя пустое": lambda: gate_model.MetricSpec(name="", kind="count", unit="none"),
    "MetricSpec: имя с пробелом": lambda: gate_model.MetricSpec(
        name="две а", kind="count", unit="none"
    ),
    "MetricSpec: имя не stripped": lambda: gate_model.MetricSpec(
        name=" а", kind="count", unit="none"
    ),
    # MetricReading
    "MetricReading: имя вне реестра": lambda: gate_model.MetricReading(
        name="zzz", value=1, unit="шт"
    ),
    "MetricReading: единица вне списка": lambda: gate_model.MetricReading(
        name="equity", value=Decimal(1), unit="метры"
    ),
    "MetricReading: unmeasured со значением": lambda: gate_model.MetricReading(
        name="equity", value=Decimal(1), unit=gate_model.METRIC_UNMEASURED
    ),
    "MetricReading: unmeasured без причины": lambda: gate_model.MetricReading(
        name="equity", value=None, unit=gate_model.METRIC_UNMEASURED
    ),
    "MetricReading: единица не карточки": lambda: gate_model.MetricReading(
        name="equity", value=Decimal(1), unit="percent"
    ),
    # check_metric_value через MetricReading
    "check: flag не bool": lambda: gate_model.MetricReading(
        name="reconcile_passed", value=1, unit="none"
    ),
    "check: count float": lambda: gate_model.MetricReading(
        name="position_mismatch_count", value=1.5, unit="mismatches"
    ),
    "check: count отрицательный": lambda: gate_model.MetricReading(
        name="position_mismatch_count", value=-1, unit="mismatches"
    ),
    "check: signed не Decimal": lambda: gate_model.MetricReading(
        name="day_pnl", value=1, unit="currency"
    ),
    "check: amount не Decimal": lambda: gate_model.MetricReading(
        name="equity", value=1, unit="currency"
    ),
    "check: amount отрицательный": lambda: gate_model.MetricReading(
        name="equity", value=Decimal(-1), unit="currency"
    ),
    "check: level ноль": lambda: gate_model.MetricReading(
        name="funds_sufficiency_level", value=Decimal(0), unit="factor"
    ),
    "check: moment без пояса": lambda: gate_model.MetricReading(
        name="token_expires_at", value=NAIVE, unit="none"
    ),
    "check: list не кортеж": lambda: gate_model.MetricReading(
        name="metadata_missing_fields", value=["x"], unit="fields"
    ),
    "check: text вне домена": lambda: gate_model.MetricReading(
        name="catalog_admission_verdict", value="zzz", unit="state"
    ),
    # RiskFacts
    "RiskFacts: имя вне реестра": lambda: gate_model.RiskFacts(values={"zzz": 1}),
    "RiskFacts: не подано": lambda: gate_model.RiskFacts(values={"equity": None}),
    "RiskFacts: .value(нет такого)": lambda: gate_model.RiskFacts(values={}).value("zzz"),
    # RuleVerdict
    "RuleVerdict: код вне grammar": lambda: gate_model.RuleVerdict(
        code="Q1", verdict="passed", reason="x"
    ),
    "RuleVerdict: вердикт вне": lambda: gate_model.RuleVerdict(
        code="R05", verdict="вне", reason="x"
    ),
    "RuleVerdict: пустая причина": lambda: gate_model.RuleVerdict(
        code="R05", verdict="passed", reason=" "
    ),
    "RuleVerdict: метрика вне реестра": lambda: gate_model.RuleVerdict(
        code="R05", verdict="passed", reason="x", metrics=("zzz",)
    ),
    "RuleVerdict: failed без метрик": lambda: gate_model.RuleVerdict(
        code="R05", verdict="failed", reason="x"
    ),
    # AppliedRelaxation
    "AppliedRelaxation: пустой ключ": lambda: gate_model.AppliedRelaxation(
        code="R13", limit_key="", before=Decimal(1), after=Decimal(2)
    ),
    "AppliedRelaxation: после меньше до": lambda: gate_model.AppliedRelaxation(
        code="R13", limit_key="max_spread_bps", before=Decimal(2), after=Decimal(1)
    ),
    # RiskSnapshot
    "RiskSnapshot: ряд не MetricReading": lambda: gate_model.RiskSnapshot(
        readings=ПЛОХИЕ_ЧТЕНИЯ, limits={}, rule_verdicts=()
    ),
    "RiskSnapshot: дубль имени метрики": lambda: gate_model.RiskSnapshot(
        readings={
            "a": gate_model.MetricReading(name="equity", value=Decimal(1), unit="currency"),
            "b": gate_model.MetricReading(name="equity", value=Decimal(2), unit="currency"),
        },
        limits={},
        rule_verdicts=(),
    ),
    "RiskSnapshot: лимит не Decimal": lambda: gate_model.RiskSnapshot(
        readings={}, limits=ПЛОХИЕ_ЛИМИТЫ, rule_verdicts=()
    ),
    "RiskSnapshot: дубль правила": lambda: gate_model.RiskSnapshot(
        readings={},
        limits={},
        rule_verdicts=(
            gate_model.RuleVerdict(code="R05", verdict="passed", reason="x"),
            gate_model.RuleVerdict(code="R05", verdict="passed", reason="x"),
        ),
    ),
    # Denied/Approved
    "Denied: пустая причина": lambda: gate_model.Denied(code="R34", reason=" ", risk_snapshot=SNAP),
    "Denied: код вне grammar": lambda: gate_model.Denied(
        code="R99", reason="нет", risk_snapshot=SNAP
    ),
    # require_*
    "require_row_text: ровно пол": lambda: gate_model.require_row_text("а", where="тест", floor=1),
    "require_row_text: ниже пола": lambda: gate_model.require_row_text("", where="тест", floor=1),
    "require_row_text: потолок": lambda: gate_model.require_row_text("а" * 512, where="тест"),
    "require_row_text: выше потолка": lambda: gate_model.require_row_text("а" * 513, where="тест"),
    "require_row_text: не строка": lambda: gate_model.require_row_text(5, where="тест"),
    "require_argument_text: не строка": lambda: gate_model.require_argument_text(5, where="тест"),
    "require_argument_text: пустая": lambda: gate_model.require_argument_text("", where="тест"),
    "require_argument_text: длиннее потолка": lambda: gate_model.require_argument_text(
        "а" * 513, where="тест"
    ),
    "require_row_moment: без пояса": lambda: gate_model.require_row_moment(NAIVE, where="тест"),
    "require_row_moment: текст вместо момента": lambda: gate_model.require_row_moment(
        ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ, where="тест"
    ),
    "require_row_moment: не момент и не текст": lambda: gate_model.require_row_moment(
        ПЛОХОЙ_МОМЕНТ_ДАТОЙ, where="тест"
    ),
    "require_argument_moment: без пояса": lambda: gate_model.require_argument_moment(
        NAIVE, where="тест"
    ),
    "require_argument_moment: текст вместо момента": lambda: gate_model.require_argument_moment(
        ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ, where="тест"
    ),
    "require_argument_moment: не момент и не текст": lambda: gate_model.require_argument_moment(
        None, where="тест"
    ),
    "require_row_day: datetime": lambda: gate_model.require_row_day(M, where="тест"),
    "require_row_day: не дата": lambda: gate_model.require_row_day("x", where="тест"),
    "require_flag: не флаг": lambda: gate_model.require_flag("x", where="тест"),
    "require_amount: не Decimal": lambda: gate_model.require_amount(5, where="тест"),
    "require_amount: отрицательный": lambda: gate_model.require_amount(Decimal(-1), where="тест"),
    "require_positive_amount: ноль": lambda: gate_model.require_positive_amount(
        Decimal(0), where="тест"
    ),
    "require_positive_amount: Decimal ок": lambda: gate_model.require_positive_amount(
        Decimal(1), where="тест"
    ),
    "require_known_value: вне": lambda: gate_model.require_known_value(
        "zzz", allowed=("а",), where="тест", word="СЛОВО"
    ),
    # KillSwitchRow
    "KillSwitchRow: id не 1": lambda: gate_model.KillSwitchRow(engaged=False, id=2),
    "KillSwitchRow: engaged не флаг": lambda: gate_model.KillSwitchRow(engaged=ПЛОХОЙ_ФЛАГ),
    "KillSwitchRow: включён без причины": lambda: gate_model.KillSwitchRow(
        engaged=True, engaged_by="admin", engaged_at=M
    ),
    "KillSwitchRow: включён без оператора": lambda: gate_model.KillSwitchRow(
        engaged=True, reason="р", engaged_at=M
    ),
    "KillSwitchRow: включён без момента": lambda: gate_model.KillSwitchRow(
        engaged=True, reason="р", engaged_by="admin"
    ),
    "KillSwitchRow: released по отдельности": lambda: gate_model.KillSwitchRow(
        engaged=False, released_by="admin"
    ),
    "KillSwitchRow: released_at без пояса": lambda: gate_model.KillSwitchRow(
        engaged=False, released_by="admin", released_at=NAIVE
    ),
    "KillSwitchRow: уровень вне перечня": lambda: gate_model.KillSwitchRow(
        engaged=False, level="вне перечня"
    ),
    "KillSwitchRow: уровень включённого вне перечня": lambda: gate_model.KillSwitchRow(
        engaged=True, reason="р", engaged_by="admin", engaged_at=M, level=""
    ),
    # RiskEventRow
    "RiskEventRow: ts без пояса": lambda: gate_model.RiskEventRow(NAIVE, "global", "R13", "х"),
    "RiskEventRow: scope вне": lambda: gate_model.RiskEventRow(M, "вне", "R13", "х"),
    "RiskEventRow: severity вне": lambda: gate_model.RiskEventRow(
        M, "global", "R13", "х", severity="вне"
    ),
    "RiskEventRow: message пусто": lambda: gate_model.RiskEventRow(M, "global", "R13", " "),
    "RiskEventRow: код не формы": lambda: gate_model.RiskEventRow(M, "global", "нет", "х"),
    "RiskEventRow: код вне перечня": lambda: gate_model.RiskEventRow(M, "global", "R99", "х"),
    "RiskEventRow: ключ деталей пуст": lambda: gate_model.RiskEventRow(
        M, "global", "R13", "х", details=ПЛОХИЕ_ДЕТАЛИ_КЛЮЧ
    ),
    "RiskEventRow: значение деталей пусто": lambda: gate_model.RiskEventRow(
        M, "global", "R13", "х", details=ПЛОХИЕ_ДЕТАЛИ_ЗНАЧЕНИЕ
    ),
    # LimitSpec
    "LimitSpec: ключ короткий": lambda: gate_limits.LimitSpec(
        key="а",
        unit="percent",
        core_default=Decimal(1),
        operator_min=None,
        operator_max=None,
        basis=gate_limits.BASIS_TZ_6_5,
    ),
    "LimitSpec: основание вне": lambda: gate_limits.LimitSpec(
        key="zz_key",
        unit="percent",
        core_default=Decimal(1),
        operator_min=None,
        operator_max=None,
        basis="вне",
    ),
    "LimitSpec: единица вне": lambda: gate_limits.LimitSpec(
        key="zz_key",
        unit="метры",
        core_default=Decimal(1),
        operator_min=None,
        operator_max=None,
        basis=gate_limits.BASIS_TZ_6_5,
    ),
    "LimitSpec: коридор не Decimal": lambda: gate_limits.LimitSpec(
        key="zz_key",
        unit="percent",
        core_default=Decimal(1),
        operator_min=ПЛОХОЕ_ЧИСЛО,
        operator_max=None,
        basis=gate_limits.BASIS_TZ_6_5,
    ),
    "LimitSpec: значение не Decimal": lambda: gate_limits.LimitSpec(
        key="zz_key",
        unit="percent",
        core_default=ПЛОХОЕ_ЧИСЛО,
        operator_min=None,
        operator_max=None,
        basis=gate_limits.BASIS_TZ_6_5,
    ),
    "LimitSpec: коридор перевёрнут": lambda: gate_limits.LimitSpec(
        key="zz_key",
        unit="percent",
        core_default=Decimal(1),
        operator_min=Decimal(9),
        operator_max=Decimal(1),
        basis=gate_limits.BASIS_TZ_6_5,
    ),
    # LimitRow
    "LimitRow: ключ вне реестра": lambda: gate_limits.LimitRow(
        key="zz_key", value=Decimal(1), unit="percent"
    ),
    "LimitRow: значение не Decimal": lambda: gate_limits.LimitRow(
        key="max_spread_bps", value=ПЛОХАЯ_ЕДИНИЦА, unit="bps"
    ),
    "LimitRow: scope вне": lambda: gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal(1), scope="вне", unit="bps"
    ),
    "LimitRow: unit не карточки": lambda: gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal(1), unit="percent"
    ),
    "LimitRow: unit пустая": lambda: gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal(1), unit=""
    ),
    "LimitRow: границы не Decimal": lambda: gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal(1), unit="bps", min_ok=ПЛОХОЕ_ЧИСЛО
    ),
    "LimitRow: границы перевёрнуты": lambda: gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal(1), unit="bps", min_ok=Decimal(9), max_ok=Decimal(1)
    ),
    "LimitRow: scope вне global без ref_id": lambda: gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal(1), scope="user", unit="bps"
    ),
    "LimitRow: ref_id пробел": lambda: gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal(1), scope="user", ref_id=" ", unit="bps"
    ),
    "LimitRow: updated_by пробел": lambda: gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal(1), unit="bps", updated_by=" "
    ),
    "LimitRow: updated_at без пояса": lambda: gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal(1), unit="bps", updated_at=NAIVE
    ),
    # LimitNote / EffectiveLimits
    "LimitNote: вердикт вне": lambda: gate_limits.LimitNote(
        verdict="вне", key="max_spread_bps", detail="x"
    ),
    "LimitNote: деталь пусто": lambda: gate_limits.LimitNote(
        verdict=gate_limits.LIMIT_ROW_VERDICTS[0], key="max_spread_bps", detail=" "
    ),
    "EffectiveLimits: ключ вне реестра": lambda: gate_limits.EffectiveLimits(
        values={"zz_key": Decimal(1)}
    ),
    "EffectiveLimits: значение не Decimal": lambda: gate_limits.EffectiveLimits(
        values=ПЛОХАЯ_ОБЛАСТЬ
    ),
    "EffectiveLimits: value_of вне реестра": lambda: gate_limits.EffectiveLimits(
        values={}
    ).value_of("zz_key"),
    "EffectiveLimits: value_of не подано": lambda: gate_limits.EffectiveLimits(values={}).value_of(
        "max_spread_bps"
    ),
    # RuleCheck
    "RuleCheck: группа против реестра": lambda: gate.RuleCheck(
        code="R05", group="Z", applicability="всегда", metrics=()
    ),
    "RuleCheck: применение вне": lambda: gate.RuleCheck(
        code="R05", group="A", applicability="вне", metrics=()
    ),
    "RuleCheck: метрика вне реестра": lambda: gate.RuleCheck(
        code="R05", group="A", applicability="всегда", metrics=("zzz",)
    ),
    "RuleCheck: лимит вне реестра": lambda: gate.RuleCheck(
        code="R05", group="A", applicability="всегда", metrics=(), limit_keys=("zzz",)
    ),
    "RuleCheck: понижение не эвристике": lambda: gate.RuleCheck(
        code="R05",
        group="A",
        applicability="всегда",
        metrics=(),
        relaxation_keys=("max_price_age_ms",),
    ),
    "RuleCheck: без описания": lambda: gate.RuleCheck(
        code="R05", group="A", applicability="всегда", metrics=(), note=" "
    ),
    # RelaxationRecord
    "RelaxationRecord: код вне перечня": lambda: gate.RelaxationRecord(
        code="R99",
        limit_key="max_spread_bps",
        value=Decimal(1),
        totp_confirmed_twice=True,
        record=None,
        basis="х",
    ),
    "RelaxationRecord: код не понижается": lambda: gate.RelaxationRecord(
        code="R01",
        limit_key="max_spread_bps",
        value=Decimal(1),
        totp_confirmed_twice=True,
        record=None,
        basis="х",
    ),
    "RelaxationRecord: ключ не пара": lambda: gate.RelaxationRecord(
        code="R13",
        limit_key="max_position_pct",
        value=Decimal(1),
        totp_confirmed_twice=True,
        record=None,
        basis="х",
    ),
    "RelaxationRecord: запись чужого кода": lambda: gate.RelaxationRecord(
        code="R13",
        limit_key="max_spread_bps",
        value=Decimal(1),
        totp_confirmed_twice=True,
        record=gate_model.RiskEventRow(M, "global", "R12", "х"),
        basis="х",
    ),
    "RelaxationRecord: значение не Decimal": lambda: gate.RelaxationRecord(
        code="R13",
        limit_key="max_spread_bps",
        value=ПЛОХАЯ_ЕДИНИЦА,
        totp_confirmed_twice=True,
        record=None,
        basis="х",
    ),
    "RelaxationRecord: ноль снимает правило": lambda: gate.RelaxationRecord(
        code="R13",
        limit_key="max_spread_bps",
        value=Decimal(0),
        totp_confirmed_twice=True,
        record=None,
        basis="х",
    ),
    "RelaxationRecord: без двойного TOTP": lambda: gate.RelaxationRecord(
        code="R13",
        limit_key="max_spread_bps",
        value=Decimal(31),
        totp_confirmed_twice=False,
        record=None,
        basis="х",
    ),
    "RelaxationRecord: без записи": lambda: gate.RelaxationRecord(
        code="R13",
        limit_key="max_spread_bps",
        value=Decimal(31),
        totp_confirmed_twice=True,
        record=None,
        basis="х",
    ),
    "RelaxationRecord: без основания": lambda: gate.RelaxationRecord(
        code="R13",
        limit_key="max_spread_bps",
        value=Decimal(31),
        totp_confirmed_twice=True,
        record=gate_model.RiskEventRow(M, "global", "R13", "х"),
        basis=" ",
    ),
    # RuleOutcome
    "RuleOutcome: пустая причина у failed": lambda: gate.RuleOutcome(gate.RULE_FAILED, "", ()),
    # DecisionContext
    "DecisionContext: now без пояса": lambda: rows.context(now=NAIVE),
    "DecisionContext: token без пояса": lambda: rows.context(token_expires_at=NAIVE),
    "DecisionContext: контур вне токенов": lambda: rows.context(contour="вне"),
    "DecisionContext: намерение не намерение": lambda: rows.context(intent="x"),
    "DecisionContext: лимиты не разрешены": lambda: rows.context(resolved="x"),
    "DecisionContext: понижение не той формы": lambda: rows.context(relaxations=("x",)),
    # helpers checks
    "_unit: имя вне реестра": lambda: _unit("zzz"),
    "_reading: не подано": lambda: _reading("equity", None),
    "_not_reached: причина зовёт оба кода": lambda: _not_reached("equity", "R05", "R04"),
    # codes
    "rule_title_by_number(0)": lambda: gate_codes.rule_title_by_number(0),
    "rule_title_by_number(36)": lambda: gate_codes.rule_title_by_number(36),
    "rule_title_by_number(True)": lambda: gate_codes.rule_title_by_number(True),
    "codes_in_group('Z')": lambda: gate_codes.codes_in_group("Z"),
    "rule_group('R99')": lambda: gate_codes.rule_group("R99"),
    # момент текстом в каждой точке слоя: находка живого прогона `49563505228` (`ADR-110`)
    "MetricReading: момент метрики текстом": lambda: gate_model.MetricReading(
        name="token_expires_at", value=ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ, unit="none"
    ),
    "check_metric_value: момент текстом": lambda: gate_model.check_metric_value(
        "token_expires_at", ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ
    ),
    "RiskFacts: момент текстом": lambda: gate_model.RiskFacts(
        values={"token_expires_at": ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ}
    ),
    "RiskEventRow: ts текстом": lambda: gate_model.RiskEventRow(
        ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ, "global", "R07", "проверка ADR-110"
    ),
    "KillSwitchRow: включён моментом текстом": lambda: gate_model.KillSwitchRow(
        engaged=True, reason="р", engaged_by="admin", engaged_at=ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ
    ),
    "KillSwitchRow: released_at текстом": lambda: gate_model.KillSwitchRow(
        engaged=False, released_by="admin", released_at=ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ
    ),
    "LimitRow: updated_at текстом": lambda: gate_limits.LimitRow(
        key="max_position_pct",
        value=Decimal("5"),
        unit="percent",
        updated_by="operator",
        updated_at=ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ,
    ),
    "DecisionContext: now текстом": lambda: rows.context(now=ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ),
    "DecisionContext: token текстом": lambda: rows.context(token_expires_at=ПЛОХОЙ_МОМЕНТ_ТЕКСТОМ),
}

CTOR2_OZHIDANIYA: Final = {
    "MetricSpec: род вне закрытых": ("RiskDataError", "RISK_ROW_DOMAIN_VALUE"),
    "MetricSpec: домен у count": ("RiskDataError", "RISK_ROW_DOMAIN_VALUE"),
    "MetricSpec: домен у flag": ("RiskDataError", "RISK_ROW_DOMAIN_VALUE"),
    "MetricSpec: единица вне списка": ("RiskDataError", "RISK_ROW_DOMAIN_VALUE"),
    "MetricSpec: домен у amount": ("RiskDataError", "RISK_ROW_DOMAIN_VALUE"),
    "MetricSpec: имя пустое": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "MetricSpec: имя с пробелом": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "MetricSpec: имя не stripped": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "MetricReading: имя вне реестра": ("RiskDataError", "RISK_METRIC_NAME_UNKNOWN"),
    "MetricReading: единица вне списка": ("RiskDataError", "RISK_ROW_DOMAIN_VALUE"),
    "MetricReading: unmeasured со значением": ("RiskDataError", "RISK_ROW_METRIC_KIND"),
    "MetricReading: unmeasured без причины": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "MetricReading: единица не карточки": ("RiskDataError", "RISK_ROW_LIMIT_UNIT_MISMATCH"),
    "check: flag не bool": ("RiskDataError", "RISK_ROW_METRIC_KIND"),
    "check: count float": ("RiskDataError", "RISK_ROW_METRIC_KIND"),
    "check: count отрицательный": ("RiskDataError", "RISK_ROW_METRIC_KIND"),
    "check: signed не Decimal": ("RiskDataError", "RISK_ROW_DECIMAL_EXPECTED"),
    "check: amount не Decimal": ("RiskDataError", "RISK_ROW_METRIC_KIND"),
    "check: amount отрицательный": ("RiskDataError", "RISK_ROW_AMOUNT_NOT_NON_NEGATIVE"),
    "check: level ноль": ("RiskDataError", "RISK_ROW_AMOUNT_NOT_POSITIVE"),
    "check: moment без пояса": ("RiskDataError", "RISK_ROW_MOMENT_NOT_AWARE"),
    "check: list не кортеж": ("RiskDataError", "RISK_ROW_METRIC_KIND"),
    "check: text вне домена": ("RiskDataError", "RISK_ROW_DOMAIN_VALUE"),
    "RiskFacts: имя вне реестра": ("RiskDataError", "RISK_METRIC_NAME_UNKNOWN"),
    "RiskFacts: не подано": ("RiskDataError", "RISK_FACT_NOT_SUPPLIED"),
    "RiskFacts: .value(нет такого)": ("RiskSetupError", "RISK_FACT_NOT_SUPPLIED"),
    "RuleVerdict: код вне grammar": ("RiskDataError", "RISK_CODE_NOT_IN_REGISTRY"),
    "RuleVerdict: вердикт вне": ("RiskDataError", "RISK_ROW_DOMAIN_VALUE"),
    "RuleVerdict: пустая причина": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "RuleVerdict: метрика вне реестра": ("RiskDataError", "RISK_METRIC_NAME_UNKNOWN"),
    "RuleVerdict: failed без метрик": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "AppliedRelaxation: пустой ключ": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "AppliedRelaxation: после меньше до": ("RiskDataError", "RISK_ROW_LIMIT_RANGE_REVERSED"),
    "RiskSnapshot: ряд не MetricReading": ("RiskDataError", "RISK_ROW_METRIC_KIND"),
    "RiskSnapshot: дубль имени метрики": ("RiskDataError", "RISK_METRIC_NAME_DUPLICATE"),
    "RiskSnapshot: лимит не Decimal": ("RiskDataError", "RISK_ROW_AMOUNT_NOT_NON_NEGATIVE"),
    "RiskSnapshot: дубль правила": ("RiskDataError", "RISK_ARG_DUPLICATE"),
    "Denied: пустая причина": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "Denied: код вне grammar": ("RiskDataError", "RISK_CODE_NOT_IN_REGISTRY"),
    "require_row_text: ниже пола": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "require_row_text: выше потолка": ("RiskDataError", "RISK_ROW_TEXT_TOO_LONG"),
    "require_row_text: не строка": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "require_argument_text: не строка": ("RiskSetupError", "RISK_ARG_TEXT_BLANK"),
    "require_argument_text: пустая": ("RiskSetupError", "RISK_ARG_TEXT_BLANK"),
    "require_argument_text: длиннее потолка": ("RiskSetupError", "RISK_ROW_TEXT_TOO_LONG"),
    "require_row_moment: без пояса": ("RiskDataError", "RISK_ROW_MOMENT_NOT_AWARE"),
    "require_row_moment: текст вместо момента": (
        "RiskDataError",
        "RISK_ROW_MOMENT_AS_TEXT",
    ),
    "require_row_moment: не момент и не текст": (
        "RiskDataError",
        "RISK_ROW_MOMENT_NOT_DATETIME",
    ),
    "require_argument_moment: без пояса": ("RiskSetupError", "RISK_ARG_MOMENT_NOT_AWARE"),
    "require_argument_moment: текст вместо момента": (
        "RiskSetupError",
        "RISK_ARG_MOMENT_AS_TEXT",
    ),
    "require_argument_moment: не момент и не текст": (
        "RiskSetupError",
        "RISK_ARG_MOMENT_NOT_DATETIME",
    ),
    "require_row_day: datetime": ("RiskDataError", "RISK_ROW_DAY_NOT_DATE"),
    "require_row_day: не дата": ("RiskDataError", "RISK_ROW_DAY_NOT_DATE"),
    "require_flag: не флаг": ("RiskDataError", "RISK_ROW_FLAG_NOT_BOOL"),
    "require_amount: не Decimal": ("RiskDataError", "RISK_ROW_AMOUNT_NOT_NON_NEGATIVE"),
    "require_amount: отрицательный": ("RiskDataError", "RISK_ROW_AMOUNT_NOT_NON_NEGATIVE"),
    "require_positive_amount: ноль": ("RiskDataError", "RISK_ROW_AMOUNT_NOT_POSITIVE"),
    "require_known_value: вне": ("RiskDataError", "СЛОВО"),
    "KillSwitchRow: id не 1": ("RiskDataError", "RISK_ROW_KILL_SWITCH_ID"),
    "KillSwitchRow: engaged не флаг": ("RiskDataError", "RISK_ROW_FLAG_NOT_BOOL"),
    "KillSwitchRow: включён без причины": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "KillSwitchRow: включён без оператора": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "KillSwitchRow: включён без момента": ("RiskDataError", "RISK_ROW_MOMENT_NOT_DATETIME"),
    "KillSwitchRow: released по отдельности": (
        "RiskDataError",
        "RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE",
    ),
    "KillSwitchRow: released_at без пояса": ("RiskDataError", "RISK_ROW_MOMENT_NOT_AWARE"),
    "KillSwitchRow: уровень вне перечня": (
        "RiskDataError",
        "RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN",
    ),
    "KillSwitchRow: уровень включённого вне перечня": (
        "RiskDataError",
        "RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN",
    ),
    "RiskEventRow: ts без пояса": ("RiskDataError", "RISK_ROW_MOMENT_NOT_AWARE"),
    "RiskEventRow: scope вне": ("RiskDataError", "RISK_ROW_EVENT_SCOPE_UNKNOWN"),
    "RiskEventRow: severity вне": ("RiskDataError", "RISK_ROW_EVENT_SEVERITY_UNKNOWN"),
    "RiskEventRow: message пусто": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "RiskEventRow: код не формы": ("RiskDataError", "RISK_ROW_EVENT_CODE_SHAPE"),
    "RiskEventRow: код вне перечня": ("RiskDataError", "RISK_CODE_NOT_IN_REGISTRY"),
    "RiskEventRow: ключ деталей пуст": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "RiskEventRow: значение деталей пусто": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "LimitSpec: ключ короткий": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "LimitSpec: основание вне": ("RiskDataError", "RISK_LIMIT_BASIS_UNKNOWN"),
    "LimitSpec: единица вне": ("RiskDataError", "RISK_ROW_LIMIT_UNIT_UNKNOWN"),
    "LimitSpec: коридор не Decimal": ("RiskDataError", "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL"),
    "LimitSpec: значение не Decimal": ("RiskDataError", "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL"),
    "LimitSpec: коридор перевёрнут": ("RiskDataError", "RISK_ROW_LIMIT_RANGE_REVERSED"),
    "LimitRow: ключ вне реестра": ("RiskDataError", "RISK_ROW_LIMIT_KEY_UNKNOWN"),
    "LimitRow: значение не Decimal": ("RiskDataError", "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL"),
    "LimitRow: scope вне": ("RiskDataError", "RISK_ROW_LIMIT_SCOPE_UNKNOWN"),
    "LimitRow: unit не карточки": ("RiskDataError", "RISK_ROW_LIMIT_UNIT_MISMATCH"),
    "LimitRow: unit пустая": ("RiskDataError", "RISK_ROW_LIMIT_UNIT_UNKNOWN"),
    "LimitRow: границы не Decimal": ("RiskDataError", "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL"),
    "LimitRow: границы перевёрнуты": ("RiskDataError", "RISK_ROW_LIMIT_RANGE_REVERSED"),
    "LimitRow: scope вне global без ref_id": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "LimitRow: ref_id пробел": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "LimitRow: updated_by пробел": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "LimitRow: updated_at без пояса": ("RiskDataError", "RISK_ROW_MOMENT_NOT_AWARE"),
    "LimitNote: вердикт вне": ("RiskDataError", "RISK_LIMIT_VERDICT_UNKNOWN"),
    "LimitNote: деталь пусто": ("RiskDataError", "RISK_ROW_TEXT_BLANK"),
    "EffectiveLimits: ключ вне реестра": ("RiskDataError", "RISK_ROW_LIMIT_KEY_UNKNOWN"),
    "EffectiveLimits: значение не Decimal": ("RiskDataError", "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL"),
    "EffectiveLimits: value_of вне реестра": ("RiskSetupError", "RISK_ROW_LIMIT_KEY_UNKNOWN"),
    "EffectiveLimits: value_of не подано": ("RiskSetupError", "RISK_LIMIT_ROW_VALUE_UNDECLARED"),
    "RuleCheck: группа против реестра": ("RiskSetupError", "RISK_CODE_NOT_IN_REGISTRY"),
    "RuleCheck: применение вне": ("RiskSetupError", "RISK_ARG_VALUES_EMPTY"),
    "RuleCheck: метрика вне реестра": ("RiskSetupError", "RISK_METRIC_NAME_UNKNOWN"),
    "RuleCheck: лимит вне реестра": ("RiskSetupError", "RISK_ROW_LIMIT_KEY_UNKNOWN"),
    "RuleCheck: понижение не эвристике": ("RiskSetupError", "RISK_RELAX_NOT_HEURISTIC"),
    "RuleCheck: без описания": ("RiskSetupError", "RISK_ARG_TEXT_BLANK"),
    "RelaxationRecord: код вне перечня": ("RiskSetupError", "RISK_CODE_NOT_IN_REGISTRY"),
    "RelaxationRecord: код не понижается": ("RiskSetupError", "RISK_RELAX_NOT_HEURISTIC"),
    "RelaxationRecord: ключ не пара": ("RiskSetupError", "RISK_RELAX_PAIR_UNKNOWN"),
    "RelaxationRecord: запись чужого кода": ("RiskSetupError", "RISK_ROW_EVENT_CODE_UNKNOWN"),
    "RelaxationRecord: значение не Decimal": ("RiskSetupError", "RISK_RELAX_VALUE_NOT_DECIMAL"),
    "RelaxationRecord: ноль снимает правило": ("RiskSetupError", "RISK_RELAX_NOT_DISABLING"),
    "RelaxationRecord: без двойного TOTP": ("RiskSetupError", "RISK_RELAX_TOTP_MISSING"),
    "RelaxationRecord: без записи": ("RiskSetupError", "RISK_RELAX_RECORD_MISSING"),
    "RelaxationRecord: без основания": ("RiskSetupError", "RISK_RELAX_RECORD_MISSING"),
    "RuleOutcome: пустая причина у failed": ("RiskSetupError", "RISK_ARG_TEXT_BLANK"),
    "DecisionContext: now без пояса": ("RiskSetupError", "RISK_ARG_MOMENT_NOT_AWARE"),
    "DecisionContext: token без пояса": ("RiskSetupError", "RISK_ARG_MOMENT_NOT_AWARE"),
    "DecisionContext: контур вне токенов": ("RiskSetupError", "RISK_ROW_DOMAIN_VALUE"),
    "DecisionContext: намерение не намерение": ("RiskSetupError", "RISK_ARG_INTENT_SHAPE"),
    "DecisionContext: лимиты не разрешены": ("RiskSetupError", "RISK_ARG_VALUES_EMPTY"),
    "DecisionContext: понижение не той формы": ("RiskSetupError", "RISK_ARG_VALUES_EMPTY"),
    "_unit: имя вне реестра": ("RiskSetupError", "RISK_METRIC_NAME_UNKNOWN"),
    "rule_title_by_number(0)": ("RiskSetupError", "RISK_RULE_NUMBER_OUT_OF_RANGE"),
    "rule_title_by_number(36)": ("RiskSetupError", "RISK_RULE_NUMBER_OUT_OF_RANGE"),
    "rule_title_by_number(True)": ("RiskSetupError", "RISK_RULE_NUMBER_OUT_OF_RANGE"),
    "codes_in_group('Z')": ("RiskSetupError", "RISK_RULE_GROUP_UNKNOWN"),
    "rule_group('R99')": ("RiskSetupError", "RISK_CODE_NOT_IN_REGISTRY"),
    "MetricReading: момент метрики текстом": ("RiskDataError", "RISK_ROW_MOMENT_AS_TEXT"),
    "check_metric_value: момент текстом": ("RiskDataError", "RISK_ROW_MOMENT_AS_TEXT"),
    "RiskFacts: момент текстом": ("RiskDataError", "RISK_ROW_MOMENT_AS_TEXT"),
    "RiskEventRow: ts текстом": ("RiskDataError", "RISK_ROW_MOMENT_AS_TEXT"),
    "KillSwitchRow: включён моментом текстом": ("RiskDataError", "RISK_ROW_MOMENT_AS_TEXT"),
    "KillSwitchRow: released_at текстом": ("RiskDataError", "RISK_ROW_MOMENT_AS_TEXT"),
    "LimitRow: updated_at текстом": ("RiskDataError", "RISK_ROW_MOMENT_AS_TEXT"),
    "DecisionContext: now текстом": ("RiskSetupError", "RISK_ARG_MOMENT_AS_TEXT"),
    "DecisionContext: token текстом": ("RiskSetupError", "RISK_ARG_MOMENT_AS_TEXT"),
}


# ── пробы домена намерения, обхода, лимитных сверок и границ ──────────────────────


def _намерение_вне_домена(**изменение: object) -> Intent:
    """Обход валидации конструктора намерения: поле ставится после создания ряда.

    Нужен, чтобы носитель риск-гейта сам ответил на вопрос «названо ли значение»,
    а не чужая проверка `packages.strategy_engine.contract`.
    """
    base = rows.intent()
    import dataclasses

    clone = type(base).__new__(type(base))
    for field in dataclasses.fields(base):
        object.__setattr__(clone, field.name, изменение.get(field.name, getattr(base, field.name)))
    return clone


СЛОВА_НАМЕРЕНИЯ: Final = {
    "база": (),
    "side": ("намерение side='zzz' вне перечня",),
    "order_type": ("намерение order_type='zzz' вне перечня", "намерение zzz несёт цену 300"),
    "price_type": ("намерение price_type='zzz' вне перечня",),
    "time_in_force": ("намерение time_in_force='zzz' вне перечня",),
}


def test_доменные_слова_намерения_перечислены_словом_носителя() -> None:
    base = rows.intent()
    assert tuple(gate.intent_domain_problems(base)) == СЛОВА_НАМЕРЕНИЯ["база"]
    for поле in ("side", "order_type", "price_type", "time_in_force"):
        problems = gate.intent_domain_problems(_намерение_вне_домена(**{поле: "zzz"}))
        assert tuple(problems) == СЛОВА_НАМЕРЕНИЯ[поле], поле


def test_счётчики_базового_решения_заперты_числами() -> None:
    решение = gate.decide(rows.context())
    снимок = решение.risk_snapshot
    assert решение.decision == gate_model.DECISION_APPROVED
    assert решение.code is None
    assert gate_model.count_rules_evaluated(снимок) == 35
    assert gate_model.count_rules_passed(снимок) == 32
    assert gate_model.count_rules_failed(снимок) == 0
    assert gate_model.count_rules_unmeasured(снимок) == 0
    assert gate_model.count_rules_not_applicable(снимок) == 3
    assert gate_model.count_metrics_measured(снимок) == 53
    assert gate_model.count_metrics_unmeasured(снимок) == 3
    assert gate_model.count_metrics_not_reached(снимок) == 0
    assert type(снимок.readings).__name__ == "mappingproxy"
    assert type(снимок.limits).__name__ == "mappingproxy"


def test_остановка_обхода_названа_кодом_причиной_и_остатком() -> None:
    решение = gate.decide(rows.context(strategy_state="paused"))
    assert решение.decision == gate_model.DECISION_DENIED
    assert решение.code == "R04"
    assert решение.reason == (
        "R04 состояние paused заявок не разрешает (§4.7; неизвестное состояние тоже — "
        "ADR-070 запрещает мутации до сверки)"
    )
    снято = [
        r
        for r in решение.risk_snapshot.readings.values()
        if r.unit == gate_model.METRIC_NOT_REACHED
    ]
    assert gate_model.count_metrics_not_reached(решение.risk_snapshot) == len(снято) == 51
    первые = снято
    assert первые[0].reason == (
        "правило R05 не исполнялось: обход оборвался на R04 "
        "(значение не мерилось, а не «мерилось и прошло»)"
    )
    assert первые[0].value is None


def test_снятие_слов_неизмерено_и_не_дошло_заперто() -> None:
    неизм = _unmeasured("equity", "причина")
    assert неизм.unit == gate_model.METRIC_UNMEASURED
    assert неизм.value is None
    assert неизм.reason == "причина"
    не_дошло = _not_reached("equity", "R20", "R13")
    assert не_дошло.reason == (
        "правило R20 не исполнялось: обход оборвался на R13 "
        "(значение не мерилось, а не «мерилось и прошло»)"
    )
    assert _reading("equity", None).unit == gate_model.METRIC_UNMEASURED


def test_сверка_лимитов_выбор_области_и_примечания_заперты() -> None:
    ряды = (
        gate_limits.LimitRow(key="max_spread_bps", value=Decimal("30"), scope="global", unit="bps"),
        gate_limits.LimitRow(
            key="max_spread_bps", value=Decimal("40"), scope="user", ref_id="u1", unit="bps"
        ),
        gate_limits.LimitRow(
            key="max_spread_bps", value=Decimal("50"), scope="strategy", ref_id="s1", unit="bps"
        ),
    )
    разбор = gate_limits.resolve_limits(ряды)
    assert str(разбор.value_of("max_spread_bps")) == "50"
    assert [(n.verdict, n.key) for n in разбор.notes] == [
        ("RISK_LIMIT_ROW_VALUE_UNDECLARED", "max_slippage_bps"),
        ("RISK_LIMIT_ROW_VALUE_UNDECLARED", "session_guard_min"),
    ]
    assert type(разбор.values).__name__ == "mappingproxy"
    assert type(разбор.notes).__name__ == "tuple"

    один = gate_limits.resolve_limits(
        (
            gate_limits.LimitRow(
                key="max_spread_bps", value=Decimal("999"), scope="global", unit="bps"
            ),
        )
    )
    assert один.has("max_spread_bps")
    assert {k: str(v) for k, v in один.values.items()} == {
        "max_spread_bps": "999",
        "capital_max_pct_per_strategy": "5",
        "capital_safety_factor": "0.9",
        "daily_loss_limit_pct": "3",
        "max_position_pct": "5",
        "max_total_exposure_pct": "30",
        "grid.levels_max": "6",
        "grid.volume_mult_max": "1.3",
        "grid.max_drawdown_pct": "4",
        "ta.risk_per_trade_pct": "0.5",
        "margin_safety_min": "1.35",
        "max_orders_per_min_per_strategy": "12",
        "max_active_orders_per_instrument": "10",
        "max_price_age_ms": "3000",
        "dedup_window_s": "5",
        "flatten_on_disconnect_s": "0",
        "price_band_insurance_pct": "20",
    }


def test_причины_на_границах_коридора_лотности_и_страховки() -> None:
    for код, варианты in ПРАВИЛА_ГРАНИЦ.items():
        for вариант, (ожидание_вердикта, ожидание_причины) in варианты.items():
            контекст, свод = _границный_контекст(код, вариант)
            итог = gate.RULE_FUNCS[код](контекст, свод)
            assert итог.verdict == ожидание_вердикта, (код, вариант)
            if ожидание_причины is not None:
                assert итог.reason == ожидание_причины, (код, вариант)


_СУТОК: Final = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


def _свод_со_значением(ключ: str, значение: Decimal) -> gate.LimitView:
    """Тот же набор рядов, но у названного ключа другое значение (ряд есть всегда)."""
    ряды = tuple(
        dataclasses.replace(ряд, value=значение) if ряд.key == ключ else ряд
        for ряд in rows.LIMIT_ROWS_GREEN
    )
    return rows.limit_view(rows=ряды)


def _свод_без_ключа(ключ: str) -> gate.LimitView:
    """Ряд названного ключа снят: у ключа нет значения по умолчанию §6.5 — его нет вовсе."""
    return rows.limit_view(rows=tuple(ряд for ряд in rows.LIMIT_ROWS_GREEN if ряд.key != ключ))


def _границный_контекст(код: str, вариант: str) -> tuple[gate.DecisionContext, gate.LimitView]:
    if вариант == "r12/страховка ровный низ 240":
        return (
            rows.context(
                intent=rows.intent(limit_price=Decimal("240")),
                last_price=Decimal("300"),
                price_band_low=None,
                price_band_high=None,
            ),
            rows.limit_view(),
        )
    if вариант == "r12/страховка на шаг ниже низа":
        return (
            rows.context(
                intent=rows.intent(limit_price=Decimal("239.99")),
                last_price=Decimal("300"),
                price_band_low=None,
                price_band_high=None,
            ),
            rows.limit_view(),
        )
    if вариант == "r12/страховка ровный верх 360":
        return (
            rows.context(
                intent=rows.intent(limit_price=Decimal("360")),
                last_price=Decimal("300"),
                price_band_low=None,
                price_band_high=None,
            ),
            rows.limit_view(),
        )
    if вариант == "r12/страховка на шаг выше верха":
        return (
            rows.context(
                intent=rows.intent(limit_price=Decimal("360.01")),
                last_price=Decimal("300"),
                price_band_low=None,
                price_band_high=None,
            ),
            rows.limit_view(),
        )
    if вариант == "r12/ровная нижняя граница биржи":
        return (
            rows.context(
                intent=rows.intent(limit_price=Decimal("90")),
                price_band_low=Decimal("90"),
                price_band_high=Decimal("110"),
            ),
            rows.limit_view(),
        )
    if вариант == "r12/ровная верхняя граница биржи":
        return (
            rows.context(
                intent=rows.intent(limit_price=Decimal("110")),
                price_band_low=Decimal("90"),
                price_band_high=Decimal("110"),
            ),
            rows.limit_view(),
        )
    if вариант == "r12/нет границы и нет значения страховки":
        база = rows.limit_view()
        значения = {k: v for k, v in база.values.items() if k != "price_band_insurance_pct"}
        свод = gate.build_limit_view(gate_limits.EffectiveLimits(values=значения), ())
        return (
            rows.context(
                intent=rows.intent(limit_price=Decimal("240")),
                last_price=Decimal("300"),
                price_band_low=None,
                price_band_high=None,
            ),
            свод,
        )
    if вариант == "r15/штуки ровно кратно":
        return rows.context(
            intent=rows.intent(quantity_lots=2), requested_shares=20
        ), rows.limit_view()
    if вариант == "r15/штуки на одну меньше":
        return rows.context(
            intent=rows.intent(quantity_lots=2), requested_shares=19
        ), rows.limit_view()
    if вариант == "r15/лоты без объявленных штук":
        return (
            rows.context(intent=rows.intent(quantity_lots=2), requested_shares=None),
            rows.limit_view(),
        )
    if вариант == "r01/контур токена не совпал":
        return rows.context(credential_contour="production"), rows.limit_view()
    if вариант == "r05/ровный возраст предела":
        return rows.context(market_data_age_ms=3000), rows.limit_view()
    if вариант == "r05/возраст на шаг выше предела":
        return rows.context(market_data_age_ms=3001), rows.limit_view()
    if вариант == "r06/расхождение одно":
        return rows.context(position_mismatch_count=1), rows.limit_view()
    if вариант == "r11/запас ровно порог":
        return rows.context(), _свод_со_значением("session_guard_min", Decimal(190))
    if вариант == "r11/запас на шаг меньше порога":
        return rows.context(), _свод_со_значением("session_guard_min", Decimal(191))
    if вариант == "r12/market с ценой":
        return (
            rows.context(
                intent=_намерение_вне_домена(order_type="market"),
                price_band_low=Decimal(90),
                price_band_high=Decimal(110),
                last_price=Decimal(100),
            ),
            rows.limit_view(),
        )
    if вариант == "r12/market без цены":
        return (
            rows.context(
                intent=_намерение_вне_домена(order_type="market", limit_price=None),
                price_band_low=Decimal(90),
                price_band_high=Decimal(110),
                last_price=Decimal(100),
            ),
            rows.limit_view(),
        )
    if вариант == "r12/только нижняя граница пары":
        return (
            rows.context(price_band_low=Decimal(90), price_band_high=None),
            rows.limit_view(),
        )
    if вариант == "r13/спред ровно предела":
        return rows.context(spread_bps=Decimal(10)), _свод_со_значением(
            "max_spread_bps", Decimal(10)
        )
    if вариант == "r13/спред на шаг выше предела":
        return rows.context(spread_bps=Decimal(11)), _свод_со_значением(
            "max_spread_bps", Decimal(10)
        )
    if вариант == "r15/лоты ноль":
        return (
            rows.context(intent=_намерение_вне_домена(quantity_lots=0)),
            rows.limit_view(),
        )
    if вариант == "r15/штука одна на лот десять":
        return (
            rows.context(intent=_намерение_вне_домена(quantity_lots=1), requested_shares=1),
            rows.limit_view(),
        )
    if вариант == "r16/доступно ровно":
        return (
            rows.context(intent=rows.intent(quantity_lots=5), buy_max_lots=5),
            rows.limit_view(),
        )
    if вариант == "r16/доступно на шаг меньше":
        return (
            rows.context(intent=rows.intent(quantity_lots=5), buy_max_lots=4),
            rows.limit_view(),
        )
    if вариант == "r16/рыночная доступно ровно":
        return (
            rows.context(
                intent=_намерение_вне_домена(order_type="market", limit_price=None),
                buy_max_market_lots=5,
            ),
            rows.limit_view(),
        )
    if вариант == "r17/продажа ровно позиции":
        return rows.context(intent=rows.intent(side="sell")), rows.limit_view()
    if вариант == "r18/подтверждено без записи":
        return (
            rows.context(intent=rows.intent(allow_margin=True), margin_flag_confirmed=True),
            rows.limit_view(),
        )
    if вариант == "r18/запись названа чужим кодом":
        return (
            rows.context(
                intent=rows.intent(allow_margin=True),
                margin_flag_confirmed=True,
                margin_confirmation=gate_model.RiskEventRow(
                    ts=_СУТОК, scope="global", code="R07", message="не то событие"
                ),
            ),
            rows.limit_view(),
        )
    if вариант == "r18/флаг не подтверждён":
        return rows.context(intent=rows.intent(allow_margin=True)), rows.limit_view()
    if вариант == "r19/уровень ровно пола":
        return (
            rows.context(
                funds_sufficiency_level=Decimal("1.35"),
                creates_uncovered_position=True,
                intent=rows.intent(allow_margin=True),
            ),
            rows.limit_view(),
        )
    if вариант == "r19/уровень на шаг ниже пола":
        return (
            rows.context(
                funds_sufficiency_level=Decimal("1.34"),
                creates_uncovered_position=True,
                intent=rows.intent(allow_margin=True),
            ),
            rows.limit_view(),
        )
    if вариант == "r19/пропуск ровно ноль":
        return (
            rows.context(
                missing_funds_amount=Decimal(0),
                funds_sufficiency_level=Decimal("1.35"),
                creates_uncovered_position=True,
                intent=rows.intent(allow_margin=True),
            ),
            rows.limit_view(),
        )
    if вариант == "r19/пропуск на шаг выше нуля":
        return (
            rows.context(
                missing_funds_amount=Decimal("0.01"),
                creates_uncovered_position=True,
                intent=rows.intent(allow_margin=True),
            ),
            rows.limit_view(),
        )
    if вариант == "r19/пропуск один":
        return (
            rows.context(
                missing_funds_amount=Decimal(1),
                creates_uncovered_position=True,
                intent=rows.intent(allow_margin=True),
            ),
            rows.limit_view(),
        )
    if вариант == "r20/позиция ровно потолка":
        return (
            rows.context(
                position_market_value=Decimal(5),
                total_exposure_value=Decimal(5),
                equity=Decimal(100),
            ),
            rows.limit_view(),
        )
    if вариант == "r20/позиция на шаг выше потолка":
        return (
            rows.context(
                position_market_value=Decimal("5.01"),
                total_exposure_value=Decimal(5),
                equity=Decimal(100),
            ),
            rows.limit_view(),
        )
    if вариант == "r20/риск ровно потолка":
        return (
            rows.context(
                position_market_value=Decimal(5),
                total_exposure_value=Decimal(30),
                equity=Decimal(100),
            ),
            rows.limit_view(),
        )
    if вариант == "r20/риск на шаг выше потолка":
        return (
            rows.context(
                position_market_value=Decimal(5),
                total_exposure_value=Decimal("30.01"),
                equity=Decimal(100),
            ),
            rows.limit_view(),
        )
    if вариант == "r20/эквити нет":
        return rows.context(equity=None), rows.limit_view()
    if вариант == "r21/заявки ровно предела":
        return rows.context(active_orders_for_instrument=10), rows.limit_view()
    if вариант == "r22/нулевая дневная база":
        return rows.context(day_start_equity=Decimal(0)), rows.limit_view()
    if вариант == "r22/убыток ровно предела":
        return (
            rows.context(day_start_equity=Decimal(100), day_pnl=Decimal(-3)),
            rows.limit_view(),
        )
    if вариант == "r24/market без ряда":
        return (
            rows.context(intent=_намерение_вне_домена(order_type="market")),
            _свод_без_ключа("max_slippage_bps"),
        )
    if вариант == "r24/market ровно строгого предела":
        return (
            rows.context(
                intent=_намерение_вне_домена(order_type="market"),
                expected_slippage_bps=Decimal(20),
            ),
            _свод_со_значением("max_slippage_bps", Decimal(20)),
        )
    if вариант == "r24/market на шаг выше строгого предела":
        return (
            rows.context(
                intent=_намерение_вне_домена(order_type="market"),
                expected_slippage_bps=Decimal("20.01"),
            ),
            _свод_со_значением("max_slippage_bps", Decimal(20)),
        )
    if вариант == "r25/темп на шаг ниже предела":
        return rows.context(strategy_orders_last_minute=11), rows.limit_view()
    if вариант == "r14/market несёт цену":
        return (
            rows.context(
                intent=_намерение_вне_домена(order_type="market", limit_price=Decimal(300))
            ),
            rows.limit_view(),
        )
    if вариант == "r25/темп ровно предела":
        return rows.context(strategy_orders_last_minute=12), rows.limit_view()
    raise AssertionError(f"неизвестный вариант границы: {код} {вариант}")


ПРАВИЛА_ГРАНИЦ: Final = {
    "R12": {
        "r12/страховка ровный низ 240": (
            "passed",
            "цена 240 внутри коридора 240.0…360.0 (страховка ±20 % от последней цены)",
        ),
        "r12/страховка на шаг ниже низа": (
            "failed",
            "R12 цена 239.99 вне коридора 240.0…360.0 (страховка ±20 % от последней цены)",
        ),
        "r12/страховка ровный верх 360": (
            "passed",
            "цена 360 внутри коридора 240.0…360.0 (страховка ±20 % от последней цены)",
        ),
        "r12/страховка на шаг выше верха": (
            "failed",
            "R12 цена 360.01 вне коридора 240.0…360.0 (страховка ±20 % от последней цены)",
        ),
        "r12/ровная нижняя граница биржи": (
            "passed",
            "цена 90 внутри коридора 90…110 (границы биржи/конфига)",
        ),
        "r12/ровная верхняя граница биржи": (
            "passed",
            "цена 110 внутри коридора 90…110 (границы биржи/конфига)",
        ),
        "r12/нет границы и нет значения страховки": (
            "unmeasured",
            "R12 границ биржи нет, а значения price_band_insurance_pct (страховка §6.1 п. 12) "
            "нет — коридор не измерен",
        ),
        "r12/market с ценой": (
            "passed",
            "цена 100 внутри коридора 90…110 (границы биржи/конфига)",
        ),
        "r12/market без цены": (
            "passed",
            "цена 100 внутри коридора 90…110 (границы биржи/конфига)",
        ),
        "r12/только нижняя граница пары": (
            "passed",
            "цена 300 внутри коридора 240.0…360.0 (страховка ±20 % от последней цены)",
        ),
    },
    "R15": {
        "r15/штуки ровно кратно": ("passed", "20 штук кратно лотности 10, лотов 2"),
        "r15/штуки на одну меньше": ("failed", "R15 19 штук не кратно лотности 10 (§6.1 п. 15)"),
        "r15/лоты без объявленных штук": (
            "passed",
            "2 лотов больше нуля; кратность лотности 10 к штукам не применялась — "
            "количество в штуках не объявлено (§6.1 п. 15, названная граница)",
        ),
        "r15/лоты ноль": (
            "failed",
            "R15 количество неположительное: лотов 0, штук 10 (§6.1 п. 15: «или ≤0»)",
        ),
        "r15/штука одна на лот десять": (
            "failed",
            "R15 1 штук не кратно лотности 10 (§6.1 п. 15)",
        ),
    },
    "R01": {
        "r01/контур токена не совпал": (
            "failed",
            "R01 контур стратегии paper не совпадает с контуром токена production",
        ),
    },
    "R05": {
        "r05/ровный возраст предела": (
            "passed",
            "данные возрастом 3000 мс свежее предела 3000",
        ),
        "r05/возраст на шаг выше предела": (
            "failed",
            "R05 рыночные данные старше 3000 мс: возраст 3001 мс",
        ),
    },
    "R06": {
        "r06/расхождение одно": (
            "failed",
            "R06 расхождений позиций 1: торговать по ним нельзя, пока не разобрались (§6.7)",
        ),
    },
    "R11": {
        "r11/запас ровно порог": (
            "passed",
            "сессия основная сессия открыта, запас 190 мин не меньше 190",
        ),
        "r11/запас на шаг меньше порога": (
            "failed",
            "R11 до границы сессии 190 мин, а защитный интервал 191 мин (§6.1 п. 11)",
        ),
    },
    "R13": {
        "r13/спред ровно предела": ("passed", "спред 10 бп в пределах 10"),
        "r13/спред на шаг выше предела": (
            "failed",
            "R13 спред 11 бп хуже предела 10 бп",
        ),
    },
    "R16": {
        "r16/доступно ровно": ("passed", "доступно 5 лотов на покупку 5"),
        "r16/доступно на шаг меньше": (
            "failed",
            "R16 покупка 5 лотов больше доступных 4 (buy_max_lots)",
        ),
        "r16/рыночная доступно ровно": ("passed", "доступно 5 лотов на покупку 1"),
    },
    "R17": {
        "r17/продажа ровно позиции": ("passed", "продажи 1 лотов хватает позиции 10"),
    },
    "R18": {
        "r18/подтверждено без записи": (
            "unmeasured",
            "R18 флаг маржи подтверждён, а записи risk_events нет: §6.6 требует "
            "циеремонию (UI + TOTP + warning + запись), а не булево значение; "
            "docs/tz/06 §6.6: подтверждения флага без записи risk_events слой не принимает",
        ),
        "r18/запись названа чужим кодом": (
            "failed",
            "R18 запись маржи названа 'R07', а подтверждение флага ведётся записью "
            "'margin_enabled' (§6.6 п. 4: одно имя на событие, второго перечня оснований нет)",
        ),
        "r18/флаг не подтверждён": (
            "failed",
            "R18 флаг маржинальной торговли не подтверждён (AC-risk-gate-04: «без "
            "подтверждённого флага → R18»; §6.6: UI + TOTP + warning + запись)",
        ),
    },
    "R19": {
        "r19/уровень ровно пола": ("passed", "достаточность 1.35 не ниже 1.35"),
        "r19/уровень на шаг ниже пола": (
            "failed",
            "R19 уровень достаточности 1.34 ниже порога 1.35",
        ),
        "r19/пропуск ровно ноль": ("passed", "достаточность 1.35 не ниже 1.35"),
        "r19/пропуск на шаг выше нуля": (
            "failed",
            "R19 не хватает средств 0.01 (§6.1 п. 19: «>0»)",
        ),
        "r19/пропуск один": ("failed", "R19 не хватает средств 1 (§6.1 п. 19: «>0»)"),
    },
    "R20": {
        "r20/позиция ровно потолка": (
            "passed",
            "позиция не больше 5 и суммарный риск не больше 30",
        ),
        "r20/позиция на шаг выше потолка": (
            "failed",
            "R20 позиция 5.01 больше 5 % эквити (5)",
        ),
        "r20/риск ровно потолка": (
            "passed",
            "позиция не больше 5 и суммарный риск не больше 30",
        ),
        "r20/риск на шаг выше потолка": (
            "failed",
            "R20 суммарный риск 30.01 больше 30 % эквити (30)",
        ),
        "r20/эквити нет": (
            "unmeasured",
            "R20 эквити, объёмов позиции/суммарного риска или порогов "
            "max_position_pct/max_total_exposure_pct не хватает",
        ),
    },
    "R21": {
        "r21/заявки ровно предела": (
            "failed",
            "R21 активных заявок 10 при пределе 10: новое размещение не оставляет "
            "места на отзыв (§6.1 п. 21)",
        ),
    },
    "R22": {
        "r22/нулевая дневная база": (
            "unmeasured",
            "R22 стартовой дневной эквити (или ненулевого её значения) либо предела "
            "daily_loss_limit_pct нет — долю убытка не посчитать",
        ),
        "r22/убыток ровно предела": (
            "failed",
            "R22 дневной убыток 3.00 % стартовой эквити достиг предела 3 % "
            "(дальше — блок до следующего торгового дня)",
        ),
    },
    "R24": {
        "r24/market без ряда": (
            "passed",
            "проскальзывание 5 бп не больше 20 (объявлено 20, ряд None)",
        ),
        "r24/market ровно строгого предела": (
            "passed",
            "проскальзывание 20 бп не больше 20 (объявлено 20, ряд 20)",
        ),
        "r24/market на шаг выше строгого предела": (
            "failed",
            "R24 ожидаемое проскальзывание 20.01 бп больше строгого предела 20 бп "
            "(объявлено стратегией 20, рядом 20)",
        ),
    },
    "R14": {
        "r14/market несёт цену": (
            "not_applicable",
            "R14 у заявки этого рода цены нет — кратность шагу не к чему применять",
        ),
    },
    "R25": {
        "r25/темп на шаг ниже предела": (
            "passed",
            "темп 11 при пределе 12, бюджет позволяет",
        ),
        "r25/темп ровно предела": (
            "failed",
            "R25 заявок за минуту 12 при пределе 12 (защита от цикла самоподдержки, §6.1 п. 25)",
        ),
    },
}

ОШИБКИ_РОДА: Final = {
    "RiskDataError": RiskDataError,
    "RiskSetupError": RiskSetupError,
}


def test_отказы_конструкторов_слоя_названы_родом_и_словом() -> None:
    assert len(CTOR2) == 140, sorted(CTOR2)
    assert set(CTOR2_OZHIDANIYA) == set(CTOR2) - set(ПОЛОЖИТЕЛЬНЫЕ_ТОЧКИ)
    for тег, (имя_рода, слово) in CTOR2_OZHIDANIYA.items():
        with pytest.raises(ОШИБКИ_РОДА[имя_рода]) as отклик:
            CTOR2[тег]()
        assert str(отклик.value).split(":", 1)[0] == слово, тег


ПОЛОЖИТЕЛЬНЫЕ_ТОЧКИ: Final = (
    "require_row_text: ровно пол",
    "require_row_text: потолок",
    "require_positive_amount: Decimal ок",
    "_reading: не подано",
    "_not_reached: причина зовёт оба кода",
)


def test_положительные_точки_конструкторских_охран() -> None:
    assert gate_model.require_row_text("а", where="тест") == "а"
    assert len(gate_model.require_row_text("а" * 512, where="тест")) == 512
    assert gate_model.require_row_text("zz", where="ключ", floor=2) == "zz"
    ряд_один_знак = gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal(1), unit="bps", updated_by="а"
    )
    assert ряд_один_знак.updated_by == "а"
    assert len(gate_model.require_argument_text("а" * 512, where="тест")) == 512
    assert gate_model.require_amount(Decimal("0"), where="тест") == Decimal("0")
    assert gate_model.require_positive_amount(Decimal("1"), where="тест") == Decimal("1")
    assert gate_model.require_row_day(date(2026, 12, 15), where="тест") == date(2026, 12, 15)
    понижение = gate.RelaxationRecord(
        code="R13",
        limit_key="max_spread_bps",
        value=Decimal("31"),
        totp_confirmed_twice=True,
        record=gate_model.RiskEventRow(rows.MOMENT, "global", "R13", "понижение"),
        basis="учение ADR-102",
    ).applied(Decimal("30"))
    assert str(понижение.before) == "30"
    assert str(понижение.after) == "31"
    равное = gate_model.AppliedRelaxation(
        code="R13", limit_key="max_spread_bps", before=Decimal("5"), after=Decimal("5")
    )
    assert равное.after == Decimal("5")


#: Закрытый реестр точек, где слой обязан увидеть момент: тег отказа из `CTOR2`.
#: Новый тег с моментным словом, не внесённый сюда, красит проверку ниже — иначе
#: «момент текстом» мог бы назваться в одной точке и смолчать в остальных (`ADR-110`).
МОМЕНТНЫЕ_ТОЧКИ_СЛОЯ: Final[tuple[str, ...]] = (
    "require_row_moment: без пояса",
    "require_row_moment: текст вместо момента",
    "require_row_moment: не момент и не текст",
    "check: moment без пояса",
    "MetricReading: момент метрики текстом",
    "check_metric_value: момент текстом",
    "RiskFacts: момент текстом",
    "RiskEventRow: ts без пояса",
    "RiskEventRow: ts текстом",
    "KillSwitchRow: включён без момента",
    "KillSwitchRow: включён моментом текстом",
    "KillSwitchRow: released_at без пояса",
    "KillSwitchRow: released_at текстом",
    "LimitRow: updated_at без пояса",
    "LimitRow: updated_at текстом",
    "require_argument_moment: без пояса",
    "require_argument_moment: текст вместо момента",
    "require_argument_moment: не момент и не текст",
    "DecisionContext: now без пояса",
    "DecisionContext: now текстом",
    "DecisionContext: token без пояса",
    "DecisionContext: token текстом",
)

#: Шесть моментных слов: три на конце ряда и три на конце вызова. Седьмого нет —
#: отсутствие момента называется прозой под словом «не момент» (названная граница).
МОМЕНТНЫЕ_СЛОВА: Final[tuple[str, ...]] = (
    "RISK_ROW_MOMENT_AS_TEXT",
    "RISK_ROW_MOMENT_NOT_DATETIME",
    "RISK_ROW_MOMENT_NOT_AWARE",
    "RISK_ARG_MOMENT_AS_TEXT",
    "RISK_ARG_MOMENT_NOT_DATETIME",
    "RISK_ARG_MOMENT_NOT_AWARE",
)


def test_моментные_точки_слоя_замкнуты_реестром_и_тремя_словами_на_каждом_конце() -> None:
    """Точки, где слой требует момент, названы реестром; текст, не-момент и наивное время
    различаются словами, а «моментного» слова вне перечня завести нельзя.

    Основание — находка живого прогона `49563505228` (`ADR-105` п. 15.7): строка снимка с
    моментом текстом проходила слой и обоих носителей, и отказывала только база (`23514`,
    `ck_risk_events_ts_not_null`). Реестр держит, что на **каждом** конце (ряд и аргумент
    вызова) момент отказывает тремя словами, и что снятая ветвь текста красит батарею:
    тогда тег «текст вместо момента» ждёт `AS_TEXT`, а слой назовёт `NOT_DATETIME`
    (`ADR-110`).
    """
    assert len(set(МОМЕНТНЫЕ_ТОЧКИ_СЛОЯ)) == len(МОМЕНТНЫЕ_ТОЧКИ_СЛОЯ), "дубли тегов в реестре"
    for тег in МОМЕНТНЫЕ_ТОЧКИ_СЛОЯ:
        assert тег in CTOR2_OZHIDANIYA, f"тега нет среди отказов конструкторов: {тег}"
    слова_реестра = {CTOR2_OZHIDANIYA[тег][1] for тег in МОМЕНТНЫЕ_ТОЧКИ_СЛОЯ}
    assert слова_реестра == set(МОМЕНТНЫЕ_СЛОВА), sorted(слова_реестра ^ set(МОМЕНТНЫЕ_СЛОВА))
    чужие = {
        тег: слово
        for тег, (_род, слово) in CTOR2_OZHIDANIYA.items()
        if слово in МОМЕНТНЫЕ_СЛОВА and тег not in МОМЕНТНЫЕ_ТОЧКИ_СЛОЯ
    }
    assert not чужие, f"моментное слово вне реестра точек: {sorted(чужие.items())}"
    for сторона in ("RISK_ROW_MOMENT", "RISK_ARG_MOMENT"):
        имена = tuple(слово for слово in МОМЕНТНЫЕ_СЛОВА if слово.startswith(сторона))
        assert имена == (
            f"{сторона}_AS_TEXT",
            f"{сторона}_NOT_DATETIME",
            f"{сторона}_NOT_AWARE",
        ), имена
        for слово in имена:
            assert getattr(gate_model, слово) == слово, слово
            assert слово in gate_model.RISK_ALL_REFUSALS, слово
    точки_ряда = {т for т in МОМЕНТНЫЕ_ТОЧКИ_СЛОЯ if CTOR2_OZHIDANIYA[т][1].startswith("RISK_ROW")}
    точки_аргумента = {
        т for т in МОМЕНТНЫЕ_ТОЧКИ_СЛОЯ if CTOR2_OZHIDANIYA[т][1].startswith("RISK_ARG")
    }
    assert len(точки_ряда) >= 12, sorted(точки_ряда)
    assert len(точки_аргумента) >= 4, sorted(точки_аргумента)


def test_отказы_реестра_правил_названы_точным_текстом() -> None:
    with pytest.raises(RiskSetupError) as отклик:
        gate_codes.RiskRule(number=1, code="Q1", token="X", group="A", title="т")
    assert str(отклик.value) == "RISK_CODE_NOT_IN_REGISTRY: код Q1"
    with pytest.raises(RiskSetupError) as отклик:
        gate_codes.RiskRule(number=1, code="R01", token="X", group="Z", title="т")
    assert str(отклик.value) == "RISK_RULE_GROUP_UNKNOWN: Z"
    with pytest.raises(RiskSetupError) as отклик:
        gate_codes.RiskRule(number=1, code="R01", token="х", group="A", title="т")
    assert str(отклик.value) == "RISK_CODE_NOT_IN_REGISTRY: токен х"
    with pytest.raises(RiskSetupError) as отклик:
        gate_codes.RiskRule(number=1, code="R01", token="X", group="A", title=" ")
    assert str(отклик.value) == "RISK_CODE_NOT_IN_REGISTRY: название R01 пустое"
    with pytest.raises(RiskSetupError) as отклик:
        gate_codes.RiskRule(number=1, code="R012", token="X", group="A", title="т")
    assert str(отклик.value) == "RISK_CODE_NOT_IN_REGISTRY: код R012"


def test_находка_строка_результата_правила_не_охраняет_форму_ряда() -> None:
    """Названная граница головы: `RuleOutcome` не проверяет форму `readings`.

    Список вместо кортежа рядов доживает до атрибута — строка ниже закрепляет это
    как наблюдаемое поведение головы `ADR-102` (находка матрицы, закрытая словами,
    а не молчанием): ужесточение формы — отдельный срез носителя, не этот.
    """
    подсудимый: Any = ["не ряд"]
    итог = gate.RuleOutcome(gate.RULE_PASSED, "слово", подсудимый)
    assert [str(элемент) for элемент in итог.readings] == ["не ряд"]
    assert type(итог.readings).__name__ == "list"


# ── вторая волна: слова намерения, охраны одним знаком, полные тексты отказов,
#    счётцы синтетика, первый стоп, границы сверки рядов ────────────────────────

СЛОВА_НАМЕРЕНИЯ_ВТОРОЙ: Final = {
    # (состав намерения) -> точный кортеж слов разбора домена: у законного состава
    # слов нет, а `market` с ценой назван словом с самой ценой
    ("limit", "цена"): (),
    ("limit", "без цены"): ("намерение limit не несёт цены",),
    ("market", "без цены"): (),
    ("market", "цена"): ("намерение market несёт цену 300",),
}

ОТКАЗЫ_ВТОРОЙ_ВОЛНЫ: Final = {
    # вызов -> (род, полный текст отказа; не подстрока)
    "facts текст числа вместо строки": (
        "RiskDataError",
        "RISK_ROW_METRIC_KIND: contour_strategy ждёт непустую строку, получено int",
    ),
    "момент ряда строкой": (
        "RiskDataError",
        "RISK_ROW_MOMENT_AS_TEXT: тест",
    ),
    "момент ряда датой": (
        "RiskDataError",
        "RISK_ROW_MOMENT_NOT_DATETIME: тест (date)",
    ),
    "момент аргумента строкой": (
        "RiskSetupError",
        "RISK_ARG_MOMENT_AS_TEXT: тест",
    ),
    "момент аргумента датой": (
        "RiskSetupError",
        "RISK_ARG_MOMENT_NOT_DATETIME: тест (date)",
    ),
    "код правила None": ("RiskSetupError", "RISK_CODE_NOT_IN_REGISTRY: None"),
    "вердикт исхода вне домена": ("RiskSetupError", "RISK_ARG_VALUES_EMPTY: вердикт вне"),
    "причина отказа пробелом": (
        "RiskDataError",
        "RISK_ROW_TEXT_BLANK: отказ: причина короче 1",
    ),
    "известное значение пустое": ("RiskDataError", "RISK_ROW_TEXT_BLANK: тест короче 1"),
    "details события пустое": (
        "RiskDataError",
        "RISK_ROW_TEXT_BLANK: risk_events.details к короче 1",
    ),
    "снятие правила нулём": (
        "RiskSetupError",
        "RISK_RELAX_NOT_DISABLING: R13 max_spread_bps = 0 "
        "(ноль снимает правило, а понижать строгость — значит двигать границу)",
    ),
    "причина unmeasured пустая": (
        "RiskDataError",
        "RISK_ROW_TEXT_BLANK: equity: причина короче 1",
    ),
    "ключ ряда короче 2": (
        "RiskDataError",
        "RISK_ROW_TEXT_BLANK: ключ ряда лимита короче 2",
    ),
    "ключ карточки короче 2": (
        "RiskDataError",
        "RISK_ROW_TEXT_BLANK: ключ лимита короче 2",
    ),
}

СЧЕТЦЫ_СИНТЕТИКА: Final = {
    # имя счётца -> (функция счёта, закреплённое число снимка-тройки)
    "count_rules_evaluated": (gate_model.count_rules_evaluated, 3),
    "count_rules_passed": (gate_model.count_rules_passed, 1),
    "count_rules_not_applicable": (gate_model.count_rules_not_applicable, 1),
    "count_rules_unmeasured": (gate_model.count_rules_unmeasured, 1),
    "count_rules_failed": (gate_model.count_rules_failed, 0),
    "count_metrics_measured": (gate_model.count_metrics_measured, 1),
    "count_metrics_unmeasured": (gate_model.count_metrics_unmeasured, 1),
    "count_metrics_not_reached": (gate_model.count_metrics_not_reached, 1),
}

ОТРИЦАНИЯ_ВТОРОЙ: Final = (
    # (род отказа, проба конструктора) — односимвольный сосед проходит, пустое — нет
    (
        "MetricReading причина пробелом",
        RiskDataError,
        lambda: gate_model.MetricReading(
            name="equity", value=None, unit=gate_model.METRIC_UNMEASURED, reason=" "
        ),
    ),
    (
        "Denied причина пробелом",
        RiskDataError,
        lambda: gate_model.Denied(
            code="R34",
            reason=" ",
            risk_snapshot=gate.decide(rows.context()).risk_snapshot,
        ),
    ),
    (
        "require_known_value пустое",
        RiskDataError,
        lambda: gate_model.require_known_value("", allowed=("а",), where="тест", word="W"),
    ),
    (
        "details события пустое значение",
        RiskDataError,
        lambda: gate_model.RiskEventRow(
            ts=_СУТОК, scope="global", code="R34", message="р", details=MappingProxyType({"к": ""})
        ),
    ),
    (
        "RelaxationRecord ноль снимает правило",
        RiskSetupError,
        lambda: gate.RelaxationRecord(
            code="R13",
            limit_key="max_spread_bps",
            value=Decimal(0),
            totp_confirmed_twice=True,
            record=gate_model.RiskEventRow(ts=_СУТОК, scope="global", code="R13", message="р"),
            basis="т",
        ),
    ),
    (
        "LimitSpec ключ короче 2",
        RiskDataError,
        lambda: gate_limits.LimitSpec(
            key="z",
            unit="percent",
            core_default=None,
            operator_min=None,
            operator_max=None,
            basis="tz-6.5",
        ),
    ),
    (
        "LimitRow ключ короче 2",
        RiskDataError,
        lambda: gate_limits.LimitRow(key="z", value=Decimal(1), unit="bps"),
    ),
    (
        "LimitRow границы перевёрнуты ровно на один",
        RiskDataError,
        lambda: dataclasses.replace(
            next(r for r in rows.LIMIT_ROWS_GREEN if r.key == "max_spread_bps"),
            min_ok=Decimal(2),
            max_ok=Decimal(1),
        ),
    ),
)


def _синтетический_снимок() -> gate_model.RiskSnapshot:
    """Снимок из трёх рядов правил и трёх показателей разной судьбы."""
    ряд_измерен = gate_model.MetricReading(
        name="equity", value=Decimal(1), unit=gate_model.RISK_METRICS["equity"].unit
    )
    ряд_неизмерен = gate_model.MetricReading(
        name="requested_shares",
        value=None,
        unit=gate_model.METRIC_UNMEASURED,
        reason="а",
    )
    ряд_недостигнут = gate_model.MetricReading(
        name="active_orders_for_instrument",
        value=None,
        unit=gate_model.METRIC_NOT_REACHED,
        reason="а",
    )
    return gate_model.RiskSnapshot(
        readings={
            "equity": ряд_измерен,
            "requested_shares": ряд_неизмерен,
            "active_orders_for_instrument": ряд_недостигнут,
        },
        limits={},
        rule_verdicts=(
            gate_model.RuleVerdict(
                code="R01",
                metrics=("last_price",),
                verdict=gate_model.RULE_PASSED,
                reason="р",
            ),
            gate_model.RuleVerdict(
                code="R02",
                metrics=("last_price",),
                verdict=gate_model.RULE_UNMEASURED,
                reason="р",
            ),
            gate_model.RuleVerdict(
                code="R03",
                metrics=("last_price",),
                verdict=gate_model.RULE_NOT_APPLICABLE,
                reason="р",
            ),
        ),
    )


def test_слова_намерения_второй_пробы_домена_заперты() -> None:
    """Домен намерения: законный состав не назван ничем, `market` с ценой — слово
    с самой ценой; пустой кортеж первой строки и слово третьей держатся проверкой."""
    слова = {
        ("limit", "цена"): tuple(
            gate.intent_domain_problems(_намерение_вне_домена(order_type="limit"))
        ),
        ("market", "без цены"): tuple(
            gate.intent_domain_problems(
                _намерение_вне_домена(order_type="market", limit_price=None)
            )
        ),
        ("market", "цена"): tuple(
            gate.intent_domain_problems(_намерение_вне_домена(order_type="market"))
        ),
        ("limit", "без цены"): tuple(
            gate.intent_domain_problems(_намерение_вне_домена(order_type="limit", limit_price=None))
        ),
    }
    assert слова == СЛОВА_НАМЕРЕНИЯ_ВТОРОЙ


def test_охраны_одним_знаком_половинки_заперты_до_вердикта() -> None:
    """Каждая halves-охрана заперта парой: односимвольное значение проходит и
    доживает до поля, пустое/пробельное отвергнуто родом отказа до вердикта."""
    assert (
        gate_model.MetricReading(
            name="equity", value=None, unit=gate_model.METRIC_UNMEASURED, reason="а"
        ).reason
        == "а"
    )
    assert (
        gate_model.AppliedRelaxation(
            code="R13", limit_key="а", before=Decimal(5), after=Decimal(5)
        ).limit_key
        == "а"
    )
    assert gate_model.require_known_value("а", allowed=("а",), where="тест", word="W") == "а"
    событие = gate_model.RiskEventRow(
        ts=_СУТОК, scope="global", code="R34", message="р", details=MappingProxyType({"а": "б"})
    )
    assert dict(событие.details) == {"а": "б"}
    плотная = gate.decide(rows.context()).risk_snapshot
    assert gate_model.Denied(code="R34", reason="а", risk_snapshot=плотная).reason == "а"
    assert (
        gate_limits.LimitSpec(
            key="zz",
            unit="percent",
            core_default=None,
            operator_min=None,
            operator_max=None,
            basis="tz-6.5",
        ).key
        == "zz"
    )
    ряд = next(r for r in rows.LIMIT_ROWS_GREEN if r.key == "max_spread_bps")
    assert dataclasses.replace(ряд, min_ok=Decimal(1), max_ok=Decimal(1)).key == ("max_spread_bps")
    заметка = gate_limits.LimitNote("RISK_LIMIT_ROW_VALUE_UNDECLARED", "max_spread_bps", "а")
    assert заметка.detail == "а"
    assert dataclasses.replace(ряд, scope="user", ref_id="а").ref_id == "а"
    расслабление = gate.RelaxationRecord(
        code="R13",
        limit_key="max_spread_bps",
        value=Decimal(1),
        totp_confirmed_twice=True,
        record=gate_model.RiskEventRow(ts=_СУТОК, scope="global", code="R13", message="р"),
        basis="т",
    )
    assert расслабление.value == Decimal(1)
    факты = gate_model.RiskFacts(values={"equity": Decimal(1)})
    assert (факты.has("equity"), факты.has("margin_used")) == (True, False)

    for _, род, проба in ОТРИЦАНИЯ_ВТОРОЙ:
        with pytest.raises(род):
            проба()


def test_тексты_отказов_второй_волны_заперты_полностью() -> None:
    """Полные тексты отказов (не подстроки): перефразирование прозы отказа — это
    красный прогон, потому что проза тоже пин."""
    пустой_код: Any = None  # намеренно не str: отказ обязан быть до разбора
    вызовы: dict[str, Callable[[], object]] = {
        "facts текст числа вместо строки": lambda: gate_model.RiskFacts(
            values={"contour_strategy": 5}
        ),
        "момент ряда строкой": lambda: gate_model.require_row_moment("строка", where="тест"),
        "момент ряда датой": lambda: gate_model.require_row_moment(
            ПЛОХОЙ_МОМЕНТ_ДАТОЙ, where="тест"
        ),
        "момент аргумента строкой": lambda: gate_model.require_argument_moment(
            "строка", where="тест"
        ),
        "момент аргумента датой": lambda: gate_model.require_argument_moment(
            ПЛОХОЙ_МОМЕНТ_ДАТОЙ, where="тест"
        ),
        "код правила None": lambda: gate_codes.rule_by_code(пустой_код),
        "вердикт исхода вне домена": lambda: gate.RuleOutcome(verdict="вне", reason="р"),
        "причина отказа пробелом": lambda: gate_model.Denied(
            code="R34",
            reason=" ",
            risk_snapshot=gate.decide(rows.context()).risk_snapshot,
        ),
        "известное значение пустое": lambda: gate_model.require_known_value(
            "", allowed=("а",), where="тест", word="W"
        ),
        "details события пустое": lambda: gate_model.RiskEventRow(
            ts=_СУТОК, scope="global", code="R34", message="р", details=MappingProxyType({"к": ""})
        ),
        "снятие правила нулём": lambda: gate.RelaxationRecord(
            code="R13",
            limit_key="max_spread_bps",
            value=Decimal(0),
            totp_confirmed_twice=True,
            record=gate_model.RiskEventRow(ts=_СУТОК, scope="global", code="R13", message="р"),
            basis="т",
        ),
        "причина unmeasured пустая": lambda: gate_model.MetricReading(
            name="equity", value=None, unit=gate_model.METRIC_UNMEASURED, reason=""
        ),
        "ключ ряда короче 2": lambda: gate_limits.LimitRow(key="z", value=Decimal(1), unit="bps"),
        "ключ карточки короче 2": lambda: gate_limits.LimitSpec(
            key="z",
            unit="percent",
            core_default=None,
            operator_min=None,
            operator_max=None,
            basis="tz-6.5",
        ),
    }
    for имя, (имя_рода, текст) in ОТКАЗЫ_ВТОРОЙ_ВОЛНЫ.items():
        род = RiskDataError if имя_рода == "RiskDataError" else RiskSetupError
        with pytest.raises(род) as ловушка:
            вызовы[имя]()
        assert str(ловушка.value) == текст, имя

    карточка = gate_codes.rule_by_code("R07")
    assert (карточка.number, карточка.code) == (7, "R07")


def test_счётцы_синтетического_снимка_и_виды_обёрток_заперты() -> None:
    """Восемь счётцев пересчитаны на снимке-тройке; виды обёрток (tuple против
    mappingproxy) заперты типом, а не содержимым."""
    снимок = _синтетический_снимок()
    for имя, (счётц, ожидание) in СЧЕТЦЫ_СИНТЕТИКА.items():
        assert счётц(снимок) == ожидание, имя
    assert type(снимок.readings).__name__ == "mappingproxy"
    assert type(снимок.limits).__name__ == "mappingproxy"
    assert type(снимок.rule_verdicts).__name__ == "tuple"
    assert type(снимок.relaxations).__name__ == "tuple"
    факты = gate_model.RiskFacts(values={"equity": Decimal(1)})
    assert type(факты.values).__name__ == "mappingproxy"
    разбор = gate_limits.resolve_limits(rows.LIMIT_ROWS_GREEN)
    assert type(разбор.values).__name__ == "mappingproxy"
    assert type(разбор.notes).__name__ == "tuple"
    плотная = gate.decide(rows.context()).risk_snapshot
    assert type(плотная.rule_verdicts).__name__ == "tuple"
    assert type(плотная.relaxations).__name__ == "tuple"
    assert len(плотная.rule_verdicts) == 35


def test_первый_стоп_R01_заперт_кодом_причиной_и_счётцами() -> None:
    """Несовпадение контура — стоп на первом правиле: один ряд verdicts, один
    отказ, код и причина R07 закреплены, счётцы показывают остановку разбора."""
    решение = gate.decide(rows.context(credential_contour="production"))
    снимок = решение.risk_snapshot
    assert (решение.decision, решение.code) == ("denied", "R01")
    assert решение.reason == (
        "R01 контур стратегии paper не совпадает с контуром токена production"
    )
    assert gate_model.count_rules_evaluated(снимок) == 1
    assert gate_model.count_rules_failed(снимок) == 1
    assert gate_model.count_rules_passed(снимок) == 0
    assert gate_model.count_rules_unmeasured(снимок) == 0
    assert gate_model.count_rules_not_applicable(снимок) == 0
    assert len(снимок.rule_verdicts) == 1
    assert len(снимок.readings) == 57


def test_сверка_рядов_на_границе_потолка_двойников_и_разных_ссылок() -> None:
    """Граница коридора разрешена (ряд ровно на потолке — не выход), двойник
    тройки называется, пара разных `ref_id` двойником не считается."""
    на_потолке = gate_limits.LimitRow(key="max_position_pct", value=Decimal(10), unit="percent")
    разбор = gate_limits.resolve_limits((*rows.LIMIT_ROWS_GREEN, на_потолке))
    assert разбор.values["max_position_pct"] == Decimal(10)
    assert [n.key for n in разбор.notes if n.key == "max_position_pct"] == []

    двойник_а = gate_limits.LimitRow(
        key="max_position_pct",
        value=Decimal(9),
        unit="percent",
        scope="user",
        ref_id="u-1",
    )
    двойник_б = gate_limits.LimitRow(
        key="max_position_pct",
        value=Decimal(9),
        unit="percent",
        scope="user",
        ref_id="u-1",
    )
    разбор_двух = gate_limits.resolve_limits((*rows.LIMIT_ROWS_GREEN, двойник_а, двойник_б))
    двойники = [n.key for n in разбор_двух.notes if n.verdict == "RISK_ROW_LIMIT_DUPLICATE"]
    assert двойники == ["max_position_pct"]

    разные = gate_limits.LimitRow(
        key="max_position_pct",
        value=Decimal(9),
        unit="percent",
        scope="user",
        ref_id="u-2",
    )
    разбор_разных = gate_limits.resolve_limits((*rows.LIMIT_ROWS_GREEN, двойник_а, разные))
    assert [n.key for n in разбор_разных.notes if n.key == "max_position_pct"] == []


def test_нормализация_обёрток_конструктором_заперта_типом() -> None:
    """Конструкторы перекладывают вход в неизменяемые обёртки сами. Вызывающий слой
    (`decide`, `resolve_limits`) подаёт уже завёрнутые значения, и снятие шага
    перекладки снаружи не видно; проба обходит это конструктором с незавернутым
    входом — снятая перекладка красит пробу типом поля."""
    ряд = gate_model.RuleVerdict(
        code="R01",
        metrics=("last_price",),
        verdict=gate_model.RULE_PASSED,
        reason="р",
    )
    незавернутые_ряды: Any = [ряд]
    незавернутые_снятия: Any = []
    незавернутые_значения: Any = {"max_spread_bps": Decimal(3)}
    незавернутые_замечания: Any = []
    снимок = gate_model.RiskSnapshot(
        readings={},
        limits={},
        rule_verdicts=незавернутые_ряды,
        relaxations=незавернутые_снятия,
    )
    assert type(снимок.rule_verdicts).__name__ == "tuple"
    assert type(снимок.relaxations).__name__ == "tuple"
    assert type(снимок.readings).__name__ == "mappingproxy"
    assert type(снимок.limits).__name__ == "mappingproxy"
    свод = gate_limits.EffectiveLimits(values=незавернутые_значения, notes=незавернутые_замечания)
    assert type(свод.values).__name__ == "mappingproxy"
    assert type(свод.notes).__name__ == "tuple"
    assert свод.value_of("max_spread_bps") == Decimal(3)


def test_ряды_чтения_проб_r18_и_r24_заперты_значением_и_судьбой() -> None:
    """Чтение `margin_confirmation_recorded` заперто значением (переворот
    `is not` -> `is` меняет его), а чтение `max_slippage_bps_row` без ряда —
    судьбой `не_достигнут` с причиной (подмена `is` -> `is not` вносит туда
    пустое значение)."""
    запись = gate_model.RiskEventRow(
        ts=_СУТОК,
        scope="global",
        code=gate.MARGIN_CONFIRMATION_EVENT_CODE,
        message="р",
    )
    итог = gate.RULE_FUNCS["R18"](
        rows.context(
            intent=rows.intent(allow_margin=True),
            margin_flag_confirmed=True,
            margin_confirmation=запись,
            creates_uncovered_position=True,
        ),
        rows.limit_view(),
    )
    assert итог.verdict == "passed"
    assert итог.reason == "непокрытая позиция согласована флагом и записью risk_events"
    значения = {чтение.name: чтение.value for чтение in итог.readings}
    assert значения["margin_confirmation_recorded"] is True

    свод = rows.limit_view(
        rows=tuple(r for r in rows.LIMIT_ROWS_GREEN if r.key != "max_slippage_bps")
    )
    итог = gate.RULE_FUNCS["R24"](
        rows.context(intent=_намерение_вне_домена(order_type="market")), свод
    )
    судьбы = {чтение.name: (чтение.value, чтение.unit, чтение.reason) for чтение in итог.readings}
    assert судьбы["max_slippage_bps_row"] == (
        None,
        gate.METRIC_UNMEASURED,
        "ряда max_slippage_bps нет",
    )


def test_посылки_названных_эквивалентностей_заперты_каталогом() -> None:
    """Посылки четырёх названных зелёных рядов держатся каталогом, а не словами:
    у лимитов нет карточек с одной границей (`B032`), все пары окон расписания
    размера `GUARD_FIELD_PAIR_SIZE` (`B040`), у пределов `R21`/`R25` есть ядро
    значения по умолчанию — ветвь «предела нет» достижима только у ключей без
    ядра (`X065`/`X066`), а стоп-обход отмечает `не_достигнут` ненулевое число
    показателей (`N109`: значение `-1` по умолчанию под охраной `>= 0`)."""
    обоих = sum(
        1
        for spec in gate_limits.RISK_LIMIT_SPECS.values()
        if (spec.operator_min is None) == (spec.operator_max is None)
    )
    assert обоих == len(gate_limits.RISK_LIMIT_SPECS)
    размеры = {окно: len(пара) for окно, пара in gate.RISK_SESSION_WINDOW_PAIRS.items()}
    assert set(размеры.values()) == {gate.GUARD_FIELD_PAIR_SIZE}
    assert gate_limits.RISK_LIMIT_SPECS["max_active_orders_per_instrument"].core_default is not None
    assert gate_limits.RISK_LIMIT_SPECS["max_orders_per_min_per_strategy"].core_default is not None

    снятый = gate.decide(rows.context(credential_contour="production")).risk_snapshot
    отметки = [
        чтение for чтение in снятый.readings.values() if чтение.unit == gate.METRIC_NOT_REACHED
    ]
    assert len(отметки) > 0
    assert gate_model.count_metrics_not_reached(снятый) == len(отметки)
