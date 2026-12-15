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

import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from packages.risk_gate import checks as gate
from packages.risk_gate import codes as gate_codes
from packages.risk_gate import model as gate_model
from packages.risk_gate.checks import DecisionContext, _looks_decimal, _looks_moment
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
