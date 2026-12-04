"""Бюджет запросов к брокеру: token bucket на каждый лимит `TZ` §3.2 с запасом 20 %
(`REQ-broker-gateway-03`, `AC-broker-gateway-04`, `ADR-055`, задача `T-202`).

Слой отвечает на один вопрос: «разрешён ли этот унарный вызов прямо сейчас, и если нет — сколько
ждать», чтобы ни один будущий клиент не «пробивал» лимит брокера. Таблица лимитов живёт здесь и
сверяется с текстом `TZ` §3.2 контрактом `tests/contract/test_budget_limits.py` в обе стороны:
правки таблицы ТЗ обязана потребовать правку этого модуля, и наоборот.

Что закреплено этим модулем:

1. **Запас 20 % — одно число, а не набор подгонок.** `RESERVE_PERCENT` взят из текста
   `REQ-broker-gateway-03` («token bucket на каждый сервис с запасом 20% относительно таблиц
   выше»), и контракт читает это число из ТЗ. Разрешённая скорость `allowance_per_minute`
   считается целочисленной арифметикой (`limit * 80 // 100`), чтобы ни у одного ряда не появилось
   дробного порога, который расходится с табличным числом.
2. **Вместимость бакета = лимит минус разрешение, и это не «ещё одна настройка», а следствие.**
   Token bucket с скоростью `r = allowance/60` и вместимостью `c` пропускает не более
   `r·t + c` запросов в любом окне длины `t`. Чтобы при любой длине окна до 60 с включилось не
   больше табличного лимита `L`, нужно `c ≤ L − allowance`. Поэтому `burst_capacity` ровно
   `L − allowance` (те же 20 % запаса, второй раз). Мутация «вместимость = разрешение» ломает
   свойство «не пробивает лимит» в коротких окнах и ловится пробой.
3. **Иерархии из таблицы не выводится.** Строки «суммарно» — независимые бакеты наравне с
   остальными: в самой таблице «Orders (суммарно) 100» меньше суммы своих же методов
   (`PostOrder` 900 + `PostOrderAsync` 600 + `CancelOrder` 300 + `ReplaceOrder` 300 + `GetOrders`
   200), а «StopOrders 50» меньше, чем `GetStopOrders 60`. Родительский бакет, который был бы
   меньше дочернего, исполним быть не может, поэтому второй уровень здесь не изобретается:
   вызывающий слой потребляет ровно те бакеты, которые названы строкой ТЗ.
4. **Чтение «по 300» и чтение перечисления методов различаются.** Слово «по» в ячейке
   `CancelOrder` / `ReplaceOrder` — текстовое указание «каждому», поэтому это два бакета по 300.
   Строка `Instruments: Shares/Bonds/Options/Futures/Etfs/GetAssets` слова «по» не имеет и даёт
   **один** бакет на строку: брокер раздаёт 15 на метод или 15 на группу — таблица §3.2 (и
   `docs/research/01 §2`, где та же одна строка) этого не говорит, а выбор в пользу более строгого
   чтения назван в `ADR-055` и ведёт к тому, что мы троттлим строже брокера, а не мягче. Ослабить
   чтение можно только правкой ТЗ или записанным ответом брокера.
5. **Бакет по порогу IP держит тот же слой.** Проза §3.2: «жёсткий порог по IP — 1000
   запросов/мин (превышение → ошибка/блокировка)», и сумма табличных разрешений (3144/мин) этот
   порог превышает втрое, поэтому каждый унарный вызов потребляет ещё и бакет `ip_total`.
   Рекомендация «≤50 запросов/с» — 3000/мин, то есть **мягче** жёсткого порога, и связывающим
   числом является 1000; несогласованность двух чисел названа в `ADR-055`, а не сглажена.
6. **Исчерпание — ожидание, а не пробой.** `try_acquire` возвращает вердикт с `wait_seconds`;
   `acquire` ждёт и проверяет снова, а если ожидание длиннее края вызывающего — `BudgetExhausted`
   с причиной, краем и остатком. Разрешение никогда не выдаётся «в долг»: токены списываются только
   при разрешении, а стоимость больше вместимости бакета — дефект вызова (`BudgetParameterError`),
   потому что такой вызов не разрешится никогда.
7. **Очередь не гарантирует FIFO.** Ожидающий спит до своего слота и берёт токены при следующем
   разборе; строгую очередь по порядку вызовов дал бы `asyncio.Lock` на бакет, и он привязал бы
   бюджет к одному event loop. Порядок влияет на задержку, а не на лимит: «не пробить» держится
   списанием токенов, а не порядком. Это названная граница, а не недосмотр.
8. **Носитель бюджета — память одного процесса.** `REQ-broker-gateway-03` разрешает «общий для
   процессов через БД/память»; БД означает новую таблицу, то есть ревизию Alembic, а слот `0009`
   этим срезом не занимался (`ADR-051`: следующий слот сверяется с составом `credential_accounts`).
   Следствие названо прямо: бюджет одного процесса не видит остальные, и при двух процессах,
   которые обращаются к брокеру, их суммы могут превысить порог IP. Сегодня таких процессов ноль —
   клиента брокера в репозитории нет (`ADR-054`, позиция `docs/HANDOFF.md §4`), — и именно с ним
   связан вопрос об общем носителе.
9. **Метрики пишет этот слой.** `tbot_api_budget_remaining{service}` (ряд таблицы §12.2, позиция
   реестра `ADR-039`) и `tbot_api_budget_exhausted_total` (её называет `REQ-broker-gateway-03`, а
   таблицы §12.2 её не перечисляют — позиция `METRICS_OUTSIDE_12_2`). Семейства объявлены в
   `packages/common/metrics.py`, как и все остальные: в пакете брокера своей метрологии быть не
   может. Значение ряда остатка — токены бакета, а не проценты: сравнение с порогом `§12.4`
   «`tbot_api_budget_remaining < 10%`» без знания вместимости не выводится, и это расхождение
   названо позицией реестра.

Чего здесь сознательно нет (границы среза, а не недоделка):

- **клиента, транспортов и request-моделей** — `client.py`/`target.py` blocked позицией §4
  (`ADR-054`), и точка, где вызов был бы совершён, ещё не заведена;
- **ретраев и backoff'а** — `REQ-broker-gateway-05` (только идемпотентные read, 0.5→8 с, ≤4
  попыток, jitter) живёт у вызывающего слоя; бюджет отвечает на «когда можно следующий запрос», а
  не «сколько раз повторять отказ брокера». Разбор кодов брокера остаётся одной точкой —
  `classify_broker_fault` (`ADR-054`), и бюджет кодов §3.9 не знает;
- **`Nothing` для стратегий** — `AC-broker-gateway-04` называет его исходом стратегий, а стратегий
  в репозитории нет (`T-3xx`); здесь носитель причины — поля `BudgetExhausted` и `log_fields()`;
- **бюджета подписок и стримов** — `REQ-broker-gateway-04` (300 подписок / 32 соединения с
  резервом) относится к реестру `market-data` и задаче `T-205`;
- **счётчика `tbot_api_requests_total{service,method,kind}`** — ему нужна точка обращения и
  смысл метки `kind` для успешного вызова, которого ТЗ не задаёт (позиция реестра `ADR-039`);
- **журнала, БД, сети и метрик брокера кроме двух названных** — имён §8.7 этот срез не заводил.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from packages.common import metrics

#: Запас относительно таблицы §3.2 — одно число, прочитанное контрактом из ТЗ.
RESERVE_PERCENT: Final = 20
SECONDS_PER_MINUTE: Final = 60

#: Ключ бакета жёсткого порога по IP (`TZ` §3.2 проза). Он не строка таблицы, поэтому и имя
#: ключа отдельно: контракт сверяет его число с прозой раздела, а не с таблицей.
IP_SERVICE_KEY: Final = "ip_total"
IP_LIMIT_PER_MINUTE: Final = 1000
#: Рекомендация брокера «суммарно ≤50 запросов/с». Она мягче жёсткого порога (50·60 = 3000 в
#: минуту против 1000), поэтому связывающим числом является порог, а не рекомендация.
IP_RECOMMENDATION_PER_SECOND: Final = 50


@dataclass(frozen=True)
class BudgetLimit:
    """Один лимит таблицы §3.2 (или порога IP) и производные от него числа бюджета."""

    #: Имя бакета в коде: `service`-метка метрик и аргумент `try_acquire`.
    key: str
    #: Ячейка «Сервис/метод» таблицы §3.2 дословно (для бакета IP — проза раздела).
    row: str
    #: Ячейка «Лимит» той же строки дословно.
    cell: str
    #: Подпись числа внутри ячейки (`GetStopOrders`, `формирование отчётов`, `CancelOrder`);
    #: `None` — первое число строки, то есть лимит самой строки.
    label: str | None
    #: Лимит брокера, запросов в минуту, ровно как напечатано в ТЗ.
    limit_per_minute: int
    #: Разрешённая скорость: лимит за вычетом запаса 20 %.
    allowance_per_minute: int
    #: Потолок накопления бакета: `limit − allowance` (см. докстринг модуля, пункт 2).
    burst_capacity: int

    @property
    def refill_per_second(self) -> float:
        """Скорость пополнения бакета, токенов в секунду."""
        return self.allowance_per_minute / SECONDS_PER_MINUTE


def _limit(key: str, row: str, cell: str, label: str | None, limit_per_minute: int) -> BudgetLimit:
    """Построить один ряд бюджета из табличного числа.

    Арифметика целочисленная и одна на все строки: `allowance + burst_capacity` обязано в точности
    равняться табличному лимиту, поэтому дробного «запаса в 20 %» здесь не появляется.
    """
    allowance = limit_per_minute * (100 - RESERVE_PERCENT) // 100
    return BudgetLimit(
        key=key,
        row=row,
        cell=cell,
        label=label,
        limit_per_minute=limit_per_minute,
        allowance_per_minute=allowance,
        burst_capacity=limit_per_minute - allowance,
    )


#: Ровно строки таблицы `TZ` §3.2, ячейки — дословно. Порядок — порядок строк ТЗ.
TABLE_LIMITS: Final[tuple[BudgetLimit, ...]] = (
    _limit("instruments_total", "Instruments (суммарно)", "200", None, 200),
    _limit(
        "instruments_methods",
        "Instruments: `Shares/Bonds/Options/Futures/Etfs/GetAssets`",
        "15",
        None,
        15,
    ),
    _limit("users", "Users (счета, тариф, маржа)", "100", None, 100),
    _limit(
        "operations",
        "Operations (портфель, позиции, операции)",
        "200; формирование отчётов — 5",
        None,
        200,
    ),
    _limit(
        "operations_reports",
        "Operations (портфель, позиции, операции)",
        "200; формирование отчётов — 5",
        "формирование отчётов",
        5,
    ),
    _limit(
        "market_data",
        "MarketData (свечи, цены, стакан, статусы, индикаторы)",
        "600",
        None,
        600,
    ),
    _limit("stop_orders", "StopOrders", "50; `GetStopOrders` — 60", None, 50),
    _limit("get_stop_orders", "StopOrders", "50; `GetStopOrders` — 60", "GetStopOrders", 60),
    _limit("sandbox", "Sandbox", "200", None, 200),
    _limit("orders_total", "Orders (суммарно)", "100", None, 100),
    _limit("get_orders", "`GetOrders`", "200", None, 200),
    _limit("post_order", "`PostOrder`", "15/с (900/мин)", None, 900),
    _limit("post_order_async", "`PostOrderAsync`", "600", None, 600),
    _limit("cancel_order", "`CancelOrder` / `ReplaceOrder`", "по 300", "CancelOrder", 300),
    _limit("replace_order", "`CancelOrder` / `ReplaceOrder`", "по 300", "ReplaceOrder", 300),
    _limit("signals", "Signals", "100", None, 100),
)

#: Бакет жёсткого порога по IP из прозы §3.2. От табличных бакетов он отличается только
#: происхождением числа: механика та же, и каждый унарный вызов тратит ещё и его.
IP_LIMIT: Final[BudgetLimit] = _limit(
    IP_SERVICE_KEY,
    "проза §3.2: жёсткий порог по IP",
    "1000 запросов/мин",
    None,
    IP_LIMIT_PER_MINUTE,
)

#: Закрытый набор бакетов: нового бакета «по ходу дела» здесь не появится — имена вне набора
#: отказывают (`UnknownBudgetServiceError`), а контракт сверяет табличные строки с ТЗ.
LIMITS: Final[Mapping[str, BudgetLimit]] = MappingProxyType(
    {item.key: item for item in (*TABLE_LIMITS, IP_LIMIT)}
)


class BudgetError(Exception):
    """Правило бюджета не дало разрешения. Отказ брокера — не отказ бюджета.

    Родства с `BrokerError` (`ADR-054`) у этих отказов нет намеренно: `429` от брокера разбирает
    `classify_broker_fault`, а отказ собственного бюджета означает, что запрос до брокера не дошёл.
    """


class UnknownBudgetServiceError(BudgetError):
    """Бакет с таким именем не заведён: опечатка в коде или попытка завести лимит мимо ТЗ."""


class BudgetParameterError(BudgetError):
    """Дефект вызывающего слоя: стоимость больше вместимости бакета, отрицательный край ожидания."""


class BudgetExhausted(BudgetError):
    """Бюджет исчерпан, а ждать дольше края вызывающего нельзя (`AC-broker-gateway-04`).

    Поля — носитель причины: вызывающий слой (будущие стратегии `T-3xx`) превращает их в свой
    исход с объяснением, поэтому здесь есть и сколько ждать, и какой бакет держит, и остаток.
    """

    def __init__(
        self,
        *,
        service: str,
        blocked_by: str,
        cost: int,
        wait_seconds: float,
        ceiling_seconds: float,
        remaining: float,
        blocked_remaining: float,
    ) -> None:
        self._service = service
        self._blocked_by = blocked_by
        self._cost = cost
        self._wait_seconds = wait_seconds
        self._ceiling_seconds = ceiling_seconds
        self._remaining = remaining
        self._blocked_remaining = blocked_remaining
        super().__init__(
            f"бюджет запросов исчерпан: бакет {blocked_by} держит вызов {service}, следующий слот "
            f"через {wait_seconds:.3f} с, а край ожидания — {ceiling_seconds:.3f} с"
        )

    @property
    def service(self) -> str:
        """Запрошенный бакет сервиса (`ip_total` — это бакет порога по IP)."""
        return self._service

    @property
    def blocked_by(self) -> str:
        """Какой бакет держит вызов: свой сервис или `ip_total`."""
        return self._blocked_by

    @property
    def cost(self) -> int:
        return self._cost

    @property
    def wait_seconds(self) -> float:
        """Сколько пришлось бы ждать этого разрешения."""
        return self._wait_seconds

    @property
    def ceiling_seconds(self) -> float:
        """Край ожидания, который задал вызывающий слой."""
        return self._ceiling_seconds

    @property
    def remaining(self) -> float:
        """Остаток токенов в бакете запрошенного сервиса на момент отказа."""
        return self._remaining

    @property
    def blocked_remaining(self) -> float:
        """Остаток бакета-держателя (`service` или `ip_total`): у отказа по порогу IP сервисный
        бакет может быть полон, и это надо называть числом, а не догадкой."""
        return self._blocked_remaining

    def log_fields(self) -> dict[str, str | int | float]:
        """Нагрузка для структурированного лога (`TZ` §12.1): только числа и имена бакетов."""
        return {
            "budget_service": self._service,
            "budget_blocked_by": self._blocked_by,
            "budget_cost": self._cost,
            "budget_wait_seconds": round(self._wait_seconds, 3),
            "budget_ceiling_seconds": round(self._ceiling_seconds, 3),
            "budget_remaining": round(self._remaining, 3),
            "budget_blocked_remaining": round(self._blocked_remaining, 3),
        }

    def __repr__(self) -> str:
        return (
            f"BudgetExhausted(service={self._service!r}, blocked_by={self._blocked_by!r}, "
            f"cost={self._cost!r}, "
            f"wait_seconds={self._wait_seconds!r}, ceiling_seconds={self._ceiling_seconds!r}, "
            f"remaining={self._remaining!r}, blocked_remaining={self._blocked_remaining!r})"
        )


@dataclass(frozen=True)
class BudgetAttempt:
    """Вердикт попытки: разрешён ли вызов сейчас, а если нет — сколько ждать и кто держит."""

    service: str
    granted: bool
    cost: int
    #: Токены в бакете сервиса после вердикта (у отказа — без изменений).
    remaining: float
    #: 0 у разрешения; для отказа — время до следующего слота этого бакета.
    wait_seconds: float
    #: `None` у разрешения, иначе имя бакета, который держит (`service` или `ip_total`).
    blocked_by: str | None
    #: Токены бакета-держателя: у разрешения — 0, при отказе по `ip_total` сервисный бакет
    #: может оказаться полным, и держать это надо числом, а не выводом из имени держателя.
    blocked_remaining: float
    limit_per_minute: int
    allowance_per_minute: int
    burst_capacity: int


class RequestBudget:
    """Бакеты одного процесса: по одному на строку таблицы §3.2 плюс бакет порога по IP.

    Время — монотонное (`now`), ожидание — инъекцией (`sleep`): минуты брокера считаются
    интервалами, а не датами, и тот же код обязан исполняться в тестах без реальных минут.
    Учёт идёт под одним замком и без точек ожидания внутри замка, поэтому две нити не могут
    выдать разрешение на одни и те же токены; между `try_acquire` и сетевым вызовом замка нет —
    счёт идёт по разрешениям, а не по завершённым ответам.
    """

    def __init__(
        self,
        *,
        now: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        moment = now()
        self._now = now
        self._sleep = sleep
        self._lock = threading.Lock()
        self._tokens: dict[str, float] = {
            key: float(item.burst_capacity) for key, item in LIMITS.items()
        }
        self._updated: dict[str, float] = {key: moment for key in LIMITS}

    def limit(self, service: str) -> BudgetLimit:
        """Закрытый перечень бакетов: имя вне набора — отказ, а не новый бакет."""
        if service not in LIMITS:
            raise UnknownBudgetServiceError(
                f"бакета {service!r} нет: имена даёт таблица `TZ` §3.2, новый лимит — её правка"
            )
        return LIMITS[service]

    def remaining(self, service: str) -> float:
        """Токены бакета с учётом прошедшего времени (ничего не списывает)."""
        limit = self.limit(service)
        with self._lock:
            return self._refill(limit, self._now())

    def try_acquire(self, service: str, *, cost: int = 1) -> BudgetAttempt:
        """Попытка разрешить вызов сейчас: вердикт всегда возвращается, ожидания нет.

        Вердикт «жди» — это и есть очередь: вызывающий слой ставит себя сам на `wait_seconds`
        (`apps/jobs` зовёт так, `engine` — через `acquire`), а не просит токены в долг.
        """
        limit = self.limit(service)
        _check_cost(cost, limit)
        with self._lock:
            attempt = self._attempt(limit, cost, self._now())
        if not attempt.granted:
            _note_exhaustion(attempt)
        return attempt

    async def acquire(
        self,
        service: str,
        *,
        cost: int = 1,
        max_wait_seconds: float,
    ) -> BudgetAttempt:
        """Разрешение с ожиданием: сон до своего слота и повторная проверка.

        `max_wait_seconds` обязан назвать вызывающий слой: молчаливого ожидания «сколько придётся»
        в этом слое нет, а за краем — `BudgetExhausted` с причиной вместо зависшего вызова.
        """
        limit = self.limit(service)
        _check_cost(cost, limit)
        if max_wait_seconds < 0:
            raise BudgetParameterError(
                f"край ожидания не может быть отрицательным: {max_wait_seconds}"
            )
        deadline = self._now() + max_wait_seconds
        while True:
            with self._lock:
                attempt = self._attempt(limit, cost, self._now())
            if attempt.granted:
                return attempt
            # Событие считается по проверке, которой бакет не дал разрешения сразу. Цикл спит ровно
            # до своего слота (`wait_seconds`), поэтому на обычное обращение актора приходится одно
            # событие, а не число итераций цикла.
            _note_exhaustion(attempt)
            if attempt.wait_seconds > deadline - self._now():
                raise BudgetExhausted(
                    service=service,
                    blocked_by=attempt.blocked_by or service,
                    cost=cost,
                    wait_seconds=attempt.wait_seconds,
                    ceiling_seconds=max_wait_seconds,
                    remaining=attempt.remaining,
                    blocked_remaining=attempt.blocked_remaining,
                )
            await self._sleep(attempt.wait_seconds)

    def publish_remaining(self) -> None:
        """Выложить остаток всех бакетов одним снимком.

        Нужен процессу-носителю: бакеты стартуют полными (вместимость = запас 20 %), и ряд
        «остаток бюджета» обязан существовать до первого обращения к брокеру, иначе правило
        `§12.4` не отличит «бюджет пуст» от «ряда нет» (`ADR-039` п. 3 про тот же приём).
        """
        moment = self._now()
        with self._lock:
            for key, item in LIMITS.items():
                metrics.set_budget_remaining(service=key, tokens=self._refill(item, moment))

    def _refill(self, limit: BudgetLimit, moment: float) -> float:
        """Пополнить бакет прошедшим временем; накопление сверх вместимости запрещено."""
        key = limit.key
        elapsed = moment - self._updated[key]
        if elapsed <= 0:
            return self._tokens[key]
        self._updated[key] = moment
        refilled = self._tokens[key] + elapsed * limit.refill_per_second
        self._tokens[key] = (
            float(limit.burst_capacity) if refilled > limit.burst_capacity else refilled
        )
        return self._tokens[key]

    def _attempt(self, limit: BudgetLimit, cost: int, moment: float) -> BudgetAttempt:
        """Атомарный разбор пары бакетов: сервис и порог IP (или один, если сервис — это IP).

        Разрешение даётся только когда оба бакета позволяют сразу; списание идёт по обоим, «частично
        разрешённого» вызова нет. Отказ ничего не списывает, иначе отказавший вызов отнял бы бюджет
        у разрешённого. Событие исчерпания считает вызывающий слой (`_note_exhaustion`): здесь
        только разбор под замком.
        """
        pair = (limit,) if limit.key == IP_SERVICE_KEY else (limit, LIMITS[IP_SERVICE_KEY])
        waits: dict[str, float] = {}
        for item in pair:
            tokens = self._refill(item, moment)
            need = cost - tokens
            waits[item.key] = 0.0 if need <= 0.0 else need / item.refill_per_second
        blocked_by = max(pair, key=lambda item: waits[item.key]).key
        granted = waits[blocked_by] <= 0.0
        if granted:
            for item in pair:
                self._tokens[item.key] -= cost
        for item in pair:
            metrics.set_budget_remaining(service=item.key, tokens=self._tokens[item.key])
        return BudgetAttempt(
            service=limit.key,
            granted=granted,
            cost=cost,
            remaining=self._tokens[limit.key],
            wait_seconds=0.0 if granted else waits[blocked_by],
            blocked_by=None if granted else blocked_by,
            blocked_remaining=0.0 if granted else self._tokens[blocked_by],
            limit_per_minute=limit.limit_per_minute,
            allowance_per_minute=limit.allowance_per_minute,
            burst_capacity=limit.burst_capacity,
        )


def _note_exhaustion(attempt: BudgetAttempt) -> None:
    """Одно событие «бакет не дал разрешения сразу» на проверку (`REQ-broker-gateway-03`).

    Метку держит бакет-держатель: при пустом пороге IP отказывает он, и по метке видно, какой бакет
    держит отказ — сервис или `ip_total`. Считает вызывающий слой, а не `_attempt`: метрология не
    входит в критическую секцию, а цикл ожидания спит ровно до слота, поэтому ряд не растёт от
    числа итераций.
    """
    metrics.record_budget_exhaustion(service=attempt.blocked_by or attempt.service)


def _check_cost(cost: int, limit: BudgetLimit) -> None:
    """Стоимость вызова обязана помещаться в бакет.

    `cost > burst_capacity` — вызов, который не разрешится никогда: токены накапливаются только до
    вместимости. Молча ждать его вечно хуже, чем сказать о дефекте сразу.
    """
    if isinstance(cost, bool) or not isinstance(cost, int):
        raise BudgetParameterError(
            f"стоимость вызова cost={cost!r} обязана быть целым числом токенов: дробного токена "
            "бакет не выдаёт, а нечисловая стоимость считалась бы частично разрешённым вызовом"
        )
    if cost <= 0:
        raise BudgetParameterError(
            f"стоимость вызова cost={cost} должна быть положительной: вызов нулевой стоимости "
            "не тратил бы бюджет ни у кого"
        )
    if cost > limit.burst_capacity:
        raise BudgetParameterError(
            f"стоимость {cost} больше вместимости бакета {limit.key} ({limit.burst_capacity} "
            "токена): такой вызов не разрешится никогда — просить по одному токену"
        )
