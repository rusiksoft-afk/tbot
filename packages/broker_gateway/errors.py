"""Единая классификация отказов брокера: `BrokerError` и закрытые таблицы разбора
(`TZ` §3.9, `REQ-broker-gateway-06`, `ADR-054`, задача `T-201` срез `R1`).

Слой отвечает на один вопрос: во что превращается отказ, полученный от брокера по любому из
транспортов, чтобы ни один вызывающий слой не разбирал коды по-своему. Отсюда и форма: одно имя
исключения, пять полей из §3.9 и два закрытых справочника «код → `kind`» — по одному на транспорт.

Что закреплено этим модулем:

1. **`kind` — ровно восемь значений §3.9.** Ни «unknown», ни «прочее», ни «прочие сетевые»:
   закрытый набор держится и типом (`ErrorKind`), и проверкой на конструкторе, и контрактом,
   который сверяет его с текстом `REQ-broker-gateway-06`.
2. **Таблица кодов выведена из ТЗ, а не из фантазии о брокере.** HTTP-строки — перечень §3.9
   (`415` отнесён к валидации по §7.2 п. 4, где «400/415» названы одной веткой). gRPC-коды —
   замкнутый набор спецификации 1…16, развёрнутый в те же `kind` по штатному соответствию
   (`INVALID_ARGUMENT`↔400, `UNAUTHENTICATED`↔401, `PERMISSION_DENIED`↔403, `NOT_FOUND`↔404,
   `DEADLINE_EXCEEDED`↔408, `RESOURCE_EXHAUSTED`↔429, `INTERNAL`↔500, `UNIMPLEMENTED`↔501,
   `UNAVAILABLE`↔обрыв/503). Таблицы закрыты с двух сторон и reads-only: правка одной строки
   требует правки контракта, а не «тихого дополнения».
3. **Асимметрия отказа при коде вне перечня.** Для HTTP ветка консервативная: `kind = server`
   с сохранённым `code` — промежуточный прокси (Caddy, балансировщик) вправе выдать код, которого
   §3.9 не перечисляет (например `502`), и ронять контур из-за этого хуже, чем отличить его по
   `code`. Для gRPC так поступить нельзя: набор кодов замкнут спецификацией, и число вне набора
   означает дефект мока или обёртки, а не «ещё одну серверную ветку» — слой отказывает.
4. **`retryable` и `mutation_safe` — следствия `kind`, а не отдельные догадки.** `retryable`
   означает «повтор идемпотентного read-метода разрешён» (§3.9: 400 — «не ретраить», 401/403/404 —
   стоп/обновление каталога, 429 — backoff, 408/5xx/обрыв — деградация); автоповтор мутаций
   запрещён `REQ-broker-gateway-05`, и счёт попыток здесь не живёт. `mutation_safe` означает
   «отказ доказывает, что мутация не была принята»: набор `false` — ровно перечень §7.2 п. 8
   (`408/500/501/503/504` и сетевые обрывы → `unknown` → разбор §7.4), потому что всем остальным
   кодам §7.2 пп. 4–7 уже назначен исход, в котором `unknown` нет.
5. **Текст отказа брокера — вход классификации, а не её выход.** `BrokerFault.detail` читается
   вызывающим слоем (для `order_attempts` из §7.2 п. 5), но в `BrokerError` не попадает и в
   `str`/`repr`/`log_fields()` не печатается: текст отказа — законный путь утечки значения
   (`ADR-043` п. 10, `check_error` из §4.2), а маскирование логов — последняя линия, не первая.
   Разбор кода `detail` не читает вообще.
6. **Успешный код не превращается в ошибку.** `gRPC 0` и `HTTP < 400` — отказ слоя
   (`BrokerFaultNotAnError`), а не «ещё одна ветка»: дефект вызывающего кода должен быть слышен.

Чего здесь сознательно нет (это границы среза, а не недоделка):

- **`client.py` и `target.py`, request-моделей и contract-тестов на gRPC-моке нет**: `REQ-broker-gateway-01`
  требует официальную библиотеку `t-tech-investments` с импортами `t_tech.invest.grpc`, а это
  новая зависимость (и транзитивно `grpcio`) плюс новый исходящий адрес индекса вендора —
  стоп-точка `TZ` §15.1 «новая зависимость» и «изменение перечня разрешённых исходящих адресов».
  Замер 2026-12-05: в PyPI проекта с релизами нет (`simple`-индекс отдаёт проект с нулём файлов,
  `pip index versions` — «no matching distribution»), источник — индекс вендора, указанный в
  `docs/research/01 §6`. Основание и данные для решения — позиция `docs/HANDOFF.md §4`; без него
  ни один `AsyncClient` в репозитории не появляется, и писать «свой gRPC-слой» или «свой REST-слой»
  значило бы расходиться с `REQ-broker-gateway-01` и с TLS-требованием `REQ-broker-gateway-02` (`AC-broker-gateway-02`).
- **метрик и записей журнала этот слой не производит.** `tbot_api_errors_total{kind,contour}` из
  §12.2 остаётся строкой реестра `ADR-039` со статусом «нет источника» и владельцем `T-201`/`T-207`,
  новых имён `audit_log` (§8.7, `ADR-025`) срез не заводил. «Ни одна ветка не должна съедать ошибку
  молча» (§3.9) держится здесь двумя вещами: классификация не возвращает «успешный» вердикт об
  отказе, а `log_fields()` — единственная безопасная нагрузка для будущей записи. Счётчик попыток и
  очередь с backoff — `REQ-broker-gateway-05` и `T-202`, протокол `unknown` — `T-306`.
- **проверки TLS и состава образа** (`REQ-broker-gateway-02`, `AC-broker-gateway-02`), бюджета (`T-202`) и
  разбора карточки инструмента (`T-203`) — к этому срезу отношения не имеют.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final, Literal

# ───────────────────────── закрытый набор значений `kind` (§3.9) ─────────────────────────
type BrokerTransport = Literal["http", "grpc"]
type ErrorKind = Literal[
    "validation",
    "auth",
    "permission",
    "not_found",
    "timeout",
    "rate_limited",
    "server",
    "transport",
]

#: Ровно восемь значений из скобки `REQ-broker-gateway-06`. Контракт сверяет их с текстом ТЗ.
ERROR_KINDS: Final[frozenset[str]] = frozenset(
    {
        "validation",
        "auth",
        "permission",
        "not_found",
        "timeout",
        "rate_limited",
        "server",
        "transport",
    }
)

TRANSPORTS: Final[frozenset[str]] = frozenset({"http", "grpc"})

#: Коды, повтор которых идемпотентного read-метода разрешён (`REQ-05` держит автоповтор
#: под запретом для мутаций, поэтому поле отвечает на «можно ли повторять вообще», а не «насколько
#: быстро»: числа backoff и потолок попыток живут у вызывающего слоя).
RETRYABLE_KINDS: Final[frozenset[str]] = frozenset(
    {"timeout", "rate_limited", "server", "transport"}
)

#: Коды, при которых исход мутации не известен: перечень §7.2 п. 8 (`408/500/501/503/504`
#: и сетевые обрывы → состояние `unknown` → сверка §7.4). Все остальные коды §3.9 имеют в §7.2
#: пп. 4–7 собственный исход без `unknown`, поэтому их отказ доказывает непринятие заявки.
MUTATION_UNSAFE_KINDS: Final[frozenset[str]] = frozenset({"timeout", "server", "transport"})

# ───────────────────────── коды HTTP: перечень §3.9 ─────────────────────────
_HTTP_STATUS_KINDS: Final[dict[int, ErrorKind]] = {
    400: "validation",  # §3.9 «валидация — не ретраить, фиксировать баг»
    401: "auth",  # §3.9 «токен — остановить стратегии контура»
    403: "permission",  # §3.9 «нет прав — остановить стратегию по счёту»
    404: "not_found",  # §3.9 «инструмент/счёт — обновить каталог»
    408: "timeout",  # §3.9 «таймаут — режим неопределённости для мутаций»
    415: "validation",  # §7.2 п. 4 называет «400/415» одной веткой валидации
    429: "rate_limited",  # §3.9 «исчерпан бюджет — backoff и сигнализация»
    500: "server",
    501: "server",
    503: "server",
    504: "server",  # §3.9 «500/501/503/504 — брокер, деградация» (§2.6)
}

#: Только для чтения: правка справочника на месте (`HTTP_STATUS_KINDS[599] = "server"`) отказывает,
#: поэтому «дополнить таблицу по ходу дела» невозможно — только правкой этого файла и контракта.
HTTP_STATUS_KINDS: Final[Mapping[int, ErrorKind]] = MappingProxyType(_HTTP_STATUS_KINDS)

# ─────────────── коды gRPC: замкнутый набор спецификации 1…16, свернут в те же `kind` ───────────────
_GRPC_STATUS_NAMES: Final[dict[int, str]] = {
    1: "CANCELLED",
    2: "UNKNOWN",
    3: "INVALID_ARGUMENT",
    4: "DEADLINE_EXCEEDED",
    5: "NOT_FOUND",
    6: "ALREADY_EXISTS",
    7: "PERMISSION_DENIED",
    8: "RESOURCE_EXHAUSTED",
    9: "FAILED_PRECONDITION",
    10: "ABORTED",
    11: "OUT_OF_RANGE",
    12: "UNIMPLEMENTED",
    13: "INTERNAL",
    14: "UNAVAILABLE",
    15: "DATA_LOSS",
    16: "UNAUTHENTICATED",
}

# Строка `14` (UNAVAILABLE): gRPC не различает HTTP-503 и обрыв сокета — оба кода приходят как
# UNAVAILABLE, поэтому поведение у них одно (повтор чтения разрешён, исход мутации не известен),
# а метке присвоено транспортное значение: транспорт в этой ветке брокер не подтвердил.
_GRPC_STATUS_KINDS: Final[dict[int, ErrorKind]] = {
    1: "transport",  # отмена на нашей стороне/обрыв стрима: исход мутации не известен
    2: "server",  # UNKNOWN — сервер упал там, где не смог описать отказ
    3: "validation",  # ↔ 400
    4: "timeout",  # ↔ 408
    5: "not_found",  # ↔ 404
    6: "validation",  # повтор с тем же клиентским ключом (§3.3, `REQ-order-executor-01`)
    7: "permission",  # ↔ 403
    8: "rate_limited",  # ↔ 429
    9: "validation",  # отказ по предпосылке вызова, а не по сети
    10: "server",  # конфликт параллельности: повтор идемпотентного чтения разрешён
    11: "validation",  # окно запроса вне границ §3.7 (например глубина свечей)
    12: "server",  # ↔ 501
    13: "server",  # ↔ 500
    14: "transport",  # ↔ 503 или обрыв: см. пояснение перед таблицей
    15: "server",
    16: "auth",  # ↔ 401
}

GRPC_STATUS_NAMES: Final[Mapping[int, str]] = MappingProxyType(_GRPC_STATUS_NAMES)
GRPC_STATUS_KINDS: Final[Mapping[int, ErrorKind]] = MappingProxyType(_GRPC_STATUS_KINDS)

#: Успешные коды: они не обязаны быть ошибкой, и подставлять под них `BrokerError` нельзя.
GRPC_OK_STATUS: Final = 0
HTTP_ERROR_MIN_STATUS: Final = 400

#: `request_id` — единственный текст из ответа, который слой сохраняет. Потолок и алфавит нужны
# из-за записей журнала: значение приходит от чужой стороны, а перевод строки или кавычка в полях
# ломают JSON-выгрузку и открывают путь к подстановке в маскирование (`ADR-019`, §8.6).
REQUEST_ID_MAX_CHARS: Final = 64
_REQUEST_ID_ALLOWED: Final[frozenset[str]] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
)

#: Значение поля `code`, когда HTTP-код вне перечня §3.9: evidence сохраняется в `code`, а ветка
# выбирается консервативная (повтор для чтения разрешён, исход мутации не известен).
FALLBACK_HTTP_KIND: Final[ErrorKind] = "server"


class BrokerClassificationError(ValueError):
    """Отказ самого слоя классификации: вход не похож на отказ брокера.

    Это не `BrokerError`: такой отказ означает дефект вызывающего кода, мока или обёртки, а не
    ответ брокера, и путать их нельзя (§3.9 требует различать отказы брокера, а не изобретать
    девятый случай).
    """


class UnknownBrokerTransportError(BrokerClassificationError):
    """Транспорт вне закрытого набора: слой не знает, какой справочник кодов применять."""


class BrokerFaultNotAnError(BrokerClassificationError):
    """Во вход подан успешный код: успешный ответ отказом не становится."""


class UnknownBrokerStatusError(BrokerClassificationError):
    """Числовой код gRPC вне замкнутого набора спецификации — дефект мока или обёртки."""


class BrokerStatusNameMismatch(BrokerClassificationError):
    """Пара «числовой код gRPC / имя кода» расходится с эталоном.

    Расхождение ловится до разбора: mock-сервер или чужая обёртка с перепутанными именами давали
    бы верный `kind` при неверном коде, и приёмка «все коды ошибок» была бы формально пройдена.
    """


class BrokerError(Exception):
    """Отказ брокера в форме `REQ-broker-gateway-06`: пять полей и ничего лишнего.

    Ни одно поле не хранит текст отказа, поэтому `str`, `repr` и `log_fields()` безопасны по
    построению, а не благодаря маскированию логов.
    """

    def __init__(
        self,
        *,
        kind: ErrorKind,
        code: str,
        request_id: str | None,
        retryable: bool,
        mutation_safe: bool,
    ) -> None:
        if kind not in ERROR_KINDS:
            raise BrokerClassificationError(f"`kind` вне закрытого набора §3.9: {kind!r}")
        if not code or any(char not in _REQUEST_ID_ALLOWED for char in code):
            # `code` — короткий маркер («429», «RESOURCE_EXHAUSTED»): текст отказа в нём не живёт.
            raise BrokerClassificationError(
                f"`code` должен быть коротким маркером из букв, цифр, «-» и «_»: {len(code)} знаков"
            )
        self._kind: ErrorKind = kind
        self._code: str = code
        self._request_id: str | None = request_id
        self._retryable: bool = retryable
        self._mutation_safe: bool = mutation_safe
        super().__init__(
            f"отказ брокера: kind={kind} code={code} request_id={request_id or 'нет'} "
            f"retryable={retryable} mutation_safe={mutation_safe}"
        )

    @property
    def kind(self) -> ErrorKind:
        """Одно из восьми значений §3.9."""
        return self._kind

    @property
    def code(self) -> str:
        """Доказательство: HTTP-код числом в тексте или каноническое имя кода gRPC."""
        return self._code

    @property
    def request_id(self) -> str | None:
        """Идентификатор запроса у брокера, если слой его получил и он прошёл гигиену."""
        return self._request_id

    @property
    def retryable(self) -> bool:
        """Повтор идемпотентного read-метода разрешён (`REQ-05`), но не мутации."""
        return self._retryable

    @property
    def mutation_safe(self) -> bool:
        """`False` — исход мутации не известен: нужен разбор §7.4, а не повтор."""
        return self._mutation_safe

    def log_fields(self) -> dict[str, str | bool | None]:
        """Единственная безопасная нагрузка для записи журнала и лога (§12.1, §8.6).

        Значений секрета и текста отказа здесь нет; имена полей совпадают с полями §3.9, чтобы
        будущая приёмка читала те же слова, что и контракт.
        """
        return {
            "kind": self._kind,
            "code": self._code,
            "request_id": self._request_id,
            "retryable": self._retryable,
            "mutation_safe": self._mutation_safe,
        }

    def __repr__(self) -> str:
        return (
            f"BrokerError(kind={self._kind!r}, code={self._code!r}, "
            f"request_id={self._request_id!r}, retryable={self._retryable!r}, "
            f"mutation_safe={self._mutation_safe!r})"
        )


class BrokerFault:
    """Что осталось от вызова брокера до классификации.

    `transport` намеренно объявлен строкой, а не `BrokerTransport`: значение приходит от чужой
    стороны (обёртка, mock, будущий SDK), и «неизвестный транспорт» обязан быть отказом времени
    выполнения, а не обещанием аннотации. `detail` — текст отказа: он остаётся у вызывающего слоя
    (§7.2 п. 5 требует сохранять сырой ответ), в разбор не читается и в `BrokerError` не попадает.
    """

    __slots__ = ("detail", "request_id", "status", "status_name", "transport")

    def __init__(
        self,
        *,
        transport: str,
        status: int,
        status_name: str | None = None,
        request_id: str | None = None,
        detail: str | None = None,
    ) -> None:
        self.transport = transport
        self.status = status
        self.status_name = status_name
        self.request_id = request_id
        self.detail = detail

    def __repr__(self) -> str:
        # текста отказа здесь тоже нет: `repr` попадает в трассировки и в отладочные выгрузки.
        return (
            f"BrokerFault(transport={self.transport!r}, status={self.status!r}, "
            f"status_name={self.status_name!r}, request_id={self.request_id!r}, "
            f"detail={'есть' if self.detail is not None else 'нет'})"
        )


def _clean_request_id(value: str | None) -> str | None:
    """`request_id` сохраняется только короткий и без знаков пунктуации.

    Значение приходит из заголовка/трейлера ответа брокера. Перевод строки, кавычка или длинный
    текст в полях записи ломают JSON-выгрузку и маскирование, а форма идентификатора (§3.3, §4.2)
    укладывается в набор букв, цифр, «-» и «_»: всё остальное слой не сохраняет, отказывать из-за
    чужого заголовка — значит ронять контур из-за косметики.
    """
    if value is None:
        return None
    candidate = value.strip()
    if not candidate or len(candidate) > REQUEST_ID_MAX_CHARS:
        return None
    if not _REQUEST_ID_ALLOWED.issuperset(candidate):
        return None
    return candidate


def classify_broker_fault(fault: BrokerFault) -> BrokerError:
    """Превращает отказ брокера в `BrokerError`; вход, не являющийся отказом, отвергает.

    Единственная точка разбора: у правила один владелец, и второй ветки «разобрать код по-своему»
    в репозитории не появится.
    """
    if fault.transport not in TRANSPORTS:
        raise UnknownBrokerTransportError(
            f"транспорт вне закрытого набора {sorted(TRANSPORTS)}: {fault.transport!r}"
        )

    if fault.transport == "grpc":
        if fault.status == GRPC_OK_STATUS:
            raise BrokerFaultNotAnError("код gRPC 0 (OK) не является отказом брокера")
        if fault.status not in _GRPC_STATUS_KINDS:
            raise UnknownBrokerStatusError(
                f"код gRPC {fault.status} вне замкнутого набора спецификации 1…16"
            )
        kind: ErrorKind = _GRPC_STATUS_KINDS[fault.status]
        code = _GRPC_STATUS_NAMES[fault.status]
        if fault.status_name is not None and fault.status_name != code:
            raise BrokerStatusNameMismatch(
                f"код gRPC {fault.status} назван {fault.status_name!r}, эталон — {code!r}"
            )
    else:
        if fault.status < HTTP_ERROR_MIN_STATUS:
            raise BrokerFaultNotAnError(f"HTTP-код {fault.status} не является отказом")
        # Вне перечня §3.9 — консервативная ветка с сохранённым доказательством (см. докстринг).
        kind = _HTTP_STATUS_KINDS.get(fault.status, FALLBACK_HTTP_KIND)
        code = str(fault.status)

    return BrokerError(
        kind=kind,
        code=code,
        request_id=_clean_request_id(fault.request_id),
        retryable=kind in RETRYABLE_KINDS,
        mutation_safe=kind not in MUTATION_UNSAFE_KINDS,
    )
