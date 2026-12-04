"""Классификация отказов брокера: `packages/broker_gateway/errors.py` (`TZ` §3.9,
`REQ-broker-gateway-06`, `ADR-054`, задача `T-201` срез `R1`).

Ожидания названы **собственными** таблицами этого файла, а не читаются из модуля: иначе подмена
строки в справочнике модуля оставила бы проверку зелёной, а приёмка «различает все коды ошибок»
оказалась бы пройденной на той же таблице, которую проверяет.

Три набора проверок:

1. **Каждый код §3.9 (HTTP) и каждый код замкнутого набора gRPC** разбирается в названный `kind`
   с названными `retryable` и `mutation_safe`.
2. **Отказ самого слоя.** Успешный код, чужой транспорт, число gRPC вне спецификации и расхождение
   пары «код/имя» — это `BrokerClassificationError`, а не `BrokerError`: вызывающий слой, который
   ловит отказы брокера, не должен проглотить собственный дефект.
3. **Текст отказа не утекает.** `detail` не участвует в разборе, не хранится в `BrokerError` и не
   появляется ни в `str`/`repr`, ни в `args`, ни в `log_fields()`, ни в `repr` входа. Тот же набор
   проверяет гигиену `request_id`: значение приходит от чужой стороны.

Имена, закрытость наборов и сверка с текстом ТЗ — `tests/contract/test_broker_error_classification.py`.
Сама библиотека брокера, async-клиенты и gRPC-mock — заблокированная половина среза (позиция
`docs/HANDOFF.md §4`, `ADR-054`), поэтому живых вызовов здесь нет и быть не может.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Final, cast

import pytest

from packages.broker_gateway.errors import (
    ERROR_KINDS,
    GRPC_STATUS_KINDS,
    GRPC_STATUS_NAMES,
    HTTP_STATUS_KINDS,
    BrokerClassificationError,
    BrokerError,
    BrokerFault,
    BrokerFaultNotAnError,
    BrokerStatusNameMismatch,
    ErrorKind,
    UnknownBrokerStatusError,
    UnknownBrokerTransportError,
    classify_broker_fault,
)

#: HTTP-код → (`kind`, `retryable`, `mutation_safe`). Строки — перечень §3.9, `mutation_safe` —
#: следствие перечня §7.2 п. 8 (`408/500/501/503/504` и обрывы → `unknown`).
HTTP_EXPECTED: Final[dict[int, tuple[str, bool, bool]]] = {
    400: ("validation", False, True),
    401: ("auth", False, True),
    403: ("permission", False, True),
    404: ("not_found", False, True),
    408: ("timeout", True, False),
    415: ("validation", False, True),
    429: ("rate_limited", True, True),
    500: ("server", True, False),
    501: ("server", True, False),
    503: ("server", True, False),
    504: ("server", True, False),
}

#: Код gRPC → (каноническое имя, `kind`, `retryable`, `mutation_safe`).
GRPC_EXPECTED: Final[dict[int, tuple[str, str, bool, bool]]] = {
    1: ("CANCELLED", "transport", True, False),
    2: ("UNKNOWN", "server", True, False),
    3: ("INVALID_ARGUMENT", "validation", False, True),
    4: ("DEADLINE_EXCEEDED", "timeout", True, False),
    5: ("NOT_FOUND", "not_found", False, True),
    6: ("ALREADY_EXISTS", "validation", False, True),
    7: ("PERMISSION_DENIED", "permission", False, True),
    8: ("RESOURCE_EXHAUSTED", "rate_limited", True, True),
    9: ("FAILED_PRECONDITION", "validation", False, True),
    10: ("ABORTED", "server", True, False),
    11: ("OUT_OF_RANGE", "validation", False, True),
    12: ("UNIMPLEMENTED", "server", True, False),
    13: ("INTERNAL", "server", True, False),
    14: ("UNAVAILABLE", "transport", True, False),
    15: ("DATA_LOSS", "server", True, False),
    16: ("UNAUTHENTICATED", "auth", False, True),
}

#: Синтетическое значение вида «токен брокера» и маркер текста отказа: проверка, что ни текст, ни
#: похожее на секрет значение не уходит в вывод слоя. Значение вымышленное.
MARKER = "КАНАРЕЙКА-ДЕТАЛЬ"
TOKENISH = "t.AbCdEfGhIjKlMnOpQrStUv"


def _http(status: int, *, detail: str | None = None, request_id: str | None = None) -> BrokerFault:
    return BrokerFault(transport="http", status=status, detail=detail, request_id=request_id)


def _grpc(
    status: int,
    *,
    status_name: str | None = None,
    detail: str | None = None,
    request_id: str | None = None,
) -> BrokerFault:
    return BrokerFault(
        transport="grpc",
        status=status,
        status_name=status_name,
        detail=detail,
        request_id=request_id,
    )


@pytest.mark.parametrize("status", sorted(HTTP_EXPECTED))
def test_каждый_HTTP_код_3_9_разобран_как_названо(status: int) -> None:
    kind, retryable, mutation_safe = HTTP_EXPECTED[status]
    error = classify_broker_fault(_http(status))
    assert error.kind == kind
    assert error.code == str(status)
    assert error.retryable is retryable
    assert error.mutation_safe is mutation_safe


@pytest.mark.parametrize("status", sorted(GRPC_EXPECTED))
def test_каждый_код_gRPC_разобран_как_названо(status: int) -> None:
    name, kind, retryable, mutation_safe = GRPC_EXPECTED[status]
    error = classify_broker_fault(_grpc(status, status_name=name))
    assert error.kind == kind
    assert error.code == name
    assert error.retryable is retryable
    assert error.mutation_safe is mutation_safe


@pytest.mark.parametrize("status", sorted(GRPC_EXPECTED))
def test_имя_кода_gRPC_не_обязательно_но_не_меняет_разбор(status: int) -> None:
    without_name = classify_broker_fault(_grpc(status))
    with_name = classify_broker_fault(_grpc(status, status_name=GRPC_EXPECTED[status][0]))
    assert without_name.log_fields() == with_name.log_fields()


def test_набор_кодов_gRPC_замкнут_спецификацией_от_1_до_16() -> None:
    assert set(GRPC_EXPECTED) == set(range(1, 17))


@pytest.mark.parametrize("status", [200, 204, 399])
def test_успешный_HTTP_код_не_становится_ошибкой(status: int) -> None:
    with pytest.raises(BrokerFaultNotAnError):
        classify_broker_fault(_http(status))


def test_код_gRPC_OK_не_становится_ошибкой() -> None:
    with pytest.raises(BrokerFaultNotAnError):
        classify_broker_fault(_grpc(0, status_name="OK"))


@pytest.mark.parametrize("status", [17, -1, 1000, 99999])
def test_число_gRPC_вне_набора_отвергается_а_не_сводится_к_серверу(status: int) -> None:
    with pytest.raises(UnknownBrokerStatusError):
        classify_broker_fault(_grpc(status))


@pytest.mark.parametrize("status", [402, 418, 499, 502, 599])
def test_HTTP_код_вне_перечня_идёт_в_консервативную_ветку_с_доказательством(status: int) -> None:
    error = classify_broker_fault(_http(status))
    assert error.kind == "server"
    assert error.code == str(status)
    assert error.retryable is True
    assert error.mutation_safe is False


@pytest.mark.parametrize("transport", ["rest", "ws", "GRPC", "", "https"])
def test_транспорт_вне_набора_отвергается_до_разбора(transport: str) -> None:
    with pytest.raises(UnknownBrokerTransportError):
        classify_broker_fault(BrokerFault(transport=transport, status=500))


@pytest.mark.parametrize(
    ("status", "wrong_name"),
    [
        (5, "INTERNAL"),
        (13, "NOT_FOUND"),
        (3, "DEADLINE_EXCEEDED"),
        (5, "not_found"),
        (5, "NOT_FOUND "),
    ],
)
def test_расхождение_пары_код_имя_ловится_до_разбора(status: int, wrong_name: str) -> None:
    with pytest.raises(BrokerStatusNameMismatch):
        classify_broker_fault(_grpc(status, status_name=wrong_name))


@pytest.mark.parametrize("status", sorted(HTTP_EXPECTED))
def test_текст_отказа_не_попадает_ни_в_один_вывод_слоя(status: int) -> None:
    detail = f"{MARKER}: {TOKENISH} (account=123)"
    error = classify_broker_fault(_http(status, detail=detail))
    surfaces = [str(error), repr(error), repr(error.args), repr(error.log_fields())]
    for surface in surfaces:
        assert MARKER not in surface
        assert TOKENISH not in surface
    # Храниться текст тоже не может: ни один атрибут не должен его нести.
    assert all(
        isinstance(value, str | bool) or value is None for value in vars(error).values()
    ), "исключение несёт атрибут сложной формы"
    for value in vars(error).values():
        assert MARKER not in str(value)
        assert TOKENISH not in str(value)


def test_repr_входа_тоже_не_печатает_текст_отказа() -> None:
    fault = _http(500, detail=MARKER, request_id="req-1")
    assert MARKER not in repr(fault)
    assert "есть" in repr(fault)


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("invalid token t.XyZxYzXyZxYz", "quota exceeded, retry later"),
        ("", "счёт не найден"),
    ],
)
def test_текст_отказа_не_участвует_в_разборе(first: str, second: str) -> None:
    a = classify_broker_fault(_http(401, detail=first))
    b = classify_broker_fault(_http(401, detail=second))
    assert a.log_fields() == b.log_fields()


@pytest.mark.parametrize(
    ("given", "kept"),
    [
        ("req-9F2a_7", "req-9F2a_7"),
        ("  req-1  ", "req-1"),
        ("", None),
        ("   ", None),
        ("req 1", None),
        ("req\r\n1", None),
        ('req"1', None),
        ("t.AbCdEfGhIjKlMnOpQrStUv", None),
        ("req/1", None),
        ("r" * 65, None),
        (None, None),
    ],
)
def test_request_id_сохраняется_только_короткий_и_без_пунктуации(
    given: object, kept: object
) -> None:
    error = classify_broker_fault(_http(500, request_id=cast("str | None", given)))
    assert error.request_id == kept


def test_поля_из_ТЗ_есть_на_каждом_разобранном_отказе() -> None:
    for status in sorted(HTTP_EXPECTED):
        error = classify_broker_fault(_http(status))
        assert sorted(error.log_fields()) == [
            "code",
            "kind",
            "mutation_safe",
            "request_id",
            "retryable",
        ]
        assert error.kind in ERROR_KINDS
        assert isinstance(error.retryable, bool)
        assert isinstance(error.mutation_safe, bool)
        assert isinstance(error.code, str)
        assert error.code


def test_конструктор_отклоняет_kind_вне_набора() -> None:
    with pytest.raises(BrokerClassificationError):
        BrokerError(
            kind=cast("ErrorKind", "unknown"),
            code="599",
            request_id=None,
            retryable=False,
            mutation_safe=False,
        )


@pytest.mark.parametrize("code", ["", "4 2 9", "RESOURCE EXHAUSTED", "500\nINJECTED", "t.AbCdEfGh"])
def test_поле_code_не_может_быть_текстом_отказа(code: str) -> None:
    with pytest.raises(BrokerClassificationError):
        BrokerError(
            kind="server",
            code=code,
            request_id=None,
            retryable=True,
            mutation_safe=False,
        )


def test_справочники_нельзя_дополнить_на_месте() -> None:
    for table in (HTTP_STATUS_KINDS, GRPC_STATUS_KINDS, GRPC_STATUS_NAMES):
        # Причина отказа при `table[x] = ...` ровно одна: у справочника нет `__setitem__`.
        # «Дополнить таблицу по ходу дела» невозможно без правки самого модуля (и этого контракта).
        assert isinstance(table, MappingProxyType)
        assert not hasattr(table, "__setitem__"), "справочник стал изменяемым"


def _исход_для_обработчика(fault: BrokerFault) -> str:
    """Как поступит вызывающий слой с `except BrokerError`: проглотит или пропустит дальше."""
    try:
        classify_broker_fault(fault)
    except BrokerError:  # ветка слоя, который разбирает отказы брокера
        return "проглочен_как_отказ_брокера"
    except BrokerClassificationError:
        return "пропущен_как_дефект_разбора"
    return "возврат_без_исключения"


def test_дефект_разбора_не_проглатывается_обработчиком_отказа_брокера() -> None:
    """`except BrokerError` не должен превращать дефект классификации в отказ брокера."""
    faults = (
        BrokerFault(transport="rest", status=500),
        BrokerFault(transport="http", status=200),
        BrokerFault(transport="grpc", status=17),
        BrokerFault(transport="grpc", status=5, status_name="INTERNAL"),
    )
    for fault in faults:
        assert _исход_для_обработчика(fault) == "пропущен_как_дефект_разбора"


@pytest.mark.parametrize(
    "defect",
    [
        BrokerFaultNotAnError,
        UnknownBrokerStatusError,
        UnknownBrokerTransportError,
        BrokerStatusNameMismatch,
    ],
)
def test_отказ_слоя_не_является_отказом_брокера(defect: type[Exception]) -> None:
    """`except BrokerError` не должен проглотить дефект классификации (§3.9 различает отказы брокера)."""
    assert not issubclass(defect, BrokerError)
    assert issubclass(defect, BrokerClassificationError)
    assert issubclass(BrokerClassificationError, ValueError)
    # Обратное отношение тоже запрещено: отказ брокера не должен оказываться роднёй дефекту
    # разбора, иначе `except BrokerClassificationError` начнёт ловить боевые отказы контура.
    assert not issubclass(BrokerError, BrokerClassificationError)
