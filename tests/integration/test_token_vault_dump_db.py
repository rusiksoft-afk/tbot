r"""Живой PostgreSQL и форма хранения токенов брокера: `bytea`, `key_version`, маска и отсутствие
открытого значения в выгрузке таблицы (`TZ` §8.4, §4.2, `AC-credentials-05` (2), `ADR-043`, `T-107`
срез `R1`).

Оффлайновая половинка — `tests/unit/test_credentials_vault.py`: весь цикл шифрования, привязка AAD и
ветки отказа прогоняются на dev-машине, где PostgreSQL нет. Здесь проверяется ровно то, что без
живой серверной проверки неотличимо от «предполагаем»:

* **`bytea` ничего не портит**: шифртекст, записанный как Python-`bytes`, возвращается байт в байт,
  а тип колонки — действительно `bytea` (перенос бинарных данных через текстовое представление
  съедал бы `\x`-префикс и переводы строк; ошибка всплыла бы при чтении, а не при записи);
* **`key_version` в колонке и версия в заголовке шифртекста — одно число**: колонка служит копией для
  выборки строк перед перешивкой, и её разъезд с заголовком означал бы, что обход пропустит строку и
  доложит об успехе;
* **строки разных версий живут в одной таблице**: после перевыпуска KEK прежние значения остаются
  читаемыми, и это свойство связки ключей, а не надежда на аккуратность оператора;
* **в текстовом представлении таблицы нет открытого токена** (`AC-credentials-05` (2));
* **база форму ширтекста не проверяет** — открытый токен, присвоенный в `token_cipher`, сервер
  принимает молча. Именно поэтому guard живёт в слое (`ensure_token_ciphertext`), и это названо
  доказательством, а не ожиданием.

Граница проверки по объёму: используется `COPY … TO STDOUT (FORMAT text)` — поток данных, который
сервер отдаёт для таблицы, то есть содержимое её колонок. Это не `pg_dump` всей базы: в job'е
`миграции` нет Docker и клиентских утилит `pg_dump`, а отношением `credentials` этот срез не
заведует (слот Alembic `0008` — позиция `docs/HANDOFF.md §4`). Когда отношение появится, половина с
настоящим `pg_dump` добавляется к приёмке вместе с ним.

Граница проверки по составу: таблица создаётся отдельным именем `t107_credentials_probe`, а не
`credentials`, — форма хранения из §4.2 ещё не утверждена заказчиком, и занимать имя отношения
«почти готовым» срезом нельзя. Колонки повторяют §4.2; дополнительная колонка `probe_leak` нужна
только для доказательства чувствительности поиска (см. проверку `probe_leak`): без неё «открытого
токена в выгрузке нет» неотличимо от «мы искали не там». Тот же приём, что в приёмке бэкапов `T-702`
`R1`, где эталонное значение кладётся в дамп намеренно.

Имя таблицы подставляется композицией `psycopg.sql` (`sql.SQL(…).format(sql.Identifier(…))`), а не
f-строкой: запрос с параметрами, собранный конкатенацией, — ровно тот шаблон, который `S608` ловит,
и править его подавлением в этом проекте нельзя.

Запуск: `TBOT_DB_URL` на базу, развёрнутую до `upgrade head` (так и стоит в job'е `миграции`).
Без переменной группа пропускается целиком (на dev-машине базы нет), при заданной, но недоступной
базе — падает, а не пропускается.
"""

from __future__ import annotations

import base64
import json
import os
from collections.abc import Iterator, Mapping, Sequence
from typing import Any, Final
from uuid import UUID

import psycopg
import pytest
from psycopg import sql

from packages.common.crypto import EnvelopeError, KeyRing, parse_key_ring_document
from packages.common.ids import uuid7
from packages.credentials.vault import (
    AAD_KIND_INVEST_PROD,
    AAD_KIND_INVEST_SANDBOX,
    open_token,
    read_key_version,
    rekey_token_cipher,
    seal_token,
    token_mask,
)

# Читается до аутофикстуры `clean_tbot_env`: на уровне модуля решается, идти ли в группу целиком.
_DB_URL = os.environ.get("TBOT_DB_URL", "")

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужен живой PostgreSQL (группа исполняется в CI job `миграции`)",
)

#: Имя probe-таблицы: отношение `credentials` из §4.2 этим срезом не создаётся (слот `0008` —
#: позиция заказчика), а форма колонок проверяется настоящая.
_PROBE_TABLE: Final = "t107_credentials_probe"

#: Две версии KEK: строки, созданные до и после перевыпуска, обязаны читаться одной связкой.
_KEK_V1_B64: Final = base64.b64encode(bytes([0x21]) * 32).decode("ascii")
_KEK_V2_B64: Final = base64.b64encode(bytes([0x32]) * 32).decode("ascii")

_CANARY_TOKEN: Final = "t.Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St"
#: Второй токен: соседняя строка при перешивке обязана остаться ровно такой, какой была.
_CANARY_OTHER: Final = "t.Yy2Xx3Ww4Vv5Uu6Tt7Ss8Rr9"

#: Середина токена: маска легально показывает 4 знака начала и 2 знака конца, поэтому ищем то, что
#: маска показать не вправе.
_CANARY_BODY: Final = _CANARY_TOKEN[4:-2]


def _ring(active: int) -> KeyRing:
    document = json.dumps(
        {
            "format_version": 1,
            "active_version": active,
            "keys": [
                {"version": 1, "key": _KEK_V1_B64},
                {"version": 2, "key": _KEK_V2_B64},
            ],
        }
    )
    return parse_key_ring_document(document, source="тест")


def _table() -> sql.Identifier:
    return sql.Identifier(_PROBE_TABLE)


def _run(
    conn: psycopg.Connection[Any],
    statement: sql.Composed,
    params: Sequence[Any] | Mapping[str, Any] | None = None,
) -> None:
    """Выполнить композицию `psycopg.sql` и зафиксировать транзакцию."""
    with conn.cursor() as cursor:
        cursor.execute(statement, params)
    conn.commit()


def _fetchone(
    conn: psycopg.Connection[Any],
    statement: sql.Composed,
    params: Sequence[Any] | Mapping[str, Any] | None = None,
) -> Sequence[Any]:
    row: Sequence[Any] | None = conn.execute(statement, params).fetchone()
    assert row is not None, "строка probe-таблицы пропала между вставкой и чтением"
    return row


@pytest.fixture
def probe() -> Iterator[psycopg.Connection[Any]]:
    """Подставить probe-таблицу формы §4.2 и убрать её после проверки.

    Уборка в `finally` обязательна: `DROP TABLE IF EXISTS` в начале не спасает, если предыдущий прогон
    job'а оборвался, — отношение переживает транзакцию, а следующая группа получила бы чужие строки.
    Отдельное имя (не `credentials`) позволяет удалять без риска задеть настоящее отношение, когда оно
    появится.
    """
    assert _DB_URL
    with psycopg.connect(_DB_URL) as conn:
        _run(
            conn,
            sql.SQL("DROP TABLE IF EXISTS {}").format(_table()),
        )
        _run(
            conn,
            sql.SQL(
                """
                CREATE TABLE {} (
                    id uuid PRIMARY KEY,
                    owner_id uuid NOT NULL,
                    kind text NOT NULL CHECK (kind in ('invest_prod', 'invest_sandbox')),
                    name text NOT NULL,
                    token_cipher bytea NOT NULL,
                    key_version integer NOT NULL,
                    mask text NOT NULL,
                    probe_leak text
                )
                """
            ).format(_table()),
        )
        try:
            yield conn
        finally:
            _run(
                conn,
                sql.SQL("DROP TABLE IF EXISTS {}").format(_table()),
            )


def _insert(
    conn: psycopg.Connection[Any],
    *,
    token: str,
    kind: str = AAD_KIND_INVEST_SANDBOX,
    active: int = 1,
    name: str = "срез T-107 R1",
) -> tuple[tuple[UUID, UUID], bytes]:
    """Зашифровать по правилам слоя и вставить строку; вернуть пару идентификаторов и шифртекст.

    Значения уходят параметрами (`%s`), имя таблицы — композицией: иначе запрос собирается
    конкатенацией, и проверка превращается в тот самый шаблон, который запрещён.
    """
    credential_id = uuid7()
    owner_id = uuid7()
    sealed = seal_token(
        token,
        credential_id=credential_id,
        owner_id=owner_id,
        kind=kind,
        ring=_ring(active),
    )
    _run(
        conn,
        sql.SQL(
            "INSERT INTO {} (id, owner_id, kind, name, token_cipher, key_version, mask) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)"
        ).format(_table()),
        (
            credential_id,
            owner_id,
            sealed.kind,
            name,
            sealed.token_cipher,
            sealed.key_version,
            sealed.mask,
        ),
    )
    return (credential_id, owner_id), sealed.token_cipher


def _table_stream(conn: psycopg.Connection[Any]) -> bytes:
    r"""Поток `COPY … TO STDOUT (FORMAT text)` — то, что сервер отдаёт для таблицы целиком.

    Собирается `Copy.read()`: он отдаёт **не разобранные** строки выгрузки ровно в том виде, в
    котором их отдаёт сервер (табы как разделитель, `\x…` для `bytea`), и завершается пустым
    значением. Разбирающий вариант — `Copy.rows`/`read_row()` — вернул бы уже значения, и проверка
    перестала бы иметь отношение к дампу.

    Читать обязано **до пустого значения**: первая версия прочитала один `read()` и ушла, и на
    живой базе это дало `psycopg.OperationalError: another command is already in progress` в уборке
    таблицы — соединение осталось в состоянии `COPY` (замер CI `47096613531`, job `миграции`).
    """
    chunks: list[bytes] = []
    with (
        conn.cursor() as cursor,
        cursor.copy(sql.SQL("COPY {} TO STDOUT (FORMAT text)").format(_table())) as result,
    ):
        while True:
            chunk = result.read()
            if not chunk:
                break
            chunks.append(bytes(chunk))
    return b"".join(chunks)


# ─── форма колонок и round-trip ────────────────────────────────────────────────────────────────


def test_шифртекст_проходит_через_bytea_байт_в_байт(probe: psycopg.Connection[Any]) -> None:
    r"""`bytea` возвращает шифртекст без изменений, а тип колонки — настоящий `bytea`.

    Перенос бинарных данных через текстовое представление (`\x`, перевод строки, `\0`) — тот класс
    порчи, который не виден ни на одном «человекочитаемом» замере: шифртекст выглядит целым, а тег
    GCM отказывает при чтении. Проверка сравнивает байты, а не «похожесть».
    """
    (credential_id, owner_id), cipher = _insert(probe, token=_CANARY_TOKEN)
    row = _fetchone(
        probe,
        sql.SQL("SELECT token_cipher, pg_typeof(token_cipher) FROM {} WHERE id = %s").format(
            _table()
        ),
        (credential_id,),
    )
    stored, column_type = row[0], row[1]
    assert bytes(stored) == cipher
    assert column_type == "bytea"
    assert (
        open_token(
            bytes(stored),
            credential_id=credential_id,
            owner_id=owner_id,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(1),
        )
        == _CANARY_TOKEN
    )


def test_колонка_key_version_совпадает_с_заголовком_шифртекста(
    probe: psycopg.Connection[Any],
) -> None:
    """Копия версии в колонке и версия в заголовке значения — одно число (`ADR-043` п. 2).

    Колонка нужна, чтобы выбирать строки перед перешивкой, не расшифровывая. Если она разойдётся с
    заголовком, обход пропустит строку, а прогон будет выглядеть успешно.
    """
    (credential_id, _), cipher = _insert(probe, token=_CANARY_TOKEN, active=2)
    row = _fetchone(
        probe,
        sql.SQL("SELECT key_version, mask FROM {} WHERE id = %s").format(_table()),
        (credential_id,),
    )
    assert row[0] == read_key_version(cipher) == 2
    assert row[1] == token_mask(_CANARY_TOKEN)
    assert _CANARY_BODY not in row[1]


def test_строки_разных_версий_ключей_живут_в_одной_таблице(probe: psycopg.Connection[Any]) -> None:
    """Значения, созданные до и после перевыпуска KEK, читаются одной связкой (`ADR-014` п. 3).

    Это половина свойства «ротация не объявляет половину токенов недоступной»; вторая половина —
    идемпотентная перешивка, проверенная оффлайном.
    """
    old_ids, old_cipher = _insert(probe, token=_CANARY_TOKEN, active=1)
    new_ids, new_cipher = _insert(probe, token=_CANARY_TOKEN, active=2)
    versions = [
        row[0]
        for row in probe.execute(
            sql.SQL("SELECT key_version FROM {} ORDER BY key_version").format(_table())
        ).fetchall()
    ]
    assert versions == [1, 2]
    ring = _ring(2)
    for ids, cipher, expected_version in ((old_ids, old_cipher, 1), (new_ids, new_cipher, 2)):
        credential_id, owner_id = ids
        assert (
            open_token(
                cipher,
                credential_id=credential_id,
                owner_id=owner_id,
                kind=AAD_KIND_INVEST_SANDBOX,
                ring=ring,
            )
            == _CANARY_TOKEN
        )
        assert read_key_version(cipher) == expected_version


def test_два_шифртекста_одного_токена_в_базе_разные(probe: psycopg.Connection[Any]) -> None:
    """DEK на запись (`TZ` §8.4) видно и в выгрузке: одинаковый токен у разных строк не светится.

    Без отдельного ключа на запись дамп таблицы показал бы совпадающие значения и позволил бы
    группировать учётки по признаку «токен тот же» — даже не вскрывая криптографию.
    """
    _, first = _insert(probe, token=_CANARY_TOKEN, kind=AAD_KIND_INVEST_SANDBOX)
    _, second = _insert(probe, token=_CANARY_TOKEN, kind=AAD_KIND_INVEST_PROD)
    assert first != second
    row = _fetchone(probe, sql.SQL("SELECT count(DISTINCT token_cipher) FROM {}").format(_table()))
    assert row[0] == 2


# ─── выгрузка таблицы: открытого значения в ней нет ────────────────────────────────────────────


def test_выгрузка_таблицы_не_содержит_открытого_токена(probe: psycopg.Connection[Any]) -> None:
    """`AC-credentials-05` (2): в потоке данных таблицы нет ни токена целиком, ни его середины.

    Ищем середину, а не всё значение: маска легально показывает начало и конец, поэтому поиск по
    всему значению дал бы зелёный ответ уже на законной маски. Проверяется весь поток таблицы, а не
    одна колонка: утечка обычно живёт в «безобидном» соседнем поле.
    """
    _, cipher = _insert(probe, token=_CANARY_TOKEN)
    stream = _table_stream(probe)
    assert stream, "поток выгрузки пуст: проверка ничего не проверяет"
    assert _CANARY_TOKEN.encode() not in stream
    assert _CANARY_BODY.encode() not in stream
    # Поток читается: шифртекст в нём есть и лежит в hex-форме `bytea`, версия и маска — тоже.
    assert cipher.hex().encode() in stream
    assert str(read_key_version(cipher)).encode() in stream
    assert token_mask(_CANARY_TOKEN)[:4].encode() in stream


def test_поиск_в_выгрузке_не_пустой_и_ловит_открытое_значение(
    probe: psycopg.Connection[Any],
) -> None:
    """Проба чувствительности: если открытое значение попало в таблицу — поиск его находит.

    Без этой ветки «открытого токена в выгрузке нет» неотличимо от «мы искали не в том потоке».
    Колонка `probe_leak` существует только для этого доказательства и аналога в §4.2 не имеет; приём
    тот же, что у приёмки бэкапов `T-702` `R1`, где в дамп намеренно кладётся эталонное значение.
    """
    _, cipher = _insert(probe, token=_CANARY_TOKEN)
    _run(
        probe,
        sql.SQL("UPDATE {} SET probe_leak = %s").format(_table()),
        (_CANARY_BODY,),
    )
    stream = _table_stream(probe)
    assert _CANARY_BODY.encode() in stream, (
        "открытое значение в таблице есть, а выгрузка его не показывает: предыдущая проверка "
        "смотрела не тот поток"
    )
    assert cipher.hex().encode() in stream


def test_база_форму_шифртекста_не_проверяет_a_guard_живёт_в_слое(
    probe: psycopg.Connection[Any],
) -> None:
    """Сервер принимает открытый токен в `token_cipher` молча — значит отсечка обязана быть в слое.

    Это основание, по которому `ensure_token_ciphertext` существует как валидатор значения, а не
    «CHECK в базе»: `bytea` форму не проверяет, а CHECK по шифртексту означал бы дублирование
    криптографического формата в SQL. Одновременно проверяется, что при чтении такого значения слой
    отказывает, а не возвращает то, что лежало в колонке.
    """
    credential_id = uuid7()
    owner_id = uuid7()
    _run(
        probe,
        sql.SQL(
            "INSERT INTO {} (id, owner_id, kind, name, token_cipher, key_version, mask) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)"
        ).format(_table()),
        (
            credential_id,
            owner_id,
            AAD_KIND_INVEST_SANDBOX,
            "нарушение формы §8.4",
            _CANARY_TOKEN.encode(),
            1,
            token_mask(_CANARY_TOKEN),
        ),
    )
    stored = bytes(
        _fetchone(
            probe,
            sql.SQL("SELECT token_cipher FROM {} WHERE id = %s").format(_table()),
            (credential_id,),
        )[0]
    )
    assert stored == _CANARY_TOKEN.encode(), (
        "сервер стал отклонять открытое значение в `token_cipher`: тип или имя колонки "
        "поменялись, и отсечка в слое перестала быть единственной защитой"
    )
    with pytest.raises(EnvelopeError):
        open_token(
            stored,
            credential_id=credential_id,
            owner_id=owner_id,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(1),
        )


def test_значение_прежней_версии_перешивается_на_месте(probe: psycopg.Connection[Any]) -> None:
    """Перешивка строки меняет `token_cipher` и `key_version` и не трогает прочие строки.

    Проба нужна, чтобы будущий обход опирался на свойство, а не на предположение: до перешивки
    строка лежит под прежней версией, после записи нового шифртекста читается активной связкой,
    версия в колонке совпадает с заголовком нового конверта, а соседняя строка сохраняет и
    шифртекст, и версию, и остаётся читаемой (её перешивка — отдельный шаг обхода, а не побочный
    эффект текущей записи).
    """
    old_ids, old_cipher = _insert(probe, token=_CANARY_TOKEN, active=1)
    other_ids, other_cipher = _insert(probe, token=_CANARY_OTHER, active=1, name="соседняя строка")
    credential_id, owner_id = old_ids
    rekeyed = rekey_token_cipher(
        old_cipher,
        credential_id=credential_id,
        owner_id=owner_id,
        kind=AAD_KIND_INVEST_SANDBOX,
        ring=_ring(2),
    )
    assert rekeyed.verdict == "rekeyed"
    assert rekeyed.token_cipher is not None
    before = _fetchone(
        probe,
        sql.SQL("SELECT key_version FROM {} WHERE id = %s").format(_table()),
        (credential_id,),
    )
    assert before[0] == 1, "до перешивки строка обязана лежать под прежней версией"
    _run(
        probe,
        sql.SQL("UPDATE {} SET token_cipher = %s, key_version = %s WHERE id = %s").format(_table()),
        (rekeyed.token_cipher, rekeyed.key_version, credential_id),
    )
    rows = [
        (row[0], bytes(row[1]), row[2])
        for row in probe.execute(
            sql.SQL("SELECT id, token_cipher, key_version FROM {} ORDER BY key_version").format(
                _table()
            )
        ).fetchall()
    ]
    assert [row[2] for row in rows] == [1, 2]
    moved = next(row for row in rows if row[0] == credential_id)
    untouched = next(row for row in rows if row[0] != credential_id)
    assert moved[1] == rekeyed.token_cipher
    assert moved[2] == 2
    assert untouched[0] == other_ids[0]
    assert untouched[1] == other_cipher
    assert untouched[2] == 1, "версия соседней строки изменена: перешивка задела чужую запись"
    assert (
        open_token(
            untouched[1],
            credential_id=other_ids[0],
            owner_id=other_ids[1],
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(2),
        )
        == _CANARY_OTHER
    )
    assert (
        open_token(
            moved[1],
            credential_id=credential_id,
            owner_id=owner_id,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(2),
        )
        == _CANARY_TOKEN
    )
