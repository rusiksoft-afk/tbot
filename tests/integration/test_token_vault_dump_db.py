r"""Живой PostgreSQL и форма хранения токенов брокера: `bytea`, `key_version`, домены §4.2, маска и
отсутствие открытого значения в выгрузке (`TZ` §8.4, §4.2, `AC-credentials-05`, `ADR-043`, `ADR-051`,
`T-108` срез `R1`).

Оффлайновая половинка — `tests/unit/test_credentials_vault.py` и контракты: весь цикл шифрования,
привязка AAD, форма отношения и ветки отказа прогоняются на dev-машине, где PostgreSQL нет. Здесь
проверяется ровно то, что без живой серверной проверки неотличимо от «предполагаем»:

* **`bytea` ничего не портит**: шифртекст, записанный как Python-`bytes`, возвращается байт в байт,
  а тип колонки — действительно `bytea` (перенос бинарных данных через текстовое представление
  съедал бы `\x`-префикс и переводы строк; ошибка всплыла бы при чтении, а не при записи);
* **`key_version` в колонке и версия в заголовке шифртекста — одно число**: колонка служит копией для
  выборки строк перед перешивкой, и её разъезд с заголовком означал бы, что обход пропустит строку и
  доложит об успехе;
* **строки разных версий живут в одной таблице**: после перевыпуска KEK прежние значения остаются
  читаемыми, и это свойство связки ключей, а не надежда на аккуратность оператора;
* **в выгрузке нет открытого токена** (`AC-credentials-05` (1)) — и не только в выгрузке отношения, но
  и в потоке по всем таблицам схемы: поиск по одной таблице не показал бы, что значение уехало в
  «безобидное» соседнее поле;
* **домены §4.2 и ссылка на владельца держатся базой, а не приложением**: выдуманные `kind` и `state`
  отклоняются кодом `23514`, выдуманный `owner_id` — кодом `23503`, и `ON DELETE RESTRICT` не даёт
  удалить учётную запись, на которую ссылается доступ (§4, `ADR-051` п. 2 и п. 4);
* **домен `state` шире множества производителей**: значение `expiring` база принимает, хотя
  производителя у него ещё нет (напоминания о сроке — следующие срезы `T-108`), по той же причине, по
  которой домен оснований `ADR-028` шире множества писателей (`ADR-051` п. 4);
* **база форму шифртекста не проверяет** — открытый токен, присвоенный в `token_cipher`, сервер
  принимает молча, как и копию `key_version`, не совпадающую с заголовком. Именно поэтому guard
  живёт в слое и в модели (`ensure_token_ciphertext`, `Credential._только_конверт`,
  `Credential._копия_версии_за_значением`), и это названо доказательством, а не ожиданием;
* **отношение не append-only**: `UPDATE` строки доступа законен и нужен (перешивка значения на
  активный KEK и итог read-only проверки правят строку на месте, `ADR-043` п. 4), поэтому отношения
  нет в `APPEND_ONLY_TABLES`, а `deploy/postgres/roles.sql` п. 3.1 выдаёт ему полный DML явным
  перечнем.

Граница проверки по объёму: используется `COPY … TO STDOUT (FORMAT text)` — поток данных, который
сервер отдаёт для таблицы, то есть содержимое её колонок. Это не `pg_dump` всей базы: в job'е
`миграции` нет Docker и клиентских утилит `pg_dump`, а версия клиентского `pg_dump` на исполнителе
нам не подконтрольна и при мажоре сервера выше мажора утилиты (`postgres:16.4`) оператор отказывает.
Половина «в дампе базы нет подстроки тестового токена» в полном смысле — за приёмкой резервного
контура на площадке (`docs/acceptance/t-702-r2c-backup-activation.md`: дамп `pg_dump | gpg`), и чтобы
она стала осмысленной, в бою должна быть хотя бы одна строка `credentials` — а это уже развёрнутое на
ВМ отношение `0008`, то есть отдельный допуск заказчика (`docs/HANDOFF.md §4`, `ADR-051` п. 9).

Граница проверки по составу: срез `T-107` исполнял эти же проверки на пробной таблице
`t107_credentials_probe`, потому что отношения ещё не было (слот Alembic `0008` был позицией
заказчика). Отношение заведено ревизией `0008` (`ADR-051`), пробная таблица **снята**, и все проверки
идут по настоящему отношению: колонка для доказательства чувствительности поиска больше не
придуманная `probe_leak`, а законная `check_error` из §4.2 — «результат проверки», куда однажды
запишут текст отказа брокера (реальный путь утечки открытого значения, `ADR-051` п. 8).

Имя отношения подставляется композицией `psycopg.sql` (`sql.SQL(…).format(sql.Identifier(…))`), а не
f-строкой: запрос с параметрами, собранный конкатенацией, — ровно тот шаблон, который `S608` ловит, и
править его подавлением в этом проекте нельзя.

Запуск: `TBOT_DB_URL` на базу, развёрнутую до `upgrade head` (так и стоит в job'е `миграции`).
Без переменной группа пропускается целиком (на dev-машине базы нет), при заданной, но недоступной
базе — падает, а не пропускается.
"""

from __future__ import annotations

import base64
import hashlib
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
from packages.storage.base import APPEND_ONLY_TABLES
from packages.storage.models import CREDENTIAL_KINDS, CREDENTIAL_STATES

# Читается до аутофикстуры `clean_tbot_env`: на уровне модуля решается, идти ли в группу целиком.
_DB_URL = os.environ.get("TBOT_DB_URL", "")

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужен живой PostgreSQL (группа исполняется в CI job `миграции`)",
)

#: Настоящее отношение §4.2 (ревизия `0008`). Пробная таблица среза `T-107` снята: держать под
#: настоящим именем фантомную копию формы было бы хуже, чем не иметь проверки формы вовсе.
_RELATION: Final = "credentials"

#: Маркер учётных записей-проб: уборка идёт по нему, а не «по всем строкам подряд» — в job'е рядом
#: исполняются другие живые группы, и срезать чужие учётные записи хуже, чем не убрать свои.
_USER_MARKER: Final = "t108live"

#: Метка в законной колонке `name` (§4.2): по ней проверка находит свои строки, отдельной колонки
#: «кто это посадил» в отношении нет намеренно.
_PROBE_NAME: Final = "срез T-108 R1"

#: Argon2id-хэш учётной записи-пробы: входить здесь некому, но значение обязано проходить
#: ограничение формата колонки `users.password_hash`, иначе отказ пришёл бы не из того, что
#: проверяется (тот же приём, что в `ADR-028` и в `test_postgres_roles.py`).
_ARGON2ID: Final = (
    "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb29sZA"
    "$0k3Z0m1aK1P0d1kQ2w3e4r5t6y7u8i9o0p1q2r3s4t5u"
)

#: Имена ограничений из ревизии `0008` в том написании, которое даёт табличному именованию модель
#: отношений (`packages/storage/base.py`). Живая половина читает эти имена из отказа: офлайн
#: сверка DDL модели и DDL ревизии не знает, как ревизия назвала ограничения на площадке.
_CK_KIND: Final = "ck_credentials_kind"
_CK_STATE: Final = "ck_credentials_state"
_FK_OWNER: Final = "fk_credentials_owner_id_users"

#: Коды состояний PostgreSQL, которые обязан вернуть отказ. Разные ограничения дают разные коды, и
#: «база отказала» без кода не отличило бы отказ домена от отказа ссылки (`ADR-028` п. 4).
_CHECK_VIOLATION: Final = "23514"
_FK_VIOLATION: Final = "23503"

#: Две версии KEK: строки, созданные до и после перевыпуска, обязаны читаться одной связкой.
_KEK_V1_B64: Final = base64.b64encode(bytes([0x21]) * 32).decode("ascii")
_KEK_V2_B64: Final = base64.b64encode(bytes([0x32]) * 32).decode("ascii")

_CANARY_TOKEN: Final = "t.Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St"
#: Второй токен: соседняя строка при перешивке обязана остаться ровно такой, какой была.
_CANARY_OTHER: Final = "t.Yy2Xx3Ww4Vv5Uu6Tt7Ss8Rr9"

#: Середина токена: маска легально показывает 4 знака начала и 2 знака конца, поэтому ищем то, что
#: маска показать не вправе.
_CANARY_BODY: Final = _CANARY_TOKEN[4:-2]

#: Разложенное по месяцам отношение ревизии `0013` (`ADR-098`, `T-204` срез `R1`): единственное
#: отношение схемы с `relkind = 'p'` на сегодняшний день. Проба обхода сажает канареечное значение
#: именно в его партицию — так проверка «всей схемы» остаётся проверкой и после партиционирования.
_PARTITIONED_PARENT: Final = "candles"

#: Имя партиции пробы и границы её окна. Границы — литералы, а не параметры: `CREATE TABLE …
#: PARTITION OF … FOR VALUES FROM … TO …` — обычное utility-выражение, и параметров в нём сервер
#: не принимает (замер локального разбора: `parameters are not allowed in queries returning...`).
#: Окно взято в 2035 году: ни одна законная партиция переносчика (`packages/storage/partitions.py`,
#: потолок `MAX_PARTITION_MONTHS_PER_CALL`) сюда не зайдёт, а уборка пробы не может стереть чужую.
_PROBE_PARTITION: Final = "candles_dump_probe"
_PROBE_PARTITION_FROM: Final = "2035-01-01 00:00:00+00"
_PROBE_PARTITION_TO: Final = "2035-02-01 00:00:00+00"

#: Код отказа PostgreSQL «неверный объект для команды»: `COPY … TO STDOUT` по партиционированной
#: таблице отказывает именно им (`cannot copy from partitioned table`).
_WRONG_OBJECT_TYPE: Final = "42809"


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


def _relation() -> sql.Identifier:
    return sql.Identifier(_RELATION)


def _run(
    conn: psycopg.Connection[Any],
    statement: sql.SQL | sql.Composed | str,
    params: Sequence[Any] | Mapping[str, Any] | None = None,
) -> None:
    """Выполнить композицию `psycopg.sql` и зафиксировать транзакцию."""
    with conn.cursor() as cursor:
        cursor.execute(statement, params)
    conn.commit()


def _fetchone(
    conn: psycopg.Connection[Any],
    statement: sql.SQL | sql.Composed | str,
    params: Sequence[Any] | Mapping[str, Any] | None = None,
) -> Sequence[Any]:
    row: Sequence[Any] | None = conn.execute(statement, params).fetchone()
    assert row is not None, f"строка отношения {_RELATION} пропала между вставкой и чтением"
    return row


def _count(conn: psycopg.Connection[Any], owner_id: UUID) -> int:
    row = _fetchone(
        conn,
        sql.SQL("SELECT count(*) FROM {} WHERE owner_id = %s").format(_relation()),
        (owner_id,),
    )
    return int(str(row[0]))


def _probe_user(conn: psycopg.Connection[Any]) -> UUID:
    """Учётная запись-владелец: `credentials.owner_id` ссылается на `users.id` (§4, `ADR-051` п. 2).

    Вставка сырым SQL, а не доменным конструктором: входить здесь некому, а генерировать Argon2id на
    каждую проверку — минуты на файл при параметрах §8.1.
    """
    owner_id = uuid7()
    _run(
        conn,
        sql.SQL(
            "INSERT INTO users (id, login, role, state, password_hash) "
            "VALUES (%s, %s, 'operator', 'active', %s)"
        ),
        (owner_id, f"{_USER_MARKER}-{owner_id.hex[:12]}@example.test", _ARGON2ID),
    )
    return owner_id


@pytest.fixture
def db() -> Iterator[psycopg.Connection[Any]]:
    """Соединение с живой базой и уборка строк этого файла по маркеру.

    Уборка в `finally` обязательна и **обратна** порядку записи: сначала строки `credentials`, потом
    учётные записи — `ON DELETE RESTRICT` не отпускает владельца, пока на него ссылается доступ.
    Предварительная чистка нужна на случай оборванного прогона job'а: учётная запись и строка
    доступа переживают транзакцию, а следующая группа получила бы чужие строки.
    """
    assert _DB_URL
    with psycopg.connect(_DB_URL) as conn:
        _cleanup(conn)
        try:
            yield conn
        finally:
            conn.rollback()
            _cleanup(conn)


def _cleanup(conn: psycopg.Connection[Any]) -> None:
    _run(
        conn,
        sql.SQL(
            "DELETE FROM {} WHERE owner_id IN " "(SELECT id FROM {} WHERE login LIKE %s)"
        ).format(_relation(), sql.Identifier("users")),
        (f"{_USER_MARKER}%",),
    )
    _run(
        conn,
        sql.SQL("DELETE FROM {} WHERE login LIKE %s").format(sql.Identifier("users")),
        (f"{_USER_MARKER}%",),
    )


def _insert(
    conn: psycopg.Connection[Any],
    *,
    token: str,
    kind: str = AAD_KIND_INVEST_SANDBOX,
    active: int = 1,
    name: str = _PROBE_NAME,
    state: str = "active",
) -> tuple[tuple[UUID, UUID], bytes]:
    """Зашифровать по правилам слоя и вставить строку; вернуть пару идентификаторов и шифртекст.

    Владелец заводится настоящий (`_probe_user`), а не случайный UUID: срез `T-107` мог позволить себе
    вымышленного владельца, потому что таблица была пробной, а настоящее отношение держит ссылку, и
    `owner_id` входит в состав AAD (§8.4) — без владельца шифртекст не собрать.

    Значения уходят параметрами (`%s`), имя отношения — композицией: иначе запрос собирается
    конкатенацией, и проверка превращается в тот самый шаблон, который запрещён.
    """
    credential_id = uuid7()
    owner_id = _probe_user(conn)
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
            "INSERT INTO {} (id, owner_id, kind, name, token_cipher, key_version, mask, state) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
        ).format(_relation()),
        (
            credential_id,
            owner_id,
            sealed.kind,
            name,
            sealed.token_cipher,
            sealed.key_version,
            sealed.mask,
            state,
        ),
    )
    return (credential_id, owner_id), sealed.token_cipher


def _table_stream(conn: psycopg.Connection[Any], relation: str = _RELATION) -> bytes:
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
        cursor.copy(
            sql.SQL("COPY {} TO STDOUT (FORMAT text)").format(sql.Identifier(relation))
        ) as result,
    ):
        while True:
            chunk = result.read()
            if not chunk:
                break
            chunks.append(bytes(chunk))
    return b"".join(chunks)


def _schema_stream(conn: psycopg.Connection[Any]) -> bytes:
    """Тот же поток `COPY`, но по **всем** таблицам схемы `public` — самая близкая к дампу замена из
    того, что исполняется без клиентских утилит (границы — модульный docstring).

    Смысл в том, чтобы «открытого значения в выгрузке нет» не стало утверждением про одну таблицу:
    утечка живёт в соседних отношениях (тексты отказов, `details` журнала), и именно там её ищут
    позже всего.
    """
    return b"".join(_table_stream(conn, relation) for relation in _schema_relations(conn))


def _schema_relations(conn: psycopg.Connection[Any]) -> list[str]:
    r"""Перечень отношении, которые обходит `_schema_stream`.

    `relkind = 'r'` — это и обычные таблицы, и **листовые партиции** разложенных отношений
    (`ADR-098`, ревизия `0013`, `T-204` срез `R1`). Разложенный родитель (`relkind = 'p'`) в
    перечень не входит: `COPY … TO STDOUT` по партиционированной таблице отказывает
    `WrongObjectType` с текстом `cannot copy from partitioned table` — это ограничение сервера,
    а не выбор среза (замер CI `49173549745`, job `миграции`: прежний обход `relkind IN ('r','p')`
    падал на `candles`, которого ни в одной прежней проверке этого файла не было).

    Покрытие при этом не сужается: строк у разложенного отношения нет своих — они лежат в
    партициях, а партиции в перечне (у пустого разложенного отношения строк нет вовсе, и читать
    нечего). Иностранные партиции (`relkind = 'f'`) перечнем не читаются: их у схемы `public` нет,
    а `COPY` по иностранной таблице требует стороннего сервера — это названная граница, а не
    пропуск.
    """
    relations = [
        str(row[0])
        for row in conn.execute(
            "SELECT c.relname FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind = 'r' "
            "ORDER BY c.relname"
        ).fetchall()
    ]
    assert relations, "в схеме `public` нет ни одной таблицы: схема не развёрнута"
    return relations


def _copy_stream_error(conn: psycopg.Connection[Any], relation: str) -> tuple[str, str]:
    """Пара `sqlstate` + текст отказа для `COPY … TO STDOUT`, который обязан состояться.

    Откат после отказа обязателен: соединение остаётся в состоянии `INERROR`, и следующая команда
    выдала бы `PipelineAborted` вместо настоящей причины.
    """
    try:
        _table_stream(conn, relation)
    except psycopg.Error as exc:
        conn.rollback()
        diag = getattr(exc, "diag", None)
        return (str(getattr(diag, "sqlstate", "") or ""), str(exc))
    raise AssertionError(f"ожидался отказ COPY по {relation!r}, а поток собрался")


def _violations(
    conn: psycopg.Connection[Any], statement: sql.SQL | sql.Composed, params: Sequence[Any]
) -> tuple[str, str]:
    """Вернуть пару `sqlstate` + имя ограничения для отказа, который обязан состояться.

    Откат после отказа обязателен: транзакция соединения остаётся в состоянии «откатить», и
    следующая проверка выдала бы `PipelineAborted` вместо настоящей причины.
    """
    try:
        _run(conn, statement, params)
    except psycopg.Error as exc:
        conn.rollback()
        diag = getattr(exc, "diag", None)
        return (
            str(getattr(diag, "sqlstate", "") or ""),
            str(getattr(diag, "constraint_name", "") or ""),
        )
    raise AssertionError("ожидался отказ базы, а вставка прошла")


# ─── форма колонок и round-trip ────────────────────────────────────────────────────────────────


def test_шифртекст_проходит_через_bytea_байт_в_байт(db: psycopg.Connection[Any]) -> None:
    r"""`bytea` возвращает шифртекст без изменений, а тип колонки — настоящий `bytea`.

    Перенос бинарных данных через текстовое представление (`\x`, перевод строки, `\0`) — тот класс
    порчи, который не виден ни на одном «человекочитаемом» замере: шифртекст выглядит целым, а тег
    GCM отказывает при чтении. Проверка сравнивает байты, а не «похожесть».

    Контрольная сумма снимается функцией `encode(sha256(...), 'hex')`, а не приведением `::text`:
    живой прогон в job'е `миграции` показал, что `bytea::text` — это байты в кодировке базы, а не
    шестнадцатеричная строка (`\xf1ce82…` вместо `f1ce82…`), то есть приведение само попадает в тот
    класс порчи, который проверка ловит.
    """
    (credential_id, owner_id), cipher = _insert(db, token=_CANARY_TOKEN)
    row = _fetchone(
        db,
        sql.SQL(
            "SELECT token_cipher, pg_typeof(token_cipher), octet_length(token_cipher), "
            "encode(sha256(token_cipher), 'hex') FROM {} WHERE id = %s"
        ).format(_relation()),
        (credential_id,),
    )
    stored, column_type, stored_bytes, stored_checksum = row[0], row[1], row[2], row[3]
    assert bytes(stored) == cipher
    assert column_type == "bytea"
    assert int(str(stored_bytes)) == len(cipher)
    assert stored_checksum == hashlib.sha256(cipher).hexdigest()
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
    db: psycopg.Connection[Any],
) -> None:
    """Копия версии в колонке и версия в заголовке значения — одно число (`ADR-043` п. 2).

    Колонка нужна, чтобы выбирать строки перед перешивкой, не расшифровывая. Если она разойдётся с
    заголовком, обход пропустит строку, а прогон будет выглядеть успешно.
    """
    (credential_id, _), cipher = _insert(db, token=_CANARY_TOKEN, active=2)
    row = _fetchone(
        db,
        sql.SQL("SELECT key_version, mask FROM {} WHERE id = %s").format(_relation()),
        (credential_id,),
    )
    assert row[0] == read_key_version(cipher) == 2
    assert row[1] == token_mask(_CANARY_TOKEN)
    assert _CANARY_BODY not in row[1]


def test_база_не_сверяет_копию_версии_с_заголовком(db: psycopg.Connection[Any]) -> None:
    """Сервер хранит копию `key_version` любой: сверка копии с заголовком — дело приложения.

    Это измерение обосновывает валидатор модели (`Credential._копия_версии_за_значением`,
    `ADR-051` п. 6): если бы база сверяла числа сама, второй сверкой в модели можно было бы
    пренебречь. Разъезд проверяется в обе стороны (`+1` и `-1`): «копия выставлена по заголовку» и
    «под заголовок подогнана копия» для читателя строки неразличимы, а обход перешивки выбирает
    строки именно по колонке.

    Строка с разъездом остаётся в базе до уборки по маркеру — это названный побочный эффект пробы:
    проверка обязана измерять принятие сервером, а не «исправное» состояние таблицы.
    """
    (credential_id, _), cipher = _insert(db, token=_CANARY_TOKEN, active=2)
    header = read_key_version(cipher)
    for drifted in (header + 1, header - 1):
        _run(
            db,
            sql.SQL("UPDATE {} SET key_version = %s WHERE id = %s").format(_relation()),
            (drifted, credential_id),
        )
        stored = _fetchone(
            db,
            sql.SQL("SELECT key_version FROM {} WHERE id = %s").format(_relation()),
            (credential_id,),
        )
        assert (
            int(str(stored[0])) == drifted
        ), f"разъезд {drifted} не записан: проверка не дошла до базы"
        assert read_key_version(cipher) == header, (
            "заголовок значения изменился вместе с колонкой: база сверяет числа сама, и второй "
            "сверкой в модели можно пренебречь"
        )


def test_строки_разных_версий_ключей_живут_в_одной_таблице(db: psycopg.Connection[Any]) -> None:
    """Значения, созданные до и после перевыпуска KEK, читаются одной связкой (`ADR-014` п. 3).

    Это половина свойства «ротация не объявляет половину токенов недоступной»; вторая половина —
    идемпотентная перешивка, проверенная оффлайном, и её живая часть ниже по файлу.
    """
    old_ids, old_cipher = _insert(db, token=_CANARY_TOKEN, active=1)
    new_ids, new_cipher = _insert(db, token=_CANARY_TOKEN, active=2)
    versions = [
        int(str(row[0]))
        for row in db.execute(
            sql.SQL("SELECT key_version FROM {} ORDER BY key_version").format(_relation())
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


def test_два_шифртекста_одного_токена_в_базе_разные(db: psycopg.Connection[Any]) -> None:
    """DEK на запись (`TZ` §8.4) видно и в выгрузке: одинаковый токен у разных строк не светится.

    Без отдельного ключа на запись дамп таблицы показал бы совпадающие значения и позволил бы
    группировать учётки по признаку «токен тот же» — даже не вскрывая криптографию.
    """
    _, first = _insert(db, token=_CANARY_TOKEN, kind=AAD_KIND_INVEST_SANDBOX)
    _, second = _insert(db, token=_CANARY_TOKEN, kind=AAD_KIND_INVEST_PROD)
    assert first != second
    row = _fetchone(db, sql.SQL("SELECT count(DISTINCT token_cipher) FROM {}").format(_relation()))
    assert row[0] == 2


# ─── выгрузка: открытого значения в ней нет ────────────────────────────────────────────────────


def test_выгрузка_не_содержит_открытого_токена(db: psycopg.Connection[Any]) -> None:
    """`AC-credentials-05` (1): в потоке данных нет ни токена целиком, ни его середины.

    Ищем середину, а не всё значение: маска легально показывает начало и конец, поэтому поиск по
    всему значению дал бы зелёный ответ уже на законной маски. Проверяются два потока: выгрузка
    отношения и выгрузка **всей** схемы `public` — утечка обычно живёт в «безобидном» соседнем поле,
    и проверка одной таблицы этого не увидела бы.
    """
    _, cipher = _insert(db, token=_CANARY_TOKEN)
    for label, stream in (("credentials", _table_stream(db)), ("схема public", _schema_stream(db))):
        assert stream, f"поток выгрузки {label} пуст: проверка ничего не проверяет"
        assert _CANARY_TOKEN.encode() not in stream, f"открытое значение в выгрузке {label}"
        assert _CANARY_BODY.encode() not in stream, f"середина токена в выгрузке {label}"
        # Поток читается: шифртекст в нём есть и лежит в hex-форме `bytea`, версия и маска — тоже.
        assert cipher.hex().encode() in stream, f"шифртекст не найден в выгрузке {label}"
        assert str(read_key_version(cipher)).encode() in stream, f"key_version в выгрузке {label}"
        assert (
            token_mask(_CANARY_TOKEN)[:4].encode() in stream
        ), f"маска не найдена в выгрузке {label}"


def test_поиск_в_выгрузке_не_пустой_и_ловит_открытое_значение(db: psycopg.Connection[Any]) -> None:
    """Проба чувствительности: если открытое значение попало в таблицу — поиск его находит.

    Без этой ветки «открытого токена в выгрузке нет» неотличимо от «мы искали не в том потоке».
    Колонка для посадки — законная колонка настоящего отношения: `check_error` (§4.2, «результат
    проверки»). В неё однажды запишут текст отказа брокера, и если в этом тексте окажется
    предъявленный токен, он уедет в выгрузку: проверяется реальный путь утечки, а не придуманная
    колонка `probe_leak` пробной таблицы среза `T-107` (`ADR-051` п. 8). Приём тот же, что у приёмки
    бэкапов `T-702` `R1`, где эталонное значение кладётся в дамп намеренно.
    """
    (credential_id, _), cipher = _insert(db, token=_CANARY_TOKEN)
    _run(
        db,
        sql.SQL("UPDATE {} SET check_error = %s WHERE id = %s").format(_relation()),
        (f"брокер отверг токен {_CANARY_BODY}", credential_id),
    )
    assert _CANARY_BODY.encode() in _table_stream(db), (
        "открытое значение в отношении есть, а его выгрузка его не показывает: предыдущая проверка "
        "смотрела не тот поток"
    )
    assert _CANARY_BODY.encode() in _schema_stream(db), (
        "открытое значение есть в отношении, а поток по всей схеме его не видит: обход схемы "
        "собран неверно"
    )
    assert cipher.hex().encode() in _table_stream(db)


def test_обход_схемы_накрывает_партиции_а_разложенный_родитель_не_читается(
    db: psycopg.Connection[Any],
) -> None:
    r"""Граница «всей схемы» после `0013`: разложенный родитель не читается, а его партиции — обязаны.

    Без этой пробы перечисление отношении можно сузить молча: например, взять идиому
    `relpartbound IS NULL` из `apps/jobs/integrity.py` (там она считает **объём** родителя и
    намеренно пропускает партиции, потому что объём партиции входит в объём родителя), и поток
    перестал бы видеть строки, лежащие в партициях, — включая открытое значение, посаженное в
    партицию. Проверка сажает канареечное значение в настоящую партицию настоящего отношения и
    требует найти его в потоке по схеме.

    Держатся три факта: отказ `COPY` по родителю (физическая причина, по которой его нельзя
    читать, и она обязана называться своим кодом, а не «базой отказало»), отсутствие родителя в
    перечне обхода и присутствие в перечне партиции вместе со значением в потоке.

    DDL партиции и строка выполняются **без** `_run`: тот фиксирует транзакцию, а зафиксированная
    партиция пережила бы прогон и досталась следующей живой проверке того же job'а — переносчик
    `packages/storage/partitions.py` заводит партиции сам и по своей процедуре (`ADR-098` п. 6), а
    чужая партиция месяца сделала бы его шаг несверяемым. Транзакция фикстуры откатывает и партицию,
    и строку, поэтому уборка по маркеру их не касается.
    """
    sqlstate, message = _copy_stream_error(db, _PARTITIONED_PARENT)
    assert (
        sqlstate == _WRONG_OBJECT_TYPE
    ), f"отказ COPY по разложенному родителю назван кодом {sqlstate!r}, а не {_WRONG_OBJECT_TYPE}"
    assert (
        "cannot copy from partitioned table" in message
    ), f"отказ COPY по {_PARTITIONED_PARENT!r} назван иначе: {message!r}"
    parent_kind = _fetchone(
        db, "SELECT relkind FROM pg_class WHERE relname = %s", (_PARTITIONED_PARENT,)
    )[0]
    assert str(parent_kind) == "p", (
        f"{_PARTITIONED_PARENT} в схеме имеет relkind {parent_kind!r}: отношение перестало быть "
        "разложенным по месяцам, и перечисление обхода теряет смысл"
    )
    assert _PARTITIONED_PARENT not in _schema_relations(
        db
    ), "разложенный родитель в перечне обхода: читать обязаны партиции, а не родителя"

    ddl = sql.SQL("CREATE TABLE {} PARTITION OF {} FOR VALUES FROM ({}) TO ({})").format(
        sql.Identifier(_PROBE_PARTITION),
        sql.Identifier(_PARTITIONED_PARENT),
        sql.Literal(_PROBE_PARTITION_FROM),
        sql.Literal(_PROBE_PARTITION_TO),
    )
    db.execute(ddl)
    db.execute(
        sql.SQL(
            "INSERT INTO {} (uid, interval, ts, open, high, low, close, volume, is_complete, "
            "source) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
        ).format(sql.Identifier(_PARTITIONED_PARENT)),
        (
            f"{_USER_MARKER}-dump-probe",
            "1d",
            _PROBE_PARTITION_FROM,
            "1.00000000",
            "2.00000000",
            "0.50000000",
            "1.50000000",
            7,
            False,
            _CANARY_BODY,
        ),
    )
    assert _PROBE_PARTITION in _schema_relations(db), (
        "партиция месяца не попала в перечень обхода: строки разложенного отношения в поток по "
        "всей схеме не уедут никогда"
    )
    assert _CANARY_BODY.encode() in _schema_stream(
        db
    ), "значение из партиции не видно в потоке по схеме: обход читает не партиции"


# ─── домены §4.2 и владелец: база, а не приложение ─────────────────────────────────────────────


@pytest.mark.parametrize(
    ("field", "bogus", "constraint"),
    [("kind", "invest_dev", _CK_KIND), ("state", "expired", _CK_STATE)],
    ids=["kind", "state"],
)
def test_домены_из_4_2_отклоняет_база(
    db: psycopg.Connection[Any], field: str, bogus: str, constraint: str
) -> None:
    """Выдуманные контур доступа и состояние отказавают живой базой, и отказ называет ограничение.

    Оба домена замкнуты (`ADR-051` п. 4). У `kind` тот же перечень, что входит в состав AAD
    (`ADR-043` п. 1): новое значение изменило бы привязку уже записанных строк, поэтому это правка
    контракта, а не «параметр» — и база обязана её держать, даже если приложение проверяет то же
    самое до шифрования.

    Имя ограничения в отказе — живое подтверждение имён, которые даёт модель отношений: офлайн
    сверка DDL модели и DDL ревизии (`tests/contract/test_identity_schema.py`) не знает, как
    ревизия назвала ограничения на площадке.

    Остальной набор полей корректен намеренно: строка, которая нарушает и `CHECK` домена, и ссылку
    на владельца, отвечает `23514` раньше (`ADR-028` п. 4), и отказ ссылки превратился бы в проверку
    домена.
    """
    assert (
        bogus not in CREDENTIAL_KINDS
    ), f"{bogus} вошло в перечень `kind` слоя: проба перестала измерять отказ домена"
    assert (
        bogus not in CREDENTIAL_STATES
    ), f"{bogus} вошло в перечень `state` слоя: проба перестала измерять отказ домена"
    owner_id = _probe_user(db)
    # Шифрование — законным значением `kind`: проба измеряет отказ **базы** по домену, а не отказ
    # AAD-слоя (слой на вымышленном `kind` отказал бы раньше, и база ничего бы не показала).
    sealed = seal_token(
        _CANARY_TOKEN,
        credential_id=uuid7(),
        owner_id=owner_id,
        kind=AAD_KIND_INVEST_SANDBOX,
        ring=_ring(1),
    )
    kind_value = AAD_KIND_INVEST_SANDBOX if field == "state" else bogus
    state_value = bogus if field == "state" else "active"
    sqlstate, constraint_name = _violations(
        db,
        sql.SQL(
            "INSERT INTO {} (id, owner_id, kind, name, token_cipher, key_version, mask, state) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
        ).format(_relation()),
        (
            uuid7(),
            owner_id,
            kind_value,
            _PROBE_NAME,
            sealed.token_cipher,
            sealed.key_version,
            sealed.mask,
            state_value,
        ),
    )
    assert (
        sqlstate == _CHECK_VIOLATION
    ), f"ожидался отказ ограничения домена ({_CHECK_VIOLATION}) для {field}, получено {sqlstate}"
    assert constraint_name == constraint, (
        f"отказ по {field} не называет ограничение {constraint}: имя ограничения живой базы "
        f"разошлось с именами модели ({constraint_name!r})"
    )
    assert _count(db, owner_id) == 0, "строка с выдуманным значением всё-таки записана"


def test_домен_state_шире_множества_производителей(db: psycopg.Connection[Any]) -> None:
    """`state = 'expiring'` база принимает, хотя производителя у этого значения ещё нет.

    Домен §4.2 заведён целиком, а не «тем, что уже пишут»: у значений `invalid` и `expiring`
    производителя появится только в следующих срезах `T-108` (read-only проверка токена и напоминания
    о сроке). Сузить ограничение до уже написанного означало бы, что следующий срез начал бы с правки
    схемы, а не с кода, и правка утратила бы связь с §4.2 (тот же довод, что у домена оснований
    `ADR-028`, где проверка шире множества писателей).
    """
    assert "expiring" in CREDENTIAL_STATES, "перечень слоя не покрывает §4.2: проверка пуста"
    (credential_id, owner_id), _ = _insert(db, token=_CANARY_TOKEN, state="expiring")
    row = _fetchone(
        db,
        sql.SQL("SELECT state FROM {} WHERE id = %s").format(_relation()),
        (credential_id,),
    )
    assert row[0] == "expiring"
    assert _count(db, owner_id) == 1


def test_owner_id_ссылается_на_users_а_restrict_не_отпускает_владельца(
    db: psycopg.Connection[Any],
) -> None:
    """Ссылка работает в обе стороны: `23503` на вымышленного владельца и на его удаление.

    §4 и `ADR-051` п. 2: `owner_id` — часть AAD (§8.4), поэтому строка без владельца не может быть ни
    записана, ни прочитана; учётная запись архивируется, а не удаляется, и удаление владельца не
    должно превращать чужой токен в «бесхозный».

    Проверка в обе стороны нужна потому, что `RESTRICT` и `NO ACTION` дают одинаковый отказ при
    вставке и разные при удалении: «ссылка есть» без второй половины не отличает один режим от
    другого.
    """
    sealed = seal_token(
        _CANARY_TOKEN,
        credential_id=uuid7(),
        owner_id=uuid7(),
        kind=AAD_KIND_INVEST_SANDBOX,
        ring=_ring(1),
    )
    ghost = uuid7()
    sqlstate, constraint_name = _violations(
        db,
        sql.SQL(
            "INSERT INTO {} (id, owner_id, kind, name, token_cipher, key_version, mask, state) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
        ).format(_relation()),
        (
            uuid7(),
            ghost,
            AAD_KIND_INVEST_SANDBOX,
            _PROBE_NAME,
            sealed.token_cipher,
            sealed.key_version,
            sealed.mask,
            "active",
        ),
    )
    assert (
        sqlstate == _FK_VIOLATION
    ), f"ожидался отказ ссылки ({_FK_VIOLATION}), получено {sqlstate}"
    assert constraint_name == _FK_OWNER, (
        f"отказ ссылки не называет ограничение {_FK_OWNER}: имя внешнего ключа живой базы разошлось "
        f"с именами модели ({constraint_name!r})"
    )

    owner_id = _probe_user(db)
    credential_id = uuid7()
    _run(
        db,
        sql.SQL(
            "INSERT INTO {} (id, owner_id, kind, name, token_cipher, key_version, mask, state) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
        ).format(_relation()),
        (
            credential_id,
            owner_id,
            AAD_KIND_INVEST_SANDBOX,
            _PROBE_NAME,
            sealed.token_cipher,
            sealed.key_version,
            sealed.mask,
            "active",
        ),
    )
    assert _count(db, owner_id) == 1
    sqlstate, _constraint = _violations(
        db, sql.SQL("DELETE FROM {} WHERE id = %s").format(sql.Identifier("users")), (owner_id,)
    )
    assert sqlstate == _FK_VIOLATION, (
        f"ожидался отказ ссылки при удалении владельца ({_FK_VIOLATION}), получено {sqlstate}: "
        "`ON DELETE RESTRICT` из §4 не держится на живой базе"
    )
    assert _count(db, owner_id) == 1, "строка доступа осталась с удалённым владельцем"


def test_отношение_не_append_only_и_правку_держит_роль_приложения(
    db: psycopg.Connection[Any],
) -> None:
    """Строка доступа правится и удаляется: `UPDATE` и `DELETE` здесь законны по смыслу (§4.2, `ADR-051` п. 5).

    Журналы схемы (`audit_log`, `web_audit_outbox`) приложению править нельзя, и это держит шаг
    «append-only права роли приложения» (`test_postgres_roles.py`). Здесь проверяется обратное —
    что `credentials` не записан в тот же реестр по ошибке: перешивка значения на активный KEK,
    итог read-only проверки и отзыв доступа (`state = 'revoked'`) правят строку на месте, а
    append-only на этом отношении сделал бы будущую ротацию ключей невозможной.

    Проверяется связь отношения с реестром append-only и самим слоем (`packages/storage/base.py`), и
    правка строки этим же соединением: офлайн-контракт читает текст `roles.sql`, живая половина
    смотрит, что разрешение не отозвано на площадке.
    """
    assert _RELATION not in APPEND_ONLY_TABLES, (
        "`credentials` попало в реестр append-only: перешивка значения и итог проверки требуют "
        "`UPDATE` (`ADR-043` п. 4), а append-only означал бы невозможную ротацию ключей"
    )
    (credential_id, owner_id), cipher = _insert(db, token=_CANARY_TOKEN, active=1)
    rekeyed = rekey_token_cipher(
        cipher,
        credential_id=credential_id,
        owner_id=owner_id,
        kind=AAD_KIND_INVEST_SANDBOX,
        ring=_ring(2),
    )
    assert (
        rekeyed.verdict == "rekeyed"
    ), f"перешивка живой строки дала исход {rekeyed.verdict!r}, а не rekeyed"
    assert rekeyed.mask == token_mask(_CANARY_TOKEN), "маска после перешивки не пересчитана"
    _run(
        db,
        sql.SQL(
            "UPDATE {} SET token_cipher = %s, key_version = %s, rotated_at = now(), "
            "last_check_at = now(), last_check_ok = true, state = 'active' WHERE id = %s"
        ).format(_relation()),
        (rekeyed.token_cipher, rekeyed.key_version, credential_id),
    )
    row = _fetchone(
        db,
        sql.SQL(
            "SELECT key_version, rotated_at IS NOT NULL, last_check_ok FROM {} WHERE id = %s"
        ).format(_relation()),
        (credential_id,),
    )
    assert int(str(row[0])) == 2, "версия в колонке не обновилась: обход выбирал бы строку впустую"
    assert row[1] is True, "`rotated_at` не записан: §4.2 не описывает момент перешивки"
    assert row[2] is True, "`last_check_ok` не различает «не проверяли» и «проверка прошла»"
    assert read_key_version(rekeyed.token_cipher) == 2
    assert (
        open_token(
            rekeyed.token_cipher,
            credential_id=credential_id,
            owner_id=owner_id,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(2),
        )
        == _CANARY_TOKEN
    )
    _run(db, sql.SQL("DELETE FROM {} WHERE id = %s").format(_relation()), (credential_id,))
    assert _count(db, owner_id) == 0


# ─── форма шифртекста и перешивка ──────────────────────────────────────────────────────────────


def test_база_форму_шифртекста_не_проверяет_a_guard_живёт_в_слое(
    db: psycopg.Connection[Any],
) -> None:
    """Сервер принимает открытый токен в `token_cipher` молча — значит отсечка обязана быть в слое.

    Это основание, по которому `ensure_token_ciphertext` и валидатор модели существуют, а не
    «CHECK в базе»: `bytea` форму не проверяет, а CHECK по шифртексту означал бы дублирование
    криптографического формата в SQL. Одновременно проверяется, что при чтении такого значения слой
    отказывает, а не возвращает то, что лежало в колонке.

    Мусорная строка остаётся в базе до уборки по маркеру — названный побочный эффект пробы: проверка
    обязана измерять именно принятие сервером.
    """
    owner_id = _probe_user(db)
    credential_id = uuid7()
    _run(
        db,
        sql.SQL(
            "INSERT INTO {} (id, owner_id, kind, name, token_cipher, key_version, mask, state) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
        ).format(_relation()),
        (
            credential_id,
            owner_id,
            AAD_KIND_INVEST_SANDBOX,
            "нарушение формы §8.4",
            _CANARY_TOKEN.encode(),
            1,
            token_mask(_CANARY_TOKEN),
            "active",
        ),
    )
    stored = bytes(
        _fetchone(
            db,
            sql.SQL("SELECT token_cipher FROM {} WHERE id = %s").format(_relation()),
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


def test_значение_прежней_версии_перешивается_на_месте(db: psycopg.Connection[Any]) -> None:
    """Перешивка строки меняет `token_cipher` и `key_version` и не трогает прочие строки.

    Проба нужна, чтобы будущий обход опирался на свойство, а не на предположение: до перешивки
    строка лежит под прежней версией, после записи нового шифртекста читается активной связкой,
    версия в колонке совпадает с заголовком нового конверта, а соседняя строка сохраняет и
    шифртекст, и версию, и остаётся читаемой (её перешивка — отдельный шаг обхода, а не побочный
    эффект текущей записи).

    Отличие от оффлайновой половины (`ADR-043` п. 4): здесь значение пережило запись в `bytea` и
    обратно, то есть перешивка работает с байтами колонки, а не только с байтами из памяти.
    """
    old_ids, old_cipher = _insert(db, token=_CANARY_TOKEN, active=1)
    other_ids, other_cipher = _insert(db, token=_CANARY_OTHER, active=1, name="соседняя строка")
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
        db,
        sql.SQL("SELECT key_version FROM {} WHERE id = %s").format(_relation()),
        (credential_id,),
    )
    assert before[0] == 1, "до перешивки строка обязана лежать под прежней версией"
    _run(
        db,
        sql.SQL("UPDATE {} SET token_cipher = %s, key_version = %s WHERE id = %s").format(
            _relation()
        ),
        (rekeyed.token_cipher, rekeyed.key_version, credential_id),
    )
    rows = [
        (row[0], bytes(row[1]), int(str(row[2])))
        for row in db.execute(
            sql.SQL("SELECT id, token_cipher, key_version FROM {} ORDER BY key_version").format(
                _relation()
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
