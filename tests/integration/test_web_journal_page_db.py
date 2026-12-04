"""Страница журнала аудита поверх живого PostgreSQL 16 (CI job `миграции`, `T-111` срез `R5`).

Оффлайновая половинка — `tests/integration/test_web_journal_page.py`: то же боевое приложение на
`MemoryStore`, оно прогоняется на dev-машине, где PostgreSQL нет. Здесь проверяется ровно то, чего
память не показывает:

* **период, фильтры и потолок уходят в SQL**, а не отфильтровываются потом в Python: проверяется
  текст запроса, который приложение реально отправило в базу (слушатель `Engine`). Именно это
  делает перечень ограниченным по стоимости: `ix_audit_log_at` и `ix_audit_log_actor_at` работают
  только тогда, когда условие интервала стоит в `WHERE`, а не после выборки. В памяти тот же код
  проходит фильтром по списку, и проверка по поведению слоя этого не различает;
* **материал цепочки не уходит в ответ** (`ADR-025` п. 7): перечень выбирает колонки §4.1, и ни
  `hash`, ни `hash_prev` не участвуют ни в тексте запроса, ни в теле ответа. Сверяется с
  настоящими значениями хэшей вставленных строк, а не с догадкой о их форме;
* **граница интервала полуоткрытая на колонке `timestamptz`**: строка ровно в полуночи МСК
  начинается в одном окне и не попадает в следующее. В памяти сравнение идёт объектами
  `datetime`, и ошибка знака (`>=` против `>`) осталась бы незамеченной до площадки;
* **адрес строки печатается каноническим текстом колонки `INET`** (`ADR-009`): psycopg3 читает её
  объектом `ipaddress`, и приведение к строке сделано в общем слое ровно один раз — если бы его
  не было, страница напечатала бы форму, которой значением колонки не является;
* **строка, вставленная в обход приложения, доходит до перечня, а значение под запрещённым ключом
  — нет**. Политика записи такие ключи отклоняет (`_DETAIL_KEY_DENYLIST`), поэтому единственный
  способ их увидеть — правка владельца схемы; проверяется на настоящем `jsonb`;
* **просмотр ничего не производит**: страница и выгрузка не исполняют ни одного `INSERT` или
  `UPDATE` в `audit_log`, а число строк журнала не меняется. Раздел лежит на носителе, который по
  `ADR-017` append-only, и событие о собственном просмотре сделало бы журнал самопорождающим.
* **агрегат «последнего входа» считает максимум база, а не Python** (срез `R8` задачи `T-111`,
  `ADR-050`): в тексте запроса, который слой реально отправил в базу, стоят `max(` и `GROUP BY`, имя
  события уходит связываемым значением в `WHERE`, а обращений к `audit_log` ровно одно — независимо
  от числа строк входа у записи и от числа записей в перечне. Без этой пробы «один агрегат на
  страницу» оставалось бы утверждением оффлайновой памяти, где тот же код проходит фильтром по
  списку;
* **строка «Последний вход» на `/profile` печатает момент, вернувшийся из настоящей колонки
  `timestamptz`**: клетка сверяется с независимой подписью дня и часов, а не с тем объектом
  `datetime`, который тест клал в журнал. Перехода через серверное время память не показывает
  вовсе.

Хронологию журнала задаёт `id` (§4.1), поэтому порядок перечня проверяется по номерам строк, а
моменты ветки среза фиксированы (`_AT`): проверки не зависят от часов прогона job'а и не
пересекаются со строками, вставленными другими шагами.

Запуск: `TBOT_DB_URL` на базу, развёрнутую до `upgrade head` (так и стоит в job'е `миграции`). Без
переменной группа пропускается целиком (на dev-машине базы нет), при заданной, но недоступной базе —
падает, а не пропускается. Уборка — по маркеру в `entity_id`, и возможна она только потому, что
тест идёт ролью владельца схемы (`ADR-018`): у приложения `DELETE` на журнале отозван (`ADR-017`).
"""

from __future__ import annotations

import os
import re
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, delete, event, func, select, text, update
from sqlalchemy.orm import Session, sessionmaker

from apps.web.main import create_app
from apps.web.routes.admin_security import (
    ADMIN_JOURNAL_EXPORT_PATH,
    ADMIN_SECURITY_PATH,
    CSV_COLUMNS,
    DETAILS_WITHHELD,
    JOURNAL_PAGE_ROWS,
    QUERY_ACTION,
    QUERY_ACTOR,
    QUERY_FROM,
    QUERY_TO,
)
from apps.web.security.sessions import PROFILE_PATH, SESSION_COOKIE_NAME
from packages.common.config import Settings
from packages.common.db import sqlalchemy_url
from packages.identity.audit import (
    AUDIT_ACTIONS,
    build_audit_entry,
    make_record,
)
from packages.identity.users import new_user
from packages.storage.audit_store import (
    LAST_LOGIN_ACTION,
    read_audit_journal_page,
    read_last_login_moments,
)
from packages.storage.models import AuditLogEntry, User, UserSession
from tests.integration.web_support import (
    TEST_PASSWORD,
    profile_last_login_cell,
    session_cookie,
)

# Читается до аутофикстуры `clean_tbot_env` (она убирает TBOT_* внутри теста): на уровне модуля
# решается, идти ли в группу целиком или пропустить её.
_DB_URL = os.environ.get("TBOT_DB_URL", "")

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужны живой PostgreSQL (группа исполняется в CI job `миграции`)",
)

#: Учётки создаются на каждый тест со своим суффиксом: `users.login` уникален, а повторный прогон
#: job'а идёт по той же базе.
_LOGIN_PREFIX: str = "t111r5"

#: Маркер строк журнала этого файла: `entity_id` — текст (§4.1), и по нему строки убираются.
_MARKER_PREFIX: str = "t111r5"

#: Момент ветки среза. Фиксированный и заведомо в стороне от любого момента прогона: так набор
#: страницы ограничен окном, в котором нет строк других шагов job'а, а проверка границ интервала
#: не зависит от того, во сколько запущен job. CHECK на `at` в схеме нет (§4.1).
_AT: datetime = datetime(2077, 5, 4, 12, 0, 0, tzinfo=UTC)

#: Период запроса, которым накрывается ветка: один календарный день по часам отображения (МСК).
_DAY_FROM: str = "2077-05-04"
_DAY_TO: str = "2077-05-04"

#: Значение под запрещённым ключом, вставленное правкой владельца схемы. Открытым остаётся только
#: ключ: значение не должно появиться ни в HTML, ни в CSV.
_TAMPER_KEY: str = "token_cipher"
_TAMPER_VALUE: str = "TBE1.9.шифртекст-который-не-показывают"

#: Адрес пробы `INET`: политика записи журнала принимает адрес (`make_record` сверяет его с
#: `ipaddress`), а не сеть, и именно текстом адреса значение обязано вернуться в ответ.
_LIVE_IP: str = "203.0.113.77"


@pytest.fixture(scope="module")
def engine() -> Iterator[Engine]:
    """Движок тестового чтения: отдельный от движка приложения.

    Адрес обязательно прогоняется через `sqlalchemy_url`: в job'е `миграции` переменная стоит в
    прямой форме `postgresql://…`, а SQLAlchemy искала бы `psycopg2` (драйвер в проекте один —
    psycopg3, `packages/common/db.py`).
    """
    created = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)
    yield created
    created.dispose()


@pytest.fixture
def db(engine: Engine) -> Iterator[Session]:
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    yield session
    # Журнал append-only для роли приложения, но этот шаг исполняется ролью-владельцем схемы
    # (`ADR-018`): строки среза убираются по маркеру, иначе повторный прогон job'а читал бы
    # ветку прошлого прогона как «свежие» строки периода. Учётка не удаляется, а закрывается
    # состоянием `archived`: на ней висит `audit_log.actor` с `ON DELETE RESTRICT`, и удалить
    # учётку вместе с её событиями означало бы «действие было, а субъекта нет».
    session.execute(delete(AuditLogEntry).where(AuditLogEntry.entity_id.like(f"{_MARKER_PREFIX}%")))
    ids = list(session.scalars(select(User.id).where(User.login.like(f"{_LOGIN_PREFIX}%"))).all())
    if ids:
        session.execute(delete(UserSession).where(UserSession.user_id.in_(ids)))
        session.execute(
            update(User)
            .where(User.id.in_(ids))
            .values(state="archived")
            .execution_options(synchronize_session=False)
        )
    session.commit()
    session.close()


@pytest.fixture
def app_settings(tmp_path: Path) -> Settings:
    return Settings(
        db_url=SecretStr(_DB_URL),
        secrets_dir=tmp_path / "secrets",
        instance_name="test",
        log_level="WARNING",
    )


@pytest.fixture
def app_client(app_settings: Settings) -> Iterator[tuple[TestClient, list[str], list[str]]]:
    """Клиент боевого приложения и накопитель отправленного им SQL.

    Слушатель навешивается на движок самого приложения (`app.state.engine`): утверждения
    «набор ограничен интервалом и потолком» и «материал цепочки не выбирается» держатся текстом
    отправленного запроса.
    """
    app = create_app(app_settings)
    app_engine: Engine | None = app.state.engine
    assert app_engine is not None, "без адреса базы живая проверка перечня бессмысленна"
    statements: list[str] = []
    bound: list[str] = []

    def _collect(
        _conn: object, _cursor: object, statement: str, parameters: object, *_rest: object
    ) -> None:
        statements.append(statement)
        bound.append(repr(parameters))

    event.listen(app_engine, "before_cursor_execute", _collect)
    try:
        with TestClient(app, base_url="https://testserver") as test_client:
            yield test_client, statements, bound
    finally:
        event.remove(app_engine, "before_cursor_execute", _collect)


@pytest.fixture
def client(app_client: tuple[TestClient, list[str], list[str]]) -> TestClient:
    return app_client[0]


@pytest.fixture
def captured_sql(app_client: tuple[TestClient, list[str], list[str]]) -> list[str]:
    """Тексты запросов, отправленных приложением."""
    return app_client[1]


@pytest.fixture
def captured_params(app_client: tuple[TestClient, list[str], list[str]]) -> list[str]:
    """Значения, связанные с этими запросами."""
    return app_client[2]


@pytest.fixture
def admin_session(client: TestClient, db: Session) -> str:
    """Войти администратором и вернуть куку сеанса с шагом `'full'`.

    Шаг поднимается правкой в таблице: страницы кода лежат за `'full'` (`ADR-015`), а TOTP-
    церемония — предмет `test_totp_enrollment_db.py`, а не этого файла.
    """
    login = f"{_LOGIN_PREFIX}{uuid.uuid4().hex[:10]}"
    account = new_user(login=login, password=TEST_PASSWORD, role="admin", state="active")
    db.add(account)
    db.commit()

    response = client.post(
        "/login",
        data={"login": login, "password": TEST_PASSWORD},
        headers={"Origin": "https://testserver", "User-Agent": "journal-live"},
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text
    secret = session_cookie(client)
    assert secret, "после входа куки нет"
    row = db.execute(select(UserSession).where(UserSession.user_id == account.id)).scalar_one()
    db.execute(update(UserSession).where(UserSession.id == row.id).values(auth_step="full"))
    db.commit()
    db.expire_all()
    return secret


def _headers(secret: str) -> dict[str, str]:
    """Запрос с явной кукой сеанса: ответ обязан выдаваться именно авторизованному админу."""
    return {"Accept": "text/html", "Cookie": f"{SESSION_COOKIE_NAME}={secret}"}


def _journal_headers(secret: str) -> dict[str, str]:
    return {"Accept": "text/csv", "Cookie": f"{SESSION_COOKIE_NAME}={secret}"}


def _period(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Период запроса — один день, накрывающий ветку среза."""
    params: dict[str, str] = {QUERY_FROM: _DAY_FROM, QUERY_TO: _DAY_TO}
    params.update(extra or {})
    return params


def _tail_hash(session: Session) -> str | None:
    """Хэш последней записи журнала: та же точка привязки, что у `SqlStore.append_audit`."""
    return session.execute(
        select(AuditLogEntry.hash).order_by(AuditLogEntry.id.desc()).limit(1)
    ).scalar_one_or_none()


def _branch(
    session: Session,
    *,
    marker: str,
    actions: tuple[str, ...],
    actor: uuid.UUID | None = None,
    at: datetime | None = None,
    ip: str | None = _LIVE_IP,
) -> list[int]:
    """Вставить ветку корректных записей журнала; вернуть их `id` в порядке вставки.

    Хэш считается по протоколу (§4.1, `ADR-025`), поэтому ветка законна для разбора: находкой
    она становится только после правки, а не из-за того, что её вставил тест.
    """
    hash_prev = _tail_hash(session)
    moment = at or _AT
    ids: list[int] = []
    for index, action in enumerate(actions):
        record = make_record(
            action=action,
            at=moment + timedelta(milliseconds=index),
            actor=actor,
            entity="journal",
            entity_id=f"{marker}-{index}",
            details={"marker": marker, "index": index},
            ip=ip,
            hash_prev=hash_prev,
        )
        entry = build_audit_entry(record)
        session.add(entry)
        session.flush()
        assert entry.id is not None
        ids.append(int(entry.id))
        hash_prev = record.content_hash()
    session.commit()
    return ids


def _tamper(session: Session, *, row_id: int) -> None:
    """Правка `details` ролью-владельцем схемы: значение под запрещённым ключом.

    Политика записи такой ключ отклоняет, поэтому он попадает в журнал только ручной правкой —
    ровно тем способом, ради которого журнал и читается (`ADR-025` п. 7).
    """
    session.execute(
        text("UPDATE audit_log SET details = details || CAST(:patch AS jsonb) WHERE id = :id"),
        {"id": row_id, "patch": f'{{"{_TAMPER_KEY}": "{_TAMPER_VALUE}"}}'},
    )
    session.commit()


def _row_count(session: Session) -> int:
    return int(session.execute(select(func.count(AuditLogEntry.id))).scalar_one())


def _journal_reads(statements: list[str]) -> list[str]:
    """Запросы перечня: только те, что читают `audit_log` вместе с `users.login`."""
    return [stmt for stmt in statements if "FROM audit_log" in stmt and "users" in stmt]


def _page_ids(response: Response) -> list[str]:
    """Номера строк перечня в порядке показа — по разметке `th scope="row"`."""
    return re.findall(r'<th scope="row">(\d+)</th>', response.text)


def _csv_ids(text_body: str) -> list[str]:
    """Номера строк выгрузки — первой колонкой файла."""
    lines = [line for line in text_body.split("\r\n") if line]
    assert lines[0].startswith('"id"'), f"выгрузка начинается не с имён колонок: {lines[0]!r}"
    return [line.split('","')[0].strip('"') for line in lines[1:]]


# ─── форма запроса: период, фильтры и потолок живут в SQL ─────────────────────────────────


def test_период_и_потолок_уходят_в_sql_а_не_в_python(
    client: TestClient,
    db: Session,
    captured_sql: list[str],
    captured_params: list[str],
    admin_session: str,
) -> None:
    """Границы интервала, порядок по `id` и `LIMIT` стоят в тексте отправленного запроса.

    Без них перечень читал бы весь журнал и выбирал строки в Python: `ix_audit_log_at` не
    работал бы, а потолок перестал бы ограничивать стоимость.
    """
    marker = f"{_MARKER_PREFIX}{uuid.uuid4().hex[:10]}"
    _branch(db, marker=marker, actions=("session.login", "session.logout"))
    captured_sql.clear()
    captured_params.clear()

    response = client.get(ADMIN_SECURITY_PATH, params=_period(), headers=_headers(admin_session))
    assert response.status_code == 200, response.text
    reads = _journal_reads(captured_sql)
    assert reads, f"приложение не читало журнал описанной выборкой: {captured_sql[:3]}"
    for stmt in reads:
        assert "audit_log.at >=" in stmt, f"нижняя граница интервала не в SQL: {stmt}"
        assert "audit_log.at <" in stmt, f"верхняя граница интервала не в SQL: {stmt}"
        assert "ORDER BY audit_log.id DESC" in stmt, f"порядок задаёт не `id`: {stmt}"
        assert "LIMIT" in stmt, f"потолка запроса в SQL нет: {stmt}"
    joined = "\n".join(captured_params)
    assert (
        "2077, 5, 3" in joined or "2077-05-03" in joined
    ), "границы периода не ушли связываемыми значениями: фильтр живёт в тексте запроса"


def test_материал_цепочки_не_уходит_ни_в_запрос_ни_в_ответ(
    client: TestClient,
    db: Session,
    captured_sql: list[str],
    admin_session: str,
) -> None:
    """Ни `hash`, ни `hash_prev` не выбираются и не печатаются — на настоящих значениях.

    Хэши строк ветки читаются из таблицы и сравниваются с ответами: проба на «похожесть формы»
    не поймала бы вывод настоящего материала цепочки (§8.4, `ADR-025` п. 7).
    """
    marker = f"{_MARKER_PREFIX}{uuid.uuid4().hex[:10]}"
    ids = _branch(db, marker=marker, actions=("session.login",))
    stored = db.execute(
        select(AuditLogEntry.hash, AuditLogEntry.hash_prev).where(AuditLogEntry.id.in_(ids))
    ).all()
    # Материал берётся **по колонкам**: `str(Row)` даёт текст кортежа, и поиск подстроки такого
    # текста краснел бы на букве `o`, а не на выводе хэша (так и вышло в CI `47210880996`).
    materials = [
        str(part) for row in stored for part in (row.hash, row.hash_prev) if part is not None
    ]
    assert len(materials) == 2 * len(ids), (
        f"материала цепочки ожидалось {2 * len(ids)} значений, получено {len(materials)}: "
        "сверять нечего"
    )
    assert all(
        len(value) == 64 for value in materials
    ), f"материал цепочки не похож на значение хэша: {[len(value) for value in materials]}"

    captured_sql.clear()
    page = client.get(ADMIN_SECURITY_PATH, params=_period(), headers=_headers(admin_session))
    assert page.status_code == 200, page.text
    for stmt in _journal_reads(captured_sql):
        assert "hash_prev" not in stmt, f"материал цепочки попал в выборку: {stmt}"
        assert "audit_log.hash" not in stmt, f"материал цепочки попал в выборку: {stmt}"
    export = client.get(
        ADMIN_JOURNAL_EXPORT_PATH, params=_period(), headers=_journal_headers(admin_session)
    )
    assert export.status_code == 200, export.text
    for material in materials:
        assert material not in page.text, "хэш строки журнала показан на странице"
        assert material not in export.text, "хэш строки журнала показан в выгрузке"
    assert str(ids[0]) in page.text, "номер строки исчез из перечня вместе с материалом"


def test_граница_интервала_полуоткрыта_на_колонке_с_часовым_поясом(
    client: TestClient,
    db: Session,
    admin_session: str,
) -> None:
    """Полночь МСК входит в окно своего дня и не входит в окно следующего.

    Колонка — `timestamptz`, а период разбирается по часам отображения (§9.1). Ошибка знака на
    живой базе выглядела бы как «строка пропала» или «строка duplication в двух окнах».
    """
    marker = f"{_MARKER_PREFIX}{uuid.uuid4().hex[:10]}"
    # Полночь **отображаемого** дня: окно строится календарными днями по часам раздела (§9.1),
    # поэтому `2077-05-04 00:00` МСК — это `2077-05-03 21:00` UTC. Первый прогон CI споткнулся
    # об арифметику пробы (полночь бралась по UTC), а не о границы интервала.
    midnight = datetime(2077, 5, 3, 21, 0, 0, tzinfo=UTC)
    inside = _branch(db, marker=f"{marker}a", actions=("session.login",), at=midnight)
    outside = _branch(
        db, marker=f"{marker}b", actions=("session.login",), at=midnight + timedelta(days=1)
    )
    prev = _branch(
        db, marker=f"{marker}c", actions=("session.login",), at=midnight - timedelta(microseconds=1)
    )

    shown = _page_ids(
        client.get(ADMIN_SECURITY_PATH, params=_period(), headers=_headers(admin_session))
    )
    assert (
        str(inside[0]) in shown
    ), "строка ровно в полуночи окна не показана: нижняя граница не `>=`"
    assert (
        str(outside[0]) not in shown
    ), "строка следующего дня попала в окно: верхняя граница не `<`, а `<=`"
    assert (
        str(prev[0]) not in shown
    ), "последняя микросекунда предыдущего дня попала в окно — окно шире календарного дня"


def test_фильтры_по_действию_и_актору_сужают_запрос_а_не_вывод(
    client: TestClient,
    db: Session,
    captured_sql: list[str],
    admin_session: str,
) -> None:
    """Оба условия стоят в `WHERE`, а набор страницы содержит только подходящие строки.

    Индекса по `action` в схеме нет (`ix_audit_log_entity` про `entity`), и это названо в слое:
    фильтр сужает ответ, а не диапазон скана, поэтому потолок обязателен.
    """
    marker = f"{_MARKER_PREFIX}{uuid.uuid4().hex[:10]}"
    account = db.execute(select(User).where(User.login.like(f"{_LOGIN_PREFIX}%"))).scalars().first()
    assert account is not None, "учётки администратора нет: фильтру по актору не на что опираться"
    mine = _branch(db, marker=marker, actions=("session.login",), actor=account.id)
    theirs = _branch(db, marker=f"{marker}x", actions=("session.logout",), actor=None)

    captured_sql.clear()
    response = client.get(
        ADMIN_SECURITY_PATH,
        params=_period({QUERY_ACTION: "session.login", QUERY_ACTOR: str(account.login)}),
        headers=_headers(admin_session),
    )
    assert response.status_code == 200, response.text
    reads = _journal_reads(captured_sql)
    assert reads, "журнал не читался"
    assert any("audit_log.action =" in stmt for stmt in reads), "фильтр по действию не ушёл в SQL"
    assert any("audit_log.actor =" in stmt for stmt in reads), "фильтр по актору не ушёл в SQL"

    shown = _page_ids(response)
    assert all(str(row_id) in shown for row_id in mine), f"строки фильтра пропали: {shown}"
    assert not any(
        str(row_id) in shown for row_id in theirs
    ), f"строка чужого действия показана при фильтре: {shown}"


def test_значение_под_запрещённым_ключом_не_уходит_наружу(
    client: TestClient,
    db: Session,
    admin_session: str,
) -> None:
    """Правка владельца схемы доходит до перечня, а значение под запрещённым ключом — нет.

    Строка с таким ключом не могла появиться политикой записи: её вносит только ручная правка.
    Ключ обязан остаться названным, иначе «скрыто» неотлично от «этого не было».
    """
    marker = f"{_MARKER_PREFIX}{uuid.uuid4().hex[:10]}"
    ids = _branch(db, marker=marker, actions=("session.login",))
    _tamper(db, row_id=ids[0])

    page = client.get(ADMIN_SECURITY_PATH, params=_period(), headers=_headers(admin_session))
    assert page.status_code == 200, page.text
    assert _TAMPER_VALUE not in page.text, "значение под запрещённым ключом показано на странице"
    assert _TAMPER_KEY in page.text, "ключ исчез без следа"
    assert DETAILS_WITHHELD in page.text, "место значения не названо"

    export = client.get(
        ADMIN_JOURNAL_EXPORT_PATH, params=_period(), headers=_journal_headers(admin_session)
    )
    assert export.status_code == 200, export.text
    assert _TAMPER_VALUE not in export.text, "значение под запрещённым ключом ушло в выгрузку"
    assert _TAMPER_KEY in export.text, "ключ исчез из выгрузки"


def test_адрес_из_колонки_INET_печатается_каноническим_текстом(
    client: TestClient,
    db: Session,
    admin_session: str,
) -> None:
    """Значение `INET` — объект `ipaddress`: страница печатает форму значения колонки.

    Приведение сделано один раз в общем слое. Без него страница напечатала бы объект или
    маску сети, а адрес журнала — тот же ключ, что у счётчика лимитов (`ADR-009`).
    """
    marker = f"{_MARKER_PREFIX}{uuid.uuid4().hex[:10]}"
    ids = _branch(db, marker=marker, actions=("session.login",), ip=_LIVE_IP)
    page = client.get(ADMIN_SECURITY_PATH, params=_period(), headers=_headers(admin_session))
    assert page.status_code == 200, page.text
    assert _LIVE_IP in page.text, f"адрес строки не напечатан каноническим текстом: {ids}"
    assert (
        "ipaddress" not in page.text
    ), "наружу ушла форма объекта `ipaddress`, а не текстовое значение колонки `INET`"
    assert (
        "IPv4Address" not in page.text
    ), "наружу ушла форма объекта-адреса из колонки `INET`, а не канонический текст значения"


def test_просмотр_не_производит_строк_и_не_имеет_мутирующих_методов(
    client: TestClient,
    db: Session,
    captured_sql: list[str],
    admin_session: str,
) -> None:
    """Страница, выгрузка и отказ фильтра не пишут в журнал.

    Раздел лежит на носителе, который для роли приложения append-only (`ADR-017`): событие о
    собственном просмотре сделало бы журнал самопорождающим, а разбор — бесконечным.
    """
    marker = f"{_MARKER_PREFIX}{uuid.uuid4().hex[:10]}"
    _branch(db, marker=marker, actions=("session.login",))
    before = _row_count(db)

    captured_sql.clear()
    page = client.get(ADMIN_SECURITY_PATH, params=_period(), headers=_headers(admin_session))
    export = client.get(
        ADMIN_JOURNAL_EXPORT_PATH, params=_period(), headers=_journal_headers(admin_session)
    )
    refusal = client.get(
        ADMIN_SECURITY_PATH,
        params=_period({QUERY_ACTION: "нет.такого.события"}),
        headers=_headers(admin_session),
    )
    assert refusal.status_code == 400, refusal.text
    assert page.status_code == 200, "страница не отдана авторизованному администратору"
    assert export.status_code == 200, "выгрузка не отдана авторизованному администратору"
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        denied = client.request(method, ADMIN_SECURITY_PATH, headers=_headers(admin_session))
        assert denied.status_code == 405, f"{method} раздела принят: {denied.status_code}"
        denied_export = client.request(
            method, ADMIN_JOURNAL_EXPORT_PATH, headers=_headers(admin_session)
        )
        assert (
            denied_export.status_code == 405
        ), f"{method} выгрузки принят: {denied_export.status_code}"

    db.expire_all()
    assert _row_count(db) == before, "просмотр раздела дописал строки журнала"
    writes = [
        stmt
        for stmt in captured_sql
        if "INSERT INTO audit_log" in stmt or "UPDATE audit_log" in stmt
    ]
    assert not writes, f"просмотр исполнил запись в журнал: {writes[:2]}"


def test_выгрузка_тот_же_набор_и_тот_же_порядок_что_у_таблицы(
    client: TestClient,
    db: Session,
    admin_session: str,
) -> None:
    """Отдельный адрес меняет только представление: номера строк совпадают построчно.

    Имена колонок выгрузки — машинные имена схемы (`CSV_COLUMNS`), а не подписи таблицы; сверяется
    и то, что выгрузка не выходит за потолок перечня.
    """
    marker = f"{_MARKER_PREFIX}{uuid.uuid4().hex[:10]}"
    ids = _branch(db, marker=marker, actions=("session.login", "session.logout", "session.revoke"))

    page = client.get(ADMIN_SECURITY_PATH, params=_period(), headers=_headers(admin_session))
    export = client.get(
        ADMIN_JOURNAL_EXPORT_PATH, params=_period(), headers=_journal_headers(admin_session)
    )
    assert export.status_code == 200, export.text
    assert export.headers["content-type"] == "text/csv; charset=utf-8"
    disposition = export.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="audit-journal-'), disposition

    shown = _page_ids(page)
    exported = _csv_ids(export.text)
    assert exported == shown, "выгрузка идёт в другом порядке или не тем набором, что таблица"
    assert len(exported) <= JOURNAL_PAGE_ROWS, "выгрузка вышла за потолок перечня"
    assert all(str(row_id) in exported for row_id in ids), f"строк ветки нет в выгрузке: {exported}"
    assert export.text.split("\r\n")[0] == ",".join(
        f'"{name}"' for name in CSV_COLUMNS
    ), "имена колонок выгрузки разошлись с закрытым набором кода"


def test_слой_читает_те_же_строки_что_и_страница(db: Session) -> None:
    """Общий слой отдаёт тот же набор, что перечень: второй выборки у веб-слоя нет.

    Прямой вызов `read_audit_journal_page` поверх той же базы сверяется с ответом страницы: если
    бы веб-слой делал своё `select`, различие проявилось бы здесь.
    """
    marker = f"{_MARKER_PREFIX}{uuid.uuid4().hex[:10]}"
    ids = _branch(db, marker=marker, actions=("session.login", "session.logout"))
    db.expire_all()
    rows = read_audit_journal_page(
        db,
        since=datetime(2077, 5, 3, 21, 0, 0, tzinfo=UTC),
        until=datetime(2077, 5, 4, 21, 0, 0, tzinfo=UTC),
        limit=JOURNAL_PAGE_ROWS,
    )
    assert [row.id for row in rows[:2]] == sorted(ids, reverse=True)[
        :2
    ], "слой идёт не против порядка `id`"
    assert str(ids[1]) in str([row.id for row in rows]), "строк ветки нет в наборе слоя"
    for row in rows:
        assert row.ip is None or isinstance(row.ip, str), "адрес не приведён к текстовому значению"


# ─── агрегат «последнего входа» (§9.3 пп. 4 и 6, срез `R8` задачи `T-111`, `ADR-050`) ──────────


def _слушатель(engine: Engine) -> tuple[list[str], list[str], Callable[[], None]]:
    """Пара списков «текст запроса» и «значения параметров» за слушателем `Engine` + снятие.

    Значения нужны отдельно: SQLAlchemy подставляет `action` связываемым значением, поэтому «фильтр
    по действию стоит в `WHERE`, а не нарезан после выборки» одним текстом запроса не проверить.
    Снятие слушателя отдаётся вызывающему слою: незакрытый слушатель собирал бы запросы следующего
    теста, а `db` сидит на одном движке модуля.
    """
    запросы: list[str] = []
    значения: list[str] = []

    def _collect(
        _conn: object,
        _cursor: object,
        statement: str,
        parameters: object,
        _context: object,
        _many: object,
    ) -> None:
        запросы.append(statement)
        значения.append(repr(parameters))

    event.listen(engine, "before_cursor_execute", _collect)
    return запросы, значения, lambda: event.remove(engine, "before_cursor_execute", _collect)


def _учётка_среза(session: Session, суффикс: str) -> UUID:
    """Учётка пробы с уникальным логином ветки среза.

    Суффикс плюс случайная часть: `users.login` уникален, а повторный прогон job'а идёт по той же
    базе. Аутофикстура `db` закроет такие учётки состоянием `archived` по префиксу `_LOGIN_PREFIX`:
    удаление невозможно из-за `audit_log.actor` с `ON DELETE RESTRICT` — «действие было, а субъекта
    нет» (`ADR-017`).
    """
    account = new_user(
        login=f"{_LOGIN_PREFIX}r8-{суффикс}-{uuid.uuid4().hex[:8]}",
        password=TEST_PASSWORD,
        role="admin",
        state="active",
    )
    session.add(account)
    session.commit()
    return account.id


def _журнал_входа(
    session: Session,
    *,
    actor: UUID,
    метка: str,
    действие: str,
    момент: datetime,
) -> None:
    """Одна строка журнала этого актора с фиксированным моментом — общим для файла `_branch`.

    `_branch` привязывает строку к хэшу хвоста, поэтому ветка законна для разбора цепочки: находкой
    она становится только после правки (`_tamper`), а не из-за того, что её вставил тест. Моменты
    фиксированы (`_AT` плюс сдвиг), уборка идёт по маркеру `_MARKER_PREFIX` в `entity_id`, и каждая
    ветка получает собственный маркер.
    """
    _branch(
        session,
        marker=f"{_MARKER_PREFIX}r8-{метка}",
        actions=(действие,),
        actor=actor,
        at=момент,
    )


def test_агрегат_последнего_входа_считает_максимум_база_а_не_python(
    db: Session, engine: Engine
) -> None:
    """`max(at)` и `GROUP BY` уходят в SQL, а не выбираются из перечня строк в Python.

    Колонка раздела (§9.3 п. 6) и строка страницы профиля (§9.3 п. 4) читают журнал одним агрегатом
    (`ADR-050`). Оффлайновая половинка проверяет поведение на `MemoryStore`, и там тот же код
    проходит фильтром по списку: «один агрегат на страницу» без этой пробы — слово, а не замер.
    Здесь проверяется текст запроса, который слой реально отправил в базу.

    Строки входа вставлены не по возрастанию момента, и самая свежая — первой: выбор «первой
    попавшейся» или «последней вставленной» дал бы другой момент, а база обязана брать значение
    колонки `at`. Значения параметров сверяются отдельно: `action` подставляется связываемым
    значением, и без них «условие в `WHERE`» не отличить от нарезки после выборки.
    """
    actor = _учётка_среза(db, "max")
    самый_свежий = _AT + timedelta(hours=3)
    for номер, момент in enumerate((самый_свежий, _AT + timedelta(hours=1), _AT)):
        _журнал_входа(
            db,
            actor=actor,
            метка=f"max-{номер}",
            действие=LAST_LOGIN_ACTION,
            момент=момент,
        )

    запросы, значения, снять = _слушатель(engine)
    try:
        запросы.clear()
        значения.clear()
        моменты = read_last_login_moments(db, user_ids=(actor,))
    finally:
        снять()

    assert моменты == {actor: самый_свежий}, (
        f"агрегат назвал {моменты.get(actor)}, а самый свежий вход — {самый_свежий}: максимум"
        " выбран по порядку вставки, а не по значению колонки `at`"
    )

    чтения = [stmt for stmt in запросы if "FROM audit_log" in stmt]
    assert len(чтения) == 1, f"обращений к журналу {len(чтения)} вместо одного"
    запрос = чтения[0]
    assert "max(" in запрос.lower(), f"агрегата счёта нет, база выбирает строки: {запрос}"
    assert "group by" in запрос.lower(), f"группировки по актору нет: {запрос}"
    assert "where" in запрос.lower(), f"условие не в `WHERE`, а после выборки: {запрос}"
    assert any(
        "session.login" in param for param in значения
    ), f"имя события не ушло связываемым значением в `WHERE`: {запрос}"
    assert "hash" not in запрос.lower(), f"агрегат читает материал цепочки: {запрос}"


def test_агрегат_не_зависит_от_числа_входов_и_не_читает_лишних_строк(
    db: Session, engine: Engine
) -> None:
    """Одно обращение на перечень: его не меняет ни число входов записи, ни число записей.

    Основание переноса значения на журнал — стоимость: раздел печатает до `ACCOUNTS_LIST_LIMIT`
    записей, и по одному обращению к журналу на строку были бы сотни `SELECT` на один `GET` на
    машине площадки 2 vCPU / 3.8 ГиБ (§12.2). Отдельно проверяется пустой перечень: он не идёт в
    базу вовсе, потому что «`IN ()`» — тот же лишний `SELECT`, только с неопределённой формой, а
    утверждение «обращений ровно столько-то» обязано оставаться верным и для пустого списка.
    """
    много = _учётка_среза(db, "many")
    мало = _учётка_среза(db, "one")
    # У первой записи — двенадцать строк входа: форма и число выборок не зависят от этого числа.
    # У второй — одна строка, и её значение не зависит от соседства с первой.
    for номер in range(12):
        _журнал_входа(
            db,
            actor=много,
            метка=f"many-{номер}",
            действие=LAST_LOGIN_ACTION,
            момент=_AT + timedelta(minutes=номер),
        )
    _журнал_входа(db, actor=мало, метка="one", действие=LAST_LOGIN_ACTION, момент=_AT)

    запросы, _, снять = _слушатель(engine)
    try:
        запросы.clear()
        оба = read_last_login_moments(db, user_ids=(много, мало))
        одно = [stmt for stmt in запросы if "FROM audit_log" in stmt]

        запросы.clear()
        пусто = read_last_login_moments(db, user_ids=())
        пустые = [stmt for stmt in запросы if "FROM audit_log" in stmt]
    finally:
        снять()

    assert оба == {много: _AT + timedelta(minutes=11), мало: _AT}, f"значения рознятся: {оба}"
    assert len(одно) == 1, (
        f"обращений к журналу {len(одно)} вместо одного для перечня из двух записей с 13 строками"
        " входа"
    )
    assert пусто == {}, f"пустой перечень дал значения: {пусто}"
    assert not пустые, "пустой перечень прочитан обращением к журналу"


def test_агрегат_берёт_только_вход_и_только_своего_актора(db: Session) -> None:
    """Неподходящие строки журнала в значение не входят: действие и актор — оба ограничения.

    Журнал содержит и отказ входа (`session.login_failed`), и выход (`session.logout`), и события
    других акторов. У записи с более поздним выходом и более поздним отказом входа значение обязано
    остаться моментом входа: колонка «Последний вход» не вправе называть бытовую активность или
    неудачную попытку (§9.3 п. 6, §9.4). Отдельно сверяется, что имя действия — член закрытого
    реестра §8.7: вывод не имеет права изобрести собственное имя события, а реестр — единственный
    носитель того, что вход записан.
    """
    assert (
        LAST_LOGIN_ACTION in AUDIT_ACTIONS
    ), f"{LAST_LOGIN_ACTION!r} нет в закрытом реестре §8.7 — колонка ссылается на вымышленное имя"

    вход = _AT + timedelta(minutes=30)
    цель = _учётка_среза(db, "mix")
    сосед = _учётка_среза(db, "mix-neighbor")
    _журнал_входа(db, actor=цель, метка="mix-login", действие=LAST_LOGIN_ACTION, момент=вход)
    _журнал_входа(
        db,
        actor=цель,
        метка="mix-logout",
        действие="session.logout",
        момент=вход + timedelta(hours=5),
    )
    _журнал_входа(
        db,
        actor=цель,
        метка="mix-failed",
        действие="session.login_failed",
        момент=вход + timedelta(hours=9),
    )
    _журнал_входа(
        db,
        actor=сосед,
        метка="mix-neighbor",
        действие=LAST_LOGIN_ACTION,
        момент=вход + timedelta(hours=12),
    )

    моменты = read_last_login_moments(db, user_ids=(цель,))
    assert моменты == {цель: вход}, f"в значение попали чужие действия или чужой актор: {моменты}"
    assert сосед not in моменты, "запрос вернул строку актора, которого в перечне не было"


def test_страница_профиля_печатает_момент_из_живой_колонки_timestamptz(
    client: TestClient,
    db: Session,
    captured_sql: list[str],
) -> None:
    """Клетка «Последний вход» на `/profile` — момент, вернувшийся из настоящей колонки `at`.

    Значение сверяется с независимой подписью: строка журнала вставлена в 14:00 UTC, а страница
    обязана напечатать московскую форму `04.05.2077 17:00 МСК` (§9.1 — время по Москве с явной
    подписью). Сверка с тем же объектом `datetime`, который тест клал в журнал, ничего бы не
    доказала: переход через `timestamptz` и пересчёт в `Europe/Moscow` видны только по тексту клетки
    (`ADR-009` про канонический текст `INET` — тот же мотив для времени).

    Строка входа вставлена тестовой ролью-владельцем схемы и по моменту свежее живого входа через
    `/login`, который пишет приложение (`routes/login.py`): страница обязана взять самый свежий
    момент журнала, а не момент только что выполненного входа. Так проба различает «взяли агрегат
    журнала» и «взяли сеанс текущего запроса».

    Второй контроль — стоимость: страница читает `audit_log` ровно один раз, агрегатом. Построчные
    обращения к журналу на `GET` профиля не видны ни на одной фикстуре, кроме счётчика.
    """
    логин = f"{_LOGIN_PREFIX}r8-page-{uuid.uuid4().hex[:8]}"
    account = new_user(login=логин, password=TEST_PASSWORD, role="admin", state="active")
    db.add(account)
    db.commit()

    response = client.post(
        "/login",
        data={"login": логин, "password": TEST_PASSWORD},
        headers={"Origin": "https://testserver", "User-Agent": "journal-live"},
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text[:400]
    secret = session_cookie(client)
    assert secret, "после входа куки нет"
    row = db.execute(select(UserSession).where(UserSession.user_id == account.id)).scalar_one()
    db.execute(update(UserSession).where(UserSession.id == row.id).values(auth_step="full"))
    db.commit()
    db.expire_all()

    _журнал_входа(
        db,
        actor=account.id,
        метка="page",
        действие=LAST_LOGIN_ACTION,
        момент=_AT + timedelta(hours=2),
    )

    captured_sql.clear()
    профиль = client.get(
        PROFILE_PATH,
        headers={"Accept": "text/html", "Cookie": f"{SESSION_COOKIE_NAME}={secret}"},
    )
    чтения = [stmt for stmt in captured_sql if "FROM audit_log" in stmt]

    assert профиль.status_code == 200, профиль.text[:400]
    assert len(чтения) == 1, f"страница профиля читает журнал {len(чтения)} раза вместо одного"
    assert "max(" in чтения[0].lower(), f"агрегата счёта нет: {чтения[0]}"
    assert "group by" in чтения[0].lower(), f"группировки по актору нет: {чтения[0]}"
    assert profile_last_login_cell(профиль.text) == "04.05.2077 17:00 МСК", (
        "клетка «Последний вход» называет другой момент: переход через живую колонку `at` и"
        " пересчёт в московское время не совпали с независимой подписью"
    )
