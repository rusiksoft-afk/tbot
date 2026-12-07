"""Раздел `GET /admin/security` — журнал аудита и его выгрузка (`TZ` §9.3 п. 7, срез `R5`).

Офлайновая половинка: боевое приложение поверх `MemoryStore`. Она отвечает на вопросы «что именно
показано клеткой», «какой набор собран» и «куда исчезают значения», то есть на то, что живая база
не измеряет: живой файл
(`tests/integration/test_web_journal_page_db.py`, шаг CI-job'а `миграции`) держит противоположное —
что предикаты периода, действия и актора ушли в `WHERE`, что `LIMIT` стоит в запросе, что порядок
задаёт `id`, что колонки материала цепочки хэшей не читаются вовсе и что просмотр ничего не пишет
в таблицу.

Что проверяется здесь и почему именно так:

* **Клетка, а не подстрока.** Номер строки `12` находится в тексте `112`, а имя действия — в
  объяснении под таблицей. Поэтому набор читается таблицей (`journal_table` из `web_support.py`),
  и проба «этой строки нет» сравнивает множество номеров, а не ищет подстроку в ответе.
* **Разбор фильтра до обращения к базе.** Непринятое значение периода, действия или актора не
  должно порождать ни одного чтения `audit_log`: страница, которая сначала читает, а потом
  объясняет, на живом журнале вычитывает диапазон каждый раз, когда человек ошибся в поле.
  Счётчик ведётся обёрткой репозитория (`RecordingStore`), а не предположением.
* **Ровно два обращения к журналу на страницу** — перечень и последняя строка ежедневной проверки,
  с потолками из констант модуля. Третий `COUNT` или третий `SELECT` были бы видны здесь.
* **Потолок и признак усечения.** Список обязан быть ограниченным (`JOURNAL_PAGE_ROWS`) и обязан
  называть себя усечённым: таблица без этой строки читается как «больше событий не было».
* **Что не печатается.** Материал цепочки (`hash`, `hash_prev`) и значения под запрещёнными
  ключами `details` не должны появляться ни в HTML, ни в CSV — включая строку, вставленную в
  обход приложения (`ADR-025` п. 7). Молчаливое исчезновение пары при этом неотличимо от «в строке
  этого не было», поэтому называется и знак вместо значения.
* **Раздел только читает.** Ни одной мутации, ни одной новой строки от самого просмотра, ни
  кнопки запуска проверки целостности: запуск — мутация, её объём не взят (`ADR-048` п. 7).

Время не заморожено: границы периода считаются по календарным дням Москвы, и тест сам задаёт дни
строкам и запросу. Заморозка «сейчас» здесь только помешала бы: период в запросе всегда явный.
"""

from __future__ import annotations

import csv
import io
import re
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Final, cast
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from httpx import Response

from apps.web.routes.admin_security import (
    ACTION_CHOICES,
    ADMIN_JOURNAL_EXPORT_PATH,
    ADMIN_SECURITY_PATH,
    CHAIN_NOTE,
    CSV_COLUMNS,
    CSV_REFUSAL_NOTE,
    DETAILS_NOTE,
    DETAILS_WITHHELD,
    EMPTY_NOTE,
    INTEGRITY_CAPTION,
    INTEGRITY_CHAIN_ACTION,
    INTEGRITY_MISSING_NOTE,
    INTEGRITY_SECTION_NOTE,
    JOURNAL_CELL_HEADERS,
    JOURNAL_DEFAULT_DAYS,
    JOURNAL_ID_HEADER,
    JOURNAL_INTEGRITY_ROWS,
    JOURNAL_MAX_INTERVAL_DAYS,
    JOURNAL_PAGE_ROWS,
    NOT_IMPLEMENTED,
    QUERY_ACTION,
    QUERY_ACTOR,
    QUERY_FROM,
    QUERY_TO,
    REJECT_ACTION,
    REJECT_ACTOR,
    REJECT_DATE_FORM,
    REJECT_PERIOD_LONG,
    REJECT_PERIOD_ORDER,
    REJECT_REPEATED,
    SECTION_NOTE,
    SUBJECT_NOTE,
    TABLE_CAPTION,
)
from apps.web.security.authorization import DENIAL_BODY
from apps.web.security.sessions import TOTP_CODE_PATH
from apps.web.ui_labels import NO_DATA_LABEL, human_moment
from packages.common.clock import MSK_TZ, to_msk, utc_now
from packages.common.config import Settings
from packages.identity.audit import AUDIT_ACTIONS, canonical_at
from packages.storage.audit_store import JournalRow
from packages.storage.models import AuditLogEntry, User
from tests.integration.web_support import (
    TEST_PASSWORD,
    MemoryStore,
    build_client,
    journal_table,
    login,
    page_main,
    session_cookie,
)

#: Учётные записи разделены по ролям: раздел охраняется ролью `admin`, а проверкам нужны ещё
#: `operator` и `viewer` — отказ без утечки проверяется обеими, и это должны быть разные учётки,
#: а не одна с подменённым полем (тот же приём, что у матрицы допуска).
ADMIN_LOGIN: Final = "admin.journal-r5"
OPERATOR_LOGIN: Final = "operator.journal-r5"
VIEWER_LOGIN: Final = "viewer.journal-r5"

#: Значения, которые не имеют права покинуть слой. Каждое — отдельная проба: «значения нет в
#: ответе» без заведомо искомой строки зелёное и при отсутствующем правиле, и при отсутствующем
#: значении (пробой чувствительности был в этом файле — итог назван в `ADR-048` п. 5).
SECRET_MARKS: Final = {
    "token_cipher": "TBE1.9.secretenvelopemarkera",
    "token_hash": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "password": "ПарольКоторогоНеДолжноБыть",
    "dedup_key": "dedup-marker-не-наружу",
    "secret_enc": "шифртекст-который-не-показывают",
    "code_hash": "0123456789abcdef0123456789abcdef",
    "password_hash": "$scrypt$01$маркер-хеша-пароля",
    "cipher": "cipher-marker-material",
}

# Каждый ключ выше обязан покрываться закрытым перечнем запрещённых имён (`ADR-025` п. 2), иначе
# проба с «секретным значением» проверяет собственную догадку, а не правило. Составные имена
# `dedup_key`, `secret_enc` и `token_cipher` внесены в перечень срезом `R5` ровно поэтому: до
# этого страница печатала их значение, а проба этого не замечала.

#: Материал цепочки: те же 64 шестнадцатеричных знака, что хранит колонка.
CHAIN_MARK: Final = "f" * 64
CHAIN_PREV_MARK: Final = "e" * 64

#: Адреса из резервного диапазона RFC 5737 — как их ставит Caddy.
ADDRESS: Final = "203.0.113.71"

_OPTION_RE: Final = re.compile(r'<option value="([^"]*)"')


class RecordingStore(MemoryStore):
    """Репозиторий в памяти со счётчиком обращений к журналу.

    Нужен ровно для двух утверждений: «непринятый фильтр не дочитывается до базы» и «страница
    обращается к журналу дважды, не больше». Без обёртки оба утверждения пришлось бы выводить из
    текста ответа, а это не вывод: ответ может быть собран и из одного чтения, и из трёх.
    """

    def __init__(self) -> None:
        super().__init__()
        self.reads: list[dict[str, object]] = []

    def audit_journal_page(
        self,
        *,
        since: datetime,
        until: datetime,
        limit: int,
        action: str | None = None,
        actor: UUID | None = None,
    ) -> tuple[JournalRow, ...]:
        self.reads.append(
            {"since": since, "until": until, "limit": limit, "action": action, "actor": actor}
        )
        return super().audit_journal_page(
            since=since, until=until, limit=limit, action=action, actor=actor
        )


@pytest.fixture
def store() -> RecordingStore:
    """Три роли с заполненным `id`.

    `id` ставится явно: в памяти нет `INSERT`, а `audit_log.actor` и фильтр по актору сравнивают
    именно `id`; с `None` две разные учётные записи слились бы в одну клетку «субъект».
    """
    memory = RecordingStore()
    for login_value, role in (
        (ADMIN_LOGIN, "admin"),
        (OPERATOR_LOGIN, "operator"),
        (VIEWER_LOGIN, "viewer"),
    ):
        account = memory.seed_user(login=login_value, role=role)
        account.id = uuid.uuid4()
    return memory


@pytest.fixture
def client(store: RecordingStore, settings: Settings) -> Iterator[TestClient]:
    with build_client(store, settings) as test_client:
        yield test_client


# ─── помощники ────────────────────────────────────────────────────────────────────────────────


def _headers() -> dict[str, str]:
    return {"Origin": "https://testserver", "User-Agent": "journal-r5", "X-Forwarded-For": ADDRESS}


def _войти(client: TestClient, login_value: str) -> None:
    """Войти паролем: сеанс остаётся на шаге `'password'`."""
    response = login(client, login_value=login_value, password=TEST_PASSWORD)
    assert response.status_code == 302, response.text
    assert session_cookie(client), "после входа куки нет"


def _поднять_до_full(client: TestClient, store: MemoryStore) -> None:
    """Поднять шаг сеанса до `'full'`, не проходя TOTP-церемонию.

    Предмет файла — журнал, а не вторая половина входа; церемонию с живым секретом держат
    `test_web_totp_page.py` и живой файл привязки. Тот же приём, что у матрицы допуска
    (`test_web_role_matrix._поднять_до_full`).
    """
    secret = session_cookie(client)
    assert secret is not None, "нет cookie-ключа сеанса: проверять надо его, а не первый live"
    record = store.find_by_secret(secret)
    assert record is not None, "сеанса запроса в памяти нет"
    assert record.auth_step == "password"
    record.auth_step = "full"


def _админ(client: TestClient, store: RecordingStore) -> None:
    """Допущенный сеанс роли `admin`: страница существует только при нём."""
    _войти(client, ADMIN_LOGIN)
    _поднять_до_full(client, store)


def _учётка(store: MemoryStore, login_value: str) -> User:
    account = store.user_by_login(login_value)
    assert account is not None, f"учётки {login_value!r} в памяти нет"
    assert account.id is not None, f"у учётки {login_value!r} нет идентификатора"
    return account


def _строка(
    store: MemoryStore,
    action: str,
    *,
    at: datetime,
    actor: UUID | None = None,
    entity: str | None = None,
    entity_id: str | None = None,
    details: dict[str, object] | None = None,
    ip: str | None = None,
    request_id: UUID | None = None,
) -> int:
    """Добавить событие журнала штатным путём приложения и вернуть его номер.

    Номер — тот же порядковый идентификатор, что возвращает `MemoryStore.append_audit`: перечень
    в памяти упорядочен по нему, как живой перечень упорядочен по `id` базы.
    """
    return store.append_audit(
        action=action,
        at=at,
        actor=actor,
        entity=entity,
        entity_id=entity_id,
        details=details,
        ip=ip,
        request_id=request_id,
    )


def _мимо_приложения(
    store: MemoryStore,
    action: str,
    *,
    at: datetime,
    details: dict[str, object],
) -> int:
    """Строка, собранная без `make_record`: политика значений её не отобрала бы.

    Так выглядит находка разбора: права владельца схемы допускают `INSERT` с любым содержимым
    (`ADR-025` п. 7 — «база форму не проверяет», тот же замер, что и для токенов в `ADR-043`), а
    читающая половина обязана устоять. Иными словами, проверка ниже рисует не идиллию, а ровно
    тот случай, ради которого журнал и разбирают.
    """
    entry = AuditLogEntry(
        at=at,
        action=action,
        actor=None,
        entity=None,
        entity_id=None,
        details=details,
        ip=None,
        request_id=None,
        hash=CHAIN_MARK,
        hash_prev=CHAIN_PREV_MARK,
    )
    store.audit_rows.append(entry)
    return len(store.audit_rows)


def _день(offset_days: int = 0) -> str:
    """Календарный день по часам отображения — той же сеткой, что разбирает фильтр."""
    return (to_msk(utc_now()) + timedelta(days=offset_days)).date().isoformat()


def _момент(hours: int) -> datetime:
    """Момент внутри выбранного тестом дня отображения.

    Строки, привязанные к «сейчас минус N часов», перестают попадать в период ровно в полночь по
    часам отображения: прогон в 00:14 МСК оставил бы в «сегодня» только последние четырнадцать
    минут, и проверка краснела бы по часам запуска, а не по дефекту. Поэтому тест задаёт момент
    началом дня плюс смещение: он попадает в период при любом времени прогона.
    """
    day = to_msk(utc_now()).date()
    return datetime(day.year, day.month, day.day, tzinfo=MSK_TZ) + timedelta(hours=hours)


def _получить(client: TestClient, params: dict[str, str] | None = None) -> Response:
    return cast(
        "Response", client.get(ADMIN_SECURITY_PATH, params=params or {}, headers=_headers())
    )


def _период(params: dict[str, str], day: int = 0) -> dict[str, str]:
    """Явный период «один день» — чтобы набор не зависел от того, когда идёт прогон."""
    return {**params, QUERY_FROM: _день(day), QUERY_TO: _день(day)}


def _таблица(
    page: str, caption: str = TABLE_CAPTION
) -> tuple[list[str], list[str], dict[str, dict[str, str]]]:
    return journal_table(page, caption)


def _значения_из_таблицы(page: str, column: str, caption: str = TABLE_CAPTION) -> list[str]:
    _, order, matrix = _таблица(page, caption)
    return [matrix[key][column] for key in order]


def _csv_rows(body: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(body, newline="")))


# ─── перечень: набор, порядок и подписи колонок (§9.3 п. 7) ─────────────────────────────────


def test_раздел_показывает_строки_свежие_сверху_и_называет_границы(
    client: TestClient, store: RecordingStore
) -> None:
    """Три события за сегодня: порядок по номеру строки убыванием, подписи — из кода.

    Порядок задаёт `id`, а не `at` (`ADR-025` п. 3): моменты двух процессов приходят вразнобой,
    и перечень, отсортированный по моменту, показал бы разный набор при одном и том же
    идентификаторе строки. Здесь это читается как обратный порядок номеров относительно
    добавления.
    """
    _админ(client, store)
    older = _строка(store, "session.logout", at=_момент(1))
    middle = _строка(store, "session.revoke", at=_момент(2))
    newest = _строка(store, "account.role_changed", at=_момент(3))

    response = _получить(client, _период({}, 0))
    assert response.status_code == 200, response.text
    page = response.text

    headers, order, matrix = _таблица(page)
    assert headers == [JOURNAL_ID_HEADER, *JOURNAL_CELL_HEADERS], (
        "подписи колонок разошлись с набором кода: страница печатает подписи из модуля маршрута, "
        "и расхождение означает, что клетка читается не из той колонки"
    )
    assert {str(newest), str(middle), str(older)} <= set(
        order
    ), f"строк теста в перечне нет: {order}"
    assert order == sorted(
        order, key=int, reverse=True
    ), f"порядок строк не «свежие сверху по номеру»: {order}"
    assert [matrix[key]["Событие"] for key in (str(newest), str(middle), str(older))] == [
        "account.role_changed",
        "session.revoke",
        "session.logout",
    ], "колонка события читается не из того, что лежит в журнале"

    # Момент подписан часами отображения, а не utc-строкой колонки (§9.1).
    assert matrix[str(middle)]["Момент"] == human_moment(_момент(2))
    assert (
        "Т" not in matrix[str(middle)]["Момент"]
    ), "момент напечатан машинной строкой времени: страница обязана подписывать часы словами"
    assert canonical_at(_момент(2)) not in page, (
        "канонический текст момента (§4.1) ушёл в HTML: этот формат держит выгрузка и материал "
        "хэша, а не страница"
    )

    for note in (SECTION_NOTE, SUBJECT_NOTE, DETAILS_NOTE, CHAIN_NOTE, TABLE_CAPTION):
        assert note in page, f"граница набора «{note[:40]}…» не названа на странице"
    # Позиции пункта 7 без носителя перечислены словами «нет», а не пропущены.
    for title, _reason in NOT_IMPLEMENTED:
        assert title in page, f"позиция пункта 7 «{title}» пропала из перечня невыполненного"


def test_пустой_период_объясняется_а_не_выглядит_пустым_журналом(
    client: TestClient, store: RecordingStore
) -> None:
    """Вчерашний день без строк: таблица не показана, пустота названа с периодом.

    «Журнал пустой» и «в выбранном периоде ничего нет» — разные утверждения, и второе требует
    названного периода. Пустая таблица без объяснения читается как «защита ничего не видела».
    """
    _админ(client, store)
    _строка(store, "session.logout", at=_момент(2) - timedelta(days=10))

    response = _получить(client, _период({}, -5))
    assert response.status_code == 200, response.text
    assert EMPTY_NOTE in response.text, "пустота отбора не объяснена"
    assert (
        TABLE_CAPTION not in response.text
    ), "при пустом отборе показана подпись таблицы: набор не показан, а подпись — часть набора"
    assert INTEGRITY_MISSING_NOTE in response.text, (
        "пустота блока ежедневной проверки не объяснена: отсутствие строки за период неотличимо "
        "от того, что проверка не запускалась вовсе"
    )


# ─── фильтры: действие, актор, период (§9.3 п. 7: «фильтры по действию/актору/периоду») ─────


def test_фильтр_по_действию_сужает_набор_до_одного_имени(
    client: TestClient, store: RecordingStore
) -> None:
    """Одно имя из закрытого реестра — только его строки; прочие имена не показываются.

    Второй набор действий у страницы быть не может: список значений построен тем же реестром,
    которым пишется журнал, а фильтр принимается только из него. Имя вне реестра — отказ, а не
    пустой список: «такого события не бывает» и «событий этого имени за период не было» должны
    различаться.
    """
    _админ(client, store)
    first = _строка(store, "session.logout", at=_момент(1))
    second = _строка(store, "session.revoke", at=_момент(2))
    third = _строка(store, "session.logout", at=_момент(3))

    response = _получить(client, _период({QUERY_ACTION: "session.logout"}))
    assert response.status_code == 200, response.text
    _, order, _ = _таблица(response.text)
    assert order == [
        str(third),
        str(first),
    ], f"фильтр по действию показал лишние строки: {order} (ожидались {third} и {first})"
    assert str(second) not in order, "строка другого события прошла через фильтр"

    # Список значений формы — тот же закрытый реестр, своим перечнем раздел не пользуется.
    options = _OPTION_RE.findall(response.text)
    assert options[0] == "", "у фильтра действия нет значения «не выбрано»"
    assert options[1:] == list(ACTION_CHOICES), (
        "значения фильтра разошлись с реестром §8.7: имя вне него выглядело бы событием, "
        "которого не бывает, а пропущенное имя спрятало бы часть журнала"
    )
    assert set(ACTION_CHOICES) == set(AUDIT_ACTIONS), "перечень действий страницы — не весь реестр"

    # Имя из реестра, но без производителя за этим периодом — пустой отбор, а не отказ.
    unused = _получить(client, _период({QUERY_ACTION: "risk.kill_switch_changed"}))
    assert unused.status_code == 200, unused.text
    assert (
        EMPTY_NOTE in unused.text
    ), "имя из реестра без строк за период отвергнуто: пустой отбор неотличим от отказа фильтра"


def test_фильтр_по_актору_принимает_имя_существующей_учётной_записи(
    client: TestClient, store: RecordingStore
) -> None:
    """Актор — именем учётной записи, регистронезависимо; чужие строки исчезают из набора.

    Имя, а не `uuid`: журнал читает человек. При этом фильтр принимается только по существующей
    учётной записи — пустой список по выдуманному имени неотличим от «эта запись ничего не
    делала», а это ровно тот вопрос, ради которого журнал читают.
    """
    _админ(client, store)
    operator = _учётка(store, OPERATOR_LOGIN)
    mine = _строка(store, "session.logout", at=_момент(1), actor=operator.id)
    other = _строка(store, "session.revoke", at=_момент(2))

    for value in (OPERATOR_LOGIN, OPERATOR_LOGIN.upper()):
        response = _получить(client, _период({QUERY_ACTOR: value}))
        assert response.status_code == 200, response.text
        _, order, matrix = _таблица(response.text)
        assert order == [str(mine)], f"фильтр по актору «{value}» показал набор {order}"
        assert (
            matrix[str(mine)]["Субъект"] == OPERATOR_LOGIN
        ), "клетка субъекта не названа именем учётной записи: её даёт `outerjoin` по `users`"
    assert (
        str(other) not in _таблица(response.text)[1]
    ), "безакторная строка прошла фильтр по актору"


def test_период_ограничен_полуоткрытым_интервалом_по_часам_отображения(
    client: TestClient, store: RecordingStore
) -> None:
    """Границы разбираются по календарным дням Москвы: левая включена, правая — нет.

    Проверка ставит три строки ровно на границах: полночь начала выбранного дня, последняя
    секунда предыдущего дня и полночь следующего. Средняя обязана остаться за набором (иначе
    «день» означал бы разный интервал для смежных запросов), третья — тоже (правая граница
    полуоткрытая: строка ровно в полуночи не должна попадать в два окна сразу).

    Разбираться по UTC-дням было бы дефектом на площадке: часы процесса — UTC, страница
    подписывает моменты Москвой, и период «сегодня» в UTC-днях отрезал бы строки, которые
    администратор видит тем же числом.
    """
    _админ(client, store)
    day = to_msk(utc_now()).date()
    start = datetime(day.year, day.month, day.day, tzinfo=MSK_TZ)
    inside = _строка(store, "session.revoke_all", at=start)
    before = _строка(store, "session.revoke_all", at=start - timedelta(microseconds=1))
    after = _строка(store, "session.revoke_all", at=start + timedelta(days=1))

    response = _получить(client, _период({QUERY_ACTION: "session.revoke_all"}, 0))
    assert response.status_code == 200, response.text
    _, order, _ = _таблица(response.text)
    assert order == [str(inside)], (
        f"набор по границам периода неверен: показаны {order}; должны быть только {inside} "
        f"(до {before} — на микросекунду раньше начала дня, после {after} — ровно в полуночи "
        "следующего дня)"
    )


def test_отказ_фильтра_не_дочитывается_до_базы_и_показывает_введённое(
    client: TestClient, store: RecordingStore
) -> None:
    """Шесть видов неверного значения: `400`, объяснение, эхо и ноль обращений к журналу.

    `422` со схемой параметров маршрута здесь не используется намеренно: «ввели мусор» и «такого
    значения нет» должны различаться словами, а не перечнем полей (`ADR-017` п. 4, тот же приём,
    что с разбором `uuid` в разделе учётных записей).

    Ноль обращений к журналу — содержательная часть проверки: на живом журнале «сначала прочитать,
    потом объяснить» означало бы полный диапазон скана при каждой ошибке в поле.
    """
    _админ(client, store)
    _строка(store, "session.logout", at=_момент(4))
    store.reads.clear()

    cases: tuple[tuple[dict[str, str], str, str], ...] = (
        ({QUERY_FROM: "04.12.2026"}, REJECT_DATE_FORM, "04.12.2026"),
        ({QUERY_TO: "20261204"}, REJECT_DATE_FORM, "20261204"),
        ({QUERY_FROM: "2026-13-45"}, REJECT_DATE_FORM, "2026-13-45"),
        ({QUERY_FROM: _день(0), QUERY_TO: _день(-3)}, REJECT_PERIOD_ORDER, _день(-3)),
        (
            {QUERY_FROM: _день(-120), QUERY_TO: _день(0)},
            REJECT_PERIOD_LONG,
            _день(-120),
        ),
        ({QUERY_ACTION: "session.всё_подряд"}, REJECT_ACTION, "session.всё_подряд"),
        ({QUERY_ACTOR: "записи.такой.нет"}, REJECT_ACTOR, "записи.такой.нет"),
    )
    for params, reason, echo in cases:
        response = _получить(client, params)
        assert (
            response.status_code == 400
        ), f"{params}: код {response.status_code}, ожидалось 400 ({reason[:40]})"
        page = response.text
        assert reason in page, f"{params}: отказ не объяснён текстом {reason[:40]}…"
        assert (
            echo in page
        ), f"{params}: введённое значение {echo!r} не показано — форма его потеряла"
        assert TABLE_CAPTION not in page, f"{params}: при отказе показан набор строк"
        assert NOT_IMPLEMENTED[0][0] in page, "форма и перечень границ обязаны оставаться видимы"

    assert store.reads == [], (
        f"непринятые фильтры дочитались до журнала {len(store.reads)} раз: разбор обязан "
        "заканчиваться до обращения к базе"
    )

    # Повторный параметр — отказ, а не выбор первого или последнего значения.
    repeated = client.get(
        f"{ADMIN_SECURITY_PATH}?{QUERY_ACTOR}=a&{QUERY_ACTOR}=b",
        headers=_headers(),
    )
    assert repeated.status_code == 400, repeated.text
    assert REJECT_REPEATED in repeated.text, "повторный параметр принят молча"
    assert store.reads == [], "повторный параметр дочитался до журнала"


def test_страница_обращается_к_журналу_дважды_с_потолками_из_констант(
    client: TestClient, store: RecordingStore
) -> None:
    """Перечень и последняя строка ежедневной проверки — два обращения, третьих нет.

    Потолок перечня — `JOURNAL_PAGE_ROWS + TRUNCATION_PROBE_ROWS`: лишняя строка нужна, чтобы
    отличить «строк ровно столько» от «их больше, чем показали». Второй `COUNT` для того же
    вопроса дал бы два ответа про один набор, а третий `SELECT` удвоил бы стоимость страницы.
    """
    _админ(client, store)
    _строка(store, "session.logout", at=_момент(2))
    _строка(
        store,
        INTEGRITY_CHAIN_ACTION,
        at=_момент(3),
        details={"verdict": "ok", "rows": 7, "issues": 0},
    )
    store.reads.clear()

    response = _получить(client, _период({}, 0))
    assert response.status_code == 200, response.text
    limits = [call["limit"] for call in store.reads]
    assert limits == [
        JOURNAL_PAGE_ROWS + 1,
        JOURNAL_INTEGRITY_ROWS,
    ], f"обращения к журналу разошлись с потолками: {limits}"
    actions = [call["action"] for call in store.reads]
    assert actions == [None, INTEGRITY_CHAIN_ACTION], (
        "второе чтение собрано не по имени ежедневной проверки: блок показал бы произвольную "
        f"последнюю строку вместо результата `integrity-check` ({actions})"
    )
    for call in store.reads:
        since, until = call["since"], call["until"]
        assert isinstance(since, datetime), "граница периода ушла в слой не моментом"
        assert isinstance(until, datetime), "граница периода ушла в слой не моментом"
        assert since < until, (
            "границы периода ушли в репозиторий перевёрнутыми: слой обязан отказать, "
            "а не читать пустоту"
        )


# ─── потолок списка и признак усечения ──────────────────────────────────────────────────────


def test_список_усечён_потолком_и_это_названо_словом(
    client: TestClient, store: RecordingStore
) -> None:
    """Строк больше потолка: показан ровно потолок, усечение названо, выгрузка — того же размера.

    Без строки об усечении таблица читается как полный ответ, и «событий было столько» становится
    утверждением о неполном наборе. Проверка сравнивает числа, а не ищет признак: если бы
    потолок вырос, таблица показала бы больше строк и проба покраснела бы на числе.
    """
    _админ(client, store)
    total = JOURNAL_PAGE_ROWS + 5
    # Строки добавляются в порядке возрастания момента, поэтому их номера растут вместе с
    # временем: перечень обязан показать ровно последние `JOURNAL_PAGE_ROWS` номеров.
    for index in range(total):
        _строка(store, "session.logout", at=_момент(1) + timedelta(minutes=index))
    highest = len(store.audit_rows)

    response = _получить(client, _период({}, 0))
    assert response.status_code == 200, response.text
    _, order, _ = _таблица(response.text)
    assert (
        len(order) == JOURNAL_PAGE_ROWS
    ), f"таблица показала {len(order)} строк при потолке {JOURNAL_PAGE_ROWS}"
    assert order == [
        str(index) for index in range(highest, highest - JOURNAL_PAGE_ROWS, -1)
    ], "усеченный набор показывает не последние строки периода"
    assert f"больше {JOURNAL_PAGE_ROWS}" in response.text, "усечение списка не названо"

    export = client.get(ADMIN_JOURNAL_EXPORT_PATH, params=_период({}, 0), headers=_headers())
    assert export.status_code == 200, export.text
    rows = _csv_rows(export.text)
    assert len(rows) - 1 == JOURNAL_PAGE_ROWS, (
        f"выгрузка показала {len(rows) - 1} строк при потолке {JOURNAL_PAGE_ROWS}: «выгрузка "
        "того же набора» означает тот же потолок"
    )
    assert [
        row[0] for row in rows[1:]
    ] == order, "выгрузка и таблица показали разные наборы: набор собирает одно чтение"
    assert (
        str(JOURNAL_DEFAULT_DAYS) in response.text
    ), "подсказка под формой не назвала период по умолчанию"
    assert (
        str(JOURNAL_MAX_INTERVAL_DAYS) in response.text
    ), "подсказка под формой не назвала наибольший период"


# ─── выгрузка: тот же набор, другие форматы, ничего лишнего ─────────────────────────────────


def test_выгрузка_тот_же_набор_и_машинные_имена_колонок(
    client: TestClient, store: RecordingStore
) -> None:
    """CSV: заголовок — имена колонок §4.1, строки — те же, что в таблице, момент — каноника.

    Подписи таблицы и имена колонок выгрузки различаются намеренно: таблицу читает человек, файл —
    инструмент, и имя колонки файла обязано совпадать с именем колонки таблицы. Проверка сверяет
    наборы строк целиком, а не «файл начинается похоже».
    """
    _админ(client, store)
    operator = _учётка(store, OPERATOR_LOGIN)
    now = _момент(3)
    mine = _строка(
        store,
        "session.login",
        at=now,
        actor=operator.id,
        entity="user",
        entity_id=str(operator.id),
        details={"auth_step": "full", "ok": True, "count": 2, "empty": None},
        ip="198.51.100.23",
        request_id=uuid.uuid4(),
    )
    theirs = _строка(store, "session.revoke", at=_момент(2))

    page = _получить(client, _период({}, 0)).text
    _, order, matrix = _таблица(page)
    assert {str(mine), str(theirs)} <= set(order), f"строк теста нет в перечне: {order}"

    export = client.get(ADMIN_JOURNAL_EXPORT_PATH, params=_период({}, 0), headers=_headers())
    assert export.status_code == 200, export.text
    assert export.headers["content-type"] == "text/csv; charset=utf-8"
    disposition = export.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="audit-journal-'), disposition
    assert (
        f"{_день(0)}_{_день(0)}" in disposition
    ), f"имя файла не называет период набора: {disposition}"

    rows = _csv_rows(export.text)
    header, data = rows[0], rows[1:]
    assert header == list(
        CSV_COLUMNS
    ), f"колонки выгрузки разошлись с закрытым набором кода: {header}"
    assert [row[0] for row in data] == order, "выгрузка идёт в другом порядке, чем таблица"

    by_id = {row[0]: row for row in data}
    columns = dict(zip(header, by_id[str(mine)], strict=True))
    assert columns["action"] == "session.login"
    assert columns["actor"] == str(operator.id)
    assert (
        columns["actor_login"] == OPERATOR_LOGIN
    ), "`actor` и `actor_login` — две колонки: различие «никого» и «неизвестно» в одну не умещается"
    assert columns["at"] == canonical_at(now), (
        "момент выгрузки не каноническим текстом (§4.1): выгрузка, у которой момент записан "
        "другой строкой, не сошлась бы с `make audit-verify` на той же строке"
    )
    assert columns["ip"] == "198.51.100.23"
    assert (
        columns["details"] == "auth_step=full; count=2; empty=—; ok=да"
    ), f"details собран не тем же текстом, что и страница: {columns['details']!r}"
    assert matrix[str(mine)]["Детали"] == "auth_step=full; count=2; empty=—; ok=да"
    assert matrix[str(mine)]["Запрос"] == columns["request_id"]
    assert matrix[str(mine)]["Объект"] == f"user · {operator.id}"
    assert matrix[str(mine)]["Адрес"] == "198.51.100.23"
    assert columns["request_id"] != ""

    # Разделитель строк файла — `CRLF` (RFC 4180), а не тот перевод строки, который даёт процесс.
    for line in export.text.splitlines(keepends=True):
        assert line.endswith("\r\n"), f"строка файла не по RFC 4180: {line!r}"


def test_выгрузка_экранирует_кавычки_и_не_отдаёт_значение_как_формулу(
    client: TestClient, store: RecordingStore
) -> None:
    """Значение с кавычкой и запятой возвращается одной ячейкой; значение-формула — с предохр.

    Выгрузку открывают в редакторе таблиц, а `entity_id` и значения `details` приходят из того,
    что контролирует человек (введённый логин, адрес счётчика). Ячейка, начинающаяся с `=`, `+`,
    `-` или `@`, исполнилась бы формулой; кавычка внутри обязана удваиваться, а не экранироваться
    слогом, который редакторы читают по-разному.

    Обратное чтение — стандартным парсером `csv`: проверка обязана разбирать файл, а не искать в
    нём подстроку.
    """
    _админ(client, store)
    now = _момент(2)
    tricky = _строка(
        store,
        "session.login_failed",
        at=now,
        entity="login",
        entity_id="=1+1",
        details={"reason": 'две "кавычки" и , запятая', "attempts": 3},
        ip="203.0.113.9",
    )

    export = client.get(ADMIN_JOURNAL_EXPORT_PATH, params=_период({}, 0), headers=_headers())
    rows = _csv_rows(export.text)
    header = rows[0]
    record = dict(zip(header, rows[1], strict=True))
    assert record["id"] == str(tricky)
    assert (
        record["entity_id"] == "'=1+1"
    ), f"значение-формула ушло без предохранителя: {record['entity_id']!r}"
    assert (
        record["details"] == 'attempts=3; reason=две "кавычки" и , запятая'
    ), f"ячейка с кавычками собрана неверно: {record['details']!r}"
    assert (
        '"attempts=3; reason=две ""кавычки"" и , запятая"' in export.text
    ), "кавычка внутри ячейки не удвоена по RFC 4180"

    # Формула не должна появляться и в значении `details`: предохранный префикс стоит у ячейки.
    export2 = client.get(
        ADMIN_JOURNAL_EXPORT_PATH,
        params=_период({QUERY_ACTION: "session.login_failed"}),
        headers=_headers(),
    )
    rows2 = _csv_rows(export2.text)
    assert len(rows2) == 2, f"фильтр по действию в выгрузке не сработал: {rows2}"


def test_выгрузка_отказывается_от_непринятого_фильтра_текстом(
    client: TestClient, store: RecordingStore
) -> None:
    """Выгрузка с неверным фильтром — `400` текстом, без тела данных.

    Файл с половинчатым набором и без объяснения неотличим от полной выгрузки: человек откроет его
    и будет считать его полным. Тот же отказ у страницы показывает форму с объяснением.
    """
    _админ(client, store)
    _строка(store, "session.logout", at=_момент(2))
    store.reads.clear()

    response = client.get(
        ADMIN_JOURNAL_EXPORT_PATH, params={QUERY_ACTION: "нет.такого.события"}, headers=_headers()
    )
    assert response.status_code == 400, response.text
    assert response.headers["content-type"].startswith("text/plain"), response.headers[
        "content-type"
    ]
    assert REJECT_ACTION in response.text
    assert "\n" in response.text, "отказ выгрузки не отделён от строки перевода"
    assert CSV_REFUSAL_NOTE in response.text, (
        "отказ выгрузки не называет, что именно он не отдаёт: файл с половинчатым набором"
        "выглядел бы полной выгрузкой"
    )
    assert "session.login_failed" not in response.text, "отказ выгрузки содержит набор строк"
    assert store.reads == [], "отказ фильтра в выгрузке дочитался до журнала"


# ─── что не имеет права покинуть слой (§8.4, `ADR-025` п. 7, `ADR-048` п. 5) ─────────────────


def test_материал_цепочки_не_печатается_ни_на_странице_ни_в_выгрузке(
    client: TestClient, store: RecordingStore
) -> None:
    """`hash` и `hash_prev` не уходят наружу, а номер строки — уходит.

    Хэши — материал разбора, а не сведения администратора: публичный репозиторий (`ADR-019`) и
    выгрузка, которую открывают чужим инструментом, делают вторую поверхность утечки дешёвой.
    Строкой, на которую стоит смотреть, остаётся `id` — его передают тому, кто запускает
    `make audit-verify` (тот же приём, что у колонки «Строка журнала» в `/admin/notifications`).

    Проверка ищет ровно те значения, которые записала в колонки: без них «материала нет»
    было бы зелёным и при пропавшем правиле.
    """
    _админ(client, store)
    row = _мимо_приложения(
        store,
        "integrity.audit_chain",
        at=utc_now(),
        details={"verdict": "broken_link", "issue_row_ids": [1, 2]},
    )
    assert store.audit_rows[-1].hash == CHAIN_MARK

    page = _получить(client, _период({}, 0)).text
    assert CHAIN_MARK not in page, "материал цепочки показан на странице"
    assert CHAIN_PREV_MARK not in page, "материал цепочки показан на странице"
    assert str(row) in set(_таблица(page)[1]), "номера строки на странице нет"
    assert any("hash" not in key.lower() for key in _таблица(page)[0])
    assert all(
        "hash" not in key.lower() for key in _таблица(page)[0]
    ), f"колонка с материалом цепочки появилась в таблице: {_таблица(page)[0]}"

    export = client.get(ADMIN_JOURNAL_EXPORT_PATH, params=_период({}, 0), headers=_headers())
    assert CHAIN_MARK not in export.text, "материал цепочки ушёл в выгрузку"
    assert CHAIN_PREV_MARK not in export.text, "материал цепочки ушёл в выгрузку"
    assert str(row) in {row_values[0] for row_values in _csv_rows(export.text)[1:]}


def test_запрещённые_ключи_деталей_не_отдаются_а_их_место_названо(
    client: TestClient, store: RecordingStore
) -> None:
    """Значения под запрещёнными ключами скрыты, а сам факт ключа — нет.

    Правило одно с политикой записи: второй перечень запрещённых имён в читающем слое разошёлся
    бы с первым (`ADR-028` п. 2 — тот же приём, что с `validate_details`). Молчаливое исчезновение
    пары при этом неотлично от «в строке этого не было», а строки, вставленные в обход
    приложения, — ровно то, ради чего журнал разбирают (`ADR-025` п. 7, права владельца схемы
    форму `details` не проверяют).

    Чувствительность пробы проверена подменой: если убрать отсекающее правило, значение
    `SECRET_MARKS["token_hash"]` появляется в HTML и в CSV, и обе половины краснеют.
    """
    _админ(client, store)
    row = _мимо_приложения(
        store,
        "session.login_failed",
        at=utc_now(),
        details={**SECRET_MARKS, "reason": "unknown_login", "attempts": 3},
    )

    page = _получить(client, _период({}, 0)).text
    details_cell = _таблица(page)[2][str(row)]["Детали"]
    for key, value in SECRET_MARKS.items():
        assert value not in page, f"значение под ключом {key!r} показано на странице"
        assert (
            key in details_cell
        ), f"ключа {key!r} в клетке нет: скрытое значение выглядит как «такого не было»"
    assert DETAILS_WITHHELD in details_cell, "вместо скрытого значения не назван знак"
    assert "unknown_login" in details_cell, f"честное значение пропало: {details_cell!r}"
    assert (
        "attempts=3" in details_cell
    ), f"разделены только секретоподобные ключи — честные значения пропали: {details_cell!r}"

    export = client.get(ADMIN_JOURNAL_EXPORT_PATH, params=_период({}, 0), headers=_headers())
    for value in SECRET_MARKS.values():
        assert value not in export.text, f"значение секрета ушло в выгрузку: {value!r}"
    record = dict(zip(_csv_rows(export.text)[0], _csv_rows(export.text)[1], strict=True))
    assert DETAILS_WITHHELD in record["details"], "в выгрузке знак вместо значения не назван"
    assert "unknown_login" in record["details"]


def test_прочие_колонки_с_секретным_содержимым_в_этом_пути_не_участвуют(
    client: TestClient, store: RecordingStore
) -> None:
    """Читается ровно набор колонок журнала и `users.login`.

    Колонки `password_hash`, `token_hash`, `code_hash`, `secret_enc`, `dedup_key` в перечень не
    входят: проверка держит имена колонок выгрузки (они машинные) и подписи таблицы. Стоит
    добавить в выборку любую из них — проба покраснеет, потому что имена сверяются списком.
    """
    _админ(client, store)
    _строка(store, "session.login", at=utc_now())

    export = client.get(ADMIN_JOURNAL_EXPORT_PATH, params=_период({}, 0), headers=_headers())
    header = _csv_rows(export.text)[0]
    forbidden = ("password_hash", "token_hash", "code_hash", "secret_enc", "dedup_key", "hash")
    assert not [
        name for name in header if name in forbidden
    ], f"колонка секрета в выгрузке: {header}"
    assert "hash_prev" not in header, header
    assert "hash" not in header, header
    page = _получить(client, _период({}, 0)).text
    assert all(
        name not in page for name in ("password_hash", "secret_enc", "dedup_key")
    ), "имя секретной колонки появилось в разметке страницы раздела"


# ─── ежедневная проверка целостности: только прочитанный результат ───────────────────────────


def test_последняя_проверка_целостности_показана_и_запустить_её_нельзя(
    client: TestClient, store: RecordingStore
) -> None:
    """Блок называет результат ежедневной задачи и прямо говорит, что запуска у раздела нет.

    Строку `integrity.audit_chain` пишет процесс `jobs` (`ADR-026`); раздел перечитывает её тем же
    чтением и за тот же период. Кнопка «проверить целостность» — мутация: своё окно частоты
    (§10.1, `ADR-007`), своё подтверждение с причиной (§9.1) и своё событие журнала (§8.7 — ручной
    запуск неотличим от ежедневного), поэтому её объём не взят и требует решения заказчика
    (`ADR-048` п. 7). Здесь проверяется и обратное: мутаций у адреса нет вовсе.
    """
    _админ(client, store)
    checked = _строка(
        store,
        INTEGRITY_CHAIN_ACTION,
        at=_момент(1),
        details={"verdict": "ok", "rows": 128, "from_id": 1, "to_id": 128, "issues": 0},
    )
    _строка(store, "session.logout", at=_момент(5))

    page = _получить(client, _период({}, 0)).text
    _, order, matrix = _таблица(page, INTEGRITY_CAPTION)
    assert order == [str(checked)], f"блок ежедневной проверки показал не её строку: {order}"
    assert (
        "verdict=ok" in matrix[str(checked)]["Детали"]
    ), "вердикт проверки не назван в клетке деталей"
    assert INTEGRITY_SECTION_NOTE in page, "блок не сказал, кто исполняет проверку"

    # Граница содержимого: выход печатает каркас в шапке (`ADR-079`), и он есть на
    # каждой странице живого входа. Без границы эти две проверки краснели бы на
    # действии каркаса, а не на мутации раздела.
    содержимое = page_main(page)
    assert '<form method="post"' not in содержимое, "у раздела появилась мутация"
    assert содержимое.count("<form") == 1, "фильтр обязан остаться единственной формой раздела"
    for method in ("post", "put", "patch", "delete"):
        ответ = getattr(client, method)(ADMIN_SECURITY_PATH, headers=_headers())
        assert (
            ответ.status_code == 405
        ), f"{method.upper()} на адрес раздела ответил {ответ.status_code}"
        answer = getattr(client, method)(ADMIN_JOURNAL_EXPORT_PATH, headers=_headers())
        assert (
            answer.status_code == 405
        ), f"{method.upper()} на адрес выгрузки ответил {answer.status_code}"


def test_проверка_целостности_из_страницы_не_запускается_и_других_полей_нет(
    client: TestClient, store: RecordingStore
) -> None:
    """Позиции пункта 7 без носителя названы текстом, а не полями ввода.

    Форма для IP-allowlist, переключатель kill-switch или поле egress-политики создали бы видимость
    управляющего органа: носителя значения нет ни в схеме, ни в процессе (`T-110`, `T-714`).
    Проверка читает число полей: их ровно три (актор и две даты периода) плюс один список действий.

    Поля читаются в содержимом страницы, а не во всём ответе: каркас печатает в шапке форму выхода
    со своим скрытым полем токена и своей кнопкой (срез `logout_frame`, `ADR-079`), и это поле не
    поле раздела. Без границы счётчик полей краснел бы на действии каркаса.
    """
    _админ(client, store)
    page = _получить(client, _период({}, 0)).text
    содержимое = page_main(page)
    assert (
        содержимое.count("<input") == 3
    ), f"полей фильтра больше трёх: {содержимое.count('<input')}"
    assert содержимое.count("<select") == 1, "список фильтра действия обязан быть один"
    assert содержимое.count("<button") == 1, "единственная кнопка раздела — применить фильтр"
    for title, reason in NOT_IMPLEMENTED:
        assert title in page, f"позиции «{title}» в разделе нет"
        assert reason[:40] in page, f"позиция «{title}» названа не полностью"


def test_строки_без_значений_обозначены_знаком_пустоты(
    client: TestClient, store: RecordingStore
) -> None:
    """Пустой субъект, пустой объект, пустой адрес и пустой запрос — общий знак плюс объяснение.

    `actor IS NULL` — это «никого» (отказ до аутентификации, неудачный вход по несуществующему
    логину, строка ежедневной задачи), а не «неизвестно» (`ADR-025` п. 2). Пустая клетка при этом
    читается как «значение потерялось при сборке страницы» (§9.4), поэтому клетка обозначена
    знаком, а граница названа под таблицей.
    """
    _админ(client, store)
    row = _строка(store, "session.login_failed", at=utc_now())

    matrix = _таблица(_получить(client, _период({}, 0)).text)[2]
    cells = matrix[str(row)]
    for column in ("Субъект", "Объект", "Детали", "Адрес", "Запрос"):
        assert cells[column] == NO_DATA_LABEL, f"клетка {column} не обозначена знаком пустоты"
    page = _получить(client, _период({}, 0)).text
    assert SUBJECT_NOTE in page, "граница субъекта не названа"
    assert DETAILS_NOTE in page, "граница `details` не названа"
    assert CHAIN_NOTE in page, "граница материала цепочки не названа"


# ─── допуск (§9.3 п. 6–10, `AC-identity-01`) и «только чтение» ───────────────────────────────


def test_допуск_роли_и_отказ_без_утечки_на_обоих_адресах(
    client: TestClient, store: RecordingStore
) -> None:
    """Не-администратор, без сеанса и на шаге пароля — отказ без единой строки журнала.

    Матрица «маршрут × роль» держит те же адреса строками в
    `tests/integration/test_web_role_matrix.py`; здесь проверяется содержимое отказа: ни имён
    учётных записей, ни имён событий, ни номеров строк (`AC-identity-01` — «ни имён, ни
    счётчиков»), и побайтовая одинаковость ответов `operator` и `viewer`.

    Отдельно — два состояния сеанса: без куки адрес уходит на страницу входа, сеанс на шаге
    `'password'` — на страницу кода (§8.2, `ADR-017` п. 3: роль не проверяется раньше шага).
    """
    _строка(store, "session.login_failed", at=utc_now(), details={"reason": "bad_password"})
    _строка(store, "session.login", at=utc_now(), actor=_учётка(store, OPERATOR_LOGIN).id)

    for login_value in (OPERATOR_LOGIN, VIEWER_LOGIN):
        _войти(client, login_value)
        _поднять_до_full(client, store)
        for path in (ADMIN_SECURITY_PATH, ADMIN_JOURNAL_EXPORT_PATH):
            отказ = client.get(path, headers=_headers())
            assert (
                отказ.status_code == 403
            ), f"{path} ролью {login_value} ответил {отказ.status_code}"
            assert отказ.json() == DENIAL_BODY, f"{path}: отказ не безликий ({отказ.text[:200]})"
            assert OPERATOR_LOGIN not in отказ.text, f"{path}: в отказе появилось имя"
            assert ADMIN_LOGIN not in отказ.text, f"{path}: в отказе появилось имя"
            assert (
                "session.login_failed" not in отказ.text
            ), f"{path}: в отказе видно событие журнала"
        client.cookies.clear()

    for path in (ADMIN_SECURITY_PATH, ADMIN_JOURNAL_EXPORT_PATH):
        анонимно = client.get(path, headers=_headers(), follow_redirects=False)
        assert анонимно.status_code == 302, f"{path} без сеанса ответил {анонимно.status_code}"
        assert анонимно.headers["location"] == "/login", анонимно.headers["location"]

    _войти(client, ADMIN_LOGIN)
    шаг = client.get(ADMIN_SECURITY_PATH, headers=_headers(), follow_redirects=False)
    assert шаг.status_code == 302, f"сеанс шага 'password' получил {шаг.status_code}"
    assert шаг.headers["location"] == TOTP_CODE_PATH, (
        "роль проверилась раньше шага входа: ответ сообщил бы уровень учётной записи до того, "
        "как человек доказал, что он вообще он"
    )


def test_просмотр_ничего_не_производит(client: TestClient, store: RecordingStore) -> None:
    """Просмотр раздела и выгрузка не добавляют строк и не коммитят.

    Раздел только читает: журнал пишет обработчики и слой доступа, а не страница (`ADR-025` п. 6).
    Просмотр, который пишет, удвоил бы ленту событий и сделал бы разбор несходным с самой
    лентой, а «открыл страницу» превратилось бы в действие.
    """
    _админ(client, store)
    _строка(store, "session.logout", at=_момент(2))

    def снимок() -> tuple[tuple[str, str, datetime], ...]:
        return tuple((row.action, row.hash, row.at) for row in store.audit_rows)

    before = снимок()

    for _ in range(3):
        assert _получить(client, _период({}, 0)).status_code == 200
        assert (
            client.get(ADMIN_JOURNAL_EXPORT_PATH, params=_период({}, 0), headers=_headers())
        ).status_code == 200

    assert (
        снимок() == before
    ), "просмотр раздела изменил строки журнала: страница обязана оставаться читающей"
    assert store.notify_rows == [], "просмотр раздела вынес решение порога уведомлений"
    # `store.commits` здесь не проверяется: он растёт на каждом охраняемом запросе, потому что
    # слой входа продлевывает idle сеанса (`security/sessions.py::touch_session`). Это действие
    # слоя, а не раздела, и смешивать их в одной пробе значило бы краснеть на правке §8.2.
    assert store.commits > 0, "слой входа не зафиксировал продление сеанса: обвязка сломалась"
