"""Страница «Профиль» на HTTP-уровне (`TZ` §9.3 п. 4, `ADR-044` п. 4 и `ADR-045`; задача `T-111`,
срезы `R1` и `R2`) и карта разделов каркаса (срез `nav_base`, `ADR-053`).

Половинка в памяти, как у остальных проверок консоли: приложение боевое (`create_app`),
репозиторий — `MemoryStore`. Живая база здесь не нужна: страница ничего не пишет и не читает
того, чего память не воспроизводит (ни `INET`, ни `citext`, ни `CHECK`), а набор сеансов даёт тот
же предикат живости, что и список сеансов. Поэтому файла `*_db.py` в этом срезе не заводился и
шага в job `миграции` не появилось (`tests/contract/test_ci_workflows.py`); живая половина того же
набора строк — `tests/integration/test_web_sessions_db.py`, где срезом `R2` добавлены пробы о том,
что страница профиля и страница сеансов показывают один и тот же набор.

Что проверяется и почему именно это:

* **охрана та же, что у раздела**: живой сеанс шага `'full'` (§8.2) и любая из трёх ролей
  (§9.3 п. 4); на шаге `'password'` страница не отдаёт ничего, а отказ ничего не меняет;
* **состав полей равен пункту ТЗ**: имя, логин, роль, адрес почты, состояние доступа, последний
  вход. Подписи ролей и состояний — словарные (§9.1 требует русского языка), а машинные значения
  (`operator`, `active` как текст) на странице не печатаются; класс сигнатурной пары выбирает код
  (`ADR-044` п. 3);
* **пустое необязательное поле названо словом**, а не прочерком и не пустотой (§9.4);
* **«последний вход» — самый свежий вход по журналу аудита** (срез `R8` задачи `T-111`,
  `ADR-050`): момент даёт агрегат `Store.last_login_moments`, а не набор перечисленных ниже
  сеансов. Отозванный и просроченный сеанс строку не двигают и не делают её пустой; момент напечатан по
  поясу консоли с явной подписью (§9.1, §8.3), а граница значения — срок журнала §2.8 — напечатана
  на самой странице, а не спрятана в коде. Среза `R2` касается форма проверки: значение сверяется
  по ячейке, а не по «есть ли такая метка времени на странице», — таблица сеансов под ней печатает
  отметки времени всех живых входов, и проверка «строки нет нигде» обессмыслилась бы;
* **список активных сеансов с отзывом — на самой странице** (§9.3 п. 4, срез `R2`, `ADR-045`):
  колонки «устройство, адрес, время», пометка текущего входа, переход к подтверждению отзыва у
  каждой строки, и набор строк совпадает с набором страницы `/profile/sessions` до последней
  ячейки;
* **страница не отзывает сама**: `POST`-формы на ней нет, отзыв — только страница подтверждения
  (`§9.1`, `ADR-010`); подтверждённый отзыв снимает строку из списка профиля, а неподтверждённый
  (`токена нет`) оставляет и сеанс, и строку;
* **в списке нет строки, которую нельзя отозвать** (§8.3): сеанс с отметкой времени из будущего
  на списке не показан, а на подтверждении «отзыва всех» перечислен — показанное обязано быть
  на списке не показан, а на подтверждении «отзыва всех» перечислен: показанное обязано быть
  подмножеством отзываемого, а обратное отношение было бы разрушающим сюрпризом;
* **материала доступа на странице нет** (§8.4): ни значения куки, ни его хэша;
* **каркас подключает дизайн-слой по адресу из приложения**, а файл статики действительно
  раздаётся, отдаёт `text/css`, несёт заголовки §8.3 и не объявляет долгого кэша (у файла нет
  версионного хэша в имени — `ADR-044` п. 1);
* **карта разделов каркаса напечатана реестром** (срез `nav_base`, `ADR-053`): набор и порядок
  переходов совпадают с `CONSOLE_SECTIONS`, подпись перехода — начало напечатанного `<h1>`
  открытой страницы, набор переходов одинаков у оператора и у администратора (допуск решает
  слой охраны: оператор получает безликий отказ на разделы §9.3 пп. 6–7, а не другую шапку),
  ссылок на непостроенные разделы §9.3 в ответах нет, а карта печатается и на странице входа
  без сеанса — условная печать шапки была бы решением о допуске в разметке (`ADR-017` п. 2).

Момент времени заморожен (`FROZEN`) — тот же канон, что у проверок сеансов и лимитов: границы
обязан задавать тест, а не секунда запуска прогона.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from uuid import UUID
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient
from httpx import Response

import apps.web.routes.login as login_routes
import apps.web.routes.profile as profile_routes
import apps.web.routes.sessions as session_routes
import apps.web.security.rate_limit as rate_limit_module
import apps.web.security.sessions as security_sessions
from apps.web.main import STATIC_MOUNT_PATH, STYLESHEET_URL
from apps.web.navigation import (
    CONSOLE_SECTIONS,
    NAVIGATION_ARIA_LABEL,
    NAVIGATION_BOUNDARY_NOTES,
    NAVIGATION_UNBUILT_ADDRESSES,
)
from apps.web.routes.admin_security import ADMIN_SECURITY_PATH
from apps.web.routes.admin_users import ADMIN_USERS_PATH
from apps.web.routes.notifications import ADMIN_NOTIFICATIONS_PATH
from apps.web.routes.profile import (
    LAST_LOGIN_NOTE,
    NO_DISPLAY_NAME_LABEL,
    NO_EMAIL_LABEL,
    PROFILE_NOTE,
)
from apps.web.routes.sessions import (
    CURRENT_SESSION_LABEL,
    REVOKE_ALL_NOTE,
    REVOKE_ALL_WARNING,
    SESSIONS_NOTE,
    UNKNOWN_DEVICE_LABEL,
)
from apps.web.security.authorization import DENIAL_DETAIL
from apps.web.security.csrf import expected_token
from apps.web.security.sessions import (
    CONSOLE_PATH,
    LOGIN_PATH,
    PROFILE_PATH,
    SECURITY_PATH,
    SESSION_COOKIE_NAME,
    SESSIONS_PATH,
    SESSIONS_REVOKE_ALL_PATH,
    TOTP_CODE_PATH,
    Principal,
)
from apps.web.ui_labels import NO_DATA_LABEL, ROLE_LABELS, STATE_LABELS
from packages.common.config import Settings
from packages.identity.sessions import (
    IDLE_TIMEOUT,
    advance_auth_step,
    create_session,
    revoke_session,
    token_hash_of,
)
from packages.identity.users import new_user
from packages.storage.audit_store import LAST_LOGIN_ACTION
from packages.storage.models import User, UserSession
from tests.integration.web_support import (
    TEST_LOGIN,
    TEST_PASSWORD,
    MemoryStore,
    build_client,
    page_main,
    session_cookie,
    sessions_table,
)

#: Замороженный «сейчас». Основой служит реальное время: доменные функции, которые тест вызывает
#: напрямую, сравнивают `created_at` с настоящими часами.
FROZEN = datetime.now(UTC).replace(microsecond=0)

#: Живой сеанс из фикстуры: срок `FROZEN + idle`, то есть живой при замороженном моменте.
LIVE_UNTIL = FROZEN + IDLE_TIMEOUT

#: Пояс, в котором страница обязана показать время (§9.1, §8.3). Ожидание вычисляется здесь, а не
#: вызовом `human_moment`: иначе проверка сверяла бы функцию с самой собой.
CONSOLE_TZ = ZoneInfo("Europe/Moscow")

DEVICE_OWN = "laptop-dev"
DEVICE_LATER = "phone-dev"

#: Адрес входа как маркер: страница обязана показать канонический текст колонки, а не выдуманное
#: «адрес не определён» (`ADR-009`: наружу уходит текст значения, а не объект). Значение
#: выставляется правкой записи: TestClient приходит без `X-Forwarded-For`, и боевой разбор оставил
#: бы адрес неопределённым — это другой случай, он проверяется отдельно.
TEST_IP = "198.51.100.7"

#: Значения необязательных полей второй учётной записи: проверка различает «значение показано» и
#: «значение названо словом при пустоте».
NAME_MARK = "Оператор Проверяющий"
EMAIL_MARK = "operator@example.invalid"

#: Почта и имя как маркеры: страница обязана показать их текстом, а не молча оставить пустоту.
REVOKE_LATER = FROZEN + timedelta(minutes=30)


class Clock:
    """Подменённое «сейчас»: тест сдвигает время сам и знает, что при этом проверяет."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def move_to(self, moment: datetime) -> None:
        self.now = moment


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """Замораживает `utc_now()` во всех модулях среза, где он вызывается.

    Подменяются вход, сеансы, профиль, реестр адресов и механизм лимитов: пропуск любого из них
    означал бы, что часть проверок живёт в реальном времени, а часть — в замороженном.
    """
    fake = Clock(FROZEN)
    for module in (
        login_routes,
        session_routes,
        profile_routes,
        security_sessions,
        rate_limit_module,
    ):
        monkeypatch.setattr(module, "utc_now", fake)
    return fake


@pytest.fixture
def store() -> MemoryStore:
    memory = MemoryStore()
    owner = memory.seed_user()
    # Первичный ключ обязан быть заполнен явно: в памяти нет `INSERT`, поэтому `DEFAULT` движка не
    # срабатывает, и `user.id` остался бы `None` (тот же урок, что с ключом сеанса в `R3e`).
    owner.id = uuid.uuid4()
    return memory


@pytest.fixture
def client(store: MemoryStore, settings: Settings, clock: Clock) -> Iterator[TestClient]:
    assert clock() == FROZEN
    with build_client(store, settings, with_probe=True) as test_client:
        yield test_client


# ─── помощники ────────────────────────────────────────────────────────────────────────────────


def _moment(moment: datetime) -> str:
    """Ожидаемое написание мгновения: local-время консоли с явной подписью пояса (§9.1)."""
    local = moment.astimezone(CONSOLE_TZ)
    return f"{local:%d.%m.%Y %H:%M} МСК"


# Ячейка «Последний вход» в таблице учётной записи. С среза `R2` сверять метку времени «где-то на
# странице» нельзя: таблица сеансов под ней печатает отметки времени всех живых входов, и проверка
# «такой строки на странице нет» обессмыслилась бы — она краснела бы на правильном поведении.
# Поэтому читается именно ячейка, значение для которой подобрал обработчик.
LAST_LOGIN_CELL = re.compile(r'<th scope="row">Последний вход</th>\s*<td>([^<]*)</td>')


def _last_login_cell(html: str) -> str:
    cell = LAST_LOGIN_CELL.search(html)
    assert cell, "строка «Последний вход» не найдена в таблице учётной записи"
    return cell.group(1)


def _revoke_url(session_id: uuid.UUID) -> str:
    """Адрес подтверждения отзыва одной сессии: `GET` показывает, `POST` отзывает (`ADR-010`)."""
    return f"{SESSIONS_PATH}/{session_id}/revoke"


def _token_of(client: TestClient, record: UserSession) -> str:
    """CSRF-токен предъявителя (§8.3, `ADR-008`): выводится из пары «значение куки, сеанс»."""
    secret = session_cookie(client)
    assert secret, "после входа куки нет"
    return expected_token(Principal(session=record, secret=secret))


def _account(
    store: MemoryStore,
    *,
    login_name: str,
    role: str,
    display_name: str | None = None,
    email: str | None = None,
) -> User:
    """Учётная запись заданной роли с необязательными полями (или без них).

    Запись создаётся доменным `new_user`, а не конструктором ORM: счётчик `failed_attempts` и
    проверка роли/состояния (§1.1, §1.2) обязаны пройти тот же путь, что и на боевом ходе.
    """
    user = new_user(
        login=login_name,
        password=TEST_PASSWORD,
        role=role,
        state="active",
        display_name=display_name,
        email=email,
    )
    user.id = uuid.uuid4()
    store.add(user)
    return user


def _issue(
    store: MemoryStore,
    user_id: uuid.UUID,
    *,
    device: str,
    created: datetime = FROZEN,
    expires: datetime = LIVE_UNTIL,
) -> UserSession:
    """Выпустить сеанс мимо HTTP и положить в репозиторий.

    Границы «жив / не жив» задаёт тест, а не секунда запуска: иначе проверка «самый свежий вход»
    зависела бы от времени прогона.
    """
    issued = create_session(
        user_id, ip="198.51.100.7", user_agent=device, auth_step="full", now=created
    )
    issued.record.expires_at = expires
    store.seed_session(issued)
    return issued.record


def _вход_журнала(
    store: MemoryStore, user_id: UUID, *, момент: datetime, действие: str = LAST_LOGIN_ACTION
) -> None:
    """Строка журнала входа этой записи — носитель строки «Последний вход» (`ADR-050`).

    Строка пишется `MemoryStore.append_audit`: та же нормализация записи и закрытого реестра
    `AUDIT_ACTIONS`, что на боевом ходе (`ADR-025`), а не прямая вставка в `audit_rows`. Момент
    задаёт тест, а не часы прогона.

    Чего память не доказывает: что максимум `at` считает база агрегатом с `GROUP BY actor`, что
    предикаты действия и актора уходят в `WHERE` и опираются на пару `ix_audit_log_actor_at`, и что
    обращений к `audit_log` на страницу ровно одно. Это держит живой файл
    `tests/integration/test_web_journal_page_db.py` (job `миграции`).
    """
    store.append_audit(
        action=действие,
        at=момент,
        actor=user_id,
        entity="session",
        entity_id="t111r8-profile",
        details={"probe": "last-login"},
    )


def _enter(
    client: TestClient,
    store: MemoryStore,
    *,
    login_name: str = TEST_LOGIN,
    device: str = DEVICE_OWN,
) -> UserSession:
    """Войти маршрутом входа и поднять шаг до `'full'`.

    Шаг поднимается правкой объекта в репозитории, а не маршрутом кода: у привязки 2FA своя
    церемония (`T-103`), и поднимать её здесь значило бы проверять профиль чужим срезом.
    """
    response = client.post(
        LOGIN_PATH,
        data={"login": login_name, "password": TEST_PASSWORD},
        headers={"Origin": "https://testserver", "User-Agent": device},
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text
    secret = session_cookie(client)
    assert secret, "после входа куки нет"
    record = store.find_by_secret(secret)
    assert record is not None, "сеанс входа не найден в репозитории"
    advance_auth_step(record, step="full", now=FROZEN)
    return record


# ─── охрана страницы (§8.2, §9.3 п. 4) ───────────────────────────────────────────────────────


def test_без_сеанса_профиль_не_отдаёт_данных(client: TestClient) -> None:
    response = client.get(PROFILE_PATH, follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == LOGIN_PATH
    assert not response.cookies.get(SESSION_COOKIE_NAME)


def test_на_шаге_пароля_профиль_ведёт_на_страницу_кода(client: TestClient) -> None:
    """§8.2: шага `'password'` хватает на страницу кода и выход, но не на раздел профиля."""
    response = client.post(
        LOGIN_PATH,
        data={"login": TEST_LOGIN, "password": TEST_PASSWORD},
        headers={"Origin": "https://testserver", "User-Agent": DEVICE_OWN},
        follow_redirects=False,
    )
    assert response.status_code == 302

    answer = client.get(PROFILE_PATH, follow_redirects=False)
    assert answer.status_code == 302
    assert answer.headers["location"] == TOTP_CODE_PATH
    assert answer.headers["location"] not in {PROFILE_PATH, CONSOLE_PATH, LOGIN_PATH}


def test_профиль_отдаётся_при_полном_входе(
    client: TestClient, store: MemoryStore, clock: Clock
) -> None:
    _enter(client, store)
    clock.move_to(FROZEN)
    response = client.get(PROFILE_PATH)
    assert response.status_code == 200, response.text
    assert PROFILE_NOTE in response.text
    assert "Учётная запись" in response.text


# ─── состав полей (§9.3 п. 4, §9.1) ──────────────────────────────────────────────────────────


def test_поля_записи_показаны_а_пустые_названы_словами(
    client: TestClient, store: MemoryStore
) -> None:
    """§9.3 п. 4: имя, логин, роль, e-mail, состояние доступа, последний вход.

    У записи, заведённой приёмом приглашения (`ADR-021`), имя и почта не заполнены, и страница
    обязана назвать пустоту словом, а не оставить пустую ячейку (§9.4) — иначе человек читает
    страницу как повреждённую.
    """
    _enter(client, store)
    response = client.get(PROFILE_PATH)
    assert response.status_code == 200, response.text
    assert f"<code>{TEST_LOGIN}</code>" in response.text
    assert NO_DISPLAY_NAME_LABEL in response.text
    assert NO_EMAIL_LABEL in response.text
    assert STATE_LABELS["active"] in response.text
    assert ROLE_LABELS["operator"] in response.text


def test_необязательные_поля_заполненной_записи_показаны_значениями(
    client: TestClient, store: MemoryStore
) -> None:
    """Заполненные поля показываются своими значениями, а не заглушками «не указано».

    Обратная половина предыдущей проверки: заглушка, напечатанная вместо имеющегося значения,
    выглядела бы как та же страница и тот же `200`.
    """
    _account(
        store,
        login_name="op.srez-r1",
        role="operator",
        display_name=NAME_MARK,
        email=EMAIL_MARK,
    )
    _enter(client, store, login_name="op.srez-r1")
    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    assert NAME_MARK in page.text
    assert EMAIL_MARK in page.text
    assert NO_DISPLAY_NAME_LABEL not in page.text
    assert NO_EMAIL_LABEL not in page.text


def test_роль_и_состояние_подписаны_а_машинные_значения_не_напечатаны(
    client: TestClient, store: MemoryStore
) -> None:
    """§9.1 (язык интерфейса русский) и `ADR-044` п. 3: класс выбирает код, слова выбирает словарь.

    Проверяется точная ячейка: `<td>` со `<span>` и классом состояния. Такая форма ловит два
    дефекта, которые на глаз неотличимы: напечатанное машинное значение (`active` вместо
    «доступ открыт») и класс, собранный из значения базы (`state-` + колонка), — вместо класса из
    закрытого отображения.
    """
    _enter(client, store)
    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    cell = re.search(r"<td><span class=\"(state-[\w-]+)\">([^<]+)</span></td>", page.text)
    assert cell, f"ячейка состояния не найдена: {page.text[:600]}"
    assert cell.group(2) == STATE_LABELS["active"]
    assert (
        cell.group(1) == "state-active"
    ), f"класс состояния выбран не из закрытого отображения: {cell.group(1)!r}"
    # Машинные значения ролей в тексте страницы не печатаются: их место — класс и словарь.
    assert f">{ROLE_LABELS['operator']}<" in page.text
    assert "оператор" in page.text
    assert not re.search(r">\s*operator\s*<", page.text)


# ─── «последний вход» и его граница (§9.3 п. 4, §8.3) ───────────────────────────────────────


def test_последний_вход_это_самый_свежий_вход_журнала(
    client: TestClient, store: MemoryStore, clock: Clock
) -> None:
    """Строка читается из журнала аудита, а не из перечисленных ниже сеансов (`ADR-050`).

    Порядок фикстуры подобран так, чтобы носители не путались между собой: сеанс с другого
    устройства выпущен на десять минут позже самого свежего входа записи, а вход журнала — на пять
    минут позже входа маршрутом. Строка обязана назвать момент журнала: назовёт момент сеанса —
    значить источник вернулся к набору живых сеансов (`ADR-045`); назовёт момент входа маршрутом —
    значить выбран первый найденный вход журнала, а не максимальный (у записи три строки входа, и
    самая свежая вставлена последней).

    Граница значения напечатана на самой странице (`LAST_LOGIN_NOTE`): «последний вход» без
    объяснения, откуда он взят и чем обозначена пустота, читается как полная история входов,
    которой у журнала нет (§2.8, §9.4).

    Таблица сеансов под строкой проверяется попутно и осталась на своём носителе: обе метки времени
    сеансов в ней напечатаны (`ADR-045`), строка над ними отвечает на другой вопрос.
    """
    record = _enter(client, store)
    ранний_вход = FROZEN - timedelta(days=3)
    свежий_вход = FROZEN + timedelta(minutes=5)
    _вход_журнала(store, record.user_id, момент=ранний_вход)
    _вход_журнала(store, record.user_id, момент=свежий_вход)

    later_start = FROZEN + timedelta(minutes=10)
    later = _issue(
        store,
        record.user_id,
        device=DEVICE_LATER,
        created=later_start,
        expires=later_start + IDLE_TIMEOUT,
    )
    assert later.created_at is not None
    assert (
        later.created_at > свежий_вход > record.created_at
    ), "порядок дат фикстуры сломан: проба перестала различать сеанс и журнал"
    clock.move_to(later_start)

    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    table = sessions_table(page.text)
    assert _last_login_cell(page.text) == _moment(свежий_вход), (
        "строка называет не самый свежий вход журнала: кандидаты — момент сеанса"
        f" {_moment(later_start)} и момент входа маршрутом {_moment(record.created_at)}"
    )
    assert _moment(later_start) in table, "таблица сеансов под строкой изменилась — это другой слой"
    assert _moment(record.created_at) in table
    assert LAST_LOGIN_NOTE in page.text


def test_отозванный_и_просроченный_сеанс_строку_журнала_не_двигают(
    client: TestClient, store: MemoryStore
) -> None:
    """Живость сеансов на строку не влияет: журнал — отдельный носитель, отзыв события не меняет.

    Прежний порядок требовал, чтобы строку двигал самый свежий живой сеанс, и отозванный/просроченный
    сеанс из набора выпадал. Теперь значение — момент входа из журнала (§8.7): событие остаётся
    событием после отзыва и после истечения срока сеанса, а пустая таблица сеансов под строкой не
    обязана оставлять строку пустой. Это и контроль красноты: у записи есть более поздний отозванный сеанс, и
    если источник вернётся к сеансам, клетка назовёт его момент.

    Сама таблица при этом остаётся на предикате живости: обе закрытые строки из неё скрыты.
    """
    record = _enter(client, store)
    journal_moment = FROZEN + timedelta(minutes=2)
    _вход_журнала(store, record.user_id, момент=journal_moment)

    revoked = _issue(store, record.user_id, device="kiosk-dev", created=REVOKE_LATER)
    revoke_session(revoked, now=FROZEN)
    expired = _issue(
        store,
        record.user_id,
        device="tablet-dev",
        created=FROZEN - timedelta(days=1),
        expires=FROZEN - timedelta(minutes=1),
    )
    assert (
        journal_moment < REVOKE_LATER
    ), "отозванный сеанс не свежее строки входа — проба не различила бы носители"

    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    assert _last_login_cell(page.text) == _moment(
        journal_moment
    ), "строка называет момент отозванного сеанса: журнал — не носитель сеансов"
    table = sessions_table(page.text)
    assert "kiosk-dev" not in table
    assert "tablet-dev" not in table
    assert revoked.revoked_at is not None
    assert expired.expires_at <= FROZEN


def test_число_сеансов_не_меняет_строку_последнего_входа(
    client: TestClient, store: MemoryStore
) -> None:
    """Один и тот же момент в строке без лишних сеансов, с одним и с четырьмя (`ADR-050`).

    Прежний носитель делал стоимость строки зависимой от числа сеансов записи, а пустой перечень
    сеансов — пустой строкой. Теперь значение — агрегат журнала: число живых сеансов на него не
    влияет, и это отдельный контроль красноты — при возврате к сеансам вторая и третья итерации
    дали бы разные клетки.

    Страница профиля показывает одну учётную запись, поэтому проба читает клетку три раза вокруг
    одной и той же даты журнала: расхождение было бы видно по тексту клетки, а не по числу
    обращений (стоимость держит счётчик вызовов раздела администрирования и живой шаг job'а).
    """
    record = _enter(client, store)
    момент = FROZEN + timedelta(minutes=4)
    _вход_журнала(store, record.user_id, момент=момент)
    ожидание = _moment(момент)

    клетки: list[str] = []
    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    клетки.append(_last_login_cell(page.text))

    _issue(store, record.user_id, device="phone-dev", created=FROZEN + timedelta(minutes=1))
    page = client.get(PROFILE_PATH)
    клетки.append(_last_login_cell(page.text))

    for номер in range(4):
        _issue(
            store,
            record.user_id,
            device=f"kiosk-dev-{номер}",
            created=FROZEN + timedelta(minutes=2, milliseconds=номер),
        )
    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    клетки.append(_last_login_cell(page.text))

    assert клетки == [
        ожидание,
        ожидание,
        ожидание,
    ], f"строка зависит от числа сеансов записи: {клетки}"


def test_без_строк_входа_в_журнале_строка_обозначена_знаком_пустоты(
    client: TestClient, store: MemoryStore
) -> None:
    """Журнал без строк входа — общий знак «данных нет», а не подставленный момент (§2.8, §9.4).

    Сохранённая часть журнала ограничена сроком §2.8 (90 суток горячего окна и 2 года архива), и
    вырез держит роль-владелец схемы, а не приложение (`ADR-025` п. 8): у приложения на журнале
    только `SELECT` и `INSERT`. Поэтому оффлайновая проба воспроизводит границу напрямую — строки
    снимаются из копии репозитория, — а живая половина проверяет поведение на пустом значении
    агрегата (отсутствующий ключ вместо даты).

    Подставить значение страница не вправе ни одним из способов: ни «сейчас», ни `created_at`
    учётной записи, ни момент сеанса, который у записи есть. Именно поэтому сверка идёт клеткой с
    моментом входа маршрутом: он продолжает существовать в таблице сеансов под строкой, но в
    строке его быть не должно.

    Граница названа текстом под таблицей: объяснение колонки обязано упоминать срок и общий знак,
    иначе «значения нет» неотличимо от «входа не было».
    """
    record = _enter(client, store)
    assert record.created_at is not None
    store.audit_rows.clear()

    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    клетка = _last_login_cell(page.text)
    assert клетка == NO_DATA_LABEL, f"в строке напечатано значение {клетка!r}"
    assert клетка != _moment(record.created_at), "строка вернула момент сеанса вместо пустоты"
    table = sessions_table(page.text)
    assert (
        _moment(record.created_at) in table
    ), "таблица сеансов пуста: проба проверяла бы отсутствие данных, а не границу журнала"
    assert "2.8" in LAST_LOGIN_NOTE, "срок хранения журнала под таблицей не назван"
    assert NO_DATA_LABEL in LAST_LOGIN_NOTE, "объяснение не говорит, чем обозначено значение"


def test_живые_сеансы_показаны_на_странице_с_колонками_устройство_адрес_время(
    client: TestClient, store: MemoryStore
) -> None:
    """§9.3 п. 4, срез `R2`: список активных сеансов с отзывом лежит на самой странице профиля.

    Колонки перечислены пунктом: устройство — значение `user_agent`, адрес — канонический текст
    колонки `INET`, время — три колонки (§8.3: момент входа, момент последней активности и срок
    жизни, потому что «время» в единственном числе не отвечает, когда сеанс перестанет действовать).
    Профиль — первое место в консоли, где человек видит свои входы; пока списка здесь не было,
    §9.3 п. 4 считался закрытым только наполовину.
    """
    record = _enter(client, store)
    record.ip = TEST_IP
    _issue(store, record.user_id, device=DEVICE_LATER)
    _issue(store, record.user_id, device="")
    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text

    table = sessions_table(page.text)
    for column in ("Устройство", "Адрес входа", "Начало сеанса", "Последняя активность"):
        assert (
            f'<th scope="col">{column}</th>' in table
        ), f"колонка {column} не подписана (§9.5 п. 2)"
    assert f"<td>{DEVICE_LATER}</td>" in table
    assert f"<td>{DEVICE_OWN}</td>" in table
    assert f"<code>{TEST_IP}</code>" in table
    assert _moment(record.created_at) in table
    assert CURRENT_SESSION_LABEL in table
    assert table.count(f'href="{SESSIONS_PATH}/') == 3, (
        "переход к подтверждению отзыва обязан быть у каждой строки списка: §9.3 п. 4 называет "
        "список сеансов списком с отзывом, а страница подтверждения — единственная точка, где "
        "разрушающее действие совершается (§9.1)"
    )
    assert f"{SESSIONS_PATH}/{record.id}/revoke" in table, (
        "собственный сеанс тоже ведёт на подтверждение: там он назван и предупреждает, что вход "
        "будет потерян и на этом устройстве (`REVOKE_CURRENT_WARNING`), а не молча отозван"
    )
    assert UNKNOWN_DEVICE_LABEL in table, (
        "сеанс без `user_agent` обязан называть пустоту словом (§9.4): `curl` и ссылка включения "
        "из `T-117` приходят без него"
    )


def test_просроченный_сеанс_в_таблицу_не_попадает_а_переход_к_отзыву_всех_есть(
    client: TestClient, store: MemoryStore
) -> None:
    """Список — живые сеансы: у строки со сроком в прошлом нет ни места в таблице, ни кнопки.

    Вторая половина проверки держит переход к «отзыву всех»: он обязан быть на странице профиля,
    иначе остаток пункта 4 («список активных сеансов с отзывом») закрыт только для отдельных
    строк. Сам `GET` профиля ничего не меняет (§8.2), форма на странице — только переход.
    """
    record = _enter(client, store)
    _issue(store, record.user_id, device=DEVICE_LATER)
    _issue(
        store,
        record.user_id,
        device="tablet-dev",
        created=FROZEN - timedelta(days=1),
        expires=FROZEN - timedelta(minutes=1),
    )
    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text

    table = sessions_table(page.text)
    assert "tablet-dev" not in table
    assert DEVICE_LATER in table
    assert f'href="{SESSIONS_REVOKE_ALL_PATH}"' in page.text
    assert SESSIONS_NOTE in page.text
    assert not re.search(r"<form\b[^>]*method=[\"']?post", page_main(page.text), re.IGNORECASE), (
        "страница профиля не имеет права содержать форму разрушающего действия: отзыв "
        "подтверждается отдельной страницей (§9.1, `ADR-010`); действие каркаса печатается в шапке, вне "
        "содержимого страницы (`ADR-079`)"
    )


def test_в_списке_нет_строки_которую_нельзя_отозвать(
    client: TestClient, store: MemoryStore
) -> None:
    """Показанное обязано быть подмножеством отзываемого (§8.3, §9.1; `ADR-010` п. 2, `ADR-045` п. 5).

    Сеанс с отметкой времени из будущего ещё не начал действовать: страница показывать его не
    должна. Но «отзыв всех» снимает и его — иначе набор, который человек видит на списке, не
    совпал бы с действием, и он узнал бы об этом после.

    Память воспроизводит это честно: предикат `user_sessions` скопирован с боевого запроса и
    такой строки не отсекает, поэтому исход решает разбор состояния (§8.3), а не запрос.
    """
    record = _enter(client, store)
    _issue(store, record.user_id, device="not-yet-dev", created=FROZEN + timedelta(seconds=30))

    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    assert "not-yet-dev" not in sessions_table(page.text)

    confirm = client.get(SESSIONS_REVOKE_ALL_PATH)
    assert confirm.status_code == 200, confirm.text
    assert "not-yet-dev" in confirm.text
    assert REVOKE_ALL_WARNING in confirm.text
    assert REVOKE_ALL_NOTE in confirm.text


def test_подтверждённый_отзыв_снимает_строку_из_списка_профиля(
    client: TestClient, store: MemoryStore
) -> None:
    """Остаток §9.3 п. 4: профиль отдаёт не список «на чтение», а список с отзывом.

    Путь тот же, что у раздела сеансов (`ADR-010`): `GET` профиля ничего не меняет, `GET`
    подтверждения называет объект, `POST` с одноразовым токеном отзывает, а следующий `GET`
    профиля строки уже не показывает. Проверка держит связность: набор на странице и состояние в
    репозитории не расходятся, и «отозвал — строка осталась» не переживает правку.
    """
    record = _enter(client, store)
    victim = _issue(store, record.user_id, device=DEVICE_LATER)
    before = client.get(PROFILE_PATH)
    assert before.status_code == 200, before.text
    assert DEVICE_LATER in sessions_table(before.text)
    # Состояние читается один раз и в локальную переменную: проверка вида
    # `assert victim.revoked_at is None` сужает тип поля до `None` на весь остаток функции, и
    # последующая проверка «отзыв наступил» становится для проверщика типов недостижимым кодом
    # (`--warn-unreachable`), а не красным сигналом о правде.
    before_revoked = victim.revoked_at
    assert before_revoked is None

    confirm = client.get(_revoke_url(victim.id))
    assert confirm.status_code == 200, confirm.text
    assert DEVICE_LATER in confirm.text

    answer = client.post(
        _revoke_url(victim.id),
        data={"csrf_token": _token_of(client, record)},
        headers={"Origin": "https://testserver"},
        follow_redirects=False,
    )
    assert answer.status_code == 302, answer.text
    assert victim.revoked_at is not None, "отзыв не отразился на состоянии сеанса"

    after = client.get(PROFILE_PATH)
    assert after.status_code == 200, after.text
    assert DEVICE_LATER not in sessions_table(after.text)
    assert DEVICE_OWN in sessions_table(
        after.text
    ), "отзыв одной строки не имеет права превращать список в пустой: текущий вход на месте"


def test_отзыв_без_токена_строку_из_списка_не_снимает(
    client: TestClient, store: MemoryStore
) -> None:
    """`POST` без одноразового токена (§8.3, `ADR-008`) ничего не меняет.

    Отдельная проба нужна именно с среза `R2`: вместе со списком на страницу профиля попал переход
    к разрушающему действию, и «отзыв по ссылке» (без токена и без подтверждения) обязан быть
    закрыт на том же уровне, что и в разделе сеансов (§8.8: проверка на уровне сервиса, а не
    «кнопки не показали»).
    """
    _enter(client, store)
    victim = _issue(store, _owner_id(store), device=DEVICE_LATER)

    answer = client.post(
        _revoke_url(victim.id),
        data={},
        headers={"Origin": "https://testserver"},
        follow_redirects=False,
    )
    assert answer.status_code in (400, 403), f"ожидан отказ без токена: {answer.status_code}"
    assert victim.revoked_at is None

    page = client.get(PROFILE_PATH)
    assert DEVICE_LATER in sessions_table(page.text)


def test_профиль_и_страница_сеансов_показывают_одинаковые_строки(
    client: TestClient, store: MemoryStore
) -> None:
    """Одна таблица на два адреса (§9.3 п. 4, `ADR-045` п. 2).

    Сверяется выдержка таблицы, а не страница целиком: объяснения у страниц разные (у профиля —
    про учётную запись, у раздела — про отзыв), а строки обязаны совпадать до последней ячейки.
    Второй набор колонок разошёлся бы при первой же правке, и человек увидел бы на двух адресах
    разные списки своей же учётной записи; поэтому сравнение целого, а не список «проверенных
    колонок».
    """
    record = _enter(client, store)
    record.ip = TEST_IP
    _issue(store, record.user_id, device=DEVICE_LATER)

    profile = client.get(PROFILE_PATH)
    section = client.get(SESSIONS_PATH)
    assert profile.status_code == 200, profile.text
    assert section.status_code == 200, section.text
    assert sessions_table(profile.text) == sessions_table(section.text)
    assert profile.text.count(f'href="{SESSIONS_PATH}/') == section.text.count(
        f'href="{SESSIONS_PATH}/'
    ), "переходов к подтверждению отзыва на двух страницах обязано быть одинаковое число"


def _owner_id(store: MemoryStore) -> UUID:
    """Идентичность записи, под которой выполнен вход из фикстуры.

    Нужна там, где сеанс выпускается мимо HTTP и `record` не нужен дальше: `user_id` берётся из
    репозитория, а не из догадки, иначе проверка выпускала бы сеанс чужой записи.
    """
    owner = store.user_by_login(TEST_LOGIN)
    assert owner is not None
    assert owner.id is not None
    return owner.id


# ─── страница только просматривает, переходы двусторонние (§9.3 пп. 4–5) ─────────────────────


def test_на_странице_нет_формы_и_обещания_править_поля(
    client: TestClient, store: MemoryStore
) -> None:
    """Правка учётной записи принадлежит администратору (§9.3 п. 6, `ADR-027`).

    Отсутствие кнопок объяснено текстом страницы; проверка гарантирует, что объяснение не
    разошлось с разметкой: половина формы, заведённая «на будущее», была бы хуже её отсутствия.
    """
    _enter(client, store)
    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    assert "<form" not in page_main(page.text), (
        "на странице профиля форм нет: правку учётной записи делает раздел "
        "администратора, а форма выхода каркаса печатается в шапке и к содержимому "
        "страницы не относится (`ADR-079`)"
    )
    assert "С этой страницы поля не меняются" in page.text
    assert "Смена пароля" in page.text
    assert f'href="{SESSIONS_PATH}"' not in page.text, (
        "второй ссылки на страницу-копию списка на странице профиля нет: сам список лежит "
        "здесь же, и вторая точка входа к одному содержимому — это два пути к одному действию "
        "(§9.1, `ADR-045` п. 2)"
    )


def test_из_раздела_есть_переход_в_профиль(client: TestClient, store: MemoryStore) -> None:
    """Ссылки раздела собираются постранично (`ADR-044` п. 4): профиль достижим из сеансов и безопасности."""
    _enter(client, store)
    sessions = client.get(SESSIONS_PATH)
    assert sessions.status_code == 200, sessions.text
    assert f'href="{PROFILE_PATH}"' in sessions.text

    security = client.get(SECURITY_PATH)
    assert security.status_code == 200, security.text
    assert f'href="{PROFILE_PATH}"' in security.text


# ─── дизайн-слой: адрес из приложения, раздача, заголовки (§9.2, `ADR-044` п. 1) ─────────────


def test_каркас_подключает_слой_по_адресу_из_приложения(
    client: TestClient, store: MemoryStore
) -> None:
    """Ссылка на слой — из констант приложения, а не из головы шаблона.

    Проверка связывает три факта: имя глобальной переменной, значение адреса и фактическую
    разметку. Расхождение любого из них выглядит как страница без оформления.
    """
    _enter(client, store)
    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    assert page.text.count('rel="stylesheet"') == 1, "ссылка на слой обязана быть одна"
    assert f'href="{STYLESHEET_URL}"' in page.text


def test_файл_слоя_раздаётся_и_требует_переоценки_кэша(client: TestClient) -> None:
    """`GET /static/tbot.css`: `200`, `text/css`, заголовки §8.3 и никакого долгого кэша.

    Кэш не проставлен сознательно: у файла нет версионного хэша в имени, и `max-age` показал бы
    старый слой после правки палитры (`ADR-044` п. 1). Заголовки безопасности наклеиваются на все
    ответы процесса, и статика — не исключение: именно так `/static` не становится дырой в CSP.
    """
    response: Response = client.get(STYLESHEET_URL)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/css")
    assert "Content-Security-Policy" in response.headers
    cache = response.headers.get("cache-control", "")
    assert "immutable" not in cache, f"кэш слоя: {cache!r}"
    assert "max-age" not in cache, f"кэш слоя: {cache!r}"
    assert "--tbot-bg" in response.text, "раздаётся не тот файл"


def test_несуществующий_файл_статики_не_выдаёт_список_каталога(
    client: TestClient, store: MemoryStore
) -> None:
    """`404` на чужой путь внутри `/static`: перечисление файлов образа — лишняя поверхность."""
    _enter(client, store)
    response = client.get(f"{STATIC_MOUNT_PATH}/nope.css", follow_redirects=False)
    assert response.status_code == 404
    assert "tbot.css" not in response.text


# ─── роли и изоляция (§9.3 п. 4, §8.8) ───────────────────────────────────────────────────────


@pytest.mark.parametrize("role", ["viewer", "operator", "admin"])
def test_профиль_доступен_каждой_роли_и_показывает_свою_запись(
    store: MemoryStore, settings: Settings, clock: Clock, role: str
) -> None:
    """§9.3 п. 4 «любая роль» и `ADR-017` п. 5: страница владельца, а не раздел администратора.

    Каждый гость входит своей записью и видит свой логин; чужие логины в разметке отсутствуют —
    иначе страница превратилась бы в перечисление учётных записей (§8.8).
    """
    logins = {"viewer": "nv.srez-r1", "operator": "op.srez-r1b", "admin": "ad.srez-r1"}
    for name, value in logins.items():
        _account(store, login_name=value, role=name)

    with build_client(store, settings, with_probe=False) as client:
        response = client.post(
            LOGIN_PATH,
            data={"login": logins[role], "password": TEST_PASSWORD},
            headers={"Origin": "https://testserver", "User-Agent": DEVICE_OWN},
            follow_redirects=False,
        )
        assert response.status_code == 302, response.text
        secret = session_cookie(client)
        assert secret
        record = store.find_by_secret(secret)
        assert record is not None
        advance_auth_step(record, step="full", now=clock())

        page = client.get(PROFILE_PATH)
        assert page.status_code == 200, page.text
        assert f"<code>{logins[role]}</code>" in page.text
        assert ROLE_LABELS[role] in page.text
        for other in logins.values():
            if other != logins[role]:
                assert other not in page.text


def test_страница_не_печатает_материал_сеанса(client: TestClient, store: MemoryStore) -> None:
    """§8.4: ни значение куки, ни его хэш не должны появляться на странице.

    Профиль показывает «последний вход» и роль — данные, которые просят; материал доступа там не
    нужен, а публичный репозиторий (`ADR-019`) делает такую утечку долгоживущей.
    """
    record = _enter(client, store)
    secret = session_cookie(client)
    assert secret, "после входа куки нет"
    assert store.find_by_secret(secret) is record
    csrf = expected_token(Principal(session=record, secret=secret))

    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    assert secret not in page.text
    assert token_hash_of(secret) not in page.text
    # Токен предъявителя на странице есть намеренно (§8.3, `ADR-008`): он выводится из пары
    # «значение куки, `id` сеанса» и не является материалом доступа. Проверка держит эту грань:
    # «секрета нет» не должно означать «токена нет», иначе форма перестала бы работать.
    assert csrf in page.text


# ─── карта разделов каркаса (§9.3, `ADR-053`, срез `nav_base`) ────────────────────────────────


HEADER_REGION_RE = re.compile(r"<header\b[^>]*>(.*?)</header>", re.DOTALL)
NAV_LINK_RE = re.compile(r'<a class="console-nav-link" href="([^"]+)">([^<]*)</a>')
PAGE_TITLE_RE = re.compile(r"<title>([^<]*) — консоль tbot</title>")
PAGE_H1_RE = re.compile(r"<h1>([^<]*)</h1>")

#: Учётная запись администратора для проверок карты: переходы админских разделов обязаны
#: открываться у той роли, которой они принадлежат (§9.3 «Администрирование (`admin`)»).
NAV_ADMIN_LOGIN = "ad.navigation"

#: Адреса разделов пп. 6–7 §9.3: у оператора они отвечают отказом, у администратора — страницей.
NAV_ADMIN_SECTIONS = frozenset({ADMIN_USERS_PATH, ADMIN_SECURITY_PATH, ADMIN_NOTIFICATIONS_PATH})


def _шапка_каркаса(ответ: Response) -> str:
    """Одна область шапки целиком; пропажа шапки — отказ пробы, а не пустой поиск."""
    найденное = HEADER_REGION_RE.search(ответ.text)
    assert найденное is not None, f"в ответе нет шапки каркаса: {ответ.text[:300]}"
    return найденное.group(1)


def _переходы_каркаса(ответ: Response) -> list[tuple[str, str]]:
    """Переходы карты разделов парами «подпись, адрес» в порядке печати.

    Пара, а не два списка: переход «Профиль», ведущий на `/admin/users`, — тот же дефект, что и
    ссылка в никуда, и увидеть его можно, только читая пару целиком. Читаются только переходы
    карты (класс слоя `console-nav-link`): постраничные переходы раздела — другой носитель с другой
    задачей, и смешивать их нельзя (`ADR-053` п. 9).
    """
    return [(метка, адрес) for адрес, метка in NAV_LINK_RE.findall(_шапка_каркаса(ответ))]


def _заголовок_окна(ответ: Response) -> str:
    """Напечатанный `<title>`: каркас подставляет в него значение ключа `page_title`.

    Каркас печатает заголовок одного блока, и ни одна страница его не переопределяет, поэтому
    `<title>` — общий для всех страниц носитель имени раздела. Оболочка « — консоль tbot»
    снимается: сверять надо имя раздела, а не оболочку.
    """
    найденное = PAGE_TITLE_RE.search(ответ.text)
    assert найденное is not None, f"на странице нет `<title>` формы каркаса: {ответ.text[:300]}"
    return найденное.group(1)


def test_каркас_печатает_карту_разделов_на_странице_профиля(
    client: TestClient, store: MemoryStore
) -> None:
    """Каркас печатает карту реестром: порядок, подписи, адреса и границы словами.

    Один ответ связывает четыре факта: имя группы переходов (`aria-label` из реестра — §9.5 п. 3,
    человек с клавиатуры обязан отличать разделы консоли от переходов конкретного списка), набор и
    порядок переходов (порядок карты §9.3, а не алфавит и не порядок сборки), отсутствие на странице
    второй группы переходов и напечатанные границы словами (§9.2 строка «Состояния»: состояние
    объясняется, а не показывается пустотой).

    Порядок сверяется списком, а не множеством: карта обещает человеку последовательность разделов
    техзаданием, и переставленные переходы были бы тихо потерянными словами этого обещания.
    """
    _enter(client, store)
    ответ = client.get(PROFILE_PATH)
    assert ответ.status_code == 200, ответ.text[:400]

    шапка = _шапка_каркаса(ответ)
    assert f'aria-label="{NAVIGATION_ARIA_LABEL}"' in шапка, (
        "подпись группы переходов не совпала с реестром: ассистивная технология прочла бы "
        "непонятно что"
    )
    assert len(_переходы_каркаса(ответ)) == len(
        CONSOLE_SECTIONS
    ), f"переходов в шапке {len(_переходы_каркаса(ответ))}, реестр обещает {len(CONSOLE_SECTIONS)}"
    assert _переходы_каркаса(ответ) == [
        (секция.label, секция.address) for секция in CONSOLE_SECTIONS
    ], "переходы карты разошлись с реестром по составу или по порядку"

    # У страницы профиля своей группы `<nav>` нет: единственная группа на странице — каркас.
    assert (
        len(re.findall(r"<nav\b", ответ.text)) == 1
    ), "на странице профиля появилась вторая группа переходов: карта разделов копируется"
    for note in NAVIGATION_BOUNDARY_NOTES:
        assert note in ответ.text, f"граница словами не напечатана: {note[:60]}…"


def test_переходы_карты_открываются_и_называют_раздел_своим_заголовком(
    client: TestClient, store: MemoryStore
) -> None:
    """Каждый переход ведёт на живую страницу, а её `<h1>` начинается с подписи перехода.

    Администратор здесь — роль, которой принадлежат разделы §9.3 пп. 6–7: только она открывает все
    пять переходов, и именно на её ответе видно, что карта не ведёт в `404` и не ведёт в раздел с
    другим именем. Подпись перехода обязана быть началом напечатанного имени раздела: `<title>`
    печатает его каркас на всех страницах, `<h1>` — каждая страница карты (`ADR-053` п. 5). У
    раздела одно имя, а вторая его формулировка расходится при первой же правке.

    Граница названа, а не промолчана: у страницы «Профиль» собственного `<h1>` не было —
    единственная страница консоли без заголовка первого уровня. Находку заделывает этот же
    срез (`ADR-053` п. 5): `<h1>{{ page_title }}</h1>` печатается и здесь, как на остальных
    страницах, а проба требует `<h1>` у всех страниц карты без исключений — снятие заголовка
    с любой из них красит CI.

    Это закрывает «ссылку в никуда» с другой стороны, чем контракт: контракт сверяет адреса с
    литералами маршрутов, а проба требует, чтобы маршрут действительно ответил страницей.
    """
    _завести_администратора(store)
    _enter(client, store, login_name=NAV_ADMIN_LOGIN)

    for секция in CONSOLE_SECTIONS:
        ответ = client.get(секция.address)
        assert ответ.status_code == 200, (
            f"переход {секция.label!r} ведёт на {секция.address}, ответ {ответ.status_code}: "
            "карта обещает страницу, которой нет"
        )
        заголовок_окна = _заголовок_окна(ответ)
        assert заголовок_окна.startswith(секция.label), (
            f"подпись перехода {секция.label!r} не совпадает с напечатанным именем страницы "
            f"{секция.address!r}: {заголовок_окна!r}"
        )
        напечатанный_заголовок = PAGE_H1_RE.search(ответ.text)
        assert напечатанный_заголовок is not None, (
            f"у страницы {секция.address} нет `<h1>`: страница не названа заголовком первого "
            f"уровня, и подпись перехода {секция.label!r} не с чем сверить: {ответ.text[:200]}"
        )
        assert напечатанный_заголовок.group(1).startswith(секция.label), (
            f"подпись перехода {секция.label!r} не совпадает с `<h1>` страницы "
            f"{секция.address!r}: {напечатанный_заголовок.group(1)!r}"
        )


def _завести_администратора(store: MemoryStore) -> User:
    """Вторая учётная запись: роль, которой принадлежат админские разделы карты.

    Ключ `id` проставляется сразу после выпуска, как в остальных проверках консоли: в памяти нет
    `INSERT`, и движковый `DEFAULT` не срабатывает, а с `id=None` админский раздел отвечал бы не
    поведением охраны, а опечаткой фикстуры.
    """
    админ = store.seed_user(login=NAV_ADMIN_LOGIN, password=TEST_PASSWORD, role="admin")
    админ.id = uuid.uuid4()
    store.commit()
    return админ


def test_набор_переходов_не_зависит_от_роли_а_админские_адреса_оператору_отказывают(
    client: TestClient, store: MemoryStore
) -> None:
    """Каркас печатает один набор переходов всем ролям, а допуск решает слой охраны.

    Разметка не должна различать роли: `REQ-identity-01` запрещает проверку роли в шаблонах, а
    `ADR-017` п. 2 объясняет, почему это не стиль — «скрытая кнопка оставляет маршрут открытым», и
    условие в разметке расходится с маршрутом при первой правке. Здесь ожидаются ровно те же
    переходы у оператора и у администратора, а разница — только в ответах на админские адреса:
    оператор получает безликий отказ (`ADR-017` п. 3, `AC-identity-01`) тем же фиксированным
    текстом, что и на любом охраняемом адресе, без имён ролей и без перечня прав.

    Вторая половина держит грань, которую легко потерять: отказ отвечает JSON-ом, а не страницей на
    каркасе, — то есть отказ не печатает карту разделов и не становится перечнем границ доступа.
    """
    _enter(client, store)
    профиль_оператора = client.get(PROFILE_PATH)
    операторские = _переходы_каркаса(профиль_оператора)
    assert операторские, "каркас не напечатал оператору ни одного перехода"

    for секция in CONSOLE_SECTIONS:
        if секция.address not in NAV_ADMIN_SECTIONS:
            continue
        отказ = client.get(секция.address)
        assert отказ.status_code == 403, (
            f"оператор получил {отказ.status_code} на {секция.address}: охрана разделов §9.3 "
            "пп. 6–7 не работает, а карта стала обещанием доступа"
        )
        assert DENIAL_DETAIL in отказ.text, f"отказ разошёлся с фиксированным текстом: {отказ.text}"
        assert (
            "console-nav-link" not in отказ.text
        ), "ответ отказа печатает карту разделов: отказ не должен становиться перечнем границ"

    _завести_администратора(store)
    _enter(client, store, login_name=NAV_ADMIN_LOGIN)
    администраторские = _переходы_каркаса(client.get(ADMIN_USERS_PATH))

    assert операторские == администраторские, (
        f"набор переходов разошёлся по ролям: оператор {операторские}, администратор "
        f"{администраторские}"
    )


def test_страницы_не_ссылаются_на_непостроенные_разделы(
    client: TestClient, store: MemoryStore
) -> None:
    """Граница «страницы ещё нет» не превращается в ссылку: непостроенных адресов в ответах нет.

    Контракт сверяет перечень непостроенных разделов с картой §9.3 и с шаблонами, а эта проба
    смотрит на фактические ответы процесса: страницу профиля, страницу безопасности и раздел
    администратора. Ссылка на `/strategies` или `/admin/system` ответила бы `404`, а §9.2 требует
    объяснять состояние словами; вместо ссылки каркас печатает границу словами
    (`NAVIGATION_BOUNDARY_NOTES`).

    Раздел администратора проверяется отдельно: он печатает собственные списки и переходы окон, и
    именно там легче всего завести «ссылку на будущий раздел».
    """
    _enter(client, store)
    ответы = [client.get(PROFILE_PATH), client.get(SECURITY_PATH)]
    _завести_администратора(store)
    _enter(client, store, login_name=NAV_ADMIN_LOGIN)
    ответы.append(client.get(ADMIN_USERS_PATH))

    for ответ in ответы:
        assert ответ.status_code == 200, ответ.text[:300]
        for адрес in NAVIGATION_UNBUILT_ADDRESSES:
            assert (
                f'href="{адрес}' not in ответ.text
            ), f"на {ответ.request.url} есть ссылка на непостроенный адрес {адрес}"
        for секция in CONSOLE_SECTIONS:
            assert (
                f'href="{секция.address}"' in ответ.text
            ), f"каркас на {ответ.request.url} не напечатал переход на {секция.address}"


def test_каркас_печатает_карту_без_сеанса_а_раздел_отвечает_потоком_входа(
    client: TestClient,
) -> None:
    """Шапка печатается и на странице входа: условная печать карты была бы решением в разметке.

    Каркас не знает ни про роль, ни про наличие сеанса. Сделать печать карты условной означало бы
    завести в шаблоне условие про допуск — ровно тот приём, который запрещают `REQ-identity-01` и
    `ADR-017` п. 2. Следствие названо прямо: страница входа показывает перечень разделов, а
    обращение к разделу без сеанса отвечает потоком входа — редиректом на `/login`, а не пустой
    страницей и не отказом с перечнем границ (§9.3 п. 1, `ADR-010`).

    Что отказа здесь нет: ответ охраны по роли — JSON (`ADR-017` п. 3), он карту не печатает, и это
    держит проба `test_набор_переходов_не_зависит_от_роли_а_админские_адреса_оператору_отказывают`.
    """
    вход = client.get(LOGIN_PATH)
    assert вход.status_code == 200, вход.text[:300]
    assert _переходы_каркаса(вход) == [
        (секция.label, секция.address) for секция in CONSOLE_SECTIONS
    ], "страница входа напечатала карту разделов иначе, чем реестр"

    раздел = client.get(PROFILE_PATH, follow_redirects=False)
    assert раздел.status_code == 302, раздел.text[:300]
    assert (
        раздел.headers["location"] == LOGIN_PATH
    ), "раздел без сеанса ответил не потоком входа: карта обещала бы доступ там, где сеанса нет"
