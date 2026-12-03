"""Страница «Профиль» на HTTP-уровне (`TZ` §9.3 п. 4, `ADR-044` п. 4; задача `T-111`, срез `R1`).

Половинка в памяти, как у остальных проверок консоли: приложение боевое (`create_app`),
репозиторий — `MemoryStore`. Живая база здесь не нужна: страница ничего не пишет и не читает
того, чего память не воспроизводит (ни `INET`, ни `citext`, ни `CHECK`), а набор сеансов даёт тот
же предикат живости, что и список сеансов. Поэтому файла `*_db.py` в этом срезе нет и шага в job
`миграции` не появляется (`tests/contract/test_ci_workflows.py`).

Что проверяется и почему именно это:

* **охрана та же, что у раздела**: живой сеанс шага `'full'` (§8.2) и любая из трёх ролей
  (§9.3 п. 4); на шаге `'password'` страница не отдаёт ничего, а отказ ничего не меняет;
* **состав полей равен пункту ТЗ**: имя, логин, роль, адрес почты, состояние доступа, последний
  вход. Подписи ролей и состояний — словарные (§9.1 требует русского языка), а машинные значения
  (`operator`, `active` как текст) на странице не печатаются; класс сигнатурной пары выбирает код
  (`ADR-044` п. 3);
* **пустое необязательное поле названо словом**, а не прочерком и не пустотой (§9.4);
* **«последний вход» — самый свежий из живых сеансов этой записи**, и отозванный/просроченный
  сеанс строку не двигают; момент напечатан по поясу консоли с явной подписью (§9.1, §8.3), и
  граница набора напечатана на самой странице, а не спрятана в коде;
* **страница только просматривает**: форм на ней нет, переходы — на сеансы и на смену пароля,
  и обратно эти страницы ведут;
* **каркас подключает дизайн-слой по адресу из приложения**, а файл статики действительно
  раздаётся, отдаёт `text/css`, несёт заголовки §8.3 и не объявляет долгого кэша (у файла нет
  версионного хэша в имени — `ADR-044` п. 1);
* **материала доступа на странице нет** (§8.4): ни значения куки, ни его хэша.

Момент времени заморожен (`FROZEN`) — тот же канон, что у проверок сеансов и лимитов: границы
обязан задавать тест, а не секунда запуска прогона.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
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
from apps.web.routes.profile import (
    LAST_LOGIN_NOTE,
    NO_DISPLAY_NAME_LABEL,
    NO_EMAIL_LABEL,
    PROFILE_NOTE,
)
from apps.web.security.csrf import expected_token
from apps.web.security.sessions import (
    CONSOLE_PATH,
    LOGIN_PATH,
    PROFILE_PATH,
    SECURITY_PATH,
    SESSION_COOKIE_NAME,
    SESSIONS_PATH,
    TOTP_CODE_PATH,
    Principal,
)
from apps.web.ui_labels import ROLE_LABELS, STATE_LABELS
from packages.common.config import Settings
from packages.identity.sessions import (
    IDLE_TIMEOUT,
    advance_auth_step,
    create_session,
    revoke_session,
    token_hash_of,
)
from packages.identity.users import new_user
from packages.storage.models import User, UserSession
from tests.integration.web_support import (
    TEST_LOGIN,
    TEST_PASSWORD,
    MemoryStore,
    build_client,
    session_cookie,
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


def test_последний_вход_это_самый_свежий_из_живых_сеансов(
    client: TestClient, store: MemoryStore
) -> None:
    """Строка выводится по сеансам, а не по текущему входу: свежее — значит с другого устройства.

    Граница набора напечатана на странице: «последний вход» без объяснения, что именно показано,
    читается как история входов, которой у записи нет (§9.4).
    """
    record = _enter(client, store)
    later = _issue(store, record.user_id, device=DEVICE_LATER, created=REVOKE_LATER)
    assert later.created_at is not None
    assert later.created_at > record.created_at

    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    assert _moment(REVOKE_LATER) in page.text
    assert _moment(record.created_at) not in page.text
    assert LAST_LOGIN_NOTE in page.text


def test_отозванный_и_просроченный_сеанс_строку_не_двигают(
    client: TestClient, store: MemoryStore
) -> None:
    """Набор — живые сеансы: отозванный и закончившийся не должны выдавать более поздний вход.

    Иначе страница показала бы вход, которого у записи нет: сеанс закрыт, и §8.3 не считает его
    живым.
    """
    record = _enter(client, store)
    revoked = _issue(store, record.user_id, device="kiosk-dev", created=REVOKE_LATER)
    revoke_session(revoked, now=FROZEN)
    expired = _issue(
        store,
        record.user_id,
        device="tablet-dev",
        created=FROZEN - timedelta(days=1),
        expires=FROZEN - timedelta(minutes=1),
    )

    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    assert _moment(record.created_at) in page.text
    assert _moment(REVOKE_LATER) not in page.text
    assert revoked.revoked_at is not None
    assert expired.expires_at <= FROZEN


def test_просроченных_строк_на_странице_нет_и_список_сеансов_не_выводится(
    client: TestClient, store: MemoryStore
) -> None:
    """§9.3 п. 4: список активных сеансов — со ссылками на раздел, а не дубль таблицы сеансов.

    Профиль обязан остаться просмотром записи: вторая копия таблицы сеансов разошлась бы с
    разделом, который умеет их отзывать (§8.3).
    """
    record = _enter(client, store)
    _issue(store, record.user_id, device=DEVICE_LATER)
    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    assert DEVICE_LATER not in page.text
    assert DEVICE_OWN not in page.text
    assert SESSIONS_PATH in page.text  # переход, а не таблица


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
    assert "<form" not in page.text
    assert "С этой страницы поля не меняются" in page.text
    assert "Смена пароля" in page.text
    assert SESSIONS_PATH in page.text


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
