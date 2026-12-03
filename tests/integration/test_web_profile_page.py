"""Страница «Профиль» на HTTP-уровне (`TZ` §9.3 п. 4, `ADR-044` п. 4 и `ADR-045`; задача `T-111`,
срезы `R1` и `R2`).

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
* **«последний вход» — самый свежий из показанных ниже сеансов**, и отозванный/просроченный
  сеанс строку не двигают; момент напечатан по поясу консоли с явной подписью (§9.1, §8.3), и
  граница набора напечатана на самой странице, а не спрятана в коде. Среза `R2` касается форма
  проверки: значение сверяется по ячейке, а не по «есть ли такая метка времени на странице», —
  таблица сеансов под ней печатает отметки времени всех живых входов, и проверка «строки нет
  нигде» обессмыслилась бы;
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
  версионного хэша в имени — `ADR-044` п. 1).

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


def test_последний_вход_это_самый_свежий_из_показанных_сеансов(
    client: TestClient, store: MemoryStore, clock: Clock
) -> None:
    """Строка выводится по сеансам, а не по текущему входу: свежее — значит с другого устройства.

    Граница набора напечатана на странице: «последний вход» без объяснения, что именно показано,
    читается как история входов, которой у записи нет (§9.4).

    Сверяется ячейка, а не страница целиком: с среза `R2` под этой строкой лежит таблица сеансов,
    и более старый вход в ней есть по построению. Строка обязана называть самый свежий из
    показанных ниже входов, иначе страница противоречила бы сама себе (`ADR-045` п. 3).

    Более свежий вход берётся из прошлого относительно замороженного «сейчас», а не из будущего:
    сеанс с отметкой времени из будущего страница не показывает (§8.3, `ADR-010`), и сверять по
    нему строку значило бы требовать от страницы значения, которого в таблице нет.
    """
    record = _enter(client, store)
    later_start = FROZEN + timedelta(minutes=10)
    later = _issue(
        store,
        record.user_id,
        device=DEVICE_LATER,
        created=later_start,
        expires=later_start + IDLE_TIMEOUT,
    )
    assert later.created_at is not None
    assert later.created_at > record.created_at
    clock.move_to(later_start)

    page = client.get(PROFILE_PATH)
    assert page.status_code == 200, page.text
    table = sessions_table(page.text)
    assert _last_login_cell(page.text) == _moment(later_start)
    assert _moment(later_start) in table
    assert _moment(record.created_at) in table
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
    assert _last_login_cell(page.text) == _moment(record.created_at)
    table = sessions_table(page.text)
    assert "kiosk-dev" not in table
    assert "tablet-dev" not in table
    assert revoked.revoked_at is not None
    assert expired.expires_at <= FROZEN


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
    assert not re.search(r"<form\b[^>]*method=[\"']?post", page.text, re.IGNORECASE), (
        "страница профиля не имеет права содержать форму разрушающего действия: отзыв "
        "подтверждается отдельной страницей (§9.1, `ADR-010`)"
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
    assert "<form" not in page.text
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
