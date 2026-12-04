"""Действия администратора по учётным записям и выпускам по HTTP (§9.3 п. 6, `ADR-020` п. 6).

Срез `T-105 R7b`. Половина `R7a` доказала правила перехода и guarded-операции слоя доступа
вызовом из кода; здесь те же правила проверяются маршрутами: страница подтверждения, сама
мутация, отзыв живых сеансов, защита последнего живого администратора, отзыв выпуска и то, каким
ответом слой отвечает на отсутствующий объект.

Границы проверки, и почему они именно такие:

* Сеансы выпускаются `create_session` и кладутся в репозиторий напрямую, а не церемонией входа со
  вторым фактором. Предмет файла — поведение раздела над *полным* сеансом (`auth_step='full'`);
  сама церемония входа держит `test_web_totp_page.py`, а путь приглашённого человека через
  приглашение, привязку и очередь — `test_invitation_flow.py`. Повторять их здесь означало бы
  иметь две проверки одного и того же, расходящиеся при первой правке.
* Хранилище офлайновое (`MemoryStore`). Оно не доказывает `SELECT … FOR UPDATE`, частичный
  уникальный индекс и `CHECK` — живая половина держится файлом `test_invitations_db.py`
  (job «миграции»). Здесь проверяется порядок вызовов и форма ответа.
* Колонки §9.3 п. 6 («последний вход, 2FA, Telegram», срез `R4` задачи `T-111`) проверяются
  клетками, а не поиском по странице: раздел печатает три таблицы, и «такое слово на странице
  есть» не различает очередь одобрения, список записей и таблицу выпусков. Значения колонок
  приходят из общих слоёв — агрегата журнала аудита (§9.3 пп. 4 и 6, `ADR-050`, срез `R8` задачи
  `T-111`) и закрытого отображения состояний привязки (`ADR-046`), а стоимость страницы держится
  счётчиком вызовов репозитория: список печатает до `ACCOUNTS_LIST_LIMIT` записей, и построчное
  чтение выглядело бы зелёным на любой фикстуре (`ADR-047`).
* Отметки `approved_by`/`approved_at` в фикстуре задаются вручную там, где состояние ставится
  вручную же: тест не делает вид, что прошёл одобрение маршрутом, там, где это не проверяется.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from html import unescape
from typing import Final
from urllib.parse import parse_qs, urlparse
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from httpx import Response

from apps.web.forms import FIELD_LOGIN, FIELD_PHRASE
from apps.web.navigation import CONSOLE_SECTIONS
from apps.web.query_params import REPEATED_PARAM_REASON
from apps.web.routes.admin_users import (
    ACCOUNT_STATE_CHOICES,
    ACTION_NOTES,
    ADMIN_ACCOUNT_APPROVE_PATH,
    ADMIN_ACCOUNT_ARCHIVE_PATH,
    ADMIN_ACCOUNT_ROLE_PATH,
    ADMIN_ACCOUNT_SUSPEND_PATH,
    ADMIN_ACCOUNT_UNSUSPEND_PATH,
    ADMIN_INVITATION_REVOKE_PATH,
    ADMIN_INVITATIONS_PATH,
    ADMIN_USERS_PATH,
    ARCHIVE_WARNING,
    EMPTY_ACCOUNTS_NOTE,
    EMPTY_INVITATIONS_NOTE,
    EMPTY_QUEUE_NOTE,
    FIELD_EMAIL,
    FIELD_ROLE,
    LAST_LOGIN_COLUMN_NOTE,
    LISTS_HIDDEN_NOTE,
    MFA_COLUMN_NOTE,
    NOTE_QUERY,
    PAGE_LINK_FIRST,
    PAGE_LINK_LAST,
    PAGE_LINK_NEXT,
    PAGE_LINK_PREV,
    QUERY_INVITATIONS_PAGE,
    QUERY_PAGE,
    QUERY_STATE,
    REJECT_PAGE_FORM,
    REJECT_STATE,
    REVOKE_WARNING,
    ROLE_ARCHIVED_HINT,
    ROLE_LAST_ADMIN_HINT,
    ROLE_SELF_WARNING,
    ROLE_WARNING,
    STATE_ANY_LABEL,
    SUSPEND_WARNING,
)
from apps.web.routes.invitations import (
    LINK_CLOSED_STATUS,
    UNUSABLE_EXPLANATIONS,
)
from apps.web.routes.login import GENERIC_FAILURE_DETAIL
from apps.web.security.authorization import (
    ACCOUNT_STATE_EXPLANATIONS,
    OBJECT_GONE_BODY,
)
from apps.web.security.csrf import CSRF_FORM_FIELD
from apps.web.security.sessions import (
    CONSOLE_PATH,
    INVITE_LINK_KEY,
    INVITE_PATH,
    LOGIN_PATH,
    PROFILE_PATH,
    REASON_QUERY,
    SESSION_COOKIE_NAME,
    SESSION_EXPIRED_PATH,
    SESSIONS_PATH,
    display_reason_codes,
)
from apps.web.store import (
    ACCOUNT_STATE_AWAITING,
    ACCOUNTS_LIST_LIMIT,
    ACCOUNTS_PAGE_ROWS,
    AccountTotals,
)
from apps.web.ui_labels import (
    MFA_STATE_CSS_CLASSES,
    MFA_STATE_LABELS,
    NO_DATA_LABEL,
    ROLE_LABELS,
    STATE_LABELS,
    TELEGRAM_NO_DATA_NOTE,
    human_moment,
    state_label,
)
from packages.common.config import Settings
from packages.common.crypto import KeyMaterial, KeyRing, seal_envelope
from packages.identity.audit import AUDIT_ACTIONS
from packages.identity.invitations import new_invitation, revoke_invitation
from packages.identity.sessions import IssuedSession, create_session
from packages.identity.totp_enrollment import TOTP_ISSUER
from packages.storage.audit_store import LAST_LOGIN_ACTION, JournalRow
from packages.storage.models import (
    TOTP_WINDOW_DEFAULT,
    Invitation,
    TotpEnrollment,
    User,
    UserSession,
)
from tests.integration.web_support import (
    ADMIN_COLUMN_LAST_LOGIN,
    ADMIN_COLUMN_MFA,
    ADMIN_COLUMN_TELEGRAM,
    ADMIN_COLUMNS_P6,
    INVITATIONS_COLUMNS_P6,
    TEST_PASSWORD,
    MemoryStore,
    admin_accounts_row,
    admin_accounts_table,
    build_client,
    cell_class,
    cell_text,
    invitations_table,
    page_note_of_table,
    profile_last_login_cell,
)

#: Отсчёт сеансов. Замораживать часы маршрутам не нужно: отзыв проверяется по `revoked_at`,
#: а не по сроку, а все сеансы фикстуры заканчиваются через два часа после запуска.
FROZEN: Final = datetime.now(UTC).replace(microsecond=0)
SESSION_TTL: Final = timedelta(hours=2)

ADMIN_LOGIN: Final = "adm.accounts"
SECOND_ADMIN_LOGIN: Final = "adm.second"
TARGET_LOGIN: Final = "op.target"
OUTSIDER_LOGIN: Final = "obs.outsider"
QUEUE_LOGIN: Final = "op.queue"
INVITED_LOGIN: Final = "op.invited"

#: Адреса по RFC 5737: счётчики частоты привязаны к адресу (§8.3), и тесты не должны съедать
#: бюджет друг у друга.
ADMIN_ADDRESS: Final = "203.0.113.31"
STRANGER_ADDRESS: Final = "203.0.113.32"
TARGET_ADDRESS: Final = "203.0.113.33"
ISSUE_ADDRESS: Final = "203.0.113.34"

OPERATOR_ROLE: Final = "operator"
#: Значение `id` в адресе: «кривое» и несуществующее обязаны отвечать одинаково.
MALFORMED_ID: Final = "not-a-uuid"

CSRF_META: Final = re.compile(r'name="csrf-token" content="([^"]+)"')
STATUS_LINE: Final = re.compile(r'<p role="status">([^<]*)</p>')
REVOKE_LINK: Final = re.compile(re.escape(ADMIN_INVITATIONS_PATH) + r"/([0-9a-fA-F-]{36})/revoke")
INVITED_LINK: Final = re.compile(
    re.escape(f"{INVITE_PATH}?{INVITE_LINK_KEY}=") + r"([A-Za-z0-9_-]{43})"
)
NOTE_IN_LOCATION: Final = re.compile(rf"\b{NOTE_QUERY}=([a-z_]+)")


def _учётка(
    store: MemoryStore,
    login: str,
    *,
    role: str,
    state: str = "active",
    approved_by: UUID | None = None,
) -> User:
    """Завести учётную запись нужного состояния и сразу проставить ей `id`.

    В живом репозитории `id` выдаёт база при вставке; в памяти `INSERT` нет, и движковый `DEFAULT`
    не срабатывает. Значение проставляется здесь же, до выпуска сеанса и до построения адреса
    действия: `/admin/users/None/suspend` проверяет не маршрут, а опечатку теста (тот же урок,
    что и `uuid4()` в фикстуре `test_invitation_flow.py`). С `None` сравнивались бы `approved_by`
    и предикаты репозитория, и проверка авторства проходила бы молча.

    Отметки одобрения проставляются только у записей, которые обязаны быть одобренными: у
    ожидающего они пустые по контракту, и тест сверяет, что ни блокировка, ни разблокировка их не
    портят и не создают там, где их быть не должно.
    """
    user = store.seed_user(login=login, password=TEST_PASSWORD, role=role)
    user.id = uuid4()
    user.state = state
    user.approved_by = approved_by
    user.approved_at = FROZEN if approved_by is not None else None
    store.commit()
    return user


def _сеанс(
    store: MemoryStore, user_id: UUID, *, device: str, client: TestClient | None = None
) -> IssuedSession:
    """Выпустить полный сеанс; при указанном клиенте — надеть на него куку.

    `auth_step='full'` сознательно: раздел администратора и мутации доступны только полному
    сеансу, и выпуск мимо HTTP нужен ровно для того, чтобы проверить мутацию над живым сеансом
    (модульный докстринг объясняет, почему церемония входа здесь не повторяется).

    Кука надевается только на того клиента, которому сеанс принадлежит: администратор и цель
    действия живут в разных клиентах, иначе «отозван ли чужой сеанс» проверялся бы на собственном.

    Возвращается `IssuedSession`, а не запись: значение куки существует только здесь и только один
    раз (в базе — хэш), а проверять «перестала ли отозванная кука пускать в консоль» нужно именно
    значением (`test_web_totp_page.py` и `test_web_sessions_page.py` работают так же).
    """
    issued = create_session(user_id, user_agent=device, auth_step="full", now=FROZEN)
    issued.record.expires_at = FROZEN + SESSION_TTL
    store.seed_session(issued)
    if client is not None:
        client.cookies.set(SESSION_COOKIE_NAME, issued.secret)
    return issued


def _вход(
    store: MemoryStore,
    user_id: UUID,
    *,
    момент: datetime,
    действие: str = LAST_LOGIN_ACTION,
) -> None:
    """Строка журнала входа этой записи — носитель колонки §9.3 п. 6 и строки `/profile`.

    Строка пишется `MemoryStore.append_audit` — тем же зеркалом, что нормализует запись и ведёт
    цепочку (`ADR-025`), а не прямой вставкой в `audit_rows`: иначе оффлайновая проба обходила бы
    закрытый реестр `AUDIT_ACTIONS` и не замечала бы вымышленного имени события. Момент подаёт
    вызывающий слой, а не `now()` внутри помощника: проверки сверяются с конкретной датой.

    Чего память не доказывает и переносить сюда нельзя: что максимум считает база (`max(at)` с
    `GROUP BY actor`), что предикаты действия и актора уходят в `WHERE`, а не отбираются из
    перечня строк, что опора — пара `ix_audit_log_actor_at`, и что обращений к `audit_log` ровно
    одно независимо от числа строк входа. Это держит живой файл
    `tests/integration/test_web_journal_page_db.py` (job `миграции`).
    """
    store.append_audit(
        action=действие,
        at=момент,
        actor=user_id,
        entity="session",
        entity_id=f"t111r8-{user_id}",
        details={"probe": "last-login"},
    )


def _заголовки(address: str) -> dict[str, str]:
    return {"X-Forwarded-For": address}


def _сосед(admin_client: TestClient) -> TestClient:
    """Клиент того же приложения без куки (человек, у которого сейчас нет доступа)."""
    return TestClient(admin_client.app, base_url="https://testserver")


def _токен(client: TestClient, *, address: str = ADMIN_ADDRESS) -> str:
    """Значение токена формы из метаданных страницы раздела (`ADR-008`)."""
    ответ = client.get(ADMIN_USERS_PATH, headers=_заголовки(address))
    assert ответ.status_code == 200, ответ.text[:300]
    добыча = CSRF_META.search(ответ.text)
    assert добыча is not None, "страница раздела не отдала токен формы"
    return добыча.group(1)


def _мутация(
    client: TestClient,
    url: str,
    token: str,
    *,
    address: str = ADMIN_ADDRESS,
    data: dict[str, str] | None = None,
) -> Response:
    """POST мутации раздела: токен формы плюс заголовок адреса (§8.3)."""
    payload = {CSRF_FORM_FIELD: token}
    payload.update(data or {})
    ответ: Response = client.post(
        url, data=payload, headers=_заголовки(address), follow_redirects=False
    )
    return ответ


def _заметка(ответ: Response) -> str | None:
    """Код исхода из адреса перенаправления; `None` — кода нет."""
    добыча = NOTE_IN_LOCATION.search(ответ.headers.get("location", ""))
    return добыча.group(1) if добыча else None


def _выпустить(client: TestClient, *, email: str, role: str = OPERATOR_ROLE) -> Response:
    """Выпустить приглашение формой раздела и вернуть ответ страницы выпуска."""
    токен = _токен(client, address=ISSUE_ADDRESS)
    return _мутация(
        client,
        ADMIN_INVITATIONS_PATH,
        токен,
        address=ISSUE_ADDRESS,
        data={FIELD_EMAIL: email, FIELD_ROLE: role},
    )


@pytest.fixture
def store() -> MemoryStore:
    """Репозиторий в памяти (`ADR-010` п. 2: офлайновое зеркало структуры для офлайн-тестов).

    Живого контура БД здесь нет сознательно: `CHECK`-выражения, частичные уникальные индексы и
    гонку guarded-`UPDATE` офлайновое зеркало не доказывает — их держит
    `test_invitations_db.py` (job «миграции»). Предмет этого файла — маршруты, порядок их вызовов
    и форма ответа, и всё это проверяется без PostgreSQL.
    """
    return MemoryStore()


def _окошки_одобрения(страница: Response, user_id: UUID) -> int:
    """Сколько раз форма одобрения этой записи попала в страницу раздела.

    Раздел рисует форму одобрения дважды: в очереди одобрения и в полном списке учётных записей.
    Поэтому `2` — запись ждёт решения, `1` — ждать перестала, но из списка не исчезла (§4.1: строка
    остаётся навсегда).

    Считать нужно форму, а не вхождение логина: логин любой учётной записи виден в списке всегда,
    и проверка «исчез из очереди» по логину была бы ложной, а по разметке разделов — хрупкой
    (заголовки таблиц нигде не закреплены константами).
    """
    return страница.text.count(f'action="{ADMIN_ACCOUNT_APPROVE_PATH.format(user_id=user_id)}"')


@pytest.fixture
def accounts(store: MemoryStore) -> dict[str, User]:
    """Администратор, второй администратор в очереди, цель действия и сторонний оператор.

    Второй администратор заведён в `awaiting_approval`: счётчик живых администраторов считает
    только `active`, поэтому такая строка правом «есть кому включить систему» не является — и
    отказ единственного живого администратора обязан сработать именно при таком раскладе.
    """
    admin = _учётка(store, ADMIN_LOGIN, role="admin")
    second = _учётка(store, SECOND_ADMIN_LOGIN, role="admin", state="awaiting_approval")
    target = _учётка(store, TARGET_LOGIN, role=OPERATOR_ROLE, approved_by=admin.id)
    outsider = _учётка(store, OUTSIDER_LOGIN, role=OPERATOR_ROLE, approved_by=admin.id)
    return {"admin": admin, "second": second, "target": target, "outsider": outsider}


@pytest.fixture
def admin_client(
    store: MemoryStore, settings: Settings, accounts: dict[str, User]
) -> Iterator[TestClient]:
    """Клиент администратора с полным сеансом; кука надета, токен берётся со страницы раздела."""
    with build_client(store, settings) as client:
        _сеанс(store, accounts["admin"].id, device="but-admin", client=client)
        yield client


def test_подтверждение_называет_объект_а_POST_без_токена_ничего_не_меняет(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Опасное действие сначала показывает страницу, а POST без токена формы не делает ничего.

    Страница подтверждения обязана назвать объект (§9.1): «заблокировать» и «разблокировать»
    различаются одной ссылкой, и человек обязан видеть, над кем действие, — логин, роль и
    текущее состояние, плюс предупреждение. Проверка сверяется с `STATE_LABELS`: подпись состояния
    берётся из того же набора, что и список раздела.

    POST без токена отклоняется до всякого перехода: отказ безликий (`ADR-008`: `403` без причины и
    без указания объекта) и ничего не меняет — состояние цели остаётся `active`, её живой сеанс
    остаётся живым. Так проверка отличает «маршрут есть, но он под охраной» от «действие всё-таки
    исполнилось», и по телу отказа нельзя узнать, над какой записью колдуют.
    """
    цель = accounts["target"]
    сеанс = _сеанс(store, цель.id, device="but-target")
    url = ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=цель.id)

    страница = admin_client.get(url, headers=_заголовки(ADMIN_ADDRESS))
    assert страница.status_code == 200, страница.text[:400]
    assert SUSPEND_WARNING in страница.text, страница.text[:400]
    assert цель.login in страница.text, "страница подтверждения не называет объект"
    assert f"роль {цель.role}, {STATE_LABELS[цель.state]}" in страница.text, страница.text[:400]
    assert f'action="{url}"' in страница.text, "форма отправляет не на то действие"
    assert цель.state == "active", "GET подтверждения изменил состояние"
    assert сеанс.record.revoked_at is None, "GET подтверждения отозвал сеанс"

    отказ = admin_client.post(
        url,
        data={CSRF_FORM_FIELD: ""},
        headers=_заголовки(ADMIN_ADDRESS),
        follow_redirects=False,
    )
    assert отказ.status_code == 403, отказ.text[:300]
    assert отказ.json()["status"] == "forbidden", отказ.text[:300]
    assert (
        цель.login not in отказ.text
    ), "отказ формы назвал объект, над которым пытались действовать"
    assert str(цель.id) not in отказ.text, "отказ формы назвал id объекта"
    assert цель.state == "active", "POST без токена изменил состояние"
    assert сеанс.record.revoked_at is None, "POST без токена отозвал чужой сеанс"


def test_блокировка_отзывает_живые_сеансы_и_объясняет_состояние(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Блокировка закрывает сеансы немедленно, а состояние объясняется человеку словами.

    Порядок `ADR-020` п. 6: отзыв живых сеансов — сразу после перехода, одним `commit()`-ом с ним.
    Поэтому после успешной мутации сеанс цели отозван, и её же кука больше не пускает в консоль:
    запрос уходит на страницу истёкшего сеанса, а код причины взят из закрытого набора и говорит
    «отозвано», а не «истекло» (`ADR-010`, §9) — по различию этих ответов человек понимает, звать
    ли администратора или просто войти заново.

    Дальше — второй контур (`ensure_console_access`): сеанс, до которого отзыв не дошёл (другой
    экземпляр `web`, отставший репозиторий). Консоль обязана объяснить состояние словами, а не
    ответить безликим `403`: без объяснения человек не узнает, что делать, и проверка второго
    контура превратится в проверку молчания.

    Третья половина — вход: попытка войти под заблокированной записью с верным паролем отвечает
    ровно тем же, что вход под активной записью с неверным паролем. Закрытое состояние не должно
    быть различимо снаружи (§8.8), иначе маршрут входа подтверждает существование учётной записи
    и её статус.

    Для сравнения используется другая учётная запись: два неудачных входа подряд под одной
    записью приближают блокировку по числу неудач (`MAX_FAILED_ATTEMPTS`), и проверка начала бы
    ловить её вместо отказа по состоянию.
    """
    цель = accounts["target"]
    сеанс = _сеанс(store, цель.id, device="but-target")
    url = ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=цель.id)

    ответ = _мутация(admin_client, url, _токен(admin_client))
    assert ответ.status_code == 302, ответ.text[:300]
    assert _заметка(ответ) == "suspended"
    assert цель.state == "suspended"
    assert сеанс.record.revoked_at is not None, "живой сеанс не отозван немедленно (§1.2)"

    консоль = _сосед(admin_client)
    консоль.cookies.set(SESSION_COOKIE_NAME, сеанс.secret)
    мёртвая = консоль.get(SESSIONS_PATH, headers=_заголовки(TARGET_ADDRESS), follow_redirects=False)
    assert мёртвая.status_code == 302, мёртвая.text[:300]
    адрес = мёртвая.headers["location"]
    assert адрес.startswith(
        f"{SESSION_EXPIRED_PATH}?{REASON_QUERY}="
    ), "отозванная кука не отправлена на страницу объяснения причины"
    код = адрес.split("=", 1)[1]
    assert код in display_reason_codes(), "причина отказа не из закрытого набора кодов"
    assert код == "revoked", "человек видит «истёк», хотя его сеанс отозвали"

    # Второй контур (`ADR-020` п. 6): сеанс, до которого отзыв не дошёл, — консоль обязана отказать
    # объяснением, а не безликим `403`. Такой сеанс появляется ровно тогда, когда закрывающее
    # действие его не увидело (другой экземпляр `web`, отставший репозиторий), и молчаливый отказ
    # оставил бы человека без понимания, что произошло.
    уцелевший = _сеанс(store, цель.id, device="but-target-old", client=консоль)
    объяснение = консоль.get(
        SESSIONS_PATH, headers=_заголовки(TARGET_ADDRESS), follow_redirects=False
    )
    assert объяснение.status_code == 200, объяснение.text[:300]
    assert ACCOUNT_STATE_EXPLANATIONS["suspended"] in объяснение.text, объяснение.text[:400]
    assert (
        уцелевший.record.revoked_at is None
    ), "второй контур сам отозвал сеанс — порядок перепутан"

    заблокированная = _сосед(admin_client).post(
        LOGIN_PATH,
        data={FIELD_LOGIN: цель.login, FIELD_PHRASE: TEST_PASSWORD},
        headers=_заголовки(TARGET_ADDRESS),
        follow_redirects=False,
    )
    чужой_пароль = _сосед(admin_client).post(
        LOGIN_PATH,
        data={FIELD_LOGIN: accounts["outsider"].login, FIELD_PHRASE: f"{TEST_PASSWORD}-нет"},
        headers=_заголовки(STRANGER_ADDRESS),
        follow_redirects=False,
    )
    assert заблокированная.status_code == 401
    assert GENERIC_FAILURE_DETAIL in заблокированная.text
    assert (
        заблокированная.text == чужой_пароль.text
    ), "закрытое состояние различимо снаружи: ответ отличается от неверного пароля"


def test_разблокировка_сохраняет_отметки_одобрения_и_не_оживляет_сеансы(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Разблокировка возвращает доступ, но не стирает автора решения и не возвращает сеанс.

    `approved_by`/`approved_at` отвечают на вопрос «кто открыл доступ», а не «когда его включили
    снова» (`unsuspend_account`): стереть их — значит потерять автора решения, который §10 требует
    видеть в журнале. Отметки задаются в фикстуре и сверяются после пары действий.

    Вторая половина: прежний сеанс остаётся отозванным. Разблокировка ничего не выпускает, и
    человеку приходится войти заново — это единственное, чем она отличается от «ничего не было».
    Проверка держит и порядок перехода: разблокировать можно только заблокированного, иначе
    «разблокировка» активного человека стала бы вторым одобрением без второго шага.
    """
    цель = accounts["target"]
    кто_одобрил, когда_одобрили = цель.approved_by, цель.approved_at
    assert кто_одобрил is not None
    assert когда_одобрили is not None
    сеанс = _сеанс(store, цель.id, device="but-target")
    токен = _токен(admin_client)

    assert _заметка(
        _мутация(admin_client, ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=цель.id), токен)
    ) == ("suspended")
    ответ = _мутация(admin_client, ADMIN_ACCOUNT_UNSUSPEND_PATH.format(user_id=цель.id), токен)
    assert ответ.status_code == 302, ответ.text[:300]
    assert _заметка(ответ) == "unsuspended"
    assert цель.state == "active"
    assert цель.approved_by == кто_одобрил, "разблокировка стёрла автора одобрения"
    assert цель.approved_at == когда_одобрили
    assert сеанс.record.revoked_at is not None, "разблокировка оживила отозванный сеанс"

    повторно = _мутация(admin_client, ADMIN_ACCOUNT_UNSUSPEND_PATH.format(user_id=цель.id), токен)
    assert _заметка(повторно) == "refused_transition", "разблокировка живого человека прошла"
    assert цель.state == "active"

    вход = _сосед(admin_client).post(
        LOGIN_PATH,
        data={FIELD_LOGIN: цель.login, FIELD_PHRASE: TEST_PASSWORD},
        headers=_заголовки(TARGET_ADDRESS),
        follow_redirects=False,
    )
    assert вход.status_code == 302, вход.text[:300]
    assert сеанс.record.revoked_at is not None, "новый вход отменил отзыв прежнего сеанса"


def test_архивирование_терминально_и_требует_подтверждения(
    admin_client: TestClient, accounts: dict[str, User]
) -> None:
    """Архивирование закрывает доступ навсегда: ни разблокировать, ни одобрить нельзя (§4.1).

    Терминальность — часть контракта: «разархивировать» означало бы второе одобрение без второго
    шага, то есть переход, которого в контракте нет. Поэтому проверяются две попытки отменить
    действие: обе обязаны объяснить отказ (`refused_transition`) и оставить `archived`.

    Страница подтверждения обязательна: это самое необратимое действие раздела, и предупреждение
    на ней — единственный способ не сделать его одним переходом по ссылке (разметка раздела
    намеренно показывает все кнопки, а не только допустимые).
    """
    цель = accounts["outsider"]
    url = ADMIN_ACCOUNT_ARCHIVE_PATH.format(user_id=цель.id)

    страница = admin_client.get(url, headers=_заголовки(ADMIN_ADDRESS))
    assert страница.status_code == 200, страница.text[:400]
    assert ARCHIVE_WARNING in страница.text, страница.text[:400]
    assert цель.state == "active", "GET подтверждения изменил состояние"

    ответ = _мутация(admin_client, url, _токен(admin_client))
    assert ответ.status_code == 302, ответ.text[:300]
    assert _заметка(ответ) == "archived"
    assert цель.state == "archived"

    токен = _токен(admin_client)
    for путь in (ADMIN_ACCOUNT_UNSUSPEND_PATH, ADMIN_ACCOUNT_APPROVE_PATH):
        отказ = _мутация(admin_client, путь.format(user_id=цель.id), токен)
        assert отказ.status_code == 302, отказ.text[:300]
        assert (
            _заметка(отказ) == "refused_transition"
        ), f"{путь}: архивную запись оказалось возможно открыть"
        assert цель.state == "archived"


def test_последний_живой_администратор_защищён_а_второй_защищает(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Единственный живой администратор себе доступ не закрывает, а при двух — закрывает.

    Отказ нужен, когда живой `admin` один: вторая строка с ролью `admin` в очереди
    (`awaiting_approval`) правом не является — счётчик считает только `active`, а заблокированный
    или ожидающий пригласить никого не может (`ensure_not_last_admin`).

    Вторая половина не менее важна: при двух живых администраторах действие обязано пройти. Счёт,
    снятый после перехода и без `except_user_id`, дал бы тот же ноль и отказал зря — то есть
    проверка ловит не только потерю защиты, но и неработающий раздел. Порядок «счёт до перехода»
    держится здесь же: после успеха живой администратор остаётся ровно один, и его сеанс жив.
    """
    админ, второй = accounts["admin"], accounts["second"]
    сеанс_второго = _сеанс(store, второй.id, device="but-second")
    url = ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=админ.id)
    токен = _токен(admin_client)

    отказ = _мутация(admin_client, url, токен)
    assert отказ.status_code == 302, отказ.text[:300]
    assert _заметка(отказ) == "refused_last_admin", отказ.headers.get("location")
    assert админ.state == "active", "единственный живой администратор оказался заблокирован"

    одобрение = _мутация(admin_client, ADMIN_ACCOUNT_APPROVE_PATH.format(user_id=второй.id), токен)
    assert _заметка(одобрение) == "approved"
    assert второй.state == "active"
    assert второй.approved_by == админ.id, "одобрение не записало автора (§1.2)"
    assert второй.approved_at is not None

    действие = _мутация(admin_client, url, токен)
    assert _заметка(действие) == "suspended", "второй живой администратор не позволил заблокировать"
    assert админ.state == "suspended"
    assert второй.state == "active", "система осталась без живого администратора"
    assert сеанс_второго.record.revoked_at is None, "блокировка одной записи отозвала чужие сеансы"


def test_одобрение_работает_только_из_очереди_и_очередь_пустеет(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Одобрить можно только ожидающего; после одобрения человек уходит из очереди.

    Прямого перехода `invited → active` нет (§1.2): между ними обязана быть привязка второго
    фактора. Одобрение, которое этот шаг пропускает, открывает доступ человеку без 2FA — поэтому
    маршрут обязан отказать и не тронуть ни состояние, ни отметки одобрения («почти одобренная»
    запись выглядела бы готовой к входу).

    Тот же код отказа получает попытка одобрить уже активную запись: молчаливого «ничего не
    случилось» в разделе быть не должно, администратор видел список и нажал кнопку.

    Последняя половина — очередь: пока ожидающий не одобрен, строка «очереди нет» не показывается,
    а после последнего одобрения очередь обязана опустеть. Способ счёта — форма одобрения записи
    (см. `_окошки_одобрения`): раздел рисует её дважды для ожидающего и один раз для остальных, и
    именно это отличает очередь от полного списка записей.
    """
    новичок = _учётка(store, INVITED_LOGIN, role=OPERATOR_ROLE, state="invited")
    ожидающий = _учётка(store, QUEUE_LOGIN, role=OPERATOR_ROLE, state="awaiting_approval")
    токен = _токен(admin_client)

    отказ = _мутация(admin_client, ADMIN_ACCOUNT_APPROVE_PATH.format(user_id=новичок.id), токен)
    assert отказ.status_code == 302, отказ.text[:300]
    assert _заметка(отказ) == "refused_transition"
    assert новичок.state == "invited", "одобрение обошло очередь привязки"
    assert новичок.approved_by is None
    assert новичок.approved_at is None

    живой = _мутация(
        admin_client, ADMIN_ACCOUNT_APPROVE_PATH.format(user_id=accounts["outsider"].id), токен
    )
    assert _заметка(живой) == "refused_transition", "одобрение активной записи прошло"
    assert accounts["outsider"].state == "active"

    до = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert EMPTY_QUEUE_NOTE not in до.text, "очередь оказалась пустой до одобрения"
    assert _окошки_одобрения(до, ожидающий.id) == 2, "ожидающий не показан в очереди"
    assert (
        _окошки_одобрения(до, accounts["second"].id) == 2
    ), "второй администратор пропал из очереди"

    одобрение = _мутация(
        admin_client, ADMIN_ACCOUNT_APPROVE_PATH.format(user_id=ожидающий.id), токен
    )
    assert _заметка(одобрение) == "approved"
    assert ожидающий.state == "active"
    assert ожидающий.approved_by == accounts["admin"].id
    assert ожидающий.approved_at is not None

    после = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert _окошки_одобрения(после, ожидающий.id) == 1, "одобренный остался в очереди одобрения"
    assert EMPTY_QUEUE_NOTE not in после.text, "очередь опустела, хотя ждёт ещё кто-то"

    второй = _мутация(
        admin_client, ADMIN_ACCOUNT_APPROVE_PATH.format(user_id=accounts["second"].id), токен
    )
    assert _заметка(второй) == "approved"
    пустая = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert EMPTY_QUEUE_NOTE in пустая.text, "очередь не опустела после последнего одобрения"


def test_отзыв_выпуска_закрывает_ссылку_а_повтор_объясняется(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Отозванный выпуск перестаёт быть ссылкой, а исходы отзыва различаются объяснением.

    Отзыв идёт по адресу строки списка, а не по адресу ссылки (значение ссылки в раздел не
    попадает): `id` берётся из самой страницы раздела, иначе тест проверял бы маршрут, которого
    человек не видит.

    После отзыва страница приглашения отвечает закрытой ссылкой с объяснением отзыва, выпуск
    исчезает из списка открытых, а повторный отзыв даёт `invitation_already_revoked`: исход обязан
    различать «отозвали раньше» и «ссылкой уже воспользовались», потому что администратору нужно
    понимать — человек пришёл по ссылке или нет. Использованный выпуск заведён напрямую: предмет
    проверки — исход отзыва, а сам приём ссылки проверяет `test_invitation_flow.py`.
    """
    адресат = "withdrawn.accounts@example.test"
    выпуск = _выпустить(admin_client, email=адресат)
    assert выпуск.status_code == 200, выпуск.text[:400]
    строки = store.pending_invitations()
    assert len(строки) == 1, "выпуск не записан в репозиторий"

    страница = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    добыча = REVOKE_LINK.search(страница.text)
    assert добыча is not None, "в списке нет адреса отзыва этого выпуска"
    assert UUID(добыча.group(1)) == строки[0].id, "ссылка отзыва ведёт на другой выпуск"
    значение = INVITED_LINK.search(выпуск.text)
    assert значение is not None, "страница выпуска не показала ссылку"

    отзыв_url = ADMIN_INVITATION_REVOKE_PATH.format(invitation_id=строки[0].id)
    подтверждение = admin_client.get(отзыв_url, headers=_заголовки(ADMIN_ADDRESS))
    assert подтверждение.status_code == 200, подтверждение.text[:400]
    assert REVOKE_WARNING in подтверждение.text, подтверждение.text[:400]
    assert адресат in подтверждение.text, "подтверждение отзыва не называет адресата"

    ответ = _мутация(admin_client, отзыв_url, _токен(admin_client))
    assert _заметка(ответ) == "invitation_revoked"
    assert строки[0].state == "revoked"

    раздел = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert EMPTY_INVITATIONS_NOTE in раздел.text, "отозванный выпуск остался в списке открытых"

    приглашение = _сосед(admin_client)
    закрытая = приглашение.get(
        f"{INVITE_PATH}?{INVITE_LINK_KEY}={значение.group(1)}",
        headers=_заголовки(TARGET_ADDRESS),
        follow_redirects=False,
    )
    assert закрытая.status_code == LINK_CLOSED_STATUS, закрытая.text[:300]
    assert UNUSABLE_EXPLANATIONS["revoked"] in закрытая.text, закрытая.text[:400]

    повтор = _мутация(admin_client, отзыв_url, _токен(admin_client))
    assert _заметка(повтор) == "invitation_already_revoked"

    использованный = _использованный_выпуск(store, accounts["admin"].id)
    занятый = _мутация(
        admin_client,
        ADMIN_INVITATION_REVOKE_PATH.format(invitation_id=использованный.id),
        _токен(admin_client),
    )
    assert (
        _заметка(занятый) == "invitation_used"
    ), "использованный выпуск оказалось возможно отозвать"
    assert использованный.state == "used"


def _использованный_выпуск(store: MemoryStore, admin_id: UUID) -> Invitation:
    """Выпуск, по которому учётную запись уже создали.

    Домен + `state='used'`, а не сочинённая строка: переход `pending → used` делает слой доступа,
    и здесь важна только его метка — сам приём ссылки проверяет flow-файл.
    """
    issued = new_invitation(created_by=admin_id, role=OPERATOR_ROLE, login="op.used", now=FROZEN)
    issued.record.state = "used"
    issued.record.used_at = FROZEN
    store.add(issued.record)
    store.commit()
    return issued.record


def test_кривой_несуществующий_и_чужой_id_отвечают_одинаково(admin_client: TestClient) -> None:
    """Отсутствующий объект отвечает одним телом и не различает кривой `id` и пустой.

    Разных ответов на «нет такого», «`id` кривой» и «`id` другой категории» быть не должно: по
    разнице ответов подбирающий идентификаторы наблюдатель узнавал бы, какие объекты существуют, а
    `422` от разбора пути описывал бы ещё и структуру адреса. Поэтому все четыре ответа сверяются
    с одним телом `404` (`OBJECT_GONE_BODY`) — и для учётных записей, и для выпусков: тело на весь
    раздел одно.

    Тот же порядок держит страница подтверждения: `GET` по несуществующему объекту отвечает `404`,
    а не рисует форму действия в никуда, и `POST` отвечает то же самое без перенаправления.
    """
    токен = _токен(admin_client)
    ответы = [
        admin_client.get(
            ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=MALFORMED_ID),
            headers=_заголовки(ADMIN_ADDRESS),
        ),
        admin_client.get(
            ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=uuid4()), headers=_заголовки(ADMIN_ADDRESS)
        ),
        _мутация(admin_client, ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=MALFORMED_ID), токен),
        _мутация(admin_client, ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=uuid4()), токен),
    ]
    for ответ in ответы:
        assert ответ.status_code == 404, ответ.text[:300]
        assert ответ.json() == OBJECT_GONE_BODY, ответ.text[:300]

    выпуски = [
        admin_client.get(
            ADMIN_INVITATION_REVOKE_PATH.format(invitation_id=MALFORMED_ID),
            headers=_заголовки(ADMIN_ADDRESS),
        ),
        _мутация(admin_client, ADMIN_INVITATION_REVOKE_PATH.format(invitation_id=uuid4()), токен),
    ]
    for ответ in выпуски:
        assert ответ.status_code == 404, ответ.text[:300]
        assert ответ.json() == OBJECT_GONE_BODY, ответ.text[:300]

    assert (
        len({ответ.text for ответ in ответы + выпуски}) == 1
    ), "разные отсутствующие объекты отвечают по-разному"


def test_код_исхода_из_адреса_печатается_а_произвольный_текст_нет(admin_client: TestClient) -> None:
    """Объяснение берётся из закрытого набора кодов, а не из адреса запроса (§9.4).

    `?note=` — единственный способ передать исход после перенаправления, и это данные браузера:
    напечатает слой их как есть — человек получит возможность вписать текст от имени
    административной страницы. Поэтому проверяются три расклада: известный код печатает свой
    текст из `ACTION_NOTES`, неизвестный код не печатает строку состояния вовсе, а значение с
    разметкой не попадает в ответ ни в каком виде.

    Отдельная тонкость: код обязан быть ровно кодом, а не подстрокой. Проверка берёт значение,
    которое начинается с уже известного кода (`approved_by_intruder`), — карта поиска по подстроке
    или `startswith` дали бы объяснение там, где его быть не должно.
    """
    известный = admin_client.get(
        f"{ADMIN_USERS_PATH}?{NOTE_QUERY}=approved", headers=_заголовки(ADMIN_ADDRESS)
    )
    assert известный.status_code == 200
    строка = STATUS_LINE.search(известный.text)
    assert строка is not None
    assert строка.group(1) == ACTION_NOTES["approved"]

    неизвестный = admin_client.get(
        f"{ADMIN_USERS_PATH}?{NOTE_QUERY}=approved_by_intruder", headers=_заголовки(ADMIN_ADDRESS)
    )
    assert неизвестный.status_code == 200
    assert "approved_by_intruder" not in неизвестный.text
    assert STATUS_LINE.search(неизвестный.text) is None, "неизвестный код дал строку состояния"

    разметка = admin_client.get(
        f"{ADMIN_USERS_PATH}?{NOTE_QUERY}=%3Cscript%3Eobserve%3C%2Fscript%3E",
        headers=_заголовки(ADMIN_ADDRESS),
    )
    assert разметка.status_code == 200
    assert (
        "observe" not in разметка.text
    ), "значение из адреса попало в ответ — размеченным или текстом"
    assert STATUS_LINE.search(разметка.text) is None


def test_собственная_запись_предупреждает_что_доступ_закроется(
    admin_client: TestClient, accounts: dict[str, User]
) -> None:
    """Подтверждение собственной блокировки говорит, что администратор останется без входа.

    Запрещать себе блокировку при втором живом администраторе никто не вправе — но действие
    закрывает и собственный вход, и это следствие человек обязан увидеть до подтверждения
    (§9.1). Поэтому проверяется не только предупреждение для чужой записи (нет), но и его наличие
    для своей, и то, что страница при этом остаётся страницей подтверждения с формой.

    Формулировка сверяется по признаку «собственная учётная запись», а не дословно: договор
    требует называть следствие, а не конкретную фразу; дословная сверка заставила бы править тест
    ради стилистики текста.
    """
    своя = accounts["admin"]
    чужая = accounts["target"]

    своя_страница = admin_client.get(
        ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=своя.id), headers=_заголовки(ADMIN_ADDRESS)
    )
    assert своя_страница.status_code == 200, своя_страница.text[:400]
    assert "собственная учётная запись" in своя_страница.text, своя_страница.text[:400]
    assert f'action="{ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=своя.id)}"' in своя_страница.text

    чужая_страница = admin_client.get(
        ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=чужая.id), headers=_заголовки(ADMIN_ADDRESS)
    )
    assert (
        "собственная учётная запись" not in чужая_страница.text
    ), "предупреждение о собственной записи показано для чужой учётной записи"


# ─── смена роли (§9.3 п. 6, §8.7 «изменение … роли»; срез `R4` задачи `T-109`) ────────────────

#: Отдельная архивированная запись: §1.2 делает состояние терминальным, и роль такой записи —
#: часть её прошлой истории. Окно обязано это показать, а не дать подтвердить действие, которое
#: сервер заведомо отвергнет.
ARCHIVED_LOGIN: Final = "op.archived-r4"


def _форма_роли(страница: Response, user_id: UUID) -> int:
    """Есть ли на странице форма смены именно этой записи.

    Считать нужно форму, а не слово «роль»: колонка роли есть в списке раздела всегда, и
    проверка «кнопки нет» по тексту провалилась бы на собственном списке.
    """
    return страница.text.count(f'action="{ADMIN_ACCOUNT_ROLE_PATH.format(user_id=user_id)}"')


def test_окно_роли_называет_объект_а_POST_без_токена_роль_не_меняет(
    admin_client: TestClient, accounts: dict[str, User]
) -> None:
    """Страница смены роли: объект, текущее значение, три значения выбора, следствие (§9.1).

    Окно отличается от общей страницы подтверждения (`admin_confirm.html`) полем выбора: без него
    подтверждение не называет, **какой** ролью человек подтверждает запись, а именно новое значение
    и есть следствие (§9.1). Текущее значение помечено и выбрано по умолчанию: «оставить как было» —
    осмысленный ответ формы, и обработчик отвечает на него объяснением, а не молчанием.

    `POST` без токена формы отклоняется до всякого перехода и роль не меняет: страница раздела и
    окно смены роли стоят под одной охраной CSRF (`ADR-008`).
    """
    цель = accounts["target"]
    url = ADMIN_ACCOUNT_ROLE_PATH.format(user_id=цель.id)

    страница = admin_client.get(url, headers=_заголовки(ADMIN_ADDRESS))
    assert страница.status_code == 200, страница.text[:400]
    assert ROLE_WARNING in страница.text, страница.text[:400]
    assert цель.login in страница.text, "окно не называет объект"
    assert f"роль {ROLE_LABELS[цель.role]}" in страница.text, страница.text[:400]
    for role in ("viewer", "operator", "admin"):
        assert f'value="{role}"' in страница.text, f"в выборе нет роли {role} (§1.1: ровно три)"
    assert f'<option value="{цель.role}" selected>' in страница.text, страница.text[:400]
    assert _форма_роли(страница, цель.id) == 1
    роль_до = цель.role

    отказ = _мутация(admin_client, url, "")
    assert отказ.status_code == 403, отказ.text[:300]
    assert отказ.json()["status"] == "forbidden", отказ.text[:300]
    assert цель.role == роль_до, "POST без токена формы изменил роль"
    assert str(цель.id) not in отказ.text, "безликий отказ CSRF назвал id объекта (§8.8)"


def test_повышение_и_понижение_не_отзывают_живые_сеансы_цели(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Смена роли применяет новое значение и не трогает сеансы цели (§8.7, `ADR-017` п. 7).

    Сеанс цели жив и после понижения — это проверяется здесь именно потому, что блокировка и
    архивирование в этом же разделе сеансы закрывают (`ADR-020` п. 6). Различие принципиальное:
    роль читается из репозитория на каждый охраняемый запрос, поэтому понижённый человек теряет
    права следующим же запросом, и отдельный отзыв был бы вторым решением, которого администратор
    не принимал (§8.3 требует немедленного отзыва для блокировки и архивирования, про смену роли
    требования нет).
    """
    цель = accounts["target"]
    сеанс = _сеанс(store, цель.id, device="ноутбук-цели")
    url = ADMIN_ACCOUNT_ROLE_PATH.format(user_id=цель.id)
    токен = _токен(admin_client)

    вверх = _мутация(admin_client, url, токен, data={FIELD_ROLE: "admin"})
    assert вверх.status_code in (302, 303), вверх.text[:300]
    assert _заметка(вверх) == "role_changed"
    assert цель.role == "admin", "роль не применена к объекту"
    assert сеанс.record.revoked_at is None, "смена роли отозвала сеанс цели"

    вниз = _мутация(admin_client, url, токен, data={FIELD_ROLE: OPERATOR_ROLE})
    assert вниз.status_code in (302, 303), вниз.text[:300]
    assert _заметка(вниз) == "role_changed"
    assert цель.role == OPERATOR_ROLE
    assert сеанс.record.revoked_at is None, (
        "понижение обязана оставлять сеанс живым: права снимает проверка роли на следующем "
        "запросе, а не отзыв (`ADR-017` п. 7)"
    )


def test_единственный_живой_администратор_понижен_не_будет(
    admin_client: TestClient, accounts: dict[str, User]
) -> None:
    """Понизить единственного живого администратора нельзя и предупреждение видно до `POST`.

    Фикстура держит второго администратора в `awaiting_approval`: счёт живых администраторов
    считает только `active` (`ADR-020` п. 6), поэтому прав «кому включить систему обратно» такая
    строка не даёт и отказ обязан сработать.

    Проверяются оба конца: подсказка на окне (отказ предсказуем до действия — человек экономит
    попытку) и сам отказ с сохранением роли. Порядок стража принципиален: он смотрит на **будущую**
    роль до правки, иначе после `change_role` проверка не увидела бы понижения (§8.7).
    """
    единственный = accounts["admin"]
    url = ADMIN_ACCOUNT_ROLE_PATH.format(user_id=единственный.id)

    страница = admin_client.get(url, headers=_заголовки(ADMIN_ADDRESS))
    assert страница.status_code == 200, страница.text[:400]
    assert ROLE_LAST_ADMIN_HINT in страница.text, страница.text[:400]
    assert ROLE_SELF_WARNING in страница.text, "окно своей записи не предупреждает о потере доступа"

    ответ = _мутация(admin_client, url, _токен(admin_client), data={FIELD_ROLE: OPERATOR_ROLE})
    assert ответ.status_code in (302, 303), ответ.text[:300]
    assert _заметка(ответ) == "refused_last_admin"
    assert единственный.role == "admin", "отказ изменил роль"

    # Та же запись: повысить другую запись и оставить администратором себя — можно; страж
    # отсекает только понижение единственного живого администратора.
    оставление = _мутация(admin_client, url, _токен(admin_client), data={FIELD_ROLE: "admin"})
    assert _заметка(оставление) == "role_same", "та же роль обязана объясняться, а не отказом"
    assert единственный.role == "admin"


def test_архивированной_записи_формы_нет_а_POST_отказывается(
    admin_client: TestClient, store: MemoryStore
) -> None:
    """Архивная запись остаётся видимой, но роль не меняется: формы нет, `POST` объясняет (§1.2).

    Две половины нужны обе. Страница обязана существовать и объяснять (§4.1: архивная строка
    видна всегда, и прятать её — значит потерять историю), а формы подтверждения быть не должно:
    показывать действие, которое сервер заведомо отвергнет, — значит заставлять человека
    подтверждать то, чего система не сделает. `POST` при этом проверяется намеренно: адрес можно
    послать и без формы, и отказ обязан остаться отказом, а не исполненной правкой.
    """
    archived = _учётка(store, ARCHIVED_LOGIN, role=OPERATOR_ROLE, state="archived")
    url = ADMIN_ACCOUNT_ROLE_PATH.format(user_id=archived.id)

    страница = admin_client.get(url, headers=_заголовки(ADMIN_ADDRESS))
    assert страница.status_code == 200, страница.text[:400]
    assert ROLE_ARCHIVED_HINT in страница.text, страница.text[:400]
    assert f"роль {ROLE_LABELS[archived.role]}" in страница.text, страница.text[:400]
    assert _форма_роли(страница, archived.id) == 0, "архивной записи дана форма смены роли"

    ответ = _мутация(admin_client, url, _токен(admin_client), data={FIELD_ROLE: "admin"})
    assert ответ.status_code in (302, 303), ответ.text[:300]
    assert _заметка(ответ) == "refused_role_state"
    assert archived.role == OPERATOR_ROLE, "архивированной записи роль всё-таки изменили"


def test_значение_роли_вне_набора_отвергается_без_изменений(
    admin_client: TestClient, accounts: dict[str, User]
) -> None:
    """Роль вне закрытого набора §1.1 — ошибка поля: `400` с формулировкой домена, роль та же.

    Отказ формы отличается от отказа допуска: первый отвечает той же страницей раздела с `400` (как
    выпуск приглашения), второй — перенаправлением с кодом объяснения. Смешать их означало бы
    показать человеку «в системе нет администраторов» там, где он просто опечатался в значении,
    и наоборот — выдать причину отказа допуска как текст поля.
    """
    цель = accounts["target"]
    url = ADMIN_ACCOUNT_ROLE_PATH.format(user_id=цель.id)
    роль_до = цель.role

    for значение in ("ADMIN", "boss", ""):
        ответ = _мутация(admin_client, url, _токен(admin_client), data={FIELD_ROLE: значение})
        assert ответ.status_code == 400, f"{значение!r}: {ответ.status_code}, {ответ.text[:300]}"
        assert цель.role == роль_до, f"значение {значение!r} изменило роль"

    # Значение вне набора не просачивается в разметку как есть без объяснения домена: страница
    # раздела показывает формулировку `ensure_role`, а не эхо поля.
    ответ = _мутация(admin_client, url, _токен(admin_client), data={FIELD_ROLE: "boss"})
    assert "закрытого набора" in ответ.text, ответ.text[:400]


def test_понижая_себя_администратор_теряет_доступ_к_разделу(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Понизить себя можно, если в системе есть второй живой администратор; доступ закрывается.

    Порядок действий в тесте и есть проверка: сначала второму живому администратору открывается
    доступ (`active`), и только потом собственное понижение проходит. Без второго живого
    администратора сработал бы страж, и проверка показала бы отказ вместо снятия прав.

    Следствие проверяется следующим запросом: раздел требует роли `admin` (`ADR-017` п. 7 читает
    роль из репозитория на каждый запрос), и сеанс при этом остаётся живым — доступ закрывает
    проверка роли, а не отзыв. Это и есть отличие смены роли от блокировки.
    """
    своя = accounts["admin"]
    второй = accounts["second"]
    второй.state = "active"
    store.commit()

    url = ADMIN_ACCOUNT_ROLE_PATH.format(user_id=своя.id)
    ответ = _мутация(admin_client, url, _токен(admin_client), data={FIELD_ROLE: OPERATOR_ROLE})
    assert ответ.status_code in (302, 303), ответ.text[:300]
    assert _заметка(ответ) == "role_changed"
    assert своя.role == OPERATOR_ROLE

    закрытие = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert закрытие.status_code == 403, "раздел администрирования остался доступен пониженому"
    консоль = admin_client.get(CONSOLE_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert консоль.status_code == 200, (
        "понижение до `operator` обязано оставить доступ к консоли: роль снимается по лестнице "
        "§1.1, а не целиком"
    )


# ─── колонки §9.3 п. 6: «Последний вход», «2FA», «Telegram» (срез `R4` задачи `T-111`) ──────────

#: Имена колонок и разбор клетки — общие для офлайновой и живой половинок (`web_support`): две
#: копии разбора клетки означают однажды сверить не ту колонку и остаться зелёным.
COL_LAST_LOGIN: Final = ADMIN_COLUMN_LAST_LOGIN
COL_MFA: Final = ADMIN_COLUMN_MFA
COL_TELEGRAM: Final = ADMIN_COLUMN_TELEGRAM

#: Шифртекст привязки — настоящий конверт `ADR-014`, выпущенный чужим ключом и с чужими
#: привязанными данными: модель ORM отклоняет в колонку `secret_enc` всё, что не похоже на `TBE1`
#: (урок среза `R3`: открытое значение или случайные байты присвоить нельзя), а расшифровать
#: строку нечем — раздел обязан прочитать колонки состояния и не обязан открывать секрет.
PROBE_KEK: Final = KeyMaterial(version=1, key=bytes(range(1, 33)))
PROBE_RING: Final = KeyRing(active=PROBE_KEK, keys={1: PROBE_KEK})
OPAQUE_SECRET_ENC: Final = seal_envelope(
    b"secret-of-the-admin-list", aad=b"t111-r4-kolonka-spiska", ring=PROBE_RING
)

_HREF_ACTION_RE: Final = re.compile(r'(?:href|action)="([^"]*)"')


def _таблица_записи(ответ: Response, логин: str) -> tuple[list[str], dict[str, str]]:
    """Заголовки таблицы списка записей и клетки строки этой записи по заголовкам колонок.

    Разбор общий с живой половинкой (`tests/integration/test_web_sessions_db.py`) и живёт в
    `web_support`: раздел печатает три таблицы, и «такое слово на странице есть» не различает
    очередь одобрения, список записей и таблицу выпусков.
    """
    return admin_accounts_row(ответ.text, логин)


def _клетка(ответ: Response, логин: str, заголовок: str) -> str:
    """Текст клетки колонки `заголовок` строки `логин` (общий разбор — `web_support.cell_text`)."""
    return cell_text(_таблица_записи(ответ, логин)[1], заголовок)


def _класс_клетки(ответ: Response, логин: str, заголовок: str) -> str:
    """Класс клетки колонки: состояние окрашено классом слоя, который выбрал код."""
    return cell_class(_таблица_записи(ответ, логин)[1], заголовок)


def _привязка(
    store: MemoryStore,
    user_id: UUID,
    *,
    confirmed: bool = False,
    revoked: bool = False,
) -> TotpEnrollment:
    """Строка привязки в нужном состоянии — та же конструкция, что в `test_web_security_status.py`.

    Строка кладётся напрямую, а не церемонией `T-103`: проверке нужно состояние чтения колонки, а
    не повтор привязки. `enrolled_at` выбран таким, чтобы незавершённая привязка ещё не успела
    просрочиться: иначе вместо «начата и не подтверждена» страница назвала бы «срок истёк», и
    проверка читала бы не то состояние.
    """
    enrolled = FROZEN - timedelta(minutes=5)
    row = TotpEnrollment(
        id=uuid4(),
        user_id=user_id,
        secret_enc=OPAQUE_SECRET_ENC,
        issuer=TOTP_ISSUER,
        enrolled_at=enrolled,
        confirmed_at=enrolled + timedelta(minutes=2) if confirmed else None,
        revoked_at=FROZEN - timedelta(minutes=1) if revoked else None,
        verify_window=TOTP_WINDOW_DEFAULT,
    )
    store.add(row)
    return row


def _сеансы_записи(store: MemoryStore, user_id: UUID) -> list[UserSession]:
    """Все строки сеансов записи, включая отозванные: доказательство «строить было на чём»."""
    return [row for row in store.sessions() if row.user_id == user_id]


def test_колонки_пункта_6_стоят_у_списка_записей_а_не_у_очереди(
    admin_client: TestClient,
) -> None:
    """Три колонки §9.3 п. 6 напечатаны один раз — у списка учётных записей (§9.1, `ADR-047` п. 3).

    §9.3 п. 6 называет один список с колонками «роль, состояние, последний вход, 2FA, Telegram».
    Раздел рисует две таблицы про учётные записи: полный список и очередь одобрения, и каждая
    строка очереди напечатана и в списке. Поэтому колонки стоят у списка: у второй таблицы они
    означали бы вторую копию тех же значений, собранных отдельным чтением, — ровно тот дефект
    второй копии, который `ADR-045` запрещает для таблицы сеансов.

    Проверка считает вхождение заголовка на всей странице, а не только в таблице: `1` означает и
    «колонка есть», и «у очереди одобрения её нет». Порядок читается из заголовков таблицы:
    §9.3 п. 6 перечисляет колонки в определённой последовательности, и «колонки есть где попало»
    было бы половиной пункта.

    Объяснения границ под таблицей — часть требования §9.4 («пустое состояние — строка с
    объяснением»): прочерк в клетке без объяснения неотличим от недоделки, а «нет значения» и «нет
    колонки» обязаны различаться текстом, а не догадкой читателя.
    """
    ответ = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert ответ.status_code == 200, ответ.text[:300]
    for заголовок in (COL_LAST_LOGIN, COL_MFA, COL_TELEGRAM):
        assert (
            ответ.text.count(f'<th scope="col">{заголовок}</th>') == 1
        ), f"колонка «{заголовок}» напечатана не один раз — очередь получила свою копию"

    заголовки, _ = _таблица_записи(ответ, TARGET_LOGIN)
    после_состояния = заголовки.index("Состояние") + 1
    assert заголовки[после_состояния : после_состояния + 3] == [
        COL_LAST_LOGIN,
        COL_MFA,
        COL_TELEGRAM,
    ], f"колонки стоят не там, где их перечисляет §9.3 п. 6: {заголовки}"

    assert LAST_LOGIN_COLUMN_NOTE in ответ.text, "граница колонки времени входа не названа"
    assert MFA_COLUMN_NOTE in ответ.text, "граница колонки второго фактора не названа"
    assert TELEGRAM_NO_DATA_NOTE in ответ.text, "граница колонки Telegram не названа"


def test_время_входа_в_колонке_и_на_профиле_названы_одинаково(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Колонка раздела и строка профиля называют один момент: у журнала один слой (`ADR-050`).

    Раздел (§9.3 п. 6) и страница профиля (§9.3 п. 4) берут «Последний вход» из одного агрегата
    `Store.last_login_moments` — то же имя события из закрытого реестра §8.7 и та же выборка,
    поэтому два адреса не могут назвать разные моменты одной записи. Сравнение идёт не только с
    локальной датой журнала, но и со страницей `/profile` той же записи: часы у обоих одни
    (`human_moment`, §9.1 — время по Москве с подписью пояса).

    Контроль красноты против прежнего носителя — порядок дат в фикстуре: сеанс цели выпущен на
    четыре часа позже её самого свежего входа. Начнут снова брать значение из набора живых сеансов
    (`ADR-045`) — клетка назовёт момент сеанса и проба покраснеет. Возьмут первый вход вместо
    максимального — покраснеет на том же утверждении: у цели два входа, и самый свежий вставлен
    вторым.
    """
    админ = accounts["admin"]
    цель = accounts["target"]
    ранний_вход = FROZEN - timedelta(days=2)
    самый_свежий_вход = FROZEN - timedelta(hours=4)
    _вход(store, цель.id, момент=ранний_вход)
    _вход(store, цель.id, момент=самый_свежий_вход)
    _вход(store, админ.id, момент=FROZEN - timedelta(minutes=9))
    сеанс = _сеанс(store, цель.id, device="but-target")
    assert (
        сеанс.record.created_at > самый_свежий_вход
    ), "сеанс цели не свежее её строки входа — проба не различила бы сеанс и журнал"

    ответ = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert ответ.status_code == 200, ответ.text[:300]
    assert _клетка(ответ, TARGET_LOGIN, COL_LAST_LOGIN) == human_moment(самый_свежий_вход), (
        "клетка называет не самый свежий вход записи: кандидаты — первый вход фикстуры, момент"
        " сеанса или момент другой записи"
    )
    assert _клетка(ответ, ADMIN_LOGIN, COL_LAST_LOGIN) == human_moment(
        FROZEN - timedelta(minutes=9)
    )

    гость = _сосед(admin_client)
    гость.cookies.set(SESSION_COOKIE_NAME, сеанс.secret)
    профиль = гость.get(PROFILE_PATH, headers=_заголовки(TARGET_ADDRESS))
    assert профиль.status_code == 200, профиль.text[:300]
    assert profile_last_login_cell(профиль.text) == _клетка(ответ, TARGET_LOGIN, COL_LAST_LOGIN), (
        "колонка «Последний вход» раздела и строка той же колонки на `/profile` назвали разные"
        " моменты — у журнала снова два разных чтения"
    )


def test_число_сеансов_не_влияет_на_значение_колонки(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """У записи один и тот же момент в клетке без сеансов, с одним сеансом и с тремя (`ADR-050`).

    Прежний порядок выводил значение из перечисленных под таблицей сеансов, и стоимость строки
    зависела от их числа, а пустой перечень сеансов означал пустую клетку. Теперь носитель —
    агрегат журнала: живые сеансы на значение не влияют вовсе, и это отдельный контроль красноты —
    если источник вернётся к сеансам, вторая и третья итерации дадут разные клетки.

    Записи, у которой нет ни одной строки входа, проба не касается: её состояние — следующая
    проверка, и путать «значения нет» и «сеансов нет» нельзя (§9.4).
    """
    цель = accounts["target"]
    момент = FROZEN - timedelta(hours=6)
    _вход(store, цель.id, момент=момент)
    ожидание = human_moment(момент)

    клетки: list[str] = []
    страница = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert страница.status_code == 200, страница.text[:300]
    клетки.append(_клетка(страница, TARGET_LOGIN, COL_LAST_LOGIN))

    _сеанс(store, цель.id, device="but-r8-one")
    страница = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    клетки.append(_клетка(страница, TARGET_LOGIN, COL_LAST_LOGIN))

    for номер in range(3):
        _сеанс(store, цель.id, device=f"but-r8-many-{номер}")
    страница = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    клетки.append(_клетка(страница, TARGET_LOGIN, COL_LAST_LOGIN))

    assert len(_сеансы_записи(store, цель.id)) == 4, "сеансов цели не четыре — проба не о стоимости"
    assert клетки == [
        ожидание,
        ожидание,
        ожидание,
    ], f"значение колонки зависит от числа сеансов: {клетки}"


def test_у_заблокированной_записи_вход_остаётся_а_без_строк_входа_стоит_знак_пустоты(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Отзыв сеансов вход не отменяет, а отсутствие строк журнала не подменяется значением.

    Блокировка отзывает живые сеансы цели (`ADR-020` п. 6, `ADR-027`) — и не трогает журнал: событие
    входа остаётся событием (§8.7). Значит клетка обязан остаться прежним моментом входа: назови она
    «данных нет» после отзыва, страница утверждала бы, что человек никогда не входил, — это ровно та
    ошибка, которую срез `R8` и закрывает. Строки `sessions` при этом остаются с `revoked_at`, и
    именно они делали прежнюю клетку пустой.

    Второе состояние — запись, у которой строк входа в сохранённой части журнала нет: клетка
    обозначена общим знаком `NO_DATA_LABEL`, а под таблицей названа граница (`LAST_LOGIN_COLUMN_NOTE`
    говорит о сроке §2.8). Значение при этом не подставляется: ни «сейчас», ни `created_at` учётной
    записи, ни момент блокировки (§9.4: «значения нет» и «не было» — разные утверждения, и первое
    обязано быть честным про границу носителя).
    """
    цель = accounts["target"]
    вход = FROZEN - timedelta(hours=5)
    _вход(store, цель.id, момент=вход)
    _сеанс(store, цель.id, device="but-r8-suspend")

    ответ = _мутация(
        admin_client, ADMIN_ACCOUNT_SUSPEND_PATH.format(user_id=цель.id), _токен(admin_client)
    )
    assert ответ.status_code in (302, 303), ответ.text[:300]

    страница = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert страница.status_code == 200, страница.text[:300]
    assert _клетка(страница, TARGET_LOGIN, COL_LAST_LOGIN) == human_moment(вход), (
        "клетка изменилась после отзыва сеансов: журнал — не носитель сеансов, событие входа"
        " остаётся событием"
    )
    assert all(
        row.revoked_at is not None for row in _сеансы_записи(store, цель.id)
    ), "сеансы цели не отозваны блокировкой — проверка различила бы отсутствие строк вместо отзыва"

    клетка_соседа = _клетка(страница, OUTSIDER_LOGIN, COL_LAST_LOGIN)
    assert (
        клетка_соседа == NO_DATA_LABEL
    ), f"у записи без строк входа напечатано значение {клетка_соседа!r}"
    assert "2.8" in LAST_LOGIN_COLUMN_NOTE, "граница срока журнала под таблицей не названа"
    assert (
        NO_DATA_LABEL in LAST_LOGIN_COLUMN_NOTE
    ), "объяснение колонки не говорит, чем обозначено отсутствие значения"


def test_колонка_не_берёт_отказ_входа_выход_и_строки_чужих_записей(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """В агрегат входят только строки входа и только строки этой записи: два ограничения сразу.

    У цели отказ входа (`session.login_failed`) и выход (`session.logout`) произошли позже её входа,
    а у соседней записи — вход ещё позже. Назови клетка любой из этих моментов — колонка
    «Последний вход» печатала бы бытовую активность, неудачную попытку или чужое событие (§9.3 п. 6,
    §9.4).

    Отдельно сверяется само имя действия: `LAST_LOGIN_ACTION` обязано быть членом закрытого реестра
    `AUDIT_ACTIONS` (§8.7). Вывод не имеет права изобрести собственное имя события, а реестр —
    единственный носитель того, что вход записан; контракт оформлений читает это имя из модуля
    раздела, поэтому расхождение красится и офлайн.
    """
    assert (
        LAST_LOGIN_ACTION in AUDIT_ACTIONS
    ), f"{LAST_LOGIN_ACTION!r} нет в закрытом реестре §8.7 — колонка ссылается на вымышленное имя"

    цель = accounts["target"]
    сосед = accounts["outsider"]
    вход = FROZEN - timedelta(hours=3)
    _вход(store, цель.id, момент=вход)
    _вход(store, цель.id, момент=вход + timedelta(hours=2), действие="session.login_failed")
    _вход(store, цель.id, момент=вход + timedelta(hours=2, minutes=30), действие="session.logout")
    _вход(store, сосед.id, момент=вход + timedelta(hours=4))

    ответ = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert ответ.status_code == 200, ответ.text[:300]
    assert _клетка(ответ, TARGET_LOGIN, COL_LAST_LOGIN) == human_moment(
        вход
    ), "в значение попали отказ входа, выход или строка чужой записи"
    assert _клетка(ответ, OUTSIDER_LOGIN, COL_LAST_LOGIN) == human_moment(
        вход + timedelta(hours=4)
    ), "чужая строка влияния на свою клетку не оказала, а своя пропала"


def test_2fa_называется_общим_словом_и_классом_слоя(
    admin_client: TestClient, store: MemoryStore, accounts: dict[str, User]
) -> None:
    """Состояние привязки называют общие `MFA_STATE_LABELS`/`MFA_STATE_CSS_CLASSES` (§9.2, `ADR-046`).

    Три состояния на одной странице различимы одним словом и одним классом: подтверждённая
    привязка — «привязан», строки нет — «не привязан», незавершённая — «начата и не подтверждена».
    Отдельная половина держит предикат чтения: у записи с **отозванной** строкой привязки колонка
    обязана назвать «не привязан», а не «привязку отозвали» и не прежний «привязан» — чтение идёт
    по `revoked_at IS NULL`, тому же, что у входа и у страницы кода (`ADR-046`). Без этой половины
    «состояние из общего отображения» было бы зелёным и на чтении всех строк подряд.

    Класс выбирает код, а не разметка (`ADR-044` п. 3): клетка несёт класс из закрытого
    отображения, поэтому правка палитры находит состояние, а не ищет слово в разметке.
    """
    _привязка(store, accounts["target"].id, confirmed=True)
    _привязка(store, accounts["second"].id, confirmed=True, revoked=True)
    _привязка(store, accounts["outsider"].id, confirmed=False)

    ответ = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert ответ.status_code == 200, ответ.text[:300]

    пары = (
        (TARGET_LOGIN, "confirmed"),
        (SECOND_ADMIN_LOGIN, "none"),
        (OUTSIDER_LOGIN, "pending"),
        (ADMIN_LOGIN, "none"),
    )
    for логин, состояние in пары:
        assert (
            _клетка(ответ, логин, COL_MFA) == MFA_STATE_LABELS[состояние]
        ), f"строка «{логин}»: состояние привязки названо не общим словом"
        assert (
            _класс_клетки(ответ, логин, COL_MFA) == MFA_STATE_CSS_CLASSES[состояние]
        ), f"строка «{логин}»: класс состояния выбран разметкой, а не отображением"

    # Различимость: «отозванная строка» и «живая строка» — разные состояния домена, но одна и та же
    # подпись колонки, потому что отозванной строки чтение не видит. Совпадение слов обязано быть
    # следствием предиката, а не тем, что страница не различает строки вовсе: поэтому у живой
    # записи слово другое.
    assert MFA_STATE_LABELS["confirmed"] != MFA_STATE_LABELS["none"]


def test_клетка_telegram_обозначена_знаком_пустоты_а_не_выдуманным_состоянием(
    admin_client: TestClient,
) -> None:
    """Носителя значения нет — состояние не выдумывается (§4.1, `T-409`, `ADR-047` п. 5).

    В схеме нет ни колонки `users.telegram_user_id`, ни отношения `telegram_bindings`: «привязан»
    и «не привязан» показать нечем, и то и другое было бы выдумкой. Пустая клетка читается как
    потерянное при сборке значение, поэтому стоит общий знак `NO_DATA_LABEL`, а под таблицей —
    то же объяснение, что на странице `GET /profile/security` (одна формулировка на два раздела:
    две разошлись бы при первой правке).

    Проба запрещает здесь и переход, и поле: ссылка «привязать» или форма привязки Telegram
    изображали бы действие, у которого нет ни носителя в схеме, ни маршрута (§9.1 «одно действие —
    один явный путь», §9.4).
    """
    ответ = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert ответ.status_code == 200, ответ.text[:300]
    for логин in (ADMIN_LOGIN, SECOND_ADMIN_LOGIN, TARGET_LOGIN, OUTSIDER_LOGIN):
        assert (
            _клетка(ответ, логин, COL_TELEGRAM) == NO_DATA_LABEL
        ), f"строка «{логин}»: у колонки Telegram появилось значение, которого в схеме нет"
    assert TELEGRAM_NO_DATA_NOTE in ответ.text
    for адрес in _HREF_ACTION_RE.findall(ответ.text):
        assert "telegram" not in адрес.lower(), f"на странице появился переход «{адрес}»"
    assert 'name="telegram' not in ответ.text
    assert "привязать Telegram" not in ответ.text


class _СчётчикЧтений(MemoryStore):
    """Репозиторий, который считает обращения к чтениям списка и колонок (`ADR-047` п. 4,
    `ADR-049` п. 4).

    Ограничение «одна страница — фиксированное число запросов» иначе не проверить: список печатает
    до `ACCOUNTS_LIST_LIMIT` записей, и по одному обращению на строку выглядело бы зелёным на любой
    фикстуре. Счёт ведётся по дельте вокруг одного `GET`, чтобы проверки токена и предшествующие
    обращения не считались вместо страницы.
    """

    #: Читаемые методы: массовые (ими и надо обходиться: четыре на страницу — набор записей,
    #: счётчик под тем же предикатом, привязки и агрегат журнала) и построчные (ими обходиться
    #: нельзя: каждый вызов — отдельный `SELECT` на строку списка). В перечень намеренно внесён и
    #: `audit_journal_page`: перечень журнала построчным чтением колонки был бы тем же N+1, только
    #: дорогим вдвойне — у журнала нет потолка строк.
    WATCHED: Final = (
        "accounts",
        "accounts_totals",
        "pending_invitations",
        "invitations_total",
        "last_login_moments",
        "active_enrollments",
        "audit_journal_page",
        "user_sessions",
        "session_of_user",
        "active_enrollment",
    )

    def __init__(self) -> None:
        super().__init__()
        self.counts: dict[str, int] = dict.fromkeys(self.WATCHED, 0)

    def accounts(
        self,
        *,
        states: Sequence[str] | None = None,
        role: str | None = None,
        limit: int = ACCOUNTS_LIST_LIMIT,
        offset: int = 0,
    ) -> tuple[User, ...]:
        self.counts["accounts"] += 1
        return super().accounts(states=states, role=role, limit=limit, offset=offset)

    def accounts_totals(
        self, *, states: Sequence[str] | None = None, role: str | None = None
    ) -> AccountTotals:
        self.counts["accounts_totals"] += 1
        return super().accounts_totals(states=states, role=role)

    def pending_invitations(
        self, *, limit: int = ACCOUNTS_LIST_LIMIT, offset: int = 0
    ) -> tuple[Invitation, ...]:
        self.counts["pending_invitations"] += 1
        return super().pending_invitations(limit=limit, offset=offset)

    def invitations_total(self) -> int:
        self.counts["invitations_total"] += 1
        return super().invitations_total()

    def user_sessions(
        self, user_id: UUID, *, not_expired_before: datetime
    ) -> tuple[UserSession, ...]:
        self.counts["user_sessions"] += 1
        return super().user_sessions(user_id, not_expired_before=not_expired_before)

    def last_login_moments(self, user_ids: Sequence[UUID]) -> dict[UUID, datetime]:
        self.counts["last_login_moments"] += 1
        return super().last_login_moments(user_ids)

    def audit_journal_page(
        self,
        *,
        since: datetime,
        until: datetime,
        limit: int,
        action: str | None = None,
        actor: UUID | None = None,
    ) -> tuple[JournalRow, ...]:
        self.counts["audit_journal_page"] += 1
        return super().audit_journal_page(
            since=since, until=until, limit=limit, action=action, actor=actor
        )

    def session_of_user(
        self, *, session_id: UUID, user_id: UUID, not_expired_before: datetime
    ) -> UserSession | None:
        self.counts["session_of_user"] += 1
        return super().session_of_user(
            session_id=session_id, user_id=user_id, not_expired_before=not_expired_before
        )

    def active_enrollment(self, user_id: UUID) -> TotpEnrollment | None:
        self.counts["active_enrollment"] += 1
        return super().active_enrollment(user_id)

    def active_enrollments(self, user_ids: Sequence[UUID]) -> dict[UUID, TotpEnrollment]:
        self.counts["active_enrollments"] += 1
        return super().active_enrollments(user_ids)


def test_колонки_не_стоят_за_каждой_строкой_списка(settings: Settings) -> None:
    """Стоимость страницы не растёт с числом записей: четыре массовых чтения, ни одного построчного.

    Раздел печатает до `ACCOUNTS_LIST_LIMIT` записей (`ADR-020` п. 5). По одному обращению к журналу
    и к привязкам на строку — это сотни `SELECT` на один `GET` на машине площадки 2 vCPU / 3.8 ГиБ,
    и дефект не виден ни на одной фикстуре: он виден только в счётчике вызовов. Поэтому проверка
    сравнивает дельту счётчика вокруг одного `GET` с фиксированным числом.

    Ограничение ровно такое, а не «один запрос на всё»: колонка времени входа читает `audit_log`
    агрегатом, колонка состояния читает `totp_enrollments`, и это разные отношения с разными
    предикатами — склеить их в один запрос означало бы потерять записи, у которых нет строк в одном
    из отношений (`LEFT JOIN` через два отношения с разными степенями дал бы декартово произведение
    строк). Обращений ровно четыре, и ни одно не зависит от числа записей и от числа входов у каждой
    (`ADR-047` п. 4, `ADR-050`).

    `audit_journal_page` в перечне отслеживаемых стоит отдельным контролем: агрегат можно заменить
    построчным перечнем журнала, и на фикстуре из пяти записей такой обход выглядел бы зелёным, хотя
    на боевом журнале это выборка без потолка строк.
    """
    store = _СчётчикЧтений()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    записи = [
        _учётка(store, f"op.r4-{номер}", role=OPERATOR_ROLE, approved_by=админ.id)
        for номер in range(4)
    ]
    for запись in записи:
        _сеанс(store, запись.id, device=f"but-r4-{запись.id}")
        _привязка(store, запись.id, confirmed=True)

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r4-admin", client=client)
        снимок = dict(store.counts)
        ответ = client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
        assert ответ.status_code == 200, ответ.text[:300]
        дельта = {имя: store.counts[имя] - снимок[имя] for имя in store.counts}

    assert len(store.accounts(states=None, limit=ACCOUNTS_LIST_LIMIT)) == 5
    assert дельта["last_login_moments"] == 1, f"журнал читается не одним обращением: {дельта}"
    assert дельта["active_enrollments"] == 1, f"привязки читаются не одним обращением: {дельта}"
    построчные = (
        "user_sessions",
        "session_of_user",
        "active_enrollment",
        "audit_journal_page",
    )
    найдено = {имя: дельта[имя] for имя in построчные}
    assert найдено == dict.fromkeys(
        построчные, 0
    ), f"страница читает колонки построчно — это N+1 на списке: {дельта}"
    assert (
        "sessions_of_users" not in store.counts
    ), "массовое чтение сеансов вернулось в счётчик: носитель колонки снова набор сеансов"


# ─── навигация списка записей: фильтр по состоянию и переходы по страницам ──────────────────
#     (срез `R6` задачи `T-111`, `ADR-049`)

#: Размер страницы, подписи переходов и тексты отказа читаются из констант слоя и маршрута, а не
#: пишутся в проверке литералами: правка размера страницы обязана перекрасить проверки, иначе
#: «сколько показано» разойдётся с тем, что напечатано, а проверка останется зелёной.

PAGE_NOTE_RE: Final = re.compile(r'<p class="page-note">([^<]*)</p>')
ALERT_NOTE_RE: Final = re.compile(r'<p role="alert">([^<]*)</p>')
PARAGRAPH_RE: Final = re.compile(r"<p[^>]*>(.*?)</p>", re.DOTALL)
LINK_LABEL_RE: Final = re.compile(r'<a href="[^"]*">([^<]*)</a>')
STATE_SELECT_RE: Final = re.compile(r'<select id="accounts-state"[^>]*>(.*?)</select>', re.DOTALL)
OPTION_RE: Final = re.compile(r'<option value="([^"]*)"(?: selected)?>\s*([^<]*)')
SELECTED_OPTION_RE: Final = re.compile(r'<option value="([^"]*)"\s+selected>')
TAG_STRIP_RE: Final = re.compile(r"<[^>]+>")


#: Области ответа: содержимое раздела и шапка каркаса. Разделение нужно срезу `nav_base`
#: (`ADR-053`): переходы карты разделов печатает каркас по общему реестру `apps/web/navigation.py`,
#: а переходы списка — сам раздел. Смешивать их нельзя: у каркаса свой закрытый перечень
#: (`CONSOLE_SECTIONS`), и он держит собственные пробы — и ниже в этом файле, и в
#: `tests/contract/test_web_design_tokens_contract.py`.
MAIN_REGION_RE: Final = re.compile(r'<main id="main"[^>]*>(.*?)</main>', re.DOTALL)
HEADER_REGION_RE: Final = re.compile(r"<header\b[^>]*>(.*?)</header>", re.DOTALL)
SECTION_LINK_RE: Final = re.compile(rf'href="({re.escape(ADMIN_USERS_PATH)}(?:\?[^"]*)?)"')
SECTION_LINK_LABEL_RE: Final = re.compile(
    rf'<a\b[^>]*href="{re.escape(ADMIN_USERS_PATH)}"[^>]*>([^<]*)</a>'
)


def _область(ответ: Response, регистр: re.Pattern[str], название: str) -> str:
    """Одна область ответа целиком; пропажа области — отказ пробы, а не пустой поиск."""
    найденное = регистр.search(ответ.text)
    assert (
        найденное is not None
    ), f"в ответе нет области «{название}»: каркас изменился, а проба нет"
    return найденное.group(1)


def _переходы(ответ: Response) -> list[tuple[str, str]]:
    """Ссылки раздела на собственный адрес: парами «подпись, адрес» в порядке печати.

    Порядок «пар» держится рядом, а не двумя отдельными списками: подпись «Последняя страница»,
    ведущая на первую страницу, — это тот же дефект, что и ссылка в никуда, и увидеть его можно,
    только читая пару целиком.

    Адрес читается и с параметрами, и без: первая страница — значение по умолчанию, и ссылка на неё
    сознательно чистый адрес раздела (`ADR-049` п. 2). Фильтр при этом обязан сохраниться: переход
    «вперёд», потерявший состояние, молча меняет набор строк под ногами у администратора.

    Переходы читаются по содержимому раздела (`<main id="main">`), а не по всему ответу: срезом
    `nav_base` в шапке появилась карта разделов (`ADR-053`), а переход карты — не переход списка.
    Числа этого среза оттого не ослаблены: ровно одна служебная ссылка раздела на собственный
    адрес по-прежнему находится и считается (`служебные` в
    `test_переходы_обоих_списков_сохраняют_окно_друг_друга`), а карта разделов проверяется
    отдельно — `test_каркас_печатает_один_переход_на_адрес_раздела`. Третья копия перехода на тот
    же адрес красит именно её, а не проходит между двух областей.
    """
    return [
        (метка, адрес)
        for адрес, метка in re.findall(
            rf'href="({re.escape(ADMIN_USERS_PATH)}(?:\?[^"]*)?)">([^<]*)<',
            _область(ответ, MAIN_REGION_RE, "содержимое раздела"),
        )
    ]


def _примечание_о_размере(ответ: Response) -> str:
    """Строка «показано какие строки, сколько записей под фильтром, сколько страниц».

    Строка выбирается по таблице, а не как «единственная на странице»: у раздела две строки на одном
    хуке `page-note` — у списка учётных записей и у списка выпусков (срез `R7`). По классу их не
    различить, поэтому берётся ближайшая перед **своей** таблицей (разметка печатает её
    непосредственно перед списком): иначе проверка сравнивала бы число записей со строкой выпусков,
    а расхождение двух чисел не заметили бы.
    """
    return page_note_of_table(ответ.text, ADMIN_COLUMNS_P6)


def _отказ(ответ: Response) -> str:
    """Текст отказа фильтра (`<p role="alert">`) — целиком, а не поиском подстроки по странице."""
    совпадения: list[str] = ALERT_NOTE_RE.findall(ответ.text)
    assert len(совпадения) == 1, f"отказ фильтра напечатан {len(совпадения)} раз: {совпадения}"
    return совпадения[0]


def _абзац(ответ: Response, начало: str) -> str:
    """Единственный абзац, начинающийся с `начало`.

    Границы списка — это два разных высказывания («сколько не показано» и «как это посмотреть»), и
    поиск подстроки по странице не различает «сказано одно и обещано другое».
    """
    совпадения = [
        TAG_STRIP_RE.sub("", текст).strip()
        for текст in PARAGRAPH_RE.findall(ответ.text)
        if TAG_STRIP_RE.sub("", текст).strip().startswith(начало)
    ]
    assert len(совпадения) == 1, f"абзацев с началом «{начало}» найдено {len(совпадения)}"
    return совпадения[0]


def _заполнитель(store: MemoryStore, админ_id: UUID, всего: int) -> dict[str, int]:
    """Записи сверх размера страницы, разных состояний.

    Одной страницы мало, чтобы увидеть усечение: фикстура обязана быть больше размера страницы.
    Часть записей блокируется — иначе отфильтрованный набор совпал бы со всем списком, и
    «фильтр работает» свёлся бы к наличию подписи у окна выбора.
    """
    состояния = ("suspended", "active", "active", "active", "invited")
    счётчик: dict[str, int] = {}
    for номер in range(всего - 1):
        состояние = состояния[номер % len(состояния)]
        _учётка(
            store,
            f"op.r6-{номер:02d}",
            role=OPERATOR_ROLE,
            state=состояние,
            approved_by=админ_id,
        )
        счётчик[состояние] = счётчик.get(состояние, 0) + 1
    return счётчик


def test_список_записей_называет_усечение_и_даёт_переход_к_остальному(
    settings: Settings,
) -> None:
    """Сколько записей под фильтром, что не показано и как это посмотреть — названо на странице.

    Список имел потолок `ACCOUNTS_LIST_LIMIT` и молчал: администратор видел полный набор строк и не
    мог узнать, что записей больше (`ADR-049` п. 4). Поэтому проверка читает три разных
    высказывания: границы показанного окна и полное число под фильтр, «сколько не показано и на
    каких страницах остальное», и ссылки перехода. Каждое из них — утверждение о непросмотренной
    части таблицы, поэтому их готовит код, а не разметка.

    Переход обязан быть ссылкой (`ADR-049` п. 2): слой статики HTMX/Alpine не вводит (§9.2,
    `ADR-044` п. 6), а ссылка того же адреса копируется и остаётся рабочим адресом того же
    фильтра. Последняя страница не имеет перехода вперёд: ссылка под неё существовала бы и
    отвечала бы `400`.
    """
    store = MemoryStore()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    всего = ACCOUNTS_PAGE_ROWS + 6
    _заполнитель(store, админ.id, всего)
    страниц = (всего + ACCOUNTS_PAGE_ROWS - 1) // ACCOUNTS_PAGE_ROWS

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r6-size", client=client)
        ответ = client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
        assert ответ.status_code == 200, ответ.text[:300]
        примечание = _примечание_о_размере(ответ)
        assert (
            f"с 1 по {ACCOUNTS_PAGE_ROWS}" in примечание
        ), f"размер показанного окна не назван: {примечание}"
        assert f"{всего}." in примечание, f"число записей под фильтр не названо: {примечание}"
        assert (
            f"Страница 1 из {страниц}" in примечание
        ), f"граница нумерации не названа: {примечание}"

        остальное = _абзац(ответ, "Не показано записей:")
        assert (
            str(всего - ACCOUNTS_PAGE_ROWS) in остальное
        ), f"число непросмотренных записей не названо: {остальное}"
        assert f"с 2 по {страниц}" in остальное, f"не названо, куда делось остальное: {остальное}"
        подписи = [метка for метка, _ in _переходы(ответ)]
        for переход in (PAGE_LINK_NEXT, PAGE_LINK_LAST):
            assert переход in подписи, f"перехода к остальным записям нет: {подписи}"
        for переход in (PAGE_LINK_FIRST, PAGE_LINK_PREV):
            assert переход not in подписи, f"из первой страницы есть переход назад: {подписи}"
        for метка, адрес in _переходы(ответ):
            if метка in (PAGE_LINK_NEXT, PAGE_LINK_LAST):
                assert (
                    f"{QUERY_PAGE}=2" in адрес
                ), f"«{метка}» ведёт не на вторую страницу того же набора: {адрес}"

        вторая = client.get(
            ADMIN_USERS_PATH, params={QUERY_PAGE: "2"}, headers=_заголовки(ADMIN_ADDRESS)
        )
        assert вторая.status_code == 200, вторая.text[:300]
        assert f"Страница 2 из {страниц}" in _примечание_о_размере(вторая)
        пройденное = _абзац(вторая, "До показанного окна:")
        assert (
            f"{ACCOUNTS_PAGE_ROWS} записей" in пройденное
        ), f"сколько записей осталось за пределами окна — не названо: {пройденное}"
        assert "с 1 по 1" in пройденное, f"не названо, на каких страницах пройденное: {пройденное}"
        assert (
            "Не показано записей:" not in вторая.text
        ), "на последней странице обещаны записи, которых после этого окна нет"
        back = [метка for метка, _ in _переходы(вторая)]
        for переход in (PAGE_LINK_NEXT, PAGE_LINK_LAST):
            assert переход not in back, f"у последней страницы есть переход вперёд: {back}"
        пары = _переходы(вторая)
        for переход in (PAGE_LINK_FIRST, PAGE_LINK_PREV):
            assert переход in back, f"со второй страницы нельзя вернуться: {back}"
        for переход in (PAGE_LINK_FIRST, PAGE_LINK_PREV):
            assert (переход, ADMIN_USERS_PATH) in пары, (
                f"«{переход}» ведёт не на первую страницу — чистый адрес раздела есть значение "
                f"первой страницы по умолчанию: {пары}"
            )


def test_переходы_по_страницам_не_теряют_и_не_повторяют_записей(settings: Settings) -> None:
    """Объединение страниц — ровно полный набор, без повторов и в том же порядке.

    Порядок «по времени создания» без разрешающей колонки неустойчив у записей с одинаковой
    отметкой, а `LIMIT`/`OFFSET` поверх неустойчивого порядка теряет строки на первой половине и
    печатает их второй раз на второй (`ADR-049` п. 3). Проверка сравнивает последовательность, а не
    множество: повтор записи на двух страницах прошёл бы зелёным при сравнении множеств.

    Эталон — полный набор, прочитанный слоем без навигации: «потерь нет» обязано сверяться с тем,
    что слой умеет показать целиком, а не с тем, что удалось собрать постранично.
    """
    store = MemoryStore()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    всего = ACCOUNTS_PAGE_ROWS + 6
    _заполнитель(store, админ.id, всего)
    эталон = [account.login for account in store.accounts(states=None, limit=ACCOUNTS_LIST_LIMIT)]
    assert len(эталон) == всего, "фикстура обязана влезать в прежний потолок: сравнение идёт с ним"

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r6-order", client=client)
        страниц = (всего + ACCOUNTS_PAGE_ROWS - 1) // ACCOUNTS_PAGE_ROWS
        собрано: list[str] = []
        for номер in range(1, страниц + 1):
            ответ = client.get(
                ADMIN_USERS_PATH, params={QUERY_PAGE: str(номер)}, headers=_заголовки(ADMIN_ADDRESS)
            )
            assert ответ.status_code == 200, ответ.text[:300]
            _, порядок, клетки = admin_accounts_table(ответ.text)
            assert len(клетки) == len(порядок), "на одной странице встретилась повторная запись"
            собрано.extend(порядок)

    assert len(собрано) == len(эталон), (
        f"страницы дали {len(собрано)} строк при {len(эталон)} записях: потеряно "
        f"{sorted(set(эталон) - set(собрано))}, повторено "
        f"{sorted({имя for имя in собрано if собрано.count(имя) > 1})}"
    )
    assert собрано == эталон, "страницы идут не в том порядке, который задаёт слой"


def test_кривое_состояние_фильтра_отклоняется_до_обращений_к_репозиторию(
    settings: Settings,
) -> None:
    """Непринятое значение: `400`, эхом, без единого обращения к набору и без таблицы.

    Молчаливая пустая таблица неотличима от «записей нет» (§9.4), а подставить допустимое
    состояние вместо отклонённого — значит показать набор, которого администратор не просил.
    Поэтому отказ проверяется счётчиком вызовов репозитория: страница не обязана читать ни списка,
    ни счётчика, ни очередей.

    Эхо отклонённого значения — часть отказа: без него «фильтр не принят» означало бы ещё и
    «ваши значения потерялись». Значение — имя состояния из открытого перечня, и в журнал раздела
    оно не попадает: раздел при `GET` не пишет ничего, а экранное эхо экранируется шаблонизатором.
    """
    store = _СчётчикЧтений()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    _заполнитель(store, админ.id, ACCOUNTS_PAGE_ROWS + 1)

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r6-bad-state", client=client)
        снимок = dict(store.counts)
        ответ = client.get(
            ADMIN_USERS_PATH, params={QUERY_STATE: "expired"}, headers=_заголовки(ADMIN_ADDRESS)
        )
        дельта = {имя: store.counts[имя] - снимок[имя] for имя in store.counts}

    assert ответ.status_code == 400, f"несуществующее состояние принято: {ответ.status_code}"
    assert REJECT_STATE in ответ.text, "причина отказа не названа"
    assert "expired" in _отказ(ответ), "отклонённое значение не напечатано эхом"
    assert LISTS_HIDDEN_NOTE in ответ.text, "не названо, что показ набора не выполнен"
    assert (
        ответ.text.count(f'<th scope="col">{COL_LAST_LOGIN}</th>') == 0
    ), "таблица напечатана при отказе — набор показан под отклонённым условием"
    assert (
        EMPTY_ACCOUNTS_NOTE not in ответ.text
    ), "отказ печатает «записей нет»: пустота под непринятым условием и пустота набора — разные вещи"
    чтения = ("accounts", "accounts_totals", "pending_invitations")
    assert (
        sum(дельта[имя] for имя in чтения) == 0
    ), f"отказ сошёл на половину набора — условие не было проверено до чтений: {дельта}"


def test_номер_страницы_вне_диапазона_отклоняется_и_называет_число_страниц(
    settings: Settings,
) -> None:
    """Страницы, которой нет: отказ с границей, список за отказом не читается.

    Молча показать первую страницу вместо запрошенной девятой — тот же дефект, что подставить
    допустимое значение вместо отклонённого (`ADR-049` п. 5). Проверка различает «форма числа
    неправильная» и «списка с таким номером нет»: обе обязаны быть отказом, и обе обязаны назвать
    границу, а вторая — ещё и число страниц, которое знает только счётчик.

    Отказ по диапазону дорог ровно на одно агрегатное обращение: именно счётчик отвечает за
    «сколько страниц», поэтому он прочитан, а строки списка — нет.
    """
    store = _СчётчикЧтений()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    _заполнитель(store, админ.id, ACCOUNTS_PAGE_ROWS + 1)
    страниц = (ACCOUNTS_PAGE_ROWS + 1 + ACCOUNTS_PAGE_ROWS - 1) // ACCOUNTS_PAGE_ROWS

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r6-bad-page", client=client)
        снимок = dict(store.counts)
        ответ = client.get(
            ADMIN_USERS_PATH, params={QUERY_PAGE: "99"}, headers=_заголовки(ADMIN_ADDRESS)
        )
        дельта = {имя: store.counts[имя] - снимок[имя] for имя in store.counts}
        кривая = client.get(
            ADMIN_USERS_PATH, params={QUERY_PAGE: "2,5"}, headers=_заголовки(ADMIN_ADDRESS)
        )
        снимок_2 = dict(store.counts)
        нулевая = client.get(
            ADMIN_USERS_PATH, params={QUERY_PAGE: "0"}, headers=_заголовки(ADMIN_ADDRESS)
        )

    assert ответ.status_code == 400, "страница вне диапазона принята"
    отказ = _отказ(ответ)
    assert f"Число страниц: {страниц}" in отказ, f"граница диапазона не названа: {отказ}"
    assert "Номер страницы в адресе — 99" in отказ, f"отклонённый номер не назван эхом: {отказ}"
    assert (
        REJECT_PAGE_FORM not in ответ.text
    ), "число вне диапазона объяснено неправильной формой — граница не названа"
    assert дельта["accounts"] == 0, f"за отказом список всё равно прочитан: {дельта}"
    assert дельта["accounts_totals"] == 1, f"отказ знает границу без счётчика: {дельта}"
    assert (
        дельта["pending_invitations"] == 0
    ), f"за отказом прочитан ещё и список выпусков: {дельта}"

    assert кривая.status_code == 400, "нечисловой номер принят молча"
    assert (
        REJECT_PAGE_FORM in кривая.text
    ), "нечисловой номер объяснен диапазоном — форма не названа"
    assert "2,5" in _отказ(кривая), "введённый номер не напечатан эхом"

    assert нулевая.status_code == 400, "нулевой номер страницы принят молча"
    assert (
        REJECT_PAGE_FORM in нулевая.text
    ), f"нулевой номер объяснён чем-то другим: {нулевая.status_code}"
    assert "0" in _отказ(нулевая), f"нулевой номер не напечатан эхом: {_отказ(нулевая)}"
    дельта_2 = {имя: store.counts[имя] - снимок_2[имя] for имя in store.counts}
    assert дельта_2["accounts"] == 0, f"за отказом нулевого номера список прочитан: {дельта_2}"
    assert (
        дельта_2["accounts_totals"] == 0
    ), f"нулевой номер ушёл в счётчик вместо отказа по форме: {дельта_2}"


def test_повторный_параметр_в_адресе_отклоняется_а_не_сводится_к_одному(
    settings: Settings,
) -> None:
    """Два значения одного параметра — отказ, а не «первое» и не «последнее».

    Свести повтор к одному значению — значит показать набор по условию, которого в адресе нет, и
    сделать поведение зависимым от порядка пар в строке запроса. Разбор держит общий слой
    (`apps/web/query_params.py`, `ADR-049` п. 5): тот же порядок, что у фильтров раздела журнала
    (`ADR-048` п. 5), а не вторая копия правила в модуле маршрута.
    """
    store = _СчётчикЧтений()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    _заполнитель(store, админ.id, 3)

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r6-repeat", client=client)
        снимок = dict(store.counts)
        ответ = client.get(
            f"{ADMIN_USERS_PATH}?{QUERY_STATE}=active&{QUERY_STATE}=archived",
            headers=_заголовки(ADMIN_ADDRESS),
        )
        дельта = {имя: store.counts[имя] - снимок[имя] for имя in store.counts}

    assert ответ.status_code == 400, "повторный параметр сведён к одному значению"
    отказ = TAG_STRIP_RE.sub("", _отказ(ответ))
    assert REPEATED_PARAM_REASON in ответ.text, (
        "причина отказа — не повтор параметра: набор значений свёрнут, а отказ выглядит как "
        "несуществующее состояние"
    )
    assert (
        REJECT_STATE not in ответ.text
    ), "повтор не был замечен: отказ объясняет состояние вне реестра — значит значение уже свёрнуто"
    assert "active · archived" in отказ, f"оба значения не названы эхом: {отказ}"
    assert sum(дельта.values()) == 0, f"набор читался до отказа: {дельта}"


def test_фильтр_по_состоянию_видно_по_содержимому_таблицы_а_не_по_подписи(
    settings: Settings,
) -> None:
    """Отфильтрованный список содержит ровно подходящие записи.

    Подпись фильтра и `selected` у окна выбора ничего не доказывают: таблица могла остаться
    полной. Поэтому проверка читает строки таблицы и сверяет их с предикатом репозитория, а не с
    текстом страницы, и отдельно сверяет, что запись другого состояния из таблицы исчезла, а
    клетка состояния у оставшихся называет то же состояние.

    Набор вариантов окна строится реестром состояний домена (`ADR-049` п. 6): у разметки нет права
    завести своё название состояния, а порядок — по имени значения, чтобы перечень был предсказуем
    и не зависел от порядка объявления переходов состояния.
    """
    store = MemoryStore()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    счётчик = _заполнитель(store, админ.id, 13)
    заблокированные = [
        account.login
        for account in store.accounts(states=("suspended",), limit=ACCOUNTS_LIST_LIMIT)
    ]
    открытые = [
        account.login for account in store.accounts(states=("active",), limit=ACCOUNTS_LIST_LIMIT)
    ]
    assert счётчик["suspended"], "фикстура обязана давать заблокированные записи"
    assert счётчик["active"], "фикстура обязана давать записи с открытым доступом"

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r6-filter", client=client)
        ответ = client.get(
            ADMIN_USERS_PATH, params={QUERY_STATE: "suspended"}, headers=_заголовки(ADMIN_ADDRESS)
        )

    assert ответ.status_code == 200, ответ.text[:300]
    _, порядок, клетки = admin_accounts_table(ответ.text)
    assert (
        порядок == заблокированные
    ), f"таблица показывает не тот набор, что даёт предикат фильтра: {порядок}"
    assert not set(порядок) & set(открытые), "фильтр изменил подпись, а не содержимое таблицы"
    подпись = state_label("suspended")
    assert подпись in _примечание_о_размере(
        ответ
    ), "фильтр не назван в признаке усечения: число записей было бы непонятно чьё"
    assert all(
        подпись in cell_text(клетки[логин], "Состояние") for логин in порядок
    ), "клетка состояния не подтверждает фильтр — строки таблицы отфильтрованы не по состоянию"

    варианты = STATE_SELECT_RE.findall(ответ.text)
    assert len(варианты) == 1, f"окно фильтра состояния напечатано {len(варианты)} раз"
    значения = [(значение, текст.strip()) for значение, текст in OPTION_RE.findall(варианты[0])]
    assert значения == [
        ("", STATE_ANY_LABEL),
        *list(ACCOUNT_STATE_CHOICES),
    ], f"окно выбора рисует не закрытый реестр состояний: {значения}"
    assert SELECTED_OPTION_RE.findall(варианты[0]) == [
        "suspended"
    ], "принятый фильтр не отмечен в окне выбора"
    assert SELECTED_OPTION_RE.findall(ответ.text) == [
        "suspended"
    ], "на странице отмечено лишнее значение: фильтр нельзя снять, не снимая набора"


def test_очередь_одобрения_называет_число_записей_и_границу_показа(settings: Settings) -> None:
    """У очереди одобрения тот же размер набора, и её полное число называется целиком.

    Раздел печатает очередь отдельным списком (это другой предикат того же пункта §9.3 п. 6), и без
    общего счётчика администратор увидел бы ровно размер страницы, приняв их за всю очередь
    (`ADR-049` п. 4). Поэтому проверка требует назвать полное число очереди, число показанного и
    способ дочитать остальное — фильтр по состоянию ожидания плюс переходы списка.

    Число очереди и число списка берутся из одного агрегата: два ответа об одном наборе строк
    разошлись бы числами при первой же правке предиката.
    """
    store = MemoryStore()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    всего = ACCOUNTS_PAGE_ROWS + 4  # вместе с администратором: он одобрения не ждёт
    ожидание = всего - 1
    for номер in range(ожидание):
        _учётка(store, f"op.r6q-{номер:02d}", role=OPERATOR_ROLE, state="awaiting_approval")

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r6-queue", client=client)
        ответ = client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))

    assert ответ.status_code == 200, ответ.text[:300]
    очередь = _абзац(ответ, "Записей в очереди одобрения:")
    assert f"одобрения: {ожидание}," in очередь, f"полное число очереди не названо: {очередь}"
    assert (
        f"показано {ACCOUNTS_PAGE_ROWS}" in очередь
    ), f"граница показа очереди не названа: {очередь}"
    assert (
        state_label(ACCOUNT_STATE_AWAITING) in очередь
    ), "не названо, каким фильтром и переходами дочитывать очередь"
    _, порядок, _ = admin_accounts_table(ответ.text)
    assert len(порядок) == ACCOUNTS_PAGE_ROWS, "список записей не ограничен размером страницы"
    _, страницы_фильтра, _ = admin_accounts_table(
        client.get(
            ADMIN_USERS_PATH,
            params={QUERY_STATE: ACCOUNT_STATE_AWAITING},
            headers=_заголовки(ADMIN_ADDRESS),
        ).text
    )
    assert (
        len(страницы_фильтра) == ACCOUNTS_PAGE_ROWS
    ), "фильтр по состоянию ожидания не даёт дочитать очередь по страницам"


def test_стоимость_страницы_не_растёт_с_числом_записей_и_с_номером_страницы(
    settings: Settings,
) -> None:
    """Три массовых чтения и ни одного построчного — на любой странице и при любом наборе.

    `ADR-047` п. 4 разрешает два массовых чтения колонок; срез добавляет ровно одно — счётчик
    записей под тот же предикат, без него «показано N из M» было бы догадкой разметки о
    непросмотренном (`ADR-049` п. 4). Проверка считает дельту вызовов вокруг одного `GET` на
    фикстуре больше размера страницы и сверяет её с фиксированным числом: построчное чтение или
    второй счётчик не видны ни на одной фикстуре, но видны в счётчике.

    Дельта одинакова на первой и на второй странице: иначе навигация стоила бы дороже самого
    списка, а смысл листания — в том, чтобы страница была дешёвой.
    """
    store = _СчётчикЧтений()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    _заполнитель(store, админ.id, ACCOUNTS_PAGE_ROWS + 6)

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r6-cost", client=client)
        дельты: list[dict[str, int]] = []
        for номер in ("1", "2"):
            снимок = dict(store.counts)
            ответ = client.get(
                ADMIN_USERS_PATH, params={QUERY_PAGE: номер}, headers=_заголовки(ADMIN_ADDRESS)
            )
            assert ответ.status_code == 200, ответ.text[:300]
            дельты.append({имя: store.counts[имя] - снимок[имя] for имя in store.counts})

    ожидаемо = {
        "accounts": 2,
        "accounts_totals": 1,
        "invitations_total": 1,
        "pending_invitations": 1,
        "last_login_moments": 1,
        "active_enrollments": 1,
        "audit_journal_page": 0,
        "user_sessions": 0,
        "session_of_user": 0,
        "active_enrollment": 0,
    }
    for номер, дельта in zip(("1", "2"), дельты, strict=True):
        assert (
            дельта == ожидаемо
        ), f"стоимость страницы {номер} не равна трём массовым чтениям: {дельта}"


# ─── навигация списка открытых выпусков: то же окно, отдельный номер страницы ──────────────────
#     (остаток `TZ` §9.3 п. 6, срез `R7` задачи `T-111`, `ADR-049` поправка 1)

#: Фикстура обязана быть больше окна: на наборе меньше страницы молчаливое усечение неотличимо от
#: полного набора, а именно этот дефект срез и закрывает.
INVITATIONS_EXTRA: Final = 7

#: Номера страниц с кривой формой (`ADR-049` поправка 1 п. 4). Перебор короткий намеренно:
#: проверяется правило `_PAGE_RE` плюс «не меньше единицы», а не фантазия проверки. Пустое значение
#: здесь отсутствует сознательно: «параметра нет» и «параметр пустой» — первое и второе вхождение
#: одного имени (`apps/web/query_params.py`), и это не отказ.
BAD_INVITATION_PAGES: Final = ("0", "-1", "abc", "2,5", "1e3", "000000000000", " 2", "2 ")

#: Строка из 43 знаков алфавита base64url — форма значения ссылки приглашения (`ADR-020` п. 3) и
#: одновременно форма CSRF-токена страницы (`ADR-008`). Токен вычитается из текста до пробы: иначе
#: контроль краснел бы на собственной защите формы, а не на утечке материала допуска.
BASE64URL_RUN_RE: Final = re.compile(r"[A-Za-z0-9_-]{43,}")


def _открытые_выпуски(store: MemoryStore, админ_id: UUID, всего: int) -> tuple[Invitation, ...]:
    """Открытые выпуски поверх окна плюс два закрытых: принятый и отозванный.

    Закрытые заведены не для полноты картинки: без них «Открытых выпусков: N» совпало бы с числом
    строк в таблице, и проверка не отличила бы предикат списка от подсчёта всей таблицы — а это
    ровно тот вопрос, из-за которого счётчик отделён от окна и считает по тому же предикату
    (`ADR-049` поправка 1 п. 2).

    Память порядок по паре (`created_at`, `id`) не воспроизводит: у неё порядок вставки, а отметку
    ставит база. Поэтому офлайн этот помощник годится для «кого показали», а повторяемость окна по
    полным колонкам разбирает живая половина `test_invitations_db.py`.
    """
    открытые: list[Invitation] = []
    for номер in range(всего):
        выпуск = new_invitation(
            created_by=админ_id, role=OPERATOR_ROLE, login=f"op.r7-{номер:03d}", now=FROZEN
        )
        store.add(выпуск.record)
        store.commit()
        открытые.append(выпуск.record)
    принятый = new_invitation(
        created_by=админ_id, role=OPERATOR_ROLE, login="op.r7-used", now=FROZEN
    )
    принятый.record.state = "used"
    принятый.record.used_at = FROZEN
    store.add(принятый.record)
    store.commit()
    отозванный = new_invitation(
        created_by=админ_id, role=OPERATOR_ROLE, login="op.r7-revoked", now=FROZEN
    )
    revoke_invitation(отозванный.record)
    store.add(отозванный.record)
    store.commit()
    return tuple(открытые)


def _без_токенов_страницы(ответ: Response) -> str:
    """Текст страницы без значений CSRF-токена: токен печатается в `<meta>` и подставляется в формы.

    Значение берётся из `<meta name="csrf-token">` и вычитается изо всего текста, а не только из
    тега: токен объявлен один раз, но может встречаться в разметке несколько раз, а проба «на
    странице нет base64url-строки длиной со значение ссылки» обязана искать материал допуска, а не
    защиту формы.
    """
    текст = ответ.text
    for токен in CSRF_META.findall(текст):
        текст = текст.replace(токен, "")
    return текст


def _параметры_адреса(адрес: str) -> dict[str, str]:
    """Параметры адреса перехода: имя → значение, через разбор строки запроса, а не подстрокой.

    Подстрока «page=2» входит в «invitations_page=2»: проверка параметра подстрокой засчитала бы
    окно выпусков окном записей, и потерянное окно одного из списков осталось бы зелёным. Поэтому
    параметры разбираются `parse_qs`, а HTML-сущность `&amp;` разворачивается до разбора: разметка
    экранирует амперсанды, и адрес в разметке — то же значение, что адрес запроса.
    """
    значения = parse_qs(urlparse(unescape(адрес)).query)
    assert all(
        len(значения[имя]) == 1 for имя in значения
    ), f"повторный параметр в переходе раздела: {адрес}"
    return {имя: значения[имя][0] for имя in значения}


def test_список_выпусков_называет_усечение_и_число_страниц(settings: Settings) -> None:
    """Границы набора выпусков названы числами, а окно ограничено размером страницы.

    Раздел печатал до `ACCOUNTS_LIST_LIMIT` выпусков и о потолке молчал: страница из 20 выпусков
    была неотличима от полного набора (`ADR-049` поправка 1 п. 1). Проверяются три независимые
    вещи: окно не больше размера страницы (иначе потолок остался), полное число взято не из числа
    показанных строк (иначе счётчик неотличим от `len(rows)`), и усечение названо в ту сторону, куда
    ещё не смотрели.

    Закрытые выпуски в набор не входят: принятый и отозванный заведены в фикстуре именно затем,
    чтобы «Открытых выпусков: N» не совпало с числом строк таблицы.
    """
    store = MemoryStore()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    всего = ACCOUNTS_PAGE_ROWS + INVITATIONS_EXTRA
    страниц = (всего + ACCOUNTS_PAGE_ROWS - 1) // ACCOUNTS_PAGE_ROWS
    _открытые_выпуски(store, админ.id, всего)

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r7-trunc", client=client)
        ответ = client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
        assert ответ.status_code == 200, ответ.text[:400]

    assert всего != ACCOUNTS_PAGE_ROWS, "фикстура не больше окна — усечение нечем проверять"
    assert страниц == 2, f"фикстура дала {страниц} страниц, ожидалось две"

    _, порядок, _ = invitations_table(ответ.text)
    assert len(порядок) == ACCOUNTS_PAGE_ROWS, (
        f"список выпусков показал {len(порядок)} строк при размере страницы {ACCOUNTS_PAGE_ROWS}: "
        "окно держит не слой — потолок прежний или появился второй"
    )

    строка = page_note_of_table(ответ.text, INVITATIONS_COLUMNS_P6)
    assert (
        f"Показаны выпуски с 1 по {ACCOUNTS_PAGE_ROWS}" in строка
    ), f"границы показанного окна выпусков не названы: {строка}"
    assert (
        f"Открытых выпусков: {всего}" in строка
    ), f"полное число выпусков не названо или названо числом показанных строк: {строка}"
    assert f"Страница 1 из {страниц}" in строка, f"число страниц выпусков не названо: {строка}"
    assert f"размер страницы — {ACCOUNTS_PAGE_ROWS}" in строка, f"размер окна не назван: {строка}"

    # Раздел печатает две строки о границах наборов на одном хуке, и обе обязаны называть одно число
    # окна: второй размер страницы дал бы «20» в двух таблицах с разным смыслом (`ADR-049` п. 4,
    # поправка 1 п. 1). Строки при этом разные — иначе две таблицы описывались бы одним набором.
    assert (
        ответ.text.count(f"размер страницы — {ACCOUNTS_PAGE_ROWS}") == 2
    ), f"размер окна назван не дважды: {PAGE_NOTE_RE.findall(ответ.text)}"
    assert "Записей под фильтр" in _примечание_о_размере(
        ответ
    ), "строка списка записей не отличается от строки выпусков — две строки перепутаны"

    абзац = _абзац(ответ, "Не показано выпусков")
    assert (
        f"Не показано выпусков: {всего - ACCOUNTS_PAGE_ROWS}" in абзац
    ), f"число непросмотренных выпусков не названо: {абзац}"
    assert f"с 2 по {страниц}" in абзац, f"не названо, куда дочитать: {абзац}"
    assert (
        "До показанного окна" not in абзац
    ), f"первая страница сослалась на пройденные страницы: {абзац}"

    # Закрытые выпуски остаются за набором: их нет ни в таблице, ни в числе.
    assert "op.r7-used" not in ответ.text, "принятый выпуск попал в список открытых"
    assert "op.r7-revoked" not in ответ.text, "отозванный выпуск попал в список открытых"


def test_страницы_выпусков_не_теряют_и_не_повторяют_строк(settings: Settings) -> None:
    """Обе страницы дают полный набор без пересечения; повторная выборка той же страницы равна.

    Усечение, названное словами, но теряющее строки, — тот же дефект, что и молчаливый потолок:
    администратор видит «выпусков 27» и не может их посмотреть. Поэтому проверяется объединение
    страниц: ни потери, ни повтора.

    Офлайн равнение порядка той же страницы снимается на памяти (её порядок — порядок вставки), и
    само по себе оно не доказывает полноту порядка в запросе: это держит живая половина
    `test_invitations_db.py`, где выпуски вставляются с одинаковой `created_at`, а обе колонки
    читаются из текста запроса.
    """
    store = MemoryStore()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    всего = ACCOUNTS_PAGE_ROWS + INVITATIONS_EXTRA
    выпуски = _открытые_выпуски(store, админ.id, всего)
    адресаты = {str(record.login) for record in выпуски}
    assert len(адресаты) == всего, "фикстура не даёт разного адресата на каждый выпуск"

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r7-pages", client=client)
        первая = client.get(
            ADMIN_USERS_PATH,
            params={QUERY_INVITATIONS_PAGE: "1"},
            headers=_заголовки(ADMIN_ADDRESS),
        )
        вторая = client.get(
            ADMIN_USERS_PATH,
            params={QUERY_INVITATIONS_PAGE: "2"},
            headers=_заголовки(ADMIN_ADDRESS),
        )
        первая_снова = client.get(
            ADMIN_USERS_PATH,
            params={QUERY_INVITATIONS_PAGE: "1"},
            headers=_заголовки(ADMIN_ADDRESS),
        )

    for ответ in (первая, вторая, первая_снова):
        assert ответ.status_code == 200, ответ.text[:400]

    _, первые, _ = invitations_table(первая.text)
    _, вторые, _ = invitations_table(вторая.text)
    _, те_же_первые, _ = invitations_table(первая_снова.text)

    assert (
        первые == те_же_первые
    ), f"та же страница отдала другой порядок: {первые[:3]} против {те_же_первые[:3]}"
    assert not set(первые) & set(
        вторые
    ), f"страницы пересеклись: {sorted(set(первые) & set(вторые))[:3]}"
    покрыто = set(первые) | set(вторые)
    assert покрыто == адресаты, (
        f"страницы покрывают {len(покрыто)} адресатов из {всего}; потеряно: "
        f"{sorted(адресаты - покрыто)[:5]}"
    )
    assert (
        len(вторые) == всего - ACCOUNTS_PAGE_ROWS
    ), f"вторая страница показала {len(вторые)} строк"

    # Второе направление усечения: на последней странице пройденные строки тоже не показаны.
    абзац = _абзац(вторая, "До показанного окна")
    assert (
        f"До показанного окна: {ACCOUNTS_PAGE_ROWS} выпусков" in абзац
    ), f"пройденная часть набора выпусков не названа: {абзац}"
    assert "с 1 по 1" in абзац, f"не названо, куда вернуться: {абзац}"
    assert (
        "Не показано выпусков" not in абзац
    ), f"последняя страница обещает непросмотренные выпуски: {абзац}"


def test_номер_страницы_выпусков_вне_диапазона_отклоняется_а_строки_не_читаются(
    settings: Settings,
) -> None:
    """Номера, которого нет, нет: отказ с границей, ни одного чтения строк за отказом.

    Отказ по диапазону дорог ровно одним агрегатом у каждого списка: «сколько страниц выпусков»
    знает только `invitations_total` (`ADR-049` поправка 1 п. 2). Проверка различает два отказа —
    «форма числа неправильная» (обращений ноль) и «списка с таким номером нет» (только счётчики), —
    и требует, чтобы при обоих не было напечатано ни одной таблицы и ни одной строки о границах
    набора: набор по отклонённому номеру был бы неправдой, а пустая таблица соврала бы про пустоту.
    """
    store = _СчётчикЧтений()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    всего = ACCOUNTS_PAGE_ROWS + 3
    страниц = (всего + ACCOUNTS_PAGE_ROWS - 1) // ACCOUNTS_PAGE_ROWS
    _открытые_выпуски(store, админ.id, всего)

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r7-range", client=client)
        снимок = dict(store.counts)
        ответ = client.get(
            ADMIN_USERS_PATH,
            params={QUERY_INVITATIONS_PAGE: str(страниц + 1)},
            headers=_заголовки(ADMIN_ADDRESS),
        )
        дельта = {имя: store.counts[имя] - снимок[имя] for имя in store.counts}

    assert ответ.status_code == 400, "страница выпусков вне диапазона принята"
    отказ = _отказ(ответ)
    assert (
        f"Открытых выпусков: {всего}" in отказ
    ), f"полное число выпусков в отказе не названо: {отказ}"
    assert f"Число страниц: {страниц}" in отказ, f"граница диапазона не названа: {отказ}"
    assert (
        f"Номер страницы в адресе — {страниц + 1}" in отказ
    ), f"отклонённый номер не напечатан эхом: {отказ}"
    assert (
        REJECT_PAGE_FORM not in ответ.text
    ), "номер вне диапазона объяснён формой числа — граница не названа"
    assert (
        PAGE_NOTE_RE.findall(ответ.text) == []
    ), "при отказе напечатана строка о границах набора — показ всё-таки выполнен"
    assert (
        EMPTY_INVITATIONS_NOTE not in ответ.text
    ), "отказ печатает «открытых приглашений нет»: отказ и пустота набора — разные вещи"
    assert дельта["pending_invitations"] == 0, f"за отказом список выпусков прочитан: {дельта}"
    assert дельта["accounts"] == 0, f"за отказом прочитан и список записей: {дельта}"
    assert дельта["invitations_total"] == 1, f"отказ знает границу без счётчика выпусков: {дельта}"
    assert (
        дельта["accounts_totals"] == 1
    ), f"счётчик записей прочитан не один раз или не прочитан вовсе: {дельта}"


def test_кривая_форма_номера_страницы_выпусков_не_читает_ничего(settings: Settings) -> None:
    """Нечисловой, нулевой и слишком длинный номер — отказ до всякого обращения к репозиторию.

    Правило формы одно на оба списка (`REJECT_PAGE_FORM` — одна константа): второй текст отказа
    сделал бы один список строгим, а другой — нет (`ADR-049` поправка 1 п. 4). Обращений при этом
    ноль, включая счётчики: страница с таким адресом о наборе не знает ничего и спрашивать о нём не
    должна.
    """
    store = _СчётчикЧтений()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    _открытые_выпуски(store, админ.id, ACCOUNTS_PAGE_ROWS + 3)

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r7-form", client=client)
        for номер, значение in enumerate(BAD_INVITATION_PAGES):
            снимок = dict(store.counts)
            ответ = client.get(
                ADMIN_USERS_PATH,
                params={QUERY_INVITATIONS_PAGE: значение},
                headers=_заголовки(f"203.0.113.{40 + номер}"),
            )
            дельта = {имя: store.counts[имя] - снимок[имя] for имя in store.counts}
            assert ответ.status_code == 400, f"кривый номер {значение!r} принят молча"
            assert REJECT_PAGE_FORM in ответ.text, f"форма номера {значение!r} не названа"
            assert QUERY_INVITATIONS_PAGE in _отказ(
                ответ
            ), f"спорное имя параметра не напечатано эхом при номере {значение!r}"
            assert дельта == dict.fromkeys(
                дельта, 0
            ), f"кривый номер {значение!r} ушёл в репозиторий: {дельта}"


def test_повторный_номер_страницы_выпусков_отклоняется_а_не_сводится_к_одному(
    settings: Settings,
) -> None:
    """Два номера страницы выпусков — отказ, а не «первое» и не «последнее».

    Разбор держит общий слой (`apps/web/query_params.py`), и он один на три параметра раздела
    (`ADR-049` п. 5, поправка 1 п. 4): второй разбор в модуле маршрутов забыл бы либо
    однократность, либо отказ. Проверка требует напечатать эхом спорное имя и оба его значения и не
    ходить в репозиторий вовсе.
    """
    store = _СчётчикЧтений()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    _открытые_выпуски(store, админ.id, ACCOUNTS_PAGE_ROWS + 3)

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r7-repeat", client=client)
        снимок = dict(store.counts)
        ответ = client.get(
            f"{ADMIN_USERS_PATH}?{QUERY_INVITATIONS_PAGE}=1&{QUERY_INVITATIONS_PAGE}=2",
            headers=_заголовки(ADMIN_ADDRESS),
        )
        дельта = {имя: store.counts[имя] - снимок[имя] for имя in store.counts}

    assert ответ.status_code == 400, "повтор параметра принят"
    отказ = _отказ(ответ)
    assert REPEATED_PARAM_REASON in отказ, f"причина отказа не названа: {отказ}"
    assert QUERY_INVITATIONS_PAGE in отказ, "спорное имя параметра не напечатано эхом"
    assert "1" in отказ, f"первое значение не напечатано эхом: {отказ}"
    assert "2" in отказ, f"второе значение не напечатано эхом: {отказ}"
    assert дельта == dict.fromkeys(дельта, 0), f"повторный параметр ушёл в репозиторий: {дельта}"


def test_листание_выпусков_не_добавляет_обращений_и_не_читает_выпуски_построчно(
    settings: Settings,
) -> None:
    """Дельта вызовов одинакова на обеих страницах выпусков и равна дельте страницы записей.

    Стоимость окна выпусков — ровно `invitations_total` (один раз, от номера страницы не зависит)
    плюс одно окно `pending_invitations`; построчного обращения на выпуск быть не может (`ADR-047`
    п. 4, `ADR-049` поправка 1 п. 2). Сравнение идёт тремя `GET`: страница выпусков 1, страница
    выпусков 2 и страница списка записей. Вторая страница не должна стоить дороже первой, а переход
    по выпускам — дороже перехода по записям: иначе смысл листания пропал бы.
    """
    store = _СчётчикЧтений()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    _заполнитель(store, админ.id, ACCOUNTS_PAGE_ROWS + 6)
    _открытые_выпуски(store, админ.id, ACCOUNTS_PAGE_ROWS + INVITATIONS_EXTRA)

    запросы = (
        ("выпуски-1", QUERY_INVITATIONS_PAGE, "1"),
        ("выпуски-2", QUERY_INVITATIONS_PAGE, "2"),
        ("записи-2", QUERY_PAGE, "2"),
    )
    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r7-cost", client=client)
        дельты: dict[str, dict[str, int]] = {}
        for имя, параметр, номер in запросы:
            снимок = dict(store.counts)
            ответ = client.get(
                ADMIN_USERS_PATH,
                params={параметр: номер},
                headers=_заголовки(ADMIN_ADDRESS),
            )
            assert ответ.status_code == 200, ответ.text[:300]
            дельты[имя] = {имя2: store.counts[имя2] - снимок[имя2] for имя2 in store.counts}

    assert (
        дельты["выпуски-1"] == дельты["выпуски-2"]
    ), f"вторая страница выпусков дороже первой: {дельты['выпуски-1']} → {дельты['выпуски-2']}"
    assert (
        дельты["выпуски-1"] == дельты["записи-2"]
    ), f"переход по выпускам дороже перехода по записям: {дельты}"
    окно = дельты["выпуски-1"]
    assert окно["pending_invitations"] == 1, f"список выпусков читается не одним окном: {окно}"
    assert окно["invitations_total"] == 1, f"счётчик выпусков читается не один раз: {окно}"
    построчные = ("user_sessions", "session_of_user", "active_enrollment")
    найдено = {имя: окно[имя] for имя in построчные}
    assert найдено == dict.fromkeys(
        построчные, 0
    ), f"страница читает колонки построчно — это N+1 на списке: {окно}"


def test_переходы_обоих_списков_сохраняют_окно_друг_друга(settings: Settings) -> None:
    """Переход под одной таблицей не сбрасывает окно под другой (`ADR-049` поправка 1 п. 2).

    Раздел печатает два набора переходов с одними и теми же подписями, поэтому «ссылка есть» ничего
    не доказывает: подпись «Следующая страница» под таблицей выпусков, ведущая на третью страницу
    записей, выглядела бы правильным переходом. Проверяется разбиение всех восьми ссылок на два
    набора: каждая обязана нести окно **другого** списка, и наборы не пересекаются.

    Параметры перехода читаются разбором строки запроса (`_параметры_адреса`), а не подстрокой:
    «page=2» входит в «invitations_page=2», и наивная сверка подстрокой приняла бы окно выпусков за
    окно записей — ровно тот дефект, который проверка ищет.
    """
    store = MemoryStore()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    _заполнитель(store, админ.id, 2 * ACCOUNTS_PAGE_ROWS + 5)
    _открытые_выпуски(store, админ.id, 2 * ACCOUNTS_PAGE_ROWS + 3)

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r7-links", client=client)
        ответ = client.get(
            ADMIN_USERS_PATH,
            params={QUERY_PAGE: "2", QUERY_INVITATIONS_PAGE: "2"},
            headers=_заголовки(ADMIN_ADDRESS),
        )
        assert ответ.status_code == 200, ответ.text[:400]

    все_ссылки = _переходы(ответ)
    подписи = (PAGE_LINK_FIRST, PAGE_LINK_PREV, PAGE_LINK_NEXT, PAGE_LINK_LAST)
    переходы = [(метка, адрес) for метка, адрес in все_ссылки if метка in подписи]
    служебные = [(метка, адрес) for метка, адрес in все_ссылки if метка not in подписи]
    assert len(переходы) == 8, (
        f"раздел напечатал {len(переходы)} именованных переходов вместо двух наборов по "
        f"четыре: {переходы}"
    )
    assert len(служебные) == 1, f"ссылок на адрес раздела вне наборов переходов: {служебные}"
    for метка, адрес in служебные:
        параметры = _параметры_адреса(адрес)
        assert (
            параметры.get(QUERY_PAGE) == "2"
        ), f"служебная ссылка «{метка}» потеряла окно записей: {адрес}"
        assert (
            параметры.get(QUERY_INVITATIONS_PAGE) == "2"
        ), f"служебная ссылка «{метка}» потеряла окно выпусков: {адрес}"

    # Переходы списка записей несут окно выпусков (=2), переходы выпусков несут окно записей (=2).
    окно_выпусков = [
        адрес
        for _, адрес in переходы
        if _параметры_адреса(адрес).get(QUERY_INVITATIONS_PAGE) == "2"
    ]
    окно_записей = [
        адрес for _, адрес in переходы if _параметры_адреса(адрес).get(QUERY_PAGE) == "2"
    ]
    assert (
        len(окно_выпусков) == 4
    ), f"переходов, сохранивших окно выпусков, {len(окно_выпусков)} вместо четырёх: {переходы}"
    assert (
        len(окно_записей) == 4
    ), f"переходов, сохранивших окно записей, {len(окно_записей)} вместо четырёх: {переходы}"
    assert not set(окно_выпусков) & set(
        окно_записей
    ), "наборы переходов пересеклись — переход меняет оба окна сразу"
    assert len(окно_выпусков) + len(окно_записей) == len(
        переходы
    ), "есть переход, который не сохранил ни одно окно другого списка"

    вперёд = [адрес for метка, адрес in переходы if метка == PAGE_LINK_NEXT]
    assert len(вперёд) == 2, f"ссылок «Следующая страница» {len(вперёд)}: {вперёд}"
    вперёд_записей = [а for а in вперёд if _параметры_адреса(а).get(QUERY_PAGE) == "3"]
    assert (
        len(вперёд_записей) == 1
    ), f"переходов на третью страницу записей {len(вперёд_записей)}: {вперёд}"
    assert (
        _параметры_адреса(вперёд_записей[0]).get(QUERY_INVITATIONS_PAGE) == "2"
    ), f"переход по записям потерял окно выпусков: {вперёд_записей[0]}"
    вперёд_выпусков = [а for а in вперёд if _параметры_адреса(а).get(QUERY_INVITATIONS_PAGE) == "3"]
    assert (
        len(вперёд_выпусков) == 1
    ), f"переходов на третью страницу выпусков {len(вперёд_выпусков)}: {вперёд}"
    assert (
        _параметры_адреса(вперёд_выпусков[0]).get(QUERY_PAGE) == "2"
    ), f"переход по выпускам потерял окно записей: {вперёд_выпусков[0]}"

    последняя = [адрес for метка, адрес in переходы if метка == PAGE_LINK_LAST]
    assert len(последняя) == 2, f"ссылок «Последняя страница» {len(последняя)}: {последняя}"
    последняя_записей = [а for а in последняя if _параметры_адреса(а).get(QUERY_PAGE) == "3"]
    assert (
        len(последняя_записей) == 1
    ), f"«Последняя страница» записей не ведёт на третью страницу: {последняя}"
    assert (
        _параметры_адреса(последняя_записей[0]).get(QUERY_INVITATIONS_PAGE) == "2"
    ), f"«Последняя страница» записей потеряла окно выпусков: {последняя_записей[0]}"
    последняя_выпусков = [
        а for а in последняя if _параметры_адреса(а).get(QUERY_INVITATIONS_PAGE) == "3"
    ]
    assert (
        len(последняя_выпусков) == 1
    ), f"«Последняя страница» выпусков не ведёт на третью страницу выпусков: {последняя}"
    assert (
        _параметры_адреса(последняя_выпусков[0]).get(QUERY_PAGE) == "2"
    ), f"«Последняя страница» выпусков потеряла окно записей: {последняя_выпусков[0]}"


def test_каркас_печатает_один_переход_на_адрес_раздела_а_раздел_свою_ссылку(
    admin_client: TestClient,
) -> None:
    """Каркас даёт один переход на раздел, раздел — одну служебную ссылку, третья копия красна.

    Раздел администратора старше `nav_base`, и у него уже была ссылка «Обновить раздел» на
    собственный адрес (перечитать раздел после действия). Срезом `nav_base` в шапке добавился
    переход карты разделов (`ADR-053`), поэтому прежнее «ссылок на адрес раздела ровно одна»
    после среза стало бы неправдой, а «сколько угодно» — значило бы, что третья копия перехода
    прошла бы незамеченной (§9.1: у действия обязан быть один явный путь). Проба держит пару:
    одна в шапке, одна в содержимом, ровно две на весь ответ.

    Подпись перехода читается общим реестром `CONSOLE_SECTIONS`, а не литералом файла: переход
    каркаса обязан выходить из того же перечня, который проверяет контракт, — собственная копия
    подписи в разметке раздела это отличие теряет.

    Чего проба не доказывает: что переходы видит человек (за это отвечают CSS и `aria-label`
    каркаса) и что неадминистратор не видит ссылок раздела — их он и правда видит, а отвечает ему
    слой доступа: матрица допусков `tests/contract/test_web_role_matrix.py`.
    """
    ответ = admin_client.get(ADMIN_USERS_PATH, headers=_заголовки(ADMIN_ADDRESS))
    assert ответ.status_code == 200, ответ.text[:400]

    шапка = _область(ответ, HEADER_REGION_RE, "шапка каркаса")
    содержимое = _область(ответ, MAIN_REGION_RE, "содержимое раздела")

    подписи = [секция.label for секция in CONSOLE_SECTIONS if секция.address == ADMIN_USERS_PATH]
    assert len(подписи) == 1, f"в реестре каркаса {len(подписи)} перехода на {ADMIN_USERS_PATH}"

    переходы_каркаса = SECTION_LINK_LABEL_RE.findall(шапка)
    assert переходы_каркаса == подписи, (
        f"каркас печатает переход на адрес раздела иначе: {переходы_каркаса} при подписи "
        f"{подписи} из общего реестра"
    )

    ссылок_раздела = SECTION_LINK_RE.findall(содержимое)
    assert (
        len(ссылок_раздела) == 1
    ), f"ссылок раздела на собственный адрес в содержимом {len(ссылок_раздела)}: {ссылок_раздела}"

    всего = SECTION_LINK_RE.findall(ответ.text)
    assert len(всего) == 2, (
        f"ссылок на адрес раздела по всему ответу {len(всего)} вместо пары «каркас + раздел»: "
        f"{всего}"
    )


def test_переход_назад_ведёт_на_предыдущую_страницу_а_первая_снимает_только_своё_окно(
    settings: Settings,
) -> None:
    """Арифметика переходов: «Предыдущая» — это страница − 1, «Первая» снимает только своё окно.

    Прошлая проверка сверяла, что ссылка сохраняет окно **другого** списка, и на второй странице
    этого хватает: предыдущая страница записей за ней — первая, и параметр на ней не печатается.
    С третьей страницы разница становится видимой: построитель, который под «Предыдущей» печатает
    первую страницу, сохраняет чужое окно и потому выглядит правильной ссылкой. Тот же дефект у
    «Первой» был бы невидим иначе: если она снимает оба окна, администратор теряет и фильтр, и
    набор под другой таблицей, нажимая «в начало» под своей.

    Поэтому здесь проверяются обе половины правила: какой номер печатает «Предыдущая» (он обязан
    быть на единицу меньше текущего, а не единицей) и что «Первая» снимает параметр только своего
    списка, сохраняя окно другого (переходы читаются разбором строки запроса — подстрокой их
    различить нельзя).
    """
    store = MemoryStore()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    записей = 3 * ACCOUNTS_PAGE_ROWS + 5
    выпусков = 3 * ACCOUNTS_PAGE_ROWS + 3
    _заполнитель(store, админ.id, записей)
    _открытые_выпуски(store, админ.id, выпусков)
    страниц = (записей + ACCOUNTS_PAGE_ROWS - 1) // ACCOUNTS_PAGE_ROWS
    страниц_выпусков = (выпусков + ACCOUNTS_PAGE_ROWS - 1) // ACCOUNTS_PAGE_ROWS
    assert (страниц, страниц_выпусков) == (4, 4), (
        f"фикстура перестала давать по четыре страницы у обоих списков: {страниц} и "
        f"{страниц_выпусков} — проверка предыдущей страницы теряет смысл"
    )

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r7-prev", client=client)
        ответ = client.get(
            ADMIN_USERS_PATH,
            params={QUERY_PAGE: "3", QUERY_INVITATIONS_PAGE: "3"},
            headers=_заголовки(ADMIN_ADDRESS),
        )
        assert ответ.status_code == 200, ответ.text[:400]

    подписи = (PAGE_LINK_FIRST, PAGE_LINK_PREV, PAGE_LINK_NEXT, PAGE_LINK_LAST)
    переходы = [(метка, адрес) for метка, адрес in _переходы(ответ) if метка in подписи]
    assert len(переходы) == 8, (
        f"с третьей страницы раздела напечатано {len(переходы)} переходов вместо двух наборов "
        f"по четыре: {переходы}"
    )

    назад = [адрес for метка, адрес in переходы if метка == PAGE_LINK_PREV]
    assert len(назад) == 2, f"ссылок «Предыдущая страница» {len(назад)}: {назад}"
    назад_записей = [
        адрес for адрес in назад if _параметры_адреса(адрес).get(QUERY_INVITATIONS_PAGE) == "3"
    ]
    assert (
        len(назад_записей) == 1
    ), f"ни одна «Предыдущая страница» не сохранила окно выпусков: {назад}"
    assert (
        _параметры_адреса(назад_записей[0]).get(QUERY_PAGE) == "2"
    ), f"«Предыдущая страница» записей ведёт не на вторую страницу: {назад_записей[0]}"
    назад_выпусков = [адрес for адрес in назад if _параметры_адреса(адрес).get(QUERY_PAGE) == "3"]
    assert (
        len(назад_выпусков) == 1
    ), f"ни одна «Предыдущая страница» не сохранила окно записей: {назад}"
    assert _параметры_адреса(назад_выпусков[0]).get(QUERY_INVITATIONS_PAGE) == "2", (
        "«Предыдущая страница» выпусков ведёт не на вторую страницу выпусков — построитель "
        f"под предыдущей печатает первую: {назад_выпусков[0]}"
    )

    вперёд = [адрес for метка, адрес in переходы if метка == PAGE_LINK_NEXT]
    assert len(вперёд) == 2, f"ссылок «Следующая страница» {len(вперёд)}: {вперёд}"
    вперёд_записей = [
        адрес for адрес in вперёд if _параметры_адреса(адрес).get(QUERY_INVITATIONS_PAGE) == "3"
    ]
    assert (
        len(вперёд_записей) == 1
    ), f"ни одна «Следующая страница» не сохранила окно выпусков: {вперёд}"
    assert (
        _параметры_адреса(вперёд_записей[0]).get(QUERY_PAGE) == "4"
    ), f"«Следующая страница» записей ведёт не на четвёртую: {вперёд}"
    вперёд_выпусков = [адрес for адрес in вперёд if _параметры_адреса(адрес).get(QUERY_PAGE) == "3"]
    assert (
        len(вперёд_выпусков) == 1
    ), f"ни одна «Следующая страница» не сохранила окно записей: {вперёд}"
    assert (
        _параметры_адреса(вперёд_выпусков[0]).get(QUERY_INVITATIONS_PAGE) == "4"
    ), f"«Следующая страница» выпусков ведёт не на четвёртую: {вперёд}"

    первая = [адрес for метка, адрес in переходы if метка == PAGE_LINK_FIRST]
    assert len(первая) == 2, f"ссылок «Первая страница» {len(первая)}: {первая}"
    первая_записей = [
        адрес for адрес in первая if _параметры_адреса(адрес).get(QUERY_INVITATIONS_PAGE) == "3"
    ]
    assert len(первая_записей) == 1, f"«Первая страница» записей потеряла окно выпусков: {первая}"
    assert QUERY_PAGE not in _параметры_адреса(
        первая_записей[0]
    ), f"«Первая страница» записей печатает номер вместо чистого адреса: {первая_записей[0]}"
    первая_выпусков = [адрес for адрес in первая if _параметры_адреса(адрес).get(QUERY_PAGE) == "3"]
    assert len(первая_выпусков) == 1, f"«Первая страница» выпусков потеряла окно записей: {первая}"
    assert QUERY_INVITATIONS_PAGE not in _параметры_адреса(
        первая_выпусков[0]
    ), f"«Первая страница» выпусков печатает номер вместо чистого адреса: {первая_выпусков[0]}"


def test_страницы_выпусков_не_печатают_материал_значения_ссылки(settings: Settings) -> None:
    """Ни список, ни его переходы не отдают значение ссылки и её хэш (§8.4, `ADR-020` п. 3).

    Список показывает адресата, роль, срок и состояние — но не материал допуска: значение ссылки
    существует один момент между выпуском и показом администратору (`ADR-020` п. 3), а в таблице
    живёт только SHA-256 от него. Проверка знает и открытые значения, и хэши строк, и вычитает из
    текста токен формы: у него та же длина алфавита, что у значения ссылки, и наивная проба краснела
    бы на собственной защите формы, а не на утечке.
    """
    store = MemoryStore()
    админ = _учётка(store, ADMIN_LOGIN, role="admin")
    всего = ACCOUNTS_PAGE_ROWS + INVITATIONS_EXTRA
    страниц = (всего + ACCOUNTS_PAGE_ROWS - 1) // ACCOUNTS_PAGE_ROWS
    выпуски = _открытые_выпуски(store, админ.id, всего)
    хэши = {str(record.token_hash) for record in выпуски}
    assert len(хэши) == всего, "фикстура не даёт разного хэша на каждый выпуск"
    assert all(len(значение) == 64 for значение in хэши), "хэш не похож на SHA-256 в hex"

    # Значения двух выпусков, которых нет в показанном наборе: проверка обязана искать и их — иначе
    # «на странице нет материала» свелось бы к «на странице нет того, что тест не получал».
    секреты: list[str] = []
    for номер in range(2):
        дополнительный = new_invitation(
            created_by=админ.id,
            role=OPERATOR_ROLE,
            login=f"op.r7-secret-{номер}",
            now=FROZEN,
        )
        секреты.append(дополнительный.secret)
        store.add(дополнительный.record)
        store.commit()
    assert all(
        len(значение) >= 16 for значение in секреты
    ), "значение ссылки не похоже на форму §8.4"

    with build_client(store, settings) as client:
        _сеанс(store, админ.id, device="but-r7-leak", client=client)
        for номер in range(1, страниц + 1):
            ответ = client.get(
                ADMIN_USERS_PATH,
                params={QUERY_INVITATIONS_PAGE: str(номер)},
                headers=_заголовки(ADMIN_ADDRESS),
            )
            assert ответ.status_code == 200, ответ.text[:400]
            текст = _без_токенов_страницы(ответ)
            for хэш in хэши:
                assert хэш not in текст, f"хэш значения ссылки попал на страницу {номер}"
            for значение in секреты:
                assert значение not in текст, f"значение ссылки попало на страницу {номер}"
            assert "token_hash" not in текст, "имена полей схемы печатаются на странице"
            leftovers = BASE64URL_RUN_RE.findall(текст)
            assert leftovers == [], (
                f"на странице {номер} остались base64url-строки длины значения ссылки: "
                f"{leftovers[:3]}"
            )
