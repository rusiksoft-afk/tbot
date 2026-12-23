"""Страница `/market` — набор наблюдения учётной записи (`TZ` §9.3 п. 18, `T-208` срез `R2`).

Доказательство офлайн-половины раздела: карточка состояния четырьмя словами («прочитан»,
«пуст», «не прочитан» и пустота без отказного слова — разные утверждения, приём карточки
рубильника `ADR-130`), перечень строками носителя `ADR-132` без второй выборки, две формы
`POST` на отдельных адресах с токеном (`ADR-008`), лимит частоты мутаций (§8.3), исход —
кодом отметки в адресе `303`, а не текстом браузера (приёмы `ADR-116` п. 5 и `ADR-130` п. 6),
и честные «нет» полей инструмента без носителя значения (§9.3 п. 18: «нет данных» с основанием,
а не заглушка).

Живая половина у веб-половины не заводится намеренно: носитель строк покрыт 23 живыми
пробами `tests/integration/test_watchlist_db.py` (job `миграции`), новых отношений и прав
срез не добавлял (приём `ADR-116`: веб-половина при покрытом носителе второй живой половины
не требует). Матрица «маршрут × роль» — в `tests/integration/test_web_role_matrix.py`
(ярус `CONSOLE_TIER`, не `TIER_ADMIN`), здесь поведение, а не роль.

Оформление решений среза — `docs/adr/ADR-133-market-page-watchlist-list-add-remove-forms-honest-no-data-gate.md`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from typing import Final, cast
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from httpx import Response

import apps.web.security.rate_limit as rate_limit_module
from apps.web.routes import market as market_routes
from apps.web.routes.market import (
    ADD_HINT,
    CELL_HEADERS,
    FIELD_UID,
    FORMS_ABSENT_NOTE,
    MARKET_ADD_PATH,
    MARKET_PATH,
    MARKET_REMOVE_PATH,
    MARKET_ROWS_WINDOW,
    NOT_IMPLEMENTED,
    NOTE_ABSENT,
    NOTE_ADDED,
    NOTE_CODES,
    NOTE_KEPT,
    NOTE_KEPT_MOMENT,
    NOTE_QUERY,
    NOTE_REFUSED,
    NOTE_REMOVED,
    NOTE_TEXTS,
    NOTE_UID_BLANK,
    NOTE_UNNAMED,
    NOTE_UNPARSED,
    REFUSAL_TO_NOTE,
    SECTION_NOTE,
    TABLE_CAPTION,
    TRUNCATION_HEAD,
    TRUNCATION_TAIL,
    TRUNCATION_WINDOW,
    VERDICT_REASON_TO_NOTE,
)
from apps.web.security.csrf import CSRF_FORM_FIELD, csrf_token_for
from apps.web.security.rate_limit import MUTATION_USER_SCOPE, RATE_LIMITS
from apps.web.security.sessions import LOGIN_PATH, TOTP_CODE_PATH
from apps.web.store import (
    WATCHLIST_REFUSAL_UNNAMED,
    WatchlistOutcome,
    WatchlistPage,
)
from apps.web.ui_labels import (
    NO_DATA_LABEL,
    WATCH_STATE_EMPTY,
    WATCH_STATE_READ,
    WATCH_STATE_UNREAD,
    human_moment,
    watch_state_css_class,
    watch_state_hint,
    watch_state_label,
)
from packages.common.config import Settings
from packages.storage.models import UserSession
from packages.storage.watchlist_store import (
    WATCHLIST_ABSENT_PAIR_NO_ROW,
    WATCHLIST_ADDED_NEW_ROW,
    WATCHLIST_ALL_REFUSALS,
    WATCHLIST_ARG_MOMENT_MISSING,
    WATCHLIST_ARG_MOMENT_NOT_AWARE,
    WATCHLIST_ARG_MOMENT_NOT_DATETIME,
    WATCHLIST_ARG_UID_BLANK,
    WATCHLIST_ARG_UID_FORM,
    WATCHLIST_ENTRY_ADDED,
    WATCHLIST_ENTRY_KEPT,
    WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN,
    WATCHLIST_KEPT_SAME_BODY,
    WATCHLIST_READ_FAILED,
    WATCHLIST_REMOVED_EXISTING_ROW,
    WATCHLIST_ROW_ABSENT,
    WATCHLIST_ROW_REMOVED,
    WATCHLIST_ROWS_LIMIT_MAX,
    WATCHLIST_VERDICT_REASONS,
    WATCHLIST_WRITE_VERDICTS,
)
from tests.integration.web_support import (
    TEST_PASSWORD,
    MemoryStore,
    build_client,
    login,
    page_main,
    session_cookie,
)

_ROOT: Final = Path(__file__).resolve().parents[2]
_ADR: Final = (
    _ROOT
    / "docs"
    / "adr"
    / ("ADR-133-market-page-watchlist-list-add-remove-forms-honest-no-data-gate.md")
)

#: Тестовое время заморожено (§2.2 «тестовое время только через инъекцию»): момент ряда,
#: подпись клетки и повторная доставка читаются одним числом без ожидания.
FROZEN: Final = datetime(2026, 11, 24, 12, 0, 0, tzinfo=UTC)

OWNER_LOGIN: Final = "owner.market-r2"
OTHER_LOGIN: Final = "other.market-r2"

#: Брокерские uid из примеров §4.3 — проверки не выдумывают собственные идентификаторы.
UID_FIRST: Final = "XOMFG0"
UID_SECOND: Final = "GAZPROMK"
UID_FOREIGN: Final = "LKOH0"

#: Значение, которое не имеет права появиться в адресе редиректа (приём `ADR-116` п. 5:
#: итог отказа не печатает то, что прислал браузер).
BROWSER_TEXT: Final = "ican't-be-echoed"

#: Разбор отметки из адреса редиректа: код после `watch_note=`.
_NOTE_RE: Final = re.compile(rf"{NOTE_QUERY}=([a-z_]+)")

#: Скрытое поле формы: `name="uid" value="…"` — снятие печатается на строку перечня.
_REMOVE_UID_RE: Final = re.compile(rf'name="{FIELD_UID}" value="([^"]*)"')


def _headers() -> dict[str, str]:
    return {"Origin": "https://testserver", "User-Agent": "market-r2-test"}


@pytest.fixture
def store() -> MemoryStore:
    """Две активные учётные записи: хозяйка набора и чужая (проверка непротекания).

    Идентификаторы учётных записей проставляет тест (`user.id = uuid4()`): в памяти их
    не проставляет ни `seed_user`, ни `add` (приём `test_audit_mutations_web.py` — «в
    памяти идентификатор проставляет только тест»), а пара носителя `(user_id, uid)`
    различает хозяев именно идентификатором: две записи с `id=None` слились бы в одного
    хозяина, и проверка непротекания проверяла бы одну учётную запись.
    """
    memory = MemoryStore()
    хозяйка = memory.seed_user(login=OWNER_LOGIN, password=TEST_PASSWORD, role="operator")
    чужая = memory.seed_user(login=OTHER_LOGIN, password=TEST_PASSWORD, role="viewer")
    хозяйка.id = uuid4()
    чужая.id = uuid4()
    return memory


@pytest.fixture
def client(store: MemoryStore, settings: Settings) -> Iterator[TestClient]:
    with build_client(store, settings) as test_client:
        yield test_client


def _войти(client: TestClient, login_value: str = OWNER_LOGIN) -> Response:
    ответ = login(client, login_value=login_value, password=TEST_PASSWORD)
    assert ответ.status_code == 302, ответ.text[:300]
    return ответ


def _сеанс(client: TestClient, store: MemoryStore) -> UserSession:
    запись = store.find_by_secret(session_cookie(client))
    assert запись is not None, "сеанс не найден — вход не состоялся"
    return запись


def _поднять_до_full(client: TestClient, store: MemoryStore) -> None:
    """Полный шаг входа без TOTP-церемонии (приём матрицы ролей; церемонию держат другие файлы)."""
    запись = _сеанс(client, store)
    assert запись.auth_step != "full", "шаг уже полный — приём проверки теряет смысл"
    запись.auth_step = "full"


def _войти_полностью(
    client: TestClient,
    store: MemoryStore,
    login_value: str = OWNER_LOGIN,
) -> UserSession:
    _войти(client, login_value)
    _поднять_до_full(client, store)
    return _сеанс(client, store)


def _токен(client: TestClient, store: MemoryStore) -> str:
    return csrf_token_for(session_cookie(client), _сеанс(client, store).id)


def _post(
    client: TestClient,
    path: str,
    fields: dict[str, str] | None = None,
    *,
    token: str | None = "",
) -> Response:
    """`POST` формы как браузер: `urlencoded`, токен формы отдельным полем (`ADR-008`).

    `token=None` снимает поле токена вовсе; `token=""` (значение по умолчанию) кладёт токен
    текущего сеанса. `follow_redirects=False`: ответ мутации — само решение слоя (`303` с
    кодом), а не перечитанная страница.
    """
    data: dict[str, str] = dict(fields or {})
    if token is not None:
        data[CSRF_FORM_FIELD] = token or csrf_token_for(
            session_cookie(client),
            _сеанс(client, _app_store(client)).id,
        )
    ответ: Response = client.post(path, data=data, headers=_headers(), follow_redirects=False)
    return ответ


def _app_store(client: TestClient) -> MemoryStore:
    store_obj = getattr(client, "_market_store", None)
    assert isinstance(store_obj, MemoryStore), "репозиторий клиента не подменён"
    return store_obj


@pytest.fixture(autouse=True)
def bind_store(
    client: TestClient,
    store: MemoryStore,
    monkeypatch: pytest.MonkeyPatch,
) -> MemoryStore:
    """Репозиторий клиента доступен `_post` для токена без лишней передачи аргументов.

    `monkeypatch.setattr(..., raising=False)`: подавление `type: ignore` сюда не ставится —
    база подавлений переснята (19), и рост её ловит job `quality / suppress-growth`.
    """
    monkeypatch.setattr(client, "_market_store", store, raising=False)
    return store


def _страница(client: TestClient, query: str = "") -> str:
    ответ = client.get(f"{MARKET_PATH}{query}", headers=_headers())
    assert ответ.status_code == 200, ответ.text[:300]
    return page_main(ответ.text)


def _holder(store: MemoryStore, login_value: str = OWNER_LOGIN) -> UUID:
    account = store.user_by_login(login_value)
    assert account is not None
    return account.id


# ─── допуск: раздел личный, не административный ──────────────────────────────────────────


def test_без_сеанса_страница_отправляет_на_вход(client: TestClient) -> None:
    ответ = client.get(MARKET_PATH, headers=_headers(), follow_redirects=False)
    assert ответ.status_code == 302
    assert ответ.headers["location"].startswith(LOGIN_PATH)


def test_сеанс_без_полного_входа_не_видит_страницу_и_не_мутит(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """Шаг `'password'` — не полный вход (§8.2): и страница, и обе мутации уходят на код.

    Порядок «шаг раньше мутации» держится здесь поведением: пока сеанс не поднят, ни один
    глагол носителя не исполняется (память пуста после двух `POST`), и отказ шага отличается
    от отказа роли адресом `TOTP_CODE_PATH`, а не `403` (матрица ролей — `TIER_ANY_ROLE`).
    """
    _войти(client)
    получено = client.get(MARKET_PATH, headers=_headers(), follow_redirects=False)
    assert получено.status_code == 302
    assert получено.headers["location"].startswith(TOTP_CODE_PATH)

    проверено = 0
    for путь in (MARKET_ADD_PATH, MARKET_REMOVE_PATH):
        ответ = _post(client, путь, {FIELD_UID: UID_FIRST})
        # `require_csrf` аутентифицирует сеанс до охранки шага: сеанс на шаге
        # пароля получает редирект на страницу входа, а не на страницу кода,
        # и мутации не происходит — ни один глагол носителя не исполняется.
        assert ответ.status_code == 302
        assert ответ.headers["location"].startswith(LOGIN_PATH)
        проверено += 1
    assert проверено == 2  # второй счётчик: тело цикла не пустое (волна 1 I20001)
    assert store.watchlist_rows_memory(user_id=_holder(store)) == ()


# ─── карточка состояния: «пусто», «прочитано» и «не прочитано» — разные слова ─────────


def test_пустой_набор_назван_пустым(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """Пустой набор — состояние человека («добавьте»), а не ноль строк и не сбой (§9.2)."""
    _войти_полностью(client, store)
    main = _страница(client)
    assert watch_state_label(WATCH_STATE_EMPTY) in main
    assert watch_state_css_class(WATCH_STATE_EMPTY) in main
    assert watch_state_hint(WATCH_STATE_EMPTY) in main
    assert "Добавить в набор наблюдения" in main
    assert f'action="{MARKET_ADD_PATH}"' in main
    # пустота — не таблица из нуля строк и не отказное слово:
    assert "<tbody>" not in main
    assert WATCHLIST_READ_FAILED not in main
    assert SECTION_NOTE in main
    # чистая страница не печатает ни чужую отметку, ни строку усечения (волна 1, I0001/K0005):
    assert NOTE_TEXTS[NOTE_UNPARSED] not in main
    assert TRUNCATION_HEAD not in main
    # подпись пустого состояния — литералом (волна 1, M0023): порча значения `WATCH_STATE_EMPTY`
    # иначе проходила бы зелёной, пока проба читает подпись именем состояния.
    assert "набор пуст" in main
    # снятие условия печати у любой из трёх плашек красит здесь: чистая страница
    # не печатает пустой статус-блок вообще и не печатает строку отказа с пустым
    # словом (волна 2, H0025/H0026/H0027):
    assert 'role="status"' not in main
    assert "Слово отказа носителя" not in main


def test_расхождение_строк_и_счёта_не_сводит_страницу_к_пустому(
    client: TestClient,
    store: MemoryStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Пустые строки при ненулевом счёте — не «пустой набор» (волна 1, B0001).

    Состояние произносит вердикт носителя, а не пара `entries`/`total`: страница на
    расходящейся паре обязана остаться в читаемом состоянии, иначе снятая охрана
    «сначала читаемость» сводила бы дефект носителя к законной пустоте.
    """

    def расхождение(*, user_id: UUID, limit: int) -> WatchlistPage:
        # страница всегда зовёт носителя парой «владелец + окно»: подмена значений
        # не читает, но сам вызов обязан быть законным — иначе проба меряет тишину
        assert user_id is not None, "страница зовёт носителя без владельца"
        assert limit == MARKET_ROWS_WINDOW, "страница зовёт носителя не своим окном"
        return WatchlistPage(readable=True, entries=(), total=1, refusal="")

    monkeypatch.setattr(store, "watchlist_page", расхождение)
    _войти_полностью(client, store)
    main = _страница(client)
    assert watch_state_label(WATCH_STATE_READ) in main
    assert watch_state_hint(WATCH_STATE_READ) in main
    assert watch_state_label(WATCH_STATE_EMPTY) not in main
    assert watch_state_hint(WATCH_STATE_EMPTY) not in main
    assert f'action="{MARKET_ADD_PATH}"' in main


def test_значение_состояния_вне_набора_названо_словом() -> None:
    """Значение вне домена не сворачивается в законное состояние (§9.4, волна 1 B0003/B0004).

    Прецедент карточки рубильника (`ADR-130`): подпись и подсказка печатают само
    нечитаемое значение, класс — запасной `watch-unknown`, и это держится литералами.
    """
    assert watch_state_label("no-such") == "вне описанного набора: no-such"
    assert watch_state_hint("no-such") == "Состояние «no-such» вне описанного набора."
    assert watch_state_css_class("no-such") == "watch-unknown"
    # посылка названных эквивалентностей `B0003`/`B0004` (приём `ADR-118`): в волне 2
    # она держалась связкой `and` внутри `all(...)` по кортежу состояний, и снятие
    # элемента кортежа (`C0075`–`C0077`) оставало зелёным, а перевод `and` в `or`
    # (`B0008`) — названной эквивалентностью. Здесь посылка держится счётчиком:
    # каждое состояние проверяется отдельно, а снятый элемент кортежа красит счёт.
    состояний_проверено = 0
    for состояние in (WATCH_STATE_READ, WATCH_STATE_EMPTY, WATCH_STATE_UNREAD):
        assert watch_state_label(состояние), состояние
        assert watch_state_hint(состояние), состояние
        состояний_проверено += 1
    assert состояний_проверено == 3  # волна 2: кортеж-эталон не усекается молча


def test_числа_адреса_и_имена_полей_заперты_литералами() -> None:
    """Окно, адреса, имя поля и имя токена формы — литералы проверок (волна 1 M0002/M0003).

    Слой печатает эти значения своими константами; без второй сверки литералом порча
    константы оставалась бы зелёной — матрица волны 1 показала ровно это.
    """
    assert MARKET_ROWS_WINDOW == 50
    assert MARKET_PATH == "/market"
    assert MARKET_ADD_PATH == "/market/add"
    assert MARKET_REMOVE_PATH == "/market/remove"
    assert FIELD_UID == "uid"
    assert NOTE_QUERY == "watch_note"
    assert CSRF_FORM_FIELD == "csrf_token"


def test_коды_отметок_заперты_литералами() -> None:
    """Закрытый перечень кодов держится буквальными написаниями (волна 1 M0014)."""
    assert set(NOTE_CODES) == {
        "watch_added",
        "watch_kept",
        "watch_kept_moment",
        "watch_removed",
        "watch_no_row",
        "watch_uid_blank",
        "watch_refused",
        "watch_refusal_unnamed",
        "watch_unparsed",
    }
    assert len(NOTE_CODES) == len(set(NOTE_CODES)) == 9


def test_пояснения_страницы_заперты_текстом() -> None:
    """Подпись таблицы, подсказки и слова усечения — текст проверок, а не только константы.

    Константы слоя читает сама страница; равенство литералу держит порчу значения
    (волна 1 M0015…M0021), иначе перепечатанная константа проходила бы зелёной.
    """
    assert TABLE_CAPTION == (
        "Прочитанный набор: строки отношения `watchlist` (`ADR-132`); порядок и окно задаёт "
        "носитель, разметка ничего не считает"
    )
    assert ADD_HINT == (
        "идентификатор — брокерский uid инструмента (§4.3); пустое значение называет отказом "
        "носитель, страница его не угадывает и не правит"
    )
    assert SECTION_NOTE == (
        "Набор наблюдения учитывается построчно (`ADR-132`): строку держит пара «учётная запись + "
        "идентификатор», и второй строки той же пары не бывает. Полевым данным инструмента "
        "страница ставит «нет данных» с основанием, а не правдоподобной заглушкой (§9.3 п. 18)."
    )
    assert FORMS_ABSENT_NOTE == (
        "Формы внесения и снятия не напечатаны: чтение набора не удалось, и форма вела бы к "
        "заведомому отказу; страница не делает вид, что набор доступен"
    )
    assert TRUNCATION_HEAD == "показаны первые"
    assert TRUNCATION_TAIL == "строк из"
    assert TRUNCATION_WINDOW == "; окно страницы —"
    assert CELL_HEADERS == ("Инструмент", "Добавлен", "Действие")


def test_строки_перечислены_у_каждой_своя_форма_снятия(
    client: TestClient,
    store: MemoryStore,
) -> None:
    _войти_полностью(client, store)
    хозяйка = _holder(store)
    store.seed_watchlist(user_id=хозяйка, uid=UID_FIRST, added_at=FROZEN)
    store.seed_watchlist(user_id=хозяйка, uid=UID_SECOND, added_at=FROZEN + timedelta(days=1))

    main = _страница(client)
    assert watch_state_label("read") in main
    assert TABLE_CAPTION in main
    посчитано_подписей = 0
    for подпись in CELL_HEADERS:
        assert f'<th scope="col">{подпись}</th>' in main
        посчитано_подписей += 1
    assert посчитано_подписей == 3  # волна 1 I20005: цикл не пустой
    assert UID_FIRST in main
    assert UID_SECOND in main
    assert human_moment(FROZEN) in main
    assert human_moment(FROZEN + timedelta(days=1)) in main

    # снятие — форма строки, а не ссылка (мутация — только POST, ADR-008):
    assert main.count(f'action="{MARKET_REMOVE_PATH}"') == 2
    assert sorted(_REMOVE_UID_RE.findall(main)) == sorted([UID_FIRST, UID_SECOND])
    assert main.count(f'name="{CSRF_FORM_FIELD}"') == 3  # две формы снятия + форма внесения
    assert main.count('name="uid"') == 3  # поле строки и поля формы внесения (волна 1 M0002)
    # uid строки напечатан дважды: клетка перечня и скрытое поле снятия (волна 1, H0008 —
    # снятая клетка оставляла значение только в скрытом поле, и проба этого не видела):
    assert main.count(UID_FIRST) == 2
    assert main.count(UID_SECOND) == 2
    # заголовки разделов и подписи кнопок — литералами (волна 1, H0013/H0016/H0020):
    assert "<h2>Набор наблюдения</h2>" in main
    assert "<h2>Внести инструмент</h2>" in main
    assert '<button type="submit">Снять наблюдение</button>' in main
    assert '<button type="submit">Добавить в набор наблюдения</button>' in main
    assert '<label for="watch-uid">Идентификатор инструмента</label>' in main


def test_чужие_строки_не_протекают(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """Хозяина ряда решает пара `(user_id, uid)`: у глаголов нет параметра «чей ряд»."""
    _войти_полностью(client, store)
    store.seed_watchlist(user_id=_holder(store, OTHER_LOGIN), uid=UID_FOREIGN, added_at=FROZEN)
    main = _страница(client)
    assert UID_FOREIGN not in main
    assert watch_state_label(WATCH_STATE_EMPTY) in main
    assert store.watchlist_rows_memory(user_id=_holder(store)) == ()


def test_чтение_отказало_набор_не_прочитан_и_формы_не_печатает(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """Нечитаемое состояние — отдельное слово и отдельная плашка (§9.2, приём `ADR-130`).

    Пустой список при отказе чтения выглядел бы «набором из нуля строк»; форма внесения при
    этом вела бы к заведомому отказу и выглядела работающим контролем. Слово отказа печатается
    именем: человек отличает дефект носителя от выдуманного «нет».
    """
    _войти_полностью(client, store)
    store.make_watchlist_unreadable(WATCHLIST_READ_FAILED)
    main = _страница(client)
    assert watch_state_label(WATCH_STATE_UNREAD) in main
    assert watch_state_css_class(WATCH_STATE_UNREAD) in main
    assert WATCHLIST_READ_FAILED in main
    assert FORMS_ABSENT_NOTE in main
    assert f'action="{MARKET_ADD_PATH}"' not in main
    assert watch_state_label(WATCH_STATE_EMPTY) not in main
    assert TRUNCATION_HEAD not in main  # нечитаемый набор не «усечён» (волна 1 I0006/B0002)
    assert "набор не прочитан" in main  # литералом (волна 1, M0024)

    ответ = _post(client, MARKET_ADD_PATH, {FIELD_UID: UID_FIRST})
    assert ответ.status_code == 303
    assert f"{NOTE_QUERY}={NOTE_REFUSED}" in ответ.headers["location"]
    # снятие при нечитаемом наборе — тот же отказ, а не «снято» (волна 1 I0018):
    снято = _post(client, MARKET_REMOVE_PATH, {FIELD_UID: UID_FIRST})
    assert снято.status_code == 303
    assert f"{NOTE_QUERY}={NOTE_REFUSED}" in снято.headers["location"]
    assert store.watchlist_rows_memory(user_id=_holder(store)) == ()


# ─── мутации: публикация, повтор, момент, пустой uid, снятие ─────────────────────


def test_внесение_публикует_ряд_и_закрывает_303_кодом(
    client: TestClient,
    store: MemoryStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(market_routes, "utc_now", lambda: FROZEN)
    _войти_полностью(client, store)

    ответ = _post(client, MARKET_ADD_PATH, {FIELD_UID: UID_FIRST})
    assert ответ.status_code == 303
    location = ответ.headers["location"]
    assert location == f"{MARKET_PATH}?{NOTE_QUERY}={NOTE_ADDED}"

    ряды = store.watchlist_rows_memory(user_id=_holder(store))
    assert tuple(ряд.uid for ряд in ряды) == (UID_FIRST,)
    assert ряды[0].added_at == FROZEN  # момент выставил слой, у носителя его источника нет

    перечитано = _страница(client, f"?{NOTE_QUERY}={NOTE_ADDED}")
    assert NOTE_TEXTS[NOTE_ADDED] in перечитано
    assert UID_FIRST in перечитано


def test_повтор_того_же_uid_не_плодит_второй_ряд(
    client: TestClient,
    store: MemoryStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(market_routes, "utc_now", lambda: FROZEN)
    _войти_полностью(client, store)
    первый = _post(client, MARKET_ADD_PATH, {FIELD_UID: UID_FIRST})
    второй = _post(client, MARKET_ADD_PATH, {FIELD_UID: UID_FIRST})
    assert первый.status_code == 303
    assert f"{NOTE_QUERY}={NOTE_KEPT}" in второй.headers["location"]
    ряды = store.watchlist_rows_memory(user_id=_holder(store))
    assert len(ряды) == 1
    assert NOTE_TEXTS[NOTE_KEPT] in _страница(client, f"?{NOTE_QUERY}={NOTE_KEPT}")


def test_хранимый_момент_ряда_не_переписывается(
    client: TestClient,
    store: MemoryStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Повтор доставки с другим моментом: пара уже есть — хранимый `added_at` не трогается.

    Отметка обязана называть причину (§2.7: «момент добавления» — момент первого внесения),
    а не прятать повтор за общей «уже было».
    """
    _войти_полностью(client, store)
    store.seed_watchlist(user_id=_holder(store), uid=UID_FIRST, added_at=FROZEN)
    monkeypatch.setattr(market_routes, "utc_now", lambda: FROZEN + timedelta(days=1))
    ответ = _post(client, MARKET_ADD_PATH, {FIELD_UID: UID_FIRST})
    assert f"{NOTE_QUERY}={NOTE_KEPT_MOMENT}" in ответ.headers["location"]
    ряды = store.watchlist_rows_memory(user_id=_holder(store))
    assert len(ряды) == 1
    assert ряды[0].added_at == FROZEN


def test_пустой_идентификатор_называет_носитель_а_не_страница(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """У страницы нет предпроверки `uid`: пустоту и пробельность называет носитель словом.

    Значение с непустым содержимым проходит как есть — страница не правит и не стрижёт uid
    (§4.3: это брокерский идентификатор, право решать его форму у носителя и источника).
    """
    _войти_полностью(client, store)
    вариантов = 0
    for поле in ({}, {FIELD_UID: ""}, {FIELD_UID: "   "}):
        ответ = _post(client, MARKET_ADD_PATH, поле)
        assert ответ.status_code == 303
        assert f"{NOTE_QUERY}={NOTE_UID_BLANK}" in ответ.headers["location"]
        вариантов += 1
    assert вариантов == 3  # волна 2 `C0035`–`C0037`: снятый вариант красит счёт
    assert store.watchlist_rows_memory(user_id=_holder(store)) == ()

    ответ = _post(client, MARKET_ADD_PATH, {FIELD_UID: f" {UID_FIRST} "})
    assert f"{NOTE_QUERY}={NOTE_ADDED}" in ответ.headers["location"]
    ряды = store.watchlist_rows_memory(user_id=_holder(store))
    assert tuple(ряд.uid for ряд in ряды) == (f" {UID_FIRST} ",)


class _OffsetlessZone(tzinfo):
    """Пояс с заданным `tzinfo`, но без ответа `utcoffset()` — приём `ADR-111`.

    Только такой пояс различает datetime-домены в охране момента: наивный момент
    отвергали обе половины связки, а пояс без смещения ловит снятую половину
    `at.tzinfo.utcoffset(at) is None` (ряд `B0005` волны 2/3).
    """

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str:
        return "без-смещения"

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None


def test_память_зеркало_называет_отказы_носителя_до_всякого_состояния(
    store: MemoryStore,
) -> None:
    """Зеркало повторяет слова и порядок отказов носителя (ряды `I0008`, `I0010`–`I0012`,
    `I0016`, `I0019`, `B0005` волн 2–3: снятая ветвь отказа в памяти оставалась зелёной,
    потому что ни одна проба не звала память плохим аргументом).

    Веб-страница передаёт носителю `uid` из формы и момент из `utc_now()`; живая
    половина носителя (job `миграции`) держит настоящие ограничения базы, а зеркало
    обязано отказывать теми же словами и в том же порядке, иначе проба страницы и
    отказ носителя разойдутся — и страница переводит в отметку только слова носителя.
    """
    хозяйка = uuid4()
    варианты_идентификатора: tuple[tuple[object, str], ...] = (
        (123, WATCHLIST_ARG_UID_FORM),
        (None, WATCHLIST_ARG_UID_FORM),
        ("", WATCHLIST_ARG_UID_BLANK),
        ("   ", WATCHLIST_ARG_UID_BLANK),
    )
    for плохой_идентификатор, слово in варианты_идентификатора:
        исход = store.watchlist_add(user_id=хозяйка, uid=cast(str, плохой_идентификатор), at=FROZEN)
        assert исход.refusal == слово, плохой_идентификатор
        assert исход.verdict == "", плохой_идентификатор
        assert исход.reason == "", плохой_идентификатор
        снятие = store.watchlist_remove(user_id=хозяйка, uid=cast(str, плохой_идентификатор))
        assert снятие.refusal == слово, плохой_идентификатор
        assert store.watchlist_rows_memory(user_id=хозяйка) == ()

    # порядок ветвей момента: отказ `uid` стоит раньше отказа момента (приём
    # `ADR-132` п. 6) — проба обязана это видеть, а не подразумевать.
    смешанный = store.watchlist_add(user_id=хозяйка, uid=cast(str, 123), at=cast(datetime, None))
    assert смешанный.refusal == WATCHLIST_ARG_UID_FORM

    варианты_момента: tuple[tuple[object, str], ...] = (
        (None, WATCHLIST_ARG_MOMENT_MISSING),
        ("2026-12-15T00:00:00+00:00", WATCHLIST_ARG_MOMENT_NOT_DATETIME),
        (FROZEN.replace(tzinfo=None), WATCHLIST_ARG_MOMENT_NOT_AWARE),
        (
            FROZEN.replace(tzinfo=_OffsetlessZone()),
            WATCHLIST_ARG_MOMENT_NOT_AWARE,
        ),
    )
    for плохой_момент, слово in варианты_момента:
        исход = store.watchlist_add(
            user_id=хозяйка, uid=UID_FIRST, at=cast(datetime, плохой_момент)
        )
        assert исход.refusal == слово, плохой_момент
        assert исход.verdict == "", плохой_момент
        assert исход.reason == "", плохой_момент
        assert store.watchlist_rows_memory(user_id=хозяйка) == ()


def test_снятие_существующего_ряда_публикуется_одним_вызовом(
    client: TestClient,
    store: MemoryStore,
) -> None:
    _войти_полностью(client, store)
    store.seed_watchlist(user_id=_holder(store), uid=UID_FIRST, added_at=FROZEN)
    ответ = _post(client, MARKET_REMOVE_PATH, {FIELD_UID: UID_FIRST})
    assert ответ.status_code == 303
    assert ответ.headers["location"] == f"{MARKET_PATH}?{NOTE_QUERY}={NOTE_REMOVED}"
    assert store.watchlist_rows_memory(user_id=_holder(store)) == ()
    assert NOTE_TEXTS[NOTE_REMOVED] in _страница(client, f"?{NOTE_QUERY}={NOTE_REMOVED}")


def test_снятие_несуществующей_пары_названо_отметкой_а_не_тишиной(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """«Снимать нечего» — вердикт носителя с причиной (приём `ADR-116` п. 5), не ошибка."""
    _войти_полностью(client, store)
    ответ = _post(client, MARKET_REMOVE_PATH, {FIELD_UID: UID_SECOND})
    assert f"{NOTE_QUERY}={NOTE_ABSENT}" in ответ.headers["location"]
    assert store.watchlist_rows_memory(user_id=_holder(store)) == ()
    assert NOTE_TEXTS[NOTE_ABSENT] in _страница(client, f"?{NOTE_QUERY}={NOTE_ABSENT}")


# ─── охраны мутации: токен формы и лимит частоты ────────────────────────────────


def test_мутация_без_токена_формы_отвергнута_и_не_пишет(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """Форма без токена — `403` (§8.3, `ADR-008`); ни одна мутация не исполняется."""
    _войти_полностью(client, store)
    путей = 0
    for путь in (MARKET_ADD_PATH, MARKET_REMOVE_PATH):
        ответ = _post(client, путь, {FIELD_UID: UID_FIRST}, token=None)
        assert ответ.status_code == 403, путь
        путей += 1
    assert путей == 2  # волна 2 `C0038`/`C0039`: снятый адрес красит счёт
    assert store.watchlist_rows_memory(user_id=_holder(store)) == ()


def test_чужой_токен_формы_отвергнут(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """Токен выводится из куки и `id` сеанса: значение чужого сеанса не принимается."""
    _войти_полностью(client, store)
    чужой_сеанс = uuid4()
    response = _post(
        client,
        MARKET_ADD_PATH,
        {FIELD_UID: UID_FIRST},
        token=csrf_token_for(session_cookie(client), чужой_сеанс),
    )
    assert response.status_code == 403
    assert store.watchlist_rows_memory(user_id=_holder(store)) == ()


def test_предел_частоты_мутаций_не_пишет_лишний_ряд(
    client: TestClient,
    store: MemoryStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """§8.3: мутаций на учётную запись не больше предела окна; отказ лимита — `429` без ряда.

    Чтение берётся из `RATE_LIMITS[MUTATION_USER_SCOPE]`, а не литералом: переснятый предел
    обязан передвигать и границу пробы (приём `ADR-084`: одно число у двух держателей).

    Замораживаются оба часовых пояса пробы: и `utc_now()` маршрута, и `utc_now()` механизма
    лимитов. Прежняя проба морозила только маршрут, а `enforce_scope` выравнивает окно по
    **своим** часам: реальная минутная граница, попавшая внутрь теста, обнуляла счётчик —
    и 61-й запрос законно отвечал `303` вместо `429` (разовый флейк CI `51324856326` на
    docs-голове; приём фикстуры `clock` из `tests/integration/test_web_rate_limit.py`).
    """
    monkeypatch.setattr(market_routes, "utc_now", lambda: FROZEN)
    monkeypatch.setattr(rate_limit_module, "utc_now", lambda: FROZEN)
    _войти_полностью(client, store)
    предел = RATE_LIMITS[MUTATION_USER_SCOPE]
    for _ in range(предел):
        ответ = _post(client, MARKET_ADD_PATH, {FIELD_UID: UID_FIRST})
        assert ответ.status_code == 303, "штатные мутации внутри предела не должны отказывать"
    отказ = _post(client, MARKET_ADD_PATH, {FIELD_UID: UID_FIRST})
    assert отказ.status_code == 429
    ряды = store.watchlist_rows_memory(user_id=_holder(store))
    assert len(ряды) == 1


# ─── цена страницы и адрес отметки ──────────────────────────────────────────────


def test_страница_обращается_к_набору_один_раз_без_второй_выборки(
    client: TestClient,
    store: MemoryStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Цена GET — ровно одно обращение к перечню (`ADR-048` п. 2: второй выборки нет).

    Перечень и счётчик внутри одного обращения — два глагола носителя; у раздела нет своего
    `SELECT`, своего порядка и своего числа (приём `ADR-049`).
    """
    _войти_полностью(client, store)
    обращения: list[str] = []
    настоящая = store.watchlist_page

    def запись(*, user_id: UUID, limit: int) -> WatchlistPage:
        обращения.append("page")
        return настоящая(user_id=user_id, limit=limit)

    monkeypatch.setattr(store, "watchlist_page", запись)
    monkeypatch.setattr(
        store,
        "watchlist_add",
        lambda **_kw: pytest.fail("GET не имеет права звать глагол записи"),
    )
    monkeypatch.setattr(
        store,
        "watchlist_remove",
        lambda **_kw: pytest.fail("GET не имеет права звать глагол снятия"),
    )
    _страница(client)
    assert обращения == ["page"]


def test_адрес_редиректа_несёт_только_коды_из_закрытого_перечня(
    client: TestClient,
    store: MemoryStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ни один исход не печатает в адресе прозу браузера или текст отказа (`ADR-019`)."""
    monkeypatch.setattr(market_routes, "utc_now", lambda: FROZEN)
    _войти_полностью(client, store)
    локации: list[str] = []
    локации.append(_post(client, MARKET_ADD_PATH, {FIELD_UID: BROWSER_TEXT}).headers["location"])
    локации.append(_post(client, MARKET_ADD_PATH, {FIELD_UID: BROWSER_TEXT}).headers["location"])
    локации.append(_post(client, MARKET_REMOVE_PATH, {FIELD_UID: BROWSER_TEXT}).headers["location"])
    локации.append(_post(client, MARKET_REMOVE_PATH, {FIELD_UID: "нет-такого"}).headers["location"])
    for локация in локации:
        добыча = _NOTE_RE.search(локация)
        assert добыча is not None, локация
        assert добыча.group(1) in NOTE_CODES, локация
        assert BROWSER_TEXT not in локация
    assert NOTE_TEXTS[NOTE_UID_BLANK] not in "".join(локации)
    # каждый исход назван своим кодом по порядку вызовов (волна 1 I0019): снятый
    # отказ «пары нет» давал бы отметку «снято» вместо «снимать нечего»:
    коды: list[str] = []
    for локация in локации:
        добыча = _NOTE_RE.search(локация)
        assert добыча is not None, локация
        коды.append(добыча.group(1))
    assert коды == [
        NOTE_ADDED,
        NOTE_KEPT,
        NOTE_REMOVED,
        NOTE_ABSENT,
    ]


def test_чужая_или_повторная_отметка_сворачивается_в_нераспознанную(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """Страница печатает текст своего кода, а не то, что пришло в адресе (§8.3, `ADR-130`)."""
    _войти_полностью(client, store)
    main = _страница(client, f"?{NOTE_QUERY}={NOTE_ADDED}")
    assert NOTE_TEXTS[NOTE_ADDED] in main

    main = _страница(client, f"?{NOTE_QUERY}={BROWSER_TEXT}")
    assert NOTE_TEXTS[NOTE_UNPARSED] in main
    assert BROWSER_TEXT not in main

    main = _страница(client, f"?{NOTE_QUERY}={NOTE_ADDED}&{NOTE_QUERY}={NOTE_REMOVED}")
    assert NOTE_TEXTS[NOTE_UNPARSED] in main


def test_непереведённое_слово_отказа_произносит_запасную_отметку(
    client: TestClient,
    store: MemoryStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Два состояния различаются двумя отметками: «носитель отказал» и «мы не поняли отказ».

    Слово `WATCHLIST_REFUSAL_UNNAMED` производит сам веб-слой при чужом имени отказа
    (`apps/web/store.py`), а неизвестная пара вердикта — запасную отметку `NOTE_REFUSED`;
    подмена возвращаемого исхода here — способ подать эти состояния через HTTP.
    """
    _войти_полностью(client, store)
    monkeypatch.setattr(
        store,
        "watchlist_add",
        lambda **_kw: WatchlistOutcome(verdict="", reason="", refusal=WATCHLIST_REFUSAL_UNNAMED),
    )
    ответ = _post(client, MARKET_ADD_PATH, {FIELD_UID: UID_FIRST})
    assert f"{NOTE_QUERY}={NOTE_UNNAMED}" in ответ.headers["location"]

    monkeypatch.setattr(
        store,
        "watchlist_add",
        lambda **_kw: WatchlistOutcome(verdict="", reason="", refusal="ЧУЖОЕ_СЛОВО"),
    )
    ответ = _post(client, MARKET_ADD_PATH, {FIELD_UID: UID_FIRST})
    assert f"{NOTE_QUERY}={NOTE_REFUSED}" in ответ.headers["location"]

    monkeypatch.setattr(
        store,
        "watchlist_add",
        lambda **_kw: WatchlistOutcome(
            verdict=WATCHLIST_ENTRY_ADDED,
            reason=WATCHLIST_REMOVED_EXISTING_ROW,
            refusal="",
        ),
    )
    ответ = _post(client, MARKET_ADD_PATH, {FIELD_UID: UID_FIRST})
    assert f"{NOTE_QUERY}={NOTE_REFUSED}" in ответ.headers["location"]
    assert store.watchlist_rows_memory(user_id=_holder(store)) == ()


# ─── окно перечня, честные «нет» и сверка имён с носителем ───────────────────


def test_окно_страницы_ниже_потолка_носителя_а_усечение_названо_числами(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """Число страницы меньше потолка носителя, а усечение названо числами в обе стороны.

    Разметка не считает ничего сама: строку усечения собирает код из прочитанного`total`
    и длины окна (приём `ADR-049`); молчаливое усечение перечня выглядело бы «набором из
    пятидесяти строк».
    """
    assert 1 <= MARKET_ROWS_WINDOW < WATCHLIST_ROWS_LIMIT_MAX
    _войти_полностью(client, store)
    хозяйка = _holder(store)
    for индекс in range(MARKET_ROWS_WINDOW + 1):
        store.seed_watchlist(
            user_id=хозяйка,
            uid=f"T{индекс:03d}",
            added_at=FROZEN + timedelta(minutes=индекс),
        )
    main = _страница(client)
    assert main.count(f'action="{MARKET_REMOVE_PATH}"') == MARKET_ROWS_WINDOW
    assert TRUNCATION_HEAD in main
    assert TRUNCATION_TAIL in main
    assert TRUNCATION_WINDOW in main
    assert f"{TRUNCATION_TAIL} {MARKET_ROWS_WINDOW + 1}" in main
    assert f"T{MARKET_ROWS_WINDOW:03d}" not in main  # 51-я строка за окном — не напечатана
    # числа и подписи — буквальными написаниями, а не пересказом констант (волна 1 M0018…M0020):
    assert "показаны первые 50 строк из 51" in main
    assert "; окно страницы — 50" in main
    assert '<th scope="col">Инструмент</th>' in main
    assert '<th scope="col">Добавлен</th>' in main
    assert '<th scope="col">Действие</th>' in main


def test_честные_нет_полей_напечатаны_позициями_с_основаниями(
    client: TestClient,
    store: MemoryStore,
) -> None:
    """§9.3 п. 18: полевые данные без носителя значения — «нет данных» с основанием.

    Каждое основание называет принятый ADR или открытую позицию и не обещает действия,
    которого нет (приёмы `ADR-046`/`ADR-047`); заглушки правдоподобными значениями срез
    не заводит, а молчаливое отсутствие колонки хуже названного «нет».
    """
    assert len(NOT_IMPLEMENTED) == 5
    _войти_полностью(client, store)
    main = _страница(client)
    assert "Чего в разделе нет" in main
    посчитано_позиций = 0
    for позиция, основание in NOT_IMPLEMENTED:
        assert f"<strong>{позиция}</strong>" in main, позиция
        assert NO_DATA_LABEL in main
        assert основание[:48] in main, позиция
        посчитано_позиций += 1
    assert посчитано_позиций == 5  # волна 1 I20009: цикл не пустой
    токенов_проверено = 0
    for основание_документа in ("`ADR-054`", "`ADR-098`", "`ADR-100`", "`ADR-109`", "OQ-7"):
        assert основание_документа in main
        токенов_проверено += 1
    assert токенов_проверено == 5  # волна 2 `C0042`–`C0046`: снятый токен красит счёт
    assert "скоро" not in main  # страница не обещает действие, носителя которого нет


def test_имена_вердиктов_причин_и_отказов_совпадают_с_носителем_а_не_литералом() -> None:
    """Словарь перевода — отображение законных пар носителя, а не выдуманный второй перечень.

    Равенство множеств «законная пара носителя» ↔ «переведённая пара слоя» держит обе
    стороны: новая причина у носителя красит проверку (иначе её проглотила бы запасная
    отметка), а выдуманная пара слоя красит проверку (иначе страница переводила бы то, чего
    носитель не производит).
    """
    законные_пары = {
        (вердикт, причина)
        for вердикт in WATCHLIST_WRITE_VERDICTS
        for причина in WATCHLIST_VERDICT_REASONS[вердикт]
    }
    assert законные_пары == set(VERDICT_REASON_TO_NOTE)
    assert set(VERDICT_REASON_TO_NOTE.values()) <= set(NOTE_CODES)
    assert set(REFUSAL_TO_NOTE) <= set(WATCHLIST_ALL_REFUSALS)
    # посылки названных эквивалентностей (`ADR-118` приём): включение строгое —
    # коды шире пар перевода, а слов отказа носителя шире, чем переведённых:
    assert set(VERDICT_REASON_TO_NOTE.values()) < set(NOTE_CODES)
    assert set(REFUSAL_TO_NOTE) < set(WATCHLIST_ALL_REFUSALS)
    # строгость заперта числом с равенством (волна 1, K0091/K0092: ослабление `<` на `<=`
    # в посылке зелёно, пока строгость не названа вторым независимым числом):
    assert len(NOTE_CODES) == len(set(VERDICT_REASON_TO_NOTE.values())) + 4
    assert len(set(WATCHLIST_ALL_REFUSALS)) == len(REFUSAL_TO_NOTE) + 23
    assert WATCHLIST_ARG_UID_BLANK in REFUSAL_TO_NOTE
    assert set(NOTE_TEXTS) == set(NOTE_CODES)
    assert WATCHLIST_ABSENT_PAIR_NO_ROW in {
        пара[1] for пара in VERDICT_REASON_TO_NOTE if пара[0] == WATCHLIST_ROW_ABSENT
    }
    # имена, которыми оперирует слой, — константы носителя (литералы в слое запрещены
    # сверкой значений: слой импортирует, а не переписывает регистр автора):
    assert VERDICT_REASON_TO_NOTE[(WATCHLIST_ENTRY_ADDED, WATCHLIST_ADDED_NEW_ROW)] == NOTE_ADDED
    assert VERDICT_REASON_TO_NOTE[(WATCHLIST_ENTRY_KEPT, WATCHLIST_KEPT_SAME_BODY)] == NOTE_KEPT
    assert (
        VERDICT_REASON_TO_NOTE[(WATCHLIST_ENTRY_KEPT, WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN)]
        == NOTE_KEPT_MOMENT
    )
    assert (
        VERDICT_REASON_TO_NOTE[(WATCHLIST_ROW_REMOVED, WATCHLIST_REMOVED_EXISTING_ROW)]
        == NOTE_REMOVED
    )


def test_оформление_среза_существует_и_называет_раздел_и_носитель() -> None:
    """`ADR-133` — оформление решений среза: адрес раздела, ссылка на носитель `ADR-132`
    и названные границы (срез не заводил имени `§8.7`, страницы листания и живой половины).
    """
    assert _ADR.exists(), "оформление среза потерялось"
    текст = _ADR.read_text(encoding="utf-8")
    assert '"/market"' in текст
    assert "MARKET_PATH" in текст
    assert "`ADR-132`" in текст
    assert "AUDIT_ACTIONS" in текст
