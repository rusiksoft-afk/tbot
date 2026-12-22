"""Карточка состояния рубильника и операторское снятие на разделе журнала (`§6.3`, `§9.3` п. 7,
`ADR-127`, `ADR-130`).

Половина `T-304` срез `R3`: страница `GET /admin/security` показывает прочитанное состояние
единственного ряда `kill_switch_state` словами общего слоя `apps/web/ui_labels.py`, а снятие
уходит носителю `packages/storage/kill_switch_store.py` **одним** вызовом
(`store.disable_kill_switch`), который пишет ряд перехода и строку журнала
`risk.kill_switch_changed` одной операцией (`ADR-127` п. 5). Проверяется именно то, чего контракт
по коду носителя и живая половина не видят: порядок ветвей веб-половины (состояние → причина →
актор → код TOTP → глагол носителя), набор форм и адрес мутации, отметки исхода закрытым перечнем
без эха браузера, цена страницы (одно чтение ряда, два обращения к журналу) и то, что отказ не
меняет состояние и не пишет строку журнала.

Граница памяти (`MemoryStore` из `web_support.py`) названа и переносить её сюда нельзя: что
единственный ряд держит `CHECK` базы, что предикат оператора снятия — `engaged IS TRUE`, что у
роли приложения на отношение `42501`, и что счёт перехода читается из `RETURNING` — держит живой
файл `tests/integration/test_kill_switch_db.py` (job `миграции`, `ADR-127`/`ADR-128`). Здесь же
память воспроизводит переход состоянием и одну строку журнала тем же порядком, что глагол.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from httpx import Response

from apps.web.routes import admin_security as security_routes
from apps.web.routes import invitations as invitation_routes
from apps.web.routes import login as login_routes
from apps.web.routes import profile as profile_routes
from apps.web.routes import sessions as session_routes
from apps.web.routes import totp as totp_routes
from apps.web.routes.admin_security import (
    ADMIN_KILL_SWITCH_PATH,
    ADMIN_SECURITY_PATH,
    FIELD_REASON,
    KILL_SWITCH_FORM_ABSENT_NOTE,
    KILL_SWITCH_FORM_HINT,
    KILL_SWITCH_GLOBAL_BOUNDARY,
    NOTE_ABSENT,
    NOTE_ALREADY_OFF,
    NOTE_CODES,
    NOTE_LEVEL_UNKNOWN,
    NOTE_PUBLISHED,
    NOTE_QUERY,
    NOTE_REASON_MISSING,
    NOTE_REFUSED,
    NOTE_SECOND_FACTOR,
    NOTE_TEXTS,
    NOTE_UNNAMED,
    NOTE_UNPARSED,
    NOTE_UNREADABLE,
)
from apps.web.routes.totp import FIELD_CODE
from apps.web.security import rate_limit as rate_limit_module
from apps.web.security import sessions as security_sessions
from apps.web.security.csrf import CSRF_FORM_FIELD
from apps.web.security.rate_limit import IP_BAN_THRESHOLD
from apps.web.security.sessions import PROFILE_PATH
from apps.web.store import (
    KILL_SWITCH_REFUSAL_UNNAMED,
    KillSwitchDischargeOutcome,
    KillSwitchView,
)
from apps.web.ui_labels import (
    KILL_SWITCH_STATE_ABSENT,
    KILL_SWITCH_STATE_CSS_CLASSES,
    KILL_SWITCH_STATE_CSS_UNKNOWN,
    KILL_SWITCH_STATE_ENGAGED,
    KILL_SWITCH_STATE_HINTS,
    KILL_SWITCH_STATE_LABELS,
    KILL_SWITCH_STATE_RELEASED,
    KILL_SWITCH_STATE_UNREAD,
    KILL_SWITCH_STATES,
    human_moment,
    kill_switch_state_css_class,
    kill_switch_state_hint,
    kill_switch_state_label,
)
from packages.common.config import Settings
from packages.common.crypto import KeyRing, load_key_ring
from packages.identity.totp import TOTP_MAX_FAILED_CODES, totp_code
from packages.identity.totp_enrollment import new_enrollment
from packages.risk_gate.killswitch import (
    RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED,
    RISK_KILL_SWITCH_LEVEL_UNKNOWN,
    RISK_KILL_SWITCH_ROW_MISSING,
    RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED,
)
from packages.risk_gate.model import KILL_SWITCH_LEVEL_GLOBAL, KILL_SWITCH_LEVEL_USER
from packages.storage.audit_store import JournalRow
from packages.storage.kill_switch_names import KILL_SWITCH_JOURNAL_ACTION
from packages.storage.kill_switch_store import (
    KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED,
    KILL_SWITCH_ACCOUNT_UNKNOWN,
    KILL_SWITCH_READ_FAILED,
)
from tests.integration.web_support import (
    MemoryStore,
    build_client,
    login,
    page_main,
    session_cookie,
    set_kek_file,
)

#: Тестовое время заморожено (§2.2 «тестовое время только через инъекцию»): момент снятия, метка
#: строки журнала и окно журнала раздела читаются одним числом без ожидания.
FROZEN: Final = datetime(2026, 11, 24, 12, 0, 0, tzinfo=UTC)

ADMIN_LOGIN: Final = "admin.kill-switch-r3"
OPERATOR_LOGIN: Final = "operator.kill-switch-r3"

#: Адрес из резервного диапазона RFC 5737: лимит частоты мутаций привязан к адресу (§8.3).
ADMIN_ADDRESS: Final = "203.0.113.91"

REASON: Final = "учения §13.5 завершены: рубильник поднят вручную после проверки реакции"
SEEDED_REASON: Final = "серия отказов брокера: рубильник поднят автоматически"

META_TOKEN: Final = re.compile(r'name="csrf-token" content="([^"]+)"')
NOTE_IN_LOCATION: Final = re.compile(rf"[?&]{NOTE_QUERY}=([a-z_]+)")


class Clock:
    """Задаваемое «сейчас» для раздела, входа и лимитов (тот же приём, что `R4b`)."""

    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    fake = Clock(FROZEN)
    for module in (
        login_routes,
        session_routes,
        totp_routes,
        invitation_routes,
        profile_routes,
        security_routes,
        security_sessions,
        rate_limit_module,
    ):
        monkeypatch.setattr(module, "utc_now", fake)
    return fake


@pytest.fixture
def kek(tmp_path: Path) -> Path:
    """Файл ключей в песочнице: тот же формат, что пишет `deploy/vps/keys_setup.py` (`ADR-014` п. 5)."""
    path = tmp_path / "kek.json"
    path.write_text(
        json.dumps(
            {
                "format_version": 1,
                "active_version": 1,
                "keys": [{"version": 1, "key": base64.b64encode(secrets.token_bytes(32)).decode()}],
            }
        ),
        encoding="utf-8",
    )
    path.chmod(0o600)
    return path


@pytest.fixture
def ring(kek: Path) -> KeyRing:
    return load_key_ring(kek)


def _учётка(memory: MemoryStore, login_value: str, *, role: str, user_id: UUID) -> None:
    """Живая учётная запись с `id`: без него сравнивались бы субъект журнала и автор (`R4b`)."""
    account = memory.seed_user(login=login_value, role=role)
    account.id = user_id


def _привязать(
    memory: MemoryStore, ring: KeyRing, user_id: UUID, secret_box: dict[UUID, str]
) -> None:
    """Действующая привязка TOTP: конверт настоящий, секрет — в коробку фикстуры для проверок."""
    bundle = new_enrollment(user_id=user_id, now=FROZEN, ring=ring)
    bundle.enrollment.confirmed_at = FROZEN
    memory.add(bundle.enrollment)
    secret_box[user_id] = bundle.secret


ADMIN_ID: Final = UUID(int=0x11)
OPERATOR_ID: Final = UUID(int=0x22)


class Store(MemoryStore):
    """Память фикстуры: секрет привязки администратора остаётся у проверки, а не в модели."""

    def __init__(self, secret_box: dict[UUID, str]) -> None:
        super().__init__()
        self.secret_box = secret_box


@pytest.fixture
def secret_box() -> dict[UUID, str]:
    return {}


@pytest.fixture
def store(ring: KeyRing, secret_box: dict[UUID, str]) -> Store:
    memory = Store(secret_box)
    _учётка(memory, ADMIN_LOGIN, role="admin", user_id=ADMIN_ID)
    _учётка(memory, OPERATOR_LOGIN, role="operator", user_id=OPERATOR_ID)
    _привязать(memory, ring, ADMIN_ID, secret_box)
    memory.commit()
    return memory


@pytest.fixture
def client(store: Store, settings: Settings, clock: Clock, kek: Path) -> Iterator[TestClient]:
    assert clock() == FROZEN, "фикстура сдвинула время, а проверка ждёт `FROZEN`"
    with build_client(store, settings) as test_client:
        set_kek_file(test_client, kek)
        yield test_client


# ─── помощники ────────────────────────────────────────────────────────────────────────────────


def _заголовки() -> dict[str, str]:
    return {
        "Origin": "https://testserver",
        "User-Agent": "kill-switch-r3",
        "X-Forwarded-For": ADMIN_ADDRESS,
    }


def _войти_до_full(client: TestClient, store: MemoryStore, login_value: str) -> None:
    """Войти и поднять шаг сеанса до `full` (тот же приём, что у матрицы и `ADR-116`)."""
    response = login(client, login_value=login_value)
    assert response.status_code == 302, response.text
    secret = session_cookie(client)
    assert secret, "после входа куки нет"
    record = store.find_by_secret(secret)
    assert record is not None, "сеанса запроса в памяти нет"
    record.auth_step = "full"


def _токен(client: TestClient) -> str:
    """CSRF-токен со страницы, доступной обеим ролям фикстуры: мутация идёт по токену сеанса.

    Берём `/profile`, а не сам раздел: `operator` страницу раздела не получает (`TIER_ADMIN`),
    а токен — значение сеанса и печатается каркасом на любой авторизованной странице
    (`base.html`, `ADR-008`).
    """
    ответ = client.get(PROFILE_PATH, headers=_заголовки())
    assert ответ.status_code == 200, ответ.text[:300]
    добыча = META_TOKEN.search(ответ.text)
    assert добыча is not None, "страница профиля не отдала токен формы"
    return добыча.group(1)


def _страница(client: TestClient, *, note: str | None = None, query: str = "") -> Response:
    tail: list[str] = []
    if note is not None:
        tail.append(f"{NOTE_QUERY}={note}")
    if query:
        tail.append(query)
    url = f"{ADMIN_SECURITY_PATH}?{'&'.join(tail)}" if tail else ADMIN_SECURITY_PATH
    ответ: Response = client.get(url, headers=_заголовки(), follow_redirects=False)
    return ответ


def _снять(
    client: TestClient,
    *,
    reason: str = REASON,
    code: str = "",
    с_токеном: bool = True,
) -> Response:
    поля: dict[str, str] = {FIELD_REASON: reason, FIELD_CODE: code}
    if с_токеном:
        поля[CSRF_FORM_FIELD] = _токен(client)
    ответ: Response = client.post(
        ADMIN_KILL_SWITCH_PATH, data=поля, headers=_заголовки(), follow_redirects=False
    )
    return ответ


def _кодTOTP(store: Store) -> str:
    return totp_code(store.secret_box[ADMIN_ID], FROZEN)


def _отметка(response: Response) -> str:
    assert response.status_code == 303, response.text[:400]
    match = NOTE_IN_LOCATION.search(response.headers["location"])
    assert match is not None, f"отметки итога в переходе нет: {response.headers!r}"
    return match.group(1)


def _журнал(store: MemoryStore, action: str) -> tuple[JournalRow, ...]:
    """Строки журнала раздела вокруг тестового момента: полуоткрытый интервал шире него."""
    return store.audit_journal_page(
        since=FROZEN - timedelta(days=1),
        until=FROZEN + timedelta(days=1),
        limit=50,
        action=action,
    )


def _span(state: str) -> str:
    """Точная клетка состояния: короткий «снят» внутри «снятия» ловился бы подстрокой."""
    return f'<span class="{KILL_SWITCH_STATE_CSS_CLASSES[state]}">{kill_switch_state_label(state)}</span>'


# ─── карточка состояния: четыре состояния различаются словами ─────────────────────────────────


def test_включённый_ряд_показан_словом_и_форма_снятия_напечатана(
    client: TestClient, store: Store
) -> None:
    """`engaged` — состояние словом слоя, а форма с двумя полями и адресом мутации (`§6.3`)."""
    store.seed_kill_switch(
        engaged=True,
        level=KILL_SWITCH_LEVEL_USER,
        reason=SEEDED_REASON,
        engaged_by=OPERATOR_LOGIN,
        engaged_at=FROZEN - timedelta(hours=2),
    )
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _страница(client)
    assert ответ.status_code == 200, ответ.text[:400]
    содержимое = page_main(ответ.text)
    assert _span(KILL_SWITCH_STATE_ENGAGED) in содержимое
    assert kill_switch_state_hint(KILL_SWITCH_STATE_ENGAGED) in содержимое
    assert SEEDED_REASON in содержимое, "причина перехода не прочитана из ряда"
    assert OPERATOR_LOGIN in содержимое, "кто включил — не названо значением ряда"
    assert f'action="{ADMIN_KILL_SWITCH_PATH}"' in содержимое
    assert f'name="{FIELD_REASON}"' in содержимое
    assert f'name="{FIELD_CODE}"' in содержимое
    assert KILL_SWITCH_FORM_HINT in содержимое
    assert KILL_SWITCH_FORM_ABSENT_NOTE not in содержимое


def test_снятый_ряд_показан_словом_а_форма_не_напечатана(client: TestClient, store: Store) -> None:
    """«Снят» — отдельное состояние и отдельное слово: форма у снятого ряда не предлагается."""
    store.seed_kill_switch(
        engaged=False,
        level=KILL_SWITCH_LEVEL_USER,
        reason=SEEDED_REASON,
        engaged_by=OPERATOR_LOGIN,
        engaged_at=FROZEN - timedelta(hours=3),
        released_by=ADMIN_LOGIN,
        released_at=FROZEN - timedelta(hours=1),
    )
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _страница(client)
    assert ответ.status_code == 200, ответ.text[:400]
    содержимое = page_main(ответ.text)
    assert _span(KILL_SWITCH_STATE_RELEASED) in содержимое
    assert ADMIN_LOGIN in содержимое, "кто снял — не названо значением ряда"
    assert f'action="{ADMIN_KILL_SWITCH_PATH}"' not in содержимое
    assert KILL_SWITCH_FORM_ABSENT_NOTE in содержимое


def test_ряда_состояния_нет_это_названо_а_не_снят(client: TestClient, store: Store) -> None:
    """«Ряда нет» — «не измерено», а не «разрешено» и не «снят» (`ADR-127` п. 3)."""
    store.drop_kill_switch()
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _страница(client)
    assert ответ.status_code == 200, ответ.text[:400]
    содержимое = page_main(ответ.text)
    assert _span(KILL_SWITCH_STATE_ABSENT) in содержимое
    assert _span(KILL_SWITCH_STATE_RELEASED) not in содержимое
    assert _span(KILL_SWITCH_STATE_UNREAD) not in содержимое
    assert f'action="{ADMIN_KILL_SWITCH_PATH}"' not in содержимое


def test_нечитаемый_ряд_назван_состоянием_и_словом_отказа(client: TestClient, store: Store) -> None:
    """«Не прочитано» отличается и от «ряда нет», и от «снято», и называет слово носителя."""
    store.make_kill_switch_unreadable()
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _страница(client)
    assert ответ.status_code == 200, ответ.text[:400]
    содержимое = page_main(ответ.text)
    assert _span(KILL_SWITCH_STATE_UNREAD) in содержимое
    assert _span(KILL_SWITCH_STATE_ABSENT) not in содержимое
    assert _span(KILL_SWITCH_STATE_RELEASED) not in содержимое
    assert "KILL_SWITCH_READ_FAILED" in содержимое, "слово отказа чтения не напечатано"
    assert f'action="{ADMIN_KILL_SWITCH_PATH}"' not in содержимое


def test_каждое_состояние_печатает_свой_класс_и_подпись_без_своего_словаря(
    client: TestClient, store: Store
) -> None:
    """Перечень состояний закрыт четырьмя клетками: карточка зовёт словарь `ui_labels`, а не свой."""
    assert set(KILL_SWITCH_STATE_LABELS) == {
        KILL_SWITCH_STATE_ENGAGED,
        KILL_SWITCH_STATE_RELEASED,
        KILL_SWITCH_STATE_ABSENT,
        KILL_SWITCH_STATE_UNREAD,
    }
    assert set(KILL_SWITCH_STATE_CSS_CLASSES) == set(KILL_SWITCH_STATE_LABELS)
    _войти_до_full(client, store, ADMIN_LOGIN)
    for state in KILL_SWITCH_STATE_LABELS:
        if state == KILL_SWITCH_STATE_ENGAGED:
            store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER)
        elif state == KILL_SWITCH_STATE_RELEASED:
            store.seed_kill_switch(engaged=False, level=KILL_SWITCH_LEVEL_USER)
        elif state == KILL_SWITCH_STATE_ABSENT:
            store.drop_kill_switch()
        else:
            store.make_kill_switch_unreadable()
        содержимое = page_main(_страница(client).text)
        assert _span(state) in содержимое, f"состояние {state} напечатано не своим классом/словом"


def test_уровень_глобальный_печатает_границу_а_пользовательский_нет(
    client: TestClient, store: Store
) -> None:
    """Граница второго админ-фактора называется только у того уровня, которого она касается."""
    _войти_до_full(client, store, ADMIN_LOGIN)
    store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_GLOBAL, reason=SEEDED_REASON)
    assert KILL_SWITCH_GLOBAL_BOUNDARY in page_main(_страница(client).text)
    store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    assert KILL_SWITCH_GLOBAL_BOUNDARY not in page_main(_страница(client).text)


# ─── второй независимый счёт: слова карточки и формы заперты литералами (матрица `ADR-131`) ──

#: Литеральные копии значений карточки. Второй счёт против констант слоя: матрица подмен
#: веб-плоскости (`ADR-131`) показала, что пробы, сравнивающие константу с той же
#: константой, зелёные на подмене значения (ряда `M0001`, `M0012`–`M0020`, `T0004`–`T0006`:
#: имена переходят по коду вместе с значением). Литерал живёт только здесь и ни в каком
#: другом месте сверяемого дерева — тот же приём, что `KS_STORE_WORD_VALUES_128` и
#: `LINK_TEXTS_111`.
CARD_STATE_VALUES_131: Final = {
    "engaged": "включён",
    "released": "снят",
    "absent": "не измерено: ряда состояния нет",
    "unread": "состояние не прочитано",
}

#: Подписи строк таблицы карточки — буквы разметки, а не код: их срезает ряд `H0004`–`H0012`
#: матрицы (снятая строка таблицы остаётся зелёной, пока проверка читает только значения).
CARD_ROW_CAPTIONS_131: Final = (
    '<tr><th scope="row">Уровень</th>',
    '<tr><th scope="row">Причина перехода</th>',
    '<tr><th scope="row">Кто включил</th>',
    '<tr><th scope="row">Момент включения</th>',
    '<tr><th scope="row">Кто снял</th>',
    '<tr><th scope="row">Момент снятия</th>',
)

#: Классы состояний, которые обязан описывать дизайн-слой: срез любого из них — ряды `L`
#: матрицы (правило css вторым счётчиком не держалось).
CARD_CSS_CLASSES_131: Final = (".ks-engaged", ".ks-released", ".ks-absent", ".ks-unread")


def test_значения_слов_карточки_и_формы_заперты_литералами() -> None:
    """Каждое слово карточки, формы и отметок названо здесь литеральной копией, а не константой.

    Держатель рядов `M0001`, `M0012`–`M0020` и `T0004`–`T0006` матрицы веб-плоскости:
    подмена значения константы (`"reason#подмена"`, `"engaged#подмена"`, снятый элемент
    `KILL_SWITCH_STATES`) не меняет поведения, пока и разметка, и проба зовут ту же
    константу, — поэтому второй счёт обязан быть литералом этого файла (приём `ADR-128`
    `KS_STORE_WORD_VALUES_128`, `ADR-111` `LINK_TEXTS_111`).
    """
    assert KILL_SWITCH_STATES == ("engaged", "released", "absent", "unread")
    assert KILL_SWITCH_STATE_ENGAGED == "engaged"
    assert KILL_SWITCH_STATE_RELEASED == "released"
    assert KILL_SWITCH_STATE_ABSENT == "absent"
    assert KILL_SWITCH_STATE_UNREAD == "unread"
    assert KILL_SWITCH_STATE_LABELS == CARD_STATE_VALUES_131
    assert KILL_SWITCH_STATE_CSS_CLASSES == {
        "engaged": "ks-engaged",
        "released": "ks-released",
        "absent": "ks-absent",
        "unread": "ks-unread",
    }
    assert KILL_SWITCH_STATE_CSS_UNKNOWN == "ks-unknown"
    assert security_routes.FIELD_REASON == "reason"
    # Имя поля кода — одна точка `apps/web/routes/totp.py:FIELD_CODE` (раздел лишь импортирует
    # её, второй копии имени нет — `ADR-130`), поэтому второй счёт — на этом же имени.
    assert FIELD_CODE == "code"
    assert CSRF_FORM_FIELD == "csrf_token"
    assert NOTE_UNPARSED == "switch_off_unparsed"
    assert set(NOTE_CODES) == {
        "switch_off_published",
        "switch_off_already",
        "switch_off_no_row",
        "switch_off_unreadable",
        "switch_off_reason_missing",
        "switch_off_second_factor",
        "switch_off_level_unknown",
        "switch_off_refused",
        "switch_off_unnamed",
        "switch_off_unparsed",
    }
    assert KILL_SWITCH_FORM_HINT == (
        "Снятие — только вручную и с кодом TOTP оператора (§6.3); автор, момент и причина "
        "попадают в ряд перехода и в строку журнала `risk.kill_switch_changed` одной операцией "
        "носителя (`ADR-127`). Отключение не снимает включение автоматически заведённых "
        "ограничений — уровень и причина читаются из прочитанного ряда, а не из формы."
    )
    assert KILL_SWITCH_FORM_ABSENT_NOTE == (
        "Формы снятия нет: она имеет смысл только у прочитанного включённого ряда — при "
        "«не прочитано», при отсутствующем ряде и у снятого ряда форма обещала бы действие, "
        "которое нечего исполнять (§9.4)."
    )
    assert KILL_SWITCH_GLOBAL_BOUNDARY == (
        "Уровень ряда — `глобальный`: его снятие требует второго админ-фактора, которого у "
        "консоли нет; попытка снятия из консоли будет отвергнута словом "
        "`RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED`, состояние не изменится (§6.3, `ADR-127`)."
    )


def test_функции_слоя_произносят_карточку_значениями_а_не_своим_словарём() -> None:
    """Метка, пояснение и класс проверяются вызовом функции слоя против значения словаря.

    Ряд `B0005` матрицы веб-плоскости рубильника: проба карточки собирает ожидаемую клетку
    той же функцией (`_span` зовёт `kill_switch_state_label`), поэтому перевод `or` → `and`
    внутри самой функции зелён в поведении — ожидаемое и получаемое меняются одинаково.
    Здесь ожидание — значение закрытого словаря, а факт — вызов функции на закрытом
    состоянии; для значения вне набора держатся оба слова запасной ветви (приём `ADR-128`
    `KS_STORE_WORD_VALUES_128`: написания слов запираются значениями).
    """
    for состояние in ("engaged", "released", "absent", "unread"):
        assert kill_switch_state_label(состояние) == KILL_SWITCH_STATE_LABELS[состояние]
        assert kill_switch_state_hint(состояние) == KILL_SWITCH_STATE_HINTS[состояние]
        assert kill_switch_state_css_class(состояние) == KILL_SWITCH_STATE_CSS_CLASSES[состояние]
    assert kill_switch_state_label("вне-набора") == "вне описанного набора: вне-набора"
    assert kill_switch_state_hint("вне-набора") == ("Состояние «вне-набора» вне описанного набора.")
    assert kill_switch_state_css_class("вне-набора") == KILL_SWITCH_STATE_CSS_UNKNOWN


def test_отказ_чтения_ряда_в_глаголе_сохраняет_своё_слово_а_пустоту_называет_словом(
    store: Store,
) -> None:
    """Глагол снятия называет слово отказа чтения рядом, а пустое значение — слово чтения.

    Ряд `B0008` матрицы: в запасной ветви памяти-зеркала перевод `or` → `and` зелён на
    штатном посеве — посеянное слово совпадает со словом запасной ветви, и ожидание из той
    же константы не различает их. Пробa подаёт два разных значения: чужое слово обязано
    сохраниться, пустое — быть названным `KILL_SWITCH_READ_FAILED`; переход при этом не
    совершается (состояние остаётся нечитаемым).
    """
    store.make_kill_switch_unreadable(refusal="ЧУЖОЕ_СЛОВО_ОТКАЗА_ЧТЕНИЯ")
    исход = store.disable_kill_switch(
        account=ADMIN_ID,
        actor_login=ADMIN_LOGIN,
        level=KILL_SWITCH_LEVEL_USER,
        reason=REASON,
        totp_confirmed=True,
        second_factor_confirmed=True,
        at=FROZEN,
    )
    assert исход.published is False, "нечитаемый ряд снят"
    assert исход.refusal == "ЧУЖОЕ_СЛОВО_ОТКАЗА_ЧТЕНИЯ", "слово отказа чтения заменено домыслом"
    store.make_kill_switch_unreadable(refusal="")
    пустой = store.disable_kill_switch(
        account=ADMIN_ID,
        actor_login=ADMIN_LOGIN,
        level=KILL_SWITCH_LEVEL_USER,
        reason=REASON,
        totp_confirmed=True,
        second_factor_confirmed=True,
        at=FROZEN,
    )
    assert пустой.published is False, "нечитаемый ряд снят"
    assert пустой.refusal == KILL_SWITCH_READ_FAILED, "пустое слово отказа не названо словом чтения"
    прочитано = store.kill_switch_view()
    assert прочитано is not None, "состояние пропало без перехода"
    assert прочитано.readable is False, "состояние сдвинулось без перехода"


def test_глагол_зеркала_отсекает_чужого_оператора_ряд_без_перехода_и_пустоту_своими_словами(
    store: Store,
) -> None:
    """Прямой вызов глагола: охраны «нет актора», «не включён» и «ряда нет» — свои слова.

    Ряды `I0014`–`I0018` матрицы веб-плоскости рубильника: снятие тела охранной ветви
    глагола памяти-зеркала оставалось зелёным — обработчик раздела отвергает эти случаи до
    глагола (пробы порядка охраны и «повтор снятия не плодит второго ряда»), а прямого
    вызова глагола у проб не было. Пробa зовёт глагол прямо и проверяет три слова отказа,
    пустой номер журнала и отсутствие перехода (приём `ADR-127`: порядок слов у зеркала
    повторяет носителя — охрана состояния до перехода).
    """
    нет_актора = store.disable_kill_switch(
        account=UUID(int=0),
        actor_login=ADMIN_LOGIN,
        level=KILL_SWITCH_LEVEL_USER,
        reason=REASON,
        totp_confirmed=True,
        second_factor_confirmed=True,
        at=FROZEN,
    )
    assert нет_актора.published is False, "снял ряд актор, которого нет"
    assert нет_актора.refusal == KILL_SWITCH_ACCOUNT_UNKNOWN, "отказ актора без учётки не назван"
    assert нет_актора.journal_row_id is None, "отказ актора без учётки записал номер журнала"
    store.seed_kill_switch(
        engaged=False,
        level=KILL_SWITCH_LEVEL_USER,
        reason=SEEDED_REASON,
        engaged_by=OPERATOR_LOGIN,
        engaged_at=FROZEN - timedelta(hours=2),
    )
    снят = store.disable_kill_switch(
        account=ADMIN_ID,
        actor_login=ADMIN_LOGIN,
        level=KILL_SWITCH_LEVEL_USER,
        reason=REASON,
        totp_confirmed=True,
        second_factor_confirmed=True,
        at=FROZEN,
    )
    assert снят.refusal == RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED, "снятие снятого ряда не названо"
    store.drop_kill_switch()
    пусто = store.disable_kill_switch(
        account=ADMIN_ID,
        actor_login=ADMIN_LOGIN,
        level=KILL_SWITCH_LEVEL_USER,
        reason=REASON,
        totp_confirmed=True,
        second_factor_confirmed=True,
        at=FROZEN,
    )
    assert пусто.published is False, "пустота стала снятым рядом"
    assert пусто.refusal == RISK_KILL_SWITCH_ROW_MISSING, "отказа «ряда нет» в глаголе не слышно"
    чужой = store.disable_kill_switch(
        account=ADMIN_ID,
        actor_login="не-этот-оператор",
        level=KILL_SWITCH_LEVEL_USER,
        reason=REASON,
        totp_confirmed=True,
        second_factor_confirmed=True,
        at=FROZEN,
    )
    assert чужой.refusal == KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED, "чужой оператор глаголу безразличен"
    assert store.kill_switch_view() is None, "ряд вернулся из-за попытки снятия"


def test_карточка_печатает_подписи_строк_кнопку_и_токен_формы_литералами(
    client: TestClient, store: Store
) -> None:
    """Разметка карточки держится текстом страницы: подписи строк, скрытый токен, кнопка.

    Ряды `H0004`–`H0009`, `H0013`, `H0016` матрицы: снятая строка таблицы или скрытое поле
    токена не меняют ни одно значение, которое проверялось раньше, — клетка держится
    буквальною подписью строки и атрибутом поля (`ADR-130` п. 4: форма — токен+два поля).
    """
    store.seed_kill_switch(
        engaged=True,
        level=KILL_SWITCH_LEVEL_USER,
        reason=SEEDED_REASON,
        engaged_by=OPERATOR_LOGIN,
        engaged_at=FROZEN - timedelta(hours=2),
    )
    _войти_до_full(client, store, ADMIN_LOGIN)
    содержимое = page_main(_страница(client).text)
    for подпись in CARD_ROW_CAPTIONS_131:
        assert подпись in содержимое, f"строка карточки напечатана не своей подписью: {подпись!r}"
    assert human_moment(FROZEN - timedelta(hours=2)) in содержимое, "момент не подписан часами"
    assert 'type="hidden" name="csrf_token"' in содержимое, "скрытое поле токена пропало"
    assert '<button type="submit">Снять рубильник</button>' in содержимое
    assert 'name="reason"' in содержимое, "поле причины пропало из формы"
    assert 'name="code"' in содержимое, "поле кода пропало из формы"


def test_карточка_без_отметки_не_печатает_служебные_абзацы(
    client: TestClient, store: Store
) -> None:
    """Пустые ветви разметки печатаются молчанием: абзац отметки, отказа и границы скрыты.

    Ряды `H0019`–`H0021` матрицы: подмена `{% if %}` на безусловную ветвь печатает пустой
    служебный абзац («отметки нет», «слова отказа нет», «границы нет»), и до второй счётки
    это было нечем покрашено.
    """
    store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    _войти_до_full(client, store, ADMIN_LOGIN)
    содержимое = page_main(_страница(client).text)
    assert 'role="status"' not in содержимое, "абзац отметки напечатан без отметки"
    assert "Слово отказа носителя" not in содержимое, "абзац отказа напечатан без отказа"
    assert "<p></p>" not in содержимое, "абзац границы напечатан без границы"


def test_классы_состояний_рубильника_описаны_в_дизайн_слое() -> None:
    """Каждый класс состояния имеет правило в `tbot.css` вне комментария: два вхождения.

    Ряды `L0002`–`L0005` матрицы: снятое css-правило не меняло ни одного текста страницы,
    а одиночная проверка «имя встречается в файле» зелёна и после снятия правила — имя
    остаётся в базовом правиле и в пояснительном комментарии (базовое правило перечисляет
    все селекторы). Второй счёт — число вхождений вне блока комментария: у каждого класса
    состояния их два (базовое правило состояний + своё правило), у `ks-unknown` — одно, и
    он в перечень не входит. Пояснительный комментарий слоя (ряд `L0001`) вторым счётчиком
    не держится намеренно: цвет объясняет проза, а клетку держит правило.
    """
    слой = (Path(__file__).resolve().parents[2] / "apps" / "web" / "static" / "tbot.css").read_text(
        encoding="utf-8"
    )
    без_комментариев = re.sub(r"/\*.*?\*/", "", слой, flags=re.S)
    for селектор in CARD_CSS_CLASSES_131:
        assert без_комментариев.count(селектор) >= 2, (
            f"класс {селектор} не описан правилом дизайн-слоя: вхождений вне комментария"
            f" {без_комментариев.count(селектор)} при ожидаемых двух (базовое + своё правило)"
        )


def test_отказ_кода_totp_при_испорченном_фильтре_журнала_печатается_без_снятия(
    client: TestClient, store: Store
) -> None:
    """Отказ ветви «фильтр не принят» в перепечатке отказа TOTP — тоже состояние, а не 500.

    Ряды `C0020`/`C0021` матрицы: пара `((), False)` при `filters is None` распаковывается
    двумя именами; снятие любого элемента превращает перепечатку отказа в `ValueError`, и
    ни одна прежняя проба этот путь не проходила (у GET-отказа фильтра свой ответ `400`).
    """
    store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = client.post(
        f"{ADMIN_KILL_SWITCH_PATH}?action=no-such-action",
        data={FIELD_REASON: REASON, FIELD_CODE: "000000", CSRF_FORM_FIELD: _токен(client)},
        headers=_заголовки(),
        follow_redirects=False,
    )
    assert ответ.status_code == 401, (
        f"перепечатка отказа при испорченном фильтре ответа {ответ.status_code}: распаковка "
        "пустого представления журнала сломана (непройденный код ниже порога ответа — `401`, "
        "тот же порядок, что у серии отказов выше)"
    )
    содержимое = page_main(ответ.text)
    assert _span(KILL_SWITCH_STATE_ENGAGED) in содержимое, "карточка пропала при отказе"
    view = store.kill_switch_view()
    assert view is not None, "отказ фильтра сдвинул состояние"
    assert view.engaged is True, "отказ фильтра сдвинул состояние"
    assert _журнал(store, KILL_SWITCH_JOURNAL_ACTION) == ()


# ─── отметки итога: закрытый перечень и запрет эха ───────────────────────────────────────────


def test_каждый_код_отметки_показан_карточкой_и_назван_текстом(
    client: TestClient, store: Store
) -> None:
    """Перечень `NOTE_CODES` замкнут: каждую отметку печатает её текст, чужая — нет."""
    assert len(NOTE_CODES) == 10
    _войти_до_full(client, store, ADMIN_LOGIN)
    for note in NOTE_CODES:
        ответ = _страница(client, note=note)
        assert ответ.status_code == 200, f"{note}: {ответ.status_code}"
        assert NOTE_TEXTS[note] in ответ.text, f"отметка {note!r} напечатана не своим текстом"


def test_чужому_и_повторному_коду_отметки_печатается_запасный_текст(
    client: TestClient, store: Store
) -> None:
    """Текст браузера в адресе не печатается эхом: незнакомое — запасная отметка (`ADR-116`)."""
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _страница(client, note="no_such_note")
    assert ответ.status_code == 200, ответ.text
    assert NOTE_TEXTS[NOTE_UNPARSED] in ответ.text
    assert "no_such_note" not in page_main(ответ.text), "текст браузера напечатан эхом"
    ответ2 = client.get(
        f"{ADMIN_SECURITY_PATH}?{NOTE_QUERY}={NOTE_PUBLISHED}&{NOTE_QUERY}={NOTE_REFUSED}",
        headers=_заголовки(),
        follow_redirects=False,
    )
    assert ответ2.status_code == 200, ответ2.text
    assert NOTE_TEXTS[NOTE_UNPARSED] in ответ2.text, "повторный параметр прочитан молча"
    assert NOTE_TEXTS[NOTE_PUBLISHED] not in ответ2.text
    ответ3 = _страница(client)
    assert NOTE_TEXTS[NOTE_UNPARSED] not in ответ3.text, "без отметки страница выдумала итог"


# ─── снятие: допуск, порядок ветвей и неизменность при отказе ─────────────────────────────────


def test_мутация_без_токена_формы_не_меняет_состояния_и_не_пишет_журнал(
    client: TestClient, store: Store
) -> None:
    """Без токена формы мутации нет: цепочка `ADR-008` отрабатывает до носителя рубильника."""
    store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _снять(client, code=_кодTOTP(store), с_токеном=False)
    assert ответ.status_code == 403, (
        f"мутация прошла без токена формы: {ответ.status_code} — отказ охраны токена формы"
        " держит код `403` (`ADR-008`, прецедент `ADR-116`)"
    )
    view = store.kill_switch_view()
    assert view is not None
    assert view.engaged is True
    assert _журнал(store, KILL_SWITCH_JOURNAL_ACTION) == ()


def test_роль_без_допуска_не_снимает_рубильник(client: TestClient, store: Store) -> None:
    """`operator` входит полным сеансом и получает ровно `403`: ярус `TIER_ADMIN` раньше чтения."""
    store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    _войти_до_full(client, store, OPERATOR_LOGIN)
    ответ = _снять(client)
    assert ответ.status_code == 403, f"допуск пропустил роль operator: {ответ.status_code}"
    view = store.kill_switch_view()
    assert view is not None
    assert view.engaged is True
    assert _журнал(store, KILL_SWITCH_JOURNAL_ACTION) == ()


def test_снятие_публикуется_одним_вызовом_и_отмечено_публикацией(
    client: TestClient, store: Store
) -> None:
    """Успешное снятие: `303` с отметкой, ряд перехода, одна строка журнала, перечитанное состояние."""
    store.seed_kill_switch(
        engaged=True,
        level=KILL_SWITCH_LEVEL_USER,
        reason=SEEDED_REASON,
        engaged_by=OPERATOR_LOGIN,
        engaged_at=FROZEN - timedelta(hours=2),
    )
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _снять(client, code=_кодTOTP(store))
    assert _отметка(ответ) == NOTE_PUBLISHED
    view = store.kill_switch_view()
    assert view is not None
    assert view.engaged is False, "состояние осталось включённым"
    assert view.released_by == ADMIN_LOGIN, "ряд снятия назван не вошедшим оператором"
    assert view.released_at == FROZEN, "момент ряда взят не из тестового момента"
    assert view.level == KILL_SWITCH_LEVEL_USER, "уровень ряда правится при снятии"
    assert view.reason == SEEDED_REASON, "причина включения перезаписана причиной снятия"
    assert len(_журнал(store, KILL_SWITCH_JOURNAL_ACTION)) == 1
    assert _журнал(store, "totp.verify_failed") == ()
    перечитано = page_main(_страница(client).text)
    assert _span(KILL_SWITCH_STATE_RELEASED) in перечитано
    assert f'action="{ADMIN_KILL_SWITCH_PATH}"' not in перечитано
    перечитать = client.get(ответ.headers["location"], headers=_заголовки(), follow_redirects=False)
    assert перечитать.status_code == 200, перечитать.text[:300]
    assert (
        NOTE_TEXTS[NOTE_PUBLISHED] in перечитать.text
    ), "перечитанная страница перехода потеряла отметку итога"


def test_повтор_снятия_не_плодит_втораго_ряда_и_журнала(client: TestClient, store: Store) -> None:
    """Снятый ряд — отметка «уже снят» до церемонии: нового ряда и новой строки нет."""
    released_at = FROZEN - timedelta(hours=1)
    store.seed_kill_switch(
        engaged=False,
        level=KILL_SWITCH_LEVEL_USER,
        reason=SEEDED_REASON,
        released_by=ADMIN_LOGIN,
        released_at=released_at,
    )
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _снять(client, code="")
    assert _отметка(ответ) == NOTE_ALREADY_OFF
    view = store.kill_switch_view()
    assert view is not None
    assert view.released_at == released_at, "снятый ряд тронут повтором"
    assert _журнал(store, KILL_SWITCH_JOURNAL_ACTION) == ()


def test_ряда_нет_и_снятия_не_бывает_до_церемонии(client: TestClient, store: Store) -> None:
    """Порядок ветвей: состояние читается до церемонии — пустой код не двигает ленту попыток."""
    store.drop_kill_switch()
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _снять(client, code="")
    assert _отметка(ответ) == NOTE_ABSENT
    assert _журнал(store, "totp.verify_failed") == (), "церемония исполнена при отсутствии ряда"
    assert _журнал(store, KILL_SWITCH_JOURNAL_ACTION) == ()


def test_у_нечитаемом_состоянии_снятие_отвергнуто_до_церемонии(
    client: TestClient, store: Store
) -> None:
    """Пока состояние не прочитано, снятие не исполняется: «снято» и «не прочитано» разные слова."""
    store.make_kill_switch_unreadable()
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _снять(client, code="")
    assert _отметка(ответ) == NOTE_UNREADABLE
    assert _журнал(store, "totp.verify_failed") == ()
    assert _журнал(store, KILL_SWITCH_JOURNAL_ACTION) == ()


def test_неназванная_причина_отвергнута_до_церемонии(client: TestClient, store: Store) -> None:
    """§6.3 требует названной причины: пустое поле — отметка, а не попытка кода."""
    store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _снять(client, reason="   ", code="")
    assert _отметка(ответ) == NOTE_REASON_MISSING
    assert _журнал(store, "totp.verify_failed") == ()
    view = store.kill_switch_view()
    assert view is not None
    assert view.engaged is True
    assert _журнал(store, KILL_SWITCH_JOURNAL_ACTION) == ()


def test_непройденный_код_totp_не_снимает_и_двигает_ленту(client: TestClient, store: Store) -> None:
    """Пустой код — `400` без ленты, чужой — отказ с одной строкой `totp.verify_failed` (§8.7)."""
    store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ_пусто = _снять(client, code="")
    assert ответ_пусто.status_code == 400, f"пустой код ответил {ответ_пусто.status_code}"
    assert _журнал(store, "totp.verify_failed") == (), "пустой код двигает ленту попыток"
    ответ_чужой = _снять(client, code="000000")
    assert ответ_чужой.status_code == 401, f"чужой код ответил {ответ_чужой.status_code}"
    assert len(_журнал(store, "totp.verify_failed")) == 1
    view = store.kill_switch_view()
    assert view is not None
    assert view.engaged is True
    assert _журнал(store, KILL_SWITCH_JOURNAL_ACTION) == ()
    assert _span(KILL_SWITCH_STATE_ENGAGED) in page_main(
        ответ_чужой.text
    ), "перепечатанная страница раздела потеряла карточку состояния"


def test_серия_чужих_кодов_закрывает_окно_и_отвечает_ровно_403(
    kek: Path, settings: Settings, clock: Clock
) -> None:
    """Серия чужих кодов: неудачи — `401`, закрытое окно адреса — ровно `403` (приём `ADR-118`).

    Литерал `403` в колбэке `denied` у `kill_switch_disable` — единственный кодовый
    ответ раздела при бане окна или закрытии учётной записи. Очередь отказов
    замерена: §8.2 закрывает окно адреса раньше учётной записи
    (`IP_BAN_THRESHOLD` неудач меньше `TOTP_MAX_FAILED_CODES`), поэтому попыток
    ровно `IP_BAN_THRESHOLD`: первые — `401` (ветвь `render` в `totp.py`), последняя
    — `403`. Без этой прозы подмена `403 → 404` в `admin_security` была бы нечем
    не покрашена: чужой код без бана отвечает `401` другой ветвью, а отказ
    `привязки нет` держит `403` своей прозой у `totp.py` (ряд `W0004` матрицы
    веб-плоскости рубильника). Перепечатка отказа держит и карточку,
    и строки ленты попыток: `rows`/`truncated` в `_post_refusal_response` подменой
    не должны терять их (ряды `C0020`/`C0021`).
    """
    secret_box: dict[UUID, str] = {}
    memory = Store(secret_box)
    _учётка(memory, ADMIN_LOGIN, role="admin", user_id=ADMIN_ID)
    _привязать(memory, load_key_ring(kek), ADMIN_ID, secret_box)
    memory.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    with build_client(memory, settings) as test_client:
        set_kek_file(test_client, kek)
        _войти_до_full(test_client, memory, ADMIN_LOGIN)
        assert clock.now == FROZEN, "тестовое время не заморожено"
        for attempt in range(1, IP_BAN_THRESHOLD):
            отказ = _снять(test_client, code="000000")
            assert (
                отказ.status_code == 401
            ), f"попытка {attempt}: чужой код ответил {отказ.status_code}"
        закрыт = _снять(test_client, code="000000")
        assert закрыт.status_code == 403, f"закрытое окно адреса ответило {закрыт.status_code}"
        содержимое = page_main(закрыт.text)
        assert (
            _span(KILL_SWITCH_STATE_ENGAGED) in содержимое
        ), "отказ-бан потерял карточку состояния"
        assert (
            "totp.verify_failed" in содержимое
        ), "перепечатка отказа потеряла строки ленты попыток"
        assert "auth.address_banned" in содержимое, "перепечатка отказа потеряла строку бана окна"
    assert IP_BAN_THRESHOLD < TOTP_MAX_FAILED_CODES, (
        "окно адреса закрывается не раньше учётной записи " "— очередь отказов в тесте иная"
    )
    assert len(_журнал(memory, "totp.verify_failed")) == IP_BAN_THRESHOLD
    assert len(_журнал(memory, "auth.address_banned")) == 1, "бан окна назван не ровно один раз"
    view = memory.kill_switch_view()
    assert view is not None, "отказ TOTP потерял состояние рубильника"
    assert view.engaged is True, "отказ TOTP сдвинул состояние рубильника"
    assert _журнал(memory, KILL_SWITCH_JOURNAL_ACTION) == ()


def test_у_оператора_без_привязки_снятия_нет_и_лента_не_двигается(
    kek: Path, settings: Settings
) -> None:
    """Подтверждённой привязки у вошедшего нет — `403` до всякого перехода (§8.1, `ADR-027`)."""
    secret_box: dict[UUID, str] = {}
    memory = Store(secret_box)
    _учётка(memory, ADMIN_LOGIN, role="admin", user_id=ADMIN_ID)
    with build_client(memory, settings) as test_client:
        set_kek_file(test_client, kek)
        _войти_до_full(test_client, memory, ADMIN_LOGIN)
        memory.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
        ответ = test_client.post(
            ADMIN_KILL_SWITCH_PATH,
            data={
                FIELD_REASON: REASON,
                FIELD_CODE: "123456",
                CSRF_FORM_FIELD: _токен(test_client),
            },
            headers=_заголовки(),
            follow_redirects=False,
        )
        assert ответ.status_code == 403, f"привязки нет, а ответ {ответ.status_code}"
        assert _журнал(memory, "totp.verify_failed") == ()
        view = memory.kill_switch_view()
        assert view is not None
        assert view.engaged is True


def test_при_пропаже_записи_учётки_мутация_отвергнута_до_отметки(
    client: TestClient, store: Store
) -> None:
    """Сеанс жив, а строки учётной записи нет: охрана отказывает безлико до обработчика.

    Так держится и порядок `load_account`/`enforce_role` (`ADR-017`, `ADR-020` п. 6), и то, что
    на испорченных данных снятие не исполняется: ни отметки на перенаправлении (его нет), ни
    церемонии, ни перехода состояния. Оборонительная ветвь `actor is None` в обработчике —
    та же страховка, что у сброса 2FA (`ADR-027`), и оффлайн-пробе она не доступна: охрана
    не пускает в обработчик.
    """
    store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    _войти_до_full(client, store, ADMIN_LOGIN)
    токен = _токен(client)  # токен читается, пока учётка ещё есть: предмет проверки — сама мутация
    store.drop_user(ADMIN_LOGIN)
    ответ = client.post(
        ADMIN_KILL_SWITCH_PATH,
        data={FIELD_REASON: REASON, FIELD_CODE: "", CSRF_FORM_FIELD: токен},
        headers=_заголовки(),
        follow_redirects=False,
    )
    assert ответ.status_code == 403
    assert ответ.headers.get("location") is None, "отказ не обязан печатать отметку раздела"
    assert _журнал(store, KILL_SWITCH_JOURNAL_ACTION) == ()
    view = store.kill_switch_view()
    assert view is not None
    assert view.engaged is True


def test_глобальный_уровень_требует_второго_фактора_и_отказ_назван(
    client: TestClient, store: Store
) -> None:
    """TOTP оператора мало для `глобального` уровня: слой отказывает словом, страница — отметкой."""
    store.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_GLOBAL, reason=SEEDED_REASON)
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _снять(client, code=_кодTOTP(store))
    assert _отметка(ответ) == NOTE_SECOND_FACTOR
    view = store.kill_switch_view()
    assert view is not None
    assert view.engaged is True, "глобальный ряд снят без второго фактора"
    assert _журнал(store, KILL_SWITCH_JOURNAL_ACTION) == ()
    assert _span(KILL_SWITCH_STATE_ENGAGED) in page_main(_страница(client).text)
    assert NOTE_TEXTS[NOTE_SECOND_FACTOR] in _страница(client, note=NOTE_SECOND_FACTOR).text


# ─── перевод слов отказа: закрытый перечень веб-половины ─────────────────────────────────────


class _Отказник(MemoryStore):
    """Память, чей глагол возвращает названное слово отказа: проба перевода, а не носителя."""

    def __init__(self, refusal: str) -> None:
        super().__init__()
        self._refusal = refusal
        self.calls = 0

    def disable_kill_switch(
        self,
        *,
        account: UUID,
        actor_login: str,
        level: str,
        reason: str,
        totp_confirmed: bool,
        second_factor_confirmed: bool,
        at: datetime,
    ) -> KillSwitchDischargeOutcome:
        self.calls += 1
        return KillSwitchDischargeOutcome(
            published=False, refusal=self._refusal, journal_row_id=None
        )


@pytest.mark.parametrize(
    ("слово", "ожидаемая_отметка"),
    [
        (RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED, NOTE_SECOND_FACTOR),
        (RISK_KILL_SWITCH_LEVEL_UNKNOWN, NOTE_LEVEL_UNKNOWN),
        (KILL_SWITCH_REFUSAL_UNNAMED, NOTE_UNNAMED),
        ("KILL_SWITCH_СОВСЕМ_НОВОЕ_СЛОВО", NOTE_REFUSED),
        (KILL_SWITCH_JOURNAL_ACTION, NOTE_REFUSED),
    ],
)
def test_слово_отказа_носителя_переведено_отметкой_а_не_молчанием(
    слово: str, ожидаемая_отметка: str, settings: Settings, kek: Path, clock: Clock
) -> None:
    """Ни один отказ не сворачивается в молчание: перевод закрыт словарём `REFUSAL_TO_NOTE`."""
    assert clock() == FROZEN, "проверка перевода живёт на замороженном моменте"
    memory = _Отказник(слово)
    secret_box: dict[UUID, str] = {}
    _учётка(memory, ADMIN_LOGIN, role="admin", user_id=ADMIN_ID)
    _привязать(memory, load_key_ring(kek), ADMIN_ID, secret_box)
    memory.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    with build_client(memory, settings) as test_client:
        set_kek_file(test_client, kek)
        _войти_до_full(test_client, memory, ADMIN_LOGIN)
        secret = secret_box[ADMIN_ID]
        ответ = test_client.post(
            ADMIN_KILL_SWITCH_PATH,
            data={
                FIELD_REASON: REASON,
                FIELD_CODE: totp_code(secret, FROZEN),
                CSRF_FORM_FIELD: _токен(test_client),
            },
            headers=_заголовки(),
            follow_redirects=False,
        )
        assert _отметка(ответ) == ожидаемая_отметка, f"{слово}: отметка не та"
        assert isinstance(memory, _Отказник)
        assert (
            memory.calls == 1
        ), "глагол носителя позван не один раз — у веб-половины не должно быть второго пути"


# ─── цена страницы: одно чтение ряда, два обращения к журналу ────────────────────────────────


class _Счётчик(MemoryStore):
    """Память со счётчиками чтений: цена раздела измеряется, а не описывается словами."""

    def __init__(self) -> None:
        super().__init__()
        self.kill_reads = 0
        self.journal_reads = 0
        self.integrity_reads = 0
        self._внутри_глагола = False

    def disable_kill_switch(
        self,
        *,
        account: UUID,
        actor_login: str,
        level: str,
        reason: str,
        totp_confirmed: bool,
        second_factor_confirmed: bool,
        at: datetime,
    ) -> KillSwitchDischargeOutcome:
        # Внутреннее чтение самого зеркала — это носитель, а не веб-слой: цена измеряется
        # слоем, поэтому счётчик на время глагола глушится (приём счётчика вызовов `ADR-047`).
        self._внутри_глагола = True
        try:
            return super().disable_kill_switch(
                account=account,
                actor_login=actor_login,
                level=level,
                reason=reason,
                totp_confirmed=totp_confirmed,
                second_factor_confirmed=second_factor_confirmed,
                at=at,
            )
        finally:
            self._внутри_глагола = False

    def kill_switch_state(self) -> KillSwitchView:
        if not self._внутри_глагола:
            self.kill_reads += 1
        return super().kill_switch_state()

    def audit_journal_page(
        self,
        *,
        since: datetime,
        until: datetime,
        limit: int,
        action: str | None = None,
        actor: UUID | None = None,
    ) -> tuple[JournalRow, ...]:
        self.journal_reads += 1
        if action == "integrity.audit_chain":
            self.integrity_reads += 1
        return super().audit_journal_page(
            since=since, until=until, limit=limit, action=action, actor=actor
        )


def test_цена_страницы_один_ряд_и_два_обращения_к_журналу(settings: Settings, clock: Clock) -> None:
    """Карточка читает ряд один раз; фильтр-отказ не обращается к журналу вовсе (`ADR-048` п. 3)."""
    assert clock() == FROZEN, "проверка цены живёт на замороженном моменте"
    memory = _Счётчик()
    _учётка(memory, ADMIN_LOGIN, role="admin", user_id=ADMIN_ID)
    memory.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    with build_client(memory, settings) as test_client:
        _войти_до_full(test_client, memory, ADMIN_LOGIN)
        memory.kill_reads = memory.journal_reads = memory.integrity_reads = 0
        ответ = _страница(test_client)
        assert ответ.status_code == 200, ответ.text[:300]
        assert memory.kill_reads == 1, f"ряд рубильника прочитан {memory.kill_reads} раз(а)"
        assert memory.journal_reads == 2, (
            f"обращений к журналу {memory.journal_reads}: страница раздела — таблица плюс "
            "строка ежедневной проверки (`ADR-048` п. 3), третьего обращения быть не должно"
        )
        assert memory.integrity_reads == 1
        memory.kill_reads = memory.journal_reads = 0
        отказ = _страница(test_client, query="action=no-such-action")
        assert отказ.status_code == 400, отказ.status_code
        assert memory.journal_reads == 0, "журнал читается до разбора фильтра"
        assert memory.kill_reads == 1, "карточка состояния пропала при отказе фильтра"


def test_снятие_читает_состояние_один_раз_без_второго_select(
    settings: Settings, kek: Path, clock: Clock
) -> None:
    """Путь мутации: одно чтение состояния и ни одного обращения к журналу ради ответа о мутации."""
    assert clock() == FROZEN, "проверка цены живёт на замороженном моменте"
    secret_box: dict[UUID, str] = {}
    memory = _СчётчикСBox(secret_box)
    _учётка(memory, ADMIN_LOGIN, role="admin", user_id=ADMIN_ID)
    _привязать(memory, load_key_ring(kek), ADMIN_ID, secret_box)
    memory.seed_kill_switch(engaged=True, level=KILL_SWITCH_LEVEL_USER, reason=SEEDED_REASON)
    with build_client(memory, settings) as test_client:
        set_kek_file(test_client, kek)
        _войти_до_full(test_client, memory, ADMIN_LOGIN)
        memory.kill_reads = memory.journal_reads = 0
        ответ = test_client.post(
            ADMIN_KILL_SWITCH_PATH,
            data={
                FIELD_REASON: REASON,
                FIELD_CODE: totp_code(secret_box[ADMIN_ID], FROZEN),
                CSRF_FORM_FIELD: _токен(test_client),
            },
            headers=_заголовки(),
            follow_redirects=False,
        )
        assert _отметка(ответ) == NOTE_PUBLISHED
        assert memory.kill_reads == 1, f"чтений состояния мутацией {memory.kill_reads}"
        assert memory.journal_reads == 0, "веб-слой читает журнал ради ответа о мутации"


class _СчётчикСBox(_Счётчик):
    """Счётчик чтений с секретом привязки: код строится тем же кольцом, что у приложения."""

    def __init__(self, secret_box: dict[UUID, str]) -> None:
        super().__init__()
        self.secret_box = secret_box
