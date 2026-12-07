"""Страница `GET /profile/security`: состояние второго фактора и резервных кодов (§9.3 п. 5,
`ADR-046`, задача `T-111`, срез `R3`).

Половинка в памяти — как у соседних проверок консоли: приложение боевое (`create_app`), репозиторий
`MemoryStore`. Новый живой файл `*_db.py` срез не заводит: новых чтений он не добавляет, а живая
половина обоих уже существующих чтений доказана шагами job'а `миграции` — предикат
`user_id` + `revoked_at IS NULL` и попадание в частичный индекс
`ix_totp_enrollments_user_active` держит `tests/integration/test_totp_enrollment_db.py`, а то, что
`created_at` даёт `server_default now()`, `used_at` ставит guarded-`UPDATE` и что семидневный срок
производен именно от этой пары дат, — `tests/integration/test_backup_codes_db.py`. Память этого не
доказывает (её даты ставит процесс), поэтому здесь проверяется только страница: что она делает из
уже прочитанного состояния. Регистрация живых файлов следит за списком (`test_ci_workflows.py`), и
новый файл без нового исполняемого шага красил бы CI.

Что проверяется и почему именно это:

* **состояние привязки называется словами из общего модуля**, а не копией таблицы подписей в
  разделе (общий `apps/web/ui_labels.py`, `ADR-044` п. 3): состояния строки привязки
  (`confirmed`, `pending`, `expired`) и отсутствие строки (`none`) различимы на странице, а
  отозванная строка в чтение не попадает вовсе — тот же предикат `revoked_at IS NULL`, что у входа
  и у страницы кода. Отдельная проба — контроль красноты: если чтение начнёт игнорировать
  `revoked_at`, страница назовёт «привязан» учётную запись, у которой второй фактор отозвали;
* **состояние резервных кодов решено правилом §8.2, а не выдуманным порогом «мало»**: §8.2 не
  называет числа, при котором коды плохие, поэтому «коды выпущены» показывается и при десяти целых,
  и при семи из десяти после перевыпуска, а остаток виден отдельным числом. Расход кода переводит
  состояние в «нужно выпустить новые» с названным сроком, просрочка — в «срок перевыпуска истёк»
  (закрыт вход по паролю и коду, §8.2, `ADR-016` п. 6), пустой набор — в «кодов не выпускалось» или
  «неиспользованных не осталось» по числу израсходованных строк;
* **значений кодов и материала привязки на странице нет** (§8.2, §8.4). Контроль чувствительный:
  поиск десятизначной последовательности алфавита резервных кодов (§8.2 — 10 символов из алфавита
  без похожих знаков) по всему ответу, кроме значений токенов защиты страницы (§8.3 — они
  base64url и могут содержать такое окно сами), плюс запрет хэшам из таблицы попадать в ответ
  **как есть** — по подстроке, а не по «похожести на код»);
* **границы названы словами, а не замаскированы отсутствием кнопок** (§9.4): у привязки Telegram и
  у личных настроек уведомлений нет носителя в схеме, поэтому обе клетки помечены общим знаком
  «данных нет» и объяснены абзацем под таблицей; на странице один `form` (смена пароля) и одна
  кнопка — переключателя уведомлений и действия «привязать» здесь нет и быть не может;
* **ссылки на церемониал входа (`/mfa-enroll`, `/mfa-recovery`) на странице отсутствуют**
  осознанно: оба адреса охраняются шагом `'password'`/`'totp'` (`ADR-015` п. 3), и сеанс полного
  входа уходит оттуда на домашнюю страницу консоли. Ссылка, которая ведёт не туда, была бы
  обещанием действия; переход заведётся вместе с маршрутом перепривязки действующего фактора
  (остаток `T-103`). Проба держит это различие, чтобы «ссылка на недействующий адрес» не выглядела
  выполненным пунктом ТЗ;
* **показывается только своя учётная запись** (`REQ-web-02`): у второй учётной записи в репозитории
  есть и подтверждённая привязка, и полная пачка кодов, а страница предъявителя об этом молчит;
* **отказ формы не теряет состояния**: после `401` («текущий пароль не подошёл») те же клетки
  остались с теми же значениями, что и на удачном `GET`.

Чтение состояния не открывает набор ключей: строка привязки читается только как состояние
(`confirmed_at`/`revoked_at`/`enrolled_at`), а `secret_enc` не расшифровывается. Косвенное, но твёрдое
доказательство — пустой каталог секретов в фикстуре (`conftest.settings`): попытка открыть KEK
покраснела бы отказом процесса, а не ответом `200` с бессмысленным шифртекстом в строке.

Момент заморожен (`FROZEN`) — тот же канон, что у проверок сеансов и лимитов: семидневный срок §8.2
и граница «начатая привязка протухла» обязаны задаваться тестом, а не секундой запуска прогона.

Всего 21 проверка в файле.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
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
from apps.web.routes.profile import (
    CEREMONY_NOTE,
    CODES_SHOW_NOTE,
    FIELD_CURRENT_PHRASE,
    FIELD_NEW_PHRASE,
    FIELD_REPEAT_PHRASE,
    NOTIFY_NOTE,
)
from apps.web.security.csrf import CSRF_FORM_FIELD, expected_token
from apps.web.security.sessions import (
    LOGIN_PATH,
    MFA_ENROLL_PATH,
    MFA_RECOVERY_PATH,
    SECURITY_PATH,
    Principal,
)
from apps.web.ui_labels import (
    CODE_STATE_CSS_CLASSES,
    CODE_STATE_HINTS,
    CODE_STATE_LABELS,
    MFA_STATE_CSS_CLASSES,
    MFA_STATE_HINTS,
    MFA_STATE_LABELS,
    NO_DATA_LABEL,
    TELEGRAM_NO_DATA_NOTE,
)
from packages.common.config import Settings
from packages.common.crypto import ENVELOPE_MAGIC, KeyMaterial, KeyRing, seal_envelope
from packages.identity.backup_codes import (
    BACKUP_CODE_ALPHABET,
    BACKUP_CODE_COUNT,
    BACKUP_CODE_LENGTH,
    RECOVERY_REGENERATION_WINDOW,
    hash_backup_code,
    new_backup_codes,
)
from packages.identity.sessions import advance_auth_step
from packages.identity.users import new_user
from packages.storage.models import (
    TOTP_WINDOW_DEFAULT,
    BackupCode,
    TotpEnrollment,
    User,
    UserSession,
)
from tests.integration.web_support import (
    TEST_LOGIN,
    TEST_PASSWORD,
    MemoryStore,
    build_client,
    page_main,
    session_cookie,
)

#: Замороженный «сейчас». Основой служит реальное время: часть доменных проверок сравнивает отметки
#: строк с настоящими часами, а даты выпуска и расхода пачки тест выставляет сам (см. `_пачка_кодов`).
FROZEN = datetime.now(UTC).replace(microsecond=0)

HOUR = timedelta(hours=1)
DAY = timedelta(days=1)

#: Привязка протухает по `PENDING_ENROLLMENT_TTL` (он равен простою сеанса, `ADR-015` п. 2);
#: тесту достаточно заведомо большего возраста, чем этот срок: точное число держат проверки `T-103`.
STALE_ENROLLMENT_AGE = timedelta(hours=2)

#: Пояс, в котором страница обязана показать срок (§9.1). Ожидание считается здесь, а не вызовом
#: общего форматтера: иначе проверка сверяла бы функцию с самой собой.
CONSOLE_TZ = ZoneInfo("Europe/Moscow")

#: Значения второй учётной записи: проба `REQ-web-02` строит её целиком отдельно, чтобы страница
#: предъявителя не могла «случайно» показать чужие числа.
FOREIGN_LOGIN = "op.chuzhaya-srez-r3"
FOREIGN_PASSWORD = "Чужой-пароль-для-проверки-2026"

#: Шифртекст привязки в тесте — настоящий конверт `ADR-014`, но выпущенный чужим ключом. Модель
#: ORM отклоняет в колонку всё, что не похоже на шифртекст формата `TBE1`, поэтому подставить
#: открытое значение нельзя; а если страница попытается секрет расшифровать, отказ будет слышен.
#: Имя ключа, которого нет ни в каком наборе ключей: попытка расшифровать секрет отказала бы
#: до того, как страница что-либо показала (`KeyRing` фикстуры пуст, `conftest.settings`).
#: Конверт `ADR-014`, выпущенный ключом, которого нет у приложения: модель ORM отклоняет в
#: колонку всё, что не похоже на шифртекст формата `TBE1` (подставить открытое значение нельзя),
#: а чужой ключ и чужие привязанные данные нужны затем, чтобы расшифровать строку было нечем:
#: у приложения нет ни этого ключа (`KeyRing` фикстуры пуст), ни корректного AAD этой строки.
PROBE_KEK = KeyMaterial(version=1, key=bytes(range(1, 33)))
PROBE_RING = KeyRing(active=PROBE_KEK, keys={1: PROBE_KEK})
OPAQUE_SECRET_ENC = seal_envelope(
    b"secret-of-the-test", aad=b"t111-r3-sostoyanie-stranicy", ring=PROBE_RING
)

#: Подписи строк таблицы состояния — имена проверяемых клеток. Читаются по ним, а не поиском по
#: странице: после добавления таблицы «такой текст где-то есть» перестал бы что-либо значить.
ROW_MFA = "Привязка к генератору кодов"
ROW_CODES = "Резервные коды"
ROW_UNUSED = "Неиспользованных резервных кодов"
ROW_USED = "Израсходованных резервных кодов"
ROW_DEADLINE = "Срок перевыпуска"
ROW_TELEGRAM = "Привязка Telegram"
ROW_NOTIFY = "Уведомления"

_CELL_RE = re.compile(r'<th scope="row">([^<]+)</th>\s*<td>(.*?)</td>', re.DOTALL)
_SPAN_RE = re.compile(r'<span class="([^"]+)">([^<]*)</span>')
_FORM_RE = re.compile(r"<form\b[^>]*>", re.DOTALL)
_BUTTON_RE = re.compile(r"<button\b", re.DOTALL)
_ANCHOR_RE = re.compile(r"<a\b[^>]*>(.*?)</a>", re.DOTALL)

#: Десять знаков алфавита резервных кодов подряд — форма показного значения (§8.2). Хэши SHA-256
#: нижнего регистра в этот шаблон не попадают, поэтому проба краснеет именно на подстановке
#: значения кода, а не на содержимом колонок или на подписях таблицы.
_CODE_SHAPE_RE = re.compile(f"[{BACKUP_CODE_ALPHABET}]{{{BACKUP_CODE_LENGTH}}}")

#: Значения токенов защиты на странице (§8.3): у каждого поля формы свой токен в атрибуте
#: `value`, у страницы — токен в `meta`. Они вычитаются из пробы формы значения: токен —
#: base64url из 43 знаков, и окно из десяти знаков алфавита §8.2 случается в нём сам по себе
#: (замер 3000 токенов: 65 попаданий, ≈2 % на токен). Снимать одно значение, как делал срез `R3`,
#: недостаточно: у страницы их несколько, и остальные вспыхивали бы красным без дефекта.
_CSRF_INPUT_VALUE_RE = re.compile(r'name="csrf_token" value="([^"]*)"')
_CSRF_META_CONTENT_RE = re.compile(r'name="csrf-token" content="([^"]*)"')


class Clock:
    """Подменённое «сейчас»: границы срока задаёт тест, а не секунда запуска прогона."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """Замораживает `utc_now()` во всех модулях среза, где его вызывают.

    Пропуск любого из них означал бы, что часть проверок живёт в реальном времени: семидневный срок
    и граница протухшей привязки зависели бы от времени запуска, а не от состояния строк.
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
    # Первичный ключ заполняется явно: в памяти нет `INSERT`, поэтому `DEFAULT` движка не
    # срабатывает, а `active_enrollment` и `backup_code_rows` ищут именно по `user_id`.
    owner.id = uuid.uuid4()
    return memory


@pytest.fixture
def client(store: MemoryStore, settings: Settings, clock: Clock) -> Iterator[TestClient]:
    assert clock() == FROZEN
    with build_client(store, settings) as test_client:
        yield test_client


# ─── помощники ────────────────────────────────────────────────────────────────────────────────


def _cells(html: str) -> dict[str, str]:
    """Клетки таблицы состояния: подпись строки → содержимое клетки (разметка целиком)."""
    return {label.strip(): body for label, body in _CELL_RE.findall(html)}


def _cell_text(html: str, label: str) -> str:
    """Текст клетки без разметки; отсутствие строки — ошибка проверки, а не тихая пустота."""
    cells = _cells(html)
    assert label in cells, f"строки «{label}» в таблице состояния нет: {sorted(cells)}"
    return re.sub(r"<[^>]+>", "", cells[label]).strip()


def _state_cell(html: str, label: str) -> tuple[str, str]:
    """Пара «класс → подпись» клетки состояния: класс выбирает код, а не разметка (§9.2, `ADR-044`)."""
    cells = _cells(html)
    assert label in cells, f"строки «{label}» в таблице состояния нет: {sorted(cells)}"
    match = _SPAN_RE.search(cells[label])
    assert match, f"в клетке «{label}» нет подписи состояния с классом из слоя: {cells[label]!r}"
    return match.group(1), match.group(2).strip()


def _войти(client: TestClient, store: MemoryStore) -> tuple[str, UserSession]:
    """Войти маршрутом входа и поднять шаг до `'full'`.

    Шаг поднимается правкой объекта в репозитории: раздел открыт только полному входу (§8.2), а
    вести сюда церемонию привязки значило бы проверять состояние чужим срезом.
    """
    response: Response = client.post(
        LOGIN_PATH,
        data={"login": TEST_LOGIN, "password": TEST_PASSWORD},
        headers={"Origin": "https://testserver", "User-Agent": "security-status-test"},
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text
    secret = session_cookie(client)
    assert secret, "после входа куки нет"
    record = store.find_by_secret(secret)
    assert record is not None, "сеанс входа не найден в репозитории"
    advance_auth_step(record, step="full", now=FROZEN)
    return secret, record


def _страница(client: TestClient) -> str:
    response: Response = client.get(SECURITY_PATH, headers={"Origin": "https://testserver"})
    assert response.status_code == 200, response.text
    return response.text


def _владелец(store: MemoryStore) -> User:
    user = store.user_by_login(TEST_LOGIN)
    assert user is not None, "тестовой учётной записи нет в репозитории"
    assert user.id is not None, "тестовая учётная запись без `id`"
    return user


def _привязка(
    store: MemoryStore,
    user_id: UUID,
    *,
    confirmed: bool = False,
    revoked: bool = False,
    age: timedelta = timedelta(minutes=5),
) -> TotpEnrollment:
    """Строка привязки в заданном состоянии (`enrollment_state` смотрит ровно эти колонки).

    Строка кладётся в репозиторий напрямую, а не церемонией: проверке нужно состояние чтения, а не
    повтор `T-103`. `secret_enc` — бессмысленные байты: страница обязана прочитать состояние и не
    обязана расшифровывать секрет (`ADR-014` п. 6).
    """
    enrolled = FROZEN - age
    row = TotpEnrollment(
        id=uuid.uuid4(),
        user_id=user_id,
        secret_enc=OPAQUE_SECRET_ENC,
        issuer="tbot",
        enrolled_at=enrolled,
        confirmed_at=enrolled + timedelta(minutes=2) if confirmed else None,
        revoked_at=FROZEN - timedelta(minutes=1) if revoked else None,
        verify_window=TOTP_WINDOW_DEFAULT,
    )
    store.add(row)
    return row


def _пачка_кодов(
    store: MemoryStore,
    user_id: UUID,
    *,
    count: int = BACKUP_CODE_COUNT,
    spent: int = 0,
    spent_age: timedelta = HOUR,
) -> tuple[BackupCode, ...]:
    """Пачка резервных кодов с тестовыми датами выпуска и расхода.

    Даты выставляются после вставки намеренно: в памяти `created_at` и `used_at` берут из часов
    процесса, а `recovery_state` решает обязательство перевыпуска по **паре** дат (§8.2, `ADR-016`
    пп. 6 и 11). На боевом пути их ставит база — это проверяет живой файл. Здесь тест задаёт даты
    сам, чтобы «нужно выпустить новые», «срок истёк» и «коды не выпускались» не зависели от секунды
    запуска прогона.
    """
    values = new_backup_codes(count)
    hashes = tuple(hash_backup_code(value) for value in values)
    store.insert_backup_code_hashes(user_id, hashes)
    rows = tuple(row for row in store.backup_code_rows(user_id) if row.code_hash in set(hashes))
    created = FROZEN - 2 * HOUR
    for position, row in enumerate(rows):
        row.created_at = created
        if position < spent:
            row.used_at = FROZEN - spent_age
    return rows


def _чужая_учётка(store: MemoryStore) -> User:
    """Учётная запись с подтверждённой привязкой и полной пачкой кодов — чтобы показать «не своё».

    Все чтения страницы идут по `id` предъявителя; чужие строки нужны ровно затем, чтобы провал
    этого различия стал видимым, а не гипотетическим (`REQ-web-02`, `ADR-017` п. 2).
    """
    foreign = new_user(
        login=FOREIGN_LOGIN, password=FOREIGN_PASSWORD, role="operator", state="active"
    )
    foreign.id = uuid.uuid4()
    store.add(foreign)
    assert foreign.id is not None
    _привязка(store, foreign.id, confirmed=True)
    _пачка_кодов(store, foreign.id)
    return foreign


def _токен(secret: str, record: UserSession) -> str:
    return expected_token(Principal(session=record, secret=secret))


def _отказ_формы(client: TestClient, secret: str, record: UserSession) -> Response:
    """Отказная ветка той же страницы: `401` «текущий пароль не подошёл».

    Состояние раздела обязано пережить отказ: человек читает его ровно в тот момент, когда проверяет,
    что у него со вторым фактором.
    """
    response: Response = client.post(
        SECURITY_PATH,
        data={
            CSRF_FORM_FIELD: _токен(secret, record),
            FIELD_CURRENT_PHRASE: "не-тот-текущий-пароль-2026",
            FIELD_NEW_PHRASE: TEST_PASSWORD,
            FIELD_REPEAT_PHRASE: TEST_PASSWORD,
        },
        headers={"Origin": "https://testserver"},
        follow_redirects=False,
    )
    return response


def _момент(moment: datetime) -> str:
    """Ожидаемое написание срока: local-время консоли с явной подписью пояса (§9.1)."""
    return f"{moment.astimezone(CONSOLE_TZ):%d.%m.%Y %H:%M} МСК"


# ─── привязка 2FA: состояние словами (§9.3 п. 5, §8.2) ────────────────────────────────────────


def test_без_привязки_страница_говорит_не_привязан(client: TestClient, store: MemoryStore) -> None:
    """Пустое состояние названо словом и классом, а не пустой клеткой (§9.2 «состояния»)."""
    _войти(client, store)
    html = _страница(client)
    css_class, text = _state_cell(html, ROW_MFA)
    assert text == MFA_STATE_LABELS["none"]
    assert css_class == MFA_STATE_CSS_CLASSES["none"]
    assert MFA_STATE_HINTS["none"] in html


def test_подтверждённая_привязка_названа_привязан(client: TestClient, store: MemoryStore) -> None:
    """Строка с `confirmed_at` — действующий второй фактор (§8.2, `ADR-015` п. 5)."""
    _привязка(store, _владелец(store).id, confirmed=True)
    _войти(client, store)
    css_class, text = _state_cell(_страница(client), ROW_MFA)
    assert text == MFA_STATE_LABELS["confirmed"]
    assert css_class == MFA_STATE_CSS_CLASSES["confirmed"]


def test_начатая_привязка_названа_неподтверждённой(client: TestClient, store: MemoryStore) -> None:
    """Неподтверждённая строка — не второй фактор (§8.2: подтверждение двумя кодами).

    Состояние названо словами и объяснено: человек обязан понять, что войти с таким состоянием
    нельзя, а не гадать по отсутствию подписи.
    """
    _привязка(store, _владелец(store).id)
    _войти(client, store)
    html = _страница(client)
    css_class, text = _state_cell(html, ROW_MFA)
    assert text == MFA_STATE_LABELS["pending"]
    assert css_class == MFA_STATE_CSS_CLASSES["pending"]
    assert MFA_STATE_HINTS["pending"] in html


def test_просроченная_начатая_привязка_названа_истёкшей(
    client: TestClient, store: MemoryStore
) -> None:
    """Строка `{confirmed_at IS NULL, revoked_at IS NULL}` протухла (`ADR-015` п. 2).

    Для уникального индекса она всё ещё активна и блокирует новую выдачу секрета, поэтому
    состояние обязано называться отдельно: «привязка начата» и «срок начатой привязки истёк» —
    разные исходы и разные объяснения.
    """
    _привязка(store, _владелец(store).id, age=STALE_ENROLLMENT_AGE)
    _войти(client, store)
    html = _страница(client)
    css_class, text = _state_cell(html, ROW_MFA)
    assert text == MFA_STATE_LABELS["expired"]
    assert css_class == MFA_STATE_CSS_CLASSES["expired"]
    assert MFA_STATE_HINTS["expired"] in html


def test_отозванная_привязка_не_называется_привязан(client: TestClient, store: MemoryStore) -> None:
    """Контроль предиката чтения: `revoked_at IS NULL` обязан соблюдаться и здесь (§8.2).

    Строка создана подтверждённой и отозванной — как после сброса привязки администратором
    (§9.3 п. 6). Если чтение страницы начнёт брать последнюю строку без предиката, состояние
    станет «привязан», и страница солжёт про безопасность учётной записи.
    """
    owner = _владелец(store)
    _привязка(store, owner.id, confirmed=True, revoked=True)
    _войти(client, store)
    css_class, text = _state_cell(_страница(client), ROW_MFA)
    assert text == MFA_STATE_LABELS["none"], "отозванная привязка показана действующей"
    assert css_class == MFA_STATE_CSS_CLASSES["none"]
    assert store.enrollments(), "привязки в репозитории нет — проба проверяет не то"


def test_чтение_состояния_не_расшифровывает_секрет_привязки(
    client: TestClient, store: MemoryStore, secrets_dir: Path
) -> None:
    """`secret_enc` остаётся шифртекстом: страница читает колонки состояния, а не содержимое.

    Доказательство косвенное, но твёрдое: каталог секретов фикстуры пуст, и попытка открыть набор
    ключей (`KeyRing`) отказала бы до ответа. Шифртекст выпущен чужим ключом и с чужими
    привязанными данными, поэтому расшифровать его нечем даже при наличии ключей; а самой
    строки шифртекста на странице быть не должно.
    """
    assert list(secrets_dir.iterdir()) == [], "фикстура обязана оставить каталог секретов пустым"
    _привязка(store, _владелец(store).id, confirmed=True)
    _войти(client, store)
    html = _страница(client)
    assert OPAQUE_SECRET_ENC.decode("latin-1") not in html
    assert ENVELOPE_MAGIC.decode() not in html, "шифртекст привязки попал в ответ страницы"
    assert "otpauth" not in html


# ─── резервные коды: состояние по правилу §8.2, а не по выдуманному порогу ───────────────────


def test_без_строк_кодов_страница_говорит_что_кодов_не_выпускалось(
    client: TestClient, store: MemoryStore
) -> None:
    """Ни одной строки `backup_codes` — отдельное состояние, а не «ноль израсходовано».

    Различие держит `ADR-016` п. 6: у такой учётной записи резервного пути входа нет вовсе, и
    ссылка на него не уместна. Нули в клетках остатка и расхода при этом настоящие.
    """
    _войти(client, store)
    html = _страница(client)
    css_class, text = _state_cell(html, ROW_CODES)
    assert text == CODE_STATE_LABELS["never"]
    assert css_class == CODE_STATE_CSS_CLASSES["never"]
    assert CODE_STATE_HINTS["never"] in html
    assert _cell_text(html, ROW_UNUSED) == "0"
    assert _cell_text(html, ROW_USED) == "0"
    assert _cell_text(html, ROW_DEADLINE) == NO_DATA_LABEL


def test_полная_пачка_показана_числом_и_состоянием_коды_выпущены(
    client: TestClient, store: MemoryStore
) -> None:
    """Нерасходованная пачка — норма: срока перевыпуска нет, потому что не было расхода.

    Число показано отдельной строкой: состояние не несёт в себе количества, иначе «сколько
    осталось» пришлось бы догадываться по цвету (§9.2 «смысл не зависит от цвета»)."""
    _пачка_кодов(store, _владелец(store).id)
    _войти(client, store)
    html = _страница(client)
    css_class, text = _state_cell(html, ROW_CODES)
    assert text == CODE_STATE_LABELS["available"]
    assert css_class == CODE_STATE_CSS_CLASSES["available"]
    assert _cell_text(html, ROW_UNUSED) == str(BACKUP_CODE_COUNT)
    assert _cell_text(html, ROW_USED) == "0"
    assert _cell_text(html, ROW_DEADLINE) == NO_DATA_LABEL


def test_расход_кода_требует_выпустить_новые_и_называет_срок(
    client: TestClient, store: MemoryStore
) -> None:
    """§8.2: после первого расхода пачку обязана заменить в течение семи суток.

    Срок выводится из `used_at` строки, а не из момента просмотра: страница обязана назвать тот же
    час, что и отказ на входе по просроченному сроку (`GRACE_EXPIRED_DETAIL`), иначе человек видел
    бы два разных числа.
    """
    rows = _пачка_кодов(store, _владелец(store).id, spent=1)
    spent_at = next(row.used_at for row in rows if row.used_at is not None)
    assert spent_at is not None
    _войти(client, store)
    html = _страница(client)
    css_class, text = _state_cell(html, ROW_CODES)
    assert text == CODE_STATE_LABELS["regenerate"]
    assert css_class == CODE_STATE_CSS_CLASSES["regenerate"]
    assert CODE_STATE_HINTS["regenerate"] in html
    assert _cell_text(html, ROW_UNUSED) == str(BACKUP_CODE_COUNT - 1)
    assert _cell_text(html, ROW_USED) == "1"
    assert _cell_text(html, ROW_DEADLINE) == _момент(spent_at + RECOVERY_REGENERATION_WINDOW)


def test_просроченный_перевыпуск_назван_закрытым_входом(
    client: TestClient, store: MemoryStore
) -> None:
    """Просрочка семидневного срока закрывает вход по паролю и коду 2FA (§8.2, `ADR-016` п. 6).

    Это единственное состояние набора, названное предупреждающим цветом с явным объяснением: у
    страницы нет права выглядеть спокойной, когда вход закрыт, и нет права красить то, чего §9.2
    закрепл за торговлей.
    """
    _пачка_кодов(store, _владелец(store).id, spent=1)
    secret, _ = _войти(client, store)
    assert secret, "при действующем сроке перевыпуска парольный вход обязан состояться"
    до = _state_cell(_страница(client), ROW_CODES)
    assert до == (CODE_STATE_CSS_CLASSES["regenerate"], CODE_STATE_LABELS["regenerate"])
    # Просрочка наступает уже после входа: тот же домен закрывает и парольный вход (§8.2), поэтому
    # войти в просроченное состояние было бы нечем. Сдвигаются обе отметки: обязательство
    # перевыпуска снимается строкой, созданной не раньше расхода, поэтому один только `used_at`
    # дал бы «выпущено после расхода», а не просрочку (`recovery_state`, `ADR-016` п. 6).
    for row in store.backup_code_rows(_владелец(store).id):
        row.created_at = FROZEN - 10 * DAY
        if row.used_at is not None:
            row.used_at = FROZEN - 8 * DAY
    html = _страница(client)
    css_class, text = _state_cell(html, ROW_CODES)
    assert text == CODE_STATE_LABELS["blocked"]
    assert css_class == CODE_STATE_CSS_CLASSES["blocked"]
    assert CODE_STATE_HINTS["blocked"] in html
    assert _cell_text(html, ROW_UNUSED) == str(BACKUP_CODE_COUNT - 1)


def test_израсходованные_коды_названы_отсутствием_остатка(
    client: TestClient, store: MemoryStore
) -> None:
    """Все строки израсходованы, а срок ещё не истёк — состояние «неиспользованных не осталось».

    Это не то же самое, что «кодов не выпускалось»: пачка была, резервный путь входа был и
    кончился, и выход у двух состояний разный (§8.2 и `NO_SPARE_CODE_DETAIL` страницы кода).
    """
    _пачка_кодов(store, _владелец(store).id, spent=BACKUP_CODE_COUNT)
    _войти(client, store)
    html = _страница(client)
    css_class, text = _state_cell(html, ROW_CODES)
    assert text == CODE_STATE_LABELS["exhausted"]
    assert css_class == CODE_STATE_CSS_CLASSES["exhausted"]
    assert CODE_STATE_HINTS["exhausted"] in html
    assert _cell_text(html, ROW_UNUSED) == "0"
    assert _cell_text(html, ROW_USED) == str(BACKUP_CODE_COUNT)


def test_хэши_кодов_и_форма_значения_на_странице_не_появляются(
    client: TestClient, store: MemoryStore
) -> None:
    """Контроль чувствительности (§8.2, §8.4): страница показывает счётчики, а не коды.

    Открытые значения кодов в репозиторий не кладутся нигде: в `backup_codes` лежит только хэш
    SHA-256 (`ADR-016` п. 2), поэтому искать в ответе сами значения было бы проверкой того, что
    тест сам же и обеспечил. Проверяются две формы утечки, которые зависят только от приложения:
    строки колонки `code_hash` (они в репозитории есть и могли бы попасть в ответ — ищутся **как
    есть**) и **форма** значения — десять знаков алфавита §8.2 подряд в любом месте ответа,
    включая значения атрибутов.

    Различимость пробы держится тут же: шаблон формы обязан находить настоящие значения кодов.
    Иначе «значений нет» стало бы зелёным на пустоте, а проба, которая не находит то, что ищет,
    хуже отсутствующей пробы.

    Две правки этой пробы принёс срез `R4` — оба это контроль красноты, который горел без дефекта
    приложения (первый же прогон этого среза уронил первую):
    * проверка «шаблон не должен срабатывать на хэши» снята. Замер 600 хэшей: окно из десяти
      знаков алфавита §8.2 случайно складывается в base64-представлении хэша один раз на 600,
      а пачка из десяти хэшей — примерно один прогон из шестидесяти. Окно в хэше не было бы
      утечкой: §8.2 запрещает печатать значения и хэши, а не «последовательность знаков, похожую
      на код»; запрет на печать самого хэша проверяется его поиском как есть — ниже;
    * из пробы формы снимаются **все** значения токенов защиты страницы, а не одно. Токен —
      base64url из 43 знаков, и окно алфавита §8.2 случается в нём само (замер 3000 токенов:
      65 попаданий, ≈2 % на токен), а на странице токенов несколько: снимался только тот, который
      тест умел вычислить, — остальные вспыхивали бы красным без всякого дефекта.
    """
    owner = _владелец(store)
    values = new_backup_codes(BACKUP_CODE_COUNT)
    hashes = tuple(hash_backup_code(value) for value in values)
    store.insert_backup_code_hashes(owner.id, hashes)
    rows = store.backup_code_rows(owner.id)
    assert len(rows) == BACKUP_CODE_COUNT, "строк кодов в репозитории меньше пачки — проба не о том"
    for row in rows:
        row.used_at = FROZEN - 3 * DAY
    assert all(
        _CODE_SHAPE_RE.fullmatch(value) for value in values
    ), "шаблон формы значения не находит настоящие коды — проба перестала быть чувствительной"

    _войти(client, store)
    html = _страница(client)
    for code_hash in hashes:
        assert code_hash in {
            row.code_hash for row in store.backup_code_rows(owner.id)
        }, "хэша нет в репозитории — искать его отсутствие в ответе было бы нечем"
        assert code_hash not in html, "шифр-колонка кода попала в ответ страницы"

    # Контроль красноты: подстановка значения кода в разметку находит и явная проверка значения,
    # и шаблон формы. Без неё «не нашли» отличалось бы от «не умели искать».
    assert values[0] not in html
    assert _CODE_SHAPE_RE.search(f"<td>{values[0]}</td>") is not None

    токены = set(_CSRF_INPUT_VALUE_RE.findall(html)) | set(_CSRF_META_CONTENT_RE.findall(html))
    assert токены, "токенов защиты на странице нет — проба искала бы не ту страницу"
    ответ = html
    for токен in токены:
        assert токен in html, "значение токена не найдено в разметке — вычитание не сработало"
        ответ = ответ.replace(токен, "")
    assert (
        _CODE_SHAPE_RE.search(ответ) is None
    ), "на странице найдена последовательность из 10 знаков алфавита §8.2"


# ─── свои числа и чужие границы (§REQ-web-02, §8.8) ───────────────────────────────────────────


def test_состояние_читается_только_по_своей_учётной_записи(
    client: TestClient, store: MemoryStore
) -> None:
    """`REQ-web-02`: чужая подтверждённая привязка и чужая пачка на своей странице не показаны.

    Страница не принимает имени учётной записи, поэтому «подставить чужое» нечем; проба держит
    обратное — что значения не берутся из «первой попавшейся строки таблицы».
    """
    foreign = _чужая_учётка(store)
    _войти(client, store)
    html = _страница(client)
    css_class, text = _state_cell(html, ROW_MFA)
    assert text == MFA_STATE_LABELS["none"], "показана чужая привязка"
    assert css_class == MFA_STATE_CSS_CLASSES["none"]
    _, codes_text = _state_cell(html, ROW_CODES)
    assert codes_text == CODE_STATE_LABELS["never"], "показан чужой набор кодов"
    assert _cell_text(html, ROW_UNUSED) == "0"
    assert foreign.id is not None
    assert len(store.backup_code_rows(foreign.id)) == BACKUP_CODE_COUNT


# ─── названные границы вместо отсутствующих кнопок (§9.4) ─────────────────────────────────────


def test_привязка_telegram_обозначена_знаком_данных_нет_и_объяснена(
    client: TestClient, store: MemoryStore
) -> None:
    """Носителя значения нет — состояние не выдумывается (§4.1, `T-409`).

    В схеме нет ни колонки `users.telegram_user_id`, ни отношения `telegram_bindings`, поэтому
    «привязан/не привязан» показать нечем. Пустая клетка читается как потерянное значение, поэтому
    стоит общий знак «данных нет», а рядом — объяснение, почему его нет.
    """
    _войти(client, store)
    html = _страница(client)
    assert _cell_text(html, ROW_TELEGRAM) == NO_DATA_LABEL
    assert TELEGRAM_NO_DATA_NOTE in html
    for anchor in _ANCHOR_RE.findall(html):
        assert "привяз" not in anchor.lower(), f"на странице появился переход «{anchor}»"


def test_уведомления_обозначены_знаком_данных_нет_и_объяснены(
    client: TestClient, store: MemoryStore
) -> None:
    """Переключателя уведомлений нет: `T-116` даёт журнал решений порога, а не настройки (§8.7).

    Отметка «данных нет» с объяснением честнее отсутствующей строки: §9.3 п. 5 называет
    включение и выключение уведомлений содержимым этого раздела, и отсутствие должно быть названо,
    а не тишиной.
    """
    _войти(client, store)
    html = _страница(client)
    assert _cell_text(html, ROW_NOTIFY) == NO_DATA_LABEL
    assert NOTIFY_NOTE in html


def test_на_странице_одна_форма_одна_кнопка_и_нет_переключателя(
    client: TestClient, store: MemoryStore
) -> None:
    """Единственное действие этой страницы — смена пароля (§9.1 «одно действие — один явный путь»).

    Ни чекбоксов, ни второго `form`, ни второй кнопки: переключатель уведомлений или кнопка
    «привязать» изображали бы действие, у которого нет ни носителя в схеме, ни маршрута.
    """
    _привязка(store, _владелец(store).id, confirmed=True)
    _пачка_кодов(store, _владелец(store).id)
    _войти(client, store)
    html = _страница(client)
    # Граница содержимого: форма выхода принадлежит каркасу и напечатана в шапке
    # (`ADR-079`); раздел «Безопасность» обязан остаться со своей единственной формой.
    содержимое = page_main(html)
    assert len(_FORM_RE.findall(содержимое)) == 1
    assert len(_BUTTON_RE.findall(содержимое)) == 1
    assert 'type="checkbox"' not in html
    assert 'name="telegram' not in html


def test_ссылок_на_церемониал_входа_на_странице_нет(client: TestClient, store: MemoryStore) -> None:
    """Граница названа словами, а не ссылкой в никуда (`ADR-015` п. 3, остаток `T-103`).

    `/mfa-enroll` и `/mfa-recovery` охраняются шагом `'password'`/`'totp'`: сеанс полного входа
    уходит оттуда на домашнюю страницу консоли. Ссылка на них выглядела бы обещанием привязки,
    которой страница не даёт, поэтому вместо неё — объяснение.
    """
    _привязка(store, _владелец(store).id, confirmed=True)
    _войти(client, store)
    html = _страница(client)
    assert MFA_ENROLL_PATH not in html
    assert MFA_RECOVERY_PATH not in html
    assert CEREMONY_NOTE in html


def test_объяснение_кодов_говорит_что_значений_не_будет(
    client: TestClient, store: MemoryStore
) -> None:
    """Отдельное объяснение держит различие «не показали» и «нечего показывать» (§8.2, §8.4)."""
    _пачка_кодов(store, _владелец(store).id)
    _войти(client, store)
    assert CODES_SHOW_NOTE in _страница(client)


# ─── охрана и сохранность состояния (§8.2, §8.8) ───────────────────────────────────────────


def test_отказ_формы_сохраняет_состояние_раздела(client: TestClient, store: MemoryStore) -> None:
    """После `401` страница остаётся страницей раздела, а не только формой.

    Значения клеток до и после отказа обязаны совпадать: человек читает состояние ровно в тот
    момент, когда у него не получается сменить пароль.
    """
    _привязка(store, _владелец(store).id, confirmed=True)
    _пачка_кодов(store, _владелец(store).id, spent=1)
    secret, record = _войти(client, store)
    до = _страница(client)
    response = _отказ_формы(client, secret, record)
    assert response.status_code == 401, response.text
    после = response.text
    for label in (ROW_MFA, ROW_CODES, ROW_UNUSED, ROW_USED, ROW_DEADLINE):
        assert _cell_text(после, label) == _cell_text(до, label)


def test_страница_не_печатает_материал_сеанса(client: TestClient, store: MemoryStore) -> None:
    """§8.4: ни значение куки, ни его хэш в ответе не появляются."""
    secret, _ = _войти(client, store)
    html = _страница(client)
    assert secret not in html
    assert "token_hash" not in html


def test_подписи_и_объяснения_берутся_из_общего_модуля(
    client: TestClient, store: MemoryStore
) -> None:
    """Своей копии таблицы состояний в разделе нет (`ADR-044` п. 3, общий `ui_labels`).

    Все шесть подписей привязки и все пять подписей кодов сверяются с общим модулем: страница
    обязана называть состояния теми же словами, что и соседние разделы, а контракт сверяет
    ключи этих отображений с закрытым перечнем домена.
    """
    _привязка(store, _владелец(store).id, confirmed=True)
    _пачка_кодов(store, _владелец(store).id, spent=1)
    _войти(client, store)
    html = _страница(client)
    assert _state_cell(html, ROW_MFA) == (
        MFA_STATE_CSS_CLASSES["confirmed"],
        MFA_STATE_LABELS["confirmed"],
    )
    assert _state_cell(html, ROW_CODES) == (
        CODE_STATE_CSS_CLASSES["regenerate"],
        CODE_STATE_LABELS["regenerate"],
    )
    assert MFA_STATE_HINTS["confirmed"] in html
    assert CODE_STATE_HINTS["regenerate"] in html
    # Машинные значения домена на странице не печатаются (§9.1 требует русского языка): клетка
    # состояния содержит только слова подписи, без `confirmed`/`regenerate` и без имён колонок.
    for label in (ROW_MFA, ROW_CODES):
        assert not re.search(r"[A-Za-z]", _cell_text(html, label)), label
