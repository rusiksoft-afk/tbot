"""Общая обвязка HTTP-тестов слоя входа: приложение с репозиторием в памяти (срез `R3a`/`R3b`).

Зачем отдельный модуль, а не подстановка в каждом тесте: HTTP-проверки атрибутов куки, `403` без
CSRF-токена и объясняющих страниц должны запускаться на dev-машине, где PostgreSQL нет (тот же
приём пары «офлайн-половинка ↔ живая база», что у схемы и у прав роли). Живая проверка поиска по
`token_hash` при этом обязана остаться отдельной — `tests/integration/test_web_identity_db.py`, job
`migrations`: память не воспроизводит ни `citext`, ни `INET`, ни `CHECK` формата хэша, ни уникальный
индекс, ни то, что значение вообще доживает до базы.

Граница, о которой нельзя забывать: `MemoryStore` хранит **те же объекты ORM**, что и боевой путь, и
потому не проверяет ни `INSERT`, ни ограничения схемы, ни фиксацию транзакции. Он проверяет поведение
слоя входа. Поэтому проверки, которым важна база, живут в живом файле, и переносить их в память
нельзя.

Приложение строится боевым `create_app`: маршруты, обработчики исключений, шаблоны и порядок проверок
остаются теми же, что в контейнере; подменяется только зависимость `get_store`.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Annotated, Final, cast
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from httpx import Response

from apps.web.main import create_app
from apps.web.routes.sessions import RateLimitedMutation
from apps.web.security.sessions import (
    SESSION_COOKIE_NAME,
    Principal,
    require_full_session,
)
from apps.web.store import (
    ACCOUNT_STATE_AWAITING,
    ACCOUNTS_LIST_LIMIT,
    AccountTotals,
    BucketWindow,
    KillSwitchDischargeOutcome,
    KillSwitchView,
    Store,
    WatchlistOutcome,
    WatchlistPage,
    _kill_switch_refusal_word,
    get_store,
)
from packages.backtest.run_catalog import RunRecord
from packages.backtest.warnings import WARNING_CODES
from packages.common.clock import utc_now
from packages.common.config import Settings
from packages.common.ids import uuid7
from packages.identity.audit import build_audit_entry, make_record
from packages.identity.authorization import ROLE_ADMIN
from packages.identity.backup_codes import BackupCodeError, is_sha256_hex
from packages.identity.notify import (
    AUTH_STEP_FULL,
    GROUND_LOGIN,
    LoginNoticeState,
    NotifyDecision,
    decide_backup_code_notice,
    decide_login_notice,
    login_pair,
)
from packages.identity.sessions import IssuedSession, token_hash_of
from packages.identity.users import CONSOLE_STATE, new_user
from packages.risk_gate.killswitch import (
    RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED,
    RISK_KILL_SWITCH_ROW_MISSING,
    kill_switch_discharge,
)
from packages.risk_gate.model import RiskDataError, RiskSetupError
from packages.storage.audit_store import LAST_LOGIN_ACTION, JournalRow, NotifyDecisionRow
from packages.storage.kill_switch_names import (
    KILL_SWITCH_ACTION_RELEASE,
    KILL_SWITCH_JOURNAL_ACTION,
)
from packages.storage.kill_switch_store import (
    KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED,
    KILL_SWITCH_ACCOUNT_UNKNOWN,
    KILL_SWITCH_READ_FAILED,
)
from packages.storage.models import (
    AuditLogEntry,
    BackupCode,
    Invitation,
    TotpEnrollment,
    TotpFailure,
    User,
    UserSession,
)
from packages.storage.warning_closure_store import (
    CLOSURE_ARG_ACTOR_MISSING,
    CLOSURE_ARG_CODE_UNKNOWN,
    CLOSURE_ARG_MOMENT_NOT_AWARE,
    CLOSURE_ARG_REASON_BLANK,
    CLOSURE_ARG_REASON_RANGE,
    CLOSURE_ARG_RECORD_TYPE,
    CLOSURE_JOURNAL_ACTION,
    CLOSURE_REASON_MAX_CHARS,
    CLOSURE_REASON_MIN_CHARS,
    CLOSURE_ROW_ACTOR_UNKNOWN,
    CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY,
    CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY,
    CLOSURE_ROW_PUBLISHED,
    ClosureRow,
    ClosureWrite,
    WarningClosureDataError,
    WarningClosureSetupError,
)
from packages.storage.watchlist_store import (
    WATCHLIST_ABSENT_PAIR_NO_ROW,
    WATCHLIST_ADDED_NEW_ROW,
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
    WatchlistEntry,
)

#: Пароль тестовой учётной записи: проходит §8.1 (длина, словарь, «пароль = логин/домен»), иначе
#: `new_user` откажется создавать запись и проверка дойдёт до входа уже с другим пользователем.
TEST_PASSWORD: Final = "Разработческий-пароль-2026"
TEST_LOGIN: Final = "op.srez-r3"


def _watchlist_uid_shape_refusal(uid: object) -> str:
    """Проверка формы `uid`: то же слово и тот же порядок, что у носителя (`ADR-132` п. 6)."""
    if not isinstance(uid, str):
        return WATCHLIST_ARG_UID_FORM
    if not uid.strip():
        return WATCHLIST_ARG_UID_BLANK
    return ""


def _watchlist_moment_shape_refusal(at: object) -> str:
    """Проверка момента: нет значения → не `datetime` → нет пояса; порядок носителя (§2.7)."""
    if at is None:
        return WATCHLIST_ARG_MOMENT_MISSING
    if not isinstance(at, datetime):
        return WATCHLIST_ARG_MOMENT_NOT_DATETIME
    if at.tzinfo is None or at.tzinfo.utcoffset(at) is None:
        return WATCHLIST_ARG_MOMENT_NOT_AWARE
    return ""


class MemoryStore:
    """Репозиторий слоя входа в памяти: тот же протокол `Store`, что у `SqlStore`.

    Объекты возвращаются одни и те же (как identity map у SQLAlchemy), поэтому правки доменного
    слоя — `failed_attempts`, `revoked_at`, `expires_at` — видны следующему запросу без сохранения.
    Это же и ограничение: отсутствие `commit()` тест не сломает, поэтому счётчик коммитов ведётся
    специально, и проверка «обработчик зафиксировал состояние до выдачи куки» существует отдельно.

    Регистронезависимость логина воспроизводится здесь намеренно: в схеме за неё отвечает `citext`,
    и без этого проверка «логин в другом регистре — та же учётная запись» зависела бы от наличия
    базы.
    """

    def __init__(self) -> None:
        self._users: dict[str, User] = {}
        self._sessions: dict[str, UserSession] = {}
        self._buckets: dict[tuple[str, str, datetime], tuple[int, int]] = {}
        self._enrollments: dict[UUID, TotpEnrollment] = {}
        self._totp_failures: list[TotpFailure] = []
        self._backup_codes: list[BackupCode] = []
        self._invitations: list[Invitation] = []
        self._closures: list[ClosureRow] = []
        # Рубильник (§6.3, `ADR-127`, `ADR-130`): состояние держится тем же представлением, что
        # отдаёт глагол протокола, — отдельной «тестовой» формы у рубильника нет.
        self._kill_switch: KillSwitchView | None = None
        # Набор наблюдения (§9.3 п. 18, `ADR-132`): ряд пары «учётная запись + идентификатор»
        # держится словарём по той же паре — ограничение пары в памяти повторяет
        # `uq_watchlist_user_id_uid` и не даёт завестись второму ряду той же пары.
        self._watchlist: dict[tuple[UUID, str], WatchlistEntry] = {}
        self._watchlist_unreadable: str = ""
        self.audit_rows: list[AuditLogEntry] = []
        self.notify_rows: list[NotifyDecisionRow] = []
        # Ключи деидентификации решений держатся отдельным списком: `NotifyDecisionRow` —
        # это колонки раздела администрирования, и `dedup_key` в них не выводится
        # (`ADR-028` п. 8), а страж повтора в памяти обязан работать по тому же ключу, что
        # частичный уникальный индекс на базе.
        self.notify_keys: list[str | None] = []
        self.commits: int = 0
        self.hash_lookups: list[str] = []

    # ─── наполнение ───────────────────────────────────────────────────────────────────────

    def seed_user(
        self,
        *,
        login: str = TEST_LOGIN,
        password: str = TEST_PASSWORD,
        role: str = "operator",
    ) -> User:
        """Учётная запись для проверок. Роль по умолчанию — `operator` (срез `R3a`).

        Параметр `role` появился вместе с матрицей допуска (`T-106`, `R6`): проверке нужны три
        учётные записи разных ролей, а не один пользователь с подменённым полем — иначе матрица
        «маршрут × роль» проверяла бы поведение одного объекта, а не трёх разных. Значение по
        умолчанию не менялось: все проверки `R3a`–`R5c` строят операторскую учётку, и смена роли
        по умолчанию молча переписала бы их смысл. Само значение проходит доменную проверку
        `new_user` → `ensure_role` (закрытый набор §1.1), так и должен проходит боевой путь.
        """
        user = new_user(login=login, password=password, role=role, state="active")
        self._users[login.casefold()] = user
        return user

    def seed_session(self, issued: IssuedSession) -> UserSession:
        self._sessions[issued.record.token_hash] = issued.record
        return issued.record

    def drop_user(self, login_value: str) -> User | None:
        """Снять учётную запись из репозитория — вспомогательное средство проверок (`T-106`).

        Нужен ровно одному классу проверок: «сеанс живой, а строки учётной записи больше нет» —
        состоянию, которое боевой путь получает из архивации учётной записи или из ручной правки
        таблицы (`ADR-017` п. 4), а не из кода приложения. В памяти иначе не получить: у протокола
        `Store` метода удаления нет, и заводить его в боевом протоколе ради проверки нельзя —
        приложение не должно уметь удалять учётную запись (`users` не удаляется, §4.1: только
        состояние `state='archived'`).
        """
        return self._users.pop(login_value.casefold(), None)

    # ─── протокол `Store` ─────────────────────────────────────────────────────────────────

    def user_by_login(self, login: str) -> User | None:
        return self._users.get(login.casefold())

    def session_by_token_hash(self, token_hash: str) -> UserSession | None:
        self.hash_lookups.append(token_hash)
        return self._sessions.get(token_hash)

    def user_sessions(
        self, user_id: UUID, *, not_expired_before: datetime
    ) -> tuple[UserSession, ...]:
        """Зеркало запроса `SqlStore.user_sessions` (срез `R3e`).

        Предикат скопирован побайтово (`user_id`, `revoked_at IS NULL`, `expires_at >` границы) —
        иначе офлайновая половина и живая проверяли бы разные наборы. При этом память не доказывает
        ничего из того, что делает запрос на базе: что ограничение `user_id` действительно уходит в
        SQL (а не отфильтровано потом), что колонка `INET` читается канонически и что предикат
        опирается на `ix_sessions_expires_at`, а не вычитывает все строки пользователя, — это
        держит живой файл `tests/integration/test_web_sessions_db.py` (job `миграции`).
        """
        return tuple(
            record
            for record in self._sessions.values()
            if record.user_id == user_id
            and record.revoked_at is None
            and record.expires_at > not_expired_before
        )

    def session_of_user(
        self, *, session_id: UUID, user_id: UUID, not_expired_before: datetime
    ) -> UserSession | None:
        """Зеркало `SqlStore.session_of_user`: поиск ограничен учётной записью (§8.8).

        Та же граница честности, что у `user_sessions`: на живой базе ограничение `user_id` стоит
        в самом запросе, и что оно там стоит — проверяет живой файл, а не память.
        """
        for record in self._sessions.values():
            if (
                record.id == session_id
                and record.user_id == user_id
                and record.revoked_at is None
                and record.expires_at > not_expired_before
            ):
                return record
        return None

    def user_of_id(self, user_id: UUID) -> User | None:
        """Зеркало `SqlStore.user_of_id`: учётка по `id`, логин в поиске не участвует (§8.1).

        Здесь проверяется только доступ по `id`. Что поиск идёт по первичному ключу и что чужое
        имя, подставленное в форму, к чужой учётке не приводит — держит живой файл
        `tests/integration/test_web_sessions_db.py` (job `миграции`): там проверяется текст
        запроса, а не поведение слоя.
        """
        return next((user for user in self._users.values() if user.id == user_id), None)

    def invitation_by_hash(self, token_hash: str) -> Invitation | None:
        """Зеркало `SqlStore.invitation_by_hash`: приглашение по хэшу значения ссылки.

        Предикат и проверка формы скопированы побайтово. Чего память не доказывает: что хэш
        доживает до базы в виде колонки с `UNIQUE` и что поиск попадает в индекс, а не
        вычитывает таблицу. Это держит `tests/integration/test_invitations_db.py` (job
        `миграции`) — там же, где проверяется `CHECK` формата хэша резервных кодов.
        """
        if not is_sha256_hex(token_hash):
            return None
        return next((row for row in self._invitations if row.token_hash == token_hash), None)

    def invitation_of_id(self, invitation_id: UUID) -> Invitation | None:
        """Зеркало `SqlStore.invitation_of_id`: приглашение по `id`."""
        return next((row for row in self._invitations if row.id == invitation_id), None)

    def accounts(
        self,
        *,
        states: Sequence[str] | None = None,
        role: str | None = None,
        limit: int = ACCOUNTS_LIST_LIMIT,
        offset: int = 0,
    ) -> tuple[User, ...]:
        """Зеркало `SqlStore.accounts`: фильтры по состоянию и роли.

        Порядок здесь — порядок добавления, а не `created_at`: у объектов, не проходивших `INSERT`,
        серверного значения `created_at` нет, и изобретать его в памяти означало бы проверять
        сортировку по выдуманному полю. Что список отсортирован по `created_at` и что потолок
        `LIMIT` применяется в запросе, держит живой файл `tests/integration/test_invitations_db.py`.
        """
        rows = [
            user
            for user in self._users.values()
            if (states is None or user.state in set(states)) and (role is None or user.role == role)
        ]
        # Смещение и потолок зеркалятся побайтово, включая clamp потолка
        # (`min(limit, ACCOUNTS_LIST_LIMIT)`) и неотрицательность смещения: иначе проба
        # «страницы не теряют и не дублируют записей» проверяла бы семантику памяти, а не
        # семантику слоя (`ADR-049` п. 4).
        start = max(0, int(offset))
        return tuple(rows[start : start + min(int(limit), ACCOUNTS_LIST_LIMIT)])

    def accounts_totals(
        self,
        *,
        states: Sequence[str] | None = None,
        role: str | None = None,
    ) -> AccountTotals:
        """Зеркало `SqlStore.accounts_totals`: те же предикаты, два числа одним ответом.

        Числа считаются по тем же условиям, что и список выше, а не из `len(rows)` и не из числа
        показанных строк: «показано N из M» на памяти обязано означать то же, что на базе. Чего
        память не доказывает: что счёт исполняет база (`count(*) FILTER (WHERE …)`) и что оба числа
        приходят одним запросом — это держит живая половина `test_invitations_db.py`
        (`ADR-049` п. 4).
        """
        matching = sum(
            1
            for user in self._users.values()
            if (states is None or user.state in set(states)) and (role is None or user.role == role)
        )
        awaiting = sum(1 for user in self._users.values() if user.state == ACCOUNT_STATE_AWAITING)
        return AccountTotals(matching=matching, awaiting=awaiting)

    def pending_invitations(
        self, *, limit: int = ACCOUNTS_LIST_LIMIT, offset: int = 0
    ) -> tuple[Invitation, ...]:
        """Зеркало `SqlStore.pending_invitations`: только `pending`, срок не фильтруется.

        Просроченные выпуски остаются в списке и здесь — не потому, что память о сроке не знает,
        а потому что признак живости решает домен (`ensure_invitation_open`), и у слоя доступа
        не должно быть своего календаря.

        Смещение и потолок зеркалятся побайтово, включая clamp потолка и неотрицательность
        смещения (`ADR-049` поправка 1): иначе пробы «окно выпусков» и «листание не теряет строк»
        проверяли бы семантику памяти, а не семантику слоя. Чего память не доказывает: что окно
        вырезает база (`LIMIT`/`OFFSET` в запросе) и что порядок полный — это держит живая
        половина `test_invitations_db.py`.
        """
        rows = tuple(row for row in self._invitations if row.state == "pending")
        start = max(0, int(offset))
        return rows[start : start + min(int(limit), ACCOUNTS_LIST_LIMIT)]

    def invitations_total(self) -> int:
        """Зеркало `SqlStore.invitations_total`: тот же предикат, что у списка выше.

        Число считается по тому же условию, а не из длины показанного окна: «показаны выпуски 1–20
        из 137» на памяти обязано означать то же, что на базе (`ADR-049` п. 4, поправка 1 п. 2).
        Чего память не доказывает: что счёт исполняет база (`count(*)` с `WHERE` в запросе) — это
        держит живая половина `test_invitations_db.py`.
        """
        return sum(1 for row in self._invitations if row.state == "pending")

    def claim_invitation(self, *, invitation_id: UUID, now: datetime) -> bool:
        """Зеркало `SqlStore.claim_invitation`: тот же предикат перехода, что в guarded-`UPDATE`.

        Чего память не доказывает: что переход атомарен. Два «параллельных» приёма одной ссылки
        физически не приходят, поэтому форма «нашли — пометили» прошла бы здесь так же зелёно;
        гонку приёма с отзывом держит живой файл `tests/integration/test_invitations_db.py`
        (job `миграции`) — ровно так же, как `test_backup_code_single_use` держит её для
        резервных кодов.
        """
        for row in self._invitations:
            if row.id == invitation_id and row.state == "pending" and row.expires_at > now:
                row.state = "used"
                row.used_at = now
                return True
        return False

    def revoke_invitation_row(self, *, invitation_id: UUID) -> bool:
        """Зеркало `SqlStore.revoke_invitation_row`: переход `pending` → `revoked`."""
        for row in self._invitations:
            if row.id == invitation_id and row.state == "pending":
                row.state = "revoked"
                return True
        return False

    def active_admin_count(self, *, except_user_id: UUID | None = None) -> int:
        """Зеркало `SqlStore.active_admin_count`: сколько `admin` остаются в `active`."""
        return sum(
            1
            for user in self._users.values()
            if user.role == ROLE_ADMIN
            and user.state == CONSOLE_STATE
            and (except_user_id is None or user.id != except_user_id)
        )

    def add(self, obj: User | UserSession | TotpEnrollment | TotpFailure | Invitation) -> None:
        # `id` проставляется здесь. Боевой путь получает его на `flush`: первичный ключ в моделях
        # объявлен с прикладным default (`_new_uuid` → `uuid7`, `packages/storage/models.py`),
        # а в памяти нет ни `INSERT`, ни `flush`, поэтому объект остаётся с `id = None`. Оставить
        # так нельзя, и следствия не косметические:
        #   * раздел администратора строит адреса вида `{ADMIN_USERS_PATH}/{record.id}/approve` —
        #     с `None` это адрес «/None/», то есть отказ «объекта нет» на законную операцию;
        #   * предикаты `invitation_of_id`, `revoke_invitation_row` и `claim_invitation` сравнивают
        #     `row.id == invitation_id`, а `None == None` совпадает с *первой* строкой без
        #     идентификатора: отзыв или заявка закрыли бы не тот выпуск (проверено на этом
        #     двойнике — тест `test_просроченная_и_отозванная_ссылки_объясняются_поразному`
        #     ловит именно это).
        # Значение то же, что дал бы `flush` (`uuid7`), поэтому и порядок строк по `id` совпадает
        # с хронологией, как на базе. Проверки, которые проставляли `id` вручную (`seed_user`,
        # `issued.record.id = uuid4()`), не ломаются: они перетирают значение своими.
        if cast("object", obj.id) is None:
            obj.id = uuid7()
        if isinstance(obj, UserSession):
            self._sessions[obj.token_hash] = obj
        elif isinstance(obj, TotpEnrollment):
            self._enrollments[obj.id] = obj
        elif isinstance(obj, TotpFailure):
            self._totp_failures.append(obj)
        elif isinstance(obj, Invitation):
            # отдельный список, а не словарь: открытым может быть не более одного выпуска на
            # учётную запись, но это держит частичный уникальный индекс, а не структура памяти
            self._invitations.append(obj)
        else:
            # пользователь: `login` — ключ, регистронезависимость та же, что у `citext`
            self._users[obj.login.casefold()] = obj

    def active_enrollment(self, user_id: UUID) -> TotpEnrollment | None:
        """Зеркало `SqlStore.active_enrollment`: одна неотозванная привязка на учётку.

        Предикат скопирован побайтово (`user_id`, `revoked_at IS NULL`). Чего память не доказывает:
        что вторую неотозванную строку не даст частичный уникальный индекс
        `ix_totp_enrollments_user_active`, и что предикат попадает в индекс, а не вычитывает все
        строки учётной записи. Это держит живой файл
        `tests/integration/test_totp_enrollment_db.py` (job `миграции`).
        """
        return next(
            (
                row
                for row in self._enrollments.values()
                if row.user_id == user_id and row.revoked_at is None
            ),
            None,
        )

    def active_enrollments(self, user_ids: Sequence[UUID]) -> dict[UUID, TotpEnrollment]:
        """Зеркало `SqlStore.active_enrollments`: привязки перечня за один вызов.

        Предикат тот же, что у `active_enrollment` (`user_id` из перечня, `revoked_at IS NULL`), и
        ключ результата — `user_id`. Чего память не доказывает: что второй неотозванной строки не
        даёт частичный уникальный индекс `ix_totp_enrollments_user_active` и что предикат попадает
        в индекс. Это держит живой файл `tests/integration/test_totp_enrollment_db.py`
        (job `миграции`).
        """
        wanted = set(user_ids)
        return {
            row.user_id: row
            for row in self._enrollments.values()
            if row.user_id in wanted and row.revoked_at is None
        }

    def totp_failures(self, user_id: UUID, *, not_before: datetime) -> tuple[TotpFailure, ...]:
        """Зеркало `SqlStore.totp_failures`: лента неудач не раньше границы окна (§8.2).

        Порядок возврата — по `at`, как в запросе: иначе «5 подряд» в памяти и на базе считались бы
        по разным последовательностям. Границу окна задаёт вызывающий, и здесь она тоже в фильтре, а
        не «отфильтровано потом».
        """
        return tuple(
            row
            for row in sorted(self._totp_failures, key=lambda row: row.at)
            if row.user_id == user_id and row.at > not_before
        )

    def claim_totp_step(self, enrollment_id: UUID, *, step: int) -> bool:
        """Зеркало `SqlStore.claim_totp_step`: тот же предикат, что у guarded-`UPDATE`.

        Честная граница: в памяти нет ни `UPDATE`, ни блокировки строки, поэтому эта реализация не
        может доказать атомарность — два «параллельных» запроса в одном тесте физически не приходят.
        Здесь проверяется только то, что форма предиката (`last_used_step IS NULL OR
        last_used_step < step` плюс состояние строки `revoked_at IS NULL AND
        confirmed_at IS NOT NULL`) понята слоем одинаково: код, равный уже принятому шагу, не
        проходит, и отозванная/неподтверждённая привязка шаг не занимает. Собственно атомарность и
        `rowcount = 0` на повторе держит живая проверка
        `tests/integration/test_totp_enrollment_db.py` (job `миграции`) — ровно та же граница, что у
        счётчика частоты (`ADR-007`).
        """
        row = self._enrollments.get(enrollment_id)
        if row is None or row.revoked_at is not None or row.confirmed_at is None:
            return False
        if row.last_used_step is not None and row.last_used_step >= step:
            return False
        row.last_used_step = step
        return True

    # ─── журнал аудита (§8.7, `T-109` срез `R2`, `ADR-025` п. 2/4/6) ───────────────────
    #
    # Зеркало `SqlStore.append_audit`: та же нормализация записи, тот же закрытый реестр
    # `AUDIT_ACTIONS` и та же цепочка (`hash_prev` из последней строки копии). Чего память
    # доказать не может и переносить сюда нельзя: блокировку хвоста
    # (`pg_advisory_xact_lock`), отказ стража `ix_audit_log_hash_prev_linked` с кодом `23505`,
    # откат бизнес-транзакции вместе с отказом вставки и проверку числа затронутых строк — у
    # памяти нет ни индексов, ни транзакций. Это держит живой файл
    # `tests/integration/test_audit_append_db.py` (job `миграции`).

    def append_audit(
        self,
        *,
        action: str,
        at: datetime,
        actor: UUID | None = None,
        entity: object = None,
        entity_id: object = None,
        details: Mapping[str, object] | None = None,
        ip: object = None,
        request_id: UUID | None = None,
        commit_now: bool = False,
    ) -> int:
        record = make_record(
            action=action,
            at=at,
            actor=actor,
            entity=entity,
            entity_id=entity_id,
            details=details,
            ip=ip,
            request_id=request_id,
        )
        tail = self.audit_rows[-1].hash if self.audit_rows else None
        self.audit_rows.append(build_audit_entry(replace(record, hash_prev=tail)))
        if commit_now:
            self.commits += 1
        # Порядокный номер вместо `id` базы: `IDENTITY` в памяти нет, а решению порога нужен
        # только носитель ссылки (`web_audit_outbox.audit_id`), не его значение.
        return len(self.audit_rows)

    # ─── журнал решений порога уведомлений (§8.7, `T-116`, `ADR-028`) ───────────────────
    #
    # Зеркало `SqlStore`: те же доменные правила (`packages/identity/notify.py` — одна копия на
    # обе половинки) и тот же порядок вызовов: ключ → чтение состояния → решение → вставка
    # (`ADR-026` п. 4). Чего память доказать не может и переносить сюда нельзя: частичный
    # уникальный индекс `ix_web_audit_outbox_dedup_key` (здесь «повтор» воспроизводится
    # предикатом, а не отказом базы с `23505`), отказ внешнего ключа
    # `fk_web_audit_outbox_audit_id_audit_log` с `23503`, поведение `ON CONFLICT DO NOTHING
    # RETURNING id` и append-only права роли приложения (`UPDATE`/`DELETE` отозваны). Это держит
    # живой файл `tests/integration/test_audit_notify_db.py` (job `миграции`).

    def append_login_notice(
        self,
        *,
        audit_id: int,
        user_id: UUID,
        at: datetime,
        auth_step: str,
        address: str | None,
        user_agent: str | None,
    ) -> None:
        if auth_step != AUTH_STEP_FULL:
            return
        pair = login_pair(user_id=user_id, address=address, user_agent=user_agent)
        last: datetime | None = None
        for row in self.notify_rows:
            if (
                row.ground == GROUND_LOGIN
                and row.user_id == user_id
                and row.outcome == "notify"
                and (last is None or row.at > last)
            ):
                last = row.at
        decision = decide_login_notice(
            LoginNoticeState(known_pair=self._dedup_key_seen(pair.dedup_key), last_notify_at=last),
            pair=pair,
            user_id=user_id,
            now=at,
            auth_step=auth_step,
        )
        self._record_notify(decision, audit_id=audit_id, at=at)

    def append_backup_code_notice(
        self,
        *,
        audit_id: int,
        user_id: UUID,
        backup_code_id: UUID,
        at: datetime,
    ) -> None:
        decision = decide_backup_code_notice(user_id=user_id, backup_code_id=backup_code_id)
        self._record_notify(decision, audit_id=audit_id, at=at)

    def notify_decisions(self, *, limit: int) -> tuple[NotifyDecisionRow, ...]:
        return tuple(sorted(self.notify_rows, key=lambda row: row.id, reverse=True))[:limit]

    def audit_journal_page(
        self,
        *,
        since: datetime,
        until: datetime,
        limit: int,
        action: str | None = None,
        actor: UUID | None = None,
    ) -> tuple[JournalRow, ...]:
        """Зеркало `SqlStore.audit_journal_page`: те же предикаты и тот же порядок.

        Что память **не** доказывает, и переносить это сюда нельзя: что предикат попал в `WHERE`,
        а не отфильтрован над полным ответом (живой шаг job`а `миграции` читает текст запроса),
        что `LIMIT` применён запросом, а не срезом списка, что порядок задаёт `id` (в памяти
        порядка базы нет — здесь это порядок добавления), и что интервал опирается на индексы
        `ix_audit_log_at` / `ix_audit_log_actor_at`. Разница стоимости фильтра по `action`
        (индекса по нему нет) измеряется только на базе.

        Отказы предпосылок (`since >= until`, пустой интервал, `limit < 1`) здесь повторяются:
        иначе оффлайновая половина не видела бы того отказа, который страница показывает человеку,
        и «журнал пуст» можно было бы получить из неверно собранного окна.

        `id` — порядковый номер строки в порядке добавления: тот же псевдо-идентификатор, что
        возвращает `MemoryStore.append_audit`. Порядок перечня — против него, то есть свежие
        строки первыми, как в бою по убыванию `id`.
        """
        if since.tzinfo is None or until.tzinfo is None:
            msg = "границы периода журнала обязаны быть осознанными (`packages/common/clock.py`)"
            raise ValueError(msg)
        if since >= until:
            msg = "интервал журнала пуст или перевёрнут: `since` обязан быть раньше `until`"
            raise ValueError(msg)
        if limit < 1:
            msg = f"`limit` перечня журнала обязан быть положительным, получено {limit}"
            raise ValueError(msg)

        logins = {account.id: str(account.login) for account in self._users.values()}
        rows: list[JournalRow] = []
        for position in range(len(self.audit_rows), 0, -1):
            entry = self.audit_rows[position - 1]
            at = entry.at
            if at is None or not (since <= at < until):
                continue
            if action is not None and entry.action != action:
                continue
            if actor is not None and entry.actor != actor:
                continue
            address = entry.ip
            rows.append(
                JournalRow(
                    id=position,
                    at=at,
                    action=entry.action,
                    actor=entry.actor,
                    actor_login=None if entry.actor is None else logins.get(entry.actor),
                    entity=entry.entity,
                    entity_id=entry.entity_id,
                    details=entry.details,
                    ip=None if address is None else str(address),
                    request_id=entry.request_id,
                )
            )
            if len(rows) >= limit:
                break
        return tuple(rows)

    def last_login_moments(self, user_ids: Sequence[UUID]) -> dict[UUID, datetime]:
        """Зеркало `SqlStore.last_login_moments`: максимум `at` по строкам входа (§9.3 пп. 4 и 6).

        Предикат скопирован побайтово (`action == LAST_LOGIN_ACTION`, совпадение по `actor`), как у
        живой выборки: иначе оффлайновая половина колонки «Последний вход» раздела и строка
        страницы профиля проверяли бы разные наборы (`ADR-050`). Чего память не доказывает и
        переносить сюда нельзя: что максимум считает база (`max(at)` с `GROUP BY actor`), что
        фильтр уходит в `WHERE`, а не отбирается из перечня строк журнала, что опора — пара
        `ix_audit_log_actor_at`, и что обращений к `audit_log` ровно одно независимо от числа
        учётных записей перечня и от числа входов у каждой из них. Это держит живой файл
        `tests/integration/test_web_journal_page_db.py` (job `миграции`).

        Пустой перечень не идёт в базу и здесь: ответ пустой, и утверждение «обращений ровно
        столько-то» остаётся верным для пустого списка. Отсутствующий ключ — отсутствие значения, а
        не нулевая дата и не время создания учётной записи (§9.4).
        """
        wanted = set(user_ids)
        if not wanted:
            return {}
        moments: dict[UUID, datetime] = {}
        for entry in self.audit_rows:
            actor = entry.actor
            if entry.action != LAST_LOGIN_ACTION or actor is None or actor not in wanted:
                continue
            previous = moments.get(actor)
            if previous is None or entry.at > previous:
                moments[actor] = entry.at
        return moments

    # ─── подтверждения оператора закрывают предупреждения (§9.3 п. 19, §11.4, `ADR-116`) ───
    #
    # Зеркало `SqlStore`: тот же порядок ветвей (проверки аргументов → чтение пары «прогон + код»
    # → строка журнала → ряд), те же слова отказа носителя, то же имя события (импорт
    # `CLOSURE_JOURNAL_ACTION`, а не второй литерал: собственное написание разошлось бы с реестром
    # §8.7) и исход-вердикт, а не исключение. Строка журнала пишется общим примитивом памяти
    # (`append_audit`), поэтому «ряд плюс событие одним вызовом» воспроизводится и здесь, а
    # отдельного `append_audit` у раздела в веб-слое нет (`ADR-114` п. 2).
    #
    # Что память доказать не может и переносить сюда нельзя: ограничение
    # `uq_backtest_warning_closures_run_uid_warning_code` (повтор доставки здесь воспроизведён
    # предикатом, а не отказом `23505` с откатом строки журнала), внешние ключи на `audit_log` и на
    # `users` с `ON DELETE RESTRICT` и их `23503`, append-only права роли приложения
    # (`UPDATE`/`DELETE` отозваны), второй независимый счёт `count(*)` у чтения и страж цепочки
    # хэшей `audit_log`. Это держит живой файл `tests/integration/test_warning_closure_db.py`
    # (job `миграции`).

    def warning_closure_rows(
        self,
        *,
        run_uid: str,
        inputs_sha256: str,
        outcome_sha256: str,
    ) -> tuple[ClosureRow, ...]:
        """Ряды подтверждения **этого содержимого** прогона: пары отпечатков, а не имени.

        Совпадение пары здесь — предикат, а не доказательство: того, что предикат попал в `WHERE`
        запроса, что ряды ограничены потолком `CLOSURE_ROWS_MAX` запросом и что сверка перечня с
        `count(*)` (§11.4, `ADR-114` п. 6) не расходится, память не видит.
        """
        return tuple(
            sorted(
                (
                    row
                    for row in self._closures
                    if row.run_uid == run_uid
                    and row.inputs_sha256 == inputs_sha256
                    and row.outcome_sha256 == outcome_sha256
                ),
                key=lambda row: str(row.warning_code),
            )
        )

    def record_warning_closure(
        self,
        record: RunRecord,
        warning_code: str,
        *,
        confirmed_by: UUID,
        confirmed_at: datetime,
        reason: str,
    ) -> ClosureWrite:
        """Ряд подтверждения плюс строка журнала одним вызовом; отказ — вердикт, не исключение.

        Половины отпечатков берутся из разобранной записи (`record.digest_inputs()` и
        `record.digest_outcome()`), а не из параметров запроса: голое `run_uid` с двумя отпечатками
        носитель не принимает (`ADR-114` п. 2), и память повторяет этот отказ тем же словом.
        """
        if not isinstance(record, RunRecord):
            raise WarningClosureSetupError(
                f"{CLOSURE_ARG_RECORD_TYPE}: ряд подтверждения выводится из разобранной записи "
                f"прогона, получено {type(record).__name__}"
            )
        if warning_code not in WARNING_CODES:
            raise WarningClosureSetupError(
                f"{CLOSURE_ARG_CODE_UNKNOWN}: код {warning_code!r} вне домена `WARNING_CODES`"
            )
        if not isinstance(confirmed_by, UUID):
            raise WarningClosureSetupError(
                f"{CLOSURE_ARG_ACTOR_MISSING}: `confirmed_by` обязан быть UUID учётной записи, "
                f"получено {type(confirmed_by).__name__}"
            )
        if confirmed_at.tzinfo is None or confirmed_at.utcoffset() is None:
            raise WarningClosureSetupError(
                f"{CLOSURE_ARG_MOMENT_NOT_AWARE}: `confirmed_at` без часового пояса — момент "
                "подтверждения и момент строки журнала обязаны читаться одними часами"
            )
        if not reason.strip():
            raise WarningClosureSetupError(
                f"{CLOSURE_ARG_REASON_BLANK}: §11.4 требует явного подтверждения, а пустое "
                "пояснение явным не является"
            )
        if not CLOSURE_REASON_MIN_CHARS <= len(reason.strip()) <= CLOSURE_REASON_MAX_CHARS:
            raise WarningClosureSetupError(
                f"{CLOSURE_ARG_REASON_RANGE}: причина подтверждения вне окна "
                f"{CLOSURE_REASON_MIN_CHARS}…{CLOSURE_REASON_MAX_CHARS} знаков"
            )
        if self.user_of_id(confirmed_by) is None:
            raise WarningClosureDataError(
                f"{CLOSURE_ROW_ACTOR_UNKNOWN}: учётной записи {confirmed_by} нет — в бою это "
                "внешний ключ `fk_backtest_warning_closures_confirmed_by_users`, а не проверка слоя"
            )

        run_uid = record.run_uid
        inputs_sha256 = record.digest_inputs()
        outcome_sha256 = record.digest_outcome()
        existing = next(
            (
                row
                for row in self._closures
                if row.run_uid == run_uid and row.warning_code == warning_code
            ),
            None,
        )
        if existing is not None:
            same = (
                existing.inputs_sha256 == inputs_sha256
                and existing.outcome_sha256 == outcome_sha256
                and existing.confirmed_by == confirmed_by
            )
            return ClosureWrite(
                verdict=(
                    CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY
                    if same
                    else CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY
                ),
                run_uid=run_uid,
                warning_code=warning_code,
                closure_id=None,
                audit_id=None,
                existing=existing,
            )

        audit_id = self.append_audit(
            action=CLOSURE_JOURNAL_ACTION,
            at=confirmed_at,
            actor=confirmed_by,
            entity="backtest_run",
            entity_id=run_uid,
            details={
                "run_uid": run_uid,
                "warning_code": warning_code,
                "inputs_sha256": inputs_sha256,
                "outcome_sha256": outcome_sha256,
                "confirmed_at": confirmed_at.isoformat(),
                "reason": reason,
            },
        )
        row = ClosureRow(
            id=uuid7(),
            run_uid=run_uid,
            warning_code=warning_code,
            inputs_sha256=inputs_sha256,
            outcome_sha256=outcome_sha256,
            confirmed_by=confirmed_by,
            confirmed_at=confirmed_at,
            audit_id=audit_id,
            created_at=utc_now(),
        )
        self._closures.append(row)
        return ClosureWrite(
            verdict=CLOSURE_ROW_PUBLISHED,
            run_uid=run_uid,
            warning_code=warning_code,
            closure_id=row.id,
            audit_id=audit_id,
            existing=None,
        )

    def closure_rows(self) -> tuple[ClosureRow, ...]:
        """Прочитать ряды подтверждения памяти — для сверок проверок, не для слоя входа."""
        return tuple(self._closures)

    # ─── рубильник (§6.3, `ADR-127`, `ADR-130`) ───────────────────────────────────────
    #
    # Зеркало `SqlStore`: тот же порядок слов, что у носителя (`kill_switch_discharge` слоя
    # заводит факт с факторами, `release_kill_switch_state` исполняет переход и журнал одним
    # вызовом), те же слова отказа и та же отметка журнала `risk.kill_switch_changed`. Чего
    # память доказать не может и переносить сюда нельзя: единственный ряд и его `CHECK`-охраны
    # (`ck_kill_switch_state_id_one`, домен уровня, доказательство включения, пара снятия),
    # предикат `engaged IS TRUE` у оператора снятия, `42501` у роли приложения на `DELETE`
    # и счёт перехода из `RETURNING`. Это держит живой файл
    # `tests/integration/test_kill_switch_db.py` (job `миграции`).

    def seed_kill_switch(
        self,
        *,
        engaged: bool,
        level: str,
        reason: str = "",
        engaged_by: str = "",
        engaged_at: datetime | None = None,
        released_by: str = "",
        released_at: datetime | None = None,
    ) -> None:
        """Завести единственный ряд рубильника — состоянием, а не строкой модели.

        Прямых `INSERT` в памяти нет намеренно: единственный ряд заводит носитель, а проверка
        раздела работает с состоянием, которое возвращает глагол `kill_switch_state`.
        """
        self._kill_switch = KillSwitchView(
            readable=True,
            present=True,
            engaged=engaged,
            level=level,
            reason=reason,
            engaged_by=engaged_by,
            engaged_at=engaged_at,
            released_by=released_by,
            released_at=released_at,
        )

    def drop_kill_switch(self) -> None:
        """Снять единственный ряд: состояние «ряда нет» (`RISK_KILL_SWITCH_ROW_MISSING`)."""
        self._kill_switch = None

    def make_kill_switch_unreadable(self, refusal: str = KILL_SWITCH_READ_FAILED) -> None:
        """Сломать чтение: «не прочитано» обязано отличаться и от «ряда нет», и от «снято»."""
        self._kill_switch = KillSwitchView(
            readable=False, present=False, engaged=False, level="", refusal=refusal
        )

    def kill_switch_view(self) -> KillSwitchView | None:
        """Прочитать состояние памяти — для сверок проверок, не для слоя входа."""
        return self._kill_switch

    def kill_switch_state(self) -> KillSwitchView:
        if self._kill_switch is None:
            return KillSwitchView(readable=True, present=False, engaged=False, level="")
        return self._kill_switch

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
        """Факт слоя, затем переход глагола; отказ — вердикт со словом, не исключение.

        Порядок слов повторяет носителя: сначала факторы `kill_switch_discharge` (уровень,
        актор, причина, TOTP, второй админ-фактор), затем чтение актора и сверка логина,
        затем состояние ряда («не прочитано» → «ряда нет» → «не включён»), и только потом
        переход с одной строкой `risk.kill_switch_changed` до записи состояния (`ADR-127` п. 5).
        """
        try:
            discharge = kill_switch_discharge(
                level,
                actor=actor_login,
                reason=reason,
                totp_confirmed=totp_confirmed,
                second_factor_confirmed=second_factor_confirmed,
            )
        except (RiskSetupError, RiskDataError) as error:
            return KillSwitchDischargeOutcome(
                published=False, refusal=_kill_switch_refusal_word(error), journal_row_id=None
            )
        user = self.user_of_id(account)
        if user is None:
            return KillSwitchDischargeOutcome(
                published=False,
                refusal=KILL_SWITCH_ACCOUNT_UNKNOWN,
                journal_row_id=None,
            )
        if user.login != discharge.actor:
            return KillSwitchDischargeOutcome(
                published=False,
                refusal=KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED,
                journal_row_id=None,
            )
        if self._kill_switch is not None and not self._kill_switch.readable:
            return KillSwitchDischargeOutcome(
                published=False,
                refusal=self._kill_switch.refusal or KILL_SWITCH_READ_FAILED,
                journal_row_id=None,
            )
        if self._kill_switch is None:
            return KillSwitchDischargeOutcome(
                published=False,
                refusal=RISK_KILL_SWITCH_ROW_MISSING,
                journal_row_id=None,
            )
        if not self._kill_switch.engaged:
            return KillSwitchDischargeOutcome(
                published=False,
                refusal=RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED,
                journal_row_id=None,
            )
        row = self._kill_switch
        journal_row_id = self.append_audit(
            action=KILL_SWITCH_JOURNAL_ACTION,
            at=at,
            actor=account,
            details={
                "action": KILL_SWITCH_ACTION_RELEASE,
                "level": row.level,
                "reason": row.reason,
            },
        )
        # Пара снятия при неизменной причине и уровне ряда (`kill_switch_row_released`,
        # `ADR-127` п. 4): рубильник показывает, на каком уровне он стоял и почему его поднимали.
        self._kill_switch = replace(
            row,
            engaged=False,
            released_by=discharge.actor,
            released_at=at,
        )
        self.commit()
        return KillSwitchDischargeOutcome(published=True, refusal="", journal_row_id=journal_row_id)

    # ─── набор наблюдения (`TZ` §9.3 п. 18, носитель — `ADR-132`) ──────────────────────
    #
    # Зеркало повторяет порядок слов и переходов носителя (`add_watchlist_entry`/
    # `remove_watchlist_entry`/`watchlist_rows`+`count_watchlist_rows`) и не подменяет живую
    # половину: живые пробы носителя — `tests/integration/test_watchlist_db.py` (job
    # `миграции`). Охраны пары здесь — сам ключ словаря: второй ряд пары физически невозможен.

    def make_watchlist_unreadable(self, refusal: str = WATCHLIST_READ_FAILED) -> None:
        """Сломать чтение набора: «не прочитано» обязано отличаться и от пустого, и от нуля."""
        self._watchlist_unreadable = refusal

    def seed_watchlist(self, *, user_id: UUID, uid: str, added_at: datetime) -> None:
        """Положить ряд пары напрямую — для проверок состояния страницы без форм."""
        self._watchlist[(user_id, uid)] = WatchlistEntry(
            id=uuid7(), user_id=user_id, uid=uid, added_at=added_at
        )

    def watchlist_rows_memory(self, *, user_id: UUID) -> tuple[WatchlistEntry, ...]:
        """Прочитать память — для сверок проверок, не для слоя входа."""
        rows = [entry for (owner, _), entry in self._watchlist.items() if owner == user_id]
        return tuple(sorted(rows, key=lambda entry: (entry.added_at, str(entry.id))))

    def watchlist_page(self, *, user_id: UUID, limit: int) -> WatchlistPage:
        if self._watchlist_unreadable:
            return WatchlistPage(
                readable=False, entries=(), total=0, refusal=self._watchlist_unreadable
            )
        rows = self.watchlist_rows_memory(user_id=user_id)
        return WatchlistPage(readable=True, entries=rows[:limit], total=len(rows), refusal="")

    def watchlist_add(self, *, user_id: UUID, uid: str, at: datetime) -> WatchlistOutcome:
        """Внести ряд пары: проверки аргументов, затем чтение пары, затем вставка.

        Порядок слов повторяет носителя (`ADR-132` п. 6): отказ аргумента — до всякого
        состояния, повтор той же пары с другим моментом оставляет хранимый момент нетронутым
        и называется отдельной причиной (§2.7), а не молчанием и не новым рядом.
        """
        if self._watchlist_unreadable:
            return WatchlistOutcome(verdict="", reason="", refusal=self._watchlist_unreadable)
        uid_refusal = _watchlist_uid_shape_refusal(uid)
        if uid_refusal:
            return WatchlistOutcome(verdict="", reason="", refusal=uid_refusal)
        moment_refusal = _watchlist_moment_shape_refusal(at)
        if moment_refusal:
            return WatchlistOutcome(verdict="", reason="", refusal=moment_refusal)
        pair = (user_id, uid)
        before = self._watchlist.get(pair)
        if before is not None:
            return WatchlistOutcome(
                verdict=WATCHLIST_ENTRY_KEPT,
                reason=(
                    WATCHLIST_KEPT_SAME_BODY
                    if before.added_at == at
                    else WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN
                ),
                refusal="",
            )
        self._watchlist[pair] = WatchlistEntry(id=uuid7(), user_id=user_id, uid=uid, added_at=at)
        return WatchlistOutcome(
            verdict=WATCHLIST_ENTRY_ADDED, reason=WATCHLIST_ADDED_NEW_ROW, refusal=""
        )

    def watchlist_remove(self, *, user_id: UUID, uid: str) -> WatchlistOutcome:
        """Снять ряд пары: «снимать нечего» — вердикт с причиной, а не ошибка (приём `ADR-116`)."""
        if self._watchlist_unreadable:
            return WatchlistOutcome(verdict="", reason="", refusal=self._watchlist_unreadable)
        uid_refusal = _watchlist_uid_shape_refusal(uid)
        if uid_refusal:
            return WatchlistOutcome(verdict="", reason="", refusal=uid_refusal)
        if self._watchlist.pop((user_id, uid), None) is None:
            return WatchlistOutcome(
                verdict=WATCHLIST_ROW_ABSENT, reason=WATCHLIST_ABSENT_PAIR_NO_ROW, refusal=""
            )
        self.commit()
        return WatchlistOutcome(
            verdict=WATCHLIST_ROW_REMOVED, reason=WATCHLIST_REMOVED_EXISTING_ROW, refusal=""
        )

    def _dedup_key_seen(self, key: str) -> bool:
        return any(seen == key for seen in self.notify_keys)

    def _record_notify(self, decision: NotifyDecision, *, audit_id: int, at: datetime) -> None:
        """Зеркало `append_notify_decision`: та же граница повтора, без SQL.

        `None` от домена здесь тоже возможен: ключ уже занят строкой `notify` — в памяти это
        пропуск строки, на базе — `ON CONFLICT DO NOTHING` без возвращённого `id`. Различить эти
        два ответа памяти нельзя (индекса нет), поэтому проверка «повторного уведомления нет»
        живёт в живом файле, а здесь проверяется только договорённость слоя: решение вынесено,
        строка одна.
        """
        if decision.dedup_key is not None and self._dedup_key_seen(decision.dedup_key):
            return
        self.notify_keys.append(decision.dedup_key)
        login: str | None = None
        for user in self._users.values():
            if user.id == decision.user_id:
                login = user.login
                break
        self.notify_rows.append(
            NotifyDecisionRow(
                id=len(self.notify_rows) + 1,
                at=at,
                ground=decision.ground,
                outcome=decision.outcome,
                reason=decision.reason,
                audit_id=audit_id,
                user_id=decision.user_id,
                login=login,
            )
        )

    def flush(self) -> None:
        """Зеркало `SqlStore.flush`: в памяти идентификаторы уже проставлены на `add`.

        Боевой путь получает `id` на флаше (прикладной default первичного ключа, §4.1), память —
        на `add()` (разбор рядом с `add`), поэтому здесь нечего делать. Метод существует не для
        эффекта, а потому, что его требует протокол `Store`: маршрут обязан выглядеть в обеих
        половинках одинаково, иначе оффлайновая половинка не проверяла бы тот же порядок вызовов,
        что и боевая (`store.add` → `store.flush` → `store.append_audit` → `store.commit`).
        """

    def commit(self) -> None:
        self.commits += 1

    # ─── резервные коды (§8.2, `T-104`, срез `R5b`, `ADR-016` п. 7) ──────────────────
    #
    # Зеркало `SqlStore`: те же предикаты и тот же порядок вызовов. Чего память не доказывает,
    # и переносить это сюда нельзя: атомарность guarded-`UPDATE` (два «параллельных» входа в одном
    # тесте физически не приходят, поэтому «нашёл — пометил» прошёл бы в памяти так же зелёно),
    # наличие `used_at IS NULL` в тексте SQL и попадание в частичный индекс
    # `ix_backup_codes_user_id_unused`, `CHECK ck_backup_codes_code_hash_sha256`,
    # `uq_backup_codes_user_id_code_hash`, момент `now()` из базы и то, что значение кода не
    # уезжает ни в запрос, ни в связанные значения. Всё это держит живой файл
    # `tests/integration/test_backup_codes_db.py` (job `миграции`), включая обязательную
    # `test_backup_code_single_use`.

    def insert_backup_code_hashes(self, user_id: UUID, code_hashes: Sequence[str]) -> None:
        """Зеркало `SqlStore.insert_backup_code_hashes`: пачка только из хэшей (§8.2).

        Те же два отказа до «записи»: форма хэша и повторы внутри пачки. Их держат и `CHECK`, и
        уникальный индекс на базе, но проверка здесь нужна, чтобы офлайновая половина слоя
        видела тот же класс отказа, что и боевой путь, а не `IntegrityError`.
        """
        if not code_hashes:
            raise BackupCodeError("пустая пачка резервных кодов: ни одного хэша")
        seen: set[str] = set()
        for position, code_hash in enumerate(code_hashes, start=1):
            if not is_sha256_hex(code_hash):
                raise BackupCodeError(
                    f"хэш №{position} в пачке не формы SHA-256 hex: битая строка в наборе"
                )
            if code_hash in seen:
                raise BackupCodeError(
                    f"хэш №{position} повторяется в пачке: коды обязаны быть разными"
                )
            seen.add(code_hash)
        for code_hash in code_hashes:
            # `id` и `created_at` в памяти проставляются явно: на боевом пути их даёт база
            # (`default=_new_uuid` и `server_default=now()` срабатывают только при флеше, а здесь
            # флеша нет). Без этого `spend_backup_code(code_id=…)` в памяти не находил бы строк,
            # а `recovery_state` спотыкался бы о `created_at is None`.
            self._backup_codes.append(
                BackupCode(
                    id=uuid7(),
                    user_id=user_id,
                    code_hash=code_hash,
                    used_at=None,
                    created_at=utc_now(),
                )
            )

    def find_unused_backup_code(self, *, user_id: UUID, code_hash: str) -> BackupCode | None:
        """Зеркало `SqlStore.find_unused_backup_code`: поиск только среди неиспользованных.

        Предикат скопирован побайтово (`user_id`, `code_hash`, `used_at is None`) — иначе
        офлайн- и живая половины проверяли бы разные наборы, и «израсходованный код» в памяти стал
        бы различим там, где на базе он даёт один и тот же отказ (§8.8).
        """
        return next(
            (
                row
                for row in self._backup_codes
                if row.user_id == user_id and row.code_hash == code_hash and row.used_at is None
            ),
            None,
        )

    def spend_backup_code(self, *, code_id: UUID, user_id: UUID) -> bool:
        """Зеркало `SqlStore.spend_backup_code`: тот же предикат guarded-`UPDATE`.

        Честная граница, как у `claim_totp_step`: здесь проверяется только форма предиката —
        израсходованный код повторно не расходуется, чужой не находится и не меняется. Собственно
        атомарность и `rowcount = 0` на второй попытке держит живая `test_backup_code_single_use`
        (`tests/integration/test_backup_codes_db.py`, job `миграции`).
        """
        target = next(
            (
                row
                for row in self._backup_codes
                if row.id == code_id and row.user_id == user_id and row.used_at is None
            ),
            None,
        )
        if target is None:
            return False
        target.used_at = utc_now()
        return True

    def invalidate_unused_backup_codes(self, user_id: UUID) -> int:
        """Зеркало `SqlStore.invalidate_unused_backup_codes`: только неиспользованные остатки.

        Израсходованные не трогаются и не удаляются — по той же причине, что на базе: `used_at`
        держит след начала семидневного срока (`ADR-016` п. 6).
        """
        count = 0
        for row in self._backup_codes:
            if row.user_id == user_id and row.used_at is None:
                row.used_at = utc_now()
                count += 1
        return count

    def backup_code_rows(self, user_id: UUID) -> tuple[BackupCode, ...]:
        """Зеркало `SqlStore.backup_code_rows`: обе половины набора своей учётки.

        Порядок перенесён осознанно (`created_at`, `id`), хотя в памяти он и так был бы
        «порядком вставки»: без сортировки офлайновая половина читала бы другой набор, чем
        боевой путь, и расхождение порядка строк не поймал бы ни один офлайновый тест. Живая
        часть утверждения — в `tests/integration/test_backup_codes_db.py` (job `миграции`).

        Чего память не доказывает: что даты пришли из `now()` базы. В памяти `created_at` и
        `used_at` ставит процесс (`insert_backup_code_hashes` и `spend_backup_code`), поэтому
        «пара дат из одних часов» здесь выполняется по построению, а на базе это отдельная
        проверка живого файла.
        """
        return tuple(
            sorted(
                (row for row in self._backup_codes if row.user_id == user_id),
                key=lambda row: (row.created_at, row.id),
            )
        )

    # ─── счётчик частоты запросов (срез `R3d`, `ADR-007`) ────────────────────────────
    #
    # Здесь хранятся те же окна, что и в `rate_buckets`, но без схемы: атомарность
    # `INSERT … ON CONFLICT DO UPDATE`, CHECK перечня областей и набора окон, длина ключа и
    # то, что `DELETE` идёт по индексу `window_start`, проверяет живой файл
    # `tests/integration/test_rate_limit_mechanism_db.py` (job `migrations`). Переносить его
    # проверки в память нельзя.

    def bump_rate_bucket(
        self,
        *,
        scope: str,
        bucket_key: str,
        window_start: datetime,
        window_seconds: int,
    ) -> int:
        key = (scope, bucket_key, window_start)
        _, attempts = self._buckets.get(key, (window_seconds, 0))
        attempts += 1
        self._buckets[key] = (window_seconds, attempts)
        return attempts

    def newest_counted_window(
        self,
        *,
        scope: str,
        bucket_key: str,
        min_attempts: int,
        window_start_after: datetime,
    ) -> BucketWindow | None:
        candidates = [
            (start, window_seconds, attempts)
            for (row_scope, row_key, start), (window_seconds, attempts) in self._buckets.items()
            if row_scope == scope
            and row_key == bucket_key
            and attempts >= min_attempts
            and start > window_start_after
        ]
        if not candidates:
            return None
        start, window_seconds, attempts = max(candidates, key=lambda row: row[0])
        return BucketWindow(window_start=start, window_seconds=window_seconds, attempts=attempts)

    # ─── вспомогательное для проверок ─────────────────────────────────────────────────────

    def buckets(self) -> dict[tuple[str, str, datetime], int]:
        """Снимок окон счётчика для проверок: (область, ключ, начало окна) → attempts.

        Нужен ровно для одного класса проверок: «сколько окон завелось на запрос». Значение
        `window_seconds` в снимок не входит намеренно — окно проверяют живые проверки схемы.
        """
        return {key: attempts for key, (_, attempts) in self._buckets.items()}

    def enrollments(self) -> tuple[TotpEnrollment, ...]:
        """Снимок привязок для проверок: включая отозванные и неподтверждённые.

        Проверкам нужно различать «привязка не создалась» и «привязка создана и отозвана» —
        по странице ответа эти два состояния неотличимы намеренно.
        """
        return tuple(self._enrollments.values())

    def sessions(self) -> tuple[UserSession, ...]:
        return tuple(self._sessions.values())

    def find_by_secret(self, secret: str) -> UserSession | None:
        """Найти запись по предъявленному значению куки (не по хэшу) — только для проверок."""
        return self._sessions.get(token_hash_of(secret))


class TimingSpy:
    """Замена `LoginTiming`: вместо стоимости Argon2id пишет сам факт обращения.

    Проверять нужно одно: ветка «логина нет» обязана тратить то же, что ветка «пароль не тот»,
    иначе ответ по времени различает существование учётной записи (§8.1, закрытый допуск §1.2).
    Замерять время в тесте нельзя — он станет нестабильным, поэтому проверяется сам вызов.
    """

    def __init__(self) -> None:
        self.burned: list[str] = []

    def burn(self, password: str) -> None:
        self.burned.append(password)


def probe_router() -> APIRouter:
    """Два щупа: охраняемый `require_full_session` GET и мутация с пределом частоты.

    Боевых маршрутов консоли, требующих `'full'`, в этом срезе ещё нет: они появятся вместе с кодом
    2FA в `T-103`, где их проверит параметризованная `test_route_requires_full_auth`. Пока их нет,
    правило §8.2 («сессия на шаге `'password'` дальше страницы кода и `/logout` не пущена»)
    проверяется на щупе — иначе оно осталось бы записанным в код без единой проверки.

    `POST /probe-mutation` нужен счёту частоты: на настоящем `/logout` предел
    «60 мутаций в минуту на пользователя» недостижим — первая попытка отзывает сессию, и дальше
    маршрут отвечает редиректом «сессия не подходит», не доходя до счётчика. Щуп зависит от той же
    композитной зависимости `RateLimitedMutation`, что и реальный выход, поэтому проверяется именно
    механизм, а не подделка. Покрытие реальных мутаций держит контрактный тест.
    """
    router = APIRouter()

    @router.get("/probe-full")
    def probe(
        principal: Annotated[Principal, Depends(require_full_session)],
    ) -> dict[str, str]:
        return {"session_id": str(principal.session.id), "step": principal.session.auth_step}

    @router.post("/probe-mutation")
    def probe_mutation(
        principal: RateLimitedMutation,
    ) -> dict[str, str]:
        return {"session_id": str(principal.session.id), "step": principal.session.auth_step}

    return router


def build_client(store: Store, settings: Settings, *, with_probe: bool = False) -> TestClient:
    """Клиент боевого приложения с подменённым репозиторием.

    База — `https://testserver`, а не `http`, и это не косметика: кука сессии обязана быть `Secure`
    (§8.3), а `Secure`-куку обработчик cookiejar не отдаёт на http-адрес. На http тесты молча
    остались бы без куки, и половина проверок (§8.3 «отзыв отражается немедленно», продление idle)
    проверяла бы отсутствие сессии вместо поведения. Боевой путь тоже https: наружу работает только
    Caddy с TLS (TZ §8.5, ADR-003).

    `follow_redirects` у TestClient включён по умолчанию; там, где важен сам редирект, тест вызывает
    запрос с `follow_redirects=False` явно, иначе проверка увидит итоговую страницу, а не решение
    слоя входа.
    """
    app = create_app(settings)
    app.state.login_timing = TimingSpy()
    app.dependency_overrides[get_store] = lambda: store
    if with_probe:
        app.include_router(probe_router())
    return TestClient(app, base_url="https://testserver")


def login(
    client: TestClient,
    *,
    login_value: str = TEST_LOGIN,
    password: str = TEST_PASSWORD,
) -> Response:
    """Войти; кука остаётся в `client.cookies` (обычное поведение TestClient).

    `follow_redirects=False` обязателен: иначе тест получает итоговую страницу после редиректа, а не
    сам ответ входа — вместе с ним теряются и `Set-Cookie` (атрибуты §8.3), и `Location`.


    `Origin` передаётся явно: браузер шлёт его на мутациях всегда, и тесты должны идти по тому же
    пути, что и он. Проверка источника — второй слой (§8.3), и отсутствие заголовка его просто
    отключает, поэтому тестам, которым нужен именно отказ по источнику, нужен другой источник.
    """
    response: Response = client.post(
        "/login",
        data={"login": login_value, "password": password},
        headers={"Origin": "https://testserver"},
        follow_redirects=False,
    )
    return response


def timing_spy(client: TestClient) -> TimingSpy:
    """Подменённый планировщик стоимости Argon2id, доступный из теста.

    `TestClient.app` типизирован как ASGI-приложение (в Starlette это вызываемый объект), поэтому
    приложение приводится к `FastAPI` явно: `state` — то, чем боевое приложение держит
    планировщик, и подмена в тестах не должна требовать доступа к внутренностям клиента.
    """
    spy = cast(FastAPI, client.app).state.login_timing
    assert isinstance(spy, TimingSpy), "планировщик не подменён — проверка времени бессмысленна"
    return spy


def set_kek_file(client: TestClient, path: Path) -> None:
    """Путь файла ключей KEK для приложения клиента (срез `R4c`, `ADR-014` п. 5).

    Боевой путь (`/etc/tbot/keys/kek.json`) в проверке не используется: он требует POSIX-прав и root,
    а на dev-машине его нет. Приложение читает путь из состояния процесса (`create_app` кладёт туда
    `Settings.kek_file`), поэтому подмена пути — это ровно тот же код загрузки, что на площадке,
    включая разбор формата и проверку прав (на POSIX-ветке проверки живут в
    `tests/unit/test_envelope_crypto.py`).
    """
    cast(FastAPI, client.app).state.kek_file = path


def session_cookie(client: TestClient) -> str:
    """Значение куки сессии в клиенте; пустая строка, если куки нет."""
    return str(client.cookies.get(SESSION_COOKIE_NAME, ""))


#: Подпись таблицы живых сеансов (§9.3 п. 4). Разметка этой таблицы в приложении одна — фрагмент
#: `apps/web/templates/fragments/sessions_list.html` (срез `R2` задачи `T-111`, `ADR-045`), и её же
#: подпись держит контракт `tests/contract/test_web_design_tokens_contract.py`. Помощник живёт здесь
#: потому, что сравнивать выдержку нужно обеим половинкам пары: офлайновой
#: (`tests/integration/test_web_profile_page.py`) и живой (`tests/integration/test_web_sessions_db.py`).
#: Литерал не читается из кода приложения: это подпись раздела разметки (§9.1), и её исчезновение
#: обязано красить проверку ровно тогда, когда таблица со страницы пропала.
SESSIONS_TABLE_CAPTION: Final = "<caption>Живые сеансы этой учётной записи</caption>"


def sessions_table(html: str) -> str:
    """Выдержка таблицы живых сеансов: от подписи таблицы до её закрытия.

    Границы набора («этой строки в списке нет») и сверка «на двух адресах один и тот же набор»
    проверяются по выдержке, а не по странице целиком: объяснения у страниц разные, а после таблицы
    идут переходы, где слово «устройство» возможно (§9.1 требует называть действие словами).
    Отсутствие подписи — ошибка проверки, а не тихая пустая строка: иначе «таблицы нет» выглядело бы
    как «в таблице ничего нет».
    """
    start = html.index(SESSIONS_TABLE_CAPTION)
    return html[start : html.index("</table>", start)]


# ─── клетки таблицы учётных записей раздела администрирования ───────────────────────────────

#: Колонки §9.3 п. 6 («последний вход, 2FA, Telegram»). Разбор клетки живёт здесь, потому что
#: проверку одних и тех же колонок ведут два файла: офлайновый
#: (`tests/integration/test_web_admin_accounts.py`) и живой (`tests/integration/test_web_sessions_db.py`).
#: Две копии разбора — это однажды сверить разные колонки и остаться зелёным.
ADMIN_COLUMN_LAST_LOGIN: Final = "Последний вход"
ADMIN_COLUMN_MFA: Final = "2FA"
ADMIN_COLUMN_TELEGRAM: Final = "Telegram"
ADMIN_COLUMNS_P6: Final = (ADMIN_COLUMN_LAST_LOGIN, ADMIN_COLUMN_MFA, ADMIN_COLUMN_TELEGRAM)

_HEADER_RE: Final = re.compile(r'<th scope="col">([^<]*)</th>')
_CELL_RE: Final = re.compile(r"<td[^>]*>(.*?)</td>", re.DOTALL)
_TAG_RE: Final = re.compile(r"<[^>]+>")
_CLASS_RE: Final = re.compile(r'class="([^"]*)"')


_ROW_RE: Final = re.compile(r"<tr\b.*?</tr>", re.DOTALL)
_ROW_HEAD_RE: Final = re.compile(r'<th scope="row"[^>]*>(.*?)</th>', re.DOTALL)
_LOGIN_TOKEN_RE: Final = re.compile(r"[\w.-]+")


def _accounts_table_block(html: str) -> str:
    """Блок таблицы списка записей: единственная таблица с колонками пункта 6.

    Раздел печатает три таблицы, а подписи таблиц — текст страницы, нигде не закреплённый
    константами: искать таблицу по подписи означало бы краснеть на правке формулировки, а не на
    правке набора колонок. Признак колонок §9.3 п. 6 стоит только у списка учётных записей:
    очередь одобрения печатает те же логины, но тех колонок не имеет (`ADR-047` п. 3), поэтому
    именно он и различает таблицы.

    Отсутствие таблицы — отдельный отказ: при непринятом фильтре раздела списки не печатаются
    (`ADR-049` п. 5), и «клетки нет» должно отличаться от «клетку негде прочитать».
    """
    blocks = [
        block
        for block in re.split(r"<table\b", html)[1:]
        if set(ADMIN_COLUMNS_P6) <= set(_HEADER_RE.findall(block))
    ]
    assert len(blocks) == 1, (
        f"таблица списка записей найдена {len(blocks)} раз — проверка не знает, чью клетку читать "
        "(второй носитель колонок запрещает `ADR-047` п. 3, а при отказе фильтра таблиц нет вовсе)"
    )
    return blocks[0]


def admin_accounts_table(html: str) -> tuple[list[str], list[str], dict[str, dict[str, str]]]:
    """Заголовки, порядок строк и клетки таблицы списка учётных записей.

    Порядок строк возвращается именно в том виде, в каком их напечатала таблица: проверка
    «переходы по страницам не теряют и не дублируют записей» сравнивает последовательность, а не
    множество — иначе повторная запись на двух страницах прошла бы зелёной.

    Логины берутся из заголовка строки (`th scope="row"`) и срезаются до первого токена: рядом с
    логином стоит пометка «это ваша учётная запись», и сравнение полного текста заголовка
    краснело бы на правке самой пометки. Клетки берутся от заголовка строки до её конца, и первая
    колонка таблицы — сам заголовок строки, поэтому клеток на одну меньше, чем заголовков: это
    сверяется, а не подразумевается — строка с лишней или пропущенной клеткой есть тот же дефект,
    что съехавшая колонка, и виден он только при сверке длины.
    """
    table = _accounts_table_block(html)
    headers = _HEADER_RE.findall(table)
    body = table[table.index("<tbody>") :] if "<tbody>" in table else table
    order: list[str] = []
    cells_by_login: dict[str, dict[str, str]] = {}
    for row in _ROW_RE.findall(body):
        head = _ROW_HEAD_RE.search(row)
        assert head is not None, f"строка таблицы записей без заголовка строки: {row[:120]}"
        match = _LOGIN_TOKEN_RE.search(_TAG_RE.sub(" ", head.group(1)).strip())
        assert match is not None, f"заголовок строки не начинается с логина: {head.group(1)[:80]}"
        login_value = match.group(0)
        cells = _CELL_RE.findall(row[head.end() :])
        assert len(cells) + 1 == len(headers), (
            f"строка «{login_value}» содержит {len(cells)} клеток при {len(headers)} заголовках — "
            "колонки списка съехали (первая колонка — сама строка заголовка)"
        )
        order.append(login_value)
        cells_by_login[login_value] = dict(zip(headers[1:], cells, strict=True))
    return headers, order, cells_by_login


def admin_accounts_row(html: str, login_value: str) -> tuple[list[str], dict[str, str]]:
    """Заголовки таблицы списка записей и клетки строки этой записи по заголовкам колонок.

    Общий разбор — `admin_accounts_table`: две копии разбора клетки означают однажды сверить не ту
    колонку и остаться зелёным (офлайновая и живая половинки читали бы разные таблицы).
    """
    headers, order, cells_by_login = admin_accounts_table(html)
    assert (
        login_value in cells_by_login
    ), f"строка «{login_value}» не найдена в таблице списка записей: {order}"
    return headers, cells_by_login[login_value]


def cell_text(cells: Mapping[str, str], header: str) -> str:
    """Текст клетки колонки `header`; разметка внутри клетки снимается."""
    assert header in cells, f"колонки «{header}» в списке нет: {sorted(cells)}"
    return _TAG_RE.sub("", cells[header]).strip()


def cell_class(cells: Mapping[str, str], header: str) -> str:
    """Класс клетки колонки: состояние обязано быть окрашено классом слоя, который выбрал код."""
    assert header in cells, f"колонки «{header}» в списке нет: {sorted(cells)}"
    match = _CLASS_RE.search(cells[header])
    assert match is not None, f"в клетке «{header}» нет класса слоя"
    return match.group(1)


_PROFILE_LAST_LOGIN_ROW = re.compile(r'<th scope="row">Последний вход</th>\s*<td>([^<]*)</td>')


def profile_last_login_cell(html: str) -> str:
    """Клетка строки «Последний вход» на странице профиля.

    Та же колонка, что и в списке записей раздела администрирования, только на `/profile` это строка
    таблицы, а не колонка: сверять «такое слово есть на странице» нельзя — объяснения страниц
    разные, и проверка зеленела бы на собственном тексте. Поэтому читается ровно та клетка,
    значение для которой подобрал обработчик (`ADR-045` п. 3, `ADR-047` п. 2).
    """
    match = _PROFILE_LAST_LOGIN_ROW.search(html)
    assert match is not None, "строки «Последний вход» на странице профиля нет"
    return match.group(1)


# ─── клетки таблиц журнала аудита раздела безопасности (`TZ` §9.3 п. 7, срез `R5`) ───────────

#: Разбор живёт здесь, потому что одну и ту же таблицу читают два файла: офлайновый
#: (`tests/integration/test_web_journal_page.py`) и живой
#: (`tests/integration/test_web_journal_page_db.py`). Две копии разбора — это однажды сверить
#: разные колонки и остаться зелёным: страница с клеткой «Событие» у одной таблицы и
#: «Действие» у другой выглядела бы зелёной в обоих файлах.

_ROW_HEADER_RE: Final = re.compile(r'<th scope="row"[^>]*>(.*?)</th>', re.DOTALL)


def journal_table(
    html: str, caption: str
) -> tuple[list[str], list[str], dict[str, dict[str, str]]]:
    """Таблица журнала, подписанная `caption`: заголовки, порядок строк и клетки по подписям.

    Таблица выбирается **подписью**, а не порядком: в разделе две таблицы с одинаковым набором
    колонок (перечень и строка ежедневной проверки), и «первая — журнал» перестало бы быть
    правдой после правки разметки. Подпись передаётся константой модуля маршрута, поэтому правка
    формулировки не красит проверку, а пропажа подписи — красит: таблица, у которой подпись
    поменялась, это другая таблица.

    Возвращает три значения: заголовки колонок, номера строк в порядке таблицы и отображение
    «номер строки → подпись колонки → текст клетки». Номер строки — первая клетка (`th
    scope="row"`): именно его передают тому, кто запускает `make audit-verify`, и сверять набор
    нужно им, а не поиском подстроки — номер `12` находится в тексте `112`, поэтому «строки нет
    на странице» проверяется клеткой, а не текстом страницы.

    Длина строки сверяется с числом заголовков: клетка, потерянная или лишняя, — это съехавшие
    колонки, и виден этот дефект только при сверке длины.
    """
    marker = f"<caption>{caption}</caption>"
    blocks = [block for block in re.split(r"<table\b", html)[1:] if marker in block]
    assert len(blocks) == 1, (
        f"таблица с подписью {caption!r} найдена в {len(blocks)} экземплярах — проверка не знает, "
        "чью клетку читать (подпись таблицы обязана быть одна на раздел)"
    )
    table = blocks[0]
    headers = _HEADER_RE.findall(table)
    assert headers, f"у таблицы с подписью {caption!r} нет строки заголовков"
    order: list[str] = []
    matrix: dict[str, dict[str, str]] = {}
    for row_html in re.findall(r"<tr\b[^>]*>(.*?)</tr>", table, re.DOTALL):
        keys = _ROW_HEADER_RE.findall(row_html)
        cells = [_TAG_RE.sub("", cell).strip() for cell in _CELL_RE.findall(row_html)]
        if not keys and not cells:
            continue
        assert len(keys) == 1, f"в строке таблицы {len(keys)} заголовка строки, ожидался один"
        row_key = _TAG_RE.sub("", keys[0]).strip()
        assert len(cells) + 1 == len(headers), (
            f"строка {row_key!r} содержит {len(cells)} клеток при {len(headers)} заголовках — "
            "колонки таблицы съехали (первая колонка — сама строка заголовка)"
        )
        assert row_key not in matrix, f"номер строки {row_key!r} показан дважды"
        order.append(row_key)
        matrix[row_key] = dict(zip(headers[1:], cells, strict=True))
    return headers, order, matrix


# ─── таблица открытых приглашений раздела администрирования (`TZ` §9.3 п. 6, срез `R7`) ────────

#: Колонки, которые принадлежат **только** списку выпусков (§9.3 п. 6 «приглашения»: адресат, роль,
#: срок, состояние ссылки). Разбор живёт здесь, потому что таблицу читают две половинки одного
#: среза, а в разделе три таблицы: искать таблицу по подписи — значит краснеть на правке
#: формулировки, а не на правке набора колонок. Общие токены разметки (`row.revoke_url`,
#: «Роль», «Действие») различить таблицы не помогают: они есть и у очереди, и у списка записей.
INVITATIONS_COLUMN_TARGET: Final = "Кому адресовано"
INVITATIONS_COLUMN_EXPIRES: Final = "Срок действия"
INVITATIONS_COLUMN_STATUS: Final = "Состояние ссылки"
INVITATIONS_COLUMNS_P6: Final = (
    INVITATIONS_COLUMN_TARGET,
    INVITATIONS_COLUMN_EXPIRES,
    INVITATIONS_COLUMN_STATUS,
)

_PAGE_NOTE_RE: Final = re.compile(r'<p class="page-note">([^<]*)</p>')


def _table_start(html: str, columns: Sequence[str]) -> int:
    """Позиция таблицы, у которой есть все колонки из `columns`.

    Таблица выбирается набором колонок, а не порядком и не подписью: порядок блоков меняют правкой
    разметки, а подпись — текст страницы, нигде не закреплённый константами. Отсутствие таблицы —
    отдельный отказ: при непринятом фильтре раздела списки не печатаются вовсе (`ADR-049` п. 5).
    """
    starts = [match.start() for match in re.finditer(r"<table\b", html)]
    found: list[int] = []
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else len(html)
        if set(columns) <= set(_HEADER_RE.findall(html[start:end])):
            found.append(start)
    assert len(found) == 1, (
        f"таблица с колонками {list(columns)} найдена в {len(found)} экземплярах — проверка не "
        "знает, чью строку читать (второй носитель этих колонок запрещён)"
    )
    return found[0]


def invitations_table(
    html: str,
) -> tuple[list[str], list[str], dict[str, dict[str, str]]]:
    """Таблица открытых выпусков: заголовки, порядок строк и клетки по адресату.

    Порядок возвращается в том виде, в каком его напечатала таблица: проверка «страницы выпусков не
    теряют и не повторяют строк» сравнивает последовательность, а не множество — иначе повторно
    показанный выпуск прошёл бы зелёным. Повторная строка ловится и отдельно: один и тот же
    адресат не может стоять в таблице дважды.

    Длина строки сверяется с числом заголовков: потерянная или лишняя клетка — съехавшие колонки,
    и виден этот дефект только при сверке длины (первая колонка — сам заголовок строки).
    """
    start = _table_start(html, INVITATIONS_COLUMNS_P6)
    end = html.index("</table>", start)
    table = html[start:end]
    headers = _HEADER_RE.findall(table)
    assert headers, "у таблицы выпусков нет строки заголовков"
    body = table[table.index("<tbody>") :] if "<tbody>" in table else table
    order: list[str] = []
    cells_by_target: dict[str, dict[str, str]] = {}
    for row in _ROW_RE.findall(body):
        head = _ROW_HEAD_RE.search(row)
        assert head is not None, f"строка таблицы выпусков без заголовка строки: {row[:120]}"
        target = _TAG_RE.sub(" ", head.group(1)).strip()
        assert target, f"заголовок строки выпусков пуст: {row[:120]}"
        cells = _CELL_RE.findall(row[head.end() :])
        assert len(cells) + 1 == len(headers), (
            f"строка «{target}» содержит {len(cells)} клеток при {len(headers)} заголовках — "
            "колонки таблицы съехали (первая колонка — сама строка заголовка)"
        )
        assert target not in cells_by_target, f"выпуск «{target}» показан в таблице дважды"
        order.append(target)
        cells_by_target[target] = dict(zip(headers[1:], cells, strict=True))
    return headers, order, cells_by_target


def page_note_of_table(html: str, columns: Sequence[str]) -> str:
    """Строка `page-note` своей таблицы: ближайшая перед ней.

    Раздел печатает две строки о границах наборов — у списка учётных записей и у списка выпусков —
    на одном хуке `page-note`. Поэтому «на странице есть строка усечения» ничего не доказывает:
    читают строку **своей** таблицы, иначе число выпусков сверялось бы с числом записей (два ответа
    об одном наборе разошлись бы числами, а два ответа о разных наборах обязаны различаться).

    В разметке строка печатается непосредственно перед таблицей, поэтому ближайшая перед ней и есть
    своя. Пустая таблица — отдельный случай: при пустом наборе таблица не печатается, и такой
    абзац читают содержимым страницы (`ADR-049` п. 7).
    """
    start = _table_start(html, columns)
    notes: list[str] = _PAGE_NOTE_RE.findall(html[:start])
    assert notes, f"перед выбранной таблицей нет строки о границах набора: {list(columns)}"
    return notes[-1]


# ─── область страницы: содержимое без шапки каркаса ───────────────────────────────────────────

_MAIN_RE: Final = re.compile(r'<main id="main"[^>]*>(.*?)</main>', re.DOTALL)


def page_main(html: str) -> str:
    """Только содержимое страницы: от `<main id="main">` до `</main>`, без шапки каркаса.

    Граница заведена срезом `logout_frame` (находка п. 2 приёмки `T-106`, `docs/adr/ADR-079`):
    каркас печатает элемент управления мутацией — выход — в шапке, и он есть на каждой странице
    живого входа. Проверки вида «у раздела мутаций нет» и «у страницы одна форма и одна кнопка»
    считали весь ответ и после этого среза краснели бы на действии каркаса, а не на действии
    раздела, то есть перестали бы что-либо значить.

    Граница одна на три файла прежних проверок плюс файл действия каркаса: две копии разбора
    означали бы, что в одном файле условие осталось прежним и мутацию раздела в чужом разделе
    перестали бы видеть (тот же урок, что два разбора одной таблицы — `ADR-048` п. 4).
    """
    содержимое: list[str] = _MAIN_RE.findall(html)
    assert (
        len(содержимое) == 1
    ), f'содержимого страницы (`<main id="main">`) должно быть ровно одно: {len(содержимое)}'
    return содержимое[0]
