"""ORM-отображения таблиц идентичности и доступа (TZ §4.1, §8.1–8.5).

Это определение схемы, а не «модель предметной области»: правила входа, ролей и 2FA живут в
`identity` (T-101…T-109), здесь только то, что обязана выдержать база. Поэтому отображения
намеренно без `relationship()`: путь доступа задаёт модуль верхнего уровня, а не схема.

Пять вещей закреплены здесь специально, чтобы они не всплыли позже как правка схемы.

1. **Формат хэшей и алгоритм.** `ck_users_password_hash_argon2id` отвергает другой формат,
   потому что §8.1 фиксирует Argon2id: случайно сохранённый bcrypt или открытый пароль — это
   ошибка приложения, и база обязана её отклонить. Аналогично
   `ck_backup_codes_code_hash_sha256` (§8.2: резервные коды хранятся хэшами SHA-256) и
   `ck_audit_log_hash_sha256` (REQ-identity-04: цепочка SHA-256).
2. **Одна активная привязка TOTP** — `ix_totp_enrollments_user_active`, уникальный частичный
   индекс по `user_id` при `revoked_at IS NULL`. Без него два незавершённых этапа привязки
   дают две действующие тайны, и «отзыв 2FA» превращается в неопределённый вопрос.
3. **Секрет куки не равен первичному ключу.** §8.3 требует «случайный id 256 бит», а UUID несёт
   122 случайных бита. Значит в куке живёт отдельное 256-битное значение, а в базе — его
   SHA-256 (`sessions.token_hash`); UUID остаётся внутренним идентификатором. Колонки нет в
   перечне §4.1; обоснование и запрос заказчику — `docs/HANDOFF.md §2`.
4. **У записи журнала не может быть двух «следующих»** — `ix_audit_log_hash_prev_linked`,
   уникальный частичный индекс по `hash_prev` при `hash_prev IS NOT NULL` (ревизия `0007`,
   `ADR-025` п. 4). Без него два процесса, прочитавшие один и тот же хвост цепочки,
   молча разошлись бы двумя ветками, и «разрыв цепочки» перестал бы быть признаком правки.
   Индекс держит и этот случай, и дублирование записи на том же месте цепочки — правами базы,
   а не поведением приложения.

5. **У токена брокера в колонке не может быть открытого значения, а копия версии ключа обязана
   следовать за значением.** `credentials.token_cipher` принимает только конверт `TBE1` (валидатор
   столбца по образцу `TotpEnrollment`), а `credentials.key_version` сверяется с заголовком этого
   конверта: §4.2 и §8.4 называют колонку версией «для ротации», но ключ выбирается из заголовка
   (`ADR-043` п. 2), поэтому разъезд копии с заголовком — дефект данных, а не «две версии». Оба
   правила держатся на уровне схемы, потому что база форму шифртекста не проверяет (`bytea`
   принимает любые байты — замер `ADR-043`, повторный замер живой половиной `ADR-051`), и
   `repr()` модели шифртекста не печатает (`AC-credentials-05` (2)).

6. **У ленты событий стратегии не может быть двух записей под одним номером.**
   `ix_strategy_events_instance_seq` — уникальный индекс по паре `strategy_id` + `seq`: лента одного
   экземпляра обязана публиковаться по одному разу на номер (§4.7, `REQ-arch-05`, `T-402` `R6b`),
   иначе одна и та же смена состояния, опубликованная дважды, молча меняет свёртку состояния.
   Правку и удаление отзывает роль: `strategy_events` входит в
   `packages.storage.base.APPEND_ONLY_TABLES`, и `deploy/postgres/roles.sql` п. 4.2 не даёт роли
   приложения `UPDATE`/`DELETE`/`TRUNCATE`.

7. **Ряд рыночных данных не имеет права на дубль и не может быть партицирован «как получится».**
   `candles` — первая таблица схемы, разложенная по месяцам (`PARTITION BY RANGE (ts)`, TZ §4.4):
   ключ партиционирования входит в первичный ключ `(uid, interval, ts)`, и иначе PostgreSQL
   отказывает и в ключе строки, и в выборе партиции. Первичный ключ держит базу, а правило
   «дописать или заменить» — носитель `packages/storage/candles.py` (`REQ-market-data-03`,
   `AC-market-data-03`). Партиции здесь нет ни одной намеренно: их набор зависит от момента, а
   ревизия обязана быть детерминированной; их заводит `packages/storage/partitions.py`
   (`ensure_partitions`, TZ §4.12) и только роль-владелица схемы — у роли приложения `CREATE`
   на схему отозван (`ADR-018`). Граница и порядок разворота — `ADR-098`.

Вещественных типов в схеме нет (§4.11, `REQ-storage-02`) — за этим следит
`tests/contract/test_identity_schema.py`.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Final

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    LargeBinary,
    SmallInteger,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import CITEXT, INET, JSONB, NUMERIC
from sqlalchemy.orm import Mapped, mapped_column, validates

from packages.backtest.run_catalog import RUN_UID_MAX_CHARS, RUN_UID_MIN_CHARS
from packages.backtest.warnings import WARNING_CODES
from packages.common.crypto import describe_envelope, ensure_envelope
from packages.common.ids import uuid7
from packages.risk_gate.model import EVENT_SEVERITIES, KILL_SWITCH_LEVELS, LIMIT_SCOPES
from packages.storage.base import Base
from packages.storage.kill_switch_names import (
    KILL_SWITCH_STATE_RELATION_NAME,
)
from packages.storage.watchlist_names import (
    WATCHLIST_ADDED_AT_INDEX_NAME,
    WATCHLIST_PAIR_UNIQUE_NAME,
    WATCHLIST_RELATION_NAME,
    WATCHLIST_UID_CHECK_TEXT,
    WATCHLIST_USER_FK_NAME,
)

# Везде timestamptz (TZ §4 «общие правила»); время в базе — UTC (TZ §2.7, `time_basis` из 0001).
TIMESTAMPTZ: Final = DateTime(timezone=True)

# Домены перечислений — ровно множества из §4.1 и §1.1. PG-enum не используется намеренно:
# в §4.1 перечисление записано как `text` с `check`, и расширение домена не требует DDL-шага
# с переименованием типа (для PG-enum пришлось бы пересоздавать колонку).
USER_ROLES: Final[tuple[str, ...]] = ("admin", "operator", "viewer")
USER_STATES: Final[tuple[str, ...]] = (
    "invited",
    "awaiting_approval",
    "active",
    "suspended",
    "archived",
)
SESSION_AUTH_STEPS: Final[tuple[str, ...]] = ("password", "totp", "full")
# «Просрочено» — не состояние: это производное от `expires_at` и часов. Хранить его флагом
# значит получить расхождение между состоянием и временем.
INVITATION_STATES: Final[tuple[str, ...]] = ("pending", "used", "revoked")

#: Основания уведомления администратору — второй абзац TZ §8.7 дословно: «вход нового
#: пользователя (новый IP/устройство), расход резервного кода, изменение лимитов риска,
#: отзыв токена, включение kill-switch». Домен замкнут базой (`ck_web_audit_outbox_ground`):
#: новое основание — это новая ревизия и новый CHECK, а не «дописали строку в кортеж». Производители
#: есть сегодня только у первых двух имён; остальные ждут вех M2/M3, и этот перечень держит
#: контракт `tests/contract/test_audit_notify_contract.py` (`ADR-028` п. 3).
AUDIT_NOTIFY_GROUNDS: Final[tuple[str, ...]] = (
    "session.login",
    "backup_code.spent",
    "risk.limits_changed",
    "token.revoked",
    "risk.kill_switch_changed",
)

#: `credentials.kind` — тем же набором значений живёт и CHECK-ограничение §4.2, и состав AAD §8.4
#: (`packages/credentials/vault.py`), поэтому третье место не имеет права разъехаться: новое значение
#: `kind` меняет привязку уже записанных строк, а не «дополняет список». Сверку трёх мест держит
#: контракт `tests/contract/test_credentials_vault_contract.py` (`ADR-043` п. 1, `ADR-051`).
CREDENTIAL_KINDS: Final[tuple[str, ...]] = ("invest_prod", "invest_sandbox")

#: `credentials.state` — четыре значения CHECK из §4.2. Домен замкнут базой: состояние «истекает»
#: (`expiring`) появляется проверкой срока (`REQ-credentials-03`, следующие срезы `T-108`), и
#: «появится позже» не должно сузить ограничение до уже написанного — тот же приём, что у
#: `AUDIT_NOTIFY_GROUNDS` (`ADR-028` п. 3).
CREDENTIAL_STATES: Final[tuple[str, ...]] = ("active", "invalid", "expiring", "revoked")

#: Решение порога на момент вставки строки. `notify` — «уведомление должно уйти, когда канал
#: появится»; `muted` — «порог решил промолчать, и это решение записано доказательством».
#: Состояний «отправлено/доставлено» здесь нет намеренно: канал доставки не заведён (`T-714`),
#: а таблица append-only — транспорт дописывает собственные строки, а не правит эти
#: (`ADR-028` п. 4).
AUDIT_NOTIFY_OUTCOMES: Final[tuple[str, ...]] = ("notify", "muted")

# §8.2: «допуск ±1 шаг (по умолчанию ±1, максимум ±2)».
# Области прикладного счётчика частоты запросов (docs/adr/ADR-007). Перечень закрытый: четыре
# лимита §8.3 (`/login` 10 запросов/мин/IP, `/totp` 10/мин/сессия и 5/мин/IP, все
# mutation-эндпоинты 60/мин/пользователь) плюс окно перебора §8.2 («3 неудачи с одного IP за
# 5 минут → временный бан IP») — его держит приложение, решение заказчика ask `abb0151c`.
# Шестое значение — это всегда новая ревизия и новый CHECK, а не «добавили строку в кортеж».
RATE_SCOPES: Final[tuple[str, ...]] = (
    "login_ip",  # /login — 10 запросов/мин/IP (§8.3)
    "totp_session",  # /totp — 10 запросов/мин/сессия (§8.3)
    "totp_ip",  # /totp — 5 запросов/мин/IP (§8.3)
    "mutation_user",  # все mutation-эндпоинты — 60 запросов/мин/пользователь (§8.3)
    "ip_ban",  # неудачи входа с одного IP за 5 минут (§8.2); бан держит приложение
)
# Длительность окна: §8.3 задаёт все лимиты «в минуту» — 60 секунд; §8.2 считает неудачи с IP
# за 5 минут — 300 секунд. Третьего окна CHECK не допускает (окно живёт в строке, поэтому его
# нельзя «перенастроить» молча). Окно — только интервал подсчёта: сколько длится сам бан,
# решается константой прикладного слоя вместе с механизмом отказа (T-102, apps/web).
RATE_WINDOW_SECONDS: Final = 60
RATE_BAN_WINDOW_SECONDS: Final = 300
RATE_WINDOWS: Final[tuple[int, ...]] = (RATE_WINDOW_SECONDS, RATE_BAN_WINDOW_SECONDS)

TOTP_WINDOW_MIN: Final = 0
TOTP_WINDOW_DEFAULT: Final = 1
TOTP_WINDOW_MAX: Final = 2
# SHA-256 в нижнем регистре hex — ровно 64 символа; используется в проверках хэшей ниже.
_SHA256_HEX = "^[0-9a-f]{64}$"


def _new_uuid() -> uuid.UUID:
    """Первичные ключи генерирует приложение: UUIDv7 из `packages/common/ids.py`.

    Порядок нужен и базе: случайные UUIDv4 фрагментируют индексы, а UUIDv7 упорядочен по
    времени создания, поэтому `ORDER BY id` совпадает с хронологией появления строк.
    """
    return uuid7()


class User(Base):
    """Учётная запись закрытого клуба (§4.1; роли — §1.1; допуск — §1.2; пароль — §8.1).

    `password_hash` обязателен: строка `users` появляется вместе с паролем (принятие
    приглашения → установка пароля). Состояние «приглашение принято, пароля ещё нет» держит
    таблица `invitations`, а не пустой хэш в `users`: пустой хэш нельзя отличить от испорченного.

    `failed_attempts`/`locked_until` — блокировка после 5 неудач (§8.1, T-101). Счётчик живёт в
    базе, потому что процессов, которые трогают вход, несколько (`web`, позже API), и в памяти
    процесса они терялись бы при каждом рестарте.
    """

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("login", name="uq_users_login"),
        CheckConstraint("role IN ('admin', 'operator', 'viewer')", name="role"),
        CheckConstraint(
            "state IN ('invited', 'awaiting_approval', 'active', 'suspended', 'archived')",
            name="state",
        ),
        CheckConstraint("failed_attempts >= 0", name="failed_attempts_nonneg"),
        # §8.1: алгоритм один — Argon2id, канонический префикс `$argon2id$`. Сравнение через
        # `left(...)`, а не `LIKE '$argon2id$%'`: SQLAlchemy экранирует `%` для paramstyle драйвера,
        # и в сгенерированном `alembic upgrade --sql` появилось бы `%%` — семантически то же самое,
        # но человек, который сверяет DDL глазами перед прогоном на площадке, спотыкается об это.
        CheckConstraint("left(password_hash, 10) = '$argon2id$'", name="password_hash_argon2id"),
        {
            "comment": (
                "Учётные записи закрытого клуба (TZ §4.1). Строка не удаляется: только состояние "
                "`state='archived'`, иначе ссылки аудита, сессий и приглашений повиснут."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=_new_uuid)
    # citext: логин и e-mail регистронезависимы (§4.1) — «Ivan» и «ivan» не две учётные записи.
    login: Mapped[str] = mapped_column(CITEXT(), nullable=False)
    email: Mapped[str | None] = mapped_column(CITEXT())
    display_name: Mapped[str | None] = mapped_column(Text())
    role: Mapped[str] = mapped_column(Text(), nullable=False)
    # Начальное состояние — `invited` (§1.2: приглашение есть, шага одобрения ещё нет).
    # NOT NULL намеренно: пустое значение означало бы «неизвестно, можно ли входить».
    state: Mapped[str] = mapped_column(Text(), nullable=False, server_default=text("'invited'"))
    password_hash: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        comment="Argon2id (m=64 MiB, t=3, p=4), TZ §8.1; открытый пароль запрещён",
    )
    password_updated_at: Mapped[datetime | None] = mapped_column(TIMESTAMPTZ)
    # `default=0` на стороне Python — не дубль `server_default` ради красоты: без него у только что
    # созданного (ещё не сохранённого) объекта поле `None`, и арифметика счётчика неудач в
    # `packages/identity/users.py` падает на `NoneType + int`. В DDL это не меняет ничего:
    # ограничение `users_failed_attempts_nonneg_check` и `DEFAULT 0` остаются как есть.
    failed_attempts: Mapped[int] = mapped_column(
        Integer(), nullable=False, default=0, server_default=text("0")
    )
    locked_until: Mapped[datetime | None] = mapped_column(TIMESTAMPTZ)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ, nullable=False, server_default=text("now()")
    )
    # `updated_at` ведёт приложение (`onupdate=now()`): в PostgreSQL нет `ON UPDATE` как в MySQL,
    # и умалчивать об этом нельзя — правка без явного требования даст устаревшую отметку.
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ, nullable=False, server_default=text("now()"), onupdate=text("now()")
    )
    # Кто одобрил и когда (§1.2, шаг одобрения). Ссылка на себя же: одобряет другой админ или
    # тот же — база этого не различает, различает аудит (T-109).
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(), ForeignKey("users.id", ondelete="RESTRICT")
    )
    approved_at: Mapped[datetime | None] = mapped_column(TIMESTAMPTZ)


class Invitation(Base):
    """Одноразовая ссылка допуска (§4.1, §1.2, `REQ-identity-02/03`, T-105).

    `expires_at` — срок 14 дней. Хэш токена, а не сам токен: утечка дампа не должна отдавать
    готовую ссылку допуска, а `REQ-identity-03` требует ещё и фиксировать все попытки
    использования в аудите.

    Роль назначает приглашение, а не выбирает приглашённый (§1.1: роли выдаёт `admin`).
    """

    __tablename__ = "invitations"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_invitations_token_hash"),
        CheckConstraint("role IN ('admin', 'operator', 'viewer')", name="role"),
        CheckConstraint("state IN ('pending', 'used', 'revoked')", name="state"),
        # §1.2: приглашение адресуют либо по e-mail, либо по логину.
        CheckConstraint("email IS NOT NULL OR login IS NOT NULL", name="target_present"),
        {
            "comment": (
                "Приглашения закрытого допуска (TZ §1.2). Самостоятельной регистрации нет: "
                "ссылка одноразовая, срок 14 дней, все попытки использования — в audit_log."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=_new_uuid)
    email: Mapped[str | None] = mapped_column(CITEXT())
    login: Mapped[str | None] = mapped_column(CITEXT())
    role: Mapped[str] = mapped_column(Text(), nullable=False)
    token_hash: Mapped[str] = mapped_column(
        Text(), nullable=False, comment="SHA-256 от одноразового токена ссылки"
    )
    state: Mapped[str] = mapped_column(Text(), nullable=False, server_default=text("'pending'"))
    expires_at: Mapped[datetime] = mapped_column(TIMESTAMPTZ, nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(
        Uuid(), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    used_at: Mapped[datetime | None] = mapped_column(TIMESTAMPTZ)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ, nullable=False, server_default=text("now()")
    )


class TotpEnrollment(Base):
    """Привязка TOTP (§4.1, §8.2, T-103).

    Секрет — шифртекст AES-256-GCM (§8.4, KEK вне базы): открытого секрета в колонке быть не
    может, а `issuer` нужен для сборки URI `otpauth://` при выдаче QR-кода.

    `last_used_step` — «какой шаг уже израсходован» (§8.2, ADR-013 п. 4): без него правило
    «коды принимаются один раз» живёт только внутри одного запроса. Колонка добавлена ревизией
    `0004`, а пишет её срез `R4c` — форма запроса (`… AND (last_used_step IS NULL OR
    last_used_step < шаг)`, где `rowcount = 0` означает «код уже израсходован») зафиксирована в
    `migrations/versions/0004_totp_last_used_step.py` и в живой проверке схемы; срез `R4c` добавил в
    то же условие состояние строки (`revoked_at IS NULL AND confirmed_at IS NOT NULL`), разбор —
    `ADR-015` п. 5.

    Незавершённая привязка (`confirmed_at IS NULL`) — не «действующий второй фактор», а ожидание
    подтверждения двумя кодами (§8.2). Не активировать учётную запись в таком состоянии —
    правило приложения, база держит только различие «подтверждено/нет» и одну активную
    привязку на пользователя.
    """

    __tablename__ = "totp_enrollments"
    __table_args__ = (
        CheckConstraint(
            f"verify_window BETWEEN {TOTP_WINDOW_MIN} AND {TOTP_WINDOW_MAX}",
            name="verify_window",
        ),
        CheckConstraint("confirmed_at >= enrolled_at", name="confirmed_after_enrolled"),
        CheckConstraint("revoked_at >= enrolled_at", name="revoked_after_enrolled"),
        # Шаг — секунды с эпохи 1970, делённые на 30: отрицательного шага не бывает, а `-1` —
        # типичный «sentinel», который выглядит как «значение есть» и стирает различие с NULL.
        # На различии «NULL = кода ещё не принимали» держит §8.2 (ревизия 0004, ADR-013 п. 4).
        CheckConstraint("last_used_step >= 0", name="last_used_step_not_negative"),
        # Одна действующая привязка на пользователя (см. docstring модуля).
        Index(
            "ix_totp_enrollments_user_active",
            "user_id",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
        {
            "comment": (
                "Привязки TOTP (TZ §8.2). Секрет — AES-256-GCM шифртекст, KEK вне БД (§8.4). "
                "Подтверждение — два последовательных кода, окно не выше ±2 шагов."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=_new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    secret_enc: Mapped[bytes] = mapped_column(
        LargeBinary(),
        nullable=False,
        comment="AES-256-GCM (nonce + тег + шифртекст); KEK вне БД, TZ §8.4",
    )
    issuer: Mapped[str] = mapped_column(
        Text(), nullable=False, comment="метка URI otpauth://; без неё QR-код не собрать"
    )
    enrolled_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ, nullable=False, server_default=text("now()")
    )
    confirmed_at: Mapped[datetime | None] = mapped_column(TIMESTAMPTZ)
    revoked_at: Mapped[datetime | None] = mapped_column(TIMESTAMPTZ)
    verify_window: Mapped[int] = mapped_column(
        Integer(), nullable=False, server_default=text(str(TOTP_WINDOW_DEFAULT))
    )
    last_used_step: Mapped[int | None] = mapped_column(
        BigInteger(),
        nullable=True,
        comment=(
            "Номер шага (unix_time // 30) последнего принятого кода; NULL — ни один код ещё "
            "не принят (TZ §8.2 «коды принимаются один раз», ADR-013 п. 4). Монотонность "
            "держит приложение условным UPDATE, база — только диапазон"
        ),
    )

    @validates("secret_enc")
    def _только_шифртекст(self, key: str, value: bytes) -> bytes:
        """Не дать открытому секрету лечь в `secret_enc` (§8.4, `ADR-014` п. 6).

        База такую колонку не проверяет: `bytea` принимает любые байты, а «похоже на случайные
        байты» — не признак шифрования. Проверка держится на уровне схемы как единственная точка,
        через которую проходит запись привязки: значение обязано быть конвертом формата `TBE1`
        (метка, версия формата, версия ключа, обёртка DEK, nonce и тело). Открытый base32-секрет,
        обрезанное значение и шифртекст чужого формата отсекаются до запроса к базе.

        Прямым `INSERT`/`UPDATE` в обход ORM это не держится — колонка-то без `CHECK`; для SQL-
        правок путь один: сначала собрать конверт (`protect_totp_secret`), потом писать.
        """
        return ensure_envelope(value, column=f"{self.__tablename__}.{key}")


class BackupCode(Base):
    """Резервный код входа (§4.1, §8.2, T-104).

    Коды одноразовые: `used_at` заполняется один раз, повторный вход по тому же коду обязан быть
    отвергнут приложением. Хранится хэш (§8.2 — SHA-256), поэтому проверка — сравнение хэша
    предъявленного значения.

    `uq_backup_codes_user_id_code_hash` не даёт выдать пользователю два одинаковых кода: иначе
    «10 шт.» из §8.2 тихо деградируют до «9 разных», а отказ при генерации — явный сигнал, а не
    потерянная строка.
    """

    __tablename__ = "backup_codes"
    __table_args__ = (
        UniqueConstraint("user_id", "code_hash", name="uq_backup_codes_user_id_code_hash"),
        CheckConstraint(f"code_hash ~ '{_SHA256_HEX}'", name="code_hash_sha256"),
        Index(
            "ix_backup_codes_user_id_unused",
            "user_id",
            postgresql_where=text("used_at IS NULL"),
        ),
        {
            "comment": (
                "Резервные коды 2FA (TZ §8.2): 10 шт. по 10 символов, хранятся хэшами SHA-256, "
                "одноразовые; расход кода = предупреждение + алерт админу + срок 7 дней."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=_new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    code_hash: Mapped[str] = mapped_column(Text(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(TIMESTAMPTZ)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ, nullable=False, server_default=text("now()")
    )


class TotpFailure(Base):
    """Неудачные попытки кода 2FA (§4.1, §8.2).

    Лента, а не счётчик: из §8.2 следуют два разных правила — «5 неудачных кодов подряд у
    пользователя» и «3 попытки с одного IP за 5 минут». По одному счётчику второе не проверить,
    поэтому попытки пишутся строками, а окно считается запросом по `(user_id, at)` и `(ip, at)`.

    Записи не удаляются при успешном входе: иначе перебор «до блокировки» обнулялся бы успехом.
    Ретенция ленты — задача `jobs` (T-031), а не схемы.
    """

    __tablename__ = "totp_failures"
    __table_args__ = (
        Index("ix_totp_failures_user_id_at", "user_id", "at"),
        Index("ix_totp_failures_ip_at", "ip", "at"),
        {
            "comment": (
                "Попытки перебора кода 2FA (TZ §8.2): блокировка пользователя (5 подряд) "
                "и временный бан IP (3 за 5 минут)."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=_new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    at: Mapped[datetime] = mapped_column(TIMESTAMPTZ, nullable=False, server_default=text("now()"))
    ip: Mapped[str | None] = mapped_column(INET())
    # Источник попытки: 'web' / 'telegram'. Множество значений в §4.1 не закреплено, поэтому
    # проверку домена здесь не ставим — её определит T-103/T-110 вместе с маршрутами.
    source: Mapped[str] = mapped_column(Text(), nullable=False)


class UserSession(Base):
    """Сессия входа (§4.1, §8.3, T-102).

    `auth_step` держит двухшаговый вход (§8.2): `'password'` даёт доступ только к странице кода
    и к `/logout`, `'full'` — ко всему остальному. Значение живёт в базе, а не в куке: кука
    обязана быть только ссылкой на сессию, иначе шаг «поднимется» подменой значения на клиенте.

    `token_hash` — SHA-256 от 256-битного значения куки (§8.3). Первичный ключ наружу не
    показывается: случайных бит в UUID меньше, чем требует §8.3, а перебор UUID — это перебор
    сессий.

    `revoked_at` проверяется на каждом запросе (§8.3: «отзыв отражается немедленно»), поэтому
    частичный индекс по активным сессиям не нужен: активных строк мало, а смотрим по PK.

    `expires_at` — скользящая граница idle (30 минут от последней активности), но не позже
    абсолютного срока (12 часов от создания). `last_seen_at` имеет `onupdate=now()`: если
    прикладной слой продлевает сессию и хочет зафиксировать свой момент (например, время запроса,
    а не время коммита), он обязан выставить значение явно — иначе подставится `now()` базы.
    Следствие, замеренное на площадке (`docs/acceptance/prod-accept-t106-auth-half.md §7.3`,
    13 из 13 отозванных строк): любой `UPDATE` отзыва поднимает `last_seen_at` до `revoked_at`,
    поэтому «последнюю активность» отозванной строки из этой колонки брать нельзя — ни
    странице, ни журналу (`T-109`, `ADR-025` п. 8).
    """

    __tablename__ = "sessions"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_sessions_token_hash"),
        CheckConstraint("auth_step IN ('password', 'totp', 'full')", name="auth_step"),
        # Сессия с просрочком в прошлом не может быть живой, а `expires_at <= created_at` —
        # ошибка приложения. Правила сроков при этом разные (TZ §8.3): idle 30 минут отсчитывается
        # от последней активности и сдвигается, абсолютные 12 часов — от создания и не сдвигаются.
        # Значение колонки считает `packages/identity/sessions.py` как
        # `min(сейчас + idle, created_at + abs)`, здесь ограничение только про порядок моментов.
        # Формат хэша значения куки держит база, а не только приложение: §8.3 требует искать
        # сессию по этому значению, и случайно сохранённое значение куки (или обрезанный хэш)
        # должны быть видны как ошибка схемы, а не как «сессии нет». Решением заказчика CHECK
        # добавлен в ближайшую новую ревизию, а не отдельной миграцией (ask `fe0b025e`).
        CheckConstraint("token_hash ~ '^[0-9a-f]{64}$'", name="token_hash_format"),
        CheckConstraint("expires_at > created_at", name="expires_after_created"),
        CheckConstraint("last_seen_at >= created_at", name="last_seen_not_before_created"),
        Index("ix_sessions_user_id", "user_id"),
        Index("ix_sessions_expires_at", "expires_at"),
        {
            "comment": (
                "Сессии веб-входа (TZ §8.3): кука HttpOnly/Secure/SameSite=Lax, idle 30 мин, "
                "абсолютный срок 12 ч, шаг 2FA в `auth_step`, наружу — значение из `token_hash`."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=_new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(
        Text(), nullable=False, comment="SHA-256 от 256-битного значения куки (TZ §8.3)"
    )
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ, nullable=False, server_default=text("now()")
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ, nullable=False, server_default=text("now()"), onupdate=text("now()")
    )
    expires_at: Mapped[datetime] = mapped_column(TIMESTAMPTZ, nullable=False)
    ip: Mapped[str | None] = mapped_column(INET())
    user_agent: Mapped[str | None] = mapped_column(Text())
    revoked_at: Mapped[datetime | None] = mapped_column(TIMESTAMPTZ)
    auth_step: Mapped[str] = mapped_column(
        Text(), nullable=False, server_default=text("'password'")
    )


class IpAllowlist(Base):
    """Список допуска по IP (§4.1, §8.5, T-110).

    Строки — источник и для Caddy (`remote_ip`), и для приложения. Emergency-переключатель
    «только VPN-подсеть» делается тем же полем `enabled`, а не отдельной таблицей: два способа
    выключить допуск — это два способа разойтись.

    `cidr` уникален: одно значение не может быть одновременно включено и выключено. Индекса для
    «попадает ли адрес в список» нет намеренно: таблица из нескольких строк, выбор —
    последовательное сканирование, а путь проверки определит T-110.

    Тип — `inet`, как зафиксировано в §4.1 (`cidr inet not null`), а не `cidr`: в inet можно
    записать отдельный адрес (`203.0.113.7/32`) и сеть (`203.0.113.0/24`) в одном столбце, и
    приложение само решает, что сравнивать (`>>=` по сети или `=` по адресу). Нормализации к
    сети здесь нет — это отличие от типа `cidr` обязан учитывать T-110.
    """

    __tablename__ = "ip_allowlist"
    __table_args__ = (
        UniqueConstraint("cidr", name="uq_ip_allowlist_cidr"),
        {
            "comment": (
                "IP-allowlist периметра (TZ §8.5). Тип inet: значение — адрес с маской или сеть; "
                "в отличие от cidr, хостовые биты не обнуляются (учесть в T-110)."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=_new_uuid)
    cidr: Mapped[str] = mapped_column(INET(), nullable=False)
    comment: Mapped[str | None] = mapped_column(Text())
    # NULL допустим: строку мог добавить не пользователь (начальная настройка, восстановление из
    # дампа). Требовать «автора» у каждой строки — значит выдумывать служебную учётную запись.
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(), ForeignKey("users.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ, nullable=False, server_default=text("now()")
    )
    enabled: Mapped[bool] = mapped_column(Boolean(), nullable=False, server_default=text("true"))


class AuditLogEntry(Base):
    """Журнал аудита с цепочкой хэшей (§4.1 `REQ-identity-04`, §8.7, T-109).

    Append-only держится правами базы, а не поведением приложения: роль приложения получает на
    `audit_log` только `SELECT` и `INSERT` (`deploy/postgres/roles.sql`, проверка
    `test_audit_append_only_role`). Цепочка `hash_prev`/`hash` (SHA-256 от канонического JSON
    записи + предыдущий хэш) позволяет найти разрыв, если запись меняли правами владельца схемы
    (`AC-identity-04`: изменённая вручную копия дампа должна быть найдена `audit-verify`).

    `actor` ссылается на `users`: события с неизвестным субъектом (неудачный вход по чужому
    логину) остаются с `actor IS NULL` — это различие «никого» и «неизвестно», а не пустое поле.

    Модель объявлена без `onupdate` и без мягкого удаления: у журнала нет редактируемых полей,
    а правка строк — ровно то, что цепочка обязана обнаружить.

    Развилку цепочки закрывает база, а не договорённость приложений:
    `ix_audit_log_hash_prev_linked` — уникальный частичный индекс по `hash_prev` при
    `hash_prev IS NOT NULL` (ревизия `0007`, `ADR-025` п. 4). Он действует и для роли
    владельца схемы, в отличие от append-only прав из `deploy/postgres/roles.sql`: отзыв прав
    у владельца не работает, а индекс держится над всеми.
    """

    __tablename__ = "audit_log"
    __table_args__ = (
        CheckConstraint(f"hash ~ '{_SHA256_HEX}'", name="hash_sha256"),
        CheckConstraint(
            f"hash_prev IS NULL OR hash_prev ~ '{_SHA256_HEX}'", name="hash_prev_sha256"
        ),
        Index("ix_audit_log_at", "at"),
        Index("ix_audit_log_actor_at", "actor", "at"),
        Index("ix_audit_log_entity", "entity", "entity_id"),
        # «У записи журнала не может быть двух следующих»: частичный уникальный индекс по
        # предку. Предикат нужен потому, что у первой записи цепочки предыдущего хэша нет, и
        # NULL в индексе участвовать не должен (иначе единственная запись начала блокировала бы
        # ручные вставки пути восстановления). Ревизия `0007`, обоснование — `ADR-025` п. 4.
        Index(
            "ix_audit_log_hash_prev_linked",
            "hash_prev",
            unique=True,
            postgresql_where=text("hash_prev IS NOT NULL"),
        ),
        {
            "comment": (
                "Append-only журнал (TZ §4.1, §8.7). Права приложения: SELECT + INSERT. "
                "Целостность цепочки — `make audit-verify` (T-109)."
            )
        },
    )

    # BIGINT GENERATED BY DEFAULT AS IDENTITY — postgres-эквивалент `bigserial` из §4.1: `serial`
    # в PG16 определён именно как identity. Явная форма читается в `\d+` и не даёт вставить свой
    # id молча (нужен OVERRIDING SYSTEM VALUE — как раз то, что делает pg_dump при восстановлении).
    id: Mapped[int] = mapped_column(BigInteger(), Identity(always=False), primary_key=True)
    at: Mapped[datetime] = mapped_column(TIMESTAMPTZ, nullable=False, server_default=text("now()"))
    actor: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(), ForeignKey("users.id", ondelete="RESTRICT")
    )
    action: Mapped[str] = mapped_column(Text(), nullable=False)
    entity: Mapped[str | None] = mapped_column(Text())
    entity_id: Mapped[str | None] = mapped_column(Text())
    details: Mapped[dict[str, Any] | None] = mapped_column(JSONB())
    ip: Mapped[str | None] = mapped_column(INET())
    request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid())
    hash_prev: Mapped[str | None] = mapped_column(
        Text(), comment="хэш предыдущей записи цепочки; NULL у первой записи"
    )
    hash: Mapped[str] = mapped_column(
        Text(), nullable=False, comment="SHA-256 от канонического JSON записи + hash_prev"
    )


class WebAuditOutbox(Base):
    """Журнал решений порога «уведомить или промолчать» по поводам §8.7 (`T-116`, `ADR-028`).

    Таблица — переходник между журналом `audit_log` и каналом доставки. Канал по §8.7 —
    Telegram, но `tgbot` на площадке не поднят и упирается в `T-714`, поэтому строка фиксирует
    **решение** порога (основание, вердикт, причину и ссылку на строку журнала), а не обещание
    сообщения: «уведомления нет» здесь отличимо от «уведомление не требовалось», и обе половины
    перечитываются из раздела администрирования.

    Append-only, как журнал: имя стоит в `APPEND_ONLY_TABLES`, права — `SELECT` + `INSERT`
    (`deploy/postgres/roles.sql`, п. 2.1 и п. 4). Поэтому в таблице нет колонок «состояние
    доставки», `attempts` и `next_try_at`: транспорт дописывает собственные строки (TZ §4.9
    `telegram_messages_log`) либо оформляет право `UPDATE` новым ADR и новой ревизией —
    третьего пути база не оставляет (`ADR-028` п. 4).

    Повторная рассылка одного и того же повода закрыта частичным уникальным индексом
    `ix_web_audit_outbox_dedup_key` (`dedup_key` при `NOT NULL`): ключ строит доменный слой,
    и по нему же читается «этот адрес/устройство уже уведомляли». У строк `muted` ключа нет —
    их на одно основание несколько намеренно, иначе порог молчал бы без доказательства.
    """

    __tablename__ = "web_audit_outbox"
    __table_args__ = (
        # Домен оснований — второй абзац §8.7. Значения перечислены в DDL целиком (проверка
        # `test_домены_перечислений_совпадают_с_тз_и_записаны_в_ddl`), потому что «основание
        # появится позже» — ровно то место, где требование ТЗ тихо сужается до удобного.
        CheckConstraint(
            "ground IN ('session.login', 'backup_code.spent', 'risk.limits_changed', "
            "'token.revoked', 'risk.kill_switch_changed')",
            name="ground",
        ),
        CheckConstraint("outcome IN ('notify', 'muted')", name="outcome"),
        # Причина — код, а не свободный текст: её читает разбор, и текстовая свобода превратила бы
        # перечень причин в шум. Словарь кодов держит `packages/identity/notify.py`.
        CheckConstraint("reason ~ '^[a-z][a-z0-9_]{0,39}$'", name="reason_code"),
        # Ключ деидентификации обязателен ровно у решения «уведомить»: он и есть страж повтора.
        CheckConstraint(
            "outcome <> 'notify' OR dedup_key IS NOT NULL", name="notify_has_dedup_key"
        ),
        CheckConstraint(
            "dedup_key IS NULL OR dedup_key ~ '^[a-z0-9._:-]{1,128}$'", name="dedup_key_format"
        ),
        # Страж повторной рассылки: двух строк «уведомить» на одно и то же основание и тот же
        # объект не существует. Частичность нужна потому, что `muted`-строк на ключ нет, а `NULL`
        # в уникальном индексе не участвует (тот же приём, что у `ix_audit_log_hash_prev_linked`).
        Index(
            "ix_web_audit_outbox_dedup_key",
            "dedup_key",
            unique=True,
            postgresql_where=text("dedup_key IS NOT NULL"),
        ),
        Index("ix_web_audit_outbox_at", "at"),
        # Запрос порога («когда по этому основанию уже уведомляли эту учётную запись»).
        Index("ix_web_audit_outbox_user_ground", "user_id", "ground"),
        {
            "comment": (
                "Append-only журнал решений порога уведомлений (TZ §8.7, T-116, ADR-028). "
                "Канал доставки не заведён: строка — решение, а не обещание сообщения. "
                "Права приложения: SELECT + INSERT."
            )
        },
    )

    # Счётчик выдаёт база (та же форма, что у `audit_log`: §4.8 задаёт `bigserial`, а журнал
    # и этот журнал пишут разные процессы).
    id: Mapped[int] = mapped_column(BigInteger(), Identity(always=False), primary_key=True)
    # Момент совпадает с моментом события журнала: решение принимается на том же снимке,
    # и две разные метки дали бы расхождение «событие раньше решения» при разборе.
    at: Mapped[datetime] = mapped_column(TIMESTAMPTZ, nullable=False, server_default=text("now()"))
    ground: Mapped[str] = mapped_column(
        Text(), nullable=False, comment="повод §8.7 — имя из закрытого домена"
    )
    outcome: Mapped[str] = mapped_column(
        Text(), nullable=False, comment="notify — уведомить; muted — порог промолчал"
    )
    reason: Mapped[str] = mapped_column(Text(), nullable=False, comment="код причины решения")
    # Ссылка на строку журнала, породившую решение: адрес, субъект и `request_id` разбора
    # берутся оттуда, а не копируются в эту таблицу второй копией (`ADR-028` п. 2).
    audit_id: Mapped[int] = mapped_column(
        BigInteger(), ForeignKey("audit_log.id", ondelete="RESTRICT"), nullable=False
    )
    # Учётная запись, к которой относится повод. `NULL` — основание общего уровня (лимиты риска,
    # kill-switch): учётной записи у такого события может не быть вовсе.
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(), ForeignKey("users.id", ondelete="RESTRICT")
    )
    dedup_key: Mapped[str | None] = mapped_column(
        Text(), comment="ключ деидентификации повода; NULL только у строк muted"
    )
    # Политика деталей та же, что у журнала: целые числа, коды и идентификаторы, но не значения
    # учётных данных и не адрес как значение (`ADR-025` п. 2).
    details: Mapped[dict[str, Any] | None] = mapped_column(JSONB())


#: Имена охран ленты событий (§4.7, `ADR-095` п. 3): каждое имя живёт в одном месте.
#: `ix_strategy_events_instance_seq` — охрана «одна публикация на номер»: нарушение даёт `23505`,
#: а имя ограничения читателю отдаёт диагностика драйвера (тот же приём, что частичный уникальный
#: индекс `ix_audit_log_hash_prev_linked` из `ADR-025`); `ix_strategy_events_ts` — окно перечня
#: записей за период. Имена `ck_strategy_events_*` раскрывает `NAMING_CONVENTION` из коротких имён
#: `__table_args__`, поэтому их повторять негде и незачем.
TAPE_GUARD_INDEX_NAME: Final = "ix_strategy_events_instance_seq"
TAPE_MOMENT_INDEX_NAME: Final = "ix_strategy_events_ts"


class StrategyEventRecord(Base):
    """Строка ленты событий экземпляра стратегии (TZ §4.7, `REQ-arch-05`, задача `T-402` `R6b`).

    Лента — единственный носитель состояния, версии параметров и контура экземпляра: колонки
    «состояние» здесь нет намеренно, её пересчитывает свёртка `fold_instance` того же слоя, чей
    документ записывается в `payload`. У схемы поэтому ровно три обязанности, и все три держит
    база, а не порядок вызовов приложения.

    - **одна публикация на номер** — `ix_strategy_events_instance_seq`, уникальный по паре
      `strategy_id` + `seq`. Без него находка `R2` (`ADR-091` п. 10) остаётся словами: две записи
      под одним номером меняют свёртку состояния, и «лента не правлена» нечем проверить;
    - **номер начинается с `1`** — `ck_strategy_events_seq_positive`: нулевой номер означал бы
      запись раньше первой, а отрицательный файловая грамматика имени ленты разобрала бы в
      другое число;
    - **отпечаток записи по грамматике** — `ck_strategy_events_record_digest_format` (64 знака
      `[0-9a-f]`) — независимый счёт «строка не правлена» (`ADR-025`).

    Род записи (`kind`) база проверяет только на непустоту: закрытый перечень родов держит слой
    `packages.strategy_engine.lifecycle`, и второй перечень значений в схеме неизбежно разошёлся
    бы с ним. Внешнего ключа на `strategies` нет: отношения учётных записей стратегий этим срезом
    не заводятся, и ссылка вела бы в несуществующую таблицу — граница названа `ADR-095` п. 4.
    """

    __tablename__ = "strategy_events"
    __table_args__ = (
        CheckConstraint("seq >= 1", name="seq_positive"),
        CheckConstraint("record_digest ~ '^[0-9a-f]{64}$'", name="record_digest_format"),
        CheckConstraint("kind <> ''", name="kind_not_blank"),
        Index(TAPE_GUARD_INDEX_NAME, "strategy_id", "seq", unique=True),
        Index(TAPE_MOMENT_INDEX_NAME, "ts"),
        {
            "comment": (
                "Лента событий экземпляра стратегии: единственный носитель его состояния, "
                "версии параметров и контура (§4.7, REQ-arch-05). Строка публикуется один раз "
                "(уникальный индекс (strategy_id, seq)); правка и удаление у роли приложения "
                "отозваны (deploy/postgres/roles.sql п. 4.2). Состояние экземпляра нигде не "
                "хранится: его пересчитывает свёртка ленты."
            )
        },
    )

    id: Mapped[int] = mapped_column(
        BigInteger,
        Identity(always=False),
        primary_key=True,
        comment=(
            "Суррогатный номер строки ленты (§4.7 `id bigserial`). Ряд ленты инвариантен к "
            "времени, поэтому получает нативный identity — тот же приём, что `audit_log` и "
            "`web_audit_outbox`. Приложение значение не подаёт."
        ),
    )
    strategy_id: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Идентификатор экземпляра стратегии: имя колонки взято из §4.7, значением служит "
            "`strategy_uid` формы ленты `strategy-event/1` (`st-<12 hex>`), которое приносит "
            "писатель, а не генерирует база."
        ),
    )
    seq: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        comment=(
            "Порядковый номер записи в ленте своего экземпляра, начиная с 1 "
            "(`strategy-event/1.seq`). Отступление от эскиза §4.7: без колонки две записи "
            "экземпляра с одним `ts` неразличимы, а «одна публикация на номер» нечем удерживать."
        ),
    )
    ts: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        nullable=False,
        comment=(
            "Момент публикации записи (колонка `ts` из §4.7): хранится с таймзоной, как везде в "
            "схеме (§4 «общие правила»)."
        ),
    )
    kind: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Род записи из закрытого перечня `strategy-event/1` (колонка `kind text` из §4.7). "
            "Перечень держит слой ленты; база сверяет только непустоту — второго перечня родов "
            "в схеме быть не может."
        ),
    )
    record_digest: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Отпечаток канонического тела записи (sha256, 64 hex). Отступление от эскиза §4.7: "
            "независимый счёт «строка не правлена» (`ADR-025`); выводит его слой ленты."
        ),
    )
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        comment=(
            "Документ записи `strategy-event/1` целиком, включая `gate`-свидетельство гейта "
            "paper → production и неизменяемые `details` (§4.7 `payload jsonb`)."
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<StrategyEventRecord strategy_id={self.strategy_id!r} seq={self.seq!r} "
            f"kind={self.kind!r} ts={self.ts!r} digest={self.record_digest[:8]!r}…>"
        )


class RateBucket(Base):
    """Счётчик частоты запросов (TZ §8.3, `docs/adr/ADR-007`, задача `T-102`).

    Таблицы нет в перечне §4.1 — это следствие того, что §8.3 требует счётчик на уровне
    приложения, а Caddy встроенного ограничения частоты запросов не имеет (ADR-003). Форма одна
    на все четыре области: строка на (область, субъект, начало окна).

    Три решения здесь неочевидны из ТЗ, поэтому они зафиксированы в ADR-007 и повторяются в
    именах ограничений.

    1. **Первичный ключ составной** (`scope`, `bucket_key`, `window_start`): у строки счётчика нет
       жизни вне ключа, а точечный запрос слоя входа («счётчик по области, субъекту и текущему
       окну») получает и уникальность, и индекс одним объектом. UUIDv7-суррогат здесь ничего не
       даёт и только добавляет лишний индекс.
    2. **Внешних ключей нет намеренно.** Общее правило §4 (`ON DELETE RESTRICT`) привязало бы
       короткие по жизни счётчики к строкам `users`/`sessions`: удаление учётной записи упиралось
       бы в её же счётчики, а счётчики обязаны умирать по возрасту. Целостность субъекта здесь не
       нужна — это операционные данные.
    3. **`window_seconds` — колонка, а не константа приложения**, и она ограничена значением 60.
       Окно живёт вместе со строкой: если окно когда-нибудь изменится, старые строки останутся с
       тем окном, при котором были созданы, а не «пересчитаются задним числом».

    Строки обязан чистить фоновый процесс (`jobs`): индекс `ix_rate_buckets_window_start` для
    этого и заведён. Счётчик не входит в реестр `APPEND_ONLY_TABLES` — он изменяемый по природе,
    и права на него даются не файлом прав, а владением (таблицу создаёт миграция ролью
    приложения, ADR-006).
    """

    __tablename__ = "rate_buckets"
    __table_args__ = (
        CheckConstraint(
            "scope IN (" + ", ".join(f"'{scope}'" for scope in RATE_SCOPES) + ")",
            name="scope",
        ),
        CheckConstraint(
            "window_seconds IN (" + ", ".join(str(w) for w in RATE_WINDOWS) + ")",
            name="window_seconds",
        ),
        CheckConstraint("length(bucket_key) BETWEEN 1 AND 64", name="bucket_key_len"),
        CheckConstraint("attempts >= 0", name="attempts_not_negative"),
        Index("ix_rate_buckets_window_start", "window_start"),
        {
            "comment": (
                "Прикладной счётчик частоты запросов (TZ §8.2, §8.3, ADR-007): строка на "
                "(область, субъект, начало окна — 60 с для лимитов §8.3 и 300 с для окна "
                "перебора §8.2). bucket_key — IP из X-Forwarded-For либо строка UUID "
                "сессии/пользователя; чистка старых окон — по window_start, раз в час."
            )
        },
    )

    scope: Mapped[str] = mapped_column(Text(), primary_key=True)
    # Субъект лимита: для `login_ip`/`totp_ip`/`ip_ban` — канонический текст адреса из
    # `X-Forwarded-For` (до 45 символов для IPv6), для `totp_session`/`mutation_user` — строка
    # UUID (36 символов).
    # Одним текстом, а не раздельными колонками: раздельные колонки не входят в первичный ключ
    # (ключевые колонки не бывают NULL), а проверка «заполнена ровно одна» раздула бы схему.
    bucket_key: Mapped[str] = mapped_column(
        Text(),
        primary_key=True,
        comment=(
            "Субъект лимита: канонический текст адреса из X-Forwarded-For (login_ip, totp_ip, "
            "ip_ban) или строка UUID сессии/пользователя (totp_session, mutation_user)"
        ),
    )
    # Начало окна обязано быть выровненным (`date_trunc`), иначе один и тот же интервал времени
    # даст несколько строк и лимит перестанет считаться. Ровняет приложение.
    window_start: Mapped[datetime] = mapped_column(TIMESTAMPTZ, primary_key=True)
    window_seconds: Mapped[int] = mapped_column(
        SmallInteger(), nullable=False, server_default=text(f"{RATE_WINDOW_SECONDS}")
    )
    # Как и `users.failed_attempts` (урок `T-101`): серверный default не помогает неотправленному
    # объекту SQLAlchemy — арифметика «+1» на нём падает до флаша.
    attempts: Mapped[int] = mapped_column(
        Integer(), nullable=False, server_default=text("0"), default=0
    )


class CredentialKeyVersionMismatch(ValueError):
    """`credentials.key_version` разошлась с заголовком конверта в `token_cipher`.

    Отказ называет колонки и два числа (версии ключа — метаданные, не секрет), но не содержимое
    колонки: то же красное правило §8.4, что у текстов отказа `packages/credentials/vault.py` и у
    `ADR-041` п. 6 про файл ключей.
    """


class Credential(Base):
    """Доступ к брокеру: открытый токен в схеме не лежит никогда (§4.2, §8.4, `ADR-043`, `T-108` `R1`).

    Отношение заведено ревизией `0008` по перечню §4.2; состав колонок и два CHECK-домена
    сверяются с текстом ТЗ побайтово (`tests/contract/test_credentials_vault_contract.py`).
    Здесь — только форма хранения и отсечки на границе схемы: проверка токена вызовом брокера,
    срок в три месяца, напоминания о сроке и страница подключения токена это следующие срезы
    `T-108` (границы названы в `ADR-051`), и страницы, написавшей бы `state`/`last_check_*`, здесь
    ещё нет.

    Пять решений стоят отдельно, потому что из §4.2 они не читаются:

    1. **`owner_id` — NOT NULL и `ON DELETE RESTRICT`.** §4.2 пишет `owner_id fk` без пометки
       заполненности, но
       `owner_id` входит в состав AAD (§8.4): строка без владельца не может быть ни записана,
       ни прочитана — шифртекст выводится из тройки `kind` + `credential_id` + `owner_id`.
       `RESTRICT` — общее правило §4: учётная запись архивируется, а не удаляется, и удаление
       владельца не должно превращать чужой токен в «бесхозный».
    2. **`kind` и `state` — NOT NULL.** Ограничение `IN (…)` на `NULL` срабатывает как `NULL`, то
       есть пустое значение проходит мимо закрытого домена молча (тот же довод, что у
       `users.state`). Значения при этом **без** `server_default`: в §4.2 умолчания нет, а
       начальное состояние — продукт проверки токена (`REQ-credentials-01…04`), которого в этом
       срезе нет; придумать ему значение здесь означало бы решить за следующие срезы.
    3. **`name` оставлен заполняемым** (в §4.2 у него `not null` нет): это подпись для интерфейса,
       а §4.2 помечает `not null` там, где смысл пустоты важен (`token_cipher`, `key_version`,
       `mask`).
    4. **Индексов и уникальности нет.** §4.2 не называет ни одного индекса у `credentials`, и
       читательского пути в этом срезе ещё нет (страница подключённых доступов — следующий срез).
       Отношение ограничено несколькими строками на учётную запись, поэтому и `RESTRICT` из
       `users`, и будущая выборка строк перед перешивкой (`ADR-043` п. 2: `key_version` заведена
       именно для этого) стоят на полном скане маленькой таблицы — тот же выбор, что у
       `ip_allowlist`, где индекса нет по той же причине. Отдельный оговор — уникальности: §4.2 её
       не задаёт, а правило «один действующий доступ на пару (владелец, контур)» — продуктовое
       решение будущих срезов `T-108`, которое обязано появиться со своим обоснованием, а не как
       «очевидный» индекс.
    5. **Таблица не append-only.** Перешивка значения и итог read-only проверки правят строку на
       месте (`ADR-043` п. 4, колонки `token_cipher`/`key_version`/`rotated_at`, `state`,
       `last_check_*`), поэтому отношения нет в `APPEND_ONLY_TABLES`, а `deploy/postgres/roles.sql`
       (п. 3.1) выдаёт этому отношению полный DML явным перечнем и **не** отзывает `REFERENCES`:
       следующая ревизия (`credential_accounts`, слот `0009`) ведёт на `credentials` внешний ключ.
    """

    __tablename__ = "credentials"
    __table_args__ = (
        # Домены записаны в DDL из кортежей модуля (тот же приём, что у `rate_buckets`): иначе
        # «значение появится позже» сужает ограничение до уже написанного. `kind` сверяется ещё и
        # с перечнем AAD-слоя, и с текстом §4.2 — контракт `test_credentials_vault_contract.py`.
        CheckConstraint(
            "kind IN (" + ", ".join(f"'{kind}'" for kind in CREDENTIAL_KINDS) + ")",
            name="kind",
        ),
        CheckConstraint(
            "state IN (" + ", ".join(f"'{state}'" for state in CREDENTIAL_STATES) + ")",
            name="state",
        ),
        {
            "comment": (
                "Доступы к брокеру (TZ §4.2, §8.4). Токен — только шифртекст TBE1 (AES-256-GCM, "
                "DEK на запись, KEK вне БД), открытый токен не попадает в логи, stderr, трейсы и "
                "repr(). Отношение не append-only: перешивка значения и итог проверки правят строку "
                "на месте (ADR-043 п. 4, ADR-051)."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=_new_uuid)
    # Владелец доступа. Часть AAD, а не «удобный колонка»: без владельца шифртекст не собрать.
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    kind: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        comment="контур доступа (§4.2); входит в состав AAD, перечень замкнут (§8.4, ADR-043 п. 1)",
    )
    # Подпись для интерфейса: §4.2 не требует её заполненной.
    name: Mapped[str | None] = mapped_column(Text())
    token_cipher: Mapped[bytes] = mapped_column(
        LargeBinary(),
        nullable=False,
        comment=(
            "TBE1: метка и версия формата, версия KEK, обёртка DEK, nonce и тело "
            "(AES-256-GCM, DEK на запись, KEK вне БД; TZ §8.4, ADR-014, ADR-043). "
            "Открытого токена в колонке быть не может; форма базой не проверяется — guard в слое"
        ),
    )
    key_version: Mapped[int] = mapped_column(
        Integer(),
        nullable=False,
        comment=(
            "копия версии KEK из заголовка token_cipher для выборки строк перед перешивкой; "
            "источник истины — заголовок значения (ADR-043 п. 2)"
        ),
    )
    mask: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        comment='подсказка интерфейсу, напр. "t.XY…9f" (§4.2); 4 знака начала и 2 знака конца',
    )
    # Дата, а не момент: §4.2 пишет `issued_hint date null`. Это подсказка о том, когда токен
    # выдан (брокер её не сообщает надёжно), а не основание для напоминаний: срок считает
    # `last_check_at`/`created_at` следующих срезов (`REQ-credentials-03`).
    issued_hint: Mapped[date | None] = mapped_column(Date())
    last_check_at: Mapped[datetime | None] = mapped_column(TIMESTAMPTZ)
    # NULL — «проверку ещё не делали», а не «проверка не прошла»: различие обязано читаться.
    last_check_ok: Mapped[bool | None] = mapped_column(Boolean())
    check_error: Mapped[str | None] = mapped_column(
        Text(),
        comment=(
            "код или короткий текст отказа read-only проверки; открытого токена здесь быть не "
            "может — текст правит тот же слой, что и маскирование логов (§8.4)"
        ),
    )
    state: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        comment="состояние доступа (§4.2): active / invalid / expiring / revoked",
    )
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ, nullable=False, server_default=text("now()")
    )
    rotated_at: Mapped[datetime | None] = mapped_column(
        TIMESTAMPTZ,
        comment=(
            "момент перешивки значения на активный KEK; NULL — значение не перешивали "
            "(`ADR-043` п. 4; сама процедура отложена позицией `key-rotation` реестра `ADR-038`)"
        ),
    )

    @validates("token_cipher")
    def _только_конверт(self, key: str, value: bytes) -> bytes:
        """Не дать открытому токену лечь в `token_cipher` (§8.4, `ADR-043` п. 3, `ADR-051`).

        Проверка живёт на границе схемы по образцу `TotpEnrollment._только_шифртекст`, а не в
        `CHECK`: `bytea` принимает любые байты, а `CHECK` по формату конверта продублировал бы
        криптографический формат в SQL (замер `ADR-043` и живой прогон этого среза: открытый
        токен, присвоенный в `token_cipher`, сервер принимает молча). Владелец правила один —
        `packages/common/crypto.ensure_envelope`; тем же примитивом пользуется
        `packages/credentials/vault.ensure_token_ciphertext`.

        Прямым `INSERT`/`UPDATE` в обход ORM это не держится — для SQL-правок путь один: сначала
        собрать конверт (`seal_token`), потом писать.
        """
        checked = ensure_envelope(value, column=f"{self.__tablename__}.{key}")
        self._сверить_копию_версии(checked, self.key_version)
        return checked

    @validates("key_version")
    def _копия_версии_за_значением(self, key: str, value: int) -> int:
        """`key_version` обязана совпадать с заголовком конверта в `token_cipher` (§4.2, `ADR-043` п. 2).

        Колонка выбривает строки перед перешивкой, поэтому её разъезд с заголовком стоит дороже
        опечатки: обход пропустит строку и доложит об успехе. Порядок присваиваний любой — та же
        проверка стоит и на `token_cipher`, и здесь.
        """
        cipher = self.token_cipher
        if cipher is not None:
            self._сверить_копию_версии(cipher, value)
        return value

    @staticmethod
    def _сверить_копию_версии(token_cipher: bytes, key_version: int | None) -> None:
        """Сверить копию версии ключа с заголовком значения, не прикасаясь к ключам.

        Заголовок читает `describe_envelope` — тот же разбор, что у
        `packages/credentials/vault.read_key_version` (источник истины — заголовок, колонка
        следует за ним).
        """
        if key_version is None:
            return
        header_version = describe_envelope(token_cipher).key_version
        if key_version != header_version:
            raise CredentialKeyVersionMismatch(
                f"credentials.key_version = {key_version}, а в заголовке конверта "
                f"{header_version}: копия версии обязана следовать за значением "
                "(ADR-043 п. 2); открытого токена в тексте отказа нет"
            )

    def __repr__(self) -> str:
        """`repr()` называет состояние доступа и маску, но не шифртекст (`AC-credentials-05` (2)).

        Отказ от `repr` по умолчанию — не косметика: SQLAlchemy печатает значения всех колонок,
        а `token_cipher` попадает в исключения SQLAlchemy (`InvalidRequestError` при отказе флаша,
        строки журнала `echo=True`) и в вывод отладки. Шифртекст секретом не является, но
        выкладывать его в журнал прогонов публичного репозитория незачем (`ADR-019`), а открытое
        значение здесь взять неоткуда: маска — ровно шесть знаков значения (§4.2).
        """
        return (
            f"Credential(id={self.id!r}, owner_id={self.owner_id!r}, kind={self.kind!r}, "
            f"state={self.state!r}, mask={self.mask!r}, key_version={self.key_version!r}, "
            "token_cipher=<шифртекст не печатается>)"
        )


# --- рыночные данные (TZ §4.4) -----------------------------------------------------------

#: Имя индекса покрытия: `TZ` §4.4 пишет его шаблоном `candles_<interval>_idx`, а здесь он один
#: на все интервалы с ведущей колонкой `interval` — иначе индекс умножился бы на каждую
#: партицию (`ADR-098` п. 4). `INCLUDE (uid)` сохранено дословно.
CANDLES_INTERVAL_INDEX_NAME: Final = "ix_candles_interval_ts"


class CandleRecord(Base):
    """Строка рыночных данных: свеча `(uid, interval, ts)` (TZ §4.4, `T-204`, `ADR-098`).

    Отношение разложено по месяцам по колонке `ts` (`PARTITION BY RANGE (ts)`). Три вещи
    закреплены здесь специально.

    - **дубль ряда исключён схемой.** Первичный ключ ровно тот, что требует
      `REQ-market-data-03`: `(uid, interval, ts)`. Ключ партиционирования обязан входить в
      ключ строки, поэтому партключ и ключ ряда совпали, а не заведены двумя разными
      ограничениями.
    - **перевёрнутого диапазона цен быть не может** — `ck_candles_range_ordered`
      (`low <= high`). Индикаторный слой (`packages/indicators/series.py`) и модель
      исполнения (`ADR-059`) считают `high`/`low` границами, и перевёрнутый ряд отравляет
      и сигнал, и бэктест. Тело свечи внутри диапазона остаётся правилом слоя: второй копии
      этого правила в схеме нет (`ADR-098` п. 5).
    - **пустого опознавателя ряда быть не может** — `ck_candles_uid_not_blank`,
      `ck_candles_interval_not_blank`, `ck_candles_source_not_blank`. Имена интервалов и
      каналы источника базой не перечисляются: закрытые перечни держат слой источника данных
      и будущие писатели (`T-205`, `T-206`), а второй перечень в схеме разошёлся бы с ними
      (прецедент `ADR-095` п. 3).

    Правил записи здесь нет намеренно: `ON CONFLICT DO UPDATE`, отказ от понижения закрытой
    свечи до незакрытой, отказ от пустого объёма при чтении и границы `numeric(20,8)` держит
    носитель `packages/storage/candles.py`, а не порядок вызовов. Прав `CREATE` у роли
    приложения нет, поэтому и партиции отношение получает только от роли-владельца
    (`ADR-018`, `ADR-098` п. 6).
    """

    __tablename__ = "candles"
    __table_args__ = (
        CheckConstraint("uid <> ''", name="uid_not_blank"),
        CheckConstraint("interval <> ''", name="interval_not_blank"),
        CheckConstraint("source is null or source <> ''", name="source_not_blank"),
        CheckConstraint("low <= high", name="range_ordered"),
        CheckConstraint("volume is null or volume >= 0", name="volume_non_negative"),
        Index(CANDLES_INTERVAL_INDEX_NAME, "interval", "ts", postgresql_include=["uid"]),
        {
            "comment": (
                "Свечи рыночных данных: строка (uid, interval, ts) из §4.4. Отношение "
                "партиционировано по месяцам (PARTITION BY RANGE (ts)), партиции заводит "
                "packages/storage/partitions.py ролью-владельцем схемы, ретенция старых "
                "партиций — DETACH и выгрузка, не DELETE (§4.12). Повторная доставка той же "
                "свечи не создаёт дублей (REQ-market-data-03): носитель пишет "
                "ON CONFLICT DO UPDATE, ключ держит базу."
            ),
            "postgresql_partition_by": "RANGE (ts)",
        },
    )

    uid: Mapped[str] = mapped_column(
        Text,
        primary_key=True,
        comment=(
            "Идентификатор инструмента (`instrument_uid`), колонка `uid text` из §4.4. "
            "Значение приносит источник, база его не генерирует. Внешнего ключа на каталог "
            "инструментов нет: отношения `instruments` в схеме пока нет (`T-203`)."
        ),
    )
    interval: Mapped[str] = mapped_column(
        Text,
        primary_key=True,
        comment=(
            "Имя интервала (колонка `interval text` из §4.4), значение из перечня §3.7. "
            "Перечень держит слой источника данных, схема проверяет только непустоту."
        ),
    )
    ts: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        primary_key=True,
        comment=(
            "Начало свечи, UTC (§4.4). Колонка входит и в первичный ключ, и в ключ "
            "партиционирования: PostgreSQL требует, чтобы ключ партиции входил в ключ строки."
        ),
    )
    open: Mapped[Decimal] = mapped_column(
        NUMERIC(20, 8),
        nullable=False,
        comment="Цена открытия, numeric(20,8) по §4.4 (REQ-storage-02: без вещественных типов).",
    )
    high: Mapped[Decimal] = mapped_column(
        NUMERIC(20, 8),
        nullable=False,
        comment=(
            "Цена максимума за свечу. Отступление от эскиза §4.4 (колонки сокращены и не "
            "помечены как not null) с основанием: свеча без цены не является свечой, а "
            "«ещё не закрыта» выражено колонкой is_complete."
        ),
    )
    low: Mapped[Decimal] = mapped_column(
        NUMERIC(20, 8),
        nullable=False,
        comment="Цена минимума за свечу; не может быть выше high (ck_candles_range_ordered).",
    )
    close: Mapped[Decimal] = mapped_column(
        NUMERIC(20, 8),
        nullable=False,
        comment=(
            "Цена закрытия свечи. Для незакрытой свечи (is_complete = false) это последняя "
            "наблюдаемая цена, и в сигналы она не идёт ровно потому, что is_complete ложна."
        ),
    )
    volume: Mapped[int | None] = mapped_column(
        BigInteger,
        nullable=True,
        comment=(
            "Объём (§4.4: volume bigint). Пустое значение остаётся пустым: у части "
            "инструментов объёма нет, а подмена пустоты нулём превратила бы «значения нет» "
            "в «торгов не было»."
        ),
    )
    is_complete: Mapped[bool] = mapped_column(
        Boolean(),
        server_default=text("true"),
        nullable=False,
        comment=(
            "Свеча подтверждена источником (§4.4, REQ-market-data-03). Правило отбора закрытых "
            "свечей живёт одной точкой packages/indicators/series.py (ADR-056 п. 5)."
        ),
    )
    source: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment=(
            "Канал, принёсший строку (загрузчик истории, стрим котировок, ручная правка). "
            "Закрытый перечень каналов держит слой источника: у этого среза производителя нет "
            "ни у одного значения (T-205, T-206)."
        ),
    )

    def __repr__(self) -> str:
        """`repr()` называет ключ ряда и цену закрытия, но не весь набор цен.

        Ряд рыночных данных попадает в журналы отладки и в исключения SQLAlchemy. Открытым
        здесь нечем делиться только в одном смысле: цены инструмента — не секрет, а вот
        полный набор значений в публичном артефакте прогонов не нужен (`ADR-019`), и
        `repr` обязан быть коротким и опознающим: ключ ряда плюс закрытие и признак
        закрытости.
        """
        return (
            f"CandleRecord(uid={self.uid!r}, interval={self.interval!r}, ts={self.ts!r}, "
            f"close={self.close!r}, is_complete={self.is_complete!r})"
        )


# --- чекпойнт range-загрузки истории (TZ §4.4) -------------------------------------------

#: Закрытый домен состояния задания (`ADR-099` п. 4). Эскиз §4.4 состояний не называет —
#: отступление записано этим ADR: `AC-market-data-02` требует, чтобы прерванная загрузка
#: **продолжалась** с чекпойнта, а без состояния перечисление незавершённых диапазонов было бы
#: догадкой по одному чекпойнту (чекпойнт внутри диапазона неотличим от чекпойнта завершённой
#: загрузки, а до первой доставленной свечи чекпойнта нет вообще). Переходы между этими
#: значениями замкнуты в носителе `packages/storage/history_jobs.py` (`HISTORY_JOB_TRANSITIONS`);
#: база проверяет только принадлежность значению (`ck_history_jobs_state`). Порядок перечня —
#: порядок жизненного цикла, а не алфавит: он же разворачивается в текст `CHECK`.
HISTORY_JOB_STATES: Final[tuple[str, ...]] = ("pending", "in_progress", "finished", "failed")

#: Состояния по одному имени — чтобы переходы, тексты `CHECK` и живые пробы читали одни и те же
#: слова: второе написание состояний в ревизии `0011` разошлось бы с этим перечнем.
HISTORY_JOB_PENDING_STATE: Final = "pending"
HISTORY_JOB_IN_PROGRESS_STATE: Final = "in_progress"
HISTORY_JOB_FINISHED_STATE: Final = "finished"
HISTORY_JOB_FAILED_STATE: Final = "failed"

#: Имя уникального ключа §4.4 («уникальный индекс» (`AC-market-data-02`), а четыре колонки — `uid`, `interval`, `from_ts`, `to_ts` — названы эскизом §4.4). Одна константа на
#: модель, ревизию, носитель (`ON CONFLICT`) и живую пробу каталога — иначе имя, по которому
#: носитель ожидает конфликта, читалось бы только из текста оператора.
HISTORY_JOB_UNIQUE_KEY_NAME: Final = "uq_history_jobs_uid_interval_from_ts_to_ts"

#: Имя индекса под единственный массовый выбор носителя — «какие диапазоны ещё не доведены»
#: (`open_history_job_rows`). Ведущие колонки — натуральные предикаты выборки.
HISTORY_JOB_STATE_INDEX_NAME: Final = "ix_history_jobs_uid_interval_state"


class HistoryJobRecord(Base):
    """Строка чекпойнта range-загрузки истории (`TZ` §4.4, задача `T-206`, срез `R1`, `ADR-099`).

    Четыре вещи закреплены здесь специально.

    - **дубля задания на тот же объявленный диапазон не может быть** —
      `uq_history_jobs_uid_interval_from_ts_to_ts` собран из четырех колонок строки
      эскиза §4.4 (`uid`, `interval`, `from_ts`, `to_ts`); «uникальный индекс» требует
      `AC-market-data-02`. Натуральный ключ держится отдельным ограничением, а не
      суррогатом `id`: загрузчик приходит со своим объявленным диапазоном, а не с чужим
      идентификатором.
    - **чекпойнт не может уйти за объявленный диапазон** —
      `ck_history_jobs_checkpoint_inside_range`.
      Иначе «продолжить с чекпойнта» продолжил бы за конец диапазона и загрузил свечи, которых
      не просили.
    - **«встало» обязано называть причину** — `ck_history_jobs_failed_names_error` и
      `ck_history_jobs_error_not_blank`. «Загрузка встала» без причины неотлично от «причина
      теряется».
    - **«готово» обязано быть доказанным позицией, а не словом** —
      `ck_history_jobs_finished_has_progress` (`state <> 'finished' or checkpoint_ts = to_ts`).
      Это машинная половина `AC-market-data-02`.

    Правил переходов состояния, запрета понижать чекпойнт и запрета писать правку в завершённое
    задание здесь нет намеренно: их держит носитель `packages/storage/history_jobs.py` закрытыми
    предикатами `UPDATE … WHERE` (`ADR-099` п. 5, приём `ADR-098` п. 13). В схеме живёт только то,
    что обязано держаться независимо от того, кто пишет.
    """

    __tablename__ = "history_jobs"
    __table_args__ = (
        UniqueConstraint("uid", "interval", "from_ts", "to_ts", name=HISTORY_JOB_UNIQUE_KEY_NAME),
        CheckConstraint("uid <> ''", name="uid_not_blank"),
        CheckConstraint("interval <> ''", name="interval_not_blank"),
        CheckConstraint("from_ts < to_ts", name="range_ordered"),
        CheckConstraint(
            "checkpoint_ts is null or (checkpoint_ts >= from_ts and checkpoint_ts <= to_ts)",
            name="checkpoint_inside_range",
        ),
        CheckConstraint("error is null or error <> ''", name="error_not_blank"),
        CheckConstraint(
            f"state <> '{HISTORY_JOB_FAILED_STATE}' or error is not null",
            name="failed_names_error",
        ),
        CheckConstraint(
            f"state <> '{HISTORY_JOB_FINISHED_STATE}' or checkpoint_ts = to_ts",
            name="finished_has_progress",
        ),
        CheckConstraint(
            f"state <> '{HISTORY_JOB_PENDING_STATE}' or checkpoint_ts is null",
            name="pending_has_no_progress",
        ),
        CheckConstraint(
            "state IN (" + ", ".join(f"'{state}'" for state in HISTORY_JOB_STATES) + ")",
            name="state",
        ),
        Index(HISTORY_JOB_STATE_INDEX_NAME, "uid", "interval", "state"),
        {
            "comment": (
                "Чекпойнт range-загрузки истории (TZ §4.4): строка «этот объявленный диапазон "
                "этого инструмента и этого интервала мы уже грузили вот сюда». Уникальный ключ "
                "(uid, interval, from_ts, to_ts) — ключом из четырёх колонок §4.4; "
                "из §4.4; повторный вызов за тот же период не создаёт дублей (REQ-market-data-02, "
                "AC-market-data-02), а после прерывания загрузка продолжается с checkpoint_ts, а "
                "не начинается с начала (REQ-market-data-02). Правила переходов состояния и "
                "запрет понижать чекпойнт держит носитель packages/storage/history_jobs.py, а не "
                "схема; отношение не является журналом и правится роли приложения разрешено "
                "(deploy/postgres/roles.sql п. 3.3)."
            ),
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=_new_uuid,
        comment=(
            "Идентификатор задания (`id` из эскиза §4.4). Значение выдаёт приложение "
            "(`uuid7`, §2.7; прецедент `credentials.id` — `ADR-051` п. 4), счётчика нет. "
            "На диапазон загрузки это значение не ссылается."
        ),
    )
    uid: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Идентификатор инструмента (`instrument_uid`) — первая колонка уникального ключа "
            "§4.4. Внешнего ключа на каталог инструментов нет: отношения `instruments` в схеме "
            "пока нет (`T-203`)."
        ),
    )
    interval: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Имя интервала, вторая колонка уникального ключа §4.4, значение из перечня §3.7. "
            "Перечень держит слой источника данных, схема проверяет только непустоту."
        ),
    )
    from_ts: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        nullable=False,
        comment=(
            "Начало объявленного диапазона загрузки, UTC (§4.4). Вход полуюинтервала "
            "`[from_ts, to_ts)`."
        ),
    )
    to_ts: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        nullable=False,
        comment=(
            "Конец объявленного диапазона загрузки, UTC (§4.4). Верхняя граница не включается — "
            "тот же полуюинтервал, что у окон бэктеста (`ADR-088` п. 3) и у выборки свечей "
            "(`ADR-098` п. 7)."
        ),
    )
    checkpoint_ts: Mapped[datetime | None] = mapped_column(
        TIMESTAMPTZ,
        nullable=True,
        comment=(
            "Последняя подтверждённая позиция загрузки (§4.4, `REQ-market-data-02`). Пустое "
            "значение — «прогресса ещё нет», и оно законно: до первой доставленной свечи "
            "продолжать не с чего."
        ),
    )
    state: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Состояние задания из закрытого `HISTORY_JOB_STATES`. Переходы замкнуты носителем; "
            "база проверяет принадлежность значению (`ck_history_jobs_state`)."
        ),
    )
    error: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment=(
            "Названная причина остановки — непустая ровно у `failed`. Значение — код или короткая "
            "фраза нашего слоя, а не текст отказа брокера (`ADR-054` п. 6, канал утечки — "
            "`ADR-043` п. 10)."
        ),
    )
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        nullable=False,
        server_default=text("now()"),
        onupdate=text("now()"),
        comment=(
            "Момент последней правки строки (§4.4). Смысл колонки — измеримость свежести "
            "чекпойнта (`AC-market-data-02`)."
        ),
    )

    def __repr__(self) -> str:
        """`repr()` называет объявленный диапазон, состояние и позицию чекпойнта.

        Значения `error` здесь нет намеренно: причина остановки — текст нашего слоя, и в
        публичный артефакт прогонов (`ADR-019`) она не переносится, как и отказ источника
        (`ADR-054` п. 6). Ключевые числа диапазона — не секрет, и без них строка не опознаётся.
        """
        return (
            f"HistoryJobRecord(uid={self.uid!r}, interval={self.interval!r}, "
            f"from_ts={self.from_ts!r}, to_ts={self.to_ts!r}, "
            f"checkpoint_ts={self.checkpoint_ts!r}, state={self.state!r})"
        )


# ---------------------------------------------------------------------------
# Строки риск-гейта (`§4.8`, задача `T-303` срез `R3`, `ADR-105`). Домены
# `scope`/`severity` здесь не заводятся вторым перечнем: их держит слой
# `packages/risk_gate` (`LIMIT_SCOPES`, `EVENT_SEVERITIES`), а тексты охр в схеме собираются
# из тех же кортежей — иначе «разрешение» и «событие» разошлись бы доменами.
# ---------------------------------------------------------------------------

RISK_LIMITS_RELATION_NAME: Final = "risk_limits"
RISK_EVENTS_RELATION_NAME: Final = "risk_events"

# Имена держателей ряда разрешения: UNIQUE-тройка `§4.8` и охранные `CHECK`.
RISK_LIMIT_UNIQUE_KEY_NAME: Final = "uq_risk_limits_scope_ref_id_key"
RISK_LIMIT_SCOPE_CHECK_NAME: Final = "ck_risk_limits_scope"
RISK_LIMIT_PAIRING_CHECK_NAME: Final = "ck_risk_limits_ref_id_pairing"
RISK_LIMIT_KEY_CHECK_NAME: Final = "ck_risk_limits_key_not_blank"

# Имена охр и индексов строки журнала риска (`§4.8`).
RISK_EVENT_SEVERITY_CHECK_NAME: Final = "ck_risk_events_severity"
RISK_EVENT_CODE_CHECK_NAME: Final = "ck_risk_events_code_not_blank"
RISK_EVENT_MOMENT_INDEX_NAME: Final = "ix_risk_events_ts"
RISK_EVENT_SCOPE_INDEX_NAME: Final = "ix_risk_events_scope_ref_id"
RISK_EVENT_SEVERITY_INDEX_NAME: Final = "ix_risk_events_severity_ts"


class RiskLimitRecord(Base):
    """Строка разрешения риск-гейта (`§4.8`, `T-303` срез `R3`, `ADR-105`).

    - **`id` — `uuid`, выдаёт приложение (`uuid7`, `§2.7`)**: эскиз `§4.8` колонку не
      указывает, но `id` новых отношений предписан, а SQLAlchemy не отображает таблицу без
      первичного ключа; прецедент — `history_jobs.id` (`ADR-099` п. 3). Натуральный ключ
      держится **отдельным** `UNIQUE`, а не первичным ключом;
    - **двойного ряда на одну тройку `scope`/`ref_id`/`key` не может быть** —
      `uq_risk_limits_scope_ref_id_key` держит `UNIQUE NULLS NOT DISTINCT (scope, ref_id, key)`;
      `ADR-101` назвал это отношение словом `RISK_ROW_LIMIT_DUPLICATE` — у слова появился
      носитель в схеме. `NULLS NOT DISTINCT` (PostgreSQL 15+) — названное отступление от текста
      `§4.8` (там `UNIQUE` без этого слова): у `global`-уровня `ref_id` пуст, а пустые значения
      обычный `UNIQUE` считает несовпадающими, поэтому две глобальные строки одного ключа
      проходили бы молча (`ADR-105` п. 3.1);
    - **pairing**: у `global` — пустой `ref_id`, у остальных уровней — непустой; половину
      «непустой при непустом уровне» отказывает слой (`RISK_ROW_TEXT_BLANK`), половину «пустой
      при `global`» — только `ck_risk_limits_ref_id_pairing` (находка среза, `ADR-105` п. 5);
    - **`scope` живёт доменом слоя**: текст охраны собран из `LIMIT_SCOPES`;
    - **`value` — `numeric(24, 8)`**: восемь знаков после запятой — те же, что у цены свечи
      (`§4.4`); `float` отвергает слой до записи.

    Коридор системного значения (`§6.5`) схемой не держится: границы живут в реестре
    `RISK_LIMIT_SPECS` слоя, второй перечень чисел в DDL разошёлся бы с ним (`ADR-105` п. 5).
    """

    __tablename__ = RISK_LIMITS_RELATION_NAME
    __table_args__ = (
        UniqueConstraint(
            "scope",
            "ref_id",
            "key",
            name=RISK_LIMIT_UNIQUE_KEY_NAME,
            postgresql_nulls_not_distinct=True,
        ),
        CheckConstraint(f"scope IN {LIMIT_SCOPES!r}", name="scope"),
        CheckConstraint(
            "(scope = 'global' AND ref_id IS NULL) OR "
            "(scope <> 'global' AND ref_id IS NOT NULL AND ref_id <> '')",
            name="ref_id_pairing",
        ),
        CheckConstraint("key <> ''", name="key_not_blank"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=_new_uuid,
        comment=(
            "Идентификатор ряда (`id` новых отношений выдаёт приложение — `uuid7`, `§2.7`; "
            "прецеденты `history_jobs.id` — `ADR-099` п. 3, `credentials.id` — `ADR-051` "
            "п. 4), счётчика нет. Эскиз `§4.8` колонку не указывает — названное отступление "
            "(`ADR-105` п. 5), а натуральный ключ держит отдельный `UNIQUE`."
        ),
    )
    scope: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        server_default=text("'global'"),
        comment=(
            "Уровень разрешения (`scope text NOT NULL DEFAULT 'global'` из `§4.8`). Домен — "
            "`LIMIT_SCOPES` слоя `packages/risk_gate`; порядок приоритета "
            "(`strategy` → `user` → `global`) решает `SCOPE_RANK` того же слоя."
        ),
    )
    ref_id: Mapped[str | None] = mapped_column(
        Text(),
        nullable=True,
        comment=(
            "Идентификатор уровня (`user_id` или `strategy_id`), `ref_id text` из `§4.8`. "
            "Внешнего ключа нет намеренно: `§4.8` его не объявляет, а ссылка на `strategies` "
            "упёрлась бы в отношение, которого в схеме нет. Пару «`global` — пусто, иначе — "
            "непусто» держит `ck_risk_limits_ref_id_pairing`."
        ),
    )
    key: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        comment=(
            "Ключ разрешения (`key text NOT NULL` из `§4.8`). Перечень ключей и коридоры "
            "держит реестр `RISK_LIMIT_SPECS` слоя `limits.py`; база проверяет только "
            "непустоту — второй перечень ключей в схеме разошёлся бы с реестром (приём "
            "`ADR-095` п. 3)."
        ),
    )
    value: Mapped[Decimal] = mapped_column(
        NUMERIC(24, 8),
        nullable=False,
        comment=(
            "Значение разрешения (`value numeric NOT NULL` из `§4.8`). Восемь знаков после "
            "запятой — те же, что у цены свечи (`§4.4`) и `int_amount` (`§4.6`); `float` "
            "отвергает слой до записи (`ADR-101`)."
        ),
    )
    unit: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        server_default=text("''"),
        comment=(
            "Единица значения (`unit text NOT NULL DEFAULT ''` из `§4.8`). Пару «ключ ↔ "
            "единица» держит слой (`RISK_ROW_LIMIT_UNIT_MISMATCH`)."
        ),
    )
    min_ok: Mapped[Decimal | None] = mapped_column(
        NUMERIC(24, 8),
        nullable=True,
        comment=(
            "Нижняя граница ряда (`min_ok numeric` из `§4.8`). Перевёрнутую пару отказывает "
            "слой (`RISK_ROW_LIMIT_RANGE_REVERSED`)."
        ),
    )
    max_ok: Mapped[Decimal | None] = mapped_column(
        NUMERIC(24, 8),
        nullable=True,
        comment=(
            "Верхняя граница ряда (`max_ok numeric` из `§4.8`). Коридор системного значения "
            "(`§6.5`) тут не держится: границы живут в реестре слоя (`ADR-105` п. 5)."
        ),
    )
    updated_by: Mapped[str | None] = mapped_column(
        Text(),
        nullable=True,
        comment=(
            "Кто изменил (`updated_by text` из `§4.8`). Носитель требует автора явно "
            "(`RISK_LIMIT_ROW_MISSING_ACTOR`); схема остаётся мягче эскиза, как "
            "`min_ok`/`max_ok` (названное отступление, `ADR-105` п. 5)."
        ),
    )
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        nullable=False,
        server_default=text("now()"),
        comment=(
            "Когда изменил (`updated_at timestamptz` из `§4.8`). Носитель обязывает вызов "
            "назвать момент явно (отказ `RISK_LIMIT_ROW_MISSING_MOMENT`): свежесть "
            "разрешения измеряется часом решения гейта, а не часом сервера в момент записи."
        ),
    )


class RiskEventRecord(Base):
    """Строка журнала решений риск-гейта (`§4.8`, `T-303` срез `R3`, `ADR-105`).

    Отношение **append-only**: имя входит в `packages/storage/base.py:APPEND_ONLY_TABLES`,
    а `deploy/postgres/roles.sql` п. 2.1/4.3 держит владельца и режим «только чтение и "
    "добавление» — тот же, что у `audit_log`, `web_audit_outbox` и `strategy_events` "
    "(`ADR-025` п. 6, `ADR-095` п. 5). "

    - **`code` — публичный протокол `§6.4`**: перенумерации нет; схемой держится непустота, "
      форму `R` + две цифры, принадлежность перечню `R01…R35` и именованные события `§6.6` "
      держит слой и при чтении (`ADR-101`, `ADR-105` п. 6);
    - **`severity` живёт доменом слоя** (`EVENT_SEVERITIES`): `ADR-101` назвал отсутствием "
      "проверки в `§4.8` названным расхождением — охрана по тому же кортежу заведена этим "
      "срезом, чтобы кривой уровень не оседал в базе;
    - **`details` — `jsonb`** колонка `§4.8`; форма содержимого (конверт `risk-event/1`, "
      "вложенный `risk-snapshot/1`) замкнуто разбирается слоем ленты при записи и при чтении, "
      "потому что `intents.risk_snapshot` (`§4.6`) уже хранит снимок в `jsonb`.
    """

    __tablename__ = RISK_EVENTS_RELATION_NAME
    __table_args__ = (
        Index(RISK_EVENT_MOMENT_INDEX_NAME, "ts"),
        Index(RISK_EVENT_SCOPE_INDEX_NAME, "scope", "ref_id"),
        Index(RISK_EVENT_SEVERITY_INDEX_NAME, "severity", "ts"),
        CheckConstraint(f"severity IN {EVENT_SEVERITIES!r}", name="severity"),
        CheckConstraint("code <> ''", name="code_not_blank"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=_new_uuid,
        comment=(
            "Идентификатор строки (`id uuid pk` из `§4.8`). Значение выдаёт приложение "
            "(`uuid7`, `§2.7`, прецедент `credentials.id` — `ADR-051` п. 4), счётчика нет."
        ),
    )
    ts: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        nullable=False,
        comment=(
            "Момент решения (`ts timestamptz NOT NULL` из `§4.8`). Индекс по моменту держит "
            "окно перечня записей за период."
        ),
    )
    scope: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        comment=(
            "Уровень, на котором принято решение (`scope text NOT NULL` из `§4.8`) — тот же "
            "домен `LIMIT_SCOPES`, что у ряда разрешения."
        ),
    )
    code: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        comment=(
            "Код правила `R01…R35` (`§6.4`) или именованное событие `§6.6` (перечень "
            "`RISK_EVENT_NAMED_CODES` слоя). Перенумерации нет; строка `margin_enabled` "
            "называется текстом ТЗ, а не кодом — слой ленты сверяет код с обоими перечнями "
            "при записи и при чтении (`ADR-105` п. 6)."
        ),
    )
    message: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        comment=(
            "Причина решения (`message text NOT NULL` из `§4.8`). Пустую строку отказывает "
            "слой при записи и при чтении; схема держит только непустоту."
        ),
    )
    severity: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        server_default=text("'warn'"),
        comment=(
            "Строгость строки (`severity text NOT NULL DEFAULT 'warn'` из `§4.8`). Домен — "
            "`EVENT_SEVERITIES` слоя; `ck_risk_events_severity` заведена срезом `ADR-105`."
        ),
    )
    ref_id: Mapped[str | None] = mapped_column(
        Text(),
        nullable=True,
        comment=(
            "Идентификатор уровня решения (`ref_id text` из `§4.8`). Пары с рядом разрешения "
            "не держится: строка журнала отвечает на «где решили», а не на «чей это ряд»."
        ),
    )
    details: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(),
        nullable=True,
        comment=(
            "Снимок решения и поля строки (`details jsonb` из `§4.8`). Форма содержимого "
            "замкнута: конверт `risk-event/1` и вложенный `risk-snapshot/1` разбирает и "
            "перепроверяет слой ленты (`ADR-105` п. 6)."
        ),
    )


# ---------------------------------------------------------------------------
# Строки каталога инструментов и история карточки (`docs/tz/04 §4.3`, задача `T-203`
# срез `R2`, `ADR-107`). Домены торговых статусов, расписаний и классов торгов здесь
# не заводятся вторым перечнем: их держит слой `packages/instrument_catalog`
# (`STATUS_TOKENS`, `CARD_TZ35_TOKENS`, `CARD_TZ43_COLUMNS`), а схема обязана сойтись с ним
# числом колонок и родом значений — иначе каталог разошёлся бы с карточкой до первой записи
# (`ADR-100` п. 2, приём `ADR-105` п. 3, где домены `scope`/`severity` тоже выводятся из слоя).
#
# Отношений `trading_schedules` и `instrument_trading_status` здесь нет намеренно: их заводит
# следующий срез этой же задачи (`R2b`), и отношение без носителя строк в схеме означало бы
# второй, не сверяемый ничем способ писать в него (`ADR-107` п. 10).
# ---------------------------------------------------------------------------

INSTRUMENTS_RELATION_NAME: Final = "instruments"
INSTRUMENT_SNAPSHOTS_RELATION_NAME: Final = "instrument_snapshots"

#: Колонки, обязанные быть **непустой** строкой. Кортеж — единственный источник трёх вещей:
#: `nullable=False` у колонок (кроме первичного ключа, где `NOT NULL` неявный), охран
#: `ck_instruments_<колонка>_not_blank` и сверки с закрытым перечнем форм слоя: у
#: `packages/instrument_catalog.card.CARD_FIELD_KINDS` ровно те же поля имеют форму `text`.
#: Пустая строка неотличима от «значения нет» для человека и для допуска (`docs/tz/01 §1.4`
#: решает whitelist по `ticker`/`class_code`/`instrument_type`/`exchange`), поэтому пустое
#: написание обязано отвергать и база, и носитель.
INSTRUMENT_NOT_BLANK_COLUMNS: Final[tuple[str, ...]] = (
    "uid",
    "ticker",
    "class_code",
    "instrument_type",
    "exchange",
    "real_exchange",
)

#: Колонки, которых нет в строке эскиза `docs/tz/04 §4.3`, но которые требует `docs/tz/03
#: §3.5`. Отступление записано с основанием (`ADR-107` п. 4): `liquidation` — обязательный
#: токен карточки из `§3.5`, и без колонки ответить «есть ли данные
#: для расчёта заявки» по хранимому ряду было бы невозможно, а прятать значение в `instrument_snapshots.payload` нельзя:
#: карточка читается из `instruments`, а снимок — история для бэктеста (`§4.3`, комментарий
#: самой строки эскиза).
INSTRUMENT_COLUMNS_OUTSIDE_TZ43: Final[tuple[str, ...]] = ("liquidation",)

INSTRUMENT_UPDATED_AT_INDEX_NAME: Final = "ix_instruments_updated_at"
INSTRUMENT_SNAPSHOT_WINDOW_INDEX_NAME: Final = "ix_instrument_snapshots_uid_captured_at"


class InstrumentRecord(Base):
    """Ряд каталога инструментов: карточка инструмента `uid` (`§4.3`, `T-203` `R2`, `ADR-107`).

    Отношение держит ровно то, что обязана выдержать база независимо от того, кто пишет.

    - **ряда без опознавателя быть не может** — `NOT NULL` и `ck_instruments_<колонка>_not_blank`
      по шести колонкам кортежа `INSTRUMENT_NOT_BLANK_COLUMNS`. Первичный ключ — `uid`
      (инструментальный идентификатор источника, `§4.3`): второй ряд на тот же `uid`
      физически невозможен, и именно на него отвечает карточка (`ADR-100` п. 6 —
      `CATALOG_ROW_KEY_MISMATCH`). Суррогатного `id` нет намеренно: эскиз называет
      `uid text pk`, а ссылка загрузчика каталога приходит инструментальным `uid`, а не
      внутренним номером (`ADR-107` п. 4).
    - **нулевой лотности и нулевого шага цены быть не может** —
      `ck_instruments_lot_positive` и `ck_instruments_min_price_increment_positive` (оба `CHECK`
      стоит в эскизе `§4.3`). Пустое значение при этом законно, и это названное отступление от
      `not null` эскиза: `REQ-instrument-catalog-01` требует отказа **заявке**, а не строке —
      карточка без `lot`/`min_price_increment` обязана быть сохранена, чтобы слой доложил
      `CATALOG_CARD_FIELDS_MISSING`, а `REQ-instrument-catalog-02` и `R09` (`docs/tz/06 §6.1`
      п. 9) оценивали возраст её подтверждения (`ADR-100` п. 3, `ADR-107` п. 4).
    - **ряд обязан иметь индекс по моменту подтверждения** — `ix_instruments_updated_at`:
      `REQ-instrument-catalog-02` предписывает обновлять каталог «раз в 6 ч» и требует, чтобы
      запись с метаданными старше 24 ч не участвовала в расчёте заявок; обход «какие ряды
      протухли» без индекса читал бы всю таблицу на каждом цикле обновления.

    Правил записи здесь нет намеренно: порядок замены ряда, отказ стереть момент подтверждения
    и отказ принять подтверждение старше хранимого держит носитель
    `packages/storage/instrument_store.py` предикатом `ON CONFLICT … WHERE`, собранным одной
    функцией (`ADR-098` п. 5, `ADR-105` п. 5). Пары «`instrument_snapshots` ↔ `instruments`»
    внешним ключом тоже нет: `§4.3` его не объявляет, а история карточки обязана переживать
    ряд, которого уже нет (`ADR-107` п. 6).
    """

    __tablename__ = INSTRUMENTS_RELATION_NAME
    __table_args__ = (
        *(
            CheckConstraint(f"{column} <> ''", name=f"{column}_not_blank")
            for column in INSTRUMENT_NOT_BLANK_COLUMNS
        ),
        CheckConstraint("lot is null or lot > 0", name="lot_positive"),
        CheckConstraint(
            "min_price_increment is null or min_price_increment > 0",
            name="min_price_increment_positive",
        ),
        Index(INSTRUMENT_UPDATED_AT_INDEX_NAME, "updated_at"),
        {
            "comment": (
                "Каталог инструментов: карточка инструмента по строке §4.3 (uid, лотность, "
                "шаг цены, валюта, статус,Flags доступности). Первичный ключ — инструментальный "
                "uid источника; REQ-instrument-catalog-01 требует, чтобы карточка без lot/"
                "min_price_increment/валюты была сохранена и дала слою вердикт «данных нет», а "
                "не отказ записи; REQ-instrument-catalog-02 требует возраст подтверждения "
                "(updated_at = момент последнего подтверждения источника) и обновление раз в 6 ч. "
                "История карточки — instrument_snapshots (REQ-instrument-catalog-03). Правила "
                "повторной доставки ряда держит packages/storage/instrument_store.py, а не схема."
            )
        },
    )

    uid: Mapped[str] = mapped_column(
        Text,
        primary_key=True,
        comment=(
            "Инструментальный идентификатор (`uid text pk` из `§4.3`). Значение приносит "
            "источник, база его не генерирует. Первичный ключ держит и «ряда два нет», и "
            "вопрос «на какой `uid` отвечает карточка» (`ADR-100` п. 6)."
        ),
    )
    figi: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment=(
            "FIGI (`figi text` из `§4.3`). `§3.5` требует поддерживать его «только для "
            "обратной совместимости», поэтому пустое значение законно "
            "(`CARD_LEGACY_FIELDS` слоя)."
        ),
    )
    ticker: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Тикер (`ticker text` из `§4.3`). Признак whitelist допуска (`docs/tz/01 §1.4`) и "
            "поле формы `text` слоя — пустое написание отвергают и база, и носитель."
        ),
    )
    class_code: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Код класса торгов (`class_code text` из `§4.3`). Признак whitelist допуска и "
            "поле формы `text` слоя."
        ),
    )
    name: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment=(
            "Наименование инструмента (`name text` из `§4.3`). Человекочитаемое сведение: "
            "на расчёт заявки и на допуск не влияет (`CARD_FIELD_ROLES` — роль «сведения»), "
            "поэтому пустое значение законно."
        ),
    )
    instrument_type: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Род инструмента (`instrument_type text` из `§4.3`). Признак whitelist допуска и "
            "поле формы `text` слоя. Перечня родов в схеме нет намеренно: перечень держит "
            "слой источника данных, второй разошёлся бы с ним (`ADR-095` п. 3, `ADR-099` п. 4)."
        ),
    )
    exchange: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Биржа (`exchange text` из `§4.3`). Признак whitelist допуска и поле формы `text` "
            "слоя; расписание торгов этого значения здесь не держится (`trading_schedules` — "
            "`R2b`)."
        ),
    )
    real_exchange: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Реальная площадка торгов (`real_exchange text` из `§4.3`). Пара «`exchange`/"
            "`real_exchange`» названа `§3.5` одним токеном, но это два разных поля слоя и две "
            "разные колонки эскиза (`CARD_TZ35_TO_FIELD`)."
        ),
    )
    currency: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment=(
            "Валюта расчётов (`currency text` из `§4.3`). Одно из трёх полей расчёта заявки "
            "(`R09`); пустое значение законно и обязано быть сохранено, иначе вердикт "
            "`CATALOG_CARD_FIELDS_MISSING` было бы нечем построить."
        ),
    )
    lot: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        comment=(
            "Лотность (`lot int not null check (lot>0)` из `§4.3`). `CHECK` сохранён, "
            "`NOT NULL` снят — названное отступление с основанием `REQ-instrument-catalog-01` "
            "(`ADR-107` п. 4). Целое, не вещественное: `REQ-storage-02`."
        ),
    )
    min_price_increment: Mapped[Decimal | None] = mapped_column(
        NUMERIC(20, 8),
        nullable=True,
        comment=(
            "Шаг цены (`min_price_increment numeric(20,8) not null check (>0)` из `§4.3`). Тот "
            "же сохранённый `CHECK` и снятый `NOT NULL`. Восемь знаков после запятой — "
            "стоимость шага округляется молча, поэтому границы разряда держит носитель "
            "(прецедент `ADR-098` п. 4)."
        ),
    )
    price: Mapped[Decimal | None] = mapped_column(
        NUMERIC(20, 8),
        nullable=True,
        comment=(
            "Актуальная цена (`price numeric(20,8)` из `§4.3`). `§3.5` пишет пару "
            "`first_price`/`price`; отдельной колонки `first_price` нет — названное расхождение "
            "(`CARD_TZ35_TOKENS_UNMODELED`, `ADR-100` п. 8), и этим срезом оно не «починено»."
        ),
    )
    tradable: Mapped[bool | None] = mapped_column(
        Boolean,
        nullable=True,
        comment=(
            "Признак торгуемости (`tradable bool` из `§4.3`). Доступность: пустое значение "
            "законно, и «нет значения» неотлично от «нельзя» только потому, что допуск "
            "требует измеримого признака (`ADR-100` п. 7)."
        ),
    )
    status: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment=(
            "Торговый статус карточки (`status text` из `§4.3`; `§3.5` называет тот же домен "
            "именем `InstrumentStatus`). Домен держит слой (`STATUS_TOKENS` — 14 токенов "
            "`§3.4`), а не схема: второй перечень в DDL разошёлся бы с ним (`ADR-095` п. 3, "
            "`ADR-100` п. 4). Пустое значение законно: статус мог не приехать."
        ),
    )
    sector: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Сектор экономики (`sector text` из `§4.3`) — классификация, пустое значение законно.",
    )
    country: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Страна эмитента (`country text` из `§4.3`) — классификация, пустое значение законно.",
    )
    liquidation: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment=(
            "Расчётный режим (`liquidation`): токен `docs/tz/03 §3.5`, которого в эскизе `§4.3` "
            "нет — названное отступление с основанием (`ADR-100` п. 8, `ADR-107` п. 4)."
        ),
    )
    first_one_min_trading: Mapped[datetime | None] = mapped_column(
        TIMESTAMPTZ,
        nullable=True,
        comment=(
            "Момент первой минуты торгов (`first_one_min_trading` из `§4.3`) — сведение, "
            "пустое значение законно."
        ),
    )
    is_in_default_portfolio: Mapped[bool | None] = mapped_column(
        Boolean,
        nullable=True,
        comment="Флаг базового портфеля (`is_in_default_portfolio bool` из `§4.3`).",
    )
    deleted_at: Mapped[datetime | None] = mapped_column(
        TIMESTAMPTZ,
        nullable=True,
        comment=(
            "Момент снятия инструмента (`deleted_at` из `§4.3`). Ряд при этом остаётся: "
            "снятие — состояние карточки, а не удаление строки, иначе история "
            "`instrument_snapshots` осталась бы без ряда, к которому относилась (`ADR-107` п. 6)."
        ),
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        TIMESTAMPTZ,
        nullable=True,
        comment=(
            "Момент последнего подтверждения источника (`updated_at` из `§4.3`; слоем "
            "называется `confirmed_at` — `CARD_TZ43_TO_FIELD`). Заводского `now()` нет "
            "намеренно: момент приносит источник, а не час записи, иначе возраст "
            "подтверждения `REQ-instrument-catalog-02` считался бы по часам базы (приём "
            "`ADR-105` п. 14 п. 10)."
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<InstrumentRecord uid={self.uid!r} ticker={self.ticker!r} "
            f"state={'снят' if self.deleted_at is not None else 'в_каталоге'} "
            f"confirmed_at={self.updated_at!r}>"
        )


class InstrumentSnapshotRecord(Base):
    """Снимок карточки инструмента (`§4.3`, `REQ-instrument-catalog-03`, `ADR-107`).

    Пятой таблицей реестра append-only (`packages/storage/base.py:APPEND_ONLY_TABLES`)
    это отношение становится потому, что смысл строки — доказательство того, какой была
    карточка в названный час: `REQ-instrument-catalog-03` требует историю изменений
    «чтобы расчёты бэктеста и разбора прошлых сделок были воспроизводимы (сплиты, изменение
    лотности)». Правка такой строки подменяет прошлое, и бэктест перестает воспроизводиться
    молча — поэтому `deploy/postgres/roles.sql` п. 2.1/4.4 держит владельца и отзыв
    `UPDATE`/`DELETE`/`TRUNCATE` (тот же приём, что `ADR-025` п. 6, `ADR-095` п. 6,
    `ADR-105` п. 8).

    - **`id` — `uuid`, значение выдаёт приложение** (`§2.7`, прецеденты `credentials.id` —
      `ADR-051` п. 4, `history_jobs.id` — `ADR-099` п. 3): в строке эскиза `id bigserial`, а
      колонок с `serial` в проекте нет — названное отступление (`ADR-107` п. 4).
    - **пустого опознавателя быть не может** — `ck_instrument_snapshots_uid_not_blank`.
      `uid` не ссылается на `instruments` внешним ключом: `§4.3` ссылки не объявляет, а
      история обязана переживать ряд каталога, снятый позже (`ADR-107` п. 6).
    - **`captured_at` — без заводского `now()`**: момент снимка приносит источник.
      Заводское `now()` превратило бы час карточки в час записи и рассогласовало бы
      воспроизводимость бэктеста с моментом сигнала (`ADR-105` п. 14 п. 10 — тот же разбор
      у `risk_events.ts`).
    - **`payload jsonb not null`** — «сырое» содержимое карточки, как `details jsonb` у
      `risk_events` и `account_snapshots` (`§4.5`): форма содержимого замкнута носителем, а
      не схемой, потому что `jsonb` принимает любой JSON, а правила ключей держит общий
      отказ секретных имён (`ADR-107` п. 7).
    """

    __tablename__ = INSTRUMENT_SNAPSHOTS_RELATION_NAME
    __table_args__ = (
        CheckConstraint("uid <> ''", name="uid_not_blank"),
        Index(INSTRUMENT_SNAPSHOT_WINDOW_INDEX_NAME, "uid", "captured_at"),
        {
            "comment": (
                "История карточки инструмента (REQ-instrument-catalog-03): строка «вот какой "
                "была карточка этого uid в этот час». Append-only: права приложения — SELECT и "
                "INSERT, UPDATE/DELETE/TRUNCATE отозваны (deploy/postgres/roles.sql п. 4.4). "
                "Индекс (uid, captured_at) держит окно истории одного инструмента, которой "
                "читает бэктест и разбор прошлых сделок."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=_new_uuid,
        comment=(
            "Идентификатор строки (`id` из `§4.3`). Значение выдаёт приложение (`uuid7`, "
            "`§2.7`), счётчика нет: строка снимается по одному вызову носителя, и ссылаться "
            "на неё будет только разбор истории."
        ),
    )
    uid: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Инструментальный идентификатор (`uid text` из `§4.3`). Внешнего ключа нет "
            "намеренно: история обязана переживать ряд каталога (`ADR-107` п. 6)."
        ),
    )
    captured_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        nullable=False,
        comment=(
            "Час, к которому относится снимок (`captured_at` из `§4.3`). Приносит источник; "
            "заводского `now()` нет."
        ),
    )
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        comment=(
            "Содержимое карточки, как её принёс источник (`payload jsonb` из `§4.3`). Форма "
            "замкнута носителем `packages/storage/instrument_snapshot_store.py`: JSON-совместимые "
            "значения, ключи не похожи на материал секрета (отказ общий с политикой журнала), "
            "вещественных типов нет (`REQ-storage-02`)."
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<InstrumentSnapshotRecord id={self.id!r} uid={self.uid!r} "
            f"captured_at={self.captured_at!r} payload=<содержимое не печатается> "
            f"keys={len(self.payload) if self.payload is not None else 0}>"
        )


# --- подтверждение оператора, закрывающее предупреждение (§11.4, `ADR-114`, ревизия `0016`) ----

BACKTEST_WARNING_CLOSURES_RELATION_NAME: Final = "backtest_warning_closures"

# Имена охран ряда подтверждения (`ADR-114`). Одно место: ревизия `0016`, модель, носитель
# строк `packages/storage/warning_closure_store.py` (разбор отказа базы по имени) и живая проба
# каталога ограничений сверяются с этими строками. `CheckConstraint` в модели назван коротким
# именем — полную форму раскрывает `NAMING_CONVENTION` (тот же приём, что `ck_risk_events_*`,
# `ADR-105` п. 6, и `ck_strategy_events_*`, `ADR-095` п. 4).
CLOSURE_UNIQUE_KEY_NAME: Final = "uq_backtest_warning_closures_run_uid_warning_code"
CLOSURE_ACTOR_FK_NAME: Final = "fk_backtest_warning_closures_confirmed_by_users"
CLOSURE_AUDIT_FK_NAME: Final = "fk_backtest_warning_closures_audit_id_audit_log"
CLOSURE_ACTOR_FK_TARGET: Final = "users.id"
CLOSURE_AUDIT_FK_TARGET: Final = "audit_log.id"
CLOSURE_RUN_UID_LENGTH_CHECK_NAME: Final = "ck_backtest_warning_closures_run_uid_length"
CLOSURE_CODE_DOMAIN_CHECK_NAME: Final = "ck_backtest_warning_closures_warning_code_domain"
CLOSURE_INPUTS_FORMAT_CHECK_NAME: Final = "ck_backtest_warning_closures_inputs_sha256_format"
CLOSURE_OUTCOME_FORMAT_CHECK_NAME: Final = "ck_backtest_warning_closures_outcome_sha256_format"


class BacktestWarningClosure(Base):
    """Подтверждение оператора, закрывающее один код предупреждения одного прогона
    (`§11.4` в редакции `ADR-113`, `ADR-114`, задача `T-506` срез `R5`).

    Шестой таблицей реестра append-only (`packages/storage/base.py:APPEND_ONLY_TABLES`) это
    отношение становится потому, что смысл строки — согласие оператора: §11.4 держит «снова
    закрытым» носителем подтверждений, а не временем и не повторным расчётом тех же кодов.
    Правка или удаление ряда стёрли бы согласие, на которое смотрит карточка прогона и за которым
    стоит выпуск стратегии, поэтому `deploy/postgres/roles.sql` п. 2.1/4.5 держат владельца схемы
    и полный отзыв `UPDATE`/`DELETE`/`TRUNCATE` (тот же приём, что `ADR-025` п. 6, `ADR-095` п. 6,
    `ADR-105` п. 8, `ADR-107` п. 8).

    - **двух подтверждений одного кода не бывает** —
      `uq_backtest_warning_closures_run_uid_warning_code`: пара `run_uid` + `warning_code`
      уникальна, и повторное подтверждение читается исходом «ряд уже есть с тем же телом», а не
      вторым рядом (`ADR-114` п. 3).
    - **`run_uid` — без внешнего ключа**: строки прогонов живут файловым носителем (`ADR-080`),
      отношения с ними в схеме нет. Компенсируется тремя вещами: ряд создаётся только из
      разобранной записи (носитель не принимает голое имя параметром), длина ограничена окном
      грамматики имени записи (`ck_backtest_warning_closures_run_uid_length`), а половины
      содержимого сверяются отпечатками — подменённый файл прогона не делает «закрыто» валидным
      для другого содержимого (`ADR-114` п. 5, п. 7 п. 4).
    - **`inputs_sha256`/`outcome_sha256` — отпечатки половин записи** (`ADR-092`): охранами формата
      они заперты как 64 шестнадцатеричных знака, и третий «итоговый» отпечаток не заведён
      намеренно — половины уже являются теми двумя значениями, которыми носитель сверяет
      воспроизводимость.
    - **`confirmed_at` — без заводского `now()`**: момент подтверждения приносит вызывающий слой;
      заводское значение сделало бы час подтверждения часом записи, то есть держало бы состояние
      временем — прямо против `§11.4` (тот же разбор, что `ADR-105` п. 14 п. 10 про `risk_events.ts`
      и `ADR-107` п. 4 про `captured_at`). `created_at` при этом держит `now()`: это час появления
      ряда, а не час согласия, и эти два момента лежат в разных колонках.
    - **`audit_id` ссылается на строку журнала** (`backtest.warning_closed`, `§8.7` с пометкой к
      редакции 1.0, `ADR-113`): журнал остаётся носителем события (`ADR-025`), а ряд — состоянием,
      которое этим событием порождено; `ON DELETE RESTRICT` не даёт удалить доказательство, оставив
      состояние (`ADR-114` п. 4).
    """

    __tablename__ = BACKTEST_WARNING_CLOSURES_RELATION_NAME
    __table_args__ = (
        UniqueConstraint(
            "run_uid",
            "warning_code",
            name=CLOSURE_UNIQUE_KEY_NAME,
        ),
        ForeignKeyConstraint(
            ["confirmed_by"],
            ["users.id"],
            name=CLOSURE_ACTOR_FK_NAME,
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["audit_id"],
            ["audit_log.id"],
            name=CLOSURE_AUDIT_FK_NAME,
            ondelete="RESTRICT",
        ),
        # Окно длины и домен кода собираются из констант слоя `packages/backtest` (`ADR-080`
        # `RUN_UID_MIN_CHARS`/`RUN_UID_MAX_CHARS` и `ADR-062` `WARNING_CODES`): второй перечень
        # в схеме разошёлся бы со слоем, а снятый код или сдвинутое окно красят и модель, и
        # контракт (приём `scope IN {LIMIT_SCOPES!r}` `ADR-105`). Ревизия `0016` держит свой
        # текст литералом — опубликованная ревизия не пересобирается (`ADR-022`), и сверку
        # литерала с доменом слоя держит контракт.
        CheckConstraint(
            f"char_length(run_uid) BETWEEN {RUN_UID_MIN_CHARS} AND {RUN_UID_MAX_CHARS}",
            name="run_uid_length",
        ),
        CheckConstraint(f"warning_code IN {WARNING_CODES!r}", name="warning_code_domain"),
        CheckConstraint(f"inputs_sha256 ~ '{_SHA256_HEX}'", name="inputs_sha256_format"),
        CheckConstraint(f"outcome_sha256 ~ '{_SHA256_HEX}'", name="outcome_sha256_format"),
        {
            "comment": (
                "Подтверждения оператора, закрывающие предупреждения §11.4 (REQ-backtest-03, "
                "T-506 срез R5, ADR-114). Append-only: права приложения — SELECT и INSERT, "
                "UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER отозваны "
                "(deploy/postgres/roles.sql п. 4.5). Пара (run_uid, warning_code) уникальна, "
                "половины прогона записаны отпечатками ADR-092, доказательство — строка журнала "
                "backtest.warning_closed, на которую ряд ссылается."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=_new_uuid,
        comment=(
            "Идентификатор ряда (`id` новых отношений выдаёт приложение, `uuid7`, `§2.7`; "
            "прецеденты `credentials.id`, `history_jobs.id`, `risk_limits.id`, "
            "`instrument_snapshots.id`). Пара «прогон + код» держится отдельным `UNIQUE`, а не "
            "первичным ключом (`ADR-114` п. 7 п. 1)."
        ),
    )
    run_uid: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Идентификатор прогона из файлового носителя (`ADR-080`). Внешнего ключа нет: отношения "
            "со строками прогонов в схеме нет, а имя приходит только из разобранной записи; окно "
            "длины совпадает с грамматикой имени записи (`ADR-114` п. 7 п. 4)."
        ),
    )
    warning_code: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Код предупреждения `§11.4`, закрытый подтверждением. Домен держит охрана "
            "`ck_backtest_warning_closures_warning_code_domain`; написания и порядок перечня "
            "называет слой `packages/backtest/warnings.py`, второго перечня в схеме нет."
        ),
    )
    inputs_sha256: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Отпечаток половины входа записи (`RunRecord.digest_inputs()`, `ADR-092`) — ряд "
            "привязан к содержимому прогона, а не только к его имени (`ADR-114` п. 5)."
        ),
    )
    outcome_sha256: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Отпечаток половины результата записи (`RunRecord.digest_outcome()`, `ADR-092`). "
            "Третьего «итогового» отпечатка нет: половины — те же два значения, которыми носитель "
            "сверяет воспроизводимость (`ADR-080`, `ADR-092`)."
        ),
    )
    confirmed_by: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey(CLOSURE_ACTOR_FK_TARGET, ondelete="RESTRICT"),
        nullable=False,
        comment=(
            "Учётная запись администратора, подтвердившего закрытие (§9.3 п. 19; допуск раздела — "
            "роль `admin`, `ADR-097`). Подтверждение без автора не было бы явным (`ADR-114` п. 4)."
        ),
    )
    confirmed_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        nullable=False,
        comment=(
            "Момент подтверждения оператора. Заводского `now()` нет: §11.4 в редакции `ADR-113` "
            "держит состояние носителем подтверждений, а не временем (`ADR-114` п. 7 п. 2)."
        ),
    )
    audit_id: Mapped[int] = mapped_column(
        BigInteger(),
        ForeignKey(CLOSURE_AUDIT_FK_TARGET, ondelete="RESTRICT"),
        nullable=False,
        comment=(
            "Строка журнала `audit_log` с событием `backtest.warning_closed`, породившая ряд "
            "(`§8.7` с пометкой к редакции 1.0, `ADR-113`, `ADR-114` п. 4). Тип — тот же, что у "
            "`web_audit_outbox.audit_id` (`ADR-028`): номер строки журнала выдаёт база (`§4.1`), "
            "своего идентификатора у неё нет."
        ),
    )
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        nullable=False,
        server_default=text("now()"),
        comment=(
            "Час появления ряда (конвенция `users`/`credentials`/`history_jobs`); момент "
            "подтверждения лежит отдельно в `confirmed_at`."
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<BacktestWarningClosure id={self.id!r} run_uid={self.run_uid!r} "
            f"warning_code={self.warning_code!r} confirmed_at={self.confirmed_at!r} "
            f"confirmed_by={self.confirmed_by!r} audit_id={self.audit_id!r}>"
        )


# --- `kill_switch_state`: одна строка рубильника (`§4.8`, `§6.3`, `T-304` срез `R2`) ---------

# Имена отношения и его держателей задаёт НЕ этот файл: единственный носитель —
# `packages/storage/kill_switch_names.py` (приём `packages/backtest/warning_codes.py`,
# `ADR-113`/`ADR-123`; оформление — `ADR-127` п. 10). Модели читают эти имена импортом и
# обязаны совпадать с ними знаком равенства — проверку держит гейт
# `tests/contract/test_kill_switch_carrier_contract.py`; второй перечень имён здесь красит его.


class KillSwitchState(Base):
    """Одна строка рубильника `§6.3` (`§4.8` в редакции колонки `level`, `ADR-127`).

    - **строка ровно одна** — `check (id = 1)` из эскиза `§4.8` (`ck_kill_switch_state_id_one`):
      «состояние рубильника» не может описываться двумя строками, и вторая строка обязана
      отказывать базой, а не договорённостью вызывающего слоя;
    - **уровень несёт колонка** — `level text not null` с доменом из единственного перечня
      `KILL_SWITCH_LEVELS` слоя `packages/risk_gate` (`§6.3`: три уровня, третьего нет).
      Эскиз `§4.8` колонки не имел — это **названное отступление**, принятое ответом заказчика
      `carrier_with_level` (ask `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`, позиция
      `docs/HANDOFF.md §4` п. 40): левая колонка `§4.8` остаётся неотредактированной до
      поправки ТЗ заказчиком (прецедент `keep_named_48` у `ADR-105` п. 14), а расхождение
      `ADR-101` раздела 8 закрыто этим носителем; второго перечня уровней в DDL нет — домен
      охраны выводится из кортежей слоя (приём `ck_risk_limits_scope`, `ADR-105` п. 6);
    - **включённый рубильник обязан назвать причину, автора и момент** —
      `ck_kill_switch_state_engaged_has_evidence` (`§6.3`: «с указанием причины», «кто включил»);
      та же форма держится слоем `model.KillSwitchRow` до обращения к базе — два независимых
      счёта одного утверждения (приём `ck_history_jobs_finished_has_progress`, `ADR-099` п. 5);
    - **пара `released_by`/`released_at` — либо вместе, либо никак** —
      `ck_kill_switch_state_release_pair`; половину «один без другого» называет слой словом
      `RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE` (эскиз `§4.8` держит обе колонки снятия).

    Заводского значения (`now()` и т.п.) ни одна колонка не имеет: рубильник включается и
    снимается только решением с моментом, который выставило приложение (`§2.7`, приём
    `confirmed_at` у `ADR-114`).`id` — `int`, а не `uuid`: эскиз `§4.8` называет
    `id int pk check (id=1)`, и единственный ряд не нуждается в идентификаторе от приложения.
    """

    __tablename__ = KILL_SWITCH_STATE_RELATION_NAME
    __table_args__ = (
        CheckConstraint("id = 1", name="id_one"),
        CheckConstraint(f"level IN {KILL_SWITCH_LEVELS!r}", name="level_domain"),
        CheckConstraint(
            "engaged IS NOT TRUE OR "
            "(reason IS NOT NULL AND reason <> '' AND engaged_by IS NOT NULL "
            "AND engaged_by <> '' AND engaged_at IS NOT NULL)",
            name="engaged_has_evidence",
        ),
        CheckConstraint(
            "(released_by IS NULL) = (released_at IS NULL)",
            name="release_pair",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
        autoincrement=False,
        comment=(
            "Единственный идентификатор `id int pk check (id = 1)` из эскиза `§4.8`: строка "
            "рубильника одна, и вторую строку база отвергает (`ck_kill_switch_state_id_one`) "
            "— «состояние рубильника» не бывает двух (`ADR-127` п. 2). Заводского значения "
            "нет: `autoincrement=False` снимает `SERIAL`/`nextval` — значение подаёт слой "
            "(`KILL_SWITCH_LEVEL_UNIQUE_ID`), и живая проверка формы требует пустого "
            "заводского значения у **всех** колонок (§2.7, находка `ADR-127` п. 12: без "
            "этого флаг `int` первичного ключа сам заводит `nextval`)."
        ),
    )
    engaged: Mapped[bool] = mapped_column(
        nullable=False,
        comment=(
            "Рубильник включён (`engaged boolean NOT NULL` из `§4.8`). «Блокировано» — только "
            "это значение при строке; отсутствия строки слой называет «не измерено» словом "
            "`RISK_KILL_SWITCH_ROW_MISSING`, а не «разрешено» (`§6.3`, `ADR-126`)."
        ),
    )
    level: Mapped[str] = mapped_column(
        Text(),
        nullable=False,
        comment=(
            "Уровень, на котором рубильник включён (или стоял до снятия): `§6.3` называет три "
            "уровня и ручное снятие каждого; колонку вводит ответ заказчика `carrier_with_level` "
            "(ask `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`), домен — `KILL_SWITCH_LEVELS` слоя. "
            "Заводское значение ряда слоя — глобальный уровень, оно названо в докстринге "
            "`model.KillSwitchRow`, а не подставляется базой: заводского значения у колонки нет."
        ),
    )
    reason: Mapped[str | None] = mapped_column(
        Text(),
        nullable=True,
        comment=(
            "Причина включения (`reason text` из `§4.8`; `§6.3`: «с указанием причины»). "
            "Включённому ряду непустое значение обязано охраной `ck_kill_switch_state_"
            "engaged_has_evidence`; снятому ряду причина сохраняется — она отвечает, почему "
            "рубильник вообще подняли (поведение носителя, `ADR-127` п. 4)."
        ),
    )
    engaged_by: Mapped[str | None] = mapped_column(
        Text(),
        nullable=True,
        comment=(
            "Кто включил (`engaged_by text` из `§4.8`). Имя — логин учётной записи, прочитанный "
            "носителем из `users` по идентификатору актора журнала: одного актора называют два "
            "держателя — текстовая колонка ряда и `actor` строки `risk.kill_switch_changed` "
            "(носитель сверяет их, иначе отказ, `ADR-127` п. 5)."
        ),
    )
    engaged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        comment=(
            "Момент включения (`engaged_at timestamptz` из `§4.8`); выставляет приложение, "
            "заводского `now()` нет (`§2.7`, приём `ADR-114` п. 2)."
        ),
    )
    released_by: Mapped[str | None] = mapped_column(
        Text(),
        nullable=True,
        comment=(
            "Кто снял (`released_by text` из `§4.8`; `§6.3`: отключение только вручную). "
            "Пара с `released_at` держится охраной `ck_kill_switch_state_release_pair`."
        ),
    )
    released_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        comment=(
            "Момент снятия (`released_at timestamptz` из `§4.8`); выставляет приложение, "
            "заводского `now()` нет."
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<KillSwitchState id={self.id!r} engaged={self.engaged!r} level={self.level!r} "
            f"engaged_by={self.engaged_by!r} engaged_at={self.engaged_at!r} "
            f"released_by={self.released_by!r} released_at={self.released_at!r}>"
        )


class WatchlistRecord(Base):
    """Наблюдаемый инструмент учётной записи (`watchlist`, эскиз `§4.3`, `§9.3` п. 18, `ADR-132`).

    Строка отвечает на вопрос «следит ли эта учётная запись за этим инструментом» и больше ни
    на какой: очереди сигналов этой строкой не заводится (`ADR-132` п. 1).

    - **двух наблюдений одного инструмента одной учётной записью не бывает** —
      `uq_watchlist_user_id_uid`: пара `user_id` + `uid` уникальна, и повторное добавление
      читается исходом «набор не изменился», а не вторым рядом (`ADR-132` п. 3; приём
      `uq_backtest_warning_closures_run_uid_warning_code`, `ADR-114` п. 3). Без ограничения
      одна подписка печаталась бы на странице дважды, а порядок набора («кто добавлен
      последним») перестал бы быть свёрнутым;
    - **учётная запись обязана существовать** — `fk_watchlist_user_id_users` с
      `ON DELETE CASCADE`. Эскиз `§4.3` говорит «FK на users» и о поведении удаления молчит,
      поэтому выбор `CASCADE` — **названное отступление** от `ADR-114`, где ряды ссылаются
      `RESTRICT`: там ряд — доказательство согласия оператора, и удалить его, оставив
      состояние, нельзя; здесь ряд — рабочее состояние пользователя, и снятая учётная запись
      (`state archived`, `ADR-020`) не имеет права оставлять наблюдение без владельца
      (`ADR-132` п. 4);
    - **`uid` не может быть пустым** — `ck_watchlist_uid_not_blank`, тем же текстом, что у
      `candles`, `history_jobs` и `instrument_snapshots`: пустой опознаватель отвечает на
      вопрос «какой инструмент» так же, как его отсутствие, а более строгая охрана только у
      наблюдения означала бы, что один и тот же `uid` проходит в каталог и не проходит в
      набор (`ADR-132` п. 5);
    - **внешнего ключа на `instruments.uid` нет** — и это названо, а не забыто: порядок
      рождения каталога и строк наблюдения замером не известен (`ADR-107` п. 3), клиента
      брокера, который каталог наполняет, нет (`ADR-054`), а наблюдение за инструментом,
      которого в каталоге ещё нет, — законное состояние страницы `§9.3` п. 18, а не дефект.
      Компенсируется тем, что носитель отсекает пустой `uid` до обращения к базе, и тем, что
      страница читает набор вместе с каталогом, а не вместо него;
    - **`added_at` — без заводского `now()`** (`§2.7`): момент выставляет вызывающий слой; тот
      же разбор, что `ADR-114` про `confirmed_at` и `ADR-107` про `captured_at` — заводское
      значение держало бы состояние временем, а порядок набора читается этой колонкой;
    - **`deleted_at` нет** — эскиз `§4.3` её не называет (в отличие от `instruments`): снятие
      наблюдения удаляет ряд, потому что «было и снято» странице показывать нечего, а журнал
      `§8.7` остаётся носителем факта действия.

    Отношение **не** входит в `APPEND_ONLY_TABLES`: правка и удаление ряда — законные операции
    пользовательского набора (`ADR-132` п. 7), права выдаёт `deploy/postgres/roles.sql` п. 3.7.
    """

    __tablename__ = WATCHLIST_RELATION_NAME
    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "uid",
            name=WATCHLIST_PAIR_UNIQUE_NAME,
        ),
        ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=WATCHLIST_USER_FK_NAME,
            ondelete="CASCADE",
        ),
        CheckConstraint(WATCHLIST_UID_CHECK_TEXT, name="uid_not_blank"),
        Index(WATCHLIST_ADDED_AT_INDEX_NAME, "user_id", "added_at"),
        {
            "comment": (
                "Наблюдаемые инструменты учётной записи (TZ §4.3, §9.3 п. 18, T-208 срез R1, "
                "ADR-132). Пара (user_id, uid) уникальна (`uq_watchlist_user_id_uid`), ряд "
                "принадлежит учётной записи (`fk_watchlist_user_id_users` с ON DELETE CASCADE), "
                "пустой `uid` отвергает `ck_watchlist_uid_not_blank`, `added_at` выставлен "
                "приложением (заводского `now()` нет, §2.7). Отношение не append-only: снятие "
                "наблюдения — DELETE (deploy/postgres/roles.sql п. 3.7)."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=_new_uuid,
        comment=(
            "Идентификатор ряда (`id` новых отношений выдаёт приложение, `uuid7`, `§2.7`; "
            "прецеденты `credentials.id`, `history_jobs.id`, `risk_limits.id`, "
            "`backtest_warning_closures.id`). Пара «учётная запись + инструмент» держится "
            "отдельным `UNIQUE`, а не первичным ключом (`ADR-132` п. 3): страница приходит к "
            "ряду по паре, а не по идентификатору."
        ),
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        nullable=False,
        comment=(
            "Учётная запись — владелец наблюдения (`user_id uuid not null` + `fk` из эскиза "
            "`§4.3`). При архивации учётной записи наблюдение снимается каскадом (названное "
            "отступление от `RESTRICT` у доказательств `ADR-114`, `ADR-132` п. 4)."
        ),
    )
    uid: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        comment=(
            "Опознаватель инструмента у поставщика (`uid text not null` из `§4.3`; тот же "
            "опознаватель, что у `candles.uid` и `instruments.uid`). Внешнего ключа на "
            "`instruments` нет намеренно: каталог наполняется клиентом, которого нет "
            "(`ADR-054`), и порядок рождения строк замером не известен (`ADR-107` п. 3). Пустое "
            "значение отвергает `ck_watchlist_uid_not_blank`."
        ),
    )
    added_at: Mapped[datetime] = mapped_column(
        TIMESTAMPTZ,
        nullable=False,
        comment=(
            "Момент добавления (`added_at timestamptz` из `§4.3`): выставляет приложение, "
            "заводского `now()` нет (`§2.7`). По этой колонке строится порядок списка "
            "наблюдения (`ix_watchlist_user_id_added_at`), и повторное добавление того же "
            "инструмента её не переписывает (`ADR-132` п. 5)."
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<WatchlistRecord id={self.id!r} user_id={self.user_id!r} uid={self.uid!r} "
            f"added_at={self.added_at!r}>"
        )
