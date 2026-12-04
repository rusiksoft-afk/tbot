"""Отношение `credentials`: токен брокера хранится только шифртекстом (TZ §4.2, §8.4, `T-108` срез `R1`).

Что появляется.

Одна таблица `credentials` — перечень §4.2 «Доступы к брокеру», побайтово: `id`, `owner_id`, `kind`,
`name`, `token_cipher bytea not null`, `key_version int not null`, `mask text not null`,
`issued_hint date null`, `last_check_at`, `last_check_ok bool`, `check_error`, `state`, `created_at`,
`rotated_at`. Состав колонок, оба CHECK-домена и имена ограничений сверяются с текстом ТЗ контрактом
`tests/contract/test_credentials_vault_contract.py`; обоснование и отклонения от «в лоб» —
`docs/adr/ADR-051-credentials-relation-and-storage-layer.md`.

Колонки и что каждая держит:

* `id` — UUID, выдаёт приложение (`uuid7`), как во всех отношениях схемы кроме журналов;
* `owner_id` → `users(id) ON DELETE RESTRICT`, **NOT NULL**: `owner_id` входит в состав AAD (§8.4),
  поэтому строка без владельца не может быть ни записана, ни прочитана; `RESTRICT` — общее правило
  §4 (учётная запись архивируется, а не удаляется, и удаление владельца не должно превращать чужой
  токен в «бесхозный») — `ADR-051` п. 2;
* `kind` — контур доступа, домен замкнут `ck_credentials_kind` по значениям §4.2 (`invest_prod`,
  `invest_sandbox`). Тот же набор — перечень AAD-слоя (`packages/credentials/vault.py`) и CHECK:
  новое значение меняет привязку уже записанных строк, поэтому это изменение контракта, а не
  параметр (`ADR-043` п. 1). NOT NULL: `IN (…)` над `NULL` срабатывает как `NULL`, и пустое значение
  прошло бы мимо закрытого домена молча;
* `name` — подпись для интерфейса, заполняемая (в §4.2 `not null` у неё нет);
* `token_cipher` — `TBE1` из `ADR-014`: метка и версия формата, версия KEK, обёртка DEK, nonce и
  тело (AES-256-GCM, DEK на запись, KEK вне базы). Открытого токена в колонке быть не может
  (`REQ-credentials-05`), и **форма колонки базой не проверяется**: `bytea` принимает любые байты, а
  `CHECK` по формату конверта продублировал бы криптографию в SQL. Замер `ADR-043` и повторный замер
  живой половиной этого среза: открытый токен, присвоенный в `token_cipher`, сервер принимает молча.
  Отсечка живёт на границе схемы (`Credential._только_конверт` через
  `packages/common/crypto.ensure_envelope`) и в доменном слое
  (`packages/credentials/vault.ensure_token_ciphertext`) — у правила один владелец, примитив;
* `key_version` — **копия** версии KEK из заголовка значения: нужна, чтобы выбирать строки перед
  перешивкой, не расшифровывая. Источник истины — заголовок (`ADR-043` п. 2), поэтому разъезд копии
  с заголовком — дефект данных, и он отсекается валидатором модели в обе стороны присваиваний.
  В базе проверки равенства колонки и заголовка нет сознательно: она требовала бы
  разбирать криптографический формат в SQL;
* `mask` — подсказка интерфейсу по примеру §4.2 (`t.XY…9f`): четыре знака начала и два знака конца.
  `not null` из §4.2: маска собирается тем же вызовом, что и шифртекст (`seal_token`), и пустая маска
  означала бы строку, которую нельзя различить на странице;
* `issued_hint date null` — подсказка о выдаче токена (брокер не сообщает её надёжно). Срок считает
  не она (`REQ-credentials-03` — следующие срезы `T-108`);
* `last_check_at`, `last_check_ok bool`, `check_error` — итог read-only проверки токена. `NULL` у
  `last_check_ok` — «проверку ещё не делали», а не «проверка не прошла»; производителя этих значений
  в этом срезе нет (вызов брокера и страница — следующие срезы), и это названная граница, а не
  «половина готовой функции»;
* `state` — состояние доступа, домен замкнут `ck_credentials_state` по значениям §4.2 (`active`,
  `invalid`, `expiring`, `revoked`). Значение **без** `server_default`: начальное состояние — продукт
  проверки токена, и придумать ему умолчание здесь означало бы решить за следующие срезы. Домен
  замкнут целиком, хотя производителя `expiring` (напоминания о сроке) ещё нет, — по той же причине,
  по которой домен оснований `ADR-028` шире множества производителей;
* `created_at` — `timestamptz` с `now()`; `rotated_at` — момент перешивки значения на активный KEK,
  NULL — значение не перешивали (сама процедура `key-rotation` остаётся отложенной позицией реестра
  `ADR-038` и разводится одним целостным срезом после `T-108` — решение заказчика от 2026-12-04).

Индексов и уникальности нет: §4.2 не называет ни одного индекса у `credentials`, читательского пути в
этом срезе ещё нет, а отношение ограничено несколькими строками на учётную запись (тот же выбор, что
у `ip_allowlist`). Правило «один действующий доступ на пару (владелец, контур)» — продуктовое решение
следующих срезов `T-108`, и оно обязано появиться со своим обоснованием, а не как «очевидный» индекс.

Что сознательно не появляется.

- **`credential_accounts` и `token_expiry_reminders`** — следующие отношения §4.2. Слоты `0009` и
  `0010` за ними зарезервированы (`ADR-022`: слоты выбираются один раз), в этом срезе они не заводятся:
  список счетов даёт read-only вызов брокера (`REQ-credentials-01`), напоминания — срок токена
  (`REQ-credentials-03`), а ни того, ни другого в этом срезе нет.
- **`CHECK` на форму `token_cipher`** — см. абзац про `token_cipher`: дублирование криптографического
  формата в SQL вместо отказа слоя.
- **Append-only прав.** `credentials` **не** входит в `APPEND_ONLY_TABLES` (`packages/storage/base.py`):
  перешивка значения и итог проверки правят строку на месте (`ADR-043` п. 4, колонки
  `token_cipher`/`key_version`/`rotated_at`, `state`, `last_check_*`). Отзыв `UPDATE`/`DELETE` на этом
  отношении сломал бы будущую ротацию ключей. Вместо этого `deploy/postgres/roles.sql` (п. 3.1) выдаёт
  отношению полный DML явным перечнем и **не** отзывает `REFERENCES`: следующая ревизия
  (`credential_accounts`, слот `0009`) ведёт на `credentials` внешний ключ. Обязательный шаг
  «имя в `APPEND_ONLY_TABLES` + `ALTER TABLE … OWNER TO CURRENT_USER` + `REVOKE`» относится к новым
  **журнальным** таблицам (`AGENTS.md`); это отношение журналом не является, а повторный идемпотентный
  запуск файла прав нужен ему так же, как и любой новой таблице: порядок
  «миграции → `roles.sql` → приложение» (`ADR-018` п. 4).
- **Триггеров, `DEFAULT` для `state`, секвенций, новых типов.**
- **`scripts/rotate_keys.py` и глагола `make rotate-keys`** — позиция отсрочки `key-rotation` реестра
  `ADR-038` (поправка 1): один целый срез после `T-108`, сразу в полном объёме (дамп и проверка копии
  до операции, журнал, ранбук). `FUTURE_MAKE_VERBS` в `tests/contract/test_runbook_procedures.py` и
  контракт `test_credentials_vault_contract.py` держат её неразведённой.

**Слот цепи и родство.** `0008` занимает `credentials` для `T-108` — так решил заказчик (пакет ответов
от 2026-12-04, ask `e87673db-e7a9-4e75-aa85-586b72cfa379`, позиция 9 «взять сейчас только `T-108`»;
прежний порядок «с ней заводятся отношение `credentials` и ревизия `0008`» — выбор `with_t108` от
2026-12-03, ask `31b2273a-95b4-4c0a-846e-713ec50a853a`). Родство — `0007 → 0008`, голова одна. Гейт
`tests/contract/test_identity_schema.py::test_цепочка_ревизий_линейна_и_без_развилок`
(`heads == ["0008"]`, состав `{0001…0004, 0006, 0007, 0008}`, пара `parents["0008"] == "0007"`)
правится **в этом же коммите** (`ADR-022`, `ADR-026` п. 6): отдельный «починить гейт» коммит означал
бы красный CI и соблазн ослабить проверку. Следующий свободный слот — `0009` (он же зарезервирован за
`credential_accounts`, §4.2).

Что это меняет для площадки. На `tbot.rusiksoft.ru` схема стоит на `0007` (замер 2026-12-04, окно
обновления `docs/acceptance/t-111-window-2026-12-04-web-jobs.md`). `0008` — ревизия **расширяющая** по
реестру операций `scripts/update_window.py` (`ADR-040`): `op.create_table` только добавляет структуру,
предыдущая версия кода её не читает, но и не теряет — откат по digest остаётся допустимым.
**Применение `0008` на живой ВМ — отдельный допуск заказчика** (порядок
`docs/runbook/deploy.md`: «миграции → `roles.sql` → приложение», повторный идемпотентный запуск файла
прав ролью `tbot`, `ADR-018`); в этом срезе площадка не трогается ни на шаг, позиция —
`docs/HANDOFF.md §4`.

Проверки. Оффлайн — `tests/contract/test_identity_schema.py` (модели ↔ ревизия по колонкам,
ограничениям и индексам; `downgrade head:base` обязан снять `credentials`; FK только `RESTRICT`; время
только с поясом; домены перечислений закреплены в DDL) и `tests/contract/test_credentials_vault_contract.py`
(побайтовая сверка с §4.2, совпадение перечней `kind` в ТЗ/слое/модели, занятый слот и обновлённый
гейт голов, одна точка seal/open и отсутствие второго пути шифрования, `repr()` модели без шифртекста).
Поведение модели оффлайн — `tests/unit/test_credentials_vault.py` (валидатор `token_cipher` отклоняет
открытое значение до запроса, валидатор `key_version` сверяет копию с заголовком в обе стороны
присваиваний, `repr()` не печатает шифртекст). Поведение на живой базе — тот же уже исполняемый шаг
job'а `миграции` «форма хранения токенов брокера на живой базе»
(`tests/integration/test_token_vault_dump_db.py`): probe-таблица `t107_credentials_probe`, которая
была нужна в срезе `T-107` (отношения ещё не было), **снимается**, и все проверки идут по настоящему
отношению, включая `COPY … TO STDOUT` по нему, посадку открытого значения в законную текстовую колонку
`check_error` как доказательство чувствительности поиска, отказ доменов `kind`/`state` по коду `23514`,
отказ вымышленного `owner_id` по коду `23503` (`RESTRICT` держит владельца) и то, что база **не**
сверяет `key_version` с заголовком (копию хранит приложение). Каталог схемы (колонки, типы, имена
ограничений, индексы) сверяет с моделями шаг «поведение схемы на живой базе»
(`tests/integration/test_identity_schema_db.py`) — он читает `Base.metadata`, поэтому новое отношение
попало в приёмку без отдельного шага. Права роли приложения на отношение — шаг «append-only права роли
приложения» (`tests/integration/test_postgres_roles.py`).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | Sequence[str] | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "credentials",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("owner_id", sa.UUID(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=True),
        sa.Column(
            "token_cipher",
            sa.LargeBinary(),
            nullable=False,
            comment=(
                "TBE1: метка и версия формата, версия KEK, обёртка DEK, nonce и тело "
                "(AES-256-GCM, DEK на запись, KEK вне БД; TZ §8.4, ADR-014, ADR-043). "
                "Открытого токена в колонке быть не может; форма базой не проверяется — guard в слое"
            ),
        ),
        sa.Column(
            "key_version",
            sa.Integer(),
            nullable=False,
            comment=(
                "копия версии KEK из заголовка token_cipher для выборки строк перед перешивкой; "
                "источник истины — заголовок значения (ADR-043 п. 2)"
            ),
        ),
        sa.Column(
            "mask",
            sa.Text(),
            nullable=False,
            comment='подсказка интерфейсу, напр. "t.XY…9f" (§4.2); 4 знака начала и 2 знака конца',
        ),
        sa.Column("issued_hint", sa.Date(), nullable=True),
        sa.Column("last_check_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_check_ok", sa.Boolean(), nullable=True),
        sa.Column(
            "check_error",
            sa.Text(),
            nullable=True,
            comment=(
                "код или короткий текст отказа read-only проверки; открытого токена здесь быть не "
                "может — текст правит тот же слой, что и маскирование логов (§8.4)"
            ),
        ),
        sa.Column(
            "state",
            sa.Text(),
            nullable=False,
            comment="состояние доступа (§4.2): active / invalid / expiring / revoked",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "rotated_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment=(
                "момент перешивки значения на активный KEK; NULL — значение не перешивали "
                "(`ADR-043` п. 4; сама процедура отложена позицией `key-rotation` реестра `ADR-038`)"
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_credentials")),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_credentials_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "kind IN ('invest_prod', 'invest_sandbox')",
            name=op.f("ck_credentials_kind"),
        ),
        sa.CheckConstraint(
            "state IN ('active', 'invalid', 'expiring', 'revoked')",
            name=op.f("ck_credentials_state"),
        ),
        comment=(
            "Доступы к брокеру (TZ §4.2, §8.4). Токен — только шифртекст TBE1 (AES-256-GCM, "
            "DEK на запись, KEK вне БД), открытый токен не попадает в логи, stderr, трейсы и "
            "repr(). Отношение не append-only: перешивка значения и итог проверки правят строку "
            "на месте (ADR-043 п. 4, ADR-051)."
        ),
    )


def downgrade() -> None:
    # Единственный создаваемый объект — таблица: `drop_table` снимает и первичный ключ, и внешний
    # ключ, и оба CHECK-домена. Индексов у отношения нет (см. docstring), поэтому перед снятием
    # таблицы удалять нечего; явного `DROP CONSTRAINT` здесь тоже нет — ограничения созданы внутри
    # `CREATE TABLE`, а не `ALTER TABLE` чужой таблицы (в отличие от `0003` и `0004`).
    op.drop_table("credentials")
