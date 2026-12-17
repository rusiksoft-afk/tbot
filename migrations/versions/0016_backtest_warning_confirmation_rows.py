"""Подтверждение оператора закрывает предупреждение рядом базы: пара держится ограничением,
половины прогона — отпечатками, а доказательство — строкой журнала, на которую ряд ссылается.

Задача `T-506`, срез `R5`. Основание —
`docs/adr/ADR-114-backtest-warning-confirmation-row-carrier-and-journal-link-gate.md`
(дополнение к редакции 1.0 `TZ` §11.4 и §8.7, принятое ответом заказчика `create_agent_amends`
пакета `d527e442-c7be-4144-9c64-b6c4541ea546` и оформленное `ADR-113`; сам носитель заводит этот
срез).

Слот `0016` — следующий свободный после головы `0015` (`ADR-107` п. 2). Разрешение заказчика от
2026-12-10 (ask `6a1fb57e-cdd0-43ae-a3dd-987ab7be8bd5`, ответ `take_0011`) открыло этим задачам
«следующий свободный слот и далее»; брони `0009`/`0010` (`ADR-051`) не сняты: контракт по-прежнему
отвергает эти числа и отношения `credential_accounts`/`token_expiry_reminders`. `ADR-113` раздел 5
прямо отнёс этот носитель к «следующему свободному слоту после `0015`» — то есть к `0016`, и
просить отдельного решения под номер не требовалось.

Что здесь закрыто и чем именно:

- **предупреждение прогона закрывает одно и только одно подтверждение оператора** —
  `uq_backtest_warning_closures_run_uid_warning_code` держит
  `UNIQUE (run_uid, warning_code)`. Без ограничения второй клик создавал бы второй ряд, и
  «закрыто» начало бы зависеть от того, какой из двух рядов прочитали первым (`ADR-114` п. 3);
- **ряд обязана порождать строка журнала** — `audit_id bigint not null` и
  `fk_backtest_warning_closures_audit_id_audit_log`: имя события `backtest.warning_closed`
  названо `ADR-113` (пометка к редакции 1.0 `§8.7`, реестр `AUDIT_ACTIONS` дополнен тем же
  срезом), и ряд без ссылки на строку журнала был бы состоянием, которое никто не подтверждал
  (§11.4 «закрытым держится явное подтверждение оператора с записью в журнал», `ADR-114` п. 4);
- **половины прогона вписаны в ряд** — `inputs_sha256` и `outcome_sha256` с охранами формата
  `ck_..._inputs_sha256_format`, `ck_..._outcome_sha256_format`. Отпечатки берутся из
  `RunRecord.digest_inputs()` и `RunRecord.digest_outcome()` (`ADR-092`), поэтому «закрыто»
  отвечает на вопрос «закрыто ли *это* содержимое прогона», а не «есть ли где-то подтверждение с
  таким именем прогона» (`ADR-114` п. 5);
- **код предупреждения обязан лежать в закрытом домене `§11.4`** —
  `ck_backtest_warning_closures_warning_code_domain` по написаниям `FRAGILE`, `GAPS_IN_DATA`,
  `FORCED_EXITS`, `LOOKAHEAD_DISABLED` в порядке строки ТЗ. Порядок и написания держит слой
  `packages/backtest/warnings.py` и переснимает контракт `ADR-062`; DDL фиксирует список этого
  среза, потому что опубликованная ревизия не пересобирается (`ADR-022`), а сверку с доменом слоя
  держит контракт — база код приложения не читает (приём `ADR-105` п. 6);
- **число идентификатора прогона не свободное** — `ck_backtest_warning_closures_run_uid_length`:
  `char_length(run_uid) BETWEEN 8 AND 64`, то же окно, что у грамматики имени записи
  (`RUN_UID_MIN_CHARS`/`RUN_UID_MAX_CHARS`, `ADR-080`). Грамматику целиком схема не повторяет
  намеренно: второй перенос алфавита разошёлся бы с носителем записей, а ряд получает `run_uid`
  только из разобранной записи (носитель `packages/storage/warning_closure_store.py` не принимает
  голое имя прогона параметром — `ADR-114` п. 3);
- **подтверждающий обязан существовать** — `confirmed_by uuid not null` и
  `fk_backtest_warning_closures_confirmed_by_users` с `ON DELETE RESTRICT`: учётная запись не
  удаляется (§4.1), а ряд подтверждения без автора был бы подписью без подписанта (§9.3 п. 19,
  `ADR-114` п. 4);
- **`audit_id` — `bigint`, а не `uuid`**: номер строки журнала выдаёт база (`§4.1`), собственного
  идентификатора у неё нет, и тот же тип носит уже существующая ссылка `web_audit_outbox.audit_id`
  (`ADR-028`, ревизия `0006`) — второй тип ссылки на ту же таблицу разошёлся бы с нею же
  (`ADR-114` п. 4);
- **индекса сверх уникальной пары нет намеренно** — карточка читает ряды по `run_uid`, и префикс
  уникального индекса `(run_uid, warning_code)` этот запрос покрывает; отдельный индекс по
  `audit_id` не заведён: разбора «какое подтверждение породила эта строка журнала» в ТЗ нет, а
  второй индекс без читателя — это вторая стоимость записи без второй гарантии (`ADR-114` п. 6).

Отступления от текста ТЗ записаны с основаниями (`ADR-114` п. 7):

1. **у отношения есть `id` — `uuid`, значение выдаёт приложение (`uuid7`)**: `§11.4` колонку не
   указывает, но `§2.7` предписывает `id` новых отношений, а SQLAlchemy не отображает таблицу без
   первичного ключа. Прецеденты — `credentials.id` (`ADR-051` п. 4), `history_jobs.id`
   (`ADR-099` п. 3), `risk_limits.id` (`ADR-105` п. 5), `instrument_snapshots.id` (`ADR-107` п. 4).
   Натуральный ключ держится **отдельным** ограничением, а не первичным ключом.
2. **`confirmed_at` — без заводского `now()`**: момент приносит вызывающий слой. Заводское `now()`
   превратило бы момент подтверждения оператора в момент записи строки, и «снова закрытым»
   держалось бы временем, а не подтверждением, — прямо против §11.4 в редакции `ADR-113` (тот же
   разбор, что `ADR-105` п. 14 п. 10 про `risk_events.ts` и `ADR-107` п. 4 про `captured_at`).
3. **`created_at` — с `server_default now()`** (конвенция `users`/`credentials`/`history_jobs`):
   это час появления ряда, а не момент подтверждения, и эти два момента намеренно лежат в разных
   колонках.
4. **`run_uid` — без внешнего ключа**: строки прогонов живут в файловом носителе (`ADR-080`),
   отношения с ними в схеме нет, поэтому ссылки не может быть. Чем это компенсируется: ряд
   получается только из разобранной записи, длина имени ограничена окном грамматики носителя, а
   половины содержимого сверяются отпечатками — подмена файла прогона не оставляет «закрыто»
   валидным для другого содержимого (`ADR-114` п. 5).

Правил закрытия в схеме нет намеренно: какие коды существуют, что означает вердикт и чем
блокируется выпуск прогона, держит слой `packages/backtest` (`ADR-062`), а носителем состояния
рядa делает `packages/storage/warning_closure_store.py` — второй перечень смыслов в DDL разошёлся
бы с ними (приём `ADR-095` п. 3, `ADR-098` п. 3, `ADR-105` п. 4).

Ревизия обязана остаться **только добавляющей** (`ADR-040`, `scripts/update_window.py`):
операционный набор — `create_table`, `create_unique_constraint`, `create_check_constraint`;
`sensitive`-операций и `alter_table` нет, откат по digest законен, репер базы не понижается
(`ADR-040` поправка 5), а `downgrade()` снимает ограничения и отношение целиком. Прав роли
приложения задаёт `deploy/postgres/roles.sql` п. 2.1 и п. 4.5 (append-only: выдача
`SELECT`/`INSERT`, полный отзыв), а не эта ревизия; отношение входит в `APPEND_ONLY_TABLES`
(`packages/storage/base.py`) шестой таблицей реестра — ряд подтверждения не правится и не
удаляется, иначе оператор молча стёр бы своё согласие, на которое ссылается карточка
(`ADR-114` п. 8).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0016"
down_revision = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "backtest_warning_closures",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            comment=(
                "Идентификатор ряда: `id` новых отношений выдаёт приложение (`uuid7`, `§2.7`; "
                "прецеденты — `credentials.id` (`ADR-051` п. 4), `history_jobs.id` (`ADR-099` п. 3), "
                "`risk_limits.id` (`ADR-105` п. 5), `instrument_snapshots.id` (`ADR-107` п. 4)); "
                "счётчика нет. Текст `§11.4` колонку не указывает — названное отступление (ORM не "
                "отображает таблицу без первичного ключа), а пару «прогон + код» держит отдельный "
                "`UNIQUE` (`ADR-114` п. 7 п. 1)."
            ),
        ),
        sa.Column(
            "run_uid",
            sa.Text(),
            nullable=False,
            comment=(
                "Идентификатор прогона из файлового носителя (`ADR-080`). Внешнего ключа нет "
                "намеренно: отношения со строками прогонов в схеме нет — значения лежат в каталоге "
                "файлов, поэтому ряд получает это имя только из разобранной записи, а длина "
                "ограничена окном грамматики имени записи (`ck_backtest_warning_closures_run_uid_length`, "
                "`ADR-114` п. 7 п. 4)."
            ),
        ),
        sa.Column(
            "warning_code",
            sa.Text(),
            nullable=False,
            comment=(
                "Код предупреждения `§11.4`, который закрыл оператор. Домен замкнут охраной "
                "`ck_backtest_warning_closures_warning_code_domain` по написаниям слоя "
                "`packages/backtest/warnings.py`; второго перечня кодов в схеме нет, и порядок "
                "перечня ТЗ держит слой, а не DDL (`ADR-114` п. 6)."
            ),
        ),
        sa.Column(
            "inputs_sha256",
            sa.Text(),
            nullable=False,
            comment=(
                "Отпечаток половины входа записи прогона (`RunRecord.digest_inputs()`, `ADR-092`). "
                "Ряд привязан к содержимому прогона, а не только к его имени: закрытие, снятое с "
                "другой половиной входа, читается расхождением, а не «закрыто» (`ADR-114` п. 5)."
            ),
        ),
        sa.Column(
            "outcome_sha256",
            sa.Text(),
            nullable=False,
            comment=(
                "Отпечаток половины результата записи прогона (`RunRecord.digest_outcome()`, "
                "`ADR-092`). Второго отпечатка-«итоговой строки» нет намеренно: половины — те же "
                "два значения, которыми носитель записей сверяет воспроизводимость (`ADR-080`, "
                "`ADR-092`), и третий отпечаток стал бы вторым ответом о том же прогоне."
            ),
        ),
        sa.Column(
            "confirmed_by",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            comment=(
                "Учётная запись администратора, подтвердившего закрытие (§9.3 п. 19, допуск раздела "
                "`ADR-097`). Пустого автора быть не может: подтверждение без подписанта не было бы "
                "явным (`ADR-114` п. 4)."
            ),
        ),
        sa.Column(
            "confirmed_at",
            postgresql.TIMESTAMP(timezone=True),
            nullable=False,
            comment=(
                "Момент подтверждения оператора. Заводского `now()` нет намеренно: §11.4 в редакции "
                "`ADR-113` держит «снова закрытым» носителем подтверждений, а не временем, и "
                "заводское значение превратило бы час подтверждения в час записи ряда (`ADR-114` "
                "п. 7 п. 2 — тот же разбор, что у `risk_events.ts` и `captured_at`)."
            ),
        ),
        sa.Column(
            "audit_id",
            sa.BigInteger(),
            nullable=False,
            comment=(
                "Строка журнала `audit_log`, породившая это закрытие (имя `backtest.warning_closed`, "
                "`§8.7` с пометкой к редакции 1.0, `ADR-113`). Ссылка обязана быть: ряд без неё был "
                "бы состоянием без доказательства, а журнал остаётся носителем события (§8.7, "
                "`ADR-025`). Тип — `bigint`, а не `uuid`: номер строки журнала выдаёт база (`§4.1`), "
                "того же типа колонка у `web_audit_outbox.audit_id` (`ADR-028`, ревизия `0006`)."
            ),
        ),
        sa.Column(
            "created_at",
            postgresql.TIMESTAMP(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
            comment=(
                "Час появления ряда (конвенция `users`/`credentials`/`history_jobs`). Он не "
                "заменяет `confirmed_at`: момент подтверждения приносит вызывающий слой, и эти два "
                "момента лежат в разных колонках (`ADR-114` п. 7 п. 3)."
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_backtest_warning_closures")),
        sa.UniqueConstraint(
            "run_uid",
            "warning_code",
            name=op.f("uq_backtest_warning_closures_run_uid_warning_code"),
        ),
        sa.ForeignKeyConstraint(
            ["confirmed_by"],
            ["users.id"],
            name=op.f("fk_backtest_warning_closures_confirmed_by_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["audit_id"],
            ["audit_log.id"],
            name=op.f("fk_backtest_warning_closures_audit_id_audit_log"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "char_length(run_uid) BETWEEN 8 AND 64",
            name=op.f("ck_backtest_warning_closures_run_uid_length"),
        ),
        sa.CheckConstraint(
            "warning_code IN ('FRAGILE', 'GAPS_IN_DATA', 'FORCED_EXITS', 'LOOKAHEAD_DISABLED')",
            name=op.f("ck_backtest_warning_closures_warning_code_domain"),
        ),
        sa.CheckConstraint(
            "inputs_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_backtest_warning_closures_inputs_sha256_format"),
        ),
        sa.CheckConstraint(
            "outcome_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_backtest_warning_closures_outcome_sha256_format"),
        ),
        comment=(
            "Подтверждения оператора, закрывающие предупреждения `§11.4` (задача `T-506` срез `R5`, "
            "`ADR-114`, ревизия `0016`). Ряд отвечает на вопрос «какой администратор, в какой час и "
            "какой строкой журнала закрыл вот этот код вот этого прогона». Append-only: права "
            "приложения — `SELECT` и `INSERT`, `UPDATE`/`DELETE`/`TRUNCATE`/`REFERENCES`/`TRIGGER` "
            "отозваны (`deploy/postgres/roles.sql` п. 4.5), потому что стёртое или исправленное "
            "согласие оператора разрушило бы состояние карточки, на которое смотрит выпуск стратегии. "
            "Пара `(run_uid, warning_code)` уникальна, половины прогона записаны отпечатками, а "
            "доказательство — строка журнала, на которую ряд ссылается."
        ),
    )


def downgrade() -> None:
    # Единственный создаваемый объект — таблица: `drop_table` снимает и первичный ключ, и уникальный
    # ключ пары, и оба внешних ключа, и четыре `CHECK` (тот же порядок, что у `credentials` в `0008`).
    # Индексов у отношения нет (см. docstring), поэтому перед снятием таблицы удалять нечего, а
    # явных `DROP CONSTRAINT` здесь нет: ограничения созданы внутри `CREATE TABLE`, а не `ALTER TABLE`
    # чужой таблицы (в отличие от `0003`, `0004` и `0014`, где ревизия трогала готовые отношения).
    op.drop_table("backtest_warning_closures")
