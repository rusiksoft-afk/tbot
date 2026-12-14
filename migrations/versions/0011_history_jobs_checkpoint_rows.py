"""Чекпойнт range-загрузки истории становится строкой базы: повторный загрузчик продолжает с названной позиции.

Задача `T-206`, срез `R1`. Основание —
`docs/adr/ADR-099-history-job-checkpoint-rows-upsert-and-guarded-progress-gate.md`
(`TZ` §4.4 «`history_jobs` — чекпойнт range-загрузки», `REQ-market-data-02` и
`AC-market-data-02` из `docs/tz/03-tinvest-api-contract.md` §3.7).

Слот `0011` — тот самый номер, который разрешение заказчика от 2026-12-10 (ask
`6a1fb57e-cdd0-43ae-a3dd-987ab7be8bd5`, ответ `take_0011`) открыл для задач `T-204` и `T-206`
(«следующий свободный слот `0011` и далее, брони `0009`/`0010` не снимаются»). Партиции свечей
взяли `0013`, потому что `0012` к тому моменту был занят лентой событий (`ADR-095`, срез `T-402`
`R6b`), а цепь обязана быть одной линией (`ADR-022`): вставить ревизию между `0008` и `0012`
означало бы пересобрать слот уже опубликованной ревизии. `0011` поэтому оставался незанятым —
это было названным состоянием (`ADR-098` п. 2), а не потерянным слотом. Этот срез его занимает,
ставя ревизию **хвостом** цепи (`down_revision = "0013"`). Разрыв между номером и положением в
цепи остаётся названным состоянием: пересобирать уже опубликованные слоты под «красивый» порядок
`ADR-022` не разрешает, а `ADR-040` поправка 4 требует, чтобы набор файлов ревизий пина отката
лежал внутри набора нынешнего пина — переименование опубликованной ревизии пересобрало бы этот
набор. Брони `0009`/`0010` (`ADR-051`) не тронуты.

Что здесь закрыто и чем именно:

- **повторный загрузчик не плодит второго задания на тот же диапазон** — уникальный ключ
  `uq_history_jobs_uid_interval_from_ts_to_ts` собран из четырех колонок строки
  эскиза §4.4 (`uid`, `interval`, `from_ts`, `to_ts`); «уникальный индекс»
  требует `AC-market-data-02`. Сама идемпотентность — в носителе (`packages/storage/history_jobs.py`,
  `INSERT … ON CONFLICT DO NOTHING` + перечитывание по натуральному ключу), а ключ держит база:
  без него «дописать или продолжить» нечем гарантировать;
- **чекпойнт не может выйти за объявленный диапазон** — `ck_history_jobs_checkpoint_inside_range`
  (`checkpoint_ts is null or (checkpoint_ts >= from_ts and checkpoint_ts <= to_ts)`). Без этого
  «продолжить с чекпойнта» могло бы продолжить за конец диапазона и загрузить свечи, которых
  заказчик не просил;
- **состояние обязано называть причину отказа** — `ck_history_jobs_failed_names_error`
  (`state <> 'failed' or error is not null`) и `ck_history_jobs_error_not_blank`
  (`error is null or error <> ''`). Пустая строка причины превращала бы «загрузка встала» в
  «загрузка встала по неизвестной причине» без единого признака, что причина теряется;
- **договорённый диапазон обязан быть не перевёрнут** — `ck_history_jobs_range_ordered`
  (`from_ts < to_ts`): пустое или перевёрнутое окно означает, что «загрузка завершена»
  получилось бы из пропуска, а не из работы;
- **пройденный диапазон не может остаться незавершённым и наоборот** —
  `ck_history_jobs_finished_has_progress` (`state <> 'finished' or checkpoint_ts = to_ts`):
  это машинная половина `AC-market-data-02` («после прерывания загрузка **продолжается** с
  чекпойнта, а не начинается с начала») — утверждение «готово» обязано быть доказанным позицией
  чекпойнта, а не словом состояния;
- **пустые опознаватели ряда** — `ck_history_jobs_uid_not_blank`,
  `ck_history_jobs_interval_not_blank`. Имена интервалов базой **не** проверяются: закрытый
  перечень интервалов `§3.7` держит слой источника данных, и второй перечень в схеме разошёлся бы
  с ним (прецедент `ADR-095` п. 3, `ADR-098` п. 3).

Отступления от эскиза `§4.4` записаны с основаниями (`ADR-099` п. 4). Эскиз перечисляет колонки
`id, uid, interval, from_ts, to_ts, checkpoint_ts, updated_at`:

1. **`id` — `uuid`, значение выдаёт приложение (`uuid7`).** Эскиз не указывает типа;
   основание — §2.7 («`id` новых отношений выдаёт приложение, `uuid7`; колонок с `serial` в
   проекте нет») и прецедент `credentials.id` (`ADR-051` п. 4). Смысла в `bigserial` здесь нет:
   строку создают по натуральному ключу, а не по счётчику. Натуральный ключ при этом держится
   **отдельным** уникальным ограничением — иначе ссылка загрузчика («тот же диапазон») зависела бы
   от суррогата, которого у вызывающего слоя нет.
2. **добавлены `state text not null` и `error text`**. `AC-market-data-02` требует, чтобы
   прерванная загрузка **продолжалась**; без состояния «в процессе / завершено / встало»
   перечисление незавершённых диапазонов было бы догадкой по одному чекпойнту (чекпойнт внутри
   диапазона неотличим от чекпойнта завершённой загрузки, а до первой доставки свечей чекпойнта
   вообще нет). Держится и `REQ-market-data-02` («повторная отправка запроса … обязана
   обрабатываться штатно»): отказ источника не может выглядеть завершённой загрузкой.
3. **`updated_at` — `not null` с `server_default now()` и `onupdate now()`.** Эскиз колонку
   называет, но не помечает; прецедент — `users`/`invitations`/`credentials` (тот же
   `server_default=now()` и `onupdate`). Без этого «свежесть чекпойнта» нечем измерить, а
   заглушка вида `null` превратила бы «значение не заполнено» в «значение нет».

Правил записи в схеме нет намеренно: переходы состояний, отказ от понижения чекпойнта и отказ от
«готово» без пройденного диапазона держит носитель `packages/storage/history_jobs.py`
закрытыми предикатами `UPDATE … WHERE` (`ADR-099` п. 5, приём `ADR-098` п. 13). В схеме есть
только то, что обязано держаться независимо от того, кто пишет.

Ревизия обязана остаться **только добавляющей** (`ADR-040`, `scripts/update_window.py`):
операционный набор — `create_table`, `create_unique_constraint`, `create_index`,
`create_check_constraint`, а `downgrade()` снимает ограничения, индекс, уникальный ключ и
отношение целиком; откат по digest при этом остаётся законным (репер базы не понижается —
`ADR-040` поправка 5). Прав роли приложения задаёт `deploy/postgres/roles.sql` п. 3.3, а не эта
ревизия; отношение **не** является журналом и в `APPEND_ONLY_TABLES` не входит (`ADR-099` п. 8).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0011"
down_revision = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "history_jobs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            comment=(
                "Идентификатор задания: `id` из эскиза §4.4. Значение выдаёт приложение "
                "(`uuid7`, §2.7; прецедент `credentials.id` — `ADR-051` п. 4), счётчика нет. "
                "На диапазон загрузки это значение не ссылается: загрузчик приходит со своим "
                "объявленным диапазоном, а не с чужим идентификатором."
            ),
        ),
        sa.Column(
            "uid",
            sa.Text(),
            nullable=False,
            comment=(
                "Идентификатор инструмента (`instrument_uid`) — первая колонка уникального "
                "Идентификатор инструмента (`instrument_uid`) — первая колонка натурального "
                "ключа из четырёх колонок строки эскиза §4.4. Каталог инструментов схемой не заведён "
                "таблицу (тот же приём, что `candles.uid` — `ADR-098` п. 4)."
            ),
        ),
        sa.Column(
            "interval",
            sa.Text(),
            nullable=False,
            comment=(
                "Имя интервала, вторая колонка уникального ключа §4.4, значение из перечня "
                "§3.7. Перечень держит слой источника данных, база проверяет только непустоту: "
                "второй перечень значений в схеме запрещён (`ADR-095` п. 3, `ADR-098` п. 3)."
            ),
        ),
        sa.Column(
            "from_ts",
            postgresql.TIMESTAMP(timezone=True),
            nullable=False,
            comment=(
                "Начало объявленного диапазона загрузки, UTC (колонка `from_ts timestamptz` "
                "из §4.4). Вход полуюинтервала `[from_ts, to_ts)`: нижняя граница включается. "
                "Перевёрнутый диапазон отсекает `ck_history_jobs_range_ordered`."
            ),
        ),
        sa.Column(
            "to_ts",
            postgresql.TIMESTAMP(timezone=True),
            nullable=False,
            comment=(
                "Конец объявленного диапазона загрузки, UTC (колонка `to_ts timestamptz` из "
                "§4.4). Верхняя граница не включается — тот же полуюинтервал, что у окон "
                "бэктеста (`ADR-088` п. 3) и у выборки свечей (`ADR-098` п. 7). "
                "`ck_history_jobs_finished_has_progress` сверяет с ним состояние `finished`."
            ),
        ),
        sa.Column(
            "checkpoint_ts",
            postgresql.TIMESTAMP(timezone=True),
            nullable=True,
            comment=(
                "Последняя подтверждённая позиция загрузки (колонка `checkpoint_ts timestamptz` "
                "из §4.4, `REQ-market-data-02`). Пустое значение — «прогресса ещё нет», и оно "
                "законно: до первой доставленной свечи продолжать не с чего. Вне объявленного "
                "диапазона чекпойнт быть не может "
                "(`ck_history_jobs_checkpoint_inside_range`)."
            ),
        ),
        sa.Column(
            "state",
            sa.Text(),
            nullable=False,
            comment=(
                "Состояние задания: `pending` (объявлено, прогресса нет), `in_progress` (работа "
                "идёт, диапазон пройден не целиком), `finished` (чекпойнт дошёл до `to_ts`), "
                "`failed` (загрузка встала). Домена в эскизе §4.4 нет — отступление записано "
                "`ADR-099` п. 4: `AC-market-data-02` требует продолжения после прерывания, а "
                "без состояния перечисление незавершённых диапазонов было бы догадкой по "
                "чекпойнту. Закрытый перечень держит `packages/storage/models.py` "
                "(`HISTORY_JOB_STATES`), переходы — `packages/storage/history_jobs.py`; база "
                "проверяет только принадлежность значению (`ck_history_jobs_state`)."
            ),
        ),
        sa.Column(
            "error",
            sa.Text(),
            nullable=True,
            comment=(
                "Названная причина остановки (колонка добавлена, в эскизе §4.4 её нет — "
                "`ADR-099` п. 4). Обязана быть непустой ровно у состояния `failed` "
                "(`ck_history_jobs_failed_names_error`, `ck_history_jobs_error_not_blank`): "
                "«загрузка встала» без причины неотлично от «причина теряется». Значение — код "
                "или короткая фраза нашего слоя, а не текст отказа брокера: отказ источника "
                "в вывод не переносится (`ADR-054` п. 6, канал утечки — `ADR-043` п. 10)."
            ),
        ),
        sa.Column(
            "updated_at",
            postgresql.TIMESTAMP(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
            comment=(
                "Момент последней правки строки (колонка `updated_at timestamptz` из §4.4). "
                "`onupdate` навешан на отображении, поэтому правка носителем обновляет её сама; "
                "смысл колонки — измеримость свежести чекпойнта (`AC-market-data-02`), а не "
                "красивое поле по умолчанию."
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_history_jobs")),
        sa.UniqueConstraint(
            "uid",
            "interval",
            "from_ts",
            "to_ts",
            name=op.f("uq_history_jobs_uid_interval_from_ts_to_ts"),
        ),
        comment=(
            "Чекпойнт range-загрузки истории (`TZ` §4.4): строка «этот объявленный диапазон "
            "этого инструмента и этого интервала мы уже грузили вот сюда». Уникальный ключ "
            "`(uid, interval, from_ts, to_ts)` — ключом из четырёх колонок §4.4; "
            "из §4.4; повторный вызов за тот же период не создаёт дублей (REQ-market-data-02, "
            "AC-market-data-02), а после прерывания загрузка продолжается с `checkpoint_ts`, а "
            "не начинается с начала (REQ-market-data-02). Правила переходов состояния и "
            "запрет понижать чекпойнт держит носитель packages/storage/history_jobs.py, а не "
            "схема; отношение не является журналом и правится роли приложения разрешено "
            "(deploy/postgres/roles.sql п. 3.3)."
        ),
    )
    op.create_index(
        op.f("ix_history_jobs_uid_interval_state"),
        "history_jobs",
        ["uid", "interval", "state"],
        unique=False,
    )
    op.create_check_constraint(op.f("ck_history_jobs_uid_not_blank"), "history_jobs", "uid <> ''")
    op.create_check_constraint(
        op.f("ck_history_jobs_interval_not_blank"), "history_jobs", "interval <> ''"
    )
    op.create_check_constraint(
        op.f("ck_history_jobs_range_ordered"), "history_jobs", "from_ts < to_ts"
    )
    op.create_check_constraint(
        op.f("ck_history_jobs_checkpoint_inside_range"),
        "history_jobs",
        "checkpoint_ts is null or (checkpoint_ts >= from_ts and checkpoint_ts <= to_ts)",
    )
    op.create_check_constraint(
        op.f("ck_history_jobs_error_not_blank"), "history_jobs", "error is null or error <> ''"
    )
    op.create_check_constraint(
        op.f("ck_history_jobs_failed_names_error"),
        "history_jobs",
        "state <> 'failed' or error is not null",
    )
    op.create_check_constraint(
        op.f("ck_history_jobs_finished_has_progress"),
        "history_jobs",
        "state <> 'finished' or checkpoint_ts = to_ts",
    )
    op.create_check_constraint(
        op.f("ck_history_jobs_pending_has_no_progress"),
        "history_jobs",
        "state <> 'pending' or checkpoint_ts is null",
    )
    op.create_check_constraint(
        op.f("ck_history_jobs_state"),
        "history_jobs",
        "state IN ('pending', 'in_progress', 'finished', 'failed')",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_history_jobs_state"), "history_jobs")
    op.drop_constraint(op.f("ck_history_jobs_pending_has_no_progress"), "history_jobs")
    op.drop_constraint(op.f("ck_history_jobs_finished_has_progress"), "history_jobs")
    op.drop_constraint(op.f("ck_history_jobs_failed_names_error"), "history_jobs")
    op.drop_constraint(op.f("ck_history_jobs_error_not_blank"), "history_jobs")
    op.drop_constraint(op.f("ck_history_jobs_checkpoint_inside_range"), "history_jobs")
    op.drop_constraint(op.f("ck_history_jobs_range_ordered"), "history_jobs")
    op.drop_constraint(op.f("ck_history_jobs_interval_not_blank"), "history_jobs")
    op.drop_constraint(op.f("ck_history_jobs_uid_not_blank"), "history_jobs")
    op.drop_index(op.f("ix_history_jobs_uid_interval_state"), table_name="history_jobs")
    op.drop_constraint(op.f("uq_history_jobs_uid_interval_from_ts_to_ts"), "history_jobs")
    op.drop_table("history_jobs")
