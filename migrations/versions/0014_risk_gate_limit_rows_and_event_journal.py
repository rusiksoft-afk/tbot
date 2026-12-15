"""Разрешения и журнал риск-гейта становятся строками базы: тройка держится базой, а уровень строки журнала — доменом слоя.

Задача `T-303`, срез `R3`. Основание —
`docs/adr/ADR-105-risk-gate-limit-rows-and-event-journal-carrier-gate.md`
(`TZ` §4.8 `risk_limits (id?, scope, ref_id, key, value, unit, min_ok, max_ok, updated_by,
updated_at)` и `risk_events (id uuid pk, ts, scope, code, message, severity, ref_id, details)`).

Слот `0014` — следующий свободный после головы `0011` (`ADR-099` п. 2: номер `0011` при
положении хвостом цепи — названное отступление, а не развилка; `ADR-022`: цепь одна,
опубликованные `0012`/`0013`/`0011` не пересобираются). Брони `0009`/`0010` (`ADR-051`) не
сняты: контракт по-прежнему отвергает эти числа и отношения `credential_accounts`/
`token_expiry_reminders`. Разрешение заказчика от 2026-12-10 (ask
`6a1fb57e-cdd0-43ae-a3dd-987ab7be8bd5`, ответ `take_0011`) открыл для этих задач «следующий
свободный слот и далее» — `0014` и есть этот следующий свободный слот; отдельного решения под
номера `0014`/`0015` заказчик не просил и просить не будет, пока не нарушена бронь (названо в
`ADR-105` п. 2).

Что здесь закрыто и чем именно:

- **повтора одной и той же тройки `scope`/`ref_id`/`key` не может быть** —
  `uq_risk_limits_scope_ref_id_key` держит `UNIQUE NULLS NOT DISTINCT (scope, ref_id, key)`;
  `ADR-101` утверждал это отношение словом `RISK_ROW_LIMIT_DUPLICATE` — у слова появился
  носитель в схеме, и носитель обязан называть то же отношение (`ADR-105` п. 3).
  `NULLS NOT DISTINCT` — названное отступление от текста `§4.8` (`ADR-105` п. 3.1): у
  `global`-уровня `ref_id` пуст, а обычный `UNIQUE` пустые значения считает несовпадающими:
  две глобальные строки одного ключа вошли бы в таблицу молча, и слово
  `RISK_ROW_LIMIT_DUPLICATE` осталось бы без носителя (`ADR-105` п. 3.1);
- **pairing уровня и идентификатора** — `ck_risk_limits_ref_id_pairing`:
  `(scope = 'global' and ref_id is null) or (scope <> 'global' and ref_id is not null and
  ref_id <> '')`. Слой отказывает только половину «пустой `ref_id` при непустом уровне»
  (`RISK_ROW_TEXT_BLANK`), а половина «непустой `ref_id` при `global`» слою неведом — находка
  этого среза, закрытая охраной и словом носителя
  `RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL` (`ADR-105` п. 5);
- **уровень ряда обязан лежать в закрытом домене** — `ck_risk_limits_scope` по кортежу
  `LIMIT_SCOPES` модели (текст DDL зафиксирован этим файлом, а сверку с доменом слоя держит
  контракт: база не читает код приложения);
- **непустой ключ** — `ck_risk_limits_key_not_blank`. Перечень ключей и коридоры `§6.5`
  схемой **не** держатся: границы живут в реестре `RISK_LIMIT_SPECS` слоя `limits.py`,
  второй перечень чисел в DDL разошёлся бы с ним (приём `ADR-095` п. 3, `ADR-098` п. 3);
- **уровень строгости строки журнала обязан лежать в закрытом домене** —
  `ck_risk_events_severity` по кортежу `EVENT_SEVERITIES` модели. `ADR-101` назвал
  расхождением «колонка `severity text` проверки не держит, домен называет слой»; охрана
  заведена этим срезом, чтобы кривой уровень не оседал в базе, а названное расхождение с
  текстом `§4.8` остаётся позицией (правка ТЗ только заказчиком);
- **непустой код** — `ck_risk_events_code_not_blank`. Форму `R` + две цифры, принадлежность
  `R01…R35` и перечень именованных событий `§6.6` держит слой (`ADR-101`) и переснимает
  слой ленты при записи и при чтении (`ADR-105` п. 6): `§6.4` прямо запрещает перенумерацию,
  поэтому выдуманное имя в базе выглядит как законная строка журнала;
- **окна перечня** — `ix_risk_events_ts`, `ix_risk_events_scope_ref_id`,
  `ix_risk_events_severity_ts`: страница `§9.3` п. 7 перечисляет записи за период и по
  строке с фильтром; у ряда разрешения отдельного индекса нет намеренно — выборка идёт
  всей таблицей разрешений (строки редки), а тройку находит уникальный ключ.

Отступления от эскиза `§4.8` записаны с основаниями (`ADR-105` п. 5):

1. **у `risk_limits` есть колонка `id` — `uuid`, значение выдаёт приложение (`uuid7`)**:
   эскиз `§4.8` её не указывает, но `§2.7` предписывает `id` новых отношений, а SQLAlchemy
   не отображает таблицу без первичного ключа. Прецедент — `history_jobs.id` (`ADR-099`
   п. 3, тот же случай: эскиз называет только натуральный ключ) и `credentials.id`
   (`ADR-051` п. 4). Смысла в `bigserial` нет: колонок с `serial` в проекте нет (`§2.7`).
   Натуральный ключ при этом держится **отдельным** ограничением
   `uq_risk_limits_scope_ref_id_key`, а не первичным ключом: pairing-охрана и сверка
   контракта с текстом `§4.8` смотрят именно в него, а `id` — только идентичность строки.
2. **`updated_by` и `updated_at` мягче, чем требует носитель**: эскиз `§4.8` не помечает
   `updated_by` как `not null`, а `updated_at` держится `not null` с `server_default now()`
   (прецедент `users`/`credentials`/`history_jobs`). Носитель обязывает оба значения явно
   (`RISK_LIMIT_ROW_MISSING_ACTOR`, `RISK_LIMIT_ROW_MISSING_MOMENT`) — схема остаётся
   мягче эскиза, это названное отступление, а не «забыли».
3. **`risk_events.ref_id` — без pairing-охраны**: строка журнала отвечает на «где решили»,
   и `scope`/`ref_id` в ней — описание решения, а не ключ; пару уровней держит носитель
   словом при записи (`ADR-105` п. 6).

Правил разрешений в схеме нет намеренно: коридоры `§6.5`, приоритет `strategy` → `user` →
`global` и снятие разрешений только понижением строгости держит слой `packages/risk_gate`
(`ADR-101`), а носитель `packages/storage/risk_limit_store.py` отказывает записывать ряд,
не прошедший `resolve_limits` того же слоя (`ADR-105` п. 4).

Ревизия обязана остаться **только добавляющей** (`ADR-040`, `scripts/update_window.py`):
операционный набор — `create_table`, `create_index`, `create_check_constraint`, а
`downgrade()` снимает охранные `CHECK`, индексы, уникальный ключ и отношения целиком; откат
по digest законен, репер базы не понижается (`ADR-040` поправка 5). Прав роли приложения
задаёт `deploy/postgres/roles.sql` п. 3.4 (ряд разрешения — полный DML) и п. 4.3 (журнал —
append-only), а не эта ревизия; `risk_events` входит в `APPEND_ONLY_TABLES`
(`packages/storage/base.py`), `risk_limits` — нет (`ADR-105` п. 8).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0014"
down_revision = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "risk_limits",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            comment=(
                "Идентификатор ряда: `id` новых отношений выдаёт приложение (`uuid7`, "
                "`§2.7`; прецеденты `history_jobs.id` — `ADR-099` п. 3, и `credentials.id` "
                "— `ADR-051` п. 4), счётчика нет. Эскиз `§4.8` колонку не указывает — "
                "названное отступление (ORM не отображает таблицу без первичного ключа), "
                "а натуральный ключ держится отдельным `UNIQUE`."
            ),
        ),
        sa.Column(
            "scope",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'global'"),
            comment=(
                "Уровень разрешения (`scope text NOT NULL DEFAULT 'global'` из `§4.8`). "
                "Домен замыкает `ck_risk_limits_scope`; порядок приоритета решает слой. "
                "Второго перечня уровней в схеме нет."
            ),
        ),
        sa.Column(
            "ref_id",
            sa.Text(),
            nullable=True,
            comment=(
                "Идентификатор уровня (`user_id` или `strategy_id`), `ref_id text` из "
                "`§4.8`. Внешнего ключа нет: `§4.8` его не объявляет. Пару «`global` — "
                "пусто, иначе — непусто» держит `ck_risk_limits_ref_id_pairing`."
            ),
        ),
        sa.Column(
            "key",
            sa.Text(),
            nullable=False,
            comment=(
                "Ключ разрешения (`key text NOT NULL` из `§4.8`). Перечень ключей держит "
                "реестр слоя, база проверяет только непустоту (`ADR-095` п. 3)."
            ),
        ),
        sa.Column(
            "value",
            sa.Numeric(24, 8),
            nullable=False,
            comment=(
                "Значение разрешения (`value numeric NOT NULL` из `§4.8`): восемь знаков "
                "после запятой — те же, что у цены свечи (`§4.4`) и `int_amount` (`§4.6`)."
            ),
        ),
        sa.Column(
            "unit",
            sa.Text(),
            nullable=False,
            server_default=sa.text("''"),
            comment=(
                "Единица значения (`unit text NOT NULL DEFAULT ''` из `§4.8`). Пару "
                "«ключ ↔ единица» держит слой."
            ),
        ),
        sa.Column(
            "min_ok",
            sa.Numeric(24, 8),
            nullable=True,
            comment=(
                "Нижняя граница ряда (`min_ok numeric` из `§4.8`). Перевёрнутую пару "
                "отказывает слой."
            ),
        ),
        sa.Column(
            "max_ok",
            sa.Numeric(24, 8),
            nullable=True,
            comment=(
                "Верхняя граница ряда (`max_ok numeric` из `§4.8`). Коридор системного "
                "значения (`§6.5`) здесь не держится: границы живут в реестре слоя."
            ),
        ),
        sa.Column(
            "updated_by",
            sa.Text(),
            nullable=True,
            comment=(
                "Кто изменил (`updated_by text` из `§4.8`). Носитель требует автора явно; "
                "схема мягче эскиза — названное отступление."
            ),
        ),
        sa.Column(
            "updated_at",
            postgresql.TIMESTAMP(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
            comment=(
                "Когда изменил (`updated_at timestamptz` из `§4.8`); `server_default "
                "now()` — прецедент `users`/`credentials`/`history_jobs`. Носитель зовёт "
                "явный момент решения гейта."
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_risk_limits")),
        sa.UniqueConstraint(
            "scope",
            "ref_id",
            "key",
            name=op.f("uq_risk_limits_scope_ref_id_key"),
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_check_constraint(
        op.f("ck_risk_limits_scope"),
        "risk_limits",
        "scope IN ('global', 'user', 'strategy')",
    )
    op.create_check_constraint(
        op.f("ck_risk_limits_ref_id_pairing"),
        "risk_limits",
        "(scope = 'global' AND ref_id IS NULL) OR "
        "(scope <> 'global' AND ref_id IS NOT NULL AND ref_id <> '')",
    )
    op.create_check_constraint(op.f("ck_risk_limits_key_not_blank"), "risk_limits", "key <> ''")

    op.create_table(
        "risk_events",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            comment=(
                "Идентификатор строки (`id uuid pk` из `§4.8`). Значение выдаёт приложение "
                "(`uuid7`, `§2.7`; прецедент `credentials.id` — `ADR-051` п. 4), счётчика нет."
            ),
        ),
        sa.Column(
            "ts",
            postgresql.TIMESTAMP(timezone=True),
            nullable=False,
            comment=(
                "Момент решения (`ts timestamptz NOT NULL` из `§4.8`): тот же час, что у "
                "решения гейта, а не час сервера в момент записи."
            ),
        ),
        sa.Column(
            "scope",
            sa.Text(),
            nullable=False,
            comment=(
                "Уровень, на котором принято решение (`scope text NOT NULL` из `§4.8`): "
                "строка журнала отвечает на «где решили»."
            ),
        ),
        sa.Column(
            "code",
            sa.Text(),
            nullable=False,
            comment=(
                "Код правила `R01…R35` (`§6.4`) либо именованное событие `§6.6`. "
                "Перенумерации нет (`§6.4`); форму и перечни держит слой, база — "
                "непустоту (`ck_risk_events_code_not_blank`)."
            ),
        ),
        sa.Column(
            "message",
            sa.Text(),
            nullable=False,
            comment=(
                "Причина решения (`message text NOT NULL` из `§4.8`). Пустую строку и код "
                "без причины отказывает слой при записи и при чтении."
            ),
        ),
        sa.Column(
            "severity",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'warn'"),
            comment=(
                "Строгость строки (`severity text NOT NULL DEFAULT 'warn'` из `§4.8`). "
                "Домен называет слой (`ADR-101`), охрану заводит этот срез: кривой уровень "
                "не должен оседать в базе."
            ),
        ),
        sa.Column(
            "ref_id",
            sa.Text(),
            nullable=True,
            comment=(
                "Идентификатор уровня решения (`ref_id text` из `§4.8`). Pairing-охраны нет "
                "намеренно: это описание решения, а не ключ."
            ),
        ),
        sa.Column(
            "details",
            postgresql.JSONB(),
            nullable=True,
            comment=(
                "Снимок решения и поля строки (`details jsonb` из `§4.8`). Форма "
                "содержимого замкнута: конверт строки и вложенный конверт снимка разбирает "
                "слой ленты при записи и при чтении, как `intents.risk_snapshot` (`§4.6`) "
                "хранит снимок в `jsonb`."
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_risk_events")),
    )
    op.create_index(op.f("ix_risk_events_ts"), "risk_events", ["ts"])
    op.create_index(op.f("ix_risk_events_scope_ref_id"), "risk_events", ["scope", "ref_id"])
    op.create_index(op.f("ix_risk_events_severity_ts"), "risk_events", ["severity", "ts"])
    op.create_check_constraint(
        op.f("ck_risk_events_severity"),
        "risk_events",
        "severity IN ('info', 'warn', 'error')",
    )
    op.create_check_constraint(op.f("ck_risk_events_code_not_blank"), "risk_events", "code <> ''")


def downgrade() -> None:
    op.drop_constraint(op.f("ck_risk_events_code_not_blank"), "risk_events")
    op.drop_constraint(op.f("ck_risk_events_severity"), "risk_events")
    op.drop_index(op.f("ix_risk_events_severity_ts"), table_name="risk_events")
    op.drop_index(op.f("ix_risk_events_scope_ref_id"), table_name="risk_events")
    op.drop_index(op.f("ix_risk_events_ts"), table_name="risk_events")
    op.drop_table("risk_events")
    op.drop_constraint(op.f("ck_risk_limits_key_not_blank"), "risk_limits")
    op.drop_constraint(op.f("ck_risk_limits_ref_id_pairing"), "risk_limits")
    op.drop_constraint(op.f("ck_risk_limits_scope"), "risk_limits")
    op.drop_constraint(op.f("uq_risk_limits_scope_ref_id_key"), "risk_limits")
    op.drop_table("risk_limits")
