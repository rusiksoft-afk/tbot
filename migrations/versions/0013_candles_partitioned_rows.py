"""Свечи становятся отношением базы: ряд живёт в партициях по месяцам, повтор доставки не создаёт дублей.

Задача `T-204`, срез `R1`. Основание —
`docs/adr/ADR-098-candles-partitioned-rows-upsert-and-monthly-partition-carrier-gate.md`
(`TZ` §4.4 «Рыночные данные (партиционирование по месяцам)», `REQ-market-data-03`,
`AC-market-data-03`, `REQ-storage-02`).

Слот `0013`. Разрешение заказчика от 2026-12-10 (ask `6a1fb57e-cdd0-43ae-a3dd-987ab7be8bd5`,
ответ `take_0011`) разрешает этой задаче «следующий свободный слот и далее»; на момент среза
свободный слот — `0013`, потому что `0012` занят лентой событий (`ADR-095`, срез `T-402` `R6b`),
а цепь обязана быть одной линией (`ADR-022`): вставить ревизию с номером `0011` между `0008` и
`0012` означало бы пересобрать слот уже опубликованной ревизии, чего `ADR-022` не разрешает.
Число `0011` поэтому остаётся незанятым — это названное состояние, а не потерянный слот. Брони
`0009`/`0010` (`ADR-051`) не тронуты.

Что здесь закрыто и чем именно:

- **повторная доставка той же свечи не создаёт дублей** — первичный ключ
  `pk_candles (uid, interval, ts)` ровно тот же, что требует `REQ-market-data-03`. Сама
  идемпотентность записи — в носителе (`packages/storage/candles.py`, `ON CONFLICT DO UPDATE`),
  а ключ держит базу: без него «дописать или заменить» нечем гарантировать;
- **свеча с перевёрнутым диапазоном цен** — `ck_candles_range_ordered` (`low <= high`):
  индикаторный слой и модель исполнения считают `high`/`low` границами, и перевёрнутый ряд
  отравляет и то, и другое. Тело свечи (`open`/`close` внутри диапазона) остаётся правилом
  слоя — второй копии этого правила в схеме намеренно нет (`ADR-098` п. 5);
- **пустые опознаватели ряда** — `ck_candles_uid_not_blank`, `ck_candles_interval_not_blank`,
  `ck_candles_source_not_blank`. Имена интервалов базой **не** проверяются: закрытый перечень
  интервалов `§3.7` держит слой источника данных, и второй перечень в схеме разошёлся бы с ним
  (прецедент `ADR-095` п. 3). Граница названа `ADR-098` п. 3: какие имена поддерживаются,
  решает загрузчик истории (`T-206`, `ADR-087` п. 7);
- **отрицательный объём** — `ck_candles_volume_non_negative`;
- **цены — `NUMERIC(20,8)`, объём — `bigint`** — `REQ-storage-02` («никаких `DOUBLE
  PRECISION`/`REAL`»): проверку типа держит и оффлайн-разбор DDL
  (`tests/contract/test_identity_schema.py`), и живая половина по
  `information_schema.columns` (`tests/integration/test_candles_db.py`).

Отступления от эскиза `§4.4` записаны с основаниями (`ADR-098` п. 4): `high`/`low`/`close`
обязаны быть не пустыми (эскиз сокращает их одной колонкой `open … not null`; свеча без цены
не является свечой, а незакрытость уже выражена колонкой `is_complete`), и индекс один
(`ix_candles_interval_ts`), а не шестнадцать `candles_<interval>_idx`: ведущая колонка
`interval` отвечает на тот же вопрос, а шестнадцать индексов умножились бы на каждую партицию.
`INCLUDE (uid)` сохранено дословно.

Партиций здесь **нет намеренно**: набор партиций зависит от момента, а ревизия обязана быть
детерминированной и только добавляющей (`ADR-040`). Партиции заводит
`packages/storage/partitions.py` (`ensure_partitions`, `TZ` §4.12 «создаются заранее …
(3 месяца вперёд)»), и заводит их роль-владелец схемы: у роли приложения право `CREATE` на
схему отозвано (`ADR-018`, замер `42501` на площадке 2026-11-22), и это измерено живой пробой
этого среза. Порядок разворота — `migrate` → `ensure_partitions` → приложение (`ADR-098` п. 6).

Ревизия обязана остаться **только добавляющей** (`ADR-040`, `scripts/update_window.py`):
операционный набор — `create_table`, `create_index`, `create_check_constraint`, а `downgrade()`
снимает ограничения, индекс и отношение целиком (партиции уходят вместе с родителем), откат по
digest при этом остаётся законным (репер базы не понижается: `ADR-040` поправка 5).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0013"
down_revision = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "candles",
        sa.Column(
            "uid",
            sa.Text(),
            nullable=False,
            comment=(
                "Идентификатор инструмента (`instrument_uid`): колонка `uid text` из §4.4. "
                "Значение приносит источник (брокер), база его не генерирует. Внешнего ключа "
                "на каталог инструментов нет намеренно: отношения `instruments` в схеме пока "
                "нет (`T-203`), и ссылка вела бы в несуществующую таблицу (`ADR-098` п. 4)."
            ),
        ),
        sa.Column(
            "interval",
            sa.Text(),
            nullable=False,
            comment=(
                "Имя интервала свечи колонка `interval text` из §4.4, значение из перечня "
                "§3.7. Перечень держит слой источника данных, база проверяет только непустоту: "
                "второй перечень значений в схеме запрещён (`ADR-095` п. 3, `ADR-098` п. 3)."
            ),
        ),
        sa.Column(
            "ts",
            postgresql.TIMESTAMP(timezone=True),
            nullable=False,
            comment=(
                "Начало свечи, UTC (§4.4: «начало свечи, UTC»). Колонка входит и в первичный "
                "ключ, и в ключ партиционирования: PostgreSQL требует, чтобы ключ партиции "
                "входил в ключ строки, поэтому партключ здесь тот же, что и ключ ряда."
            ),
        ),
        sa.Column(
            "open",
            postgresql.NUMERIC(20, 8),
            nullable=False,
            comment=(
                "Цена открытия, `numeric(20,8)` по §4.4. Вещественных типов в схеме нет "
                "(§4.11, `REQ-storage-02`)."
            ),
        ),
        sa.Column(
            "high",
            postgresql.NUMERIC(20, 8),
            nullable=False,
            comment=(
                "Цена максимума за свечу. В эскизе §4.4 колонки `high`, `low`, `close` "
                "сокращены и не помечены как not null; отступление записано `ADR-098` п. 4: "
                "свеча без цены не является свечой, а «ещё не закрыта» выражено колонкой "
                "`is_complete`, а не пустой ценой."
            ),
        ),
        sa.Column(
            "low",
            postgresql.NUMERIC(20, 8),
            nullable=False,
            comment=(
                "Цена минимума за свечу; не может быть выше `high` "
                "(страж `ck_candles_range_ordered`)."
            ),
        ),
        sa.Column(
            "close",
            postgresql.NUMERIC(20, 8),
            nullable=False,
            comment=(
                "Цена закрытия свечи. Для незакрытой свечи (§4.4: `is_complete = false`) это "
                "последняя наблюдаемая цена, и в сигналы она не идёт ровно потому, что "
                "`is_complete` ложна."
            ),
        ),
        sa.Column(
            "volume",
            sa.BigInteger(),
            nullable=True,
            comment=(
                "Объём в лотах/штуках (§4.4: `volume bigint`). Остаётся пустым: часть "
                "инструментов не имеет объёма, а подмена пустоты нулём превратила бы «значения "
                "нет» в «торгов не было» (`ADR-098` п. 5)."
            ),
        ),
        sa.Column(
            "is_complete",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
            comment=(
                "Свеча подтверждена источником (§4.4, `REQ-market-data-03`). Значение `false` "
                "запрещает свече попасть в индикаторы и в бэктест; правило отбора живёт одной "
                "точкой `packages/indicators/series.py` (`ADR-056` п. 5)."
            ),
        ),
        sa.Column(
            "source",
            sa.Text(),
            nullable=True,
            comment=(
                "Канал, принёсший строку (загрузчик истории, стрим котировок, ручная правка). "
                "Закрытый перечень каналов держит слой источника: у этого среза производителя "
                "нет ни у одного значения (`T-205`, `T-206`), поэтому база проверяет только "
                "непустоту, а пустой опознаватель ряда превратил бы «неизвестно откуда» в "
                "законное значение (`ADR-098` п. 3)."
            ),
        ),
        sa.PrimaryKeyConstraint("uid", "interval", "ts", name=op.f("pk_candles")),
        comment=(
            "Свечи рыночных данных: строка `(uid, interval, ts)` из §4.4. Отношение "
            "партиционировано по месяцам (`PARTITION BY RANGE (ts)`), партиции заводит "
            "`packages/storage/partitions.py` ролью-владельцем схемы, ретенция старых "
            "партиций — `DETACH` и выгрузка, не `DELETE` (§4.12). Повторная доставка той же "
            "свечи не создаёт дублей (`REQ-market-data-03`): носитель пишет "
            "`ON CONFLICT DO UPDATE`, ключ держит базу."
        ),
        postgresql_partition_by="RANGE (ts)",
    )
    op.create_index(
        op.f("ix_candles_interval_ts"),
        "candles",
        ["interval", "ts"],
        unique=False,
        postgresql_include=["uid"],
    )
    op.create_check_constraint(op.f("ck_candles_uid_not_blank"), "candles", "uid <> ''")
    op.create_check_constraint(op.f("ck_candles_interval_not_blank"), "candles", "interval <> ''")
    op.create_check_constraint(
        op.f("ck_candles_source_not_blank"),
        "candles",
        "source is null or source <> ''",
    )
    op.create_check_constraint(op.f("ck_candles_range_ordered"), "candles", "low <= high")
    op.create_check_constraint(
        op.f("ck_candles_volume_non_negative"),
        "candles",
        "volume is null or volume >= 0",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_candles_volume_non_negative"), "candles")
    op.drop_constraint(op.f("ck_candles_range_ordered"), "candles")
    op.drop_constraint(op.f("ck_candles_source_not_blank"), "candles")
    op.drop_constraint(op.f("ck_candles_interval_not_blank"), "candles")
    op.drop_constraint(op.f("ck_candles_uid_not_blank"), "candles")
    op.drop_index(op.f("ix_candles_interval_ts"), table_name="candles")
    op.drop_table("candles")
