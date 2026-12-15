"""Ряд каталога инструментов и история карточки становятся носителями базы: первичный ключ —
инструментальный `uid`, момент подтверждения приносит источник, а снимок переживает снятый ряд.

Задача `T-203`, срез `R2`. Основание —
`docs/adr/ADR-107-instrument-catalog-row-carrier-and-append-only-card-history-gate.md`
(`TZ` §4.3 «Инструменты и календарь» — строки `instruments(...)` и `instrument_snapshots(...)`;
`REQ-instrument-catalog-01…03` из `docs/tz/03` §3.5 и `docs/tz/01` §1.4).

Слот `0015` — следующий свободный после головы `0014` по разрешению заказчика от 2026-12-10 (ask
`6a1fb57e-cdd0-43ae-a3dd-987ab7be8bd5`, ответ `take_0011` — «следующий свободный слот и далее»);
брони `0009`/`0010` (`ADR-051`) не сняты. Цепь остаётся одной линией (`ADR-022`):
`down_revision = "0014"`. Номера `0009`…`0014` заняты или забронированы, и разрыв между номером
слота и положением в цепи, заведённый `ADR-099` п. 2, этим срезом не пересобирается:
`ADR-040` поправка 4 требует, чтобы набор файлов ревизий пина отката лежал внутри набора
нынешнего пина.

Чем занимается этот срез и чем **не** занимается: в `§4.3` четыре отношения каталога. Здесь
заводятся два — `instruments` и `instrument_snapshots`, — и у обоих в этом же срезе есть носитель
строк (`packages/storage/instrument_store.py`, `packages/storage/instrument_snapshot_store.py`).
`trading_schedules` и `instrument_trading_status` не заводятся: отношение без носителя строк
означало бы второй, не сверяемый ничем способ писать в него, поэтому они идут своим срезом
(`R2b`, `ADR-107` п. 10). `watchlist` — страница `§9.3` п. 18 (`T-208`), к каталогу отношения
не относятся.

Что здесь закрыто и чем именно:

- **ряда каталога без опознавателя быть не может** — `NOT NULL` и шесть охран
  `ck_instruments_<колонка>_not_blank` (`uid`, `ticker`, `class_code`, `instrument_type`,
  `exchange`, `real_exchange`), собранные из одного кортежа
  `INSTRUMENT_NOT_BLANK_COLUMNS`. `ticker`/`class_code`/`instrument_type`/`exchange` —
  измеримые признаки whitelist допуска (`docs/tz/01 §1.4`), и пустое написание для них неотлично
  от «значения нет»: база обязана отвергать его независимо от того, кто пишет (`ADR-107` п. 3).
  Состав кортежа сверяется с закрытым перечнем форм слоя (`CARD_FIELD_KINDS`: поля формы `text`)
  контрактом `tests/contract/test_instrument_catalog_stores_contract.py` — второго перечня
  обязательных колонок в схеме нет.
- **нулевой лотности и нулевого шага цены быть не может** — `ck_instruments_lot_positive` и
  `ck_instruments_min_price_increment_positive` дословно следуют `CHECK`-ам строки `§4.3`.
- **индекс по моменту подтверждения** — `ix_instruments_updated_at`: `REQ-instrument-catalog-02`
  предписывает обновление «раз в 6 ч» и запрещает использовать устаревшие
  `lot`/`min_price_increment` старше 24 ч; цикл обновления обязан находить протухшие ряды, а не
  перечитывать таблицу без индекса (`ADR-107` п. 5).
- **снимок карточки защищён от правки правами базы** — `instrument_snapshots` входит в
  `packages/storage/base.py:APPEND_ONLY_TABLES`, а `deploy/postgres/roles.sql` п. 2.1 и п. 4.4
  держат владельца схемы и отзыв `UPDATE`/`DELETE`/`TRUNCATE`/`REFERENCES`/`TRIGGER`. Строка
  снимка — доказательство того, какой была карточка в названный час
  (`REQ-instrument-catalog-03`: «чтобы расчёты бэктеста и разбора прошлых сделок были
  воспроизводимы»), и правка подменила бы прошлое молча (тот же приём, что `ADR-025` п. 6,
  `ADR-095` п. 6, `ADR-105` п. 8).
- **окно истории одного инструмента** — `ix_instrument_snapshots_uid_captured_at`: бэктест и
  разбор прошлых сделок читают историю по инструменту и периоду (`ADR-107` п. 6).

Отступления от эскиза `§4.3` записаны с основаниями (`ADR-107` п. 4; приём перечня отступлений
`ADR-051` п. 4 и `ADR-099` п. 4):

1. **`lot` и `min_price_increment` — без `NOT NULL`** при сохранённых `CHECK (>0)`. `§4.3` пишет
   `lot int not null check (lot>0)` и `min_price_increment numeric(20,8) not null check (>0)`.
   Основание: `REQ-instrument-catalog-01` («инструмент без этих данных — отказ») отказывает
   **заявке**, а не строке, и `R09` (`docs/tz/06 §6.1` п. 9) оценивает возраст подтверждения
   хранимой карточки с этими полями. Если бы неполная карточка не могла быть записана,
   `CATALOG_CARD_FIELDS_MISSING` и `CATALOG_METADATA_STALE_24H` было бы нечем построить на
   хранимом ряде, а `ADR-100` п. 3 назвал поля слоя законно отсутствующими ровно поэтому.
   `CHECK` сохранён: нулевой или отрицательный лот отказывает и база, и носитель.
2. **`liquidation` — колонки в `§4.3` нет**, а `docs/tz/03 §3.5` называет её обязательным
   токеном карточки (`ADR-100` п. 8 назвал это расхождение и не «починил» его молча).
   Основание заводить колонку: карточка читается из `instruments`, и без колонки хранимый ряд не
   отвечал бы на вопрос `§3.5`; складывать значение в `instrument_snapshots.payload` нельзя —
   снимок это история для бэктеста (комментарий самой строки эскиза), а не текущее состояние.
   Проверка «`liquidation` есть в `§3.5` и нет в `§4.3`» заведена контрактом, чтобы расхождение
   осталось видимым после этого среза.
3. **`instruments.uid` — первичный ключ, суррогатного `id` нет**. `§4.3` пишет `uid text pk`
   дословно; прецедент — `candles` (`ADR-098` п. 2: ключ ряда естественный, потому что на него приходит
   вызывающий слой). Загрузчик каталога приходит инструментальным `uid` источника, а вторичный
   номер лишь позволи бы двум рядам описать один инструмент.
4. **`instrument_snapshots.id` — `uuid` выдаёт приложение**, а не `bigserial`. Основание — `§2.7`
   («`id` новых отношений выдаёт приложение, `uuid7`; колонок с `serial` в проекте нет») и
   прецеденты `credentials.id` (`ADR-051` п. 4), `history_jobs.id` (`ADR-099` п. 3),
   `risk_events.id` (`ADR-105` п. 4).
5. **`updated_at` и `captured_at` — без заводского `now()`**. У `users`/`credentials`/
   `history_jobs`/`risk_limits` `updated_at` держит `server_default now()`, и это осознанное
   отличие: здесь колонка называет **час подтверждения источника**
   (`REQ-instrument-catalog-02`: «без повторного подтверждения»), а не час записи в базу.
   Заводское `now()` подменило бы возраст подтверждения часом внесения строки, и `R09` начал бы
   пропускать заявки по данным, которые источник подтвердил давно (тот же разбор, что
   `ADR-105` п. 14 п. 10 про `risk_events.ts`).
6. **`instrument_snapshots.uid` — без внешнего ключа на `instruments`**. `§4.3` ссылки не
   объявляет, а история обязана переживать ряд каталога: инструмент снимают (`deleted_at`), а
   карточки прошлых лет остаются нужны для бэктеста. Внешний ключ с `ON DELETE RESTRICT`
   запретил бы любое удаление ряда каталога, не спросив, зачем оно (прецедент границы —
   `ADR-051` п. 5 про `REFERENCES`).

Правил записи в схеме нет намеренно: порядок замены ряда, отказ стереть момент подтверждения и
отказ принять подтверждение старше хранимого держит носитель
`packages/storage/instrument_store.py` предикатом `ON CONFLICT … DO UPDATE … WHERE`, собранным
одной функцией (`ADR-098` п. 5, `ADR-105` п. 5). Форма `payload jsonb` тоже замкнута носителем:
`jsonb` принимает любой JSON, а правила ключей и родов значений общие с политикой журнала
(`ADR-107` п. 7).

Ревизия обязана остаться **только добавляющей** (`ADR-040`, `scripts/update_window.py`):
операционный набор — `create_table`, `create_index`, `create_check_constraint`, а `downgrade()`
снимает охранные `CHECK`, индексы и отношения целиком; откат по digest законен, репер базы не
понижается (`ADR-040` поправка 5). Прав роли приложения задаёт `deploy/postgres/roles.sql` п. 3.5
(ряд каталога — полный DML) и п. 4.4 (снимок — append-only), а не эта ревизия;
`instrument_snapshots` входит в `APPEND_ONLY_TABLES` (`packages/storage/base.py`),
`instruments` — нет (`ADR-107` п. 8). Разворот `0015` на площадке — окно за заказчиком
(`ADR-040`, `docs/runbook/deploy.md`).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0015"
down_revision = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "instruments",
        sa.Column(
            "uid",
            sa.Text(),
            nullable=False,
            comment=(
                "Инструментальный идентификатор (`uid text pk` из `§4.3`). Значение приносит "
                "источник; первичный ключ держит и «ряда два нет», и вопрос, на какой `uid` "
                "отвечает карточка (`ADR-100` п. 6). Суррогатного `id` нет — названное "
                "соответствие эскизу (прецедент `candles`, `ADR-098` п. 2)."
            ),
        ),
        sa.Column(
            "figi",
            sa.Text(),
            nullable=True,
            comment=(
                "FIGI (`figi text` из `§4.3`): `§3.5` требует поддерживать его «только для "
                "обратной совместимости», поэтому пустое значение законно "
                "(`CARD_LEGACY_FIELDS` слоя)."
            ),
        ),
        sa.Column(
            "ticker",
            sa.Text(),
            nullable=False,
            comment=(
                "Тикер (`ticker text` из `§4.3`). Измеримый признак whitelist допуска "
                "(`docs/tz/01 §1.4`) и поле формы `text` слоя: пустое написание отвергают и "
                "база (`ck_instruments_ticker_not_blank`), и носитель."
            ),
        ),
        sa.Column(
            "class_code",
            sa.Text(),
            nullable=False,
            comment=(
                "Код класса торгов (`class_code text` из `§4.3`). Признак whitelist допуска и "
                "поле формы `text` слоя."
            ),
        ),
        sa.Column(
            "name",
            sa.Text(),
            nullable=True,
            comment=(
                "Наименование инструмента (`name text` из `§4.3`) — роль «сведения» "
                "(`CARD_FIELD_ROLES`): на расчёт заявки и на допуск не влияет, пустое значение "
                "законно."
            ),
        ),
        sa.Column(
            "instrument_type",
            sa.Text(),
            nullable=False,
            comment=(
                "Род инструмента (`instrument_type text` из `§4.3`). Признак whitelist допуска "
                "и поле формы `text` слоя. Перечня родов в схеме нет намеренно: закрытый "
                "перечень держит слой источника данных, второй разошёлся бы с ним (`ADR-095` "
                "п. 3, `ADR-099` п. 4)."
            ),
        ),
        sa.Column(
            "exchange",
            sa.Text(),
            nullable=False,
            comment=(
                "Биржа (`exchange text` из `§4.3`). Признак whitelist допуска и поле формы "
                "`text` слоя; расписание торгов этого значения здесь не держится — "
                "`trading_schedules` относится к `R2b` (`ADR-107` п. 10)."
            ),
        ),
        sa.Column(
            "real_exchange",
            sa.Text(),
            nullable=False,
            comment=(
                "Реальная площадка торгов (`real_exchange text` из `§4.3`). `§3.5` пишет пару "
                "`exchange`/`real_exchange` одним токеном, но это две колонки эскиза и два поля "
                "слоя (`CARD_TZ35_TO_FIELD`)."
            ),
        ),
        sa.Column(
            "currency",
            sa.Text(),
            nullable=True,
            comment=(
                "Валюта расчётов (`currency text` из `§4.3`) — одно из трёх полей расчёта "
                "заявки (`R09`, `CARD_COMPUTATION_FIELDS`). Пустое значение законно и обязано "
                "быть сохранено: иначе вердикт `CATALOG_CARD_FIELDS_MISSING` было бы нечем "
                "построить на хранимом ряде."
            ),
        ),
        sa.Column(
            "lot",
            sa.Integer(),
            nullable=True,
            comment=(
                "Лотность (`lot int not null check (lot>0)` из `§4.3`). `CHECK` сохранён, "
                "`NOT NULL` снят — названное отступление с основанием `REQ-instrument-catalog-01` "
                "(`ADR-107` п. 4). Целое, не вещественное (`REQ-storage-02`)."
            ),
        ),
        sa.Column(
            "min_price_increment",
            sa.Numeric(20, 8),
            nullable=True,
            comment=(
                "Шаг цены (`min_price_increment numeric(20,8) not null check (>0)` из `§4.3`). "
                "Тот же сохранённый `CHECK` и снятый `NOT NULL`. Восемь знаков после запятой: "
                "стоимость шага при десяти знаках округлилась бы молча, поэтому границы "
                "разряда держит носитель (прецедент `ADR-098` п. 4)."
            ),
        ),
        sa.Column(
            "price",
            sa.Numeric(20, 8),
            nullable=True,
            comment=(
                "Актуальная цена (`price numeric(20,8)` из `§4.3`). `§3.5` пишет пару "
                "`first_price`/`price`; отдельной колонки `first_price` нет — названное "
                "расхождение (`CARD_TZ35_TOKENS_UNMODELED`, `ADR-100` п. 8), этим срезом оно не "
                "«починено»."
            ),
        ),
        sa.Column(
            "tradable",
            sa.Boolean(),
            nullable=True,
            comment=(
                "Признак торгуемости (`tradable bool` из `§4.3`) — роль «доступность». Пустое "
                "значение законно: допуск решает только по измеримому признаку, и «значения "
                "нет» в нём не превращается в «нельзя» (`ADR-100` п. 7)."
            ),
        ),
        sa.Column(
            "status",
            sa.Text(),
            nullable=True,
            comment=(
                "Торговый статус карточки (`status text` из `§4.3`; `§3.5` называет тот же "
                "домен именем `InstrumentStatus`). Домен замкнут слоем (`STATUS_TOKENS` — 14 "
                "токенов `§3.4`), а не схемой: второй перечень в DDL разошёлся бы с ним "
                "(`ADR-100` п. 4, приём `ADR-095` п. 3)."
            ),
        ),
        sa.Column(
            "sector",
            sa.Text(),
            nullable=True,
            comment=(
                "Сектор экономики (`sector text` из `§4.3`) — классификация, пустое значение "
                "законно."
            ),
        ),
        sa.Column(
            "country",
            sa.Text(),
            nullable=True,
            comment=(
                "Страна эмитента (`country text` из `§4.3`) — классификация, пустое значение "
                "законно."
            ),
        ),
        sa.Column(
            "liquidation",
            sa.Text(),
            nullable=True,
            comment=(
                "Расчётный режим (`liquidation`): обязательный токен карточки из `docs/tz/03 "
                "§3.5`, которого в эскизе `§4.3` нет — названное отступление с основанием "
                "(`ADR-100` п. 8, `ADR-107` п. 4)."
            ),
        ),
        sa.Column(
            "first_one_min_trading",
            postgresql.TIMESTAMP(timezone=True),
            nullable=True,
            comment=(
                "Момент первой минуты торгов (`first_one_min_trading` из `§4.3`) — сведение, "
                "пустое значение законно."
            ),
        ),
        sa.Column(
            "is_in_default_portfolio",
            sa.Boolean(),
            nullable=True,
            comment=(
                "Флаг базового портфеля (`is_in_default_portfolio bool` из `§4.3`) — сведение; "
                "пустое значение законно."
            ),
        ),
        sa.Column(
            "deleted_at",
            postgresql.TIMESTAMP(timezone=True),
            nullable=True,
            comment=(
                "Момент снятия инструмента (`deleted_at` из `§4.3`). Ряд при этом остаётся: "
                "снятие — состояние карточки, а не удаление строки, иначе история "
                "`instrument_snapshots` осталась бы без ряда, к которому относилась "
                "(`ADR-107` п. 6)."
            ),
        ),
        sa.Column(
            "updated_at",
            postgresql.TIMESTAMP(timezone=True),
            nullable=True,
            comment=(
                "Момент последнего подтверждения источника (`updated_at` из `§4.3`; слоем "
                "называется `confirmed_at` — `CARD_TZ43_TO_FIELD`). Заводского `now()` нет "
                "намеренно: возраст подтверждения считает `REQ-instrument-catalog-02`, а не час "
                "записи (`ADR-107` п. 4)."
            ),
        ),
        sa.PrimaryKeyConstraint("uid", name=op.f("pk_instruments")),
        sa.CheckConstraint("uid <> ''", name=op.f("ck_instruments_uid_not_blank")),
        sa.CheckConstraint("ticker <> ''", name=op.f("ck_instruments_ticker_not_blank")),
        sa.CheckConstraint(
            "class_code <> ''", name=op.f("ck_instruments_class_code_not_blank")
        ),
        sa.CheckConstraint(
            "instrument_type <> ''", name=op.f("ck_instruments_instrument_type_not_blank")
        ),
        sa.CheckConstraint("exchange <> ''", name=op.f("ck_instruments_exchange_not_blank")),
        sa.CheckConstraint(
            "real_exchange <> ''", name=op.f("ck_instruments_real_exchange_not_blank")
        ),
        sa.CheckConstraint("lot is null or lot > 0", name=op.f("ck_instruments_lot_positive")),
        sa.CheckConstraint(
            "min_price_increment is null or min_price_increment > 0",
            name=op.f("ck_instruments_min_price_increment_positive"),
        ),
    )
    op.create_index(
        op.f("ix_instruments_updated_at"), "instruments", ["updated_at"]
    )

    op.create_table(
        "instrument_snapshots",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            comment=(
                "Идентификатор строки (`id` из `§4.3`; в эскизе `bigserial`). Значение выдаёт "
                "приложение (`uuid7`, `§2.7`, прецеденты `credentials.id` — `ADR-051` п. 4, "
                "`history_jobs.id` — `ADR-099` п. 3, `risk_events.id` — `ADR-105` п. 4): "
                "колонок с `serial` в проекте нет — названное отступление (`ADR-107` п. 4)."
            ),
        ),
        sa.Column(
            "uid",
            sa.Text(),
            nullable=False,
            comment=(
                "Инструментальный идентификатор (`uid text` из `§4.3`). Внешнего ключа на "
                "`instruments` нет намеренно: `§4.3` ссылки не объявляет, а история обязана "
                "переживать снятый ряд каталога (`ADR-107` п. 6)."
            ),
        ),
        sa.Column(
            "captured_at",
            postgresql.TIMESTAMP(timezone=True),
            nullable=False,
            comment=(
                "Час, к которому относится снимок (`captured_at` из `§4.3`). Приносит источник; "
                "заводского `now()` нет: снимок обязан называть час карточки, а не час записи "
                "(`ADR-107` п. 4)."
            ),
        ),
        sa.Column(
            "payload",
            postgresql.JSONB(),
            nullable=False,
            comment=(
                "Содержимое карточки так, как его принёс источник (`payload jsonb` из `§4.3`). "
                "Форма замкнута носителем "
                "`packages/storage/instrument_snapshot_store.py`: JSON-совместимые значения, "
                "вещественных типов нет (`REQ-storage-02`), ключи не похожи на материал "
                "секрета — отказ общий с политикой журнала (`ADR-107` п. 7)."
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_instrument_snapshots")),
        sa.CheckConstraint(
            "uid <> ''", name=op.f("ck_instrument_snapshots_uid_not_blank")
        ),
    )
    op.create_index(
        op.f("ix_instrument_snapshots_uid_captured_at"),
        "instrument_snapshots",
        ["uid", "captured_at"],
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_instrument_snapshots_uid_captured_at"), table_name="instrument_snapshots")
    op.drop_constraint(op.f("ck_instrument_snapshots_uid_not_blank"), "instrument_snapshots")
    op.drop_table("instrument_snapshots")
    op.drop_index(op.f("ix_instruments_updated_at"), table_name="instruments")
    op.drop_constraint(
        op.f("ck_instruments_min_price_increment_positive"), "instruments"
    )
    op.drop_constraint(op.f("ck_instruments_lot_positive"), "instruments")
    op.drop_constraint(op.f("ck_instruments_real_exchange_not_blank"), "instruments")
    op.drop_constraint(op.f("ck_instruments_exchange_not_blank"), "instruments")
    op.drop_constraint(op.f("ck_instruments_instrument_type_not_blank"), "instruments")
    op.drop_constraint(op.f("ck_instruments_class_code_not_blank"), "instruments")
    op.drop_constraint(op.f("ck_instruments_ticker_not_blank"), "instruments")
    op.drop_constraint(op.f("ck_instruments_uid_not_blank"), "instruments")
    op.drop_table("instruments")
