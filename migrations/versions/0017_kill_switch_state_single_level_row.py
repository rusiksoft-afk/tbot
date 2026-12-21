"""Рубильник `§6.3` становится одной строкой базы с уровнем: `check (id=1)` держит единственность,
домен уровня — перечень слоя, а включённый рубильник обязан назвать причину, автора и момент.

Задача `T-304`, срез `R2`. Основание —
`docs/adr/ADR-127-kill-switch-single-row-carrier-level-column-and-journal-linked-writer-gate.md`
(уровень вносит ответ заказчика `carrier_with_level` ask
`7061fd95-58db-4a11-aa7c-5f7ed8a3dc73` по позиции `docs/HANDOFF.md §4` п. 40; модуль слоя —
`ADR-126`).

Слот `0017` — следующий свободный после головы `0016` (`ADR-114` п. 2). Разрешение заказчика от
2026-12-10 (ask `6a1fb57e-cdd0-43ae-a3dd-987ab7be8bd5`, ответ `take_0011`) открыл этим задачам
«следующий свободный слот и далее»; брони `0009`/`0010` (`ADR-051`) не сняты: контракт по-прежнему
отвергает эти числа и отношения `credential_accounts`/`token_expiry_reminders`.

Что здесь закрыто и чем именно:

- **строка рубильника ровно одна** — `ck_kill_switch_state_id_one` (`check (id = 1)`) из эскиза
  `§4.8`: «состояние рубильника» не может описываться двумя строками, и вторая строка обязана
  отказывать базой, а не договорённостью вызывающего слоя (`ADR-127` п. 2);
- **уровень несёт колонка, а не слово слоя** — `level text NOT NULL` с доменом
  `ck_kill_switch_state_level_domain` по трём написаниям `§6.3` («глобальный»,
  «пользовательский», «автоматический» — того же порядка, что кортеж `KILL_SWITCH_LEVELS` слоя
  `packages/risk_gate/killswitch.py`; сверку текста ревизии с кортежем слоя держит контракт
  `tests/contract/test_kill_switch_carrier_contract.py`, потому что опубликованная ревизия не
  пересобирается (`ADR-022`), а второй перечень уровней в DDL разошёлся бы со слоем — приём
  `ck_risk_events_severity`, `ADR-105` п. 6). Эскиз `§4.8` колонки не имеет: это **названное
  отступление**, принятое ответом заказчика `carrier_with_level`, и левая колонка `§4.8`
  остаётся неотредактированной до поправки ТЗ заказчиком (прецедент `keep_named_48`, `ADR-105`
  п. 14);
- **включённый рубильник не бывает без доказательства** —
  `ck_kill_switch_state_engaged_has_evidence`: при `engaged` непусты и `reason` (`§6.3`
  «с указанием причины»), и `engaged_by` с `engaged_at` («кто» и «когда»). Та же форма держится
  слоем `model.KillSwitchRow` **до** обращения к базе — два независимых счёта одного
  утверждения (приём `ck_history_jobs_finished_has_progress`, `ADR-099` п. 5);
- **пара снятия либо вместе, либо никак** — `ck_kill_switch_state_release_pair`
  (`(released_by IS NULL) = (released_at IS NULL)`): половину «один без другого» называет слоем
  `RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE` (`§4.8` держит обе колонки снятия).

Названные отступления и решения:

1. **у отношения нет `id uuid`/`uuid7`**: эскиз `§4.8` называет `id int pk check (id=1)`, и
   единственный ряд не нуждается в идентификаторе от приложения — прецедент `history_jobs`
   (`ADR-099` п. 3) здесь не повторяется намеренно, потому что у того отношения натуральный
   ключ четырёх колонок, а у этого ключ и есть проверка единственности;
2. **заводского значения нет ни у одной колонки** (ни `now()`, ни `false`): рубильник включают
   и снимают решением с моментом, который выставило приложение (`§2.7`, приём `confirmed_at`
   `ADR-114`); ряда может просто не быть — и тогда слой называет состояние «не измерено» словом
   `RISK_KILL_SWITCH_ROW_MISSING`, а не «разрешено» (`ADR-126`);
3. **внешних ключей нет намеренно**: `engaged_by`/`released_by` — тексты из `§4.8` (шире, чем
   только учётные записи: рубильник включает и автоматический уровень, у которого нет
   учётной записи), а ссылка на `users` запретили бы эти два уровня (`ADR-127` п. 5); связка с
   учётной записью держится **журналом**: строка `risk.kill_switch_changed` (`AUDIT_ACTIONS`,
   уже заведена) несёт `actor` — идентификатор вошедшего, и писатель ряда сверяет текстовую
   колонку с логином этого актора (`ADR-127` п. 5);
4. **индексов нет**: таблица держит один ряд, и чтение по первичному ключу — единственное
   обращение; второй индекс над одним рядом — вторая стоимость без второй гарантии (приём
   `ADR-114` п. 6).

Downgrade снимает единственную созданную таблицу: вместе с ней уходят первичный ключ и четыре
`CHECK`; индексных и внешних объектов удалять нечего (тот же порядок, что у `credentials` в
`0008`). Разворот `0017` на площадке — тем же будущим окном, что `0012`/`0013`/`0011`/`0014`/
`0015`/`0016` (ask `35ee9803-0c45-40cc-9d79-87573a2228f3`).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "kill_switch_state",
        sa.Column(
            "id",
            sa.Integer(),
            autoincrement=False,
            nullable=False,
            comment=(
                "Единственный идентификатор `id int pk check (id = 1)` из эскиза `§4.8`: строка "
                "рубильника одна, вторую строку база отвергает (`ck_kill_switch_state_id_one`) — "
                "«состояние рубильника» не бывает двух (`ADR-127` п. 2). `uuid7` не заведён "
                "намеренно: у этого отношения ключ и есть проверка единственности."
            ),
        ),
        sa.Column(
            "engaged",
            sa.Boolean(),
            nullable=False,
            comment=(
                "Рубильник включён (`engaged boolean NOT NULL` из `§4.8`). «Блокировано» — только "
                "это значение при строке; отсутствия строки слой называет «не измерено» словом "
                "`RISK_KILL_SWITCH_ROW_MISSING`, а не «разрешено» (`§6.3`, `ADR-126`)."
            ),
        ),
        sa.Column(
            "level",
            sa.Text(),
            nullable=False,
            comment=(
                "Уровень, на котором рубильник включён (или стоял до снятия): `§6.3` называет три "
                "уровня и ручное снятие каждого; колонку вводит ответ заказчика `carrier_with_level` "
                "(ask `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`, позиция `docs/HANDOFF.md §4` п. 40). "
                "Домен — три написания того же порядка, что кортеж `KILL_SWITCH_LEVELS` слоя "
                "`packages/risk_gate/killswitch.py`; второго перечня уровней нет (`ADR-127` п. 2)."
            ),
        ),
        sa.Column(
            "reason",
            sa.Text(),
            nullable=True,
            comment=(
                "Причина включения (`reason text` из `§4.8`; `§6.3` «с указанием причины»). "
                "Включённому ряду непустое значение обязано охраной "
                "`ck_kill_switch_state_engaged_has_evidence`; снятому ряду причина сохраняется — "
                "она отвечает, почему рубильник вообще подняли (`ADR-127` п. 4)."
            ),
        ),
        sa.Column(
            "engaged_by",
            sa.Text(),
            nullable=True,
            comment=(
                "Кто включил (`engaged_by text` из `§4.8`). Внешнего ключа на `users` нет "
                "намеренно: рубильник включает и автоматический уровень без учётной записи "
                "(`§6.3`), а связь с учётной записью держит журнал "
                "`risk.kill_switch_changed` с `actor` (`ADR-127` п. 5)."
            ),
        ),
        sa.Column(
            "engaged_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment=(
                "Момент включения (`engaged_at timestamptz` из `§4.8`); выставляет приложение, "
                "заводского `now()` нет (`§2.7`, приём `ADR-114` п. 2)."
            ),
        ),
        sa.Column(
            "released_by",
            sa.Text(),
            nullable=True,
            comment=(
                "Кто снял (`released_by text` из `§4.8`; `§6.3`: отключение только вручную). "
                "Пара с `released_at` держится охраной `ck_kill_switch_state_release_pair`."
            ),
        ),
        sa.Column(
            "released_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment=(
                "Момент снятия (`released_at timestamptz` из `§4.8`); выставляет приложение, "
                "заводского `now()` нет."
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_kill_switch_state")),
        sa.CheckConstraint("id = 1", name=op.f("ck_kill_switch_state_id_one")),
        sa.CheckConstraint(
            "level IN ('глобальный', 'пользовательский', 'автоматический')",
            name=op.f("ck_kill_switch_state_level_domain"),
        ),
        sa.CheckConstraint(
            "engaged IS NOT TRUE OR "
            "(reason IS NOT NULL AND reason <> '' AND engaged_by IS NOT NULL "
            "AND engaged_by <> '' AND engaged_at IS NOT NULL)",
            name=op.f("ck_kill_switch_state_engaged_has_evidence"),
        ),
        sa.CheckConstraint(
            "(released_by IS NULL) = (released_at IS NULL)",
            name=op.f("ck_kill_switch_state_release_pair"),
        ),
        comment=(
            "Одна строка рубильника `§6.3` (задача `T-304` срез `R2`, `ADR-127`, ревизия `0017`). "
            "Строка ровно одна (`check (id = 1)`), уровень несёт колонка `level` (ответ заказчика "
            "`carrier_with_level`), включённый рубильник обязан назвать причину, автора и момент, а "
            "пара снятия держится вместе; отсутствия строки слой не путает с «разрешено»."
        ),
    )


def downgrade() -> None:
    # Единственный создаваемый объект — таблица: `drop_table` снимает и первичный ключ, и четыре
    # `CHECK`. Индексов и внешних ключей у отношения нет (см. docstring), поэтому перед снятием
    # таблицы удалять нечего, а явных `DROP CONSTRAINT` здесь нет: ограничения созданы внутри
    # `CREATE TABLE` (тот же порядок, что у `credentials` в `0008`).
    op.drop_table("kill_switch_state")
