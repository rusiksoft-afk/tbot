"""Носитель единственной строки рубильника `§6.3`: ряд несёт уровень, а включение и снятие
порождаются строкой журнала `risk.kill_switch_changed` одним вызовом глагола.

Задача `T-304`, срез `R2`. Основание —
`docs/adr/ADR-127-kill-switch-single-row-carrier-level-column-and-journal-linked-writer-gate.md`
(модуль проверок и вердиктов — `ADR-126`; уровень ряда введён ответом заказчика
`carrier_with_level`, ask `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`, позиция
`docs/HANDOFF.md §4` п. 40).

Отношение — `kill_switch_state` (ревизия `0017`, `ADR-127` п. 2; имена охран —
`packages/storage/kill_switch_names.py`, `ADR-127` п. 10). Его правила держат **база и слой
вместе**, двумя независимыми счётами одного утверждения:

- **строка ровно одна** — `ck_kill_switch_state_id_one` (`check (id = 1)`): второй ряд отказывает
  базой до всякого слоя (приём `uq_risk_limits_scope_ref_id_key`, `ADR-105` п. 6);
- **уровень несёт колонка** — домен `ck_kill_switch_state_level_domain` выведен из кортежей
  `model.KILL_SWITCH_LEVELS`; второго перечня уровней нет, а отказ уровня, неизвестного списку
  слоя, называется именем `RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN` и в точке записи, и в точке чтения
  (`ADR-127` п. 3);
- **включённый рубильник обязан назвать причину, автора и момент** —
  `ck_kill_switch_state_engaged_has_evidence` в базе и `model.KillSwitchRow` до записи; слово
  носителя для половины базы — `KILL_SWITCH_ROW_EVIDENCE_MISSING`, а слой называет ту же форму
  `RISK_ROW_KILL_SWITCH_FORM` — два разных слова у двух половин одной гарантии не путаются, и оба
  заперты реестрами гейта (`ADR-127` п. 8);
- **пара снятия либо вместе, либо никак** — `ck_kill_switch_state_release_pair` в базе и
  `RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE` в слое.

Порядок глаголов (`ADR-127` п. 5, приём `ADR-114` п. 5 и находка `ADR-105` п. 5.1):

1. аргументы проверены слоем **до** всякого обращения к базе (`KILL_SWITCH_ARG_ENGAGEMENT_FORM`,
   `KILL_SWITCH_ARG_DISCHARGE_FORM`, `KILL_SWITCH_ARG_ACCOUNT_FORM`; момент —
   `require_argument_moment`);
2. учётная запись актора прочитана из `users` (`KILL_SWITCH_ACCOUNT_UNKNOWN`), а текстовая
   колонка глагола обязана называть того же вошедшего, чей идентификатор пойдёт в `actor`
   журнала: расхождение логина — `KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED` (`ADR-127` п. 5);
3. **счёт до снят значениями, а не объектом**: ряд перечитан и развёрнут в кортеж семи колонок
   **до** оператора — `populate_existing` при перечитке после оператора обновляет тот же объект
   identity map, и сохранённый объект после оператора был бы уже счётом после (ровно этот дефект
   переживал оффлайн в `ADR-105` п. 5.1);
4. переход решает **слой**: `killswitch.kill_switch_row_engaged` / `kill_switch_row_released` —
   повтор включённого уровня отказывает словом слоя `RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED`,
   снятие невключённого — словом `RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED` (отсутствие строки —
   словом `RISK_KILL_SWITCH_ROW_MISSING`: «не измерено» не равно «включено», `ADR-126`);
5. строка журнала `risk.kill_switch_changed` — **один вызов** `append_audit_record` до оператора
   записи: без строки журнала ряд не публикуется, и это называется словом
   `KILL_SWITCH_JOURNAL_NOT_LINKED`, а не молчанием (приём `ADR-114` п. 5); `at` журнала,
   `engaged_at`/`released_at` ряда — один момент (эскиз `§4.8` держит обе пары, приём
   `ADR-114` п. 2);
6. один оператор `INSERT … ON CONFLICT (id) DO UPDATE` с предикатом перехода в `WHERE`
   (`engaged IS NOT TRUE` для включения, `engaged IS TRUE` для снятия): гонка двух включений
   доходит до базы вторым счётом, и проигравший получает **ноль строк** оператора — это
   называется словом `KILL_SWITCH_WRITE_COUNT_DIVERGED`, а не тихим «опубликован» (гонка
   «счёт до / оператор», оставшаяся точкой 274 у `ADR-114`, здесь закрыта предикатом перехода:
   ряд не перезаписывается чужим включением — `ADR-127` п. 5);
7. перечитка строки с `populate_existing` (счёт после): отсутствие строки —
   `KILL_SWITCH_ROW_VANISHED`, расхождение семи колонок тела — `KILL_SWITCH_BODY_DIVERGED`
   (`ADR-105` п. 6).

Чтение: `kill_switch_state_row` — строка или `None`; отсутствие ряда — не «разрешено»: слово
слоя `RISK_KILL_SWITCH_ROW_MISSING` (`ADR-126`). Разбор прочитанной строки держит **половину
чтения**: неизвестный перечню уровень в ряду, который база приняла законным до поправки домена
(репер базы прежний при новой голове кода), называется формой `KILL_SWITCH_ROW_FORM` со словом
слоя `RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN` — «база приняла» не значит «слой обязан молчать»
(прецедент `ADR-105` п. 13).

Носитель **не** открывает транзакцию и не выполняет `commit`: фиксацию держит вызывающий слой
(приём `ADR-116` п. 5: `commit()` сразу за вызовом глагола при исходе «опубликовано» — воля
вызывающего). Снятию рубильника **не** заводится второе имя `§8.7`: `§6.3` не называет отдельного
события отключения, и оба глагола пишут одно имя `risk.kill_switch_changed` с переходом в
`details.action` (`ADR-127` п. 5).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Final
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import Insert
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from sqlalchemy.sql.dml import ReturningInsert

from packages.identity.audit import AuditRecord
from packages.risk_gate.killswitch import (
    RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED as KILL_SWITCH_LAYER_LEVEL_ALREADY_ENGAGED,
)
from packages.risk_gate.killswitch import (
    RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED as KILL_SWITCH_LAYER_LEVEL_NOT_ENGAGED,
)
from packages.risk_gate.killswitch import (
    RISK_KILL_SWITCH_LEVEL_UNKNOWN as KILL_SWITCH_LAYER_LEVEL_UNKNOWN,
)
from packages.risk_gate.killswitch import (
    RISK_KILL_SWITCH_ROW_FORM as KILL_SWITCH_LAYER_ROW_FORM,
)
from packages.risk_gate.killswitch import (
    RISK_KILL_SWITCH_ROW_MISSING as KILL_SWITCH_LAYER_ROW_MISSING,
)
from packages.risk_gate.killswitch import (
    KillSwitchDischarge,
    KillSwitchEngagement,
    kill_switch_row_engaged,
    kill_switch_row_released,
)
from packages.risk_gate.model import (
    RISK_ROW_KILL_SWITCH_ID,
    RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN,
    RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE,
    KillSwitchRow,
    RiskDataError,
    require_argument_moment,
)
from packages.storage.audit_store import append_audit_record
from packages.storage.kill_switch_names import (
    KILL_SWITCH_ACTION_ENGAGE,
    KILL_SWITCH_ACTION_RELEASE,
    KILL_SWITCH_EVIDENCE_CHECK_NAME,
    KILL_SWITCH_GUARD_NAMES,
    KILL_SWITCH_ID_CHECK_NAME,
    KILL_SWITCH_JOURNAL_ACTION,
    KILL_SWITCH_LEVEL_DOMAIN_CHECK_NAME,
    KILL_SWITCH_LEVEL_UNIQUE_ID,
    KILL_SWITCH_RELEASE_PAIR_CHECK_NAME,
    KILL_SWITCH_STATE_RELATION_NAME,
)
from packages.storage.models import KillSwitchState, User

__all__ = [
    "CONSTRAINT_SQLSTATES",
    "KILL_SWITCH_ACCOUNT_FORM_WORDS",
    "KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED",
    "KILL_SWITCH_ACCOUNT_UNKNOWN",
    "KILL_SWITCH_ARG_ACCOUNT_FORM",
    "KILL_SWITCH_ARG_DISCHARGE_FORM",
    "KILL_SWITCH_ARG_ENGAGEMENT_FORM",
    "KILL_SWITCH_BODY_COLUMNS",
    "KILL_SWITCH_BODY_DIVERGED",
    "KILL_SWITCH_CONSTRAINT_UNRECOGNIZED",
    "KILL_SWITCH_ENGAGEMENT_PUBLISHED",
    "KILL_SWITCH_ENGAGE_PREDICATE_TEXT",
    "KILL_SWITCH_GUARD_WORD_BY_NAME",
    "KILL_SWITCH_JOURNAL_NOT_LINKED",
    "KILL_SWITCH_JOURNAL_TRANSITIONS",
    "KILL_SWITCH_READ_FAILED",
    "KILL_SWITCH_RELEASE_PREDICATE_TEXT",
    "KILL_SWITCH_RELEASE_PUBLISHED",
    "KILL_SWITCH_ROW_EVIDENCE_MISSING",
    "KILL_SWITCH_ROW_VANISHED",
    "KILL_SWITCH_STATE_VERDICTS",
    "KILL_SWITCH_STORE_LAYER_WORDS",
    "KILL_SWITCH_STORE_OWN_REFUSALS",
    "KILL_SWITCH_WRITE_COUNT_DIVERGED",
    "KILL_SWITCH_WRITE_FAILED",
    "KillSwitchStateWrite",
    "KillSwitchStoreDataError",
    "KillSwitchStoreSetupError",
    "engage_kill_switch_state",
    "engage_state_statement",
    "kill_switch_state_row",
    "release_kill_switch_state",
    "release_state_statement",
]

# --- коды состояний базы, которые бывают у наших охран -----------------------------------------

SQLSTATE_UNIQUE_VIOLATION: Final = "23505"
SQLSTATE_CHECK_VIOLATION: Final = "23514"
SQLSTATE_NOT_NULL_VIOLATION: Final = "23502"
SQLSTATE_REFERRAL_VIOLATION: Final = "23503"

#: Коды, при которых нарушение обязано называться именем ограничения из закрытого перечня
#: `KILL_SWITCH_GUARD_NAMES` (приём `ADR-105` п. 6 и `ADR-114` п. 4).
CONSTRAINT_SQLSTATES: Final[frozenset[str]] = frozenset(
    {
        SQLSTATE_UNIQUE_VIOLATION,
        SQLSTATE_CHECK_VIOLATION,
        SQLSTATE_NOT_NULL_VIOLATION,
        SQLSTATE_REFERRAL_VIOLATION,
    }
)

# --- слова отказа носителя: значение обязано равняться имени ----------------------------------

#: Аргумент глагола включения — не `KillSwitchEngagement` слоя. Отказ обращения до всякой базы.
KILL_SWITCH_ARG_ENGAGEMENT_FORM: Final = "KILL_SWITCH_ARG_ENGAGEMENT_FORM"
#: Аргумент глагола снятия — не `KillSwitchDischarge` слоя.
KILL_SWITCH_ARG_DISCHARGE_FORM: Final = "KILL_SWITCH_ARG_DISCHARGE_FORM"
#: Аргумент актора — не `UUID`. Отказ обращения: `actor` журнала обязан быть идентификатором.
KILL_SWITCH_ARG_ACCOUNT_FORM: Final = "KILL_SWITCH_ARG_ACCOUNT_FORM"
#: Учётной записи актора нет в `users`: журнал сослался бы на несуществующего вошедшего.
KILL_SWITCH_ACCOUNT_UNKNOWN: Final = "KILL_SWITCH_ACCOUNT_UNKNOWN"
#: Текстовая колонка глагола (`engagement.actor`) разошлась с логином учётной записи актора.
#: Держателя одного имени — колонка `engaged_by`/`released_by` ряда и `actor` строки журнала —
#: обязана называть одного и того же вошедшего (`ADR-127` п. 5).
KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED: Final = "KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED"
#: После оператора строка не читается: её сняли между оператором и перечиткой.
KILL_SWITCH_ROW_VANISHED: Final = "KILL_SWITCH_ROW_VANISHED"
#: Оператор вернул ноль или больше одной строки: предикат перехода не пропустил запись
#: (гонка включения/снятия) или строка исчезла — оператор обязан трогать ровно одну строку.
KILL_SWITCH_WRITE_COUNT_DIVERGED: Final = "KILL_SWITCH_WRITE_COUNT_DIVERGED"
#: Перечитанное тело ряда разошлось с рядом, который писал слой (семь колонок).
KILL_SWITCH_BODY_DIVERGED: Final = "KILL_SWITCH_BODY_DIVERGED"
#: Номер строки журнала не положителен: пара «ряд ↔ событие» разорвана (приём
#: `CLOSURE_JOURNAL_NOT_LINKED`, `ADR-114` п. 5).
KILL_SWITCH_JOURNAL_NOT_LINKED: Final = "KILL_SWITCH_JOURNAL_NOT_LINKED"
#: Нарушение базы названо, но его имя вне закрытого перечня охран отношения.
KILL_SWITCH_CONSTRAINT_UNRECOGNIZED: Final = "KILL_SWITCH_CONSTRAINT_UNRECOGNIZED"
#: Отказ базы вне перечня имён охран (чужое ограничение, чужой код состояния).
KILL_SWITCH_WRITE_FAILED: Final = "KILL_SWITCH_WRITE_FAILED"
#: Отказ базы при чтении строки или актора — дефект обращения, а не дефект ряда.
KILL_SWITCH_READ_FAILED: Final = "KILL_SWITCH_READ_FAILED"
#: База приняла включённый ряд без причины, автора или момента (охрана схемы не сработала —
#: репер базы прежний при новой голове кода). Слоевское слово той же формы —
#: `RISK_ROW_KILL_SWITCH_FORM`; два слова у двух половин одной гарантии не склеены намеренно
#: (`ADR-127` п. 8).
KILL_SWITCH_ROW_EVIDENCE_MISSING: Final = "KILL_SWITCH_ROW_EVIDENCE_MISSING"

# --- закрытые перечни ---------------------------------------------------------------

#: Оператор включения меняет строку, только пока рубильник **не** включён: гонка двух
#: включений доходит до базы вторым счётом, а не перезаписью (`ADR-127` п. 5). Текст печатает
#: и живой файл (сверка текста оператора), и гейт (сверка предиката с носителем).
#: Колонка **квалифицирована именем отношения**: в `ON CONFLICT DO UPDATE … WHERE` в зоне
#: видимости стоят и целевая таблица, и `excluded`, и голое `engaged IS NOT TRUE` база
#: отвергает `42702 column reference "engaged" is ambiguous` — находка первого живого прогона
#: `ADR-127` п. 12; в `packages/storage/candles.py` предикат тоже квалифицирован именем
#: таблицы (прецедент `ADR-098` п. 15 «один текст у оффлайна и исполнителя»). Голое написание
#: запрещено закрытым перечнем запрещённых форм гейта.
KILL_SWITCH_ENGAGE_PREDICATE_TEXT: Final = f"{KILL_SWITCH_STATE_RELATION_NAME}.engaged IS NOT TRUE"

#: Оператор снятия меняет строку, только пока рубильник включён.
KILL_SWITCH_RELEASE_PREDICATE_TEXT: Final = f"{KILL_SWITCH_STATE_RELATION_NAME}.engaged IS TRUE"

#: Колонок тела ровно семь — табличная половина эскиза `§4.8` без `id`: сверка «счёт до /
#: счёт после» идёт по этому кортежу, а не по отдельному полю, и тот же кортеж собирает `SET`
#: (приём `ADR-098` п. 15: оператор и оффлайн видят один набор колонок).
KILL_SWITCH_BODY_COLUMNS: Final = (
    "engaged",
    "level",
    "reason",
    "engaged_by",
    "engaged_at",
    "released_by",
    "released_at",
)

#: Вердиктов глаголов ровно два, третьего исхода у носителя нет: повтор уровня отказывает
#: словом **слоя** до обращения к базе (`KILL_SWITCH_LAYER_LEVEL_ALREADY_ENGAGED` для
#: включения, `KILL_SWITCH_LAYER_LEVEL_NOT_ENGAGED` для снятия) — у носителя нет права решать,
#: что такое повтор (приём `ADR-114` п. 4: три исхода закрыты перечнем, а не флагом).
KILL_SWITCH_ENGAGEMENT_PUBLISHED: Final = "engaged_published"
KILL_SWITCH_RELEASE_PUBLISHED: Final = "release_published"
KILL_SWITCH_STATE_VERDICTS: Final = (
    KILL_SWITCH_ENGAGEMENT_PUBLISHED,
    KILL_SWITCH_RELEASE_PUBLISHED,
)

#: Два перехода пишут **одну** строку журнала `risk.kill_switch_changed` (`AUDIT_ACTIONS`,
#: `packages/identity/audit.py`): `§6.3` не называет отдельного события отключения, и второго
#: имени `§8.7` срез не заводит (`ADR-127` п. 5). Отображение замкнуто: ключ — ключ глагола,
#: значение — пара (`details.action`, вердикт носителя); состав запирает гейт.
KILL_SWITCH_JOURNAL_TRANSITIONS: Final[Mapping[str, tuple[str, str]]] = MappingProxyType(
    {
        "engage": (KILL_SWITCH_ACTION_ENGAGE, KILL_SWITCH_ENGAGEMENT_PUBLISHED),
        "release": (KILL_SWITCH_ACTION_RELEASE, KILL_SWITCH_RELEASE_PUBLISHED),
    }
)

#: Имена четырёх охран отношения → слова отказа, которыми носитель называет их нарушение.
#: Перечень закрыт знаком `keys()` и заперт пробами: снятие пары «имя → слово» красит гейт, а
#: не ослабляет разбор (приём `ADR-114` п. 4, `CLOSURE_GUARD_NAMES`).
KILL_SWITCH_GUARD_WORD_BY_NAME: Final[Mapping[str, str]] = MappingProxyType(
    {
        KILL_SWITCH_ID_CHECK_NAME: RISK_ROW_KILL_SWITCH_ID,
        KILL_SWITCH_LEVEL_DOMAIN_CHECK_NAME: RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN,
        KILL_SWITCH_EVIDENCE_CHECK_NAME: KILL_SWITCH_ROW_EVIDENCE_MISSING,
        KILL_SWITCH_RELEASE_PAIR_CHECK_NAME: RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE,
    }
)

#: Слова, которыми носитель **переиспользует** слой, а не заводит свои: охрана ряда, переходы
#: слоя и половина чтения. Третьего способа назвать тот же дефект у носителя нет (приём
#: `ADR-114` п. 4; закрытость сверяет гейт составом, а не числом).
KILL_SWITCH_STORE_LAYER_WORDS: Final = (
    RISK_ROW_KILL_SWITCH_ID,
    RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN,
    RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE,
    KILL_SWITCH_LAYER_ROW_FORM,
    KILL_SWITCH_LAYER_ROW_MISSING,
    KILL_SWITCH_LAYER_LEVEL_UNKNOWN,
    KILL_SWITCH_LAYER_LEVEL_ALREADY_ENGAGED,
    KILL_SWITCH_LAYER_LEVEL_NOT_ENGAGED,
)

#: Собственные слова отказа носителя — замкнутый перечень; пересечение со словами слоя пусто
#: (разные префиксы), и это держит проверка (`ADR-127` п. 8).
KILL_SWITCH_STORE_OWN_REFUSALS: Final = (
    KILL_SWITCH_ARG_ENGAGEMENT_FORM,
    KILL_SWITCH_ARG_DISCHARGE_FORM,
    KILL_SWITCH_ARG_ACCOUNT_FORM,
    KILL_SWITCH_ACCOUNT_UNKNOWN,
    KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED,
    KILL_SWITCH_ROW_VANISHED,
    KILL_SWITCH_WRITE_COUNT_DIVERGED,
    KILL_SWITCH_BODY_DIVERGED,
    KILL_SWITCH_JOURNAL_NOT_LINKED,
    KILL_SWITCH_CONSTRAINT_UNRECOGNIZED,
    KILL_SWITCH_WRITE_FAILED,
    KILL_SWITCH_READ_FAILED,
    KILL_SWITCH_ROW_EVIDENCE_MISSING,
)

#: Отказов актора ровно три: форма идентификатора, отсутствие записи, расхождение логина
#: (половина п. 5 оформления: «один глагол — один актор» держится словами, а не молчанием).
KILL_SWITCH_ACCOUNT_FORM_WORDS: Final = (
    KILL_SWITCH_ARG_ACCOUNT_FORM,
    KILL_SWITCH_ACCOUNT_UNKNOWN,
    KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED,
)

# --- род отказов: ровно два класса (приём `ADR-100`/`ADR-101`, `ADR-114` п. 4) ----------------


class KillSwitchStoreError(Exception):
    """Общий предок отказов носителя строки рубильника."""


class KillSwitchStoreDataError(KillSwitchStoreError):
    """Дефект данных: ряд не проходит слой, охрану базы или сверку счётцев."""


class KillSwitchStoreSetupError(KillSwitchStoreError):
    """Ошибочное обращение к носителю: чужой аргумент глагола, не-UUID актора."""


@dataclass(frozen=True)
class KillSwitchStateWrite:
    """Исход глагола: опубликованный переход, прочитанный ряд и **номер** строки журнала.

    Номер держится числом, а не пересказом причины: карточка состояния `§9.3` обязана отвечать,
    какое событие `§8.7` сопровождает переход, и второй выборки к журналу у веб-слоя потом не
    будет (приём `ADR-116` п. 3, `ADR-048` п. 2). Номер обязан быть положительным: ноль или
    отрицательное значение — разрыв пары «ряд ↔ событие», и он называется словом
    `KILL_SWITCH_JOURNAL_NOT_LINKED` уже в конструкторе (приём `ADR-105`/`ADR-114`: конструктор
    закрывает форму раньше любой сверки с базой).
    """

    verdict: str
    row: KillSwitchRow
    journal_row_id: int

    def __post_init__(self) -> None:
        if self.verdict not in KILL_SWITCH_STATE_VERDICTS:
            raise KillSwitchStoreSetupError(
                f"{KILL_SWITCH_ARG_ENGAGEMENT_FORM}: вердикт глагола вне закрытого перечня "
                f"{KILL_SWITCH_STATE_VERDICTS}"
            )
        if not isinstance(self.row, KillSwitchRow):
            raise KillSwitchStoreSetupError(
                f"{KILL_SWITCH_LAYER_ROW_FORM}: ряд глагола обязан быть `KillSwitchRow` слоя"
            )
        if (
            isinstance(self.journal_row_id, bool)
            or not isinstance(self.journal_row_id, int)
            or self.journal_row_id < 1
        ):
            raise KillSwitchStoreSetupError(
                f"{KILL_SWITCH_JOURNAL_NOT_LINKED}: номер строки журнала обязан быть "
                f"положительным числом, получено {self.journal_row_id!r}"
            )


# --- тексты операторов: исполнитель и оффлайн видят один текст (приём `ADR-098` п. 15) --------


def _upsert_values(row: KillSwitchRow) -> dict[str, object]:
    """Семь колонок тела + `id` единственного ряда — по `KILL_SWITCH_BODY_COLUMNS`."""
    values: dict[str, object] = {"id": KILL_SWITCH_LEVEL_UNIQUE_ID}
    values.update({имя: getattr(row, имя) for имя in KILL_SWITCH_BODY_COLUMNS})
    return values


def engage_state_statement(row: KillSwitchRow) -> Insert:
    """Оператор включения: `INSERT … ON CONFLICT (id) DO UPDATE … RETURNING kill_switch_state.id`,
    где `SET` собран `KILL_SWITCH_BODY_COLUMNS`, а `WHERE` держит
    `KILL_SWITCH_ENGAGE_PREDICATE_TEXT`.

    Предикат перехода в `WHERE` — второй независимый счёт гонки: проигравшее включение не
    перезаписывает победившее, а получает ноль строк оператора (слово
    `KILL_SWITCH_WRITE_COUNT_DIVERGED`, `ADR-127` п. 5). Счёт строк читается из `RETURNING`
    (приём `ADR-105`/`ADR-114`: `INSERT` без `RETURNING` на psycopg3 не возвращает строк,
    и `fetchall()` отказывает `ResourceClosedError` — находка второго живого прогона,
    `ADR-127` п. 13).
    """
    statement = pg_insert(KillSwitchState)
    return statement.on_conflict_do_update(
        index_elements=["id"],
        set_={имя: statement.excluded[имя] for имя in KILL_SWITCH_BODY_COLUMNS},
        where=text(KILL_SWITCH_ENGAGE_PREDICATE_TEXT),
    ).values(**_upsert_values(row))


def release_state_statement(row: KillSwitchRow) -> Insert:
    """Оператор снятия: тот же `DO UPDATE … RETURNING kill_switch_state.id`, но `WHERE` держит
    `KILL_SWITCH_RELEASE_PREDICATE_TEXT`."""
    statement = pg_insert(KillSwitchState)
    return statement.on_conflict_do_update(
        index_elements=["id"],
        set_={имя: statement.excluded[имя] for имя in KILL_SWITCH_BODY_COLUMNS},
        where=text(KILL_SWITCH_RELEASE_PREDICATE_TEXT),
    ).values(**_upsert_values(row))


# --- чтение ---------------------------------------------------------------------------


def kill_switch_state_row(session: Session) -> KillSwitchRow | None:
    """Прочитать строку рубильника и развернуть её в ряд слоя **половиной чтения**.

    `None` — ряда нет: вызывающий слой обязан назвать состояние «не измерено» словом слоя
    `RISK_KILL_SWITCH_ROW_MISSING`, а не «разрешено» (`ADR-126`). Неизвестный перечню уровень
    в ряду, который база приняла законным (репер базы прежний при новой голове кода), — отказ
    формы `KILL_SWITCH_LAYER_ROW_FORM` со словом слоя `RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN`
    (прецедент `ADR-105` п. 13).
    """
    try:
        record = session.execute(
            select(KillSwitchState).where(KillSwitchState.id == KILL_SWITCH_LEVEL_UNIQUE_ID)
        ).scalar_one_or_none()
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error, read=True)
        raise KillSwitchStoreDataError(
            f"{word}: чтение строки рубильника не удалось ({constraint}): {message}"
        ) from error
    if record is None:
        return None
    return _row_of(record)


# --- глаголы --------------------------------------------------------------------------


def engage_kill_switch_state(
    session: Session,
    engagement: KillSwitchEngagement,
    *,
    actor_account: UUID,
    at: object,
) -> KillSwitchStateWrite:
    """Включить рубильник слоем и опубликовать переход одним вызовом глагола.

    Порядок — docstring модуля (`ADR-127` п. 5). Слой решает повтор до базы: включение при
    уже включённом рубильнике отказывает словом слоя
    `KILL_SWITCH_LAYER_LEVEL_ALREADY_ENGAGED` (состав ряда сверяется со слоем
    `kill_switch_row_engaged` — переход решает слой, а не оператор). `at` журнала и `engaged_at`
    ряда — один момент; транзакцию держит вызывающий слой (`ADR-116` п. 5).
    """
    if not isinstance(engagement, KillSwitchEngagement):
        raise KillSwitchStoreSetupError(
            f"{KILL_SWITCH_ARG_ENGAGEMENT_FORM}: глагол включения принимает "
            f"`KillSwitchEngagement` слоя, получен {type(engagement).__name__}"
        )
    moment = require_argument_moment(at, where="engage_kill_switch_state.at")
    login = _account_login(session, actor_account)
    if engagement.actor != login:
        raise KillSwitchStoreDataError(
            f"{KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED}: актор запроса {engagement.actor!r} "
            f"разошёлся с логином учётной записи {login!r} (`ADR-127` п. 5)"
        )
    before_row = kill_switch_state_row(session)
    base = before_row if before_row is not None else KillSwitchRow(engaged=False)
    new_row = kill_switch_row_engaged(base, engagement=engagement, at=moment)
    journal_row_id = _append_transition(
        session,
        action_key="engage",
        row=new_row,
        actor_account=actor_account,
        moment=moment,
    )
    _write(
        session,
        new_row,
        # `.returning()` навешивает исполнитель, а сборщик оператора остаётся сверяемым
        # (приём `packages/storage/candles.py`; счёт перехода — из `RETURNING`, не из
        # `Result.rowcount`, приём `ADR-105`/`ADR-114`).
        engage_state_statement(new_row).returning(KillSwitchState.id),
        "включения",
    )
    return KillSwitchStateWrite(
        verdict=KILL_SWITCH_ENGAGEMENT_PUBLISHED,
        row=new_row,
        journal_row_id=journal_row_id,
    )


def release_kill_switch_state(
    session: Session,
    discharge: KillSwitchDischarge,
    *,
    actor_account: UUID,
    at: object,
) -> KillSwitchStateWrite:
    """Снять рубильник слоем (только ручное снятие, `§6.3`) тем же порядком, что включение.

    Снятие невключённого ряда отказывает словом слоя
    `KILL_SWITCH_LAYER_LEVEL_NOT_ENGAGED` (повтор команды `off` отличается от команды `off`), а
    отсутствия строки хватает слово слоя `KILL_SWITCH_ROW_MISSING`: «не измерено» не равно
    «включено» (`ADR-126`). Уровень снятого ряда сохраняется слоем: он отвечает, на каком уровне
    рубильник стоял (`KILL_SWITCH_DISCHARGE_FACTORS` зависит от уровня), а причина включения
    сохраняется — она отвечает, почему рубильник поднимали (`ADR-127` п. 4).
    """
    if not isinstance(discharge, KillSwitchDischarge):
        raise KillSwitchStoreSetupError(
            f"{KILL_SWITCH_ARG_DISCHARGE_FORM}: глагол снятия принимает "
            f"`KillSwitchDischarge` слоя, получен {type(discharge).__name__}"
        )
    moment = require_argument_moment(at, where="release_kill_switch_state.at")
    login = _account_login(session, actor_account)
    if discharge.actor != login:
        raise KillSwitchStoreDataError(
            f"{KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED}: актор запроса {discharge.actor!r} "
            f"разошёлся с логином учётной записи {login!r} (`ADR-127` п. 5)"
        )
    before_row = kill_switch_state_row(session)
    if before_row is None:
        raise KillSwitchStoreDataError(
            f"{KILL_SWITCH_LAYER_ROW_MISSING}: снять рубильник нельзя — строки состояния нет, "
            "а «не измерено» не равно «включено» (`ADR-126`)"
        )
    new_row = kill_switch_row_released(before_row, discharge=discharge, at=moment)
    journal_row_id = _append_transition(
        session,
        action_key="release",
        row=new_row,
        actor_account=actor_account,
        moment=moment,
    )
    _write(
        session,
        new_row,
        # `.returning()` навешивает исполнитель, а сборщик оператора остаётся сверяемым
        # (приём `packages/storage/candles.py`; счёт перехода — из `RETURNING`, не из
        # `Result.rowcount`, приём `ADR-105`/`ADR-114`).
        release_state_statement(new_row).returning(KillSwitchState.id),
        "снятия",
    )
    return KillSwitchStateWrite(
        verdict=KILL_SWITCH_RELEASE_PUBLISHED,
        row=new_row,
        journal_row_id=journal_row_id,
    )


# --- вспомогательные охраны (одна точка на все глаголы) --------------------------------


def _account_login(session: Session, actor_account: UUID) -> str:
    """Прочитать логин вошедшего; отказ актора называют ровно три слова (`_ACCOUNT_WORDS`)."""
    if not isinstance(actor_account, UUID):
        raise KillSwitchStoreSetupError(
            f"{KILL_SWITCH_ARG_ACCOUNT_FORM}: актор обязан быть `UUID` учётной записи, "
            f"получен {type(actor_account).__name__}"
        )
    try:
        login = session.execute(
            select(User.login).where(User.id == actor_account)
        ).scalar_one_or_none()
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error, read=True)
        raise KillSwitchStoreDataError(
            f"{word}: чтение учётной записи актора не удалось ({constraint}): {message}"
        ) from error
    if login is None or not str(login).strip():
        raise KillSwitchStoreDataError(
            f"{KILL_SWITCH_ACCOUNT_UNKNOWN}: учётной записи {actor_account} нет в `users` — "
            "журнал сослался бы на несуществующего вошедшего (`ADR-127` п. 5)"
        )
    return str(login)


def _append_transition(
    session: Session,
    *,
    action_key: str,
    row: KillSwitchRow,
    actor_account: UUID,
    moment: datetime,
) -> int:
    """Одна строка журнала на переход — до оператора записи (`ADR-114` п. 5).

    `at` события и момент ряда — один и тот же момент (эскиз `§4.8` держит `engaged_at`/
    `released_at` рядом с рядом журнала); `details.action` различает два перехода одного имени.
    Значения `details` — уровень и причина перехода: запрещённых ключей политики
    `packages/identity/audit.py` среди них нет, а форму `details` проверяет примитив журнала,
    а не этот модуль (второго определителя секретных ключей быть не может — `ADR-048`).
    """
    action, _verdict = KILL_SWITCH_JOURNAL_TRANSITIONS[action_key]
    record = AuditRecord(
        at=moment,
        actor=actor_account,
        action=KILL_SWITCH_JOURNAL_ACTION,
        details={
            "action": action,
            "level": row.level,
            "reason": row.reason or "",
        },
    )
    return append_audit_record(session, record)


def _write(
    session: Session,
    row: KillSwitchRow,
    statement: ReturningInsert[tuple[int]],
    label: str,
) -> None:
    """Оператор → счётчик строк → перечитка с `populate_existing` → сверка семи колонок тела."""
    before_body = _body(row)
    try:
        result = session.execute(statement)
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error)
        raise KillSwitchStoreDataError(
            f"{word}: оператор {label} рубильника не удался ({constraint}): {message}"
        ) from error
    touched = len(result.fetchall())
    if touched != 1:
        raise KillSwitchStoreDataError(
            f"{KILL_SWITCH_WRITE_COUNT_DIVERGED}: оператор {label} тронул строк {touched}, "
            "а предикат перехода обязан пропустить ровно одну: строка изменилась между "
            "счётом до и оператором (гонка) или исчезла (`ADR-127` п. 5)"
        )
    after = _read_after_write(session)
    if _body(after) != before_body:
        raise KillSwitchStoreDataError(
            f"{KILL_SWITCH_BODY_DIVERGED}: тело перечитанного ряда разошлось с рядом слоя "
            f"по колонкам {KILL_SWITCH_BODY_COLUMNS}"
        )


def _read_after_write(session: Session) -> KillSwitchState:
    try:
        record = session.execute(
            select(KillSwitchState)
            .where(KillSwitchState.id == KILL_SWITCH_LEVEL_UNIQUE_ID)
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error, read=True)
        raise KillSwitchStoreDataError(
            f"{word}: перечитка строки рубильника не удалась ({constraint}): {message}"
        ) from error
    if record is None:
        raise KillSwitchStoreDataError(
            f"{KILL_SWITCH_ROW_VANISHED}: после оператора строка рубильника не читается"
        )
    return record


def _row_of(record: KillSwitchState) -> KillSwitchRow:
    """Отображение строки отношения в ряд слоя — одна точка на все чтения.

    Половина чтения — **оборачивание** отказа слоя, а не его подмена: включённый ряд без
    доказательства или уровень вне перечня отвергает `model.KillSwitchRow` словами
    `RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN`, `RISK_ROW_MOMENT_NOT_DATETIME` и текстовыми
    охранами ряда (род `RiskDataError`), и
    носитель обязан назвать форму **своим** словом поверх сохранённого слова слоя, а не
    пропустить чужой род отказа сквозь носитель (находка `B381` `ADR-099` п. 12: снятие
    оборачивания теряла род; прецедент половины чтения `ADR-105` п. 13 — «база приняла» при
    отставшем репере не обязывает слой молчать).
    """
    try:
        return KillSwitchRow(
            engaged=bool(record.engaged),
            level=str(record.level),
            reason=record.reason,
            engaged_by=record.engaged_by,
            engaged_at=record.engaged_at,
            released_by=record.released_by,
            released_at=record.released_at,
        )
    except RiskDataError as error:
        raise KillSwitchStoreDataError(
            f"{KILL_SWITCH_LAYER_ROW_FORM}: прочитанный ряд "
            f"{KILL_SWITCH_STATE_RELATION_NAME} не проходит слой ({error})"
        ) from error


def _body(row: KillSwitchState | KillSwitchRow) -> tuple[object, ...]:
    """Кортеж семи колонок тела — по `KILL_SWITCH_BODY_COLUMNS`, а не по отдельному полю."""
    return tuple(getattr(row, имя) for имя in KILL_SWITCH_BODY_COLUMNS)


def _db_error_words(error: DBAPIError, *, read: bool = False) -> tuple[str, str, str]:
    """(слово, имя ограничения, текст базы) — разбор держит закрытый перечень имён охран.

    Имя ограничения ищется **только** в `KILL_SWITCH_GUARD_WORD_BY_NAME`: чужое имя обязано
    называться `KILL_SWITCH_CONSTRAINT_UNRECOGNIZED`, а не подменяться ближайшим словом
    (приём `ADR-114` п. 4 и `ADR-105` п. 6). Уровни перехода, имена журнала и перечень
    `AUDIT_ACTIONS` здесь не используются: носитель обязан писать только заведённое имя
    (`KILL_SWITCH_JOURNAL_ACTION in AUDIT_ACTIONS` закрывает гейт, а не рантайм-ветвь).
    """
    orig = getattr(error, "orig", None)
    diag = getattr(orig, "diag", None)
    constraint = str(getattr(diag, "constraint_name", None) or "")
    sqlstate = str(getattr(diag, "sqlstate", None) or getattr(orig, "sqlstate", None) or "")
    message = str(getattr(diag, "message_default", "") or getattr(orig, "args", ""))
    if constraint in KILL_SWITCH_GUARD_NAMES and constraint in KILL_SWITCH_GUARD_WORD_BY_NAME:
        return (
            KILL_SWITCH_GUARD_WORD_BY_NAME[constraint],
            constraint,
            f"код {sqlstate}: {message.strip()}",
        )
    if sqlstate in CONSTRAINT_SQLSTATES:
        return (
            KILL_SWITCH_CONSTRAINT_UNRECOGNIZED,
            constraint or "без имени",
            f"код {sqlstate}: {message.strip()}",
        )
    # «Отказ не по охране» различает род обращения: оператор (`WRITE_FAILED`) и чтение
    # (`READ_FAILED`) называются разными словами — при отставшем репере базы именно чтение
    # отказывает первым (`relation does not exist`), и подмена словом оператора потеряла бы
    # этот признак (находка среза: слово `KILL_SWITCH_READ_FAILED` было в закрытом перечне,
    # но ни одной ветвью не выставлялось — тот же род находки, что
    # `RISK_EVENT_RECORD_CODE_MISMATCH` у `ADR-105` п. 13, только закрытая здесь ветвью).
    return (
        KILL_SWITCH_READ_FAILED if read else KILL_SWITCH_WRITE_FAILED,
        constraint or "без имени",
        f"код {sqlstate or 'неизвестен'}: {message.strip()}",
    )
