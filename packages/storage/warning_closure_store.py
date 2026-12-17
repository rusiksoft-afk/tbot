"""Носитель рядов подтверждения оператора: закрытие предупреждения — ряд базы и строка журнала,
порождённая тем же вызовом.

Задача `T-506`, срез `R5`. Основание —
`docs/adr/ADR-114-backtest-warning-confirmation-row-carrier-and-journal-link-gate.md`
(отношение `backtest_warning_closures`, ревизия `0016`). Состояние, о котором здесь речь, названо
дополнением к редакции 1.0 `TZ` §11.4 и §8.7 (`ADR-113`, ответ заказчика `create_agent_amends`
пакета `d527e442-c7be-4144-9c64-b6c4541ea546`): предупреждение карточки прогона закрыто **только**
явным подтверждением оператора с записью в журнал, а «снова закрытым» держится носителем
подтверждений — не временем, не перезапуском страницы и не повторным расчётом тех же кодов. До
этого среза у имени `backtest.warning_closed` производителя не было, и это был названный закрытым
перечнем пробел (`ADR-113` раздел 3); этот модуль — его писатель.

Что здесь закрыто и чем именно:

1. **Закрытие — один ряд на пару «прогон + код».** Пара читается до всякой записи, и если ряд уже
   есть, второго ряда не появится ни при каких условиях: исход называется словами
   `CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY` (повтор доставки того же подтверждения) или
   `CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY` (закрыто другим подтверждением — карточка отвечает по
   сохранённому ряду, а не по предъявленному). Уникальное ограничение
   `uq_backtest_warning_closures_run_uid_warning_code` держит то же утверждение правами базы, а
   гонка двух сессий закрывается им же: второй `INSERT` отказывает `23505`, транзакция откатывается
   целиком, исход перечитывается.
2. **Ряд и строка журнала появляются или исчезают вместе.** Порядок внутри вызова фиксирован:
   проверка аргументов → чтение пары → `append_audit_record` (событие `backtest.warning_closed`)
   → `INSERT … RETURNING id` → перечитка ряда по паре. Если ряд вставить не удалось, откатывает и
   строку журнала: «событие было, состояния нет» и «состояние есть, события нет» — ровно те два
   полуизменённых состояния, из-за которых журнал перестаёт быть доказательством (`ADR-025` п. 6).
   Обратная половина правила важнее: **отказ не пишет журнал**. Подтверждение уже закрытого кода
   ничего не совершило, а события «попытка закрытия» в закрытом реестре §8.7 нет — изобрести его
   означало бы править реестр, что срез не вправе делать (`ADR-113`).
3. **Ряд привязан к содержимому прогона, а не к его имени.** Отпечатки половин берутся из
   разобранной записи (`RunRecord.digest_inputs()`/`digest_outcome()`, `ADR-092`), а не из
   параметров вызова: носитель не принимает голое `run_uid` и два отпечатка тремя параметрами —
   иначе «закрыто» стало бы утверждением о произвольной тройке значений, которую никто не связывал
   с файлом прогона.
4. **Домен кода — слой, а не второй список.** `warning_code` сверяется с
   `packages/backtest/warnings.WARNING_CODES` (`ADR-062`): написания и порядок перечня держит
   слой, в этом модуле нет ни кортежа кодов, ни их подмножества. Вне перечня — отказ
   `CLOSURE_ARG_CODE_UNKNOWN` до обращения к базе; то же ограничение держит база `CHECK`-охраной
   `ck_backtest_warning_closures_warning_code_domain`, и её нарушение называется отдельным словом
   `CLOSURE_ROW_CODE_OUTSIDE_DOMAIN`, потому что означает расхождение двух носителей домена, а не
   опечатку оператора.
5. **Разбор отказа базы — по имени охраны.** Диагноз читается по `sqlstate` и
   `orig.diag.constraint_name` (приём `ADR-098` п. 7, `ADR-099` п. 4, `ADR-105` п. 6): знакомые
   имена — уникальная пара, два внешних ключа и четыре `CHECK` — называются своими словами,
   незнакомое имя охраной — `CLOSURE_CONSTRAINT_UNRECOGNIZED`, прочий отказ базы —
   `CLOSURE_WRITE_FAILED`. Третьего способа сказать «база не пустила» нет, а подставить знакомое
   слово под незнакомую охрану — значит направить разбор не туда.
   Отказ базы **внутри примитива журнала** называется `CLOSURE_JOURNAL_NOT_LINKED`: стадия
   отличает «ряд не подошёл» от «событие не записано», и при обоих откат один и тот же
   (`ADR-025` п. 6).
6. **Дисциплина счёта.** Правка сверяется тремя наблюдениями: пара до записи, число
   возвращённых `INSERT … RETURNING id` (не `Result.rowcount` — замер `ADR-028`: ORM-путь даёт
   `-1`) и строка после записи, перечитанная по паре. Расхождение называется словами
   `CLOSURE_ROW_VANISHED`, `CLOSURE_WRITE_COUNT_DIVERGED`, `CLOSURE_ROW_DIVERGED`, а не печатается
   молча. Чтение состояния — двумя счётами (перечень рядов и `count(*)` по тому же условию),
   расхождение — `CLOSURE_READ_COUNT_DIVERGED`: карточка, ответившая «закрыто» по неполному
   чтению, разблокировала бы то, что закрыто не было.

Дисциплина отказа — два рода, как в слоях `ADR-100`…`ADR-107`: `WarningClosureSetupError` —
ошибочное обращение к носителю (не тот тип аргумента, наивный момент, пустая причина),
`WarningClosureDataError` — дефект данных или отказ базы. Второго способа сказать «это не тот
случай» нет: модуль не возвращает `None` там, где случай отказной, и не подставляет значение по
умолчанию.

Чего этот срез **не** делает (и не изображает сделанным):

- **страницы закрытия нет** — `§9.3` п. 19 карточки прогона остаётся за следующим срезом: ни
  маршрута, ни формы, ни роли, ни CSRF-обвязки. Ярус допуска раздела решает охрана маршрута
  (`ADR-097`), а не этот модуль: он требует, чтобы учётная запись существовала (внешний ключ с
  `ON DELETE RESTRICT`), но не отвечает, достаточно ли у неё прав;
- **правила «что закрывает предупреждение» нет** — четыре кода, их вердикты и то, чем закрытое
  состояние блокирует выпуск стратегии, держат слои `packages/backtest/warnings.py` и
  `packages/backtest/run_catalog.py` (`ADR-062`, `ADR-080`, `ADR-092`); здесь только носитель
  строки, иначе второй перечень смыслов разошёлся бы с ними (приём `ADR-095` п. 3, `ADR-105` п. 4);
- **повторного открытия нет** — отношение append-only (`packages/storage/base.py:
  APPEND_ONLY_TABLES`, `deploy/postgres/roles.sql` п. 4.5): снятие подтверждения — новое
  подтверждение с новой строкой журнала, а не правка или удаление ряда;
- **файлов прогона носитель не читает** — `RunRecord` подаёт вызывающий слой, каталогом правит
  `ADR-080`, второго пути к тем же файлам здесь не заводилось;
- **строки журнала о самом расчёте предупреждений нет** — журнал несёт событие закрытия, а не
  каждое значение кода: предупреждения выводятся из следа прогона (`ADR-062`), и дублировать их в
  журнале означало бы второй носитель того же факта.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Final, NoReturn
from uuid import UUID

from sqlalchemy import ColumnElement, Select, func, select
from sqlalchemy.dialects.postgresql import Insert
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from packages.backtest.run_catalog import (
    DIGEST_HEX_CHARS,
    RUN_UID_MAX_CHARS,
    RUN_UID_MIN_CHARS,
    RunRecord,
)
from packages.backtest.warnings import WARNING_CODES
from packages.identity.audit import AuditRecord, AuditRecordError, make_record
from packages.storage.audit_store import (
    SQLSTATE_FOREIGN_KEY_VIOLATION,
    SQLSTATE_UNIQUE_VIOLATION,
    AuditAppendError,
    append_audit_record,
)
from packages.storage.models import (
    CLOSURE_ACTOR_FK_NAME,
    CLOSURE_AUDIT_FK_NAME,
    CLOSURE_CODE_DOMAIN_CHECK_NAME,
    CLOSURE_INPUTS_FORMAT_CHECK_NAME,
    CLOSURE_OUTCOME_FORMAT_CHECK_NAME,
    CLOSURE_RUN_UID_LENGTH_CHECK_NAME,
    CLOSURE_UNIQUE_KEY_NAME,
    BacktestWarningClosure,
)

# --- имена носителя: одно место -------------------------------------------------------------

#: Событие журнала, порождающее ряд (`§8.7` с пометкой к редакции 1.0, `ADR-113`). Имя держится
#: этой константой и обязано входить в закрытый реестр `AUDIT_ACTIONS`
#: (`packages/identity/audit.py`): изобретать новое имя срезу запрещено — прецедент
#: `LAST_LOGIN_ACTION` (`ADR-050`). Контракт сверяет написание с текстом ТЗ.
CLOSURE_JOURNAL_ACTION: Final = "backtest.warning_closed"

#: Колонки натуральной ключевой пары. Одно место: модель, ревизия `0016`, файл прав, запрос пары,
#: разбор отказа и живая проба каталога ограничений сверяются с этим кортежем (приём `ADR-107`).
CLOSURE_KEY_COLUMNS: Final[tuple[str, ...]] = ("run_uid", "warning_code")

#: Колонки тела ряда — всё, что не входит в пару. Повтор доставки сверяется по ним же; второго
#: перечня нет намеренно, а `UPDATE` у носителя нет вовсе (отношение append-only).
CLOSURE_BODY_COLUMNS: Final[tuple[str, ...]] = (
    "inputs_sha256",
    "outcome_sha256",
    "confirmed_by",
    "confirmed_at",
    "audit_id",
)

#: Охранные имена ряда, знакомые носителю при разборе отказа базы. Любая другая охрана называется
#: `CLOSURE_CONSTRAINT_UNRECOGNIZED`, а не подставляется под знакомую.
CLOSURE_GUARD_NAMES: Final[frozenset[str]] = frozenset(
    {
        CLOSURE_UNIQUE_KEY_NAME,
        CLOSURE_ACTOR_FK_NAME,
        CLOSURE_AUDIT_FK_NAME,
        CLOSURE_RUN_UID_LENGTH_CHECK_NAME,
        CLOSURE_CODE_DOMAIN_CHECK_NAME,
        CLOSURE_INPUTS_FORMAT_CHECK_NAME,
        CLOSURE_OUTCOME_FORMAT_CHECK_NAME,
    }
)

# --- слова отказа и вердиктов: закрытые перечни ---------------------------------------------

CLOSURE_ARG_RECORD_TYPE: Final = "CLOSURE_ARG_RECORD_TYPE"
CLOSURE_ARG_CODE_UNKNOWN: Final = "CLOSURE_ARG_CODE_UNKNOWN"
CLOSURE_ARG_ACTOR_MISSING: Final = "CLOSURE_ARG_ACTOR_MISSING"
CLOSURE_ARG_MOMENT_MISSING: Final = "CLOSURE_ARG_MOMENT_MISSING"
CLOSURE_ARG_MOMENT_NOT_AWARE: Final = "CLOSURE_ARG_MOMENT_NOT_AWARE"
CLOSURE_ARG_REASON_BLANK: Final = "CLOSURE_ARG_REASON_BLANK"
CLOSURE_ARG_REASON_RANGE: Final = "CLOSURE_ARG_REASON_RANGE"
CLOSURE_ROW_NAME_WINDOW: Final = "CLOSURE_ROW_NAME_WINDOW"
CLOSURE_ROW_DIGEST_FORM: Final = "CLOSURE_ROW_DIGEST_FORM"
CLOSURE_ROW_ACTOR_UNKNOWN: Final = "CLOSURE_ROW_ACTOR_UNKNOWN"
CLOSURE_ROW_AUDIT_LINK_BROKEN: Final = "CLOSURE_ROW_AUDIT_LINK_BROKEN"
CLOSURE_ROW_CODE_OUTSIDE_DOMAIN: Final = "CLOSURE_ROW_CODE_OUTSIDE_DOMAIN"
CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY: Final = "CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY"
CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY: Final = "CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY"
CLOSURE_ROW_VANISHED: Final = "CLOSURE_ROW_VANISHED"
CLOSURE_ROW_DIVERGED: Final = "CLOSURE_ROW_DIVERGED"
CLOSURE_WRITE_COUNT_DIVERGED: Final = "CLOSURE_WRITE_COUNT_DIVERGED"
CLOSURE_JOURNAL_NOT_LINKED: Final = "CLOSURE_JOURNAL_NOT_LINKED"
CLOSURE_READ_ARG_UID: Final = "CLOSURE_READ_ARG_UID"
CLOSURE_ROW_UNREADABLE: Final = "CLOSURE_ROW_UNREADABLE"
CLOSURE_READ_COUNT_DIVERGED: Final = "CLOSURE_READ_COUNT_DIVERGED"
CLOSURE_CONSTRAINT_UNRECOGNIZED: Final = "CLOSURE_CONSTRAINT_UNRECOGNIZED"
CLOSURE_WRITE_FAILED: Final = "CLOSURE_WRITE_FAILED"

#: Что означает каждая знакомая охрана своими словами. Значения — слова из
#: `CLOSURE_WRITE_REFUSALS`; закрытость пары «имя ↔ слово» держит контракт: снятие строки красит
#: CI, а не лишает разбор слова (приём `ADR-111` п. 4).
#:
#: Охраны ключевой пары `uq_backtest_warning_closures_run_uid_warning_code` в этом словаре **нет**
#: намеренно: её срабатывание — не отказ, а состояние «уже закрыто», и описывает его вердикт
#: (`CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY` / `..._OTHER_BODY`), а не слово отказа. Слово отказа для
#: неё было бы мёртвым элементом перечня — ровно та находка, что закрыта в `ADR-105` п. 14. При
#: этом имя охраны остаётся в `CLOSURE_GUARD_NAMES`: оно нужно разбору гонки как опознаваемый
#: токен, когда драйвер не заполняет `diag.constraint_name`.
CLOSURE_CONSTRAINT_WORDS: Final[dict[str, str]] = {
    CLOSURE_ACTOR_FK_NAME: CLOSURE_ROW_ACTOR_UNKNOWN,
    CLOSURE_AUDIT_FK_NAME: CLOSURE_ROW_AUDIT_LINK_BROKEN,
    CLOSURE_RUN_UID_LENGTH_CHECK_NAME: CLOSURE_ROW_NAME_WINDOW,
    CLOSURE_CODE_DOMAIN_CHECK_NAME: CLOSURE_ROW_CODE_OUTSIDE_DOMAIN,
    CLOSURE_INPUTS_FORMAT_CHECK_NAME: CLOSURE_ROW_DIGEST_FORM,
    CLOSURE_OUTCOME_FORMAT_CHECK_NAME: CLOSURE_ROW_DIGEST_FORM,
}

#: Закрытый перечень слов отказа записи. Каждое обязано выставляться хотя бы одной ветвью
#: (прецедент `ADR-099` п. 6, `ADR-105` п. 9): слово без производителя красит контракт, а не
#: живёт в перечне «на всякий случай» — находка `ADR-105` п. 14 про
#: `RISK_EVENT_RECORD_CODE_MISMATCH` стоит перед глазами.
CLOSURE_WRITE_REFUSALS: Final[tuple[str, ...]] = (
    CLOSURE_ARG_RECORD_TYPE,
    CLOSURE_ARG_CODE_UNKNOWN,
    CLOSURE_ARG_ACTOR_MISSING,
    CLOSURE_ARG_MOMENT_MISSING,
    CLOSURE_ARG_MOMENT_NOT_AWARE,
    CLOSURE_ARG_REASON_BLANK,
    CLOSURE_ARG_REASON_RANGE,
    CLOSURE_ROW_NAME_WINDOW,
    CLOSURE_ROW_DIGEST_FORM,
    CLOSURE_ROW_ACTOR_UNKNOWN,
    CLOSURE_ROW_AUDIT_LINK_BROKEN,
    CLOSURE_ROW_CODE_OUTSIDE_DOMAIN,
    CLOSURE_ROW_VANISHED,
    CLOSURE_ROW_DIVERGED,
    CLOSURE_WRITE_COUNT_DIVERGED,
    CLOSURE_JOURNAL_NOT_LINKED,
    CLOSURE_CONSTRAINT_UNRECOGNIZED,
    CLOSURE_WRITE_FAILED,
)

#: Слова отказа чтения. Отделены от отказа записи намеренно: у чтения нет права менять состояние,
#: и «не смог прочитать» не должно выглядеть как «отказал в закрытии» (приём `ADR-107` п. 9).
CLOSURE_READ_REFUSALS: Final[tuple[str, ...]] = (
    CLOSURE_READ_ARG_UID,
    CLOSURE_ROW_UNREADABLE,
    CLOSURE_READ_COUNT_DIVERGED,
)

CLOSURE_ALL_REFUSALS: Final[tuple[str, ...]] = CLOSURE_WRITE_REFUSALS + CLOSURE_READ_REFUSALS

#: Вердикты записи — три исхода, и ни один не означает «ряд изменён»: носитель append-only.
CLOSURE_ROW_PUBLISHED: Final = "CLOSURE_ROW_PUBLISHED"
CLOSURE_WRITE_VERDICTS: Final[tuple[str, ...]] = (
    CLOSURE_ROW_PUBLISHED,
    CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY,
    CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY,
)

#: Границы причины подтверждения. Числа — реализация, а не требование ТЗ: §11.4 требует явного
#: подтверждения, но не длины пояснения. Нижняя граница: пустое пояснение не является явным;
#: верхняя держит строку журнала читаемой (прецедент `NAME_MAX_CHARS` у `ADR-107`).
CLOSURE_REASON_MIN_CHARS: Final = 3
CLOSURE_REASON_MAX_CHARS: Final = 500

#: Потолок строк перечня ряда: карточка прогона показывает не больше четырёх кодов (§11.4), а
#: «прочесть всё о прогоне» не должно стать чтением всей таблицы (приём `SNAPSHOT_WINDOW_ROWS_MAX`,
#: `ADR-107` п. 9).
CLOSURE_ROWS_MAX: Final = 64

#: Окно длины имени прогона — те же числа, что у грамматики имени записи, и читаются они импортом,
#: а не переписываются: иначе окно имени записи и окно охраны `ck_..._run_uid_length` разошлись бы
#: (приём `ADR-092`: грамматику читает импортом, второго словаря и второй длины не заводили).
CLOSURE_RUN_UID_MIN_CHARS: Final = RUN_UID_MIN_CHARS
CLOSURE_RUN_UID_MAX_CHARS: Final = RUN_UID_MAX_CHARS

#: Форма отпечатка — то же число, что у грамматики отпечатков носителя записей (`ADR-092`).
CLOSURE_DIGEST_HEX_CHARS: Final = DIGEST_HEX_CHARS

_HEX_DIGITS: Final = frozenset("0123456789abcdef")


class WarningClosureSetupError(RuntimeError):
    """Обращение к носителю ошибочно: не тот тип аргумента, наивный момент, пустая причина.

    Относится к порядку вызова, а не к состоянию данных: носитель не вправе принять «похожее»
    значение и дописать его к состоянию закрытия (два класса отказа — приём `ADR-100`, `ADR-101`,
    `ADR-105`, `ADR-107`).
    """


class WarningClosureDataError(RuntimeError):
    """Данные расходятся или база не пустила запись: отказ относится к содержимому, а не к вызову.

    Сюда же попадает «счётцы разошлись»: расхождение наблюдения — дефект состояния, и он обязан
    быть назван, а не скрыт ответом «всё хорошо» (приём `ADR-099` п. 4, `ADR-107` п. 9).
    """


def _raise(word: str, detail: str) -> NoReturn:
    """Поднять отказ по слову закрытого перечня: текст отказа обязан называть слово.

    Род отказа выбирается перечнем, а не местом вызова: отказ чтения — тоже дефект данных
    (прочитать состояние не удалось), а ошибочное обращение описывается словами вне двух
    перечней (`ADR-100` п. 4).
    """
    if word in CLOSURE_WRITE_REFUSALS or word in CLOSURE_READ_REFUSALS:
        raise WarningClosureDataError(f"{word}: {detail}")
    raise WarningClosureSetupError(f"{word}: {detail}")


def _is_hex_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == CLOSURE_DIGEST_HEX_CHARS
        and all(char in _HEX_DIGITS for char in value)
    )


def _require_moment(moment: object, *, field: str) -> datetime:
    """Три ветви охраны момента в фиксированном порядке: `None` → не `datetime` → без пояса.

    Порядок — часть правила (приём `ADR-110`): текстовый момент отсекается до писателя, а не
    «конвертируется» носителем. Часовой пояс обязателен: `timestamptz` вернёт момент с поясом
    (§2.7), и наивный момент означает, что значение придумано вне часов пояса.
    """
    if moment is None:
        _raise(
            CLOSURE_ARG_MOMENT_MISSING,
            f"`{field}` обязан быть предъявлен носителю, а не подставлен `now()` сервера: "
            "подтверждение — акт оператора, а не момент срабатывания триггера",
        )
    if not isinstance(moment, datetime):
        _raise(
            CLOSURE_ARG_MOMENT_MISSING,
            f"`{field}` обязан быть `datetime`, получено {type(moment).__name__} "
            f"({moment!r}) — текстовый момент носителем не разбирается",
        )
    if moment.tzinfo is None or moment.utcoffset() is None:
        _raise(
            CLOSURE_ARG_MOMENT_NOT_AWARE,
            f"`{field}` обязан быть моментом с часовым поясом (`packages/common/clock.py`, §2.7)",
        )
    return moment


def _db_error_words(error: DBAPIError) -> tuple[str, str, str]:
    """Три счёта отказа базы: код состояния, имя охраны, текст причины.

    Диагноз снимается с драйвера, а не с посредника: `DBAPIError` сам полей диагностики не
    выставляет, их выставляет драйвер (`ADR-098` п. 6, `ADR-099` п. 4, `ADR-105` п. 5 — тот же
    порядок у свечей, чекпойнтов и рядов разрешения). Имя ограничения читается из
    `orig.diag.constraint_name`, а если его нет — ищется по тексту: «нарушен `CHECK`» и «нарушен
    первичный ключ» приходят одним кодом, и различает их именно имя (прецедент `ADR-107` п. 6).
    Сообщение базы локализуют и переформулируют, а имя ограничения — часть схемы, и его сверяет
    живая проба каталога ограничений.
    """
    orig = getattr(error, "orig", error)
    diag = getattr(orig, "diag", None)
    sqlstate = str(getattr(orig, "sqlstate", "") or getattr(diag, "sqlstate", "") or "")
    name = str(getattr(diag, "constraint_name", "") or "")
    text = str(orig) if orig is not None else str(error)
    if not name:
        for token in CLOSURE_GUARD_NAMES:
            if token in text:
                name = token
                break
    return sqlstate, name, text


def _write_refusal(error: DBAPIError) -> WarningClosureDataError:
    """Назвать отказ базы словом закрытого перечня — по имени охраны, а не по тексту сообщения."""
    sqlstate, name, text = _db_error_words(error)
    if name in CLOSURE_GUARD_NAMES:
        word = CLOSURE_CONSTRAINT_WORDS[name]
        return WarningClosureDataError(
            f"{word}: база отвергла ряд подтверждения охраной {name} ({sqlstate}): {text}"
        )
    if name:
        # Имя охраны прочитано, но его нет среди знакомых: называть его знакомым словом нельзя,
        # каким бы ни был код состояния — код «23514» не отличает `CHECK` от первичного ключа.
        return WarningClosureDataError(
            f"{CLOSURE_CONSTRAINT_UNRECOGNIZED}: база отвергла ряд подтверждения охраной {name} "
            f"({sqlstate or 'код не прочитан'}), которой нет среди знакомых "
            f"{sorted(CLOSURE_GUARD_NAMES)}: {text}"
        )
    if sqlstate in (SQLSTATE_UNIQUE_VIOLATION, SQLSTATE_FOREIGN_KEY_VIOLATION):
        return WarningClosureDataError(
            f"{CLOSURE_CONSTRAINT_UNRECOGNIZED}: база отвергла ряд подтверждения вне знакомых "
            f"охран ({sqlstate}, ограничение {name or 'не названо'}): {text}"
        )
    return WarningClosureDataError(
        f"{CLOSURE_WRITE_FAILED}: база отвергла ряд подтверждения "
        f"({sqlstate or 'код не прочитан'}, {name or 'имя охраны не прочитано'}): {text}"
    )


@dataclass(frozen=True)
class ClosureRow:
    """Прочитанный ряд подтверждения: набор колонок, а не «объект для правки».

    Правых полей у носителя нет намеренно: отношение append-only, и отображение, у которого есть
    что изменять, рано или поздно кто-нибудь изменит (приём `JournalRow` у `ADR-048` и `TapeRow`
    у `ADR-095`).

    Охраны `__post_init__` обязываются держать форму прочитанного: ряд из базы, у которого код вне
    домена слоя или отпечаток не по грамматике, — это расхождение двух носителей одного домена, и
    оно обязано быть названо при чтении, а не всплыть в карточке прогона (прецедент
    `ADR-105` п. 13: «база приняла законное, а слой не знает»).
    """

    id: UUID
    run_uid: str
    warning_code: str
    inputs_sha256: str
    outcome_sha256: str
    confirmed_by: UUID
    confirmed_at: datetime
    audit_id: int
    created_at: datetime

    def __post_init__(self) -> None:
        if not CLOSURE_RUN_UID_MIN_CHARS <= len(self.run_uid) <= CLOSURE_RUN_UID_MAX_CHARS:
            raise WarningClosureDataError(
                f"{CLOSURE_ROW_UNREADABLE}: имя прогона {self.run_uid!r} вне окна "
                f"{CLOSURE_RUN_UID_MIN_CHARS}…{CLOSURE_RUN_UID_MAX_CHARS} — его держит и грамматика "
                "имени записи, и `ck_backtest_warning_closures_run_uid_length`; значит отображение "
                "разъехалось со схемой"
            )
        if self.warning_code not in WARNING_CODES:
            raise WarningClosureDataError(
                f"{CLOSURE_ROW_UNREADABLE}: код {self.warning_code!r} вне домена `WARNING_CODES` "
                f"({list(WARNING_CODES)}) — база приняла написание, которого слой не знает"
            )
        for field in ("inputs_sha256", "outcome_sha256"):
            if not _is_hex_digest(getattr(self, field)):
                raise WarningClosureDataError(
                    f"{CLOSURE_ROW_UNREADABLE}: `{field}` не соответствует форме отпечатка "
                    f"({CLOSURE_DIGEST_HEX_CHARS} шестнадцатеричных знаков)"
                )
        for field in ("id", "confirmed_by"):
            if not isinstance(getattr(self, field), UUID):
                raise WarningClosureDataError(
                    f"{CLOSURE_ROW_UNREADABLE}: `{field}` обязан быть UUID — идентификаторы этих "
                    "колонок выдаёт приложение (`uuid7`, §2.7), а не счётчик"
                )
        if not isinstance(self.confirmed_at, datetime):
            raise WarningClosureDataError(
                f"{CLOSURE_ROW_UNREADABLE}: `confirmed_at` прочитан как "
                f"{type(self.confirmed_at).__name__}, а не как момент с часовым поясом — база "
                "выставляет `timestamptz`, значит отображение разъехалось со схемой"
            )
        if self.confirmed_at.tzinfo is None or self.confirmed_at.utcoffset() is None:
            raise WarningClosureDataError(
                f"{CLOSURE_ROW_UNREADABLE}: `confirmed_at` прочитан без часового пояса"
            )
        if self.audit_id <= 0:
            raise WarningClosureDataError(
                f"{CLOSURE_ROW_UNREADABLE}: номер строки журнала `{self.audit_id}` обязан "
                "читаться натуральным числом (§4.1: этот номер даёт база)"
            )

    def body(self) -> tuple[object, ...]:
        """Кортеж тела ряда — единственный способ сравнить «тот ли это ряд».

        Порядок задаёт `CLOSURE_BODY_COLUMNS`, и это единственная точка, где тело описано: сравнение
        пары до записи, сравнение гонки и перечитка после записи вызывают её, поэтому второе
        описание тела в том же модуле невозможно (приём `ADR-105` п. 5.1 — «снимите сравнение, и
        находка вернётся»).
        """
        return tuple(getattr(self, name) for name in CLOSURE_BODY_COLUMNS)

    def __repr__(self) -> str:
        return (
            f"<ClosureRow id={self.id!r} run_uid={self.run_uid!r} "
            f"warning_code={self.warning_code!r} confirmed_at={self.confirmed_at!r} "
            f"audit_id={self.audit_id!r}>"
        )


@dataclass(frozen=True)
class ClosureWrite:
    """Исход вызова закрытия: вердикт, пара, идентификаторы и прочитанный ряд (если его не было).

    `closure_id` и `audit_id` заполнены только при `CLOSURE_ROW_PUBLISHED`: при отказе «уже
    закрыто» носитель ничего не записывал, и выдумывать идентификаторы нечем. `existing` заполнен
    только при отказе: ответ «уже закрыто» обязан называть, **каким именно** подтверждением
    закрыто, иначе карточка не смогла бы отличить повтор собственной операции от чужого решения.
    """

    verdict: str
    run_uid: str
    warning_code: str
    closure_id: UUID | None
    audit_id: int | None
    existing: ClosureRow | None

    def __post_init__(self) -> None:
        if self.verdict not in CLOSURE_WRITE_VERDICTS:
            raise WarningClosureSetupError(
                f"вердикт {self.verdict!r} вне закрытого перечня {CLOSURE_WRITE_VERDICTS}"
            )
        if self.verdict == CLOSURE_ROW_PUBLISHED and (
            self.closure_id is None or self.audit_id is None
        ):
            raise WarningClosureDataError(
                f"{CLOSURE_WRITE_COUNT_DIVERGED}: вердикт «ряд опубликован» без пары "
                "идентификатора ряда и номера строки журнала"
            )
        if self.verdict != CLOSURE_ROW_PUBLISHED and self.existing is None:
            raise WarningClosureDataError(
                f"{CLOSURE_ROW_VANISHED}: вердикт «уже закрыто» без прочитанного ряда — "
                "ответ обязан называть, каким подтверждением закрыто"
            )
        if self.verdict != CLOSURE_ROW_PUBLISHED and (
            self.closure_id is not None or self.audit_id is not None
        ):
            raise WarningClosureDataError(
                f"{CLOSURE_WRITE_COUNT_DIVERGED}: вердикт «уже закрыто» с идентификаторами "
                "записи, которой этот вызов не совершал"
            )


def closure_pair_statement(
    run_uid: str, warning_code: str
) -> Select[tuple[BacktestWarningClosure]]:
    """Запрос пары «прогон + код» — один носитель предиката.

    Чтение пары до записи, перечитка после записи и разбор гонки используют этот же запрос: второй
    предикат пары разошёлся бы с первым, и «повтор доставки» начал бы означать то «тот же код», то
    «то же содержимое» (приём `ADR-105` п. 6, `ADR-107` п. 6).
    """
    if not CLOSURE_RUN_UID_MIN_CHARS <= len(run_uid) <= CLOSURE_RUN_UID_MAX_CHARS:
        _raise(
            CLOSURE_READ_ARG_UID,
            f"имя прогона {run_uid!r} вне окна {CLOSURE_RUN_UID_MIN_CHARS}…"
            f"{CLOSURE_RUN_UID_MAX_CHARS} (грамматика имени записи, `ADR-080`)",
        )
    if warning_code not in WARNING_CODES:
        _raise(
            CLOSURE_ARG_CODE_UNKNOWN,
            f"код {warning_code!r} вне домена `WARNING_CODES` ({list(WARNING_CODES)}): написания "
            "и порядок перечня держит слой `packages/backtest/warnings.py`",
        )
    return select(BacktestWarningClosure).where(
        BacktestWarningClosure.run_uid == run_uid,
        BacktestWarningClosure.warning_code == warning_code,
    )


def closure_insert_statement(
    *,
    run_uid: str,
    warning_code: str,
    inputs_sha256: str,
    outcome_sha256: str,
    confirmed_by: UUID,
    confirmed_at: datetime,
    audit_id: int,
) -> Insert:
    """Оператор вставки ряда подтверждения: `INSERT … VALUES` (без `RETURNING`).

    `RETURNING id` навешивает исполнитель, а этот сборщик остаётся сверяемым **текстом** оффлайновой
    проверкой: оператор собирается один раз, и исполнитель, и сверка видят одно начертание
    (приём `ADR-098` п. 5, `ADR-105` п. 6 — «оффлайн и исполнитель видят один текст»).

    Никакого `ON CONFLICT` здесь нет и быть не может: `DO NOTHING` молча потерял бы закрытие
    (состояния нет, а вызов выглядит успешным), а `DO UPDATE SET` означал бы правку append-only
    ряда — отмену чужого согласия без события журнала. Единственный законный исход гонки — отказ
    уникальности, разбираемый ниже по имени охраны (приём `ADR-107` п. 6: у закрытия нет ветви
    замены, и это держит проверка оформления).
    """
    return pg_insert(BacktestWarningClosure).values(
        run_uid=run_uid,
        warning_code=warning_code,
        inputs_sha256=inputs_sha256,
        outcome_sha256=outcome_sha256,
        confirmed_by=confirmed_by,
        confirmed_at=confirmed_at,
        audit_id=audit_id,
    )


def _row_of(record: BacktestWarningClosure) -> ClosureRow:
    """Отображение строки отношения в `ClosureRow` — одна точка на все три чтения."""
    return ClosureRow(
        id=record.id,
        run_uid=record.run_uid,
        warning_code=record.warning_code,
        inputs_sha256=record.inputs_sha256,
        outcome_sha256=record.outcome_sha256,
        confirmed_by=record.confirmed_by,
        confirmed_at=record.confirmed_at,
        audit_id=record.audit_id,
        created_at=record.created_at,
    )


def _read_pair(session: Session, run_uid: str, warning_code: str) -> ClosureRow | None:
    record = session.execute(closure_pair_statement(run_uid, warning_code)).scalar_one_or_none()
    return None if record is None else _row_of(record)


def _journal_of(
    *,
    run_uid: str,
    warning_code: str,
    inputs_sha256: str,
    outcome_sha256: str,
    confirmed_by: UUID,
    confirmed_at: datetime,
    reason: str,
) -> AuditRecord:
    """Собрать запись журнала закрытия тем же примитивом, что и весь журнал (§8.7, `ADR-025`).

    `at` события и момент подтверждения — один и тот же момент: запись обязана описывать ровно то
    согласие, которое легло в ряд, иначе разбор журнала увидит пару «состояние есть, события нет»
    (`ADR-025` п. 2). Значения `details` — идентификаторы, код и отпечатки: запрещённых ключей
    политики `packages/identity/audit.py` среди них нет, а саму форму `details` проверяет
    примитив, а не этот модуль (второго определителя секретных ключей быть не может — `ADR-048`).
    """
    return make_record(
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


def _same_confirmation(
    row: ClosureRow, *, inputs_sha256: str, outcome_sha256: str, actor: UUID
) -> bool:
    """Тот ли это акт подтверждения: содержимое прогона и оператор.

    Дата и номер строки журнала в сравнение не входят намеренно: повтор доставки того же
    подтверждения обязан называться повтором, а расхождение по ним двум полям — это и есть
    «закрыто другим подтверждением» (`ADR-114` п. 3, п. 6).
    """
    return (
        row.inputs_sha256 == inputs_sha256
        and row.outcome_sha256 == outcome_sha256
        and row.confirmed_by == actor
    )


def _already_closed(
    row: ClosureRow,
    *,
    run_uid: str,
    warning_code: str,
    inputs_sha256: str,
    outcome_sha256: str,
    confirmed_by: UUID,
) -> ClosureWrite:
    return ClosureWrite(
        verdict=(
            CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY
            if _same_confirmation(
                row,
                inputs_sha256=inputs_sha256,
                outcome_sha256=outcome_sha256,
                actor=confirmed_by,
            )
            else CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY
        ),
        run_uid=run_uid,
        warning_code=warning_code,
        closure_id=None,
        audit_id=None,
        existing=row,
    )


def record_warning_closure(
    session: Session,
    record: RunRecord,
    warning_code: str,
    *,
    confirmed_by: UUID,
    confirmed_at: datetime,
    reason: str,
) -> ClosureWrite:
    """Закрыть код предупреждения этого прогона: ряд подтверждения плюс строка журнала одним вызовом.

    **Порядок ветвей — часть правила, а не деталь реализации.** Сначала проверки аргументов (до
    всякого обращения к базе), затем чтение пары, затем запись. Запись пары до чтения лишила бы
    исход «уже закрыто» прочитанного тела, а чтение пары после вставки прочло бы собственную
    строку и выдала повтор доставки как новое закрытие (находка `ADR-105` п. 5.1 — «счёт до»
    держался объектом, который перечитка обновила).

    **Отказ не пишет журнал.** Если ряд уже есть, вызов не пишет ни второго ряда (пара уникальна),
    ни строки журнала о попытке: события «попытка закрытия» в закрытом реестре §8.7 нет, а
    изобрести имя срез не вправе (`ADR-113`). Отказ называется вердиктом и прочитанным рядом, а не
    исключением: «это уже закрыто» — состояние, а не ошибка обращения.

    **Гонка двух сессий.** Если между чтением пары и `INSERT` ту же пару закрыла другая сессия,
    база отвечает `23505` на `uq_backtest_warning_closures_run_uid_warning_code`; транзакция
    откатывается целиком — вместе со строкой журнала, которую этот вызов уже добавил, — и исход
    перечитывается. Полуизменённого состояния не остаётся ни при одном исходе (`ADR-025` п. 6).

    **Что здесь не решается.** Достаточно ли прав у `confirmed_by`: носитель требует существования
    учётной записи (внешний ключ `fk_backtest_warning_closures_confirmed_by_users` с
    `ON DELETE RESTRICT`, а неизвестная запись называется отказом по имени охраны —
    `CLOSURE_ROW_ACTOR_UNKNOWN`), но ярус допуска раздела `§9.3` решает охрана маршрута
    (`ADR-097`), а не этот модуль.
    """
    if not isinstance(record, RunRecord):
        _raise(
            CLOSURE_ARG_RECORD_TYPE,
            f"ряд подтверждения выводится из разобранной записи прогона (`ADR-092`), получено "
            f"{type(record).__name__}: голое `run_uid` с двумя отпечатками параметрами не "
            "принимаются — иначе «закрыто» стало бы утверждением о произвольной тройке значений",
        )
    if warning_code not in WARNING_CODES:
        _raise(
            CLOSURE_ARG_CODE_UNKNOWN,
            f"код {warning_code!r} вне домена `WARNING_CODES` ({list(WARNING_CODES)})",
        )
    if not isinstance(confirmed_by, UUID):
        _raise(
            CLOSURE_ARG_ACTOR_MISSING,
            f"`confirmed_by` обязан быть UUID учётной записи, получено "
            f"{type(confirmed_by).__name__} ({confirmed_by!r})",
        )
    moment = _require_moment(confirmed_at, field="confirmed_at")
    if not isinstance(reason, str) or not reason.strip():
        _raise(
            CLOSURE_ARG_REASON_BLANK,
            "причина подтверждения обязана быть непустой: §11.4 требует явного подтверждения, а "
            "пустое пояснение явным не является",
        )
    if not CLOSURE_REASON_MIN_CHARS <= len(reason.strip()) <= CLOSURE_REASON_MAX_CHARS:
        _raise(
            CLOSURE_ARG_REASON_RANGE,
            f"причина подтверждения вне окна {CLOSURE_REASON_MIN_CHARS}…"
            f"{CLOSURE_REASON_MAX_CHARS} знаков",
        )

    run_uid = record.run_uid
    if not CLOSURE_RUN_UID_MIN_CHARS <= len(run_uid) <= CLOSURE_RUN_UID_MAX_CHARS:
        _raise(
            CLOSURE_ROW_NAME_WINDOW,
            f"имя прогона {run_uid!r} вне окна грамматики имени записи — такая запись не должна "
            "была быть прочитана вовсе (`ADR-080`)",
        )
    inputs_sha256 = record.digest_inputs()
    outcome_sha256 = record.digest_outcome()
    for field, value in (("inputs", inputs_sha256), ("outcome", outcome_sha256)):
        if not _is_hex_digest(value):
            _raise(
                CLOSURE_ROW_DIGEST_FORM,
                f"отпечаток половины {field} не соответствует форме "
                f"{CLOSURE_DIGEST_HEX_CHARS} шестнадцатеричных знаков: {value!r}",
            )

    before = _read_pair(session, run_uid, warning_code)
    if before is not None:
        return _already_closed(
            before,
            run_uid=run_uid,
            warning_code=warning_code,
            inputs_sha256=inputs_sha256,
            outcome_sha256=outcome_sha256,
            confirmed_by=confirmed_by,
        )

    journal_landed = False
    try:
        journal_id = append_audit_record(
            session,
            _journal_of(
                run_uid=run_uid,
                warning_code=warning_code,
                inputs_sha256=inputs_sha256,
                outcome_sha256=outcome_sha256,
                confirmed_by=confirmed_by,
                confirmed_at=moment,
                reason=reason,
            ),
        )
        journal_landed = True
        if journal_id <= 0:
            session.rollback()
            _raise(
                CLOSURE_JOURNAL_NOT_LINKED,
                f"журнал вернул номер строки {journal_id}, на который нельзя сослаться "
                "(`fk_backtest_warning_closures_audit_id_audit_log`)",
            )
        inserted = (
            session.execute(
                closure_insert_statement(
                    run_uid=run_uid,
                    warning_code=warning_code,
                    inputs_sha256=inputs_sha256,
                    outcome_sha256=outcome_sha256,
                    confirmed_by=confirmed_by,
                    confirmed_at=moment,
                    audit_id=journal_id,
                )
                # `.returning()` навешивает исполнитель, а сборщик оператора остаётся сверяемым
                # текстом оффлайн без базы (приём `ADR-098` п. 5, `ADR-105` п. 6).
                .returning(BacktestWarningClosure.id)
            )
            .scalars()
            .all()
        )
    except IntegrityError as error:
        session.rollback()
        sqlstate, name, text = _db_error_words(error)
        if (
            journal_landed
            and sqlstate == SQLSTATE_UNIQUE_VIOLATION
            and name == CLOSURE_UNIQUE_KEY_NAME
        ):
            raced = _read_pair(session, run_uid, warning_code)
            if raced is None:
                _raise(
                    CLOSURE_ROW_VANISHED,
                    f"база отказала охраной {name}, но ряда пары {run_uid!r}/{warning_code} "
                    "перечитать не удалось — состояние пары не читается",
                )
            return _already_closed(
                raced,
                run_uid=run_uid,
                warning_code=warning_code,
                inputs_sha256=inputs_sha256,
                outcome_sha256=outcome_sha256,
                confirmed_by=confirmed_by,
            )
        if not journal_landed:
            # Стадия решает род слова: отказал вставку строки журнала, а не ряда подтверждения.
            # Назвать её словом записываемого ряда — направить разбор к носителю, который к
            # отказу непричастен (тот же приём, что `ADR-105` п. 15 про моментные слова).
            _raise(
                CLOSURE_JOURNAL_NOT_LINKED,
                f"база отвергла строку события {CLOSURE_JOURNAL_ACTION} "
                f"({sqlstate or 'код не прочитан'}, охрана {name or 'не названа'}): {text} — "
                "ряд подтверждения не написан",
            )
        raise _write_refusal(error) from error
    except AuditRecordError as error:
        session.rollback()
        _raise(
            CLOSURE_JOURNAL_NOT_LINKED,
            f"примитив журнала отверг запись события {CLOSURE_JOURNAL_ACTION}: {error}",
        )
    except AuditAppendError as error:
        # Откат делает и примитив (он обязан свернуть собственную вставку — `ADR-025` п. 6), и
        # носитель: повторный `rollback` на уже свёрнутой транзакции безвреден, а молчаливая
        # надежда на чужой откат — нет. Ряд подтверждения при этом не писался вовсе.
        session.rollback()
        _raise(
            CLOSURE_JOURNAL_NOT_LINKED,
            f"журнал не принял строку события {CLOSURE_JOURNAL_ACTION}: {error} — ряд "
            "подтверждения не написан",
        )
    except DBAPIError as error:
        # Тот же откат целиком: «событие есть, состояния нет» и «состояние есть, события нет» —
        # обе половины запрещены (`ADR-025` п. 6). Род отказа выбирается стадией: база отказала
        # внутри примитива журнала — ряда подтверждения не писался вовсе, и называть отказ
        # словом записываемого ряда значило бы направить разбор не туда.
        session.rollback()
        if not journal_landed:
            sqlstate, name, text = _db_error_words(error)
            _raise(
                CLOSURE_JOURNAL_NOT_LINKED,
                f"база отвергла строку события {CLOSURE_JOURNAL_ACTION} "
                f"({sqlstate or 'код не прочитан'}, охрана {name or 'не названа'}): {text} — "
                "ряд подтверждения не написан",
            )
        raise _write_refusal(error) from error

    if len(inserted) != 1:
        session.rollback()
        _raise(
            CLOSURE_WRITE_COUNT_DIVERGED,
            f"вставка вернула {len(inserted)} идентификаторов вместо одного — ряд не опубликован, "
            "строка журнала откатана",
        )

    after = _read_pair(session, run_uid, warning_code)
    if after is None:
        session.rollback()
        _raise(
            CLOSURE_ROW_VANISHED,
            f"ряд {run_uid!r}/{warning_code} опубликован и не перечитывается по паре",
        )
    if after.id != inserted[0] or after.audit_id != journal_id:
        session.rollback()
        _raise(
            CLOSURE_ROW_DIVERGED,
            f"перечитанный ряд разошёлся с оператором: id {after.id!r} против {inserted[0]!r}, "
            f"audit_id {after.audit_id!r} против {journal_id!r}",
        )
    return ClosureWrite(
        verdict=CLOSURE_ROW_PUBLISHED,
        run_uid=run_uid,
        warning_code=warning_code,
        closure_id=after.id,
        audit_id=after.audit_id,
        existing=None,
    )


def warning_closure_row(session: Session, run_uid: str, warning_code: str) -> ClosureRow | None:
    """Ряд подтверждения этой пары, если он есть; `None` — «закрытия нет».

    `None` здесь — законный ответ на вопрос, а не отказ: «кода не закрывали» отличается от
    «мы не посмотрели» тем, что предикат пары исполнен в базе (приём `ADR-107` п. 9).
    """
    return _read_pair(session, run_uid, warning_code)


def _pair_conditions(
    run_uid: str,
    inputs_sha256: str | None,
    outcome_sha256: str | None,
) -> tuple[ColumnElement[bool], ...]:
    """Один предикат «прогон + половины содержимого» для перечня и для счётчика.

    Разных условий у перечня и у второго счёта быть не может: иначе «счётцы сошлись» означали бы
    совпадение двух разных вопросов (приём `ADR-105` п. 9, `ADR-107` п. 9).
    """
    if (inputs_sha256 is None) != (outcome_sha256 is None):
        _raise(
            CLOSURE_READ_ARG_UID,
            "половины содержимого передаются парой: одна половина отпечатка не отвечает на вопрос "
            "«то ли это содержимое прогона» (`ADR-092`)",
        )
    for field, value in (("inputs_sha256", inputs_sha256), ("outcome_sha256", outcome_sha256)):
        if value is not None and not _is_hex_digest(value):
            _raise(
                CLOSURE_READ_ARG_UID,
                f"отпечаток `{field}` не соответствует форме {CLOSURE_DIGEST_HEX_CHARS} знаков",
            )
    conditions: list[ColumnElement[bool]] = [BacktestWarningClosure.run_uid == run_uid]
    if inputs_sha256 is not None:
        conditions.append(BacktestWarningClosure.inputs_sha256 == inputs_sha256)
    if outcome_sha256 is not None:
        conditions.append(BacktestWarningClosure.outcome_sha256 == outcome_sha256)
    return tuple(conditions)


def warning_closure_rows(
    session: Session,
    run_uid: str,
    *,
    inputs_sha256: str | None = None,
    outcome_sha256: str | None = None,
) -> tuple[ClosureRow, ...]:
    """Ряды подтверждения прогона; при названных половинах — только под это содержимое.

    Половины контента передаются аргументами вызова, а не читаются из файла внутри носителя:
    второй путь к каталогу записей здесь не заводился (`ADR-080`). Перечень ограничен потолком
    `CLOSURE_ROWS_MAX`, а усечение называется отказом по паре счётов: молча усечённый перечень
    выглядел бы как «эти коды закрыты, остальные нет».
    """
    if not CLOSURE_RUN_UID_MIN_CHARS <= len(run_uid) <= CLOSURE_RUN_UID_MAX_CHARS:
        _raise(
            CLOSURE_READ_ARG_UID,
            f"имя прогона {run_uid!r} вне окна {CLOSURE_RUN_UID_MIN_CHARS}…"
            f"{CLOSURE_RUN_UID_MAX_CHARS}",
        )
    conditions = _pair_conditions(run_uid, inputs_sha256, outcome_sha256)
    rows = tuple(
        _row_of(item)
        for item in session.execute(
            select(BacktestWarningClosure)
            .where(*conditions)
            .order_by(BacktestWarningClosure.warning_code)
            .limit(CLOSURE_ROWS_MAX)
        )
        .scalars()
        .all()
    )
    total = int(
        session.execute(
            select(func.count()).select_from(BacktestWarningClosure).where(*conditions)
        ).scalar_one()
    )
    if len(rows) != min(total, CLOSURE_ROWS_MAX):
        raise WarningClosureDataError(
            f"{CLOSURE_READ_COUNT_DIVERGED}: перечня {len(rows)} строк, счётчик отвечает {total} "
            f"по тому же условию (потолок перечня {CLOSURE_ROWS_MAX})"
        )
    return rows


def closed_warning_codes(session: Session, record: RunRecord) -> frozenset[str]:
    """Какие коды этого прогона закрыты подтверждением — по содержимому, а не по имени.

    Два независимых счёта: перечень рядов и `count(*)` по тому же предикату. Расхождение красит
    отказом, а не отвечает множеством «половина закрыта»: карточка, показавшая «закрыто» по
    неполному чтению, разблокировала бы выпуск стратегии (граница `ADR-114` п. 6).
    """
    if not isinstance(record, RunRecord):
        _raise(
            CLOSURE_ARG_RECORD_TYPE,
            f"состояние закрытия выводится из разобранной записи прогона, получено "
            f"{type(record).__name__}",
        )
    rows = warning_closure_rows(
        session,
        record.run_uid,
        inputs_sha256=record.digest_inputs(),
        outcome_sha256=record.digest_outcome(),
    )
    return frozenset(row.warning_code for row in rows)


def count_warning_closures(session: Session, run_uid: str) -> int:
    """Число рядов подтверждения этого прогона — один агрегат, без перечня строк."""
    if not CLOSURE_RUN_UID_MIN_CHARS <= len(run_uid) <= CLOSURE_RUN_UID_MAX_CHARS:
        _raise(
            CLOSURE_READ_ARG_UID,
            f"имя прогона {run_uid!r} вне окна {CLOSURE_RUN_UID_MIN_CHARS}…"
            f"{CLOSURE_RUN_UID_MAX_CHARS}",
        )
    return int(
        session.execute(
            select(func.count())
            .select_from(BacktestWarningClosure)
            .where(BacktestWarningClosure.run_uid == run_uid)
        ).scalar_one()
    )


__all__: tuple[str, ...] = (
    "CLOSURE_ALL_REFUSALS",
    "CLOSURE_ARG_ACTOR_MISSING",
    "CLOSURE_ARG_CODE_UNKNOWN",
    "CLOSURE_ARG_MOMENT_MISSING",
    "CLOSURE_ARG_MOMENT_NOT_AWARE",
    "CLOSURE_ARG_REASON_BLANK",
    "CLOSURE_ARG_REASON_RANGE",
    "CLOSURE_ARG_RECORD_TYPE",
    "CLOSURE_BODY_COLUMNS",
    "CLOSURE_CONSTRAINT_UNRECOGNIZED",
    "CLOSURE_CONSTRAINT_WORDS",
    "CLOSURE_DIGEST_HEX_CHARS",
    "CLOSURE_GUARD_NAMES",
    "CLOSURE_JOURNAL_ACTION",
    "CLOSURE_JOURNAL_NOT_LINKED",
    "CLOSURE_KEY_COLUMNS",
    "CLOSURE_READ_ARG_UID",
    "CLOSURE_READ_COUNT_DIVERGED",
    "CLOSURE_READ_REFUSALS",
    "CLOSURE_REASON_MAX_CHARS",
    "CLOSURE_REASON_MIN_CHARS",
    "CLOSURE_ROWS_MAX",
    "CLOSURE_ROW_ACTOR_UNKNOWN",
    "CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY",
    "CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY",
    "CLOSURE_ROW_AUDIT_LINK_BROKEN",
    "CLOSURE_ROW_CODE_OUTSIDE_DOMAIN",
    "CLOSURE_ROW_DIGEST_FORM",
    "CLOSURE_ROW_DIVERGED",
    "CLOSURE_ROW_NAME_WINDOW",
    "CLOSURE_ROW_PUBLISHED",
    "CLOSURE_ROW_UNREADABLE",
    "CLOSURE_ROW_VANISHED",
    "CLOSURE_RUN_UID_MAX_CHARS",
    "CLOSURE_RUN_UID_MIN_CHARS",
    "CLOSURE_WRITE_COUNT_DIVERGED",
    "CLOSURE_WRITE_FAILED",
    "CLOSURE_WRITE_REFUSALS",
    "CLOSURE_WRITE_VERDICTS",
    "ClosureRow",
    "ClosureWrite",
    "WarningClosureDataError",
    "WarningClosureSetupError",
    "closed_warning_codes",
    "closure_insert_statement",
    "closure_pair_statement",
    "count_warning_closures",
    "record_warning_closure",
    "warning_closure_row",
    "warning_closure_rows",
)
