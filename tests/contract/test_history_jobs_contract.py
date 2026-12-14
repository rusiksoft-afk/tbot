"""Гейт среза `T-206` `R1`: чекпойнт range-загрузки истории (`ADR-099`).

Носитель — `packages/storage/history_jobs.py`. Гейт держит пять вещей:

1. **Слова, числа и перечни названы значениями и составами.** Подменённое значение слова
   (`HISTORY_JOB_PROGRESS_KEPT` = `"moved"`) ломает и разбор исходов: словарь
   `HISTORY_JOB_VERDICT_REASONS` связывает вердикт со словами причины по именам. Укороченный
   перечень состояний или переходов размывает границу домена, а `CHECK` схемы при этом не
   меняется.
2. **Знаки ветвей охраны — закрытый перечень с полом.** Снятие одной ветви
   (`stored_before.state not in HISTORY_JOB_ADVANCE_STATES`,
   `(stored_before.state, target) not in HISTORY_JOB_TRANSITIONS`) меняет поведение, но
   офлайн-тесты могут остаться зелёными: перечень знаков красит CI даже без смены поведения.
3. **Места отказа названы словом и числом.** Четыре места
   `HISTORY_JOB_WRITE_COUNT_DIVERGED` и четыре места `HISTORY_JOB_WRITE_ROW_VANISHED` — это
   независимые счёта «оператор задел ровно одну строку» (строки `RETURNING`) и «строка есть
   при перечитывании»; снятие одного счёта выглядит как упрощение кода.
4. **Тексты операторов заперты целиком** (объявление, шаг, охрана шага, смена состояния,
   охрана состояния, ключ чтения) и запрещены подмены (`DO UPDATE`, `<=` в охране шага,
   правка `checkpoint_ts` в операторе состояния). Исполнитель собирает тот же оператор через
   `build_*`, поэтому офлайн и база расходятся только вместе.
5. **Схема, права, реестр копий и шаг CI сверяются с носителем.** Девять имён `CHECK` живут
   в модели, в ревизии `0011`, в `deploy/backup/control_queries.toml` и в закрытом перечне
   носителя; четыре глагола `GRANT` в `deploy/postgres/roles.sql` и отсутствие `REVOKE`
   отличают `history_jobs` от append-only отношений (`ADR-025`, приём `ADR-098` п. 3.2);
   живой файл обязан вызываться шагом job'а `миграции` с `-rs`.

Проверки читают исходный текст и дерево носителя, а не исполняют обращения к базе: база
говорит о своих правилах в `tests/integration/test_history_jobs_db.py`.
"""

from __future__ import annotations

import ast
import collections
import inspect
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, cast

import yaml
from sqlalchemy import ColumnElement, String, Table, Update, create_engine
from sqlalchemy.dialects.postgresql import Insert

from packages.storage import history_jobs as carrier
from packages.storage import models
from packages.storage.partitions import MIN_PARTITION_MOMENT

CI_FILE = Path(".github/workflows/ci.yml")
ROLES_FILE = Path("deploy/postgres/roles.sql")
CONTROL_FILE = Path("deploy/backup/control_queries.toml")
REVISION_FILE = Path("migrations/versions/0011_history_jobs_checkpoint_rows.py")
ADR_FILE = Path("docs/adr/ADR-099-history-job-checkpoint-rows-upsert-and-guarded-progress-gate.md")
UNIT_FILE = Path("tests/unit/test_history_jobs_store.py")
LIVE_FILE = Path("tests/integration/test_history_jobs_db.py")

CARRIER_SOURCE = inspect.getsource(carrier)
CARRIER_TREE = ast.parse(CARRIER_SOURCE)
_DIALECT: Final = create_engine("postgresql+psycopg://tbot:tbot@127.0.0.1:5432/tbot").dialect

_K = carrier.HistoryJobKey(
    uid="cbot_spbf_0001",
    interval="1d",
    from_ts=MIN_PARTITION_MOMENT,
    to_ts=datetime(2017, 4, 1, tzinfo=UTC),
)
_MOMENT = datetime(2017, 2, 15, tzinfo=UTC)


def _норм(text: str) -> str:
    return " ".join(text.split())


# --- реестры ---------------------------------------------------------------------------------

#: Строковые константы носителя: имя обязано равняться значению; исключение — одна SQL-кодка.
CARRIER_WORD_NAMES: frozenset[str] = frozenset(
    {
        "HISTORY_JOB_CONSTRAINT_UNRECOGNIZED",
        "HISTORY_JOB_CONSTRAINT_VIOLATED",
        "HISTORY_JOB_FAILED_WITHOUT_REASON",
        "HISTORY_JOB_FINISH_WITHOUT_PROGRESS",
        "HISTORY_JOB_INTERVAL_BLANK",
        "HISTORY_JOB_KEPT_EXISTING",
        "HISTORY_JOB_KEPT_EXISTING_ROW",
        "HISTORY_JOB_MOMENT_BEFORE_FLOOR",
        "HISTORY_JOB_MOMENT_NOT_AWARE",
        "HISTORY_JOB_NAME_TOO_LONG",
        "HISTORY_JOB_OPENED",
        "HISTORY_JOB_OPENED_NEW_ROW",
        "HISTORY_JOB_OPEN_COUNT_DIVERGED",
        "HISTORY_JOB_OPEN_ROW_VANISHED",
        "HISTORY_JOB_PROGRESS_AFTER_RANGE",
        "HISTORY_JOB_PROGRESS_BEFORE_RANGE",
        "HISTORY_JOB_PROGRESS_KEPT",
        "HISTORY_JOB_PROGRESS_KEPT_EQUAL",
        "HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD",
        "HISTORY_JOB_PROGRESS_MOVED",
        "HISTORY_JOB_PROGRESS_MOVED_FORWARD",
        "HISTORY_JOB_PROGRESS_NOT_ALLOWED",
        "HISTORY_JOB_RANGE_REVERSED",
        "HISTORY_JOB_READ_COUNT_UNMEASURED",
        "HISTORY_JOB_REASON_BLANK",
        "HISTORY_JOB_REASON_TOO_LONG",
        "HISTORY_JOB_STATE_CHANGED",
        "HISTORY_JOB_STATE_CHANGED_BY_TRANSITION",
        "HISTORY_JOB_STATE_CONCURRENT_CHANGE",
        "HISTORY_JOB_STATE_FINISHED_IS_FINAL",
        "HISTORY_JOB_STATE_KEPT",
        "HISTORY_JOB_STATE_KEPT_ALREADY_IN_STATE",
        "HISTORY_JOB_STATE_TRANSITION_REFUSED",
        "HISTORY_JOB_STATE_UNKNOWN",
        "HISTORY_JOB_UID_BLANK",
        "HISTORY_JOB_WRITE_COUNT_DIVERGED",
        "HISTORY_JOB_WRITE_ROW_VANISHED",
    }
)
CARRIER_WORD_EXCEPTIONS: dict[str, str] = {"SQLSTATE_CHECK_VIOLATION": "23514"}

CARRIER_NUMBER_VALUES: dict[str, int] = {"NAME_MAX_CHARS": 200, "REASON_MAX_CHARS": 500}

#: Составы перечней. Значения-эталоны берутся из `models` там, где держатель один (домен
#: состояний и имена ключа/индекса), и записаны кортежами там, где перечень живёт в носителе.
CARRIER_REGISTRY_MEMBERS: dict[str, tuple[object, ...]] = {
    "HISTORY_JOB_KEY_COLUMNS": ("uid", "interval", "from_ts", "to_ts"),
    "HISTORY_JOB_PAYLOAD_COLUMNS": ("checkpoint_ts", "state", "error"),
    "HISTORY_JOB_STATES": models.HISTORY_JOB_STATES,
    "HISTORY_JOB_ADVANCE_STATES": ("in_progress",),
    "HISTORY_JOB_FINAL_STATES": ("finished",),
    "HISTORY_JOB_UNFINISHED_STATES": ("pending", "in_progress", "failed"),
    "HISTORY_JOB_TRANSITIONS": (
        ("pending", "in_progress"),
        ("in_progress", "finished"),
        ("pending", "failed"),
        ("in_progress", "failed"),
        ("failed", "in_progress"),
    ),
    "HISTORY_JOB_OPEN_VERDICTS": ("HISTORY_JOB_OPENED", "HISTORY_JOB_KEPT_EXISTING"),
    "HISTORY_JOB_ADVANCE_VERDICTS": ("HISTORY_JOB_PROGRESS_MOVED", "HISTORY_JOB_PROGRESS_KEPT"),
    "HISTORY_JOB_STATE_VERDICTS": ("HISTORY_JOB_STATE_CHANGED", "HISTORY_JOB_STATE_KEPT"),
    "HISTORY_JOB_ROW_REFUSALS": (
        "HISTORY_JOB_UID_BLANK",
        "HISTORY_JOB_INTERVAL_BLANK",
        "HISTORY_JOB_NAME_TOO_LONG",
        "HISTORY_JOB_MOMENT_NOT_AWARE",
        "HISTORY_JOB_MOMENT_BEFORE_FLOOR",
        "HISTORY_JOB_RANGE_REVERSED",
        "HISTORY_JOB_PROGRESS_BEFORE_RANGE",
        "HISTORY_JOB_PROGRESS_AFTER_RANGE",
        "HISTORY_JOB_STATE_UNKNOWN",
        "HISTORY_JOB_REASON_BLANK",
        "HISTORY_JOB_REASON_TOO_LONG",
    ),
    "HISTORY_JOB_WRITE_REFUSALS": (
        "HISTORY_JOB_PROGRESS_NOT_ALLOWED",
        "HISTORY_JOB_STATE_TRANSITION_REFUSED",
        "HISTORY_JOB_STATE_FINISHED_IS_FINAL",
        "HISTORY_JOB_FAILED_WITHOUT_REASON",
        "HISTORY_JOB_FINISH_WITHOUT_PROGRESS",
        "HISTORY_JOB_STATE_CONCURRENT_CHANGE",
        "HISTORY_JOB_WRITE_ROW_VANISHED",
        "HISTORY_JOB_WRITE_COUNT_DIVERGED",
        "HISTORY_JOB_OPEN_ROW_VANISHED",
        "HISTORY_JOB_OPEN_COUNT_DIVERGED",
        "HISTORY_JOB_CONSTRAINT_VIOLATED",
        "HISTORY_JOB_CONSTRAINT_UNRECOGNIZED",
    ),
    "HISTORY_JOB_READ_REFUSALS": ("HISTORY_JOB_READ_COUNT_UNMEASURED",),
    "HISTORY_JOB_KNOWN_CONSTRAINTS": (
        "pk_history_jobs",
        models.HISTORY_JOB_UNIQUE_KEY_NAME,
        "ck_history_jobs_uid_not_blank",
        "ck_history_jobs_interval_not_blank",
        "ck_history_jobs_range_ordered",
        "ck_history_jobs_checkpoint_inside_range",
        "ck_history_jobs_error_not_blank",
        "ck_history_jobs_failed_names_error",
        "ck_history_jobs_finished_has_progress",
        "ck_history_jobs_pending_has_no_progress",
        "ck_history_jobs_state",
    ),
}

#: Ключи, по которым носитель разбирает отказ базы: снятый ключ превращает `23514` в
#: `HISTORY_JOB_CONSTRAINT_UNRECOGNIZED`, а пустое имя ограничения — в хвост сообщения.
CARRIER_ATTRIBUTE_KEYS: frozenset[str] = frozenset(
    {"sqlstate", "diag", "constraint_name", "message_default", "args"}
)

#: Места отказа: слово -> число мест в носителе (снятое или добавленное место красит CI).
CARRIER_RAISE_COUNTS: dict[str, int] = {
    "HISTORY_JOB_WRITE_COUNT_DIVERGED": 4,
    "HISTORY_JOB_WRITE_ROW_VANISHED": 4,
    "HISTORY_JOB_MOMENT_NOT_AWARE": 2,
    "HISTORY_JOB_PROGRESS_NOT_ALLOWED": 2,
    "HISTORY_JOB_NAME_TOO_LONG": 1,
    "HISTORY_JOB_MOMENT_BEFORE_FLOOR": 1,
    "HISTORY_JOB_RANGE_REVERSED": 1,
    "HISTORY_JOB_REASON_BLANK": 1,
    "HISTORY_JOB_REASON_TOO_LONG": 1,
    "HISTORY_JOB_STATE_UNKNOWN": 1,
    "HISTORY_JOB_PROGRESS_BEFORE_RANGE": 1,
    "HISTORY_JOB_PROGRESS_AFTER_RANGE": 1,
    "HISTORY_JOB_OPEN_COUNT_DIVERGED": 1,
    "HISTORY_JOB_OPEN_ROW_VANISHED": 1,
    "HISTORY_JOB_STATE_FINISHED_IS_FINAL": 1,
    "HISTORY_JOB_STATE_TRANSITION_REFUSED": 1,
    "HISTORY_JOB_FINISH_WITHOUT_PROGRESS": 1,
    "HISTORY_JOB_STATE_CONCURRENT_CHANGE": 1,
    "HISTORY_JOB_READ_COUNT_UNMEASURED": 1,
    "HISTORY_JOB_FAILED_WITHOUT_REASON": 1,
}
CARRIER_RAISE_MIN: int = 27

#: Закрытый перечень знаков ветвей охраны (условие `if` целиком, `ast.unparse`).
CARRIER_GUARD_MARKS: tuple[str, ...] = (
    "not isinstance(value, str) or not value.strip()",
    "len(value) > NAME_MAX_CHARS",
    "not isinstance(value, datetime)",
    "value.tzinfo is None or value.utcoffset() is None",
    "value < MIN_PARTITION_MOMENT",
    "until <= since",
    "len(value) > REASON_MAX_CHARS",
    "not isinstance(value, str) or value not in HISTORY_JOB_STATES",
    "moment < key.from_ts",
    "moment > key.to_ts",
    "constraint in HISTORY_JOB_KNOWN_CONSTRAINTS",
    "len(returned) > 1",
    "row is None",
    "returned",
    "stored_before is None",
    "stored_before.state not in HISTORY_JOB_ADVANCE_STATES",
    "stored_after is None",
    "stored_after.checkpoint_ts == progress",
    "not returned",
    "stored_before.state == target",
    "stored_before.state in HISTORY_JOB_FINAL_STATES",
    "(stored_before.state, target) not in HISTORY_JOB_TRANSITIONS",
    "target == HISTORY_JOB_FAILED_STATE",
    "target == HISTORY_JOB_FINISHED_STATE and stored_before.checkpoint_ts != stored_before.to_ts",
    "stored_after.state != target",
    "only_unfinished",
    "value is None",
    "reason not in HISTORY_JOB_ALL_REFUSALS",
    "self.state not in HISTORY_JOB_STATES",
    "self.error is not None and (not self.error.strip())",
    "self.checkpoint_ts is not None and (not self.from_ts <= self.checkpoint_ts <= self.to_ts)",
    "self.verdict not in HISTORY_JOB_ALL_VERDICTS",
    "self.reason not in HISTORY_JOB_VERDICT_REASONS[self.verdict]",
    "stored_before.checkpoint_ts == progress and (not returned)",
    "stored_after.state != HISTORY_JOB_IN_PROGRESS_STATE",
    "reason_text is None",
)
CARRIER_GUARD_MARK_MIN: int = 42

#: Вызовы, обязанные оставаться в теле каждого исполнителя: сборка оператора, счёт строк
#: `RETURNING`, перечитывание по натуральному ключу.
CARRIER_EXEC_CALLS: dict[str, tuple[str, ...]] = {
    "open_history_job": ("build_open_statement", "session.execute", "fetchall", "_read_row"),
    "advance_history_job_checkpoint": (
        "build_advance_statement",
        "session.execute",
        "fetchall",
        "_read_row",
    ),
    "set_history_job_state": (
        "build_state_statement",
        "session.execute",
        "fetchall",
        "_read_row",
    ),
}

#: Охраны вшиваются в `WHERE` того же оператора — отдельного «условия в python» быть не может.
CARRIER_BUILDER_GUARDS: dict[str, str] = {
    "build_advance_statement": "build_advance_guard",
    "build_state_statement": "build_state_guard",
    "build_advance_guard": "HISTORY_JOB_IN_PROGRESS_STATE",
    "build_state_guard": "expected",
}

#: Что обязано остаться в теле каждой сборки: `ON CONFLICT` по перечню ключа, общий предикат
#: ключа, `RETURNING` как второй счёт.
CARRIER_BUILDER_MARKS: dict[str, tuple[str, ...]] = {
    "build_open_statement": ("on_conflict_do_nothing", "HISTORY_JOB_KEY_COLUMNS"),
    "build_advance_statement": ("key_conditions", "returning"),
    "build_state_statement": ("key_conditions", "returning"),
}
CARRIER_READ_CALLS: tuple[str, ...] = (
    "key_conditions",
    "populate_existing",
    "unique()",
    "one_or_none()",
    "session.execute",
)

#: Полный текст оператора: имя сборки -> эталон (замер головы).
CARRIER_STATEMENT_TEXTS: dict[str, str] = {
    "build_open_statement": _норм(
        "INSERT INTO history_jobs (id, uid, interval, from_ts, to_ts, checkpoint_ts, state, "
        "error) VALUES (%(id)s::UUID, %(uid)s::VARCHAR, %(interval)s::VARCHAR, "
        "%(from_ts)s::TIMESTAMP WITH TIME ZONE, %(to_ts)s::TIMESTAMP WITH TIME ZONE, "
        "%(checkpoint_ts)s::TIMESTAMP WITH TIME ZONE, %(state)s::VARCHAR, %(error)s::VARCHAR) "
        "ON CONFLICT (uid, interval, from_ts, to_ts) DO NOTHING"
    ),
    "build_advance_statement": _норм(
        "UPDATE history_jobs SET checkpoint_ts=%(checkpoint_ts)s::TIMESTAMP WITH TIME ZONE, "
        "updated_at=now() WHERE history_jobs.uid = %(uid_1)s::VARCHAR AND history_jobs.interval "
        "= %(interval_1)s::VARCHAR AND history_jobs.from_ts = "
        "%(from_ts_1)s::TIMESTAMP WITH TIME ZONE AND history_jobs.to_ts = "
        "%(to_ts_1)s::TIMESTAMP WITH TIME ZONE AND history_jobs.state = %(state_1)s::VARCHAR "
        "AND (history_jobs.checkpoint_ts IS NULL OR history_jobs.checkpoint_ts < "
        "%(checkpoint_ts_1)s::TIMESTAMP WITH TIME ZONE) RETURNING history_jobs.id"
    ),
    "build_advance_guard": _норм(
        "history_jobs.state = %(state_1)s::VARCHAR AND (history_jobs.checkpoint_ts IS NULL OR "
        "history_jobs.checkpoint_ts < %(checkpoint_ts_1)s::TIMESTAMP WITH TIME ZONE)"
    ),
    "build_state_statement": _норм(
        "UPDATE history_jobs SET state=%(state)s::VARCHAR, error=%(error)s::VARCHAR, "
        "updated_at=now() WHERE history_jobs.uid = %(uid_1)s::VARCHAR AND history_jobs.interval "
        "= %(interval_1)s::VARCHAR AND history_jobs.from_ts = "
        "%(from_ts_1)s::TIMESTAMP WITH TIME ZONE AND history_jobs.to_ts = "
        "%(to_ts_1)s::TIMESTAMP WITH TIME ZONE AND history_jobs.state = %(state_1)s::VARCHAR "
        "RETURNING history_jobs.id"
    ),
    "build_state_guard": _норм("history_jobs.state = %(state_1)s::VARCHAR"),
    "key_conditions": _норм(
        " and ".join(
            [
                "history_jobs.uid = %(uid_1)s::VARCHAR",
                "history_jobs.interval = %(interval_1)s::VARCHAR",
                "history_jobs.from_ts = %(from_ts_1)s::TIMESTAMP WITH TIME ZONE",
                "history_jobs.to_ts = %(to_ts_1)s::TIMESTAMP WITH TIME ZONE",
            ]
        )
    ),
}

#: Запрещённые приёмы в слое строк: второй переносчик, обещание привилегий, сырой SQL, свой
#: коммит, свой источник времени, правка или удаление строк.
CARRIER_FORBIDDEN_TOKENS: tuple[str, ...] = (
    "text(",
    "GRANT ",
    "REVOKE ",
    "CREATE TABLE",
    "ALTER TABLE",
    "DROP ",
    "psycopg2",
    "subprocess",
    "nextval",
    "session.commit",
    "session.rollback",
    "session.flush",
    "float(",
    "datetime.now(",
    "utcnow(",
    ".delete(",
    "DO UPDATE",
    "TRUNCATE",
)

#: Имена оффлайн-проб среза: переименование в не-тест снимает половину доказательства.
SLICE_TEST_NAMES_099: tuple[str, ...] = (
    "test_повтор_объявления_того_же_диапазона_не_создаёт_дублей",
    "test_шаг_чекпойнта_несёт_охрану_текстом_которая_заперта_целиком",
    "test_охрана_шага_отказывается_на_подменах_сравнения_и_состояния",
    "test_завершение_требует_доведённого_до_конца_диапазона",
    "test_остановка_требует_названной_причины",
    "test_граница_длины_причины_измеряется_на_самой_границе",
    "test_перечитывание_идёт_независимо_от_карты_идентичности",
    "test_носитель_не_исполняет_ddl_и_не_управляет_транзактом",
    "test_тексты_отказов_сверены_закрытым_реестром_фрагментов",
    "test_документация_слоя_сверяется_закрытым_реестром_первых_строк",
    "test_отказ_без_текста_базы_не_подставляет_служебное_слово",
)

#: Реестры текста носителя: проза отказа и первая строка документации не имеют права
#: меняться молча (находки матрицы семейства `S`), поэтому имена реестров запинены здесь же:
#: снятый реестр красит гейт, а не смягчает половину доказательства.
SLICE_TEXT_REGISTRIES_099: tuple[str, ...] = (
    "MESSAGE_FRAGMENT_CLAIMS",
    "DOCSTRING_FIRST_LINE_CLAIMS",
)
MIN_SLICE_TEXT_REGISTRIES_099: int = 2
SLICE_TEST_FILES_099: tuple[str, ...] = (
    "tests/unit/test_history_jobs_store.py",
    "tests/contract/test_history_jobs_contract.py",
    "tests/integration/test_history_jobs_db.py",
)
MIN_SLICE_TEST_FILES_099: int = 3

#: Шаг job'а `миграции`: живой файл обязан вызываться, и вызов обязан показывать пропуски.
LIVE_STEP_MARKS: tuple[str, ...] = ("TZ §4.4", "ADR-099", "T-206 R1", "чекпойнт range-загрузки")
MIN_LIVE_STEP_RUNS: int = 1

#: Как живая половина ставит роль приложения: `SET ROLE` живёт всё время соединения, а сеанс
#: обязан дописывать это соединение до базы. Находка первого живого прогона `49231776015`:
#: носитель доложил `вставлено`, а соединение владельца схемы насчитало ноль строк.
LIVE_ROLE_MARKS: tuple[str, ...] = (
    "event.listen(",
    "app_engine.dispose()",
    "49231776015",
)
MIN_LIVE_ROLE_MARKS: int = 3

#: Второй счёт порядка колонок и третий счёт «правки строки не было». Каталог печати печатает
#: `interval` в двойных кавычках, поэтому порядок колонок держит ещё и каталог, где кавычков нет,
#: а исход «показано» обязан не двигать свежесть ряда.
LIVE_SECOND_COUNT_MARKS: tuple[str, ...] = (
    "unnest(c.conkey)",
    "unnest(i.indkey::int4[])",
    "select updated_at from history_jobs",
    "HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD",
)
MIN_LIVE_SECOND_COUNT_MARKS: int = 4

#: Отметки оформления: каждое обязано встречаться не реже пола.
ADR_099_MARKER_FLOORS: dict[str, int] = {
    "AC-market-data-02": 2,
    "REQ-market-data-02": 2,
    "uq_history_jobs_uid_interval_from_ts_to_ts": 2,
    "ck_history_jobs_finished_has_progress": 2,
    "ck_history_jobs_checkpoint_inside_range": 1,
    "HISTORY_JOB_PROGRESS_AFTER_RANGE": 1,
    "HISTORY_JOB_WRITE_COUNT_DIVERGED": 2,
    "packages/storage/history_jobs.py": 1,
    "tests/integration/test_history_jobs_db.py": 1,
    "ADR-018": 2,
    "ADR-025": 1,
    "ADR-051": 2,
    "ADR-098": 1,
    "ADR-040": 1,
    "0011": 4,
    "49231776015": 1,
    "populate_existing": 1,
}
ADR_099_REFUSAL_WORDS_MIN: int = 20

#: Границы этого гейта сверяются таблицей оформления: имя константы -> ожидание.
FLOOR_FORMS_099: dict[str, int] = {
    "CARRIER_GUARD_MARK_MIN": 42,
    "CARRIER_RAISE_MIN": 27,
    "MIN_SLICE_TEST_FILES_099": 3,
    "ADR_099_REFUSAL_WORDS_MIN": 20,
    "MIN_STATE_CHECK_NAMES": 9,
    "MIN_LIVE_STEP_RUNS": 1,
    "MIN_ADR_099_MARKERS": 17,
    "MIN_LIVE_ROLE_MARKS": 3,
    "MIN_LIVE_SECOND_COUNT_MARKS": 4,
    "MIN_SLICE_TEXT_REGISTRIES_099": 2,
}
MIN_ADR_099_MARKERS: int = 17

CONTROL_ROW_NAMES: tuple[str, ...] = (
    "history_jobs_unique_key",
    "history_jobs_checks",
    "history_jobs_count",
    "history_jobs_states",
)


def _check_constraint_names() -> tuple[str, ...]:
    """Имена ограничений формы, которые выставила модель (девять `ck_history_jobs_*`)."""
    таблица = cast(Table, models.HistoryJobRecord.__table__)
    return tuple(
        sorted(
            str(constraint.name)
            for constraint in таблица.constraints
            if getattr(constraint, "name", None)
            and str(constraint.name).startswith("ck_history_jobs_")
        )
    )


MIN_STATE_CHECK_NAMES: int = 9

# --- разбор дерева ---------------------------------------------------------------------------


def _module_assign_names(tree: ast.Module, kind: str) -> dict[str, ast.expr]:
    found: dict[str, ast.expr] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        if len(targets) != 1 or not isinstance(targets[0], ast.Name):
            continue
        name = targets[0].id
        if isinstance(value, ast.Constant) and kind in {"str", "int"}:
            написанное = value.value
            законно = (kind == "str" and isinstance(написанное, str)) or (
                kind == "int" and isinstance(написанное, int) and not isinstance(написанное, bool)
            )
            if законно:
                found[name] = value
        elif kind == "tuple" and isinstance(value, ast.Tuple | ast.List):
            found[name] = value
    return found


def _raise_word_counts(tree: ast.Module) -> dict[str, int]:
    counts: collections.Counter[str] = collections.Counter()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Raise) or node.exc is None:
            continue
        for sub in ast.walk(node.exc):
            if isinstance(sub, ast.Name) and sub.id.startswith("HISTORY_JOB_"):
                counts[sub.id] += 1
    return dict(counts)


def _unparsed_conditions(tree: ast.Module) -> list[str]:
    """Текст каждого условия `if` отдельно: знак сверяется точным совпадением."""
    return [ast.unparse(node.test) for node in ast.walk(tree) if isinstance(node, ast.If)]


def _sql(элемент: ColumnElement[bool] | Update | Insert) -> str:
    """Тот же оператор, что видит исполнитель: тексты сверяются по боевому диалекту psycopg."""
    return _норм(str(элемент.compile(dialect=_DIALECT)))


def _function_source(name: str) -> str:
    return inspect.getsource(getattr(carrier, name))


# --- пробы -----------------------------------------------------------------------------------


def test_слова_носителя_названы_значениями() -> None:
    """Каждое слово отказа и вердикта называется своим именем, а не литералом в ветви."""
    for name in CARRIER_WORD_NAMES:
        assert getattr(carrier, name) == name, f"{name}: значение обязано равняться имени"
    for name, value in CARRIER_WORD_EXCEPTIONS.items():
        assert getattr(carrier, name) == value, f"{name}: значение обязано быть {value!r}"
    measured = set(_module_assign_names(CARRIER_TREE, "str"))
    declared = CARRIER_WORD_NAMES | set(CARRIER_WORD_EXCEPTIONS)
    assert measured == declared, (
        "строковые константы носителя разошлись с реестром: в носителе "
        f"{sorted(measured - declared)}, в реестре {sorted(declared - measured)}"
    )


def test_числа_носителя_названы_значениями_а_база_их_не_дублирует() -> None:
    """Потолки длин — числа носителя; у `error` в схеме потолка длины нет намеренно.

    Два держателя одного числа (носитель и `CHECK`) обязательно разъедутся, а
    `ck_history_jobs_error_length` уже называет 500 текстом ограничения: гейт обязан
    заметить, если у колонки появится `VARCHAR(n)`.
    """
    for name, value in CARRIER_NUMBER_VALUES.items():
        assert getattr(carrier, name) == value, f"{name} обязан быть {value}"
    measured = {
        name: node.value
        for name, node in _module_assign_names(CARRIER_TREE, "int").items()
        if isinstance(node, ast.Constant) and isinstance(node.value, int)
    }
    assert (
        measured == CARRIER_NUMBER_VALUES
    ), f"числовые константы носителя разошлись с реестром: в носителе {measured!r}"
    column = cast(Table, models.HistoryJobRecord.__table__).c["error"]
    assert cast(String, column.type).length is None, (
        "у `error` в схеме появился потолок длины: носитель и база стали держать одно число "
        "вдвоём"
    )
    counts = _raise_word_counts(CARRIER_TREE)
    for word in ("HISTORY_JOB_NAME_TOO_LONG", "HISTORY_JOB_REASON_TOO_LONG"):
        assert counts.get(word, 0) >= 1, f"отказ {word} больше не выставляется явно"
    assert carrier.NAME_MAX_CHARS == 200, "потолок длины опознавателя уехал без правки оформления"
    assert carrier.REASON_MAX_CHARS == 500, "потолок длины причины уехал без правки оформления"


def test_перечни_носителя_сверяются_составами_поэлементно() -> None:
    """Состав каждого перечня заперт: укороченный перечень состояний не красит `CHECK` схемы."""
    for name, members in CARRIER_REGISTRY_MEMBERS.items():
        value = tuple(getattr(carrier, name))
        assert value == tuple(members), (
            f"{name}: состав {value!r} расходится с реестром {tuple(members)!r} — перечень "
            "укорочен или переставлен"
        )
    measured = set(_module_assign_names(CARRIER_TREE, "tuple"))
    assert measured == set(CARRIER_REGISTRY_MEMBERS), (
        "перечни носителя разошлись с реестром: в носителе "
        f"{sorted(measured - set(CARRIER_REGISTRY_MEMBERS))}, в реестре "
        f"{sorted(set(CARRIER_REGISTRY_MEMBERS) - measured)}"
    )


def test_состояния_переходы_и_терминальность_замкнуты() -> None:
    """Четыре состояния, пять переходов и «из `finished` выхода нет» — один перечень на слой.

    Открытый список переходов означал бы, что переход `finished → in_progress` возможен без
    правки гейта. `pending → finished` отсутствует намеренно: «готово» без доведённого
    чекпойнта запрещено §4.4, а `ck_history_jobs_finished_has_progress` держит это базой.
    """
    assert len(carrier.HISTORY_JOB_STATES) == 4
    assert len(carrier.HISTORY_JOB_TRANSITIONS) == 5
    переходы = set(carrier.HISTORY_JOB_TRANSITIONS)
    assert (
        ("finished", "in_progress") not in переходы
    ), "из `finished` разрешён переход: `AC-market-data-02` перестаёт держаться состоянием"
    assert (
        ("pending", "finished") not in переходы
    ), "появился переход `pending → finished`: «готово» без доведённого чекпойпта законно"
    assert ("failed", "in_progress") in переходы, (
        "пропал переход `failed → in_progress`: «продолжить с сохранённого чекпойпта» стало"
        " бы невозможно, а `REQ-market-data-02` требует именно продолжения"
    )
    незавершённые = set(carrier.HISTORY_JOB_UNFINISHED_STATES)
    assert незавершённые == set(carrier.HISTORY_JOB_STATES) - set(
        carrier.HISTORY_JOB_FINAL_STATES
    ), "счёт «незавершённые» разошёлся с «не терминальные»: два перечня на одно свойство"
    assert set(carrier.HISTORY_JOB_ADVANCE_STATES) == {"in_progress"}, (
        "шаг чекпойпта разрешён не тем состояниям: правка позиции у `pending` или у закрытой"
        " загрузке становится достижимой"
    )
    assert models.HISTORY_JOB_STATES == carrier.HISTORY_JOB_STATES, (
        "домен состояний имеет второе написание: текст `CHECK` в модели и в ревизии `0011`"
        " собран из `models`, а разбор носителя читает свой список"
    )


def test_слова_исходов_связаны_с_вердиктами_и_полны() -> None:
    """Связь «вердикт → возможные слова причины» закрыта и покрывает все слова отказа.

    Слово отказа без родителя в словаре означает, что `HistoryJobResult` принимает причину,
    которой у этого исхода не бывает: «строка не найдена» рядом с `opened` неотличима от
    несостоявшейся вставки.
    """
    вердикты = set(
        carrier.HISTORY_JOB_OPEN_VERDICTS
        + carrier.HISTORY_JOB_ADVANCE_VERDICTS
        + carrier.HISTORY_JOB_STATE_VERDICTS
    )
    assert вердикты == set(carrier.HISTORY_JOB_ALL_VERDICTS), (
        "перечень вердиктов разошёлся с суммой трёх исходов: `HISTORY_JOB_ALL_VERDICTS`"
        " превратился в четвёртый список"
    )
    assert (
        set(carrier.HISTORY_JOB_VERDICT_REASONS) == вердикты
    ), "словарь причин покрывает не все вердикты: исход без причины неотличим от пропущенного"
    покрыто = set().union(*(set(value) for value in carrier.HISTORY_JOB_VERDICT_REASONS.values()))
    assert покрыто == set(carrier.HISTORY_JOB_ALL_REASONS), (
        "`HISTORY_JOB_ALL_REASONS` разошёлся со значением словаря: перечень причин выведен"
        " второй, независимой склейкой"
    )
    assert not (покрыто & вердикты), (
        f"слово вердикта стало причиной другого вердикта: {sorted(покрыто & вердикты)} — исход"
        " и его причина перестали быть различными словами"
    )
    for вердикт in sorted(вердикты):
        assert carrier.HISTORY_JOB_VERDICT_REASONS[вердикт], (
            f"у вердикта {вердикт} пустой перечень законных причин: исход без причины"
            " неотличим от пропущенного"
        )
    отказ = set(carrier.HISTORY_JOB_ALL_REFUSALS)
    assert not (отказ & покрыто), (
        "слово отказа стало законной причиной вердикта: «строка не найдена» рядом с `opened`"
        " неотличимо от несостоявшейся вставки"
    )
    assert len(отказ) == 24, (
        f"отказов {len(отказ)}, ожидание 24: закрытый перечень укорочен или расширен без правки"
        " оформления и гейта"
    )


def test_места_отказа_названы_словом_и_числом() -> None:
    """Четыре места `WRITE_COUNT_DIVERGED` и четыре `WRITE_ROW_VANISHED` — два счёта на шаг.

    Снятие одного из них (сверки числа строк `RETURNING` или перечитывания) выглядит как
    упрощение кода, но лишает среза контроля «оператор задел ровно одну строку»: `UPDATE`
    по неполному ключу задел бы несколько строк, а перечитывание вернуло бы первую.
    """
    counts = _raise_word_counts(CARRIER_TREE)
    for word, expected in CARRIER_RAISE_COUNTS.items():
        assert counts.get(word, 0) == expected, (
            f"{word}: мест отказа {counts.get(word, 0)}, ожидание {expected} — снятое или"
            " добавленное место красит CI"
        )
    total = sum(counts.get(word, 0) for word in CARRIER_RAISE_COUNTS)
    assert total >= CARRIER_RAISE_MIN, (
        f"мест отказа {total}, пол {CARRIER_RAISE_MIN}: снятая ветвь красна даже тогда,"
        " когда поведение не меняется"
    )
    использовано = {
        node.id
        for node in ast.walk(CARRIER_TREE)
        if isinstance(node, ast.Name) and node.id.startswith("HISTORY_JOB_")
    }
    missing = sorted(set(carrier.HISTORY_JOB_ALL_REFUSALS) - использовано)
    assert not missing, f"слова отказа не выставляются ни одной ветвью: {missing}"
    объявлено = (
        set(carrier.HISTORY_JOB_ALL_REFUSALS)
        | set(carrier.HISTORY_JOB_ALL_VERDICTS)
        | set(carrier.HISTORY_JOB_ALL_REASONS)
        | set(CARRIER_REGISTRY_MEMBERS)
        | set(CARRIER_WORD_NAMES)
        | set(models.HISTORY_JOB_STATES)
        | {
            "HISTORY_JOB_ALL_REFUSALS",
            "HISTORY_JOB_ALL_VERDICTS",
            "HISTORY_JOB_ALL_REASONS",
            "HISTORY_JOB_VERDICT_REASONS",
            "HISTORY_JOB_ROW_FIELDS",
            "HISTORY_JOB_UNIQUE_KEY_NAME",
            "HISTORY_JOB_STATE_INDEX_NAME",
            "HISTORY_JOB_PENDING_STATE",
            "HISTORY_JOB_IN_PROGRESS_STATE",
            "HISTORY_JOB_FINISHED_STATE",
            "HISTORY_JOB_FAILED_STATE",
        }
    )
    чужие = sorted(
        name for name in использовано if name.startswith("HISTORY_JOB_") and name not in объявлено
    )
    assert not чужие, f"вне закрытых перечней используются слова: {чужие}"


def test_охраны_значений_стоят_на_своих_местах() -> None:
    """Отказ называет только слово из закрытого перечня, а строка — только состояние из домена.

    Без этих ветвей «причина несуществовавшего отказа» и «строка с состоянием вне домена»
    доходили бы до ответа как законные значения.
    """
    условия = set(_unparsed_conditions(CARRIER_TREE))
    for mark in (
        "reason not in HISTORY_JOB_ALL_REFUSALS",
        "self.state not in HISTORY_JOB_STATES",
        "self.verdict not in HISTORY_JOB_ALL_VERDICTS",
        "self.reason not in HISTORY_JOB_VERDICT_REASONS[self.verdict]",
        "self.error is not None and (not self.error.strip())",
        "self.checkpoint_ts is not None and (not self.from_ts <= self.checkpoint_ts <= self.to_ts)",
        "constraint in HISTORY_JOB_KNOWN_CONSTRAINTS",
        "(stored_before.state, target) not in HISTORY_JOB_TRANSITIONS",
        "stored_before.state not in HISTORY_JOB_ADVANCE_STATES",
        "target == HISTORY_JOB_FINISHED_STATE and stored_before.checkpoint_ts != stored_before.to_ts",
        "target == HISTORY_JOB_FAILED_STATE",
    ):
        assert mark in условия, f"ветвь с условием {mark!r} исчезла: снятая охрана молчит"


def test_знаки_ветвей_сверяются_перечнем_и_полом() -> None:
    """Закрытый перечень условий ветвей: снятая ветвь красит CI без смены поведения."""
    marks = _unparsed_conditions(CARRIER_TREE)
    for mark in CARRIER_GUARD_MARKS:
        assert mark in marks, f"ветвь с условием {mark!r} исчезла из носителя"
    чужие = sorted(set(marks) - set(CARRIER_GUARD_MARKS))
    assert not чужие, f"в носителе появились ветви вне перечня знаков охраны: {чужие}"
    assert len(marks) >= CARRIER_GUARD_MARK_MIN, (
        f"ветвей {len(marks)}, пол {CARRIER_GUARD_MARK_MIN}: снятая ветвь красна даже тогда,"
        " когда поведение не меняется"
    )


def test_исполнители_зовут_общую_сборку_и_перечитывание_охранителя() -> None:
    """Ни один исполнитель не собирает `WHERE` сам и не читает ORM-объект без `populate_existing`.

    Два экземпляра одного диапазона на одном сеансе без `populate_existing` вернули бы
    **прежнее** состояние из `identity map`, и утверждение «оператор исполнился, а состояние
    перечитано» стало бы утверждением о кэше.
    """
    for name, calls in CARRIER_EXEC_CALLS.items():
        источник = _function_source(name)
        for вызов in calls:
            assert вызов in источник, f"{name}: вызов {вызов!r} исчез — оператор или счёт снят"
    for builder, guard in CARRIER_BUILDER_GUARDS.items():
        assert guard in _function_source(builder), (
            f"{builder}: охрана {guard!r} больше не вшита в тот же оператор: появился второй,"
            " не сверяемый порядок сравнений"
        )
    for builder, отметки in CARRIER_BUILDER_MARKS.items():
        источник = _function_source(builder)
        for отметка in отметки:
            assert отметка in источник, (
                f"{builder}: приём {отметка!r} исчез — конфликт разрешается не перечнем ключа"
                " или оператор остался без второго счёта `RETURNING`"
            )
    чтение = _function_source("_read_row")
    for вызов in CARRIER_READ_CALLS:
        assert вызов in чтение, f"_read_row: вызов {вызов!r} исчез — вторая грамматика ключа"
    for name in ("open_history_job", "advance_history_job_checkpoint", "set_history_job_state"):
        источник = _function_source(name)
        assert "history_jobs.c." not in источник, (
            f"{name}: оператор собран прямо на объектах отношения — второй экземпляр"
            " грамматики ключа вместо `build_*`"
        )


def test_операторы_заперты_полным_текстом() -> None:
    """Эталоны: `ON CONFLICT` по натуральному ключу, `DO NOTHING`, строгий `<` в охране шага.

    Подмена `DO NOTHING` на `DO UPDATE` переписывала бы `checkpoint_ts` при повторном
    объявлении — то есть откатывала бы пройденную позицию; подмена `<` на `<=` принимала бы
    перезапись равного значения как прогресс; оператор смены состояния, правящий
    `checkpoint_ts`, превращал бы «загрузка встала» в движение позиции.
    """
    собрано: dict[str, str] = {
        "build_open_statement": _sql(carrier.build_open_statement(_K)),
        "build_advance_statement": _sql(carrier.build_advance_statement(_K, _MOMENT)),
        "build_advance_guard": _sql(carrier.build_advance_guard(_MOMENT)),
        "build_state_statement": _sql(
            carrier.build_state_statement(
                _K,
                models.HISTORY_JOB_PENDING_STATE,
                models.HISTORY_JOB_IN_PROGRESS_STATE,
                None,
            )
        ),
        "build_state_guard": _sql(carrier.build_state_guard(models.HISTORY_JOB_PENDING_STATE)),
        "key_conditions": _норм(" and ".join(_sql(x) for x in carrier.key_conditions(_K))),
    }
    for name, текст in собрано.items():
        assert текст == CARRIER_STATEMENT_TEXTS[name], (
            f"{name}: текст разошёлся с эталоном —\nполучено: {текст}\nэталон: "
            f"{CARRIER_STATEMENT_TEXTS[name]}"
        )
    объявление = CARRIER_STATEMENT_TEXTS["build_open_statement"].lower()
    assert "on conflict (uid, interval, from_ts, to_ts) do nothing" in объявление, (
        "конфликт разрешается не по натуральному ключу §4.4 или не `DO NOTHING`: повторный"
        " вызов объявления перетирает чекпойнт"
    )
    охрана = CARRIER_STATEMENT_TEXTS["build_advance_guard"]
    assert "checkpoint_ts <" in охрана, "охрана шага перестала сравнивать чекпойпт строго"
    assert "checkpoint_ts <=" not in охрана, (
        "охрана шага допускает равное значение: равная доставка перестала быть `kept`,"
        " а перезапись пройденной позиции выглядит прогрессом"
    )
    assert "state = " in охрана, "охрана шага перестала включать состояние: шаг из `finished`"
    смена = CARRIER_STATEMENT_TEXTS["build_state_statement"]
    assert "checkpoint_ts" not in смена.split(" WHERE ")[0], (
        "оператор смены состояния правит `checkpoint_ts`: переход «загрузка встала» двигает"
        " позицию"
    )
    assert "updated_at=now()" in смена, "смена состояния перестала отмечать момент правки"
    assert (
        "updated_at=now()" in CARRIER_STATEMENT_TEXTS["build_advance_statement"]
    ), "шаг чекпойнта перестал отмечать момент правки: «строка трогалась» нечем измерить"


def test_ключи_разбора_отказа_базы_названы() -> None:
    """`sqlstate`, `diag`, `constraint_name`, `message_default`, `args` — разбор без догадок."""
    keys: set[str] = set()
    for node in ast.walk(CARRIER_TREE):
        if (
            isinstance(node, ast.Call)
            and ast.unparse(node.func) == "getattr"
            and len(node.args) > 1
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            keys.add(str(node.args[1].value))
    assert keys == set(CARRIER_ATTRIBUTE_KEYS), (
        f"ключи `getattr` разошлись с реестром: в носителе {sorted(keys - CARRIER_ATTRIBUTE_KEYS)},"
        f" в реестре {sorted(CARRIER_ATTRIBUTE_KEYS - keys)}"
    )
    assert carrier.SQLSTATE_CHECK_VIOLATION == "23514", (
        "кодка отказа `CHECK` разошлась с базой: `ck_history_jobs_finished_has_progress` не"
        " был бы назван отдельным словом"
    )


def test_носитель_не_обещает_привилегии_и_не_исполняет_ddl() -> None:
    """Ни `GRANT`, ни `CREATE TABLE`, ни своего коммита, ни сырого SQL в слое строк.

    Права относит `deploy/postgres/roles.sql` (`ADR-018`), а переносчик партиций — отдельный
    слой (`ADR-098`): обещание привилегий здесь — второй, никем не сверяемый держатель права.
    Свой источник времени (`datetime.now`) превратил бы детерминированный офлайн-прогон в
    плавающий.
    """
    пониженный = CARRIER_SOURCE.lower()
    for токен in CARRIER_FORBIDDEN_TOKENS:
        assert токен.lower() not in пониженный, f"в носителе появился запрещённый приём {токен!r}"
    assert (
        "HISTORY_JOB_CONSTRAINT_UNRECOGNIZED" in CARRIER_SOURCE
    ), "слово нераспознанного ограничения исчезло: чужой `23514` стал бы безымянным"


def test_имена_ограничений_совпадают_с_моделью_ревизией_и_реестром_копий() -> None:
    """Девять имён `CHECK` — одна константа на модель, ревизию, гейт и реестр копий.

    Расхождение имени с `pg_constraint` означает, что «база отвергает этот ряд» держится
    текстом диагностики, а не именем: переименование
    `ck_history_jobs_finished_has_progress` не изменило бы вердикт носителя, но изменило бы
    реестр контрольных значений копий.
    """
    модель = _check_constraint_names()
    гейт = tuple(
        sorted(
            str(имя)
            for имя in CARRIER_REGISTRY_MEMBERS["HISTORY_JOB_KNOWN_CONSTRAINTS"]
            if str(имя).startswith("ck_")
        )
    )
    assert модель == гейт, f"имена CHECK модели разошлись с перечнем носителя: {модель!r}"
    assert len(модель) == MIN_STATE_CHECK_NAMES, (
        f"ограничений формы {len(модель)}, пол {MIN_STATE_CHECK_NAMES}: снятое ограничение"
        " красит CI, а не смягчает норму"
    )
    ревизия = REVISION_FILE.read_text(encoding="utf-8")
    for имя in модель:
        assert имя in ревизия, (
            f"ревизия `0011` не называет ограничение {имя}: гейт сверяет модель и реестр копий,"
            " а живая база держит то, что написала ревизия"
        )
    assert (
        models.HISTORY_JOB_UNIQUE_KEY_NAME in ревизия
    ), "ревизия не называет натуральный ключ §4.4: повтор объявления не обязан конфликтковать"
    assert models.HISTORY_JOB_STATE_INDEX_NAME in ревизия, (
        "ревизия не называет индекс единственной массовой выборки: «незавершённые» выбирались бы"
        " без индекса"
    )
    копии = CONTROL_FILE.read_text(encoding="utf-8")
    for имя in CONTROL_ROW_NAMES:
        assert f'name = "{имя}"' in копии, f"реестр копий не называет контрольное {имя!r}"
    блок = копии.split('name = "history_jobs_checks"', 1)[1].split(
        'name = "history_jobs_count"', 1
    )[0]
    for имя in модель:
        assert имя in блок, f"реестр копий `history_jobs_checks` не перечисляет {имя}"
    блок_ключа = копии.split('name = "history_jobs_unique_key"', 1)[1].split(
        'name = "history_jobs_checks"', 1
    )[0]
    assert models.HISTORY_JOB_UNIQUE_KEY_NAME in блок_ключа, (
        "реестр копий не сверяет натуральный ключ §4.4: «ключ на месте» перестал быть"
        " контрольным значением копии"
    )
    блок_состояний = копии.split('name = "history_jobs_states"', 1)[1].split("[[query]]")[0]
    assert "string_agg(distinct state" in блок_состояний, (
        "контрольное значение `history_jobs_states` перестало читать состояния **из строк**"
        " копии: домен состояния стал бы списком в двух местах"
    )
    for состояние in carrier.HISTORY_JOB_STATES:
        assert f"'{состояние}'" not in блок_состояний, (
            f"реестр копий завел второй список домена (состояние {состояние!r} текстом):"
            " второго держателя домена состояний гейт запрещает (`ADR-099` п. 4)"
        )


def test_права_роли_приложения_перечислены_и_без_revoke() -> None:
    """`history_jobs` — не журнал: четыре глагола явно, `REVOKE` нет, `REFERENCES` нет.

    Append-only отзыв (`ADR-025`) лишил бы загрузку средства обновить чекпойнт, а `GRANT ALL`
    или неявная раздача по умолчанию — тот же смысл, что запрещённый `GRANT ALL` (`ADR-098`
    п. 3.2). Права к `history_jobs` не имеет права ссылаться другая таблица: внешний ключ
    создал бы второй, не проверяемый держатель прав (прецедент `ADR-051` п. 5).
    """
    файл_прав = ROLES_FILE.read_text(encoding="utf-8")
    assert "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE history_jobs TO tbot_app;" in файл_прав, (
        "`roles.sql` не выдаёт четырёх глаголов явно: явный перечень — контроль над обещанием"
        " прав (тот же приём, что `candles` п. 3.2)"
    )
    раздел = [
        блок
        for блок in файл_прав.split("GRANT ")[1:]
        if "ON TABLE history_jobs " in ("GRANT " + блок).split(";")[0]
    ]
    assert раздел, "раздачи прав на `history_jobs` в файле нет"
    for блок in раздел:
        отрезок = ("GRANT " + блок).split(";")[0]
        assert "REVOKE" not in отрезок, (
            "у `history_jobs` появился `REVOKE`: отношение записано в закрытый перечень"
            " append-only (`APPEND_ONLY_TABLES`), а загрузка обязана обновлять чекпойнт"
        )
        assert "REFERENCES" not in отрезок, "роль приложения получила REFERENCES на history_jobs"
        assert " ALL " not in отрезок.upper(), "раздача прав на `history_jobs` снова стала `ALL`"


def test_шаг_живых_проверок_в_ci_назван_и_показывает_пропуски() -> None:
    """Живой файл без шага в job'е `миграции` — это покрытие, которого нет.

    На dev-машине файл пропускается (нет `TBOT_DB_URL`), поэтому «файл есть» без шага не
    значит ничего; `-rs` обязателен: молча пропущенная группа неотличима от прошедшей.
    """
    документ = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    шаги = документ["jobs"]["migrations"]["steps"]
    запуски = [str(шаг.get("run", "")) for шаг in шаги]
    имена = [str(шаг.get("name", "")) for шаг in шаги]
    позиции = [
        индекс for индекс, запуск in enumerate(запуски) if "test_history_jobs_db.py" in запуск
    ]
    assert len(позиции) >= MIN_LIVE_STEP_RUNS, (
        "шаг, исполняющий tests/integration/test_history_jobs_db.py, не найден: живые проверки"
        " среза не исполняются ни одним job'ом"
    )
    for индекс in позиции:
        assert "-rs" in запуски[индекс], "шаг живой проверки обязан показывать пропущенные пробы"
        assert "pytest" in запуски[индекс]
    имя_шага = имена[позиции[0]]
    for отметка in LIVE_STEP_MARKS:
        assert отметка in имя_шага, f"имя шага не называет {отметка!r}: шаг теряет привязку к срезу"


def test_файлы_проверок_среза_названы_а_имена_проб_заперты() -> None:
    """Переименование проверки в не-тест снимает половину доказательства среза."""
    файлы = [Path(имя) for имя in SLICE_TEST_FILES_099]
    есть = [файл for файл in файлы if файл.exists()]
    assert len(есть) >= MIN_SLICE_TEST_FILES_099, (
        f"файлов проверок среза {len(есть)}, пол {MIN_SLICE_TEST_FILES_099}: исчезли"
        f" {sorted(файл.name for файл in файлы if файл not in есть)}"
    )
    оффлайн = UNIT_FILE.read_text(encoding="utf-8")
    for имя in SLICE_TEST_NAMES_099:
        assert (
            f"def {имя}" in оффлайн
        ), f"оффлайн-проверка {имя} исчезла: половина доказательства снимается переименованием"
    assert len(SLICE_TEXT_REGISTRIES_099) >= MIN_SLICE_TEXT_REGISTRIES_099, (
        f"реестров текста {len(SLICE_TEXT_REGISTRIES_099)}, пол"
        f" {MIN_SLICE_TEXT_REGISTRIES_099}: перечень не имеет права осесть"
    )
    for реестр in SLICE_TEXT_REGISTRIES_099:
        assert (
            f"{реестр}: Final" in оффлайн
        ), f"реестр текста {реестр} исчез из оффлайн-половины: проза отказа правится молча"
    живая = LIVE_FILE.read_text(encoding="utf-8")
    assert "SET ROLE" in живая, (
        "живая половина перестала исполнять запросы под ролью приложения: привилегии `tbot_app`"
        " (`ADR-018`) свелись бы к тексту раздачи в файле прав"
    )
    assert "42501" in живая, "живая половина перестала называть код отказа привилегий"
    assert "23514" in живая, (
        "живая половина перестала называть кодку отказа ограничения: «база отвергает ряд»"
        " осталось бы утверждением без номера"
    )
    assert "pg_constraint" in живая, (
        "живая половина перестала читать каталог ограничений: имена `CHECK` и натуральный ключ"
        " сверялись бы текстом носителя, а не тем, что лежит в базе"
    )
    assert "pg_indexes" in живая, "живая половина перестала читать каталог индексов"
    assert "insert into history_jobs" in живая, (
        "живая половина перестала посылать собственный `INSERT`: проверка прав роли приложения"
        " свелась бы к вызовам носителя, а не к прямым запросам"
    )
    assert "update history_jobs" in живая, (
        "живая половина перестала посылать собственный `UPDATE`: глагол `UPDATE` из п. 3.3"
        " `roles.sql` нечем измерить"
    )


def test_живая_половина_держит_видимость_записи_и_второй_счёт_каталога() -> None:
    """Роль приложения обязана ставить запись в базу, а порядок колонок — читать каталог.

    Два пробела, которые нашёл первый живой прогон `49231776015`, закрыты отметками в тексте
    живой половины:

    * сеанс роли приложения жил внутри заранее взятого соединения общего движка, и его
      `commit()` не доходил до базы: носитель по `RETURNING` доложил `вставлено`, а соединение
      владельца схемы насчитало **ноль** строк. Разрыв «носитель сказал, что записал, а записи
      никто не видит» ловит отдельный движок с `SET ROLE` на каждом новом соединении;
    * тело ключа и определение индекса печатает база, а `interval` — зарезервированное слово,
      поэтому кавычки в тексте доклада не отвечают за порядок колонок: его читает второй счёт
      — `pg_constraint.conkey` и `pg_index.indkey`;
    * исход «показано» обязан означать отсутствие правки, и это мерит третьим счётом
      неподвижная `updated_at` — без неё «мы ничего не меняли» было бы словом без замера.
    """
    живая = LIVE_FILE.read_text(encoding="utf-8")
    assert len(LIVE_ROLE_MARKS) >= MIN_LIVE_ROLE_MARKS, (
        f"отметок роли приложения {len(LIVE_ROLE_MARKS)}, пол {MIN_LIVE_ROLE_MARKS}: перечень"
        " способов, которыми живая половина доказывает видимость записи, укорочен"
    )
    for отметка in LIVE_ROLE_MARKS:
        assert отметка in живая, (
            f"живая половина перестала называть {отметка!r}: разрыв «носитель записал, а база "
            "не видит» (`49231776015`) снова нечем измерить — роль обязана ставиться на новом"
            " соединении отдельного движка и дописываться до базы"
        )
    assert len(LIVE_SECOND_COUNT_MARKS) >= MIN_LIVE_SECOND_COUNT_MARKS, (
        f"отметок второго счёта {len(LIVE_SECOND_COUNT_MARKS)}, пол"
        f" {MIN_LIVE_SECOND_COUNT_MARKS}: каталожные счётцы ключа и индекса выпали из живой"
        " половины"
    )
    for отметка in LIVE_SECOND_COUNT_MARKS:
        assert отметка in живая, (
            f"живая половина перестала называть {отметка!r}: порядок колонок остался бы"
            " сверен только текстом печати каталога, а отсутствие правки — словом без замера"
        )


def test_оформление_называет_свои_отметки_и_границы_этим_числам() -> None:
    """Оформление обязано называть слова, основания и числа этого гейта.

    Числа таблицы границ читаются из констант гейта: документ, опередивший код, покраснел бы,
    а молча опущенное число — это снятый контроль.
    """
    текст = ADR_FILE.read_text(encoding="utf-8")
    assert len(ADR_099_MARKER_FLOORS) >= MIN_ADR_099_MARKERS, (
        f"отметок оформления {len(ADR_099_MARKER_FLOORS)}, пол {MIN_ADR_099_MARKERS}:"
        " перечень оснований среза укорочен"
    )
    for отметка, пол in ADR_099_MARKER_FLOORS.items():
        встреч = текст.count(отметка)
        assert встреч >= пол, (
            f"оформление называет {отметка!r} {встреч} раз(а), пол {пол}: отметка среза"
            " исчезла из документа"
        )
    названные = [слово for слово in carrier.HISTORY_JOB_ALL_REFUSALS if слово in текст]
    assert len(названные) >= ADR_099_REFUSAL_WORDS_MIN, (
        f"слов отказа названо в оформлении {len(названные)}, пол {ADR_099_REFUSAL_WORDS_MIN}:"
        " закрытый перечень перестал быть перечисленным"
    )
    for имя, значение in FLOOR_FORMS_099.items():
        шаблон = re.compile(rf"^\|\s*`{имя}`\s*\|\s*{значение}\s*\|", re.MULTILINE)
        assert шаблон.search(текст), (
            f"таблица границ оформления не содержит строки `{имя}` | {значение} | — число гейта"
            " и документ разошлись"
        )
