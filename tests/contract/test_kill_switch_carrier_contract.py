"""Гейт среза «единственный ряд рубильника `§6.3` с колонкой уровня» (`ADR-127`, `T-304` `R2`).

Основание — ответ заказчика `carrier_with_level` (ask `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`,
позиция `docs/HANDOFF.md §4` п. 40): уровень несёт **колонка** `level` с доменом из единственного
перечня слоя `packages/risk_gate/model.KILL_SWITCH_LEVELS`, а не договорённость вызывающего слоя.
Модуль слоя рубильника — `ADR-126`; этот гейт держит **носитель** (`packages/storage/
kill_switch_store.py`), модуль имён (`packages/storage/kill_switch_names.py`), ревизию `0017`,
обе половины проверок, шаг job'а `миграции` в `ci.yml` и контрольные значения копий.

Что красное и почему:

* имена отношения и четырёх охран — один носитель `kill_switch_names`; модель, ревизия, разбор
  отказа базы и живая половина сверяют его знаком равенства. Ревизия опубликована и не
  пересобирается (`ADR-022`), поэтому гейт сравнивает **текст DDL ревизии** с перечнем охран и с
  кортежем уровня слоя (приём `ck_risk_events_severity` у `ADR-105` п. 6);
* разбор отказа базы называется словом своего рода: `KILL_SWITCH_READ_FAILED` (чтение) и
  `KILL_SWITCH_WRITE_FAILED` (оператор) — находка среза: прежняя ветвь докладывала расхождение
  счётов отказом записи, а отказ перечитки был бы назван чужим именем;
* числа оффлайн-половины, живой половины и самого гейта — закрытые перечни знаком равенства на
  замере (приём `EQUALITY_FLOORS_112`/`ADR-118`);
* шаг job'а `миграции` держится именем и командой и стоит после живых проверок риск-гейта и до
  подтверждений оператора: порядок шагов — часть смысла (`ADR-108` п. 12).
"""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path
from typing import Any, Final, cast

import yaml
from sqlalchemy import create_engine
from sqlalchemy.schema import CreateTable
from sqlalchemy.sql.schema import Table

from packages.identity.audit import AUDIT_ACTIONS
from packages.risk_gate.model import KILL_SWITCH_LEVELS
from packages.storage import kill_switch_names as ks_names
from packages.storage import kill_switch_store as ks_store
from packages.storage.base import Base
from packages.storage.models import KillSwitchState

_DIALECT: Final = create_engine(
    "postgresql+psycopg://tbot:tbot@127.0.0.1:5432/tbot"
).dialect  # компилятор диалекта без соединения (приём `test_strategy_events_tape_contract`)

ROOT = Path(__file__).resolve().parents[2]
CI_FILE = ROOT / ".github" / "workflows" / "ci.yml"
ADR_127_FILE = (
    ROOT
    / "docs"
    / "adr"
    / ("ADR-127-kill-switch-single-row-carrier-level-column-and-journal-linked-writer-gate.md")
)

# --- закрытые перечни гейта ---------------------------------------------------------------------

#: Файлы среза: второй перечни файлов срезов в гейтах не заводятся, а пропажа файла из перечня
#: красит голову (приём `MIN_SLICE_TEST_FILES` у `ADR-088`, `ADR-107`).
SLICE_FILES_127: Final = (
    "packages/storage/kill_switch_names.py",
    "packages/storage/kill_switch_store.py",
    "migrations/versions/0017_kill_switch_state_single_level_row.py",
    "tests/unit/test_kill_switch_store.py",
    "tests/integration/test_kill_switch_db.py",
)

#: Имена живых проб — закрытый перечень: переименование или пропажа пробы красит голову, а не
#: «просто имя» (приём `LIVE_PROBE_NAMES_114`).
LIVE_PROBE_NAMES_127: Final = (
    "test_форма_отношения_колонки_типы_и_заводские_значения",
    "test_охраны_стоят_в_каталоге_и_их_пять",
    "test_вторая_строка_отказывает_именем_охраны_единственного_ряда",
    "test_домен_уровня_принимает_три_написания_и_отвергает_четвёртое",
    "test_включённому_ряду_без_доказательства_охрана_не_даёт_стать_законным",
    "test_половина_пары_снятия_отказывает_именем_охраны_пары",
    "test_включение_рядом_одного_вызова_пишет_ряд_и_строку_журнала",
    "test_повтор_включения_отсекается_слоем_а_обход_отсекается_предикатом",
    "test_снятие_заполняет_пару_сохраняет_причину_и_дописывает_журнал",
    "test_снятие_невключённого_и_снятие_без_ряда_называются_разными_словами",
    "test_актор_журнала_и_логин_ряда_разходятся_словом",
    "test_ряд_рубильника_полный_dml_ролью_приложения_без_усечения",
    "test_приложение_не_правит_журнал_перехода_и_не_создаёт_отношений",
    "test_повторный_roles_sql_ролью_владельцем_не_теряет_ни_раздачи_ни_отзыва",
    "test_носитель_не_заводит_новых_имён_журнала_реестр_остаётся_сорок_три",
)

#: Имена охрана носителя имён — закрытый состав (модуль без SQLAlchemy и psycopg: читают
#: веб-слой, живой файл и гейт, не прикладывая приложение; приём `ADR-113`/`ADR-123`).
NAMES_MODULE_ALL_127: Final = frozenset(
    {
        "KILL_SWITCH_ACTION_ENGAGE",
        "KILL_SWITCH_ACTION_RELEASE",
        "KILL_SWITCH_EVIDENCE_CHECK_NAME",
        "KILL_SWITCH_GUARD_NAMES",
        "KILL_SWITCH_ID_CHECK_NAME",
        "KILL_SWITCH_JOURNAL_ACTION",
        "KILL_SWITCH_LEVEL_DOMAIN_CHECK_NAME",
        "KILL_SWITCH_LEVEL_UNIQUE_ID",
        "KILL_SWITCH_RELEASE_PAIR_CHECK_NAME",
        "KILL_SWITCH_STATE_RELATION_NAME",
    }
)

#: Контрольные значения копий этого отношения: ярусы замкнуты отображением — второй перечень
#: имён или ярусов красит голову (приём `ADR-114` п. 9).
CONTROL_VALUES_127: Final = {
    "kill_switch_state_checks": "hard",
    "kill_switch_state_count": "advisory",
    "kill_switch_state_level_engaged": "advisory",
}

#: Маркер шага job'а `миграции` и его команда знаком равенства (приём `ADR-116`/`ADR-123`).
KILL_SWITCH_STEP_MARKER_127: Final = "единственный ряд рубильника"
KILL_SWITCH_STEP_COMMAND_127: Final = (
    "python -m pytest tests/integration/test_kill_switch_db.py -q -rs"
)

# Границы-держатели: таблица раздела 11 оформления `ADR-127` читается из этих констант
# **в обе стороны** (приём `FLOOR_FORMS_117`/`_doc_floor_mismatches_118`), поэтому клетка
# документа не может разойтись с числом гейта молча.
MIN_KS_SLICE_FILES: Final = 5
MIN_KS_NAMES_ALL: Final = 10
MIN_KS_STORE_ALL_NAMES: Final = 33
MIN_KS_STORE_OWN_REFUSALS: Final = 13
MIN_KS_STORE_LAYER_WORDS: Final = 8
MIN_KS_STORE_GUARD_PAIRS: Final = 4
MIN_KS_STORE_RAISES: Final = 18
MIN_KS_UNIT_TESTS: Final = 27
MIN_KS_UNIT_ASSERTS: Final = 108
MIN_KS_LIVE_TESTS: Final = 15
MIN_KS_CONTROL_VALUES: Final = 3
MIN_KS_AUDIT_ACTIONS: Final = 43
MIN_KS_GATE_CHECKS: Final = 14
MIN_KS_GATE_ASSERTS: Final = 62

FLOOR_NAMES_127: Final = (
    "MIN_KS_SLICE_FILES",
    "MIN_KS_NAMES_ALL",
    "MIN_KS_STORE_ALL_NAMES",
    "MIN_KS_STORE_OWN_REFUSALS",
    "MIN_KS_STORE_LAYER_WORDS",
    "MIN_KS_STORE_GUARD_PAIRS",
    "MIN_KS_STORE_RAISES",
    "MIN_KS_UNIT_TESTS",
    "MIN_KS_UNIT_ASSERTS",
    "MIN_KS_LIVE_TESTS",
    "MIN_KS_CONTROL_VALUES",
    "MIN_KS_AUDIT_ACTIONS",
    "MIN_KS_GATE_CHECKS",
    "MIN_KS_GATE_ASSERTS",
)

# --- помощники ----------------------------------------------------------------------------------


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _tree(rel: str) -> ast.Module:
    return ast.parse(_read(rel))


def _test_defs(rel: str) -> list[str]:
    return [
        node.name
        for node in _tree(rel).body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    ]


def _assert_count(rel: str) -> int:
    return sum(1 for node in ast.walk(_tree(rel)) if isinstance(node, ast.Assert))


def _migration_steps() -> list[dict[str, Any]]:
    payload = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    assert isinstance(payload, dict), "`ci.yml` не разбирается"
    jobs = payload.get("jobs")
    assert isinstance(jobs, dict), "в `ci.yml` нет набора job'ов"
    migrations = jobs.get("миграции") or jobs.get("migrations")
    assert isinstance(migrations, dict), "в `ci.yml` нет job'а `миграции`/`migrations`"
    steps = migrations.get("steps")
    assert isinstance(steps, list), "шаги job'а миграций не список"
    return [step for step in steps if isinstance(step, dict)]


def _step_index(steps: list[dict[str, Any]], marker: str) -> int:
    for index, step in enumerate(steps):
        if marker in str(step.get("name", "")) or marker in str(step.get("run", "")):
            return index
    raise AssertionError(f"в job'е миграций нет шага с маркером {marker!r}")


def _gate_floor(name: str) -> int:
    value = globals()[name]
    assert isinstance(value, int), f"{name} не является числом"
    return value


# --- проверки -----------------------------------------------------------------------------------


def test_файлы_среза_перечислены_и_лежат_на_диске() -> None:
    """Пять файлов среза заперты перечнем: пропажа файла красит голову, а не задачу."""
    assert len(SLICE_FILES_127) == MIN_KS_SLICE_FILES, (
        f"перечень файлов среза разросся/усох ({len(SLICE_FILES_127)} при {MIN_KS_SLICE_FILES}): "
        "состав файлов — часть контракта (`ADR-107`, `ADR-118`)"
    )
    missing = [rel for rel in SLICE_FILES_127 if not (ROOT / rel).exists()]
    assert not missing, f"файлы среза пропали из дерева: {missing}"
    assert ADR_127_FILE.exists(), (
        "оформление среза пропало: гейт читает таблицу границ `ADR-127`, а файла нет — "
        "границы стало не с чем сверять"
    )


def _state_table() -> Table:
    """`__table__` на классе mypy видит как `FromClause`: cast фиксирует, что это `Table`
    (приём `test_strategy_events_tape_contract`)."""
    return cast("Table", KillSwitchState.__table__)


def test_модель_и_носитель_имён_совпадают_именами_охран_в_ddl() -> None:
    """DDL модели по конвенции имён даёт ровно тот закрытый перечень, что читает разбор отказа.

    Модель называет охраны короткими именами (`id_one`, `level_domain`, …), а конвенция
    `packages/storage/base.py` разворачивает их в каталожные `ck_kill_switch_state_…`. Живая
    база печатает именно каталожные имена, и носитель ищет их только в перечне
    `kill_switch_names` — поэтому сравнение идёт по скомпилированному DDL, а не по тексту модели.
    """
    table = _state_table()
    assert (
        table.name == ks_names.KILL_SWITCH_STATE_RELATION_NAME
    ), "имя отношения модели разошлось с носителем имён: второй перечень имён красит гейт"
    ddl = str(CreateTable(table).compile(dialect=_DIALECT))
    for guard in ks_names.KILL_SWITCH_GUARD_NAMES:
        assert guard in ddl, (
            f"охрана {guard!r} не появляется в DDL модели: конвенция имён или имя в модели "
            "разошлись с перечнем разбора отказа базы"
        )
    assert "pk_kill_switch_state" in ddl, (
        "первичный ключ `pk_kill_switch_state` не в DDL модели: живая проба «охран пять» "
        "и контроль копии `kill_switch_state_checks` сверяют пять имён из каталога"
    )
    assert (
        "ck_kill_switch_state_level_domain" in ddl
    ), "имя охраны домена уровня пропало из DDL модели"
    assert "level IN (" in ddl.replace("\n", " "), (
        "домен уровня перестал быть охраной таблицы: `level` обязана отказывать базой, "
        "а не фильтром вызывающего слоя (`carrier_with_level`, `ADR-127` п. 2)"
    )
    assert (
        Base.metadata.tables[ks_names.KILL_SWITCH_STATE_RELATION_NAME] is table
    ), "в метаданных нет отношения с именем носителя: модель названа, но не зарегистрирована"


def test_ревизия_0017_держит_имена_охран_и_домен_уровня_из_слоя() -> None:
    """Опубликованная ревизия не пересобирается (`ADR-022`), поэтому её **текст** сверяется.

    Домен уровня в DDL записан литералом — иначе `alembic upgrade` зависел бы от кода приложения,
    а ревизия обязана быть самодостаточной. Чтобы литерал не разошёлся со слоем, гейт вынимает
    написания из текста ревизии и сверяет их с кортежем `KILL_SWITCH_LEVELS` знаком равенства,
    **включая порядок** (приём `ck_risk_events_severity` у `ADR-105` п. 6).
    """
    text = _read("migrations/versions/0017_kill_switch_state_single_level_row.py")
    guards_in_text = set(re.findall(r"ck_kill_switch_state_[a-z_]+", text))
    assert guards_in_text == set(ks_names.KILL_SWITCH_GUARD_NAMES), (
        f"имена охран в тексте ревизии ({sorted(guards_in_text)}) разошлись с перечнем носителя "
        f"({sorted(ks_names.KILL_SWITCH_GUARD_NAMES)}): второй перечень имён красит голову"
    )
    match = re.search(r"level IN \(([^)]*)\)", text)
    assert match, "в ревизии `0017` не найден домен `level IN (…)` — охрана уровня пропала из DDL"
    literals = tuple(re.findall(r"'([^']+)'", match.group(1)))
    assert literals == KILL_SWITCH_LEVELS, (
        f"домен уровня в DDL ({literals}) разошёлся с перечнем слоя {KILL_SWITCH_LEVELS}: "
        "ревизия опубликована и не пересобирается, поэтому расхождение исправляется новой "
        "ревизией, а не молчаливой правкой текста этой"
    )
    assert (
        'name=op.f("pk_kill_switch_state")' in text
    ), "первичный ключ ревизии назван иначе, чем читает база и контроль копии"


def test_носитель_называет_чтение_и_оператор_разными_словами() -> None:
    """Находка среза: разбор отказа базы обязан иметь слово **своего** рода обращения.

    Отказ оператора записи и отказ перечитки (чтения) — разные дефекты: первый значит «ряд не
    опубликован», второй — «ряд опубликован, но состояние не прочитано». Одно общее слово
    прячло бы потерю перечитки за отказом записи.
    """
    source = _read("packages/storage/kill_switch_store.py")
    assert ks_store.KILL_SWITCH_READ_FAILED in {
        *ks_store.KILL_SWITCH_STORE_OWN_REFUSALS
    }, "слова чтения нет в перечне собственных отказов носителя"
    assert (
        ks_store.KILL_SWITCH_WRITE_FAILED in ks_store.KILL_SWITCH_STORE_OWN_REFUSALS
    ), "слова оператора нет в перечне собственных отказов носителя"
    assert (
        source.count("raise ks_store.KillSwitchStoreDataError(")
        + source.count("raise KillSwitchStoreDataError(")
        >= 1
    )
    for word in (ks_store.KILL_SWITCH_READ_FAILED, ks_store.KILL_SWITCH_WRITE_FAILED):
        assert source.count(word) >= 2, (
            f"слово {word} упоминается в носителе меньше двух раз: перечнь есть, а ветви, "
            "которая его произносит, нет — молчание прикрывает снятый отказ"
        )
    assert "read: bool = False" in source, (
        "разбор отказа базы перестал принимать флаг рода обращения: слова чтения и "
        "оператора снова стали одним словом"
    )
    assert "read=True" in source, (
        "ветвь чтения слова `KILL_SWITCH_READ_FAILED` больше не вызывается: отказ чтения "
        "опять называется словом оператора"
    )


def test_перечни_слов_носителя_заперты_составом_и_числом() -> None:
    """Закрытые перечни слов: числа на замере знаком равенства, пересечения родов пусты.

    Слова слоя носитель **переиспользует**, а не заводит третьи; имена четырёх охран связаны со
    словами разбора отображением — снятие пары красит гейт составом (приём `ADR-114` п. 4,
    `ADR-120` T0022/T0029: число объединения не держит выпадение слова из перечня).
    """
    own = ks_store.KILL_SWITCH_STORE_OWN_REFUSALS
    layer = ks_store.KILL_SWITCH_STORE_LAYER_WORDS
    assert (
        len(own) == MIN_KS_STORE_OWN_REFUSALS
    ), f"собственных слов отказа {len(own)} при замере {MIN_KS_STORE_OWN_REFUSALS}"
    assert (
        len(layer) == MIN_KS_STORE_LAYER_WORDS
    ), f"переиспользуемых слов слоя {len(layer)} при замере {MIN_KS_STORE_LAYER_WORDS}"
    assert not (
        set(own) & set(layer)
    ), "роды слов носителя и слоя пересеклись: отказ перестал отвечать, чей слой его назвал"
    pairs = ks_store.KILL_SWITCH_GUARD_WORD_BY_NAME
    assert set(pairs) == set(ks_names.KILL_SWITCH_GUARD_NAMES), (
        "отображение «охрана → слово» разошлось с перечнем охран: снятая пара делает отказ "
        "охраны нераспознанным словом, а не своим"
    )
    assert (
        len(pairs) == MIN_KS_STORE_GUARD_PAIRS
    ), f"пар «охрана → слово» {len(pairs)} при замере {MIN_KS_STORE_GUARD_PAIRS}"
    transitions = ks_store.KILL_SWITCH_JOURNAL_TRANSITIONS
    assert set(transitions) == {
        "engage",
        "release",
    }, "переходов рубильника стало не два: `§6.3` знает включение и ручное снятие"
    actions = {value[0] for value in transitions.values()}
    assert actions == {
        ks_names.KILL_SWITCH_ACTION_ENGAGE,
        ks_names.KILL_SWITCH_ACTION_RELEASE,
    }, "`details.action` перестал различать два перехода одного имени журнала"
    assert len(ks_store.KILL_SWITCH_ACCOUNT_FORM_WORDS) == 3, (
        "отказов актора стало не три (форма идентификатора, нет записи, разошёлся логин): "
        "один глагол — один актор держится словами"
    )
    source = _read("packages/storage/kill_switch_store.py")
    raises = sum(1 for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Raise))
    assert raises == MIN_KS_STORE_RAISES, (
        f"точек `raise` в носителе {raises} при замере {MIN_KS_STORE_RAISES}: снятая ветвь "
        "отказа остаётся зелёной в пробах, но меняет число гейта"
    )
    for const_name, expected in (
        (
            "KILL_SWITCH_ENGAGE_PREDICATE_TEXT",
            f"{ks_names.KILL_SWITCH_STATE_RELATION_NAME}.engaged IS NOT TRUE",
        ),
        (
            "KILL_SWITCH_RELEASE_PREDICATE_TEXT",
            f"{ks_names.KILL_SWITCH_STATE_RELATION_NAME}.engaged IS TRUE",
        ),
    ):
        value = getattr(ks_store, const_name)
        assert value == expected, (
            f"предикат {const_name} разошёлся с квалифицированным написанием {expected!r}: "
            "голая колонка в `ON CONFLICT DO UPDATE … WHERE` отказывает "
            '`42702 column reference "engaged" is ambiguous` — находка первого живого '
            "прогона (`ADR-127` п. 12; прецедент квалификации `candles.py`, `ADR-098` п. 15)"
        )
        assert source.count(f"where=text({const_name})") == 1, (
            f"оператор не держит `where=text({const_name})` ровно один раз: предикат "
            "переписывается литералом, и оффлайн с исполнителем видят разные тексты "
            "(приём `ADR-098` п. 15)"
        )
    for forbidden in ('= "engaged IS NOT TRUE"', '= "engaged IS TRUE"'):
        assert forbidden not in source, (
            f"в носителе стоит голое написание предиката ({forbidden}): оно красит "
            "живую половину `42702`, а оффлайн его не видит — запрещённая форма "
            "(`ADR-127` п. 12)"
        )
    assert source.count(".returning(KillSwitchState.id)") == 2, (
        "счёт перехода держат **оба** оператора `RETURNING kill_switch_state.id`: `INSERT` без "
        "`RETURNING` на psycopg3 не возвращает строк, и `fetchall()` отказывает "
        "`ResourceClosedError` — находка второго живого прогона (`ADR-127` п. 13; приём "
        "`ADR-105`/`ADR-114`: счётчик берётся из `RETURNING`, а не из `Result.rowcount`)"
    )


def test_слои_рубильника_не_произносят_имя_журнала_и_снятое_слово_не_вернулось() -> None:
    """Имя `§8.7` имеет один писатель — носитель; слой `killswitch` слова журнала не знает.

    Снятое с подъёмом носителя слово `KILL_SWITCH_LEVEL_UNCARRIED` («уровень не несётся») не
    имеет права вернуться **объявлением**: в докстрингах оно по-прежнему называется (слои честно
    рассказывают, какая ветвь снята и почему), но ни один модуль слоя не объявляет его именем.
    С возвратом объявления слово означало бы второй, уже лживый ответ слоя: с колонкой `level`
    расхождения нет, а позиция `docs/HANDOFF.md §4` п. 40 закрыта ответом `carrier_with_level`
    (прецедент — `test_risk_gate_contract.py`: `not hasattr(model, "KILL_SWITCH_LEVEL_UNCARRIED")`).
    """
    killswitch = _read("packages/risk_gate/killswitch.py")
    assert ks_names.KILL_SWITCH_JOURNAL_ACTION not in killswitch, (
        "слой рубильника начал называть имя журнала: второй писатель `§8.7` вне носителя "
        "строки аудита (`ADR-025`)"
    )
    declared: set[str] = set()
    for rel in ("packages/risk_gate/killswitch.py", "packages/risk_gate/model.py"):
        for node in _tree(rel).body:
            if isinstance(node, ast.Assign):
                declared.update(t.id for t in node.targets if isinstance(t, ast.Name))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                declared.add(node.target.id)
    assert "KILL_SWITCH_LEVEL_UNCARRIED" not in declared, (
        "снятое слово `KILL_SWITCH_LEVEL_UNCARRIED` вернулось в слой **объявлением**: с "
        "носителем уровня оно лжёт, а позиция `docs/HANDOFF.md §4` п. 40 закрыта ответом "
        "`carrier_with_level`"
    )
    from packages.risk_gate import model as rg_model

    assert not hasattr(
        rg_model, "KILL_SWITCH_LEVEL_UNCARRIED"
    ), "модуль `model` снова выставляет снятое слово как атрибут"


def test_публичные_поверхности_носителя_и_модуля_имён_заперты_составом() -> None:
    """`__all__` двух новых модулей сверяются числом и составом (приём `ADR-119`)."""
    assert (
        len(ks_store.__all__) == MIN_KS_STORE_ALL_NAMES
    ), f"публичных имён носителя {len(ks_store.__all__)} при замере {MIN_KS_STORE_ALL_NAMES}"
    assert set(ks_names.__all__) == NAMES_MODULE_ALL_127, (
        "состав `__all__` модуля имён разошёлся с перечнем гейта: имя охрана или перехода "
        "выпало из единственного носителя имён"
    )
    assert (
        len(ks_names.__all__) == MIN_KS_NAMES_ALL
    ), f"имён в модуле носителя {len(ks_names.__all__)} при замере {MIN_KS_NAMES_ALL}"


def test_оффлайн_половина_держит_числа_проб_и_утверждений_равенством() -> None:
    """Числа оффлайн-половины — держатели на замере знаком равенства (приём `ADR-118`)."""
    rel = "tests/unit/test_kill_switch_store.py"
    defs = _test_defs(rel)
    assert len(defs) == MIN_KS_UNIT_TESTS, (
        f"проб оффлайн-половины {len(defs)} при замере {MIN_KS_UNIT_TESTS}: снятая проба "
        "красит гейт, а не снижает границу"
    )
    asserts = _assert_count(rel)
    assert asserts == MIN_KS_UNIT_ASSERTS, (
        f"утверждений в оффлайн-половине {asserts} при замере {MIN_KS_UNIT_ASSERTS}: "
        "оглушённое/снятое высказывание теряет держателя (приём `ADR-117`/`ADR-118`)"
    )


def test_живая_половина_заперта_именами_проб_и_числом() -> None:
    """15 живых проб: имена закрыты перечнем, исполнение — только в job'е `миграции`."""
    rel = "tests/integration/test_kill_switch_db.py"
    defs = _test_defs(rel)
    assert len(defs) == MIN_KS_LIVE_TESTS, f"живых проб {len(defs)} при замере {MIN_KS_LIVE_TESTS}"
    assert set(defs) == set(LIVE_PROBE_NAMES_127), (
        "состав живых проб разошёлся с перечнем гейта: переименование или пропажа пробы "
        "теряют покрытие базы (приём `LIVE_PROBE_NAMES_114`)"
    )
    assert "live_api" not in _read(rel), (
        "живой файл завёл метку `live_api`: живая половина исполняется шагом job'а, "
        "а не группой подавлений (приём `ADR-099` п. 13)"
    )
    live_src = _read(rel)
    assert (
        'os.environ.get("TBOT_DB_URL"' in live_src
    ), "живой файл потерял штатную предпосылку `TBOT_DB_URL` (приём `test_risk_gate_db.py`)"
    assert "skipif" in live_src, (
        "живой файл потерял штатный пропуск без базы: без него прогон без базы падает, "
        "а не называется отказом предпосылки"
    )


def test_шаг_ci_держится_команды_и_стоит_между_риск_гейтом_и_подтверждениями() -> None:
    """Шаг job'а `миграции` — имя, команда знаком равенства и порядок индексов."""
    steps = _migration_steps()
    index = _step_index(steps, KILL_SWITCH_STEP_MARKER_127)
    command = str(steps[index].get("run", "")).strip()
    assert command == KILL_SWITCH_STEP_COMMAND_127, (
        f"команда шага рубильника разошлась: {command!r} — шаг обязан запускать ровно живой "
        "файл среза с `-rs` (приём `ADR-109`/`ADR-114`)"
    )
    name = str(steps[index].get("name", ""))
    for marker in ("ADR-127", "T-304 R2", "§6.3"):
        assert marker in name, f"в имени шага пропал {marker}: шаг перестаёт быть самим собой"
    risk_index = _step_index(steps, "tests/integration/test_risk_gate_db.py")
    closure_index = _step_index(steps, "tests/integration/test_warning_closure_db.py")
    assert risk_index < index < closure_index, (
        f"порядок шагов разошёлся (риск-гейт {risk_index}, рубильник {index}, "
        f"подтверждения {closure_index}): разрешения и решения гейта читаются до состояния "
        "рубильника, а живая половина рядов предупреждений — после"
    )


def test_контрольные_значения_копий_три_с_закрытыми_ярусами() -> None:
    """Реестр копий: форма отношения — `hard`, состояние — `advisory`; отпечатков секретов нет.

    Жёсткий ярус держит форму (потеря `id = 1` = рубильник с двумя строками в копии), а
    «какой уровень включён» — счётчик: между дампом и снятием значений оператор законно двигал
    рубильник (приём `warning_closures_count`, `ADR-114` п. 9). Содержание причины перехода в
    контрольное значение не берётся намеренно — доказательство держит строка журнала в дампе.
    """
    payload = tomllib.loads(
        (ROOT / "deploy" / "backup" / "control_queries.toml").read_text(encoding="utf-8")
    )
    ours = {
        entry["name"]: entry["tier"]
        for entry in payload["query"]
        if str(entry["name"]).startswith("kill_switch")
    }
    assert (
        ours == CONTROL_VALUES_127
    ), f"состав или ярусы контрольных значений рубильника разошлись: {ours}"
    assert (
        len(ours) == MIN_KS_CONTROL_VALUES
    ), f"контрольных значений рубильника {len(ours)} при замере {MIN_KS_CONTROL_VALUES}"
    checks_sql = next(
        str(entry["sql"])
        for entry in payload["query"]
        if entry["name"] == "kill_switch_state_checks"
    )
    expected_names = {"pk_kill_switch_state", *ks_names.KILL_SWITCH_GUARD_NAMES}
    assert expected_names.issubset(
        set(re.findall(r"'([a-z_]+)'", checks_sql))
    ), "жёсткая контрольная значения перестала перечислять пять каталожных имён охран"
    state_sql = next(
        str(entry["sql"])
        for entry in payload["query"]
        if entry["name"] == "kill_switch_state_level_engaged"
    )
    assert "reason" not in state_sql, (
        "контрольное значение состояния стало читать причину перехода: операторский текст "
        "не доказательство, доказательство — строка журнала `risk.kill_switch_changed`"
    )


def test_писатель_не_заводит_новых_имён_журнала_реестр_остаётся_сорок_три() -> None:
    """`AUDIT_ACTIONS` остаётся 43: имя рубильника заведено раньше среза, второго нет.

    Прецедент `ADR-113`/`ADR-126`: имя пишется один раз и не умножается под каждого писателя;
    снятие элемента красит гейт числом — база 43 держится знаком равенства (приём `ADR-126`
    `MIN_KS_AUDIT_ACTIONS`).
    """
    assert len(AUDIT_ACTIONS) == MIN_KS_AUDIT_ACTIONS, (
        f"реестр `§8.7` стал {len(AUDIT_ACTIONS)} при замере {MIN_KS_AUDIT_ACTIONS}: "
        "срез рубильника не вправе заводить новые имена"
    )
    assert ks_names.KILL_SWITCH_JOURNAL_ACTION in AUDIT_ACTIONS, (
        "имя `risk.kill_switch_changed` выпало из реестра: живая проба «реестр сорок три» "
        "и писатель расходятся"
    )


def test_таблица_границ_adr_127_сверяется_с_константами_гейта_в_обе_стороны() -> None:
    """Клетки документа обязаны совпадать с числами гейта, а перечень — с составом таблицы."""
    text = ADR_127_FILE.read_text(encoding="utf-8")
    rows = re.findall(r"^\| `(MIN_KS_[A-Z_0-9]+)` \| (\d+) \|", text, re.MULTILINE)
    claimed = dict(rows)
    problems: list[str] = []
    for name in FLOOR_NAMES_127:
        if name not in claimed:
            problems.append(f"строки `{name}` нет в таблице границ оформления")
        elif int(claimed[name]) != _gate_floor(name):
            problems.append(
                f"{name}: документ утверждает {claimed[name]}, гейт — {_gate_floor(name)}"
            )
    for name in claimed:
        if name not in FLOOR_NAMES_127:
            problems.append(f"строка `{name}` есть в документе, но не в перечне гейта")
    assert not problems, "сверка границ разошлась: " + "; ".join(problems)


def test_этот_гейт_держит_число_своих_проверок_и_утверждений() -> None:
    """Границы самого гейта: снятие проверки или оглушение утверждения красят голову (приём `ADR-118`)."""
    rel = "tests/contract/test_kill_switch_carrier_contract.py"
    defs = _test_defs(rel)
    assert (
        len(defs) == MIN_KS_GATE_CHECKS
    ), f"проверок гейта {len(defs)} при замере {MIN_KS_GATE_CHECKS}"
    asserts = _assert_count(rel)
    assert (
        asserts == MIN_KS_GATE_ASSERTS
    ), f"утверждений гейта {asserts} при замере {MIN_KS_GATE_ASSERTS}"
