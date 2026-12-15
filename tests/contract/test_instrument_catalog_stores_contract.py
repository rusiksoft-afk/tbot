"""Гейт двух носителей каталога инструментов (`T-203` срез `R2`, `ADR-107`).

Оффлайн-наборы (`tests/unit/test_instrument_store.py`,
`tests/unit/test_instrument_snapshot_store.py`) измеряют **поведение** носителей: форму
оператора, закрытые перечни исходов и отказов, слова, которые обязан назвать отказ. Здесь
держится то, чего оффлайн-набор измерить не может: что обещано схеме и правам, что читается
копией базы, какой шаг CI исполняет живую половину, и что оформление среза называет те же
числа и слова, что код.

Приёмы прежних срезов носителей: `ADR-105` (реестры знаков и слов, контрольные значения копий,
шаг job'а `миграции`), `ADR-099` (помощь `tests/unit/carrier_code.py`: запрет проверяется по
исполняемому коду, а проза обязана называть границу), `ADR-098` (тексты предикатов сверяются
целиком, а не по «упомянутым признакам»), `ADR-051` (счётчик подавлений и «шаг есть — файл
существует»).
"""

from __future__ import annotations

import ast
import inspect
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Final, cast

import pytest
from sqlalchemy import Float, Table

from packages.instrument_catalog import card as card_layer
from packages.instrument_catalog import trading_status as status_layer
from packages.storage import instrument_snapshot_store as snapshot_carrier
from packages.storage import instrument_store as card_carrier
from packages.storage.base import APPEND_ONLY_TABLES, Base
from packages.storage.models import (
    INSTRUMENT_SNAPSHOTS_RELATION_NAME,
    INSTRUMENTS_RELATION_NAME,
    InstrumentRecord,
    InstrumentSnapshotRecord,
)
from tests.unit import carrier_code

ROOT: Final = Path(__file__).resolve().parents[2]
MIGRATIONS: Final = ROOT / "migrations" / "versions"
WORKFLOW: Final = ROOT / ".github" / "workflows" / "ci.yml"
ROLES: Final = ROOT / "deploy" / "postgres" / "roles.sql"
CONTROL_REGISTRY: Final = ROOT / "deploy" / "backup" / "control_queries.toml"
ADR_107: Final = (
    ROOT
    / "docs"
    / "adr"
    / ("ADR-107-instrument-catalog-row-carrier-and-append-only-card-history-gate.md")
)

LIVE_FILE: Final = "tests/integration/test_instrument_catalog_db.py"
UNIT_FILES: Final = (
    "tests/unit/test_instrument_store.py",
    "tests/unit/test_instrument_snapshot_store.py",
)

# Точная строка шага: имена job'ов и шагов держатся константами (`ADR-040` поправка 2), а
# подпись обязана называть основание, номер ADR, слот и задачу — иначе живой шаг нельзя
# опознать в отчёте job'а `миграции`.
LIVE_STEP_NAME: Final = (
    "карточка инструмента и история карточки на живой базе (TZ §4.3, ADR-107, T-203 R2)"
)
# Шаг живой половины риск-гейта: новый шаг обязан стоять **до** него, потому что карточки
# каталога не влияют на разрешения, решения гейта и журнал (намеренный порядок, `ADR-107` п. 12).
PREDECESSOR_STEP: Final = "ряды разрешений и журнал решений риск-гейта"

# Контрольные значения копии: имя → ярус. Три жёсткие страховки формы и два счётчика
# (`ADR-084`, `ADR-078`); в отпечатки значения секретов не берутся (`ADR-051` п. 9).
CONTROL_VALUES: Final[dict[str, str]] = {
    "instruments_key": "hard",
    "instruments_checks": "hard",
    "instrument_snapshots_checks": "hard",
    "instruments_count": "advisory",
    "instrument_snapshots_last_moment": "advisory",
}

# Числа замера оффлайн-половины: снятая проба красит гейт, а не остаётся незамеченной
# (приём `MIN_SLICE_UNIT_TESTS` из `ADR-102`).
MIN_CARD_TESTS: Final = 65
MIN_SNAPSHOT_TESTS: Final = 67
MIN_LIVE_TESTS: Final = 19

# Отметки оформления: оформление обязано называть закрытые слова и числа, иначе читатель
# ADR узнаёт о правиле меньше, чем код (приём `ADR_089_MARKER_FLOORS`).
ADR_107_MARKERS: Final = (
    "REQ-instrument-catalog-01",
    "REQ-instrument-catalog-02",
    "REQ-instrument-catalog-03",
    "`0015`",
    "п. 3.5",
    "п. 4.4",
    "INSTRUMENT_KEPT_CONFIRMATION_ERASE",
    "INSTRUMENT_KEPT_STALE_CONFIRMATION",
    "INSTRUMENT_KEPT_EQUAL_BODY",
    "SNAPSHOT_ENVELOPE_KIND_UNKNOWN",
    "SNAPSHOT_ROW_DIVERGED",
    "SNAPSHOT_WRITE_NO_PROVENANCE",
    "instrument-snapshot/1",
    "INSTRUMENT_ROW_VANISHED",
)
MIN_ADR_107_MARKERS: Final = 14

# число проверок самого гейта — сверяется с таблицей границ оформления
MIN_GATE_CHECKS: Final = 16


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _module_code(модуль: ModuleType) -> tuple[str, ast.Module, str]:
    """(источник, дерево, код без документации) — запрет читается исполнителем (`ADR-099`).

    Путь модуля берётся `inspect.getsourcefile`: у загруженного модуля `__file__` объявлен как
    `str | None`, и подавления проверок в проекте нет (база 19).
    """
    путь = inspect.getsourcefile(модуль) or ""
    источник = _text(Path(путь))
    дерево = ast.parse(источник)
    return источник, дерево, carrier_code.code_without_docstrings(источник, дерево)


def _test_names(path: Path) -> list[str]:
    дерево = ast.parse(_text(path))
    return [
        узел.name
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef) and узел.name.startswith("test_")
    ]


# ─── носители: поверхность, которой у них быть не может ────────────────────────────────


def test_у_носителей_нет_своего_источника_времени_и_своих_секретов() -> None:
    """Ни часа «сейчас», ни хэшей, ни материала секретов: момент приносит источник.

    Момент снимка и час подтверждения карточки — значения источника (`REQ-instrument-catalog-02`,
    `REQ-instrument-catalog-03`). Собственный источник времени сделал бы строку зависимой от
    часов процесса, а бэктест перестал бы воспроизводиться (`ADR-057` п. 5 — «у слоёв нет
    источника времени»). Цепочки хэшей у истории нет намеренно: `§4.3` её не объявляет, а
    защиту от правки держат права базы, а не самовычисление (`ADR-095` п. 6).
    """
    for модуль in (card_carrier, snapshot_carrier):
        _, _, код = _module_code(модуль)
        for запрет in (
            "datetime.now(",
            "date.today(",
            "time.time(",
            "utcnow(",
            "hash_prev",
            "hashlib",
            "password_hash",
            "token_hash",
            "code_hash",
            "secret_enc",
            "dedup_key",
        ):
            assert запрет not in код, f"{модуль.__name__}: в коде носителя стоит `{запрет}`"


def test_носитель_истории_не_правит_и_не_стирает_а_носитель_ряда_не_стирает() -> None:
    """`UPDATE`/`DELETE` у истории нет даже текстом оператора; у ряда есть замена, но нет стирания.

    Append-only держится правами базы (`roles.sql` п. 4.4), и слой не смеет иметь второй способ:
    иначе «правка запрещена» зависело бы от вежливости вызывающего (`ADR-105` п. 8, `ADR-095`
    п. 6). У ряда каталога `UPDATE` законен — порядок «обновлять раз в 6 ч» (`ADR-107` п. 5),
    поэтому проверяется ровно отсутствие стирания.
    """
    _, _, история = _module_code(snapshot_carrier)
    for запрет in ("update(", "delete(", "truncate", "delete from", "update instrument"):
        assert запрет not in история.lower(), f"носитель истории содержит глагол `{запрет}`"
    _, _, каталог = _module_code(card_carrier)
    assert "delete from" not in каталог.lower(), (
        "носитель ряда каталога содержит стирание: снятие инструмента — `deleted_at` из `§4.3`, "
        "а не удаление строки (`ADR-107` п. 6)"
    )
    assert "delete(" not in каталог.lower(), "в носителе ряда появилось стирание строки"
    assert (
        "on_conflict" in каталог.lower()
    ), "у носителя ряда пропал единственный оператор повторной доставки (`ADR-107` п. 5)"
    assert (
        "do_update" in каталог.lower()
    ), "правило «не трогали» перестало держаться предикатом (`ADR-098` п. 5)"


def test_слова_носителей_не_пересекаются_со_слоем_каталога_и_друг_с_другом() -> None:
    """Одно слово — одно утверждение: отказ слоя и отказ носителя различимы по имени.

    Слой `packages/instrument_catalog` (`ADR-100`) отвечает за допуск и карточку, носители — за
    ряд и строку истории. Склейка словарей означала бы, что читатель не различит «данные
    кривые» слоя и «база отказала» носителя (`ADR-101` п. 6 — тот же приём пересечения).
    """
    слова_носителей = {
        *card_carrier.INSTRUMENT_ALL_REFUSALS,
        *snapshot_carrier.SNAPSHOT_ALL_REFUSALS,
    }
    assert len(слова_носителей) == (
        len(card_carrier.INSTRUMENT_ALL_REFUSALS) + len(snapshot_carrier.SNAPSHOT_ALL_REFUSALS)
    ), "слова двух носителей пересеклись: отказ нельзя опознать по имени"

    слова_слоя: set[str] = set()
    for имя in card_layer.__all__:
        значение = getattr(card_layer, имя)
        if isinstance(значение, str) and (
            имя.startswith(("CARD_", "CATALOG_")) or значение.startswith(("CARD_", "CATALOG_"))
        ):
            слова_слоя.add(значение)
    совпавшие = sorted(слова_носителей & слова_слоя)
    assert not совпавшие, f"слово слоя и носителя неразличимы: {совпавшие}"


def _table(
    запись: type[InstrumentRecord] | type[InstrumentSnapshotRecord],
) -> Table:
    """`__table__` на классе mypy видит как `FromClause`: cast фиксирует, что это `Table`.

    Тот же приём, что `ADR-095` (`tests/contract/test_strategy_events_tape_contract.py`):
    подавлений проверок в проекте нет (база 19).
    """
    return cast("Table", запись.__table__)


def test_ключ_карточки_один_у_слоя_и_у_носителя() -> None:
    """`CARD_FIELDS` слоя — единственный перечень полей карточки: второго списка нет.

    `REQ-instrument-catalog-03` требует, чтобы снимок хранил карточку целиком, а `ADR-100` п. 6
    требует ответа на тот же `uid`, о котором спрашивают. Копия перечня в носителе разошлась бы
    со слоем при первой правке ТЗ, и конверт начал бы молча терять поле.
    """
    assert card_carrier.CARD_FIELDS == card_layer.CARD_FIELDS
    assert snapshot_carrier.CARD_FIELDS == card_layer.CARD_FIELDS
    assert len(card_layer.CARD_FIELDS) == 21
    assert (
        card_carrier.STATUS_TOKENS == status_layer.STATUS_TOKENS
    ), "домен статусов рядом с носителем имеет второй перечень (`ADR-100`)"


# ─── схема, права и append-only ───────────────────────────────────────────────────────


def test_история_пятое_имя_append_only_а_ряд_каталога_вне_реестра() -> None:
    """Реестр перечисляет снимок и не перечисляет карточку: различие названо, а не молчит.

    Строка снимка — доказательство («какой была карточка в этот час»), ряд каталога — рабочее
    состояние, которое источник обновляет (`REQ-instrument-catalog-02`). Если бы в реестр
    попала `instruments`, порядок «обновить раз в 6 ч» отказал бы `42501` (`ADR-107` п. 6).
    """
    assert INSTRUMENT_SNAPSHOTS_RELATION_NAME in APPEND_ONLY_TABLES
    assert INSTRUMENTS_RELATION_NAME not in APPEND_ONLY_TABLES


def test_права_роли_приложения_названы_по_объекту_и_совпадают_со_смыслом() -> None:
    """Выдача четырёх глаголов ряду и пяти отзывов снимку — в файле прав, а не в домысле.

    Раздача по умолчанию (`roles.sql` п. 5) не называет отношение словом, поэтому объект
    обязан быть назван явным перечнем: находки `credentials`, `candles`, `history_jobs` и
    `risk_limits` закрыты одинаково (`ADR-051` п. 5, `ADR-098` п. 3.2, `ADR-099` п. 3.3,
    `ADR-105` п. 8).
    """
    права = _text(ROLES)
    assert (
        "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE instruments TO tbot_app;" in права
    ), "ряду каталога не выдан полный DML явным перечнем: повторная доставка карточки отказала бы 42501"
    assert (
        "GRANT SELECT, INSERT ON TABLE instrument_snapshots TO tbot_app;" in права
    ), "истории карточки не выданы чтение и дописывание: носитель не смог бы опубликовать снимок"
    assert (
        "REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER "
        "ON TABLE instrument_snapshots FROM tbot_app;" in права
    ), "у истории карточки не отозвана правка: append-only держался бы вежливостью слоя"
    assert (
        "ALTER TABLE instrument_snapshots OWNER TO CURRENT_USER;" in права
    ), "история карточки не возвращена владельцу схемы: отзыв прав после оптовой выдачи не сработал бы"


def test_в_схеме_нет_расписаний_и_торговых_статусов() -> None:
    """Два отношения `§4.3` этим срезом не заводятся: отношение без писателя — второй носитель.

    `trading_schedules` и `instrument_trading_status` из той же строки ТЗ требуют клиента
    брокера (`ADR-054` — его нет) и слой расписаний `ADR-100` без носителя значения. Завести
    таблицу «под будущее» означало бы завести не сверяемый ничем способ записи (`ADR-107` п. 10).
    """
    for отсутствие in ("trading_schedules", "instrument_trading_status"):
        assert отсутствие not in Base.metadata.tables, f"{отсутствие} заведено раньше своего срез"
        ддл = _text(MIGRATIONS / "0015_instrument_rows_and_snapshot_history.py")
        assert (
            f'op.create_table(\n        "{отсутствие}"' not in ддл
        ), f"ревизия `0015` создаёт отношение `{отсутствие}` раньше его срез"


def test_денежные_колонки_не_вещественные_а_каждая_колонка_подписана() -> None:
    """`REQ-storage-02`: деньги — не `float`; каждая колонка и отношение обязаны быть подписаны.

    Подпись колонки — то, что читает человек без модели: `lot` и `min_price_increment` держат
    пустоту осознанно (`REQ-instrument-catalog-01` требует отказа заявке, а не строке), и без
    комментария пустое значение выглядело бы забытой колонкой (`ADR-098` п. 3, `ADR-105` п. 3).
    """
    for запись in (InstrumentRecord, InstrumentSnapshotRecord):
        таблица = _table(запись)
        for колонка in таблица.columns:
            assert not isinstance(
                колонка.type, Float
            ), f"{таблица.name}.{колонка.name}: вещественный тип для денежного значения"
            assert колонка.comment, f"{таблица.name}.{колонка.name}: колонка без комментария"
        assert таблица.comment, f"{таблица.name}: отношение без комментария"
    assert {i.name for i in _table(InstrumentRecord).indexes} == {"ix_instruments_updated_at"}
    assert {i.name for i in _table(InstrumentSnapshotRecord).indexes} == {
        "ix_instrument_snapshots_uid_captured_at"
    }


# ─── ревизия и копия ─────────────────────────────────────────────────────────────────


def test_ревизия_только_добавляющая_с_родителем_0014_и_подписями() -> None:
    """Операции `upgrade()` — только создающие, родство — `0015 → 0014` (`ADR-040`, `ADR-022`).

    Откат по digest требует, чтобы набор файлов ревизий пина отката лежал внутри набора
    нынешнего пина: сужающая операция в `upgrade()` сделала бы откат невозможным (`ADR-040`
    поправка 4). Подписанные колонки — половина «копия обязана объяснить, что восстановлено».
    """
    файл = MIGRATIONS / "0015_instrument_rows_and_snapshot_history.py"
    текст = _text(файл)
    assert 'revision = "0015"' in текст
    assert 'down_revision = "0014"' in текст
    дерево = ast.parse(текст)
    функция = next(
        узел for узел in дерево.body if isinstance(узел, ast.FunctionDef) and узел.name == "upgrade"
    )
    глаголы = {
        узел.func.attr
        for узел in ast.walk(функция)
        if isinstance(узел, ast.Call)
        and isinstance(узел.func, ast.Attribute)
        and isinstance(узел.func.value, ast.Name)
        and узел.func.value.id == "op"
    }
    assert глаголы <= {
        "create_table",
        "create_index",
        "f",
    }, f"в `upgrade()` появились операции вне добавляющих: {sorted(глаголы)}"
    assert {
        "create_table",
        "create_index",
    } <= глаголы, f"`upgrade()` перестал создавать отношения среза: {sorted(глаголы)}"
    assert '"instruments"' in текст
    assert '"instrument_snapshots"' in текст
    assert текст.count("comment=") >= 20, "ревизия перестала подписывать колонки"


def test_копия_доказывает_форму_обоих_отношений_и_не_читает_секреты() -> None:
    """Пять контрольных значений: три жёсткие формы и два счётчика, без материала секретов.

    Права на отзыв правки в дамп копии не попадают, поэтому форма отношения — то, что копия
    обязана доказать (`ADR-025` п. 6, `ADR-078`). В отпечатки не берутся `password_hash`,
    `token_hash`, `code_hash`, `secret_enc`, `dedup_key` — дыра закрыта пробой `ADR-051` п. 9.
    """
    реестр = tomllib.loads(_text(CONTROL_REGISTRY))
    прочитанные = {строка["name"]: строка["tier"] for строка in реестр["query"]}
    for имя, уровень in CONTROL_VALUES.items():
        assert имя in прочитанные, f"контрольное значение `{имя}` исчезло из реестра копии"
        assert (
            прочитанные[имя] == уровень
        ), f"`{имя}` сменил ярус: {прочитанные[имя]} вместо {уровень}"
    for строка in реестр["query"]:
        if строка["name"] in CONTROL_VALUES:
            for секрет in ("password_hash", "token_hash", "code_hash", "secret_enc", "dedup_key"):
                assert (
                    секрет not in строка["sql"]
                ), f"`{строка['name']}` читает материал секретов ({секрет})"
            assert (
                "instruments" in строка["sql"] or "instrument_snapshots" in строка["sql"]
            ), f"`{строка['name']}` не называет ни одно из двух отношений среза"


# ─── живая половина и оффлайн-половина ───────────────────────────────────────────────


def test_живой_файл_исполняется_шагом_ci_и_называет_свои_слова() -> None:
    """Шаг `миграции` исполняет живой файл; слова половины чтения названы в самом файле.

    Контракт `test_каждая_живая_проверка_базы_имеет_свой_шаг_в_ci` держит наличие шага, а здесь
    проверяется его подпись и порядок: шаг стоит до живой половины риск-гейта, потому что
    карточки каталога не влияют на разрешения и журнал (`ADR-107` п. 12).
    """
    улей = _text(WORKFLOW)
    assert LIVE_STEP_NAME in улей, f"шаг CI не назван точно: {LIVE_STEP_NAME}"
    assert (
        f"pytest {LIVE_FILE} -q -rs" in улей
    ), f"шаг не исполняет {LIVE_FILE} с `-rs`: отказ живой пробы не был бы виден в отчёте"
    assert улей.index(LIVE_STEP_NAME) < улей.index(PREDECESSOR_STEP), (
        "шаг каталога переехал после риск-гейта: порядок «карточки не влияют на разрешения» "
        "перестал соблюдаться"
    )
    живой = _text(ROOT / LIVE_FILE)
    for отметка in (
        "INSTRUMENT_KEPT_EQUAL_BODY",
        "INSTRUMENT_KEPT_CONFIRMATION_ERASE",
        "INSTRUMENT_KEPT_STALE_CONFIRMATION",
        "SNAPSHOT_ENVELOPE_KIND_UNKNOWN",
        "SNAPSHOT_ROW_DIVERGED",
        "42501",
        "23514",
    ):
        assert отметка in живой, f"живая половина перестала называть `{отметка}`"
    # Знаки подавлений собираются из частей: литерал этой же строки в файле проверок
    # сам попал бы в счётчик `scripts/count_suppressions.py` и поднял бы базу с 19 до 20.
    знаки = ("#" + " type:" + " ignore", "#" + " noqa", "#" + " pragma:" + " no cover")
    for знак in знаки:
        assert (
            знак not in живой
        ), f"живой файл добавляет подавление `{знак.strip()}` (база 19, job `quality / suppress-growth`)"


def test_в_репозитории_нет_фантомных_имён_файлов_проверок_среза() -> None:
    """Комментарий шага и документы называют ровно те файлы, которые есть на диске.

    Найденная дыра `ADR-106`: шаг читал `rev-before.txt`, которых никто не создаёт, и guard
    печатал строку безусловно. Тот же класс ошибки в комментариях: ссылка на несуществующий
    файл проверок создаёт видимость половины, которой нет (`ADR-064` — путь обязан лежать на
    диске или быть объявленным отсутствующим).
    """
    тексты = [_text(WORKFLOW)]
    if ADR_107.exists():
        тексты.append(_text(ADR_107))
    for текст in тексты:
        assert "test_instrument_card_store.py" not in текст, (
            "назван файл проверок, которого нет: оффлайн-половина носителя ряда — "
            "tests/unit/test_instrument_store.py"
        )
    for относительный in (LIVE_FILE, *UNIT_FILES):
        assert (ROOT / относительный).exists(), f"нет файла проверок среза: {относительный}"


def test_оффлайн_и_живая_половины_не_усыхают() -> None:
    """Числа проб замера: снятая проба красит гейт, а не остаётся незамеченной."""
    assert (
        len(_test_names(ROOT / UNIT_FILES[0])) >= MIN_CARD_TESTS
    ), f"оффлайн-набор носителя ряда усых ниже замера {MIN_CARD_TESTS}"
    assert (
        len(_test_names(ROOT / UNIT_FILES[1])) >= MIN_SNAPSHOT_TESTS
    ), f"оффлайн-набор носителя истории усых ниже замера {MIN_SNAPSHOT_TESTS}"
    live = len(_test_names(ROOT / LIVE_FILE))
    assert live >= MIN_LIVE_TESTS, f"живая половина усыха ниже замера {MIN_LIVE_TESTS}: {live}"


# ─── оформление ──────────────────────────────────────────────────────────────────────


def test_оформление_называет_слова_и_границы_среза() -> None:
    """ADR среза обязан существовать и называть закрытые слова: обоснование отношения в `§4.1`
    читает реестр `tests/contract/test_identity_schema.py`, и без файла он краснеет сам.

    Отметка `INSTRUMENT_ROW_VANISHED` в списке — не обещание правила, а названный остаток:
    мёртвое слово из перечня было снято (итог оператора даёт `RETURNING`, перечитки нет), и
    оформление обязано это объяснять, иначе читатель ищет отказ, которого нет (`ADR-107` п. 8).
    """
    assert ADR_107.exists(), f"нет файла оформления: {ADR_107.relative_to(ROOT)}"
    текст = _text(ADR_107)
    найденные = [отметка for отметка in ADR_107_MARKERS if отметка in текст]
    assert len(найденные) >= MIN_ADR_107_MARKERS, (
        f"оформление перестало называть слова и границы среза: не хватает "
        f"{MIN_ADR_107_MARKERS - len(найденные)} из {len(ADR_107_MARKERS)} отметок"
    )


def test_гейт_знает_число_своих_проверок() -> None:
    """Сам гейт заперт числом: пропажа проверки среза не проходит молча (`ADR-105` п. 15).

    Число сверяется с таблицей границ `ADR-107` п. 11 — строка «проверок гейта» обязана
    совпасть с этим полом, иначе оформление обещает больше, чем исполняет.
    """
    проверки = [
        узл.name
        for узл in ast.parse(_text(Path(__file__))).body
        if isinstance(узл, ast.FunctionDef) and узл.name.startswith("test_")
    ]
    assert len(проверки) >= MIN_GATE_CHECKS, (
        f"в файле гейта {len(проверки)} проверок, а пол — {MIN_GATE_CHECKS}: "
        "снят контроль среза (или оформление называет другое число)"
    )
    assert len(проверки) == len(set(проверки)), "в гейте дубль имени проверки"


def test_носители_не_подменяют_живую_половину_заглушкой() -> None:
    """В носителях нет подставного клиента брокера и нет «ответа источника».

    `REQ-instrument-catalog-01` говорит, что источник — `GetInstruments`/`GetAssetInfo`
    (`ADR-054` — клиента нет). Носитель пишет строки, которые ему подали; заглушка источника
    превратила бы отсутствующие данные в «данные есть» (`ADR-100` п. 12, `ADR-101` п. 12).
    """
    for модуль in (card_carrier, snapshot_carrier):
        _, дерево, код = _module_code(модуль)
        импорты = {
            (узл.module or "").split(".")[0]
            for узл in ast.walk(дерево)
            if isinstance(узл, ast.ImportFrom)
        } | {
            имя.name.split(".")[0]
            for узл in ast.walk(дерево)
            if isinstance(узл, ast.Import)
            for имя in узл.names
        }
        for запрет in ("broker_gateway", "httpx", "requests", "socket", "grpc"):
            assert запрет not in импорты, f"{модуль.__name__} обращается к сети: {запрет}"
        for запрет in ("def stub", "fake_source", "заглушк"):
            assert запрет not in код, f"{модуль.__name__} содержит подмену источника: {запрет}"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
