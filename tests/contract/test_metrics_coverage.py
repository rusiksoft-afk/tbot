"""Контракт на реестр покрытия метрик `TZ` §12.2 и правил `TZ` §12.4 (`T-701`, `ADR-039`).

Реестр (`packages/common/metric_catalog.py`) — замкнутый: он обязан содержать ровно по позиции
на каждую строку обеих таблиц техзадания, а статус каждой позиции обязан соответствовать коду.
Смысл в том, чтобы «метрики почти есть» перестало быть проверяемым только словами: строки §12.2
выглядят однородно, и без перечня отсрочка на стримы неотличима от готового ряда про диск.

Что проверяется:

1. набор ячеек «Метрика» и «Условие/Длительность/Код» совпадает с таблицами ТЗ текстом — в обе
   стороны: ни строки ТЗ без позиции, ни позиции без строки;
2. метки и тип позиции совпадают с тем, что напечатано в ТЗ (для строк с двумя метриками — своя
   позиция на каждую, ячейка при этом общая);
3. статус `измерено` подтверждается выгрузкой: TYPE-строка ряда есть в `/metrics`, объявленное
   семейство принято ровно теми именами меток, которые заявлены (и отвергает чужое имя);
4. статус `нет источника` подтверждается отсутствием ряда в выгрузке — иначе отсрочка переживёт
   собственное исполнение;
5. каждый метрический ряд правила §12.4 известен реестру §12.2 (короткая формулировка
   `tbot_job_last_success` соответствует полному имени ряда через записанный алиас);
6. коды правил лежат в закрытых реестрах ТЗ (список `§10.3` или реестр риск-кодов `§6`), причём
   расхождение двух таблиц ТЗ (кода расхождения часов в `§10.3` нет) обязано быть названо;
7. позиция `измерено вне боевого контура` ссылается на существующий workflow;
8. файлов правил нет, пока не выбран носитель: появление `deploy/prometheus/` требует, чтобы
   статусы позиций об этом сообщили, и наоборот — статус `правило заведено` без файлов краснеет;
9. номера задач, названные `owner` и основаниями, существуют в `tasks/todo.md`.
10. решения заказчика от 2026-12-02 (ask `bb2c5daa-ead0-48c0-aa19-7c80cbba1de8`) названы
    текстом тех позиций, которых они касаются: выбор носителя оценок (`actions_gate`) — у
    правил, которые его ждут, выбор кода доставки (`system_code`) — у правил с кодами вне
    `§10.3`; вместе с ними позиция обязана называть границу суточного прогона (окна `§12.4`
    в 15 минут и 26 часов ежедневным прогоном не измеряются).
11. метки `tbot_build_info` разобраны из готового ряда, а не из текста реестра: все имена из
    строки `§12.2` у ряда есть, `commit` несёт ту же ревизию, что `revision`, лишние метки
    объяснены позицией, и каждый из четырёх процессов называет контур вызовом `set_build_info`
    (`T-701`, срез `R2`).

Сами таблицы ТЗ этот тест не правит и не пересказывает: он читает их как контракт.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final

import pytest
from prometheus_client import Counter, Gauge, Histogram, Info

from packages.common import metric_catalog as catalog
from packages.common import metrics

ROOT: Final = Path(__file__).resolve().parents[2]
TZ_DEVOPS: Final = ROOT / "docs" / "tz" / "12-observability-and-ops.md"
TZ_BOT: Final = ROOT / "docs" / "tz" / "10-telegram-bot.md"
TZ_RISK: Final = ROOT / "docs" / "tz" / "06-risk-engine.md"
TODO_FILE: Final = ROOT / "tasks" / "todo.md"
WORKFLOWS: Final = ROOT / ".github" / "workflows"

TASK_ID: Final = re.compile(r"T-\d{3}")
METRIC_NAME_IN_TEXT: Final = re.compile(r"tbot_[a-z0-9_]+")
BACKTICK: Final = re.compile(r"`([^`]+)`")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _table_rows(path: Path, heading: str) -> list[tuple[str, ...]]:
    """Строки markdown-таблицы, идущей сразу за заголовком `heading` (без шапки и разделителя)."""
    lines = _read(path).splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip() == heading)
    except StopIteration as exc:
        raise AssertionError(f"в `{path.relative_to(ROOT)}` нет заголовка {heading!r}") from exc
    rows: list[tuple[str, ...]] = []
    for line in lines[start + 1 :]:
        stripped = line.strip()
        if rows and not stripped.startswith("|"):
            break
        if not stripped.startswith("|"):
            continue
        cells = tuple(cell.strip() for cell in stripped.strip("|").split("|"))
        if len(cells) < 2 or all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        rows.append(cells)
    assert rows, f"таблица после {heading!r} пуста"
    return rows[1:]  # первая строка — шапка таблицы


def _cell_metrics(cell: str) -> list[tuple[str, tuple[str, ...]]]:
    """Пары «имя ряда, метки» из ячейки колонки «Метрика».

    Ячейка умеет две формы: `одна метрика{метки}` и `одна / вторая{метки}` (строка §12.2 делит
    косой чертой), а шифр `{a,b,c}` на конце имени раскрывается в три ряда — так записана строка
    про уведомления в ТЗ.
    """
    pairs: list[tuple[str, tuple[str, ...]]] = []
    for part in cell.split("/"):
        part = part.strip().strip("`")
        if not part:
            continue
        base, sep, tail = part.partition("{")
        base, tail = base.strip(), tail.rstrip("}")
        if sep and base.endswith("_"):
            # шифр на конце имени (`tbot_notifications_{queued,sent,failed}`) — это продолжения
            # имени, а не метки: так одна строка §12.2 записывает три ряда
            pairs.extend((base + item.strip(), ()) for item in tail.split(","))
            continue
        pairs.append((base, tuple(item.strip() for item in tail.split(",")) if sep else ()))
    assert pairs, f"из ячейки {cell!r} не удалось извлечь имя ряда"
    return pairs


def _metric_section_rows() -> list[tuple[str, str]]:
    """Пары «ячейка «Метрика», ячейка «Тип»» таблицы §12.2."""
    heading = "## 12.2 Метрики (Prometheus, `/metrics` у каждого процесса)"
    return [(cells[0], cells[1]) for cells in _table_rows(TZ_DEVOPS, heading)]


def _alert_section_rows() -> list[tuple[str, str, str]]:
    """Тройки «условие, длительность, код» таблицы §12.4."""
    heading = "## 12.4 Алерты (правила, порождающие коды оповещений §10.3)"
    return [(row[0], row[1], row[2]) for row in _table_rows(TZ_DEVOPS, heading)]


def _code_cells(path: Path, heading: str) -> list[str]:
    """Ячейки с кодами из закрытого перечня: §10.3 (первая колонка таблицы) и §6 (нумерованный список)."""
    text = _read(path)
    if heading not in text:
        raise AssertionError(f"в `{path.relative_to(ROOT)}` нет раздела {heading!r}")
    tail = text.split(heading, 1)[1]
    cells: list[str] = []
    for line in tail.splitlines():
        if line.startswith("## "):
            break
        stripped = line.strip()
        if stripped.startswith("|") and not all(
            set(c) <= {"-", ":"} for c in stripped.strip("|").split("|")[:1]
        ):
            cells.append(stripped.strip("|").split("|")[0].strip())
        elif re.match(r"^\d+\.\s", stripped):
            cells.append(stripped)
    return cells


def _push_codes() -> set[str]:
    codes: set[str] = set()
    for cell in _code_cells(TZ_BOT, "## 10.3 Уведомления (push)"):
        codes.update(span.strip() for span in BACKTICK.findall(cell))
    return codes


def _risk_codes() -> set[str]:
    tokens: set[str] = set()
    for cell in _code_cells(TZ_RISK, "## 6."):
        for span in BACKTICK.findall(cell):
            tokens.update(re.split(r"[\s/]+", span.strip()))
    return tokens


def _alert_codes() -> set[str]:
    """Коды, которые называет сама таблица §12.4 (для позиций «только §12.4»)."""
    codes: set[str] = set()
    for _, _, code_cell in _alert_section_rows():
        codes.update(span.strip() for span in BACKTICK.findall(code_cell))
    return codes


def _exposition() -> str:
    return metrics.render().decode("utf-8")


def _family_or_fail(entry: catalog.MetricCoverage) -> Counter | Gauge | Histogram | Info:
    family = getattr(metrics, entry.family or "", None)
    assert isinstance(family, Counter | Gauge | Histogram | Info), (
        f"реестр зовёт ряд {entry.name!r} семейством {entry.family!r}, но в "
        "`packages/common/metrics.py` нет объявления с таким именем или это не семейство метрик"
        f"`packages/common/metrics.py` такого объявления нет"
    )
    return family


# ───────────────────────────────────── §12.2 ─────────────────────────────────────
def test_реестр_метрик_накрывает_таблицу_12_2_в_обе_стороны() -> None:
    """Ни одной строки ТЗ без позиции и ни одной позиции, которой в ТЗ нет."""
    tz_cells = [metric_cell for metric_cell, _ in _metric_section_rows()]
    tz_names = [name for cell in tz_cells for name, _ in _cell_metrics(cell)]
    assert len(tz_names) == len(set(tz_names)), f"ТЗ §12.2 дал повторяющиеся имена: {tz_names}"

    declared = [entry.tz_row for entry in catalog.METRIC_COVERAGE]
    assert sorted(set(declared)) == sorted(set(tz_cells)), (
        "перечень ячеек «Метрика» разъехался с таблицей §12.2: реестр обязан меняться вместе "
        "с ТЗ осознанно"
    )
    declared_names = [entry.name for entry in catalog.METRIC_COVERAGE]
    assert sorted(declared_names) == sorted(
        tz_names
    ), f"наборы рядов разъехались: в ТЗ {sorted(tz_names)}, в реестре {sorted(declared_names)}"
    assert len(declared_names) == len(set(declared_names)), "один ряд описан двумя позициями"
    assert len(catalog.METRIC_COVERAGE) == len(
        tz_names
    ), f"позиций {len(catalog.METRIC_COVERAGE)}, а рядов в §12.2 {len(tz_names)}"


def test_метки_и_тип_позиции_совпадают_со_строкой_ТЗ() -> None:
    """Ячейки «Метрика» и «Тип» читаются как контракт: метки позиции обязаны совпасть с ними."""
    kind_cells = dict(_metric_section_rows())
    for entry in catalog.METRIC_COVERAGE:
        parsed = dict(_cell_metrics(entry.tz_row))
        assert entry.name in parsed, f"ряд {entry.name!r} не принадлежит ячейке {entry.tz_row!r}"
        assert entry.tz_labels == parsed[entry.name], (
            f"метки позиции {entry.name!r} ({entry.tz_labels}) не совпали с таблицей ТЗ "
            f"({parsed[entry.name]})"
        )
        assert (
            entry.kind in kind_cells[entry.tz_row]
        ), f"тип {entry.kind!r} не встречается в ячейке «Тип» {kind_cells[entry.tz_row]!r}"
        assert entry.kind in {
            "counter",
            "gauge",
            "histogram",
        }, f"неизвестный тип {entry.kind!r} у ряда {entry.name!r}"
        if entry.status == catalog.METRIC_NO_SOURCE:
            assert (
                not entry.extra_labels
            ), f"у отсроченного ряда {entry.name!r} не может быть заранее записанных меток"
        if entry.extra_labels and not entry.note:
            raise AssertionError(
                f"ряд {entry.name!r} добавляет метки {entry.extra_labels} сверх ТЗ без объяснения"
            )


def test_статусы_замкнуты_и_соответствуют_объявлению() -> None:
    for entry in catalog.METRIC_COVERAGE:
        assert (
            entry.status in catalog.METRIC_STATUSES
        ), f"статус {entry.status!r} ряда {entry.name!r} вне замкнутого перечня"
        assert entry.basis.strip(), f"позиция {entry.name!r} осталась без основания статуса"
        assert entry.owner.strip(), f"позиция {entry.name!r} осталась без задачи-владельца"
        if entry.status == catalog.METRIC_NO_SOURCE:
            assert (
                entry.family is None
            ), f"отсроченный ряд {entry.name!r} ссылается на семейство {entry.family!r}"
        else:
            assert entry.family, f"{entry.status} ряда {entry.name!r} не называет семейство"


def test_помеченное_измеренным_виден_в_выгрузке_и_принимает_свои_метки() -> None:
    """`измерено` и `отклонение` обязан подтверждать текст `/metrics`, а не намерение автора."""
    exposition = _exposition()
    for entry in catalog.METRIC_COVERAGE:
        if entry.status not in {catalog.METRIC_MEASURED, catalog.METRIC_DEVIATION}:
            continue
        family = _family_or_fail(entry)
        type_line = f"# TYPE {entry.name} {entry.kind}"
        assert type_line in exposition, (
            f"реестр зовёт ряд {entry.name!r} «{entry.status}», а в выгрузке нет строки "
            f"{type_line!r}"
        )
        if isinstance(family, Info):
            # `Info` меток не принимает вовсе: у него набор имён задаёт вызов `.info(...)`,
            # поэтому для таких рядов подтверждается только TYPE-строка выгрузки.
            continue
        declared = [*entry.tz_labels, *entry.extra_labels]
        if not declared:
            # Строка ТЗ меток не задаёт, и ряд не вправе принять их молча: `labels()` на
            # семействе без меток отказывается работать, и проверка требует именно этого
            # отказа — метки не появятся без правки реестра и строки ТЗ
            # (`tbot_http_latency_seconds` — первый измеренный ряд без меток).
            with pytest.raises(ValueError, match="label"):
                family.labels(контракт="проба")
            continue
        probe = dict.fromkeys(declared, "контракт-проба")
        family.labels(**probe)  # бросит ValueError, если имён меток или их количества не хватает
        foreign = dict(probe)
        if declared:
            foreign[declared[0]] = "нет-такой-метки"
            foreign.pop(declared[0], None)
            foreign["метки_которой_нет_в_тз"] = "контракт-проба"
            with pytest.raises(ValueError, match="label"):
                family.labels(**foreign)


def test_отсроченный_ряд_правдиво_отсутствует_в_выгрузке() -> None:
    """Отсрочка не переживает собственное исполнение: появившийся ряд требует статуса выше."""
    exposition = _exposition()
    for entry in catalog.METRIC_COVERAGE:
        if entry.status != catalog.METRIC_NO_SOURCE:
            continue
        assert f"# TYPE {entry.name} " not in exposition, (
            f"реестр держит {entry.name!r} как «нет источника» (задача {entry.owner}), но ряд "
            "уже появляется в выгрузке — позицию надо перевести и объяснить, где её пишут"
        )


# ───────────────────────────────────── §12.4 ─────────────────────────────────────
def test_реестр_правил_накрывает_таблицу_12_4_в_обе_стороны() -> None:
    tz_rows = set(_alert_section_rows())
    declared = {
        (entry.tz_condition, entry.tz_duration, entry.tz_code) for entry in catalog.ALERT_COVERAGE
    }
    assert declared == tz_rows, (
        "строки таблицы §12.4 и реестр алертов разъехались текстом ячеек; разница: "
        + f"в ТЗ без позиции {sorted(tz_rows - declared)}, в реестре без строки "
        f"{sorted(declared - tz_rows)}"
    )


def test_метрики_правил_известны_реестру_метрик() -> None:
    """Правило не вправе ссылаться на метрику, которой нет в перечне §12.2."""
    known = {entry.name for entry in catalog.METRIC_COVERAGE}
    used: set[str] = set()
    for entry in catalog.ALERT_COVERAGE:
        for span in BACKTICK.findall(entry.tz_condition):
            for match in METRIC_NAME_IN_TEXT.findall(span):
                resolved = catalog.ALERT_METRIC_ALIASES.get(match, match)
                assert resolved in known, (
                    f"правило {entry.tz_condition!r} ссылается на {match!r} → {resolved!r}, "
                    "которого нет среди рядов §12.2"
                )
                used.add(match)
    for alias, target in catalog.ALERT_METRIC_ALIASES.items():
        assert alias not in known, f"алиас {alias!r} повторяет настоящий ряд — алиас не нужен"
        assert target in known, f"алиас {alias!r} ведёт в никуда"
        assert (
            alias in used
        ), f"алиас {alias!r} не используется ни одним правилом §12.4 — лишняя подгонка"


def test_коды_правил_лежат_в_закрытых_реестрах_ТЗ() -> None:
    """Код правила обязан относиться к закрытому перечню ТЗ, а расхождение — быть названным.

    Источника три: закрытый список оповещений `§10.3`, реестр риск-кодов `§6` и «код назван
    только таблицей алертов `§12.4`». Третья разновидность — дефект техзадания, а не реестра:
    `§12.4` пользуется кодами `DATA_STALE` и `API_BUDGET_LOW`, которых в списке `§10.3` нет.
    Правку ТЗ агент не делает (`AGENTS.md`), поэтому позиция обязана называть расхождение
    текстом, а проверка — требовать этого текста.
    """
    push, risk, alerts_only = _push_codes(), _risk_codes(), _alert_codes()
    assert push, "не удалось разобрать перечень кодов оповещений `TZ` §10.3"
    assert risk, "не удалось разобрать реестр риск-кодов `TZ` §6"
    pools = {
        catalog.CODE_SOURCE_PUSH: push,
        catalog.CODE_SOURCE_RISK: risk,
        catalog.CODE_SOURCE_ALERT_ONLY: alerts_only,
    }
    for entry in catalog.ALERT_COVERAGE:
        assert (
            entry.status in catalog.ALERT_STATUSES
        ), f"статус {entry.status!r} правила {entry.tz_condition!r} вне замкнутого перечня"
        assert (
            entry.code_source in pools
        ), f"источник кода {entry.code_source!r} вне замкнутого перечня"
        spans = BACKTICK.findall(entry.tz_code)
        assert spans, f"ячейка кода {entry.tz_code!r} не содержит кода в обратных кавычках"
        code = spans[0].strip()
        pool = pools[entry.code_source]
        for token in (token for token in re.split(r"[/\s]+", code) if token):
            assert token in pool, (
                f"код {token!r} правила {entry.tz_condition!r} не найден в перечне "
                f"{entry.code_source!r}"
            )
        if code not in push:
            # кода нет в замкнутом списке оповещений: позиция обязана выбрать источник,
            # который это признаёт, и объяснить расхождение текстом
            assert entry.code_source in {
                catalog.CODE_SOURCE_RISK,
                catalog.CODE_SOURCE_ALERT_ONLY,
            }, f"кода {code!r} нет в списке оповещений §10.3, а позиция названа push-кодом"
            assert (
                entry.note.strip()
            ), f"расхождение §12.4 и §10.3 (код {code!r}) не названо позицией реестра"
        if entry.code_source == catalog.CODE_SOURCE_ALERT_ONLY:
            pool_push = f"({catalog.CODE_SOURCE_PUSH})"
            pool_risk = f"({catalog.CODE_SOURCE_RISK})"
            assert code not in push, (
                f"код {code!r} назван только таблицей алертов, но он есть в списке "
                f"оповещений {pool_push} — позиция реестра неверна"
            )
            assert code not in risk, (
                f"код {code!r} назван только таблицей алертов, но он есть в реестре "
                f"риск-кодов {pool_risk} — позиция реестра неверна"
            )


def test_всё_измеренное_вне_контура_ссылается_на_живой_workflow() -> None:
    for entry in catalog.ALERT_COVERAGE:
        if entry.carrier_workflow is None:
            assert (
                entry.status != catalog.ALERT_ELSEWHERE
            ), f"правило {entry.tz_condition!r} названо измеренным вне контура без workflow"
            continue
        workflow = WORKFLOWS / entry.carrier_workflow
        assert workflow.is_file(), (
            f"правило {entry.tz_condition!r} ссылается на workflow {entry.carrier_workflow!r}, "
            "а файла такого нет"
        )
        assert (
            entry.status == catalog.ALERT_ELSEWHERE
        ), f"workflow {entry.carrier_workflow!r} назван позицией со статусом {entry.status!r}"


def test_файлов_правил_нет_до_выбора_носителя() -> None:
    """Двусторонняя граница `ADR-039` п. 4: файлы правил ↔ статусы позиций.

    YAML, который никто не оценивает, выглядит как закрытая задача; но и статус
    «правило заведено» не вправе переживать сами файлы.
    """
    rules_dir = ROOT / catalog.PROMETHEUS_RULES_DIR
    rule_files = (
        [path for path in rules_dir.rglob("*") if path.suffix in {".yml", ".yaml"}]
        if rules_dir.is_dir()
        else []
    )
    claimed = [entry for entry in catalog.ALERT_COVERAGE if entry.status == catalog.ALERT_RULE]
    assert bool(rule_files) == bool(claimed), (
        f"файлов правил в `{catalog.PROMETHEUS_RULES_DIR}`: {len(rule_files)}, а позиций со "
        f"статусом {catalog.ALERT_RULE!r}: {len(claimed)} — реестр и файлы обязаны появляться "
        "вместе"
    )
    if not rule_files:
        pending = [
            entry.tz_condition
            for entry in catalog.ALERT_COVERAGE
            if entry.status == catalog.ALERT_PENDING_RULE
        ]
        assert pending, (
            "файлов правил нет, но и правил, которые их ждут, тоже нет: реестр обязан "
            "назвать строки §12.4, которым нужен носитель"
        )


def test_номера_задач_из_реестра_живые() -> None:
    """Основание отсрочки обязано быть задачей из `tasks/todo.md`, а не выдуманным номером."""
    known = set(re.findall(r"\*\*(T-\d{3})\*\*", _read(TODO_FILE)))
    assert known, "не удалось разобрать перечень задач в `tasks/todo.md`"
    sources = {
        "реестр §12.2": "\n".join(
            f"{entry.name}: {entry.basis} {entry.note} {entry.owner}"
            for entry in catalog.METRIC_COVERAGE
        ),
        "реестр §12.4": "\n".join(
            f"{entry.tz_condition}: {entry.basis} {entry.note} {entry.owner} {entry.carrier}"
            for entry in catalog.ALERT_COVERAGE
        ),
    }
    for source, text in sources.items():
        for task in sorted(set(TASK_ID.findall(text))):
            assert task in known, (
                f"`{task}` (источник: {source}) названо основанием отсрочки, но среди позиций "
                "`tasks/todo.md` такой задачи нет: отсрочка на несуществующую задачу тихо "
                "превращается в вечную"
            )


def test_решение_о_носителе_названо_позициями_которые_его_ждут() -> None:
    """Позиции «ждёт правила на принятом носителе» обязаны называть принятое решение.

    Статус переименован после выбора носителя (выбор `actions_gate`, ask
    `bb2c5daa-ead0-48c0-aa19-7c80cbba1de8`): до выбора не хватало носителя, теперь не хватает
    правила на нём. Если решение исчезнет из текста позиции, следующий автор переведёт строку
    в «измерено вне боевого контура» по суточной проверке — и потеряет границу: ежедневный
    прогон job'а CI не измеряет окна, которые требует строка `§12.4` (15 минут для диска).
    """
    pending = [
        entry for entry in catalog.ALERT_COVERAGE if entry.status == catalog.ALERT_PENDING_RULE
    ]
    assert pending, "реестр не назвал ни одной позиции, ждущей правила на принятом носителе"
    for entry in pending:
        assert catalog.CARRIER_DECISION_MARK in entry.note, (
            f"позиция {entry.tz_condition!r} ждёт правила, но не называет принятое решение о "
            f"носителе ({catalog.ALERT_CARRIER_DECISION!r}): решение теряется при правке реестра"
        )
        limit = (
            catalog.CARRIER_WINDOW_LIMIT_MARK
            if "15" in entry.tz_duration
            else catalog.DAY_WINDOW_LIMIT_MARK
        )
        assert limit in entry.note, (
            f"позиция {entry.tz_condition!r} не называет границу окна «{limit}»: суточный прогон "
            "не измеряет окна `§12.4`, и перевод позиции в измеренную по суточной проверке "
            "выглядел бы как закрытая строка таблицы"
        )
        assert (
            entry.carrier_workflow is None
        ), f"правило {entry.tz_condition!r} ещё не заведено, но уже ссылается на workflow"


def test_метки_сборки_разобраны_из_готового_ряда_а_не_из_текста_реестра() -> None:
    """`tbot_build_info`: метки строки `§12.2` у ряда есть, лишние — объяснены (`T-701`, `R2`).

    Позиция держалась отклонением, пока у ряда не было `commit` и `contour` (`ADR-039` п. 3).
    Срез `R2` их принёс, поэтому проверка не верит тексту реестра на слово: она вызывает
    `set_build_info` и разбирает метки готового ряда выгрузки. Совпадение `commit` и `revision`
    — часть решения: у `Info` псевдонимов имён меток нет, и значение записано дважды, а не
    переименовано (переименование сломало бы приёмки `T-007`, завязанные на `revision`).

    Отдельно проверяется, что контур называет каждый процесс: четыре входа `set_build_info` без
    аргумента `contour` слили бы четыре выгрузки в один ряд, и различить их было бы нельзя.
    """
    entry = next(item for item in catalog.METRIC_COVERAGE if item.name == "tbot_build_info")
    assert (
        entry.status == catalog.METRIC_MEASURED
    ), "позиция сборки обязана быть измеренной: метки строки `§12.2` у ряда есть"
    assert entry.extra_labels, "у ряда сборки есть метки сверх ТЗ — иначе нечего объяснять"
    assert entry.note.strip(), "лишние метки сборки не объяснены текстом позиции"

    metrics.set_build_info(
        version="контракт",
        revision="deadbee",
        build_time="2026-12-02T00:00:00Z",
        contour="paper",
    )
    lines = [line for line in _exposition().splitlines() if line.startswith("tbot_build_info{")]
    assert lines, "в выгрузке нет ни одного ряда `tbot_build_info`"
    labels = dict(re.findall(r'(\w+)="([^"]*)"', lines[-1]))
    expected = {*entry.tz_labels, *entry.extra_labels}
    assert (
        set(labels) == expected
    ), f"метки готового ряда {sorted(labels)} не совпали с заявленными {sorted(expected)}"
    assert (
        labels["commit"] == labels["revision"] == "deadbee"
    ), "`commit` обязан нести ту же ревизию, что `revision`: псевдонимов у `Info` нет"
    assert labels["contour"] == "paper"

    for main in sorted((ROOT / "apps").glob("*/main.py")):
        text = _read(main)
        assert "set_build_info(**_BUILD, contour=" in text, (
            f"{main.relative_to(ROOT)}: процесс не называет контур — четыре выгрузки ряда "
            "`tbot_build_info` слились бы в один"
        )


def test_решение_о_коде_доставки_названо_позициями_с_кодами_вне_списка() -> None:
    """Коды вне `§10.3`: расхождение таблиц ТЗ остаётся, но способ доставки известен.

    Ответ заказчика (ask `bb2c5daa-ead0-48c0-aa19-7c80cbba1de8`, выбор `system_code`): события
    доставляются существующим кодом `SYSTEM`, замкнутый список `§10.3` не менялся. Это не чинит
    техзадание и не создаёт канала доставки продуктовых кодов (`tgbot` — `T-714`): проверка
    требует, чтобы позиция называла и ответ, и то, что канала он не даёт.
    """
    only_alerts = [
        entry
        for entry in catalog.ALERT_COVERAGE
        if entry.code_source == catalog.CODE_SOURCE_ALERT_ONLY
    ]
    assert only_alerts, "реестр не называет кодов, которых нет в замкнутом списке `§10.3`"
    for entry in only_alerts:
        assert catalog.CODE_DECISION_MARK in entry.note, (
            f"правило {entry.tz_condition!r} называет код вне `§10.3`, но не называет решение "
            "заказчика о способе доставки"
        )
        assert (
            "`SYSTEM`" in entry.note
        ), f"позиция {entry.tz_condition!r} не называет код доставки `SYSTEM`"
        assert "T-714" in entry.note or "T-714" in entry.basis, (
            f"позиция {entry.tz_condition!r} не говорит, что выбор кода не создаёт канала "
            "доставки продуктовых кодов (`tgbot` — `T-714`)"
        )
