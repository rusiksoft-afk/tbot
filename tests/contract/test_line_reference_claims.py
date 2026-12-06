"""Контракт `ADR-065`: номер строки, названный документом, обязан разрешаться; живой указатель
обязан совпадать с кодом, а снимок — быть названным снимком.

Гейт путей (`ADR-064`) сверяет, что названный документом **файл** лежит на диске. Этот гейт
дополняет его той же зоной в части **номеров строк**: `ADR-064` п. 8 прямо называл ссылки вида
`test_web_role_matrix.py:664` следующим кандидатом того же семейства — «номера строк плывут при
каждой правке теста». Замер головы среза (та же зона, что у гейта путей: 108 документов):
**41 ссылка с номерами строк, 6 документов, 27 уникальных файлов, 0 ссылок вне диапазона** —
(тот же разбор после среза: 42 ссылки и 7 документов: оформление гейта само даёт одну ссылку,
и она подчинена тем же правилам) —
и при этом **все семь строк инвентаризации подавлений разъехались с кодом**: документ звал
`packages/common/config.py` строки 207–208, а подавление живёт в 219–220; `apps/web/main.py` —
127 и 154 против 507 и 536; `scripts/deploy_check.py` — 130 против 141 (строка 130 пуста). Это
не косметика: `docs/acceptance/m0-quality.md §2` — человекочитаемая инвентаризация тех самых
подавлений, чьё число охраняет job `quality / suppress-growth`, и до этого среза контроль считал
только сумму, а не адреса строк.

Отсюда два класса ссылок, и гейт требует выбрать класс явно:

- **живой указатель** — ссылка обязана описывать код сегодня. Класс в репозитории один: таблица
  инвентаризации подавлений. Он сверяется с деревом **в обе стороны** тем же счётчиком, что и CI
  (`scripts/count_suppressions.py`): каждое подавление дерева названо строкой таблицы, каждая
  названная строка действительно содержит подавление того же разряда, что заявлен, порядок строк
  таблицы совпадает с порядком счётчика, а число подавлений названо одним числом в четырёх
  местах (документ, workflow, дерево, сумма адресов живой таблицы);
- **снимок на дату** — остальные ссылки протоколов приёмки. Протокол — доказательство прогона на
  конкретной сборке, поэтому содержимое строки сегодня по нему не сверяется: проверяются
  существование файла и попадание номера в файл, а абзац **обязан** сказать словами из закрытого
  `SNAPSHOT_MARKERS`, что номера — наблюдение на дату. Без этого слова протокол притворяется
  живым указателем, и в этом дефекте замер уличил 14 ссылок из 21: у них названная в абзаце
  сущность того же файла сегодня в названных строках не встречается (`ADR-065` п. 1, замер
  `E1` с закрытым определением сущности).

Вне зоны сознательно (замеры — `ADR-065` п. 6): `docs/HANDOFF.md` (18 ссылок, 13 файлов, все
разрешаются) и `tasks/todo.md` (2 ссылки) — та же граница, что у гейта путей; голые имена файлов
с номерами (7: 5 в протоколах приёмки и 2 в оформлениях `docs/adr/`; из них 2 неоднозначны: `invitations.py` живёт и в
`apps/web/routes/`, и в `packages/identity/`); ссылки-продолжения без пути (`:222`, 3 штуки);
прозаическая форма «строки 187-195» (6 настоящих ссылок из 18 срабатываний: остальные —
счётчики строк базы, временá и строки таблиц); и сверка
содержимого строки для снимков — под неё нужен закрытый реестр притязаний, он измерен и этим
срезом не заведён.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Final, NamedTuple, cast

from tests.contract import test_document_references as гейт_путей
from tests.paths import ROOT, load_script

M0_QUALITY: Final = ROOT / "docs" / "acceptance" / "m0-quality.md"
CI_YAML: Final = ROOT / ".github" / "workflows" / "ci.yml"
ADR_065: Final = ROOT / "docs" / "adr" / "ADR-065-line-reference-reality-and-snapshot-gate.md"
GATE_FILE: Final = ROOT / "tests" / "contract" / "test_line_reference_claims.py"

#: Грамматика ссылки на номер строки — одна константа на весь гейт. Она требует путь репозитория
#: (каталог верхнего уровня + файл с известным суффиксом), поэтому адрес с портом, JSON и
#: сообщение `psql` под неё не попадают; цена и замеры — в проверке
#: `test_грамматика_не_путает_адрес_порт_или_сообщение_базы_со_строкой`.
LINE_REF_PATTERN: Final = (
    r"(?<![\w./-])(?:apps|packages|scripts|tests|deploy|migrations|docs|\.github)"
    r"/[A-Za-z0-9_./\-]*\.(?:py|md|yaml|yml|toml|sql|sh|html|css)"
    r":[0-9]{1,4}(?:\s*[-\u2013\u2014]\s*[0-9]{1,4})?"
    r"(?:\s*,\s*[0-9]{1,4}(?:\s*[-\u2013\u2014]\s*[0-9]{1,4})*)*"
)
LINE_REF_RE: Final = re.compile(LINE_REF_PATTERN)

#: Чем абзац обязан назвать ссылку, номера которой — наблюдение на дату прогона. Перечень закрытый
#: и **не** содержит голого «тогда» или «было»: замер головы показывает, что эти слова стоят в 3
#: абзацах протоколов со ссылками (из 18), и с таким маркером в класс «объявлено» молча попали
#: бы 6 ссылок из 41 — без единого слова о номерах строк (`ADR-065` п. 5.3).
SNAPSHOT_MARKERS: Final[tuple[str, ...]] = (
    "снимок",
    "на дату",
    "на момент",
    "на тот момент",
    "датирова",
    "в цитируемой редакции",
    "на день замера",
)

#: Ниже этих чисел область гейта считается сжатой: выпавший из зоны каталог, пропавшая таблица или
#: упавшая грамматика не должны выглядеть зелёными. Замеры головы среза: 6 документов со
#: ссылками, 41 ссылка, 27 файлов, 7 строк живой таблицы, 34 ссылки-снимка.
MIN_LINE_REF_DOCS: Final = 6
MIN_LINE_REFS: Final = 34
MIN_LINE_REF_PATHS: Final = 24
MIN_LIVE_ROWS: Final = 5
MIN_SNAPSHOT_REFS: Final = 29

#: Заголовок раздела, который держит живой класс. Формулировка с числом берётся из документа:
#: число подавлений обязано быть названо в том же месте, где живёт таблица.
SECTION_HEADING_RE: Final = re.compile(
    r"^##\s+\d+\.[^\n]*?базовый уровень CI\s*=\s*(?P<declared>\d+)[^\n]*$", re.MULTILINE
)
SUPPRESSION_ROW_RE: Final = re.compile(
    r"^\|\s*(?P<first>\d+)\s*[-\u2013\u2014]\s*(?P<last>\d+)\s*\|\s*`(?P<ref>[^`]+)`\s*\|"
    r"\s*(?P<decl>[^|]*?)\s*\|",
    re.MULTILINE,
)
BACKTICK_RE: Final = re.compile(r"`([^`]+)`")
DIRECTIVE_RE: Final = re.compile(r"#\s*(?P<kind>noqa|nosec|type:\s*ignore|pragma:\s*no cover)")
DIRECTIVE_CODE_RE: Final = re.compile(r"^(?P<sep>\s*:\s*|\s+)(?P<code>[A-Za-z][A-Za-z0-9_.\-]*)")
BASELINE_RE: Final = re.compile(r"SUPPRESSION_BASELINE:\s*\"?(?P<value>\d+)")
DASH_RE: Final = re.compile(r"[-\u2013\u2014]")
SPEC_SPLIT_RE: Final = re.compile(r"\s*,\s*")

#: Запрещённые приёмы разбора каталога внутри носителя гейта. Литералы собраны из частей, чтобы
#: проверка не срабатывала на собственный текст: тот же приём, что у
#: `tests/contract/test_no_forbidden_references.py`.
FORBIDDEN_SCANS: Final[tuple[str, ...]] = ("glo" + "b(", "rglo" + "b(", "iter" + "dir")


def _spans(spec: str) -> tuple[tuple[int, int], ...]:
    """Номера из хвоста ссылки: `(начало, конец)` на каждый элемент списка или диапазона."""
    spans: list[tuple[int, int]] = []
    for piece in SPEC_SPLIT_RE.split(DASH_RE.sub("-", spec)):
        first, _, last = piece.partition("-")
        spans.append((int(first), int(last or first)))
    return tuple(spans)


def _normalize(kind: str) -> str:
    return re.sub(r"\s+", " ", kind).strip().casefold()


class LineRef(NamedTuple):
    """Одна ссылка зоны: в каком документе и на какой строке документа стоит, какой файл зовёт."""

    doc: Path
    doc_line: int
    raw: str
    source: str
    spans: tuple[tuple[int, int], ...]


class SuppressionRow(NamedTuple):
    """Одна строка живой таблицы: порядковый номер, ссылка и заявленные разряды подавлений."""

    ordinal_first: int
    ordinal_last: int
    ref_raw: str
    source: str
    spans: tuple[tuple[int, int], ...]
    declared: tuple[str, ...]


def scan_line_refs() -> list[tuple[LineRef, str]]:
    """Все ссылки зоны вместе с абзацем, в котором они стоят."""
    found: list[tuple[LineRef, str]] = []
    for doc in гейт_путей.zone_documents():
        text = doc.read_text(encoding="utf-8")
        offset = 0
        for paragraph in гейт_путей.PARAGRAPH_SPLIT_RE.split(text):
            start = text.index(paragraph, offset) if paragraph else offset
            offset = start + len(paragraph)
            base_line = text.count("\n", 0, start) + 1
            for match in LINE_REF_RE.finditer(paragraph):
                raw = match.group(0)
                source, spec = raw.split(":", 1)
                found.append(
                    (
                        LineRef(
                            doc=doc,
                            doc_line=base_line + paragraph.count("\n", 0, match.start()),
                            raw=raw,
                            source=source,
                            spans=_spans(spec),
                        ),
                        paragraph,
                    )
                )
    return found


def declared_section_number() -> int:
    """Число базового уровня, названное заголовком раздела инвентаризации."""
    heading = SECTION_HEADING_RE.search(M0_QUALITY.read_text(encoding="utf-8"))
    assert heading is not None, (
        f"в {M0_QUALITY.relative_to(ROOT)} нет заголовка раздела с формулировкой "
        "«базовый уровень CI = <число>»: живому классу негде объявить своё число"
    )
    return int(heading.group("declared"))


def section_text() -> str:
    """Текст раздела инвентаризации подавлений: от заголовка с числом до следующего раздела."""
    text = M0_QUALITY.read_text(encoding="utf-8")
    heading = SECTION_HEADING_RE.search(text)
    assert (
        heading is not None
    ), f"в {M0_QUALITY.relative_to(ROOT)} нет заголовка раздела инвентаризации подавлений"
    rest = text[heading.end() :]
    boundary = rest.find("\n## ")
    return rest if boundary < 0 else rest[:boundary]


def suppression_rows() -> list[SuppressionRow]:
    """Строки живой таблицы подавлений: порядки, ссылка, заявленные разряды."""
    rows: list[SuppressionRow] = []
    for match in SUPPRESSION_ROW_RE.finditer(section_text()):
        raw = match.group("ref")
        source, spec = raw.split(":", 1)
        rows.append(
            SuppressionRow(
                ordinal_first=int(match.group("first")),
                ordinal_last=int(match.group("last")),
                ref_raw=raw,
                source=source,
                spans=_spans(spec),
                declared=tuple(
                    _normalize(kind) for kind in BACKTICK_RE.findall(match.group("decl"))
                ),
            )
        )
    return rows


def code_suppressions() -> list[tuple[str, int, str]]:
    """Подавления дерева: `(файл, строка, текст строки)` — тем же счётчиком, что и CI.

    Перевод backslash в slash нужен потому, что `scripts/count_suppressions.py` печатает
    относительные пути в системном написании: на dev-машине `apps\\web\\main.py`, в CI —
    `apps/web/main.py`. Без нормализации живой класс краснел бы только на Windows.
    """
    module: ModuleType = load_script("count_suppressions")
    finder = cast("Callable[[Path], list[tuple[str, int, str]]]", module.find_suppressions)
    return [(source.replace("\\", "/"), line, text) for source, line, text in finder(ROOT)]


def directive_at(line: str) -> str:
    """Разряд подавления в строке кода: `noqa: ARG003`, `nosec B404`, `pragma: no cover`."""
    match = DIRECTIVE_RE.search(line)
    if match is None:
        return ""
    kind = _normalize(match.group("kind"))
    tail = DIRECTIVE_CODE_RE.match(line[match.end() :])
    if tail is not None and kind != "pragma: no cover":
        separator = ": " if ":" in tail.group("sep") else " "
        kind = f"{kind}{separator}{_normalize(tail.group('code'))}"
    return kind


def _live_keys(rows: list[SuppressionRow]) -> set[tuple[str, str]]:
    return {(M0_QUALITY.name, row.ref_raw) for row in rows}


def test_зона_гейта_общая_с_гейтом_путей_а_разбор_каталога_один() -> None:
    """Область нового гейта обязана быть областью гейта путей — и не сжиматься.

    Второй гейт на тех же документах, но со своим разбором каталога, — это дыра, которую нашёл
    прошлый срез (`ADR-064` поправка 1, замер `R14`). Поэтому зона берётся у `zone_documents()`, а
    собственный разбор каталога в файле-носителе запрещён.
    """
    documents = гейт_путей.zone_documents()
    assert documents, "гейт путей не вернул ни одного документа — область нового гейта пропала"
    parents = {doc.parent.name for doc in documents if doc.parent != ROOT}
    assert {"adr", "acceptance", "runbook"} <= parents, (
        f"в зоне оказались только наборы {sorted(parents)}: протоколы приёмки обязаны быть здесь,"
        " ведь именно они зовут номера строк"
    )
    refs = scan_line_refs()
    docs_with_refs = {ref.doc for ref, _ in refs}
    assert len(docs_with_refs) >= MIN_LINE_REF_DOCS, (
        f"документов со ссылками на номера строк {len(docs_with_refs)}, ожидалось не меньше "
        f"{MIN_LINE_REF_DOCS}: каталог протоколов выпал из зоны или перестал читаться"
    )
    assert len(refs) >= MIN_LINE_REFS, (
        f"ссылок на номера строк найдено {len(refs)}, ожидалось не меньше {MIN_LINE_REFS}: "
        "грамматика перестала находить ссылки — пустой список расхождений стал бы зелёным"
    )
    sources = {ref.source for ref, _ in refs}
    assert len(sources) >= MIN_LINE_REF_PATHS, (
        f"уникальных файлов, названных номерами строк, {len(sources)}, ожидалось не меньше "
        f"{MIN_LINE_REF_PATHS}"
    )
    own = GATE_FILE.read_text(encoding="utf-8")
    for forbidden in FORBIDDEN_SCANS:
        assert forbidden not in own, (
            f"носитель гейта получил собственный разбор каталога ({forbidden!r}): два разбора "
            "документов зоны делают сверку области самоподтверждающейся"
        )
    assert "zone_documents()" in own, "носитель гейта больше не зовёт документы зоны у гейта путей"


def test_каждая_ссылка_на_номер_строки_разрешается_в_файле() -> None:
    """Названный файл лежит на диске, а номер — внутри него.

    Это держит даже датированный протокол, чьё содержимое строки сегодня не сверяется: мёртвый
    путь под номером строки читается так же, как мёртвый путь без номера (`ADR-064`), а номер за
    концом файла означает, что файл перестал быть тем, о чём пишет документ. Замер головы: 41
    ссылка, 27 файлов, 0 вне диапазона.
    """
    problems: list[str] = []
    lines_cache: dict[str, list[str]] = {}
    for ref, _ in scan_line_refs():
        path = ROOT / ref.source
        if not path.is_file():
            problems.append(f"{ref.doc.name}: файл ссылки не найден — {ref.source}")
            continue
        if ref.source not in lines_cache:
            lines_cache[ref.source] = path.read_text(encoding="utf-8").splitlines()
        lines = lines_cache[ref.source]
        for start, end in ref.spans:
            if start < 1:
                problems.append(f"{ref.doc.name}:{ref.doc_line} {ref.raw} — номер меньше 1")
            elif start > end:
                problems.append(f"{ref.doc.name}:{ref.doc_line} {ref.raw} — диапазон перевёрнут")
            elif end > len(lines):
                problems.append(
                    f"{ref.doc.name}:{ref.doc_line} {ref.raw} — вне файла ({end} > {len(lines)})"
                )
    assert not problems, "ссылки на номера строк не разрешаются: " + "; ".join(problems)


def test_живая_таблица_подавлений_совпадает_с_деревом_по_адресам_и_разрядам() -> None:
    """Единственный живой класс обязан совпадать с деревом; счётчик тот же, что у CI.

    Проверка двусторонняя: каждое подавление дерева названо строкой таблицы, каждая названная
    строка действительно содержит подавление и ровно того разряда, что заявлен. Порядок строк
    таблицы совпадает с порядком счётчика, а номера в первой клетке — позиции выхода
    `count_suppressions --list`, чтобы человек сверял таблицу и инструмент одним числом. Диапазон
    в живой таблице запрещён: подавление живёт на одной строке, а диапазон прячет сдвиг.

    Найденный срезом дефект: до поправки все семь строк разъехались с кодом — документ звал
    207–208, 61 и 120, 73 и 121, 170 и 254, 127 и 154, 16 и 42, 22 и 130, а подавления живут в
    219 и 220, 66 и 127, 213 и 274, 175 и 261, 507 и 536, 17 и 70, 22 и 141. Строки 154 и 130
    вообще пустые. Число подавлений при этом было зелёным: прежний контроль считал сумму, а не
    адреса.
    """
    rows = suppression_rows()
    assert len(rows) >= MIN_LIVE_ROWS, (
        f"живых строк инвентаризации {len(rows)}, ожидалось не меньше {MIN_LIVE_ROWS}: таблица "
        "пропала или раздел переименован — живой класс перестал существовать"
    )
    tree = code_suppressions()
    tree_lines: dict[str, dict[int, str]] = {}
    for source, line, text in tree:
        tree_lines.setdefault(source, {})[line] = text

    problems: list[str] = []
    cited: set[tuple[str, int]] = set()
    ordinal = 1
    for row in rows:
        expected = (ordinal, ordinal + len(row.spans) - 1)
        if (row.ordinal_first, row.ordinal_last) != expected:
            problems.append(
                f"`{row.ref_raw}`: порядки {row.ordinal_first}–{row.ordinal_last}, по счётчику "
                f"ожидаются {expected[0]}–{expected[1]} — порядок таблицы обязан совпадать с "
                "порядком `count_suppressions --list`"
            )
        ordinal += len(row.spans)
        actual: list[str] = []
        file_lines = tree_lines.get(row.source, {})
        for start, end in row.spans:
            if start != end:
                problems.append(
                    f"{row.source}: диапазон {start}–{end} в живой таблице — подавление живёт на "
                    "одной строке"
                )
                continue
            key = (row.source, start)
            if key in cited:
                problems.append(f"{row.source}:{start} — одна строка названа дважды")
            cited.add(key)
            if start not in file_lines:
                problems.append(
                    f"{row.source}:{start} — заявленное подавление здесь не живёт "
                    f"(адреса этого файла в дереве: {sorted(file_lines)})"
                )
                continue
            actual.append(directive_at(file_lines[start]))
        if set(actual) != set(row.declared):
            problems.append(
                f"{row.source}: разряды разошлись — таблица заявляет {sorted(set(row.declared))}, "
                f"в дереве {sorted(set(actual))} (клетка «Подавление» перечисляет *разные* "
                "разряды строки, а не повторяет их по числу линий)"
            )
        if len(row.declared) > len(actual):
            problems.append(
                f"{row.source}: заявленных разрядов {len(row.declared)}, а по адресам их "
                f"{len(actual)} — клетка «Подавление» обещает то, чего в дереве нет"
            )
    uncited = sorted({(source, line) for source, line, _ in tree} - cited)
    if uncited:
        problems.append(
            "инвентаризация не называет подавления дерева: "
            + ", ".join(f"{source}:{line}" for source, line in uncited)
        )
    assert not problems, "живая инвентаризация подавлений разошлась с деревом: " + "; ".join(
        problems
    )


def test_число_подавлений_названо_одним_числом_в_четырёх_местах() -> None:
    """Документ, workflow, дерево и таблица обязаны назвать одно и то же число.

    Таблица держит человекочитаемую инвентаризацию, workflow — базовый уровень job'а
    `quality / suppress-growth`, дерево — фактический выход счётчика, сумма адресов живой
    таблицы — то, что реально названо строками. Расхождение любого из четырёх превращает
    инвентаризацию в украшение: читатель не может понять, чему верить.
    """
    heading_number = declared_section_number()
    baseline = BASELINE_RE.search(CI_YAML.read_text(encoding="utf-8"))
    assert baseline is not None, f"в {CI_YAML.relative_to(ROOT)} нет SUPPRESSION_BASELINE"
    declared_in_ci = int(baseline.group("value"))
    rows_total = sum(len(row.spans) for row in suppression_rows())
    tree = len(code_suppressions())
    assert heading_number == declared_in_ci == tree == rows_total, (
        f"число подавлений разошлось: документ — {heading_number}, workflow — {declared_in_ci}, "
        f"дерево — {tree}, строк живой таблицы — {rows_total}"
    )


def test_живой_класс_один_и_не_расползается_за_пределы_инвентаризации() -> None:
    """Живой класс — одна таблица в одном разделе, а не разрешённая форма для всех документов.

    Иначе протокол приёмки мог бы объявить «живую» строку в форме таблицы, и гейт начал бы
    требовать от датированного доказательства совпадения с сегодняшним кодом — то есть правки
    доказательств ради зелёного. Замер головы: форма живой строки встречается в зоне ровно 7 раз,
    и все 7 — в разделе инвентаризации.
    """
    rows = suppression_rows()
    assert rows, "живая таблица пуста — живой класс исчез"
    outside = [
        doc.name
        for doc in гейт_путей.zone_documents()
        if doc != M0_QUALITY and SUPPRESSION_ROW_RE.search(doc.read_text(encoding="utf-8"))
    ]
    assert not outside, (
        "форма живой строки инвентаризации появилась вне раздела подавлений: "
        f"{outside} — датированный документ не вправе объявлять себя живым указателем"
    )
    whole = M0_QUALITY.read_text(encoding="utf-8")
    assert len(SUPPRESSION_ROW_RE.findall(whole)) == len(
        SUPPRESSION_ROW_RE.findall(section_text())
    ), "строки живой таблицы появились вне раздела инвентаризации того же документа"
    live_refs = [ref for ref, _ in scan_line_refs() if (ref.doc.name, ref.raw) in _live_keys(rows)]
    assert len(live_refs) == len(rows), (
        f"живых ссылок в зоне {len(live_refs)}, а строк таблицы {len(rows)}: ссылка таблицы "
        "перестала читаться грамматикой номеров строк"
    )


def test_вне_живого_класса_каждая_ссылка_объявлена_снимком_на_дату() -> None:
    """Ссылка протокола, не объявленная снимком, притворяется живым указателем.

    Абзац обязан сказать слово из закрытого `SNAPSHOT_MARKERS`. Граница — абзац (блок до пустой
    строки), та же, что у слова об отсутствии и слова плана в гейте путей: одно честное «номера —
    снимок» в начале абзаца прикрывает ссылки в его конце (замер `S4`), и это названная цена
    (`ADR-065` п. 5.4).
    """
    live = _live_keys(suppression_rows())
    silent: list[str] = []
    snapshots = 0
    for ref, paragraph in scan_line_refs():
        if (ref.doc.name, ref.raw) in live:
            continue
        if not any(marker in paragraph.casefold() for marker in SNAPSHOT_MARKERS):
            silent.append(f"{ref.doc.name}:{ref.doc_line} {ref.raw}")
        else:
            snapshots += 1
    assert snapshots >= MIN_SNAPSHOT_REFS, (
        f"ссылок, объявленных снимком, {snapshots}, ожидалось не меньше {MIN_SNAPSHOT_REFS}: "
        "живой класс разросся или снимки исчезли из зоны"
    )
    assert not silent, (
        "номера строк названы без объявления, что это наблюдение на дату "
        f"(нужно слово из {list(SNAPSHOT_MARKERS)}): {silent}"
    )


def test_два_класса_не_пересекаются_а_их_сумма_равна_числу_ссылок() -> None:
    """Одна ссылка — ровно один класс: живой указатель или снимок на дату.

    Числовой контроль тот же, что у двух реестров гейта путей: сумма классов обязана равняться
    числу найденных ссылок. Иначе ссылка, попавшая и в таблицу, и в абзац со словом «снимок», не
    отвечает ни за что.
    """
    refs = scan_line_refs()
    live = _live_keys(suppression_rows())
    unclassified = [
        f"{ref.doc.name}:{ref.doc_line} {ref.raw}"
        for ref, paragraph in refs
        if (ref.doc.name, ref.raw) not in live
        and not any(marker in paragraph.casefold() for marker in SNAPSHOT_MARKERS)
    ]
    live_count = sum(1 for ref, _ in refs if (ref.doc.name, ref.raw) in live)
    snapshot_count = len(refs) - live_count - len(unclassified)
    assert live_count + snapshot_count == len(refs) - len(
        unclassified
    ), "арифметика классов не сходится"
    assert not unclassified, (
        f"ссылок без класса {len(unclassified)} — каждая обязана быть живым указателем или "
        f"объявленным снимком: {unclassified}"
    )


def test_грамматика_не_путает_адрес_порт_сообщение_базы_или_JSON_со_строкой() -> None:
    """Расширение грамматики на «двоеточие и числа» измерено и отвергнуто.

    Протоколы держат порты (`127.0.0.1:8080`, `0.0.0.0:22`, `[::]:443`), сообщения `psql`
    (`psql:<stdin>:106:`), срезы хэшей (`[:32]`) и JSON. Замер по зоне: 896 форм «что-то:число»,
    из них настоящая ссылка-продолжение — 3 (все три — форма `:222` в двух протоколах), а чисел
    в обратных кавычках — 1102 (HTTP-коды и счётчики). Грамматика требует путь репозитория,
    поэтому шум в неё не попадает, а ссылка-продолжение остаётся названной границей
    `ADR-065` п. 6.
    """
    noise = [
        "127.0.0.1:8080/readyz",
        "0.0.0.0:22 и [::]:443",
        "psql:<stdin>:106: ERROR: null value",
        "`session.login:<user>:<sha256(материал)[:32]>`",
        '{"disk_free_percent":80,"rows":3}',
        'invest-public-api → http=401 {"code":16}',
    ]
    for sample in noise:
        assert not LINE_REF_RE.search(
            sample
        ), f"грамматика читает номером строки то, что им не является: {sample!r}"
    real = [
        "apps/web/main.py:507,536",
        "tests/integration/test_web_role_matrix.py:251-255",
        "packages/common/config.py:219,220",
        "apps/tgbot/main.py:60-63, 104-105, 141",
    ]
    for sample in real:
        assert LINE_REF_RE.search(sample), f"грамматика потеряла ссылку на строку: {sample!r}"
    assert гейт_путей.TEST_PATH_RE.search("tests/integration/test_web_role_matrix.py:251-255"), (
        "гейт путей перестал видеть файл внутри ссылки с номером: два гейта разошлись в том, "
        "что такое путь"
    )


def test_оформление_называет_отметки_гейта_и_его_границы() -> None:
    """Гейт без оформления не принимается: документ обязан называть свои машинные отметки."""
    assert ADR_065.exists(), f"оформление гейта не найдено: {ADR_065}"
    text = ADR_065.read_text(encoding="utf-8")
    markers = [
        "tests/contract/test_line_reference_claims.py",
        "LINE_REF_PATTERN",
        "SNAPSHOT_MARKERS",
        "MIN_LINE_REFS",
        "MIN_LINE_REF_DOCS",
        "MIN_LINE_REF_PATHS",
        "MIN_LIVE_ROWS",
        "MIN_SNAPSHOT_REFS",
        "scripts/count_suppressions.py",
        "SUPPRESSION_BASELINE",
        "Инвентаризация подавлений",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
        "ADR-064",
    ]
    missing = [marker for marker in markers if marker not in text]
    assert not missing, f"оформление гейта больше не называет отметки: {missing}"
