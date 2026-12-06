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
`apps/web/routes/`, и в `packages/identity/`); ссылки-продолжения без пути — их читает четвёртый слой;
прозаическая форма «строки 187-195» (6 настоящих ссылок из 18 срабатываний: остальные —
счётчики строк базы, временá и строки таблиц); и сверка
содержимого строки для снимков — под неё нужен закрытый реестр притязаний, он измерен и этим
срезом не заведён.

Третьим слоем этот же носитель держит закрытый реестр **притязаний** (`ADR-066`): ссылка на номер
строки, абзац которой называет сущность файла-мишени, утверждает не только «файл есть, номер внутри
диапазона», но и «в названных строках лежит названная сущность». Таких ссылок-снимков по зоне 21
(20 уникальных начертаний, 4 документа), и 14 из них сегодня названной сущности в названных строках
не содержат. Притязание обязано быть записано в закрытый реестр `CLAIMS` (24 записи) с вердиктом из
трёх слов (`совпало` / `разошлось` / `имени_нет`) и датированным основанием; вердикт пересчитывает
дерево, а не выбирает автор записи. Семь ссылок живого класса в реестр не заносятся: их построчно
сверяет `ADR-065`, и второй живой слой тех же адресов требует решения заказчика. Граница «абзац»
широкая: при границе «строка документа» притязаний стало бы 12 вместо 21, и из проверки выпали бы
восемь начертаний — шесть разошедшихся и два совпавших. Этот шум назван документом, а не спрятан.

Четвёртым слоем этот же носитель закрывает две названные дыры самой грамматики (`ADR-067`).
Первая — ссылки-продолжения: закавыченный номер без пути (`:222` рядом с полной ссылкой на
`apps/web/routes/login.py`). Грамматика их не читала, поэтому номер не разрешался ничем. Теперь
форма обязана унаследовать путь ближайшей предшествующей полной ссылки того же абзаца (не дальше
`MAX_INHERIT_GAP_CHARS` знаков), а унаследованный номер обязан лежать внутри файла-мишени: у
каждой найденной формы есть запись в закрытом реестре `CONTINUATIONS` (10 форм, из них 3
наследуют путь, 7 — порты и цитаты самой формы), вердикт пересчитывает дерево, а унаследовавшая
форма обязана стоять в абзаце, объявленном снимком. Вторая дыра — суффиксы грамматики: они
собираются из закрытого `LINE_REF_SUFFIXES`, и каждый обязан либо иметь ссылки зоны, либо быть
объявленным неиспользуемым в `SUFFIX_UNUSED` с датированным основанием и файлом-свидетелем
этого разряда с диска; доли ссылок по суффиксам держат нижние границы, поэтому снятие суффикса
не прячется под общим числом ссылок зоны.
"""

from __future__ import annotations

import ast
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

#: Закрытый список разрядов файлов, которые грамматика считает файлом-мишенью (`ADR-067` п. 4).
#: Альтернатива суффиксов собирается из этого списка: регулярное выражение и список не могут
#: разойтись, а выпадение любого суффикса красит голову — каждый обязан либо иметь ссылки зоны,
#: либо стоять в реестре `SUFFIX_UNUSED` с датированным основанием и файлом-свидетелем этого
#: разряда. Замер головы среза: 2 разряда используются (39 ссылок на `.py` и 3 на `.yaml`),
#: у 7 ссылок нет ни у одной, и это объявлено, а не вычеркнуто.
LINE_REF_SUFFIXES: Final[tuple[str, ...]] = (
    "py",
    "md",
    "yaml",
    "yml",
    "toml",
    "sql",
    "sh",
    "html",
    "css",
)

#: Грамматика ссылки на номер строки — одна константа на весь гейт. Она требует путь репозитория
#: (каталог верхнего уровня + файл с известным суффиксом), поэтому адрес с портом, JSON и
#: сообщение `psql` под неё не попадают; цена и замеры — в проверке
#: `test_грамматика_не_путает_адрес_порт_или_сообщение_базы_со_строкой`. Суффиксы подставляются
#: из `LINE_REF_SUFFIXES`: прежнее правило держало список только общим числом ссылок зоны, и
#: снятие неиспользуемого суффикса оставалось зелёным (замер `R3b`, `ADR-065` п. 6.6).
LINE_REF_PATTERN: Final = (
    r"(?<![\w./-])(?:apps|packages|scripts|tests|deploy|migrations|docs|\.github)"
    r"/[A-Za-z0-9_./\-]*\.(?:" + "|".join(LINE_REF_SUFFIXES) + r")"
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


# ─────────────────────────── слой притязаний (`ADR-066`) ───────────────────────────

ADR_066: Final = ROOT / "docs" / "adr" / "ADR-066-line-content-claim-registry-gate.md"

#: Закрытая грамматика **сущности притязания** (`ADR-066` п. 2): токен в обратных кавычках с `_`
#: внутри или со стыком регистра внутри слова. Слэш запрещён: тот же разбор зоны показывает, что
#: токены со слэшем — путевой шум (`/`, `deploy/`, `tasks/todo.md`, `/readyz`, `/login`), а не
#: сущности кода, и с ними число притязаний выросло бы с 21 до 26 при пяти записях про пути.
#: Ветка «либо маршрут с `/`» в прежнем определении `ADR-065` п. 1 — дефект оформления; она
#: уточнена поправкой 1 к `ADR-065`, а закрытое определение живёт здесь.
LATIN_JOINT_RE: Final = re.compile(r"[a-z][A-Z]")

#: Основание вердикта обязано содержать дату: «разошлось» без даты неотличимо от «мы не смотрели».
BASIS_DATE_RE: Final = re.compile(r"20\d{2}-\d{2}-\d{2}")

CLAIM_HOLDS: Final = "совпало"
CLAIM_DRIFTED: Final = "разошлось"
CLAIM_NAME_GONE: Final = "имени_нет"
CLAIM_VERDICTS: Final[tuple[str, ...]] = (CLAIM_HOLDS, CLAIM_DRIFTED, CLAIM_NAME_GONE)

#: Нижние границы слоя (`ADR-066` п. 5.3) — одиннадцать полов по замеру головы среза: 21 ссылка-
#: притязание, 20 уникальных начертаний, 4 документа, 24 записи, 7 `совпало`, 16 `разошлось`,
#: 1 `имени_нет`, 7 живых ссылок с названной сущностью, 11 ссылок, абзац которых зовёт только
#: мёртвые токены; одиннадцатая граница — про два места для отметки оформления (п. 5.4).
#: это та же дыра, что у `ADR-064` и `ADR-065`.
MIN_CLAIM_REFS: Final = 20
MIN_CLAIM_KEYS: Final = 19
MIN_CLAIM_DOCS: Final = 4
MIN_CLAIMS: Final = 23
MIN_CLAIM_HOLDS: Final = 6
MIN_CLAIM_DRIFT: Final = 16
MIN_LIVE_ENTITY_REFS: Final = 5

#: `entities` ссылки **не** фильтруются наличием токена в файле-мишени: иначе вердикт
#: `имени_нет` стал бы недостижимым, и переименование символа вынудило бы удалять запись,
#: а не назвать её состояние. Замер головы: 14 притязаний из 20 держат такие токены.
MIN_CLAIMS_WITH_OUTSIDE_TOKENS: Final = 12
MIN_CLAIM_NAME_GONE: Final = 1
MIN_ABSENT_TOKEN_REFS: Final = 11

#: Каждой отметке оформления нужно два места документа — таблица границ (`ADR-066` п. 5.3) и
#: перечень отметок (п. 5.4). Пока отметка стояла в одном месте, снятие одного из мест оставляло
#: CI зелёным: так вышло с `MIN_CLAIM_REFS` после того, как п. 5.4 назвал её вторым местом
#: (замер `M22`). Отсюда это число, а снятие строки таблицы границ — отдельный замер `M31`.
MIN_MARKER_MENTIONS: Final = 2


#: Числовые формы границ: оформление обязано назвать не только имя границы, но и её число
#: (таблица `ADR-066` п. 5.3). Числа берутся из констант носителя, а не переписываются: иначе
#: столбец «граница» в документе разошёлся бы с кодом, и осевшую границу нельзя было бы увидеть
#: по числу. AST-проба в проверке оформления запрещает этому кортежу содержать литералы.
FLOOR_FORMS: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_CLAIM_REFS", MIN_CLAIM_REFS),
    ("MIN_CLAIM_KEYS", MIN_CLAIM_KEYS),
    ("MIN_CLAIMS", MIN_CLAIMS),
    ("MIN_CLAIM_HOLDS", MIN_CLAIM_HOLDS),
    ("MIN_CLAIM_DRIFT", MIN_CLAIM_DRIFT),
    ("MIN_CLAIM_DOCS", MIN_CLAIM_DOCS),
    ("MIN_LIVE_ENTITY_REFS", MIN_LIVE_ENTITY_REFS),
    ("MIN_CLAIMS_WITH_OUTSIDE_TOKENS", MIN_CLAIMS_WITH_OUTSIDE_TOKENS),
    ("MIN_CLAIM_NAME_GONE", MIN_CLAIM_NAME_GONE),
    ("MIN_ABSENT_TOKEN_REFS", MIN_ABSENT_TOKEN_REFS),
    ("MIN_MARKER_MENTIONS", MIN_MARKER_MENTIONS),
)


def floor_table_forms(text: str) -> list[str]:
    """Числовые формы границ, проставленные в таблице границ раздела 5 оформления.

    Текстовая проверка «форма встречается где угодно в документе» оказалась слабее, чем казалась:
    тот же номер процитирован таблицей подмен раздела 7, и снятая строка таблицы границ оставалась
    зелёной (первая редакция замера `M31`). Поэтому число ищется именно в строке таблицы границ:
    строки этой таблицы — отформатированные строки списка раздела 5, начинающиеся с трёх пробелов
    и `|`. Число вне таблицы не считается.
    """
    if "## 5." not in text or "## 6." not in text:
        return []
    section = text.split("## 5.")[1].split("## 6.")[0]
    rows = [line for line in section.splitlines() if line.startswith("   |")]
    found: list[str] = []
    for name, value in FLOOR_FORMS:
        form = f"{name} = {value}"
        if any(form in row for row in rows):
            found.append(form)
    return found


class Claim(NamedTuple):
    """Одна запись закрытого реестра притязаний."""

    #: Имя документа зоны, который зовёт по этим номерам.
    doc: str
    #: Начертание ссылки целиком, как оно стоит в документе: путь + хвост с номерами.
    ref_raw: str
    #: Сущность файла-мишени, названная в том же абзаце.
    entity: str
    #: Класс соотношения ссылки с деревом — его пересчитывает гейт, а не автор записи.
    verdict: str
    #: Почему расхождение названо: обязательно с датой для `разошлось` и `имени_нет`.
    basis: str


class ZoneSite(NamedTuple):
    """Ссылка зоны вместе с абзацем, её грамматикой сущностей и текстом файла-мишени."""

    ref: LineRef
    source_text: str | None
    #: Токены абзаца по грамматике сущности — без требования «токен уже в файле»: иначе вердикт
    #: `имени_нет` стал бы недостижимым, и переименование вынудило бы удалять запись.
    entities: tuple[str, ...]
    #: Из них те, что живут в файле-мишени: они и делают ссылку притязанием.
    present: tuple[str, ...]
    live: bool


#: Закрытый реестр притязаний зоны (`ADR-066` п. 3). Основание у `совпало` пустое намеренно:
#: основание при совпадении было бы украшением, а не объяснением.
CLAIMS: Final[tuple[Claim, ...]] = (
    Claim(
        "m0-quality.md",
        "apps/tgbot/main.py:60-63, 104-105, 127-128, 141, 146-147, 157",
        "_client",
        CLAIM_HOLDS,
        "",
    ),
    Claim(
        "m0-quality.md",
        "packages/common/ids.py:72",
        "_client",
        CLAIM_NAME_GONE,
        (
            "замер 2026-12-06: шум широкой границы «абзац» — `_client` абзац называет в пункте "
            "про `apps/tgbot/main.py`, а у самого пункта про идентификаторы своей сущности нет "
            "(`ADR-066` п. 6.3); адрес 72 в этот токен не ведёт"
        ),
    ),
    Claim(
        "prod-accept-t106-auth-half.md",
        "packages/identity/authorization.py:81,84",
        "ROLE_RANK",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: с даты протокола лестница ролей в этом модуле перестроена, "
            "`ROLE_RANK` из названных строк уехал; протокол — снимок на дату прогона, его адреса "
            "не правятся (`ADR-065` п. 4)"
        ),
    ),
    Claim(
        "prod-accept-t106-auth-half.md",
        "packages/identity/authorization.py:81,84",
        "ROLE_LADDER",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: вторая названная абзацем сущность той же ссылки; уехала вместе "
            "с `ROLE_RANK`, доказательство прогона не переписывается"
        ),
    ),
    Claim(
        "prod-accept-t106-auth-half.md",
        "apps/web/routes/login.py:210",
        "ensure_same_origin",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: слой источника запроса в этом модуле с даты прогона сдвинулся; "
            "протокол называет адрес наблюдением дня"
        ),
    ),
    Claim(
        "prod-accept-t106-auth-half.md",
        "apps/web/routes/sessions.py:322\u2013333",
        "REVOKE_CURRENT_WARNING",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: предупреждение об отзыве своего сеанса из названного диапазона "
            "уехало; список сеансов и страница подтверждения с той даты переезжали целиком"
        ),
    ),
    Claim(
        "prod-accept-t106-auth-half.md",
        "packages/identity/invitations.py:67",
        "INVITATION_TTL",
        CLAIM_HOLDS,
        "",
    ),
    Claim(
        "prod-accept-t106-auth-half.md",
        "packages/identity/backup_codes.py:81, 295",
        "RECOVERY_REGENERATION_WINDOW",
        CLAIM_HOLDS,
        "",
    ),
    Claim(
        "prod-accept-t106-auth-half.md",
        "packages/identity/users.py:429",
        "archive_account",
        CLAIM_HOLDS,
        "",
    ),
    Claim(
        "prod-accept-t106-auth-half.md",
        "apps/web/routes/admin_users.py:37, 769, 796",
        "revoke_sessions",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: обработчики раздела администрирования с даты прогона выросли, "
            "`revoke_sessions` в названных строках не встречается; адреса оставлены наблюдением"
        ),
    ),
    Claim(
        "prod-deploy-t105-r7b-web.md",
        "tests/integration/test_web_role_matrix.py:251-255",
        '(ADMIN_USERS_PATH, "GET")',
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: матрица допусков после срезов раздела администрирования "
            "перестроена, строка адреса консоли уехала из названного диапазона"
        ),
    ),
    Claim(
        "prod-deploy-t105-r7b-web.md",
        "tests/integration/test_web_role_matrix.py:251-255",
        "TIER_ADMIN",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: тир раздела встречается в матрице 22 строками, и ни одна из них "
            "не является названным диапазоном; адрес сегодня в реестр не записывается "
            "(`ADR-066` п. 1)"
        ),
    ),
    Claim(
        "prod-deploy-t105-r7b-web.md",
        "apps/web/security/authorization.py:83",
        "DENIAL_BODY",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: тело отказа допуска из строки 83 уехало; протокол описывает сборку "
            "той даты"
        ),
    ),
    Claim(
        "prod-deploy-t105-r7b-web.md",
        "apps/web/security/sessions.py:374-392",
        "require_full_session",
        CLAIM_HOLDS,
        "",
    ),
    Claim(
        "prod-deploy-t105-r7b-web.md",
        "apps/web/security/sessions.py:374-392",
        "ensure_full_auth",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: вызываемая сторона пары переехала из названного диапазона, "
            "вызывающая в нём осталась — тот случай, из-за которого притязание привязано к "
            "сущности, а не к «любому токену абзаца»"
        ),
    ),
    Claim(
        "prod-deploy-t105-r7b-web.md",
        "tests/integration/test_web_backup_codes.py:859",
        "test_route_requires_full_auth",
        CLAIM_HOLDS,
        "",
    ),
    Claim(
        "prod-deploy-t105-r7b-web.md",
        "tests/integration/test_web_role_matrix.py:312-318",
        "TIER_CEREMONY",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: строка адреса приёма ссылки уехала из названного диапазона; "
            "тир церемоний живёт в матрице 15 строками"
        ),
    ),
    Claim(
        "prod-deploy-t105-r7b-web.md",
        "apps/web/routes/invitations.py:122-126",
        "UNUSABLE_EXPLANATIONS",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: комментарий над словарём объяснений адреса приёма уехал; "
            "расхождение текстов, которое протокол описывает, с той даты не правилось"
        ),
    ),
    Claim(
        "prod-deploy-t112-first-account.md",
        "apps/web/security/csrf.py:146",
        "ensure_same_origin",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: проверка источника в слое CSRF с даты прогона сдвинулась; "
            "дефект входа в бою, который протокол описывает, закрыт позже"
        ),
    ),
    Claim(
        "prod-deploy-t112-first-account.md",
        "apps/web/main.py:203\u2013215",
        "CsrfRejected",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: общий обработчик отказа по источнику в процессе `web` уехал из "
            "названного диапазона"
        ),
    ),
    Claim(
        "prod-deploy-t112-first-account.md",
        "apps/web/routes/login.py:210",
        "ensure_same_origin",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: то же начертание ссылки того же документа, что и выше по тексту: "
            "притязание определяется начертанием, а не числом упоминаний (`ADR-066` п. 3)"
        ),
    ),
    Claim(
        "prod-deploy-t112-first-account.md",
        "apps/web/security/rate_limit.py:75\u201377",
        "ip_ban",
        CLAIM_HOLDS,
        "",
    ),
    Claim(
        "prod-deploy-t112-first-account.md",
        "tests/integration/test_web_role_matrix.py:131",
        "TIER_INFRA",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: разметка корневого маршрута каркаса `M0` из строки 131 уехала; "
            "страницы консоли с той даты добавлялись (`T-111`)"
        ),
    ),
    Claim(
        "prod-deploy-t112-first-account.md",
        "tests/integration/test_web_role_matrix.py:131",
        "ROUTE_POLICY",
        CLAIM_DRIFTED,
        (
            "замер 2026-12-06: вторая названная абзацем сущность той же ссылки; набор матрицы "
            "допусков с даты прогона рос в обе стороны"
        ),
    ),
)


def is_entity_token(token: str) -> bool:
    """Грамматика сущности притязания: идентификатор, а не маршрут и не путь репозитория."""
    return "/" not in token and ("_" in token or bool(LATIN_JOINT_RE.search(token)))


def paragraph_entities(paragraph: str) -> tuple[str, ...]:
    """Токены абзаца, подходящие под закрытую грамматику сущности."""
    return tuple(dict.fromkeys(t for t in BACKTICK_RE.findall(paragraph) if is_entity_token(t)))


def _target_text(source: str, cache: dict[str, str | None]) -> str | None:
    if source not in cache:
        path = ROOT / source
        cache[source] = path.read_text(encoding="utf-8") if path.is_file() else None
    return cache[source]


def zone_sites() -> list[ZoneSite]:
    """Все ссылки зоны: класс, абзац, грамматика сущностей и текст файла-мишени."""
    live = _live_keys(suppression_rows())
    cache: dict[str, str | None] = {}
    sites: list[ZoneSite] = []
    for ref, paragraph in scan_line_refs():
        text = _target_text(ref.source, cache)
        entities = paragraph_entities(paragraph)
        sites.append(
            ZoneSite(
                ref=ref,
                source_text=text,
                entities=entities,
                present=tuple(t for t in entities if text is not None and t in text),
                live=(ref.doc.name, ref.raw) in live,
            )
        )
    return sites


def claim_sites() -> dict[tuple[str, str], ZoneSite]:
    """Притязания зоны: ключ «документ + начертание ссылки» → ссылка с названной сущностью.

    Живые ссылки в множество не входят: их построчно сверяет гейт `ADR-065`, и второй живой слой
    тех же адресов без решения заказчика недопустим (`ADR-066` п. 5.2). Одно и то же начертание,
    встреченное в документе дважды, — одно притязание.
    """
    return {
        (site.ref.doc.name, site.ref.raw): site
        for site in zone_sites()
        if not site.live and site.present
    }


def entity_pattern(entity: str) -> re.Pattern[str]:
    """Совпадение имени как целого имени: `ip_ban` не накрывает `ip_ban_scaled`.

    Без границы слова переименование символа в коде (`ip_ban` → `ip_ban_scaled`) оставляло бы
    притязание зелёным, а запись о несуществующем `_client` читалась бы как `разошлось` только
    потому, что `is_valid_client_key` содержит `_client` подстрокой. Для начертаний с пунктуацией
    на краях (`(`, `"`) граница не ставится: такое имя ищется целиком.
    """
    pattern = re.escape(entity)
    first, last = entity[:1], entity[-1:]
    if first.isalnum() or first == "_":
        pattern = r"\b" + pattern
    if last.isalnum() or last == "_":
        pattern = pattern + r"\b"
    return re.compile(pattern)


def claim_occurrences(entity: str, text: str) -> list[int]:
    """Номера строк файла-мишени, где сущность стоит как целое имя."""
    pattern = entity_pattern(entity)
    return [
        number for number, line in enumerate(text.splitlines(), start=1) if pattern.search(line)
    ]


def claim_verdict(entity: str, spans: tuple[tuple[int, int], ...], text: str) -> str:
    """Вердикт притязания: его считает дерево, а не автор записи."""
    occurrences = claim_occurrences(entity, text)
    if not occurrences:
        return CLAIM_NAME_GONE
    claimed = {number for start, end in spans for number in range(start, end + 1)}
    if any(number in claimed for number in occurrences):
        return CLAIM_HOLDS
    return CLAIM_DRIFTED


def test_каждое_притязание_зоны_названо_закрытым_реестром_и_наоборот() -> None:
    """Ни притязания без записи, ни записи без притязания — зелёными быть не может.

    Притязание — это ссылка на номер строки, абзац которой называет сущность файла-мишени. Без
    закрытого перечня таких пар проверка «строка обязана содержать названную сущность» виснет на
    эвристике: в абзаце их десятки токенов, и ссылка зеленела бы, если в названные строки случайно
    попал любой идентификатор. Запись обязана называть сущность, которую абзац правда называет
    (иначе реестр выдумывает текст), и не может стоять на ссылке живого класса: живой класс
    сверяет построчно `ADR-065`, и второй живой слой тех же семи адресов — это второй инвентарь,
    который заводит заказчик, а не агент.
    """
    sites = claim_sites()
    outside_file = {key for key, site in sites.items() if set(site.entities) - set(site.present)}
    assert len(outside_file) >= MIN_CLAIMS_WITH_OUTSIDE_TOKENS, (
        f"притязаний, абзац которых называет токены "
        f"вне файла-мишени: {len(outside_file)}, ожидалось не "
        f"меньше {MIN_CLAIMS_WITH_OUTSIDE_TOKENS}: `entities` начали фильтроваться наличием "
        "токена в файле — вердикт `имени_нет` стал бы недостижимым, и переименование "
        "символа заставляло бы удалять запись, а не называть её состояние"
    )
    all_sites = {(site.ref.doc.name, site.ref.raw): site for site in zone_sites()}
    problems: list[str] = []
    seen_keys: set[tuple[str, str]] = set()
    seen_triples: set[tuple[str, str, str]] = set()
    for claim in CLAIMS:
        if claim.verdict not in CLAIM_VERDICTS:
            problems.append(
                f"{claim.doc} {claim.ref_raw} → {claim.entity}: вердикт {claim.verdict!r} вне "
                f"закрытого перечня {list(CLAIM_VERDICTS)}"
            )
        key = (claim.doc, claim.ref_raw)
        triple = (claim.doc, claim.ref_raw, claim.entity)
        if triple in seen_triples:
            problems.append(
                f"дубль записи реестра: {claim.doc} {claim.ref_raw} → {claim.entity}: притязание "
                "определяется начертанием ссылки и сущностью, а не числом строк в реестре"
            )
        seen_triples.add(triple)
        seen_keys.add(key)
        site = all_sites.get(key)
        if site is None:
            problems.append(
                f"запись реестра не находит ссылку в зоне: {claim.doc} — {claim.ref_raw}: "
                "документ перестал звать по этим номерам (правку номеров в датированном "
                "протоколе реестр не подстраивает — запись приходится снимать осознанно)"
            )
            continue
        if site.live:
            problems.append(
                f"запись стоит на ссылке живого класса: {claim.doc} — {claim.ref_raw}: адреса "
                "инвентаризации подавлений сверяет `ADR-065`, второй живой класс притязаний "
                "требует решения заказчика"
            )
        if claim.entity not in site.entities:
            problems.append(
                f"абзац ссылки {claim.ref_raw} в {claim.doc} не называет сущность "
                f"{claim.entity!r}: реестр не вправе выдумывать то, чего нет в тексте; абзац "
                f"называет {list(site.entities)}"
            )
    missing = sorted(set(sites) - seen_keys)
    if missing:
        problems.append(
            "притязания зоны без записей: "
            + "; ".join(f"{doc} — {raw}" for doc, raw in missing)
            + " (новое притязание требует записи с вердиктом, а не молчания)"
        )
    assert not problems, "закрытый реестр притязаний разошёлся с зоной: " + "; ".join(problems)


def test_вердикт_притязания_пересчитан_деревом_а_основание_названо_датой() -> None:
    """Вердикт выбирает дерево: совпало / разошлось / имени нет, и расхождение обязано объяснён.

    Запись `совпало` краснеет, когда правка кода уводит сущность из названных строк, — это ровно
    тот случай `L1`, который `ADR-065` не мог поймать без реестра. Запись `разошлось` краснеет в
    обе стороны: если сущность вернулась в названные строки, запись обязана стать `совпало`, а
    если токен исчез из файла — `имени_нет`. Последний вердикт — единственный, который переживает
    переименование кода, не требуя править датированный протокол. Основание обязательно для двух
    расходящихся вердиктов и запрещено у совпавшего: текст-заполнитель при совпадении выглядел бы
    объяснением, не будучи им.
    """
    # Три вердикта обязаны быть достижимы: «закрытый набор из трёх», один из которых
    # невозможен, отличается от набора из двух только словами в оформлении.
    assert claim_verdict("ip_ban", ((1, 1),), "ip_ban на первой строке") == CLAIM_HOLDS
    assert (
        claim_verdict("ip_ban", ((1, 1),), "строка первая\nip_ban ушёл на вторую") == CLAIM_DRIFTED
    )
    assert claim_verdict("ip_ban", ((1, 1),), "символа больше нет") == CLAIM_NAME_GONE
    sites = {(site.ref.doc.name, site.ref.raw): site for site in zone_sites()}
    problems: list[str] = []
    for claim in CLAIMS:
        site = sites.get((claim.doc, claim.ref_raw))
        if site is None or site.source_text is None:
            continue  # лишняя запись уже названа первой проверкой
        if claim.entity not in site.entities:
            continue  # выдуманная сущность тоже уже названа
        actual = claim_verdict(claim.entity, site.ref.spans, site.source_text)
        if actual != claim.verdict:
            occurrences = ", ".join(
                str(number) for number in claim_occurrences(claim.entity, site.source_text)[:12]
            )
            problems.append(
                f"{claim.doc} {claim.ref_raw} → {claim.entity}: дерево даёт {actual!r}, реестр "
                f"заявляет {claim.verdict!r}; вхождения сущности сегодня: {occurrences}"
            )
        if actual == CLAIM_HOLDS:
            if claim.basis:
                problems.append(
                    f"{claim.doc} {claim.ref_raw} → {claim.entity}: у совпавшего притязания "
                    "основание не нужно, а оно заполнено"
                )
        elif not claim.basis or not BASIS_DATE_RE.search(claim.basis):
            problems.append(
                f"{claim.doc} {claim.ref_raw} → {claim.entity}: вердикт {actual!r} обязан быть "
                "объяснён основанием с датой наблюдения"
            )
    assert not problems, "вердикты притязаний разошлись с деревом: " + "; ".join(problems)


def test_числа_притязаний_не_оседают_а_живой_класс_остаётся_вне_реестра() -> None:
    """Числа слоя зафиксированы: пустое множество притязаний не делает проверки зелёными.

    Отдельно держится граница живого класса: семь ссылок таблицы подавлений тоже называют
    сущности, и это число не должно исчезнуть молча — оно объясняет, почему реестр их не
    включает.
    """
    sites = zone_sites()
    claim_refs = [site for site in sites if not site.live and site.present]
    assert len(claim_refs) >= MIN_CLAIM_REFS, (
        f"ссылок-притязаний найдено {len(claim_refs)}, ожидалось не меньше {MIN_CLAIM_REFS}: "
        "грамматика сущности сломалась или документы выпали из зоны"
    )
    assert len(claim_sites()) >= MIN_CLAIM_KEYS, (
        f"уникальных притязаний {len(claim_sites())}, ожидалось не меньше {MIN_CLAIM_KEYS}: "
        "протокол с притязаниями выпал из зоны или перестал читаться"
    )
    docs = {site.ref.doc.name for site in claim_refs}
    assert len(docs) >= MIN_CLAIM_DOCS, (
        f"документов с притязаниями {len(docs)}, ожидалось не меньше {MIN_CLAIM_DOCS}: "
        f"документы {sorted(docs)} — весь слой держится на них"
    )
    assert len(CLAIMS) >= MIN_CLAIMS, (
        f"записей реестра {len(CLAIMS)}, ожидалось не меньше {MIN_CLAIMS}: реестр сжался — при "
        "пустом реестре проверка покрытия зелёная сама по себе"
    )
    declared = {
        verdict: sum(1 for c in CLAIMS if c.verdict == verdict) for verdict in CLAIM_VERDICTS
    }
    assert declared[CLAIM_HOLDS] >= MIN_CLAIM_HOLDS, (
        f"записей `совпало` {declared[CLAIM_HOLDS]}, ожидалось не меньше {MIN_CLAIM_HOLDS}: "
        "совпавшие притязания — самая строгая часть слоя, их движение красит голову"
    )
    assert declared[CLAIM_DRIFTED] >= MIN_CLAIM_DRIFT, (
        f"записей `разошлось` {declared[CLAIM_DRIFTED]}, ожидалось не меньше {MIN_CLAIM_DRIFT}: "
        "разошедшиеся притязания исчезли из реестра — расхождение перестало быть названным"
    )
    assert declared[CLAIM_NAME_GONE] >= MIN_CLAIM_NAME_GONE, (
        f"записей `имени_нет` {declared[CLAIM_NAME_GONE]}, ожидалось не меньше "
        f"{MIN_CLAIM_NAME_GONE}: третий вердикт держит переименование символа в коде — без него "
        "запись о несуществующем имени читалась бы как `разошлось`, а правка кода заставила бы "
        "переписывать датированный протокол, чтобы запись не оказалась ложной"
    )
    absent_tokens = [site for site in sites if not site.live and site.entities and not site.present]
    assert len(absent_tokens) >= MIN_ABSENT_TOKEN_REFS, (
        f"ссылок, абзац которых называет только мёртвые токены: {len(absent_tokens)}, ожидалось "
        f"не меньше {MIN_ABSENT_TOKEN_REFS}: притязанием здесь считается ссылка, у которой хотя "
        "бы один грамматический токен живёт в файле-мишени; с такой ссылки запись не требуется, и "
        "это названное ограничение слоя (`ADR-066` п. 6.4, замер `M29`), а не находка: число не "
        "должно оседать молча"
    )

    live_with_entities = [site for site in sites if site.live and site.present]
    assert len(live_with_entities) >= MIN_LIVE_ENTITY_REFS, (
        f"живых ссылок с названной сущностью {len(live_with_entities)}, ожидалось не меньше "
        f"{MIN_LIVE_ENTITY_REFS}: либо живой класс исчез, либо сущности перестали находиться — "
        "именно это число объясняет, почему реестр их не включает (`ADR-066` п. 5.2)"
    )


def test_сущность_притязания_идентификатор_а_не_маршрут_или_путь_репозитория() -> None:
    """Закрытая грамматика сущности держит числа 21 / 26 / 22 и не путает путь с кодом.
    Ветка «маршрут со слэшем» добавила бы пять ссылок с названным токеном-путём (`/`, `deploy/`,
    `tasks/todo.md`, `/readyz`, `scripts/deploy_check.py`) — это путевой шум абзацев, а не сущности
    файлов-мишеней. Ловушка именно в путевых именах с подчёркиванием (`scripts/deploy_check.py`,
    `packages/storage/audit_store.py`, `tests/integration/test_web_role_matrix.py`): без запрета
    слэша они прошли бы по грамматике. Промежуточный вариант «маршруты, но не пути, которые лежат
    на диске» даёт 22: он тоже отвергнут, потому что «лежит на диске» — свойство дерева сегодня, а
    не свойство текста.
    """
    entities = (
        "ROLE_LADDER",
        "ROLE_RANK",
        "create_app",
        "CsrfRejected",
        "_client",
        "RECOVERY_REGENERATION_WINDOW",
        '(ADMIN_USERS_PATH, "GET")',
    )
    for token in entities:
        assert is_entity_token(token), f"грамматика сущности потеряла идентификатор {token!r}"
    noise = (
        "/readyz",
        "/profile/sessions",
        "deploy/",
        "deploy/postgres/tbot.conf",
        "tasks/todo.md",
        "scripts/deploy_check.py",
        "packages/storage/audit_store.py",
        "tests/integration/test_web_role_matrix.py",
        "ADR-066",
    )
    for token in noise:
        assert not is_entity_token(
            token
        ), f"грамматика сущности читает путевой шум сущностью кода: {token!r}"

    def route_variant(token: str) -> bool:
        return "_" in token or bool(LATIN_JOINT_RE.search(token)) or "/" in token

    def path_noise_variant(token: str) -> bool:
        return not (token.endswith("/") or (ROOT / token.lstrip("/")).exists())

    def count_by(predicate: Callable[[str], bool]) -> int:
        live = _live_keys(suppression_rows())
        cache: dict[str, str | None] = {}
        total = 0
        for ref, paragraph in scan_line_refs():
            if (ref.doc.name, ref.raw) in live:
                continue
            text = _target_text(ref.source, cache)
            if text is None:
                continue
            if any(predicate(t) and t in text for t in BACKTICK_RE.findall(paragraph)):
                total += 1
        return total

    identifier = count_by(is_entity_token)
    with_routes = count_by(route_variant)
    without_path_noise = count_by(lambda token: route_variant(token) and path_noise_variant(token))
    assert identifier <= without_path_noise <= with_routes, (
        f"монотонность грамматики нарушена: {identifier} / {without_path_noise} / {with_routes} "
        "— расширение перечня токенов не может уменьшать число притязаний"
    )
    assert with_routes - identifier >= 5, (
        f"замер путёвого шума разошёлся: с токенами со слэшем притязаний {with_routes}, без них "
        f"{identifier}, ожидалась разница не меньше пяти (замер головы: 26 против 21)"
    )


def test_оформление_ADR_066_называет_реестр_вердикты_и_границы() -> None:
    """Гейт притязаний без оформления не принимается: документ обязан называть свои отметки.

    Каждой отметке нужно два места документа — таблица границ (`ADR-066` п. 5.3) и перечень отметок
    (п. 5.4). Пока отметка стояла в одном месте, снятие одного из двух мест оставляло CI зелёным:
    так вышло с `MIN_CLAIM_REFS`, когда п. 5.4 назвал её вторым местом и подмена «строка таблицы
    убрана» перестала красить голову (замер `M22`). Правило стало числом `MIN_MARKER_MENTIONS`,
    а снятие строки таблицы — отдельным замером `M31`.
    """
    assert ADR_066.exists(), f"оформление гейта притязаний не найдено: {ADR_066}"
    text = ADR_066.read_text(encoding="utf-8")
    markers = [
        "CLAIMS",
        "CLAIM_HOLDS",
        "CLAIM_DRIFTED",
        "CLAIM_NAME_GONE",
        "CLAIM_VERDICTS",
        "MIN_CLAIM_REFS",
        "MIN_CLAIM_KEYS",
        "MIN_CLAIMS",
        "MIN_CLAIM_HOLDS",
        "MIN_CLAIM_DRIFT",
        "MIN_CLAIM_DOCS",
        "MIN_LIVE_ENTITY_REFS",
        "MIN_CLAIMS_WITH_OUTSIDE_TOKENS",
        "MIN_CLAIM_NAME_GONE",
        "MIN_ABSENT_TOKEN_REFS",
        "MIN_MARKER_MENTIONS",
        "FLOOR_FORMS",
        "entity_pattern",
        "совпало",
        "разошлось",
        "имени_нет",
        "zone_documents()",
        "SNAPSHOT_MARKERS",
        "ADR-065",
        "ADR-064",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
        "многоточием",
        "24",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        f"оформление гейта притязаний называет отметку реже, чем {MIN_MARKER_MENTIONS} раза "
        "(таблица границ п. 5.3 и перечень п. 5.4 — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}" for name, value in FLOOR_FORMS if text.count(f"{name} = {value}") == 0
    ]
    assert not no_number, (
        "оформление больше не называет границу её числом (таблица п. 5.3): имя границы без числа "
        f"не отвечает на вопрос, где именно граница осела — {no_number}"
    )

    in_table = floor_table_forms(text)
    assert len(in_table) == len(FLOOR_FORMS), (
        "числа нижних границ больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-066`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS)} — {in_table}. Число "
        "границы обязано стоять в таблице, а не в любом месте документа: тот же номер цитирует "
        "таблица подмен раздела 7, и текстовая проверка оставляла снятую строку таблицы зелёной "
        "(первая редакция замера `M31`)"
    )

    carrier_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    for node in ast.walk(carrier_tree):
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        if isinstance(target, ast.Name) and target.id == "FLOOR_FORMS" and value is not None:
            literals.extend(
                item.value
                for item in ast.walk(value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
    assert not literals, (
        "числовые формы границ переписаны литералами, а не взяты из констант носителя: "
        f"{literals}"
    )


def test_поправка_к_ADR_065_уточняет_определение_сущности() -> None:
    """Числа замера `E1` остались те же, а определение в тексте было шире фактического замера.

    Прежняя формулировка содержала ветку «либо маршрут с `/`» — под ней тот же разбор дал бы
    26 / 19 / 7 вместо напечатанных 21 / 14 / 7. Поправка привела текст в соответствие с
    фактическим замером; обещание п. 9.1 про «красит голову» исполнено только для совпавших
    притязаний, и это названо в самой поправке.
    """
    text = ADR_065.read_text(encoding="utf-8")
    for marker in ("Поправка 1", "26 / 19 / 7", "22", "to_msk", "ADR-066"):
        assert marker in text, f"поправка к `ADR-065` больше не называет отметку {marker!r}"
    assert "внутри слова, при условии" in text, (
        "поправка 1 перестала держать узкую формулировку определения "
        "сущности в п. 1: под широкой веткой «либо маршрут с `/`» числа "
        "замера `E1` перестают сходиться с машинным разбором"
    )


# ────────── слой продолжений ссылки и суффиксов грамматики (`ADR-067`) ──────────

AGENTS_MD_067: Final = ROOT / "AGENTS.md"


def _floor_section(text: str) -> str:
    """Текст раздела 5 оформления гейта продолжений (от заголовка до раздела 6)."""
    if "## 5." not in text or "## 6." not in text:
        return ""
    return text.split("## 5.")[1].split("## 6.")[0]


ADR_067: Final = ROOT / "docs" / "adr" / "ADR-067-line-ref-continuation-and-suffix-registry-gate.md"

#: Грамматика **продолжения** ссылки (`ADR-067` п. 2.1): обратные кавычки, внутри которых стоит
#: только «двоеточие и до четырёх цифр». Без кавычков форма не читается, и это названное
#: ограничение: та же зона даёт 52 формы «двоеточие и число» (порты `176.32.39.234:10800`,
#: сообщение `psql:<stdin>:106:`, JSON, срез хэшей `[:32]`), из них закавыченных — 10, и только
#: 3 из них — продолжения в смысле «тот же файл, другой номер строки». Четыре цифры — та же
#: верхняя граница номера, что у полной ссылки: `:10800` портом не становится, оно просто не
#: читается, и граница названа документом.
#: Проба против обхода: альтернатива суффиксов, записанная внутри строкового литерала
#: присваивания `LINE_REF_PATTERN`, — значит, что список `LINE_REF_SUFFIXES` больше не единственный
#: источник грамматики и её можно менять в двух местах. Регулярное выражение собирается из
#: `LINE_REF_SUFFIXES`, поэтому проба обязана находить альтернативу только вне литералов.
SUFFIX_ALTERNATION_RE: Final = re.compile(r"\\\.\(\?:[a-z|]{2,}\)")

CONTINUATION_RE: Final = re.compile(r"`(?P<token>:[0-9]{1,4})`")

#: Наследование пути (`ADR-067` п. 2.2): ближайшая **предшествующая** полная ссылка того же
#: абзаца, но не дальше этого числа знаков. Замер головы среза — наибольший фактический зазор
#: 49 знака (мягкий перенос markdown в `prod-accept-t106-auth-half.md`), остальные — 9 и 4;
#: 120 дают запас вдвое. Больший зазор — отдельный вердикт, а не тихое наследование: между
#: двумя ссылками мог встать текст про другой файл, и молча приписать путь ему было бы хуже,
#: чем спросить у автора записью.
MAX_INHERIT_GAP_CHARS: Final = 120

CONT_INHERITS: Final = "наследует"
CONT_OUT_OF_RANGE: Final = "вне_диапазона"
CONT_NO_PATH: Final = "пути_нет"
CONT_TOO_FAR: Final = "разрыв"
CONT_VERDICTS: Final[tuple[str, ...]] = (
    CONT_INHERITS,
    CONT_OUT_OF_RANGE,
    CONT_NO_PATH,
    CONT_TOO_FAR,
)

#: Нижние границы слоя (`ADR-067` п. 5.3) — по замеру головы среза: 10 закавыченных форм в 6
#: документах, 3 из них наследуют путь (все три — номер 222 про `apps/web/routes/login.py`), 7
#: унаследовать не могут (порты и цитаты самой формы в оформлениях), и все 3 унаследованные
#: формы стоят в абзацах, объявленных снимком на дату. Второй блок границ — суффиксы грамматики:
#: 9 в списке, 2 используются (39 ссылок на `.py` и 3 на `.yaml`), 7 объявлены неиспользуемыми;
#: плюс по границе на долю каждой используемой группы ссылок — снятие суффикса с ссылками
#: не должно прятаться под общим числом ссылок зоны (замер `R3` в `ADR-065` п. 6.6 краснел
#: только потому, что общее число упало ниже пола; при меньшем объёме зоны оно было бы зелёным).
MIN_CONTINUATIONS: Final = 10
MIN_CONTINUATION_DOCS: Final = 6
MIN_CONT_INHERITS: Final = 3
MIN_CONT_NO_PATH: Final = 6
MIN_CONT_SNAPSHOT_FORMS: Final = 3
MIN_LINE_REF_SUFFIXES: Final = 9
MIN_SUFFIX_USED: Final = 2
MIN_SUFFIX_UNUSED: Final = 7
MIN_PY_LINE_REFS: Final = 30
MIN_YAML_LINE_REFS: Final = 3

#: Формы границ этого слоя. Потолок зазора наследования стоит здесь рядом с полами намеренно:
#: текстовая проверка «число встречается где угодно» уже оказалась слабее снятой строки таблицы
#: (`ADR-066` п. 5.3, замер `M31`), поэтому и про потолок число обязано стоять в таблице.
FLOOR_FORMS_067: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_CONTINUATIONS", MIN_CONTINUATIONS),
    ("MIN_CONTINUATION_DOCS", MIN_CONTINUATION_DOCS),
    ("MIN_CONT_INHERITS", MIN_CONT_INHERITS),
    ("MIN_CONT_NO_PATH", MIN_CONT_NO_PATH),
    ("MIN_CONT_SNAPSHOT_FORMS", MIN_CONT_SNAPSHOT_FORMS),
    ("MIN_LINE_REF_SUFFIXES", MIN_LINE_REF_SUFFIXES),
    ("MIN_SUFFIX_USED", MIN_SUFFIX_USED),
    ("MIN_SUFFIX_UNUSED", MIN_SUFFIX_UNUSED),
    ("MIN_PY_LINE_REFS", MIN_PY_LINE_REFS),
    ("MIN_YAML_LINE_REFS", MIN_YAML_LINE_REFS),
    ("MAX_INHERIT_GAP_CHARS", MAX_INHERIT_GAP_CHARS),
)


class Continuation(NamedTuple):
    """Одна запись закрытого реестра продолжений ссылки (`ADR-067` п. 3)."""

    #: Имя документа зоны, в котором стоит форма.
    doc: str
    #: Начертание формы целиком, как оно стоит в обратных кавычках: `:222`.
    token: str
    #: который по счёту в документе закавыченный номер без пути — тот же документ может
    #: звать так дважды (`prod-deploy-t112-first-account.md` зовёт `:222` на 264-й и 369-й
    #: строках документа), поэтому одного начертания не хватает.
    ordinal: int
    #: Путь, унаследованный от ближайшей предшествующей полной ссылки абзаца. Пусто, когда
    #: наследовать нечего: реестр не вправе приписать путь, которого в абзаце нет.
    source: str
    #: Класс формы — его пересчитывает дерево (файл-мишень и его длина), а не автор записи.
    verdict: str
    #: Чем названо то, что форма не ссылка на строку: обязательно с датой для всех вердиктов,
    #: кроме `наследует`.
    basis: str


class FoundForm(NamedTuple):
    """Найденная форма продолжения: где стоит, что унаследовала и что об этом сказал разбор."""

    doc: str
    doc_line: int
    token: str
    ordinal: int
    number: int
    source: str | None
    gap: int | None
    verdict: str
    #: Абзац формы назван снимком на дату словами из `SNAPSHOT_MARKERS`.
    snapshot: bool


def continuation_verdict(
    number: int, source: str | None, gap: int | None, target_lines: int | None
) -> str:
    """Вердикт формы: наследует / вне диапазона / пути нет / разрыв.

    Его выбирает дерево, а не автор записи: файл-мишень и число его строк сегодня. `вне_диапазона`
    — законное состояние датированного протокола (файл с тех пор стал короче), но оно обязано быть
    названо записью с основанием: молча «ссылка ни на что» из протокола не вычёркивается.
    """
    if source is None:
        return CONT_NO_PATH
    if gap is not None and gap > MAX_INHERIT_GAP_CHARS:
        return CONT_TOO_FAR
    if target_lines is None or number < 1 or number > target_lines:
        return CONT_OUT_OF_RANGE
    return CONT_INHERITS


def target_line_count(source: str) -> int | None:
    """Сколько строк в файле-мишени сегодня; `None` — файла нет на диске."""
    path = ROOT / source
    if not path.is_file():
        return None
    return len(path.read_text(encoding="utf-8").splitlines())


def scan_continuations() -> list[FoundForm]:
    """Все закавыченные продолжения зоны вместе с абзацем, в котором они стоят.

    Порядок обхода — документами зоны, внутри документа сверху вниз: номер по счёту (`ordinal`)
    считается по документу, а не по абзацу, потому что запись реестра обязана переживать
    переоформление абзацев, но не переживает вставку новой формы перед ней — это и есть цена
    закрытого реестра, названная в `ADR-067` п. 3.
    """
    found: list[FoundForm] = []
    cache: dict[str, int | None] = {}
    for doc in гейт_путей.zone_documents():
        text = doc.read_text(encoding="utf-8")
        offset = 0
        ordinal = 0
        for paragraph in гейт_путей.PARAGRAPH_SPLIT_RE.split(text):
            start = text.index(paragraph, offset) if paragraph else offset
            offset = start + len(paragraph)
            for match in CONTINUATION_RE.finditer(paragraph):
                ordinal += 1
                previous = list(LINE_REF_RE.finditer(paragraph[: match.start()]))
                gap: int | None = None
                source: str | None = None
                lines: int | None = None
                if previous:
                    tail = previous[-1]
                    gap = match.start() - tail.end()
                    source = tail.group(0).split(":", 1)[0]
                    if source not in cache:
                        cache[source] = target_line_count(source)
                    lines = cache[source]
                number = int(match.group("token")[1:])
                found.append(
                    FoundForm(
                        doc=doc.name,
                        doc_line=text.count("\n", 0, start + match.start()) + 1,
                        token=match.group("token"),
                        ordinal=ordinal,
                        number=number,
                        source=source,
                        gap=gap,
                        verdict=continuation_verdict(number, source, gap, lines),
                        snapshot=any(marker in paragraph.casefold() for marker in SNAPSHOT_MARKERS),
                    )
                )
    return found


def grammar_suffixes() -> tuple[str, ...]:
    """Суффиксы, которые читает грамматика полной ссылки, — вынуты из самого компилированного
    выражения, а не продублированы константой: сверять надо грамматику, а её описание."""
    match = re.search(r"\\\.\(\?:([a-z|]+)\)", LINE_REF_RE.pattern)
    assert match is not None, (
        "в грамматике ссылки не найдена альтернатива суффиксов: проверять замкнутость списка "
        "нечем, а суффиксы грамматики и список `LINE_REF_SUFFIXES` обязаны сходиться"
    )
    return tuple(match.group(1).split("|"))


def suffix_ref_counts() -> dict[str, int]:
    """Сколько ссылок зоны приходится на каждый суффикс грамматики (0 — разряд не используется)."""
    counts: dict[str, int] = {suffix: 0 for suffix in LINE_REF_SUFFIXES}
    for ref, _ in scan_line_refs():
        suffix = ref.source.rsplit(".", 1)[-1]
        if suffix in counts:
            counts[suffix] += 1
    return counts


#: Закрытый реестр продолжений зоны (`ADR-067` п. 3). Основание у `наследует` пустое намеренно:
#: у унаследовавшей формы ссылка разрешается файлом и номером внутри него, объяснять нечего.
#: Семь записей `пути_нет` — это порты (`:443` в ранбуке туннеля) и цитаты самой формы в
#: оформлениях гейта: разбора «порт = номер строки» здесь нет и не будет, но и молчать эти формы
#: перестали, потому что каждая обязана быть названа записью.
CONTINUATIONS: Final[tuple[Continuation, ...]] = (
    Continuation(
        "ADR-065-line-reference-reality-and-snapshot-gate.md",
        ":222",
        1,
        "",
        CONT_NO_PATH,
        "оформление гейта цитирует саму форму как описание границы: полной ссылки на файл в "
        "абзаце раздела 6.6 нет, наследовать нечего (замер 2026-12-06)",
    ),
    Continuation(
        "ADR-065-line-reference-reality-and-snapshot-gate.md",
        ":222",
        2,
        "",
        CONT_NO_PATH,
        "в разделе 9 форма названа как остаток среза; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    Continuation(
        "ADR-066-line-content-claim-registry-gate.md",
        ":68",
        1,
        "",
        CONT_NO_PATH,
        "строка таблицы подмен оформления: начертание `invitations.py:67` → `:68` стоит без пути "
        "репозитория, поэтому грамматика полной ссылки его не читает и наследовать нечего "
        "(замер 2026-12-06)",
    ),
    Continuation(
        "ADR-066-line-content-claim-registry-gate.md",
        ":222",
        2,
        "",
        CONT_NO_PATH,
        "раздел «остаток» оформления притязаний пересказывает границу `ADR-065`; полной ссылки "
        "в абзаце нет (замер 2026-12-06)",
    ),
    Continuation(
        "prod-accept-t106-auth-half.md",
        ":222",
        1,
        "apps/web/routes/login.py",
        CONT_INHERITS,
        "",
    ),
    Continuation(
        "prod-deploy-t112-first-account.md",
        ":222",
        1,
        "apps/web/routes/login.py",
        CONT_INHERITS,
        "",
    ),
    Continuation(
        "prod-deploy-t112-first-account.md",
        ":222",
        2,
        "apps/web/routes/login.py",
        CONT_INHERITS,
        "",
    ),
    Continuation(
        "telegram-egress-proxy.md",
        ":443",
        1,
        "",
        CONT_NO_PATH,
        "порт наружного контура узла B, а не номер строки: путь репозитория в абзаце не назван, "
        "наследуемого файла нет (замер 2026-12-06)",
    ),
    Continuation(
        "telegram-egress-proxy.md",
        ":443",
        2,
        "",
        CONT_NO_PATH,
        "тот же порт в перечне проверок доступности: номера строк здесь не называются (замер "
        "2026-12-06)",
    ),
    Continuation(
        "AGENTS.md",
        ":222",
        1,
        "",
        CONT_NO_PATH,
        "реестр оформлений пересказывает названный остаток `ADR-065`; путь в этом пункте не назван "
        "(замер 2026-12-06)",
    ),
)


class UnusedSuffix(NamedTuple):
    """Запись о суффиксе, который грамматика читает, но ссылок зоны с ним сегодня нет."""

    suffix: str
    #: Файл этого разряда, который правда лежит на дереве: он доказывает, что разряд не выдуман,
    #: и что появившаяся в будущем ссылка с таким суффиксом станет читаться.
    witness: str
    #: Почему суффикс держат, а не вычёркивают: обязательно с датой замера.
    basis: str


#: Закрытый реестр неиспользуемых суффиксов (`ADR-067` п. 4). Держать их дешевле, чем терять:
#: вычеркнутый суффикс делает будущую ссылку невидимой, а не отвергает её отказом. Каждая запись
#: обязана назвать файл-свидетеля, и проба читает его с диска: «разряда нет в репозитории» —
#: это проверка, а не слово.
SUFFIX_UNUSED: Final[tuple[UnusedSuffix, ...]] = (
    UnusedSuffix(
        "md",
        "docs/TZ.md",
        "документы зоны перечисляются без номеров строк, но абзац о параграфе документа мог бы "
        "звать и номер строки: `docs/TZ.md` лежит на дереве, и с суффиксом такая ссылка "
        "разрешится, без суффикса — останется невидимой (замер 2026-12-06)",
    ),
    UnusedSuffix(
        "yml",
        ".github/workflows/ci.yml",
        "конвейер держит `.yml`-файлы и `.yaml`-файлы состава одновременно: вычёркивать `.yml` "
        "значит сделать невидимой ссылку на шаг workflow (замер 2026-12-06)",
    ),
    UnusedSuffix(
        "toml",
        "pyproject.toml",
        "настройки инструментов и реестр контрольных значений копии — `.toml`; ссылок на строки "
        "в зоне пока нет, а файл этого разряда лежит на дереве (замер 2026-12-06)",
    ),
    UnusedSuffix(
        "sql",
        "deploy/postgres/roles.sql",
        "права ролей описаны файлом `.sql`, и оформление прав уже зовёт его путём без номера; "
        "номер строки этого файла — законная будущая ссылка (замер 2026-12-06)",
    ),
    UnusedSuffix(
        "sh",
        "deploy/backup/backup.sh",
        "хозяйские скрипты резервного контура — `.sh`; их адреса названы, номеров строк пока нет "
        "(замер 2026-12-06)",
    ),
    UnusedSuffix(
        "html",
        "apps/web/templates/base.html",
        "шаблоны консоли — `.html`, и каркас уже назван этим путём; ссылки на строку шаблона в "
        "протоколах ещё не заводились (замер 2026-12-06)",
    ),
    UnusedSuffix(
        "css",
        "apps/web/static/tbot.css",
        "дизайн-слой `ADR-044` держит один `.css`-файл: ссылка на строку токена цвета возможна в "
        "будущем протоколе приёмки (замер 2026-12-06)",
    ),
)


def test_продолжение_ссылки_названо_реестром_а_путь_наследует_ся_из_абзаца() -> None:
    """Ни продолжения без записи, ни записи без продолжения — зелёными быть не может.

    Продолжение — это закавыченный номер без пути, который читается только вместе с полной
    ссылкой того же абзаца. Пока грамматика его не видела, ссылка `:222` в протоколе не
    разрешалась ничем: файл-мишень был написан по соседству, а номер не сверялся ни с длиной
    файла, ни с классом ссылки (живой указатель или снимок). Теперь у каждой найденной формы
    есть запись, путь берётся из текста абзаца, а вердикт пересчитывает дерево.
    """
    # Четыре вердикта обязаны быть достижимы: «набор из четырёх», один из которых невозможен,
    # отличается от набора из трёх только словами в оформлении.
    assert continuation_verdict(222, "apps/web/routes/login.py", 9, 365) == CONT_INHERITS
    assert continuation_verdict(999, "apps/web/routes/login.py", 9, 365) == CONT_OUT_OF_RANGE
    assert continuation_verdict(222, None, None, None) == CONT_NO_PATH
    assert continuation_verdict(222, "apps/web/routes/login.py", 400, 365) == CONT_TOO_FAR

    forms = scan_continuations()
    by_key = {(form.doc, form.token, form.ordinal): form for form in forms}
    problems: list[str] = []
    seen_keys: set[tuple[str, str, int]] = set()
    for entry in CONTINUATIONS:
        if entry.verdict not in CONT_VERDICTS:
            problems.append(
                f"{entry.doc} {entry.token}: вердикт {entry.verdict!r} вне закрытого перечня "
                f"{list(CONT_VERDICTS)}"
            )
        key = (entry.doc, entry.token, entry.ordinal)
        if key in seen_keys:
            problems.append(
                f"дубль записи реестра: {entry.doc} {entry.token} №{entry.ordinal}: форма "
                "определяется документом, начертанием и порядком, а не числом строк в реестре"
            )
        seen_keys.add(key)
        form = by_key.get(key)
        if form is None:
            problems.append(
                f"запись реестра не находит форму в зоне: {entry.doc} {entry.token} "
                f"№{entry.ordinal}: документ перестал её звать (править датированный протокол "
                "реестр не подстраивает — запись снимается осознанно)"
            )
            continue
        if form.verdict != entry.verdict:
            problems.append(
                f"{entry.doc} {entry.token} №{entry.ordinal}: дерево даёт {form.verdict!r}, "
                f"реестр заявляет {entry.verdict!r}; унаследованный путь {form.source!r}, "
                f"номер {form.number}, зазор {form.gap}"
            )
        if entry.source != (form.source or ""):
            problems.append(
                f"{entry.doc} {entry.token} №{entry.ordinal}: реестр называет путь "
                f"{entry.source!r}, абзац даёт {form.source!r}: переформулировка абзаца не имеет "
                "права молча сменить файл-мишень продолжения"
            )
        if form.verdict == CONT_INHERITS:
            if entry.basis:
                problems.append(
                    f"{entry.doc} {entry.token} №{entry.ordinal}: у унаследовавшей формы "
                    "основание не нужно, а оно заполнено"
                )
        elif not entry.basis or not BASIS_DATE_RE.search(entry.basis):
            problems.append(
                f"{entry.doc} {entry.token} №{entry.ordinal}: вердикт {form.verdict!r} обязан "
                "быть объяснён основанием с датой наблюдения"
            )
    missing = sorted(set(by_key) - seen_keys)
    if missing:
        problems.append(
            "формы зоны без записей: "
            + "; ".join(f"{doc} {token} №{ordinal}" for doc, token, ordinal in missing)
            + " (новая форма требует записи с вердиктом, а не молчания)"
        )
    assert not problems, "закрытый реестр продолжений разошёлся с зоной: " + "; ".join(problems)


def test_унаследованный_номер_внутри_файла_а_форма_объявлена_снимком() -> None:
    """У продолжения те же обязанности, что у полной ссылки снимка, и живой класс его не касается.

    Форма, которой нашёлся файл-мишень, обязана стоять в абзаце, объявленном снимком на дату:
    иначе протокол притворяется живым указателем, и это ровно тот дефект, который `ADR-065` п. 4
    закрывает для полных ссылок. Номер обязан быть внутри файла — иначе вердикт `вне_диапазона`,
    и он законен только с основанием. В таблицу инвентаризации подавлений продолжения не
    заходят: живой класс по-прежнему ровно один, и второй слой тех же адресов заводит заказчик.
    """
    forms = scan_continuations()
    problems: list[str] = []
    for form in forms:
        if form.source is None:
            continue
        if not form.snapshot:
            problems.append(
                f"{form.doc}:{form.doc_line} {form.token}: унаследованный путь "
                f"{form.source!r}, но абзац не назван снимком словами из `SNAPSHOT_MARKERS` — "
                "живой указатель без объявления класса"
            )
        if form.verdict == CONT_INHERITS:
            lines = target_line_count(form.source)
            if lines is None or not 1 <= form.number <= lines:
                problems.append(
                    f"{form.doc}:{form.doc_line} {form.token}: вердикт `наследует`, а номер "
                    f"{form.number} не лежит в файле {form.source!r} (строк {lines})"
                )
    live_forms = CONTINUATION_RE.findall(section_text())
    if live_forms:
        problems.append(
            f"в разделе инвентаризации подавлений найдены продолжения {live_forms}: живой класс "
            "сверяется построчно `ADR-065`, второй живой слой тех же адресов — решение заказчика"
        )
    assert not problems, (
        "продолжения с унаследованным путём разошлись с правилами класса: " + "; ".join(problems)
    )


def test_числа_продолжений_и_суффиксов_не_оседают() -> None:
    """Числа слоя зафиксированы: пустой реестр и грамматика без суффиксов не делают проверки зелёными.

    Второй блок границ держит доли ссылок по суффиксам: `ADR-065` п. 6.6 признал, что снятие
    суффикса из грамматики красит голову только через общее число ссылок зоны (замер `R3`), а
    снятие неиспользуемого суффикса вообще остаётся зелёным (замер `R3b`). Доли не дают ни тому,
    ни другому спрятаться под ростом или сжатием объёма зоны.
    """
    forms = scan_continuations()
    assert len(forms) >= MIN_CONTINUATIONS, (
        f"закавыченных продолжений найдено {len(forms)}, ожидалось не меньше {MIN_CONTINUATIONS}: "
        "грамматика продолжения сломалась или документы выпали из зоны — при пустом наборе "
        "сверка реестра с зоной зелёная сама по себе"
    )
    docs = {form.doc for form in forms}
    assert len(docs) >= MIN_CONTINUATION_DOCS, (
        f"документов с продолжениями {len(docs)}, ожидалось не меньше {MIN_CONTINUATION_DOCS}: "
        f"документы {sorted(docs)} — весь слой держится на них"
    )
    inherited = [form for form in forms if form.verdict == CONT_INHERITS]
    assert len(inherited) >= MIN_CONT_INHERITS, (
        f"форм, унаследовавших путь, {len(inherited)}, ожидалось не меньше {MIN_CONT_INHERITS}: "
        "наследование пути перестала находить ближайшая предшествующая полная ссылка — проверка "
        "свелась бы к перечню записей без разбора"
    )
    assert sum(1 for form in forms if form.verdict == CONT_NO_PATH) >= MIN_CONT_NO_PATH, (
        "форм без унаследованного пути меньше, чем "
        f"{MIN_CONT_NO_PATH}: порты и цитаты самой формы перестали быть названными — это те "
        "самые шумовые находки, из-за которых расширение грамматики на «двоеточие и число» "
        "было отвергнуто (`ADR-065` п. 6)"
    )
    declared_snapshots = [form for form in forms if form.source is not None and form.snapshot]
    assert len(declared_snapshots) >= MIN_CONT_SNAPSHOT_FORMS, (
        f"унаследованных форм в абзацах-снимках {len(declared_snapshots)}, ожидалось не меньше "
        f"{MIN_CONT_SNAPSHOT_FORMS}: продолжение вышло за пределы класса «снимок на дату»"
    )
    counts = suffix_ref_counts()
    assert len(LINE_REF_SUFFIXES) >= MIN_LINE_REF_SUFFIXES, (
        f"суффиксов в закрытом списке {len(LINE_REF_SUFFIXES)}, ожидалось не меньше "
        f"{MIN_LINE_REF_SUFFIXES}: список сжался, а вместе с ним сжимается и грамматика ссылки"
    )
    used = [suffix for suffix, count in counts.items() if count]
    assert len(used) >= MIN_SUFFIX_USED, (
        f"суффиксов со ссылками зоны {len(used)} ({sorted(used)}), ожидалось не меньше "
        f"{MIN_SUFFIX_USED}: грамматика перестала читать один из рабочих разрядов файлов"
    )
    assert len(SUFFIX_UNUSED) >= MIN_SUFFIX_UNUSED, (
        f"объявленных неиспользуемых суффиксов {len(SUFFIX_UNUSED)}, ожидалось не меньше "
        f"{MIN_SUFFIX_UNUSED}: реестр сжался — объявление обязано переживать момент, когда ссылок "
        "этого разряда нет"
    )
    for suffix, floor in (("py", MIN_PY_LINE_REFS), ("yaml", MIN_YAML_LINE_REFS)):
        assert counts[suffix] >= floor, (
            f"ссылок на `.{suffix}` — {counts[suffix]}, ожидалось не меньше {floor}: снятие "
            "суффикса из грамматики не должно прятаться под общим числом ссылок зоны (замер "
            "`R3` в `ADR-065` п. 6.6 краснел только поэтому)"
        )


def test_суффиксы_грамматики_замкнуты_а_неиспользуемые_объявлены_и_доказаны_файлом() -> None:
    """Каждый суффикс грамматики либо используется ссылкой зоны, либо объявлен и доказан.

    Суффиксы собираются из `LINE_REF_SUFFIXES`, поэтому альтернатива в регулярном выражении не
    может разойтись со списком. Разомкнутость красит голову в обе стороны: суффикс, выпавший из
    списка без объявления, делает будущую ссылку невидимой, а объявленный неиспользуемым при
    наличии ссылок — врёт про состояние дерева. Файл-свидетель из записи читается с диска:
    «такого разряда в репозитории нет» должно быть проверяемым утверждением.
    """
    assert grammar_suffixes() == LINE_REF_SUFFIXES, (
        f"альтернатива суффиксов в скомпилированной грамматике {grammar_suffixes()} разошлась со "
        f"списком {LINE_REF_SUFFIXES}: проверка сверяла бы описание грамматики, а не её"
    )
    counts = suffix_ref_counts()
    used = {suffix for suffix, count in counts.items() if count}
    declared = [entry.suffix for entry in SUFFIX_UNUSED]
    problems: list[str] = []
    if len(set(declared)) != len(declared):
        problems.append(f"в реестре неиспользуемых суффиксов дубль: {declared}")
    for entry in SUFFIX_UNUSED:
        if entry.suffix not in LINE_REF_SUFFIXES:
            problems.append(
                f"реестр называет суффикс {entry.suffix!r}, которого грамматика не читает: "
                "объявление должно относиться к закрытому списку"
            )
        if counts.get(entry.suffix, 0):
            problems.append(
                f"суффикс {entry.suffix!r} объявлен неиспользуемым, а ссылок зоны у него "
                f"{counts[entry.suffix]}: расхождение с деревом обязан называть вердикт, а не "
                "запись об отсутствии"
            )
        if not (ROOT / entry.witness).is_file():
            problems.append(
                f"файл-свидетель разряда {entry.suffix!r} не найден: {entry.witness!r} — "
                "довод «разряд существует и может быть назван ссылкой» ничем не подтверждён"
            )
        if not BASIS_DATE_RE.search(entry.basis):
            problems.append(f"основание записи о суффиксе {entry.suffix!r} не содержит даты замера")
    unaccounted = [
        suffix for suffix in LINE_REF_SUFFIXES if suffix not in used and suffix not in set(declared)
    ]
    if unaccounted:
        problems.append(
            "суффиксы выпали из грамматики без объявления: "
            f"{unaccounted} — вычеркнутый суффикс делает ссылку невидимой, а не отвергает её: "
            "либо у суффикса есть ссылки зоны, либо он стоит в реестре с основанием и "
            "файлом-свидетелем (замер `R3b` в `ADR-065` п. 6.6 был зелёным именно поэтому)"
        )
    assert not problems, "суффиксы грамматики разошлись с зоной: " + "; ".join(problems)

    carrier_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    bypass: list[str] = []
    for node in ast.walk(carrier_tree):
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        if isinstance(target, ast.Name) and target.id == "LINE_REF_PATTERN" and value is not None:
            names = {item.id for item in ast.walk(value) if isinstance(item, ast.Name)}
            literals = [
                item.value
                for item in ast.walk(value)
                if isinstance(item, ast.Constant)
                and isinstance(item.value, str)
                and SUFFIX_ALTERNATION_RE.search(item.value)
            ]
            if "LINE_REF_SUFFIXES" not in names:
                bypass.append("присваивание LINE_REF_PATTERN не ссылается на LINE_REF_SUFFIXES")
            if literals:
                bypass.append(
                    "в присваивании LINE_REF_PATTERN суффиксы записаны литералом с альтернативой"
                )
    assert not bypass, (
        "замкнутость суффиксов обходится дублированием грамматики: "
        + "; ".join(bypass)
        + " — список обязан быть единственным источником альтернативы"
    )


def test_оформление_ADR_067_называет_реестры_вердикты_и_границы() -> None:
    """Гейт продолжений и суффиксов без оформления не принимается; поправка к `ADR-065` обязана
    называть, какой именно названный остаток она снимает."""
    assert ADR_067.exists(), f"оформление гейта продолжений не найдено: {ADR_067}"
    text = ADR_067.read_text(encoding="utf-8")
    markers = [
        "CONTINUATION_RE",
        "CONTINUATIONS",
        "Continuation",
        "CONT_VERDICTS",
        "CONT_INHERITS",
        "CONT_OUT_OF_RANGE",
        "CONT_NO_PATH",
        "CONT_TOO_FAR",
        "MAX_INHERIT_GAP_CHARS",
        "LINE_REF_SUFFIXES",
        "LINE_REF_PATTERN",
        "SUFFIX_UNUSED",
        "UnusedSuffix",
        "scan_continuations",
        "suffix_ref_counts",
        "grammar_suffixes",
        "FLOOR_FORMS_067",
        "MIN_CONTINUATIONS",
        "MIN_CONTINUATION_DOCS",
        "MIN_CONT_INHERITS",
        "MIN_CONT_NO_PATH",
        "MIN_CONT_SNAPSHOT_FORMS",
        "MIN_LINE_REF_SUFFIXES",
        "MIN_SUFFIX_USED",
        "MIN_SUFFIX_UNUSED",
        "MIN_PY_LINE_REFS",
        "MIN_YAML_LINE_REFS",
        "MIN_MARKER_MENTIONS",
        "наследует",
        "вне_диапазона",
        "пути_нет",
        "разрыв",
        "SNAPSHOT_MARKERS",
        "zone_documents()",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
        "apps/web/routes/login.py",
        "222",
        "120",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта продолжений называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и перечень отметок — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_067
        if text.count(f"{name} = {value}") == 0
    ]
    assert not no_number, (
        "оформление больше не называет границу её числом (таблица раздела 5): имя границы без "
        f"числа не отвечает на вопрос, где именно граница осела — {no_number}"
    )

    section = _floor_section(text)
    rows = [line for line in section.splitlines() if line.startswith("   |")]
    in_table = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_067
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_067), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-067`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_067)} — {in_table}. "
        "Число обязано стоять в таблице, а не в любом месте документа: тот же приём держит "
        "границы `ADR-066` (замер `M31`)"
    )

    carrier_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    for node in ast.walk(carrier_tree):
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        if isinstance(target, ast.Name) and target.id == "FLOOR_FORMS_067" and value is not None:
            literals.extend(
                item.value
                for item in ast.walk(value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
    assert not literals, (
        "числовые формы границ этого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )

    text_065 = ADR_065.read_text(encoding="utf-8")
    for marker in ("Поправка 2", "ADR-067", "CONTINUATIONS", "LINE_REF_SUFFIXES", "SUFFIX_UNUSED"):
        assert marker in text_065, (
            f"поправка к `ADR-065` больше не называет отметку {marker!r}: без неё остаётся "
            "текст, который обещает, что продолжения и суффиксы «останутся вне грамматики»"
        )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-067` занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-067`: следующий срез "
        "пришлёт на занятый номер"
    )
