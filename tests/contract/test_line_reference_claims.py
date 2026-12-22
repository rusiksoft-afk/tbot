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
сверка содержимого строки для снимков — под неё нужен закрытый реестр притязаний; перечень
названных границ перечислен в п. 6 оформлений `ADR-065`…`ADR-069`, а не в этом докстринге:
прозаическая форма и голые имена закрыты пятым слоем (`ADR-068`, поправка 3 к `ADR-065`).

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

Пятым слоем тот же носитель читает прозаическую форму номера строки и голые имена файлов
(`ADR-068`): класс прозы решает морфология и соседние знаки, а путь к голому имени даёт дерево.
Шестым слоем — **путь без корневого каталога** (`ADR-069`): фрагмент каталога и файла с номером,
который не читала ни одна прежняя грамматика носителя (замер остатка — 6 форм в одном протоколе
приёмки). Форма обязана быть записана реестром `PARTIAL_FORMS`, а файл-мишень в запись пишет
дерево: хвост фрагмента накрывает единственный путь через тот же индекс имён `name_index`, и
второго обхода каталога носитель не заводит. Корневой перечень `LINE_REF_ROOTS` стал грамматикой
трёх классов и держится нижней границей: снять из него компонент — значит молча перевести ссылки
из одного класса в другой.
"""

from __future__ import annotations

import ast
import os
import re
from collections import Counter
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
#: Чем выглядит номер строки — одна константа на обе грамматики носителя (`ADR-068` п. 2.2).
#: Цена второго источника для суффиксов посчитана в `ADR-067` п. 4 и закрыта пробой; номер —
#: тот же риск: с двумя литералами одна грамматика начинает читать число, которого другая не
#: видит, и расхождение не красит голову.
#: Потолок цифр в номере строки — **одна** константа на все грамматики носителя (десятый слой,
#: `ADR-073`). До него потолок сидел в двух литералах: `{1,4}` внутри `LINE_NUMBER_SPEC` и `{1,4}`
#: внутри `CONTINUATION_RE`, и подъём одного из них перевёл бы один класс ссылок в другой молча.
#: Четыре — не значение из дерева и не длина файла: самый большой номер, который сегодня
#: разрешается файлом в зоне, — 859 (`tests/integration/test_web_backup_codes.py`, 1005 строк),
#: а самый длинный файл индекса имён — 17 151 строка (`docs/HANDOFF.md`). То есть потолок стоит
#: **ниже** диапазона самого дерева, и это держит пол `MIN_LONG_RANGE_OVER_CAP`: зазор между
#: максимумом числа, которое читает обычная грамматика, и диапазоном самого длинного файла
#: измерен (замеры `C06`, `C16` и `C17`, `ADR-073` п. 2.3).
MAX_LINE_NUMBER_DIGITS: Final = 4

#: Одна цифра номера: собирается из потолка. Второго литерала `{1,N}` в присваиваниях грамматик
#: носителя нет — это держит AST-проба пятого и десятого слоёв.
_DIGIT: Final = "[0-9]"


def _digit_range(low: int, high: int | None = None) -> str:
    r"""Квантификатор прогона цифр: `low` цифр минимум, `high` — максимум.

    Границы приходят только из констант носителя (`ADR-073` п. 2.2): в присваиваниях
    `NUMBER_DIGITS`, `LINE_NUMBER_SPEC`, `CONTINUATION_RE`, `LONG_NUMBER_SPEC` и
    `LONG_CONT_RE` литерала диапазона нет, и держит это AST-проба десятого слоя. Верхняя
    граница одна на обе меры: снять её — значит прочитать начало более длинного числа.
    """
    if high is None:
        return _DIGIT + "{" + str(low) + ",}"
    return _DIGIT + "{" + str(low) + "," + str(high) + "}"


_NUMBER_DIGITS: Final = _digit_range(1, MAX_LINE_NUMBER_DIGITS)

#: Хвост `(?![0-9])` — десятый слой (`ADR-073` п. 2.1): прочитанное число обязано быть **полным**
#: прогоном цифр. Без него грамматика читает начало более длинного числа: в зоне это одна форма
#: (шестизначный номер в таблице подмен `ADR-066`), и пятый слой записал в реестр усечённое
#: начертание `9999`, которого документ не писал. Цена хвоста названа: форма с числом длиннее
#: потолка перестаёт читаться обычными грамматиками вовсе — её читает длинная грамматика этого
#: слоя и её реестр.
LINE_NUMBER_SPEC: Final = (
    _NUMBER_DIGITS
    + r"(?:\s*[-\u2013\u2014]\s*"
    + _NUMBER_DIGITS
    + r")?(?:\s*,\s*"
    + _NUMBER_DIGITS
    + r"(?:\s*[-\u2013\u2014]\s*"
    + _NUMBER_DIGITS
    + r")*)*"
    + r"(?![0-9])"
)

#: Число длиннее потолка (`ADR-073` п. 2.2): тот же алфавит цифр, но ровно на цифру больше
#: потолка, и тоже без усечения. Собрано из того же потолка, что и обычный номер: второй литерал
#: разорвал бы связь, и подъём потолка перестал бы переснимать домен длинных чисел.
LONG_NUMBER_SPEC: Final = _digit_range(MAX_LINE_NUMBER_DIGITS + 1) + r"(?![0-9])"

#: Закрытый перечень корневых компонентов пути репозитория (`ADR-069` п. 2.1). До шестого слоя
#: этот перечень был только началом грамматики полной ссылки; теперь из него собираются три
#: грамматики одного носителя: начало полной ссылки (`LINE_REF_PATTERN`), отрицательный осмотр
#: частичного пути (`PARTIAL_RE`) и область индекса имён (`BARE_SEARCH_ROOTS` — тот же список, а
#: не копия). Снять корень из перечня — это не «сужение грамматики», а перевод ссылок в другой
#: класс: замер снятого `apps` даёт 19 полных ссылок вместо 42 и 29 частичных путей вместо 6
#: (`ADR-069` п. 2.1). Второго источника альтернативы не держит AST-проба: литерал с
#: вертикальной чертой в присваивании грамматики красит голову.
LINE_REF_ROOTS: Final[tuple[str, ...]] = (
    ".github",
    "apps",
    "deploy",
    "docs",
    "migrations",
    "packages",
    "scripts",
    "tests",
)

LINE_REF_PATTERN: Final = (
    r"(?<![\w./-])(?:" + "|".join(re.escape(root) for root in LINE_REF_ROOTS) + r")"
    r"/[A-Za-z0-9_./\-]*\.(?:" + "|".join(LINE_REF_SUFFIXES) + r"):" + LINE_NUMBER_SPEC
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
#: верхняя граница номера, что у полной ссылки: `:10800` портом не становится, и до десятого
#: слоя оно не читалось вовсе. Десятый слой называет границу явно: пять цифр читает
#: `LONG_CONT_RE`, и каждая такая форма обязана стоять в реестре `LONG_NUMBERS`
#: (`ADR-073` п. 2.4, поправка 2 к `ADR-067`).
#: Проба против обхода: альтернатива суффиксов, записанная внутри строкового литерала
#: присваивания `LINE_REF_PATTERN`, — значит, что список `LINE_REF_SUFFIXES` больше не единственный
#: источник грамматики и её можно менять в двух местах. Регулярное выражение собирается из
#: `LINE_REF_SUFFIXES`, поэтому проба обязана находить альтернативу только вне литералов.
SUFFIX_ALTERNATION_RE: Final = re.compile(r"\\\.\(\?:[a-z|]{2,}\)")

CONTINUATION_RE: Final = re.compile(
    r"`(?P<token>:" + _digit_range(1, MAX_LINE_NUMBER_DIGITS) + r")`"
)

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
    #: Сам абзац: его читает восьмой слой (`ADR-071`), чтобы назвать сущности притязания.
    paragraph: str
    #: Смещение начала формы внутри абзаца: его отдаёт тот же разбор, что и абзац
    #: (девятый слой, `ADR-072`).
    paragraph_offset: int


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
                        paragraph=paragraph,
                        paragraph_offset=match.start(),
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


# ──────────────────────────────────────────────────────────────────────────────
# Пятый слой того же носителя и той же зоны: прозаическая форма номера строки и
# голые имена файлов с номерами. Основание — `ADR-065` п. 6.3 и п. 6.4, закрытые
# поправкой 3 к `ADR-065`; оформление — `ADR-068`.
# ──────────────────────────────────────────────────────────────────────────────

ADR_068: Final = ROOT / "docs" / "adr" / "ADR-068-prose-line-number-and-bare-file-name-gate.md"

#: Closed list of the word forms the prose grammar reads (`ADR-068` п. 2.1). The alternation of
#: `PROSE_RE` is built from this list: the same reason as `LINE_REF_SUFFIXES` in `ADR-067` п. 4 —
#: a word quietly dropped from the list does not reject a future form, it makes it invisible.
#: `строк` is held apart as a named constant: this word form itself decides the verdict
#: «счётчик строк», so the list and the classifier must not diverge.
PROSE_ROWCOUNT_WORD: Final = "строк"
PROSE_WORDS: Final[tuple[str, ...]] = (
    "строка",
    "строки",
    "строку",
    "строке",
    "строкой",
    "строках",
    PROSE_ROWCOUNT_WORD,
)

#: Прозаическая форма (`ADR-068` п. 2.1): отдельное слово «строка/…/строк» и число, диапазон или
#: список. Начальное условие снимает слова внутри других слов («подстрока 5» — это не номер
#: строки), цены расширения грамматики на «любое слово с числом» не платят: проза не знает
#: границ, а зона знает только абзацы.
PROSE_RE: Final = re.compile(
    r"(?<![\w])(?P<word>" + "|".join(PROSE_WORDS) + r")\s+(?P<spec>" + LINE_NUMBER_SPEC + r")"
)

#: Литерал альтернативы слов, записанный внутри присваивания `PROSE_RE`, — значит, что список
#: `PROSE_WORDS` больше не единственный источник грамматики. Та же проба, что у суффиксов
#: (`ADR-067` п. 4), только для другого набора.
PROSE_WORD_ALTERNATION_RE: Final = re.compile(r"стр\w{0,6}\|\s*\w*стр")

#: Голые имена файлов с номером (`ADR-068` п. 2.2): имя с известным суффиксом грамматики и
#: номер, диапазон или список рядом — без пути репозитория. Разделитель — двоеточие или один
#: пробел, перенос строки не разделитель: «`csrf.py`\n\n44» — две разные мысли, а не ссылка.
BARE_RE: Final = re.compile(
    r"(?<![\w./-])(?P<name>[A-Za-z0-9_][A-Za-z0-9_\-]*\.(?:" + "|".join(LINE_REF_SUFFIXES) + r"))"
    r"(?::[ ]?|[ ])(?P<spec>" + LINE_NUMBER_SPEC + r")"
)

#: Класс прозаической формы — его считает морфология и соседние знаки, а не автор записи
#: (`ADR-068` п. 2.3). Пять классов: номер строки и четыре разряда шума, которые `ADR-065`
#: п. 6.3 перечислил словами («счётчики строк базы», «временá», «строки таблиц») плюс найденный
#: этим замером пятый — цитата самой формы в оформлениях гейта.
PROSE_REF: Final = "номер_строки"
PROSE_CITATION: Final = "цитата_формы"
PROSE_TIME: Final = "время"
PROSE_TABLE: Final = "строка_таблицы"
PROSE_ROWCOUNT: Final = "счётчик_строк"
PROSE_KINDS: Final[tuple[str, ...]] = (
    PROSE_REF,
    PROSE_CITATION,
    PROSE_TIME,
    PROSE_TABLE,
    PROSE_ROWCOUNT,
)

#: Вердикт прозы. `не_номер` — честное «это не номер строки»; он обязан быть назван датированным
#: основанием, как и два неразрешённых вердикта ссылки. `вне_диапазона` и `пути_нет` унаследованы
#: от слоёв `ADR-065`/`ADR-067` одним числом и одним словом: тот же номер в том же носителе не
#: может называться двумя словами.
PROSE_RESOLVES: Final = "разрешилась"
PROSE_NOT_REF: Final = "не_номер"
OUT_OF_RANGE: Final = "вне_диапазона"
NO_PATH: Final = "пути_нет"
PROSE_VERDICTS: Final[tuple[str, ...]] = (
    PROSE_RESOLVES,
    OUT_OF_RANGE,
    NO_PATH,
    PROSE_NOT_REF,
)

#: Разрешение прозы (`ADR-068` п. 2.4): файл-мишень **записан** в записи, а не вычислен из
#: абзаца. Основание — замер головы: в абзаце `AGENTS.md` стоит 128 путей, и «ближайший путь
#: абзаца» выбрал бы любой из них. Запись проверяется тремя вещами: файл лежит на диске, его
#: имя называется абзацем, номер лежит внутри файла. Имя, а не путь: абзац зовёт скрипт голым
#: именем (это и есть дефект п. 6.4), а конфигурацию прокси — словом без суффикса.

#: Что стоит после прозаического числа и решает класс (`ADR-068` п. 2.3). Замеры головы:
#: «строка 07:45:13» — время (двоеточие и цифра), «строка 6 таблицы §2.2» — строка таблицы,
#: «строки 187-195» в кавычках цитаты — цитата самой формы в оформлении гейта.
PROSE_TIME_TAIL_RE: Final = re.compile(r"\s*:\s*[0-9]")
PROSE_TABLE_TAIL_RE: Final = re.compile(r"\s*таблиц")
PROSE_CITATION_TAIL_RE: Final = re.compile(r"\s*»")

#: Область индекса имён (`ADR-068` п. 3.2): где искать файлы с названным голым именем. Список
#: закрытый и совпадает с началом грамматики полной ссылки (`LINE_REF_PATTERN`) плюс файлы
#: верхнего уровня. Это **не** второй разбор каталога зоны: зона для ссылок читается одним
#: вызовом `гейт_путей.zone_documents()`, а индекс отвечает на вопрос «в каких файлах лежит это
#: имя», который грамматика зоны по построению задать не может — ровно тот дефект, который этот
#: слой и закрывает.
#: Область индекса имён — **тот же** закрытый перечень корней, что и у грамматики полной
#: ссылки (`LINE_REF_ROOTS`), а не его копия: два списка разошлись бы на первом же новом
#: каталоге, и разрешение имени смотрело бы в другую часть дерева, чем разрешение пути
#: (`ADR-069` п. 2.1, приём одной константы на обе грамматики — `LINE_NUMBER_SPEC`).
BARE_SEARCH_ROOTS: Final[tuple[str, ...]] = LINE_REF_ROOTS
BARE_SEARCH_PRUNE: Final[tuple[str, ...]] = (
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "node_modules",
)

#: Вердикты голых имён (`ADR-068` п. 3.1). Их выбирает дерево: `paths_named()` и длина файлов.
#: `неоднозначно` — тот самый случай, из-за которого `ADR-065` п. 6.4 назвал остаток: имя
#: `invitations.py` живёт и в `apps/web/routes/`, и в `packages/identity/`. Разрешить его молча
#: слоем нельзя: выбор одного из двух был бы домыслом.
BARE_ONE_FILE: Final = "один_файл"
BARE_AMBIGUOUS: Final = "неоднозначно"
BARE_NAME_GONE: Final = "имени_нет"
BARE_VERDICTS: Final[tuple[str, ...]] = (
    BARE_ONE_FILE,
    BARE_AMBIGUOUS,
    OUT_OF_RANGE,
    BARE_NAME_GONE,
)

#: Границы пятого слоя (`ADR-068` п. 5) — по замеру головы среза: 36 прозаических форм в 16
#: документах, из них 9 называют номер строки (6 разрешаются файлом, 3 остаются `пути_нет`),
#: остальное — шум четырёх разрядов (11 цитат самой формы, 9 счётчиков строк, 5 строк таблиц,
#: 2 времени). Голых имён 16 в 7 документах (8 разных имён): 10 разрешаются одним файлом,
#: 3 неоднозначны, 3 вне диапазона; `имени_нет` сегодня нет — достижимость держится отдельной
#: пробой, как у `ADR-067` четыре вердикта. Полы равны замеру в обе стороны: и снятая форма, и
#: починенный абзац обязаны быть пересняты, а не подстроены молча.
#: Два **потолка** стоят здесь рядом с полами намеренно, как `MAX_INHERIT_GAP_CHARS` у
#: `ADR-067`: число неназванных прозаических номеров и число неоднозначных имён обязаны расти
#: только вместе с замером, а не молча.
MIN_PROSE_FORMS: Final = 36
MIN_PROSE_DOCS: Final = 16
MIN_PROSE_REFS: Final = 9
MIN_PROSE_RESOLVED: Final = 6
MIN_PROSE_NO_PATH: Final = 3
MIN_PROSE_CITATIONS: Final = 11
MIN_PROSE_TIME: Final = 2
MIN_PROSE_TABLE: Final = 5
MIN_PROSE_ROWCOUNTS: Final = 9
#: Числа сняты поправкой 2 к `ADR-068` по замеру десятого слоя (`ADR-073`): форма с числом
#: длиннее потолка больше не читается `BARE_RE`, и одна запись `вне_диапазона` ушла в реестр
#: `LONG_NUMBERS`. Замер после хвоста максимальнойности: 15 голых имён в 7 документах, 8 имён,
#: 10 разрешений, 3 неоднозначных, 2 вне диапазона.
MIN_BARE_FORMS: Final = 15
MIN_BARE_DOCS: Final = 7
MIN_BARE_NAMES: Final = 8
MIN_BARE_RESOLVED: Final = 10
MIN_BARE_AMBIGUOUS: Final = 3
MIN_BARE_OUT_OF_RANGE: Final = 2
MAX_PROSE_NO_PATH: Final = 4
MAX_BARE_AMBIGUOUS: Final = 4

#: Числовые формы границ пятого слоя — по тому же приёму, что `FLOOR_FORMS` (`ADR-066`) и
#: `FLOOR_FORMS_067` (`ADR-067`): литералы в кортеже запрещены AST-пробой, а число обязано
#: стоять в строке таблицы границ раздела 5 оформления.
FLOOR_FORMS_068: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_PROSE_FORMS", MIN_PROSE_FORMS),
    ("MIN_PROSE_DOCS", MIN_PROSE_DOCS),
    ("MIN_PROSE_REFS", MIN_PROSE_REFS),
    ("MIN_PROSE_RESOLVED", MIN_PROSE_RESOLVED),
    ("MIN_PROSE_NO_PATH", MIN_PROSE_NO_PATH),
    ("MIN_PROSE_CITATIONS", MIN_PROSE_CITATIONS),
    ("MIN_PROSE_TIME", MIN_PROSE_TIME),
    ("MIN_PROSE_TABLE", MIN_PROSE_TABLE),
    ("MIN_PROSE_ROWCOUNTS", MIN_PROSE_ROWCOUNTS),
    ("MIN_BARE_FORMS", MIN_BARE_FORMS),
    ("MIN_BARE_DOCS", MIN_BARE_DOCS),
    ("MIN_BARE_NAMES", MIN_BARE_NAMES),
    ("MIN_BARE_RESOLVED", MIN_BARE_RESOLVED),
    ("MIN_BARE_AMBIGUOUS", MIN_BARE_AMBIGUOUS),
    ("MIN_BARE_OUT_OF_RANGE", MIN_BARE_OUT_OF_RANGE),
    ("MAX_PROSE_NO_PATH", MAX_PROSE_NO_PATH),
    ("MAX_BARE_AMBIGUOUS", MAX_BARE_AMBIGUOUS),
)


class ProseForm(NamedTuple):
    """Одна запись закрытого реестра прозаических форм (`ADR-068` п. 4.1)."""

    #: Имя документа зоны, в котором стоит форма.
    doc: str
    #: Начертание формы целиком: `строки 187-195`, `строк 0`.
    raw: str
    #: Который по счёту в документе прозаическая форма — тот же документ зовёт одну и ту же
    #: форму несколько раз (`ADR-065` цитирует `строки 187-195` трижды), поэтому начертания не
    #: хватает. Порядок — сверху вниз, цена закрытого реестра та же, что у `CONTINUATIONS`.
    ordinal: int
    #: Класс формы. Его пересчитывает морфология и соседние знаки абзаца, а не автор записи.
    kind: str
    #: Файл-мишень, названный записью. Пусто для шума и для `пути_нет`: реестр не вправе
    #: приписать абзацу файл, которого в абзаце нет.
    source: str
    #: Вердикт формы — его пересчитывает дерево, а не автор.
    verdict: str
    #: Чем названо то, что форма не разрешается файлом: обязательно с датой для всех вердиктов,
    #: кроме `разрешилась`.
    basis: str


class FoundProse(NamedTuple):
    """Найденная прозаическая форма: где стоит, какой класс ей даёт морфология."""

    doc: str
    doc_line: int
    raw: str
    ordinal: int
    word: str
    spec: str
    kind: str
    #: Абзац формы: его читает восьмой слой (`ADR-071`), и тот же абзац сверяет вердикт `ADR-068`.
    paragraph: str
    #: Смещение начала формы внутри абзаца: его отдаёт тот же разбор, что и абзац
    #: (девятый слой, `ADR-072`).
    paragraph_offset: int


class BareForm(NamedTuple):
    """Одна запись закрытого реестра голых имён (`ADR-068` п. 4.2)."""

    doc: str
    #: Начертание вместе с номером: `csrf.py:191`.
    raw: str
    #: Который по счёту в документе голое имя с номером.
    ordinal: int
    #: Путь, который дало дерево, когда имя однозначно. Пусто во всех остальных вердиктах.
    source: str
    verdict: str
    basis: str


class FoundBare(NamedTuple):
    """Найденное голое имя файла с номером и вердикт дерева."""

    doc: str
    doc_line: int
    raw: str
    ordinal: int
    name: str
    spec: str
    verdict: str
    source: str
    #: Абзац формы: его читает восьмой слой (`ADR-071`).
    paragraph: str
    #: Смещение начала формы внутри абзаца: его отдаёт тот же разбор, что и абзац
    #: (девятый слой, `ADR-072`).
    paragraph_offset: int


_name_index: dict[str, tuple[str, ...]] | None = None


def name_index() -> dict[str, tuple[str, ...]]:
    """Индекс «имя файла → пути репозитория» для разрешения голых имён.

    Область — `BARE_SEARCH_ROOTS` плюс файлы верхнего уровня, ветки из
    `BARE_SEARCH_PRUNE` не обходятся. Каждый корень обязан лежать на диске: молча сузить
    область поиска значит снять разрешение с частью дерева.
    """
    global _name_index
    if _name_index is None:
        for rel in BARE_SEARCH_ROOTS:
            assert (ROOT / rel).is_dir(), (
                f"область индекса имён называет несуществующий каталог {rel!r}: сузить область "
                "разрешения голых имён можно только вместе с замером"
            )
        index: dict[str, list[str]] = {}

        def walk(top: Path, *, deep: bool) -> None:
            if deep:
                for dirpath, dirnames, filenames in os.walk(top):
                    dirnames[:] = sorted(d for d in dirnames if d not in BARE_SEARCH_PRUNE)
                    here = Path(dirpath)
                    for filename in filenames:
                        index.setdefault(filename, []).append(
                            str((here / filename).relative_to(ROOT)).replace("\\", "/")
                        )
            else:
                with os.scandir(top) as entries:
                    for entry in entries:
                        if entry.is_file():
                            index.setdefault(entry.name, []).append(entry.name)

        walk(ROOT, deep=False)
        for rel in BARE_SEARCH_ROOTS:
            walk(ROOT / rel, deep=True)
        _name_index = {name: tuple(sorted(paths)) for name, paths in index.items()}
    return _name_index


def paths_named(name: str) -> tuple[str, ...]:
    """Сколько файлов в репозитории носят это имя и где они лежат."""
    return name_index().get(name, ())


def spec_is_inside(spans: tuple[tuple[int, int], ...], lines: int | None) -> bool:
    """Все названные номера лежат внутри файла: нижняя граница — единица, нуля не бывает."""
    return lines is not None and all(lo >= 1 and hi <= lines for lo, hi in spans)


def prose_kind(word: str, paragraph: str, start: int, end: int) -> str:
    """Класс прозаической формы: что стоит слева, справа и каким падежом сказано слово.

    Это не «разбор смысла», о котором писал `ADR-065` п. 6.3: морфология различает счётчик
    строк (`строк` — родительный падеж множественного числа) и ссылку (`строки`, `строке`,
    `строках`), а соседние знаки различают время, строку таблицы и цитату самой формы. Что
    морфология не различает — названо в `ADR-068` п. 6.
    """
    tail = paragraph[end : end + 40]
    if "«" in paragraph[:start] and PROSE_CITATION_TAIL_RE.match(tail):
        return PROSE_CITATION
    if PROSE_TIME_TAIL_RE.match(tail):
        return PROSE_TIME
    if PROSE_TABLE_TAIL_RE.match(tail):
        return PROSE_TABLE
    if word == PROSE_ROWCOUNT_WORD:
        return PROSE_ROWCOUNT
    return PROSE_REF


def prose_verdict(source: str, spec: str, paragraph: str) -> str:
    """Вердикт прозы класса `номер_строки`: разрешилась / вне диапазона / пути нет."""
    if not source:
        return NO_PATH
    lines = target_line_count(source)
    if lines is None:
        return NO_PATH
    if Path(source).name not in paragraph:
        return NO_PATH
    return PROSE_RESOLVES if spec_is_inside(_spans(spec), lines) else OUT_OF_RANGE


def bare_verdict(name: str, spec: str) -> tuple[str, str]:
    """Вердикт дерева для голого имени: один файл / неоднозначно / вне диапазона / имени нет.

    Порядок проверок — часть правила: если ни один из кандидатов не накрывает номер,
    `вне_диапазона` точнее, чем `неоднозначно` (номер не прав для **любого** из двух файлов, и
    выбирать не из чего), а `имени_нет` стоит раньше обеих — файла с таким именем в репозитории
    нет вообще.
    """
    hits = paths_named(name)
    if not hits:
        return BARE_NAME_GONE, ""
    spans = _spans(spec)
    inside = [hit for hit in hits if spec_is_inside(spans, target_line_count(hit))]
    if not inside:
        return OUT_OF_RANGE, ""
    if len(inside) > 1:
        return BARE_AMBIGUOUS, ""
    return BARE_ONE_FILE, inside[0]


def bare_overlaps(full_spans: tuple[tuple[int, int], ...], start: int) -> bool:
    """Голое имя внутри полной ссылки — не отдельная находка: его уже читает `LINE_REF_RE`."""
    return any(begin <= start < stop for begin, stop in full_spans)


def _zone_doc(name: str) -> Path | None:
    """Документ зоны по имени — тем же каталогом, что и весь разбор (второго обхода дерева нет)."""
    for doc in гейт_путей.zone_documents():
        if doc.name == name:
            return doc
    return None


def classify(sample: str) -> str:
    """Класс прозы по образцу: тот же разбор, что и в зоне, только на одной строке.

    Нужен затем, чтобы достижимость пяти классов держалась отдельными вызовами, а не словами в
    оформлении: счётчики позиций в образце считает сама грамматика.
    """
    match = PROSE_RE.search(sample)
    assert match is not None, f"образец не читается грамматикой прозы: {sample!r}"
    return prose_kind(match.group("word"), sample, match.start(), match.end())


def scan_prose() -> list[FoundProse]:
    """Все прозаические формы зоны: документ сверху вниз, порядок внутри документа — сверху вниз."""
    found: list[FoundProse] = []
    for doc in гейт_путей.zone_documents():
        text = doc.read_text(encoding="utf-8")
        offset = 0
        ordinal = 0
        for paragraph in гейт_путей.PARAGRAPH_SPLIT_RE.split(text):
            start = text.index(paragraph, offset) if paragraph else offset
            offset = start + len(paragraph)
            for match in PROSE_RE.finditer(paragraph):
                ordinal += 1
                found.append(
                    FoundProse(
                        doc=doc.name,
                        doc_line=text.count("\n", 0, start + match.start()) + 1,
                        raw=match.group(0),
                        ordinal=ordinal,
                        word=match.group("word"),
                        spec=match.group("spec"),
                        kind=prose_kind(match.group("word"), paragraph, match.start(), match.end()),
                        paragraph=paragraph,
                        paragraph_offset=match.start(),
                    )
                )
    return found


def paragraph_of(doc: Path, ordinal: int) -> str:
    """Абзац, в котором стоит `ordinal`-ная по счёту прозаическая форма документа.

    Порядок отсчёта — тот же, что у `scan_prose` и у ключа реестра: все формы документа сверху
    вниз, а не только формы с одним начертанием. Разбор каталога зоны — тот же
    `гейт_путей.zone_documents()`; повторного обхода дерева этот слой не заводил
    (`FORBIDDEN_SCANS` по-прежнему запрещает носителю собственные обходы каталога).
    """
    text = doc.read_text(encoding="utf-8")
    seen = 0
    for paragraph in гейт_путей.PARAGRAPH_SPLIT_RE.split(text):
        for _match in PROSE_RE.finditer(paragraph):
            seen += 1
            if seen == ordinal:
                return paragraph
    return ""


def scan_bare() -> list[FoundBare]:
    """Все голые имена файлов с номером, кроме тех, что стоят внутри полной ссылки."""
    found: list[FoundBare] = []
    for doc in гейт_путей.zone_documents():
        text = doc.read_text(encoding="utf-8")
        full_spans = tuple(match.span() for match in LINE_REF_RE.finditer(text))
        offset = 0
        ordinal = 0
        for paragraph in гейт_путей.PARAGRAPH_SPLIT_RE.split(text):
            start = text.index(paragraph, offset) if paragraph else offset
            offset = start + len(paragraph)
            for match in BARE_RE.finditer(paragraph):
                if bare_overlaps(full_spans, start + match.start()):
                    continue
                ordinal += 1
                verdict, source = bare_verdict(match.group("name"), match.group("spec"))
                found.append(
                    FoundBare(
                        doc=doc.name,
                        doc_line=text.count("\n", 0, start + match.start()) + 1,
                        raw=match.group(0),
                        ordinal=ordinal,
                        name=match.group("name"),
                        spec=match.group("spec"),
                        verdict=verdict,
                        source=source,
                        paragraph=paragraph,
                        paragraph_offset=match.start(),
                    )
                )
    return found


#: Закрытый реестр прозаических форм зоны (`ADR-068` п. 4.1). Основание у `разрешилась` пустое
#: намеренно: форма разрешается файлом и номером внутри него. Девять форм класса `номер_строки`
#: из 36 — и у трёх из них абзац не называет файла-мишени: `ADR-029` говорит «шапка доросла до
#: строки 66», не называя скрипт, `prod-deploy-t105-r7b-web.md` зовёт строки набора ответов
#: `ADR-021`, называя оформление только номером ADR, а `tls-edge.md` говорит про Caddyfile, не
#: называя его в этом абзаце.
PROSE_FORMS: Final[tuple[ProseForm, ...]] = (
    ProseForm(
        doc="ADR-029-backup-dump-carrier.md",
        raw="строки 66",
        ordinal=1,
        kind=PROSE_REF,
        source="",
        verdict=NO_PATH,
        basis="абзац перечисляет находки пробы `R3` и называет пять путей, и ни один из них не тот скрипт справки, чья шапка доросла до названного номера: файл-мишень в абзаце не назван (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-065-line-reference-reality-and-snapshot-gate.md",
        raw="строки 187-195",
        ordinal=1,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-065-line-reference-reality-and-snapshot-gate.md",
        raw="строки 187-195",
        ordinal=2,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-065-line-reference-reality-and-snapshot-gate.md",
        raw="строк 4",
        ordinal=3,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-065-line-reference-reality-and-snapshot-gate.md",
        raw="строка 07",
        ordinal=4,
        kind=PROSE_TIME,
        source="",
        verdict=PROSE_NOT_REF,
        basis="сразу за числом стоят двоеточие и цифра: это время суток из цитаты протокола, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-065-line-reference-reality-and-snapshot-gate.md",
        raw="строка 6",
        ordinal=5,
        kind=PROSE_TABLE,
        source="",
        verdict=PROSE_NOT_REF,
        basis="сразу за числом стоит слово «таблиц…»: это строка таблицы самого документа, а не строка файла (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-065-line-reference-reality-and-snapshot-gate.md",
        raw="строки 187-195",
        ordinal=6,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="строки 187-195",
        ordinal=1,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-067-line-ref-continuation-and-suffix-registry-gate.md",
        raw="строки 187-195",
        ordinal=1,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-068-prose-line-number-and-bare-file-name-gate.md",
        raw="строка 6",
        ordinal=1,
        kind=PROSE_TABLE,
        source="",
        verdict=PROSE_NOT_REF,
        basis="сразу за числом стоит слово «таблиц…»: это строка таблицы самого документа, а не строка файла (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-068-prose-line-number-and-bare-file-name-gate.md",
        raw="строк 0",
        ordinal=2,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-068-prose-line-number-and-bare-file-name-gate.md",
        raw="строк 121",
        ordinal=3,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="ADR-068-prose-line-number-and-bare-file-name-gate.md",
        raw="строку 13",
        ordinal=4,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="prod-accept-t106-auth-half.md",
        raw="строках 822",
        ordinal=1,
        kind=PROSE_REF,
        source="tests/integration/test_web_role_matrix.py",
        verdict=PROSE_RESOLVES,
        basis="",
    ),
    ProseForm(
        doc="prod-accept-t106-auth-half.md",
        raw="строк 9",
        ordinal=2,
        kind=PROSE_ROWCOUNT,
        source="",
        verdict=PROSE_NOT_REF,
        basis="слово сказано в родительном падеже множественного числа: это длина файла или число строк в вердикте прогона, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="prod-accept-t106-auth-half.md",
        raw="строка 07",
        ordinal=3,
        kind=PROSE_TIME,
        source="",
        verdict=PROSE_NOT_REF,
        basis="сразу за числом стоят двоеточие и цифра: это время суток из цитаты протокола, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="prod-deploy-0006-notify-outbox.md",
        raw="строк 4",
        ordinal=1,
        kind=PROSE_ROWCOUNT,
        source="",
        verdict=PROSE_NOT_REF,
        basis="слово сказано в родительном падеже множественного числа: это длина файла или число строк в вердикте прогона, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="prod-deploy-jobs-integrity.md",
        raw="строк 3",
        ordinal=1,
        kind=PROSE_ROWCOUNT,
        source="",
        verdict=PROSE_NOT_REF,
        basis="слово сказано в родительном падеже множественного числа: это длина файла или число строк в вердикте прогона, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="prod-deploy-t105-r7b-web.md",
        raw="строка 127",
        ordinal=1,
        kind=PROSE_REF,
        source="apps/web/security/authorization.py",
        verdict=PROSE_RESOLVES,
        basis="",
    ),
    ProseForm(
        doc="prod-deploy-t105-r7b-web.md",
        raw="строки 124-126",
        ordinal=2,
        kind=PROSE_REF,
        source="",
        verdict=NO_PATH,
        basis="абзац зовёт набор ответов адреса приёма только номером оформления (`ADR-021` п. 5), файл оформления абзац не называет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="prod-deploy-t105-r7b-web.md",
        raw="строки 187-195",
        ordinal=3,
        kind=PROSE_REF,
        source="apps/web/routes/invitations.py",
        verdict=PROSE_RESOLVES,
        basis="",
    ),
    ProseForm(
        doc="t-108-window-2026-12-04-schema-0008.md",
        raw="строк 0",
        ordinal=1,
        kind=PROSE_ROWCOUNT,
        source="",
        verdict=PROSE_NOT_REF,
        basis="слово сказано в родительном падеже множественного числа: это длина файла или число строк в вердикте прогона, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="t-108-window-2026-12-04-schema-0008.md",
        raw="строк 0",
        ordinal=2,
        kind=PROSE_ROWCOUNT,
        source="",
        verdict=PROSE_NOT_REF,
        basis="слово сказано в родительном падеже множественного числа: это длина файла или число строк в вердикте прогона, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="t-111-window-2026-12-04-web-jobs.md",
        raw="строк 121",
        ordinal=1,
        kind=PROSE_ROWCOUNT,
        source="",
        verdict=PROSE_NOT_REF,
        basis="слово сказано в родительном падеже множественного числа: это длина файла или число строк в вердикте прогона, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="t-705-drill-login-attack.md",
        raw="строк 117",
        ordinal=1,
        kind=PROSE_ROWCOUNT,
        source="",
        verdict=PROSE_NOT_REF,
        basis="слово сказано в родительном падеже множественного числа: это длина файла или число строк в вердикте прогона, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="t-705-drill-restore-copy.md",
        raw="строке 37",
        ordinal=1,
        kind=PROSE_REF,
        source="deploy/vps/secrets-setup.sh",
        verdict=PROSE_RESOLVES,
        basis="",
    ),
    ProseForm(
        doc="t-717-rollback-rto-and-deploy.md",
        raw="строк 0",
        ordinal=1,
        kind=PROSE_ROWCOUNT,
        source="",
        verdict=PROSE_NOT_REF,
        basis="слово сказано в родительном падеже множественного числа: это длина файла или число строк в вердикте прогона, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="t-717-rollback-rto-and-deploy.md",
        raw="строк 17",
        ordinal=2,
        kind=PROSE_ROWCOUNT,
        source="",
        verdict=PROSE_NOT_REF,
        basis="слово сказано в родительном падеже множественного числа: это длина файла или число строк в вердикте прогона, а не адрес строки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="tls-edge.md",
        raw="строки 22–23",
        ordinal=1,
        kind=PROSE_REF,
        source="",
        verdict=NO_PATH,
        basis="абзац говорит «Caddy объявляет `h3` и поднимает udp-сокет» и не называет конфигурацию прокси по имени: имя файла и есть пропущенная часть ссылки (замер 2026-12-06)",
    ),
    ProseForm(
        doc="tls-edge.md",
        raw="строки 22–24",
        ordinal=2,
        kind=PROSE_REF,
        source="deploy/caddy/Caddyfile",
        verdict=PROSE_RESOLVES,
        basis="",
    ),
    ProseForm(
        doc="tls-edge.md",
        raw="строку 13",
        ordinal=3,
        kind=PROSE_TABLE,
        source="",
        verdict=PROSE_NOT_REF,
        basis="сразу за числом стоит слово «таблиц…»: это строка таблицы самого документа, а не строка файла (замер 2026-12-06)",
    ),
    ProseForm(
        doc="tls-edge.md",
        raw="строка 6",
        ordinal=4,
        kind=PROSE_TABLE,
        source="",
        verdict=PROSE_NOT_REF,
        basis="сразу за числом стоит слово «таблиц…»: это строка таблицы самого документа, а не строка файла (замер 2026-12-06)",
    ),
    ProseForm(
        doc="tls-edge.md",
        raw="строка 10",
        ordinal=5,
        kind=PROSE_TABLE,
        source="",
        verdict=PROSE_NOT_REF,
        basis="сразу за числом стоит слово «таблиц…»: это строка таблицы самого документа, а не строка файла (замер 2026-12-06)",
    ),
    ProseForm(
        doc="AGENTS.md",
        raw="строки 187-195",
        ordinal=1,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
    ProseForm(
        doc="AGENTS.md",
        raw="строка 72",
        ordinal=2,
        kind=PROSE_REF,
        source="packages/common/ids.py",
        verdict=PROSE_RESOLVES,
        basis="",
    ),
    ProseForm(
        doc="AGENTS.md",
        raw="строки 187-195",
        ordinal=3,
        kind=PROSE_CITATION,
        source="",
        verdict=PROSE_NOT_REF,
        basis="оформление гейта цитирует саму прозаическую форму, описывая названный остаток `ADR-065` п. 6.3 и п. 6.4; файла-мишени в абзаце нет (замер 2026-12-06)",
    ),
)


#: Закрытый реестр голых имён зоны (`ADR-068` п. 4.2, переснят поправкой 2 по замеру десятого
#: слоя `ADR-073`). Три записи `неоднозначно` — это `invitations.py`, и путь в них не записан:
#: дерево даёт два файла, а выбрать один — домысел автора, а не разрешение. Две записи
#: `вне_диапазона` — номера, которых нет ни у одного файла с этим именем: `0` (нулевой строки не
#: бывает) и `122-1260` из таблицы подмен оформления; каждая названа основанием с датой. Третья
#: запись этого вердикта **снята** поправкой 2: она стояла на числе, которого документ не писал,
#: — грамматика прочла из шестизначного номера его первые четыре цифры. Начертание с числом
#: длиннее потолка перешло в реестр `LONG_NUMBERS` десятого слоя.
BARE_FORMS: Final[tuple[BareForm, ...]] = (
    BareForm(
        doc="ADR-048-audit-journal-page-and-export.md",
        raw="admin_security.py: 0",
        ordinal=1,
        source="",
        verdict=OUT_OF_RANGE,
        basis="позиция реестра «одна точка на событие» с числом событий ноль, а не с номером строки; нулевой строки не бывает, и `spec_is_inside` отказывает по нижней границе (замер 2026-12-06)",
    ),
    BareForm(
        doc="ADR-064-document-test-path-reality-gate.md",
        raw="test_web_role_matrix.py:664",
        ordinal=1,
        source="tests/integration/test_web_role_matrix.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    BareForm(
        doc="ADR-065-line-reference-reality-and-snapshot-gate.md",
        raw="test_web_role_matrix.py:664",
        ordinal=1,
        source="tests/integration/test_web_role_matrix.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    BareForm(
        doc="ADR-065-line-reference-reality-and-snapshot-gate.md",
        raw="invitations.py:122-1260",
        ordinal=2,
        source="",
        verdict=OUT_OF_RANGE,
        basis="строка `S6` таблицы подмен раздела 10: номер искажён замером до 1260 при 598 строках файла; то же имя живёт в двух каталогах, и `вне_диапазона` стоит раньше `неоднозначно` намеренно — выбирать не из чего (замер 2026-12-06)",
    ),
    BareForm(
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="config.py:219,220",
        ordinal=1,
        source="packages/common/config.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    BareForm(
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="users.py:430",
        ordinal=2,
        source="packages/identity/users.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    BareForm(
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="invitations.py:67",
        ordinal=3,
        source="",
        verdict=BARE_AMBIGUOUS,
        basis="имя живёт в `apps/web/routes/invitations.py` и `packages/identity/invitations.py`, и оба файла накрывают названный номер: путь в запись не пишется, потому что выбрать один из двух был бы домысел автора, а не разрешение деревом (замер 2026-12-06)",
    ),
    BareForm(
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="users.py:431",
        ordinal=4,
        source="packages/identity/users.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    BareForm(
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="rate_limit.py:75–77",
        ordinal=5,
        source="apps/web/security/rate_limit.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    BareForm(
        doc="prod-accept-t106-auth-half.md",
        raw="session_revoke.html:44",
        ordinal=1,
        source="apps/web/templates/session_revoke.html",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    BareForm(
        doc="prod-accept-t106-auth-half.md",
        raw="test_web_role_matrix.py:206",
        ordinal=2,
        source="tests/integration/test_web_role_matrix.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    BareForm(
        doc="prod-accept-t106-auth-half.md",
        raw="test_web_role_matrix.py:664",
        ordinal=3,
        source="tests/integration/test_web_role_matrix.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    BareForm(
        doc="prod-deploy-t105-r7b-web.md",
        raw="invitations.py:127-139",
        ordinal=1,
        source="",
        verdict=BARE_AMBIGUOUS,
        basis="имя живёт в `apps/web/routes/invitations.py` и `packages/identity/invitations.py`, и оба файла накрывают названный номер: путь в запись не пишется, потому что выбрать один из двух был бы домысел автора, а не разрешение деревом (замер 2026-12-06)",
    ),
    BareForm(
        doc="prod-deploy-t105-r7b-web.md",
        raw="invitations.py:196",
        ordinal=2,
        source="",
        verdict=BARE_AMBIGUOUS,
        basis="имя живёт в `apps/web/routes/invitations.py` и `packages/identity/invitations.py`, и оба файла накрывают названный номер: путь в запись не пишется, потому что выбрать один из двух был бы домысел автора, а не разрешение деревом (замер 2026-12-06)",
    ),
    BareForm(
        doc="prod-deploy-t112-first-account.md",
        raw="csrf.py:191",
        ordinal=1,
        source="apps/web/security/csrf.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
)


def test_прозаическая_форма_номера_строки_названа_а_класс_считает_морфология() -> None:
    """Ни формы без записи, ни записи без формы; класс и вердикт формы выбирает разбор.

    Пока прозаическая форма не читалась, «строки 187-195» в протоколе приёмки не разрешались
    ничем: файл-мишень стоял в абзаце по соседству, а номер не сверялся ни с длиной файла, ни с
    тем, номером строки эта форма является вовсе. Морфология различает счётчик строк и ссылку,
    соседние знаки — время, строку таблицы и цитату самой формы.
    """
    # Пять классов обязаны быть достижимы: «набор из пяти», один из которых снят, отличается от
    # набора из четырёх только словами в оформлении.
    assert classify("там же, строки 187-195) — текст") == PROSE_REF
    assert classify("вердикт: intact; строк 4 (id 3..6)") == PROSE_ROWCOUNT
    assert classify("строка 07:45:13 погашена отзывом") == PROSE_TIME
    assert classify("строка 6 таблицы §2.2") == PROSE_TABLE
    assert classify("форма «строки 187-195», голые имена") == PROSE_CITATION

    forms = scan_prose()
    by_key = {(form.doc, form.raw, form.ordinal): form for form in forms}
    problems: list[str] = []
    seen_keys: set[tuple[str, str, int]] = set()
    for entry in PROSE_FORMS:
        if entry.kind not in PROSE_KINDS:
            problems.append(
                f"{entry.doc} {entry.raw}: класс {entry.kind!r} вне закрытого перечня "
                f"{list(PROSE_KINDS)}"
            )
        if entry.verdict not in PROSE_VERDICTS:
            problems.append(
                f"{entry.doc} {entry.raw}: вердикт {entry.verdict!r} вне закрытого перечня "
                f"{list(PROSE_VERDICTS)}"
            )
        key = (entry.doc, entry.raw, entry.ordinal)
        if key in seen_keys:
            problems.append(f"дубль записи реестра прозы: {entry.doc} {entry.raw} №{entry.ordinal}")
        seen_keys.add(key)
        form = by_key.get(key)
        if form is None:
            problems.append(
                f"запись реестра не находит форму в зоне: {entry.doc} {entry.raw} "
                f"№{entry.ordinal}: документ перестал её звать, а реестр датированный протокол "
                "не подстраивает — запись снимается осознанно"
            )
            continue
        if form.kind != entry.kind:
            problems.append(
                f"{entry.doc} {entry.raw} №{entry.ordinal}: разбор даёт класс {form.kind!r}, "
                f"реестр заявляет {entry.kind!r}: класс считает морфология и соседние знаки, "
                "а не автор записи"
            )
            continue
        document = _zone_doc(form.doc)
        paragraph = paragraph_of(document, entry.ordinal) if document else ""
        expected = (
            prose_verdict(entry.source, form.spec, paragraph)
            if form.kind == PROSE_REF
            else PROSE_NOT_REF
        )
        if entry.verdict != expected:
            problems.append(
                f"{entry.doc} {entry.raw} №{entry.ordinal}: дерево даёт {expected!r}, реестр "
                f"заявляет {entry.verdict!r} (путь {entry.source!r}, номер {form.spec}, "
                f"класс {form.kind!r})"
            )
        if entry.verdict == PROSE_RESOLVES:
            if not entry.source:
                problems.append(
                    f"{entry.doc} {entry.raw}: вердикт {PROSE_RESOLVES!r} без записанного "
                    "файла-мишени — разрешать нечем"
                )
            if entry.basis:
                problems.append(
                    f"{entry.doc} {entry.raw}: у разрешившейся формы основание не нужно, а оно "
                    "заполнено — основанием нельзя прятать неразрешённую форму"
                )
        else:
            if entry.verdict != PROSE_NOT_REF and entry.source:
                problems.append(
                    f"{entry.doc} {entry.raw}: вердикт {entry.verdict!r}, а путь "
                    f"{entry.source!r} записан: неразрешённая форма не вправе приписать абзацу "
                    "файл, которого в абзаце нет"
                )
            if not entry.basis or not BASIS_DATE_RE.search(entry.basis):
                problems.append(
                    f"{entry.doc} {entry.raw}: вердикт {entry.verdict!r} обязан быть объяснён "
                    "основанием с датой наблюдения"
                )
    missing = sorted(set(by_key) - seen_keys)
    if missing:
        problems.append(
            "формы зоны без записей: "
            + "; ".join(f"{doc} {raw} №{ordinal}" for doc, raw, ordinal in missing)
            + " (новая форма требует записи с классом и вердиктом, а не молчания)"
        )
    assert not problems, "закрытый реестр прозаических форм разошёлся с зоной: " + "; ".join(
        problems
    )


def test_шум_прозы_не_становится_ссылкой_а_ссылка_разрешается_файлом_из_абзаца() -> None:
    """Шум остаётся шумом, ссылка разрешается деревом, а живой класс по-прежнему один.

    Разрешение прозы проверяет три вещи: файл-мишень лежит на диске, его имя называется абзацем,
    номер лежит внутри файла. Граница названа прямо: абзац, который зовёт много файлов, допускает
    несколько «разрешающих» записей, и выбор между ними этот слой не сверяет — за содержимое
    строки отвечает реестр притязаний `ADR-066`, а не диапазон (`ADR-068` п. 6).
    """
    forms = scan_prose()
    problems: list[str] = []
    entries = {(entry.doc, entry.raw, entry.ordinal): entry for entry in PROSE_FORMS}
    for form in forms:
        entry = entries.get((form.doc, form.raw, form.ordinal))
        if entry is None:
            continue
        if form.kind != PROSE_REF:
            if entry.verdict != PROSE_NOT_REF:
                problems.append(
                    f"{form.doc}:{form.doc_line} {form.raw}: класс {form.kind!r} — это шум, а "
                    f"запись назвала вердикт {entry.verdict!r}"
                )
            continue
        if entry.verdict != PROSE_RESOLVES:
            continue
        lines = target_line_count(entry.source)
        if lines is None:
            problems.append(
                f"{form.doc}:{form.doc_line} {form.raw}: файл-мишень {entry.source!r} не найден "
                "на диске, а вердикт `разрешилась`"
            )
            continue
        if not spec_is_inside(_spans(form.spec), lines):
            problems.append(
                f"{form.doc}:{form.doc_line} {form.raw}: вердикт `разрешилась`, а номер "
                f"{form.spec} не лежит в {entry.source!r} (строк {lines})"
            )
    for name, grammar in (("прозаические формы", PROSE_RE), ("голые имена", BARE_RE)):
        inside_live = grammar.findall(section_text())
        if inside_live:
            problems.append(
                f"в разделе инвентаризации подавлений найдены {name} {inside_live}: живой класс "
                "сверяется построчно `ADR-065`, второй живой слой тех же адресов — решение "
                "заказчика, а не этого слоя"
            )
    assert not problems, "проза разошлась с правилами разрешения: " + "; ".join(problems)


def test_голое_имя_файла_с_номером_разрешается_деревом_а_неоднозначность_названа() -> None:
    """Каждое голое имя обязано быть записано, а путь к нему даёт дерево — или его нет.

    `ADR-065` п. 6.4 назвал остаток числом и словами: «7 находок, две неоднозначны». Замер этого
    среза переснял находки закрытой грамматикой: 16, из них 3 неоднозначны и 3 вне диапазона.
    Неоднозначное имя остаётся неоднозначным: путь в такую запись не пишется, а выбор одного из
    двух файлов был бы домыслом автора, а не разрешением.
    """
    # Все четыре вердикта достижимы: отдельными вызовами разбора, как четыре вердикта `ADR-067`.
    assert bare_verdict("csrf.py", "191")[0] == BARE_ONE_FILE
    assert bare_verdict("invitations.py", "67")[0] == BARE_AMBIGUOUS
    assert bare_verdict("rate_limit.py", "9999")[0] == OUT_OF_RANGE
    assert bare_verdict("netakogo-faila.py", "7") == (BARE_NAME_GONE, "")
    # Неоднозначность — свойство дерева, а не записи: два файла с одним именем лежат по-разному.
    ambiguous = paths_named("invitations.py")
    assert len(ambiguous) >= 2, (
        f"имя `invitations.py` больше не дают два файла ({ambiguous}): запись `неоднозначно` "
        "держится фактом дерева, и исчезновение факта обязан назвать замер, а не молчание"
    )

    found = scan_bare()
    by_key = {(item.doc, item.raw, item.ordinal): item for item in found}
    problems: list[str] = []
    seen_keys: set[tuple[str, str, int]] = set()
    for entry in BARE_FORMS:
        if entry.verdict not in BARE_VERDICTS:
            problems.append(
                f"{entry.doc} {entry.raw}: вердикт {entry.verdict!r} вне закрытого перечня "
                f"{list(BARE_VERDICTS)}"
            )
        key = (entry.doc, entry.raw, entry.ordinal)
        if key in seen_keys:
            problems.append(f"дубль записи реестра голых имён: {entry.doc} {entry.raw}")
        seen_keys.add(key)
        item = by_key.get(key)
        if item is None:
            problems.append(
                f"запись реестра не находит голое имя в зоне: {entry.doc} {entry.raw} "
                f"№{entry.ordinal}: документ перестал его звать"
            )
            continue
        if item.verdict != entry.verdict:
            problems.append(
                f"{entry.doc}:{item.doc_line} {entry.raw}: дерево даёт {item.verdict!r}, реестр "
                f"заявляет {entry.verdict!r} (кандидаты {list(paths_named(item.name))})"
            )
        if entry.source != item.source:
            problems.append(
                f"{entry.doc}:{item.doc_line} {entry.raw}: реестр называет путь "
                f"{entry.source!r}, дерево даёт {item.source!r}: новый файл с тем же именем не "
                "имеет права молча перенести разрешение на себя"
            )
        if entry.verdict == BARE_ONE_FILE:
            if entry.basis:
                problems.append(
                    f"{entry.doc} {entry.raw}: у разрешённого имени основание не нужно, а оно "
                    "заполнено"
                )
        elif not entry.basis or not BASIS_DATE_RE.search(entry.basis):
            problems.append(
                f"{entry.doc} {entry.raw}: вердикт {entry.verdict!r} обязан быть объяснён "
                "основанием с датой наблюдения"
            )
    missing = sorted(set(by_key) - seen_keys)
    if missing:
        problems.append(
            "голые имена зоны без записей: "
            + "; ".join(f"{doc} {raw} №{ordinal}" for doc, raw, ordinal in missing)
            + " (новое имя требует записи с вердиктом дерева, а не молчания)"
        )
    for rel in BARE_SEARCH_ROOTS:
        if not (ROOT / rel).is_dir():
            problems.append(
                f"область индекса имён называет несуществующий каталог {rel!r}: сужение области "
                "сняло бы разрешение с частью дерева"
            )
    assert not problems, "реестр голых имён разошёлся с деревом: " + "; ".join(problems)


def test_числа_прозы_и_голых_имён_не_оседают() -> None:
    """Числа пятого слоя зафиксированы полами и потолками: пустой реестр не делает слой зелёным.

    Полы — нижняя граница нахождения, потолки — верхняя граница шума. Потолок `пути_нет` держит
    то, что новый неназванный прозаический номер обязан быть замечен; потолок `неоднозначно` —
    то, что новое имя, появившееся в двух каталогах, не разъезжается молча.
    """
    prose = scan_prose()
    assert len(prose) >= MIN_PROSE_FORMS, (
        f"прозаических форм найдено {len(prose)}, ожидалось не меньше {MIN_PROSE_FORMS}: "
        "грамматика прозы сломалась или документы выпали из зоны — при пустом наборе сверка "
        "реестра с зоной зелёная сама по себе"
    )
    prose_docs = {form.doc for form in prose}
    assert (
        len(prose_docs) >= MIN_PROSE_DOCS
    ), f"документов с прозой {len(prose_docs)}, ожидалось не меньше {MIN_PROSE_DOCS}"
    counts = Counter(form.kind for form in prose)
    assert counts[PROSE_REF] >= MIN_PROSE_REFS, (
        f"форм класса `номер_строки` {counts[PROSE_REF]}, ожидалось не меньше {MIN_PROSE_REFS}: "
        "морфология перестала отличать ссылку от счётчика строк — слой свёлся бы к перечню "
        "записей без разбора"
    )
    for kind, floor in (
        (PROSE_CITATION, MIN_PROSE_CITATIONS),
        (PROSE_TIME, MIN_PROSE_TIME),
        (PROSE_TABLE, MIN_PROSE_TABLE),
        (PROSE_ROWCOUNT, MIN_PROSE_ROWCOUNTS),
    ):
        assert counts[kind] >= floor, (
            f"форм класса {kind!r} {counts[kind]}, ожидалось не меньше {floor}: разряд шума "
            "перестал называться, а вместе с ним исчезает и ответ на вопрос «что это было»"
        )
    resolved = sum(1 for entry in PROSE_FORMS if entry.verdict == PROSE_RESOLVES)
    assert resolved >= MIN_PROSE_RESOLVED, (
        f"прозаических форм, разрешённых файлом, {resolved}, ожидалось не меньше "
        f"{MIN_PROSE_RESOLVED}: разрешение перестало работать (файл, имя абзаца, диапазон)"
    )
    no_path = sum(
        1 for entry in PROSE_FORMS if entry.kind == PROSE_REF and entry.verdict == NO_PATH
    )
    assert no_path >= MIN_PROSE_NO_PATH, (
        f"прозаических номеров `пути_нет` {no_path}, ожидалось не меньше {MIN_PROSE_NO_PATH}: "
        "абзац перестал называть файл-мишень там, где это измерено, — граница обязана быть "
        "названа, а не переведена молча в `разрешилась`"
    )
    assert no_path <= MAX_PROSE_NO_PATH, (
        f"прозаических номеров `пути_нет` {no_path}, а потолок {MAX_PROSE_NO_PATH}: абзац "
        "перестаёт называть файл-мишень чаще, чем это измерено, — рост обязан быть назван "
        "замером, а не тихим `пути_нет`"
    )

    bare = scan_bare()
    assert len(bare) >= MIN_BARE_FORMS, (
        f"голых имён найдено {len(bare)}, ожидалось не меньше {MIN_BARE_FORMS}: грамматика "
        "голого имени сломалась (первый слой `ADR-065` считал 7 находок словами, этот переснял "
        "их закрытой грамматикой)"
    )
    bare_docs = {item.doc for item in bare}
    assert (
        len(bare_docs) >= MIN_BARE_DOCS
    ), f"документов с голыми именами {len(bare_docs)}, ожидалось не меньше {MIN_BARE_DOCS}"
    names = {item.name for item in bare}
    assert len(names) >= MIN_BARE_NAMES, (
        f"разных голых имён {len(names)} ({sorted(names)}), ожидалось не меньше "
        f"{MIN_BARE_NAMES}: имена свалились в одно — разрешение перестало различать файлы"
    )
    bare_counts = Counter(item.verdict for item in bare)
    assert bare_counts[BARE_ONE_FILE] >= MIN_BARE_RESOLVED, (
        f"имён, разрешённых одним файлом, {bare_counts[BARE_ONE_FILE]}, ожидалось не меньше "
        f"{MIN_BARE_RESOLVED}: индекс имён перестал находить файлы"
    )
    assert bare_counts[OUT_OF_RANGE] >= MIN_BARE_OUT_OF_RANGE, (
        f"имён вне диапазона {bare_counts[OUT_OF_RANGE]}, ожидалось не меньше "
        f"{MIN_BARE_OUT_OF_RANGE}: номера таблиц подмен перестали называться вердиктом"
    )
    assert bare_counts[BARE_AMBIGUOUS] >= MIN_BARE_AMBIGUOUS, (
        f"неоднозначных имён {bare_counts[BARE_AMBIGUOUS]}, ожидалось не меньше "
        f"{MIN_BARE_AMBIGUOUS}: неоднозначность перестала быть названной — это ровно тот дефект, "
        "ради которого слой заведён"
    )
    assert bare_counts[BARE_AMBIGUOUS] <= MAX_BARE_AMBIGUOUS, (
        f"неоднозначных имён {bare_counts[BARE_AMBIGUOUS]}, а потолок {MAX_BARE_AMBIGUOUS}: "
        "в дереве появилось ещё одно имя, живущее в двух каталогах, — рост обязан быть назван "
        "замером, а не молчаливым `неоднозначно`"
    )


def test_оформление_ADR_068_называет_классы_вердикты_границы_и_поправку() -> None:
    """Гейт пятого слоя без оформления не принимается, а снятый остаток обязан быть назван."""
    assert ADR_068.exists(), f"оформление гейта прозы и голых имён не найдено: {ADR_068}"
    text = ADR_068.read_text(encoding="utf-8")
    markers = [
        "PROSE_RE",
        "PROSE_WORDS",
        "PROSE_KINDS",
        "PROSE_REF",
        "PROSE_CITATION",
        "PROSE_TIME",
        "PROSE_TABLE",
        "PROSE_ROWCOUNT",
        "PROSE_VERDICTS",
        "PROSE_RESOLVES",
        "PROSE_NOT_REF",
        "OUT_OF_RANGE",
        "NO_PATH",
        "PROSE_FORMS",
        "ProseForm",
        "BARE_RE",
        "BARE_FORMS",
        "BareForm",
        "BARE_VERDICTS",
        "BARE_ONE_FILE",
        "BARE_AMBIGUOUS",
        "BARE_NAME_GONE",
        "BARE_SEARCH_ROOTS",
        "name_index",
        "paths_named",
        "bare_verdict",
        "prose_kind",
        "prose_verdict",
        "scan_prose",
        "scan_bare",
        "paragraph_of",
        "LINE_NUMBER_SPEC",
        "FLOOR_FORMS_068",
        "MIN_PROSE_FORMS",
        "MIN_PROSE_DOCS",
        "MIN_PROSE_REFS",
        "MIN_PROSE_RESOLVED",
        "MIN_PROSE_NO_PATH",
        "MIN_PROSE_CITATIONS",
        "MIN_PROSE_TIME",
        "MIN_PROSE_TABLE",
        "MIN_PROSE_ROWCOUNTS",
        "MIN_BARE_FORMS",
        "MIN_BARE_DOCS",
        "MIN_BARE_NAMES",
        "MIN_BARE_RESOLVED",
        "MIN_BARE_AMBIGUOUS",
        "MIN_BARE_OUT_OF_RANGE",
        "MAX_PROSE_NO_PATH",
        "MAX_BARE_AMBIGUOUS",
        "MIN_MARKER_MENTIONS",
        "номер_строки",
        "цитата_формы",
        "время",
        "строка_таблицы",
        "счётчик_строк",
        "разрешилась",
        "не_номер",
        "вне_диапазона",
        "пути_нет",
        "один_файл",
        "неоднозначно",
        "имени_нет",
        "SNAPSHOT_MARKERS",
        "zone_documents()",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "ADR-067",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
        "apps/web/routes/invitations.py",
        "packages/identity/invitations.py",
        "deploy/caddy/Caddyfile",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта прозы называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и перечень отметок — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_068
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
        for name, value in FLOOR_FORMS_068
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_068), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-068`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_068)} — {in_table}"
    )

    carrier_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    word_bypass: list[str] = []
    for node in ast.walk(carrier_tree):
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        if isinstance(target, ast.Name) and value is not None:
            if target.id == "FLOOR_FORMS_068":
                literals.extend(
                    item.value
                    for item in ast.walk(value)
                    if isinstance(item, ast.Constant) and isinstance(item.value, int)
                )
            if target.id == "PROSE_RE":
                names = {item.id for item in ast.walk(value) if isinstance(item, ast.Name)}
                if "PROSE_WORDS" not in names:
                    word_bypass.append("присваивание PROSE_RE не ссылается на PROSE_WORDS")
                if any(
                    isinstance(item, ast.Constant)
                    and isinstance(item.value, str)
                    and PROSE_WORD_ALTERNATION_RE.search(item.value)
                    for item in ast.walk(value)
                ):
                    word_bypass.append(
                        "в присваивании PROSE_RE слова записаны литералом с альтернативой"
                    )
    assert not literals, (
        "числовые формы границ пятого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )
    assert not word_bypass, (
        "замкнутость слов прозы обходится дублированием грамматики: "
        + "; ".join(word_bypass)
        + " — список `PROSE_WORDS` обязан быть единственным источником альтернативы"
    )

    text_065 = ADR_065.read_text(encoding="utf-8")
    for marker in ("Поправка 3", "ADR-068", "PROSE_FORMS", "BARE_FORMS"):
        assert marker in text_065, (
            f"поправка к `ADR-065` больше не называет отметку {marker!r}: без неё остаётся текст, "
            "который обещает, что прозаическая форма и голые имена «останутся вне грамматики»"
        )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-068` занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-068`: следующий срез "
        "пришлёт на занятый номер"
    )
    assert "ADR-068-prose-line-number-and-bare-file-name-gate.md" in agents, (
        "запись реестра слотов `AGENTS.md` перестала называть файл оформления пятого "
        "слоя: по записи читатель узнаёт, кем занят номер"
    )


# ==================================================================================================
# Шестой слой: путь без корневого каталога (`ADR-069`)
# ==================================================================================================

ADR_069: Final = ROOT / "docs" / "adr" / "ADR-069-partial-path-without-root-catalog-gate.md"

#: Фрагмент пути без корневого каталога (`ADR-069` п. 2.1): **один** каталог и файл с известным
#: суффиксом, а после имени — двоеточие и номер. Начальное условие и отрицательный осмотр
#: корневого перечня разграничивают классы: полная ссылка начинается с корня из
#: `LINE_REF_ROOTS`, голое имя не содержит `/`, и обе эти грамматики читают тот же перечень
#: суффиксов и ту же границу номера.
#:
#: Проверку «не стоять внутри полной ссылки» (приём `bare_overlaps` у пятого слоя) этот слой не
#: заводил: замер головы — 0 находок внутри полных ссылок, потому что начальное условие уже не
#: даёт разбору начаться после `/`. Цена названа замером, а не молчанием: без начального условия
#: грамматика дала бы 46 находок, из них 40 стояли бы внутри полных ссылок (`ADR-069` п. 2.2).
PARTIAL_RE: Final = re.compile(
    r"(?<![\w./-])(?!(?:"
    + "|".join(re.escape(root) for root in LINE_REF_ROOTS)
    + r")/)(?P<path>(?:[A-Za-z0-9_\-]+/)+[A-Za-z0-9_\-]+\.(?:"
    + "|".join(LINE_REF_SUFFIXES)
    + r")):(?P<spec>"
    + LINE_NUMBER_SPEC
    + r")"
)

#: Вердикты частичного пути (`ADR-069` п. 3.2). Три слова унаследованы от слоя голых имён одним
#: числом и одним словом: `один_файл`, `неоднозначно`, `вне_диапазона` значат здесь ровно то же
#: свойство дерева. `имени_нет` в этом перечне нет намеренно: у частичного пути отсутствие
#: разрешения — не «файла с таким именем нет», а «пути, оканчивающегося этим фрагментом, в дереве
#: нет», и это `пути_нет` того же семейства вердиктов, что у слоёв `ADR-065`…`ADR-068`.
PARTIAL_VERDICTS: Final[tuple[str, ...]] = (
    BARE_ONE_FILE,
    BARE_AMBIGUOUS,
    OUT_OF_RANGE,
    NO_PATH,
)

#: Границы шестого слоя (`ADR-069` п. 5) — по замеру головы среза: 6 форм в одном документе,
#: 3 разных фрагмента, все шесть разрешаются одним файлом. Четыре вердикта — три из них сегодня
#: без экземпляров: `неоднозначно` — свойство дерева (общего хвоста из двух и более компонентов у
#: двух файлов в репозитории нет: замер 0), `вне_диапазона` и `пути_нет` — свойство текста
#: датированного протокола, и их достижимость держится матрицей и вызовами разбора.
#:
#: `MIN_LINE_REF_ROOTS` стоит здесь, а не в первом слое, потому что шестой слой сделал корневой
#: перечень грамматикой: до него перечень был только началом полной ссылки, а теперь из него
#: собираются ещё отрицательный осмотр частичного пути и область индекса имён. Замер снятого
#: корня: `apps` — частичных 29 вместо 6 и полных ссылок 19 вместо 42, `packages` — 15,
#: `tests` — 10, `scripts` — 9, `deploy` — 7, `docs` — 6 (ссылки с номером на каталог документации в зоне не встречаются).
MIN_PARTIAL_FORMS: Final = 6
MIN_PARTIAL_DOCS: Final = 1
MIN_PARTIAL_FRAGMENTS: Final = 3
MIN_PARTIAL_RESOLVED: Final = 6
MIN_LINE_REF_ROOTS: Final = 8
MAX_PARTIAL_AMBIGUOUS: Final = 1

#: Числовые формы границ шестого слоя — по тому же приёму, что `FLOOR_FORMS` (`ADR-066`),
#: `FLOOR_FORMS_067` и `FLOOR_FORMS_068`: литералы в кортеже запрещены AST-пробой, а число
#: обязано стоять в строке таблицы границ раздела 5 оформления.
FLOOR_FORMS_069: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_PARTIAL_FORMS", MIN_PARTIAL_FORMS),
    ("MIN_PARTIAL_DOCS", MIN_PARTIAL_DOCS),
    ("MIN_PARTIAL_FRAGMENTS", MIN_PARTIAL_FRAGMENTS),
    ("MIN_PARTIAL_RESOLVED", MIN_PARTIAL_RESOLVED),
    ("MIN_LINE_REF_ROOTS", MIN_LINE_REF_ROOTS),
    ("MAX_PARTIAL_AMBIGUOUS", MAX_PARTIAL_AMBIGUOUS),
)


class PartialForm(NamedTuple):
    """Одна запись закрытого реестра частичных путей (`ADR-069` п. 4)."""

    #: Имя документа зоны, в котором стоит форма.
    doc: str
    #: Начертание формы целиком: фрагмент пути, двоеточие и номер.
    raw: str
    #: Который по счёту в документе частичный путь с номером — тот же порядок сверху вниз, что у
    #: ключей `PROSE_FORMS` и `BARE_FORMS`: протокол зовёт один и тот же фрагмент несколько раз.
    ordinal: int
    #: Путь, который дало дерево, когда хвост фрагмента однозначен. Пусто во всех остальных
    #: вердиктах: записать путь в неоднозначном случае — домысел автора, а не разрешение.
    source: str
    #: Вердикт — его пересчитывает дерево, а не автор записи.
    verdict: str
    #: Чем названо то, что форма не разрешается файлом: обязательно с датой для всех вердиктов,
    #: кроме `один_файл`.
    basis: str


class FoundPartial(NamedTuple):
    """Найденный частичный путь: документ, строка, фрагмент и вердикт дерева."""

    doc: str
    doc_line: int
    raw: str
    ordinal: int
    fragment: str
    spec: str
    verdict: str
    source: str
    #: Абзац формы: его читает восьмой слой (`ADR-071`).
    paragraph: str
    #: Смещение начала формы внутри абзаца: его отдаёт тот же разбор, что и абзац
    #: (девятый слой, `ADR-072`).
    paragraph_offset: int


def partial_candidates(fragment: str) -> tuple[str, ...]:
    """Файлы репозитория, путь которых оканчивается этим фрагментом.

    Индекс — тот же `name_index` пятого слоя: второго обхода каталога носитель не заводит
    (`FORBIDDEN_SCANS` не ослаблен). Отличие от разрешения голого имени в том, что фильтр читает
    не только имя файла, но и хвост пути: `sessions.py` носят три файла, а хвост
    `security/sessions.py` накрывает ровно один.
    """
    name = fragment.rsplit("/", 1)[-1]
    return tuple(
        path for path in paths_named(name) if path == fragment or path.endswith("/" + fragment)
    )


def partial_verdict(fragment: str, spec: str) -> tuple[str, str]:
    """Вердикт дерева для частичного пути: один файл / неоднозначно / вне диапазона / пути нет.

    Порядок проверок — часть правила, как у `bare_verdict`: сначала «хвоста нет нигде», затем
    «номер не покрывается ни одним кандидатом», и только потом «покрывают два». Перестановка
    второй и третьей ветвей означала бы, что номер, неверный для **обоих** файлов, выбирает один
    из них наугад.
    """
    tails = partial_candidates(fragment)
    if not tails:
        return NO_PATH, ""
    spans = _spans(spec)
    inside = [path for path in tails if spec_is_inside(spans, target_line_count(path))]
    if not inside:
        return OUT_OF_RANGE, ""
    if len(inside) > 1:
        return BARE_AMBIGUOUS, ""
    return BARE_ONE_FILE, inside[0]


def scan_partial() -> list[FoundPartial]:
    """Все частичные пути зоны: документ сверху вниз, порядок внутри документа — сверху вниз."""
    found: list[FoundPartial] = []
    for doc in гейт_путей.zone_documents():
        text = doc.read_text(encoding="utf-8")
        offset = 0
        ordinal = 0
        for paragraph in гейт_путей.PARAGRAPH_SPLIT_RE.split(text):
            start = text.index(paragraph, offset) if paragraph else offset
            offset = start + len(paragraph)
            for match in PARTIAL_RE.finditer(paragraph):
                ordinal += 1
                verdict, source = partial_verdict(match.group("path"), match.group("spec"))
                found.append(
                    FoundPartial(
                        doc=doc.name,
                        doc_line=text.count("\n", 0, start + match.start()) + 1,
                        raw=match.group(0),
                        ordinal=ordinal,
                        fragment=match.group("path"),
                        spec=match.group("spec"),
                        verdict=verdict,
                        source=source,
                        paragraph=paragraph,
                        paragraph_offset=match.start(),
                    )
                )
    return found


#: Закрытый реестр частичных путей зоны (`ADR-069` п. 4). Все шесть форм — в одном протоколе
#: приёмки, и все шесть разрешаются деревом: путь в запись пишется именно тот, что даёт хвост
#: фрагмента. Основание у `один_файл` пустое намеренно.
PARTIAL_FORMS: Final[tuple[PartialForm, ...]] = (
    PartialForm(
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:355",
        ordinal=1,
        source="apps/web/security/sessions.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    PartialForm(
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:344",
        ordinal=2,
        source="apps/web/security/sessions.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    PartialForm(
        doc="prod-accept-t106-auth-half.md",
        raw="routes/sessions.py:326–329",
        ordinal=3,
        source="apps/web/routes/sessions.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    PartialForm(
        doc="prod-accept-t106-auth-half.md",
        raw="routes/sessions.py:264",
        ordinal=4,
        source="apps/web/routes/sessions.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    PartialForm(
        doc="prod-accept-t106-auth-half.md",
        raw="routes/sessions.py:107",
        ordinal=5,
        source="apps/web/routes/sessions.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
    PartialForm(
        doc="prod-accept-t106-auth-half.md",
        raw="routes/login.py:235, 256",
        ordinal=6,
        source="apps/web/routes/login.py",
        verdict=BARE_ONE_FILE,
        basis="",
    ),
)


def test_путь_без_корневого_каталога_назван_реестром_а_путь_к_нему_даёт_дерево() -> None:
    """Ни формы без записи, ни записи без формы; путь и вердикт даёт хвост пути в дереве.

    `ADR-065` п. 6.4 и `ADR-068` п. 6.4 называли эти формы числом и словами: «6 находок в одном
    протоколе, ни одна не читается ни одной грамматикой носителя». Число было открытым: ни
    появления новой формы, ни пропадания существующей CI не красил. Теперь форма обязана быть
    записана, а файл-мишень в запись пишет дерево — не автор.
    """
    # Достижимость вердиктов: три из четырёх сегодня без экземпляров в зоне, и держатся вызовами
    # разбора (тот же приём, что четыре вердикта `ADR-067` и `имени_нет` пятого слоя).
    assert partial_verdict("routes/sessions.py", "107") == (
        BARE_ONE_FILE,
        "apps/web/routes/sessions.py",
    )
    assert partial_verdict("netakogo/netakogo-file.py", "7") == (NO_PATH, "")
    # Хвост пути — не то же самое, что имя: три файла носят `sessions.py`, а хвост накрывает один.
    assert len(paths_named("sessions.py")) >= 3, (
        "имя `sessions.py` больше не носят три файла: разрешение частичного пути держит "
        "различие «имя» и «хвост пути» фактом дерева, а не словами оформления"
    )
    assert len(partial_candidates("security/sessions.py")) == 1, (
        "хвост `security/sessions.py` накрывает не один файл: разрешение перестало различать "
        "каталоги, и запись `один_файл` держится фактом дерева"
    )
    # Порядок ветвей — часть правила: номер, неверный для всех кандидатов, обязан быть назван
    # `вне_диапазона`, а не `неоднозначно`.
    assert partial_verdict("routes/sessions.py", "99999")[0] == OUT_OF_RANGE, (
        "номер вне диапазона у всех кандидатов назван не `вне_диапазона`: перестановка ветвей "
        "разбора означала бы выбор файла наугад"
    )

    forms = scan_partial()
    by_key = {(item.doc, item.raw, item.ordinal): item for item in forms}
    problems: list[str] = []
    seen_keys: set[tuple[str, str, int]] = set()
    for entry in PARTIAL_FORMS:
        if entry.verdict not in PARTIAL_VERDICTS:
            problems.append(
                f"{entry.doc} {entry.raw}: вердикт {entry.verdict!r} вне закрытого перечня "
                f"{list(PARTIAL_VERDICTS)}"
            )
        key = (entry.doc, entry.raw, entry.ordinal)
        if key in seen_keys:
            problems.append(f"дубль записи реестра частичных путей: {entry.doc} {entry.raw}")
        seen_keys.add(key)
        item = by_key.get(key)
        if item is None:
            problems.append(
                f"запись реестра не находит форму в зоне: {entry.doc} {entry.raw} "
                f"№{entry.ordinal}: документ перестал её звать, а реестр датированный протокол "
                "не подстраивает — запись снимается осознанно"
            )
            continue
        if item.verdict != entry.verdict:
            problems.append(
                f"{entry.doc}:{item.doc_line} {entry.raw}: дерево даёт {item.verdict!r}, реестр "
                f"заявляет {entry.verdict!r} (кандидаты {list(partial_candidates(item.fragment))})"
            )
        if entry.source != item.source:
            problems.append(
                f"{entry.doc}:{item.doc_line} {entry.raw}: реестр называет путь "
                f"{entry.source!r}, дерево даёт {item.source!r}: новый файл с тем же хвостом не "
                "имеет права молча перенести разрешение на себя"
            )
        if entry.verdict == BARE_ONE_FILE:
            if entry.basis:
                problems.append(
                    f"{entry.doc} {entry.raw}: у разрешённого пути основание не нужно, а оно "
                    "заполнено"
                )
            if not (ROOT / entry.source).is_file():
                problems.append(
                    f"{entry.doc} {entry.raw}: записанный путь {entry.source!r} не лежит на диске"
                )
            if entry.source.split("/")[-2:] != item.fragment.split("/"):
                problems.append(
                    f"{entry.doc} {entry.raw}: записанный путь {entry.source!r} не оканчивается "
                    f"фрагментом {item.fragment!r}, который даёт разбор: разрешение читает хвост "
                    "пути, а не начало"
                )
        elif not entry.basis or not BASIS_DATE_RE.search(entry.basis):
            problems.append(
                f"{entry.doc} {entry.raw}: вердикт {entry.verdict!r} обязан быть объяснён "
                "основанием с датой наблюдения"
            )
    missing = sorted(set(by_key) - seen_keys)
    if missing:
        problems.append(
            "частичные пути зоны без записей: "
            + "; ".join(f"{doc} {raw} №{ordinal}" for doc, raw, ordinal in missing)
            + " (новая форма требует записи с вердиктом дерева, а не молчания)"
        )
    assert not problems, "реестр частичных путей разошёлся с деревом: " + "; ".join(problems)


def test_частичный_путь_не_дублирует_полную_ссылку_а_корни_грамматики_замкнуты() -> None:
    """Корневой перечень один на три грамматики, и ни один класс не читает чужие формы.

    До этого среза перечень корней был только началом полной ссылки. Теперь из него собираются
    и начало полной ссылки, и отрицательный осмотр частичного пути, и область индекса имён:
    снятый корень не «сужает грамматику», а переводит ссылки в другой класс — и это красит голову
    два раза, по полу ссылок первого слоя и по полу корней.
    """
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    bypass: list[str] = []
    for node in ast.walk(tree):
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        if not isinstance(target, ast.Name) or value is None:
            continue
        if target.id not in {"LINE_REF_PATTERN", "PARTIAL_RE"}:
            continue
        names = {item.id for item in ast.walk(value) if isinstance(item, ast.Name)}
        for required in ("LINE_REF_ROOTS", "LINE_REF_SUFFIXES"):
            if required not in names:
                bypass.append(
                    f"присваивание {target.id} не ссылается на {required}: список обязан быть "
                    "единственным источником перечня"
                )
        if target.id == "PARTIAL_RE" and "LINE_NUMBER_SPEC" not in names:
            bypass.append("присваивание PARTIAL_RE не ссылается на LINE_NUMBER_SPEC")
        constants = [
            item.value
            for item in ast.walk(value)
            if isinstance(item, ast.Constant) and isinstance(item.value, str)
        ]
        joint = [item for item in constants if "|" in item and len(item) > 1]
        members = [
            item for item in constants if item in LINE_REF_ROOTS or item in LINE_REF_SUFFIXES
        ]
        if joint or members:
            bypass.append(
                f"в присваивании {target.id} перечень записан литералами: альтернатива {joint} "
                f"или элементы списков {members} — перечни корней и суффиксов обязаны быть "
                "единственным источником альтернативы (склеивающий «|» join'а не является "
                "альтернативой)"
            )
        if target.id == "PARTIAL_RE":
            head = "".join(constants)
            if "(?<!" not in head:
                bypass.append(
                    "у PARTIAL_RE снято начальное условие: без него одна и та же полная ссылка "
                    "даёт вторую находку (замер: 46 находок, из них 40 внутри полных ссылок)"
                )
            if "(?!" not in head:
                bypass.append(
                    "у PARTIAL_RE снят отрицательный осмотр корня: ссылки с корневым компонентом "
                    "перестают быть отличимы от частичных путей (замер снятого корня — в п. 2.1 оформления)"
                )
    assert not bypass, "замкнутость перечней грамматики обходится дублированием: " + "; ".join(
        bypass
    )

    # Перечень корней закрыт, не пуст и держит своё число; область индекса имён — тот же перечень,
    # а не копия (копия разошлась бы на первом же новом каталоге).
    assert len(LINE_REF_ROOTS) >= MIN_LINE_REF_ROOTS, (
        f"корневых компонентов {len(LINE_REF_ROOTS)}, ожидалось не меньше {MIN_LINE_REF_ROOTS}: "
        "снять корень — это не «сужение грамматики», а перевод ссылок в класс частичного пути "
        "(замер: снятый `apps` даёт 29 частичных вместо 6 и 19 полных вместо 42)"
    )
    assert len(set(LINE_REF_ROOTS)) == len(LINE_REF_ROOTS), "в перечне корней дубль компонента"
    assert BARE_SEARCH_ROOTS == LINE_REF_ROOTS, (
        "область индекса имён разошлась с перечнем корней грамматики: второй перечень обязан "
        "быть тем же закрытым списком, иначе разрешение имени и разрешение пути смотрят в "
        "разные части дерева"
    )
    for rel in LINE_REF_ROOTS:
        assert (ROOT / rel).is_dir(), f"перечень корней называет несуществующий каталог {rel!r}"
    assert (
        sum(1 for _ in LINE_REF_RE.finditer(section_text())) >= MIN_LIVE_ROWS
    ), "живой класс ссылок осел ниже пола первого слоя"

    # Классы не читают чужие формы: ни одна находка этого слоя не стоит внутри полной ссылки,
    # ни одна полная ссылка не читается частичной грамматикой.
    full_total = 0
    inside_full = 0
    problems: list[str] = []
    for doc in гейт_путей.zone_documents():
        text = doc.read_text(encoding="utf-8")
        full_total += len(LINE_REF_RE.findall(text))
        spans = tuple(match.span() for match in LINE_REF_RE.finditer(text))
        for match in PARTIAL_RE.finditer(text):
            if any(begin <= match.start() < stop for begin, stop in spans):
                inside_full += 1
                problems.append(
                    f"{doc.name}: находка {match.group(0)!r} стоит внутри полной ссылки — "
                    "классы ссылок перестали разграничиваться начальным условием"
                )
    assert full_total >= MIN_LINE_REFS, (
        f"полных ссылок в зоне {full_total}, ожидалось не меньше {MIN_LINE_REFS}: перечень корней "
        "осел, и ссылки переехали в класс частичного пути молча"
    )
    assert inside_full == 0, "; ".join(problems)

    # Живой класс остаётся ровно одним: частичных путей в разделе инвентаризации подавлений нет.
    in_live = PARTIAL_RE.findall(section_text())
    assert not in_live, (
        f"в разделе инвентаризации подавлений найдены частичные пути {in_live}: живой класс "
        "сверяется построчно `ADR-065`, второй живой слой тех же адресов — решение заказчика"
    )


def test_числа_частичных_путей_не_оседают() -> None:
    """Числа шестого слоя зафиксированы полами и потолком: пустой реестр не делает слой зелёным."""
    forms = scan_partial()
    assert len(forms) >= MIN_PARTIAL_FORMS, (
        f"частичных путей найдено {len(forms)}, ожидалось не меньше {MIN_PARTIAL_FORMS}: "
        "грамматика сломалась или документ выпал из зоны — при пустом наборе сверка реестра "
        "с зоной зелёная сама по себе"
    )
    docs = {item.doc for item in forms}
    assert len(docs) >= MIN_PARTIAL_DOCS, (
        f"документов с частичными путями {len(docs)}, ожидалось не меньше {MIN_PARTIAL_DOCS}: "
        "шестой слой держится одним протоколом приёмки, и это названная граница п. 6 оформления, "
        "а не недосмотр"
    )
    fragments = {item.fragment for item in forms}
    assert len(fragments) >= MIN_PARTIAL_FRAGMENTS, (
        f"разных фрагментов {len(fragments)} ({sorted(fragments)}), ожидалось не меньше "
        f"{MIN_PARTIAL_FRAGMENTS}: разрешение перестало различать каталоги"
    )
    counts = Counter(item.verdict for item in forms)
    assert counts[BARE_ONE_FILE] >= MIN_PARTIAL_RESOLVED, (
        f"разрешённых одним файлом {counts[BARE_ONE_FILE]}, ожидалось не меньше "
        f"{MIN_PARTIAL_RESOLVED}: индекс имён с фильтром по хвосту перестал находить файлы"
    )
    assert counts[BARE_AMBIGUOUS] <= MAX_PARTIAL_AMBIGUOUS, (
        f"неоднозначных фрагментов {counts[BARE_AMBIGUOUS]}, а потолок {MAX_PARTIAL_AMBIGUOUS}: "
        "в дереве появился второй файл с тем же хвостом пути — рост обязан быть назван замером, "
        "а не молчаливым `неоднозначно`"
    )
    # Общая база двух классов: индекс имён остаётся общим, и число его корней — то же, что у
    # грамматики.
    assert len(name_index()) > 0, "индекс имён пуст: разрешение обоих классов молча отключилось"


def test_классы_ссылок_не_читают_формы_друг_друга_а_разрешение_не_выбирает_файл_наугад() -> None:
    """Частичный путь — отдельный класс: чужих форм он не читает, и его не читают чужие.

    У носителя шесть грамматик одного семейства (полная ссылка, продолжение, прозаическая форма,
    голое имя, частичный путь и — вне носителя — путь к файлу у гейта `ADR-064`). Если классы
    начинают перекрываться, одно и то же начертание получает два вердикта, а сумма чисел
    перестаёт отвечать на вопрос «сколько ссылок в зоне».
    """
    # Частичный путь не читает чужие начертания: голое имя, полную ссылку, адрес с портом и
    # сообщение базы.
    assert PARTIAL_RE.search("в тексте `csrf.py:191` — голое имя пятого слоя") is None, (
        "частичная грамматика прочла голое имя без каталога: классы имён и путей слились, и "
        "разрешение одного и того же начертания дадут два слоя"
    )
    assert PARTIAL_RE.search("`apps/web/routes/sessions.py:107`") is None, (
        "частичная грамматика прочла полную ссылку: отрицательный осмотр корневого перечня снят, "
        "и одна ссылка получит два вердикта"
    )
    assert PARTIAL_RE.search("psql:<stdin>:106: ERROR") is None, (
        "частичная грамматика прочла сообщение базы: прежний замер `ADR-065` п. 6.1 считал такой "
        "шум ссылкой на строку"
    )
    # Чужие грамматики не читают частичный путь: начертание фрагмента с номером не читается ни
    # полной ссылкой, ни голой формой, ни продолжением, ни прозой.
    sample = "охрана маршрута отдаёт исход (`security/sessions.py:355`), а не навигацию"
    assert LINE_REF_RE.search(sample) is None, (
        "полная ссылка прочла частичный путь: классы перестали разграничиваться начальным "
        "условием и корневым перечнем"
    )
    assert BARE_RE.search(sample) is None, (
        "голая форма прочла частичный путь: `BARE_RE` обязана отбрасывать имя, перед которым "
        "стоит `/`"
    )
    assert CONTINUATION_RE.search(sample) is None, (
        "продолжение прочло частичный путь: у продолжения начертание — только «двоеточие и "
        "цифры» в обратных кавычках"
    )
    # Неразрешённый вердикт не записывает путь: «не нашли» отличается от «выбрали наугад».
    for fragment, spec in (("netakogo/netakogo-file.py", "7"), ("routes/sessions.py", "99999")):
        verdict, source = partial_verdict(fragment, spec)
        assert source == "", (
            f"вердикт {verdict!r} у {fragment!r} записал путь {source!r}: разрешение обязано "
            "молчать о файле там, где дерево не дало единственного кандидата"
        )
    # Фрагмент глубже одного каталога разрешается тем же правилом хвоста: разрешение не зависит
    # от числа каталогов и не выбирает файл по началу пути.
    deep = partial_verdict("web/routes/sessions.py", "107")
    assert deep == (BARE_ONE_FILE, "apps/web/routes/sessions.py"), (
        f"фрагмент с двумя каталогами разрешился как {deep!r}: правило хвоста пути перестало "
        "работать на другой глубине (замер головы: все формы зоны — глубина один каталог)"
    )


def test_оформление_ADR_069_называет_реестр_вердикты_границы_и_поправки() -> None:
    """Гейт шестого слоя без оформления не принимается, а снятый остаток обязан быть назван."""
    assert ADR_069.exists(), f"оформление гейта частичных путей не найдено: {ADR_069}"
    text = ADR_069.read_text(encoding="utf-8")
    markers = [
        "PARTIAL_RE",
        "PARTIAL_FORMS",
        "PartialForm",
        "PARTIAL_VERDICTS",
        "LINE_REF_ROOTS",
        "BARE_SEARCH_ROOTS",
        "name_index",
        "paths_named",
        "partial_candidates",
        "partial_verdict",
        "scan_partial",
        "LINE_REF_SUFFIXES",
        "LINE_NUMBER_SPEC",
        "FLOOR_FORMS_069",
        "MIN_PARTIAL_FORMS",
        "MIN_PARTIAL_DOCS",
        "MIN_PARTIAL_FRAGMENTS",
        "MIN_PARTIAL_RESOLVED",
        "MIN_LINE_REF_ROOTS",
        "MAX_PARTIAL_AMBIGUOUS",
        "MIN_MARKER_MENTIONS",
        "один_файл",
        "неоднозначно",
        "вне_диапазона",
        "пути_нет",
        "zone_documents()",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "ADR-067",
        "ADR-068",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
        "prod-accept-t106-auth-half.md",
        "apps/web/routes/sessions.py",
        "apps/web/security/sessions.py",
        "apps/web/routes/login.py",
        "bare_verdict",
        "PROSE_FORMS",
        "BARE_FORMS",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта частичных путей называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и перечень отметок — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_069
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
        for name, value in FLOOR_FORMS_069
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_069), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-069`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_069)} — {in_table}"
    )

    carrier_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    for node in ast.walk(carrier_tree):
        if not isinstance(node, ast.AnnAssign) or node.value is None:
            continue
        if isinstance(node.target, ast.Name) and node.target.id == "FLOOR_FORMS_069":
            literals.extend(
                item.value
                for item in ast.walk(node.value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
    assert not literals, (
        "числовые формы границ шестого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )

    for name, path in (
        ("`ADR-068`", ADR_068),
        ("`ADR-065`", ADR_065),
    ):
        amended = path.read_text(encoding="utf-8")
        assert "ADR-069" in amended, (
            f"поправка к {name} больше не называет срез `ADR-069`: без неё остаётся текст, "
            "который объявляет путь без корневого каталога «вне грамматики носителя»"
        )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-069` занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-069`: следующий срез "
        "пришлёт на занятый номер"
    )
    assert "ADR-069-partial-path-without-root-catalog-gate.md" in agents, (
        "запись реестра слотов `AGENTS.md` перестала называть файл оформления шестого "
        "слоя: по записи читатель узнаёт, кем занят номер"
    )


# ────────── слой «куда ушло притязание» (`ADR-070`) ──────────

ADR_070: Final = ROOT / "docs" / "adr" / "ADR-070-claim-occurrence-window-registry-gate.md"

#: Порог «большого числа вхождений» — **значение заказчика**, а не выбор агента. Выбор
#: `named_occurrence` (ask `b107dedf-cfdb-4496-aaea-3b2636df8df8`, 2026-12-06) задал правило,
#: а два значения — порог и состав перечня — заказчик назвал тем же днём (ask
#: `248c0fab-1e7a-41b0-a8bc-9d44ff641153`): **строго больше 6**, и в перечень входят ровно две
#: пары — с числами 22 и 15. Между 6 и 14 лежит плато: тот же набор из двух пар дают и 7, и 12,
#: поэтому «число без состава перечня» ничего не определяет (`ADR-070` п. 1).
NAMED_OCCURRENCE_THRESHOLD: Final = 6


def above_threshold(count: int) -> bool:
    """Одна точка сравнения: в перечень попадает пара со значением **строго больше** порога.

    `>=` вместо `>` добавило бы в перечень две пары с числом ровно 6 (`DENIAL_BODY` и
    `TIER_INFRA`) — состав вырос бы с двух до четырёх, и проверка П1 покраснела бы на расхождении
    перечня с зоной. AST-проба проверки П3 запрещает этой функции содержать `>=`, требует ссылки
    на константу порога и запрещает сравнивать эту константу где-либо ещё: второе сравнение того
    же числа — ровно та дыра, которую `ADR-067`…`ADR-069` закрыли для суффиксов, корней и слов.
    """
    return count > NAMED_OCCURRENCE_THRESHOLD


class ClaimWindow(NamedTuple):
    """Одна запись закрытого перечня «куда ушло притязание» (`ADR-070` п. 3)."""

    #: Сущность файла-мишени — то же имя, что держит запись `CLAIMS`.
    entity: str
    #: Путь файла-мишени из разбора зоны, а не придуманный адрес.
    source: str
    #: Первая строка окна — её называет заказчик, дерево её проверяет.
    first: int
    #: Последняя строка окна — её называет заказчик, дерево её проверяет.
    last: int
    #: Число вхождений, названное основанием замера; его пересчитывает дерево.
    declared: int
    #: Датированное основание: ответ заказчика с номером ask.
    basis: str


#: Закрытый перечень «куда ушло притязание» — **состав и адрес назвал заказчик** (ask
#: `248c0fab-1e7a-41b0-a8bc-9d44ff641153`, 2026-12-06). Ключ записи — пара «сущность +
#: файл-мишень»; окно — диапазон строк того же файла-мишени, куда уехало содержимое
#: разошедшегося притязания. Срез `ADR-076` переснял домен перечня: парой больше не считается
#: только реестр полных ссылок `CLAIMS`, а объединение `CLAIMS` и `LINE_CLAIMS`; порог при
#: этом остаётся значением заказчика и сравнивается по-прежнему строго больше.
CLAIM_WINDOWS: Final[tuple[ClaimWindow, ...]] = (
    ClaimWindow(
        "TIER_ADMIN",
        "tests/integration/test_web_role_matrix.py",
        268,
        390,
        26,
        "ответ заказчика 2026-12-06, ask 248c0fab-1e7a-41b0-a8bc-9d44ff641153 (окно 267\u2013373), "
        "переснято ответом заказчика 2026-12-13, ask 89a9c4d5-f8c1-428c-8916-6a4498bfb6ca: окно "
        "268\u2013390 "
        "матрицы "
        "допущений того же файла-мишени; число 25 переснято срезом `ADR-116` 2026-12-17 ответом "
        "заказчика `recount_only` (ask 789551b0-6a5d-45f8-a762-32b9eedf2b69): матрица допущений "
        "файла-мишени выросла на строку допуска раздела \u00a79.3 п. 19, границы окна 268\u2013390 "
        "не тронуты; число 26 переснято срезом `ADR-130` 2026-12-22 ответом заказчика "
        "`recount_caps` (ask 4c16bef3-2f91-4ab7-be71-37a82f805b53): та же матрица выросла "
        "ещё на одну строку допуска \u2014 мутация страницы рубильника ниже обоих окон, "
        "границы 268\u2013390 и 161\u2013211 снова не тронуты, а потолок наружных вхождений "
        "поднят вместе с замером",
    ),
    ClaimWindow(
        "TIER_CEREMONY",
        "tests/integration/test_web_role_matrix.py",
        161,
        211,
        15,
        "ответ заказчика 2026-12-06, ask 248c0fab-1e7a-41b0-a8bc-9d44ff641153 (окно 160\u2013210), "
        "переснято ответом заказчика 2026-12-13, ask 89a9c4d5-f8c1-428c-8916-6a4498bfb6ca: окно "
        "161\u2013211 "
        "того же "
        "файла-мишени, где сущность стоит строка за строкой",
    ),
    ClaimWindow(
        "locked_until",
        "apps/web/routes/login.py",
        306,
        319,
        8,
        "ответ заказчика 2026-12-07, ask 1f659ffe-0968-44bd-8193-b119a51c03b3: окно 306\u2013319, "
        "пара домена разрешённых форм; узлы `40` и `429` стоят строка за строкой, а тело "
        "отказа названо "
        "формой того же протокола в строке 235 — туда окно не входит",
    ),
    ClaimWindow(
        "revoked_at",
        "apps/web/routes/sessions.py",
        694,
        749,
        7,
        "ответ заказчика 2026-12-07, ask 1f659ffe-0968-44bd-8193-b119a51c03b3: окно 694\u2013749, "
        "пара домена разрешённых форм; окно держит пару предиката `revoked_at IS NULL` и "
        "отзыва живой "
        "сеансы, а предикат списка из строки 264 в него не входит",
    ),
)


def customer_windows_intact() -> list[str]:
    """Две записи перечня, которые назвал заказчик, стоят с прежними границами.

    Две названные заказчиком записи стоят со своими границами и сегодня: границы `268–390` и
    `161–211` — результат явного ответа заказчика 2026-12-13
    (ask `89a9c4d5-f8c1-428c-8916-6a4498bfb6ca`, ответ `rebase_windows`) на прежние значения
    от 2026-12-06 (ask `248c0fab-1e7a-41b0-a8bc-9d44ff641153`), а не выбор агента.

    **Число вхождений здесь не pinится** — это ответ заказчика 2026-12-17 (ask
    `789551b0-6a5d-45f8-a762-32b9eedf2b69`, ответ `recount_only`): закрытая матрица допусков
    `ADR-065` растёт вместе с каждым новым маршрутом, поэтому объявленное число вхождений
    переснимается **деревом** (его сверяет проверка «число вхождений в записи разошлось с
    деревом»), а границы окна трогает только заказчик. Прежняя форма инварианта pinila и число:
    рост матрицы на одну строку допуска раздела `§9.3` п. 19 (срез `ADR-116`) красил шесть
    проверок, и каждый новый маршрут требовал бы нового пакета ответов.

    Прежние слои держали инвариант «записей ровно две» (`len(CLAIM_WINDOWS) == 2`). Срез
    `ADR-076` расширил домен перечня до объединения двух реестров притязаний по **значению
    заказчика** (ask `1f659ffe-0968-44bd-8193-b119a51c03b3`), и прежняя форма инварианта перестала
    отвечать его смыслу: неприкосновенность означает, что две названные записи (ask
    `248c0fab-1e7a-41b0-a8bc-9d44ff641153`) стоят с прежними границами, а не то, что других
    записей нет. Возвращает расхождения; пустой список — «границы значений заказчика не тронуты».
    """
    wanted = {
        ("TIER_ADMIN", "tests/integration/test_web_role_matrix.py", 268, 390),
        ("TIER_CEREMONY", "tests/integration/test_web_role_matrix.py", 161, 211),
    }
    seen = {(row.entity, row.source, row.first, row.last) for row in CLAIM_WINDOWS}
    return [
        f"запись значения заказчика {key[0]} в {key[1]} отсутствует или пересняты границы окна"
        for key in sorted(wanted - seen)
    ]


#: Границы седьмого слоя — замер головы на дереве `22d02be` (`ADR-070` п. 5), кроме трёх
#: чисел, которые переснял срез `ADR-076`: `MIN_NAMED_PAIRS` и `MIN_NAMED_SOURCES` подняты по
#: замеру нового домена перечня (4 пары, 3 файла-мишени), а абсолютный пол `MIN_WINDOW_
#: OCCURRENCES_INSIDE` опущен с одиннадцати до четырёх, потому что в домене форм есть пара из
#: семи вхождений и окно в одиннадцать вхождений означало бы весь разброс, что запрещает сам
#: `ADR-070`; вместо снятого пола работают три величины нового слоя. Число каждой границы
#: сверяется таблицей раздела 5 оформления кортежем `FLOOR_FORMS_070`; литературные числа
#: в кортеже запрещены той же AST-пробой, что у `FLOOR_FORMS`, `FLOOR_FORMS_067`,
#: `FLOOR_FORMS_068` и `FLOOR_FORMS_069`.
MIN_NAMED_PAIRS: Final = 4
MIN_NAMED_SOURCES: Final = 3
MIN_NAMED_DRIFT_CLAIMS: Final = 2
MIN_WINDOW_OCCURRENCES_INSIDE: Final = 4
MAX_WINDOW_OCCURRENCES_OUTSIDE: Final = 7  # переснят срезом `ADR-130`: замер худшего окна — 7
MAX_WINDOW_FOREIGN_OCCURRENCES: Final = 0
MAX_WINDOW_CLAIM_OVERLAP: Final = 0
MIN_THRESHOLD_HEADROOM: Final = 1

FLOOR_FORMS_070: Final[tuple[tuple[str, int], ...]] = (
    ("NAMED_OCCURRENCE_THRESHOLD", NAMED_OCCURRENCE_THRESHOLD),
    ("MIN_NAMED_PAIRS", MIN_NAMED_PAIRS),
    ("MIN_NAMED_SOURCES", MIN_NAMED_SOURCES),
    ("MIN_NAMED_DRIFT_CLAIMS", MIN_NAMED_DRIFT_CLAIMS),
    ("MIN_WINDOW_OCCURRENCES_INSIDE", MIN_WINDOW_OCCURRENCES_INSIDE),
    ("MAX_WINDOW_OCCURRENCES_OUTSIDE", MAX_WINDOW_OCCURRENCES_OUTSIDE),
    ("MAX_WINDOW_FOREIGN_OCCURRENCES", MAX_WINDOW_FOREIGN_OCCURRENCES),
    ("MAX_WINDOW_CLAIM_OVERLAP", MAX_WINDOW_CLAIM_OVERLAP),
    ("MIN_THRESHOLD_HEADROOM", MIN_THRESHOLD_HEADROOM),
)


def claim_pairs() -> dict[tuple[str, str], int]:
    """Пары «сущность + файл-мишень» из реестра притязаний с числом вхождений (пересчёт деревом).

    Домен — записи `CLAIMS`, а не все токены абзацев: именно эти пары уже названы документом, и
    только про них имеет смысл спрашивать «куда уехало содержимое». Число вхождений считает
    `claim_occurrences` с границей слова (`ADR-066` п. 5.1): `ip_ban` не накрывает `ip_ban_scaled`.
    Пара с вердиктом `имени_нет` даёт ноль вхождений и в домене остаётся: порог её не касается, но
    молча исчезнуть она не должна.
    """
    sites = claim_sites()
    cache: dict[str, str | None] = {}
    counts: dict[tuple[str, str], int] = {}
    for claim in CLAIMS:
        site = sites.get((claim.doc, claim.ref_raw))
        if site is None:
            continue
        key = (claim.entity, site.ref.source)
        if key in counts:
            continue
        text = _target_text(site.ref.source, cache)
        counts[key] = 0 if text is None else len(claim_occurrences(claim.entity, text))
    return counts


def claimed_lines_by_pair() -> dict[tuple[str, str], set[int]]:
    """Номера строк, названные самими ссылками притязаний, по парам «сущность + файл-мишень».

    Это «откуда», а не «куда»: окно обязано рассказывать о другом месте файла, иначе запись
    «куда ушло» описывала бы те же строки, на которые ссылается протокол.
    """
    sites = claim_sites()
    lines: dict[tuple[str, str], set[int]] = {}
    for claim in CLAIMS:
        site = sites.get((claim.doc, claim.ref_raw))
        if site is None:
            continue
        bucket = lines.setdefault((claim.entity, site.ref.source), set())
        for start, end in site.ref.spans:
            bucket.update(range(start, end + 1))
    return lines


class WindowFacts(NamedTuple):
    """Что дерево говорит про названное окно; вердикт окна считает дерево, а не автор записи."""

    #: Всего вхождений сущности в файл-мишень.
    total: int
    #: Вхождений внутри окна.
    inside: int
    #: Вхождений вне окна.
    outside: int
    #: Первая и последняя строка, где сущность вообще стоит (0, если не стоит нигде).
    first_occurrence: int
    last_occurrence: int
    #: Обе границы окна сами являются строками вхождения.
    bounds_are_occurrences: bool
    #: Сколько строк окна совпало со строками, названными самим протоколом.
    claim_overlap: int
    #: Сколько вхождений **других** названных сущностей того же файла лежит внутри окна.
    foreign: int


def window_facts(
    window: ClaimWindow,
    pairs: dict[tuple[str, str], int],
    claimed: dict[tuple[str, str], set[int]],
) -> WindowFacts | None:
    """Пересчёт окна по файлу-мишени. `None` — файла-мишени нет на диске.

    Второй обход каталога не заведён: `pairs` — пары из `CLAIMS` и разбора зоны, а список их
    передаёт вызывающий слой, чтобы каждый замер окна не перечитывал зону заново.
    """
    path = ROOT / window.source
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    occurrences = claim_occurrences(window.entity, text)
    inside = [number for number in occurrences if window.first <= number <= window.last]
    outside = [number for number in occurrences if number < window.first or number > window.last]
    overlap = len(
        set(range(window.first, window.last + 1))
        & claimed.get((window.entity, window.source), set())
    )
    foreign = 0
    for other_entity, other_source in pairs:
        if other_source != window.source or other_entity == window.entity:
            continue
        foreign += sum(
            1
            for number in claim_occurrences(other_entity, text)
            if window.first <= number <= window.last
        )
    return WindowFacts(
        total=len(occurrences),
        inside=len(inside),
        outside=len(outside),
        first_occurrence=occurrences[0] if occurrences else 0,
        last_occurrence=occurrences[-1] if occurrences else 0,
        bounds_are_occurrences=bool(occurrences)
        and window.first in occurrences
        and window.last in occurrences,
        claim_overlap=overlap,
        foreign=foreign,
    )


def test_пара_со_множеством_вхождений_названа_окном_а_окно_названо_парой() -> None:
    """Ни пары сверх порога без записи, ни записи о паре ниже порога зелёными быть не могут.

    До ответа заказчика запись `CLAIMS` не называла, **куда** уехало содержимое разошедшегося
    притязания, и гейт не видел переезда содержимого в другое место того же файла (`ADR-066` п. 6).
    Порог и состав перечня назвал заказчик; этот срез делает перечень закрытым и двусторонним:
    пара, у которой вхождений больше порога, обязана иметь запись, а запись о паре, которая
    перестала быть больше порога, красит голову — «уехало» не бывает вечным.

    Срез `ADR-076` переснял **домен** перечня, оставив порог значением заказчика: парой больше
    не считается только реестр полных ссылок `CLAIMS`, а объединение `CLAIMS` и `LINE_CLAIMS`
    (ask `1f659ffe-0968-44bd-8193-b119a51c03b3`). Двусторонность от этого только усилилась:
    сверка идёт по обе стороны от записи, а не только по одну.
    """
    # Граница правила достижима без дерева: ровно порог в перечень не входит.
    assert not above_threshold(NAMED_OCCURRENCE_THRESHOLD), (
        "правило сравнения перестало быть строгим: пара с числом, равным порогу "
        f"{NAMED_OCCURRENCE_THRESHOLD}, вошла в перечень — замер показывает две такие пары "
        "(`DENIAL_BODY` и `TIER_INFRA`, у обеих ровно 6)"
    )
    assert above_threshold(
        NAMED_OCCURRENCE_THRESHOLD + 1
    ), "правило сравнения перестало пускать в перечень числа, большие порога"

    counts = window_pair_counts()
    named_pairs = {key for key, count in counts.items() if above_threshold(count)}
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for window in CLAIM_WINDOWS:
        key = (window.entity, window.source)
        if key in seen:
            problems.append(
                f"дубль записи перечня: {window.entity} в {window.source}: запись определяется "
                "парой «сущность + файл-мишень», вторая запись на той же паре — второй адрес"
            )
        seen.add(key)
        if key not in counts:
            problems.append(
                f"запись перечня стоит вне притязаний зоны: {window.entity} в {window.source}: "
                "окно заводится только на паре, которую называет объединение `CLAIMS` и "
                "`LINE_CLAIMS` (`ADR-076`)"
            )
            continue
        if not above_threshold(counts[key]):
            problems.append(
                f"запись перечня потеряла основание: {window.entity} в {window.source} даёт "
                f"{counts[key]} вхождений, а порог — строго больше {NAMED_OCCURRENCE_THRESHOLD}: "
                "пара перестала быть «большой», и запись приходится снимать осознанно"
            )
        if counts[key] != window.declared:
            problems.append(
                f"число вхождений в записи разошлось с деревом: {window.entity} в "
                f"{window.source} — запись называет {window.declared}, дерево даёт {counts[key]}"
            )
        if not window.basis or not BASIS_DATE_RE.search(window.basis):
            problems.append(
                f"окно {window.entity} в {window.source} названо без датированного основания: "
                "порог и состав перечня — значения заказчика, и без ссылки на его ответ запись "
                "выглядит выбором агента"
            )
    missing = sorted(named_pairs - seen)
    if missing:
        listing = "; ".join(
            f"{entity} в {source} — {counts[(entity, source)]} вхождений"
            for entity, source in missing
        )
        problems.append(
            f"пары сверх порога без записи перечня: {listing} — у такой пары обязан быть "
            "названный адрес, куда уехало содержимое"
        )
    assert not problems, "закрытый перечень окон разошёлся с зоной: " + "; ".join(problems)


def test_окно_держится_строк_файла_мишени_а_не_произвольного_диапазона() -> None:
    """Границы окна обязаны быть строками вхождения, а окно — не «всем разбросом сущности».

    Диапазон от первого вхождения до последнего — это не адрес, а констатация того, что сущность
    встречается везде: такое «окно» накрывает и объявление константы, и её использование в
    проверках, и не отвечает на вопрос, куда именно переехало содержимое притязания. Отдельно
    держится то, что обе границы сами являются строками вхождения: окно, уползающее в пустоту между
    строками, было бы числом, а не местом.
    """
    pairs = claim_pairs()
    claimed = claimed_lines_by_pair()
    problems: list[str] = []
    for window in CLAIM_WINDOWS:
        facts = window_facts(window, pairs, claimed)
        if facts is None:
            problems.append(f"файл-мишень окна не найден: {window.source}")
            continue
        line_count = len((ROOT / window.source).read_text(encoding="utf-8").splitlines())
        if window.first < 1 or window.last > line_count or window.first > window.last:
            problems.append(
                f"окно {window.first}–{window.last} у {window.entity} вышло за границы "
                f"файла-мишени ({line_count} строк) или перевёрнуто"
            )
        if not facts.bounds_are_occurrences:
            problems.append(
                f"границы окна {window.first}–{window.last} у {window.entity} не являются "
                "строками вхождения: окно обязано начинаться и кончаться там, где сущность "
                "правда стоит"
            )
        if facts.inside < MIN_WINDOW_OCCURRENCES_INSIDE:
            problems.append(
                f"внутри окна {window.first}–{window.last} у {window.entity} всего "
                f"{facts.inside} вхождений, ожидалось не меньше {MIN_WINDOW_OCCURRENCES_INSIDE}: "
                "окно перестало быть местом, где живёт содержимое"
            )
        if facts.outside > MAX_WINDOW_OCCURRENCES_OUTSIDE:
            problems.append(
                f"вне окна {window.first}–{window.last} у {window.entity} осталось "
                f"{facts.outside} вхождений, потолок {MAX_WINDOW_OCCURRENCES_OUTSIDE}: окно "
                "обязано быть большинством разброса сущности, а не его фрагментом"
            )
        # Срез `ADR-076` переснял сравнение с «больше» на «не меньше»: в домене объединения
        # есть пара из восьми вхождений, и перебор всех 28 окон этой пары показывает, что ни
        # одно окно с большинством внутри не совпадает с нулевым потолком чужих вхождений и
        # названными формами номерами (`ADR-076` п. 4.2). Формулировка правила при этом не
        # менялась: «не может быть меньшинством» — меньшинство это строго меньше.
        if facts.inside < facts.outside:
            problems.append(
                f"у {window.entity} внутри окна {facts.inside} вхождений, а вне — "
                f"{facts.outside}: «куда ушло» не может быть меньшинством разброса"
            )
        if window.first == facts.first_occurrence and window.last == facts.last_occurrence:
            problems.append(
                f"окно {window.first}–{window.last} у {window.entity} совпало с диапазоном от "
                f"первого вхождения ({facts.first_occurrence}) до последнего "
                f"({facts.last_occurrence}): это весь разброс сущности, а не названное место"
            )

    # Достижимость правил держится вызовами, а не только зоной: на том же файле-мишени сдвинутая
    # на знак граница и «весь разброс» ловятся теми же проверками.
    base = CLAIM_WINDOWS[0]
    shifted = window_facts(
        ClaimWindow(base.entity, base.source, base.first + 1, base.last, base.declared, ""),
        pairs,
        claimed,
    )
    assert shifted is not None, "сдвинутая граница: окно не посчиталось"
    assert not shifted.bounds_are_occurrences, (
        f"правило «границы окна — строки вхождения» не достижимо: сдвинутая на один знак граница "
        f"{base.first + 1} сошла за настоящую"
    )
    whole = window_facts(
        ClaimWindow(
            base.entity,
            base.source,
            shifted.first_occurrence,
            shifted.last_occurrence,
            base.declared,
            "",
        ),
        pairs,
        claimed,
    )
    assert whole is not None, "окно «весь разброс» не посчиталось"
    assert whole.inside == whole.total, (
        "правило «окно не равно всему разбросу» не достижимо: диапазон от первого вхождения до "
        "последнего неотличим от названного окна"
    )
    assert not problems, "окна притязаний разошлись с деревом: " + "; ".join(problems)


def test_порог_заказчика_держит_состав_перечня_а_числа_не_оседают() -> None:
    """Порог — одно число в одной точке, он меньше максимума, а состав перечня с ним совпадает.

    Между порогом и максимумом лежит измеренное плато: в домене полных ссылок (`ADR-070`,
    замер `22d02be`) с 7 по 14 состав перечня не менялся вовсе, а в домене объединения
    (`ADR-076`) плато короче — при пороге 7 пар сверх порога три, при 8 и при 14 две, при 15
    и при 21 одна,
    поэтому «выбрать число» без «выбрать состав» — не решение, и именно поэтому заказчику ставились
    оба значения сразу.
    """
    counts = window_pair_counts()
    assert counts, "домен притязаний пуст: пары «сущность + файл-мишень» перестали считаться"
    named = {key: count for key, count in counts.items() if above_threshold(count)}
    assert len(CLAIM_WINDOWS) >= MIN_NAMED_PAIRS, (
        f"записей перечня окон {len(CLAIM_WINDOWS)}, ожидалось не меньше {MIN_NAMED_PAIRS}: при "
        "пустом перечне двусторонняя сверка зелёная сама по себе"
    )
    assert len({window.source for window in CLAIM_WINDOWS}) >= MIN_NAMED_SOURCES, (
        "файлов-мишеней у перечня меньше измеренного числа: все окна стоят в одном файле, и это "
        f"названная граница замера ({MIN_NAMED_SOURCES})"
    )
    assert len(named) == len(CLAIM_WINDOWS), (
        f"пар сверх порога {len(named)}, а записей перечня {len(CLAIM_WINDOWS)}: порог и состав "
        "перечня обязаны быть названными одним ответом заказчика, а не подстраиваться друг под "
        "друга молча"
    )
    highest = max(counts.values())
    assert highest - NAMED_OCCURRENCE_THRESHOLD >= MIN_THRESHOLD_HEADROOM, (
        f"порог {NAMED_OCCURRENCE_THRESHOLD} отстоял от максимума {highest} меньше чем на "
        f"{MIN_THRESHOLD_HEADROOM}: при пороге не меньше максимума перечень пустел бы, а пустой "
        "закрытый перечень выглядит зелёным"
    )

    # Состав перечня монотонен по порогу, а между порогом и плато число пар не меняется: рост
    # между ними обязан быть назван новым ответом заказчика (`ADR-070` п. 1 и п. 2.2).
    ladder = [
        len({key for key, value in counts.items() if value > edge})
        for edge in (1, 3, 5, 7, 8, 14, 21)
    ]
    assert ladder == sorted(ladder, reverse=True), (
        f"состав перечня перестал быть монотонным по порогу: {ladder} по срезам 1 / 3 / 5 / 7 / "
        "8 / 14 / 21 — больший порог не может давать больше пар, чем меньший"
    )
    plateau = len({key for key, value in counts.items() if value > 14})
    assert len(named) >= plateau, (
        f"плато разошлось: сверх 14 — {plateau} пар, а сверх порога "
        f"{NAMED_OCCURRENCE_THRESHOLD} — {len(named)}"
    )

    # Названное окно относится к разошедшемуся притязанию: у совпавшего уходить нечему.
    # Вердикты слоя `ADR-076` читаются из **обоих** реестров притязаний: у пары домена форм
    # записи в `CLAIMS` нет вовсе, и честная запись отказала бы красным.
    pair_verdicts = window_pair_verdicts()
    problems: list[str] = []
    drift = 0
    for window in CLAIM_WINDOWS:
        verdicts = set(pair_verdicts.get((window.entity, window.source), ()))
        if verdicts == {CLAIM_DRIFTED}:
            drift += 1
        elif not verdicts:
            problems.append(
                f"окно {window.entity} в {window.source} не стоит ни на одном притязании этого "
                "файла: адрес заведен, а притязание снято"
            )
        else:
            problems.append(
                f"окно {window.entity} стоит на паре с вердиктами {sorted(verdicts)}: у "
                "совпавшего притязания содержимое никуда не уходило, а у `имени_нет` его нет"
            )
    assert drift >= MIN_NAMED_DRIFT_CLAIMS, (
        f"окон, стоящих на разошедшихся притязаниях, {drift}, ожидалось не меньше "
        f"{MIN_NAMED_DRIFT_CLAIMS}: адрес «куда ушло» заводится только для расхождения"
    )
    assert not problems, "окна стоят не на разошедшихся притязаниях: " + "; ".join(problems)

    # Порог сравнивается в одной точке: `>` внутри `above_threshold` и больше нигде.
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    gate = next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "above_threshold"
        ),
        None,
    )
    assert (
        gate is not None
    ), "`above_threshold` не найден в носителе: сравнение порога вынесено из единственной точки"
    inside_ids = {id(node) for node in ast.walk(gate) if isinstance(node, ast.Compare)}
    comparisons = [
        type(op) for node in ast.walk(gate) if isinstance(node, ast.Compare) for op in node.ops
    ]
    assert comparisons, (
        "`above_threshold` не содержит сравнения: правило «строго больше» исчезло из "
        "единственной точки сравнения"
    )
    assert all(
        op is ast.Gt for op in comparisons
    ), f"сравнение порога перестало быть единственным «строго больше»: {comparisons}"
    assert any(
        isinstance(node, ast.Name) and node.id == "NAMED_OCCURRENCE_THRESHOLD"
        for node in ast.walk(gate)
    ), (
        "`above_threshold` больше не ссылается на `NAMED_OCCURRENCE_THRESHOLD`: порог получил бы "
        "второй источник, и правка числа в одном месте не красила бы перечень"
    )
    elsewhere = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Compare)
        and id(node) not in inside_ids
        and any(
            isinstance(value, ast.Name) and value.id == "NAMED_OCCURRENCE_THRESHOLD"
            for value in (node.left, *node.comparators)
        )
    ]
    assert not elsewhere, (
        f"голый порог сравнивается вне `above_threshold` (строки {elsewhere}): второе сравнение "
        "того же числа расходится с перечнем молча"
    )


def test_окно_говорит_только_о_своей_сущности_и_не_накрывает_чужих_вхождений() -> None:
    """Окно не пересекается с чужими окнами, с названными протоколом строками и с чужими сущностями.

    Оба потолка сегодня стоят на нуле, и именно поэтому их достижимость держится вызовами, а не
    зоной: без проб на подставных окнах нулевой потолок неотличим от снятой проверки.
    """
    pairs = claim_pairs()
    claimed = claimed_lines_by_pair()
    problems: list[str] = []
    for window in CLAIM_WINDOWS:
        facts = window_facts(window, pairs, claimed)
        if facts is None:
            continue
        if facts.claim_overlap > MAX_WINDOW_CLAIM_OVERLAP:
            problems.append(
                f"окно {window.first}–{window.last} у {window.entity} накрывает "
                f"{facts.claim_overlap} строк, названных самим протоколом: «куда ушло» не может "
                "совпадать с «откуда»"
            )
        if facts.foreign > MAX_WINDOW_FOREIGN_OCCURRENCES:
            problems.append(
                f"окно {window.first}–{window.last} у {window.entity} накрывает "
                f"{facts.foreign} вхождений других названных сущностей того же файла: окно обязано "
                "говорить об одной сущности"
            )
    for left in CLAIM_WINDOWS:
        for right in CLAIM_WINDOWS:
            if left.source != right.source or left.entity >= right.entity:
                continue
            if left.first <= right.last and right.first <= left.last:
                problems.append(
                    f"окна {left.entity} ({left.first}–{left.last}) и {right.entity} "
                    f"({right.first}–{right.last}) пересекаются в {left.source}: у одного "
                    "разошедшегося притязания не может быть два названных окна"
                )

    # Достижимость обоих нулей — на том же файле-мишени: расширенное окно ловит и чужие вхождения,
    # и строки, названные протоколом.
    base = CLAIM_WINDOWS[0]
    wide = window_facts(
        ClaimWindow(base.entity, base.source, 140, 620, base.declared, ""), pairs, claimed
    )
    assert wide is not None, "расширенное окно не посчиталось"
    assert wide.foreign > MAX_WINDOW_FOREIGN_OCCURRENCES, (
        "потолок чужих вхождений не достижим: окно 140–620 того же файла не накрыло ни одного "
        "вхождения другой названной сущности"
    )
    own = window_facts(
        ClaimWindow(base.entity, base.source, 251, 255, base.declared, ""), pairs, claimed
    )
    assert own is not None, "окно на строках, названных протоколом, не посчиталось"
    assert own.claim_overlap > MAX_WINDOW_CLAIM_OVERLAP, (
        "потолок пересечения с названными строками не достижим: окно на строках, названных "
        "протоколом, голову не красит"
    )
    assert not problems, "окна притязаний говорят не о своей сущности: " + "; ".join(problems)

    # Второго обхода дерева слой не заводил: пары берутся из `CLAIMS` и разбора зоны.
    assert len(pairs) >= MIN_CLAIM_KEYS, (
        f"пар «сущность + файл-мишень» {len(pairs)}, ожидалось не меньше {MIN_CLAIM_KEYS}: домен "
        "окон сузился бы вместе с доменом притязаний"
    )
    for token in FORBIDDEN_SCANS:
        assert token not in Path(__file__).read_text(
            encoding="utf-8"
        ), f"носитель гейта снова использует {token!r}"


def test_оформление_ADR_070_называет_порог_окна_границы_и_поправки() -> None:
    """Гейт седьмого слоя без оформления не принимается, а снятый остаток обязан быть назван."""
    assert ADR_070.exists(), f"оформление гейта окон притязаний не найдено: {ADR_070}"
    text = ADR_070.read_text(encoding="utf-8")
    markers = [
        "NAMED_OCCURRENCE_THRESHOLD",
        "above_threshold",
        "CLAIM_WINDOWS",
        "ClaimWindow",
        "claim_pairs",
        "claimed_lines_by_pair",
        "window_facts",
        "WindowFacts",
        "named_occurrence",
        "248c0fab",
        "b107dedf",
        "MIN_NAMED_PAIRS",
        "MIN_NAMED_SOURCES",
        "MIN_NAMED_DRIFT_CLAIMS",
        "MIN_WINDOW_OCCURRENCES_INSIDE",
        "MAX_WINDOW_OCCURRENCES_OUTSIDE",
        "MAX_WINDOW_FOREIGN_OCCURRENCES",
        "MAX_WINDOW_CLAIM_OVERLAP",
        "MIN_THRESHOLD_HEADROOM",
        "MIN_MARKER_MENTIONS",
        "FLOOR_FORMS_070",
        "CLAIMS",
        "claim_occurrences",
        "entity_pattern",
        "CLAIM_DRIFTED",
        "zone_documents()",
        "FORBIDDEN_SCANS",
        "TIER_ADMIN",
        "TIER_CEREMONY",
        "DENIAL_BODY",
        "TIER_INFRA",
        "267–373",
        "160–210",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "ADR-067",
        "ADR-068",
        "ADR-069",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта окон притязаний называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и перечень отметок — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_070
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
        for name, value in FLOOR_FORMS_070
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_070), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-070`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_070)} — {in_table}"
    )

    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.AnnAssign) or node.value is None:
            continue
        if isinstance(node.target, ast.Name) and node.target.id == "FLOOR_FORMS_070":
            literals.extend(
                item.value
                for item in ast.walk(node.value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
    assert not literals, (
        "числовые формы границ седьмого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )

    for name, path in (
        ("`ADR-066`", ADR_066),
        ("`ADR-069`", ADR_069),
    ):
        amended = path.read_text(encoding="utf-8")
        assert "ADR-070" in amended, (
            f"поправка к {name} больше не называет срез `ADR-070`: в ней остаётся текст, "
            "который объявляет адрес сущности «вне гейта» и ждёт решения заказчика"
        )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-070` занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-070`: следующий срез "
        "пришлёт на занятый номер"
    )
    assert "ADR-070-claim-occurrence-window-registry-gate.md" in agents, (
        "запись реестра слотов `AGENTS.md` перестала называть файл оформления седьмого "
        "слоя: по записи читатель узнаёт, кем занят номер"
    )


# ────────── слой «домен перечня окон и пересъём границ окна» (`ADR-076`) ──────────

ADR_076: Final = (
    ROOT
    / "docs"
    / "adr"
    / "ADR-076-claim-window-domain-extension-and-window-boundary-rebasing-gate.md"
)

#: Домен пары перечня окон. Его **пересчитывает дерево**, в записи он не хранится:
#: «протокольная» — пару называет реестр полных ссылок `CLAIMS` (в том числе и тогда, когда её
#: называет ещё и домен форм: иначе запись `TIER_ADMIN`, которую назвал заказчик, покраснела бы
#: от отношения, которое при ней не считалось — замер 275), «форменная» — пару называет только
#: `LINE_CLAIMS` (`ADR-076` п. 2.1).
WINDOW_DOMAIN_PROTOCOL: Final = "протокольная"
WINDOW_DOMAIN_FORM: Final = "форменная"
WINDOW_DOMAINS: Final[tuple[str, ...]] = (WINDOW_DOMAIN_PROTOCOL, WINDOW_DOMAIN_FORM)

#: Границы тринадцатого слоя — замер головы, напечатанный прогоном носителя по дереву
#: (`ADR-076` п. 5). Число каждой границы сверяется таблицей раздела 5 оформления кортежем
#: `FLOOR_FORMS_076`; литературные числа в кортеже запрещены той же AST-пробой, что у
#: `FLOOR_FORMS_070`…`FLOOR_FORMS_075`.
MIN_WINDOW_RECORDS: Final = 4
MIN_WINDOW_NEW_DOMAIN_RECORDS: Final = 2
MIN_WINDOW_DOMAINS: Final = 2
MIN_WINDOW_FORM_SPAN_FREE_RECORDS: Final = 2
MIN_WINDOW_COVERAGE_PERCENT: Final = 50
MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL: Final = 38
MIN_WINDOW_FORM_FOREIGN_RECORDS: Final = 2
MIN_WINDOW_FOREIGN_ZERO_RECORDS: Final = 2
MIN_WINDOW_PAIRS_ABOVE_THRESHOLD_UNION: Final = 4
MIN_WINDOW_FORM_PAIRS: Final = 32
MIN_WINDOW_CLAIM_PAIRS: Final = 23
MIN_WINDOW_PROBE_FORMS: Final = 5
MAX_WINDOW_FORM_FOREIGN_OCCURRENCES: Final = 1
MAX_WINDOW_FORM_SPAN_OVERLAP: Final = 0
MAX_WINDOW_RECORDS_PER_PAIR: Final = 1
MAX_WINDOW_NEW_DOMAIN_SOURCES: Final = 2
MAX_WINDOW_WINDOW_SPANS: Final = 2
MAX_WINDOW_OUTSIDE_TOTAL: Final = 17  # переснят срезом `ADR-130`: сумма снаружи 7 + 4 + 4 + 2 = 17

FLOOR_FORMS_076: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_WINDOW_RECORDS", MIN_WINDOW_RECORDS),
    ("MIN_WINDOW_NEW_DOMAIN_RECORDS", MIN_WINDOW_NEW_DOMAIN_RECORDS),
    ("MIN_WINDOW_DOMAINS", MIN_WINDOW_DOMAINS),
    ("MIN_WINDOW_FORM_SPAN_FREE_RECORDS", MIN_WINDOW_FORM_SPAN_FREE_RECORDS),
    ("MIN_WINDOW_COVERAGE_PERCENT", MIN_WINDOW_COVERAGE_PERCENT),
    ("MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL", MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL),
    ("MIN_WINDOW_FORM_FOREIGN_RECORDS", MIN_WINDOW_FORM_FOREIGN_RECORDS),
    ("MIN_WINDOW_FOREIGN_ZERO_RECORDS", MIN_WINDOW_FOREIGN_ZERO_RECORDS),
    ("MIN_WINDOW_PAIRS_ABOVE_THRESHOLD_UNION", MIN_WINDOW_PAIRS_ABOVE_THRESHOLD_UNION),
    ("MIN_WINDOW_FORM_PAIRS", MIN_WINDOW_FORM_PAIRS),
    ("MIN_WINDOW_CLAIM_PAIRS", MIN_WINDOW_CLAIM_PAIRS),
    ("MIN_WINDOW_PROBE_FORMS", MIN_WINDOW_PROBE_FORMS),
    ("MAX_WINDOW_FORM_FOREIGN_OCCURRENCES", MAX_WINDOW_FORM_FOREIGN_OCCURRENCES),
    ("MAX_WINDOW_FORM_SPAN_OVERLAP", MAX_WINDOW_FORM_SPAN_OVERLAP),
    ("MAX_WINDOW_RECORDS_PER_PAIR", MAX_WINDOW_RECORDS_PER_PAIR),
    ("MAX_WINDOW_NEW_DOMAIN_SOURCES", MAX_WINDOW_NEW_DOMAIN_SOURCES),
    ("MAX_WINDOW_WINDOW_SPANS", MAX_WINDOW_WINDOW_SPANS),
    ("MAX_WINDOW_OUTSIDE_TOTAL", MAX_WINDOW_OUTSIDE_TOTAL),
    ("MIN_MARKER_MENTIONS", MIN_MARKER_MENTIONS),
)

#: Что именно переснимает подставная проба: слово выбирается из закрытого перечня, а проба
#: обязана перейти ровно своё отношение — тот же приём, что `PROBE_BLOCK_ITEM_GAP` у
#: `ADR-075` и `RELATION_PROBE` у `ADR-074`. Ни одна проба репозиторий не читает.
WINDOW_PROBE_IN_WINDOW: Final = "названный_номер_в_окне"
WINDOW_PROBE_SPAN_CAP: Final = "три_диапазона"
WINDOW_PROBE_NO_WINDOW: Final = "файл_без_окна"
WINDOW_PROBE_EXPECTS: Final[tuple[str, ...]] = (
    WINDOW_PROBE_IN_WINDOW,
    WINDOW_PROBE_SPAN_CAP,
    WINDOW_PROBE_NO_WINDOW,
)


def window_pair_counts() -> dict[tuple[str, str], int]:
    """Домен перечня окон: **объединение** пар двух реестров притязаний с числом вхождений.

    Раньше доменом перечня были пары `CLAIMS` (`ADR-070` п. 2.1), и две пары из домена
    разрешённых форм — `locked_until` и `revoked_at` — стояли сверх порога без адреса; вопрос
    жил в `docs/HANDOFF.md §4`, пока заказчик не ответил `address_named_pairs` (ask
    `1f659ffe-0968-44bd-8193-b119a51c03b3`). Объединение замыкает множество: пар сверх порога
    ровно четыре, и это в точности те четыре, которые названы ответом.

    Второй грамматики срез не заводил: пары приходят из `claim_pairs` и `line_claim_pairs`, а
    число вхождений считает та же `claim_occurrences` с границей слова; обход зоны остаётся
    одним вызовом `гейт_путей.zone_documents()`.
    """
    counts = dict(claim_pairs())
    for key, value in line_claim_pairs().items():
        if key not in counts:
            counts[key] = value
    return counts


def window_pair_domains(pairs: dict[tuple[str, str], int]) -> dict[tuple[str, str], str]:
    """Домен каждой пары: протокольная она или форменная. Пересчёт деревом, не запись автора."""
    sites = claim_sites()
    protocol: set[tuple[str, str]] = set()
    for claim in CLAIMS:
        site = sites.get((claim.doc, claim.ref_raw))
        if site is not None:
            protocol.add((claim.entity, site.ref.source))
    return {
        key: (WINDOW_DOMAIN_PROTOCOL if key in protocol else WINDOW_DOMAIN_FORM) for key in pairs
    }


def window_named_spans() -> dict[tuple[str, str], tuple[tuple[int, int], ...]]:
    """Номера, которые называют **формы притязания той же пары**: «откуда» для окна.

    У пары протокольного домена «откуда» держит `claimed_lines_by_pair` (`ADR-070`), у пары
    домена форм — этот разбор: `line_forms()` восьмого слоя плюс `LINE_CLAIMS`. Названный
    диапазон и окно отвечают одному и тому же вопросу двумя адресами, и если окно накрывает
    названную строку, документ описывает одно место двояко.

    Другой разбор форм срез не заводил: `line_forms()` — тот же разбор, что у восьмого слоя.
    """
    forms = line_forms()
    spans: dict[tuple[str, str], set[tuple[int, int]]] = {}
    for record in LINE_CLAIMS:
        form = forms.get((record.cls, record.doc, record.ordinal))
        if form is None:
            continue
        spans.setdefault((record.entity, form.source), set()).update(form.spans)
    return {key: tuple(sorted(values)) for key, values in spans.items()}


def window_pair_verdicts() -> dict[tuple[str, str], tuple[str, ...]]:
    """Вердикты притязаний пары по **обоим** реестрам сразу.

    Прежняя проверка искала притязание пары только в `CLAIMS`; для пары, пришедшей из домена
    форм, записи там нет вовсе, и честная запись отказала бы красным («окно заведено, а
    притязание снято»). Число вердиктов у новой пары — одно: притязание у неё ровно одно.
    """
    sites = claim_sites()
    forms = line_forms()
    verdicts: dict[tuple[str, str], set[str]] = {}
    for claim in CLAIMS:
        site = sites.get((claim.doc, claim.ref_raw))
        if site is not None:
            verdicts.setdefault((claim.entity, site.ref.source), set()).add(claim.verdict)
    for record in LINE_CLAIMS:
        form = forms.get((record.cls, record.doc, record.ordinal))
        if form is None:
            continue
        verdicts.setdefault((record.entity, form.source), set()).add(record.verdict)
    return {key: tuple(sorted(values)) for key, values in verdicts.items()}


def named_span_overlap(spans: tuple[tuple[int, int], ...], first: int, last: int) -> int:
    """Сколько названных формы притязания номеров попадает в окно пары.

    Арифметика без чтения файлов и без грамматики: `spans` отдаёт разбор, окно отдаёт документ.
    """
    numbers = {number for start, end in spans for number in range(start, end + 1)}
    inside = set(range(first, last + 1))
    return len(numbers & inside)


def window_of(entity: str) -> ClaimWindow:
    """Запись перечня по сущности — чтобы пробы не зависели от порядка перечня."""
    return next(window for window in CLAIM_WINDOWS if window.entity == entity)


class WindowDomainFacts(NamedTuple):
    """Пять величин окна и оба счётчика чужих вхождений; всё — пересчёт дерева (`ADR-076` п. 4)."""

    #: Домен пары: `протокольная` или `форменная`.
    domain: str
    #: Всего вхождений сущности в файл-мишень.
    total: int
    #: Вхождений внутри окна.
    inside: int
    #: Вхождений вне окна.
    outside: int
    #: Процент вхождений пары, попавших в окно (целое, вниз).
    coverage_percent: int
    #: Вхождений сущностей **протокольного** домена того же файла внутри окна.
    foreign_protocol: int
    #: Вхождений сущностей, названных **только** доменом форм, внутри окна.
    foreign_form: int
    #: Сколько диапазонов названо формами притязания этой пары.
    named_spans: int
    #: Сколько названных номеров попало внутрь окна.
    named_overlap: int
    #: Обе границы окна — строки вхождения.
    bounds_are_occurrences: bool
    #: Окно совпало с первым и последним вхождением — это весь разброс, а не адрес.
    whole_spread: bool
    #: Все притязания пары разошлись (у совпавшего уходить нечему).
    drift: bool


def window_domain_facts(
    window: ClaimWindow,
    pairs: dict[tuple[str, str], int],
    domains: dict[tuple[str, str], str],
    named: dict[tuple[str, str], tuple[tuple[int, int], ...]],
    verdicts: dict[tuple[str, str], tuple[str, ...]],
) -> WindowDomainFacts | None:
    """Пересчёт окна по файлу-мишени: пять величин и два счётчика чужих вхождений.

    `None` — файла-мишени нет на диске. Функция читает **только файл-мишень** (как
    `window_facts`): документы зоны она не обходит, второй их разбор запрещён `FORBIDDEN_SCANS`,
    а набор пар ей передаёт вызывающий слой, чтобы каждый замер не перечитывал зону заново.
    """
    path = ROOT / window.source
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    key = (window.entity, window.source)
    occurrences = claim_occurrences(window.entity, text)
    inside = [number for number in occurrences if window.first <= number <= window.last]
    outside = [number for number in occurrences if number < window.first or number > window.last]
    foreign_protocol = 0
    foreign_form = 0
    for other, other_source in pairs:
        if other_source != window.source or other == window.entity:
            continue
        hits = sum(
            1 for number in claim_occurrences(other, text) if window.first <= number <= window.last
        )
        if not hits:
            continue
        if domains.get((other, other_source)) == WINDOW_DOMAIN_PROTOCOL:
            foreign_protocol += hits
        else:
            foreign_form += hits
    spans = named.get(key, ())
    return WindowDomainFacts(
        domain=domains.get(key, WINDOW_DOMAIN_FORM),
        total=len(occurrences),
        inside=len(inside),
        outside=len(outside),
        coverage_percent=(100 * len(inside) // len(occurrences)) if occurrences else 0,
        foreign_protocol=foreign_protocol,
        foreign_form=foreign_form,
        named_spans=len(spans),
        named_overlap=named_span_overlap(spans, window.first, window.last),
        bounds_are_occurrences=bool(occurrences)
        and window.first in occurrences
        and window.last in occurrences,
        whole_spread=bool(occurrences)
        and window.first == occurrences[0]
        and window.last == occurrences[-1],
        drift=verdicts.get(key) == (CLAIM_DRIFTED,),
    )


class WindowProbeForm(NamedTuple):
    """Подставная форма домена, которая держит достижимость потолка пересечения.

    Поле `source` — только имя: проба ничего не читает, ей нужен разбор (`spans`), а не файл.
    """

    name: str
    entity: str
    source: str
    first: int
    last: int
    spans: tuple[tuple[int, int], ...]
    expect: str


#: Пять подставных форм: по одной на каждое отношение, которое слой держит нулём или потолком,
#: плюс refusal-проба на файле без окна (названная граница, а не находка).
WINDOW_PROBE_FORMS: Final[tuple[WindowProbeForm, ...]] = (
    WindowProbeForm(
        name="названный номер внутри окна",
        entity="locked_until",
        source="apps/web/routes/login.py",
        first=306,
        last=319,
        spans=((310, 310),),
        expect=WINDOW_PROBE_IN_WINDOW,
    ),
    WindowProbeForm(
        name="окно сдвинуто к названному номеру",
        entity="locked_until",
        source="apps/web/routes/login.py",
        first=256,
        last=319,
        spans=((235, 235), (256, 256)),
        expect=WINDOW_PROBE_IN_WINDOW,
    ),
    WindowProbeForm(
        name="окно протокольной пары тоже под потолком",
        entity="TIER_CEREMONY",
        source="tests/integration/test_web_role_matrix.py",
        first=160,
        last=210,
        spans=((206, 206),),
        expect=WINDOW_PROBE_IN_WINDOW,
    ),
    WindowProbeForm(
        name="три названных диапазона одной пары",
        entity="locked_until",
        source="apps/web/routes/login.py",
        first=306,
        last=319,
        spans=((100, 100), (105, 105), (110, 110)),
        expect=WINDOW_PROBE_SPAN_CAP,
    ),
    WindowProbeForm(
        name="файл без названного окна",
        entity="archive_account",
        source="packages/identity/users.py",
        first=60,
        last=90,
        spans=((12, 12),),
        expect=WINDOW_PROBE_NO_WINDOW,
    ),
)


class WindowForeignCase(NamedTuple):
    """Названный случай чужого вхождения домена форм внутри окна (`ADR-076` п. 2.2)."""

    #: Сущность записи перечня.
    window_entity: str
    #: Файл-мишень записи.
    window_source: str
    #: Сущность, названная только доменом форм.
    foreign_entity: str
    #: Строка, где она стоит внутри окна; её пересчитывает дерево.
    line: int
    #: Датированное основание: почему случай назван, а не поднят потолок.
    basis: str


#: Оба случая лежат внутри окон, которые назвал заказчик, и отвечают содержательно: `web_audit_outbox`
#: стоит в окне матрицы допущений, `register_address_failure` — в окне узла проверки блокировки.
#: Поднять потолок выше единицы нельзя без пересъёма замеров, опустить до нуля — значит отказать
#: перечню в существовании.
#: Границы прежнего среза, описанные в двух оформлениях сразу (`ADR-070` и `ADR-076`): форма
#: «`ИМЯ = ЧИСЛО`» обязана стоять в обоих документах, иначе правка одного прячет вторую копию.
SHARED_FORMS_076: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_NAMED_PAIRS", MIN_NAMED_PAIRS),
    ("MIN_NAMED_SOURCES", MIN_NAMED_SOURCES),
    ("MIN_WINDOW_OCCURRENCES_INSIDE", MIN_WINDOW_OCCURRENCES_INSIDE),
    ("MAX_WINDOW_OCCURRENCES_OUTSIDE", MAX_WINDOW_OCCURRENCES_OUTSIDE),
    ("MAX_WINDOW_FOREIGN_OCCURRENCES", MAX_WINDOW_FOREIGN_OCCURRENCES),
)

WINDOW_FOREIGN_CASES: tuple[WindowForeignCase, ...] = (
    WindowForeignCase(
        window_entity="TIER_ADMIN",
        window_source="tests/integration/test_web_role_matrix.py",
        foreign_entity="web_audit_outbox",
        line=276,
        basis="замер 2026-12-07: сущность названа только доменом форм (`ADR-071`), и при "
        "подсчёте чужих по объединению она попадает в окно матрицы допущений, которое назвал "
        "заказчик (267–373, переснято 2026-12-13 на 268–390 ответом ask "
        "89a9c4d5-f8c1-428c-8916-6a4498bfb6ca)",
    ),
    WindowForeignCase(
        window_entity="locked_until",
        window_source="apps/web/routes/login.py",
        foreign_entity="register_address_failure",
        line=316,
        basis="замер 2026-12-07: то же отношение в окне 306–319; окно, которое его избегает, "
        "накрывает только три вхождения из восьми и отвечает не туда",
    ),
)


def test_домен_перечня_окон_объединяет_два_реестра_и_замыкается_в_обе_стороны() -> None:
    """Пара сверх порога обязана иметь окно — независимо от того, каким реестром она названа.

    До этого среза перечень `CLAIM_WINDOWS` был определён парами `CLAIMS`, и расхождения домена
    разрешённых форм оставались без адреса: гейт знал «притязание разошлось», но не знал, куда
    уехало содержимое. Расширение домена — **значение заказчика** (ask
    `1f659ffe-0968-44bd-8193-b119a51c03b3`), а не выбор агента; порог при этом не тронут.

    Двусторонняя сверка: ни одной пары сверх порога без записи, ни одной записи на паре, которая
    перестала быть больше порога или не названа ни одним из двух реестров.
    """
    claim_only = claim_pairs()
    form_only = line_claim_pairs()
    pairs = window_pair_counts()
    domains = window_pair_domains(pairs)
    keys = [(window.entity, window.source) for window in CLAIM_WINDOWS]
    assert len({WINDOW_DOMAIN_PROTOCOL, WINDOW_DOMAIN_FORM}) == 2, (
        "два слова домена пары совпали: класс перестал различать два "
        "реестра притязаний, а с ним и два счётчика чужих вхождений"
    )
    assert len(domains) == len(pairs), (
        f"у {len(pairs)} пар объединения доменов {len(domains)}: у части пар слова домена нет, "
        "и сверка множества в обе стороны ничего не проверяет"
    )

    assert len(claim_only) >= MIN_WINDOW_CLAIM_PAIRS, (
        f"пар реестра полных ссылок {len(claim_only)}, ожидалось не меньше "
        f"{MIN_WINDOW_CLAIM_PAIRS}: домен перечня не имеет права сужаться до одного реестра"
    )
    assert len(form_only) >= MIN_WINDOW_FORM_PAIRS, (
        f"пар домена разрешённых форм {len(form_only)}, ожидалось не меньше "
        f"{MIN_WINDOW_FORM_PAIRS}: объединение строилось бы по пустому второму реестру"
    )
    assert len(pairs) >= max(len(claim_only), len(form_only)), (
        f"объединение дало {len(pairs)} пар, а один из реестров — "
        f"{max(len(claim_only), len(form_only))}: объединение не было объединением"
    )

    assert set(domains) == set(pairs), (
        "домен пары посчитан не для всех пар объединения: часть пар осталась без слова "
        "«протокольная» или «форменная»"
    )
    kinds = set(domains.values())
    assert kinds == set(WINDOW_DOMAINS), (
        f"домены пар {sorted(kinds)}, ожидался закрытый перечень {sorted(WINDOW_DOMAINS)}: "
        "без обоих слов разделение счётчиков чужих вхождений бессмысленно"
    )
    assert (
        len(kinds) >= MIN_WINDOW_DOMAINS
    ), f"разных доменов пар {len(kinds)}, ожидалось не меньше {MIN_WINDOW_DOMAINS}"

    above = {key for key, count in pairs.items() if above_threshold(count)}
    listed = set(keys)
    problems: list[str] = []
    for key in keys:
        if keys.count(key) > MAX_WINDOW_RECORDS_PER_PAIR:
            problems.append(
                f"дубль записи перечня: {key[0]} в {key[1]} — на одной паре не больше "
                f"{MAX_WINDOW_RECORDS_PER_PAIR} записи, иначе у притязания два адреса"
            )
        if key not in pairs:
            problems.append(
                f"запись перечня стоит вне обоих реестров притязаний: {key[0]} в {key[1]}"
            )
        elif not above_threshold(pairs[key]):
            problems.append(
                f"запись перечня потеряла основание: {key[0]} в {key[1]} даёт {pairs[key]} "
                "вхождений — пара перестала быть больше порога, и запись снимается осознанно"
            )
    missing = sorted(key for key in above if key not in listed)
    if missing:
        problems.append(
            "пары сверх порога без записи перечня: "
            + "; ".join(f"{key[0]} в {key[1]} — {pairs[key]}" for key in missing)
        )
    # Две записи, границы которых назвал заказчик (ask
    # `248c0fab-1e7a-41b0-a8bc-9d44ff641153`), переснимаются осознанно. Инвариант держится
    # **этим слоем** напрямую, а не только хелпером `customer_windows_intact`, который зовут
    # проверки прежних срезов: правка прежнего среза не имеет права сделать его пустым.
    # Значения ниже — **те же две записи заказчика**, переснятые по явному ответу заказчика
    # 2026-12-13 (ask `89a9c4d5-f8c1-428c-8916-6a4498bfb6ca`, ответ `rebase_windows`): окно
    # остаётся «матрицей допущений того же файла-мишени», а границы сдвинулись, потому что
    # закрытая проверка `ADR-065` обязала завести в матрице две строки яруса `TIER_ADMIN`
    # (раздел `§9.3` п. 19, `ADR-097`). Молча, без этого ответа, границы здесь менять нельзя.
    # Число вхождений больше не pinится — ответ заказчика 2026-12-17 (ask
    # `789551b0-6a5d-45f8-a762-32b9eedf2b69`, ответ `recount_only`): объявленное число переснимает
    # дерево, а неприкосновенны границы. Здесь стоит и вторая половина правила: объявленное число
    # названной записи обязано равняться пересчёту дерева.
    customer_expected = {
        ("TIER_ADMIN", "tests/integration/test_web_role_matrix.py", 268, 390),
        ("TIER_CEREMONY", "tests/integration/test_web_role_matrix.py", 161, 211),
    }
    customer_seen = {(row.entity, row.source, row.first, row.last) for row in CLAIM_WINDOWS}
    for want in sorted(customer_expected - customer_seen):
        problems.append(
            f"запись перечня, названную заказчиком ({want[0]} в {want[1]} с окном {want[2]}–"
            f"{want[3]}), пересняли без решения заказчика"
        )
    for row in CLAIM_WINDOWS:
        if (row.entity, row.source, row.first, row.last) not in customer_expected:
            continue
        counted = pairs.get((row.entity, row.source))
        if counted is not None and row.declared != counted:
            problems.append(
                f"число вхождений названной заказчиком записи {row.entity} в {row.source} "
                f"разошлось с деревом: запись называет {row.declared}, дерево даёт {counted} "
                "(ответ `recount_only` разрешает пересчёт числа, а не расхождение)"
            )
    assert not problems, "домен перечня окон разошёлся с зоной: " + "; ".join(problems)

    assert len(above) >= MIN_WINDOW_PAIRS_ABOVE_THRESHOLD_UNION, (
        f"пар сверх порога в объединении {len(above)}, ожидалось не меньше "
        f"{MIN_WINDOW_PAIRS_ABOVE_THRESHOLD_UNION}: расширение домена осело бы молча"
    )
    assert len(CLAIM_WINDOWS) >= MIN_WINDOW_RECORDS, (
        f"записей перечня {len(CLAIM_WINDOWS)}, ожидалось не меньше {MIN_WINDOW_RECORDS}: "
        "при пустом перечне двусторонняя сверка зелёная сама по себе"
    )
    new_domain = [
        window
        for window in CLAIM_WINDOWS
        if domains.get((window.entity, window.source)) == WINDOW_DOMAIN_FORM
    ]
    assert len(new_domain) >= MIN_WINDOW_NEW_DOMAIN_RECORDS, (
        f"записей форменного домена {len(new_domain)}, ожидалось не меньше "
        f"{MIN_WINDOW_NEW_DOMAIN_RECORDS}: ответ заказчика про домен форм не исполнен"
    )
    assert len({window.source for window in new_domain}) <= MAX_WINDOW_NEW_DOMAIN_SOURCES, (
        f"файлов-мишеней у форменных записей {len({window.source for window in new_domain})}, "
        f"потолок {MAX_WINDOW_NEW_DOMAIN_SOURCES}: новый домен жил бы по более широкому набору "
        "файлов, чем названо замером"
    )
    assert len({window.source for window in CLAIM_WINDOWS}) >= MIN_NAMED_SOURCES, (
        f"файлов-мишеней у перечня {len({window.source for window in CLAIM_WINDOWS})}, "
        f"ожидалось не меньше {MIN_NAMED_SOURCES}: расширение домена не прибавило ни одного "
        "файла, и окно по-прежнему живёт в одном месте"
    )
    # Достижимость потолка форменных файлов-мишеней держится вызовом, а не молчанием: третья
    # запись форменного домена в третьем файле обязана переходить потолок, иначе сам потолок
    # можно было бы поднять без замера (замер `Z69`).
    widened = [
        *CLAIM_WINDOWS,
        ClaimWindow(window_of("revoked_at").entity, "packages/identity/users.py", 20, 40, 7, ""),
    ]
    widened_form = {
        row.source
        for row in widened
        if domains.get((row.entity, row.source), WINDOW_DOMAIN_FORM) == WINDOW_DOMAIN_FORM
    }
    assert len(widened_form) > MAX_WINDOW_NEW_DOMAIN_SOURCES, (
        f"потолок файлов-мишеней форменных записей не достижим: третья запись форменного домена "
        f"даёт {len(widened_form)} файла, а потолок {MAX_WINDOW_NEW_DOMAIN_SOURCES}"
    )

    for token in FORBIDDEN_SCANS:
        assert token not in Path(__file__).read_text(
            encoding="utf-8"
        ), f"носитель гейта снова использует {token!r}"


def test_величины_окна_пересчитывает_дерево_а_покрытие_держат_три_границы() -> None:
    """Границы окна держат минимум внутри, долю покрытия и сумму по домену.

    Прежний абсолютный пол внутри окна (11) был замером домена, где минимальная пара давала
    пятнадцать вхождений. В домене с парой из семи вхождений он **невыполним по построению**:
    окно в одиннадцать вхождений означало бы «весь разброс», а весь разброс запрещает `ADR-070`.
    Поэтому пол заменяется тройкой: минимум внутри (замер 4), доля покрытия (замер 50 %) и сумма
    по домену (замер 37, пол на один ниже). Третья величина и сохраняет силу прежнего контроля:
    усохшее окно опускает сумму, даже если каждая отдельная запись ещё держит свой минимум.
    """
    pairs = window_pair_counts()
    domains = window_pair_domains(pairs)
    named = window_named_spans()
    verdicts = window_pair_verdicts()

    facts: dict[tuple[str, str], WindowDomainFacts] = {}
    problems: list[str] = []
    for window in CLAIM_WINDOWS:
        fact = window_domain_facts(window, pairs, domains, named, verdicts)
        if fact is None:
            problems.append(f"файл-мишень окна не найден: {window.source}")
            continue
        facts[(window.entity, window.source)] = fact
        if not fact.bounds_are_occurrences:
            problems.append(
                f"границы окна {window.first}–{window.last} у {window.entity} не являются "
                "строками вхождения"
            )
        if fact.whole_spread:
            problems.append(
                f"окно {window.first}–{window.last} у {window.entity} совпало со всем разбросом "
                "сущности: это констатация, что сущность стоит везде, а не адрес"
            )
        if fact.inside < MIN_WINDOW_OCCURRENCES_INSIDE:
            problems.append(
                f"внутри окна {window.entity} — {fact.inside} вхождений, пол "
                f"{MIN_WINDOW_OCCURRENCES_INSIDE}"
            )
        bounds = f"{window.first}" + "\u2013" + f"{window.last}"
        if bounds not in window.basis:
            problems.append(
                f"основание окна {window.entity} не называет его границы формой «окно {bounds}»: "
                "пересъёмка окна без нового датированного основания — это тихая правка адреса"
            )
        if fact.coverage_percent < MIN_WINDOW_COVERAGE_PERCENT:
            problems.append(
                f"окно {window.entity} покрывает {fact.coverage_percent} % вхождений пары, пол "
                f"{MIN_WINDOW_COVERAGE_PERCENT}: «куда уехало» не может быть меньшинством"
            )
        if fact.outside > MAX_WINDOW_OCCURRENCES_OUTSIDE:
            problems.append(
                f"вне окна {window.entity} — {fact.outside} вхождений, потолок "
                f"{MAX_WINDOW_OCCURRENCES_OUTSIDE}"
            )
        if not fact.drift:
            problems.append(
                f"окно {window.entity} стоит на паре без разошедшегося притязания: у совпавшего "
                "содержимое никуда не уходило, у `имени_нет` его нет"
            )

    inside_total = sum(fact.inside for fact in facts.values())
    if inside_total < MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL:
        problems.append(
            f"сумма вхождений внутри всех окон — {inside_total}, пол "
            f"{MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL}: одиночное усохание окна красит сумму, "
            "которая заменила прежний абсолютный пол"
        )
    worst_outside = max(fact.outside for fact in facts.values())
    assert worst_outside == MAX_WINDOW_OCCURRENCES_OUTSIDE, (
        f"худшее окно домена даёт {worst_outside} вхождений снаружи, а потолок "
        f"{MAX_WINDOW_OCCURRENCES_OUTSIDE}: потолок выше замера — его поднимают с замером и "
        "строкой таблицы границ, а не молча"
    )
    outside_total = sum(fact.outside for fact in facts.values())
    if outside_total > MAX_WINDOW_OUTSIDE_TOTAL:
        problems.append(
            f"сумма вхождений вне всех окон — {outside_total}, потолок {MAX_WINDOW_OUTSIDE_TOTAL}"
        )
    assert not problems, "окна разошлись с деревом: " + "; ".join(problems)
    assert inside_total >= MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL, (
        f"сумма внутри {inside_total} ниже пола {MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL} — проверка "
        "должна быть красной выше, а не здесь"
    )

    # Достижимость трёх границ держится вызовами, а не только зоной: оба новых окна можно
    # ужать так, что красными станут именно минимум внутри, доля и сумма.
    base = window_of("locked_until")
    base_fact = facts[(base.entity, base.source)]
    narrow = window_domain_facts(
        ClaimWindow(base.entity, base.source, 117, 130, base.declared, ""),
        pairs,
        domains,
        named,
        verdicts,
    )
    assert narrow is not None, "сжатое окно не посчиталось"
    assert (
        narrow.inside < MIN_WINDOW_OCCURRENCES_INSIDE
    ), f"пол минимума внутри не достижим: окно 117–130 дало {narrow.inside} вхождений"
    assert (
        narrow.coverage_percent < MIN_WINDOW_COVERAGE_PERCENT
    ), f"пол покрытия не достижим: окно 117–130 дало {narrow.coverage_percent} % покрытия"
    other = window_of("revoked_at")
    second = window_domain_facts(
        ClaimWindow(other.entity, other.source, 740, 749, other.declared, ""),
        pairs,
        domains,
        named,
        verdicts,
    )
    assert second is not None, "второе сжатое окно не посчиталось"
    assert (
        second.inside < MIN_WINDOW_OCCURRENCES_INSIDE
    ), f"пол минимума внутри не достижим на втором окне: {second.inside} вхождений"
    # Одиночное усохание на одно вхождение ловится минимумом внутри и долей покрытия, а
    # сумма по домену — усохание, которое снимает окну целое окно: та же сила, что у прежнего
    # абсолютного пола, но посчитанная по всему домену.
    shrunk_total = inside_total - base_fact.inside + narrow.inside
    assert shrunk_total <= MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL, (
        f"усохшее окно не должно поднимать сумму: {shrunk_total} при поле "
        f"{MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL}"
    )
    gone = window_domain_facts(
        ClaimWindow(base.entity, base.source, 330, 340, base.declared, ""),
        pairs,
        domains,
        named,
        verdicts,
    )
    assert gone is not None, "окно без вхождений пары не посчиталось"
    assert gone.inside == 0, "окно, сдвинутое в пустоту, показало вхождения пары"
    assert (
        inside_total - base_fact.inside + gone.inside < MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL
    ), "окно, в котором не осталось ни одного вхождения пары, обязано опускать сумму ниже пола"


def test_окно_не_накрывает_номера_названные_формами_притязания() -> None:
    """Окно не имеет права накрывать строки, которые этот же документ назвал адресом содержимого.

    Притязание говорит «содержимое лежит в строке N», окно говорит «содержимое уехало в
    диапазон M…K». Если диапазон накрывает названную строку, один документ описывает одно место
    двумя адресами, и прежний контроль (`MAX_WINDOW_CLAIM_OVERLAP`) видел это только для полных
    ссылок. Для домена форм такую же границу держит этот слой; названные номера даёт тот же
    разбор `line_forms()`, второго не заводили.

    Отношение называется отдельным потолком, а не расширением прежнего: снятие одного из двух
    потолков оставляло бы вторую половину домена без контроля, и чувствительность держат
    подставные пробы — в том числе проба на окне, сдвинутом к названному номеру.
    """
    named = window_named_spans()
    keys = {(window.entity, window.source) for window in CLAIM_WINDOWS}
    problems: list[str] = []
    free = 0
    for window in CLAIM_WINDOWS:
        key = (window.entity, window.source)
        spans = named.get(key, ())
        overlap = named_span_overlap(spans, window.first, window.last)
        if overlap > MAX_WINDOW_FORM_SPAN_OVERLAP:
            problems.append(
                f"окно {window.first}–{window.last} у {window.entity} накрывает {overlap} "
                f"номеров, названных формами этого же притязания: одно место — два адреса"
            )
        if len(spans) > MAX_WINDOW_WINDOW_SPANS:
            problems.append(
                f"притязание {window.entity} называет {len(spans)} диапазонов, потолок "
                f"{MAX_WINDOW_WINDOW_SPANS}: поверхность совпадения с окном выросла бы молча"
            )
        if spans and overlap == 0:
            free += 1
    assert not problems, "окна накрывают названные номера: " + "; ".join(problems)
    worst_overlap = max(
        named_span_overlap(named.get((w.entity, w.source), ()), w.first, w.last)
        for w in CLAIM_WINDOWS
    )
    assert worst_overlap == MAX_WINDOW_FORM_SPAN_OVERLAP, (
        f"худшее окно домена накрывает {worst_overlap} названных номеров, а потолок "
        f"{MAX_WINDOW_FORM_SPAN_OVERLAP}: потолок выше замера — подъём требует замера"
    )
    widest_spans = max(len(named.get((w.entity, w.source), ())) for w in CLAIM_WINDOWS)
    assert widest_spans == MAX_WINDOW_WINDOW_SPANS, (
        f"самое широкое притязание домена называет {widest_spans} диапазонов, а потолок "
        f"{MAX_WINDOW_WINDOW_SPANS}: потолок выше замера — подъём требует замера"
    )
    assert free >= MIN_WINDOW_FORM_SPAN_FREE_RECORDS, (
        f"записей с названными номерами, которые окно не накрывает, {free}, ожидалось не меньше "
        f"{MIN_WINDOW_FORM_SPAN_FREE_RECORDS}: если названных номеров не останется, отношение "
        "станет пустым, а не зелёным"
    )

    assert len(WINDOW_PROBE_FORMS) >= MIN_WINDOW_PROBE_FORMS, (
        f"подставных форм слоя {len(WINDOW_PROBE_FORMS)}, ожидалось не меньше "
        f"{MIN_WINDOW_PROBE_FORMS}: нулевой потолок без достижимости неотличим от снятой проверки"
    )
    for probe in WINDOW_PROBE_FORMS:
        assert probe.expect in WINDOW_PROBE_EXPECTS, (
            f"проба {probe.name} называет ожидание {probe.expect!r} вне закрытого перечня "
            f"{list(WINDOW_PROBE_EXPECTS)}"
        )
        overlap = named_span_overlap(probe.spans, probe.first, probe.last)
        if probe.expect == WINDOW_PROBE_IN_WINDOW:
            assert overlap > MAX_WINDOW_FORM_SPAN_OVERLAP, (
                f"проба {probe.name} не перешла потолок пересечения с названным номером: "
                f"окно {probe.first}–{probe.last} и номер {probe.spans} дали {overlap}"
            )
        elif probe.expect == WINDOW_PROBE_SPAN_CAP:
            assert (
                len(probe.spans) > MAX_WINDOW_WINDOW_SPANS
            ), f"проба {probe.name} не перешла потолок числа названных диапазонов"
            assert overlap == 0, f"проба {probe.name} должна красить число, а не пересечение"
        elif probe.expect == WINDOW_PROBE_NO_WINDOW:
            assert overlap == 0, f"refusal-проба {probe.name} показала совпадение"
            assert (probe.entity, probe.source) not in keys, (
                f"refusal-проба {probe.name} стоит на паре, у которой окно есть: граница "
                "«файла без окна нет в домене» перестала быть границей"
            )
        else:
            raise AssertionError(f"проба {probe.name} называет ожидание вне перечня")


def test_чужие_вхождения_домена_форм_считаются_отдельно_и_названы_случаями() -> None:
    """Два счётчика чужих вхождений вместо одного: протокольный ноль и форменный один.

    Объединение пар меняет счётчик чужих у действующей записи: `web_audit_outbox` на 276
    попадает в окно `TIER_ADMIN`, а `register_address_failure` на 316 — в окно `locked_until`.
    Оба окна назвал заказчик, и оба содержательно отвечают на вопрос «куда уехало». Протокольный
    счётчик остаётся с потолком ноль (`ADR-070`), сущности, названные **только** доменом форм,
    мерятся отдельным счётчиком с потолком один — и каждый случай назван записью с датированным
    основанием, а не тихим подъёмом потолка.
    """
    pairs = window_pair_counts()
    domains = window_pair_domains(pairs)
    named = window_named_spans()
    verdicts = window_pair_verdicts()
    facts = {
        (window.entity, window.source): window_domain_facts(window, pairs, domains, named, verdicts)
        for window in CLAIM_WINDOWS
    }
    problems: list[str] = []
    foreign_records = 0
    for window in CLAIM_WINDOWS:
        fact = facts[(window.entity, window.source)]
        if fact is None:
            problems.append(f"файл-мишень окна не найден: {window.source}")
            continue
        if fact.foreign_protocol > MAX_WINDOW_FOREIGN_OCCURRENCES:
            problems.append(
                f"окно {window.first}–{window.last} у {window.entity} накрывает "
                f"{fact.foreign_protocol} вхождений сущностей протокольного домена: протокольный "
                "потолок — ноль, окно говорит только о своей сущности"
            )
        if fact.foreign_form > MAX_WINDOW_FORM_FOREIGN_OCCURRENCES:
            problems.append(
                f"окно {window.first}–{window.last} у {window.entity} накрывает "
                f"{fact.foreign_form} вхождений сущностей только домена форм, потолок "
                f"{MAX_WINDOW_FORM_FOREIGN_OCCURRENCES}: случай обязан быть назван записью"
            )
        if fact.foreign_form > 0:
            foreign_records += 1
            cases = [
                case
                for case in WINDOW_FOREIGN_CASES
                if case.window_entity == window.entity and case.window_source == window.source
            ]
            if len(cases) != 1:
                problems.append(
                    f"окно {window.entity} даёт чужое вхождение домена форм, а названных случаев "
                    f"у него {len(cases)}: случай без записи — это поднятый молча потолок"
                )
                continue
            case = cases[0]
            text = (ROOT / window.source).read_text(encoding="utf-8")
            hits = [
                number
                for number in claim_occurrences(case.foreign_entity, text)
                if window.first <= number <= window.last
            ]
            if hits != [case.line]:
                problems.append(
                    f"названный случай {case.foreign_entity} строка {case.line} разошёлся с "
                    f"деревом: окно {window.first}–{window.last} даёт {hits}"
                )
            if not case.basis or not BASIS_DATE_RE.search(case.basis):
                problems.append(f"случай {case.foreign_entity} назван без датированного основания")
    assert not problems, "счётчики чужих вхождений разошлись с деревом: " + "; ".join(problems)

    assert foreign_records >= MIN_WINDOW_FORM_FOREIGN_RECORDS, (
        f"записей с чужим вхождением домена форм {foreign_records}, ожидалось не меньше "
        f"{MIN_WINDOW_FORM_FOREIGN_RECORDS}: единичное значение потолка держится двумя "
        "названными случаями, а не молчанием"
    )
    worst_form = max(fact.foreign_form for fact in facts.values() if fact is not None)
    assert worst_form == MAX_WINDOW_FORM_FOREIGN_OCCURRENCES, (
        f"худшее окно домена накрывает {worst_form} чужих вхождения домена форм, а потолок "
        f"{MAX_WINDOW_FORM_FOREIGN_OCCURRENCES}: потолок выше замера — подъём требует замера и "
        "названного случая"
    )
    worst_protocol = max(fact.foreign_protocol for fact in facts.values() if fact is not None)
    assert worst_protocol == MAX_WINDOW_FOREIGN_OCCURRENCES, (
        f"худшее окно домена накрывает {worst_protocol} чужих вхождений протокольных пар, а потолок "
        f"{MAX_WINDOW_FOREIGN_OCCURRENCES}: нулевой потолок держится замером, а не молчанием"
    )
    zeros = [fact for fact in facts.values() if fact is not None and fact.foreign_form == 0]
    assert len(zeros) >= MIN_WINDOW_FOREIGN_ZERO_RECORDS, (
        f"записей с нулевым форменным счётчиком {len(zeros)}, ожидалось не меньше "
        f"{MIN_WINDOW_FOREIGN_ZERO_RECORDS}: если чужое вхождение есть у каждой записи, "
        "потолок один неотличим от снятой проверки"
    )

    # Достижимость обоих потолков держится вызовами. Расширенное окно того же файла накрывает
    # и чужое вхождение протокольного домена, и три вхождения домена форм.
    base = window_of("locked_until")
    wide_form = window_domain_facts(
        ClaimWindow(base.entity, base.source, 240, 319, base.declared, ""),
        pairs,
        domains,
        named,
        verdicts,
    )
    assert wide_form is not None, "расширенное окно форменного домена не посчиталось"
    assert wide_form.foreign_form > MAX_WINDOW_FORM_FOREIGN_OCCURRENCES, (
        f"потолок чужих вхождений домена форм не достижим: окно 240–319 дало "
        f"{wide_form.foreign_form}"
    )
    matrix = window_of("TIER_CEREMONY")
    wide_protocol = window_domain_facts(
        ClaimWindow(matrix.entity, matrix.source, 100, 900, matrix.declared, ""),
        pairs,
        domains,
        named,
        verdicts,
    )
    assert wide_protocol is not None, "расширенное окно матрицы не посчиталось"
    assert wide_protocol.foreign_protocol > MAX_WINDOW_FOREIGN_OCCURRENCES, (
        f"протокольный потолок нуля не достижим через новые счётчики: окно 100–900 дало "
        f"{wide_protocol.foreign_protocol} — значит, протокольное ведро пустое по построению"
    )
    assert wide_protocol.foreign_form > 0, (
        "расширенное окно матрицы не накрыло ни одной сущности домена форм: разделения двух "
        "счётчиков проверить нечем"
    )


def test_тринадцатый_слой_не_заводит_второго_обхода_а_порог_остаётся_в_одной_точке() -> None:
    """Слой отделён от чужих зон: ни новой грамматики, ни второго обхода, ни второго порога.

    * аналитическим функциям слоя запрещены чтение файлов, обход каталога и собственный шаблон;
    * пары слой берёт у `claim_pairs` и `line_claim_pairs`, «откуда» — у `line_forms`;
    * состав реестров притязаний этот срез **не** переснимает: `CLAIMS` и `LINE_CLAIMS` остались
      теми же, что их закрепили `ADR-066` и `ADR-071`;
    * порог остаётся значением заказчика и сравнивается по-прежнему в одной точке; три
      refusal-пробы (пара с пятью, шестью и семью вхождениями) держат саму границу;
    * живой класс ссылок по-прежнему ровно один.
    """
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    banned_calls = {"read_text", "walk", "scandir", "list" + "dir", "it" + "erdir", "glo" + "b"}
    analytic = {
        "window_pair_counts",
        "window_pair_domains",
        "window_named_spans",
        "window_pair_verdicts",
        "named_span_overlap",
    }
    by_name: dict[str, ast.FunctionDef] = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in analytic
    }
    assert (
        set(by_name) == analytic
    ), f"в носителе не найдены функции тринадцатого слоя: {sorted(analytic - set(by_name))}"
    for name, definition in by_name.items():
        banned = {
            inner.func.attr
            for inner in ast.walk(definition)
            if isinstance(inner, ast.Call)
            and isinstance(inner.func, ast.Attribute)
            and inner.func.attr in banned_calls
        }
        assert not banned, (
            f"функция {name} снова читает каталог или файл зоны напрямую: {sorted(banned)} — "
            "один обход `гейт_путей.zone_documents()` остаётся единственным"
        )
        compiled = [
            inner
            for inner in ast.walk(definition)
            if isinstance(inner, ast.Call)
            and isinstance(inner.func, ast.Attribute)
            and inner.func.attr == "compile"
        ]
        assert not compiled, f"{name} завела собственный шаблон: второй грамматики срез не заводил"

    called = {
        inner.func.id
        for inner in ast.walk(by_name["window_pair_counts"])
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
    }
    for required in ("claim_pairs", "line_claim_pairs"):
        assert required in called, (
            f"`window_pair_counts` больше не зовёт `{required}`: у домена перечня появился бы "
            "второй источник пар"
        )
    assert "line_forms" in {
        inner.func.id
        for inner in ast.walk(by_name["window_named_spans"])
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
    }, (
        "`window_named_spans` больше не зовёт `line_forms`: слой вывел бы собственное разрешение "
        "форм, а восьмой слой уже отвечает на вопрос «какой файл»"
    )
    counter = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "window_domain_facts"
    )
    called_by_counter = {
        inner.func.id
        for inner in ast.walk(counter)
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
    }
    for required in ("claim_occurrences", "named_span_overlap"):
        assert required in called_by_counter, (
            f"`window_domain_facts` больше не зовёт `{required}`: величины окна и счётчик "
            "пересечения перестали пересчитываться деревом"
        )

    for count, expected in ((5, False), (6, False), (7, True)):
        assert (
            above_threshold(count) is expected
        ), f"refusal-проба на паре с {count} вхождениями не сработала: граница порога поехала"

    assert len(CLAIMS) >= MIN_CLAIMS, (
        f"записей `CLAIMS` {len(CLAIMS)}, ожидалось не меньше {MIN_CLAIMS}: тринадцатый слой "
        "не имеет права переснимать состав реестра полных ссылок"
    )
    assert len(LINE_CLAIMS) >= MIN_LINE_CLAIM_RECORDS, (
        f"записей `LINE_CLAIMS` {len(LINE_CLAIMS)}, ожидалось не меньше "
        f"{MIN_LINE_CLAIM_RECORDS}: домен перечня расширяется **составом окон**, а не составом "
        "реестра притязаний"
    )
    live = _live_keys(suppression_rows())
    assert len(live) >= MIN_LIVE_ROWS, (
        "живой класс ссылок перестал быть единственным и ровно инвентаризуемым: строк "
        f"живой таблицы {len(live)}, ожидалось не меньше {MIN_LIVE_ROWS}: ни одно окно "
        "нового домена не стоит на адресе живого класса"
    )
    assert set(WINDOW_DOMAINS).isdisjoint(
        set(BLOCK_KINDS)
        | set(BLOCK_VERDICTS)
        | set(BLOCK_SIDES)
        | set(BLOCK_DISTANCE_WORDS)
        | set(RELATION_LINE_VERDICTS)
        | set(RELATION_SIDES)
        | set(RELATION_LINK_KINDS)
        | set(COINCIDENCE_VERDICTS)
        | set(COINCIDENCE_DIRECTIONS)
        | set(LONG_VERDICTS)
        | set(LONG_DIGIT_WORDS)
        | set(CLAIM_VERDICTS)
        | set(CONT_VERDICTS)
        | set(BARE_VERDICTS)
        | set(PARTIAL_VERDICTS)
        | set(PROSE_VERDICTS)
    ), "слова тринадцатого слоя пересекаются со словами прежних слоёв"
    assert set(WINDOW_PROBE_EXPECTS).isdisjoint(
        set(WINDOW_DOMAINS) | set(BLOCK_KINDS) | set(BLOCK_SIDES) | set(RELATION_SIDES)
    ), "слова проб тринадцатого слоя пересекаются с чужими словами"
    for token in FORBIDDEN_SCANS:
        assert token not in Path(__file__).read_text(
            encoding="utf-8"
        ), f"носитель гейта снова использует {token!r}"


def test_оформление_ADR_076_называет_домен_окна_границы_и_поправки() -> None:
    """Гейт тринадцатого слоя без оформления не принимается, а поправки обязаны остаться."""
    assert ADR_076.exists(), f"оформление гейта домена окон не найдено: {ADR_076}"
    text = ADR_076.read_text(encoding="utf-8")
    markers = [
        "CLAIM_WINDOWS",
        "ClaimWindow",
        "NAMED_OCCURRENCE_THRESHOLD",
        "above_threshold",
        "claim_pairs",
        "line_claim_pairs",
        "line_forms",
        "LINE_CLAIMS",
        "CLAIMS",
        "claim_occurrences",
        "window_pair_counts",
        "window_pair_domains",
        "window_named_spans",
        "window_pair_verdicts",
        "named_span_overlap",
        "window_domain_facts",
        "WindowDomainFacts",
        "WindowProbeForm",
        "WINDOW_PROBE_FORMS",
        "WindowForeignCase",
        "WINDOW_FOREIGN_CASES",
        "WINDOW_DOMAINS",
        "FLOOR_FORMS_076",
        "MIN_WINDOW_RECORDS",
        "MIN_WINDOW_NEW_DOMAIN_RECORDS",
        "MIN_WINDOW_DOMAINS",
        "MIN_WINDOW_FORM_SPAN_FREE_RECORDS",
        "MIN_WINDOW_COVERAGE_PERCENT",
        "MIN_WINDOW_OCCURRENCES_INSIDE_TOTAL",
        "MIN_WINDOW_FORM_FOREIGN_RECORDS",
        "MIN_WINDOW_FOREIGN_ZERO_RECORDS",
        "MIN_WINDOW_PAIRS_ABOVE_THRESHOLD_UNION",
        "MIN_WINDOW_FORM_PAIRS",
        "MIN_WINDOW_CLAIM_PAIRS",
        "MIN_WINDOW_PROBE_FORMS",
        "MAX_WINDOW_FORM_FOREIGN_OCCURRENCES",
        "MAX_WINDOW_FORM_SPAN_OVERLAP",
        "MAX_WINDOW_RECORDS_PER_PAIR",
        "MAX_WINDOW_NEW_DOMAIN_SOURCES",
        "MAX_WINDOW_WINDOW_SPANS",
        "MAX_WINDOW_OUTSIDE_TOTAL",
        "MIN_WINDOW_OCCURRENCES_INSIDE",
        "MIN_NAMED_PAIRS",
        "MIN_NAMED_SOURCES",
        "MIN_LINE_CLAIM_PAIRS_ABOVE_THRESHOLD",
        "MIN_MARKER_MENTIONS",
        "locked_until",
        "revoked_at",
        "TIER_ADMIN",
        "TIER_CEREMONY",
        "web_audit_outbox",
        "register_address_failure",
        "address_named_pairs",
        "1f659ffe-0968-44bd-8193-b119a51c03b3",
        "248c0fab-1e7a-41b0-a8bc-9d44ff641153",
        "FORBIDDEN_SCANS",
        "zone_documents()",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "ADR-067",
        "ADR-068",
        "ADR-069",
        "ADR-070",
        "ADR-071",
        "ADR-072",
        "ADR-073",
        "ADR-074",
        "ADR-075",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта домена окон называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и перечень отметок — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_076
        if text.count(f"{name} = {value}") == 0
    ]
    assert not no_number, (
        "оформление больше не называет границу её числом (таблица раздела 5): имя границы без "
        f"числа не отвечает на вопрос, где именно граница осела — {no_number}"
    )

    # Границы прежнего среза описаны в двух оформлениях сразу: число обязано совпадать с
    # константой в **обоих** документах, иначе правка одного документа прячет вторую копию числа.
    doc070 = ADR_070.read_text(encoding="utf-8")
    stale_shared = [
        f"{name} = {value}"
        for name, value in SHARED_FORMS_076
        if text.count(f"{name} = {value}") == 0 or doc070.count(f"{name} = {value}") == 0
    ]
    assert not stale_shared, (
        "граница прежнего среза названа числом только в одном из двух оформлений (`ADR-070` и "
        f"`ADR-076`): вторая копия числа коснеет, и расхождение не видно — {stale_shared}"
    )

    section = _floor_section(text)
    rows = [line for line in section.splitlines() if line.startswith("   |")]
    in_table = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_076
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_076), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-076`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_076)} — {in_table}"
    )

    carrier_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    for node in ast.walk(carrier_tree):
        if not isinstance(node, ast.AnnAssign) or node.value is None:
            continue
        if isinstance(node.target, ast.Name) and node.target.id == "FLOOR_FORMS_076":
            literals.extend(
                item.value
                for item in ast.walk(node.value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
    assert not literals, (
        "числовые формы границ тринадцатого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )

    for name, path, heading in (
        ("`ADR-070`", ADR_070, "## Поправка 1 к `ADR-070`"),
        ("`ADR-071`", ADR_071, "## Поправка 4 к `ADR-071`"),
    ):
        amended = path.read_text(encoding="utf-8")
        assert "ADR-076" in amended, (
            f"поправка к {name} больше не называет срез `ADR-076`: в ней остаётся текст, который "
            "закрепляет перечень окон за одним реестром притязаний и держит абсолютный пол "
            "внутри окна"
        )
        # Упоминание номера среза в таблице границ — не поправка: без заголовка и без ответа
        # заказчика поправка снимаемая, и прежнее значение перечня окна возвращается молча.
        assert heading in amended, (
            f"в {name} больше нет заголовка «{heading}»: поправка среза `ADR-076` перестала быть "
            "оформлением и её можно снять целиком"
        )
        block = amended[amended.index(heading) :]
        assert "1f659ffe-0968-44bd-8193-b119a51c03b3" in block, (
            f"поправка к {name} больше не называет ответ заказчика, расширивший домен перечня "
            "окон: без него расширение выглядит выбором агента"
        )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-076` занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-076`: следующий срез пришёл "
        "бы на занятый номер"
    )
    assert (
        "ADR-076-claim-window-domain-extension-and-window-boundary-rebasing-gate.md" in agents
    ), "запись реестра слотов `AGENTS.md` перестала называть файл оформления тринадцатого слоя"

    found = [
        f"{cls}:{match.group(0)}"
        for cls, grammar in list(NORMAL_GRAMMARS.items()) + list(LONG_GRAMMARS.items())
        for match in grammar.finditer(text)
    ]
    assert not found, (
        "собственное оформление гейта содержит формы грамматик зоны (тот же урок, что у `ADR-068`, "
        f"`ADR-071`, `ADR-072`, `ADR-073`, `ADR-074` и `ADR-075`): формы называются словами, а не "
        f"цитатами — {found[:6]}"
    )


# ────────── слой «содержимое названной строки» (`ADR-071`) ──────────

ADR_071: Final = ROOT / "docs" / "adr" / "ADR-071-resolved-form-line-content-claim-gate.md"

#: Классы форм, которые дерево разрешает в файл и в номер. Восьмой слой забирает **все** четыре
#: класса сразу: притязание «в названном номере лежит названная сущность» одинаково не
#: проверялось ни у прозаической формы (`ADR-068` п. 6.1), ни у голого имени (тот же пункт), ни у
#: частичного пути (`ADR-069` п. 6.4), ни у продолжения (`ADR-067` п. 6.4). Класс — свойство
#: дерева (его даёт тот разбор, который нашёл форму), а не мнение автора записи: запись о
#: прозаической форме, помеченная классом «голое имя», красит голову.
LINE_CLASS_PROSE: Final = "прозаическая"
LINE_CLASS_BARE: Final = "голое_имя"
LINE_CLASS_PARTIAL: Final = "частичный_путь"
LINE_CLASS_CONT: Final = "продолжение"
LINE_CLASSES: Final[tuple[str, ...]] = (
    LINE_CLASS_PROSE,
    LINE_CLASS_BARE,
    LINE_CLASS_PARTIAL,
    LINE_CLASS_CONT,
)

#: Вердикты притязания о содержимом — **те же три слова**, что у реестра полных ссылок
#: (`ADR-066`): `совпало` / `разошлось` / `имени_нет`. Второй набор слов о том же свойстве дерева
#: означал бы, что одно расхождение в одном носителе называется двумя словами; проверка П4 держит
#: равенство `LINE_CLAIM_VERDICTS` и `CLAIM_VERDICTS` и запрещает записям восьмого слоя вердикты
#: четырёх других слоёв (`разрешилась`, `один_файл`, `наследует`, `не_номер`).
LINE_CLAIM_VERDICTS: Final[tuple[str, ...]] = CLAIM_VERDICTS

#: Шумовые токены закрытой грамматики сущности (`is_entity_token`: в токене есть подчёркивание).
#: Одиночное подчёркивание — законный токен по грамматике, и в абзацах оформлений оно стоит как
#: имя заглушки. Как целое имя (`entity_pattern` с границей слова) его в файлах-мишенях нет,
#: поэтому вердикт у таких записей — `имени_нет` или `разошлось`. Это названный шум общего
#: определения сущности, а не новый класс: число записей держится потолком, а **определение
#: сущности остаётся одно** (`ADR-066` п. 5.1) — второго не заводится.
LINE_CLAIM_NOISE_TOKENS: Final[tuple[str, ...]] = ("_",)

#: Границы восьмого слоя — замер головы на дереве `71c62df` (`ADR-071` п. 2 и п. 3): 25
#: разрешённых форм, 20 из них называют хотя бы одну живущую в файле-мишени сущность, 41 запись
#: «форма + сущность», 38 расхождений, одно совпадение и два `имени_нет` (оба — шум `_`).
#: Число каждой границы сверяется таблицей раздела 5 оформления кортежем `FLOOR_FORMS_071`;
#: литературные числа в кортеже запрещены той же AST-пробой, что у `FLOOR_FORMS`,
#: `FLOOR_FORMS_067`, `FLOOR_FORMS_068`, `FLOOR_FORMS_069` и `FLOOR_FORMS_070`.
MIN_LINE_CLAIM_CLASSES: Final = 4
MIN_LINE_CLAIM_FORMS: Final = 24
MIN_LINE_CLAIM_SITES: Final = 19
MIN_LINE_CLAIM_RECORDS: Final = 40
MIN_LINE_CLAIM_DOCS: Final = 5
MIN_LINE_CLAIM_SOURCES: Final = 10
MIN_LINE_CLAIM_ENTITIES: Final = 26
MIN_LINE_CLAIM_CLASS_FORMS: Final = 3
MIN_LINE_CLAIM_CLASS_RECORDS: Final = 4
MIN_LINE_CLAIM_HOLDS: Final = 1
MIN_LINE_CLAIM_DRIFT: Final = 35
MIN_LINE_CLAIM_GONE: Final = 1
MIN_LINE_CLAIM_NEAR_MISS: Final = 2
MIN_LINE_CLAIM_NO_CLAIM_FORMS: Final = 4
MIN_LINE_CLAIM_NOISE_RECORDS: Final = 2
MAX_LINE_CLAIM_NOISE_TOKENS: Final = 4
MIN_LINE_CLAIM_PAIRS_ABOVE_THRESHOLD: Final = 3

FLOOR_FORMS_071: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_LINE_CLAIM_CLASSES", MIN_LINE_CLAIM_CLASSES),
    ("MIN_LINE_CLAIM_FORMS", MIN_LINE_CLAIM_FORMS),
    ("MIN_LINE_CLAIM_SITES", MIN_LINE_CLAIM_SITES),
    ("MIN_LINE_CLAIM_RECORDS", MIN_LINE_CLAIM_RECORDS),
    ("MIN_LINE_CLAIM_DOCS", MIN_LINE_CLAIM_DOCS),
    ("MIN_LINE_CLAIM_SOURCES", MIN_LINE_CLAIM_SOURCES),
    ("MIN_LINE_CLAIM_ENTITIES", MIN_LINE_CLAIM_ENTITIES),
    ("MIN_LINE_CLAIM_CLASS_FORMS", MIN_LINE_CLAIM_CLASS_FORMS),
    ("MIN_LINE_CLAIM_CLASS_RECORDS", MIN_LINE_CLAIM_CLASS_RECORDS),
    ("MIN_LINE_CLAIM_HOLDS", MIN_LINE_CLAIM_HOLDS),
    ("MIN_LINE_CLAIM_DRIFT", MIN_LINE_CLAIM_DRIFT),
    ("MIN_LINE_CLAIM_GONE", MIN_LINE_CLAIM_GONE),
    ("MIN_LINE_CLAIM_NEAR_MISS", MIN_LINE_CLAIM_NEAR_MISS),
    ("MIN_LINE_CLAIM_NO_CLAIM_FORMS", MIN_LINE_CLAIM_NO_CLAIM_FORMS),
    ("MIN_LINE_CLAIM_NOISE_RECORDS", MIN_LINE_CLAIM_NOISE_RECORDS),
    ("MAX_LINE_CLAIM_NOISE_TOKENS", MAX_LINE_CLAIM_NOISE_TOKENS),
    ("MIN_LINE_CLAIM_PAIRS_ABOVE_THRESHOLD", MIN_LINE_CLAIM_PAIRS_ABOVE_THRESHOLD),
)


class LineForm(NamedTuple):
    """Одна форма домена восьмого слоя: класс, место, начертание и разрешение дерева."""

    #: Класс формы — его даёт разбор, который нашёл форму (`LINE_CLASSES`).
    cls: str
    #: Имя документа зоны.
    doc: str
    #: Который по счёту в документе формы этого класса — тот же порядок сверху вниз, что у ключей
    #: `PROSE_FORMS`, `BARE_FORMS`, `PARTIAL_FORMS` и `CONTINUATIONS`.
    ordinal: int
    #: Начертание, которое нашёл разбор: `строки 187-195`, `users.py:430`, `:222`,
    #: `security/sessions.py:355`.
    raw: str
    #: Файл-мишень: у трёх классов его даёт дерево, у прозы — запись `PROSE_FORMS`, потому что
    #: путь абзацу не принадлежит: о каком файле говорит абзац, пишет автор.
    source: str
    #: Названные номера, диапазон или список — так, как их разобрал `_spans`.
    spans: tuple[tuple[int, int], ...]


def line_forms() -> dict[tuple[str, str, int], LineForm]:
    """Домен: формы четырёх классов, которые дерево разрешило в файл и в номер.

    Разрешение **пересчитывается**, а не переписывается из реестров: у прозы вердикт считает
    `prose_verdict`, у трёх остальных классов вердикт и путь несут сами разборы `scan_bare`,
    `scan_partial` и `scan_continuations`. Абзац форма получает от того же разбора, поэтому
    восьмой слой не заводит ни второго прохода по зоне, ни второго разбора абзацев, ни второго
    разрешения номера (`FORBIDDEN_SCANS` не ослаблен).
    """
    forms: dict[tuple[str, str, int], LineForm] = {}
    prose_sources = {(record.doc, record.ordinal): record for record in PROSE_FORMS}

    for prose in scan_prose():
        if prose.kind != PROSE_REF:
            continue
        record = prose_sources.get((prose.doc, prose.ordinal))
        if record is None or not record.source:
            continue
        if prose_verdict(record.source, prose.spec, prose.paragraph) != PROSE_RESOLVES:
            continue
        forms[(LINE_CLASS_PROSE, prose.doc, prose.ordinal)] = LineForm(
            cls=LINE_CLASS_PROSE,
            doc=prose.doc,
            ordinal=prose.ordinal,
            raw=prose.raw,
            source=record.source,
            spans=_spans(prose.spec),
        )

    for bare in scan_bare():
        if bare.verdict != BARE_ONE_FILE or not bare.source:
            continue
        forms[(LINE_CLASS_BARE, bare.doc, bare.ordinal)] = LineForm(
            cls=LINE_CLASS_BARE,
            doc=bare.doc,
            ordinal=bare.ordinal,
            raw=bare.raw,
            source=bare.source,
            spans=_spans(bare.spec),
        )

    for partial in scan_partial():
        if partial.verdict != BARE_ONE_FILE or not partial.source:
            continue
        forms[(LINE_CLASS_PARTIAL, partial.doc, partial.ordinal)] = LineForm(
            cls=LINE_CLASS_PARTIAL,
            doc=partial.doc,
            ordinal=partial.ordinal,
            raw=partial.raw,
            source=partial.source,
            spans=_spans(partial.spec),
        )

    for cont in scan_continuations():
        if cont.verdict != CONT_INHERITS or not cont.source:
            continue
        forms[(LINE_CLASS_CONT, cont.doc, cont.ordinal)] = LineForm(
            cls=LINE_CLASS_CONT,
            doc=cont.doc,
            ordinal=cont.ordinal,
            raw=cont.token,
            source=cont.source,
            spans=_spans(cont.token[1:]),
        )

    return forms


def occurrence_gap(entity: str, text: str, spans: tuple[tuple[int, int], ...]) -> int | None:
    """Насколько далеко ближайшее вхождение сущности от названных номеров.

    `0` — сущность стоит внутри названного диапазона, `None` — как целое имени её в файле нет,
    `n > 0` — ближайшее вхождение отделено от диапазона `n` номерами. Считает тот же
    `claim_occurrences` с границей слова, что и вердикт (`ADR-066` п. 5.1): второй грамматики
    вхождения в носителе нет.

    Расстояние меряет только **чувствительность** слоя: вердикт выбирает `claim_verdict`, а
    `occurrence_gap` ничего не решает. Проверка П2 держит их согласие на всём домене, иначе два
    счёта разъехались бы молча, и граница «один номер» перестала бы держаться.
    """
    claimed = {number for start, end in spans for number in range(start, end + 1)}
    if not claimed:
        raise ValueError("у формы домена обязан быть хотя бы один названный номер")
    occurrences = claim_occurrences(entity, text)
    if not occurrences:
        return None
    if any(number in claimed for number in occurrences):
        return 0
    return min(min(abs(occurrence - number) for number in claimed) for occurrence in occurrences)


class LineClaim(NamedTuple):
    """Одна запись закрытого реестра притязаний четырёх разрешённых классов (`ADR-071` п. 3)."""

    #: Класс формы — его пересчитывает дерево (разбор, нашедший форму), а не автор записи.
    cls: str
    #: Имя документа зоны.
    doc: str
    #: Начертание формы, которое нашёл разбор. Запись обязана совпасть с ним целиком:
    #: «уточнённая» автором форма красит голову.
    raw: str
    #: Который по счёту в документе формы этого класса.
    ordinal: int
    #: Сущность файла-мишени, названная тем же абзацем, — по закрытой грамматике `ADR-066`.
    entity: str
    #: `совпало` / `разошлось` / `имени_нет` — его пересчитывает дерево.
    verdict: str
    #: Чем названо расхождение: обязательно с датой для `разошлось` и `имени_нет` и запрещено у
    #: `совпало` (тот же приём, что у `ADR-067` и `ADR-069`).
    basis: str


#: Закрытый реестр притязаний о содержимом названного номера. Ключ — «класс + документ + который
#: по счёту» (та же тройка, что у ключей четырёх реестров форм), плюс сущность: абзац называет
#: несколько сущностей, и у каждой свой вердикт (`ADR-066` п. 5.1).
LINE_CLAIMS: Final[tuple[LineClaim, ...]] = (
    LineClaim(
        cls="прозаическая",
        doc="prod-accept-t106-auth-half.md",
        raw="строках 822",
        ordinal=1,
        entity="ADMIN_TIER == ROLE_ADMIN",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 72; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="прозаическая",
        doc="prod-accept-t106-auth-half.md",
        raw="строках 822",
        ordinal=1,
        entity="ROUTE_POLICY",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 217; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="прозаическая",
        doc="prod-accept-t106-auth-half.md",
        raw="строках 822",
        ordinal=1,
        entity="TIER_ADMIN",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 202; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="прозаическая",
        doc="prod-accept-t106-auth-half.md",
        raw="строках 822",
        ordinal=1,
        entity="assert CONSOLE_TIER == ROLE_VIEWER",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 68; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="прозаическая",
        doc="prod-deploy-t105-r7b-web.md",
        raw="строка 127",
        ordinal=1,
        entity="DENIAL_BODY",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 7; протокол развёртывания — снимок на дату прогона, а файл-мишень после него "
        "вырос",
    ),
    LineClaim(
        cls="прозаическая",
        doc="prod-deploy-t105-r7b-web.md",
        raw="строки 187-195",
        ordinal=3,
        entity="UNUSABLE_EXPLANATIONS",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 39; протокол развёртывания — снимок на дату прогона, а файл-мишень после "
        "него вырос",
    ),
    LineClaim(
        cls="прозаическая",
        doc="prod-deploy-t105-r7b-web.md",
        raw="строки 187-195",
        ordinal=3,
        entity="_resolve_link",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 47; протокол развёртывания — снимок на дату прогона, а файл-мишень после "
        "него вырос",
    ),
    LineClaim(
        cls="прозаическая",
        doc="prod-deploy-t105-r7b-web.md",
        raw="строки 187-195",
        ordinal=3,
        entity="ensure_invitation_secret",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 56; протокол развёртывания — снимок на дату прогона, а файл-мишень после "
        "него вырос",
    ),
    LineClaim(
        cls="прозаическая",
        doc="tls-edge.md",
        raw="строки 22–24",
        ordinal=2,
        entity="log_credentials",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 112; протокол TLS-периметра цитирует конфигурацию на дату прогона, набор "
        "директив после него правилась",
    ),
    LineClaim(
        cls="прозаическая",
        doc="tls-edge.md",
        raw="строки 22–24",
        ordinal=2,
        entity="max_header_size",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 1; протокол TLS-периметра цитирует конфигурацию на дату прогона, набор "
        "директив после него правилась",
    ),
    LineClaim(
        cls="прозаическая",
        doc="tls-edge.md",
        raw="строки 22–24",
        ordinal=2,
        entity="rate_limit",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 5; протокол TLS-периметра цитирует конфигурацию на дату прогона, набор "
        "директив после него правилась",
    ),
    LineClaim(
        cls="прозаическая",
        doc="tls-edge.md",
        raw="строки 22–24",
        ordinal=2,
        entity="read_header 10s",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 3; протокол TLS-периметра цитирует конфигурацию на дату прогона, набор "
        "директив после него правилась",
    ),
    LineClaim(
        cls="голое_имя",
        doc="ADR-064-document-test-path-reality-gate.md",
        raw="test_web_role_matrix.py:664",
        ordinal=1,
        entity="web_audit_outbox",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 389; оформление гейта путей цитирует замер своего среза, а тест допусков с "
        "той даты рос",
    ),
    LineClaim(
        cls="голое_имя",
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="config.py:219,220",
        ordinal=1,
        entity="_",
        verdict=CLAIM_NAME_GONE,
        basis="замер 2026-12-06: абзац называет токен `_`, как целое имя его в файле-мишени "
        "нет — шум широкой границы «абзац» при одном определении сущности",
    ),
    LineClaim(
        cls="голое_имя",
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="rate_limit.py:75–77",
        ordinal=5,
        entity="_",
        verdict=CLAIM_NAME_GONE,
        basis="замер 2026-12-06: абзац называет токен `_`, как целое имя его в файле-мишени "
        "нет — шум широкой границы «абзац» при одном определении сущности",
    ),
    LineClaim(
        cls="голое_имя",
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="rate_limit.py:75–77",
        ordinal=5,
        entity="ip_ban",
        verdict=CLAIM_HOLDS,
        basis="",
    ),
    LineClaim(
        cls="голое_имя",
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="users.py:430",
        ordinal=2,
        entity="_",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 295; оформление реестра притязаний цитирует замер своего среза, а "
        "файл-мишень после него менялся",
    ),
    LineClaim(
        cls="голое_имя",
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="users.py:430",
        ordinal=2,
        entity="archive_account",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 1; оформление реестра притязаний цитирует замер своего среза, а файл-мишень "
        "после него менялся",
    ),
    LineClaim(
        cls="голое_имя",
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="users.py:431",
        ordinal=4,
        entity="_",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 296; оформление реестра притязаний цитирует замер своего среза, а "
        "файл-мишень после него менялся",
    ),
    LineClaim(
        cls="голое_имя",
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="users.py:431",
        ordinal=4,
        entity="archive_account",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 2; оформление реестра притязаний цитирует замер своего среза, а файл-мишень "
        "после него менялся",
    ),
    LineClaim(
        cls="голое_имя",
        doc="prod-accept-t106-auth-half.md",
        raw="test_web_role_matrix.py:206",
        ordinal=2,
        entity="TIER_SESSION",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 9; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="голое_имя",
        doc="prod-accept-t106-auth-half.md",
        raw="test_web_role_matrix.py:206",
        ordinal=2,
        entity="revoked_at",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 542; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="голое_имя",
        doc="prod-accept-t106-auth-half.md",
        raw="test_web_role_matrix.py:664",
        ordinal=3,
        entity="test_чужой_объект_и_несуществующий_отвечают_одинаково",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 68; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="голое_имя",
        doc="prod-deploy-t112-first-account.md",
        raw="csrf.py:191",
        ordinal=1,
        entity="_request_origin",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 9; протокол первой учётной записи — снимок на дату прогона, код входа после "
        "него правилась",
    ),
    LineClaim(
        cls="голое_имя",
        doc="prod-deploy-t112-first-account.md",
        raw="csrf.py:191",
        ordinal=1,
        entity="forwarded_allow_ips",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 37; протокол первой учётной записи — снимок на дату прогона, код входа после "
        "него правилась",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="routes/login.py:235, 256",
        ordinal=6,
        entity="audit_log",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 211; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="routes/login.py:235, 256",
        ordinal=6,
        entity="ip_ban",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 3; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="routes/login.py:235, 256",
        ordinal=6,
        entity="locked_until",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 50; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="routes/login.py:235, 256",
        ordinal=6,
        entity="register_address_failure",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 6; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="routes/sessions.py:264",
        ordinal=4,
        entity="revoked_at",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 25; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="routes/sessions.py:326–329",
        ordinal=3,
        entity="revoked_at",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 27; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:344",
        ordinal=2,
        entity="expires_at",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 334; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:344",
        ordinal=2,
        entity="last_seen_at",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 92; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:344",
        ordinal=2,
        entity="token_hash",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 329; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:355",
        ordinal=1,
        entity="expires_at",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 345; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:355",
        ordinal=1,
        entity="last_seen_at",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 81; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:355",
        ordinal=1,
        entity="token_hash",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 340; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="продолжение",
        doc="prod-accept-t106-auth-half.md",
        raw=":222",
        ordinal=1,
        entity="ensure_same_origin",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 30; протокол приёмки — снимок на дату прогона, а файл-мишень после него "
        "менялся",
    ),
    LineClaim(
        cls="продолжение",
        doc="prod-deploy-t112-first-account.md",
        raw=":222",
        ordinal=1,
        entity="ensure_same_origin",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 30; протокол первой учётной записи — снимок на дату прогона, код входа после "
        "него правилась",
    ),
    LineClaim(
        cls="продолжение",
        doc="prod-deploy-t112-first-account.md",
        raw=":222",
        ordinal=2,
        entity="ensure_same_origin",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 30; протокол первой учётной записи — снимок на дату прогона, код входа после "
        "него правилась",
    ),
    LineClaim(
        cls="продолжение",
        doc="prod-deploy-t112-first-account.md",
        raw=":222",
        ordinal=2,
        entity="ip_ban",
        verdict=CLAIM_DRIFTED,
        basis="замер 2026-12-06: ближайшее вхождение смещено относительно названного диапазона "
        "на 10; протокол первой учётной записи — снимок на дату прогона, код входа после "
        "него правилась",
    ),
)


def line_paragraphs() -> dict[tuple[str, str, int], str]:
    """Абзац каждой формы домена — из того же разбора, что и сама форма.

    Второй проход по зоне не заведён: абзац приходит вместе с формой из `scan_prose`,
    `scan_bare`, `scan_partial` и `scan_continuations` (поле `paragraph` добавлено тем же срезом,
    что и этот слой, и прежние проверки читают те же разборы).
    """
    paragraphs: dict[tuple[str, str, int], str] = {}
    for prose in scan_prose():
        paragraphs[(LINE_CLASS_PROSE, prose.doc, prose.ordinal)] = prose.paragraph
    for bare in scan_bare():
        paragraphs[(LINE_CLASS_BARE, bare.doc, bare.ordinal)] = bare.paragraph
    for partial in scan_partial():
        paragraphs[(LINE_CLASS_PARTIAL, partial.doc, partial.ordinal)] = partial.paragraph
    for cont in scan_continuations():
        paragraphs[(LINE_CLASS_CONT, cont.doc, cont.ordinal)] = cont.paragraph
    return paragraphs


def line_claim_sites() -> dict[tuple[str, str, int], tuple[LineForm, tuple[str, ...]]]:
    """Формы домена, абзац которых называет хотя бы одну живущую в файле-мишени сущность.

    Притязанием считается форма, у которой хотя бы один грамматический токен абзаца
    (`paragraph_entities` с закрытой `is_entity_token`) встречается в файле-мишени — та же
    граница, что у `ADR-066` п. 6.9. Форма без такого токена записи не требует, и её число держит
    нижняя граница `MIN_LINE_CLAIM_NO_CLAIM_FORMS` (`line_claim_noise`).
    """
    cache: dict[str, str | None] = {}
    paragraphs = line_paragraphs()
    sites: dict[tuple[str, str, int], tuple[LineForm, tuple[str, ...]]] = {}
    for key, form in line_forms().items():
        text = _target_text(form.source, cache)
        if text is None:
            continue
        entities = tuple(entity for entity in paragraph_entities(paragraphs[key]) if entity in text)
        if entities:
            sites[key] = (form, entities)
    return sites


def line_claim_noise() -> list[LineForm]:
    """Формы домена без притязания: абзац называет только мёртвые токены или не называет ничего.

    Это названная граница слоя, а не находка: записи с такой формы не требуется, и новый абзац,
    который зовёт по имени, которого в файле нет, остался бы без записи. Число держится полом
    `MIN_LINE_CLAIM_NO_CLAIM_FORMS` — та же дыра, названная в `ADR-066` п. 6.9.
    """
    cache: dict[str, str | None] = {}
    sites = set(line_claim_sites())
    noise: list[LineForm] = []
    for key, form in line_forms().items():
        if key in sites or _target_text(form.source, cache) is None:
            continue
        noise.append(form)
    return noise


def line_claim_pairs() -> dict[tuple[str, str], int]:
    """Пары «сущность + файл-мишень» этого реестра с числом вхождений (пересчёт деревом).

    Домен заведён не ради окон, а ради названной границы: `ADR-070` закрепил перечень окон
    `CLAIM_WINDOWS` за парами реестра `CLAIMS` **значением заказчика** (ask
    `248c0fab-1e7a-41b0-a8bc-9d44ff641153`), и расширять состав перечня на второй домен агент не
    вправе. Число пар этого реестра, которые уже стоят сверх порога, печатает проверка П4 и
    держит нижняя граница `MIN_LINE_CLAIM_PAIRS_ABOVE_THRESHOLD`, а сам вопрос живёт в
    `docs/HANDOFF.md §4`.
    """
    forms = line_forms()
    cache: dict[str, str | None] = {}
    counts: dict[tuple[str, str], int] = {}
    for record in LINE_CLAIMS:
        form = forms.get((record.cls, record.doc, record.ordinal))
        if form is None:
            continue
        key = (record.entity, form.source)
        if key in counts:
            continue
        text = _target_text(form.source, cache)
        counts[key] = 0 if text is None else len(claim_occurrences(record.entity, text))
    return counts


def form_is_live(form: LineForm) -> bool:
    """Стоит ли форма домена на адресе **живого** класса ссылок зоны.

    Живой класс — таблица «Инвентаризация подавлений проверок» (`ADR-065` п. 3): единственный
    класс ссылок, чьё содержимое строки сверяется с кодом в обе стороны. Восьмой слой не имеет
    права заводить второй живой класс без решения заказчика, поэтому ни одна форма его домена не
    обязана стоять на адресе таблицы, а достижимость этого отношения держится отдельной пробой.
    """
    return (form.doc, form.raw) in _live_keys(suppression_rows())


def test_разрешённая_в_файл_форма_названа_притязанием_о_содержимом_строки() -> None:
    """Форма, которую дерево разрешило в файл и в номер, обязана быть притязанием о строке.

    Прежние семь слоёв отвечали на вопрос «куда указывает форма»: файл существует, номер внутри
    него, путь не двусмысленен, абзац объявлен снимком. На вопрос «а то ли в этом номере лежит»
    они не отвечали ни для одного из четырёх классов (`ADR-067` п. 6.4, `ADR-068` п. 6.1,
    `ADR-069` п. 6.4). Домен — все четыре класса сразу: выбор «один класс, остальные потом»
    оставил бы ровно ту же дыру у трёх классов, только с новым номером ADR.

    Класс формы **пересчитывает дерево**: его даёт тот разбор, который нашёл форму. Запись,
    помеченная классом чужого разбора, красит голову — иначе «уточнение» автора превращает
    прозаическую форму в голое имя и снимает с неё требование названной сущности.
    """
    forms = line_forms()
    sites = line_claim_sites()
    paragraphs = line_paragraphs()
    claimed: set[tuple[str, str, int, str]] = set()
    problems: list[str] = []

    for record in LINE_CLAIMS:
        key = (record.cls, record.doc, record.ordinal)
        if record.cls not in LINE_CLASSES:
            problems.append(f"класс записи вне закрытого перечня: {record.cls!r} — {record.doc}")
        form = forms.get(key)
        if form is None:
            problems.append(
                f"запись стоит не на разрешённой деревом форме: {key} → {record.entity}"
            )
        elif record.raw != form.raw:
            problems.append(
                f"{key}: реестр записал начертание {record.raw!r}, а разбор того же класса даёт "
                f"{form.raw!r} — «уточнённая» автором форма перестала быть найденной"
            )
        if record.verdict not in LINE_CLAIM_VERDICTS:
            problems.append(
                f"{key} → {record.entity}: вердикт {record.verdict!r} вне набора этого слоя"
            )
        if not is_entity_token(record.entity):
            problems.append(
                f"{key} → {record.entity}: сущность вне закрытой грамматики (`ADR-066` п. 5.1): "
                "второго определения сущности в носителе быть не может"
            )
        elif record.entity not in paragraph_entities(paragraphs[key]):
            problems.append(
                f"{key} → {record.entity}: сущность не названа абзацем этой формы — приписать "
                "файлу-мишени имя, которого в абзаце нет, автор записи не вправе"
            )
        dedup = (record.cls, record.doc, record.ordinal, record.entity)
        if dedup in claimed:
            problems.append(f"дубль записи: {key} → {record.entity}")
        claimed.add(dedup)

    missing = [
        f"{form.cls} {form.doc} {form.raw} ({form.ordinal}-я форма) → {entity}"
        for key, (form, entities) in sites.items()
        for entity in entities
        if (form.cls, form.doc, form.ordinal, entity) not in claimed
    ]

    classes = {form.cls for form in forms.values()}
    assert len(classes) >= MIN_LINE_CLAIM_CLASSES, (
        f"классов разрешённых форм {len(classes)} ({sorted(classes)}), ожидалось не меньше "
        f"{MIN_LINE_CLAIM_CLASSES}: домен восьмого слоя сузился до одного класса, а дыра "
        "«номера есть, содержимое не названо» остаётся у остальных"
    )
    assert len(forms) >= MIN_LINE_CLAIM_FORMS, (
        f"разрешённых в файл и в номер форм {len(forms)}, ожидалось не меньше "
        f"{MIN_LINE_CLAIM_FORMS}: классы форм пропали из зоны или перестали разрешаться — "
        "пустой реестр притязаний выглядел бы зелёным"
    )
    assert len(sites) >= MIN_LINE_CLAIM_SITES, (
        f"форм, абзац которых называет живущую в файле-мишени сущность, {len(sites)}, ожидалось "
        f"не меньше {MIN_LINE_CLAIM_SITES}: граница «что считать притязанием» осела молча"
    )
    assert (
        len(LINE_CLAIMS) >= MIN_LINE_CLAIM_RECORDS
    ), f"записей реестра {len(LINE_CLAIMS)}, ожидалось не меньше {MIN_LINE_CLAIM_RECORDS}"
    assert not problems, (
        "притязания о содержимом названной строки разошлись с деревом: " + "; ".join(problems[:12])
    )
    assert not missing, (
        "разрешённая в файл и в номер форма не названа притязанием о содержимом строки "
        f"({len(missing)} записей не хватает): " + "; ".join(missing[:12])
    )


def test_вердикт_притязания_о_строке_пересчитан_а_основание_названо_датой() -> None:
    """Вердикт и расстояние до вхождения считает дерево, и они не имеют права разъехаться.

    Второй счёт одного и того же свойства — дыра: `claim_verdict` отвечает за вердикт записи, а
    `occurrence_gap` измеряет **чувствительность** (насколько номеров промахнулся документ).
    Пока две функции стоят в носителе, проверка держит их согласие на всём домене:
    `None` ⟺ `имени_нет`, `0` ⟺ `совпало`.

    Достижимость границы «один номер» держится отдельными вызовами: расхождение, отделённое одним
    номером, обязано чиниться расширением названного диапазона ровно на один номер с каждой
    стороны, а совпавшая форма обязана расходиться от сдвига диапазона на несколько номеров. Без
    этого числа расстояния могли бы разойтись с разбором номеров, и запись осталась бы зелёной.

    Пустой набор названных номеров отвергается: без отказа форма без номера давала бы вердикт
    `разошлось` молча, и «дерево не нашло» неотличимо от «дерево не смотрело».
    """
    forms = line_forms()
    cache: dict[str, str | None] = {}
    problems: list[str] = []
    near_miss: list[str] = []
    shifted: list[str] = []

    for record in LINE_CLAIMS:
        key = (record.cls, record.doc, record.ordinal)
        form = forms.get(key)
        if form is None:
            continue  # лишняя запись уже названа первой проверкой
        text = _target_text(form.source, cache)
        if text is None:
            problems.append(f"{key} → {record.entity}: файл-мишень {form.source} не читается")
            continue
        actual = claim_verdict(record.entity, form.spans, text)
        gap = occurrence_gap(record.entity, text, form.spans)
        if actual != record.verdict:
            occurrences = ", ".join(
                str(number) for number in claim_occurrences(record.entity, text)[:12]
            )
            problems.append(
                f"{key} → {record.entity}: дерево даёт {actual!r}, реестр заявляет "
                f"{record.verdict!r}; вхождения сегодня: {occurrences}"
            )
        if (gap is None) != (record.verdict == CLAIM_NAME_GONE):
            problems.append(
                f"{key} → {record.entity}: расстояние {gap!r} и вердикт "
                f"{record.verdict!r} противоречат друг другу — два счёта разъехались"
            )
        if (gap == 0) != (record.verdict == CLAIM_HOLDS):
            problems.append(
                f"{key} → {record.entity}: расстояние {gap!r} и вердикт "
                f"{record.verdict!r} противоречат друг другу"
            )
        if record.verdict == CLAIM_HOLDS:
            if record.basis:
                problems.append(
                    f"{key} → {record.entity}: у совпавшей формы основание не нужно, а оно "
                    "заполнено — текст-заполнитель выглядит объяснением"
                )
            for shift in range(1, 5):
                moved = tuple((start + shift, end + shift) for start, end in form.spans)
                if claim_verdict(record.entity, moved, text) != CLAIM_HOLDS:
                    shifted.append(f"{key} → {record.entity} при сдвиге на {shift}")
                    break
            else:
                problems.append(
                    f"{key} → {record.entity}: сдвиг названного диапазона на один…четыре номера "
                    "не меняет вердикт — проверка не читает номер"
                )
        elif not record.basis or not BASIS_DATE_RE.search(record.basis):
            problems.append(
                f"{key} → {record.entity}: вердикт {record.verdict!r} обязан быть объяснён "
                "основанием с датой наблюдения"
            )
        if gap == 1:
            widened = tuple((start - 1, end + 1) for start, end in form.spans)
            if claim_verdict(record.entity, widened, text) != CLAIM_HOLDS:
                problems.append(
                    f"{key} → {record.entity}: расхождение в один номер не чинится расширением "
                    "диапазона на один номер — счёт расстояния не совпадает с разбором номеров"
                )
            near_miss.append(f"{key} → {record.entity}")

    try:
        occurrence_gap("ip_ban", "ip_ban стоит в тексте", ())
    except ValueError:
        pass
    else:
        problems.append(
            "пустой набор названных номеров не отвергнут: у формы без номера вердикт был бы "
            "«разошлось» молча, и «дерево не смотрело» неотлично от «дерево не нашло»"
        )

    assert len(near_miss) >= MIN_LINE_CLAIM_NEAR_MISS, (
        f"записей, отделённых от вхождения ровно одним номером, {len(near_miss)}, ожидалось не "
        f"меньше {MIN_LINE_CLAIM_NEAR_MISS}: граница чувствительности осела молча — без таких "
        "записей слой не различает «промах на один номер» и «промах на сотню»"
    )
    assert not problems, "притязания о содержимом строки не пересчитаны деревом: " + "; ".join(
        problems[:12]
    )


def test_числа_классов_и_граница_без_притязания_не_оседают_а_шум_назван_потолком() -> None:
    """Числа домена зафиксированы, а шум грамматики сущности назван, а не спрятан.

    Одиночное подчёркивание — законный токен закрытой грамматики (`is_entity_token` требует
    подчёркивание или латинскую связку), и в абзацах оформлений оно стоит как имя заглушки. Как
    целое имени (`entity_pattern` с границей слова) его в файлах-мишенях нет, поэтому вердикт
    такой записи — `имени_нет`. Записывать отдельную «грамматику шума» нельзя: определение
    сущности в носителе остаётся одно, а его шум держится потолком числа записей.

    Отдельно держится граница «притязания нет»: у форм, абзац которых называет только мёртвые
    токены, записи не требуется, и их число — нижняя граница. Без неё абзац, который зовёт по
    имени, которого в файле нет, проваливался бы в молчание (та же дыра, названная `ADR-066`
    п. 6.9).
    """
    forms = line_forms()
    noise_forms = line_claim_noise()
    by_class_forms: dict[str, int] = {}
    for form in forms.values():
        by_class_forms[form.cls] = by_class_forms.get(form.cls, 0) + 1
    by_class_records: dict[str, int] = {}
    for record in LINE_CLAIMS:
        by_class_records[record.cls] = by_class_records.get(record.cls, 0) + 1

    for cls in LINE_CLASSES:
        assert by_class_forms.get(cls, 0) >= MIN_LINE_CLAIM_CLASS_FORMS, (
            f"форм класса {cls!r} {by_class_forms.get(cls, 0)}, ожидалось не меньше "
            f"{MIN_LINE_CLAIM_CLASS_FORMS}: класс выпал из домена — при одном классе остальной "
            "остаток прежних оформлений пришлось бы снимать"
        )
        assert by_class_records.get(cls, 0) >= MIN_LINE_CLAIM_CLASS_RECORDS, (
            f"записей класса {cls!r} {by_class_records.get(cls, 0)}, ожидалось не меньше "
            f"{MIN_LINE_CLAIM_CLASS_RECORDS}"
        )

    documents = {record.doc for record in LINE_CLAIMS}
    sources = {form.source for form in forms.values()}
    entities = {record.entity for record in LINE_CLAIMS}
    verdicts = {record.verdict for record in LINE_CLAIMS}
    holds = [record for record in LINE_CLAIMS if record.verdict == CLAIM_HOLDS]
    drift = [record for record in LINE_CLAIMS if record.verdict == CLAIM_DRIFTED]
    gone = [record for record in LINE_CLAIMS if record.verdict == CLAIM_NAME_GONE]
    noise_records = [record for record in LINE_CLAIMS if record.entity in LINE_CLAIM_NOISE_TOKENS]

    assert len(documents) >= MIN_LINE_CLAIM_DOCS, (
        f"документов с притязаниями о строке {len(documents)}, ожидалось не меньше "
        f"{MIN_LINE_CLAIM_DOCS}: слой завис от одного оформления"
    )
    assert len(sources) >= MIN_LINE_CLAIM_SOURCES, (
        f"файлов-мишеней {len(sources)}, ожидалось не меньше {MIN_LINE_CLAIM_SOURCES}: множество "
        "мишеней сжалось — сверка одного файла не доказывает слой"
    )
    assert len(entities) >= MIN_LINE_CLAIM_ENTITIES, (
        f"разных сущностей в притязаниях {len(entities)}, ожидалось не меньше "
        f"{MIN_LINE_CLAIM_ENTITIES}"
    )
    assert len(verdicts) == len(LINE_CLAIM_VERDICTS), (
        f"на домене достижимы {len(verdicts)} вердикта из {len(LINE_CLAIM_VERDICTS)}: набор из "
        "трёх слов, один вердикт из которых невозможен, отличается от набора из двух словами в "
        "оформлении"
    )
    assert len(holds) >= MIN_LINE_CLAIM_HOLDS, (
        f"совпавших притязаний {len(holds)}, ожидалось не меньше {MIN_LINE_CLAIM_HOLDS}: без "
        "совпавшей записи слой не отличает «содержимое названо и совпало» от тотального расхождения"
    )
    assert (
        len(drift) >= MIN_LINE_CLAIM_DRIFT
    ), f"разошедшихся притязаний {len(drift)}, ожидалось не меньше {MIN_LINE_CLAIM_DRIFT}"
    assert len(gone) >= MIN_LINE_CLAIM_GONE, (
        f"притязаний с вердиктом «имени нет» {len(gone)}, ожидалось не меньше "
        f"{MIN_LINE_CLAIM_GONE}: вердикт обязан переживать переименование кода"
    )
    assert len(noise_forms) >= MIN_LINE_CLAIM_NO_CLAIM_FORMS, (
        f"форм домена без притязания {len(noise_forms)}, ожидалось не меньше "
        f"{MIN_LINE_CLAIM_NO_CLAIM_FORMS}: граница «что не является притязанием» осела молча"
    )
    assert len(noise_records) >= MIN_LINE_CLAIM_NOISE_RECORDS, (
        f"записей на шумовых токенах {len(noise_records)}, ожидалось не меньше "
        f"{MIN_LINE_CLAIM_NOISE_RECORDS}: шум закрытой грамматики исчез из реестра, и следующий "
        "токен-заглушка провалится в молчание"
    )
    assert len(noise_records) <= MAX_LINE_CLAIM_NOISE_TOKENS, (
        f"записей на шумовых токенах {len(noise_records)}, потолка {MAX_LINE_CLAIM_NOISE_TOKENS}: "
        f"шум закрытого перечня {list(LINE_CLAIM_NOISE_TOKENS)} обязан оставаться названным — "
        "второй грамматики сущности слой не заводит"
    )
    for token in LINE_CLAIM_NOISE_TOKENS:
        assert any(record.entity == token for record in LINE_CLAIMS), (
            f"шумовой токен {token!r} больше не стоит ни на одной записи: перечень шума стал бы "
            "декорацией, и записи шумового токена остались бы неназванными"
        )
        assert is_entity_token(token), (
            f"шумовой токен {token!r} не проходит закрытую грамматику сущности: перечень "
            "шума стал бы вторым определением сущности"
        )
    for record in noise_records:
        assert record.verdict != CLAIM_HOLDS, (
            f"запись на шумовом токене {record.entity!r} названа совпавшей: как целое имени его "
            "в файле-мишени нет"
        )


def test_притязание_о_строке_не_попадает_в_реестр_полных_ссылок_и_не_трогает_окна() -> None:
    """Восьмой слой не заводит ни второй грамматики, ни второго живого класса, ни второго порога.

    Контроли разделения:

    * ни одна форма домена не является полной ссылкой — иначе запись дублировала бы реестр
      `CLAIMS` (`ADR-066`) и один и тот же адрес обслуживали бы два реестра;
    * каждая форма домена уже стоит в одном из четырёх закрытых реестров форм
        (`PROSE_FORMS`, `BARE_FORMS`, `PARTIAL_FORMS`, `CONTINUATIONS`): новый слой не выводит
        новую грамматику и не заводит новый класс ссылок;
    * набор вердиктов этого слоя **равен** набору `ADR-066` — второго словаря о том же свойстве
        дерева в носителе нет;
    * живой класс ссылок (таблица подавлений) остаётся единственным: ни одна форма домена не
        стоит на его адресе, и это отношение проверяется отдельной пробой;
    * перечень окон `CLAIM_WINDOWS` остаётся за парами реестра `CLAIMS` по **значению заказчика**
        (ask `248c0fab-1e7a-41b0-a8bc-9d44ff641153`): восемь слой ничего в него не добавляет, а
        число пар этого домена, которые уже стоят сверх порога, печатается и держится нижней
        границей — вопрос остаётся в `docs/HANDOFF.md §4`, а не решается выбором агента.
    """
    forms = line_forms()
    live = _live_keys(suppression_rows())
    problems: list[str] = []

    problems.extend(
        f"форма {record.raw!r} читается полной ссылкой: запись дублирует адрес реестра `CLAIMS`"
        for record in LINE_CLAIMS
        if LINE_REF_RE.fullmatch(record.raw)
    )
    live_probe = next(iter(sorted(live)), None)
    assert live_probe is not None, "живой класс ссылок пуст: проба его адреса невозможна"
    probe_doc, probe_raw = live_probe
    assert LINE_REF_RE.fullmatch(probe_raw), (
        f"адрес живого класса {probe_raw!r} не читается полной ссылкой: проба разделения "
        "невыполнима"
    )

    registry_keys: dict[str, set[tuple[str, int]]] = {
        LINE_CLASS_PROSE: {(record.doc, record.ordinal) for record in PROSE_FORMS},
        LINE_CLASS_BARE: {(record.doc, record.ordinal) for record in BARE_FORMS},
        LINE_CLASS_PARTIAL: {(record.doc, record.ordinal) for record in PARTIAL_FORMS},
        LINE_CLASS_CONT: {(record.doc, record.ordinal) for record in CONTINUATIONS},
    }
    for form in forms.values():
        named = registry_keys[form.cls]
        key = (form.doc, form.ordinal)
        if key not in named:
            problems.append(
                f"форма {form.cls} {form.doc} #{form.ordinal} не стоит в закрытом реестре форм "
                "своего класса: восьмой слой вывел новую грамматику или новый класс ссылок"
            )

    overlap = {(claim.doc, claim.ref_raw, claim.entity) for claim in CLAIMS} & {
        (record.doc, record.raw, record.entity) for record in LINE_CLAIMS
    }
    if overlap:
        problems.append(
            "притязания восьмого слоя совпали с адресами реестра полных ссылок: "
            + "; ".join(f"{doc} {raw} → {entity}" for doc, raw, entity in sorted(overlap)[:6])
        )

    on_live = [form for form in forms.values() if form_is_live(form)]
    if on_live:
        problems.append(
            f"формы домена стоят на адресах живого класса ({len(on_live)}): второй живой класс "
            "ссылок заведён без решения заказчика"
        )
    probe_form = LineForm(
        cls=LINE_CLASS_BARE,
        doc=probe_doc,
        ordinal=1,
        raw=probe_raw,
        source="packages/common/ids.py",
        spans=((1, 1),),
    )
    assert form_is_live(probe_form), (
        "подставная форма на адресе живого класса не опознана как живая: контроль живого класса "
        "не держится"
    )

    if LINE_CLAIM_VERDICTS != CLAIM_VERDICTS:
        problems.append(
            f"набор вердиктов этого слоя {list(LINE_CLAIM_VERDICTS)} не равен набору `ADR-066` "
            f"{list(CLAIM_VERDICTS)}: одно свойство дерева называется двумя словарями"
        )

    window_keys = {(window.entity, window.source) for window in CLAIM_WINDOWS}
    if not window_keys <= set(window_pair_counts()):
        problems.append(
            "перечень окон `CLAIM_WINDOWS` стоит вне пар объединения `CLAIMS` и "
            "`LINE_CLAIMS`: состав перечня определён значениями заказчика и расширяться "
            "выбором агента не может"
        )
    problems.extend(customer_windows_intact())
    above = {pair: count for pair, count in line_claim_pairs().items() if above_threshold(count)}
    assert len(above) >= MIN_LINE_CLAIM_PAIRS_ABOVE_THRESHOLD, (
        f"пар этого домена сверх порога {len(above)}, ожидалось не меньше "
        f"{MIN_LINE_CLAIM_PAIRS_ABOVE_THRESHOLD}: вопрос о перечне окон для восьмого слоя обязан "
        "оставаться измеренным"
    )
    uncovered = sorted(pair for pair in above if pair not in window_keys)
    assert not problems, (
        "восьмой слой залез в чужую зону или перестал быть отделённым: "
        + "; ".join(problems[:10])
        + f"; пары этого домена сверх порога без окна: {uncovered}"
    )


def test_оформление_ADR_071_называет_домен_границы_и_поправки() -> None:
    """Гейт восьмого слоя без оформления не принимается, а снятый остаток обязан быть назван."""
    assert ADR_071.exists(), f"оформление гейта притязаний о строке не найдено: {ADR_071}"
    text = ADR_071.read_text(encoding="utf-8")
    markers = [
        "LINE_CLASSES",
        "LINE_CLASS_PROSE",
        "LINE_CLASS_BARE",
        "LINE_CLASS_PARTIAL",
        "LINE_CLASS_CONT",
        "LineForm",
        "line_forms",
        "LineClaim",
        "LINE_CLAIMS",
        "line_claim_sites",
        "line_claim_noise",
        "line_claim_pairs",
        "occurrence_gap",
        "paragraph_entities",
        "is_entity_token",
        "entity_pattern",
        "claim_verdict",
        "claim_occurrences",
        "LINE_CLAIM_VERDICTS",
        "LINE_CLAIM_NOISE_TOKENS",
        "CLAIM_HOLDS",
        "CLAIM_DRIFTED",
        "CLAIM_NAME_GONE",
        "PROSE_RESOLVES",
        "BARE_ONE_FILE",
        "CONT_INHERITS",
        "PROSE_FORMS",
        "BARE_FORMS",
        "PARTIAL_FORMS",
        "CONTINUATIONS",
        "line_paragraphs",
        "form_is_live",
        "248c0fab",
        "FLOOR_FORMS_071",
        "MIN_MARKER_MENTIONS",
        "MIN_LINE_CLAIM_CLASSES",
        "MIN_LINE_CLAIM_FORMS",
        "MIN_LINE_CLAIM_SITES",
        "MIN_LINE_CLAIM_RECORDS",
        "MIN_LINE_CLAIM_DOCS",
        "MIN_LINE_CLAIM_SOURCES",
        "MIN_LINE_CLAIM_ENTITIES",
        "MIN_LINE_CLAIM_CLASS_FORMS",
        "MIN_LINE_CLAIM_CLASS_RECORDS",
        "MIN_LINE_CLAIM_HOLDS",
        "MIN_LINE_CLAIM_DRIFT",
        "MIN_LINE_CLAIM_GONE",
        "MIN_LINE_CLAIM_NEAR_MISS",
        "MIN_LINE_CLAIM_NO_CLAIM_FORMS",
        "MIN_LINE_CLAIM_NOISE_RECORDS",
        "MAX_LINE_CLAIM_NOISE_TOKENS",
        "MIN_LINE_CLAIM_PAIRS_ABOVE_THRESHOLD",
        "CLAIMS",
        "CLAIM_WINDOWS",
        "above_threshold",
        "zone_documents()",
        "FORBIDDEN_SCANS",
        "BASIS_DATE_RE",
        "ip_ban",
        "TIER_ADMIN",
        "locked_until",
        "revoked_at",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "ADR-067",
        "ADR-068",
        "ADR-069",
        "ADR-070",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта притязаний о строке называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и текст раздела — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_071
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
        for name, value in FLOOR_FORMS_071
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_071), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-071`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_071)} — {in_table}"
    )

    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.AnnAssign) or node.value is None:
            continue
        if isinstance(node.target, ast.Name) and node.target.id == "FLOOR_FORMS_071":
            literals.extend(
                item.value
                for item in ast.walk(node.value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
    assert not literals, (
        "числовые формы границ восьмого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )

    for name, path in (
        ("`ADR-067`", ADR_067),
        ("`ADR-068`", ADR_068),
        ("`ADR-069`", ADR_069),
    ):
        amended = path.read_text(encoding="utf-8")
        assert "ADR-071" in amended, (
            f"поправка к {name} больше не называет срез `ADR-071`: в ней остаётся текст, "
            "который объявляет содержимое названной строки «вне гейта»"
        )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-071` занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-071`: следующий срез "
        "пришлёт на занятый номер"
    )
    assert "ADR-071-resolved-form-line-content-claim-gate.md" in agents, (
        "запись реестра слотов `AGENTS.md` перестала называть файл оформления восьмого слоя: "
        "по записи читатель узнаёт, кем занят номер"
    )


# ──────────────────────────────────────────────────────────────────────────────
# Девятый слой того же носителя и той же зоны: чужой файл того же абзаца,
# который покрывает тот же номер. Основание — `ADR-067` п. 6.3 и `ADR-071`
# п. 6.2, заменённые поправками 2; оформление — `ADR-072`.
# ──────────────────────────────────────────────────────────────────────────────

ADR_072: Final = ROOT / "docs" / "adr" / "ADR-072-paragraph-coincidence-registry-gate.md"

#: Чем дерево описывает отношение формы к чужой полной ссылке того же абзаца (`ADR-072` п. 3.1).
#: Слов два, а не три: номер либо лежит внутри названного абзацем файла, либо нет. Слова
#: `вне_диапазона` здесь нет намеренно — у чужого файла нет «своего диапазона», есть длина, и
#: она уже прочитана словом `не_покрывает`. Второй словарь о том же свойстве дерева, что у
#: прежних восьми слоёв, запрещён проверкой П4: набор слов этого слоя не пересекается с
#: наборами вердиктов прежних слоёв.
COINCIDENCE_COVERS: Final = "покрывает"
COINCIDENCE_OUTSIDE: Final = "не_покрывает"
COINCIDENCE_VERDICTS: Final[tuple[str, ...]] = (COINCIDENCE_COVERS, COINCIDENCE_OUTSIDE)

#: Направление чужой ссылки относительно формы (`ADR-072` п. 3.2): до неё или после. Выбор
#: направления — не косметика: продолжение получает путь от **предшествующей** ссылки, поэтому
#: чужая ссылка после формы опаснее — читатель приписывает номер ей, а правило отвечает ей
#: предшественницей. Слово обязано стоять в основании записи и совпасть с тем, что считает
#: дерево по смещению формы внутри абзаца.
COINCIDENCE_BEFORE: Final = "до формы"
COINCIDENCE_AFTER: Final = "после формы"
COINCIDENCE_DIRECTIONS: Final[tuple[str, ...]] = (COINCIDENCE_BEFORE, COINCIDENCE_AFTER)

#: Потолок «близкой» пары (`ADR-072` п. 5). Замер головы по семи совпадениям: |зазор| = 40, 220,
#: 230, 270, 439, 458 и 922 знака. 250 стоят между третьим и четвёртым значениями замера, а не
#: «круглым числом»: ниже потолка пара обязана быть названа в основании записью, а подъём потолка
#: без нового замера переклассифицирует две пары и красит голову — тот же приём, что
#: `MAX_INHERIT_GAP_CHARS` у `ADR-067`, только для другой меры.
MAX_COINCIDENCE_NEAR_CHARS: Final = 250

#: Границы девятого слоя (`ADR-072` п. 5) — по замеру головы среза: 8 пар «разрешённая форма +
#: чужая полная ссылка того же абзаца», из них 7 покрывающих и 1 не покрывающая; 7 записей
#: реестра в 3 документах, 5 файлов-мишеней и 4 чужих файла; задеты **все четыре** класса форм;
#: близких пар — 3, дальних — 4; до формы чужие ссылки стоят 3 раза, после — 4; правило
#: «ближайшая предшествующая ссылка» расходится с правилом «самая ранняя предшествующая» ровно на
#: одном продолжении (замер: там файл-мишень была бы `apps/web/security/rate_limit.py`).
MIN_COINCIDENCE_CLASSES: Final = 4
MIN_COINCIDENCE_FORMS: Final = 6
MIN_COINCIDENCE_RECORDS: Final = 6
MIN_COINCIDENCE_DOCS: Final = 2
MIN_COINCIDENCE_SOURCES: Final = 3
MIN_COINCIDENCE_CANDIDATES: Final = 3
MIN_COINCIDENCE_PAIRS: Final = 7
MIN_COINCIDENCE_NOT_COVERING: Final = 1
MIN_COINCIDENCE_NEAR_PAIRS: Final = 2
MIN_COINCIDENCE_FAR_PAIRS: Final = 3
MIN_COINCIDENCE_BEFORE_FORM: Final = 2
MIN_COINCIDENCE_AFTER_FORM: Final = 3
MIN_COINCIDENCE_RULE_DIFFERS: Final = 1
MAX_COINCIDENCE_PER_FORM: Final = 2

#: Числовые формы границ девятого слоя — по тому же приёму, что `FLOOR_FORMS` (`ADR-066`),
#: `FLOOR_FORMS_067`, `FLOOR_FORMS_068`, `FLOOR_FORMS_069`, `FLOOR_FORMS_070` и
#: `FLOOR_FORMS_071`: литералы в кортеже запрещены AST-пробой, а число каждой границы обязано
#: стоять в строке таблицы границ раздела 5 оформления.
FLOOR_FORMS_072: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_COINCIDENCE_CLASSES", MIN_COINCIDENCE_CLASSES),
    ("MIN_COINCIDENCE_FORMS", MIN_COINCIDENCE_FORMS),
    ("MIN_COINCIDENCE_RECORDS", MIN_COINCIDENCE_RECORDS),
    ("MIN_COINCIDENCE_DOCS", MIN_COINCIDENCE_DOCS),
    ("MIN_COINCIDENCE_SOURCES", MIN_COINCIDENCE_SOURCES),
    ("MIN_COINCIDENCE_CANDIDATES", MIN_COINCIDENCE_CANDIDATES),
    ("MIN_COINCIDENCE_PAIRS", MIN_COINCIDENCE_PAIRS),
    ("MIN_COINCIDENCE_NOT_COVERING", MIN_COINCIDENCE_NOT_COVERING),
    ("MIN_COINCIDENCE_NEAR_PAIRS", MIN_COINCIDENCE_NEAR_PAIRS),
    ("MIN_COINCIDENCE_FAR_PAIRS", MIN_COINCIDENCE_FAR_PAIRS),
    ("MIN_COINCIDENCE_BEFORE_FORM", MIN_COINCIDENCE_BEFORE_FORM),
    ("MIN_COINCIDENCE_AFTER_FORM", MIN_COINCIDENCE_AFTER_FORM),
    ("MIN_COINCIDENCE_RULE_DIFFERS", MIN_COINCIDENCE_RULE_DIFFERS),
    ("MAX_COINCIDENCE_PER_FORM", MAX_COINCIDENCE_PER_FORM),
    ("MAX_COINCIDENCE_NEAR_CHARS", MAX_COINCIDENCE_NEAR_CHARS),
    ("MIN_MARKER_MENTIONS", MIN_MARKER_MENTIONS),
)


class Coincidence(NamedTuple):
    """Одна запись закрытого реестра совпадений (`ADR-072` п. 4).

    Ключ — «класс + документ + который по счёту» (та же тройка, что у ключей четырёх реестров
    форм) плюс чужой путь. Класс, начертание, файл-мишень, вердикт покрытия, зазор и направление
    пересчитывает дерево: у автора записи нет ни одного из этих полей, есть только название чужого
    файла и объяснение.
    """

    #: Класс формы — его пересчитывает разбор, который нашёл форму (`LINE_CLASSES`).
    cls: str
    #: Имя документа зоны.
    doc: str
    #: Начертание формы, которое нашёл разбор: «уточнённая» автором форма красит голову.
    raw: str
    #: Который по счёту в документе формы этого класса.
    ordinal: int
    #: Чужой путь, названный тем же абзацем полной ссылкой. Запись обязана остаться на нём: если
    #: абзац потерял эту ссылку, файл исчез с диска или номер перестал в него попадать, запись
    #: краснеет, а не подстраивается молча.
    candidate: str
    #: Чем названо совпадение: дата замера, чем выбран файл-мишень и каким словом названо
    #: направление чужой ссылки относительно формы. Основание обязательно у каждой записи.
    basis: str


#: Закрытый реестр совпадений. Запись требуется **каждой** покрывающей паре: новая полная ссылка,
#: попавшая в абзац с чужой формой, красит CI до тех пор, пока совпадение не названо.
COINCIDENCES: Final[tuple[Coincidence, ...]] = (
    Coincidence(
        cls="голое_имя",
        doc="prod-deploy-t112-first-account.md",
        raw="csrf.py:191",
        ordinal=1,
        candidate="apps/web/main.py",
        basis="замер 2026-12-06: файл-мишень дало дерево: голое имя носит один файл (`ADR-068` п. 3.2, `paths_named`), а чужой путь — полная ссылка того же абзаца после формы, её файл покрывает тот же номер (apps/web/main.py: протокол развёртывания — снимок на дату прогона, а файл-мишень после прогона менялся)",
    ),
    Coincidence(
        cls="продолжение",
        doc="prod-accept-t106-auth-half.md",
        raw=":222",
        ordinal=1,
        candidate="apps/web/security/rate_limit.py",
        basis="замер 2026-12-06: путь унаследован от ближайшей предшествующей полной ссылки абзаца (`ADR-067` п. 2.2), а чужой путь — полная ссылка того же абзаца до формы, её файл покрывает тот же номер (apps/web/security/rate_limit.py: протокол — снимок на дату прогона, а файл-мишень после прогона менялся; при правиле «самая ранняя предшествующая ссылка» файл-мишень была бы другой)",
    ),
    Coincidence(
        cls="продолжение",
        doc="prod-deploy-t112-first-account.md",
        raw=":222",
        ordinal=2,
        candidate="apps/web/security/rate_limit.py",
        basis="замер 2026-12-06: путь унаследован от ближайшей предшествующей полной ссылки абзаца (`ADR-067` п. 2.2), а чужой путь — полная ссылка того же абзаца после формы, её файл покрывает тот же номер (apps/web/security/rate_limit.py: протокол — снимок на дату прогона, а файл-мишень после прогона менялся)",
    ),
    Coincidence(
        cls="прозаическая",
        doc="prod-deploy-t105-r7b-web.md",
        raw="строка 127",
        ordinal=1,
        candidate="tests/integration/test_web_role_matrix.py",
        basis="замер 2026-12-06: файл-мишень названа записью `PROSE_FORMS`: разрешение прозы пишет путь автор (`ADR-068` п. 2.4), а чужой путь — полная ссылка того же абзаца до формы, её файл покрывает тот же номер (tests/integration/test_web_role_matrix.py: протокол развёртывания — снимок на дату прогона, а файл-мишень после прогона менялся; при правиле «самая ранняя предшествующая ссылка» файл-мишень была бы другой)",
    ),
    Coincidence(
        cls="прозаическая",
        doc="prod-deploy-t105-r7b-web.md",
        raw="строки 187-195",
        ordinal=3,
        candidate="tests/integration/test_web_role_matrix.py",
        basis="замер 2026-12-06: файл-мишень названа записью `PROSE_FORMS`: разрешение прозы пишет путь автор (`ADR-068` п. 2.4), а чужой путь — полная ссылка того же абзаца до формы, её файл покрывает тот же номер (tests/integration/test_web_role_matrix.py: протокол развёртывания — снимок на дату прогона, а файл-мишень после прогона менялся; при правиле «самая ранняя предшествующая ссылка» файл-мишень была бы другой)",
    ),
    Coincidence(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:355",
        ordinal=1,
        candidate="apps/web/routes/sessions.py",
        basis="замер 2026-12-06: файл-мишень дал однозначный хвост пути (`ADR-069` п. 2.3, `partial_candidates`), а чужой путь — полная ссылка того же абзаца после формы, её файл покрывает тот же номер (apps/web/routes/sessions.py: протокол приёмки — снимок на дату прогона, а файл-мишень после прогона менялся)",
    ),
    Coincidence(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:344",
        ordinal=2,
        candidate="apps/web/routes/sessions.py",
        basis="замер 2026-12-06: файл-мишень дал однозначный хвост пути (`ADR-069` п. 2.3, `partial_candidates`), а чужой путь — полная ссылка того же абзаца после формы, её файл покрывает тот же номер (apps/web/routes/sessions.py: протокол приёмки — снимок на дату прогона, а файл-мишень после прогона менялся)",
    ),
)


def line_offsets() -> dict[tuple[str, str, int], int]:
    """Смещение каждой формы домена внутри её абзаца — из того же разбора, что и сама форма.

    Второй проход по зоне не заведён: поле `paragraph_offset` несут четыре находки
    (`FoundProse`, `FoundBare`, `FoundPartial`, `FoundForm`), его отдаёт `match.start()` внутри
    того же цикла, который нашёл форму.
    """
    positions: dict[tuple[str, str, int], int] = {}
    for prose in scan_prose():
        positions[(LINE_CLASS_PROSE, prose.doc, prose.ordinal)] = prose.paragraph_offset
    for bare in scan_bare():
        positions[(LINE_CLASS_BARE, bare.doc, bare.ordinal)] = bare.paragraph_offset
    for partial in scan_partial():
        positions[(LINE_CLASS_PARTIAL, partial.doc, partial.ordinal)] = partial.paragraph_offset
    for cont in scan_continuations():
        positions[(LINE_CLASS_CONT, cont.doc, cont.ordinal)] = cont.paragraph_offset
    return positions


def paragraph_targets(paragraph: str, own: str) -> tuple[tuple[str, int], ...]:
    """Чужие полные ссылки абзаца: путь и позиция первого упоминания — по порядку в абзаце.

    Грамматика — `LINE_REF_RE`, та же, что у первого слоя: девятому слою нужен путь, **названный
    текстом**, а не шестая грамматика пути. Пути, которых нет на диске, кандидатом не считаются:
    у файла, которого нет, нет и длины, а факт отсутствия держит гейт путей (`ADR-064`, закрытый
    реестр `DECLARED_ABSENT`) — это названная граница слоя, а не находка.
    """
    found: dict[str, int] = {}
    for match in LINE_REF_RE.finditer(paragraph):
        path = match.group(0).split(":", 1)[0]
        if path == own or target_line_count(path) is None:
            continue
        found.setdefault(path, match.start())
    return tuple(sorted(found.items(), key=lambda item: item[1]))


def preceding_targets(paragraph: str, offset: int) -> tuple[str | None, str | None]:
    """Ближайшая предшествующая полная ссылка и самая ранняя предшествующая.

    Две цели, а не одна: `ADR-067` п. 2.2 выбрал ближайшую, и замер этого среза показывает, что
    на одном продолжении «самая ранняя» дала бы **другой** файл-мишень. Именно расхождение двух
    правил и есть измеренная чувствительность выбора: исчезнет оно — покраснеет
    `MIN_COINCIDENCE_RULE_DIFFERS`.
    """
    before = [
        match.group(0).split(":", 1)[0]
        for match in LINE_REF_RE.finditer(paragraph)
        if match.start() < offset
    ]
    if not before:
        return None, None
    return before[-1], before[0]


def candidate_verdict(spans: tuple[tuple[int, int], ...], candidate: str) -> str:
    """Покрывает / не покрывает: все названные номера лежат внутри файла-кандидата сегодня."""
    return (
        COINCIDENCE_COVERS
        if spec_is_inside(spans, target_line_count(candidate))
        else COINCIDENCE_OUTSIDE
    )


class CoincidenceFact(NamedTuple):
    """Пара «форма + чужая полная ссылка абзаца» и всё, что о ней знает дерево."""

    cls: str
    doc: str
    ordinal: int
    raw: str
    #: Файл-мишень, который дало разрешение формы.
    source: str
    #: Чужой путь того же абзаца.
    candidate: str
    candidate_lines: int | None
    #: `покрывает` / `не_покрывает` — выбирает дерево, а не автор записи.
    verdict: str
    #: Знак: позиция чужой ссылки минус смещение формы внутри абзаца.
    gap: int
    direction: str
    near: bool
    #: Ближайшая предшествующая ссылка абзаца и самая ранняя предшествующая — обе как пути.
    nearest_target: str | None
    earliest_target: str | None
    rule_differs: bool


def coincidence_facts() -> dict[tuple[str, str, int, str], CoincidenceFact]:
    """Все пары домена девятого слоя.

    Домен — те же 25 форм, что у восьмого слоя (`line_forms`): форма без пути, которую дерево
    разрешило в файл и в номер. Ни новой грамматики, ни нового класса ссылок, ни второго обхода
    каталога слой не заводит; он перечитывает абзац, уже сохранённый разбором, и спрашивает у
    дерева про чужие полные ссылки этого абзаца.
    """
    forms = line_forms()
    paragraphs = line_paragraphs()
    offsets = line_offsets()
    facts: dict[tuple[str, str, int, str], CoincidenceFact] = {}
    for key, form in forms.items():
        paragraph = paragraphs[key]
        offset = offsets[key]
        nearest, earliest = preceding_targets(paragraph, offset)
        for candidate, position in paragraph_targets(paragraph, form.source):
            gap = position - offset
            facts[(form.cls, form.doc, form.ordinal, candidate)] = CoincidenceFact(
                cls=form.cls,
                doc=form.doc,
                ordinal=form.ordinal,
                raw=form.raw,
                source=form.source,
                candidate=candidate,
                candidate_lines=target_line_count(candidate),
                verdict=candidate_verdict(form.spans, candidate),
                gap=gap,
                direction=COINCIDENCE_BEFORE if gap < 0 else COINCIDENCE_AFTER,
                near=abs(gap) <= MAX_COINCIDENCE_NEAR_CHARS,
                nearest_target=nearest,
                earliest_target=earliest,
                rule_differs=nearest is not None and earliest is not None and nearest != earliest,
            )
    return facts


def coincidence_counts(facts: dict[tuple[str, str, int, str], CoincidenceFact]) -> dict[str, int]:
    """Числа, которые держат границы девятого слоя: их пересчитывает дерево, а не оформление."""
    covering = [fact for fact in facts.values() if fact.verdict == COINCIDENCE_COVERS]
    per_form: dict[tuple[str, str, int], int] = {}
    for fact in covering:
        per_form[(fact.cls, fact.doc, fact.ordinal)] = (
            per_form.get((fact.cls, fact.doc, fact.ordinal), 0) + 1
        )
    return {
        "classes": len({fact.cls for fact in covering}),
        "forms": len(per_form),
        "records": len(COINCIDENCES),
        "docs": len({fact.doc for fact in covering}),
        "sources": len({fact.source for fact in covering}),
        "candidates": len({fact.candidate for fact in covering}),
        "pairs": len(facts),
        "not_covering": sum(1 for fact in facts.values() if fact.verdict == COINCIDENCE_OUTSIDE),
        "near": sum(1 for fact in covering if fact.near),
        "far": sum(1 for fact in covering if not fact.near),
        "before": sum(1 for fact in covering if fact.direction == COINCIDENCE_BEFORE),
        "after": sum(1 for fact in covering if fact.direction == COINCIDENCE_AFTER),
        "rule_differs": sum(1 for fact in covering if fact.rule_differs),
        "max_per_form": max(per_form.values(), default=0),
    }


def test_совпадение_номера_с_чужим_файлом_абзаца_названо_закрытым_реестром() -> None:
    """Форма без пути обязана назвать чужой файл абзаца, который тоже покрывает её номер.

    Восьмой слой спросил «то ли лежит в названном номере», но не спросил «о каком файле этот
    номер», когда абзац зовёт два файла. Дыра была названа дважды и прямо: `ADR-067` п. 6.3 —
    «совпадение "номер внутри чужого файла" — названная граница слоя», `ADR-071` п. 6.2 — та же
    формулировка про дальность наследования. Теперь такая пара обязана быть записью: молча
    «разрешилось и ладно» больше не проходит.

    Две стороны у контроля обе: новая покрывающая пара без записи красна, и запись, у которой
    абзац потерял чужую ссылку (или файл исчез, или номер перестал в него попадать), красна
    тоже. Реестр описывает состояние дерева, а не подстраивается под него.
    """
    facts = coincidence_facts()
    forms = line_forms()
    covering = {key: fact for key, fact in facts.items() if fact.verdict == COINCIDENCE_COVERS}
    problems: list[str] = []
    keys: set[tuple[str, str, int, str]] = set()

    for record in COINCIDENCES:
        key = (record.cls, record.doc, record.ordinal, record.candidate)
        if key in keys:
            problems.append(f"дубль закрытого реестра: {key}")
        keys.add(key)
        if record.cls not in LINE_CLASSES:
            problems.append(f"класс записи вне закрытого перечня: {record.cls!r} — {record.doc}")
        form = forms.get((record.cls, record.doc, record.ordinal))
        if form is None:
            problems.append(
                f"запись стоит не на разрешённой деревом форме: {key} — форма без пути её больше "
                "не даёт"
            )
            continue
        if record.raw != form.raw:
            problems.append(
                f"{record.cls} {record.doc} #{record.ordinal}: реестр записал начертание "
                f"{record.raw!r}, а тот же разбор даёт {form.raw!r}"
            )
        if record.candidate == form.source:
            problems.append(
                f"{record.doc} #{record.ordinal}: запись назвала чужим файлом сам файл-мишень — "
                "совпадения с самим собой не бывает"
            )
        if key not in covering:
            problems.append(
                f"{key}: дерево больше не называет этот чужой путь покрывающим — абзац потерял "
                "ссылку, файла нет на диске или номер перестал в него попадать"
            )

    unrecorded = sorted(set(covering) - keys)
    if unrecorded:
        problems.append(
            f"{len(unrecorded)} покрывающих пар не названы записью: "
            + "; ".join(
                f"{cls} {doc} #{ordinal} ↔ {candidate}"
                for cls, doc, ordinal, candidate in unrecorded[:6]
            )
        )

    counts = coincidence_counts(facts)
    if counts["max_per_form"] > MAX_COINCIDENCE_PER_FORM:
        problems.append(
            f"на одной форме {counts['max_per_form']} покрывающих чужих файла, потолок "
            f"{MAX_COINCIDENCE_PER_FORM}: абзац стал конкурентом номеру сразу для нескольких "
            "файлов, и это обязан переснять новый замер, а не молчаливый потолок"
        )

    assert not problems, (
        "девятый слой не держит совпадения: " + "; ".join(problems[:8]) + f"; пар {counts['pairs']}"
    )


def test_покрытие_направление_и_правило_наследования_пересчитывает_дерево() -> None:
    """Вердикт покрытия, зазор, направление и расхождение двух правил считает дерево.

    Автор записи не выбирает ни покрытия, ни направления: он называет чужой файл и объясняет
    выбор. Дерево пересчитывает всё остальное, и проверка сверяет четыре вещи:

    * запись обязана стоять на паре со словом `покрывает` (запись на `не_покрывает` красна);
    * основание обязано быть датированным, называть чужой файл и называть направление **одним**
      словом закрытой пары, совпадающим с тем, что даёт смещение формы внутри абзаца;
    * оба слова вердикта достижимы вызовами `candidate_verdict`, а не только зоной: шумовая пара
      «абзац зовёт файл, а номер в него не влезает» существует в замерах и обязана остаться;
    * правило «ближайшая предшествующая ссылка» обязано расходиться с правилом «самая ранняя» —
      иначе выбор `ADR-067` п. 2.2 был бы ничем не измерен и его можно было бы менять молча.
    """
    facts = coincidence_facts()
    problems: list[str] = []

    for record in COINCIDENCES:
        fact = facts.get((record.cls, record.doc, record.ordinal, record.candidate))
        if fact is None:
            continue
        if fact.verdict != COINCIDENCE_COVERS:
            problems.append(
                f"{record.doc} #{record.ordinal} ↔ {record.candidate}: дерево даёт "
                f"{fact.verdict!r}, а запись требует основания как у совпадения"
            )
        if not BASIS_DATE_RE.search(record.basis):
            problems.append(f"{record.doc} #{record.ordinal}: основание без даты наблюдения")
        if record.candidate not in record.basis:
            problems.append(
                f"{record.doc} #{record.ordinal}: основание не называет чужой файл — читатель "
                "протокола не узнает, с чем конкурировал номер"
            )
        words = [word for word in COINCIDENCE_DIRECTIONS if word in record.basis]
        if len(words) != 1:
            problems.append(
                f"{record.doc} #{record.ordinal}: в основании {len(words)} слов направления, "
                "а должно быть ровно одно"
            )
        elif fact is not None and words[0] != fact.direction:
            problems.append(
                f"{record.doc} #{record.ordinal}: основание называет {words[0]!r}, а смещение "
                f"формы внутри абзаца даёт {fact.direction!r}"
            )

    far = candidate_verdict(((822, 822),), "packages/identity/authorization.py")
    assert far == COINCIDENCE_OUTSIDE, (
        f"подмена вердикта покрытия не держится: кандидат на 219 строках дал {far!r}, "
        f"а ожидалось {COINCIDENCE_OUTSIDE!r}: слово `не_покрывает` обязано читаться вызовом, "
        "а не только разбором зоны"
    )
    near = candidate_verdict(((822, 822),), "tests/integration/test_web_role_matrix.py")
    assert near == COINCIDENCE_COVERS, (
        f"подмена вердикта покрытия не держится: кандидат на 908 строках дал {near!r}, "
        f"а ожидалось {COINCIDENCE_COVERS!r}: слово `покрывает` обязано читаться вызовом"
    )

    noise = [fact for fact in facts.values() if fact.verdict == COINCIDENCE_OUTSIDE]
    assert noise, (
        "в домене не осталось ни одной не покрывающей пары: граница «абзац зовёт файл, а номер в "
        "него не влезает» перестала быть измеренной, и слово `не_покрывает` стало пустым"
    )

    differing = [
        fact
        for fact in facts.values()
        if fact.cls == LINE_CLASS_CONT and fact.rule_differs and fact.verdict == COINCIDENCE_COVERS
    ]
    assert len(differing) >= MIN_COINCIDENCE_RULE_DIFFERS, (
        f"продолжений, у которых «ближайшая» и «самая ранняя» предшествующая ссылка расходятся, "
        f"{len(differing)}, а нужно не меньше {MIN_COINCIDENCE_RULE_DIFFERS}: без расхождения "
        "правило `ADR-067` п. 2.2 ничем не отличается от любого другого"
    )

    sample = (
        "снимок на дату: `apps/web/routes/login.py:210` и `apps/web/security/rate_limit.py:75`, "
        "а продолжение `:222` стоит здесь"
    )
    probe_offset = sample.index("`:222`")
    probe_nearest, probe_earliest = preceding_targets(sample, probe_offset)
    assert probe_nearest == "apps/web/security/rate_limit.py", (
        f"синтетическая проба ближайшей предшествующей ссылки не развела: правило дало "
        f"{probe_nearest!r}, а ожидался чужой файл — проба невырожденная"
    )
    assert probe_earliest == "apps/web/routes/login.py", (
        f"синтетическая проба самой ранней предшествующей ссылки не развела: правило дало "
        f"{probe_earliest!r}: расхождения двух правил не было бы, и пол "
        "MIN_COINCIDENCE_RULE_DIFFERS нечем было бы держать"
    )
    assert not problems, "девятый слой перестал пересчитывать дерево: " + "; ".join(problems[:8])


def test_числа_совпадений_направлений_и_дальних_пар_не_оседают() -> None:
    """Границы девятого слоя: числа обязаны держаться, а не подстраиваться под оформление."""
    facts = coincidence_facts()
    counts = coincidence_counts(facts)
    problems: list[str] = []
    floors = (
        (
            "классов с совпадением",
            counts["classes"],
            MIN_COINCIDENCE_CLASSES,
            "совпадение перестало быть свойством всех четырёх классов: один класс выпал из домена",
        ),
        (
            "форм с совпадением",
            counts["forms"],
            MIN_COINCIDENCE_FORMS,
            "разрешённых форм с чужим покрытым файлом стало меньше замера: абзацы ужались",
        ),
        (
            "записей реестра",
            counts["records"],
            MIN_COINCIDENCE_RECORDS,
            "реестр осел: часть совпадений снова осталась без объяснения",
        ),
        (
            "документов с совпадением",
            counts["docs"],
            MIN_COINCIDENCE_DOCS,
            "совпадения остались в одном протоколе — зона слоя сузилась до одного текста",
        ),
        (
            "файлов-мишени",
            counts["sources"],
            MIN_COINCIDENCE_SOURCES,
            "разрешение стало спорным у меньшего числа файлов: доля дефекта осела молча",
        ),
        (
            "чужих файлов",
            counts["candidates"],
            MIN_COINCIDENCE_CANDIDATES,
            "конкурирующих путей стало меньше замера: проверка смотрит на уже не тот текст",
        ),
        (
            "пар всего",
            counts["pairs"],
            MIN_COINCIDENCE_PAIRS,
            "число пар «форма + чужая ссылка абзаца» упало: разбор абзацев изменился",
        ),
        (
            "не покрывающих пар",
            counts["not_covering"],
            MIN_COINCIDENCE_NOT_COVERING,
            "исчезла шумовая пара: слово `не_покрывает` больше нечем проверить в живой зоне",
        ),
        (
            "близких пар",
            counts["near"],
            MIN_COINCIDENCE_NEAR_PAIRS,
            "ни одна пара не стоит ближе потолка: требование называть направление стало бы "
            "формальным",
        ),
        (
            "дальних пар",
            counts["far"],
            MIN_COINCIDENCE_FAR_PAIRS,
            "потолок близости прижат к замеру: подъём числа без нового замера переклассифицировал "
            "бы пару в «близкие»",
        ),
        (
            "пар до формы",
            counts["before"],
            MIN_COINCIDENCE_BEFORE_FORM,
            "чужие ссылки до формы исчезли: риск «номер прочитался как продолжение» перестал "
            "измеряться",
        ),
        (
            "пар после формы",
            counts["after"],
            MIN_COINCIDENCE_AFTER_FORM,
            "чужие ссылки после формы исчезли: именно этот разряд опаснее всего для продолжений",
        ),
        (
            "расхождений двух правил",
            counts["rule_differs"],
            MIN_COINCIDENCE_RULE_DIFFERS,
            "правило наследования перестало давать другой файл ни на одной форме: его выбор "
            "неизмерим",
        ),
    )
    for label, value, bound, why in floors:
        if value < bound:
            problems.append(f"{label}: {value}, ожидалось не меньше {bound} — {why}")
    if counts["max_per_form"] > MAX_COINCIDENCE_PER_FORM:
        problems.append(
            f"покрывающих чужих файлов на одной форме {counts['max_per_form']}, потолок "
            f"{MAX_COINCIDENCE_PER_FORM}"
        )
    assert not problems, (
        "границы девятого слоя осели: " + "; ".join(problems) + "; счётчик: " + repr(counts)
    )


def test_слой_не_заводит_второго_разбора_зоны_и_не_трогает_окна_заказчика() -> None:
    """Девятый слой отделён от чужих зон: ни грамматики, ни второго обхода, ни состава окон.

    * домен — ровно те же формы, что у восьмого слоя: каждая стоит в одном из четырёх закрытых
      реестров форм, и ни одна не читается полной ссылкой (иначе пара дублировала бы реестр
      `CLAIMS`);
    * словарь вердиктов этого слоя не пересекается со словарями прежних слоёв: одно и то же
      слово не может значить разное в двух реестрах;
    * AST-проба запрещает новым функциям читать документы зоны заново: `read_text`, `walk`,
      `scandir`, `zone_documents` в них не встречаются, а перечень путей собирается только по
      `LINE_REF_RE`;
    * перечень окон `CLAIM_WINDOWS` остаётся за парами реестра `CLAIMS` **значением заказчика**
      (ask `248c0fab-1e7a-41b0-a8bc-9d44ff641153`): ни одна пара девятого слоя не попала в этот
      перечень, и форма «файл + файл» окном стать не может.
    """
    facts = coincidence_facts()
    forms = line_forms()
    problems: list[str] = []

    if {key[:3] for key in facts} - set(forms):
        problems.append(
            "в домене появились формы, которых нет в домене восьмого слоя: девятому слою "
            "нужна новая грамматика, а её заводить нечем"
        )

    registry_keys: dict[str, set[tuple[str, int]]] = {
        LINE_CLASS_PROSE: {(record.doc, record.ordinal) for record in PROSE_FORMS},
        LINE_CLASS_BARE: {(record.doc, record.ordinal) for record in BARE_FORMS},
        LINE_CLASS_PARTIAL: {(record.doc, record.ordinal) for record in PARTIAL_FORMS},
        LINE_CLASS_CONT: {(record.doc, record.ordinal) for record in CONTINUATIONS},
    }
    for fact in facts.values():
        if (fact.doc, fact.ordinal) not in registry_keys[fact.cls]:
            problems.append(
                f"форма {fact.cls} {fact.doc} #{fact.ordinal} не стоит в закрытом реестре форм "
                "своего класса: слой вывел новую грамматику или новый класс ссылок"
            )
        if LINE_REF_RE.fullmatch(fact.raw):
            problems.append(
                f"форма {fact.raw!r} читается полной ссылкой: пара дублировала бы адрес реестра "
                "`CLAIMS` и обслуживалась бы двумя реестрами"
            )

    old_words = (
        set(CLAIM_VERDICTS)
        | set(PROSE_VERDICTS)
        | set(BARE_VERDICTS)
        | set(PARTIAL_VERDICTS)
        | set(CONT_VERDICTS)
    )
    if set(COINCIDENCE_VERDICTS) & old_words:
        problems.append(
            f"слова вердикта девятого слоя {sorted(set(COINCIDENCE_VERDICTS) & old_words)} "
            "уже значат что-то другое в прежних слоях: одно свойство дерева не называется одним "
            "словом в двух смыслах"
        )

    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    # Литералы собраны из частей: тот же приём, что у `FORBIDDEN_SCANS`, — иначе сам
    # запрет читался бы как обход каталога и красил голову прежних проверок.
    banned_calls = {
        "read_text",
        "walk",
        "scandir",
        "list" + "dir",
        "zone_documents",
        "it" + "erdir",
        "glo" + "b",
    }
    new_functions = {
        "line_offsets",
        "paragraph_targets",
        "preceding_targets",
        "candidate_verdict",
        "coincidence_facts",
        "coincidence_counts",
    }
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name not in new_functions:
            continue
        calls = {
            call.func.attr
            for call in ast.walk(node)
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
        } | {
            call.func.id
            for call in ast.walk(node)
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
        }
        hit = sorted(calls & banned_calls)
        if hit:
            problems.append(
                f"функция {node.name} обращается к обходу каталога или повторному чтению зоны "
                f"({hit}): обход зоны остаётся одним вызовом `zone_documents()`, а `FORBIDDEN_SCANS` "
                "не ослаблен"
            )
        assigned = {
            name.id
            for name in ast.walk(node)
            if isinstance(name, ast.Name) and isinstance(name.ctx, ast.Load)
        }
        if (
            node.name in {"paragraph_targets", "preceding_targets"}
            and "LINE_REF_RE" not in assigned
        ):
            problems.append(
                f"{node.name} больше не собирает пути из `LINE_REF_RE`: у перечня чужих путей "
                "появился второй источник грамматики"
            )

    window_pairs = {(window.source, window.entity) for window in CLAIM_WINDOWS}
    if window_pairs & {(fact.source, fact.candidate) for fact in facts.values()}:
        problems.append(
            "пара «файл + файл» из этого домена совпала с парой перечня окон: состав "
            "`CLAIM_WINDOWS` определён значением заказчика и выбором агента не меняется"
        )
    assert not problems, "девятый слой залез в чужую зону: " + "; ".join(problems[:8])


def test_оформление_ADR_072_называет_реестр_границы_и_поправки() -> None:
    """Гейт девятого слоя без оформления не принимается, а заменённый остаток обязан быть назван."""
    assert ADR_072.exists(), f"оформление гейта совпадений не найдено: {ADR_072}"
    text = ADR_072.read_text(encoding="utf-8")
    markers = [
        "COINCIDENCE_COVERS",
        "COINCIDENCE_OUTSIDE",
        "COINCIDENCE_VERDICTS",
        "COINCIDENCE_BEFORE",
        "COINCIDENCE_AFTER",
        "COINCIDENCE_DIRECTIONS",
        "Coincidence",
        "COINCIDENCES",
        "CoincidenceFact",
        "coincidence_facts",
        "coincidence_counts",
        "paragraph_targets",
        "preceding_targets",
        "candidate_verdict",
        "line_offsets",
        "line_paragraphs",
        "line_forms",
        "LineForm",
        "LINE_CLASSES",
        "LINE_REF_RE",
        "paragraph_offset",
        "FoundProse",
        "FoundBare",
        "FoundPartial",
        "FoundForm",
        "spec_is_inside",
        "target_line_count",
        "MAX_COINCIDENCE_NEAR_CHARS",
        "MAX_INHERIT_GAP_CHARS",
        "MIN_COINCIDENCE_CLASSES",
        "MIN_COINCIDENCE_FORMS",
        "MIN_COINCIDENCE_RECORDS",
        "MIN_COINCIDENCE_DOCS",
        "MIN_COINCIDENCE_SOURCES",
        "MIN_COINCIDENCE_CANDIDATES",
        "MIN_COINCIDENCE_PAIRS",
        "MIN_COINCIDENCE_NOT_COVERING",
        "MIN_COINCIDENCE_NEAR_PAIRS",
        "MIN_COINCIDENCE_FAR_PAIRS",
        "MIN_COINCIDENCE_BEFORE_FORM",
        "MIN_COINCIDENCE_AFTER_FORM",
        "MIN_COINCIDENCE_RULE_DIFFERS",
        "MAX_COINCIDENCE_PER_FORM",
        "FLOOR_FORMS_072",
        "MIN_MARKER_MENTIONS",
        "BASIS_DATE_RE",
        "DECLARED_ABSENT",
        "FORBIDDEN_SCANS",
        "zone_documents()",
        "form_is_live",
        "CLAIMS",
        "CLAIM_WINDOWS",
        "LINE_CLAIMS",
        "PROSE_FORMS",
        "BARE_FORMS",
        "PARTIAL_FORMS",
        "CONTINUATIONS",
        "TIER_ADMIN",
        "ip_ban",
        "locked_until",
        "revoked_at",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "ADR-067",
        "ADR-068",
        "ADR-069",
        "ADR-070",
        "ADR-071",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта совпадений называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и текст раздела — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_072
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
        for name, value in FLOOR_FORMS_072
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_072), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-072`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_072)} — {in_table}"
    )

    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.AnnAssign) or node.value is None:
            continue
        if isinstance(node.target, ast.Name) and node.target.id == "FLOOR_FORMS_072":
            literals.extend(
                item.value
                for item in ast.walk(node.value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
    assert not literals, (
        "числовые формы границ девятого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )

    for name, path in (
        ("`ADR-067`", ADR_067),
        ("`ADR-071`", ADR_071),
    ):
        amended = path.read_text(encoding="utf-8")
        assert "ADR-072" in amended, (
            f"поправка к {name} больше не называет срез `ADR-072`: в ней остаётся текст, который "
            "объявляет совпадение «номер внутри чужого файла» вне гейта"
        )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-072` занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-072`: следующий срез "
        "пришёл бы на занятый номер"
    )
    assert "ADR-072-paragraph-coincidence-registry-gate.md" in agents, (
        "запись реестра слотов `AGENTS.md` перестала называть файл оформления девятого слоя: "
        "по записи читатель узнаёт, кем занят номер"
    )


# ==================================================================================================
# Десятый слой: потолок цифр и номера длиннее потолка (`ADR-073`)
# ==================================================================================================

ADR_073: Final = ROOT / "docs" / "adr" / "ADR-073-line-number-cap-and-long-number-registry-gate.md"

#: Пятая форма ссылки — полная ссылка. Слова для неё у носителя не было: закрытый перечень
#: `LINE_CLASSES` восьмого слоя перечисляет **четыре** класса именно потому, что полная ссылка
#: стоит в своём реестре (`CLAIMS`, `ADR-066`), а восьмой и девятый слои говорят о формах без
#: пути. Десятому слою полная ссылка нужна: усечь число умеет каждая из пяти грамматик.
#: Полная ссылка **не** добавляется в `LINE_CLASSES`: это передвинуло бы домен восьмого и
#: девятого слоёв и заставило бы переснимать `CLAIMS`, `LINE_CLAIMS` и `COINCIDENCES`, а срез
#: этого не делает (проверка П4 держит `LINE_CLASSES` четырёхсловным).
LINE_FULL_CLASS: Final = "полная_ссылка"

#: Классы длинного домена — пять грамматик одного семейства: четыре класса восьмого слоя плюс
#: полная ссылка первого слоя. Второй перечень тех же грамматик срез не заводит: `LONG_GRAMMARS`
#: и `NORMAL_GRAMMARS` построены одними и теми же константами.
LONG_CLASSES: Final[tuple[str, ...]] = (*LINE_CLASSES, LINE_FULL_CLASS)

#: Грамматики длинного числа: те же корневые перечни, суффиксы, слова прозы и кавычки, что у
#: обычных, только число ровно на цифру длиннее потолка. Подстановка идёт из тех же закрытых
#: перечней, что у обычных грамматик (приём `LINE_REF_SUFFIXES` у `ADR-067` п. 4,
#: `LINE_REF_ROOTS` у `ADR-069` п. 2.1 и `LINE_NUMBER_SPEC` у `ADR-068` п. 2.2).

LONG_FULL_RE: Final = re.compile(
    r"(?<![\w./-])(?:"
    + "|".join(re.escape(root) for root in LINE_REF_ROOTS)
    + r")/[A-Za-z0-9_./\-]*\.(?:"
    + "|".join(LINE_REF_SUFFIXES)
    + r"):(?P<spec>"
    + LONG_NUMBER_SPEC
    + r")"
)

LONG_PARTIAL_RE: Final = re.compile(
    r"(?<![\w./-])(?!(?:"
    + "|".join(re.escape(root) for root in LINE_REF_ROOTS)
    + r")/)(?P<path>(?:[A-Za-z0-9_\-]+/)+[A-Za-z0-9_\-]+\.(?:"
    + "|".join(LINE_REF_SUFFIXES)
    + r")):(?P<spec>"
    + LONG_NUMBER_SPEC
    + r")"
)

LONG_BARE_RE: Final = re.compile(
    r"(?<![\w./-])(?P<name>[A-Za-z0-9_][A-Za-z0-9_\-]*\.(?:"
    + "|".join(LINE_REF_SUFFIXES)
    + r"))(?::[ ]?|[ ])(?P<spec>"
    + LONG_NUMBER_SPEC
    + r")"
)

LONG_PROSE_RE: Final = re.compile(
    r"(?<![\w])(?P<word>" + "|".join(PROSE_WORDS) + r")\s+(?P<spec>" + LONG_NUMBER_SPEC + r")"
)

LONG_CONT_RE: Final = re.compile(
    r"`(?P<token>:" + _digit_range(MAX_LINE_NUMBER_DIGITS + 1) + r"(?![0-9]))`"
)

#: Класс → длинная грамматика. Вычеркнуть строку из этого словаря — значит перевести класс в
#: «невидимый», ровно тот дефект, из-за которого `ADR-067` п. 4 запретил вычёркивать суффикс.
LONG_GRAMMARS: Final[dict[str, re.Pattern[str]]] = {
    LINE_CLASS_PROSE: LONG_PROSE_RE,
    LINE_CLASS_BARE: LONG_BARE_RE,
    LINE_CLASS_PARTIAL: LONG_PARTIAL_RE,
    LINE_CLASS_CONT: LONG_CONT_RE,
    LINE_FULL_CLASS: LONG_FULL_RE,
}

#: Обычные грамматики того же носителя — тем же перечнем пользуется и контроль максимальнойности
#: (П1), и проба непересечения классов (П4). Второй список грамматик срез не заводит.
NORMAL_GRAMMARS: Final[dict[str, re.Pattern[str]]] = {
    LINE_CLASS_PROSE: PROSE_RE,
    LINE_CLASS_BARE: BARE_RE,
    LINE_CLASS_PARTIAL: PARTIAL_RE,
    LINE_CLASS_CONT: CONTINUATION_RE,
    LINE_FULL_CLASS: LINE_REF_RE,
}

#: Вердикты длинного числа — **три слова, унаследованные** у пятого и шестого слоёв одним числом
#: и одним словом (тот же приём, что `PARTIAL_VERDICTS` у `ADR-069` п. 3.2): у длинного числа
#: ровно то же свойство дерева, что у обычного, только число заведомо больше потолка. Новых слов
#: срез не заводил — второго словаря о том же свойстве проверка П4 не даёт.
#: Четвёртого слова пятого слоя, `имени_нет`, в перечне нет намеренно: «имени нет» значит
#: «документ не назвал файл», а у длинной формы имя названо текстом, и отсутствие разрешения —
#: это `пути_нет` того же семейства, что у слоёв `ADR-065`…`ADR-069`.
#: Слова `наследует` и `разрыв` четвёртого слоя тоже не унаследованы: длинное число не является
#: номером строки, поэтому и наследовать путь ему нечего (остаток `ADR-067` п. 6.1 про дальность
#: наследования этот срез не закрывает).
LONG_VERDICTS: Final[tuple[str, ...]] = (
    BARE_ONE_FILE,
    OUT_OF_RANGE,
    NO_PATH,
)

#: Чем названа длинная форма — закрытый перечень причин. У каждого слова обязана быть хотя бы
#: одна запись (приём `LINE_CLAIM_NOISE_TOKENS` из `ADR-071`): слово без записи — выдуманная
#: причина, запись без слова — неназванная причина.
LONG_MATRIX_REASON: Final = "таблицы подмен"
LONG_CITATION_REASON: Final = "цитата самой границы"
LONG_PORT_REASON: Final = "порт"

LONG_REASONS: Final[tuple[str, ...]] = (
    LONG_MATRIX_REASON,
    LONG_CITATION_REASON,
    LONG_PORT_REASON,
)

#: Слово, называющее длину числа. Перечень закрытый и покрывает ровно промежуток между потолком
#: и девятью цифрами: дерево пересчитывает длину, а основание обязано назвать её тем самым
#: словом. Число длиннее перечня — отказ переснять перечень замером, а не молчаливое «прочесть
#: как получится»: у усечённого числа ровно тот же дефект, который закрывает слой.
LONG_DIGIT_WORDS: Final[dict[int, str]] = {
    5: "пятизначный",
    6: "шестизначный",
    7: "семизначный",
    8: "восьмизначный",
    9: "девятизначный",
}

#: Границы десятого слоя (`ADR-073` п. 6) — по замеру головы среза: 4 длинные формы в
#: 3 документах, 2 класса из пяти, 2 разные длины числа, 3 причины, вердикты — 1
#: `вне_диапазона` и 3 `пути_нет`; `один_файл` в зоне не встречается (достижим вызовом
#: `long_verdict` по файлу, чей диапазон длиннее потолка), `неоднозначно` в перечень слов не
#: входит: двух файлов с одним именем и диапазоном длиннее потолка в индексе имён нет
#: (замеры `C17` и `C21`).
#:
#: `MAX_LINE_NUMBER_DIGITS` стоит в этой таблице намеренно, как `MAX_INHERIT_GAP_CHARS` у
#: `ADR-067` и `NAMED_OCCURRENCE_THRESHOLD` у `ADR-070`: потолок цифр — не вывод из дерева, а
#: решение, и его подъём обязан переснять и реестр, и грамматики. `MIN_LONG_RANGE_OVER_CAP`
#: держит обратное: у самого длинного файла индекса диапазон **больше** максимального числа,
#: которое читает обычный номер, поэтому потолок не выглядит «как длина файла». Замер зазора —
#: 7152 строки (17 151 минус 9999): пол 7000 стоит ниже замера, чтобы просадка самого длинного
#: файла на полтораста строк голову не красила, а потеря диапазона за потолком — красила.
MIN_LONG_FORMS: Final = 4
MIN_LONG_RECORDS: Final = 4
MIN_LONG_DOCS: Final = 3
MIN_LONG_CLASSES: Final = 2
MIN_LONG_LENGTHS: Final = 2
MIN_LONG_REASONS: Final = 3
MIN_LONG_DIGIT_WORDS: Final = 5
MIN_LONG_OUT_OF_RANGE: Final = 1
MIN_LONG_NO_PATH: Final = 3
MIN_LONG_CITATIONS: Final = 2
MIN_LONG_PORT_RECORDS: Final = 1
MIN_LONG_MATRIX_ROWS: Final = 1
MIN_LONG_RANGE_FILES: Final = 1
MIN_LONG_RANGE_OVER_CAP: Final = 7000
MIN_LONG_PROBE_FORMS: Final = 5
MAX_LONG_AMBIGUOUS: Final = 0
MAX_LONG_RESOLVED: Final = 0
MAX_LONG_TRUNCATIONS: Final = 0
MAX_LONG_DROPPED: Final = 0
MAX_LONG_FORMS_PER_DOC: Final = 2
MAX_LONG_DIGITS: Final = 9

#: Числовые формы границ десятого слоя — тот же приём, что `FLOOR_FORMS` (`ADR-066`),
#: `FLOOR_FORMS_067`, `FLOOR_FORMS_068`, `FLOOR_FORMS_069`, `FLOOR_FORMS_070`, `FLOOR_FORMS_071`
#: и `FLOOR_FORMS_072`: литералы в кортеже запрещены AST-пробой, а число каждой границы обязано
#: стоять в строке таблицы границ раздела 5 оформления.
FLOOR_FORMS_073: Final[tuple[tuple[str, int], ...]] = (
    ("MAX_LINE_NUMBER_DIGITS", MAX_LINE_NUMBER_DIGITS),
    ("MIN_LONG_FORMS", MIN_LONG_FORMS),
    ("MIN_LONG_RECORDS", MIN_LONG_RECORDS),
    ("MIN_LONG_DOCS", MIN_LONG_DOCS),
    ("MIN_LONG_CLASSES", MIN_LONG_CLASSES),
    ("MIN_LONG_LENGTHS", MIN_LONG_LENGTHS),
    ("MIN_LONG_REASONS", MIN_LONG_REASONS),
    ("MIN_LONG_DIGIT_WORDS", MIN_LONG_DIGIT_WORDS),
    ("MIN_LONG_OUT_OF_RANGE", MIN_LONG_OUT_OF_RANGE),
    ("MIN_LONG_NO_PATH", MIN_LONG_NO_PATH),
    ("MIN_LONG_CITATIONS", MIN_LONG_CITATIONS),
    ("MIN_LONG_PORT_RECORDS", MIN_LONG_PORT_RECORDS),
    ("MIN_LONG_MATRIX_ROWS", MIN_LONG_MATRIX_ROWS),
    ("MIN_LONG_RANGE_FILES", MIN_LONG_RANGE_FILES),
    ("MIN_LONG_RANGE_OVER_CAP", MIN_LONG_RANGE_OVER_CAP),
    ("MIN_LONG_PROBE_FORMS", MIN_LONG_PROBE_FORMS),
    ("MAX_LONG_AMBIGUOUS", MAX_LONG_AMBIGUOUS),
    ("MAX_LONG_RESOLVED", MAX_LONG_RESOLVED),
    ("MAX_LONG_TRUNCATIONS", MAX_LONG_TRUNCATIONS),
    ("MAX_LONG_DROPPED", MAX_LONG_DROPPED),
    ("MAX_LONG_FORMS_PER_DOC", MAX_LONG_FORMS_PER_DOC),
    ("MAX_LONG_DIGITS", MAX_LONG_DIGITS),
)


class FoundLong(NamedTuple):
    """Длинная форма зоны: начертание целиком — так, как его написал документ."""

    cls: str
    doc: str
    #: Строка документа, где стоит форма — для текста отказа, как у `FoundBare` и `FoundPartial`.
    doc_line: int
    #: который по счёту в документе среди длинных форм этого класса (порядок сверху вниз, как у
    #: `CONTINUATIONS`: неразличимые начертания различаются только порядком).
    ordinal: int
    #: Начертание целиком, **со всеми цифрами**: записать усечённое число реестр не может — это
    #: ровно тот дефект, который закрывает слой.
    raw: str
    #: Что назвала форма: путь, имя или пустая строка у продолжения и у прозы.
    fragment: str
    #: Что прочитала длинная грамматика: полный прогон цифр, не начало.
    spec: str
    paragraph: str
    paragraph_offset: int


class LongNumber(NamedTuple):
    """Запись закрытого реестра длинных номеров (`ADR-073` п. 5)."""

    cls: str
    doc: str
    raw: str
    ordinal: int
    #: Причина из закрытого `LONG_REASONS` — единственное, что выбирает автор записи.
    reason: str
    #: Датированное основание: чем число стоит в документе и почему оно не номер строки.
    basis: str


class LongFact(NamedTuple):
    """Длинная форма и всё, что о ней знает дерево после пересчёта."""

    cls: str
    doc: str
    #: Строка документа — для текста отказа.
    doc_line: int
    ordinal: int
    raw: str
    fragment: str
    spec: str
    #: Число цифр в прочитанном числе — пересчитывает дерево, а не автор записи.
    digits: int
    #: `один_файл` / `вне_диапазона` / `пути_нет` — выбирает дерево.
    verdict: str
    #: Файл только при `один_файл`: «не нашли» обязано отличаться от «выбрали наугад».
    target: str
    #: Сколько файлов индекса носит названное имя (у продолжения и прозы — ноль).
    candidates: int
    #: Ближайшая предшествующая полная ссылка абзаца: у длинного продолжения её быть не может.
    nearest: str | None


def long_candidates(cls: str, fragment: str) -> tuple[str, ...]:
    """Файлы, которые дерево считает названными этой формой.

    Индекс — тот же `name_index` пятого слоя и те же `partial_candidates` шестого: второго
    обхода каталога носитель не заводил (`FORBIDDEN_SCANS` не ослаблен). Полная ссылка называет
    путь прямо, поэтому кандидатом считается только он сам.
    """
    if cls == LINE_FULL_CLASS:
        return () if long_target_lines(fragment) is None else (fragment,)
    if cls == LINE_CLASS_PARTIAL:
        return partial_candidates(fragment)
    if cls == LINE_CLASS_BARE:
        return paths_named(fragment)
    return ()


def long_fragment(cls: str, match: re.Match[str]) -> str:
    """Что длинная форма назвала файлом: путь, имя или пустая строка.

    Группа выбирается по классу, а не перебором по тексту: у длинных грамматик те же имена
    групп, что у обычных, — шестой грамматики пути срез не заводил.
    """
    if cls == LINE_FULL_CLASS:
        return match.group(0).split(":", 1)[0]
    if cls == LINE_CLASS_PARTIAL:
        return str(match.group("path"))
    if cls == LINE_CLASS_BARE:
        return str(match.group("name"))
    return ""


def long_spec(match: re.Match[str]) -> str:
    """Прочитанное число: группа `spec`, у продолжения — `token` без ведущего двоеточия.

    У грамматики полной ссылки первого слоя (`LINE_REF_PATTERN`) именованных групп нет — она
    старше четвёртого слоя, и её десятый слой не переписывает: номер это хвост начертания после
    последнего двоеточия. Второго разбора пути срез не заводил: путь той же формы берёт
    `long_fragment` из того же начертания.
    """
    groups = match.groupdict()
    if "spec" in groups:
        return str(match.group("spec"))
    if "token" in groups:
        return str(match.group("token")).lstrip(":")
    return match.group(0).rsplit(":", 1)[-1]


def long_verdict(cls: str, fragment: str, spec: str) -> tuple[str, str]:
    """Вердикт дерева для длинного числа: один файл / вне диапазона / пути нет.

    Порядок ветвей — часть правила, как у `partial_verdict` (`ADR-069` п. 2.3): сначала «файла
    нет нигде», затем «номер не покрывается ни одним кандидатом», и только потом «покрывают
    два». Перестановка второй и третьей ветвей дала бы числу, неверному для обоих файлов,
    выбрать файл наугад.
    """
    if cls in (LINE_CLASS_CONT, LINE_CLASS_PROSE):
        return NO_PATH, ""
    candidates = long_candidates(cls, fragment)
    if not candidates:
        return NO_PATH, ""
    spans = _spans(spec)
    inside = [path for path in candidates if spec_is_inside(spans, target_line_count(path))]
    if not inside:
        return OUT_OF_RANGE, ""
    if len(inside) > 1:
        # Слова `неоднозначно` в перечне этого слоя нет намеренно: двух файлов с одним именем и
        # диапазоном строк длиннее потолка в дереве нет (замер `C17`), а подставить сюда чужое
        # слово без замера — значит сделать вердикт недостижимым числом.
        return OUT_OF_RANGE, ""
    return BARE_ONE_FILE, inside[0]


def scan_long() -> list[FoundLong]:
    """Все длинные формы зоны: документ сверху вниз, внутри документа — сверху вниз.

    Обход каталога остаётся одним вызовом `гейт_путей.zone_documents()` — тем же, что у
    `scan_bare`, `scan_partial` и `scan_continuations`; `FORBIDDEN_SCANS` не ослаблен:
    собственных обходов каталога носитель не заводил.
    """
    found: list[FoundLong] = []
    for doc in гейт_путей.zone_documents():
        text = doc.read_text(encoding="utf-8")
        long_full_spans = tuple(match.span() for match in LONG_FULL_RE.finditer(text))
        offset = 0
        ordinals: dict[str, int] = {}
        for paragraph in гейт_путей.PARAGRAPH_SPLIT_RE.split(text):
            start = text.index(paragraph, offset) if paragraph else offset
            offset = start + len(paragraph)
            for cls, grammar in LONG_GRAMMARS.items():
                for match in grammar.finditer(paragraph):
                    # Голое имя или частичный путь внутри длинной полной ссылки — не отдельная
                    # находка: её уже читает длинная грамматика полной ссылки. Приём тот же, что
                    # `bare_overlaps` пятого слоя, только по спанам **этой** грамматики: обычная
                    # `LINE_REF_RE` длинное число не видит, и её спаны ничего не отсекли бы.
                    if cls in (LINE_CLASS_BARE, LINE_CLASS_PARTIAL) and bare_overlaps(
                        long_full_spans, start + match.start()
                    ):
                        continue
                    ordinal = ordinals.get(cls, 0) + 1
                    ordinals[cls] = ordinal
                    found.append(
                        FoundLong(
                            cls=cls,
                            doc=doc.name,
                            doc_line=text.count("\n", 0, start + match.start()) + 1,
                            ordinal=ordinal,
                            raw=match.group(0),
                            fragment=long_fragment(cls, match),
                            spec=long_spec(match),
                            paragraph=paragraph,
                            paragraph_offset=match.start(),
                        )
                    )
    return found


def long_facts() -> dict[tuple[str, str, int], LongFact]:
    """Пересчёт длинных форм: длина числа, вердикт, файл-кандидат и предшествующая ссылка."""
    facts: dict[tuple[str, str, int], LongFact] = {}
    for form in scan_long():
        verdict, target = long_verdict(form.cls, form.fragment, form.spec)
        facts[(form.cls, form.doc, form.ordinal)] = LongFact(
            cls=form.cls,
            doc=form.doc,
            doc_line=form.doc_line,
            ordinal=form.ordinal,
            raw=form.raw,
            fragment=form.fragment,
            spec=form.spec,
            digits=len(form.spec),
            verdict=verdict,
            target=target,
            candidates=len(long_candidates(form.cls, form.fragment)),
            nearest=preceding_targets(form.paragraph, form.paragraph_offset)[0],
        )
    return facts


#: Закрытый реестр длинных номеров зоны (`ADR-073` п. 5). Запись требуется каждой найденной
#: длинной форме. Запись краснеет, если документ потерял начертание, если число стало короче
#: потолка (тогда его читает обычная грамматика, и форма обязана вернуться в реестр своего
#: класса) и если дерево перестало давать тот же вердикт. Начертание пишется со всеми цифрами.
LONG_NUMBERS: Final[tuple[LongNumber, ...]] = (
    LongNumber(
        cls=LINE_CLASS_BARE,
        doc="ADR-066-line-content-claim-registry-gate.md",
        raw="rate_limit.py:999999",
        ordinal=1,
        reason=LONG_MATRIX_REASON,
        basis="замер 2026-12-07: строка `M07` — таблицы подмен раздела 7 оформления `ADR-066` называет начертание как номер, которого не бывает, а не как ссылку на строку; имя носит один файл (`paths_named`), а номер шестизначный и не покрывается 328 строками этого файла (`target_line_count`). До десятого слоя обычная грамматика читала из этого числа первые четыре цифры, и пятый слой держал запись на начертании, которого документ не писал",
    ),
    LongNumber(
        cls=LINE_CLASS_CONT,
        doc="ADR-067-line-ref-continuation-and-suffix-registry-gate.md",
        raw="`:10800`",
        ordinal=1,
        reason=LONG_CITATION_REASON,
        basis="замер 2026-12-07: цитата самой границы — оформление четвёртого слоя приводит начертание, объясняя, что оно не читается; номер пятизначный, предшествующей полной ссылки в абзаце нет (`preceding_targets` даёт пустую пару), поэтому файла-мишени у формы нет",
    ),
    LongNumber(
        cls=LINE_CLASS_CONT,
        doc="ADR-067-line-ref-continuation-and-suffix-registry-gate.md",
        raw="`:10800`",
        ordinal=2,
        reason=LONG_CITATION_REASON,
        basis="замер 2026-12-07: вторая цитата самой границы того же оформления — в перечне названных границ; начертание неразличимо с первой формой, поэтому обязателен порядок, а не «которая-то из них»: номер пятизначный, предшествующей полной ссылки абзаца нет",
    ),
    LongNumber(
        cls=LINE_CLASS_CONT,
        doc="telegram-egress-proxy.md",
        raw="`:10800`",
        ordinal=1,
        reason=LONG_PORT_REASON,
        basis="замер 2026-12-07: порт SOCKS-входа, названный в перечне проверок брандмауэра как проверяемое число; начертание в обратных кавычках, номер пятизначный, предшествующей полной ссылки абзаца нет, файла-мишени у формы нет",
    ),
)


def long_counts(facts: dict[tuple[str, str, int], LongFact]) -> dict[str, int]:
    """Замеры домена десятого слоя — те же числа, которые держат границы."""
    per_doc: dict[str, int] = {}
    for fact in facts.values():
        per_doc[fact.doc] = per_doc.get(fact.doc, 0) + 1
    reasons = Counter(record.reason for record in LONG_NUMBERS)
    return {
        "forms": len(facts),
        "records": len(LONG_NUMBERS),
        "docs": len({fact.doc for fact in facts.values()}),
        "classes": len({fact.cls for fact in facts.values()}),
        "lengths": len({fact.digits for fact in facts.values()}),
        "reasons": len(reasons),
        "out_of_range": sum(1 for fact in facts.values() if fact.verdict == OUT_OF_RANGE),
        "no_path": sum(1 for fact in facts.values() if fact.verdict == NO_PATH),
        "resolved": sum(1 for fact in facts.values() if fact.verdict == BARE_ONE_FILE),
        "citations": reasons[LONG_CITATION_REASON],
        "ports": reasons[LONG_PORT_REASON],
        "matrix": reasons[LONG_MATRIX_REASON],
        "per_doc": max(per_doc.values()) if per_doc else 0,
        "range_files": long_range_files(),
        "range_over_cap": long_range_over_cap(),
    }


def long_target_lines(path: str) -> int | None:
    """Строки файла-мишени по пути из индекса имён — или `None`, если это не файл ссылки.

    Индекс имён держит и файлы верхнего уровня без суффикса грамматики (`.coverage`,
    `pyproject.toml`): у них нет строк, которые могла бы назвать ссылка, а `target_line_count`
    читает их как текст и на двоичном файле падает (замер на dev-машине: `.coverage` —
    0xac в первом же блоке). Суффикс берётся из закрытого `LINE_REF_SUFFIXES` — второго
    перечня «что вообще файл-мишень» десятый слой не заводил.
    """
    if Path(path).suffix.lstrip(".") not in LINE_REF_SUFFIXES:
        return None
    return target_line_count(path)


def long_range_files() -> int:
    """Сколько файлов индекса имён имеют диапазон строк не меньше потолка обычного номера.

    Держит границу, обратную «четыре цифры — это мало»: длинный номер разрешим ровно там, где
    файл длиннее потолка, и сколько таких файлов в дереве, считает дерево, а не автор записи
    (замер `C17`).
    """
    cap = 10**MAX_LINE_NUMBER_DIGITS
    return sum(
        1
        for paths in name_index().values()
        for path in paths
        if (lines := long_target_lines(path)) is not None and lines >= cap
    )


def long_range_over_cap() -> int:
    """Насколько диапазон самого длинного файла индекса **больше** максимума обычного номера.

    Без этого замера потолок выглядел бы выведенным из дерева: понижение потолка казалось бы
    безразличным, хотя у дерева есть строки, которых четырьмя цифрами не выразить. Число
    отсчитывается от максимального номера, который читает обычная грамматика, — то есть оно
    само переснимается при правке потолка.
    """
    longest = max(
        (
            lines
            for paths in name_index().values()
            for path in paths
            if (lines := long_target_lines(path)) is not None
        ),
        default=0,
    )
    return longest - (10**MAX_LINE_NUMBER_DIGITS - 1)


#: Что стоит сразу за прочитанным числом и означает, что грамматика прочла **начало** числа
#: (усечение) или выбросила элемент диапазона/списка. Хвоста `(?![0-9])` в `LINE_NUMBER_SPEC`
#: хватает для первого случая; элемент списка мог бы отпасть и без цифры справа.
_TRUNC_DIGIT_RE: Final = re.compile(r"[0-9]")
_TRUNC_ELEMENT_RE: Final = re.compile(r"(?:[-\u2013\u2014]\s*[0-9]|,\s*[0-9])")


def truncation_kind(text: str, end: int) -> str | None:
    """Чем является продолжение сразу за прочитанным числом: усечение или выброшенный элемент."""
    tail = text[end : end + 2]
    if _TRUNC_DIGIT_RE.match(tail):
        return "усечение"
    if _TRUNC_ELEMENT_RE.match(tail):
        return "выброшенный элемент"
    return None


def number_end(grammar: re.Pattern[str], match: re.Match[str]) -> int:
    """Где кончается прочитанное число — сразу за последней прочитанной цифрой.

    У продолжения за числом стоит закрывающая кавычка, и она же делает класс максимальным по
    построению: число длиннее потолка под `CONTINUATION_RE` не попадает вовсе. Отнимать знак
    нельзя — попадёшь на последнюю цифру, и проба начнёт видеть усечение в каждом продолжении
    (замер на первой версии контроля: 10 ложных находок на `:222` и `:443`).
    """
    if "spec" in grammar.groupindex:
        return int(match.end("spec"))
    if "token" in grammar.groupindex:
        return int(match.end("token"))
    return int(match.end())


def maximality_problems() -> list[tuple[str, str]]:
    """Где обычная грамматика прочла не полный прогон цифр — по всей зоне и по всем классам."""
    problems: list[tuple[str, str]] = []
    for doc in гейт_путей.zone_documents():
        text = doc.read_text(encoding="utf-8")
        for cls, grammar in NORMAL_GRAMMARS.items():
            for match in grammar.finditer(text):
                kind = truncation_kind(text, number_end(grammar, match))
                if kind is not None:
                    problems.append((kind, f"{doc.name}: {cls} прочла {match.group(0)!r}"))
    return problems


def test_прочитанное_число_не_усекается_а_номер_длиннее_потолка_назван_реестром() -> None:
    """Десятый слой: грамматика читает полный прогон цифр, а число длиннее потолка обязано быть записано.

    Дефект был назван, но не был измерен: `ADR-067` п. 6.2 словами перечислил «номера длиннее
    четырёх цифр» как остаток. Замер показывает, что остаток не пустой и не безобидный: в зоне
    стоит начертание с шестизначным числом, обычная грамматика читает из него первые четыре
    цифры, и пятый слой держал запись на начертании, которого документ не писал. Теперь у
    носителя две стороны: прочитанное число обязано быть **полным** прогоном цифр, а число
    длиннее потолка — записью закрытого реестра.

    Контроль держит обе стороны: новая длинная форма без записи красна, запись без находки
    красна, и красен любой случай, когда обычная грамматика прочла начало числа или выбросила
    элемент диапазона.
    """
    facts = long_facts()
    problems: list[str] = []
    keys: set[tuple[str, str, int]] = set()

    for record in LONG_NUMBERS:
        key = (record.cls, record.doc, record.ordinal)
        if key in keys:
            problems.append(f"дубль закрытого реестра: {key}")
        keys.add(key)
        if record.cls not in LONG_CLASSES:
            problems.append(f"класс записи вне закрытого перечня: {record.cls!r} — {record.doc}")
        fact = facts.get(key)
        if fact is None:
            problems.append(
                f"запись стоит не на длинной форме: {key} — разбор больше не даёт такой формы "
                "(число стало короче потолка, документ потерял начертание или файл вышел из зоны)"
            )
            continue
        if record.raw != fact.raw:
            problems.append(
                f"{record.cls} {record.doc} #{record.ordinal}: реестр записал {record.raw!r}, "
                f"а тот же разбор даёт {fact.raw!r}: начертание обязано содержать все цифры"
            )

    unrecorded = sorted(set(facts) - keys)
    if unrecorded:
        problems.append(
            f"{len(unrecorded)} длинных форм не названы записью: "
            + "; ".join(
                f"{cls} {doc} #{ordinal} = {facts[(cls, doc, ordinal)].raw!r}"
                for cls, doc, ordinal in unrecorded[:6]
            )
        )

    kinds = Counter(kind for kind, _ in maximality_problems())
    if kinds["усечение"] > MAX_LONG_TRUNCATIONS:
        problems.append(
            f"{kinds['усечение']} раз(а) обычная грамматика прочла **начало** числа "
            f"(потолок {MAX_LONG_TRUNCATIONS}): хвост максимальнойности в `LINE_NUMBER_SPEC` "
            "снят, и реестр снова будет хранить число, которого документ не писал"
        )
    if kinds["выброшенный элемент"] > MAX_LONG_DROPPED:
        problems.append(
            f"{kinds['выброшенный элемент']} раз(а) из диапазона или списка выпал элемент "
            f"(потолок {MAX_LONG_DROPPED}): прочитанный набор номеров меньше названного"
        )

    assert not problems, "десятый слой не держит длинные номера: " + "; ".join(problems[:8])


def test_обычные_грамматики_не_читают_число_длиннее_потолка_а_проба_невырождена() -> None:
    """Пять грамматик refusают длинное число, а контроль максимальнойности имеет красный исход.

    Без хвоста `(?![0-9])` каждая грамматика читала бы из длинного числа его начало: у четырёх
    классов это выглядело бы как «номер вне диапазона», у прозы — как номер строки. Пробы
    невырожденные: для каждого класса показан и отказ обычной грамматики, и то, что тот же
    текст читает длинная грамматика.
    """
    samples = {
        LINE_FULL_CLASS: "ссылка ведёт на `docs/runbook/telegram-egress-proxy.md:10800`",
        LINE_CLASS_PARTIAL: "ссылка ведёт на `security/sessions.py:10800`",
        LINE_CLASS_BARE: "ссылка ведёт на `sessions.py:10800`",
        LINE_CLASS_PROSE: "в тексте строка 10800",
        LINE_CLASS_CONT: "в тексте `:10800`",
    }
    executed = 0
    for cls, sample in samples.items():
        assert NORMAL_GRAMMARS[cls].search(sample) is None, (
            f"обычная грамматика класса {cls!r} прочла число длиннее потолка из "
            f"{sample!r}: потолок цифр перестал быть общим для всех грамматик"
        )
        assert LONG_GRAMMARS[cls].search(sample) is not None, (
            f"длинная грамматика класса {cls!r} не прочла {sample!r}: контроль refusal-проб "
            "невырожден — отказ обычной грамматики нечем отличить от сломанной длинной"
        )
        executed += 1
    assert executed >= MIN_LONG_PROBE_FORMS, (
        f"проб на классы {executed}, ожидалось не меньше {MIN_LONG_PROBE_FORMS}: класс выпал из "
        "контроля, и вычеркнуть его из перечня грамматик стало бы зелёным"
    )

    # Максимальность числа на форме, похожей на живую: четыре цифры из пяти грамматика не
    # читает. Имя файла вправе начинаться с цифры (`0008_credentials_broker_token_store.py`),
    # поэтому левый край имени — не то, что держит хвост `(?![0-9])`.
    assert BARE_RE.search("sessions.py:35555") is None, (
        "голая форма прочла четыре цифры из пяти: хвост максимальнойности в `LINE_NUMBER_SPEC` "
        "снят, и реестр снова начал бы хранить число, которого документ не писал"
    )
    assert LINE_REF_RE.search("docs/runbook/telegram-egress-proxy.md:10800") is None, (
        "полная ссылка прочла начало пятизначного номера: грамматика первого слоя осталась без "
        "общей константы номера"
    )
    assert CONTINUATION_RE.search("`10800`") is None, (
        "продолжение прочло число без ведущего двоеточия: класс продолжения перестал "
        "различаться с голой формой"
    )

    # Оба исхода контроля обязаны быть наблюдаемыми: иначе у контроля нет красного отказа.
    assert (
        truncation_kind("файл.py:999999", 12) == "усечение"
    ), "контроль не опознал усечение числа: снятый хвост максимальнойности зелёным не станет"
    assert (
        truncation_kind("файл.py:12,3456789", 10) == "выброшенный элемент"
    ), "контроль не опознал выброшенный элемент списка: второй вид усечения остался бы незаметен"
    assert (
        truncation_kind("файл.py:123`", 11) is None
    ), "контроль видит усечение там, где числа нет: проба вырождена, и потолок нулю не держится"


def test_вердикт_длину_и_причину_длинного_номера_пересчитывает_дерево() -> None:
    """Длину числа, вердикт и файл выбирает дерево; автор записи называет только причину.

    Проверка сверяет пять вещей: вердикт записи совпадает с пересчётом; путь записан только при
    `один_файл`; длина числа равна числу цифр в прочитанном; основание датировано, называет
    ровно одно слово причины и ровно одно слово длины, и оба слова совпадают с пересчётом; у
    длинного продолжения предшествующей полной ссылки нет — наследовать путь ему нечего.

    Достижимость всех трёх вердиктов держится вызовами `long_verdict`, а не только зоной:
    `один_файл` достижим только на файле, чей диапазон длиннее потолка (`ADR-073` п. 3.3).
    """
    facts = long_facts()
    problems: list[str] = []

    for record in LONG_NUMBERS:
        fact = facts.get((record.cls, record.doc, record.ordinal))
        if fact is None:
            continue
        if fact.digits > MAX_LONG_DIGITS:
            problems.append(
                f"{record.doc} #{record.ordinal}: число в {fact.digits} цифр длиннее перечня "
                f"слов длины (потолок {MAX_LONG_DIGITS}): перечень обязан быть переснят замером"
            )
        if not BASIS_DATE_RE.search(record.basis):
            problems.append(f"{record.doc} #{record.ordinal}: основание без даты наблюдения")
        words = [reason for reason in LONG_REASONS if reason in record.basis]
        if len(words) != 1:
            problems.append(
                f"{record.doc} #{record.ordinal}: в основании {len(words)} слов причины, "
                "а должно быть ровно одно"
            )
        elif words[0] != record.reason:
            problems.append(
                f"{record.doc} #{record.ordinal}: основание называет причину {words[0]!r}, "
                f"а запись — {record.reason!r}"
            )
        length_words = [word for word in LONG_DIGIT_WORDS.values() if word in record.basis]
        if len(length_words) != 1:
            problems.append(
                f"{record.doc} #{record.ordinal}: в основании {len(length_words)} слов длины "
                "числа, а должно быть ровно одно"
            )
        elif length_words[0] != LONG_DIGIT_WORDS.get(fact.digits):
            problems.append(
                f"{record.doc} #{record.ordinal}: основание называет длину {length_words[0]!r}, "
                f"а прочитанное число — {fact.digits} цифр"
            )
        if fact.cls == LINE_CLASS_CONT and fact.nearest is not None:
            problems.append(
                f"{record.doc} #{record.ordinal}: у длинного продолжения появилась "
                f"предшествующая полная ссылка ({fact.nearest}): слой не наследует путь длинному "
                "числу, и этот случай обязан переснять замер, а не запись"
            )
        if fact.verdict not in LONG_VERDICTS:
            problems.append(
                f"{record.doc} #{record.ordinal}: дерево дало вердикт {fact.verdict!r} вне "
                f"закрытого перечня {list(LONG_VERDICTS)}"
            )
        if fact.target and fact.verdict != BARE_ONE_FILE:
            problems.append(
                f"{record.doc} #{record.ordinal}: вердикт {fact.verdict!r} записал файл "
                f"{fact.target!r}: «не нашли» обязано отличаться от «выбрали наугад»"
            )

    for record in LONG_NUMBERS:
        fact = facts.get((record.cls, record.doc, record.ordinal))
        if fact is not None and long_verdict(fact.cls, fact.fragment, fact.spec)[0] != fact.verdict:
            problems.append(
                f"{record.doc} #{record.ordinal}: вердикт дерева не сошёлся с пересчётом зоны"
            )

    counts = long_counts(facts)
    assert counts["out_of_range"] >= MIN_LONG_OUT_OF_RANGE, (
        f"вердиктов `вне_диапазона` {counts['out_of_range']}, ожидалось не меньше "
        f"{MIN_LONG_OUT_OF_RANGE}: перестал держаться случай «файл назван, а число в его "
        "диапазон не влезает»"
    )
    assert counts["no_path"] >= MIN_LONG_NO_PATH, (
        f"вердиктов `пути_нет` {counts['no_path']}, ожидалось не меньше {MIN_LONG_NO_PATH}: "
        "продолжения с длинным числом перестали быть названными без пути"
    )

    resolved = long_verdict(LINE_FULL_CLASS, "docs/HANDOFF.md", "10500")
    assert resolved[0] == BARE_ONE_FILE, (
        f"длинный номер на файле, чей диапазон длиннее потолка, дал {resolved!r}: слово "
        "`один_файл` стало недостижимым, и потолок цифр начал выглядеть выводом из дерева"
    )
    assert resolved[1] == "docs/HANDOFF.md", (
        f"длинный номер разрешился не тем файлом: {resolved[1]!r} — индекс имён читает "
        "хвост пути: второй файл того же имени выбирался бы наугад"
    )
    outside = long_verdict(LINE_FULL_CLASS, "docs/HANDOFF.md", "99999")
    assert outside == (OUT_OF_RANGE, ""), (
        f"тот же файл и число длиннее диапазона дали {outside!r}: разрешение перестало "
        "отличать «не влезает» от «лежит внутри»"
    )
    gone = long_verdict(LINE_CLASS_BARE, "netakogo_file.py", "10800")
    assert gone == (NO_PATH, ""), f"несуществующее имя дало {gone!r}: ветка `пути_нет` сломана"

    assert counts["range_files"] >= MIN_LONG_RANGE_FILES, (
        f"файлов с диапазоном строк не меньше потолка в индексе {counts['range_files']}, "
        f"ожидалось не меньше {MIN_LONG_RANGE_FILES}: `один_файл` для длинного номера стал бы "
        "словом без носителя"
    )
    assert counts["range_over_cap"] >= MIN_LONG_RANGE_OVER_CAP, (
        f"диапазон самого длинного файла индекса превышает потолок обычного номера на "
        f"{counts['range_over_cap']}: при нулевом зазоре потолок цифр выглядел бы «как длина "
        "файла», и его понижение не красило бы голову"
    )

    assert not problems, "десятый слой перестал пересчитывать дерево: " + "; ".join(problems[:8])


def test_числа_длинных_номеров_причин_и_потолок_цифр_не_оседают() -> None:
    """Границы десятого слоя: числа обязаны держаться, а не подстраиваться под оформление."""
    facts = long_facts()
    counts = long_counts(facts)
    floors = (
        (
            "длинных форм",
            counts["forms"],
            MIN_LONG_FORMS,
            "форм с числом длиннее потолка стало меньше замера: документ потерял начертание",
        ),
        (
            "записей реестра",
            counts["records"],
            MIN_LONG_RECORDS,
            "реестр осел: часть длинных чисел снова осталась без объяснения",
        ),
        (
            "документов с длинным числом",
            counts["docs"],
            MIN_LONG_DOCS,
            "домен сжался в один текст: зона слоя перестала быть разнодокументной",
        ),
        (
            "классов с длинным числом",
            counts["classes"],
            MIN_LONG_CLASSES,
            "усечение перестало быть свойством нескольких классов: одна грамматика вылетела из домена",
        ),
        (
            "разных длин числа",
            counts["lengths"],
            MIN_LONG_LENGTHS,
            "все длинные числа стали одной длины: перечень слов длины перестал быть измеренным",
        ),
        (
            "слов причины",
            counts["reasons"],
            MIN_LONG_REASONS,
            "причина осела: часть длинных чисел перестала быть названной",
        ),
        (
            "записей со словами длины",
            len(LONG_DIGIT_WORDS),
            MIN_LONG_DIGIT_WORDS,
            "закрытый перечень слов длины укоротился: новое число нечем было бы назвать",
        ),
        (
            "вердиктов `вне_диапазона`",
            counts["out_of_range"],
            MIN_LONG_OUT_OF_RANGE,
            "случай «файл назван, число в диапазон не влезает» перестал встречаться",
        ),
        (
            "вердиктов `пути_нет`",
            counts["no_path"],
            MIN_LONG_NO_PATH,
            "число без файла перестало называться вердиктом: форма стала бы ничем",
        ),
        (
            "записей-цитат границы",
            counts["citations"],
            MIN_LONG_CITATIONS,
            "оформление четвёртого слоя перестало цитировать собственную границу: форма исчезла бы из зоны, а не была бы названа",
        ),
        (
            "записей про вход SOCKS",
            counts["ports"],
            MIN_LONG_PORT_RECORDS,
            "рандучная проверка порта перестала быть в домене: число без пути осталось бы необъяснённым",
        ),
        (
            "записей из таблицы подмен",
            counts["matrix"],
            MIN_LONG_MATRIX_ROWS,
            "строка таблицы подмен перестала быть в домене: усечённое чтение осталось бы незамеченным",
        ),
        (
            "файлов с диапазоном длиннее потолка",
            counts["range_files"],
            MIN_LONG_RANGE_FILES,
            "в дереве не осталось файла, чей диапазон длиннее потолка: слово `один_файл` для длинного номера стало бы пустым",
        ),
        (
            "зазор над потолком номеров",
            counts["range_over_cap"],
            MIN_LONG_RANGE_OVER_CAP,
            "диапазон самого длинного файла перестал превышать максимум обычного номера: потолок цифр начал бы выглядеть выводом из дерева",
        ),
    )
    problems = [
        f"{name}: {value} вместо {floor} — {why}"
        for name, value, floor, why in floors
        if value < floor
    ]

    ceilings = (
        (
            "разрешённых длинных номеров в зоне",
            counts["resolved"],
            MAX_LONG_RESOLVED,
            "длинное число разрешилось файлом: потолок цифр обязан быть переснят замером, а не молча поднят",
        ),
        (
            "длинных форм в одном документе",
            counts["per_doc"],
            MAX_LONG_FORMS_PER_DOC,
            "в одном документе стало больше длинных форм, чем измерено: домен обязан быть переснят",
        ),
    )
    problems += [
        f"{name}: {value} при потолке {ceil} — {why}"
        for name, value, ceil, why in ceilings
        if value > ceil
    ]

    outside_words = [fact.verdict for fact in facts.values() if fact.verdict not in LONG_VERDICTS]
    if len(outside_words) > MAX_LONG_AMBIGUOUS:
        problems.append(
            f"{len(outside_words)} длинных форм получили вердикт вне перечня слоя "
            f"(потолок {MAX_LONG_AMBIGUOUS}): дереву потребовалось четвёртое слово — например "
            "`неоднозначно`, которого в перечне нет по замеру C21"
        )

    # Каждое слово закрытого перечня вердиктов обязано быть достижимым: фактом зоны или
    # вызовом пробы. Иначе пятое слово сидело бы в перечне бесплатно, и сужение правил
    # разрешения (два файла-мишени у одного хвоста) осталось бы незамеченным.
    reached = {fact.verdict for fact in facts.values()}
    probed = {
        long_verdict(LINE_CLASS_BARE, "docs/HANDOFF.md", "10500")[0],
        long_verdict(LINE_CLASS_PARTIAL, "docs/HANDOFF.md", "10500")[0],
        long_verdict(LINE_FULL_CLASS, "docs/HANDOFF.md", "10500")[0],
        long_verdict(LINE_FULL_CLASS, "docs/HANDOFF.md", "99999999")[0],
        long_verdict(LINE_FULL_CLASS, "apps/web/security/rate_limit.py", "999999")[0],
        long_verdict(LINE_CLASS_CONT, "docs/HANDOFF.md", "10500")[0],
    }
    unreachable = sorted(set(LONG_VERDICTS) - reached - probed)
    if unreachable:
        problems.append(
            f"слова вердиктов {unreachable} не извлекаются ни из одной формы зоны и ни из одной "
            "пробы: перечень стал шире правил разрешения, а проверка обязана требовать "
            "достижимости каждого слова"
        )
    if set(probed) - set(LONG_VERDICTS):
        problems.append(
            f"пробы слоя выводят вердикт вне перечня {sorted(set(probed) - set(LONG_VERDICTS))}"
        )

    for reason in LONG_REASONS:
        if not any(record.reason == reason for record in LONG_NUMBERS):
            problems.append(
                f"слово причины {reason!r} не стоит ни на одной записи: перечень причин стал бы длиннее домена"
            )
    if sorted(LONG_DIGIT_WORDS) != list(range(MAX_LINE_NUMBER_DIGITS + 1, MAX_LONG_DIGITS + 1)):
        problems.append(
            f"перечень слов длины числа больше не покрывает диапазон от "
            f"{MAX_LINE_NUMBER_DIGITS + 1} до {MAX_LONG_DIGITS} цифр: "
            f"{sorted(LONG_DIGIT_WORDS)}"
        )
    if len(set(LONG_DIGIT_WORDS.values())) != len(LONG_DIGIT_WORDS):
        problems.append("два разных числа цифр названы одним словом: словарь длины разошёлся")

    assert not problems, "границы десятого слоя осели: " + "; ".join(problems[:8])


def test_десятый_слой_не_заводит_второго_обхода_не_дублирует_реестры_и_не_трогает_окна() -> None:
    """Десятый слой отделён от чужих зон: ни новой грамматики пути, ни нового слова вердикта, ни окон.

    * классы длинного домена — четыре класса восьмого слоя плюс полная ссылка первого:
      `LINE_CLASSES` остаётся четырёхсловным, иначе домен восьмого и девятого слоёв передвинулся
      бы и потребовал пересъёмки `CLAIMS`, `LINE_CLAIMS` и `COINCIDENCES`;
    * ни одна длинная форма не читается обычной грамматикой своего класса, и ни одна обычная
      форма не записана в реестре длинных чисел: у начертания не бывает двух вердиктов;
    * слова вердиктов только унаследованные — второго словаря о том же свойстве дерева нет;
    * AST-проба запрещает аналитическим функциям слоя повторное чтение зоны и обход каталога,
      а разрешение имена берёт у общих `name_index` и `partial_candidates`;
    * перечень окон `CLAIM_WINDOWS` остаётся значением заказчика
      (ask `248c0fab-1e7a-41b0-a8bc-9d44ff641153`): ни один длинный номер в него не попал.
    """
    facts = long_facts()
    problems: list[str] = []

    if LINE_FULL_CLASS in LINE_CLASSES:
        problems.append(
            "полная ссылка вошла в `LINE_CLASSES`: домены восьмого и девятого слоёв передвинулись "
            "бы, а их реестры этого среза не переснимали"
        )
    if set(LONG_CLASSES) - set(LONG_GRAMMARS) or set(LONG_GRAMMARS) - set(LONG_CLASSES):
        problems.append("перечень классов и перечень грамматик разошлись: класс выпал из разбора")

    for fact in facts.values():
        if NORMAL_GRAMMARS[fact.cls].search(fact.raw) is not None:
            problems.append(
                f"{fact.doc} #{fact.ordinal}: начертание {fact.raw!r} читается и обычной "
                f"грамматикой класса {fact.cls!r}: у одного начертания два вердикта"
            )

    old_words = (
        set(CLAIM_VERDICTS)
        | set(PROSE_VERDICTS)
        | set(BARE_VERDICTS)
        | set(PARTIAL_VERDICTS)
        | set(CONT_VERDICTS)
        | set(COINCIDENCE_VERDICTS)
    )
    invented = set(LONG_VERDICTS) - old_words
    if invented:
        problems.append(
            f"десятый слой ввёл новые слова вердикта {sorted(invented)}: то же свойство дерева "
            "уже названо унаследованным словом"
        )

    # Начертание формы нормализуется снятием обратных кавычков: у реестра продолжений они не
    # хранятся (`token` — `:222`), а находка длинной грамматики даёт их полностью.
    def shape(cls: str, doc: str, raw: str) -> tuple[str, str, str]:
        return cls, doc, raw.strip("`")

    normal_shapes: set[tuple[str, str, str]] = set()
    for prose_record in PROSE_FORMS:
        normal_shapes.add(shape(LINE_CLASS_PROSE, prose_record.doc, prose_record.raw))
    for bare_record in BARE_FORMS:
        normal_shapes.add(shape(LINE_CLASS_BARE, bare_record.doc, bare_record.raw))
    for partial_record in PARTIAL_FORMS:
        normal_shapes.add(shape(LINE_CLASS_PARTIAL, partial_record.doc, partial_record.raw))
    for cont_record in CONTINUATIONS:
        normal_shapes.add(shape(LINE_CLASS_CONT, cont_record.doc, cont_record.token))
    # Ключ «класс + документ + который по счёту» у реестров разных слоёв совпадает, а вот
    # начертание совпасть не может: его читает либо обычная грамматика, либо длинная.
    double = {
        shape(fact.cls, fact.doc, fact.raw)
        for fact in facts.values()
        if shape(fact.cls, fact.doc, fact.raw) in normal_shapes
    }
    if double:
        problems.append(
            "одно начертание стоит и в реестре своего класса, и в реестре длинных чисел: "
            + "; ".join(f"{cls} {doc} {raw!r}" for cls, doc, raw in sorted(double)[:5])
        )

    claimed = {(claim.doc, claim.ref_raw) for claim in CLAIMS}
    if {(record.doc, record.raw) for record in LONG_NUMBERS} & claimed:
        problems.append(
            "длинное число стоит и в реестре полных ссылок `CLAIMS`: адрес получил бы два реестра"
        )

    problems.extend(customer_windows_intact())

    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    banned_calls = {
        "read_text",
        "walk",
        "scandir",
        "list" + "dir",
        "it" + "erdir",
        "glo" + "b",
    }
    analytic = {
        "long_candidates",
        "long_fragment",
        "long_spec",
        "long_verdict",
        "long_facts",
        "long_counts",
        "long_range_files",
        "long_range_over_cap",
        "long_target_lines",
        "truncation_kind",
        "number_end",
    }
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name not in analytic:
            continue
        calls = {
            call.func.attr
            for call in ast.walk(node)
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
        } | {
            call.func.id
            for call in ast.walk(node)
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
        }
        hit = sorted(calls & banned_calls)
        if hit:
            problems.append(
                f"функция {node.name} обращается к обходу каталога или повторному чтению зоны "
                f"({hit}): обход зоны остаётся одним вызовом `zone_documents()` у слоёв-сканеров, "
                "а `FORBIDDEN_SCANS` не ослаблен"
            )
        if (
            node.name == "long_candidates"
            and not {
                "paths_named",
                "partial_candidates",
            }
            <= calls
        ):
            problems.append(
                "`long_candidates` больше не берёт имена из общего индекса `name_index`: у "
                "разрешения голых имён появился второй источник"
            )
        if node.name == "long_facts" and "preceding_targets" not in calls:
            problems.append(
                "`long_facts` больше не спрашивает предшествующую ссылку у `preceding_targets` "
                "девятого слоя: срез завёл вторую грамматику пути"
            )
        names = {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}
        if node.name == "long_target_lines":
            if "LINE_REF_SUFFIXES" not in names:
                problems.append(
                    "`long_target_lines` больше не берёт суффиксы из закрытого `LINE_REF_SUFFIXES`: "
                    "у слоя появился второй перечень «что вообще бывает файлом-мишенью»"
                )
            for item in ast.walk(node):
                if (
                    isinstance(item, ast.Constant)
                    and isinstance(item.value, str)
                    and item.value.removeprefix(".") in LINE_REF_SUFFIXES
                ):
                    problems.append(
                        "в теле long_target_lines стоит литерал суффикса "
                        f"{item.value!r}: второй перечень суффиксов красит голову даже тогда, когда "
                        "набор совпадает с закрытым"
                    )

    assert not problems, "десятый слой залез в чужую зону: " + "; ".join(problems[:8])


def test_оформление_ADR_073_называет_реестр_границы_потолок_и_поправки() -> None:
    """Гейт десятого слоя без оформления не принимается, а снятый остаток обязан быть назван."""
    assert ADR_073.exists(), f"оформление гейта длинных номеров не найдено: {ADR_073}"
    text = ADR_073.read_text(encoding="utf-8")
    markers = [
        "MAX_LINE_NUMBER_DIGITS",
        "LINE_NUMBER_SPEC",
        "LONG_NUMBER_SPEC",
        "_NUMBER_DIGITS",
        "CONTINUATION_RE",
        "LINE_REF_RE",
        "PARTIAL_RE",
        "BARE_RE",
        "PROSE_RE",
        "LONG_FULL_RE",
        "LONG_PARTIAL_RE",
        "LONG_BARE_RE",
        "LONG_PROSE_RE",
        "LONG_CONT_RE",
        "LONG_GRAMMARS",
        "NORMAL_GRAMMARS",
        "LINE_FULL_CLASS",
        "LONG_CLASSES",
        "LINE_CLASSES",
        "LONG_VERDICTS",
        "LONG_REASONS",
        "LONG_MATRIX_REASON",
        "LONG_CITATION_REASON",
        "LONG_PORT_REASON",
        "LONG_DIGIT_WORDS",
        "FoundLong",
        "LongNumber",
        "LongFact",
        "LONG_NUMBERS",
        "scan_long",
        "long_facts",
        "long_counts",
        "long_verdict",
        "long_candidates",
        "long_fragment",
        "long_range_files",
        "long_range_over_cap",
        "truncation_kind",
        "maximality_problems",
        "MAX_LONG_TRUNCATIONS",
        "MAX_LONG_DROPPED",
        "MIN_LONG_FORMS",
        "MIN_LONG_RECORDS",
        "MIN_LONG_DOCS",
        "MIN_LONG_CLASSES",
        "MIN_LONG_LENGTHS",
        "MIN_LONG_REASONS",
        "MIN_LONG_DIGIT_WORDS",
        "MIN_LONG_OUT_OF_RANGE",
        "MIN_LONG_NO_PATH",
        "MIN_LONG_CITATIONS",
        "MIN_LONG_PORT_RECORDS",
        "MIN_LONG_MATRIX_ROWS",
        "MIN_LONG_RANGE_FILES",
        "MIN_LONG_RANGE_OVER_CAP",
        "MIN_LONG_PROBE_FORMS",
        "MAX_LONG_AMBIGUOUS",
        "MAX_LONG_RESOLVED",
        "MAX_LONG_FORMS_PER_DOC",
        "MAX_LONG_DIGITS",
        "FLOOR_FORMS_073",
        "MIN_MARKER_MENTIONS",
        "BASIS_DATE_RE",
        "FORBIDDEN_SCANS",
        "zone_documents()",
        "name_index",
        "partial_candidates",
        "preceding_targets",
        "spec_is_inside",
        "target_line_count",
        "paths_named",
        "M07",
        "CLAIMS",
        "CLAIM_WINDOWS",
        "LINE_CLAIMS",
        "COINCIDENCES",
        "PROSE_FORMS",
        "BARE_FORMS",
        "PARTIAL_FORMS",
        "CONTINUATIONS",
        "SNAPSHOT_MARKERS",
        "LINE_REF_SUFFIXES",
        "LINE_REF_ROOTS",
        "MAX_INHERIT_GAP_CHARS",
        "NAMED_OCCURRENCE_THRESHOLD",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "ADR-067",
        "ADR-068",
        "ADR-069",
        "ADR-070",
        "ADR-071",
        "ADR-072",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта длинных номеров называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и текст раздела — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_073
        if text.count(f"{name} = {value}") == 0
    ]
    assert not no_number, (
        "оформление больше не называет границу её числом: имя границы без числа не отвечает на "
        f"вопрос, где именно граница осела — {no_number}"
    )

    section = _floor_section(text)
    rows = [line for line in section.splitlines() if line.startswith("   |")]
    in_table = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_073
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_073), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел оформления "
        f"`ADR-073`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_073)} — {in_table}"
    )

    carrier_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    grammar_bypass: list[str] = []
    cap_users = {
        "LINE_NUMBER_SPEC": {"_NUMBER_DIGITS"},
        "CONTINUATION_RE": {"MAX_LINE_NUMBER_DIGITS"},
        "LONG_NUMBER_SPEC": {"MAX_LINE_NUMBER_DIGITS"},
        "LONG_CONT_RE": {"MAX_LINE_NUMBER_DIGITS"},
        "_NUMBER_DIGITS": {"MAX_LINE_NUMBER_DIGITS"},
    }
    for node in ast.walk(carrier_tree):
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        if not isinstance(target, ast.Name) or value is None:
            continue
        if target.id == "FLOOR_FORMS_073":
            literals.extend(
                item.value
                for item in ast.walk(value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
        if target.id in cap_users:
            names = {item.id for item in ast.walk(value) if isinstance(item, ast.Name)}
            if not names & cap_users[target.id]:
                grammar_bypass.append(
                    f"присваивание {target.id} не ссылается на потолок цифр: у него появился "
                    "второй источник"
                )
            for item in ast.walk(value):
                if (
                    isinstance(item, ast.Constant)
                    and isinstance(item.value, str)
                    and ("{1," in item.value or "{5," in item.value)
                ):
                    grammar_bypass.append(
                        f"в присваивании {target.id} потолок цифр записан литералом"
                    )
        if target.id in {"LONG_FULL_RE", "LONG_PARTIAL_RE", "LONG_BARE_RE", "LONG_PROSE_RE"}:
            names = {item.id for item in ast.walk(value) if isinstance(item, ast.Name)}
            if "LONG_NUMBER_SPEC" not in names:
                grammar_bypass.append(
                    f"присваивание {target.id} не ссылается на LONG_NUMBER_SPEC: появился второй "
                    "источник потолка цифр"
                )
            if target.id == "LONG_PROSE_RE":
                if "PROSE_WORDS" not in names:
                    grammar_bypass.append(
                        "присваивание LONG_PROSE_RE не ссылается на PROSE_WORDS: слова прозы "
                        "получили второй перечень"
                    )
                for item in ast.walk(value):
                    if (
                        isinstance(item, ast.Constant)
                        and isinstance(item.value, str)
                        and PROSE_WORD_ALTERNATION_RE.search(item.value)
                    ):
                        grammar_bypass.append(
                            "в присваивании LONG_PROSE_RE стоит литерал альтернативы слов: "
                            "список PROSE_WORDS больше не единственный источник грамматики"
                        )
            elif "LINE_REF_SUFFIXES" not in names:
                grammar_bypass.append(
                    f"присваивание {target.id} не ссылается на LINE_REF_SUFFIXES: суффиксы "
                    "длинной грамматики получили второй перечень"
                )
        if target.id == "LONG_GRAMMARS":
            names = {item.id for item in ast.walk(value) if isinstance(item, ast.Name)}
            if (
                not {
                    "LONG_PROSE_RE",
                    "LONG_BARE_RE",
                    "LONG_PARTIAL_RE",
                    "LONG_CONT_RE",
                    "LONG_FULL_RE",
                }
                <= names
            ):
                grammar_bypass.append(
                    "словарь LONG_GRAMMARS больше не собирается из имён пяти грамматик: у класса "
                    "появился второй источник разбора"
                )
    assert not literals, (
        "числовые формы границ десятого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )
    assert not grammar_bypass, (
        "у потолка цифр или у длинных грамматик появился второй источник: "
        + "; ".join(grammar_bypass)
    )

    for name, path in (
        ("`ADR-067`", ADR_067),
        ("`ADR-068`", ADR_068),
    ):
        amended = path.read_text(encoding="utf-8")
        assert "ADR-073" in amended, (
            f"поправка к {name} больше не называет срез `ADR-073`: в ней остаётся текст, который "
            "объявляет номера длиннее четырёх цифр вне гейта и держит запись на усечённом числе"
        )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-073` занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-073`: следующий срез пришёл "
        "бы на занятый номер"
    )
    assert "ADR-073-line-number-cap-and-long-number-registry-gate.md" in agents, (
        "запись реестра слотов `AGENTS.md` перестала называть файл оформления десятого слоя: "
        "по записи читатель узнаёт, кем занят номер"
    )

    own = ADR_073.read_text(encoding="utf-8")
    found = [
        f"{cls}:{match.group(0)}"
        for cls, grammar in list(NORMAL_GRAMMARS.items()) + list(LONG_GRAMMARS.items())
        for match in grammar.finditer(own)
    ]
    assert not found, (
        "собственное оформление гейта содержит формы грамматик зоны (тот же урок, что у `ADR-068`, "
        f"`ADR-071` и `ADR-072`): формы называются словами, а не цитатами — {found[:6]}"
    )


# ==================================================================================================
# Одиннадцатый слой: граница строки внутри абзаца (`ADR-074`)
#
# Все десять прежних слоёв измеряли дальность **знаками**: `MAX_INHERIT_GAP_CHARS` (120) у
# продолжения и `MAX_COINCIDENCE_NEAR_CHARS` (250) у совпадения. Знаковая мера не видит
# границы строк: абзацем разбор считает блок до пустой строки, поэтому markdown-таблица —
# один абзац, а 120 знаков в ней накрывают несколько строк таблицы. Этот слой меряет ту же
# дальность **строками** и заводит над парами закрытый реестр.
# ==================================================================================================

ADR_074: Final = ROOT / "docs" / "adr" / "ADR-074-line-boundary-inside-paragraph-gate.md"

#: Два слова о том, на одной ли строке стоят форма и полная ссылка её абзаца.
RELATION_SAME_LINE: Final = "одна_строка"
RELATION_CROSS_LINE: Final = "разные_строки"
RELATION_LINE_VERDICTS: Final[tuple[str, ...]] = (RELATION_SAME_LINE, RELATION_CROSS_LINE)

#: Три слова о стороне: где лежит строка ссылки относительно строки формы.
RELATION_ABOVE: Final = "строка выше"
RELATION_SAME_SIDE: Final = "строка та же"
RELATION_BELOW: Final = "строка ниже"
RELATION_SIDES: Final[tuple[str, ...]] = (RELATION_ABOVE, RELATION_SAME_SIDE, RELATION_BELOW)

#: Два слова о том, чей путь у полной ссылки: тот же файл, в который разрешилась форма, или
#: другой. Чужие пары — ровно домен девятого слоя, и проверка П3 сверяет два числа.
RELATION_OWN_LINK: Final = "своя_ссылка"
RELATION_FOREIGN_LINK: Final = "чужая_ссылка"
RELATION_LINK_KINDS: Final[tuple[str, ...]] = (RELATION_OWN_LINK, RELATION_FOREIGN_LINK)

#: Строка markdown-таблицы. Таблица — один абзац, и именно поэтому знаковый потолок не видит
#: её строк: это и есть остаток `ADR-067` п. 6.3 в редакции поправки 2 («большие таблицы»).
TABLE_ROW_RE: Final = re.compile(r"^\s*\|")

# --- границы слоя (число каждой сверяется таблицей раздела 5 оформления `ADR-074`) --------------

MIN_RELATION_PAIRS: Final = 13
MIN_RELATION_RECORDS: Final = 13
MIN_RELATION_DOCS: Final = 3
MIN_RELATION_CLASSES: Final = 4
MIN_RELATION_FORMS: Final = 9
MIN_RELATION_LINKS: Final = 8
MIN_RELATION_OWN: Final = 5
MIN_RELATION_FOREIGN: Final = 8
MIN_RELATION_SAME_LINE: Final = 3
MIN_RELATION_CROSS_LINE: Final = 10
MIN_RELATION_ABOVE: Final = 6
MIN_RELATION_BELOW: Final = 4
MIN_RELATION_SAME_SIDE: Final = 3
MIN_RELATION_PARAGRAPH_SPAN: Final = 7
MIN_RELATION_TABLE_PARAGRAPHS: Final = 2
MIN_RELATION_CAP_TABLE_ROWS: Final = 5
MIN_RELATION_NEAR_CAP_TABLE_ROWS: Final = 11
MIN_RELATION_PROBE_FORMS: Final = 5

#: Самый большой переход через строку среди пар зоны (замер — 10), потолок стоит **на замере**.
MAX_RELATION_LINE_GAP: Final = 10
#: Для ссылки, которая даёт форме путь (своя ссылка), переход через строку не больше одной:
#: та же дальность, что `MAX_INHERIT_GAP_CHARS`, но измеренная строками.
MAX_RELATION_INHERIT_LINE_GAP: Final = 1
#: Полных ссылок на одну форму — не больше двух (замер — 2; у девятого слоя свой потолок).
MAX_RELATION_LINKS_PER_FORM: Final = 2
#: Чужая полная ссылка на **той же строке**, что и форма, — самая сильная привязка, и в зоне её
#: нет ни у одной пары: граница названа и держится пробой `RELATION_PROBES`.
MAX_RELATION_FOREIGN_SAME_LINE: Final = 0
#: Пар внутри таблицы в зоне пока нет; ноль держится отдельной пробой, а не молчанием.
MAX_TABLE_RELATIONS: Final = 0

#: Числовые формы границ одиннадцатого слоя — тот же приём, что `FLOOR_FORMS`, `FLOOR_FORMS_067`
#: … `FLOOR_FORMS_073`: литералы в кортеже запрещены AST-пробой, а число каждой границы обязано
#: стоять в строке таблицы границ раздела 5 оформления.
FLOOR_FORMS_074: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_RELATION_PAIRS", MIN_RELATION_PAIRS),
    ("MIN_RELATION_RECORDS", MIN_RELATION_RECORDS),
    ("MIN_RELATION_DOCS", MIN_RELATION_DOCS),
    ("MIN_RELATION_CLASSES", MIN_RELATION_CLASSES),
    ("MIN_RELATION_FORMS", MIN_RELATION_FORMS),
    ("MIN_RELATION_LINKS", MIN_RELATION_LINKS),
    ("MIN_RELATION_OWN", MIN_RELATION_OWN),
    ("MIN_RELATION_FOREIGN", MIN_RELATION_FOREIGN),
    ("MIN_RELATION_SAME_LINE", MIN_RELATION_SAME_LINE),
    ("MIN_RELATION_CROSS_LINE", MIN_RELATION_CROSS_LINE),
    ("MIN_RELATION_ABOVE", MIN_RELATION_ABOVE),
    ("MIN_RELATION_BELOW", MIN_RELATION_BELOW),
    ("MIN_RELATION_SAME_SIDE", MIN_RELATION_SAME_SIDE),
    ("MIN_RELATION_PARAGRAPH_SPAN", MIN_RELATION_PARAGRAPH_SPAN),
    ("MIN_RELATION_TABLE_PARAGRAPHS", MIN_RELATION_TABLE_PARAGRAPHS),
    ("MIN_RELATION_CAP_TABLE_ROWS", MIN_RELATION_CAP_TABLE_ROWS),
    ("MIN_RELATION_NEAR_CAP_TABLE_ROWS", MIN_RELATION_NEAR_CAP_TABLE_ROWS),
    ("MIN_RELATION_PROBE_FORMS", MIN_RELATION_PROBE_FORMS),
    ("MAX_RELATION_LINE_GAP", MAX_RELATION_LINE_GAP),
    ("MAX_RELATION_INHERIT_LINE_GAP", MAX_RELATION_INHERIT_LINE_GAP),
    ("MAX_RELATION_LINKS_PER_FORM", MAX_RELATION_LINKS_PER_FORM),
    ("MAX_RELATION_FOREIGN_SAME_LINE", MAX_RELATION_FOREIGN_SAME_LINE),
    ("MAX_TABLE_RELATIONS", MAX_TABLE_RELATIONS),
)


class LineRelation(NamedTuple):
    """Одна запись закрытого реестра пар «форма + полная ссылка её абзаца» (`ADR-074` п. 3)."""

    #: Класс формы — его пересчитывает дерево (`line_forms`).
    cls: str
    #: Документ зоны, в котором стоит форма.
    doc: str
    #: Начертание формы — для читаемости отказа; его тоже пересчитывает дерево.
    raw: str
    #: Который по счёту в документе среди форм этого класса — общий ключ всех реестров носителя.
    ordinal: int
    #: Путь полной ссылки, которую называет запись. Автор называет путь, а дерево проверяет,
    #: что такая ссылка в абзаце действительно стоит.
    link: str
    #: Датированное основание: почему переход через строку именно такой. Слово стороны обязано
    #: стоять в нём ровно один раз и совпасть с пересчётом дерева.
    basis: str


class RelationFact(NamedTuple):
    #: Пара и всё, что о ней знает дерево: обе позиции, обе дистанции и оба слова.
    cls: str
    doc: str
    ordinal: int
    raw: str
    #: Файл-мишень формы — тот, что дало разрешение (`line_forms`).
    source: str
    #: Путь полной ссылки абзаца.
    link: str
    own: bool
    link_kind: str
    #: Строка документа зоны: у формы и у ссылки.
    form_line: int
    link_line: int
    #: Строки формы и ссылки внутри абзаца (нумерация с нуля) — нужно пробе таблицы.
    form_row: int
    link_row: int
    #: Две дистанции: знаковая (унаследована от девятого слоя) и строковая (этот слой).
    char_gap: int
    line_gap: int
    verdict: str
    side: str
    #: Абзац занимает столько строк.
    paragraph_lines: int
    #: Хотя бы одна из двух строк — строка markdown-таблицы.
    table: bool


#: Закрытый реестр пар «форма + полная ссылка её абзаца» (`ADR-074` п. 3). Ключ — общий для всех
#: реестров носителя: «класс + документ + который по счёту в документе» плюс путь ссылки. Класс,
#: начертание, обе позиции, обе дистанции, вердикт и сторона — пересчитывает дерево; у автора
#: записи остаётся название чужого файла и датированное основание, в котором слово стороны стоит
#: ровно один раз и обязано совпасть с пересчётом.
LINE_RELATIONS: Final[tuple[LineRelation, ...]] = (
    LineRelation(
        cls="продолжение",
        doc="prod-accept-t106-auth-half.md",
        raw=":222",
        ordinal=1,
        link="apps/web/routes/login.py",
        basis="замер 2026-12-07: это ссылка, давшая продолжению путь (`ADR-067` п. 2.2); абзац "
        "протокола приёмки набран переносом, и ссылка на apps/web/routes/login.py попала на "
        "предыдущую строку того же абзаца (строка выше)",
    ),
    LineRelation(
        cls="продолжение",
        doc="prod-accept-t106-auth-half.md",
        raw=":222",
        ordinal=1,
        link="apps/web/security/rate_limit.py",
        basis="замер 2026-12-07: чужая полная ссылка того же абзаца, её файл покрывает тот же "
        "номер — пара записана и в `COINCIDENCES` (`ADR-072`); apps/web/security/rate_limit.py "
        "назван абзацем на две строки раньше (строка выше)",
    ),
    LineRelation(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:355",
        ordinal=1,
        link="apps/web/routes/sessions.py",
        basis="замер 2026-12-07: абзац протокола — перечень на 47 строк, и единственная полная "
        "ссылка на apps/web/routes/sessions.py стоит в нём через десять строк после формы; "
        "знаковый потолок девятого слоя её не отсекает (строка ниже)",
    ),
    LineRelation(
        cls="прозаическая",
        doc="prod-accept-t106-auth-half.md",
        raw="строках 822",
        ordinal=1,
        link="packages/identity/authorization.py",
        basis="замер 2026-12-07: пара из `COINCIDENCES` с вердиктом `не_покрывает` "
        "(`ADR-072` п. 6.5): packages/identity/authorization.py назван абзацем протокола раньше "
        "формы, номер в него не влезает (строка выше)",
    ),
    LineRelation(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:344",
        ordinal=2,
        link="apps/web/routes/sessions.py",
        basis="замер 2026-12-07: тот же перечень и та же ссылка на apps/web/routes/sessions.py, "
        "что и у предыдущей формы: одна строка таблицы перечня не разделяет их, но между "
        "позициями лежит пять строк абзаца (строка ниже)",
    ),
    LineRelation(
        cls="прозаическая",
        doc="prod-deploy-t105-r7b-web.md",
        raw="строка 127",
        ordinal=1,
        link="apps/web/security/authorization.py",
        basis="замер 2026-12-07: форма прозы и полная ссылка на apps/web/security/"
        "authorization.py написаны в одном предложении, то есть на одной строке: самая сильная "
        "привязка из возможных (строка та же)",
    ),
    LineRelation(
        cls="прозаическая",
        doc="prod-deploy-t105-r7b-web.md",
        raw="строка 127",
        ordinal=1,
        link="tests/integration/test_web_role_matrix.py",
        basis="замер 2026-12-07: чужая полная ссылка абзаца из `COINCIDENCES` — файл покрывает "
        "тот же номер; tests/integration/test_web_role_matrix.py назван абзацем протокола "
        "развёртывания раньше формы (строка выше)",
    ),
    LineRelation(
        cls="прозаическая",
        doc="prod-deploy-t105-r7b-web.md",
        raw="строки 187-195",
        ordinal=3,
        link="apps/web/routes/invitations.py",
        basis="замер 2026-12-07: форма прозы говорит «там же», а путь ей называет полная ссылка "
        "на apps/web/routes/invitations.py в том же абзаце протокола — на одну строку раньше "
        "формы (строка выше)",
    ),
    LineRelation(
        cls="прозаическая",
        doc="prod-deploy-t105-r7b-web.md",
        raw="строки 187-195",
        ordinal=3,
        link="tests/integration/test_web_role_matrix.py",
        basis="замер 2026-12-07: вторая чужая ссылка того же абзаца (пара `COINCIDENCES`): "
        "tests/integration/test_web_role_matrix.py назван на пять строк раньше формы, номер "
        "покрывается и там (строка выше)",
    ),
    LineRelation(
        cls="голое_имя",
        doc="prod-deploy-t112-first-account.md",
        raw="csrf.py:191",
        ordinal=1,
        link="apps/web/main.py",
        basis="замер 2026-12-07: голое имя разрешилось индексом имён (`ADR-068` п. 3.2), а "
        "полная ссылка абзаца на apps/web/main.py стоит в том же абзаце через две строки после "
        "формы; совпадение записано в `COINCIDENCES` (строка ниже)",
    ),
    LineRelation(
        cls="продолжение",
        doc="prod-deploy-t112-first-account.md",
        raw=":222",
        ordinal=1,
        link="apps/web/routes/login.py",
        basis="замер 2026-12-07: продолжение и полная ссылка на apps/web/routes/login.py "
        "написаны в одном предложении протокола развёртывания, то есть на одной строке "
        "(строка та же)",
    ),
    LineRelation(
        cls="продолжение",
        doc="prod-deploy-t112-first-account.md",
        raw=":222",
        ordinal=2,
        link="apps/web/routes/login.py",
        basis="замер 2026-12-07: второе продолжение того же протокола — тоже одно предложение с "
        "полной ссылкой на apps/web/routes/login.py (строка та же)",
    ),
    LineRelation(
        cls="продолжение",
        doc="prod-deploy-t112-first-account.md",
        raw=":222",
        ordinal=2,
        link="apps/web/security/rate_limit.py",
        basis="замер 2026-12-07: чужая ссылка абзаца на apps/web/security/rate_limit.py "
        "отделена от продолжения знаком и одной строкой: это самая близкая чужая пара зоны "
        "по знаковой мере и по строковой (строка ниже)",
    ),
)

#: Пять проб, которыми держатся нулевые и предельные потолки слоя. Зона их не даёт, а молчать
#: эти границы не должны: у пробы тот же пересчёт `relation_between`, что у зоны. Поле
#: `over_cap` называет, какой именно потолок проба переходит, и каждый из пяти назван ровно
#: один раз (проверка П2).
FORM_MARKER: Final = "@@форма@@"
LINK_MARKER: Final = "@@ссылка@@"


class RelationProbe(NamedTuple):
    """Подставной абзац с двумя отмеченными позициями и ожидаемым пересчётом."""

    name: str
    own: bool
    paragraph: str
    expect_verdict: str
    expect_side: str
    expect_gap: int
    expect_table: bool
    expect_links: int
    over_cap: str


PROBE_TABLE_ROW: Final = "table"
PROBE_FOREIGN_SAME_LINE: Final = "foreign_same_line"
PROBE_LINE_GAP: Final = "line_gap"
PROBE_INHERIT_GAP: Final = "inherit_gap"
PROBE_LINKS_PER_FORM: Final = "links_per_form"

RELATION_PROBES: Final[tuple[RelationProbe, ...]] = (
    RelationProbe(
        name="таблица_разные_строки",
        own=False,
        paragraph=(
            "| Класс | Что стоит в строке |\n"
            "| @@форма@@ `sessions.py:326–329` | клетка таблицы | \n"
            "| ссылка @@ссылка@@ `apps/web/routes/sessions.py:322` | другая клетка |"
        ),
        expect_verdict=RELATION_CROSS_LINE,
        expect_side=RELATION_BELOW,
        expect_gap=1,
        expect_table=True,
        expect_links=1,
        over_cap=PROBE_TABLE_ROW,
    ),
    RelationProbe(
        name="чужая_ссылка_на_одной_строке",
        own=False,
        paragraph=(
            "@@форма@@ `sessions.py:326` и полная ссылка @@ссылка@@ "
            "`apps/web/routes/sessions.py:322` в одном предложении"
        ),
        expect_verdict=RELATION_SAME_LINE,
        expect_side=RELATION_SAME_SIDE,
        expect_gap=0,
        expect_table=False,
        expect_links=1,
        over_cap=PROBE_FOREIGN_SAME_LINE,
    ),
    RelationProbe(
        name="зазор_больше_потолка_строк",
        own=False,
        paragraph=(
            "@@форма@@ `sessions.py:326` — форма в первой строке абзаца\n"
            "строка перечня один\n"
            "строка перечня два\n"
            "строка перечня три\n"
            "строка перечня четыре\n"
            "строка перечня пять\n"
            "строка перечня шесть\n"
            "строка перечня семь\n"
            "строка перечня восемь\n"
            "строка перечня девять\n"
            "строка перечня десять\n"
            "строка перечня одиннадцать\n"
            "ссылка @@ссылка@@ `apps/web/routes/sessions.py:322` — тринадцатая строка"
        ),
        expect_verdict=RELATION_CROSS_LINE,
        expect_side=RELATION_BELOW,
        expect_gap=12,
        expect_table=False,
        expect_links=1,
        over_cap=PROBE_LINE_GAP,
    ),
    RelationProbe(
        name="унаследованный_зазор_больше_одной_строки",
        own=True,
        paragraph=(
            "@@форма@@ `:322` — продолжение в первой строке\n"
            "строка перечня один\n"
            "строка перечня два\n"
            "ссылка @@ссылка@@ `apps/web/routes/sessions.py:322` — четвёртая строка"
        ),
        expect_verdict=RELATION_CROSS_LINE,
        expect_side=RELATION_BELOW,
        expect_gap=3,
        expect_table=False,
        expect_links=1,
        over_cap=PROBE_INHERIT_GAP,
    ),
    RelationProbe(
        name="три_ссылки_на_одну_форму",
        own=False,
        paragraph=(
            "@@форма@@ `sessions.py:326` — одна форма\n"
            "ссылка @@ссылка@@ `apps/web/routes/sessions.py:322` — первая\n"
            "ссылка `apps/web/security/sessions.py:355` — вторая\n"
            "ссылка `apps/web/main.py:210` — третья"
        ),
        expect_verdict=RELATION_CROSS_LINE,
        expect_side=RELATION_BELOW,
        expect_gap=1,
        expect_table=False,
        expect_links=3,
        over_cap=PROBE_LINKS_PER_FORM,
    ),
)


def relation_side(line_gap: int) -> str:
    """Слово стороны по строковой дистанции: выше / та же / ниже."""
    if line_gap < 0:
        return RELATION_ABOVE
    if line_gap > 0:
        return RELATION_BELOW
    return RELATION_SAME_SIDE


def relation_between(
    paragraph: str, form_offset: int, link_offset: int
) -> tuple[int, int, str, str, int, int, bool]:
    """Одна точка пересчёта пары: обе дистанции, вердикт, сторона, обе строки абзаца, таблица.

    Её же вызывают пробы (`RELATION_PROBE_FORMS`): у пробы и у зоны один и тот же пересчёт,
    иначе достижимость нулевых потолков проверялась бы по другому правилу.
    """
    form_row = paragraph.count("\n", 0, form_offset)
    link_row = paragraph.count("\n", 0, link_offset)
    lines = paragraph.split("\n")
    char_gap = link_offset - form_offset
    line_gap = link_row - form_row
    table = bool(TABLE_ROW_RE.match(lines[form_row]) or TABLE_ROW_RE.match(lines[link_row]))
    return (
        char_gap,
        line_gap,
        RELATION_SAME_LINE if line_gap == 0 else RELATION_CROSS_LINE,
        relation_side(line_gap),
        form_row,
        link_row,
        table,
    )


def paragraph_links(paragraph: str) -> tuple[tuple[str, int], ...]:
    """Все полные ссылки абзаца: путь и позиция **первого** упоминания — по порядку в абзаце.

    Отличие от `paragraph_targets` девятого слоя только одно: оттуда исключён собственный путь
    формы, а здесь он остаётся — слою нужны и ссылки, которые дают форме путь. Грамматика та же
    (`LINE_REF_RE`), второго чтения путей срез не заводил, и проверка П5 сверяет два разбора
    на всём домене.
    """
    found: dict[str, int] = {}
    for match in LINE_REF_RE.finditer(paragraph):
        found.setdefault(match.group(0).split(":", 1)[0], match.start())
    return tuple(sorted(found.items(), key=lambda item: item[1]))


def line_doc_lines() -> dict[tuple[str, str, int], int]:
    """Строка документа зоны для каждой формы домена — из того же разбора, что и сама форма.

    Второго прохода по зоне не заводилось: поле `doc_line` несут все четыре находки
    (`FoundProse`, `FoundBare`, `FoundPartial`, `FoundForm`) с первого и пятого слоёв, и новый
    слой только переключает ключ — как `line_offsets` девятого слоя делал со смещением.
    """
    positions: dict[tuple[str, str, int], int] = {}
    for prose in scan_prose():
        positions[(LINE_CLASS_PROSE, prose.doc, prose.ordinal)] = prose.doc_line
    for bare in scan_bare():
        positions[(LINE_CLASS_BARE, bare.doc, bare.ordinal)] = bare.doc_line
    for partial in scan_partial():
        positions[(LINE_CLASS_PARTIAL, partial.doc, partial.ordinal)] = partial.doc_line
    for cont in scan_continuations():
        positions[(LINE_CLASS_CONT, cont.doc, cont.ordinal)] = cont.doc_line
    return positions


def line_relations() -> dict[tuple[str, str, int, str], RelationFact]:
    """Все пары домена: форма четырёх классов, которую дерево разрешило в файл и в номер, и
    каждая полная ссылка её абзаца — своя или чужая.

    Домен формы — тот же, что у восьмого и девятого слоёв (`line_forms`): ни новой грамматики,
    ни нового класса ссылок, ни второго обхода каталога (`FORBIDDEN_SCANS`, один вызов
    `гейт_путей.zone_documents()`). Абзац и обе позиции приходят из уже сохранённого разбора.
    """
    forms = line_forms()
    paragraphs = line_paragraphs()
    offsets = line_offsets()
    doc_lines = line_doc_lines()
    facts: dict[tuple[str, str, int, str], RelationFact] = {}
    for key, form in forms.items():
        paragraph = paragraphs[key]
        form_line = doc_lines[key]
        for link, position in paragraph_links(paragraph):
            char_gap, line_gap, verdict, side, form_row, link_row, table = relation_between(
                paragraph, offsets[key], position
            )
            own = link == form.source
            facts[(form.cls, form.doc, form.ordinal, link)] = RelationFact(
                cls=form.cls,
                doc=form.doc,
                ordinal=form.ordinal,
                raw=form.raw,
                source=form.source,
                link=link,
                own=own,
                link_kind=RELATION_OWN_LINK if own else RELATION_FOREIGN_LINK,
                form_line=form_line,
                link_line=form_line + line_gap,
                form_row=form_row,
                link_row=link_row,
                char_gap=char_gap,
                line_gap=line_gap,
                verdict=verdict,
                side=side,
                paragraph_lines=paragraph.count("\n") + 1,
                table=table,
            )
    return facts


def table_row_reach(paragraph: str, cap: int) -> int:
    """Сколько строк таблицы накрывает потолок в `cap` знаков при самой короткой строке.

    Это и есть «мера, не читающая путь текстом»: она считает строки абзаца, а не сравнивает
    пути. Отказ — не находка, а нарушение предпосылки: мера определяется только таблицей.
    """
    rows = [row for row in paragraph.split("\n") if TABLE_ROW_RE.match(row)]
    if not rows:
        raise ValueError("мера строк таблицы определяется только по таблице абзаца")
    shortest = min(len(row) for row in rows)
    return cap // shortest


def relation_table_reach(cap: int) -> int:
    """Худший случай по домену: наибольшее число строк таблицы под одним знаковым потолком."""
    return max(
        (
            table_row_reach(paragraph, cap)
            for paragraph in set(line_paragraphs().values())
            if any(TABLE_ROW_RE.match(row) for row in paragraph.split("\n"))
        ),
        default=0,
    )


def relation_counts(facts: dict[tuple[str, str, int, str], RelationFact]) -> dict[str, int]:
    """Числа, которые держат границы одиннадцатого слоя: их пересчитывает дерево."""
    per_form: dict[tuple[str, str, int], int] = {}
    for fact in facts.values():
        per_form[(fact.cls, fact.doc, fact.ordinal)] = (
            per_form.get((fact.cls, fact.doc, fact.ordinal), 0) + 1
        )
    return {
        "pairs": len(facts),
        "records": len(LINE_RELATIONS),
        "docs": len({fact.doc for fact in facts.values()}),
        "classes": len({fact.cls for fact in facts.values()}),
        "forms": len(per_form),
        "links": len({fact.link for fact in facts.values()}),
        "own": sum(1 for fact in facts.values() if fact.own),
        "foreign": sum(1 for fact in facts.values() if not fact.own),
        "same_line": sum(1 for fact in facts.values() if fact.verdict == RELATION_SAME_LINE),
        "cross_line": sum(1 for fact in facts.values() if fact.verdict == RELATION_CROSS_LINE),
        "above": sum(1 for fact in facts.values() if fact.side == RELATION_ABOVE),
        "below": sum(1 for fact in facts.values() if fact.side == RELATION_BELOW),
        "same_side": sum(1 for fact in facts.values() if fact.side == RELATION_SAME_SIDE),
        "min_span": min(fact.paragraph_lines for fact in facts.values()),
        "table_paragraphs": sum(
            1
            for paragraph in set(line_paragraphs().values())
            if any(TABLE_ROW_RE.match(row) for row in paragraph.split("\n"))
        ),
        "max_line_gap": max(abs(fact.line_gap) for fact in facts.values()),
        "max_inherit_gap": max(
            (abs(fact.line_gap) for fact in facts.values() if fact.own), default=0
        ),
        "max_per_form": max(per_form.values(), default=0),
        "foreign_same_line": sum(
            1 for fact in facts.values() if not fact.own and fact.verdict == RELATION_SAME_LINE
        ),
        "table_relations": sum(1 for fact in facts.values() if fact.table),
    }


def test_положение_формы_и_полной_ссылки_в_строке_названо_закрытым_реестром() -> None:
    """Каждая пара «форма + полная ссылка её абзаца» обязана быть записью, и наоборот.

    Девятый слой записывал только **чужие** ссылки абзаца и только там, где номер попадает в
    чужой файл. Слою нужна полная картина: у формы может быть и своя ссылка (та, что даёт путь),
    и чужая, которая номер не покрывает. Молча «разрешилась и ладно» больше не проходит: новая
    пара без записи красна, запись на исчезнувшей паре красна, дубль красен.
    """
    facts = line_relations()
    problems: list[str] = []
    keys: set[tuple[str, str, int, str]] = set()

    for record in LINE_RELATIONS:
        key = (record.cls, record.doc, record.ordinal, record.link)
        if key in keys:
            problems.append(
                f"запись {record.cls} {record.doc} #{record.ordinal} {record.link} повторяется: "
                "две записи на одну пару позволяют спрятать вторую ссылку абзаца"
            )
            continue
        keys.add(key)
        fact = facts.get(key)
        if fact is None:
            problems.append(
                f"запись {record.cls} {record.doc} #{record.ordinal} ({record.raw!r}, "
                f"{record.link}) стоит на паре, которой дерево больше не находит: абзац потерял "
                "полную ссылку, форма перестала разрешаться или ссылка стала другой"
            )
            continue
        if record.raw != fact.raw or record.cls != fact.cls:
            problems.append(
                f"{record.doc} #{record.ordinal}: запись называет начертание {record.raw!r}, а "
                f"разбор даёт {fact.raw!r}: класс и начертание пересчитывает дерево"
            )

    missing = sorted(set(facts) - keys)
    if missing:
        problems.append(
            f"дерево находит {len(missing)} пар без записи: "
            + "; ".join(f"{cls} {doc} #{ordinal} {link}" for cls, doc, ordinal, link in missing[:5])
        )

    if len(facts) < MIN_RELATION_PAIRS:
        problems.append(
            f"пар «форма + полная ссылка абзаца» {len(facts)}, ожидалось не меньше "
            f"{MIN_RELATION_PAIRS}: домен слоя сузился бы вместе с доменом восьмого слоя"
        )
    if len(LINE_RELATIONS) < MIN_RELATION_RECORDS:
        problems.append(
            f"записей в реестре {len(LINE_RELATIONS)}, ожидалось не меньше {MIN_RELATION_RECORDS}"
        )

    per_form: dict[tuple[str, str, int], list[str]] = {}
    for fact in facts.values():
        per_form.setdefault((fact.cls, fact.doc, fact.ordinal), []).append(fact.link)
    for form_key, links in sorted(per_form.items()):
        if len(links) > MAX_RELATION_LINKS_PER_FORM:
            problems.append(
                f"у формы {form_key[0]} {form_key[1]} #{form_key[2]} {len(links)} полных ссылок абзаца при "
                f"потолке {MAX_RELATION_LINKS_PER_FORM}: {sorted(links)} — абзац стал слишком "
                "большим, чтобы ссылка отвечала на вопрос «о каком файле номер»"
            )

    assert not problems, "реестр пар «форма и ссылка абзаца» разошёлся с деревом: " + "; ".join(
        problems
    )


def test_границу_строки_сторону_и_принадлежность_ссылки_пересчитывает_дерево() -> None:
    """Автор записи называет путь и дату; всё остальное — строки, дистанции и слова — дерево.

    Отдельно сверяются два независимых вывода одной величины: строка ссылки вычисляется из
    `link_line` (форма плюс строковая дистанция) и независимо — из начала абзаца, найденного по
    строке формы. Разойдутся — краснеет, хотя ни один из двух счётчиков сам по себе не выглядит
    сломанным.

    Третье требование того же контроля — связка `line_doc_lines` и `line_offsets`: начало
    абзаца, вычисленное из строки формы и смещения формы внутри абзаца, обязано попадать
    внутрь документа и не может стоять позже самой формы (`ADR-074` п. 2.2, замер `C31`).
    """
    facts = line_relations()
    paragraphs = line_paragraphs()
    offsets = line_offsets()
    doc_lines = line_doc_lines()
    problems: list[str] = []
    words: tuple[str, ...] = RELATION_SIDES

    for record in LINE_RELATIONS:
        key = (record.cls, record.doc, record.ordinal, record.link)
        fact = facts.get(key)
        if fact is None:
            continue
        if not record.basis or not BASIS_DATE_RE.search(record.basis):
            problems.append(f"{key}: основание записи не датировано")
        if record.link not in record.basis:
            problems.append(
                f"{key}: основание не называет путь ссылки {record.link}: без пути запись "
                "не отвечает, о какой ссылке абзаца речь"
            )
        named = [word for word in words if word in record.basis]
        if len(named) != 1:
            problems.append(
                f"{key}: в основании слов стороны {named}, а нужно ровно одно из "
                f"{list(words)}: два слова описывают пару, которой нет"
            )
        elif named[0] != fact.side:
            problems.append(
                f"{key}: основание называет {named[0]!r}, а дерево пересчитало {fact.side!r} "
                f"(строковая дистанция {fact.line_gap})"
            )
        if fact.verdict not in RELATION_LINE_VERDICTS or fact.side not in words:
            problems.append(f"{key}: пересчёт выдал слово вне закрытого перечня")
        if fact.link_kind not in RELATION_LINK_KINDS:
            problems.append(f"{key}: принадлежность ссылки вне закрытого перечня")

        if abs(fact.line_gap) > MAX_RELATION_LINE_GAP:
            problems.append(
                f"{key}: пара переходила бы {abs(fact.line_gap)} строк при потолке "
                f"{MAX_RELATION_LINE_GAP}: абзац вырос, и знаковая дальность больше не отвечает "
                "на вопрос о дальности строковой"
            )
        if fact.own and abs(fact.line_gap) > MAX_RELATION_INHERIT_LINE_GAP:
            problems.append(
                f"{key}: ссылка, дающая форме путь, отделена {abs(fact.line_gap)} строками при "
                f"потолке {MAX_RELATION_INHERIT_LINE_GAP}: унаследованный адрес ушёл через "
                "строку абзаца, и это обязан назвать новый замер"
            )

        paragraph = paragraphs[key[:3]]
        start_line = doc_lines[key[:3]] - paragraph.count("\n", 0, offsets[key[:3]])
        position = next(pos for path, pos in paragraph_links(paragraph) if path == record.link)
        derived = start_line + paragraph.count("\n", 0, position)
        if start_line < 1 or start_line > fact.form_line:
            problems.append(
                f"{key}: строка формы {fact.form_line} и смещение формы внутри абзаца "
                f"{offsets[key[:3]]} дают начало абзаца {start_line}: абзац не может начинаться "
                "раньше первой строки документа и не может стоять позже самой формы"
            )
        if derived != fact.link_line:
            problems.append(
                f"{key}: строка ссылки выведена из формы как {fact.link_line}, а из начала "
                f"абзаца — как {derived}: два счёта разъехались"
            )
        if derived != fact.form_line + fact.line_gap:
            problems.append(
                f"{key}: строковая дистанция {fact.line_gap} не согласована со строками"
            )

    # Две дистанции обязаны совпадать по знаку: у линейного текста не бывает, чтобы ссылка стояла
    # позже знаком и раньше строками. Отдельно сверяется и чужая половина: знаковый зазор обязан
    # совпасть с замером девятого слоя.
    coincidence = coincidence_facts()
    for key, fact in facts.items():
        if (fact.char_gap > 0) != (fact.line_gap > 0):
            problems.append(f"{key}: знаки знаковой и строковой дистанций разошлись")
        if not fact.own:
            other = coincidence.get(key)
            if other is None:
                problems.append(
                    f"{key}: чужая ссылка абзаца есть, а пары в `COINCIDENCES` нет: домены "
                    "девятого и одиннадцатого слоёв разошлись"
                )
            elif other.gap != fact.char_gap:
                problems.append(
                    f"{key}: знаковой зазор {fact.char_gap} не равен замеру девятого слоя "
                    f"{other.gap}"
                )

    assert not problems, "пересчёт границы строки не совпадает с записями: " + "; ".join(problems)


def test_числа_отношений_сторон_и_проб_не_оседают_а_нулевые_потолки_достижимы() -> None:
    """Границы слоя держат числа, а пять пустых на первый взгляд потолков reachable пробами.

    Ни одна проба не читает репозиторий: у неё тот же `relation_between`, что у зоны, поэтому
    «в зоне таких пар нет» нельзя получить молчанием грамматики.
    """
    facts = line_relations()
    counts = relation_counts(facts)
    floors = {
        "pairs": MIN_RELATION_PAIRS,
        "records": MIN_RELATION_RECORDS,
        "docs": MIN_RELATION_DOCS,
        "classes": MIN_RELATION_CLASSES,
        "forms": MIN_RELATION_FORMS,
        "links": MIN_RELATION_LINKS,
        "own": MIN_RELATION_OWN,
        "foreign": MIN_RELATION_FOREIGN,
        "same_line": MIN_RELATION_SAME_LINE,
        "cross_line": MIN_RELATION_CROSS_LINE,
        "above": MIN_RELATION_ABOVE,
        "below": MIN_RELATION_BELOW,
        "same_side": MIN_RELATION_SAME_SIDE,
        "min_span": MIN_RELATION_PARAGRAPH_SPAN,
    }
    low = [
        f"{name}: {counts[name]} < {floor}"
        for name, floor in floors.items()
        if counts[name] < floor
    ]
    assert not low, "домен одиннадцатого слоя осел ниже границы: " + "; ".join(low)

    ceilings = {
        "max_line_gap": MAX_RELATION_LINE_GAP,
        "max_inherit_gap": MAX_RELATION_INHERIT_LINE_GAP,
        "max_per_form": MAX_RELATION_LINKS_PER_FORM,
        "foreign_same_line": MAX_RELATION_FOREIGN_SAME_LINE,
        "table_relations": MAX_TABLE_RELATIONS,
    }
    over = [
        f"{name}: {counts[name]} > {cap}" for name, cap in ceilings.items() if counts[name] > cap
    ]
    assert not over, "одиннадцатый слой перешёл потолок: " + "; ".join(over)

    # Чужая половина домена обязанана совпадать с доменом девятого слоя числом.
    assert counts["foreign"] == len(coincidence_facts()), (
        f"чужих ссылок абзаца {counts['foreign']}, а пар девятого слоя {len(coincidence_facts())}: "
        "один и тот же абзац два слоя посчитали по-разному"
    )

    assert len(RELATION_PROBES) >= MIN_RELATION_PROBE_FORMS, (
        f"проб слоя {len(RELATION_PROBES)}, ожидалось не меньше {MIN_RELATION_PROBE_FORMS}: "
        "нулевой потолок без достижимости неотличим от молчания"
    )
    crossed: list[str] = []
    for probe in RELATION_PROBES:
        form_offset = probe.paragraph.index(FORM_MARKER)
        link_offset = probe.paragraph.index(LINK_MARKER)
        char_gap, line_gap, verdict, side, _, _, table = relation_between(
            probe.paragraph, form_offset, link_offset
        )
        links = len(paragraph_links(probe.paragraph))
        assert (
            verdict == probe.expect_verdict
        ), f"проба {probe.name}: вердикт {verdict!r}, ожидалось {probe.expect_verdict!r}"
        assert (
            side == probe.expect_side
        ), f"проба {probe.name}: сторона {side!r}, ожидалось {probe.expect_side!r}"
        assert (
            abs(line_gap) == probe.expect_gap
        ), f"проба {probe.name}: строковая дистанция {line_gap}, ожидалось {probe.expect_gap}"
        assert table == probe.expect_table, f"проба {probe.name}: признак таблицы разошёлся"
        assert (
            links == probe.expect_links
        ), f"проба {probe.name}: ссылок в абзаце {links}, ожидалось {probe.expect_links}"
        assert char_gap != 0, f"проба {probe.name}: позиции совпали, пара вырождена"

        if probe.over_cap == PROBE_TABLE_ROW:
            assert table, "проба таблицы не показывает таблицу"
            assert (
                counts["table_relations"] <= MAX_TABLE_RELATIONS
            ), "проба показывает таблицу в зоне — потолок нулю быть не может"
        elif probe.over_cap == PROBE_FOREIGN_SAME_LINE:
            if verdict != RELATION_SAME_LINE or probe.own:
                raise AssertionError("проба чужой ссылки на одной строке описывает не ту пару")
        elif probe.over_cap == PROBE_LINE_GAP:
            assert (
                abs(line_gap) > MAX_RELATION_LINE_GAP
            ), f"проба не переходит потолок {MAX_RELATION_LINE_GAP}: потолок нельзя поднять"
        elif probe.over_cap == PROBE_INHERIT_GAP:
            if not probe.own or abs(line_gap) <= MAX_RELATION_INHERIT_LINE_GAP:
                raise AssertionError(
                    f"проба не переходит потолок наследования {MAX_RELATION_INHERIT_LINE_GAP}"
                )
        elif probe.over_cap == PROBE_LINKS_PER_FORM:
            assert (
                links > MAX_RELATION_LINKS_PER_FORM
            ), f"проба не переходит потолок ссылок на форму {MAX_RELATION_LINKS_PER_FORM}"
        else:
            raise AssertionError(f"проба {probe.name} называет потолок вне закрытого перечня")
        crossed.append(probe.over_cap)
    assert len(set(crossed)) == len(crossed) == len(RELATION_PROBES), (
        "каждый потолок слоя обязан быть перейдён своей пробой, а названо: " + ", ".join(crossed)
    )

    # Слова слоя не имеют права пересекаться со словами прежних слоёв.
    old_words = (
        set(CLAIM_VERDICTS)
        | set(PROSE_VERDICTS)
        | set(BARE_VERDICTS)
        | set(PARTIAL_VERDICTS)
        | set(CONT_VERDICTS)
        | set(COINCIDENCE_VERDICTS)
        | set(COINCIDENCE_DIRECTIONS)
        | set(LONG_VERDICTS)
    )
    mine = set(RELATION_LINE_VERDICTS) | set(RELATION_SIDES) | set(RELATION_LINK_KINDS)
    clash = mine & old_words
    assert not clash, (
        f"слова одиннадцатого слоя пересекаются со словами прежних слоёв: {sorted(clash)} — "
        "одно свойство дерева не должно называться одним словом в двух значениях"
    )
    # Домен — те же четыре класса форм без пути, что у восьмого и девятого слоёв. Полная ссылка
    # в свой реестр не переезжает, и второй живой класс ссылок срез не заводил.
    classes = {fact.cls for fact in facts.values()}
    assert classes == set(LINE_CLASSES), (
        f"домен одиннадцатого слоя описывает классы {sorted(classes)}, ожидался закрытый перечень "
        f"{sorted(LINE_CLASSES)}: полная ссылка уже стоит в реестре `CLAIMS`"
    )
    assert LINE_FULL_CLASS not in classes, (
        "полная ссылка вошла в домен слоя: её адрес получил бы два реестра, а живой класс "
        "ссылок остаётся ровно один"
    )

    # Окна притязаний остаются значением заказчика (ask
    # `248c0fab-1e7a-41b0-a8bc-9d44ff641153`): ни одна пара слоя в перечень не попала, а две
    # названные записи стоят с прежними границами и числами. Домен перечня расширил срез
    # `ADR-076` по значению заказчика (ask `1f659ffe-0968-44bd-8193-b119a51c03b3`).
    intact = customer_windows_intact()
    assert not intact, (
        "перечень окон `CLAIM_WINDOWS` больше не держит пары значения заказчика: "
        + "; ".join(intact)
    )


def test_знаковый_потолок_накрывает_строки_таблицы_и_это_меряется_без_чтения_путей() -> None:
    """Смысл слоя: 120 и 250 знаков в таблице накрывают несколько её строк.

    Мера считает строки абзаца, а не сравнивает пути: «дальность наследования в больших
    таблицах» (`ADR-067` п. 6.3 в редакции поправки 2) до этого среза не была измерена ничем.
    Мера определяется только абзацами домена: второго обхода каталога слой не заводил.
    """
    spans = relation_table_reach(MAX_INHERIT_GAP_CHARS)
    near = relation_table_reach(MAX_COINCIDENCE_NEAR_CHARS)
    assert spans >= MIN_RELATION_CAP_TABLE_ROWS, (
        f"потолок {MAX_INHERIT_GAP_CHARS} знаков накрывает в худшем случае {spans} строк "
        f"таблицы абзацев домена, ожидалось не меньше {MIN_RELATION_CAP_TABLE_ROWS}: если это "
        "число станет единицей, знаковой меры хватило бы и строковый замер не нужен"
    )
    assert near >= MIN_RELATION_NEAR_CAP_TABLE_ROWS, (
        f"потолок {MAX_COINCIDENCE_NEAR_CHARS} знаков накрывает в худшем случае {near} строк "
        f"таблицы, ожидалось не меньше {MIN_RELATION_NEAR_CAP_TABLE_ROWS}"
    )
    assert (
        near > spans
    ), "два потолка знаков дают одну и ту же длину в строках: один из двух замеров бессмыслен"

    paragraphs = set(line_paragraphs().values())
    tables = [
        paragraph
        for paragraph in paragraphs
        if any(TABLE_ROW_RE.match(row) for row in paragraph.split("\n"))
    ]
    assert len(tables) >= MIN_RELATION_TABLE_PARAGRAPHS, (
        f"таблиц среди абзацев домена {len(tables)}, ожидалось не меньше "
        f"{MIN_RELATION_TABLE_PARAGRAPHS}: мера строк таблицы повисла бы без объекта измерения"
    )

    facts = line_relations()
    spans_by_pair = {fact.paragraph_lines for fact in facts.values()}
    assert min(spans_by_pair) >= MIN_RELATION_PARAGRAPH_SPAN, (
        f"самый короткий абзац с парой занимает {min(spans_by_pair)} строк при полу "
        f"{MIN_RELATION_PARAGRAPH_SPAN}: абзацы домена стали короткими, и строковая граница "
        "перестала что-то измерять"
    )

    # Отказ меры — предпосылка, а не находка: без таблицы она не определяется.
    try:
        table_row_reach("обычный абзац без таблицы", MAX_INHERIT_GAP_CHARS)
    except ValueError:
        pass
    else:
        raise AssertionError(
            "мера строк таблицы определилась на абзаце без таблицы: отказ обязан быть, иначе "
            "пустой замер выглядел бы как «таблиц в зоне нет»"
        )

    # Подставная таблица из пробы показывает то же самое: потолок знаков накрывает её строки.
    probe = next(p for p in RELATION_PROBES if p.over_cap == PROBE_TABLE_ROW)
    assert (
        table_row_reach(probe.paragraph, MAX_INHERIT_GAP_CHARS) >= 1
    ), "подставная таблица не измерилась: проба нулевого потолка не держит"


def test_одиннадцатый_слой_не_заводит_второго_обхода_второй_грамматики_и_не_трогает_окна() -> None:
    """Слой отделён от чужих зон: один разбор абзацев, одна грамматика ссылки, одно чтение путей.

    * строки формы приходят из `doc_line` четырёх находок — нового прохода по зоне нет;
    * `paragraph_links` читает ссылки той же `LINE_REF_RE`, что и первый слой, и обязана
      сходиться с `paragraph_targets` девятого слоя на всём домене;
    * аналитическим функциям слоя запрещены чтение файлов и обход каталога (`FORBIDDEN_SCANS`);
    * новый регулярный класс один — строка таблицы: второй грамматики пути срез не заводил.
    """
    paragraphs = line_paragraphs()
    for key, form in line_forms().items():
        paragraph = paragraphs[key]
        own = form.source
        foreign = dict(paragraph_targets(paragraph, own))
        links = {path: pos for path, pos in paragraph_links(paragraph) if path != own}
        assert links == foreign, (
            f"{key[:3]}: `paragraph_links` и `paragraph_targets` разошлись на наборах чужих "
            f"ссылок: {sorted(links)} против {sorted(foreign)} — два чтения путей обязаны "
            "сходиться, иначе домен девятого и одиннадцатого слоёв разъедется молча"
        )

    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    banned_calls = {"read_text", "walk", "scandir", "list" + "dir", "it" + "erdir", "glo" + "b"}
    analytic = {
        "relation_side",
        "relation_between",
        "paragraph_links",
        "line_doc_lines",
        "line_relations",
        "table_row_reach",
        "relation_table_reach",
        "relation_counts",
    }
    by_name: dict[str, ast.FunctionDef] = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in analytic
    }
    assert (
        set(by_name) == analytic
    ), f"в носителе не найдены функции одиннадцатого слоя: {sorted(analytic - set(by_name))}"
    for name, definition in by_name.items():
        banned = {
            inner.func.attr
            for inner in ast.walk(definition)
            if isinstance(inner, ast.Call)
            and isinstance(inner.func, ast.Attribute)
            and inner.func.attr in banned_calls
        }
        assert not banned, (
            f"функция {name} снова читает каталог или файл зоны напрямую: {sorted(banned)} — "
            "один обход `гейт_путей.zone_documents()` остаётся единственным"
        )

    # Единственная новая грамматика — строка таблицы; ссылок она не читает.
    assert TABLE_ROW_RE.pattern == r"^\s*\|", (
        "грамматика строки таблицы перестала быть описанием строки: читать пути ей нельзя, "
        "для ссылок есть `LINE_REF_RE`"
    )
    called = {
        inner.func.id
        for inner in ast.walk(by_name["line_relations"])
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
    }
    assert "paragraph_links" in called, (
        "`line_relations` больше не берёт ссылки абзаца у " + "`paragraph_links`: "
        "второго чтения путей срез не заводил, и расхождение двух перечней стало бы невидимым"
    )
    assigned = [
        inner
        for inner in ast.walk(by_name["paragraph_links"])
        if isinstance(inner, ast.Call)
        and isinstance(inner.func, ast.Attribute)
        and inner.func.attr == "finditer"
    ]
    assert assigned, (
        "`paragraph_links` больше не читает абзац грамматикой " + "`LINE_REF_RE`: "
        "проверять замкнутость ссылок нечем"
    )
    for name in ("paragraph_links", "line_relations"):
        assert not [
            node
            for node in ast.walk(by_name[name])
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "compile"
        ], f"{name} завела собственный шаблон пути: второй грамматики срез не заводил"

    for token in FORBIDDEN_SCANS:
        assert token not in Path(__file__).read_text(
            encoding="utf-8"
        ), f"носитель гейта снова использует {token!r}"

    # Ни одна ревизия Alembic и ни одна зависимость в срезе не заводились, окна заказчика
    # не тронуты (срез `ADR-076` расширил домен перечня, а не две названные записи).
    intact = customer_windows_intact()
    assert not intact, "перечень окон притязаний переснят: это значение заказчика — " + "; ".join(
        intact
    )


def test_оформление_ADR_074_называет_реестр_границы_пробы_и_поправки() -> None:
    """Гейт одиннадцатого слоя без оформления не принимается, а поправки обязаны остаться."""
    assert ADR_074.exists(), f"оформление гейта границы строки не найдено: {ADR_074}"
    text = ADR_074.read_text(encoding="utf-8")
    markers = [
        "TABLE_ROW_RE",
        "relation_between",
        "paragraph_links",
        "line_relations",
        "line_doc_lines",
        "RelationFact",
        "LineRelation",
        "LINE_RELATIONS",
        "relation_counts",
        "table_row_reach",
        "relation_table_reach",
        "RELATION_PROBES",
        "RelationProbe",
        "RELATION_LINE_VERDICTS",
        "RELATION_SIDES",
        "RELATION_LINK_KINDS",
        "RELATION_SAME_LINE",
        "RELATION_CROSS_LINE",
        "RELATION_ABOVE",
        "RELATION_BELOW",
        "RELATION_SAME_SIDE",
        "RELATION_OWN_LINK",
        "RELATION_FOREIGN_LINK",
        "MAX_RELATION_LINE_GAP",
        "MAX_RELATION_INHERIT_LINE_GAP",
        "MAX_RELATION_LINKS_PER_FORM",
        "MAX_RELATION_FOREIGN_SAME_LINE",
        "MAX_TABLE_RELATIONS",
        "FLOOR_FORMS_074",
        "MIN_RELATION_PAIRS",
        "MIN_RELATION_FOREIGN",
        "MIN_RELATION_CAP_TABLE_ROWS",
        "MIN_RELATION_NEAR_CAP_TABLE_ROWS",
        "MIN_RELATION_PROBE_FORMS",
        "MIN_RELATION_PARAGRAPH_SPAN",
        "MIN_MARKER_MENTIONS",
        "line_paragraphs",
        "line_offsets",
        "paragraph_targets",
        "COINCIDENCES",
        "MAX_INHERIT_GAP_CHARS",
        "MAX_COINCIDENCE_NEAR_CHARS",
        "LINE_REF_RE",
        "zone_documents()",
        "FORBIDDEN_SCANS",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "ADR-067",
        "ADR-068",
        "ADR-069",
        "ADR-070",
        "ADR-071",
        "ADR-072",
        "ADR-073",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
        "prod-accept-t106-auth-half.md",
        "prod-deploy-t105-r7b-web.md",
        "prod-deploy-t112-first-account.md",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта границы строки называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и перечень отметок — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_074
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
        for name, value in FLOOR_FORMS_074
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_074), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-074`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_074)} — {in_table}"
    )

    carrier_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    for node in ast.walk(carrier_tree):
        if not isinstance(node, ast.AnnAssign) or node.value is None:
            continue
        if isinstance(node.target, ast.Name) and node.target.id == "FLOOR_FORMS_074":
            literals.extend(
                item.value
                for item in ast.walk(node.value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
    assert not literals, (
        "числовые формы границ одиннадцатого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )

    for name, path in (("`ADR-067`", ADR_067), ("`ADR-072`", ADR_072)):
        amended = path.read_text(encoding="utf-8")
        assert "ADR-074" in amended, (
            f"поправка к {name} больше не называет срез `ADR-074`: в ней остаётся текст, который "
            "объявляет дальность наследования в таблицах измеренной только знаками"
        )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-074` занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-074`: следующий срез пришёл "
        "бы на занятый номер"
    )
    assert "ADR-074-line-boundary-inside-paragraph-gate.md" in agents, (
        "запись реестра слотов `AGENTS.md` перестала называть файл оформления одиннадцатого "
        "слоя: по записи читатель узнаёт, кем занят номер"
    )

    own = ADR_074.read_text(encoding="utf-8")
    found = [
        f"{cls}:{match.group(0)}"
        for cls, grammar in list(NORMAL_GRAMMARS.items()) + list(LONG_GRAMMARS.items())
        for match in grammar.finditer(own)
    ]
    assert not found, (
        "собственное оформление гейта содержит формы грамматик зоны (тот же урок, что у `ADR-068`, "
        f"`ADR-071`, `ADR-072` и `ADR-073`): формы называются словами, а не цитатами — {found[:6]}"
    )


# ==================================================================================================
# Двенадцатый слой: блок абзаца — врез и пункт списка (`ADR-075`)
# ==================================================================================================

ADR_075: Final = ROOT / "docs" / "adr" / "ADR-075-paragraph-block-attribution-boundary-gate.md"

#: Маркер начала пункта списка (`ADR-075` п. 2.1): строка абзаца, начинающаяся со знака маркера
#: и пробела. Отступ читается: вложенный подпункт — это следующий блок, а не часть родителя
#: (граница названа оформлением п. 6.4, отдельного признака вложенности грамматика не имеет).
#: Нумерованные пункты читаются так же, как маркированные: протоколы приёмки набраны перечнями
#: «1. … 2. …», и именно в них стоит самая широкая дальность притязания. Строка таблицы (`|`),
#: цитата (`>`) и заголовок (`#`) маркером не считаются.
LIST_ITEM_RE: Final = re.compile(r"^[ \t]*(?:[-*+]|\d{1,3}[.)])[ \t]+\S")

#: Два слова о том, чем является блок абзаца. Врез — кусок до первого маркера списка: он отвечает
#: за весь перечень. Пункт — кусок от маркера до следующего маркера.
BLOCK_LEAD: Final = "врез"
BLOCK_ITEM: Final = "пункт"
BLOCK_KINDS: Final[tuple[str, ...]] = (BLOCK_LEAD, BLOCK_ITEM)

#: Два слова о границе: форма и назвавший её токен лежат в одном блоке или в разных.
BLOCK_ONE: Final = "один_блок"
BLOCK_ACROSS: Final = "разные_блоки"
BLOCK_VERDICTS: Final[tuple[str, ...]] = (BLOCK_ONE, BLOCK_ACROSS)

#: Три слова о стороне: где лежит называющий блок относительно блока формы.
BLOCK_BEFORE: Final = "блок раньше"
BLOCK_IN: Final = "блок тот же"
BLOCK_AFTER: Final = "блок позже"
BLOCK_SIDES: Final[tuple[str, ...]] = (BLOCK_BEFORE, BLOCK_IN, BLOCK_AFTER)

#: Слова дальности в пунктах: основание записи обязано назвать число словесно, как `ADR-073`
#: заставлял называть длину числа. Слов ровно столько, какой у слоя потолок дальности: снять
#: слово из перечня — значит перестать описывать дальность, которую дерево правда считает.
BLOCK_DISTANCE_WORDS: Final[tuple[str, ...]] = (
    "один",
    "два",
    "три",
    "четыре",
    "пять",
    "шесть",
)

NAMED_MARKER: Final = "@@сущность@@"

# --- границы слоя (число каждой сверяется таблицей раздела 5 оформления `ADR-075`) --------------

MIN_BLOCK_RECORDS: Final = 15
MIN_BLOCK_CLAIM_FACTS: Final = 37
MIN_BLOCK_SAME: Final = 22
MIN_BLOCK_CROSS: Final = 15
MIN_BLOCK_DOCS: Final = 4
MIN_BLOCK_CLASSES: Final = 4
MIN_BLOCK_ENTITIES: Final = 12
MIN_BLOCK_FORMS: Final = 7
MIN_BLOCK_EARLIER: Final = 8
MIN_BLOCK_LATER: Final = 7
MIN_BLOCK_DISTANCES: Final = 5
MIN_BLOCK_NOISE_RECORDS: Final = 2
MIN_BLOCK_PAIRS: Final = 13
MIN_BLOCK_PAIR_SAME: Final = 11
MIN_BLOCK_PAIR_CROSS: Final = 2
MIN_BLOCK_PAIR_LATER: Final = 2
MIN_BLOCK_PARAGRAPHS: Final = 46
MIN_BLOCK_MARKED_PARAGRAPHS: Final = 24
MIN_BLOCK_LEAD_ITEM_PARAGRAPHS: Final = 5
MIN_BLOCK_PARAGRAPH_BLOCKS: Final = 11
MIN_BLOCK_CAP_ITEMS: Final = 1
MIN_BLOCK_NEAR_CAP_ITEMS: Final = 3
MIN_BLOCK_PROBE_FORMS: Final = 5

#: Самая широкая дальность притязания в пунктах (замер — шесть) и самая широкая дальность пары
#: (замер — две). Оба потолка стоят на замере: вырастет — красит, и переснять надо по замеру.
MAX_BLOCK_ITEM_GAP: Final = 6
MAX_BLOCK_PAIR_ITEM_GAP: Final = 2
#: Притязание, названное врезом абзаца, а не пунктом списка: в зоне таких нет. Ноль держится
#: пробой, а не молчанием грамматики (тот же приём, что `MAX_TABLE_RELATIONS` у `ADR-074`).
MAX_BLOCK_LEAD_NAMED: Final = 0
#: Пара «форма + полная ссылка», у которой ссылка стоит в более раннем пункте, чем форма.
MAX_BLOCK_PAIR_EARLIER: Final = 0
#: Самый широкий абзац домена: одиннадцать блоков (врез плюс десять пунктов, либо двенадцать
#: пунктов без вреза). Двенадцатый блок красит — разметка абзаца вышла за пределы замера.
MAX_BLOCK_BLOCKS: Final = 11

FLOOR_FORMS_075: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_BLOCK_RECORDS", MIN_BLOCK_RECORDS),
    ("MIN_BLOCK_CLAIM_FACTS", MIN_BLOCK_CLAIM_FACTS),
    ("MIN_BLOCK_SAME", MIN_BLOCK_SAME),
    ("MIN_BLOCK_CROSS", MIN_BLOCK_CROSS),
    ("MIN_BLOCK_DOCS", MIN_BLOCK_DOCS),
    ("MIN_BLOCK_CLASSES", MIN_BLOCK_CLASSES),
    ("MIN_BLOCK_ENTITIES", MIN_BLOCK_ENTITIES),
    ("MIN_BLOCK_FORMS", MIN_BLOCK_FORMS),
    ("MIN_BLOCK_EARLIER", MIN_BLOCK_EARLIER),
    ("MIN_BLOCK_LATER", MIN_BLOCK_LATER),
    ("MIN_BLOCK_DISTANCES", MIN_BLOCK_DISTANCES),
    ("MIN_BLOCK_NOISE_RECORDS", MIN_BLOCK_NOISE_RECORDS),
    ("MIN_BLOCK_PAIRS", MIN_BLOCK_PAIRS),
    ("MIN_BLOCK_PAIR_SAME", MIN_BLOCK_PAIR_SAME),
    ("MIN_BLOCK_PAIR_CROSS", MIN_BLOCK_PAIR_CROSS),
    ("MIN_BLOCK_PAIR_LATER", MIN_BLOCK_PAIR_LATER),
    ("MIN_BLOCK_PARAGRAPHS", MIN_BLOCK_PARAGRAPHS),
    ("MIN_BLOCK_MARKED_PARAGRAPHS", MIN_BLOCK_MARKED_PARAGRAPHS),
    ("MIN_BLOCK_LEAD_ITEM_PARAGRAPHS", MIN_BLOCK_LEAD_ITEM_PARAGRAPHS),
    ("MIN_BLOCK_PARAGRAPH_BLOCKS", MIN_BLOCK_PARAGRAPH_BLOCKS),
    ("MIN_BLOCK_CAP_ITEMS", MIN_BLOCK_CAP_ITEMS),
    ("MIN_BLOCK_NEAR_CAP_ITEMS", MIN_BLOCK_NEAR_CAP_ITEMS),
    ("MIN_BLOCK_PROBE_FORMS", MIN_BLOCK_PROBE_FORMS),
    ("MAX_BLOCK_ITEM_GAP", MAX_BLOCK_ITEM_GAP),
    ("MAX_BLOCK_PAIR_ITEM_GAP", MAX_BLOCK_PAIR_ITEM_GAP),
    ("MAX_BLOCK_LEAD_NAMED", MAX_BLOCK_LEAD_NAMED),
    ("MAX_BLOCK_PAIR_EARLIER", MAX_BLOCK_PAIR_EARLIER),
    ("MAX_BLOCK_BLOCKS", MAX_BLOCK_BLOCKS),
)


class ClaimBlock(NamedTuple):
    """Одна запись закрытого реестра притязаний, названных не своим пунктом (`ADR-075` п. 3)."""

    #: Класс формы — его пересчитывает дерево (`line_forms`).
    cls: str
    #: Документ зоны.
    doc: str
    #: Начертание формы — его тоже пересчитывает дерево.
    raw: str
    #: Который по счёту в документе формы этого класса — общий ключ реестров носителя.
    ordinal: int
    #: Сущность, названная другим пунктом того же абзаца.
    entity: str
    #: Датированное основание: обязано называть сущность, ровно одно слово стороны и ровно одно
    #: слово дальности, и оба обязаны совпасть с пересчётом дерева.
    basis: str


class ClaimBlockFact(NamedTuple):
    """Пересчёт блока для одной пары «форма + сущность» восьмого слоя."""

    cls: str
    doc: str
    ordinal: int
    raw: str
    entity: str
    #: Номер блока формы и номер блока, назвавшего сущность (нумерация с нуля).
    form_block: int
    named_block: int
    #: Сколько всего блоков в абзаце.
    blocks: int
    #: Дальность в пунктах, вердикт, сторона и род называющего блока.
    gap: int
    verdict: str
    side: str
    kind: str


class PairBlockFact(NamedTuple):
    """Пересчёт блока для одной пары «форма + полная ссылка» одиннадцатого слоя."""

    cls: str
    doc: str
    ordinal: int
    link: str
    own: bool
    form_block: int
    named_block: int
    blocks: int
    gap: int
    verdict: str
    side: str
    kind: str


class BlockProbe(NamedTuple):
    """Подставной абзац с двумя отмеченными позициями и ожидаемым пересчётом блоков."""

    name: str
    paragraph: str
    #: Чем отмечена вторая позиция: сущность притязания или полная ссылка пары.
    named: str
    expect_gap: int
    expect_verdict: str
    expect_side: str
    expect_kind: str
    expect_blocks: int
    #: Какой именно потолок слоя переходит эта проба.
    over_cap: str


PROBE_BLOCK_ITEM_GAP: Final = "block_item_gap"
PROBE_BLOCK_PAIR_ITEM_GAP: Final = "block_pair_item_gap"
PROBE_BLOCK_LEAD_NAMED: Final = "block_lead_named"
PROBE_BLOCK_PAIR_EARLIER: Final = "block_pair_earlier"
PROBE_BLOCK_BLOCKS: Final = "block_blocks"


#: Закрытый реестр притязаний, названных не тем пунктом абзаца, в котором стоит форма
#: (`ADR-075` п. 3). Ключ — тот же, что у записей `LINE_CLAIMS`: класс, документ, который по
#: счёту и сущность. Запись ставится только на притязание за границей пункта: притязание внутри
#: своего пункта записи не требует, и лишняя запись на нём красит голову.
CLAIM_BLOCKS: Final[tuple[ClaimBlock, ...]] = (
    ClaimBlock(
        cls="прозаическая",
        doc="tls-edge.md",
        raw="строки 22–24",
        ordinal=2,
        entity="log_credentials",
        basis="замер 2026-12-07: протокол TLS периметра называет выписывание токенов в журнал "
        "первым пунктом перечня, а форма стоит вторым пунктом про закрытый UDP: log_credentials "
        "лежит в пункте раньше, блок раньше, дальность один пункт",
    ),
    ClaimBlock(
        cls="прозаическая",
        doc="tls-edge.md",
        raw="строки 22–24",
        ordinal=2,
        entity="max_header_size",
        basis="замер 2026-12-07: ограничитель размера заголовка описан третьим пунктом того же "
        "перечня, а форма — вторым: max_header_size лежит в пункте позже, блок позже, дальность "
        "один пункт",
    ),
    ClaimBlock(
        cls="прозаическая",
        doc="tls-edge.md",
        raw="строки 22–24",
        ordinal=2,
        entity="rate_limit",
        basis="замер 2026-12-07: ограничитель частоты запросов назван третьим пунктом перечня "
        "про веб-сервер, форма — вторым пунктом про Caddy: rate_limit лежит в пункте позже, "
        "блок позже, дальность один пункт",
    ),
    ClaimBlock(
        cls="прозаическая",
        doc="tls-edge.md",
        raw="строки 22–24",
        ordinal=2,
        entity="read_header 10s",
        basis="замер 2026-12-07: таймаут чтения заголовка описан тем же третьим пунктом, что и "
        "размер заголовка, а форма — вторым: read_header 10s лежит в пункте позже, блок позже, "
        "дальность один пункт",
    ),
    ClaimBlock(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="routes/login.py:235, 256",
        ordinal=6,
        entity="locked_until",
        basis="замер 2026-12-07: протокол приёмки половинки авторизации — перечень из четырёх "
        "пунктов; поле блокировки адреса названо пунктом про счётчик неудач, форма — пунктом про "
        "окно перебора по адресу: locked_until в пункте раньше, блок раньше, дальность один пункт",
    ),
    ClaimBlock(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="routes/login.py:235, 256",
        ordinal=6,
        entity="audit_log",
        basis="замер 2026-12-07: отсутствие событий фазы B в журнале названо следующим пунктом "
        "того же перечня, а форма — предыдущим: audit_log в пункте позже, блок позже, дальность "
        "один пункт",
    ),
    ClaimBlock(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="routes/sessions.py:326–329",
        ordinal=3,
        entity="revoked_at",
        basis="замер 2026-12-07: форма стоит в перечне про чужой сеанс, а поле отзыва названо "
        "первым пунктом того же абзаца — там, где выход подтверждается базой: revoked_at в пункте "
        "раньше, блок раньше, дальность пять пунктов",
    ),
    ClaimBlock(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:355",
        ordinal=1,
        entity="expires_at",
        basis="замер 2026-12-07: абзац протокола — перечень на десять пунктов; срок idle- конца "
        "назван пунктом про idle-завершение, а форма — пунктом про немедленный отзыв другого "
        "держателя: expires_at в пункте позже, блок позже, дальность пять пунктов",
    ),
    ClaimBlock(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:355",
        ordinal=1,
        entity="last_seen_at",
        basis="замер 2026-12-07: время последней активности названо первым пунктом перечня про "
        "живой список сеансов, форма — пунктом про отзыв: last_seen_at в пункте раньше, блок "
        "раньше, дальность три пункта",
    ),
    ClaimBlock(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:355",
        ordinal=1,
        entity="token_hash",
        basis="замер 2026-12-07: хэш билета назван тем же первым пунктом перечня, что и живые "
        "строки сеансов, форма — пунктом про отзыв: token_hash в пункте раньше, блок раньше, "
        "дальность три пункта",
    ),
    ClaimBlock(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:344",
        ordinal=2,
        entity="expires_at",
        basis="замер 2026-12-07: форма во втором перечне протокола — пункте про различие «билета "
        "нет» и «билет отозван», а срок назван пунктом про idle-завершение: expires_at в пункте "
        "позже, блок позже, дальность четыре пункта",
    ),
    ClaimBlock(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:344",
        ordinal=2,
        entity="last_seen_at",
        basis="замер 2026-12-07: время последней активности названо первым пунктом перечня про "
        "живой список, а форма — пунктом про различие отказов: last_seen_at в пункте раньше, "
        "блок раньше, дальность четыре пункта",
    ),
    ClaimBlock(
        cls="частичный_путь",
        doc="prod-accept-t106-auth-half.md",
        raw="security/sessions.py:344",
        ordinal=2,
        entity="token_hash",
        basis="замер 2026-12-07: хэш билета назван тем же первым пунктом перечня про живые "
        "строки, форма — пунктом про различие отказов: token_hash в пункте раньше, блок раньше, "
        "дальность четыре пункта",
    ),
    ClaimBlock(
        cls="голое_имя",
        doc="ADR-064-document-test-path-reality-gate.md",
        raw="test_web_role_matrix.py:664",
        ordinal=1,
        entity="web_audit_outbox",
        basis="замер 2026-12-07: оформление гейта путей перечисляет правки; таблица допусков "
        "зовётся пунктом про журнал уведомлений, а форма — пунктом про остаток этого среза: "
        "web_audit_outbox в пункте раньше, блок раньше, дальность шесть пунктов",
    ),
    ClaimBlock(
        cls="продолжение",
        doc="prod-deploy-t112-first-account.md",
        raw=":222",
        ordinal=2,
        entity="ip_ban",
        basis="замер 2026-12-07: форма продолжения стоит в перечне про окна перебора по токенам, "
        "а счётчик по адресу назван следующим пунктом того же абзаца: ip_ban в пункте позже, "
        "блок позже, дальность один пункт",
    ),
)


#: Пять проб — по одной на каждый потолок слоя. Ни одна проба не читает репозиторий: у неё тот же
#: `block_between`, что у зоны, поэтому «в зоне таких случаев нет» нельзя получить молчанием
#: грамматики.
BLOCK_PROBES: Final[tuple[BlockProbe, ...]] = (
    BlockProbe(
        name="восемь пунктов, сущность в первом",
        paragraph="- первый пункт: @@сущность@@\n- второй пункт\n- третий пункт\n"
        "- четвёртый пункт\n- пятый пункт\n- шестой пункт\n- седьмой пункт\n"
        "- восьмой пункт: @@форма@@",
        named=NAMED_MARKER,
        expect_gap=7,
        expect_verdict=BLOCK_ACROSS,
        expect_side=BLOCK_BEFORE,
        expect_kind=BLOCK_ITEM,
        expect_blocks=8,
        over_cap=PROBE_BLOCK_ITEM_GAP,
    ),
    BlockProbe(
        name="пара через три пункта",
        paragraph="- @@форма@@ первый пункт\n- второй пункт\n- третий пункт\n"
        "- @@ссылка@@ четвёртый пункт",
        named=LINK_MARKER,
        expect_gap=3,
        expect_verdict=BLOCK_ACROSS,
        expect_side=BLOCK_AFTER,
        expect_kind=BLOCK_ITEM,
        expect_blocks=4,
        over_cap=PROBE_BLOCK_PAIR_ITEM_GAP,
    ),
    BlockProbe(
        name="сущность названа врезом",
        paragraph="Врез абзаца называет @@сущность@@ до перечня\n- @@форма@@ первый пункт\n"
        "- второй пункт",
        named=NAMED_MARKER,
        expect_gap=1,
        expect_verdict=BLOCK_ACROSS,
        expect_side=BLOCK_BEFORE,
        expect_kind=BLOCK_LEAD,
        expect_blocks=3,
        over_cap=PROBE_BLOCK_LEAD_NAMED,
    ),
    BlockProbe(
        name="ссылка в более раннем пункте",
        paragraph="- @@ссылка@@ первый пункт\n- второй пункт\n- @@форма@@ третий пункт",
        named=LINK_MARKER,
        expect_gap=2,
        expect_verdict=BLOCK_ACROSS,
        expect_side=BLOCK_BEFORE,
        expect_kind=BLOCK_ITEM,
        expect_blocks=3,
        over_cap=PROBE_BLOCK_PAIR_EARLIER,
    ),
    BlockProbe(
        name="двенадцать пунктов списка",
        paragraph="\n".join(
            (
                "- @@сущность@@ первый пункт",
                *(f"- пункт номер {index}" for index in range(2, 12)),
                "- @@форма@@ двенадцатый пункт",
            )
        ),
        named=NAMED_MARKER,
        expect_gap=11,
        expect_verdict=BLOCK_ACROSS,
        expect_side=BLOCK_BEFORE,
        expect_kind=BLOCK_ITEM,
        expect_blocks=12,
        over_cap=PROBE_BLOCK_BLOCKS,
    ),
)


def paragraph_blocks(paragraph: str) -> tuple[tuple[int, int, str], ...]:
    """Границы блоков абзаца: врез до первого маркера, затем пункт от маркера до маркера.

    Разбор идёт по строкам того же абзаца, который отдал `line_paragraphs`: второго деления на
    абзацы срез не заводил (`ADR-075` п. 2.1). Абзац без маркеров — один блок, и он врез.
    """
    starts: list[int] = []
    position = 0
    for row in paragraph.split("\n"):
        if LIST_ITEM_RE.match(row):
            starts.append(position)
        position += len(row) + 1
    marked = set(starts)
    edges = [0, *starts, len(paragraph)]
    blocks: list[tuple[int, int, str]] = []
    for index in range(len(edges) - 1):
        start, end = edges[index], edges[index + 1]
        if start == end:
            continue
        blocks.append((start, end, BLOCK_ITEM if start in marked else BLOCK_LEAD))
    return tuple(blocks)


def block_of(paragraph: str, offset: int) -> int:
    """Номер блока, в котором стоит позиция абзаца."""
    for index, (start, end, _) in enumerate(paragraph_blocks(paragraph)):
        if start <= offset < end:
            return index
    raise ValueError("позиция не попадает ни в один блок абзаца")


def block_by_markers(paragraph: str, offset: int) -> int:
    """Вторая независимая оценка номера блока: сколько строк-маркеров стоит до строки позиции.

    Если абзац начинается маркером, первого блока-вреза нет, и счётчик обязан дать тот же номер,
    что и границы: два счёта расходятся ровно на пропущенный врез и на строку самого маркера.
    """
    row_start = paragraph.rfind("\n", 0, offset) + 1
    counted = 0
    position = 0
    for row in paragraph.split("\n"):
        if position <= row_start and LIST_ITEM_RE.match(row):
            counted += 1
        position += len(row) + 1
    if counted == 0:
        return 0
    blocks = paragraph_blocks(paragraph)
    has_lead = bool(blocks) and blocks[0][2] == BLOCK_LEAD
    return counted - 1 + (1 if has_lead else 0)


def entity_offsets(paragraph: str, entity: str) -> tuple[int, ...]:
    """Позиции сущности в абзаце: только как целый токен в обратных кавычках.

    Грамматика та же `BACKTICK_RE`, что у закрытого определения сущности (`ADR-066` п. 2): второй
    разметки токенов срез не заводил, иначе перечни «что названо абзацем» разошлись бы молча.
    """
    return tuple(
        match.start(1) for match in BACKTICK_RE.finditer(paragraph) if match.group(1) == entity
    )


def block_between(
    paragraph: str, form_offset: int, named_offset: int
) -> tuple[int, int, int, int, str, str, str]:
    """Одна точка пересчёта пары блоков: оба номера, дальность, вердикт, сторона и род блока.

    Её же вызывают пробы: у пробы и у зоны один пересчёт, иначе достижимость нулевых потолков
    проверялась бы по другому правилу.
    """
    blocks = paragraph_blocks(paragraph)
    form_block = block_of(paragraph, form_offset)
    named_block = block_of(paragraph, named_offset)
    gap = abs(named_block - form_block)
    kind = blocks[named_block][2]
    if named_block < form_block:
        side = BLOCK_BEFORE
    elif named_block > form_block:
        side = BLOCK_AFTER
    else:
        side = BLOCK_IN
    return (
        form_block,
        named_block,
        len(blocks),
        gap,
        BLOCK_ONE if gap == 0 else BLOCK_ACROSS,
        side,
        kind,
    )


def block_distance_words(basis: str) -> tuple[int, ...]:
    """Какие слова дальности стоят в основании: число совпадений и сами числа."""
    found: list[int] = []
    for index, word in enumerate(BLOCK_DISTANCE_WORDS, start=1):
        if re.search(r"\b" + word + r"\b", basis):
            found.append(index)
    return tuple(found)


def claim_block_facts() -> dict[tuple[str, str, int, str], ClaimBlockFact]:
    """Блок для каждой пары «форма + сущность» восьмого слоя, кроме шумовых токенов.

    Домен — записи `LINE_CLAIMS` (`ADR-071`): ни новой грамматики формы, ни новой грамматики
    сущности, ни второго обхода каталога. Шумовые токены закрытого перечня `LINE_CLAIM_NOISE_TOKENS`
    из домена исключены: у них нет притязания, которому можно отвечать пунктом, и их число
    держится нижней границей, а не молчанием.
    """
    forms = line_forms()
    paragraphs = line_paragraphs()
    offsets = line_offsets()
    facts: dict[tuple[str, str, int, str], ClaimBlockFact] = {}
    for record in LINE_CLAIMS:
        key = (record.cls, record.doc, record.ordinal)
        if record.entity in LINE_CLAIM_NOISE_TOKENS or key not in forms:
            continue
        paragraph = paragraphs[key]
        positions = entity_offsets(paragraph, record.entity)
        if not positions:
            continue
        form_offset = offsets[key]
        form_block_index = block_of(paragraph, form_offset)
        nearest = min(
            positions, key=lambda position: abs(block_of(paragraph, position) - form_block_index)
        )
        form_block, named_block, blocks, gap, verdict, side, kind = block_between(
            paragraph, form_offset, nearest
        )
        facts[(record.cls, record.doc, record.ordinal, record.entity)] = ClaimBlockFact(
            cls=record.cls,
            doc=record.doc,
            ordinal=record.ordinal,
            raw=record.raw,
            entity=record.entity,
            form_block=form_block,
            named_block=named_block,
            blocks=blocks,
            gap=gap,
            verdict=verdict,
            side=side,
            kind=kind,
        )
    return facts


def pair_block_facts() -> dict[tuple[str, str, int, str], PairBlockFact]:
    """Блок для каждой пары «форма + полная ссылка» одиннадцатого слоя.

    Домен одиннадцатого слоя (`line_relations`) пересчитывается той же мерой: у слоя нет ни своей
    грамматики ссылки, ни своего чтения абзацев. На замере направление у двух доменов
    противоположное: притязания смотрят в более ранние пункты, пары — в более поздние.
    """
    paragraphs = line_paragraphs()
    offsets = line_offsets()
    facts: dict[tuple[str, str, int, str], PairBlockFact] = {}
    for key, fact in line_relations().items():
        paragraph = paragraphs[key[:3]]
        position = next(place for path, place in paragraph_links(paragraph) if path == fact.link)
        form_block, named_block, blocks, gap, verdict, side, kind = block_between(
            paragraph, offsets[key[:3]], position
        )
        facts[key] = PairBlockFact(
            cls=fact.cls,
            doc=fact.doc,
            ordinal=fact.ordinal,
            link=fact.link,
            own=fact.own,
            form_block=form_block,
            named_block=named_block,
            blocks=blocks,
            gap=gap,
            verdict=verdict,
            side=side,
            kind=kind,
        )
    return facts


def block_reach(paragraph: str, cap: int) -> int:
    """Сколько пунктов списка накрывает потолок в `cap` знаков при самом коротком пункте.

    Мера не читает путей и не сравнивает адреса: она считает длину блоков. Отказ — предпосылка, а
    не находка: без пунктов списка мера не определяется (тот же приём, что `table_row_reach`).
    """
    blocks = [block for block in paragraph_blocks(paragraph) if block[2] == BLOCK_ITEM]
    if not blocks:
        raise ValueError("мера блоков определяется только пунктами списка")
    shortest = min(end - start for start, end, _ in blocks)
    return cap // shortest


def domain_block_reach(cap: int) -> int:
    """Худший случай по домену: наибольшее число пунктов под одним знаковым потолком."""
    return max(
        (
            block_reach(paragraph, cap)
            for paragraph in set(line_paragraphs().values())
            if any(kind == BLOCK_ITEM for _, _, kind in paragraph_blocks(paragraph))
        ),
        default=0,
    )


def block_counts(
    claims: dict[tuple[str, str, int, str], ClaimBlockFact],
    pairs: dict[tuple[str, str, int, str], PairBlockFact],
) -> dict[str, int]:
    """Числа, которые держат границы двенадцатого слоя: их пересчитывает дерево."""
    cross = [fact for fact in claims.values() if fact.verdict == BLOCK_ACROSS]
    same = [fact for fact in claims.values() if fact.verdict == BLOCK_ONE]
    pair_cross = [fact for fact in pairs.values() if fact.verdict == BLOCK_ACROSS]
    paragraphs = set(line_paragraphs().values())
    marked = [
        paragraph
        for paragraph in paragraphs
        if any(kind == BLOCK_ITEM for _, _, kind in paragraph_blocks(paragraph))
    ]
    both = [paragraph for paragraph in marked if paragraph_blocks(paragraph)[0][2] == BLOCK_LEAD]
    noise = sum(1 for record in LINE_CLAIMS if record.entity in LINE_CLAIM_NOISE_TOKENS)
    return {
        "facts": len(claims),
        "records": len(CLAIM_BLOCKS),
        "same": len(same),
        "cross": len(cross),
        "docs": len({fact.doc for fact in cross}),
        "classes": len({fact.cls for fact in cross}),
        "entities": len({fact.entity for fact in cross}),
        "forms": len({(fact.cls, fact.doc, fact.ordinal) for fact in cross}),
        "earlier": sum(1 for fact in cross if fact.side == BLOCK_BEFORE),
        "later": sum(1 for fact in cross if fact.side == BLOCK_AFTER),
        "lead_named": sum(1 for fact in cross if fact.kind == BLOCK_LEAD),
        "distances": len({fact.gap for fact in cross}),
        "max_gap": max((fact.gap for fact in cross), default=0),
        "noise": noise,
        "pairs": len(pairs),
        "pair_same": sum(1 for fact in pairs.values() if fact.verdict == BLOCK_ONE),
        "pair_cross": len(pair_cross),
        "pair_earlier": sum(1 for fact in pair_cross if fact.side == BLOCK_BEFORE),
        "pair_later": sum(1 for fact in pair_cross if fact.side == BLOCK_AFTER),
        "pair_lead_named": sum(1 for fact in pair_cross if fact.kind == BLOCK_LEAD),
        "pair_max_gap": max((fact.gap for fact in pair_cross), default=0),
        "paragraphs": len(paragraphs),
        "marked": len(marked),
        "lead_item": len(both),
        "max_blocks": max(len(paragraph_blocks(paragraph)) for paragraph in paragraphs),
    }


def test_притязание_за_границей_пункта_названо_закрытым_реестром_и_наоборот() -> None:
    """Каждое притязание, названное чужим пунктом, обязано быть записью, и наоборот.

    Восьмой слой записывал притязание и сверял сущность с файлом-мишенью, но не спрашивал, **кем**
    абзаца названа сущность: пунктом, где стоит сама форма, или другим пунктом того же абзаца.
    Замер головы: из 37 притязаний домена 15 названы чужим пунктом — от одного пункта до шести.
    Запись ставится только на такой случай; притязание внутри своего пункта записи не требует.
    """
    facts = claim_block_facts()
    problems: list[str] = []
    keys: set[tuple[str, str, int, str]] = set()

    for record in CLAIM_BLOCKS:
        key = (record.cls, record.doc, record.ordinal, record.entity)
        if key in keys:
            problems.append(
                f"запись {record.cls} {record.doc} #{record.ordinal} {record.entity} повторяется: "
                "две записи на одно притязание позволяют спрятать второй пункт перечня"
            )
            continue
        keys.add(key)
        fact = facts.get(key)
        if fact is None:
            problems.append(
                f"запись {record.cls} {record.doc} #{record.ordinal} ({record.raw!r}, "
                f"{record.entity}) стоит на притязании, которого двенадцатый слой не видит: "
                "шумовой токен, форма перестала разрешаться или сущность больше не стоит в абзаце"
            )
            continue
        if record.raw != fact.raw or record.cls != fact.cls:
            problems.append(
                f"{record.doc} #{record.ordinal}: запись называет начертание {record.raw!r}, а "
                f"разбор даёт {fact.raw!r}: класс и начертание пересчитывает дерево"
            )
        if fact.verdict != BLOCK_ACROSS:
            problems.append(
                f"{key}: запись стоит на притязании внутри своего пункта: реестр называет только "
                "случаи за границей пункта"
            )

    cross_keys = {key for key, fact in facts.items() if fact.verdict == BLOCK_ACROSS}
    missing = sorted(cross_keys - keys)
    if missing:
        problems.append(
            f"дерево находит {len(missing)} притязаний за границей пункта без записи: "
            + "; ".join(
                f"{cls} {doc} #{ordinal} {entity}" for cls, doc, ordinal, entity in missing[:5]
            )
        )
    if len(facts) < MIN_BLOCK_CLAIM_FACTS:
        problems.append(
            f"притязаний домена блоков {len(facts)}, ожидалось не меньше {MIN_BLOCK_CLAIM_FACTS}: "
            "домен восьмого слоя сузился бы молча"
        )
    if len(CLAIM_BLOCKS) < MIN_BLOCK_RECORDS:
        problems.append(
            f"записей в реестре {len(CLAIM_BLOCKS)}, ожидалось не меньше {MIN_BLOCK_RECORDS}"
        )
    for token in LINE_CLAIM_NOISE_TOKENS:
        hits = [record for record in LINE_CLAIMS if record.entity == token]
        if hits and any(
            (record.cls, record.doc, record.ordinal, record.entity) in keys for record in hits
        ):
            problems.append(
                f"запись стоит на шумовом токене {token!r}: шум закрытого определения сущности "
                "не имеет притязания, которому отвечал бы пункт"
            )

    assert not problems, "реестр притязаний за границей пункта разошёлся с деревом: " + "; ".join(
        problems
    )

    counts = block_counts(facts, pair_block_facts())
    assert counts["cross"] >= MIN_BLOCK_CROSS, (
        f"притязаний за границей пункта {counts['cross']}, ожидалось не меньше {MIN_BLOCK_CROSS}: "
        "слой потерял бы предмет измерения"
    )
    assert counts["same"] >= MIN_BLOCK_SAME, (
        f"притязаний внутри своего пункта {counts['same']}, ожидалось не меньше {MIN_BLOCK_SAME}: "
        "граница «абзац» не должна превращаться в границу «пункт» молча"
    )
    assert counts["noise"] >= MIN_BLOCK_NOISE_RECORDS, (
        f"записей на шумовых токенах {counts['noise']}, ожидалось не меньше "
        f"{MIN_BLOCK_NOISE_RECORDS}: исключение шума повисло бы без примера"
    )


def test_блок_и_дальность_пересчитывает_дерево_а_основание_называет_словом_сторону() -> None:
    """Автор записи называет сущность, дату и два слова; номер блока считает дерево.

    Дальность обязана быть названа словесно и совпасть с пересчётом (тот же приём, что у слов
    длины числа в `ADR-073`). Номер блока сверяется **двумя** независимыми счётами: границами
    блоков и числом маркеров до позиции. Отдельно проверяется, что блок формы не может стоять
    позже строки, чем сам абзац: блоков не больше строк абзаца.
    """
    facts = claim_block_facts()
    paragraphs = line_paragraphs()
    offsets = line_offsets()
    problems: list[str] = []

    for key, fact in facts.items():
        paragraph = paragraphs[key[:3]]
        form_offset = offsets[key[:3]]
        if fact.form_block != block_by_markers(paragraph, form_offset):
            problems.append(
                f"{key}: блок формы по границам {fact.form_block}, а по числу маркеров до позиции "
                f"{block_by_markers(paragraph, form_offset)}: два счёта разъехались"
            )
        rows = paragraph.count("\n") + 1
        if fact.blocks < 1 or fact.form_block >= fact.blocks:
            problems.append(f"{key}: номер блока {fact.form_block} вне числа блоков {fact.blocks}")
        if fact.blocks > rows:
            problems.append(
                f"{key}: блоков {fact.blocks} больше, чем строк абзаца {rows}: "
                "блоки не могут быть короче строки"
            )
        if fact.verdict not in BLOCK_VERDICTS or fact.side not in BLOCK_SIDES:
            problems.append(f"{key}: пересчёт выдал слово вне закрытого перечня")
        if fact.kind not in BLOCK_KINDS:
            problems.append(f"{key}: род называющего блока вне закрытого перечня")
        if (fact.side == BLOCK_BEFORE) != (fact.named_block < fact.form_block):
            problems.append(f"{key}: сторона разошлась с номерами блоков")
        if fact.gap > MAX_BLOCK_ITEM_GAP:
            problems.append(
                f"{key}: притязание дотянулось на {fact.gap} пунктов при потолке "
                f"{MAX_BLOCK_ITEM_GAP}: перечень стал шире, чем описывает реестр"
            )

    for record in CLAIM_BLOCKS:
        key = (record.cls, record.doc, record.ordinal, record.entity)
        matched = facts.get(key)
        if matched is None:
            continue
        if not record.basis or not BASIS_DATE_RE.search(record.basis):
            problems.append(f"{key}: основание записи не датировано")
        if record.entity not in record.basis:
            problems.append(
                f"{key}: основание не называет сущность {record.entity}: без имени записи "
                "не отвечает, о каком притязании речь"
            )
        sides = [word for word in BLOCK_SIDES if word in record.basis]
        if len(sides) != 1:
            problems.append(
                f"{key}: в основании слов стороны {sides}, а нужно ровно одно из "
                f"{list(BLOCK_SIDES)}"
            )
        elif sides[0] != matched.side:
            problems.append(
                f"{key}: основание называет {sides[0]!r}, а дерево пересчитало {matched.side!r} "
                f"(дальность {matched.gap} пунктов)"
            )
        distances = block_distance_words(record.basis)
        if len(distances) != 1:
            problems.append(
                f"{key}: в основании слов дальности {list(distances)}, а нужно ровно одно из "
                f"{list(BLOCK_DISTANCE_WORDS)}: дальность без слова не проверяема"
            )
        elif distances[0] != matched.gap:
            problems.append(
                f"{key}: основание называет дальность {distances[0]}, а дерево пересчитало "
                f"{matched.gap}"
            )

    assert not problems, "пересчёт блоков абзаца не совпадает с записями: " + "; ".join(problems)

    assert len(BLOCK_DISTANCE_WORDS) == MAX_BLOCK_ITEM_GAP, (
        f"слов дальности {len(BLOCK_DISTANCE_WORDS)}, а потолок {MAX_BLOCK_ITEM_GAP}: перечень "
        "слов и потолок дальности обязаны расти одним числом"
    )


def test_числа_блоков_пар_и_проб_не_оседают_а_нулевые_потолки_достижимы() -> None:
    """Границы слоя держат числа, а два нулевых потолка и три перехода reachable пробой.

    Проба обязана переходить ровно свой потолок: подъём потолка без пересъёмки пробы красит
    саму пробу. Направление у двух доменов противоположное, и ни одно из направлений не стало
    нулевым «по молчанию».
    """
    claims = claim_block_facts()
    pairs = pair_block_facts()
    counts = block_counts(claims, pairs)

    floors = {
        "facts": MIN_BLOCK_CLAIM_FACTS,
        "records": MIN_BLOCK_RECORDS,
        "same": MIN_BLOCK_SAME,
        "cross": MIN_BLOCK_CROSS,
        "docs": MIN_BLOCK_DOCS,
        "classes": MIN_BLOCK_CLASSES,
        "entities": MIN_BLOCK_ENTITIES,
        "forms": MIN_BLOCK_FORMS,
        "earlier": MIN_BLOCK_EARLIER,
        "later": MIN_BLOCK_LATER,
        "distances": MIN_BLOCK_DISTANCES,
        "noise": MIN_BLOCK_NOISE_RECORDS,
        "pairs": MIN_BLOCK_PAIRS,
        "pair_same": MIN_BLOCK_PAIR_SAME,
        "pair_cross": MIN_BLOCK_PAIR_CROSS,
        "pair_later": MIN_BLOCK_PAIR_LATER,
        "paragraphs": MIN_BLOCK_PARAGRAPHS,
        "marked": MIN_BLOCK_MARKED_PARAGRAPHS,
        "lead_item": MIN_BLOCK_LEAD_ITEM_PARAGRAPHS,
        "max_blocks": MIN_BLOCK_PARAGRAPH_BLOCKS,
    }
    low = [
        f"{name}: {counts[name]} < {floor}"
        for name, floor in floors.items()
        if counts[name] < floor
    ]
    assert not low, "домен двенадцатого слоя осел ниже границы: " + "; ".join(low)

    ceilings = {
        "max_gap": MAX_BLOCK_ITEM_GAP,
        "pair_max_gap": MAX_BLOCK_PAIR_ITEM_GAP,
        "lead_named": MAX_BLOCK_LEAD_NAMED,
        "pair_earlier": MAX_BLOCK_PAIR_EARLIER,
        "pair_lead_named": MAX_BLOCK_LEAD_NAMED,
        "max_blocks": MAX_BLOCK_BLOCKS,
    }
    over = [
        f"{name}: {counts[name]} > {cap}" for name, cap in ceilings.items() if counts[name] > cap
    ]
    assert not over, "двенадцатый слой перешёл потолок: " + "; ".join(over)

    relations = line_relations()
    assert set(pairs) == set(relations), (
        f"домен блоков пар покрывает {len(pairs)} пар, а одиннадцатый слой нашёл "
        f"{len(relations)}: один и тот же абзац два слоя посчитали разными парами"
    )
    assert counts["pairs"] >= MIN_RELATION_PAIRS, (
        f"пар блоков {counts['pairs']}, а одиннадцатый слой держит границу {MIN_RELATION_PAIRS}: "
        "двенадцатый слой не имеет права жить по более узкому домену пар"
    )

    assert len(BLOCK_PROBES) >= MIN_BLOCK_PROBE_FORMS, (
        f"проб слоя {len(BLOCK_PROBES)}, ожидалось не меньше {MIN_BLOCK_PROBE_FORMS}: "
        "нулевой потолок без достижимости неотличим от молчания"
    )
    crossed: list[str] = []
    for probe in BLOCK_PROBES:
        form_offset = probe.paragraph.index(FORM_MARKER)
        named_offset = probe.paragraph.index(probe.named)
        result = block_between(probe.paragraph, form_offset, named_offset)
        _, named_block, blocks, gap, verdict, side, kind = result
        assert (
            gap == probe.expect_gap
        ), f"проба {probe.name}: дальность {gap}, ожидалось {probe.expect_gap}"
        assert (
            verdict == probe.expect_verdict
        ), f"проба {probe.name}: вердикт {verdict!r}, ожидалось {probe.expect_verdict!r}"
        assert side == probe.expect_side, f"проба {probe.name}: сторона {side!r}"
        assert kind == probe.expect_kind, f"проба {probe.name}: род блока {kind!r}"
        assert blocks == probe.expect_blocks, f"проба {probe.name}: блоков {blocks}"
        assert (
            block_by_markers(probe.paragraph, named_offset) == named_block
        ), f"проба {probe.name}: два счёта блока разошлись"

        if probe.over_cap == PROBE_BLOCK_ITEM_GAP:
            assert (
                gap > MAX_BLOCK_ITEM_GAP
            ), f"проба не переходит потолок дальности притязания {MAX_BLOCK_ITEM_GAP}"
        elif probe.over_cap == PROBE_BLOCK_PAIR_ITEM_GAP:
            assert (
                gap > MAX_BLOCK_PAIR_ITEM_GAP
            ), f"проба не переходит потолок дальности пары {MAX_BLOCK_PAIR_ITEM_GAP}"
        elif probe.over_cap == PROBE_BLOCK_LEAD_NAMED:
            assert kind == BLOCK_LEAD, "проба называет сущность не врезом"
            assert (
                counts["lead_named"] <= MAX_BLOCK_LEAD_NAMED
            ), "проба показывает врез в зоне — потолок нулю быть не может"
        elif probe.over_cap == PROBE_BLOCK_PAIR_EARLIER:
            assert side == BLOCK_BEFORE, "пробы пары в более раннем пункте не показали"
            assert (
                counts["pair_earlier"] <= MAX_BLOCK_PAIR_EARLIER
            ), "проба показывает более ранний пункт у пары в зоне"
        elif probe.over_cap == PROBE_BLOCK_BLOCKS:
            assert (
                blocks > MAX_BLOCK_BLOCKS
            ), f"проба не переходит потолок ширины абзаца {MAX_BLOCK_BLOCKS}"
        else:
            raise AssertionError(f"проба {probe.name} называет потолок вне закрытого перечня")
        crossed.append(probe.over_cap)
    assert len(set(crossed)) == len(crossed) == len(BLOCK_PROBES), (
        "каждый потолок слоя обязан быть перейдён своей пробой, а названо: " + ", ".join(crossed)
    )

    old_words = (
        set(CLAIM_VERDICTS)
        | set(PROSE_VERDICTS)
        | set(BARE_VERDICTS)
        | set(PARTIAL_VERDICTS)
        | set(CONT_VERDICTS)
        | set(COINCIDENCE_VERDICTS)
        | set(COINCIDENCE_DIRECTIONS)
        | set(LONG_VERDICTS)
        | set(RELATION_LINE_VERDICTS)
        | set(RELATION_SIDES)
        | set(RELATION_LINK_KINDS)
        | set(LONG_DIGIT_WORDS)
    )
    mine = set(BLOCK_KINDS) | set(BLOCK_VERDICTS) | set(BLOCK_SIDES) | set(BLOCK_DISTANCE_WORDS)
    clash = mine & old_words
    assert not clash, (
        f"слова двенадцатого слоя пересекаются со словами прежних слоёв: {sorted(clash)} — "
        "одно свойство дерева не должно называться одним словом в двух значениях"
    )

    classes = {fact.cls for fact in claims.values()}
    assert classes == set(LINE_CLASSES), (
        f"домен блоков описывает классы {sorted(classes)}, ожидался закрытый перечень "
        f"{sorted(LINE_CLASSES)}"
    )
    assert (
        len({fact.doc for fact in claims.values()}) >= MIN_LINE_CLAIM_DOCS
    ), "документов домена блоков меньше, чем у восьмого слоя: слой жил бы по более узкому домену"
    intact = customer_windows_intact()
    assert not intact, (
        "перечень окон притязаний переснят: две названные записи значения заказчика (ask "
        "`248c0fab-1e7a-41b0-a8bc-9d44ff641153`) обязаны стоять с прежними границами — "
        + "; ".join(intact)
    )


def test_знаковый_потолок_не_накрывает_и_двух_пунктов_а_мера_отказывается_без_пунктов() -> None:
    """Смысл слоя: 120 и 250 знаков не дают защиты атрибуции внутри перечня.

    Девятый и четвёртый слои держат знаковые потолки 250 и 120 знаков. Мера без чтения путей
    показывает, что в худшем абзаце домена эти потолки накрывают одну и три строки перечня,
    тогда как притязание дотягивается до шести пунктов. То есть знаковый потолок не является
    границей «кто отвечает за сущность» там, где абзац набран перечнем.
    """
    spans = domain_block_reach(MAX_INHERIT_GAP_CHARS)
    near = domain_block_reach(MAX_COINCIDENCE_NEAR_CHARS)
    assert spans >= MIN_BLOCK_CAP_ITEMS, (
        f"потолок {MAX_INHERIT_GAP_CHARS} знаков накрывает в худшем случае {spans} пунктов "
        f"списка, ожидалось не меньше {MIN_BLOCK_CAP_ITEMS}: мера повисла бы без объекта"
    )
    assert near >= MIN_BLOCK_NEAR_CAP_ITEMS, (
        f"потолок {MAX_COINCIDENCE_NEAR_CHARS} знаков накрывает в худшем случае {near} пунктов, "
        f"ожидалось не меньше {MIN_BLOCK_NEAR_CAP_ITEMS}"
    )
    assert (
        near > spans
    ), "два потолка знаков дают один и тот же охват в пунктах: один из двух замеров бессмыслен"
    claims = claim_block_facts()
    gaps = [fact.gap for fact in claims.values() if fact.verdict == BLOCK_ACROSS]
    assert max(gaps) > near, (
        f"дальность притязания в пунктах ({max(gaps)}) не превысила охват потолка знаков ({near}): "
        "утверждение слоя о несовпадении мер стало бы пустым"
    )

    paragraphs = set(line_paragraphs().values())
    marked = [
        paragraph
        for paragraph in paragraphs
        if any(kind == BLOCK_ITEM for _, _, kind in paragraph_blocks(paragraph))
    ]
    assert len(marked) >= MIN_BLOCK_MARKED_PARAGRAPHS, (
        f"абзацев домена с пунктами списка {len(marked)}, ожидалось не меньше "
        f"{MIN_BLOCK_MARKED_PARAGRAPHS}: домен слоя не перестал бы быть перечнем"
    )
    both = [p for p in marked if paragraph_blocks(p)[0][2] == BLOCK_LEAD]
    assert len(both) >= MIN_BLOCK_LEAD_ITEM_PARAGRAPHS, (
        f"абзацев, где есть и врез, и пункты, {len(both)}, ожидалось не меньше "
        f"{MIN_BLOCK_LEAD_ITEM_PARAGRAPHS}: слово `врез` нечем было бы проверить вне проб"
    )
    widest = max(len(paragraph_blocks(p)) for p in paragraphs)
    assert (
        widest >= MIN_BLOCK_PARAGRAPH_BLOCKS
    ), f"самый широкий абзац домена держит {widest} блоков при полу {MIN_BLOCK_PARAGRAPH_BLOCKS}"
    assert widest <= MAX_BLOCK_BLOCKS, (
        f"самый широкий абзац домена держит {widest} блоков при потолке {MAX_BLOCK_BLOCKS}: "
        "перечень вырос, и реестр обязан быть переснят по замеру"
    )

    try:
        block_reach("абзац без перечня, одной строкой", MAX_INHERIT_GAP_CHARS)
    except ValueError:
        pass
    else:
        raise AssertionError(
            "мера блоков определилась на абзаце без пунктов: отказ обязан быть, иначе пустой "
            "замер выглядел бы как «перечней в зоне нет»"
        )

    probe = next(p for p in BLOCK_PROBES if p.over_cap == PROBE_BLOCK_BLOCKS)
    assert (
        block_reach(probe.paragraph, MAX_COINCIDENCE_NEAR_CHARS) >= 1
    ), "подставный перечень не измерился: проба потолка ширины не держит"


def test_двенадцатый_слой_не_заводит_второго_разбора_ни_второй_грамматики_токенов() -> None:
    """Слой отделён от чужих зон: абзацы, ссылки и токены приходят из прежних разборов.

    * блоки считаются по строкам абзаца, который отдал `line_paragraphs`: второго деления нет;
    * позиции сущности даёт `entity_offsets`, а она читает `BACKTICK_RE` восьмого слоя;
    * ссылки пар читаёт `paragraph_links` одиннадцатого слоя;
    * аналитическим функциям запрещены чтение файлов и обход каталога (`FORBIDDEN_SCANS`);
    * новая грамматика одна — маркер пункта списка, и её шаблон зафиксирован.
    """
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    banned_calls = {"read_text", "walk", "scandir", "list" + "dir", "it" + "erdir", "glo" + "b"}
    analytic = {
        "paragraph_blocks",
        "block_of",
        "block_by_markers",
        "entity_offsets",
        "block_between",
        "block_distance_words",
        "claim_block_facts",
        "pair_block_facts",
        "block_reach",
        "domain_block_reach",
        "block_counts",
    }
    by_name: dict[str, ast.FunctionDef] = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in analytic
    }
    assert (
        set(by_name) == analytic
    ), f"в носителе не найдены функции двенадцатого слоя: {sorted(analytic - set(by_name))}"
    for name, definition in by_name.items():
        banned = {
            inner.func.attr
            for inner in ast.walk(definition)
            if isinstance(inner, ast.Call)
            and isinstance(inner.func, ast.Attribute)
            and inner.func.attr in banned_calls
        }
        assert not banned, (
            f"функция {name} снова читает каталог или файл зоны напрямую: {sorted(banned)} — "
            "один обход `гейт_путей.zone_documents()` остаётся единственным"
        )
        compiled = [
            inner
            for inner in ast.walk(definition)
            if isinstance(inner, ast.Call)
            and isinstance(inner.func, ast.Attribute)
            and inner.func.attr == "compile"
        ]
        assert not compiled, f"{name} завела собственный шаблон: второй грамматики срез не заводил"

    called = {
        inner.func.id
        for inner in ast.walk(by_name["claim_block_facts"])
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
    }
    for required in ("line_paragraphs", "line_offsets", "entity_offsets"):
        assert required in called, (
            f"`claim_block_facts` больше не зовёт `{required}`: слой получил бы собственный "
            "разбор абзацев или токенов"
        )
    called_pairs = {
        inner.func.id
        for inner in ast.walk(by_name["pair_block_facts"])
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
    }
    for required in ("line_relations", "paragraph_links"):
        assert required in called_pairs, (
            f"`pair_block_facts` больше не зовёт `{required}`: домен пар разъехался бы с "
            "одиннадцатым слоем"
        )
    assert any(
        isinstance(inner, ast.Call)
        and isinstance(inner.func, ast.Attribute)
        and inner.func.attr == "finditer"
        and isinstance(inner.func.value, ast.Name)
        and inner.func.value.id == "BACKTICK_RE"
        for inner in ast.walk(by_name["entity_offsets"])
    ), "`entity_offsets` больше не читает абзац грамматикой `BACKTICK_RE`: второго токенизатора нет"
    assert any(
        isinstance(inner, ast.Call)
        and isinstance(inner.func, ast.Attribute)
        and inner.func.attr == "match"
        and isinstance(inner.func.value, ast.Name)
        and inner.func.value.id == "LIST_ITEM_RE"
        for inner in ast.walk(by_name["paragraph_blocks"])
    ), "`paragraph_blocks` больше не зовёт `LIST_ITEM_RE`: второй grammar маркеров списка нет"
    assert "block_reach" in {
        inner.func.id
        for inner in ast.walk(by_name["domain_block_reach"])
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
    }, "`domain_block_reach` больше не мерит через `block_reach`"

    assert (
        LIST_ITEM_RE.pattern == r"^[ \t]*(?:[-*+]|\d{1,3}[.)])[ \t]+\S"
    ), "грамматика маркера списка перестала быть описанием строки списка: читать пути ей нельзя"
    for token in FORBIDDEN_SCANS:
        assert token not in Path(__file__).read_text(
            encoding="utf-8"
        ), f"носитель гейта снова использует {token!r}"

    # Единица атрибуции не менялась: абзац, отданный `line_paragraphs`, по-прежнему содержит
    # начертание формы и начертание названной сущности. Граница «пункт» добавлена как мера,
    # а не как новая единица разрешения.
    paragraphs = line_paragraphs()
    for key, form in line_forms().items():
        assert (
            form.raw in paragraphs[key]
        ), f"{key[:3]}: абзац больше не содержит начертание формы: атрибутация уехала из абзаца"
    for fact in claim_block_facts().values():
        paragraph = paragraphs[(fact.cls, fact.doc, fact.ordinal)]
        assert (
            fact.raw in paragraph
        ), f"{fact.cls} {fact.doc} #{fact.ordinal}: абзац больше не содержит начертание формы"
        assert f"`{fact.entity}`" in paragraph, (
            f"{fact.cls} {fact.doc} #{fact.ordinal} {fact.entity}: абзац больше не называет "
            "сущность притязания в обратных кавычках"
        )
    intact = customer_windows_intact()
    assert not intact, "окна притязаний тронуты: это значение заказчика — " + "; ".join(intact)


def test_оформление_ADR_075_называет_реестр_границы_пробы_и_поправки() -> None:
    """Гейт блоков абзаца без оформления не принимается, а поправки обязаны остаться."""
    assert ADR_075.exists(), f"оформление гейта блоков абзаца не найдено: {ADR_075}"
    text = ADR_075.read_text(encoding="utf-8")
    markers = [
        "LIST_ITEM_RE",
        "paragraph_blocks",
        "block_of",
        "block_by_markers",
        "block_between",
        "entity_offsets",
        "claim_block_facts",
        "pair_block_facts",
        "block_reach",
        "domain_block_reach",
        "block_counts",
        "block_distance_words",
        "ClaimBlock",
        "ClaimBlockFact",
        "PairBlockFact",
        "CLAIM_BLOCKS",
        "BlockProbe",
        "BLOCK_PROBES",
        "BLOCK_KINDS",
        "BLOCK_VERDICTS",
        "BLOCK_SIDES",
        "BLOCK_DISTANCE_WORDS",
        "BLOCK_LEAD",
        "BLOCK_ITEM",
        "BLOCK_ONE",
        "BLOCK_ACROSS",
        "BLOCK_BEFORE",
        "BLOCK_AFTER",
        "MAX_BLOCK_ITEM_GAP",
        "MAX_BLOCK_PAIR_ITEM_GAP",
        "MAX_BLOCK_LEAD_NAMED",
        "MAX_BLOCK_PAIR_EARLIER",
        "MAX_BLOCK_BLOCKS",
        "FLOOR_FORMS_075",
        "MIN_BLOCK_RECORDS",
        "MIN_BLOCK_CROSS",
        "MIN_BLOCK_SAME",
        "MIN_BLOCK_PAIR_CROSS",
        "MIN_BLOCK_MARKED_PARAGRAPHS",
        "MIN_BLOCK_CAP_ITEMS",
        "MIN_BLOCK_NEAR_CAP_ITEMS",
        "MIN_BLOCK_PROBE_FORMS",
        "MIN_MARKER_MENTIONS",
        "line_paragraphs",
        "line_offsets",
        "line_relations",
        "paragraph_links",
        "LINE_CLAIMS",
        "LINE_CLAIM_NOISE_TOKENS",
        "BACKTICK_RE",
        "MAX_INHERIT_GAP_CHARS",
        "MAX_COINCIDENCE_NEAR_CHARS",
        "zone_documents()",
        "FORBIDDEN_SCANS",
        "CLAIM_WINDOWS",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "ADR-067",
        "ADR-068",
        "ADR-069",
        "ADR-070",
        "ADR-071",
        "ADR-072",
        "ADR-073",
        "ADR-074",
        "docs/acceptance",
        "docs/runbook",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
        "tls-edge.md",
        "prod-accept-t106-auth-half.md",
        "prod-deploy-t112-first-account.md",
        "ADR-064-document-test-path-reality-gate.md",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта блоков абзаца называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и перечень отметок — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_075
        if text.count(f"{name} = {value}") == 0
    ]
    assert not no_number, (
        "оформление больше не называет границу её числом (таблица раздела 5): имя границы без "
        f"числа не отвечает на вопрос, где именно граница осела — {no_number}"
    )

    section = text.split("## 5.")[1].split("## 6.")[0]
    rows = [line for line in section.splitlines() if line.startswith("   |")]
    in_table = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_075
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_075), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-075`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_075)} — {in_table}"
    )

    carrier_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    for node in ast.walk(carrier_tree):
        if not isinstance(node, ast.AnnAssign) or node.value is None:
            continue
        if isinstance(node.target, ast.Name) and node.target.id == "FLOOR_FORMS_075":
            literals.extend(
                item.value
                for item in ast.walk(node.value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
    assert not literals, (
        "числовые формы границ двенадцатого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )

    for name, path in (("`ADR-066`", ADR_066), ("`ADR-071`", ADR_071)):
        amended = path.read_text(encoding="utf-8")
        assert "ADR-075" in amended, (
            f"поправка к {name} больше не называет срез `ADR-075`: в ней остаётся текст, который "
            "объявляет широкую границу «абзац» не измеренной ничем"
        )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-075` занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-075`: следующий срез пришёл "
        "бы на занятый номер"
    )
    assert "ADR-075-paragraph-block-attribution-boundary-gate.md" in agents, (
        "запись реестра слотов `AGENTS.md` перестала называть файл оформления двенадцатого "
        "слоя: по записи читатель узнаёт, кем занят номер"
    )

    found = [
        f"{cls}:{match.group(0)}"
        for cls, grammar in list(NORMAL_GRAMMARS.items()) + list(LONG_GRAMMARS.items())
        for match in grammar.finditer(text)
    ]
    assert not found, (
        "собственное оформление гейта содержит формы грамматик зоны (тот же урок, что у `ADR-068`, "
        f"`ADR-071`, `ADR-072`, `ADR-073` и `ADR-074`): формы называются словами, а не цитатами — "
        f"{found[:6]}"
    )


# ==================================================================================================
# Четырнадцатый слой: второй счёт абсолютной строки формы (`ADR-082`)
#
# Одиннадцатый слой (`ADR-074`) измерил дальность пары **строками**, но абсолютная строка формы
# осталась с одним источником: её несёт поле `doc_line` четырёх находок первого и пятого слоёв, а
# оба счёта строки **ссылки** от него и выводятся. Поэтому сдвиг строки формы вверх по документу
# оставался согласованным в обоих счётах — оформительский замер `C56` был зелёным, а п. 6.11
# называл это дырой. Этот слой заводит вторую оценку абсолютной строки формы, **не** выведенную из
# `doc_line`: якорем служит строка полной ссылки того же абзаца, которую измерил первый разбор
# (`scan_line_refs`), — другой цикл, другие грамматические находки, другое книжение смещений.
# Разбор абзаца при этом остаётся одним: якоря подаёт вызывающий слой, а аналитические функции
# нового слоя зону не читают.
# ==================================================================================================

ADR_082: Final = ROOT / "docs" / "adr" / "ADR-082-form-absolute-line-second-count-anchor-gate.md"

#: Чем кончилась сверка двух разборов одного абзаца: закрытый перечень из четырёх слов. Первые два
#: описывают расхождение **разборов** (число полных ссылок и их порядок), третье — что якоря нет
#: вовсе, четвёртое — что разборы сошлись и второй счёт состоялся (`ADR-082` п. 2.3).
SECOND_ANCHOR_MATCHED: Final = "якоря_совпали"
SECOND_ANCHOR_COUNT: Final = "число_разошлось"
SECOND_ANCHOR_ORDER: Final = "порядок_разошёлся"
SECOND_ANCHOR_NONE: Final = "якорей_нет"
SECOND_ANCHOR_KINDS: Final[tuple[str, ...]] = (
    SECOND_ANCHOR_MATCHED,
    SECOND_ANCHOR_COUNT,
    SECOND_ANCHOR_ORDER,
    SECOND_ANCHOR_NONE,
)

#: Исход второго счёта: оба счёта абсолютной строки формы сошлись, разошлись на число строк, или
#: второй счёт не состоялся вовсе — потому что якоря нет или разборы абзаца не сошлись. Третье слово
#: не разрешает считать расхождение нулём: «не измерено» неотлично от «совпало» быть не должно.
SECOND_AGREED: Final = "счёта_сошлись"
SECOND_DRIFT: Final = "счёта_разошлись"
SECOND_UNMEASURED: Final = "счёт_не_состоялся"
SECOND_LINE_VERDICTS: Final[tuple[str, ...]] = (
    SECOND_AGREED,
    SECOND_DRIFT,
    SECOND_UNMEASURED,
)

# --- границы слоя (число каждой сверяется таблицей раздела 5 оформления `ADR-082`) --------------

#: Пар домена, покрытых вторым счётом (замер: 13) — это ровно реестр `LINE_RELATIONS`.
MIN_SECOND_PAIRS: Final = 13
#: Форм домена, у которых второй счёт есть (замер: 9) — второй счёт не должен осесть до горсти пар.
MIN_SECOND_FORMS: Final = 9
#: Форм домена, у которых второго счёта **нет**: абзац не называет ни одной полной ссылки
#: (замер: 16 из 25). Названная граница слоя держится полом, а не молчанием (`ADR-082` п. 6.1).
MIN_SECOND_UNANCHORED_FORMS: Final = 16
#: Документы зоны, где второй счёт состоялся (замер: 3).
MIN_SECOND_DOCS: Final = 3
#: Классы форм, покрытые вторым счётом (замер: 4) — привязка к четырём классам без пути.
MIN_SECOND_CLASSES: Final = 4
#: Пар второго счёта на каждый класс (замер минимума: 1). Смысл пола в том, что расхождение в
#: книжении любого из четырёх разборов находится своей половиной домена (`ADR-082` п. 2.2).
MIN_SECOND_CLASS_MIN_PAIRS: Final = 1
#: Разных файлов-якорей (замер: 8) — второй счёт не выродился в одну ссылку одного файла.
MIN_SECOND_ANCHOR_PATHS: Final = 8
#: Групп «документ + абзац», которые первый разбор предлагает как якоря по всей зоне (замер: 19).
#: Пол ниже замера: группа прибавляется каждой новой ссылкой зоны, и осесть он может только вместе
#: с сужением грамматики полной ссылки (`ADR-082` п. 2.4).
MIN_SECOND_ANCHOR_GROUPS: Final = 15
#: Пар, где два разбора абзаца сошлись в числе и порядке полных ссылок (замер: 13).
MIN_SECOND_ALIGNED: Final = 13
#: Пар, где два счёта абсолютной строки формы совпали (замер: 13).
MIN_SECOND_AGREED: Final = 13
#: Пар, где якорь лежит **ниже** формы по документу (замер: 4) — знак считает второй счёт, а не
#: дистанция одиннадцатого слоя.
MIN_SECOND_ANCHOR_BELOW: Final = 4
#: Пар, где якорь лежит **выше** формы (замер: 6).
MIN_SECOND_ANCHOR_ABOVE: Final = 6
#: Пар, где якорь стоит на той же строке, что и форма (замер: 3) — третья сторона.
MIN_SECOND_ANCHOR_SAME: Final = 3
#: Строк между формой и самым далёким якорем (замер: 10). Пол: второй счёт обязан успевать
#: работать на дальних парах, иначе он свёлся бы к соседним строкам.
MIN_SECOND_REACH: Final = 10
#: Проб — по одной на каждое нулевое или предельное ограничение второго счёта.
MIN_SECOND_PROBE_FORMS: Final = 5

#: Пар, где два счёта разъехались (замер: 0). Ноль держится пробой, а не молчанием пересчёта.
MAX_SECOND_DRIFTS: Final = 0
#: Пар, где два разбора абзаца назвали **разное число** полных ссылок (замер: 0).
MAX_SECOND_ANCHOR_COUNT_FAILURES: Final = 0
#: Пар, где разборы назвали одно число ссылок, но разошлись в **порядке** (замер: 0).
MAX_SECOND_ANCHOR_ORDER_FAILURES: Final = 0
#: Пар домена без якоря вообще (замер: 0): ссылка абзаца есть у каждой пары, и отсутствие якоря
#: значит, что первый разбор её не видит.
MAX_SECOND_ANCHOR_NONE: Final = 0

#: Числовые формы границ четырнадцатого слоя — тот же приём, что `FLOOR_FORMS_074`…`FLOOR_FORMS_076`:
#: литералы в кортеже запрещены AST-пробой, а число каждой границы обязано стоять в строке таблицы
#: границ раздела 5 оформления.
FLOOR_FORMS_082: Final[tuple[tuple[str, int], ...]] = (
    ("MIN_SECOND_PAIRS", MIN_SECOND_PAIRS),
    ("MIN_SECOND_FORMS", MIN_SECOND_FORMS),
    ("MIN_SECOND_UNANCHORED_FORMS", MIN_SECOND_UNANCHORED_FORMS),
    ("MIN_SECOND_DOCS", MIN_SECOND_DOCS),
    ("MIN_SECOND_CLASSES", MIN_SECOND_CLASSES),
    ("MIN_SECOND_CLASS_MIN_PAIRS", MIN_SECOND_CLASS_MIN_PAIRS),
    ("MIN_SECOND_ANCHOR_PATHS", MIN_SECOND_ANCHOR_PATHS),
    ("MIN_SECOND_ANCHOR_GROUPS", MIN_SECOND_ANCHOR_GROUPS),
    ("MIN_SECOND_ALIGNED", MIN_SECOND_ALIGNED),
    ("MIN_SECOND_AGREED", MIN_SECOND_AGREED),
    ("MIN_SECOND_ANCHOR_BELOW", MIN_SECOND_ANCHOR_BELOW),
    ("MIN_SECOND_ANCHOR_ABOVE", MIN_SECOND_ANCHOR_ABOVE),
    ("MIN_SECOND_ANCHOR_SAME", MIN_SECOND_ANCHOR_SAME),
    ("MIN_SECOND_REACH", MIN_SECOND_REACH),
    ("MIN_SECOND_PROBE_FORMS", MIN_SECOND_PROBE_FORMS),
    ("MAX_SECOND_DRIFTS", MAX_SECOND_DRIFTS),
    ("MAX_SECOND_ANCHOR_COUNT_FAILURES", MAX_SECOND_ANCHOR_COUNT_FAILURES),
    ("MAX_SECOND_ANCHOR_ORDER_FAILURES", MAX_SECOND_ANCHOR_ORDER_FAILURES),
    ("MAX_SECOND_ANCHOR_NONE", MAX_SECOND_ANCHOR_NONE),
)


class SecondLine(NamedTuple):
    """Одна точка сверки: два счёта абсолютной строки формы и то, чем кончилась сверка абзацев."""

    #: Чем кончилась сверка двух разборов абзаца — слово из `SECOND_ANCHOR_KINDS`.
    anchor_kind: str
    #: Исход второго счёта — слово из `SECOND_LINE_VERDICTS`.
    verdict: str
    #: Который по счёту якорь внутри абзаца (−1, если якорь не найден).
    anchor_index: int
    #: Строка якоря по измерению **первого** разбора (0, если якоря нет).
    anchor_line: int
    #: Первый счёт: строка формы из поля `doc_line` четырёх находок.
    form_line: int
    #: Второй счёт: строка формы, выведенная из строки якоря (0, если счёта не было).
    form_line_again: int
    #: Второй счёт минус первый: ноль только у совпавшей пары.
    drift: int
    #: Строки между формой и якорем: знак считает первый разбор.
    reach: int


class SecondProbe(NamedTuple):
    """Подставной абзац с подставным набором якорей и ожидаемым пересчётом (`ADR-082` п. 2.6)."""

    name: str
    #: Абзац набран заново: якорная ссылка в нём читается грамматикой полной ссылки.
    paragraph: str
    #: Путь ссылки, для которой ищется якорь.
    link: str
    #: Первый счёт, который даёт подставная находка.
    form_line: int
    #: Строковая дистанция пары из одиннадцатого слоя.
    line_gap: int
    #: Подставной взгляд первого разбора на тот же абзац: путь и строка по порядку ссылок.
    anchors: tuple[tuple[str, int], ...]
    expect_anchor: str
    expect_verdict: str
    expect_again: int
    expect_drift: int
    #: Какое ограничение слоя проба переходит или подтверждает.
    shows: str


PROBE_SECOND_AGREED: Final = "agreed"
PROBE_SECOND_DRIFT: Final = "drift"
PROBE_SECOND_COUNT: Final = "anchor_count"
PROBE_SECOND_ORDER: Final = "anchor_order"
PROBE_SECOND_NONE: Final = "anchor_none"

#: Пять проб. Каждая вызывает **тот же** `second_line_count`, что и зона: «в зоне таких расхождений
#: нет» нельзя получить молчанием пересчёта, а ноль без достижимости неотличим от отсутствия правил.
SECOND_PROBES: Final[tuple[SecondProbe, ...]] = (
    SecondProbe(
        name="второй_счёт_совпал",
        paragraph=(
            "форма @@форма@@ в первой строке абзаца\n"
            "ссылка @@ссылка@@ `apps/web/routes/sessions.py:322` во второй строке"
        ),
        link="apps/web/routes/sessions.py",
        form_line=20,
        line_gap=1,
        anchors=(("apps/web/routes/sessions.py", 21),),
        expect_anchor=SECOND_ANCHOR_MATCHED,
        expect_verdict=SECOND_AGREED,
        expect_again=20,
        expect_drift=0,
        shows=PROBE_SECOND_AGREED,
    ),
    SecondProbe(
        name="счёта_разошлись_на_строку",
        paragraph=(
            "форма @@форма@@ в первой строке абзаца\n"
            "ссылка @@ссылка@@ `apps/web/routes/sessions.py:322` во второй строке"
        ),
        link="apps/web/routes/sessions.py",
        form_line=20,
        line_gap=1,
        anchors=(("apps/web/routes/sessions.py", 22),),
        expect_anchor=SECOND_ANCHOR_MATCHED,
        expect_verdict=SECOND_DRIFT,
        expect_again=21,
        expect_drift=1,
        shows=PROBE_SECOND_DRIFT,
    ),
    SecondProbe(
        name="число_ссылок_разошлось",
        paragraph=(
            "форма @@форма@@ `sessions.py:326` — первая строка\n"
            "ссылка @@ссылка@@ `apps/web/routes/sessions.py:322` — вторая\n"
            "ссылка `apps/web/main.py:210` — третья"
        ),
        link="apps/web/routes/sessions.py",
        form_line=31,
        line_gap=1,
        anchors=(("apps/web/routes/sessions.py", 32),),
        expect_anchor=SECOND_ANCHOR_COUNT,
        expect_verdict=SECOND_UNMEASURED,
        expect_again=0,
        expect_drift=0,
        shows=PROBE_SECOND_COUNT,
    ),
    SecondProbe(
        name="порядок_ссылок_разошёлся",
        paragraph=(
            "форма @@форма@@ `sessions.py:326` — первая строка\n"
            "ссылка @@ссылка@@ `apps/web/routes/sessions.py:322` — вторая\n"
            "ссылка `apps/web/main.py:210` — третья"
        ),
        link="apps/web/routes/sessions.py",
        form_line=31,
        line_gap=1,
        anchors=(("apps/web/main.py", 33), ("apps/web/routes/sessions.py", 32)),
        expect_anchor=SECOND_ANCHOR_ORDER,
        expect_verdict=SECOND_UNMEASURED,
        expect_again=0,
        expect_drift=0,
        shows=PROBE_SECOND_ORDER,
    ),
    SecondProbe(
        name="якорей_нет",
        paragraph=(
            "форма @@форма@@ в первой строке абзаца\n"
            "ссылка @@ссылка@@ `apps/web/routes/sessions.py:322` во второй строке"
        ),
        link="apps/web/routes/sessions.py",
        form_line=20,
        line_gap=1,
        anchors=(),
        expect_anchor=SECOND_ANCHOR_NONE,
        expect_verdict=SECOND_UNMEASURED,
        expect_again=0,
        expect_drift=0,
        shows=PROBE_SECOND_NONE,
    ),
)


def relation_anchor_lines(
    refs: list[tuple[LineRef, str]],
) -> dict[tuple[str, str], tuple[tuple[str, int], ...]]:
    """Якоря **первого** разбора: для каждой пары «документ + абзац» — строки его полных ссылок.

    Порядок — порядок совпадений `LINE_REF_RE` внутри абзаца, как их выстроил цикл первого
    разбора: `scan_line_refs` идёт документами зоны, а внутри документа сверху вниз. Второй счёт
    опирается ровно на эти строки и больше ни на что: поле `doc_line` четырёх находок в него не
    попадает, и потому второй счёт не наследует ошибок первого.

    Ключ — имя документа и сам текст абзаца: второго обхода каталога и повторного чтения зоны слой
    не заводит, якоря ему подаёт вызывающий слой одним снимком `scan_line_refs()`.
    """
    groups: dict[tuple[str, str], list[tuple[str, int]]] = {}
    for ref, paragraph in refs:
        groups.setdefault((ref.doc.name, paragraph), []).append((ref.source, ref.doc_line))
    return {key: tuple(items) for key, items in groups.items()}


def second_line_count(
    paragraph: str,
    link: str,
    form_line: int,
    line_gap: int,
    group: tuple[tuple[str, int], ...],
) -> SecondLine:
    """Одна точка пересчёта: второй счёт абсолютной строки формы по якорю первого разбора.

    Якорь — полная ссылка абзаца, путь и номер которой знает и зона, и первый разбор. Второй счёт
    строки формы: строка якоря минус строковая дистанция пары (`ADR-082` п. 2.2). До того, как
    считать, слой сверяет **два взгляда на абзац**: число полных ссылок и их порядок. Расхождение
    названа словом, а не подменой нулём: «не сошлись» и «совпали» — разные исходы.

    Её же вызывают пробы (`SECOND_PROBES`): у пробы и у зоны один и тот же пересчёт.
    """
    matches = tuple(match.group(0).split(":", 1)[0] for match in LINE_REF_RE.finditer(paragraph))
    if not group:
        return SecondLine(SECOND_ANCHOR_NONE, SECOND_UNMEASURED, -1, 0, form_line, 0, 0, 0)
    if len(group) != len(matches):
        return SecondLine(SECOND_ANCHOR_COUNT, SECOND_UNMEASURED, -1, 0, form_line, 0, 0, 0)
    index = matches.index(link) if link in matches else -1
    if index < 0 or group[index][0] != link:
        return SecondLine(SECOND_ANCHOR_ORDER, SECOND_UNMEASURED, index, 0, form_line, 0, 0, 0)
    anchor_line = group[index][1]
    again = anchor_line - line_gap
    drift = again - form_line
    return SecondLine(
        SECOND_ANCHOR_MATCHED,
        SECOND_AGREED if drift == 0 else SECOND_DRIFT,
        index,
        anchor_line,
        form_line,
        again,
        drift,
        anchor_line - form_line,
    )


def relation_second_lines(
    facts: dict[tuple[str, str, int, str], RelationFact],
    paragraphs: dict[tuple[str, str, int], str],
    anchors: dict[tuple[str, str], tuple[tuple[str, int], ...]],
) -> dict[tuple[str, str, int, str], SecondLine]:
    """Второй счёт для каждой пары домена одиннадцатого слоя — тем же пересчётом, что и пробы."""
    measured: dict[tuple[str, str, int, str], SecondLine] = {}
    for key, fact in facts.items():
        paragraph = paragraphs[key[:3]]
        measured[key] = second_line_count(
            paragraph,
            fact.link,
            fact.form_line,
            fact.line_gap,
            anchors.get((fact.doc, paragraph), ()),
        )
    return measured


def second_line_counts(
    measured: dict[tuple[str, str, int, str], SecondLine],
    facts: dict[tuple[str, str, int, str], RelationFact],
    anchors: dict[tuple[str, str], tuple[tuple[str, int], ...]],
    forms: dict[tuple[str, str, int], LineForm],
) -> dict[str, int]:
    """Числа, которые держат границы слоя: их пересчитывает дерево, а не записывает автор."""
    per_class: dict[str, int] = {}
    for fact in facts.values():
        per_class[fact.cls] = per_class.get(fact.cls, 0) + 1
    measured_forms = {(fact.cls, fact.doc, fact.ordinal) for fact in facts.values()}
    return {
        "pairs": len(facts),
        "forms": len(measured_forms),
        "unanchored_forms": len(forms) - len(measured_forms),
        "docs": len({fact.doc for fact in facts.values()}),
        "classes": len(per_class),
        "class_min_pairs": min(per_class.values(), default=0),
        "anchor_paths": len({fact.link for fact in facts.values()}),
        "groups": len(anchors),
        "aligned": sum(
            1 for item in measured.values() if item.anchor_kind == SECOND_ANCHOR_MATCHED
        ),
        "agreed": sum(1 for item in measured.values() if item.verdict == SECOND_AGREED),
        "drifts": sum(1 for item in measured.values() if item.verdict == SECOND_DRIFT),
        "count_failures": sum(
            1 for item in measured.values() if item.anchor_kind == SECOND_ANCHOR_COUNT
        ),
        "order_failures": sum(
            1 for item in measured.values() if item.anchor_kind == SECOND_ANCHOR_ORDER
        ),
        "none_anchors": sum(
            1 for item in measured.values() if item.anchor_kind == SECOND_ANCHOR_NONE
        ),
        "above": sum(1 for item in measured.values() if item.reach < 0),
        "below": sum(1 for item in measured.values() if item.reach > 0),
        "same": sum(
            1 for item in measured.values() if item.verdict == SECOND_AGREED and item.reach == 0
        ),
        "max_reach": max((abs(item.reach) for item in measured.values()), default=0),
    }


def test_абсолютная_строка_формы_имеет_второй_счёт_и_он_совпал_с_первым() -> None:
    """Каждая пара реестра `LINE_RELATIONS` обязана иметь вторую оценку строки формы, и она совпала.

    Первый счёт — `doc_line` четырёх находок. Второй — строка якоря (полной ссылки абзаца по
    измерению первого разбора) минус строковая дистанция пары. Это ровно тот контроль, которого не
    хватало одиннадцатому слою: у строки **ссылки** два счёта были, а у строки формы — один, и
    сдвиг формы по документу оставался невидимым (п. 6.11 `ADR-074`, зелёная строка `C56`).
    """
    anchors = relation_anchor_lines(scan_line_refs())
    facts = line_relations()
    paragraphs = line_paragraphs()
    measured = relation_second_lines(facts, paragraphs, anchors)
    problems: list[str] = []

    for record in LINE_RELATIONS:
        key = (record.cls, record.doc, record.ordinal, record.link)
        fact = facts.get(key)
        item = measured.get(key)
        if fact is None or item is None:
            problems.append(
                f"{key}: пара реестра осталась без второго счёта: домен одиннадцатого слоя и "
                "четырнадцатый слой разошлись по составу пар"
            )
            continue
        if item.anchor_kind != SECOND_ANCHOR_MATCHED:
            problems.append(
                f"{key}: два разбора абзаца сошлись не полностью ({item.anchor_kind}): первый "
                "разбор знает другое число или другой порядок полных ссылок того же абзаца, и "
                "второй счёт построить нечем"
            )
            continue
        if item.verdict != SECOND_AGREED:
            problems.append(
                f"{key}: строка формы по первому счёту {item.form_line}, по второму — "
                f"{item.form_line_again} (якорь {item.anchor_line}, дистанция {fact.line_gap}): "
                "два независимых разбора разошлись в абсолютном положении формы"
            )
        if item.anchor_line != fact.link_line:
            problems.append(
                f"{key}: строка ссылки у первого разбора {item.anchor_line}, а у "
                f"одиннадцатого слоя {fact.link_line}: тот же абзац два слоя измерили по-разному"
            )

    counts = second_line_counts(measured, facts, anchors, line_forms())
    if counts["drifts"] > MAX_SECOND_DRIFTS:
        problems.append(
            f"счёта разошлись на {counts['drifts']} парах при потолке {MAX_SECOND_DRIFTS}"
        )
    if counts["count_failures"] > MAX_SECOND_ANCHOR_COUNT_FAILURES:
        problems.append(
            f"число ссылок абзаца разошлось на {counts['count_failures']} парах при потолке "
            f"{MAX_SECOND_ANCHOR_COUNT_FAILURES}"
        )
    if counts["order_failures"] > MAX_SECOND_ANCHOR_ORDER_FAILURES:
        problems.append(
            f"порядок ссылок абзаца разошёлся на {counts['order_failures']} парах при потолке "
            f"{MAX_SECOND_ANCHOR_ORDER_FAILURES}"
        )
    if counts["none_anchors"] > MAX_SECOND_ANCHOR_NONE:
        problems.append(
            f"пар без якоря {counts['none_anchors']} при потолке {MAX_SECOND_ANCHOR_NONE}: "
            "ссылка абзаца есть, а первый разбор её не видит"
        )

    assert not problems, (
        "второй счёт абсолютной строки формы не совпал с первым или абзацы сошлись не полностью: "
        + "; ".join(problems)
    )


def test_числа_второго_счёта_направлений_и_проб_не_оседают_а_нули_достижимы() -> None:
    """Границы слоя держат числа, а четыре нулевых потолка и совпадение достижимы пробами.

    Ни одна проба не читает репозиторий: у неё тот же `second_line_count`, что и у зоны, поэтому
    «в зоне расхождений нет» нельзя получить молчанием пересчёта.
    """
    anchors = relation_anchor_lines(scan_line_refs())
    facts = line_relations()
    paragraphs = line_paragraphs()
    forms = line_forms()
    measured = relation_second_lines(facts, paragraphs, anchors)
    counts = second_line_counts(measured, facts, anchors, forms)

    floors = {
        "pairs": MIN_SECOND_PAIRS,
        "forms": MIN_SECOND_FORMS,
        "unanchored_forms": MIN_SECOND_UNANCHORED_FORMS,
        "docs": MIN_SECOND_DOCS,
        "classes": MIN_SECOND_CLASSES,
        "class_min_pairs": MIN_SECOND_CLASS_MIN_PAIRS,
        "anchor_paths": MIN_SECOND_ANCHOR_PATHS,
        "groups": MIN_SECOND_ANCHOR_GROUPS,
        "aligned": MIN_SECOND_ALIGNED,
        "agreed": MIN_SECOND_AGREED,
        "below": MIN_SECOND_ANCHOR_BELOW,
        "above": MIN_SECOND_ANCHOR_ABOVE,
        "same": MIN_SECOND_ANCHOR_SAME,
        "max_reach": MIN_SECOND_REACH,
    }
    low = [
        f"{name}: {counts[name]} < {floor}"
        for name, floor in floors.items()
        if counts[name] < floor
    ]
    assert not low, (
        "домен второго счёта осел ниже границы (числа пересчитывает дерево): " + "; ".join(low)
    )

    ceilings = {
        "drifts": MAX_SECOND_DRIFTS,
        "count_failures": MAX_SECOND_ANCHOR_COUNT_FAILURES,
        "order_failures": MAX_SECOND_ANCHOR_ORDER_FAILURES,
        "none_anchors": MAX_SECOND_ANCHOR_NONE,
    }
    over = [
        f"{name}: {counts[name]} > {cap}" for name, cap in ceilings.items() if counts[name] > cap
    ]
    assert not over, "четырнадцатый слой перешёл потолок: " + "; ".join(over)

    # Состав домена — ровно реестр пар одиннадцатого слоя: ни новой грамматики, ни нового класса.
    assert (
        set(measured)
        == set(facts)
        == {(record.cls, record.doc, record.ordinal, record.link) for record in LINE_RELATIONS}
    ), (
        "домен второго счёта разошёлся с реестром `LINE_RELATIONS`: второй счёт считается по тем же "
        "парам, и ни одна пара не осталась без него"
    )
    classes = {fact.cls for fact in facts.values()}
    assert classes == set(LINE_CLASSES), (
        f"второй счёт покрывает классы {sorted(classes)}, ожидался закрытый перечень "
        f"{sorted(LINE_CLASSES)}"
    )
    assert LINE_FULL_CLASS not in classes, (
        "полная ссылка вошла в домен второго счёта как форма: её адрес держит реестр `CLAIMS`, "
        "а живой класс ссылок остаётся ровно один"
    )

    assert len(SECOND_PROBES) >= MIN_SECOND_PROBE_FORMS, (
        f"проб слоя {len(SECOND_PROBES)}, ожидалось не меньше {MIN_SECOND_PROBE_FORMS}: нулевой "
        "потолок без достижимости неотличим от молчания пересчёта"
    )
    shown: list[str] = []
    for probe in SECOND_PROBES:
        item = second_line_count(
            probe.paragraph, probe.link, probe.form_line, probe.line_gap, probe.anchors
        )
        assert (
            item.anchor_kind == probe.expect_anchor
        ), f"проба {probe.name}: сверка абзацев дала {item.anchor_kind!r}"
        assert (
            item.verdict == probe.expect_verdict
        ), f"проба {probe.name}: исход {item.verdict!r}, ожидалось {probe.expect_verdict!r}"
        assert (
            item.form_line_again == probe.expect_again
        ), f"проба {probe.name}: второй счёт {item.form_line_again}, ожидалось {probe.expect_again}"
        assert item.drift == probe.expect_drift, f"проба {probe.name}: расхождение {item.drift}"
        if probe.expect_verdict == SECOND_AGREED:
            assert item.anchor_line != 0, f"проба {probe.name}: якорь не измерен при совпадении"
        shown.append(probe.shows)

    if PROBE_SECOND_AGREED in shown:
        assert counts["agreed"] >= MIN_SECOND_AGREED, (
            "проба совпадения есть, а в зоне совпавших пар меньше поля: пересчёт пробы не совпадает "
            "с пересчётом зоны"
        )
    if PROBE_SECOND_DRIFT in shown:
        assert counts["drifts"] <= MAX_SECOND_DRIFTS, (
            f"проба показывает расхождение, а в зоне расхождений {counts['drifts']} при потолке "
            f"{MAX_SECOND_DRIFTS}: потолок нельзя поднять, не пересняв пробу"
        )
    if PROBE_SECOND_COUNT in shown:
        assert counts["count_failures"] <= MAX_SECOND_ANCHOR_COUNT_FAILURES, (
            "проба показывает расхождение числа ссылок, а в зоне такое уже есть: ноль потолка "
            "держится пробой, а не молчанием"
        )
    if PROBE_SECOND_ORDER in shown:
        assert (
            counts["order_failures"] <= MAX_SECOND_ANCHOR_ORDER_FAILURES
        ), "проба показывает расхождение порядка ссылок, а в зоне такое уже есть"
    if PROBE_SECOND_NONE in shown:
        assert (
            counts["none_anchors"] <= MAX_SECOND_ANCHOR_NONE
        ), "проба показывает отсутствие якоря, а в зоне пара без якоря уже есть"
    assert len(set(shown)) == len(shown) == len(SECOND_PROBES), (
        "каждое ограничение слоя обязано быть названо своей пробой, а названо: " + ", ".join(shown)
    )

    # Слова слоя не имеют права пересекаться со словами прежних слоёв.
    old_words = (
        set(CLAIM_VERDICTS)
        | set(PROSE_VERDICTS)
        | set(BARE_VERDICTS)
        | set(PARTIAL_VERDICTS)
        | set(CONT_VERDICTS)
        | set(COINCIDENCE_VERDICTS)
        | set(COINCIDENCE_DIRECTIONS)
        | set(LONG_VERDICTS)
        | set(LONG_DIGIT_WORDS)
        | set(RELATION_LINE_VERDICTS)
        | set(RELATION_SIDES)
        | set(RELATION_LINK_KINDS)
        | set(BLOCK_KINDS)
        | set(BLOCK_VERDICTS)
        | set(BLOCK_SIDES)
        | set(BLOCK_DISTANCE_WORDS)
        | set(WINDOW_DOMAINS)
        | set(WINDOW_PROBE_EXPECTS)
    )
    mine = set(SECOND_ANCHOR_KINDS) | set(SECOND_LINE_VERDICTS)
    clash = mine & old_words
    assert not clash, (
        "слова четырнадцатого слоя пересекаются со словами прежних слоёв: "
        f"{sorted(clash)} — одно свойство дерева не называется одним словом в двух значениях"
    )

    intact = customer_windows_intact()
    assert not intact, (
        "перечень окон `CLAIM_WINDOWS` больше не держит пары значения заказчика: "
        + "; ".join(intact)
    )


def test_четырнадцатый_слой_не_заводит_второго_чтения_зоны_и_не_трогает_окна() -> None:
    """Слой живёт на уже прочитанном: якоря подаёт вызывающий слой, пересчёт зону не читает.

    * `relation_anchor_lines`, `second_line_count`, `relation_second_lines` и `second_line_counts`
      не читают файл зоны и не обходят каталог — они работают со снимком `scan_line_refs()`,
      который забирает вызывающая проверка;
    * новый пересчёт не заводит собственной грамматики: ссылки он читает `LINE_REF_RE`, той же,
      что у первого и одиннадцатого слоёв;
    * единственный источник строки формы для прежних слоёв не подменён: `line_doc_lines` остаётся
      точкой первого счёта, а второй счёт — отдельная величина.
    """
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    banned_calls = {
        "read_text",
        "walk",
        "scandir",
        "list" + "dir",
        "it" + "erdir",
        "glo" + "b",
        "zone_documents",
        "scan_line_refs",
        "line_relations",
        "scan_prose",
        "scan_bare",
        "scan_partial",
        "scan_continuations",
    }
    analytic = {
        "relation_anchor_lines",
        "second_line_count",
        "relation_second_lines",
        "second_line_counts",
    }
    by_name: dict[str, ast.FunctionDef] = {
        node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)
    }
    missing = sorted(analytic - set(by_name))
    assert not missing, f"в носителе не найдены функции четырнадцатого слоя: {missing}"
    for name in analytic:
        definition = by_name[name]
        calls = {
            inner.func.attr
            for inner in ast.walk(definition)
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute)
        } | {
            inner.func.id
            for inner in ast.walk(definition)
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
        }
        banned = sorted(calls & banned_calls)
        assert not banned, (
            f"функция {name} снова читает зону или другой разбор напрямую: {banned} — якоря "
            "слою подаёт вызывающий слой одним снимком первого разбора"
        )
        compiles = [
            inner
            for inner in ast.walk(definition)
            if isinstance(inner, ast.Call)
            and isinstance(inner.func, ast.Attribute)
            and inner.func.attr == "compile"
        ]
        assert not compiles, f"{name} завела собственный шаблон ссылки: второй грамматики нет"

    called = {
        inner.func.id
        for inner in ast.walk(by_name["relation_second_lines"])
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
    }
    assert "second_line_count" in called, (
        "`relation_second_lines` больше не зовёт `second_line_count`: у зоны и у проб остался бы "
        "разный пересчёт, и достижимость нулей проверялась бы по другому правилу"
    )
    used = {
        inner.id
        for inner in ast.walk(by_name["second_line_count"])
        if isinstance(inner, ast.Name) and isinstance(inner.ctx, ast.Load)
    }
    assert "LINE_REF_RE" in used, (
        "`second_line_count` больше не читает абзац грамматикой `LINE_REF_RE`: у второго счёта "
        "появился бы второй источник перечня ссылок абзаца"
    )
    assert "finditer" in {
        inner.func.attr
        for inner in ast.walk(by_name["second_line_count"])
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute)
    }, "`second_line_count` больше не перебирает совпадения грамматики: сверять порядок нечем"

    # Якоря обязан давать вызывающий слой: ровно один снимок `scan_line_refs()` на проверку.
    feeds: list[ast.Call] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or not node.name.startswith("test_"):
            continue
        for inner in ast.walk(node):
            if (
                isinstance(inner, ast.Call)
                and isinstance(inner.func, ast.Name)
                and inner.func.id == "relation_anchor_lines"
            ):
                feeds.append(inner)
    assert feeds, "ни одна проверка не строит якоря из первого разбора: второй счёт мёртв"
    for call in feeds:
        assert len(call.args) == 1, (
            "`relation_anchor_lines` вызывается не с одним снимком первого разбора: второй счёт "
            "мог получить якоря из сохранённого слова"
        )
        first = call.args[0]
        assert isinstance(first, ast.Call), (
            "аргумент `relation_anchor_lines` — не вызов: якоря приехали не из первого разбора "
            "зоны"
        )
        assert isinstance(first.func, ast.Name), (
            "аргумент `relation_anchor_lines` — не вызов разбора зоны: якоря приехали не из "
            "первого разбора"
        )
        assert first.func.id == "scan_line_refs", (
            "якоря четвёртого слоя приехали не из первого разбора зоны: "
            "`relation_anchor_lines` обязан получать свежий снимок `scan_line_refs()`"
        )

    for token in FORBIDDEN_SCANS:
        assert token not in Path(__file__).read_text(
            encoding="utf-8"
        ), f"носитель гейта снова использует {token!r}"

    # Первый счёт остаётся на своём месте: слой его не подменяет и не ослабляет.
    doc_lines = line_doc_lines()
    facts = line_relations()
    offsets = line_offsets()
    paragraphs = line_paragraphs()
    for key, fact in facts.items():
        start_line = doc_lines[key[:3]] - paragraphs[key[:3]].count("\n", 0, offsets[key[:3]])
        assert 1 <= start_line <= fact.form_line, (
            f"{key[:3]}: первый счёт строки формы перестал отвечать началу абзаца — контроль "
            "`ADR-074` п. 2.2 ослаблен вместе с приходом второго счёта"
        )

    intact = customer_windows_intact()
    assert not intact, (
        "перечень окон `CLAIM_WINDOWS` больше не держит пары значения заказчика: "
        + "; ".join(intact)
    )


def test_оформление_ADR_082_называет_якоря_границы_пробы_и_поправку() -> None:
    """Гейт четырнадцатого слоя без оформления не принимается, а поправка обязана остаться."""
    assert ADR_082.exists(), f"оформление гейта второго счёта не найдено: {ADR_082}"
    text = ADR_082.read_text(encoding="utf-8")
    markers = [
        "SECOND_ANCHOR_KINDS",
        "SECOND_ANCHOR_MATCHED",
        "SECOND_ANCHOR_COUNT",
        "SECOND_ANCHOR_ORDER",
        "SECOND_ANCHOR_NONE",
        "SECOND_LINE_VERDICTS",
        "SECOND_AGREED",
        "SECOND_DRIFT",
        "SECOND_UNMEASURED",
        "SecondLine",
        "SecondProbe",
        "SECOND_PROBES",
        "second_line_count",
        "relation_anchor_lines",
        "relation_second_lines",
        "second_line_counts",
        "FLOOR_FORMS_082",
        "MIN_SECOND_PAIRS",
        "MIN_SECOND_FORMS",
        "MIN_SECOND_UNANCHORED_FORMS",
        "MIN_SECOND_ANCHOR_GROUPS",
        "MIN_SECOND_ALIGNED",
        "MIN_SECOND_AGREED",
        "MIN_SECOND_CLASS_MIN_PAIRS",
        "MIN_SECOND_REACH",
        "MIN_SECOND_PROBE_FORMS",
        "MAX_SECOND_DRIFTS",
        "MAX_SECOND_ANCHOR_COUNT_FAILURES",
        "MAX_SECOND_ANCHOR_ORDER_FAILURES",
        "MAX_SECOND_ANCHOR_NONE",
        "MIN_MARKER_MENTIONS",
        "scan_line_refs",
        "LINE_REF_RE",
        "doc_line",
        "line_doc_lines",
        "line_relations",
        "RelationFact",
        "LINE_RELATIONS",
        "paragraph_links",
        "relation_between",
        "line_offsets",
        "FORBIDDEN_SCANS",
        "zone_documents()",
        "ADR-064",
        "ADR-065",
        "ADR-066",
        "ADR-071",
        "ADR-072",
        "ADR-074",
        "ADR-075",
        "ADR-076",
        "docs/acceptance",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "AGENTS.md",
    ]
    thin = [marker for marker in markers if text.count(marker) < MIN_MARKER_MENTIONS]
    assert not thin, (
        "оформление гейта второго счёта называет отметку реже, чем "
        f"{MIN_MARKER_MENTIONS} раза (таблица границ раздела 5 и перечень отметок — два места): "
        f"{thin}"
    )

    no_number = [
        f"{name} = {value}"
        for name, value in FLOOR_FORMS_082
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
        for name, value in FLOOR_FORMS_082
        if any(f"{name} = {value}" in row for row in rows)
    ]
    assert len(in_table) == len(FLOOR_FORMS_082), (
        "числа границ этого слоя больше не стоят в строках таблицы границ (раздел 5 оформления "
        f"`ADR-082`): в таблице найдено {len(in_table)} из {len(FLOOR_FORMS_082)} — {in_table}"
    )

    carrier_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    literals: list[int] = []
    for node in ast.walk(carrier_tree):
        if not isinstance(node, ast.AnnAssign) or node.value is None:
            continue
        if isinstance(node.target, ast.Name) and node.target.id == "FLOOR_FORMS_082":
            literals.extend(
                item.value
                for item in ast.walk(node.value)
                if isinstance(item, ast.Constant) and isinstance(item.value, int)
            )
    assert not literals, (
        "числовые формы границ четырнадцатого слоя переписаны литералами, а не взяты из констант "
        f"носителя: {literals}"
    )

    amended = ADR_074.read_text(encoding="utf-8")
    assert "ADR-082" in amended, (
        "поправка к `ADR-074` больше не называет срез `ADR-082`: в п. 6.11 остаётся текст, "
        "который объявляет абсолютную строку формы оценённой единственным источником"
    )
    assert "ADR-082" in text, (
        "оформление этого среза перестало называть собственный номер: поправка к `ADR-074` "
        "осталась бы неотличима от правки прежнего оформления"
    )
    assert "поправка 1" in text, (
        "оформление этого среза перестало называть поправку к `ADR-074`: читатель не узнает, "
        "какой пункт прежнего оформления заменён"
    )

    agents = AGENTS_MD_067.read_text(encoding="utf-8")
    assert "`ADR-082 занят гейтом" in agents, (
        "реестр слотов ADR в `AGENTS.md` не закрыт записью про `ADR-082`: следующий срез пришёл "
        "бы на занятый номер"
    )
    assert "ADR-082-form-absolute-line-second-count-anchor-gate.md" in agents, (
        "запись реестра слотов `AGENTS.md` перестала называть файл оформления четырнадцатого "
        "слоя: по записи читатель узнаёт, кем занят номер"
    )

    found = [
        f"{cls}:{match.group(0)}"
        for cls, grammar in list(NORMAL_GRAMMARS.items()) + list(LONG_GRAMMARS.items())
        for match in grammar.finditer(text)
    ]
    assert not found, (
        "собственное оформление гейта содержит формы грамматик зоны (тот же урок, что у `ADR-068`, "
        "`ADR-071`, `ADR-072`, `ADR-073`, `ADR-074` и `ADR-075`): формы называются словами, а не "
        f"цитатами — {found[:6]}"
    )
