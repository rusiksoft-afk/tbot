"""Контракт `ADR-064`: путь к проверке, названный оформлением или протоколом приёмки, обязан
лежать на диске — либо быть объявленным отсутствующим в закрытом реестре словами.

Находка, из которой вырос гейт, повторяется дважды в разных оформлениях:

- `ADR-063` ссылался на `tests/contract/test_backtest_optimizer_gold.py` — файла нет ни в дереве,
  ни в истории git (`docs/HANDOFF.md §1.130`); фактический носитель отпечатка выборки по семени —
  проверка в `tests/unit/test_backtest_optimizer.py`;
- `ADR-010` п. 5 с 2026-11-21 утверждает, что расхождение набора ревизий ловит
  `tests/contract/test_migrations_chain.py::test_no_unapplied_revisions`, а ни файла, ни проверки с
  таким именем никогда не было — это названо `ADR-013` п. 1, но сам текст `ADR-010` не правил.

Ссылка на несуществующую проверку неотличима от снятой проверки: при пропаже настоящей проверки
краснеть нечему. Узкий гейт оформлений бэктест-срезов заведён `ADR-063` поправкой 1
(`test_проверки_названные_оформлениями_бэктест_срезов_лежат_на_диске`); этот файл расширяет зону на
**все** оформления `docs/adr/`, все протоколы приёмки `docs/acceptance/` и корневой `AGENTS.md`, и
вводит закрытый реестр путей, отсутствие которых **сказано словами**. Без реестра расширение
невозможно: гейт краснел бы на честном тексте «этого файла нет» (`ADR-064` п. 3).

Вне зоны сознательно: `docs/HANDOFF.md`, `tasks/todo.md`, `docs/runbook/` и ссылки на номера строк —
границы и их замеры названы `ADR-064` п. 5.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final, NamedTuple

ROOT: Final = Path(__file__).resolve().parents[2]
ADR_DIR: Final = ROOT / "docs" / "adr"
ACCEPTANCE_DIR: Final = ROOT / "docs" / "acceptance"

AGENTS_MD: Final = ROOT / "AGENTS.md"

ADR_064: Final = ADR_DIR / "ADR-064-document-test-path-reality-gate.md"
NARROW_GATE: Final = ROOT / "tests" / "contract" / "test_backtest_engine_contract.py"

#: Грамматика пути к проверке — одна на два гейта. Тот же литерал держит узкий гейт оформлений
#: бэктест-срезов (`ADR-063` поправка 1); расхождение грамматики гейты разъединяет, и тогда
#: «путь назван» в одном гейте перестаёт означать то же самое в другом.
TEST_PATH_PATTERN: Final = r"tests/[A-Za-z0-9_./\-]*\.py"
TEST_PATH_RE: Final = re.compile(TEST_PATH_PATTERN)

#: Границы абзаца — пустая строка. Слово об отсутствии ищется в абзаце, а не в файле целиком:
#: иначе одно честное «этого файла нет» в начале документа оправдало бы мёртвую ссылку в конце
#: (`ADR-064` п. 4).
PARAGRAPH_SPLIT_RE: Final = re.compile(r"\n[ \t]*\n")

#: Чем текст обязан назвать отсутствие пути. Перечень закрытый и **не** содержит голого «нет»:
#: замер показал, что голое «нет» стоит в абзаце `ADR-010` п. 5 («Новых ревизий Alembic в этом
#: срезе нет») — том самом, где живёт мёртвая ссылка. С таким маркером подмена «вернуть мёртвую
#: ссылку как утверждение» оставалась бы зелёной (`ADR-064` п. 6, замер `S3`).
ABSENCE_MARKERS: Final[tuple[str, ...]] = (
    "несуществующ",
    "ни файла",
    "ни проверки",
    "ни теста",
    "которого нет",
    "которых нет",
    "которого никогда не было",
    "не завед",
    "не создан",
    "не загружен",
    "отсутству",
    "мёртвая ссылка",
    "будущ",
    "а не в",
)

#: Ниже этих чисел область гейта считается пропавшей: пустой каталог, снятый глоб или упавшая
#: грамматика не должны выглядеть зелёными (`ADR-064` п. 5). Замеры головы этого среза: 61
#: оформление (62 вместе с `ADR-064`), 29 протоколов приёмки, 114 уникальных путей до среза и 115
#: после; в `AGENTS.md` — 16 путей.
MIN_ADR_DOCS: Final = 50
MIN_ACCEPTANCE_DOCS: Final = 25
MIN_UNIQUE_TEST_PATHS: Final = 100
MIN_AGENTS_PATHS: Final = 12


class DeclaredAbsent(NamedTuple):
    """Одна запись закрытого реестра: где отсутствие сказано словами и что держит правило сейчас."""

    #: Документ той же области, который прямо называет путь отсутствующим.
    declared_in: Path
    #: Фактический носитель правила на диске — он обязан существовать.
    carrier: Path
    #: Почему путь объявлен отсутствующим, а не «чинится» новой проверкой.
    note: str


#: Закрытый перечень путей, объявленных отсутствующими намеренно (`ADR-064` п. 3). Запись обязана
#: пережить исчезновение своей причины: если файл появится, запись станет красной и её придётся
#: снять. Новый путь сюда добавляется только с обоснованием и с носителем правила.
DECLARED_ABSENT: Final[dict[str, DeclaredAbsent]] = {
    "tests/contract/test_migrations_chain.py": DeclaredAbsent(
        declared_in=ADR_DIR / "ADR-013-totp-own-implementation-and-replay-guard.md",
        carrier=ROOT / "tests" / "contract" / "test_identity_schema.py",
        note=(
            "ни файла, ни проверки `test_no_unapplied_revisions` в репозитории не было никогда — "
            "это названо `ADR-013` п. 1 и снято поправкой 1 к `ADR-010`; носитель правила состава "
            "и родства ревизий — `test_цепочка_ревизий_линейна_и_без_развилок`, применение набора "
            "к базе мерят job `миграции` и job `dev-стенд`"
        ),
    ),
    "tests/contract/test_csrf_contract.py": DeclaredAbsent(
        declared_in=ADR_DIR / "ADR-008-csrf-token-derived-from-session.md",
        carrier=ROOT / "tests" / "contract" / "test_web_security_contract.py",
        note=(
            "оформление называет путь будущим контрактом; отдельный контракт под этим именем не "
            "заведён и не заводился: правила CSRF держат `test_web_security_contract.py` (каждая "
            "мутация имеет `require_csrf` или поименованное исключение) и "
            "`tests/integration/test_web_csrf.py`"
        ),
    ),
    "tests/unit/property/conftest.py": DeclaredAbsent(
        declared_in=ADR_DIR / "ADR-056-indicator-layer-and-closed-candle-rule.md",
        carrier=ROOT / "tests" / "conftest.py",
        note=(
            "оформление прямо говорит, что хук `pytest_report_header` держит корневой конфтест, "
            "а не вложенный: набор запускается без позиционных аргументов, и вложенный конфтест к "
            "моменту печати заголовка ещё не загружен"
        ),
    ),
}


def _scope_docs() -> tuple[list[Path], list[Path]]:
    """Документы области гейта: оформления и протоколы приёмки (плоские каталоги, `*.md`)."""
    return sorted(ADR_DIR.glob("*.md")), sorted(ACCEPTANCE_DIR.glob("*.md"))


def _documents() -> list[Path]:
    """Все документы зоны гейта: оформления, протоколы приёмки и корневой `AGENTS.md`."""
    adr_docs, acceptance_docs = _scope_docs()
    assert AGENTS_MD.exists(), f"корневой `AGENTS.md` не найден: {AGENTS_MD}"
    return [*adr_docs, *acceptance_docs, AGENTS_MD]


def _paragraphs(text: str) -> list[str]:
    return [block for block in PARAGRAPH_SPLIT_RE.split(text) if block.strip()]


def _mentions(docs: list[Path]) -> dict[str, list[tuple[Path, str]]]:
    """{названный путь: [(документ, абзац)]} по всем документам области."""
    found: dict[str, list[tuple[Path, str]]] = {}
    for doc in docs:
        for paragraph in _paragraphs(doc.read_text(encoding="utf-8")):
            for match in TEST_PATH_RE.finditer(paragraph):
                found.setdefault(match.group(0), []).append((doc, paragraph))
    return found


def _absence_word(paragraph: str) -> str | None:
    lowered = paragraph.casefold()
    for marker in ABSENCE_MARKERS:
        if marker in lowered:
            return marker
    return None


def test_область_гейта_найдена_и_не_пустая() -> None:
    """Пустой каталог или пропавший глоб не должны выглядеть как «расхождений нет».

    `AGENTS.md` входит в зону: он называет проверки чаще, чем добрая половина каталога оформлений,
    и мёртвую ссылку в нём агент читает как доказательство охотнее, чем в ADR.
    """
    assert AGENTS_MD.exists(), f"корневой `AGENTS.md` не найден: {AGENTS_MD}"
    adr_docs, acceptance_docs = _scope_docs()
    assert adr_docs, f"в {ADR_DIR} нет ни одного оформления — область гейта пропала"
    assert acceptance_docs, f"в {ACCEPTANCE_DIR} нет ни одного протокола — область гейта пропала"
    assert len(adr_docs) >= MIN_ADR_DOCS, (
        f"оформлений найдено {len(adr_docs)}, ожидалось не меньше {MIN_ADR_DOCS}: "
        "каталог docs/adr сократился ниже числа, на котором замерялась область гейта"
    )
    assert len(acceptance_docs) >= MIN_ACCEPTANCE_DOCS, (
        f"протоколов приёмки найдено {len(acceptance_docs)}, ожидалось не меньше "
        f"{MIN_ACCEPTANCE_DOCS}: каталог docs/acceptance сократился ниже замера области"
    )


def test_грамматика_пути_одна_на_оба_гейта_и_не_обваливается() -> None:
    """Два гейта обязаны разбирать путь одинаково и обязаны продолжать находить пути.

    Узкий гейт (`ADR-063` поправка 1) реестра **не читает**: реестр объявленных отсутствующих не
    может оправдать фантом в оформлении бэктест-среза — это отдельная, безусловная проверка.
    """
    narrow_source = NARROW_GATE.read_text(encoding="utf-8")
    assert TEST_PATH_PATTERN in narrow_source, (
        "грамматика пути разошлась: узкий гейт больше не держит литерал "
        f"{TEST_PATH_PATTERN!r}, и «путь назван» в двух гейтах значит разное"
    )
    assert "DECLARED_ABSENT" not in narrow_source, (
        "узкий гейт оформлений бэктест-срезов получил доступ к реестру объявленных отсутствующих "
        "путей: фантом в свежем оформлении бэктест-среза перестал быть красным"
    )

    agents_paths = set(TEST_PATH_RE.findall(AGENTS_MD.read_text(encoding="utf-8")))
    assert len(agents_paths) >= MIN_AGENTS_PATHS, (
        f"в `AGENTS.md` найдено путей к проверкам {len(agents_paths)}, ожидалось не меньше "
        f"{MIN_AGENTS_PATHS}: `AGENTS.md` входит в зону гейта, и обвал числа означает, что "
        "файл или грамматика перестали разбираться"
    )

    unique = set(_mentions(_documents()))
    assert len(unique) >= MIN_UNIQUE_TEST_PATHS, (
        f"уникальных путей к проверкам найдено {len(unique)}, ожидалось не меньше "
        f"{MIN_UNIQUE_TEST_PATHS}: грамматика перестала находить пути — пустой список отсутствий "
        "стал бы зелёным при мёртвой грамматике"
    )


def test_названные_оформлениями_пути_к_проверкам_лежат_на_диске_или_стоят_в_реестре() -> None:
    """Главный смысл гейта: «названо, но нет» не бывает зелёным без объявленного основания."""
    offenders: list[str] = []
    for path in sorted(_mentions(_documents())):
        if (ROOT / path).exists() or path in DECLARED_ABSENT:
            continue
        where = ", ".join(sorted({doc.name for doc, _ in _mentions(_documents())[path]}))
        offenders.append(f"{where} → {path}")
    assert not offenders, (
        "документы называют проверки, которых нет на диске и которые не объявлены отсутствующими "
        f"(несуществующая проверка неотличима от снятой): {offenders}"
    )


def test_реестр_объявленных_отсутствующих_путей_не_протух_и_обоснован() -> None:
    """Реестр — закрытый перечень, а не свалка: каждая запись обязана иметь основание и носителя.

    Четыре свойства у каждой записи: путь правда отсутствует на диске; его называет хотя бы один
    документ области; документ-основание лежит в области и сам его называет; носитель правила
    существует. Плюс число записей обязано совпадать с числом найденных отсутствий — иначе
    «лишняя» запись переживает собственную починку, а недостающая — прячет новый фантом.
    """
    mentions = _mentions(_documents())
    absent = {path for path in mentions if not (ROOT / path).exists()}

    assert len(DECLARED_ABSENT) == len(absent), (
        f"в реестре {len(DECLARED_ABSENT)} запись(ей), а в области гейта найдено "
        f"{len(absent)} отсутствующих путей: {sorted(absent)} против "
        f"{sorted(DECLARED_ABSENT)}"
    )

    problems: list[str] = []
    for path, entry in sorted(DECLARED_ABSENT.items()):
        if (ROOT / path).exists():
            problems.append(f"{path}: запись протухла — файл появился, реестр обязан её снять")
        named_by = {doc for doc, _ in mentions.get(path, [])}
        if not named_by:
            problems.append(f"{path}: запись без основания — ни один документ области его не зовёт")
        if entry.declared_in not in named_by:
            problems.append(
                f"{path}: основание `{entry.declared_in.name}` больше не называет этот путь"
            )
        if not entry.carrier.exists():
            problems.append(f"{path}: носитель правила `{entry.carrier}` не найден")
        if not _absence_word(entry.note):
            problems.append(
                f"{path}: обоснование записи не называет отсутствие путь словом из "
                f"закрытого перечня {list(ABSENCE_MARKERS)}"
            )
    assert not problems, "реестр объявленных отсутствующих путей неполон или протух: " + "; ".join(
        problems
    )


def test_отсутствие_каждого_пути_из_реестра_сказано_словом_в_каждом_упоминании() -> None:
    """Реестр прикрывает только честный текст «этого файла нет».

    Если оформление начинает утверждать, что отсутствующая проверка что-то ловит, абзац теряет
    слово об отсутствии, и подмена «вернуть мёртвую ссылку» красит голову. Граница названа:
    проверка читает абзац (блок до пустой строки), а не предложение и не файл целиком.
    """
    silent: list[str] = []
    for path in sorted(DECLARED_ABSENT):
        for doc, paragraph in _mentions(_documents()).get(path, []):
            if _absence_word(paragraph) is None:
                first = next(line for line in paragraph.splitlines() if path in line).strip()
                silent.append(f"{doc.name} → {path}: {first[:110]}")
    assert not silent, (
        "путь из реестра назван как существующая проверка (слово об отсутствии в абзаце пропало — "
        f"мёртвая ссылка снова выглядит доказательством): {silent}"
    )


def test_оформление_гейта_называет_область_реестр_и_границы() -> None:
    """Гейт без оформления не принимается: документ обязан называть свои машинные отметки."""
    assert ADR_064.exists(), f"оформление гейта не найдено: {ADR_064}"
    text = ADR_064.read_text(encoding="utf-8")
    markers: list[str] = [
        "tests/contract/test_document_references.py",
        "AGENTS.md",
        "DECLARED_ABSENT",
        "ABSENCE_MARKERS",
        "TEST_PATH_PATTERN",
        "MIN_UNIQUE_TEST_PATHS",
        "docs/adr",
        "docs/acceptance",
        "docs/HANDOFF.md",
        "tasks/todo.md",
        "docs/runbook",
    ]
    missing = [marker for marker in markers if marker not in text]
    for path in DECLARED_ABSENT:
        if path not in text:
            missing.append(path)
    assert not missing, f"оформление гейта больше не называет отметки: {missing}"
