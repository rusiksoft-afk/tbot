"""Контракт TZ §5: структура репозитория и направление импортов (только «вниз» по Capability Map).

Отдельный ряд проверок — гейт «пакеты, названные в перечне `AGENTS.md`, существуют на диске»
(`ADR-058`, решение заказчика от 2026-12-05, ask `bf72a414-3077-4df5-8115-572d5ae2b32f`, выбор
`registry_from_agents`). Находка, из которой он вырос: пакет `indicators` был назван в перечне,
но отсутствовал на диске и в истории git, а CI оставался зелёным, потому что прежняя проверка
перебирала только **существующие** каталоги (`iterdir()` + `continue`). Поэтому перечень читается
машинно из `AGENTS.md` — и только как перечень (элементы списка раздела о пакетах, не проза
dокумента), а расхождение перечня и дерева красит голову в обе стороны.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Final

import pytest

ROOT = Path(__file__).resolve().parents[2]

REQUIRED_TOP_LEVEL: tuple[str, ...] = (
    "CAPABILITY_MAP.md",
    "README.md",
    "docs/TZ.md",
    "docs/PROMPT.md",
    "docs/tz",
    "docs/runbook",
    "docs/research",
    "docs/acceptance",
    "tasks/plan.md",
    "tasks/todo.md",
    "apps",
    "packages",
    "configs",
    "deploy",
    "tests",
    "scripts",
    ".github/workflows",
    "pyproject.toml",
    "Makefile",
    ".gitignore",
    ".editorconfig",
)

APP_PACKAGES: tuple[str, ...] = ("web", "engine", "tgbot", "jobs")

# ── Перечень пакетов общего слоя: `AGENTS.md` как машиночитаемый реестр (`ADR-058`) ──────────

AGENTS: Final = ROOT / "AGENTS.md"
PACKAGES_ROOT: Final = ROOT / "packages"
ADR_058: Final = ROOT / "docs" / "adr" / "ADR-058-agents-package-registry-gate.md"

#: Машинный якорь раздела-перечня. Тест читает **только** этот раздел: от строки, начинающейся
#: с этой заголовочной разметки, до следующего заголовка `## `. Правка прозы остальных разделов
#: на гейт не влияет (негативный контроль), а переименование заголовка — красит.
REGISTRY_HEADING: Final = "## Пакеты общего слоя"

#: Форма элемента перечня: маркер списка, одна обратная кавычка и путь пакета общего слоя.
#: Всё остальное (подпись, путь вне `packages/`, вложенный список) формой не считается.
REGISTRY_ITEM_RE: Final = re.compile(r"^- `packages/([a-z][a-z0-9_]*)`$")

#: Форма для человека и для пробы оформления: то же, что читает `REGISTRY_ITEM_RE`.
REGISTRY_ITEM_SHAPE: Final = "`packages/<имя>`"

#: Любой маркер верхнего уровня в разделе: нужен, чтобы элемент, записанный не по форме,
#: не выпал из перечня молча (иначе «названо, но не прочитано» снова стало бы зелёным).
LIST_MARKER_RE: Final = re.compile(r"^- ")

#: Каталоги `packages/`, которые пакетом не являются.
NOT_A_PACKAGE_DIR: Final = frozenset({"__pycache__"})

#: Отметки раздела-перечня: раздел обязан объяснять, что читается машинно.
SECTION_MARKERS: Final[tuple[str, ...]] = (
    "tests/contract/test_repo_layout.py",
    "ADR-058",
    REGISTRY_ITEM_SHAPE,
)

#: Отметки оформления гейта: их пропажа из `ADR-058` красит CI (`ADR-057` п. 11 — тот же приём).
ADR_MARKERS: Final[tuple[str, ...]] = (
    REGISTRY_HEADING,
    "REGISTRY_ITEM_RE",
    REGISTRY_ITEM_SHAPE,
    "registry_from_agents",
    "indicators",
    "ADR-056",
)


def _registry_lines() -> list[str]:
    """Строки раздела-перечня `AGENTS.md`: от машинного заголовка до следующего `## `.`"""
    lines = AGENTS.read_text(encoding="utf-8").splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith(REGISTRY_HEADING)), None)
    if start is None:
        return []
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return lines[start + 1 : end]


def _registry_bullets() -> list[str]:
    """Элементы списка раздела (не проза): строки с маркером верхнего уровня."""
    return [line for line in _registry_lines() if LIST_MARKER_RE.match(line)]


def registry_packages() -> list[str]:
    """Имена пакетов из перечня `AGENTS.md` в порядке перечня."""
    names: list[str] = []
    for line in _registry_bullets():
        match = REGISTRY_ITEM_RE.match(line)
        if match is not None:
            names.append(str(match.group(1)))
    return names


def _packages_on_disk() -> list[str]:
    """Каталоги `packages/`, которые претендуют на то, чтобы быть пакетом общего слоя."""
    return sorted(
        path.name
        for path in PACKAGES_ROOT.iterdir()
        if path.is_dir() and path.name not in NOT_A_PACKAGE_DIR
    )


@pytest.mark.parametrize("entry", REQUIRED_TOP_LEVEL)
def test_обязательные_элементы_структуры_на_месте(entry: str) -> None:
    assert (ROOT / entry).exists(), f"в структуре нет обязательного элемента: {entry}"


@pytest.mark.parametrize("app", APP_PACKAGES)
def test_каждый_процесс_объявлен_как_пакет_с_точкой_входа(app: str) -> None:
    package = ROOT / "apps" / app
    assert (package / "__init__.py").is_file(), f"нет пакета приложения: {app}"
    assert (package / "main.py").is_file(), f"нет точки входа процесса: {app}"


def test_секции_техзадания_присутствуют() -> None:
    sections = sorted(path.name for path in (ROOT / "docs" / "tz").glob("[0-9][0-9]-*.md"))
    assert len(sections) == 15, f"ожидалось 15 секций ТЗ, найдено {len(sections)}: {sections}"


def test_каждый_пакет_общего_слоя_оформлен_правильно() -> None:
    for package in (ROOT / "packages").iterdir():
        if not package.is_dir() or package.name in {"__pycache__"}:
            continue
        assert (package / "__init__.py").is_file(), f"в {package.name} нет __init__.py"


def test_общий_слой_не_импортирует_прикладной() -> None:
    """`packages/*` не вправе импортировать `apps/*` — это ломает переиспользование в бэктесте."""
    offenders: list[str] = []
    for path in (ROOT / "packages").rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                if name == "apps" or name.startswith("apps."):
                    offenders.append(f"{path.relative_to(ROOT)}: {name}")
    assert not offenders, "нарушено направление импортов: " + "; ".join(offenders)


def test_прикладные_процессы_не_импортируют_друг_друга() -> None:
    """Процессы общаются через базу и очереди состояний, а не друг через друга (docs/tz/02 §2.1)."""
    offenders: list[str] = []
    for app in APP_PACKAGES:
        for path in (ROOT / "apps" / app).rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                for name in names:
                    for other in APP_PACKAGES:
                        if other != app and (
                            name == f"apps.{other}" or name.startswith(f"apps.{other}.")
                        ):
                            offenders.append(f"{path.relative_to(ROOT)}: {name}")
    assert not offenders, "межпроцессные импорты приложения: " + "; ".join(offenders)


def test_тесты_разложены_по_уровням() -> None:
    for level in ("unit", "integration", "contract"):
        assert (ROOT / "tests" / level).is_dir(), f"нет каталога тестов уровня {level}"


# ── Гейт «названный пакет существует» (`ADR-058`) ────────────────────────────────────────────


def test_раздел_перечня_пакетов_на_месте_и_не_пуст() -> None:
    """Ни пустой перечень, ни пропавший раздел не должны выглядеть зелёными (`ADR-058` п. 2)."""
    lines = _registry_lines()
    assert lines, f"в {AGENTS.name} нет раздела-перечня с заголовком {REGISTRY_HEADING!r}"
    bullets = _registry_bullets()
    assert bullets, (
        "раздел-перечень найден, но элементов списка в нём нет: пустой перечень "
        "не доказывает существование ни одного пакета"
    )


def test_элементы_перечня_записаны_по_форме_и_без_повторов() -> None:
    """Элемент не по форме не должен молча выпадать из перечня (`ADR-058` п. 1)."""
    bullets = _registry_bullets()
    malformed = [line for line in bullets if REGISTRY_ITEM_RE.match(line) is None]
    assert not malformed, (
        f"элементы перечня пакетов записаны не по форме {REGISTRY_ITEM_SHAPE}: "
        + "; ".join(repr(line) for line in malformed)
    )
    names = registry_packages()
    repeats = sorted({name for name in names if names.count(name) > 1})
    assert not repeats, f"пакет назван в перечне более одного раза: {repeats}"


def test_число_элементов_списка_совпадает_с_числом_прочитанных_пакетов() -> None:
    """Вторая, независимая от формы страховка: элемент, который перестал разбираться,
    виден и как расхождение числа строк списка с числом пакетов (`ADR-058` п. 2)."""
    bullets = _registry_bullets()
    names = registry_packages()
    assert len(names) == len(bullets), (
        f"в разделе {len(bullets)} элемент(ов) списка, а пакетов прочитано {len(names)}: "
        "элемент перечня перестал разбираться машинно"
    )


def test_каждый_названный_пакет_существует_на_диске() -> None:
    """Главный смысл гейта: «названо, но нет» больше не зелёная голова (`ADR-056` п. 0)."""
    missing = [name for name in registry_packages() if not (PACKAGES_ROOT / name).is_dir()]
    assert not missing, (
        "перечень пакетов в "
        + AGENTS.name
        + " называет пакеты, которых нет на диске: "
        + ", ".join(missing)
    )


def test_каждый_пакет_на_диске_назван_в_перечне() -> None:
    """Обратная сторона закрытого перечня: пакет без строки в перечне тоже красит (`ADR-058` п. 3)."""
    unlisted = sorted(set(_packages_on_disk()) - set(registry_packages()))
    assert not unlisted, (
        f"в `{PACKAGES_ROOT.name}/` есть пакеты, которых нет в перечне {AGENTS.name}: "
        + ", ".join(unlisted)
    )


def test_число_пакетов_на_диске_совпадает_с_числом_элементов_перечня() -> None:
    """Независимая от множеств страховка против выпадения строки из перечня: сравниваются
    два числа, полученные из разных источников (`ADR-058` п. 4)."""
    listed = registry_packages()
    on_disk = _packages_on_disk()
    assert len(listed) == len(on_disk), (
        f"перечень называет {len(listed)} пакетов, а в каталоге {PACKAGES_ROOT.name}/ "
        f"{len(on_disk)}: расхождение перечня и дерева"
    )


def test_раздел_перечня_объясняет_что_он_читается_машинно() -> None:
    """Раздел обязан называть проверяющий файл и форму элемента: читатель не должен
    править перечень, не зная, что его читает тест (`ADR-058` п. 3)."""
    section = "\n".join(_registry_lines())
    for marker in SECTION_MARKERS:
        assert marker in section, f"раздел-перечень больше не называет отметку {marker!r}"


def test_оформление_гейта_названо_в_ADR_058() -> None:
    """Гейт без оформления не принимается: документ обязан называть машинные отметки."""
    assert ADR_058.is_file(), f"нет документа оформления: {ADR_058.relative_to(ROOT)}"
    adr = ADR_058.read_text(encoding="utf-8")
    for marker in ADR_MARKERS:
        assert marker in adr, f"`ADR-058` больше не называет отметку {marker!r}"
