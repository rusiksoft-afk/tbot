"""Общий носитель помощи для проверок исходного кода слоёв (`ADR-107` п. 8, приём `ADR-099`).

Зачем: проверки «этого механизма в носителе нет» (`DELETE`, `TRUNCATE`, `hash_prev`,
`datetime.now(`) обязаны читывать **код**, а не документацию модуля: проза обязана называть
правило и границу (так читатель знает, почему глагола нет), и иначе запрет краснел бы на
абзаце объяснения. Тот же разбор держит и пару «проза называет границу, которой нет в коде».

Второй способ отличить поверхность: `carrier_words_without_producers` — список слов закрытого
перечня, у которых нет производящей ветви (литерал f-строки в `raise`, параметр `word=` или
значение в отображении охран). Мёртвое слово — обещание, которого нет: живое ограничение
назовёт его «нераспознанным», а читатель перечня решит, что слово применяется.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable


def docstring_lines(дерево: ast.AST) -> set[int]:
    """Номера строк, занятые документацией модуля, классов и функций."""
    лишние: set[int] = set()
    for узел in ast.walk(дерево):
        if isinstance(узел, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            тело = getattr(узел, "body", [])
            if (
                тело
                and isinstance(тело[0], ast.Expr)
                and isinstance(тело[0].value, ast.Constant)
                and isinstance(тело[0].value.value, str)
            ):
                разметка = тело[0]
                лишние.update(range(разметка.lineno, (разметка.end_lineno or разметка.lineno) + 1))
    return лишние


def code_without_docstrings(источник: str, дерево: ast.Module) -> str:
    """Тот же источник, но без строк документации: запрет проверяется исполнителем."""
    строки = источник.splitlines()
    лишние = docstring_lines(дерево)
    return "\n".join(строка for номер, строка in enumerate(строки, 1) if номер not in лишние)


def module_prose(дерево: ast.Module) -> str:
    """Документация модуля: она обязана называть границу, которой нет в коде."""
    return ast.get_docstring(дерево) or ""


def words_without_producers(
    модуль: object,
    код: str,
    *,
    префикс: str,
    перечни: Iterable[tuple[str, ...]],
    отображения_охран: Iterable[dict[str, str]],
) -> list[str]:
    """Слова закрытых перечней, у которых нет производящей ветви в **коде** модуля.

    Законные способы выставить слово: литерал `f\"{ИМЯ}…` в ветви, параметр `word=ИМЯ`
    (когда род отказа выбирает вызывающий) и значение в отображении имён охран.
    """
    значения_охран = {
        значение for отображение in отображения_охран for значение in отображение.values()
    }
    имена_охран = {
        имя
        for имя, значение in vars(модуль).items()
        if имя.isupper() and isinstance(значение, str) and значение in значения_охран
    }
    закрытые = {слово for перечень in перечни for слово in перечень}
    мёртвые: list[str] = []
    for имя, значение in sorted(vars(модуль).items()):
        if not имя.isupper() or not isinstance(значение, str) or not имя.startswith(префикс):
            continue
        if значение not in закрытые:
            continue
        через_ветвь = ('f"{' + имя) in код
        через_параметр = f"word={имя}" in код
        через_охрану = имя in имена_охран and f"{имя}," in код
        if not (через_ветвь or через_параметр or через_охрану):
            мёртвые.append(имя)
    return мёртвые
