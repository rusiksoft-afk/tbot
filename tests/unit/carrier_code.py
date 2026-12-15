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
from collections import Counter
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


# --- закрытые реестры носителя: состав перечней, мест отказа и знаков ветвей -------------
#
# Приём `ADR-105` раздел 15, здесь — `ADR-107` п. 13: матрица подмен исходного кода
# обязана краснеть на снятом отказе, снятом элементе перечня, подменённом слове и ослабленной
# связке. Поведенческая проба ловит не всё (снятая ветвь может не менять вердикт), поэтому
# гейт держит закрытые составы, перечисленные ниже помощниками. Состав читается с дерева
# носителя, а литерал гейта обязан ему совпадать: подмена красит гейт, а не молчит.


def имена_слов(дерево: ast.Module) -> list[str]:
    """Имена строковых констант вида `ИМЯ = "ИМЯ"` — слово носителя названо своим именем."""
    имена: list[str] = []
    for узел in дерево.body:
        имя = _имя_присваивания(узел)
        значение = getattr(узел, "value", None)
        if (
            имя is not None
            and имя.isupper()
            and isinstance(значение, ast.Constant)
            and isinstance(значение.value, str)
            and имя == значение.value
        ):
            имена.append(имя)
    return имена


def элементы_перечней(дерево: ast.Module) -> list[str]:
    """Перечни верхнего уровня (`ИМЯ::элемент`), собранные из строк или имён-слов."""
    пары: list[str] = []
    for узел in дерево.body:
        имя = _имя_присваивания(узел)
        значение = getattr(узел, "value", None)
        if имя is None or not имя.isupper() or значение is None:
            continue
        пары.extend(f"{имя}::{элемент}" for элемент in _элементы(значение))
    return пары


def элементы_отображений(дерево: ast.Module) -> list[str]:
    """Отображения верхнего уровня (`ИМЯ::ключ=значение`), включая вычисляемые ветви."""
    пары: list[str] = []
    for узел in дерево.body:
        имя = _имя_присваивания(узел)
        значение = getattr(узел, "value", None)
        if имя is None or not имя.isupper() or not isinstance(значение, ast.Dict):
            continue
        for ключ, значение_ветви in zip(значение.keys, значение.values, strict=True):
            написание = "<вычисляемо>" if ключ is None else ast.unparse(ключ)
            пары.append(f"{имя}::{написание}={ast.unparse(значение_ветви)}")
    return пары


def пары_возбуждений(дерево: ast.Module) -> list[str]:
    """Места отказа: `функция=имя_слова` в порядке исходника (первый именованный узел)."""
    пары: list[str] = []
    for функц in функции_и_методы(дерево):
        for узел in ast.walk(функц):
            if not isinstance(узел, ast.Raise) or узел.exc is None:
                continue
            имена = [
                узел_имени.id
                for узел_имени in ast.walk(узел.exc)
                if isinstance(узел_имени, ast.Name) and узел_имени.id.isupper()
            ]
            if имена:
                пары.append(f"{функц.name}={имена[0]}")
    return пары


def функции_и_методы(дерево: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    """Функции верхнего уровня и методы классов: класс сам блоком не считается."""
    верх = [у for у in дерево.body if isinstance(у, ast.FunctionDef | ast.AsyncFunctionDef)]
    методы = [
        узел
        for класс in дерево.body
        if isinstance(класс, ast.ClassDef)
        for узел in класс.body
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    return [*верх, *методы]


def свёртка_знаков(знаки: list[str]) -> list[str]:
    """Закрытый состав знаков с числом вхождений: `знак xN` в порядке сортировки."""
    счёт = Counter(знаки)
    return [f"{знак} x{счёт[знак]}" for знак in sorted(счёт)]


def вызовы_помощей(дерево: ast.Module, имена_помощей: tuple[str, ...]) -> list[str]:
    """Сколько раз каждая вспомогательная охрана вызвана каждой функцией: `функция=помощь xN`."""
    набор = set(имена_помощей)
    знаки: list[str] = []
    for блок in функции_и_методы(дерево):
        for узел in ast.walk(блок):
            if (
                isinstance(узел, ast.Call)
                and isinstance(узел.func, ast.Name)
                and узел.func.id in набор
            ):
                знаки.append(f"{блок.name}={узел.func.id}")
    return свёртка_знаков(знаки)


def тексты_аргументов(дерево: ast.Module, имена_помощей: tuple[str, ...]) -> list[str]:
    """Озвученные условия вызова вспомогательной охраны: `помощь = аргументы` с числом."""
    набор = set(имена_помощей)
    знаки: list[str] = []
    for узел in ast.walk(дерево):
        if not (
            isinstance(узел, ast.Call) and isinstance(узел.func, ast.Name) and узел.func.id in набор
        ):
            continue
        части = [_текст_аргумента(арг) for арг in узел.args[1:]]
        части += [f"{ключ.arg}={_текст_аргумента(ключ.value)}" for ключ in узел.keywords]
        знаки.append(f"{узел.func.id} = {' | '.join(части)}")
    return свёртка_знаков(знаки)


def знаки_ветвей(дерево: ast.Module) -> list[str]:
    """Охраняющее условие (`if` и тернарник) и род отказа с текстом: `знак xN`."""
    знаки: list[str] = []
    for узел in ast.walk(дерево):
        if isinstance(узел, ast.If | ast.IfExp):
            знаки.append(ast.unparse(узел.test))
        elif isinstance(узел, ast.Raise) and узел.exc is not None:
            вызов = узел.exc
            if (
                isinstance(вызов, ast.Call)
                and вызов.args
                and isinstance(вызов.args[0], ast.JoinedStr)
            ):
                знаки.append(f"raise:{ast.unparse(вызов.func)}")
    return свёртка_знаков(знаки)


def знаки_связок(дерево: ast.Module) -> list[str]:
    """Знаки логических связок: `or (левый | правый)` — инверсия связки меняет знак."""
    знаки: list[str] = []
    for узел in ast.walk(дерево):
        if isinstance(узел, ast.BoolOp):
            часть = " | ".join(ast.unparse(значение) for значение in узел.values)
            знаки.append(f"{_имя_оператора(узел.op)} ({часть})")
    return свёртка_знаков(знаки)


def знаки_циклов(дерево: ast.Module) -> list[str]:
    """Условия фильтров внутри вычисляемых перечней: `for цель если условие xN`."""
    знаки: list[str] = []
    for узел in ast.walk(дерево):
        if not isinstance(узел, ast.ListComp | ast.GeneratorExp | ast.SetComp | ast.DictComp):
            continue
        for генератор in узел.generators:
            for условие in генератор.ifs:
                знаки.append(f"for {ast.unparse(генератор.target)} if {ast.unparse(условие)}")
    return свёртка_знаков(знаки)


def предпроверки_строк(дерево: ast.Module) -> list[str]:
    """Условия `__post_init__` строк-результатов: `Класс: условие xN`."""
    знаки: list[str] = []
    for класс in дерево.body:
        if not isinstance(класс, ast.ClassDef):
            continue
        for метод in класс.body:
            if isinstance(метод, ast.FunctionDef) and метод.name == "__post_init__":
                знаки += [
                    f"{класс.name}: {ast.unparse(узел.test)}"
                    for узел in ast.walk(метод)
                    if isinstance(узел, ast.If)
                ]
    return свёртка_знаков(знаки)


def имена_состояний_базы(дерево: ast.Module) -> list[str]:
    """Имена кодов состояний PostgreSQL и их значения: `ИМЯ=код`."""
    пары: list[str] = []
    for узел in дерево.body:
        имя = _имя_присваивания(узел)
        значение = getattr(узел, "value", None)
        if (
            имя is not None
            and имя.startswith("SQLSTATE")
            and isinstance(значение, ast.Constant)
            and isinstance(значение.value, str)
        ):
            пары.append(f"{имя}={значение.value}")
    return sorted(пары)


def публичные_имена(дерево: ast.Module) -> list[str]:
    """Состав `__all__` носителя (сортировкой): снятое имя красит гейт."""
    for узел in дерево.body:
        if _имя_присваивания(узел) == "__all__":
            значение = getattr(узел, "value", None)
            if значение is not None:
                return sorted(
                    элемент.value
                    for элемент in ast.walk(значение)
                    if isinstance(элемент, ast.Constant) and isinstance(элемент.value, str)
                )
    return []


def сборка_запросов(
    дерево: ast.Module, имена_моделей: tuple[str, ...], имена_методов: tuple[str, ...]
) -> list[str]:
    """Тексты предикатов запроса и числа окна: `колонка модели ...` и `метод = аргументы`.

    Снимает и тексты сравнений, где левая половина — колонка отношения (`uid == wanted`,
    `updated_at <= excluded.updated_at`), и аргументы `where`/`order_by`/`limit`/`desc`:
    иначе подмена оператора в SQL-предикате или числа `limit(1)` не меняла бы ничего
    измеримого оффлайн (живая половина этих рядов не переснимается).
    """
    набор_моделей = set(имена_моделей)
    набор_методов = set(имена_методов)
    знаки: list[str] = []
    for узел in ast.walk(дерево):
        if (
            isinstance(узел, ast.Compare)
            and isinstance(узел.left, ast.Attribute)
            and isinstance(узел.left.value, ast.Name)
            and узел.left.value.id in набор_моделей
        ):
            знаки.append(ast.unparse(узел))
        elif (
            isinstance(узел, ast.Call)
            and isinstance(узел.func, ast.Attribute)
            and узел.func.attr in набор_методов
        ):
            аргументы = " | ".join(ast.unparse(арг) for арг in узел.args)
            знаки.append(f"{узел.func.attr} = {аргументы}")
    return свёртка_знаков(знаки)


def числовые_константы(дерево: ast.Module) -> list[str]:
    """Числа границ модуля: `ИМЯ=значение` (целые константы верхнего уровня)."""
    пары: list[str] = []
    for узел in дерево.body:
        имя = _имя_присваивания(узел)
        значение = getattr(узел, "value", None)
        if (
            имя is not None
            and isinstance(значение, ast.Constant)
            and isinstance(значение.value, int)
            and not isinstance(значение.value, bool)
        ):
            пары.append(f"{имя}={значение.value}")
    return sorted(пары)


def _имя_присваивания(узел: ast.stmt) -> str | None:
    if isinstance(узел, ast.Assign | ast.AnnAssign):
        цель = узел.targets[0] if isinstance(узел, ast.Assign) else узел.target
        if isinstance(цель, ast.Name):
            return цель.id
    return None


def _элементы(значение: ast.expr) -> list[str]:
    if isinstance(значение, ast.Tuple | ast.Set | ast.List) and all(
        isinstance(элемент, ast.Name)
        or (isinstance(элемент, ast.Constant) and isinstance(элемент.value, str))
        for элемент in значение.elts
    ):
        return [ast.unparse(элемент).strip("'\"") for элемент in значение.elts]
    if (
        isinstance(значение, ast.Call)
        and isinstance(значение.func, ast.Name)
        and значение.func.id in {"tuple", "frozenset", "set", "list"}
        and len(значение.args) == 1
        and isinstance(значение.args[0], ast.Tuple | ast.Set | ast.List)
    ):
        return _элементы(значение.args[0])
    return []


def _текст_аргумента(выражение: ast.expr) -> str:
    if isinstance(выражение, ast.Constant) and isinstance(выражение.value, str):
        return выражение.value
    if isinstance(выражение, ast.Name):
        return выражение.id
    if isinstance(выражение, ast.Attribute):
        return выражение.attr
    if isinstance(выражение, ast.Call) and isinstance(выражение.func, ast.Attribute):
        return f"{ast.unparse(выражение.func.value)}.{выражение.func.attr}()"
    if isinstance(выражение, ast.Call) and isinstance(выражение.func, ast.Name):
        return f"{выражение.func.id}()"
    if isinstance(выражение, ast.Subscript):
        return ast.unparse(выражение)
    return "<выражение>"


def _имя_оператора(оператор: ast.boolop) -> str:
    return "or" if isinstance(оператор, ast.Or) else "and"
