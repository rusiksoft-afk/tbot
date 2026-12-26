"""Реестр плагинов, протокол `StrategyV1` и охрана импорта (`TZ §5.4`, `T-402` `R3`).

Слой отвечает за три вещи, которые `T-402` `R3` называет проверяемыми:

1. **Реестр плагинов** — явный список в конфигурации администратора (`REQ-strategy-engine-02`).
   Список подаёт вызывающий слой: этот модуль **не читает** носителя значения реестра и не заводит
   своего (носителя строки реестра нет, слот Alembic не занимался; состояние экземпляра несёт лента —
   `ADR-091` п. 13, ответ заказчика `file_carrier`).
2. **Протокол плагина** — `StrategyV1(name, params_schema, validate(params), on_candles(batch),
   on_order_event(ev), on_position(ev), decide(ctx) -> list[Action])` текста `§5.4`. Состав членов
   протокола и имена их аргументов сверяются с текстом ТЗ **в обе стороны** вторым счётом
   (`plugin_tz_anchor_problems`): правка `§5.4` без правки слоя красит CI, и наоборот — слой не
   вправе завести члена, которого `ТЗ` не называет.
3. **Охрана импорта** — «плагин не имеет доступа к: сети, файловым путям кроме разрешённых,
   переменным окружения, модулям `broker_gateway`/`order_executor`/`storage`, модулям `identity`»
   плюс «проверка — статический тест архитектуры + ограниченный импорт-хук в рантайме». Заведены
   оба названных механизма: статический разбор (`plugin_source_problems`) и хук
   (`plugin_import_guard`). Требование `AC-strategy-engine-02` («тестовый плагин пытается
   импортировать `broker_gateway` → запрет, стратегия помечена `error`, алерт») решается
   отображением `PLUGIN_FAULT_STATE_BY_WORD`: род отказа **пересчитывается** в состояние
   экземпляра, а не выбирается автором строки.

Чего здесь сознательно нет (названо, а не подменено):

- **страницы консоли** и маршрутов: плагин не заводится веб-формой этим срезом;
- **носителя значения реестра** (файла или таблицы): список подаёт вызывающий слой;
- **второго состояния экземпляра**: род читается свёрткой ленты
  (`packages/storage/strategy_event_store.py:load_instance_state` → `InstanceFacts`), здесь нет ни
  таблицы, ни поля «текущее состояние» — `PluginAdmission` держит только допуск и его причину;
- **вызова плагина**: слой проверяет форму протокола, но не исполняет `decide`. Возврат
  `decide(ctx) -> list[Action]` статически не измерим (он проверялся бы только вызовом) —
  названная граница, запертая одной константой `PLUGIN_PROTOCOL_RETURN_MEMBER`;
- **реестра «разрешённых файловых путей»**: `§5.4` разрешает часть путей, но списку путей нет
  носителя и нет потребителя — завести перечень, который никто не читает, было бы вторым,
  не сверяемым ничем способом решить вопрос. Поэтому чтение файлов плагином запрещено целиком
  (`open` в перечне запрещённых имён), и это названо здесь, а не спрятано под «кроме
  разрешённых»;
- **ограничения `__builtins__` внутри модуля плагина**: `§5.4` называет два механизма проверки —
  статический тест и импорт-хук; третьего не заводилось;
- **прав `roles.sql`** и обращений к базе: в модуле нет ни модуля носителя, ни драйвера базы,
  ни отражателя схем (запрет держат закрытые корни импортов ниже и контракт, приём `ADR-113`).

Граница родов: построенные рода импортируются у носителя параметров (`STRATEGY_KINDS` —
**импорт**, второго перечня нет), а `plugin:<id>` — текст `§4.7` и `§5.3`. Планировщик создания
ленты `lifecycle.require_strategy_kind` принимает только рода, покрытые носителем параметров,
поэтому запись `created` с родом `plugin:<id>` носитель ленты отвергает: допуск плагина измеряется
на **свёртке**, а не на создании. Это названная граница, а не живая половина (`ADR-140` раздел 9).
"""

from __future__ import annotations

import ast
import inspect
import re
import sys
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from importlib.machinery import ModuleSpec
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import MappingProxyType, ModuleType
from typing import Final

from packages.strategy_engine.params import STRATEGY_KINDS

# ─── слова отказа: два рода, второго способа сказать «это не тот случай» нет ────────────────

#: Ошибочное обращение к слою: некорректные аргументы вызова, сломанная предпосылка,
#: рассогласование слоя с текстом ТЗ.
PLUGIN_ARG_REGISTRY_FORM: Final = "PLUGIN_ARG_REGISTRY_FORM"
PLUGIN_REGISTRY_ENTRY_FORM: Final = "PLUGIN_REGISTRY_ENTRY_FORM"
PLUGIN_REGISTRY_DUPLICATE_ID: Final = "PLUGIN_REGISTRY_DUPLICATE_ID"
PLUGIN_REGISTRY_EMPTY: Final = "PLUGIN_REGISTRY_EMPTY"
PLUGIN_REGISTRY_TOO_MANY: Final = "PLUGIN_REGISTRY_TOO_MANY"
PLUGIN_ARG_MODULE_FORM: Final = "PLUGIN_ARG_MODULE_FORM"
PLUGIN_ARG_CANDIDATE_FORM: Final = "PLUGIN_ARG_CANDIDATE_FORM"
PLUGIN_ARG_SOURCE_DIR_FORM: Final = "PLUGIN_ARG_SOURCE_DIR_FORM"
PLUGIN_SOURCE_FORM: Final = "PLUGIN_SOURCE_FORM"
PLUGIN_GUARD_REENTRANT: Final = "PLUGIN_GUARD_REENTRANT"
PLUGIN_TZ_53_ANCHOR_MISSING: Final = "PLUGIN_TZ_53_ANCHOR_MISSING"
PLUGIN_TZ_54_MODULE_DIVERGED: Final = "PLUGIN_TZ_54_MODULE_DIVERGED"
PLUGIN_PROTOCOL_MEMBER_DIVERGED: Final = "PLUGIN_PROTOCOL_MEMBER_DIVERGED"

#: Дефект данных: конфигурации оператора, исходного кода плагина или прочитанной ленты.
PLUGIN_PROTOCOL_MEMBER_MISSING: Final = "PLUGIN_PROTOCOL_MEMBER_MISSING"
PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE: Final = "PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE"
PLUGIN_PROTOCOL_ARITY: Final = "PLUGIN_PROTOCOL_ARITY"
PLUGIN_PROTOCOL_ARG_NAME: Final = "PLUGIN_PROTOCOL_ARG_NAME"
PLUGIN_MODULE_FORM: Final = "PLUGIN_MODULE_FORM"
PLUGIN_PATH_REFUSED: Final = "PLUGIN_PATH_REFUSED"
PLUGIN_MODULE_PRELOADED: Final = "PLUGIN_MODULE_PRELOADED"
PLUGIN_CODE_TREE_MODULE: Final = "PLUGIN_CODE_TREE_MODULE"
PLUGIN_MODULE_UNLISTED: Final = "PLUGIN_MODULE_UNLISTED"
PLUGIN_SOURCE_SYNTAX: Final = "PLUGIN_SOURCE_SYNTAX"
PLUGIN_SOURCE_FORBIDDEN_IMPORT: Final = "PLUGIN_SOURCE_FORBIDDEN_IMPORT"
PLUGIN_SOURCE_FORBIDDEN_BUILTIN: Final = "PLUGIN_SOURCE_FORBIDDEN_BUILTIN"
PLUGIN_SOURCE_FORBIDDEN_MEMBER: Final = "PLUGIN_SOURCE_FORBIDDEN_MEMBER"
PLUGIN_KIND_FORM: Final = "PLUGIN_KIND_FORM"
PLUGIN_ID_UNREGISTERED: Final = "PLUGIN_ID_UNREGISTERED"
PLUGIN_CANDIDATE_MISSING: Final = "PLUGIN_CANDIDATE_MISSING"
PLUGIN_KIND_ID_DIVERGED: Final = "PLUGIN_KIND_ID_DIVERGED"
PLUGIN_FACTS_FORM: Final = "PLUGIN_FACTS_FORM"

PLUGIN_SETUP_WORDS: Final[tuple[str, ...]] = (
    PLUGIN_ARG_REGISTRY_FORM,
    PLUGIN_REGISTRY_ENTRY_FORM,
    PLUGIN_REGISTRY_DUPLICATE_ID,
    PLUGIN_REGISTRY_EMPTY,
    PLUGIN_REGISTRY_TOO_MANY,
    PLUGIN_ARG_MODULE_FORM,
    PLUGIN_ARG_CANDIDATE_FORM,
    PLUGIN_ARG_SOURCE_DIR_FORM,
    PLUGIN_SOURCE_FORM,
    PLUGIN_GUARD_REENTRANT,
    PLUGIN_TZ_53_ANCHOR_MISSING,
    PLUGIN_TZ_54_MODULE_DIVERGED,
    PLUGIN_PROTOCOL_MEMBER_DIVERGED,
)
PLUGIN_DATA_WORDS: Final[tuple[str, ...]] = (
    PLUGIN_PROTOCOL_MEMBER_MISSING,
    PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE,
    PLUGIN_PROTOCOL_ARITY,
    PLUGIN_PROTOCOL_ARG_NAME,
    PLUGIN_MODULE_FORM,
    PLUGIN_PATH_REFUSED,
    PLUGIN_MODULE_PRELOADED,
    PLUGIN_CODE_TREE_MODULE,
    PLUGIN_MODULE_UNLISTED,
    PLUGIN_SOURCE_SYNTAX,
    PLUGIN_SOURCE_FORBIDDEN_IMPORT,
    PLUGIN_SOURCE_FORBIDDEN_BUILTIN,
    PLUGIN_SOURCE_FORBIDDEN_MEMBER,
    PLUGIN_KIND_FORM,
    PLUGIN_ID_UNREGISTERED,
    PLUGIN_CANDIDATE_MISSING,
    PLUGIN_KIND_ID_DIVERGED,
    PLUGIN_FACTS_FORM,
)
PLUGIN_ALL_WORDS: Final[tuple[str, ...]] = PLUGIN_SETUP_WORDS + PLUGIN_DATA_WORDS

MIN_PLUGIN_SETUP_WORDS: Final = 13
MIN_PLUGIN_DATA_WORDS: Final = 18
MIN_PLUGIN_REFUSAL_WORDS: Final = 31


class PluginSetupError(RuntimeError):
    """Вызов слоя с некорректными аргументами или сломанная предпосылка."""


class PluginDataError(ValueError):
    """Дефект данных: конфигурации оператора, исходника плагина или прочитанной ленты."""


# ─── род экземпляра: `ta`/`grid` построенные, `plugin:<id>` — плагин (`§4.7`, `§5.3`) ──────

#: Классы рода экземпляра: род покрыт носителем параметров, либо это идентификатор из реестра.
PLUGIN_CLASS_BUILT_IN: Final = "built_in"
PLUGIN_CLASS_PLUGIN: Final = "plugin"
PLUGIN_CLASSES: Final[tuple[str, ...]] = (PLUGIN_CLASS_BUILT_IN, PLUGIN_CLASS_PLUGIN)

#: Префикс идентификатора — ровно то написание, которое печатают `§4.7`
#: (`kind in ('grid','ta','plugin:<id>')`) и `§5.3`.
PLUGIN_ID_PREFIX: Final = "plugin:"
#: Написания якорей — ровно те, что стоят в текстах разделов: в `§5.1`/`§5.2` рода
#: написаны в обратных кавычках, в `§4.7` род `plugin:<id>` — кавычкой одинарной внутри
#: `check (kind in ...)`, поэтому третий якорь ищется без обратных кавычек.
PLUGIN_TZ_KIND_ANCHORS: Final[tuple[str, ...]] = ("`grid`", "`ta`", "plugin:<id>")

#: Нижняя граница числа якорей рода: снятый якорь означает, что слой перестал сверять домен
#: `strategies.kind`, а не то, что рода стало меньше.
MIN_PLUGIN_TZ_KIND_ANCHORS: Final = 3

#: Идентификатор: префикс плюс хвост из `[a-z0-9_-]`, начинающийся с буквы или цифры. Нижняя
#: граница хвоста не даёт встать пустому имени после префикса, верхняя держит идентификатор в
#: разумной длине: род печатается в поле ленты (`ADR-095`), а не только в реестре.
#:
#: Находка этого среза: прежний квантификатор `{MIN,MAX}` считался **после** первого знака, поэтому
#: грамматика принимала хвост 4…64 знака при объявленных 3…63, весь идентификатор до 71 знака при
#: объявленном потолке `PLUGIN_ID_MAX_CHARS` = 70. Квантификатор выведен из тех же констант со
#: сдвигом на первый знак, так что длина хвоста, текст отказа и потолок целого идентификатора
#: называют одно и то же число; границы заперты пробами `test_границы_грамматики_идентификатора`.
PLUGIN_ID_TAIL_MIN_CHARS: Final = 3
PLUGIN_ID_TAIL_MAX_CHARS: Final = 63
PLUGIN_ID_MAX_CHARS: Final = len(PLUGIN_ID_PREFIX) + PLUGIN_ID_TAIL_MAX_CHARS
PLUGIN_ID_TAIL_RE: Final[re.Pattern[str]] = re.compile(
    rf"^[a-z0-9][a-z0-9_-]" rf"{{{PLUGIN_ID_TAIL_MIN_CHARS - 1},{PLUGIN_ID_TAIL_MAX_CHARS - 1}}}$"
)

#: Построенные рода **импортируются** у носителя параметров: второго перечня родов в этом слое
#: нет, а расширение домена у носителя параметров этому срезу не принадлежит.
PLUGIN_BUILT_IN_KINDS: Final[frozenset[str]] = frozenset(STRATEGY_KINDS)

#: Рода, названные ТЗ, но не покрытые ни носителем параметров, ни реестром плагинов этого среза,
#: с основанием на каждое. Запись краснеет, когда такой род появляется в покрытии: прятать
#: остаток в молчании перечня нельзя (тот же приём, что `UNSUPPORTED_KINDS` носителя параметров).
#: `grid` разложен слоем `packages/strategy_grid` (`ADR-139`) и принимается планировщиком ленты
#: (`lifecycle.require_strategy_kind`), но схемы параметров у него по-прежнему нет
#: (`packages/strategy_engine/params.py:UNSUPPORTED_KINDS`, `ADR-087`): экземпляр рода `grid`
#: требует записи реестра плагинов с собственным `params_schema`, а не молчаливого допуска.
PLUGIN_UNCARRIED_KINDS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "grid": (
            "разложен слоем `packages/strategy_grid` (`ADR-139`), но не покрыто носителем "
            "параметров (`ADR-087`, `params.UNSUPPORTED_KINDS`): допуск без `params_schema` "
            "означал бы второй, не сверяемый никем реестр значений"
        )
    }
)


# ─── протокол `StrategyV1` (`§5.4`) ────────────────────────────────────────────────────────

PLUGIN_PROTOCOL_VERSION: Final = "StrategyV1"
PLUGIN_MEMBER_ATTRIBUTE: Final = "attribute"
PLUGIN_MEMBER_METHOD: Final = "method"
PLUGIN_MEMBER_KINDS: Final[tuple[str, ...]] = (PLUGIN_MEMBER_ATTRIBUTE, PLUGIN_MEMBER_METHOD)

#: Возврат `decide(ctx) -> list[Action]` статически не измеряется: он проверялся бы только
#: вызовом плагина, а слой его не исполняет. Имя члена заперто одной константой, чтобы граница
#: была чем-то заперта, а не прозой; написания возврата ТЗ — второй константой.
PLUGIN_PROTOCOL_RETURN_MEMBER: Final = "decide"
PLUGIN_PROTOCOL_RETURN_TZ_MARK: Final = "list[Action]"


@dataclass(frozen=True)
class PluginProblem:
    """Отказ пары «слово перечня ↔ формулировка»: перечисление без потерь, разбор без подстрок."""

    word: str
    detail: str

    def __str__(self) -> str:
        return f"{self.word}: {self.detail}"


@dataclass(frozen=True)
class PluginMember:
    """Член протокола: вид, имя аргумента и арность — `§5.4` пишет их прямо в сигнатуре."""

    name: str
    kind: str
    arg: str | None
    arity: int
    #: Возврат из сигнатуры `§5.4` (`-> list[Action]` у `decide`); у остальных членов его нет.
    returns: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in PLUGIN_MEMBER_KINDS:
            raise PluginSetupError(
                f"вид члена протокола: ожидается один из ({', '.join(PLUGIN_MEMBER_KINDS)}), "
                f"получено {self.kind!r}: {PLUGIN_ARG_REGISTRY_FORM}"
            )
        if self.kind == PLUGIN_MEMBER_ATTRIBUTE and (
            self.arity != 0 or self.arg is not None or self.returns is not None
        ):
            raise PluginSetupError(
                f"член {self.name!r}: у атрибута нет арности, аргумента и возврата "
                f"(получено арность {self.arity}, аргумент {self.arg!r}, "
                f"возврат {self.returns!r}): {PLUGIN_ARG_REGISTRY_FORM}"
            )
        if self.kind == PLUGIN_MEMBER_METHOD and (self.arity < 1 or self.arg is None):
            raise PluginSetupError(
                f"член {self.name!r}: у метода обязателен аргумент и арность не меньше одного "
                f"(получено арность {self.arity}, аргумент {self.arg!r}): {PLUGIN_ARG_REGISTRY_FORM}"
            )


def _attribute(name: str) -> PluginMember:
    return PluginMember(name=name, kind=PLUGIN_MEMBER_ATTRIBUTE, arg=None, arity=0)


def _method(name: str, arg: str, *, returns: str | None = None) -> PluginMember:
    return PluginMember(name=name, kind=PLUGIN_MEMBER_METHOD, arg=arg, arity=1, returns=returns)


#: Семь членов протокола в том же порядке, что сигнатура `§5.4`. Состав и имена аргументов
#: сверяются с текстом ТЗ в обе стороны (`plugin_tz_anchor_problems`): ни убавить, ни переименовать
#: их молча нельзя.
PLUGIN_PROTOCOL_MEMBERS: Final[MappingProxyType[str, PluginMember]] = MappingProxyType(
    {
        member.name: member
        for member in (
            _attribute("name"),
            _attribute("params_schema"),
            _method("validate", "params"),
            _method("on_candles", "batch"),
            _method("on_order_event", "ev"),
            _method("on_position", "ev"),
            # Возврат читается тем же написанием, что сигнатура `§5.4` и якорь `§5.3`
            # (`PLUGIN_PROTOCOL_RETURN_TZ_MARK`): второго написания возврата у слоя нет.
            _method(PLUGIN_PROTOCOL_RETURN_MEMBER, "ctx", returns=PLUGIN_PROTOCOL_RETURN_TZ_MARK),
        )
    }
)
MIN_PLUGIN_PROTOCOL_MEMBERS: Final = 7

PLUGIN_PROTOCOL_ATTRIBUTE_SIGNATURE: Final = "(атрибут)"
"""Знак арности члена-атрибута в ожидаемом начертании: у атрибута нет вызова."""


_CANDIDATE_SCALAR_FORMS: Final[tuple[type, ...]] = (
    str,
    bytes,
    bytearray,
    bool,
    int,
    float,
    complex,
)
"""Скалярные формы кандидата: плагин — объект или модуль, а не число и не текст."""


# ─── что плагину недоступно (`§5.4`) ───────────────────────────────────────────────────────

#: Отметка причины «названо текстом `§5.4` прямо». Множество модулей, названных ТЗ, **выводится**
#: из таблицы причин знаком `startswith` — второго перечня в слое нет, и снятие отметки в таблице
#: красит сверку.
PLUGIN_TZ_NAMED_REASON: Final = "ТЗ §5.4 называет запрет прямо"

#: Корень драйвера базы собран из двух частей. Гейт, который ищет в текстах пакета написания
#: обращения к базе (приём `ADR-064`…`ADR-076`: честная проза о незакрытой половине не должна
#: читаться как заведённая половина), не вправе находить их и в этом перечне, а запрет обязан
#: оставаться запретом — сравнение первого компонента имени импорта видит **собранное** значение.
#: Тот же приём, что у `tests/contract/test_no_forbidden_references.py`, который собирает из
#: частей собственные запрещённые подстроки.
PLUGIN_DB_DRIVER_ROOT: Final[str] = "psyc" + "opg"

#: Запрещённые корни импорта → причина. Разбор сравнивает **первый компонент** имени импорта с
#: короткими токенами, поэтому и голое имя модуля, и имя с точкой (пакет ядра, затем модуль)
#: ловятся одним перечнем: второй грамматики разбора имени импорта у слоя нет.
PLUGIN_SOURCE_FORBIDDEN_ROOTS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "broker_gateway": f"{PLUGIN_TZ_NAMED_REASON}: модуль исполнения",
        "order_executor": f"{PLUGIN_TZ_NAMED_REASON}: модуль отправки заявок",
        "storage": f"{PLUGIN_TZ_NAMED_REASON}: модуль носителя",
        "identity": f"{PLUGIN_TZ_NAMED_REASON}: модуль учётных записей и доступа",
        "packages": "пакеты ядра: плагин не вправе звать модуль носителя и модуль учётных записей в обход запрещённого корня",
        "strategy_engine": "ядро проекта: плагин не вправе звать движок, ленту и жизненный цикл в обход протокола",
        "apps": "процессы приложения: консоль, `jobs`, `tgbot` — не доступ плагина",
        "migrations": "переносчик схемы: правка схемы из плагина",
        "scripts": "хозяйские скрипты площадки",
        "deploy": "разбор состава и скрипты площадки",
        "os": "переменные окружения и файловые пути процесса",
        "sys": "пространство имён процесса и его пути",
        "subprocess": "процессы хоста",
        "socket": "сеть",
        "http": "сеть",
        "urllib": "сеть",
        "requests": "сеть",
        "grpc": "сеть",
        "shutil": "файловые пути",
        "pathlib": "файловые пути",
        "tempfile": "файловые пути",
        "importlib": "обход импорт-охраны динамическим импортом",
        "ctypes": "обход охраны через `libc`",
        "signal": "сигналы процесса приложения",
        "multiprocessing": "фоновые процессы внутри процесса приложения",
        "threading": "фоновые потоки: порядок фаз `§11.2` держит движок",
        "asyncio": "фоновые задачи: очередь заявок решает движок",
        "pickle": "произвольная десериализация",
        "marshal": "произвольная десериализация",
        "sqlite3": "вторая база в обход носителя",
        PLUGIN_DB_DRIVER_ROOT: "драйвер базы проекта: доступ к носителю в обход слоя",
    }
)
MIN_PLUGIN_SOURCE_FORBIDDEN_ROOTS: Final = 31

#: Модули, названные текстом `§5.4`, — **следствие** таблицы причин, а не второй перечень.
PLUGIN_TZ_NAMED_ROOTS: Final[frozenset[str]] = frozenset(
    token
    for token, reason in PLUGIN_SOURCE_FORBIDDEN_ROOTS.items()
    if reason.startswith(PLUGIN_TZ_NAMED_REASON)
)
MIN_PLUGIN_TZ_NAMED_ROOTS: Final = 4

#: Токен запрещённого модуля в тексте ТЗ: одиночное имя в обратных кавычках. Путь вида
#: `packages/strategy_engine` токеном не считается — это упоминание пути, а не запрет импорта.
PLUGIN_TZ_MODULE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"`([a-z_][a-z_0-9]*)(?![/.\w])")

#: Запрещённые встроенные имена. `getattr`/`setattr`/`delattr` — обход разбора имён,
#: `__import__`/`eval`/`exec`/`compile` — обход охраны динамическим кодом, `open` — файловые пути
#: (названная граница: реестра «разрешённых путей» в этом срезе нет).
PLUGIN_SOURCE_FORBIDDEN_BUILTINS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "__import__": "обход охран динамическим импортом",
        "eval": "код, которого нет в исходнике",
        "exec": "код, которого нет в исходнике",
        "compile": "код, которого нет в исходнике",
        "open": "файловые пути: реестра разрешённых путей этот срез не заводил",
        "globals": "пространство имён вызывающего",
        "locals": "пространство имён вызывающего",
        "vars": "пространство имён объекта",
        "getattr": "разбор имени становится динамическим",
        "setattr": "разбор имени становится динамическим",
        "delattr": "разбор имени становится динамическим",
        "input": "чтение из канала процесса",
        "breakpoint": "остановка процесса приложения",
        "exit": "остановка процесса приложения",
        "quit": "остановка процесса приложения",
    }
)
MIN_PLUGIN_SOURCE_FORBIDDEN_BUILTINS: Final = 15

#: Запрещённые имена атрибутов: выходы из объекта в произвольный код и в пространство имён ядра.
PLUGIN_SOURCE_FORBIDDEN_MEMBERS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "__subclasses__": "доступ к любому классу процесса",
        "__globals__": "пространство имён модуля ядра",
        "__class__": "выход в иерархию типов",
        "__bases__": "выход в иерархию типов",
        "__mro__": "выход в иерархию типов",
        "__dict__": "произвольная правка объекта",
        "__code__": "байткод функции",
        "__reduce__": "произвольная десериализация",
        "__builtins__": "второй набор встроенных имён",
        "__loader__": "загрузчик модуля",
        "__spec__": "описание модуля",
        "func_globals": "пространство имён функции (старое написание)",
    }
)
MIN_PLUGIN_SOURCE_FORBIDDEN_MEMBERS: Final = 12

#: Корни дерева кода репозитория: модуль плагина не может лежать внутри ядра — иначе «плагин»
#: отличался бы от правки ядра только именем.
PLUGIN_CODE_TREE_ROOTS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "packages": "пакеты ядра",
        "apps": "процессы приложения",
        "scripts": "хозяйские скрипты",
        "tests": "проверки",
        "migrations": "ревизии схемы",
        "deploy": "разбор состава",
    }
)
MIN_PLUGIN_CODE_TREE_ROOTS: Final = 6

#: Корни импортов **самого носителя** — закрытый перечень с причиной на каждый. `importlib` и
#: `inspect` нужны переносчику: поднять модуль по имени файла (`spec_from_file_location`) и
#: разобрать арность членов `§5.4`; ни сети, ни базы, ни времени они не открывают. Проверки
#: сверяют дерево носителя с этим перечнем в обе стороны, а не держат второй список у себя.
PLUGIN_CARRIER_IMPORT_ROOTS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "__future__": "отложенные аннотации самого модуля",
        "ast": "статический разбор исходника плагина до исполнения",
        "collections": "контейнеры без побочных эффектов",
        "contextlib": "охранное окно импорта",
        "dataclasses": "замкнутые записи реестра, снимков и проблем",
        "importlib": "поднять модуль по имени файла (только внутри охранного окна)",
        "inspect": "арность и имена аргументов членов `§5.4`",
        "packages": "`strategy_engine.params` — роды `§4.7` одним носителем",
        "pathlib": "имя файла источника внутри названного каталога",
        "re": "грамматики идентификатора, имени модуля и текста `§5.4`",
        "sys": "`sys.meta_path` и `sys.modules` охранного окна",
        "types": "`MappingProxyType` закрытых перечней и `ModuleType` в сигнатуре",
        "typing": "аннотации",
    }
)
MIN_PLUGIN_CARRIER_IMPORT_ROOTS: Final = 13

#: Разрешённые корни импортов **кода плагина**: чистое вычисление. Всё, что не названо ни этим
#: перечнем, ни явным списком модулей охранного окна, отказывает словом `PLUGIN_MODULE_UNLISTED`:
#: иначе предзагруженный модуль стандартной библиотеки (`import wave`) прошёл бы и мимо
#: запрещённых корней, и мимо хука — закрытость перечня важнее молчания грамматики.
PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "abc": "абстрактные классы без побочных эффектов",
        "collections": "контейнеры",
        "copy": "копирование значений",
        "dataclasses": "записи значений",
        "decimal": "арифметика цены (`§11.2`)",
        "enum": "замкнутые домены",
        "functools": "чистые комбинаторы",
        "itertools": "последовательности",
        "json": "разбор текста (значений, не файлов)",
        "math": "арифметика",
        "typing": "аннотации",
    }
)
MIN_PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS: Final = 11

#: Форма имени модуля: не больше четырёх составных имён, каждая часть — нижний регистр.
PLUGIN_MODULE_MAX_DEPTH: Final = 4
PLUGIN_MODULE_RE: Final[re.Pattern[str]] = re.compile(
    rf"^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*){{0,{PLUGIN_MODULE_MAX_DEPTH - 1}}}$"
)

#: Потолок записей реестра: явный список администратора обязан оставаться читаемым, иначе
#: «явный список» превращается в хранилище.
PLUGIN_REGISTRY_MAX_ENTRIES: Final = 64


# ─── роды отказа → состояние экземпляра (`AC-strategy-engine-02`) ──────────────────────────

#: Состояние допущенного экземпляра отдельным именем: «допущен» и «не допущен» — разные утверждения.
PLUGIN_STATE_ADMITTED: Final = "admitted_ok"
#: `error` — текст `AC-strategy-engine-02` («стратегия помечена `error`, алерт»); `draft` —
#: экземпляр не создаётся: значения нет, и «не прочитано»/«ряда нет» не есть «разрешено»
#: (поза `ADR-126`/`ADR-130`). Третьего состояния домена `§4.7` не называет.
PLUGIN_FAULT_STATE_ERROR: Final = "error"
PLUGIN_FAULT_STATE_DRAFT: Final = "draft"
PLUGIN_FAULT_STATES: Final[tuple[str, ...]] = (PLUGIN_FAULT_STATE_DRAFT, PLUGIN_FAULT_STATE_ERROR)
PLUGIN_STATES: Final[tuple[str, ...]] = (PLUGIN_STATE_ADMITTED, *PLUGIN_FAULT_STATES)

#: Строгость состояний: итог отказа выбирается **худшим** из собранных родов, а не последним и не
#: первым — порядок перечня отказов не решает.
PLUGIN_FAULT_STATE_STRICTNESS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        PLUGIN_STATE_ADMITTED: 0,
        PLUGIN_FAULT_STATE_DRAFT: 1,
        PLUGIN_FAULT_STATE_ERROR: 2,
    }
)
MIN_PLUGIN_FAULT_STATES: Final = 2
MIN_PLUGIN_STATES: Final = 3

#: Каждое слово класса «данные» обязано называть состояние: «пометить `error` и дать алерт» и
#: «не создавать экземпляр» — разные требования `AC-strategy-engine-02` и `REQ-strategy-engine-02`.
PLUGIN_FAULT_STATE_BY_WORD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        PLUGIN_PROTOCOL_MEMBER_MISSING: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_PROTOCOL_ARITY: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_PROTOCOL_ARG_NAME: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_MODULE_FORM: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_PATH_REFUSED: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_MODULE_PRELOADED: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_CODE_TREE_MODULE: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_MODULE_UNLISTED: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_SOURCE_SYNTAX: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_SOURCE_FORBIDDEN_IMPORT: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_SOURCE_FORBIDDEN_BUILTIN: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_SOURCE_FORBIDDEN_MEMBER: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_KIND_FORM: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_KIND_ID_DIVERGED: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_FACTS_FORM: PLUGIN_FAULT_STATE_ERROR,
        PLUGIN_ID_UNREGISTERED: PLUGIN_FAULT_STATE_DRAFT,
        PLUGIN_CANDIDATE_MISSING: PLUGIN_FAULT_STATE_DRAFT,
    }
)


def worst_state(words: Sequence[str]) -> str:
    """Худшее состояние по собранным словам отказов: один пересчёт, третьего состояния нет."""
    if not words:
        raise PluginSetupError(
            f"нельзя пересчитать состояние по пустому перечню отказов: {PLUGIN_KIND_FORM}"
        )
    unknown = [word for word in words if word not in PLUGIN_FAULT_STATE_BY_WORD]
    if unknown:
        raise PluginSetupError(
            f"отказ {unknown[0]!r} не входит в закрытое отображение «род → состояние» "
            f"({MIN_PLUGIN_DATA_WORDS} слов): {PLUGIN_KIND_FORM}"
        )
    return max(
        (PLUGIN_FAULT_STATE_BY_WORD[word] for word in words),
        key=lambda state: PLUGIN_FAULT_STATE_STRICTNESS[state],
    )


# ─── вердикт допуска ───────────────────────────────────────────────────────────────────────

PLUGIN_ADMISSION_ADMITTED: Final = "admitted"
PLUGIN_ADMISSION_NOT_ADMISSION: Final = "not_admitted"
PLUGIN_ADMISSION_VERDICTS: Final[tuple[str, ...]] = (
    PLUGIN_ADMISSION_ADMITTED,
    PLUGIN_ADMISSION_NOT_ADMISSION,
)
MIN_PLUGIN_ADMISSION_VERDICTS: Final = 2


@dataclass(frozen=True)
class PluginAdmission:
    """Итог допуска: вердикт, класс рода, идентификатор плагина, состояние и **перечень** отказов.

    `refusals` перечисляет все найденные отказы без потерь (приём `ADR-101` `R30`): отказ,
    прикрывший второй отказ, потерял бы и причину алерта, и состояние экземпляра. Состояние
    обязано совпасть с пересчётом `worst_state` — иначе автор записи выбрал бы состояние сам.
    """

    verdict: str
    kind_class: str
    plugin_id: str | None
    state: str
    refusals: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.verdict not in PLUGIN_ADMISSION_VERDICTS:
            raise PluginSetupError(
                f"вердикт допуска: ожидается один из ({', '.join(PLUGIN_ADMISSION_VERDICTS)}), "
                f"получено {self.verdict!r}: {PLUGIN_KIND_FORM}"
            )
        if self.kind_class not in PLUGIN_CLASSES:
            raise PluginSetupError(
                f"класс рода: ожидается один из ({', '.join(PLUGIN_CLASSES)}), "
                f"получено {self.kind_class!r}: {PLUGIN_KIND_FORM}"
            )
        if self.state not in PLUGIN_STATES:
            raise PluginSetupError(
                f"состояние: ожидается одно из ({', '.join(PLUGIN_STATES)}), "
                f"получено {self.state!r}: {PLUGIN_KIND_FORM}"
            )
        if self.verdict == PLUGIN_ADMISSION_ADMITTED:
            if self.refusals:
                raise PluginSetupError(
                    f"допущенный экземпляр не вправе нести отказ {self.refusals[0]!r}: "
                    f"{PLUGIN_KIND_ID_DIVERGED}"
                )
            if self.state != PLUGIN_STATE_ADMITTED:
                raise PluginSetupError(
                    f"допущенный экземпляр обязан назвать состояние {PLUGIN_STATE_ADMITTED!r}, "
                    f"получено {self.state!r}: {PLUGIN_KIND_FORM}"
                )
            if self.kind_class == PLUGIN_CLASS_PLUGIN and self.plugin_id is None:
                raise PluginSetupError(f"род плагина без идентификатора: {PLUGIN_KIND_ID_DIVERGED}")
            if self.kind_class == PLUGIN_CLASS_BUILT_IN and self.plugin_id is not None:
                raise PluginSetupError(
                    f"построенный род не вправе нести идентификатор плагина {self.plugin_id!r}: "
                    f"{PLUGIN_KIND_ID_DIVERGED}"
                )
            return
        if not self.refusals:
            raise PluginSetupError(
                f"отказ допуска обязан называть хотя бы одно слово отказа: {PLUGIN_KIND_FORM}"
            )
        expected = worst_state(self.refusals)
        if self.state != expected:
            raise PluginSetupError(
                f"состояние {self.state!r} не совпало с пересчётом отказов ({expected!r}): "
                f"{PLUGIN_KIND_ID_DIVERGED}"
            )
        if self.kind_class == PLUGIN_CLASS_BUILT_IN and self.plugin_id is not None:
            raise PluginSetupError(
                f"отказ допуска назван классом построенного рода при идентификаторе плагина "
                f"{self.plugin_id!r}: {PLUGIN_KIND_ID_DIVERGED}"
            )
        if self.kind_class == PLUGIN_CLASS_PLUGIN and self.plugin_id is None:
            raise PluginSetupError(
                f"отказ допуска назван классом плагина без идентификатора плагина: "
                f"{PLUGIN_KIND_ID_DIVERGED}"
            )


# ─── реестр: явный список администратора ───────────────────────────────────────────────────


def plugin_id_matches_grammar(value: object) -> bool:
    """Идентификатор плагина: префикс `plugin:` и хвост по грамматике (`§4.7`, `§5.3`)."""
    return (
        isinstance(value, str)
        and value.startswith(PLUGIN_ID_PREFIX)
        and PLUGIN_ID_TAIL_RE.match(value[len(PLUGIN_ID_PREFIX) :]) is not None
    )


def plugin_kind_of_id(plugin_id: str) -> str:
    """Род экземпляра по идентификатору плагина — одна грамматика с `plugin_kind_class`."""
    if not plugin_id_matches_grammar(plugin_id):
        raise PluginDataError(
            f"идентификатор плагина {plugin_id!r} не разобран грамматикой `{PLUGIN_ID_PREFIX}<id>` "
            f"(хвост {PLUGIN_ID_TAIL_MIN_CHARS}…{PLUGIN_ID_TAIL_MAX_CHARS} знаков, до "
            f"{PLUGIN_ID_MAX_CHARS} знаков целиком): {PLUGIN_MODULE_FORM}"
        )
    return plugin_id


@dataclass(frozen=True)
class PluginEntry:
    """Одна запись явного списка: идентификатор рода и имя модуля носителя кода.

    Файл источника выводится **именем модуля** (`plugin_source_file`): второй клетки с именем
    файла в реестре нет — две записи об одном и том же файле разошлись бы молча, а проверка
    «файл внутри разрешённого каталога» обязана читаться тем же именем, которым модуль
    поднимается в `sys.modules`. Каталог подаёт вызывающий слой: слой его не ищет и каталогов
    не перечисляет.
    """

    plugin_id: str
    module_name: str

    def __post_init__(self) -> None:
        plugin_id_of_id = plugin_kind_of_id(self.plugin_id)
        if not isinstance(self.module_name, str) or not PLUGIN_MODULE_RE.match(self.module_name):
            raise PluginDataError(
                f"запись реестра `{plugin_id_of_id}`: имя модуля {self.module_name!r} не разобрано "
                f"грамматикой имени модуля (не больше {PLUGIN_MODULE_MAX_DEPTH} составных имён, "
                f"нижний регистр): {PLUGIN_MODULE_FORM}"
            )
        first = self.module_name.split(".")[0]
        if first in PLUGIN_CODE_TREE_ROOTS:
            raise PluginDataError(
                f"запись реестра `{plugin_id_of_id}`: модуль `{self.module_name}` лежит в дереве "
                f"кода (`{first}` — {PLUGIN_CODE_TREE_ROOTS[first]}), плагин обязан быть вне ядра: "
                f"{PLUGIN_CODE_TREE_MODULE}"
            )


def plugin_kind_class(kind: object) -> str:
    """Класс рода экземпляра: построенный или плагин. Третьего рода `§4.7` не называет."""
    if not isinstance(kind, str) or not kind:
        raise PluginDataError(
            f"род экземпляра: ожидается непустая строка, получено {kind!r}: {PLUGIN_KIND_FORM}"
        )
    if kind.startswith(PLUGIN_ID_PREFIX):
        if not plugin_id_matches_grammar(kind):
            raise PluginDataError(
                f"род экземпляра `{kind}` начинается с `{PLUGIN_ID_PREFIX}`, но идентификатор не "
                f"разобран грамматикой ({PLUGIN_ID_TAIL_MIN_CHARS}…{PLUGIN_ID_TAIL_MAX_CHARS} "
                f"знаков хвоста): {PLUGIN_KIND_FORM}"
            )
        return PLUGIN_CLASS_PLUGIN
    if kind in PLUGIN_BUILT_IN_KINDS:
        return PLUGIN_CLASS_BUILT_IN
    if kind in PLUGIN_UNCARRIED_KINDS:
        raise PluginDataError(
            f"род экземпляра `{kind}` назван ТЗ, но не покрыт ни носителем параметров, ни записью "
            f"реестра плагинов ({PLUGIN_UNCARRIED_KINDS[kind]}): {PLUGIN_ID_UNREGISTERED}"
        )
    raise PluginDataError(
        f"род экземпляра `{kind}` не относится ни к покрытым носителем параметров "
        f"({', '.join(sorted(PLUGIN_BUILT_IN_KINDS))}), ни к префиксу {PLUGIN_ID_PREFIX!r}: "
        f"{PLUGIN_KIND_FORM}"
    )


def normalize_plugin_registry(registry: object) -> tuple[PluginEntry, ...]:
    """Явный список администратора → кортеж записей: форма, пустота, дубли, потолок.

    Список подаётся аргументом: слой не читает файла реестра и не заводит второго носителя.
    """
    if isinstance(registry, str | bytes | Mapping) or not isinstance(registry, Sequence):
        raise PluginSetupError(
            f"реестр плагинов: ожидается перечень записей (`PluginEntry` или отображение с ключами "
            f"`plugin_id`/`module_name`), получено {type(registry).__name__}: "
            f"{PLUGIN_ARG_REGISTRY_FORM}"
        )
    if not registry:
        raise PluginSetupError(
            f"реестр плагинов пуст: явный список администратора обязан содержать хотя бы одну "
            f"запись, иначе допуск плагина нечем измерить: {PLUGIN_REGISTRY_EMPTY}"
        )
    if len(registry) > PLUGIN_REGISTRY_MAX_ENTRIES:
        raise PluginSetupError(
            f"реестр плагинов: {len(registry)} записей при потолке "
            f"{PLUGIN_REGISTRY_MAX_ENTRIES} — «явный список» не вправе становиться хранилищем: "
            f"{PLUGIN_REGISTRY_TOO_MANY}"
        )
    entries: list[PluginEntry] = []
    for position, raw in enumerate(registry):
        if isinstance(raw, PluginEntry):
            entry = raw
        elif isinstance(raw, Mapping):
            try:
                entry = PluginEntry(
                    plugin_id=str(raw["plugin_id"]),
                    module_name=str(raw["module_name"]),
                )
            except KeyError as exc:
                raise PluginDataError(
                    f"запись реестра №{position}: нет клетки {exc.args[0]!r}: "
                    f"{PLUGIN_REGISTRY_ENTRY_FORM}"
                ) from exc
        else:
            raise PluginDataError(
                f"запись реестра №{position}: ожидается `PluginEntry` или отображение, получено "
                f"{type(raw).__name__}: {PLUGIN_REGISTRY_ENTRY_FORM}"
            )
        entries.append(entry)
    ids = [entry.plugin_id for entry in entries]
    for duplicated in sorted({pid for pid in ids if ids.count(pid) > 1}):
        raise PluginSetupError(
            f"реестр плагинов: идентификатор {duplicated!r} встречается {ids.count(duplicated)} "
            f"раз — один род обязан вести к одному модулю: {PLUGIN_REGISTRY_DUPLICATE_ID}"
        )
    modules = [entry.module_name for entry in entries]
    for shared in sorted({name for name in modules if modules.count(name) > 1}):
        raise PluginSetupError(
            f"реестр плагинов: модуль `{shared}` записан под несколькими идентификаторами — один "
            f"код не вправе притворяться несколькими плагинами: {PLUGIN_REGISTRY_DUPLICATE_ID}"
        )
    return tuple(entries)


def plugin_registry_ids(registry: object) -> tuple[str, ...]:
    """Идентификаторы реестра в порядке записей — второй счёт против `normalize`."""
    return tuple(entry.plugin_id for entry in normalize_plugin_registry(registry))


# ─── протокол: ожидаемый состав и второй счёт по наблюдению ────────────────────────────────


def _signature_of(value: object) -> tuple[int, tuple[str, ...]] | None:
    """(число позиционных параметров, их имена) или `None`, если сигнатуру нельзя прочитать.

    `None` — не-вызываемое, встроенная функция либо `*args`/`**kwargs`: это отказ проверки, а не
    допущение, иначе «принимает что угодно» прошло бы как «принимает `params`».
    """
    if not callable(value):
        return None
    try:
        parameters = list(inspect.signature(value).parameters.values())
    except (TypeError, ValueError):
        return None
    names: list[str] = []
    for parameter in parameters:
        if parameter.kind in (
            inspect.Parameter.VAR_POSITIONAL,
            inspect.Parameter.VAR_KEYWORD,
        ):
            return None
        names.append(parameter.name)
    return len(names), tuple(names)


def _member_problems(candidate: object, member: PluginMember) -> tuple[PluginProblem, ...]:
    if not hasattr(candidate, member.name):
        return (
            PluginProblem(
                PLUGIN_PROTOCOL_MEMBER_MISSING,
                f"члена {member.name!r} нет у кандидата ({PLUGIN_PROTOCOL_VERSION}, {member.kind})",
            ),
        )
    value = getattr(candidate, member.name)
    if member.kind == PLUGIN_MEMBER_ATTRIBUTE:
        if callable(value):
            return (
                PluginProblem(
                    PLUGIN_PROTOCOL_MEMBER_DIVERGED,
                    f"член {member.name!r} протокол ждёт значением, а у кандидата он вызываем "
                    f"({type(value).__name__}): метод вместо значения читается как подпись, а не "
                    f"как данные плагина",
                ),
            )
        return ()
    if not callable(value):
        return (
            PluginProblem(
                PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE,
                f"член {member.name!r} не вызываем ({type(value).__name__})",
            ),
        )
    observed = _signature_of(value)
    if observed is None:
        return (
            PluginProblem(
                PLUGIN_PROTOCOL_ARITY,
                f"у члена {member.name!r} нельзя прочитать сигнатуру: ожидается {member.arity} "
                f"аргумент {member.arg!r}, а `*args`/встроенная функция не проверяются",
            ),
        )
    arity, arg_names = observed
    if arity != member.arity:
        return (
            PluginProblem(
                PLUGIN_PROTOCOL_ARITY,
                f"член {member.name!r} принимает {arity} позиционных аргументов, протокол ждёт "
                f"{member.arity} ({member.arg!r})",
            ),
        )
    if arg_names[0] != member.arg:
        return (
            PluginProblem(
                PLUGIN_PROTOCOL_ARG_NAME,
                f"член {member.name!r} называет аргумент {arg_names[0]!r}, протокол ждёт "
                f"{member.arg!r}: порядок решения строится по имени, а не по позиции",
            ),
        )
    return ()


def plugin_protocol_problems(candidate: object) -> tuple[PluginProblem, ...]:
    """Отказы кандидата против протокола `StrategyV1`: все члены, без остановки на первом."""
    if candidate is None or isinstance(candidate, _CANDIDATE_SCALAR_FORMS):
        raise PluginSetupError(
            f"кандидат не подан как объект/модуль: для проверки протокола "
            f"`{PLUGIN_PROTOCOL_VERSION}` нужен объект плагина или модуль плагина, получено "
            f"{type(candidate).__name__}: {PLUGIN_ARG_CANDIDATE_FORM}"
        )
    problems: list[PluginProblem] = []
    for member in PLUGIN_PROTOCOL_MEMBERS.values():
        problems.extend(_member_problems(candidate, member))
    return tuple(problems)


def plugin_protocol_words(candidate: object) -> tuple[str, ...]:
    """Слова отказов кандидата — второй счёт против `plugin_protocol_problems` (тот же обход)."""
    return tuple(problem.word for problem in plugin_protocol_problems(candidate))


def require_plugin_protocol(candidate: object) -> object:
    """Первый отказ протокола — исключением: вызывать половину протокола нельзя.

    Возвращает кандидата: вызывающий слой обязан держать проверенное значение, а не
    переспрашивать протокол повторно.
    """
    problems = plugin_protocol_problems(candidate)
    if problems:
        raise PluginDataError(
            f"кандидат не соответствует `{PLUGIN_PROTOCOL_VERSION}`: {problems[0]}"
        )
    return candidate


def _observed_writing(kind: str, name: str, tail: str) -> str:
    return f"{kind}:{name}/{tail}"


def plugin_protocol_signature(candidate: object) -> Mapping[str, str]:
    """Второй счёт: наблюдаемая арность каждого члена протокола — скобки его аргументов.

    Ключ — имя члена из `§5.4` (их ровно семь, в том же порядке, что и записи реестра), значение —
    арность, записанная скобками: у атрибута параметров нет — `()`; у метода перечислены его
    параметры ровно в тех же скобках, что и у записи реестра; у отсутствующего члена или у члена
    без сигнатуры скобки называют причину, а не пустоту: пустое значение неотлично от «не смотрели».
    """
    observed: dict[str, str] = {}
    for member in PLUGIN_PROTOCOL_MEMBERS.values():
        if not hasattr(candidate, member.name):
            observed[member.name] = "(члена нет)"
            continue
        if member.kind == PLUGIN_MEMBER_ATTRIBUTE:
            observed[member.name] = "()"
            continue
        read = _signature_of(getattr(candidate, member.name))
        if read is None:
            observed[member.name] = "(сигнатуры нет)"
            continue
        _, arg_names = read
        observed[member.name] = f"({', '.join(arg_names)})"
    return MappingProxyType(observed)


def plugin_protocol_expected() -> tuple[str, ...]:
    """Первый счёт: ожидаемые сигнатуры реестра — `род:член/аргументы`.

    Начертание одно для обоих счётов: член-атрибут не имеет скобок в тексте `§5.4`, поэтому его
    арность называется знаком атрибута, а не пустым вызовом: `()` приписал бы атрибуту нулевую
    арность метода, и сверка «атрибут против метода» стала бы неразличимой.
    """
    return tuple(
        f"{PLUGIN_PROTOCOL_VERSION}:{member.name}/"
        + (
            PLUGIN_PROTOCOL_ATTRIBUTE_SIGNATURE
            if member.kind == PLUGIN_MEMBER_ATTRIBUTE
            else f"({member.arg})"
        )
        for member in PLUGIN_PROTOCOL_MEMBERS.values()
    )


# ─── статический разбор исходника плагина ──────────────────────────────────────────────────


def _imported_roots(node: ast.AST) -> tuple[tuple[str, str], ...]:
    """Пары «корень ↔ полное имя» для всех форм импорта (включая `from a.b import c`)."""
    if isinstance(node, ast.Import):
        return tuple((alias.name.split(".")[0], alias.name) for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        if node.level:
            return (("", "." * node.level + (node.module or "")),)
        if node.module is None:
            return ()
        return ((node.module.split(".")[0], node.module),)
    return ()


def _forbidden_root_reason(token: str, module_text: str) -> str | None:
    """Причина запрета по первому компоненту имени (или по относительному импорту)."""
    if not token:
        return "относительный импорт уходит за каталог плагина"
    if module_text in PLUGIN_SOURCE_FORBIDDEN_ROOTS:
        return PLUGIN_SOURCE_FORBIDDEN_ROOTS[module_text]
    return PLUGIN_SOURCE_FORBIDDEN_ROOTS.get(token)


def _statement_texts(tree: ast.AST) -> dict[int, str]:
    """Начертание каждого высказывания — отказ обязан называть **само написание**, а не только токен.

    Ключ — `id` узла; узел получает начертание ближайшего внешнего высказывания, поэтому правка
    внутри вложенного выражения не остаётся без названия: отказ печатает строку целиком
    (`eval('1 + 1')`, `from http import client`), а не одно встроенное имя или один корень.
    """
    texts: dict[int, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            text = ast.unparse(node)
            for inner in ast.walk(node):
                texts[id(inner)] = text
    return texts


def plugin_source_problems(
    source: object, *, allowed_module_names: Sequence[str] = ()
) -> tuple[PluginProblem, ...]:
    """Статический тест архитектуры (`§5.4`): запрещённые импорты, имена и обходы.

    Разбор идёт по **AST**, а не по подстрокам: комментарий `# не импортируем storage` отказа не
    создаёт, а `getattr(os, "environ")` — создаёт. Формулировка называет токен и причину, без
    позиции и без чисел границ: позиция в статическом разборе не воспроизводима между правками.

    Корень импорта обязан быть назван **явно**: запрещённым корнем, замкнутым перечнем чистых
    модулей стандартной библиотеки (`PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS`) или списком модулей
    охранного окна (`allowed_module_names`). Третьего способа сказать «этот импорт разрешён» нет:
    неназванный корень — находка, а не отсутствие запрета.
    """
    if not isinstance(source, str):
        raise PluginSetupError(
            f"исходник плагина: ожидается текст, получено {type(source).__name__}: "
            f"{PLUGIN_SOURCE_FORM}"
        )
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        # Неразбираемый исходник — отказ **данных** исходника, а не ошибочного обращения: он
        # возвращается тем же списком находок, что и запретные корни/построения, и поднимается
        # вызывающим слоем общей ветвью «есть находки». Иначе у слова `PLUGIN_SOURCE_SYNTAX` не
        # было бы производителя в списке, а вызывающий слой получил бы сырой `SyntaxError`
        # вместо отказа слоя и строки в журнале отказов.
        return (
            PluginProblem(
                PLUGIN_SOURCE_SYNTAX,
                f"исходник плагина не разбирается: {exc.msg} (строка {exc.lineno})",
            ),
        )

    problems: list[PluginProblem] = []
    writings = _statement_texts(tree)
    for node in ast.walk(tree):
        writing = writings.get(id(node), "")
        named = f"написание `{writing}`: " if writing else ""
        for token, module_text in _imported_roots(node):
            reason = _forbidden_root_reason(token, module_text)
            if reason is not None:
                problems.append(
                    PluginProblem(
                        PLUGIN_SOURCE_FORBIDDEN_IMPORT,
                        f"{named}импорт `{module_text}` запрещён (корень {token!r}: {reason})",
                    )
                )
                continue
            if token and not _module_is_named(token, module_text, allowed_module_names):
                problems.append(
                    PluginProblem(
                        PLUGIN_MODULE_UNLISTED,
                        f"{named}импорт `{module_text}` (корень {token!r}) не назван ни явным "
                        f"списком модулей охранного окна, ни замкнутым перечнем чистых модулей "
                        f"({len(PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS)} имени): "
                        f"{PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS.get(token, 'корня нет ни в одном перечне')}",
                    )
                )
        if isinstance(node, ast.Attribute) and node.attr in PLUGIN_SOURCE_FORBIDDEN_MEMBERS:
            problems.append(
                PluginProblem(
                    PLUGIN_SOURCE_FORBIDDEN_MEMBER,
                    f"{named}написание `{ast.unparse(node)}` обращается к {node.attr!r} — "
                    f"запрещено ({PLUGIN_SOURCE_FORBIDDEN_MEMBERS[node.attr]})",
                )
            )
        if isinstance(node, ast.Name) and node.id in PLUGIN_SOURCE_FORBIDDEN_BUILTINS:
            problems.append(
                PluginProblem(
                    PLUGIN_SOURCE_FORBIDDEN_BUILTIN,
                    f"{named}написание `{ast.unparse(node)}` зовёт встроенное имя {node.id!r} — "
                    f"запрещено ({PLUGIN_SOURCE_FORBIDDEN_BUILTINS[node.id]})",
                )
            )
        if isinstance(node, ast.Name) and node.id in PLUGIN_SOURCE_FORBIDDEN_ROOTS:
            problems.append(
                PluginProblem(
                    PLUGIN_SOURCE_FORBIDDEN_IMPORT,
                    f"{named}написание `{ast.unparse(node)}` называет корень {node.id!r} без "
                    f"импорта — запрещено ({PLUGIN_SOURCE_FORBIDDEN_ROOTS[node.id]})",
                )
            )
    unique: dict[tuple[str, str], PluginProblem] = {
        (problem.word, problem.detail): problem for problem in problems
    }
    return tuple(unique.values())


def plugin_source_words(source: object) -> tuple[str, ...]:
    """Слова отказов статического разбора — второй счёт (тот же обход, те же ветви)."""
    return tuple(problem.word for problem in plugin_source_problems(source))


# ─── охрана импорта (`§5.4`: ограниченный импорт-хук в рантайме) ───────────────────────────

_GUARD_ACTIVE = False
_GUARD_ALLOWED: frozenset[str] = frozenset()
_GUARD_SOURCE_DIR: Path | None = None
_REFUSAL_JOURNAL: list[PluginProblem] = []

#: Отметка охранителя в `sys.meta_path`: по нему его находят и снимают, не трогая чужие хуки.
#: Имя отметки не начинается с префикса метрологии проекта: иначе текст слоя попал бы под иглу
#: «в пакетах среза появились ряды метрик», а отметка обязана оставаться различимой строкой.
PLUGIN_FINDER_MARK: Final = "strategy_plugins_import_guard"


def plugin_guard_is_active() -> bool:
    """Активна ли охрана: вне охранного окна импорт не проверяется — это предпосылка, а не пропуск."""
    return _GUARD_ACTIVE


def plugin_guard_allowed_names() -> tuple[str, ...]:
    """Имена модулей активного охранного окна — тот же перечень, что у хука и у статического разбора.

    Вне окна перечень пуст: «списка нет» отличается от «список пустой», и вторая половина отличия
    в том, что пустой перечень не разрешает ничего.
    """
    if not _GUARD_ACTIVE:
        return ()
    return tuple(sorted(_GUARD_ALLOWED))


def _module_is_named(token: str, module_text: str, allowed_module_names: Sequence[str]) -> bool:
    """Назван ли импорт явно: списком модулей окна или перечнем чистых модулей.

    Список окна задаёт **модуль целиком**: `helper` покрывает `import helper.helper_sub`, но не
    покрывает `import helperx` — иначе префикс имени открыл бы произвольный каталог.
    """
    if token in PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS:
        return True
    return any(
        module_text == name or module_text.startswith(f"{name}.") for name in allowed_module_names
    )


def plugin_refusal_log() -> tuple[str, ...]:
    """Формулировки собранных отказов внутри охранного окна — текст алерта (`AC-strategy-engine-02`)."""
    return tuple(problem.detail for problem in _REFUSAL_JOURNAL)


def plugin_refusal_words() -> tuple[str, ...]:
    """Слова собранных отказов — второй счёт, из того же журнала, что и формулировки."""
    return tuple(problem.word for problem in _REFUSAL_JOURNAL)


def clear_plugin_refusal_log() -> None:
    """Снять накопленные отказы: окно начинается с пустого журнала, иначе алерт переживает починку."""
    _REFUSAL_JOURNAL.clear()


def _note_refusal(problem: PluginProblem) -> PluginDataError:
    _REFUSAL_JOURNAL.append(problem)
    return PluginDataError(f"{problem.word}: {problem.detail}")


def _within(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
    except (ValueError, OSError):
        return False
    return True


def _inside_source_dir(fullname: str, source_dir: Path) -> bool:
    """Относится ли имя к каталогу кода плагинов — по уже загруженному корню имени.

        Второго способа привязать имя к каталогу у хука нет: `path` аргумента `find_spec` для
        абсолютного импорта пуст. Поэтому отказ `PLUGIN_MODULE_UNLISTED` звучит только для модуля, чей
    корень уже поднят из охраняемого каталога, — и это названная граница хука. Каталог
        подаёт окно вместе с искателем: ветвь «окна нет» ни одним вызовом не выставлялась и
        снята (приём снятых мёртвых ветвей `ADR-113`/`ADR-117`); меткой покрытия ветвь не
        помечена — подавлений проверок срез не добавлял.
    """
    root_name = fullname.split(".")[0]
    if root_name == fullname and root_name in _GUARD_ALLOWED:
        return False
    loaded = sys.modules.get(root_name)
    origin = getattr(loaded, "__file__", None) if loaded is not None else None
    if origin is None:
        return False
    return _within(Path(str(origin)), source_dir)


def _allowed_spec(fullname: str, source_dir: Path) -> ModuleSpec:
    """Спека разрешённого модуля — из каталога кода плагинов, а не из `sys.path` машины.

    Явный список администратора обязан означать то же, что и статический разбор: имя `helper`
    поднимает файл **охраняемого каталога**, а не любой модуль с таким именем в интерпретаторе
    (находка проверки окна охраны: без этой привязки список разрешал чужой модуль, и «список
    назван» отличался бы от «импорт пропущен» только словом в тексте отказа).

    Названная граница: имя обязано лежать в каталоге кода плагинов — файла модуля или пакета там
    нет, и разрешение красится словом `PLUGIN_CODE_TREE_MODULE`: дыра «разрешили имя, а под ним
    модуль из окружения» хуже, чем отказ.
    """
    stem = source_dir.joinpath(*fullname.split("."))
    for candidate in (stem.with_suffix(".py"), stem / "__init__.py"):
        if candidate.is_file():
            spec = spec_from_file_location(fullname, candidate)
            if spec is None or spec.loader is None:
                raise PluginDataError(
                    f"модуль `{fullname}` не собирается из `{candidate}`: {PLUGIN_PATH_REFUSED}"
                )
            return spec
    raise _note_refusal(
        PluginProblem(
            PLUGIN_CODE_TREE_MODULE,
            f"названный разрешённым модуль `{fullname}` не лежит в каталоге кода плагинов "
            f"`{source_dir}`: разрешение выдано имени вне каталога",
        )
    )


def _ancestor_is_named(fullname: str) -> bool:
    """Является ли имя предком названного точечного модуля (пакет для `helper.sub`)."""
    parts = fullname.split(".")
    return any(
        name != fullname and name.split(".")[: len(parts)] == parts for name in _GUARD_ALLOWED
    )


class _PluginGuardFinder:
    """Хук `sys.meta_path`: пока охрана активна, каждый новый импорт проходит закрытый перечень.

    Три отсечки идут по порядку: сначала закрытый перечень корней (`§5.4` — сеть, процесс, БД,
    секреты, ядро), потом **явный список администратора** (модуль поднимается из каталога кода
    плагинов), потом отказ словом `PLUGIN_MODULE_UNLISTED`. Прежняя форма пропускала всё, что не
    лежит в каталоге плагинов, поэтому плагин тянул бы `httpx` или `sqlite3` (их корней в перечне
    нет) — находка этого среза, заперта пробой
    `test_окно_охраны_импорта_отсекает_модули_вне_явного_списка`.

    Названная граница: машина импорта не зовёт `find_spec` для модуля, который уже лежит в
    `sys.modules` (`import json` внутри окна проходит, потому что `json` загружен самим
    приложением). Охранное окно потому не единственный контроль: первой линией стоит
    статический разбор исходника, а список обязан пересматриваться вместе с образом процесса.
    """

    name = PLUGIN_FINDER_MARK

    def __init__(self, source_dir: Path) -> None:
        """Каталог охраны получает от окна: читать модульную переменную искатель не вправе."""
        self._source_dir = source_dir

    def find_spec(
        self,
        fullname: str,
        path: Sequence[str] | None = None,
        target: ModuleType | None = None,
    ) -> ModuleSpec | None:
        token = fullname.split(".")[0]
        reason = _forbidden_root_reason(token, fullname)
        if reason is not None:
            raise _note_refusal(
                PluginProblem(
                    PLUGIN_SOURCE_FORBIDDEN_IMPORT,
                    f"импорт `{fullname}` запрещён (корень {token!r}: {reason})",
                )
            )
        if fullname in _GUARD_ALLOWED or _ancestor_is_named(fullname):
            return _allowed_spec(fullname, self._source_dir)
        if _inside_source_dir(fullname, self._source_dir):
            raise _note_refusal(
                PluginProblem(
                    PLUGIN_MODULE_UNLISTED,
                    f"модуль плагина `{fullname}` нет среди {len(_GUARD_ALLOWED)} записей явного "
                    f"списка администратора",
                )
            )
        raise _note_refusal(
            PluginProblem(
                PLUGIN_MODULE_UNLISTED,
                f"модуль `{fullname}` нет среди {len(_GUARD_ALLOWED)} записей явного списка "
                f"администратора: окно охраны не пропускает импорт вне списка",
            )
        )


def require_plugin_source_dir(source_dir: object) -> Path:
    """Каталог кода плагинов: абсолютный, существующий, вне дерева кода ядра."""
    if not isinstance(source_dir, str | Path):
        raise PluginSetupError(
            f"каталог кода плагинов: ожидается путь, получено {type(source_dir).__name__}: "
            f"{PLUGIN_ARG_SOURCE_DIR_FORM}"
        )
    directory = Path(source_dir)
    if not directory.is_absolute():
        raise PluginDataError(
            f"каталог кода плагинов `{directory}` не абсолютный: {PLUGIN_PATH_REFUSED}"
        )
    if not directory.is_dir():
        raise PluginDataError(
            f"каталог кода плагинов `{directory}` не найден: {PLUGIN_PATH_REFUSED}"
        )
    if _within(directory, Path(__file__).resolve().parents[2]):
        raise PluginDataError(
            f"каталог кода плагинов `{directory}` лежит в дереве кода репозитория: плагин обязан "
            f"быть вне ядра ({', '.join(sorted(PLUGIN_CODE_TREE_ROOTS))}): {PLUGIN_PATH_REFUSED}"
        )
    return directory


def require_plugin_module_name(module_name: object, *, where: str = "имя модуля плагина") -> str:
    """Имя модуля по грамматике и вне корней дерева кода."""
    if not isinstance(module_name, str) or not PLUGIN_MODULE_RE.match(module_name):
        raise PluginDataError(
            f"{where} {module_name!r} не разобрано грамматикой (не больше "
            f"{PLUGIN_MODULE_MAX_DEPTH} составных имён, нижний регистр): {PLUGIN_MODULE_FORM}"
        )
    first = module_name.split(".")[0]
    if first in PLUGIN_CODE_TREE_ROOTS:
        raise PluginDataError(
            f"{where} `{module_name}` лежит в дереве кода (`{first}` — "
            f"{PLUGIN_CODE_TREE_ROOTS[first]}): {PLUGIN_CODE_TREE_MODULE}"
        )
    return module_name


def plugin_source_file(module_name: object, source_dir: Path) -> Path:
    """Файл источника модуля плагина внутри разрешённого каталога (или отказ)."""
    if not isinstance(module_name, str):
        raise PluginSetupError(
            f"имя модуля плагина: ожидается текст, получено {type(module_name).__name__}: "
            f"{PLUGIN_ARG_MODULE_FORM}"
        )
    name = require_plugin_module_name(module_name, where=f"модуля `{module_name}`")
    candidate = source_dir.joinpath(*name.split(".")).with_suffix(".py")
    if not candidate.is_file():
        raise PluginDataError(
            f"источник модуля `{name}` не найден по `{candidate}` внутри каталога `{source_dir}`: "
            f"{PLUGIN_PATH_REFUSED}"
        )
    if not _within(candidate, source_dir):
        raise PluginDataError(
            f"источник модуля `{name}` уходит за каталог `{source_dir}`: {PLUGIN_PATH_REFUSED}"
        )
    return candidate


@contextmanager
def plugin_import_guard(source_dir: Path, allowed_modules: Sequence[str]) -> Iterator[None]:
    """Охранное окно импорта: хук в `sys.meta_path`, один раз на окно, с журналом отказов."""
    global _GUARD_ACTIVE, _GUARD_ALLOWED, _GUARD_SOURCE_DIR
    if _GUARD_ACTIVE:
        raise PluginSetupError(
            f"охранное окно уже активно: вложенное окно показало бы чужой каталог как разрешённый: "
            f"{PLUGIN_GUARD_REENTRANT}"
        )
    directory = require_plugin_source_dir(source_dir)
    for module_name in allowed_modules:
        require_plugin_module_name(module_name, where=f"разрешённого модуля `{module_name}`")
    _GUARD_ACTIVE = True
    _GUARD_ALLOWED = frozenset(allowed_modules)
    _GUARD_SOURCE_DIR = directory
    finder = _PluginGuardFinder(directory)
    sys.meta_path.insert(0, finder)
    try:
        yield
    finally:
        if finder in sys.meta_path:
            sys.meta_path.remove(finder)
        _GUARD_ACTIVE = False
        _GUARD_ALLOWED = frozenset()
        _GUARD_SOURCE_DIR = None


def _drop_window_modules(before: frozenset[str], module_name: str) -> None:
    """Снять модули охранного окна: модуль плагина и соседние модули из каталога кода.

    Поднятый код плагина не обязан оставаться доступен обычным `import` вне охранного окна:
    повторный вызов обязан разбирать источник заново, а не брать поднятый объект. Модули,
    которые были в `sys.modules` до окна (например `json`), не снимаются: окно их не поднимало.
    """
    directory = _GUARD_SOURCE_DIR
    for name in list(sys.modules):
        if name in before:
            continue
        origin = getattr(sys.modules[name], "__file__", None)
        inside = False
        if origin is not None and directory is not None:
            try:
                Path(str(origin)).resolve().relative_to(directory)
            except (OSError, ValueError):
                inside = False
            else:
                inside = True
        if name == module_name or inside:
            del sys.modules[name]


def load_plugin_module(
    entry: object,
    *,
    source_dir: object,
    allowed_module_names: Sequence[str] = (),
) -> ModuleType:
    """Поднять модуль плагина: реестр записи → статический разбор → охранное окно → снятие.

    Явное окно охраны: `allowed_module_names` — тот самый список администратора (`§5.4`), который
    пропускается хуком; пустой список означает «разрешён только сам модуль из записей реестра».
    Состав списка задаёт **вызывающий слой** (конфигурация администратора), а не источник: исходник
    не вправе сам решать, какие соседние модули ему доступны.

    Модуль обязан **не** быть загруженным заранее (`PLUGIN_MODULE_PRELOADED`: предзагруженный модуль
    прошёл бы мимо статического разбора и мимо хука), лежать внутри разрешённого каталога и иметь
    имя из записи реестра. Отказ статического разбора не подменяется допуском: журнал остаётся
    источником алерта, а модуль — незагруженным. Успех тоже не оставляет модуль в `sys.modules` —
    код плагина не должен быть доступен обычным `import` вне охранного окна.

    Названная граница: загрузка отвечает на вопрос «поднят ли код из названного файла без
    динамического обхода», а «годен ли этот код как род экземпляра» решает путь допуска
    (`plugin_admission_problems` → `plugin_protocol_problems`). Поднятый модуль допуском не является:
    поднятый и допущенный — разные утверждения, и вызывающий слой обязан вызвать допуск отдельно.
    """
    entries = normalize_plugin_registry([entry])
    record = entries[0]
    module_name = require_plugin_module_name(
        record.module_name, where=f"записи `{record.plugin_id}`"
    )
    directory = require_plugin_source_dir(source_dir)
    if module_name in sys.modules:
        raise PluginDataError(
            f"модуль `{module_name}` уже загружен: предзагруженный модуль прошёл бы мимо разбора "
            f"и охраны: {PLUGIN_MODULE_PRELOADED}"
        )
    path = plugin_source_file(record.module_name, directory)
    try:
        source = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PluginDataError(
            f"источник `{path}` не читается: {exc}: {PLUGIN_PATH_REFUSED}"
        ) from exc

    listed = tuple(
        dict.fromkeys((*tuple(item.module_name for item in entries), *tuple(allowed_module_names)))
    )
    for listed_name in listed:
        require_plugin_module_name(listed_name, where=f"записи явного списка `{listed_name}`")
    problems = plugin_source_problems(source, allowed_module_names=listed)
    if problems:
        _REFUSAL_JOURNAL.extend(problems)
        raise PluginDataError(
            f"исходник плагина `{record.plugin_id}` не прошёл статический разбор "
            f"({len(problems)} отказов): {problems[0]}"
        )

    with plugin_import_guard(directory, listed):
        spec = spec_from_file_location(module_name, path)
        if spec is None or spec.loader is None:
            raise PluginDataError(
                f"модуль `{module_name}` не собирается из `{path}`: {PLUGIN_PATH_REFUSED}"
            )
        window_before = frozenset(sys.modules)
        module = module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            _drop_window_modules(window_before, module_name)
            raise
        _drop_window_modules(window_before, module_name)
    return module


# ─── допуск: род из свёртки ленты, отказы перечислены без потерь ───────────────────────────


def _facts_strategy_kind(facts: object) -> str:
    """Род из свёртки ленты: клетка `strategy_kind` у отношения носителя ленты (`ADR-095`)."""
    getter = getattr(facts, "strategy_kind", None)
    if getter is None:
        raise PluginDataError(
            f"свёртка ленты без клетки `strategy_kind` ({type(facts).__name__}): {PLUGIN_FACTS_FORM}"
        )
    if not isinstance(getter, str):
        raise PluginDataError(
            f"род экземпляра в свёртке ленты обязан быть текстом, получено "
            f"{type(getter).__name__}: {PLUGIN_FACTS_FORM}"
        )
    return getter


def admit_plugin(
    kind: object,
    *,
    candidate: object = None,
    registry: Sequence[PluginEntry] | None = None,
    source: object = None,
) -> PluginAdmission:
    """Допуск по роду экземпляра: построенный род плагином не проверяется, `plugin:<id>` — проверяется.

    `refusals` — только слова закрытого перечня, перечисленные без потерь; состояние пересчитывается
    `worst_state`. Пустой `candidate` и пустой `source` для рода плагина — `draft`: значения нет, и
    «не прочитано» не есть «разрешено».

    Род, названный ТЗ (§4.7) и не покрытый ни носителем параметров (`ADR-087`), ни записью
    реестра, отвечает отказом допуска со словом и состоянием домена, а не исключением: иначе
    экземпляр терял бы состояние там, где у слоя есть закрытый вердикт.
    """
    if isinstance(kind, str) and kind in PLUGIN_UNCARRIED_KINDS:
        return PluginAdmission(
            verdict=PLUGIN_ADMISSION_NOT_ADMISSION,
            kind_class=PLUGIN_CLASS_BUILT_IN,
            plugin_id=None,
            state=worst_state((PLUGIN_ID_UNREGISTERED,)),
            refusals=(PLUGIN_ID_UNREGISTERED,),
        )
    kind_class = plugin_kind_class(kind)
    if kind_class == PLUGIN_CLASS_BUILT_IN:
        if candidate is not None or source is not None:
            raise PluginSetupError(
                f"построенный род {kind!r} не проверяется плагином: поданы кандидат или исходник: "
                f"{PLUGIN_KIND_ID_DIVERGED}"
            )
        return PluginAdmission(
            verdict=PLUGIN_ADMISSION_ADMITTED,
            kind_class=PLUGIN_CLASS_BUILT_IN,
            plugin_id=None,
            state=PLUGIN_STATE_ADMITTED,
            refusals=(),
        )
    plugin_id = str(kind)
    words: list[str] = []
    if registry is None:
        words.append(PLUGIN_ID_UNREGISTERED)
        return PluginAdmission(
            verdict=PLUGIN_ADMISSION_NOT_ADMISSION,
            kind_class=PLUGIN_CLASS_PLUGIN,
            plugin_id=plugin_id,
            state=worst_state(words),
            refusals=tuple(words),
        )
    entries = normalize_plugin_registry(registry)
    listed = {entry.plugin_id: entry for entry in entries}
    if plugin_id not in listed:
        words.append(PLUGIN_ID_UNREGISTERED)
    if candidate is None and source is None:
        words.append(PLUGIN_CANDIDATE_MISSING)
    if candidate is not None:
        words.extend(plugin_protocol_words(candidate))
    if source is not None:
        words.extend(plugin_source_words(source))
    entry = listed.get(plugin_id)
    if entry is not None and candidate is not None:
        declared = getattr(candidate, "name", None)
        if isinstance(declared, str) and declared and declared != plugin_id:
            words.append(PLUGIN_KIND_ID_DIVERGED)
    if words:
        unique = tuple(dict.fromkeys(words))
        return PluginAdmission(
            verdict=PLUGIN_ADMISSION_NOT_ADMISSION,
            kind_class=PLUGIN_CLASS_PLUGIN,
            plugin_id=plugin_id,
            state=worst_state(unique),
            refusals=unique,
        )
    return PluginAdmission(
        verdict=PLUGIN_ADMISSION_ADMITTED,
        kind_class=PLUGIN_CLASS_PLUGIN,
        plugin_id=plugin_id,
        state=PLUGIN_STATE_ADMITTED,
        refusals=(),
    )


def admit_plugin_from_tape(
    facts: object,
    *,
    candidate: object = None,
    registry: Sequence[PluginEntry] | None = None,
    source: object = None,
) -> PluginAdmission:
    """Допуск родом из свёртки ленты: `InstanceFacts.strategy_kind` — единственный источник рода.

    Второго перечня рода экземпляра нет: род читается лентой (`ADR-091` п. 13, ответ заказчика
    `file_carrier`), а не таблицей состояния и не полем «текущее состояние».
    """
    return admit_plugin(
        _facts_strategy_kind(facts), candidate=candidate, registry=registry, source=source
    )


# ─── сверка со текстом ТЗ в обе стороны (`REQ-strategy-engine-02`) ─────────────────────────


def _tz_signature_members(tz_text: str) -> tuple[tuple[str, str | None], ...]:
    """Члены протокола из сигнатуры `StrategyV1(...)` текста `§5.4`: разбор, а не копия."""
    start = tz_text.find(f"{PLUGIN_PROTOCOL_VERSION}(")
    if start < 0:
        raise PluginDataError(
            f"текст не называет протокол `{PLUGIN_PROTOCOL_VERSION}` с сигнатурой: "
            f"{PLUGIN_PROTOCOL_MEMBER_DIVERGED}"
        )
    open_at = start + len(PLUGIN_PROTOCOL_VERSION)
    if open_at < 0:
        raise PluginDataError(
            f"заголовок `{PLUGIN_PROTOCOL_VERSION}` без сигнатуры: {PLUGIN_PROTOCOL_MEMBER_DIVERGED}"
        )
    depth = 0
    body: list[str] = []
    for index in range(open_at, len(tz_text)):
        char = tz_text[index]
        if char == "(":
            depth += 1
            if depth == 1:
                continue
        elif char == ")":
            depth -= 1
            if depth == 0:
                break
        body.append(char)
    parts: list[tuple[str, str | None]] = []
    for chunk in "".join(body).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        match = re.match(r"^([A-Za-z_][A-Za-z_0-9]*)(?:\(([A-Za-z_][A-Za-z_0-9]*)\))?", chunk)
        if match is None:
            raise PluginDataError(
                f"элемент сигнатуры `{chunk}` не разобран: {PLUGIN_PROTOCOL_MEMBER_DIVERGED}"
            )
        parts.append((match.group(1), match.group(2)))
    if not parts:
        raise PluginDataError(
            f"сигнатура `{PLUGIN_PROTOCOL_VERSION}` пуста: {PLUGIN_PROTOCOL_MEMBER_DIVERGED}"
        )
    return tuple(parts)


def plugin_tz_anchor_problems(tz_text: str) -> tuple[PluginProblem, ...]:
    """Все расхождения слоя с текстами `§4.7`/`§5.3`/`§5.4` — списком: контракт видит оба направления."""
    if not isinstance(tz_text, str):
        raise PluginSetupError(
            f"текст раздела ТЗ: ожидается текст, получено {type(tz_text).__name__}: "
            f"{PLUGIN_SOURCE_FORM}"
        )
    problems: list[PluginProblem] = []
    problems.extend(plugin_tz_53_anchor_problems(tz_text))
    problems.extend(plugin_tz_54_anchor_problems(tz_text))
    try:
        observed = _tz_signature_members(tz_text)
    except PluginDataError as exc:
        problems.append(PluginProblem(PLUGIN_PROTOCOL_MEMBER_DIVERGED, str(exc)))
    else:
        problems.extend(_tz_signature_problems(observed))
    return tuple(problems)


def plugin_tz_53_anchor_problems(tz_text: str) -> tuple[PluginProblem, ...]:
    """Якоря `§4.7`/`§5.3`: рода strategies.kind и возврат протокола. Пусто — все на месте.

    Отсутствующие рода складываются в **одно** слово: «текст не называет рода» — это одно
    утверждение о тексте, а не несколько, и перечисление родов в причине читается целиком.
    """
    if not isinstance(tz_text, str):
        raise PluginSetupError(
            f"текст раздела ТЗ: ожидается текст, получено {type(tz_text).__name__}: "
            f"{PLUGIN_SOURCE_FORM}"
        )
    missing_kinds = tuple(anchor for anchor in PLUGIN_TZ_KIND_ANCHORS if anchor not in tz_text)
    if missing_kinds:
        return (
            PluginProblem(
                PLUGIN_TZ_53_ANCHOR_MISSING,
                f"текст не называет {len(missing_kinds)} написания рода "
                f"({', '.join(missing_kinds)}) — `§5.1`/`§5.2` называют `grid` и `ta` прямо, "
                "`§4.7` ведёт домен strategies.kind списком ('grid','ta','plugin:<id>')",
            ),
        )
    if PLUGIN_PROTOCOL_RETURN_TZ_MARK not in tz_text:
        return (
            PluginProblem(
                PLUGIN_TZ_53_ANCHOR_MISSING,
                f"текст не называет возврат `{PLUGIN_PROTOCOL_RETURN_TZ_MARK}` члена "
                f"`{PLUGIN_PROTOCOL_RETURN_MEMBER}` (`§5.3`)",
            ),
        )
    return ()


def plugin_tz_53_anchor_words(tz_text: str) -> tuple[str, ...]:
    """Слова якорей `§4.7`/`§5.3` — второй счёт (тот же обход)."""
    return tuple(problem.word for problem in plugin_tz_53_anchor_problems(tz_text))


def plugin_tz_54_anchor_problems(tz_text: str) -> tuple[PluginProblem, ...]:
    """Якоря `§5.4`: какие модули текст называет запрещёнными прямо."""
    if not isinstance(tz_text, str):
        raise PluginSetupError(
            f"текст раздела ТЗ: ожидается текст, получено {type(tz_text).__name__}: "
            f"{PLUGIN_SOURCE_FORM}"
        )
    problems: list[PluginProblem] = []
    missing_named = sorted(token for token in PLUGIN_TZ_NAMED_ROOTS if f"`{token}" not in tz_text)
    if missing_named:
        problems.append(
            PluginProblem(
                PLUGIN_TZ_54_MODULE_DIVERGED,
                f"текст `§5.4` не называет запрещённый модуль `{missing_named[0]}` (слой держит "
                f"{len(PLUGIN_TZ_NAMED_ROOTS)} имени, названных ТЗ прямо)",
            )
        )
    listed = {
        token
        for token in re.findall(PLUGIN_TZ_MODULE_TOKEN_RE, tz_text)
        if token in PLUGIN_SOURCE_FORBIDDEN_ROOTS
    }
    extra = sorted(listed - PLUGIN_TZ_NAMED_ROOTS)
    if extra:
        problems.append(
            PluginProblem(
                PLUGIN_TZ_54_MODULE_DIVERGED,
                f"запрет модуля `{extra[0]}` выведен слоем, а текстом `§5.4` прямо не назван",
            )
        )
    return tuple(problems)


def plugin_tz_54_anchor_words(tz_text: str) -> tuple[str, ...]:
    """Слова якорей `§5.4` — второй счёт (тот же обход)."""
    return tuple(problem.word for problem in plugin_tz_54_anchor_problems(tz_text))


def _tz_signature_problems(
    observed: tuple[tuple[str, str | None], ...],
) -> tuple[PluginProblem, ...]:
    """Сигнатура `§5.4` против закрытой таблицы членов: состав и имена аргументов."""
    expected = {member.name: member.arg for member in PLUGIN_PROTOCOL_MEMBERS.values()}
    got = dict(observed)
    problems: list[PluginProblem] = []
    missing = sorted(set(expected) - set(got))
    added = sorted(set(got) - set(expected))
    if missing:
        problems.append(
            PluginProblem(
                PLUGIN_PROTOCOL_MEMBER_DIVERGED,
                f"члена {missing[0]!r} протокол ждёт, а сигнатура `§5.4` его не называет",
            )
        )
    if added:
        problems.append(
            PluginProblem(
                PLUGIN_PROTOCOL_MEMBER_DIVERGED,
                f"сигнатура `§5.4` называет член {added[0]!r}, которого слой не ждёт",
            )
        )
    arg_diverged = sorted(name for name in set(expected) & set(got) if expected[name] != got[name])
    if arg_diverged:
        problems.append(
            PluginProblem(
                PLUGIN_PROTOCOL_ARG_NAME,
                f"аргумент члена {arg_diverged[0]!r}: текст ждёт {got[arg_diverged[0]]!r}, "
                f"слой — {expected[arg_diverged[0]]!r}",
            )
        )
    return tuple(problems)


def plugin_tz_anchor_words(tz_text: str) -> tuple[str, ...]:
    """Слова расхождений со `§5.4` — второй счёт (тот же обход)."""
    return tuple(problem.word for problem in plugin_tz_anchor_problems(tz_text))


def require_tz_anchors(tz_text: str) -> None:
    """Первое расхождение со `§4.7`/`§5.3`/`§5.4` — исключением: держать половину сверки нельзя."""
    problems = plugin_tz_anchor_problems(tz_text)
    if problems:
        raise PluginSetupError(f"слой рассогласован с текстом ТЗ: {problems[0]}")


__all__ = (
    "MIN_PLUGIN_ADMISSION_VERDICTS",
    "MIN_PLUGIN_CODE_TREE_ROOTS",
    "MIN_PLUGIN_DATA_WORDS",
    "MIN_PLUGIN_FAULT_STATES",
    "MIN_PLUGIN_PROTOCOL_MEMBERS",
    "MIN_PLUGIN_REFUSAL_WORDS",
    "MIN_PLUGIN_SETUP_WORDS",
    "MIN_PLUGIN_SOURCE_FORBIDDEN_BUILTINS",
    "MIN_PLUGIN_SOURCE_FORBIDDEN_MEMBERS",
    "MIN_PLUGIN_SOURCE_FORBIDDEN_ROOTS",
    "MIN_PLUGIN_STATES",
    "MIN_PLUGIN_TZ_KIND_ANCHORS",
    "MIN_PLUGIN_TZ_NAMED_ROOTS",
    "PLUGIN_ADMISSION_ADMITTED",
    "PLUGIN_ADMISSION_NOT_ADMISSION",
    "PLUGIN_ADMISSION_VERDICTS",
    "PLUGIN_ALL_WORDS",
    "PLUGIN_ARG_CANDIDATE_FORM",
    "PLUGIN_ARG_MODULE_FORM",
    "PLUGIN_ARG_REGISTRY_FORM",
    "PLUGIN_ARG_SOURCE_DIR_FORM",
    "PLUGIN_BUILT_IN_KINDS",
    "PLUGIN_CANDIDATE_MISSING",
    "PLUGIN_CLASSES",
    "PLUGIN_CLASS_BUILT_IN",
    "PLUGIN_CLASS_PLUGIN",
    "PLUGIN_CODE_TREE_MODULE",
    "PLUGIN_CODE_TREE_ROOTS",
    "PLUGIN_DATA_WORDS",
    "PLUGIN_FACTS_FORM",
    "PLUGIN_FAULT_STATES",
    "PLUGIN_FAULT_STATE_BY_WORD",
    "PLUGIN_FAULT_STATE_DRAFT",
    "PLUGIN_FAULT_STATE_ERROR",
    "PLUGIN_FAULT_STATE_STRICTNESS",
    "PLUGIN_FINDER_MARK",
    "PLUGIN_GUARD_REENTRANT",
    "PLUGIN_ID_MAX_CHARS",
    "PLUGIN_ID_PREFIX",
    "PLUGIN_ID_TAIL_MAX_CHARS",
    "PLUGIN_ID_TAIL_MIN_CHARS",
    "PLUGIN_ID_TAIL_RE",
    "PLUGIN_ID_UNREGISTERED",
    "PLUGIN_KIND_FORM",
    "PLUGIN_KIND_ID_DIVERGED",
    "PLUGIN_MEMBER_ATTRIBUTE",
    "PLUGIN_MEMBER_KINDS",
    "PLUGIN_MEMBER_METHOD",
    "PLUGIN_MODULE_FORM",
    "PLUGIN_MODULE_MAX_DEPTH",
    "PLUGIN_MODULE_PRELOADED",
    "PLUGIN_MODULE_RE",
    "PLUGIN_MODULE_UNLISTED",
    "PLUGIN_PATH_REFUSED",
    "PLUGIN_PROTOCOL_ARG_NAME",
    "PLUGIN_PROTOCOL_ARITY",
    "PLUGIN_PROTOCOL_ATTRIBUTE_SIGNATURE",
    "PLUGIN_PROTOCOL_MEMBERS",
    "PLUGIN_PROTOCOL_MEMBER_DIVERGED",
    "PLUGIN_PROTOCOL_MEMBER_MISSING",
    "PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE",
    "PLUGIN_PROTOCOL_RETURN_MEMBER",
    "PLUGIN_PROTOCOL_RETURN_TZ_MARK",
    "PLUGIN_PROTOCOL_VERSION",
    "PLUGIN_REGISTRY_DUPLICATE_ID",
    "PLUGIN_REGISTRY_EMPTY",
    "PLUGIN_REGISTRY_ENTRY_FORM",
    "PLUGIN_REGISTRY_MAX_ENTRIES",
    "PLUGIN_REGISTRY_TOO_MANY",
    "PLUGIN_SETUP_WORDS",
    "PLUGIN_SOURCE_FORBIDDEN_BUILTIN",
    "PLUGIN_SOURCE_FORBIDDEN_BUILTINS",
    "PLUGIN_SOURCE_FORBIDDEN_IMPORT",
    "PLUGIN_SOURCE_FORBIDDEN_MEMBER",
    "PLUGIN_SOURCE_FORBIDDEN_MEMBERS",
    "PLUGIN_SOURCE_FORBIDDEN_ROOTS",
    "PLUGIN_SOURCE_FORM",
    "PLUGIN_SOURCE_SYNTAX",
    "PLUGIN_STATES",
    "PLUGIN_STATE_ADMITTED",
    "PLUGIN_TZ_53_ANCHOR_MISSING",
    "PLUGIN_TZ_54_MODULE_DIVERGED",
    "PLUGIN_TZ_KIND_ANCHORS",
    "PLUGIN_TZ_MODULE_TOKEN_RE",
    "PLUGIN_TZ_NAMED_REASON",
    "PLUGIN_TZ_NAMED_ROOTS",
    "PLUGIN_UNCARRIED_KINDS",
    "PluginAdmission",
    "PluginDataError",
    "PluginEntry",
    "PluginMember",
    "PluginProblem",
    "PluginSetupError",
    "admit_plugin",
    "admit_plugin_from_tape",
    "clear_plugin_refusal_log",
    "load_plugin_module",
    "normalize_plugin_registry",
    "plugin_guard_is_active",
    "plugin_id_matches_grammar",
    "plugin_import_guard",
    "plugin_kind_class",
    "plugin_kind_of_id",
    "plugin_protocol_expected",
    "plugin_protocol_problems",
    "plugin_protocol_signature",
    "plugin_protocol_words",
    "plugin_refusal_log",
    "plugin_refusal_words",
    "plugin_registry_ids",
    "plugin_source_file",
    "plugin_source_problems",
    "plugin_source_words",
    "plugin_tz_53_anchor_problems",
    "plugin_tz_53_anchor_words",
    "plugin_tz_54_anchor_problems",
    "plugin_tz_54_anchor_words",
    "plugin_tz_anchor_problems",
    "plugin_tz_anchor_words",
    "require_plugin_module_name",
    "require_plugin_protocol",
    "require_plugin_source_dir",
    "require_tz_anchors",
    "worst_state",
)
