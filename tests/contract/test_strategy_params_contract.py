"""Контракт конфигурации стратегии: закрытый реестр параметров `TZ` §5.2, формы записи,
отпечаток версии и файловый носитель (`ADR-087`, задача `T-402` срез `R1`).

Поведение — разбор значений, отказы, публикацию одной версии и чтение каталога — держит
`tests/unit/test_strategy_params.py`. Здесь проверяется то, что разъезжается молча:

* **реестр параметров и `§5.2` совпадают в обе стороны**: имя, названное ТЗ, обязано быть в
  реестре, а имя из реестра обязано быть либо названным ТЗ, либо объявленным машинным именем
  (под двумя машинными именами живёт формулировка ТЗ, а не выдуманный параметр);
* **значений по умолчанию ровно столько, сколько объявил ТЗ, и это числа ТЗ**: `0.5` с потолком
  `2`, `1` и `true` читаются из текста `§5.2`, а не переписаны в код вторым экземпляром;
* **окна индикаторов слоем не дублируются**: имена окон приходят из `packages/indicators`,
  сверка с `§5.2` и с подписью `macd` идёт в обе стороны;
* **реестра интервалов `§3.7` в слое нет** — и одновременно форма токена накрывает все написания
  `§3.7`: второй список разъехался бы с реестром источника данных молча, а отказ настоящему
  написанию выглядел бы как «некорректное значение параметра» для корректного интервала;
* **единственный параметр без значения** назван и одним, и ровно тем же словом, что и оформление;
* **формы записи** (`strategy-params/1`, `strategy-config/1`, канонический материал, клетки
  документа) заперты и названы оформлением;
* **границы** сверяются таблицей `ADR-087`, а литералы границ в самой проверке запрещены;
* **слой не читает файлов вне путей носителя, не создаёт каталогов и ничего не удаляет**;
* **оформление называет основания** (`§5.2`, `§3.7`, `§15`, `§11.5`, `R29`, принятые ADR) и не
  объявляет ни таблицы, ни ревизии Alembic;
* подавлений в файлах среза и в этом файле ноль (база 14).
"""

from __future__ import annotations

import ast
import inspect
import re
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Final

import pytest

from packages.indicators import WINDOW_PARAMS, macd
from packages.strategy_engine import params
from packages.strategy_engine.params import (
    BAR_COUNT_MIN,
    CANONICAL_FORBIDDEN_MARKS,
    CANONICAL_FORM,
    CLOSED_CANDLE_ONLY,
    CONFIG_FILE_PREFIX,
    CONFIG_IDENTITY_KEYS,
    CONFIG_KEYS,
    CONFIG_PARAMS_KEYS,
    CONFIG_PART_SUFFIX,
    CONFIG_SCHEMA,
    DECLARED_ENTRY_KEYS,
    DIGEST_HEX_CHARS,
    EXECUTION_TIMEFRAME_PARAM,
    INDICATOR_PARAM_NAMES,
    MACD_ORDER_BASIS,
    MACD_PART_NAMES,
    MAX_OPEN_POSITIONS_DECLARED,
    PARAM_KIND_BAR_SET,
    PARAM_KIND_BARS,
    PARAM_KIND_COUNT,
    PARAM_KIND_DOMAIN,
    PARAM_KIND_FLAG,
    PARAM_KIND_MULTIPLIER,
    PARAM_KIND_PERCENT,
    PARAM_KIND_TIMEFRAME,
    PARAM_NAME_MAX_CHARS,
    PARAM_SPECS,
    PARAMS_SCHEMA,
    RISK_PCT_CEILING,
    RISK_PCT_DECLARED,
    SIGNAL_TIMEFRAME_PARAM,
    STOP_EXECUTION_MODES,
    STRATEGY_KINDS,
    STRATEGY_MODES,
    STRATEGY_UID_MAX_CHARS,
    STRATEGY_UID_MIN_CHARS,
    TIMEFRAME_TOKEN_MAX_CHARS,
    TIMEFRAME_TOKEN_MIN_CHARS,
    TIMEFRAME_TZ_NAMES,
    TZ_DECLARED_PARAMS,
    UNSUPPORTED_KINDS,
    VALUE_KINDS,
)
from tests.paths import ROOT

TZ_STRATEGIES: Final = ROOT / "docs" / "tz" / "05-strategies.md"
TZ_MARKET_DATA: Final = ROOT / "docs" / "tz" / "03-tinvest-api-contract.md"
ADR_087: Final = ROOT / "docs" / "adr" / "ADR-087-strategy-params-registry-and-carrier-gate.md"
TODO: Final = ROOT / "tasks" / "todo.md"

STRATEGY_PACKAGE: Final = ROOT / "packages" / "strategy_engine"
PARAMS_SOURCE: Final = STRATEGY_PACKAGE / "params.py"
PACKAGE_INIT: Final = STRATEGY_PACKAGE / "__init__.py"

#: Файлы среза: слой, точка импорта пакета и обе проверки.
SLICE_FILES: Final = (PARAMS_SOURCE, PACKAGE_INIT)
SLICE_TEST_FILES: Final = (
    ROOT / "tests" / "unit" / "test_strategy_params.py",
    ROOT / "tests" / "contract" / "test_strategy_params_contract.py",
)

SECTION_HEAD: Final = "## 5.2"
PARAMS_HEADING: Final = "Параметры:"
WINDOWS_HEADING: Final = "окна индикаторов"

#: Backtick-блоки `§5.2`, которые параметрами не являются. Перечень закрыт и назван: это значения
#: доменов, булево значение и адреса из первого абзаца раздела. Если ТЗ назовёт новым именем
#: параметр, которого здесь нет, проверка покраснеет — вычеркнуть новое имя из перечня параметров
#: молча нельзя.
NON_PARAM_TOKENS: Final = {
    "trend": "значение домена `mode`",
    "mean_reversion": "значение домена `mode`",
    "broker_stop_order": "значение домена `stop_execution`",
    "synthetic": "значение домена `stop_execution`",
    "true": "булево значение `confirm_on_closed_candle`",
    "packages/indicators": "адрес пакета из первого абзаца раздела",
    "GetTechAnalysis": "метод брокера из абзаца про сверку индикаторов",
}

#: Машинные имена: под ними живёт формулировка ТЗ, а не выдуманный параметр. Пара закрыта, и
#: каждое имя обязано называть фразу ТЗ в основании своей записи реестра.
MACHINE_PARAM_PAIR: Final = (SIGNAL_TIMEFRAME_PARAM, EXECUTION_TIMEFRAME_PARAM)
MACHINE_NAME_MARK: Final = "машинное имя заводит слой"

#: Имена, которые слой вправе импортировать: стандартная библиотека и общий реестр окон
#: индикаторов. `re` в перечне нет намеренно: грамматику идентификатора и токена слой читает
#: собственными проверками, а второй носитель регулярки разъехался бы с реестром.
ALLOWED_IMPORT_ROOTS: Final = frozenset(
    {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "decimal",
        "hashlib",
        "json",
        "math",
        "pathlib",
        "types",
        "typing",
        # два внутрипроектных модуля: общий реестр окон индикаторов и общий
        # разбор момента с часовым поясом; третьего входа в проект слою не нужно
        "packages.indicators",
        "packages.strategy_engine.contract",
    }
)

#: Чего в слое быть не может: подпроцессы, сети, базы, метрологии, временных файлов, удаления,
#: собственного часового источника. Имена собраны из кусков, чтобы этот файл не содержал
#: запрещаемое целиком.
FORBIDDEN_SOURCE_MARKS: Final = (
    "sub" + "process",
    "s" + "ocket",
    "sqlite" + "3",
    "pick" + "le",
    "temp" + "file",
    "shutil",
    "unlin" + "k",
    "os.rem" + "ove",
    "utc" + "now",
    "now" + "(",
    "pip i" + "nstall",
)

#: Функции, обязанные остаться чистыми от файловой системы: разбор, канонизация, отпечаток,
#: форма документа и проверка идентификаторов. `write_config`, `read_config`, `config_versions`,
#: `catalog_configs` и `catalog_stats` — это носитель, и только он касается диска.
PURE_ANALYTIC_FUNCTIONS: Final = (
    "parse_params",
    "canonical_params",
    "params_hash",
    "encode_config",
    "decode_config",
    "config_text",
    "parse_config_text",
    "require_strategy_uid",
    "require_params_hash",
    "config_path",
    "_check_value",
    "_timeframe_token",
)

FS_CALL_MARKS: Final = frozenset(
    {"read_text", "write_text", "open", "iterdir", "glob", "walk", "exists", "is_dir", "is_file"}
)

#: Что обязано встретиться в тексте оформления: каждое прочтение среза названо.
ADR_MARKERS: Final = (
    "`TZ` §5.2",
    "§3.7",
    "§15",
    "§11.5",
    "R29",
    "PARAMS_HASH_MISMATCH",
    "REQ-strategy-engine-01",
    "REQ-strategy-engine-03",
    "REQ-strategy-ta-01",
    "REQ-arch-05",
    "ADR-056",
    "ADR-057",
    "ADR-077",
    "ADR-080",
    "ADR-086",
    "strategy-params/1",
    "strategy-config/1",
    "trail_atr_mult",
    "реестр `§3.7`",
    "носитель значения",
    "T-206",
)

#: Чего оформление не имеет права объявлять: этот срез не заводит ни таблицы, ни ревизии.
ADR_FORBIDDEN_MARKS: Final = (
    "таблица `strategy_params`",
    "ревизия `0009`",
    "ревизия `0010`",
    "голова `0009`",
)

#: Путь к проверке, названный текстом оформления (тот же приём, что у `ADR-064`).
TEST_PATH_IN_ADR: Final = re.compile(r"tests/[A-Za-z0-9_./\-]*\.py")

#: Строки таблицы границ оформления, которые называют числа слоя, а не границы проверки.
ADR_TABLE_EXCLUSIVE_ROWS: Final = (
    "BAR_COUNT_MIN",
    "STRATEGY_UID_MIN_CHARS",
    "STRATEGY_UID_MAX_CHARS",
    "TIMEFRAME_TOKEN_MIN_CHARS",
    "TIMEFRAME_TOKEN_MAX_CHARS",
    "DIGEST_HEX_CHARS",
    "PARAM_NAME_MAX_CHARS",
    "MAX_OPEN_POSITIONS_DECLARED",
)

# --- границы этого носителя ---------------------------------------------------------------

MIN_REGISTRY_PARAMS: Final = 17
MIN_TZ_NAMED_PARAMS: Final = 15
MIN_MACHINE_PARAMS: Final = 2
MIN_TZ_DECLARED_PARAMS: Final = 3
MIN_BAR_PARAMS: Final = 5
MIN_DOMAIN_PARAMS: Final = 2
MIN_MACD_PARTS: Final = 3
MAX_OPTIONAL_WITHOUT_DEFAULT: Final = 1
MIN_TZ_INTERVAL_NAMES: Final = 16
MIN_SHAPE_REFUSAL_PROBES: Final = 8
MIN_CANONICAL_MARKS: Final = 9
MAX_UNLINK_CALLS: Final = 0
MIN_ADR_MARKERS: Final = 21
MIN_VALUE_KINDS: Final = 5
MIN_UNSUPPORTED_KINDS: Final = 1
MIN_NON_PARAM_TOKENS: Final = 7

#: Таблица границ `ADR-087` §5; литералы в кортеже запрещены AST-пробой.
FLOOR_FORMS_087: Final = (
    MIN_REGISTRY_PARAMS,
    MIN_TZ_NAMED_PARAMS,
    MIN_MACHINE_PARAMS,
    MIN_TZ_DECLARED_PARAMS,
    MIN_BAR_PARAMS,
    MIN_DOMAIN_PARAMS,
    MIN_MACD_PARTS,
    MAX_OPTIONAL_WITHOUT_DEFAULT,
    MIN_TZ_INTERVAL_NAMES,
    MIN_SHAPE_REFUSAL_PROBES,
    MIN_CANONICAL_MARKS,
    MAX_UNLINK_CALLS,
    MIN_ADR_MARKERS,
    MIN_VALUE_KINDS,
    MIN_UNSUPPORTED_KINDS,
    MIN_NON_PARAM_TOKENS,
)

#: Синтаксис значений носителя: типизированная клетка обязана совпасть с родом значения.
CELL_FORM_PROBES: Final = (
    ("ema_fast", "int", 12),
    ("stop_loss_pct", "decimal", Decimal("1.5")),
    (SIGNAL_TIMEFRAME_PARAM, "text", "15MIN"),
    ("confirm_on_closed_candle", "bool", True),
    ("macd", "windows", {"fast": 12, "slow": 26, "signal_period": 9}),
)


# --- чтение ТЗ и исходников --------------------------------------------------------------


def section_52() -> str:
    """Весь раздел `§5.2` — от заголовка до следующего заголовка."""
    text = TZ_STRATEGIES.read_text(encoding="utf-8")
    start = text.index(SECTION_HEAD)
    tail = text[start + len(SECTION_HEAD) :]
    end = tail.index("\n## ")
    return tail[:end]


def params_paragraph() -> str:
    """Абзац `§5.2` «Параметры: …» целиком, до следующего абзаца."""
    section = section_52()
    start = section.index(PARAMS_HEADING)
    tail = section[start:]
    return tail[: tail.index("\n\n")]


def backtick_tokens(text: str) -> list[str]:
    return re.findall(r"`([A-Za-z0-9_/…]+)`", text)


def tz_param_names() -> list[str]:
    """Имена параметров из `§5.2` — backtick-блоки абзаца «Параметры:», в порядке ТЗ.

    Имена читаются блоками, а не нарезкой по запятой: нарезка рвёт имя через перенос строки и
    склеивает первое имя со словами «окна индикаторов» — на этом же споткнулось чтение окон в
    `ADR-056`.
    """
    names: list[str] = []
    for token in backtick_tokens(params_paragraph()):
        if token in NON_PARAM_TOKENS:
            continue
        if re.fullmatch(r"[a-z][a-z0-9_]*", token):
            names.append(token)
    return list(dict.fromkeys(names))


def tz_default_claims() -> list[str]:
    """Фрагменты абзаца `§5.2`, которыми ТЗ объявляет значение по умолчанию."""
    paragraph = params_paragraph().replace("\n", " ")
    return re.findall(r"по умолчанию [^)]*", paragraph)


def tz_interval_names() -> list[str]:
    """Имена интервалов свечей из `§3.7` — реестр принадлежит слою источника данных."""
    block = TZ_MARKET_DATA.read_text(encoding="utf-8")
    start = block.index("Интервалы свечей:")
    window = block[start : block.index("MONTH`", start) + len("MONTH`")]
    listed = window.split(":", 1)[1].replace("\n", " ")
    return [item.strip(" `") for item in listed.split(",") if item.strip(" `")]


def adr_text() -> str:
    return ADR_087.read_text(encoding="utf-8")


#: Заголовок раздела оформления, который держит таблицу границ. Строки читаются только внутри
#: этого раздела и по любой форме имени: строка с именем, которого нет ни в коде, ни в закрытом
#: перечне строк оформления, обязана быть названа, а не спрятана грамматикой разбора.
ADR_BOUNDARY_SECTION: Final = "Границы этого среза"


def adr_boundary_section_lines() -> list[str]:
    """Строки раздела оформления с таблицей границ (от его заголовка до следующего заголовка)."""
    lines = adr_text().splitlines()
    start: int | None = None
    for number, line in enumerate(lines):
        if line.startswith("## ") and ADR_BOUNDARY_SECTION in line:
            start = number + 1
            break
    if start is None:
        raise AssertionError(f"в оформлении нет раздела `{ADR_BOUNDARY_SECTION}` с таблицей границ")
    for number in range(start, len(lines)):
        if lines[number].startswith("## "):
            return lines[start:number]
    return lines[start:]


def adr_boundary_rows() -> dict[str, int]:
    """Таблица границ оформления: строки вида ``| `ИМЯ` | ЧИСЛО | … |`` внутри своего раздела."""
    rows: dict[str, int] = {}
    for line in adr_boundary_section_lines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        name = cells[0].strip("`")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", name):
            continue
        try:
            rows[name] = int(cells[1])
        except ValueError:
            continue
    return rows


def params_source() -> str:
    return PARAMS_SOURCE.read_text(encoding="utf-8")


def params_tree() -> ast.Module:
    return ast.parse(params_source(), filename=str(PARAMS_SOURCE))


def function_node(tree: ast.Module, name: str) -> ast.FunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"в `{PARAMS_SOURCE.name}` нет функции `{name}`")


def import_roots(tree: ast.Module) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module)
    # имена держатся целиком, а не первым компонентом: первый компонент спрягал бы
    # `packages.indicators` и `packages.storage` в одно значение, и запрет обращаться к базе
    # перестал бы что-либо значить
    return roots


def string_constants(tree: ast.Module) -> list[str]:
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]


def declared_base(**overrides: object) -> dict[str, object]:
    """Полный корректный набор объявленных параметров `ta` с подменой значений."""
    base: dict[str, object] = {
        "mode": "trend",
        SIGNAL_TIMEFRAME_PARAM: "15MIN",
        EXECUTION_TIMEFRAME_PARAM: "5MIN",
        "ema_fast": 12,
        "ema_slow": 26,
        "rsi_period": 14,
        "macd": {"fast": 12, "slow": 26, "signal_period": 9},
        "bb_period": 20,
        "bb_dev": 2,
        "atr_period": 14,
        "stop_loss_pct": "1.5",
        "take_profit_pct": "3",
        "trail_atr_mult": "2.5",
        "stop_execution": "broker_stop_order",
    }
    base.update(overrides)
    return base


def parse_declared(**overrides: object) -> params.StrategyParams:
    return params.parse_params(
        kind="ta", params_schema=PARAMS_SCHEMA, declared=declared_base(**overrides)
    )


def sample_config() -> params.StrategyConfig:
    return params.StrategyConfig(
        strategy_uid="contract-ta-0001",
        created_at=datetime(2026, 12, 9, 6, 0, tzinfo=UTC),
        params=parse_declared(),
    )


def assignment_node(tree: ast.Module, name: str) -> ast.stmt:
    """Присваивание модульного уровня по имени цели: `Assign` и `AnnAssign` вместе."""
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == name
        ):
            return node
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            return node
    raise AssertionError(f"присваивания `{name}` на уровне модуля нет")


def floor_names_in_probe() -> set[str]:
    """Имена границ, перечисленные в `FLOOR_FORMS_087` этого файла (AST, без литералов)."""
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(__file__))
    found: set[str] = set()
    for node in ast.walk(tree):
        targets: list[ast.expr]
        value: ast.expr | None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign):
            # границы объявлены с `Final`: это `AnnAssign`, а не `Assign`, и цель у него одна
            targets, value = [node.target], node.value
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name) and target.id == "FLOOR_FORMS_087":
                if not isinstance(value, ast.Tuple):
                    raise AssertionError("FLOOR_FORMS_087 обязан быть кортежем")
                for element in value.elts:
                    assert isinstance(element, ast.Name), (
                        "граница в FLOOR_FORMS_087 записана литералом: проверка перестала читать "
                        "число из имени"
                    )
                    found.add(element.id)
    return found


# --- 1. реестр параметров против `TZ` §5.2 ------------------------------------------------


def test_реестр_параметров_совпадает_с_ТЗ_в_обе_стороны() -> None:
    """Ни параметра, которого ТЗ не называет, ни названного ТЗ — без записи в реестре.

    Машинные имена (`signal_timeframe`, `execution_timeframe`) — единственные, которых в тексте
    ТЗ нет: под ними живёт формулировка «таймфрейм сигнала» / «таймфрейм исполнения», и каждое
    такое имя обязано называть её в основании своей записи. Иначе «параметр конфигурации» мог бы
    появиться из кода, а не из контракта.
    """
    named = tz_param_names()
    registry = tuple(PARAM_SPECS)

    assert set(registry) - set(named) == set(MACHINE_PARAM_PAIR)
    assert set(named) - set(registry) == set()
    assert len(registry) >= MIN_REGISTRY_PARAMS
    assert len(named) >= MIN_TZ_NAMED_PARAMS
    assert len(set(registry) - set(named)) >= MIN_MACHINE_PARAMS

    paragraph = params_paragraph().replace("\n", " ")
    for name in set(registry) - set(named):
        assert name in MACHINE_PARAM_PAIR, f"машинное имя `{name}` не объявлено закрытой парой"
        basis = PARAM_SPECS[name].basis
        assert (
            MACHINE_NAME_MARK in basis
        ), f"основание записи `{name}` не объявляет имя машинным: {basis}"
        wording = TIMEFRAME_TZ_NAMES[name]
        assert wording in paragraph, f"формулировка ТЗ `{wording}` пропала из абзаца «Параметры:»"
        assert wording in basis, f"основание записи `{name}` не называет фразу ТЗ `{wording}`"

    tokens = set(backtick_tokens(section_52()))
    for token, reason in NON_PARAM_TOKENS.items():
        assert token in tokens, f"в `§5.2` не нашёлся блок `{token}` ({reason})"
    assert len(NON_PARAM_TOKENS) >= MIN_NON_PARAM_TOKENS

    for name, spec in PARAM_SPECS.items():
        assert spec.basis.startswith(
            "`§5.2`"
        ), f"основание записи `{name}` не ссылается на `§5.2`: {spec.basis}"


def test_домены_значений_перечислены_ТЗ_в_обе_стороны() -> None:
    """Домены `mode` и `stop_execution` заведены перечислением `§5.2`, а не выдумкой слоя.

    Сузить или расширить домен — значит принять или отвергнуть режим, которого контракт не
    называет; `REQ-strategy-ta-03` к тому же запрещает смешивать способы исполнения в одной
    стратегии, поэтому второй режим («смешанный») в домене появиться не может.
    """
    tokens = set(backtick_tokens(section_52()))
    for value in (*STRATEGY_MODES, *STOP_EXECUTION_MODES):
        assert value in tokens, f"значение домена `{value}` не названо `§5.2`"
    assert set(PARAM_SPECS["mode"].domain) == set(STRATEGY_MODES)
    assert set(PARAM_SPECS["stop_execution"].domain) == set(STOP_EXECUTION_MODES)
    assert "mixed" not in STOP_EXECUTION_MODES
    assert "both" not in STOP_EXECUTION_MODES
    domains = [name for name, spec in PARAM_SPECS.items() if spec.kind == PARAM_KIND_DOMAIN]
    assert sorted(domains) == ["mode", "stop_execution"]
    assert len(domains) >= MIN_DOMAIN_PARAMS
    for name in domains:
        assert PARAM_SPECS[name].required, f"доменный параметр `{name}` стал необязательным"


# --- 2. значения по умолчанию -------------------------------------------------------------


def test_значения_по_умолчанию_это_числа_ТЗ_и_их_ровно_столько_сколько_объявлено() -> None:
    """Ни одного значения по умолчанию сверх объявленных ТЗ, и числа читаются из текста.

    `§5.2` объявляет три значения: `0.5%` с потолком `2%`, `1` на стратегию и `true`. Числа
    вынимаются из текста и сравниваются с константами слоя: правка таблицы ТЗ обязана покраснить
    CI, а не разъехаться с кодом. Подстановка четвёртого «очевидного» значения красна ровно так
    же, как пропажа объявленного.
    """
    claims = tz_default_claims()
    assert len(claims) == len(
        TZ_DECLARED_PARAMS
    ), f"ТЗ объявил значений по умолчанию: {len(claims)}; слой держит: {len(TZ_DECLARED_PARAMS)}"
    joined = " ".join(claims)
    assert f"по умолчанию {RISK_PCT_DECLARED}%" in joined
    assert f"потолок {RISK_PCT_CEILING}%" in joined
    assert f"по умолчанию {MAX_OPEN_POSITIONS_DECLARED} " in joined
    assert f"по умолчанию `{str(CLOSED_CANDLE_ONLY).lower()}`" in joined

    declared = [name for name, spec in PARAM_SPECS.items() if spec.declared_default is not None]
    assert sorted(declared) == sorted(TZ_DECLARED_PARAMS)
    assert len(declared) >= MIN_TZ_DECLARED_PARAMS
    assert PARAM_SPECS["risk_per_trade_pct"].ceiling == RISK_PCT_CEILING

    # Объявленное ТЗ значение обязано проходить проверку собственной записи: иначе слой подставил
    # бы то, что отверг бы при явном объявлении того же значения. Путь — публичный: значение
    # объявляется явно, и имя перестаёт числиться в подставленных.
    for name in TZ_DECLARED_PARAMS:
        explicit_default = params.parse_params(
            kind="ta",
            params_schema=PARAMS_SCHEMA,
            declared=declared_base(**{name: PARAM_SPECS[name].declared_default}),
        )
        assert (
            name not in explicit_default.applied_defaults
        ), f"явно объявленное значение `{name}` всё равно числится подставленным"
        assert explicit_default.values[name] == PARAM_SPECS[name].declared_default

    # Ни у одного окна индикатора значения по умолчанию нет: окна берутся из конфигурации
    # стратегии (`REQ-strategy-engine-03`, `ADR-056` п. 2).
    for name in INDICATOR_PARAM_NAMES:
        assert PARAM_SPECS[name].declared_default is None, f"у окна `{name}` появилось значение"

    # Подставленные ТЗ-значения не создают новой версии: «по умолчанию» и явное число — один
    # смысл, и `REQ-strategy-engine-01` читается про смысл, а не про способ записи.
    explicit = params.parse_params(
        kind="ta",
        params_schema=PARAMS_SCHEMA,
        declared=declared_base(
            risk_per_trade_pct="0.5", max_open_positions=1, confirm_on_closed_candle=True
        ),
    )
    implicit = parse_declared()
    assert explicit.digest == implicit.digest
    assert implicit.applied_defaults
    assert set(implicit.applied_defaults) == set(TZ_DECLARED_PARAMS)
    assert not explicit.applied_defaults


def test_единственный_параметр_без_значения_назван_и_он_один() -> None:
    """`trail_atr_mult` — единственный параметр, отсутствие которого законно и не подменяется.

    `§5.2` не объявляет для него значения по умолчанию, а `REQ-strategy-ta-03` допускает способ
    `broker_stop_order`, при котором локальное сопровождение позиции не работает. Требовать для
    него значение — значит заставлять оператора писать параметр, который выбранный способ не
    читает; подставлять же ему число слой не вправе. Отсутствие читается словами (`has` /
    `optional`), а не нулём, и случай обязан быть назван оформлением.
    """
    quiet = [
        name
        for name, spec in PARAM_SPECS.items()
        if not spec.required and spec.declared_default is None
    ]
    assert quiet == ["trail_atr_mult"], f"набор параметров без значения изменился: {quiet}"
    assert len(quiet) <= MAX_OPTIONAL_WITHOUT_DEFAULT
    assert "`trail_atr_mult`" in params_paragraph()
    assert "trail_atr_mult" in adr_text()
    for name, spec in PARAM_SPECS.items():
        if not spec.required:
            assert name in (*TZ_DECLARED_PARAMS, *quiet), (
                f"необязательный параметр `{name}` не объявлен ни ТЗ-значением, ни названным "
                f"исключением"
            )

    full = parse_declared()
    trimmed = dict(declared_base())
    trimmed.pop("trail_atr_mult")
    lean = params.parse_params(kind="ta", params_schema=PARAMS_SCHEMA, declared=trimmed)
    assert full.has("trail_atr_mult")
    assert lean.optional("trail_atr_mult") is None
    assert full.optional("trail_atr_mult") == Decimal("2.5")
    assert full.digest != lean.digest, "отсутствие параметра обязано давать другую версию"
    assert len(lean.values) == len(full.values) - 1


# --- 3. окна индикаторов: второго списка не будет -----------------------------------------


def test_окна_индикаторов_приходят_из_пакета_и_сверяются_с_ТЗ_в_обе_стороны() -> None:
    """Ни имени окна, придуманного конфигурацией, ни оконного имени ТЗ — без записи.

    Реестр окон принадлежит `packages/indicators` (`ADR-056`): конфигурация обязана брать имена
    оттуда, иначе два списка разъехались бы молча, а стратегия читала бы окно, которого
    индикаторный слой не рассчитывает. Подпись `macd` — второй конец той же сверки: три части
    записаны именами аргументов индикатора, а не выдуманным набором.
    """
    assert set(INDICATOR_PARAM_NAMES) == set(WINDOW_PARAMS)
    assert set(INDICATOR_PARAM_NAMES) <= set(PARAM_SPECS)

    # второй список окон ловится не составом (копия совпадёт по составу), а способом построения:
    # запись обязана ссылаться на общий реестр пакета, а литеральный перечень имён — нет
    window_assignment = assignment_node(params_tree(), "INDICATOR_PARAM_NAMES")
    used_names = {node.id for node in ast.walk(window_assignment) if isinstance(node, ast.Name)}
    assert (
        "WINDOW_PARAMS" in used_names
    ), "список окон конфигурации больше не строится из общего реестра `packages/indicators`"
    literal_copies = [
        node.elts
        for node in ast.walk(params_tree())
        if isinstance(node, ast.List | ast.Tuple | ast.Set)
        and sum(
            1
            for item in node.elts
            if isinstance(item, ast.Constant)
            and isinstance(item.value, str)
            and item.value in set(WINDOW_PARAMS)
        )
        >= 4
    ]
    assert not literal_copies, f"в слое появился литеральный перечень окон: {literal_copies}"

    paragraph = params_paragraph()
    window_tail = paragraph[paragraph.index(WINDOWS_HEADING) :]
    listed = [name for name in dict.fromkeys(backtick_tokens(window_tail)) if name in WINDOW_PARAMS]
    assert set(listed) == set(WINDOW_PARAMS), f"окна `§5.2` разошлись с реестром: {listed}"

    bars = [name for name, spec in PARAM_SPECS.items() if spec.kind == PARAM_KIND_BARS]
    assert sorted(bars) == sorted(set(WINDOW_PARAMS) - {"macd", "bb_dev"})
    assert len(bars) >= MIN_BAR_PARAMS
    assert PARAM_SPECS["macd"].kind == PARAM_KIND_BAR_SET
    assert PARAM_SPECS["bb_dev"].kind == PARAM_KIND_MULTIPLIER

    # первый параметр `macd` — сам ряд; части окна идут за ним и читаются по подписи
    signature = list(inspect.signature(macd).parameters)[1:]
    assert set(signature) == set(
        MACD_PART_NAMES
    ), f"части `macd` разошлись с подписью индикатора: {signature}"
    assert len(MACD_PART_NAMES) >= MIN_MACD_PARTS
    assert "ADR-056" in MACD_ORDER_BASIS
    assert "ADR-056" in adr_text()

    for name in INDICATOR_PARAM_NAMES:
        spec = PARAM_SPECS[name]
        assert spec.basis.startswith("`§5.2`")
        assert spec.required
        assert set(spec.domain) == set(), f"у окна `{name}` появился домен вместо окна бара"
    assert set(UNSUPPORTED_KINDS) & set(STRATEGY_KINDS) == set()
    assert len(UNSUPPORTED_KINDS) >= MIN_UNSUPPORTED_KINDS


# --- 4. реестр интервалов `§3.7` ----------------------------------------------------------


def test_реестра_интервалов_в_слое_нет_а_форма_токена_накрывает_написания_ТЗ() -> None:
    """Слой не держит копию `§3.7` — и не имеет права отвергнуть интервал, который `§3.7` называет.

    Две половины одной границы. Второй список имён интервалов в конфигурации разъехался бы с
    реестром источника данных молча (`ADR-056` п. 6, `ADR-086` п. 3), но и форма токена не имеет
    права оказаться уже ТЗ: отказ настоящему написанию выглядел бы как «некорректное значение
    параметра» для корректного интервала. Принадлежность полному перечню `§3.7` решает загрузчик
    истории (`T-206`) — `ADR-087` называет это границей, и проба ниже её показывает.
    """
    intervals = tz_interval_names()
    assert len(intervals) >= MIN_TZ_INTERVAL_NAMES

    tree = params_tree()
    held = [name for name in intervals if name in string_constants(tree)]
    assert held == [], f"слой держит имена интервалов `§3.7`: {held}"
    for name in (SIGNAL_TIMEFRAME_PARAM, EXECUTION_TIMEFRAME_PARAM):
        assert (
            PARAM_SPECS[name].domain == ()
        ), f"запись `{name}` начала держать список имён интервалов"
        assert PARAM_SPECS[name].kind == PARAM_KIND_TIMEFRAME

    for name in intervals:
        parsed = parse_declared(**{SIGNAL_TIMEFRAME_PARAM: name})
        assert (
            parsed.values[SIGNAL_TIMEFRAME_PARAM] == name
        ), f"написание `§3.7` `{name}` отвергнуто конфигурацией"
        assert parsed.values[EXECUTION_TIMEFRAME_PARAM] == "5MIN"

    junk = ("5min", "5 MIN", "МИН", "1.5MIN", "", "5MIN ", "MIN5", "05MIN", "5minX")
    assert len(junk) >= MIN_SHAPE_REFUSAL_PROBES
    for value in junk:
        with pytest.raises(params.StrategyParamsError) as caught:
            parse_declared(**{EXECUTION_TIMEFRAME_PARAM: value})
        assert EXECUTION_TIMEFRAME_PARAM in str(caught.value)

    shape_only = parse_declared(**{EXECUTION_TIMEFRAME_PARAM: "15M"}).values[
        EXECUTION_TIMEFRAME_PARAM
    ]
    assert shape_only == "15M"
    assert (
        shape_only not in intervals
    ), "граница «форма токена не доказывает принадлежность `§3.7`» перестала быть достижимой"
    assert TIMEFRAME_TOKEN_MIN_CHARS <= len("15M") <= TIMEFRAME_TOKEN_MAX_CHARS
    assert f"{TIMEFRAME_TOKEN_MIN_CHARS}…{TIMEFRAME_TOKEN_MAX_CHARS}" in adr_text() or (
        "формой токена" in adr_text()
    )


# --- 5. формы записи и отпечаток ----------------------------------------------------------


def test_формы_записи_и_наборы_клеток_заперты_и_названы_оформлением() -> None:
    """Строки форм — один раз в коде и обязательны в оформлении.

    Отпечаток версии зависит от формы: молча поднять форму — значит сделать прежние версии
    нечитаемыми или, что хуже, сравнимыми с другими. Поэтому строки заперты здесь, а оформление
    обязано их называть.
    """
    assert PARAMS_SCHEMA == "strategy-params/1"
    assert CONFIG_SCHEMA == "strategy-config/1"
    assert CANONICAL_FORM == "strategy-params-canonical/1"
    assert CONFIG_KEYS == ("config_schema", "identity", "params")
    assert CONFIG_IDENTITY_KEYS == ("strategy_uid", "created_at")
    assert CONFIG_PARAMS_KEYS == ("params_schema", "kind", "declared", "params_hash")
    assert DECLARED_ENTRY_KEYS == ("name", "kind", "value")
    assert len(VALUE_KINDS) >= MIN_VALUE_KINDS

    doc = params.encode_config(sample_config())
    assert set(doc) == set(CONFIG_KEYS)
    identity = doc["identity"]
    assert isinstance(identity, dict)
    assert set(identity) == set(CONFIG_IDENTITY_KEYS)
    section = doc["params"]
    assert isinstance(section, dict)
    assert set(section) == set(CONFIG_PARAMS_KEYS)
    rows = section["declared"]
    assert isinstance(rows, list)
    assert rows
    for row in rows:
        assert isinstance(row, dict)
        assert set(row) == set(DECLARED_ENTRY_KEYS)

    for name, kind, value in CELL_FORM_PROBES:
        entry = params.encode_entry(name, value)
        assert set(entry) == set(DECLARED_ENTRY_KEYS)
        assert entry["kind"] == kind
        decoded_name, decoded_value = params.decode_entry(
            entry, where="клетка объявленного значения"
        )
        assert decoded_name == name
        assert decoded_value == value

    adr = adr_text()
    for marker in (PARAMS_SCHEMA, CONFIG_SCHEMA, CANONICAL_FORM, CONFIG_PART_SUFFIX):
        assert marker in adr, f"оформление не называет форму `{marker}`"


def test_отпечаток_версии_считается_один_раз_и_файл_его_не_переопределяет() -> None:
    """`R29 PARAMS_HASH_MISMATCH` живёт кодом: файл, называющий чужой отпечаток, отвергается.

    Клетка `params_hash` в документе — не источник истины, а подпись: слой пересчитывает
    отпечаток и сверяет. Иначе правка одного числа в файле меняла бы версию параметров, не
    порождая новой (`REQ-strategy-engine-01`), а прогон ссылался бы на набор, которого нет.
    """
    config = sample_config()
    text = params.config_text(config)
    assert (
        params.params_hash(kind="ta", params_schema=PARAMS_SCHEMA, values=config.params.values)
        == config.digest
    )
    assert params.canonical_params(
        kind="ta", params_schema=PARAMS_SCHEMA, values=config.params.values
    ).startswith(CANONICAL_FORM)

    tampered = text.replace(f'"{config.digest}"', f'"{DIGEST_HEX_CHARS * "0"}"', 1)
    with pytest.raises(params.StrategyParamsDocumentError) as caught:
        params.parse_config_text(tampered)
    assert "PARAMS_HASH_MISMATCH" in str(caught.value)

    foreign = text.replace(CONFIG_SCHEMA, "strategy-config/2", 1)
    with pytest.raises(params.StrategyParamsDocumentError) as caught:
        params.parse_config_text(foreign)
    assert CONFIG_SCHEMA in str(caught.value)

    assert len(CANONICAL_FORBIDDEN_MARKS) >= MIN_CANONICAL_MARKS
    assert len(config.digest) == DIGEST_HEX_CHARS
    for mark in CANONICAL_FORBIDDEN_MARKS:
        assert mark not in config.strategy_uid
        assert mark not in config.params.mode()


def test_идентификаторы_и_границы_чисел_остаются_закрытыми() -> None:
    """Ни одного числа «на глаз»: границы баров, процентов, множителей и идентификаторов — общие.

    `TZ` §15 запрещает `float` для денег и процентов, поэтому процент и множитель читаются
    `Decimal`, а окно бара — целым. Второго набора границ в слое быть не может: правка одной
    обязана покраснить и проверку, и оформление.
    """
    assert BAR_COUNT_MIN == 1
    assert PARAM_SPECS["rsi_period"].floor == BAR_COUNT_MIN
    assert PARAM_SPECS["max_open_positions"].floor == BAR_COUNT_MIN
    assert STRATEGY_UID_MIN_CHARS < STRATEGY_UID_MAX_CHARS
    assert len(max(PARAM_SPECS, key=len)) < PARAM_NAME_MAX_CHARS
    for spec in PARAM_SPECS.values():
        if spec.kind in (PARAM_KIND_BARS, PARAM_KIND_COUNT):
            assert isinstance(spec.floor, int)
            assert not isinstance(spec.floor, bool)
        if spec.kind in (PARAM_KIND_PERCENT, PARAM_KIND_MULTIPLIER):
            assert isinstance(spec.floor, Decimal)
        if spec.kind == PARAM_KIND_FLAG:
            assert spec.declared_default is CLOSED_CANDLE_ONLY
    assert {spec.kind for spec in PARAM_SPECS.values()} <= set(params.PARAM_KINDS)

    for bad in ("", "S-1", "та-0001", "a" * (STRATEGY_UID_MAX_CHARS + 1)):
        with pytest.raises(params.StrategyParamsSetupError):
            params.require_strategy_uid(bad)
    for bad in ("zz", "ZZ" * 40, "0" * (DIGEST_HEX_CHARS - 1)):
        with pytest.raises(params.StrategyParamsSetupError):
            params.require_params_hash(bad)


# --- 6. границы, оформление, чистота слоя ------------------------------------------------


def test_границы_среза_сверяются_с_таблицей_оформления_без_литералов() -> None:
    """Число каждой границы сверяется таблицей `ADR-087`; литералы границ в проверке запрещены."""
    rows = adr_boundary_rows()
    expected = {
        "MIN_REGISTRY_PARAMS": MIN_REGISTRY_PARAMS,
        "MIN_TZ_NAMED_PARAMS": MIN_TZ_NAMED_PARAMS,
        "MIN_MACHINE_PARAMS": MIN_MACHINE_PARAMS,
        "MIN_TZ_DECLARED_PARAMS": MIN_TZ_DECLARED_PARAMS,
        "MIN_BAR_PARAMS": MIN_BAR_PARAMS,
        "MIN_DOMAIN_PARAMS": MIN_DOMAIN_PARAMS,
        "MIN_MACD_PARTS": MIN_MACD_PARTS,
        "MAX_OPTIONAL_WITHOUT_DEFAULT": MAX_OPTIONAL_WITHOUT_DEFAULT,
        "MIN_TZ_INTERVAL_NAMES": MIN_TZ_INTERVAL_NAMES,
        "MIN_SHAPE_REFUSAL_PROBES": MIN_SHAPE_REFUSAL_PROBES,
        "MIN_CANONICAL_MARKS": MIN_CANONICAL_MARKS,
        "MAX_UNLINK_CALLS": MAX_UNLINK_CALLS,
        "MIN_ADR_MARKERS": MIN_ADR_MARKERS,
        "MIN_VALUE_KINDS": MIN_VALUE_KINDS,
        "MIN_UNSUPPORTED_KINDS": MIN_UNSUPPORTED_KINDS,
        "MIN_NON_PARAM_TOKENS": MIN_NON_PARAM_TOKENS,
    }
    missing = sorted(set(expected) - set(rows))
    assert not missing, f"строки границ пропали из таблицы оформления: {missing}"
    for name, value in expected.items():
        assert (
            rows[name] == value
        ), f"строка `{name}`: оформление ждёт {rows[name]}, код даёт {value}"
    extra = set(rows) - set(expected)
    assert extra <= set(
        ADR_TABLE_EXCLUSIVE_ROWS
    ), f"строки таблицы границ назвать нечем: {sorted(extra - set(ADR_TABLE_EXCLUSIVE_ROWS))}"
    assert (
        set(rows) == set(expected) | set(ADR_TABLE_EXCLUSIVE_ROWS)
    ), f"таблица границ разошлась с закрытым перечнем строк: {sorted(set(rows) ^ (set(expected) | set(ADR_TABLE_EXCLUSIVE_ROWS)))}"
    assert len(rows) == len(expected) + len(ADR_TABLE_EXCLUSIVE_ROWS)
    assert floor_names_in_probe() == set(expected)
    assert len(FLOOR_FORMS_087) == len(expected)


def test_оформление_называет_основания_носителя_и_не_объявляет_таблицы() -> None:
    """Оформление обязано назвать каждое прочтение среза и не объявлять ни таблицы, ни ревизии.

    Носитель значения выбран файловым (`ADR-080`, `ADR-086`), а не таблицей схемы: состояние
    экземпляра и его жизненный цикл — следующая половина `T-402`, требующая ревизии Alembic, слоты
    которой забронированы (`ADR-051`: голова `0008`). Поэтому оформление имеет право назвать
    остаток словами, но не вправе объявить таблицу или ревизию сделанными.
    """
    adr = adr_text()
    for marker in ADR_MARKERS:
        assert marker in adr, f"оформление не называет `{marker}`"
    assert len(ADR_MARKERS) >= MIN_ADR_MARKERS
    for marker in ADR_FORBIDDEN_MARKS:
        assert marker not in adr, f"оформление объявляет запрещённое: `{marker}`"
    assert "`T-402`" in adr
    assert "срез `R1`" in adr
    assert "R29" in adr
    assert "PARAMS_HASH_MISMATCH" in adr

    todo = TODO.read_text(encoding="utf-8")
    assert "`T-402`" in todo, "карточка `T-402` пропала из `tasks/todo.md`"
    assert "R1" in todo


def test_слой_не_читает_файлов_вне_носителя_не_создаёт_каталогов_и_ничего_не_удаляет() -> None:
    """Разбор, канонизация и отпечаток не знают о файловой системе; носитель ничего не удаляет.

    Каталог носителя заводит оператор: слой, создающий каталоги, начинает операцию за человека и
    превращает «каталога нет» в половину сделанного (`ADR-080` п. 6, `ADR-086` п. 8). Удаление
    версии параметров — отдельное названное действие, которого в этом срезе нет:
    `REQ-strategy-engine-01` требует копить версии, а молча удалить опубликованную версию —
    значит стереть основание воспроизводимости прогона.
    """
    tree = params_tree()
    source = params_source()

    for name in PURE_ANALYTIC_FUNCTIONS:
        node = function_node(tree, name)
        calls: set[str] = set()
        for call in ast.walk(node):
            if isinstance(call, ast.Call):
                if isinstance(call.func, ast.Attribute):
                    calls.add(call.func.attr)
                elif isinstance(call.func, ast.Name):
                    calls.add(call.func.id)
        touched = sorted(calls & FS_CALL_MARKS)
        assert not touched, f"функция `{name}` обратилась к файловой системе: {touched}"

    removals = len(re.findall(r"\bunlink\b|\bshutil\b|\bos\.remove\b", source))
    assert removals <= MAX_UNLINK_CALLS, f"слой удаляет файлы ({removals} обращений)"
    assert "mkdir" not in source, "слой создаёт каталоги — операцию обязан начинать оператор"
    for mark in FORBIDDEN_SOURCE_MARKS:
        assert mark not in source, f"в слое встречается запрещённое `{mark}`"

    roots = import_roots(tree)
    outside = sorted(roots - set(ALLOWED_IMPORT_ROOTS))
    assert not outside, f"импорты слоя вышли из закрытого перечня: {outside}"

    publish = ast.unparse(function_node(tree, "write_config"))
    assert ".replace(" in publish, "публикация версии перестала быть атомарной"
    # `ast.unparse` сохраняет имена, а не значения констант: проверяется, что публикация пишет
    # временное имя из `CONFIG_PART_SUFFIX` и только потом переименовывает его в версия-файл
    assert (
        "CONFIG_PART_SUFFIX" in publish
    ), "публикация версии перестала писать временное имя перед переименованием"
    assert ".exists()" in publish, "публикация перестала отказывать на уже опубликованной версии"
    path_node = function_node(tree, "config_path")
    assert "CONFIG_FILE_PREFIX" in ast.unparse(
        path_node
    ), "имя файла версии перестало собираться из константы префикса"
    # тот же префикс литералом внутри построения пути — второй источник грамматики имени
    literal_prefix = [
        node.value
        for node in ast.walk(path_node)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value.startswith(CONFIG_FILE_PREFIX)
    ]
    assert not literal_prefix, f"префикс имени версии записан литералом: {literal_prefix}"
    read_back = ast.unparse(function_node(tree, "read_config"))
    assert ".digest" in read_back, "чтение версии перестала сверять имя файла с содержимым"


def test_оформление_называет_только_существующие_проверки() -> None:
    """Пути проверок, названные `ADR-087`, лежат на диске: несуществующий файл неотличим от снятой
    проверки (тот же приём реальности ссылок, что у `ADR-064` и у контракта `ADR-080`/`ADR-086`).
    """
    missing = [
        candidate
        for candidate in sorted(set(TEST_PATH_IN_ADR.findall(adr_text())))
        if not (ROOT / candidate).is_file()
    ]
    assert not missing, f"оформление называет проверку, которой нет на диске: {missing}"


def test_в_файлах_среза_нет_подавлений_проверок() -> None:
    """База подавлений остаётся 14: файлы среза и обе проверки не глушат сигналы."""
    needles = ("no" + "qa", "nose" + "c", "type:" + " ignore", "pragma:" + " no cover")
    for path in (*SLICE_FILES, *SLICE_TEST_FILES):
        assert path.is_file(), f"файла среза `{path}` нет"
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            assert needle not in text, f"в `{path.name}` появилось подавление `{needle}`"
