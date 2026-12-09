"""Конфигурация параметров стратегии `ta`: закрытый реестр `TZ` §5.2, разбор, отпечаток версии
и файловый носитель этой версии (`ADR-087`, задача `T-402` срез `R1`).

Модуль отвечает на один вопрос: «какие параметры имеет экземпляр стратегии и какое у каждого
значение». До этого среза ответа не было ни у одного слоя: `ADR-056` п. 4 отказал индикаторному
слою в значениях по умолчанию («окна берутся из конфигурации стратегии, а носитель `params`
появляется с `T-402`»), `ADR-057` оставил в `contract.py` только вход и выход стратегии, прямо
написав, что «`R29 PARAMS_HASH_MISMATCH` и канонизация `params` относятся к конфигурации
экземпляра, а её носитель — `T-402`». Пока носителя не было, у семи окон `§5.2` не было
легального источника: слой обязан был либо подставить число (запрещено), либо отказаться
работать. Этот срез заводит источник.

Что закреплено модулем:

1. **Реестр параметров закрыт и читается из `§5.2` в обе стороны** (`PARAM_SPECS`, 17 записей).
   Пятнадцать имён `§5.2` написаны в тексте как есть, ещё два (`signal_timeframe`,
   `execution_timeframe`) ТЗ называет словами («таймфрейм сигнала», «таймфрейм исполнения») —
   машинные имена этих параметров заводит слой, и контракт сверяет пару «словесное название
   `§5.2` → машинное имя», чтобы параметр ТЗ не потерялся и не родился лишний.
2. **Неизвестный параметр — отказ создания стратегии, а не «игнорируем»**
   (`REQ-strategy-engine-03`). Отсутствующий обязательный и лишняя клетка документа отвергаются
   тем же классом отказа: «гейт не смотрел» неотлично от «гейт не нашёл».
3. **Версия схемы живёт в `params`** (та же строка `REQ-strategy-engine-03):
   `params_schema` = `strategy-params/1`. Версия входит в отпечаток значений: две записи,
   выпущенные разными версиями формы, нельзя сравнить как «те же параметры».
4. **У окон нет значений по умолчанию** — набор имён окон берётся из `packages.indicators`
   (`INDICATOR_PARAM_NAMES` = ключи `WINDOW_PARAMS`), а не переписывается вторым списком: семь
   имён `§5.2` имеют ровно один носитель в репозитории. Дробное, нулевое, отрицательное окно,
   `bool` и строка вместо числа отвергаются; `bb_dev = 0` законен (`ADR-056`: полосы сливаются
   со средней), а окно баров обязано быть не меньше единицы.
5. **Значения по умолчанию — ровно те три, которые объявляет ТЗ**: `risk_per_trade_pct`
   (`0.5`, потолок `2`), `max_open_positions` (`1`), `confirm_on_closed_candle` (`true`). Числа
   читаются контрактом из текста `§5.2`, а слой обязан назвать список заполненных имён
   (`applied_defaults`). Ни одно окно, ни один домен и ни один отсутствующий необязательный
   параметр ничем не заполняются: отсутствие остаётся отсутствием, а не нулём (`ADR-060`).
6. **`confirm_on_closed_candle: false` отвергается** (`REQ-strategy-ta-01`): сигнала по незакрытой
   свече быть не может, и у движка стратегии режима расчёта по незакрытой свече нет (`ADR-057`:
   `bar_close_assumption` стратегиям M1 запрещён).
7. **Способ исполнения стопа — одно значение домена** (`REQ-strategy-ta-03` запрещает смешение
   `broker_stop_order` и `synthetic` в одной стратегии).
8. **`params_hash` считается, а не объявляется**: `sha256` по каноническому материалу
   `strategy-params-canonical/1` (версия формы, `kind`, `params_schema`, эффективные значения по
   сортировке имён, числа — по значению). Это носитель `params_hash` из `REQ-strategy-engine-01`
   («новая версия параметров») и основания `R29 PARAMS_HASH_MISMATCH`. Порядок ключей и написание
   числа (`0.5` против `0.50`) на отпечаток не влияют, любое содержательное различие — влияет.
9. **Носитель версии — файловый каталог** по образцу принятого решения заказчика о значении
   прогона (`ADR-080`) и о манифесте датасета (`ADR-086`): закрытая форма `strategy-config/1`,
   публикация один раз (имя файла несёт отпечаток версии), чтение каталога целиком списком всех
   находок. Таблицы схемы нет: слоты Alembic `0009`/`0010` забронированы (`ADR-051`), а завод
   таблицы под конфигурацию — решение заказчика, не выбор агента.
10. **Гигиена разбора JSON**: `parse_float=Decimal` (`§15` запрещает `float` для денег, а `float`
    дошёл бы до отпечатка и сделал бы его зависящим от двоичного представления), повторный ключ
    объекта — отказ (иначе «последнее значение победило» было бы тихой правкой параметра),
    `NaN`/`Infinity` — отказ.

Чего здесь сознательно нет (границы, а не недоделка):

- **жизненного цикла экземпляра, контуров `sandbox`/`paper`/`production`, реестра экземпляров,
  таблицы событий стратегии и загрузки состояния** (`REQ-arch-05…07`, `REQ-strategy-engine-01`
  целиком, `AC-strategy-engine-01`) — это следующая половина `T-402`; контур живёт в конфигурации
  оператора (`packages/common/config.py`, `Contour`) и в БД, вторым носителем в этом модуле он не
  становится, и проба это держит;
- **документа JSON-Schema**: `REQ-strategy-engine-03` говорит «валидируются JSON-Schema», а здесь
  правила живёт один закрытый реестр. Расхождение формы названо: сгенерировать схему из реестра —
  второй носитель тех же чисел, разошедшийся бы молча, а валидатор схемы — новая зависимость,
  состав заперт двумя файлами блокировки (`ADR-077`), и решение о ней принимает заказчик;
- **правил входа** (`§5.2`: «логическая комбинация условий, фиксируется как декларативная
  конфигурация, а не код»): словаря условий у `strategy-ta` (`T-405`) ещё нет, и слой не вправе
  его изобретать. В схеме v1 этого поля нет, и ключ вида `entry_rules` отвергается как неизвестный
  параметр; приход правил — это новая версия схемы (`strategy-params/2`), а не тихое расширение
  перечня;
- **значений `seed`** (`§5` упоминает «seed в `params`» для случайных величин): у `ta` случайных
  величин нет, и числа зерна в реестре нет — оно появится вместе с параметром, названным ТЗ;
- **потолков окнам индикаторов**: `§5.2` их не называет, и слой не подставляет. Граница названа
  контрактом и не закрыта выдуманным числом;
- **диапазонов `stop_loss_pct`, `take_profit_pct`, `trail_atr_mult`**: `§5.2` держит только знак и
  смысл; потолок `2` назван ТЗ лишь для `risk_per_trade_pct`.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from types import MappingProxyType
from typing import Final

from packages.indicators import WINDOW_PARAMS
from packages.strategy_engine.contract import require_aware_moment

# --- закрытые написания формы -------------------------------------------------------------

#: Версия схемы параметров. Она обязана лежать внутри `params`: `REQ-strategy-engine-03` —
#: «версия схемы хранится в `params`». Поднять версию «молча» нельзя: форма читается контрактом
#: как `[a-z][a-z-]*/[0-9]+`, и запись другой версии не сравнивается с этой как «те же параметры».
PARAMS_SCHEMA: Final = "strategy-params/1"

#: Форма документа-носителя (тот же приём, что `run-record/1` у `ADR-080` и `dataset-manifest/1`
#: у `ADR-086`): версия входит в тело, а не только в имя файла.
CONFIG_SCHEMA: Final = "strategy-config/1"

#: Канонический материал отпечатка значений. Версия формы входит в материал, поэтому отпечаток,
#: собранный другой версией набора полей, неотличим от другого набора полей только по версии —
#: и именно так `R29` перестаёт быть утверждением о двух разных перечнях.
CANONICAL_FORM: Final = "strategy-params-canonical/1"

#: Длина отпечатка в шестнадцатеричных знаках (`SHA-256`).
DIGEST_HEX_CHARS: Final = 64

#: Имя файла версии внутри каталога экземпляра и суффикс незавершённой публикации. Имя несёт
#: отпечаток версии: `REQ-strategy-engine-01` требует «новую версию параметров», а не правку
#: прежней, и вторая версия физически не может перезаписать первую.
CONFIG_FILE_PREFIX: Final = "params-"
CONFIG_FILE_SUFFIX: Final = ".json"
CONFIG_PART_SUFFIX: Final = ".part"

#: Грамматика идентификатора экземпляра стратегии. Строчные символы — потому что каталог живёт и
#: на регистронезависимой файловой системе: `S1` и `s1` стали бы двумя каталогами одной стратегии.
STRATEGY_UID_MIN_CHARS: Final = 8
STRATEGY_UID_MAX_CHARS: Final = 64
STRATEGY_UID_ALPHABET: Final[frozenset[str]] = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-")
STRATEGY_UID_EDGE_ALPHABET: Final[frozenset[str]] = frozenset(
    "abcdefghijklmnopqrstuvwxyz0123456789"
)

#: Потолок длины машинного имени параметра. Длинное имя — признак того, что в параметры записали
#: не параметр (тот же контроль, что у имени параметра записи прогона в `ADR-080`).
PARAM_NAME_MAX_CHARS: Final = 64

#: Подстроки, которым не место в имени экземпляра стратегии. Каталог лежит на диске в открытом
#: виде и попадает в артефакты прогонов: имя вида `sandbox_token` — не «неудачное имя», а утечка
#: значения (`ADR-019`, `ADR-004`).
FORBIDDEN_UID_MARKS: Final[tuple[str, ...]] = (
    "token",
    "password",
    "passwd",
    "secret",
    "cipher",
    "passphrase",
    "cookie",
    "apikey",
)

#: Закрытый род значения. Род записан тегом, потому что объявленного типа у значения из JSON нет:
#: иначе `1` и `true` неразличимы, а `Decimal("0.5")` и `"0.5"` — одно и то же. `null` в наборе нет
#: намеренно: отсутствующий параметр — отсутствие, а не значение (`ADR-060`: отсутствие никогда не
#: подменяется нулём).
VALUE_KINDS: Final[tuple[str, ...]] = ("bool", "int", "decimal", "text", "windows")

#: Разделы документа и клетки разделов; проверка двусторонняя — и лишнее, и недостающее красны.
CONFIG_KEYS: Final[tuple[str, ...]] = ("config_schema", "identity", "params")
CONFIG_IDENTITY_KEYS: Final[tuple[str, ...]] = ("strategy_uid", "created_at")
CONFIG_PARAMS_KEYS: Final[tuple[str, ...]] = ("params_schema", "kind", "declared", "params_hash")
DECLARED_ENTRY_KEYS: Final[tuple[str, ...]] = ("name", "kind", "value")

#: Наборы, которыми нельзя быть значению параметра в каноническом материале: разделители нельзя
#: вставить в имя или в текстовое значение (тот же `ensure_text`, что у канонической записи ряда в
#: `ADR-086`).
CANONICAL_FORBIDDEN_MARKS: Final[tuple[str, ...]] = (";", "=", "(", ")", ",", "\n", "\r", ":", "\t")


# --- закрытые домены значений (`TZ` §5.2) -------------------------------------------------

#: Род стратегии по `§5.2`. Значения читаются из скобки ТЗ контрактом в обе стороны.
STRATEGY_MODES: Final[tuple[str, ...]] = ("trend", "mean_reversion")

#: Способ исполнения стопа и тейка (`§5.2`, `REQ-strategy-ta-03`). Одно значение на экземпляр:
#: «смешение способов в одной стратегии запрещено», и второй копии этого домена в слое нет.
STOP_EXECUTION_MODES: Final[tuple[str, ...]] = ("broker_stop_order", "synthetic")

#: Роды стратегий, чью конфигурацию покрывает схема v1. Ключи читаются заголовками `§5.1` и `§5.2`
#: контрактом: множество родов обязано разойтись на «покрыто этой схемой» и «не заведено».
STRATEGY_KINDS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {"ta": "параметры `§5.2` — покрыты схемой `strategy-params/1`"}
)

#: Роды, названные ТЗ, но не заведённые этим срезом, с основанием на каждый. Запись краснеет, когда
#: такой род появляется в реестре, — прятать остаток в молчании перечня нельзя.
UNSUPPORTED_KINDS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "grid": (
            "параметры `§5.1` не заведены (задача `T-404`): реестр `§5.1` — другой набор имён "
            "и диапазонов, и подставлять его под схему `ta` слой не вправе"
        )
    }
)

#: Машинные имена двух параметров, которые `§5.2` называет словами. Пара держится контрактом:
#: словесное название обязано остаться в тексте ТЗ, а машинное имя — быть таким же.
SIGNAL_TIMEFRAME_PARAM: Final = "signal_timeframe"
EXECUTION_TIMEFRAME_PARAM: Final = "execution_timeframe"
TIMEFRAME_TZ_NAMES: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        SIGNAL_TIMEFRAME_PARAM: "таймфрейм сигнала",
        EXECUTION_TIMEFRAME_PARAM: "таймфрейм исполнения",
    }
)

#: Форма значения таймфрейма: **форма**, а не перечень имён. `§3.7` перечисляет интервалы (`5SEC`,
#: `10SEC`, `30SEC`, `1MIN`, `2MIN`, `3MIN`, `5MIN`, `10MIN`, `15MIN`, `30MIN`, `HOUR`, `2HOUR`,
#: `4HOUR`, `DAY`, `WEEK`, `MONTH`), и этот реестр держит слой источника данных: индикаторный слой
#: не называет ни одного имени интервала (`ADR-056` п. 6, проба
#: `test_имён_интервалов_из_ТЗ_пакет_не_перечисляет`), манифест датасета относится к тому же
#: значению как к метке источника, а длительность подаёт отдельно (`ADR-086` п. 3). Второй список
#: этих имён в конфигурации разъехался бы с реестром молча, поэтому слой проверяет только форму,
#: которую объявляет пример `§5.2` («сигнал на `15MIN`, исполнение на `5MIN`»). Граница названа:
#: является ли правильно сформированный токен поддерживаемым интервалом, решает загрузчик
#: истории (`T-206`), а не этот срез — `ADR-087` п. 7.
TIMEFRAME_TOKEN_MAX_CHARS: Final = 8

#: Минимальная длина токена: один знак — это не окно, а опечатка (`§3.7` не имеет ни одного
#: однознакового написания, и контракт сверяет это с текстом ТЗ, а не с копией перечня).
TIMEFRAME_TOKEN_MIN_CHARS: Final = 2

#: Окна индикаторов берутся из реестра индикаторного слоя, а не переписываются вторым списком:
#: семь имён `§5.2` имеют ровно один носитель (`packages.indicators.WINDOW_PARAMS`).
INDICATOR_PARAM_NAMES: Final[tuple[str, ...]] = tuple(WINDOW_PARAMS)

#: Части единственного имени `macd`: ТЗ покрывает этим именем три окна метода (`ADR-056` п. 2), а
#: `packages.indicators.macd` принимает их отдельными аргументами. Имена — ровно имена аргументов
#: функции; контракт сверяет их с сигнатурой, поэтому переименование аргумента индикатора красит
#: CI, а не разъезжается с конфигурацией.
MACD_PART_NAMES: Final[tuple[str, ...]] = ("fast", "slow", "signal_period")

#: Основание порядка частей: имена окон в `§5.2` уже содержат порядок (`ema_fast`, `ema_slow`), а
#: перевёрнутая пара дала бы линию MACD с обратным знаком без единого признака ошибки.
MACD_ORDER_BASIS: Final = "быстрое окно обязано быть меньше медленного (`ADR-056` п. 2)"

#: Три параметра, чьё значение по умолчанию объявляет `§5.2`. Набор закрыт контрактом: четвёртое
#: «значение по умолчанию» в слое — красный CI.
TZ_DECLARED_PARAMS: Final[tuple[str, ...]] = (
    "risk_per_trade_pct",
    "max_open_positions",
    "confirm_on_closed_candle",
)

#: Значения, объявленные ТЗ (числа читаются контрактом из текста `§5.2`; тот же приём, что
#: «запас 20 %» в `ADR-055` и строка `§11.1` в `ADR-086`).
RISK_PCT_DECLARED: Final = Decimal("0.5")
RISK_PCT_CEILING: Final = Decimal("2")
MAX_OPEN_POSITIONS_DECLARED: Final = 1
CLOSED_CANDLE_ONLY: Final = True

#: Минимум окна в барах и минимальная величина процента. `bb_dev` при этом обязан принимать ноль:
#: `ADR-056` прямо разрешает полосам сливаться со средней.
BAR_COUNT_MIN: Final = 1
PERCENT_MIN_EXCLUSIVE: Final = Decimal("0")
MULTIPLIER_MIN: Final = Decimal("0")

#: Роды проверки значения. Закрытый перечень: ветка проверки обязана быть у каждого рода, и род
#: вне перечня отвергается при сборке реестра.
PARAM_KIND_BARS: Final = "bars"
PARAM_KIND_BAR_SET: Final = "windows"
PARAM_KIND_MULTIPLIER: Final = "multiplier"
PARAM_KIND_PERCENT: Final = "percent"
PARAM_KIND_COUNT: Final = "count"
PARAM_KIND_FLAG: Final = "flag"
PARAM_KIND_DOMAIN: Final = "domain"
PARAM_KIND_TIMEFRAME: Final = "timeframe"
PARAM_KINDS: Final[tuple[str, ...]] = (
    PARAM_KIND_BARS,
    PARAM_KIND_BAR_SET,
    PARAM_KIND_MULTIPLIER,
    PARAM_KIND_PERCENT,
    PARAM_KIND_COUNT,
    PARAM_KIND_FLAG,
    PARAM_KIND_DOMAIN,
    PARAM_KIND_TIMEFRAME,
)


# --- отказы -------------------------------------------------------------------------------


class StrategyParamsError(ValueError):
    """Отказ конфигурации стратегии: значения или форма нарушены.

    Отказ один на весь слой: вызывающий слой (планировщик, мастер создания стратегии) обязан
    отвергнуть конфигурацию **до** создания экземпляра и до первого бара. `REQ-strategy-engine-03`
    требует «ошибка создания стратегии», а не «игнорируем»: стратегия, торгующая с подставленным
    вместо окна числом, опаснее несозданной.
    """


class StrategyParamsSetupError(StrategyParamsError):
    """Отказ аргумента вызова или каталога носителя: идентификатор, путь, состав каталога."""


class StrategyParamsDocumentError(StrategyParamsError):
    """Отказ документа конфигурации: чужая версия формы, незнакомый или пропавший ключ, спор
    отпечатка с содержимым, повторный ключ JSON."""


# --- реестр параметров ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ParamSpec:
    """Один параметр `§5.2`: род проверки, обязательность, объявленное ТЗ значение и основание.

    Основание держится записью, потому что закрытый перечень без основания — это список, который
    можно править на глаз: правка рода или потолка должна быть видна как правка записи с причиной,
    а не как правка числа в ветке `if`.
    """

    name: str
    kind: str
    basis: str
    required: bool
    declared_default: object | None = None
    ceiling: object | None = None
    floor: object | None = None
    domain: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        require_param_name(self.name)
        if self.kind not in PARAM_KINDS:
            raise StrategyParamsSetupError(
                f"параметр `{self.name}`: род `{self.kind}` вне закрытого перечня {list(PARAM_KINDS)}"
            )
        if not self.basis.strip():
            raise StrategyParamsSetupError(
                f"параметр `{self.name}`: обязано быть названо основание из `TZ` §5.2"
            )
        if self.kind == PARAM_KIND_DOMAIN and not self.domain:
            raise StrategyParamsSetupError(
                f"параметр `{self.name}`: домен закрыт перечнем значений, а он пуст"
            )
        if self.kind == PARAM_KIND_TIMEFRAME and self.domain:
            raise StrategyParamsSetupError(
                f"параметр `{self.name}`: домен таймфрейма обязан быть пуст — имена интервалов "
                f"`§3.7` держит слой источника данных, а конфигурация проверяет форму значения "
                f"(`ADR-056` п. 6, `ADR-087` п. 7)"
            )


def require_param_name(name: object) -> str:
    """Проверить машинное имя параметра: строчные латинские буквы и подчёркивание."""
    if not isinstance(name, str) or not name or len(name) > PARAM_NAME_MAX_CHARS:
        raise StrategyParamsSetupError(f"имя параметра `{name!r}` разобрано неверно")
    if any(ch not in "abcdefghijklmnopqrstuvwxyz_" for ch in name):
        raise StrategyParamsSetupError(
            f"имя параметра `{name}` обязано состоять из строчных букв и подчёркивания"
        )
    return name


def _specs() -> MappingProxyType[str, ParamSpec]:
    """Собрать реестр: 15 имён из `§5.2` как есть + 2 параметра, названных ТЗ словами."""
    entries: list[ParamSpec] = [
        ParamSpec(
            name="mode",
            kind=PARAM_KIND_DOMAIN,
            basis="`§5.2`: `mode` (`trend` | `mean_reversion`)",
            required=True,
            domain=STRATEGY_MODES,
        ),
        ParamSpec(
            name=SIGNAL_TIMEFRAME_PARAM,
            kind=PARAM_KIND_TIMEFRAME,
            basis="`§5.2`: «таймфрейм сигнала» — машинное имя заводит слой; значение "
            "проверяется формой токена, реестр `§3.7` слоем не дублируется (`ADR-056` п. 6)",
            required=True,
        ),
        ParamSpec(
            name=EXECUTION_TIMEFRAME_PARAM,
            kind=PARAM_KIND_TIMEFRAME,
            basis="`§5.2`: «таймфрейм исполнения» — машинное имя заводит слой; значение "
            "проверяется той же формой токена",
            required=True,
        ),
        ParamSpec(
            name="ema_fast",
            kind=PARAM_KIND_BARS,
            basis="`§5.2`: окно `ema_fast`; значения по умолчанию нет (`ADR-056` п. 4)",
            required=True,
            floor=BAR_COUNT_MIN,
        ),
        ParamSpec(
            name="ema_slow",
            kind=PARAM_KIND_BARS,
            basis="`§5.2`: окно `ema_slow`; значение обязано быть больше `ema_fast` (`ADR-056`)",
            required=True,
            floor=BAR_COUNT_MIN,
        ),
        ParamSpec(
            name="rsi_period",
            kind=PARAM_KIND_BARS,
            basis="`§5.2`: окно `rsi_period` (метод Уайлдера — `ADR-056`)",
            required=True,
            floor=BAR_COUNT_MIN,
        ),
        ParamSpec(
            name="macd",
            kind=PARAM_KIND_BAR_SET,
            basis=(
                "`§5.2`: одно имя `macd` покрывает три окна метода; `packages.indicators.macd` "
                "принимает их отдельными аргументами"
            ),
            required=True,
            floor=BAR_COUNT_MIN,
        ),
        ParamSpec(
            name="bb_period",
            kind=PARAM_KIND_BARS,
            basis="`§5.2`: окно полос `bb_period`",
            required=True,
            floor=BAR_COUNT_MIN,
        ),
        ParamSpec(
            name="bb_dev",
            kind=PARAM_KIND_MULTIPLIER,
            basis=(
                "`§5.2`: отклонение полос `bb_dev`; `ADR-056`: `bb_dev = 0` разрешён — полосы "
                "сливаются со средней"
            ),
            required=True,
            floor=MULTIPLIER_MIN,
        ),
        ParamSpec(
            name="atr_period",
            kind=PARAM_KIND_BARS,
            basis="`§5.2`: окно `atr_period` (соль `trail_atr_mult` — `ADR-056` про `ATR`)",
            required=True,
            floor=BAR_COUNT_MIN,
        ),
        ParamSpec(
            name="stop_loss_pct",
            kind=PARAM_KIND_PERCENT,
            basis=(
                "`§5.2`: `stop_loss_pct`; `REQ-strategy-ta-03` выставляет уровень стоп-заявкой "
                "или сопровождает локально — нулевого уровня не существует"
            ),
            required=True,
            floor=PERCENT_MIN_EXCLUSIVE,
        ),
        ParamSpec(
            name="take_profit_pct",
            kind=PARAM_KIND_PERCENT,
            basis="`§5.2`: `take_profit_pct` — тот же смысл, что у стопа: уровень обязан существовать",
            required=True,
            floor=PERCENT_MIN_EXCLUSIVE,
        ),
        ParamSpec(
            name="trail_atr_mult",
            kind=PARAM_KIND_MULTIPLIER,
            basis=(
                "`§5.2`: `trail_atr_mult` — множитель `ATR`; параметр необязативен: без него "
                "сопровождающего стопа нет, и ноль вместо него не подставляется"
            ),
            required=False,
            floor=MULTIPLIER_MIN,
        ),
        ParamSpec(
            name="risk_per_trade_pct",
            kind=PARAM_KIND_PERCENT,
            basis="`§5.2`: `risk_per_trade_pct` (по умолчанию 0.5%, потолок 2%)",
            required=False,
            declared_default=RISK_PCT_DECLARED,
            ceiling=RISK_PCT_CEILING,
            floor=PERCENT_MIN_EXCLUSIVE,
        ),
        ParamSpec(
            name="max_open_positions",
            kind=PARAM_KIND_COUNT,
            basis="`§5.2`: `max_open_positions` (по умолчанию 1 на стратегию)",
            required=False,
            declared_default=MAX_OPEN_POSITIONS_DECLARED,
            floor=1,
        ),
        ParamSpec(
            name="confirm_on_closed_candle",
            kind=PARAM_KIND_FLAG,
            basis=(
                "`§5.2`: `confirm_on_closed_candle` (по умолчанию `true`; «сигнала по незакрытой "
                "свече быть не может» — `REQ-strategy-ta-01`)"
            ),
            required=False,
            declared_default=CLOSED_CANDLE_ONLY,
        ),
        ParamSpec(
            name="stop_execution",
            kind=PARAM_KIND_DOMAIN,
            basis=(
                "`§5.2`: `stop_execution` (`broker_stop_order` | `synthetic`); `REQ-strategy-ta-03` "
                "запрещает смешение способов в одной стратегии"
            ),
            required=True,
            domain=STOP_EXECUTION_MODES,
        ),
    ]
    registry: dict[str, ParamSpec] = {}
    for spec in entries:
        if spec.name in registry:
            raise StrategyParamsSetupError(f"параметр `{spec.name}` записан дважды")
        registry[spec.name] = spec
    return MappingProxyType(registry)


#: Закрытый реестр параметров стратегии `ta` (`TZ` §5.2).
PARAM_SPECS: Final[MappingProxyType[str, ParamSpec]] = _specs()


# --- проверки значений ----------------------------------------------------------------------


class _DecimalText(ValueError):
    """Текст числа не разбирается в закрытой форме."""


def _plain_decimal(text: str) -> Decimal:
    """Разобрать текст числа в закрытой нотации: без показателя степени и без `NaN`."""
    if not text or any(mark in text for mark in CANONICAL_FORBIDDEN_MARKS):
        raise _DecimalText(text)
    digits = text[1:] if text.startswith("-") else text
    if not digits or any(ch not in "0123456789." for ch in digits):
        raise _DecimalText(text)
    if digits.count(".") > 1 or digits.startswith(".") or digits.endswith("."):
        raise _DecimalText(text)
    try:
        value = Decimal(text)
    except InvalidOperation as exc:  # защищаемся от формы, не названной веткой выше
        raise _DecimalText(text) from exc
    if not value.is_finite():
        raise _DecimalText(text)
    return value


def decimal_text(value: Decimal) -> str:
    """Каноническая запись числа: `0.50` и `0.5` дают один текст, показателя степени нет."""
    if not isinstance(value, Decimal) or not value.is_finite():
        raise StrategyParamsError(f"ожидается Decimal, получено {value!r}")
    return format(value.normalize(), "f")


def _as_int(value: object, *, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise StrategyParamsError(
            f"{where}: ожидается целое число, получено {type(value).__name__} ({value!r})"
        )
    return value


def _as_decimal(value: object, *, where: str) -> Decimal:
    if isinstance(value, bool):
        raise StrategyParamsError(f"{where}: `bool` числом не является ({value!r})")
    if isinstance(value, float):
        raise StrategyParamsError(
            f"{where}: `float` для денег и для процентов запрещён (`TZ` §15): {value!r}"
        )
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, Decimal):
        return value
    if isinstance(value, str):
        try:
            return _plain_decimal(value)
        except _DecimalText as exc:
            raise StrategyParamsError(
                f"{where}: число `{value}` не разобрано в нотации записи"
            ) from exc
    raise StrategyParamsError(f"{where}: ожидается число, получено {type(value).__name__}")


def _as_bool(value: object, *, where: str) -> bool:
    if not isinstance(value, bool):
        raise StrategyParamsError(f"{where}: ожидается `true`/`false`, получено {value!r}")
    return value


def _as_text(value: object, *, where: str) -> str:
    if not isinstance(value, str):
        raise StrategyParamsError(f"{where}: ожидается текст, получено {type(value).__name__}")
    if not value.strip():
        raise StrategyParamsError(f"{where}: обязан быть непустым")
    if any(mark in value for mark in CANONICAL_FORBIDDEN_MARKS):
        raise StrategyParamsError(
            f"{where}: значение `{value}` содержит служебный знак канонического материала"
        )
    return value


def _checked_number(value: Decimal, spec: ParamSpec) -> Decimal:
    """Проверить число параметра по его роду: знак, названный ТЗ потолок, строгий процент.

    Строгость «больше нуля» привязана к **роду** `percent`, а не к значению нижней границы: у
    `bb_dev` и `trail_atr_mult` граница тоже ноль, и сравнение самих числило бы `bb_dev = 0`
    нулевым процентом — а `ADR-056` прямо разрешает полосам сливаться со средней.
    """
    if isinstance(spec.floor, Decimal) and value < spec.floor:
        raise StrategyParamsError(
            f"параметр `{spec.name}`: значение {decimal_text(value)} обязано быть не меньше "
            f"{decimal_text(spec.floor)} — {spec.basis}"
        )
    if spec.kind == PARAM_KIND_PERCENT and value <= 0:
        raise StrategyParamsError(
            f"параметр `{spec.name}`: процент обязан быть строго больше нуля: {decimal_text(value)} "
            f"— {spec.basis}"
        )
    if isinstance(spec.ceiling, Decimal) and value > spec.ceiling:
        raise StrategyParamsError(
            f"параметр `{spec.name}`: значение {decimal_text(value)} выше названного ТЗ потолка "
            f"{decimal_text(spec.ceiling)} — `TZ` §5.2"
        )
    return value


def _check_value(spec: ParamSpec, value: object) -> object:
    """Проверить значение по роду параметра и вернуть приведённое значение."""
    where = f"параметр `{spec.name}`"
    if spec.kind == PARAM_KIND_BARS or spec.kind == PARAM_KIND_COUNT:
        bars = _as_int(value, where=where)
        floor = spec.floor if isinstance(spec.floor, int) else BAR_COUNT_MIN
        if bars < floor:
            raise StrategyParamsError(
                f"{where}: окно и число обязаны быть целыми и не меньше {floor}, получено {bars} "
                f"— дробное, нулевое, отрицательное или булево значение параметром не является"
            )
        return bars
    if spec.kind == PARAM_KIND_BAR_SET:
        return _check_windows(spec, value)
    if spec.kind in (PARAM_KIND_MULTIPLIER, PARAM_KIND_PERCENT):
        return _checked_number(_as_decimal(value, where=where), spec)
    if spec.kind == PARAM_KIND_FLAG:
        flag = _as_bool(value, where=where)
        if spec.name == "confirm_on_closed_candle" and flag is not CLOSED_CANDLE_ONLY:
            raise StrategyParamsError(
                f"{where}: `false` невозможно — сигнала по незакрытой свече быть не может "
                f"(`REQ-strategy-ta-01`), и режима расчёта по незакрытой свече у движка нет "
                f"(`ADR-057`)"
            )
        return flag
    if spec.kind == PARAM_KIND_DOMAIN:
        text = _as_text(value, where=where)
        if text not in spec.domain:
            raise StrategyParamsError(
                f"{where}: ожидает одно из {list(spec.domain)}, получено {text!r}"
            )
        return text
    if spec.kind == PARAM_KIND_TIMEFRAME:
        return _timeframe_token(_as_text(value, where=where), where=where)
    raise StrategyParamsSetupError(f"{where}: род `{spec.kind}` не имеет ветки проверки")


def _timeframe_token(text: str, *, where: str) -> str:
    """Проверить **форму** токена таймфрейма, не подменяя собой реестр `§3.7`.

    Правильно сформированный токен — это натуральное число (можно без числа) и заглавные латинские
    буквы: `15MIN`, `5MIN`, `2HOUR`, `DAY`. Отказывают пустое значение, строчная буква, пробел,
    дефис, точка, любой не-ASCII знак, цифра после буквы, ведущий ноль, нулевое число и чисто
    числовое значение. Принадлежность токена полному перечню интервалов `§3.7` здесь сознательно
    **не** проверяется: этот реестр принадлежит слою источника данных, и второй его список в
    конфигурации разъехался бы с ним молча (`ADR-056` п. 6, `ADR-086` п. 3). Граница названа
    `ADR-087` п. 7, а достижимость её держит проба: `15M` проходит форму и не является интервалом.
    """
    if len(text) < TIMEFRAME_TOKEN_MIN_CHARS:
        raise StrategyParamsError(
            f"{where}: токен таймфрейма `{text!r}` короче {TIMEFRAME_TOKEN_MIN_CHARS} знаков — "
            f"окно должно быть названо целиком"
        )
    if len(text) > TIMEFRAME_TOKEN_MAX_CHARS:
        raise StrategyParamsError(
            f"{where}: токен таймфрейма длиннее {TIMEFRAME_TOKEN_MAX_CHARS} знаков — это не окно, "
            f"а произвольная строка ({text!r})"
        )
    if not text.isascii():
        raise StrategyParamsError(
            f"{where}: токен `{text}` содержит не-ASCII знаки — написания `§3.7` ASCII"
        )
    digits = 0
    letters = 0
    for position, char in enumerate(text):
        if "0" <= char <= "9":
            if letters:
                raise StrategyParamsError(
                    f"{where}: цифра `{char}` стоит после буквы в токене `{text}` — число единиц "
                    f"обязано идти перед буквенной частью, как в написаниях `§3.7`"
                )
            digits += 1
        elif "A" <= char <= "Z":
            letters += 1
        else:
            raise StrategyParamsError(
                f"{where}: знак `{char}` в токене `{text}` вне формы написаний `§3.7` "
                f"(цифры, затем заглавные латинские буквы; позиция `{position}`)"
            )
    if not letters:
        raise StrategyParamsError(
            f"{where}: токен `{text}` — только число, а интервал `§3.7` называет единицу окна"
        )
    if digits and (text[0] == "0" or int(text[:digits]) == 0):
        raise StrategyParamsError(
            f"{where}: число единиц в токене `{text}` обязано быть натуральным и без ведущего нуля"
        )
    return text


def _check_windows(spec: ParamSpec, value: object) -> MappingProxyType[str, int]:
    """Проверить три окна `macd`: имена замкнуты, каждое — окно баров, порядок `fast < slow`."""
    where = f"параметр `{spec.name}`"
    if not isinstance(value, Mapping):
        raise StrategyParamsError(
            f"{where}: ожидает набор окон {list(MACD_PART_NAMES)}, получено {type(value).__name__}"
        )
    found: dict[str, int] = {}
    for part, part_value in value.items():
        if not isinstance(part, str) or part not in MACD_PART_NAMES:
            raise StrategyParamsError(
                f"{where}: окно `{part}` вне закрытого набора {list(MACD_PART_NAMES)} — "
                f"четвёртого окна у `macd` конфигурация не имеет"
            )
        floor = spec.floor if isinstance(spec.floor, int) else BAR_COUNT_MIN
        number = _as_int(part_value, where=f"{where}: {part}")
        if number < floor:
            raise StrategyParamsError(
                f"{where}: окно `{part}` обязано быть целым и не меньше {floor}, получено {number}"
            )
        found[part] = number
    missing = [part for part in MACD_PART_NAMES if part not in found]
    if missing:
        raise StrategyParamsError(
            f"{where}: не названы окна {missing} — одно имя `macd` покрывает три окна метода, "
            f"и недостающее окно числом не подменяется"
        )
    if found["fast"] >= found["slow"]:
        raise StrategyParamsError(
            f"{where}: `fast` = {found['fast']} не меньше `slow` = {found['slow']} — "
            f"{MACD_ORDER_BASIS}"
        )
    return MappingProxyType(found)


# --- эффективные значения и отпечаток --------------------------------------------------------


def _render_value(value: object) -> str:
    if isinstance(value, bool):
        return f"bool:{'true' if value else 'false'}"
    if isinstance(value, Mapping):
        inner = ",".join(f"{key}={_render_value(item)}" for key, item in sorted(value.items()))
        return f"windows:({inner})"
    if isinstance(value, Decimal):
        return f"decimal:{decimal_text(value)}"
    if isinstance(value, int):
        return f"int:{value}"
    if isinstance(value, str):
        return f"text:{value}"
    raise StrategyParamsError(f"значение {value!r} канонического материала не имеет")


def canonical_params(*, kind: str, params_schema: str, values: Mapping[str, object]) -> str:
    """Канонический материал отпечатка: версия формы, род стратегии и значения по сортировке имён.

    Порядок ключей и написание числа (`0.5` против `0.50`) материалу не влияют, а содержательное
    различие — влияет обязательно: иначе `params_hash` был бы утверждением о порядке наборов, а не
    о значениях (`REQ-strategy-engine-01`, `R29`).
    """
    parts = [CANONICAL_FORM, f"kind={kind}", f"schema={params_schema}"]
    for name in sorted(values):
        require_param_name(name)
        parts.append(f"{name}={_render_value(values[name])}")
    return ";".join(parts)


def params_hash(*, kind: str, params_schema: str, values: Mapping[str, object]) -> str:
    """`params_hash` — `sha256` канонического материала значений."""
    material = canonical_params(kind=kind, params_schema=params_schema, values=values)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class StrategyParams:
    """Разобранные параметры экземпляра: объявленное, эффективное и отпечаток версии.

    `declared` — ровно то, что назвал оператор; `values` — эффективный набор (с тремя
    объявленными ТЗ значениями), из которого считается отпечаток; `applied_defaults` — список
    имён, значение которых подставлено из объявления ТЗ. Два объявления с разными `declared` и
    одинаковым `values` — **одна и та же версия параметров**: `params_hash` различает смысл, а не
    способ записи, и именно поэтому правка «0.5» на «по умолчанию» не создаёт новой версии
    (`REQ-strategy-engine-01`).
    """

    params_schema: str
    kind: str
    declared: MappingProxyType[str, object]
    values: MappingProxyType[str, object]
    applied_defaults: tuple[str, ...]
    digest: str

    def __post_init__(self) -> None:
        if self.params_schema != PARAMS_SCHEMA:
            raise StrategyParamsDocumentError(
                f"`params_schema` обязана быть `{PARAMS_SCHEMA}`, получено {self.params_schema!r}"
            )
        if self.kind not in STRATEGY_KINDS:
            raise StrategyParamsDocumentError(
                f"род стратегии `{self.kind}` не покрыт схемой: заведено {list(STRATEGY_KINDS)}"
            )
        if self.digest != params_hash(
            kind=self.kind, params_schema=self.params_schema, values=self.values
        ):
            raise StrategyParamsDocumentError(
                "`params_hash` не совпал с пересчитанным по значениям: запись конфигурации "
                "противоречит сама себе (`R29 PARAMS_HASH_MISMATCH`)"
            )
        if len(self.digest) != DIGEST_HEX_CHARS or any(
            ch not in "0123456789abcdef" for ch in self.digest
        ):
            raise StrategyParamsDocumentError(
                f"`params_hash` обязан быть {DIGEST_HEX_CHARS} шестнадцатеричными знаками"
            )
        unknown = sorted(name for name in self.values if name not in PARAM_SPECS)
        if unknown:
            raise StrategyParamsDocumentError(
                f"в набор значений попали параметры вне реестра `§5.2`: {unknown}"
            )
        missing = sorted(
            name for name, spec in PARAM_SPECS.items() if spec.required and name not in self.values
        )
        if missing:
            raise StrategyParamsDocumentError(f"обязательные параметры не названы: {missing}")
        filled = sorted(self.applied_defaults)
        if filled != list(self.applied_defaults):
            raise StrategyParamsDocumentError(
                "`applied_defaults` обязан быть отсортирован по имени — иначе две одинаковые "
                "записи различались бы порядком"
            )
        for name in self.applied_defaults:
            if name not in TZ_DECLARED_PARAMS:
                raise StrategyParamsDocumentError(
                    f"значение по умолчанию подставлено параметру `{name}`, которого среди "
                    f"объявленных ТЗ нет: {list(TZ_DECLARED_PARAMS)}"
                )

    # --- доступ к значениям -------------------------------------------------------------

    def window(self, name: str) -> int:
        """Окно индикатора в барах. Имя обязано быть из реестра окон индикаторного слоя."""
        if name not in INDICATOR_PARAM_NAMES:
            raise StrategyParamsSetupError(
                f"`{name}` не является окном `§5.2`: заведено {list(INDICATOR_PARAM_NAMES)}"
            )
        value = self.values.get(name)
        if name == "macd" or not isinstance(value, int):
            raise StrategyParamsSetupError(
                f"`macd` читается окнами `macd_windows()`; `{name}`: целого числа окон нет"
            )
        return value

    def macd_windows(self) -> MappingProxyType[str, int]:
        parts = self.values.get("macd")
        if not isinstance(parts, Mapping):
            raise StrategyParamsSetupError("`macd`: набора окон нет")
        return MappingProxyType({str(key): int(item) for key, item in parts.items()})

    def percent(self, name: str) -> Decimal:
        value = self.values.get(name)
        if not isinstance(value, Decimal):
            raise StrategyParamsSetupError(f"`{name}`: значения процента нет")
        return value

    def count(self, name: str) -> int:
        return _as_int(self.values.get(name), where=f"`{name}`")

    def mode(self) -> str:
        return str(self.values["mode"])

    def stop_execution(self) -> str:
        return str(self.values["stop_execution"])

    def timeframe(self, name: str) -> str:
        if name not in TIMEFRAME_TZ_NAMES:
            raise StrategyParamsSetupError(
                f"`{name}` не является таймфреймом `§5.2`: заведено {list(TIMEFRAME_TZ_NAMES)}"
            )
        return str(self.values[name])

    def has(self, name: str) -> bool:
        return name in self.values

    def optional(self, name: str) -> object | None:
        return self.values.get(name)


def parse_params(
    *, kind: str, params_schema: str, declared: Mapping[str, object]
) -> StrategyParams:
    """Разобрать и проверить параметры экземпляра; отказ — до создания стратегии.

    `REQ-strategy-engine-03`: неизвестный параметр — ошибка создания, а не «игнорируем». Неизвестное
    имя называется списком вместе с версией схемы: единственный легальный способ принять новое
    имя — новая версия схемы, а не тихое расширение перечня.
    """
    if params_schema != PARAMS_SCHEMA:
        raise StrategyParamsDocumentError(
            f"`params_schema` обязана быть `{PARAMS_SCHEMA}` (схема v1 покрывает `§5.2`), "
            f"получено {params_schema!r}: запись другой версии формы с этой не сравнивается"
        )
    if not isinstance(kind, str) or kind not in STRATEGY_KINDS:
        unsupported = UNSUPPORTED_KINDS.get(kind) if isinstance(kind, str) else None
        raise StrategyParamsDocumentError(
            f"род стратегии {kind!r} конфигурацией не покрыт; заведено {list(STRATEGY_KINDS)}"
            + (f"; почему: {unsupported}" if unsupported else "")
        )
    unknown = sorted(name for name in declared if name not in PARAM_SPECS)
    if unknown:
        raise StrategyParamsDocumentError(
            f"неизвестные параметры {unknown}: закрытый реестр `{PARAMS_SCHEMA}` их не содержит; "
            f"новое имя приходит только новой версией схемы — молча игнорировать параметр "
            f"`REQ-strategy-engine-03` запрещает"
        )
    values: dict[str, object] = {}
    applied: list[str] = []
    for name, spec in PARAM_SPECS.items():
        if name in declared:
            values[name] = _check_value(spec, declared[name])
            continue
        if spec.declared_default is not None:
            values[name] = spec.declared_default
            applied.append(name)
            continue
        if spec.required:
            raise StrategyParamsDocumentError(
                f"параметр `{name}` обязателен — {spec.basis}; отсутствующий обязательный "
                f"параметр не подменяется значением"
            )
    _check_pair_order(values)
    ordered = MappingProxyType(dict(sorted(values.items())))
    declared_view = MappingProxyType(dict(sorted(declared.items())))
    return StrategyParams(
        params_schema=PARAMS_SCHEMA,
        kind=kind,
        declared=declared_view,
        values=ordered,
        applied_defaults=tuple(sorted(applied)),
        digest=params_hash(kind=kind, params_schema=PARAMS_SCHEMA, values=ordered),
    )


def _check_pair_order(values: Mapping[str, object]) -> None:
    """Проверить связку `ema_fast < ema_slow`: `§5.2` называет их двумя окнами одной линии MACD."""
    fast = values.get("ema_fast")
    slow = values.get("ema_slow")
    if isinstance(fast, int) and isinstance(slow, int) and fast >= slow:
        raise StrategyParamsDocumentError(
            f"`ema_fast` = {fast} не меньше `ema_slow` = {slow} — {MACD_ORDER_BASIS} "
            f"(два окна одной линии, названные `§5.2` отдельно)"
        )


# --- документ-носитель ----------------------------------------------------------------------


def require_strategy_uid(value: object) -> str:
    """Проверить идентификатор экземпляра стратегии (грамматика закрыта, выход за каталог нельзя)."""
    if not isinstance(value, str):
        raise StrategyParamsSetupError(
            f"идентификатор стратегии ожидается строкой, получено {type(value).__name__}"
        )
    if not STRATEGY_UID_MIN_CHARS <= len(value) <= STRATEGY_UID_MAX_CHARS:
        raise StrategyParamsSetupError(
            f"идентификатор `{value}` обязан быть длиной "
            f"{STRATEGY_UID_MIN_CHARS}…{STRATEGY_UID_MAX_CHARS} знаков"
        )
    if any(ch not in STRATEGY_UID_ALPHABET for ch in value):
        raise StrategyParamsSetupError(
            f"идентификатор `{value}` обязан состоять из строчных знаков, цифр, `_` и `-` "
            f"(каталог живёт и на регистронезависимой файловой системе)"
        )
    if value[0] not in STRATEGY_UID_EDGE_ALPHABET or value[-1] not in STRATEGY_UID_EDGE_ALPHABET:
        raise StrategyParamsSetupError(
            f"идентификатор `{value}` обязан начинаться и заканчиваться буквой или цифрой"
        )
    for mark in FORBIDDEN_UID_MARKS:
        if mark in value:
            raise StrategyParamsSetupError(
                f"идентификатор `{value}` содержит подстроку `{mark}`: каталог носителя "
                f"открыт и попадает в артефакты (`ADR-019`)"
            )
    return value


def require_params_hash(value: object) -> str:
    """Проверить отпечаток версии как имя файла: шестнадцать знаков, ровно `DIGEST_HEX_CHARS`."""
    if not isinstance(value, str) or len(value) != DIGEST_HEX_CHARS:
        raise StrategyParamsSetupError(
            f"отпечаток версии обязан быть {DIGEST_HEX_CHARS} шестнадцатеричными знаками"
        )
    if any(ch not in "0123456789abcdef" for ch in value):
        raise StrategyParamsSetupError("отпечаток версии обязан быть шестнадцатеричным")
    return value


def _as_mapping(value: object, where: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise StrategyParamsDocumentError(
            f"{where}: ожидается набор пар, получено {type(value).__name__}"
        )
    return {str(key): item for key, item in value.items()}


def _require_keys(payload: Mapping[str, object], keys: Sequence[str], *, where: str) -> None:
    """Проверить набор ключей в обе стороны: лишняя и пропавшая клетка красны одинаково."""
    extra = sorted(set(payload) - set(keys))
    missing = sorted(set(keys) - set(payload))
    if extra or missing:
        raise StrategyParamsDocumentError(
            f"{where}: набор ключей закрыт; лишнее {extra}, отсутствует {missing}"
        )


def encode_entry(name: str, value: object) -> dict[str, object]:
    """Записать объявленное значение параметра тегированной клеткой (род значения известен)."""
    encoded: object
    if isinstance(value, bool):
        kind, encoded = "bool", value
    elif isinstance(value, Mapping):
        kind, encoded = (
            "windows",
            [encode_entry(str(part), part_value) for part, part_value in sorted(value.items())],
        )
    elif isinstance(value, Decimal):
        kind, encoded = "decimal", decimal_text(value)
    elif isinstance(value, int):
        kind, encoded = "int", value
    elif isinstance(value, str):
        kind, encoded = "text", value
    else:
        raise StrategyParamsError(
            f"параметр `{name}`: значение {value!r} не имеет закрытого рода записи "
            f"(`{list(VALUE_KINDS)}`, `null` среди них нет намеренно)"
        )
    if kind not in VALUE_KINDS:  # защищаемся от расхождения ветки кодирования и перечня
        raise StrategyParamsError(f"параметр `{name}`: род `{kind}` вне перечня записи")
    return {"name": name, "kind": kind, "value": encoded}


def decode_entry(entry: object, *, where: str) -> tuple[str, object]:
    """Прочитать тегированную клетку обратно; незнакомый род — отказ, а не `None`."""
    payload = _as_mapping(entry, f"{where}")
    _require_keys(payload, DECLARED_ENTRY_KEYS, where=where)
    name = require_param_name(payload["name"])
    kind = payload["kind"]
    if not isinstance(kind, str) or kind not in VALUE_KINDS:
        raise StrategyParamsDocumentError(
            f"{where} `{name}`: род `{kind!r}` вне закрытого перечня {list(VALUE_KINDS)}"
        )
    raw = payload["value"]
    if kind == "bool":
        return name, _as_bool(raw, where=f"{where} `{name}`")
    if kind == "int":
        return name, _as_int(raw, where=f"{where} `{name}`")
    if kind == "decimal":
        return name, _as_decimal(raw, where=f"{where} `{name}`")
    if kind == "text":
        return name, _as_text(raw, where=f"{where} `{name}`")
    if not isinstance(raw, Sequence) or isinstance(raw, str | bytes):
        raise StrategyParamsDocumentError(
            f"{where} `{name}`: набор окон ожидается списком клеток, получено {type(raw).__name__}"
        )
    parts: dict[str, object] = {}
    for item in raw:
        part_name, part_value = decode_entry(item, where=f"{where} `{name}`: окно")
        if part_name in parts:
            raise StrategyParamsDocumentError(
                f"{where} `{name}`: окно `{part_name}` записано дважды"
            )
        parts[part_name] = part_value
    return name, MappingProxyType(dict(sorted(parts.items())))


@dataclass(frozen=True, slots=True)
class StrategyConfig:
    """Версия параметров экземпляра стратегии в виде документа: идентичность + параметры.

    Таблицы схемы нет и состояний жизненного цикла здесь нет намеренно: `REQ-arch-05…07` и
    `REQ-strategy-engine-01` (перевод в `paused`, запись события стратегии, запуск) —
    следующая половина `T-402`, и носитель её требует ревизии Alembic, слоты которой забронированы
    (`ADR-051`: голова `0008`). Контур экземпляра (`Contour` из `packages/common/config.py`) здесь
    тоже не записывается: `REQ-arch-05` делает смену контура отдельной операцией с TOTP и записью
    в журнал, и смешивать её с версией параметров значило бы сделать правку контура правкой
    параметров.
    """

    strategy_uid: str
    created_at: datetime
    params: StrategyParams

    def __post_init__(self) -> None:
        require_strategy_uid(self.strategy_uid)
        require_aware_moment(self.created_at, where="конфигурация стратегии: created_at")
        if not isinstance(self.params, StrategyParams):
            raise StrategyParamsDocumentError(
                f"конфигурация обязана содержать разобранные параметры, получено "
                f"{type(self.params).__name__}"
            )

    @property
    def digest(self) -> str:
        return self.params.digest


def encode_config(config: StrategyConfig) -> dict[str, object]:
    payload: dict[str, object] = {
        "config_schema": CONFIG_SCHEMA,
        "identity": {
            "strategy_uid": config.strategy_uid,
            "created_at": config.created_at.isoformat(),
        },
        "params": {
            "params_schema": config.params.params_schema,
            "kind": config.params.kind,
            "declared": [
                encode_entry(name, value) for name, value in sorted(config.params.declared.items())
            ],
            "params_hash": config.params.digest,
        },
    }
    return payload


def decode_config(payload: object, *, where: str = "документ конфигурации") -> StrategyConfig:
    """Прочитать документ целиком; незнакомая клетка и пропавшая клетка — один отказ."""
    root = _as_mapping(payload, where)
    _require_keys(root, CONFIG_KEYS, where=where)
    schema = root["config_schema"]
    if schema != CONFIG_SCHEMA:
        raise StrategyParamsDocumentError(
            f"{where}: форма `{CONFIG_SCHEMA}` ожидается, получено {schema!r}: документ другой "
            f"версии формы с этим не сравнивается"
        )
    identity = _as_mapping(root["identity"], f"{where}: идентичность")
    _require_keys(identity, CONFIG_IDENTITY_KEYS, where=f"{where}: идентичность")
    params_section = _as_mapping(root["params"], f"{where}: параметры")
    _require_keys(params_section, CONFIG_PARAMS_KEYS, where=f"{where}: параметры")
    declared_pairs = params_section["declared"]
    if not isinstance(declared_pairs, Sequence) or isinstance(declared_pairs, str | bytes):
        raise StrategyParamsDocumentError(
            f"{where}: раздел `declared` ожидается списком клеток, получено "
            f"{type(declared_pairs).__name__}"
        )
    declared: dict[str, object] = {}
    for entry in declared_pairs:
        name, value = decode_entry(entry, where=f"{where}: параметр")
        if name in declared:
            raise StrategyParamsDocumentError(
                f"{where}: параметр `{name}` объявлен дважды — «последнее значение победило» "
                f"было бы тихой правкой параметра"
            )
        declared[name] = value
    params = parse_params(
        kind=str(params_section["kind"]),
        params_schema=str(params_section["params_schema"]),
        declared=declared,
    )
    stored_hash = params_section["params_hash"]
    if stored_hash != params.digest:
        raise StrategyParamsDocumentError(
            f"{where}: `params_hash` в документе не совпал с пересчитанным по объявленным "
            f"значениям (`R29 PARAMS_HASH_MISMATCH`): записан {stored_hash!r}, пересчитано "
            f"{params.digest}"
        )
    created_raw = identity["created_at"]
    if not isinstance(created_raw, str):
        raise StrategyParamsDocumentError(
            f"{where}: момент создания ожидается текстом момента, получено {type(created_raw).__name__}"
        )
    try:
        created_at = datetime.fromisoformat(created_raw)
    except ValueError as exc:
        raise StrategyParamsDocumentError(
            f"{where}: момент создания `{created_raw}` не разобран"
        ) from exc
    return StrategyConfig(
        strategy_uid=require_strategy_uid(identity["strategy_uid"]),
        created_at=require_aware_moment(created_at, where=f"{where}: created_at"),
        params=params,
    )


def _load_duplicate_guard(pairs: Sequence[tuple[str, object]]) -> dict[str, object]:
    """Собрать объект JSON, отказав на повторном ключе.

    `json.loads` при повторном ключе молча оставляет последнее значение: конфигурация, в которой
    `risk_per_trade_pct` записан дважды, читалась бы одним числом, а второе исчезало бы. Для
    параметра, меняющего риск на сделку, это не «странная запись», а правка значения в обход
    версии (`REQ-strategy-engine-01`).
    """
    seen: dict[str, object] = {}
    for key, value in pairs:
        if key in seen:
            raise StrategyParamsDocumentError(
                f"ключ `{key}` встречается в документе дважды: повторное значение параметра "
                f"не побеждает, документ отвергается"
            )
        seen[key] = value
    return seen


def _reject_constant(text: str) -> None:
    """Отказ на `NaN`/`Infinity`: нечисловое «число» дошло бы до отпечатка."""
    raise StrategyParamsDocumentError(f"константа `{text}` в конфигурации недопустима")


def config_text(config: StrategyConfig) -> str:
    """Тело документа: байт-в-байт одинаковое при повторной публикации той же версии."""
    return json.dumps(encode_config(config), ensure_ascii=False, sort_keys=True, indent=1) + "\n"


def parse_config_text(text: str) -> StrategyConfig:
    """Разобрать тело документа: `float` в числа не попадает, повторный ключ — отказ."""
    try:
        payload = json.loads(
            text,
            parse_float=Decimal,
            parse_constant=_reject_constant,
            object_pairs_hook=_load_duplicate_guard,
        )
    except StrategyParamsDocumentError:
        raise
    except json.JSONDecodeError as exc:
        raise StrategyParamsDocumentError(f"документ конфигурации не разобран: {exc.msg}") from exc
    return decode_config(payload)


# --- каталог носителя ------------------------------------------------------------------------


def _catalog_root(catalog_dir: object) -> Path:
    if not isinstance(catalog_dir, str | Path):
        raise StrategyParamsSetupError(
            f"каталог ожидается путём, получено {type(catalog_dir).__name__}"
        )
    return Path(catalog_dir)


def strategy_dir(catalog_dir: Path, strategy_uid: object) -> Path:
    root = _catalog_root(catalog_dir)
    uid = require_strategy_uid(strategy_uid)
    candidate = (root / uid).resolve()
    if candidate.parent != root.resolve():
        raise StrategyParamsSetupError(
            f"каталог экземпляра `{uid}` обязан лежать прямо внутри носителя: выход за корень "
            f"каталога отвергается"
        )
    return candidate


def config_path(catalog_dir: Path, strategy_uid: object, digest: object) -> Path:
    """Путь версии параметров: имя файла несёт отпечаток версии."""
    root = strategy_dir(catalog_dir, strategy_uid)
    value = require_params_hash(digest)
    candidate = (root / f"{CONFIG_FILE_PREFIX}{value}{CONFIG_FILE_SUFFIX}").resolve()
    if candidate.parent != root.resolve():
        raise StrategyParamsSetupError(
            "файл версии обязан лежать внутри каталога экземпляра: выход за каталог отвергается"
        )
    return candidate


def write_config(catalog_dir: Path, config: StrategyConfig) -> Path:
    """Опубликовать версию параметров ровно один раз.

    Каталог носителя и каталог экземпляра слой **не** создаёт: «каталога нет» — это отказ с
    объяснением, а не половина операции, начатая за оператором. Временный файл и переименование
    нужны, чтобы виден был либо прежний набор версий, либо новый: версия обязана быть полной с
    момента публикации (`ADR-080` п. 6, `ADR-086` п. 8).
    """
    if not isinstance(config, StrategyConfig):
        raise StrategyParamsSetupError(
            f"ожидается конфигурация стратегии, получено {type(config).__name__}"
        )
    target = config_path(catalog_dir, config.strategy_uid, config.digest)
    if not target.parent.is_dir():
        raise StrategyParamsSetupError(
            f"каталога экземпляра `{config.strategy_uid}` нет ({target.parent}): слой не создаёт "
            f"каталог носителя и не начинает операцию за оператора"
        )
    if target.exists():
        raise StrategyParamsSetupError(
            f"версия параметров `{config.digest}` уже опубликована ({target}): `REQ-strategy-"
            f"engine-01` требует новую версию параметров, а не правку существующей"
        )
    part = target.with_name(target.name + CONFIG_PART_SUFFIX)
    part.write_text(config_text(config), encoding="utf-8")
    part.replace(target)
    return target


def read_config(catalog_dir: Path, strategy_uid: object, digest: object) -> StrategyConfig:
    """Прочитать версию параметров по отпечатку: имя файла обязано совпасть с содержимым.

    Файл на диске — открытая поверхность: каталог лежит на носителе и попадает в артефакты
    прогонов (`ADR-019`). Если бы слой возвращал то, что лежит по пути, не сверяя содержимое с
    запрошенным отпечатком, подмена файла читалась бы как другая версия параметров, а
    `REQ-strategy-engine-01` («новая версия параметров, а не правка существующей») превратилась
    бы в правку существующей.
    """
    uid = require_strategy_uid(strategy_uid)
    value = require_params_hash(digest)
    path = config_path(catalog_dir, uid, value)
    if not path.is_file():
        raise StrategyParamsSetupError(f"версии параметров `{value}` нет ({path})")
    config = parse_config_text(path.read_text(encoding="utf-8"))
    if config.digest != value:
        raise StrategyParamsSetupError(
            f"файл `{path.name}` называет другую версию (`{config.digest}`): отпечаток в имени "
            f"обязан совпасть с пересчитанным содержимым (`R29 PARAMS_HASH_MISMATCH`)"
        )
    if config.strategy_uid != uid:
        raise StrategyParamsSetupError(
            f"файл `{path.name}` называет другой экземпляр (`{config.strategy_uid}`): версия "
            f"лежит в каталоге того экземпляра, который её объявил"
        )
    return config


def _read_dir_versions(root: Path, uid: str) -> tuple[list[StrategyConfig], list[str]]:
    configs: list[StrategyConfig] = []
    findings: list[str] = []
    names = sorted(path.name for path in root.iterdir())
    for name in names:
        path = root / name
        if path.is_dir():
            findings.append(f"{uid}: каталог `{name}` внутри каталога экземпляра не ожидается")
            continue
        if name.endswith(CONFIG_PART_SUFFIX):
            findings.append(f"{uid}: незавершённая публикация `{name}`")
            continue
        if not name.startswith(CONFIG_FILE_PREFIX) or not name.endswith(CONFIG_FILE_SUFFIX):
            findings.append(f"{uid}: посторонний файл `{name}`")
            continue
        stem = name[len(CONFIG_FILE_PREFIX) : -len(CONFIG_FILE_SUFFIX)]
        try:
            expected = require_params_hash(stem)
        except StrategyParamsSetupError as exc:
            findings.append(f"{uid}: имя файла `{name}` не является отпечатком версии — {exc}")
            continue
        try:
            config = parse_config_text(path.read_text(encoding="utf-8"))
        except StrategyParamsError as exc:
            findings.append(f"{uid}: файл `{name}` не читается — {exc}")
            continue
        if config.digest != expected or config.strategy_uid != uid:
            findings.append(
                f"{uid}: файл `{name}` называет другую версию или другого экземпляра "
                f"(`{config.strategy_uid}` / `{config.digest}`)"
            )
            continue
        configs.append(config)
    if not configs and not findings:
        findings.append(f"{uid}: каталог экземпляра пуст — версий параметров нет")
    return configs, findings


def catalog_configs(catalog_dir: Path) -> tuple[StrategyConfig, ...]:
    """Прочитать каталог носителя целиком: находки собираются списком, а не молчанием.

    Каталог, в котором «что-то не так», не должен выглядеть каталогом без конфигураций:
    посторонний файл, незавершённая публикация, нечитаемый документ и пустой каталог экземпляра
    собираются в один отказ со всеми находками (`ADR-086` п. 8 — та же причина).
    """
    root = _catalog_root(catalog_dir)
    if not root.is_dir():
        raise StrategyParamsSetupError(f"каталога носителя нет ({root})")
    configs: list[StrategyConfig] = []
    findings: list[str] = []
    for entry in sorted(root.iterdir(), key=lambda item: item.name):
        if entry.is_file():
            findings.append(f"посторонний файл `{entry.name}` в корне носителя")
            continue
        if not _is_uid_name(entry.name):
            findings.append(
                f"каталог `{entry.name}` не является идентификатором экземпляра "
                f"(грамматика `{STRATEGY_UID_MIN_CHARS}…{STRATEGY_UID_MAX_CHARS}` строчных знаков)"
            )
            continue
        versions, version_findings = _read_dir_versions(entry, entry.name)
        configs.extend(versions)
        findings.extend(version_findings)
    if findings:
        raise StrategyParamsSetupError(
            "каталог носителя конфигураций прочитан с находками: " + "; ".join(findings)
        )
    return tuple(
        sorted(configs, key=lambda item: (item.strategy_uid, item.created_at, item.digest))
    )


def config_versions(catalog_dir: Path, strategy_uid: object) -> tuple[StrategyConfig, ...]:
    """Версии параметров одного экземпляра, от самой ранней к самой поздней.

    Порядок задают момент создания и отпечаток (`ADR-049` приём: разрешающая колонка обязательна,
    иначе два объявления одного момента дали бы два разных порядка).
    """
    uid = require_strategy_uid(strategy_uid)
    root = strategy_dir(catalog_dir, uid)
    if not root.is_dir():
        raise StrategyParamsSetupError(f"каталога экземпляра `{uid}` нет ({root})")
    configs, findings = _read_dir_versions(root, uid)
    if findings:
        raise StrategyParamsSetupError(
            f"каталог экземпляра `{uid}` прочитан с находками: " + "; ".join(findings)
        )
    return tuple(sorted(configs, key=lambda item: (item.created_at, item.digest)))


def _is_uid_name(name: str) -> bool:
    try:
        require_strategy_uid(name)
    except StrategyParamsSetupError:
        return False
    return True


def catalog_stats(catalog_dir: Path) -> MappingProxyType[str, object]:
    """Сводка носителя: версии, экземпляры, число версий у каждого, самый свежий отпечаток."""
    configs = catalog_configs(catalog_dir)
    per_strategy: dict[str, list[StrategyConfig]] = {}
    for config in configs:
        per_strategy.setdefault(config.strategy_uid, []).append(config)
    newest: dict[str, str] = {
        uid: sorted(versions, key=lambda item: (item.created_at, item.digest))[-1].digest
        for uid, versions in per_strategy.items()
    }
    return MappingProxyType(
        {
            "configs": len(configs),
            "strategies": len(per_strategy),
            "versions_per_strategy": MappingProxyType(
                {uid: len(versions) for uid, versions in sorted(per_strategy.items())}
            ),
            "newest_digest": MappingProxyType(dict(sorted(newest.items()))),
            "schemas": MappingProxyType(
                {
                    schema: sum(1 for item in configs if item.params.params_schema == schema)
                    for schema in sorted({item.params.params_schema for item in configs})
                }
            ),
        }
    )


__all__ = [
    "BAR_COUNT_MIN",
    "CANONICAL_FORBIDDEN_MARKS",
    "CANONICAL_FORM",
    "CLOSED_CANDLE_ONLY",
    "CONFIG_FILE_PREFIX",
    "CONFIG_FILE_SUFFIX",
    "CONFIG_IDENTITY_KEYS",
    "CONFIG_KEYS",
    "CONFIG_PARAMS_KEYS",
    "CONFIG_PART_SUFFIX",
    "CONFIG_SCHEMA",
    "DECLARED_ENTRY_KEYS",
    "DIGEST_HEX_CHARS",
    "EXECUTION_TIMEFRAME_PARAM",
    "FORBIDDEN_UID_MARKS",
    "INDICATOR_PARAM_NAMES",
    "MACD_ORDER_BASIS",
    "MACD_PART_NAMES",
    "MAX_OPEN_POSITIONS_DECLARED",
    "MULTIPLIER_MIN",
    "PARAMS_SCHEMA",
    "PARAM_KINDS",
    "PARAM_KIND_BARS",
    "PARAM_KIND_BAR_SET",
    "PARAM_KIND_COUNT",
    "PARAM_KIND_DOMAIN",
    "PARAM_KIND_FLAG",
    "PARAM_KIND_MULTIPLIER",
    "PARAM_KIND_PERCENT",
    "PARAM_KIND_TIMEFRAME",
    "PARAM_NAME_MAX_CHARS",
    "PARAM_SPECS",
    "PERCENT_MIN_EXCLUSIVE",
    "RISK_PCT_CEILING",
    "RISK_PCT_DECLARED",
    "SIGNAL_TIMEFRAME_PARAM",
    "STOP_EXECUTION_MODES",
    "STRATEGY_KINDS",
    "STRATEGY_MODES",
    "STRATEGY_UID_ALPHABET",
    "STRATEGY_UID_EDGE_ALPHABET",
    "STRATEGY_UID_MAX_CHARS",
    "STRATEGY_UID_MIN_CHARS",
    "TIMEFRAME_TOKEN_MAX_CHARS",
    "TIMEFRAME_TOKEN_MIN_CHARS",
    "TIMEFRAME_TZ_NAMES",
    "TZ_DECLARED_PARAMS",
    "UNSUPPORTED_KINDS",
    "VALUE_KINDS",
    "ParamSpec",
    "StrategyConfig",
    "StrategyParams",
    "StrategyParamsDocumentError",
    "StrategyParamsError",
    "StrategyParamsSetupError",
    "canonical_params",
    "catalog_configs",
    "catalog_stats",
    "config_path",
    "config_text",
    "config_versions",
    "decode_config",
    "encode_config",
    "params_hash",
    "parse_config_text",
    "parse_params",
    "read_config",
    "require_params_hash",
    "require_strategy_uid",
    "write_config",
]
