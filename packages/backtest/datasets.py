"""Датасет бэктеста: манифест выгрузки, контрольная сумма данных, полнота истории и файловый
носитель манифеста (`T-501` срез `R1`, `ADR-086`, `TZ` §11.1, `REQ-backtest-01`).

`REQ-backtest-01` требует двух вещей: «ни один прогон не может использовать данные вне датасета с
манифестом» и «повторный прогон на том же датасете и тех же параметрах обязан дать идентичные
метрики и набор сделок». До этого среза вторая половина доказывалась только на уровне движка
(`ADR-057`: тот же ряд и те же порты → тот же след), а первой половины не существовало вовсе: ряд
подавался вызывающим слоем, его длина и границы попадали в запись прогона как **объявленные**
(`ADR-080`: ссылка на ряд — объявленная, а не сверенная), и сверять было нечем.

Что закреплено модулем:

1. **Манифест датасета (`§11.1`: `datasets.manifest`) — замкнутая форма, а не произвольный
   словарь.** Разделы названы по полям строки
   `§11.1`: `coverage` — «список `(uid, interval, from, to)`», `totals` — «число строк»,
   `checksum` — «контрольная сумма данных (SHA-256 от канонической сортировки)», `completeness` —
   «наличие пропусков» (`history_gaps`), `descriptor` — «версия выгрузки, источник» плюс
   идентификатор датасета. Незнакомый ключ и пропавший ключ раздела красны одинаково.
2. **Контрольная сумма считается, а не объявляется.** `SHA-256` по канонической сортировке строк
   (инструмент, интервал, момент); канонический вид ряда назван версией `dataset-rows/1`. Сумма не
   зависит от порядка подачи строк и от написания числа (`1.50` и `1.5` — одно число). У ряда,
   у которого суммы нет, подставленного значения не появляется.
3. **Покрытие строится из строк, а не из слов вызывающего слоя.** Заявленный интервал, не давший
   ни одной строки, — отказ (опечатка в имени интервала молча сократила бы датасет), как и строка
   с интервалом, которого в объявлении нет.
4. **Полнота — это записями о разрывах, а не выводом о полноте.** Шаг больше одного интервала даёт
   запись `history_gaps` с обоими моментами, кратностью шага и числом подразумеваемых баров
   («разрывы >1 свечи → запись в `history_gaps`»). Шаг, не кратный интервалу, — отказ: ряд
   противоречит заявленной сетке, и «число пропусков» на нём было бы числом без смысла. Тот же
   мотив у ряда, где **каждый** шаг кратен одному и тому же числу интервалов: это либо неверно
   заявленный интервал, либо датасет с ровными дырами, и различает их только носитель торговых
   сессий (`T-205`), поэтому слой отказывает, а не выбирает.
5. **Классификации разрывов здесь нет.** «Выходной день» от «потерянной свечи» отличает только тот
   же носитель (`T-205`), поэтому код «разрывы в данных» из `§11.4` остаётся неизмеримым
   (`ADR-062` п. 6), и
   этот срез его не снимает: манифест называет разрывы числом, а не выводом.
6. **Числа полноты считаются двумя независимыми путями и сверяются.** Записи о разрывах считает
   этот слой, а геометрию ряда — `warnings.row_geometry` (`ADR-062`). Расхождение называет ряд и
   оба набора чисел отказом; один путь не заменяет другой молча.
7. **Открытая свеча в датасете отвергается.** Ряд бэктеста — закрытые свечи (`REQ-market-data-03`):
   `is_complete = false` в датасете означало бы, что прогон решал по бару, который источник не
   подтвердил.
8. **Манифест публикуется один раз и читается целиком** — тот же приём файлового носителя, что у
   значения прогона (`ADR-080`, выбор заказчика): атомарная публикация, отказ перезаписи,
   посторонний файл в каталоге — отказ чтения всей истории, а не «прочитали сколько смогли».
9. **Сверка прогона с манифестом имеет пять исходов** и обязана называть, что именно разошлось:
   «покрытие есть, сумма совпала», «покрытие есть, сумма разошлась», «один отрезок описывают два
   датасета с разными суммами», «отрезка нет ни в одном манифесте», «прогон суммы не объявлял».
   Последний исход печатает ту же строку, что и карточка прогона (`NO_DECLARED_CHECKSUM`) —
   второй формулировки «суммы нет» в репозитории нет.

Чего здесь сознательно нет (границы, а не недоделка):

- **загрузчика истории** (`jobs/history-loader`: окна по `limit`, чекпойнты загрузки в таблице
  чекпойнтов загрузчика, ретенция): это половина `T-206`; слой измеряет ряд, который ему подали,
  и ни одного обращения к брокеру не делает;
- **бинарного архива ряда**: колоночный формат архива требует новой зависимости (стоп-лист: новая
  зависимость — решение заказчика, а состав конвейера заперт `ADR-077`). Манифест описывает ряд и
  его отпечаток; бинарного архива ряда в этом срезе нет и он не изображается;
- **таблицы схемы для датасетов** (`TZ` §4.10): машинного имени таблицы в исходниках нет, голова
  Alembic `0008`, слоты `0009`/`0010` забронированы `ADR-051`. Носитель — файловый каталог по
  принятому приёму `ADR-080`; расхождение формы названо позицией заказчику, ТЗ агент не правил;
- **пересчёта суммы по отрезку ряда**: сумма считается по всем строкам датасета, поэтому ссылка
  прогона на один отрезок много рядного датасета отвергается отказом, а не правдоподобным числом
  (`ADR-086` п. 9);
- **плана выгрузки, ретенции и уборки каталога**: слой ничего не удаляет — та же граница, что у
  расписания копий в `ADR-003` и `ADR-035`;
- **справочника инструментов**: идентификатор инструмента здесь — строка из источника, а не
  ссылка на каталог (`T-205`).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Final

from packages.backtest.phases import BacktestError
from packages.backtest.run_catalog import (
    DIGEST_HEX_CHARS,
    FORBIDDEN_PARAM_NAME_MARKS,
    NO_DECLARED_CHECKSUM,
    DatasetReference,
)
from packages.backtest.warnings import RowGeometry, row_geometry
from packages.indicators import Candle

# --- закрытые написания носителя ---------------------------------------------------------

#: Версия формы манифеста. Она входит в тело файла: манифест, выпущенный по другой форме, нельзя
#: сравнивать с этим как «тот же датасет» — сравнение было бы утверждением о двух разных наборах
#: полей.
DATASET_SCHEMA: Final = "dataset-manifest/1"

#: Имя файла манифеста внутри каталога датасета — одно на весь носитель: второй писатель с другим
#: именем сделал бы утверждение «манифест есть» непроверяемым.
MANIFEST_FILE_NAME: Final = "manifest.json"

#: Временное имя атомарной публикации: виден либо прежний файл, либо новый.
MANIFEST_PART_FILE_NAME: Final = "manifest.json.part"

#: Грамматика идентификатора датасета. Строчные символы — потому что каталог живёт и на
#: регистронезависимой файловой системе: `R1` и `r1` были бы двумя именами одного датасета.
DATASET_UID_MIN_CHARS: Final = 8
DATASET_UID_MAX_CHARS: Final = 64
DATASET_UID_ALPHABET: Final[frozenset[str]] = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-")
DATASET_UID_EDGE_ALPHABET: Final[frozenset[str]] = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")

#: Потолки длины описательных строк: длинная строка — признак того, что в описание выгрузки
#: записали не описание.
DATASET_NAME_MAX_CHARS: Final = 128
DATASET_SOURCE_MAX_CHARS: Final = 256
DATASET_EXTRACT_VERSION_MAX_CHARS: Final = 64

#: Алгоритм и канонический вид, из которых считается сумма. Оба напечатаны в манифесте: сумма без
#: названия способа неотличима от суммы, посчитанной по другому набору байтов.
CHECKSUM_ALGORITHM: Final = "sha256"
CHECKSUM_CANONICAL_FORM: Final = "dataset-rows/1"

#: Поля свечи в порядке их объявления. Имена читаются `dataclasses.fields`, а не переписываются:
#: второй перечень полей разъехался бы с `packages.indicators` молча (тот же приём, что у полей
#: модели исполнения в носителе прогонов).
CANDLE_FIELD_NAMES: Final[tuple[str, ...]] = tuple(entry.name for entry in fields(Candle))

#: Кратность шага между соседними свечами, которая разрывом не является: записью `history_gaps`
#: становится только шаг больше этого числа (`§11.1`: «разрывы >1 свечи»).
LEGAL_STEP_INTERVALS: Final = 1

#: Рядов, начиная с которых «каждый шаг кратен одному и тому же числу интервалов» читается
#: противоречием сетке. На ряду из двух свечей единственный шаг — это и есть весь ряд, и отличить
#: ровный датасет от неверного интервала нечем.
MIN_UNIFORM_GRID_ROWS: Final = 3

#: Наборы ключей формы; проверка двусторонняя — и лишнее, и недостающее красны.
MANIFEST_KEYS: Final[tuple[str, ...]] = (
    "carrier_schema",
    "descriptor",
    "coverage",
    "totals",
    "checksum",
    "completeness",
    "digests",
)
MANIFEST_DESCRIPTOR_KEYS: Final[tuple[str, ...]] = (
    "dataset_uid",
    "dataset_name",
    "created_at",
    "extract_version",
    "source",
)
MANIFEST_COVERAGE_KEYS: Final[tuple[str, ...]] = (
    "instrument_uid",
    "interval",
    "interval_seconds",
    "first_bar_ts",
    "last_bar_ts",
    "rows",
)
MANIFEST_TOTALS_KEYS: Final[tuple[str, ...]] = ("ranges", "rows")
MANIFEST_CHECKSUM_KEYS: Final[tuple[str, ...]] = ("algorithm", "canonical_form", "rows_sha256")
#: Машинное имя раздела о разрывах приходит строкой `§11.1` («разрывы >1 свечи → запись в
#: `history_gaps`») и держится одной константой: писатель и читатель не должны разойтись в имени,
#: по которому читают «наличие пропусков».
MANIFEST_GAPS_KEY: Final = "history_gaps"

MANIFEST_COMPLETENESS_KEYS: Final[tuple[str, ...]] = (
    "ranges",
    "holes",
    "missing_bars",
    "largest_step_multiple",
    MANIFEST_GAPS_KEY,
)
MANIFEST_GAP_KEYS: Final[tuple[str, ...]] = (
    "instrument_uid",
    "interval",
    "before_bar_ts",
    "after_bar_ts",
    "step_intervals",
    "missing_bars",
)
MANIFEST_DIGEST_KEYS: Final[tuple[str, ...]] = ("descriptor", "facts")

#: Исходы сверки поданного ряда с манифестом (`REQ-backtest-01` п. 1). «Ряд совпал с манифестом» и
#: «ряд другой» — разные утверждения, и второе обязано называть, какая половина разошлась.
DATASET_ROWS_MATCH: Final = "rows_match_manifest"
DATASET_ROWS_DIVERGED: Final = "rows_differ_from_manifest"
DATASET_ROWS_VERDICTS: Final[tuple[str, ...]] = (DATASET_ROWS_MATCH, DATASET_ROWS_DIVERGED)
DATASET_HALF_NAMES: Final[tuple[str, ...]] = ("coverage", "gaps", "checksum")

#: Исходы сверки ссылки прогона с каталогом манифестов. Пять исходов, потому что у пустого
#: результата четыре разные причины: отрезка нет, отрезок описывают два датасета по-разному, суммы
#: разошлись, суммы никто не объявлял.
DATASET_REFERENCE_COVERED: Final = "reference_covered_by_manifest"
DATASET_REFERENCE_DIVERGED: Final = "reference_checksum_diverged"
DATASET_REFERENCE_AMBIGUOUS: Final = "reference_matches_several_manifests"
DATASET_REFERENCE_UNCOVERED: Final = "reference_outside_any_manifest"
DATASET_REFERENCE_UNDECLARED: Final = "reference_checksum_not_declared"
DATASET_REFERENCE_VERDICTS: Final[tuple[str, ...]] = (
    DATASET_REFERENCE_COVERED,
    DATASET_REFERENCE_DIVERGED,
    DATASET_REFERENCE_AMBIGUOUS,
    DATASET_REFERENCE_UNCOVERED,
    DATASET_REFERENCE_UNDECLARED,
)

# --- отказы ------------------------------------------------------------------------------


class DatasetError(BacktestError):
    """Общий предок отказов слоя датасетов: вызывающий слой ловит их одним `except`."""


class DatasetSetupError(DatasetError):
    """Отказ обращения, которое нельзя исполнить: плохое имя, пустой ряд, неизвестный интервал.

    Это не «манифест плохой», а обращение: класс отделён от отказа разбора по той же причине, по
    которой `ADR-057` различает отказ настройки и отказ данных, а носитель прогонов — отказ
    обращения и отказ записи.
    """


class DatasetManifestError(DatasetError):
    """Манифест не читается: файл битый, ключ незнакомый, отпечаток не сошёлся, набор не замкнут.

    Разбор отказывает, а не возвращает половину значения: прогон, собранный из наполовину
    прочитанного манифеста, печатал бы «разрывов нет» там, где их не прочитали.
    """


# --- механический разбор ------------------------------------------------------------------


def _check_moment(value: object, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise DatasetSetupError(
            f"`{name}` обязано быть моментом с часовым поясом (`TZ` §2.7): период датасета без"
            " смещения читается двусмысленно"
        )


def _seconds_value(value: timedelta, name: str) -> int:
    """Интервал хранится целым числом секунд (тот же приём, что у ссылки на ряд в носителе).

    Дробный интервал не округляется: он входит и в сетку разрывов, и в сумму строк, и округление
    сделало бы «тот же интервал» другим числом.
    """
    if not isinstance(value, timedelta) or value <= timedelta(0):
        raise DatasetSetupError(
            f"`{name}` обязано быть положительным интервалом, получено {value!r}"
        )
    if value % timedelta(seconds=1) != timedelta(0):
        raise DatasetSetupError(
            f"`{name}` = {value} не выражается целым числом секунд: носитель хранит интервалы"
            " целыми секундами, а дробный интервал — отказ, а не округление"
        )
    return int(value.total_seconds())


def _text(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise DatasetManifestError(f"ключ `{name}` обязан быть строкой, получено {value!r}")
    return value


def _integer(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DatasetManifestError(f"ключ `{name}` обязан быть целым числом, получено {value!r}")
    return value


def _positive_integer(value: object, name: str) -> int:
    number = _integer(value, name)
    if number < 1:
        raise DatasetManifestError(f"ключ `{name}` обязан быть положительным, получено {number}")
    return number


def _non_negative_integer(value: object, name: str) -> int:
    number = _integer(value, name)
    if number < 0:
        raise DatasetManifestError(f"ключ `{name}` обязано быть неотрицательным, получено {number}")
    return number


def _read_moment(value: object, name: str) -> datetime:
    text_value = _text(value, name)
    try:
        moment = datetime.fromisoformat(text_value)
    except ValueError as error:
        raise DatasetManifestError(
            f"ключ `{name}`: момент разобран не был: {text_value!r}"
        ) from error
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise DatasetManifestError(
            f"ключ `{name}`: момент без часового пояса: {text_value!r} — манифест обязан называть"
            " смещение"
        )
    return moment


def _read_seconds(value: object, name: str) -> timedelta:
    return timedelta(seconds=_positive_integer(value, name))


def _as_mapping(value: object, where: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise DatasetManifestError(f"{where} обязан быть объектом")
    return value


def _as_list(value: object, where: str) -> list[object]:
    if not isinstance(value, list):
        raise DatasetManifestError(f"{where} обязан быть списком")
    return value


def _require_keys(payload: Mapping[str, object], keys: Sequence[str], *, where: str) -> None:
    missing = [key for key in keys if key not in payload]
    unknown = sorted(str(key) for key in payload if key not in keys)
    if missing or unknown:
        raise DatasetManifestError(
            f"{where}: набор ключей разошёлся: нет {missing}, незнакомые {unknown},"
            f" ожидалось {list(keys)}"
        )


def _canonical(payload: Mapping[str, object]) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _digest(payload: Mapping[str, object]) -> str:
    """Отпечаток половины манифеста: канонический JSON по отсортированным ключам, `SHA-256`.

    Длина отпечатка — `DIGEST_HEX_CHARS` того же носителя, что и у записей прогона: второго числа
    отпечатка в пакете нет.
    """
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _require_hex(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise DatasetSetupError(f"`{name}` обязано быть шестнадцатеричной строкой")
    if len(value) != DIGEST_HEX_CHARS or any(char not in "0123456789abcdef" for char in value):
        raise DatasetSetupError(
            f"`{name}` обязано быть ровно {DIGEST_HEX_CHARS} шестнадцатеричными строчными знаками,"
            f" получено {value!r}"
        )
    return value


def _require_dataset_uid(dataset_uid: object) -> str:
    """Грамматика идентификатора датасета — до любого обращения к файловой системе."""
    if not isinstance(dataset_uid, str):
        raise DatasetSetupError(
            f"идентификатор датасета обязан быть строкой, получено {dataset_uid!r}"
        )
    if not DATASET_UID_MIN_CHARS <= len(dataset_uid) <= DATASET_UID_MAX_CHARS:
        raise DatasetSetupError(
            f"идентификатор датасета {dataset_uid!r} вне диапазона длины"
            f" {DATASET_UID_MIN_CHARS}…{DATASET_UID_MAX_CHARS} знаков"
        )
    if (
        dataset_uid[0] not in DATASET_UID_EDGE_ALPHABET
        or dataset_uid[-1] not in DATASET_UID_EDGE_ALPHABET
    ):
        raise DatasetSetupError(
            f"идентификатор датасета {dataset_uid!r} обязан начинаться и заканчиваться строчной"
            " буквой или цифрой: имя становится именем каталога"
        )
    foreign = sorted({char for char in dataset_uid if char not in DATASET_UID_ALPHABET})
    if foreign:
        raise DatasetSetupError(
            f"идентификатор датасета {dataset_uid!r} содержит недопустимые знаки {foreign}:"
            " разделители пути, пробелы и заглавные буквы отвергаются грамматикой, а не подчищаются"
        )
    if "__" in dataset_uid or "--" in dataset_uid:
        raise DatasetSetupError(
            f"идентификатор датасета {dataset_uid!r} содержит повторный разделитель: два имени,"
            " отличающиеся только длиной разделителя, читаются как одно"
        )
    return dataset_uid


def _require_description(value: object, name: str, max_chars: int) -> str:
    """Описательная строка манифеста: непустая, короткая, без переноса и без подстрок про секреты.

    Отметки запрещённых подстрок приходят из носителя прогонов одним перечнем: значений секретов
    нет ни в записях прогонов, ни в манифестах датасетов (`ADR-019`, `ADR-004`), и второй перечень
    разъехался бы с первым в тот же день, когда кто-то добавил бы отметку.
    """
    if not isinstance(value, str):
        raise DatasetSetupError(f"`{name}` обязано быть строкой, получено {value!r}")
    if not value.strip():
        raise DatasetSetupError(
            f"`{name}` обязано быть непустым: пустая клетка читается как «не указано»"
        )
    if len(value) > max_chars:
        raise DatasetSetupError(
            f"`{name}` длиннее {max_chars} знаков: в описание выгрузки записывают короткий источник,"
            " а не произвольный текст"
        )
    if any(mark in value for mark in ("\n", "\r", "\x00")):
        raise DatasetSetupError(
            f"`{name}` содержит перенос строки: манифест лежит на диске открытым текстом и"
            " печатается в артефактах прогонов"
        )
    lowered = value.lower()
    marks = sorted(mark for mark in FORBIDDEN_PARAM_NAME_MARKS if mark in lowered)
    if marks:
        raise DatasetSetupError(
            f"`{name}` содержит подстроку {marks}: манифест датасета лежит на диске в открытом"
            " виде, значений секретов в нём не живут (`ADR-019`, `ADR-004`)"
        )
    return value


# --- значения ряда -----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DatasetRow:
    """Одна строка датасета: свеча вместе с идентификатором инструмента.

    Свеча — тот же тип `packages.indicators.Candle`, который подаётся движку и индикаторам
    (`ADR-056`): второй доменной модели истории в пакете нет, и манифест считает сумму по тем же
    значениям, которые потом видит прогон. `instrument_uid` добавлен, потому что у свечи его нет
    намеренно (`ADR-056` п. 2: индикатор не выбирает инструмент).
    """

    instrument_uid: str
    candle: Candle

    def __post_init__(self) -> None:
        if not isinstance(self.instrument_uid, str):
            raise DatasetSetupError(
                f"идентификатор инструмента обязан быть строкой, получено"
                f" {type(self.instrument_uid).__name__}"
            )
        if not self.instrument_uid.strip():
            raise DatasetSetupError(
                "строка датасета без идентификатора инструмента: ряд ни к кому не относится"
            )
        if not isinstance(self.candle, Candle):
            raise DatasetSetupError(
                f"строка датасета обязана нести `packages.indicators.Candle`, получено"
                f" {type(self.candle).__name__}: второго описания свечи слой не заводит"
            )
        if not self.candle.is_complete:
            raise DatasetSetupError(
                f"свеча {self.candle.ts} не закрыта источником (`is_complete = false`): датасет"
                " бэктеста состоит из закрытых баров (`REQ-market-data-03`)"
            )

    @property
    def key(self) -> tuple[str, str]:
        """Ключ ряда покрытия: инструмент и интервал."""
        return (self.instrument_uid, self.candle.interval)

    @property
    def moment(self) -> datetime:
        """Начало свечи — тот же момент, по которому строится сетка (`TZ` §4.4: `ts` — начало)."""
        return self.candle.ts


@dataclass(frozen=True, slots=True)
class DatasetRange:
    """Один ряд покрытия — «список `(uid, interval, from, to)`» строки `§11.1` плюс число строк.

    Длительность интервала приходит значением, а не выводится из имени: имена интервалов (`§3.7`)
    принадлежат слою рыночных данных, и перечня этих имён в этом пакете контракт не ждёт. Поэтому
    `interval` — метка источника, а `interval_length` — заявленная длительность.
    """

    instrument_uid: str
    interval: str
    interval_length: timedelta
    first_bar_ts: datetime
    last_bar_ts: datetime
    rows: int

    def __post_init__(self) -> None:
        if not self.instrument_uid.strip():
            raise DatasetSetupError("ряд покрытия без идентификатора инструмента")
        if not self.interval.strip():
            raise DatasetSetupError("ряд покрытия без метки интервала: сетку построить нечем")
        _seconds_value(self.interval_length, "interval ряда покрытия")
        _check_moment(self.first_bar_ts, "first_bar_ts ряда покрытия")
        _check_moment(self.last_bar_ts, "last_bar_ts ряда покрытия")
        if isinstance(self.rows, bool) or not isinstance(self.rows, int) or self.rows < 1:
            raise DatasetSetupError(
                f"число строк ряда покрытия обязано быть целым положительным, получено {self.rows!r}"
            )
        if self.rows == 1 and self.first_bar_ts != self.last_bar_ts:
            raise DatasetSetupError("в ряду одна строка, а границы разные: период не читается")
        if self.rows > 1 and self.last_bar_ts <= self.first_bar_ts:
            raise DatasetSetupError(
                f"границы ряда перевёрнуты: {self.last_bar_ts} не позже {self.first_bar_ts}"
            )

    @property
    def key(self) -> tuple[str, str]:
        return (self.instrument_uid, self.interval)

    @property
    def seconds(self) -> int:
        return _seconds_value(self.interval_length, "interval ряда покрытия")

    def measure(self) -> tuple[object, ...]:
        """Значение ряда для сверки покрытия: одной кортежной формой.

        Отдельная точка нужна затем, чтобы сверка покрытия и печать файла читали **один** набор
        полей, а не два похожих описания (`ADR-080` п. 5 — тот же приём у отпечатка входа).
        """
        return (
            self.instrument_uid,
            self.interval,
            self.seconds,
            self.first_bar_ts.isoformat(),
            self.last_bar_ts.isoformat(),
            self.rows,
        )

    def grid(self) -> tuple[object, ...]:
        """Ряд покрытия в форме ссылки прогона: границы, длительность и число строк.

        Ссылка прогона (`ADR-080`) держит **длительность** интервала, а не его имя: имена интервалов
        принадлежат слою рыночных данных (`§3.7`). Поэтому сверка идёт по
        `(инструмент, секунды, границы, число строк)`, и несовпадение длительности не может
        выглядить как «покрыто почти».
        """
        return (
            self.instrument_uid,
            self.seconds,
            self.first_bar_ts.isoformat(),
            self.last_bar_ts.isoformat(),
            self.rows,
        )


@dataclass(frozen=True, slots=True)
class DatasetGap:
    """Запись `history_gaps`: разрыв между двумя соседними строками ряда (`§11.1`).

    Запись называет **оба** момента и кратность шага: «разрыв в четыре интервала» читается из неё,
    а не восстанавливается догадкой по длине ряда. Вывода о причине запись не делает — различает
    разрывы только носитель торговых сессий (`T-205`), и код «разрывы в данных» из `§11.4` от этого
    измеренным не становится (`ADR-062` п. 6).
    """

    instrument_uid: str
    interval: str
    before_bar_ts: datetime
    after_bar_ts: datetime
    step_intervals: int
    missing_bars: int

    def __post_init__(self) -> None:
        _check_moment(self.before_bar_ts, "before_bar_ts записи о разрыве")
        _check_moment(self.after_bar_ts, "after_bar_ts записи о разрыве")
        if self.after_bar_ts <= self.before_bar_ts:
            raise DatasetSetupError(
                f"разрыв перевёрнут: {self.after_bar_ts} не позже {self.before_bar_ts}"
            )
        if isinstance(self.step_intervals, bool) or not isinstance(self.step_intervals, int):
            raise DatasetSetupError(
                f"`step_intervals` обязано быть целым, получено {self.step_intervals!r}"
            )
        if self.step_intervals <= LEGAL_STEP_INTERVALS:
            raise DatasetSetupError(
                f"шаг в {self.step_intervals} интервала разрывом не является: записью `history_gaps`"
                f" становится только шаг больше {LEGAL_STEP_INTERVALS} (`§11.1`)"
            )
        if isinstance(self.missing_bars, bool) or not isinstance(self.missing_bars, int):
            raise DatasetSetupError(
                f"`missing_bars` обязано быть целым, получено {self.missing_bars!r}"
            )
        if self.missing_bars < 0:
            raise DatasetSetupError(
                f"`missing_bars` не может быть отрицательным: {self.missing_bars}"
            )
        if self.missing_bars != self.step_intervals - 1:
            raise DatasetSetupError(
                f"разрыв в {self.step_intervals} интервала подразумевает"
                f" {self.step_intervals - 1} бар(ов), записано {self.missing_bars}: числа записи"
                " о разрыве противоречат друг другу"
            )

    @property
    def key(self) -> tuple[str, str]:
        return (self.instrument_uid, self.interval)

    def measure(self) -> tuple[object, ...]:
        """Значение записи для сверки разрывов — той же одной точкой, что и печать файла."""
        return (
            self.instrument_uid,
            self.interval,
            self.before_bar_ts.isoformat(),
            self.after_bar_ts.isoformat(),
            self.step_intervals,
            self.missing_bars,
        )


@dataclass(frozen=True, slots=True)
class DatasetFacts:
    """Измеренная половина манифеста: покрытие, записями о разрывах и суммой строк.

    Числа полноты (`holes`, `missing_bars`, `largest_step_multiple`) в значении **не хранятся**:
    они выводятся из записей о разрывах, поэтому в значении не может быть двух комплектов чисел о
    разрывах. В файле они напечатаны — и при чтении пересчитываются: подменённое число красит
    отпечаток фактов и сверку выведенного значения.
    """

    ranges: tuple[DatasetRange, ...]
    gaps: tuple[DatasetGap, ...]
    rows_sha256: str

    @staticmethod
    def _gap_identity(gap: DatasetGap) -> tuple[str, str, datetime]:
        return (gap.instrument_uid, gap.interval, gap.before_bar_ts)

    def __post_init__(self) -> None:
        if not self.ranges:
            raise DatasetSetupError(
                "набор рядов покрытия пуст: датасета нет, а манифест на пустом датасете был бы"
                " утверждением о ряду, которого не существует"
            )
        _require_hex(self.rows_sha256, "rows_sha256 датасета")

        range_keys = [item.key for item in self.ranges]
        if len(set(range_keys)) != len(range_keys):
            raise DatasetSetupError(
                f"ряд покрытия записан дважды: {sorted(range_keys)}: у датасета один ряд на пару"
                " «инструмент + интервал»"
            )
        if range_keys != sorted(range_keys):
            raise DatasetSetupError(
                "набор рядов покрытия обязан быть отсортирован канонической сортировкой: иначе"
                " «тот же датасет» зависит от порядка подачи"
            )
        gap_keys = [self._gap_identity(item) for item in self.gaps]
        if len(set(gap_keys)) != len(gap_keys):
            raise DatasetSetupError("запись о разрыве записана дважды")
        if gap_keys != sorted(gap_keys):
            raise DatasetSetupError(
                "записи о разрывах обязаны быть отсортированы канонической сортировкой (инструмент,"
                " интервал, левая граница)"
            )
        unknown = sorted({item.key for item in self.gaps} - set(range_keys))
        if unknown:
            raise DatasetSetupError(
                f"разрыв называет ряд, которого нет в покрытии: {unknown}: запись о разрыве обязана"
                " относиться к ряду покрытия"
            )

    @property
    def total_rows(self) -> int:
        return sum(item.rows for item in self.ranges)

    @property
    def holes(self) -> int:
        return len(self.gaps)

    @property
    def missing_bars(self) -> int:
        return sum(item.missing_bars for item in self.gaps)

    @property
    def largest_step_multiple(self) -> int:
        return max((item.step_intervals for item in self.gaps), default=0)

    def ranges_of(self, key: tuple[str, str]) -> tuple[DatasetRange, ...]:
        return tuple(item for item in self.ranges if item.key == key)

    def gaps_of(self, key: tuple[str, str]) -> tuple[DatasetGap, ...]:
        return tuple(item for item in self.gaps if item.key == key)

    def geometry_of(self, key: tuple[str, str]) -> RowGeometry:
        """Геометрия ряда покрытия, выведенная из покрытия и записей о разрывах.

        Это вторая из двух независимых мер полноты: первую считает `warnings.row_geometry` по
        самим свечам (`ADR-062`). Слой сверяет их при сборке манифеста, поэтому расхождение двух
        мер не может прожить в манифесте незамеченным.
        """
        ranges = self.ranges_of(key)
        if len(ranges) != 1:
            raise DatasetSetupError(
                f"ряда {key} в покрытии {len(ranges)} штуки: геометрию ряда выводить не из чего"
            )
        item = ranges[0]
        gaps = self.gaps_of(key)
        return RowGeometry(
            bars=item.rows,
            first_bar_ts=item.first_bar_ts,
            last_bar_ts=item.last_bar_ts,
            interval_length=item.interval_length,
            holes=len(gaps),
            missing_bars=sum(gap.missing_bars for gap in gaps),
            largest_step_multiple=max((gap.step_intervals for gap in gaps), default=0),
        )

    def measure(self) -> tuple[object, ...]:
        """Значение измеренной половины для сверки: покрытие, разрывы и сумма одной формой."""
        return (
            tuple(item.measure() for item in self.ranges),
            tuple(item.measure() for item in self.gaps),
            self.rows_sha256,
        )


# --- канонический вид и сумма -------------------------------------------------------------


def _canonical_value(value: object) -> object:
    """Каноническое представление значения поля свечи.

    Числа canonicalizуются по **значению**, а не по написанию: `1.50` и `1.5` — одно число, и сумма
    от приписанного нуля не меняется. `bool` проверяется раньше `int`: иначе `True` стало бы
    единицей. Контекст арифметики индикаторов (`ADR-056` п. 4) здесь не нужен: слой ничего не
    складывает и не делит — он только переводит уже готовые значения в байты.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise DatasetSetupError(
                f"цена обязана быть конечной Decimal, получено {value!r} (`§11`)"
            )
        return str(value.normalize())
    if isinstance(value, datetime):
        _check_moment(value, "момент строки датасета")
        return value.isoformat()
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return value
    raise DatasetSetupError(
        f"поле свечи содержит значение рода {type(value).__name__}: канонического представления у"
        " него нет"
    )


def _row_payload(row: DatasetRow) -> dict[str, object]:
    payload: dict[str, object] = {"instrument_uid": row.instrument_uid}
    for name in CANDLE_FIELD_NAMES:
        payload[name] = _canonical_value(getattr(row.candle, name))
    return payload


def _row_sort_key(row: DatasetRow) -> tuple[str, str, datetime]:
    return (row.instrument_uid, row.candle.interval, row.candle.ts)


def rows_sha256(rows: Sequence[DatasetRow]) -> str:
    """Контрольная сумма данных: `SHA-256` от канонической сортировки строк (`§11.1`).

    Сортировка — (инструмент, интервал, момент), поэтому сумма не зависит от порядка подачи строк;
    каждая строка — один объект канонического JSON, строки разделены переводом строки, так что два
    разных набора строк не дают одинаковый поток байтов.

    Сумма считается по **всем** строкам датасета: датасет — это весь набор, а не один ряд покрытия.
    """
    if not rows:
        raise DatasetSetupError("ряд пуст: контрольной суммы пустого датасета не бывает")
    hasher = hashlib.sha256()
    for row in sorted(rows, key=_row_sort_key):
        hasher.update(_canonical(_row_payload(row)).encode("utf-8"))
        hasher.update(b"\n")
    return hasher.hexdigest()


# --- сборка измеренной половины -----------------------------------------------------------


def _group_rows(rows: Sequence[DatasetRow]) -> dict[tuple[str, str], list[DatasetRow]]:
    grouped: dict[tuple[str, str], list[DatasetRow]] = {}
    for index, row in enumerate(rows):
        if not isinstance(row, DatasetRow):
            raise DatasetSetupError(
                f"позиция {index}: ожидался `DatasetRow`, получено {type(row).__name__}: ряд"
                " собирается из строк датасета, а не из голых свечей"
            )
        grouped.setdefault(row.key, []).append(row)
    return grouped


def _range_moments(group: Sequence[DatasetRow]) -> list[datetime]:
    moments = sorted(row.moment for row in group)
    duplicates = sorted(
        {moment for index, moment in enumerate(moments) if index and moment == moments[index - 1]}
    )
    if duplicates:
        raise DatasetSetupError(
            f"строки ряда стоят на одном месте {duplicates}: дубликат свечи делает сетку разрывов"
            " невычислимой, а «число строк» — завышенным"
        )
    return moments


def _check_grid(
    key: tuple[str, str], moments: Sequence[datetime], interval_length: timedelta
) -> int:
    """Проверить, что ряд лежит на заявленной сетке, и вернуть кратность самого большого шага.

    Два отказа здесь разные по смыслу:
    `не_кратный_шаг` — ряд противоречит интервалу (например заявлен `1m` для ряда `37s`), и
    `одинаковая_кратность` — **каждый** шаг кратен одному и тому же числу больше одного: это либо
    неверно заявленный интервал, либо датасет с ровными дырами, и различает их только носитель
    торговых сессий (`T-205`).
    """
    if len(moments) < 2:
        return 1
    multiples: list[int] = []
    for index in range(1, len(moments)):
        step = moments[index] - moments[index - 1]
        if step % interval_length != timedelta(0):
            raise DatasetSetupError(
                f"шаг {step} между свечами {moments[index - 1]} и {moments[index]} ряда {key} не"
                f" кратен интервалу {interval_length}: ряд противоречит заявленной сетке, и число"
                " пропусков на нём было бы числом без смысла"
            )
        multiples.append(int(step // interval_length))
    if (
        len(moments) >= MIN_UNIFORM_GRID_ROWS
        and len(set(multiples)) == 1
        and multiples[0] > LEGAL_STEP_INTERVALS
    ):
        raise DatasetSetupError(
            f"каждый шаг ряда {key} кратен {multiples[0]} интервалам"
            f" {interval_length}: это либо неверно заявленный интервал, либо датасет с ровными"
            " дырами через равный шаг. Носителя торговых сессий нет (`T-205`), и слой не выбирает"
            " одно из двух: ряд отвергается, а не превращается в датасет с непрерывными разрывами"
        )
    return max(multiples)


def dataset_facts(
    rows: Sequence[DatasetRow], *, interval_lengths: Mapping[str, timedelta]
) -> DatasetFacts:
    """Измерить датасет по ряду: покрытие, записями о разрывах и суммой строк.

    Длительность интервала объявляется вызывающим слоем (`interval_lengths` по меткам источника):
    имён интервалов `§3.7` в этом пакете нет намеренно, и слой не вправе выводить длительность из
    имени — иначе неверная длительность молча превратила бы ровный ряд в «разрывы».

    Заявленный интервал, не давший ни одной строки, — отказ: так опечатка в имени интервала
    сокращает датасет, не оставив следов.
    """
    grouped = _group_rows(rows)
    if not grouped:
        raise DatasetSetupError("ряд пуст: датасета нет")
    declared: dict[str, int] = {}
    for label, length in interval_lengths.items():
        if not isinstance(label, str) or not label.strip():
            raise DatasetSetupError("объявлена пустая метка интервала: метку даёт источник")
        declared[label] = _seconds_value(length, f"interval {label!r}")
    absent = sorted(label for label in declared if not any(key[1] == label for key in grouped))
    if absent:
        raise DatasetSetupError(
            f"интервал {absent} не дал ни одной строки: заявленный интервал обязан стоять в ряду"
            " (опечатка в имени сокращает датасет молча)"
        )
    unknown = sorted({key[1] for key in grouped} - set(declared))
    if unknown:
        raise DatasetSetupError(
            f"интервал {unknown} не объявлен: длительность интервала обязана прийти значением,"
            f" объявлено {sorted(declared)}"
        )

    ranges: list[DatasetRange] = []
    gaps: list[DatasetGap] = []
    for key in sorted(grouped):
        group = sorted(grouped[key], key=lambda row: row.moment)
        interval_length = timedelta(seconds=declared[key[1]])
        moments = _range_moments(group)
        _check_grid(key, moments, interval_length)
        ranges.append(
            DatasetRange(
                instrument_uid=key[0],
                interval=key[1],
                interval_length=interval_length,
                first_bar_ts=moments[0],
                last_bar_ts=moments[-1],
                rows=len(moments),
            )
        )
        for index in range(1, len(moments)):
            multiple = int((moments[index] - moments[index - 1]) // interval_length)
            if multiple > LEGAL_STEP_INTERVALS:
                gaps.append(
                    DatasetGap(
                        instrument_uid=key[0],
                        interval=key[1],
                        before_bar_ts=moments[index - 1],
                        after_bar_ts=moments[index],
                        step_intervals=multiple,
                        missing_bars=multiple - 1,
                    )
                )

    facts = DatasetFacts(ranges=tuple(ranges), gaps=tuple(gaps), rows_sha256=rows_sha256(rows))
    for key in sorted({item.key for item in facts.ranges}):
        measured = row_geometry(
            [row.candle for row in sorted(grouped[key], key=lambda row: row.moment)],
            interval_length=facts.ranges_of(key)[0].interval_length,
        )
        derived = facts.geometry_of(key)
        if measured != derived:
            raise DatasetSetupError(
                f"полнота ряда {key} посчитана двумя способами по-разному: геометрия по свечам"
                f" — {measured.holes} разрывов, {measured.missing_bars} подразумеваемых баров, шаг"
                f" {measured.largest_step_multiple}; записями о разрывах — {derived.holes} разрывов,"
                f" {derived.missing_bars} баров, шаг {derived.largest_step_multiple}"
            )
    return facts


# --- манифест ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DatasetManifest:
    """Манифест датасета: описание выгрузки плюс измеренная половина и два отпечатка.

    Половины разделены намеренно, как у записи прогона (`ADR-080`): «выгрузка другая» и «измеренные
    данные подменены» — два разных расхождения, и один отпечаток смешал бы их.
    """

    dataset_uid: str
    dataset_name: str
    created_at: datetime
    extract_version: str
    source: str
    facts: DatasetFacts

    def __post_init__(self) -> None:
        _require_dataset_uid(self.dataset_uid)
        _require_description(self.dataset_name, "dataset_name", DATASET_NAME_MAX_CHARS)
        _require_description(
            self.extract_version, "extract_version", DATASET_EXTRACT_VERSION_MAX_CHARS
        )
        _require_description(self.source, "source", DATASET_SOURCE_MAX_CHARS)
        _check_moment(self.created_at, "created_at манифеста")
        if not isinstance(self.facts, DatasetFacts):
            raise DatasetSetupError(
                f"манифест обязан нести `DatasetFacts`, получено {type(self.facts).__name__}"
            )

    @property
    def ranges(self) -> tuple[DatasetRange, ...]:
        return self.facts.ranges

    @property
    def gaps(self) -> tuple[DatasetGap, ...]:
        return self.facts.gaps

    @property
    def rows_sha256(self) -> str:
        return self.facts.rows_sha256

    def descriptor_payload(self) -> dict[str, object]:
        return {
            "dataset_uid": self.dataset_uid,
            "dataset_name": self.dataset_name,
            "created_at": self.created_at.isoformat(),
            "extract_version": self.extract_version,
            "source": self.source,
        }

    def facts_payload(self) -> dict[str, object]:
        facts = self.facts
        return {
            "coverage": [
                dict(zip(MANIFEST_COVERAGE_KEYS, item.measure(), strict=True))
                for item in facts.ranges
            ],
            "totals": {"ranges": len(facts.ranges), "rows": facts.total_rows},
            "checksum": {
                "algorithm": CHECKSUM_ALGORITHM,
                "canonical_form": CHECKSUM_CANONICAL_FORM,
                "rows_sha256": facts.rows_sha256,
            },
            "completeness": {
                "ranges": len(facts.ranges),
                "holes": facts.holes,
                "missing_bars": facts.missing_bars,
                "largest_step_multiple": facts.largest_step_multiple,
                MANIFEST_GAPS_KEY: [
                    dict(zip(MANIFEST_GAP_KEYS, item.measure(), strict=True)) for item in facts.gaps
                ],
            },
        }

    def manifest_payload(self) -> dict[str, object]:
        return {
            "carrier_schema": DATASET_SCHEMA,
            "descriptor": self.descriptor_payload(),
            **self.facts_payload(),
            "digests": {"descriptor": self.digest_descriptor(), "facts": self.digest_facts()},
        }

    def digest_descriptor(self) -> str:
        return _digest({"descriptor": self.descriptor_payload()})

    def digest_facts(self) -> str:
        return _digest(dict(self.facts_payload()))


def build_manifest(
    *,
    dataset_uid: str,
    dataset_name: str,
    created_at: datetime,
    extract_version: str,
    source: str,
    rows: Sequence[DatasetRow],
    interval_lengths: Mapping[str, timedelta],
) -> DatasetManifest:
    """Собрать манифест датасета по ряду: измерить, а не переписать объявленное.

    Порядок подачи строк на результат не влияет (`REQ-backtest-01`): сумма считается по
    канонической сортировке, покрытие и записи о разрывах сортируются, поэтому два вызова на одном
    наборе строк дают побайтово одинаковую публикацию.
    """
    return DatasetManifest(
        dataset_uid=dataset_uid,
        dataset_name=dataset_name,
        created_at=created_at,
        extract_version=extract_version,
        source=source,
        facts=dataset_facts(rows, interval_lengths=interval_lengths),
    )


# --- сверка ряда и ссылки прогона ---------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DatasetVerification:
    """Итог сверки поданного ряда с манифестом: исход и разошедшиеся половины."""

    verdict: str
    differing: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.verdict not in DATASET_ROWS_VERDICTS:
            raise DatasetSetupError(
                f"исход сверки ряда {self.verdict!r} вне перечня {DATASET_ROWS_VERDICTS}"
            )
        if (self.verdict == DATASET_ROWS_DIVERGED) != bool(self.differing):
            raise DatasetSetupError(
                "исход «ряд отличается от манифеста» обязан называть, что именно разошлось,"
                f" получено {self.differing}"
            )
        unknown = sorted(set(self.differing) - set(DATASET_HALF_NAMES))
        if unknown:
            raise DatasetSetupError(f"разошедшаяся половина {unknown} вне закрытого перечня")


def verify_rows(
    manifest: DatasetManifest,
    rows: Sequence[DatasetRow],
    *,
    interval_lengths: Mapping[str, timedelta],
) -> DatasetVerification:
    """Сверить поданный ряд с манифестом — половина «данные вне датасета с манифестом».

    Ряд переснимается целиком: покрытие, разрывы и сумма считаются заново и сравниваются по
    половинам. Отдельного исхода «ряд короче» нет — это расхождение покрытия, и оно называется тем
    же словом, что и более длинный ряд.
    """
    measured = dataset_facts(rows, interval_lengths=interval_lengths)
    differing = [
        half
        for half, left, right in (
            (
                "coverage",
                tuple(item.measure() for item in measured.ranges),
                tuple(item.measure() for item in manifest.facts.ranges),
            ),
            (
                "gaps",
                tuple(item.measure() for item in measured.gaps),
                tuple(item.measure() for item in manifest.facts.gaps),
            ),
            ("checksum", measured.rows_sha256, manifest.facts.rows_sha256),
        )
        if left != right
    ]
    if not differing:
        return DatasetVerification(verdict=DATASET_ROWS_MATCH, differing=())
    return DatasetVerification(verdict=DATASET_ROWS_DIVERGED, differing=tuple(differing))


@dataclass(frozen=True, slots=True)
class DatasetReferenceVerdict:
    """Итог сверки ссылки прогона с каталогом манифестов.

    Исход не существует отдельно от доказательств: «покрыто» обязано называть датасет, «суммы
    разошлись» — называть расхождение, «не покрыто» не может называть несуществующий датасет.
    Поэтому соответствие исхода и содержимого проверяется здесь же.
    """

    verdict: str
    dataset_uids: tuple[str, ...]
    differing: tuple[str, ...]
    note: str

    def __post_init__(self) -> None:
        if self.verdict not in DATASET_REFERENCE_VERDICTS:
            raise DatasetSetupError(
                f"исход ссылки {self.verdict!r} вне перечня {DATASET_REFERENCE_VERDICTS}"
            )
        if sorted(set(self.dataset_uids)) != list(self.dataset_uids):
            raise DatasetSetupError(
                "перечень датасетов обязан быть отсортированным и без повторов, получено"
                f" {self.dataset_uids}"
            )
        unknown = sorted(set(self.differing) - set(DATASET_HALF_NAMES))
        if unknown:
            raise DatasetSetupError(f"расхождение {unknown} вне закрытого перечня половин")
        if self.verdict == DATASET_REFERENCE_COVERED:
            if not self.dataset_uids or self.differing:
                raise DatasetSetupError(
                    "исход «покрыто» обязан называть датасет и не называть расхождений"
                )
            if NO_DECLARED_CHECKSUM in self.note:
                raise DatasetSetupError("исход «покрыто» не может печатать строку «суммы нет»")
        if self.verdict in (DATASET_REFERENCE_DIVERGED, DATASET_REFERENCE_AMBIGUOUS) and (
            "checksum" not in self.differing or not self.dataset_uids
        ):
            raise DatasetSetupError(
                f"исход {self.verdict!r} обязан называть расхождение суммы и датасеты-кандидаты"
            )
        if self.verdict == DATASET_REFERENCE_AMBIGUOUS and len(self.dataset_uids) < 2:
            raise DatasetSetupError(
                "исход «несколько манифестов» обязан назвать не менее двух датасетов"
            )
        if self.verdict in (DATASET_REFERENCE_UNCOVERED, DATASET_REFERENCE_UNDECLARED) and (
            self.dataset_uids
        ):
            raise DatasetSetupError(
                f"исход {self.verdict!r} не может называть датасеты: их нет или их не выбирали"
            )
        if self.verdict == DATASET_REFERENCE_UNDECLARED and NO_DECLARED_CHECKSUM not in self.note:
            raise DatasetSetupError(
                "исход «сумма не объявлена» обязан печатать ту же строку, что и карточка прогона"
            )
        if not self.note.strip():
            raise DatasetSetupError("исход сверки обязан называть границу словами")


def dataset_reference(manifest: DatasetManifest, *, label: str) -> DatasetReference:
    """Собрать ссылку прогона по манифесту: сумму объявляет манифест, а не вызывающий слой.

    Отказывает, если у датасета больше одного ряда покрытия: сумма строк считается по всем строкам
    датасета и не обязана быть суммой одного отрезка. Это названная граница, а не недоделка
    (`ADR-086` п. 9).
    """
    if len(manifest.facts.ranges) != 1:
        raise DatasetSetupError(
            f"манифест описывает {len(manifest.facts.ranges)} ряда покрытия: сумма строк считается"
            " по всем строкам датасета и не обязана быть суммой одного отрезка ряда"
        )
    item = manifest.facts.ranges[0]
    return DatasetReference(
        label=label,
        instrument_uid=item.instrument_uid,
        interval_length=item.interval_length,
        rows=item.rows,
        first_bar_ts=item.first_bar_ts,
        last_bar_ts=item.last_bar_ts,
        declared_rows_sha256=manifest.facts.rows_sha256,
    )


def reference_verdict(
    manifests: Sequence[DatasetManifest], reference: DatasetReference
) -> DatasetReferenceVerdict:
    """Покрыта ли ссылка прогона манифестом и совпала ли сумма (`REQ-backtest-01` п. 1).

    Порядок решений назван: сначала покрытие («отрезка нет ни в одном манифесте» — это и есть
    «данные вне датасета»), потом объявленность суммы, потом её совпадение. Иначе прогон без суммы
    выглядел бы «не покрытым» там, где отрезок на самом деле описан.
    """
    target = (
        reference.instrument_uid,
        _seconds_value(reference.interval_length, "interval ссылки на ряд"),
        reference.first_bar_ts.isoformat(),
        reference.last_bar_ts.isoformat(),
        reference.rows,
    )
    candidates: list[tuple[str, str]] = [
        (manifest.dataset_uid, manifest.facts.rows_sha256)
        for manifest in manifests
        if any(item.grid() == target for item in manifest.facts.ranges)
    ]
    uids = tuple(sorted({uid for uid, _ in candidates}))
    if not candidates:
        return DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_UNCOVERED,
            dataset_uids=(),
            differing=(),
            note=(
                "отрезок ряда ссылки не описан ни в одном манифесте каталога: прогон использует"
                " данные вне датасета с манифестом (`REQ-backtest-01`)"
            ),
        )
    if reference.declared_rows_sha256 is None:
        return DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_UNDECLARED,
            dataset_uids=(),
            differing=(),
            note=(
                f"{NO_DECLARED_CHECKSUM}; датасет {uids[0]} описывает тот же отрезок, но сверять"
                " сумму не с чем"
            ),
        )
    sums = sorted({value for _, value in candidates})
    if len(sums) > 1:
        return DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_AMBIGUOUS,
            dataset_uids=uids,
            differing=("checksum",),
            note=(
                f"один и тот же отрезок описывают {len(sums)} датасетов с разными суммами строк:"
                " выбрать правильный нечем"
            ),
        )
    if sums[0] == reference.declared_rows_sha256:
        return DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_COVERED,
            dataset_uids=uids,
            differing=(),
            note=(
                f"сумма строк ссылки совпала с суммой манифеста {uids[0]}"
                f" ({CHECKSUM_ALGORITHM}, {CHECKSUM_CANONICAL_FORM})"
            ),
        )
    return DatasetReferenceVerdict(
        verdict=DATASET_REFERENCE_DIVERGED,
        dataset_uids=uids,
        differing=("checksum",),
        note=(
            f"манифест {uids[0]} описывает тот же отрезок, но сумма строк разнилась: прогон"
            " объявлял одну сумму, датасет посчитал другую"
        ),
    )


# --- публикация и чтение ------------------------------------------------------------------


def _catalog_root(catalog_dir: object) -> Path:
    if not isinstance(catalog_dir, Path):
        raise DatasetSetupError(
            f"каталог датасетов обязан быть путём, получено {catalog_dir!r}: носитель не создаёт"
            " каталог сам — его заводит вызывающий слой (тот же порядок, что у носителя прогонов)"
        )
    if not catalog_dir.is_dir():
        raise DatasetSetupError(
            f"каталога датасетов нет: {catalog_dir}. Носитель не создаёт каталог молча: опечатка в"
            " пути не должна порождать пустой каталог, который выглядит как история датасетов"
        )
    return catalog_dir.resolve()


def manifest_path(catalog_dir: Path, dataset_uid: object) -> Path:
    """Путь манифеста; имя проверяется грамматикой до обращения к файловой системе."""
    key = _require_dataset_uid(dataset_uid)
    root = _catalog_root(catalog_dir)
    dataset_dir = root / key
    if dataset_dir.parent != root or dataset_dir.name != key:
        raise DatasetSetupError(
            f"каталог датасета {dataset_uid!r} вышел бы за пределы {root} — отказ до открытия файла"
        )
    return dataset_dir / MANIFEST_FILE_NAME


def write_manifest(catalog_dir: Path, manifest: DatasetManifest) -> Path:
    """Опубликовать манифест: атомарно, один раз, без перезаписи.

    Манифест — факт о конкретной выгрузке: править его задним числом означает правку истории
    прогонов, которые на этом датасете играли. Нужна другая выгрузка — другой идентификатор.
    """
    path = manifest_path(catalog_dir, manifest.dataset_uid)
    dataset_dir = path.parent
    if dataset_dir.exists():
        raise DatasetSetupError(
            f"каталог датасета {manifest.dataset_uid!r} уже есть: {dataset_dir}. Манифест не"
            " перезаписывается; повторная выгрузка публикуется под другим идентификатором"
        )
    payload = manifest.manifest_payload()
    _require_keys(payload, MANIFEST_KEYS, where="готовый манифест датасета")
    text_value = json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=1) + "\n"
    dataset_dir.mkdir(parents=False, exist_ok=False)
    part = dataset_dir / MANIFEST_PART_FILE_NAME
    final = dataset_dir / MANIFEST_FILE_NAME
    try:
        part.write_text(text_value, encoding="utf-8")
        part.replace(final)
    except OSError as error:
        if part.exists():
            part.unlink()
        raise DatasetSetupError(
            f"манифест датасета {manifest.dataset_uid!r} не опубликован: {error}"
        ) from error
    return final


def read_manifest(catalog_dir: Path, dataset_uid: str) -> DatasetManifest:
    """Прочитать и проверить манифест. Половинчатого значения метод не возвращает никогда."""
    path = manifest_path(catalog_dir, dataset_uid)
    if not path.is_file():
        raise DatasetManifestError(
            f"манифеста датасета {dataset_uid!r} нет: {path}. «Манифеста нет» и «манифест не"
            " читается» — разные утверждения, и отказывают они по-разному"
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as error:
        raise DatasetManifestError(f"файл манифеста {path} разобран не был: {error}") from error
    return decode_manifest(payload, where=str(path), dataset_uid=str(dataset_uid))


def decode_manifest(payload: object, *, where: str, dataset_uid: str) -> DatasetManifest:
    """Собрать манифест из прочитанного объекта: закрытые ключи, отпечатки, сверки чисел."""
    root = _as_mapping(payload, f"{where}: корень манифеста")
    _require_keys(root, MANIFEST_KEYS, where=f"{where}: корень манифеста")
    schema = _text(root["carrier_schema"], "carrier_schema")
    if schema != DATASET_SCHEMA:
        raise DatasetManifestError(
            f"{where}: версия формы манифеста {schema!r}, носитель читает {DATASET_SCHEMA!r}:"
            " молча читать чужую форму нельзя"
        )

    descriptor = _as_mapping(root["descriptor"], f"{where}: раздел descriptor")
    _require_keys(descriptor, MANIFEST_DESCRIPTOR_KEYS, where=f"{where}: раздел descriptor")

    ranges: list[DatasetRange] = []
    for entry in _as_list(root["coverage"], f"{where}: раздел coverage"):
        item = _as_mapping(entry, f"{where}: запись покрытия")
        _require_keys(item, MANIFEST_COVERAGE_KEYS, where=f"{where}: запись покрытия")
        ranges.append(
            DatasetRange(
                instrument_uid=_text(item["instrument_uid"], "instrument_uid покрытия"),
                interval=_text(item["interval"], "interval покрытия"),
                interval_length=_read_seconds(
                    item["interval_seconds"], "interval_seconds покрытия"
                ),
                first_bar_ts=_read_moment(item["first_bar_ts"], "first_bar_ts покрытия"),
                last_bar_ts=_read_moment(item["last_bar_ts"], "last_bar_ts покрытия"),
                rows=_positive_integer(item["rows"], "rows покрытия"),
            )
        )

    totals = _as_mapping(root["totals"], f"{where}: раздел totals")
    _require_keys(totals, MANIFEST_TOTALS_KEYS, where=f"{where}: раздел totals")
    checksum = _as_mapping(root["checksum"], f"{where}: раздел checksum")
    _require_keys(checksum, MANIFEST_CHECKSUM_KEYS, where=f"{where}: раздел checksum")
    algorithm = _text(checksum["algorithm"], "algorithm")
    if algorithm != CHECKSUM_ALGORITHM:
        raise DatasetManifestError(
            f"{where}: контрольная сумма названа алгоритмом {algorithm!r}, а носитель считает по"
            f" {CHECKSUM_ALGORITHM!r}: сравнивать такие суммы нельзя"
        )
    canonical_form = _text(checksum["canonical_form"], "canonical_form")
    if canonical_form != CHECKSUM_CANONICAL_FORM:
        raise DatasetManifestError(
            f"{where}: контрольная сумма посчитана по каноническому виду {canonical_form!r},"
            f" а носитель считает по {CHECKSUM_CANONICAL_FORM!r}"
        )

    completeness = _as_mapping(root["completeness"], f"{where}: раздел completeness")
    _require_keys(completeness, MANIFEST_COMPLETENESS_KEYS, where=f"{where}: раздел completeness")
    gaps: list[DatasetGap] = []
    for entry in _as_list(completeness[MANIFEST_GAPS_KEY], f"{where}: раздел history_gaps"):
        item = _as_mapping(entry, f"{where}: запись history_gaps")
        _require_keys(item, MANIFEST_GAP_KEYS, where=f"{where}: запись history_gaps")
        gaps.append(
            DatasetGap(
                instrument_uid=_text(item["instrument_uid"], "instrument_uid разрыва"),
                interval=_text(item["interval"], "interval разрыва"),
                before_bar_ts=_read_moment(item["before_bar_ts"], "before_bar_ts разрыва"),
                after_bar_ts=_read_moment(item["after_bar_ts"], "after_bar_ts разрыва"),
                step_intervals=_positive_integer(item["step_intervals"], "step_intervals разрыва"),
                missing_bars=_non_negative_integer(item["missing_bars"], "missing_bars разрыва"),
            )
        )

    facts = DatasetFacts(
        ranges=tuple(ranges),
        gaps=tuple(gaps),
        rows_sha256=_text(checksum["rows_sha256"], "rows_sha256"),
    )
    _require_consistency(facts, totals=totals, completeness=completeness, where=where)

    manifest = DatasetManifest(
        dataset_uid=_text(descriptor["dataset_uid"], "dataset_uid"),
        dataset_name=_text(descriptor["dataset_name"], "dataset_name"),
        created_at=_read_moment(descriptor["created_at"], "created_at"),
        extract_version=_text(descriptor["extract_version"], "extract_version"),
        source=_text(descriptor["source"], "source"),
        facts=facts,
    )
    if manifest.dataset_uid != _require_dataset_uid(dataset_uid):
        raise DatasetManifestError(
            f"{where}: идентификатор датасета в описании разошёлся с именем каталога"
        )
    digests = _as_mapping(root["digests"], f"{where}: раздел digests")
    _require_keys(digests, MANIFEST_DIGEST_KEYS, where=f"{where}: раздел digests")
    stored_descriptor = _require_hex(digests["descriptor"], "отпечаток descriptor")
    stored_facts = _require_hex(digests["facts"], "отпечаток фактов")
    if manifest.digest_descriptor() != stored_descriptor:
        raise DatasetManifestError(
            f"{where}: отпечаток описания выгрузки не сошёлся: описание изменено относительно"
            " записанного отпечатка"
        )
    if manifest.digest_facts() != stored_facts:
        raise DatasetManifestError(
            f"{where}: отпечаток фактов не сошёлся: покрытие, суммы или разрывы изменены"
            " относительно записанного отпечатка"
        )
    return manifest


def _require_consistency(
    facts: DatasetFacts,
    *,
    totals: Mapping[str, object],
    completeness: Mapping[str, object],
    where: str,
) -> None:
    """Числа, напечатанные в файле, обязаны совпасть с выведенными из покрытия и записей о разрывах.

    Число строк и числа полноты напечатаны в файле для читателя, а не для расчёта: если бы они
    только пересчитывались, подмена числа в файле осталась бы незаметной для того, кто читает файл
    глазами. Поэтому сверка — часть разбора, а не вежливость.
    """
    stored_ranges = _positive_integer(totals["ranges"], "totals.ranges")
    stored_rows = _positive_integer(totals["rows"], "totals.rows")
    if stored_ranges != len(facts.ranges):
        raise DatasetManifestError(
            f"{where}: totals.ranges ({stored_ranges}) не равно числу рядов покрытия"
            f" ({len(facts.ranges)})"
        )
    if stored_rows != facts.total_rows:
        raise DatasetManifestError(
            f"{where}: totals.rows ({stored_rows}) не равно сумме строк покрытия"
            f" ({facts.total_rows})"
        )
    completeness_ranges = _positive_integer(completeness["ranges"], "completeness.ranges")
    if completeness_ranges != len(facts.ranges):
        raise DatasetManifestError(
            f"{where}: completeness.ranges ({completeness_ranges}) не равно числу рядов покрытия"
            f" ({len(facts.ranges)}): «наличие пропусков» считают по другому набору рядов"
        )
    for name, measured in (
        ("holes", facts.holes),
        ("missing_bars", facts.missing_bars),
        ("largest_step_multiple", facts.largest_step_multiple),
    ):
        stored = _non_negative_integer(completeness[name], f"completeness.{name}")
        if stored != measured:
            raise DatasetManifestError(
                f"{where}: completeness.{name} ({stored}) не равно значению, выведенному из записей"
                f" о разрывах ({measured})"
            )


def catalog_manifests(catalog_dir: Path) -> tuple[DatasetManifest, ...]:
    """Все манифесты каталога — свежие первыми.

    Подкаталог без манифеста, неопубликованный `.part` или посторонний файл рядом — отказ, а не
    «прочитали сколько смогли»: молча пропущенный манифест делает историю короче, чем она есть, и
    именно так выглядит усечение числа датасетов.
    """
    root = _catalog_root(catalog_dir)
    offenders: list[str] = []
    manifests: list[DatasetManifest] = []
    for entry in sorted(root.iterdir()):
        if entry.name == MANIFEST_PART_FILE_NAME:
            offenders.append(f"{entry.name}: неопубликованный манифест")
            continue
        if not entry.is_dir():
            offenders.append(f"{entry.name}: не каталог датасета")
            continue
        names = sorted(item.name for item in entry.iterdir())
        unexpected = [name for name in names if name != MANIFEST_FILE_NAME]
        if unexpected:
            details = ", ".join(
                f"{name}: незавершённая публикация"
                if name == MANIFEST_PART_FILE_NAME
                else f"{name}: посторонний файл"
                for name in unexpected
            )
            offenders.append(f"{entry.name}: {details}")
            continue
        try:
            manifests.append(read_manifest(root, entry.name))
        except DatasetError as error:
            offenders.append(f"{entry.name}: {error}")
    if offenders:
        raise DatasetManifestError(
            "каталог датасетов прочитан не был полностью: " + "; ".join(sorted(offenders))
        )
    return tuple(
        sorted(manifests, key=lambda item: (item.created_at, item.dataset_uid), reverse=True)
    )
