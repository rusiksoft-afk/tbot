"""Файловый носитель значения прогона бэктеста (`T-506` срез `R2a`, `ADR-080`).

Задача `T-506` — «UI бэктестов + предупреждения + запрет запуска при незакрытых предупреждениях»
(`TZ` §9.3 п. 19, §11.4). Её оффлайн-половина (`ADR-062`) посчитала коды и гейт, но показать их
нечему: значения прогона никуда не сохранялись — `ADR-060` п. 2 и п. 12 называли это прямо.
Основание этого среза — **ответ заказчика** из пакета позиций `docs/HANDOFF.md §4` (ask
`1f659ffe-0968-44bd-8193-b119a51c03b3`, позиция «носитель значения результата прогона»):
носителем становится **файловый каталог на диске**, а не таблица; слот Alembic `0009` под него не
занимается.

Что закреплено модулем:

1. **Запись — замкнутый набор разделов, а не произвольный словарь.** Разделов четыре: `identity`
   (имя прогона и момент записи), `inputs` (какой экземпляр стратегии, на каком отрезке ряда, какой
   моделью исполнения и какими параметрами — §11.4 требует показать «модель исполнения и комиссий
   (значения!)»), `outcome` (отчёт метрик и отчёт предупреждений, без третьей книги чисел) и
   `digests` (отпечатки половины входа и половины результата). Незнакомый ключ — отказ: опечатка в
   имени поля и «автор записи добавил своё» выглядят одинаково, если их принять.
2. **Значения берутся у готовых отчётов, а не пересчитываются.** `metrics.py` и `warnings.py`
   остаются единственными местами, где числа считаются; носитель кодирует отчёты и восстанавливает
   их теми же классами, у которых есть собственные сверки, — поэтому испорченная запись не «выглядит
   правдоподобно», а отказывает. Второй формул в носителе нет.
3. **Наборы замкнуты и на записи.** Скалярных метрик в записи ровно `METRIC_NAMES`, рядов — ровно
   `METRIC_SERIES_NAMES`, предупреждений — ровно `WARNING_CODES` в порядке §11.4 (порядок держит сам
   `WarningReport`). Пропажа метрики и её дубль красны одинаково: запись читается не только сразу
   после `run_metrics`, но и через месяц из файла, который могли отредактировать.
4. **Числа — `Decimal`, `float` отвергается (`TZ` §15).** Отпечаток считается по *значению* числа
   (текст `Decimal`), а не по написанию: `1.50` и `1.5` — одно число.
5. **Воспроизводимость читается из записи (`REQ-backtest-01`).** Отпечаток входа накрывает версию
   формы метрик, экземпляр стратегии, ссылку на ряд, режим, капитал, число наблюдений в году,
   параметры и модель исполнения; отпечаток результата — метрики и предупреждения. Исходов сверки
   три, и третий («входы различаются») перечисляет, **какие именно** поля входа различились:
   «несравнимо» без перечисления неотличимо от «поссорились».
6. **Ссылка на ряд — объявленная, а не сверенная.** Манифеста ряда (`REQ-backtest-01`) и
   контрольной суммы в репозитории нет — это `T-501` и `T-206`. Носитель хранит то, что объявил
   вызывающий слой (метку, границы, число свечей, объявленную контрольную сумму) и проверяет только
   форму суммы: сводить объявленное с фактическим рядом слой нечем.
7. **Часов у носителя нет.** Момент записи приходит значением: §13.3 п. 8 требует, чтобы повторный
   прогон дал тот же результат, а дата файла или `mtime` значением прогона не являются.
8. **Запись не перезаписывается и не правится.** Прогон — факт; правка задним числом уничтожает то
   самое доказательство, ради которого запись заведена. Нужен другой прогон — другое имя.
9. **Имя прогона проверяется грамматикой до обращения к файловой системе.** Каталог прогона — имя
   прогона, поэтому разделители пути, «точка-точка» и заглавные буквы отвергаются до любого `Path`.

Чего здесь сознательно нет (границы, а не недоделка):

- **страниц консоли** (`apps/web/routes/backtests.py`: список прогонов, карточка, эквити с
  заштрихованной просадкой, таблица сделок, распределение P&L, сравнение двух прогонов) — следующий
  срез; в этом срезе носитель из процесса никто не читает;
- **таблицы схемы**: машинного имени таблицы из ТЗ в исходниках нет, головы Alembic и слотов
  `0009`/`0010` срез не касался (`ADR-051`);
- **подтверждения оператора и состояния «предупреждение закрыто»**: строка §11.4 требует записи в
  журнал аудита, а имени события в закрытом реестре §8.7 на тот срез не было; сейчас имя названо
  срезом документов `ADR-113` (пометка к редакции 1.0), но носителя подтверждения и состояния
  «закрыто» в этом носителе нет — это следующий срез (позиция заказчика от 2026-12-07 относит
  признак носителю записи, а не странице);
- **строк сделок и распределения P&L по сделкам**: запись держит отчёты метрик и предупреждений, а
  циклы сделки считает `_round_trips` слоя метрик (`ADR-060` п. 1: «одна формула на метрику»).
  Второй копии разбора цикла сделки в носителе нет; чем именно карточка будет печатать таблицу
  сделок — отдельный срез;
- **пар «in-sample vs out-of-sample»**: §11.4 требует их в карточке, а живут они в отчёте поиска
  (`WindowOutcome`, `ADR-061` п. 5). Запись одного прогона их не выдумывает;
- **писателя от процесса и планировщика прогонов**: вызывающего слоя, который запускал бы `run_bars`
  + `run_metrics` и публиковал запись, в репозитории нет — писателя проверяют проверки;
- **структурных значений параметров**: значения параметров замкнуты скалярами, словарь/список/
  объект — отказ с названием параметра. Носителя конфигурации стратегии (`T-402`) нет, и
  сериализовать «что угодно» значит получить запись, которую нельзя прочитать.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final
from uuid import UUID

from packages.backtest.fill_model import FillModelConfig
from packages.backtest.metrics import (
    FORMULA_VERSION,
    METRIC_NAMES,
    METRIC_SERIES_NAMES,
    MetricPoint,
    MetricSeries,
    MetricsReport,
    MetricValue,
)
from packages.backtest.phases import LOOKAHEAD_MODES, BacktestError
from packages.backtest.warnings import (
    PRODUCTION_USE_VERDICTS,
    WARNING_CODES,
    WARNING_VERDICTS,
    RowGeometry,
    WarningItem,
    WarningReport,
)

# --- закрытые написания носителя ---------------------------------------------------------

#: Версия формы записи. Она входит в отпечаток половины входа: запись, выпущенную другой версией
#: формы, нельзя сравнивать с этой как «тот же прогон» — сравнение было бы утверждением о двух
#: разных наборах полей.
#: Форма записи прогона. `run-record/2` — срез `T-506` `R2a`: ссылка на ряд обязана называть
#: манифест датасета **двумя отпечатками его половин** (`ADR-092`); в `run-record/1` этих полей
#: не было вовсе. Прежнюю форму читатель отвергает словами, а не читает молча: напечатанное
#: «манифеста нет» в `run-record/1` означало «слоя манифестов ещё не было», а в `run-record/2` —
#: «манифест есть, но вызывающий слой его не назвал»; одно чтение на две разные факты.
CARRIER_SCHEMA: Final = "run-record/2"

#: Имя файла записи внутри каталога прогона. Одно на весь носитель: второй писатель с другим именем
#: сделал бы утверждение «запись есть» непроверяемым.
RECORD_FILE_NAME: Final = "record.json"

#: Временное имя атомарной публикации: виден либо прежний файл, либо новый.
PART_FILE_NAME: Final = "record.json.part"

#: Грамматика имени прогона. Строчные символы — потому что каталог живёт и на регистронезависимой
#: файловой системе: `R1` и `r1` были бы двумя именами одного прогона, и «число прогонов»
#: перестало бы быть числом.
RUN_UID_MIN_CHARS: Final = 8
RUN_UID_MAX_CHARS: Final = 64
RUN_UID_ALPHABET: Final[frozenset[str]] = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-")
RUN_UID_EDGE_ALPHABET: Final[frozenset[str]] = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")

#: Потолки длины имени и строкового значения параметра. Длинное имя — признак того, что в
#: параметры записали не параметр.
PARAM_NAME_MAX_CHARS: Final = 64
PARAM_TEXT_MAX_CHARS: Final = 512

#: Подстроки, которым не место в имени параметра. Запись лежит на диске в открытом виде и попадает
#: в артефакты прогонов, поэтому имя вида `sandbox_token` — не «неудачное имя», а утечка значения
#: (`ADR-019`, `ADR-004`).
FORBIDDEN_PARAM_NAME_MARKS: Final[tuple[str, ...]] = (
    "token",
    "password",
    "passwd",
    "secret",
    "cipher",
    "passphrase",
    "cookie",
    "apikey",
)

#: Закрытый перечень родов значения. Род записан тегом, потому что объявленного типа у значения нет:
#: иначе `1` и `true` неразличимы, а `Decimal("1.5")` и `"1.5"` — одно и то же.
PARAM_VALUE_KINDS: Final[tuple[str, ...]] = (
    "null",
    "bool",
    "int",
    "decimal",
    "text",
    "timestamp",
    "duration",
)

#: Исходы сверки двух записей (`REQ-backtest-01`, `§13.3` п. 8: «повторный прогон на том же
#  датасете и тех же параметрах обязан дать идентичные метрики»). Третий исход — не «расхождение»:
#  у сравниваемых прогонов разные объявленные входы, и о воспроизводимости говорить нечего.
REPRO_MATCH: Final = "same_inputs_same_outcome"
REPRO_DIVERGED: Final = "same_inputs_different_outcome"
REPRO_NOT_COMPARABLE: Final = "inputs_differ"
REPRO_VERDICTS: Final[tuple[str, ...]] = (REPRO_MATCH, REPRO_DIVERGED, REPRO_NOT_COMPARABLE)

#: Закрытые наборы ключей разделов; проверка двусторонняя — и лишнее, и недостающее красны.
RECORD_KEYS: Final[tuple[str, ...]] = ("carrier_schema", "identity", "inputs", "outcome", "digests")
IDENTITY_KEYS: Final[tuple[str, ...]] = ("run_uid", "recorded_at")
INPUT_KEYS: Final[tuple[str, ...]] = (
    "strategy_id",
    "dataset",
    "look_ahead_mode",
    "initial_equity",
    "annual_observations",
    "parameters",
    "fill_model",
)
DATASET_KEYS: Final[tuple[str, ...]] = (
    "label",
    "instrument_uid",
    "interval_seconds",
    "rows",
    "first_bar_ts",
    "last_bar_ts",
    "declared_rows_sha256",
    "manifest_descriptor_sha256",
    "manifest_facts_sha256",
)
OUTCOME_KEYS: Final[tuple[str, ...]] = ("formula_version", "metrics", "warnings")
DIGEST_KEYS: Final[tuple[str, ...]] = ("inputs", "outcome")
METRICS_KEYS: Final[tuple[str, ...]] = (
    "run_uid",
    "bars",
    "initial_equity",
    "annual_observations",
    "formula_version",
    "scalars",
    "series",
)
SCALAR_KEYS: Final[tuple[str, ...]] = (
    "name",
    "value",
    "unit",
    "formula_version",
    "formula",
    "absent_reason",
)
SERIES_KEYS: Final[tuple[str, ...]] = (
    "name",
    "unit",
    "formula_version",
    "formula",
    "absent_reason",
    "points",
)
POINT_KEYS: Final[tuple[str, ...]] = ("label", "value")
WARNINGS_KEYS: Final[tuple[str, ...]] = ("production_use", "boundary", "row_geometry", "items")
GEOMETRY_KEYS: Final[tuple[str, ...]] = (
    "bars",
    "first_bar_ts",
    "last_bar_ts",
    "interval_seconds",
    "holes",
    "missing_bars",
    "largest_step_multiple",
)
WARNING_ITEM_KEYS: Final[tuple[str, ...]] = (
    "code",
    "verdict",
    "measured",
    "unit",
    "reasons",
    "detail",
)
FIELD_KEYS: Final[tuple[str, ...]] = ("name", "kind", "value")

#: Длина отпечатка в шестнадцатеричных знаках (`SHA-256`).
DIGEST_HEX_CHARS: Final = 64

#: Строки карточки для двух «значение не измерено» случаев: пустая клетка таблицы читается как
#: «сверка пройдена» и «разрывов нет» (`ADR-034` приём — неоконченный замер не бывает зелёным).
NO_DECLARED_CHECKSUM: Final = "контрольной суммы ряда нет: ряд ни с чем не сверялся"

#: Вторая честная клетка карточки: сумма объявлена, но манифеста датасета в ссылке нет. Сверять
#: нечем, и это называется словом, а не оставляется пустой клеткой (`ADR-080` держит тот же приём
#: для суммы).
NO_MANIFEST_IDENTITY: Final = (
    "манифеста датасета в записи нет: ссылку объявил вызывающий слой, ряд ни с каким манифестом"
    " не сверялся"
)


# --- отказы -----------------------------------------------------------------------------


class RunCatalogError(BacktestError):
    """Общий предок отказов носителя: вызывающий слой ловит его одним `except`."""


class RunCatalogSetupError(RunCatalogError):
    """Отказ обращения к носителю: плохое имя, нет каталога, попытка перезаписать запись.

    Это не «запись плохая», а обращение, которое нельзя исполнить; класс отделён от отказа разбора
    по той же причине, по которой `ADR-057` различает отказ настройки и отказ данных.
    """


class RunCatalogRecordError(RunCatalogError):
    """Запись не читается: файл битый, ключ незнакомый, отпечаток не сошёлся, набор не замкнут.

    Разбор отказывает, а не возвращает половину значения: карточка, собранная из наполовину
    прочитанной записи, напечатала бы «предупреждений нет» там, где их не прочитали.
    """


# --- значения записи --------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DatasetReference:
    """Ссылка на отрезок ряда, на котором игрался прогон: объявленная и сверяемая половины.

    Три законных формы, и только три:

    (а) **только объявленное** — ни суммы, ни манифеста: прогон утверждает отрезок словами, и
    карточка печатает `NO_DECLARED_CHECKSUM` и `NO_MANIFEST_IDENTITY`;
    (б) **объявленная сумма** — вызывающий слой посчитал сумму сам и ни с чем её не сверял;
    (в) **сумма + манифест** — оба отпечатка половин манифеста (`ADR-086`): ссылку собрал слой
    датасетов по манифесту, и сверка обязана сойтись (`datasets.reference_verdict`, `ADR-092`).

    Четвёртой формы нет: назвать манифест и не объявить сумму нельзя, потому что половина
    `facts` манифеста сама держит сумму строк — «манифест назван, а суммы нет» означало бы, что
    сумма в записи и сумма в названном манифесте различаются, и это отдельный отказ.

    `dataset_uid` здесь не пишется: грамматика имени датасета живёт в слое датасетов
    (`datasets.manifest_path`), а вторая её копия в носителе прогонов разошлась бы неминуемо.
    Манифест называется двумя отпечатками, имя читается из каталога по ним — одна грамматика
    имени на репозиторий.

    `rows`, `first_bar_ts`, `last_bar_ts`, `interval_length` описывают ровно тот отрезок, который
    подавался движку: для прогонов окна это половина окна (`ADR-061` п. 4), поэтому «период прогона»
    читается из записи, а не собирается догадкой.
    """

    label: str
    instrument_uid: str
    interval_length: timedelta
    rows: int
    first_bar_ts: datetime
    last_bar_ts: datetime
    declared_rows_sha256: str | None
    manifest_descriptor_sha256: str | None = None
    manifest_facts_sha256: str | None = None

    def __post_init__(self) -> None:
        if not self.label.strip():
            raise RunCatalogSetupError(
                "ссылка на ряд без метки: в карточке нечем ответить на вопрос «на каких данных"
                " играли»"
            )
        if not self.instrument_uid.strip():
            raise RunCatalogSetupError("ссылка на ряд без идентификатора инструмента")
        # Дробный интервал отвергается здесь, а не при вычислении отпечатка: интервал входит
        # и в отпечаток входа, и в сверку с геометрией ряда, и округлять его нельзя.
        _seconds_value(self.interval_length, "interval ссылки на ряд")
        if isinstance(self.rows, bool) or not isinstance(self.rows, int) or self.rows < 1:
            raise RunCatalogSetupError(
                f"число свечей обязано быть целым положительным, получено {self.rows!r}"
            )
        _check_moment(self.first_bar_ts, "first_bar_ts ссылки на ряд")
        _check_moment(self.last_bar_ts, "last_bar_ts ссылки на ряд")
        if self.rows == 1 and self.first_bar_ts != self.last_bar_ts:
            raise RunCatalogSetupError("в ряду одна свеча, а границы разные: период не читается")
        if self.rows > 1 and self.last_bar_ts <= self.first_bar_ts:
            raise RunCatalogSetupError(
                f"границы ряда перевёрнуты: {self.last_bar_ts} не позже {self.first_bar_ts}"
            )
        if self.declared_rows_sha256 is not None:
            _hex64_or_none(self.declared_rows_sha256, "объявленная контрольная сумма ряда")
        # Половины манифеста пишутся только парой: одна половина без другой не отвечает на вопрос
        # «манифест тот же?», а читатель не вправе додумывать отсутствующую.
        if (self.manifest_descriptor_sha256 is None) != (self.manifest_facts_sha256 is None):
            raise RunCatalogSetupError(
                "отпечатки половин манифеста пишутся парой: названа только половина, и по ней"
                " нельзя ответить, тот ли это манифест"
            )
        if self.manifest_descriptor_sha256 is not None:
            _hex64_or_none(
                self.manifest_descriptor_sha256, "отпечаток половины descriptor манифеста"
            )
            _hex64_or_none(self.manifest_facts_sha256, "отпечаток половины facts манифеста")
            if self.declared_rows_sha256 is None:
                raise RunCatalogSetupError(
                    "манифест назван, а сумма ряда не объявлена: половина `facts` манифеста сама"
                    " держит сумму строк, и пара «манифест есть, суммы нет» означает, что сумма в"
                    " записи и сумма в названном манифесте различаются"
                )

    @property
    def checksum_declared(self) -> bool:
        """Объявлена ли контрольная сумма: «суммы нет» обязано печататься словами."""
        return self.declared_rows_sha256 is not None

    @property
    def manifest_declared(self) -> bool:
        """Назван ли манифест датасета: «манифеста нет» обязано печататься словами."""
        return self.manifest_descriptor_sha256 is not None

    def checksum_note(self) -> str:
        """Строка карточки: сумма объявлена или её нет — оба случая называются словами."""
        if self.checksum_declared:
            return "контрольная сумма ряда объявлена вызывающим слоем и записана"
        return NO_DECLARED_CHECKSUM

    def manifest_note(self) -> str:
        """Строка карточки о манифесте: назван двумя отпечатками или не назван вовсе."""
        if self.manifest_declared:
            return (
                "манифест датасета назван двумя отпечатками половин (descriptor, facts): ссылку"
                " собрал слой датасетов, сверка обязана сойтись"
            )
        return NO_MANIFEST_IDENTITY


@dataclass(frozen=True, slots=True)
class ReproductionVerdict:
    """Итог сверки двух записей: исход, различившиеся поля входа и оба отпечатка результата."""

    verdict: str
    differing_inputs: tuple[str, ...]
    inputs_match: bool
    outcome_left: str
    outcome_right: str

    def __post_init__(self) -> None:
        if self.verdict not in REPRO_VERDICTS:
            raise RunCatalogSetupError(
                f"исход сверки {self.verdict!r} вне перечня {REPRO_VERDICTS}"
            )
        if (self.verdict == REPRO_NOT_COMPARABLE) != bool(self.differing_inputs):
            raise RunCatalogSetupError(
                "исход «входы различаются» обязан называть поля, которые различились, получено"
                f" {self.differing_inputs}"
            )
        if self.inputs_match != (self.verdict != REPRO_NOT_COMPARABLE):
            raise RunCatalogSetupError(
                f"признак совпадения входов противоречит исходу: {self.verdict} при"
                f" inputs_match={self.inputs_match}"
            )
        if self.verdict == REPRO_MATCH and self.outcome_left != self.outcome_right:
            raise RunCatalogSetupError(
                "исход «совпало» при разных отпечатках результата: числа разошлись, а исход это"
                " отрицает"
            )
        if self.verdict == REPRO_DIVERGED and self.outcome_left == self.outcome_right:
            raise RunCatalogSetupError(
                "исход «числа разошлись» при одинаковых отпечатках результата"
            )
        for name in ("outcome_left", "outcome_right"):
            value = getattr(self, name)
            if len(value) != DIGEST_HEX_CHARS:
                raise RunCatalogSetupError(
                    f"`{name}` обязан быть {DIGEST_HEX_CHARS} знаками, получено {len(value)}"
                )


# --- проверка и кодирование -------------------------------------------------------------


def _check_moment(value: object, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise RunCatalogSetupError(
            f"`{name}` обязано быть моментом с часовым поясом (`ADR-012`): запись без смещения"
            " читается двусмысленно, а период прогона перестаёт быть проверяемым"
        )


def _check_interval(value: object, name: str) -> None:
    if not isinstance(value, timedelta) or value <= timedelta(0):
        raise RunCatalogSetupError(
            f"`{name}` обязано быть положительным интервалом, получено {value!r}"
        )


def _seconds_value(value: timedelta, name: str) -> int:
    """Интервал хранится целым числом секунд.

    Дробный интервал не округляется: он входит в отпечаток входа и в геометрию ряда, и округление
    сделало бы «тот же интервал» другим числом. Отказ называет значение.
    """
    _check_interval(value, name)
    if value % timedelta(seconds=1) != timedelta(0):
        raise RunCatalogSetupError(
            f"`{name}` = {value} не выражается целым числом секунд: носитель хранит интервалы"
            " целыми секундами, а дробный интервал — отказ, а не округление"
        )
    return int(value.total_seconds())


def _text(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise RunCatalogRecordError(f"ключ `{name}` обязан быть строкой, получено {value!r}")
    return value


def _integer(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RunCatalogRecordError(f"ключ `{name}` обязан быть целым числом, получено {value!r}")
    return value


def _hex64_or_none(value: object, name: str) -> str | None:
    """Значение «64 шестнадцатеричных знака или ничего»: одна грамматика отпечатка на все поля.

    Три поля ссылки на ряд (объявленная сумма и два отпечатка половин манифеста) читаются и
    проверяются одной грамматикой: вторая копия проверки длины и алфавита неминуемо разошлась бы,
    и поле «отпечатка нет» начало бы отличаться от поля «отпечаток кривой» в одном месте и не
    отличаться в другом.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise RunCatalogSetupError(
            f"{name} обязано быть строкой из {DIGEST_HEX_CHARS} знаков или пустым"
        )
    if len(value) != DIGEST_HEX_CHARS or any(char not in "0123456789abcdef" for char in value):
        raise RunCatalogSetupError(
            f"{name} обязано быть ровно {DIGEST_HEX_CHARS} шестнадцатеричными строчными знаками,"
            f" получено {value!r}"
        )
    return value


def _read_hex64(value: object, name: str) -> str | None:
    """Чтение отпечатка из разобранного файла: та же грамматика, что у конструктора.

    Отказ относится к классу «запись битая» (`RunCatalogRecordError`), а не к отказу обращения:
    читатель не вправе выдавать setup-отказ на чужой файл.
    """
    try:
        return _hex64_or_none(value, name)
    except RunCatalogSetupError as error:
        raise RunCatalogRecordError(str(error)) from error


def _decimal_text(value: object, name: str) -> str:
    if not isinstance(value, Decimal) or not value.is_finite():
        raise RunCatalogSetupError(
            f"`{name}` обязано быть конечным Decimal (`TZ` §15: float для денег запрещён),"
            f" получено {value!r}"
        )
    return str(value)


def _read_decimal(value: object, name: str) -> Decimal:
    text = _text(value, name)
    try:
        number = Decimal(text)
    except InvalidOperation as error:
        raise RunCatalogRecordError(f"ключ `{name}`: число разобрано не было: {text!r}") from error
    if not number.is_finite():
        raise RunCatalogRecordError(f"ключ `{name}`: число обязано быть конечным: {text!r}")
    return number


def _read_seconds(value: object, name: str) -> timedelta:
    seconds = _integer(value, name)
    if seconds < 1:
        raise RunCatalogRecordError(f"ключ `{name}` обязан быть положительным числом секунд")
    return timedelta(seconds=seconds)


def _read_moment(value: object, name: str) -> datetime:
    text = _text(value, name)
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as error:
        raise RunCatalogRecordError(f"ключ `{name}`: момент разобран не был: {text!r}") from error
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise RunCatalogRecordError(
            f"ключ `{name}`: момент без часового пояса: {text!r} — запись обязана называть смещение"
        )
    return moment


def _read_uuid(value: object, name: str) -> UUID:
    text = _text(value, name)
    try:
        return UUID(text)
    except ValueError as error:
        raise RunCatalogRecordError(
            f"ключ `{name}`: идентификатор разобран не был: {text!r}"
        ) from error


def _as_mapping(value: object, where: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise RunCatalogRecordError(f"{where} обязан быть объектом")
    return value


def _require_keys(payload: Mapping[str, object], keys: Sequence[str], *, where: str) -> None:
    missing = [key for key in keys if key not in payload]
    unknown = sorted(str(key) for key in payload if key not in keys)
    if missing or unknown:
        raise RunCatalogRecordError(
            f"{where}: набор ключей разошёлся: нет {missing}, незнакомые {unknown},"
            f" ожидалось {list(keys)}"
        )


def _canonical(payload: Mapping[str, object]) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _digest(payload: Mapping[str, object]) -> str:
    """Отпечаток половины записи: канонический JSON по отсортированным ключам, `SHA-256`."""
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _encode_value(name: str, value: object) -> tuple[str, object]:
    """Род и значение. `float` отвергается отдельно, а не приводится к Decimal."""
    if value is None:
        return "null", None
    if isinstance(value, bool):
        return "bool", value
    if isinstance(value, float):
        raise RunCatalogSetupError(
            f"`{name}`: значение {value!r} — float. `TZ` §15 запрещает float для чисел прогона;"
            " в записи он был бы неотличим от числа, которое кто-то посчитал вслепую"
        )
    if isinstance(value, int):
        return "int", value
    if isinstance(value, Decimal):
        return "decimal", _decimal_text(value, name)
    if isinstance(value, str):
        if len(value) > PARAM_TEXT_MAX_CHARS:
            raise RunCatalogSetupError(
                f"`{name}`: значение длиннее {PARAM_TEXT_MAX_CHARS} знаков — в параметрах прогона"
                " нечего искать тексты такого размера"
            )
        return "text", value
    if isinstance(value, datetime):
        _check_moment(value, name)
        return "timestamp", value.isoformat()
    if isinstance(value, timedelta):
        return "duration", _seconds_value(value, name)
    raise RunCatalogSetupError(
        f"`{name}`: значение рода {type(value).__name__} в запись не помещается: носитель принимает"
        f" скаляры {PARAM_VALUE_KINDS}. Носителя конфигурации стратегии (`T-402`) нет, и"
        " сериализовать структуру «как получится» нельзя — такую запись нельзя прочитать"
    )


def _read_value(entry: Mapping[str, object]) -> object:
    kind = _text(entry["kind"], "род значения")
    if kind not in PARAM_VALUE_KINDS:
        raise RunCatalogRecordError(f"род значения {kind!r} вне перечня {PARAM_VALUE_KINDS}")
    raw = entry["value"]
    if kind == "null":
        if raw is not None:
            raise RunCatalogRecordError("значение с родом `null` обязано быть пустым")
        return None
    if kind == "bool":
        if not isinstance(raw, bool):
            raise RunCatalogRecordError("значение с родом `bool` обязано быть истинностным")
        return raw
    if kind == "int":
        return _integer(raw, "значение")
    if kind == "decimal":
        return _read_decimal(raw, "значение")
    if kind == "text":
        text = _text(raw, "значение")
        if len(text) > PARAM_TEXT_MAX_CHARS:
            raise RunCatalogRecordError(
                f"значение длиннее {PARAM_TEXT_MAX_CHARS} знаков: параметры прогона — не текст"
            )
        return text
    if kind == "timestamp":
        return _read_moment(raw, "значение")
    return _read_seconds(raw, "значение")


def _encode_field(name: str, value: object) -> dict[str, object]:
    kind, encoded = _encode_value(name, value)
    return {"name": name, "kind": kind, "value": encoded}


def _read_field(entry: object, *, where: str) -> tuple[str, object]:
    payload = _as_mapping(entry, where)
    _require_keys(payload, FIELD_KEYS, where=where)
    name = _text(payload["name"], "имя")
    return name, _read_value(payload)


def _encode_fill_model(model: FillModelConfig) -> list[dict[str, object]]:
    """Поля модели исполнения — списком в объявленном порядке полей dataclass.

    Имён полей этот слой литералами не печатает: имена приходят из `dataclasses.fields`, поэтому
    второй копии правил модели в носителе не появляется (`ADR-059` п. 1), а добавленное моделью
    поле попадает в запись само — молча потерять его носитель не сможет.
    """
    return [_encode_field(field.name, getattr(model, field.name)) for field in fields(model)]


def _read_fill_model(entries: object) -> FillModelConfig:
    if not isinstance(entries, list):
        raise RunCatalogRecordError("`fill_model` обязан быть списком полей модели")
    # Род значения проверяет разбор, а совместимость значения с полем — сама модель: её
    # `__post_init__` остаётся единственным носителем типов полей (`ADR-059`), и второй копии этих
    # типов в слое носителя не появляется.
    values: dict[str, Any] = {}
    for entry in entries:
        name, value = _read_field(entry, where="поле модели исполнения")
        if name in values:
            raise RunCatalogRecordError(f"поле модели {name!r} записано дважды")
        values[name] = value
    expected = {field.name for field in fields(FillModelConfig)}
    missing = sorted(expected - set(values))
    unknown = sorted(set(values) - expected)
    if missing or unknown:
        raise RunCatalogRecordError(
            f"набор полей модели исполнения разошёлся: нет {missing}, незнакомые {unknown}"
        )
    try:
        return FillModelConfig(**values)
    except BacktestError as error:
        raise RunCatalogRecordError(
            f"модель исполнения из записи не собрана: {error}. Значение правила в файле прогона"
            " вне домена — запись нельзя печатать как состоявшийся прогон"
        ) from error


def _encode_metrics(report: MetricsReport) -> dict[str, object]:
    return {
        "run_uid": report.run_uid,
        "bars": report.bars,
        "initial_equity": str(report.initial_equity),
        "annual_observations": str(report.annual_observations),
        "formula_version": report.formula_version,
        "scalars": [
            {
                "name": item.name,
                "value": None if item.value is None else str(item.value),
                "unit": item.unit,
                "formula_version": item.formula_version,
                "formula": item.formula,
                "absent_reason": item.absent_reason,
            }
            for item in report.scalars
        ],
        "series": [
            {
                "name": series.name,
                "unit": series.unit,
                "formula_version": series.formula_version,
                "formula": series.formula,
                "absent_reason": series.absent_reason,
                "points": [
                    {"label": point.label, "value": str(point.value)} for point in series.points
                ],
            }
            for series in report.series
        ],
    }


def _read_scalar(entry: object) -> MetricValue:
    payload = _as_mapping(entry, "запись скалярной метрики")
    _require_keys(payload, SCALAR_KEYS, where="запись скалярной метрики")
    raw = payload["value"]
    absent = payload["absent_reason"]
    if absent is not None and not isinstance(absent, str):
        raise RunCatalogRecordError("причина отсутствия метрики обязана быть строкой или пустой")
    return MetricValue(
        name=_text(payload["name"], "имя метрики"),
        value=None if raw is None else _read_decimal(raw, "значение метрики"),
        unit=_text(payload["unit"], "единица метрики"),
        formula_version=_text(payload["formula_version"], "версия формулы метрики"),
        formula=_text(payload["formula"], "формула метрики"),
        absent_reason=absent,
    )


def _read_series(entry: object) -> MetricSeries:
    payload = _as_mapping(entry, "запись ряда метрик")
    _require_keys(payload, SERIES_KEYS, where="запись ряда метрик")
    points_raw = payload["points"]
    if not isinstance(points_raw, list):
        raise RunCatalogRecordError("`points` обязан быть списком точек ряда")
    points: list[MetricPoint] = []
    for item in points_raw:
        point = _as_mapping(item, "точка ряда")
        _require_keys(point, POINT_KEYS, where="точка ряда")
        points.append(
            MetricPoint(
                label=_text(point["label"], "метка точки ряда"),
                value=_read_decimal(point["value"], "значение точки ряда"),
            )
        )
    absent = payload["absent_reason"]
    if absent is not None and not isinstance(absent, str):
        raise RunCatalogRecordError("причина отсутствия ряда обязана быть строкой или пустой")
    return MetricSeries(
        name=_text(payload["name"], "имя ряда"),
        unit=_text(payload["unit"], "единица ряда"),
        formula_version=_text(payload["formula_version"], "версия формулы ряда"),
        formula=_text(payload["formula"], "формула ряда"),
        points=tuple(points),
        absent_reason=absent,
    )


def _require_closed_metric_names(
    scalars: Sequence[MetricValue], series: Sequence[MetricSeries]
) -> None:
    """Набор метрик в записи замкнут в обе стороны: пропажа и дубль красны одинаково.

    `run_metrics` собирает набор замкнутым на себе, но запись читается не только сразу после
    `run_metrics`: битый или отредактированный файл прошёл бы мимо этого места, а карточка по такой
    записи молчала бы про пропавшую метрику.
    """
    names = [item.name for item in scalars]
    if len(names) != len(set(names)):
        duplicates = sorted({name for name in names if names.count(name) > 1})
        raise RunCatalogRecordError(f"скалярная метрика записана дважды: {duplicates}")
    missing = sorted(METRIC_NAMES - set(names))
    extra = sorted(set(names) - METRIC_NAMES)
    if missing or extra:
        raise RunCatalogRecordError(
            f"скалярные метрики записи разошлись с набором `§11.2`: нет {missing}, лишние {extra}"
        )
    if len(scalars) != len(METRIC_NAMES):
        raise RunCatalogRecordError(
            f"число скалярных метрик {len(scalars)} не равно размеру закрытого набора"
            f" {len(METRIC_NAMES)}"
        )
    series_names = [item.name for item in series]
    if len(series_names) != len(set(series_names)):
        raise RunCatalogRecordError("ряд метрик записан дважды")
    if set(series_names) != METRIC_SERIES_NAMES or len(series) != len(METRIC_SERIES_NAMES):
        raise RunCatalogRecordError(
            f"ряды записи разошлись с набором: есть {sorted(series_names)},"
            f" ожидалось {sorted(METRIC_SERIES_NAMES)}"
        )


def _read_metrics(payload: Mapping[str, object]) -> MetricsReport:
    _require_keys(payload, METRICS_KEYS, where="раздел метрик")
    scalars_raw = payload["scalars"]
    series_raw = payload["series"]
    if not isinstance(scalars_raw, list) or not isinstance(series_raw, list):
        raise RunCatalogRecordError("`scalars` и `series` обязаны быть списками")
    scalars = tuple(_read_scalar(entry) for entry in scalars_raw)
    series = tuple(_read_series(entry) for entry in series_raw)
    _require_closed_metric_names(scalars, series)
    return MetricsReport(
        run_uid=_text(payload["run_uid"], "run_uid отчёта метрик"),
        bars=_integer(payload["bars"], "bars отчёта метрик"),
        initial_equity=_read_decimal(payload["initial_equity"], "initial_equity отчёта метрик"),
        annual_observations=_read_decimal(payload["annual_observations"], "annual_observations"),
        formula_version=_text(payload["formula_version"], "formula_version отчёта метрик"),
        scalars=scalars,
        series=series,
    )


def _encode_warnings(report: WarningReport) -> dict[str, object]:
    return {
        "production_use": report.production_use,
        "boundary": report.boundary,
        "row_geometry": {
            "bars": report.row_geometry.bars,
            "first_bar_ts": report.row_geometry.first_bar_ts.isoformat(),
            "last_bar_ts": report.row_geometry.last_bar_ts.isoformat(),
            "interval_seconds": int(report.row_geometry.interval_length.total_seconds()),
            "holes": report.row_geometry.holes,
            "missing_bars": report.row_geometry.missing_bars,
            "largest_step_multiple": report.row_geometry.largest_step_multiple,
        },
        "items": [
            {
                "code": item.code,
                "verdict": item.verdict,
                "measured": None if item.measured is None else str(item.measured),
                "unit": item.unit,
                "reasons": list(item.reasons),
                "detail": item.detail,
            }
            for item in report.items
        ],
    }


def _read_warnings(payload: Mapping[str, object]) -> WarningReport:
    _require_keys(payload, WARNINGS_KEYS, where="раздел предупреждений")
    geometry = _as_mapping(payload["row_geometry"], "геометрия ряда")
    _require_keys(geometry, GEOMETRY_KEYS, where="геометрия ряда")
    row_geometry = RowGeometry(
        bars=_integer(geometry["bars"], "bars геометрии"),
        first_bar_ts=_read_moment(geometry["first_bar_ts"], "first_bar_ts геометрии"),
        last_bar_ts=_read_moment(geometry["last_bar_ts"], "last_bar_ts геометрии"),
        interval_length=_read_seconds(geometry["interval_seconds"], "interval геометрии"),
        holes=_integer(geometry["holes"], "holes геометрии"),
        missing_bars=_integer(geometry["missing_bars"], "missing_bars геометрии"),
        largest_step_multiple=_integer(geometry["largest_step_multiple"], "largest_step_multiple"),
    )
    items_raw = payload["items"]
    if not isinstance(items_raw, list):
        raise RunCatalogRecordError("`items` обязан быть списком предупреждений")
    items: list[WarningItem] = []
    for entry in items_raw:
        item = _as_mapping(entry, "запись предупреждения")
        _require_keys(item, WARNING_ITEM_KEYS, where="запись предупреждения")
        reasons_raw = item["reasons"]
        if not isinstance(reasons_raw, list) or any(
            not isinstance(reason, str) for reason in reasons_raw
        ):
            raise RunCatalogRecordError("причины предупреждения обязаны быть списком строк")
        measured = item["measured"]
        unit = item["unit"]
        if unit is not None and not isinstance(unit, str):
            raise RunCatalogRecordError("единица предупреждения обязана быть строкой или пустой")
        items.append(
            WarningItem(
                code=_text(item["code"], "код предупреждения"),
                verdict=_text(item["verdict"], "исход предупреждения"),
                measured=None if measured is None else _read_decimal(measured, "measured"),
                unit=unit,
                reasons=tuple(reasons_raw),
                detail=_text(item["detail"], "описание предупреждения"),
            )
        )
    codes = tuple(item.code for item in items)
    if codes != WARNING_CODES:
        raise RunCatalogRecordError(
            f"порядок и состав кодов предупреждений в записи не следуют за `§11.4`: {codes},"
            f" ожидалось {WARNING_CODES}"
        )
    return WarningReport(
        items=tuple(items),
        production_use=_text(payload["production_use"], "production_use"),
        row_geometry=row_geometry,
        boundary=_text(payload["boundary"], "граница отчёта предупреждений"),
    )


# --- запись прогона ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RunRecord:
    """Значение одного прогона: объявленные входы, отчёты метрик и предупреждений, момент записи.

    Поля-отчёты приходят готовыми (`MetricsReport`, `WarningReport`, `FillModelConfig`): вторых
    формул здесь нет. Сверки между полями — часть значения: капитал записи обязан совпасть с
    капиталом отчёта, число свечей — с числом баров отчёта и с геометрией ряда предупреждений,
    идентификатор инструмента — с `run_uid` отчёта (`ADR-061` п. 10 различает инструмент прогона и
    метку прогона). Именно на склейке трёх значений появляется способ «собрать правдоподобную
    запись из кусков двух прогонов».
    """

    run_uid: str
    recorded_at: datetime
    strategy_id: UUID
    dataset: DatasetReference
    look_ahead_mode: str
    initial_equity: Decimal
    annual_observations: Decimal
    parameters: Mapping[str, object]
    fill_model: FillModelConfig
    metrics: MetricsReport
    warnings: WarningReport

    def __post_init__(self) -> None:
        _require_run_uid(self.run_uid)
        _check_moment(self.recorded_at, "recorded_at")
        if not isinstance(self.strategy_id, UUID):
            raise RunCatalogSetupError(
                f"`strategy_id` обязан быть UUID экземпляра стратегии, получено {self.strategy_id!r}"
            )
        if self.look_ahead_mode not in LOOKAHEAD_MODES:
            raise RunCatalogSetupError(
                f"режим {self.look_ahead_mode!r} вне перечня {sorted(LOOKAHEAD_MODES)} (`ADR-057`)"
            )
        if Decimal(_decimal_text(self.initial_equity, "initial_equity записи")) <= 0:
            raise RunCatalogSetupError(
                "начальный капитал прогона обязан быть положительным, получено"
                f" {self.initial_equity}"
            )
        _decimal_text(self.annual_observations, "annual_observations записи")
        if not isinstance(self.parameters, MappingProxyType):
            raise RunCatalogSetupError(
                "параметры прогона обязаны быть неизменяемым отображением: значение не должно"
                " меняться после того, как по нему посчитан отпечаток"
            )
        for name, value in self.parameters.items():
            _require_param_name(str(name))
            _encode_value(f"параметр {name!r}", value)
        _require_consistency(self)

    def inputs_payload(self) -> dict[str, object]:
        """Половина входа в каноническом виде — то, по чему считается отпечаток воспроизводимости.

        Параметры сортируются по имени: порядок осей сетки принадлежит поиску (`ADR-061` п. 3), а
        «те же параметры» — нет. Без канонического порядка два одинаковых набора с разным порядком
        дали бы разные отпечатки входа, и воспроизводимость перестала бы читаться.
        """
        entries = sorted(
            (_encode_field(str(name), value) for name, value in self.parameters.items()),
            key=lambda entry: str(entry["name"]),
        )
        return {
            "strategy_id": str(self.strategy_id),
            "dataset": {
                "label": self.dataset.label,
                "instrument_uid": self.dataset.instrument_uid,
                "interval_seconds": _seconds_value(self.dataset.interval_length, "interval ряда"),
                "rows": self.dataset.rows,
                "first_bar_ts": self.dataset.first_bar_ts.isoformat(),
                "last_bar_ts": self.dataset.last_bar_ts.isoformat(),
                "declared_rows_sha256": self.dataset.declared_rows_sha256,
                "manifest_descriptor_sha256": self.dataset.manifest_descriptor_sha256,
                "manifest_facts_sha256": self.dataset.manifest_facts_sha256,
            },
            "look_ahead_mode": self.look_ahead_mode,
            "initial_equity": str(self.initial_equity),
            "annual_observations": str(self.annual_observations),
            "parameters": entries,
            "fill_model": _encode_fill_model(self.fill_model),
        }

    def outcome_payload(self) -> dict[str, object]:
        """Половина результата: ровно два готовых отчёта, без третьей книги чисел."""
        return {
            "formula_version": self.metrics.formula_version,
            "metrics": _encode_metrics(self.metrics),
            "warnings": _encode_warnings(self.warnings),
        }

    def record_payload(self) -> dict[str, object]:
        """Полная запись вместе с отпечатками — то, что публикуется в файл."""
        return {
            "carrier_schema": CARRIER_SCHEMA,
            "identity": {
                "run_uid": self.run_uid,
                "recorded_at": self.recorded_at.isoformat(),
            },
            "inputs": self.inputs_payload(),
            "outcome": self.outcome_payload(),
            "digests": self.digests_payload(),
        }

    def digests_payload(self) -> dict[str, object]:
        return {"inputs": self.digest_inputs(), "outcome": self.digest_outcome()}

    def digest_inputs(self) -> str:
        """Отпечаток половины входа: «тот ли это прогон?» читается по нему.

        Версия формы метрик входит в отпечаток входа, а не результата: две записи, посчитанные
        разными версиями формул, — это два разных прогона по определению, и их сравнение было бы
        утверждением о разных наборах формул.
        """
        return _digest(
            {
                "carrier_schema": CARRIER_SCHEMA,
                "formula_version": self.metrics.formula_version,
                "inputs": self.inputs_payload(),
            }
        )

    def digest_outcome(self) -> str:
        """Отпечаток результата: «те ли это числа?» читается по нему."""
        return _digest(self.outcome_payload())

    def stale_formula(self) -> bool:
        """Версия формул записи отличается от текущей версии слоя?"""
        return self.metrics.formula_version != FORMULA_VERSION

    def formula_note(self) -> str:
        """Версия формул рядом с текущей: старая запись не прячется, а называется."""
        if self.stale_formula():
            return (
                f"версия формул {self.metrics.formula_version} отличается от текущей"
                f" {FORMULA_VERSION}: числа этого прогона считаются по другой форме"
            )
        return f"версия формул {self.metrics.formula_version} совпадает с текущей версией слоя"

    def __repr__(self) -> str:
        """Представление без значений метрик: лог не обязан быть носителем (`ADR-019`)."""
        return (
            f"RunRecord(run_uid={self.run_uid!r}, rows={self.dataset.rows},"
            f" formula_version={self.metrics.formula_version!r},"
            f" outcome_digest={self.digest_outcome()[:8]}…)"
        )


def _require_param_name(name: str) -> None:
    if not name.strip():
        raise RunCatalogSetupError(f"имя параметра обязано быть непустой строкой: {name!r}")
    if len(name) > PARAM_NAME_MAX_CHARS:
        raise RunCatalogSetupError(f"имя параметра {name!r} длиннее {PARAM_NAME_MAX_CHARS} знаков")
    marks = [mark for mark in FORBIDDEN_PARAM_NAME_MARKS if mark in name.lower()]
    if marks:
        raise RunCatalogSetupError(
            f"имя параметра {name!r} содержит подстроку {marks}: запись лежит на диске в открытом"
            " виде и попадает в артефакты прогонов, поэтому значения секретов в параметрах прогона"
            " не живут (`ADR-019`, `ADR-004`)"
        )


def _require_run_uid(run_uid: object) -> str:
    """Грамматика имени прогона — до любого обращения к файловой системе."""
    if not isinstance(run_uid, str):
        raise RunCatalogSetupError(f"имя прогона обязано быть строкой, получено {run_uid!r}")
    if not RUN_UID_MIN_CHARS <= len(run_uid) <= RUN_UID_MAX_CHARS:
        raise RunCatalogSetupError(
            f"имя прогона {run_uid!r} вне диапазона длины {RUN_UID_MIN_CHARS}…{RUN_UID_MAX_CHARS}"
            " знаков"
        )
    if run_uid[0] not in RUN_UID_EDGE_ALPHABET or run_uid[-1] not in RUN_UID_EDGE_ALPHABET:
        raise RunCatalogSetupError(
            f"имя прогона {run_uid!r} обязано начинаться и заканчиваться строчной буквой или цифрой:"
            " имя становится именем каталога"
        )
    foreign = sorted({char for char in run_uid if char not in RUN_UID_ALPHABET})
    if foreign:
        raise RunCatalogSetupError(
            f"имя прогона {run_uid!r} содержит недопустимые знаки {foreign}: разделители пути,"
            " пробелы и заглавные буквы отвергаются грамматикой, а не «подчищаются»"
        )
    if "__" in run_uid or "--" in run_uid:
        raise RunCatalogSetupError(
            f"имя прогона {run_uid!r} содержит повторный разделитель: два имени, отличающиеся"
            " только длиной разделителя, читаются как одно"
        )
    return run_uid


def _require_consistency(record: RunRecord) -> None:
    metrics = record.metrics
    geometry = record.warnings.row_geometry
    if metrics.run_uid != record.dataset.instrument_uid:
        raise RunCatalogSetupError(
            f"идентификатор инструмента разошёлся: отчёт метрик называет {metrics.run_uid!r},"
            f" ссылка на ряд — {record.dataset.instrument_uid!r} (`ADR-061` п. 10: инструмент"
            " прогона и метка прогона — разные значения)"
        )
    if metrics.bars != record.dataset.rows:
        raise RunCatalogSetupError(
            f"число баров отчёта ({metrics.bars}) не равно числу свечей ссылки на ряд"
            f" ({record.dataset.rows}): отчёт посчитан по другому отрезку ряда"
        )
    if geometry.bars != record.dataset.rows:
        raise RunCatalogSetupError(
            f"геометрия ряда предупреждений называет {geometry.bars} свечей, ссылка на ряд —"
            f" {record.dataset.rows} (`ADR-062` п. 7: разрывы считаются по тому же ряду)"
        )
    if (
        geometry.first_bar_ts != record.dataset.first_bar_ts
        or geometry.last_bar_ts != record.dataset.last_bar_ts
    ):
        raise RunCatalogSetupError(
            "границы ряда разошлись: предупреждения"
            f" {(geometry.first_bar_ts, geometry.last_bar_ts)}, ссылка на ряд"
            f" {(record.dataset.first_bar_ts, record.dataset.last_bar_ts)}"
        )
    if geometry.interval_length != record.dataset.interval_length:
        raise RunCatalogSetupError(
            f"длительность интервала разошлась: {geometry.interval_length} против"
            f" {record.dataset.interval_length}"
        )
    if metrics.initial_equity != record.initial_equity:
        raise RunCatalogSetupError(
            f"начальный капитал записи ({record.initial_equity}) не равен капиталу отчёта"
            f" ({metrics.initial_equity}): доли доходности считаются по одному из них"
        )
    if metrics.annual_observations != record.annual_observations:
        raise RunCatalogSetupError(
            f"`annual_observations` записи ({record.annual_observations}) не равен значению отчёта"
            f" ({metrics.annual_observations}): годовизация Sharpe и Sortino считается по нему"
        )


# --- публикация и чтение ----------------------------------------------------------------


def record_path(catalog_dir: object, run_uid: object) -> Path:
    """Путь записи прогона; имя проверяется грамматикой до обращения к файловой системе."""
    _require_run_uid(run_uid)
    if not isinstance(catalog_dir, Path):
        raise RunCatalogSetupError(
            f"каталог прогонов обязан быть путём, получено {catalog_dir!r}: носитель не создаёт"
            " каталог сам — его заводит вызывающий слой (`ADR-029` держит тот же порядок)"
        )
    if not catalog_dir.is_dir():
        raise RunCatalogSetupError(
            f"каталога прогонов нет: {catalog_dir}. Носитель не создаёт каталог молча: опечатка в"
            " пути не должна порождать пустой каталог, который выглядит как история"
        )
    root = catalog_dir.resolve()
    key = _require_run_uid(run_uid)
    run_dir = root / key
    if run_dir.parent != root or run_dir.name != run_uid:
        raise RunCatalogSetupError(
            f"каталог прогона {run_uid!r} вышел бы за пределы {root} — отказ до открытия файла"
        )
    return run_dir / RECORD_FILE_NAME


def write_record(catalog_dir: Path, record: RunRecord) -> Path:
    """Опубликовать запись: атомарно, один раз, без перезаписи.

    Повторный выпуск того же имени отвергается, а не переписывается: прогон — факт, и правка задним
    числом уничтожает то самое доказательство воспроизводимости, ради которого запись заведена.
    Нужен другой прогон — другое имя.
    """
    path = record_path(catalog_dir, record.run_uid)
    run_dir = path.parent
    if run_dir.exists():
        raise RunCatalogSetupError(
            f"каталог прогона {record.run_uid!r} уже есть: {run_dir}. Запись не перезаписывается;"
            " повторный прогон публикуется под другим именем"
        )
    payload = record.record_payload()
    _require_keys(payload, RECORD_KEYS, where="готовая запись прогона")
    text = json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=1) + "\n"
    run_dir.mkdir(parents=False, exist_ok=False)
    part = run_dir / PART_FILE_NAME
    final = run_dir / RECORD_FILE_NAME
    try:
        part.write_text(text, encoding="utf-8")
        part.replace(final)
    except OSError as error:
        if part.exists():
            part.unlink()
        raise RunCatalogSetupError(
            f"запись прогона {record.run_uid!r} не опубликована: {error}"
        ) from error
    return final


def read_record(catalog_dir: Path, run_uid: str) -> RunRecord:
    """Прочитать и проверить запись. Половинчатого значения метод не возвращает никогда."""
    path = record_path(catalog_dir, run_uid)
    if not path.is_file():
        raise RunCatalogRecordError(
            f"записи прогона {run_uid!r} нет: {path}. «Записи нет» и «запись битая» — разные"
            " утверждения, и отказывают они по-разному"
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as error:
        raise RunCatalogRecordError(f"файл записи {path} разобран не был: {error}") from error
    return decode_record(payload, where=str(path))


def decode_record(payload: object, *, where: str) -> RunRecord:
    """Собрать запись из прочитанного объекта: закрытые ключи, отпечатки, сверки значений."""
    root = _as_mapping(payload, f"{where}: корень записи")
    _require_keys(root, RECORD_KEYS, where=f"{where}: корень записи")
    schema = _text(root["carrier_schema"], "carrier_schema")
    if schema != CARRIER_SCHEMA:
        raise RunCatalogRecordError(
            f"{where}: версия формы записи {schema!r}, носитель читает {CARRIER_SCHEMA!r}:"
            " молча читать чужую форму нельзя"
        )
    identity = _as_mapping(root["identity"], f"{where}: раздел identity")
    inputs = _as_mapping(root["inputs"], f"{where}: раздел inputs")
    outcome = _as_mapping(root["outcome"], f"{where}: раздел outcome")
    digests = _as_mapping(root["digests"], f"{where}: раздел digests")
    _require_keys(identity, IDENTITY_KEYS, where=f"{where}: раздел identity")
    _require_keys(inputs, INPUT_KEYS, where=f"{where}: раздел inputs")
    _require_keys(outcome, OUTCOME_KEYS, where=f"{where}: раздел outcome")
    _require_keys(digests, DIGEST_KEYS, where=f"{where}: раздел digests")

    dataset_raw = _as_mapping(inputs["dataset"], f"{where}: ссылка на ряд")
    _require_keys(dataset_raw, DATASET_KEYS, where=f"{where}: ссылка на ряд")
    dataset = DatasetReference(
        label=_text(dataset_raw["label"], "метка ряда"),
        instrument_uid=_text(dataset_raw["instrument_uid"], "instrument_uid ряда"),
        interval_length=_read_seconds(dataset_raw["interval_seconds"], "interval ряда"),
        rows=_integer(dataset_raw["rows"], "rows ряда"),
        first_bar_ts=_read_moment(dataset_raw["first_bar_ts"], "first_bar_ts ряда"),
        last_bar_ts=_read_moment(dataset_raw["last_bar_ts"], "last_bar_ts ряда"),
        declared_rows_sha256=_read_hex64(
            dataset_raw["declared_rows_sha256"], "объявленная контрольная сумма ряда"
        ),
        manifest_descriptor_sha256=_read_hex64(
            dataset_raw["manifest_descriptor_sha256"], "отпечаток половины descriptor манифеста"
        ),
        manifest_facts_sha256=_read_hex64(
            dataset_raw["manifest_facts_sha256"], "отпечаток половины facts манифеста"
        ),
    )

    parameters_raw = inputs["parameters"]
    if not isinstance(parameters_raw, list):
        raise RunCatalogRecordError(f"{where}: параметры обязаны быть списком")
    parameters: dict[str, object] = {}
    for entry in parameters_raw:
        name, value = _read_field(entry, where=f"{where}: запись параметра")
        if name in parameters:
            raise RunCatalogRecordError(f"параметр {name!r} записан дважды")
        parameters[name] = value

    formula_version = _text(outcome["formula_version"], "formula_version результата")
    metrics = _read_metrics(_as_mapping(outcome["metrics"], f"{where}: отчёт метрик"))
    if metrics.formula_version != formula_version:
        raise RunCatalogRecordError(
            f"{where}: версия формул результата ({formula_version!r}) не равна версии в отчёте"
            f" метрик ({metrics.formula_version!r})"
        )
    record = RunRecord(
        run_uid=_text(identity["run_uid"], "run_uid"),
        recorded_at=_read_moment(identity["recorded_at"], "recorded_at"),
        strategy_id=_read_uuid(inputs["strategy_id"], "strategy_id"),
        dataset=dataset,
        look_ahead_mode=_text(inputs["look_ahead_mode"], "look_ahead_mode"),
        initial_equity=_read_decimal(inputs["initial_equity"], "initial_equity"),
        annual_observations=_read_decimal(inputs["annual_observations"], "annual_observations"),
        parameters=MappingProxyType(parameters),
        fill_model=_read_fill_model(inputs["fill_model"]),
        metrics=metrics,
        warnings=_read_warnings(_as_mapping(outcome["warnings"], f"{where}: отчёт предупреждений")),
    )
    stored_inputs = _text(digests["inputs"], "отпечаток входов")
    stored_outcome = _text(digests["outcome"], "отпечаток результата")
    for name, value in (("inputs", stored_inputs), ("outcome", stored_outcome)):
        if len(value) != DIGEST_HEX_CHARS:
            raise RunCatalogRecordError(
                f"{where}: отпечаток {name} обязан быть {DIGEST_HEX_CHARS} шестнадцатеричными"
                f" знаками, получено {len(value)}"
            )
    if record.digest_inputs() != stored_inputs:
        raise RunCatalogRecordError(
            f"{where}: отпечаток половины входа не сошёлся: половина входа изменена относительно"
            " записанного отпечатка"
        )
    if record.digest_outcome() != stored_outcome:
        raise RunCatalogRecordError(
            f"{where}: отпечаток результата не сошёлся: числа отчётов изменены относительно"
            " записанного отпечатка"
        )
    return record


def catalog_records(catalog_dir: Path) -> tuple[RunRecord, ...]:
    """Все записи каталога — свежие первыми.

    Подкаталог без записи или посторонний файл рядом — отказ, а не «прочитали сколько смогли»:
    молча пропущенная запись делает историю короче, чем она есть, и именно так выглядит усечение
    счёта предупреждений.
    """
    if not isinstance(catalog_dir, Path):
        raise RunCatalogSetupError(f"каталог прогонов обязан быть путём, получено {catalog_dir!r}")
    if not catalog_dir.is_dir():
        raise RunCatalogSetupError(f"каталога прогонов нет: {catalog_dir}")
    root = catalog_dir.resolve()
    offenders: list[str] = []
    records: list[RunRecord] = []
    for entry in sorted(root.iterdir()):
        if entry.name == PART_FILE_NAME:
            offenders.append(f"{entry.name}: неопубликованная запись")
            continue
        if not entry.is_dir():
            offenders.append(f"{entry.name}: не каталог прогона")
            continue
        names = sorted(item.name for item in entry.iterdir())
        if names != [RECORD_FILE_NAME]:
            offenders.append(f"{entry.name}: содержимое {names}, ожидался один {RECORD_FILE_NAME}")
            continue
        try:
            records.append(read_record(root, entry.name))
        except RunCatalogError as error:
            offenders.append(f"{entry.name}: {error}")
    if offenders:
        raise RunCatalogRecordError(
            "каталог прогонов прочитан не был полностью: " + "; ".join(sorted(offenders))
        )
    return tuple(sorted(records, key=lambda item: (item.recorded_at, item.run_uid), reverse=True))


def warning_run_counts(
    records: Sequence[RunRecord],
) -> MappingProxyType[str, MappingProxyType[str, int]]:
    """Сколько прогонов было с каждым кодом в каждом исходе (`ADR-062` п. 11).

    Ответ держит закрытый набор: на каждый код `§11.4` — по числу на каждый исход, включая нули.
    Набор без нулей неотличим от «код не считали», и именно поэтому счёта не существовало, пока не
    появилось на чём его посчитать.
    """
    table: dict[str, dict[str, int]] = {
        code: {verdict: 0 for verdict in WARNING_VERDICTS} for code in WARNING_CODES
    }
    for record in records:
        for item in record.warnings.items:
            table[item.code][item.verdict] += 1
    return MappingProxyType(
        {code: MappingProxyType(dict(counts)) for code, counts in table.items()}
    )


def production_use_counts(records: Sequence[RunRecord]) -> MappingProxyType[str, int]:
    """Сколько прогонов закончились каждым вердиктом допуска `REQ-backtest-03`, включая нули."""
    counts = {verdict: 0 for verdict in PRODUCTION_USE_VERDICTS}
    for record in records:
        counts[record.warnings.production_use] = counts.get(record.warnings.production_use, 0) + 1
    return MappingProxyType(counts)


def reproducibility_verdict(left: RunRecord, right: RunRecord) -> ReproductionVerdict:
    """Сверка двух записей: те же входы → те же числа (`REQ-backtest-01`, `§13.3` п. 8).

    Отпечаток входа накрывает версию формы метрик: прогон, посчитанный другой версией, не обязан
    давать те же числа, и называть расхождение «невоспроизводимостью» было бы враньем.

    Различия входов перечисляются разделами, а не сводятся к слову «различаются»: оператор обязан
    увидеть, что именно не совпало — ряд, капитал, модель исполнения или параметры.
    """
    differing = _differing_sections(left, right)
    left_outcome = left.digest_outcome()
    right_outcome = right.digest_outcome()
    if differing:
        return ReproductionVerdict(
            verdict=REPRO_NOT_COMPARABLE,
            differing_inputs=differing,
            inputs_match=False,
            outcome_left=left_outcome,
            outcome_right=right_outcome,
        )
    return ReproductionVerdict(
        verdict=REPRO_MATCH if left_outcome == right_outcome else REPRO_DIVERGED,
        differing_inputs=(),
        inputs_match=True,
        outcome_left=left_outcome,
        outcome_right=right_outcome,
    )


def _differing_sections(left: RunRecord, right: RunRecord) -> tuple[str, ...]:
    """Имена полей входа, значения которых разошлись (сравнение по каноническому отпечатку).

    Версия формы метрики стоит рядом с разделами входа, а не внутри них: она
    не дублируется в файл отдельно и в файл не дублируется, но расходится ровно так же, как
    раздел, — и оператор обязан увидеть её в перечислении различий.
    """
    left_sections = dict(left.inputs_payload())
    right_sections = dict(right.inputs_payload())
    left_sections["formula_version"] = left.metrics.formula_version
    right_sections["formula_version"] = right.metrics.formula_version
    differing: list[str] = []
    for key in sorted(set(left_sections) | set(right_sections)):
        if _digest({"value": left_sections.get(key)}) != _digest(
            {"value": right_sections.get(key)}
        ):
            differing.append(key)
    return tuple(differing)
