"""Страницы прогонов бэктеста (§9.3 п. 19, §11.4) — читающая половина `T-506` среза `R2`.

Раздел берёт значение из носителя записей `packages/backtest/run_catalog.py` и **ничего не
пересчитывает**: список и карточка печатают отчёты так, как их собрал слой (`MetricsReport`,
`WarningReport`, `FillModelConfig`). Вторая арифметика на странице означала бы второй ответ о
том же прогоне — тот же порядок, что запрещает вторую выборку к журналу в веб-слое (`ADR-048`
п. 2) и второй расчёт метрик в оптимизаторе (`ADR-061` п. 10).

Что страница читает:

* список — записи каталога (`catalog_records`), окно последних `RUNS_PAGE_ROWS`;
* карточку — одну запись (`record_path` + `read_record`) и сверку ссылки на датасет общим
  носителем `run_record_verdict` (`ADR-092`), если каталог манифестов процессу указан;
* плашку `§11.4` — текстом носителя `WARNING_DISCLAIMER`, а не копией: страница не имеет права
  переформулировать отказ от гарантии.

Чего здесь сознательно нет (каждый пробел назван и напечатан на карточке):

* **выпуска прогона.** Носитель публикует записи (`write_record`), но процесса-исполнителя нет:
  форма «запустить прогон» была бы обещанием, за которым не стоит ни планировщик (`ADR-088` план
  строит, но прогон не исполняет), ни запись в журнал.
* **таблицы сделок и P&L по сделкам, кривой эквити, сравнения двух прогонов.** Запись держит
  скалярный набор `§11.2` и три ряда; строк сделок у носителя нет (`ADR-080`, раздел «вне зоны»),
  а сотни точек ряда страница печатает не списком, а графиком — это половина `R3`.
* **подтверждения оператора и состояния «предупреждение закрыто».** Позиция заказчика от
  2026-12-07 относит признак **носителю записи**, а не странице; закрытое состояние с событием
  журнала — следующий срез. Имя этого события названо срезом документов `ADR-113` (пометка к
  редакции 1.0 `§8.7`, реестр `AUDIT_ACTIONS` дополнен тем же срезом), но ни состояния, ни
  носителя подтверждения, ни писателя строки журнала этот раздел не заводит.
* **фильтра и листания.** Каталог читается целиком (`catalog_records` выбирает записи одним
  обходом), поэтому второе окно на том же наборе не нужно: показано окно, названо полное число,
  обе границы напечатаны.

Допуск — роль `admin`. Карта `§9.3` п. 19 роли не называет (в отличие от пп. 4–5 «любая роль» и
пп. 6–10 «admin»), и раздел не выбирает себе более широкий доступ молча: значения прогонов —
числа, по которым судят о торговле, а соседние операционные разделы (`/admin/users`,
`/admin/security`, `/admin/notifications`) охраняются ролью `admin`. Выбор зафиксирован `ADR-097`
и матрицей допусков `tests/integration/test_web_role_matrix.py`.

Отказ «такого прогона нет» отвечает `404` телом `DENIAL_BODY` (§9.4). Тело не различает «имя не по
грамматике», «каталога нет» и «файла нет»: для человека это один ответ — «записи нет», а
различие тел сообщило бы человеку без допуска, что лежит в каталоге. Битая запись отличается:
файл есть и не разбирается, и тогда страница печатает отказ носителя и **не** показывает
половину значений — «запись битая» и «записи нет» печатаются разными состояниями (`ADR-092`
держит тот же порядок в слое).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from apps.web.security.authorization import require_admin_role
from apps.web.security.csrf import csrf_context
from apps.web.security.sessions import Principal
from apps.web.ui_labels import (
    NO_DATA_LABEL,
    human_moment,
    production_use_css_class,
    production_use_label,
    warning_code_label,
    warning_verdict_css_class,
    warning_verdict_hint,
    warning_verdict_label,
)
from packages.backtest.datasets import (
    DatasetError,
    DatasetReferenceVerdict,
    run_record_verdict,
)
from packages.backtest.run_catalog import (
    CARRIER_SCHEMA,
    NO_DECLARED_CHECKSUM,
    RunCatalogError,
    RunCatalogSetupError,
    RunRecord,
    catalog_records,
    read_record,
    record_path,
)
from packages.backtest.warnings import (
    WARNING_DISCLAIMER,
    WARNING_RAISED,
    RowGeometry,
    WarningItem,
    WarningReport,
)

router = APIRouter()

#: Адрес раздела и адрес карточки. Карточка — единственный шаблонный адрес консоли, который
#: строит этот раздел: имя прогона попадает в путь, а не в строку запроса, потому что оно и есть
#: идентификатор записи (`ADR-080`: имя проверяется грамматикой носителя до обращения к ФС).
BACKTESTS_PATH: Final = "/backtests"
RUN_UID_SEGMENT: Final = "run_uid"
BACKTEST_RUN_PATH: Final = f"{BACKTESTS_PATH}/{{{RUN_UID_SEGMENT}}}"

#: Ключи `app.state`, где лежит путь каталога. Значения **не** читаются из `Settings`: процесса,
#: который публикует записи, в боевом контуре ещё нет, и путь по умолчанию означал бы, что
#: носитель заведён. Пока значения не указаны, страница печатает названную границу.
RUNS_DIR_STATE: Final = "backtest_runs_dir"
DATASETS_DIR_STATE: Final = "backtest_datasets_dir"

#: Размер окна списка — число реализации, а не требование ТЗ: каталог растёт вместе с прогонами,
#: и страница обязана называть и показанное окно, и полное число записей.
RUNS_PAGE_ROWS: Final = 20

AdminSession = Annotated[Principal, Depends(require_admin_role)]

# --- подписи состояний и границ, которые печатает страница ----------------------------------

LIST_EMPTY_NOTE: Final = (
    "Записей прогонов нет. Это не «бэктесты не запускались»: носитель записей заведён срезом "
    "`ADR-080`, а процесса, который публикует записи, в боевом контуре ещё нет."
)
RUNS_DIR_UNSET_NOTE: Final = (
    "Каталог записей прогонов процессу не указан: путь носителю подаёт вызывающий слой, а поля с "
    "этим путём в настройках процесса ещё нет. Состояние называется, а не заменяется пустым "
    "списком: «записей нет» и «носитель не подключён» — разные утверждения, и второе требует "
    "другого действия."
)
TRUNCATION_NOTE: Final = (
    "Показаны последние записи окна: каталог читается целиком и отсортирован по имени прогона, "
    "поэтому полное число названо в шапке таблицы отдельно, а строки идут от старой записи окна "
    "к новой. Порядок имён совпадает с порядком выпуска (`ADR-080`); скрытые записи — самые старые."
)
DATASETS_DIR_UNSET_NOTE: Final = (
    "Каталог манифестов датасета процессу не указан, поэтому сверка «тот ли это датасет» не "
    "выполняется. Отрезок ряда, названный в записи, при этом напечатан: отсутствие сверки "
    "манифеста — названная граница, а не совпадение."
)
GAPS_IN_DATA_NOTE: Final = (
    "`GAPS_IN_DATA` измеряется носителем торговых сессий (`T-205`), которого в боевом контуре "
    "нет, поэтому код остаётся неизмеренным. Рядом напечатана геометрия ряда из самой записи: "
    "число свечей, границы и разрывы — это то, что измеримо сегодня без носителя сессий."
)
CARD_ABSENT_NOTE: Final = (
    "Записи прогона с таким идентификатором нет. Ответ один для трёх случаев — «имя не по "
    "грамматике носителя», «каталога нет» и «файла нет»: для человека это одно утверждение, а "
    "различие ответов сообщило бы человеку без допуска, что лежит в каталоге."
)
CARD_UNREADABLE_NOTE: Final = (
    "Файл записи есть, но не разбирается носителем. Значения не печатаются: половина набора "
    "выглядела бы как полный ответ о прогоне. Отказ носителя напечатан рядом дословно, и ответ "
    "не свёрнут в `404`: «записи нет» и «запись не читается» — разные утверждения, и свести их к "
    "одному коду значило бы потерять причину (§9.4)."
)

#: Коды состояний карточки. `404` — «значения нет»; `500` — «значение есть и испорчено»: это отказ
#: сервера показать то, что лежит у него под рукой, и прятать его за `404` слой не вправе.
ABSENT_STATUS: Final = 404
UNREADABLE_STATUS: Final = 500

REMAINDER_LAUNCH_NOTE: Final = (
    "Планировщик прогонов (`ADR-088`) строит план и проверяет бюджеты, но прогон не исполняет; "
    "процесса-исполнителя и записи о запуске в журнале нет, поэтому запуска с этой страницы нет."
)
REMAINDER_TRADES_NOTE: Final = (
    "Носитель записей (`ADR-080`) строк сделок не держит, а второго источника сделок страница "
    "завести не может: он разошёлся бы с движком прогона."
)
REMAINDER_EQUITY_NOTE: Final = (
    "Ряды `equity_curve`, `monthly_returns` и `daily_returns` в записи есть — ниже названо число "
    "их точек; сам график с заштрихованной просадкой — половина `R3`."
)
REMAINDER_COMPARE_NOTE: Final = (
    "Слой сверяет отпечатки записей (`reproducibility_verdict`), а страницы сравнения нет. "
    "Состояния «предупреждение закрыто» и подтверждения оператора в носителе тоже нет: позиция "
    "заказчика от 2026-12-07 относит признак носителю записи; имя события журнала названо "
    "срезом `ADR-113` (пометка к редакции 1.0 `TZ` §8.7), а состояния и носителя подтверждения нет."
)

#: Раздел «чего здесь нет»: пары «граница → основание». Основание обязательно: граница без
#: основания читается как недоделка, а не как сознательная половина среза.
CARD_REMAINDERS: Final[tuple[tuple[str, str], ...]] = (
    ("Запуск прогона из интерфейса", REMAINDER_LAUNCH_NOTE),
    ("Таблица сделок и P&L по сделкам", REMAINDER_TRADES_NOTE),
    ("Кривая эквити с заштрихованной просадкой", REMAINDER_EQUITY_NOTE),
    ("Сравнение двух прогонов, подтверждение оператора", REMAINDER_COMPARE_NOTE),
)

# --- строки вывода -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ListRow:
    """Строка списка: идентификатор, вход прогона, три числа результата и вердикт гейта.

    Значения берутся из записи как есть. Пустая клетка — `NO_DATA_LABEL`: у метрики есть
    названная причина отсутствия, она печатается в карточке, а не подменяется нулём (`ADR-060`
    п. 2: отсутствие никогда не подменяется нулём).
    """

    run_uid: str
    address: str
    strategy_id: str
    interval: str
    period: str
    net_result: str
    drawdown_max_depth: str
    trades_completed: str
    gate_label: str
    gate_class: str
    raised_count: str


@dataclass(frozen=True, slots=True)
class CardRow:
    """Пара «подпись → значение» с необязательным пояснением: таблицы карточки собирает код."""

    label: str
    value: str
    note: str = ""


@dataclass(frozen=True, slots=True)
class WarningRow:
    """Один код `§11.4`: вердикт, измеренное число с единицей, причины и строка `detail`."""

    code: str
    code_label: str
    verdict: str
    verdict_label: str
    verdict_class: str
    verdict_hint: str
    measured: str
    detail: str
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ScalarRow:
    """Скалярная метрика `§11.2`: имя, значение или причина отсутствия, единица, версия формул."""

    name: str
    value: str
    unit: str
    absent_reason: str


@dataclass(frozen=True, slots=True)
class SeriesRow:
    """Ряд метрик: имя, число точек и причина, если точек нет. Сам ряд страница не печатает."""

    name: str
    points: str
    unit: str
    absent_reason: str


# --- чтение носителя -----------------------------------------------------------------------


def _state_dir(request: Request, key: str) -> Path | None:
    """Путь каталога из `app.state`: указан — путь, не указан — `None`.

    Значение читается через `getattr` с пустым значением по умолчанию: процесс может жить без
    носителя (оффлайн-сбор, боевой контур без записей), и отсутствие пути — это состояние
    страницы, а не ошибка её сборки.
    """
    value = getattr(request.app.state, key, None)
    return value if isinstance(value, Path) else None


def _carrier_records(request: Request) -> tuple[tuple[RunRecord, ...], str]:
    """Записи каталога и названная граница. Половинчатого перечня страница не печатает никогда.

    `RunCatalogSetupError` означает «носителя нет» (пути нет, каталога нет), `RunCatalogError` —
    «одна из записей битая»: второго перечня «кроме битой» носитель не возвращает, и страница не
    имеет права напечатать остальные строки как полный список. Оба отказа печатаются словами
    носителя: пустой список при битой записи выглядел бы как «история чистая».
    """
    catalog_dir = _state_dir(request, RUNS_DIR_STATE)
    if catalog_dir is None:
        return (), RUNS_DIR_UNSET_NOTE
    try:
        records = catalog_records(catalog_dir)
    except RunCatalogError as error:
        return (), str(error)
    return records, ""


def _interval_text(interval: timedelta) -> str:
    """Интервал ряда для человека: минуты целиком.

    Длительность приходит из записи `timedelta` (`ADR-086`: интервал — свойство датасета, а не
    строка), и переводить его в подписи «M1»/«H1» веб-слой не может: второго перечня интервалов
    в репозитории нет, он принадлежит источнику данных (`§3.7`). Минуты целиком — то, что
    читается из значения без догадки.
    """
    return f"{int(interval.total_seconds() // 60)} мин"


def _scalar_value(record: RunRecord, name: str) -> str:
    """Значение скалярной метрики по имени; метрики вне закрытого набора носитель не держит."""
    for item in record.metrics.scalars:
        if item.name == name:
            return NO_DATA_LABEL if item.value is None else str(item.value)
    return NO_DATA_LABEL


def _raised_count(report: WarningReport) -> int:
    return sum(1 for item in report.items if item.verdict == WARNING_RAISED)


def _list_row(record: RunRecord) -> ListRow:
    """Строка списка: имена трёх метрик взяты из набора `§11.2`, а не выдуманы страницей.

    Находка матрицы подмен (`ADR-097`, поправка 1): страница спрашивала `net_profit`,
    `max_drawdown` и `total_trades`, которых в наборе метрик нет, и все три клетки списка
    печатали пустоту. Контракт сверяет эти имена с `METRIC_NAMES` носителя метрик и с
    полями `ListRow` — второго перечня имён у раздела нет.
    """
    return ListRow(
        run_uid=record.run_uid,
        address=f"{BACKTESTS_PATH}/{record.run_uid}",
        strategy_id=str(record.strategy_id),
        interval=_interval_text(record.dataset.interval_length),
        period=f"{human_moment(record.dataset.first_bar_ts)} — "
        f"{human_moment(record.dataset.last_bar_ts)}",
        net_result=_scalar_value(record, "net_result"),
        drawdown_max_depth=_scalar_value(record, "drawdown_max_depth"),
        trades_completed=_scalar_value(record, "trades_completed"),
        gate_label=production_use_label(record.warnings.production_use),
        gate_class=production_use_css_class(record.warnings.production_use),
        raised_count=str(_raised_count(record.warnings)),
    )


def _measured_text(item: WarningItem) -> str:
    """Измеренное число кода рядом с единицей; у кода без числа единицы нет намеренно.

    `LOOKAHEAD_DISABLED` измеряется парой «запрошено → исполнено», и подставлять под него
    счётчик означало бы изобрести показатель, которого `§11.2` не знает (`ADR-062` п. 2).
    """
    if item.measured is None:
        return NO_DATA_LABEL
    if item.unit is None:
        return f"{item.measured} — единицы нет: код измеряется парой режимов"
    return f"{item.measured} {item.unit}"


def _warning_rows(report: WarningReport) -> tuple[WarningRow, ...]:
    """Строки по порядку перечня `§11.4`, а не по алфавиту: порядок держит носитель."""
    return tuple(
        WarningRow(
            code=item.code,
            code_label=warning_code_label(item.code),
            verdict=item.verdict,
            verdict_label=warning_verdict_label(item.verdict),
            verdict_class=warning_verdict_css_class(item.verdict),
            verdict_hint=warning_verdict_hint(item.verdict),
            measured=_measured_text(item),
            detail=item.detail,
            reasons=item.reasons,
        )
        for item in report.items
    )


def _geometry_rows(geometry: RowGeometry) -> tuple[CardRow, ...]:
    """Геометрия ряда из записи: то, что стоит рядом с неизмеримым `GAPS_IN_DATA`."""
    return (
        CardRow("Свечей в ряду", str(geometry.bars)),
        CardRow("Первая свеча", human_moment(geometry.first_bar_ts)),
        CardRow("Последняя свеча", human_moment(geometry.last_bar_ts)),
        CardRow("Длительность интервала", f"{geometry.interval_length.total_seconds() / 60} мин"),
        CardRow("Разрывов между соседними свечами", str(geometry.holes)),
        CardRow("Баров подразумевается в разрывах", str(geometry.missing_bars)),
        CardRow("Наибольший шаг, в интервалах", str(geometry.largest_step_multiple)),
    )


def _manifest_rows(verdict: DatasetReferenceVerdict) -> tuple[CardRow, ...]:
    """Сверка ссылки на ряд с каталогом манифестов — словами носителя, без своего словаря.

    `note` — текст слоя (`ADR-092`): он обязан называть и датасеты-кандидаты, и разошедшиеся
    половины. Второй пересказ вердикта в веб-слое разошёлся бы с первым при первой правке, поэтому
    здесь печатаются поля вердикта, а не сочинённая проза.
    """
    rows = [
        CardRow("Исход сверки ссылки", verdict.verdict, verdict.note),
        CardRow("Датасеты-кандидаты", ", ".join(verdict.dataset_uids) or NO_DATA_LABEL),
        CardRow(
            "Поля объявления, которые разошлись", ", ".join(verdict.differing) or NO_DATA_LABEL
        ),
        CardRow(
            "Половины носителя, которые разошлись",
            ", ".join(verdict.differing_digests) or NO_DATA_LABEL,
            "differing и differing_digests — разные вопросы: первое про измеренную часть "
            "манифеста, второе про половины носителя (`ADR-092` п. 2)",
        ),
    ]
    return tuple(rows)


def _dataset_rows(record: RunRecord, datasets_dir: Path | None) -> tuple[CardRow, ...]:
    """Объявленные половины данных + вердикт сверки, если каталог манифестов указан.

    Сумма строк ряда может быть не объявлена — тогда вместо значения печатается
    `NO_DECLARED_CHECKSUM` константой носителя: это названное состояние ряда, а не «ноль» и не
    «не прочиталось». Половины манифеста отделены от суммы: «манифест назван» и «сумма совпала» —
    разные утверждения (`ADR-092` п. 1).
    """
    dataset = record.dataset
    undeclared = bool(dataset.declared_rows_sha256) is False
    rows: list[CardRow] = [
        CardRow("Метка датасета", dataset.label),
        CardRow("Инструмент прогона", dataset.instrument_uid),
        CardRow("Интервал", _interval_text(dataset.interval_length)),
        CardRow("Свечей в отрезке", str(dataset.rows)),
        CardRow("Первая свеча отрезка", human_moment(dataset.first_bar_ts)),
        CardRow("Последняя свеча отрезка", human_moment(dataset.last_bar_ts)),
        CardRow(
            "Сумма строк ряда (объявлена прогоном)",
            dataset.declared_rows_sha256 or NO_DECLARED_CHECKSUM,
            NO_DECLARED_CHECKSUM if undeclared else "",
        ),
        CardRow(
            "Половина описания манифеста",
            dataset.manifest_descriptor_sha256 or NO_DECLARED_CHECKSUM,
        ),
        CardRow(
            "Половина контрольных значений манифеста",
            dataset.manifest_facts_sha256 or NO_DECLARED_CHECKSUM,
        ),
    ]
    if datasets_dir is None:
        rows.append(
            CardRow("Сверка ссылки с каталогом манифестов", NO_DATA_LABEL, DATASETS_DIR_UNSET_NOTE)
        )
        return tuple(rows)
    try:
        verdict = run_record_verdict(datasets_dir, record)
    # Основание — `DatasetError`, а не одна его ветвь: читатель каталога отказывает и
    # `DatasetSetupError` (каталога нет, путь не путь), и `DatasetManifestError` (каталог
    # прочитан не полностью: посторонний файл, незавершённая публикация, чужой архив ряда).
    # Подмена класса ловушки на уже знакомую ветвь роняла страницу в 500 вместо названного
    # отказа — находка пробы `test_каталог_манифестов_посторонней_записью_назван_карточкой`.
    except DatasetError as error:
        rows.append(CardRow("Сверка ссылки с каталогом манифестов", NO_DATA_LABEL, str(error)))
        return tuple(rows)
    rows.extend(_manifest_rows(verdict))
    return tuple(rows)


def _identity_rows(record: RunRecord) -> tuple[CardRow, ...]:
    return (
        CardRow("Идентификатор прогона", record.run_uid),
        CardRow(
            "Форма записи",
            CARRIER_SCHEMA,
            "носитель отвергает запись иной формы, поэтому это значение — форма, в которой "
            "запись прочитана, а не заявка на неё (`ADR-092` п. 3)",
        ),
        CardRow("Момент выпуска записи", human_moment(record.recorded_at)),
        CardRow("Экземпляр стратегии", str(record.strategy_id)),
        CardRow("Режим заглядывания вперёд", record.look_ahead_mode),
        CardRow("Версия формул", record.metrics.formula_version, record.formula_note()),
        CardRow("Отпечаток половины входа", record.digest_inputs()),
        CardRow("Отпечаток половины результата", record.digest_outcome()),
    )


def _configuration_rows(record: RunRecord) -> tuple[CardRow, ...]:
    """Правила модели исполнения и набор скалярных параметров стратегии.

    Значения печатаются как их хранит запись: страница не подставляет «значения по умолчанию»
    там, где их в записи нет, и не переводит текстовые домены (`queue_position`, `gap_rule`,
    `tax`) в русские слова — второй словарь доменов в веб-слое разошёлся бы с перечнем слоя
    (`ADR-059` держит перечни у себя).
    """
    model = record.fill_model
    return (
        CardRow("Начальный капитал", str(record.initial_equity)),
        CardRow("Наблюдений в году", str(record.annual_observations)),
        CardRow("Комиссия, б.п.", str(model.commission_flat_bps)),
        CardRow("Минимальная комиссия", str(model.commission_min_fee)),
        CardRow("Комиссия за лот", str(model.commission_per_lot_fee)),
        CardRow("Источник спреда", model.spread_source),
        CardRow(
            "Постоянный спред, б.п.",
            NO_DATA_LABEL if model.spread_constant_bps is None else str(model.spread_constant_bps),
        ),
        CardRow("Позиция в очереди", model.queue_position),
        CardRow("Предел участия", str(model.participation_cap)),
        CardRow("Проскальзывание рыночной заявки, б.п.", str(model.market_slippage_bps)),
        CardRow("Правило гэпа", model.gap_rule),
        CardRow("Корпоративные события", model.corporate_actions),
        CardRow("Реинвестирование дивидендов", str(model.dividends_reinvest)),
        CardRow("Налог", model.tax),
    )


def _parameter_rows(record: RunRecord) -> tuple[CardRow, ...]:
    return tuple(
        CardRow(f"Параметр {name}", str(value)) for name, value in record.parameters.items()
    )


def _scalar_rows(record: RunRecord) -> tuple[ScalarRow, ...]:
    return tuple(
        ScalarRow(
            name=item.name,
            value=NO_DATA_LABEL if item.value is None else str(item.value),
            unit=item.unit,
            absent_reason=item.absent_reason or "",
        )
        for item in record.metrics.scalars
    )


def _series_rows(record: RunRecord) -> tuple[SeriesRow, ...]:
    return tuple(
        SeriesRow(
            name=series.name,
            points=str(len(series.points)),
            unit=series.unit,
            absent_reason=series.absent_reason or "",
        )
        for series in record.metrics.series
    )


def _card_state(
    request: Request,
    principal: Principal,
    run_uid: str,
    state_note: str,
    status_code: int,
) -> HTMLResponse:
    """Карточка без значений: одна разметка на «записи нет» и на «запись не читается».

    Второй страницы раздела не будет: состояние печатается там же, где человек искал прогон, и
    подписано текстом носителя. Пустые наборы каркаса не дают разметке напечатать половину
    таблиц — набор по непрочитанному значению был бы неправдой.
    """
    context = _card_base(run_uid, state_note) | csrf_context(principal)
    response: HTMLResponse = request.app.state.templates.TemplateResponse(
        request, "backtest_run.html", context, status_code=status_code
    )
    return response


# --- страницы ----------------------------------------------------------------------------


@router.get(BACKTESTS_PATH, response_class=HTMLResponse)
def backtests_page(request: Request, principal: AdminSession) -> HTMLResponse:
    """Список записей прогона: окно последних `RUNS_PAGE_ROWS` и названное полное число.

    Окно — начало перечня: `catalog_records` отдаёт записи от самой свежей к самой старой
    (`ADR-080`: имя прогона совпадает с порядком выпуска), поэтому «последние прогоны» — это
    начало перечня носителя, а не его хвост, и подпись строки усечения обязана это называть.

    Плашка `§11.4` печатается текстом носителя: раздел не имеет права переформулировать отказ от
    гарантии (`ADR-062` п. 6), поэтому строка берётся из `WARNING_DISCLAIMER`, а не переписывается
    разметкой или подписью раздела.
    """
    records, boundary = _carrier_records(request)
    window = records[:RUNS_PAGE_ROWS]
    rows = tuple(_list_row(record) for record in window)
    context = {
        "page_title": "Прогоны бэктеста",
        "placard": WARNING_DISCLAIMER,
        "rows": rows,
        "shown": len(rows),
        "total": len(records),
        "hidden": len(records) - len(rows),
        "truncated": len(records) > len(rows),
        "window": RUNS_PAGE_ROWS,
        "boundary_note": boundary,
        "empty_note": LIST_EMPTY_NOTE,
        "truncation_note": TRUNCATION_NOTE,
    } | csrf_context(principal)
    response: HTMLResponse = request.app.state.templates.TemplateResponse(
        request, "backtests.html", context
    )
    return response


def _card_base(run_uid: str, state_note: str) -> dict[str, object]:
    """Каркас контекста карточки: пустые наборы и плашка. Значения добавляет вызывающий слой.

    Пустые наборы нужны, чтобы состояние «запись не читается» рисовало ту же страницу без
    таблиц: отдельная страница-исключение означала бы второй набор подписей о том же разделе.

    Значений по умолчанию у строк гейта `§11.4` здесь нет: разметка печатает блок допуска только
    в ветви «значения есть», где здоровый контур подставляет их сам, а в ветви «состояние»
    (`{% if state_note %}`) блок не печатается вовсе. Четыре пустые строки в каркасе были
    рядом, который нельзя проверить ничем: матрица подмен срезом `R2` показала, что подмена
    каждого из них не меняет ни одной напечатанной страницы (`ADR-097` поправка 1 п. 6).
    """
    return {
        "state_note": state_note,
        "page_title": "Прогон бэктеста",
        "placard": WARNING_DISCLAIMER,
        "run_uid": run_uid,
        "identity_rows": (),
        "dataset_rows": (),
        "configuration_rows": (),
        "parameter_rows": (),
        "scalar_rows": (),
        "series_rows": (),
        "warning_rows": (),
        "geometry_rows": (),
        "gaps_note": GAPS_IN_DATA_NOTE,
        "remainders": CARD_REMAINDERS,
    }


@router.get(BACKTEST_RUN_PATH, response_class=HTMLResponse)
def backtest_run_page(request: Request, run_uid: str, principal: AdminSession) -> HTMLResponse:
    """Карточка одного прогона: вход, модель, параметры, метрики, четыре кода и гейт `§11.4`.

    Запись читается один раз, сверка ссылки — одним вызовом `run_record_verdict` (`ADR-092`):
    второй каталог манифестов и второй пересчёт исхода веб-слой завести не может. Три отказа
    различаются: имени нет (каталог есть, файла нет) — `404`; имя вне грамматики или каталога нет
    — тот же `404` (для человека ответ один); файл есть и не разбирается — страница с отказом
    носителя и без таблиц значений.
    """
    catalog_dir = _state_dir(request, RUNS_DIR_STATE)
    if catalog_dir is None:
        return _card_state(
            request,
            principal,
            run_uid,
            f"{CARD_ABSENT_NOTE} {RUNS_DIR_UNSET_NOTE}",
            ABSENT_STATUS,
        )
    try:
        path = record_path(catalog_dir, run_uid)
    except RunCatalogSetupError as error:
        return _card_state(
            request, principal, run_uid, f"{CARD_ABSENT_NOTE} {error}", ABSENT_STATUS
        )
    if not path.is_file():
        return _card_state(request, principal, run_uid, CARD_ABSENT_NOTE, ABSENT_STATUS)
    try:
        record = read_record(catalog_dir, run_uid)
    except RunCatalogError as error:
        return _card_state(
            request,
            principal,
            run_uid,
            f"{CARD_UNREADABLE_NOTE} {error}",
            UNREADABLE_STATUS,
        )

    context = _card_base(record.run_uid, "") | csrf_context(principal)
    context |= {
        "identity_rows": _identity_rows(record),
        "dataset_rows": _dataset_rows(record, _state_dir(request, DATASETS_DIR_STATE)),
        "configuration_rows": _configuration_rows(record),
        "parameter_rows": _parameter_rows(record),
        "scalar_rows": _scalar_rows(record),
        "series_rows": _series_rows(record),
        "warning_rows": _warning_rows(record.warnings),
        "geometry_rows": _geometry_rows(record.warnings.row_geometry),
        "gate_label": production_use_label(record.warnings.production_use),
        "gate_class": production_use_css_class(record.warnings.production_use),
        "gate_boundary": record.warnings.boundary,
        # `record.formula_note()` в контексте не нужен: значение печатает строка «Версия формул»
        # того же набора (`ADR-060`), а отдельного места в разметке у него нет — ключ,
        # который ничего не рисует, матрица подмен не отвечает ничем.
    }
    final: HTMLResponse = request.app.state.templates.TemplateResponse(
        request, "backtest_run.html", context
    )
    return final
