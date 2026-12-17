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
  переформулировать отказ от гарантии;
* состояние закрытия четырёх кодов — **рядом подтверждения** носителя
  `packages/storage/warning_closure_store.py` (`ADR-114`, `ADR-116`): клетка «предупреждение
  закрыто» печатается только по ряду подтверждения этого содержимого прогона (пара отпечатков
  половин записи), а не вердиктом кода, не временем и не перезапуском страницы.

Чего здесь сознательно нет (каждый пробел назван и напечатан на карточке):

* **выпуска прогона.** Носитель публикует записи (`write_record`), но процесса-исполнителя нет:
  форма «запустить прогон» была бы обещанием, за которым не стоит ни планировщик (`ADR-088` план
  строит, но прогон не исполняет), ни запись в журнал.
* **таблицы сделок и P&L по сделкам, кривой эквити, сравнения двух прогонов.** Запись держит
  скалярный набор `§11.2` и три ряда; строк сделок у носителя нет (`ADR-080`, раздел «вне зоны»),
  а сотни точек ряда страница печатает не списком, а графиком — это половина `R3`.
* **фильтра и листания.** Каталог читается целиком (`catalog_records` выбирает записи одним
  обходом), поэтому второе окно на том же наборе не нужно: показано окно, названо полное число,
  обе границы напечатаны.

Допуск — роль `admin`. Карта `§9.3` п. 19 роли не называет (в отличие от пп. 4–5 «любая роль» и
пп. 6–10 «admin»), и раздел не выбирает себе более широкий доступ молча: значения прогонов —
числа, по которым судят о торговле, а соседние операционные разделы (`/admin/users`,
`/admin/security`, `/admin/notifications`) охраняются ролью `admin`. Выбор зафиксирован `ADR-097`
и матрицей допусков `tests/integration/test_web_role_matrix.py`.

Мутация раздела одна: `POST /backtests/{run_uid}/warnings/{warning_code}/close` закрывает код
`§11.4` явным подтверждением оператора (пометка к редакции 1.0 в `ADR-113`, `ADR-116`). Цепочка
допуска — та же, что у разделов администрирования: токен CSRF (`ADR-008`) → счётчик частоты
(§8.3) → шаг `'full'` (§8.2) → роль `admin` (`ADR-097`), поэтому «забыть охрану» в этом файле
нельзя без падения контракта покрытия мутаций (`tests/contract/test_web_roles_contract.py`).
Обработчик не решает ничего своего: имя кода он сверяет границей `WARNING_CODES`, окно причины —
числами носителя, а ряд подтверждения и строку журнала `backtest.warning_closed` пишет **один**
вызов `record_warning_closure` (`ADR-114`): у раздела нет ни своего `append_audit` рядом с ним,
ни права писать в отношение напрямую, и «уже закрыто» — вердикт носителя, а не исключение. Каждый
исход мутации назван текстом закрытого перечня `CLOSE_NOTES`, и в адрес перехода уезжает только
код из этого перечня.

Чего здесь сознательно нет: **формы подтверждения у кода со значением «не поднят»** — `§11.4`
говорит о закрытии предупреждения, а что значит «закрыть» то, что не поднято, текст не говорит;
раздел не решает это молча, граница отнесена позиции заказчика (`ADR-116`). Нет и **повторного
расчёта** предупреждений, метрик и геометрии: карточка печатает отчёты так, как их собрал слой, а
состояние закрытия читается содержимым прогона (тот же порядок, что у отказа от второй выборки к
журналу в `ADR-048` п. 2).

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
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from apps.web.forms import form_fields
from apps.web.routes.sessions import FullMutation
from apps.web.security.authorization import enforce_role, require_admin_role
from apps.web.security.csrf import csrf_context
from apps.web.security.sessions import Principal, StoreDep
from apps.web.store import Store
from apps.web.ui_labels import (
    NO_DATA_LABEL,
    WARNING_CLOSE_STATE_CLOSED,
    WARNING_CLOSE_STATE_OPEN,
    WARNING_CLOSE_STATE_UNREADABLE,
    human_moment,
    production_use_css_class,
    production_use_label,
    warning_close_state_css_class,
    warning_close_state_hint,
    warning_close_state_label,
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
    WARNING_CODES,
    WARNING_DISCLAIMER,
    WARNING_RAISED,
    WARNING_UNMEASURED,
    RowGeometry,
    WarningItem,
    WarningReport,
)
from packages.common.clock import utc_now
from packages.common.logging import get_logger
from packages.identity.authorization import ADMIN_TIER
from packages.storage.warning_closure_store import (
    CLOSURE_REASON_MAX_CHARS,
    CLOSURE_REASON_MIN_CHARS,
    CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY,
    CLOSURE_ROW_PUBLISHED,
    ClosureRow,
    WarningClosureDataError,
    WarningClosureSetupError,
)

log = get_logger("web")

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
    "Слой сверяет отпечатки записей (`reproducibility_verdict`), а страницы сравнения двух "
    "прогонов нет: сравнение — половина `R3`, и вторым вызовом носителя она не становится. "
    "Подтверждение оператора рядом с кодами `§11.4` заведено срезом `R6` (`ADR-116`): состояние "
    "читается рядом подтверждения этого содержимого прогона."
)

#: Раздел «чего здесь нет»: пары «граница → основание». Основание обязательно: граница без
#: основания читается как недоделка, а не как сознательная половина среза.
CARD_REMAINDERS: Final[tuple[tuple[str, str], ...]] = (
    ("Запуск прогона из интерфейса", REMAINDER_LAUNCH_NOTE),
    ("Таблица сделок и P&L по сделкам", REMAINDER_TRADES_NOTE),
    ("Кривая эквити с заштрихованной просадкой", REMAINDER_EQUITY_NOTE),
    ("Сравнение двух прогонов", REMAINDER_COMPARE_NOTE),
)

# --- строки вывода -------------------------------------------------------------------------


# --- закрытие предупреждения подтверждением оператора (`§11.4`, `T-506 R6`, `ADR-116`) -------

#: Адрес закрытия кода: `POST /backtests/{run_uid}/warnings/{warning_code}/close`. Имя действия —
#: сегмент адреса, а не параметр и не поле формы (тот же порядок, что у переходов состояния
#: учётной записи, `ADR-020` п. 6): `POST` без имени действия маршрута не имеет вовсе, поэтому
#: второго способа вызвать то же решение другим значением здесь физически нечем принять, а охрана
#: стоит ровно на одном адресе.
WARNING_CLOSE_SEGMENT: Final = "warnings"
WARNING_CLOSE_ACTION: Final = "close"
WARNING_CODE_SEGMENT: Final = "warning_code"
WARNING_CLOSE_PATH: Final = (
    f"{BACKTESTS_PATH}/{{{RUN_UID_SEGMENT}}}/{WARNING_CLOSE_SEGMENT}/"
    f"{{{WARNING_CODE_SEGMENT}}}/{WARNING_CLOSE_ACTION}"
)

#: Имя поля формы — причина подтверждения. `§11.4` требует **явного** подтверждения, поэтому
#: пояснение обязательно; границу длины держит носитель, а не разметка.
CLOSE_REASON_FIELD: Final = "reason"

#: Параметр запроса, которым мутация сообщает о своём исходе. Значение — код из закрытого
#: перечня `CLOSE_NOTES`, а не текст: страница никогда не печатает то, что прислал браузер,
#: иначе объяснение состояния стало бы каналом для чужого текста (тот же довод, что у `NOTE_QUERY`
#: в `routes/admin_users.py`, и тот же, что у `ADR-008` про отказ CSRF).
NOTE_QUERY: Final = "note"

#: Границы причины — числа носителя подтверждения (`ADR-114` п. 5), прочитанные импортом:
#: собственная пара чисел отвергала бы то, что принимает носитель, и принимала бы то, что он
#: отвергает (приём `ADR-043`: одно число у двух держателей, а не два числа).
CLOSE_REASON_MIN_CHARS: Final = CLOSURE_REASON_MIN_CHARS
CLOSE_REASON_MAX_CHARS: Final = CLOSURE_REASON_MAX_CHARS

#: Исходы мутации закрытия: код → объяснение (`§9.1` «объяснение состояния»). Перечень закрыт и
#: равен ветвям обработчика: контракт `ADR-116` сверяет его с кодами, которые возвращает слой, а
#: снятая ветвь красит CI, а не лишает исход объяснения.
CLOSE_NOTES: Final[dict[str, str]] = {
    "close_published": (
        "Код закрыт: ряд подтверждения и строка журнала `backtest.warning_closed` записаны этим "
        "же вызовом и одним моментом. Состояние держит пара отпечатков половин этой записи, "
        "поэтому перезапуск страницы его не снимет и время ничего не подтверждает (`ADR-114`)."
    ),
    "close_already_same": (
        "Этот код уже закрыт подтверждением с тем же содержимым прогона — ничего не изменилось. "
        "Второго подтверждения той же пары не бывает, а строки журнала о попытке нет: имени "
        "«попытка закрытия» в закрытом реестре `§8.7` нет, и изобрести его раздел не вправе."
    ),
    "close_already_other": (
        "Этот код закрыт подтверждением **другого содержимого** прогона: половины отпечатков "
        "разошлись, и новое подтверждение не принято. Подтверждение привязано к содержимому "
        "записи, а не к её имени, поэтому «закрыто» для одних половин не закрывает другие."
    ),
    "close_code_unknown": (
        "Кода предупреждения с таким именем нет: закрытию подлежат только четыре написания "
        "`§11.4`, и раздел не заводит пятого."
    ),
    "close_reason_range": (
        "Причина подтверждения не принята: пояснение обязано быть непустым и уместиться в окно "
        "носителя. Явное подтверждение без пояснения явным не является, а пустая причина "
        "неотличима от случайного нажатия кнопки."
    ),
    "close_record_absent": (
        "Записи прогона нет, подтверждение не принято: закрывать нечего, а половинок отпечатков "
        "содержимого, к которому привязывается подтверждение, у отсутствующей записи нет."
    ),
    "close_record_unreadable": (
        "Файл записи есть, но не разбирается носителем, поэтому подтверждение не принято: без "
        "разобранного содержимого нечем вычислить половины отпечатков, а привязать подтверждение "
        "к нечитаемому значению — значит записать ряд подтверждения о неизвестно чём."
    ),
    "close_not_raised": (
        "Код не поднят, подтверждения нет: закрывать можно только поднятый или неизмеренный код. "
        "Граница названа `ADR-116` и отнесена позиции заказчика: что значит «закрыть» для кода со "
        "значением «не поднят», `§11.4` не говорит."
    ),
    "close_refused": (
        "Носитель подтверждений отказал, код не закрыт. Причина отказа названа в журнале "
        "процесса словом носителя; таблица ниже показывает актуальное состояние кодов, а не то, "
        "которое ожидал запрос."
    ),
}

#: Граница непонятой отметки: код параметра вне закрытого перечня `CLOSE_NOTES` (или значений
#: больше одного). Печатается как есть — это текст раздела, а не значение запроса.
NOTE_UNPARSED_TEXT: Final = "кода такой отметки нет в перечне итогов раздела"

#: Пояснение под таблицей кодов. Два факта, которые карточка обязана назвать сама: состояние
#: привязано к содержимому прогона (а не к имени и не ко времени), а причина подтверждения живёт
#: в строке журнала `§8.7` — карточка называет её номер, потому что второго чтения журнала у
#: веб-слоя нет (`ADR-048` п. 2): пересказ причины второй выборкой разошёлся бы с разбором
#: цепочки (`ADR-025` п. 7).
CLOSURE_TABLE_NOTE: Final = (
    "Состояние закрытия привязано к содержимому прогона: ряд подтверждения держит пару "
    "отпечатков половин этой записи, а не её имя и не время (`ADR-114` п. 6). Причина "
    "подтверждения напечатана в строке журнала `§8.7` — карточка называет её номер, потому что "
    "второго чтения журнала веб-слой завести не может: две выборки к журналу означают «страница "
    "показала одно, а `make audit-verify` нашёл другое»."
)

#: Граница для кода со значением «не поднят»: форма не печатается. Раздел не решает молча, что
#: значит «закрыть» то, что не поднято, — это позиция заказчика (`ADR-116`).
CLOSE_NOT_RAISED_NOTE: Final = (
    "Форма подтверждения напечатана только у поднятого и неизмеренного кода: закрывать нечего, "
    "если код не поднят. Для значения «не поднят» подтверждения нет сознательно."
)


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
    """Один код `§11.4`: вердикт, измеренное число с единицей, причины, строка `detail` и
    состояние закрытия рядом с этим же кодом.

    Состояние закрытия живёт полем **этой** строки, а не второй таблицей рядом: карточка обязана
    сообщить «предупреждение закрыто» тому коду, о котором она уже говорит, иначе две таблицы с
    одним и тем же перечнем из четырёх кодов разошлись бы при первой же правке одной из них
    (`ADR-113`, `§11.4`; приём `ADR-045` против второй копии таблицы).

    `close_address` пуст, когда форма не печатается: у закрытого кода второго подтверждения не
    бывает (`ADR-114` п. 4), у кода «не поднят» — названная граница `CLOSE_NOT_RAISED_NOTE`, а при
    отказе чтения раздела раздел не предлагает действие, результат которого сам показать не смог.
    `close_journal` — номер строки `audit_log`, а не её текст: причина подтверждения лежит в этой
    строке, и второй выборки к журналу веб-слой завести не может (`ADR-048` п. 2).
    """

    code: str
    code_label: str
    verdict: str
    verdict_label: str
    verdict_class: str
    verdict_hint: str
    measured: str
    detail: str
    reasons: tuple[str, ...]
    close_state: str
    close_label: str
    close_class: str
    close_hint: str
    close_author: str
    close_moment: str
    close_journal: str
    close_address: str


@dataclass(frozen=True, slots=True)
class ClosureState:
    """Наблюдаемое состояние закрытия одного кода: токен состояния, подтверждение и адрес формы.

    Подписи, класс и подсказка сюда не входят: их даёт общий слой `apps/web/ui_labels` по токену
    состояния (`ADR-046`: своего словаря состояний у модуля маршрута быть не может), а здесь
    лежит только то, что прочитано носителем. `state` — один из трёх токенов
    `WARNING_CLOSE_STATES`: «не закрыто», «закрыто» и «не прочитано» — третьего способа сообщить
    о состоянии у раздела нет.

    `journal` — номер строки `audit_log`, а не её текст: причина подтверждения живёт в этой
    строке (`ADR-114` п. 5), и второй выборки к журналу веб-слой не делает.
    """

    code: str
    state: str
    author: str
    moment: str
    journal: str
    address: str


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


#: Запасное состояние для кода, которого в перечне состояний нет: читается «не прочитано», а не
#: «не закрыто» (см. `_warning_rows`). Значение не печатается как подтверждение: пустые клетки.
_FALLBACK_STATE: Final = ClosureState(
    code="",
    state=WARNING_CLOSE_STATE_UNREADABLE,
    author=NO_DATA_LABEL,
    moment=NO_DATA_LABEL,
    journal=NO_DATA_LABEL,
    address="",
)


def _action_note(request: Request) -> str:
    """Объяснение итога мутации: текст из закрытого перечня, граница или пустая строка.

    Значение параметра запроса как есть не печатается: страница показывает только тексты
    `CLOSE_NOTES`. Иначе объяснение стало бы каналом для чужого текста — тот же довод, что у
    закрытого набора причин в `routes/sessions.py` и у `ADR-008` про отказ допуска.

    Пустой параметр (его просто нет в адресе) — пустая строка: страницу не о чем предупреждать.
    Параметр есть, но его кода в перечне нет или значений два, — печатается граница
    `NOTE_UNPARSED_TEXT`: человек мог принести ссылку с отметкой, которую раздел не выдавал, и
    молчание показало бы ему «действия не было», а не «мы не поняли отметку» (`§9.4`).
    """
    значения = request.query_params.getlist(NOTE_QUERY)
    if not значения or значения == [""]:
        return ""
    if len(значения) == 1 and значения[0] in CLOSE_NOTES:
        return CLOSE_NOTES[значения[0]]
    return NOTE_UNPARSED_TEXT


def _unreadable_states(record: RunRecord) -> tuple[ClosureState, ...]:
    """Состояния «не прочитано» — тем же порядком кодов, что и таблица кодов.

    Отказ чтения не превращается в пустой перечень: пустой перечень разметка показала бы как
    «ни один код не закрыт», и это была бы неправда о прогоне (`§9.4`: отказ обязан называться).
    Формы при этом не печатаются: предложить подтверждение, результат которого раздел показать не
    может, — значит обещать действие без ответа.
    """
    return tuple(
        ClosureState(
            code=item.code,
            state=WARNING_CLOSE_STATE_UNREADABLE,
            author=NO_DATA_LABEL,
            moment=NO_DATA_LABEL,
            journal=NO_DATA_LABEL,
            address="",
        )
        for item in record.warnings.items
    )


def _closure_state(
    store: Store, record: RunRecord, code: str, verdict: str, row: ClosureRow | None
) -> ClosureState:
    """Одно состояние: прочитанное подтверждение или «не закрыто», плюс адрес формы.

    «Закрыто» сообщает только ряд подтверждения **этого** содержимого: носитель выводит состояние
    по паре отпечатков половин записи (`ADR-114` п. 6), поэтому состояние не вычисляется вердиктом
    кода, не временем и не перезапуском страницы — иначе «закрыто» держалось бы тем, что §11.4
    подтверждением не является.

    Автор читается учётной записью по `confirmed_by` (`FK` с `ON DELETE RESTRICT`, поэтому запись
    обязана существовать; `NO_DATA_LABEL` — только там, где учётной записи нет, и оффлайн-двойник
    репозитория именно такой случай и печатает). Номер строки журнала — `audit_id`: причина
    подтверждения живёт в этой строке, а не в ряду (`ADR-114` п. 5), и второй выборки к журналу
    слой не делает.
    """
    if row is not None:
        state = WARNING_CLOSE_STATE_CLOSED
        account = store.user_of_id(row.confirmed_by)
        author = account.login if account is not None else NO_DATA_LABEL
        moment = human_moment(row.confirmed_at)
        journal = str(row.audit_id)
        address = ""
    else:
        state = WARNING_CLOSE_STATE_OPEN
        author = NO_DATA_LABEL
        moment = NO_DATA_LABEL
        journal = NO_DATA_LABEL
        allowed = verdict in (WARNING_RAISED, WARNING_UNMEASURED)
        address = (
            f"{BACKTESTS_PATH}/{record.run_uid}/{WARNING_CLOSE_SEGMENT}/{code}/"
            f"{WARNING_CLOSE_ACTION}"
            if allowed
            else ""
        )
    return ClosureState(
        code=code,
        state=state,
        author=author,
        moment=moment,
        journal=journal,
        address=address,
    )


def _closure_states(store: Store, record: RunRecord) -> tuple[tuple[ClosureState, ...], str]:
    """Состояния четырёх кодов и названный отказ чтения (пустая строка, если отказа нет).

    Один вызов носителя на всю таблицу: состояние, автор и момент берутся из одного перечня
    рядов, поэтому «закрыто» и «кем подтверждено» не могут разойтись, а второй счётчик держит
    сам носитель (`warning_closure_rows` сверяет перечень с `count(*)` по тому же предикату —
    `ADR-114` п. 6). Порядок состояний — порядок перечня `§11.4` из записи, а не алфавит: тот же,
    что у таблицы кодов. Отказ носителя возвращается особым состоянием каждого кода **и**
    названной причиной: «не закрыто» и «не прочитано» — разные утверждения, и карточка обязана
    уметь сказать второе (`ADR-116`, §9.4).
    """
    try:
        rows = store.warning_closure_rows(
            run_uid=record.run_uid,
            inputs_sha256=record.digest_inputs(),
            outcome_sha256=record.digest_outcome(),
        )
    except (WarningClosureDataError, WarningClosureSetupError) as error:
        return _unreadable_states(record), str(error)
    by_code: dict[str, ClosureRow] = {row.warning_code: row for row in rows}
    verdicts = {item.code: item.verdict for item in record.warnings.items}
    return (
        tuple(
            _closure_state(store, record, item.code, verdicts[item.code], by_code.get(item.code))
            for item in record.warnings.items
        ),
        "",
    )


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


def _warning_rows(report: WarningReport, states: dict[str, ClosureState]) -> tuple[WarningRow, ...]:
    """Строки по порядку перечня `§11.4`, а не по алфавиту: порядок держит носитель.

    Состояние закрытия подставляется по имени кода из состояний того же прогона. Код, для якого
    состояния нет (перечень записей и перечень состояний расходятся — ситуация, которой на
    Зелёном дереве нет), получает «не прочитано», а не «не закрыто»: молчаливое «не закрыто»
    приписало бы прогону отсутствие подтверждения там, где раздел о нём просто ничего не знает.
    """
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
            close_state=states.get(item.code, _FALLBACK_STATE).state,
            close_label=warning_close_state_label(states.get(item.code, _FALLBACK_STATE).state),
            close_class=warning_close_state_css_class(states.get(item.code, _FALLBACK_STATE).state),
            close_hint=warning_close_state_hint(states.get(item.code, _FALLBACK_STATE).state),
            close_author=states.get(item.code, _FALLBACK_STATE).author,
            close_moment=states.get(item.code, _FALLBACK_STATE).moment,
            close_journal=states.get(item.code, _FALLBACK_STATE).journal,
            close_address=states.get(item.code, _FALLBACK_STATE).address,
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
    context = _card_base(run_uid, state_note, _action_note(request)) | csrf_context(principal)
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


def _card_base(run_uid: str, state_note: str, action_note: str) -> dict[str, object]:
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
        "action_note": action_note,
        "page_title": "Прогон бэктеста",
        "placard": WARNING_DISCLAIMER,
        "run_uid": run_uid,
        "closure_boundary": "",
        "closure_note": CLOSURE_TABLE_NOTE,
        "close_not_raised_note": CLOSE_NOT_RAISED_NOTE,
        "close_reason_field": CLOSE_REASON_FIELD,
        "close_reason_min": CLOSE_REASON_MIN_CHARS,
        "close_reason_max": CLOSE_REASON_MAX_CHARS,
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
def backtest_run_page(
    request: Request, run_uid: str, principal: AdminSession, store: StoreDep
) -> HTMLResponse:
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

    states, closure_boundary = _closure_states(store, record)
    context = _card_base(record.run_uid, "", _action_note(request)) | csrf_context(principal)
    context |= {
        "closure_boundary": closure_boundary,
        "identity_rows": _identity_rows(record),
        "dataset_rows": _dataset_rows(record, _state_dir(request, DATASETS_DIR_STATE)),
        "configuration_rows": _configuration_rows(record),
        "parameter_rows": _parameter_rows(record),
        "scalar_rows": _scalar_rows(record),
        "series_rows": _series_rows(record),
        "warning_rows": _warning_rows(record.warnings, {state.code: state for state in states}),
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


# --- мутация раздела: подтверждение оператора закрывает код `§11.4` --------------------------


def require_admin_role_mutation(principal: FullMutation, store: StoreDep) -> Principal:
    """Мутация раздела прогонов: токен + счётчик частоты + шаг `'full'` + роль `admin`.

    Порядок задаёт цепочка зависимостей, а не порядок строк в обработчике: `require_csrf` →
    `require_mutation_rate_limit` → шаг `'full'` → роль (основание — `ADR-008`, §8.2, §8.3 и
    `ADR-020` п. 6). Отказ токена не должен стоить обращений к базе и двигать счётчик лимита
    жертвы, а роль проверяется последним шагом и до всякого обращения к записи прогона, чтобы
    отказ не сообщал человеку без допуска, есть ли такой прогон (`ADR-017` п. 3).

    Отдельная зависимость, а не `require_admin_role` рядом с `FullMutation`: иначе живой сеанс
    читался бы дважды, и два обращения могли бы увидеть разное состояние сеанса (сеанс отозвали
    другим входом между ними) — тот же довод, что у разделов администрирования. Роль раздела —
    `admin` по выбору `ADR-097`: карта §9.3 п. 19 роли не называет, а значения прогонов — числа,
    по которым судят о торговле.
    """
    enforce_role(store, principal, required=ADMIN_TIER)
    return principal


#: Зависимость мутации раздела: вся цепочка допуска плюс роль `admin`.
AdminMutation = Annotated[Principal, Depends(require_admin_role_mutation)]


def _close_redirect(run_uid: str, note_code: str) -> RedirectResponse:
    """Ответ мутации: та же карточка и код итога в параметре запроса.

    Карточка, а не отдельная страница: человек искал прогон здесь, и «что получилось» обязано
    быть показано там же, где форма (тот же порядок, что у `_redirect` в `routes/admin_users.py`).
    В адрес уезжает **код** из `CLOSE_NOTES`, а не текст и не значение поля формы: объяснение,
    приехавшее из браузера, было бы каналом для чужого текста, а повторный показ
    причины в адресе перехода сделал бы значением, которое кто-то подставил.
    """
    return RedirectResponse(f"{BACKTESTS_PATH}/{run_uid}?{NOTE_QUERY}={note_code}", status_code=302)


@router.post(WARNING_CLOSE_PATH, response_class=HTMLResponse)
async def backtest_warning_close_page(
    request: Request,
    run_uid: str,
    warning_code: str,
    principal: AdminMutation,
    store: StoreDep,
) -> Response:
    """Закрыть код предупреждения явным подтверждением оператора (§11.4, `ADR-113`, `ADR-116`).

    Порядок ветвей — часть правила: охрана цепочки (зависимость допуска) → имя кода границей
    `WARNING_CODES` → окно причины числами носителя → запись прогона → вердикт кода → один вызов
    носителя → `commit()` при исходе «ряд опубликован». Проверки значений идут до чтения носителя
    записей, потому что форма с неверным именем кода или пустой причиной не имеет права стоить
    обращения к каталогу; запись читается раньше носителя подтверждений, потому что половины
    отпечатков берутся из разобранной записи, а не из параметров запроса (`ADR-114` п. 2:
    голое `run_uid` с двумя отпечатками носитель не принимает).

    `confirmed_by` — **тот, кто вошёл**, а не значение из формы: `principal.session.user_id`.
    Подставной автор подтверждения был бы подделкой решения, а журнал (§8.7) обязан называть
    настоящего актора. Момент берётся часами процесса одним значением: ряд подтверждения и
    строка журнала пишутся тем же моментом, и вторая дата расслоила бы «когда подтвердили» и
    «о чём сообщила строка журнала» (`ADR-114` п. 3).

    Отказ носителя — исключение, а не вердикт, и он называется: `log.warning` словом носителя в
    журнале процесса, а карточка получает код `close_refused` и актуальное состояние кодов.
    Молча проглотить отказ значило бы показать «записей подтверждения нет» там, где запись
    отклонена, — ровно тот класс неправды, из-за которого §9.4 требует объяснений.
    """
    fields = await form_fields(request)
    reason = fields.get(CLOSE_REASON_FIELD, "").strip()
    admin_id = str(principal.session.user_id)

    if warning_code not in WARNING_CODES:
        log.warning("warning_close_code_unknown", run_uid=run_uid, admin_id=admin_id)
        return _close_redirect(run_uid, "close_code_unknown")

    if not CLOSE_REASON_MIN_CHARS <= len(reason) <= CLOSE_REASON_MAX_CHARS:
        # Значение причины в журнал процесса не пишется: §8.4 не относит пояснение оператора к
        # журнальным значениям, а печать пользовательского текста в структурированный лог —
        # канал для чужих формулировок. Называется только факт отказа и окно.
        log.warning(
            "warning_close_reason_rejected",
            run_uid=run_uid,
            warning_code=warning_code,
            admin_id=admin_id,
            min_chars=str(CLOSE_REASON_MIN_CHARS),
            max_chars=str(CLOSE_REASON_MAX_CHARS),
        )
        return _close_redirect(run_uid, "close_reason_range")

    catalog_dir = _state_dir(request, RUNS_DIR_STATE)
    if catalog_dir is None:
        return _close_redirect(run_uid, "close_record_absent")
    try:
        path = record_path(catalog_dir, run_uid)
    except RunCatalogSetupError:
        return _close_redirect(run_uid, "close_record_absent")
    if not path.is_file():
        return _close_redirect(run_uid, "close_record_absent")
    try:
        record = read_record(catalog_dir, run_uid)
    except RunCatalogError as error:
        log.warning("warning_close_record_unreadable", run_uid=run_uid, detail=str(error))
        return _close_redirect(run_uid, "close_record_unreadable")

    verdict = next(
        (item.verdict for item in record.warnings.items if item.code == warning_code), ""
    )
    if verdict != WARNING_RAISED and verdict != WARNING_UNMEASURED:
        # Граница среза, а не молчание: у кода со значением «не поднят» подтверждения нет, и
        # раздел не решает, что значит «закрыть» неподнятый код (позиция заказчика, `ADR-116`).
        log.info(
            "warning_close_not_raised",
            run_uid=run_uid,
            warning_code=warning_code,
            verdict=verdict,
            admin_id=admin_id,
        )
        return _close_redirect(run_uid, "close_not_raised")

    try:
        outcome = store.record_warning_closure(
            record,
            warning_code,
            confirmed_by=principal.session.user_id,
            confirmed_at=utc_now(),
            reason=reason,
        )
    except (WarningClosureDataError, WarningClosureSetupError) as error:
        log.warning(
            "warning_closure_refused",
            run_uid=run_uid,
            warning_code=warning_code,
            admin_id=admin_id,
            detail=str(error),
        )
        return _close_redirect(run_uid, "close_refused")

    if outcome.verdict == CLOSURE_ROW_PUBLISHED:
        # Изменение и событие о нём — одна транзакция (`ADR-025` п. 6): `commit()` идёт сразу за
        # вызовом, который записал ряд и строку журнала, и откат отката уже не разделит.
        store.commit()
        log.info(
            "warning_closed",
            run_uid=run_uid,
            warning_code=warning_code,
            closure_id=str(outcome.closure_id),
            audit_id=str(outcome.audit_id),
            admin_id=admin_id,
        )
        return _close_redirect(run_uid, "close_published")

    log.info(
        "warning_close_already",
        run_uid=run_uid,
        warning_code=warning_code,
        verdict=outcome.verdict,
        admin_id=admin_id,
    )
    return _close_redirect(
        run_uid,
        (
            "close_already_same"
            if outcome.verdict == CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY
            else "close_already_other"
        ),
    )
