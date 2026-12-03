"""Раздел администрирования `GET /admin/security` — половина `TZ` §9.3 п. 7: журнал аудита.

Пункт 7 называет пять позиций. Этим срезом (`T-111` `R5`) исполнена одна — «журнал аудита
(фильтры по действию/актору/периоду, выгрузка)». Остальные четыре названы на странице словами
«нет» с основанием, а не пропущены молча: раздел, который умалчивает о половине пункта,
выглядит готовым, а по нему администратор судит о том, что уже защищено (`ADR-046` и `ADR-047`
завели тот же образец честных границ в соседних разделах).

**Почему журнал читают, а не показывают «как получилось».** Носитель заведён давно: `audit_log`
(ревизия `0002`), закрытый реестр событий и канонический материал хэша — `ADR-025`, страж
развилки цепочки — частичный уникальный индекс `ix_audit_log_hash_prev_linked` (ревизия `0007`),
разбор следа — внепроцессная команда `make audit-verify`. До этого среда журнал был доступен
только команде, которую запускает оператор: администратор консоли не мог перечитать, *что именно*
происходило в системе, и страница `/admin/notifications` ссылалась на строку журнала числом
`audit_id`, не показывая её (`ADR-028` п. 2).

**Один путь чтения.** Страница и выгрузка читают журнал одной функцией общего слоя
(`packages.storage.audit_store:read_audit_journal_page`) через одну запись в узком протоколе
`Store.audit_journal_page`. Своего SQL у раздела нет: второй `SELECT` в веб-слое — это второй
список колонок, и расхождение с колонками разбора выглядело бы как «страница сказала одно, а
`audit-verify` — другое» (`ADR-025` п. 7). Второй причины у одной функции меньше, но она
настоящая: `LIMIT` в трёх местах (страница, выгрузка, блок проверки) разошёлся бы числами,
и «список усечён» стало бы утверждением только для одной из половинок.

**Стоимость страницы — ровно два обращения к журналу** (перечень и последняя строка ежедневной
проверки целостности) плюс не больше одного обращения к таблице учётных записей, когда задан
фильтр по актору. Границы закрыты константами: `JOURNAL_PAGE_ROWS`, `JOURNAL_DEFAULT_DAYS`,
`JOURNAL_MAX_INTERVAL_DAYS`, `JOURNAL_INTEGRITY_ROWS`. Интервал обязателен всегда — с дефолтом,
если администратор его не задал: фильтры по действию и актору идут без индекса по `action`
(в схеме есть `ix_audit_log_at` и `ix_audit_log_actor_at`, индекса по `action` нет), и «прочитать
журнал за год с фильтром по действию» означало бы просмотр всего диапазона. Отдельный индекс —
ревизия Alembic, а слот `0008` этим срезом не занимался.

**Чего здесь сознательно нет.**

* **IP-allowlist, глобальный kill-switch, состояние egress-политики.** `T-110` и `T-714` открыты:
  носителя значения нет ни в схеме, ни в механизме процесса, поэтому показывать нечего, а форма
  ввода создала бы видимость управляющего органа. Позиции названы текстом на странице.
* **Кнопка «проверить целостность».** Запуск проверки — мутация: своё окно частоты (§10.1,
  `ADR-007`), своя страница подтверждения с причиной (§9.1) и своё событие журнала (§8.7 —
  ручной запуск неотличим от ежедневного). Это объём без решения заказчика, и он не подставлен.
  Показывается только уже написанный результат ежедневной `integrity-check` (`ADR-026`):
  строка `integrity.audit_chain` лежит в том же журнале и читается тем же путём, ревизий для
  неё не требуется.
* **Материала цепочки хэшей.** `hash` и `hash_prev` не печатаются ни на странице, ни в выгрузке:
  это материал разбора, а не сведения администратора; строкой, на которую стоит смотреть,
  остаётся `id` — его передают тому, кто запускает `make audit-verify` (тот же приём, что у
  колонки «Строка журнала» в `/admin/notifications`).
* **Секретных колонок и секретных значений.** Раздел читает колонки журнала и `users.login`.
  `password_hash`, `token_hash`, `code_hash`, `secret_enc`, `dedup_key` в этом пути не участвуют;
  ключи `details`, похожие на секрет, отсекает то же правило, что и политика записи
  (`packages.identity.audit:is_denied_detail_key`) — второй список запрещённых ключей в слое
  просмотра разошёлся бы с первым.

**Формы.** Фильтры — `GET` без тела, поэтому CSRF-токен не нужен (`ADR-008`: токен обязателен
мутирующим методам), и мутаций у раздела нет вовсе. Значения разбирает этот модуль, а не
валидатор параметров маршрута: на неразбираемом значении FastAPI отвечает `422` с перечнем полей,
и «ввели мусор» отличался бы от «такого значения нет», а раздел начал бы рассказывать про
внутренности своей схемы параметров (`ADR-017` п. 4, тот же приём, что у `_uuid_or_none` в
`routes/admin_users.py`). Разбор один на страницу и на выгрузку, и он заканчивается **до**
обращения к базе: фильтр, который не приняли, не должен порождать запрос.

**Допуск** — роль `admin` (§9.3 п. 6–10): без живого сеанса страница уходит на `/login`, сеанс
человека без роли отвечает `403` телом `DENIAL_BODY` без имён ролей и без объяснения причины
(`ADR-017`, `AC-identity-01`), сеанс на шаге `'password'` уходит на страницу кода. Маршрут и
адрес выгрузки стоят строками в матрице допуска `tests/integration/test_web_role_matrix.py`.

Оформление решений среза — `docs/adr/ADR-048-audit-journal-page-and-export.md`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Annotated, Final
from urllib.parse import parse_qsl, urlencode
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response

from apps.web.security.authorization import require_admin_role
from apps.web.security.csrf import csrf_context
from apps.web.security.sessions import Principal, StoreDep
from apps.web.store import Store
from apps.web.ui_labels import NO_DATA_LABEL, human_moment
from packages.common.clock import MSK_TZ, to_msk, to_utc, utc_now
from packages.identity.audit import AUDIT_ACTIONS, canonical_at, is_denied_detail_key
from packages.storage.audit_store import JournalRow

router = APIRouter()

#: Адрес раздела. Литерал живёт здесь, а не в реестре `security/sessions.py`: на него ссылается
#: только этот раздел — тот же порядок, что у адресов `routes/admin_users.py` и
#: `routes/notifications.py`.
ADMIN_SECURITY_PATH: Final = "/admin/security"

#: Адрес выгрузки. Отдельный адрес, а не параметр формата у страницы: ответ выгрузки — не
#: HTML-страница (свой `Content-Type`, `Content-Disposition: attachment` и другой смысл
#: «отказа фильтра»), а тот же адрес с двумя представлениями сделал бы неотличимыми
#: «открыл раздел» и «скачал файл» — и в матрице допуска, и в учёте обращений §12.2.
ADMIN_JOURNAL_EXPORT_PATH: Final = f"{ADMIN_SECURITY_PATH}/journal.csv"

#: Зависимость раздела: живой сеанс полного входа + роль `admin`. Мутационной версии нет
#: намеренно: раздел не меняет ничего (`ADR-008`).
AdminSession = Annotated[Principal, Depends(require_admin_role)]

# ─── имена параметров фильтра ────────────────────────────────────────────────────────────────

#: Имена параметров фильтра. Одни и те же имена стоят в адресе запроса, в форме раздела и в
#: разборе: вторые копии (`field_action` отдельно, `action` отдельно) разошлись бы при первой
#: правке, и форма начала бы отдавать параметры, которые обработчик не читает.
QUERY_ACTION: Final = "action"
QUERY_ACTOR: Final = "actor"
QUERY_FROM: Final = "from_date"
QUERY_TO: Final = "to_date"

#: Порядок разбора фильтра — один на оба ответа: период, действие, актёр. Сам набор имён
#: объявлен одной константой, чтобы «разобрали четыре параметра» и «отказ показывает четыре
#: значения» не разъехались при правке: и то и другое читается из этого набора.
QUERY_PARAMS: Final[tuple[str, ...]] = (QUERY_ACTION, QUERY_ACTOR, QUERY_FROM, QUERY_TO)

#: Значения выпадающего списка действий — тот же закрытый реестр, которым пишется журнал
#: (§8.7, `ADR-025` п. 2). Своего перечня у раздела нет, и быть не может: имена «на будущее»
#: без производителя показались бы событиями, которых не бывает, а пропущенное имя спрячало бы
#: часть журнала. Порядок — сортировкой, чтобы перечень не зависел от порядка `frozenset`.
ACTION_CHOICES: Final[tuple[str, ...]] = tuple(sorted(AUDIT_ACTIONS))

#: Подпись значения «фильтр не задан» в `<select>`: пустая строка. Третье значение («все»)
#: удваивало бы смысл: в разборе «фильтра нет» выглядит ровно так же.
ACTION_ANY: Final = ""

# ─── границы выборки (закрытые числа, `ADR-048` п. 3) ────────────────────────────────────────

#: Сколько строк показывает страница и сколько несёт выгрузка. Одно число на оба ответа:
#: «выгрузка этого же набора» из §9.3 п. 7 иначе была бы другим набором.
JOURNAL_PAGE_ROWS: Final = 200

#: Сколько строк дополнительно забирает чтение, чтобы отличить «строк ровно столько» от
#: «строк больше, чем показали». Одна строка, а не второй `COUNT`: признак усечения обязан
#: держаться тем же чтением, что и сам список.
TRUNCATION_PROBE_ROWS: Final = 1

#: Период по умолчанию, когда администратор его не задал. Число календарных дней.
JOURNAL_DEFAULT_DAYS: Final = 7

#: Максимальный интервал. Верхняя граница нужна не для удобства: у фильтра по действию индекса
#: нет (`ix_audit_log_actor_at` и `ix_audit_log_at` — про актора и про время), и неограниченный
#: интервал означал бы просмотр всего журнала при каждом обращении к странице.
JOURNAL_MAX_INTERVAL_DAYS: Final = 92

#: Сколько строк ежедневной проверки показывает блок. Одна — «последняя за период», а не лента
#: прогонов: лента прогонов перечисляется самой таблицей при фильтре по действию.
JOURNAL_INTEGRITY_ROWS: Final = 1

#: Имя события ежедневной `integrity-check`. Второй носитель того же имени, что у процесса
#: `jobs` (`apps/jobs/integrity.py::CHECK_ACTION`): процессы не импортируют друг друга
#: (`tests/contract/test_repo_layout.py`, §02 §2.1), поэтому совпадение держит контракт
#: `test_web_journal_page_contract.py`, а не общий импорт.
INTEGRITY_CHAIN_ACTION: Final = "integrity.audit_chain"

#: Закрытый перечень позиций пункта 7, у которых нет носителя значения. Текст называет причину и
#: задачу, которая её снимет; он обязан оставаться правдой: раздел не имеет права выглядеть
#: готовым наполовину, но и обещать «будет завтра» не должен.
NOT_IMPLEMENTED: Final[tuple[tuple[str, str], ...]] = (
    (
        "IP-allowlist",
        "нет носителя значения: отношение адресов и механизм проверки заводит `T-110`; "
        "пока их нет, показывать нечего, а форма ввода выдала бы видимость управляющего органа.",
    ),
    (
        "Глобальный kill-switch (§6.3) с формой причины",
        "нет ни отношения состояния, ни исполнителя в процессе: остановку контура описывает "
        "`T-110`, а событие `risk.kill_switch_changed` из реестра §8.7 производителя не имеет.",
    ),
    (
        "Состояние egress-политики",
        "состояния нет в схеме и в процессе: исходный канал Telegram держит узел B, его "
        "доводка и состояние — остаток `T-714`.",
    ),
    (
        "Проверка целостности аудита — запуск кнопкой",
        "запуск — мутация: своё окно частоты (§10.1, `ADR-007`), подтверждение с причиной (§9.1) "
        "и своё событие журнала. Объём не взят и требует решения заказчика; показан только "
        "результат ежедневной задачи `integrity-check` (`ADR-026`).",
    ),
)

# ─── тексты отказа фильтра (значение + объяснение, §9.4) ─────────────────────────────────────

REJECT_DATE_FORM: Final = (
    "Период принят бы был в форме ГГГГ-ММ-ДД по часам отображения (МСК). Значение разобрано "
    "неверно, поэтому таблица не показана: показать список с другим периодом означало бы "
    "подставить администратору окно, которого он не просил."
)
REJECT_PERIOD_ORDER: Final = (
    "Начало периода позже его конца. Таблица не показана: переворачивать интервал молча — значит "
    "показать не тот набор строк, который назван в подписи таблицы."
)
REJECT_PERIOD_LONG: Final = (
    f"Интервал больше {JOURNAL_MAX_INTERVAL_DAYS} дней. Таблица не показана: у фильтра по "
    "действию индекса нет, и широкий интервал читал бы весь журнал при каждом обращении. "
    "Сузьте период — разбор за весь период делает внепроцессная команда `make audit-verify`."
)
REJECT_ACTION: Final = (
    "Название события вне закрытого перечня §8.7. Список действий на этой странице построен "
    "тем же реестром, которым пишется журнал (`AUDIT_ACTIONS`), и имя вне него не имеет "
    "производителя: фильтр отклонён, а не проигнорирован."
)
REJECT_ACTOR: Final = (
    "Учётной записи с таким именем нет. Фильтр по актору принимается только по имени "
    "существующей учётной записи: пустой список по выдуманному имени неотличим от «такая "
    "запись ничего не делала», а это ровно тот вопрос, ради которого журнал и читают."
)
REJECT_REPEATED: Final = (
    "Один и тот же параметр периода, действия или актора задан в адресе несколько раз. "
    "Фильтр отклонён, а не сведён к первому или последнему значению: при двух разных "
    "значениях любой выбор был бы набором, которого администратор не просил, а «фильтр "
    "повторяется» — единственная причина, которую нельзя починить правкой значения. Внизу "
    "показаны первые вхождения спорных параметров."
)

#: Постоянная шапка раздела: что здесь есть и чего здесь нет. Одна строка, которая называет
#: половину пункта, иначе раздел читается как исполненный п. 7 целиком.
SECTION_NOTE: Final = (
    "Раздел показывает журнал аудита (TZ §9.3 п. 7): перечень строк `audit_log` с фильтрами по "
    "действию, актору и периоду и выгрузку того же набора. Остальные позиции пункта перечислены "
    "ниже словами «нет» с основанием — раздел не имеет права выглядеть готовым наполовину."
)

#: Подпись таблицы, которая называет границы: порядок, потолок строк и признак усечения читаются
#: из подписи, а не угадываются по числу строк (§9.4).
TABLE_CAPTION: Final = (
    "Строки журнала аудита за выбранный период — свежие сверху, по убыванию `id`. Порядок задаёт "
    "`id`, а не момент: моменты двух процессов могут прийти вразнобой (`ADR-025` п. 3)."
)

#: Подпись второй таблицы раздела — строки ежедневной проверки. Она обязана различаться с
#: подписью перечня словами, а не порядком таблиц: проба читает клетку из конкретной таблицы, и
#: «первая таблица — журнал» перестало бы быть правдой после любой правки разметки (`ADR-048` п. 6).
INTEGRITY_CAPTION: Final = (
    "Строка ежедневной проверки за тот же период: её исполняет задача процесса `jobs`, "
    "а не эта страница."
)

#: Пояснение под таблицей про пустую клетку субъекта: `actor IS NULL` — различие «никого» и
#: «неизвестно» (`ADR-025` п. 2), и читать его как «не установили» нельзя.
SUBJECT_NOTE: Final = (
    "Пустой субъект — событие без учётной записи: отказ до аутентификации, неудачный вход по "
    "несуществующему логину, строка ежедневной задачи. Это «никого», а не «неизвестно»."
)

#: Пояснение про `details`: значения печатаются, ключи из политики записи — нет.
DETAILS_NOTE: Final = (
    "Детали — содержимое колонки `details`: коды причин, идентификаторы объектов и целые "
    "счётчики. Ключ, похожий на значение секрета, не печатается ни здесь, ни в выгрузке — тем "
    "же правилом, которым его отклоняет запись журнала."
)

#: Пояснение про то, чего в таблице нет: материал цепочки.
CHAIN_NOTE: Final = (
    "Хэши цепочки (`hash`, `hash_prev`) на странице и в выгрузке не печатаются: это материал "
    "разбора, а не сведения администратора. Номер строки в первой колонке — то, что передают "
    "тому, кто запускает `make audit-verify`."
)

EMPTY_NOTE: Final = (
    "В выбранном периоде нет строк, подходящих под фильтр. Это не «журнал пустой»: пустой "
    "отбор по фильтру неотличим от отсутствия событий только при названном периоде — он "
    "напечатан в подписи таблицы."
)

INTEGRITY_TITLE: Final = "Последняя проверка целостности журнала за этот период"
INTEGRITY_SECTION_NOTE: Final = (
    "Строку `integrity.audit_chain` пишет ежедневная задача `integrity-check` процесса `jobs` "
    "(`ADR-026`), а не эта страница: раздел только перечитывает уже написанный результат. "
    "Запустить проверку отсюда нельзя — это мутация со своим окном частоты (§10.1, `ADR-007`) "
    "и своим событием журнала, и такой объём требует решения заказчика."
)
INTEGRITY_MISSING_NOTE: Final = (
    "За выбранный период строк проверки нет. Это не значит, что проверка не запускалась вовсе: "
    "период ограничен, а задача пишет строку раз в сутки. Граница периода названа в подписи "
    "таблицы выше; проверка запускается вне консоли (`TZ` §12.2, `ADR-026`)."
)

#: Подписи колонок таблицы — человеческие слова; машинные имена тех же колонок держит
#: `CSV_COLUMNS`. Соответствие проверяет контракт: подписи обязаны различать «субъект» и
#: «объект», потому что одна подпись «связанный объект» под одной клеткой прятала бы и причину
#: отказа, и объект учётной записи.
JOURNAL_CELL_HEADERS: Final[tuple[str, ...]] = (
    "Момент",
    "Событие",
    "Субъект",
    "Объект",
    "Детали",
    "Адрес",
    "Запрос",
)

#: Имя первой колонки — номер строки журнала.
JOURNAL_ID_HEADER: Final = "Строка"

#: Подписи колонок выгрузки — имена колонок схемы §4.1, а не перевод: выгрузку читают не глазами,
#: а инструментом, и имя колонки обязано совпадать с именем колонки таблицы и с материалом хэша.
#: `actor_login` — единственная колонка не из `audit_log`: её даёт `outerjoin` по `users`, и
#: названа она своим именем, а не подстановкой в `actor`.
CSV_COLUMNS: Final[tuple[str, ...]] = (
    "id",
    "at",
    "action",
    "actor",
    "actor_login",
    "entity",
    "entity_id",
    "details",
    "ip",
    "request_id",
)


def _refusal_text(reason: str, values: tuple[tuple[str, str], ...]) -> str:
    """Текст отказа фильтра: причина и названные значения.

    Эхо введённого значения обязательно. Голословное «фильтр отклонён» без значения означало
    бы, что страница потеряла то, что набрал человек, и ему пришлось бы угадывать, какой из
    четырёх параметров ей не понравился. Значение печатается как есть и экранируется
    шаблонизатором: страница не пытается его «починить» и не подставляет вместо него
    допустимое — иначе список выглядел бы отфильтрованным по чужому условию.

    Пустые значения в перечисление не попадают намеренно: пустой параметр — это «фильтр не
    задан», а не отклонённое значение, и предъявлять человеку пустоту в кавычках значило бы
    претензию за то, чего он не вводил.
    """
    parts = [f"{name} = «{value}»" for name, value in values if value]
    if not parts:
        return reason
    return f"{reason} Отклонённые значения фильтра: {'; '.join(parts)}."


CSV_MEDIA_TYPE: Final = "text/csv; charset=utf-8"
CSV_DELIMITER: Final = ","
CSV_LINE: Final = "\r\n"
CSV_QUOTE: Final = '"'
CSV_GUARD: Final = "'"

#: Первая строка текста при отказе выгрузки. Отказ — не CSV-файл, а `400` текстом: файл с
#: половинчатым набором строк и без объяснения неотличим от полной выгрузки, и человек открыл
#: бы его как «всё, что было».
#:
#: В самом файле такой строки нет ни при каком исходе: набор колонок задан закрытым
#: `CSV_COLUMNS`, а строка-комментарий в CSV была бы строкой-призраком, которую читатель
#: таблиц принял бы за данные.
CSV_REFUSAL_NOTE: Final = (
    "Раздел «Безопасность»: CSV-выгрузка журнала — тот же набор строк и тот же потолок."
)

#: Начала значений, которые редактор таблиц превратил бы в формулу. Журнал заполняет приложение,
#: но `entity_id` и значения `details` приходят из значений, которые контролирует человек
#: (логин, адрес счётчика), поэтому правило одно и без исключений.
CSV_FORMULA_LEADERS: Final[tuple[str, ...]] = ("=", "+", "-", "@", "\t", "\r")

#: Что печатается вместо значения под запрещённым ключом и вместо вложенного значения.
DETAILS_WITHHELD: Final = "скрыто политикой"
DETAILS_NESTED: Final = "структура"

#: Разделитель пар в текстовом виде `details` на странице и в выгрузке — один на обоих ответах.
DETAILS_SEPARATOR: Final = "; "

#: Подсказка под формой фильтра: числа, которые администратор обязан видеть до запроса.
FILTER_HINT: Final = (
    f"Период — календарные дни по часам отображения (МСК), форма ГГГГ-ММ-ДД. Если период не "
    f"задан, берётся {JOURNAL_DEFAULT_DAYS} дней до сегодня; наибольший интервал — "
    f"{JOURNAL_MAX_INTERVAL_DAYS} дней. Показ не больше {JOURNAL_PAGE_ROWS} строк: если их "
    "ровно столько, в периоде может быть больше — сузьте период, а полный разбор делает "
    "`make audit-verify`."
)


@dataclass(frozen=True)
class JournalFilter:
    """Принятый фильтр: то, чем реально ограничен запрос.

    Значения уже разобраны и приведены: `since`/`until` — границы периода в UTC по календарным
    дням МСК (`until` — начало следующего дня после последнего, интервал полуоткрытый),
    `action` — имя из закрытого реестра или `None`, `actor_id` — идентификатор существующей
    учётной записи или `None`. Строки `from_value`/`to_value` держатся рядом: форма обязана
    показать те же дни, которыми ограничен список, а не «то, что осталось в адресе».
    """

    action: str | None
    actor_login: str | None
    actor_id: UUID | None
    since: datetime
    until: datetime
    from_value: str
    to_value: str


@dataclass(frozen=True)
class RequestedValues:
    """Значения формы, как их предъявил администратор — для echo при отказе фильтра.

    Отказ обязан показать введённое, иначе «фильтр не принят» означает ещё и «ваши значения
    потерялись» (§9.4: состояние объясняется, а не показывается).
    """

    action: str
    actor: str
    from_value: str
    to_value: str


# ─── разбор фильтра: один на страницу и на выгрузку, до обращения к базе ─────────────────────


def _parse_day(raw: str) -> date | None:
    """Календарный день в форме ГГГГ-ММ-ДД; иначе `None`.

    `date.fromisoformat` с 3.11 принимает и сжатую форму (`20261204`), и смещения: у фильтра
    должна быть одна форма, та же, что названа в подсказке и что поставляет `<input type=date>`.
    Отдельная проверка длины держит это как правило, а не как случайность версии библиотеки.
    """
    if len(raw) != len("2026-01-02") or raw[4] != "-" or raw[7] != "-":
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def _day_start(day: date) -> datetime:
    """Начало календарного дня по часам отображения — в UTC.

    Границы периода разбираются по тем же часам, которыми страница подписывает моменты
    (`human_moment`, §9.1): интервал в UTC-днях спрятал бы строки, показанные «тем же числом»,
    и администратор получил бы разные наборы при одном и том же значении поля.
    """
    return to_utc(datetime(day.year, day.month, day.day, tzinfo=MSK_TZ))


def _period_of(
    from_raw: str, to_raw: str, *, now: datetime
) -> tuple[tuple[datetime, datetime, str, str] | None, str]:
    """Границы периода: `(since, until, from_value, to_value)` или причина отказа.

    Правая граница — начало дня после последнего, интервал полуоткрытый (`since <= at < until`):
    при закрытой границе строка, стоящая ровно в полуночи, попала бы в два соседних окна, и
    «передвинул период на день» перестало бы означать «сдвинул набор». У чтения разбора
    (`read_audit_journal`) границы закрытые — там интервал задают идентификаторами строк при
    разборе копии дампа, и расхождение названо в `ADR-048` п. 3.
    """
    today = to_msk(now).date()
    to_value = to_raw or today.isoformat()
    to_day = today if not to_raw else _parse_day(to_raw)
    if to_day is None:
        return None, REJECT_DATE_FORM
    from_value = from_raw or (to_day - timedelta(days=JOURNAL_DEFAULT_DAYS - 1)).isoformat()
    from_day = to_day if not from_raw else _parse_day(from_raw)
    if from_day is None:
        return None, REJECT_DATE_FORM
    if from_day > to_day:
        return None, REJECT_PERIOD_ORDER
    if (to_day - from_day).days + 1 > JOURNAL_MAX_INTERVAL_DAYS:
        return None, REJECT_PERIOD_LONG
    since = _day_start(from_day)
    until = _day_start(to_day + timedelta(days=1))
    return (since, until, from_value, to_value), ""


def _single_param(request: Request, name: str) -> tuple[str, str]:
    """Значение параметра адреса: одно, либо причина отказа.

    Разбор идёт по сырой строке запроса (`request.url.query`), а не по телу: форма фильтров —
    `GET`, и парсер тела (`python-multipart`) у раздела появляться не должен — он бы принял
    значения из тела, где им не место (`ADR-008`: токен и тело нужны мутирующим методам).

    Повторный параметр — отказ, а не «взяли первый» и не «взяли последний»: при двух разных
    значениях любой из наборов был бы набором, которого не просили, а молчаливый выбор сделал бы адрес-ссылку («перешлю ссылку на период») источником расхождения. Отсутствие параметра и
    пустое значение здесь совпадают намеренно: оба означают «фильтр не задан», и дефолт у него
    один (подсказка под формой называет числа).
    """
    values = [
        value for key, value in parse_qsl(request.url.query, keep_blank_values=True) if key == name
    ]
    if len(values) > 1:
        # Значения возвращаются склейкой, чтобы отказ мог их перечислить: «параметр повторён»
        # без названных значений не сказал бы, какое из двух страница сочла лишним.
        return " \u00b7 ".join(values), REJECT_REPEATED
    return (values[0] if values else ""), ""


def _presented(raw: Mapping[str, str]) -> RequestedValues:
    """Значения формы из разобранных параметров — теми же именами, что видит человек."""
    return RequestedValues(
        action=raw[QUERY_ACTION],
        actor=raw[QUERY_ACTOR],
        from_value=raw[QUERY_FROM],
        to_value=raw[QUERY_TO],
    )


def _filters_of(
    request: Request, store: Store, *, now: datetime
) -> tuple[JournalFilter | None, RequestedValues, str]:
    """Разобрать фильтр запроса. Причина непустая — фильтр не принят, к базе идти нельзя.

    Порядок проверки фиксирован: сначала период (он ограничивает стоимость), потом действие
    (закрытый реестр), потом актор (он стоит одного обращения к таблице учётных записей).
    Другой порядок отвечал бы на заведомо неверный запрос обращением к базе.
    """
    raw: dict[str, str] = dict.fromkeys(QUERY_PARAMS, "")
    for name in QUERY_PARAMS:
        value, reason = _single_param(request, name)
        # При отказе в `raw` уже лежат разобранные значения и первое вхождение спорного
        # параметра: отказ обязан показать то, что администратор действительно ввёл.
        raw[name] = value
        if reason:
            return None, _presented(raw), _refusal_text(reason, ((name, value),))
    presented = _presented(raw)

    period, reason = _period_of(raw[QUERY_FROM], raw[QUERY_TO], now=now)
    if period is None:
        return (
            None,
            presented,
            _refusal_text(reason, ((QUERY_FROM, raw[QUERY_FROM]), (QUERY_TO, raw[QUERY_TO]))),
        )

    action: str | None = raw[QUERY_ACTION] or None
    if action is not None and action not in AUDIT_ACTIONS:
        return None, presented, _refusal_text(REJECT_ACTION, ((QUERY_ACTION, raw[QUERY_ACTION]),))

    actor_login = raw[QUERY_ACTOR] or None
    actor_id: UUID | None = None
    if actor_login is not None:
        account = store.user_by_login(actor_login)
        if account is None:
            return (
                None,
                presented,
                _refusal_text(REJECT_ACTOR, ((QUERY_ACTOR, raw[QUERY_ACTOR]),)),
            )
        actor_id = account.id

    since, until, from_value, to_value = period
    return (
        JournalFilter(
            action=action,
            actor_login=actor_login,
            actor_id=actor_id,
            since=since,
            until=until,
            from_value=from_value,
            to_value=to_value,
        ),
        presented,
        "",
    )


# ─── одно чтение на страницу, на выгрузку и на блок проверки ────────────────────────────────


def journal_rows_of(store: Store, filters: JournalFilter) -> tuple[tuple[JournalRow, ...], bool]:
    """Строки выборки и признак усечения. Один вызов репозитория на оба ответа раздела.

    Читается на одну строку больше потолка, чтобы отличить «строк ровно `JOURNAL_PAGE_ROWS`» от
    «в периоде их больше». Второй `COUNT` для того же вопроса дал бы два ответа о одном наборе;
    третий ответ — «не знаем» — был бы неправдой там, где мы знать можем.
    """
    fetched = store.audit_journal_page(
        since=filters.since,
        until=filters.until,
        action=filters.action,
        actor=filters.actor_id,
        limit=JOURNAL_PAGE_ROWS + TRUNCATION_PROBE_ROWS,
    )
    truncated = len(fetched) > JOURNAL_PAGE_ROWS
    return fetched[:JOURNAL_PAGE_ROWS], truncated


def last_integrity_row(store: Store, filters: JournalFilter) -> JournalRow | None:
    """Последняя строка ежедневной проверки целостности за **тот же** период.

    То же чтение, что у таблицы (`Store.audit_journal_page`), только с фильтром по действию
    `integrity.audit_chain` и потолком в одну строку. Период общий намеренно: блок обязан
    отвечать на вопрос об окне, названном в подписи таблицы, а не о «вообще когда-нибудь».
    Второе обращение к журналу — осознанная цена страницы (всего два обращения, `ADR-048` п. 3).
    """
    rows = store.audit_journal_page(
        since=filters.since,
        until=filters.until,
        action=INTEGRITY_CHAIN_ACTION,
        actor=None,
        limit=JOURNAL_INTEGRITY_ROWS,
    )
    return rows[0] if rows else None


# ─── вывод: одна сборка значений на страницу и на выгрузку ──────────────────────────────────


def _value_text(value: object) -> str:
    """Скалярное значение `details` как текст.

    `None` — знак пустоты, а не пустая клетка (§9.4); логическое значение — слово, а не `True`/`False`,
    потому что машинное представление домена на страницу не печатается (`ADR-046` п. 1 того же
    образца). Числа печатаются как числа; политика значений записи отклоняет нецелые, но
    `jsonb`, вставленный в обход приложения, такой вернуть может — и печатать его всё равно
    надо, иначе находка разбора исчезнет из вывода.
    """
    if value is None:
        return NO_DATA_LABEL
    if isinstance(value, bool):
        return "да" if value else "нет"
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, str):
        return value
    return DETAILS_NESTED


def _details_pairs(details: Mapping[str, object] | None) -> list[tuple[str, str]]:
    """Пары `ключ=значение` из `details` в порядке, который не зависит от порядка колонок `jsonb`.

    Ключи сортируются: `jsonb` хранит их не в порядке вставки, и одна и та же строка журнала
    печаталась бы по-разному после `VACUUM` или после переноса дампа — проба на фиксированный
    текст при этом краснела бы без дефекта.

    Запрещённый ключ не исчезает из вывода молча: вместо значения стоит `DETAILS_WITHHELD`.
    Молчаливое исчезновение пары выглядело бы как «в строке этого не было», а строка, вставленная
    в обход приложения, — ровно то, ради чего журнал и разбирают (`ADR-025` п. 7).
    """
    if not details:
        return []
    pairs: list[tuple[str, str]] = []
    for key in sorted(details):
        if is_denied_detail_key(key):
            pairs.append((key, DETAILS_WITHHELD))
            continue
        pairs.append((key, _value_text(details[key])))
    return pairs


def details_text(details: Mapping[str, object] | None, *, empty: str) -> str:
    """`details` одним текстом: на странице — со знаком пустоты, в выгрузке — пустой строкой.

    Один обход и одна склейка на оба ответа: две сборки разъехались бы при первой правке, и
    «выгрузка того же набора» перестала бы означать «тех же значений».
    """
    pairs = _details_pairs(details)
    if not pairs:
        return empty
    return DETAILS_SEPARATOR.join(f"{key}={value}" for key, value in pairs)


def _subject_text(row: JournalRow) -> str:
    """Субъект строки: имя учётной записи, знак пустоты или идентификатор.

    Имя, а не `uuid`: журнал читают человек и разбор, и `uuid` не отвечает на вопрос «кто».
    `actor_login` при этом даёт `outerjoin`: у строки без субъекта его нет, и клетка остаётся
    знаком пустоты (`SUBJECT_NOTE` объясняет, что это «никого»). Идентификатор печатается только
    в редком случае — субъект есть, а имени нет; так клетка не выглядит пустой при данных,
    которые страница видеть должна.
    """
    if row.actor_login:
        return row.actor_login
    if row.actor is None:
        return NO_DATA_LABEL
    return str(row.actor)


def _entity_text(row: JournalRow) -> str:
    """Пара `entity`/`entity_id` (§4.1): тип объекта и его идентификатор одной клеткой."""
    if row.entity is None and row.entity_id is None:
        return NO_DATA_LABEL
    if row.entity_id is None:
        return row.entity or NO_DATA_LABEL
    return f"{row.entity or NO_DATA_LABEL} · {row.entity_id}"


def journal_cells(row: JournalRow) -> tuple[str, ...]:
    """Клетки строки таблицы — ровно в порядке `JOURNAL_CELL_HEADERS`.

    Номер строки (`id`) — первая колонка отдельной клеткой `th scope="row"` в разметке, поэтому
    в наборе его нет: две колонки с одним числом было бы два разных чтения одного факта.
    """
    return (
        human_moment(row.at),
        row.action,
        _subject_text(row),
        _entity_text(row),
        details_text(row.details, empty=NO_DATA_LABEL),
        row.ip or NO_DATA_LABEL,
        NO_DATA_LABEL if row.request_id is None else str(row.request_id),
    )


def csv_cells(row: JournalRow) -> tuple[str, ...]:
    """Значения строки выгрузки — ровно в порядке `CSV_COLUMNS`.

    `at` — канонический текст момента тем же форматом, что входит в материал хэша
    (`canonical_at`, §4.1): выгрузка, у которой момент записан другой строкой, не сходилась бы
    с выводом `make audit-verify` на той же строке. Страница показывает то же время подписанным
    по часам отображения (§9.1) — два формата одного момента названы в `ADR-048` п. 5.

    `actor` и `actor_login` — две колонки, а не одна: различие «никого» и «неизвестно» (`ADR-025`
    п. 2) в одну клетку не умещается, а инструмент разбора читает идентификатор.
    """
    return (
        str(row.id),
        canonical_at(row.at),
        row.action,
        "" if row.actor is None else str(row.actor),
        row.actor_login or "",
        row.entity or "",
        row.entity_id or "",
        details_text(row.details, empty=""),
        row.ip or "",
        "" if row.request_id is None else str(row.request_id),
    )


def _csv_cell(value: str) -> str:
    """Ячейка CSV: кавычки всегда, кавычка внутри — удвоением, формула — с предохранителем.

    Экранирование `"` только по RFC 4180 (удвоение), без обратных слешей: второй способ
    редакторы таблиц читают по-разному. Кавычки ставятся каждой ячейке, а не «только
    проблемным»: правило одно, и пробовать его наполовину нельзя.

    `CSV_GUARD` — начало ячейки, которую редактор таблиц исполнил бы как формулу (`=…`, `+…`,
    `-…`, `@…`). Значения журнала порождает приложение, но `entity_id` и значения `details`
    приходят из того, что контролирует человек (введённый логин, адрес счётчика), и выгрузку
    открывают именно в редакторе.
    """
    guarded = CSV_GUARD + value if value.startswith(CSV_FORMULA_LEADERS) else value
    return CSV_QUOTE + guarded.replace(CSV_QUOTE, CSV_QUOTE * 2) + CSV_QUOTE


def csv_text(header: tuple[str, ...], rows: tuple[tuple[str, ...], ...]) -> str:
    """Разметка файла: строка заголовка и строки данных, разделитель — `CRLF` (RFC 4180).

    Строк комментария в файле нет: набор строк описывает страница, и тот же текст в комментарии
    сделал бы формат не CSV-ным ради строки, которую парсер обязан пропустить. Признак
    усечения — ровно число строк данных: оно равно потолку, когда строк было больше
    (`ADR-048` п. 6).
    """
    lines = [CSV_DELIMITER.join(_csv_cell(cell) for cell in header)]
    lines.extend(CSV_DELIMITER.join(_csv_cell(cell) for cell in row) for row in rows)
    return CSV_LINE.join(lines) + CSV_LINE


def _export_url(filters: JournalFilter) -> str:
    """Адрес выгрузки, собранный из **принятых** значений фильтра.

    Адрес не копируется из строки запроса: иначе непройденное значение (или лишняя пара `&`),
    которое администратор ввёл в поле, переехало бы в ссылку как параметр, и страница
    самостоятельно добавила бы себе фильтр.
    """
    params: dict[str, str] = {QUERY_FROM: filters.from_value, QUERY_TO: filters.to_value}
    if filters.action is not None:
        params[QUERY_ACTION] = filters.action
    if filters.actor_login is not None:
        params[QUERY_ACTOR] = filters.actor_login
    return f"{ADMIN_JOURNAL_EXPORT_PATH}?{urlencode(params)}"


def _period_caption(filters: JournalFilter) -> str:
    """Период, которым ограничен набор, — подписью под таблицей, а не догадкой."""
    return (
        f"Период: {filters.from_value} по {filters.to_value} включительно, часы — МСК "
        f"(граница интервала полуоткрытая)."
    )


def _filter_summary(filters: JournalFilter) -> str:
    """Какие фильтры реально действуют — теми же словами, что названы в отказе."""
    parts = [_period_caption(filters)]
    parts.append("Действие: любое" if filters.action is None else f"Действие: {filters.action}")
    parts.append("Актор: любой" if filters.actor_login is None else f"Актор: {filters.actor_login}")
    return ". ".join(parts) + "."


# ─── ответы ──────────────────────────────────────────────────────────────────────────────────


def _render(
    request: Request,
    principal: Principal,
    filters: JournalFilter | None,
    presented: RequestedValues,
    detail: str,
    rows: tuple[JournalRow, ...],
    truncated: bool,
    integrity: JournalRow | None,
    *,
    status_code: int,
) -> HTMLResponse:
    """Одна разметка на обычный ответ и на отказ фильтра.

    Второй страницы раздела не будет: отказ фильтра обязан показать форму с введёнными
    значениями и объяснение, а не «пустой раздел». Таблица при отказе не показывается вовсе —
    набор по непринятому фильтру был бы неправдой (§9.4).
    """
    context = {
        "page_title": "Безопасность: журнал аудита",
        "section_note": SECTION_NOTE,
        "detail": detail,
        "filters_shown": _filter_summary(filters) if filters is not None else "",
        "table_caption": TABLE_CAPTION,
        "subject_note": SUBJECT_NOTE,
        "details_note": DETAILS_NOTE,
        "chain_note": CHAIN_NOTE,
        "empty_note": EMPTY_NOTE,
        "truncated_note": (
            f"Список усечён: в выбранном периоде больше {JOURNAL_PAGE_ROWS} подходящих строк, "
            f"показаны последние {JOURNAL_PAGE_ROWS}. Сузьте период; полный набор читает "
            "`make audit-verify`."
            if truncated
            else ""
        ),
        "rows": [{"row_id": str(row.id), "cells": journal_cells(row)} for row in rows],
        "id_header": JOURNAL_ID_HEADER,
        "cell_headers": JOURNAL_CELL_HEADERS,
        "filter_form_url": ADMIN_SECURITY_PATH,
        "export_url": _export_url(filters) if filters is not None else ADMIN_JOURNAL_EXPORT_PATH,
        "action_options": ACTION_CHOICES,
        "action_value": presented.action,
        "actor_value": presented.actor,
        "from_value": filters.from_value if filters is not None else presented.from_value,
        "to_value": filters.to_value if filters is not None else presented.to_value,
        "filter_hint": FILTER_HINT,
        "limits_note": (
            f"Потолок показа — {JOURNAL_PAGE_ROWS} строк, период по умолчанию — "
            f"{JOURNAL_DEFAULT_DAYS} дней, наибольший — {JOURNAL_MAX_INTERVAL_DAYS} дней."
        ),
        "integrity_title": INTEGRITY_TITLE,
        "integrity_note": INTEGRITY_SECTION_NOTE,
        "integrity_caption": INTEGRITY_CAPTION,
        "integrity_missing_note": INTEGRITY_MISSING_NOTE,
        "integrity_row": (
            {"row_id": str(integrity.id), "cells": journal_cells(integrity)}
            if integrity is not None
            else None
        ),
        "not_implemented": NOT_IMPLEMENTED,
        "field_action": QUERY_ACTION,
        "field_actor": QUERY_ACTOR,
        "field_from": QUERY_FROM,
        "field_to": QUERY_TO,
    } | csrf_context(principal)
    response: HTMLResponse = request.app.state.templates.TemplateResponse(
        request, "admin_security.html", context, status_code=status_code
    )
    return response


@router.get(ADMIN_SECURITY_PATH, response_class=HTMLResponse)
def security_page(
    request: Request,
    principal: AdminSession,
    store: StoreDep,
) -> HTMLResponse:
    """Перечень журнала аудита с фильтрами — только чтение (`GET`, форм на мутации нет).

    Разбор фильтра предшествует обращению к базе: при непринятом значении запрос к журналу не
    исполняется вовсе, а страница отвечает `400` той же разметкой с объяснением.
    """
    filters, presented, detail = _filters_of(request, store, now=utc_now())
    if filters is None:
        return _render(
            request,
            principal,
            None,
            presented,
            detail,
            (),
            False,
            None,
            status_code=400,
        )
    rows, truncated = journal_rows_of(store, filters)
    integrity = last_integrity_row(store, filters)
    return _render(
        request,
        principal,
        filters,
        presented,
        "",
        rows,
        truncated,
        integrity,
        status_code=200,
    )


@router.get(ADMIN_JOURNAL_EXPORT_PATH)
def journal_export(
    request: Request,
    # Ярус допуска держится параметром, а не телом функции: `ADR-010` требует явный ярус на
    # каждом маршруте, а FastAPI разбирает зависимость по аннотации, поэтому имя с подчёркиванием
    # означает лишь «значение здесь не читается» — контроль не ослаблен.
    _principal: AdminSession,
    store: StoreDep,
) -> Response:
    """Выгрузка того же набора строк, что показывает таблица (§9.3 п. 7).

    Тот же разбор фильтра, то же чтение и тот же потолок: отдельный адрес меняет только
    представление. Отказ фильтра здесь — `400` текстом без тела данных: выгрузка с половинчатым
    набором и без объяснения неотличима от полной.
    """
    filters, _presented, detail = _filters_of(request, store, now=utc_now())
    if filters is None:
        return Response(
            content=f"{detail}\n{CSV_REFUSAL_NOTE}",
            media_type="text/plain; charset=utf-8",
            status_code=400,
        )
    rows, _truncated = journal_rows_of(store, filters)
    body = csv_text(CSV_COLUMNS, tuple(csv_cells(row) for row in rows))
    filename = f"audit-journal-{filters.from_value}_{filters.to_value}.csv"
    return Response(
        content=body,
        media_type=CSV_MEDIA_TYPE,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
