"""Раздел «Инструменты» — набор наблюдения учётной записи (`TZ` §9.3 п. 18, срез `T-208` `R2`).

Пункт §9.3 требует от раздела две вещи: список инструментов, за которыми наблюдает учётная
запись, и строки полей, для которых значения нет — «нет данных» с объяснением, а не пустая
клетка и не правдоподобная заглушка. Список держит носитель строк `ADR-132`
(`packages/storage/watchlist_store.py`), и этот модуль обращается к нему только глаголами
носителя через `apps/web/store.py`: своего `SELECT` здесь нет, как и у остальных разделов
(приём `ADR-048` п. 2 — у веб-слоя не появляется вторая выборка, расходящаяся с носителем).

**Границы раздела.** Пункт §9.3 перечисляет для инструмента и его полевые данные честные «нет»:
свечи, торговый статус и расписание, спред, лента отказов. У каждой позиции здесь стоит строка
с основанием, потому что молчаливое отсутствие колонки хуже названного «нет»: читатель раздела
не должен отличать «мы не показали» от «значения не существует». Основания перечислены
закрытым списком `NOT_IMPLEMENTED` ниже, и каждая ссылка в них — принятый ADR или открытая
позиция, а не обещание действия:

* свечи — носитель строк и партиции заведены (`ADR-098`, окно партиций исполнено 2026-12-20),
  range-загрузчик — слой `ADR-109`, но ряды наполняет цикл загрузки, которому нужен источник
  данных: клиента брокера нет (`ADR-054`, `OQ-7` открыт), возраст рядов и бюджет — `T-207`;
* торговый статус и расписание — домены §3.4/§3.6 знает слой каталога (`ADR-100`), а носителя
  значения у них нет (слот ревизии под `trading_schedules`/`instrument_trading_status` не
  занимался), производителя переходов нет без клиента брокера;
* спред — значение карточки каталога, а `TZ` §3.5 требует `first_price`, чего слой каталога не
  моделирует (таблица расхождений `ADR-100` п. 8);
* лента отказов — поток отказов порождает клиент брокера (`ADR-054`), а журнал §8.7 лентой
  отказов не является: нового имени в закрытый реестр `AUDIT_ACTIONS` этот срез не заводил.

**Формы.** Раздел читает (`GET`, охрана `ConsoleSession` — полный живой сеанс, любая из трёх
ролей: §9.3 п. 18 — личное наблюдение, а не административный раздел) и меняет (`POST` внесения
и снятия — цепочка `ConsoleMutation`: токен формы `ADR-008`, лимит частоты мутаций §8.3, шаг
`'full'` §8.2, роль §1.1; ярус допуска — `CONSOLE_TIER`, не `TIER_ADMIN`). Хозяина ряда решают
носители: глаголы `add_watchlist_entry`/`remove_watchlist_entry` принимают пару
`(user_id, uid)` и не имеют параметра «чей ряд», поэтому чужой ряд в этом пути unreachable —
границу держит и живая половина носителя (`ADR-132`).

Исходы мутаций — вердикты и слова отказа носителя, переведённые в закрытые отметки адреса
(приёмы `ADR-116` п. 5 и `ADR-130` п. 6): ответ всегда `303`, проза исключения браузеру не
показывается (`ADR-019`), чужое или повторное имя отметки сворачивается в `watch_unparsed`.

Оформление решений среза —
`docs/adr/ADR-133-market-page-watchlist-list-add-remove-forms-honest-no-data-gate.md`.
"""

from __future__ import annotations

from typing import Final

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from apps.web.forms import form_fields
from apps.web.routes.sessions import ConsoleMutation, ConsoleSession
from apps.web.security.csrf import CSRF_FORM_FIELD, csrf_context
from apps.web.security.sessions import Principal, StoreDep
from apps.web.store import WATCHLIST_REFUSAL_UNNAMED, Store, WatchlistOutcome, WatchlistPage
from apps.web.ui_labels import (
    NO_DATA_LABEL,
    WATCH_STATE_EMPTY,
    WATCH_STATE_READ,
    WATCH_STATE_UNREAD,
    human_moment,
    watch_state_css_class,
    watch_state_hint,
    watch_state_label,
)
from packages.common.clock import utc_now
from packages.storage.watchlist_store import (
    WATCHLIST_ABSENT_PAIR_NO_ROW,
    WATCHLIST_ADDED_NEW_ROW,
    WATCHLIST_ARG_UID_BLANK,
    WATCHLIST_ENTRY_ADDED,
    WATCHLIST_ENTRY_KEPT,
    WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN,
    WATCHLIST_KEPT_SAME_BODY,
    WATCHLIST_REMOVED_EXISTING_ROW,
    WATCHLIST_ROW_ABSENT,
    WATCHLIST_ROW_REMOVED,
)

router = APIRouter()

#: Адрес раздела и адреса двух мутаций. Литералы живут здесь, а не в реестре
#: `security/sessions.py`: матрица допуска `tests/integration/test_web_role_matrix.py` держит
#: эти адреса теми же константами (приём `ADR-116`/`ADR-130`).
MARKET_PATH: Final = "/market"
MARKET_ADD_PATH: Final = f"{MARKET_PATH}/add"
MARKET_REMOVE_PATH: Final = f"{MARKET_PATH}/remove"

#: Имя поля формы внесения. `uid` — брокерский идентификатор инструмента (§4.3), и веб-слой не
#: трогает его значение: пустоту и пробельность называет носитель словом
#: `WATCHLIST_ARG_UID_BLANK`, а не предпроверкой страницы — у страницы нет права решать, что
#: такое «пустой идентификатор» (то же основание, что «веб-слой не решает, что такое повтор»).
FIELD_UID: Final = "uid"

#: Окно перечня на странице. Это число реализации, а не требование ТЗ: порядок, окно и потолок
#: чтения принадлежат носителю (`ADR-132` п. 6, приём `ADR-049` — у страницы нет своей
#: сортировки), а усечение называется числами в обе стороны. Потолок окна носителя
#: (`WATCHLIST_ROWS_LIMIT_MAX`) контракт сверяет равенством окна меньше потолка.
MARKET_ROWS_WINDOW: Final = 50

#: Отметки исхода в адресе после `303`. Коды замкнуты, текст печатается по коду, а не наоборот
#: (приёмы `ADR-116` п. 5, `ADR-130` п. 6): браузер не диктует странице текст, и проза отказа
#: носителя в ответе не появляется ни при каком исходе (`ADR-019`).
NOTE_QUERY: Final = "watch_note"
NOTE_ADDED: Final = "watch_added"
NOTE_KEPT: Final = "watch_kept"
NOTE_KEPT_MOMENT: Final = "watch_kept_moment"
NOTE_REMOVED: Final = "watch_removed"
NOTE_ABSENT: Final = "watch_no_row"
NOTE_UID_BLANK: Final = "watch_uid_blank"
NOTE_REFUSED: Final = "watch_refused"
NOTE_UNNAMED: Final = "watch_refusal_unnamed"
NOTE_UNPARSED: Final = "watch_unparsed"
NOTE_CODES: Final[tuple[str, ...]] = (
    NOTE_ADDED,
    NOTE_KEPT,
    NOTE_KEPT_MOMENT,
    NOTE_REMOVED,
    NOTE_ABSENT,
    NOTE_UID_BLANK,
    NOTE_REFUSED,
    NOTE_UNNAMED,
    NOTE_UNPARSED,
)

NOTE_TEXTS: Final[dict[str, str]] = {
    NOTE_ADDED: "инструмент добавлен в набор наблюдения",
    NOTE_KEPT: "инструмент уже был в наборе: ряд не изменился",
    NOTE_KEPT_MOMENT: "инструмент уже был в наборе: момент добавления не был переписан (§2.7)",
    NOTE_REMOVED: "наблюдение снято",
    NOTE_ABSENT: "снимать нечего: такой пары в наборе нет",
    NOTE_UID_BLANK: "идентификатор инструмента пуст: строка не внесена",
    NOTE_REFUSED: "операция отклонена носителем набора",
    NOTE_UNNAMED: "отказ носителя не переведён: исход назван запасной отметкой",
    NOTE_UNPARSED: "отметка в адресе не распознана: исход операции не печатается",
}

#: Пара «вердикт + причина носителя» → отметка. Ключи — законные пары вердиктов носителя
#: (`WATCHLIST_VERDICTS` × `WATCHLIST_VERDICT_REASONS`, неразрывность пары заперта
#: конструктором самой записи носителя словом `WATCHLIST_WRITE_OUTCOME_FORM`): веб-слой обязан
#: произнести любую законную пару, и свести её к «отказано» означало бы потерять различие
#: «внесён» и «уже было». Неизвестная пара — `NOTE_REFUSED`, а не первая попавшаяся отметка.
VERDICT_REASON_TO_NOTE: Final[dict[tuple[str, str], str]] = {
    (WATCHLIST_ENTRY_ADDED, WATCHLIST_ADDED_NEW_ROW): NOTE_ADDED,
    (WATCHLIST_ENTRY_KEPT, WATCHLIST_KEPT_SAME_BODY): NOTE_KEPT,
    (WATCHLIST_ENTRY_KEPT, WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN): NOTE_KEPT_MOMENT,
    (WATCHLIST_ROW_REMOVED, WATCHLIST_REMOVED_EXISTING_ROW): NOTE_REMOVED,
    (WATCHLIST_ROW_ABSENT, WATCHLIST_ABSENT_PAIR_NO_ROW): NOTE_ABSENT,
}

#: Слово отказа носителя → отметка. Переведено намеренно одно имя: через HTTP достижим только
#: `WATCHLIST_ARG_UID_BLANK` (значение приходит из поля формы), остальные отказы носителя
#: производят другие ветви обращения к слою (`ADR-132` п. 9), и страница называет их запасной
#: отметкой, не угадывая прозу. Неизвестное имя (чужое слово, дефект разбора) — `NOTE_UNNAMED`,
#: а не `NOTE_REFUSED`: различие «носитель отказал» и «мы не поняли отказ» обязано доходить до
#: человека двумя отметками (прецедент `KILL_SWITCH_REFUSAL_UNNAMED`, `ADR-130`).
REFUSAL_TO_NOTE: Final[dict[str, str]] = {WATCHLIST_ARG_UID_BLANK: NOTE_UID_BLANK}

#: Позиции полей §9.3 п. 18 без носителя значения: «нет данных» с основанием. Список закрыт и
#: сверяется контрактом с константами этого модуля; каждое основание называет принятый ADR или
#: открытую позицию и не обещает действие, которого нет (приёмы `ADR-046`/`ADR-047`: общий знак
#: пустоты плюс объяснение, а не заглушка и не обещание).
NOT_IMPLEMENTED: Final[tuple[tuple[str, str], ...]] = (
    (
        "свечи наблюдаемых инструментов",
        NO_DATA_LABEL
        + ": носитель строк свечей и партиции заведены (`ADR-098`, окно партиций исполнено "
        "2026-12-20), range-загрузчик — слой `ADR-109`, но ряды наполняет цикл загрузки, "
        "которому нужен источник данных: клиента брокера нет (`ADR-054`, `OQ-7` открыт), "
        "возраст рядов и бюджет — `T-207`",
    ),
    (
        "торговый статус инструмента",
        NO_DATA_LABEL
        + ": домены состояний §3.4 знает слой каталога (`ADR-100`), а носителя значения нет "
        "(слот ревизии под `instrument_trading_status` не занимался), производителя переходов "
        "нет без клиента брокера (`ADR-054`)",
    ),
    (
        "расписание торгов",
        NO_DATA_LABEL + ": календарь сессий — позиция `trading_schedules` эскиза §4.3, её слот не "
        "занимался, а источник календаря — клиент брокера (`ADR-054`, `OQ-7` открыт)",
    ),
    (
        "спред инструмента",
        NO_DATA_LABEL
        + ": значение из карточки каталога, а `TZ` §3.5 требует `first_price`, чего слой "
        "каталога не моделирует (таблица расхождений `ADR-100` п. 8); источник карточки — "
        "клиент брокера (`ADR-054`)",
    ),
    (
        "лента отказов",
        NO_DATA_LABEL
        + ": поток отказов порождает клиент брокера (`ADR-054`); журнал §8.7 лентой отказов "
        "не является, и нового имени в закрытый реестр `AUDIT_ACTIONS` этот срез не заводил",
    ),
)

#: Подписи колонок перечня задаёт код, а не разметка (приёмы `ADR-048`/`ADR-049`): таблица, у
#: которой подписи колонок написаны в шаблоне, расходится с кодом, который её собирает.
CELL_HEADERS: Final[tuple[str, ...]] = ("Инструмент", "Добавлен", "Действие")

TABLE_CAPTION: Final = (
    "Прочитанный набор: строки отношения `watchlist` (`ADR-132`); порядок и окно задаёт "
    "носитель, разметка ничего не считает"
)

ADD_HINT: Final = (
    "идентификатор — брокерский uid инструмента (§4.3); пустое значение называет отказом "
    "носитель, страница его не угадывает и не правит"
)

SECTION_NOTE: Final = (
    "Набор наблюдения учитывается построчно (`ADR-132`): строку держит пара «учётная запись + "
    "идентификатор», и второй строки той же пары не бывает. Полевым данным инструмента "
    "страница ставит «нет данных» с основанием, а не правдоподобной заглушкой (§9.3 п. 18)."
)

#: Усечение перечня называется числами в обе стороны (приём `ADR-049`), разметка не считает
#: ничего сама: «показаны N из M» собирает код из прочитанного числа и длины окна.
TRUNCATION_HEAD: Final = "показаны первые"
TRUNCATION_TAIL: Final = "строк из"
TRUNCATION_WINDOW: Final = "; окно страницы —"

#: Формы не предлагаются, когда чтение отказало: форма, заведомо ведущая к отказу, выглядела
#: работающим контролем, а человек получил бы отказ только после отправки (приём `ADR-130`:
#: форма рубильника печатается только у прочитанного включённого ряда). Слово отказа названо
#: рядом с этой границей, а не спрятано.
FORMS_ABSENT_NOTE: Final = (
    "Формы внесения и снятия не напечатаны: чтение набора не удалось, и форма вела бы к "
    "заведомому отказу; страница не делает вид, что набор доступен"
)


def _note_from_request(request: Request) -> str:
    """Отметка исхода из адреса — только из закрытого перечня (приём `ADR-130`).

    Текст браузера не печатается никогда: повторный параметр и чужое значение сворачиваются
    в `NOTE_UNPARSED`, остальное — в текст своего кода.
    """
    raw = request.query_params.getlist(NOTE_QUERY)
    if not raw:
        return ""
    value = raw[0] if len(raw) == 1 else ""
    if value in NOTE_TEXTS:
        return NOTE_TEXTS[value]
    return NOTE_TEXTS[NOTE_UNPARSED]


def _market_redirect(note: str) -> RedirectResponse:
    """`303` на страницу раздела: исход доходит перечитанным состоянием, а не текстом формы.

    Адрес редиректа — сама страница `MARKET_PATH`, а не адрес мутации: отметку читает
    `_note_from_request` страницы, а GET у адреса мутации не заведён намеренно (мутация —
    только `POST`, `ADR-008`; приёмы `ADR-116` и `ADR-130`).
    """
    return RedirectResponse(url=f"{MARKET_PATH}?{NOTE_QUERY}={note}", status_code=303)


def _outcome_code(outcome: WatchlistOutcome) -> str:
    """Код отметки исхода глагола записи — вердиктом с причиной либо словом отказа.

    Возвращается код из `NOTE_CODES`, а не текст: в адрес уходит код, а страницу-перечитку
    текст спрашивает из `NOTE_TEXTS` (приём `ADR-116`: итог отказа не печатает то, что
    прислал браузер, и адрес мутации не несёт прозу). Порядок закрыт структурой кода
    (приём `ADR-130` п. 5): сначала отказ, потому что у опубликованного исхода отказа нет,
    затем вердикт с причиной, затем запасная отметка. «Успеха без вердикта» и «отказа без
    слова» у носителя нет (`ADR-132` п. 9 закрывает и вердикт, и пару, и слово), поэтому
    четвёртая ветвь — `NOTE_REFUSED`, а не догадка.
    """
    if outcome.refusal:
        if outcome.refusal == WATCHLIST_REFUSAL_UNNAMED:
            return NOTE_UNNAMED
        return REFUSAL_TO_NOTE.get(outcome.refusal, NOTE_REFUSED)
    note = VERDICT_REASON_TO_NOTE.get((outcome.verdict, outcome.reason))
    return note if note is not None else NOTE_REFUSED


def _page_state(page: WatchlistPage) -> str:
    """Слово состояния чтения: «пусто» и «не прочитано» — разные утверждения (§9.2, `ADR-133`)."""
    if not page.readable:
        return WATCH_STATE_UNREAD
    if page.total == 0 and not page.entries:
        return WATCH_STATE_EMPTY
    return WATCH_STATE_READ


def _truncation_note(page: WatchlistPage) -> str:
    """Строка усечения — из прочитанного числа и длины окна, обоими числами (`ADR-049`)."""
    if not page.readable or page.total <= len(page.entries):
        return ""
    return (
        f"{TRUNCATION_HEAD} {len(page.entries)} {TRUNCATION_TAIL} {page.total}"
        f"{TRUNCATION_WINDOW} {MARKET_ROWS_WINDOW}"
    )


def _market_context(store: Store, account: Principal, note: str) -> dict[str, object]:
    """Одна страница: перечень и число — двумя глаголами одного носителя, без второй выборки.

    Строки и счёт читают `watchlist_rows` и `count_watchlist_rows` — второй независимый счёт
    носителя, из-за расхождения которого носитель отказывает словом
    `WATCHLIST_READ_COUNT_DIVERGED`, и страница попадает в состояние «не прочитано», а не в
    два разных числа на одном экране (приём `ADR-111`/`ADR-132`).
    """
    page = store.watchlist_page(user_id=account.session.user_id, limit=MARKET_ROWS_WINDOW)
    state = _page_state(page)
    rows = tuple(
        {"uid": entry.uid, "added_at": human_moment(entry.added_at)} for entry in page.entries
    )
    return {
        "note_text": note,
        "state": state,
        "state_label": watch_state_label(state),
        "state_hint": watch_state_hint(state),
        "state_css": watch_state_css_class(state),
        "refusal_word": page.refusal if not page.readable else "",
        "forms_visible": page.readable,
        "forms_absent_note": "" if page.readable else FORMS_ABSENT_NOTE,
        "table_caption": TABLE_CAPTION,
        "add_hint": ADD_HINT,
        "rows": rows,
        "total": page.total,
        "shown": len(rows),
        "window": MARKET_ROWS_WINDOW,
        "truncated_note": _truncation_note(page),
        "not_implemented": NOT_IMPLEMENTED,
        "cell_headers": CELL_HEADERS,
        "section_note": SECTION_NOTE,
        "add_path": MARKET_ADD_PATH,
        "remove_path": MARKET_REMOVE_PATH,
        "field_uid": FIELD_UID,
        "field_token": CSRF_FORM_FIELD,
    }


@router.get(MARKET_PATH, response_class=HTMLResponse)
def market_page(
    request: Request,
    principal: ConsoleSession,
    store: StoreDep,
) -> HTMLResponse:
    """Перечень набора наблюдения с честными «нет» по полям без носителя (`GET`; формы — на
    отдельных адресах `POST`, `market_add`/`market_remove` ниже).

    Цена страницы фиксирована: одно обращение к перечню и одно к счётчику носителя — второй
    выборки к набору у раздела нет (приём `ADR-048` п. 2). Карточка состояния обязана назвать
    «пусто» и «не прочитано» разными словами: пустой набор — состояние человека, а нечитаемый
    — состояние системы (`ADR-133`, приём карточки рубильника `ADR-130`).
    """
    context = {
        "page_title": "Инструменты",
        **_market_context(store, principal, _note_from_request(request)),
    } | csrf_context(principal)
    response: HTMLResponse = request.app.state.templates.TemplateResponse(
        request, "market.html", context
    )
    return response


@router.post(MARKET_ADD_PATH)
async def market_add(
    request: Request,
    principal: ConsoleMutation,
    store: StoreDep,
) -> RedirectResponse:
    """Внести инструмент в набор наблюдения глаголом носителя (`POST`, форма `urlencoded`).

    Момент выставляет страница (`utc_now()`: у носителя нет источника времени, §2.7), а исход
    («внесён», «уже был», «момент не переписан») и отказ («идентификатор пуст») называются
    вердиктами и словами носителя — страница переводит их в отметки, ничего не решая.
    Тело читает общий `apps/web/forms.py`: парсер один на разделы, `multipart` не заводился
    (§15, `ADR-077`).
    """
    fields = await form_fields(request)
    outcome = store.watchlist_add(
        user_id=principal.session.user_id,
        uid=fields.get(FIELD_UID, ""),
        at=utc_now(),
    )
    return _market_redirect(_outcome_code(outcome))


@router.post(MARKET_REMOVE_PATH)
async def market_remove(
    request: Request,
    principal: ConsoleMutation,
    store: StoreDep,
) -> RedirectResponse:
    """Снять наблюдение глаголом носителя (`POST`; пара `(user_id, uid)` — ключ удаления).

    «Снимать нечего» — вердикт носителя с причиной `WATCHLIST_ABSENT_PAIR_NO_ROW` и своей
    отметкой: повтор снятия неотличим от снятия уже удалённого, и это состояние, а не ошибка
    (приём `ADR-116` п. 5). Чужой ряд здесь unreachable: у глагола нет параметра «чей ряд»,
    пару держит носитель (`ADR-132`).
    """
    fields = await form_fields(request)
    outcome = store.watchlist_remove(
        user_id=principal.session.user_id,
        uid=fields.get(FIELD_UID, ""),
    )
    return _market_redirect(_outcome_code(outcome))
