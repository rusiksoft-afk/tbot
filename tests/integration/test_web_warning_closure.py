"""Подтверждение оператора закрывает предупреждение прогона (`§11.4`, `ADR-113`, `ADR-116`).

Половина `T-506` срез `R6`: карточка прогона показывает состояние закрытия каждого кода перечня
и форму явного подтверждения, а подтверждение уходит носителю
`packages/storage/warning_closure_store.py` **одним** вызовом (`store.record_warning_closure`),
который пишет ряд подтверждения и строку журнала `backtest.warning_closed` одним моментом
(`ADR-114` п. 2). Проверяется именно то, чего контракт по коду носителя не видит: порядок ветвей
веб-слоя, набор форм, адрес формы, числа окна причины в разметке, слова состояния в странице и
то, что отказ охраны или отказа носителя не оставляет следа ни в одном из двух носителей.

Граница памяти (`MemoryStore` из `web_support.py`) названа и переносить её сюда нельзя: повтор
доставки воспроизведён предикатом, а не `23505` с откатом строки журнала; внешнего ключа на
`audit_log` и на `users` с `ON DELETE RESTRICT`, append-only прав роли приложения
(`UPDATE`/`DELETE` отозваны), второго независимого `count(*)` у чтения и стража цепочки хэшей
здесь не видно. Это держит живой файл `tests/integration/test_warning_closure_db.py` (job
`миграции`, срез `R5`).
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx import Response

from apps.web.routes.backtests import (
    ABSENT_STATUS,
    BACKTEST_RUN_PATH,
    CLOSE_NOTES,
    CLOSE_REASON_FIELD,
    CLOSE_REASON_MAX_CHARS,
    CLOSE_REASON_MIN_CHARS,
    NOTE_QUERY,
    NOTE_UNPARSED_TEXT,
    RUNS_DIR_STATE,
    WARNING_CLOSE_ACTION,
    WARNING_CLOSE_PATH,
    WARNING_CLOSE_SEGMENT,
    ClosureState,
    _warning_rows,
)
from apps.web.security.csrf import csrf_token_for
from apps.web.store import StoreUnavailableError
from apps.web.ui_labels import (
    NO_DATA_LABEL,
    WARNING_CLOSE_STATE_CLOSED,
    WARNING_CLOSE_STATE_CSS_CLASSES,
    WARNING_CLOSE_STATE_LABELS,
    WARNING_CLOSE_STATE_OPEN,
    WARNING_CLOSE_STATE_UNREADABLE,
    WARNING_CLOSE_STATES,
    warning_close_state_hint,
)
from packages.backtest.run_catalog import (
    RunCatalogSetupError,
    RunRecord,
    record_path,
    write_record,
)
from packages.backtest.warnings import (
    WARNING_CLEAR,
    WARNING_CODES,
    WARNING_RAISED,
    WARNING_UNMEASURED,
)
from packages.common.config import Settings
from packages.storage.audit_store import JournalRow
from packages.storage.warning_closure_store import (
    CLOSURE_JOURNAL_ACTION,
    ClosureRow,
    ClosureWrite,
    WarningClosureDataError,
)
from tests.integration.web_support import (
    MemoryStore,
    build_client,
    login,
    session_cookie,
)
from tests.unit.test_backtest_run_catalog import FIRST_UID, base_record, runs_dir

ADMIN_LOGIN: Final = "admin.warning-close-r6"
SECOND_ADMIN_LOGIN: Final = "admin.warning-close-r6.second"
OPERATOR_LOGIN: Final = "operator.warning-close-r6"
VIEWER_LOGIN: Final = "viewer.warning-close-r6"
REASON: Final = "разбор прогона 08.12: код признан закрытым оператором"
ADDRESS: Final = "2001:db8:4::21"

#: Кодам с этими исходами подтверждение принадлежит: «не поднят» (исход `clear`) закрывать нечего.
CLOSEABLE: Final = (WARNING_RAISED, WARNING_UNMEASURED)


@pytest.fixture
def store() -> MemoryStore:
    memory = MemoryStore()
    for login_value, role in (
        (ADMIN_LOGIN, "admin"),
        (SECOND_ADMIN_LOGIN, "admin"),
        (OPERATOR_LOGIN, "operator"),
        (VIEWER_LOGIN, "viewer"),
    ):
        account = memory.seed_user(login=login_value, role=role)
        account.id = uuid.uuid4()
    return memory


@pytest.fixture
def client(store: MemoryStore, settings: Settings) -> Iterator[TestClient]:
    with build_client(store, settings) as test_client:
        yield test_client


# ─── помощники ────────────────────────────────────────────────────────────────────────────────


def _headers() -> dict[str, str]:
    return {
        "Origin": "https://testserver",
        "User-Agent": "warning-close-r6",
        "X-Forwarded-For": ADDRESS,
    }


def _войти_до_full(client: TestClient, store: MemoryStore, login_value: str) -> None:
    """Войти и поднять шаг сеанса до `full` без TOTP-церемонии (тот же приём, что у матрицы)."""
    response = login(client, login_value=login_value)
    assert response.status_code == 302, response.text
    secret = session_cookie(client)
    assert secret is not None, "после входа куки нет"
    record = store.find_by_secret(secret)
    assert record is not None, "сеанса запроса в памяти нет"
    record.auth_step = "full"


def _каталог(client: TestClient, tmp_path: Path, *items: RunRecord) -> Path:
    """Опубликовать записи прогона этого теста и прикрепить каталог к приложению."""
    runs = runs_dir(tmp_path)
    for item in items:
        write_record(runs, item)
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    return runs


def _карточка(client: TestClient, run_uid: str, note: str | None = None) -> Response:
    url = BACKTEST_RUN_PATH.replace("{run_uid}", run_uid)
    if note is not None:
        url = f"{url}?{NOTE_QUERY}={note}"
    ответ: Response = client.get(url, headers=_headers(), follow_redirects=False)
    return ответ


def _адрес_закрытия(run_uid: str, code: str) -> str:
    """Адрес формы тем же шаблоном, что и маршрут: `warnings` — сегмент-константа носителя."""
    return (
        WARNING_CLOSE_PATH.replace("{run_uid}", run_uid)
        .replace("{" + WARNING_CLOSE_SEGMENT + "}", WARNING_CLOSE_SEGMENT)
        .replace("{warning_code}", code)
    )


def _подтвердить(
    client: TestClient,
    store: MemoryStore,
    run_uid: str,
    code: str,
    reason: str = REASON,
    *,
    с_токеном: bool = True,
) -> Response:
    поля = {CLOSE_REASON_FIELD: reason}
    if с_токеном:
        secret = session_cookie(client)
        сеанс = store.find_by_secret(secret)
        assert сеанс is not None
        поля["csrf_token"] = csrf_token_for(secret, сеанс.id)
    ответ: Response = client.post(
        _адрес_закрытия(run_uid, code), data=поля, headers=_headers(), follow_redirects=False
    )
    return ответ


def _код_отметки(response: Response) -> str:
    assert response.status_code == 302, response.text
    location = response.headers["location"]
    match = re.search(rf"[?&]{NOTE_QUERY}=([a-z_]+)", location)
    assert match is not None, f"отметки итога в переходе нет: {location!r}"
    return match.group(1)


def _код_поднятый() -> str:
    return next(
        entry.code for entry in base_record().warnings.items if entry.verdict != WARNING_CLEAR
    )


def _журнал_подтверждений(store: MemoryStore, moment: datetime) -> tuple[JournalRow, ...]:
    """Строки журнала подтверждения вокруг момента: интервал полуоткрытый, поэтому он шире момента."""
    return store.audit_journal_page(
        since=moment - timedelta(days=1),
        until=moment + timedelta(days=1),
        limit=50,
        action=CLOSURE_JOURNAL_ACTION,
    )


# ─── форма и состояние закрытия на карточке ────────────────────────────────────────────────────


def test_форма_напечатана_у_поднятого_кода_и_не_напечатана_у_снятого(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Форма есть у каждого закрымого кода, у снятого её нет, адрес — свой каждому коду.

    Обработчик принимается и на снятый код, и на имя вне домена, поэтому молчание разметки ничего
    не доказывает: напечатанная у снятого кода форма была бы подтверждением там, где закрывать
    нечего (§11.4 говорит о закрытии предупреждения, а не о снятии уже снятого кода).
    """
    запись = base_record()
    _каталог(client, tmp_path, запись)
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text

    # Форма выхода в шапке каркаса (`ADR-079`) сюда не относится: раздел интересуют только
    # формы подтверждения, поэтому перечень собирается адресом раздела.
    адреса = [
        адрес
        for адрес in re.findall(r'<form method="post" action="([^"]+)"', ответ.text)
        if адрес.startswith("/backtests/")
    ]
    ожидаемо = sorted(
        _адрес_закрытия(FIRST_UID, entry.code)
        for entry in запись.warnings.items
        if entry.verdict in CLOSEABLE
    )
    assert (
        sorted(адреса) == ожидаемо
    ), f"набор форм закрытия разошёлся: в странице {sorted(адреса)}, ожидалось {ожидаемо}"
    # Ряд `B295` матрицы `ADR-117`: в связке с обеими истинными половинами перевод `and` → `or`
    # ненаблюдаем, а снятый сегмент скрылся бы концом действия. Половины разделены.
    assert all(
        WARNING_CLOSE_SEGMENT in адрес for адрес in адреса
    ), f"сегмент {WARNING_CLOSE_SEGMENT!r} есть не в каждом адресе форм: {sorted(адреса)}"
    assert all(
        адрес.endswith(WARNING_CLOSE_ACTION) for адрес in адреса
    ), f"действие {WARNING_CLOSE_ACTION!r} не в конце каждого адреса форм: {sorted(адреса)}"
    снятый = next(entry.code for entry in запись.warnings.items if entry.verdict == WARNING_CLEAR)
    assert f"{WARNING_CLOSE_SEGMENT}/{снятый}/" not in ответ.text


def test_числа_окна_причины_в_форме_те_же_что_у_носителя(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """`minlength`/`maxlength` поля причины равны окну носителя, а не собственному числу формы.

    Собственное число формы — это «браузер принял, а носитель отверг»: человек получил бы отказ
    после нажатия, и ответственным за отказ стало расхождение двух чисел, а не смысл подтверждения.
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    окна = re.findall(
        f'name="{CLOSE_REASON_FIELD}"[^>]*minlength="(\\d+)" maxlength="(\\d+)"', ответ.text
    )
    assert окна, "поля причины подтверждения в форме нет"
    # Ряд `B296` матрицы `ADR-117`: связка внутри `all()` скрывала отказ только верхней
    # границы — при совпадении нижней высказывание оставалось зелёным. Половины разделены.
    assert all(
        int(нижн) == CLOSE_REASON_MIN_CHARS for нижн, верх in окна
    ), f"нижняя граница окна формы {окна} не равна {CLOSE_REASON_MIN_CHARS} носителя"
    assert all(
        int(верх) == CLOSE_REASON_MAX_CHARS for нижн, верх in окна
    ), f"верхняя граница окна формы {окна} не равна {CLOSE_REASON_MAX_CHARS} носителя"
    # Числа носителя различаются: форма обязана держать нижнюю границу, а не только верхнюю.
    assert CLOSE_REASON_MIN_CHARS < CLOSE_REASON_MAX_CHARS


def test_до_подтверждения_каждый_код_назван_незакрытым(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Ни пустой клетки, ни молчания: состояние закрытия названо у каждой строки перечня."""
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    assert ответ.text.count(WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_OPEN]) == len(
        WARNING_CODES
    ), "состояние «незакрыто» напечатано не у каждой строки перечня"
    assert WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_CLOSED] not in ответ.text
    assert "подтверждения нет" in ответ.text, "клетка подтверждения напечатана пустой"


# ─── подтверждение: ряд, строка журнала, карточка ──────────────────────────────────────────────


def test_подтверждение_закрывает_код_а_карточка_называет_автора_момент_и_номер_журнала(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Один `POST` — один ряд подтверждения и ровно одна строка журнала `backtest.warning_closed`.

    Карточка обязана назвать автора входом учётной записи, момент в человекочитаемой форме и
    **номер** строки журнала: причина подтверждения живёт в строке §8.7, а второй выборки к
    журналу раздел не делает (`ADR-048` п. 3, `ADR-114` п. 5). Счётчик транзакций памяти здесь не
    ответственный: счётчик частоты мутаций тоже пишет в память (`ADR-012`), поэтому пара «ряд +
    строка журнала» проверяется содержимым обоих носителей, а атомарность пары держит живая
    половина (`ADR-114` п. 2, job `миграции`).
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    code = _код_поднятый()

    ответ = _подтвердить(client, store, FIRST_UID, code)
    assert _код_отметки(ответ) == "close_published"
    assert ответ.headers["location"] == f"/backtests/{FIRST_UID}?{NOTE_QUERY}=close_published"

    rows = store.closure_rows()
    assert len(rows) == 1, f"рядов подтверждения {len(rows)}, ожидался один"
    row: ClosureRow = rows[0]
    assert row.warning_code == code, "ряд подтверждает не тот код"
    assert row.run_uid == FIRST_UID, "ряд подтверждает не тот прогон"

    journal = _журнал_подтверждений(store, row.confirmed_at)
    assert len(journal) == 1, "пара «ряд подтверждения + строка журнала» написана не одним вызовом"
    assert journal[0].id == row.audit_id, "номер строки журнала в ряду и в журнале разошёлся"
    assert journal[0].action == CLOSURE_JOURNAL_ACTION, "строка журнала названа другим именем §8.7"

    карточка = _карточка(client, FIRST_UID)
    assert карточка.status_code == 200, карточка.text
    assert WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_CLOSED] in карточка.text
    assert ADMIN_LOGIN in карточка.text, "автор подтверждения не назван входом учётной записи"
    assert f"№ {row.audit_id}" in карточка.text, "номер строки журнала не назван карточкой"
    assert REASON not in карточка.text, "пояснение уехало в страницу вместо номера строки журнала"
    assert (
        карточка.text.count(f"{WARNING_CLOSE_SEGMENT}/{code}/") == 0
    ), "форма осталась напечатана у закрытого кода"


def test_публикация_ряда_фиксируется_коммитом_раздела(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Ряд подтверждения и строку журнала фиксирует `commit()` самого раздела (`ADR-025` п. 6).

    Граница памяти названа в `web_support.py`: `MemoryStore` не прячет непрокоммиченные объекты,
    поэтому ответственный счётчик здесь — число коммитов. Продление живого сеанса
    (`security/sessions.py::touch_session`) коммитит на каждом охраняемом запросе, поэтому проба
    сравнивает **дельту** принятой мутации с дельтой отказанной (при отказе носитель не вызван):
    разницу даёт ровно `commit()` раздела, а не обвязка входа. Снятие этого вызова (`ADR-116` п. 3,
    ряд `G1559` матрицы `ADR-122`) оставляет полураспавшуюся пару «ряд + строка журнала».
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    код = _код_поднятый()

    до_отказа = store.commits
    assert _код_отметки(_подтвердить(client, store, FIRST_UID, "FIFTH_CODE")) == (
        "close_code_unknown"
    )
    дельта_отказа = store.commits - до_отказа

    до_публикации = store.commits
    assert _код_отметки(_подтвердить(client, store, FIRST_UID, код)) == "close_published"
    дельта_публикации = store.commits - до_публикации

    assert len(store.closure_rows()) == 1, "публикация не оставила ряда подтверждения"
    assert дельта_публикации == дельта_отказа + 1, (
        f"принятая мутация добавила {дельта_публикации} коммитов против {дельта_отказа} у"
        " отказанной: ряд подтверждения и строка журнала обязаны фиксироваться одним `commit()`"
        " раздела сразу за вызовом носителя (`ADR-025` п. 6)"
    )


def test_повтор_подтверждения_тем_же_оператором_не_плодит_второго_ряда_и_журнала(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Повторная доставка того же тела: вердикт «уже закрыто тем же», ряда и журнала не прибавилось.

    Строки журнала о попытке повтора нет: имени «попытка закрытия» в закрытом реестре §8.7 нет, и
    вторая строка ломала бы цепочку доказательств вокруг одного решения (`ADR-113`, `ADR-114` п. 5).
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    code = _код_поднятый()
    assert _код_отметки(_подтвердить(client, store, FIRST_UID, code)) == "close_published"
    момент = store.closure_rows()[0].confirmed_at
    assert _код_отметки(_подтвердить(client, store, FIRST_UID, code)) == "close_already_same"
    assert len(store.closure_rows()) == 1, "повтор доставки породил второй ряд подтверждения"
    assert (
        len(_журнал_подтверждений(store, момент)) == 1
    ), "о повторе написана вторая строка журнала"


def test_второй_оператор_не_перезаписывает_подтверждение(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Чужое тело подтверждения называется отказом, а рядом остаётся первое подтверждение."""
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    code = _код_поднятый()
    assert _код_отметки(_подтвердить(client, store, FIRST_UID, code)) == "close_published"
    first = store.closure_rows()[0]

    _войти_до_full(client, store, SECOND_ADMIN_LOGIN)
    assert _код_отметки(_подтвердить(client, store, FIRST_UID, code)) == "close_already_other"
    assert len(store.closure_rows()) == 1, "второй оператор добавил ряд подтверждения"
    assert store.closure_rows()[0].confirmed_by == first.confirmed_by, "подтверждение перезаписано"
    карточка = _карточка(client, FIRST_UID)
    assert ADMIN_LOGIN in карточка.text, "первое подтверждение перезалито чужим"
    assert SECOND_ADMIN_LOGIN not in карточка.text, "чужой оператор назван автором"


# ─── отказы: ни ряда, ни строки журнала ────────────────────────────────────────────────────────


def test_имя_кода_вне_четырёх_написаний_отвергнутых_до_носителя(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Пятого кода нет: граница `WARNING_CODES` отрабатывает до чтения записей и носителя."""
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    assert (
        _код_отметки(_подтвердить(client, store, FIRST_UID, "FIFTH_CODE")) == "close_code_unknown"
    )
    assert _журнал_подтверждений(store, datetime.now().astimezone()) == ()


def test_короткая_и_пустая_причина_отвергнуты(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Явное подтверждение без пояснения явным не является (§11.4), и ряда от него нет."""
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    code = _код_поднятый()
    # Нижняя граница окна — `CLOSE_REASON_MIN_CHARS`, поэтому проба короче неё, а не «просто
    # короткая»: форма обязана держать ровно окно носителя, а не своё представление о пояснении.
    короткая = "е" * (CLOSE_REASON_MIN_CHARS - 1)
    assert (
        _код_отметки(_подтвердить(client, store, FIRST_UID, code, reason=короткая))
        == "close_reason_range"
    )
    assert _код_отметки(_подтвердить(client, store, FIRST_UID, code, reason="   ")) == (
        "close_reason_range"
    )
    assert (
        _код_отметки(
            _подтвердить(client, store, FIRST_UID, code, reason="д" * (CLOSE_REASON_MAX_CHARS + 1))
        )
        == "close_reason_range"
    )
    assert store.closure_rows() == ()


def test_границы_окна_причины_принимаются_ровно_на_краю(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Ровно `CLOSE_REASON_MIN_CHARS` и ровно `CLOSE_REASON_MAX_CHARS` — принятые значения.

    Прежняя проба знала только отказанные длины — на один знак за краем, — поэтому ужесточение
    окна самим разделом (`<` вместо `<=` в охране) проходило молча: пояснение длиной ровно в
    нижнюю границу носитель принимает, а раздел отвергал бы его, и оффлайн-половина этого не
    замечала (находка матрицы подмен `ADR-117`). Границы обязаны измеряться на самом крае, а не
    описываться словами про окно.
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    закрымые = tuple(e.code for e in base_record().warnings.items if e.verdict in CLOSEABLE)
    # Ряд `K248` матрицы `ADR-117`: нижняя стража «не меньше двух» на наборе из трёх кодов
    # не держала ничего — перевод `>=` → `>` оставался зелёным. Число держится равенством.
    assert (
        len(закрымые) == 3
    ), f"закрытых кодов {len(закрымые)}, а проба подает три подтверждения: каждое — свой код"
    assert (
        _код_отметки(
            _подтвердить(client, store, FIRST_UID, закрымые[0], reason="е" * CLOSE_REASON_MIN_CHARS)
        )
        == "close_published"
    ), f"пояснение длиной ровно {CLOSE_REASON_MIN_CHARS} знаков отвергнуто: окно ужесточено"
    assert (
        _код_отметки(
            _подтвердить(client, store, FIRST_UID, закрымые[1], reason="д" * CLOSE_REASON_MAX_CHARS)
        )
        == "close_published"
    ), f"пояснение длиной ровно {CLOSE_REASON_MAX_CHARS} знаков отвергнуто: окно ужесточено"
    assert len(store.closure_rows()) == 2, "два подтверждения на двух кодах — два ряда"


def test_граница_окна_причины_проходит_между_границей_и_знаком_ниже(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Шаг границы измерен соседством: значение ровно на границе принято, на знак короче — нет.

    Отдельная проба обязана мерить **соседство** двух значений, а не каждое по отдельности:
    переворот `<=` → `<` в охране окна (`ADR-116` п. 3, ряд `G1564` матрицы `ADR-122`) отвергает
    ровно значение на границе, и ни «отказ ниже границы», ни «приём на границе» по отдельности
    этого не видят — обе прежние пробы остаются зелёными. Третий закрытый код: `закрытые[0]` и
    `закрытые[1]` заняты пробой `test_границы_окна_причины_принимаются_ровно_на_краю`.
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    закрытые = tuple(e.code for e in base_record().warnings.items if e.verdict in CLOSEABLE)
    assert len(закрытые) == 3, f"закрытых кодов {len(закрытые)}, а проба берёт третий"
    ниже = _код_отметки(
        _подтвердить(
            client, store, FIRST_UID, закрытые[2], reason="е" * (CLOSE_REASON_MIN_CHARS - 1)
        )
    )
    assert ниже == "close_reason_range", (
        f"пояснение длиной {CLOSE_REASON_MIN_CHARS - 1} принято: нижний край окна перестал"
        " отказывать"
    )
    ровно = _код_отметки(
        _подтвердить(client, store, FIRST_UID, закрытые[2], reason="е" * CLOSE_REASON_MIN_CHARS)
    )
    assert ровно == "close_published", (
        f"пояснение длиной ровно {CLOSE_REASON_MIN_CHARS} отвергнуто: граница окна ужесточена"
        " посредине соседних значений"
    )
    assert len(store.closure_rows()) == 1, "между соседними значениями окна родился лишний ряд"


def test_отказанная_причина_не_закрывает_код_и_объяснена_карточкой(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """После отказа окна причины: код незакрыт, ряда нет, журнала нет, объяснение напечатано.

    Проба `test_короткая_и_пустая_причина_отвергнуты` читает коды отметок; здесь проверяется
    состояние перечня и пустота обоих носителей. «Закрыто» держится рядом подтверждения этого
    содержимого (`ADR-114` п. 6), поэтому отказ в пояснении не имеет права оставить ни закрытую
    клетку, ни полураспавшуюся пару носителей. Снятие ветви отказа по окну причины (`ADR-116` п. 3,
    ряд `G1563` матрицы `ADR-122`) закрывает код почти пустым подтверждением, и §11.4 перестаёт
    означать «явным подтверждением оператора».
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    код = _код_поднятый()
    отметка = _код_отметки(
        _подтвердить(client, store, FIRST_UID, код, reason="е" * (CLOSE_REASON_MIN_CHARS - 1))
    )
    карточка = _карточка(client, FIRST_UID, note=отметка)
    assert карточка.status_code == 200, карточка.text
    assert (
        CLOSE_NOTES["close_reason_range"] in карточка.text
    ), "отказ окна причины не объяснён словами перечня (§9.4)"
    assert карточка.text.count(WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_OPEN]) == len(
        WARNING_CODES
    ), "отказанное подтверждение сняло состояние «незакрыто» хотя бы у одного кода"
    assert WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_CLOSED] not in карточка.text
    assert store.closure_rows() == (), "отказанное подтверждение оставило ряд в носителе"
    assert _журнал_подтверждений(store, datetime.now().astimezone()) == ()


def test_записи_прогона_нет_подтверждение_не_принято(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Неизвестный `run_uid`: закрывать нечего, и половинами отпечатков закрывать нечего тоже."""
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    code = _код_поднятый()
    assert _код_отметки(_подтвердить(client, store, "run-2026-12-08-zz9", code)) == (
        "close_record_absent"
    )
    assert store.closure_rows() == ()


def test_неизвестному_прогону_не_остаётся_ни_ряда_ни_строки_журнала(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Отказ «записи прогона нет» не оставляет следа ни в одном из двух носителей.

    Парная проба читает код отметки в переходе; здесь проверяются пустота ряда подтверждения,
    пустота строк журнала `backtest.warning_closed`, состояние перечня на карточке и текст
    объяснения: вторая половина доказательства ряда `G1565` (`ADR-122`) обязана покраснеть,
    если отказ перестал быть пустым.

    Границу называет точечный прогон `ADR-123`: снятие тела ветви `if catalog_dir is None:`
    для этой пробы **инертно** — отказывает сам носитель тем же словом `close_record_absent`,
    и наблюдаемый ответ не меняется. Тот ряд держит структурный держатель гейта
    `test_ветвь_отсутствия_каталога_возвращает_отказ_до_носителя_123` (ветвь обязана вернуть
    отказ до первого вызова `record_path`), а посылку запасной ветви меряет `P053`
    (`test_каталога_записей_нет_носитель_отвергает_путь_до_открытия_файла`).
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    отметка = _код_отметки(_подтвердить(client, store, "run-2026-12-08-zz9", _код_поднятый()))
    карточка = _карточка(client, "run-2026-12-08-zz9", note=отметка)
    assert карточка.status_code == ABSENT_STATUS, (
        f"карточка неизвестного прогона ответила {карточка.status_code}: отказ раздела не"
        " дошёл до человека"
    )
    assert (
        CLOSE_NOTES["close_record_absent"] in карточка.text
    ), "отказ «записи прогона нет» не объяснён словами перечня (§9.4)"
    assert store.closure_rows() == (), "подтверждение прогону без записи оставило ряд"
    assert (
        _журнал_подтверждений(store, datetime.now().astimezone()) == ()
    ), "подтверждение прогону без записи оставило строку журнала"


def test_каталога_записей_нет_носитель_отвергает_путь_до_открытия_файла() -> None:
    """Посылка названной эквивалентности ряда `P053`: вторая половина прикрывает первую.

    В обработчике закрытия ветвь «каталога прогонов нет» и сразу за ней
    `except RunCatalogSetupError` дают одну и ту же отметку `close_record_absent`, поэтому
    подмена «тело ветви → `pass`» не меняла наблюдаемого поведения, и оффлайн-половина этого
    ряда матрицы подмен (`ADR-117`) осталась зелёной. Эквивалентность держится посылкой, а
    посылку меряет эта проба: `record_path` обязан отказать и на значении, которое не является
    путём, и на каталоге, которого нет, — и не создавать его. Снимется посылка — запасная ветвь
    перестанет быть запасной.
    """
    with pytest.raises(RunCatalogSetupError) as не_путь:
        record_path(None, FIRST_UID)
    assert "обязан быть путём" in str(не_путь.value), (
        "носитель перестал отказывать на значении, которое не является путём: ветвь"
        " `catalog_dir is None` в обработчике осталась единственной охраной"
    )
    with pytest.raises(RunCatalogSetupError) as нет_каталога:
        record_path(Path("каталога-прогонов-просто-нет"), FIRST_UID)
    assert "каталога прогонов нет" in str(
        нет_каталога.value
    ), "носитель перестал отказывать на отсутствующем каталоге: второй половины охраны нет"


def test_нечитаемой_записи_подтверждение_не_принято(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Файл есть, но не разбирается: привязать подтверждение к нечитаемому содержимому нельзя."""
    runs = _каталог(client, tmp_path, base_record())
    record_path(runs, FIRST_UID).write_text("{ это не запись прогона", encoding="utf-8")
    _войти_до_full(client, store, ADMIN_LOGIN)
    code = _код_поднятый()
    assert _код_отметки(_подтвердить(client, store, FIRST_UID, code)) == "close_record_unreadable"
    assert store.closure_rows() == ()


def test_снятый_код_подтвердить_нельзя_и_это_названо(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Снятый код закрывать нечего: отказ называется отметкой, а не молчанием раздела."""
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    снятый = next(e.code for e in base_record().warnings.items if e.verdict == WARNING_CLEAR)
    assert _код_отметки(_подтвердить(client, store, FIRST_UID, снятый)) == "close_not_raised"
    assert store.closure_rows() == ()


def test_отказ_носителя_назван_отметкой_а_не_молчанием(
    store: MemoryStore, settings: Settings, tmp_path: Path
) -> None:
    """Исключение носителя — отказ, а не успех: карточка получает `close_refused`, ряда нет.

    Молча проглотить отказ значило бы показать «подтверждений нет» там, где подтверждение
    отклонено, — §9.4 требует называть и это.
    """

    class _ОтказывающийсяМагазин(MemoryStore):
        def record_warning_closure(
            self,
            record: RunRecord,
            warning_code: str,
            *,
            confirmed_by: uuid.UUID,
            confirmed_at: datetime,
            reason: str,
        ) -> ClosureWrite:
            raise WarningClosureDataError(
                "CLOSURE_JOURNAL_NOT_LINKED: строка журнала не приложена к ряду"
            )

    отказчик = _ОтказывающийсяМагазин()
    account = отказчик.seed_user(login=ADMIN_LOGIN, role="admin")
    account.id = uuid.uuid4()
    with build_client(отказчик, settings) as client2:
        _войти_до_full(client2, отказчик, ADMIN_LOGIN)
        _каталог(client2, tmp_path, base_record())
        code = _код_поднятый()
        assert _код_отметки(_подтвердить(client2, отказчик, FIRST_UID, code)) == "close_refused"
        assert отказчик.closure_rows() == ()
    assert store.closure_rows() == ()


def test_состояние_не_прочитано_печатается_состоянием_а_не_незакрыто(
    settings: Settings, tmp_path: Path
) -> None:
    """Отказ чтения подтверждений — отдельное состояние каждой строки и граница карточки.

    Свести «мы не знаем» к «не закрыто» означало бы показать предупреждение незакрытым там, где
    носитель отказал (§9.4), поэтому слово «незакрыто» в этой странице не печатается вовсе.
    """

    class _ЧитающийСОтказом(MemoryStore):
        def warning_closure_rows(self, **kwargs: object) -> tuple[ClosureRow, ...]:
            raise WarningClosureDataError("CLOSURE_READ_COUNT_DIVERGED: счётцы чтения разошлись")

    магазин = _ЧитающийСОтказом()
    account = магазин.seed_user(login=ADMIN_LOGIN, role="admin")
    account.id = uuid.uuid4()
    with build_client(магазин, settings) as client2:
        _войти_до_full(client2, магазин, ADMIN_LOGIN)
        _каталог(client2, tmp_path, base_record())
        ответ = _карточка(client2, FIRST_UID)
        assert ответ.status_code == 200, ответ.text
        assert ответ.text.count(WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_UNREADABLE]) == len(
            WARNING_CODES
        ), "отказ чтения назван состоянием не каждой строки перечня"
        assert WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_OPEN] not in ответ.text
    assert set(WARNING_CLOSE_STATES) == set(WARNING_CLOSE_STATE_LABELS)


def test_код_без_состояния_в_перечне_назван_не_прочитано() -> None:
    """Запасное состояние держит слово «не прочитано», а не «не закрыто».

    Перечень состояний и перечень кодов записи расходятся только там, где раздел о состоянии
    кода ничего не знает, — на зелёном дереве этого случая нет. Поэтому проба обращается к
    сборке строк напрямую: без неё подмена слова в `_FALLBACK_STATE` не красила ничего (находка
    матрицы подмен `ADR-117`), а «не закрыто» приписало бы прогону отсутствие подтверждения там,
    где подтверждения просто не читали (`§9.4`: отказ обязан называться).
    """
    report = base_record().warnings
    коды = tuple(item.code for item in report.items)
    assert коды == tuple(WARNING_CODES), "порядок перечня записи разошёлся с перечнем `§11.4`"
    потерян = коды[0]
    остальные = коды[1:]
    # Ряды `W432`/`C401` матрицы `ADR-117`: срез внутри высказывания позволял не назвать один
    # код перечня молча. Окно покрытия сверяется равенством двух чисел до сборки строк.
    assert len(остальные) + 1 == len(коды), (
        f"состоянием «не прочитано» помечен один код, а в перечень состояний вошли"
        f" {len(остальные)} из {len(коды)}: карточка обязана отвечать на каждый код прогона"
    )
    состояния = {
        code: ClosureState(
            code=code,
            state=WARNING_CLOSE_STATE_OPEN,
            author=NO_DATA_LABEL,
            moment=NO_DATA_LABEL,
            journal=NO_DATA_LABEL,
            address="",
        )
        for code in остальные
    }
    строки = {row.code: row for row in _warning_rows(report, состояния)}
    assert len(строки) == len(коды), (
        f"на выходе карточки {len(строки)} строк на {len(коды)} кодов: снятый код перечня"
        " прятал бы дыру в перечне состояний"
    )
    ряд = строки[потерян]
    assert ряд.close_state == WARNING_CLOSE_STATE_UNREADABLE, (
        f"код {потерян!r} без прочитанного состояния получил {ряд.close_state!r}: запасное "
        "состояние обязано называть «не прочитано»"
    )
    assert (
        ряд.close_label == WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_UNREADABLE]
    ), "подпись запасного состояния разошлась со словом «не прочитано»"
    assert (
        ряд.close_label != WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_OPEN]
    ), "«не прочитано» свелось к «незакрыто»"
    for code in остальные:
        assert (
            строки[code].close_state == WARNING_CLOSE_STATE_OPEN
        ), f"код {code!r} с прочитанным состоянием поехал за запасное значение"


def test_клетка_состояния_названа_классом_и_пояснением_не_прочитано(
    settings: Settings, tmp_path: Path
) -> None:
    """Отказ чтения назван классом клетки и её пояснением, а не только подписью.

    Класс (§9.2 «смысл не зависит от цвета») и пояснение — вторая поверхность той же клетки:
    свести «не прочитано» к «не закрыто» можно молча, поменяв одно слово в сборке состояний
    (ряд `G1570` матрицы `ADR-122`), — тогда отказ ещё читается правильным словом, а класс и
    пояснение уже говорят о закрытом коде. Проба читает все три поля одной клетки.
    """

    class _ЧитающийСОтказом(MemoryStore):
        def warning_closure_rows(self, **kwargs: object) -> tuple[ClosureRow, ...]:
            raise WarningClosureDataError("CLOSURE_READ_COUNT_DIVERGED: счётцы чтения разошлись")

    магазин = _ЧитающийСОтказом()
    account = магазин.seed_user(login=ADMIN_LOGIN, role="admin")
    account.id = uuid.uuid4()
    мой_класс = f'class="{WARNING_CLOSE_STATE_CSS_CLASSES[WARNING_CLOSE_STATE_UNREADABLE]}"'
    chuzhoy_класс = f'class="{WARNING_CLOSE_STATE_CSS_CLASSES[WARNING_CLOSE_STATE_OPEN]}"'
    пояснение = warning_close_state_hint(WARNING_CLOSE_STATE_UNREADABLE)
    with build_client(магазин, settings) as client2:
        _войти_до_full(client2, магазин, ADMIN_LOGIN)
        _каталог(client2, tmp_path, base_record())
        ответ = _карточка(client2, FIRST_UID)
        assert ответ.status_code == 200, ответ.text
        показано = ответ.text.count(мой_класс)
        assert показано == len(WARNING_CODES), (
            f"клеток с классом «{WARNING_CLOSE_STATE_CSS_CLASSES[WARNING_CLOSE_STATE_UNREADABLE]}»"
            f" показано {показано} на {len(WARNING_CODES)} кодов: отказ чтения обязан называть"
            " каждую клетку перечня"
        )
        assert ответ.text.count(пояснение) == len(
            WARNING_CODES
        ), "пояснение «носитель отказался отвечать» напечатано не у каждой клетки"
        assert chuzhoy_класс not in ответ.text, (
            "клетка отказа чтения получила класс поднятого кода: «не прочитано» свелось к"
            " «незакрыто»"
        )


def test_запасная_клетка_названа_классом_и_пояснением_не_прочитано() -> None:
    """Запасное состояние держит слово «не прочитано» классом и пояснением, а не только подписью.

    Тот же род, что у предыдущей пробы, но другой носитель слова: запасное значение
    `_FALLBACK_STATE` (ряд `G1571` матрицы `ADR-122`). Разметка печатает класс и пояснение теми же
    полями строки карточки, поэтому подмена слова в запасном состоянии красится и здесь, а не
    только в подписи.
    """
    отчёт = base_record().warnings
    коды = tuple(item.code for item in отчёт.items)
    состояния = {
        code: ClosureState(
            code=code,
            state=WARNING_CLOSE_STATE_OPEN,
            author=NO_DATA_LABEL,
            moment=NO_DATA_LABEL,
            journal=NO_DATA_LABEL,
            address="",
        )
        for code in коды[1:]
    }
    строки = {row.code: row for row in _warning_rows(отчёт, состояния)}
    ряд = строки[коды[0]]
    этот_класс = WARNING_CLOSE_STATE_CSS_CLASSES[WARNING_CLOSE_STATE_UNREADABLE]
    assert ряд.close_class == этот_класс, (
        f"запасная клетка получила класс {ряд.close_class!r}: состояние названо подписью, но"
        " класс и пояснение говорят о другом"
    )
    assert ряд.close_hint == warning_close_state_hint(
        WARNING_CLOSE_STATE_UNREADABLE
    ), "пояснение запасной клетки разошлось со словом «не прочитано»"
    for code in коды[1:]:
        assert (
            строки[code].close_class == WARNING_CLOSE_STATE_CSS_CLASSES[WARNING_CLOSE_STATE_OPEN]
        ), f"код {code!r} с прочитанным состоянием поехал за запасной класс"


# ─── охрана: отказ допуска ничего не пишет ─────────────────────────────────────────────────────


@pytest.mark.parametrize("роль", [OPERATOR_LOGIN, VIEWER_LOGIN])
def test_роль_без_допуска_не_закрывает_предупреждение(
    роль: str, client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """`operator`/`viewer` не пишут ни ряда, ни строки журнала, ни `commit()` (§9.3 п. 19, `ADR-097`)."""
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, роль)
    code = _код_поднятый()
    ответ = _подтвердить(client, store, FIRST_UID, code)
    # Ряды `W433`/`C401` матрицы `ADR-117`: пара ожидаемых кодов скрывала, что наблюдаемое
    # значение здесь ровно `403` — роль вошла полным сеансом, `401` принадлежит анонимному входу.
    assert ответ.status_code == 403, (
        f"допуск пропустил роль {роль}: {ответ.status_code} — роль вошла, и отказ обязан"
        " называть ярус допуска, а не анонимность"
    )
    assert store.closure_rows() == ()
    assert _журнал_подтверждений(store, datetime.now().astimezone()) == ()


def test_роль_без_допуска_отвергается_до_чтения_записи_прогона(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Отказ допуска не отвечает на вопрос «есть ли такой прогон»: роль проверяется до чтения.

    Порядок задаёт цепочка зависимостей (`ADR-017` п. 3, `ADR-116` п. 3): роль — последний шаг
    допуска и всё равно раньше чтения записи. Снятие `enforce_role` из зависимости мутации
    (`ADR-116` п. 3, ряд `G1572` матрицы `ADR-122`) превращает отказ в переход с отметкой
    «записи прогона нет»: человек без допуска получил бы ответ о существовании чужого прогона.
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, OPERATOR_LOGIN)
    ответ = _подтвердить(client, store, "run-2026-12-18-otsutstvuet", _код_поднятый())
    assert ответ.status_code == 403, (
        f"мутация по неизвестному прогону ответила {ответ.status_code}: роль обязана"
        " отвергаться до чтения записи, иначе отказ сообщает о существовании прогона"
    )
    assert "location" not in ответ.headers, "отказ допуска ушёл в переход раздела с отметкой"
    assert store.closure_rows() == ()


def test_мутация_без_токена_формы_отвергнута(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Без токена формы мутации нет: цепочка `ADR-008` отрабатывает до носителя подтверждений."""
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    code = _код_поднятый()
    ответ = _подтвердить(client, store, FIRST_UID, code, с_токеном=False)
    # Ряды `W435`/`C405` матрицы `ADR-117`: наблюдаемое значение здесь ровно `403` — оператор
    # проходит ролевой ярус, и мутацию отвергает охрана токена формы (`ADR-008`); её код — `403`,
    # пара ожидаемых кодов скрывала, что `400` здесь не наблюдается вовсе.
    assert ответ.status_code == 403, (
        f"мутация прошла без токена формы: {ответ.status_code} — отказ охраны токена формы"
        " держит код `403` (`ADR-008`)"
    )
    assert store.closure_rows() == ()


# ─── отметка итога на карточке ─────────────────────────────────────────────────────────────────


def test_отметка_итога_показана_карточкой_и_каждый_её_код_назван_текстом(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Каждый код `CLOSE_NOTES` печатается своим объяснением, а кода нет — так и называется.

    Перечень замкнут: снять ветвь — значит перестать объяснять человеку, почему подтверждение не
    принято, а напечатать в разметке чужой текст — значит соврать про итог действия.
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    for note, текст in CLOSE_NOTES.items():
        ответ = _карточка(client, FIRST_UID, note=note)
        assert ответ.status_code == 200, f"{note}: {ответ.status_code}"
        assert текст in ответ.text, f"отметка {note!r} напечатана не своим текстом"
    ответ = _карточка(client, FIRST_UID, note="no_such_note")
    assert ответ.status_code == 200, ответ.text
    assert NOTE_UNPARSED_TEXT in ответ.text, "неизвестный код отметки промолчан"
    # Повторный параметр того же имени — тоже граница, а не первое значение молча.
    ответ2 = client.get(
        f"/backtests/{FIRST_UID}?{NOTE_QUERY}=close_published&{NOTE_QUERY}=close_refused",
        headers=_headers(),
        follow_redirects=False,
    )
    assert ответ2.status_code == 200, ответ2.text
    assert NOTE_UNPARSED_TEXT in ответ2.text, "повторный параметр отметки прочитан молча"
    # Пустого параметра в адресе нет — объяснения нет: страница не выдумывает итог.
    ответ3 = _карточка(client, FIRST_UID)
    assert ответ3.status_code == 200, ответ3.text
    assert NOTE_UNPARSED_TEXT not in ответ3.text


def test_объяснение_отказа_для_снятого_кода_напечатано_словами_перечня(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """«Закрывать нечего» доходит до человека своим текстом, а не словами отказа носителя.

    Парная проба читает код отметки в переходе; здесь проверяется вторая поверхность — текст,
    который карточка печатает после перехода. Снятие ветви «код не поднят» (`ADR-116` п. 3,
    ряд `G1568` матрицы `ADR-122`) отправляет подтверждение носителю и возвращает отметку
    `close_refused`: коды отметок разные, но человек прочитал бы «носитель отказал» там, где
    раздел знает, что закрывать нечего, — §9.4 требует называть отказ, а не прятать его за
    чужим отказом.
    """
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    снятый = next(e.code for e in base_record().warnings.items if e.verdict == WARNING_CLEAR)
    отметка = _код_отметки(_подтвердить(client, store, FIRST_UID, снятый))
    assert отметка == "close_not_raised", f"отказ назван отметкой {отметка!r}"
    карточка = _карточка(client, FIRST_UID, note=отметка)
    assert карточка.status_code == 200, карточка.text
    assert (
        CLOSE_NOTES["close_not_raised"] in карточка.text
    ), "карточка не напечатала объяснение отказа «код не поднят» (§9.4)"
    assert (
        CLOSE_NOTES["close_refused"] not in карточка.text
    ), "отказ раздела «закрывать нечего» показан словами отказа носителя подтверждений"
    assert store.closure_rows() == ()


def test_подпись_состояния_закрытия_совпадает_со_словами_дополнения_к_редакции(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Слова состояния — те же, что дополнением к редакции описано состояние: «незакрыто»,

    «предупреждение закрыто» (`§11.4`, `ADR-113`). Второй набор слов у раздела быть не может:
    человек сверяет страницу с текстом требования, а контракт сверяет страницу с кодом.
    """
    assert WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_OPEN] == "незакрыто"
    assert WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_CLOSED] == "предупреждение закрыто"
    _каталог(client, tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)
    code = _код_поднятый()
    assert _код_отметки(_подтвердить(client, store, FIRST_UID, code)) == "close_published"
    ответ = _карточка(client, FIRST_UID)
    assert "предупреждение закрыто" in ответ.text
    assert "незакрыто" in ответ.text


def test_отказ_всего_слоя_входа_остаётся_503_а_не_состоянием(
    settings: Settings, tmp_path: Path
) -> None:
    """`StoreUnavailableError` не подменяется состоянием «не прочитано»: ответ `503` всего приложения.

    Локальная граница «подтверждений не прочитано» отвечает за отказ **носителя** подтверждений
    (`CLOSURE_READ_COUNT_DIVERGED` и т. п.). Когда недоступен весь слой входа, страница не вправе
    изображать частичный ответ: тот же `503`, что и у `/readyz` и у остальных страниц (`ADR-047`).
    """

    class _БезСлояВхода(MemoryStore):
        def warning_closure_rows(self, **kwargs: object) -> tuple[ClosureRow, ...]:
            raise StoreUnavailableError("db_url не настроен (секретный файл или TBOT_DB_URL)")

    магазин = _БезСлояВхода()
    account = магазин.seed_user(login=ADMIN_LOGIN, role="admin")
    account.id = uuid.uuid4()
    with build_client(магазин, settings) as client2:
        _войти_до_full(client2, магазин, ADMIN_LOGIN)
        _каталог(client2, tmp_path, base_record())
        ответ = _карточка(client2, FIRST_UID)
        assert (
            ответ.status_code == 503
        ), f"слой входа недоступен, а страница ответила {ответ.status_code}"
        assert WARNING_CLOSE_STATE_LABELS[WARNING_CLOSE_STATE_UNREADABLE] not in ответ.text
