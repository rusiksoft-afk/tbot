"""Страницы раздела «Прогоны» — список записей и карточка прогона (`TZ` §9.3 п. 19, `T-506` `R2`).

Носитель значения уже есть (`ADR-080` и `ADR-092`: закрытая форма `run-record/2`, две половины,
четыре исходы ссылки на датасет), и этот файл отвечает за то, что лежит **между** носителем и
человеком: какие состояния различимы кодом ответа, что печатается клеткой, чего на странице нет
вовсе. Оффлайновая половинка: боевое приложение поверх `MemoryStore` и настоящего файлового
носителя в `tmp_path` — база разделу не нужна, и это названо состоянием, а не упрощением.

Что проверяется здесь и почему именно так:

* **Плашка §11.4 — текстом слоя.** Раздел печатает её ровно той же строкой, которую держит
  `packages/backtest/warnings.WARNING_DISCLAIMER`: переформулировка на странице — это вторая
  редакция требования ТЗ, а не косметика.
* **Четыре кода предупреждений — перечнем слоя, а не разметкой.** Порядок строк таблицы задан
  `WARNING_CODES`, подписи кодов и вердиктов — `packages/web`-половиной `apps.web.ui_labels`, а
  класс — закрытым отображением. Строка «в таблице четыре кода, и они в порядке ТЗ» ловит и
  выпадение кода, и перестановку, и собственный словарь подписей в веб-слое.
* **Открытый вопрос о закрытии предупреждения и о подтверждении оператора не прячется.** У раздела
  нет ни кнопки «закрыть», ни состояния «предупреждение закрыто»: это не готовность, названная
  текстом раздела и пунктом 5 `ADR-097`.
* **Коды ответа различают три состояния, а не одно.** Нет записи — `404`; запись есть, но читается
  отказом — `500`; идентификатор вне грамматики — тот же `404`, что и отсутствующая запись: страница
  не обязана сообщать, что каталог вообще есть. Тело у `500` — названное состояние, а не `DENIAL_BODY`
  слоя допуска: отказ допуска и отсутствующая запись — разные утверждения, и путать их нельзя.
* **Носителя может не быть, и это называется словом.** `app.state.backtest_runs_dir` не выставлен —
  страница отвечает `200` и говорит «каталог записей не настроен»; каталог манифестов не настроен —
  строка сверки называет границу, а не пустую клетку. Молчание выглядело бы как «записей нет».
* **Раздел только читает.** Ни одной мутации: `POST` на адрес раздела отказывает, и ни одна страница
  не обращается к базе — у раздела её нет.

Время не заморожено: карточка печатает `recorded_at` из записи, и тест сверяет подпись, а не «сейчас».
"""

from __future__ import annotations

import dataclasses
import json
import re
import uuid
from collections.abc import Iterator
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Final, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx import Response

from apps.web.routes.backtests import (
    ABSENT_STATUS,
    BACKTEST_RUN_PATH,
    BACKTESTS_PATH,
    CARD_ABSENT_NOTE,
    CARD_REMAINDERS,
    CARD_UNREADABLE_NOTE,
    DATASETS_DIR_STATE,
    DATASETS_DIR_UNSET_NOTE,
    GAPS_IN_DATA_NOTE,
    LIST_EMPTY_NOTE,
    RUNS_DIR_STATE,
    RUNS_DIR_UNSET_NOTE,
    RUNS_PAGE_ROWS,
    TRUNCATION_NOTE,
    UNREADABLE_STATUS,
)
from apps.web.security.authorization import DENIAL_BODY
from apps.web.ui_labels import (
    NO_DATA_LABEL,
    PRODUCTION_USE_CSS_CLASSES,
    PRODUCTION_USE_LABELS,
    WARNING_CODE_LABELS,
    WARNING_VERDICT_CSS_CLASSES,
    WARNING_VERDICT_LABELS,
    human_moment,
)
from packages.backtest.datasets import DATASET_REFERENCE_UNCOVERED
from packages.backtest.run_catalog import (
    CARRIER_SCHEMA,
    NO_DECLARED_CHECKSUM,
    RunRecord,
    record_path,
    write_record,
)
from packages.backtest.warnings import (
    PRODUCTION_USE_BLOCKED,
    PRODUCTION_USE_BOUNDARY,
    PRODUCTION_USE_UNMEASURED,
    WARNING_CODES,
    WARNING_DISCLAIMER,
    WARNING_RAISED,
)
from packages.common.config import Settings
from tests.contract.test_backtest_engine_contract import PAGE_ROW_LABELS_097
from tests.integration.web_support import (
    TEST_PASSWORD,
    MemoryStore,
    build_client,
    login,
    session_cookie,
)
from tests.unit.test_backtest_run_catalog import (
    FIRST_UID,
    SECOND_UID,
    base_record,
    built,
    overfit,
    runs_dir,
)

ADMIN_LOGIN: Final = "admin.backtests-r2"
OPERATOR_LOGIN: Final = "operator.backtests-r2"
VIEWER_LOGIN: Final = "viewer.backtests-r2"

#: Таблица раздела: подписи колонок и пустая клетка — теми же словами, что и слой подписей.
LIST_LINK_HEADER: Final = "Переход"


@pytest.fixture
def store() -> MemoryStore:
    """Три роли: допуск раздела решает роль, и матрица маршрутов это уже сверяет."""
    memory = MemoryStore()
    for login_value, role in (
        (ADMIN_LOGIN, "admin"),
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
    return {"Origin": "https://testserver", "User-Agent": "backtests-r2"}


def _войти_до_full(client: TestClient, store: MemoryStore, login_value: str) -> None:
    """Войти и поднять шаг сеанса до `full` без TOTP-церемонии — тот же приём, что у матрицы.

    Без второго шага охрана ответила бы `302` на вход, а не решением о допуске, и проверка
    роли перестала бы отвечать на вопрос о роли.
    """
    response = login(client, login_value=login_value, password=TEST_PASSWORD)
    assert response.status_code == 302, response.text
    secret = session_cookie(client)
    assert secret is not None, "после входа куки нет"
    record = store.find_by_secret(secret)
    assert record is not None, "сеанса запроса в памяти нет"
    assert record.auth_step == "password"
    record.auth_step = "full"


def _карточка(client: TestClient, run_uid: str) -> Response:
    ответ: Response = client.get(
        BACKTEST_RUN_PATH.replace("{run_uid}", run_uid), headers=_headers(), follow_redirects=False
    )
    return ответ


def _опубликовать(tmp_path: Path, *items: RunRecord) -> Path:
    """Опубликовать записи в каталоге этого прогона и вернуть путь каталога."""
    runs = runs_dir(tmp_path)
    for item in items:
        write_record(runs, item)
    return runs


#: Шапки колонок списка и подписи таблиц карточки — их печатает разметка, и тест называет их сам:
#: пропажа колонки или таблицы это потеря признака значения, а не «меньше текста».
#: Шапки колонок списка их печатает разметка, и тест называет их сам: пропажа колонки — это
#: потеря признака значения, а не «меньше текста». Первая колонка («Прогон») печатается каркасом
#: таблицы правок, поэтому в перечне её нет — она проверяется ссылкой на карточку.
_LIST_HEADERS: Final = (
    "Экземпляр стратегии",
    "Интервал",
    "Период ряда",
    "Чистая прибыль",
    "Максимальная просадка",
    "Сделок",
    "Допуск в торговлю (§11.4)",
    "Поднятых предупреждений",
)

#: Фрагменты подписей таблиц карточки: подписи многострочные, поэтому свёртка читается фрагментом,
#: а не строкой целиком. Наборы значений и состояние «записи нет» различаются именно ими.
_CARD_TABLE_MARKS: Final = (
    "Половины значения и момент выпуска",
    "Объявленные половины ссылки на ряд",
    "Числа самой записи",
    "Правила модели",
    "Скалярный набор с единицей и версией формул",
    "Ряды метрик",
    "По одному исходу на каждый код перечня ТЗ",
    "Границы раздела с основаниями",
)

#: Ссылка на карточку прогона: единственный адрес вида `/backtests/<идентификатор>` на странице,
#: поэтому порядок ссылок — это порядок строк таблицы, а не подстрока в объяснении под ней.
_RUN_LINK_RE = re.compile(r'href="/backtests/(run-[^"]+)"')


def _ссылки_списка(html: str) -> list[str]:
    """Идентификаторы прогонов в том порядке, в котором их напечатала разметка таблицы."""
    return _RUN_LINK_RE.findall(html)


# ─── допуск и плашка ──────────────────────────────────────────────────────────────────────────


def test_роль_ниже_admin_получает_отказ_а_не_список(client: TestClient, store: MemoryStore) -> None:
    """Раздел §9.3 п. 19 — ярус `admin`; отказ печатается телом слоя допуска, а не пустым списком.

    Пустой список вместо отказа выглядел бы как «записей нет», и человек не увидел бы, что ему
    смотреть не на что, а не на что.
    """
    for login_value in (OPERATOR_LOGIN, VIEWER_LOGIN):
        _войти_до_full(client, store, login_value)
        for адрес in (BACKTESTS_PATH, BACKTEST_RUN_PATH.replace("{run_uid}", FIRST_UID)):
            ответ = client.get(адрес, headers=_headers(), follow_redirects=False)
            assert ответ.status_code == 403, f"{login_value} {адрес}: {ответ.status_code}"
            assert ответ.json() == DENIAL_BODY, f"{login_value} {адрес}: отказ назван не слоем"
            assert "Список записей прогонов" not in ответ.text


def test_плашка_11_4_печатает_текст_носителя_на_обоих_адресах(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Плашка §11.4 — ровно строкой слоя, а не пересказом веб-слоя; она есть и в списке, и в карточке."""
    runs = _опубликовать(tmp_path, base_record())
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)

    список = client.get(BACKTESTS_PATH, headers=_headers())
    assert список.status_code == 200, список.text
    assert WARNING_DISCLAIMER in список.text

    карточка = _карточка(client, FIRST_UID)
    assert карточка.status_code == 200, карточка.text
    assert WARNING_DISCLAIMER in карточка.text
    assert список.text.count(WARNING_DISCLAIMER) == 1, "плашка дублируется в разметке"


# ─── список ───────────────────────────────────────────────────────────────────────────────────


def test_без_настроенного_каталога_список_называет_границу(
    client: TestClient, store: MemoryStore
) -> None:
    """`app.state.backtest_runs_dir` не выставлен: `200` и «каталог записей не настроен».

    Отличить «носителя нет» от «записей нет» — обязанность раздела: у носителя нет состояния
    «пустой каталог создан, записей ноль» отдельно от «каталога нет вовсе», и страница обязана
    называть и то, и другое.
    """
    _войти_до_full(client, store, ADMIN_LOGIN)
    response = client.get(BACKTESTS_PATH, headers=_headers())
    assert response.status_code == 200, response.text
    assert RUNS_DIR_UNSET_NOTE in response.text
    assert LIST_EMPTY_NOTE in response.text


def test_окно_списка_называет_себя_усечением_полного_набора(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Больше `RUNS_PAGE_ROWS` записей: показанное окно меньше полного числа, и это названо числом.

    Таблица без строки усечения читается как «других прогонов не было».
    """
    items = [
        dataclasses.replace(base_record(), run_uid=f"run-2026-12-08-c{i:02d}")
        for i in range(1, RUNS_PAGE_ROWS + 2)
    ]
    runs = _опубликовать(tmp_path, *items)
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)

    response = client.get(BACKTESTS_PATH, headers=_headers())
    assert response.status_code == 200, response.text
    строки = _ссылки_списка(response.text)
    assert len(строки) == RUNS_PAGE_ROWS, response.text[:400]
    assert TRUNCATION_NOTE in response.text
    assert f"{RUNS_PAGE_ROWS}" in response.text
    assert f"{len(items)}" in response.text
    assert f"{len(items) - RUNS_PAGE_ROWS}" in response.text, "число скрытых записей не названо"
    # порядок держит носитель: от свежей записи к старой; окно — начало этого перечня
    assert строки[0] == items[-1].run_uid, "окно взяло не последние записи"
    assert строки[1] == items[-2].run_uid
    assert (
        строки[-1] == items[-RUNS_PAGE_ROWS].run_uid
    ), f"самая старая запись окна пропала: {строки[-3:]}"


def test_одна_запись_в_списке_без_строки_усечения(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Когда записей не больше окна, строка усечения не печатается: «не показано записей» — ноль."""
    runs = _опубликовать(tmp_path, base_record())
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)
    response = client.get(BACKTESTS_PATH, headers=_headers())
    assert response.status_code == 200, response.text
    assert _ссылки_списка(response.text) == [FIRST_UID]
    assert TRUNCATION_NOTE not in response.text
    for подпись in _LIST_HEADERS:
        assert f">{подпись}</th>" in response.text, f"шапка колонки {подпись!r} потеряна"
    assert (
        f"<caption>Записи прогонов: показано 1 из 1; окно страницы — {RUNS_PAGE_ROWS}"
        in response.text
    )


# ─── карточка: состояния кода ответа ──────────────────────────────────────────────────────────


def test_отсутствующая_запись_и_имя_вне_грамматики_отвечают_одинаково(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """`404` для «такой записи нет», «каталога нет» и «имя не по грамматике» — один и тот же ответ.

    Различие этих состояний внутри слоя есть (`RunUidNotFound` / `RunCatalogSetupError`), но
    страница их не раскрывает: иначе адрес стал бы способом проверить существование каталога.
    """
    runs = _опубликовать(tmp_path, base_record())
    _войти_до_full(client, store, ADMIN_LOGIN)

    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    отсутствующая = _карточка(client, SECOND_UID)
    assert отсутствующая.status_code == ABSENT_STATUS, отсутствующая.text
    assert CARD_ABSENT_NOTE in отсутствующая.text

    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, tmp_path / "каталога-нет")
    без_каталога = _карточка(client, SECOND_UID)
    assert без_каталога.status_code == ABSENT_STATUS, без_каталога.text

    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    вне_грамматики = _карточка(client, "../../etc/passwd")
    assert вне_грамматики.status_code == ABSENT_STATUS, вне_грамматики.text
    assert DENIAL_BODY["detail"] not in вне_грамматики.text, "404 не обязан быть телом слоя допуска"


def test_битая_запись_отвечает_500_названным_состоянием_а_не_половиной_значений(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Файл записи есть, а читается отказом: `500` + «запись не читается» и ни одного значения.

    Молчаливый `404` прячут ровно этим кодом: «нет записи» и «запись есть, но её нельзя разобрать»
    — разные утверждения, а половина напечатанных полей была бы неверифицированным прогоном.
    """
    runs = _опубликовать(tmp_path, base_record())
    битый = record_path(runs, FIRST_UID)
    битый.write_text("{это не запись", encoding="utf-8")
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)

    response = _карточка(client, FIRST_UID)
    assert response.status_code == UNREADABLE_STATUS, response.text
    assert CARD_UNREADABLE_NOTE in response.text
    assert FIRST_UID in response.text, "состояние не назвало, о каком прогоне речь"
    assert "net_result" not in response.text, "непрочитанная запись напечатала значения"
    for метка in _CARD_TABLE_MARKS:
        assert метка not in response.text, f"таблица {метка!r} напечатана без значений"


# ─── карточка: содержимое ─────────────────────────────────────────────────────────────────────


def test_каталог_с_посторонним_файлом_называет_отказ_и_не_печатает_половину(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Одна посторонняя запись в каталоге: список называет отказ носителя и не печатает таблицу.

    Молча напечатать «остальные строки» означало бы выдать неполный перечень за полный
    (`ADR-080`: второго перечня «кроме битой» у носителя нет).
    """
    runs = _опубликовать(tmp_path, base_record())
    (runs / "посторонний.json").write_text("{}", encoding="utf-8")
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)

    response = client.get(BACKTESTS_PATH, headers=_headers())
    assert response.status_code == 200, response.text
    assert "не каталог прогона" in response.text, "отказ носителя не напечатан дословно"
    assert not _ссылки_списка(response.text), "половина перечня напечатана при отказе"


def test_карточка_печатает_четыре_кода_в_порядке_перечня_и_их_подписи(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Порядок строк предупреждений задаёт `WARNING_CODES`, а подписи — общий слой `ui_labels`.

    Проверка читает блоки в порядке перечня: перестановка строк, выпадение кода и собственный
    словарь подписей в веб-слое красят пробу.
    """
    runs = _опубликовать(tmp_path, base_record())
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)

    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    позиции = [ответ.text.index(WARNING_CODE_LABELS[код]) for код in WARNING_CODES]
    assert позиции == sorted(позиции), "строки предупреждений разошлись с перечнем ТЗ"
    assert len(set(позиции)) == len(WARNING_CODES), "подпись кода потеряна или продублирована"


def test_вердикт_гейта_и_поднятое_предупреждение_выбирают_класс_и_подпись_слоем(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Запись с неизмеренным вердиктом и запись с поднятым `FRAGILE` — разные клетки гейта.

    Класс выбирается закрытым отображением `PRODUCTION_USE_CSS_CLASSES`, а не разметкой: в разметке
    имени класса нет, и подмена отображения на другое значение видна этой пробой.
    """
    заострённая = built(run_uid=SECOND_UID, stability=overfit())
    runs = _опубликовать(tmp_path, base_record(), заострённая)
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)

    неизмеренный = _карточка(client, FIRST_UID)
    assert неизмеренный.status_code == 200, неизмеренный.text
    assert (
        f'<span class="{PRODUCTION_USE_CSS_CLASSES[PRODUCTION_USE_UNMEASURED]}">'
        f"{PRODUCTION_USE_LABELS[PRODUCTION_USE_UNMEASURED]}</span>"
    ) in неизмеренный.text, "вердикт допуска выбран не отображением"
    assert PRODUCTION_USE_LABELS[PRODUCTION_USE_BLOCKED] not in неизмеренный.text
    assert PRODUCTION_USE_BOUNDARY in неизмеренный.text, "граница слоя не напечатана"

    блокированный = _карточка(client, SECOND_UID)
    assert блокированный.status_code == 200, блокированный.text
    raised = WARNING_VERDICT_LABELS[WARNING_RAISED]
    assert raised in блокированный.text, "вердикт «поднято» не напечатан словом слоя"
    assert f'class="{WARNING_VERDICT_CSS_CLASSES[WARNING_RAISED]}"' in блокированный.text
    assert (
        f'<span class="{PRODUCTION_USE_CSS_CLASSES[PRODUCTION_USE_BLOCKED]}">'
        f"{PRODUCTION_USE_LABELS[PRODUCTION_USE_BLOCKED]}</span>"
    ) in блокированный.text, "решение о реальном контуре выбрано разметкой, а не отображением"


def test_неизмеримое_предупреждение_называется_словом_но_не_выглядит_совпавшим(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """`GAPS_IN_DATA` остаётся неизмеримым: клетка называет причину, а не пустоту и не «совпало»."""
    runs = _опубликовать(tmp_path, base_record())
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)

    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    unmeasured = WARNING_VERDICT_LABELS["unmeasured"]
    assert unmeasured in ответ.text
    assert GAPS_IN_DATA_NOTE in ответ.text
    assert f'class="{WARNING_VERDICT_CSS_CLASSES["unmeasured"]}"' in ответ.text


def test_карточка_называет_границы_раздела_и_остаток_вопроса_заказчика(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Ни закрытия предупреждения, ни подтверждения оператора, ни свечного ряда: всё названо.

    Раздел не изображает готовность того, чего у него нет: каждая граница печатается словами
    слоя, и тест сверяет их перечень, а не «что-нибудь про границы».
    """
    runs = _опубликовать(tmp_path, base_record())
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)

    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    for метка in _CARD_TABLE_MARKS:
        assert метка in ответ.text, f"таблица {метка!r} исчезла"
    assert len(CARD_REMAINDERS) == 4, "перечень границ раздела перестал быть закрытым"
    for граница, основание in CARD_REMAINDERS:
        # разметка экранирует `&`: в HTML знак печатается как `&amp;`
        assert граница.replace("&", "&amp;") in ответ.text, f"граница {граница!r} не названа"
        assert основание in ответ.text, f"основание границы {граница!r} не названо"
    assert DATASETS_DIR_UNSET_NOTE in ответ.text


def test_сверка_ссылок_на_датасет_печатает_исход_носителя(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Каталог манифестов подключён: исход сверки — словом носителя, без пересказа смыслами.

    Пустой каталог манифестов означает «датасет не назван», и страница обязана напечатать ровно
    вердикт `ADR-092`, а не своё толкование.
    """
    runs = _опубликовать(tmp_path, base_record())
    manifests = tmp_path / "datasets-empty"
    manifests.mkdir()
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    setattr(cast(FastAPI, client.app).state, DATASETS_DIR_STATE, manifests)
    _войти_до_full(client, store, ADMIN_LOGIN)

    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    assert DATASET_REFERENCE_UNCOVERED in ответ.text
    assert DATASETS_DIR_UNSET_NOTE not in ответ.text


def test_значения_носителя_печатаются_а_пустое_поле_называется_словом(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Идентификатор прогона, схема носителя и неизмеримая сумма ряда — все названы словами слоя.

    Неизмеримое значение не имеет права стать нулём или пустой клеткой; отпечаток суммы ряда —
    `None` в записи, и на странице он печатается общим знаком пустоты.
    """
    runs = _опубликовать(tmp_path, base_record())
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)

    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    assert FIRST_UID in ответ.text
    assert CARRIER_SCHEMA in ответ.text
    assert NO_DATA_LABEL in ответ.text, "пустое поле не названо общим знаком"


def test_раздел_не_принимает_мутаций(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """`POST` на адрес раздела отказывает: мутаций у §9.3 п. 19 нет, и CSRF не при чём.

    Любая будущая мутация (закрытие предупреждения, подтверждение оператора) — отдельный срез с
    токеном формы; сегодня её нет, и «нет» обязано быть проверенным.
    """
    runs = _опубликовать(tmp_path, base_record())
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, runs)
    _войти_до_full(client, store, ADMIN_LOGIN)

    for адрес in (BACKTESTS_PATH, BACKTEST_RUN_PATH.replace("{run_uid}", FIRST_UID)):
        ответ = client.post(адрес, headers=_headers(), follow_redirects=False)
        assert ответ.status_code == 405, f"{адрес}: {ответ.status_code}"


# ─── второй счёт напечатанного (`ADR-097` поправка 1, раздел 8 оформления) ────────────────────
#
# Матрица подмен текста слоя (`ADR-097` раздел 8) показала системный пробел: прежние пробы
# держали подписи таблиц, доменные слова, ключи контекста и числа **импортами из того же
# модуля**, поэтому подмена литерала у определения оставалась зелёной — слой ссылался сам на
# себя. Здесь ожидание строится заново, независимо от слоя: файл прогона разбирается `json`
# вторым счётом, подписи таблиц читает реестр контракта (`PAGE_ROW_LABELS_097`, литералы
# контракта), а слова вердиктов и единицы названы литералами этого файла.


#: Порядок кодов `§11.4` — литералом здесь: перечень носителя обязан с ним совпасть, и эта же
#: строка ловит подмену порядка в слое.
_WARNING_ORDER: Final = ("FRAGILE", "GAPS_IN_DATA", "FORCED_EXITS", "LOOKAHEAD_DISABLED")

#: Подпись строки правил → имя в файле записи: подмена имени правила в слое красит пробу,
#: потому что значение ищется в разобранном файле по имени, а не берётся «пятой строкой».
_FILL_LABEL_TO_RAW_NAME: Final = (
    ("Комиссия, б.п.", "commission_flat_bps"),
    ("Минимальная комиссия", "commission_min_fee"),
    ("Комиссия за лот", "commission_per_lot_fee"),
    ("Источник спреда", "spread_source"),
    ("Постоянный спред, б.п.", "spread_constant_bps"),
    ("Позиция в очереди", "queue_position"),
    ("Предел участия", "participation_cap"),
    ("Проскальзывание рыночной заявки, б.п.", "market_slippage_bps"),
    ("Правило гэпа", "gap_rule"),
    ("Корпоративные события", "corporate_actions"),
    ("Реинвестирование дивидендов", "dividends_reinvest"),
    ("Налог", "tax"),
)

#: Слова исходов — литералом здесь, а не отображением слоя: подмена слова в слое красит пробу.
_VERDICT_WORDS: Final = {"raised": "поднято", "clear": "не поднято", "unmeasured": "не измерено"}

_TABLE_RE = re.compile(r'<table class="data-table">(.*?)</table>', re.S)
_CAPTION_RE = re.compile(r"<caption>(.*?)</caption>", re.S)
_TR_RE = re.compile(r"<tr>(.*?)</tr>", re.S)
_TH_ROW_RE = re.compile(r'<th scope="row">(.*?)(?:<p class="field-hint">|</th>)', re.S)
_TD_RE = re.compile(r"<td>(.*?)</td>", re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_HINT_RE = re.compile(r'<p class="field-hint">')


def _норма(text: str) -> str:
    return " ".join(_TAG_RE.sub(" ", text).split())


def _таблицы(html: str) -> dict[str, tuple[tuple[str, ...], tuple[tuple[str, ...], ...]]]:
    """Заголовок таблицы (первые 40 знаков) → подписи строк и их клетки в порядке печати."""
    таблицы: dict[str, tuple[tuple[str, ...], tuple[tuple[str, ...], ...]]] = {}
    for body in _TABLE_RE.findall(html):
        caption = _CAPTION_RE.search(body)
        if caption is None:
            continue
        заголовок = " ".join(caption.group(1).split())[:40]
        метки: list[str] = []
        клетки: list[tuple[str, ...]] = []
        for row in _TR_RE.findall(body):
            th = _TH_ROW_RE.search(row)
            if th is None:
                continue
            метки.append(_норма(th.group(1)))
            клетки.append(
                tuple(
                    _норма(re.split(r'<p class="field-hint">', td)[0]) for td in _TD_RE.findall(row)
                )
            )
        таблицы[заголовок] = (tuple(метки), tuple(клетки))
    return таблицы


def _ищ(
    таблицы: dict[str, tuple[tuple[str, ...], tuple[tuple[str, ...], ...]]], заголовок: str
) -> tuple[tuple[str, ...], tuple[tuple[str, ...], ...]]:
    подходящие = [ключ for ключ in таблицы if ключ.startswith(заголовок)]
    assert len(подходящие) == 1, f"таблица {заголовок!r} найдена не одна: {sorted(таблицы)}"
    return таблицы[подходящие[0]]


def _метки(
    таблицы: dict[str, tuple[tuple[str, ...], tuple[tuple[str, ...], ...]]], заголовок: str
) -> tuple[str, ...]:
    return _ищ(таблицы, заголовок)[0]


def _клетка(
    таблицы: dict[str, tuple[tuple[str, ...], tuple[tuple[str, ...], ...]]],
    заголовок: str,
    метка: str,
) -> tuple[str, ...]:
    метки, клетки = _ищ(таблицы, заголовок)
    подходит = [клетки for ключ, клетки in zip(метки, клетки, strict=True) if ключ == метка]
    assert len(подходит) == 1, f"строка {метка!r} в таблице {заголовок!r} найдена не одна: {метки}"
    return подходит[0]


def _сырая_запись(runs: Path, run_uid: str) -> dict[str, Any]:
    """Файл прогона вторым независимым счётом: `json`, а не носитель записей."""
    document = json.loads((runs / run_uid / "record.json").read_text(encoding="utf-8"))
    assert isinstance(document, dict), "файл прогона обязан быть объектом JSON"
    return cast("dict[str, Any]", document)


def _админ_и_каталог(
    client: TestClient, store: MemoryStore, runs: Path, extra: dict[str, object] | None = None
) -> None:
    state = cast(FastAPI, client.app).state
    setattr(state, RUNS_DIR_STATE, runs)
    for name, значение in (extra or {}).items():
        setattr(state, name, значение)
    _войти_до_full(client, store, ADMIN_LOGIN)


def test_подписи_таблиц_карточки_совпадают_с_реестром_контракта_по_порядку(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Карточка печатает ровно те подписи и в том порядке, что названы реестром контракта.

    До этой пробы порядок колонок карточки никто не читал: подмена подписи или перестановка
    строк оставляла зелёным и слой, и проверки (подписи сравнивались импортом того же слоя).
    """
    runs = _опубликовать(tmp_path, base_record())
    _админ_и_каталог(client, store, runs)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    таблицы = _таблицы(ответ.text)
    сырая = _сырая_запись(runs, FIRST_UID)

    assert _метки(таблицы, "Половины значения") == PAGE_ROW_LABELS_097["_identity_rows"]
    assert _метки(таблицы, "Числа самой записи") == PAGE_ROW_LABELS_097["_geometry_rows"]
    сверка = "Сверка ссылки с каталогом манифестов"
    вне_сверки = tuple(метка for метка in PAGE_ROW_LABELS_097["_dataset_rows"] if метка != сверка)
    assert _метки(таблицы, "Объявленные половины ссылки") == (
        *вне_сверки,
        сверка,
    ), "каталог манифестов не подключён: сверка печатается одной строкой"
    assert _метки(таблицы, "Правила модели") == PAGE_ROW_LABELS_097["_configuration_rows"] + tuple(
        f"Параметр {item['name']}" for item in сырая["inputs"]["parameters"]
    )
    assert _метки(таблицы, "По одному исходу") == _WARNING_ORDER
    assert (
        tuple(WARNING_CODES) == _WARNING_ORDER
    ), "перечень кодов §11.4 разошёлся с литералом пробы"
    assert _метки(таблицы, "Границы раздела") == tuple(
        граница.replace("&", "&amp;") for граница, _ in CARD_REMAINDERS
    )


def test_значения_карточки_пересчитаны_из_файла_записи_вторым_счётом(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Значение стоит ровно под своей подписью: метка и значение взяты из файла независимо.

    Подмена пары «метка → значение» в слое (значение из соседней строки, другой идентификатор
    датасета, другое число свечей) раньше не красила ничего: пробы читали только сами подписи.
    """
    runs = _опубликовать(tmp_path, base_record())
    _админ_и_каталог(client, store, runs)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    таблицы = _таблицы(ответ.text)
    сырая = _сырая_запись(runs, FIRST_UID)
    датасет = сырая["inputs"]["dataset"]
    геометрия = сырая["outcome"]["warnings"]["row_geometry"]

    assert _клетка(таблицы, "Половины значения", "Идентификатор прогона") == (
        сырая["identity"]["run_uid"],
    )
    assert _клетка(таблицы, "Половины значения", "Форма записи") == (сырая["carrier_schema"],)
    assert _клетка(таблицы, "Половины значения", "Режим заглядывания вперёд") == (
        сырая["inputs"]["look_ahead_mode"],
    )
    assert _клетка(таблицы, "Объявленные половины ссылки", "Половина описания манифеста") == (
        NO_DECLARED_CHECKSUM,
    ), "необъявленная половина манифеста напечатана не словом носителя"
    assert _клетка(
        таблицы, "Объявленные половины ссылки", "Сумма строк ряда (объявлена прогоном)"
    ) == (NO_DECLARED_CHECKSUM,), "необъявленная сумма ряда напечатана не словом носителя"
    assert _клетка(таблицы, "Половины значения", "Версия формул") == (
        сырая["outcome"]["formula_version"],
    )
    assert _клетка(таблицы, "Половины значения", "Экземпляр стратегии") == (
        сырая["inputs"]["strategy_id"],
    )
    assert _клетка(таблицы, "Объявленные половины ссылки", "Метка датасета") == (датасет["label"],)
    assert _клетка(таблицы, "Объявленные половины ссылки", "Инструмент прогона") == (
        датасет["instrument_uid"],
    )
    assert _клетка(таблицы, "Объявленные половины ссылки", "Интервал") == (
        f"{датасет['interval_seconds'] // 60} мин",
    )
    assert _клетка(таблицы, "Объявленные половины ссылки", "Свечей в отрезке") == (
        str(датасет["rows"]),
    )
    assert _клетка(таблицы, "Объявленные половины ссылки", "Первая свеча отрезка") == (
        human_moment(datetime.fromisoformat(датасет["first_bar_ts"])),
    )
    assert _клетка(таблицы, "Объявленные половины ссылки", "Последняя свеча отрезка") == (
        human_moment(datetime.fromisoformat(датасет["last_bar_ts"])),
    )
    assert _клетка(таблицы, "Числа самой записи", "Свечей в ряду") == (str(геометрия["bars"]),)
    assert _клетка(таблицы, "Числа самой записи", "Длительность интервала") == (
        f"{геометрия['interval_seconds'] / 60} мин",
    )
    assert _клетка(таблицы, "Числа самой записи", "Разрывов между соседними свечами") == (
        str(геометрия["holes"]),
    )
    assert _клетка(таблицы, "Числа самой записи", "Баров подразумевается в разрывах") == (
        str(геометрия["missing_bars"]),
    )
    assert _клетка(таблицы, "Числа самой записи", "Наибольший шаг, в интервалах") == (
        str(геометрия["largest_step_multiple"]),
    )


def test_числа_правил_метрик_и_рядов_карточки_совпадают_с_файлом_записи(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Каждая клетка таблицы правил, метрик и рядов — своё значение из файла, а не соседнее.

    Скалярный набор печатается целиком (27 метрик `§11.2`), ряды — с числом точек: подмена
    имени метрики или числа точек меняет признак значения, а не оформление.
    """
    runs = _опубликовать(tmp_path, base_record())
    _админ_и_каталог(client, store, runs)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    таблицы = _таблицы(ответ.text)
    сырая = _сырая_запись(runs, FIRST_UID)

    assert _клетка(таблицы, "Правила модели", "Начальный капитал") == (
        str(Decimal(сырая["inputs"]["initial_equity"])),
    )
    assert _клетка(таблицы, "Правила модели", "Наблюдений в году") == (
        str(сырая["inputs"]["annual_observations"]),
    )
    для_правил = {item["name"]: item for item in сырая["inputs"]["fill_model"]}
    assert len(для_правил) == len(_FILL_LABEL_TO_RAW_NAME), "набор правил в файле неполон"
    for метка, имя in _FILL_LABEL_TO_RAW_NAME:
        item = для_правил[имя]
        assert _клетка(таблицы, "Правила модели", метка) == (
            str(item["value"]),
        ), f"правило {имя!r} напечатано не своим значением"

    метки, клетки = _ищ(таблицы, "Скалярный набор")
    скаляры = сырая["outcome"]["metrics"]["scalars"]
    assert метки == tuple(item["name"] for item in скаляры), "скалярный набор усечён или пересобран"
    for item, клетка in zip(скаляры, клетки, strict=True):
        ожидание = (
            "—" if item["value"] is None else str(Decimal(item["value"])),
            item["unit"] or "",
            item["absent_reason"] or "",
        )
        assert клетка == ожидание, f"метрика {item['name']!r}: {клетка} != {ожидание}"

    метки, клетки = _ищ(таблицы, "Ряды метрик")
    ряды = сырая["outcome"]["metrics"]["series"]
    assert метки == tuple(item["name"] for item in ряды), "перечень рядов разошёлся с записью"
    for item, клетка in zip(ряды, клетки, strict=True):
        assert клетка[0] == str(
            len(item["points"])
        ), f"ряд {item['name']!r}: точек {len(item['points'])}, напечатано {клетка[0]!r}"


def test_исходы_кодов_и_счётчик_поднятых_в_списке_сверены_с_файлом(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Слова исходов `§11.4` и число поднятых предупреждений — из файла, а не из слоя.

    Число поднятых в списке — единственный признак «предупреждений было N»: его подмена
    (константа, другой признак сравнения) раньше не красила ничего.
    """
    заострённая = built(run_uid=SECOND_UID, stability=overfit())
    runs = _опубликовать(tmp_path, base_record(), заострённая)
    _админ_и_каталог(client, store, runs)

    карточка = _карточка(client, SECOND_UID)
    assert карточка.status_code == 200, карточка.text
    таблицы = _таблицы(карточка.text)
    сырая = _сырая_запись(runs, SECOND_UID)
    метки, клетки = _ищ(таблицы, "По одному исходу")
    items = сырая["outcome"]["warnings"]["items"]
    assert метки == tuple(item["code"] for item in items), "порядок кодов в карточке разошёлся"
    for item, клетка in zip(items, клетки, strict=True):
        assert (
            _VERDICT_WORDS[item["verdict"]] in клетка[0]
        ), f"код {item['code']!r}: исход {item['verdict']!r} напечатан не своим словом"
        if item["measured"] is None:
            измерение = "—"
        elif item["unit"] is None:
            измерение = f"{item['measured']} — единицы нет: код измеряется парой режимов"
        else:
            измерение = f"{item['measured']} {item['unit']}"
        assert клетка[1] == измерение, (
            f"код {item['code']!r}: измерение {item['measured']!r} с единицей {item['unit']!r} "
            "напечатано не так"
        )

    список = client.get(BACKTESTS_PATH, headers=_headers())
    assert список.status_code == 200, список.text
    for run_uid in (FIRST_UID, SECOND_UID):
        подъём = sum(
            1
            for item in _сырая_запись(runs, run_uid)["outcome"]["warnings"]["items"]
            if item["verdict"] == "raised"
        )
        блок = список.text[список.text.index(f'href="/backtests/{run_uid}"') :]
        assert (
            f">{подъём}</td>" in блок
        ), f"{run_uid}: поднятых предупреждений {подъём}, клетка списка называет другое"


def test_окно_списка_ровно_из_границы_усечения_не_печатает(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Ровно `RUNS_PAGE_ROWS` записей: показаны все, строки усечения нет, числа равны.

    Граница «записей ровно столько, сколько окно» — отдельное состояние: при `>` и `>=`
    в слое список вёл бы себя по-разному, и на 21 записи этого не видно.
    """
    items = [
        dataclasses.replace(base_record(), run_uid=f"run-2026-12-08-d{i:02d}")
        for i in range(1, RUNS_PAGE_ROWS + 1)
    ]
    runs = _опубликовать(tmp_path, *items)
    _админ_и_каталог(client, store, runs)
    ответ = client.get(BACKTESTS_PATH, headers=_headers())
    assert ответ.status_code == 200, ответ.text
    assert len(_ссылки_списка(ответ.text)) == RUNS_PAGE_ROWS, "окно отсекло запись из границы"
    assert TRUNCATION_NOTE not in ответ.text, "усечение напечатано там, где прятать нечего"
    assert f"показано {RUNS_PAGE_ROWS} из {RUNS_PAGE_ROWS}" in ответ.text, ответ.text[:400]


def test_разметка_карточки_не_печатает_пустых_подписей_и_пояснений_от_пустоты(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Ни пустой подписи, ни пояснения под пустым значением: `note` обязан оставаться пустым.

    Непустое значение по умолчанию у `CardRow.note` печатало бы под каждой строкой лишний
    `field-hint`, и раньше это считалось косметикой.
    """
    runs = _опубликовать(tmp_path, base_record())
    _админ_и_каталог(client, store, runs)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    assert '<th scope="row"></th>' not in ответ.text, "пустая подпись строки карточки"
    таблицы = _таблицы(ответ.text)
    for заголовок in ("Половины значения", "Числа самой записи"):
        метки, клетки = _ищ(таблицы, заголовок)  # пояснения у строк идентификации есть — слой
        assert метки, f"в таблице {заголовок!r} нет ни одной строки"
        assert all(метка for метка in метки), f"пустая подпись строки: {метки}"
        for метка, клетка in zip(метки, клетки, strict=True):
            assert клетка, f"строка {метка!r} напечатала ноль клеток"
            assert клетка[0], f"строка {метка!r} напечатала пустое значение"
    for заголовок in ("Числа самой записи", "Правила модели", "По одному исходу"):
        блок = next(
            body
            for body in _TABLE_RE.findall(ответ.text)
            if (caption := _CAPTION_RE.search(body))
            and " ".join(caption.group(1).split())[:40].startswith(заголовок)
        )
        подсказки = len(_HINT_RE.findall(блок))
        ожидаемо = 8 if заголовок == "По одному исходу" else 0
        assert (
            подсказки == ожидаемо
        ), f"в таблице {заголовок!r} подсказок {подсказки}, ожидалось {ожидаемо}"


_TH_COL_RE = re.compile(r'<th scope="col">(.*?)</th>', re.S)


def _таблица_списка(html: str) -> tuple[tuple[str, ...], dict[str, tuple[str, ...]]]:
    """Шапки колонок списка и клетки строк, собранные по идентификатору прогона.

    У списка нет подписей строк (признак строки — ссылка на карточку), поэтому клетки читаются
    по порядку шапок. Проход по таблицам один: `<table>` с шапкой «Чистая прибыль» в разделе
    ровно одна.
    """
    for тело in _TABLE_RE.findall(html):
        шапки = tuple(_норма(шапка) for шапка in _TH_COL_RE.findall(тело))
        if "Чистая прибыль" not in шапки:
            continue
        строки: dict[str, tuple[str, ...]] = {}
        for строка in _TR_RE.findall(тело):
            ссылка = _RUN_LINK_RE.search(строка)
            if ссылка is None:
                continue
            зачин = re.search(r'<th scope="row">(.*?)</th>', строка, re.S)
            клетки = tuple(_норма(клетка) for клетка in _TD_RE.findall(строка))
            if зачин is not None:
                клетки = (_норма(зачин.group(1)), *клетки)
            assert len(клетки) == len(
                шапки
            ), f"строка {ссылка.group(1)}: клеток {len(клетки)}, шапок {len(шапки)}"
            строки[ссылка.group(1)] = клетки
        return шапки, строки
    raise AssertionError("таблица списка прогонов не найдена")


def test_клетки_метрик_в_списке_пересчитаны_из_файла_записи(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Три метрики списка — те же значения, что в файле прогона, а не соседняя метрика.

    Список берёт прибыль, просадку и число сделок поиском по имени метрики. Раньше ни одна
    проба эти клетки не читала: подмена имени метрики или знака поиска печатала в списке
    другое число, и это выглядело как «страница живая».
    """
    заострённая = built(run_uid=SECOND_UID, stability=overfit())
    runs = _опубликовать(tmp_path, base_record(), заострённая)
    _админ_и_каталог(client, store, runs)
    ответ = client.get(BACKTESTS_PATH, headers=_headers())
    assert ответ.status_code == 200, ответ.text
    шапки, строки = _таблица_списка(ответ.text)
    assert sorted(строки) == [FIRST_UID, SECOND_UID], "список напечатал не те прогоны"
    for run_uid in (FIRST_UID, SECOND_UID):
        сырая = _сырая_запись(runs, run_uid)
        скаляры = {item["name"]: item for item in сырая["outcome"]["metrics"]["scalars"]}
        assert len(скаляры) == len(сырая["outcome"]["metrics"]["scalars"])
        клетки = строки[run_uid]
        for метка, имя in (
            ("Чистая прибыль", "net_result"),
            ("Максимальная просадка", "drawdown_max_depth"),
            ("Сделок", "trades_completed"),
        ):
            item = скаляры[имя]
            ожидание = "—" if item["value"] is None else str(Decimal(item["value"]))
            напечатано = клетки[шапки.index(метка)]
            assert (
                напечатано == ожидание
            ), f"{run_uid}: {имя} = {item['value']!r}, в списке напечатано {напечатано!r}"
        assert клетки[шапки.index("Экземпляр стратегии")] == сырая["inputs"]["strategy_id"]
        assert all(клетки[шапки.index(метка)] for метка in ("Интервал", "Период ряда"))


def test_клетки_сверки_ссылок_пересчитаны_каталогом_манифестов(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Каталог манифестов подключён: четыре строки сверки печатают исход и пустоту словами.

    Пустые перечни носитель сворачивает в общий знак пустоты; без этой пробы клетка могла
    стать пустой строкой или молча пропасть вместе со всей строкой сверки.
    """
    runs = _опубликовать(tmp_path, base_record())
    manifests = tmp_path / "datasets-empty"
    manifests.mkdir()
    _админ_и_каталог(client, store, runs, {DATASETS_DIR_STATE: manifests})
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text
    таблицы = _таблицы(ответ.text)
    assert _клетка(таблицы, "Объявленные половины ссылки", "Исход сверки ссылки") == (
        DATASET_REFERENCE_UNCOVERED,
    ), "исход сверки напечатан не словом носителя"
    for метка in (
        "Датасеты-кандидаты",
        "Поля объявления, которые разошлись",
        "Половины носителя, которые разошлись",
    ):
        assert _клетка(таблицы, "Объявленные половины ссылки", метка) == (
            NO_DATA_LABEL,
        ), f"пустая строка сверки {метка!r} напечатана не общим знаком пустоты"
    блок = next(
        body
        for body in _TABLE_RE.findall(ответ.text)
        if (caption := _CAPTION_RE.search(body))
        and " ".join(caption.group(1).split())[:40].startswith("Объявленные половины ссылки")
    )
    подсказки = len(_HINT_RE.findall(блок))
    assert подсказки == 3, (
        f"пояснений об необъявленных суммах в таблице {подсказки}, ожидалось 3 — признак "
        "«ряд ни с чем не сверялся» напечатан не на своей строке или пропал"
    )
