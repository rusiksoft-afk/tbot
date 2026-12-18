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
from datetime import UTC, datetime, timedelta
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
    _measured_text,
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
from packages.backtest.datasets import (
    DATASET_REFERENCE_DIVERGED,
    DATASET_REFERENCE_IDENTITY_DIVERGED,
    DATASET_REFERENCE_UNCOVERED,
    DatasetError,
    DatasetRow,
    build_manifest,
    run_record_verdict,
    write_manifest,
)
from packages.backtest.fill_model import SPREAD_SOURCES
from packages.backtest.phases import BacktestSetupError
from packages.backtest.run_catalog import (
    CARRIER_SCHEMA,
    NO_DECLARED_CHECKSUM,
    RunCatalogError,
    RunCatalogSetupError,
    RunRecord,
    read_record,
    record_path,
    write_record,
)
from packages.backtest.warnings import (
    PRODUCTION_USE_BLOCKED,
    PRODUCTION_USE_BOUNDARY,
    PRODUCTION_USE_UNMEASURED,
    WARNING_CODES,
    WARNING_DISCLAIMER,
    WARNING_MEASURED_UNITS,
    WARNING_RAISED,
    WARNING_REASON_MODE_NOT_REPORTED,
    WARNING_UNMEASURED,
    WarningItem,
    WarningSetupError,
)
from packages.common.config import Settings
from packages.indicators import Candle
from tests.contract.test_backtest_engine_contract import (
    PAGE_CONTEXT_KEYS_097,
    PAGE_REMAINDER_PAIRS_097,
    PAGE_ROW_LABELS_097,
)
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

#: Третье имя прогона того же ряда: сверка проверяется на двух записях с разными половинами
#: ссылки, а имя обязано быть по грамматике носителя и не совпадать с первыми двумя.
ТРЕТИЙ_UID: Final = "run-2026-12-08-c1"

#: Таблица раздела: подписи колонок и пустая клетка — теми же словами, что и слой подписей.
LIST_LINK_HEADER: Final = "Переход"

#: Служебные имена контекста страниц не имеют права печататься как значения (находка
#: матрицы: пустые значения `_card_base` подменялись строкой с именем другого ключа).
#: Перечень берётся из закрытого реестра контракта — второго списка имён нет.
_CONTEXT_KEY_NAMES: Final = tuple(
    sorted({ключ for ключи in PAGE_CONTEXT_KEYS_097.values() for ключ in ключи})
)


def _ключи_в_тексте(html: str) -> tuple[str, ...]:
    """Служебные имена контекста, напечатанные в видимом тексте страницы словами.

    Поиск словом, а не подстрокой: доменные имена значений (`return_total`,
    `trades_completed`) содержат те же буквы, и подстрока выдала бы ложную находку.
    """
    видимый = _норма(html)
    return tuple(
        ключ
        for ключ in _CONTEXT_KEY_NAMES
        if re.search(rf"\b{re.escape(ключ)}\b", видимый) is not None
    )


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
    # Плашка сверяется целиком: вставленный внутрь знак или другой разделитель — это
    # уже другая фраза, а не то же состояние, оформленное иначе.
    assert (
        _плашка(отсутствующая.text) == CARD_ABSENT_NOTE
    ), f"плашка «записи нет» не равна основанию слоя: {_плашка(отсутствующая.text)!r}"
    # Названное состояние транспорта: клиент сворачивает `..` в пути, и запрос с путевым
    # мусором к маршруту не доходит — `404` отвечает маршрутизатор, а не слой раздела. Ветвь
    # грамматики имени меряется отдельным односегментным именем ниже, иначе «проверили»
    # относилось бы к нормализации адреса клиентом, а не к поведению страницы.
    assert (
        _PAGE_NOTE_RE.findall(вне_грамматики.text) == []
    ), "запрос с путевым мусором доехал до маршрута: проба перестала мерить транспорт"
    чужое_имя = _карточка(client, "run-2026-12-08-A1")
    assert чужое_имя.status_code == ABSENT_STATUS, чужое_имя.text[:300]
    with pytest.raises(RunCatalogSetupError) as отказ_грамматики:
        record_path(runs, "run-2026-12-08-A1")
    assert (
        чужое_имя.text.count(CARD_ABSENT_NOTE) == 1
    ), f"основание «записи нет» напечатано не один раз: {чужое_имя.text[:300]!r}"
    # Сравнение точное, вместе с экранированием разметки: отказ носителя цитирует имя
    # апострофами, а разметка печатает их escape-последовательностью.
    плашка_чужого_имени = _плашка(чужое_имя.text)
    ожидание = _норма(_html_экран(f"{CARD_ABSENT_NOTE} {отказ_грамматики.value}"))
    assert (
        плашка_чужого_имени == ожидание
    ), f"плашка «имя не по грамматике» не равна основанию и отказу:\n{плашка_чужого_имени!r}\n{ожидание!r}"
    assert "A1" in плашка_чужого_имени, "карточка не назвала само отвергнутое имя"
    assert (
        _ключи_в_тексте(чужое_имя.text) == ()
    ), "служебные имена контекста напечатаны как значения"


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

    with pytest.raises(RunCatalogError) as отказ_чтения:
        read_record(runs, FIRST_UID)
    response = _карточка(client, FIRST_UID)
    assert response.status_code == UNREADABLE_STATUS, response.text
    assert _плашка(response.text) == f"{CARD_UNREADABLE_NOTE} {отказ_чтения.value}", (
        "плашка «запись не читается» не равна основанию и отказу носителя: "
        f"{_плашка(response.text)!r}"
    )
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


_PAGE_NOTE_RE = re.compile(r'<p class="page-note">(.*?)</p>', re.S)
_HINT_TEXT_RE = re.compile(r'<p class="field-hint">(.*?)</p>', re.S)


def _html_экран(текст: str) -> str:
    """То же экранирование, что делает разметка: сравнение значения с плашкой точное.

    Отказ носителя цитирует имена апострофами и кавычками, а разметка печатает их
    escape-последовательностями: наивное сравнение строк ловило бы экранирование, а не подмену.
    """
    результат = текст.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return результат.replace("'", "&#39;").replace('"', "&#34;")


def _плашка(html: str) -> str:
    """Плашка состояния карточки: страница печатает две `page-note` — плашку §11.4 и состояние.

    Плашка §11.4 сверяется отдельной пробой, поэтому состояние — это тот блок, который не
    равен эталону; две плашки состояния или ноль — отказ, а не «прочитали сколько смогли».
    """
    блоки = [_норма(текст) for текст in _PAGE_NOTE_RE.findall(html)]
    эталон = _норма(WARNING_DISCLAIMER)
    состояние = [блок for блок in блоки if блок != эталон]
    assert len(блоки) == 2, f"плашек на странице {len(блоки)}, ожидалось две: {блоки}"
    assert len(состояние) == 1, f"плашек состояния {len(состояние)}: {блоки}"
    return состояние[0]


def _пояснения(html: str, заголовок: str, метка: str) -> tuple[str, ...]:
    """Пояснения (`field-hint`) строки таблицы: их текст — тоже значение, а не оформление."""
    for тело in _TABLE_RE.findall(html):
        шапка = _CAPTION_RE.search(тело)
        if шапка is None or not " ".join(шапка.group(1).split())[:40].startswith(заголовок):
            continue
        for строка in _TR_RE.findall(тело):
            метка_строки = _TH_ROW_RE.search(строка)
            if метка_строки and _норма(метка_строки.group(1)) == метка:
                return tuple(_норма(текст) for текст in _HINT_TEXT_RE.findall(строка))
    raise AssertionError(f"строка {метка!r} таблицы {заголовок!r} не найдена")


def _заголовок_карточки(html: str) -> str:
    заголовок = re.search(r"<h1>(.*?)</h1>", html, re.S)
    assert заголовок is not None, "у карточки нет `<h1>`"
    return _норма(заголовок.group(1))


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
    # Второй счёт — реестром контракта: подмена подписи границы другим доменным литералом
    # красит и слой, и страницу, а не только их взаимное сравнение.
    assert _метки(таблицы, "Границы раздела") == tuple(
        граница.replace("&", "&amp;") for граница, _ in PAGE_REMAINDER_PAIRS_097
    ), "подписи границ раздела разошлись с реестром контракта"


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
        таблицы, "Объявленные половины ссылки", "Половина контрольных значений манифеста"
    ) == (
        NO_DECLARED_CHECKSUM,
    ), "необъявленная половина контрольных значений напечатана не словом носителя"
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
        # `ADR-116`: у колонки состояния закрытия своё пояснение на строку (четыре строки
        # перечня), поэтому база переснята с 8 на 12 — ровно добавлением по одному
        # пояснению состояния на каждый код, а не случайным подсказком.
        ожидаемо = 12 if заголовок == "По одному исходу" else 0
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


# ─── состояния карточки и значения раздела по находкам матрицы подмен (`ADR-097`, поправка 1) ───


def test_карточка_без_каталога_записей_называет_ту_же_границу_что_и_список(
    client: TestClient, store: MemoryStore
) -> None:
    """`app.state.backtest_runs_dir` не выставлен: `404` с той же границей, что у списка.

    До пробы ветвь «носителя нет» в карточке не исполнялась: снятая сборка состояния и подмена
    константы в плашке оставляли страницу живой. Пустые значения `_card_base` не имеют права
    напечатать служебное имя контекста вместо границы.
    """
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == ABSENT_STATUS, ответ.text[:300]
    assert _плашка(ответ.text) == f"{CARD_ABSENT_NOTE} {RUNS_DIR_UNSET_NOTE}"
    assert _заголовок_карточки(ответ.text) == "Прогон бэктеста"
    for метка in _CARD_TABLE_MARKS:
        assert метка not in ответ.text, f"таблица {метка!r} напечатана без носителя"
    assert _ключи_в_тексте(ответ.text) == (), "служебные имена контекста напечатаны как значения"


def test_пояснения_носителя_стоят_под_своими_подписями_своими_словами(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Пояснение — часть значения строки: подмена его доменным литералом меняет смысл клетки.

    Читатель теряет основание, по которому клетка пуста или названа состоянием ряда. Сравнение
    идёт по строке таблицы: подпись строки и её `field-hint` неразделимы.
    """
    runs = _опубликовать(tmp_path, base_record())
    манифесты = tmp_path / "каталог-пустой"
    манифесты.mkdir()
    _админ_и_каталог(client, store, runs, {DATASETS_DIR_STATE: манифесты})
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text[:300]

    форма = _пояснения(ответ.text, "Половины значения", "Форма записи")
    assert any(
        "носитель отвергает запись иной формы" in текст for текст in форма
    ), f"основание формы записи не напечатано: {форма}"
    assert any(
        "`ADR-092` п. 3" in текст for текст in форма
    ), f"ссылка на носитель формы записи потеряна: {форма}"

    строка = "Объявленные половины ссылки"
    половины = _пояснения(ответ.text, строка, "Половины носителя, которые разошлись")
    assert any(
        "differing и differing_digests — разные вопросы" in текст for текст in половины
    ), f"разделение двух вопросов сверки не напечатано: {половины}"
    assert any(
        "`ADR-092` п. 2" in текст for текст in половины
    ), f"ссылка на половину носителя потеряна: {половины}"

    таблица = _таблицы(ответ.text)
    клетка = _клетка(таблица, строка, "Сумма строк ряда (объявлена прогоном)")
    assert клетка == (NO_DECLARED_CHECKSUM,), f"незаявленная сумма названа не словом: {клетка}"
    assert _пояснения(ответ.text, строка, "Сумма строк ряда (объявлена прогоном)") == (
        NO_DECLARED_CHECKSUM,
    ), "пояснение незаявленной суммы подменено"


def test_каталог_манифестов_не_настроен_или_посторонняя_запись_названы_карточкой(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Две ветви несостоявшейся сверки: каталога нет — граница, каталог читается отказом — отказ.

    Ни та, ни другая ветвь не исполнялась ни одной пробой. Ловушка на одну ветвь отказа
    (`DatasetSetupError` вместо `DatasetError`) роняла страницу на постороннем файле: читатель
    каталога отказывает и `DatasetManifestError` — классом-соседом.
    """
    запись = base_record()
    runs = _опубликовать(tmp_path, запись)

    _админ_и_каталог(client, store, runs)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text[:300]
    строка = "Объявленные половины ссылки"
    подписант = "Сверка ссылки с каталогом манифестов"
    клетка = _клетка(_таблицы(ответ.text), строка, подписант)
    assert клетка == (NO_DATA_LABEL,), f"несостоявшаяся сверка названа не пустотой: {клетка}"
    assert _пояснения(ответ.text, строка, подписант) == (
        DATASETS_DIR_UNSET_NOTE,
    ), "граница ненастроенного каталога манифестов подменена"

    сломанный = tmp_path / "каталог-сломанный"
    сломанный.mkdir()
    (сломанный / "посторонний.txt").write_text("не датасет", encoding="utf-8")
    with pytest.raises(DatasetError) as отказ_каталога:
        run_record_verdict(сломанный, запись)
    _админ_и_каталог(client, store, runs, {DATASETS_DIR_STATE: сломанный})
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, f"отказ читателя каталога уронил страницу: {ответ.text[:300]}"
    клетка = _клетка(_таблицы(ответ.text), строка, подписант)
    assert клетка == (NO_DATA_LABEL,), f"отказ читателя каталога назван не пустотой: {клетка}"
    assert _пояснения(ответ.text, строка, подписант) == (
        _норма(str(отказ_каталога.value)),
    ), "текст отказа читателя каталога не напечатан вторым счётом"


def _каталог_двух_кандидатов(tmp_path: Path) -> tuple[Path, str, str, str]:
    """Настоящий каталог датасета: два манифеста на одном ряду — кандидатов ровно два.

    Отрезок совпадает с рядом эталонной записи (`INSTR-M1`, сутки, четыре свечи июня): иначе
    сверка сказала бы «отрезка нет» и клеток расхождения страница не напечатала бы вовсе.
    """
    каталог = tmp_path / "датасет-два-кандидата"
    каталог.mkdir()
    начало = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    ряд = tuple(
        DatasetRow(
            instrument_uid="INSTR-M1",
            candle=Candle(
                interval="1d",
                ts=начало + timedelta(days=день),
                open=Decimal("10"),
                high=Decimal("11"),
                low=Decimal("9"),
                close=Decimal("10.5"),
                volume=100 + день,
                is_complete=True,
            ),
        )
        for день in range(4)
    )
    # Отпечатки берём у первого манифеста: запись обязана называть ровно один из двух
    # кандидатов, и второй счёт сверки обязан показать, что назван именно он, а не сосед.
    дескриптор = факты = сумма = ""
    for идентификатор in ("ds-2026-06-a", "ds-2026-06-b"):
        манифест = build_manifest(
            dataset_uid=идентификатор,
            dataset_name="полный ряд 2026-06",
            created_at=начало,
            extract_version="extract-r2",
            source="moscow-issuer",
            rows=ряд,
            interval_lengths={"1d": timedelta(days=1)},
        )
        write_manifest(каталог, манифест)
        if идентификатор == "ds-2026-06-a":
            дескриптор = манифест.digest_descriptor()
            факты = манифест.digest_facts()
            сумма = манифест.facts.rows_sha256
    for значение in (дескриптор, факты, сумма):
        assert значение, "каталог не опубликован целиком"
    return каталог, дескриптор, факты, сумма


def _ссылка(
    запись: RunRecord, дескриптор: str | None, факты: str | None, сумма: str | None
) -> RunRecord:
    """Копия записи с названными половинами манифеста и объявленной суммой ряда."""
    return dataclasses.replace(
        запись,
        dataset=dataclasses.replace(
            запись.dataset,
            manifest_descriptor_sha256=дескриптор,
            manifest_facts_sha256=факты,
            declared_rows_sha256=сумма,
        ),
    )


def test_сверка_при_двух_кандидатах_печатает_полные_перечни_расхождений(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Кандидаты и разошедшиеся половины — перечни через запятую, а не одна подпись.

    На пустом каталоге перечни носителя пусты, и разделитель перечня подменялся другим доменным
    литералом незаметно. Каталог настоящий: два манифеста на одном отрезке, поэтому клетка
    обязана назвать оба идентификатора и обе половины носителя.
    """
    каталог, дескриптор, факты, сумма = _каталог_двух_кандидатов(tmp_path)
    разошёлся = _ссылка(built(run_uid=SECOND_UID), "0" * 64, "1" * 64, сумма)
    runs = _опубликовать(tmp_path, base_record(), разошёлся)
    _админ_и_каталог(client, store, runs, {DATASETS_DIR_STATE: каталог})

    строка = "Объявленные половины ссылки"
    ответ = _карточка(client, разошёлся.run_uid)
    assert ответ.status_code == 200, ответ.text[:300]
    таблица = _таблицы(ответ.text)
    assert _клетка(таблица, строка, "Исход сверки ссылки") == (
        DATASET_REFERENCE_IDENTITY_DIVERGED,
    ), "исход сверки напечатан не словом носителя"
    assert _клетка(таблица, строка, "Датасеты-кандидаты") == (
        "ds-2026-06-a, ds-2026-06-b",
    ), "перечень кандидатов напечатан не списком через запятую"
    assert _клетка(таблица, строка, "Поля объявления, которые разошлись") == (NO_DATA_LABEL,)
    assert _клетка(таблица, строка, "Половины носителя, которые разошлись") == (
        "descriptor, facts",
    ), "перечень разошедшихся половин напечатан не списком через запятую"
    сверка = run_record_verdict(каталог, разошёлся)
    assert (
        сверка.verdict == DATASET_REFERENCE_IDENTITY_DIVERGED
    ), "носитель оценивает ссылку не тем исходом, что напечатан"
    assert _клетка(_таблицы(ответ.text), "Половины значения", "Форма записи") == (CARRIER_SCHEMA,)

    сумма_разошлась = _ссылка(built(run_uid=ТРЕТИЙ_UID), дескриптор, факты, "a" * 64)
    вторая_папка = tmp_path / "второй-набор-записей"
    вторая_папка.mkdir()
    второй_каталог = runs_dir(вторая_папка)
    write_record(второй_каталог, сумма_разошлась)
    _админ_и_каталог(client, store, второй_каталог, {DATASETS_DIR_STATE: каталог})
    ответ = _карточка(client, сумма_разошлась.run_uid)
    assert ответ.status_code == 200, ответ.text[:300]
    таблица = _таблицы(ответ.text)
    assert _клетка(таблица, строка, "Исход сверки ссылки") == (DATASET_REFERENCE_DIVERGED,)
    assert _клетка(таблица, строка, "Поля объявления, которые разошлись") == ("checksum",)
    assert _клетка(таблица, строка, "Половины носителя, которые разошлись") == (NO_DATA_LABEL,)
    assert _клетка(таблица, строка, "Датасеты-кандидаты") == (
        "ds-2026-06-a",
    ), "названный ссылке манифест не отсоединён от второго кандидата"


def test_метрики_списка_при_отсутствующем_значении_печатают_пустоту(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Метрик списка в записи нет: клетки печатают общий знак, а адрес и период — полные.

    Подмена знака пустоты константой статуса или имени метрики на этой ветви не исполнялась:
    на полном наборе метрик обе подмены оставались зелёными.
    """
    исход = base_record()
    скаляры = tuple(
        dataclasses.replace(item, value=None, absent_reason="ряд не дал этого показателя")
        if item.name in ("net_result", "drawdown_max_depth", "trades_completed")
        else item
        for item in исход.metrics.scalars
    )
    пустой = dataclasses.replace(исход, metrics=dataclasses.replace(исход.metrics, scalars=скаляры))
    runs = _опубликовать(tmp_path, пустой)
    _админ_и_каталог(client, store, runs)

    ответ = client.get(BACKTESTS_PATH, headers=_headers())
    assert ответ.status_code == 200, ответ.text[:300]
    шапки, строки = _таблица_списка(ответ.text)
    assert sorted(строки) == [FIRST_UID], "список напечатал не тот прогон"
    клетки = dict(zip(шапки, строки[FIRST_UID], strict=True))
    for метка in ("Чистая прибыль", "Максимальная просадка", "Сделок"):
        assert клетки[метка] == NO_DATA_LABEL, f"клетка {метка!r}: {клетки[метка]!r}"
    assert _ссылки_списка(ответ.text) == [FIRST_UID], "адрес строки списка потерян"
    assert клетки["Период ряда"] == (
        f"{human_moment(пустой.dataset.first_bar_ts)} — {human_moment(пустой.dataset.last_bar_ts)}"
    ), "период ряда собран не из отрезка записи"
    карточка = _карточка(client, FIRST_UID)
    assert (
        клетки["Интервал"]
        == _клетка(_таблицы(карточка.text), "Объявленные половины ссылки", "Интервал")[0]
    ), "интервал строки списка разошёлся с интервалом карточки"
    for статус in (str(ABSENT_STATUS), str(UNREADABLE_STATUS)):
        assert статус not in ответ.text, f"статус {статус} напечатан клеткой значения"


def test_ряд_метрик_с_причиной_отсутствия_печатает_её_клеткой(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Ряд без точек обязан назвать причину: пустая строка молчала бы о несостоявшемся ряде."""
    исход = base_record()
    ряды = tuple(
        dataclasses.replace(item, points=(), absent_reason="ряд не построен: сделок не было")
        if item.name == "daily_returns"
        else item
        for item in исход.metrics.series
    )
    пустой_ряд = dataclasses.replace(исход, metrics=dataclasses.replace(исход.metrics, series=ряды))
    runs = _опубликовать(tmp_path, пустой_ряд)
    _админ_и_каталог(client, store, runs)

    ответ = _карточка(client, пустой_ряд.run_uid)
    assert ответ.status_code == 200, ответ.text[:300]
    сырые = {
        item["name"]: item
        for item in _сырая_запись(runs, пустой_ряд.run_uid)["outcome"]["metrics"]["series"]
    }
    метки, клетки = _ищ(_таблицы(ответ.text), "Ряды метрик")
    порядок = dict(zip(метки, клетки, strict=True))
    assert len(порядок) == len(сырые), "таблица рядов печатает не все ряды записи"
    for имя, сырой in сырые.items():
        ожидание = (str(len(сырой["points"])), сырой["unit"], сырой["absent_reason"] or "")
        assert порядок[имя] == ожидание, f"{имя}: напечатано {порядок[имя]!r}, в файле {сырой!r}"
    assert (
        порядок["daily_returns"][2] == "ряд не построен: сделок не было"
    ), f"причина отсутствия ряда не напечатана: {порядок['daily_returns']!r}"


def test_служебные_имена_контекста_не_печатаются_как_значения(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Ни одно имя ключа контекста не имеет права попасть в текст страницы.

    Значения по умолчанию `_card_base` (`gate_label`, `gate_class`, `gate_boundary`,
    `formula_note`, `gaps_note`) подменялись строкой с именем другого ключа — страница печатала
    служебное имя вместо границы. Проба читает список, карточку и состояние «носителя нет»; после
    поправки 1 к `ADR-097` пустых значений гейта в каркасе нет, а имена трёх строк гейта
    по-прежнему печатает только здоровая ветвь карточки.
    """
    runs = _опубликовать(tmp_path, base_record())
    _админ_и_каталог(client, store, runs)
    ответы = [client.get(BACKTESTS_PATH, headers=_headers()), _карточка(client, FIRST_UID)]
    # Третья страница — состояние «носителя нет»: каталог снимается из состояния приложения,
    # иначе проба читала бы те же две страницы дважды.
    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, None)
    _войти_до_full(client, store, ADMIN_LOGIN)
    ответы.append(_карточка(client, FIRST_UID))
    for ответ in ответы:
        assert ответ.status_code in (200, ABSENT_STATUS), ответ.text[:200]
        assert (
            _ключи_в_тексте(ответ.text) == ()
        ), f"служебные имена контекста напечатаны как значения: {ответ.status_code}"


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


def test_половины_манифеста_с_значениями_печатаются_своими_отпечатками(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Здоровая ссылка: три отпечатка печатаются каждым своим значением, пояснений нет.

    На эталонной записи все три клетки объявленной пустоты совпадают со словом
    `NO_DECLARED_CHECKSUM`, поэтому подмена одной константы другой и сдвинутая ветвь `or`
    оставались зелёными: проба читала только пустоту. Здесь каждая клетка сверяется со своим
    отпечатком из манифеста, а строка суммы обязана остаться без пояснения — «пояснения о
    необъявленной сумме» под объявленным значением быть не может.
    """
    каталог, дескриптор, факты, сумма = _каталог_двух_кандидатов(tmp_path)
    запись = _ссылка(built(run_uid=SECOND_UID), дескриптор, факты, сумма)
    runs = _опубликовать(tmp_path, base_record(), запись)
    _админ_и_каталог(client, store, runs, {DATASETS_DIR_STATE: каталог})

    ответ = _карточка(client, запись.run_uid)
    assert ответ.status_code == 200, ответ.text[:300]
    таблицы = _таблицы(ответ.text)
    строка = "Объявленные половины ссылки"
    assert _клетка(таблицы, строка, "Сумма строк ряда (объявлена прогоном)") == (
        сумма,
    ), "объявленная сумма ряда напечатана не отпечатком манифеста"
    assert _клетка(таблицы, строка, "Половина описания манифеста") == (
        дескриптор,
    ), "половина описания напечатана не своим отпечатком"
    assert _клетка(таблицы, строка, "Половина контрольных значений манифеста") == (
        факты,
    ), "половина контрольных значений напечатана не своим отпечатком"
    assert (
        NO_DECLARED_CHECKSUM not in ответ.text
    ), "слово «не объявлено» напечатано там, где значение объявлено"
    assert (
        _пояснения(ответ.text, строка, "Сумма строк ряда (объявлена прогоном)") == ()
    ), "под объявленной суммой напечатано пояснение о её отсутствии"
    сверка = run_record_verdict(каталог, запись)
    assert _клетка(таблицы, строка, "Исход сверки ссылки") == (
        сверка.verdict,
    ), "исход сверки напечатан не тем словом, что даёт каталог"
    assert _клетка(таблицы, "Половины значения", "Форма записи") == (CARRIER_SCHEMA,)


def test_состояние_карточки_не_печатает_блок_допуска_а_здоровая_карточка_печатает(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Блок допуска `§11.4` живёт только в ветви «значения есть».

    Каркас контекста держал пустые значения строк гейта; разметка печатает их лишь там, где
    здоровый контур подставляет свои, а на странице состояния блок не печатается вовсе.
    Без этой пробы «значение по умолчанию» нельзя отличить от напечатанного значения: ряд
    матрицы подмен по таким значениям не краснел ничем (`ADR-097` поправка 1 п. 6).
    """
    runs = _опубликовать(tmp_path, base_record())
    _админ_и_каталог(client, store, runs)
    healthy = _карточка(client, FIRST_UID)
    assert healthy.status_code == 200, healthy.text[:300]
    assert "Допуск в торговлю" in healthy.text
    допуск = base_record().warnings.production_use
    assert f">{PRODUCTION_USE_LABELS[допуск]}<" in healthy.text, "допуск напечатан не своим словом"
    класс = PRODUCTION_USE_CSS_CLASSES[допуск]
    assert f'class="{класс}"' in healthy.text, "класс строки допуска напечатан не своим классом"
    assert base_record().warnings.boundary in healthy.text, "граница гейта не напечатана"

    setattr(cast(FastAPI, client.app).state, RUNS_DIR_STATE, None)
    _войти_до_full(client, store, ADMIN_LOGIN)
    state = _карточка(client, FIRST_UID)
    assert state.status_code == ABSENT_STATUS, state.text[:200]
    assert RUNS_DIR_UNSET_NOTE in state.text
    assert (
        "Допуск в торговлю" not in state.text
    ), "страница состояния напечатала блок допуска, которого там быть не может"


def test_правило_модели_без_числа_носитель_записи_не_публикует(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Ветвь пустоты у постоянного спреда недосяжна для опубликованной записи: отказ носителю.

    Клетка раздела печатает общий знак пустоты, если числа нет, но модель исполнения отказывает
    обоим законным источникам спреда без числа (`orderbook` — отложенный носитель, `constant_bps`
    — нужно целое ≥ 0), поэтому опубликованной записи с `null` в этом поле не бывает. Ряд матрицы
    подмен по этой ветви назван здесь же, а не оставлен без ответа: пробой доказано, что
    предпосылка ветви не строится ни одним законным набором (`ADR-097` поправка 1 п. 7).
    """
    исход = base_record()
    for источник in SPREAD_SOURCES:
        with pytest.raises(BacktestSetupError):
            dataclasses.replace(
                исход,
                fill_model=dataclasses.replace(
                    исход.fill_model, spread_source=источник, spread_constant_bps=None
                ),
            )
    runs = _опубликовать(tmp_path, исход)
    _админ_и_каталог(client, store, runs)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text[:300]
    сырая = _сырая_запись(runs, FIRST_UID)
    числа = {item["name"]: item["value"] for item in сырая["inputs"]["fill_model"]}
    assert isinstance(
        числа["spread_constant_bps"], int
    ), "файл прогона без числа постоянного спреда"
    assert _клетка(_таблицы(ответ.text), "Правила модели", "Постоянный спред, б.п.") == (
        str(числа["spread_constant_bps"]),
    ), "число постоянного спреда напечатано не своим значением"
    assert (
        NO_DATA_LABEL
        not in _клетка(_таблицы(ответ.text), "Правила модели", "Постоянный спред, б.п.")[0]
    )


def test_клетка_номера_кода_не_имеет_права_напечатать_пустую_единицу(
    client: TestClient, store: MemoryStore, tmp_path: Path
) -> None:
    """Ветка «единицы нет» в слое недосяжна за `WarningItem.__post_init__` (ряд `P047`).

    Матрица подмен `ADR-117` показала зелёным снятие предиката `item.unit is None` в
    `_measured_text`: оффлайн-набор не строит ни одного законного предмета кода с числом и без
    единицы, поэтому у ветви не было производителя. Держатель — предпосылка, запертая здесь же:
    конструктор кода отказывает и на паре «число без единицы» для кода без закреплённой единицы,
    и на паре «число с чужой единицей» (в том числе с пустой) для трёх кодов с закреплённой
    единицей. Значит у напечатанной клетки достижимы ровно две формы — общий знак пустоты и
    «число + закреплённая единица», а написания «единицы нет» в ответе раздела быть не может.
    Приём `ADR-097` поправка 1 п. 7 (недостижимая страховка заперта посылкой) и `ADR-115`.
    """
    # Ряд `K1059` матрицы `ADR-117`: переключатель «проценты / секунды» читался зелёным,
    # потому что ветвь `else` недосяжна: «проценты» нет среди закреплённых единиц.
    # Посылка заперта этим высказыванием, иначе переключатель не отвечал бы ни за что.
    assert "проценты" not in set(WARNING_MEASURED_UNITS.values()), (
        "«проценты» появилось среди закреплённых единиц, и ветвь `else` переключателя"
        " единиц стала достижима"
    )
    for код, единица in WARNING_MEASURED_UNITS.items():
        with pytest.raises(WarningSetupError):
            WarningItem(
                code=код,
                verdict=WARNING_RAISED,
                measured=Decimal("1"),
                unit=None,
                reasons=(),
                detail="число",
            )
        with pytest.raises(WarningSetupError):
            WarningItem(
                code=код,
                verdict=WARNING_RAISED,
                measured=Decimal("1"),
                unit="проценты" if единица != "проценты" else "секунды",
                reasons=(),
                detail="число",
            )
    for код, единица in WARNING_MEASURED_UNITS.items():
        if единица is None:
            предмет = WarningItem(
                code=код,
                verdict=WARNING_UNMEASURED,
                measured=None,
                unit=None,
                reasons=(WARNING_REASON_MODE_NOT_REPORTED,),
                detail="режим не доложен",
            )
            assert (
                _measured_text(предмет) == NO_DATA_LABEL
            ), f"{код}: код без числа печатает не общий знак пустоты, а {_measured_text(предмет)!r}"
        else:
            предмет = WarningItem(
                code=код,
                verdict=WARNING_RAISED,
                measured=Decimal("1"),
                unit=единица,
                reasons=(),
                detail="число",
            )
            assert (
                _measured_text(предмет) == f"1 {единица}"
            ), f"{код}: клетка числа потеряла закреплённую единицу: {_measured_text(предмет)!r}"
        assert "единицы нет" not in _measured_text(
            предмет
        ), f"{код}: законный предмет напечатал написание недосяжной ветви слоя"
    runs = _опубликовать(tmp_path, base_record())
    _админ_и_каталог(client, store, runs)
    ответ = _карточка(client, FIRST_UID)
    assert ответ.status_code == 200, ответ.text[:300]
    assert (
        "единицы нет" not in ответ.text
    ), "карточка прогона напечатала написание недосяжной ветви `_measured_text`"


def test_пояснения_ищут_таблицу_по_подписи_шапки() -> None:
    """Ряд `B1066` матрицы `ADR-117`: помощник `_пояснения` отфильтровывал таблицы подписью
    шапки через `or`, а снятие фильтра (`or` → `and`) отправляло поиск в первую таблицу —
    пробы этого не замечали, потому что на живых страницах искомая таблица шла первой.
    Синтетическая страница держит две таблицы с одинаковой меткой строки; подпись у каждой
    своя, и помощник обязан вернуть пояснения только своей таблицы."""
    html = (
        '<table class="data-table"><caption>Чужая таблица</caption>'
        '<tr><th scope="row">Метка</th>'
        '<td><p class="field-hint">из чужой таблицы</p></td></tr></table>'
        '<table class="data-table"><caption>Нужная таблица</caption>'
        '<tr><th scope="row">Метка</th>'
        '<td><p class="field-hint">из нужной таблицы</p></td></tr></table>'
    )
    assert _пояснения(html, "Нужная таблица", "Метка") == (
        "из нужной таблицы",
    ), "помощник взял пояснения из таблицы, чья подпись не названа запросом"
    assert _пояснения(html, "Чужая таблица", "Метка") == (
        "из чужой таблицы",
    ), "та же метка в другой таблице вернула чужой набор — подпись шапки не различается"
