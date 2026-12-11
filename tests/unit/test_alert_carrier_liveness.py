"""Оффлайновые пробы замера живости носителя `SYSTEM`-алертов (`ADR-052`, `ADR-037`, `T-716`).

Граница набора: живого обращения к Actions API здесь нет ни на одной пробе. Живая половина — шаг
job'а `carrier-liveness` в `ci.yml` (её сторожит контракт `tests/contract/test_ci_workflows.py`),
а тут проверяется правило, по которому строится вердикт: закрытые ярусы и коды, граница порога,
признаки «планового и состоявшегося» прогона, отказ замера вместо зелёного ответа, коды возврата
CLI и то, что значение авторизации не утекает в вывод. Оффлайном обязано краснеть всё, что можно
испортить одним символом в политике: порог, фильтр события, способ выбрать свежий прогон, разбор
момента.

Почему это мерится именно так. Носитель алертов, принятый `ADR-037`, краснеет только если прогон
запустился. Пропуск слота планировщиком не даёт ни красного прогона, ни письма — поэтому guard
сверяет возраст последнего успешного планового прогона, и единственное число в нём (36 ч) обязано
быть проверяемым: «порог в сутки дал бы ложный отказ» — не мнение, а замер `docs/HANDOFF.md`
§1.110, и он записан пробой ниже.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qs, urlsplit

from tests.paths import ROOT, load_script

CARRIER = load_script("alert_carrier_liveness")
TOOL: Final = ROOT / "scripts" / "alert_carrier_liveness.py"

#: Момент замера всех оффлайновых проб. Часы условные и осознанные: возраст — пара «момент прогона
#: − момент замера», поэтому фиксированный момент делает границы точными, а пробы — воспроизводимыми.
NOW: Final = datetime(2026, 12, 5, 3, 17, tzinfo=UTC)


def _run(
    run_id: int,
    *,
    hours_ago: float,
    event: str = CARRIER.LIVENESS_EVENT,
    status: str = CARRIER.LIVENESS_STATUS,
    conclusion: str = CARRIER.LIVENESS_CONCLUSION,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Строка перечня прогонов в той же форме, что отдаёт Actions API."""

    moment = (
        created_at if created_at is not None else (NOW - timedelta(hours=hours_ago)).isoformat()
    )
    return {
        "id": run_id,
        "created_at": moment,
        "event": event,
        "status": status,
        "conclusion": conclusion,
        "head_branch": "main",
    }


def _cli(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Запустить CLI замера так, как его запускает CI: файлом по пути, вывод в UTF-8.

    Кодовая страница консоли Windows (cp866) ломает чтение кириллического вердикта, поэтому
    окружение получает `PYTHONUTF8`/`PYTHONIOENCODING` — тот же приём, что в `tests.paths.run_text`.
    Собственное окружение здесь нужно ещё и потому, что часть проб подменяет адрес API и
    переменную авторизации.
    """

    merged = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", **(env or {})}
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=ROOT,
        env=merged,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def test_реестр_имён_порога_и_кодов_замкнут_в_политике() -> None:
    """Имя носителя, имя job'а, порог, ярусы и коды — один модуль и закрытые перечни.

    Порог назван числом в тесте намеренно: это решение заказчика (пакет `37a4a810-…`, ответ
    `perimeter_liveness_final`) с основанием в замере §1.110, и само произвольное изменение числа
    обязано краснеть, а не тихо менять поведение гейта.
    """

    assert CARRIER.LIVENESS_MAX_AGE_HOURS == 36
    assert CARRIER.ALERT_CARRIER_WORKFLOW == "perimeter-tls"
    assert CARRIER.CARRIER_WORKFLOW_FILE == "perimeter-tls.yml"
    assert CARRIER.CARRIER_LIVENESS_CI_JOB == "carrier-liveness"
    assert CARRIER.LIVENESS_EVENT == "schedule"
    assert CARRIER.LIVENESS_STATUS == "completed"
    assert CARRIER.LIVENESS_CONCLUSION == "success"
    assert CARRIER.AUTH_ENV == "GITHUB_TOKEN"

    verdicts = list(CARRIER.LIVENESS_VERDICTS)
    assert len(verdicts) == 4, f"ярусов живости ожидалось четыре, найдено {verdicts}"
    assert len(set(verdicts)) == len(verdicts), f"ярусы живости дублируются: {verdicts}"
    codes = {CARRIER.CODE_OK, CARRIER.CODE_ARGS, CARRIER.CODE_LIVENESS, CARRIER.CODE_UNMEASURED}
    assert codes == {0, 2, 3, 4}, (
        "коды возврата замкнуты множеством {0, 2, 3, 4}: единица занята `scripts/audit_verify.py`, "
        f"а сейчас здесь {sorted(codes)}"
    )


def test_возраст_до_границы_зелёный_после_границы_отказ() -> None:
    """Ровно порог — ещё не просрочка; час сверх порога — отказ.

    Граница открыта с одной стороны (`возраст > порога`), и различие должно быть видно пробой:
    иначе «западывание на сутки» и «на сутки плюс секунда» стали бы одним ответом, а перенос
    границы на знак сравнения — тихим ослаблением guard'а.
    """

    for hours_ago, verdict, code in (
        (0.0, CARRIER.LIVENESS_OK, CARRIER.CODE_OK),
        (24.0, CARRIER.LIVENESS_OK, CARRIER.CODE_OK),
        (35.9, CARRIER.LIVENESS_OK, CARRIER.CODE_OK),
        (36.0, CARRIER.LIVENESS_OK, CARRIER.CODE_OK),
        (36.0 + 1.0 / 3600.0, CARRIER.LIVENESS_STALE, CARRIER.CODE_LIVENESS),
        (60.0, CARRIER.LIVENESS_STALE, CARRIER.CODE_LIVENESS),
    ):
        report = CARRIER.evaluate_carrier_runs(
            [_run(1, hours_ago=hours_ago)], now=NOW, source=CARRIER.SOURCE_FACTS
        )
        assert report.verdict == verdict, f"возраст {hours_ago} ч: {report.verdict}"
        assert report.exit_code == code
        assert report.newest is not None
        if verdict == CARRIER.LIVENESS_OK:
            assert (report.hours_left or 0.0) >= 0.0
        else:
            assert (report.hours_left or 0.0) < 0.0
            assert report.reasons, "красный вердикт без названной причины"


def test_западздывание_планировщика_не_красит_замер_а_порог_в_сутки_покраснел_бы() -> None:
    """Число 36 ч держит фактический разброс планировщика GitHub (замер §1.110).

    Замер: слот `cron: 17 3 * * *` (03:17 UTC), прогон стартовал в 04:23:50 UTC — запаздывание
    ≈67 минут; пауза между двумя плановыми прогонами — 25 ч 57 мин. Порог «ровно сутки» дал бы
    ложнокрасный verdict на штатном запаздывании, поэтому проба держит оба числа.
    """

    late_slot = datetime(2026, 12, 4, 4, 23, 50, tzinfo=UTC)
    previous_slot = datetime(2026, 12, 3, 2, 26, 16, tzinfo=UTC)
    document = {
        "workflow_runs": [
            _run(2, hours_ago=0.0, created_at=late_slot.isoformat()),
            _run(1, hours_ago=0.0, created_at=previous_slot.isoformat()),
        ]
    }

    measured = datetime(2026, 12, 5, 5, 30, tzinfo=UTC)
    report = CARRIER.evaluate_carrier_runs(document, now=measured, source=CARRIER.SOURCE_FACTS)
    assert (
        report.verdict == CARRIER.LIVENESS_OK
    ), f"западывание планировщика окрасилось: возраст {report.age_hours} ч"
    assert (
        25.0 < (report.age_hours or 0.0) < 26.0
    ), f"возраст прогона {report.age_hours} ч не похож на замер §1.110 (25 ч 57 мин)"

    strict = CARRIER.evaluate_carrier_runs(
        document, now=measured, source=CARRIER.SOURCE_FACTS, max_age_hours=24
    )
    assert strict.verdict == CARRIER.LIVENESS_STALE, (
        "порог в сутки не покраснел бы на штатном запаздывании: проверка перестала бы отличать "
        "ложный отказ от настоящего пропуска слота"
    )


def test_признаки_состоявшегося_слота_замкнуты_тремя_значениями() -> None:
    """Любое другое событие, статус или итог — «слота не было», а не «слот был и прошёл».

    Расширение фильтров (например «сойдёт и прогон от push») превращает guard живости в проверку
    «в репозитории что-то бегало»: он оставался бы зелёным при полностью снятом расписании.
    """

    variants = [
        ("push", CARRIER.LIVENESS_STATUS, CARRIER.LIVENESS_CONCLUSION),
        ("pull_request", CARRIER.LIVENESS_STATUS, CARRIER.LIVENESS_CONCLUSION),
        ("workflow_dispatch", CARRIER.LIVENESS_STATUS, CARRIER.LIVENESS_CONCLUSION),
        (CARRIER.LIVENESS_EVENT, CARRIER.LIVENESS_STATUS, "failure"),
        (CARRIER.LIVENESS_EVENT, CARRIER.LIVENESS_STATUS, "cancelled"),
        (CARRIER.LIVENESS_EVENT, CARRIER.LIVENESS_STATUS, "skipped"),
        (CARRIER.LIVENESS_EVENT, CARRIER.LIVENESS_STATUS, ""),
        (CARRIER.LIVENESS_EVENT, "in_progress", ""),
        (CARRIER.LIVENESS_EVENT, "queued", ""),
        (CARRIER.LIVENESS_EVENT, "requested", ""),
    ]
    for event, status, conclusion in variants:
        report = CARRIER.evaluate_carrier_runs(
            [_run(7, hours_ago=1.0, event=event, status=status, conclusion=conclusion)],
            now=NOW,
            source=CARRIER.SOURCE_FACTS,
            max_age_hours=10_000,
        )
        assert report.verdict == CARRIER.LIVENESS_MISSING, (
            f"прогон event={event!r} status={status!r} conclusion={conclusion!r} принят за "
            "состоявшийся плановый слот"
        )
        assert report.exit_code == CARRIER.CODE_LIVENESS
        assert report.runs_matched == 0


def test_свежий_прогон_не_от_расписания_не_закрывает_пропущенный_слот() -> None:
    """Зелёный CI от push не доказывает, что ежедневный слот состоялся.

    Класс дефекта, ради которого guard и заведён: носитель алертов молчит, а конвейер живёт. Если
    бы guard засчитывал любые прогоны, он оставался бы зелёным ровно в тот момент, когда
    планировщик снял `schedule`.
    """

    document = [
        _run(11, hours_ago=1.0, event="push"),
        _run(10, hours_ago=40.0),
    ]
    report = CARRIER.evaluate_carrier_runs(document, now=NOW, source=CARRIER.SOURCE_FACTS)
    assert (
        report.verdict == CARRIER.LIVENESS_STALE
    ), "свежий прогон от push закрыл отсутствие планового слота"
    assert report.runs_seen == 2
    assert report.runs_matched == 1
    newest = report.newest
    assert newest is not None, "в отчёте нет строки свежего прогона"
    assert newest.run_id == 10, "для свежести выбран другой прогон"

    only_push = CARRIER.evaluate_carrier_runs(
        [_run(11, hours_ago=1.0, event="push")], now=NOW, source=CARRIER.SOURCE_FACTS
    )
    assert only_push.verdict == CARRIER.LIVENESS_MISSING
    assert only_push.exit_code == CARRIER.CODE_LIVENESS


def test_свежесть_ищется_по_моменту_а_не_по_порядку_строк_или_по_номеру() -> None:
    """Порядок строк в ответе API — не часть контракта; правило — «самый свежий состоявшийся».

    Подмена «первая подходящая строка» или «максимум по id» выглядела бы зелёной на одном примере
    и краснела бы на реальном ответе, где строки идут в ином порядке, чем моменты.
    """

    document = [
        _run(20, hours_ago=40.0),  # старый, но подходящий — первой строкой
        _run(21, hours_ago=5.0),  # самый свежий состоявшийся
        _run(22, hours_ago=1.0, status="in_progress"),  # новый слот ещё идёт
        _run(19, hours_ago=100.0),  # id меньше, возраст больше
    ]
    report = CARRIER.evaluate_carrier_runs(document, now=NOW, source=CARRIER.SOURCE_FACTS)
    assert report.verdict == CARRIER.LIVENESS_OK, (
        f"свежий прогон не найден по моменту: вердикт {report.verdict}, возраст "
        f"{report.age_hours} ч"
    )
    newest = report.newest
    assert newest is not None, "в отчёте нет строки свежего прогона"
    assert newest.run_id == 21, "для свежести выбран другой прогон"
    assert (
        report.runs_matched == 3
    ), "в зачёт попал незавершённый прогон или потерялась подходящая строка"


def test_несостоявшийся_замер_не_бывает_зелёным() -> None:
    """Документ чужой формы, неразобранный момент и пустой перечень — три разных ответа.

    `LIVENESS_MISSING` и `LIVENESS_UNMEASURED` разведены: «слота не было» требует действий по
    расписанию, «замер не состоялся» — действий по самому замеру. Оба красные, но не одинаковые, и
    ни один не имеет права выглядеть зелёным.
    """

    for document in (None, "не документ", 42, {}, {"workflow_runs": "не список"}):
        report = CARRIER.evaluate_carrier_runs(document, now=NOW, source=CARRIER.SOURCE_FACTS)
        assert report.verdict == CARRIER.LIVENESS_UNMEASURED, f"чужая форма: {document!r}"
        assert report.exit_code == CARRIER.CODE_UNMEASURED
        assert report.reasons, f"отказ замера без причины: {document!r}"

    unparsed = CARRIER.evaluate_carrier_runs(
        [_run(31, hours_ago=0.0, created_at="позавчера")], now=NOW, source=CARRIER.SOURCE_FACTS
    )
    assert (
        unparsed.verdict == CARRIER.LIVENESS_UNMEASURED
    ), "прогон с неразобранным моментом не превратился в «значения нет»"
    assert unparsed.exit_code == CARRIER.CODE_UNMEASURED

    empties: tuple[object, ...] = ([], {"workflow_runs": []})
    for empty in empties:
        report = CARRIER.evaluate_carrier_runs(empty, now=NOW, source=CARRIER.SOURCE_FACTS)
        assert report.verdict == CARRIER.LIVENESS_MISSING, f"пустой перечень: {empty!r}"
        assert report.exit_code == CARRIER.CODE_LIVENESS
        assert report.runs_seen == 0


def test_запись_без_признаков_не_получает_значений_по_умолчанию() -> None:
    """Строка без полей `event`/`status`/`conclusion` не считается плановым прогоном.

    Значение по умолчанию (`event = "schedule"`) сделало бы из обрывка ответа доказательство
    состоявшегося слота. Строки чужой формы при этом попадают в «прочитано», но не в «подходит».
    """

    document: list[Any] = [
        {"id": 5, "created_at": NOW.isoformat()},
        "не запись",
        {"created_at": NOW.isoformat(), "event": None, "status": None, "conclusion": None},
    ]
    report = CARRIER.evaluate_carrier_runs(document, now=NOW, source=CARRIER.SOURCE_FACTS)
    assert report.verdict == CARRIER.LIVENESS_MISSING
    assert report.runs_seen == 3
    assert report.runs_matched == 0


def test_причина_отсутствия_слота_называет_каждый_признак_своим_значением() -> None:
    """Отказ «состоявшегося слота нет» обязан называть три признака их же значениями.

    Находка матрицы подмен среза (`ADR-052` поправка 1): шесть подмен констант признаков внутри
    текста причины (`S66`…`S71`) оставались зелёными — проза отказа собиралась константами
    политики, но ни одна проба её не читала, поэтому перестановка значений (`event=completed`,
    `status=schedule`, `conclusion=schedule`) выглядела правдоподобно и при этом врала оператору:
    он искал бы прогон с событием `completed`. Признак обязан называться своим значением, и проба
    сверяет это по обоим направлениям — наличие своего значения и отсутствие чужого.
    """

    report = CARRIER.evaluate_carrier_runs([], now=NOW, source=CARRIER.SOURCE_FACTS)
    assert report.verdict == CARRIER.LIVENESS_MISSING, "пустой перечень обязан быть «слота не было»"
    text = " | ".join(report.reasons)

    own = {
        "event": CARRIER.LIVENESS_EVENT,
        "status": CARRIER.LIVENESS_STATUS,
        "conclusion": CARRIER.LIVENESS_CONCLUSION,
    }
    for name, value in own.items():
        pair = f"{name}={value}"
        assert pair in text, f"причина отказа не называет {pair}: {text}"

    values = sorted(set(own.values()))
    assert len(values) == 3, "значения трёх признаков обязаны различаться, иначе проба пуста"
    for name, value in own.items():
        for foreign in values:
            if foreign == value:
                continue
            crossed = f"{name}={foreign}"
            assert crossed not in text, f"причина отказа приписывает {name} чужое значение: {text}"


def test_причина_просрочки_только_у_красного_вердикта_и_называет_порог() -> None:
    """Зелёный ответ не имеет права объяснять просрочку, а красный обязан назвать порог числом.

    Находка матрицы (`C15`): ветвь добавления причины свёрнутая в `True` не меняла ни вердикта,
    ни код — они решаются переменной `stale`, — и потому оставалась зелёной. Слово «старше
    порога» при зелёном вердикте означало бы отчёт, который сам себя обвиняет, а число порога в
    причине — единственное место, где оператор видит, против какой границы меряется возраст
    (порог объявлен политикой, поэтому проба читает его у политики, а не держит литералом).
    """

    fresh = CARRIER.evaluate_carrier_runs(
        [_run(41, hours_ago=4.0)], now=NOW, source=CARRIER.SOURCE_FACTS
    )
    assert fresh.verdict == CARRIER.LIVENESS_OK
    fresh_text = " | ".join(fresh.reasons)
    assert "старше порога" not in fresh_text, f"зелёный ответ объясняет просрочку: {fresh_text}"

    overdue = CARRIER.evaluate_carrier_runs(
        [_run(42, hours_ago=60.0)], now=NOW, source=CARRIER.SOURCE_FACTS
    )
    assert overdue.verdict == CARRIER.LIVENESS_STALE
    overdue_text = " | ".join(overdue.reasons)
    assert "старше порога" in overdue_text, f"красный ответ не называет просрочку: {overdue_text}"
    threshold = f"{CARRIER.LIVENESS_MAX_AGE_HOURS:g}"
    assert (
        threshold in overdue_text
    ), f"причина просрочки не называет порог политики {threshold}: {overdue_text}"

    custom = CARRIER.evaluate_carrier_runs(
        [_run(43, hours_ago=30.0)], now=NOW, source=CARRIER.SOURCE_FACTS, max_age_hours=12.5
    )
    assert custom.verdict == CARRIER.LIVENESS_STALE
    custom_text = " | ".join(custom.reasons)
    assert "12.5" in custom_text, f"причина просрочки не называет порог вызова 12.5: {custom_text}"


def test_отказ_замера_из_за_моментов_называет_оба_счёта_строк() -> None:
    """«Замер не состоялся» из-за моментов обязан назвать прочитанные и подходящие строки числом.

    Находка матрицы (`N43`): счётчик подходящих строк в этом ответе прирастал единицей, и подмена
    `+= 1` → `+= 2` оставалась зелёной — вердикт и код от числа не зависят, а оператору оно
    нужно: по нему видно, сколько прогонов отбрасывает разбор момента. Оба счёта сверяются
    отдельно, потому что у этого ответа `runs_matched` называет подходящие с неразобранным
    моментом строки, а не «подходящие вообще».
    """

    document = [
        _run(51, hours_ago=0.0, created_at="позавчера"),
        _run(52, hours_ago=0.0, created_at="не момент"),
        _run(53, hours_ago=0.0, status="in_progress"),
    ]
    report = CARRIER.evaluate_carrier_runs(document, now=NOW, source=CARRIER.SOURCE_FACTS)
    assert report.verdict == CARRIER.LIVENESS_UNMEASURED
    assert report.exit_code == CARRIER.CODE_UNMEASURED
    assert report.runs_seen == 3, f"счёт прочитанных строк разъехался: {report.runs_seen}"
    assert report.runs_matched == 2, (
        "счёт строк с неразобранным моментом разъехался: "
        f"{report.runs_matched} при двух строках с неподходящим моментом"
    )


def test_разбор_момента_требует_часовой_пояс() -> None:
    """`Z` и смещение разбираются, наивное время и мусор — нет.

    Наивный момент означал бы, что возраст считается в поясе машины: на раннёре это UTC, на
    dev-машине заказчика — UTC+5, и одно и то же состояние получало бы два разных вердикта.
    """

    assert CARRIER.parse_moment("2026-12-04T04:23:50Z") == datetime(
        2026, 12, 4, 4, 23, 50, tzinfo=UTC
    )
    assert CARRIER.parse_moment("2026-12-04T07:23:50+03:00") == datetime(
        2026, 12, 4, 4, 23, 50, tzinfo=UTC
    )
    for broken in ("2026-12-04T04:23:50", "", "   ", "позавчера", "2026-13-40T99:99:99Z"):
        assert CARRIER.parse_moment(broken) is None, f"момент {broken!r} принят разобранным"


def test_адрес_запроса_держит_событие_носителя_а_не_признаки_состоятельности() -> None:
    """Запрос строится политикой: файл носителя, `event=schedule`, потолок — и больше ничего.

    Признак `status` из адреса убран по живому замеру (`ADR-052` поправка 1, 2026-12-11): адрес с
    `status=completed` не отдал прогон, который Actions API по адресу самого прогона показывает
    разобранным и зелёным, а повтор того же адреса через несколько секунд его отдал. Серверный
    фильтр состояния поэтому теряет самый свежий состоявшийся слот, и guard краснеет на работающем
    носителе. Отбор «плановый и состоявшийся» остаётся на клиентском предикате, поэтому адрес не
    имеет права ни сужать перечень по состоянию, ни расширять его по событию: без `event=schedule`
    guard превратился бы в подсчёт любой активности репозитория.
    """

    url = CARRIER.carrier_runs_url("https://api.github.com/", "rusiksoft-afk/tbot")
    assert url == (
        "https://api.github.com/repos/rusiksoft-afk/tbot/actions/workflows/"
        "perimeter-tls.yml/runs?event=schedule&per_page=100"
    ), f"адрес замера разъехался: {url}"

    query = parse_qs(urlsplit(url).query)
    assert set(query) == {"event", "per_page"}, (
        "у адреса перечня появился серверный фильтр признака состояния: перечень по такому адресу "
        f"теряет состоявшиеся прогоны ({sorted(query)}) — отбор решает `_is_planned_success`"
    )
    assert query["event"] == [
        CARRIER.LIVENESS_EVENT
    ], f"событие носителя в адресе разъехались: {query}"
    assert query["per_page"] == [
        str(CARRIER.PAGE_SIZE)
    ], f"потолок страницы перечня разъехался: {query} — guard читает одну страницу"
    for forbidden in ("status=", "conclusion="):
        assert forbidden not in url, (
            f"в адрес перечня вернулся серверный фильтр {forbidden!r}: он отсекает прогоны, "
            "которые сам API по другому адресу считает состоявшимися (`ADR-052` поправка 1)"
        )

    assert CARRIER.carrier_runs_url("https://example.test", "o/r").startswith(
        "https://example.test/repos/o/r/"
    ), "концевой слэш базового адреса не нормализуется"


def test_состоявшийся_слот_из_перечня_без_серверного_фильтра_становится_новейшим() -> None:
    """Живой замер 2026-12-11 разобран офлайн: тот же перечень без фильтра даёт `LIVENESS_OK`.

    Основание — `ADR-052` поправка 1. Guard покраснел ложно: перечень с серверным фильтром
    `status=completed` не содержал прогона `48615215070` (`event=schedule`, `status=completed`,
    `conclusion=success`), и новейшим остался `48354446618` с возрастом 36.53 ч при пороге 36 ч.
    Тот же перечень без фильтра — восемь записей, и правило выбирает свежий слот возрастом ≈11 ч.
    Обе половины в одной пробе намеренно: без первой не видно, что починка меняет вердикт, а без
    второй не видно, что клиентский разбор выбирает именно свежий состоявшийся прогон.
    """

    # Момент шага guard'а в прогоне конвейера, который покраснел ложно (возраст 36.53 ч в его выводе).
    guard_moment = datetime(2026, 12, 11, 5, 23, 47, tzinfo=UTC)
    planned_slot_moments = [
        (48615215070, "2026-12-10T18:21:25Z"),
        (48354446618, "2026-12-09T16:52:01Z"),
        (48082321082, "2026-12-08T14:30:59Z"),
        (47832214254, "2026-12-07T13:35:24Z"),
        (47646726021, "2026-12-06T11:59:34Z"),
        (47517516923, "2026-12-05T12:02:20Z"),
        (47266264887, "2026-12-04T04:23:50Z"),
        (47019678796, "2026-12-03T02:26:16Z"),
    ]
    full_listing = [
        _run(run_id, hours_ago=0.0, created_at=moment) for run_id, moment in planned_slot_moments
    ]

    report = CARRIER.evaluate_carrier_runs(
        full_listing, now=guard_moment, source=CARRIER.SOURCE_FACTS
    )
    assert report.verdict == CARRIER.LIVENESS_OK, (
        f"перечень из восьми состоявшихся слотов не дал зелёного вердикта: {report.verdict}, "
        f"возраст {report.age_hours} ч"
    )
    assert report.runs_seen == 8, f"прочитано строк: {report.runs_seen}, ожидалось восемь"
    assert (
        report.runs_matched == 8
    ), f"под состоявшиеся плановые слоты прошло строк: {report.runs_matched}"
    newest = report.newest
    assert newest is not None, "в отчёте нет строки свежего прогона"
    assert newest.run_id == 48615215070, (
        "новейшим выбран не самый свежий состоявшийся слот: "
        f"{None if newest is None else newest.run_id}"
    )
    assert (
        11.0 < float(report.age_hours or 0.0) < 11.2
    ), f"возраст свежего слота {report.age_hours} ч не похож на живой замер (≈11 ч)"

    as_filtered_listing = [row for row in full_listing if row["id"] != 48615215070]
    stale = CARRIER.evaluate_carrier_runs(
        as_filtered_listing, now=guard_moment, source=CARRIER.SOURCE_FACTS
    )
    assert stale.verdict == CARRIER.LIVENESS_STALE, (
        "перечень без самого свежего слота не покраснел — проба перестала отличать ложный отказ "
        f"guard'а от настоящего пропуска слота: {stale.verdict}"
    )
    assert stale.runs_seen == 7, f"прочитано строк: {stale.runs_seen}, ожидалось семь"
    assert (
        stale.runs_matched == 7
    ), f"под состоявшиеся плановые слоты прошло строк: {stale.runs_matched}"
    stale_newest = stale.newest
    assert stale_newest is not None, "в отчёте нет строки прогона, который остался newest"
    assert (
        stale_newest.run_id == 48354446618
    ), f"новейшим назван другой прогон: {None if stale_newest is None else stale_newest.run_id}"
    assert (
        36.5 < float(stale.age_hours or 0.0) < 36.6
    ), f"возраст {stale.age_hours} ч не похож на ложный отказ из журнала guard'а (36.53 ч)"


def test_клиентский_предикат_единственная_точка_отбора_строки_перечня() -> None:
    """После починки адреса отбор решает предикат: свежий незавершённый слот зелёным не станет.

    Снятие `_is_planned_success` (или ослабление любого из трёх сравнений) не меняет адрес и не
    меняет ярусы — оно делает newest самую свежую строку перечня независимо от того, чем она
    кончилась. Проба собрана так, что в этом случае зелёный вердикт выдался бы по прогону в состоянии
    `in_progress`: он ничего не показал, и слепое пятно (`ADR-052` раздел 1) вернулось бы молча.
    """

    document = [
        _run(90_000_000_001, hours_ago=0.5, status="in_progress", conclusion=""),
        _run(90_000_000_002, hours_ago=11.0),
        _run(90_000_000_003, hours_ago=0.2, event="push"),
        _run(90_000_000_004, hours_ago=0.1, event="workflow_dispatch"),
        _run(90_000_000_005, hours_ago=0.1, conclusion="failure"),
    ]
    report = CARRIER.evaluate_carrier_runs(document, now=NOW, source=CARRIER.SOURCE_FACTS)
    assert report.runs_seen == 5, "прочитанный перечень учитывается иначе, чем читается"
    assert report.runs_matched == 1, (
        f"под подходящие слоты прошло {report.runs_matched} строк вместо одной: предикат состояния "
        "ослаблен, и guard засчитает прогон без результата"
    )
    newest = report.newest
    assert newest is not None, "в отчёте нет строки свежего прогона"
    assert newest.run_id == 90_000_000_002, (
        "для вердикта выбрана строка, которая не является состоявшимся плановым прогоном: "
        f"{None if newest is None else newest.run_id}"
    )
    assert report.verdict == CARRIER.LIVENESS_OK


def test_cli_коды_возврата_замкнуты_и_называют_причину(tmp_path: Path) -> None:
    """CLI отдаёт `{0, 2, 3, 4}` и никогда «0 с предупреждением».

    Шаг CI полагается на код возврата: `LIVENESS_STALE` с кодом `0` означал бы зелёный guard при
    молчащем носителе. Отдельно проверяется, что попросить другой порог нельзя: опции
    `--max-age-hours` не существует, а `argparse` отвечает кодом `2` — тем же, что и за неверные
    аргументы.
    """

    fresh = tmp_path / "fresh.json"
    fresh.write_text(
        json.dumps({"workflow_runs": [_run(1, hours_ago=1.0)]}), encoding="utf-8", newline="\n"
    )
    stale = tmp_path / "stale.json"
    stale.write_text(
        json.dumps({"workflow_runs": [_run(2, hours_ago=200.0)]}), encoding="utf-8", newline="\n"
    )
    missing = tmp_path / "missing.json"
    missing.write_text(json.dumps({"workflow_runs": []}), encoding="utf-8", newline="\n")
    broken = tmp_path / "broken.json"
    broken.write_text("{не JSON", encoding="utf-8", newline="\n")

    cases: list[tuple[list[str], int, str]] = [
        (["--facts", str(fresh), "--now", NOW.isoformat()], CARRIER.CODE_OK, "LIVENESS_OK"),
        (
            ["--facts", str(stale), "--now", NOW.isoformat()],
            CARRIER.CODE_LIVENESS,
            "LIVENESS_STALE",
        ),
        (
            ["--facts", str(missing), "--now", NOW.isoformat()],
            CARRIER.CODE_LIVENESS,
            "LIVENESS_MISSING",
        ),
        (
            ["--facts", str(broken), "--now", NOW.isoformat()],
            CARRIER.CODE_UNMEASURED,
            "LIVENESS_UNMEASURED",
        ),
        (
            ["--facts", str(tmp_path / "нет-такого-файла.json"), "--now", NOW.isoformat()],
            CARRIER.CODE_UNMEASURED,
            "LIVENESS_UNMEASURED",
        ),
        (["--now", NOW.isoformat()], CARRIER.CODE_ARGS, "только к `--facts`"),
        (["--facts", str(fresh), "--now", "позавчера"], CARRIER.CODE_ARGS, "не разобрано"),
        (["--max-age-hours", "100000"], CARRIER.CODE_ARGS, "unrecognized arguments"),
    ]
    for args, code, marker in cases:
        completed = _cli(args)
        assert completed.returncode == code, (
            f"аргументы {args}: код {completed.returncode} вместо {code}\n"
            f"{completed.stdout}{completed.stderr}"
        )
        assert (
            marker in completed.stdout + completed.stderr
        ), f"аргументы {args}: ответ не называет причину ({marker!r})"


def test_cli_машиный_вывод_называет_возраст_момент_и_прогон(tmp_path: Path) -> None:
    """`--json` — то, что кладётся в артефакт красного прогона: ярус, возраст, порог, прогон."""

    facts = tmp_path / "facts.json"
    payload = {
        "workflow_runs": [_run(47266264887, hours_ago=12.5), _run(47019678796, hours_ago=37.0)]
    }
    facts.write_text(json.dumps(payload), encoding="utf-8", newline="\n")

    completed = _cli(["--facts", str(facts), "--now", NOW.isoformat(), "--json"])
    assert completed.returncode == CARRIER.CODE_OK, completed.stderr
    document = json.loads(completed.stdout)
    assert document["verdict"] == CARRIER.LIVENESS_OK
    assert document["carrier"] == CARRIER.ALERT_CARRIER_WORKFLOW
    assert document["workflow_file"] == CARRIER.CARRIER_WORKFLOW_FILE
    assert document["source"] == CARRIER.SOURCE_FACTS
    assert document["max_age_hours"] == float(CARRIER.LIVENESS_MAX_AGE_HOURS)
    assert document["checked_at"] == NOW.isoformat()
    assert 12.0 < float(document["age_hours"]) < 13.0
    expected_left = CARRIER.LIVENESS_MAX_AGE_HOURS - float(document["age_hours"])
    assert abs(float(document["hours_left"]) - expected_left) < 1e-9
    assert document["newest"]["run_id"] == 47266264887
    assert document["runs_matched"] == 2
    assert document["runs_seen"] == 2


def test_cli_факты_из_stdin_и_из_файла_дают_один_вердикт(tmp_path: Path) -> None:
    """Ручной разбор `gh api … | python … --facts -` живёт на том же правиле, что и файл."""

    payload = json.dumps({"workflow_runs": [_run(3, hours_ago=50.0)]})
    facts = tmp_path / "facts.json"
    facts.write_text(payload, encoding="utf-8", newline="\n")

    from_file = _cli(["--facts", str(facts), "--now", NOW.isoformat()])
    from_stdin = _cli(["--facts", "-", "--now", NOW.isoformat()], stdin_text=payload)
    assert from_file.returncode == from_stdin.returncode == CARRIER.CODE_LIVENESS
    assert from_file.stdout == from_stdin.stdout
    assert "LIVENESS_STALE" in from_stdin.stdout


def test_cli_живой_замер_при_недоступном_API_красен_и_не_печатает_авторизацию() -> None:
    """Отказ транспорта — `LIVENESS_UNMEASURED` (код 4), а не зелёный ответ и не отказ по носителю.

    Вторая половина пробы важнее кода: значение переменной авторизации не должно попасть ни в
    stdout, ни в stderr, ни в JSON-артефакт. Прогон CI и артефакт публичны (репозиторий открытый,
    `ADR-019`), поэтому проверка делается токеном-«канарейкой» и адресом, к которому соединение
    отвергается сразу: сети в пробе нет, а путь разбора ошибки тот же, что у живого шага.
    """

    canary = "KANATSKAIA-9f2c-НЕ-ЗНАЧЕНИЕ"
    completed = _cli(
        ["--json"],
        env={
            "GITHUB_REPOSITORY": "rusiksoft-afk/tbot",
            "GITHUB_API_URL": "http://127.0.0.1:1",
            "GITHUB_TOKEN": canary,
        },
    )
    assert (
        completed.returncode == CARRIER.CODE_UNMEASURED
    ), f"недоступный API дал код {completed.returncode}: замер обязан отказывать, а не молчать"
    output = completed.stdout + completed.stderr
    assert "LIVENESS_UNMEASURED" in output
    assert canary not in output, "значение переменной авторизации попало в вывод замера"
    assert "Bearer" not in output, "в вывод замера попал заголовок авторизации"
    assert "Actions API недоступен" in output, "отказ транспорта не назван причиной"


def test_cli_без_указания_репозитория_отказывает_и_называет_переменную() -> None:
    """Без `GITHUB_REPOSITORY` спрашивать прогоны не у кого — это отказ, а не пустой перечень.

    Пустой перечень выглядел бы как «слота не было», то есть как вина носителя, хотя причиной стало
    отсутствие контекста замера.
    """

    completed = _cli(["--json"], env={"GITHUB_REPOSITORY": "", "GITHUB_TOKEN": ""})
    assert completed.returncode == CARRIER.CODE_UNMEASURED
    output = completed.stdout + completed.stderr
    assert "GITHUB_REPOSITORY" in output
    assert CARRIER.LIVENESS_UNMEASURED in output


def test_в_модуле_замера_нет_подавлений_проверок() -> None:
    """Новый модуль не добавляет ни `noqa`, ни `pragma: no cover`, ни `nosec`.

    Базовый уровень 14 держит job `quality / suppress-growth`, но он замечает рост постфактум:
    проба по тексту модуля не даёт новому подавлению появиться в файле, который ещё не прошёл
    конвейер (`AGENTS.md`: подавления не добавлять и не ослаблять).
    """

    text = TOOL.read_text(encoding="utf-8")
    # Маркеры собраны из частей: собственный текст этой пробы не должен содержать запрещённую
    # метку, иначе счётчик подавлений (`scripts/count_suppressions.py`) посчитал бы сам тест.
    markers = ("#" + " noqa", "pragma:" + " no cover", "#" + " nosec", "type:" + " ignore")
    for banned in markers:
        assert banned not in text, f"в модуле замера появился подавляющий маркер: {banned}"
