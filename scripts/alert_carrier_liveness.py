#!/usr/bin/env python3
"""Живость носителя `SYSTEM`-алертов: плановый прогон `perimeter-tls` обязан **быть**, а не казаться
(`ADR-052`, `ADR-037`, `ADR-036`, задача `T-716`).

Модуль отвечает на один вопрос: состоялся ли за последние `LIVENESS_MAX_AGE_HOURS` часов плановый
(`event: schedule`) завершившийся успешный прогон workflow-носителя. На вопрос «что прогон показал»
отвечает сам носитель (`ADR-036`: репетиция красноты на подставной ЦС + живая проба срока листа);
здесь измеряется ровно то, чего носитель доказать не может, — что он не промолчал.

Почему это отдельная проверка. Носителем `SYSTEM`-алерта по принятому решению заказчика является
красный прогон ежедневного job'а и письмо подписчику Actions (`ADR-037`, ask
`e3066e40-0205-4deb-990f-6a32bbebf394`). У такого носителя есть дыра по построению: **отказ по
расписанию неотличим от отсутствующего расписания**. Плановый слот может не запуститься вовсе —
GitHub снимает автоматически заведённые `schedule` у репозитория без коммитов 60 суток, workflow
может быть переведён в неактивное состояние, имя файла может переехать, — и тогда ни красного
прогона, ни письма нет: молчание выглядит как «всё хорошо». Замер `docs/HANDOFF.md` §1.110 показал
и второй, бытовой класс: планировщик GitHub даёт запаздывание (плановый прогон 04.12 стартовал в
04:23:50 UTC при слоте 03:17, то есть на ≈67 минут позже; пауза между двумя плановыми запусками —
25 ч 57 мин). Значит порог обязан быть больше суток, иначе штатное запаздывание красит CI ложным
отказом.

Порядок заведён решением заказчика (пакет `37a4a810-18a4-4c41-8e13-1dd8d70915d0`, ответ
`perimeter_liveness_final`): guard живёт **в `ci.yml`**, запускается **обычными событиями CI**
(`push`/`pull_request`), а не отдельным расписанием — второй ежедневный job унаследовал бы ровно
тот же режим отказа, что у сверяемого планировщика; проверяется момент последнего успешного
планового прогона; порог — **36 часов**.

Границы модуля (важны, потому что проверка приходит в гейт поставки кода):

* **только чтение.** Единственное обращение наружу — `GET` перечня прогонов workflow этого же
  репозитория через Actions API. Площадка, узел B, секреты, образы и база тут ни при чём: доступа к
  площадке у замера нет и быть не должно.
* **значение токена никуда не печатается.** Переменная окружения прогона читается из окружения и
  уходит только в заголовок `Authorization`; в вердикт, в `reasons`, в JSON-артефакт и в сообщения
  об отказе она не попадает (доказано поведенчески: токена-«канарейки» нет в выводе при недоступном
  API).
* **соединение проверяется штатно.** Схема одна из `http`/`https`, у `https` — стандартный контекст
  `ssl.create_default_context()`: отключения проверки сертификата в этом модуле нет и быть не может
  (`ADR-007`, `ADR-036`: тот же класс запрета, что у проб TLS).
* **порог не спрашивается у вызывающего.** Флага «назначить свой порог» у инструмента нет: число
  одно и живёт здесь, а возможность попросить в CI другой порог означала бы, что гейт ослабляется
  текстом workflow (урок дублей политик — `ADR-031`, `ADR-033`, `ADR-036`).
* **несостоявшийся замер не бывает зелёным.** Отказ API, неразобранный момент прогона, документ
  чужой формы — всё это `LIVENESS_UNMEASURED` с ненулевым кодом, а не «доказательств нет, значит
  всё в порядке» (`ADR-034`, `ADR-035`).

Коды возврата замкнуты `{0, 2, 3, 4}`: `1` не используется — он занят находками
`scripts/audit_verify.py` (та же договорённость, что у `scripts/backup_catalog.py` и
`scripts/wal_catalog.py`).

Формы запуска:

    # CI (шаг job'а `carrier-liveness` в .github/workflows/ci.yml): живой замер через Actions API
    python scripts/alert_carrier_liveness.py --json

    # ручной разбор без сети: перечень прогонов в том же виде, что отдаёт Actions API
    gh api "repos/<владелец>/<репозиторий>/actions/workflows/perimeter-tls.yml/runs?event=schedule" \
        | python scripts/alert_carrier_liveness.py --facts - --now 2026-12-05T03:17:00Z --json

`--facts` принимает и массив записей, и документ с ключом `workflow_runs` — обе формы отдаёт сам
API. `--now` разрешён только вместе с `--facts`: живой замер нельзя снабдить «удобным временем»,
иначе отказ замера станет настраиваемым. С `--json` в stdout остаётся только JSON-документ
(его кладут в артефакт прогона), человеческая сводка уходит в stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from http import client as http_client
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

# ─── Что именно меряется: имена держит политика, а не текст workflow ─────────────────────────────

#: Workflow-носитель `SYSTEM`-алертов, принятый `ADR-037`.
ALERT_CARRIER_WORKFLOW: Final = "perimeter-tls"

#: Файл носителя в `.github/workflows/` — по нему Actions API и перечисляет прогоны. Если носитель
#: переименован, а политика нет, замер откажет (`LIVENESS_UNMEASURED`), а не промолчит.
CARRIER_WORKFLOW_FILE: Final = "perimeter-tls.yml"

#: Job CI, который исполняет этот guard. Имя держится здесь, а не только в workflow: контракт
#: сверяет его с идентификатором job'а в `.github/workflows/ci.yml` (тот же приём, что у
#: `update_window.REHEARSAL_CI_JOB`: ссылка решения на исполнителя проверяется машинно).
CARRIER_LIVENESS_CI_JOB: Final = "carrier-liveness"

#: Порог живости — **36 часов**, одно число (решение заказчика, пакет
#: `37a4a810-18a4-4c41-8e13-1dd8d70915d0`, ответ `perimeter_liveness_final`). Основание числа —
#: замер §1.110: плановые прогоны стартовали с запаздыванием ≈67 минут, пауза между плановыми
#: запусками — 25 ч 57 мин. Порог «ровно сутки» красил бы CI ложным отказом из-за штатного
#: запаздывания планировщика GitHub; меньшее число подставлять нельзя, большее — только новым
#: решением заказчика вместе с правкой этого числа и `ADR-052`.
LIVENESS_MAX_AGE_HOURS: Final = 36

#: Три признака, которые делают прогон «плановым и состоявшимся». Решает по ним **только**
#: локальный предикат `_is_planned_success`: у сервера спрашивается одно событие (см.
#: `carrier_runs_url` и `ADR-052` поправка 1), потому что серверный фильтр `status` теряет
#: состоявшиеся прогоны. Расширенный запрос (например «сойдут и прогоны от push») превратил бы
#: guard в проверку «в репозитории что-то бегало».
LIVENESS_EVENT: Final = "schedule"
LIVENESS_STATUS: Final = "completed"
LIVENESS_CONCLUSION: Final = "success"

#: Имена переменных окружения прогона Actions (`AUTH_ENV` — переменная с заголовком авторизации).
#: Значение читается из окружения, уходит только в заголовок запроса и никогда не печатается.
AUTH_ENV: Final = "GITHUB_TOKEN"
REPOSITORY_ENV: Final = "GITHUB_REPOSITORY"
API_URL_ENV: Final = "GITHUB_API_URL"
DEFAULT_API_URL: Final = "https://api.github.com"
API_VERSION: Final = "2022-11-28"

PAGE_SIZE: Final = 100
HTTP_TIMEOUT_SECONDS: Final = 20.0
MAX_ATTEMPTS: Final = 2
RETRY_WAIT_SECONDS: Final = 30

# ─── Вердикты и коды возврата (замкнуты) ─────────────────────────────────────────────────────────

LIVENESS_OK: Final = "LIVENESS_OK"
LIVENESS_STALE: Final = "LIVENESS_STALE"
LIVENESS_MISSING: Final = "LIVENESS_MISSING"
LIVENESS_UNMEASURED: Final = "LIVENESS_UNMEASURED"
LIVENESS_VERDICTS: Final[tuple[str, ...]] = (
    LIVENESS_OK,
    LIVENESS_STALE,
    LIVENESS_MISSING,
    LIVENESS_UNMEASURED,
)

CODE_OK: Final = 0
CODE_ARGS: Final = 2
CODE_LIVENESS: Final = 3
CODE_UNMEASURED: Final = 4

SOURCE_API: Final = "actions-api"
SOURCE_FACTS: Final = "facts"


@dataclass(frozen=True)
class CarrierRun:
    """Разобранная строка перечня прогонов Actions.

    `run_id` может отсутствовать (ручной разбор присланного фрагмента), но момент обязателен: без
    него возраст не вычисляется, и такая строка в вердикте не участвует.
    """

    run_id: int | None
    created_at: str
    event: str
    status: str
    conclusion: str
    head_branch: str


@dataclass(frozen=True)
class LivenessReport:
    """Вердикт замера живости: ярус, код, возраст носителя и причины отказа."""

    verdict: str
    exit_code: int
    carrier: str
    workflow_file: str
    max_age_hours: float
    checked_at: str
    source: str
    runs_seen: int
    runs_matched: int
    newest: CarrierRun | None
    age_hours: float | None
    hours_left: float | None
    reasons: tuple[str, ...]


def unmeasured_report(
    *,
    now: datetime,
    source: str,
    reasons: Sequence[str] = (),
    runs_seen: int = 0,
    runs_matched: int = 0,
) -> LivenessReport:
    """Отчёт «замер не состоялся». Зелёным он стать не может по определению."""

    return LivenessReport(
        verdict=LIVENESS_UNMEASURED,
        exit_code=CODE_UNMEASURED,
        carrier=ALERT_CARRIER_WORKFLOW,
        workflow_file=CARRIER_WORKFLOW_FILE,
        max_age_hours=float(LIVENESS_MAX_AGE_HOURS),
        checked_at=now.isoformat(),
        source=source,
        runs_seen=runs_seen,
        runs_matched=runs_matched,
        newest=None,
        age_hours=None,
        hours_left=None,
        reasons=tuple(reasons) or ("причина отказа замера не названа",),
    )


def parse_moment(text: str) -> datetime | None:
    """Разобрать момент прогона (`2026-12-04T04:23:50Z`) в ответ с часовым поясом.

    Наивное время не принимается: возраст — это разница «момент прогона − момент замера», и
    безымянный часовой пояс превратил бы вердикт в лотерею между локалью машины и тем, что написал
    в файле фактов оператор. Неразобранный момент — «значения нет», а не «значения нет, считаем
    старым».
    """

    candidate = text.strip()
    if not candidate:
        return None
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    return moment.astimezone(UTC)


def _record_list(document: object) -> tuple[list[object] | None, tuple[str, ...]]:
    """Достать записи прогонов: массив или объект с ключом `workflow_runs`.

    `None` означает «документ чужой формы» — это отказ замера, а не пустой перечень. Пустой
    корректный перечень остаётся списком: у носителя правда нет прогонов, и ярус у этого другой
    (`LIVENESS_MISSING`).
    """

    if isinstance(document, list):
        return list(document), ()
    if isinstance(document, dict):
        raw = document.get("workflow_runs")
        if isinstance(raw, list):
            return list(raw), ()
        return None, ("в документе нет ключа `workflow_runs` с перечнем прогонов",)
    return None, ("документ не является перечнем прогонов (ожидается массив или workflow_runs)",)


def _to_run(record: object) -> CarrierRun | None:
    """Разобрать одну запись перечня; поля формы — те же, что у ответа Actions API.

    Ни одном из признаков по умолчанию нет: пустая строка не совпадёт с реестровым `schedule`, и
    подделка «почти подошло» останется отказом, а не мнимым совпадением.
    """

    if not isinstance(record, dict):
        return None
    created_at = record.get("created_at")
    if not isinstance(created_at, str):
        return None
    raw_id = record.get("id")
    run_id = raw_id if isinstance(raw_id, int) and not isinstance(raw_id, bool) else None

    def _text(key: str) -> str:
        value = record.get(key)
        return value if isinstance(value, str) else ""

    return CarrierRun(
        run_id=run_id,
        created_at=created_at,
        event=_text("event"),
        status=_text("status"),
        conclusion=_text("conclusion"),
        head_branch=_text("head_branch"),
    )


def _is_planned_success(run: CarrierRun) -> bool:
    """Плановый, завершившийся и успешный — три признака одного состоявшегося прогона носителя.

    Это **единственная** точка, где решается, считать ли строку перечня состоявшимся слотом: у
    сервера признак состояния не спрашивается (`ADR-052` поправка 1 — серверный фильтр теряет
    состоявшиеся прогоны, и guard краснеет на работающем носителе). Снятие этого предиката или
    ослабление любого из трёх сравнений означает, что guard засчитывает прогон, который ничего не
    показал: зелёный по незавершённому или отменённому слоту — ровно то слепое пятно, ради
    которого он заведён.
    """

    return (
        run.event == LIVENESS_EVENT
        and run.status == LIVENESS_STATUS
        and run.conclusion == LIVENESS_CONCLUSION
    )


def evaluate_carrier_runs(
    document: object,
    *,
    now: datetime,
    source: str,
    extra_reasons: Sequence[str] = (),
    max_age_hours: float = LIVENESS_MAX_AGE_HOURS,
) -> LivenessReport:
    """Вердикт по перечню прогонов: последний успешный плановый — не старше порога или нет.

    Функция не ходит в сеть и не читает файлы: это чистый разбор, поэтому и живая половина замера,
    и оффлайновые пробы исполняют одно и то же правило. Порог здесь — параметр только для того,
    чтобы пробы могли проверить границу; у вызова из CLI своего порога нет.
    """

    records, shape_reasons = _record_list(document)
    reasons: list[str] = [*extra_reasons, *shape_reasons]
    if records is None:
        return unmeasured_report(
            now=now, source=source, reasons=[*reasons, "перечень прогонов не разобран"]
        )

    measured: list[tuple[CarrierRun, datetime]] = []
    matched = 0
    unparsed = 0
    for record in records:
        run = _to_run(record)
        if run is None or not _is_planned_success(run):
            continue
        matched += 1
        moment = parse_moment(run.created_at)
        if moment is None:
            unparsed += 1
        else:
            measured.append((run, moment))

    if not measured:
        if unparsed:
            return unmeasured_report(
                now=now,
                source=source,
                reasons=[*reasons, "у подходящих прогонов момент не разобран"],
                runs_seen=len(records),
                runs_matched=unparsed,
            )
        return LivenessReport(
            verdict=LIVENESS_MISSING,
            exit_code=CODE_LIVENESS,
            carrier=ALERT_CARRIER_WORKFLOW,
            workflow_file=CARRIER_WORKFLOW_FILE,
            max_age_hours=float(max_age_hours),
            checked_at=now.isoformat(),
            source=source,
            runs_seen=len(records),
            runs_matched=0,
            newest=None,
            age_hours=None,
            hours_left=None,
            reasons=(
                *reasons,
                f"среди прочитанных записей нет ни одного прогона с event={LIVENESS_EVENT}, "
                f"status={LIVENESS_STATUS}, conclusion={LIVENESS_CONCLUSION} (всего записей "
                f"{len(records)}, подходящих — {matched})",
            ),
        )

    # Максимум по моменту, а не первая совпавшая строка: порядок строк в ответе API — не часть
    # контракта, а «самый свежий состоявшийся прогон» — часть правила.
    newest, newest_moment = max(measured, key=lambda pair: pair[1])
    age_hours = (now - newest_moment).total_seconds() / 3600.0
    stale = age_hours > max_age_hours
    if stale:
        reasons = [
            *reasons,
            f"последний плановый прогон носителя старше порога {max_age_hours:g} ч — "
            "планировщик пропустил слот либо сам носитель снят",
        ]
    return LivenessReport(
        verdict=LIVENESS_STALE if stale else LIVENESS_OK,
        exit_code=CODE_LIVENESS if stale else CODE_OK,
        carrier=ALERT_CARRIER_WORKFLOW,
        workflow_file=CARRIER_WORKFLOW_FILE,
        max_age_hours=float(max_age_hours),
        checked_at=now.isoformat(),
        source=source,
        runs_seen=len(records),
        runs_matched=matched,
        newest=newest,
        age_hours=age_hours,
        hours_left=float(max_age_hours) - age_hours,
        reasons=tuple(reasons),
    )


@dataclass(frozen=True)
class ApiResponse:
    """Ответ Actions API: статус, тело и два заголовка, которые влияют на повтор запроса."""

    status: int
    body: str
    retry_after: str | None
    location: str | None


def _http_get(url: str, headers: Mapping[str, str]) -> ApiResponse:
    """Шов для проб: живой запрос исполняет `http.client`, оффлайновая проба подменяет его.

    `http.client` вместо `urllib.request.urlopen` — не педантизм, а граница: схема выбирается
    явно из двух допустимых, у `https` работает штатный контекст `ssl.create_default_context()`
    (проверка имени и цепочки включена), а редиректы не следуются молча: ответ 3xx назван отказом
    замера с указанием цели, потому что молчаливое следование переезду репозитория — это запрос
    не туда, откуда берутся данные.
    """

    parts = urlsplit(url)
    host = parts.hostname
    if not host or parts.scheme not in ("http", "https"):
        raise ValueError(f"адрес замера вне допустимых схем http/https: {url!r}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"
    if parts.scheme == "https":
        connection: http_client.HTTPConnection = http_client.HTTPSConnection(
            host, port, timeout=HTTP_TIMEOUT_SECONDS, context=ssl.create_default_context()
        )
    else:
        connection = http_client.HTTPConnection(host, port, timeout=HTTP_TIMEOUT_SECONDS)
    try:
        connection.request("GET", target, headers=dict(headers))
        response = connection.getresponse()
        body = response.read().decode("utf-8", "replace")
        return ApiResponse(
            status=response.status,
            body=body,
            retry_after=response.getheader("Retry-After"),
            location=response.getheader("Location"),
        )
    finally:
        connection.close()


def _retry_wait(response: ApiResponse) -> float:
    """Сколько подождать перед второй попыткой: `Retry-After` в секундах, но не дольше потолка."""

    if response.retry_after is not None:
        try:
            seconds = float(response.retry_after)
        except ValueError:
            seconds = float(RETRY_WAIT_SECONDS)
        return max(0.0, min(seconds, float(RETRY_WAIT_SECONDS)))
    return float(RETRY_WAIT_SECONDS)


def carrier_runs_url(api_base: str, repository: str) -> str:
    """Адрес перечня прогонов: у сервера спрашивается событие носителя и потолок страницы.

    Серверный фильтр `status` из адреса **убран** — не из педантизма, а по замеру, который окрасил
    guard ложно (`ADR-052` поправка 1, 2026-12-11): перечень по адресу с `status=completed` не
    отдал прогон `48615215070`, хотя тот же Actions API по адресу самого прогона показывает его
    `completed`/`success`, и повторный вызов того же адреса через несколько секунд этот прогон
    отдал. Признак состояния в перечне читается из отсталого индекса, и первым теряется **самый
    свежий** состоявшийся слот. Последствие: `LIVENESS_STALE` на работающем носителе, а вместе с
    ним пропадает единственный признак, по которому в конвейере различают штатную красноту
    репетиции отката и настоящий пропуск слота (`ADR-037`, `ADR-052`).

    Отбор «плановый и состоявшийся» держит `_is_planned_success` по прочитанной строке: он
    перепроверяет `event`, `status` и `conclusion`, поэтому адресные фильтры не имеют права ничего
    решать. `event=schedule` в адресе остаётся и отвечает за другое — перечень сужается до слотов
    носителя, чтобы одна страница `PAGE_SIZE` покрывала недели, а не до бесконечности разросшийся
    список чужих событий. Остаток назван: строку, которую перечень не вернул вовсе, клиентский
    предикат восстановить не может — такой разбор относится к разделу 10 `ADR-052`.
    """

    return (
        f"{api_base.rstrip('/')}/repos/{repository}/actions/workflows/"
        f"{CARRIER_WORKFLOW_FILE}/runs?event={LIVENESS_EVENT}&per_page={PAGE_SIZE}"
    )


def fetch_carrier_runs(
    *,
    api_base: str,
    repository: str,
    token: str,
) -> tuple[object | None, list[str]]:
    """Запросить перечень прогонов носителя. Кроме перечня модуль ничего не читает и не пишет.

    Вторая попытка — только на ответ о превышении лимита запросов (`403`/`429`): публичные прогоны
    читаются и без токена, а общий лимит на адрес раннёра может кончиться без всякой связи с
    состоянием носителя. Прочие отказы не повторяются и ведут в `LIVENESS_UNMEASURED`.
    """

    reasons: list[str] = []
    url = carrier_runs_url(api_base, repository)
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": "tbot-alert-carrier-liveness",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    else:
        reasons.append(f"{AUTH_ENV} не задан: запрос пойдёт без авторизации, лимиты строже")

    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            response = _http_get(url, headers)
        except (http_client.HTTPException, OSError, ValueError) as net_error:
            reasons.append(f"Actions API недоступен: {net_error}")
            return None, reasons

        if response.status in (403, 429) and attempt < MAX_ATTEMPTS:
            wait = _retry_wait(response)
            reasons.append(
                f"Actions API ответил {response.status} — превышен лимит запросов, "
                f"повтор через {wait:g} с"
            )
            time.sleep(wait)
            continue
        if response.status >= 400:
            reasons.append(
                f"Actions API ответил {response.status}: замер не состоялся (а файл носителя "
                f"`{CARRIER_WORKFLOW_FILE}` вообще лежит в `.github/workflows/`?)"
            )
            return None, reasons
        if response.status >= 300:
            where = response.location or "адрес не назван"
            reasons.append(
                f"Actions API ответил {response.status} с перенаправлением на {where!r}: "
                "переезд репозитория или имени workflow — данные берутся не оттуда, где носитель"
            )
            return None, reasons
        try:
            document: object = json.loads(response.body)
        except json.JSONDecodeError as decode_error:
            reasons.append(f"ответ Actions API не разбирается как JSON: {decode_error.msg}")
            return None, reasons
        return document, reasons

    reasons.append("запрос к Actions API не удался и повторно")
    return None, reasons


def load_facts(path: Path) -> tuple[object | None, list[str]]:
    """Прочитать перечень прогонов из файла (`-` — stdin): тот же документ, что отдаёт API."""

    try:
        text = sys.stdin.read() if str(path) == "-" else path.read_text(encoding="utf-8")
    except OSError as read_error:
        return None, [f"файл фактов не читается: {read_error.strerror or read_error}"]
    try:
        document: object = json.loads(text)
    except json.JSONDecodeError as decode_error:
        return None, [
            f"факты не разбираются как JSON: {decode_error.msg} (строка {decode_error.lineno})"
        ]
    return document, []


def describe(report: LivenessReport) -> str:
    """Одна строка вердикта для человека: ярус, возраст носителя и порог."""

    if report.verdict == LIVENESS_UNMEASURED:
        return (
            f"живость носителя `{report.carrier}`: {report.verdict} — замер не состоялся "
            f"(код {report.exit_code})"
        )
    if report.verdict == LIVENESS_MISSING:
        return (
            f"живость носителя `{report.carrier}`: {report.verdict} — ни одного состоявшегося "
            f"планового прогона среди {report.runs_seen} прочитанных записей "
            f"(порог {report.max_age_hours:g} ч, код {report.exit_code})"
        )
    newest = report.newest
    which = f"прогон {newest.run_id}" if newest is not None and newest.run_id else "прогон"
    when = newest.created_at if newest is not None else "?"
    age = report.age_hours if report.age_hours is not None else 0.0
    left = report.hours_left if report.hours_left is not None else 0.0
    return (
        f"живость носителя `{report.carrier}`: {report.verdict} — последний плановый {which} "
        f"начат {when}, возраст {age:.2f} ч при пороге {report.max_age_hours:g} ч "
        f"(запас {left:.2f} ч, код {report.exit_code})"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            f"Живость носителя `SYSTEM`-алертов: последний успешный плановый прогон "
            f"`{ALERT_CARRIER_WORKFLOW}` обязан быть не старше "
            f"{LIVENESS_MAX_AGE_HOURS} ч (`ADR-052`, `ADR-037`)"
        )
    )
    parser.add_argument("--json", action="store_true", help="машинный вывод вердикта")
    parser.add_argument(
        "--facts",
        type=Path,
        help="перечень прогонов из файла (`-` — stdin) вместо обращения к Actions API",
    )
    parser.add_argument(
        "--now",
        help=(
            "момент замера для `--facts` (ISO с часовым поясом); живой замер исполняется "
            "на часах прогона"
        ),
    )
    args = parser.parse_args(argv)

    if args.now and not args.facts:
        print(
            "живость носителя: `--now` применяется только к `--facts` — живой замер обязан "
            "исполняться на часах прогона (код 2)",
            file=sys.stderr,
        )
        return CODE_ARGS

    now = datetime.now(UTC)
    if args.now:
        parsed = parse_moment(args.now)
        if parsed is None:
            print(
                f"живость носителя: `--now` не разобрано ({args.now!r}) — нужен ISO-момент с "
                "часовым поясом, например 2026-12-05T03:17:00Z (код 2)",
                file=sys.stderr,
            )
            return CODE_ARGS
        now = parsed

    reasons: list[str] = []
    if args.facts is not None:
        source = SOURCE_FACTS
        document, reasons = load_facts(args.facts)
    else:
        source = SOURCE_API
        repository = os.environ.get(REPOSITORY_ENV, "").strip()
        api_base = os.environ.get(API_URL_ENV, "").strip() or DEFAULT_API_URL
        auth_value = os.environ.get(AUTH_ENV, "").strip()
        if not repository:
            document = None
            reasons.append(
                f"{REPOSITORY_ENV} не задан: не у какого репозитория спрашивать перечень прогонов"
            )
        else:
            document, reasons = fetch_carrier_runs(
                api_base=api_base, repository=repository, token=auth_value
            )

    if document is None:
        report = unmeasured_report(now=now, source=source, reasons=reasons)
    else:
        report = evaluate_carrier_runs(document, now=now, source=source, extra_reasons=reasons)

    # Сводка — человек читает её в журнале прогона. С `--json` она уходит в stderr, чтобы в
    # stdout остался только машиночитаемый документ: шаг CI пишет stdout в артефакт через `tee`,
    # и примесь человеческой строки сделала бы артефакт нечитаемым (у красного прогона обязан
    # остаться след замера, `ADR-037`).
    summary = describe(report)
    if args.json:
        if summary:
            print(summary, file=sys.stderr)
        print(json.dumps(asdict(report), ensure_ascii=False, indent=2))
    elif summary:
        print(summary)
    for reason in report.reasons:
        print(f"  причина: {reason}", file=sys.stderr)
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
