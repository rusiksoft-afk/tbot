"""Контракт на реестр процедур аварийного восстановления (`TZ` §12.6) и его отсрочки.

Из восьми процедур таблицы `TZ` §12.6 разделами обеспечены две — `restore-db` и
`compromised-token`. Остальные шесть в этом тесте поименованы не для галочки: молча
«не дописать» процедуру дешевле, чем честно написать «исполнять нечем», и именно это запретил
заказчик, выбравший учёт отсрочек закрытым перечнем в контракте (спрос
`0a3b4b84-7bea-47b9-a02c-56b18de55f74`, ответы `restore+compromised`, `host_readonly`,
`defer_with_contract`; оформление — `ADR-038`). Пока перечень замкнут, «забытая» процедура
краснеет так же, как снятое сранбука обещание.

Что именно сверяется:

1. перечень замкнут восемью процедурами и совпадает со строками таблицы `TZ` §12.6;
2. готовые процедуры лежат файлами, и каждое доказательство из реестра — живой шаг CI, названный
   в ранбуке дословно (три стороны: реестр ← `ci.yml` ← ранбук);
3. отложенные процедуры не имеют файла, не имеют доказательств и обязаны назвать задачу, которая
   их блокирует;
4. команды и пути, названные в готовых ранбуках, существуют в репозитории, а глаголы `make` —
   в реестре `scripts/dev.py` (исключения перечислены и сами обязаны быть отсрочкой с номером
   задачи, и не имеют права появляться в блоках команд);
5. имена событий журнала, названные ранбуками, лежат в закрытом реестре `TZ` §8.7, а адреса веб-
   страниц и мутаций — в `apps/web`;
6. отсрочка описана в `ADR-038`; каталог записей инцидентов `docs/incidents/` заведён вторым
   срезом `T-703` и с этого момента держится собственными проверками: индекс, шаблон, грамматику
   имени записи, четыре поля `TZ` §15.5 и номер задачи на устранение корня;
7. номера задач, на которые ссылается реестр отсрочек и каталог, существуют в `tasks/todo.md` —
   ссылка на несуществующую задачу не может быть основанием отсрочки;
8. разделы оператора стоят **в зоне гейта реальности путей** (`ADR-064` поправка 1: путь к
   проверке, названный разделом, обязан лежать на диске или стоять в плане незакрытой задачи), и
   перечень отсрочек этого контракта (`FUTURE_PATHS`) не дублирует реестры того гейта.

Расписание ежедневной проверки срока сертификата периметра здесь не держится: это не процедура
`TZ` §12.6, а отдельный workflow, и его сторожит `tests/contract/test_ci_workflows.py`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

import yaml

from packages.identity.audit import AUDIT_ACTIONS
from tests.contract import test_document_references as гейт_путей
from tests.paths import ROOT

CI_YAML: Final = ROOT / ".github" / "workflows" / "ci.yml"
PERIMETER_WORKFLOW: Final = ROOT / ".github" / "workflows" / "perimeter-tls.yml"
RUNBOOK_DIR: Final = ROOT / "docs" / "runbook"
ADR_REGISTRY: Final = ROOT / "docs" / "adr" / "ADR-038-runbook-registry-and-deferred-procedures.md"
TZ_DEVOPS: Final = ROOT / "docs" / "tz" / "12-observability-and-ops.md"
INCIDENTS_DIR: Final = ROOT / "docs" / "incidents"
INCIDENTS_INDEX: Final = INCIDENTS_DIR / "README.md"
INCIDENTS_TEMPLATE: Final = INCIDENTS_DIR / "TEMPLATE.md"
WEB_DIR: Final = ROOT / "apps" / "web"
DEV_CLI: Final = ROOT / "scripts" / "dev.py"
TODO_FILE: Final = ROOT / "tasks" / "todo.md"

STATUS_READY: Final = "готова"
STATUS_DEFERRED: Final = "отложена"

#: Разделённые процедуры и их доказательства (job `ci.yml`, подстрока имени шага). Подстрока
#: вместо полного имени — намеренно: полное имя тест берёт из `ci.yml` и требует его же в
#: ранбуке, так что расхождение в одном знаке (типографический дефис, лишний пробел) находится
#: здесь, а не превращается в «ссылку в никуда».
EVIDENCE_RESTORE_DB: Final = (
    ("compose-smoke", "восстановление базы по ранбуку"),
    ("compose-smoke", "копия поднимается во временном кластере"),
    ("compose-smoke", "подделка копии"),
    ("deploy-check", "репетиционный носитель копий"),
)
EVIDENCE_COMPROMISED: Final = (
    ("compose-smoke", "компрометация учётной записи по ранбуку"),
    ("migrations", "append-only права роли приложения"),
    ("migrations", "список сеансов, отзыв и смена пароля"),
    ("migrations", "разбор цепочки хэшей журнала инструментом"),
)


@dataclass(frozen=True)
class Procedure:
    """Позиция закрытого перечня процедур `TZ` §12.6."""

    name: str
    status: str
    reason: str
    runbook: str | None = None
    evidence: tuple[tuple[str, str], ...] = ()


PROCEDURES: Final[tuple[Procedure, ...]] = (
    Procedure(
        name="restore-db",
        status=STATUS_READY,
        runbook="docs/runbook/restore-db.md",
        reason=(
            "выбор копии списком, проверка до восстановления, восстановление во временном "
            "кластере и сверка контрольных значений исполнимы; полуфраза TZ «переключение» "
            "не исполнена и требует допуска заказчика (учения TZ §13.5)"
        ),
        evidence=EVIDENCE_RESTORE_DB,
    ),
    Procedure(
        name="compromised-token",
        status=STATUS_READY,
        runbook="docs/runbook/compromised-token.md",
        reason=(
            "закрытие сеансов и учётной записи, остановка и возврат исходящего контура, "
            "невыворачиваемость журнала и разбор цепочки исполнимы; отзывать токен брокера "
            "негде и нечем"
        ),
        evidence=EVIDENCE_COMPROMISED,
    ),
    Procedure(
        name="rotate-token",
        status=STATUS_DEFERRED,
        reason=(
            "учётных данных брокера в системе нет: страниц `/accounts` и хранилища токенов "
            "не построено — `T-108`, контур `broker-gateway` — `T-201`"
        ),
    ),
    Procedure(
        name="emergency-flatten",
        status=STATUS_DEFERRED,
        reason=(
            "emergency-переключателя и команды `flatten` нет — `T-110`, `T-304`; "
            "учётных данных брокера и торговых стратегий тоже нет — `T-108`, `T-402`"
        ),
    ),
    Procedure(
        name="incident-order-unknown",
        status=STATUS_DEFERRED,
        reason=(
            "нет машинерии разбора сделки и сверки с отчётом брокера — `T-305`, `T-306`; "
            "синхронизации портфеля и расчётного контура нет — `T-301`, `T-302`"
        ),
    ),
    Procedure(
        name="accounting-review",
        status=STATUS_DEFERRED,
        reason="нет расчётного контура и выгрузок для сверки — `T-302`, `T-303`, отчётность — M6",
    ),
    Procedure(
        name="restart-engine",
        status=STATUS_DEFERRED,
        reason=(
            "процесс `engine` поднят и имеет пробу готовности `--liveness`, но корректного "
            "`drain` и сверки позиции с брокером нет — `T-308`; позиции вести нечем — `T-402`"
        ),
    ),
    Procedure(
        name="key-rotation",
        status=STATUS_DEFERRED,
        reason=(
            "завод ключей и запись `kek.json` существуют (`deploy/vps/keys_setup.py`), но "
            "`key_version`, обход записей и `make rotate-keys` не построены — `T-107`; права "
            "файла ключей вне гейтов — `T-719`"
        ),
    ),
)

#: Пути, которые разделы оператора называют намеренно несуществующими (позиция отсрочки). Если
#: путь появится, тест краснеет: исключение обязано быть снятым тем же срезом, что завёл файл.
#: Позиция `docs/incidents` снята вторым срезом `T-703`: каталог, индекс и шаблон заведены и
#: проверяются тестами ниже. Перечень пуст — и обязан оставаться пустым, пока никто не заводил
#: новой отсрочки вида «места, куда писать, ещё нет».
FUTURE_PATHS: Final[dict[str, str]] = {}

#: Глаголы `make`, которых в реестре `scripts/dev.py` ещё нет и которые ранбуки поминают только
#: как отсрочку. Появится глагол — исключение снимается; появиться в блоке команд — красное.
FUTURE_MAKE_VERBS: Final = {"rotate-keys": "`T-107` (KEK-версии и `make rotate-keys`)"}

#: Слова, которыми ранбук обязан сопровождать упоминание отложенной машины. Нужны, чтобы имя
#: отложенной процедуры не читалось как описание готовой команды.
DEFERRAL_MARKERS: Final = (
    "неисполним",
    "не исполнено",
    "не исполним",
    "отложено",
    "ещё нет",
    "не будет",
    "не построены",
    "не построено",
    "негде",
    "не чем",
)

#: Файлы каталога записей, которые записями не являются: индекс и шаблон.
CATALOG_FILES: Final = frozenset({"README.md", "TEMPLATE.md"})

#: Грамматика имени записи: дата обнаружения в UTC, уровень `TZ` §15.5, латинская метка. Порядок
#: каталога задаёт имя файла, отдельного нумератора в реестре нет.
RECORD_NAME: Final = re.compile(r"^\d{4}-\d{2}-\d{2}-S[123]-[a-z0-9][a-z0-9-]*\.md$")

#: Четыре поля замкнутого предложения `TZ` §15.5: «(хронология, влияние, корень, меры)». Поле
#: ищется по заголовку раздела: переименованное поле — это уже не поле контракта.
REQUIRED_RECORD_HEADINGS: Final = ("хронология", "влияние", "корень", "меры")

#: Пометки, которыми разделы первого среза описывали отсутствие каталога. Возле ссылки на каталог
#: их быть не может: пережившая свой срез отсрочка читается как «сделано, но не описано».
CATALOG_DEFERRAL_MARKERS: Final = ("ещё нет", "каталога и шаблона нет", "следующий срез")

FENCED_BLOCK: Final = re.compile(r"```(?:bash|sh|sql|console|text)?\n(.*?)```", re.DOTALL)
REPO_PATH: Final = re.compile(
    r"\b((?:apps|deploy|docs|packages|scripts|tests|migrations)/[A-Za-z0-9_.\-/]+)"
)
MAKE_VERB_INLINE: Final = re.compile(r"`make ([a-z][a-z0-9_-]*)`")
MAKE_VERB_COMMAND: Final = re.compile(r"^\s*(?:sudo\s+)?make ([a-z][a-z0-9_-]*)", re.MULTILINE)
AUDIT_ACTION: Final = re.compile(r"\baction\s*=\s*'([a-z][a-z0-9_.]*)'")
WEB_PATH: Final = re.compile(
    r"(/(?:profile|admin|totp|mfa-enroll|mfa-recovery|login|logout|invite)"
    r"(?:/[A-Za-z0-9{}<>_.\-]*)?)"
)
TASK_ID: Final = re.compile(r"T-\d{3}")
DEV_COMMAND_KEY: Final = re.compile(r'^    "([a-z][a-z0-9_-]*)": \(', re.MULTILINE)


def _read(path: Path) -> str:
    assert path.is_file(), f"нет файла {path.relative_to(ROOT)}"
    return path.read_text(encoding="utf-8")


def _ci_steps_by_job() -> dict[str, list[str]]:
    """Имена шагов каждого job'а `ci.yml` (без `perimeter-tls.yml` — он отдельный)."""
    document = yaml.safe_load(_read(CI_YAML))
    jobs = cast(dict[str, dict[str, object]], document["jobs"])
    result: dict[str, list[str]] = {}
    for job_id, job in jobs.items():
        steps = cast(list[dict[str, object]], job.get("steps", []))
        result[job_id] = [str(step.get("name", "")) for step in steps if "name" in step]
    return result


def _resolve_step(job_id: str, marker: str, steps: dict[str, list[str]]) -> str:
    """Найти в job'е ровно один шаг по подстроке и вернуть его полное имя."""
    assert job_id in steps, f"в `ci.yml` нет job'а `{job_id}`"
    found = [name for name in steps[job_id] if marker in name]
    assert len(found) == 1, (
        f"в job'е `{job_id}` подстроке «{marker}» соответствуют "
        f"{len(found)} шагов (нужен ровно один)"
    )
    return found[0]


def _runbook_texts() -> dict[str, str]:
    texts: dict[str, str] = {}
    for procedure in PROCEDURES:
        if procedure.status != STATUS_READY or procedure.runbook is None:
            continue
        texts[procedure.runbook] = _read(ROOT / procedure.runbook)
    return texts


def _web_source_text() -> str:
    return "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(WEB_DIR.rglob("*.py"))
        if "__pycache__" not in path.parts
    )


def _catalog_texts() -> dict[str, str]:
    texts: dict[str, str] = {}
    for path in (INCIDENTS_INDEX, INCIDENTS_TEMPLATE):
        texts[str(path.relative_to(ROOT))] = _read(path)
    return texts


def _operator_texts() -> dict[str, str]:
    """Всё, что читает оператор на площадке: готовые разделы `TZ` §12.6 и каталог записей."""
    return {**_runbook_texts(), **_catalog_texts()}


def _heading_lines(text: str) -> list[str]:
    """Заголовки markdown нижним регистром — по ним сверяются обязательные разделы записи."""
    return [
        line.lstrip("#").strip().lower()
        for line in text.splitlines()
        if line.lstrip().startswith("#")
    ]


def _incident_records() -> list[Path]:
    """Файлы записей каталога: индекс и шаблон записями не считаются."""
    if not INCIDENTS_DIR.is_dir():
        return []
    return sorted(
        path
        for path in INCIDENTS_DIR.iterdir()
        if path.is_file() and path.suffix == ".md" and path.name not in CATALOG_FILES
    )


def _deferred_mentions(text: str) -> list[str]:
    """Что из отложенной машины названо в тексте: имена процедур и отложенные механизмы."""
    deferred_names = {
        procedure.name for procedure in PROCEDURES if procedure.status == STATUS_DEFERRED
    }
    deferred_machines = ("kill-switch", "flatten", "токен брокера", "токена у брокера")
    mentioned = [name for name in deferred_names if f"`{name}`" in text]
    mentioned += [machine for machine in deferred_machines if machine in text]
    return sorted(set(mentioned))


def _dev_command_verbs() -> set[str]:
    source = _read(DEV_CLI)
    start = source.index("COMMANDS: dict[str, tuple[Handler, str]] = {")
    block = source[start : source.index("\n}\n", start)]
    return set(DEV_COMMAND_KEY.findall(block))


def test_перечень_замкнут_восемью_процедурами_и_совпадает_с_таблицей_TZ() -> None:
    """Ни одной процедуры `TZ` §12.6 не должно быть забыто, и ни одной выдуманной — заведено."""
    names = [procedure.name for procedure in PROCEDURES]
    assert len(names) == len(set(names)), "в перечне дублируются имена процедур"
    assert set(names) == {
        "restore-db",
        "compromised-token",
        "rotate-token",
        "emergency-flatten",
        "incident-order-unknown",
        "accounting-review",
        "restart-engine",
        "key-rotation",
    }, "перечень процедур разъехался с таблицей `TZ` §12.6"

    tz_text = _read(TZ_DEVOPS)
    for name in names:
        assert f"`{name}.md`" in tz_text, (
            f"процедуры `{name}.md` нет среди строк таблицы `TZ` §12.6 — перечень обязан"
            " держаться ровно тех имён файлов, которые обещает контракт"
        )


def test_готовые_процедуры_лежат_файлами_и_называют_свои_доказательства() -> None:
    """Раздел готов: файл есть, доказательства — живые шаги CI, в тексте они названы дословно."""
    steps = _ci_steps_by_job()
    for procedure in PROCEDURES:
        if procedure.status != STATUS_READY:
            continue
        assert procedure.runbook is not None
        assert procedure.runbook == f"docs/runbook/{procedure.name}.md", (
            f"раздел `{procedure.runbook}` назван не так, как обещает таблица `TZ` §12.6 "
            f"(`{procedure.name}.md`)"
        )
        text = _read(ROOT / procedure.runbook)
        assert procedure.evidence, f"у процедуры `{procedure.name}` нет ни одного доказательства"
        for job_id, marker in procedure.evidence:
            full_name = _resolve_step(job_id, marker, steps)
            assert full_name in text, (
                f"раздел `{procedure.runbook}` не называет шагом CI «{full_name}» — доказательство "
                "процедуры пропало из раздела или переименовано в `ci.yml`"
            )
        assert "стенде" in text, f"в разделе `{procedure.runbook}` нет раздела о проверке на стенде"


def test_отложенные_процедуры_не_изображают_готовность() -> None:
    """У отложенной процедуры нет файла и нет доказательств, но есть номер блокирующей задачи."""
    for procedure in PROCEDURES:
        if procedure.status != STATUS_DEFERRED:
            continue
        assert procedure.runbook is None, (
            f"процедура `{procedure.name}` помечена отложенной, но файл раздела указан — "
            "статус и наличие раздела обязаны сходиться"
        )
        assert not procedure.evidence, (
            f"у отложенной процедуры `{procedure.name}` появились доказательства: либо она "
            "готова и тогда правят перечень и `ADR-038`, либо доказательство не относится к ней"
        )
        assert TASK_ID.search(
            procedure.reason
        ), f"отсрочка `{procedure.name}` не называет задачу, которая её блокирует"


def test_ADR_реестра_описывает_каждую_позицию_и_её_границу() -> None:
    """`ADR-038` обязан называть каждую позицию перечня и две ключевые границы среза."""
    text = _read(ADR_REGISTRY)
    for procedure in PROCEDURES:
        assert (
            f"`{procedure.name}`" in text
        ), f"`ADR-038` не упоминает процедуру `{procedure.name}` — реестр и контракт разошлись"
    assert "переключен" in text, "`ADR-038` не описывает границу «переключение не исполнено»"
    assert "docs/incidents" in text, "`ADR-038` не описывает каталог записей инцидентов"
    assert "host_readonly" in text, "`ADR-038` не описывает границу доступа к площадке"


def _path_declared_in_repo(raw: str) -> bool:
    """Существует ли путь из раздела; короткая ссылка на ADR разрешается файлом-оформлением.

    Ранбуки (и этот реестр) ссылаются на оформление решения коротко: `docs/adr/ADR-002`. Такой
    ссылки нет среди файлов, поэтому она обязанна разрешиться ровно в один файл
    `docs/adr/ADR-002-….md`: иначе «ссылка на основание» тихо превращается в ссылку в никуда.
    """
    candidate = ROOT / raw
    if candidate.exists():
        return True
    adr = re.fullmatch(r"docs/adr/ADR-\d{3}", raw)
    if adr is not None:
        return len(sorted(ROOT.glob(f"{raw}-*.md"))) == 1
    return False


def test_пути_и_глаголы_make_из_разделов_оператора_существуют() -> None:
    """Ни одна команда готового раздела и ни одна ссылка каталога не ведёт в никуда."""
    verbs = _dev_command_verbs()
    for runbook, text in _operator_texts().items():
        command_blocks = "\n".join(FENCED_BLOCK.findall(text))
        for raw in REPO_PATH.findall(text):
            path = raw.rstrip("/.")
            if path in FUTURE_PATHS:
                assert not (ROOT / path).exists(), (
                    f"путь `{path}` появился, а исключение в контракте осталось: "
                    f"{FUTURE_PATHS[path]} — снимите исключение"
                )
                continue
            assert _path_declared_in_repo(
                path
            ), f"раздел `{runbook}` ссылается на отсутствующий путь `{path}`"
        for verb in MAKE_VERB_INLINE.findall(text):
            if verb in FUTURE_MAKE_VERBS:
                assert verb not in verbs, (
                    f"глагол `make {verb}` появился в реестре `scripts/dev.py`, "
                    f"а исключение контракта осталось: {FUTURE_MAKE_VERBS[verb]}"
                )
                assert verb not in MAKE_VERB_COMMAND.findall(command_blocks), (
                    f"`make {verb}` дан готовым блоком команд, хотя задачи нет: "
                    f"{FUTURE_MAKE_VERBS[verb]}"
                )
                continue
            assert verb in verbs, (
                f"раздел `{runbook}` даёт глагол `make {verb}`, которого нет в реестре "
                "`scripts/dev.py`"
            )


def test_события_журнала_из_разделов_оператора_лежат_в_закрытом_реестре() -> None:
    """Имена `action = '…'` обязаны быть из `AUDIT_ACTIONS`: журнал описан закрытым перечнем."""
    for runbook, text in _operator_texts().items():
        for action in AUDIT_ACTION.findall(text):
            assert action in AUDIT_ACTIONS, (
                f"раздел `{runbook}` называет событие `{action}`, которого нет в закрытом "
                "реестре журнала (`packages/identity/audit.py`)"
            )


def test_адреса_страниц_и_мутаций_из_разделов_оператора_объявлены_в_web() -> None:
    """Семейство адресов из раздела обязано существовать в `apps/web` — маршрут нельзя выдумать."""
    sources = _web_source_text()
    for runbook, text in _operator_texts().items():
        for path in set(WEB_PATH.findall(text)):
            parts = [part for part in path.split("/") if part]
            family = "/" + "/".join(parts[:2]) if len(parts) >= 2 else path
            assert f'"{family}' in sources, (
                f"раздел `{runbook}` ведёт по адресу `{family}`, которого нет среди литералов "
                "`apps/web`"
            )


def test_раздел_оператора_не_обещает_исполненность_отложенного() -> None:
    """Если раздел поминает отложенную машину, он обязан назвать это отсрочкой."""
    for runbook, text in _operator_texts().items():
        mentioned = _deferred_mentions(text)
        if not mentioned:
            continue
        assert any(marker in text for marker in DEFERRAL_MARKERS), (
            f"раздел `{runbook}` упоминает отложенное ({', '.join(mentioned)}), "
            "но не помечает это словами отсрочки"
        )
        assert TASK_ID.search(
            text
        ), f"раздел `{runbook}` упоминает отложенное без номера блокирующей задачи"


def test_каталог_записей_инцидентов_заведён_и_обещает_поля_TZ() -> None:
    """Отсрочка первого среза снята: индекс, шаблон и разбор эскалации `TZ` §15.5 лежат файлами."""
    assert INCIDENTS_DIR.is_dir(), (
        "каталога `docs/incidents/` нет, хотя `TZ` §15.5 требует записей по каждому `S1`/`S2`: "
        "второй срез `T-703` его завёл, а вернуть отсрочку можно только вместе с удалением записей"
    )
    index = _read(INCIDENTS_INDEX)
    template = _read(INCIDENTS_TEMPLATE)

    # Индекс обязан быть честным: пустой каталог не должен читаться как «инцидентов не было»,
    # а заведённая запись обязана стоять в индексе — иначе каталог не отвечает на вопрос, что
    # уже случалось, и приёмка не видит накопленного опыта.
    records = _incident_records()
    if not records:
        assert "записей нет" in index.lower(), (
            "записей в каталоге нет, а индекс этого не говорит: молчаливый индекс выглядит как "
            "«ни одного инцидента», и проверяющий не отличит отсутствие записей от их потери"
        )
    for path in records:
        assert path.name in index, (
            f"запись `{path.name}` лежит в каталоге, но её нет в индексе: запись обязана "
            "попадать в индекс тем же срезом, что её завёл"
        )

    for level in ("S1", "S2", "S3"):
        assert f"`{level}`" in index, (
            f"индекс каталога не разбирает уровень `{level}` из `TZ` §15.5: уровень записи обязан "
            "выбираться по признакам, а не по настроению"
        )
    assert (
        "не считается закрытым" in index
    ), "индекс не воспроизводит границу `TZ` §15.5: без записи инцидент не закрыт"
    assert (
        "устранение корня" in index
    ), "индекс не обещает задачу на устранение корня — второго требования `TZ` §15.5 нет"
    for field in REQUIRED_RECORD_HEADINGS:
        assert field in index.lower(), f"индекс не перечисляет поле `{field}` из `TZ` §15.5"
        assert any(
            field in heading for heading in _heading_lines(template)
        ), f"в шаблоне нет раздела «{field}»: четыре поля `TZ` §15.5 в записи не переименовываются"


def test_шаблон_записи_помечает_отсрочки_и_не_выдаёт_их_за_исполненные() -> None:
    """Шаблон обязан напоминать, что часть `S1`/`S2` исполнить нечем, и называть блокировщиков."""
    template = _read(INCIDENTS_TEMPLATE)
    mentioned = _deferred_mentions(template)
    assert mentioned, (
        "шаблон не перечисляет отсроченной машины: запись об `S1`, написанная по нему, выйдет "
        "без раздела о том, что исполнить было нечем"
    )
    assert any(
        marker in template for marker in DEFERRAL_MARKERS
    ), f"шаблон называет отложенное ({', '.join(mentioned)}), но не словами отсрочки"
    assert TASK_ID.search(template), "шаблон называет отсрочки без номеров блокирующих задач"


def test_записи_инцидентов_имеют_грамматику_имени_разделы_и_задачу_корня() -> None:
    """Если запись появилась — она обязана быть записью контракта, а не конспектом."""
    for path in _incident_records():
        relative = str(path.relative_to(ROOT))
        assert RECORD_NAME.match(path.name), (
            f"имя `{relative}` не соответствует грамматике `ГГГГ-ММ-ММ-S<N>-<метка>.md`: порядок "
            "каталога задаёт имя, а уровень обязан быть виден из него"
        )
        text = path.read_text(encoding="utf-8")
        headings = _heading_lines(text)
        for field in REQUIRED_RECORD_HEADINGS:
            assert any(
                field in heading for heading in headings
            ), f"в записи `{relative}` нет раздела «{field}» — поля `TZ` §15.5 обязательны"
        assert TASK_ID.search(text), (
            f"запись `{relative}` не называет задачу на устранение корня: без неё `TZ` §15.5 "
            "инцидент не закрыт"
        )
        mentioned = _deferred_mentions(text)
        if mentioned:
            assert any(marker in text for marker in DEFERRAL_MARKERS), (
                f"запись `{relative}` упоминает отложенное ({', '.join(mentioned)}), "
                "но не помечает это словами отсрочки"
            )


def test_отсрочка_каталога_инцидентов_снята_во_всех_трёх_местах() -> None:
    """Каталог заведён: отсрочка обязана исчезнуть из перечня, оформления и раздела оператора."""
    assert "docs/incidents" not in FUTURE_PATHS, (
        "исключение `docs/incidents` вернулось в перечень отсрочек: каталог заведён вторым срезом "
        "`T-703`, и проверка путей краснеет на существующем пути"
    )
    for runbook, text in _runbook_texts().items():
        for match in re.finditer(re.escape("docs/incidents"), text):
            window = text[max(0, match.start() - 240) : match.end() + 240]
            stale = [marker for marker in CATALOG_DEFERRAL_MARKERS if marker in window]
            assert not stale, (
                f"в разделе `{runbook}` рядом со ссылкой на каталог осталась пометка отсрочки "
                f"{stale}: каталог и шаблон заведены, отсрочку нужно снять словами среза"
            )
    adr = _read(ADR_REGISTRY)
    for catalog_file in sorted(CATALOG_FILES):
        assert catalog_file in adr, (
            f"`ADR-038` не называет файл каталога `{catalog_file}`: оформление переживает свой "
            "срез и обязано описывать заведённое, а не только отсрочку"
        )


def test_номера_задач_из_реестра_и_каталога_живые() -> None:
    """Основание отсрочки обязано быть задачей из `tasks/todo.md`, а не выдуманным номером."""
    known = set(re.findall(r"\*\*(T-\d{3})\*\*", _read(TODO_FILE)))
    assert known, "не удалось разобрать перечень задач в `tasks/todo.md`"
    sources: dict[str, str] = {
        "перечень процедур": "\n".join(
            f"{procedure.name}: {procedure.reason}" for procedure in PROCEDURES
        ),
        **_operator_texts(),
    }
    for source, text in sources.items():
        for task in sorted(set(TASK_ID.findall(text))):
            assert task in known, (
                f"`{task}` (источник: {source}) назван основанием или блокировщиком, но среди "
                "позиций `tasks/todo.md` такой задачи нет: отсрочка на несуществующую задачу "
                "тихо превращается в вечную"
            )


def test_разделы_оператора_стоят_в_зоне_гейта_реальности_путей() -> None:
    """Пути к проверкам из всех разделов читает широкий гейт — и читает именно эти файлы.

    Саму проверку «названо и нет на диске» держит `tests/contract/test_document_references.py`;
    здесь сверяется граница: что в его зону попадают **все** разделы каталога, а не половина. Без
    этой сверки снятие `docs/runbook/*.md` из широкой зоны выглядело бы зелёным и здесь, и там
    (числа путей в самом гейте ниже замера, а каталог жив).
    """
    zone_runbooks = {
        path.name for path in гейт_путей.zone_documents() if path.parent == RUNBOOK_DIR
    }
    on_disk = {path.name for path in RUNBOOK_DIR.glob("*.md")}
    assert on_disk, f"в каталоге {RUNBOOK_DIR} не осталось ни одного раздела"
    assert zone_runbooks == on_disk, (
        "зона гейта реальности путей разошлась с каталогом разделов оператора: в гейте "
        f"{sorted(zone_runbooks)}, на диске {sorted(on_disk)}"
    )
    assert len(on_disk) >= гейт_путей.MIN_RUNBOOK_DOCS, (
        f"разделов {len(on_disk)}, а нижняя граница гейта — {гейт_путей.MIN_RUNBOOK_DOCS}: "
        "граница обязана быть переснята вместе с каталогом, а не опущена под него"
    )


def test_перечни_несуществующих_путей_не_дублируют_друг_друга() -> None:
    """Одно отсутствие — одна запись в одном перечне: три реестра не имеют права пересекаться.

    `FUTURE_PATHS` этого контракта, `DECLARED_ABSENT` и `PLANNED_CHECKS` гейта путей описывают
    разные вещи, но перечитывают один и тот же факт. Если путь попадёт в два перечня, снятие
    любого из них остаётся зелёным, а «дыра» переживает собственную починку.
    """
    wide = set(гейт_путей.DECLARED_ABSENT) | set(гейт_путей.PLANNED_CHECKS)
    overlap = set(FUTURE_PATHS) & wide
    assert not overlap, (
        f"путь {sorted(overlap)} записан и в отсрочки этого контракта, и в реестры гейта путей: "
        "основание отсутствия обязано жить в одном перечне"
    )
    assert not set(гейт_путей.DECLARED_ABSENT) & set(гейт_путей.PLANNED_CHECKS), (
        "один путь стоит и в реестре объявленных отсутствующих, и в плане незакрытых задач: "
        "«этого никогда не было» и «это появится» — разные утверждения"
    )


def test_плановая_проверка_обещана_разделом_оператора() -> None:
    """Якорь плановой записи — раздел этого каталога: обещание теста живёт у оператора.

    Широкий гейт проверяет, что якорь называет путь и номер задачи; здесь сверяется принадлежность
    записи этому семейству документов: план, придуманный в оформлении, никто на площадке не
    читает, и такая запись неотличима от обещания в никуда.
    """
    assert гейт_путей.PLANNED_CHECKS, (
        "плановых проверок не записано ни одной, хотя разделы оператора называют тесты, которых "
        "ещё нет: пустой перечень — это не «некому обещать», а снятый реестр"
    )
    for path, entry in sorted(гейт_путей.PLANNED_CHECKS.items()):
        assert entry.anchor.parent == RUNBOOK_DIR, (
            f"якорь плановой проверки `{path}` лежит вне каталога разделов оператора: "
            f"{entry.anchor}"
        )
        assert TASK_ID.fullmatch(entry.task), (
            f"задача `{entry.task}` плановой проверки `{path}` не соответствует грамматике "
            "карточки `T-NNN`"
        )


def test_периметр_алерт_остаётся_вне_реестра_процедур() -> None:
    """Срок сертификата периметра — не процедура `TZ` §12.6: её сторожит другой контракт."""
    assert PERIMETER_WORKFLOW.is_file()
    assert all(p.name.isascii() for p in PROCEDURES), "имена процедур обязаны латиницей"
