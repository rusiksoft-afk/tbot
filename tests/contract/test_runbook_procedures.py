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
6. отсрочка описана в `ADR-038`, а каталог инцидентов `docs/incidents/` — до своего среза
   отсутствует (ранбук обязан называть это отсрочкой, а не местом, куда «надо писать»).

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
from tests.paths import ROOT

CI_YAML: Final = ROOT / ".github" / "workflows" / "ci.yml"
PERIMETER_WORKFLOW: Final = ROOT / ".github" / "workflows" / "perimeter-tls.yml"
RUNBOOK_DIR: Final = ROOT / "docs" / "runbook"
ADR_REGISTRY: Final = ROOT / "docs" / "adr" / "ADR-038-runbook-registry-and-deferred-procedures.md"
TZ_DEVOPS: Final = ROOT / "docs" / "tz" / "12-observability-and-ops.md"
INCIDENTS_DIR: Final = ROOT / "docs" / "incidents"
WEB_DIR: Final = ROOT / "apps" / "web"
DEV_CLI: Final = ROOT / "scripts" / "dev.py"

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
            "нет машинерии разбора сделки и сверки с отчётом брокера — `T-305`, `T-306`, `T-311`"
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

#: Пути, которые ранбуки называют намеренно несуществующими (позиция отсрочки). Если путь
#: появится, тест краснеет: исключение обязано быть снятым тем же срезом, что завёл файл.
FUTURE_PATHS: Final = {"docs/incidents": "следующий срез `T-703` (шаблон и эскалация `TZ` §15.5)"}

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
    assert "docs/incidents" in text, "`ADR-038` не описывает отсрочку каталога инцидентов"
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


def test_пути_и_глаголы_make_из_ранбуков_существуют() -> None:
    """Ни одна команда готового раздела не ссылается на несуществующий инструмент."""
    verbs = _dev_command_verbs()
    for runbook, text in _runbook_texts().items():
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


def test_события_журнала_из_ранбуков_лежат_в_закрытом_реестре() -> None:
    """Имена `action = '…'` обязаны быть из `AUDIT_ACTIONS`: журнал описан закрытым перечнем."""
    for runbook, text in _runbook_texts().items():
        for action in AUDIT_ACTION.findall(text):
            assert action in AUDIT_ACTIONS, (
                f"раздел `{runbook}` называет событие `{action}`, которого нет в закрытом "
                "реестре журнала (`packages/identity/audit.py`)"
            )


def test_адреса_страниц_и_мутаций_из_ранбуков_объявлены_в_web() -> None:
    """Семейство адресов из раздела обязано существовать в `apps/web` — маршрут нельзя выдумать."""
    sources = _web_source_text()
    for runbook, text in _runbook_texts().items():
        for path in set(WEB_PATH.findall(text)):
            parts = [part for part in path.split("/") if part]
            family = "/" + "/".join(parts[:2]) if len(parts) >= 2 else path
            assert f'"{family}' in sources, (
                f"раздел `{runbook}` ведёт по адресу `{family}`, которого нет среди литералов "
                "`apps/web`"
            )


def test_готовый_ранбук_не_обещает_исполненность_отложенного() -> None:
    """Если готовый раздел поминает отложенную машину, он обязан назвать это отсрочкой."""
    deferred_names = {p.name for p in PROCEDURES if p.status == STATUS_DEFERRED}
    deferred_machines = ("kill-switch", "flatten", "токен брокера", "токена у брокера")
    for runbook, text in _runbook_texts().items():
        mentioned = [name for name in deferred_names if f"`{name}`" in text]
        mentioned += [machine for machine in deferred_machines if machine in text]
        if not mentioned:
            continue
        assert any(marker in text for marker in DEFERRAL_MARKERS), (
            f"раздел `{runbook}` упоминает отложенное ({', '.join(sorted(set(mentioned)))}), "
            "но не помечает это словами отсрочки"
        )
        assert TASK_ID.search(
            text
        ), f"раздел `{runbook}` упоминает отложенное без номера блокирующей задачи"


def test_каталог_инцидентов_и_шаблон_пока_не_заведены() -> None:
    """Отсрочка каталога `docs/incidents/` держится фактом его отсутствия в репозитории."""
    assert not INCIDENTS_DIR.exists(), (
        "каталог `docs/incidents/` появился: снимите позицию отсрочки в контракте, в `ADR-038` "
        "и в `docs/runbook/compromised-token.md` — и назовите шаблон записи инцидента"
    )
    text = _read(ROOT / "docs/runbook/compromised-token.md")
    assert (
        "docs/incidents" in text
    ), "ранбук `compromised-token` обязан называть место записи инцидента и его отсрочку"
    assert (
        "ещё нет" in text or "отложено" in text or "следующий срез" in text
    ), "отсрочка каталога инцидентов в разделе не помечена"


def test_периметр_алерт_остаётся_вне_реестра_процедур() -> None:
    """Срок сертификата периметра — не процедура `TZ` §12.6: её сторожит другой контракт."""
    assert PERIMETER_WORKFLOW.is_file()
    assert all(p.name.isascii() for p in PROCEDURES), "имена процедур обязаны латиницей"
