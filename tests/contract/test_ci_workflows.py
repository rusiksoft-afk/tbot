"""Контрактный тест на файлы CI: их сначала читает GitHub, а не человек.

Ошибка в YAML workflow'ах не видна ни `ruff`, ни `mypy`, ни локальными тестами — она
проявляется только в момент запуска, когда коммит уже в `main`. Поэтому структура и ключевые
константы проверяются здесь: парсинг YAML, обязательные job'ы, и главное — базовый уровень
подавлений проверок должен совпадать с фактическим числом в дереве (в CI за этим следит шаг
`suppress-growth`; здесь мы ловим расхождение до коммита).

С 2026-12-04 здесь же держится контракт на guard живости носителя `SYSTEM`-алертов (`ADR-052`,
`ADR-037`): job в `ci.yml`, имя и порог из политики, закрытый перечень опций инструмента замера и
названный носитель в документе оператора. Оффлайновые пробы самого инструмента —
`tests/unit/test_alert_carrier_liveness.py`.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import Any, Final, NamedTuple
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from tests.paths import COMPOSE_PROD, load_compose_yaml, load_script, run_text

ROOT = Path(__file__).resolve().parents[2]
_LIVE_DIR = Path(__file__).resolve().parents[1] / "integration"
CI_FILE = ROOT / ".github" / "workflows" / "ci.yml"
IMAGE_FILE = ROOT / ".github" / "workflows" / "image.yml"
PERIMETER_FILE = ROOT / ".github" / "workflows" / "perimeter-tls.yml"
# Все workflow'ы репозитория одним списком: проверка разбора YAML и проверки текста шагов обязаны
# доставать и ежедневный проб периметра (`ADR-036`), иначе новый workflow живёт вне тех же правил,
# что и остальные, и ломается только в момент запуска.
WORKFLOW_FILES: tuple[Path, ...] = (CI_FILE, IMAGE_FILE, PERIMETER_FILE)
PROD_ENV_FILE = ROOT / "deploy" / "tbot.prod.env"

# Политика guard'а живости (`ADR-052`): имя job'а, имя носителя, переменная авторизации и порог
# берутся из самого инструмента, а не переписываются в тесте. Имя job'а из политики — тот же приём,
# что `REHEARSAL_CI_JOB` в `ADR-040`: ссылка решения на носителя исполнения проверяется машинно.
CARRIER = load_script("alert_carrier_liveness")

REQUIRED_JOBS: tuple[str, ...] = (
    "quality",
    "tests",
    "migrations",
    "secret-scan",
    "audit",
    "compose-smoke",
    "prod-config",
    "deploy-check",
    "broker-tls",
    CARRIER.CARRIER_LIVENESS_CI_JOB,
)


def _load(path: Path) -> dict[str, Any]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict), f"{path.name}: ожидаем отображение верхнего уровня"
    return payload


@pytest.mark.parametrize(
    "path",
    [CI_FILE, IMAGE_FILE, PERIMETER_FILE],
    ids=[path.name for path in WORKFLOW_FILES],
)
def test_workflow_разбирается_как_yaml(path: Path) -> None:
    # Именно эта проверка поймала первую версию ci.yml: unquoted `name:` со двоеточием внутри
    # делала workflow непарсируемым, и падение было видно только в GitHub.
    payload = _load(path)
    assert "jobs" in payload, f"{path.name}: нет секции jobs"


def test_обязательные_job_ы_присутствуют_и_описаны() -> None:
    jobs = _load(CI_FILE)["jobs"]
    missing = [name for name in REQUIRED_JOBS if name not in jobs]
    assert not missing, f"в CI нет job'ов: {missing}"
    for name, spec in jobs.items():
        assert "runs-on" in spec, f"job {name}: нет runs-on"
        steps = spec.get("steps")
        assert isinstance(steps, list), f"job {name}: шаги должны быть списком"
        assert steps, f"job {name}: нет шагов"


def test_базовый_уровень_подавлений_совпадает_с_фактом() -> None:
    """Число в workflow и число в дереве не имеют права разъезжаться.

    Рост без объяснения запрещён (см. `docs/acceptance/m0-quality.md §2`), но и занижать
    базовый уровень молча нельзя: тогда шаг `suppress-growth` перестанет что-то охранять.
    Счётчик один — `scripts/count_suppressions.py`; он же используется в CI, поэтому проверка
    не зависит от совпадения двух копий регулярного выражения.
    """
    env = _load(CI_FILE).get("env", {})
    declared = int(str(env["SUPPRESSION_BASELINE"]))
    completed = run_text(
        [sys.executable, str(ROOT / "scripts" / "count_suppressions.py")],
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    actual = int(completed.stdout.strip().splitlines()[-1])
    assert declared == actual, (
        f"SUPPRESSION_BASELINE={declared}, а в дереве {actual} — обнови значение вместе "
        "с объяснением в описании PR и в инвентаризации подавлений"
    )


def test_стенд_в_ci_использует_каталог_секретов_compose() -> None:
    """Compose разрешает `./secrets/...` относительно deploy/compose.yaml.

    Если CI положит секреты в корень репозитория, стенд стартует с пустым `/run/secrets`, и
    `web` не пройдёт `/readyz` — то есть job будет падать по причине, не связанной с кодом.
    """
    jobs = _load(CI_FILE)["jobs"]
    steps = jobs["compose-smoke"]["steps"]
    script = "\n".join(str(step.get("run", "")) for step in steps)
    assert "mkdir -p deploy/secrets" in script
    for name in ("db_password", "db_url", "tg_bot_token", "tg_socks_password"):
        assert f"deploy/secrets/{name}" in script, f"секрет {name} не создаётся в нужном каталоге"


def test_порог_покрытия_в_конфиге_не_ниже_обещанного() -> None:
    """Порог покрытия задаётся один раз (pyproject), и он не должен «тихо» падать."""
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r"fail_under\s*=\s*([0-9.]+)", pyproject)
    assert match, "в pyproject.toml нет fail_under для coverage"
    assert float(match.group(1)) >= 80.0, "порог покрытия ниже обещанного в TZ §4"


def _inside_base(script: str) -> list[str]:
    """Команды, которые исполняются ВНУТРИ контейнера базы (всё, что идёт после `exec -T postgres`).

    Запрет отсутствующих в образе инструментов относится к тому, что исполняется внутри образа, а не
    ко всему шагу: хостовые пробы правомерно зовут `python3` (на раннере он есть), а контейнер базы —
    нет. Фрагмент продолжается до конца строки оболочки, включая строки, склеенные обратным слешем.
    """
    fragments: list[str] = []
    lines = script.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        marker = line.find("exec -T postgres")
        if marker >= 0:
            fragment = line[marker:]
            while fragment.rstrip().endswith("\\") and index + 1 < len(lines):
                index += 1
                fragment += "\n" + lines[index]
            # Здесь heredoc: то, что в нём, исполняется внутри базы, и пропускать тело нельзя —
            # именно так в него мог бы вернуться `python3`.
            heredoc = re.search(r"<<[-]?\s*([A-Za-z_][A-Za-z_0-9]*)", fragment)
            if heredoc is not None and index + 1 < len(lines):
                word = heredoc.group(1)
                while index + 1 < len(lines):
                    index += 1
                    fragment += "\n" + lines[index]
                    if lines[index].strip() == word:
                        break
            fragments.append(fragment)
        index += 1
    return fragments


def test_пробы_внутри_контейнера_базы_не_требуют_инструментов_которых_в_нём_нет() -> None:
    """В образе postgres нет python3 — debian-slim без recommends, пакетов Python там нет.

    Шаг «у контейнера базы нет исходящего трафика» запускает пробу внутри контейнера базы;
    с `python3` он падал бы на `executable file not found`, то есть приёмка egress вообще
    не выполнялась бы. Разрешены только bash (он есть в образе — entrypoint написан на bash)
    и coreutils.
    """
    steps = _load(CI_FILE)["jobs"]["compose-smoke"]["steps"]
    probes = [
        str(step.get("run", "")) for step in steps if "exec -T postgres" in str(step.get("run", ""))
    ]
    assert probes, "проверка egress контейнера базы пропала из job `compose-smoke`"
    # Шагов, заходящих в контейнер базы, теперь несколько (приёмка T-103, прогон дампа `pg_dump`,
    # проверка восстановления `psql`). Требовать `bash` у всех — значило бы требовать его там, где
    # внутри базы вызывается только утилита образа; замер на площадке 2026-11-30: `psql`, `pg_dump`,
    # `pg_restore`, `gpg` в образе есть, `python3` и `age` — нет. Поэтому «должен запускать bash»
    # Закреплено за пробой, которая исполняет внутри базы скрипт (`bash -s`), а перечень отсутствующих
    # инструментов запрещён во всём, что исполняется внутри контейнера (фрагменты после `exec -T postgres`):
    # шаг копии-основы правомерно зовёт `python3` на хосте и одновременно заходит в базу за состоянием
    # архиватора, и проверять весь текст шага — значило бы запретить хостовые пробы.
    assert any(
        "bash -s" in script for script in probes
    ), "проба внутри базы должна запускать bash: в образе есть только bash и coreutils"
    for script in probes:
        inside = _inside_base(script)
        assert (
            inside
        ), "шаг заходит в контейнер базы, но что именно там исполняется — не разбирается"
        for fragment in inside:
            for missing in ("python3", "curl", "wget", "nc "):
                assert (
                    missing not in fragment
                ), f"в образе postgres нет {missing.strip()}: проба внутри базы зовёт его ({fragment[:80]})"


def test_приёмка_стенда_требует_readyz_у_web_и_engine() -> None:
    """Приёмка T-005 — «/readyz 200 у web и engine»: пробы должны быть явными.

    Healthcheck engine тоже ходит на `/readyz`, но выводить приёмку из этого косвенно нельзя:
    `up --wait` прошёл бы и при liveness-ручке, если бы шаг приёмки её подменил.
    """
    steps = _load(CI_FILE)["jobs"]["compose-smoke"]["steps"]
    runs = [str(step.get("run", "")) for step in steps if step.get("run")]
    joined = "\n".join(runs)
    probe = "python -m packages.common.health_probe"
    for svc, port in (("web", 8080), ("engine", 9101)):
        assert (
            f"exec -T {svc} {probe} --url http://127.0.0.1:{port}/readyz" in joined
        ), f"в compose-smoke нет строгой readiness-пробы {svc}:{port}/readyz"
    for port in (9101, 9103):
        assert f"{probe} --liveness --url http://127.0.0.1:{port}/healthz" in joined, port


def _runs(job: str) -> str:
    """Все shell-скрипты job'а одним текстом: так удобно искать признаки приёмочной проверки."""
    steps = _load(CI_FILE)["jobs"][job]["steps"]
    return "\n".join(str(step.get("run", "")) for step in steps if step.get("run"))


def test_приёмка_доверия_к_брокеру_покрывает_обе_половины_условия() -> None:
    """AC-broker-gateway-02 (T-006): «без корня — падает, с корнем — работает».

    Отдельного шага «корень установлен» в CI нет, поэтому обе половины закрепляются текстом
    job'ов: отрицательная — пробой без якоря и ассертом в job `deploy-check`, положительная —
    пробой с закреплённым корнём и проверкой системного набора доверия в образе.
    """
    broker_tls = _runs("broker-tls")
    for marker in (
        "--expect unverified",
        "--expect verified",
        "--extra-ca deploy/ca/ru-trusted-root-ca.pem",
        "python scripts/ca_policy.py",
    ):
        assert marker in broker_tls, f"в job `broker-tls` пропало {marker!r}"

    platform_run = _runs("deploy-check")
    assert "не имеет права быть зелёной" in platform_run, (
        "в job `deploy-check` пропал ассерт «без корня НУЦ broker_tls обязан падать» — "
        "именно он не даёт тихо отключить проверку сертификата"
    )

    stand = _runs("compose-smoke")
    assert "ca-certificates.crt" in stand, "проверка системного набора доверия образа пропала из CI"
    assert "ca_policy.py --print-fingerprint" in stand, "отпечаток в compose-smoke должен быть один"


def test_отпечаток_корня_не_дублируется_вне_политики() -> None:
    """Закреплённый якорь живёт в `scripts/ca_policy.py` ровно один раз.

    Копия отпечатка в workflow или Dockerfile — это будущая тихая рассинхронизация: CI начнёт
    проверять старый корень, а приложение ходить по новому, и зелённый прогон будет врать.
    В документации отпечаток разрешён: это инструкция для человека, который ставит корень руками.
    """
    policy = (ROOT / "scripts" / "ca_policy.py").read_text(encoding="utf-8")
    pinned = re.findall(r"\b[0-9a-f]{64}\b", policy)
    assert (
        len(pinned) == 1
    ), f"в ca_policy.py ожидался один закреплённый отпечаток, найдено {pinned}"

    checked: list[Path] = [
        CI_FILE,
        IMAGE_FILE,
        ROOT / "deploy" / "Dockerfile",
        ROOT / "deploy" / "compose.yaml",
        ROOT / "deploy" / "compose.override.yaml",
        ROOT / "scripts" / "deploy_check.py",
        ROOT / "scripts" / "tls_trust_probe.py",
    ]
    for path in checked:
        assert not re.search(r"\b[0-9a-f]{64}\b", path.read_text(encoding="utf-8")), (
            f"{path.relative_to(ROOT)}: отпечаток корня закреплён ещё и здесь — должен быть один "
            "источник (scripts/ca_policy.py)"
        )


# Маркер шага живой TLS-пробы к брокеру (`ADR-081`): имя уникально в job`е. Ловить живой цикл
# фразой «доверена набору образа» было бы правдоподобной ошибкой контракта — та же фраза звучит
# в job`е `broker-tls`, и позитивные проверки прошли бы по чужому шагу.
_TLS_STEP_MARKER: Final = "корень НУЦ установлен в системный набор доверия образа"

# Имена, которым запрещено получать числовой литерал внутри шага: именно они задают границы
# повтора, а второй экземпляр числа в workflow означал бы, что шаг больше не читает политику
# (тот же приём, что `MIN_LEAF_DAYS_LEFT` в `ADR-033` и `LIVENESS_MAX_AGE_HOURS` в `ADR-052`).
_RETRY_BOUND_NAMES: Final = frozenset(
    {"attempts_limit", "pause_seconds", "attempts", "pause", "retries", "backoff"}
)

# Формы отказа, которые превращают живой шаг в пропускаемый. Живой шаг доказывает половинку
# AC-broker-gateway-02 «с установленным корнем соединение обязано состояться»: шаг, который
# глушит собственную ошибку, перестаёт доказывать что-либо, а прогон остаётся зелёным.
_SUPPRESSION_FORMS: Final = ("|| true", "set +e", "set +o pipefail", "continue")

# Закрытый перечень модулей живой пробы: `time` нужен паузе повтора, `socket` и `ssl` — самой
# пробе, а `base64`/`hashlib`/`re`/`pathlib` — разбору связки. Расширение перечня — это не
# деталь вывода, а новый способ обойти проверку (подмена `os.system`).
_PROBE_ALLOWED_IMPORTS: Final = frozenset(
    {"base64", "hashlib", "pathlib", "re", "socket", "ssl", "sys", "time"}
)


def _tls_probe_halves() -> tuple[int, str, str]:
    """Индекс шага живой TLS-пробы, её shell-половина и тело heredoc'а как отдельный Python.

    Половины разделяются намеренно: границы повтора читает shell-половина вызовом политики,
    а живая проба — Python внутри heredoc'а, и его обязан разбирать `ast`, а не `grep`: текстом
    легко принять комментарий за обработчик отказа.
    """
    index, script = _step_of("compose-smoke", _TLS_STEP_MARKER)
    head, separator, tail = script.partition("<<'PY'\n")
    assert separator, "в шаге живой TLS-пробы пропал heredoc с Python-половиной"
    body = tail.rsplit("PY", 1)[0]
    return index, head, body


def _tls_probe_body_ast() -> ast.Module:
    """Разобранное тело живой пробы: `ast` видит обработчики, а не строки со словом `except`."""
    return ast.parse(_tls_probe_halves()[2])


def test_живой_tls_шаг_идёт_после_сборки_образа_и_подъёма_стенда() -> None:
    """Живая проба мерит доверие того образа, который собрал и поднял этот же job.`

    Порядок шагов в job`е не защищён ничем, кроме этого контракта: перенос пробы выше сборки
    даёт «no such image» вместо ответа о наборе доверия, и отличить одно от другого по журналу
    нельзя.
    """
    tls_index, _, _ = _tls_probe_halves()
    for marker in (
        "deploy/compose.override.yaml build",
        "deploy/compose.override.yaml up -d --wait",
    ):
        marker_index, _ = _step_of("compose-smoke", marker)
        assert tls_index > marker_index, (
            f"шаг живой TLS-пробы стоит раньше {marker!r}: у пробы ещё нет образа стенда, "
            "а проверка доверия обязана мерить именно собранный конвейером образ"
        )


def test_живой_tls_шаг_получает_границы_повтора_из_политики() -> None:
    """Число попыток и пауза закреплены в `scripts/ca_policy.py`, шаг читает их оттуда.

    Второй экземпляр числа в workflow — это рассинхронизация: шаг повторял бы по своему числу,
    а политика и оформление описывали другое. Тот же приём, что `--print-fingerprint` для
    отпечатка корня: значение передаётся в шаг argv, а не переписывается в него.
    """
    _, shell, body = _tls_probe_halves()
    for marker in ("--print-fingerprint", "--print-probe-retry-bounds"):
        assert marker in shell, f"в shell-половине шага пропал вызов политики {marker!r}"
    for argument in ('"$expected"', '"$attempts"', '"$pause"'):
        assert argument in shell, (
            f"shell-половина больше не передаёт в живую пробу {argument}: Python-половина "
            "читает границы из argv, и без передачи они берутся не из политики"
        )

    tree = ast.parse(body)
    assigned: dict[str, ast.expr] = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
        ):
            assigned[node.targets[0].id] = node.value

    for name, source in (
        ("attempts_limit", "int(sys.argv[2])"),
        ("pause_seconds", "float(sys.argv[3])"),
    ):
        assert name in assigned, f"живая проба больше не читает границу {name!r}"
        value = assigned[name]
        assert isinstance(value, ast.Call), f"{name} больше не разбирается из argv"
        assert ast.unparse(value) == source, (
            f"{name} присваивается не {source!r}: граница повтора перестала приходить из "
            "политики через argv (или слоты argv перепутаны местами)"
        )
    for name, value in assigned.items():
        assert not (name in _RETRY_BOUND_NAMES and isinstance(value, ast.Constant)), (
            f"граница повтора {name!r} записана числом прямо в шаге — второй экземпляр "
            "числа из scripts/ca_policy.py"
        )

    policy = load_script("ca_policy")
    completed = run_text(
        [sys.executable, str(ROOT / "scripts" / "ca_policy.py"), "--print-probe-retry-bounds"],
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    printed = completed.stdout.strip().split()
    assert printed == [str(policy.TLS_PROBE_ATTEMPTS), str(policy.TLS_PROBE_PAUSE_SECONDS)], (
        f"флаг политики печатает {printed}, а её константы — {policy.TLS_PROBE_ATTEMPTS} и "
        f"{policy.TLS_PROBE_PAUSE_SECONDS}: шаг получил бы границы не из единственного места"
    )


def test_живой_tls_шаг_повторяет_сетевой_отказ_и_не_прячет_отказ_доверия() -> None:
    """Повтор снимает шум resolver-пути исполнителя, но не находку и не саму проверку.

    Отказ доверия цепочки — ровно то, ради чего шаг существует (половинка
    AC-broker-gateway-02, `ADR-043`): если повторять и его, сломанный набор доверия переживал бы
    несколько попыток и краснел бы итогом без имени причины. Поэтому обработчик отказа доверия
    обязан стоять раньше повторяющего обработчика и обязан прерывать пробу, а голый `except`
    и пропускаемый шаг ловятся этим контрактом.
    """
    _, shell, body = _tls_probe_halves()
    code = _code_only("\n".join((shell, body)))
    for forbidden in _SUPPRESSION_FORMS:
        assert forbidden not in code, (
            f"в шаге живой TLS-пробы появился {forbidden!r}: живой шаг не имеет права "
            "становиться пропускаемым — снятие проверки выглядит зелёным прогоном"
        )

    tree = _tls_probe_body_ast()
    handlers = [node for node in ast.walk(tree) if isinstance(node, ast.ExceptHandler)]
    assert (
        handlers
    ), "в живой пробе не осталось обработчиков — отказ сети стал бы падением без имени"
    for handler in handlers:
        assert handler.type is not None, "голый except в живой TLS-пробе прячет причину отказа"
        assert ast.unparse(handler.type) not in ("Exception", "BaseException", "OSError"), (
            "обработчик живой пробы расширен до класса, который накрывает и отказ доверия: "
            "находка набора доверия начала бы повторяться"
        )

    def _handler_line(pattern: str) -> int:
        for handler in handlers:
            if handler.type is not None and pattern in ast.unparse(handler.type):
                return handler.lineno
        raise AssertionError(f"в живой пробе нет обработчика {pattern!r}")

    verification_line = _handler_line("SSLCertVerificationError")
    retry_line = _handler_line("PROBE_RETRY_ERRORS")
    assert verification_line < retry_line, (
        "повторяющий обработчик стоит раньше обработчика отказа доверия: "
        "ssl.SSLCertVerificationError входит в повторяемый набор, и сломанный набор доверия "
        "образа перестал быть находкой"
    )

    verification_handler = next(
        node
        for node in handlers
        if node.type is not None and "SSLCertVerificationError" in ast.unparse(node.type)
    )
    assert any(
        isinstance(node, ast.Raise) for node in verification_handler.body
    ), "обработчик отказа доверия перестал прерывать пробу: отказ цепочки стал бы повтором"

    probe_funcs = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "probe"
    ]
    assert len(probe_funcs) == 1, (
        "живая проба больше не описана одной функцией `probe`: второй экземпляр — это вторая "
        "половинка AC-broker-gateway-02, и зелёным становится не та, что исполняется"
    )
    assert isinstance(probe_funcs[-1].body[-1], ast.Raise), (
        "исчерпание попыток больше не обрывается отказом: без последнего `raise` проба "
        "возвращает пустое значение, и шаг либо врёт зелёным, либо падает без имени причины"
    )
    returns = [node for node in ast.walk(probe_funcs[0]) if isinstance(node, ast.Return)]
    assert len(returns) == 1, (
        "в пробе появился второй возврат: возврат пустого значения перед отказом печатает "
        "строку OK для имени, по которому соединение так и не состоялось"
    )

    retry_defs = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "PROBE_RETRY_ERRORS"
            for target in node.targets
        )
    ]

    assert len(retry_defs) == 1, (
        "повторяемый набор отказов определён не в одной точке: второй перечень означает, "
        "что часть классов повторяется не в том обработчике"
    )
    assert ast.unparse(retry_defs[0].value) == (
        "(socket.gaierror, TimeoutError, ConnectionError, ssl.SSLError)"
    ), (
        "набор повторяемых отказов перестал быть закрытым: `socket.gaierror` — тот самый шум "
        "resolver-пути исполнителя, ради которого заведён повтор, и выпадение любого из четырёх "
        "классов либо возвращает шаг к красному прогону без повтора, либо накрывает отказ доверия"
    )

    calls = [ast.unparse(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)]
    assert calls.count("socket.create_connection") == 1, (
        "живая проба перестала делать ровно одно соединение на попытку: второе соединение "
        "обычно означает, что проверка вынесена из перебора имён и одно имя брокера не мерится"
    )
    assert calls.count("ssl.create_default_context") == 1, (
        "контекст доверия больше не создаётся в каждой попытке: переиспользованный после "
        "неудачного рукопожатия контекст — поведение, которого в правиле нет"
    )

    sleeps = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "time.sleep"
    ]
    assert len(sleeps) == 1, (
        "живая проба перестала делать ровно одну паузу: без паузы повтор идёт в тот же "
        "resolver-путь, а две паузы держат job'а на шаге живой сети"
    )
    assert ast.unparse(sleeps[0].args[0]) == "pause_seconds", (
        "пауза повтора больше не приходит из argv: пауза литералом в шаге — второй экземпляр "
        "числа политики"
    )
    for marker in ("не пропущена", "попыток", "с первой попытки"):
        assert marker in body, (
            f"в выводе или в отказе живой пробы пропало {marker!r}: повтор обязан называть "
            "число попыток и то, что проверка не пропущена, — иначе зелёный прогон врёт о шуме"
        )


def test_живой_tls_проба_держит_свои_импорты_и_не_заводит_обход_сети() -> None:
    """Тело heredoc'а — обычный Python, и его импорты перечислены явно.

    Тело heredoc'а не видит ни `ruff`, ни `mypy`: снятый `import time` превращает паузу в
    `NameError` внутри контейнера, то есть в красный job без имени причины. Обратная сторона
    та же: `os`/`subprocess` в пробе — это способ обойти проверку соединения вызовом изнутри.
    """
    tree = _tls_probe_body_ast()
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    for name in ("socket", "ssl", "sys", "time"):
        assert name in imported, (
            f"проба больше не импортирует {name!r}: без `time` пауза повтора падает "
            "`NameError` внутри контейнера, и отказ шага не называет причину"
        )
    assert imported <= _PROBE_ALLOWED_IMPORTS, (
        f"в пробе появились чужие модули {sorted(imported - _PROBE_ALLOWED_IMPORTS)}: "
        "живая TLS-проба обязана мерить соединение, а не заводить обход через процессы или хост"
    )
    calls = [ast.unparse(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)]
    for forbidden in ("os.system", "subprocess.run", "subprocess.Popen"):
        assert not any(
            call.startswith(forbidden) for call in calls
        ), f"в пробе появился вызов {forbidden!r}: отказ соединения подменяется чужой программой"


def test_живой_tls_шаг_остаётся_на_обоих_именах_брокера_а_повтор_конечен() -> None:
    """Ни одно имя брокера не выпало из живой половины, а сам повтор ограничен числом политики.

    Конечность читается формой цикла, а не числом: `range(1, attempts_limit + 1)` исчерпывается
    ровно за попыток из политики, и любое другое тело цикла означает, что шаг либо не повторяет
    вовсе, либо повторяется по своей границе.
    """
    _, _, body = _tls_probe_halves()
    for host in ("invest-public-api.tbank.ru", "sandbox-invest-public-api.tbank.ru"):
        assert host in body, (
            f"имя {host!r} выпало из живой TLS-пробы: половина AC-broker-gateway-02 для этого "
            "контура перестала проверяться, а прогон остался зелёным"
        )
    assert "for host in hosts:" in body, "живая проба больше не перебирает имена брокера"

    tree = _tls_probe_body_ast()
    loops = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.For)
        and isinstance(node.iter, ast.Call)
        and ast.unparse(node.iter.func) == "range"
    ]
    assert len(loops) == 1, "границы цикла попыток больше не одна: конечность повтора не читается"
    assert ast.unparse(loops[0].iter) == "range(1, attempts_limit + 1)", (
        "цикл попыток живой пробы перестал быть range(1, attempts_limit + 1): конечность "
        "повтора читается именно этой формой"
    )
    assert any(
        isinstance(node, ast.Compare) and ast.unparse(node) == "attempt < attempts_limit"
        for node in ast.walk(tree)
    ), (
        "пауза стала безусловной: последняя несостоявшаяся попытка обязана уходить в итог, "
        "а не спать перед отказом — это держит шаг живой сети на границе задержки job'а"
    )

    policy = load_script("ca_policy")
    attempts = int(policy.TLS_PROBE_ATTEMPTS)
    pause = int(policy.TLS_PROBE_PAUSE_SECONDS)
    assert 2 <= attempts <= 4, (
        f"TLS_PROBE_ATTEMPTS={attempts}: единица превращает «повтор» в прежний молчаливый шаг, "
        "а больше четырёх попыток — это уже ожидание здоровой сети, а не снятие шума resolver-пути"
    )
    assert 1 <= pause <= 30, (
        f"TLS_PROBE_PAUSE_SECONDS={pause}: нулевая пауза не даёт resolver-путу смениться, "
        "а длинная держит job'а на шаге живой сети"
    )


def _scripts_of(job: str) -> str:
    """Скрипты всех шагов job'а одним текстом — так удобнее искать договорённости шагов."""
    steps = _load(CI_FILE)["jobs"][job]["steps"]
    return "\n".join(str(step.get("run", "")) for step in steps)


# Маркер шага пробы читаемости (`T-715`): имя уникально в job`е — проба чтения файла ключей KEK
# называется иначе, и схватить её маркером «читается изнутри контейнера» было бы правдоподобной
# ошибкой контракта: позитивные проверки прошли бы по чужому шагу.
_PROBE_MARKER = "секреты состава: каждый примонтированный"


def _step_of(job: str, marker: str) -> tuple[int, str]:
    """Индекс и скрипт первого шага job'а, в имени или скрипте которого есть `marker`.

    Порядок шагов в `job`е — часть смысла: проба, которой нужен собранный образ или поднятый
    стенд, краснеет от перестановки, а не от содержания. Поэтому порядок проверяется индексом,
    а не «после» по тексту.
    """
    for index, step in enumerate(_load(CI_FILE)["jobs"][job]["steps"]):
        name = str(step.get("name", ""))
        script = str(step.get("run", ""))
        if marker in name or marker in script:
            return index, script
    raise AssertionError(f"в job`е {job!r} нет шага с маркером {marker!r}")


def _code_only(script: str) -> str:
    """Строки шага без комментариев: запрещённый фрагмент в комментарии — объяснение, а не вызов.

    Комментарий «приватные digest из `deploy/tbot.prod.env` не используются» содержит имя файла,
    о котором идёт речь; искать запрещённое по всему тексту шага значило бы требовать писать о
    запрете обоходом.
    """
    return "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))


def _setup_names() -> tuple[list[str], list[str], list[str]]:
    """Реестры имён и классов читателей из эталонного скрипта ввода (`ADR-004`)."""
    code = (ROOT / "deploy" / "vps" / "secrets-setup.sh").read_text(encoding="utf-8")

    def names(var: str) -> list[str]:
        match = re.search(rf"^{var}=\(([^)]*)\)", code, re.MULTILINE)
        assert match, f"{var}: реестр имён не найден — контракт не может сверять пробу с эталоном"
        return match.group(1).split()

    # Класс читателя базы задаёт правило прав скрипта, а не фантазия пробы: имени, где скрипт
    # выдаёт gid 999, ровно одно.
    assert 'elif [ "$1" = "backup_key" ]' in code, (
        "deploy/vps/secrets-setup.sh: правило `gid 999` для ключа копий перестало быть текстом "
        "скрипта — контракт пробы (`T-715`) больше не сверяет классы читателей"
    )
    return names("MOUNTED_NAMES"), names("HOST_READ_ONLY_NAMES"), names("HOST_ONLY_NAMES")


def test_проба_читаемости_секретов_покрывает_каждое_имя_из_реестра_скрипта() -> None:
    """Каждое имя из реестров скрипта ввода попадает в пробу читаемости своим классом.

    Имена секрета переставляют и добавляют (файл туннеля пришёл с `T-714`, ключ копий — с `R2a`),
    а проба, написанная списком имён в камне, тихо перестаёт покрывать новое имя: зелёный job` при
    этом означает «проба прошла», а не «проба прошла по всем секретам состава».
    """
    mounted, host_read_only, host_only = _setup_names()
    _, script = _step_of("compose-smoke", _PROBE_MARKER)

    listed: dict[str, set[str]] = {}
    for var in ("app_names", "db_names", "host_names"):
        match = re.search(rf"^{var}=\(([^)]*)\)", script, re.MULTILINE)
        assert match, f"проба читаемости: список `{var}` не найден"
        listed[var] = {item for item in match.group(1).split() if not item.startswith('"$')}

    assert listed["db_names"] == {"backup_key"}, (
        "проба читаемости: класс читателя базы обязан быть ровно `{backup_key}` — это тот случай, "
        "где скрипт ввода выдаёт `gid 999`, а `gid` приложения ключу противопоказан"
    )
    assert listed["app_names"] == set(mounted) - {"backup_key"}, (
        f"проба читаемости: класс приложения должен покрывать примонтированные имена скрипта ввода "
        f"({sorted(mounted)}) кроме читателя базы, а в шаге — {sorted(listed['app_names'])}"
    )
    assert listed["host_names"] == set(
        host_read_only
    ), f"проба читаемости: класс «только хозяин» обязан покрывать {sorted(host_read_only)}"

    covered = listed["app_names"] | listed["db_names"] | listed["host_names"]
    assert covered == set(mounted) | set(host_read_only), (
        f"проба читаемости покрывает {sorted(covered)}, а эталонный скрипт знает про "
        f"{sorted(set(mounted) | set(host_read_only))}"
    )
    # `telegram_socks_pass` — имя из `HOST_ONLY_NAMES`: его заводит настройка туннеля, а не этот
    # скрипт, но в состав оно монтируется, поэтому обязано быть в пробе отдельным файлом.
    assert (
        "telegram_socks_pass" in script
    ), "проба читаемости: файл туннеля (`HOST_ONLY_NAMES`) выпал из пробы — он монтируется составом"


def test_проба_читаемости_обязана_отличать_политику_от_случайности() -> None:
    """Проба обязана уметь краснеть: каталог — руками эталонного скрипта, читатель — тот, чья норма.

    Зелёная «файл читается» ничего не стоит, если нельзя показать, что она покраснела бы при
    `600 root:root`: именно так выглядела площадка 2026-11-20, где `--check`, разбор состава и
    офлайн-контракты были зелёными, а `run --rm migrate` падал на `/run/secrets/db_url` (`ADR-005`).
    Поэтому контракт требует и положительную, и отрицательную половины, и разделение классов.
    """
    _, script = _step_of("compose-smoke", _PROBE_MARKER)

    # Каталог боевой формы и боевые права ставит эталонный скрипт, а не `chmod` в шаге.
    assert (
        "TBOT_SECRETS_SETUP_DIR=/etc/tbot/secrets" in script
    ), "проба обязана собирать каталог переменная в переменную эталонным скриптом ввода"
    for fragment in ('bash "$script" --force', 'bash "$script" --check'):
        assert fragment in script, (
            f"проба читаемости: шаг должен собирать каталог и сверять его тем же инструментом, "
            f"чей стандарт он доказывает ({fragment!r})"
        )
    assert "grep -c '^OK:'" in script, (
        "проба читаемости: готовность каталога сверяется режимом `--check`, а не числом файлов, "
        "посчитанных руками"
    )
    assert "-eq 6" in script, (
        "проба читаемости: каталог обязан пройти `--check` целиком (пять имён скрипта + файл "
        "туннеля), иначе проба идёт по каталогу, который собственный инструмент назвал бы неготовым"
    )
    assert not re.search(r"^\s*sudo (chmod|chown)\b", script, re.MULTILINE), (
        "проба читаемости: права внутри шага правятся `chmod`/`chown` после записи — проверяться "
        "должна политика эталонного скрипта и один `install`, объявляющий норму (между записью и "
        "`chmod` файл лежит с правами umask — ровно такой зазор был на площадке)"
    )

    # Чтением командует процесс контейнера, а не shell.
    assert (
        'test -r "/probe/$n"' in script
    ), "проба читаемости: решение о праве должен выносить процесс контейнера, а не shell"
    assert (
        "type=bind,src=$dir/$n,dst=/probe/$n,readonly" in script
    ), "проба читаемости: монтирование каталога вместо файла меряло бы права каталога 700 root:root"
    # Классы читателей: приложение — из образа (`USER 10001:10001`), база — uid/gid 999.
    assert "probe tbot-web:dev -" in script, (
        "проба читаемости: класс приложения обязан идти без `--user` — читателя задаёт образ, "
        "иначе проба проверяет подставленного пользователя вместо того, что подставит compose"
    )
    assert (
        "999:999" in script
    ), "проба читаемости: процесс базы обязан читаться под uid/gid 999 (`ADR-029` п. 19)"
    assert "install -o root -g 10001 -m 640" in script, (
        "проба читаемости: ключ копий с `gid` приложения обязан быть проверен как отказ — иначе "
        "разделение классов прав не доказано"
    )
    # Отрицательная половина.
    assert (
        "install -o root -g root -m 600" in script
    ), "проба читаемости: без отрицательной половины при 600 root:root она неотличима от случайности"
    assert "install -o root -g 10001 -m 644" in script, (
        "проба читаемости: без случая `644` нет контроля чувствительности — зелёный вердикт "
        "READABLE обязан отвечать за права файла, а не за факт монтирования"
    )
    assert 'if ! has_verdict "$sensitive" "READABLE ghcr_token"' in script, (
        "проба читаемости: случай `644` ожидается именно чтением (контроль чувствительности); "
        "ждать от него отказа — значит неверно понять норму ADR-005"
    )
    for fragment in ("не читает", "не читается", "читается из контейнера"):
        if fragment in script:
            break
    else:
        raise AssertionError(
            "проба читаемости: у отказа нет внятной причины — вердикт обязан объяснять, какая норма "
            "права нарушена (образец job`а `prod-config`)"
        )

    # Пробный контейнер заперт так же, как боевой runtime, и не зависит от приватного реестра:
    # иначе job` перестал бы исполняться без `ghcr_token`, а проба меряла бы другую среду.
    for lock in ("--network none", "--read-only", "--cap-drop ALL", "no-new-privileges"):
        assert (
            lock in script
        ), f"пробный контейнер обязан быть заперт как боевой runtime: в шаге нет {lock}"
    code = _code_only(script)
    for forbidden in (
        "@sha256:",
        "tbot.prod.env",
        "ghcr.io",
        "sudo docker compose -f deploy/compose.prod.yaml",
    ):
        assert forbidden not in code, (
            f"проба читаемости секретов не должна зависеть от приватных образов и хозяйских путей "
            f"площадки ({forbidden!r})"
        )
    # Наружу — имена, вердикты и метаданные: содержимое файла не печатается ни в одной ветке.
    assert (
        "stat -c" in script
    ), "проба читаемости: метаданные каталога должны попадать в журнал отказа"
    for forbidden in ("cat /etc/tbot/secrets", 'cat "$neg', 'cat "$world', "head -c", "base64"):
        assert forbidden not in code, (
            f"проба читаемости: содержимое файлов секрета не выводится в журнал ({forbidden!r}) — "
            "журнал CI публичный (ADR-019)"
        )


def test_проба_читаемости_идёт_после_сборки_образов_и_подъёма_стенда() -> None:
    """Проба берёт образы, собранные и поднятые этим же job`ом, — значит идти она после них.

    Порядок шагов в `job`е не защищён ничем, кроме этого контракта: перенос пробы выше шага
    `docker compose build` даёт красный job с «image not found», и отличить его от отказа политики
    прав по журналу невозможно.
    """
    probe_index, _ = _step_of("compose-smoke", _PROBE_MARKER)
    for marker in (
        "deploy/compose.override.yaml build",
        "deploy/compose.override.yaml up -d --wait",
    ):
        marker_index, _ = _step_of("compose-smoke", marker)
        assert (
            probe_index > marker_index
        ), f"проба читаемости стоит раньше шага {marker!r}: образа или поднятого стенда ещё нет"


def test_боевой_состав_разбирается_в_ci_а_не_только_руками() -> None:
    """`compose-smoke` поднимает dev-стенд; боевой overlay не исполняется нигде, кроме CI.

    Без шага разбора расхождение в `deploy/compose.prod.yaml` (первая же ошибка — разрыв
    слияния overlay: лишняя публикация порта или сеть с egress у базы) обнаружилось бы только на
    площадке, то есть в момент деплоя.
    """
    script = _scripts_of("prod-config")
    assert (
        "deploy/compose.yaml" in script
    ), "job `prod-config` обязан разбирать состав базовым файлом, как это делает площадка"
    assert (
        "deploy/compose.prod.yaml" in script
    ), "job `prod-config` обязан разбирать состав боевым overlay, как это делает площадка"
    assert "--env-file deploy/tbot.prod.env" in script, (
        "digest берутся из deploy/tbot.prod.env: без `--env-file` compose подставил бы пустые "
        "значения и проверял не тот состав, что пойдёт на площадку"
    )
    assert "config" in script


def test_проверки_разобранного_состава_живут_в_скрипте_а_не_в_workflow() -> None:
    """Логика проверок обязана быть покрываемой офлайн-тестами.

    Вставка `python <<PY …` прямо в workflow не видит ни `mypy`, ни `pytest`, ни покрытие: такой
    шаг постепенно «зарастает» утверждениями, которые никто не исполнял. Поэтому шаг CI только
    вызывает `scripts/prod_compose_check.py`, а его поведение закреплено в
    `tests/unit/test_prod_compose_check.py`.
    """
    script = _scripts_of("prod-config")
    assert (
        "python3 scripts/prod_compose_check.py" in script
    ), "job `prod-config` обязан проверять разбор через скрипт из репозитория"
    assert (
        "<<'PY'" not in script
    ), "проверки разобранного состава переехали обратно в workflow: их нечем покрыть тестами"


def test_разбор_боевого_состава_не_требует_боевых_секретов() -> None:
    """Job не имеет права обращаться к repository secrets: пустышки создаёт сам шаг.

    `compose config` требует, чтобы файлы секретов существовали. Если вместо подставных файлов
    шагу выдать настоящие секреты площадки, они попадут в логи и в кэш раннёра — то есть job
    станет источником компрометации (TZ §8.4).
    """
    script = _scripts_of("prod-config")
    assert (
        "secrets." not in script
    ), "job `prod-config` обратился к секретам репозитория — состав обязан разбираться на пустышках"
    ожидаемые = {
        str(spec["file"])
        for spec in load_compose_yaml(COMPOSE_PROD)["secrets"].values()
        if isinstance(spec, dict) and spec.get("file")
    }
    assert ожидаемые, "в deploy/compose.prod.yaml не осталось файловых секретов"
    for путь in ожидаемые:
        assert путь in script or путь.removeprefix("/etc/tbot/secrets/") in script, (
            f"секрет {путь} не создаётся в job `prod-config` — `compose config` упадёт на "
            "отсутствующем файле, а не на ошибке в составе"
        )


def test_скрипт_ввода_секретов_прогоняется_на_фиктивных_значениях() -> None:
    """Механизм ввода секретов проверяется в CI, значения — нет.

    Настоящие значения в job попасть не могут (TZ §8.4, стоп-лист `AGENTS.md`), но класс ошибок у
    такого скрипта одинаковый и на фиктивных, и на боевых: дописанный перевод строки ломает и DSN,
    и токен; режим 644 читается любой учёткой на хосте; перепутанный порядок ответов кладёт токен в
    чужой файл; значение не по форме (11 цифр вместо DSN, 11 символов вместо PAT, пароль с
    пробелами — замер 2026-11-20 на площадке) проходит как «готово» и рвётся уже на `pull` и
    `migrate`. Поэтому шаг: (а) требует отказа по форме без записи файлов, (б) прогоняет штатный
    ввод с генерацией пароля и сборкой `db_url`, (в) требует совпадения пароля внутри `db_url`,
    (г) проверяет вердикты `--check`, включая отдельную строку про файл туннеля, (д) требует
    падения `--check` на испорченном режиме.
    """
    script = _scripts_of("prod-config")
    assert (
        "script=deploy/vps/secrets-setup.sh" in script
    ), "job `prod-config` не исполняет эталонный скрипт ввода секретов"
    assert (
        script.count('bash "$script"') >= 3
    ), "мало прогонов: нужны отказ по форме, штатная запись и как минимум один `--check`"
    assert "--check" in script, "нет режима проверки готовности"
    assert "--force" in script, (
        "в CI нет терминала: без явного `--force` скрипт обязан отказаться писать файлы — "
        "молчаливая запись из неинтерактивного прогона была бы хуже отказа"
    )
    assert (
        "not a valid password with spaces" in script
    ), "нет фиктивного пароля с пробелами: ровно такой `db_password` лежал на площадке 2026-11-20"
    assert (
        "79135791350" in script
    ), "нет фиктивного значения «11 цифр»: именно так выглядели испорченные db_url и ghcr_token"
    assert 'if [ -e "$tmp/$name" ]' in script, (
        "отказ по форме обязан сопровождаться проверкой, что файлы не созданы: «сообщили о "
        "проблеме и всё равно записали» — тот же дефект"
    )
    assert "PYFIX_OK" in script, (
        "прогон обязан покрывать штатный ввод с пустым db_password: генерация пароля и сборка "
        "db_url из него — тот путь, который не оставляет рассинхона пары файлов"
    )
    assert "chr(58)" in script, (
        "двоеточие в фиктивном токене бота обязано появляться на месте из chr(58): иначе в "
        "файле workflow лежит строка, неотличимая от настоящего токена (её запрещает "
        "test_no_forbidden_references)"
    )
    assert not re.search(r"[0-9]{6,12}:[A-Za-z0-9_-]{35}", script), (
        "в теле job нашлась готовая пара «идентификатор бота:хвост» — фиктивный токен "
        "обязан собираться из частей прямо в прогоне"
    )
    assert (
        "сгенерирован автоматически" in script
    ), "в прогоне не проверяется, что пароль базы действительно сгенерирован, а не запрошен"
    assert "DSN_MATCH" in script, (
        "без проверки, что пароль из db_password встречается внутри db_url, рассинхон пары "
        "файлов остаётся невидимым до падения migrate"
    )
    assert "telegram_socks_pass" in script, (
        "`--check` в CI обязан видеть пятый файл состава: его создаёт T-714, и отсутствие "
        "должно быть отличием, а не тишиной"
    )
    assert "chmod 644" in script, (
        "нет негативной пробы: `--check` обязан отклонять испорченный режим, иначе его "
        "зелёный вывод ничего не значит"
    )
    assert "--remed" in script, (
        "нет прогона `--remed`: переход площадки на политику прав ADR-005 обязан быть проверен, "
        "включая то, что значения файлов при этом не меняются"
    )
    assert '"$before" != "$after"' in script, (
        "`--remed` обязан сверять контрольные суммы файлов: иначе «привести права» легко "
        "превращается в перезапись значений"
    )
    assert 'stat -c %a "$tmp/db_url")" -eq 640' in script, (
        "режим 640 у монтируемого в контейнер секрета — часть контракта ADR-005: 600 даёт "
        "PermissionError в процессе под uid/gid 10001"
    )
    assert "0:10001" in script, "gid процесса из Dockerfile не сверяется в прогоне секретов"
    assert (
        "TBOT_SECRETS_SETUP_DIR" in script
    ), "каталог для прогона задаётся явным именем, чтобы не трогать /etc/tbot/secrets раннёра"
    assert "TBOT_SECRETS_DIR=" not in script, (
        "в других job есть своя переменная TBOT_SECRETS_DIR (каталог секретов приложения): "
        "скрипт ввода не имеет права её перехватывать"
    )
    assert "secrets." not in script, (
        "секреты репозитория GitHub в этот job не попадают: значения фиктивные, боевые секреты "
        "не должны появляться в журнале или кэше"
    )


def test_caddyfile_валидируется_образом_из_env_файла_и_без_доступа_в_сеть() -> None:
    """Тот же бинарник и тот же путь, что на площадке, — и никаких обращений наружу.

    Digest вычитывается из `deploy/tbot.prod.env`, а не переписывается в workflow: копия
    указателя в двух местах обязательно разъедется, и CI начнёт валидировать не тот образ,
    который запускается (тот же смысл у проверки отпечатка корня). `--network none` держит
    шаг подальше от ACME: валидация конфигурации не должна выпускать сертификат.
    """
    script = _scripts_of("prod-config")
    assert (
        '--entrypoint caddy "caddy@$caddy_digest"' in script
    ), "валидировать обязан тот же образ с закреплённым digest, который запускается на площадке"
    assert (
        "^CADDY_DIGEST=" in script
    ), "digest образа Caddy обязан приходить из deploy/tbot.prod.env"
    assert re.search(r"\b[0-9a-f]{64}\b", script) is None, (
        "в job `prod-config` появился закреплённый digest прямо в workflow: единственный "
        "источник указателей — deploy/tbot.prod.env"
    )
    assert "--network none" in script
    assert (
        "--config /etc/caddy/Caddyfile" in script
    ), "валидировать надо тот путь, на котором Caddyfile стоит в контейнере площадки"


def test_каждая_живая_проверка_базы_имеет_свой_шаг_в_ci() -> None:
    """Ни один файл живых проверок базы не должен остаться без шага.

    Причина не в аккуратности: живой файл, который никто не вызывает, выглядит как покрытие.
    Локально на Windows он пропускается (`TBOT_DB_URL` нет), поэтому «проверка есть» без шага в
    job'е `migrations` не значит ничего. Шаг обязан вызывать pytest с `-rs`: группа, которая молча
    пропускается, неотличима от группы, которая прошла.
    """
    runs = [str(step.get("run", "")) for step in _load(CI_FILE)["jobs"]["migrations"]["steps"]]
    live = sorted(path.name for path in _LIVE_DIR.glob("*_db.py"))
    assert live, "каталог с живыми проверками пуст — проверка потеряла смысл"
    unregistered = [name for name in live if not any(name in run for run in runs)]
    assert (
        not unregistered
    ), f"эти живые файлы не исполняются ни одним шагом job'а `migrations`: {unregistered}"
    silent = [name for name in live if not any(name in run and "-rs" in run for run in runs)]
    assert not silent, (
        f"шаг, исполняющий {silent}, не показывает пропуски (нет -rs): молча пропущенная группа "
        "неотличима от прошедшей"
    )


def test_файл_ключей_исполняется_на_раннере_от_root_с_позитивом_и_негативом() -> None:
    """`ADR-014` п. 5 и `ADR-005`: хозяйский инструмент файла ключей прогоняется в CI целиком.

    На площадке этот файл создаёт и чинит оператор руками, а читает его процесс контейнера.
    Локально на Windows POSIX-бит нет, поэтому «права правильные» без Linux-прогона не значит
    ничего (тот же вывод, что и у живых проверок базы ниже). Шаг обязан содержать все четыре
    вещи: создание по штатному пути, `--check`, негативную пробу (сломанный режим обязан давать
    красный `--check`, иначе зелёная диагностика ничего не стоит) и `--remed`, который права
    чинит, а значение не трогает. Порядок тоже контракт: compose раннёра требует, чтобы файловые
    секреты уже лежали на месте, поэтому файл обязан появиться до разбора состава.
    """
    script = _scripts_of("prod-config")
    for признак, повод in (
        (
            "deploy/vps/keys_setup.py",
            "инструмент файла ключей не исполняется в CI: его запуск на Linux под root — единственная "
            "проверка, что инструкция оператора вообще исполнима",
        ),
        (
            "/etc/tbot/keys/kek.json",
            "прогон идёт по другому пути: путь из TZ §8.4 и путь compose обязаны совпадать",
        ),
        ("--check", "нет диагностики прав и формы файла ключей"),
        ("--remed", "нет проверки приведения прав — а именно этим режимом чинят площадку"),
    ):
        assert признак in script, f"job `prod-config`: {повод}"
    assert "if sudo python3 deploy/vps/keys_setup.py --check; then" in script, (
        "нет негативной пробы: `--check` обязан краснеть на режиме, при котором процесс контейнера "
        "файл не читает"
    )
    assert "chmod 600" in script, "негативная проба не ломает права: проверять нечего"
    assert "setpriv --reuid=10001 --regid=10001 --clear-groups" in script, (
        "job `prod-config`: нет пробы DAC от uid/gid процесса в образе — половина `ADR-005` "
        "('нужна группа контейнера') проверялась только руками на живой ВМ"
    )
    assert "if sudo setpriv" in script, (
        "проба DAC односторонняя: надо требовать и чтения при `640 root:gid 10001`, и отказа при "
        "`600 root:root`"
    )
    assert script.index("keys_setup.py") < script.index("config --quiet"), (
        "файл ключей создаётся после разбора состава: `compose config` упадёт на отсутствующем "
        "файле, а не на ошибке в составе"
    )


def test_стенд_создаёт_файл_ключей_инструментом_и_читает_его_изнутри_контейнера() -> None:
    """Dev-стенд обязан доказывать «файл ключей читается составом», а не «файл существует».

    Инструмент пишет файл, приложение читает его другим кодом, а compose приносит хозяйские права
    в контейнер. Каждое звено падает по-своему, и все три падения выглядят как «привязку создать
    нельзя» уже на площадке. Поэтому в `compose-smoke`: (а) пустышку создаёт сам инструмент —
    формат JSON с версиями принимает только парсер приложения, «просто файл» не годится; (б) доступ
    процессу контейнера выдаётся группой 10001, потому что приложение отвергает любые биты шире
    `0640` (`packages.common.crypto.kek_file_mode_error`) — `chmod 644`, как у строковых секретов
    стенда, дал бы красный шаг; (в) чтение проверяется внутри контейнера `web`, через настройку
    `TBOT_KEK_FILE`, и наружу выходят только метаданные.
    """
    script = _scripts_of("compose-smoke")
    assert (
        "python3 deploy/vps/keys_setup.py --path deploy/secrets/kek.json --expect-owner any"
        in script
    ), "dev-копию файла ключей создаёт не эталонный инструмент (или по другому пути)"
    assert (
        "chgrp 10001 deploy/secrets/kek.json" in script
    ), "группа контейнера не выдана: процесс состава не прочитает файл с нормой 0640"
    assert (
        "chmod 644 deploy/secrets/kek.json" not in script
    ), "файлу ключей расширили права: приложение отвергает режим шире 0640, шаг обязан это ловить"
    assert "describe_key_ring" in script, (
        "чтение файла ключей не проверяется: смонтированный секрет обязан разбираться парсером "
        "приложения"
    )
    assert "load_settings().kek_file" in script, (
        "путь внутри контейнера не сверяется с настройкой: расхождение `TBOT_KEK_FILE` и точки "
        "монтирования секрета нечем поймать"
    )
    assert (
        "exec -T web python - <<" in script
    ), "чтение проверяется снаружи контейнера: права процесса состава при этом не проверяются"
    assert script.index("keys_setup.py") < script.index("config --quiet"), (
        "dev-копия появляется после разбора состава: `compose config` требует, чтобы файловые "
        "секреты уже существовали"
    )


def test_шаги_ci_не_используют_скобочный_шаблон_с_переводом_строки() -> None:
    """`[^\n]` в регулярке grep — это «не обратный слеш и не буква n», а не «не перевод строки».

    Замер CI `46593522152`: проба «`--check` назвал мировые биты ключа» отвалилась на собственном
    паттерне — между `644` и `нужно 640` в строке вердикта стоит латинская `n`
    (`root:systemd-journal`), через которую скобочное выражение не переходит. Поведение скрипта
    при этом верное, а проба красная: ровно тот класс дефекта, где «красный CI» означает
    нерабочую проверку, а не поломку. `grep` сравнивает текст построчно и сам, поэтому перевод
    строки в шаблоне не нужен: нужен `.*`.
    """
    for path in WORKFLOW_FILES:
        text = path.read_text(encoding="utf-8")
        assert "[^\n]" not in text, f"{path.name}: греп-шаблон с `[^\n]` — совпадений не будет"


def test_каждая_проверка_счётчика_в_пробах_секретов_печатает_причину() -> None:
    """Голый `test`/`grep -q` под `set -e` обрывает шаг молча: журнал обязан называть вердикт.

    Замер тех же прогонов (`46592252243`, `46593522152`): шаг умирал с кодом 1 или 2 без единой
    зацепки, потому что вывод разбираемой проверки уходил в файл и не печатался. Правило:
    проверка счётчика `OK:` обязана быть с `say_fail`, а сама функция печатает сохранённый вывод
    и разбор каталога (имена, режимы, владельцев, размеры — значений там нет).
    """
    script = _scripts_of("prod-config")
    assert "say_fail()" in script, "нет функции, которая печатает причину отказа пробы"
    for match in re.finditer(r"grep -c '\^OK:'", script):
        tail = script[match.start() : match.start() + 260]
        assert "say_fail" in tail, f"проверка счётчика без вердикта: …{tail[:120]}…"
    assert "printf '-" not in script, (
        "формат printf начинается с дефиса: bash разбирает его как опцию "
        "(замер 46593522152: `printf: --: invalid option`), нужен `printf '%s\n' …"
    )


# ─── Ежедневная проба срока сертификата TLS-периметра (`ADR-036`, `T-716`) ───────────────────


def _perimeter_job() -> dict[str, Any]:
    jobs = _load(PERIMETER_FILE)["jobs"]
    assert isinstance(jobs, dict), "jobs обязан быть отображением"
    assert list(jobs) == ["perimeter-tls"], f"workflow обязан иметь один job: {list(jobs)}"
    job = jobs["perimeter-tls"]
    assert isinstance(job, dict), "job обязан быть отображением"
    return job


def _perimeter_steps() -> list[Any]:
    steps = _perimeter_job()["steps"]
    assert isinstance(steps, list), "шаги job'а обязаны быть списком"
    return steps


def _perimeter_triggers() -> dict[Any, Any]:
    payload: dict[Any, Any] = _load(PERIMETER_FILE)
    # PyYAML разбирает ключ `on:` как булево `true` — оба написания допустимы.
    triggers = payload.get("on", payload.get(True))
    assert isinstance(triggers, dict), f"секция триггеров не разобрана: {triggers!r}"
    return triggers


def _step_scripts(steps: list[Any]) -> str:
    """Скрипты всех шагов job'а одним текстом."""
    return "\n".join(str(step.get("run", "")) for step in steps)


def test_проба_периметра_запускается_раз_в_сутки_и_вручную() -> None:
    """Строка `TZ` §12.4 говорит «проверка раз в сутки»: push'ом это не обеспечивается.

    `ci.yml` запускается на коммиты; в недели без коммитов суточного контроля не было бы вовсе,
    а отказ перевода Let's Encrypt тихий ровно поэтому. Ручной запуск обязателен вторым
    триггером: GitHub снимает автоматически заведённые `schedule` у репозитория без коммитов 60
    суток, и «проба не сработала» обязана отличаться от «пробу нечем запустить».
    """
    triggers = _perimeter_triggers()
    schedule = triggers.get("schedule")
    assert isinstance(schedule, list), "ежедневного расписания нет"
    assert schedule, "расписание объявлено, но пустое"
    crons = [str(item.get("cron", "")) for item in schedule]
    assert len(crons) == 1, f"расписание должно быть одним: {crons}"
    cron = crons[0]
    fields = cron.split()
    assert len(fields) == 5, f"расписание {cron!r} обязано быть из пяти полей"
    assert fields[3] == "*", f"расписание {cron!r}: поле месяца обязано быть звёздочкой"
    assert (
        fields[4] == "*"
    ), f"расписание {cron!r} не «каждые сутки»: поле дня обязано быть звёздочкой"
    assert "workflow_dispatch" in triggers, "ручной запуск снят — проба недоступна оператору"
    assert (
        "push" not in triggers
    ), "проба периметра привязана к push: суточный контроль снова зависит от коммитов"
    assert "pull_request" not in triggers, "проба периметра привязана к пул-реквесту"


def test_проба_периметра_не_хранит_своих_значений_имени_порта_и_порога() -> None:
    """Имя, порт и порог читаются из политик репозитория, а не переписаны в workflow.

    Копия имени в workflow означает «алерт мерит домен, который Caddy не публикует», копия порога —
    «алерт по одному числу, гейт по другому». Тот же урок, что с дублями границ машины
    (`ADR-033`) и с отпечатком корня (проверка выше по этому файлу).
    """
    text = PERIMETER_FILE.read_text(encoding="utf-8")
    steps = _perimeter_steps()
    policy_steps = [
        step
        for step in steps
        if "ca_policy.MIN_LEAF_DAYS_LEFT" in str(step.get("run", ""))
        and "deploy_policy.PERIMETER_HOSTNAME" in str(step.get("run", ""))
        and "deploy_policy.PERIMETER_PORT" in str(step.get("run", ""))
    ]
    assert policy_steps, (
        "в workflow нет шага, который достаёт имя, порт и порог из политик репозитория "
        "(ca_policy + deploy_policy)"
    )
    assert "steps.policy.outputs" in text, "значения не передаются шагам: их подставляют литералом"

    # Литералы запрещены в исполняемой части (шаги `run` и `uses`): единственный источник значений
    # — политики. Комментарий имя назвать вправе: оно объясняет оператору, что именно мерится, и
    # вымарывать его — значит потерять подсказку ровно в том месте, где она нужна.
    executable = "\n".join(f"{step.get('run', '')}\n{step.get('uses', '')}" for step in steps)
    # Запрещены оба имени: и боевое (его единственный источник — политика), и выведенное из
    # боя вместе со старой ВМ (ADR-083): оно не имеет права вернуться в исполняемый шаг,
    # иначе алерт мерил бы сертификат домена, который наружу не отдаётся.
    banned_names = (load_script("deploy_policy").PERIMETER_HOSTNAME, "tbot.rusiksoft.ru")
    for banned in banned_names:
        assert banned not in executable, (
            f"боевое имя периметра {banned!r} переписано в шаг: единственный источник — "
            "deploy_policy.PERIMETER_HOSTNAME (его же сверяет контракт о составе)"
        )
    for pattern in (r"--min-days-left\s+[0-9]",):
        assert (
            re.search(pattern, executable) is None
        ), f"в шаге появился литерал порога по шаблону {pattern!r}: нужен вывод политики"

    # Живая проба обязана брать все три значения из шага политики: у локальных серверов репетиции
    # свои порты (127.0.0.1:18443), и запрещать литералы везде значило бы запретить подставную ЦС.
    live_steps = [
        str(step.get("run", ""))
        for step in steps
        if "perimeter-tls.json" in str(step.get("run", ""))
    ]
    assert live_steps, "шага живой пробы периметра нет"
    live_text = "\n".join(live_steps)
    for output in ("host", "port", "min_days"):
        assert (
            f"steps.policy.outputs.{output}" in live_text
        ), f"живая проба не спрашивает {output} у шага политики: значение вписано литералом"
    assert (
        re.search(r"--host\s+(?!'\$\{\{|\$\{\{)", live_text) is None
    ), "у живой пробы адрес вписан вручную: меряется не тот периметр, что публикует состав"
    assert (
        re.search(r"--port\s+(?!'\$\{\{|\$\{\{)", live_text) is None
    ), "порт живой пробы вписан вручную"
    assert "secrets." not in text, "проба периметра потянула секреты: доступа к площадке у неё нет"
    permissions = _load(PERIMETER_FILE).get("permissions")
    assert permissions == {
        "contents": "read"
    }, f"праза workflow шире, чем нужно для чтения репозитория: {permissions!r}"


def test_репетиция_пробы_периметра_доказывает_оба_исхода_и_различает_причины() -> None:
    """Красный ежедневный прогон обязан быть проверкой, а не надеждой (`ADR-032`, `ADR-007`).

    Пара на своей ЦС: тот же короткий лист проходит без требования к сроку и краснеет с ним —
    значит краснота идёт от порога, а не от доверия, сети или тайм-аута. Отдельно держится
    недоверенная цепочка: она обязана остаться отказом по доверию и не превратиться в ярус срока
    (иначе оператор отправится перевыпускать сертификат, которого проба не видела).
    """
    steps = _perimeter_job()["steps"]
    scripts = "\n".join(str(step.get("run", "")) for step in steps)

    for marker in (
        "probe far 0",
        "probe near-nothreshold 0",
        "probe near 1",
        "probe untrusted 1",
    ):
        assert marker in scripts, f"в репетиции нет пробы с ожидаемым исходом: {marker}"
    assert "EXPIRY_SOON" in scripts, "разбор вывода репетиции не называет ярус остатка"
    assert "EXPIRY_OK" in scripts, "разбор вывода репетиции не называет зелёный ярус срока"
    assert '"unverified"' in scripts, (
        "недоверенная цепочка не сверяется отдельным исходом: краснота по сроку и по доверию "
        "останутся неразличимыми"
    )
    assert "raise SystemExit(1)" in scripts, "контроль репетиции не обязан краснеть сам"
    assert "openssl req" in scripts, "подставной цепи с коротким и длинным листом нет"

    live = [str(step.get("run", "")) for step in steps][-2]
    assert (
        "--expect verified" in live
    ), "живая проба периметра не требует доверия цепочки: подмена листа осталась бы зелёной"
    assert (
        "--min-days-left" in live
    ), "живая проба периметра не требует срока листа: прогон был бы зелёным всегда"
    assert "--json" in live, "живая проба не оставляет машинного разбора в артефакте"
    uploads = [step for step in steps if "upload-artifact" in str(step.get("uses", ""))]
    assert uploads, "артефакт пробы не выгружается вовсе"
    assert (
        uploads[-1].get("if") == "always()"
    ), "артефакт пробы не сохраняется при отказе: красный прогон нечем разбирать"


def test_носитель_алерта_назван_в_документе_оператора_и_не_размыт() -> None:
    """Решение заказчика `ADR-037`: носителем отказов CI-половины признан отказ прогона + письмо.

    Пока доставка ботом (`TZ` §10.3) не заведена, единственным носителем тех правил `TZ` §12.4,
    которые измеряются вне боевого контура, является красный job `perimeter-tls` и письмо
    подписчику. Слово «алерт» начинает означать две разные вещи — «правило, которое краснеет» и
    «доставленное оператору сообщение»; разрыв между ними и есть тот silent failure, который
    запрещает этот контракт: документ оператора обязан называть носитель по имени, первый шаг
    разбора — проверку подписки (без неё job краснеет молча), и ни один шаг не имеет права
    превращать отказ в зелёную строку с заметкой.

    Граница контракта честная: здесь проверяется **описанность** носителя, а не факт доставки
    письма — настройки уведомлений принадлежат владельцу аккаунта и лежат вне репозитория.
    """
    adr = ROOT / "docs" / "adr" / "ADR-037-alert-carrier-actions-email.md"
    assert adr.exists(), "решение о носителе алертов не оформлено отдельным ADR"
    adr_text = adr.read_text(encoding="utf-8")
    runbook = (ROOT / "docs" / "runbook" / "tls-perimeter-cert.md").read_text(encoding="utf-8")

    # Носитель назван по имени, а не «где-то там приходит письмо».
    for marker in ("perimeter-tls", "письм", "ADR-037"):
        assert marker in runbook, f"в ранбуке периметра нет имени носителя алерта: {marker}"
    assert "tgbot" in runbook, (
        "ранбук не называет отсутствующий канал доставки ботом: читатель примет отказ job'а "
        "за доставленное сообщение оператору"
    )
    # Подписка — первый шаг разбора: без неё код верный, а письмо никуда не идёт.
    for marker in ("подписк", "Watch", "Actions"):
        assert marker in runbook, (
            "в ранбуке нет шага проверки подписки на уведомления Actions — носитель зависит от "
            f"подписки владельца, а не от кода: пропущен маркер {marker!r}"
        )

    # ADR обязан называть решение заказчика, job-носитель и то, чем решение НЕ закрыто.
    for marker in (
        "e3066e40-0205-4deb-990f-6a32bbebf394",
        "perimeter-tls",
        "§10.3",
        "T-714",
        "integrity-check",
    ):
        assert marker in adr_text, f"в ADR-037 нет опоры на {marker}: граница решения не названа"
    assert "continue-on-error" not in PERIMETER_FILE.read_text(encoding="utf-8"), (
        "в workflow-носителе появился шаг, продолжающий зелёным после отказа: алерт "
        "превращается в заметку"
    )


# ─── Живость носителя `SYSTEM`-алертов (`ADR-052`, `ADR-037`, `T-716`) ───────────────────────────

CARRIER_TOOL: Final[Path] = ROOT / "scripts" / "alert_carrier_liveness.py"
CARRIER_ADR: Final[Path] = ROOT / "docs" / "adr" / "ADR-052-alert-carrier-liveness-guard.md"
CARRIER_RUNBOOK: Final[Path] = ROOT / "docs" / "runbook" / "tls-perimeter-cert.md"

#: Имя модуля замера берётся из политики: переименование файла без правки шага CI обязано краснеть,
#: а не превращаться в шаг «python: can't open file».
CARRIER_MODULE: Final[str] = CARRIER.__name__.split(".")[-1]
CARRIER_INVOCATION: Final[str] = f"{CARRIER_MODULE}.py"
CARRIER_ARTIFACT: Final[str] = f"{CARRIER.CARRIER_LIVENESS_CI_JOB}.json"


def _carrier_job() -> dict[str, Any]:
    """Job guard'а по идентификатору из политики, а не по строке в тесте.

    Тот же приём, что у `_rehearsal_job` в контракте `ADR-040`: если workflow переименован, а
    политика нет (или наоборот), решение ссылается на процедуру, которой больше нет.
    """

    jobs = _load(CI_FILE)["jobs"]
    payload = jobs.get(CARRIER.CARRIER_LIVENESS_CI_JOB)
    assert isinstance(payload, dict), (
        f"в `ci.yml` нет job'а {CARRIER.CARRIER_LIVENESS_CI_JOB!r}: guard живости носителя "
        "алертов снят, и молчание планировщика GitHub снова неотличимо от «всё хорошо» "
        "(`ADR-037`, `ADR-052`)"
    )
    return payload


def _carrier_steps() -> list[Any]:
    steps = _carrier_job()["steps"]
    assert isinstance(steps, list), "шаги job'а guard'а обязаны быть списком"
    return steps


def _carrier_probe_step() -> dict[str, Any]:
    """Шаг, который исполняет инструмент замера (один, а не два с разными фильтрами)."""

    steps = [step for step in _carrier_steps() if CARRIER_INVOCATION in str(step.get("run", ""))]
    assert steps, (
        f"в job'е guard'а нет шага, который исполняет `scripts/{CARRIER_INVOCATION}`: guard "
        "остаётся комментарием, а не проверкой"
    )
    assert len(steps) == 1, (
        f"замеров живости в job'е {len(steps)} вместо одного: два замера с разными фильтрами "
        "дают два разных ответа на один вопрос"
    )
    first = steps[0]
    assert isinstance(first, dict), "шаг замера обязан быть отображением"
    return first


def _carrier_executable() -> str:
    """Исполняемая часть job'а (`run` + `uses`): комментарий имя и число назвать вправе."""

    return "\n".join(f"{step.get('run', '')}\n{step.get('uses', '')}" for step in _carrier_steps())


def _cli_options(tool_text: str) -> set[str]:
    """Опции CLI инструмента из дерева разбора — закрытый перечень того, что можно попросить."""

    options: set[str] = set()
    for node in ast.walk(ast.parse(tool_text)):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if (
            isinstance(function, ast.Attribute)
            and function.attr == "add_argument"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            options.add(str(node.args[0].value))
    return options


def _tool_tree() -> ast.Module:
    return ast.parse(CARRIER_TOOL.read_text(encoding="utf-8"))


def _function_nodes(tree: ast.Module, name: str) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == name
    ]


def _single_function(tree: ast.Module, name: str) -> ast.FunctionDef:
    """Функция политики по имени — одна и ровно одна, иначе правило разъехлось по двум местам."""

    found = _function_nodes(tree, name)
    assert len(found) == 1, (
        f"в модуле замера функций `{name}` найдено {len(found)} вместо одной: правило живости "
        "обязано жить в одном месте, второй экземпляр читается по-своему"
    )
    definition = found[0]
    assert isinstance(definition, ast.FunctionDef), (
        f"`{name}` объявлена не как обычная синхронная функция: асинхронный вариант меняет порядок "
        "исполнения замера, а не его правило"
    )
    return definition


def _module_final_strings(tree: ast.Module) -> dict[str, str]:
    """Модульные константы `Final` со значением-строкой: имя → значение.

    Нужны, чтобы переименование константы признака не выглядело сохранением правила: предикат
    обязан ссылаться на имя, которое объявлено здесь же, а не на локальную переменную.
    """

    values: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, ast.AnnAssign) or not isinstance(node.target, ast.Name):
            continue
        annotation = node.annotation
        annotation_name = getattr(annotation, "id", None)
        if annotation_name != "Final" or node.value is None:
            continue
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            values[node.target.id] = node.value.value
    return values


def test_guard_живости_заведён_обычными_событиями_ci_а_носитель_не_ослаблен() -> None:
    """Решение заказчика (пакет `37a4a810-…`, ответ `perimeter_liveness_final`): guard — в `ci.yml`.

    Отдельное расписание для guard'а — тот же режим отказа, что у сверяемого планировщика: если
    Actions не запускает слот, то не запускает и второй слот. Поэтому guard приходит с `push` и
    `pull_request`; обратное означало бы «починить» молчание вторым cron'ом и остаться без контроля
    в недели без коммитов.

    Вторая половина проверки — `ADR-037` запрещает ослаблять сам носитель: расписание
    `perimeter-tls` (`cron: 17 3 * * *`) обязано остаться, иначе guard докладывал бы о пропуске
    слота, которого больше нет.
    """

    payload: dict[Any, Any] = _load(CI_FILE)
    assert CARRIER.CARRIER_LIVENESS_CI_JOB in REQUIRED_JOBS, (
        f"job {CARRIER.CARRIER_LIVENESS_CI_JOB!r} пропал из реестра `REQUIRED_JOBS`: снятие job'а "
        "из `ci.yml` обязано краснеть здесь, а не проявляться тишиной"
    )

    triggers = payload.get("on", payload.get(True))
    assert isinstance(triggers, dict), f"триггеры `ci.yml` не разобраны: {triggers!r}"
    for event in ("push", "pull_request"):
        assert (
            event in triggers
        ), f"guard живости больше не приходит на {event}: проверка привязана не к тем событиям"
    assert "schedule" not in triggers, (
        "в `ci.yml` появилось собственное расписание: guard живости стал вторым ежедневным job'ом "
        "и унаследовал ровно тот же режим отказа, что у сверяемого планировщика (`ADR-052`)"
    )

    # Носитель алерта не ослаблен: расписание ежедневной пробы и её блокирующий режим на месте.
    schedule = _perimeter_triggers().get("schedule")
    assert isinstance(schedule, list), "ежедневное расписание носителя снято"
    assert schedule, "расписание носителя объявлено, но пустое"
    assert schedule[0].get("cron") == "17 3 * * *", (
        "слот ежедневной пробы периметра сдвинут или снят: порог 36 ч (`ADR-052`) рассчитан от "
        "этого слота и от замера запаздывания планировщика (§1.110)"
    )
    assert "continue-on-error" not in PERIMETER_FILE.read_text(
        encoding="utf-8"
    ), "workflow-носитель получил шаг, продолжающий зелёным после отказа (`ADR-037` п. 3)"


def test_guard_живости_читает_порог_у_политики_и_не_может_его_ослабить() -> None:
    """Число одно: `LIVENESS_MAX_AGE_HOURS` в политике, а не в тексте workflow и не в копии теста.

    Порог живости — единственное, чем guard отличается от «просто ещё одной проверки»: 24 часа
    красили бы CI ложным отказом на штатном запаздывании планировщика (замер §1.110: ≈67 минут
    запаздывания, пауза между плановыми прогонами 25 ч 57 мин). Проверяются три стороны одной
    границы: значение порога, единственность его экземпляра и отсутствие параметра, которым
    вызывающий мог бы попросить другой порог.
    """

    assert CARRIER.LIVENESS_MAX_AGE_HOURS == 36, (
        "порог живости носителя алертов — 36 ч: это решение заказчика (пакет "
        "`37a4a810-18a4-4c41-8e13-1dd8d70915d0`, ответ `perimeter_liveness_final`) с основанием в "
        "замере §1.110. Меньшее число даёт ложнокрасный CI на нормальном запаздывании планировщика "
        "GitHub, большее — только новым решением заказчика вместе с правкой `ADR-052` и этого числа."
    )

    tool_text = CARRIER_TOOL.read_text(encoding="utf-8")
    declared = re.findall(r"LIVENESS_MAX_AGE_HOURS\s*:\s*Final\s*=\s*(\d+)", tool_text)
    assert declared == ["36"], (
        "число порога обязано жить в политике ровно одним экземпляром со значением 36, найдено "
        f"{declared}: второй экземпляр означает «guard мерит по одному числу, а решение принято по "
        "другому» (`ADR-031`, `ADR-033`, `ADR-036`)"
    )

    executable = _carrier_executable()
    assert str(CARRIER.LIVENESS_MAX_AGE_HOURS) not in executable, (
        "порог вписан в исполняемый шаг workflow: единственный источник — "
        "`scripts/alert_carrier_liveness.py`"
    )
    for path in WORKFLOW_FILES:
        text = path.read_text(encoding="utf-8")
        assert "MAX_AGE" not in text, (
            f"{path.name}: workflow спрашивает порог живости у инструмента — гейт ослабляется "
            "текстом прогона, а не решением заказчика"
        )
        assert "max-age" not in text, (
            f"{path.name}: у шага замера появился параметр порога: число обязано оставаться "
            "собственностью политики (`ADR-052`)"
        )

    options = _cli_options(tool_text)
    assert options == {"--json", "--facts", "--now"}, (
        f"закрытый перечень опций замера разъехался: {sorted(options)} — порог и момент замера не "
        "должны спрашиваться у вызывающего, иначе отказ guard'а становится настраиваемым "
        "(`ADR-052`)"
    )


def test_guard_живости_обращается_только_к_Actions_API_и_не_трогает_площадку() -> None:
    """Замер живости — чтение перечня прогонов своего репозитория, и больше ничего.

    Guard приходит в гейт поставки кода, поэтому его границы проверяются так же строго, как у
    остальных CI-половин: права job'а, переменная прогона вместо секрета, отсутствие доступа к
    площадке, потолок по часам и разбор отказа в артефакте. Отдельно держится то, что блок прав
    уровня job **подменяет** права уровня workflow: снять `contents` значило бы остаться без клона
    репозитория.
    """

    job = _carrier_job()
    assert job.get("permissions") == {"contents": "read", "actions": "read"}, (
        f"права job'а {CARRIER.CARRIER_LIVENESS_CI_JOB} разъехались: нужны ровно `contents: read` "
        "(клон репозитория) и `actions: read` (перечень прогонов). Блок прав уровня job подменяет "
        "собой права уровня workflow, поэтому `contents` обязан быть назван заново"
    )
    assert _load(CI_FILE).get("permissions") == {"contents": "read"}, (
        "права уровня `ci.yml` расширены ради одной проверки: все job'ы конвейера получили бы их "
        "автоматически"
    )
    timeout = job.get("timeout-minutes")
    assert isinstance(timeout, int), "у job'а замера нет потолка по часам"
    assert 0 < timeout <= 15, (
        f"потолок job'а замера = {timeout}: шаг ходит в чужую машину, и зависание держало бы "
        "раннёр часами вместо честного отказа (урок прогона 47359436721)"
    )

    probe = _carrier_probe_step()
    env = probe.get("env") or {}
    assert env.get(CARRIER.AUTH_ENV) == "${{ github.token }}", (
        f"шаг замера не получает переменную прогона {CARRIER.AUTH_ENV}: запрос ушёл бы без "
        "авторизации и упёрся в общий лимит запросов на адрес раннёра — отказ выглядел бы как "
        "«носитель молчит»"
    )
    job_text = yaml.safe_dump(job, allow_unicode=True)
    assert (
        "secrets." not in job_text
    ), "guard живости потянул секреты: доступа к площадке и чужим значениям у него быть не должно"
    assert (
        "153.51.172.30" not in job_text
    ), "guard живости касается боевой машины: это проверка прогонов Actions, а не деплой-шаг"
    assert (
        PROD_ENV_FILE.name not in job_text
    ), "guard живости касается боёвого пина дайджестов: разворачиванием образов он не занимается"

    scripts = "\n".join(str(step.get("run", "")) for step in _carrier_steps() if step.get("run"))
    assert "set -euo pipefail" in scripts, "оболочка шага не обрывается на отказе замера"
    assert "continue-on-error" not in job_text, (
        "отказ guard'а превращается в зелёную строку с заметкой — приём, запрещённый `ADR-037` п. 3 "
        "для носителя алертов"
    )
    assert (
        "|| true" not in scripts
    ), "отказ guard'а глушится оболочкой: носитель алертов обязан краснеть, а не печатать заметку"
    assert re.search(rf"{re.escape(CARRIER_INVOCATION)} --json\s*>", scripts) is None, (
        "вывод замера перенаправлен в файл без `tee`: красный guard нечем разбирать, а код отказа "
        "может потеряться в конвейере"
    )
    uploads = [step for step in _carrier_steps() if "upload-artifact" in str(step.get("uses", ""))]
    assert uploads, "артефакт замера живости не выгружается"
    assert (
        uploads[-1].get("if") == "always()"
    ), f"артефакт {CARRIER_ARTIFACT} не сохраняется при отказе: красный guard нечем разбирать"
    assert CARRIER_ARTIFACT in str((uploads[-1].get("with") or {}).get("path", "")), (
        f"артефакт guard'а живости обязан называться {CARRIER_ARTIFACT}: имя держится "
        "идентификатором job'а из политики"
    )


def test_guard_живости_не_отключает_доверие_и_не_имеет_второй_точки_сбора() -> None:
    """Модуль замера: штатный TLS, ни одного дочернего процесса, единственный адрес — Actions API.

    Тот же класс запретов, что держат контракты по пробам TLS (`ADR-007`, `ADR-036`): отключение
    проверки цепочки и «свой адрес сбора» появляются молча и делают зелёный прогон ничем не
    доказанным. Подмена точки сбора оффлайном не воспроизводима, поэтому держится запретом приёма
    и сверкой адреса по тексту модуля.
    """

    tool_text = CARRIER_TOOL.read_text(encoding="utf-8")
    assert "ssl.create_default_context()" in tool_text, (
        "замер живости строит соединение без штатного контекста TLS: подмену точки сбора данных "
        "зелёный прогон не заметит"
    )
    for banned in ("_create_unverified_context", "check_hostname", "CERT_NONE", "verify_mode"):
        assert (
            banned not in tool_text
        ), f"в модуле замера появился приём отключения проверки цепочки ({banned})"
    assert "subprocess" not in tool_text, (
        "guard живости поднял дочерние процессы: CI-половина остаётся на стандартной библиотеке "
        "(`ADR-033`, `ADR-040`), а рост числа подавлений bandit свобод не оплачивает"
    )
    hosts = set(re.findall(r"https?://([A-Za-z0-9.\-]+)", tool_text))
    assert hosts == {
        "api.github.com"
    }, f"у замера живости появилась точка сбора данных, кроме Actions API: {sorted(hosts)}"
    assert CARRIER.DEFAULT_API_URL == "https://api.github.com", (
        "адрес Actions API по умолчанию разъехался: guard спрашивал бы прогоны не там, где они "
        "живут"
    )
    carrier_file = f"{CARRIER.ALERT_CARRIER_WORKFLOW}.yml"
    assert (
        carrier_file == CARRIER.CARRIER_WORKFLOW_FILE
    ), "файл носителя и имя носителя разошлись: запрос шёл бы по чужому имени и отказал бы"
    assert (ROOT / ".github" / "workflows" / CARRIER.CARRIER_WORKFLOW_FILE).exists(), (
        "политика guard'а ссылается на workflow-файл, которого нет: замер обязан краснеть здесь, "
        "а не выглядеть «носитель молчал»"
    )


def test_адрес_перечня_не_спрашивает_у_сервера_признак_состоятельности() -> None:
    """У Actions API спрашивается событие носителя и потолок; состояние перечню не указывают.

    Живой замер 2026-12-11 (`ADR-052` поправка 1, находка `docs/HANDOFF.md` §1.185): адрес
    перечня с серверным фильтром `status=completed` не отдал прогон `48615215070`, который тот же
    API по адресу самого прогона показывает `completed`/`success`, а повтор того же адреса через
    несколько секунд этот прогон отдал. Guard на этом краснеет **на работающем носителе**: новейшим
    остаётся более старый слот, и ложная краснота съедает единственный признак, по которому в
    конвейере различают штатный красный job репетиции отката и настоящий пропуск слота.

    Поэтому у адреса ровно два параметра, а в его сборке нет ни констант состояния, ни их
    литералов: иначе «фильтр переехал» неотлично от «фильтр исчез». Отбор состояния держит
    `_is_planned_success` — его сохранность сторожит соседняя проба.
    """

    url = CARRIER.carrier_runs_url("https://api.github.com", "rusiksoft-afk/tbot")
    parts = urlsplit(url)
    query = parse_qs(parts.query)
    assert set(query) == {"event", "per_page"}, (
        "у адреса перечня прогонов появились чужие параметры: серверный фильтр признака состояния "
        f"теряет состоявшиеся слоты, адрес сейчас {url!r}"
    )
    assert query["event"] == [CARRIER.LIVENESS_EVENT], (
        f"событие носителя в адресе перечня разъехались ({query}): guard начал бы считать "
        "любую активность репозитория"
    )
    assert query["per_page"] == [
        str(CARRIER.PAGE_SIZE)
    ], f"потолок страницы перечня разъехались ({query}): guard читает ровно одну страницу"

    tree = _tool_tree()
    builder = _single_function(tree, "carrier_runs_url")
    returns = [node for node in ast.walk(builder) if isinstance(node, ast.Return)]
    assert len(returns) == 1, (
        f"у сборки адреса {len(returns)} возвратов вместо одного: адрес перечня начинает зависеть "
        "от ветвления, а два адреса — это два набора фильтров на один вопрос"
    )
    built = returns[0].value
    assert built is not None, "сборка адреса возвращает пустое значение"
    names = {node.id for node in ast.walk(built) if isinstance(node, ast.Name)}
    missing_names = {"LIVENESS_EVENT", "PAGE_SIZE"} - names
    assert not missing_names, (
        f"сборка адреса перечня больше не ссылается на {sorted(missing_names)}: политика и адрес "
        "запроса разъезжаются, и фильтр перечня начинает жить независимо от правила"
    )
    forbidden_names = {"LIVENESS_STATUS", "LIVENESS_CONCLUSION"}
    assert not (names & forbidden_names), (
        f"в сборку адреса вернулся серверный фильтр состояния ({sorted(names & forbidden_names)}): "
        "признак «состоявшийся слот» имеет право решать только `_is_planned_success` "
        "(`ADR-052` поправка 1)"
    )
    literals = [
        node.value
        for node in ast.walk(built)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    for marker in ("status=", "conclusion="):
        assert all(marker not in text for text in literals), (
            f"в адрес перечня вписан литерал {marker!r}: второй способ задать серверный фильтр "
            "состояния, обходящий запрет на константу"
        )
    for value in (CARRIER.LIVENESS_STATUS, CARRIER.LIVENESS_CONCLUSION):
        assert all(value not in text for text in literals), (
            f"значение признака состоявшегося слота ({value!r}) вписано в адрес литералом: серверный "
            "фильтр состояния вернулся вторым способом, а перечню состояние указывать нельзя "
            "(`ADR-052` поправка 1)"
        )


def test_отбор_состоявшегося_слота_живёт_одной_точкой_в_клиентском_предикате() -> None:
    """Три признака слота замкнуты в `_is_planned_success` и вызываются из разбора перечня.

    С починки адреса весь отбор «плановый и состоявшийся» держит один предикат (`ADR-052`
    поправка 1). У него ровно одна форма: `and` из трёх `==` над полями `event`/`status`/
    `conclusion` и константами политики. Снятие предиката, снятие вызова из разбора, склейка через
    `or` или перевод сравнения на другое значение делают guard зелёным по прогону, который ничего
    не показал, — ровно то слепое пятно, ради которого он и заведён (`ADR-052` раздел 1).
    """

    tree = _tool_tree()
    predicate = _single_function(tree, "_is_planned_success")
    returns = [node for node in ast.walk(predicate) if isinstance(node, ast.Return)]
    assert len(returns) == 1, (
        f"у предиката состоятельности {len(returns)} возвратов вместо одного: правило «слот "
        "состоялся» начинает зависеть от порядка ветвей"
    )
    value = returns[0].value
    assert isinstance(value, ast.BoolOp), (
        "условие состоятельности слота перестало быть составным: трёх признаков в решении "
        "больше нет"
    )
    assert isinstance(value.op, ast.And), (
        "три признака слота соединены не `and`: прогон без одного из них стал бы доказательством "
        "состоявшегося планового запуска"
    )
    comparisons = [operand for operand in value.values if isinstance(operand, ast.Compare)]
    assert len(comparisons) == len(value.values) == 3, (
        f"предикат состоит из {len(value.values)} элементов вместо трёх сравнений: "
        "признак состоявшегося слота разъехался или недостающий признак молча выпал"
    )
    signs: set[tuple[str, str]] = set()
    for comparison in comparisons:
        assert len(comparison.ops) == 1, (
            "сравнение признака слота стало составным: поле сверяется с несколькими значениями, "
            "и признак начинает удовлетворяться необязательно"
        )
        assert isinstance(comparison.ops[0], ast.Eq), "сравнение признака заменено на другое"
        left = comparison.left
        assert isinstance(left, ast.Attribute), (
            "левая часть сравнения признака — не поле строки перечня: признак начинает читать "
            "значение из другого места"
        )
        assert len(comparison.comparators) == 1, (
            "признак слота сверяется с несколькими значениями: закрытый набор состоявшихся "
            "прогонов перестаёт быть закрытым"
        )
        right = comparison.comparators[0]
        assert isinstance(right, ast.Name), (
            "предикат сравнивает поле строки перечня не с константой политики: значение признака "
            "начинает приходить откуда-то ещё"
        )
        signs.add((left.attr, right.id))
    expected_signs = {
        ("event", "LIVENESS_EVENT"),
        ("status", "LIVENESS_STATUS"),
        ("conclusion", "LIVENESS_CONCLUSION"),
    }
    assert signs == expected_signs, (
        f"признаки состоявшегося слота разъехались: {sorted(signs)} вместо "
        f"{sorted(expected_signs)} — признак ищется не в том поле или сравнивается не с той "
        "константой политики"
    )
    constant_values = _module_final_strings(tree)
    missing = sorted(name for _, name in expected_signs if name not in constant_values)
    assert not missing, (
        "константы признака состоявшегося слота перестали быть модульными `Final`-значениями: "
        f"{missing} — предикат сравнивает поле с локальной переменной, и порог/признаки "
        "начинают жить в двух местах (`ADR-031`, `ADR-033` — тот же приём)"
    )

    evaluator = _single_function(tree, "evaluate_carrier_runs")
    calls = [
        node
        for node in ast.walk(evaluator)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_is_planned_success"
    ]
    assert len(calls) == 1, (
        f"разбор перечня вызывает предикат {len(calls)} раз вместо одного раза: снятый вызов "
        "означает, что в зачёт идут все прочитанные строки, а предикат остался декорацией "
        "(серверный фильтр в адресе его не заменит — адрес состояния не спрашивает)"
    )
    assert len(_function_nodes(tree, "_is_planned_success")) == 1


def test_guard_живости_оформлен_и_назван_в_документе_оператора() -> None:
    """`ADR-052` и ранбук периметра называют guard, порог и основание — иначе носитель размыт.

    Повторяет приём контракта по `ADR-037`: носитель алерта обязан быть назван в документе
    оператора по имени, а не «где-то там краснеет». Здесь проверяется описанность guard'а: имя
    job'а из политики, порог 36 ч, id пакета решений и ссылки на `ADR-036`/`ADR-037`.
    """

    assert CARRIER_ADR.exists(), (
        "guard живости не оформлен отдельным решением: `docs/adr/ADR-052-….md` обязан существовать "
        "и называть принятый порядок (`ADR-037` той же формы)"
    )
    adr_text = CARRIER_ADR.read_text(encoding="utf-8")
    for marker in (
        "37a4a810-18a4-4c41-8e13-1dd8d70915d0",
        "perimeter_liveness_final",
        "e3066e40-0205-4deb-990f-6a32bbebf394",
        CARRIER.CARRIER_LIVENESS_CI_JOB,
        CARRIER_MODULE,
        "36 часов",
        "LIVENESS_STALE",
        "LIVENESS_UNMEASURED",
        "ADR-036",
        "ADR-037",
        "1.110",
    ):
        assert marker in adr_text, f"в `ADR-052` нет опоры на {marker}: граница решения не названа"

    runbook = CARRIER_RUNBOOK.read_text(encoding="utf-8")
    for marker in (
        CARRIER.CARRIER_LIVENESS_CI_JOB,
        "ADR-052",
        "36 часов",
        "LIVENESS_STALE",
    ):
        assert marker in runbook, (
            f"ранбук периметра не называет guard живости (пропущен маркер {marker!r}): оператор "
            "не найдёт, кто докладывает о пропущенном плановом слоте"
        )
    assert "tgbot" in runbook, (
        "ранбук потерял названный отсутствующий канал доставки ботом: отказ guard'а приняли бы за "
        "доставленное сообщение оператору (`ADR-037`)"
    )


def test_шаг_off_site_читает_слова_и_уровни_у_политики_а_не_переписывает_их() -> None:
    """Ожидание шага берёт слово строки и уровень у `deploy_policy`, а не литералом.

    Шаг `deploy-check` сверяет доклад гейта с решённым родом находок. Если слово и уровень
    переписаны в workflow, переименование токена или пересъёмка уровня (`OFFSITE_COVERAGE_SEVERITY`,
    `OFFSITE_CIPHER_MISMATCH_SEVERITY`, `ADR-085` поправка 1, решение заказчика `split_levels`)
    оставит шаг проверяющим прежний доклад: CI будет зелёным при расхождении политики и ожидания.
    Тот же приём, что у пробы периметра (`ADR-036`, `ADR-081`): значения читаются у политики,
    литералов в исполняемом шаге нет.
    """
    steps = _load(CI_FILE)["jobs"]["deploy-check"]["steps"]
    cipher_steps = [
        step
        for step in steps
        if "расхождение шифртекста" in str(step.get("name", ""))
        and "offsite_store" in str(step.get("run", ""))
    ]
    assert cipher_steps, (
        "в job'е `deploy-check` нет шага, который сверяет строку `offsite_store` "
        "с расхождением шифртекста свежайшей копии"
    )
    body = "\n".join(str(step.get("run", "")) for step in cipher_steps)

    policy = load_script("deploy_policy")
    for reference in (
        "import deploy_policy as policy",
        "policy.OFFSITE_ROW_CIPHER_DIFFERS",
        "policy.OFFSITE_ROW_COVERAGE",
        "policy.OFFSITE_CIPHER_MISMATCH_SEVERITY",
        "policy.FATAL",
    ):
        assert (
            reference in body
        ), f"шаг не спрашивает у политики {reference!r}: значение вписано руками"

    for token in (policy.OFFSITE_ROW_CIPHER_DIFFERS, policy.OFFSITE_ROW_COVERAGE):
        assert f'"{token}"' not in body, (
            f"слово строки {token} переписано в шаг литералом: его единственный источник — "
            "deploy_policy"
        )
    for level in (policy.FATAL, policy.WARN):
        assert f'"{level}"' not in body, (
            f"уровень {level} переписан в шаг литералом: единственный источник — "
            "константа рода `deploy_policy.OFFSITE_CIPHER_MISMATCH_SEVERITY`"
        )


def test_репетиция_отката_сверяет_набор_ревизий_по_направлению_а_не_по_совпадению() -> None:
    """Набор ревизий пина отката обязан лежать **внутри** нынешнего набора (`ADR-040` поправка 4).

    Прежняя редакция шага требовала совпадения двух списков и краснела на легальном окне, где
    между пинами вошла расширяющая ревизия: замер 2026-12-10, прогон CI `48508964498`, этот же
    job, строка `FAIL: списки ревизий расходятся` — при том что носитель классификации в этом же
    job'е ответил «ревизии расширяющие». Классификацию операций несёт носитель (замкнутый
    перечень операций Alembic в `scripts/update_window.py`), поэтому шаг обязан звать его сам,
    читать его код отказа и сверять с собственным замером — и по числу, и по составу имён,
    **в том же домене, что и носитель** (голова ветки против пина отката). Иначе шаг краснел бы
    на легальном случае «ревизия вошла в ветку после последнего пина», а молчаливое разрешение
    добавленного без классификации отличалось бы от снятия проверки только комментариями.

    Порядок множеств здесь — часть смысла: «у пина отката есть ревизия, которой нет у нынешнего»
    и «у нынешнего пина есть ревизия, которой нет у головы» — разные отказы, и у каждого своё слово.
    """
    index, script = _step_of("rollback-rehearsal", "Совместимость ревизий по Alembic")
    code = _code_only(script)
    steps_of_job = _load(CI_FILE)["jobs"]["rollback-rehearsal"]["steps"]

    # Имя шага называет направление, а не совпадение: на это имя ссылается оформление
    # `ADR-040` поправка 4.
    assert "направление" in str(
        steps_of_job[index].get("name", "")
    ), "имя шага не называет направление набора ревизий"

    # Три замера направления различимы и каждый guard'ится: пара образов, исчезновение из головы,
    # домен классификации носителя.
    assert "comm -13" in code, "шаг не измеряет красное направление набора ревизий"
    assert "comm -23" in code, "шаг не измеряет добавленное между пинами"
    # Снятый контроль ловится отсутствием самого замера, а не guard'а: комментарий вместо
    # присваивания оставляет строку guard'а на месте, и проверка по guard'у этого не видит
    # (замеры M01 и M04 первой съёмки матрицы остались зелёными — находка матрицы).
    for statement in (
        'extra_rollback=$(comm -13 "$work/revisions-current.lines" "$work/revisions-rollback.lines")',
        'vanished_head=$(comm -13 "$work/revisions-head.lines" "$work/revisions-current.lines")',
        'added_head=$(comm -23 "$work/revisions-head.lines" "$work/revisions-rollback.lines")',
    ):
        assert statement in code, f"снят сам замер: в скрипте шага нет строки {statement!r}"
    for guard, refusal in (
        ('[ -n "$extra_rollback" ]', "красное направление пары образов"),
        ('[ -n "$vanished_head" ]', "ревизии нынешнего пина исчезли из головы ветки"),
    ):
        assert guard in code, f"замер {refusal!r} не проверяется ({guard})"
        assert refusal in code, f"отказ {refusal!r} не назван словом"
    # Третье включение (пин отката внутри головы) следует из двух первых: отдельной проверки у
    # него нет намеренно. Если её заведут, она станет недостижимой ветвью, которую матрица
    # не может покраснить, — и шаг начнёт притворяться строже, чем он есть.
    assert "extra_rollback_head" not in code, (
        "в шаге заведена недостижимая третья проверка направления: из двух первых включений "
        "она следует автоматически"
    )

    # Домен носителя отличается от пары образов, и шаг обязан измерять именно его: список головы
    # ветки заведён отдельным замером того же дерева, а не выдуман из списка пина.
    assert "ls_tree HEAD" in code, "шаг не измеряет набор ревизий головы ветки"
    assert (
        'comm -23 "$work/revisions-head.lines" "$work/revisions-rollback.lines"' in code
    ), "шаг сверяет добавленное не в том домене, который классифицирует носитель"

    # Классификацию несёт носитель: документ фактов собирает общий сборщик, шаг зовёт политику
    # сам, читает код отказа и требует вердикта словами. Второй скан пинов запрещён.
    assert "dev.window_facts" in code, "шаг не зовёт общий сборщик документа фактов"
    assert (
        "scripts/update_window.py --migrations --facts" in code
    ), "шаг не зовёт носитель классификации ревизий: вердикт «расширяющие» ничем не держится"
    for pin_file in ('cat "$work/current-pin.txt"', 'cat "$work/rollback-pin.txt"'):
        assert (
            pin_file in code
        ), f"шаг заводит собственный отбор пинов вместо файлов шага-предшественника: нет {pin_file!r}"
    assert '"$carrier_code" -ne 0' in code, "шаг не читает код отказа носителя классификации"
    assert '"ревизии расширяющие"' in code, "шаг не требует вердикта носителя словами"
    for carrier_refusal in (
        "носитель классификации отказал",
        "носитель не назвал ревизии расширяющими",
        "носитель не назвал добавленных ревизий",
    ):
        assert carrier_refusal in code, f"отказ носителя {carrier_refusal!r} из шага пропал"

    # Сверка собственного замера с классификацией — по числу И по составу имён, и нормализация
    # одинаковая с двух сторон (носитель перечисляет имена через запятую, шаг — через пробел).
    assert (
        '[ "$carrier_count" != "$added_count" ] || [ "$carrier_flat" != "$added_flat" ]' in code
    ), "шаг сверяет классификацию носителя только по числу или только по составу"
    assert code.count("tr -d ' ,'") == 2, (
        "нормализация имён сделана только с одной стороны: на двух и более именах сверка "
        "расходится сама по себе"
    )
    assert (
        "расхождение замера шага и классификации носителя" in code
    ), "расхождение замера шага и классификации носителя не названо словом"

    # Прежняя equality-редакция не должна вернуться: файлы списков не сравниваются `same_text`.
    assert 'same_text "$work/revisions-current.txt"' not in code, (
        "в шаг вернулось требование совпадения списков ревизий — окно с расширяющей ревизией "
        "снова краснеет вместо того, чтобы спрашивать классификацию носителя"
    )

    # Зелёный исход называет направление и число, пустые списки и отсутствие головы — отказ.
    for ok_word in (
        "набор пина отката внутри нынешнего пина",
        "нынешний пин внутри головы ветки",
        "добавлено к голове",
        "носитель назвал их расширяющими",
    ):
        assert ok_word in code, (
            f"зелёный исход шага не называет {ok_word!r}: по строке доклада нельзя понять, "
            "какое именно отношение наборов подтверждено"
        )
    for refusal in (
        "у нынешнего пина пустой список ревизий",
        "у пина отката пустой список ревизий",
        "у головы ветки пустой список ревизий",
    ):
        assert refusal in code, f"отказ {refusal!r} из шага пропал"
    assert '"$cur_pin" -n' in code or 'test -n "$cur_pin"' in code, "пустой пин не назван отказом"
    assert 'test -n "$rb_pin"' in code, "пустой пин отката не назван отказом"
    assert (
        "голова ревизий пина отката:" in code
    ), "голова ревизий пина отката не напечатана фактом доклада"
    assert 'test -n "$head_rev"' not in code, (
        "у головы ревизий пина отката заведена недостижимая проверка: непустой список по "
        "грамматике слотов покрывает её"
    )


# ─── job репетиции: обменные файлы `runs`-шагов — закрытый реестр писателей и читателей (`ADR-106`) ──
#
# Находка 2026-12-15 (`docs/HANDOFF.md §1.225`, протокол окна `T-704` §9.4, `docs/runbook`
# наблюдений этой сессии): шаг «вердикт репетиции» читал `rev-before.txt` и `rev-after.txt`,
# которых измерительные шаги после поправки 5 к `ADR-040` не создают. Отказ подстановки внутри
# `$(tr -d '[:space:]' < несуществующего файла)` не виден ни `set -e`, ни `pipefail`, поэтому
# строка доклада печаталась с пустым значением, guard-строка «не впереди» — безусловно, и job
# оставался зелёным без фактического замера.
#
# Прежние проверки этого job'а сверяют **точные строки шагов** — имя шага, вызовы, слова отказа,
# — и не замечают, что имя файла, который пишут, разошлось с именем файла, который читают:
# разрыв был именно здесь. Реестр закрывает этот разрыв: каждое литеральное имя `$work/<файл>`
# из тела job'а обязано быть в реестре, и для каждого имени заперты шаг-писатель (точной
# записывающей операцией), закрытый перечень шагов-читателей и порядок «писатель не позже
# читателя». Переименование любой половины красит CI.
#
# Параметризованные имена (`$work/$setname.env`, `$work/$4-images.txt`, `$work/manifest-*`,
# `$work/pull-*`) в грамматику реестра не попадают — это названная граница слоя: их писатель
# и читатели pinned отдельными строками ниже.


class _Exchange106(NamedTuple):
    """Одно обменное имя: писатели, читатели, точные записывающие и читающие операции."""

    name: str
    writers: tuple[str, ...]
    readers: tuple[str, ...]
    write_statements: tuple[str, ...]
    invocations: tuple[tuple[str, str], ...] = ()
    read_statements: tuple[str, ...] = ()


_STEP_HELPERS_106: Final = "разборщики набора: env-файл пина, образ контейнера, сверка текста"
_STEP_PINS_106: Final = "оба набора читаются из истории пинов, а не из текста workflow"
_STEP_WINDOW_106: Final = "предпосылки окна по полной истории (политика без процессов)"
_STEP_PLAN_106: Final = "набор из плана окна сверяется с тем, что реально запускается"
_STEP_ALEMBIC_106: Final = "Совместимость ревизий по Alembic: направление набора, а не совпадение"
_STEP_MANIFEST_106: Final = (
    "манифесты обоих наборов в реестре: pull по digest, локальной сборки нет"
)
_STEP_CATALOG_106: Final = (
    "контур с нынешним пином: секреты по боевым путям, база, миграции, web, jobs"
)
_STEP_CURRENT_106: Final = "нынешний набор: готовность, ревизия схемы, чтение схемы своим кодом"
_STEP_SWITCH_106: Final = "переключение на набор отката (форма команды с площадки) и замер окна"
_STEP_ROLLBACK_106: Final = (
    "прежний набор: готовность, схема не тронута, чтение схемы прежним кодом"
)
_STEP_VERDICT_106: Final = "вердикт репетиции"
_STEP_FAILURE_106: Final = "журнал контейнеров при неудаче"

_REHEARSAL_WORK_TOKEN_106: Final = re.compile(r"\$work/([A-Za-z0-9._-]+)")

_REHEARSAL_EXCHANGE_106: Final[tuple[_Exchange106, ...]] = (
    _Exchange106(
        "current.env",
        (_STEP_PINS_106,),
        (_STEP_PINS_106, _STEP_CATALOG_106, _STEP_CURRENT_106),
        ('git show "$pin_now:deploy/tbot.prod.env" > "$work/current.env"',),
        read_statements=('compose "$work/current.env" up -d --wait --wait-timeout 240 postgres',),
    ),
    _Exchange106(
        "rollback.env",
        (_STEP_PINS_106,),
        (_STEP_PINS_106, _STEP_SWITCH_106, _STEP_ROLLBACK_106),
        ('git show "$pin_prev:deploy/tbot.prod.env" > "$work/rollback.env"',),
        read_statements=('compose "$work/rollback.env" up -d --wait --wait-timeout 240 web jobs',),
    ),
    _Exchange106(
        "current-pin.txt",
        (_STEP_PINS_106,),
        (_STEP_ALEMBIC_106,),
        ('echo "$pin_now" > "$work/current-pin.txt"',),
        read_statements=('cur_pin=$(cat "$work/current-pin.txt")',),
    ),
    _Exchange106(
        "rollback-pin.txt",
        (_STEP_PINS_106,),
        (_STEP_ALEMBIC_106,),
        ('echo "$pin_prev" > "$work/rollback-pin.txt"',),
        read_statements=('rb_pin=$(cat "$work/rollback-pin.txt")',),
    ),
    _Exchange106(
        "helpers.sh",
        (_STEP_HELPERS_106,),
        (
            _STEP_PINS_106,
            _STEP_PLAN_106,
            _STEP_ALEMBIC_106,
            _STEP_MANIFEST_106,
            _STEP_CATALOG_106,
            _STEP_CURRENT_106,
            _STEP_SWITCH_106,
            _STEP_ROLLBACK_106,
        ),
        ("cat > \"$work/helpers.sh\" <<'HELPERS'",),
    ),
    _Exchange106(
        "window.txt",
        (_STEP_WINDOW_106, _STEP_PLAN_106),
        (_STEP_PLAN_106,),
        (
            'python3 scripts/dev.py deploy 2>&1 | tee "$work/window.txt"',
            'python3 scripts/dev.py deploy > "$work/window.txt" 2>&1',
        ),
        read_statements=('text = (work / "window.txt").read_text(encoding="utf-8")',),
    ),
    _Exchange106(
        "facts.json",
        (_STEP_ALEMBIC_106,),
        (_STEP_ALEMBIC_106,),
        ("python3 - \"$work/facts.json\" <<'FACTS'",),
        read_statements=('--migrations --facts "$work/facts.json"',),
    ),
    _Exchange106(
        "revisions-current.txt",
        (_STEP_ALEMBIC_106,),
        (_STEP_ALEMBIC_106,),
        ('echo "$cur_list" > "$work/revisions-current.txt"',),
        read_statements=('to_lines "$work/revisions-current.txt" "$work/revisions-current.lines"',),
    ),
    _Exchange106(
        "revisions-rollback.txt",
        (_STEP_ALEMBIC_106,),
        (_STEP_ALEMBIC_106,),
        ('echo "$rb_list" > "$work/revisions-rollback.txt"',),
        read_statements=(
            'to_lines "$work/revisions-rollback.txt" "$work/revisions-rollback.lines"',
        ),
    ),
    _Exchange106(
        "revisions-head.txt",
        (_STEP_ALEMBIC_106,),
        (_STEP_ALEMBIC_106,),
        ('echo "$head_list" > "$work/revisions-head.txt"',),
        read_statements=('to_lines "$work/revisions-head.txt" "$work/revisions-head.lines"',),
    ),
    _Exchange106(
        "revisions-current.lines",
        (_STEP_ALEMBIC_106,),
        (_STEP_ALEMBIC_106,),
        ('to_lines "$work/revisions-current.txt" "$work/revisions-current.lines"',),
        read_statements=(
            'extra_rollback=$(comm -13 "$work/revisions-current.lines" "$work/revisions-rollback.lines")',
        ),
    ),
    _Exchange106(
        "revisions-rollback.lines",
        (_STEP_ALEMBIC_106,),
        (_STEP_ALEMBIC_106,),
        ('to_lines "$work/revisions-rollback.txt" "$work/revisions-rollback.lines"',),
        read_statements=(
            'extra_rollback=$(comm -13 "$work/revisions-current.lines" "$work/revisions-rollback.lines")',
            'added_head=$(comm -23 "$work/revisions-head.lines" "$work/revisions-rollback.lines")',
        ),
    ),
    _Exchange106(
        "revisions-head.lines",
        (_STEP_ALEMBIC_106,),
        (_STEP_ALEMBIC_106, _STEP_ROLLBACK_106),
        ('to_lines "$work/revisions-head.txt" "$work/revisions-head.lines"',),
        read_statements=(
            'vanished_head=$(comm -13 "$work/revisions-head.lines" "$work/revisions-current.lines")',
        ),
    ),
    _Exchange106(
        "rev-current-alembic.raw",
        (_STEP_CURRENT_106,),
        (_STEP_CURRENT_106,),
        (
            'compose "$work/current.env" exec -T web alembic current > "$work/rev-current-alembic.raw"',
        ),
        read_statements=(
            'tr -d \'\\r\' < "$work/rev-current-alembic.raw" > "$work/rev-current-alembic.txt"',
        ),
    ),
    _Exchange106(
        "rev-current-alembic.txt",
        (_STEP_CURRENT_106,),
        (_STEP_CURRENT_106,),
        ('tr -d \'\\r\' < "$work/rev-current-alembic.raw" > "$work/rev-current-alembic.txt"',),
        read_statements=("if ! grep -oE '[0-9]{4}' \"$work/rev-current-alembic.txt\" | sort -u |",),
    ),
    _Exchange106(
        "reper-before.txt",
        (_STEP_CURRENT_106,),
        (_STEP_CURRENT_106,),
        (
            "sed -n 's/^репер базы: //p' \"$work/orm-before.raw\" | tr -d ' \\r' > \"$work/reper-before.txt\"",
        ),
        read_statements=('sort -u "$work/reper-before.txt" > "$work/reper-before.unique.txt"',),
    ),
    _Exchange106(
        "reper-before.unique.txt",
        (_STEP_CURRENT_106,),
        (_STEP_CURRENT_106, _STEP_ROLLBACK_106, _STEP_VERDICT_106),
        ('sort -u "$work/reper-before.txt" > "$work/reper-before.unique.txt"',),
        read_statements=(
            'if [ ! -s "$work/reper-before.unique.txt" ]; then',
            'same_text "$work/reper-before.unique.txt" "$work/reper-after.unique.txt"',
            'reper_verdict_before=$(cat "$work/reper-before.unique.txt")',
        ),
    ),
    _Exchange106(
        "orm-before.raw",
        (_STEP_CURRENT_106,),
        (_STEP_CURRENT_106,),
        (
            'compose "$work/current.env" exec -T web python - <<\'ORMREAD\' | tee "$work/orm-before.raw"',
        ),
    ),
    _Exchange106(
        "logs",
        (_STEP_CATALOG_106,),
        (),
        ('logs="$work/logs"', 'mkdir -p "$logs"'),
    ),
    _Exchange106(
        "switch.txt",
        (_STEP_SWITCH_106,),
        (_STEP_SWITCH_106, _STEP_VERDICT_106),
        (
            'printf \'переключение web/jobs на набор отката: %s с\\n\' "$switch_s" > "$work/switch.txt"',
        ),
        read_statements=('cat "$work/switch.txt"',),
    ),
    _Exchange106(
        "orm-after.raw",
        (_STEP_ROLLBACK_106,),
        (_STEP_ROLLBACK_106,),
        (
            'compose "$work/rollback.env" exec -T web python - <<\'ORMREAD\' | tee "$work/orm-after.raw"',
        ),
    ),
    _Exchange106(
        "reper-after.txt",
        (_STEP_ROLLBACK_106,),
        (_STEP_ROLLBACK_106,),
        (
            "sed -n 's/^репер базы: //p' \"$work/orm-after.raw\" | tr -d ' \\r' > \"$work/reper-after.txt\"",
        ),
        read_statements=('sort -u "$work/reper-after.txt" > "$work/reper-after.unique.txt"',),
    ),
    _Exchange106(
        "reper-after.unique.txt",
        (_STEP_ROLLBACK_106,),
        (_STEP_ROLLBACK_106, _STEP_VERDICT_106),
        ('sort -u "$work/reper-after.txt" > "$work/reper-after.unique.txt"',),
        read_statements=(
            'if [ ! -s "$work/reper-after.unique.txt" ]; then',
            'reper_verdict_after=$(cat "$work/reper-after.unique.txt")',
        ),
    ),
    _Exchange106(
        "heads-raw.txt",
        (_STEP_ROLLBACK_106,),
        (_STEP_ROLLBACK_106,),
        ('compose "$work/rollback.env" exec -T web alembic heads > "$work/heads-raw.txt"',),
        read_statements=('tr -d \'\\r\' < "$work/heads-raw.txt" > "$work/heads-rollback.txt"',),
    ),
    _Exchange106(
        "heads-rollback.txt",
        (_STEP_ROLLBACK_106,),
        (_STEP_ROLLBACK_106,),
        ('tr -d \'\\r\' < "$work/heads-raw.txt" > "$work/heads-rollback.txt"',),
        read_statements=(
            "heads_flat=$(grep -oE '[0-9]{4}' \"$work/heads-rollback.txt\" | sort -u | paste -sd' ' -)",
        ),
    ),
    _Exchange106(
        "direction-claim.txt",
        (_STEP_ROLLBACK_106,),
        (_STEP_VERDICT_106,),
        (
            'printf \'набор ревизий прежнего образа %s не впереди репера базы %s\\n\' "$heads_flat" "$reper" > "$work/direction-claim.txt"',
        ),
        read_statements=('direction_claim=$(cat "$work/direction-claim.txt")',),
    ),
    _Exchange106(
        "current-images.txt",
        (_STEP_HELPERS_106,),
        (_STEP_ROLLBACK_106, _STEP_VERDICT_106),
        ('printf \'%s %s\\n\' "$2" "$img" >> "$work/$4-images.txt"',),
        invocations=(
            (
                _STEP_CURRENT_106,
                'who_runs "$work/current.env" "$svc" "$(env_value "TBOT_${svc^^}_DIGEST" "$work/current.env")" current',
            ),
        ),
        read_statements=(
            'if [ ! -s "$work/current-images.txt" ]; then',
            'before=$(awk -v s="$svc" \'$1 == s { print $2 }\' "$work/current-images.txt")',
            "sed 's/^/  /' \"$work/current-images.txt\"",
        ),
    ),
    _Exchange106(
        "rollback-images.txt",
        (_STEP_HELPERS_106,),
        (_STEP_ROLLBACK_106, _STEP_VERDICT_106),
        ('printf \'%s %s\\n\' "$2" "$img" >> "$work/$4-images.txt"',),
        invocations=(
            (
                _STEP_ROLLBACK_106,
                'who_runs "$work/rollback.env" "$svc" "$(env_value "TBOT_${svc^^}_DIGEST" "$work/rollback.env")" rollback',
            ),
        ),
        read_statements=(
            'after=$(awk -v s="$svc" \'$1 == s { print $2 }\' "$work/rollback-images.txt")',
            "sed 's/^/  /' \"$work/rollback-images.txt\"",
        ),
    ),
    _Exchange106(
        "verdict.txt",
        (_STEP_VERDICT_106,),
        (),
        ('} | tee "$work/verdict.txt"',),
    ),
)


def _rehearsal_steps_106() -> list[tuple[int, str, str]]:
    """Шаги job'а репетиции с `run`: номер, точное имя, код без комментариев."""
    steps = _load(CI_FILE)["jobs"]["rollback-rehearsal"]["steps"]
    return [
        (index, str(step.get("name", "")), _code_only(str(step.get("run", ""))))
        for index, step in enumerate(steps)
        if isinstance(step.get("run"), str)
    ]


def _exit_after_106(text: str, phrase: str, expected: str) -> None:
    """Закодированный отказ обязан называться ровно один раз и тут же завершать шаг кодом."""
    lines = text.splitlines()
    hits = [n for n, ln in enumerate(lines) if phrase in ln]
    assert len(hits) == 1, f"отказ {phrase!r} встречается {len(hits)} раз, а не один"
    window = [ln.strip() for ln in lines[hits[0] + 1 : hits[0] + 4]]
    assert f"exit {expected}" in window, (
        f"сразу после отказа {phrase!r} нет `exit {expected}`: доклад становится словами "
        "без кода, и шаг может зелёным пройти мимо ненайденной предпосылки"
    )


def test_вердикт_репетиции_читает_файлы_замера_а_пустой_счёт_отказывает_словами() -> None:
    """Вердикт репетиции строится только из фактических замеров и отказывает без замера.

    Находка окна 2026-12-15 (`docs/HANDOFF.md §1.225`): шаг читал `rev-before.txt` и
    `rev-after.txt`, которых шаги после поправки 5 к `ADR-040` не создают, — пустая подстановка,
    безусловно напечатанная guard-строка, зелёный job. Здесь заперты три половины починки:
    читатель (ровно файлы `reper-before.unique.txt`, `reper-after.unique.txt`,
    `direction-claim.txt`), отказы пустого/многозначного счёта с кодом `4` и расхождения
    репера с кодом `3`, и guard-строка направления, которая берётся из файла замера, а не
    печатается литералом: без замера направления вердикт её не печатает вовсе.
    """
    steps = _rehearsal_steps_106()
    code_of_steps = {name: code for _, name, code in steps}
    verdict = code_of_steps[_STEP_VERDICT_106]
    rollback = code_of_steps[_STEP_ROLLBACK_106]
    job_code = "\n".join(code for _, _, code in steps)

    # фантомные имена прежней редакции не имеют права вернуться ни в один шаг;
    for phantom in ("rev-before.txt", "rev-after.txt"):
        assert phantom not in job_code, (
            f"в job'е снова появляется читаемое имя {phantom!r}, которое никто не пишет: "
            "подстановка по отсутствующему файлу печатает пустоту, а `set -e`/`pipefail` "
            "её не видят"
        )

    # пустой или отсутствующий счёт репера — отказ словами с кодом 4;
    for guard in (
        'if [ ! -s "$work/reper-before.unique.txt" ]; then',
        'if [ ! -s "$work/reper-after.unique.txt" ]; then',
        'if [ ! -s "$work/direction-claim.txt" ]; then',
    ):
        assert guard in verdict, f"шаг вердикта не guard'ит предпосылку: нет строки {guard!r}"
    for refusal, code in (
        ("репер базы до переключения не прочитан, вердикт нечем строить", "4"),
        ("репер базы после переключения не прочитан, вердикт нечем строить", "4"),
        ("шаг направления набора ревизий не оставил замера, печатать guard-строку нечем", "4"),
        ("называет не одну строку замера направления", "4"),
        ("репер разошёлся", "3"),
    ):
        _exit_after_106(verdict, refusal, code)

    # каждый счёт обязан назвать ровно один токен: два токена — это не репер, а шум замера.
    for guard in (
        'if [ "$(grep -c . "$work/reper-before.unique.txt" || true)" -ne 1 ]; then',
        'if [ "$(grep -c . "$work/reper-after.unique.txt" || true)" -ne 1 ]; then',
        'if [ "$(grep -c . "$work/direction-claim.txt" || true)" -ne 1 ]; then',
    ):
        assert guard in verdict, f"счёт не обязан называть ровно один токен: нет {guard!r}"

    # расхождение репера до и после переключения — красный исход с кодом 3, а не доклад;
    assert 'if [ "$reper_verdict_before" != "$reper_verdict_after" ]; then' in verdict, (
        "вердикт не сверяет репер до переключения с репером после: докладывать совпадение " "нечем"
    )

    # строка доклада называет оба значения и способ счёта;
    assert (
        'echo "репер базы до переключения: $reper_verdict_before, после: $reper_verdict_after '
        '(оба счёта — SQL по alembic_version); совпадают"' in verdict
    ), "зелёная строка репера не называет оба значения и оба счёта"

    # guard-строка направления — из файла замера: литерал guard'а в шаге вердикта запрещён,
    # иначе безусловно напечатанная строка снова отделится от замера.
    assert "не впереди репера базы" not in verdict, (
        "шаг вердикта печатает guard-строку направления литералом: она обязана читаться "
        "из файла замера этого же замера"
    )
    assert (
        'direction_claim=$(cat "$work/direction-claim.txt")' in verdict
    ), "вердикт не читает guard-строку из файла замера"
    assert (
        'echo "$direction_claim; migrate прежнего набора при откате не запускался."' in verdict
    ), "вердикт не присоединяет guard-строку замера к отметке решения заказчика"
    assert (
        rollback.count(
            "printf 'набор ревизий прежнего образа %s не впереди репера базы %s\\n' "
            '"$heads_flat" "$reper" > "$work/direction-claim.txt"'
        )
        == 1
    ), "шаг прежнего набора не оставляет файл замера направления — guard-строке неоткуда взяться"


def test_шаги_репетиции_обменные_файлы_закрытый_реестр_писателей_и_читателей() -> None:
    """Каждое литеральное `$work/<файл>` в job'е — в реестре; писатель и читатели заперты.

    Разрыв имени писателя и имени читателя — ровно тот дефект, который красит этот реестр
    (находка `ADR-106`). Реестр закрытый: неизвестное имя, снятая записывающая операция,
    шаг, читающий файл без записи в реестре, и читатель раньше писателя — отказ.
    Параметризованные имена (`$work/$setname.env`, `$work/$4-images.txt`, `manifest-*`,
    `pull-*`) в грамматику не входят — их писатели/читатели pinned отдельными строками
    этого же теста; это названная граница слоя, а не пропуск.
    """
    steps = _rehearsal_steps_106()
    code_of = {name: code for _, name, code in steps}
    index_of = {name: index for index, name, _ in steps}
    assert len(index_of) == len(steps), "имена шагов job'а репетиции не различимы"

    occurrences: dict[str, set[str]] = {}
    parameterized: set[str] = set()
    for name, code in code_of.items():
        for match in _REHEARSAL_WORK_TOKEN_106.finditer(code):
            if code[match.end() : match.end() + 1] == "$":
                parameterized.add(match.group(1))
                continue
            occurrences.setdefault(match.group(1), set()).add(name)

    declared = {entry.name for entry in _REHEARSAL_EXCHANGE_106}
    assert len(declared) == len(_REHEARSAL_EXCHANGE_106), "в реестре дубль имени"
    unknown = set(occurrences) - declared
    missing = declared - set(occurrences)
    assert (
        not unknown
    ), f"реестр обменных файлов разошёлся с телом job'а: без реестра {sorted(unknown)}"
    assert (
        not missing
    ), f"реестр обменных файлов разошёлся с телом job'а: в реестре без тела {sorted(missing)}"

    for entry in _REHEARSAL_EXCHANGE_106:
        allowed = set(entry.writers) | set(entry.readers) | {n for n, _ in entry.invocations}
        undeclared = occurrences.get(entry.name, set()) - allowed
        assert (
            not undeclared
        ), f"файл $work/{entry.name} читают/пишут шаги вне реестра: {sorted(undeclared)}"
        for statement in entry.write_statements:
            hits = [n for n, code in code_of.items() if statement in code]
            assert len(hits) == 1, (
                f"записывающая операция {statement!r} встречается {len(hits)} раз: "
                "единственный писатель имени не запёрт"
            )
            assert hits[0] in entry.writers, (
                f"записывающая операция {statement!r} живёт в шаге {hits[0]!r}, "
                f"а писатели $work/{entry.name}: {sorted(entry.writers)}"
            )
        for reader in entry.readers:
            assert (
                f'"$work/{entry.name}"' in code_of[reader]
            ), f'объявленный читатель {reader!r} не содержит литерального "$work/{entry.name}"'
        for statement in entry.read_statements:
            hits = [n for n, code in code_of.items() if statement in code]
            assert hits, f"читающая операция {statement!r} не встречается ни в одном шаге"
            assert set(hits) <= allowed, (
                f"читающая операция {statement!r} встречается в шагах {sorted(hits)}, "
                f"а разрешены только {sorted(allowed)}"
            )
        producers = [index_of[w] for w in entry.writers] + [
            index_of[n] for n, _ in entry.invocations
        ]
        for reader in entry.readers:
            assert (
                min(producers) <= index_of[reader]
            ), f"$work/{entry.name} читают в шаге {reader!r} раньше, чем пишет кто-либо"
        for invoked, statement in entry.invocations:
            assert (
                statement in code_of[invoked]
            ), f"вызов писателя {statement!r} пропал из шага {invoked!r}"

    # параметризованные половины: писатель env-файлов один (шаг пинов), читатели — шаг
    # манифестов и шаг журнала; запись образов — одна строка в разборщиках, вызовы — в двух
    # шагах подъёма.
    assert (
        'digest=$(env_value "TBOT_${pkg^^}_DIGEST" "$work/$setname.env")'
        in code_of[_STEP_MANIFEST_106]
    ), "шаг манифестов перестал читать env-файлы по параметризованному имени"
    assert (
        'if [ -f "$work/$setname.env" ]; then' in code_of[_STEP_FAILURE_106]
    ), "шаг журнала при неудаче перестал читать env-файлы по параметризованному имени"
    assert parameterized, "в теле job'а не осталось ни одного параметризованного имени $work/"
    assert {"manifest-", "pull-"} <= {
        token for token in parameterized if token.endswith("-")
    }, "параметризованные имена manifest-/pull- пропали из тела job'а без пересмотра границы"
    assert (
        "revisions-head.lines.tmp" not in occurrences
    ), "в job'е появился промежуточный файл .tmp — его надо заводить отдельной записью реестра"
