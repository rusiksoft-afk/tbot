"""Контракты хозяйского входа гейта (`scripts/deploy_check_host.py`, `ADR-033`, `T-718`).

Смысл этих проверок один: второй вход гейта не имеет права превратиться в третий источник
правил или в зелёный список, который измеряет не площадку. Каждый контракт закрывает конкретный
способ, каким это случалось раньше:

* копия политики расходится с оригиналом молча (`ADR-031`: гейт требовал `600 root:root` от
  файлов, которые compose читает группой процесса, и расхождение не всплывало ни одним отказом,
  потому что хозяйский прогон не исполнялся);
* «зелёная фальшь» из-за ссылки на не объявленный ранее массив bash (замер прогона `46622066288`,
  урок `T-715`): контроль обязан быть буквальный и обязан печатать доказательство порчи объекта;
* значение по умолчанию, повторённое без привязки к оригиналу (каталог секретов, порт SOCKS):
  расходится при правке настроек и делает проверку пустой.
"""

from __future__ import annotations

import ast
import re
import sys

import yaml

from tests.paths import ROOT, SCRIPTS, load_script

CI_FILE = ROOT / ".github" / "workflows" / "ci.yml"
RUNBOOK = ROOT / "docs" / "runbook" / "stand-deploy.md"
ADR = ROOT / "docs" / "adr" / "ADR-033-host-gate-without-app-dependencies.md"

NEW_SCRIPTS = (
    "deploy_policy.py",
    "deploy_check_host.py",
)

# Соседние модули `scripts/`, которые хозяйский вход вправе импортировать. Расширение списка —
# только вместе с объяснением в ADR: каждый новый локальный импорт тянет за собой всё своё.
LOCAL_MODULES = frozenset(
    {
        "_bootstrap",
        "ca_policy",
        "deploy_policy",
        "prod_bootstrap_check",
        "tls_trust_probe",
    }
)

# Разрешённые дочерние импорты stdlib: проверяется всё дерево, а не только верхний файл.
STDLIB = frozenset(sys.stdlib_module_names)


def _module_tree(root_script: str) -> dict[str, ast.Module]:
    """AST исходника и всех его локальных соседей (транзитивно)."""
    pending = [root_script]
    seen: dict[str, ast.Module] = {}
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        path = SCRIPTS / name
        if not path.is_file():
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        seen[name] = tree
        for imported in _import_roots(tree):
            if f"{imported}.py" in {p.name for p in SCRIPTS.glob("*.py")}:
                pending.append(f"{imported}.py")
    return seen


def _import_roots(tree: ast.Module) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            roots.add(node.module.split(".")[0])
    return roots


def test_хозяйский_вход_не_требует_зависимостей_приложения() -> None:
    """Всё дерево импортов входа — stdlib и соседние модули `scripts/`.

    Это и есть причина, по которой вход исполняется на площадке: хостовый `python3` дистрибутива
    не содержит `pydantic`, `sqlalchemy`, `cryptography` и `psycopg` (замер 2026-12-01:
    `ModuleNotFoundError: No module named 'packages'` у `deploy_check.py`), а `pip`, `ensurepip`
    и пакет `python3-venv` на хосте отсутствуют (замер того же дня). Импорт приложения здесь
    появился бы — и вход снова стал бы бумагой.
    """
    trees = _module_tree("deploy_check_host.py")
    assert "deploy_check_host.py" in trees
    offenders: dict[str, set[str]] = {}
    for name, tree in trees.items():
        bad = {
            imported
            for imported in _import_roots(tree)
            if imported not in STDLIB and imported not in LOCAL_MODULES
        }
        if bad:
            offenders[name] = bad
    assert not offenders, f"вне stdlib и локальных модулей: {offenders}"

    # Локальные соседи подтянуты: молча «позаимствовать» разбор политик вход не может.
    assert "deploy_policy.py" in trees, "разбор секретов обязан приходить из общего модуля"
    assert "prod_bootstrap_check.py" in trees, "часы и ресурсы обязан мерить уже проверенный код"
    assert "ca_policy.py" in trees, "якорь корня НУЦ обязан быть один (ADR-007)"


def test_хозяйский_вход_не_использует_дочерних_процессов() -> None:
    """Ни `subprocess`, ни новых подавлений bandit: базовый уровень 14 не повышается.

    `prod_bootstrap_check.py` держит то же правило: состояние системы читается из `/proc`, `/etc`
    и `shutil.disk_usage`. Соблазн вызвать `timedatectl`/`chronyc`/`ss` объясним, но он стоит
    нового `nosec` (уровень подавлений — решение заказчика) и превращает проверку в набор
    текстовых парсеров чужого вывода.
    """
    for name in ("deploy_check_host.py", "deploy_policy.py"):
        source = (SCRIPTS / name).read_text(encoding="utf-8")
        assert "subprocess" not in source, f"{name}: дочерние процессы запрещены"
        # Сами метки подавлений собираются из частей: `scripts/count_suppressions.py` считает
        # вхождения по всему дереву, и их литерал в этом файле поднял бы базовый уровень 14
        # (тот же приём, что у контракта о запрещённых упоминаниях внешних сервисов).
        for marker in (
            "#" + " noqa",
            "#" + " nosec",
            "pragma:" + " no cover",
            "#" + " type: ignore",
        ):
            assert marker not in source, f"{name}: подавление проверки: {marker}"


def test_политики_секретов_и_границы_машины_приходят_из_одного_источника() -> None:
    """Объекты должны быть именно общими, а не «равными копиями».

    Копия живёт своей жизнью: `ADR-031` описывает, как гейт годами требовал `600 root:root` от
    файлов с нормой `640 root:gid 10001`, потому что копия не унаследовала `ADR-005` и `ADR-029`
    п. 19.
    """
    deploy_check = load_script("deploy_check")
    deploy_policy = load_script("deploy_policy")
    deploy_check_host = load_script("deploy_check_host")
    bootstrap = load_script("prod_bootstrap_check")

    for attribute in (
        "SECRET_SLOTS",
        "SECRET_POLICIES",
        "SECRET_SHAPES",
        "SECRET_SHAPE_HINTS",
        "HOST_ONLY_SECRETS",
        "BROKER_TLS_TARGETS",
    ):
        left = getattr(deploy_check, attribute)
        right = getattr(deploy_policy, attribute)
        assert left is right, f"deploy_check.{attribute} — копия, а не ссылка на {attribute}"

    for attribute in ("secret_file_policy", "secret_ownership_ok", "slot_names"):
        assert getattr(deploy_check, attribute) is getattr(deploy_policy, attribute)

    for attribute in ("FLOOR_CPU", "FLOOR_RAM_GIB", "FLOOR_DISK_FREE_GIB"):
        assert getattr(deploy_policy, attribute) == getattr(bootstrap, attribute), attribute
        assert getattr(deploy_check, attribute) == getattr(deploy_policy, attribute), attribute

    # Сам вход обязан ссылаться на общий модуль, а не строить свои словари.
    assert deploy_check_host.deploy_policy is deploy_policy
    assert deploy_check_host.FATAL == deploy_policy.FATAL
    assert deploy_check_host.WARN == deploy_policy.WARN

    # Уровень исходника: делегация, а не перенесённые литералы (копия правит правила молча).
    source = (SCRIPTS / "deploy_check.py").read_text(encoding="utf-8")
    for name in (
        "SECRET_SLOTS",
        "SECRET_POLICIES",
        "SECRET_SHAPES",
        "SECRET_SHAPE_HINTS",
        "HOST_ONLY_SECRETS",
        "BROKER_TLS_TARGETS",
        "secret_file_policy",
        "secret_ownership_ok",
        "slot_names",
        "slot_required",
        "slot_foreign_names",
        "FATAL",
        "WARN",
    ):
        assert f"{name} = deploy_policy.{name}" in source, f"deploy_check.{name} не делегирован"


def test_значения_по_умолчанию_не_разъезжаются_с_настройками_приложения() -> None:
    """Каталог секретов, адрес SOCKS и грамматика контуров повторены без pydantic — значит сверяется.

    Расхождение выглядит тихо и опасно: гейт смотрит в другой каталог (или на другой порт) и
    печатает «не найдено» там, где всё заведено, либо наоборот — не видит удалённый файл.
    """
    from packages.common.config import Contour, Settings, TelegramSection

    deploy_policy = load_script("deploy_policy")

    assert (
        Settings.model_fields["secrets_dir"].default == deploy_policy.PRODUCTION_SECRETS_DIR
    ), "каталог секретов площадки задан в двух местах"
    section = TelegramSection()
    assert section.socks_host == deploy_policy.DEFAULT_SOCKS_HOST
    assert section.socks_port == deploy_policy.DEFAULT_SOCKS_PORT
    assert set(deploy_policy.CONTOUR_NAMES) == {member.value for member in Contour}


def test_адреса_брокера_у_всех_хозяйских_проверок_одни() -> None:
    """Три хозяйские проверки обязаны мерить одно и то же множество точек."""
    deploy_policy = load_script("deploy_policy")
    bootstrap = load_script("prod_bootstrap_check")
    deploy_check = load_script("deploy_check")
    hosts = {host for host, _port in deploy_policy.BROKER_TLS_TARGETS}
    assert {host for host, _port in bootstrap.BROKER_TLS_TARGETS} == hosts
    assert {host for host, _port in deploy_check.BROKER_TLS_TARGETS} == hosts


def test_ci_исполняет_хозяйский_вход_на_эталонном_каталоге_и_контроль_красноты() -> None:
    """Хозяйский вход обязан исполняться на Linux-раннере: на dev-машине ветки с правами пропускаются.

    Тот же reason, что у пробы читаемости `T-715`: POSIX-ветки на Windows пропускаются, поэтому
    «гейт принимает эталонный набор площадки» без Linux-прогона — мнение, а не проверка.
    """
    model = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    steps = model["jobs"]["deploy-check"]["steps"]
    bodies = [str(step.get("run", "")) for step in steps]
    names = [str(step["name"]) for step in steps if "name" in step]

    gate_steps = [index for index, body in enumerate(bodies) if "deploy_check_host.py" in body]
    assert len(gate_steps) >= 2, (
        "в job `deploy-check` должен быть и прогон на эталонном каталоге, и контроль красноты: "
        "один прогон не отличает политику от случайности (урок ADR-031)"
    )

    good, control = bodies[gate_steps[0]], bodies[gate_steps[-1]]
    # Положительная половина строится эталонным скриптом ввода, а не chmod'ами вручную.
    assert "deploy/vps/secrets-setup.sh --force" in good, "каталог обязан строить эталонный скрипт"
    assert "TBOT_SECRETS_SETUP_DIR=/etc/tbot/secrets" in good, "путь боевого каталога подменён"
    assert "--contour production" in good, "без боевого контура точные режимы не проверяются"

    # Контроль: портится ровно тот режим, который ломал площадку 2026-11-20, и порча печатается.
    assert (
        "chmod 600 /etc/tbot/secrets/db_password" in control
    ), "контроль обязан переводить смонтированный секрет в 600 root:root — ровно дефект ADR-005"
    assert "stat -c" in control, (
        "после контроля обязана быть строка stat: иначе красный прогон ничего не доказывает "
        "(урок зелёной фальши 46622066288)"
    )
    assert (
        "db_password: права 0o600, нужно 0o640" in control
    ), "контроль обязан требовать отказ именно про режим читателя, а не про любой отказ"
    assert "if " in control, "контроль обязан проверять вердикт гейта, а не запускать его вслепую"
    assert (
        "exit 1" in control
    ), "успешный отказ гейта в контроле обязан красить шаг: `cmd || true` проглотил бы его"

    # Маркер шага уникален: иначе контракт цепляется за чужой шаг (урок T-715).
    assert len(set(names)) == len(names), f"имена шагов job'а deploy-check не уникальны: {names}"


def test_ранбук_называет_оба_входа_на_площадке() -> None:
    """Оператор обязан знать, чем меряется гейт перед деплоем, а чем — нет.

    Запись вида «`make deploy-check` на площадке зелёный» без указания входа означает ровно то,
    что и до `ADR-033`: команду не исполняли, а статус придумали.
    """
    text = RUNBOOK.read_text(encoding="utf-8")
    assert "deploy_check_host.py" in text, "ранбук обязан называть команду хозяйского входа"
    assert "pg_isready" in text, "компенсирующая проба базы обязана быть в ранбуке"
    assert ADR.is_file(), "разделение зон двух входов обязано быть оформлено ADR"


def test_новые_скрипты_не_дублируют_закреплённый_отпечаток_корня() -> None:
    """Отпечаток корня НУЦ живёт в `scripts/ca_policy.py` ровно в одном месте."""
    for name in NEW_SCRIPTS:
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        assert not re.search(r"\b[0-9a-f]{64}\b", text), f"{name}: дублируется отпечаток корня"


def test_хозяйский_вход_не_печатает_значения_секретов() -> None:
    """Публичный репозиторий и публичные журналы прогонов (`ADR-019`) не переносят значения.

    Проверка текстовая и злая намеренно: в выводе гейта не должно быть ни чтения секретов в
    печать, ни подсказки, собранной из прочитанного значения.
    """
    source = (SCRIPTS / "deploy_check_host.py").read_text(encoding="utf-8")
    assert "read_text" not in source, "хозяйский вход не читает файлы секретов сам"
    for fragment in ("print(raw", "print(text", "print(value"):
        assert fragment not in source, f"вывод значения секрета: {fragment}"
    policy = (SCRIPTS / "deploy_policy.py").read_text(encoding="utf-8")
    assert "read_bytes()" in policy, "форма значений читается, но в вывод идёт только длина"
    assert "SECRET_SHAPES" in policy
    assert "SECRET_SHAPE_HINTS" in policy
