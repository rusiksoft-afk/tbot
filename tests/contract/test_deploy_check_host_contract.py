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
import io
import re
import sys
import tokenize

import yaml

from tests.paths import ROOT, SCRIPTS, load_script

CI_FILE = ROOT / ".github" / "workflows" / "ci.yml"
RUNBOOK = ROOT / "docs" / "runbook" / "stand-deploy.md"
ADR = ROOT / "docs" / "adr" / "ADR-033-host-gate-without-app-dependencies.md"
# Права файла ключей (`T-719`): у этой строки свой срез, своё оформление и свой ранбук —
# `kek.json` лежит вне каталога секретов, и `ADR-033` держит его отдельным пунктом вне зоны.
ADR_KEK = ROOT / "docs" / "adr" / "ADR-041-kek-file-permissions-at-the-gates.md"
KEK_RUNBOOK = ROOT / "docs" / "runbook" / "kek-keys.md"
# Реестр контрольных значений против схемы (`§2` позиция 1, `ADR-078`): заказчик завёл
# машинный контроль уровнем `warn`, поэтому у строки свой файл оформления, свой ранбук
# и свой реестр носителей правила.
ADR_REGISTRY = ROOT / "docs/adr/ADR-078-control-registry-schema-gate-row.md"
REGISTRY_RUNBOOK = ROOT / "docs/runbook/deploy.md"
REGISTRY_FILE = ROOT / "deploy/backup/control_queries.toml"
MIGRATIONS_DIR = ROOT / "migrations/versions"

NEW_SCRIPTS = (
    "deploy_policy.py",
    "deploy_check_host.py",
)

# Соседние модули `scripts/`, которые хозяйский вход вправе импортировать. Расширение списка —
# только вместе с объяснением в ADR: каждый новый локальный импорт тянет за собой всё своё.
# `backup_catalog` внесён `ADR-035`: состав копий обязан считать тот же модуль, который даёт
# имена ретенции и нижнюю границу уборки архива WAL (`ADR-029` п. 28), — третий пересчёт границ
# означал бы сводку, которая показывает одно, пока удаление вырезает по другому. Модуль
# беззависимостный (stdlib) и без дочерних процессов, так что вес у импорта один:
# `tests/contract/test_backup_artifacts.py` сторожит это отдельно.
LOCAL_MODULES = frozenset(
    {
        "_bootstrap",
        "backup_catalog",
        "ca_policy",
        "deploy_policy",
        # `offsite_carrier` внесён `ADR-085`: покрытие off-site обязан докладывать тот же
        # модуль, который переносит копии и сверяет двойников. Третья сводка покрытия означала
        # бы, что гейт говорит «копии на хранилище есть», а переносчик отвечает другим набором
        # имён и другим числом хэшей. Тот же смысл, что с `backup_catalog` у `ADR-035`.
        # Модуль — беззависимостный (stdlib), без дочерних процессов и без чтения ключей
        # (`ADR-041`): вес у импорта один.
        "offsite_carrier",
        "prod_bootstrap_check",
        # `update_window` внесён `ADR-078`: голова цепочки ревизий клона обязана читаться
        # тем же разбор, что у плана окна (`ADR-040`). Второй грамматики ревизий у гейта
        # быть не может: план окна и чек-лист площадки начали бы отвечать на вопрос о голове
        # по-разному. Модуль — беззависимостный (stdlib) и без дочерних процессов.
        "update_window",
        "tls_trust_probe",
        # `wal_catalog` внесён `ADR-085`: архив WAL переносится шифрованными сегментами, и
        # грамматика их имён (в том числе отметка «не шифровано» у открытого сегмента) обязана
        # быть одна — иначе строка гейта приняла бы открытый сегмент за перенесённый, а уборка
        # архива (`ADR-029` п. 23) видела бы другой набор. Модуль тоже stdlib-ный.
        "wal_catalog",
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
    assert "backup_catalog.py" in trees, (
        "состав копий обязан приходить из модуля целости, а не из пересчёта гейта: иначе счёт "
        "по классам и глубина отката расходятся с ретенцией и границей WAL (ADR-035)"
    )
    assert "offsite_carrier.py" in trees, (
        "покрытие off-site обязан докладывать модуль переносчика: иначе строка гейта и отчёт "
        "переносчика отвечают на вопрос «лежит ли копия вне машины» по-разному (ADR-085)"
    )
    assert "wal_catalog.py" in trees, (
        "архив WAL обязан разбирать тот же модуль, что держит границу уборки: открытый сегмент "
        "не должен выглядеть перенесённым (ADR-029 п. 23, ADR-085)"
    )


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
    «гейт принимает эталонный набор площадки» без Linux-прогона — мнение, а не проверка. С `ADR-035`
    к тому же требованию добавляется носитель: строка `backup_copies` обязана мерить реальные
    каталоги, собранные инструментом, а не несуществующий путь по умолчанию.

    Шаги выбираются маркером содержания, а не позицией: добавление шага не должно превращать
    контракт в проверку «последний шаг — про права» (урок `T-715` про маркеры шагов).
    """
    model = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    steps = model["jobs"]["deploy-check"]["steps"]
    bodies = [str(step.get("run", "")) for step in steps]
    names = [str(step["name"]) for step in steps if "name" in step]

    def step_by(marker: str) -> str:
        found = [body for body in bodies if marker in body]
        assert len(found) == 1, (
            f"шаг с маркером {marker!r} найден в {len(found)} местах job'а deploy-check: "
            "контракту нужен один шаг, иначе утверждения читаются не про тот прогон"
        )
        return found[0]

    carrier_step = step_by("--tool copies")
    good = step_by("deploy/vps/secrets-setup.sh --force")
    control = step_by("chmod 600 /etc/tbot/secrets/db_password")
    copies_control = step_by("COPIES_INCOMPLETE")

    assert len([body for body in bodies if "deploy_check_host.py" in body]) >= 2, (
        "в job `deploy-check` должен быть и прогон на эталонном каталоге, и контроль красноты: "
        "один прогон не отличает политику от случайности (урок ADR-031)"
    )

    # Положительная половина строится эталонным скриптом ввода, а не chmod'ами вручную.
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

    # Репетиционный носитель копий: имена и манифесты берутся у самого инструмента целости, а
    # глубина набора — из реестра ретенции. Носитель, собранный литералами имён в workflow,
    # проверял бы удобную ему грамматику (`ADR-029` пп. 6 и 29).
    assert (
        "bc.KEEP_BY_KIND" in carrier_step
    ), "глубина дампов в репетиционном носителе переписана в workflow, а не взята из реестра"
    assert (
        "bc.BASE_KEEP_DEFAULT" in carrier_step
    ), "число копий-основ в репетиционном носителе переписано в workflow (ADR-029 п. 26)"
    assert "bc.BASE_META_KEYS" in carrier_step, (
        "манифест копии-основы обязан строиться набором полей инструмента: неполный манифест — "
        "копия без границы WAL, и сводка приняла бы его за брак"
    )
    assert "вердикт COPIES_OK" in carrier_step, (
        "репетиционный носитель не сверяется со сводкой состава сразу: следующий шаг мог бы "
        "краснеть из-за сборки носителя, а не политики гейта"
    )

    # Гейт обязан смотреть именно на этот носитель и докладывать строку с машинным токеном;
    # возраст копий при этом назван вне зоны видимости (порога возраста в контракте нет).
    assert "--carrier-dir" in good, "хозяйский гейт мерит не репетиционный носитель"
    # Права файла ключей (`ADR-041`): на этом этапе каталога ключей ещё нет, и строка обязана
    # докладывать отсутствие, а не молчать и не зелёнеть.
    assert '"kek_file"' in good, (
        "вывод гейта не сверяется со строкой прав файла ключей: «прав ключа не смотрели» и "
        "«права ключа в порядке» останутся неразличимыми"
    )
    assert "KEK_MISSING" in good, "отсутствие каталога ключей не названо отдельным вердиктом"
    assert '"backup_copies"' in good, (
        "вывод гейта не сверяется со строкой состава копий: «копий нет» и «мы не смотрели» "
        "останутся неразличимыми (ADR-035)"
    )
    assert "COPIES_OK" in good, "машинный вердикт сводки в выводе не проверяется"
    assert '"copy_schedule"' in good, "оценка возраста копий не названа вне зоны видимости гейта"

    # Отрицательная половина уровней: замечание не имеет права попадать в набор блокирующих строк,
    # а разобранный носитель обязан в нём оказаться. Сверяются именно множества блокирующих строк
    # целого прогона, а не одно слово: «не блокирует» теряется там, где уровень решается по месту.
    assert "--carrier-dir" in copies_control, "контроль уровней мерит не тот носитель"
    assert (
        'severity") != "warn"' in copies_control
    ), "неполный набор копий не проверяется как замечание"
    assert (
        "blocking(intact) != blocking(partial)" in copies_control
    ), "непроверяемо, что замечание о неполном наборе не красит прогон"
    assert (
        "COPIES_UNMEASURED" in copies_control
    ), "разобранный носитель не проверяется как отказ с отдельным вердиктом"
    assert '"fatal"' in copies_control, "разобранный носитель не проверяется как блокирующий отказ"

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


def test_вердикты_состава_копий_гейт_берёт_у_инструмента_а_не_переписывает() -> None:
    """Ни одного литерала вердикта в политике гейта: спрашивается у инструмента целости (`ADR-035`).

    Проверяются имена вне строк и комментариев (`tokenize`): текст документации называет вердикты
    словами, и это законно, а вот `if verdict == "COPIES_OK"` в разборе — уже второй источник
    правил. Расходуются такие копии тихо: инструмент меняет ярус, гейт продолжает печатать старый.

    Набор вердиктов замкнут четыреми именами: пятый ярус — сознательная правка этого теста и
    `ADR-035`, а не свободное творчество среза.
    """
    expected = {
        "COPIES_OK",
        "COPIES_INCOMPLETE",
        "COPIES_MISSING",
        "COPIES_UNMEASURED",
    }
    tool = load_script("backup_catalog")
    assert set(tool.COPIES_VERDICTS) == expected
    assert len(tool.COPIES_VERDICTS) == len(expected), "в кортеже вердиктов повтор"
    for name in expected:
        assert getattr(tool, name) == name, f"{name}: машинный токен разошёлся с именем константы"

    for name in ("deploy_policy.py", "deploy_check_host.py"):
        source = (SCRIPTS / name).read_text(encoding="utf-8")
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
        for index, token in enumerate(tokens):
            if token.type != tokenize.NAME or not re.fullmatch(r"COPIES_[A-Z_]+", token.string):
                continue
            previous = tokens[index - 1] if index else None
            owner = tokens[index - 2] if index >= 2 else None
            owned_by_tool = (
                previous is not None
                and previous.type == tokenize.OP
                and previous.string == "."
                and owner is not None
                and owner.string == "backup_catalog"
            )
            assert (
                owned_by_tool
            ), f"{name}: вердикт {token.string} назван без обращения к инструменту целости"


def test_путь_носителя_по_умолчанию_совпадает_с_хозяйскими_скриптами() -> None:
    """Хозяйский вход смотрит в тот же каталог, куда копии пишет хозяйский порядок.

    Расхождение здесь молчит особенно противно: гейт отвечает «носителя нет» на полностью
    исправной площадке (или «копий сколько надо» о пустом каталоге), и ни одна из сторон не
    краснеет. Путь закреплён в `deploy/backup/*.sh` (`TBOT_BACKUP_DIR`), в монтировании WAL у
    `scripts/prod_compose_check.py` и в ранбуке — сводка обязана смотреть туда же.
    """
    policy = load_script("deploy_policy")
    compose_check = load_script("prod_compose_check")
    carrier = policy.PRODUCTION_BACKUP_CARRIER_DIR.as_posix()
    assert carrier, "путь обязан быть абсолютным"
    assert carrier.startswith("/")

    host_scripts = ("backup.sh", "base-backup.sh", "restore-verify.sh", "pitr-rehearse.sh")
    text = "\n".join(
        (ROOT / "deploy" / "backup" / name).read_text(encoding="utf-8")
        for name in host_scripts
        if (ROOT / "deploy" / "backup" / name).is_file()
    )
    assert carrier in text, f"носитель {carrier} не совпадает с каталогом deploy/backup/*.sh"

    runbook = (ROOT / "docs" / "runbook" / "backup-carrier-capacity.md").read_text(encoding="utf-8")
    assert carrier in runbook, "ранбук называет другой каталог носителя, чем гейт"
    assert (
        f"{carrier}/wal" == compose_check.ARCHIVE_HOST_DIR
    ), "монтируется один путь, а мерится другой"


def test_строка_состава_копий_выводится_всегда_и_имеет_пару_вне_зоны() -> None:
    """У строки `backup_copies` нет пропуска, а у возраста копий — пары в списке вне зоны.

    Первое иначе теряет смысл на площадке: `--skip-copies` (или «не передали каталог») превратил бы
    доклад в опцию, а отсутствие строки неотличимо от «копий нет». Второе — честность: порога
    «копия устарела» в контракте нет, расписание заводит только заказчик (`ADR-003`, `ADR-034`),
    поэтому возраст называется числом, но не оценивается, и вход обязан сказать это списком, а не
    молчанием.
    """
    host = load_script("deploy_check_host")
    names = [name for name, _reason in host.OUT_OF_SCOPE]
    assert len(names) == len(set(names)), "в списке вне зоны повтор имён"
    assert "copy_schedule" in names, "оценка возраста копий не названа вне зоны видимости"
    reason = dict(host.OUT_OF_SCOPE)["copy_schedule"]
    for marker in ("ADR-003", "ADR-034", "ADR-035", "backup_copies"):
        assert marker in reason, f"в причине «вне зоны» нет ссылки на {marker}"

    source = (SCRIPTS / "deploy_check_host.py").read_text(encoding="utf-8")
    assert '"backup_copies"' in source, "строка состава копий не выводится входом"
    assert "check_backup_copies" in source, "вход не вызывает разбор состава"
    assert "--carrier-dir" in source, "носитель нельзя указать: гейт смотрит в неизвестно что"
    skipped = set(re.findall(r"arguments\.skip_([a-z_]+)", source))
    assert skipped == {
        "broker",
        "telegram",
    }, f"у строки состава копий не должно быть пропуска (--skip-…): {skipped}"


# ─── Срок сертификата TLS-периметра (`ADR-036`, `T-716`) ─────────────────────────────────────
#
# Хозяйский вход получил строку `perimeter_cert`. Это ровно тот класс риска, из-за которого
# `ADR-033` оставил периметр вне зоны: проверка без алерта выглядела бы зелёной строкой, за
# которую некому отвечать. Здесь проверяется, что строка мерит то же число и то же имя, что
# публикует состав, и что у неё нет ways промолчать.

PERIMETER_WORKFLOW = ROOT / ".github" / "workflows" / "perimeter-tls.yml"
CADDYFILE = ROOT / "deploy" / "caddy" / "Caddyfile"
COMPOSE_PROD = ROOT / "deploy" / "compose.prod.yaml"


def test_порог_срока_листа_живёт_в_политике_и_не_имеет_второго_числа() -> None:
    """Число порога объявлено один раз — в `scripts/ca_policy.py`; всё остальное — псевдоним.

    Это то же число, что в таблице алертов `TZ` §12.4 («< 14 суток»). Второй экземпляр числа — в
    гейте, в пробе или в workflow — означает «алерт по одному числу, молчание проверки по
    другому»: ровно тот механизм отказа, который `ADR-031` разобрала на дубле границ машины и
    который `ADR-033` перенёс в раздел «политики не дублируются».

    Разрешённая форма — псевдоним строго на `ca_policy.MIN_LEAF_DAYS_LEFT` (так `deploy_check.py`
    держит привычное имя): псевдоним на что-то другое контракт ловит, потому что правая часть
    сверяется дословно.
    """
    declared: list[tuple[str, str]] = []
    for name in (
        "ca_policy.py",
        "deploy_policy.py",
        "deploy_check.py",
        "deploy_check_host.py",
        "tls_trust_probe.py",
        "prod_bootstrap_check.py",
    ):
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        for line in text.splitlines():
            statement = line.strip()
            if statement.startswith(("MIN_LEAF_DAYS_LEFT =", "PERIMETER_MIN_DAYS =")):
                declared.append((name, statement))

    numeric = [item for item in declared if item[1].split(" = ", 1)[1].strip().isdigit()]
    assert numeric == [
        ("ca_policy.py", "MIN_LEAF_DAYS_LEFT = 14")
    ], f"число порога объявлено не один раз: {numeric}"
    for name, statement in declared:
        if name == "ca_policy.py":
            continue
        assert (
            statement == "MIN_LEAF_DAYS_LEFT = ca_policy.MIN_LEAF_DAYS_LEFT"
        ), f"{name}: порог объявлен не псевдонимом политики — {statement}"

    # Потребители обязаны спрашивать политику, а не пересчитывать срок сами.
    policy = (SCRIPTS / "deploy_policy.py").read_text(encoding="utf-8")
    assert "ca_policy.evaluate_expiry" in policy, (
        "разбор срока периметра в политике гейта не спрашивает `ca_policy.evaluate_expiry`: "
        "у правила появился бы собственный календарь"
    )

    # Порог листа (`TZ` §12.4) и порог корня НУЦ — разные числа: подменить одно другим было бы
    # тихим ослаблением проверки корня, которую `ADR-007` держит отдельно.
    ca_policy = load_script("ca_policy")
    assert (
        ca_policy.MIN_ROOT_DAYS_LEFT > ca_policy.MIN_LEAF_DAYS_LEFT
    ), "порог корня и порог листа совпадают или перепутаны: у корня запас измеряется месяцами"


def test_имя_и_порт_периметра_совпадают_с_тем_что_публикуют_Caddyfile_и_состав() -> None:
    """Гейт и ежедневная проба мерят тот же адрес, что реально опубликован, а не convenient имя.

    Расхождение здесь молчаливое по построению: проба к имени, которое Caddy не объявляет,
    краснеет «сертификата нет», а оператор идёт проверять сертификат домена, которого нет.
    """
    deploy_policy = load_script("deploy_policy")

    sites = [
        address.strip()
        for match in re.finditer(
            r"^([A-Za-z0-9.*-]+(?:\s*,\s*[A-Za-z0-9.*-]+)*) \{$",
            CADDYFILE.read_text(encoding="utf-8"),
            re.M,
        )
        for address in match.group(1).split(",")
    ]
    assert deploy_policy.PERIMETER_HOSTNAME in sites, (
        f"`PERIMETER_HOSTNAME` ({deploy_policy.PERIMETER_HOSTNAME}) не среди сайтов Caddyfile "
        f"{sites}: алерт мерил бы имя, которое наружу не отдаётся"
    )
    # Открытый перечень адресов: закрытым остаёт и голое имя, и `www`-форма того же домена
    # (`ADR-083`). Молча выросший третий адрес — это опубликованный наружу домен, чей лист
    # никто не мерит, поэтому он обязан покраснеть строкой контракта, а не зелёным пропуском.
    assert sites == ["bot-trading.ru", "www.bot-trading.ru"], (
        f"в Caddyfile адреса не те, что названы контрактом: {sites} "
        "(боевое имя и `www`-форма — docs/adr/ADR-083-new-prod-host-and-bot-trading-domain.md)"
    )

    compose = yaml.safe_load(COMPOSE_PROD.read_text(encoding="utf-8"))
    ports = [str(item) for item in compose["services"]["caddy"]["ports"]]
    assert (
        f"{deploy_policy.PERIMETER_PORT}:443" in ports or "443:443" in ports
    ), f"порт {deploy_policy.PERIMETER_PORT} не опубликован службой caddy: {ports}"
    assert deploy_policy.PERIMETER_PORT == 443, (
        "порт периметра изменён: правь `deploy/vps/ufw.rules` и группу безопасности вместе "
        "(стоп-лист `AGENTS.md`)"
    )


def test_строка_периметра_не_пропускается_а_её_отсутствие_в_выводе_запрещено() -> None:
    """У `perimeter_cert` нет `--skip-perimeter`: «мы не смотрели» неотличимо от «всё в порядке».

    Тот же аргумент, что у `backup_copies` (`ADR-035`): пропуски живут ради живых служб
    (брокер, SOCKS-вход туннеля), а рукопожатие со своим краевым прокси ни от чего не зависит.
    Список вне зоны при этом обязан остаться честным: наружную половину (DNS, группа
    безопасности, `ufw`, цепочка глазами чужого клиента) хозяйский вход не измеряет.
    """
    host = load_script("deploy_check_host")
    source = (SCRIPTS / "deploy_check_host.py").read_text(encoding="utf-8")
    assert '"perimeter_cert"' in source, "строка срока листа периметра не выводится входом"
    assert "check_perimeter_certificate" in source, "вход не вызывает разбор срока периметра"
    assert "--skip-perimeter" not in source, "у строки периметра появился пропуск"
    for flag in ("--perimeter-host", "--perimeter-port", "--perimeter-sni"):
        assert flag in source, f"нельзя задать половину пробы: {flag}"

    reason = dict(host.OUT_OF_SCOPE)["perimeter_external_path"]
    for marker in ("ADR-036", "perimeter_cert", "perimeter-tls.yml", "ufw"):
        assert marker in reason, f"в причине «вне зоны» нет ссылки на {marker}"

    # Живой прогон на площадке остаётся отдельной договорённостью: срез не доказывал живую ВМ.
    assert PERIMETER_WORKFLOW.is_file(), "ежедневный проб периметра не заведён — алерта нет"


def test_разбор_прав_ключа_не_читает_его_содержимое_а_оба_входа_берут_разбор_из_политики() -> None:
    """Ни один вход не имеет права печатать содержимое файла ключей; разбор у них общий.

    Причина жёсткая: KEK — единственный ключ, которым зашифрованы привязки TOTP всех учётных
    записей, а журналы прогонов публичные (`ADR-019`). «Красное» правило `TZ` §8.4 запрещает
    значения в выводе, логах и исключениях; для проверки прав оно означает, что разбор обязан
    ограничиваться метаданными (`stat`) и перечём имён каталога. Достаточно одного `read_text`
    в тексте отказа — и KEK окажется в журнале публичного прогона.

    Вторая половина та же, что у `ADR-031`: у полного гейта и у хозяйского входа обязан быть
    один разбор, иначе «полный гейт говорит одно, а хозяйский — другое» строится само, и
    расхождение молчит до первого живого прогона.
    """
    policy_source = (SCRIPTS / "deploy_policy.py").read_text(encoding="utf-8")
    tree = ast.parse(policy_source)
    функция = next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "evaluate_kek_file"
        ),
        None,
    )
    assert функция is not None, "в политиках нет разбора прав файла ключей"

    вызовы = {
        node.func.attr
        for node in ast.walk(функция)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    запрещёно = {"read_text", "read_bytes", "read", "readline", "readlines", "open"}
    assert not (вызовы & запрещёно), (
        f"разбор прав ключа читает его содержимое ({sorted(вызовы & запрещёно)}): "
        "значение обязано оставаться внутри файла — TZ §8.4, публичные журналы ADR-019"
    )
    assert "stat" in вызовы, "разбор не меряет метаданные: вердикт о правах неотличим от догадки"
    assert "iterdir" in вызовы, "состав каталога ключей не пересматривается: лишние имена не видны"

    for name in ("deploy_check.py", "deploy_check_host.py"):
        source = (SCRIPTS / name).read_text(encoding="utf-8")
        assert "check_kek_file(" in source, f"{name}: строки права файла ключей нет"
        assert "evaluate_kek_file" in source, f"{name}: разбор скопирован, а не взят у политик"
        assert '"kek_file"' in source, f"{name}: строка вывода не имеет имени — её не сверить"

    host = (SCRIPTS / "deploy_check_host.py").read_text(encoding="utf-8")
    assert re.search(
        r'"--kek-file".{0,200}?default=deploy_policy\.KEK_FILE_PATH', host, re.S
    ), "у хозяйского входа путь файла ключей заведён своим литералом, а не взята из политики"
    assert (
        "kek_file=Path(arguments.kek_file)" in host
    ), "путь из аргумента не попадает в контекст разбора: проба меряет другой файл"
    assert "--skip-kek" not in host, (
        "у строки права ключа появился флаг пропуска: «не смотрели» станет неотличимо "
        "от «всё в порядке» (тот же смысл, что у запрета --skip-perimeter)"
    )


def test_ci_репетирует_красноту_прав_ключа_и_починку_без_касания_значения() -> None:
    """Linux-половина прав файла ключей обязана быть прогнана, а краснота — отрепетирована.

    POSIX-ветки на dev-машине (Windows) пропускаются, поэтому «гейт различает права файла
    ключей» без CI-прогона остаётся мнением (тот же смысл, что у `T-715` и у контракта
    `test_ci_исполняет_хозяйский_вход_на_эталонном_каталоге_и_контроль_красноты`). Отдельно
    держится форма пробы: объект строит эталонный инструмент, каждый дефект проверяется
    отдельно, порча печатается через `stat`, а починка обязана оставить байты файла
    нетронутыми — на этом файле «починить права» ценой перезаписи значения означает потерять
    привязки TOTP (второго экземпляра ключа нет, `T-107` не сделан).
    """
    model = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    bodies = [str(step.get("run", "")) for step in model["jobs"]["deploy-check"]["steps"]]
    kek_steps = [body for body in bodies if "deploy/vps/keys_setup.py" in body]
    assert len(kek_steps) == 1, (
        f"проба прав ключа найдена в {len(kek_steps)} местах job'а deploy-check: контракту "
        "нужен один шаг, иначе утверждения читаются не про тот прогон"
    )
    step = kek_steps[0]

    # Положительная половина строится эталонным инструментом, а не chmod'ами подгонки.
    assert 'deploy/vps/keys_setup.py >"$logs/create"' in step, (
        "эталонный набор для пробы ставит не инструмент: значит проверяется форма, удобная "
        "chmod'ам, а не политика инструмента, которым пользуются на площадке"
    )
    assert "TBOT_CONFIRM_PRODUCTION=true" in step, "боевой контюр не подтверждён"
    assert "--contour production" in step, (
        "без боевого контура точные режимы и пара владельца не проверяются: проба зелёная, "
        "а политика площадки не измерена"
    )
    assert "sudo " in step, (
        "проба идёт без root: пара владельца `0:10001` недостижима, а каталог `700 root:root` "
        "дал бы отказ доступа вместо политики"
    )

    # Три дефекта — тремя отдельными токенами; порядок важен, иначе отказ нельзя отнести
    # на конкретное правило.
    for marker, reason in (
        ('chmod 644 "$keys_dir/kek.json"', "мировые биты на файле ключей"),
        ('chmod 755 "$keys_dir"', "каталог ключей вместо 0700"),
        ('chown 0:0 "$keys_dir/kek.json"', "чище чем надо — смонтированный файл не читается"),
    ):
        assert marker in step, f"в пробе нет порчи «{reason}»: {marker}"
    for token in ("KEK_OK", "KEK_MODE", "KEK_OWNER", "KEK_DIR"):
        assert token in step, f"вердикт {token} не сверяется с выводом гейта"
    assert "NO_LINE" in step, (
        "отсутствие строки kek_file в выводе неотличимо от зелёной строки (тот же смысл, "
        "что у COPIES_UNMEASURED в ADR-035)"
    )
    assert "stat -c" in step, "после порчи объекта обязан быть напечатан его замер"

    # Починка: штатным режимом инструмента, и обязанность не трогать байты — проверяемая.
    assert "keys_setup.py --remed" in step, "краснота не снимается штатным режимом починки"
    assert "sha256sum" in step, "починка прав не сверяется с байтами файла ключей"
    assert "digest_before" in step, "замер байт до починки не делается"
    assert "digest_after" in step, (
        "совпадение байт после починки не сравнивается: перезапись значения прошла бы "
        "незамеченной, а с ней потеряны все привязки TOTP"
    )
    assert "exit 1" in step, "красный вердикт пробы обязан красить шаг, а не печататься в журнал"

    # Граница: права меряются гейтом, форма документа — нет, и это обязано быть названо.
    assert "kek_document_shape" in step, (
        "список вне зоны не сверяется: «гейт не разбирает документ ключей» должно быть видно "
        "в протоколе, а не подразумеваться"
    )
    assert (
        '"kek_file" in names' in step
    ), "ничем не защищено, что пункт про права ключа не вернулся в список вне зоны"


def test_adr_и_ранбук_называют_строку_гейта_права_ключа_и_её_границу() -> None:
    """Решение обязано быть читаемым: какие токены, чем чинится, чего строка не измеряет.

    `ADR-033` держит отдельным пунктом честность списка вне зоны, а `ADR-038` — чтобы отложенное
    не изображалось готовым. Тот же контроль применяется здесь: без ADR и без строк в ранбуке
    «`kek.json` проверяется гейтом» прочитают как «проверяется и формат, и копия, и ротация».
    """
    assert ADR_KEK.is_file(), f"нет оформления решения: {ADR_KEK}"
    adr = ADR_KEK.read_text(encoding="utf-8")
    policy = load_script("deploy_policy")
    for token in policy.KEK_VERDICTS:
        assert token in adr, f"в оформлении нет токена {token}: набор неразличим из документов"
    for marker in ("ADR-031", "ADR-005", "keys_setup.py", "не читает", "§8.4"):
        assert marker in adr, f"в оформлении нет ссылки на {marker}"

    runbook = KEK_RUNBOOK.read_text(encoding="utf-8")
    for marker in (
        "kek_file",
        "deploy_check_host.py",
        "deploy_check.py",
        "ADR-041",
        "0700",
        "0640",
        "--remed",
    ):
        assert marker in runbook, f"в ранбуке `{KEK_RUNBOOK.name}` нет упоминания {marker}"
    assert "формат" in runbook, "в ранбуке не названо, что именно гейт НЕ измеряет"
    assert "разбирает" in runbook, (
        "не названо, кто разбирает форму документа ключей: строка гейта меряет "
        "права, а не формат и не копию"
    )


# ─── Реестр контрольных значений против схемы: строка `control_registry` (`ADR-078`) ────────
#
# Повод конкретный и измеренный: между «клон обновлён до головы» и «миграции применены»
# pre-deploy-копия отказывает, потому что `backup.sh` читает реестр контрольных значений новой
# головы против живой базы старой (замер 2026-12-04, окно ревизии `0008`: код `1`,
# `relation "credentials" does not exist`; протокол
# `docs/acceptance/t-108-window-2026-12-04-schema-0008.md §4`). Порядок, который это запрещает,
# записан в `docs/runbook/deploy.md §2` п. 3 словами, а машинного контроля не было: отсутствующую
# строку в чек-листе оператор читал как «пара согласована`. Заказчик завёл контроль уровнем
# `warn` (ответ 2026-12-07, ask `1f659ffe-0968-44bd-8193-b119a51c03b3`, выбор `gate_row`), и этот
# раздел держит ровно то, что делает уровень и предмет строки незаменяемыми по ходу дела.


def _call_ancestors(tree: ast.Module, caller: str, callee: str) -> list[list[str]]:
    """Цепочки типов узлов для каждого вызова `callee` внутри `caller` (пусто = не найдено)."""
    func = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == caller:
            func = node
            break
    assert func is not None, f"нет функции {caller}"
    paths: list[list[str]] = []

    def walk(node: ast.AST, chain: tuple[str, ...]) -> None:
        for child in ast.iter_child_nodes(node):
            child_chain = (*chain, type(child).__name__)
            if (
                isinstance(child, ast.Call)
                and isinstance(child.func, ast.Name)
                and child.func.id == callee
            ):
                paths.append(list(child_chain))
            walk(child, child_chain)

    walk(func, ("FunctionDef",))
    return paths


def _row_severity_arguments(source: str, function: str) -> list[str]:
    """Форма аргумента уровня у строк хозяйского входа: вердикт политики, а не вывод на месте.

    Уровень `warn` — значение заказчика (`ADR-078`). Если бы строка печатала ярус сама,
    перевод в блокирующий не отличался бы от случайной правки в скрипте входа.
    """
    tree = ast.parse(source)
    found: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name != function:
            continue
        for inner in ast.walk(node):
            if not (
                isinstance(inner, ast.Call)
                and getattr(inner.func, "id", getattr(inner.func, "attr", "")) == "CheckResult"
            ):
                continue
            if len(inner.args) < 4:
                continue
            severity = inner.args[3]
            parts: list[str] = []
            for leaf in ast.walk(severity):
                if isinstance(leaf, ast.Attribute):
                    base = leaf.value
                    while isinstance(base, ast.Attribute):
                        base = base.value
                    parts.append(getattr(base, "id", type(base).__name__))
                elif isinstance(leaf, ast.Constant):
                    parts.append(f"литерал:{leaf.value!r}")
            found.append("+".join(sorted(set(parts))) if parts else "пусто")
    return found


def _severity_arguments(policy_source: str, func_name: str) -> list[str]:
    """Как записан уровень у каждого отказа разбора: ссылкой на константу или по месту."""
    tree = ast.parse(policy_source)
    func = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == func_name:
            func = node
            break
    assert func is not None, f"нет функции {func_name}"
    written: list[str] = []
    for node in ast.walk(func):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg == "failure_severity":
                written.append(ast.get_source_segment(policy_source, keyword.value) or "?")
    return written


def test_разбор_цепочки_ревизий_один_и_он_не_у_гейта() -> None:
    """Голову схемы сверяют три места, и читать её обязаны одними руками (`ADR-078`).

    Alembic (job `миграции`, приёмки `T-009`), инструмент окна (`ADR-040`) и новая строка гейта
    отвечают на один вопрос. Если бы строка завела собственный разбор `revision`/`down_revision`,
    расхождение двух разборов не красило бы ничего: «пара согласована» зависело бы от того,
    какой разбор спросили. Тот же смысл, из-за которого `ADR-033` запретил второй каталог
    секретов, а `ADR-035` — третий пересчёт границ ретенции.
    """
    assert "update_window" in LOCAL_MODULES, (
        "политике нужен разбор цепочки из инструмента окна; если его нет в закрытом перечне, "
        "значит у гейта появился второй разбор ревизий"
    )
    trees = _module_tree("deploy_check_host.py")
    assert "update_window.py" in trees, (
        "дерево импортов хозяйского входа не дотянуло до разбора ревизий: строка берёт голову "
        "цепочки неоткуда"
    )

    policy_source = (SCRIPTS / "deploy_policy.py").read_text(encoding="utf-8")
    for needed in (
        "update_window.read_revision_chain",
        "backup_catalog.newest_dump_control",
        "backup_catalog.load_registry",
    ):
        assert (
            needed in policy_source
        ), f"разбор строки не зовёт {needed}: значение берётся не у носителя правила"

    holders = sorted(
        path.name
        for path in SCRIPTS.glob("*.py")
        if "down_revision" in path.read_text(encoding="utf-8")
    )
    assert holders == ["update_window.py"], (
        "разбор пары `revision`/`down_revision` появился вне инструмента окна: "
        f"{holders}. У плана окна и у строки гейта голова читается одним разбором"
    )


def test_уровень_строки_одна_константа_и_она_равна_warn() -> None:
    """Уровень — значение заказчика, и уехать молча он не вправе (`ADR-078`).

    Выбран `warn` (ответ 2026-12-07, ask `1f659ffe-0968-44bd-8193-b119a51c03b3`, выбор
    `gate_row`): расхождение докладывается, окно не красится — строка приезжает в клон раньше,
    чем обкатана на реальных окнах. Перевод в `fatal` — отдельное решение заказчика, оформляемое
    правкой одной константы; поэтому проверка держит и само значение, и то, что в разборе нет
    ни одного уровня по месту.
    """
    policy_source = (SCRIPTS / "deploy_policy.py").read_text(encoding="utf-8")
    written = _severity_arguments(policy_source, "evaluate_control_registry")
    assert len(written) >= 4, (
        f"отказов с уровнем в разборе {len(written)}, а вердиктов пять: ветвь без уровня "
        "неотличима от зелёной строки"
    )
    for value in written:
        assert value == "CONTROL_REGISTRY_SEVERITY", (
            f"у отказа записан уровень по месту ({value}): константа перестаёт быть носителем "
            "решения заказчика, и её правка перестаёт быть оформлением перевода в fatal"
        )

    declared = [
        line.strip()
        for line in policy_source.splitlines()
        if line.strip().startswith("CONTROL_REGISTRY_SEVERITY:")
    ]
    assert declared == [
        "CONTROL_REGISTRY_SEVERITY: Final = WARN"
    ], f"уровень объявлен не ссылкой на ярус политики: {declared}"

    policy = load_script("deploy_policy")
    assert policy.CONTROL_REGISTRY_SEVERITY == policy.WARN, (
        f"уровень строки — {policy.CONTROL_REGISTRY_SEVERITY!r}, ожидался {policy.WARN!r}: "
        "это значение заказчика от 2026-12-07, перевод в fatal оформляется отдельным решением"
    )

    host_source = (SCRIPTS / "deploy_check_host.py").read_text(encoding="utf-8")
    assert "verdict.failure_severity" in host_source, (
        "хозяйский вход заводит свой уровень вместо уровня политики: строку можно перевести "
        "в блокирующую, не трогая носитель правила"
    )

    severities = _row_severity_arguments(host_source, "check_control_registry")
    assert len(severities) == 2, (
        f"у строки {len(severities)} места уровня вместо пары «зелёная строка / отказ»: уровень "
        "нельзя прочитать из вывода, не зная ветви"
    )
    for shape in severities:
        assert shape == "verdict", (
            f"уровень строки задан не вердиктом политики ({shape}): перевод в блокирующий "
            "перестаёт быть правкой одной константы"
        )
    assert "TBOT_CONFIRM_PRODUCTION" in host_source, (
        "боевой контур не подтверждается входом: именно на нём расхождение реестра не должно "
        "красить окно, и именно там строка появляется первым делом"
    )


def test_строка_выводится_всегда_и_флага_пропуска_у_неё_нет() -> None:
    """Ни одного способа промолчать (`ADR-035`, `ADR-036`, `ADR-078`).

    Соблазн завести пропуск именно у этой строки велик: на площадке её красит окно обновления,
    и «не смотреть на реестр» выглядит как починка. Проверка держит три вещи: вызов стоит не
    под условием, флагов пропуска ровно два (`broker`, `telegram` — те же, что у `ADR-035`), и у
    пути есть пара в списке вне зоны, потому что живую базу этот вход не видит.
    """
    host = load_script("deploy_check_host")
    names = [name for name, _reason in host.OUT_OF_SCOPE]
    assert len(names) == len(set(names)), "в списке вне зоны повтор имён"
    assert "control_registry_live_schema" in names, (
        "граница новой строки не названа вне зоны видимости: зелёный чек-лист входа читается "
        "как «реестр сверен с живой базой»"
    )
    reason = dict(host.OUT_OF_SCOPE)["control_registry_live_schema"]
    for marker in ("control_registry", "backup.sh", "миграции", "драйвера", "ADR-078"):
        assert marker in reason, f"в причине «вне зоны» нет ссылки на {marker}"

    host_source = (SCRIPTS / "deploy_check_host.py").read_text(encoding="utf-8")
    tree = ast.parse(host_source)
    chains = _call_ancestors(tree, "collect_checks", "check_control_registry")
    assert chains, "вход не вызывает разбор строки control_registry"
    for chain in chains:
        assert "If" not in chain, (
            f"вызов строки стоит под условием ({' > '.join(chain)}): строка исчезает из вывода, "
            "а это неотличимо от «проверено и хорошо»"
        )

    skipped = set(re.findall(r"arguments\.skip_([a-z_]+)", host_source))
    assert skipped == {
        "broker",
        "telegram",
    }, f"у новой строки появился флаг пропуска: {skipped}"
    for flag in ("--skip-registry", "--skip-control", "--control-registry"):
        assert flag not in host_source, f"в разбор вошёл флаг пропуска {flag}"

    for needed in (
        "default=deploy_policy.CONTROL_REGISTRY_FILE",
        "default=deploy_policy.CONTROL_MIGRATIONS_DIR",
    ):
        assert needed in host_source, (
            f"значение по умолчанию аргумента не берётся из политики ({needed}): путь, "
            "повторённый в скрипте, разойдётся с положением клона"
        )


def test_реестр_ревизии_и_вердикты_живут_у_носителей_правил() -> None:
    """Предмет строки — три существующих носителя, а не четвёртая копия (`ADR-029`, `ADR-078`).

    Реестр контрольных значений, файлы ревизий и манифест копии уже имеют владельцев; строка
    только сравнивает их значения. Отсюда требования: пути выводятся из корня клона (на площадке
    клон в `/opt/tbot`, вписанный абсолютный путь разошёлся бы при переносе и строка докладывала
    бы про чужой реестр), поле головы схемы — существующее имя реестра (`alembic_head`,
    `hard`-страховка), а вердиктов ровно пять и каждый назван.
    """
    policy = load_script("deploy_policy")
    policy_source = (SCRIPTS / "deploy_policy.py").read_text(encoding="utf-8")

    clone_root = [
        line.strip()
        for line in policy_source.splitlines()
        if line.strip().startswith("CLONE_ROOT:")
    ]
    assert clone_root == ["CLONE_ROOT: Final = Path(__file__).resolve().parents[1]"], (
        f"корень клона объявлен не из положения скрипта: {clone_root}. На площадке клон лежит "
        "в `/opt/tbot` — абсолютный путь, вписанный руками, разойдётся с ним молча"
    )
    for name in ("CONTROL_REGISTRY_FILE", "CONTROL_MIGRATIONS_DIR"):
        line = [
            line.strip()
            for line in policy_source.splitlines()
            if line.strip().startswith(f"{name}:")
        ]
        assert len(line) == 1, f"{name} объявлен не одной строкой: {line}"
        assert "CLONE_ROOT" in line[0], f"{name} не выводится из CLONE_ROOT: {line}"
    assert policy.CONTROL_REGISTRY_FILE == REGISTRY_FILE, (
        f"реестр контрольных значений читается не оттуда, откуда его читает `backup.sh`: "
        f"{policy.CONTROL_REGISTRY_FILE}"
    )
    assert (
        policy.CONTROL_REGISTRY_FILE.is_file()
    ), f"реестра контрольных значений нет по пути политики: {policy.CONTROL_REGISTRY_FILE}"
    assert policy.CONTROL_MIGRATIONS_DIR == MIGRATIONS_DIR, (
        f"файлы ревизий читаются не в том каталоге, что у репозитория: "
        f"{policy.CONTROL_MIGRATIONS_DIR}"
    )
    assert (
        policy.CONTROL_MIGRATIONS_DIR.is_dir()
    ), f"каталога ревизий нет по пути политики: {policy.CONTROL_MIGRATIONS_DIR}"

    verdicts = tuple(policy.CONTROL_REGISTRY_VERDICTS)
    assert len(verdicts) == 5, f"набор вердиктов строки не замкнут пятью: {verdicts}"
    assert len(set(verdicts)) == 5, f"в наборе вердиктов повтор: {verdicts}"
    for token in verdicts:
        assert token in policy_source, f"вердикт {token} не назван в политике"
    boundary = [
        line.strip()
        for line in policy_source.splitlines()
        if line.strip().startswith("CONTROL_REGISTRY_BOUNDARY:")
    ]
    assert boundary == [
        "CONTROL_REGISTRY_BOUNDARY: Final = ("
    ], f"граница строки объявлена не сборкой строк: {boundary}"
    assert "живую схему" in policy.CONTROL_REGISTRY_BOUNDARY, (
        "граница не называет, что живую схему этот вход не видит: её зелёная строка читается "
        "как сверка с живой базой"
    )
    func = policy_source.split("def evaluate_control_registry(", 1)[1].split(
        "def evaluate_perimeter_cert", 1
    )[0]
    assert (
        func.count("CONTROL_REGISTRY_BOUNDARY") >= 5
    ), "граница вставлена не во все исходы: у части вердиктов она молчит"

    # Поле головы схемы — существующее имя реестра, а не новое: `backup.sh` пишет `alembic_head`
    # как `hard`-страховку структуры, и второго имени у этой величины быть не может (`ADR-029`).
    catalog = load_script("backup_catalog")
    names = {query.name for query in catalog.load_registry(REGISTRY_FILE)}
    assert catalog.CONTROL_HEAD_KEY == "alembic_head", (
        f"поле головы схемы названо новым именем ({catalog.CONTROL_HEAD_KEY}): у величины уже "
        "есть имя в реестре контрольных запросов"
    )
    assert catalog.CONTROL_HEAD_KEY in names, (
        "реестр контрольных значений не содержит поля головы схемы: строка сравнивала бы "
        "то, чего копия не измеряет"
    )


def test_ci_репетирует_каждый_вердикт_строки_её_уровень_и_неизменность_окна() -> None:
    """Краснота отрепетирована, а не заявлена; уровень не меняет блокирующий набор (`ADR-078`).

    Без шага подмен строка переехала бы в `fatal` молча: на CI она зелёная, а краснота пришла бы
    в окно обновления без предупреждения. Отдельно держится сравнение блокирующего набора и кода
    прогона: замечание обязано оставаться замечанием. И держится восстановлением манифеста
    копии в `finally` — испорченный эталонный носитель обманул бы соседние шаги (`ADR-029` п. 35:
    неполный доклад хуже отказа).
    """
    model = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    bodies = [str(step.get("run", "")) for step in model["jobs"]["deploy-check"]["steps"]]
    steps = [body for body in bodies if "PYREG" in body]
    assert len(steps) == 1, (
        f"шаг репетиций вердиктов строки control_registry найден в {len(steps)} местах job'а "
        "deploy-check: контракту нужен один шаг, иначе утверждения читаются не про тот прогон"
    )
    step = steps[0]
    policy = load_script("deploy_policy")
    for token in policy.CONTROL_REGISTRY_VERDICTS:
        assert token in step, f"вердикт {token} не репетируется и не сверяется с выводом гейта"
    for marker in (
        '!= "warn"',
        "base_blocking",
        "finally",
        '"sudo",',
        '"--contour",',
        '"--skip-broker",',
    ):
        assert marker in step, (
            f"в репетициях нет {marker}: уровень строки, сравнение блокирующего набора, "
            "восстановление манифеста копии или запуск под `sudo` остаются незащищёнными"
        )
    assert (
        "previous_revision" in step
    ), "отстающая схема копии не задана отдельной подменой: её не отличить от чужой головы"
    assert '"9999"' in step, (
        "чужая голова копии не задана отдельной подменой: два разных расхождения свалились "
        "бы в один вердикт"
    )

    joined = "\n".join(bodies)
    assert "CONTROL_HEAD_KEY" in joined, (
        "эталонный носитель не несёт голову схемы в манифестах копий: на CI строка не измерялась, "
        "а её зелёный вердикт ничего не стоит"
    )
    assert policy.REGISTRY_MATCHED in joined, (
        "эталонный прогон не требует зелёного REGISTRY_MATCHED: краснота четырёх подмен "
        "неотличима от вечной красноты строки"
    )
    assert (
        "control_registry_live_schema" in joined
    ), "список вне зоны прогона не сверяется с новой границей: позиция исчезает молча"
    assert (
        "exit 1" in step or "SystemExit(1)" in step
    ), "красный вердикт репетиции обязан красить шаг, а не печататься в журнал"


def test_adr_ранбук_и_agents_называют_строку_её_уровень_её_ask_и_её_границу() -> None:
    """Оформление держит то, что уровень и предмет — решения человека, а не вывод из удобства.

    Тот же контроль, что у `ADR-041` (`kek_file`) и у `ADR-038` (отложенное не должно
    изображать готовность): без ADR с ask-идентификатором и без строк в ранбуке «реестр
    сверяется гейтом» прочитают как «сверяется с живой базой», а `warn` — как временную уступку,
    которую можно снять на месте. Правка закрытого перечня контрольных значений — правка политики
    приёмки дампа (`TZ` §15.5), и это обязано быть названо в оформлении.
    """
    assert ADR_REGISTRY.is_file(), f"нет оформления решения: {ADR_REGISTRY}"
    adr = ADR_REGISTRY.read_text(encoding="utf-8")
    policy = load_script("deploy_policy")
    for token in policy.CONTROL_REGISTRY_VERDICTS:
        assert token in adr, f"в оформлении нет токена {token}: набор неразличим из документов"
    for marker in (
        "1f659ffe-0968-44bd-8193-b119a51c03b3",
        "gate_row",
        "warn",
        "fatal",
        "ADR-029",
        "ADR-033",
        "ADR-035",
        "ADR-040",
        "ADR-022",
        "ADR-051",
        "ADR-077",
        "живую схему",
        "2026-12-04",
        "relation",
        "tasks/todo.md",
    ):
        assert marker in adr, f"в оформлении нет ссылки на {marker}"

    runbook = REGISTRY_RUNBOOK.read_text(encoding="utf-8")
    for marker in ("control_registry", "ADR-078", "warn", "relation", "не отменяет"):
        assert marker in runbook, f"в ранбуке `{REGISTRY_RUNBOOK.name}` нет упоминания {marker}"

    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    for marker in ("control_registry", "ADR-078", "warn"):
        assert marker in agents, f"в AGENTS.md нет строки про {marker}"
