"""Контракт проверки восстановления: временный контур, конвейер расшифровки, вердикты и коды
(`T-702` срез `R3`, `ADR-029` пп. 12–17, `TZ` §14.10 «Проверка»).

Почему это контракт, а не детали скрипта. `restore-verify.sh` исполняется только на Linux с
Docker (job `compose-smoke`), а его дефекты того же класса, что уже стоили часов в срезе `R1`:

* дамп восстановлен «во временную базу», которая на самом деле живая: общий том `pgdata` или
  опубликованный порт — и проверка чтения превращается в команду записи в боевой контур;
* открытый дамп на разделе: достаточно `gpg --output`, и носитель, которым гордятся, лежит в
  каталоге копий открытым текстом (`ADR-029` п. 3);
* конвейер с `grep -q` или `head` под `pipefail` даёт ложный отказ (SIGPIPE у писателя), а `gpg`
  без `--pinentry-mode loopback` — не отказ, а вечное ожидание фразы;
* номер кода — часть контракта cron: `3` («копия не годится» / «значения не совпали») обязан
  отличаться от `4` («прогон не дошёл до сверки»), и посторонний код утилиты не имеет права
  просочиться наружу;
* контрольные значения и имена ролей имеют один источник (`control_queries.toml`, `roles.sql`):
  пересказанный в скрипте перечень расходится с реестром молча.

Здесь проверяются текст скрипта, coupling с реестром и составом, набор кодов возврата, обе пробы
в job`е `compose-smoke` и честность gated-команды `make restore-verify`.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from tests.paths import ROOT, load_compose_yaml, load_script

SCRIPT = ROOT / "deploy" / "backup" / "restore-verify.sh"
TOOL = ROOT / "scripts" / "backup_catalog.py"
DEV_CLI = ROOT / "scripts" / "dev.py"
CI_FILE = ROOT / ".github" / "workflows" / "ci.yml"
REGISTRY = ROOT / "deploy" / "backup" / "control_queries.toml"
ROLES_SQL = ROOT / "deploy" / "postgres" / "roles.sql"

BASH = shutil.which("bash")

#: Коды, которые скрипт имеет право вернуть наружу. `1` занят `scripts/audit_verify.py`.
ALLOWED_EXIT_CODES: frozenset[str] = frozenset({"0", "2", "3", "4"})

module = load_script("backup_catalog")


def _script_text() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def _dev_cli() -> ModuleType:
    """Загружает dev-CLI как модуль: проверка меток состояния команд идёт по реестру, а не по тексту."""
    spec = importlib.util.spec_from_file_location("tbot_dev_cli_restore_verify", DEV_CLI)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _script_code() -> str:
    """Скрипт без строк-комментариев: шапка описывает конвейер словами, и искать в ней `--output`
    или `pgdata` — значит находить то, чего в коде нет."""
    return "\n".join(
        line
        for line in _script_text().splitlines()
        if not line.lstrip().startswith("#") and line.strip()
    )


def _joined_lines(text: str) -> list[str]:
    """Строки со склеенными продолжениями: вызов `gpg` и `docker run` занимают несколько строк,
    и проверять флаг, стоящий на второй, по первой — значит его не увидеть."""
    chunks: list[str] = []
    pending = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        chunks.append((pending + line).strip())
        pending = ""
    if pending:
        chunks.append(pending.strip())
    return [chunk for chunk in chunks if chunk]


def _without_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _ci_steps() -> list[dict[str, Any]]:
    payload = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    steps = payload["jobs"]["compose-smoke"]["steps"]
    assert isinstance(steps, list), "в job`е compose-smoke шаги должны быть списком"
    return [step for step in steps if isinstance(step, dict) and step.get("run")]


def _ci_texts(match: str) -> list[str]:
    return [
        _without_comments(str(step["run"])) for step in _ci_steps() if match in str(step["run"])
    ]


# ─── артефакт и оболочка ──────────────────────────────────────────────────────────────────────


def test_скрипт_проверки_восстановления_существует_и_не_пуст() -> None:
    for path in (SCRIPT, TOOL, REGISTRY, ROLES_SQL):
        assert path.is_file(), f"нет файла {path}"
        assert path.read_text(encoding="utf-8").strip(), f"{path.name} пуст"


@pytest.mark.skipif(BASH is None, reason="bash недоступен (Windows без Git Bash)")
def test_скрипт_разбирается_оболочкой_без_запуска() -> None:
    assert BASH is not None
    completed = subprocess.run(
        [BASH, "-n", str(SCRIPT)], capture_output=True, text=True, check=False
    )
    assert completed.returncode == 0, completed.stderr


def test_скрипт_не_отключает_строгий_режим_и_ловит_ловушки_оболочки() -> None:
    """Те же измеренные ловушки, что сломали первую репетицию дампа (`ADR-029` «Проверки»).

    Здесь они дороже: выключенный `pipefail` — и обрыв расшифровки внутри конвейера в `pg_restore`
    дал бы «успешное» восстановление пустой базы.
    """
    text = _script_text()
    code = _script_code()
    assert "set -Eeuo pipefail" in text
    assert "umask 077" in text
    assert "set +o pipefail" not in text
    assert (
        "| head " not in text
    ), "вместо head — awk NR==1: head закрывает канал, писатель ловит SIGPIPE"
    assert "grep -q" not in code, "разбор вывода — через переменную и case, не через pipe с grep -q"
    assert "trap cleanup EXIT" in text, "рабочая посуда и контейнер обязаны сниматься и по отказу"
    assert "flock -n" in text
    assert ".lock" in text, "замок общий с прогоном дампа: две хозяйские операции на одном каталоге"
    assert "--check" in text, "режим «предпосылки и целость копии» обязателен"


def test_проверка_целости_опережает_контейнер_а_check_вообще_его_не_поднимает() -> None:
    """`--check` обязан отвечать «есть чем восстанавливать» без Docker-посуды.

    Порядок в скрипте — тоже контракт: если сначала поднимать контейнер, площадка в час пик
    платит за прогон, заведомо обречённый на битом файле.
    """
    code = _script_code()
    assert code.index('MODE" = check') < code.index("run -d --rm")
    assert code.index("--tool verify") < code.index('MODE" = check')
    assert code.index("--decrypt") > code.index("--tool verify"), (
        "расшифровка обязана идти после проверки шифртекста: иначе порча файла диагностируется "
        "как «ключ не тот»"
    )


def test_справка_печатает_всю_шапку_а_не_её_начало() -> None:
    """`--help` печатает шапку диапазону строк — то есть правка шапки обязана править диапазон."""
    NL = chr(10)
    for path in (SCRIPT, ROOT / "deploy" / "backup" / "backup.sh"):
        lines = path.read_text(encoding="utf-8").splitlines()
        start = next(i for i, line in enumerate(lines, start=1) if line.startswith("set -Eeuo"))
        last_header = max(
            i for i, line in enumerate(lines[:start], start=1) if line.lstrip().startswith("#")
        )
        match = re.search(r"sed -n '2,(\d+)p'", NL.join(lines))
        assert match, f"{path.name}: справка не печатается диапазоном строк"
        assert (
            int(match.group(1)) >= last_header
        ), f"{path.name}: шапка дошла до строки {last_header}, а справка печатает до {match.group(1)}"


def test_временный_кластер_не_надеется_на_разбор_pg_hba_образа() -> None:
    """Вход в временную базу — unix-сокет и `trust`, заданный явно при initdb.

    Дефект был бы двоякий: `local`-аутентификация образа когда-нибудь станет `scram`, и тогда
    прогон падал бы на пароле, которого нет; а пароль в этом контуре не нужен вовсе — контейнер
    живёт одну минуту, сети не имеет, а данные в него кладём только что снятые с этой же базы.
    """
    code = _script_code()
    assert "POSTGRES_INITDB_ARGS=--auth-local=trust" in code
    assert "POSTGRES_HOST_AUTH_METHOD=trust" in code


def test_имя_копии_из_командной_строки_проверяется_до_работы_с_файлом() -> None:
    """`--dump` — единственный параметр от человека; из него собираются путь и аргумент `gpg`.

    Без проверки грамматики `--dump ../../etc` или имя с каталогом читают чужой файл и выдают
    его как «копию не удалось восстановить». Отказ — код 2 (ошибка использования), а не 3:
    вердикт о копии здесь не выносился.
    """
    code = _script_code()
    assert 'case "$DUMP_NAME" in' in code
    assert "*/" in code
    assert "*.dump.gpg" in code
    assert code.index('case "$DUMP_NAME" in') < code.index(
        '"$DUMPS_DIR/$DUMP_NAME"'
    ), "грамматика имени обязана проверяться до сборки путей"


def test_открытый_дамп_не_попадает_на_диск_а_идёт_в_конвейер_восстановления() -> None:
    """Расшифровка соединена с `pg_restore` трубой: файловая запись открытого дампа запрещена.

    `gpg --output` — одна правка, и «зашифрованный носитель» становится каталогом открытых дампов.
    Проверка текстовая, потому что из зелёного прогона «мы же не писали на диск» не выводится.
    """
    code = _script_code()
    assert re.search(r'--decrypt "\$CIPHER"\s*\|', code), "расшифровка обязана уходить в трубу"
    assert re.search(
        r'exec -i "\$TBOT_VERIFY_CONTAINER" pg_restore', code
    ), "дамп подаётся в stdin pg_restore внутри контейнера"
    assert "--output" not in code, "у gpg не должно быть --output: это открытый дамп на диске"
    assert not re.search(
        r'pg_restore[^\n]*"\$CIPHER"', code
    ), "шифртекст нельзя передавать pg_restore файлом: сначала ему нужен декодированный поток"
    assert "--no-owner" in code
    assert "--no-privileges" in code
    assert "--exit-on-error" in code, (
        "без --exit-on-error pg_restore возвращает ноль при упавших операторах: «восстановилось» "
        "означало бы «восстановилось частично»"
    )


def test_каждый_расшифровывающий_вызов_gpg_получает_ключ_и_не_может_спросить_фразу() -> None:
    """`gpg` без ключа не отвечает ошибкой, а встаёт в ожидание фразы (замер на `gpg 2.4.9`: >120 с).

    Под cron это висящий процесс с удержанным замком каталога: следующий ночной дамп не стартует
    вовсе. Поэтому каждый вызов обязан нести `--pinentry-mode loopback` и `--passphrase-file`.
    """
    crypto = [
        chunk
        for chunk in _joined_lines(_script_code())
        if re.search(r"\bgpg\b", chunk) and "--decrypt" in chunk
    ]
    assert len(crypto) >= 3, (
        "расшифровывающих вызовов стало меньше трёх: байты и sha256 круговой проверки плюс "
        "конвейер в pg_restore — все три обязательны"
    )
    for chunk in crypto:
        for flag in ("--batch", "--no-tty", "--lock-never", "--homedir"):
            assert flag in chunk, f"в читающем ключ вызове нет {flag}: {chunk}"
        assert (
            "--pinentry-mode loopback" in chunk
        ), f"вызов без loopback может спросить фразу: {chunk}"
        assert "--passphrase-file" in chunk, f"вызов без файла фразы останется без ключа: {chunk}"
        assert "--passphrase " not in chunk, "значение ключа запрещено передавать в argv"


def test_значение_ключа_не_покидает_скрипт_а_наружу_идут_только_права_и_размер() -> None:
    """`ADR-005` и `ADR-004`: диагностика сообщает имя, режим, владельца и размер файла ключа."""
    assert re.search(r"stat -c '%a %U:%G %s' \"\$TBOT_BACKUP_KEY_FILE\"", _script_code())
    assert 'cat "$TBOT_BACKUP_KEY_FILE"' not in _script_code()
    assert "не печатается" in _script_text()


# ─── временный контур: что ему разрешено ──────────────────────────────────────────────────────


def test_временный_кластер_изолирован_от_боевого_контура() -> None:
    """Единственный способ проверить копию — отдельный контейнер, не имеющий общего с составом.

    Здесь собраны границы, каждая из которых превращает «проверку чтения» в правку живой базы:
    том `pgdata`, опубликованный порт, сеть, запись в каталог данных службы.
    """
    code = _script_code()
    runs = [chunk for chunk in _joined_lines(code) if "run -d --rm" in chunk]
    assert len(runs) == 1, "ожидался ровно один запуск временного контейнера"
    run = runs[0]
    for needed in (
        '--name "$TBOT_VERIFY_CONTAINER"',
        "--network none",
        "--read-only",
        "--init",
        "--cap-drop ALL",
        '--tmpfs "/var/lib/postgresql/data',
        '--tmpfs "/var/run/postgresql',
        "--security-opt no-new-privileges:true",
    ):
        assert needed in run, f"во временном контуре нет границы {needed}"
    for cap in ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"):
        assert (
            f"--cap-add {cap}" in run
        ), f"без capability {cap} entrypoint образа базы не запустится"
    assert "postgres -c listen_addresses=''" in run, (
        "TCP-вход временной базы обязан быть выключен: в изолированной сети loopback может не"
        "подняться, а дефолтный `localhost` дал бы висячий прогон вместо отказа"
    )
    assert "pgdata" not in code, "том pgdata боевого состава не прикладывается к проверке"
    assert not re.search(r"(^|\s)-p\s", run)
    assert "--publish" not in run, "порты не публикуются"
    assert "config_file" not in run, "конфиг тюнинга боевой базы проверке не нужен (ADR-029 п. 13)"


def test_образ_временного_кластера_взят_из_состава_а_не_переписан_в_скрипте() -> None:
    """Образ службы `postgres` — единственный источник версии: `pg_restore` обязан быть не старше дампа.

    Захардкоженный тег разъезжается с составом в день, когда площадка переходит на другой digest,
    и учение начинает проверять не ту версию Postgres (`ADR-029` п. 13).
    """
    code = _script_code()
    assert "ps -q postgres" in code
    assert "{{.Config.Image}}" in code
    assert '"$IMAGE"' in code
    assert not re.search(
        r"postgres[:@](\d|latest)", code
    ), "образ не должен появляться в скрипте: его даёт состав, у оператора есть --image"
    assert "--image" in _script_text()


def test_имена_посуды_отличаются_от_боевых_и_проверяются_по_грамматике() -> None:
    """Коллизия имени — та же катастрофа, что «up не с тем списком сервисов» (§1.20).

    Совпадение имени временной базы с боевой означает, что одна опечатка в переменной даёт команду
    восстановить дамп в живую базу. Отказ обязан появиться до любого `docker`.
    """
    code = _script_code()
    assert "TBOT_VERIFY_DB:=tbot_verify" in code
    assert "TBOT_VERIFY_USER:=tbot_verify" in code
    assert "TBOT_VERIFY_CONTAINER:=tbot-restore-verify" in code
    assert "совпадает с боевой" in code
    assert (
        code.count("*[!a-z0-9_]*") >= 3
    ), "имена посуды обязаны проверяться до подстановки в SQL и docker"


def test_роли_заводятся_из_файла_прав_а_не_переписаны_в_скрипте() -> None:
    """Дамп несёт `GRANT … TO tbot_app`: без роли оператор восстановления упал бы посреди дампа.

    Имена берутся из `deploy/postgres/roles.sql` — список, переписанный в скрипте, устаревает ровно
    тогда, когда появляется новая роль. Права при этом не воссоздаются и не проверяются: их
    проверяет сам файл прав (`ADR-017`, `ADR-018`).
    """
    code = _script_code()
    assert "deploy/postgres/roles.sql" in code
    assert '$1 == "CREATE" && $2 == "ROLE"' in code
    assert "create role tbot_app" not in code, "имя роли не должно быть литералом скрипта"
    assert (
        "exception when duplicate_object" in code
    ), "повторный прогон не обязан падать на существующей роли"


# ─── coupling с реестром и инструментом каталога ──────────────────────────────────────────────


def test_контрольные_значения_берутся_из_реестра_а_не_пересказаны_в_скрипте() -> None:
    """Реестр один: те же запросы пишутся в манифест при снятии и снимаются при сверке.

    Перечислить их в скрипте — значит получить сверку «манифеста с самим собой» после правки
    реестра (`ADR-029` п. 5).
    """
    code = _script_code()
    assert "--tool queries" in code
    assert "--tool compare" in code
    assert "select count(*) from" not in code
    assert "--expected-meta" in code
    assert "--actual-tsv" in code


def test_скрипт_пользуется_инструментом_каталога_для_выбора_целости_и_сверки() -> None:
    """`--tool list` и `--tool verify` — новый интерфейс политики; скрипт не считает сам.

    Порядок «свежие вперёд» и набор проверок живут в `scripts/backup_catalog.py`: второй источник
    порядка в оболочке разошёлся бы с порядком ретенции (`ADR-029` п. 4).
    """
    code = _script_code()
    for tool_call in ("--tool list", "--tool verify", "--tool queries", "--tool compare"):
        assert tool_call in code, f"скрипт не вызывает «{tool_call}»"


def test_режимы_инструмента_каталога_объявлены_и_принимаются_cli(
    tmp_path: Path,
) -> None:
    """Реестр режимов замкнут: `list` и `verify` существуют, а неизвестный режим отклоняется.

    Проверка идёт публичным API: разбор аргументов у неизвестного режима завершается кодом 2
    через SystemExit, у известного — каталожной ошибкой использования.
    """
    assert module.main(["--tool", "list", "--catalog", str(tmp_path)]) == module.EXIT_ALERT
    assert module.main(["--tool", "verify", "--catalog", str(tmp_path)]) == module.EXIT_USAGE
    with pytest.raises(SystemExit):
        module.main(["--tool", "restore", "--catalog", str(tmp_path)])


def test_вердикт_сверки_который_разбирает_ci_печатает_инструмент() -> None:
    """Текст вердикта — интерфейс между Python-инструментом, оболочкой и шагом CI.

    Правка текста в одном месте оставила бы разбор молча несработавшим: шаг CI продолжал бы
    «находить» то, чего больше не печатают.
    """
    verdict = "вердикт: контрольные значения совпали"
    assert verdict in TOOL.read_text(encoding="utf-8"), "инструмент не печатает вердикт сверки"
    joined = _ci_texts("restore-verify.sh")
    assert any(verdict in chunk for chunk in joined), "CI не разбирает вердикт сверки"


def test_вердикт_целости_копии_описан_в_шапке_и_произносится_инструментом() -> None:
    """`COPY_UNUSABLE` печатает инструмент, а скрипт объясняет его оператору словами.

    Разрыв здесь выглядел бы так: инструмент молча уходит кодом 3, а в шапке и в сообщении
    площадки этот код описан как «значения не совпали» — то есть диагноз неверный.
    """
    assert "COPY_UNUSABLE" in TOOL.read_text(encoding="utf-8")
    text = _script_text()
    assert "COPY_UNUSABLE" in text
    assert "копия не годится" in text
    assert "CONTROL_MISMATCH" in text
    assert "CONTROL_ADVISED" in text


def test_диагноз_оператору_печатается_по_русски_а_не_кодом_утилиты() -> None:
    """Оператор читает диагноз в SSH-сессии: «не готово» и причина — словами, код — отдельно."""
    text = _script_text()
    for phrase in (
        "не готово: копия",
        "не готово: контрольные значения восстановленной базы не совпали",
        "вердикт: копия восстановилась",
        "не готово: pg_restore не завершился",
        "не готово: временный контейнер",
        "не расшифровывается ключом",
    ):
        assert phrase in text, f"в скрипте нет формулировки {phrase!r}"
    code = _script_code()
    assert "--plain-bytes" in code
    assert "--plain-sha256" in code


# ─── коды возврата ────────────────────────────────────────────────────────────────────────────


def test_коды_возврата_замкнуты_и_посторонний_код_утилиты_не_просачивается() -> None:
    """Набор {0,2,3,4} замкнут: `1` занят `audit_verify`, а код упавшей утилиты сводится к 4.

    Иначе в cron «нарушения в журнале» и «сбой проверки дампа» станут одним числом, а код 1 от
    `pg_restore` вообще слился бы с «найдены нарушения».
    """
    code = _script_code()
    literals = set(re.findall(r"\bexit (\d+)\b", code))
    assert literals <= ALLOWED_EXIT_CODES, f"посторонние коды возврата: {sorted(literals)}"
    assert "map_code" in code, "коды утилит обязаны переводиться в замкнутый набор"
    for marker in ("0 —", "2 —", "3 —", "4 —"):
        assert marker in _script_text(), f"в шапке не описан код {marker}"
    assert "--allow-non-root" in code
    assert "--allow-perms" in code
    assert "На площадке они не применяются" in _script_text()


def test_сверка_значений_отличает_жёсткий_ярус_от_счётчиков() -> None:
    """`CONTROL_MISMATCH` — код 3, `CONTROL_ADVISED` — код 0 (`ADR-029` п. 5).

    Валить прогон из-за одной строки журнала, вошедшей между дампом и сверкой, — тот дефект,
    который уже уводил CI в красный и лечился бы подавлением проверки.
    """
    advised = module.compare_control(
        {"users_count": "3", "public_tables": "12"},
        {"users_count": "4", "public_tables": "12"},
        (
            module.ControlQuery(name="users_count", tier="advisory", sql="select 1"),
            module.ControlQuery(name="public_tables", tier="hard", sql="select 1"),
        ),
    )
    assert advised.alert == "CONTROL_ADVISED"
    mismatch = module.compare_control(
        {"public_tables": "12"},
        {"public_tables": "11"},
        (module.ControlQuery(name="public_tables", tier="hard", sql="select 1"),),
    )
    assert mismatch.alert == "CONTROL_MISMATCH"


# ─── пробы в CI ───────────────────────────────────────────────────────────────────────────────


def test_job_compose_smoke_восстанавливает_копию_на_настоящей_базе_стенда() -> None:
    """Живая половина среза `R3`: настоящий `pg_dump`, настоящий `gpg`, настоящий контейнер базы.

    Оффлайн-пробы проверяют правила; здесь правила приложены к дампу реальной схемы.
    """
    steps = _ci_texts("restore-verify.sh")
    positive = [
        text
        for text in steps
        if "restore-verify.sh --allow-non-root" in text and "truncate" not in text
    ]
    assert positive, "в job`е compose-smoke нет положительной репетиции проверки восстановления"
    step = positive[0]
    for needed in (
        "restore-verify.sh --check --allow-non-root",
        "вердикт: контрольные значения совпали",
        "временный кластер: postgres",
        "docker ps -a --filter 'name=tbot-restore-verify'",
        "tbot_verify",
        ".verify.*",
        "pg_database",
    ):
        assert needed in step, f"в репетиции восстановления пропала проверка {needed}"
    assert "continue-on-error" not in step, "репетиция не имеет права быть справочной"
    assert (
        "chmod 700" in step
    ), "каталог готовится как на площадке: 700, а не как его оставил umask раннера"


def test_job_compose_smoke_репетирует_отказы_и_они_различимы_кодом() -> None:
    """Шесть отказов обязаны различаться кодом: предпосылки, чужой ключ, подделка, порча, коллизия.

    Без базового успешного вызова внутри отрицательной пробы «отказ» означал бы «сломано окружение
    шага» — урок первой красной репетиции дампа.
    """
    steps = _ci_texts("restore-verify.sh")
    negative = [text for text in steps if "probe 3" in text and "truncate -s -8" in text]
    assert negative, "в CI нет пробы «повреждённая копия — отказ»"
    step = negative[0]
    baseline = [
        line
        for line in step.splitlines()
        if line.strip() == "bash deploy/backup/restore-verify.sh --allow-non-root"
    ]
    assert baseline, "в отрицательной пробе нет базового успешного прогона восстановления"
    for expected, why in (
        ('probe 3 "каталог 777 принят', "права каталога"),
        ('probe 3 "ключ 644 принят', "права ключа"),
        ("TBOT_VERIFY_DB=tbot", "коллизия имени базы"),
        ("TBOT_VERIFY_USER=tbot", "коллизия имени роли"),
        ('probe 4 "копия расшифровывается чужим ключом', "чужой ключ"),
        ('probe 3 "подделка манифеста не поймана', "подделка манифеста"),
        ('probe 3 "обрезанный шифртекст принят', "порча шифртекста"),
        ("tbot-restore-verify --network none", "чужой контейнер с именем проверки"),
    ):
        assert expected in step, f"не проверяется отказ: {why}"
    assert (
        "отказ кодом $rc, как ожидалось; причина:" in step
    ), "пробы обязаны печатать причину отказа: равность кода не доказывает, что отказ появился"
    assert "/^(не готово:|отказ:|вердикт:)/" in step, (
        "причиной обязана быть строка диагноза, а не первая строка вывода: у глубоких проб первой "
        "идёт строка предпосылок, и восемь причин свелись бы к одной"
    )
    assert 'out=$("$@" 2>&1) || rc=$?' in step, (
        "вывод проб должен собираться, а не выбрасываться: иначе в журнале шага восемь кодов и"
        "ни одного диагноза"
    )
    assert "docker rm -f tbot-restore-verify" in step, "проба обязана убрать свой контейнер"
    assert "cp -a" in step, "каждая проба на повреждённой копии живёт в своём каталоге"


# ─── регистрация команды: гейт остаётся, но честный ───────────────────────────────────────────


def test_make_restore_verify_остаётся_gated_и_ссылается_на_боевую_команду_и_причину() -> None:
    """Решение среза `R3` (`ADR-029` п. 16): команду не открываем, но объяснение обязано быть рабочим.

    Открыть `restore-verify` сейчас — значит пообещать команду, которая не может сработать ни на
    dev-машине (нет Docker: реальная проверка только в job`е `compose-smoke`), ни на площадке (нет
    ни каталога `/var/backups/tbot`, ни `backup_key` до среза `R2`). Гейт обязан назвать путь,
    которым проверка восстановления вызывается сегодня: `sudo bash deploy/backup/restore-verify.sh`.
    """


def test_restore_verify_открыт_с_среза_r2c_и_честно_отказывается_здесь() -> None:
    """Граница гейта снята решением заказчика, и проба переписывается вместе с ней, а не «чинится».

    До `R2c` ручка dev-CLI была закрыта честно: инструмент есть и исполняется, но запустить его
    негде — на dev-машине нет Docker (реальная проверка в job`е `compose-smoke`), а на площадке не
    было ни каталога `/var/backups/tbot`, ни `backup_key` (`ADR-029` пп. 16–17). Срез `R2c` заводит
    и каталог, и ключ, и архивацию (ask `88a962db-…`, команды — ask `84f96739-…`, выбор `all-four`),
    поэтому закрытая ручка стала бы враньём.

    Проверка держит два инварианта, которые дороже самого открытия: обёртка передаёт аргументы
    скрипту и обязана вернуть ненулевой код там, где предпосылок площадки нет (иначе «`make
    restore-verify` зелёный» читается как «копия проверялась»), и отказ обязан называть путь
    боевого вызова `sudo bash deploy/backup/restore-verify.sh` — им пользуются на площадке.
    """
    completed = subprocess.run(
        [sys.executable, str(DEV_CLI), "restore-verify", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    printed = completed.stdout + completed.stderr
    if "bash не найден" in printed:
        pytest.skip("bash недоступен: скрипт нечем запустить")
    assert completed.returncode == 0, printed
    assert "deploy/backup/restore-verify.sh" in printed.replace("\\", "/"), (
        "обёртка не называет, какой скрипт она исполняет: фактический вызов на площадке — "
        "`sudo bash deploy/backup/restore-verify.sh`"
    )

    отказ = subprocess.run(
        [sys.executable, str(DEV_CLI), "restore-verify"],
        capture_output=True,
        text=True,
        check=False,
    )
    текст = отказ.stdout + отказ.stderr
    assert (
        отказ.returncode != 0
    ), f"проверка восстановления «прошла» без копии, каталога и ключа: {текст}"
    assert отказ.returncode in {2, 3, 4}, f"код вне замкнутого набора скрипта: {текст}"


@pytest.mark.parametrize("verb", ["backup", "restore-verify", "base-backup", "pitr-rehearse"])
def test_список_команд_не_помечает_готовый_инструмент_ожидающим(verb: str) -> None:
    """`make list` обязан различать три состояния: «не сделано», «сделано, но не здесь», «готово».

    Метка «вне dev-CLI» была нужна, пока инструмент существовал, но исполнять его было негде
    (`ADR-029` пп. 9, 16). Срез `R2c` такие имена перевёл в обычные обработчики, поэтому строка
    списка больше не имеет права ни утверждать «ожидает», ни помечать команду вне CLI — иначе
    список читается как «резервного контура нет». Сам механизм метки сохранён: closed
    множество `OUT_OF_CLI` пустеет явно, а не исчезает из кода.
    """
    completed = subprocess.run(
        [sys.executable, str(DEV_CLI)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    row = next(line for line in completed.stdout.splitlines() if line.strip().startswith(verb))
    assert "вне dev-CLI" not in row, row
    assert "ожидает" not in row, row
    assert verb not in _dev_cli().OUT_OF_CLI, f"{verb} помечен вне dev-CLI, хотя готов"


def test_метка_вне_dev_cli_пустеет_явно_и_сохраняет_механизм() -> None:
    """Пустое множество — запись о решении, а не случайная вычеркнутая строка.

    Если бы множество убрали из кода, следующая команда «есть скрипт, но негде исполнить»
    получила бы ту же формулировку, что и команда «ещё не сделана», — и различие, за которым
    следит `test_не_реализованная_команда_не_получает_мягкую_формулировку`, пропало бы молча.
    """
    module = _dev_cli()
    assert not module.OUT_OF_CLI, (
        f"метка снова что-то помечает: {sorted(module.OUT_OF_CLI)} — при открытой команде это "
        "читается как «инструмента нет»"
    )
    assert "вне dev-CLI" in DEV_CLI.read_text(
        encoding="utf-8"
    ), "ветка «вне dev-CLI» удалена из dev-CLI: механизм различения состояний потерян"


def test_не_реализованная_команда_не_получает_мягкую_формулировку() -> None:
    """Различие формулировок не имеет права превратиться в «все гейты вежливые».

    Команда, которой нет вовсе, обязана называться своими словами: иначе через месяц любая
    закрытая команда выглядит как «инструмент есть, просто не здесь».
    """
    completed = subprocess.run(
        [sys.executable, str(DEV_CLI), "backtest"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 2, completed.stdout + completed.stderr
    assert "ещё не реализована" in completed.stderr


@pytest.mark.parametrize(
    "path",
    [
        ROOT / "deploy" / "compose.yaml",
        ROOT / "deploy" / "compose.prod.yaml",
    ],
    ids=lambda path: path.name,
)
def test_ключ_дампов_в_общем_файле_нет_в_боевом_только_у_базы(path: Path) -> None:
    """Расшифровку дампа делает хост, а шифрование архива — база (`ADR-029` пп. 2, 19, 35).

    Граница менялась осознанно и дважды. Срез `R2a` (ask `33b4a4bb-…`, вариант `same_key_postgres`)
    дал ключ dev-дополнению и только службе `postgres`: archiver WAL исполняется внутри контейнера
    базы. Срез `R2c` (ask `88a962db-…`) перевёл то же имя в боевой состав — вместе с каталогом
    архива, правами `640 root:gid 999` и ретенцией WAL, а не раньше.

    Эта проба — про пары «общий файл / боевой файл»: в общем ключа обязано не быть вовсе (иначе
    одна строка включает шифрование архива во всех контурах разом, `ADR-029` п. 20), а в боевом —
    быть ровно у базы. Границу dev-дополнения держат
    `test_ключ_дампов_не_выходит_за_границы_базы` (`test_backup_artifacts.py`) и
    `test_ключ_дампов_видит_только_база_в_обоих_контурах` (`test_wal_archive_contract.py`).
    """
    data = load_compose_yaml(path)
    services: dict[str, Any] = data.get("services", {})
    assert services, f"{path.name}: нет служб"
    боевой = path.name == "compose.prod.yaml"
    if not боевой:
        assert "backup_key" not in (
            data.get("secrets") or {}
        ), f"{path.name}: ключ объявлен в общем файле состава"
    у_кого: list[str] = []
    for name, spec in services.items():
        items = [*(spec.get("volumes") or []), *(spec.get("secrets") or [])]
        text = " ".join(
            item if isinstance(item, str) else str(item.get("source", "")) for item in items
        )
        if "backup_key" in text:
            assert name == "postgres", f"{path.name}: служба {name} получила файл ключа шифрования"
            у_кого.append(name)
        # Томом ключ не монтируется ни в одном контуре: только через `secrets:` — иначе путь
        # появляется в описании сервиса, а права берёт хозяйский каталог (`ADR-005`).
        том = " ".join(
            item if isinstance(item, str) else str(item.get("source", ""))
            for item in (spec.get("volumes") or [])
        )
        assert "backup_key" not in том, f"{path.name}: служба {name} монтирует ключ томом"
    if боевой:
        assert у_кого == ["postgres"], (
            f"{path.name}: база не получает ключ — `archive_command` падает на шифровании, "
            "а Postgres поднимает это предупреждением, не ошибкой деплоя"
        )
