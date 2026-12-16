"""Вызов переносчика партиций свечей на живой базе (`T-204` срез `R2`, `ADR-108`).

Оффлайновые половинки — `tests/unit/test_partitions_setup.py` (сопряжение вердикта с тремя
счётами, отказ привилегий, usage-отказы и коды возврата CLI) и
`tests/contract/test_partitions_setup_contract.py` (замкнутые перечни, отсутствие у слоя права
менять схему, текст шагов CI). Здесь проверяется ровно то, что без живой базы не проверить:

* **наводка под ролью-владельцем создаёт месяцы окна, и создание подтверждается перечиткой
  каталога** (`ADR-098` п. 8): вердикт `PARTITIONS_AHEAD_CREATED`, `создано=4`, а независимый
  запрос к `pg_class` + `pg_get_expr(relpartbound)` показывает четыре партиции с границами
  месяцев. Оператор сообщил об успехе — каталог показал то же; это разные утверждения, и второе
  нельзя подменять первым;
* **повтор вызова ничего не создаёт**: `PARTITIONS_AHEAD_KEPT`, `создано=0`, а перечень партиций
  в каталоге не меняется — идемпотентность окна, а не «удалось второй раз»;
* **`--tool check` остаётся чтением**: покрытие называется `COVERED`, кодом `0`, а каталог до и
  после вызова идентичен по именам и границам (ни одного нового отношения). У инструмента
  проверки нет ни одного шага DDL (`ADR-108` п. 4);
* **отсутствующее покрытие называется месяцами и кодом `3`**: `check` на окне, которого нет,
  обязан назвать каждый месяц и ответить не-нулём, иначе «проверили и всё хорошо» неотлично от
  «проверили и ничего нет» (приём `ADR-106` про пустой счёт файла замера);
* **роль-владелица обязана быть объявлена до обращения к базе** (`ADR-018`): без
  `TBOT_MIGRATION_DB_USER` вызов `ensure` отказывает кодом `2` словом
  `PARTITIONS_SETUP_ROLE_NOT_DECLARED` на **заведомо недоступном** адресе — то есть отказ
  случился до соединения, а не вместо него;
* **объявленная роль читается адресом, а не имя из адреса**: при
  `TBOT_MIGRATION_DB_USER=tbot_app` процесс идёт под этой ролью и протезируется на
  аутентификации (у роли приложения пароля нет, `ADR-004`): вердикт — «замер не состоялся»,
  а не зелёное «навели», и в каталоге не появляется ни одной новой партиции;
* **отказ привилегий называется словом переносчика, а не догадкой слоя**: под ролью с правом
  входа, но без права `CREATE` на схему, `ensure` отвечает `PARTITIONS_AHEAD_DENIED` со словом
  `PARTITION_PRIVILEGE_DENIED` и кодом `3`, каталог не изменился, а вымышленный пароль пробы
  в вывод не попал (`ADR-019`);
* **числа границ печатает переносчик**: `--print-bounds` отвечает значениями
  `DEFAULT_LOOKAHEAD_MONTHS` / `MAX_PARTITION_MONTHS_PER_CALL` / `MIN_PARTITION_MOMENT` из
  `packages/storage/partitions.py` и к базе при этом не обращается (адрес в окружении — битый).

Чего здесь сознательно нет: планировщика вызова (`ADR-003` — расписание заводит только
заказчик), ретенции (`DETACH`/`DROP` остаются несвязанными с расписанием глаголами переносчика,
их держит `test_candles_db.py`), стрима котировок `T-205` и загрузчика истории `T-206` (окно
нужно им как предпосылка записи, а не как собственный шаг), метрик `T-207`. Названный риск
среза — «кто зовёт `ensure` по расписанию» — остаётся заказчику (`ADR-108` п. 9), и здесь он
не решается.

Запуск: та же `TBOT_DB_URL`, что у `test_candles_db.py` (схема поднята шагами job'а `миграции`
до `upgrade head`). Без переменной группа пропускается целиком (на dev-машине PostgreSQL нет);
недоступная база подаётся только внутри конкретных проб, а не как предпосылка группы, иначе
пропуск группы неотличим от проверки отказа. Уборка: партиции месяцев этого файла снимает
роль-владелица, специальная роль пробы удаляется; рядов свечей файл не пишет вовсе. Месяцы
файла (`201709`–`201712`) не пересекаются с месяцами `test_candles_db.py` (`201701`–`201708`).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import psycopg
import psycopg.sql as sql
import pytest
from sqlalchemy.engine import make_url

from packages.common.db import psycopg_dsn
from packages.storage import partitions as carrier
from tests.paths import ROOT, load_script

setup = load_script("partitions_setup")

_DB_URL = os.environ.get("TBOT_DB_URL", "")
_SECRETS_DIR = os.environ.get("TBOT_SECRETS_DIR", "")
_ROLES_SQL: Final = (
    Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "roles.sql"
).read_text(encoding="utf-8")

_APP_ROLE: Final = "tbot_app"

#: Момент окна этого файла: далёкое прошлое, чтобы созданные месяцы не пересекались ни с живым
#: окном сбора котировок, ни с месяцами `test_candles_db.py`.
_AT: Final = datetime(2017, 9, 15, 12, 0, tzinfo=UTC)
#: Окно без дыр: месяц момента плюс опережение переносчика — тот же расчёт, что у слоя.
_PERIODS: Final = tuple(setup.expected_periods(_AT))

#: Окно, заведомо не накрытое партициями: месяцы будущего, которых этот файл не заводит.
_ORPHAN_AT: Final = datetime(2031, 2, 5, tzinfo=UTC)
_ORPHAN_PERIODS: Final = tuple(setup.expected_periods(_ORPHAN_AT))

#: Роль пробы «нет права создавать отношения»: отдельный вход с паролем, которого в репозитории
#: нет (значение генерируется на прогон), и без права `CREATE` в схеме.
_PROBE_ROLE: Final = "ci_t204_r2_probe"

#: Разбор `FOR VALUES FROM (…) TO (…)` — свой, а не заимствованный у переносчика: иначе второй
#: счёт каталога разбирался бы тем же кодом, который проверяется.
_BOUNDS_RE: Final = re.compile(
    r"FOR VALUES FROM \('(?P<start>[^']+)'\) TO \('(?P<end>[^']+)'\)", re.IGNORECASE
)

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужен живой PostgreSQL (группа исполняется в CI job `миграции`)",
)


# ─── окружение и запуск дочернего процесса ─────────────────────────────────────────────────


def _process_env(db_url: str, migration_user: str | None) -> dict[str, str]:
    """Окружение вызова: адрес и роль — только переменными окружения (`ADR-004`).

    `TBOT_SECRETS_DIR` подказывается пустым: иначе исход зависел бы от того, есть ли на машине
    каталог секретов, и «адреса нет» стало бы случайным свойством машины разработчика.
    """
    env = dict(os.environ)
    env["TBOT_DB_URL"] = db_url
    env["TBOT_SECRETS_DIR"] = str(Path(_SECRETS_DIR) if _SECRETS_DIR else ROOT / ".secrets-empty")
    env.pop("TBOT_MIGRATION_DB_USER", None)
    if migration_user is not None:
        env["TBOT_MIGRATION_DB_USER"] = migration_user
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _invoke(
    *args: str, db_url: str, migration_user: str | None
) -> subprocess.CompletedProcess[str]:
    """Запустить `scripts/partitions_setup.py` файлом по пути — так, как его зовёт оператор.

    Кодировка вычитывается UTF-8 явно: на Windows `text=True` берёт кодовую страницу консоли, и
    кириллический разбор отказа стал бы `None` внутри `subprocess.run` (тот же приём, что
    `tests.paths.run_text`, но с собственным окружением — `run_text` окружение не подменяет).
    """
    program = str(ROOT / "scripts" / "partitions_setup.py")
    return subprocess.run(
        [sys.executable, program, *args],
        cwd=ROOT,
        env=_process_env(db_url, migration_user),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=180,
    )


def _summary(stdout: str) -> str:
    """Итоговая строка доклада: её же читает разбор шага CI (`SUMMARY_KEY`, `ADR-106`)."""
    lines = [line for line in stdout.splitlines() if line.startswith(f"{setup.SUMMARY_KEY}\t")]
    assert len(lines) == 1, f"строк доклада `{setup.SUMMARY_KEY}` не одна: {lines!r} в {stdout!r}"
    return lines[0]


def _report(stdout: str) -> tuple[str, dict[str, str]]:
    """Вердикт и счётчики из итоговой строки: `ключ ⇥ вердикт ⇥ имя=значение …`."""
    parts = _summary(stdout).split("\t")
    assert parts[0] == setup.SUMMARY_KEY, f"доклад начинается не с ключа: {parts!r}"
    assert (
        parts[1] in setup.PARTITIONS_AHEAD_VERDICTS
    ), f"вердикт {parts[1]!r} вне замкнутого перечня: {parts!r}"
    поля: dict[str, str] = {}
    for часть in parts[2:]:
        имя, разделитель, значение = часть.partition("=")
        if not разделитель:
            raise AssertionError(f"поле доклада не формы `имя=значение`: {часть!r}")
        поля[имя] = значение
    return parts[1], поля


# ─── фикстуры: владелица схемы, роль пробы, уборка ────────────────────────────────────────


@pytest.fixture(scope="module")
def admin_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение ролью из адреса job'а: читает каталог, заводит пробы, убирает за файлом."""
    connection = psycopg.connect(psycopg_dsn(_DB_URL), autocommit=True, connect_timeout=10)
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture(scope="module", autouse=True)
def app_role(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> str:
    """Права роли приложения применены — как делает порядок окна (`ADR-005`, `ADR-006`)."""
    admin_connection.execute(_ROLES_SQL)
    return _APP_ROLE


def _clean(connection: psycopg.Connection[tuple[Any, ...]]) -> None:
    """Снять партиции месяцев этого файла и удалить роль пробы.

    Убираются ровно те имена, которые заводит файл: чужие партиции (`test_candles_db.py`) не
    трогаются, потому что они принадлежат другому шагу того же job'а.
    """
    connection.execute(f"drop role if exists {_PROBE_ROLE}")
    for период in (*_PERIODS, *_ORPHAN_PERIODS):
        connection.execute(
            f'drop table if exists "public"."{carrier.partition_name(период)}" cascade'
        )


@pytest.fixture(scope="module", autouse=True)
def months_and_probe_role_are_cleaned(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> Iterator[None]:
    """До и после группы: окно файла чисто, роли пробы нет.

    До группы — чтобы первый вызов не начался с `KEPT` вместо `CREATED` после предыдущего
    прогона. Роль пробы удаляется: иначе следующий шаг job'а увидел бы роль с паролем, которого
    никто не знает.
    """
    _clean(admin_connection)
    yield
    _clean(admin_connection)


# ─── независимый счёт каталога ─────────────────────────────────────────────────────────────


def _catalog(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> dict[str, str]:
    """Имена партиций родителя → текст `FOR VALUES …` ровно так, как его отдаёт каталог базы."""
    rows = admin_connection.execute(
        "select c.relname::text, coalesce(pg_get_expr(c.relpartbound, c.oid), '')::text"
        " from pg_class c join pg_namespace n on n.oid = c.relnamespace"
        " where n.nspname = 'public' and c.relname like 'candles\\_%' order by c.relname"
    ).fetchall()
    return {str(row[0]): str(row[1]) for row in rows}


def _bounds_of(подпись: str, имя: str) -> tuple[datetime, datetime]:
    """Два момента из `FOR VALUES …` — разобранные, а не текстовое сравнение (`ADR-098` п. 14)."""
    совпадение = _BOUNDS_RE.search(подпись)
    if совпадение is None:
        raise AssertionError(f"у {имя} неразбираемые границы: {подпись!r}")
    return (
        datetime.fromisoformat(совпадение.group("start")),
        datetime.fromisoformat(совпадение.group("end")),
    )


def _assert_month_bounds(
    admin_connection: psycopg.Connection[tuple[Any, ...]], periods: tuple[str, ...]
) -> None:
    """Каждый месяц окна виден в каталоге, а его границы равны границам `month_bounds` слоя."""
    каталог = _catalog(admin_connection)
    for период in periods:
        имя = carrier.partition_name(период)
        assert имя in каталог, f"{имя} нет среди детей `candles`: {sorted(каталог)}"
        ожидалось = carrier.month_bounds(период)
        измерено = _bounds_of(каталог[имя], имя)
        assert измерено == ожидалось, (
            f"границы {имя} расходятся с ожиданием переносчика: база={измерено!r} "
            f"месяц={ожидалось!r} (подпись каталога {каталог[имя]!r})"
        )


def _following(метка: str, сколько: int) -> tuple[str, ...]:
    """Сколько месяцев идёт **после** метки — арифметикой переносчика, не собственным шагом.

    Нужно, чтобы проба видела месяц сразу за окном: именно его добавлял `periods_between`, когда
    правый край окна ставился первым моментом следующего месяца (`ADR-108` п. 12, находка 1).
    """
    периоды: list[str] = []
    край = carrier.month_bounds(метка)[1]
    for _ in range(сколько):
        периоды.append(carrier.period_of(край))
        край = carrier.month_bounds(carrier.period_of(край))[1]
    return tuple(периоды)


def _owner_user() -> str:
    пользователь = make_url(_DB_URL).username
    assert пользователь, "в адресе job'а нет имени роли: замер не состоялся"
    return пользователь


# ─── пробы ─────────────────────────────────────────────────────────────────────────────────


def test_наводка_создаёт_месяцы_окна_и_подтверждает_их_перечиткой_каталога(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Первый вызов: `CREATED`, и каждый заявленный месяц виден в каталоге с границами месяца.

    Сходятся три счёта: прогноз окна (`expected_periods` — первый), исходы оператора
    (`создано=4` — второй) и каталог базы (третий). Каталог читается `psycopg`-запросом, а не
    функцией переносчика, иначе проверка верила бы тому же коду, который проверяется.
    """
    каталог = _catalog(admin_connection)
    for период in _PERIODS:
        assert carrier.partition_name(период) not in каталог, (
            f"партиция {carrier.partition_name(период)} уже в каталоге: предпосылка «создаём» не "
            "выполнена, и вердикт CREATED ничего бы не доказал"
        )

    вызов = _invoke(
        "--tool", "ensure", "--at", _AT.isoformat(), db_url=_DB_URL, migration_user=_owner_user()
    )
    вердикт, поля = _report(вызов.stdout)
    assert вызов.returncode == setup.EXIT_OK, (
        f"наводка окна {_AT.isoformat()} вернула {вызов.returncode}: stdout={вызов.stdout!r} "
        f"stderr={вызов.stderr!r}"
    )
    assert вердикт == setup.PARTITIONS_AHEAD_CREATED, вызов.stdout
    assert int(поля["окно"]) == len(
        _PERIODS
    ), f"окно доклада {поля['окно']} не равно перечню месяцев окна {_PERIODS}: {вызов.stdout!r}"
    assert int(поля["до"]) == len(_PERIODS), вызов.stdout
    assert int(поля["создано"]) == len(_PERIODS), вызов.stdout
    assert int(поля["после"]) == 0, f"после оператора остались незакрытые месяцы: {вызов.stdout!r}"
    assert (
        "слово=" not in вызов.stdout
    ), f"зелёный вердикт называет причину отказа: {вызов.stdout!r}"

    _assert_month_bounds(admin_connection, _PERIODS)

    # Исполняемое окно обязано совпасть с объявленным месяц в месяц: у первого прогона
    # `ensure_partitions` заводил и месяц после окна, потому что правый край окна ставился первым
    # моментом следующего месяца, а `periods_between` переносчика берёт его в окно
    # (`ADR-108` п. 12, находка 1). Каталог читается вторым счётом — не функцией переносчика.
    проверяемые = {*_PERIODS, *_following(_PERIODS[-1], 2)}
    объявленные = {carrier.partition_name(метка) for метка in _PERIODS}
    лишние = sorted(
        имя
        for имя in _catalog(admin_connection)
        if имя not in объявленные
        and any(имя == carrier.partition_name(метка) for метка in проверяемые)
    )
    assert not лишние, (
        f"наводка завела месяцы вне объявленного окна {list(_PERIODS)}: {лишние}; "
        "правый край окна обязан лежать внутри последнего месяца"
    )


def test_повтор_наводки_не_создаёт_ничего_и_докладывает_окно_закрытым(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Идемпотентность окна: второй вызов того же момента — `KEPT`, `создано=0`, каталог тот же."""
    до = _catalog(admin_connection)

    вызов = _invoke(
        "--tool", "ensure", "--at", _AT.isoformat(), db_url=_DB_URL, migration_user=_owner_user()
    )
    вердикт, поля = _report(вызов.stdout)
    assert (
        вызов.returncode == setup.EXIT_OK
    ), f"повтор наводки вернул {вызов.returncode}: stdout={вызов.stdout!r} stderr={вызов.stderr!r}"
    assert вердикт == setup.PARTITIONS_AHEAD_KEPT, вызов.stdout
    три_счёта = (int(поля["до"]), int(поля["создано"]), int(поля["после"]))
    assert три_счёта == (
        0,
        0,
        0,
    ), f"все три счёта обязаны быть нулевыми при закрытом окне: {вызов.stdout!r}"

    после = _catalog(admin_connection)
    assert (
        после == до
    ), f"каталог партиций изменился при вердикте KEPT: до={sorted(до)} после={sorted(после)}"


def test_проверка_окна_остаётся_чтением_и_не_заводит_ни_одного_отношения(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`check` отвечает за покрытие, не имея права что-либо менять: каталог посимвольно тот же.

    Сравнение — по всему срезу имён и подписей границ, а не по числу: отношение могло появиться с
    кривыми границами, и тогда число совпало бы, а покрытие — нет.
    """
    до = _catalog(admin_connection)
    assert all(
        carrier.partition_name(п) in до for п in _PERIODS
    ), "предпосылка не выполнена: окно файла не накрыто, и COVERED нечего подтверждать"

    вызов = _invoke("--tool", "check", "--at", _AT.isoformat(), db_url=_DB_URL, migration_user=None)
    вердикт, поля = _report(вызов.stdout)
    assert вызов.returncode == setup.EXIT_OK, (
        f"проверка закрытого окна вернула {вызов.returncode}: stdout={вызов.stdout!r} "
        f"stderr={вызов.stderr!r}"
    )
    assert вердикт == setup.PARTITIONS_AHEAD_COVERED, вызов.stdout
    assert (int(поля["до"]), int(поля["создано"])) == (
        0,
        0,
    ), f"`check` не имеет права ничего менять: {вызов.stdout!r}"

    после = _catalog(admin_connection)
    assert (
        после == до
    ), f"`check` изменил каталог партиций: до={sorted(до.items())} после={sorted(после.items())}"


def test_отсутствующее_покрытие_называется_месяцами_и_отвечает_кодом_состояния(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Окно, которого нет: каждый месяц назван, код — `EXIT_STATE`, и ничего не создано.

    Иначе «проверили и всё в порядке» неотлично от «проверили и ничего нет» — тот же класс
    дефекта, что зелёный доклад при пустом файле замера (`ADR-106`).
    """
    до = _catalog(admin_connection)
    for период in _ORPHAN_PERIODS:
        assert (
            carrier.partition_name(период) not in до
        ), f"{carrier.partition_name(период)} уже в каталоге: предпосылка «окна нет» не выполнена"

    вызов = _invoke(
        "--tool", "check", "--at", _ORPHAN_AT.isoformat(), db_url=_DB_URL, migration_user=None
    )
    вердикт, поля = _report(вызов.stdout)
    assert вызов.returncode == setup.EXIT_STATE, (
        f"отсутствующее покрытие ответило кодом {вызов.returncode}: stdout={вызов.stdout!r} "
        f"stderr={вызов.stderr!r}"
    )
    assert вердикт == setup.PARTITIONS_AHEAD_MISSING, вызов.stdout
    assert int(поля["до"]) == len(_ORPHAN_PERIODS), вызов.stdout
    разбор = "\n".join(
        line for line in вызов.stdout.splitlines() if not line.startswith(setup.SUMMARY_KEY)
    )
    for период in _ORPHAN_PERIODS:
        assert период in разбор, f"месяц {период} не назван в разборе доклада: {вызов.stdout!r}"

    после = _catalog(admin_connection)
    assert (
        после == до
    ), "`check` заводил партиции при вердикте MISSING — права инструмента шире чтения"


def test_наводка_без_объявленной_роли_отказывает_до_обращения_к_базе() -> None:
    """Без `TBOT_MIGRATION_DB_USER` вызов `ensure` отказывает кодом `2` на битом адресе.

    Адрес заведомо недоступен: если бы роль не требовалась, процесс дошёл бы до соединения и
    ответил «замер не состоялся» кодом `4`. Код `2` доказывает порядок — сначала предпосылка,
    потом база (`ADR-018`: DDL обязана исполнять роль-владелица схемы, а не та, под которой
    запустились).
    """
    канал = "postgresql+psycopg://tbot:kanaria-t204-r2-role@127.0.0.1:1/tbot"
    вызов = _invoke("--tool", "ensure", "--at", _AT.isoformat(), db_url=канал, migration_user=None)
    assert вызов.returncode == setup.EXIT_USAGE, (
        f"наводка без объявленной роли вернула {вызов.returncode}: stdout={вызов.stdout!r} "
        f"stderr={вызов.stderr!r}"
    )
    assert setup.PARTITIONS_SETUP_ROLE_NOT_DECLARED in вызов.stderr, вызов.stderr
    assert (
        setup.PARTITIONS_AHEAD_UNMEASURED not in вызов.stdout
    ), f"отказ предпосылки выдался как отказ замера: {вызов.stdout!r}"
    assert (
        "kanaria-t204-r2-role" not in вызов.stderr + вызов.stdout
    ), f"адрес базы попал в вывод: stderr={вызов.stderr!r}"


def test_объявленная_роль_читается_адресом_а_не_именем_из_адреса(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """При `TBOT_MIGRATION_DB_USER=tbot_app` процесс идёт под этой ролью и честно отказывает.

    У роли приложения пароля в тестовой базе нет (`ADR-004`), поэтому соединение не поднимется.
    Значимо не это, а исход: «замер не состоялся» кодом `4`, а не зелёное «навели». Если бы
    переменная игнорировалась, вызов прошёл бы под владелицей схемы и доложил бы `CREATED`.
    """
    до = _catalog(admin_connection)

    вызов = _invoke(
        "--tool", "ensure", "--at", _AT.isoformat(), db_url=_DB_URL, migration_user=_APP_ROLE
    )
    вердикт, поля = _report(вызов.stdout)
    assert вызов.returncode == setup.EXIT_UNMEASURED, (
        f"роль из переменной не прочитана: вызов под `{_APP_ROLE}` вернул {вызов.returncode}: "
        f"stdout={вызов.stdout!r} stderr={вызов.stderr!r}"
    )
    assert вердикт == setup.PARTITIONS_AHEAD_UNMEASURED, вызов.stdout
    assert поля["слово"] == setup.PARTITIONS_SETUP_DB_UNREACHABLE, вызов.stdout
    пароль = make_url(_DB_URL).password
    if пароль:
        assert (
            пароль not in вызов.stdout + вызов.stderr
        ), "значение пароля из адреса попало в вывод дочернего процесса"

    после = _catalog(admin_connection)
    assert (
        после == до
    ), f"несостоявшаяся наводка изменила каталог: до={sorted(до)} после={sorted(после)}"


def test_отказ_привилегий_называется_словом_переносчика_и_не_меняет_каталог(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Роль с входом, но без `CREATE` на схему: `DENIED` со словом переносчика, код `3`, каталог тот же.

    Роль заводится на прогон с паролем, которого в репозитории нет (значение — `uuid4`), и тот же
    пароль обязан не попасться в выводе: отказ базы печатается родом исключения и разбором, из
    которого адрес вырезан (`ADR-019`). Права `CREATE` у новой роли нет намеренно: ровно так же
    его нет у `tbot_app` (`roles.sql` п. 3.2 и отзыв `CREATE ON SCHEMA public` по `ADR-006`).
    Окно берётся несытое (`_ORPHAN_AT`), чтобы пропуск до оператора и пропуск после него были
    названы одним и тем же числом: отказ привилегий ничего не меняет. То, что дело в привилегиях,
    доказывает **каталог прав** (`pg_roles.rolcreaterole`, `has_schema_privilege`), а не текст отказа:
    слой перепечатывает слово переносчика, а не сообщение драйвера (`ADR-019`; `ADR-108` п. 12,
    находка 3).
    """
    до = _catalog(admin_connection)
    for период in _ORPHAN_PERIODS:
        assert (
            carrier.partition_name(период) not in до
        ), "предпосылка не выполнена: окно пробы уже накрыто"

    пароль = f"t204-r2-{uuid.uuid4().hex}"
    # `CREATE ROLE` — утилита уровня кластера: параметров (`$1`) она не принимает и выдала бы
    # `syntax error at or near "$1"` (первый живой прогон, `ADR-108` п. 12, находка 2). Значение
    # подаётся `sql.Literal` — экранирует сама библиотека, имя роли — `sql.Identifier`.
    admin_connection.execute(
        sql.SQL("create role {} login password {}").format(
            sql.Identifier(_PROBE_ROLE), sql.Literal(пароль)
        )
    )
    try:
        адрес = (
            make_url(_DB_URL)
            .set(username=_PROBE_ROLE, password=пароль)
            .render_as_string(hide_password=False)
        )
        вызов = _invoke(
            "--tool",
            "ensure",
            "--at",
            _ORPHAN_AT.isoformat(),
            db_url=адрес,
            migration_user=_PROBE_ROLE,
        )
        вердикт, поля = _report(вызов.stdout)
        assert вызов.returncode == setup.EXIT_STATE, (
            f"отказ привилегий ответил кодом {вызов.returncode}: stdout={вызов.stdout!r} "
            f"stderr={вызов.stderr!r}"
        )
        assert вердикт == setup.PARTITIONS_AHEAD_DENIED, вызов.stdout
        assert (
            поля["слово"] == carrier.PARTITION_PRIVILEGE_DENIED
        ), f"отказ назван не словом переносчика о привилегиях: {вызов.stdout!r}"
        assert int(поля["до"]) == len(_ORPHAN_PERIODS), вызов.stdout
        assert int(поля["создано"]) == 0, вызов.stdout
        assert int(поля["после"]) == int(
            поля["до"]
        ), f"при отказе привилегий счёт пропусков изменился: {вызов.stdout!r}"
        assert (
            пароль not in вызов.stdout + вызов.stderr
        ), "сгенерированный пароль пробы попал в вывод дочернего процесса"
        assert (
            carrier.PARTITION_PRIVILEGE_DENIED in вызов.stderr
        ), f"строка отказа не называет то же слово, что доклад: {вызов.stderr!r}"
        # Второй счёт того, что дело именно в привилегиях, — каталог прав, а не текст отказа:
        # слой печатает слово переносчика и не перепечатывает сообщение драйвера (`ADR-019` —
        # вывод дочернего процесса попадает в артефакт публичного прогона). Каталог прав читается
        # напрямую, иначе «привилегии» остались бы только словом в докладе.
        строка = admin_connection.execute(
            # каталожное имя — `rolcreaterole`: колонки `rolcreate` у `pg_roles` нет, база сказала
            # `UndefinedColumn` (третий живой прогон, `ADR-108` п. 12, находка 4). Параметр
            # приведён к `::name`: функция привилегий обязана читать имя ролью, а не типом
            # параметра (тот же предикат под `SET ROLE` измеряет `test_postgres_roles.py`).
            "select r.rolcanlogin::text, r.rolcreaterole::text,"
            " pg_catalog.has_schema_privilege(%s::name, 'public', 'create')::text,"
            " pg_catalog.has_schema_privilege(%s::name, 'public', 'create')::text"
            " from pg_catalog.pg_roles r where r.rolname = %s",
            (_PROBE_ROLE, _APP_ROLE, _PROBE_ROLE),
        ).fetchone()
        assert строка is not None, f"роли пробы нет в каталоге прав: {строка!r}"
        вход, создаёт_чужие_роли, создаёт_схему_пробы, создаёт_схему_приложения = (
            str(значение) for значение in строка
        )
        assert (вход, создаёт_чужие_роли) == ("true", "false"), (
            "роль пробы не соответствует предпосылке «вход есть, права создавать роли нет»: "
            f"{вход}/{создаёт_чужие_роли}"
        )
        assert (
            создаёт_схему_пробы == "false"
        ), "у роли пробы появилось право CREATE на схему: отказ привилегий был бы недостижим"
        assert создаёт_схему_приложения == "false", (
            "у роли приложения право CREATE на схему public: отзыв из `roles.sql` пропал, и проба"
            " отказывает не по тому основанию (`ADR-006`)"
        )

        после = _catalog(admin_connection)
        assert (
            после == до
        ), f"несостоявшийся DDL изменил каталог партиций: до={sorted(до)} после={sorted(после)}"
    finally:
        admin_connection.execute(f"drop role if exists {_PROBE_ROLE}")


def test_границы_печатает_переносчик_а_база_для_них_не_нужна() -> None:
    """`--print-bounds` отвечает значениями переносчика и не обращается к базе.

    Оператор и шаг CI читают числа здесь, поэтому в исполняемом шаге не может появиться вторая
    опережающая тройка и второй потолок — приём `ADR-081` про границы TLS-пробы в argv.
    """
    канал = "postgresql+psycopg://tbot:kanaria-t204-r2-bounds@127.0.0.1:1/tbot"
    вызов = _invoke("--print-bounds", "--at", _AT.isoformat(), db_url=канал, migration_user=None)
    assert (
        вызов.returncode == setup.EXIT_OK
    ), f"печать границ вернула {вызов.returncode}: stdout={вызов.stdout!r} stderr={вызов.stderr!r}"
    ожидаемые = (
        f"месяцев_вперёд={carrier.DEFAULT_LOOKAHEAD_MONTHS}",
        f"потолок_месяцев_на_вызов={carrier.MAX_PARTITION_MONTHS_PER_CALL}",
        f"пол_момента={carrier.MIN_PARTITION_MOMENT.isoformat()}",
        f"инструменты={','.join(setup.TOOLS)}",
    )
    for строка in ожидаемые:
        assert строка in вызов.stdout, f"доклад границ не называет {строка!r}: {вызов.stdout!r}"
    assert "kanaria-t204-r2-bounds" not in вызов.stdout + вызов.stderr
