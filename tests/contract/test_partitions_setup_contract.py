"""Гейт вызывающего слоя окна партиций свечей (`T-204` срез `R2`, `ADR-108`).

Оформление — `docs/adr/ADR-108-candles-partition-window-call-layer-role-and-three-count-gate.md`.

Что держит этот файл, а не живая база и не оффлайновые пробы:

* **составы перечней** (`TOOLS`, вердикты, слова отказа, коды возврата, пара источников момента,
  отображение «вердикт → код»): снятое слово, вердикт или код красит CI, а не размывает перечень;
* **слова переносчика не пересобираются**: `CARRIER_REFUSALS` читается из
  `packages.storage.partitions.PARTITION_REFUSALS`, второго перечня тех же слов нет (приём
  `ADR-107`: состав выводится из носителя);
* **у слоя нет права менять схему ни одним текстом**: нет ни `text(`, ни `execute(`, ни SQL-текста
  вне шапок-документации; DDL — только глазами переносчика под ролью-владельцем (`ADR-018`);
* **роль объявляется до подключения**: `ensure` требует `TBOT_MIGRATION_DB_USER` и отказывает до
  создания движка; адрес базы аргументом не подаётся; о роли знают только конфигурация, разбор
  адреса, Alembic и этот хозяйский вызов;
* **числа границ живут в одном носителе**: опережение, потолок и пол момента печатает переносчик,
  и ни в шаге CI, ни в слое нет литералов `480`, `2020` (приём `ADR-081` про границы в argv);
* **тексты шагов CI**: закрытый реестр из четырёх шагов (три в job'е `миграции`, один в
  `compose-smoke`), их порядок, окружение и обязательные `grep`-и вердиктов;
* **живая половина названа поимённо** и исполняется шагом;
* **оформление обязано называть** найденные границы, остаток и то, чего срез не делал.

Чего гейт сознательно НЕ проверяет — названо разделом 11 оформления `ADR-108`: содержимое строк
`TZ` вне перечисленных пунктов; матрицу подмен исходного кода и текстов проверок (названный
остаток); живую половину на площадке (её не было: `ADR-108` раздел 12).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Final

import pytest
import yaml

from packages.storage import partitions as carrier
from tests.paths import ROOT, load_script

setup = load_script("partitions_setup")

CI_FILE: Final = ROOT / ".github" / "workflows" / "ci.yml"
COMPOSE_FILE: Final = ROOT / "deploy" / "compose.yaml"
ROLES_SQL: Final = ROOT / "deploy" / "postgres" / "roles.sql"
MODULE_FILE: Final = ROOT / "scripts" / "partitions_setup.py"
UNIT_FILE: Final = ROOT / "tests" / "unit" / "test_partitions_setup.py"
LIVE_FILE: Final = ROOT / "tests" / "integration" / "test_partitions_setup_db.py"
ADR_FILE: Final = (
    ROOT
    / "docs"
    / "adr"
    / ("ADR-108-candles-partition-window-call-layer-role-and-three-count-gate.md")
)

ADR_NAME: Final = "ADR-108-candles-partition-window-call-layer-role-and-three-count-gate.md"

#: Шаги среза в CI: (job, имя). Имя держится целиком, а не фрагментом: в job'е `миграции` много
#: похожих шагов, и фрагмент проверял бы не тот шаг.
CI_STEPS: Final = (
    (
        "migrations",
        "границы переносчика партиций прочитаны, а не переписаны (TZ §4.12, ADR-098, ADR-108, "
        "T-204 R2)",
    ),
    (
        "migrations",
        "окно партиций свечей вперёд на живой базе: навести, повторить, проверить (TZ §4.12, "
        "ADR-098 п. 8, ADR-108, T-204 R2)",
    ),
    (
        "migrations",
        "вызов переносчика партиций на живой базе: проба привилегий и три счёта (TZ §4.12, "
        "ADR-098, ADR-108, T-204 R2)",
    ),
    (
        "compose-smoke",
        "окно партиций свечей вперёд в боевом образе стенда: ensure затем check (TZ §4.12, "
        "ADR-098 п. 8, ADR-108, T-204 R2)",
    ),
)

#: Живые пробы: имена держатся составом, а не числом — снятая проба обязана покраснеть отсутствием
#: (приём `ADR-099` про реестры имён).
LIVE_TEST_NAMES: Final = (
    "test_наводка_создаёт_месяцы_окна_и_подтверждает_их_перечиткой_каталога",
    "test_повтор_наводки_не_создаёт_ничего_и_докладывает_окно_закрытым",
    "test_проверка_окна_остаётся_чтением_и_не_заводит_ни_одного_отношения",
    "test_отсутствующее_покрытие_называется_месяцами_и_отвечает_кодом_состояния",
    "test_наводка_без_объявленной_роли_отказывает_до_обращения_к_базе",
    "test_объявленная_роль_читается_адресом_а_не_именем_из_адреса",
    "test_отказ_привилегий_называется_словом_переносчика_и_не_меняет_каталог",
    "test_границы_печатает_переносчик_а_база_для_них_не_нужна",
)

#: Границы гейта стоят ровно на замере этого среза; понижение — осознанная правка таблицы границ
#: оформления (`ADR-108` раздел 10), а не молчаливое ослабление (приём `ADR-089`).
MIN_UNIT_TESTS: Final = 57
MIN_LIVE_TESTS: Final = 8
MIN_GATE_CHECKS: Final = 35
MIN_WORD_NAME_USES: Final = 144
MIN_MODULE_RAISES: Final = 12
MIN_POSTINIT_PROBLEMS: Final = 16
MIN_MEASURE_CALLS: Final = 4
MIN_REPORT_CALLS: Final = 5
MIN_CARRIER_ATTRS: Final = 10
MIN_ADR_108_MARKERS: Final = 38
MIN_DOC_TABLE_ROWS: Final = 23
MIN_WORD_USES_EACH: Final = 2

#: Знаки живой половины, введённые по находкам живых прогонов (`ADR-108` п. 12): сверка каталога с
#: объявленным окном, вывод следующего месяца арифметикой переносчика, создание роли пробы
#: средствами `psycopg.sql` (а не параметром) и **каталог прав** как второй счёт того, что отказ
#: привилегий достигнут законно (а не текст сообщения драйвера).
LIVE_WINDOW_MARKS_108: Final = (
    "_following",
    "expected_periods",
    "вне объявленного окна",
    "sql.Identifier",
    "sql.Literal",
    "has_schema_privilege",
    "pg_roles",
    "rolcreaterole",
    "::name",
)
MIN_WORD_CONSTANT_NAMES: Final = 31
MIN_PRINTED_WORD_CLAIMS: Final = 3
MIN_FINDING_PROBE_NAMES: Final = 4

# ─── держатели текстовой половины (`ADR-149`) ───────────────────────────────────────────────

#: Числа узлов двух текстовых файлов среза. Держатся **двумя независимыми счётами** (обход
#: `ast.walk` и итеративный спуск со стеком) и знаком равенства: снятая проверка, сведённое к
#: `pass` тело держателя, оглушённое до `True` высказывание с потерей сравнения и снятый элемент
#: литерала меняют ровно эти числа (приём `ADR-112`/`ADR-118` про equality-полы целого файла,
#: приём `ADR-137` про два независимых счёта и запирание помощников).
MIN_PARTS_OFFLINE_CHECKS_149: Final = 57
MIN_PARTS_OFFLINE_ASSERTS_149: Final = 208
MIN_PARTS_OFFLINE_COMPARES_149: Final = 227
MIN_PARTS_OFFLINE_LITERAL_ELEMENTS_149: Final = 458
MIN_PARTS_OFFLINE_BOOLS_149: Final = 0
MIN_PARTS_GATE_CHECKS_149: Final = 38
MIN_PARTS_GATE_ASSERTS_149: Final = 202
MIN_PARTS_GATE_COMPARES_149: Final = 232
MIN_PARTS_GATE_LITERAL_ELEMENTS_149: Final = 802
MIN_PARTS_GATE_BOOLS_149: Final = 54
MIN_PARTS_LIVE_WINDOW_MARKS_149: Final = 9
MIN_PARTS_FORBIDDEN_LITERALS_149: Final = 2
MIN_PARTS_FLOOR_NAMES_149: Final = 28
MIN_PARTS_HOLDER_CHECKS_149: Final = 3
MIN_PARTS_HOLDER_ASSERTS_149: Final = 33
MIN_PARTS_HOLDER_HELPERS_149: Final = 2
MIN_PARTS_HOLDER_CALLS_149: Final = 4
MIN_PARTS_GATE_FLOOR_VALUES_149: Final = 54
MIN_PARTS_LAYER_WORD_USES_149: Final = 3
MIN_PARTS_LEGACY_FLOORS_149: Final = 1

#: Объявленные границы гейта, которых нет ни в реестре `REGISTRY_MIN_108`, ни в таблице границ
#: `ADR-108`: `MIN_WORD_USES_EACH` (срез `T-204` `R2`) держится константой в проверке имён
#: слов переносчика; для слов отказа самого среза у того же счётчика другой замер, и общий пол
#: давал зазор (`K`-ряд матрицы на полу с зазором даёт зелёный ряд — приём `ADR-112`), поэтому
#: этот срез ввёл свою границу `MIN_PARTS_LAYER_WORD_USES_149`.
#: но в реестр и в таблицу оформления не попала — закрытый перечень называет это состоянием
#: среза, а не молчанием (приём `ADR-113` про код отметки без порождающей ветви: дыра названа,
#: а не спрячана). Перенос в `REGISTRY_MIN_108` требует строки таблицы `ADR-108` и пересъёмки
#: `MIN_DOC_TABLE_ROWS` — это отдельный срез документов.
GATE_LEGACY_FLOORS_149: Final = ("MIN_WORD_USES_EACH",)

#: Закрытый перечень имён границ этого среза: каждая обязана сверяться знаком равенства, где
#: операндом стоит имя границы (приём `EQUALITY_FLOORS_112`/`EQUALITY_FLOORS_118`).
FLOOR_NAMES_149: Final = (
    "MIN_PARTS_OFFLINE_CHECKS_149",
    "MIN_PARTS_OFFLINE_ASSERTS_149",
    "MIN_PARTS_OFFLINE_COMPARES_149",
    "MIN_PARTS_OFFLINE_LITERAL_ELEMENTS_149",
    "MIN_PARTS_OFFLINE_BOOLS_149",
    "MIN_PARTS_GATE_CHECKS_149",
    "MIN_PARTS_GATE_ASSERTS_149",
    "MIN_PARTS_GATE_COMPARES_149",
    "MIN_PARTS_GATE_LITERAL_ELEMENTS_149",
    "MIN_PARTS_GATE_BOOLS_149",
    "MIN_PARTS_LIVE_WINDOW_MARKS_149",
    "MIN_PARTS_FORBIDDEN_LITERALS_149",
    "MIN_PARTS_LAYER_WORD_USES_149",
    "MIN_PARTS_CI_DOMAIN_STEPS_150",
    "MIN_PARTS_ROLE_ENV_STEPS_150",
    "MIN_PARTS_ROLE_RUN_STEPS_150",
    "MIN_PARTS_ROLE_MARKS_150",
    "MIN_PARTS_STEP_ALIASES_150",
    "MIN_PARTS_ORDER_PAIRS_150",
    "MIN_PARTS_ORDER_VERDICT_WORDS_150",
    "MIN_PARTS_BOUNDS_VERDICTS_150",
    "MIN_PARTS_PROBE_VERDICTS_150",
    "MIN_PARTS_PROBE_ROLE_DUP_150",
    "MIN_PARTS_PROBE_ROLE_RUN_150",
    "MIN_PARTS_ORDER_POSITIONS_150",
    "MIN_PARTS_ORDER_TIES_150",
    "MIN_PARTS_NAMED_CI_STEPS_150",
    "MIN_PARTS_CI_DOMAIN_JOBS_150",
)

# ── границы мер (`ADR-150`): числа пересняты ровно на замер головы (приём `ADR-112`/`ADR-118`) ─

MIN_PARTS_CI_DOMAIN_STEPS_150: Final = 73
MIN_PARTS_ROLE_ENV_STEPS_150: Final = 1
MIN_PARTS_ROLE_RUN_STEPS_150: Final = 0
MIN_PARTS_ROLE_MARKS_150: Final = 4
MIN_PARTS_STEP_ALIASES_150: Final = 4
MIN_PARTS_ORDER_PAIRS_150: Final = 4
MIN_PARTS_ORDER_VERDICT_WORDS_150: Final = 3
MIN_PARTS_BOUNDS_VERDICTS_150: Final = 3
MIN_PARTS_PROBE_VERDICTS_150: Final = 3
MIN_PARTS_PROBE_ROLE_DUP_150: Final = 2
MIN_PARTS_PROBE_ROLE_RUN_150: Final = 1
MIN_PARTS_MEASURE_HELPERS_150: Final = 5
MIN_PARTS_MEASURE_CALLS_150: Final = 10
MIN_PARTS_MEASURE_CHECKS_150: Final = 3
MIN_PARTS_MEASURE_CHECK_ASSERTS_150: Final = 12
MIN_PARTS_ORDER_TIES_150: Final = 0
MIN_PARTS_NAMED_CI_STEPS_150: Final = 66
MIN_PARTS_CI_DOMAIN_JOBS_150: Final = 2
MIN_PARTS_ORDER_POSITIONS_150: Final = 6

#: Число вызовов каждого помощника меры внутри гейта: реестр пар «имя → число». Снятый вызов
#: красит CI числом (приём `ADR-105`/`ADR-141`).
MEASURE_CALLS_150: Final = {
    "_pair_verdict_150": 3,
    "_all_ci_steps_150": 1,
    "_role_marks_150": 2,
    "_step_index_150": 3,
    "_alias_positions_150": 1,
}

#: Помощники меры этого среза: объявление каждого обязан быть ровно одним, иначе второй счёт
#: становится копией первого (приём `ADR-137`).
MEASURE_HELPER_NAMES_150: Final = (
    "_pair_verdict_150",
    "_all_ci_steps_150",
    "_role_marks_150",
    "_step_index_150",
    "_alias_positions_150",
)

#: Проверки, запирающие посылки мер: равные позиции и дубль роли видны только на подставных
#: состояниях, поэтому они названы закрытым перечнем (приём `ADR-131` про свидетелей держателей).
MEASURE_CHECK_NAMES_150: Final = (
    "test_мера_порядка_видит_подставные_позиции_150",
    "test_мера_роли_видит_подставной_дубль_и_пропажу_150",
    "test_помощники_мер_заперты_объявлениями_и_числом_вызовов_150",
)

#: Проверки-держатели этого среза. У проверки собственных счётцев внешнего свидетеля нет,
#: поэтому её имя названо здесь (приём `ADR-128` раздела 6, `ADR-131`, `ADR-138`).
HOLDER_CHECK_NAMES_149: Final = (
    "test_числа_текстовой_половины_держатся_двумя_независимыми_счётами_149",
    "test_границы_этого_среза_перечислены_и_держатся_равенством_149",
    "test_объявленные_границы_гейта_сходятся_с_реестрами_двумя_счётами_149",
)

#: Служебные границы держателей: они не сравнивают числа файлов, а запирают сами держатели.
HOLDER_FLOOR_NAMES_149: Final = (
    "MIN_PARTS_FLOOR_NAMES_149",
    "MIN_PARTS_HOLDER_CHECKS_149",
    "MIN_PARTS_HOLDER_ASSERTS_149",
    "MIN_PARTS_HOLDER_HELPERS_149",
    "MIN_PARTS_HOLDER_CALLS_149",
    "MIN_PARTS_GATE_FLOOR_VALUES_149",
    "MIN_PARTS_LEGACY_FLOORS_149",
    "MIN_PARTS_MEASURE_HELPERS_150",
    "MIN_PARTS_MEASURE_CALLS_150",
    "MIN_PARTS_MEASURE_CHECKS_150",
    "MIN_PARTS_MEASURE_CHECK_ASSERTS_150",
)

REGISTRY_MIN_149: Final = {
    "MIN_PARTS_OFFLINE_CHECKS_149": MIN_PARTS_OFFLINE_CHECKS_149,
    "MIN_PARTS_OFFLINE_ASSERTS_149": MIN_PARTS_OFFLINE_ASSERTS_149,
    "MIN_PARTS_OFFLINE_COMPARES_149": MIN_PARTS_OFFLINE_COMPARES_149,
    "MIN_PARTS_OFFLINE_LITERAL_ELEMENTS_149": MIN_PARTS_OFFLINE_LITERAL_ELEMENTS_149,
    "MIN_PARTS_OFFLINE_BOOLS_149": MIN_PARTS_OFFLINE_BOOLS_149,
    "MIN_PARTS_GATE_CHECKS_149": MIN_PARTS_GATE_CHECKS_149,
    "MIN_PARTS_GATE_ASSERTS_149": MIN_PARTS_GATE_ASSERTS_149,
    "MIN_PARTS_GATE_COMPARES_149": MIN_PARTS_GATE_COMPARES_149,
    "MIN_PARTS_GATE_LITERAL_ELEMENTS_149": MIN_PARTS_GATE_LITERAL_ELEMENTS_149,
    "MIN_PARTS_GATE_BOOLS_149": MIN_PARTS_GATE_BOOLS_149,
    "MIN_PARTS_LIVE_WINDOW_MARKS_149": MIN_PARTS_LIVE_WINDOW_MARKS_149,
    "MIN_PARTS_FORBIDDEN_LITERALS_149": MIN_PARTS_FORBIDDEN_LITERALS_149,
    "MIN_PARTS_FLOOR_NAMES_149": MIN_PARTS_FLOOR_NAMES_149,
    "MIN_PARTS_HOLDER_CHECKS_149": MIN_PARTS_HOLDER_CHECKS_149,
    "MIN_PARTS_HOLDER_ASSERTS_149": MIN_PARTS_HOLDER_ASSERTS_149,
    "MIN_PARTS_HOLDER_HELPERS_149": MIN_PARTS_HOLDER_HELPERS_149,
    "MIN_PARTS_HOLDER_CALLS_149": MIN_PARTS_HOLDER_CALLS_149,
    "MIN_PARTS_GATE_FLOOR_VALUES_149": MIN_PARTS_GATE_FLOOR_VALUES_149,
    "MIN_PARTS_LAYER_WORD_USES_149": MIN_PARTS_LAYER_WORD_USES_149,
    "MIN_PARTS_LEGACY_FLOORS_149": MIN_PARTS_LEGACY_FLOORS_149,
    "MIN_PARTS_CI_DOMAIN_STEPS_150": MIN_PARTS_CI_DOMAIN_STEPS_150,
    "MIN_PARTS_ROLE_ENV_STEPS_150": MIN_PARTS_ROLE_ENV_STEPS_150,
    "MIN_PARTS_ROLE_RUN_STEPS_150": MIN_PARTS_ROLE_RUN_STEPS_150,
    "MIN_PARTS_ROLE_MARKS_150": MIN_PARTS_ROLE_MARKS_150,
    "MIN_PARTS_STEP_ALIASES_150": MIN_PARTS_STEP_ALIASES_150,
    "MIN_PARTS_ORDER_PAIRS_150": MIN_PARTS_ORDER_PAIRS_150,
    "MIN_PARTS_ORDER_VERDICT_WORDS_150": MIN_PARTS_ORDER_VERDICT_WORDS_150,
    "MIN_PARTS_BOUNDS_VERDICTS_150": MIN_PARTS_BOUNDS_VERDICTS_150,
    "MIN_PARTS_PROBE_VERDICTS_150": MIN_PARTS_PROBE_VERDICTS_150,
    "MIN_PARTS_PROBE_ROLE_DUP_150": MIN_PARTS_PROBE_ROLE_DUP_150,
    "MIN_PARTS_PROBE_ROLE_RUN_150": MIN_PARTS_PROBE_ROLE_RUN_150,
    "MIN_PARTS_MEASURE_HELPERS_150": MIN_PARTS_MEASURE_HELPERS_150,
    "MIN_PARTS_MEASURE_CALLS_150": MIN_PARTS_MEASURE_CALLS_150,
    "MIN_PARTS_MEASURE_CHECKS_150": MIN_PARTS_MEASURE_CHECKS_150,
    "MIN_PARTS_MEASURE_CHECK_ASSERTS_150": MIN_PARTS_MEASURE_CHECK_ASSERTS_150,
    "MIN_PARTS_ORDER_POSITIONS_150": MIN_PARTS_ORDER_POSITIONS_150,
    "MIN_PARTS_ORDER_TIES_150": MIN_PARTS_ORDER_TIES_150,
    "MIN_PARTS_NAMED_CI_STEPS_150": MIN_PARTS_NAMED_CI_STEPS_150,
    "MIN_PARTS_CI_DOMAIN_JOBS_150": MIN_PARTS_CI_DOMAIN_JOBS_150,
}

# ── меры порядка шагов и роли миграций (`ADR-150`) ──────────────────────────────────────────

#: Имя переменной роли миграций: одно написание у трёх мер (охраны шага, меры по домену шагов и
#: синтетических проб) — второго источника имени нет (приём `ADR-055` про единственный источник).
ROLE_ENV_NAME: Final = "TBOT_MIGRATION_DB_USER"

#: Короткие имена шагов среза: позиция шага в job'е пересчитывается деревом, поэтому пары порядка
#: и реестры отметок названы именами, а не номерами строк.
STEP_ALIASES_150: Final = (
    ("печать границ", CI_STEPS[0]),
    ("наводка окна", CI_STEPS[1]),
    ("живые пробы", CI_STEPS[2]),
    ("партии на стенде", CI_STEPS[3]),
)

#: Что обязано идти раньше чего. Слово «до» — вердикт меры, а не притязание автора записи: его
#: пересчитывает файл (приём `ADR-066` про вердикт, который выбирает дерево).
ORDER_PAIRS_150: Final = (
    ("migrations", "первая миграция", "печать границ", "до"),
    ("migrations", "печать границ", "наводка окна", "до"),
    ("migrations", "наводка окна", "живые пробы", "до"),
    ("compose-smoke", "миграции на стенде", "партии на стенде", "до"),
)

#: Слово «до» в паре — вердикт меры, а не выбор автора: его пересчитывает файл. Позиции шагов
#: считаются внутри job'а, поэтому пара держит и job: сравнение позиции шага `миграции` с
#: позицией шага стенда было бы бессмысленным зелёным утверждением.
ORDER_VERDICTS_150: Final = ("до", "на_одной_позиции", "после")

#: Вердикты меры для трёх глаголов, которые обязаны идти после печати границ в `run` переносчика.
BOUNDS_VERDICTS_150: Final = ("до", "до", "до")

#: Число вызовов каждого глагола в `run`: по одному, и это запертая посылка эквивалентности
#: `min` ↔ `max` на одноэлементном перечне (род `K` с запертой посылкой, приём `ADR-118`).
BOUNDS_CALL_COUNTS_150: Final = (1, 1, 1)

#: Шаг домена, на котором роль объявлена в `env`: ровно один, и назван парой `(job, имя)`.
ROLE_ENV_STEP_NAMES_150: Final = (CI_STEPS[1],)

#: Отметки роли у четырёх шагов среза: (имя, объявлена в `env`, названа в `run`). Значения — замер,
#: а не притязание: их пересчитывает `_role_marks_150`, сверка идёт всем составом (приём `ADR-128`
#: про закрытый реестр значений слов).
ROLE_MARKS_150: Final = (
    ("печать границ", False, False),
    ("наводка окна", True, False),
    ("живые пробы", False, False),
    ("партии на стенде", False, False),
)

ROLE_ENV_ALIASES_150: Final = ("наводка окна",)

#: Домен меры роли: чьи шаги читаются. Job вне этого перечня — названная граница меры, а не
#: находка: проверка требует, чтобы оба названных job'а были в дереве и чтобы домен содержал
#: шаги обоих.
JOBS_150: Final = ("migrations", "compose-smoke")


def _all_ci_steps_150() -> tuple[tuple[str, int, str, dict[str, Any]], ...]:
    """Все шаги обоих job'ов: (job, позиция, имя, шаг). Домен меры, а не перечень среза.

    Позиция входит в ключ: безымянные шаги (`uses`) в домене повторяются, и пара `(job, имя)`
    не была бы однозначной (`ADR-150`).
    """
    разбор = _jobs_payload()
    return tuple(
        (job, позиция, str(шаг.get("name", "")), шаг)
        for job in JOBS_150
        for позиция, шаг in enumerate(разбор[job]["steps"])
    )


def _role_marks_150(
    шаги: tuple[tuple[str, int, str, dict[str, Any]], ...],
) -> tuple[tuple[str, int, bool, bool], ...]:
    """Отметки роли у каждого шага домена: job, позиция, объявлена в `env`, названа в `run`.

    Мера читает и `env`, и `run`: роль могла уехать в `docker run -e`, и охрана по одному только
    `env` осталась бы зелёной (приём `ADR-128` про вторую половину `or`-цепочки). Ключом служит пара
    `(job, позиция)`: в домене есть и безымянные, и одноимённые шаги.
    """
    пары: list[tuple[str, int, bool, bool]] = []
    for job, позиция, _, шаг in шаги:
        в_env = ROLE_ENV_NAME in {str(ключ) for ключ in (шаг.get("env") or {})}
        в_run = f"-e {ROLE_ENV_NAME}" in str(шаг.get("run", ""))
        пары.append((job, позиция, в_env, в_run))
    return tuple(пары)


def _step_index_150(job: str, имя: str) -> int:
    """Позиция шага внутри job'а; отсутствующий шаг — отказ, а не `-1`."""
    шаги = _jobs_payload()[job]["steps"]
    for позиция, шаг in enumerate(шаги):
        if str(шаг.get("name", "")) == имя:
            return позиция
    raise AssertionError(f"шага {имя!r} нет в job'е {job!r}: мера порядка слепнет")


def _alias_positions_150() -> dict[tuple[str, str], int]:
    """Позиции шагов среза и двух опорных шагов: (job, имя) → позиция в списке шагов job'а."""
    позиции: dict[tuple[str, str], int] = {}
    for псевдоним, (job, имя) in STEP_ALIASES_150:
        позиции[(job, псевдоним)] = _step_index_150(job, имя)
    позиции[("migrations", "первая миграция")] = next(
        i
        for i, шаг in enumerate(_jobs_payload()["migrations"]["steps"])
        if str(шаг.get("run", "")).strip() == "alembic upgrade head"
    )
    позиции[("compose-smoke", "миграции на стенде")] = _step_index_150(
        "compose-smoke", "миграции на стенде"
    )
    return позиции


def _pair_verdict_150(левая: int, правая: int) -> str:
    """Вердикт порядка по **разности** позиций, а не по знаку сравнения двух чисел.

    Случай равных позиций называется словом `на_одной_позиции`: без него охрана порядка
    оставалась бы зелёной при ослаблении знака (посылка «позиции различны» нигде не измерялась).
    """
    разница = левая - правая
    if разница < 0:
        return "до"
    if разница > 0:
        return "после"
    return "на_одной_позиции"


#: Написания, которые читает человек, а не машина: маска вырезанного секрета и два источника
#: момента. Значения обязаны различаться по смыслу, а не переставляться местами: подмена слов
#: местами оставляла пробы зелёными, потому что прежние пробы сверяли константу с константой
#: (`ADR-108` п. 14, находки `S051`, `S052`, `S055`).
PRINTED_WORD_CLAIMS_108: Final = (
    ("MASKED_VALUE", "сокрыт"),
    ("MOMENT_FROM_ARG", "--at"),
    ("MOMENT_FROM_CLOCK", "часы"),
)

#: Имена проб, заведённых по находкам матрицы подмен. Состав держится именами, а не числом:
#: снятая проба обязана покраснеть отсутствием (приём `ADR-099`).
FINDING_PROBE_NAMES_108: Final = (
    "test_опережение_ноль_законно_и_означает_один_месяц_момента",
    "test_процесс_печатает_человекочитаемые_строки_а_не_одну_служебную",
    "test_отказ_чтения_каталога_до_оператора_печатает_отказ_полностью",
    "test_сеанс_базы_закрывается_даже_когда_переносчик_отказал",
)

#: Единственное имя, которое законно встречается один раз: перечень кодов возврата нужен только
#: чтобы сверить отображение «вердикт → код». Если имя станет использоваться чаще, исключение
#: обязано быть снято — иначе оно переживёт собственный смысл.
WORDS_ALLOWED_SINGLE_USE: Final = frozenset({"EXIT_CODES"})

#: Числа, которым нельзя быть литералом ни в слое, ни в шаге CI: опережение, потолок и год пола
#: живут только в переносчике (`ADR-098` п. 4).
FORBIDDEN_BOUND_LITERALS: Final = ("480", "2020")

REGISTRY_MIN_108: Final = {
    "MIN_UNIT_TESTS": MIN_UNIT_TESTS,
    "MIN_LIVE_TESTS": MIN_LIVE_TESTS,
    "MIN_GATE_CHECKS": MIN_GATE_CHECKS,
    "MIN_WORD_NAME_USES": MIN_WORD_NAME_USES,
    "MIN_MODULE_RAISES": MIN_MODULE_RAISES,
    "MIN_POSTINIT_PROBLEMS": MIN_POSTINIT_PROBLEMS,
    "MIN_MEASURE_CALLS": MIN_MEASURE_CALLS,
    "MIN_REPORT_CALLS": MIN_REPORT_CALLS,
    "MIN_CARRIER_ATTRS": MIN_CARRIER_ATTRS,
    "MIN_ADR_108_MARKERS": MIN_ADR_108_MARKERS,
    "MIN_DOC_TABLE_ROWS": MIN_DOC_TABLE_ROWS,
    "MIN_WORD_CONSTANT_NAMES": MIN_WORD_CONSTANT_NAMES,
    "MIN_PRINTED_WORD_CLAIMS": MIN_PRINTED_WORD_CLAIMS,
    "MIN_FINDING_PROBE_NAMES": MIN_FINDING_PROBE_NAMES,
}

#: Что слой читает/зовёт у переносчика. Любое имя вне перечня — отказ: срез начал бы читать
#: правила партиционирования сам (второй носитель того же правила).
CARRIER_ATTRS_ALLOWED: Final = frozenset(
    {
        "ensure_partitions",
        "missing_periods",
        "month_bounds",
        "period_of",
        "DEFAULT_LOOKAHEAD_MONTHS",
        "MAX_PARTITION_MONTHS_PER_CALL",
        "MIN_PARTITION_MOMENT",
        "PARTITION_REFUSALS",
        "PARTITION_CREATED",
        "PARTITION_PRIVILEGE_DENIED",
    }
)


# ─── помощники разбора ──────────────────────────────────────────────────────────────────────


def _code(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _tree(path: Path) -> ast.Module:
    return ast.parse(_code(path))


def _docstring_ids(tree: ast.Module) -> set[int]:
    """Шапки-документации исключаются: искать запрещённую конструкцию по всему файлу — значит
    проверять, что комментарий написан правильно (приём `ADR-088` про тело скрипта)."""
    found: set[int] = set()
    for node in ast.walk(tree):
        body: Iterable[ast.stmt]
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef):
            body = node.body
        else:
            continue
        first = next(iter(body), None)
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            found.add(id(first.value))
    return found


def _literal_strings(tree: ast.Module, *, skip_docs: bool = True) -> list[str]:
    docs = _docstring_ids(tree) if skip_docs else set()
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs
    ]


def _call_counts(tree: ast.Module) -> dict[str, int]:
    counts: dict[str, int] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        имя = (
            func.id
            if isinstance(func, ast.Name)
            else (func.attr if isinstance(func, ast.Attribute) else None)
        )
        if имя:
            counts[имя] = counts.get(имя, 0) + 1
    return counts


def _carrier_attrs(tree: ast.Module) -> set[str]:
    """Только первые атрибуты у `carrier`: `carrier.X.isoformat()` даёт `X`, а не `isoformat`."""
    return {
        node.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "carrier"
    }


def _word_name_counts(tree: ast.Module) -> dict[str, int]:
    имена = [
        node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and (
            node.id.startswith("PARTITIONS_AHEAD_")
            or node.id.startswith("PARTITIONS_SETUP_")
            or node.id.startswith("EXIT_")
            or node.id.startswith("TOOL_")
            or node.id.startswith("MOMENT_FROM")
            or node.id in {"SUMMARY_KEY", "MASKED_VALUE", "TOOLS", "VERDICT_CODES"}
        )
    ]
    counts: dict[str, int] = {}
    for имя in имена:
        counts[имя] = counts.get(имя, 0) + 1
    return counts


def _call_lines(узел: ast.AST, глагол: str) -> list[int]:
    """Номера строк, где внутри поддерева зовут указанный глагол (по имени или атрибуту)."""
    строки: list[int] = []
    for node in ast.walk(узел):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        имя = (
            func.id
            if isinstance(func, ast.Name)
            else (func.attr if isinstance(func, ast.Attribute) else None)
        )
        if имя == глагол:
            строки.append(node.lineno)
    return строки


def _raise_line(узел: ast.AST, имя_слова: str) -> int:
    """Строка `raise`, где упоминается это имя слова отказа (шапка-документация не считается)."""
    совпадения = [
        node.lineno
        for node in ast.walk(узел)
        if isinstance(node, ast.Raise)
        and any(inner.id == имя_слова for inner in ast.walk(node) if isinstance(inner, ast.Name))
    ]
    assert совпадения, f"нет `raise` со словом {имя_слова}"
    return min(совпадения)


def _jobs_payload() -> dict[str, Any]:
    payload = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    assert isinstance(payload, dict), f"{CI_FILE.name} не разбирается как отображение"
    jobs = payload.get("jobs")
    assert isinstance(jobs, dict), f"в {CI_FILE.name} нет перечня job'ов"
    return jobs


def _step(job: str, имя: str) -> tuple[dict[str, Any], int]:
    jobs = _jobs_payload()
    assert job in jobs, f"в ci.yml нет job'а {job!r}"
    шаги = jobs[job]["steps"]
    совпадения = [(i, st) for i, st in enumerate(шаги) if st.get("name") == имя]
    assert len(совпадения) == 1, (
        f"в job'е {job!r} шагов с именем {имя!r}: {len(совпадения)} — ровно один (имена держатся "
        "целиком)"
    )
    индекс, шаг = совпадения[0]
    assert isinstance(шаг, dict), f"шаг {имя!r} разобран не отображением"
    return шаг, индекс


def _test_names(path: Path) -> list[str]:
    return [
        node.name
        for node in _tree(path).body
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
    ]


#: Текст самого гейта мерится тем же разбором, что и оффлайновая половина: собственный путь
#: берётся из `__file__`, а не литералом — иначе переименование файла сняло бы счётчик молча.
GATE_FILE: Final = Path(__file__)


def _file_tree(путь: Path) -> ast.Module:
    return ast.parse(путь.read_text(encoding="utf-8"), filename=str(путь))


def _holder_asserts_149(путь: Path, имя_проверки: str) -> int:
    """Сколько утверждений внутри одной именованной проверки: внешний свидетель держателя."""
    тело = _func(_file_tree(путь), имя_проверки)
    return sum(1 for узел in ast.walk(тело) if isinstance(узел, ast.Assert))


def _node_facts_walk(путь: Path) -> dict[str, int]:
    """Первый счёт чисел узлов файла: обход `ast.walk`."""
    цифры = {"checks": 0, "asserts": 0, "compares": 0, "boolops": 0, "literal_elements": 0}
    for узел in ast.walk(_file_tree(путь)):
        if isinstance(узел, ast.FunctionDef) and узел.name.startswith("test_"):
            цифры["checks"] += 1
        elif isinstance(узел, ast.Assert):
            цифры["asserts"] += 1
        elif isinstance(узел, ast.Compare):
            цифры["compares"] += 1
        elif isinstance(узел, ast.BoolOp):
            цифры["boolops"] += 1
        elif isinstance(узел, ast.List | ast.Tuple | ast.Set):
            цифры["literal_elements"] += len(узел.elts)
        elif isinstance(узел, ast.Dict):
            цифры["literal_elements"] += len(узел.keys) + len(узел.values)
    return цифры


def _node_facts_stack(путь: Path) -> dict[str, int]:
    """Второй, независимый счёт тех же чисел: итеративный спуск со стеком.

    `ast.walk` здесь не зовётся и первый помощник тоже: иначе второй счёт стал бы копией
    первого, и их равенство ничего не значило бы (находка `ADR-137`).
    """
    цифры = {"checks": 0, "asserts": 0, "compares": 0, "boolops": 0, "literal_elements": 0}
    стек: list[ast.AST] = [_file_tree(путь)]
    while стек:
        узел = стек.pop()
        if isinstance(узел, ast.FunctionDef) and узел.name.startswith("test_"):
            цифры["checks"] += 1
        elif isinstance(узел, ast.Assert):
            цифры["asserts"] += 1
        elif isinstance(узел, ast.Compare):
            цифры["compares"] += 1
        elif isinstance(узел, ast.BoolOp):
            цифры["boolops"] += 1
        elif isinstance(узел, ast.List | ast.Tuple | ast.Set):
            цифры["literal_elements"] += len(узел.elts)
        elif isinstance(узел, ast.Dict):
            цифры["literal_elements"] += len(узел.keys) + len(узел.values)
        for ребёнок in ast.iter_child_nodes(узел):
            стек.append(ребёнок)
    return цифры


def _gate_checks() -> int:
    return len(_test_names(GATE_FILE))


def _func(tree: ast.Module, имя: str) -> ast.FunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == имя:
            return node
    raise AssertionError(f"в дереве нет функции {имя!r}")


# ─── составы перечней ───────────────────────────────────────────────────────────────────────


def test_инструменты_и_их_вердикты_замкнуты_и_не_переходят_друг_в_друга() -> None:
    """`check` не имеет вердиктов наводки, `ensure` не имеет вердикта проверки.

    Иначе «проверили» неотлично от «навели», а у глаголов разные права и коды: `check` читает
    каталог ролью адреса, `ensure` обязан вести DDL ролью-владельцем.
    """
    assert setup.TOOLS == (setup.TOOL_CHECK, setup.TOOL_ENSURE)
    assert set(setup.CHECK_VERDICTS) | set(setup.ENSURE_VERDICTS) == set(
        setup.PARTITIONS_AHEAD_VERDICTS
    )
    assert set(setup.CHECK_VERDICTS) & set(setup.ENSURE_VERDICTS) == {
        setup.PARTITIONS_AHEAD_UNMEASURED
    }, "общим у двух инструментов может быть только вердикт «замер не состоялся»"
    for вердикт in (
        setup.PARTITIONS_AHEAD_CREATED,
        setup.PARTITIONS_AHEAD_KEPT,
        setup.PARTITIONS_AHEAD_DENIED,
        setup.PARTITIONS_AHEAD_UNVERIFIED,
    ):
        assert вердикт not in setup.CHECK_VERDICTS, f"`check` не вправе докладывать {вердикт}"
    for вердикт in (setup.PARTITIONS_AHEAD_COVERED, setup.PARTITIONS_AHEAD_MISSING):
        assert вердикт not in setup.ENSURE_VERDICTS, f"`ensure` не вправе докладывать {вердикт}"


def test_код_следует_из_вердикта_а_единица_остаётся_занятой() -> None:
    """Отображение «вердикт → код» покрывает все вердикты, коды — общий набор без единицы."""
    assert setup.EXIT_CODES == (0, 2, 3, 4)
    assert 1 not in setup.EXIT_CODES, "единица занята `scripts/audit_verify.py` (`ADR-029` п. 8)"
    assert set(setup.VERDICT_CODES) == set(
        setup.PARTITIONS_AHEAD_VERDICTS
    ), "у вердикта без кода код пришлось бы выбирать на месте"
    ожидание = {
        setup.PARTITIONS_AHEAD_COVERED: setup.EXIT_OK,
        setup.PARTITIONS_AHEAD_KEPT: setup.EXIT_OK,
        setup.PARTITIONS_AHEAD_CREATED: setup.EXIT_OK,
        setup.PARTITIONS_AHEAD_MISSING: setup.EXIT_STATE,
        setup.PARTITIONS_AHEAD_DENIED: setup.EXIT_STATE,
        setup.PARTITIONS_AHEAD_UNVERIFIED: setup.EXIT_UNMEASURED,
        setup.PARTITIONS_AHEAD_UNMEASURED: setup.EXIT_UNMEASURED,
    }
    assert ожидание == setup.VERDICT_CODES, "код вердикта уехал: доклад и код разошлись"
    деревья = [n for n in ast.walk(_tree(MODULE_FILE)) if isinstance(n, ast.keyword)]
    для_кода = [n for n in деревья if n.arg == "code"]
    assert для_кода, "доклад строится без явного кода"
    for узел in для_кода:
        assert isinstance(
            узел.value, ast.Subscript
        ), "код обязан читаться из `VERDICT_CODES`, а не писаться числом в точке сборки доклада"


def test_слова_отказа_самого_слоя_замкнуты_и_каждое_используется() -> None:
    """Снятое использование слова красит CI, даже когда поведение ветви не изменилось."""
    слова = setup.PARTITIONS_SETUP_REFUSALS
    assert len(слова) == 9, "состав слов отказа самого среза изменился"
    assert len(set(слова)) == 9, "слова отказа самого среза повторяются"
    счётчик = _word_name_counts(_tree(MODULE_FILE))
    минимум = min(счётчик.get(имя, 0) for имя in слова)
    assert минимум == MIN_PARTS_LAYER_WORD_USES_149, (
        f"наименьшее число употреблений слова отказа самого среза {минимум} при границе "
        f"{MIN_PARTS_LAYER_WORD_USES_149}: пол отстал от замера (приём `ADR-112`)"
    )
    тихие = [имя for имя in слова if счётчик.get(имя, 0) < MIN_PARTS_LAYER_WORD_USES_149]
    assert not тихие, (
        f"слова {sorted(тихие)} объявлены и больше не встречаются в носителе: отказ снят, а "
        "перечень молчит"
    )


def test_слова_переносчика_читаются_из_носителя_а_не_переписываются() -> None:
    """`CARRIER_REFUSALS` — тот же перечень, что у переносчика; второго перечня нет."""
    assert setup.CARRIER_REFUSALS == carrier.PARTITION_REFUSALS, (
        "срез пересобрал перечень слов переносчика: снятое слово носителя обязан красить и "
        "носитель, и этот срез (приём `ADR-107`)"
    )
    литералы = set(_literal_strings(_tree(MODULE_FILE)))
    for слово in carrier.PARTITION_REFUSALS:
        assert слово not in литералы, (
            f"слово переносчика {слово} написано литералом в слое: его снятие в носителе "
            "осталось бы незамеченным"
        )
    код = _code(MODULE_FILE)
    assert "carrier.PARTITION_PRIVILEGE_DENIED" in код, (
        "отказ привилегий не читается атрибутом переносчика: слово «привилегии» стало бы догадкой "
        "слоя (`ADR-085` п. 12)"
    )


def test_вердикты_требующие_слова_замкнуты_охранены_в_конструкторе() -> None:
    """Зелёного «не измеряли» не бывает: конструктор отвергает вердикт без слова причины.

    Охрана ищется структурой (`if` с `VERDICTS_REQUIRING_WORD` и `self.word is None`): снятая
    ветвь оставила бы перечень перечня зелёным и молчаливым (приём `ADR-107` про снятую охрану).
    """
    assert set(setup.VERDICTS_REQUIRING_WORD) == {
        setup.PARTITIONS_AHEAD_UNMEASURED,
        setup.PARTITIONS_AHEAD_UNVERIFIED,
        setup.PARTITIONS_AHEAD_DENIED,
    }
    класс = next(
        n
        for n in ast.walk(_tree(MODULE_FILE))
        if isinstance(n, ast.ClassDef) and n.name == "CoverageReport"
    )
    охранный_если = [
        узел
        for узел in ast.walk(класс)
        if isinstance(узел, ast.If)
        and any(
            isinstance(inner, ast.Name) and inner.id == "VERDICTS_REQUIRING_WORD"
            for inner in ast.walk(узел.test)
        )
        and any(
            isinstance(inner, ast.Compare)
            and any(
                isinstance(правый, ast.Constant) and правый.value is None
                for правый in inner.comparators
            )
            for inner in ast.walk(узел.test)
        )
    ]
    assert охранный_если, (
        "в конструкторе доклада нет охраны «вердикт из перечня требует слова причины»: снятая "
        "ветвь сделала бы `UNVERIFIED` и `DENIED` зелёными без слова"
    )


def test_ключ_строки_доклада_один_а_поля_замкнуты() -> None:
    """Машина читает одну строку: ключ, вердикт и ровно пять счётных полей без слова у зелёных."""
    assert setup.SUMMARY_KEY == "partitions_ahead"
    report = setup.CoverageReport(
        tool=setup.TOOL_CHECK,
        moment=carrier.MIN_PARTITION_MOMENT,
        moment_source=setup.MOMENT_FROM_ARG,
        role="tbot",
        periods=("201709",),
        missing_before=(),
        created=(),
        missing_after=(),
        verdict=setup.PARTITIONS_AHEAD_COVERED,
        word=None,
        code=setup.EXIT_OK,
    )
    части = report.summary_line.split("\t")
    assert части[0] == setup.SUMMARY_KEY, f"строка доклада начинается не с ключа: {части!r}"
    assert части[1] == setup.PARTITIONS_AHEAD_COVERED
    assert части[2:] == [
        "код=0",
        "окно=1",
        "до=0",
        "создано=0",
        "после=0",
    ], f"поля строки доклада разошлись: {части[2:]!r}"
    assert "слово=" not in report.summary_line, "у зелёного вердикта не может быть причины"
    доклад = setup.CoverageReport(
        tool=setup.TOOL_ENSURE,
        moment=carrier.MIN_PARTITION_MOMENT,
        moment_source=setup.MOMENT_FROM_CLOCK,
        role="tbot",
        periods=("201709",),
        missing_before=("201709",),
        created=(),
        missing_after=("201709",),
        verdict=setup.PARTITIONS_AHEAD_DENIED,
        word=carrier.PARTITION_PRIVILEGE_DENIED,
        code=setup.EXIT_STATE,
    )
    assert доклад.summary_line.endswith(
        f"слово={carrier.PARTITION_PRIVILEGE_DENIED}"
    ), "отказ привилегий обязан называться словом переносчика в той же строке"


def test_пустое_окно_доклад_отвергает() -> None:
    """«Покрытия нет» обязано отличаться от «мы не смотрели» (`ADR-106` про пустой файл замера)."""
    with pytest.raises(setup.SetupError) as собранное:
        setup.CoverageReport(
            tool=setup.TOOL_CHECK,
            moment=carrier.MIN_PARTITION_MOMENT,
            moment_source=setup.MOMENT_FROM_ARG,
            role="tbot",
            periods=(),
            missing_before=(),
            created=(),
            missing_after=(),
            verdict=setup.PARTITIONS_AHEAD_COVERED,
            word=None,
            code=setup.EXIT_OK,
        )
    assert setup.PARTITIONS_SETUP_REPORT_SHAPE in str(собранное.value)


# ─── права и роль ───────────────────────────────────────────────────────────────────────────


def test_слой_не_имеет_права_менять_схему_ни_одним_текстом() -> None:
    """Ни `CREATE`, ни `DETACH`, ни `DROP` в срезе нет — ни текстом, ни вызовом."""
    дерево = _tree(MODULE_FILE)
    вызовы = _call_counts(дерево)
    for запрет in ("text", "execute", "exec_driver_sql"):
        assert вызовы.get(запрет, 0) == 0, f"слой зовёт {запрет}() — DDL в обход переносчика"
    запрещённые = (
        "create table",
        "alter table",
        "drop table",
        "detach",
        "attach",
        "truncate",
        "create index",
        "grant ",
        "revoke ",
        "partition by",
    )
    for строка in _literal_strings(дерево):
        низ = строка.lower()
        for запрет in запрещённые:
            assert запрет not in низ, (
                f"в исполняемом тексте слоя появился SQL {запрет!r}: {строка[:80]!r} — право "
                "менять схему принадлежит переносчику и роли-владельцу (`ADR-018`)"
            )
    assert "from sqlalchemy import" in _code(MODULE_FILE)
    assert "import text" not in _code(MODULE_FILE)


def test_переносчика_зовут_разрешёнными_атрибутами_и_ровно_одной_ddl_точкой() -> None:
    """Глагол записи один — `ensure_partitions`; счёт каталога — одна точка `missing_periods`."""
    дерево = _tree(MODULE_FILE)
    атрибуты = _carrier_attrs(дерево)
    посторонние = атрибуты - set(CARRIER_ATTRS_ALLOWED)
    assert not посторонние, (
        f"слой читает у переносчика неизвестное: {sorted(посторонние)} — второе место правила "
        "партиционирования заводится молча"
    )
    for глагол in ("detach_partition", "drop_partition", "attach_partition", "list_partitions"):
        assert глагол not in атрибуты, f"несвязанный с расписанием глагол {глагол} появился в срезе"
    вызовы = _call_counts(дерево)
    assert вызовы.get("ensure_partitions", 0) == 1, "DDL-точка обязана быть одна"
    assert (
        вызовы.get("missing_periods", 0) == 1
    ), "счёт каталога обязан быть одной точкой: первый и третий счёт зовут одно и то же правило"
    assert вызовы.get("measure_missing", 0) >= MIN_MEASURE_CALLS


def test_проверка_не_доводится_до_оператора_структурой_кода() -> None:
    """Ветвь `check` возвращается раньше вызова оператора: «проверили» не делает DDL."""
    дерево = _tree(MODULE_FILE)
    функция = _func(дерево, "run_coverage")
    строка_check = min(
        узел.lineno
        for узел in ast.walk(функция)
        if isinstance(узел, ast.Compare)
        and isinstance(узел.left, ast.Name)
        and узел.left.id == "tool"
        and any(
            isinstance(правый, ast.Name) and правый.id == "TOOL_CHECK"
            for правый in узел.comparators
        )
    )
    строка_ddl = max(
        узел.lineno
        for узел in ast.walk(функция)
        if isinstance(узел, ast.Attribute) and узел.attr == "ensure_partitions"
    )
    assert строка_check < строка_ddl, (
        f"различение `check` стоит на строке {строка_check}, а оператор — на {строка_ddl}: "
        "проверка получила бы право менять схему"
    )
    assert any(
        isinstance(узел, ast.Return) and строка_check < узел.lineno < строка_ddl
        for узел in ast.walk(функция)
    ), "между различением `check` и вызовом оператора обязано быть возвращение доклада"


def test_роль_требуют_до_подключения_а_адрес_не_аргумент_командной_строки() -> None:
    """`ensure` без объявленной роли отказывает до `create_engine`; новых флагов нет."""
    функция = _func(_tree(MODULE_FILE), "engine_for")
    строка_отказа = _raise_line(функция, setup.PARTITIONS_SETUP_ROLE_NOT_DECLARED)
    строка_движка = min(_call_lines(функция, "create_engine"))
    assert строка_отказа < строка_движка, (
        f"проверка роли на строке {строка_отказа}, движок создаётся на {строка_движка}: "
        "соединение ролью адреса уже поднято, а DDL всё равно отказало бы `42501`"
    )
    флаги = {
        узел.value
        for узел in ast.walk(_tree(MODULE_FILE))
        if isinstance(узел, ast.Constant)
        and isinstance(узел.value, str)
        and узел.value.startswith("--")
    }
    assert флаги == {"--tool", "--at", "--print-bounds"}, (
        f"у переносчика появились аргументы {sorted(флаги)}: адрес базы аргументом не подаётся "
        "(`ADR-004`), опережение и потолок вызовом не переназначаются (`ADR-098` п. 4)"
    )
    код = _code(MODULE_FILE)
    assert "os.environ" not in код, (
        "переменные читаются мимо конфигурации процесса: адрес обязан идти из секретного "
        "каталога (`ADR-004`)"
    )
    assert (
        "getenv" not in код
    ), "`getenv` обходит `Settings`: адрес обязан приходить из секретного каталога (`ADR-004`)"


def test_о_роли_мигратора_знают_конфигурация_alembic_разбор_адреса_и_этот_вызов() -> None:
    """Расширение реестра `ADR-018`: рантайм-процессы по-прежнему не выбирают себе роль.

    Хозяйский вызов из `scripts/` добавлен в перечень осознанно: у него нет права на DDL без
    роли-владельца, а compose выдаёт переменную только сервису `migrate`.
    """
    иглы = ("migration_db_user", "migration_url", "TBOT_MIGRATION_DB_USER")
    разрешено = {
        "packages/common/config.py",
        "packages/common/db.py",
        "scripts/partitions_setup.py",
    }
    виновники: list[str] = []
    for корень in ("apps", "packages", "scripts"):
        for путь in (ROOT / корень).rglob("*.py"):
            относительный = путь.relative_to(ROOT).as_posix()
            if относительный in разрешено or путь.name == "env.py":
                continue
            if any(игла in _code(путь) for игла in иглы):
                виновники.append(относительный)
    assert not виновники, (
        f"о роли-миграторе знают вне перечня {sorted(разрешено)}: {sorted(виновники)} — "
        "ограниченный процесс не должен выбирать себе роль-владельца схемы (`ADR-018`)"
    )
    состав = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    службы = состав["services"]
    держатели = {
        имя
        for имя, служба in службы.items()
        if isinstance(служба, dict)
        and "TBOT_MIGRATION_DB_USER" in str(служба.get("environment", {}))
    }
    assert держатели == {"migrate"}, (
        f"переменную роли-владельца получают службы {sorted(держатели)}: рантайм-контур не должен "
        "уметь выбирать роль-владельца (`ADR-018`)"
    )


def test_у_роли_приложения_нет_права_создавать_отношения_в_схеме() -> None:
    """Основание требования роли: `roles.sql` держит отзыв `CREATE` и не выдаёт его заново."""
    файл = _code(ROLES_SQL)
    assert "REVOKE CREATE ON SCHEMA public FROM tbot_app;" in файл
    assert "REVOKE CREATE ON SCHEMA public FROM PUBLIC;" in файл
    for строка in файл.splitlines():
        выдаёт = строка.strip().upper().startswith("GRANT") and "TO tbot_app" in строка
        assert not (
            выдаёт and "CREATE" in строка.upper()
        ), f"`roles.sql` выдаёт право CREATE роли приложения: {строка.strip()!r}"


# ─── числа границ ───────────────────────────────────────────────────────────────────────────


def test_числа_опережения_потолка_и_пола_не_дублируются_ни_в_слое_ни_в_ci() -> None:
    """Граница живёт в переносчике: шаг CI и слой читают её, а не переписывают (`ADR-081`)."""
    слой = " ".join(_literal_strings(_tree(MODULE_FILE)))
    for число in FORBIDDEN_BOUND_LITERALS:
        assert not re.search(
            rf"(?<![\d.]){число}(?![\d.])", слой
        ), f"слой продублировал границу {число} литералом"
    for job, имя in CI_STEPS:
        шаг, _ = _step(job, имя)
        тело = str(шаг.get("run", ""))
        for число in FORBIDDEN_BOUND_LITERALS:
            assert re.search(rf"(?<![\d:])\b{число}\b", тело) is None, (
                f"шаг {имя!r} держит границу {число} литералом: число уехало из единственного "
                "источника (`ADR-098` п. 4)"
            )
    код = _code(MODULE_FILE)
    for имя in (
        "carrier.DEFAULT_LOOKAHEAD_MONTHS",
        "carrier.MAX_PARTITION_MONTHS_PER_CALL",
        "carrier.MIN_PARTITION_MOMENT",
    ):
        assert имя in код, f"слой не читает границу {имя} у переносчика"


def test_границы_печатает_переносчик_раньше_момента_и_адреса() -> None:
    """`--print-bounds` не трогает ни конфигурацию, ни базу: числа видны без предпосылок."""
    функция = _func(_tree(MODULE_FILE), "run")
    строки_печати = _call_lines(функция, "bounds_lines")
    assert строки_печати, "в `run` нет вызова `bounds_lines`"
    строка_печати = min(строки_печати)
    глаголы = ("moment_of", "load_settings", "engine_for")
    строки_глаголов: list[int] = []
    for глагол in глаголы:
        строки = _call_lines(функция, глагол)
        assert строки, f"в `run` нет вызова `{глагол}`"
        строки_глаголов.append(min(строки))
    assert (
        tuple(len(_call_lines(функция, глагол)) for глагол in глаголы) == BOUNDS_CALL_COUNTS_150
    ), (
        "у глагола больше одного вызова в `run`: `min` перестаёт отвечать за край, и порядок "
        "перестаёт измеряться (`ADR-150`)"
    )
    вердикты = tuple(_pair_verdict_150(строка_печати, строка) for строка in строки_глаголов)
    assert вердикты == BOUNDS_VERDICTS_150, (
        f"печать границ (строка {строка_печати}) относительно глаголов {глаголы} дала {вердикты!r}: "
        "оператор без адреса и без роли не увидел бы чисел (`ADR-108` п. 2)"
    )
    assert len(вердикты) == MIN_PARTS_BOUNDS_VERDICTS_150, "вердиктов меры меньше названных"
    assert (
        sum(1 for слово in вердикты if слово == "на_одной_позиции") == MIN_PARTS_ORDER_TIES_150
    ), (
        "печать границ стоит на одной строке с обращением к конфигурации или к базе: порядок больше "
        "не измеряется позицией строки"
    )
    возвращения = [
        узел.lineno
        for узел in ast.walk(функция)
        if isinstance(узел, ast.Return) and строка_печати <= узел.lineno <= строка_печати + 2
    ]
    assert возвращения, "после печати границ нет возврата: `--print-bounds` дошёл бы до базы"
    функ = _func(_tree(MODULE_FILE), "bounds_lines")
    напечатано = " ".join(
        узел.value
        for узел in ast.walk(функ)
        if isinstance(узел, ast.Constant) and isinstance(узел.value, str)
    )
    for поле in ("месяцев_вперёд=", "потолок_месяцев_на_вызов=", "пол_момента="):
        assert поле in напечатано, f"доклад границ не называет {поле!r}"


# ─── тексты шагов CI ────────────────────────────────────────────────────────────────────────


def test_шаги_среза_в_ci_заперты_именами_и_исполняемыми_строками() -> None:
    """Четыре шага, их имена и команды — закрытый реестр: пропажа шага красит CI."""
    исполняемое = {
        CI_STEPS[0]: ["python scripts/partitions_setup.py --print-bounds"],
        CI_STEPS[1]: [
            "set -euo pipefail",
            'at="$(date -u +%Y-%m-%dT%H:%M:%S+00:00)"',
            'python scripts/partitions_setup.py --tool ensure --at "$at"',
            'python scripts/partitions_setup.py --tool check --at "$at"',
            "grep -q 'PARTITIONS_AHEAD_CREATED'",
            "grep -q 'PARTITIONS_AHEAD_KEPT'",
            "grep -q 'PARTITIONS_AHEAD_COVERED'",
            "grep -q 'создано=0'",
        ],
        CI_STEPS[2]: ["pytest tests/integration/test_partitions_setup_db.py"],
        CI_STEPS[3]: [
            "set -euo pipefail",
            'at="$(date -u +%Y-%m-%dT%H:%M:%S+00:00)"',
            "python /srv/tbot/scripts/partitions_setup.py --tool ensure",
            "python /srv/tbot/scripts/partitions_setup.py --tool check",
            "grep -q 'PARTITIONS_AHEAD_COVERED'",
        ],
    }
    assert len(исполняемое) == len(CI_STEPS), (
        f"реестр исполняемых строк покрывает {len(исполняемое)} записи на {len(CI_STEPS)} шагов: "
        "индекс `CI_STEPS` в ключе обязан различать шаги, иначе два шага сливаются в одну запись "
        "и исполняемая строка пропавшего шага не читается вовсе (`ADR-149`)"
    )
    for шаг_ключ, строки in исполняемое.items():
        шаг, _ = _step(*шаг_ключ)
        тело = str(шаг.get("run", ""))
        for строка in строки:
            assert строка in тело, f"шаг {шаг_ключ[1]!r} потерял исполняемую строку {строка!r}"


def test_роль_в_ci_объявлена_только_там_где_она_нужна() -> None:
    """Роль миграций мерится по **домену шагов**, а не сравнением одного флага (`ADR-150`).

    Мера читает `env` и исполняемую строку каждого шага обоих job'ов. Отметки четырёх шагов среза
    сверяются закрытым реестром составом, а число шагов с ролью — двумя независимыми счётами:
    реестром имён и суммой отметок. Прежняя половина утверждения держалась литералом `True` в паре
    «шаг ↔ ожидание без роли» и самой этой парой: названный открытый ряд `ADR-149` п. 4.5 —
    подмена `False → True` у шага наводки оставалась зелёной, потому что ожидания читались
    позициями перечня, а не доменом шагов.
    """
    домен = _all_ci_steps_150()
    assert len(домен) == MIN_PARTS_CI_DOMAIN_STEPS_150, (
        f"домен шагов CI = {len(домен)}: мера обязана видеть оба job'а целиком, иначе «роль только "
        "там, где нужно» становится утверждением о перечне среза"
    )
    assert {job for job, _, _, _ in домен} == set(
        JOBS_150
    ), "домен меры роли содержит job не из закрытого перечня, или названного job'а в дереве нет"
    assert (
        len({job for job, _, _, _ in домен}) == MIN_PARTS_CI_DOMAIN_JOBS_150
    ), "job'ов в домене не два: мера читает не оба конца цепи"
    assert len({имя for _, _, имя, _ in домен if имя}) == MIN_PARTS_NAMED_CI_STEPS_150, (
        f"названных шагов в домене не {MIN_PARTS_NAMED_CI_STEPS_150}: мера роли деградирует до "
        "безымянных шагов, и число шагов-носяющих роль перестаёт быть сопоставимым"
    )
    отметки = _role_marks_150(домен)
    assert len(отметки) == len(домен), "отметка роли получена не для каждого шага домена"
    карта = {(job, позиция): (в_env, в_run) for job, позиция, в_env, в_run in отметки}
    assert len(карта) == len(отметки), "пара (job, позиция) встречается дважды: шаг прочитан дважды"
    с_ролью = tuple((job, домен[позиция][2]) for job, позиция, в_env, _ in отметки if в_env)
    assert с_ролью == ROLE_ENV_STEP_NAMES_150, (
        f"роль-владелец объявлена у шагов {с_ролью!r}: значение обязан называть один шаг наводки, "
        "а у шагов печати, живых проб и стенда его нет вовсе (`ADR-018`, `ADR-004`)"
    )
    assert len(с_ролью) == MIN_PARTS_ROLE_ENV_STEPS_150, (
        f"шагов с ролью в `env` = {len(с_ролью)}: дубль роли означает второй DSN-секрет, а её "
        "пропажа означает, что переносчик в CI запускается ролью приложения"
    )
    assert sum(1 for _, _, _, в_run in отметки if в_run) == MIN_PARTS_ROLE_RUN_STEPS_150, (
        "роль migration переехала в исполняемую строку (`docker run -e`): значение попало бы в argv "
        "и в вывод прогона (`ADR-004`, `ADR-019`)"
    )
    среза: list[tuple[str, bool, bool]] = []
    for псевдоним, (job, имя) in STEP_ALIASES_150:
        совпадений = sum(1 for j, _, n, _ in домен if j == job and n == имя)
        assert совпадений == 1, (
            f"шаг {имя!r} job'а {job!r} встречается в домене {совпадений} раз: отметка роли этого "
            "шага перестала быть однозначной"
        )
        среза.append((псевдоним,) + карта[(job, _step_index_150(job, имя))])
    отметки_среза = tuple(среза)
    assert len(ROLE_MARKS_150) == MIN_PARTS_ROLE_MARKS_150, (
        f"записей отметки роли {len(ROLE_MARKS_150)} при границе {MIN_PARTS_ROLE_MARKS_150}: "
        "пустой или укороченный перечень переживает собственное снятие"
    )
    assert (
        len(среза) == MIN_PARTS_STEP_ALIASES_150
    ), "псевдонимов шагов не столько, сколько шагов среза: реестр отметок перестал покрывать домен"
    assert отметки_среза == ROLE_MARKS_150, (
        f"отметки роли шагов среза {отметки_среза!r} разошлись с реестром {ROLE_MARKS_150!r}: роль "
        "могла уехать из `env` в `run`, пропасть или появиться у чужого шага"
    )
    шаг_наводки, _ = _step(*CI_STEPS[1])
    assert шаг_наводки.get("env") == {ROLE_ENV_NAME: "tbot"}, (
        f"шаг наводки получил окружение {шаг_наводки.get('env')!r}: роль обязана быть названа "
        "именно здесь, а печать границ и `check` — без неё (`ADR-018`)"
    )
    for ключ in CI_STEPS:
        шаг, _ = _step(*ключ)
        assert "--db-url" not in str(шаг.get("run", "")), (
            f"шаг {ключ[1]!r} передаёт адрес базы аргументом: значение секрета попало бы в argv "
            "и в вывод (`ADR-004`, `ADR-019`)"
        )
        assert "--db-url" not in str(
            шаг.get("env")
        ), f"шаг {ключ[1]!r} объявляет адрес базы в окружении шага тем же способом"


def test_порядок_шагов_среза_в_jobe_миграции_заперт() -> None:
    """Порядок шагов мерится **вердиктом**, а не знаком сравнения двух номеров (`ADR-150`).

    Ослабление `Lt` до `LtE` на попарно различных позициях ничего не меняло — восемь зелёных
    рядов матрицы `ADR-149` (`K1645`, `K1646`, `K1647`, `K1648`, `K1649` этой проверки и `K1631`,
    `K1633`, `K1634` проверки печатных границ, журналы `journal-adr149w5-*.jsonl`): сравнение
    заменено арифметикой разности, случай равных позиций
    называется словом `на_одной_позиции`, а пары держат job — позиция шага считается внутри job'а.
    """
    позиции = _alias_positions_150()
    assert len(позиции) == MIN_PARTS_ORDER_POSITIONS_150, (
        f"позиций шагов прочитано {len(позиции)}: опора или шаг среза исчез из дерева, и охрана "
        "порядка молча превращается в утверждение о части домена"
    )
    пары = tuple(
        (job, левое, правое, _pair_verdict_150(позиции[(job, левое)], позиции[(job, правое)]))
        for job, левое, правое, _ in ORDER_PAIRS_150
    )
    assert len(пары) == MIN_PARTS_ORDER_PAIRS_150, "пар порядка прочитано меньше, чем названо"
    assert пары == ORDER_PAIRS_150, (
        f"порядок шагов разошёлся с реестром: факт {пары!r}, ожидание {ORDER_PAIRS_150!r} "
        "(наводка до миграций, живые пробы до наводки, печать границ после первой миграции)"
    )
    assert (
        sum(1 for пара in пары if пара[3] == "на_одной_позиции") == MIN_PARTS_ORDER_TIES_150
    ), "два шага стоят на одной позиции: порядок больше нельзя читать знаком сравнения"
    assert len(ORDER_VERDICTS_150) == MIN_PARTS_ORDER_VERDICT_WORDS_150, (
        "закрытый перечень вердиктов порядка изменился: третье слово обязано оставаться "
        "достижимым и названным"
    )


def test_мера_порядка_видит_подставные_позиции_150() -> None:
    """Посылка «позиции сравниваемых узлов различны» заперта подставными парами (`ADR-150`).

    На реальном дереве все позиции попарно различны, поэтому ослабление знака сравнения не меняло
    вердикт ни на одном ряду. Мера построена на разности и называет равные позиции отдельным
    словом, а этот контроль обязан уметь произнести все три слова.
    """
    подставные = ((5, 3), (3, 5), (4, 4))
    вердикты = tuple(_pair_verdict_150(левая, правая) for левая, правая in подставные)
    assert вердикты == ("после", "до", "на_одной_позиции"), (
        f"мера порядка на подставных позициях {подставные} дала {вердикты!r}: знак сравнения "
        "вернулся на место разности, и охрана порядка красна не будет"
    )
    assert len(вердикты) == MIN_PARTS_PROBE_VERDICTS_150, "подставных пар меньше названных"
    assert tuple(sorted(set(вердикты))) == tuple(sorted(set(ORDER_VERDICTS_150))), (
        "одно слово закрытого перечня вердиктов не производится ни одной парой: перечень живёт "
        "ради охраняемого состояния, а не ради числа"
    )


def test_мера_роли_видит_подставной_дубль_и_пропажу_150() -> None:
    """Мера роли обязана увидеть и дубль, и переезд в `run`, и пропажу (`ADR-150`).

    На живом дереве роль объявлена ровно у одного шага, и сравнение «реестр ↔ факт» на этом
    дереве не отличает меру от прежнего литерала `True`. Подставные состояния это различают.
    """
    подлог = (
        ("migrations", 0, "печать границ", {"env": {ROLE_ENV_NAME: "tbot"}, "run": "x"}),
        ("migrations", 1, "наводка окна", {"env": {ROLE_ENV_NAME: "tbot"}, "run": "x"}),
        ("migrations", 2, "живые пробы", {"env": {}, "run": f"docker run -e {ROLE_ENV_NAME}=tbot"}),
        ("migrations", 3, "партии на стенде", {"env": {}, "run": "x"}),
    )
    отметки = _role_marks_150(подлог)
    assert отметки == (
        ("migrations", 0, True, False),
        ("migrations", 1, True, False),
        ("migrations", 2, False, True),
        ("migrations", 3, False, False),
    ), (
        f"мера роли на подставных шагах дала {отметки!r}: отметка `run` или отметка `env` снята, "
        "и второй DSN-секрет в argv прошёл бы зелёным"
    )
    assert (
        sum(1 for запись in отметки if запись[2]) == MIN_PARTS_PROBE_ROLE_DUP_150
    ), "мера не видит дубль роли в `env`: второй шаг-владелец означает второй секретный DSN"
    assert (
        sum(1 for запись in отметки if запись[3]) == MIN_PARTS_PROBE_ROLE_RUN_150
    ), "мера не видит роль в исполняемой строке: значение уехало бы в argv прогона"


def test_помощники_мер_заперты_объявлениями_и_числом_вызовов_150() -> None:
    """Ни один помощник меры не становится копией другого: объявления и вызовы — два счёта."""
    дерево = ast.parse(GATE_FILE.read_text(encoding="utf-8"))
    имена = list(MEASURE_HELPER_NAMES_150)
    assert (
        len(set(имена)) == MIN_PARTS_MEASURE_HELPERS_150
    ), "перечень помощников меры содержит дубль имени: независимость второго счёта потеряна"
    объявления = {имя: 0 for имя in имена}
    вызовы = {имя: 0 for имя in имена}
    for узел in дерево.body:
        if isinstance(узел, ast.FunctionDef) and узел.name in объявления:
            объявления[узел.name] += 1
    for вызов in ast.walk(дерево):
        if not (isinstance(вызов, ast.Call) and isinstance(вызов.func, ast.Name)):
            continue
        if вызов.func.id in вызовы:
            вызовы[вызов.func.id] += 1
    for имя in имена:
        assert объявления[имя] == 1, (
            f"помощник {имя} объявлен {объявления[имя]} раз: второй счёт обязан быть независимым "
            "(приём `ADR-137`)"
        )
    for имя, ожидание in MEASURE_CALLS_150.items():
        assert вызовы[имя] == ожидание, (
            f"помощник {имя} вызван {вызовы[имя]} раз (ожидание {ожидание}): снятый вызов меры "
            "означает, что охрана вернулась к знаку сравнения или к литералу"
        )
    assert (
        sum(вызовы[имя] for имя in имена) == MIN_PARTS_MEASURE_CALLS_150
    ), "сумма вызовов помощников разошлась с суммой поимённых ожиданий"
    проверки = {
        узел.name
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef) and узел.name in set(MEASURE_CHECK_NAMES_150)
    }
    assert (
        len(проверки) == MIN_PARTS_MEASURE_CHECKS_150
    ), "проверок-посылок меньше названных: снятая проверка снимает и запертую посылку"
    утверждений = 0
    for узел in дерево.body:
        if isinstance(узел, ast.FunctionDef) and узел.name in проверки:
            утверждений += sum(1 for потомок in ast.walk(узел) if isinstance(потомок, ast.Assert))
    assert утверждений == MIN_PARTS_MEASURE_CHECK_ASSERTS_150, (
        f"высказываний внутри проверок-посылок {утверждений}: оглушённое или снятое высказывание "
        "не должно переживать собственное снятие"
    )


def test_шаг_стенда_идёт_сервисом_migrate_и_монтирует_scripts_без_права_записи() -> None:
    """Боевой образ, `USER` процесса и адрес из смонтированного секрета — как на площадке."""
    шаг, _ = _step(*CI_STEPS[3])
    сырое = str(шаг.get("run", ""))
    # переносы строк с обратным слэшем — часть записи shell, а не часть команды: нормализация
    # обязана убирать и слэш, иначе сравнение читало бы разметку вместо глаголов
    тело = " ".join(сырое.replace("\\", " ").split())
    assert '-v "$GITHUB_WORKSPACE/scripts:/srv/tbot/scripts:ro"' in тело, (
        "скрипты примонтированы на запись или не примонтированы вовсе: хозяйский скрипт не должен "
        "править рабочее дерево"
    )
    assert " run --rm " in тело, "шаг не создаёт одноразовый контейнер сервиса"
    assert (
        " migrate python /srv/tbot/scripts/partitions_setup.py --tool ensure" in тело
    ), "шаг идёт не сервисом `migrate`: роль-владелец приходит из состава, а не из шага"
    assert " migrate python /srv/tbot/scripts/partitions_setup.py --tool check" in тело, (
        "после наводки нет независимой проверки тем же составом: «оператор не упал» осталось бы "
        "неотличимым от «покрытие есть»"
    )
    assert (
        "grep -q 'PARTITIONS_AHEAD_COVERED'" in тело
    ), "шаг не читает вердикт строки доклада: зелёный стал бы зависимым от кода возврата"


# ─── половины среза ─────────────────────────────────────────────────────────────────────────


def test_оффлайновая_половина_держит_границу_числом_проб() -> None:
    """Снятая проба красит гейт: нижняя граница стоит ровно на замере среза."""
    имена = _test_names(UNIT_FILE)
    assert (
        len(имена) >= MIN_UNIT_TESTS
    ), f"проб оффлайна {len(имена)} при границе {MIN_UNIT_TESTS}: срез потерял проверку"


def test_живая_половина_названа_поимённо_и_исполняется_шагом() -> None:
    """Состав живых проб закрыт: пропажа пробы красит гейт, а не уменьшает число."""
    имена = _test_names(LIVE_FILE)
    assert sorted(имена) == sorted(
        LIVE_TEST_NAMES
    ), f"состав живых проб разошёлся: {sorted(set(имена) ^ set(LIVE_TEST_NAMES))}"
    assert len(имена) >= MIN_LIVE_TESTS
    код = _code(LIVE_FILE)
    assert "pg_get_expr" in код, (
        "живая половина потеряла независимый счёт каталога: границы разбирались бы тем кодом, "
        "который проверяется (`ADR-098` п. 14)"
    )
    assert "_BOUNDS_RE" in код, (
        "у живой половины нет собственного разбора `FOR VALUES`: сверка границ свалилась бы к "
        "сравнению с кодом переносчика"
    )
    assert "subprocess" in код, (
        "живая половина обязана звать переносчика процессом: разбор кода модуля не доказывает, "
        "что оператор получает тот же код возврата"
    )
    assert "partitions_setup.py" in код, "живая половина зовёт не переносчика окна партиций"
    assert (
        "TBOT_MIGRATION_DB_USER" in код
    ), "живая половина не передаёт роль переменной окружения: требование роли не измерялось бы"
    for маркер in (
        carrier.PARTITION_PRIVILEGE_DENIED,
        "ci_t204_r2_probe",
        "--print-bounds",
        # доказательство «дело в привилегиях» — каталог прав, а не текст сообщения драйвера
        # (`ADR-108` п. 12, находка 3)
        "rolcreate",
        "has_schema_privilege",
    ):
        assert маркер in код, f"живая половина потеряла маркер пробы {маркер!r}"
    низ = код.lower()
    for запрет in ("create table", "partition of", "alter table", "create index"):
        assert (
            запрет not in низ
        ), f"живая половина заводит партиции сама ({запрет}): наводить окно обязан переносчик"
    снимки = [строка for строка in код.splitlines() if "drop table" in строка.lower()]
    assert снимки, (
        "живая половина не убирает свои партиции: окно прогона пережило бы прогон и исказило бы "
        "последующие замеры"
    )
    for строка in снимки:
        assert (
            "partition_name" in строка
        ), f"живая половина снимает не партицию прогона: {строка.strip()!r}"
        assert "cascade" in строка.lower(), (
            f"снятие партиции прогона без `cascade` оставило бы висячее ограничение: "
            f"{строка.strip()!r}"
        )


def test_три_счёта_окна_видны_в_дереве_носителя() -> None:
    """Первый счёт — окно, второй — исходы оператора, третий — перечитка каталога."""
    дерево = _tree(MODULE_FILE)
    вызовы = _call_counts(дерево)
    assert вызовы.get("measure_missing", 0) >= MIN_MEASURE_CALLS, (
        "счётов каталога меньше, чем ветвей: снят первый или третий счёт, и «оператор не упал» "
        "начинает выглядеть как «покрытие есть» (`ADR-098` п. 8)"
    )
    assert вызовы.get("report_of", 0) >= MIN_REPORT_CALLS
    assert sum(1 for n in ast.walk(дерево) if isinstance(n, ast.Raise)) >= MIN_MODULE_RAISES
    класс = next(
        n for n in ast.walk(дерево) if isinstance(n, ast.ClassDef) and n.name == "CoverageReport"
    )
    проблем = sum(
        1
        for n in ast.walk(класс)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "append"
    )
    assert проблем >= MIN_POSTINIT_PROBLEMS, (
        f"сопряжений вердикта со счётами {проблем} при границе {MIN_POSTINIT_PROBLEMS}: доклад "
        "снова принял бы противоречивую комбинацию"
    )


def test_правый_край_окна_лежит_внутри_последнего_месяца() -> None:
    """Край окна выводится одной функцией и обязан лежать **внутри** последнего месяца.

    Находка первого живого прогона (`ADR-108` п. 12, находка 1): `periods_between` переносчика
    добавляет в окно месяц, в котором стоит `until`, а край `month_bounds(...)[1]` — это первый
    момент следующего месяца. Исполняемое окно оказывалось шире объявленного ровно на месяц, и
    три счёта доклада сходились между собой (`окно=4`, `до=5`, `создано=5`), расходясь с
    `expected_periods`. Проверка держит форму края, шаг отступления и запрет подставлять в `until`
    что-либо, кроме выведенного значения.
    """
    дерево = _tree(MODULE_FILE)
    функции = {узел.name: узел for узел in ast.walk(дерево) if isinstance(узел, ast.FunctionDef)}
    край = функции.get("window_right_edge")
    assert (
        край is not None
    ), "функция правого края окна исчезла: окно снова считается напрямую и край уезжает за месяц"
    возврат = next(узел for узел in ast.walk(край) if isinstance(узел, ast.Return))
    форма = возврат.value
    assert isinstance(
        форма, ast.BinOp
    ), "у функции края нет возвращаемого высказывания формы `конец месяца минус шаг`"
    assert isinstance(
        форма, ast.BinOp
    ), f"правый край окна больше не «конец месяца минус шаг»: {ast.unparse(форма)}"
    assert isinstance(форма.op, ast.Sub), (
        f"правый край окна перестал отступать от конца месяца: {ast.unparse(форма)} — прежний край "
        "это первый момент следующего месяца, и окно расширяется на месяц (`ADR-108` п. 12)"
    )
    assert isinstance(
        форма.right, ast.Name
    ), f"шаг отступления края перестал быть именованной границей: {ast.unparse(форма.right)}"
    assert (
        форма.right.id == "WINDOW_EDGE_STEP"
    ), "шаг отступления края переименован: число поехало бы молча"
    assert isinstance(
        форма.left, ast.Subscript
    ), f"край больше не выводится из `month_bounds(...)[1]`: {ast.unparse(форма.left)}"
    цели: list[tuple[ast.expr, ast.expr]] = []
    for узел in ast.walk(дерево):
        if isinstance(узел, ast.AnnAssign) and узел.value is not None:
            цели.append((узел.target, узел.value))
        elif isinstance(узел, ast.Assign):
            for цель_узла in узел.targets:
                цели.append((цель_узла, узел.value))
    объявления = [
        (цель, значение)
        for цель, значение in цели
        if isinstance(цель, ast.Name) and цель.id == "WINDOW_EDGE_STEP"
    ]
    assert (
        len(объявления) == 1
    ), f"объявлений шага края {len(объявления)}: второй источник числа появился в носителе"
    вызов_шага = объявления[0][1]
    assert isinstance(
        вызов_шага, ast.Call
    ), "шаг края перестал быть вызовом: это число, а не календарный шаг (`ADR-098` п. 6)"
    assert isinstance(
        вызов_шага.func, ast.Name
    ), "шаг края больше не выводится из календарной арифметики переносчика"
    assert (
        вызов_шага.func.id == "timedelta"
    ), "шаг края перестал быть шагом календарной арифметики (`ADR-098` п. 6)"
    микросекунды = [ключ for ключ in вызов_шага.keywords if ключ.arg == "microseconds"]
    assert микросекунды, "шаг края перестал измеряться микросекундами: шаг месяца съел бы окно"
    замер_шага = микросекунды[0].value
    assert isinstance(замер_шага, ast.Constant), "шаг края больше не число: сравнить с ним нельзя"
    assert isinstance(
        замер_шага.value, int
    ), f"шаг края обязан быть целым числом микросекунд, а не {замер_шага.value!r}"
    assert (
        замер_шага.value > 0
    ), "шаг края равен нулю: прежний край вернулся бы молча, вместе с находкой 1"

    for узел in ast.walk(дерево):
        if isinstance(узел, ast.Call):
            for ключ in узел.keywords:
                if ключ.arg == "until":
                    assert isinstance(ключ.value, ast.Name), (
                        f"в `until` подставлено не выведенное значение края: {ast.unparse(ключ.value)}"
                        " — прямой конец месяца расширяет окно на месяц (`ADR-108` п. 12)"
                    )
    окно = функции.get("coverage_window")
    assert окно is not None, "функция окна исчезла: счёт и наводка получили бы разные границы"
    assert any(
        isinstance(узел, ast.Call)
        and isinstance(узел.func, ast.Name)
        and узел.func.id == "window_right_edge"
        for узел in ast.walk(окно)
    ), "`coverage_window` больше не зовёт вывод края: появился бы второй источник границы"


def test_живая_половина_называет_окно_и_способ_завести_роль() -> None:
    """Живой файл сверяет каталог с объявленным окном и заводит роль утилитой, а не параметром.

    Две находки первого живого прогона (`ADR-108` п. 12): месяц вне окна (проверка каталога по
    объявленному перечню плюс месяцы сразу за ним) и попытка параметризовать `CREATE ROLE`,
    которая упирается в `syntax error at or near "$1"`. Знаки держатся закрытым перечнем: снятая
    половина живой проверки или прежняя форма DDL красят CI, а не тихо выпадают из прогона.
    """
    дерево = _tree(LIVE_FILE)
    имена_вызовов = {
        узел.func.id
        for узел in ast.walk(дерево)
        if isinstance(узел, ast.Call) and isinstance(узел.func, ast.Name)
    }
    атрибуты = {узел.attr for узел in ast.walk(дерево) if isinstance(узел, ast.Attribute)}
    строки = " ".join(
        узел.value
        for узел in ast.walk(дерево)
        if isinstance(узел, ast.Constant) and isinstance(узел.value, str)
    )
    for знак in LIVE_WINDOW_MARKS_108:
        if знак.startswith("sql."):
            assert знак.split(".")[1] in атрибуты, f"живая половина больше не использует {знак}"
        elif знак in имена_вызовов:
            continue
        else:
            assert знак in строки, f"живая половина перестала называть {знак!r}"
    assert "login password %s" not in строки, (
        "в живой половине снова `create role ... password %s`: база отвечает `syntax error at or "
        'near "$1"` — у `CREATE ROLE` параметров нет (`ADR-108` п. 12, находка 2)'
    )


def test_имена_слов_носителя_используются_и_не_менее_двух_раз() -> None:
    """Ни одно имя вердикта/кода/слова не живёт только объявлением."""
    счётчик = _word_name_counts(_tree(MODULE_FILE))
    тихие = {
        имя: счёт
        for имя, счёт in счётчик.items()
        if счёт < MIN_WORD_USES_EACH and имя not in WORDS_ALLOWED_SINGLE_USE
    }
    assert not тихие, (
        f"имена {sorted(тихие)} объявлены и больше не встречаются в носителе: ветвь снята, а "
        "перечень молчит"
    )
    лишние = {
        имя: счёт for имя, счёт in счётчик.items() if имя in WORDS_ALLOWED_SINGLE_USE and счёт != 1
    }
    assert not лишние, (
        f"имена {sorted(лишние)} из перечня законно одиночного использования встречаются иначе: "
        "исключение отстало от смысла — снимите его"
    )
    всего = sum(счётчик.values())
    assert всего >= MIN_WORD_NAME_USES, (
        f"употреблений слов-констант {всего} при границе {MIN_WORD_NAME_USES}: перечень разошёлся "
        "с кодом"
    )
    assert (
        len(счётчик) >= MIN_WORD_CONSTANT_NAMES
    ), f"слов-констант в носителе {len(счётчик)}: состав перечня сократился"


# ─── оформление ─────────────────────────────────────────────────────────────────────────────


def test_оформление_обязано_называть_решение_и_остаток() -> None:
    """ADR-108 держит перечни, коды, название остатка и честные границы среза."""
    assert ADR_FILE.is_file(), f"нет оформления среза: {ADR_FILE}"
    текст = ADR_FILE.read_text(encoding="utf-8")
    отметки = (
        "`ADR-098`",
        "`ADR-018`",
        "`ADR-003`",
        "`ADR-081`",
        "`TBOT_MIGRATION_DB_USER`",
        "`PARTITIONS_SETUP_ROLE_NOT_DECLARED`",
        "`PARTITIONS_AHEAD_UNVERIFIED`",
        "`PARTITION_PRIVILEGE_DENIED`",
        "`--print-bounds`",
        "`42501`",
        "`{0, 2, 3, 4}`",
        "`DEFAULT_LOOKAHEAD_MONTHS`",
        "`MAX_PARTITION_MONTHS_PER_CALL`",
        "планировщика",
        "матрица подмен",
        "`T-204`",
        "находка 1",
        "находка 2",
        "находка 3",
        "находка 4",
        "49716107381",
        "окно=4",
        "49720515966",
        "49723291104",
        "49725614498",
        "`a657b70`",
        "`7eba406`",
        "209",
        "забракована",
        "`K585`",
        "`N1005`",
        "`X748`",
        "`X1346`",
        "`X1963`",
        "`S051`",
        "`Z710`",
        "`N1027`",
        "`N2654а`",
    )
    найденные = [отметка for отметка in отметки if отметка in текст]
    assert (
        len(найденные) >= MIN_ADR_108_MARKERS
    ), f"оформление потеряло отметки: {sorted(set(отметки) - set(найденные))}"
    for честность in (
        "не снималась",
        "окон на площадке не было",
        "чекбокс `T-204` не снят",
        "подавлений не добавлено",
    ):
        assert честность in текст, f"оформление не называет границу или остаток: {честность!r}"
    assert ADR_NAME in _code(Path(__file__)), "гейт обязан называть своё оформление"


def test_таблица_границ_оформления_сверяется_с_константами_гейта() -> None:
    """Каждая граница гейта названа в таблице оформления и равна её клетке.

    Второй счёт (`ADR-107`): клетка `GATE_CHECKS` сверяется с фактическим числом проверок этого
    файла, иначе «граница» была бы договорённостью без замера.
    """
    текст = ADR_FILE.read_text(encoding="utf-8")
    строки = [
        строка
        for строка in текст.splitlines()
        if re.match(r"^\|\s*`?[A-Z][A-Z0-9_]*`?\s*\|\s*\*\*\d+\*\*", строка)
    ]
    assert (
        len(строки) >= MIN_DOC_TABLE_ROWS
    ), f"строк таблицы границ в оформлении {len(строки)} при границе {MIN_DOC_TABLE_ROWS}"
    клетки: dict[str, int] = {}
    for строка in строки:
        части = [часть.strip() for часть in строка.strip().strip("|").split("|")]
        имя = части[0].strip("`")
        try:
            значение = int(части[1].strip("* "))
        except ValueError:
            continue
        if имя in REGISTRY_MIN_108 or имя == "GATE_CHECKS":
            клетки[имя] = значение
    расхождения = {
        имя: (значение, клетки.get(имя))
        for имя, значение in REGISTRY_MIN_108.items()
        if клетки.get(имя) != значение
    }
    assert not расхождения, (
        f"клетки таблицы границ разошлись с константами гейта: {расхождения} — константа и "
        "оформление правятся одним срезом (приём `ADR-076`)"
    )
    фактических = _gate_checks()
    assert (
        клетки.get("GATE_CHECKS") == фактических
    ), f"клетка `GATE_CHECKS` = {клетки.get('GATE_CHECKS')}, а проверок в гейте {фактических}"
    assert (
        фактических >= MIN_GATE_CHECKS
    ), f"проверок гейта {фактических} при границе {MIN_GATE_CHECKS}"


def test_реестр_границ_гейта_согласован_с_именованными_константами() -> None:
    """Состав `REGISTRY_MIN_108` закрыт: снятая граница исчезает из реестра не молча."""
    assert set(REGISTRY_MIN_108) == {
        "MIN_UNIT_TESTS",
        "MIN_LIVE_TESTS",
        "MIN_GATE_CHECKS",
        "MIN_WORD_NAME_USES",
        "MIN_MODULE_RAISES",
        "MIN_POSTINIT_PROBLEMS",
        "MIN_MEASURE_CALLS",
        "MIN_REPORT_CALLS",
        "MIN_CARRIER_ATTRS",
        "MIN_ADR_108_MARKERS",
        "MIN_DOC_TABLE_ROWS",
        "MIN_WORD_CONSTANT_NAMES",
        "MIN_PRINTED_WORD_CLAIMS",
        "MIN_FINDING_PROBE_NAMES",
    }
    согласование = {
        "MIN_UNIT_TESTS": MIN_UNIT_TESTS,
        "MIN_LIVE_TESTS": MIN_LIVE_TESTS,
        "MIN_GATE_CHECKS": MIN_GATE_CHECKS,
        "MIN_WORD_NAME_USES": MIN_WORD_NAME_USES,
        "MIN_MODULE_RAISES": MIN_MODULE_RAISES,
        "MIN_POSTINIT_PROBLEMS": MIN_POSTINIT_PROBLEMS,
        "MIN_MEASURE_CALLS": MIN_MEASURE_CALLS,
        "MIN_REPORT_CALLS": MIN_REPORT_CALLS,
        "MIN_CARRIER_ATTRS": MIN_CARRIER_ATTRS,
        "MIN_ADR_108_MARKERS": MIN_ADR_108_MARKERS,
        "MIN_DOC_TABLE_ROWS": MIN_DOC_TABLE_ROWS,
        "MIN_WORD_CONSTANT_NAMES": MIN_WORD_CONSTANT_NAMES,
        "MIN_PRINTED_WORD_CLAIMS": MIN_PRINTED_WORD_CLAIMS,
        "MIN_FINDING_PROBE_NAMES": MIN_FINDING_PROBE_NAMES,
    }
    assert согласование == REGISTRY_MIN_108, "реестр и именованные константы границ разошлись"
    assert len(CI_STEPS) == 4, "состав шагов CI этого среза замкнут числом четыре"
    assert len(LIVE_TEST_NAMES) == MIN_LIVE_TESTS
    assert len(CARRIER_ATTRS_ALLOWED) == MIN_CARRIER_ATTRS


def test_написания_маски_и_источников_момента_отвечают_за_смысл_а_не_за_константу() -> None:
    """Маска обязана называть сокрытие, а источник момента — способ его получения.

    Закрытый реестр пар «имя константы → обязательный признак» держит pairing: перенести значение
    из одной константы в другую — отказ, а не эквивалентность. Отдельно проверяется, что признак
    стоит ровно у своей константы: иначе реестр пережил бы собственный переезд.
    """
    assert (
        len(PRINTED_WORD_CLAIMS_108) == MIN_PRINTED_WORD_CLAIMS
    ), "состав реестра печатных написаний размылся"
    имена = tuple(имя for имя, _ in PRINTED_WORD_CLAIMS_108)
    assert len(set(имена)) == len(имена), "одна константа не может отвечать дважды"
    значения = {имя: str(getattr(setup, имя)) for имя in имена}
    разошлось: dict[str, tuple[str, str]] = {}
    for имя, признак in PRINTED_WORD_CLAIMS_108:
        if признак not in значения[имя]:
            разошлось[имя] = (признак, значения[имя])
    assert not разошлось, (
        f"написание потеряло свой смысл: {разошлось} — маска называет сокрытие, а источник "
        "момента — способ его получить (`ADR-108` п. 14)"
    )
    чужие = {
        имя: признак
        for имя, признак in PRINTED_WORD_CLAIMS_108
        for прочее in имена
        if прочее != имя and признак in значения[прочее]
    }
    assert not чужие, f"признак переехал в чужое написание: {чужие}"


def test_пробы_по_находкам_матрицы_держатся_именами() -> None:
    """Снятая проба находки обязана красить отсутствием имени, а не только числом проб."""
    имена = _test_names(UNIT_FILE)
    assert len(FINDING_PROBE_NAMES_108) == MIN_FINDING_PROBE_NAMES
    потерянные = [имя for имя in FINDING_PROBE_NAMES_108 if имя not in имена]
    assert (
        not потерянные
    ), f"оффлайн потерял пробы, закрывающие находки матрицы подмен: {потерянные}"


def test_атрибуты_переносчика_не_превращаются_во_второй_интерфейс() -> None:
    """Слой читает у переносчика не больше перечня и не меньше нужного."""
    атрибуты = _carrier_attrs(_tree(MODULE_FILE))
    assert {
        "ensure_partitions",
        "missing_periods",
        "month_bounds",
        "period_of",
    } <= атрибуты, f"слой разучился звать нужные глаголы переносчика: {sorted(атрибуты)}"
    assert len(атрибуты) == MIN_CARRIER_ATTRS, (
        f"атрибутов переносчика {len(атрибуты)} при границе {MIN_CARRIER_ATTRS}: "
        "срез стал читать правила партиционирования сам"
    )
    assert len(CARRIER_ATTRS_ALLOWED) == MIN_CARRIER_ATTRS, (
        f"граница числа атрибутов ({MIN_CARRIER_ATTRS}) и закрытый перечень глаголов "
        f"({len(CARRIER_ATTRS_ALLOWED)}) разошлись"
    )


def test_в_файлах_среза_нет_подавлений_проверок() -> None:
    """База подавлений этого среза — ноль (тот же запрет, что у прежних срезов)."""
    подавления = ("no" + "qa", "pragma:" + " no cover", "no" + " sec", "type:" + " ignore")
    виновники: list[str] = []
    for путь in (MODULE_FILE, UNIT_FILE, LIVE_FILE, Path(__file__)):
        for номер, строка in enumerate(путь.read_text(encoding="utf-8").splitlines(), start=1):
            if any(признак in строка for признак in подавления):
                виновники.append(f"{путь.name}:{номер}")
    assert not виновники, f"в файлах среза появились подавления: {виновники}"


# ─── текстовая половина: держатели чисел и границ (`ADR-149`) ───────────────────────────────


def test_числа_текстовой_половины_держатся_двумя_независимыми_счётами_149() -> None:
    """Числа узлов оффлайновой половины и самого гейта — двумя счётцами и знаком равенства.

    Счётцы независимы: первый идёт обходом `ast.walk`, второй — итеративным спуском со стеком
    и `ast.walk` не зовёт. Равенства само по себе мало: второй счёт мог бы быть присвоен
    первому, поэтому заперты объявления помощников, их вызовы и прямой перенос значения
    (приём `ADR-137`).

    Что краснеет от этих чисел: снятая целиком проверка, сведённое к `pass` тело держателя,
    оглушённое до `True` высказывание с потерей сравнения и снятый элемент литерала
    (приёмы `ADR-118`, `ADR-131`, `ADR-134`, `ADR-138`).
    """
    первый_офф = _node_facts_walk(UNIT_FILE)
    второй_офф = _node_facts_stack(UNIT_FILE)
    первый_гейт = _node_facts_walk(GATE_FILE)
    второй_гейт = _node_facts_stack(GATE_FILE)
    разошлось: list[str] = []
    if первый_офф != второй_офф:
        разошлось.append(
            f"офлайновая половина: два счётца разошлись: {первый_офф} против {второй_офф}"
        )
    if первый_гейт != второй_гейт:
        разошлось.append(f"гейт: два счётца разошлись: {первый_гейт} против {второй_гейт}")
    assert not разошлось, "; ".join(разошлось)

    цифры = второй_офф
    assert цифры["checks"] == MIN_PARTS_OFFLINE_CHECKS_149, (
        f"проверок в оффлайновой половине {цифры['checks']} при границе "
        f"{MIN_PARTS_OFFLINE_CHECKS_149}: снятая проверка"
    )
    assert цифры["asserts"] == MIN_PARTS_OFFLINE_ASSERTS_149, (
        f"утверждений в оффлайновой половине {цифры['asserts']} при границе "
        f"{MIN_PARTS_OFFLINE_ASSERTS_149}: снятое или оглушённое утверждение"
    )
    assert цифры["compares"] == MIN_PARTS_OFFLINE_COMPARES_149, (
        f"сравнений в оффлайновой половине {цифры['compares']} при границе "
        f"{MIN_PARTS_OFFLINE_COMPARES_149}: снятое сравнение"
    )
    assert цифры["literal_elements"] == MIN_PARTS_OFFLINE_LITERAL_ELEMENTS_149, (
        f"элементов литералов в оффлайновой половине {цифры['literal_elements']} при границе "
        f"{MIN_PARTS_OFFLINE_LITERAL_ELEMENTS_149}: снятый элемент кортежа или списка"
    )
    assert цифры["boolops"] == MIN_PARTS_OFFLINE_BOOLS_149, (
        f"связок в оффлайновой половине {цифры['boolops']} при границе "
        f"{MIN_PARTS_OFFLINE_BOOLS_149}"
    )

    цифры = второй_гейт
    assert цифры["checks"] == MIN_PARTS_GATE_CHECKS_149, (
        f"проверок в гейте {цифры['checks']} при границе {MIN_PARTS_GATE_CHECKS_149}: "
        "снятая проверка гейта"
    )
    assert цифры["asserts"] == MIN_PARTS_GATE_ASSERTS_149, (
        f"утверждений в гейте {цифры['asserts']} при границе {MIN_PARTS_GATE_ASSERTS_149}: "
        "оглушённое утверждение внутри держателя (приём `ADR-138`)"
    )
    assert (
        цифры["compares"] == MIN_PARTS_GATE_COMPARES_149
    ), f"сравнений в гейте {цифры['compares']} при границе {MIN_PARTS_GATE_COMPARES_149}"
    assert цифры["literal_elements"] == MIN_PARTS_GATE_LITERAL_ELEMENTS_149, (
        f"элементов литералов в гейте {цифры['literal_elements']} при границе "
        f"{MIN_PARTS_GATE_LITERAL_ELEMENTS_149}: снятый элемент закрытого реестра"
    )
    assert (
        цифры["boolops"] == MIN_PARTS_GATE_BOOLS_149
    ), f"связок в гейте {цифры['boolops']} при границе {MIN_PARTS_GATE_BOOLS_149}"

    дерево = _file_tree(GATE_FILE)
    объявления = [
        узел.name
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef)
        and узел.name in ("_node_facts_walk", "_node_facts_stack")
    ]
    assert объявления == [
        "_node_facts_walk",
        "_node_facts_stack",
    ], f"объявлений помощников двух счётов: {объявления} (ожидалось {MIN_PARTS_HOLDER_HELPERS_149})"
    второй_помощник = _func(дерево, "_node_facts_stack")
    запрещённые = [
        ast.unparse(узел)
        for узел in ast.walk(второй_помощник)
        if (isinstance(узел, ast.Attribute) and ast.unparse(узел) == "ast.walk")
        or (isinstance(узел, ast.Name) and узел.id == "_node_facts_walk")
    ]
    assert запрещённые == [], f"второй счёт читает обход первого помощника: {запрещённые}"
    тело = _func(дерево, "test_числа_текстовой_половины_держатся_двумя_независимыми_счётами_149")
    вызовы = [
        узел.func.id
        for узел in ast.walk(тело)
        if isinstance(узел, ast.Call)
        and isinstance(узел.func, ast.Name)
        and узел.func.id in ("_node_facts_walk", "_node_facts_stack")
    ]
    assert вызовы.count("_node_facts_walk") == MIN_PARTS_HOLDER_CALLS_149 // 2, (
        f"первый помощник вызван {вызовы.count('_node_facts_walk')} раза при норме "
        f"{MIN_PARTS_HOLDER_CALLS_149 // 2}"
    )
    assert вызовы.count("_node_facts_stack") == MIN_PARTS_HOLDER_CALLS_149 // 2, (
        f"второй помощник вызван {вызовы.count('_node_facts_stack')} раза при норме "
        f"{MIN_PARTS_HOLDER_CALLS_149 // 2}"
    )
    переносы = [
        ast.unparse(узел)
        for узел in ast.walk(тело)
        if isinstance(узел, ast.Assign)
        and len(узел.targets) == 1
        and isinstance(узел.targets[0], ast.Name)
        and isinstance(узел.value, ast.Name)
        and узел.targets[0].id.startswith("второй")
        and узел.value.id.startswith("первый")
    ]
    assert переносы == [], f"второй счёт присвоен первому прямо: {переносы}"


def test_границы_этого_среза_перечислены_и_держатся_равенством_149() -> None:
    """Каждая граница этого среза названа закрытым перечнем и держится знаком равенства.

    Имя границы обязано стоять операндом сравнения `==`/`!=`: перевод на «не меньше» красит
    CI (приём `EQUALITY_FLOORS_112`/`EQUALITY_FLOORS_118`). Пустой перечень не переживает
    собственное снятие: его размер сверен числом, а состав — реестром значений (приём `ADR-145`).
    """
    assert len(FLOOR_NAMES_149) == MIN_PARTS_FLOOR_NAMES_149, (
        f"имён границ в перечне {len(FLOOR_NAMES_149)} при границе " f"{MIN_PARTS_FLOOR_NAMES_149}"
    )
    assert len(set(FLOOR_NAMES_149)) == len(FLOOR_NAMES_149), "в перечне границ дубли имён"
    assert set(REGISTRY_MIN_149) == set(FLOOR_NAMES_149) | set(
        HOLDER_FLOOR_NAMES_149
    ), "реестр значений и перечень границ разошлись по составу"

    дерево = _file_tree(GATE_FILE)
    знаки: dict[str, set[str]] = {имя: set() for имя in FLOOR_NAMES_149}
    for узел in ast.walk(дерево):
        if not isinstance(узел, ast.Compare):
            continue
        имена = {о.id for о in [узел.left, *узел.comparators] if isinstance(о, ast.Name)}
        задеты = имена & set(знаки)
        if not задеты:
            continue
        знак = type(узел.ops[0]).__name__
        for имя in задеты:
            знаки[имя].add(знак)
    без_равенства = sorted(имя for имя, набор in знаки.items() if "Eq" not in набор)
    assert без_равенства == [], f"границы держатся не равенством: {без_равенства}"

    assert len(LIVE_WINDOW_MARKS_108) == MIN_PARTS_LIVE_WINDOW_MARKS_149, (
        f"знаков живой половины {len(LIVE_WINDOW_MARKS_108)} при границе "
        f"{MIN_PARTS_LIVE_WINDOW_MARKS_149}: снятый знак перестал что-либо значить"
    )
    assert len(FORBIDDEN_BOUND_LITERALS) == MIN_PARTS_FORBIDDEN_LITERALS_149, (
        f"запрещённых граничных литералов {len(FORBIDDEN_BOUND_LITERALS)} при границе "
        f"{MIN_PARTS_FORBIDDEN_LITERALS_149}: снятый запрет молча разрешает литерал в шаге CI"
    )

    имена_проверок = set(_test_names(GATE_FILE))
    потерянные = sorted(set(HOLDER_CHECK_NAMES_149) - имена_проверок)
    assert потерянные == [], f"проверки-держатели этого среза пропали: {потерянные}"
    assert len(HOLDER_CHECK_NAMES_149) == MIN_PARTS_HOLDER_CHECKS_149, (
        f"имён держателей в перечне {len(HOLDER_CHECK_NAMES_149)} при границе "
        f"{MIN_PARTS_HOLDER_CHECKS_149}"
    )
    внутри = 0
    for имя in HOLDER_CHECK_NAMES_149:
        внутри += _holder_asserts_149(GATE_FILE, имя)
    assert внутри == MIN_PARTS_HOLDER_ASSERTS_149, (
        f"утверждений внутри проверок-держателей {внутри} при границе "
        f"{MIN_PARTS_HOLDER_ASSERTS_149}"
    )
    assert (
        внутри <= MIN_PARTS_GATE_ASSERTS_149
    ), "счёт утверждений целого файла меньше суммы утверждений внутри держателей"


def test_объявленные_границы_гейта_сходятся_с_реестрами_двумя_счётами_149() -> None:
    """У собственных границ гейта два независимых счёта: `globals()` и обход дерева.

    Снятая или переименованная граница исчезает из обоих счётов одновременно, а объявленная
    граница, не попавшая в закрытый реестр, красит CI (находка `ADR-136` про две дыры
    держателя таблицы границ; приём `ADR-141` «числа самого гейта заперты равенством»).
    """
    из_модуля = {имя for имя in globals() if имя.startswith("MIN_") or имя.startswith("MAX_")}
    дерево = _file_tree(GATE_FILE)
    из_дерева: set[str] = set()
    for узел in дерево.body:
        if isinstance(узел, ast.AnnAssign) and isinstance(узел.target, ast.Name):
            if узел.target.id.startswith("MIN_") or узел.target.id.startswith("MAX_"):
                из_дерева.add(узел.target.id)
        elif isinstance(узел, ast.Assign):
            for цель in узел.targets:
                if isinstance(цель, ast.Name) and (
                    цель.id.startswith("MIN_") or цель.id.startswith("MAX_")
                ):
                    из_дерева.add(цель.id)
    assert (
        из_модуля == из_дерева
    ), f"два счёта объявленных границ разошлись: {sorted(из_модуля ^ из_дерева)}"
    assert len(из_модуля) == MIN_PARTS_GATE_FLOOR_VALUES_149, (
        f"объявленных границ {len(из_модуля)} при границе " f"{MIN_PARTS_GATE_FLOOR_VALUES_149}"
    )
    реестры = set(REGISTRY_MIN_108) | set(REGISTRY_MIN_149)
    легаси = set(GATE_LEGACY_FLOORS_149)
    assert len(легаси) == MIN_PARTS_LEGACY_FLOORS_149, (
        f"названных объявленных границ вне реестров {len(легаси)} при границе "
        f"{MIN_PARTS_LEGACY_FLOORS_149}: перечень пережил собственное снятие"
    )
    assert not (реестры & легаси), f"граница названа дважды: {sorted(реестры & легаси)}"
    assert из_модуля == реестры | легаси, (
        f"граница объявлена и не перечислена в реестрах (или наоборот): "
        f"{sorted(из_модуля ^ (реестры | легаси))}"
    )
    потерявшие_легаси = sorted(имя for имя in легаси if имя not in globals())
    assert потерявшие_легаси == [], (
        f"названная граница вне реестров исчезла из гейта: {потерявшие_легаси} — "
        "её снятие обязано снять и запись перечня"
    )
    разошлось = [
        имя for имя, значение in REGISTRY_MIN_108.items() if globals()[имя] != значение
    ] + [имя for имя, значение in REGISTRY_MIN_149.items() if globals()[имя] != значение]
    assert разошлось == [], f"реестр значений разошёлся с константами гейта: {разошлось}"
