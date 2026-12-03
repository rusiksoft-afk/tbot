"""Контракт штампа сборки: имена, значения и честный `unknown` (`T-720`, `ADR-042`, `TZ` §12.2).

Задача появилась из замера на площадке: ряд `tbot_build_info` докладывается обоими боевыми
процессами, метки строки `§12.2` на месте, а значения — `revision="unknown"`,
`build_time="unknown"`, `version="0.0.0"` (`docs/acceptance/t-717-rollback-rto-and-deploy.md` §7).
То есть проверка «метка есть» не отличалась от «значение есть». Отсюда и набор проверок: значение
сверяется с хэшем прогона (job `compose-smoke`), а имена — со всеми местами, где они обязаны
совпасть. Расхождение имени build-аргумента с именем, которое читает процесс, не роняет ни сборку,
ни compose, ни процесс: оно даёт зелёный прогон с `unknown` в метрике.

Заодно здесь держатся три границы:

* штамп — **не конфигурация**: поля `Settings` у него нет, и переменные образа не имеют права
  ломать загрузку конфига (`packages/common/config.py` живёт с `extra="forbid"`);
* отсутствие штампа — **отказ, а не подделка**: датой файла, `mtime` слоя или временем запуска
  процесса значение не заменяется;
* норму меток ряда реестр `packages/common/metric_catalog.py` не размывает: имена те же, что
  принимались `T-007` и поправкой 2 к `ADR-039`.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest

from packages.common import build_stamp, metric_catalog
from packages.common.config import Settings, load_settings
from tests.paths import DOCKERFILE, ROOT, load_compose_yaml

COMPOSE_OVERRIDE = ROOT / "deploy" / "compose.override.yaml"
CI_FILE = ROOT / ".github" / "workflows" / "ci.yml"
IMAGE_FILE = ROOT / ".github" / "workflows" / "image.yml"
PYPROJECT = ROOT / "pyproject.toml"
APPS_DIR = ROOT / "apps"

#: Эталонные валидные значения: нужны, чтобы проверить независимость двух полей штампа — испорченное одно не имеет права прятать второе.
VALID_COMMIT = "0dd7f7208e85c0a5de42071b2477c73906fee597"
VALID_BUILD_TIME = "2026-12-03T05:25:56Z"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# ─────────────────── одно значение имени для всех мест сборки ───────────────────


def test_имена_штампа_объявлены_в_докерфайле_и_попадают_в_окружение_образа() -> None:
    """`ARG` без `ENV` — штамп живёт только во время сборки и до процесса не доходит.

    Ровно так и было до `T-720`: значений в образе не было вовсе. Поэтому проверяется пара:
    аргумент объявлен (со значением по умолчанию `unknown`) и то же имя записано в окружение.
    """
    dockerfile = _read(DOCKERFILE)
    for name in (build_stamp.BUILD_COMMIT_ENV, build_stamp.BUILD_TIME_ENV):
        assert re.search(rf"^ARG {name}=unknown$", dockerfile, re.MULTILINE), (
            f"в deploy/Dockerfile нет build-аргумента {name} со значением по умолчанию unknown: "
            "сборка без аргумента (ручная, локальный стенд) обязана оставаться нештампованной"
        )
        assert f"{name}=${{{name}}}" in dockerfile, (
            f"build-аргумент {name} не попадает в окружение образа: процесс его не увидит, "
            "а ряд соберётся из значений по умолчанию"
        )


def test_имя_штампа_в_боевой_сборке_совпадает_с_именем_из_кода() -> None:
    """Workflow `Image` обязан подавать те же имена, что читает `packages.common.build_stamp`.

    Значение коммита — `github.sha` прогона, из которого собран образ: иначе приёмка «`commit`
    равен коммиту сборки» невыполнима. Время сборки обязано приходить из вывода отдельного шага:
    `run`-шаги не наследуют переменные друг у друга (`ADR-040` поправка 2 п. 1), и общее состояние
    между шагами живёт в `$GITHUB_OUTPUT`.
    """
    image = _read(IMAGE_FILE)
    _, _, args = image.partition("build-args:")
    assert args, "в image.yml нет блока build-args — образам нечем штамповаться"
    assert (
        f"{build_stamp.BUILD_COMMIT_ENV}=${{{{ github.sha }}}}" in args
    ), "в build-args нет хэша коммита прогона: значение commit нельзя сверить с коммитом сборки"
    assert f"{build_stamp.BUILD_TIME_ENV}=${{{{ steps." in args, (
        "в build-args нет времени сборки из вывода шага: время «на глаз» или из даты файла — "
        "подделка вместо замера"
    )
    assert "GITHUB_OUTPUT" in image, (
        "шаг штампа не пишет значение в GITHUB_OUTPUT: переменная из run-шага до следующего "
        "шага не доживает, и build-аргумент остался бы пустым"
    )


def test_каждый_блок_сборки_dev_дополнения_несёт_оба_имени_штампа() -> None:
    """compose берёт build-аргументы только из `args` своего сервиса: «один общий блок» не работает.

    `docker compose build` собирает пять образов (четыре процесса и `migrate`). Если у одного из
    них имён нет, процесс стартует с `unknown`, и это видно только по метрике поднятого стенда.
    """
    services: dict[str, Any] = load_compose_yaml(COMPOSE_OVERRIDE)["services"]
    built = [
        name for name, spec in services.items() if isinstance(spec, dict) and spec.get("build")
    ]
    assert built, "в dev-дополнении не осталось ни одной сборки"
    for name in built:
        args = services[name]["build"].get("args", {})
        assert isinstance(args, dict), f"{name}: args сборки должны быть отображением"
        for env_name in (build_stamp.BUILD_COMMIT_ENV, build_stamp.BUILD_TIME_ENV):
            assert args.get(env_name) == "${" + env_name + ":-unknown}", (
                f"сервис {name}: {env_name} обязан брать значение из окружения шага с честным "
                "умолчанием unknown (локальная сборка без переменных остаётся нештампованной)"
            )


def test_стенд_ci_штампуется_хэшем_прогона_и_сверяет_значение_в_metrics() -> None:
    """Приёмка `T-720`: job `compose-smoke` читает `/metrics` стенда и сверяет `commit` с SHA.

    До `T-720` стенд доказывал готовность процессов, но не значения ряда. Сравнение обязано быть
    по значению, а не по наличию метки: метки были на месте и раньше. Покрыты три процесса
    стенда: у ряда из четырёх выгрузок свой ряд на каждый процесс.
    """
    ci = _read(CI_FILE)
    assert (
        f'export {build_stamp.BUILD_COMMIT_ENV}="$GITHUB_SHA"' in ci
    ), "job compose-smoke не штампует сборку хэшем прогона: сверять commit будет нечем"
    assert (
        f"export {build_stamp.BUILD_TIME_ENV}=" in ci
    ), "job compose-smoke не передаёт время сборки: значение build_time осталось бы unknown"
    assert "tbot_build_info{" in ci, "в compose-smoke нет разбора ряда tbot_build_info"
    for probe in ("probe_stamp web 8080", "probe_stamp engine 9101", "probe_stamp jobs 9103"):
        assert probe in ci, f"в compose-smoke нет пробы {probe}: этот процесс стенда не проверяется"


# ─────────────────────────── значение: честный unknown ───────────────────────────


def test_штамп_из_окружения_переносится_в_аргументы_ряда_без_изменений() -> None:
    """Значения из образа попадают в `set_build_info` без переименования и без «улучшения».

    Ключи словаря — параметры `set_build_info`, поэтому точка входа процесса вызывает
    `set_build_info(**_BUILD, contour=…)` как раньше.
    """
    env = {
        build_stamp.BUILD_COMMIT_ENV: "0dd7f7208e85c0a5de42071b2477c73906fee597",
        build_stamp.BUILD_TIME_ENV: "2026-12-03T05:25:56Z",
    }
    stamp = build_stamp.read_build_stamp(env)
    assert stamp["revision"] == env[build_stamp.BUILD_COMMIT_ENV], (
        "значение commit не перенеслось в revision: у ряда два имени метки, псевдонимов у `Info` "
        "нет, поэтому значение записывается дважды (`ADR-039` поправка 2)"
    )
    assert stamp["build_time"] == env[build_stamp.BUILD_TIME_ENV]
    assert set(stamp) == {
        "version",
        "revision",
        "build_time",
    }, "набор ключей не совпал с параметрами set_build_info — вызов **_BUILD развалится"


def test_без_штампа_значение_остаётся_unknown_а_не_выдуманным_замером() -> None:
    """Ручная сборка, локальный стенд и образ до `T-720` не имеют права выглядеть штампированными.

    Пустая строка — это не «переменной нет», а нераскрытый шаблон workflow или `ARG` без значения:
    Docker подставляет пустое значение молча. Все формы сворачиваются в один честный `unknown`.
    """
    for env in (
        {},
        {build_stamp.BUILD_COMMIT_ENV: "", build_stamp.BUILD_TIME_ENV: ""},
        {
            build_stamp.BUILD_COMMIT_ENV: build_stamp.UNKNOWN,
            build_stamp.BUILD_TIME_ENV: build_stamp.UNKNOWN,
        },
        {build_stamp.BUILD_COMMIT_ENV: "   ", build_stamp.BUILD_TIME_ENV: "  "},
    ):
        stamp = build_stamp.read_build_stamp(env)
        assert (
            stamp["revision"] == build_stamp.UNKNOWN
        ), f"форма {env!r}: commit обязан быть unknown"
        assert stamp["build_time"] == build_stamp.UNKNOWN, (
            f"форма {env!r}: время сборки подменяется выдуманным значением (датой файла, mtime "
            "слоя или временем запуска процесса)"
        )


@pytest.mark.parametrize(
    "commit",
    [
        "refs/heads/main",
        "main",
        "HEAD",
        "0DD7F7208E85C0A5DE42071B2477C73906FEE597",
        "0dd7f7",
        "4740235 (run Image 47039852312)",
        "0dd7f7208e85c0a5de42071b2477c73906fee5976",
        "0dd7f7208e85c0a5de42071b2477c73906fee59g",
    ],
    ids=[
        "ссылочное имя",
        "имя ветки",
        "ссылочное имя HEAD",
        "верхний регистр",
        "короче семи символов",
        "sha с припиской из текста пина",
        "длиннее 40 символов",
        "не шестнадцатеричный символ",
    ],
)
def test_commit_не_по_форме_сворачивается_в_unknown(commit: str) -> None:
    """Мусорное значение ревизии — отказ, а не правдоподобная метка.

    Ошибка в workflow (подстанов имени ветки вместо хэша коммита) обязана становиться красным
    прогоном `compose-smoke`, а не рядом, который выглядит как «сборка из ветки main». Валидное
    время сборки при этом не теряется: поля штампа независимы.
    """
    stamp = build_stamp.read_build_stamp(
        {build_stamp.BUILD_COMMIT_ENV: commit, build_stamp.BUILD_TIME_ENV: VALID_BUILD_TIME}
    )
    assert stamp["revision"] == build_stamp.UNKNOWN, f"commit {commit!r} прошёл как штамп"
    assert (
        stamp["build_time"] == VALID_BUILD_TIME
    ), "испорченный commit утянул за собой валидное время сборки"


@pytest.mark.parametrize(
    "build_time",
    [
        "2026-12-03T05:25:56+05:00",
        "2026-12-03T05:25:56",
        "2026-12-03 05:25:56",
        "2026-12-3T05:25:56Z",
        "1764739556",
        "сегодня утром",
    ],
    ids=[
        "смещение вместо Z",
        "без отметки зоны",
        "формат без T",
        "месяц из одной цифры",
        "секунды эпохи",
        "человеческая фраза",
    ],
)
def test_время_не_по_форме_сворачивается_в_unknown(build_time: str) -> None:
    """Время сборки обязано быть UTC с явным `Z` — иначе метка неотличима от времени запуска.

    Секунды эпохи и локальное время без зоны отвергаются намеренно: ряд `tbot_build_info` читают
    как факт сборки, а «когда процесс поднялся» и «когда образ собрали» — разные утверждения.
    Испорченное время не имеет права прятать валидный commit.
    """
    stamp = build_stamp.read_build_stamp(
        {build_stamp.BUILD_COMMIT_ENV: VALID_COMMIT, build_stamp.BUILD_TIME_ENV: build_time}
    )
    assert stamp["build_time"] == build_stamp.UNKNOWN, f"build_time {build_time!r} прошёл как штамп"
    assert stamp["revision"] == VALID_COMMIT, "испорченное время утянуло в unknown валидный commit"


def test_семизначное_имя_коммита_признаётся_штампом() -> None:
    """История пинов ссылается на коммиты семью символами — короткая форма легальна.

    Отклонять её означало бы красить прогон, честно собранный из короткого имени (`git rev-parse
    --short HEAD`). Граница закрыта перечнем 7…40 шестнадцатеричных символов.
    """
    stamp = build_stamp.read_build_stamp(
        {
            build_stamp.BUILD_COMMIT_ENV: "4740235",
            build_stamp.BUILD_TIME_ENV: "2026-12-03T05:25:56Z",
        }
    )
    assert stamp["revision"] == "4740235"
    assert stamp["build_time"] == "2026-12-03T05:25:56Z"


# ─────────────────────── штамп — не конфигурация процесса ───────────────────────


def test_переменные_штампа_не_ломают_загрузку_конфигурации(monkeypatch: pytest.MonkeyPatch) -> None:
    """`Settings` живёт с `extra="forbid"`, а образ несёт `TBOT_`-переменные вне перечня полей.

    Замер на закреплённых версиях (`pydantic-settings 2.6.1`, `pydantic 2.9.2`): неизвестная
    переменная префикса `TBOT_` игнорируется. Так в образе уже живёт `TBOT_APP`
    (`deploy/Dockerfile`), и процессы под ней работают на площадке. Проверка нужна не потому, что
    поведение известно, а потому что оно чужое для нашего конфига: если версия `pydantic-settings`
    изменит отношение к лишним переменным префикса, отказ появится здесь, а не при подъёме четырёх
    процессов на боевой ВМ.
    """
    commit = "0dd7f7208e85c0a5de42071b2477c73906fee597"
    monkeypatch.setenv(build_stamp.BUILD_COMMIT_ENV, commit)
    monkeypatch.setenv(build_stamp.BUILD_TIME_ENV, "2026-12-03T05:25:56Z")
    settings = load_settings()
    assert settings.instance_name, "конфигурация не загрузилась при переменных штампа в окружении"
    leaked = [name for name, value in settings if str(value) in (commit, "2026-12-03T05:25:56Z")]
    assert not leaked, f"штамп сборки протёк в поле конфигурации: {leaked}"


def test_конфигурация_не_имеет_права_задавать_штамп(monkeypatch: pytest.MonkeyPatch) -> None:
    """Поля конфигурации со значением коммита запрещено: процесс не может знать, из чего он собран.

    Если бы `revision` стал настройкой, «сборка из головы ветки» настраивалась бы строкой в
    `configs/`, и ряд снова перестал бы отвечать за факт сборки.
    """
    monkeypatch.delenv(build_stamp.BUILD_COMMIT_ENV, raising=False)
    monkeypatch.delenv(build_stamp.BUILD_TIME_ENV, raising=False)
    assert not [
        name for name in Settings.model_fields if "commit" in name or "build" in name
    ], "в конфигурации появились поля штампа — штамп обязан приходить из образа"
    load_settings()


# ───────────────────────── точка входа и реестр меток ─────────────────────────


def test_каждый_процесс_читает_штамп_из_образа_а_не_хранит_значения_по_умолчанию() -> None:
    """Четыре точки входа обязаны собирать `set_build_info` из штампа, а не из литерала.

    Литеральные значения по умолчанию в точке входа — это ровно то состояние, из которого выросла
    задача: ряд выглядел живым, а значения были заглушкой. Проверка не даёт заглушке вернуться.
    """
    mains = sorted(APPS_DIR.glob("*/main.py"))
    assert len(mains) == 4, f"ожидались четыре процесса, найдено: {[m.parent.name for m in mains]}"
    for main in mains:
        text = _read(main)
        assert (
            "_BUILD = read_build_stamp()" in text
        ), f"{main.relative_to(ROOT)}: штамп не читается из окружения образа"
        assert '"revision": "unknown"' not in text, (
            f"{main.relative_to(ROOT)}: в точке входа снова лежат значения по умолчанию — "
            "ряд будет зелёным с unknown"
        )
        assert "set_build_info(**_BUILD, contour=" in text, (
            f"{main.relative_to(ROOT)}: процесс не называет контур — четыре выгрузки ряда "
            "tbot_build_info слились бы в один"
        )


def test_позиция_реестра_называет_источник_значений_и_границу_version() -> None:
    """Реестр покрытия не размывает норму меток и называет источник значений ряда.

    Строка `§12.2` требует `version`, `commit`, `contour`; `revision` и `build_time` — метки сверх
    ТЗ, объяснённые позицией (`ADR-039` п. 3). Источник значений назван текстом: build-аргументы
    сборки. Отдельно держится честная граница: `version` остаётся плейсхолдером из `pyproject.toml`,
    потому что релизных тегов у проекта нет.
    """
    entry = next(item for item in metric_catalog.METRIC_COVERAGE if item.name == "tbot_build_info")
    assert entry.status == metric_catalog.METRIC_MEASURED
    assert entry.family == "BUILD_INFO"
    assert entry.tz_labels == (
        "version",
        "commit",
        "contour",
    ), "норма меток строки §12.2 поехала: правит её только заказчик (`TZ` §12.2)"
    assert entry.extra_labels == (
        "revision",
        "build_time",
    ), "список меток сверх ТЗ поехал: на revision завязаны приёмки T-007"
    text = f"{entry.basis} {entry.note}"
    for name in (build_stamp.BUILD_COMMIT_ENV, build_stamp.BUILD_TIME_ENV):
        assert name in text, f"позиция реестра не называет имя {name}: источник значений ряда скрыт"
    assert build_stamp.UNKNOWN in text, "позиция не говорит, что происходит при сборке без штампа"


def test_версия_ряда_не_разъезжается_с_версией_пакета() -> None:
    """`version` ряда читается из того же плейсхолдера, что манифест пакета.

    Значение в коде и значение в `pyproject.toml` — одно число до тех пор, пока в проекте нет
    релизных тегов. Расхождение выглядит безобидно (метка `version` просто врёт), и ловить его
    пришлось бы руками по `/metrics`, поэтому проверка здесь.
    """
    with PYPROJECT.open("rb") as handle:
        manifest = tomllib.load(handle)
    assert (
        manifest["project"]["version"] == build_stamp.DEFAULT_VERSION
    ), "версия в packages/common/build_stamp.py и в pyproject.toml разошлась"
