"""Оффлайновая половина вызова переносчика партиций свечей (`T-204` срез `R2`, `ADR-108`).

Живая половина — `tests/integration/test_partitions_setup_db.py` (роль-владелица схемы из
`TBOT_MIGRATION_DB_USER` действительно наводит месяцы, повтор ничего не добавляет, `check`
остаётся чтением, отказ привилегий приходит от настоящей базы). Состав перечней, отсутствие у
слоя права менять схему и текст шагов CI держит
`tests/contract/test_partitions_setup_contract.py`.

Здесь проверяется то, что нельзя подсмотреть на живой базе и что нельзя вывести из одного
вызова: **сопряжение вердикта с тремя счётами**. Смысл среза в том, что «оператор не упал» и
«партиция появилась» — разные утверждения (`ADR-098` п. 8; приёмы `ADR-095` для ленты и
`ADR-106` для пустого файла замера). Поэтому `CoverageReport` не принимает противоречивые
комбинации: `CREATED` при пустом счёте созданных, `KEPT` при созданной партиции, `MISSING` без
названного месяца, `DENIED` при изменённом состоянии, `UNVERIFIED` при пустом счёте после
оператора, любой не-зелёный вердикт без слова причины, код не из таблицы вердикта — всё это
отказ построения доклада, а не «оператор так решил».

Что держится тестами:

* **окно**: месяц момента плюс `DEFAULT_LOOKAHEAD_MONTHS` (`TZ` §4.12); шаг месяца —
  `month_bounds` переносчика, поэтому декабрь и январь склеиваются одним счётчиком (находка
  `N106` из `ADR-098`); окно по аргументу и окно по часам процесса совпадают; отрицательное
  опережение отказывает, а не укорачивает окно;
* **пояс**: `--at` без пояса отказывает, дата без часов отказывает, а момент `+03:00`,
  переводящий за границу месяца, читается по UTC — иначе метка месяца и границы `FOR VALUES`
  разошлись бы (`ADR-098` п. 6);
* **пол момента** взят у переносчика, но назван словом ошибки запуска: у неё другой код
  возврата, чем у отказов про состояние базы; ровно на полу момент принимается;
* **инструменты замкнуты**: `check` и `ensure` не переходят друг в друга — вердикт обязан
  принадлежать инструменту, иначе «проверили» выглядит как «навели»;
* **ветви отказа** `ensure` различаются словом и кодом: `MISSING`/`DENIED` — код `3`,
  `UNVERIFIED`/`UNMEASURED` — код `4`; чужое слово переносчика не переименовывается в
  «привилегии» (приём `ADR-085` п. 12: подставлять слово под чужой отказ нельзя);
* **три счёта** видны в строке доклада, и `слово=` печатается только когда причина есть;
* **отказ оператора откатывает транзакт** (DDL в PostgreSQL транзакционен: откат снимает
  партицию целиком — это и есть откат шага), а неудачный оператор не меняет окно доклада;
* **адрес базы** читается конфигурацией, а не аргументом: у переносчика нет `--db-url`, и
  значение секрета вырезается из печатного разбора (`ADR-019`);
* **роли** меняются именем: `migration_url` подменяет имя роли, пароль остаётся тем же
  значением (`ADR-006`, `ADR-018`) — второго DSN-секрета здесь нет; пустое значение переменной
  не считается объявленной ролью;
* **числа границ** печатает переносчик, и печать идёт раньше чтения момента и адреса: шаг CI
  не держит опережение и потолок литералами (приём `ADR-081`).

Чего здесь сознательно нет: планировщика (`ADR-003` — расписание заводит только заказчик),
ретенции и `DETACH`/`DROP` (несвязанные с расписанием глаголы переносчика, их держат
`tests/unit/test_partition_carrier.py` и `tests/integration/test_candles_db.py`), и второй
грамматики месяца: разбор метки и границ — только у `packages/storage/partitions.py`.
"""

from __future__ import annotations

import io
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Final, Protocol, cast

import pytest
from sqlalchemy.exc import OperationalError

from packages.storage import partitions as carrier
from packages.storage.partitions import PartitionCreation, PartitionError
from tests.paths import ROOT, load_script

setup = load_script("partitions_setup")

#: Момент, вокруг которого построены все окна файла: далёкое прошлое, чтобы метки месяцев не
#: совпали ни с живым окном сбора котировок, ни с месяцами живых проб.
_MOMENT = datetime(2017, 9, 15, 12, 0, tzinfo=UTC)
_PERIODS = setup.expected_periods(_MOMENT)

#: Моменты, на которых сверяется арифметика окна: переход года, конец месяца с последними секундами,
#:Leap-день и пол момента переносчика — на каждом из них край обязан оставаться внутри месяца.
_МОМЕНТЫ_ОКНА: Final[tuple[datetime, ...]] = (
    _MOMENT,
    datetime(2017, 12, 20, 23, 59, 59, 999999, tzinfo=UTC),
    datetime(2020, 2, 29, 12, 0, tzinfo=UTC),
    datetime(2026, 12, 16, 7, 30, tzinfo=UTC),
    carrier.MIN_PARTITION_MOMENT,
)

#: Адрес с паролем-канарейкой: значение обязано исчезнуть из печатного разбора (`ADR-019`).
_CANARY = "kanariya-t204-r2"
_DSN = f"postgresql+psycopg://tbot_app:{_CANARY}@db.example:5432/tbot"
_НАПИСАНИЕ_АРГУМЕНТА = "2017-09-15T12:00:00+00:00"

#: Каталог секретов, которого нет на диске: `Settings` при отсутствующем каталоге ничего не
#: читает, поэтому стендовый `deploy/stand/secrets/db_url` не подмешивается в проверки.
_КАТАЛОГ_СЕКРЕТОВ_КОТОРОГО_НЕТ = str(ROOT / ".tbot-t204-r2-нет-такого-каталога")


# ─── подставные счётчики каталога и оператора ──────────────────────────────────────────────


class _Session:
    """Сеанс-подставка: считает `commit`/`rollback` и больше ничего не делает."""

    def __init__(self) -> None:
        self.commits = 0
        self.rollbacks = 0

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1


class _ЗаписывающийСеанс(_Session):
    """Та же подставка, что `_Session`, но считает ещё и `close` — этим мерится `finally` в `run`."""

    def __init__(self) -> None:
        super().__init__()
        self.close_вызовов = 0

    def close(self) -> None:
        self.close_вызовов += 1


def _создание(метка: str, вердикт: str) -> PartitionCreation:
    начало, конец = carrier.month_bounds(метка)
    return PartitionCreation(
        period=метка,
        name=carrier.partition_name(метка),
        verdict=вердикт,
        start=начало,
        end=конец,
    )


class _Носитель:
    """Каталог и оператор так, как их показывает база: счёт до, исходы, счёт после.

    `покрыто_до`/`покрыто_после` — перечни **накрытых** месяцев окна: расхождение второго и
    третьего счёта задаётся здесь, а не додумывается проверкой. Опережение, с которым срез зовёт
    `ensure_partitions`, сверяется с переносчиковым: собственный множитель окна у слоя появился бы
    вторым источником числа.
    """

    def __init__(
        self,
        *,
        покрыто_до: Sequence[str],
        покрыто_после: Sequence[str] | None = None,
        исход: tuple[Sequence[str], Sequence[str]] | Exception | None = None,
        отказ_каталога: Exception | None = None,
        журнал: list[dict[str, object]] | None = None,
    ) -> None:
        self.журнал = журнал if журнал is not None else []
        self.покрыто_до = tuple(покрыто_до)
        self.покрыто_после = self.покрыто_до if покрыто_после is None else tuple(покрыто_после)
        self.исход = исход
        self.отказ_каталога = отказ_каталога
        self.счёта_каталога = 0
        self.вызовы_оператора = 0
        self.опережения: list[object] = []

    def missing_periods(self, _session: object, **kwargs: object) -> tuple[str, ...]:
        self.журнал.append(dict(kwargs))
        if self.отказ_каталога is not None:
            raise self.отказ_каталога
        накрыто = self.покрыто_до if self.счёта_каталога == 0 else self.покрыто_после
        self.счёта_каталога += 1
        return tuple(метка for метка in _PERIODS if метка not in накрыто)

    def ensure_partitions(
        self, _session: object, **kwargs: object
    ) -> tuple[PartitionCreation, ...]:
        self.вызовы_оператора += 1
        self.опережения.append(kwargs["look_ahead_months"])
        if isinstance(self.исход, Exception):
            raise self.исход
        assert self.исход is not None, "для `ensure` исход оператора обязан быть задан"
        метки, вердикты = self.исход
        return tuple(
            _создание(метка, вердикт) for метка, вердикт in zip(метки, вердикты, strict=True)
        )

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(setup.carrier, "missing_periods", self.missing_periods)
        monkeypatch.setattr(setup.carrier, "ensure_partitions", self.ensure_partitions)


class _Движок:
    """Движок-подставка: соединение отдаёт (или отказывает) и считает `dispose`."""

    def __init__(self, *, ошибка: Exception | None = None) -> None:
        self.ошибка = ошибка
        self.закрыт = 0

    def connect(self) -> object:
        if self.ошибка is not None:
            raise self.ошибка

        class _Соединение:
            def __enter__(self) -> object:
                return self

            def __exit__(self, *_args: object) -> None:
                return None

        return _Соединение()

    def dispose(self) -> None:
        self.закрыт += 1


def _окружение(
    monkeypatch: pytest.MonkeyPatch,
    *,
    db_url: str | None = _DSN,
    роль: str | None = None,
) -> None:
    """Окружение процесса: адрес и роль — переменными; каталог секретов — пустой и несуществующий."""
    if db_url is None:
        monkeypatch.delenv("TBOT_DB_URL", raising=False)
    else:
        monkeypatch.setenv("TBOT_DB_URL", db_url)
    # каталог секретов — заведомо пустой: иначе настройки прочитали бы стендовый `db_url`
    monkeypatch.setenv("TBOT_SECRETS_DIR", _КАТАЛОГ_СЕКРЕТОВ_КОТОРОГО_НЕТ)
    if роль is None:
        monkeypatch.delenv("TBOT_MIGRATION_DB_USER", raising=False)
    else:
        monkeypatch.setenv("TBOT_MIGRATION_DB_USER", роль)


def _запуск(*аргументы: str) -> tuple[int, str, str]:
    выход, ошибка = io.StringIO(), io.StringIO()
    код = setup.run(list(аргументы), out=выход, err=ошибка)
    return код, выход.getvalue(), ошибка.getvalue()


def _строка_доклада(выход: str) -> str:
    строки = [строка for строка in выход.splitlines() if строка.startswith(setup.SUMMARY_KEY)]
    assert len(строки) == 1, f"строки доклада в выводе не одна: {выход!r}"
    return строки[0]


def _поля(строка: str) -> dict[str, str]:
    return dict(часть.split("=", 1) for часть in строка.split("\t")[2:])


# ─── окно ──────────────────────────────────────────────────────────────────────────────────


def test_окно_это_месяц_момента_плюс_опережение_переносчика() -> None:
    """Первый независимый счёт окна: `1 + DEFAULT_LOOKAHEAD_MONTHS` меток, начиная с месяца момента."""
    окно = setup.expected_periods(_MOMENT)
    assert len(окно) == 1 + carrier.DEFAULT_LOOKAHEAD_MONTHS
    assert окно[0] == carrier.period_of(_MOMENT)
    шаг = carrier.month_bounds(окно[0])[1]
    for метка in окно[1:]:
        assert метка == carrier.period_of(шаг)
        шаг = carrier.month_bounds(метка)[1]
    assert окно == ("201709", "201710", "201711", "201712"), окно


def test_окно_склеивает_декабрь_и_январь_одним_шагом_месяца() -> None:
    """Через границу года окно обязан держать тот же `month_bounds`, что и переносчик (`N106`)."""
    assert setup.expected_periods(datetime(2026, 11, 15, tzinfo=UTC)) == (
        "202611",
        "202612",
        "202701",
        "202702",
    )
    assert setup.expected_periods(datetime(2026, 12, 31, 23, 59, 59, 999999, tzinfo=UTC)) == (
        "202612",
        "202701",
        "202702",
        "202703",
    )


def test_окно_не_теряет_месяц_момента_на_его_границах() -> None:
    """Первая секунда месяца и последняя секунда того же месяца дают одну и ту же первую метку."""
    assert setup.expected_periods(datetime(2017, 9, 1, 0, 0, tzinfo=UTC))[0] == "201709"
    конец = datetime(2017, 9, 30, 23, 59, 59, 999999, tzinfo=UTC)
    assert setup.expected_periods(конец)[0] == "201709"


def test_опережение_нельзя_укоротить_переданным_числом() -> None:
    """Отрицательное опережение отказывает, а не обрезает окно: месяц записи обязан остаться в нём."""
    with pytest.raises(setup.SetupError) as поймано:
        setup.expected_periods(_MOMENT, -1)
    assert поймано.value.reason == setup.PARTITIONS_SETUP_AT_FORM
    assert "-1" in поймано.value.detail


def test_опережение_ноль_законно_и_означает_один_месяц_момента() -> None:
    """Граница «ноль опережения» измерена: окно из одной метки, а не отказ.

    Подмена `look_ahead < 0` на `<=` и сдвиг нуля до `< 1` не красили ничего: ни один вызов не
    спрашивал про ноль, поэтому «выбросить месяц момента из окна» было невидимо
    (`ADR-108` п. 13, находки `K585`, `N1005`).
    """
    assert setup.expected_periods(_MOMENT, 0) == ("201709",)
    with pytest.raises(setup.SetupError) as поймано:
        setup.expected_periods(_MOMENT, -1)
    assert "-1" in поймано.value.detail


def test_слой_зовёт_оператора_с_переносчиковым_опережением(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Единственный множитель окна — константа переносчика: собственного числа месяцев у слоя нет."""
    носитель = _Носитель(
        покрыто_до=(),
        покрыто_после=_PERIODS,
        исход=(_PERIODS, tuple([carrier.PARTITION_CREATED] * len(_PERIODS))),
    )
    носитель.install(monkeypatch)
    setup.run_coverage(_Session(), setup.TOOL_ENSURE, _MOMENT, setup.MOMENT_FROM_ARG, "tbot")
    assert носитель.опережения == [carrier.DEFAULT_LOOKAHEAD_MONTHS], носитель.опережения


def test_границы_окна_выводятся_из_первой_и_последней_метки() -> None:
    """`coverage_window` — начало первого месяца и **последний миг** последнего.

    Правый край обязан лежать внутри последнего месяца: `periods_between` переносчика берёт в
    окно месяц, в котором стоит `until`, а край «первый момент следующего месяца» расширял бы
    исполняемое окно на месяц (`ADR-108` п. 12, находка 1).
    """
    начало, конец = setup.coverage_window(_PERIODS)
    assert начало == carrier.month_bounds("201709")[0]
    assert конец == carrier.month_bounds("201712")[1] - setup.WINDOW_EDGE_STEP
    assert carrier.period_of(конец) == "201712", (
        "правый край окна уехал в следующий месяц: переносчик добавил бы в окно месяц, которого "
        "объявленный перечень не просит"
    )
    with pytest.raises(setup.SetupError) as поймано:
        setup.coverage_window(())
    assert поймано.value.reason == setup.PARTITIONS_SETUP_REPORT_SHAPE


def test_окно_переносчика_накрывает_объявленный_перечень_месяц_в_месяц() -> None:
    """Три пути окна сходятся арифметикой переносчика: перечень, счёт пропусков, наводка.

    Первый счёт — `expected_periods`; второй — `periods_between` по границам счёта пропусков;
    третий — `periods_between` по границам вызова `ensure_partitions` плюс переносчиковое
    опережение, посчитанное тем же шагом месяцев. Расхождение означает, что срез мерит не то окно,
    которое наводит: оффлайн-половина первого прогона этого не видела (`ADR-108` п. 12, находка 1).
    """
    for момент in _МОМЕНТЫ_ОКНА:
        объявлено = setup.expected_periods(момент)

        счёт = carrier.periods_between(*setup.coverage_window(объявлено))
        assert счёт == объявлено, f"{момент.isoformat()}: счёт пропусков мерит другое окно: {счёт}"

        наводка = list(
            carrier.periods_between(*setup.coverage_window((carrier.period_of(момент),)))
        )
        край = carrier.month_bounds(наводка[-1])[1]
        for _ in range(carrier.DEFAULT_LOOKAHEAD_MONTHS):
            наводка.append(carrier.period_of(край))
            край = carrier.month_bounds(carrier.period_of(край))[1]
        assert (
            tuple(наводка) == объявлено
        ), f"{момент.isoformat()}: `ensure_partitions` заведёт {наводка}, а объявлено {объявлено}"


def test_наводка_за_пределами_объявленного_окна_отказывает_своим_словом(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Оператор создал месяц, которого окно не просило: отказ своим словом, а не зелёный вердикт.

    Созданные партиции остаются в базе: срез не заводит `DETACH`/`DROP` (`ADR-003`), поэтому
    подтвердить окно этим вызовом нельзя — `PARTITIONS_SETUP_NOT_VERIFIED` и код «замер не
        состоялся» (`ADR-108` п. 12, находка 1).
    """
    метки = (*_PERIODS, "201801")
    вердикты = tuple([carrier.PARTITION_CREATED] * len(метки))
    носитель = _Носитель(покрыто_до=_PERIODS, покрыто_после=_PERIODS, исход=(метки, вердикты))
    носитель.install(monkeypatch)
    сеанс = _Session()
    with pytest.raises(setup.SetupError) as поймано:
        setup.run_coverage(сеанс, setup.TOOL_ENSURE, _MOMENT, setup.MOMENT_FROM_ARG, "tbot")
    assert поймано.value.reason == setup.PARTITIONS_SETUP_NOT_VERIFIED
    assert "201801" in поймано.value.detail, поймано.value.detail
    assert "окне" in поймано.value.detail, поймано.value.detail
    assert сеанс.rollbacks == 1, "отказ обязан закрыть транзакт перечитки"


def test_оба_счёта_каталога_задаются_одним_окном(monkeypatch: pytest.MonkeyPatch) -> None:
    """И до, и после переносчик спрашивается по одним и тем же границам окна: второй границы нет.

    У `check` оператора нет, поэтому и счёт каталога один: второй счёт при «мы только смотрели»
    был бы иллюзией перечитки. У `ensure` счёта два, и их окна обязаны совпасть.
    """
    вызовы: list[dict[str, object]] = []

    def счётчик(_session: object, **kwargs: object) -> tuple[str, ...]:
        вызовы.append(dict(kwargs))
        return ()

    monkeypatch.setattr(setup.carrier, "missing_periods", счётчик)
    setup.run_coverage(_Session(), setup.TOOL_CHECK, _MOMENT, setup.MOMENT_FROM_ARG, "tbot_app")
    assert len(вызовы) == 1, f"у проверки один счёт каталога, а не {len(вызовы)}: {вызовы}"
    assert вызовы[0]["since"] == carrier.month_bounds("201709")[0], вызовы
    assert вызовы[0]["until"] == carrier.month_bounds("201712")[1] - setup.WINDOW_EDGE_STEP, вызовы

    создан = tuple([carrier.PARTITION_CREATED] * len(_PERIODS))
    счёт_наводки: list[dict[str, object]] = []
    носитель = _Носитель(
        покрыто_до=(), покрыто_после=_PERIODS, исход=(_PERIODS, создан), журнал=счёт_наводки
    )
    носитель.install(monkeypatch)
    доклад = setup.run_coverage(
        _Session(), setup.TOOL_ENSURE, _MOMENT, setup.MOMENT_FROM_ARG, "tbot"
    )
    assert len(счёт_наводки) == 2, f"у наводки обязано быть два счёта каталога: {счёт_наводки}"
    assert (
        счёт_наводки[0] == счёт_наводки[1]
    ), f"границы окна разошлись между счетами: {счёт_наводки}"
    assert (
        счёт_наводки[0] == вызовы[0]
    ), f"`check` и `ensure` меряют окно по-разному: {вызовы} / {счёт_наводки}"
    assert доклад.verdict == setup.PARTITIONS_AHEAD_CREATED


# ─── момент ────────────────────────────────────────────────────────────────────────────────


def test_момент_без_пояса_отказывается_а_не_считается_полуночью() -> None:
    """Написание без пояса — не «полночь по локальному поясу»: метка месяца зависит от пояса."""
    with pytest.raises(setup.SetupError) as поймано:
        setup.parse_moment("2017-09-15T12:00:00")
    assert поймано.value.reason == setup.PARTITIONS_SETUP_AT_FORM
    assert "пояс" in поймано.value.detail


def test_дата_без_часов_отказывается_словом_формы_момента() -> None:
    with pytest.raises(setup.SetupError) as поймано:
        setup.parse_moment("2017-09-15")
    assert поймано.value.reason == setup.PARTITIONS_SETUP_AT_FORM


def test_неразбираемое_написание_отказывается_словом_формы_момента() -> None:
    for написание in ("вчера", "15.09.2017", "2017-13-15T00:00:00+00:00"):
        with pytest.raises(setup.SetupError) as поймано:
            setup.parse_moment(написание)
        assert поймано.value.reason == setup.PARTITIONS_SETUP_AT_FORM, написание


def test_пояс_аргумента_нормализуется_и_меняет_метку_месяца() -> None:
    """`+03:00`, переводящий момент за границу месяца, обязан читаться по UTC (`ADR-098` п. 6)."""
    момент = setup.parse_moment("2017-10-01T00:30:00+03:00")
    assert момент == datetime(2017, 9, 30, 21, 30, tzinfo=UTC)
    assert момент.tzinfo is UTC
    assert carrier.period_of(момент) == "201709"
    assert setup.expected_periods(момент)[0] == "201709"


def test_источник_момента_называется_в_докладе_а_не_подразумевается(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Пара источников замкнута: аргумент оператора и часы процесса — и доклад называет один."""
    monkeypatch.setattr(setup, "utc_now", lambda: _MOMENT)
    момент, источник = setup.moment_of(None)
    assert момент == _MOMENT
    assert источник == setup.MOMENT_FROM_CLOCK
    момент, источник = setup.moment_of(_НАПИСАНИЕ_АРГУМЕНТА)
    assert момент == _MOMENT
    assert источник == setup.MOMENT_FROM_ARG
    assert set(setup.MOMENT_SOURCES) == {setup.MOMENT_FROM_CLOCK, setup.MOMENT_FROM_ARG}


def test_окно_по_часам_процесса_совпадает_с_окном_по_аргументу(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Часы процесса и явный момент дают одно окно: переход месяца между вызовами не прерывает шаг."""
    monkeypatch.setattr(setup, "utc_now", lambda: _MOMENT)
    по_часам, _ = setup.moment_of(None)
    по_аргументу, _ = setup.moment_of(_НАПИСАНИЕ_АРГУМЕНТА)
    assert setup.expected_periods(по_часам) == setup.expected_periods(по_аргументу)


def test_пол_момента_взята_у_переносчика_а_отказ_называется_словом_запуска() -> None:
    """Пол общий с переносчиком, слово — своё: у ошибки запуска другой код возврата."""
    setup.require_floor(carrier.MIN_PARTITION_MOMENT)  # ровно на полу — принимается
    раньше = datetime(1989, 12, 31, 23, 59, 59, tzinfo=UTC)
    with pytest.raises(setup.SetupError) as поймано:
        setup.require_floor(раньше)
    assert поймано.value.reason == setup.PARTITIONS_SETUP_MOMENT_BEFORE_FLOOR
    assert carrier.MIN_PARTITION_MOMENT.isoformat() in поймано.value.detail


def test_код_отказа_момента_раньше_пола_это_код_ошибки_запуска() -> None:
    """Момент раньше пола — отказ запуска без строки доклада: «мы не спрашивали» не зелёное."""
    код, выход, ошибка = _запуск("--tool", "check", "--at", "1989-06-01T00:00:00+00:00")
    assert код == setup.EXIT_USAGE
    assert setup.PARTITIONS_SETUP_MOMENT_BEFORE_FLOOR in ошибка
    assert setup.SUMMARY_KEY not in выход, выход


# ─── инструмент и сопряжение вердикта со счётами ──────────────────────────────────────────


def test_инструменты_замкнуты_и_третий_отказывается_словом() -> None:
    """Третьего «просто починить» нет: у проверки и наводки разные права и разные коды."""
    assert setup.TOOLS == (setup.TOOL_CHECK, setup.TOOL_ENSURE)
    for имя in ("fix", "repair", "", "Ensure", "ensure ", "ensure; drop"):
        with pytest.raises(setup.SetupError) as поймано:
            setup.checked_tool(имя)
        assert поймано.value.reason == setup.PARTITIONS_SETUP_TOOL_UNKNOWN, имя


def test_доклад_противоречивую_пару_инструмент_вердикт_не_принимает() -> None:
    """Вердикт обязан принадлежать инструменту: «проверили» не может выглядеть как «навели»."""
    for вердикт in (setup.PARTITIONS_AHEAD_KEPT, setup.PARTITIONS_AHEAD_CREATED):
        with pytest.raises(setup.SetupError) as поймано:
            _доклад(tool=setup.TOOL_CHECK, вердикт=вердикт)
        assert поймано.value.reason == setup.PARTITIONS_SETUP_REPORT_SHAPE, вердикт
        assert "не принадлежит инструменту" in поймано.value.detail
    with pytest.raises(setup.SetupError) as поймано:
        _доклад(tool=setup.TOOL_ENSURE, вердикт=setup.PARTITIONS_AHEAD_COVERED)
    assert "не принадлежит инструменту" in поймано.value.detail


def test_код_следует_из_вердикта_а_не_выбирается_на_месте() -> None:
    """Таблица вердикт→код одна; расхождение — отказ доклада, а не «оператор так решил»."""
    assert set(setup.VERDICT_CODES) == set(setup.PARTITIONS_AHEAD_VERDICTS)
    for вердикт, правильный_код in setup.VERDICT_CODES.items():
        доклад = _доклад(вердикт)
        assert доклад.code == правильный_код, вердикт
        неправильный = next(код for код in setup.EXIT_CODES if код != правильный_код)
        with pytest.raises(setup.SetupError) as поймано:
            _доклад(вердикт, код=неправильный)
        assert поймано.value.reason == setup.PARTITIONS_SETUP_REPORT_SHAPE, вердикт
        assert "не соответствует вердикту" in поймано.value.detail


@pytest.mark.parametrize(
    ("вердикт", "до", "создано", "после", "что_противоречиво"),
    [
        (setup.PARTITIONS_AHEAD_CREATED, ("201709",), (), (), "CREATED при пустом счёте созданных"),
        (
            setup.PARTITIONS_AHEAD_CREATED,
            ("201709",),
            ("201709",),
            ("201710",),
            "остатке пропусков",
        ),
        (setup.PARTITIONS_AHEAD_KEPT, (), ("201709",), (), "KEPT при созданных"),
        (setup.PARTITIONS_AHEAD_KEPT, (), (), ("201709",), "KEPT при созданных или оставшихся"),
        (
            setup.PARTITIONS_AHEAD_COVERED,
            ("201709",),
            (),
            ("201709",),
            "COVERED при незакрытых месяцах",
        ),
        (setup.PARTITIONS_AHEAD_MISSING, (), (), (), "MISSING без названного месяца"),
        (
            setup.PARTITIONS_AHEAD_DENIED,
            ("201709",),
            ("201709",),
            ("201709",),
            "DENIED при изменённом состоянии",
        ),
        (
            setup.PARTITIONS_AHEAD_UNVERIFIED,
            ("201709",),
            ("201709",),
            (),
            "UNVERIFIED при пустом счёте после оператора",
        ),
    ],
)
def test_доклад_не_принимает_названные_противоречия(
    вердикт: str,
    до: tuple[str, ...],
    создано: tuple[str, ...],
    после: tuple[str, ...],
    что_противоречиво: str,
) -> None:
    """Каждая клетка таблицы противоречий — отдельный отказ: пустой счёт не читается «покрытие есть»."""
    инструмент = setup.TOOL_CHECK if вердикт in setup.CHECK_VERDICTS else setup.TOOL_ENSURE
    with pytest.raises(setup.SetupError) as поймано:
        _доклад(
            вердикт, tool=инструмент, до=до, создано=создано, после=после, слово=_слово(вердикт)
        )
    assert поймано.value.reason == setup.PARTITIONS_SETUP_REPORT_SHAPE
    assert что_противоречиво in поймано.value.detail, (вердикт, поймано.value.detail)


def test_перечень_требующих_слова_вердиктов_замкнут_и_покрывает_незелёные_ветви() -> None:
    """Срез держит закрытый перечень вердиктов, обязанных называть причину: снятая клетка красна."""
    assert setup.VERDICTS_REQUIRING_WORD == (
        setup.PARTITIONS_AHEAD_UNMEASURED,
        setup.PARTITIONS_AHEAD_UNVERIFIED,
        setup.PARTITIONS_AHEAD_DENIED,
    ), setup.VERDICTS_REQUIRING_WORD
    assert set(setup.VERDICTS_REQUIRING_WORD) <= set(setup.PARTITIONS_AHEAD_VERDICTS)
    for вердикт in setup.VERDICTS_REQUIRING_WORD:
        assert setup.VERDICT_CODES[вердикт] != setup.EXIT_OK, вердикт


@pytest.mark.parametrize("вердикт", setup.VERDICTS_REQUIRING_WORD)
def test_незелёные_ветви_обязаны_называть_слово_причины(вердикт: str) -> None:
    """`UNMEASURED`, `UNVERIFIED`, `DENIED` без слова — отказ доклада: зелёного «не измеряли» нет."""
    with pytest.raises(setup.SetupError) as поймано:
        _доклад(вердикт, слово=None)
    assert "обязан называть слово причины" in поймано.value.detail, вердикт


@pytest.mark.parametrize(
    "вердикт",
    tuple(в for в in setup.PARTITIONS_AHEAD_VERDICTS if в not in setup.VERDICTS_REQUIRING_WORD),
)
def test_остальные_вердикты_проходят_без_слова_причины(вердикт: str) -> None:
    """Зелёные и `MISSING` слова не требуют: требовать его значило бы выдумать причину там, её нет."""
    доклад = _доклад(вердикт, слово=None)
    assert доклад.word is None, вердикт


@pytest.mark.parametrize("вердикт", setup.PARTITIONS_AHEAD_VERDICTS)
def test_пустое_окно_доклад_отвергает_во_всяком_вердикте(вердикт: str) -> None:
    """«Мы не смотрели» неотлично от «покрытия нет»: пустое окно не проходит нигде."""
    with pytest.raises(setup.SetupError) as поймано:
        _доклад(вердикт, периоды=(), до=(), создано=(), после=())
    assert "окно доклада пустое" in поймано.value.detail, вердикт


def test_наивный_момент_чужой_источник_и_чужой_инструмент_отвергаются() -> None:
    """Доклад обязан иметь момент с поясом, инструмент и источник — из замкнутых перечней."""
    with pytest.raises(setup.SetupError) as поймано:
        _доклад(setup.PARTITIONS_AHEAD_COVERED, момент=_MOMENT.replace(tzinfo=None))
    assert "без пояса" in поймано.value.detail
    with pytest.raises(setup.SetupError) as поймано:
        _доклад(setup.PARTITIONS_AHEAD_COVERED, источник="календарь")
    assert "источник момента" in поймано.value.detail
    with pytest.raises(setup.SetupError) as поймано:
        _доклад(setup.PARTITIONS_AHEAD_COVERED, tool="проверить")
    assert "вне перечня" in поймано.value.detail
    with pytest.raises(setup.SetupError) as поймано:
        _доклад("PARTITIONS_AHEAD_FINE")
    assert "вне перечня" in поймано.value.detail


def test_слово_отказа_обязано_быть_из_двух_замкнутых_перечней() -> None:
    """Одно поле покрывает слова среза и слова переносчика; выдуманного третьего слова нет."""
    with pytest.raises(setup.SetupError) as поймано:
        _доклад(setup.PARTITIONS_AHEAD_DENIED, слово="PARTITIONS_SETUP_OWN_FANTASY")
    assert "вне замкнутых перечней отказа" in поймано.value.detail
    _доклад(setup.PARTITIONS_AHEAD_DENIED, слово=carrier.PARTITION_PRIVILEGE_DENIED)
    _доклад(setup.PARTITIONS_AHEAD_UNMEASURED, слово=setup.PARTITIONS_SETUP_DB_UNREACHABLE)


# ─── строка доклада ────────────────────────────────────────────────────────────────────────


def test_итоговая_строка_называет_вердикт_код_и_три_счёта() -> None:
    """Единственная разборная строка: ключ, вердикт, `код=`, `окно=`, `до=`, `создано=`, `после=`."""
    доклад = _доклад(setup.PARTITIONS_AHEAD_CREATED, до=("201709",), создано=("201709",))
    части = доклад.summary_line.split("\t")
    assert части[0] == setup.SUMMARY_KEY
    assert части[1] == setup.PARTITIONS_AHEAD_CREATED
    assert f"код={setup.EXIT_OK}" in части
    assert f"окно={len(доклад.periods)}" in части
    assert f"до={len(доклад.missing_before)}" in части
    assert f"создано={len(доклад.created)}" in части
    assert f"после={len(доклад.missing_after)}" in части
    assert not any(
        часть.startswith("слово=") for часть in части
    ), "зелёный вердикт называет причину"


def test_слово_причины_печатается_только_когда_оно_есть() -> None:
    доклад = _доклад(
        setup.PARTITIONS_AHEAD_DENIED,
        до=("201709",),
        после=("201709",),
        слово=carrier.PARTITION_PRIVILEGE_DENIED,
    )
    assert f"слово={carrier.PARTITION_PRIVILEGE_DENIED}" in доклад.summary_line.split("\t")
    зелёный = _доклад(setup.PARTITIONS_AHEAD_COVERED)
    assert not any(часть.startswith("слово=") for часть in зелёный.summary_line.split("\t"))


def test_счётчики_в_строке_равны_числам_перечней_второй_точкой() -> None:
    """Число в строке и длина перечня — две точки: подмена любой из них красит проверку."""
    наборы = (
        (("201709", "201710"), ("201709",), ()),
        ((), (), ()),
        (_PERIODS, (), _PERIODS),
    )
    for до, создано, после in наборы:
        вердикт = setup.PARTITIONS_AHEAD_MISSING if до else setup.PARTITIONS_AHEAD_KEPT
        доклад = _доклад(вердикт, до=до, создано=создано, после=после, слово=None)
        строка = доклад.summary_line
        assert f"окно={len(_PERIODS)}" in строка, строка
        assert f"до={len(до)}" in строка, (до, строка)
        assert f"создано={len(создано)}" in строка, (создано, строка)
        assert f"после={len(после)}" in строка, (после, строка)


def test_человекочитаемая_часть_называет_каждый_месяц_окна_и_три_счёта() -> None:
    """Разбор доклада человекочитаем: пустой счёт называется «нет», а не пустой клеткой."""
    доклад = _доклад(setup.PARTITIONS_AHEAD_MISSING, до=_PERIODS, после=_PERIODS)
    текст = "\n".join(setup.report_lines(доклад))
    for метка in _PERIODS:
        assert метка in текст, текст
    assert "не накрыто до оператора:" in текст, текст
    assert "не накрыто после оператора:" in текст, текст
    assert "создано оператором: нет" in текст, текст
    assert f"окно ({len(_PERIODS)} мес.)" in текст, текст
    assert f"{_MOMENT.isoformat()}" in текст, текст


def test_процесс_печатает_человекочитаемые_строки_а_не_одну_служебную(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ответ за строки разбора в выводе процесса держит `print_report`, а не только `report_lines`.

    Снятие `print(line, file=out)` оставляло в stdout одну машину-читаемую строку
    `partitions_ahead`: пробы разбирали `report_lines` напрямую и этого не видели (`ADR-108` п. 13,
    находка `X748`).
    """
    носитель = _Носитель(покрыто_до=_PERIODS, покрыто_после=_PERIODS)
    носитель.install(monkeypatch)
    monkeypatch.setattr(setup, "create_engine", lambda *_args, **_kwargs: _Движок())
    _окружение(monkeypatch, роль="tbot_app")
    код, выход, ошибка = _запуск("--tool", "check", "--at", _НАПИСАНИЕ_АРГУМЕНТА)
    assert код == setup.EXIT_OK, (выход, ошибка)
    for признак in (
        "инструмент: check",
        "роль: tbot_app",
        f"окно ({len(_PERIODS)} мес.)",
        "не накрыто до оператора: нет",
        "не накрыто после оператора: нет",
    ):
        assert признак in выход, (признак, выход)
    assert _поля(_строка_доклада(выход))["код"] == str(setup.EXIT_OK)


def test_роль_из_доклада_печатается_а_адрес_нет() -> None:
    """Доклад называет роль, под которой шли: оператор обязан видеть, чьим DDL наводили окно."""
    доклад = _доклад(setup.PARTITIONS_AHEAD_KEPT, роль="tbot")
    текст = "\n".join(setup.report_lines(доклад))
    assert "роль: tbot" in текст, текст
    assert _CANARY not in текст, текст
    assert "db.example" not in текст, текст


# ─── ветви run_coverage ────────────────────────────────────────────────────────────────────


def test_проверка_не_зовёт_оператора_ни_разу(monkeypatch: pytest.MonkeyPatch) -> None:
    """У `check` нет пути к DDL: вызов оператора обязан не состояться вовсе."""
    носитель = _Носитель(покрыто_до=_PERIODS)
    носитель.install(monkeypatch)
    сеанс = _Session()
    доклад = setup.run_coverage(сеанс, setup.TOOL_CHECK, _MOMENT, setup.MOMENT_FROM_ARG, "tbot_app")
    assert доклад.verdict == setup.PARTITIONS_AHEAD_COVERED
    assert доклад.code == setup.EXIT_OK
    assert носитель.вызовы_оператора == 0, "`check` позвал оператора наводить окно"
    assert сеанс.commits == 0, "у проверки нет транзактных решений"
    assert сеанс.rollbacks == 0, "у проверки нет транзактных решений"
    assert носитель.счёта_каталога == 1, "у проверки один счёт каталога, а не два"


def test_проверка_называет_пропуски_и_отвечает_кодом_состояния(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    носитель = _Носитель(покрыто_до=())
    носитель.install(monkeypatch)
    доклад = setup.run_coverage(
        _Session(), setup.TOOL_CHECK, _MOMENT, setup.MOMENT_FROM_ARG, "tbot_app"
    )
    assert доклад.verdict == setup.PARTITIONS_AHEAD_MISSING
    assert доклад.code == setup.EXIT_STATE
    assert доклад.missing_before == _PERIODS
    assert (
        доклад.missing_after == _PERIODS
    ), "у проверки второй счёт = тот же перечень, а не догадка"
    assert доклад.created == ()
    assert доклад.word is None, "у MISSING нет слова причины: это состояние окна, а не отказ"


def test_наводка_создаёт_и_перечитка_подтверждает(monkeypatch: pytest.MonkeyPatch) -> None:
    """`CREATED` держится и исходами оператора, и перечиткой каталога: оба счёта согласованы."""
    носитель = _Носитель(
        покрыто_до=(),
        покрыто_после=_PERIODS,
        исход=(_PERIODS, tuple([carrier.PARTITION_CREATED] * len(_PERIODS))),
    )
    носитель.install(monkeypatch)
    сеанс = _Session()
    доклад = setup.run_coverage(сеанс, setup.TOOL_ENSURE, _MOMENT, setup.MOMENT_FROM_ARG, "tbot")
    assert доклад.verdict == setup.PARTITIONS_AHEAD_CREATED
    assert доклад.code == setup.EXIT_OK
    assert доклад.missing_before == _PERIODS
    assert доклад.missing_after == ()
    assert доклад.created == _PERIODS
    assert носитель.счёта_каталога == 2, "третий счёт (каталог после оператора) не снят"
    assert сеанс.commits == 1, "DDL обязан быть зафиксирован одним решением вызывающего слоя"


def test_наводка_на_накрытом_окне_ничего_не_создаёт(monkeypatch: pytest.MonkeyPatch) -> None:
    """Все месяцы уже есть: `KEPT`, а не `CREATED`, и пустой счёт созданных."""
    носитель = _Носитель(
        покрыто_до=_PERIODS,
        исход=(_PERIODS, tuple([carrier.PARTITION_EXISTS] * len(_PERIODS))),
    )
    носитель.install(monkeypatch)
    доклад = setup.run_coverage(
        _Session(), setup.TOOL_ENSURE, _MOMENT, setup.MOMENT_FROM_ARG, "tbot"
    )
    assert доклад.verdict == setup.PARTITIONS_AHEAD_KEPT
    assert доклад.created == ()
    assert доклад.missing_before == ()
    assert доклад.missing_after == ()


def test_оператор_отработал_а_каталог_тот_же_это_непроверено(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Расхождение второго и третьего счёта — `UNVERIFIED` кодом `4`, а не зелёное «навели»."""
    носитель = _Носитель(
        покрыто_до=(),
        покрыто_после=(),
        исход=(_PERIODS, tuple([carrier.PARTITION_CREATED] * len(_PERIODS))),
    )
    носитель.install(monkeypatch)
    доклад = setup.run_coverage(
        _Session(), setup.TOOL_ENSURE, _MOMENT, setup.MOMENT_FROM_ARG, "tbot"
    )
    assert доклад.verdict == setup.PARTITIONS_AHEAD_UNVERIFIED
    assert доклад.code == setup.EXIT_UNMEASURED
    assert доклад.word == setup.PARTITIONS_SETUP_NOT_VERIFIED
    assert (
        доклад.created == _PERIODS
    ), "исходы оператора не прячутся: расхождение видно по обоим счётам"
    assert доклад.missing_after == _PERIODS


@pytest.mark.parametrize(
    ("слово_переносчика", "ожидаемый_вердикт", "ожидаемый_код"),
    [
        (carrier.PARTITION_PRIVILEGE_DENIED, setup.PARTITIONS_AHEAD_DENIED, setup.EXIT_STATE),
        (
            carrier.PARTITION_PARENT_NOT_PARTITIONED,
            setup.PARTITIONS_AHEAD_UNMEASURED,
            setup.EXIT_UNMEASURED,
        ),
        (
            carrier.PARTITION_WINDOW_TOO_WIDE,
            setup.PARTITIONS_AHEAD_UNMEASURED,
            setup.EXIT_UNMEASURED,
        ),
        (
            carrier.PARTITION_ATTACH_UNVERIFIED,
            setup.PARTITIONS_AHEAD_UNMEASURED,
            setup.EXIT_UNMEASURED,
        ),
        (
            carrier.PARTITION_DDL_UNRECOGNIZED,
            setup.PARTITIONS_AHEAD_UNMEASURED,
            setup.EXIT_UNMEASURED,
        ),
    ],
)
def test_отказ_переносчика_не_переименовывается_слоем(
    monkeypatch: pytest.MonkeyPatch,
    слово_переносчика: str,
    ожидаемый_вердикт: str,
    ожидаемый_код: int,
) -> None:
    """Только привилегии называются `DENIED`; чужое слово переносчика остаётся своим (`ADR-085` п. 12)."""
    носитель = _Носитель(покрыто_до=(), исход=PartitionError(слово_переносчика, "причина носителя"))
    носитель.install(monkeypatch)
    сеанс = _Session()
    доклад = setup.run_coverage(сеанс, setup.TOOL_ENSURE, _MOMENT, setup.MOMENT_FROM_ARG, "tbot")
    assert доклад.verdict == ожидаемый_вердикт
    assert доклад.code == ожидаемый_код
    assert доклад.word == слово_переносчика, "слово причины обязано остаться переносчиковым"
    assert доклад.created == ()
    assert доклад.missing_before == доклад.missing_after
    assert (
        сеанс.rollbacks == 1
    ), "отказ оператора обязан откатить транзакт: DDL в PostgreSQL транзакционен"


def test_окно_доклада_переживает_любой_отказ_оператора(monkeypatch: pytest.MonkeyPatch) -> None:
    """Несостоявшийся оператор не делает окно пустым: пустой счёт — это «мы не смотрели»."""
    for исход in (
        PartitionError(carrier.PARTITION_PRIVILEGE_DENIED, "42501"),
        PartitionError(carrier.PARTITION_PERIOD_FORM, "разрядность"),
    ):
        носитель = _Носитель(покрыто_до=("201709", "201710"), исход=исход)
        носитель.install(monkeypatch)
        доклад = setup.run_coverage(
            _Session(), setup.TOOL_ENSURE, _MOMENT, setup.MOMENT_FROM_ARG, "tbot"
        )
        assert доклад.periods == _PERIODS, исход.reason
        assert доклад.missing_before == ("201711", "201712"), исход.reason
        assert доклад.missing_after == ("201711", "201712"), исход.reason
        assert int(_поля(доклад.summary_line)["окно"]) == len(_PERIODS), исход.reason


def test_непроверенный_остаток_не_меняет_окно_доклада(monkeypatch: pytest.MonkeyPatch) -> None:
    """При `UNVERIFIED` окно и оба счёта полные: доклад обязан показывать, что именно не закрыто."""
    носитель = _Носитель(
        покрыто_до=("201709",),
        покрыто_после=("201709",),
        исход=(("201710", "201711", "201712"), tuple([carrier.PARTITION_CREATED] * 3)),
    )
    носитель.install(monkeypatch)
    доклад = setup.run_coverage(
        _Session(), setup.TOOL_ENSURE, _MOMENT, setup.MOMENT_FROM_ARG, "tbot"
    )
    assert доклад.verdict == setup.PARTITIONS_AHEAD_UNVERIFIED
    assert доклад.periods == _PERIODS
    assert доклад.missing_before == ("201710", "201711", "201712")
    assert доклад.missing_after == ("201710", "201711", "201712")


# ─── адрес базы, роль, гигиена вывода ──────────────────────────────────────────────────────


def test_адрес_базы_читается_настройками_а_не_аргументом() -> None:
    """У переносчика нет `--db-url`: строка процесса видна в `ps` и в журналах сессии (`ADR-004`)."""
    парсер = setup.build_parser()
    with pytest.raises(SystemExit):
        парсер.parse_args(["--db-url", _DSN])
    разбор = парсер.parse_args(["--tool", "check", "--at", _НАПИСАНИЕ_АРГУМЕНТА])
    assert set(vars(разбор)) == {"tool", "at", "print_bounds"}, vars(разбор)


def test_без_адреса_отказ_словом_и_кодом_запуска(monkeypatch: pytest.MonkeyPatch) -> None:
    _окружение(monkeypatch, db_url=None)
    код, выход, ошибка = _запуск("--tool", "check", "--at", _НАПИСАНИЕ_АРГУМЕНТА)
    assert код == setup.EXIT_USAGE
    assert setup.PARTITIONS_SETUP_DB_URL_MISSING in ошибка, ошибка
    assert setup.SUMMARY_KEY not in выход


def test_наводка_без_объявленной_роли_отказывается_до_создания_движка(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Предпосылка роли проверяется до подключения: `ADR-018` решается на запуске, а не в DDL."""

    def запрещённый(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("движок создан до объявления роли-владельца")

    monkeypatch.setattr(setup, "create_engine", запрещённый)
    _окружение(monkeypatch)
    код, выход, ошибка = _запуск("--tool", "ensure", "--at", _НАПИСАНИЕ_АРГУМЕНТА)
    assert код == setup.EXIT_USAGE
    assert setup.PARTITIONS_SETUP_ROLE_NOT_DECLARED in ошибка, ошибка
    assert "42501" in ошибка, "причина обязана называть замер отказа привилегий (`ADR-098` п. 7)"
    assert setup.SUMMARY_KEY not in выход


def test_пустое_значение_роли_не_считается_объявленной(monkeypatch: pytest.MonkeyPatch) -> None:
    """Пустая переменная — отказ конфигурации, а не «роль без имени»: адрес без пользователя кривой."""
    _окружение(monkeypatch, роль="")
    код, выход, ошибка = _запуск("--tool", "ensure", "--at", _НАПИСАНИЕ_АРГУМЕНТА)
    assert код == setup.EXIT_USAGE
    assert "TBOT_MIGRATION_DB_USER" in ошибка, ошибка
    assert setup.SUMMARY_KEY not in выход


def test_роль_из_переменной_меняется_именем_а_значение_секрета_остаётся(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Подмена имени роли при том же пароле: второго DSN-секрета здесь нет (`ADR-006`, `ADR-018`)."""
    _окружение(monkeypatch, роль="tbot")
    настройки = setup.load_settings()
    движок, роль = setup.engine_for(настройки, setup.TOOL_ENSURE)
    assert роль == "tbot"
    assert движок.url.username == "tbot"
    assert движок.url.password == _CANARY, "значение секрета обязано остаться тем же"
    движок_проверки, роль_проверки = setup.engine_for(настройки, setup.TOOL_CHECK)
    assert роль_проверки == "tbot_app", "`check` читает той ролью, что у адреса"
    assert движок_проверки.url.password == _CANARY
    assert str(движок_проверки.url) != _DSN, "напечатанный адрес не обязан совпадать с секретом"


def test_значение_секрета_вырезается_из_печатного_разбора() -> None:
    """`scrub` снимает и адрес целиком, и пароль: репозиторий и артефакты прогонов публичны."""
    значения = setup.secret_values(_DSN)
    assert _DSN in значения, значения
    assert _CANARY in значения, значения
    разбор = setup.scrub(f"подключение к {_DSN} не удалось: password {_CANARY}", значения)
    assert _CANARY not in разбор, разбор
    assert _DSN not in разбор, разбор
    assert setup.MASKED_VALUE in разбор
    assert setup.secret_values("") == ()


def test_отказ_базы_докладывает_неизмерено_и_не_печатает_пароль(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """База не отвечает: вердикт «замер не состоялся», код `4`, значений секрета в выводе нет."""
    движок = _Движок(
        ошибка=OperationalError("connect", None, Exception(f"connection to {_DSN} refused"))
    )
    monkeypatch.setattr(setup, "create_engine", lambda *_args, **_kwargs: движок)
    _окружение(monkeypatch, роль="tbot")
    код, выход, ошибка = _запуск("--tool", "ensure", "--at", _НАПИСАНИЕ_АРГУМЕНТА)
    assert код == setup.EXIT_UNMEASURED
    assert _поля(_строка_доклада(выход))["слово"] == setup.PARTITIONS_SETUP_DB_UNREACHABLE
    assert setup.PARTITIONS_AHEAD_UNMEASURED in _строка_доклада(выход)
    assert setup.PARTITIONS_SETUP_ROLE_NOT_DECLARED not in выход + ошибка
    assert _CANARY not in выход + ошибка, (выход, ошибка)
    assert _DSN not in выход + ошибка, (выход, ошибка)
    assert "OperationalError" in ошибка, ошибка
    assert движок.закрыт == 1, "движок обязан быть закрыт и при отказе соединения"


def test_отказ_оператора_выдаёт_строку_доклада_с_переносчиковым_словом(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """База отвечает, а переносчик отказывает: строка доклада есть, слово — переносчиково, код `4`."""
    носитель = _Носитель(
        покрыто_до=(), исход=PartitionError(carrier.PARTITION_PARENT_NOT_PARTITIONED, "relkind r")
    )
    monkeypatch.setattr(setup, "create_engine", lambda *_args, **_kwargs: _Движок())
    _окружение(monkeypatch, роль="tbot")
    носитель.install(monkeypatch)
    код, выход, ошибка = _запуск("--tool", "ensure", "--at", _НАПИСАНИЕ_АРГУМЕНТА)
    assert код == setup.EXIT_UNMEASURED
    assert carrier.PARTITION_PARENT_NOT_PARTITIONED in выход, выход
    assert carrier.PARTITION_PARENT_NOT_PARTITIONED in ошибка, ошибка
    строка = _строка_доклада(выход)
    assert setup.PARTITIONS_AHEAD_UNMEASURED in строка, строка
    assert int(_поля(строка)["окно"]) == len(_PERIODS), "окно обязано переживать отказ оператора"


def test_отказ_чтения_каталога_до_оператора_печатает_отказ_полностью(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Первый счёт отказал сам (не оператор): ветвь `run` обязана назвать слово, причину и счёт.

    Отказ оператора `run_coverage` перехватывает сам, поэтому прежние пробы не исполняли
    `except PartitionError` в `run`, и снятие любого из трёх `print` этой ветви оставлял вывод
    зелёным: оператор получал код `4` без единой строки объяснения (`ADR-108` п. 13, находки
    `X1346`, `X1347`, `X1348`).
    """
    носитель = _Носитель(
        покрыто_до=_PERIODS,
        отказ_каталога=PartitionError(carrier.PARTITION_PARENT_NOT_PARTITIONED, "relkind = r"),
    )
    monkeypatch.setattr(setup, "create_engine", lambda *_args, **_kwargs: _Движок())
    _окружение(monkeypatch, роль="tbot")
    носитель.install(monkeypatch)
    код, выход, ошибка = _запуск("--tool", "ensure", "--at", _НАПИСАНИЕ_АРГУМЕНТА)
    assert код == setup.EXIT_UNMEASURED, (выход, ошибка)
    assert носитель.вызовы_оператора == 0, "при отказе каталога оператора звать нельзя"
    assert f"отказ: {carrier.PARTITION_PARENT_NOT_PARTITIONED}" in ошибка, ошибка
    assert "причина: relkind = r" in ошибка, ошибка
    строка = _строка_доклада(выход)
    поля = _поля(строка)
    assert setup.PARTITIONS_AHEAD_UNMEASURED in строка, строка
    assert поля["слово"] == carrier.PARTITION_PARENT_NOT_PARTITIONED, строка
    assert int(поля["окно"]) == len(_PERIODS), "окно обязано переживать отказ каталога"
    assert (поля["до"], поля["создано"], поля["после"]) == (
        "0",
        "0",
        "0",
    ), "пустые счётчики при отказе обязаны читаться как «не измерено», а не как «покрытие есть»"


def test_сеанс_базы_закрывается_даже_когда_переносчик_отказал(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`finally` закрывает сеанс при любом исходе: снятие `session.close()` было невидимо.

    Разбор отказа и строка доклада от закрытия сеанса не зависят, поэтому ряд матрицы остался
    зелёным и закрывается этой пробой (`ADR-108` п. 13, находка `X1963`).
    """
    сеансы: list[_ЗаписывающийСеанс] = []

    def _фабрика(*_args: object, **_kwargs: object) -> _ЗаписывающийСеанс:
        сеанс = _ЗаписывающийСеанс()
        сеансы.append(сеанс)
        return сеанс

    monkeypatch.setattr(setup, "Session", _фабрика)
    носитель = _Носитель(
        покрыто_до=(), исход=PartitionError(carrier.PARTITION_PRIVILEGE_DENIED, "42501")
    )
    monkeypatch.setattr(setup, "create_engine", lambda *_args, **_kwargs: _Движок())
    _окружение(monkeypatch, роль="tbot")
    носитель.install(monkeypatch)
    код, выход, ошибка = _запуск("--tool", "ensure", "--at", _НАПИСАНИЕ_АРГУМЕНТА)
    assert код == setup.EXIT_STATE, (выход, ошибка)
    assert len(сеансы) == 1, сеансы
    assert сеансы[0].close_вызовов == 1, "сеанс обязан закрываться и при отказе оператора"
    assert сеансы[0].rollbacks == 1, "откат транзакта обязан предшествовать перечитке каталога"


# ─── печать границ и коды возврата ─────────────────────────────────────────────────────────


def test_границы_печатает_переносчик_и_для_этого_не_нужны_ни_роль_ни_база(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Опережение, потолок и пол читаются из переносчика: в шаге CI не может появиться второе число."""

    def запрещённый(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("печать границ обратилась к базе")

    monkeypatch.setattr(setup, "create_engine", запрещённый)
    _окружение(monkeypatch, db_url=None)
    код, выход, ошибка = _запуск("--print-bounds")
    assert код == setup.EXIT_OK, (выход, ошибка)
    assert f"месяцев_вперёд={carrier.DEFAULT_LOOKAHEAD_MONTHS}" in выход, выход
    assert f"потолок_месяцев_на_вызов={carrier.MAX_PARTITION_MONTHS_PER_CALL}" in выход, выход
    assert f"пол_момента={carrier.MIN_PARTITION_MOMENT.isoformat()}" in выход, выход
    assert f"инструменты={','.join(setup.TOOLS)}" in выход, выход
    for вердикт in setup.PARTITIONS_AHEAD_VERDICTS:
        assert вердикт in выход, вердикт


def test_печать_границ_идёт_раньше_момента_и_адреса() -> None:
    """Порядок: инструмент → границы → момент → адрес. Иначе «посмотреть числа» требовало бы базы."""
    код, выход, ошибка = _запуск("--print-bounds", "--at", "вчерашний_день")
    assert код == setup.EXIT_OK, (выход, ошибка)
    assert setup.PARTITIONS_SETUP_AT_FORM not in выход + ошибка
    assert f"потолок_месяцев_на_вызов={carrier.MAX_PARTITION_MONTHS_PER_CALL}" in выход


def test_неизвестный_инструмент_отвечает_кодом_запуска_и_своим_словом() -> None:
    код, выход, ошибка = _запуск("--tool", "fix", "--at", _НАПИСАНИЕ_АРГУМЕНТА)
    assert код == setup.EXIT_USAGE
    assert setup.PARTITIONS_SETUP_TOOL_UNKNOWN in ошибка, ошибка
    assert выход == "", выход


def test_коды_возврата_замкнуты_а_единица_не_занята_этим_срезом() -> None:
    """Набор `{0, 2, 3, 4}` общий (`ADR-029` п. 8): единица принадлежит `scripts/audit_verify.py`."""
    assert setup.EXIT_CODES == (0, 2, 3, 4)
    assert 1 not in setup.EXIT_CODES
    for артефакт in (
        ["--tool", "fix"],
        ["--at", "мусор"],
        ["--tool", "ensure", "--at", _НАПИСАНИЕ_АРГУМЕНТА],
        ["--print-bounds"],
    ):
        код, _, _ = _запуск(*артефакт)
        assert код in setup.EXIT_CODES, (артефакт, код)


def test_вердикт_и_код_не_расходятся_ни_на_одной_ветке(monkeypatch: pytest.MonkeyPatch) -> None:
    """По всем ветвям: код читается из таблицы вердикта, а не выбирается в ветви разбора."""
    создано = tuple([carrier.PARTITION_CREATED] * len(_PERIODS))
    случаи = [
        (_Носитель(покрыто_до=_PERIODS), setup.TOOL_CHECK, setup.PARTITIONS_AHEAD_COVERED),
        (_Носитель(покрыто_до=()), setup.TOOL_CHECK, setup.PARTITIONS_AHEAD_MISSING),
        (
            _Носитель(покрыто_до=(), покрыто_после=_PERIODS, исход=(_PERIODS, создано)),
            setup.TOOL_ENSURE,
            setup.PARTITIONS_AHEAD_CREATED,
        ),
        (
            _Носитель(
                покрыто_до=_PERIODS,
                исход=(_PERIODS, tuple([carrier.PARTITION_EXISTS] * len(_PERIODS))),
            ),
            setup.TOOL_ENSURE,
            setup.PARTITIONS_AHEAD_KEPT,
        ),
        (
            _Носитель(покрыто_до=(), покрыто_после=(), исход=(_PERIODS, создано)),
            setup.TOOL_ENSURE,
            setup.PARTITIONS_AHEAD_UNVERIFIED,
        ),
        (
            _Носитель(покрыто_до=(), исход=PartitionError(carrier.PARTITION_PRIVILEGE_DENIED, "x")),
            setup.TOOL_ENSURE,
            setup.PARTITIONS_AHEAD_DENIED,
        ),
        (
            _Носитель(покрыто_до=(), исход=PartitionError(carrier.PARTITION_PERIOD_FORM, "x")),
            setup.TOOL_ENSURE,
            setup.PARTITIONS_AHEAD_UNMEASURED,
        ),
    ]
    for носитель, инструмент, вердикт in случаи:
        носитель.install(monkeypatch)
        доклад = setup.run_coverage(_Session(), инструмент, _MOMENT, setup.MOMENT_FROM_ARG, "tbot")
        assert доклад.verdict == вердикт, (инструмент, доклад.verdict)
        assert доклад.code == setup.VERDICT_CODES[доклад.verdict], вердикт
        assert f"код={доклад.code}" in доклад.summary_line, доклад.summary_line
        assert setup.VERDICT_CODES[доклад.verdict] in setup.EXIT_CODES, вердикт


# ─── помощник построения доклада ───────────────────────────────────────────────────────────


#: Sentinel помощника: «слово причины не задано намеренно», а не «не задали».
_НЕ_ЗАДАНО: Final = object()

#: Согласованные счётчики на каждый вердикт: помощник собирает доклад без противоречий по
#: умолчанию, а проверка противоречий подаёт счётчики явно.
_СЧЁТА: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = {
    setup.PARTITIONS_AHEAD_COVERED: ((), (), ()),
    setup.PARTITIONS_AHEAD_KEPT: ((), (), ()),
    setup.PARTITIONS_AHEAD_CREATED: (_PERIODS, _PERIODS, ()),
    setup.PARTITIONS_AHEAD_MISSING: (_PERIODS, (), _PERIODS),
    setup.PARTITIONS_AHEAD_DENIED: (_PERIODS, (), _PERIODS),
    setup.PARTITIONS_AHEAD_UNVERIFIED: (_PERIODS, _PERIODS, _PERIODS),
    setup.PARTITIONS_AHEAD_UNMEASURED: ((), (), ()),
}


class _ДокладLike(Protocol):
    """Форма доклада переносчика: поля трёх счётов и печатная строка.

    Модуль загружается из файла (`load_script`), поэтому его класс не виден типизатору; протокол
    держит типы полей, не подменяя носитель (приём `tests/unit/test_deploy_check_host.py`).
    """

    periods: tuple[str, ...]
    missing_before: tuple[str, ...]
    created: tuple[str, ...]
    missing_after: tuple[str, ...]
    verdict: str
    word: str | None
    code: int

    @property
    def summary_line(self) -> str: ...


def _доклад(
    вердикт: str = setup.PARTITIONS_AHEAD_COVERED,
    *,
    tool: str | None = None,
    момент: datetime = _MOMENT,
    периоды: tuple[str, ...] = _PERIODS,
    до: tuple[str, ...] | None = None,
    создано: tuple[str, ...] | None = None,
    после: tuple[str, ...] | None = None,
    слово: object = _НЕ_ЗАДАНО,
    код: int | None = None,
    роль: str = "tbot",
    источник: str = setup.MOMENT_FROM_ARG,
) -> _ДокладLike:
    """Собрать `CoverageReport` без противоречий; противоречия подаются аргументами счётчиков.

    `слово=...` (sentinel) берёт слово, которым вердикт обязан называться: проверка противоречий
    подаёт его явно, когда хочет проверить другое поле.
    """
    значение_слова = _слово(вердикт) if слово is _НЕ_ЗАДАНО else слово
    инструмент = setup.TOOL_CHECK if вердикт in setup.CHECK_VERDICTS else setup.TOOL_ENSURE
    до_по_умолчанию, создано_по_умолчанию, после_по_умолчанию = _СЧЁТА.get(вердикт, ((), (), ()))
    собранный = setup.CoverageReport(
        tool=инструмент if tool is None else tool,
        moment=момент,
        moment_source=источник,
        role=роль,
        periods=периоды,
        missing_before=до_по_умолчанию if до is None else до,
        created=создано_по_умолчанию if создано is None else создано,
        missing_after=после_по_умолчанию if после is None else после,
        verdict=вердикт,
        word=значение_слова,
        code=setup.VERDICT_CODES.get(вердикт, setup.EXIT_UNMEASURED) if код is None else код,
    )
    return cast("_ДокладLike", собранный)


def _слово(вердикт: str) -> str | None:
    """Какое слово обязан называть вердикт, чтобы доклад прошёл построение."""
    if вердикт == setup.PARTITIONS_AHEAD_DENIED:
        return carrier.PARTITION_PRIVILEGE_DENIED
    if вердикт == setup.PARTITIONS_AHEAD_UNVERIFIED:
        return str(setup.PARTITIONS_SETUP_NOT_VERIFIED)
    if вердикт == setup.PARTITIONS_AHEAD_UNMEASURED:
        return str(setup.PARTITIONS_SETUP_DB_UNREACHABLE)
    return None
