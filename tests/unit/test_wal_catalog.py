"""Правило уборки архива WAL: нижняя граница задаётся копиями-основами (`T-702` R2b, `ADR-029` п. 28).

Оффлайновая половинка пары: живая — шаг job'а `compose-smoke` («архив WAL: уборка считается по
копиям-основам, а не по возрасту сегментов»), где сегменты лежат настоящие, снятые настоящей базой.
Здесь проверяется сама арифметика политики и то, что она НЕ делает.

Почему это отдельная программа, а не часть `wal-archive-command.sh`: архиватор обязан доставлять
сегменты и ничего не решать про удаление (`ADR-029` п. 23), а уборка обязана знать, какой WAL нужен
самой старой из хранимых копий-основ. Пока этого не знает — ни один сегмент не удаляется.

Что здесь держится тестами:

* грамматика имён архива: сегменты различаются внутри `pg_wal` по позиции, а метки копий, файлы
  истории линии времени, `.tmp.*` архиватора и чужие имена — не удаляемые объекты;
* сегмент без постфикса `.gpg` — это открытый сегмент на носителе, то есть уже нарушенный инвариант
  `ADR-029` п. 3: молча удалять его нельзя, уборка останавливается целиком;
* граница: удаляется строго ниже, не ниже — никогда, даже если сегмент старый;
* `keep_segments` — хвост под границей, страховка от скачка границы при удалении старейшей копии;
* граница берётся из манифестов копий-основ (`start_wal_file` минимальной из хранимых), и `keep`
  обязан совпадать с глубиной ретенции копий, иначе архив потеряет диапазон нужный копии;
* нет копии-основы / манифест без пригодной границы / кривая граница — коды 3 и 2, файлов не убрано;
* наблюдение за ростом носителя печатается рядом с планом, но правилом уборки не является
  (`ADR-034`, хвост `T-702` `R2c`): код возврата уборки определяется границей копии-основы, и
  «носитель переполнен» не имеет права ни остановить уборку нужного диапазона, ни ускорить её.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tests.paths import load_script

wal = load_script("wal_catalog")
backup = load_script("backup_catalog")

#: Требования источника — те же, что обязана нести копия-основа (`ADR-029` п. 32): без них
#: манифест копии больше не строится.
_RECOVERY_SOURCE = {
    "max_connections": "60",
    "superuser_reserved_connections": "3",
    "max_worker_processes": "8",
    "max_wal_senders": "0",
    "max_prepared_transactions": "0",
    "max_locks_per_transaction": "64",
}


#: Имя сегмента — 24 hex-символа: 8 (линия времени) + 16 (позиция). Номер подставляется в
#: нижние 8 разрядов позиции, поэтому `_segment(1) < _segment(2)` совпадает с порядком имён.
def _segment(index: int) -> str:
    """Имя сегмента WAL по порядковому номеру — в той же грамматике, что пишет база."""
    return f"0000000100000000{index:08x}"


def _archive(archive_dir: Path, names: list[str], size: int = 4) -> None:
    archive_dir.mkdir(parents=True, exist_ok=True)
    for name in names:
        (archive_dir / name).write_bytes(b"x" * size)


def _segments(archive_dir: Path, first: int, last: int) -> list[str]:
    names = [f"{_segment(i)}.gpg" for i in range(first, last + 1)]
    _archive(archive_dir, names)
    return names


def _base_dir(bases_dir: Path, specs: list[tuple[str, str, str]]) -> None:
    """Собрать каталог копий-основ: тройка файлов на каждую запись спецификации.

    Спецификация — `(метка_времени, start_wal_file, stop_wal_file)`. Манифест пишется тем же
    `build_base_meta` + `write_meta`, что и настоящим оркестратором: тест обязан ловить случай,
    когда каталог перестаёт понимать собственный формат манифеста.
    """
    bases_dir.mkdir(parents=True, exist_ok=True)
    for utc_raw, start, stop in specs:
        when = datetime.strptime(utc_raw, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        name = backup.BaseName.new(when)
        cipher = bases_dir / name.base_file
        cipher.write_bytes(b"cipher" * 4)
        meta = backup.build_base_meta(
            name=name,
            plain_bytes=24,
            cipher_bytes=24,
            cipher_sha256="a" * 64,
            plain_sha256="b" * 64,
            pg_version="postgres 16.4",
            pgbb_version="pg_basebackup 16.4",
            gpg_version="gpg 2.4",
            control={},
            start_wal_file=start,
            stop_wal_file=stop,
            system_identifier="7451234567890123456",
            recovery=dict(_RECOVERY_SOURCE),
            label="tbot-base",
        )
        backup.write_meta(bases_dir / name.meta_file, meta, backup.BASE_META_KEYS)


#: План приходит из динамически загруженного модуля скрипта: его класс нельзя назвать
#: статически (модуль грузится по пути), а поля проверяются самими тестами.
type _PlanLike = Any


def _plan(archive_dir: Path, boundary: str, keep_segments: int | None = None) -> _PlanLike:
    snapshot = wal.scan_wal(archive_dir)
    segments = wal.KEEP_SEGMENTS_DEFAULT if keep_segments is None else keep_segments
    return wal.plan_wal_retention(snapshot, boundary, keep_segments=segments)


# ─── грамматика имён архива ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("00000001000000000000000a.gpg", wal.KIND_SEGMENT),
        ("00000001000000000000000A.gpg", wal.KIND_SEGMENT),
        ("00000002.history.gpg", wal.KIND_HISTORY),
        ("00000001000000000000000A.00000020.backup.gpg", wal.KIND_BACKUP),
        ("00000001000000000000000A.00000020.historybackup.gpg", wal.KIND_HISTORY_BACKUP),
        ("00000001000000000000000A.00000020.gpg", wal.KIND_LABEL),
        (".tmp.00000001000000000000000A.a1b2c3d4", wal.KIND_TMP),
        ("README.txt", wal.KIND_UNKNOWN),
        ("00000001000000000000000A.gpg.tmp", wal.KIND_UNKNOWN),
        ("00000002.history", wal.KIND_UNKNOWN),
        ("00000001000000000000000A.backup", wal.KIND_UNKNOWN),
    ],
)
def test_имя_архива_разбирается_по_грамматике_носителя(name: str, kind: str) -> None:
    # Грамматика носителя — «имя Postgres + `.gpg`»: архиватор пишет шифртекст (`ADR-029` п. 15),
    # и убирать приходится ровно то, что лежит, а не то, что подавалось archiver'у.
    assert wal.classify_wal_name(name)[0] == kind


def test_позиция_сегмента_читается_из_имени_а_регистр_не_влияет_на_порядок() -> None:
    upper = wal.classify_wal_name("0000000100000000000000FF.gpg")
    lower = wal.classify_wal_name("0000000100000000000000ff.gpg")
    assert upper == lower
    assert upper[1] == "0000000100000000000000FF"


def test_открытый_сегмент_без_gpg_это_улика_а_не_сегмент_для_удаления() -> None:
    kind, key = wal.classify_wal_name("0000000100000000000000ff")
    assert kind == wal.KIND_PLAIN
    assert key == "0000000100000000000000FF"


def test_временное_имя_архиватора_не_путается_с_меткой_копии() -> None:
    # `.tmp.<сегмент>.<8 hex>` оканчивается точкой с hex-символами — внешне `<сегмент>.<tli>`.
    # Проверка `.tmp.` стоит первой именно поэтому.
    assert wal.classify_wal_name(".tmp.00000001000000000000000A.deadbeef")[0] == wal.KIND_TMP


# ─── снимок каталога ──────────────────────────────────────────────────────────────────────────


def test_снимок_разделяет_сегменты_метки_и_чужие_имена(tmp_path: Path) -> None:
    archive = tmp_path / "wal"
    _segments(archive, 1, 3)
    _archive(
        archive,
        [
            "00000002.history.gpg",
            "000000010000000000000002.00000020.backup.gpg",
            ".tmp.000000010000000000000004.a1b2c3d4",
            "README.txt",
        ],
    )
    snapshot = wal.scan_wal(archive)
    assert [entry.name for entry in snapshot.segments] == [
        "000000010000000000000001.gpg",
        "000000010000000000000002.gpg",
        "000000010000000000000003.gpg",
    ]
    assert snapshot.segment_bytes == 12
    kinds = {entry.name: entry.kind for entry in snapshot.others}
    assert kinds["00000002.history.gpg"] == wal.KIND_HISTORY
    assert kinds["README.txt"] == wal.KIND_UNKNOWN
    assert kinds[".tmp.000000010000000000000004.a1b2c3d4"] == wal.KIND_TMP


def test_симлинк_не_попадает_ни_в_сегменты_ни_в_удаление(tmp_path: Path) -> None:
    archive = tmp_path / "wal"
    _segments(archive, 1, 2)
    link = archive / "0000000100000000000000ff.gpg"
    try:
        link.symlink_to(archive / "000000010000000000000001.gpg")
    except (OSError, NotImplementedError):  # Windows без прав разработчика: проба недоступна
        pytest.skip("создание симлинка недоступно без привилегий")
    snapshot = wal.scan_wal(archive)
    assert link.name in snapshot.links
    assert link.name not in [entry.name for entry in snapshot.segments]


def test_каталога_не_существует_это_ошибка_использования(tmp_path: Path) -> None:
    with pytest.raises(wal.CatalogError) as excinfo:
        wal.scan_wal(tmp_path / "нет-такого-каталога")
    assert excinfo.value.code == wal.EXIT_USAGE


# ─── граница и арифметика уборки ───────────────────────────────────────────────────────────────


def test_удаляются_сегменты_строго_ниже_границы_а_граница_и_выше_не_трогаются(
    tmp_path: Path,
) -> None:
    archive = tmp_path / "wal"
    _segments(archive, 1, 6)
    plan = _plan(archive, _segment(4), keep_segments=0)
    # Порядок — от старейшего к свежему (порядок снимка каталога): прогон обязан оставаться
    # разборным в журнале, а план от этого не меняется.
    assert [removal.entry.name for removal in plan.remove] == [
        f"{_segment(1)}.gpg",
        f"{_segment(2)}.gpg",
        f"{_segment(3)}.gpg",
    ]
    assert {entry.name for entry in plan.keep} == {
        f"{_segment(4)}.gpg",
        f"{_segment(5)}.gpg",
        f"{_segment(6)}.gpg",
    }
    assert plan.freed_bytes == 12
    assert plan.alert is None


def test_хвост_под_границей_остаётся_страховкой_от_её_скачка(tmp_path: Path) -> None:
    archive = tmp_path / "wal"
    _segments(archive, 1, 6)
    plan = _plan(archive, _segment(6), keep_segments=wal.KEEP_SEGMENTS_DEFAULT)
    removed = {removal.entry.name for removal in plan.remove}
    assert removed == {f"{_segment(1)}.gpg"}
    assert f"{_segment(2)}.gpg" in {entry.name for entry in plan.keep}


def test_старый_сегмент_не_ниже_границы_не_удаляется_никогда(tmp_path: Path) -> None:
    archive = tmp_path / "wal"
    _segments(archive, 1, 2)
    plan = _plan(archive, _segment(1), keep_segments=0)
    assert plan.remove == ()
    assert plan.alert is None
    assert "не ниже границы" in plan.verdict


@pytest.mark.parametrize(
    "protected",
    [
        "00000002.history.gpg",
        "000000010000000000000001.00000020.backup.gpg",
        "000000010000000000000001.00000020.historybackup.gpg",
        "000000010000000000000001.00000020.gpg",
        ".tmp.000000010000000000000001.a1b2c3d4",
        "README.txt",
    ],
)
def test_метки_копий_история_временные_файлы_и_чужие_имена_переживают_уборку(
    tmp_path: Path, protected: str
) -> None:
    # Все эти имена лежат НИЖЕ границы, и всё равно остаются: у history-файла нет «лишнего» возраста,
    # а `.tmp.*` пишется прямо сейчас (`ADR-029` п. 28).
    archive = tmp_path / "wal"
    _segments(archive, 1, 4)
    (archive / protected).write_bytes(b"x" * 3)
    plan = _plan(archive, _segment(4), keep_segments=0)
    assert protected not in {removal.entry.name for removal in plan.remove}
    assert wal.apply_wal_plan(plan) >= len(plan.remove)
    assert (archive / protected).exists()


def test_открытый_сегмент_на_носителе_останавливает_уборку_целиком(tmp_path: Path) -> None:
    archive = tmp_path / "wal"
    _segments(archive, 1, 4)
    (archive / _segment(2)).write_bytes(b"x" * 4)  # без .gpg — открытый сегмент
    plan = _plan(archive, _segment(4), keep_segments=0)
    assert plan.alert == "PLAIN_SEGMENT_ON_CARRIER"
    assert plan.remove == ()
    assert "ADR-029" in plan.verdict
    # `apply` обязан оставить в покое и открытые сегменты, и те, что планировались до остановки.
    wal.apply_wal_plan(plan)
    assert (archive / _segment(2)).exists()
    assert (archive / f"{_segment(1)}.gpg").exists()


# ─── граница из копий-основ ───────────────────────────────────────────────────────────────────


def test_граница_берётся_из_старейшей_хранимой_копии_а_keep_учитывает_глубину(
    tmp_path: Path,
) -> None:
    bases = tmp_path / "bases"
    _base_dir(
        bases,
        [
            ("20261201T030000Z", _segment(4), _segment(6)),
            ("20261202T030000Z", _segment(9), _segment(11)),
        ],
    )
    assert backup.wal_boundary(bases).boundary == _segment(4)
    # Глубина ретенции копий — та же, что у ретенции WAL: иначе граница считается по копии, которую
    # уборка копий уже сняла, и архив теряет диапазон, нужный оставшейся копии.
    assert backup.wal_boundary(bases, keep=1).boundary == _segment(9)


def test_манифест_без_пригодной_границы_не_даёт_убирать_ничего(tmp_path: Path) -> None:
    bases = tmp_path / "bases"
    _base_dir(bases, [("20261201T030000Z", _segment(4), _segment(6))])
    name = backup.parse_base_name(next(iter(p.name for p in bases.glob("*.base.tar.gpg"))))
    assert name is not None
    meta_path = bases / name.meta_file
    meta = backup.read_meta(meta_path, backup.BASE_META_KEYS)
    meta["start_wal_file"] = "не-сегмент"
    backup.write_meta(meta_path, meta, backup.BASE_META_KEYS)
    report = backup.wal_boundary(bases)
    assert report.boundary is None
    assert report.alert == "BOUNDARY_UNKNOWN"
    archive = tmp_path / "wal"
    _segments(archive, 1, 4)
    plan = wal.plan_from_carrier(archive, bases_dir=bases, keep_segments=0)
    assert plan.remove == ()
    assert plan.alert == "BOUNDARY_UNKNOWN"
    assert (archive / f"{_segment(1)}.gpg").exists()


def test_без_копии_основы_архив_не_трогается_вовсе(tmp_path: Path) -> None:
    bases = tmp_path / "bases"
    bases.mkdir()
    archive = tmp_path / "wal"
    _segments(archive, 1, 5)
    code = wal.main(["--archive-dir", str(archive), "--bases-dir", str(bases), "--apply"])
    assert code == wal.EXIT_ALERT
    assert len(list(archive.iterdir())) == 5


def test_кривая_граница_это_ошибка_использования(tmp_path: Path) -> None:
    archive = tmp_path / "wal"
    _segments(archive, 1, 3)
    code = wal.main(["--archive-dir", str(archive), "--boundary", "zzz"])
    assert code == wal.EXIT_USAGE


def test_граница_должна_быть_указана_явно_или_через_каталог_копий(tmp_path: Path) -> None:
    archive = tmp_path / "wal"
    _segments(archive, 1, 2)
    assert wal.main(["--archive-dir", str(archive)]) == wal.EXIT_USAGE


# ─── применение плана ─────────────────────────────────────────────────────────────────────────


def test_apply_удаляет_только_запланированное(tmp_path: Path) -> None:
    archive = tmp_path / "wal"
    _segments(archive, 1, 5)
    (archive / "README.txt").write_bytes(b"x")
    plan = _plan(archive, _segment(4), keep_segments=1)
    planned = {removal.entry.name for removal in plan.remove}
    removed = wal.apply_wal_plan(plan)
    assert removed == len(planned)
    left = {path.name for path in archive.iterdir()}
    assert planned.isdisjoint(left)
    assert {"README.txt", f"{_segment(4)}.gpg", f"{_segment(5)}.gpg"} <= left


def test_CLI_вердикт_обязан_называть_машинное_имя_вердикта(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Оркестратор и пробы сверяют токен вердикта, а не его пересказ.

    Замер CI `46569272852`: шаг ретенции искал `NO_BASE_COPY` в выводе `wal_catalog.py`, а
    инструмент печатал только пересказ того же вердикта — «копий-основ нет — нижняя граница WAL
    не вычисляется…». Политика отработала верно (код 3, ни один сегмент не удалён), но проба
    покраснела с формулировкой «отказ без копии-основы оформлен без NO_BASE_COPY»: вердикт без
    машинного имени неотличим от другого вердикта того же яруса, и сверять его нечем.
    """
    archive = tmp_path / "wal"
    empty = tmp_path / "empty-bases"
    _segments(archive, 1, 3)
    empty.mkdir()
    code = wal.main(["--archive-dir", str(archive), "--bases-dir", str(empty), "--apply"])
    assert code == wal.EXIT_ALERT
    printed = capsys.readouterr()
    assert "NO_BASE_COPY" in printed.out + printed.err
    assert {path.name for path in archive.iterdir()} == {
        f"{_segment(index)}.gpg" for index in range(1, 4)
    }


@pytest.mark.parametrize("token", ["NO_BASE_COPY", "BOUNDARY_UNKNOWN", "PLAIN_SEGMENT_ON_CARRIER"])
def test_вердикт_плана_содержит_машинное_имя_этого_вердикта(token: str) -> None:
    """Каждый отказный ярус обязан называть себя в строке вердикта (`ADR-029` п. 23)."""
    plan = wal.WalPlan(
        boundary="(не вычислена)",
        keep_segments=0,
        keep=(),
        remove=(),
        kept_bytes=0,
        freed_bytes=0,
        alert=token,
        notes=(),
    )
    assert token in plan.verdict


def test_прогон_через_cli_печатает_границу_и_вердикт(tmp_path: Path) -> None:
    archive = tmp_path / "wal"
    bases = tmp_path / "bases"
    _segments(archive, 1, 4)
    _base_dir(bases, [("20261201T030000Z", _segment(3), _segment(4))])
    code = wal.main(
        ["--archive-dir", str(archive), "--bases-dir", str(bases), "--keep-segments", "0"]
    )
    assert code == wal.EXIT_OK


# ─── наблюдение за ростом носителя рядом с планом уборки (`ADR-034`, `T-702` R2c) ─────────────


def _carrier_dirs(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Носитель в боевой форме: `wal`, `bases` и `dumps` — три каталога одного корня."""
    archive = tmp_path / "wal"
    bases = tmp_path / "bases"
    (tmp_path / "dumps").mkdir(parents=True, exist_ok=True)
    return archive, bases, tmp_path


def test_план_печатает_наблюдение_а_вердикт_плана_остаётся_последней_строкой(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Два вердикта в одном выводе различимы, и последний из них — про уборку.

    Оркестратор и пробы берут последнюю строку вывода (`awk 'END {print}'`), поэтому наблюдение
    печатается до неё и со своим префиксом. Иначе прогон копии-основы начал бы читать вердикт
    потолка как вердикт границы — тот класс ошибки, где скрипт принимает решение по чужой строке.
    """
    archive, bases, carrier = _carrier_dirs(tmp_path)
    _segments(archive, 1, 4)
    _base_dir(bases, [("20261201T030000Z", _segment(3), _segment(4))])
    code = wal.main(
        [
            "--archive-dir",
            str(archive),
            "--bases-dir",
            str(bases),
            "--carrier-dir",
            str(carrier),
            "--keep-segments",
            "0",
        ]
    )
    printed = capsys.readouterr()
    lines = printed.out.strip().splitlines()
    assert code == wal.EXIT_OK
    assert lines[-1].startswith(
        ("вердикт ", "сегментов:")
    ), f"последняя строка обязана быть вердиктом плана уборки: {lines[-1]!r}"
    observed = [line for line in lines if line.startswith("наблюдение: ")]
    assert any(
        line.startswith("наблюдение: каталог\t") for line in observed
    ), "наблюдение обязано печататься рядом с планом уборки и со своим префиксом"
    assert any(line.startswith("наблюдение: вердикт ARCHIVE_OK") for line in observed)
    assert lines.index(observed[-1]) < len(lines) - 1, "вердикт плана — после наблюдения"


def test_критический_ярус_наблюдения_не_меняет_код_уборки(tmp_path: Path) -> None:
    """Потолок переполнен — уборка отвечает тем же кодом, что и без наблюдения.

    Иначе «носитель переполнен» остановило бы уборку диапазона, нужного оставшейся копии, либо
    заставило бы.plan_wal_retention вырезать больше. Арифметика уборки выводится из границы копии-
    основы (`ADR-029` п. 23), а не из свободного места: превратить порог в пятый код возврата —
    значит разрешить инструменту уменьшать RPO ради собственного зелёного цвета.
    """
    archive, bases, carrier = _carrier_dirs(tmp_path)
    _segments(archive, 1, 4)
    _base_dir(bases, [("20261201T030000Z", _segment(3), _segment(4))])
    plan_code = wal.main(
        [
            "--archive-dir",
            str(archive),
            "--bases-dir",
            str(bases),
            "--carrier-dir",
            str(carrier),
            "--no-observe",
            "--keep-segments",
            "0",
        ]
    )
    observed_code = wal.main(
        [
            "--archive-dir",
            str(archive),
            "--bases-dir",
            str(bases),
            "--carrier-dir",
            str(carrier),
            "--cap-bytes",
            "1",
            "--keep-segments",
            "0",
        ]
    )
    assert observed_code == plan_code == wal.EXIT_OK


def test_критический_ярус_наблюдения_не_вырезает_лишних_сегментов(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Список удалений не меняется от того, что носитель упёрся в потолок.

    Это та же проверка, что выше, но на `--apply`: право удалять даёт план границы, и порог не
    имеет права его расширять. Удаление сегмента не ниже границы лишает оставшуюся копию-основу
    WAL, то есть уменьшает глубину отката молча.
    """

    def _apply(cap_bytes: str | None) -> list[str]:
        archive, bases, carrier = _carrier_dirs(tmp_path / (cap_bytes or "plain"))
        _segments(archive, 1, 4)
        _base_dir(bases, [("20261201T030000Z", _segment(3), _segment(4))])
        argv = [
            "--archive-dir",
            str(archive),
            "--bases-dir",
            str(bases),
            "--carrier-dir",
            str(carrier),
            "--apply",
            "--keep-segments",
            "0",
        ]
        if cap_bytes is not None:
            argv += ["--cap-bytes", cap_bytes]
        code = wal.main(argv)
        printed = capsys.readouterr()
        removed = sorted(
            line.split("\t")[1] for line in printed.out.splitlines() if line.startswith("удаляем\t")
        )
        assert code == wal.EXIT_OK
        assert (
            cap_bytes is None or "вердикт ARCHIVE_CRITICAL" in printed.out
        ), "маленький потолок обязан был дать критический ярус — иначе проверка ничего не мерит"
        return removed

    plain = _apply(None)
    critical = _apply("1")
    assert plain, "план обязан был что-то убрать — иначе проверка ничего не утверждает"
    assert critical == plain


def test_носитель_по_умолчанию_каталог_выше_архива_WAL(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Без `--carrier-dir` мерится родитель архива: на площадке это ровно `/var/backups/tbot`.

    Пути печатаются в каждой строке наблюдения именно поэтому: «мерили разные каталоги» видно из
    вывода, а не после того, как оператор сложит в уме два числа.
    """
    archive, bases, carrier = _carrier_dirs(tmp_path)
    _segments(archive, 1, 2)
    _base_dir(bases, [("20261201T030000Z", _segment(1), _segment(2))])
    code = wal.main(
        ["--archive-dir", str(archive), "--bases-dir", str(bases), "--keep-segments", "0"]
    )
    printed = capsys.readouterr()
    assert code == wal.EXIT_OK
    assert str(carrier) in printed.out, "наблюдение мерит корень носителя, а не архив WAL"
