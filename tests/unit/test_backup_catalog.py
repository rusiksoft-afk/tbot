"""Политика каталога дампов: имена, манифест, контрольные значения, ретенция (`T-702` R1, `ADR-029`).

Оффлайновая половинка. Живая — шаг job'а `compose-smoke` («бэкап: дамп, шифрование до записи,
манифест»), где дамп снимается с настоящей базы стенда: здесь проверяются правила и границы, там —
что правила приложены к настоящему `pg_dump`.

Что здесь держится тестами, а не «доверием к скрипту»:

* имена и суффиксы — единый источник (`DumpName`); расхождение имени записи с именем, которое
  удаляет ретенция, означает «копия лежит, а политика её не видит»;
* ярусы ретенции: контрактные 3+2+3 не вырезаются, при потолке страдают сверхквотные и старейшие
  еженедельные, а дальше — алерт с отдельным кодом возврата (`TZ` §14.10, `ADR-002` п. 3);
* чужие имена и симлинки не удаляются; сироты (дампа нет — файл лежит, и наоборот) видны в вердикте;
* манифест нельзя записать кривой (версия, состав полей, форма sha256) и нельзя прочитать молча,
  если он чужой версии;
* ярусы `hard`/`advisory` в сверке: единственное отличие счётчиков не ломает прогон, расхождение
  структуры — ломает;
* наблюдение за ростом носителя (`ADR-034`, хвост `T-702` `R2c`): коридор 60 %/80 % от потолка
  20 ГиБ, замкнутый набор токенов `ARCHIVE_OK` / `ARCHIVE_WARN` / `ARCHIVE_CRITICAL` /
  `ARCHIVE_PARTIAL`, коды только `{0, 2, 3}` из общего набора `{0, 2, 3, 4}` — и полное отсутствие
  права что-либо удалять: порог измеряет, убирают планы (`ADR-029` п. 23).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import pytest

from tests.paths import load_script

module = load_script("backup_catalog")

MOMENT = datetime(2026, 11, 30, 3, 0, 0, tzinfo=UTC)
REGISTRY = Path(__file__).resolve().parents[2] / "deploy" / "backup" / "control_queries.toml"


def _dump_name(kind: str, day: int, hour: int = 3) -> str:
    return f"tbot-202611{day:02d}T{hour:02d}0000Z-{kind}.dump.gpg"


def _write_catalog(catalog: Path, spec: list[tuple[str, int]]) -> None:
    catalog.mkdir(parents=True, exist_ok=True)
    for name, size in spec:
        (catalog / name).write_bytes(b"x" * size)


def _catalog_with_trio(catalog: Path, kind: str, day: int, size: int = 10) -> None:
    stem = f"tbot-202611{day:02d}T030000Z-{kind}"
    _write_catalog(
        catalog,
        [(stem + ".dump.gpg", size), (stem + ".dump.sha256", 4), (stem + ".dump.meta", 4)],
    )


# ─── имена ────────────────────────────────────────────────────────────────────────────────────


def test_тройка_файлов_имеет_общую_основу_и_разные_суффиксы() -> None:
    name = module.new_name("pre-deploy", MOMENT)
    assert name.dump_file == "tbot-20261130T030000Z-pre-deploy.dump.gpg"
    assert name.sha_file == "tbot-20261130T030000Z-pre-deploy.dump.sha256"
    assert name.meta_file == "tbot-20261130T030000Z-pre-deploy.dump.meta"
    assert name.stem == "tbot-20261130T030000Z-pre-deploy"


def test_имя_копии_разбирается_обратно_а_боковые_файлы_копией_не_считаются() -> None:
    name = module.new_name("daily", MOMENT)
    parsed = module.parse_dump_name(name.dump_file)
    assert parsed is not None
    assert parsed.kind == "daily"
    assert parsed.when == MOMENT
    assert module.parse_dump_name(name.sha_file) is None
    assert module.parse_dump_name(name.meta_file) is None
    assert module.parse_artifact_name(name.sha_file) is not None
    assert module.parse_artifact_name(name.meta_file) is not None


@pytest.mark.parametrize(
    "bad",
    [
        "tbot-20261330T030000Z-daily.dump.gpg",  # месяц 13: дата невозможная
        "tbot-20261130T030000Z-Daily.dump.gpg",  # регистр класса
        "tbot-20261130T03000-daily.dump.gpg",  # обрезанная метка
        "backup.dump.gpg",
        "tbot-20261130T030000Z-daily.dump.gpg.sig",
        "tbot-20261130T030000Z-daily.dump.gzpg",
        "README.txt",
    ],
)
def test_чужое_имя_грамматике_не_соответствует(bad: str) -> None:
    assert module.parse_dump_name(bad) is None
    assert module.parse_artifact_name(bad) is None


@pytest.mark.parametrize("kind", ["monthly", "nightly", "DAILY", ""])
def test_неизвестный_класс_копии_это_ошибка_использования(kind: str) -> None:
    with pytest.raises(module.CatalogError) as caught:
        module.parse_kind(kind)
    assert caught.value.code == module.EXIT_USAGE


def test_наивная_метка_времени_отказывается_а_не_считается_локальной() -> None:
    # Наивная метка делается из осознанно часовной, а не конструктором без tzinfo:
    # правила риффа требуют tzinfo, а смысл пробы — именно «без часового пояса».
    naive = MOMENT.replace(tzinfo=None)
    with pytest.raises(module.CatalogError) as caught:
        module.new_name("daily", naive)
    assert caught.value.code == module.EXIT_USAGE


def test_метка_из_аргумента_разбирается_в_обеих_формах() -> None:
    assert module.parse_moment("20261130T030000Z") == MOMENT
    assert module.parse_moment("2026-11-30T03:00:00+00:00") == MOMENT
    with pytest.raises(module.CatalogError):
        module.parse_moment("вчера")


# ─── снимок каталога ──────────────────────────────────────────────────────────────────────────


def test_каталог_разбирается_на_копии_сироты_и_чужие_имена(tmp_path: Path) -> None:
    dumps = tmp_path / "dumps"
    _catalog_with_trio(dumps, "daily", 12)
    _write_catalog(dumps, [("tbot-20261111T030000Z-daily.dump.gpg", 7)])  # без суммы и манифеста
    _write_catalog(dumps, [("tbot-20261101T030000Z-weekly.dump.meta", 3)])  # сирота
    _write_catalog(dumps, [("учение-2026.dump", 5), ("notes.md", 2)])
    (dumps / "wal").mkdir()
    (dumps / "wal" / "000000010000000000000001.gpg").write_bytes(b"w")

    snapshot = module.scan_catalog(dumps)
    names = [entry.name for entry in snapshot.entries]
    assert names == [
        "tbot-20261112T030000Z-daily.dump.gpg",
        "tbot-20261111T030000Z-daily.dump.gpg",
    ]
    assert sorted(snapshot.unknown) == ["notes.md", "учение-2026.dump"]
    assert snapshot.links == ()
    reasons = {orphan.name: orphan.why for orphan in snapshot.orphans}
    assert "tbot-20261111T030000Z-daily.dump.gpg" in reasons
    assert "tbot-20261101T030000Z-weekly.dump.meta" in reasons
    assert len(snapshot.entries[0].sidecars) == 2


def test_каталог_в_котором_нечего_читать_не_выдумывается() -> None:
    with pytest.raises(module.CatalogError) as caught:
        module.scan_catalog(Path("/нет-такого-каталога-тбот"))
    assert caught.value.code == module.EXIT_USAGE


def test_симлинк_не_попадает_ни_в_копии_ни_в_чужие_имена(tmp_path: Path) -> None:
    dumps = tmp_path / "dumps"
    _catalog_with_trio(dumps, "daily", 10)
    link = dumps / "tbot-20261109T030000Z-daily.dump.gpg"
    try:
        link.symlink_to(dumps / "tbot-20261110T030000Z-daily.dump.gpg")
    except (OSError, NotImplementedError):  # Windows без прав разработчика: проба недоступна
        pytest.skip("создание симлинка недоступно без привилегий")
    snapshot = module.scan_catalog(dumps)
    assert link.name in snapshot.links
    assert link.name not in [entry.name for entry in snapshot.entries]


# ─── ретенция: ярусы ──────────────────────────────────────────────────────────────────────────


#: План ретенции приходит из динамически загруженного модуля скрипта: его класс нельзя
#: назвать статически (модуль грузится по пути), а поля проверяются самими тестами.
type _PlanLike = Any


def _plan(catalog: Path, cap_bytes: int | None = None) -> _PlanLike:
    snapshot = module.scan_catalog(catalog)
    cap = module.CAP_BYTES_DEFAULT if cap_bytes is None else cap_bytes
    return module.plan_retention(snapshot, cap_bytes=cap)


def test_сверх_квоты_снимаются_старейшие_в_своём_классе_а_контрактный_набор_цел(
    tmp_path: Path,
) -> None:
    dumps = tmp_path / "dumps"
    for day in (5, 6, 7, 8, 9):
        _catalog_with_trio(dumps, "daily", day)
    for day in (1, 2, 3):
        _catalog_with_trio(dumps, "weekly", day)
    for day in (14, 15, 16, 17):
        _catalog_with_trio(dumps, "pre-deploy", day)

    plan = _plan(dumps)
    assert plan.alert is None
    removed = [(removal.entry.kind, removal.entry.name) for removal in plan.remove]
    assert ("daily", _dump_name("daily", 5)) in removed
    assert ("weekly", _dump_name("weekly", 1)) in removed
    assert ("pre-deploy", _dump_name("pre-deploy", 14)) in removed
    assert sum(1 for entry in plan.keep if entry.kind == "daily") == 3
    assert sum(1 for entry in plan.keep if entry.kind == "weekly") == 2
    assert sum(1 for entry in plan.keep if entry.kind == "pre-deploy") == 3


def test_при_потолке_старейшие_еженедельные_уходят_а_ежедневные_не_трогают(tmp_path: Path) -> None:
    dumps = tmp_path / "dumps"
    for day in (20, 21, 22):
        _catalog_with_trio(dumps, "daily", day, size=100)
    for day in (2, 9):
        _catalog_with_trio(dumps, "weekly", day, size=100)
    for day in (25, 26, 27):
        _catalog_with_trio(dumps, "pre-deploy", day, size=100)

    plan = _plan(dumps, cap_bytes=500)
    removed = {removal.entry.name for removal in plan.remove}
    assert _dump_name("weekly", 2) in removed, "старейшая еженедельная уходит первой"
    assert _dump_name("weekly", 9) not in removed, "последняя еженедельная не вырезается"
    assert not [
        removal for removal in plan.remove if removal.entry.kind == "daily"
    ], "ежедневные копии при потолке не вырезаются — только алерт"
    assert plan.alert == "CAP_EXCEEDED"
    assert plan.kept_bytes > 500


def test_контрактный_набор_больше_потолка_это_решение_заказчика_а_не_удаление(
    tmp_path: Path,
) -> None:
    dumps = tmp_path / "dumps"
    for day in (20, 21, 22):
        _catalog_with_trio(dumps, "pre-deploy", day, size=1000)
    plan = _plan(dumps, cap_bytes=100)
    assert plan.remove == ()
    assert plan.alert == "CAP_EXCEEDED"
    assert any("нужно решение заказчика" in note for note in plan.notes)


def test_ретенция_снимает_копию_вместе_с_боковыми_файлами_а_чужие_не_трогает(
    tmp_path: Path,
) -> None:
    dumps = tmp_path / "dumps"
    for day in (10, 11, 12, 13):
        _catalog_with_trio(dumps, "daily", day)
    _write_catalog(dumps, [("учение.dump", 1)])
    (dumps / "wal").mkdir()
    (dumps / "wal" / "x.gpg").write_bytes(b"1")

    plan = _plan(dumps)
    removed = module.apply_plan(plan)
    assert removed == 3  # дамп + чек-сумма + манифест
    assert (dumps / "учение.dump").is_file()
    assert (dumps / "wal" / "x.gpg").is_file()
    assert not (dumps / _dump_name("daily", 10)).exists()
    assert not (dumps / "tbot-20261110T030000Z-daily.dump.meta").exists()
    assert (dumps / _dump_name("daily", 13)).is_file()


def test_сироты_видны_в_вердикте_ретенции(tmp_path: Path) -> None:
    dumps = tmp_path / "dumps"
    _write_catalog(dumps, [("tbot-20261110T030000Z-daily.dump.gpg", 5)])
    plan = _plan(dumps)
    assert any("нет файла meta" in note for note in plan.notes)
    assert any("нет файла sha256" in note for note in plan.notes)


def test_пустой_каталог_не_считается_успехом_без_замечания(tmp_path: Path) -> None:
    dumps = tmp_path / "dumps"
    dumps.mkdir()
    plan = _plan(dumps)
    assert plan.keep == ()
    assert plan.remove == ()
    assert plan.alert is None
    assert any("каталог пуст" in note for note in plan.notes)


def test_возраст_копии_считается_по_имени_а_не_по_mtime(tmp_path: Path) -> None:
    """`mtime` правится `cp -p`, rsync'ом и переносом тома; возраст копии менять не должен."""
    dumps = tmp_path / "dumps"
    for day in (20, 21, 22, 23):
        _catalog_with_trio(dumps, "daily", day)
    # Самому свежему по имени файлу ставим самую раннюю метку файла: решение от этого меняться
    # не должно — порядок задаёт метка в имени.
    os.utime(dumps / _dump_name("daily", 23), (0, 0))
    plan = _plan(dumps)
    assert {removal.entry.name for removal in plan.remove} == {_dump_name("daily", 20)}


# ─── реестр контрольных запросов ──────────────────────────────────────────────────────────────


def test_реестр_загружается_ярусы_замкнуты_оба_непусты() -> None:
    queries = module.load_registry(REGISTRY)
    assert len(queries) >= 10
    assert {query.tier for query in queries} == set(module.TIERS)
    assert any(query.is_hard for query in queries)
    assert any(not query.is_hard for query in queries)
    assert len({query.name for query in queries}) == len(queries)
    for query in queries:
        assert module.stray_operator(query.sql) is None


def test_пачка_контрольных_запросов_выглядит_как_один_пакет_без_второго_оператора() -> None:
    queries = module.load_registry(REGISTRY)
    sql = module.emit_sql(queries)
    assert len(sql.strip().splitlines()) == len(queries)
    for query in queries:
        assert f"select '{query.name}' || chr(9) ||" in sql


def test_разделитель_внутри_строковой_литералы_не_считается_вторым_оператором() -> None:
    assert module.stray_operator("select string_agg(a, ';' order by a) from t") is None
    assert module.stray_operator("select 1; select 2") == ";"
    assert module.stray_operator("select 1 -- x") == "--"
    assert module.stray_operator("select 'a''b';") == ";"


def _strip_literals(sql: str) -> str:
    """Убрать строковые литералы: имена индексов и ограничений в реестре живут в кавычках
    (`conname = 'ix_web_audit_outbox_dedup_key'`), а обращению к колонке кавычки не нужны."""
    return re.sub(r"'[^']*'", " ", sql)


def test_отпечатки_не_читают_колонок_с_секретами_и_шифртекстами() -> None:
    """§8.4: хэш секрета — не секрет при маленьком множестве значений (отпечаток пароля учётной
    записи перебирается по словарю), поэтому в контрольные значения секреты не входят вовсе.
    Проверка текстовая: реестр читает человек, и правка «добавим hash в отпечаток» обязана падать
    здесь, а не на приёмке."""
    sql = _strip_literals(" ".join(query.sql for query in module.load_registry(REGISTRY))).lower()
    for forbidden in ("password_hash", "token_hash", "code_hash", "secret_enc", "dedup_key"):
        assert forbidden not in sql, f"реестр контрольных запросов читает колонку {forbidden}"


def test_значения_сверяются_полные_и_без_лишних_имён() -> None:
    queries = module.load_registry(REGISTRY)
    text = "\n".join(f"{query.name}\t1" for query in queries)
    values = module.control_from_tsv(text, queries)
    assert len(values) == len(queries)

    incomplete = "\n".join(f"{query.name}\t1" for query in queries[1:])
    with pytest.raises(module.CatalogError) as caught:
        module.control_from_tsv(incomplete, queries)
    assert caught.value.code == module.EXIT_UNEXPECTED

    extra = text + "\nextra_name\t1"
    with pytest.raises(module.CatalogError):
        module.control_from_tsv(extra, queries)


def test_сверка_совпало_всё_вердикт_чистый() -> None:
    queries = module.load_registry(REGISTRY)
    expected = {query.name: f"v-{query.name}" for query in queries}
    report = module.compare_control(expected, dict(expected), queries)
    assert report.alert is None
    assert report.notes == ()
    assert report.hard_total + report.advisory_total == len(queries)


def test_сверка_отличие_счётчика_это_замечание_а_не_провал() -> None:
    queries = module.load_registry(REGISTRY)
    expected = {query.name: f"v-{query.name}" for query in queries}
    actual = dict(expected)
    advisory = next(query.name for query in queries if not query.is_hard)
    actual[advisory] = "другое"
    report = module.compare_control(expected, actual, queries)
    assert report.alert == "CONTROL_ADVISED"
    assert any(advisory in note for note in report.notes)


def test_сверка_расхождение_структуры_ломает_прогон() -> None:
    queries = module.load_registry(REGISTRY)
    expected = {query.name: f"v-{query.name}" for query in queries}
    actual = dict(expected)
    hard = next(query.name for query in queries if query.is_hard)
    actual[hard] = "другое"
    report = module.compare_control(expected, actual, queries)
    assert report.alert == "CONTROL_MISMATCH"


# ─── манифест ──────────────────────────────────────────────────────────────────────────────────


def _meta_dict() -> dict[str, Any]:
    return cast(
        dict[str, Any],
        module.build_meta(
            name=module.new_name("daily", MOMENT),
            plain_bytes=100,
            cipher_bytes=140,
            cipher_sha256="a" * 64,
            plain_sha256="b" * 64,
            pg_version="postgres 16.4",
            gpg_version="gpg 2.4.4",
            control={"alembic_head": "0007"},
            notes=("проверка на стенде",),
        ),
    )


def test_манифест_пишется_и_читается_без_потери_полей(tmp_path: Path) -> None:
    path = tmp_path / "tbot-20261130T030000Z-daily.dump.meta"
    module.write_meta(path, _meta_dict())
    read = module.read_meta(path)
    assert read["kind"] == "daily"
    assert read["control"] == {"alembic_head": "0007"}
    assert read["cipher_sha256"] == "a" * 64
    assert not (tmp_path / (path.name + ".part")).exists(), "временный файл обязан быть удалён"


def test_манифест_с_кривым_хэшем_не_записывается(tmp_path: Path) -> None:
    meta = _meta_dict()
    meta["cipher_sha256"] = "zz"
    with pytest.raises(module.CatalogError):
        module.write_meta(tmp_path / "m.meta", meta)


def test_чужая_версия_манифеста_не_читается_молча(tmp_path: Path) -> None:
    path = tmp_path / "m.meta"
    payload = _meta_dict()
    payload["meta_version"] = 99
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(module.CatalogError) as caught:
        module.read_meta(path)
    assert "версию" in caught.value.detail


def test_в_манифесте_не_хватает_поля_это_отказ(tmp_path: Path) -> None:
    meta = _meta_dict()
    del meta["control"]
    with pytest.raises(module.CatalogError):
        module.write_meta(tmp_path / "m.meta", meta)


# ─── проверка копии до восстановления (`--tool verify`, `--tool list`) ────────────────────────

#: Вердикт `verify_copy` приходит из динамически загруженного модуля скрипта: класс нельзя
#: назвать статически, а поля проверяются самими тестами.
type _ReportLike = Any


def _valid_copy(
    catalog: Path,
    kind: str = "daily",
    day: int = 10,
    *,
    body: bytes | None = None,
    control_names: list[str] | None = None,
    meta_overrides: dict[str, object] | None = None,
    sha_names_other: str | None = None,
) -> str:
    """Собрать копию целиком так, как её пишет `backup.sh`: шифртекст, чек-сумма, манифест.

    Манифест строится тем же инструментом (`build_meta`/`write_meta`), а не переписывается в тесте:
    копия, собранная вручную, проверяла бы ручной же набор полей, и расхождение с полями
    инструмента осталось бы незамеченным.
    """
    queries = module.load_registry(REGISTRY)
    names = [query.name for query in queries] if control_names is None else control_names
    cipher_body = b"\x9c\x01\x02cipher-body" if body is None else body
    catalog.mkdir(parents=True, exist_ok=True)
    name = module.new_name(kind, MOMENT.replace(day=day))
    (catalog / name.dump_file).write_bytes(cipher_body)
    cipher_sha = module.sha256_of_file(catalog / name.dump_file)
    (catalog / name.sha_file).write_text(
        f"{cipher_sha}  {sha_names_other or name.dump_file}\n", encoding="utf-8"
    )
    meta = module.build_meta(
        name=name,
        plain_bytes=4096,
        cipher_bytes=len(cipher_body),
        cipher_sha256=cipher_sha,
        plain_sha256="b" * 64,
        pg_version="postgres 16.4",
        gpg_version="gpg 2.4.8",
        control=dict.fromkeys(names, "1"),
    )
    if meta_overrides:
        meta.update(meta_overrides)
    module.write_meta(catalog / name.meta_file, meta)
    return str(name.dump_file)


def _verify(catalog: Path, dump_name: str, **kwargs: object) -> _ReportLike:
    return module.verify_copy(catalog, dump_name, module.load_registry(REGISTRY), **kwargs)


def test_целая_копия_проверяется_без_замечаний_и_с_полным_перечнем(tmp_path: Path) -> None:
    """Положительная проба границы «есть чем восстанавливать».

    Без неё любой отказ разбирается как «проверка сломана», а не как «копия не годится».
    """
    dumps = tmp_path / "dumps"
    dump_name = _valid_copy(dumps)
    report = _verify(dumps, dump_name, plain_bytes=4096, plain_sha256="b" * 64)
    assert report.ok, report.notes
    assert report.control_total == len(module.load_registry(REGISTRY))
    assert "COPY_UNUSABLE" not in report.verdict


def test_обрезанный_шифртекст_ловится_по_хэшу_и_по_размеру(tmp_path: Path) -> None:
    """Главная находка `restore-verify`: файл есть, а восстановить с него нечего.

    Проверка идёт независимо: инструмент сам считает sha256 шифртекста, поэтому подделка
    чек-суммы или манифеста не оставляет «зелёного» пути.
    """
    dumps = tmp_path / "dumps"
    dump_name = _valid_copy(dumps, body=b"\x9c\x01\x02cipher-body")
    path = dumps / dump_name
    path.write_bytes(path.read_bytes()[:-1])
    report = _verify(dumps, dump_name)
    assert not report.ok
    joined = "\n".join(report.notes)
    assert "sha256 шифртекста не совпал с манифестом" in joined
    assert "размер шифртекста" in joined
    assert "COPY_UNUSABLE" in report.verdict


def test_чек_сумма_называющая_другой_файл_не_проверяет_эту_копию(tmp_path: Path) -> None:
    """Строка `sha256sum -c` обязана называть проверяемый файл.

    Иначе копия проверяется чужой чек-суммой: «файл цел» означает «цел какой-то другой файл».
    """
    dumps = tmp_path / "dumps"
    dump_name = _valid_copy(dumps, sha_names_other="tbot-20261101T030000Z-daily.dump.gpg")
    report = _verify(dumps, dump_name)
    assert not report.ok
    assert "называет файл" in "\n".join(report.notes)


def test_манифест_с_чужим_именем_копии_или_кривым_полем_отказывается(tmp_path: Path) -> None:
    """Манифест — источник ожиданий: имя и числовые поля сверяются, а не принимаются на веру."""
    dumps = tmp_path / "dumps"
    dump_name = _valid_copy(
        dumps,
        meta_overrides={"dump_file": "tbot-20261101T030000Z-daily.dump.gpg", "cipher_bytes": "abc"},
    )
    joined = "\n".join(_verify(dumps, dump_name).notes)
    assert "в манифесте имя" in joined
    assert "не является числом" in joined


def test_подделка_sha256_открытого_дампа_ловится_на_сверке_расшифровки(tmp_path: Path) -> None:
    """Манифест обещает другой sha256 открытого дампа — копия расшифровывается, но не та.

    Отдельно от порчи шифртекста: здесь файлы целы, а соврано ожидание. Так же ведёт себя копия,
    снятая другим ключом при том же имени.
    """
    dumps = tmp_path / "dumps"
    dump_name = _valid_copy(dumps)
    report = _verify(dumps, dump_name, plain_bytes=4096, plain_sha256="c" * 64)
    assert not report.ok
    assert "sha256 расшифрованного дампа не совпал с манифестом" in "\n".join(report.notes)


def test_размер_расшифрованного_дампа_сверяется_с_манифестом(tmp_path: Path) -> None:
    dumps = tmp_path / "dumps"
    dump_name = _valid_copy(dumps)
    report = _verify(dumps, dump_name, plain_bytes=100, plain_sha256="b" * 64)
    assert not report.ok
    assert "размер расшифрованного дампа" in "\n".join(report.notes)


def test_парность_полей_круговой_проверки_это_ошибка_использования(tmp_path: Path) -> None:
    """Одно значение круговой проверки без другого — половина вердикта, а не вердикт."""
    dumps = tmp_path / "dumps"
    dump_name = _valid_copy(dumps)
    with pytest.raises(module.CatalogError) as caught:
        _verify(dumps, dump_name, plain_bytes=4096)
    assert caught.value.code == module.EXIT_USAGE
    with pytest.raises(module.CatalogError) as caught:
        _verify(dumps, dump_name, plain_sha256="b" * 64)
    assert caught.value.code == module.EXIT_USAGE


def test_отсутствие_файла_копии_видно_в_вердикте_а_не_в_исключении(tmp_path: Path) -> None:
    """Осиротевший манифест или потерянная чек-сумма — вердикт «копию нельзя проверить».

    Здесь же граница возраста: `apply_plan` снимает все три файла разом, но копия, у которой
    кто-то удалил один файл, обязана быть видна, а не «проверить нечем и промолчать».
    """
    dumps = tmp_path / "dumps"
    dump_name = _valid_copy(dumps)
    stem = dump_name.removesuffix(".dump.gpg")
    (dumps / (stem + ".dump.sha256")).unlink()
    report = _verify(dumps, dump_name)
    assert not report.ok
    assert "нет файла чек-сумма" in "\n".join(report.notes)
    assert report.cipher_bytes > 0


def test_копия_снята_другим_перечнем_реестра_сравнивать_нечем(tmp_path: Path) -> None:
    """После правки реестра старая копия не обязана «валиваться» молча: находка именована.

    Ровно этот случай наступает после миграции схемы (`ADR-029` п. 5): копия лежит, а половины
    контрольных значений в ней нет. Вердикт обязан сказать «сравнивать нечем», а не «значения
    не совпали».
    """
    dumps = tmp_path / "dumps"
    queries = module.load_registry(REGISTRY)
    short = [query.name for query in queries][:-3]
    dump_name = _valid_copy(dumps, control_names=short)
    joined = "\n".join(_verify(dumps, dump_name).notes)
    assert "манифест снят другим перечнем реестра" in joined
    extra_copy = _valid_copy(
        dumps, day=11, control_names=[query.name for query in queries] + ["лишнее"]
    )
    assert "значения вне реестра" in "\n".join(_verify(dumps, extra_copy).notes)


def test_симлинк_вместо_копии_отказывается_а_не_читается(tmp_path: Path) -> None:
    """Симлинк в каталоге копий — путь наружу: значение читается не из того места (`ADR-005`)."""
    dumps = tmp_path / "dumps"
    dump_name = _valid_copy(dumps)
    path = dumps / dump_name
    target = tmp_path / "вне-каталога.gpg"
    target.write_bytes(path.read_bytes())
    path.unlink()
    try:
        path.symlink_to(target)
    except (OSError, NotImplementedError):  # Windows без прав разработчика: проба недоступна
        pytest.skip("создание симлинка недоступно без привилегий")
    with pytest.raises(module.CatalogError) as caught:
        _verify(dumps, dump_name)
    assert caught.value.code == module.EXIT_UNEXPECTED


def test_имя_вне_грамматики_это_ошибка_использования(tmp_path: Path) -> None:
    dumps = tmp_path / "dumps"
    _valid_copy(dumps)
    with pytest.raises(module.CatalogError) as caught:
        _verify(dumps, "tbot-202611-30-daily.dump.gpg")
    assert caught.value.code == module.EXIT_USAGE


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a" * 64 + "  tbot-x.dump.gpg\n", ("a" * 64, "tbot-x.dump.gpg")),
        ("b" * 64 + " *tbot-x.dump.gpg\n", ("b" * 64, "tbot-x.dump.gpg")),
        ("a" * 64 + "  tbot-x.dump.gpg\n" + "a" * 64 + "  tbot-y.dump.gpg\n", None),
        ("не вывод sha256sum\n", None),
        ("", None),
    ],
)
def test_файл_чек_сумм_разбирается_как_вывод_sha256sum(text: str, expected: object) -> None:
    assert module.parse_sha_line(text) == expected


def test_verify_через_cli_отдаёт_код_вердикта(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Код возврата — часть контракта: `3` («копия не годится») отличается от `4` («сбой инструмента»).

    `--check` на площадке вызывается именно этим режимом, и cron читает код, а не текст.
    """
    dumps = tmp_path / "dumps"
    dump_name = _valid_copy(dumps)
    code = module.main(["--tool", "verify", "--catalog", str(dumps), "--dump-name", dump_name])
    out = capsys.readouterr().out
    assert code == module.EXIT_OK
    assert "файлы, хэши и перечень значений сходятся" in out
    (dumps / dump_name).write_bytes(b"tampered-cipher-body")
    code = module.main(["--tool", "verify", "--catalog", str(dumps), "--dump-name", dump_name])
    out = capsys.readouterr().out
    assert code == module.EXIT_ALERT
    assert "COPY_UNUSABLE" in out
    assert "вердикт: копия не годится" in out


def test_verify_без_имени_копии_или_каталога_это_ошибка_использования(
    tmp_path: Path,
) -> None:
    assert module.main(["--tool", "verify", "--catalog", str(tmp_path)]) == module.EXIT_USAGE


def test_list_перечисляет_копии_свежие_вперёд_а_сироты_уходят_в_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Оркестратор берёт первую строку и получает самую свежую копию.

    Сортировка живёт в инструменте: отсортировать «по дате из имени» в оболочке — второй источник
    порядка, который расходится с порядком ретенции (`ADR-029` п. 4).
    """
    dumps = tmp_path / "dumps"
    fresh = _valid_copy(dumps, "daily", 20)
    old = _valid_copy(dumps, "pre-deploy", 3)
    (dumps / "archive.tar").write_bytes(b"x")
    (dumps / "tbot-20261102T030000Z-weekly.dump.meta").write_text("{}", encoding="utf-8")
    code = module.main(["--tool", "list", "--catalog", str(dumps)])
    captured = capsys.readouterr()
    assert code == module.EXIT_OK
    lines = captured.out.strip().splitlines()
    assert len(lines) == 2
    assert fresh in lines[0]
    assert old in lines[1]
    assert lines[0].count("\t") == 3
    assert "сирота" in captured.err
    assert "имя вне грамматики: archive.tar" in captured.err


def test_list_пустого_каталога_не_считается_успехом(tmp_path: Path) -> None:
    """Каталог без копий — вердикт с кодом, а не «пустой вывод и успех».

    Оркестратор по пустому выводу не имеет права восстанавливать «ничто».
    """
    dumps = tmp_path / "dumps"
    dumps.mkdir()
    assert module.main(["--tool", "list", "--catalog", str(dumps)]) == module.EXIT_ALERT


def test_sha256_файла_считается_по_частям_и_совпадает_с_целиком(tmp_path: Path) -> None:
    """Хэш считается независимо от `sha256sum`: блок в 1 МиБ — проверка, что чтение поточное."""
    path = tmp_path / "большой.dump.gpg"
    payload = bytes(range(256)) * 5000  # ≈1,25 МиБ: больше одного блока чтения
    path.write_bytes(payload)
    assert module.sha256_of_file(path) == hashlib.sha256(payload).hexdigest()


# ─── CLI ──────────────────────────────────────────────────────────────────────────────────────


def test_имена_для_оркестратора_печатаются_тремя_строками(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = module.main(["--tool", "name", "--kind", "weekly", "--utc", "20261130T030000Z"])
    lines = capsys.readouterr().out.strip().splitlines()
    assert code == module.EXIT_OK
    assert len(lines) == 3
    assert lines[0].endswith(".dump.gpg")
    assert lines[1].endswith(".dump.sha256")
    assert lines[2].endswith(".dump.meta")


def test_retention_через_cli_отдаёт_код_алерта(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dumps = tmp_path / "dumps"
    for day in (10, 11, 12):
        _catalog_with_trio(dumps, "daily", day, size=100)
    code = module.main(["--tool", "retention", "--catalog", str(dumps), "--cap-bytes", "120"])
    out = capsys.readouterr().out
    assert code == module.EXIT_ALERT
    assert "CAP_EXCEEDED" in out


def test_несовпадение_имени_дампа_с_классом_и_меткой_это_ошибка_использования(
    tmp_path: Path,
) -> None:
    tsv = tmp_path / "c.tsv"
    queries = module.load_registry(REGISTRY)
    tsv.write_text("\n".join(f"{query.name}\t1" for query in queries), encoding="utf-8")
    code = module.main(
        [
            "--tool",
            "meta",
            "--out",
            str(tmp_path / "m.meta"),
            "--kind",
            "daily",
            "--utc",
            "20261130T030000Z",
            "--dump-name",
            "tbot-20261129T030000Z-daily.dump.gpg",
            "--plain-bytes",
            "1",
            "--cipher-bytes",
            "2",
            "--cipher-sha256",
            "a" * 64,
            "--plain-sha256",
            "b" * 64,
            "--control-tsv",
            str(tsv),
        ]
    )
    assert code == module.EXIT_USAGE


# ─── копия-основа: имена, манифест, границы WAL (`T-702` R2b, `ADR-029` пп. 24–29) ─────────────

#: Копия-основа — физический слепок каталога данных (`pg_basebackup`). У неё свой каталог и своя
#: грамматика именно поэтому: путаница «дамп ↔ копия» означает, что политика удаляет не то, а
#: репетиция восстановления читает не ту копию.


def _base_name(day: int, hour: int = 3) -> str:
    return f"tbot-base-202612{day:02d}T{hour:02d}0000Z-full.base.tar.gpg"


def _segment(index: int) -> str:
    return f"0000000100000000{index:08x}"


def _base_trio(
    bases: Path,
    day: int,
    start: str,
    stop: str,
    size: int = 12,
) -> str:
    """Собрать тройку файлов копии-основы так же, как делает оркестратор."""
    bases.mkdir(parents=True, exist_ok=True)
    when = datetime(2026, 12, day, 3, 0, 0, tzinfo=UTC)
    name = module.BaseName.new(when)
    cipher = bases / name.base_file
    cipher.write_bytes(b"x" * size)
    queries = module.load_registry(REGISTRY)
    values = module.control_from_tsv("\n".join(f"{query.name}\t7" for query in queries), queries)
    meta = module.build_base_meta(
        name=name,
        plain_bytes=size,
        cipher_bytes=size,
        cipher_sha256=hashlib.sha256(cipher.read_bytes()).hexdigest(),
        plain_sha256="b" * 64,
        pg_version="postgres 16.4",
        pgbb_version="pg_basebackup 16.4",
        gpg_version="gpg 2.4",
        control=values,
        start_wal_file=start,
        stop_wal_file=stop,
        system_identifier="7451234567890123456",
        recovery=dict(_RECOVERY),
        label="tbot-base",
    )
    module.write_meta(bases / name.meta_file, meta, module.BASE_META_KEYS)
    (bases / name.sha_file).write_text(
        f"{meta['cipher_sha256']}  {name.base_file}\n", encoding="utf-8"
    )
    return str(name.base_file)


#: Требования источника к размерам кластера — закрытый перечень, который обязана нести копия-основа:
#: Postgres отказывает восстановлению, если поднимаемый кластер меньше источника (замер CI
#: `46561445953`). Значения сняты с того же перечня, что читает `pg_settings` источника.
_RECOVERY = {
    "max_connections": "60",
    "superuser_reserved_connections": "3",
    "max_worker_processes": "8",
    "max_wal_senders": "0",
    "max_prepared_transactions": "0",
    "max_locks_per_transaction": "64",
}


def _base_plan(bases: Path, keep: int) -> _PlanLike:
    return module.plan_base_retention(module.scan_bases(bases), keep=keep)


def test_копия_основы_имеет_свою_грамматику_и_не_разбирается_как_дамп() -> None:
    name = module.parse_base_name(_base_name(1))
    assert name is not None
    assert name.base_file == _base_name(1)
    assert name.sha_file == _base_name(1).removesuffix(".gpg") + ".sha256"
    assert name.meta_file == _base_name(1).removesuffix(".gpg") + ".meta"
    # Дамп и копия-основа не разбираются друг другом: иначе ретенция одного каталога начнёт видеть
    # копии другого, а это ровно тот класс дефекта, где проверка зелёная, а копия цела не та.
    assert module.parse_dump_name(_base_name(1)) is None
    assert module.parse_base_name(_dump_name("daily", 10)) is None


@pytest.mark.parametrize(
    "bad",
    [
        "tbot-base-20261201T030000Z-full.tar.gpg",
        "tbot-base-20261201T030000Z-incr.base.tar.gpg",
        "tbot-base-20261201T030000-full.base.tar.gpg",
        "tbot-20261201T030000Z-daily.base.tar.gpg",
        "tbot-base-20261201T030000Z-full.base.tar.gpg.tmp",
    ],
)
def test_кривое_имя_копии_основы_грамматике_не_соответствует(bad: str) -> None:
    assert module.parse_base_name(bad) is None


def test_боковые_файлы_копии_основы_разбираются_и_копией_не_считаются() -> None:
    stem = _base_name(2).removesuffix(".gpg")
    for ext in ("sha256", "meta"):
        assert module.parse_base_artifact_name(f"{stem}.{ext}") is not None
    assert module.parse_base_name(f"{stem}.sha256") is None


def _base_kwargs(**overrides: object) -> dict[str, object]:
    common: dict[str, object] = {
        "plain_bytes": 1,
        "cipher_bytes": 1,
        "cipher_sha256": "a" * 64,
        "plain_sha256": "b" * 64,
        "pg_version": "postgres 16.4",
        "pgbb_version": "16.4",
        "gpg_version": "gpg 2.4",
        "control": {},
        "start_wal_file": _segment(4),
        "stop_wal_file": _segment(6),
        "system_identifier": "7451234567890123456",
        "recovery": dict(_RECOVERY),
        "label": "tbot-base",
    }
    common.update(overrides)
    return common


def test_границы_копии_основы_проверяются_до_записи_манифеста() -> None:
    # Граница в манифесте — это будущая нижняя граница уборки архива WAL. Кривая граница значит либо
    # вырезанный нужный сегмент, либо невырезанный ничего; оба варианта тихие, поэтому разбор — здесь.
    name = module.BaseName.new(MOMENT)
    with pytest.raises(module.CatalogError) as bad_start:
        module.build_base_meta(name=name, **_base_kwargs(start_wal_file="не-сегмент"))
    assert bad_start.value.code == module.EXIT_USAGE
    with pytest.raises(module.CatalogError) as inverted:
        module.build_base_meta(
            name=name, **_base_kwargs(start_wal_file=_segment(9), stop_wal_file=_segment(4))
        )
    assert "раньше её начала" in str(inverted.value.detail)
    with pytest.raises(module.CatalogError) as bad_id:
        module.build_base_meta(name=name, **_base_kwargs(system_identifier="7451abc"))
    assert bad_id.value.code == module.EXIT_USAGE


def test_каталог_копий_основ_разбирается_на_копии_сироты_чужие_имена_и_границы(
    tmp_path: Path,
) -> None:
    bases = tmp_path / "bases"
    _base_trio(bases, 1, _segment(4), _segment(6))
    _write_catalog(
        bases,
        [("README.txt", 3), ("tbot-base-20261202T030000Z-full.base.tar.sha256", 4)],
    )
    snapshot = module.scan_bases(bases)
    assert [entry.name for entry in snapshot.entries] == [_base_name(1)]
    assert snapshot.entries[0].start_wal_file == _segment(4)
    assert "README.txt" in snapshot.unknown
    assert any("без самой копии-основы" in orphan.why for orphan in snapshot.orphans)


def test_манифест_копии_основы_без_границы_виден_как_сирота_а_граница_пустая(
    tmp_path: Path,
) -> None:
    bases = tmp_path / "bases"
    _base_trio(bases, 1, _segment(4), _segment(6))
    meta_path = bases / f"{_base_name(1).removesuffix('.gpg')}.meta"
    meta = module.read_meta(meta_path, module.BASE_META_KEYS)
    meta["start_wal_file"] = ""
    module.write_meta(meta_path, meta, module.BASE_META_KEYS)
    snapshot = module.scan_bases(bases)
    assert snapshot.entries[0].start_wal_file is None
    assert any("start_wal_file" in orphan.why for orphan in snapshot.orphans)
    report = module.wal_boundary(bases)
    assert report.boundary is None
    assert report.alert == "BOUNDARY_UNKNOWN"


def test_граница_берётся_по_старейшей_хранимой_копии_и_учитывает_глубину(tmp_path: Path) -> None:
    # `keep` обязан совпадать с глубиной ретенции копий: иначе граница считается по копии, которую
    # уборка копий уже сняла, и архив теряет диапазон, нужный оставшейся копии (то есть RPO).
    bases = tmp_path / "bases"
    _base_trio(bases, 1, _segment(4), _segment(6))
    _base_trio(bases, 2, _segment(9), _segment(11))
    assert module.wal_boundary(bases, keep=module.BASE_KEEP_DEFAULT).boundary == _segment(4)
    assert module.wal_boundary(bases, keep=1).boundary == _segment(9)


def test_без_копии_основы_граница_не_вычисляется_это_алерт(tmp_path: Path) -> None:
    bases = tmp_path / "bases"
    bases.mkdir()
    report = module.wal_boundary(bases)
    assert report.alert == "NO_BASE_COPY"
    assert report.boundary is None
    assert "не вычисляется" in report.verdict


# ─── ретенция копий-основ ──────────────────────────────────────────────────────────────────────


def test_ретенция_копий_основ_снимает_старейшие_сверх_глубины(tmp_path: Path) -> None:
    bases = tmp_path / "bases"
    for day in (1, 2, 3, 4):
        _base_trio(bases, day, _segment(day), _segment(day + 2))
    plan = _base_plan(bases, keep=2)
    assert [entry.name for entry in plan.keep] == [_base_name(4), _base_name(3)]
    assert [removal.entry.name for removal in plan.remove] == [_base_name(2), _base_name(1)]
    assert plan.alert is None
    assert plan.freed_bytes == 24


def test_последняя_копия_основа_не_удаляется_никогда(tmp_path: Path) -> None:
    # Без копии-основы нижняя граница архива WAL не вычисляется вовсе, а «восстанавливать нечем» —
    # это не ретенция, а потеря данных. Поэтому глубина не может утащить последнюю копию.
    bases = tmp_path / "bases"
    only = _base_trio(bases, 3, _segment(4), _segment(6))
    assert _base_plan(bases, keep=1).remove == ()
    tight = _base_plan(bases, keep=5)
    assert tight.remove == ()
    assert [entry.name for entry in tight.keep] == [only]


def test_пустой_каталог_копий_основ_это_алерт_а_не_зелёный_прогон(tmp_path: Path) -> None:
    bases = tmp_path / "bases"
    bases.mkdir()
    plan = _base_plan(bases, keep=2)
    assert plan.alert == "NO_BASE_COPY"
    assert "NO_BASE_COPY" in plan.verdict


def test_ретенция_снимает_копию_основу_вместе_с_боковыми_файлами_а_чужие_не_трогает(
    tmp_path: Path,
) -> None:
    bases = tmp_path / "bases"
    oldest = _base_trio(bases, 1, _segment(1), _segment(3))
    _base_trio(bases, 2, _segment(5), _segment(7))
    stem = oldest.removesuffix(".gpg")
    _write_catalog(bases, [("README.txt", 2), (f"{stem}.base.tar.gpg.sig", 2)])
    plan = _base_plan(bases, keep=1)
    assert module.apply_base_plan(plan) == 3
    assert not (bases / oldest).exists()
    assert not (bases / f"{stem}.base.tar.sha256").exists()
    assert not (bases / f"{stem}.base.tar.meta").exists()
    assert (bases / "README.txt").exists()
    assert (bases / f"{stem}.base.tar.gpg.sig").exists()


def test_глубина_хранения_копий_основ_не_нулевая_а_подкласс_замкнут() -> None:
    # Число 2 предложено срезом R2b и правится решением заказчика, а не кодом прогона: 0 ломает саму
    # идею границы WAL, «все» — потолок объёма на носителе (`ADR-002` п. 3).
    assert module.BASE_KEEP_DEFAULT >= 1
    assert module.BASE_CLASSES == ("full",)


# ─── факты манифеста и само-проверка копии ─────────────────────────────────────────────────────


def test_факты_манифеста_копии_основы_выдаются_закрытым_списком(tmp_path: Path) -> None:
    bases = tmp_path / "bases"
    name = _base_trio(bases, 1, _segment(4), _segment(6))
    facts = module.base_facts(bases, name)
    assert facts["start_wal_file"] == _segment(4)
    assert facts["stop_wal_file"] == _segment(6)
    assert facts["system_identifier"] == "7451234567890123456"
    assert facts["wal_included"] == "no"
    # Оркестратор вытаскивает эти пары `awk`-ом: список замкнут, иначе bash начнёт разбирать JSON
    # (`ADR-029` п. 17), а `jq` на площадке нечем.
    assert module.BASE_FACT_KEYS[0] == "start_wal_file"


def test_сборка_манифеста_копии_через_CLI_читает_recovery_пачку_как_файл(tmp_path: Path) -> None:
    """`--tool base-meta` обязан разбирать аргументы до того, как копия уже снята и зашифрована.

    Замер CI `46566773790`: `--recovery-tsv` был объявлен без `type=Path`, и `_read_text` получил
    строку: `AttributeError: 'str' object has no attribute 'read_text'`. Отказ пришёл в самом
    конце шага — после `pg_basebackup`, шифрования и записи тройки, то есть инструмент портил уже
    готовую копию вместо честного отказа на разборе аргументов. Пробы собирали манифест функцией,
    поэтому путь argparse (тип аргумента) не проверяли вовсе.
    """
    bases = tmp_path / "bases"
    bases.mkdir()
    queries = module.load_registry(REGISTRY)
    control_tsv = tmp_path / "control.tsv"
    control_tsv.write_text("\n".join(f"{query.name}\t7" for query in queries), encoding="utf-8")
    recovery_tsv = tmp_path / "recovery.tsv"
    recovery_tsv.write_text(
        "\n".join(f"{name}\t{value}" for name, value in _RECOVERY.items()),
        encoding="utf-8",
    )
    name = _base_name(1)
    meta_file = bases / (name.removesuffix(".gpg") + ".meta")
    code = module.main(
        [
            "--tool",
            "base-meta",
            "--bases-dir",
            str(bases),
            "--base-name",
            name,
            "--utc",
            "20261201T030000Z",
            "--plain-bytes",
            "32264704",
            "--cipher-bytes",
            "4817594",
            "--cipher-sha256",
            "a" * 64,
            "--plain-sha256",
            "b" * 64,
            "--pg-version",
            "postgres 16.4",
            "--pgbb-version",
            "pg_basebackup 16.4",
            "--gpg-version",
            "gpg 2.4.8",
            "--control-tsv",
            str(control_tsv),
            "--start-wal-file",
            _segment(5),
            "--stop-wal-file",
            _segment(6),
            "--system-identifier",
            "7451234567890123456",
            "--recovery-tsv",
            str(recovery_tsv),
            "--out",
            str(meta_file),
        ]
    )
    assert code == module.EXIT_OK
    meta = module.read_meta(meta_file, keys=module.BASE_META_KEYS)
    assert meta["recovery_requirements"] == _RECOVERY
    assert meta["start_wal_file"] == _segment(5)
    assert meta["stop_wal_file"] == _segment(6)

    # Пачка обязана быть обязательной: манифест копии без требований источника Postgres не примет.
    assert (
        module.main(
            [
                "--tool",
                "base-meta",
                "--bases-dir",
                str(bases),
                "--base-name",
                name,
                "--utc",
                "20261201T030000Z",
                "--plain-bytes",
                "1",
                "--cipher-bytes",
                "1",
                "--cipher-sha256",
                "a" * 64,
                "--plain-sha256",
                "b" * 64,
                "--control-tsv",
                str(control_tsv),
                "--start-wal-file",
                _segment(5),
                "--stop-wal-file",
                _segment(6),
                "--system-identifier",
                "7451234567890123456",
                "--out",
                str(meta_file),
            ]
        )
        == module.EXIT_USAGE
    )


def test_каждая_TSV_пачка_аргументов_объявлена_путём_а_не_строкой() -> None:
    """`_read_text` работает с `Path` (и с `-` как stdin): строковый аргумент — падение внутри.

    Проба структурная: все `--*-tsv` объявляются с `type=Path`. Так объявлен `--control-tsv` и
    пережил эволюцию инструмента, а `--recovery-tsv` приехал строкой и упал на готовой копии.
    """
    args = module.build_parser().parse_args(
        ["--tool", "base-facts", "--control-tsv", "-", "--recovery-tsv", "-", "--actual-tsv", "-"]
    )
    paches = {name: value for name, value in vars(args).items() if name.endswith("_tsv")}
    assert len(paches) >= 3, f"пачек TSV в парсере стало меньше трёх: {sorted(paches)}"
    for name, value in paches.items():
        assert isinstance(value, Path), f"{name}: приехал {type(value).__name__}, ожидался Path"


def test_манифест_копии_требует_закрытый_перечень_recovery_параметров_источника() -> None:
    """Без размеров источника копия невосстановима «в лоб»: Postgres сравнивает кластер с ним.

    Замер CI `46561445953`: временный кластер PITR жил собственным `max_connections = 40`, у
    источника было 60 — `FATAL: recovery aborted because of insufficient parameter settings`,
    доигрывание оборвалось, не дойдя до цели. Перечень значений источника обязателен в манифесте,
    а не «на глаз прогона»: иного источника у офлайн-восстановления нет.
    """
    name = module.BaseName.new(MOMENT)
    without_recovery = _base_kwargs()
    without_recovery.pop("recovery")
    with pytest.raises(module.CatalogError) as absent:
        module.build_base_meta(name=name, **without_recovery)
    assert absent.value.code == module.EXIT_USAGE
    assert "recovery_requirements" in str(absent.value.detail)

    for key, bad in (
        ("max_connections", "0"),
        ("max_worker_processes", "восемь"),
        ("max_wal_senders", "-1"),
    ):
        broken = dict(_RECOVERY)
        broken[key] = bad
        with pytest.raises(module.CatalogError) as error:
            module.build_base_meta(name=name, **_base_kwargs(recovery=broken))
        assert error.value.code == module.EXIT_USAGE
        assert key in str(error.value.detail)

    extra = dict(_RECOVERY)
    extra["shared_buffers"] = "256MB"
    with pytest.raises(module.CatalogError) as foreign:
        module.build_base_meta(name=name, **_base_kwargs(recovery=extra))
    assert foreign.value.code == module.EXIT_USAGE
    assert "вне закрытого перечня" in str(foreign.value.detail)


def test_recovery_значения_уходят_фактами_а_неполный_перечень_вердиктом_о_копии(
    tmp_path: Path,
) -> None:
    """Перечень разворачивается построчно (bash не разбирает JSON), неполный — вердикт, а не декорация."""
    bases = tmp_path / "bases"
    name = _base_trio(bases, 1, _segment(4), _segment(6))
    facts = module.base_facts(bases, name)
    for key, value in _RECOVERY.items():
        assert facts[key] == value, f"факт {key} потерялся: оркестратор берёт значения парами"
    assert "max_connections" in module.BASE_FACT_KEYS

    meta_path = bases / f"{_base_name(1).removesuffix('.gpg')}.meta"
    meta = module.read_meta(meta_path, module.BASE_META_KEYS)
    meta["recovery_requirements"] = {"max_connections": "60"}
    module.write_meta(meta_path, meta, module.BASE_META_KEYS)
    partial = module.verify_base(bases, name, module.load_registry(REGISTRY))
    assert not partial.ok
    assert any("recovery_requirements" in note for note in partial.notes)
    with pytest.raises(module.CatalogError) as facts_error:
        module.base_facts(bases, name)
    assert facts_error.value.code == module.EXIT_ALERT

    full_tsv = chr(10).join(f"{key}\t{value}" for key, value in _RECOVERY.items())
    assert module.recovery_from_tsv(full_tsv) == _RECOVERY
    with pytest.raises(module.CatalogError) as tsv:
        module.recovery_from_tsv("max_connections 60" + chr(10))
    assert tsv.value.code == module.EXIT_USAGE


def test_факты_из_чужого_имени_или_с_кривой_границей_отказываются(tmp_path: Path) -> None:
    bases = tmp_path / "bases"
    _base_trio(bases, 1, _segment(4), _segment(6))
    with pytest.raises(module.CatalogError) as foreign:
        module.base_facts(bases, _dump_name("daily", 10))
    assert foreign.value.code == module.EXIT_USAGE
    meta_path = bases / f"{_base_name(1).removesuffix('.gpg')}.meta"
    meta = module.read_meta(meta_path, module.BASE_META_KEYS)
    meta["start_wal_file"] = "мусор"
    module.write_meta(meta_path, meta, module.BASE_META_KEYS)
    with pytest.raises(module.CatalogError) as bad:
        module.base_facts(bases, _base_name(1))
    assert bad.value.code == module.EXIT_ALERT


def test_проверка_копии_основы_ловит_подменённый_шифртекст_и_потерянную_границу(
    tmp_path: Path,
) -> None:
    bases = tmp_path / "bases"
    name = _base_trio(bases, 1, _segment(4), _segment(6))
    report = module.verify_base(bases, name, module.load_registry(REGISTRY))
    assert report.ok, report.notes
    (bases / name).write_bytes(b"y" * 12)
    tampered = module.verify_base(bases, name, module.load_registry(REGISTRY))
    assert not tampered.ok
    assert any("sha256" in note for note in tampered.notes)
    (bases / name).write_bytes(b"x" * 12)
    meta_path = bases / f"{name.removesuffix('.gpg')}.meta"
    meta = module.read_meta(meta_path, module.BASE_META_KEYS)
    meta["start_wal_file"] = "не-сегмент"
    module.write_meta(meta_path, meta, module.BASE_META_KEYS)
    boundary_lost = module.verify_base(bases, name, module.load_registry(REGISTRY))
    assert not boundary_lost.ok
    assert any("start_wal_file" in note for note in boundary_lost.notes)


def test_cli_копии_основы_печатает_границу_и_различает_пустой_каталог(tmp_path: Path) -> None:
    bases = tmp_path / "bases"
    _base_trio(bases, 1, _segment(4), _segment(6))
    _base_trio(bases, 2, _segment(9), _segment(11))
    assert module.main(["--tool", "base-boundary", "--bases-dir", str(bases)]) == module.EXIT_OK
    assert (
        module.main(["--tool", "base-boundary", "--bases-dir", str(bases), "--keep", "1"])
        == module.EXIT_OK
    )
    empty = tmp_path / "пусто"
    empty.mkdir()
    assert module.main(["--tool", "base-boundary", "--bases-dir", str(empty)]) == module.EXIT_ALERT
    assert module.main(["--tool", "base-list", "--bases-dir", str(empty)]) == module.EXIT_ALERT
    assert module.main(["--tool", "base-facts", "--bases-dir", str(bases)]) == module.EXIT_USAGE
    assert (
        module.main(
            ["--tool", "base-meta", "--bases-dir", str(bases), "--base-name", _base_name(1)]
        )
        == module.EXIT_USAGE
    )
    # Тот же запуск с полным набором прочего, но без файла recovery-значений: перечень
    # обязателен, иначе манифест копии останется без требований источника (`ADR-029` п. 32).
    control_tsv = tmp_path / "control.tsv"
    control_tsv.write_text("", encoding="utf-8")
    incomplete = [
        "--tool",
        "base-meta",
        "--bases-dir",
        str(bases),
        "--base-name",
        _base_name(1),
        "--out",
        str(tmp_path / "m.json"),
        "--utc",
        MOMENT.strftime("%Y%m%dT%H%M%SZ"),
        "--control-tsv",
        str(control_tsv),
        "--plain-bytes",
        "1",
        "--cipher-bytes",
        "1",
        "--cipher-sha256",
        "a" * 64,
        "--plain-sha256",
        "b" * 64,
        "--start-wal-file",
        _segment(4),
        "--stop-wal-file",
        _segment(6),
        "--system-identifier",
        "7451234567890123456",
    ]
    assert module.main(incomplete) == module.EXIT_USAGE


def test_сверка_значений_читает_манифест_копии_основы_а_не_требует_дамповых_ключей(
    tmp_path: Path,
) -> None:
    """`--tool compare` берёт из манифеста только `control`: копия-основа — не дамп.

    С дамповым списком обязательных полей PITR-репетиция отказывала бы на отсутствующем `dump_file`
    кодом 4: «кластер поднялся», а сверка значений даже не началась бы. Это тот случай, где зелёный
    прогон молчит, а восстановление остаётся непроверенным.
    """
    bases = tmp_path / "bases"
    base_name = _base_trio(bases, 5, "000000010000000000000001", "000000010000000000000002")
    meta = bases / base_name.replace(".base.tar.gpg", ".base.tar.meta")
    queries = module.load_registry(REGISTRY)
    rows = [f"{query.name}\t7" for query in queries]
    actual = tmp_path / "actual.tsv"
    actual.write_text("\n".join(rows), encoding="utf-8")
    rc = module.main(
        ["--tool", "compare", "--expected-meta", str(meta), "--actual-tsv", str(actual)]
    )
    assert rc == module.EXIT_OK


def test_сверка_против_манифеста_копии_основы_ловит_отличие_жёсткого_яруса(tmp_path: Path) -> None:
    """Жёсткое значение, отличное от манифеста копии, — тот же `CONTROL_MISMATCH` и код 3, что у дампа."""
    bases = tmp_path / "bases"
    base_name = _base_trio(bases, 6, "000000010000000000000001", "000000010000000000000002")
    meta = bases / base_name.replace(".base.tar.gpg", ".base.tar.meta")
    queries = module.load_registry(REGISTRY)
    hard = next(query for query in queries if query.is_hard)
    rows = []
    for query in queries:
        rows.append(f"{query.name}\t9" if query.name == hard.name else f"{query.name}\t7")
    actual = tmp_path / "actual.tsv"
    actual.write_text("\n".join(rows), encoding="utf-8")
    rc = module.main(
        ["--tool", "compare", "--expected-meta", str(meta), "--actual-tsv", str(actual)]
    )
    assert rc == module.EXIT_ALERT


# ─── наблюдение за ростом носителя: порог, а не правило уборки (`ADR-034`, `T-702` R2c) ────────


def _carrier(
    root: Path,
    *,
    dumps: int = 0,
    bases: int = 0,
    wal_bytes: int = 0,
    tmp_files: int = 0,
    skip: tuple[str, ...] = (),
) -> Path:
    """Собрать носитель так, как его заводит хозяйский порядок: `dumps`, `bases`, `wal`.

    `skip` убирает целый каталог — это состояние «носитель собран не до конца», и наблюдение обязано
    отличать его от «каталог есть, он пуст».
    """
    for label in module.CARRIER_DIRS:
        (root / label).mkdir(parents=True, exist_ok=True)
    if dumps:
        (root / "dumps" / "blob.bin").write_bytes(b"x" * dumps)
    if bases:
        (root / "bases" / "blob.bin").write_bytes(b"b" * bases)
    if wal_bytes:
        (root / "wal" / "blob.bin").write_bytes(b"w" * wal_bytes)
    for index in range(tmp_files):
        (root / "wal" / f".tmp.00000001000000000000000{index}.ABCD1234").write_bytes(b"t" * 8)
    for label in skip:
        shutil.rmtree(root / label)
    return root


def test_наблюдение_мерит_три_каталога_одним_замером(tmp_path: Path) -> None:
    """Объём носителя — сумма `dumps` + `bases` + `wal`, а не одного каталога.

    Ретенция дампов сверяется с потолком только по дампам (`ADR-002` п. 3), и этого достаточно для
    её решения. Но физический предел один, а растёт он сегментами архива и копиями-основами:
    наблюдение, которое мерит один каталог, показало бы зелёный коридор при полном разделе
    (`ADR-034`).
    """
    _carrier(tmp_path, dumps=100, bases=200, wal_bytes=300)
    observation = module.observe_carrier(tmp_path, cap_bytes=module.CAP_BYTES_DEFAULT)
    assert observation.total_bytes == 600
    assert [component.label for component in observation.components] == [
        "dumps",
        "bases",
        "wal",
    ]
    assert all(component.measured for component in observation.components)
    assert observation.verdict == module.ARCHIVE_OK


@pytest.mark.parametrize("доля", [(0.60, 60 * 1024**3), (0.80, 80 * 1024**3)])
def test_границы_коридора_числа_заказчика_a_не_выбор_программы(доля: tuple[float, int]) -> None:
    """60 % и 80 % от 100 ГиБ — 60 ГиБ и 80 ГиБ.

    Доли — решение заказчика от 2026-12-01 (ask `282a1fdc-1284-4ef7-8b65-e3f2bbaae998`),
    потолок — решение от 2026-12-08 (ask `42dc6fe5-dedb-438c-bddb-638eed378b68`, ответ
    `cap_100gib`, `ADR-084`). Числа держатся долями, а не байтами: при пересмотре потолка
    заказчиком (`TZ` §15.5) коридор обязан пересчитаться сам, а не остаться в байтах
    прежней границы.
    """
    fraction, expected_bytes = доля
    assert int(module.CAP_BYTES_DEFAULT * fraction) == expected_bytes


@pytest.mark.parametrize(
    ("total_bytes", "ожидаемый_вердикт"),
    [
        (599, "ARCHIVE_OK"),
        (600, "ARCHIVE_WARN"),
        (799, "ARCHIVE_WARN"),
        (800, "ARCHIVE_WARN"),
        (801, "ARCHIVE_CRITICAL"),
        (2000, "ARCHIVE_CRITICAL"),
    ],
    ids=[
        "чуть_ниже_60",
        "ровно_60",
        "чуть_ниже_80",
        "ровно_80_ещё_предупреждение",
        "чуть_выше_80",
        "за_потолком",
    ],
)
def test_коридор_роста_границы_строго_больше_для_критики(
    tmp_path: Path, total_bytes: int, ожидаемый_вердикт: str
) -> None:
    """Формулировка заказчика — `ok < 60 %`, `warn 60–80 %`, `critical > 80 %`: ровно на границе
    ярус остаётся прежним.

    Округление вверх («80 % — уже критично») сдвигало бы сигнал раньше обещанного, а вниз —
    позже; и то и другое означает, что оператор видит не тот коридор, который назван решением.
    """
    _carrier(tmp_path, wal_bytes=total_bytes)
    observation = module.observe_carrier(tmp_path, cap_bytes=1000)
    assert observation.verdict == ожидаемый_вердикт
    assert observation.total_bytes == total_bytes


def test_наблюдение_не_имеет_права_удалять_файлы(tmp_path: Path) -> None:
    """Критический вердикт ничего не вырезает: у наблюдения нет ни `--apply`, ни удаления.

    Физическая причина — `ADR-029` п. 23: уборка WAL выводится из копии-основы, и попытка
    «вписаться в потолок», вырезав сегменты не ниже границы, удалила бы WAL, нужный оставшейся
    копии. Молчаливое удаление ради собственного зелёного цвета — худший исход для инструмента.
    """
    _carrier(tmp_path, dumps=500, wal_bytes=500)
    before = sorted(path.name for path in (tmp_path / "dumps").iterdir())
    code = module.main(["--tool", "observe", "--carrier-dir", str(tmp_path), "--cap-bytes", "1000"])
    assert code == module.EXIT_ALERT
    after = sorted(path.name for path in (tmp_path / "dumps").iterdir())
    assert after == before


@pytest.mark.parametrize(
    ("verdict", "ожидаемый_код"),
    [
        ("ARCHIVE_OK", 0),
        ("ARCHIVE_WARN", 0),
        ("ARCHIVE_CRITICAL", 3),
        ("ARCHIVE_PARTIAL", 3),
    ],
    ids=["ok", "warn", "critical", "partial"],
)
def test_коды_наблюдения_внутри_замкнутого_набора(
    tmp_path: Path, verdict: str, ожидаемый_код: int
) -> None:
    """Порог не раздвигает коды возврата: `0` и `3` из общего набора `{0, 2, 3, 4}`.

    `1` занят `scripts/audit_verify.py`, пятого кода у семейства инструментов нет (`ADR-029` п. 8).
    Неполное измерение отвечает 3 намеренно: зелёный ответ о части носителя неотличим от зелёного
    ответа о носителе, а оператор обязан видеть разницу не только в тексте.
    """
    if verdict == "ARCHIVE_PARTIAL":
        _carrier(tmp_path, dumps=10, skip=("dumps",))
    elif verdict == "ARCHIVE_CRITICAL":
        _carrier(tmp_path, wal_bytes=900)
    else:
        _carrier(tmp_path, wal_bytes=10 if verdict == "ARCHIVE_OK" else 700)
    code = module.main(["--tool", "observe", "--carrier-dir", str(tmp_path), "--cap-bytes", "1000"])
    assert code == ожидаемый_код
    assert ожидаемый_код in {module.EXIT_OK, module.EXIT_ALERT}


def test_без_одного_каталога_коридор_не_выносится(tmp_path: Path) -> None:
    """`ARCHIVE_PARTIAL`, а не `ARCHIVE_OK`: «дампов нет» и «дампам ничего не угрожает» — разные вещи.

    Тот же класс дефекта, что права файла секретов с `644` (`ADR-005`): проверка выглядит зелёной,
    а отвечает за часть предмета. Каталог заводит хозяйский порядок (`ADR-002` п. 1), и его
    отсутствие — состояние площадки, а не нулевой объём.
    """
    _carrier(tmp_path, bases=10, wal_bytes=10, skip=("dumps",))
    observation = module.observe_carrier(tmp_path, cap_bytes=module.CAP_BYTES_DEFAULT)
    assert observation.verdict == module.ARCHIVE_PARTIAL
    assert observation.missing == ("dumps",)
    assert any("dumps" in note for note in observation.notes)


def test_временные_файлы_архиватора_входят_в_объём_и_помечены(tmp_path: Path) -> None:
    """.tmp.<сегмент>.XXXXXXXX занимает место до `mv`: без них измерение меньше действительности.

    Запись сегмента атомарная (`.tmp.*` → `sync` → `mv`, `ADR-029` п. 15), поэтому временный файл —
    это уже записанные 16 МиБ на разделе. Считать их «не носителем» значило бы недооценить рост
    ровно на сегмент на каждую идущую архивацию.
    """
    _carrier(tmp_path, wal_bytes=16, tmp_files=3)
    observation = module.observe_carrier(tmp_path, cap_bytes=module.CAP_BYTES_DEFAULT)
    wal_component = next(item for item in observation.components if item.label == "wal")
    assert wal_component.tmp_files == 3
    assert wal_component.total_bytes == 16 + 3 * 8
    assert any("временных" in note for note in observation.notes)


@pytest.mark.skipif(os.name != "posix", reason="симлинк без прав разработчика — только POSIX")
def test_симлинк_не_измеряется_и_не_приписывается_носителю(tmp_path: Path) -> None:
    """Симлинк внутри каталога копий — не байты носителя и не объект удаления (`ADR-005`).

    Посчитать цель симлинка — значит приписать носителю чужие байты и получить «порог пройден»
    там, где архив не рос; удалить по симлинку — значит удалить файл вне каталога.
    """
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"x" * 4096)
    carrier = _carrier(tmp_path, wal_bytes=8)
    (carrier / "wal" / "подделка.gpg").symlink_to(outside)
    observation = module.observe_carrier(carrier, cap_bytes=module.CAP_BYTES_DEFAULT)
    wal_component = next(item for item in observation.components if item.label == "wal")
    assert wal_component.total_bytes == 8
    assert wal_component.links
    assert outside.exists(), "наблюдение не имеет права трогать цель симлинка"


def test_носителя_нет_это_отказ_использования(tmp_path: Path) -> None:
    """Отсутствующий корень носителя — код 2, а не «пустой носитель, всё хорошо».

    До заводки каталога хозяйским порядком спрашивать не о чём; перепутать «носителя нет» и
    «носитель пуст» — значит получить зелёный ответ о несуществующем разделе.
    """
    missing = tmp_path / "нет-такого"
    code = module.main(["--tool", "observe", "--carrier-dir", str(missing)])
    assert code == module.EXIT_USAGE


def test_коридор_пересчитывается_сегментами(tmp_path: Path) -> None:
    """До предупреждающего порога остаётся ровно столько сегментов, сколько делит место.

    Оператор архива думает сегментами: `archive_timeout` отдаёт сегменты (`ADR-029` п. 31), и
    хвост под границей уборки считается сегментами (`scripts/wal_catalog.py`). Байты без этого
    пересчёта заставляют считать в уме — а именно в уме потолок и обходят. Порог взят от
    потолка политики (`ADR-084` — 100 ГиБ), поэтому числа в пробе — 60 ГиБ и 80 ГиБ.
    """
    _carrier(tmp_path)
    observation = module.observe_carrier(tmp_path, cap_bytes=module.CAP_BYTES_DEFAULT)
    assert observation.segments_to_warn == (60 * 1024**3) // module.WAL_SEGMENT_BYTES
    assert observation.segments_to_critical == (80 * 1024**3) // module.WAL_SEGMENT_BYTES


def test_вердикт_наблюдения_последней_строкой_и_с_машинным_токеном(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Пробы и оркестратор достают вердикт из последней строки: `awk 'END {print}'` работает и тут.

    Тот же порядок, что у планов ретенции и уборки WAL (`ADR-029` п. 34): вердикт без машинного
    имени неотличим от другого вердикта того же яруса, и сверять его нечем.
    """
    _carrier(tmp_path, wal_bytes=900)
    code = module.main(["--tool", "observe", "--carrier-dir", str(tmp_path), "--cap-bytes", "1000"])
    printed = capsys.readouterr()
    assert code == module.EXIT_ALERT
    last = printed.out.strip().splitlines()[-1]
    assert last.startswith("вердикт ARCHIVE_CRITICAL")
    assert "ARCHIVE_CRITICAL" in last
    assert printed.out.count("каталог") == 3, (
        "наблюдение печатает " "строку на каждый " "каталог носителя"
    )


def test_потолок_в_байтах_и_в_ГиБ_одна_величина() -> None:
    """`--cap-bytes` и `--cap-gib` дают одно число: расхождение сделало бы ретенцию и наблюдение
    разными потолками. Функция публичная: тот же пересчёт читает `scripts/wal_catalog.py`.

    Проверка держит именно общий пересчёт (`_cap_bytes`), а не две независимые формулы: правка
    одной из них изменила бы только половину политики.
    """
    from_bytes = module.cap_bytes_from_args(argparse.Namespace(cap_bytes=1234, cap_gib=99))
    from_gib = module.cap_bytes_from_args(argparse.Namespace(cap_bytes=None, cap_gib=7))
    default = module.cap_bytes_from_args(argparse.Namespace(cap_bytes=None, cap_gib=None))
    assert from_bytes == 1234, "байты старшие: репетиция политики задаётся именно ими"
    assert from_gib == 7 * 1024**3
    assert default == module.CAP_BYTES_DEFAULT


# ─── состав копий: сколько копий какого класса и как глубоко можно откатиться (`ADR-035`) ─────
#
# Наблюдение (`ADR-034`) отвечает на вопрос «сколько места занято», сводка состава — на вопрос
# «что именно там лежит»: счёт по классам против контрактной глубины 3+2+3, копии без боковых
# файлов, имена вне грамматики, симлинки и нижняя граница архива WAL. Держится тестами:
#
# * вердикты замкнуты (`COPIES_OK` / `COPIES_INCOMPLETE` / `COPIES_MISSING` / `COPIES_UNMEASURED`)
#   и раскладываются ровно в коды {0, 3} из общего набора {0, 2, 3, 4};
# * глубина берётся из контрактных чисел (`KEEP_BY_KIND`, `BASE_KEEP_DEFAULT`), а глубина отката —
#   из того же набора хранимых копий-основ, по которому считается граница уборки WAL
#   (`wal_boundary`, `ADR-029` п. 28);
# * порога возраста копий нет: возраст называется числом, но не оценивается (`ADR-003`, `ADR-034`);
# * сводка ничего не удаляет, не пишет и не меняет план уборки WAL.

CENSUS_NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


def _census_carrier(
    root: Path,
    *,
    kinds: dict[str, int] | None = None,
    bases: int = 2,
    skip: tuple[str, ...] = (),
) -> Path:
    """Собрать носитель как его заводит хозяйский порядок: `dumps`, `bases`, `wal`, целые тройки.

    Дампы — ноябрьские метки, копии-основы — декабрьские (`_catalog_with_trio` и `_base_trio`);
    `CENSUS_NOW` — 8 декабря, поэтому возраст читается из имён предсказуемо.
    """
    for label in module.CARRIER_DIRS:
        (root / label).mkdir(parents=True, exist_ok=True)
    spec: dict[str, int] = {"daily": 3, "weekly": 2, "pre-deploy": 3} if kinds is None else kinds
    for kind, count in spec.items():
        for index in range(1, count + 1):
            _catalog_with_trio(root / "dumps", kind, index)
    for index in range(1, bases + 1):
        _base_trio(root / "bases", index, _segment(0x100 * index), _segment(0x900))
    (root / "wal" / f"{_segment(0x100)}.gpg").write_bytes(b"w" * 8)
    for label in skip:
        shutil.rmtree(root / label)
    return root


def _census_tree(root: Path) -> list[tuple[str, int]]:
    """Снимок содержимого носителя: имена и размеры — для проверки «сводка ничего не трогает»."""
    return sorted((str(path.relative_to(root)), path.stat().st_size) for path in root.rglob("*"))


def test_сводка_состава_видит_все_классы_глубину_и_границу_WAL(tmp_path: Path) -> None:
    """Полный контрактный набор — это `COPIES_OK`, и в нём посчитаны все три класса дампов.

    Счёт идёт против контрактной глубины (`TZ` §14.10, `ADR-002` п. 3 — 3+2+3), а не против того,
    что удобно напечатать: «копий много» и «копий сколько контракт требует» — разные утверждения.
    """
    carrier = _census_carrier(tmp_path)
    census = module.copy_census(carrier, now=CENSUS_NOW)
    assert census.verdict == module.COPIES_OK
    assert [(item.label, item.stored, item.quota) for item in census.classes] == [
        ("daily", 3, 3),
        ("weekly", 2, 2),
        ("pre-deploy", 3, 3),
    ]
    assert (census.base.stored, census.base.quota) == (2, module.BASE_KEEP_DEFAULT)
    assert census.dump_orphans == 0
    assert census.base_orphans == 0
    assert census.deficits == ()
    # Граница — самый ранний `start_wal_file` из оставляемых копий (`ADR-029` п. 28).
    assert census.boundary == _segment(0x100)
    assert census.boundary_alert is None


def test_сводка_не_выдумывает_порог_возраста_копий(tmp_path: Path) -> None:
    """Копия месячной давности — тот же `COPIES_OK`: возраст называется, но не оценивается.

    Порога «копия устарела» в контракте нет: расписание копий-основ заводит только заказчик
    (`ADR-003`), и число без расписания было бы числом из воздуха (`ADR-034`). Сводка обязана
    назвать возраст так же, как называет счёт, — иначе зелёная строка скрывала бы глубину отката.
    """
    carrier = _census_carrier(tmp_path)
    census = module.copy_census(carrier, now=datetime(2027, 6, 1, tzinfo=UTC))
    assert census.verdict == module.COPIES_OK
    days = census.rollback_days
    assert days is not None
    assert days > 150
    assert census.deficits == ()


def test_глубина_отката_считается_по_оставленным_копиям_а_не_по_самой_старой(
    tmp_path: Path,
) -> None:
    """Старейшая лежащая копия и копия, определяющая глубину отката, — разные числа.

    Третья, самая старая копия-основа сверх глубины ретенции: WAL под неё уже может быть убран,
    потому что граница уборки считается по свежайшим `BASE_KEEP_DEFAULT` копиям (`ADR-029` п. 28).
    Назвать глубину по копии, которую ретенция вырезает, — значит пообещать восстановление,
    которого нет.
    """
    carrier = _census_carrier(tmp_path, bases=3)
    census = module.copy_census(carrier, now=CENSUS_NOW)
    assert census.base.stored == 3
    oldest = census.base.oldest
    assert oldest is not None
    assert oldest.month == 12
    boundary_copy = census.rollback_moment
    assert boundary_copy is not None
    assert boundary_copy.day == 2
    assert census.boundary == _segment(0x200), "граница по двум оставляемым копиям"
    assert census.rollback_days == 6  # 2 декабря 03:00 → 8 декабря 12:00
    assert f"основы: 3 против {module.BASE_KEEP_DEFAULT}" in census.over_quota
    assert census.verdict == module.COPIES_OK, "сверх глубины — это не недобор"


def test_граница_WAL_сводки_и_граница_уборки_спрашивают_одно_число(tmp_path: Path) -> None:
    """`keep` сводки — то же число, что у `wal_boundary`: две границы на один каталог невозможны.

    Проверка сверяет результат с прямым вызовом `wal_boundary` — сводка обязана спрашивать его, а
    не пересчитывать границы по-своему (`ADR-029` п. 28).
    """
    carrier = _census_carrier(tmp_path, bases=3)
    for keep in (1, 2, 3):
        census = module.copy_census(carrier, keep=keep, now=CENSUS_NOW)
        expected = module.wal_boundary(carrier / "bases", keep=keep)
        assert census.boundary == expected.boundary, f"keep={keep}"


def test_класс_ниже_контрактной_глубины_это_INCOMPLETE(tmp_path: Path) -> None:
    """Нет ни одной еженедельной копии — вердикт другой, и назван именно класс.

    Ручная схема (`ADR-003`) делает недобор обычным состоянием площадки, поэтому он — замечание,
    а не отказ прогона (код 0): блокировать его значило бы запретить деплой на машине, где
    расписание не заведено. Но и зелёной строки быть не должно.
    """
    carrier = _census_carrier(tmp_path, kinds={"daily": 3, "weekly": 0, "pre-deploy": 3})
    census = module.copy_census(carrier, now=CENSUS_NOW)
    assert census.verdict == module.COPIES_INCOMPLETE
    assert census.alert is False, "неполный состав не стоит прогону кода 3"
    assert any("weekly: лежит 0" in note for note in census.deficits)
    assert census.empty_groups == ()


def test_копий_класса_нет_вовсе_это_отдельный_вердикт_с_кодом_3(tmp_path: Path) -> None:
    """«Ни одной копии класса» — не «мало»: восстанавливать нечем, и это код 3.

    Пустой каталог дампов и пустой каталог копий-основ названы отдельно от `COPIES_INCOMPLETE`,
    потому что цена у них разная: без копии-основы нет глубокой точки восстановления и граница WAL
    не вычисляется вовсе (`ADR-029` п. 23).
    """
    no_bases = module.copy_census(_census_carrier(tmp_path, bases=0), now=CENSUS_NOW)
    assert no_bases.verdict == module.COPIES_MISSING
    assert no_bases.alert is True
    assert no_bases.boundary is None
    assert no_bases.boundary_alert == "NO_BASE_COPY"
    assert "копий-основ" in no_bases.empty_groups

    other = _census_carrier(tmp_path)
    for path in list((other / "dumps").glob("*")):
        path.unlink()
    no_dumps = module.copy_census(other, now=CENSUS_NOW)
    assert no_dumps.verdict == module.COPIES_MISSING
    assert "дампов" in no_dumps.empty_groups


def test_не_хватает_каталога_носителя_вердикт_UNMEASURED(tmp_path: Path) -> None:
    """Одного из трёх каталогов нет — вердикта о составе нет, даже если остальные посчитаны.

    Тот же приём, что у `ARCHIVE_PARTIAL` (`ADR-034`): «носитель собран не до конца» и «копий нет»
    различимы, а зелёный ответ о части носителя неотличим от зелёного ответа о носителе. Числа по
    видимым каталогам всё равно печатаются — оператору нужно и это.
    """
    carrier = _census_carrier(tmp_path, skip=("wal",))
    census = module.copy_census(carrier, now=CENSUS_NOW)
    assert census.verdict == module.COPIES_UNMEASURED
    assert census.alert is True
    assert census.missing_dirs == ("wal",)
    assert census.dump_orphans == 0
    assert any(item.label == "daily" for item in census.classes)


def test_несуществующий_корень_носителя_это_код_2(tmp_path: Path) -> None:
    """Корня носителя нет — отказ по аргументам (`EXIT_USAGE`), а не «пустой каталог, всё хорошо»."""
    with pytest.raises(module.CatalogError) as caught:
        module.copy_census(tmp_path / "нет-такого", now=CENSUS_NOW)
    assert caught.value.code == module.EXIT_USAGE


def test_копия_без_бокового_файла_считается_браком_a_не_копией(tmp_path: Path) -> None:
    """Дамп без `.sha256` — копия, которую нельзя проверить: состав обязан это показать.

    «Копия лежит» и «копия годится» — разные утверждения (`ADR-029` п. 12): счёт файлов без
    боковых файлов показал бы три ежедневные копии там, где проверяемой копия не является.
    """
    carrier = _census_carrier(tmp_path)
    (carrier / "dumps" / "tbot-20261101T030000Z-daily.dump.sha256").unlink()
    census = module.copy_census(carrier, now=CENSUS_NOW)
    assert census.verdict == module.COPIES_INCOMPLETE
    assert census.dump_orphans == 1
    assert any("без боковых файлов 1" in note for note in census.deficits)
    assert census.alert is False


def test_чужие_имена_и_симлинки_видны_в_составе(tmp_path: Path) -> None:
    """Имя вне грамматики и симлинк не становятся копиями, но портят вердикт.

    Ровно те же границы, что у ретенции: чужое имя не удаляется, симлинк не удаляется и не
    читается (`ADR-005`). Сводка, которая их не видит, доложила бы о наборе, которого нет.
    """
    carrier = _census_carrier(tmp_path)
    (carrier / "dumps" / "ручная-выгрузка.tar.gz.gpg").write_bytes(b"y" * 7)
    census = module.copy_census(carrier, now=CENSUS_NOW)
    assert census.verdict == module.COPIES_INCOMPLETE
    assert census.dump_unknown == 1
    assert any("имён вне грамматики 1" in note for note in census.deficits)


@pytest.mark.skipif(os.name != "posix", reason="симлинк без прав разработчика — только POSIX")
def test_симлинк_в_каталоге_копий_не_копия_и_не_удаляется(tmp_path: Path) -> None:
    outside = tmp_path / "вне-носителя.bin"
    outside.write_bytes(b"x" * 4096)
    carrier = _census_carrier(tmp_path)
    (carrier / "bases" / "подделка.base.tar.gpg").symlink_to(outside)
    census = module.copy_census(carrier, now=CENSUS_NOW)
    assert census.base_links == 1
    assert census.verdict == module.COPIES_INCOMPLETE
    assert outside.exists(), "сводка не имеет права трогать цель симлинка"


def test_сводка_ничего_не_удаляет_и_не_меняет_план_уборки_WAL(tmp_path: Path) -> None:
    """Главная граница: сводка — доклад, а не правило удаления (`ADR-029` п. 23, `ADR-034`).

    Снимок дерева до и после обязан совпасть, а граница, которую сводка называет, — совпасть с
    границей, по которой уборка архива собирает план. Расхождение выглядело бы так: сводка
    показывает одно, удаление вырезает по другому.
    """
    carrier = _census_carrier(tmp_path, bases=3)
    before = _census_tree(carrier)
    census = module.copy_census(carrier, now=CENSUS_NOW)
    assert _census_tree(carrier) == before, "сводка изменила содержимое носителя"
    assert census.boundary == module.wal_boundary(carrier / "bases", keep=2).boundary
    plan = module.plan_base_retention(module.scan_bases(carrier / "bases"), keep=2)
    assert len(plan.remove) == 1, "ретенция по-прежнему решает сама, сколько убрать"
    assert module.apply_base_plan(plan) > 0, "право удалять осталось у ретенции копий-основ"


def test_возраст_копии_в_сводке_читается_из_имени_а_не_из_mtime(tmp_path: Path) -> None:
    """`mtime` правится любой копировальной командой: возраст — по метке в имени (`ADR-029` п. 4)."""
    carrier = _census_carrier(tmp_path)
    old = datetime(2020, 1, 1, tzinfo=UTC).timestamp()
    for path in (carrier / "bases").iterdir():
        os.utime(path, (old, old))
    census = module.copy_census(carrier, now=CENSUS_NOW)
    assert census.rollback_days == 7, "глубина отката помечена mtime"
    assert census.classes[0].newest is not None


@pytest.mark.parametrize(
    ("verdict", "expected_code"),
    [("COPIES_OK", 0), ("COPIES_INCOMPLETE", 0), ("COPIES_MISSING", 3), ("COPIES_UNMEASURED", 3)],
)
def test_сводка_через_cli_отдаёт_код_вердикта_в_замкнутом_наборе(
    tmp_path: Path, verdict: str, expected_code: int, capsys: pytest.CaptureFixture[str]
) -> None:
    """Своя точка вызова (`--tool copies`) обязана укладываться в {0, 2, 3, 4} (`ADR-029` п. 8)."""
    carrier = _census_carrier(tmp_path)
    if verdict == "COPIES_INCOMPLETE":
        for path in list((carrier / "dumps").glob("*weekly*")):
            path.unlink()
    elif verdict == "COPIES_MISSING":
        for path in list((carrier / "bases").glob("*")):
            path.unlink()
    elif verdict == "COPIES_UNMEASURED":
        shutil.rmtree(carrier / "wal")
    code = module.main(["--tool", "copies", "--carrier-dir", str(carrier)])
    assert code == expected_code
    last = capsys.readouterr().out.strip().splitlines()[-1]
    assert last.startswith(f"вердикт {verdict}"), last


def test_сводка_печатается_машинными_строками_и_вердиктом_в_конце(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Поля разделены табуляцией, пустое место — прочерк, вердикт — последняя строка вывода.

    Проба достает вердикт так же, как у наблюдения и у планов (`awk 'END {print}'`), а пустое поле
    в машинном разборе неотличимо от нуля — «копий нет» и «копий ноль» должны различаться.
    """
    carrier = _census_carrier(tmp_path, kinds={"daily": 3, "weekly": 0, "pre-deploy": 3})
    code = module.main(["--tool", "copies", "--carrier-dir", str(carrier)])
    printed = capsys.readouterr().out
    assert code == module.EXIT_OK
    lines = printed.strip().splitlines()
    assert lines[-1].startswith("вердикт COPIES_INCOMPLETE")
    kinds_printed = [line.split("\t")[2] for line in lines if line.startswith("копии\tдамп")]
    assert kinds_printed == ["daily", "weekly", "pre-deploy"]
    assert "свежайшая=—" in printed, "у отсутствующего класса нет метки — прочерк, а не ноль"
    assert len([line for line in lines if line.startswith("копии\tкаталог")]) == 3


def test_сводка_без_carrier_dir_это_ошибка_использования() -> None:
    """Состав читается по носителю целиком: каталог дампов отдельно — половина ответа."""
    assert module.main(["--tool", "copies"]) == module.EXIT_USAGE


def test_кривая_глубина_копий_основ_отказывается_до_чтения_каталога(tmp_path: Path) -> None:
    """`--keep 0` — отказ, а не «оставить ноль копий и доложить порядок»."""
    carrier = _census_carrier(tmp_path)
    with pytest.raises(module.CatalogError) as caught:
        module.copy_census(carrier, keep=0, now=CENSUS_NOW)
    assert caught.value.code == module.EXIT_USAGE


# ─── контрольные значения последней копии: манифест как единственный след головы схемы (`ADR-078`) ─
#
# Хозяйский вход гейта не видит живую базу (`ADR-033`: нет драйвера, нет опубликованного порта,
# дочерних процессов), и единственным следом схемы на хосте остаётся манифест копии — тот же
# файл, по которому сверяет копию `restore-verify.sh` (`ADR-029` п. 26). Разбор обязан: (а) брать
# самую свежую копию по метке в имени, а не по `mtime` (`ADR-029` п. 4); (б) не читать и не
# расшифровывать саму копию; (в) называть каждый отказ отдельно — «копий нет», «манифеста нет»,
# «манифест не читается», «раздела контрольных значений нет», «перечень пуст», «головы схемы нет»
# — это шесть разных положений площадки, и ни одно из них не равно «значения совпали».
# Содержимое самой копии при этом не трогается: расшифровка — отдельная церемония с ключом
# (`ADR-029` п. 13).


def test_манифест_копии_называет_значения_голову_и_метку_имени(tmp_path: Path) -> None:
    """Зелёный разбор: имена величин из реестра, голова схемы и момент — из имени копии.

    `alembic_head` — существующее имя реестра контрольных запросов (`hard`-страховка структуры),
    а не новое поле: второго имени у этой величины быть не может, и проверка держит именно это
    совпадение.
    """
    copy = _valid_copy(tmp_path / "dumps", "daily", 10)
    probe = module.newest_dump_control(tmp_path)
    assert probe.ok, probe.reasons
    assert probe.control is not None
    assert probe.control.copy == copy, probe.control.copy
    registry_names = {query.name for query in module.load_registry(REGISTRY)}
    assert registry_names <= set(
        probe.control.names
    ), "манифест копии называет не тот перечень величин, что читает `backup.sh`"
    assert module.CONTROL_HEAD_KEY in probe.control.names, probe.control.names
    assert probe.control.head == "1", probe.control.head
    assert probe.control.moment == MOMENT.replace(day=10).strftime(
        "%Y%m%dT%H%M%SZ"
    ), probe.control.moment
    assert module.CONTROL_HEAD_KEY in {
        query.name for query in module.load_registry(REGISTRY)
    }, "поле головы схемы названо новым именем: у величины уже есть имя в реестре"


def test_свежей_считается_копия_с_самой_свежей_меткой_в_имени_а_не_mtime(tmp_path: Path) -> None:
    """Голова схемы берётся из последней копии, иначе «пара согласована» зависит от обхода каталога.

    Тот же порядок, что у ретенции и у сводки состава: возраст копии — из метки в имени (`ADR-029`
    п. 4). `mtime` сюда брать нельзя: прогон ретенции и перенос файлов меняют его, не меняя того,
    какая копия действительно последняя.
    """
    older = _valid_copy(tmp_path / "dumps", "daily", 5)
    newer = _valid_copy(tmp_path / "dumps", "pre-deploy", 20)
    dumps = tmp_path / "dumps"
    for name in (older, f"{older.removesuffix('.dump.gpg')}.dump.sha256"):
        os.utime(dumps / name, (4_000_000_000, 4_000_000_000))
    probe = module.newest_dump_control(tmp_path)
    assert probe.ok, probe.reasons
    assert probe.control is not None
    assert (
        probe.control.copy == newer
    ), f"разбор взял не самую свежую по метке копию: {probe.control.copy} против {newer}"


def test_восемь_отказов_разбора_названы_разными_причинами(tmp_path: Path) -> None:
    """Ни один отказ не сводится к пустому значению (`ADR-034`, `ADR-035`, `ADR-078`).

    Проверка держит и то, что причины попарно различны: оператор читает одну строку гейта и по
    ней решает, что делать — «перечитать манифест», «снять копию», «применить миграции».
    """
    reasons: list[str] = []

    def note(carrier: Path) -> str:
        detail = str(module.newest_dump_control(carrier).reasons[0])
        reasons.append(detail)
        return detail

    carrier = tmp_path / "no-manifest"
    copy = _valid_copy(carrier / "dumps", "daily", 10)
    (carrier / "dumps" / f"{copy.removesuffix('.dump.gpg')}.dump.meta").unlink()
    assert "манифеста" in note(carrier), "отказ про манифест не назван"

    carrier = tmp_path / "no-control"
    _valid_copy(carrier / "dumps", "daily", 10)
    metas = list((carrier / "dumps").glob("*.dump.meta"))
    payload = json.loads(metas[0].read_text(encoding="utf-8"))
    payload.pop("control")
    metas[0].write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    assert "не содержит раздела control" in note(carrier), "отказ про отсутствие раздела не назван"

    carrier = tmp_path / "empty-control"
    _valid_copy(carrier / "dumps", "daily", 10, control_names=[])
    metas = list((carrier / "dumps").glob("*.dump.meta"))
    payload = json.loads(metas[0].read_text(encoding="utf-8"))
    payload["control"] = {}
    metas[0].write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    assert "пуст" in note(carrier), "отказ про пустой перечень не назван"

    carrier = tmp_path / "broken-meta"
    copy = _valid_copy(carrier / "dumps", "daily", 10)
    (carrier / "dumps" / f"{copy.removesuffix('.dump.gpg')}.dump.meta").write_text(
        "{not json", encoding="utf-8"
    )
    assert "не читается" in note(carrier), "отказ про читаемость не назван"

    carrier = tmp_path / "no-head"
    _valid_copy(carrier / "dumps", "daily", 10)
    metas = list((carrier / "dumps").glob("*.dump.meta"))
    payload = json.loads(metas[0].read_text(encoding="utf-8"))
    payload["control"].pop(module.CONTROL_HEAD_KEY)
    metas[0].write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    assert module.CONTROL_HEAD_KEY in note(carrier), "отказ про голову схемы не назван её именем"

    carrier = tmp_path / "no-dumps-dir"
    (carrier / "bases").mkdir(parents=True)
    assert "dumps" in note(carrier), "отказ про каталог дампов не назван"

    empty = tmp_path / "empty-dumps"
    (empty / "dumps").mkdir(parents=True)
    assert "нет ни одной копии" in note(
        empty
    ), "пустой каталог дампов назван так же, как отсутствующий"

    unknown = tmp_path / "unknown-name"
    (unknown / "dumps").mkdir(parents=True)
    (unknown / "dumps" / "archive-2026.dump.gpg").write_bytes(b"x" * 8)
    unknown_detail = note(unknown)
    assert "нет ни одной копии" in unknown_detail, unknown_detail
    assert "вне грамматики" in unknown_detail, (
        "каталог с файлами чужих имён докладывает «копий нет» без пояснения: оператор решит, "
        f"что носитель пуст, хотя на нём лежат файлы: {unknown_detail}"
    )
    assert (
        "archive-2026.dump.gpg" in unknown_detail
    ), f"в отказе не названо имя, которое разбором не принято: {unknown_detail}"

    assert len(set(reasons)) == len(reasons), f"отказы различаются не все: {sorted(reasons)}"


def test_носителя_нет_или_он_не_каталог_это_отказ_по_аргументам(tmp_path: Path) -> None:
    """«Каталога нет» — код аргументов, а не вердикт: носитель задаёт хозяйский порядок (`ADR-002`).

    Смешать «некуда смотреть» и «копий нет» означало бы сводку, которая на отсутствующем томе
    докладывает то же, что на пустом, — и заказчик теряет ровно тот сигнал, ради которого
    `ADR-034` держит отдельный код замера.
    """
    missing = tmp_path / "absent"
    with pytest.raises(module.CatalogError) as first:
        module.newest_dump_control(missing)
    assert first.value.code == module.EXIT_USAGE, first.value.detail
    assert "не существует" in first.value.detail, first.value.detail

    a_file = tmp_path / "carrier.file"
    a_file.write_text("не каталог", encoding="utf-8")
    with pytest.raises(module.CatalogError) as second:
        module.newest_dump_control(a_file)
    assert second.value.code == module.EXIT_USAGE, second.value.detail
    assert "не каталог" in second.value.detail, second.value.detail


def test_разбор_копии_не_читает_её_содержимое(tmp_path: Path) -> None:
    """Манифеста достаточно: содержимое дампа не читается и не расшифровывается (`ADR-029` п. 13).

    Две пробы. Байтами: копия заполнена значением, которое разбор не мог бы вернуть, и проверено,
    что файл копии остался в тех же байтах. Деревом разбора: у функции нет ни одного обращения
    к чтению (`read_bytes`/`read_text`/`open`) — иначе строка гейта оказалась бы попыткой
    расшифровки без ключа на публичной машине (`ADR-033`: у хозяйского входа нет ни `gpg`,
    ни ключа от `backup_key`).
    """
    carrier = tmp_path / "carrier"
    body = b"\x00\xff" * 32
    copy = _valid_copy(carrier / "dumps", "daily", 10, body=body)
    before = (carrier / "dumps" / copy).read_bytes()
    probe = module.newest_dump_control(carrier)
    assert probe.ok, probe.reasons
    assert probe.control is not None
    assert body not in "".join(probe.control.values).encode(
        "utf-8", "replace"
    ), "значение копии попало в разбор: контрольные значения берутся из манифеста, а не из дампа"
    assert (carrier / "dumps" / copy).read_bytes() == before, "разбор изменил файл копии"

    tree = ast.parse(Path(str(module.__file__)).read_text(encoding="utf-8"))
    fn = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "newest_dump_control"
    )
    source = Path(str(module.__file__)).read_text(encoding="utf-8")
    readers = [
        ast.get_source_segment(source, node.func) or "?"
        for node in ast.walk(fn)
        if isinstance(node, ast.Call)
        and getattr(node.func, "attr", getattr(node.func, "id", ""))
        in {"read_bytes", "read_text", "open"}
    ]
    body_reads = [call for call in readers if "meta" not in call.lower()]
    assert body_reads == [], (
        f"разбор копии читает не манифест, а файл копии ({body_reads}): строка гейта обязана "
        "измерять только `*.dump.meta` — ключа шифрования у хозяйского входа нет"
    )
