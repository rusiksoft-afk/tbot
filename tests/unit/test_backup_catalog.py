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
  структуры — ломает.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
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
