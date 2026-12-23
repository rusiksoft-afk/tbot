"""Контракт на инструмент окна обновления `scripts/update_window.py` (`T-704`, `ADR-040`).

Задача держит три вещи, которые раньше жили в памяти оператора: пару «прогон → коммит» для
дайджестов, набор отката из истории и правило совместимости миграций («миграции M-й версии не
должны ломать чтение предыдущей версии один релиз», расширяющие и сужающие — раздельно).
Проверяется и обратное: инструмент политики не имеет права ничего разворачивать и не имеет
права «смягчать» классификацию ревизий.

Слой фактов. Инструмент — политика: он читает рабочий каталог и переданный ему JSON фактов, а
git вызывает вызывающий слой (`scripts/dev.py`, шаг CI, этот тест). Поэтому тест собирает факты
настоящим сборщиком (`dev.window_facts()`) и передаёт их политике: проверяются оба слоя, а не
подделка под них.

Что проверяется:

1. правило пары подтверждается на реальной истории, пин меняет только боевой env-файл;
2. набор отката читается из истории, грамматики дайджестов соблюдены, прикладные образы
   предыдущего пина отличаются от нынешних;
3. отсутствие истории и нечитаемые факты — код `4`, а не «предпосылка пройдена»; неверные
   аргументы — код `2`;
4. классификация операций замкнута: синтетические сужающая, смешанная и «вне перечня» ревизии
   обязывают отказать, переписка данных — предупредить; ни одна ревизия репозитория за перечень
   не выходит и не теряет файл ревизии;
5. инструмент политики не поднимает процессов, а dev-обёртка не плодит вызовов `subprocess`
   (иначе росло бы число подавлений bandit — `AGENTS.md`);
6. порядок окна (`--plan`) называет обязательные элементы `TZ` §12.7 и не изображает учебный
   откат исполненным;
7. каждая ссылка кода на ранбук ведёт в существующий файл, ранбук окна и инструмент ссылаются
   друг на друга, а job `тесты и покрытие` читает полную историю (иначе предпосылки окна в CI
   неизмеримы).
8. порядок окна называет решение заказчика о репетиции версии: снятую границу
   «нужны допуски», исполнителя репетиции в CI и разворот на площадке — уже исполненный,
   с живым числом переключения и ссылкой на существующий протокол приёмки.
10. цепочка ревизий клона, которую читает строка `control_registry` гейта готовности
    (`ADR-078`), совпадает с головой `alembic`, отказывается на нелинейном наборе четырьмя
    разными словами, не зовёт процессов и зависимостей приложения и не держит идентификаторов
    ревизий в своём тексте.
9. репетиция учебного отката версии (`T-704`) держится job'ом CI, а не обещанием: job читает
   полную историю пинов, берёт digest из истории, а не из текста workflow, не поднимает прокси
   (ACME боевого домена), не имеет доступа к площадке и к чужим секретам, и сверяет переключение
   исполнением — образом контейнера по реестровой ссылке, ревизией схемы и чтением схемы кодом
   прежнего образа.
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Final, cast

import pytest
import yaml
from alembic.config import Config
from alembic.script import ScriptDirectory

from tests.paths import ROOT, SCRIPTS, load_script

WINDOW = load_script("update_window")
DEV = load_script("dev")
DEV_CLI: Final = SCRIPTS / "dev.py"
README: Final = ROOT / "deploy" / "README.md"
MIGRATIONS: Final = ROOT / "migrations" / "versions"
CI_YAML: Final = ROOT / ".github" / "workflows" / "ci.yml"
RUNBOOK_REF: Final = re.compile(r"docs/runbook/([a-z0-9][a-z0-9-]*\.md)")


def _facts_doc() -> dict[str, object]:
    """Факты окна, собранные настоящим сборщиком (`dev.window_facts`).

    Тест берёт именно боевой сборщик, а не рисует документ руками: иначе проверялась бы
    подделка под формат, а не то, что площадка получает настоящие факты.
    """
    gather = cast("Callable[[], dict[str, object]]", DEV.window_facts)
    return gather()


def _facts_file(tmp_path: Path, doc: dict[str, object] | str | None = None) -> str:
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "facts.json"
    text = doc if isinstance(doc, str) else json.dumps(doc, ensure_ascii=True)
    path.write_text(text, encoding="utf-8")
    return str(path)


def _run(tmp_path: Path, *argv: str, doc: dict[str, object] | str | None = None) -> int:
    facts = _facts_file(tmp_path, doc if doc is not None else _facts_doc())
    return int(WINDOW.main([*argv, "--facts", facts]))


# ─────────────────────────────── пара и набор отката ───────────────────────────────
def test_пара_прогон_коммит_подтверждается_на_реальной_истории(tmp_path: Path) -> None:
    assert _run(tmp_path, "--check") == WINDOW.CODE_OK, (
        "правило пары «прогон → коммит» не подтверждено: на площадке описан набор образов, "
        "который нельзя соотнести с исходным кодом"
    )


def test_коммит_пина_меняет_только_боевой_env() -> None:
    pins = _facts_doc()["pins"]
    assert isinstance(pins, list)
    assert len(pins) >= 2, f"коммитов-пинов дайджестов: {len(pins)}"
    pin = pins[0]
    assert pin["changed_files"] == [
        WINDOW.ENV_FILE
    ], f"пин {str(pin['sha'])[:7]} ({pin['subject']!r}) затронул не только {WINDOW.ENV_FILE}"
    assert (
        WINDOW.build_of_subject(str(pin["subject"])) is not None
    ), f"заголовок пина {pin['subject']!r} не сообщает пару «сборка → прогон»"
    assert pin["build_is_ancestor"] is True, "коммит сборки не подтверждён как предок пина"
    assert pin["is_ancestor_of_head"] is True, "пин не является предком головы ветки"


def test_набор_отката_отличается_от_нынешнего_и_грамотен() -> None:
    doc = _facts_doc()
    pins = doc["pins"]
    assert isinstance(pins, list)
    assert len(pins) >= 2
    current = WINDOW.parse_digests(str(pins[0]["env_text"]))
    previous = WINDOW.parse_digests(str(pins[1]["env_text"]))
    for var in WINDOW.DIGEST_VARS.values():
        assert var in current, f"в текущем пине нет переменной {var}"
        assert WINDOW.DIGEST_RE.match(current[var]), f"{var}: дайджест не похож на sha256"
    same = [
        service
        for service in WINDOW.APP_SERVICES
        if current[WINDOW.DIGEST_VARS[service]] == previous[WINDOW.DIGEST_VARS[service]]
    ]
    assert not same, (
        f"набор отката не отличается по образам {', '.join(same)}: откат в тот же набор — "
        "не откат, и называть его точкой отката нельзя"
    )


def test_откат_по_предыдущему_пину_не_запрещён_схемой(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = _run(tmp_path, "--rollback-plan")
    out = capsys.readouterr().out
    assert code == WINDOW.CODE_OK, out
    assert "набор отката" in out, out
    assert "sha256:" in out, out
    assert "ревизий Alembic не добавлено" in out or "ревизии расширяющие" in out, out


# ─────────────────────────── факты и аргументы: границы отказа ───────────────────────────
def test_список_ревизий_у_головы_не_пуст_и_покрывает_рабочее_дерево() -> None:
    """Пустой список ревизий в фактах делал бы вердикт «схема совпадает» пустым (замер 2026-12-02).

    Сборщик брал `git ls-tree --name-only <ref> -- migrations/versions`, а git в этой форме
    возвращает строку самого подкаталога: список получался пустым и «добавленных ревизий» не
    находилось ни для одной цели отката.
    """
    doc = _facts_doc()
    names = doc["head_migration_names"]
    assert isinstance(names, list), "сборщик фактов вернул не список имён ревизий"
    assert names, "у головы нет ни одного имени ревизии — вердикт о совместимости был бы пустым"
    on_disk = sorted(path.name for path in MIGRATIONS.glob("*.py"))
    assert set(on_disk) <= set(
        names
    ), f"факты не покрывают ревизии рабочего дерева: {sorted(set(on_disk) - set(names))}"


def test_пустой_список_ревизий_в_фактах_отказывается_кодом_неизмерено(tmp_path: Path) -> None:
    """Страховка в политике: пустая голова при непустом рабочем дереве — отказ, а не «совпадает»."""
    doc = _facts_doc()
    doc["head_migration_names"] = []
    assert _run(tmp_path, "--migrations", doc=doc) == WINDOW.CODE_PRECONDITIONS


def test_без_фактов_режимы_предпосылок_отказываются_кодом_аргументов() -> None:
    for mode in ("--check", "--migrations", "--rollback-plan"):
        assert (
            int(WINDOW.main([mode])) == WINDOW.CODE_ARGS
        ), f"{mode} без документа фактов не имеет права изображать проверку"


def test_истории_нет_или_факты_нечитаемы_это_код_неизмерено(tmp_path: Path) -> None:
    one_pin = _facts_doc()
    pins = one_pin["pins"]
    assert isinstance(pins, list)
    one_pin["pins"] = pins[:1]
    assert (
        _run(tmp_path, "--check", doc=one_pin) == WINDOW.CODE_PRECONDITIONS
    ), "один пин в истории — окно неизмеримо (мелкий клон), и молчать об этом нельзя"
    assert _run(tmp_path, "--check", doc="{не json") == WINDOW.CODE_PRECONDITIONS
    broken = _facts_doc()
    pins = broken["pins"]
    assert isinstance(pins, list)
    bad_pin = dict(pins[0])
    bad_pin["sha"] = "привет"
    broken["pins"] = [bad_pin]
    assert _run(tmp_path, "--check", doc=broken) == WINDOW.CODE_PRECONDITIONS


def test_неверная_точка_отката_отказывается_кодом_аргументов(tmp_path: Path) -> None:
    assert _run(tmp_path, "--rollback-plan", "--to", "привет") == WINDOW.CODE_ARGS
    assert _run(tmp_path, "--migrations", "--to", "0" * 40) == WINDOW.CODE_PRECONDITIONS, (
        "хэш корректной грамматики, которого факты не покрывают, — это «не измерено», "
        "а не «правило нарушено»"
    )
    with pytest.raises(SystemExit) as caught:
        WINDOW.main(["--check", "--to", "HEAD"])
    assert caught.value.code == WINDOW.CODE_ARGS


# ─────────────────────────────── классификация ревизий ───────────────────────────────
HEADERS = '"""Ревизия."""\nrevision = "0099"\ndown_revision = "0007"\n\n'


def _src(body: str) -> str:
    return (
        HEADERS
        + "from alembic import op\nimport sqlalchemy as sa\n\n\ndef upgrade() -> None:\n"
        + body
    )


def test_расширяющая_ревизия_не_мешает_откату() -> None:
    classes = WINDOW.classify_upgrade(
        _src('    op.add_column("users", sa.Column("x", sa.Text()))\n')
    )
    assert classes == {WINDOW.CLASS_EXPANDING: ["op.add_column"]}, classes
    violations, _ = WINDOW.migration_verdict(
        [("migrations/versions/0099_x.py", _src("    pass\n"))]
    )
    assert not violations, violations


def test_сужающая_ревизия_запрещает_откат_по_digest() -> None:
    source = _src('    op.drop_column("users", "x")\n')
    violations, _ = WINDOW.migration_verdict([("migrations/versions/0099_x.py", source)])
    assert len(violations) == 1, violations
    assert "откат по digest недопустим" in violations[0]
    assert WINDOW.CLASS_NARROWING in WINDOW.classify_upgrade(source)


def test_смешанная_ревизия_нарушает_разделение_расширяющих_и_сужающих() -> None:
    source = _src(
        '    op.create_table("t", sa.Column("a", sa.Text()))\n    op.drop_column("users", "x")\n'
    )
    violations, _ = WINDOW.migration_verdict([("migrations/versions/0099_mix.py", source)])
    assert any("раздельно" in note for note in violations), violations


def test_операция_вне_перечня_не_считается_расширяющей() -> None:
    source = _src('    op.add_server_default("users", "x", sa.text("0"))\n')
    classes = WINDOW.classify_upgrade(source)
    assert classes.get(WINDOW.CLASS_UNKNOWN) == ["op.add_server_default"], classes
    violations, _ = WINDOW.migration_verdict([("migrations/versions/0099_op.py", source)])
    assert any("вне перечня" in note for note in violations), violations


def test_sql_в_upgrade_классифицируется_по_форме_а_не_по_неведению() -> None:
    cases = {
        '    op.execute("CREATE EXTENSION IF NOT EXISTS citext")\n': WINDOW.CLASS_EXPANDING,
        '    op.execute("ALTER TABLE users ALTER COLUMN email SET NOT NULL")\n': (
            WINDOW.CLASS_NARROWING
        ),
        '    op.execute("DROP TABLE t")\n': WINDOW.CLASS_NARROWING,
        "    op.execute(\"INSERT INTO app_meta (key) VALUES ('x')\")\n": WINDOW.CLASS_DATA,
        '    op.execute("VACUUM ANALYZE users")\n': WINDOW.CLASS_UNKNOWN,
    }
    for body, expected in cases.items():
        classes = WINDOW.classify_upgrade(_src(body))
        assert list(classes) == [expected], (body, classes)


def test_данные_переписываются_это_предупреждение_а_не_разрешение() -> None:
    source = _src('    op.execute("UPDATE users SET email = NULL")\n')
    violations, warnings = WINDOW.migration_verdict([("migrations/versions/0099_data.py", source)])
    assert not violations, violations
    assert any("статически не проверяется" in note for note in warnings), warnings


def test_downgrade_не_классифицируется_как_нарушение() -> None:
    """Обратный ход ревизии — отдельная процедура, правило `TZ` §12.7 смотрит на `upgrade()`."""
    source = _src('    pass\n\n\ndef downgrade() -> None:\n    op.drop_table("t")\n')
    assert not WINDOW.classify_upgrade(source)


def test_ревизии_репозитория_укладываются_в_замкнутый_перечень() -> None:
    files = sorted(MIGRATIONS.glob("*.py"))
    assert files, "каталог ревизий пуст — контракт теряет предмет"
    for path in files:
        classes = WINDOW.classify_upgrade(path.read_text(encoding="utf-8"))
        assert (
            WINDOW.CLASS_UNKNOWN not in classes
        ), f"{path.name}: операция вне перечня классификации — {classes[WINDOW.CLASS_UNKNOWN]}"
        assert (
            WINDOW.CLASS_NARROWING not in classes
        ), f"{path.name}: сужающая операция в upgrade() — {classes[WINDOW.CLASS_NARROWING]}"


def test_файл_ревизии_не_исчезает_между_пинами() -> None:
    """Слоты Alembic не пересобираются (`ADR-022`): исчезнувший файл ревизии — отдельное нарушение."""
    facts = WINDOW.load_facts(json.dumps(_facts_doc(), ensure_ascii=False))
    target = facts.pins[1]
    added, removed = WINDOW.added_revisions(facts, target)
    assert removed == [], f"файлы ревизий исчезли из истории: {removed}"
    assert all(Path(path).is_file() for path, _ in added), "добавленная ревизия без исходника"


def test_несовместимость_схемы_обязывает_отказаться_от_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Ревизия с `drop_column` между пинами — отказ кодом `3` и маршрут в `restore-db`.

    Подставной каталог ревизий живёт во временной папке: писать в настоящий
    `migrations/versions/` значило бы на время оставить в рабочем дереве лишнюю ревизию —
    её увидел бы соседний контракт про голову Alembic.
    """
    probe = tmp_path / WINDOW.MIGRATIONS_DIR / "0099_probe_drop_column.py"
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_text(_src('    op.drop_column("users", "x")\n'), encoding="utf-8")
    monkeypatch.setattr(WINDOW, "ROOT", tmp_path)
    doc = _facts_doc()
    doc["head_migration_names"] = ["0099_probe_drop_column.py"]
    code = _run(tmp_path, "--migrations", doc=doc)
    out = capsys.readouterr().out
    assert code == WINDOW.CODE_INCOMPATIBLE, out
    assert "restore-db" in out, "отказ обязан вести в процедуру восстановления базы"


# ─────────────────────────── границы слоя и коды возврата ───────────────────────────
def test_политика_окна_не_поднимает_процессов() -> None:
    """`update_window.py` не имеет права вызывать git/docker/psql: факты собирает вызывающий слой."""
    tree = ast.parse((SCRIPTS / "update_window.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = {alias.name for alias in node.names}
            assert "subprocess" not in names, (
                "политика окна не поднимает процессов: git принадлежит сборщику фактов "
                "(`scripts/dev.py`, шаг CI, тесты)"
            )
            assert "os" not in names, "политика окна не поднимает процессов и не ходит в оболочку"
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            assert name not in {
                "system",
                "popen",
                "execv",
                "execvp",
                "spawnve",
            }, f"политика окна вызывает {name}: разворачивание и сбор истории — не её дело"


def test_dev_обёртка_не_плодит_вызовов_subprocess() -> None:
    """Один обоснованный `subprocess.run` в `dev.py` — граница, иначе растёт база подавлений."""
    tree = ast.parse(DEV_CLI.read_text(encoding="utf-8"))
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "run"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "subprocess"
    ]
    assert len(calls) == 1, (
        "в dev-обёртке появился второй вызов subprocess.run: новое подавление bandit недопустимо "
        "(`AGENTS.md`: базовый уровень 14, рост ловит job quality / suppress-growth)"
    )
    imports = [
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
        if alias.name == "subprocess"
    ]
    assert len(imports) == 1, "процессы в scripts/ собирает один слой с разобранным обоснованием"
    assert "window_facts" in DEV_CLI.read_text(
        encoding="utf-8"
    ), "сборщик фактов окна должен жить в dev-обёртке, а не в политике"


def test_коды_возврата_замкнуты_и_единица_не_возвращается() -> None:
    allowed = {
        WINDOW.CODE_OK,
        WINDOW.CODE_ARGS,
        WINDOW.CODE_INCOMPATIBLE,
        WINDOW.CODE_PRECONDITIONS,
    }
    assert allowed == {0, 2, 3, 4}, allowed
    tree = ast.parse((SCRIPTS / "update_window.py").read_text(encoding="utf-8"))
    returns = {
        node.value.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant)
    }
    assert 1 not in returns, f"единица возвращена ({returns}): она занята находками audit_verify"


def test_план_окна_не_требует_фактов_и_называет_обязательные_элементы(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert int(WINDOW.main(["--plan"])) == WINDOW.CODE_OK
    out = capsys.readouterr().out
    for marker in (
        "alembic upgrade --sql",
        "blue/green",
        "разрешения оператора",
        "deploy-check",
        "digest",
        "pre-deploy-копия",
    ):
        assert marker in out, f"план окна не называет обязательный элемент `TZ` §12.7: {marker!r}"
    assert "T-704" in out, "план окна не называет учебный откат версии"
    assert "T-717" in out, "план окна потерял кросс-версионный откат"
    assert WINDOW.REHEARSAL_CI_JOB in out, (
        "план окна не называет job CI, который исполняет репетицию учебного отката версии: "
        "ссылка вида «репетируется» без носителя неотличима от обещания"
    )
    assert "RTO площадки" in out, (
        "план окна потерял границу репетиции: переключение двух наборов образов на CI-раннере не "
        "измеряет RTO площадки, где образы лежат на диске, а разворот версии базы — это "
        "восстановление из копии"
    )


def test_план_окна_называет_решение_заказчика_о_репетиции_версии(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Граница «репетиция требует отдельного решения» снята — и это обязано быть видно в плане.

    Ответ заказчика (ask `db79b4f5-5aaa-44cb-9415-cfd2dc1e14f0`, выбор `both`): репетиция
    учебного отката версии сначала исполняется в CI — job с составом из двух наборов образов,
    без доступа к площадке; разворот на ВМ — следующим отдельным допуском. Прежняя строка плана
    («нужны допуски») после этого ответа неверна: оператор, прочитавший её, отложил бы окно как
    не готовое к репетиции. Срез `T-717` разворот на ВМ исполнил — и убрал из плана строку
    «не исполнен и требует отдельного допуска», которая после этого красила бы окно как не
    готовое к откату; отдельный допуск остаётся требоваться на повторный разворот.
    """
    assert int(WINDOW.main(["--plan"])) == WINDOW.CODE_OK
    out = capsys.readouterr().out
    assert WINDOW.REHEARSAL_DECISION_MARK in out, (
        "план окна не называет решение заказчика о порядке репетиции: решение, записанное только "
        "в переписке и документах, теряется при первой правке текста плана"
    )
    assert "job CI" in out, "план окна не говорит, где репетиция исполняется первой"
    assert "отдельным допуском" in out, "план окна потерял, что повторный разворот требует допуска"


def test_разворот_на_площадке_закрыт_протоколом_приёмки(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Позиция `T-717` закрыта живым разворотом: и план, и `--rollback-plan` ведут в протокол.

    Прежняя граница — `assert \"не исполнен\" in out` — сторожила то, что разворот на площадке
    никто не исполнял. После среза `T-717` (2026-12-03) та строка плана стала неверной, поэтому
    граница меняется на противоположную: устаревшей формулировки в плане быть не должно, живое
    число переключения и путь к протоколу обязаны быть и в плане, и в `--rollback-plan` (вердикт
    политики и исполнение не имеют права жить разными текстами), а сам протокол — существовать:
    ссылка на несуществующий документ красит CI (`ADR-038`).
    """
    protocol = ROOT / "docs" / "acceptance" / "t-717-rollback-rto-and-deploy.md"
    assert protocol.is_file(), "протокол живого разворота версии и замера RTO потерян"
    ref = f"docs/acceptance/{protocol.name}"
    text = protocol.read_text(encoding="utf-8")
    for marker in ("8 с", "300", "kek_file", "RepoDigests", "health_probe", "pre-deploy"):
        assert marker in text, f"протокол разворота потерял отметку {marker!r}"

    assert int(WINDOW.main(["--plan"])) == WINDOW.CODE_OK
    plan = capsys.readouterr().out
    assert ref in plan, (
        "план окна не ведёт в протокол живого замера: «RTO измерен» без протокола "
        "неотличимо от обещания"
    )
    assert "исполнен 2026-12-03" in plan, "план окна потерял факт разворота на площадке"
    assert "не исполнен и требует" not in plan, (
        "план окна повторяет прежнюю (уже неверную) формулировку: оператор, прочитавший её, "
        "отложил бы окно как не готовое к откату"
    )

    assert _run(tmp_path, "--rollback-plan") == WINDOW.CODE_OK
    rollback = capsys.readouterr().out
    assert ref in rollback, (
        "`--rollback-plan` не ведёт в протокол живого разворота: набор, точка отката и статус "
        "разворота обязаны читаться из одного текста, а не из двух"
    )
    assert "исполнен 2026-12-03" in rollback, (
        "`--rollback-plan` отстал от плана окна: набор, точка отката и статус разворота обязаны "
        "говорить одно и то же"
    )
    assert "git show" in rollback, (
        "`--rollback-plan` потерял форму чтения значений набора из истории: `checkout` клона "
        "посреди окна оставляет клон отстающим от задеплоенного набора "
        "(`docs/runbook/stand-deploy.md §2` и §7)"
    )


# ─────────────────────────── ссылки, ранбуки, CI ───────────────────────────
def test_каждая_ссылка_кода_на_ранбук_ведёт_в_существующий_файл() -> None:
    sources = {
        "scripts/dev.py": DEV_CLI,
        "scripts/update_window.py": SCRIPTS / "update_window.py",
        "deploy/README.md": README,
    }
    for label, path in sources.items():
        names = set(RUNBOOK_REF.findall(path.read_text(encoding="utf-8")))
        assert names, f"{label} не ссылается ни на один ранбук"
        for name in sorted(names):
            assert (
                ROOT / "docs" / "runbook" / name
            ).is_file(), f"{label} ссылается на docs/runbook/{name}, а файла нет"


def test_глагол_deploy_ведёт_в_реальный_ранбук_и_в_инструмент_окна() -> None:
    text = DEV_CLI.read_text(encoding="utf-8")
    assert "docs/runbook/deploy.md" in text, "глагол `deploy` не ведёт в план окна"
    assert "update_window.py" in text, (
        "глагол `deploy` не вызывает `scripts/update_window.py`: предпосылки окна и точка "
        "отката обязаны печататься из инструмента, а не пересказываться в двух местах"
    )


def test_план_окна_и_ранбук_ссылаются_друг_на_друга() -> None:
    """Связь «инструмент ↔ процедура» держится в обе стороны, как в `ADR-038`."""
    plan = (ROOT / "docs" / "runbook" / "deploy.md").read_text(encoding="utf-8")
    assert "update_window.py" in plan, "ранбук окна не называет инструмент предпосылок"
    assert "stand-deploy.md" in plan, "ранбук окна обязан оставить команды в существующем ранбуке"
    assert "--facts" in plan, "ранбук окна не описывает, откуда берутся факты истории"
    tool = (SCRIPTS / "update_window.py").read_text(encoding="utf-8")
    assert "docs/runbook/deploy.md" in tool, "инструмент не знает, где лежит процедура окна"


def test_job_testov_chitaet_polnuyu_istoriyu() -> None:
    """Предпосылки окна читают историю пинов: при `fetch-depth: 1` они неизмеримы даже в CI."""
    data = yaml.safe_load(CI_YAML.read_text(encoding="utf-8"))
    jobs = data["jobs"]
    target = [job for job in jobs.values() if job.get("name") == "тесты и покрытие"]
    assert len(target) == 1, "job `тесты и покрытие` не найден — контракт теряет предмет"
    checkouts = [
        step
        for step in target[0]["steps"]
        if str(step.get("uses", "")).startswith("actions/checkout")
    ]
    assert len(checkouts) == 1, "в job'е тестов ожидается ровно один checkout"
    with_block = checkouts[0].get("with") or {}
    assert with_block.get("fetch-depth") == 0, (
        "job тестов обязан брать полную историю: правило пары «прогон → коммит» проверяется по "
        "истории файла дайджестов, и в мелком клоне инструмент честно вернёт код 4"
    )


# ─────────────── репетиция учебного отката версии (`T-704`) как носитель проверки ───────────────
def _rehearsal_job() -> dict[str, object]:
    """Job репетиции по идентификатору из политики, а не по строке в тесте.

    Имя берётся из `WINDOW.REHEARSAL_CI_JOB`: если workflow переименован, а политика нет (или
    наоборот), ссылка плана окна ведёт в несуществующую процедуру — ровно тот дефект, который
    `ADR-040` п. 8 закрыт для ранбуков и который здесь повторяется для носителя исполнения.
    """
    data = yaml.safe_load(CI_YAML.read_text(encoding="utf-8"))
    jobs = data["jobs"]
    payload = jobs.get(WINDOW.REHEARSAL_CI_JOB)
    assert isinstance(payload, dict), (
        f"в CI нет job'а {WINDOW.REHEARSAL_CI_JOB!r}: план окна и `--rollback-plan` ссылаются на "
        "него по имени, взятому из политики"
    )
    return payload


def _rehearsal_steps() -> list[dict[str, object]]:
    steps = _rehearsal_job()["steps"]
    assert isinstance(steps, list), "шаги job'а репетиции должны быть списком"
    typed = [step for step in steps if isinstance(step, dict)]
    assert len(typed) == len(steps), "среди шагов job'а репетиции есть не отображение"
    return cast("list[dict[str, object]]", typed)


def _rehearsal_scripts() -> list[str]:
    scripts: list[str] = []
    for step in _rehearsal_steps():
        run = step.get("run")
        if isinstance(run, str):
            scripts.append(run)
    assert len(scripts) >= 8, (
        f"в job'е репетиции шагов со скриптом: {len(scripts)} — репетиция из одного шага "
        "неотличима от команды `up`"
    )
    return scripts


def test_job_repetsii_nazyvaet_predmet_i_chitaet_polnuyu_istoriyu_pinov() -> None:
    job = _rehearsal_job()
    name = str(job.get("name", ""))
    for marker in (
        "репетиция учебного отката версии",
        "оба набора образов",
        "без доступа к площадке",
    ):
        assert marker in name, f"имя job'а репетиции не называет {marker!r}: {name}"
    permissions = job.get("permissions")
    assert isinstance(permissions, dict), "у job'а репетиции обязан быть явный набор разрешений"
    assert permissions.get("contents") == "read"
    assert permissions.get("packages") == "read", (
        "job репетиции обязан получать приватные пакеты этого же репозитория токеном прогона: "
        "без `packages: read` прежний набор не вытаскивается, и репетиция падает там, где площадку "
        "ждёт отказ `pull`, а не где её можно увидеть"
    )
    checkouts = [
        step
        for step in _rehearsal_steps()
        if str(step.get("uses", "")).startswith("actions/checkout")
    ]
    assert len(checkouts) == 1, "в job'е репетиции ожидается ровно один checkout"
    with_block = checkouts[0].get("with")
    assert isinstance(with_block, dict), "у checkout-шага репетиции нет блока with"
    assert with_block.get("fetch-depth") == 0, (
        "job репетиции обязан брать полную историю: набором отката считается предыдущий пин "
        "`deploy/tbot.prod.env`, и в клоне глубиной 1 репетиция была бы пустой, а не красной"
    )


def test_job_repetsii_ne_tropiet_ploschadi_i_chuzhih_secretov() -> None:
    """Разрешение заказчика снято только в половину: CI — да, площадка — нет (`ADR-001`, `ADR-003`)."""
    text = "\n".join(_rehearsal_scripts())
    for forbidden in ("ssh ", "scp ", "rsync ", "/opt/tbot", "secrets."):
        assert forbidden not in text, (
            f"job репетиции обращается к площадке или к чужим секретам: найдено {forbidden!r}. "
            "Разворот на ВМ — отдельный допуск (`T-717`), а вход в реестр держится на токене "
            "прогона, не на хозяйском `ghcr_token`"
        )


def test_digesty_nabora_repetsii_chitayutsya_iz_istorii_a_ne_iz_workflow() -> None:
    """Единственный носитель указателя образа — `deploy/tbot.prod.env` и его история."""
    ci_text = CI_YAML.read_text(encoding="utf-8")
    literal = re.search(r"sha256:[0-9a-f]{64}", ci_text)
    assert literal is None, (
        "в ci.yml появился литерал digest "
        f"({literal.group(0) if literal else ''}): копия указателя в двух местах разъезжается "
        "с пинами, и репетиция начинала бы утверждать про набор, которого на площадке нет"
    )
    text = "\n".join(_rehearsal_scripts())
    for marker in ("git log", "git show", "git diff", "deploy/tbot.prod.env"):
        assert (
            marker in text
        ), f"job репетиции не читает {marker!r}: оба набора обязаны приходить из истории пинов"
    assert "scripts/dev.py deploy" in text, (
        "job репетиции обязан вызывать предпосылки окна штатным входом `make deploy`, а не "
        "пересказывать их команды: иначе окно и репетиция живут по разным правилам"
    )
    for service in (
        "TBOT_WEB_DIGEST",
        "TBOT_JOBS_DIGEST",
        "TBOT_ENGINE_DIGEST",
        "TBOT_TGBOT_DIGEST",
    ):
        assert service in text, f"job репетиции не разбирает {service}: набор отката неполный"


def test_piny_nabora_peredayutsya_file_a_ne_peremennymi_shaga() -> None:
    """Шаги CI не наследуют переменных: общее состояние job живёт файлами в `$work`.

    Первый прогон репетиции (CI `46926604627`) упал на `CUR_PIN: unbound variable`: пин был
    заведён в одном шаге, а прочитан в другом. Под `set -euo pipefail` это красный прогон, но
    молча зелёный вариант был хуже: `ls_tree "$CUR_PIN"` с пустым значением напечатал бы два
    пустых списка и «совпадение» ревизий.
    """
    joined = chr(10).join(_rehearsal_scripts())
    for marker in (
        'echo "$pin_now" > "$work/current-pin.txt"',
        'echo "$pin_prev" > "$work/rollback-pin.txt"',
        'cat "$work/current-pin.txt"',
        'cat "$work/rollback-pin.txt"',
    ):
        assert marker in joined, f"job репетиции потерял передачу пина файлом: {marker!r}"
    assert re.search(r"\$\{?(CUR_PIN|RB_PIN)", joined) is None, (
        "переменная шага прочитана в другом шаге: значения между шагами не живут, и при пустом"
        " значении сверка ревизий стала бы зелёной на пустоте"
    )


def test_vhod_v_registry_ispolnyaetsya_shagom_a_ne_peremennoi_shaga() -> None:
    """Токен прогона даёт шаг входа в реестр, а не переменная окружения внутри скрипта.

    Первый прогон репетиции (CI `46927995929`): шаг манифестов упал на `GITHUB_TOKEN:
    unbound variable`, и `docker login` напечатал `password is empty`. GitHub не гарантирует
    этот токен в окружении шага, а под `set -euo pipefail` это красный прогон. Форма входа —
    та же, что у `image.yml` (`docker/login-action`).
    """
    logins = [
        step
        for step in _rehearsal_steps()
        if str(step.get("uses", "")).startswith("docker/login-action")
    ]
    assert len(logins) == 1, "job репетиции обязан входить в реестр ровно одним шагом"
    params = logins[0].get("with")
    assert isinstance(params, dict), "у шага входа в реестр нет параметров"
    assert (
        params.get("registry") == "ghcr.io"
    ), "вход обязан быть в тот же реестр, откуда площадка тянет образы по digest"
    assert str(params.get("password", "")).endswith(
        "secrets.GITHUB_TOKEN }}"
    ), "вход токеном прогона: хозяйский `ghcr_token` площадки в job'е не появляется (`ADR-004`)"
    joined = chr(10).join(_rehearsal_scripts())
    assert "docker login" not in joined, (
        "вход внутри run-шага зависит от переменной окружения шага: под `set -u` это отказ с"
        " `password is empty`, а не отсутствующий в реестре образ (CI `46927995929`)"
    )


def test_job_repetsii_ne_podnimaet_proxy_i_ne_vernyayet_migracii() -> None:
    """Подъём `caddy` из CI выпускал бы сертификат боевого домена, а откат схемы — не окно."""
    text = "\n".join(_rehearsal_scripts())
    assert "downgrade" not in text, (
        "у репетиции нет права откатывать схему: `migrate` в обратную сторону — это порядок "
        "`docs/runbook/restore-db.md`, а не окно обновления (`TZ` §12.7)"
    )
    for match in re.finditer(r"\bup\s+--wait\b[^\n]*", text):
        assert "caddy" not in match.group(0), (
            "job репетиции поднимает обратный прокси: Caddy выпускает сертификат боевого домена "
            "через ACME, и вызов Let's Encrypt из CI трогает периметр и лимит выпуска "
            "(`ADR-003`, `docs/acceptance/tls-edge.md`)"
        )
    assert "CADDY_DIGEST" in text, (
        "job репетиции обязан сверять, что образ обратного прокси между пинами не меняется: "
        "разворот версии прокси — это выпуск сертификата боевого домена, а не окно обновления"
    )
    assert "TBOT_POSTGRES_DIGEST" in text, (
        "job репетиции обязан сверять, что образ базы между пинами не меняется: разворот версии "
        "базы — восстановление из копии (`ADR-002`), и репетиция не имеет права изображать его "
        "окном обновления"
    )


def test_perekluchenie_v_repetsii_sveryaetsya_ispolneniem_a_ne_komandoi() -> None:
    """«Команда `up` выполнена» не доказывает переключение: сверяются образ, схема и окно."""
    text = "\n".join(_rehearsal_scripts())
    missing = [
        marker
        for marker in (
            "RepoDigests",  # образ контейнера сверяется с digest из реестра, а не с «помнимым»
            "who_runs",
            "current-images.txt",
            "rollback-images.txt",  # идентификатор обязан измениться: иначе переключения не было
            "alembic current",
            "alembic heads",
            "same_text",  # схема не тронута и не убежала вперёд относительно прежнего образа
            "rev-before.txt",
            "rev-after.txt",
            "revisions-current.txt",
            "ADR-002",  # число обязано быть взято из политики RTO, а не из головы шага
            "switch",
            "300",  # RTO отката по digest: «переключение случилось» без числа — не измерение
        )
        if marker not in text
    ]
    assert not missing, f"job репетиции потерял сверки: {missing}"
    assert "PLANCHECK" in text, (
        "job репетиции обязан сверять набор, напечатанный `--rollback-plan`, с набором, который "
        "он реально запускает: вердикт политики и исполнение не имеют права жить разными наборами"
    )


def test_tekst_shagov_ne_sobiraetsya_obratnymi_kavychkami() -> None:
    """Обратные кавычки внутри двойных — командная подстановка, а не текст вердикта.

    Прогон CI `46933219735` прошёл зелёным и напечатал испорченный артефакт:
    «репетиция учебного отката версии (,  поправка 1)» вместо `T-704` и `ADR-040`,
    «репетиция НЕ закрывает разворот на живой ВМ ()» вместо `T-717` и две строки
    `T-704: command not found` в журнале. Оболочка выполнила кавычки как подстановку,
    а отказ несуществующей команды не ломает `echo` под `set -e` — то есть порченый
    вердикт не заметил никто, включая сам job.
    """
    bad: list[str] = []
    for script in _rehearsal_scripts():
        for line in script.splitlines():
            stripped = line.strip()
            if not (stripped.startswith("echo ") or stripped.startswith("printf ")):
                continue
            if "`" in stripped:
                bad.append(stripped[:110])
    assert not bad, (
        "текст шага собран в двойных кавычках с обратными кавычками: оболочка исполняет их "
        "как командную подстановку, вердикт теряет идентификаторы задачи, решения заказчика и "
        f"номера ADR, а шаг остаётся зелёным: {bad}"
    )


def test_kolco_klyuchey_chitayut_oba_nabora_a_ne_tolko_shemu() -> None:
    """Откат обязан читать общее состояние площадки, а не только таблицы схемы.

    Кольцо ключей KEK (TZ §8.4) — общее состояние: прежний образ поднимется зелёным и
    споткнётся на первой операции шифрования, если кольцо ключей ему недоступно. Поэтому
    проба `describe_key_ring` исполняется внутри контейнера дважды — образом нынешнего
    набора и образом набора отката; наружу выходят только версии ключей (§8.4).
    """
    text = "\n".join(_rehearsal_scripts())
    assert text.count("KEKREAD") == 4, (
        "проба кольца ключей обязана исполняться двумя наборами ( heredoc открытия и закрытия: "
        f"найдено маркеров {text.count('KEKREAD')} вместо 4)"
    )
    assert "describe_key_ring" in text, (
        "проба обязана разбирать кольцо ключей штатным кодом приложения, а не проверять "
        "наличие файла: зелёный запуск с недоступным KEK — это красный прогон позже"
    )
    assert (
        "кольцо ключей прочитано образом набора отката" in text
    ), "без пробы прежним образом остаётся недоказанным, что откат не ломает работу с ключами"


def _heredoc_block(code: str, marker: str) -> str:
    """Тело heredoc с маркером `marker`: то, что исполняется внутри контейнера."""
    hits = [
        (code.index(f"<<'{marker}'"), code.index(f"\n{marker}\n"))
        for _ in range(code.count(f"<<'{marker}'"))
    ]
    assert len(hits) == 1, f"heredoc {marker!r} в шаге встречается {len(hits)} раз, а ждался один"
    start, end = hits[0]
    body = code[start + len(f"<<'{marker}'") : end]
    # Снимаем хвост строки открывающего маркера (перенаправления и pipe): тело — это то,
    # что читает интерпретатор, а не то, что дописано к команде в shell.
    return body.split("\n", 1)[1] if "\n" in body else body


def _exit_after(code: str, phrase: str) -> str:
    """Первый `exit N` после строки, назвавшей отказ: код возврата — часть правила."""
    lines = code.splitlines()
    hits = [n for n, line in enumerate(lines) if phrase in line]
    assert len(hits) == 1, f"отказ {phrase!r} встречается в шаге {len(hits)} раз, а ждался один"
    for line in lines[hits[0] + 1 : hits[0] + 5]:
        if line.strip().startswith("exit "):
            return line.strip()
    raise AssertionError(f"у отказа {phrase!r} нет шага `exit` в пределах четырёх строк")


def _rehearsal_step_code(marker: str) -> str:
    """Код шага репетиции без комментариев: запрет в комментарии — объяснение, а не вызов."""
    hits = [
        str(step.get("run", ""))
        for step in _rehearsal_steps()
        if marker in str(step.get("name", ""))
    ]
    assert len(hits) == 1, f"в job`е репетиции шагов с именем, содержащим {marker!r}: {len(hits)}"
    return "\n".join(line for line in hits[0].splitlines() if not line.lstrip().startswith("#"))


def test_reper_bazy_chitaetsya_sql_a_prezhnii_set_ne_zovyot_alembic_current() -> None:
    """Порядок отката при «схема впереди кода»: SQL-счёт репера, `migrate` не запускается.

    Основание — решение заказчика от 2026-12-12 (ask `5f8879d2-9549-4469-92ed-557da0be8f05`,
    выбор `no_migrate_sql_reper`, `ADR-040` поправка 5). Прежняя редакция шага требовала, чтобы
    «ревизия базы» совпала с головой ревизий прежнего образа, и это требование физически
    недостижимо на паре `d9540cd` (сборка `82bcc13`) ↔ `499cdc9` (`0008`): у прежнего образа в
    цепи нет ревизии, на которой стоит база, и `alembic current` такого образа отказывает текстом
    «Can't locate revision identified by '0008'» (замеры: красный прогон `48508964498`, зелёный
    прогон `48516533561` с отказом ровно этого шага, протокол
    `docs/acceptance/t-704-window-2026-12-10-deploy-build-stamp.md`). Состояние названо в
    `ADR-051` п. 12; зелёного исхода у прежней редакции не было ни разу.

    Принятое отношение держат три вещи: репер базы читается **двумя** счётами (SQL по
    `alembic_version` и `alembic current` образа нынешнего набора, которые обязаны сойтись),
    `migrate` прежнего набора при откате не запускается вовсе, а отношение наборов ревизий —
    направление (`поправка 4`), а не равенство. Понижение репера базы при этом красное и ведёт в
    `docs/runbook/restore-db.md`, а не в окно обновления: направление остаётся проверяемым,
    а не снятым.
    """
    mark = WINDOW.ROLLBACK_REPER_DECISION_MARK
    assert "5f8879d2-9549-4469-92ed-557da0be8f05" in mark, (
        "отметка решения о порядке отката обязана называть ask заказчика: без него решение "
        "выглядит выбором агента"
    )
    assert "no_migrate_sql_reper" in mark, (
        "отметка решения обязана называть выбор заказчика: без выбора непонятно, какой из "
        "перечисленных вариантов принят"
    )
    assert (SCRIPTS / "update_window.py").read_text(encoding="utf-8").count(
        "ROLLBACK_REPER_DECISION_MARK"
    ) >= 3, (
        "отметка решения обязана жить в политике одним значением и читаться планом окна, "
        "`--rollback-plan` и этим контрактом: перечень мест не должен разъезжаться"
    )

    code_current = _rehearsal_step_code("нынешний набор:")
    code_rollback = _rehearsal_step_code("прежний набор:")

    # Шаг набора отката не имеет права трогать ни схему, ни состояние базы.
    for banned in ("alembic current", "run --rm migrate", "downgrade"):
        assert banned not in code_rollback, (
            f"шаг набора отката зовёт {banned!r}: у прежнего образа нет в цепи ревизии, на которой "
            "стоит база, и отказ `alembic` выдаётся за расхождение набора, а не за названное "
            "состояние «схема впереди кода» (`ADR-051` п. 12)"
        )

    # Репер базы читает та же ORM-проба, что читает схему: отдельного читателя нет,
    # SQL-обращение к `alembic_version` ровно одно на шаг. Строги здесь — внутри heredoc:
    # без ожидания ровно одной строки пустой репер неотличим от прочитанного значения.
    for name, code, probe in (
        ("нынешнего набора", code_current, "$work/orm-before.raw"),
        ("набора отката", code_rollback, "$work/orm-after.raw"),
    ):
        assert code.count("ORMREAD") == 2, (
            f"heredoc ORM-пробы шага {name} не открыт и не закрыт одним блоком "
            f"(маркеров: {code.count('ORMREAD')})"
        )
        block = _heredoc_block(code, "ORMREAD")
        assert block.count("select version_num from alembic_version") == 1, (
            f"шаг {name} читает `alembic_version` не одним SQL-обращением: второй читатель "
            "или второй запрос дали бы два разных положения базы без расхождения"
        )
        assert 'text("select version_num from alembic_version order by 1")' in block, (
            "SQL обязан быть параметром `text()` с закреплённым порядком: голый "
            "`connection.execute(str)` отвергается SQLAlchemy, а порядок без `order by` "
            "непереставляем только по случайности"
        )
        assert "sqlalchemy_url(settings.db_url.get_secret_value())" in block, (
            "DSN обязан собираться общим слоем `packages.common.db.sqlalchemy_url` из "
            "`get_secret_value()` (`ADR-006`, `migrations/env.py`): объект SecretStr вместо "
            "значения дал бы нерабочий DSN, а не замер репера, и то же значение нельзя достать "
            "штатным способом из другого места heredoc"
        )
        assert "rows = connection.execute(" in block, (
            "ORM-проба не берёт строки репера в переменную: проверка единственности тогда "
            "не о чём"
        )
        assert "if len(rows) != 1:" in block, (
            "единственность репера внутри пробы не проверяется: пустая таблица или две "
            "головы выглядели бы штатным прогоном"
        )
        assert 'f"FAIL: SQL-репер базы обязан быть ровно одним: строк {len(rows)}"' in block, (
            "пустой или многоголовый репер не назван словом: у пустого перечня «репера нет» "
            "неотлично от «репер не прочитан»"
        )
        assert 'print(f"репер базы: {rows[0]}")' in block, (
            "проба не печатает репер названной строкой: из вывода heredoc нельзя взять "
            "значение, и shell вынужден был бы заводить второго читателя"
        )
        assert f'| tee "{probe}"' in code, (
            f"вывод ORM-пробы шага {name} не сохранён в файл: репер тогда не извлечь, "
            "а лог прогона не является носителем значения"
        )
        assert block.lstrip().startswith("import sys"), (
            f"тело ORM-пробы шага {name} начинается не с программы: here-document обязан "
            "открываться сразу после читателя (`python - <<'ORMREAD'`), иначе here-document "
            "становится перенаправлением stdin другой команды, а читатель читает пусто"
        )
        assert "print(rows[0])" not in block, (
            "репер печатается голым значением без метки: extraction из вывода смешал бы его "
            "с остальными строками пробы"
        )

    # Два счёта сверяются между собой: расходится — шаг читал не одно и то же.
    assert "rev-current-alembic.txt" in code_current, "счёт `alembic current` не сохранён"
    assert "ответил пусто" in code_current, "пустой ответ `alembic current` не назван отказом"
    assert "не называет SQL-репер" in code_current, (
        "расхождение двух счётов репера не названо словом: молчаливое чтение разных положений "
        "выглядит зелёным"
    )

    # Relation «ревизия базы = голова прежнего образа» не вернулась, а сравнение до/после —
    # обоими SQL-счётами, названными словами.
    assert 'same_text "$work/rev-after.txt" "$work/heads-rollback.txt"' not in code_rollback, (
        "в шаг вернулось равенство репера базы и головы ревизий прежнего образа: оно недостижимо "
        "на паре «схема впереди кода», и job краснеет без дефекта (замер `48508964498`)"
    )
    for name, code, probe, srctxt, uniq in (
        (
            "\u043d\u044b\u043d\u0435\u0448\u043d\u0435\u0433\u043e \u043d\u0430\u0431\u043e\u0440\u0430",
            code_current,
            "$work/orm-before.raw",
            "$work/reper-before.txt",
            "$work/reper-before.unique.txt",
        ),
        (
            "\u043d\u0430\u0431\u043e\u0440\u0430 \u043e\u0442\u043a\u0430\u0442\u0430",
            code_rollback,
            "$work/orm-after.raw",
            "$work/reper-after.txt",
            "$work/reper-after.unique.txt",
        ),
    ):
        assert f"sed -n 's/^репер базы: //p' \"{probe}\" | tr -d ' \\r'" in code, (
            f"шаг {name} не берёт репер из вывода ORM-пробы: мол, «значение есть в логе» — "
            "это не счёт, а пересказ"
        )
        assert f'sort -u "{srctxt}" > "{uniq}"' in code, (
            f"шаг {name} не сводит репер к множеству токенов: единственность проверялась бы "
            "по сырым строкам вывода"
        )
        assert f'[ "$(grep -c . "{uniq}" || true)" -ne 1 ]' in code, (
            f"единственность репера в шаге {name} не проверяется после извлечения: две строки "
            "`alembic_version` выглядели бы одним репером"
        )
        # Накопитель нечитаемых таблиц обязан существовать и пополняться: находка волн `X` и
        # `G` матрицы — снятая строка инициализации и переименование накопителя оставляли CI
        # зелёным, а проба теряла отказы чтения только на площадке.
        assert "unreadable: list[str] = []" in code, (
            f"шаг {name} не заводит накопитель нечитаемых таблиц: проба обязана перечислить "
            "отношения, которые она не прочитала, а не молчать о них"
        )
        assert "unreadable.append(" in code, (
            f"шаг {name} не складывает отказ чтения в накопитель: нечитаемая таблица "
            "выглядела бы прочитанной"
        )
    # Here-document обязан доставляться читателю, а не `tee`. Находка живого прогона CI
    # (`48950977999`): строка вида `python - | tee файл <<'ORMREAD'` отдаёт here-document
    # команде `tee` (это перенаправление stdin именно у неё), а `python -` получает пустой
    # stdin и не исполняет ничего: проба чтения схемы исчезала молча, а краснел только
    # guard единственности репера — то есть снятая проба выглядела как дефект замера.
    for name, code, compose_env, probe in (
        (
            "\u043d\u044b\u043d\u0435\u0448\u043d\u0435\u0433\u043e \u043d\u0430\u0431\u043e\u0440\u0430",
            code_current,
            '"$work/current.env"',
            "$work/orm-before.raw",
        ),
        (
            "\u043d\u0430\u0431\u043e\u0440\u0430 \u043e\u0442\u043a\u0430\u0442\u0430",
            code_rollback,
            '"$work/rollback.env"',
            "$work/orm-after.raw",
        ),
    ):
        reader = f"compose {compose_env} exec -T web python - <<" + "'" + "ORMREAD" + "'"
        assert reader in code, (
            f"шаг {name} не читает схему here-document'ом, привязанным к `python -`: "
            "здесь here-document уходит команде `tee`, а интерпретатор получает пустой stdin "
            "и проба не исполняется вовсе (живой замер `48950977999`)"
        )
        assert f'| tee "{probe}"' in code, (
            f"шаг {name} не сохраняет вывод пробы в {probe}: репер извлекался бы "
            "из пересказа лога, а не из снятого вывода"
        )
        broken = f'| tee "{probe}" <<' + "'" + "ORMREAD" + "'"
        assert broken not in code, (
            f"шаг {name} вернулся к сломанной привязке here-document к `tee`: проба схемы "
            "не запускается, а пустой счёт репера неотличим от отсутствующей миграции"
        )
    assert (
        'same_text "$work/reper-before.unique.txt" "$work/reper-after.unique.txt"' in code_rollback
    ), (
        "репер базы до переключения и после не сверяется: переезд репера под откатом выглядел бы "
        "зелёным"
    )
    assert 'if [ "$heads_count" -eq 0 ]; then' in code_rollback, (
        "пустой ответ `alembic heads` не отделён от прочитанного набора: цикл сравнения по "
        "пустому перечню голов не выполнился бы ни разу и напечатал бы зелёную строку"
    )
    assert (
        "if ! grep -oE " + "'" + "[0-9]{4}" + "'" + ' "$work/rev-current-alembic.txt" | sort -u |'
        in code_current
    ), (
        "сверка двух счётов репера не отрицательная (`! grep`): инверсия превращает расхождение "
        "в зелёную строку, а совпадение — в отказ"
    )
    assert 'grep -xF "$reper_before"' in code_current, (
        "второй счёт сверяется не точным совпадением строки: подстрока `000` прошла бы как "
        "полный токен"
    )
    # Снятый `|| true` у счётчика — не косметика: при `set -o pipefail` конвейер с пустым
    # входом обрывает шаг до строки отказа, и «замер не состоялся» выглядит сбоем CI
    # (находки волны `B`: обе строки проходили прежними проверками как подстроки).
    for statement in (
        "heads_count=$(grep -oE "
        + "'"
        + "[0-9]{4}"
        + "'"
        + ' "$work/heads-rollback.txt" | sort -u | grep -c . || true)',
        'if [ "$(grep -cE "^${head}_" "$work/revisions-head.lines" || true)" -eq 0 ]; then',
        'if [ "$(grep -cE "^${reper}_" "$work/revisions-head.lines" || true)" -eq 0 ]; then',
    ):
        assert statement in code_rollback, (
            "счёт сводится к строке без `|| true`: при пустом входе конвейер отказывает под "
            f"`set -o pipefail`, и шаг обрывается до отказа-слова: нет строки {statement!r}"
        )

    # Оба чтения набора — своей строкой (находки волны `X`): снятый вызов `alembic heads` или
    # `alembic current` оставлял guard'ы на месте, а прежняя проверка искала только подстроку.
    assert (
        'compose "$work/rollback.env" exec -T web alembic heads > "$work/heads-raw.txt"'
        in code_rollback
    ), (
        "набор ревизий прежнего образа читается не этой строкой: без него направление сверять "
        "нечем, а снятое чтение неотлично от пустого guard'а"
    )
    assert (
        'compose "$work/current.env" exec -T web alembic current > "$work/rev-current-alembic.raw"'
        in code_current
    ), (
        "второй счёт репера (вывод `alembic current` нынешнего образа) не читается этой "
        "строкой: сверка двух счётов стала бы односторонней"
    )

    for phrase, expected in (
        ("голова ревизий прежнего образа не прочитана", "exit 4"),
        ("репер базы после переключения обязан быть ровно одним", "exit 4"),
        ("не известен дереву ревизий головы ветки", "exit 3"),
        ("не в цепи ревизий головы ветки", "exit 3"),
        ("($head > $reper)", "exit 3"),
        ("требовал бы понижения репера", "exit 3"),
    ):
        assert _exit_after(code_rollback, phrase) == expected, (
            f"отказ {phrase!r} имеет код не {expected}: коды возврата шага — замкнутый набор "
            "`ADR-040` (`3` — набор ревизий, `4` — предпосылка не измерена), и подмена кода "
            "превращает отказ предпосылки в расхождение набора"
        )
    for echo in (
        'echo "основание порядка отката: ask 5f8879d2-9549-4469-92ed-557da0be8f05, выбор '
        "no_migrate_sql_reper (ADR-040 поправка 5): migrate нынешнего набора не запускается, "
        'репер читается SQL-ом по alembic_version, а сверка — направление набора ревизий"',
        'echo "репер базы до переключения: $reper_before (счёт SQL; alembic current образа '
        'называет тот же токен)"',
    ):
        assert echo in code_current, f"строка доклада шага нынешнего набора изменена: {echo[:60]!r}"
    for echo in (
        'echo "основание порядка отката: ask 5f8879d2-9549-4469-92ed-557da0be8f05, выбор '
        'no_migrate_sql_reper (ADR-040 поправка 5)"',
        'echo "направление набора ревизий сверено: голова прежнего образа не впереди репера базы '
        '$reper"',
    ):
        assert echo in code_rollback, f"строка доклада шага набора отката изменена: {echo[:60]!r}"
    assert (
        "оба счёта — SQL по alembic_version" in code_rollback
    ), "сравнение до/после не называет, какими именно счётами оно снято"
    assert (
        "alembic heads" in code_rollback
    ), "набор ревизий прежнего образа не читается: направление сверять нечем"

    # Направление: голова прежнего образа обязана лежать в цепи нынешней головы ветки и не быть
    # впереди репера базы. Обратное направление — красное, и его слово ведёт в ранбук восстановления.
    for statement in (
        'grep -cE "^${head}_" "$work/revisions-head.lines"',
        'grep -cE "^${reper}_" "$work/revisions-head.lines"',
        "$((10#$head)) -gt $((10#$reper))",
        "$((10#$head)) -lt $((10#$reper))",
        "grep -oE '[0-9]{4}' \"$work/heads-rollback.txt\" | sort -u | grep -c .",
    ):
        assert statement in code_rollback, f"снят сам замер направления: нет строки {statement!r}"
    for refusal in (
        "не в цепи ревизий головы ветки",
        "впереди репера базы",
        "требовал бы понижения репера",
        "восстановление из копии (docs/runbook/restore-db.md)",
        "не известен дереву ревизий головы ветки",
        "обязан быть ровно одним",
        "alembic heads ответил пусто",
        "направление набора ревизий сверять нечем",
    ):
        assert refusal in code_rollback, f"отказ направления {refusal!r} из шага пропал"
    assert 'if [ ! -s "$work/revisions-head.lines" ]' in code_rollback, (
        "файл набора ревизий головы ветки не guard'ится: сравнение направления шло бы по пустому "
        "файлу и легальный набор выглядел бы чужим"
    )
    assert "схема впереди кода" in code_rollback, (
        "названное состояние «схема впереди кода» не напечатано строкой доклада: читатель "
        "зелёного прогона не узнает, почему равенства репера и головы прежнего образа нет"
    )
    assert (
        "migrate прежнего набора при откате не запускается" in code_rollback
    ), "принятый порядок не напечатан строкой доклада: отсутствие `migrate` выглядит случайностью"
    assert (
        mark in code_current
    ), "шаг нынешнего набора не называет основание порядка отката (решение заказчика и выбор)"
    assert mark in code_rollback, (
        "шаг набора отката не называет основание порядка отката: принятый порядок выглядит "
        "выбором агента"
    )

    assert (
        "tr -d " + "'" + "\\r" + "'" + ' < "$work/heads-raw.txt" > "$work/heads-rollback.txt"'
        in code_rollback
    ), (
        "из вывода `alembic heads` не снят CR: токен с `\\r` не совпадёт ни с одной строкой "
        "набора ревизий, и направление отказажет без дефекта"
    )
    for name, code, catline in (
        ("нынешнего набора", code_current, 'reper_before=$(cat "$work/reper-before.unique.txt")'),
        ("набора отката", code_rollback, 'reper=$(cat "$work/reper-after.unique.txt")'),
    ):
        assert catline in code, (
            f"шаг {name} не берёт единственный токен репера в переменную: дальше сравнение "
            "направления шло бы по пустому значению"
        )
    assert 'if [ ! -s "$work/rev-current-alembic.txt" ]; then' in code_current, (
        "пустой ответ `alembic current` не guard'ится отдельной ветвью: второй счёт молча "
        "отсутствовал бы, а сверка двух счётов выглядела бы односторонней"
    )
    assert (
        "for head in $(grep -oE '[0-9]{4}' \"$work/heads-rollback.txt\" | sort -u); do"
        in code_rollback
    ), (
        "множество голов прежнего образа не перечисляется общим токеном: цикл направления "
        "прошёл бы по пустому перечню и напечатал бы зелёную строку"
    )

    assert 'echo "набор голов прежнего образа прочитан: $heads_count"' in code_rollback, (
        "число прочитанных голов не напечатано: зелёный прогон не показывает, сколько голов "
        "прежнего образа участвовало в сверке направления"
    )


def test_plan_okna_i_tekst_politiki_nazyvayut_prinyatyy_poryadok_otsenki_repera(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Порядок отката живёт не только в shell шага: его называет план окна и текст политики.

    Матрица подмен среза (`ADR-093`, сноска о волне `U`) показала две дыры: подмена слова
    «не запускается» в тексте политики и подмена формулировки «направлением, а не равенством»
    оставляли CI зелёным — шаг репетиции продолжал отказывать, а человек, читающий
    `--plan`/`--rollback-plan`, получал противоположное отношение. План окна — тот же
    носитель отношения, что и шаг: слово решено один раз и читается обоими входами.
    """
    tool = (SCRIPTS / "update_window.py").read_text(encoding="utf-8")
    for phrase in (
        "migrate прежнего набора при откате не запускается",
        "репер базы читается SQL-ом по таблице alembic_version",
        "направление (поправка 4), не равенство",
        "понижение репера базы",
        "направлением, а не равенством",
        "репер базы читается SQL-ом,",
    ):
        assert phrase in tool, (
            f"текст политики окна перестал называть отношение «{phrase}»: тот же порядок "
            "читают план окна, `--rollback-plan` и шаг репетиции, и расхождение слов — это "
            "расхождение правила, а не прозы"
        )

    capsys.readouterr()
    assert WINDOW.print_plan() == WINDOW.CODE_OK
    printed = capsys.readouterr().out
    for phrase in (
        "не запускается",
        "репер базы читается SQL-ом",
        "направлением, а не равенством",
        "поправка 5",
        WINDOW.ROLLBACK_REPER_DECISION_MARK,
    ):
        assert phrase in printed, (
            f"план окна не печатает «{phrase}»: принятое решение заказчика перестаёт быть "
            "видимым тому, кто открывает окно по `--plan`"
        )

    # Предложение плана окна читается целиком, а не словами-подстроками: находка волны `U` —
    # «понижение репера базы» стало «понижением схемы», и прежний пол по подстроке молчал,
    # потому что то же словосочетание стоит в других строках того же файла.
    assert "Без копии окно не начинается" in printed, (
        "план окна перестал печатать запрет окна без копии: откат по образам не восстанавливает "
        "схему, и это правило читается планом"
    )
    assert _run(tmp_path, "--rollback-plan") == WINDOW.CODE_OK
    flat = " ".join(capsys.readouterr().out.split())
    assert (
        "понижение репера базы — это восстановление из копии (`docs/runbook/restore-db.md`)" in flat
    ), (
        "`--rollback-plan` перестал печатать предложение о понижении репера базы целиком: "
        "принятый порядок читается этим планом, и снятое предложение — это снятое правило, "
        "а не потерянная проза"
    )


def test_repetsiya_otpochena_v_politike_ranbuke_i_ci_odnim_imenem() -> None:
    runbook = (ROOT / "docs" / "runbook" / "deploy.md").read_text(encoding="utf-8")
    assert WINDOW.REHEARSAL_CI_JOB in runbook, (
        "ранбук окна не называет job, исполняющий репетицию учебного отката версии: читатель "
        "раздела «чего ранбук не доказывает» не найдёт, где половина доказана"
    )
    assert "T-717" in runbook, "ранбук окна потерял неисполненную позицию разворота на площадке"
    tool = (SCRIPTS / "update_window.py").read_text(encoding="utf-8")
    assert f'REHEARSAL_CI_JOB: Final = "{WINDOW.REHEARSAL_CI_JOB}"' in tool, (
        "имя job'а репетиции обязано жить в политике одним значением: план окна, `--rollback-plan` "
        "и этот контракт берут его оттуда"
    )


# ─── цепочка ревизий клона: тот же разбор читает гейт готовности (`ADR-078`) ────────────────
#
# Строка `control_registry` хозяйского входа сверяет реестр контрольных значений клона с головой
# схемы, записанной последней копией. Голову цепочки ревизий в репозитории считают три места:
# `alembic` (job `миграции`, приёмки `T-009`), инструмент окна (этот раздел) и гейт готовности.
# Здесь держатся три вещи: разбор обязан совпасть с alembic на реальном клоне, он обязан
# отказаться отвечать на нелинейном наборе (а не выбрать голову по максимуму имени) и он не имеет
# права звать процессов, `alembic` или приложение — иначе хозяйский вход перестанет исполняться на
# хосте без зависимостей приложения (`ADR-033`).


def test_цепочка_ревизий_клона_совпадает_с_тем_что_видит_alembic() -> None:
    """Одно и то же положение прочитано двумя независимыми способами (`ADR-078`).

    Расхождение двух разборов не красит ничего: гейт докладывал бы одну голову, plan окна —
    другую, а `upgrade head` на площадке — третью. Проверка сверяет разбор инструмента с
    `ScriptDirectory` — носителя правила, который исполняется в job`е `миграции`.
    """
    script = ScriptDirectory.from_config(Config(str(ROOT / "alembic.ini")))
    alembic_heads = script.get_heads()
    walked = {revision.revision for revision in script.walk_revisions()}

    chain, unreadable = WINDOW.read_revision_chain(MIGRATIONS)
    assert not unreadable, unreadable
    assert chain.ok, chain.problems
    assert len(alembic_heads) == 1, f"у клона несколько голов: {alembic_heads}"
    assert (
        chain.head == alembic_heads[0]
    ), f"разбор инструмента даёт голову {chain.head!r}, alembic — {alembic_heads[0]!r}"
    assert set(chain.revisions) == walked, (
        f"набор ревизий расходится: инструмент — {sorted(chain.revisions)}, "
        f"alembic — {sorted(walked)}"
    )
    assert (
        chain.parents[chain.head or ""] == "0017"
    ), f"родитель головы прочитан неверно: {dict(chain.parents)}"
    # Голова истории с этого среза — `0018` (набор наблюдения `watchlist`, `§4.3`, п. 18 `§9.3`,
    # `T-208` срез `R1`, `ADR-132` п. 2), до него — `0017` (строка рубильника `§6.3` с колонкой уровня,
    # `T-304` срез `R2`, `ADR-127` п. 2), до него — `0016` (ряды подтверждения оператора,
    # закрывающие предупреждения карточки прогона, `T-506` срез `R5`, `ADR-114` п. 2),
    # до него — `0015` (ряд каталога инструментов и история карточки, `ADR-107` п. 2):
    # expectation пары родства правится в том же коммите, что и ревизия
    # (`ADR-022`).
    # Номер `0011` стоит хвостом цепи, а не вставлен между `0008` и `0012`: `0012` и `0013`
    # опубликованы и применены на площадке, а `ADR-040` поправка 4 требует, чтобы набор файлов
    # ревизий пина отката лежал внутри набора нынешнего пина — пересборка пройденных слотов его
    # меняет (`ADR-099` п. 2). Пары `0013 → 0012`, `0012 → 0008` и `0008 → 0007` ниже проверяются
    # по-прежнему: занятые слоты не переименовываются, и перестановка занятого слота красит
    # проверку по своей паре.
    assert (
        chain.parents["0015"] == "0014"
    ), "родитель слота `0015` прочитан неверно: развилка цепи осталась бы незамеченной"
    assert (
        chain.parents["0014"] == "0011"
    ), "родитель слота `0014` прочитан неверно: развилка цепи осталась бы незамеченной"
    assert (
        chain.parents["0013"] == "0012"
    ), "родитель слота `0013` прочитан неверно: развилка цепи осталась бы незамеченной"
    assert (
        chain.parents["0012"] == "0008"
    ), "родитель слота `0012` прочитан неверно: развилка цепи осталась бы незамеченной"
    assert (
        chain.parents["0008"] == "0007"
    ), "родитель слота `0008` прочитан неверно: развилка цепи осталась бы незамеченной"


def test_развилка_дубль_слота_осиротевший_родитель_и_пустота_отказывают_разными_словами() -> None:
    """Ни одно нелинейное положение не превращается в голову по максимуму имени (`ADR-022`).

    Проверка идёт на синтетических наборах: в клоте такой ошибки нет, и если разбор её не
    замечает, её принести может следующая же сессия, заведшая соседнюю ревизию. Пустой каталог —
    отдельный отказ: у пустого перечня «головы нет» неотлично от «голову не смотрели» (тот же
    приём, что у пустого перечня названных номеров в `ADR-071`).
    """

    def source(identifier: str, parent: str | None) -> str:
        quoted = f'"{parent}"' if parent else "None"
        return f'revision: str = "{identifier}"\ndown_revision: str | None = {quoted}\n'

    linear = [
        (f"000{i}_x.py", source(f"000{i}", None if i == 1 else f"000{i - 1}")) for i in range(1, 5)
    ]

    forked = WINDOW.revision_chain(
        [
            ("0001_x.py", source("0001", None)),
            ("0002_a.py", source("0002", "0001")),
            ("0002_b.py", source("0003", "0001")),
        ]
    )
    assert not forked.ok, "развилка разрешена в голову"
    assert forked.head is None, f"у развилки названа голова: {forked.head}"
    assert any("развилка" in problem for problem in forked.problems), forked.problems

    doubled = WINDOW.revision_chain(linear[:2] + [("0002_dup.py", source("0002", "0001"))])
    assert not doubled.ok, "повтор идентификатора принят как одна ревизия"
    assert any("уже объявлен" in problem for problem in doubled.problems), doubled.problems

    orphaned = WINDOW.revision_chain([("0009_x.py", source("0009", "0010"))])
    assert not orphaned.ok, "ссылка на отсутствующего родителя принята"
    assert any("родитель" in problem for problem in orphaned.problems), orphaned.problems

    empty = WINDOW.revision_chain([])
    assert not empty.ok, empty.problems
    assert empty.head is None, empty.head
    assert any("пуст" in problem for problem in empty.problems), empty.problems

    broken = WINDOW.revision_chain([("0009_x.py", "revision = \n")])
    assert not broken.ok, broken.problems
    assert any("не разбирается" in problem for problem in broken.problems), broken.problems

    unannotated = WINDOW.revision_chain([("0009_x.py", "x = 1\n")])
    assert not unannotated.ok, unannotated.problems
    assert any("revision" in problem for problem in unannotated.problems), unannotated.problems

    missing_dir = WINDOW.read_revision_chain(MIGRATIONS.parent / "no-such-versions")
    assert missing_dir[1], "нечитаемый каталог ревизий вернулся без отказа"
    assert any("не найден" in problem for problem in missing_dir[1]), missing_dir[1]


def test_разбор_цепочки_не_зовёт_ни_процессов_ни_alembic_ни_приложения() -> None:
    """Инструмент остаётся политикой: только stdlib, только чтение файлов клона (`ADR-033`, `ADR-040`).

    Хозяйский вход гейта импортирует этот модуль на машине без зависимостей приложения; импорт
    `alembic` или `subprocess` здесь означал бы, что строка `control_registry` краснеет отказом
    импорта, а не расхождением, и весь контроль превращается в бумагу (ровно та причина, по которой
    `ADR-033` заводит второй вход).
    """
    source = (SCRIPTS / "update_window.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert (
        "subprocess" not in imported
    ), "политика окна снова вызывает процессы: `ADR-040` передаёт сбор фактов вызывающему слою"
    assert (
        not {"alembic", "packages", "sqlalchemy"} & imported
    ), f"разбор цепочки зовёт зависимости приложения: {sorted(imported)}"
    forbidden_calls = {"exec", "eval", "compile", "__import__", "runpy"}
    called = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not forbidden_calls & called, (
        f"файлы ревизий исполняются вместо разбора: {sorted(forbidden_calls & called)}. "
        "Миграции клона не имеют права исполняться на хозяйской машине гейта"
    )


def test_идентификаторы_ревизий_не_вписаны_в_инструмент() -> None:
    """Ни одной головы в тексте инструмента (`ADR-078`).

    Голова `0008` закреплена контрактом схемы (`test_identity_schema.py`) и ранбуками; если то же
    число появится в политике, строка гейта докладывала бы про застывшую голову, пока клон уехал
    вперёд, — и расхождение стало бы невидимым ровно в тот момент, ради которого строка заведена.
    """
    source = (SCRIPTS / "update_window.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    docstring_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.FunctionDef | ast.ClassDef):
            body = list(node.body)
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                docstring_nodes.add(id(body[0].value))
    written = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstring_nodes
    ]
    hits = sorted({value for value in written if re.search(r"00\d{2}", value)})
    assert not hits, (
        f"в коде инструмента вписан идентификатор ревизии: {hits}. Комментарии и документы их "
        "не выдают: значение обязано приходить из разбора файлов клона"
    )
