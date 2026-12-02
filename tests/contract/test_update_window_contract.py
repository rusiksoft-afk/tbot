"""Контракт на инструмент окна обновления `scripts/update_window.py` (`T-704`, `TZ` §12.7).

Задача держит три вещи, которые раньше жили в памяти оператора: пару «прогон → коммит» для
дайджестов, набор отката из истории и правило совместимости миграций («миграции M-й версии не
должны ломать чтение предыдущей версии один релиз», расширяющие и сужающие — раздельно).
Проверяется и обратное: инструмент не имеет права ничего разворачивать (ни `docker`, ни `psql`)
и не имеет права «смягчать» классификацию ревизий.

Что проверяется:

1. правило пары подтверждается на реальной истории, и пин меняет только боевой env-файл;
2. набор отката читается из истории, грамматики дайджестов соблюдены, прикладные образы
   предыдущего пина отличаются от нынешних;
3. классификация операций замкнута: расширяющие, сужающие, данные, вне перечня; синтетические
   ревизии обязывают отказать в откате по digest, а не пропустить;
4. ни одна ревизия репозитория не содержит операции вне перечня и сужающей операции в `upgrade()`;
5. инструмент не исполняет разворачивание: дочерние процессы — только `git`;
6. порядок окна (`--plan`) называет обязательные элементы `TZ` §12.7 и границы допусков, и не
   изображает исполненным учебный откат;
7. каждый ранбук, на который ссылается код (`scripts/dev.py`, сам инструмент, `deploy/README.md`),
   существует: ссылка на несуществующий ранбук — это ровно тот дефект, который молча
   превращает процедуру в вымышленную;
8. коды возврата замкнуты `{0, 2, 3, 4}`, единица не возвращается (она занята находками
   `scripts/audit_verify.py`).
"""

from __future__ import annotations

import ast
import re
from typing import Final

import pytest

from tests.paths import ROOT, SCRIPTS, load_script

WINDOW = load_script("update_window")
DEV_CLI: Final = SCRIPTS / "dev.py"
README: Final = ROOT / "deploy" / "README.md"
MIGRATIONS: Final = ROOT / "migrations" / "versions"
RUNBOOK_REF: Final = re.compile(r"docs/runbook/([a-z0-9][a-z0-9-]*\.md)")


def _run(argv: list[str]) -> int:
    return int(WINDOW.main(argv))


# ─────────────────────────────── пара и набор отката ───────────────────────────────
def test_пара_прогон_коммит_подтверждается_на_реальной_истории() -> None:
    assert _run(["--check"]) == WINDOW.CODE_OK, (
        "правило пары «прогон → коммит» не подтверждено: на площадке описан набор образов, "
        "который нельзя соотнести с исходным кодом"
    )


def test_коммит_пина_меняет_только_боевой_env() -> None:
    pins = WINDOW.pin_commits()
    assert len(pins) >= 2, f"коммитов-пинов дайджестов в истории: {len(pins)}"
    pin_sha, subject = pins[0]
    assert WINDOW.changed_files(pin_sha) == [
        WINDOW.ENV_FILE
    ], f"пин {pin_sha[:7]} ({subject!r}) затронул не только {WINDOW.ENV_FILE}"
    assert WINDOW.PIN_SUBJECT_RE.search(
        subject
    ), f"заголовок пина {subject!r} не сообщает пару «сборка → прогон»"


def test_набор_отката_отличается_от_нынешнего_и_грамотен() -> None:
    pins = WINDOW.pin_commits()
    current = WINDOW.env_digests_at(pins[0][0])
    previous = WINDOW.env_digests_at(pins[1][0])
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


def test_несуществующая_точка_отката_отказывается_кодом_аргументов() -> None:
    assert _run(["--rollback-plan", "--to", "0000000000000000000000000000000000000000"]) == (
        WINDOW.CODE_ARGS
    )
    assert _run(["--check", "--to", "HEAD"]) == WINDOW.CODE_ARGS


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
        '    op.create_table("t", sa.Column("a", sa.Text()))\n' '    op.drop_column("users", "x")\n'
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


def test_downgrade_не_классифицируется_как_нарушение() -> None:
    """Обратный ход ревизии — отдельная процедура, правило `TZ` §12.7 смотрит на `upgrade()`."""
    source = _src('    pass\n\n\ndef downgrade() -> None:\n    op.drop_table("t")\n')
    classes = WINDOW.classify_upgrade(source)
    assert not classes, classes


# ─────────────────────────── границы инструмента и коды возврата ───────────────────
def test_инструмент_не_исполняет_разворачивание_и_не_ходит_в_базу() -> None:
    tree = ast.parse((SCRIPTS / "update_window.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in {"psql", "docker", "alembic"}:
            raise AssertionError(f"инструмент окна вызывает {name} — разворачивание не его дело")
        if name == "run":
            first = node.args[0].elts[0] if isinstance(node.args[0], ast.List) else None
            value = first.value if isinstance(first, ast.Constant) else None
            assert value == "git", (
                "дочерний процесс инструмента окна обязан быть `git`: план и предпосылки "
                "не имеют права ничего менять"
            )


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


def test_план_окна_называет_обязательные_элементы_и_границы(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert _run(["--plan"]) == WINDOW.CODE_OK
    out = capsys.readouterr().out
    required = (
        "alembic upgrade --sql",
        "Blue/green",
        "разрешения оператора",
        "deploy-check",
        "digest",
        "pre-deploy-копия",
    )
    for marker in required:
        assert marker in out, f"план окна не называет обязательный элемент `TZ` §12.7: {marker!r}"
    assert "T-704" in out, "план окна не называет учебный откат на стенде как неисполненный"
    assert "T-717" in out, "план окна не называет кросс-версионный откат как неисполненный"
    assert "не исполняются" in out, "план окна изображает откат исполненным"


def test_откат_по_предыдущему_пину_не_запрещён_схемой(capsys: pytest.CaptureFixture[str]) -> None:
    code = _run(["--rollback-plan"])
    out = capsys.readouterr().out
    assert code in {WINDOW.CODE_OK, WINDOW.CODE_INCOMPATIBLE}, out
    if code == WINDOW.CODE_OK:
        assert "ревизии расширяющие" in out or "схема совпадает" in out, out
    else:
        assert "restore-db" in out, "отказ обязан вести в процедуру восстановления базы"


# ─────────────────────────── ссылки на ранбуки существуют ───────────────────────────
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
    tool = (SCRIPTS / "update_window.py").read_text(encoding="utf-8")
    assert "docs/runbook/deploy.md" in tool, "инструмент не знает, где лежит процедура окна"
