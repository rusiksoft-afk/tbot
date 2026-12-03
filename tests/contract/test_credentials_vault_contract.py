"""Контракт хранилища токенов брокера: имена из ТЗ, закрытый перечень `kind`, направление импортов,
одно число для маскирования и честная граница среза (`TZ` §8.4, §4.2, `REQ-credentials-05`,
`AC-credentials-05` (2), `ADR-043`, `T-107` срез `R1`).

Файл не проверяет криптографию — она проверена в `tests/unit/test_credentials_vault.py` и
`tests/unit/test_envelope_crypto.py`. Здесь проверяется то, что разъезжается тихо:

* имена таблицы и колонок, которые называет §4.2, — если слой назовёт колонку по-своему, модель и
  ревизия поедут за слоем, а контракт останется формально выполненным;
* перечень значений `kind`: он входит и в CHECK-ограничение, и в состав AAD, поэтому новое значение
  меняет привязку существующих строк;
* одно число для маскирования: нижняя граница длины токена в слое и порог шаблона фильтра логов
  обязаны быть одним числом, иначе фильтр «накрывает» не всё, что слой считает токеном;
* открытое значение не подставляется в тексты отказов (правилу держит разбор исходника);
* направление импортов и отсутствие у слоя доступа к базе и логгеру;
* то, что этим срезом NOT заведено:relation `credentials`, глагол `make rotate-keys` и обход записей.
  Отсрочка процедуры `key-rotation` из `TZ` §12.6 живёт в реестре `ADR-038` и снимается отдельным
  доказанным срезом — этот срез её не «половинит».
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Final

from packages.common import crypto
from packages.common import logging as common_logging
from packages.common.logging import BROKER_TOKEN_RE
from packages.credentials import vault
from tests.paths import ROOT, load_script

DEV_CLI: Final = ROOT / "scripts" / "dev.py"
TZ_DATA: Final = ROOT / "docs" / "tz" / "04-data-model.md"
TZ_SECURITY: Final = ROOT / "docs" / "tz" / "08-security-auth-2fa.md"
ADR_038: Final = ROOT / "docs" / "adr" / "ADR-038-runbook-registry-and-deferred-procedures.md"
VAULT_PATH: Final = ROOT / "packages" / "credentials" / "vault.py"

#: Имена, которыми в слое называются открытое значение. Подстановка их в текст отказа — прямая
#: утечка (§8.4 «красное правило»): длина и версия — метаданные, само значение — нет.
PLAINTEXT_BINDINGS: Final[frozenset[str]] = frozenset(
    {"token", "plain", "plaintext", "canary", "secret"}
)


def _text(path: Path) -> str:
    assert path.is_file(), f"нет файла {path.relative_to(ROOT)}"
    return path.read_text(encoding="utf-8")


def _credentials_block() -> str:
    """Текст отношения `credentials` из кода ТЗ §4.2 (до следующего отношения)."""
    text = _text(TZ_DATA)
    start = text.index("credentials(id uuid pk")
    end = text.index("credential_accounts(", start)
    return text[start:end]


# ─── 1. имена из контракта ─────────────────────────────────────────────────────────────────────


def test_колонки_слоя_названы_как_в_TZ_4_2() -> None:
    """`token_cipher`, `key_version` и `mask` из §4.2 — те же имена, что называет слой.

    Имя колонки живёт в трёх местах: ТЗ, слой (`CIPHERTEXT_COLUMN` и соседи) и будущая модель с
    ревизией. Пока нет ни модели, ни ревизии, разъезд виден только здесь.
    """
    block = _credentials_block()
    for column in (vault.CIPHERTEXT_COLUMN, vault.KEY_VERSION_COLUMN, vault.MASK_COLUMN):
        table, _, name = column.partition(".")
        assert table == "credentials", f"колонка {column} вне отношения §4.2"
        assert re.search(rf"\b{re.escape(name)}\b", block), (
            f"колонки `{name}` нет в тексте `credentials` из ТЗ §4.2: слой называет колонку, "
            "которой контракт не обещает"
        )
    assert "token_cipher bytea not null" in block, (
        "§4.2 больше не требует `token_cipher bytea not null`: если контракт изменился, "
        "проверку нужно править вместе с ним, а не молча"
    )
    assert vault.CIPHERTEXT_COLUMN == "credentials.token_cipher"


def test_перечень_kind_совпадает_с_CHECK_ограничением_ТЗ() -> None:
    """`kind` входит и в ограничение схемы, и в состав AAD: перечни обязаны быть одним набором.

    Новое значение `kind` не просто «расширяет список» — оно меняет AAD, то есть привязку уже
    записанных строк. Поэтому перечень закрыт и здесь, и в слое (`ADR-043` п. 1).
    """
    block = _credentials_block()
    declared = re.search(r"kind in \(([^)]*)\)", block)
    assert declared is not None, "в §4.2 нет перечня значений `kind` у отношения `credentials`"
    kinds = frozenset(value.strip().strip("'\"") for value in declared.group(1).split(","))
    assert kinds == vault.CREDENTIAL_KINDS, (
        f"перечень `kind` разъехался: ТЗ §4.2 — {sorted(kinds)}, "
        f"слой — {sorted(vault.CREDENTIAL_KINDS)}"
    )
    assert vault.AAD_KIND_INVEST_PROD in kinds
    assert vault.AAD_KIND_INVEST_SANDBOX in kinds


def test_раздел_8_4_называет_тот_же_состав_AAD_и_те_же_колонки() -> None:
    """§8.4 называет `credential_id` + `owner_id` + `kind` и колонки токенов: слой их держит.

    Проверка по тексту раздела, а не по памяти агента: `ADR-014` уже оформлял случай, когда
    «как в ТЗ» оказывалось «как казалось».
    """
    section = _text(TZ_SECURITY)
    start = section.index("## 8.4")
    body = section[start : section.index("## 8.5", start)]
    for part in (
        "credential_id",
        "owner_id",
        "kind",
        "credentials.token_cipher",
        "totp_enrollments.secret_enc",
        "make rotate-keys",
    ):
        assert part in body, f"§8.4 больше не называет `{part}`: основание проверки изменилось"
    assert "key_version" in body, "§8.4 больше не требует `key_version` для ротации"


# ─── 2. одно число для маскирования ────────────────────────────────────────────────────────────


def test_граница_длины_токена_и_шаблон_фильтра_логов_одно_число() -> None:
    """`TOKEN_MIN_CHARS`, шаблон `BROKER_TOKEN_RE` и литерал §8.4 — одно и то же число.

    Разные числа дают дыру: слой считает токеном значение длиной 16 знаков, а фильтр логов накрывает
    только 20 — и открытый токен уезжает в запись журнала. Именно поэтому «одно число, три места»
    держится контрактом, а не комментарием.
    """
    section = _text(TZ_SECURITY)
    literal = re.search(r"t\.\[A-Za-z0-9\.\-\]\{(\d+),\}", section)
    assert literal is not None, "в §8.4 нет шаблона маскирования `t.[A-Za-z0-9.-]{16,}`"
    from_contract = int(literal.group(1))
    from_regex = re.search(r"\{(\d+),\}", BROKER_TOKEN_RE.pattern)
    assert from_regex is not None, f"в шаблоне {BROKER_TOKEN_RE.pattern!r} нет нижней границы длины"
    assert from_contract == vault.TOKEN_MIN_CHARS == int(from_regex.group(1)), (
        f"число разъехалось: §8.4 — {from_contract}, слой — {vault.TOKEN_MIN_CHARS}, "
        f"фильтр логов — {from_regex.group(1)}"
    )


def test_фильтр_логов_знает_имена_полей_токена() -> None:
    """Составные имена полей (`broker_token`, `sandbox_token`, `access_token`) — в перечне масок.

    Точное совпадение с `token` их не накрывает, а §8.4 требует маскировать поля `token`,
    `authorization` и `secret*` — под составные имена нужно добавлять явно.
    """
    source = _text(ROOT / "packages" / "common" / "logging.py")
    for name in ("broker_token", "sandbox_token", "access_token"):
        assert f'"{name}"' in source, f"имени поля `{name}` нет в перечне маскируемых имён"
    assert (
        "BROKER_TOKEN_RE.sub" in source
    ), "шаблон токена объявлен, но не применён в `mask_text`: фильтр не действует"


# ─── 3. исходник слоя: никаких утечек и чужих зависимостей ────────────────────────────────────


def _tree() -> ast.Module:
    return ast.parse(VAULT_PATH.read_text(encoding="utf-8"))


def _imported_modules() -> set[str]:
    found: set[str] = set()
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_слой_импортирует_только_stdlib_и_криптографию_общего_слоя() -> None:
    """`credentials` не тянет ORM, конфигурацию и логгер: слой остаётся чистым и переиспользуемым.

    Тот же довод, что у `ADR-013` п. 11 и `ADR-014` п. 11: шифрование без базы и без настроек можно
    прогнать офлайн и в бэктесте. Появись здесь `sqlalchemy` или `Settings` — и проверка «шифртекст
    принадлежит строке» утратит смысл, потому что строку будет подставлять конфигурация.
    """
    allowed_prefixes = ("packages.common.crypto",)
    stdlib = {"dataclasses", "typing", "uuid", "__future__"}
    offenders = [
        name
        for name in _imported_modules()
        if not (name.startswith(allowed_prefixes) or name in stdlib)
    ]
    assert not offenders, f"слой токенов импортирует лишнее: {sorted(offenders)}"


def test_слой_не_пишет_в_лог_и_не_печатает() -> None:
    """Ни `structlog`, ни `logging`, ни `print` в слое: записи с токеном в полях быть не может."""
    modules = _imported_modules()
    assert all(
        not name.startswith(("logging", "structlog")) for name in modules
    ), f"в слой токенов пришёл логгер: {sorted(name for name in modules if name.startswith(('logging', 'structlog')))}"
    calls = {
        node.func.id
        for node in ast.walk(_tree())
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert "print" not in calls, "в слое токенов появился print: открытое значение уедет в stdout"


def test_открытое_значение_не_подставляется_в_тексты_отказов() -> None:
    """В `raise` нельзя форматировать переменную с открытым значением (§8.4, `ADR-043` п. 6).

    Разрешено то, что является метаданным: длина (`len(token)`), имя колонки, версия ключа. Запрещено
    то, что воспроизводит секрет: `{token}`, `str(token)`, `repr(token)`. Именно так секреты
    уезжают в логи обычно — не злым умыслом, а строкой «не принял токен {token}».
    """
    offenders: list[str] = []
    for node in ast.walk(_tree()):
        if not isinstance(node, ast.Raise) or node.exc is None:
            continue
        for sub in ast.walk(node.exc):
            if (
                isinstance(sub, ast.FormattedValue)
                and isinstance(sub.value, ast.Name)
                and sub.value.id in PLAINTEXT_BINDINGS
            ):
                offenders.append(f"{node.lineno}:{{{sub.value.id}}}")
            if (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Name)
                and sub.func.id in {"str", "repr", "mask_secret_value"}
                and any(
                    isinstance(arg, ast.Name) and arg.id in PLAINTEXT_BINDINGS for arg in sub.args
                )
            ):
                offenders.append(f"{node.lineno}: {sub.func.id}(...)")
    assert not offenders, f"открытое значение в тексте отказа: {offenders}"


def test_перечень_исходов_перешивки_замкнут_двумя_вердиктами() -> None:
    """`RekeyVerdict` — ровно `already_active` и `rekeyed`: пятого исхода нет и не будет.

    «Не получилось» обязано быть исключением: вердикт-отказ позволил бы будущему обходу записей
    промолчать о непонятной строке и доложить об успехе.
    """
    tree = ast.parse(_text(ROOT / "packages" / "common" / "crypto.py"))
    aliases = [
        node
        for node in tree.body
        if isinstance(node, ast.TypeAlias) and getattr(node.name, "id", "") == "RekeyVerdict"
    ]
    assert len(aliases) == 1, "алиас `RekeyVerdict` исчез из модуля криптографии или продублирован"
    args = [
        item.value
        for item in ast.walk(aliases[0].value)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    ]
    assert sorted(args) == sorted(
        {crypto.REKEY_ALREADY_ACTIVE, crypto.REKEY_REKEYED}
    ), f"перечень исходов разъехался: {sorted(args)}"


def test_примитив_перешивки_лежит_в_общем_слое_а_домен_в_слое_токенов() -> None:
    """`rekey_envelope` — в `common.crypto`, `rekey_token_cipher` — в `credentials.vault`.

    Иначе у перешивки появилось бы две реализации: одна для привязок TOTP, другая для токенов.
    `ADR-014` п. 11 уже объяснял, почему примитив живёт один раз.
    """
    crypto_source = _text(ROOT / "packages" / "common" / "crypto.py")
    assert "def rekey_envelope(" in crypto_source, "примитив перешивки исчез из общего слоя"
    assert "def rekey_token_cipher(" in _text(VAULT_PATH), "доменной обёртки перешивки нет"
    assert hasattr(common_logging, "BROKER_TOKEN_RE"), "шаблона токена в фильтре логов нет"


# ─── 4. честная граница среза: что не заведено ─────────────────────────────────────────────────


def test_обход_записей_и_make_rotate_keys_этим_срезом_не_заведены() -> None:
    """Процедура `key-rotation` остаётся отложенной позицией реестра `ADR-038`.

    Половинчатая ротация опаснее её отсутствия: скрипт без бэкапа до операции и без журнала меняет
    зашифрованные значения учётных данных. Глагол `make rotate-keys` в реестре `scripts/dev.py`
    появился бы раньше доказательств, а `tests/contract/test_runbook_procedures.py` держит его как
    исключение отсрочки. Снимается эта позиция отдельным срезом — вместе с разделом ранбука,
    глаголом и доказательствами.
    """
    assert not (ROOT / "scripts" / "rotate_keys.py").exists(), (
        "появился `scripts/rotate_keys.py`, а отсрочка процедуры `key-rotation` ещё не снята: "
        "полпроцедуры без бэкапа и журнала — это не подготовка, а риск"
    )
    verbs = set(load_script("dev").COMMANDS)
    assert "rotate-keys" not in verbs, (
        "глагол `make rotate-keys` в реестре `scripts/dev.py` раньше доказательств процедуры: "
        "снимать отсрочку нужно одним срезом с разделом ранбука и прогонами"
    )
    registry = _text(ADR_038)
    assert (
        "`key-rotation`" in registry
    ), "реестр `ADR-038` перестал называть процедуру `key-rotation`"
    assert DEV_CLI.is_file()


def test_отношения_credentials_и_ревизии_0008_этим_срезом_не_заводятся() -> None:
    """Таблицы токенов в схеме нет: слот Alembic `0008` и гейт `heads == ["0007"]` не тронуты.

    Это граница среза, зафиксированная заказчиком (`AGENTS.md`, `docs/HANDOFF.md §4`): форма
    хранения DEK и момент появления отношения — отдельное решение. Проверка нужна, чтобы «почти
    готовое» хранилище не выглядело half-made: слой есть, таблицы нет, и это названо.
    """
    migrations = sorted((ROOT / "migrations" / "versions").glob("0*.py"))
    names = [path.name for path in migrations]
    assert not any(name.startswith("0008") for name in names), (
        f"появилась ревизия 0008 ({names}): слот не занимался, а гейт `heads` и `ADR-022` "
        "обязаны меняться вместе с решением заказчика"
    )
    assert not any(
        "credentials" in path.read_text(encoding="utf-8").lower() for path in migrations
    ), "в ревизиях схемы заговорили об отношении `credentials` до решения заказчика по §4"
