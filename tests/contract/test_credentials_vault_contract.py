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
* форма отношения `credentials` — побайтовая сверка с текстом §4.2 (состав, порядок, типы,
  допустимость NULL, оба закрытых домена, ссылка на `users` и отказ от индексов), занятый слот
  Alembic `0008` и переведённый на голову `0008` гейт истории (`ADR-051`, `T-108` срез `R1`);
* одна точка `seal`/`open` шифрования токена: закрытые множества потребителей примитива конвертов и
  доменной обёртки (`ADR-014` п. 11, `ADR-051` п. 6);
* то, что этим срезом NOT заведено: `credential_accounts` и `token_expiry_reminders` (§4.2, слоты
  `0009` и `0010` зарезервированы), глагол `make rotate-keys` и обход записей. Отсрочка процедуры
  `key-rotation` из `TZ` §12.6 живёт в реестре `ADR-038` и снимается отдельным доказанным срезом —
  этот срез её не «половинит».
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Final, cast
from uuid import UUID

import sqlalchemy as sa

from packages.common import crypto
from packages.common import logging as common_logging
from packages.common.logging import BROKER_TOKEN_RE
from packages.credentials import vault
from packages.storage import models as storage_models
from packages.storage.base import APPEND_ONLY_TABLES, Base
from tests.paths import ROOT, load_script

# Примечание: `storage_models` нужен побочным эффектом импорта — без моделей таблицы на `Base` не
# зарегистрированы, а сверка формы отношения с §4.2 читает именно метаданные (`ADR-051`). Тот же
# приём, что в контракте резервного контура (`tests/contract/test_backup_artifacts.py`), только без
# `importlib`: здесь модуль ещё и используется как источник класса отношения.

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


def test_отношение_credentials_заведено_слотом_0008_а_следующие_слоты_свободны() -> None:
    """Отношение и ревизия заведены: слот `0008` занят, голова одна, слотов `0009`/`0010` нет.

    Голова истории с 2026-12-13 — `0012` (лента событий `strategy_events`, `T-402` срез `R6b`,
    `ADR-095` п. 2): гейт голов правится в том же коммите, что и ревизия, поэтому проза этой
    пробы называет голову `0012`, а **слот** `0008` остаётся занятым за `credentials` — это два
    разных утверждения, и оба держатся проверкой.

    Прежняя проба этого файла утверждала обратное — «отношения и ревизии `0008` нет» — и была
    честной границей среза `T-107`. Срез `R1` задачи `T-108` эту границу снял решением заказчика
    (выбор `with_t108` от 2026-12-03, ask `31b2273a-95b4-4c0a-846e-713ec50a853a`, и пакет ответов от
    2026-12-04, ask `e87673db-e7a9-4e75-aa85-586b72cfa379`, позиция 9), поэтому направление проверки
    меняется на противоположное, а не ослабевает (`ADR-051`).

    Что остаётся запрещённым после проверки:

    * слоты `0009` и `0010` (§4.2: `credential_accounts` и `token_expiry_reminders`) — следующие
      отношения, этот срез их не заводит;
    * голова истории одна: две развилки означали бы, что `alembic upgrade head` на площадке применит
      одну ревизию, а гейт пропустит оба варианта (`ADR-022`).
    """
    Credential = storage_models.Credential

    assert (
        Credential.__tablename__ == "credentials"
    ), "модель отношения называется не `credentials`: имя отношения — часть контракта §4.2"

    assert "credentials" in Base.metadata.tables, (
        "отношения `credentials` в метаданных нет: ревизия `0008` заведена, а модели нет — модель и "
        "схема разошлись бы тихо, и живой шаг «поведение схемы» это бы не поймал"
    )

    migrations = sorted((ROOT / "migrations" / "versions").glob("0*.py"))
    names = [path.name for path in migrations]
    revisions_0008 = [path for path in migrations if path.name.startswith("0008")]
    assert len(revisions_0008) == 1, f"ревизия `0008` должна быть одна, получено: {names}"
    source = revisions_0008[0].read_text(encoding="utf-8")
    assert 'revision: str = "0008"' in source, f"файл {revisions_0008[0].name} не объявляет 0008"
    assert 'down_revision: str | Sequence[str] | None = "0007"' in source, (
        "ревизия `0008` не следует прямо за `0007`: цепь ревизий линейна (`ADR-022`), и родство "
        "проверяет контракт `tests/contract/test_identity_schema.py`"
    )
    assert 'op.create_table(\n        "credentials"' in source, (
        "ревизия `0008` не создаёт отношение `credentials` OPERATOROM `create_table`: по реестру "
        "операций `scripts/update_window.py` (`ADR-040`) расширяющая ревизия обязана быть "
        "распознана как расширяющая, иначе окно обновления откажет неверно"
    )
    assert not any(path.name.startswith(("0009", "0010")) for path in migrations), (
        f" занят следующий слот ({names}): `0009` и `0010` закреплены за `credential_accounts` и "
        "`token_expiry_reminders` (§4.2), эти отношения следующие срезы не заводят"
    )
    for future in ("credential_accounts", "token_expiry_reminders"):
        assert future not in Base.metadata.tables, (
            f"отношение `{future}` из §4.2 заведено раньше своего срез: список счетов даёт read-only "
            "вызов брокера (`REQ-credentials-01`), напоминания — срок токена (`REQ-credentials-03`)"
        )

    # Гейт голов правится в том же коммите, что и ревизия (`ADR-022`, `ADR-026` п. 6): отдельный
    # «починить гейт» коммит означал бы красный CI и соблазн ослабить проверку. Голова — `0018`
    # (ряды наблюдения `watchlist`, `T-208` срез `R1`, `ADR-132` п. 2), а родства `0017 → 0016`,
    # `0015 → 0014`, `0014 → 0011`, `0011 → 0013`, `0013 → 0012` и `0012 → 0008` сверяются
    # по-прежнему: занятые слоты не переименовываются, и перестановка занятого слота красит
    # проверку по своей паре.
    gate = _text(ROOT / "tests" / "contract" / "test_identity_schema.py")
    assert 'heads == ["0018"]' in gate, (
        "гейт истории ревизий не переведён на голову `0018`: ревизия строк наблюдения есть, "
        "а приёмка её не требует"
    )
    assert (
        'parents["0018"] == "0017"' in gate
    ), "гейт не сверяет пару родства `0018 → 0017`: ревизия наблюдения могла бы встать развилкой"
    assert (
        'parents["0017"] == "0016"' in gate
    ), "гейт не сверяет пару родства `0017 → 0016`: ревизия рубильника могла бы встать развилкой"
    assert (
        'parents["0011"] == "0013"' in gate
    ), "гейт не сверяет пару родства `0011 → 0013`: отступление номера от положения осталось бы незамеченным"
    assert (
        'parents["0008"] == "0007"' in gate
    ), "гейт не сверяет пару родства `0008 → 0007`: развилка цепи осталась бы незамеченной"
    assert (
        'parents["0012"] == "0008"' in gate
    ), "гейт не сверяет пару родства `0012 → 0008`: ревизия ленты могла бы встать развилкой"
    assert (
        'parents["0013"] == "0012"' in gate
    ), "гейт не сверяет пару родства `0013 → 0012`: ревизия партиций могла бы встать развилкой"


#: Отклонения от §4.2, которые оформлены и обоснованы (`ADR-051` п. 2–3): §4.2 помечает `not null`
#: только там, где смысл пустоты важен, а тут пустое значение ломает либо AAD, либо закрытый домен.
ALLOWED_NOT_NULL_DEVIATIONS: Final[dict[str, str]] = {
    "owner_id": (
        "§4.2 пишет `owner_id fk` без пометки; `owner_id` входит в состав AAD (§8.4), поэтому "
        "строка без владельца не может быть ни записана, ни прочитана (`ADR-051` п. 2)"
    ),
    "kind": (
        "`IN (…) над NULL` срабатывает как NULL: пустое значение прошло бы мимо закрытого домена "
        "молча (`ADR-051` п. 2)"
    ),
    "state": (
        "тот же довод, что у `kind`: закрытый домен §4.2 обязан отсекать и отсутствие значения "
        "(`ADR-051` п. 2)"
    ),
    "created_at": (
        "в §4.2 у `created_at` пометки нет, но во всех отношениях схемы это `not null` с "
        "`now()`: момент создания строки без значения не имеет смысла (`ADR-051` п. 3)"
    ),
}


def _strip_sql_comments(text: str) -> str:
    """Убрать построчные комментарии блока §4.2: подпись `-- напр. \"t.XY…9f\"` не колонка."""
    return "\n".join(line.split("--", 1)[0] for line in text.splitlines())


def _split_column_args(head: str) -> list[str]:
    """Разрезать описание отношения на аргументы по запятым нулевой вложенности.

    Обычный `split(",")` разрезал бы `check (kind in ('invest_prod','invest_sandbox'))` на две
    «колонки» — то есть проверка не заметила бы, что домен испарился.
    """
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    quote = ""
    for char in head:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
            continue
        if char in "'\"":
            quote = char
            current.append(char)
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    parts.append("".join(current))
    return [part.strip() for part in parts if part.strip()]


def test_форма_credentials_совпадает_с_тз_4_2_побайтово() -> None:
    """Состав, порядок, типы и допустимость NULL колонок `credentials` — из текста §4.2.

    Проверка идёт по тексту ТЗ, а не по памяти агента: `ADR-014` уже оформлял случай, когда «как в
    ТЗ» оказывалось «как казалось». Порядок колонок сверяется намеренно: §4.2 — это контракт
    заказчика, и переставленные колонки в публичном репозитории читаются как «схема другая, чем
    обещана».

    Отклонения по `not null` — закрытым перечнем с основанием на каждую (`ALLOWED_NOT_NULL_DEVIATIONS`):
    новое отклонение должно быть названом, а не тихим (`ADR-051` п. 2–3).
    """
    from sqlalchemy import Boolean as SABoolean
    from sqlalchemy import Date as SADate
    from sqlalchemy import LargeBinary, Text

    Credential = storage_models.Credential

    block = _strip_sql_comments(_credentials_block())
    head = block[block.index("(") + 1 : block.rindex(")")]
    args = _split_column_args(head)
    tz_names: list[str] = []
    tz_spec: dict[str, str] = {}
    for arg in args:
        name = arg.split()[0]
        tz_names.append(name)
        tz_spec[name] = arg
    assert tz_names[:2] == [
        "id",
        "owner_id",
    ], f"§4.2 больше не начинается с `id, owner_id`: {tz_names}"

    table = cast("sa.Table", Credential.__table__)
    assert [column.name for column in table.columns] == tz_names, (
        f"колонки модели разошлись с §4.2 по составу или порядку: в модели "
        f"{[column.name for column in table.columns]}, в §4.2 {tz_names}"
    )

    silent = [
        column.name
        for column in table.columns
        if not column.nullable
        and "not null" not in tz_spec[column.name]
        and column.name not in ALLOWED_NOT_NULL_DEVIATIONS
        and not column.primary_key
    ]
    assert not silent, (
        f"колонки {silent} стали `not null` без пометки в §4.2 и без обоснования: отклонение "
        "обязано попасть в `ALLOWED_NOT_NULL_DEVIATIONS` с ссылкой на пункт `ADR-051`"
    )
    missing_null = [
        column.name
        for column in table.columns
        if column.nullable and "not null" in tz_spec[column.name]
    ]
    assert not missing_null, (
        f"колонки {missing_null} потеряли `not null`, который требует §4.2: пустое значение "
        "`token_cipher`/`key_version`/`mask` означает строку, которую нельзя ни прочитать, ни "
        "различить на странице"
    )

    # Типы, названные в §4.2 явно: `uuid`, `text`, `bytea`, `int`, `bool`, `date`.
    type_by_token: dict[str, type[object]] = {
        "text": Text,
        "bytea": LargeBinary,
    }
    for column in table.columns:
        spec = tz_spec[column.name]
        tokens = spec.split()
        token = tokens[1] if len(tokens) > 1 else ""
        if token in type_by_token:
            assert isinstance(
                column.type, type_by_token[token]
            ), f"{column.name}: §4.2 обещает `{token}`, в модели {type(column.type).__name__}"
        elif token == "int":
            assert (
                str(column.type.compile()).upper().startswith("INTEGER")
            ), f"{column.name}: §4.2 обещает `int`, в модели {column.type.compile()}"
        elif token == "bool":
            assert isinstance(
                column.type, SABoolean
            ), f"{column.name}: §4.2 обещает `bool`, в модели {type(column.type).__name__}"
        elif token == "date":
            assert isinstance(column.type, SADate), (
                f"{column.name}: §4.2 обещает `date null`, в модели {type(column.type).__name__}: "
                "подмена на момент означала бы, что подсказка о выдаче содержит часы и пояс"
            )
        elif token in ("uuid", "fk", ""):
            # `id uuid pk` — uuid; `owner_id fk` и колонки без типа (§4.2 требует время с поясом).
            continue
        else:
            raise AssertionError(f"{column.name}: §4.2 называет тип `{token}`, проба его не знает")
    for column in table.columns:
        if column.name in ("last_check_at", "created_at", "rotated_at"):
            assert getattr(
                column.type, "timezone", False
            ), f"{column.name}: время без пояса (TZ §4: время в схеме только с поясом)"
    assert tz_spec["issued_hint"].endswith(
        "null"
    ), "§4.2 больше не помечает `issued_hint date null`"

    # Ключи и ссылки.
    assert [column.name for column in table.primary_key.columns] == [
        "id"
    ], "первичный ключ `credentials` больше не `id` (§4.2 `id uuid pk`)"
    foreign_keys = list(table.foreign_keys)
    assert len(foreign_keys) == 1, (
        f"у `credentials` ровно одна ссылка (§4.2 `owner_id fk`), сейчас: "
        f"{[fk.target_fullname for fk in foreign_keys]}"
    )
    assert foreign_keys[0].target_fullname == "users.id", (
        "ссылка `credentials` ведёт не на `users.id` (§4.2 `owner_id fk`): без владельца шифртекст "
        "не собрать — `owner_id` входит в состав AAD (§8.4)"
    )
    ondelete = foreign_keys[0].ondelete
    assert ondelete == "RESTRICT", (
        f"`owner_id` уходит в `ondelete={ondelete!r}`, а §4 держит `RESTRICT`: удаление владельца "
        "не должно превращать чужой токен в «бесхозный» (`ADR-051` п. 2)"
    )

    # Ни индексов, ни уникальности в §4.2 нет — и в модели их быть не должно (`ADR-051` п. 4).
    assert not table.indexes, (
        f"у `credentials` появились индексы ({[index.name for index in table.indexes]}): §4.2 их "
        "не называет, а читательского пути в этом срезе нет"
    )
    uniques = [c for c in table.constraints if type(c).__name__ == "UniqueConstraint"]
    assert not uniques, (
        "у `credentials` появилась уникальность: правило «один действующий доступ на пару "
        "(владелец, контур)» — продуктовое решение следующих срезов `T-108` (`ADR-051` п. 4)"
    )


def test_домены_credentials_одни_в_тз_в_слое_и_в_модели() -> None:
    """`kind` и `state` — одно и то же замкнутое множество в ТЗ, в AAD-слое и в модели.

    У `kind` три носителя одного перечня: CHECK-ограничение (§4.2), состав AAD (§8.4) и перечень
    слоя. Разъезд означает либо отказ расшифровки на законной строке, либо значение, которое вошло в
    AAD без правки контракта (`ADR-043` п. 1). У `state` производителей двух значений ещё нет, и
    домен обязан быть шире множества писателей (`ADR-051` п. 4).
    """
    MODEL_KINDS = storage_models.CREDENTIAL_KINDS
    MODEL_STATES = storage_models.CREDENTIAL_STATES
    Credential = storage_models.Credential

    block = _strip_sql_comments(_credentials_block())
    declared_kind = re.search(r"kind in \(([^)]*)\)", block)
    declared_state = re.search(r"state in \(([^)]*)\)", block)
    assert declared_kind, "§4.2 потерял закрытый домен `kind` (`kind in (…)`)"
    assert declared_state, "§4.2 потерял закрытый домен `state` (`state in (…)`)"
    tz_kinds = frozenset(v.strip().strip("'\"") for v in declared_kind.group(1).split(","))
    tz_states = frozenset(v.strip().strip("'\"") for v in declared_state.group(1).split(","))
    assert tz_kinds == frozenset(vault.CREDENTIAL_KINDS) == frozenset(MODEL_KINDS), (
        f"перечень `kind` разъехался: ТЗ {sorted(tz_kinds)}, слой "
        f"{sorted(vault.CREDENTIAL_KINDS)}, модель {sorted(MODEL_KINDS)}"
    )
    assert tz_states == frozenset(
        MODEL_STATES
    ), f"перечень `state` разъехался: ТЗ {sorted(tz_states)}, модель {sorted(MODEL_STATES)}"
    # Домен шире производителей: `invalid` и `expiring` появляются в следующих срезах `T-108`, но
    # уже закреплены в DDL.
    assert {"invalid", "expiring"} <= tz_states, (
        "домен `state` сузился до уже написанных значений: следующий срез начал бы с правки схемы, "
        "а правка схемы в отрыве от §4.2 — это потерянное основание"
    )

    credential_table = cast("sa.Table", Credential.__table__)
    checks = {
        str(constraint.name): str(constraint.sqltext)
        for constraint in credential_table.constraints
        if isinstance(constraint, sa.CheckConstraint)
    }
    # Имена даёт табличная конвенция имён (`packages/storage/base.py`): модель задаёт домен коротким
    # именем `kind`/`state`, а в DDL и в текстах отказа живой базы оно развёрнуто в `ck_credentials_*`.
    assert set(checks) == {
        "ck_credentials_kind",
        "ck_credentials_state",
    }, f"у модели появились или пропали ограничения домена: {sorted(checks)}"
    for name, values in (
        ("ck_credentials_kind", MODEL_KINDS),
        ("ck_credentials_state", MODEL_STATES),
    ):
        written = checks[name]
        for value in values:
            assert (
                f"'{value}'" in written
            ), f"домен {name} в DDL не содержит значения {value}: {written}"
        if name == "ck_credentials_kind":
            assert "invest_prod" in written, (
                "контур `invest_prod` не назван в DDL так же, как в перечне AAD (§8.4): "
                f"шифртекст строки перестал бы читаться (`ADR-043` п. 1): {written}"
            )
            assert "invest_sandbox" in written, (
                "контур `invest_sandbox` не назван в DDL так же, как в перечне AAD (§8.4): "
                f"шифртекст строки перестал бы читаться (`ADR-043` п. 1): {written}"
            )


#: Значения `kind` вне замкнутой пары §4.2. Перечень закрытый и живёт в контракте: «ещё одно
#: значение контура» — это правка привязки уже записанных строк (состав AAD входит в заголовок
#: GCM), а не параметр (`ADR-043` п. 1). Сюда попадают и «почти правильные» написания: регистр,
#: пробелы, приставки — ровно то, что пропускает проверка «не пустая строка».
REJECTED_KINDS: Final[tuple[str, ...]] = (
    "invest_extra",
    "invest",
    "INVEST_PROD",
    "invest_prod ",
    " invest_sandbox",
    "invest_sandboxX",
    "",
)

_CREDENTIAL_PROBE_ID: Final = UUID("aaaaaaaa-0000-4000-8000-000000000000")
_OWNER_PROBE_ID: Final = UUID("bbbbbbbb-0000-4000-8000-000000000000")


def test_слой_отсекает_kind_вне_замкнутого_перечня_и_не_расширяет_проверку_на_месте() -> None:
    """Замкнутость `kind` держится поведением и формой проверки, а не только сверкой перечней.

    Замер чувствительности этого среза: подмена `P10` («приём `kind` шире перечня»,
    `kind not in CREDENTIAL_KINDS | {"invest_extra"}`) оставляла CI зелёным. Сверка перечней
    (§4.2 ↔ слой ↔ модель) такой подмены не видит: сами перечни остаются верными, аослабленным
    оказывается сравнение внутри функции. Отсечка держится двумя пробами сразу:

    * **поведение** — любое значение вне пары §4.2 отказывает `UnknownCredentialKindError` до
      шифрования: AAD такой строки не соберёшь, а шифртекст без AAD не читается (§8.4);
    * **форма** — сравнение обязано быть `kind not in CREDENTIAL_KINDS`: один операнд, без
      расширения на месте (`| {…}`, `union(…)`, составного сравнения). Именно этот класс подмен
      и прячется в «безобидном» уточнении условия.
    """
    shape_offenders: list[str] = []
    for node in ast.walk(_tree()):
        if not isinstance(node, ast.Compare):
            continue
        if not (isinstance(node.left, ast.Name) and node.left.id == "kind"):
            continue
        if len(node.ops) != 1 or len(node.comparators) != 1:
            shape_offenders.append(f"строка {node.lineno}: составное сравнение `{node.left.id}`")
            continue
        comparator = node.comparators[0]
        if not (isinstance(comparator, ast.Name) and comparator.id == "CREDENTIAL_KINDS"):
            shape_offenders.append(
                f"строка {node.lineno}: `kind` сверяется не с замкнутым перечнем модуля, "
                f"а с `{ast.unparse(comparator)}`"
            )
    assert not shape_offenders, (
        "замкнутость `kind` обеспечена расширением множества на месте: перечни ТЗ, слоя и модели "
        "остаются верными, а приём значения шире (§8.4, `ADR-043` п. 1): "
        + "; ".join(shape_offenders)
    )

    accepted: list[str] = []
    for kind in REJECTED_KINDS:
        try:
            vault.credential_aad(
                credential_id=_CREDENTIAL_PROBE_ID, owner_id=_OWNER_PROBE_ID, kind=kind
            )
        except vault.UnknownCredentialKindError:
            continue
        accepted.append(repr(kind))
    assert not accepted, (
        "слой принял `kind` вне замкнутой пары §4.2: AAD такой строки не читается, а значение "
        "уехало бы в `token_cipher` (§8.4, `ADR-043` п. 1): " + ", ".join(accepted)
    )

    # Законные значения обязан принимать и AAD-слой, и модель: иначе отказ на законном значении
    # выглядел бы тем же отказом домена, что и подмена.
    for kind in vault.CREDENTIAL_KINDS:
        vault.credential_aad(
            credential_id=_CREDENTIAL_PROBE_ID, owner_id=_OWNER_PROBE_ID, kind=kind
        )


def test_комментарий_отношения_в_ревизии_совпадает_с_комментарием_модели() -> None:
    """Описание отношения на площадке обязан читать тот же текст, что и код.

    Комментарий отношения уходит в `COMMENT ON TABLE` и остаётся единственным местом, где
    администратор, читающий базу без репозитория, видит правила отношения: в `token_cipher` лежит
    только конверт `TBE1`, открытого токена в колонке быть не может, отношение не append-only
    (`ADR-051` п. 4–6). Расхождение с комментарием модели означает, что живая база описывает старые
    правила, — и замер этого среза показал, что пока текст «просто похож», правка текста в ревизии
    CI не красит (подмена `P14`).

    Сверка полная, с нормализацией пробелов:половинчатая текста «для ясности» — это и есть drift, поэтому
    сравниваются строки целиком, а не наличие ключевых слов.
    """
    Credential = storage_models.Credential
    model_comment = cast("sa.Table", Credential.__table__).comment
    assert isinstance(model_comment, str), (
        "у модели `credentials` нет комментария отношения: оператору на площадке нечего читать, "
        "а правила §8.4 живут только в коде"
    )

    migrations = sorted((ROOT / "migrations" / "versions").glob("0008*.py"))
    assert len(migrations) == 1, f"ревизия `0008` должна быть одна: {[m.name for m in migrations]}"
    revision_comment = ""
    for node in ast.walk(ast.parse(_text(migrations[0]))):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "create_table":
            for keyword in node.keywords:
                if keyword.arg == "comment":
                    revision_comment = str(ast.literal_eval(keyword.value))
    assert revision_comment, "в ревизии `0008` нет комментария отношения"

    assert " ".join(revision_comment.split()) == " ".join(model_comment.split()), (
        "комментарий отношения в ревизии разошёлся с комментарием модели: живая база описывает "
        f"правила иначе, чем код:\nревизия: {revision_comment!r}\nмодель: {model_comment!r}"
    )
    for marker in ("TZ §4.2", "TBE1", "не append-only"):
        assert marker in revision_comment, (
            f"комментарий отношения не называет {marker!r}: правила §8.4 и решение о не-журнальности "
            "остаются невидимыми для читателя базы (`ADR-051`)"
        )


def test_credentials_не_append_only_и_это_названо() -> None:
    """`credentials` вне реестра append-only, а обоснование — `ADR-051`.

    Журналы схемы (`audit_log`, `web_audit_outbox`) приложению править нельзя; отношение доступа —
    можно: перешивка значения на активный KEK, итог read-only проверки и отзыв доступа правят
    строку на месте (`ADR-043` п. 4). Append-only здесь сделал бы невозможной будущую ротацию ключей,
    а `key-rotation` и так остаётся отложенной позицией реестра `ADR-038`.
    """
    assert "credentials" not in APPEND_ONLY_TABLES, (
        "`credentials` попало в `APPEND_ONLY_TABLES`: `UPDATE` на этом отношении необходим, и "
        "реестр означал бы, что перешивка значений невозможна"
    )
    adr = ROOT / "docs" / "adr" / "ADR-051-credentials-relation-and-storage-layer.md"
    text = _text(adr)
    for marker in ("APPEND_ONLY_TABLES", "0009", "ADR-043", "0008"):
        assert (
            marker in text
        ), f"`ADR-051` перестал называть {marker}: обоснование проверки потеряно"
    assert "не append-only" in text or "не является журналом" in text, (
        "в `ADR-051` не назван отказ от append-only: следующая сессия прочитает отсутствие "
        "`REVOKE` в `roles.sql` как недоделку"
    )


def test_шифрование_токена_имеет_одну_точку_seal_open_и_второго_пути_нет() -> None:
    """Точка шифрования/расшифрования токена одна: `packages/credentials/vault.py`.

    Второй путь — это место, где правило «в `token_cipher` лежит только конверт» действует не везде:
    своя сборка AAD, своя проверка длины, своя маска. Проверка держит закрытые множества
    потребителей примитива и доменной обёртки, поэтому новый потребитель появляется только явной
    правкой контракта (`ADR-051` п. 6).
    """
    primitive_calls = {
        "packages/common/crypto.py",  # определение примитива
        "packages/credentials/vault.py",  # доменная точка seal/open токена
        "packages/identity/totp_secret.py",  # привязка TOTP: тот же примитив, другой домен
    }
    found: set[str] = set()
    for source in _python_sources():
        relative = str(source.relative_to(ROOT).as_posix())
        tree = ast.parse(source.read_text(encoding="utf-8"))
        names = {
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        } | {
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        if names & {"seal_envelope", "open_envelope", "rekey_envelope"}:
            found.add(relative)
    assert found == primitive_calls, (
        f"появился второй потребитель примитива конвертов ({sorted(found - primitive_calls)}): "
        "у шифрования значения один владелец, иначе правило формы начнёт расходиться "
        "(`ADR-014` п. 11, `ADR-051` п. 6)"
    )

    token_calls: set[str] = set()
    for source in _python_sources():
        relative = str(source.relative_to(ROOT).as_posix())
        if relative == "packages/credentials/vault.py":
            continue
        tree = ast.parse(source.read_text(encoding="utf-8"))
        names = {
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        } | {
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        if names & {"seal_token", "open_token", "rekey_token_cipher", "credential_aad"}:
            token_calls.add(relative)
    allowed_token_consumers = {
        # Живая половина проверяет слой ровно теми же вызовами, что и бой.
        "tests/integration/test_token_vault_dump_db.py",
        "tests/unit/test_credentials_vault.py",
    }
    assert token_calls <= allowed_token_consumers, (
        f"доменную точку seal/open зовут не только слой, тесты и (позже) маршрут подключения "
        f"токена: {sorted(token_calls - allowed_token_consumers)} — правило формы имеет смысл, "
        "пока у него один вызывающий слой"
    )


def test_граница_формы_хранится_моделью_а_repr_не_печатает_шифртекст() -> None:
    """`Credential` отклоняет открытое значение и разъезд `key_version` и не печатает шифртекст.

    Два правила, которые нельзя ослабить «ради удобства»:

    * `token_cipher` проверяется тем же примитивом, что и домен (`ensure_envelope`), а не своей
      копией проверки: у правила один владелец (`ADR-014` п. 6, `ADR-043` п. 3);
    * `repr()` не печатет `token_cipher` (`AC-credentials-05` (2)): значения ORM попадают в
      исключения SQLAlchemy и в вывод отладки, а журнал прогонов публичного репозитория — это
      публикация (`ADR-019`).
    """
    tree = ast.parse(_text(ROOT / "packages" / "storage" / "models.py"))
    class_nodes = [
        node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Credential"
    ]
    assert len(class_nodes) == 1, "класс `Credential` исчез из модели отношения или продублирован"
    body = class_nodes[0]
    calls = {
        node.func.id
        for node in ast.walk(body)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    } | {
        node.func.attr
        for node in ast.walk(body)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert "ensure_envelope" in calls, (
        "модель перестала отсекать открытое значение примитивом общего слоя: своего правила о "
        "форме в домене и в модели быть не может (`ADR-043` п. 3)"
    )
    assert "describe_envelope" in calls, (
        "модель перестала сверять копию `key_version` с заголовком значения: обход перешивки "
        "выбирал бы строки по колонке, которая разошлась со значением (`ADR-043` п. 2)"
    )
    assert not calls & {"seal_envelope", "open_envelope", "seal_token", "open_token"}, (
        "в модели отношения появилась криптография: слой схемы не шифрует и не расшифровывает — "
        "он отсекает неверную форму (`ADR-051` п. 6)"
    )

    reprs = [
        node for node in body.body if isinstance(node, ast.FunctionDef) and node.name == "__repr__"
    ]
    assert (
        reprs
    ), "у `Credential` нет собственного `__repr__`: значение по умолчанию печатает колонки"
    repr_source = ast.unparse(reprs[0])
    assert (
        "token_cipher" in repr_source
    ), "`repr()` модели не называет колонку `token_cipher`: читатель не увидит, что она скрыта"
    assert "self.token_cipher" not in repr_source, (
        "`repr()` модели обращается к значению `token_cipher`: шифртекст поедет в исключения "
        "SQLAlchemy и в журнал прогонов публичного репозитория (`AC-credentials-05` (2), `ADR-019`)"
    )
    assert (
        "mask" in repr_source
    ), "`repr()` перестал называть маску и состояние: диагностика лишается законных полей (§4.2)"


def _python_sources() -> list[Path]:
    """Исходники приложения и пакетов без тестов и без `__pycache__`."""
    sources: list[Path] = []
    for directory in (ROOT / "packages", ROOT / "apps", ROOT / "scripts"):
        sources.extend(sorted(directory.rglob("*.py")))
    return [path for path in sources if "__pycache__" not in path.parts]
