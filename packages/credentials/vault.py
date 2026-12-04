"""Хранилище токенов брокера: в `credentials.token_cipher` — только шифртекст (TZ §8.4, `REQ-credentials-05`, `ADR-043`, `T-107` срез `R1`).

Модуль отвечает на один вопрос: как открытый токен перестаёт лежать в базе открытым значением и
остаётся токеном, которым процесс умеет воспользоваться. Примитивы — AES-256-GCM, DEK на запись,
самонесущий конверт `TBE1`, файл KEK с версиями — лежат в `packages/common/crypto.py`: туда их
поместил `ADR-014` п. 11, потому что первым потребителем оказалась `identity`. Здесь привязка к
предметной области: состав AAD из §8.4, форма открытого значения, маска из §4.2 и версия ключа, по
которой будущая перешивка выбирает строки.

Что закреплено этим модулем:

1. **AAD = `kind` + `credential_id` + `owner_id` — ровно состав §8.4.** `kind` берётся из закрытого
   перечня значений CHECK-ограничения `credentials.kind` (`invest_prod`, `invest_sandbox`): новое
   значение «по ходу дела» отклоняется до шифрования, потому что оно изменило бы привязку уже
   записанных строк. Шифртекст перестаёт быть переносимым: значение, вырезанное из одной строки и
   вставленное в другую (другому владельцу или в другой контур), даёт отказ аутентификации, а не
   «чужой токен, который работает». Дамп таблицы сам по себе остаётся бесполезным — это и есть то,
   чего требует §8.4.
2. **Версия ключа читается из самого значения.** Колонок рядом с `token_cipher` для этого не нужно
   (`ADR-014` п. 3), и `credentials.key_version` из §4.2 — копия заголовка для выборки строк при
   перешивке, а не источник истины: `read_key_version` берёт версию из конверта, поэтому расхождение
   колонки с заголовком — дефект данных, а не «две версии» (живая проверка — `ADR-043` п. 5).
3. **Форма открытого значения проверяется с обеих сторон.** При шифровании — чтобы не зашифровать
   пустоту, перевод строки или уже зашифрованное значение. При расшифровании — потому что значение,
   созданное вне приложения, не имеет права уйти в вызов брокера.
4. **Грамматика открытого значения намеренно слабая.** Форму токена (префикс, алфавит, срок, права)
   проверяет read-only вызов брокеру перед сохранением (`REQ-credentials-04`, `T-108`). Слой
   шифрования отсекает только то, что ломает перенос и маскирование, а нижнюю границу длины берёт
   ту же, что и шаблон маскирования §8.4: фильтр логов не накроет значение короче.
5. **Маска — из §4.2, и она не является подсказкой для перебора.** Пример контракта `t.XY…9f`:
   четыре знака начала, два знака конца. Для токена длиной 50+ знаков это шесть знаков значения —
   достаточно, чтобы различить две записи на странице, и мало, чтобы их угадать.
6. **Открытого значения нет ни в одном тексте отказа и ни в одном `repr`.** В исключениях имена
   колонок, версии и длины — тот же закон, что у `ADR-014` п. 8 (секрет) и `ADR-041` п. 6 (KEK).
   Модуль не импортирует логгер: запись, где токен стоит в полях, была бы нарушением §8.4, а не
   неаккуратностью.

Чего здесь сознательно нет (это границы среза, а не недоделка):

- **соседей у отношения нет**: `credentials` заведено ревизией Alembic `0008` срезом `T-108` `R1`
  (`ADR-051`), а `credential_accounts` и `token_expiry_reminders` из §4.2 — это следующий свободный
  слот `0009` и слот за ним — этим срезом не заводятся: их состав зависит от фактических ответов
  `GetAccounts` и `GetInfo` (ask `31b2273a…`, выбор `with_t108`). Границу формы на уровне схемы
  держит модель `Credential` — тем же примитивом, что и `ensure_token_ciphertext`, по образцу
  `TotpEnrollment` (`ADR-014` п. 6, `ADR-051` п. 6): у правила один владелец, и он уже здесь;
- **обхода записей, бэкапа до операции, журнала операции и глагола `make rotate-keys` нет**:
  процедура `key-rotation` из `TZ` §12.6 остаётся отложенной позицией реестра `ADR-038` и снимается
  отдельным доказанным срезом. Здесь лежит примитив перешивки одного значения
  (`packages/common.crypto.rekey_envelope`) и его доменная обёртка `rekey_token_cipher`: без них
  следующий срез начинался бы с криптографии, а не с обхода;
- **проверки токена вызовом брокера, срока в три месяца и напоминаний о сроке** — `T-108`
  (`REQ-credentials-01…04`); маршрутов и страниц этого среза нет;
- **чтения файла KEK**: путь задаёт `Settings.kek_file`, документ разбирает `load_key_ring`, права
  сторожит гейт по `ADR-041`. Слой принимает готовую `KeyRing`, как `packages/identity/totp_secret.py`:
  иначе конфигурация протекла бы в чистую криптографию, которую `ADR-013` п. 11 держит независимой.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final
from uuid import UUID

from packages.common.crypto import (
    ENVELOPE_MAGIC,
    CryptoError,
    EnvelopeError,
    KeyRing,
    RekeyOutcome,
    RekeyVerdict,
    build_aad,
    describe_envelope,
    ensure_envelope,
    open_envelope,
    rekey_envelope,
    seal_envelope,
)

# ─── состав AAD (§8.4) и имена колонок (§4.2) ──────────────────────────────────────────────────

#: `kind` — он же значение CHECK-ограничения `credentials.kind` (`docs/tz/04-data-model.md` §4.2),
#: он же часть AAD (§8.4). Перечень замкнут: новое значение меняет привязку существующих строк,
#: поэтому его нельзя вводить «по ходу дела». Равенство списку контракта держит
#: `tests/contract/test_credentials_vault_contract.py`.
AAD_KIND_INVEST_PROD: Final = "invest_prod"
AAD_KIND_INVEST_SANDBOX: Final = "invest_sandbox"
CREDENTIAL_KINDS: Final[frozenset[str]] = frozenset({AAD_KIND_INVEST_PROD, AAD_KIND_INVEST_SANDBOX})

#: Диагностические имена колонок в текстах отказа — те же имена, что называет §4.2. Открытое
#: значение имеет право лежать только в `token_cipher` и только шифртекстом; `mask` и `key_version`
#: открыты по смыслу и секрета не содержат.
CIPHERTEXT_COLUMN: Final = "credentials.token_cipher"
KEY_VERSION_COLUMN: Final = "credentials.key_version"
MASK_COLUMN: Final = "credentials.mask"

# ─── форма открытого значения ──────────────────────────────────────────────────────────────────

#: Нижняя граница длины — те же 16 знаков, что в шаблоне §8.4 (`t.[A-Za-z0-9.-]{16,}`), которым
#: фильтр логов маскирует токены: значение короче фильтр не накроет, значит хранить его нельзя.
#: Префикс `t.` не требуется намеренно — форму токена проверяет брокер вызовом (`T-108`).
TOKEN_MIN_CHARS: Final = 16
#: Верхняя граница — запас по формату значения, с которым работают заголовки: заведомо более длинная
#: строка не токен, а чужой формат, и шифровать его значит получить строку, которую брокер не примет.
TOKEN_MAX_CHARS: Final = 512

# ─── маска (§4.2: `mask text not null, -- напр. "t.XY…9f"`) ───────────────────────────────────

MASK_SEPARATOR: Final = "…"
MASK_HEAD_CHARS: Final = 4
MASK_TAIL_CHARS: Final = 2
#: Значение короче этого числа знаков маскируется без подсказок: «маска», показывающая весь секрет,
#: хуже отсутствующей. Для токенов длины §8.4 ветка недостижима — она держит границу, а не ожидание.
MASK_MIN_TOKEN_CHARS: Final = MASK_HEAD_CHARS + MASK_TAIL_CHARS + 1

# ─── отказы: явные и различимые ────────────────────────────────────────────────────────────────


class TokenVaultError(CryptoError):
    """Отказ хранилища токенов. Общий предок с криптографическими отказами: слои ловят одно имя."""


class TokenShapeError(TokenVaultError):
    """Открытое значение не пригодно к хранению: пустое, с пробелом, вне границ длины, не текст."""


class UnknownCredentialKindError(TokenVaultError):
    """`kind` вне перечня §4.2: состав AAD обязан оставаться закрытым (`ADR-043` п. 1)."""


# ─── открытое значение ─────────────────────────────────────────────────────────────────────────


def _check_token_shape(token: str) -> str:
    """Проверить форму открытого токена и вернуть значение как есть.

    Отсекается то, что ломает перенос и маскирование: пустое значение; пробельные и управляющие
    знаки (значение, уходящее в заголовок HTTP или в строку лога); длина вне границ §8.4; значение,
    которое уже является конвертом этого формата. Последнее — отдельная проверка: шифрование поверх
    шифртекста дало бы в колонке «шифртекст шифртекста», то есть нечитаемые данные вместо отказа.
    """
    if not token:
        raise TokenShapeError(f"пустое значение: в {CIPHERTEXT_COLUMN} шифровать нечего")
    if len(token) > TOKEN_MAX_CHARS:
        raise TokenShapeError(
            f"длина открытого токена {len(token)} знаков больше предела {TOKEN_MAX_CHARS}: "
            f"в {CIPHERTEXT_COLUMN} уходит значение брокера, а не произвольный текст"
        )
    if len(token) < TOKEN_MIN_CHARS:
        raise TokenShapeError(
            f"длина открытого токена {len(token)} знаков меньше границы {TOKEN_MIN_CHARS}: "
            "шаблон маскирования логов §8.4 `t.[A-Za-z0-9.-]{16,}` такое значение не накроет"
        )
    for index, char in enumerate(token):
        if char.isspace() or not " " < char < "~":
            raise TokenShapeError(
                f"знак {index} открытого токена — пробельный или управляющий: значение не пройдёт "
                f"перенос в заголовке и не будет целиком замаскировано в логе ({CIPHERTEXT_COLUMN})"
            )
    magic = ENVELOPE_MAGIC.decode("ascii")
    if token.startswith(magic):
        raise TokenShapeError(
            f"открытое значение начинается с метки конверта {magic!r}: двойное шифрование "
            f"превратило бы {CIPHERTEXT_COLUMN} в нечитаемое значение"
        )
    return token


def _decode_token(raw: bytes) -> str:
    """Байты расшифрованного значения → текст токена, с проверкой формы.

    Отдельная функция, потому что проверка нужна на обеих ветках чтения: и когда значение отдаётся
    вызывающему слою, и когда оно только что расшифровано ради перешивки маски.
    """
    try:
        token = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TokenShapeError(
            f"в {CIPHERTEXT_COLUMN} расшифровались байты, не являющиеся текстом UTF-8: значение "
            "создано вне приложения"
        ) from exc
    return _check_token_shape(token)


def token_mask(token: str) -> str:
    """Маска открытого токена для `credentials.mask` (пример §4.2 — `t.XY…9f`).

    Четыре знака начала и два знака конца: для токена длиной 50+ знаков это шесть знаков значения,
    которых хватает, чтобы различить две записи, и недостаточно для перебора. Значение короче
    `MASK_MIN_TOKEN_CHARS` знаков маскируется целиком.
    """
    if len(token) < MASK_MIN_TOKEN_CHARS:
        return MASK_SEPARATOR
    return f"{token[:MASK_HEAD_CHARS]}{MASK_SEPARATOR}{token[-MASK_TAIL_CHARS:]}"


def credential_aad(*, credential_id: UUID, owner_id: UUID, kind: str) -> bytes:
    """Канонический AAD шифртекста токена: `kind` + `credential_id` + `owner_id` (§8.4).

    AAD не является секретом и нигде не хранится: он выводится из той же строки, которую читают.
    Смысл в том, что без этой тройки расшифровка не получается — перенести шифртекст между записями,
    владельцами и контурами (`invest_prod` / `invest_sandbox`) нельзя.
    """
    if kind not in CREDENTIAL_KINDS:
        raise UnknownCredentialKindError(
            f"kind {kind!r} вне перечня §4.2 ({', '.join(sorted(CREDENTIAL_KINDS))}): состав AAD "
            "замкнут, новое значение изменило бы привязку уже записанных строк"
        )
    return build_aad(kind=kind, record_id=credential_id, owner_id=owner_id)


# ─── что уходит в базу ─────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class SealedToken:
    """Набор значений строки `credentials`: шифртекст, версия ключа и маска (§4.2).

    Открытого токена в наборе нет ни в каком виде — ни полем, ни в `repr`. Сам шифртекст в `repr`
    свёрнут до длины: он не является секретом (§8.4 требует не хранить открытый токен), но печатать
    его в журнале значит выложить содержимое таблицы в публичный лог прогонов (`ADR-019`).
    """

    token_cipher: bytes
    #: Версия активного KEK, которой обёрнут DEK этой записи: копия заголовка конверта для выборки
    #: строк при перешивке (`credentials.key_version`, §4.2).
    key_version: int
    #: Значение `credentials.mask` (§4.2) — подсказка интерфейсу, не подсказка перебору.
    mask: str
    kind: str

    def __repr__(self) -> str:
        return (
            f"SealedToken(kind={self.kind!r}, key_version={self.key_version}, "
            f"mask={self.mask!r}, token_cipher=<{len(self.token_cipher)} байт>)"
        )


@dataclass(frozen=True)
class RekeyedToken:
    """Итог перешивки одного значения на активный KEK (`ADR-043` п. 4).

    `mask` заполнена только когда значение действительно перешивалось: без чтения открытого значения
    маску пересчитать нельзя, и `None` здесь честный ответ «маску не трогали», а не забытое поле.
    Открытого значения в наборе нет: наружу выходит только маска.
    """

    verdict: RekeyVerdict
    token_cipher: bytes
    key_version: int
    previous_key_version: int
    mask: str | None

    def __repr__(self) -> str:
        return (
            f"RekeyedToken(verdict={self.verdict!r}, key_version={self.key_version}"
            f"<-v{self.previous_key_version}, token_cipher=<{len(self.token_cipher)} байт>, "
            f"mask={self.mask!r})"
        )


def seal_token(
    token: str,
    *,
    credential_id: UUID,
    owner_id: UUID,
    kind: str,
    ring: KeyRing,
) -> SealedToken:
    """Зашифровать токен в набор значений для строки `credentials` (§4.2 и §8.4).

    Один вызов даёт три колонки, которые требует §4.2: `token_cipher`, `key_version`, `mask`. DEK
    при этом новый и живёт только внутри операции, обёрнут он в активный KEK связки, поэтому строка
    объясняет сама себя и переживает смену активного ключа (`ADR-014` п. 3).
    """
    plain = _check_token_shape(token)
    aad = credential_aad(credential_id=credential_id, owner_id=owner_id, kind=kind)
    envelope = seal_envelope(plain.encode("utf-8"), aad=aad, ring=ring)
    return SealedToken(
        token_cipher=envelope,
        key_version=describe_envelope(envelope).key_version,
        mask=token_mask(plain),
        kind=kind,
    )


def open_token(
    token_cipher: bytes,
    *,
    credential_id: UUID,
    owner_id: UUID,
    kind: str,
    ring: KeyRing,
) -> str:
    """Расшифровать `token_cipher` в открытый токен для обращения к брокеру.

    Отказывает, если значение не является конвертом, если версия ключа неизвестна площадке, если
    значение изменено, если AAD собран по другой записи, другому владельцу или другому контуру, и
    если внутри расшифровались не текст либо значение вне формы §8.4. Ни на одной ветке отказа
    открытое значение не попадает в текст исключения.
    """
    aad = credential_aad(credential_id=credential_id, owner_id=owner_id, kind=kind)
    try:
        raw = open_envelope(token_cipher, aad=aad, ring=ring)
    except EnvelopeError as exc:
        # К колонке обращаются из слоя подключения токена: в тексте обязан быть назван объект, но
        # не его содержимое (§8.4 «красное правило», `ADR-014` п. 8).
        raise EnvelopeError(f"{CIPHERTEXT_COLUMN}: {exc}") from exc
    return _decode_token(raw)


def read_key_version(token_cipher: bytes) -> int:
    """Вернуть версию KEK из заголовка шифртекста, не прикасаясь к ключам.

    Это то, чем будущий обход выбирает строки старой версии, и чем сверяется копия
    `credentials.key_version` (§4.2). Источник истины — заголовок конверта: колонка обязана следовать
    за ним, а не наоборот (`ADR-043` п. 2).
    """
    return describe_envelope(token_cipher).key_version


def ensure_token_ciphertext(value: bytes) -> bytes:
    """Проверить, что в `token_cipher` лежит конверт, а не открытый токен, и вернуть значение.

    Guard границы формы по образцу `TotpEnrollment._только_шифртекст` (`ADR-014` п. 6): открытое
    значение отклоняется до записи. Отношение `credentials` заведено ревизией `0008` (`ADR-051`), и
    `Credential._только_конверт` вызывает **тот же** примитив —
    `packages.common.crypto.ensure_envelope`, — поэтому здесь не второе правило, а точечный вход для
    тех, кто пишет значение мимо ORM (живые прогоны, будущий обход перешивки): своё правило в домене
    и своё в модели разъехались бы.
    """
    return ensure_envelope(value, column=CIPHERTEXT_COLUMN)


def rekey_token_cipher(
    token_cipher: bytes,
    *,
    credential_id: UUID,
    owner_id: UUID,
    kind: str,
    ring: KeyRing,
) -> RekeyedToken:
    """Перешить одно значение на активный KEK; уже активное остаётся байт в байт.

    Примитив — `rekey_envelope` из `packages/common/crypto.py`: там и разбор версии, и отказы.
    Идемпотентность не вежливость, а требование §8.4 к операции ротации: повторный прогон не плодит
    новые DEK и nonce и не меняет строку, а прерванная операция не оставляет строку в
    полуизменённом состоянии.

    Открытое значение читается только на ветке перешивки — и проверяется той же проверкой формы, что
    и на записи: значение, созданное вне приложения, не будет записано повторно как «успешно
    перешитое». Обхода таблицы, бэкапа до операции и журнала операции здесь нет: процедура
    `key-rotation` остаётся отложенной позицией реестра `ADR-038` и доказывается отдельным срезом.
    """
    aad = credential_aad(credential_id=credential_id, owner_id=owner_id, kind=kind)
    outcome: RekeyOutcome = rekey_envelope(token_cipher, aad=aad, ring=ring)
    mask: str | None = None
    if outcome.plaintext is not None:
        mask = token_mask(_decode_token(outcome.plaintext))
    return RekeyedToken(
        verdict=outcome.verdict,
        token_cipher=outcome.envelope,
        key_version=outcome.key_version,
        previous_key_version=outcome.previous_key_version,
        mask=mask,
    )
