"""Хранилище токенов брокера: `packages/credentials/vault.py` (TZ §8.4, `REQ-credentials-05`, `AC-credentials-05` (2), `ADR-043`, `T-107` срез `R1`).

Файл держит три набора проверок; каждая отвечает на свой вопрос, и подменять их друг другом
нельзя:

1. **Дешифрование и привязка.** Токен проходит цикл «открытое значение → шифртекст → открытое
   значение» и не теряет форму; шифртекст принадлежит конкретной записи, конкретному владельцу и
   конкретному контуру (`invest_prod` / `invest_sandbox`) — перенос значения даёт отказ, а не чужой
   токен. Тот же отказ — на изменённом байте и на значении, созданном вне приложения.
2. **Границы открытого значения.** Форма проверяется с обеих сторон: нельзя зашифровать пустоту,
   перевод строки, значение вне границ длины и уже зашифрованное значение; нельзя принять из
   колонки то, что расшифровалось в не-текст.
3. **Версия ключа и готовность к ротации.** `key_version` читается из самого значения; строка,
   зашифрованная прежней версией, читается после смены активного KEK; перешивка идемпотентна и
   берёт новый DEK. Это то, что делает возможной процедуру `key-rotation` — но сама процедура
   (`make rotate-keys`, обход записей, бэкап до операции, журнал) остаётся отложенной позицией
   реестра `ADR-038` и доказывается отдельным срезом.

Отдельный набор — отсутствие утечек: `repr` наборов, тексты всех отказов и маска. Открытое значение
не должно появиться ни в одном из них (§8.4 «красное правило»).

Маскирование в конвейере логов — здесь же, в `tests/unit/test_logging_masking.py`. Перенос
шифртекста через настоящий `bytea` и проверка «в дампе базы открытого токена нет» —
`tests/integration/test_token_vault_dump_db.py` (живой PostgreSQL, job `миграции`).
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from typing import Final
from uuid import UUID

import pytest

from packages.common.crypto import (
    AES_KEY_BYTES,
    ENVELOPE_MAGIC,
    DecryptionError,
    EnvelopeError,
    KeyRing,
    KeyRingError,
    build_aad,
    open_envelope,
    parse_key_ring_document,
    seal_envelope,
)
from packages.common.ids import uuid7
from packages.credentials.vault import (
    AAD_KIND_INVEST_PROD,
    AAD_KIND_INVEST_SANDBOX,
    CIPHERTEXT_COLUMN,
    CREDENTIAL_KINDS,
    MASK_HEAD_CHARS,
    MASK_MIN_TOKEN_CHARS,
    MASK_SEPARATOR,
    MASK_TAIL_CHARS,
    TOKEN_MAX_CHARS,
    TOKEN_MIN_CHARS,
    RekeyedToken,
    SealedToken,
    TokenShapeError,
    UnknownCredentialKindError,
    credential_aad,
    ensure_token_ciphertext,
    open_token,
    read_key_version,
    rekey_token_cipher,
    seal_token,
    token_mask,
)
from packages.identity.totp_secret import totp_secret_aad

# Тестовые значения ключей: файл ключей площадки в проверках не участвует (§8.4, ADR-004 — значения
# вносит только `deploy/vps/secrets-setup.sh`, а сюда они попадают только как байты из фикстуры).
_KEK_V1_BYTES: Final = bytes([0x41]) * AES_KEY_BYTES
_KEK_V2_BYTES: Final = bytes([0x52]) * AES_KEY_BYTES
_KEK_V3_BYTES: Final = bytes([0x63]) * AES_KEY_BYTES
_KEK_V1_B64: Final = base64.b64encode(_KEK_V1_BYTES).decode("ascii")
_KEK_V2_B64: Final = base64.b64encode(_KEK_V2_BYTES).decode("ascii")
_KEK_V3_B64: Final = base64.b64encode(_KEK_V3_BYTES).decode("ascii")

_CANARY_TOKEN: Final = "t.Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St"
_CANARY_TOKEN_OTHER: Final = "t.Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq"

_CREDENTIAL_ID: Final = UUID("11111111-1111-4111-8111-111111111111")
_OTHER_CREDENTIAL_ID: Final = UUID("22222222-2222-4222-8222-222222222222")
_OWNER_ID: Final = UUID("33333333-3333-4333-8333-333333333333")
_OTHER_OWNER_ID: Final = UUID("44444444-4444-4444-8444-444444444444")


def _document(*, active: int, keys: tuple[tuple[int, str], ...]) -> str:
    return json.dumps(
        {
            "format_version": 1,
            "active_version": active,
            "keys": [{"version": version, "key": key} for version, key in keys],
        }
    )


def _ring(
    *, active: int = 2, keys: tuple[tuple[int, str], ...] = ((1, _KEK_V1_B64), (2, _KEK_V2_B64))
) -> KeyRing:
    return parse_key_ring_document(_document(active=active, keys=keys), source="тест")


def _seal(
    token: str = _CANARY_TOKEN, *, ring: KeyRing | None = None, kind: str = AAD_KIND_INVEST_SANDBOX
) -> SealedToken:
    return seal_token(
        token,
        credential_id=_CREDENTIAL_ID,
        owner_id=_OWNER_ID,
        kind=kind,
        ring=_ring() if ring is None else ring,
    )


# ─── 1. дешифрование и привязка шифртекста ─────────────────────────────────────────────────────


def test_токен_проходит_цикл_шифрование_расшифрование_без_потерь() -> None:
    """Открытое значение возвращается ровно тем, каким было: ни лишнего знака, ни изменения регистра.

    Это базовая половина `test_vault_roundtrip`: вызов брокера не прощает ни одной потерянной
    нотации, а ошибка «расшифровалось похоже» стоила бы часов разбора на живой площадке.
    """
    sealed = _seal()
    assert sealed.kind == AAD_KIND_INVEST_SANDBOX
    assert (
        open_token(
            sealed.token_cipher,
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(),
        )
        == _CANARY_TOKEN
    )
    assert _CANARY_TOKEN.encode("ascii") not in sealed.token_cipher
    assert sealed.token_cipher[: len(ENVELOPE_MAGIC)] == ENVELOPE_MAGIC


def test_DEK_на_запись_новый_и_два_шифртекста_разные() -> None:
    """§8.4 «DEK на запись»: два шифртекста одного токена не совпадают и не вскрывают друг друга.

    Если бы DEK был общим, одинаковый токен у двух пользователей выглядел бы в дампе одинаково —
    это и признак дублирования, и прямое следствие отсутствия отдельного ключа на запись.
    """
    first = _seal()
    second = _seal()
    assert first.token_cipher != second.token_cipher
    assert (
        open_token(
            second.token_cipher,
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(),
        )
        == _CANARY_TOKEN
    )


@pytest.mark.parametrize(
    ("why", "credential_id", "owner_id", "kind"),
    [
        ("чужая запись", _OTHER_CREDENTIAL_ID, _OWNER_ID, AAD_KIND_INVEST_SANDBOX),
        ("чужой владелец", _CREDENTIAL_ID, _OTHER_OWNER_ID, AAD_KIND_INVEST_SANDBOX),
        ("другой контур", _CREDENTIAL_ID, _OWNER_ID, AAD_KIND_INVEST_PROD),
        (
            "запись и владелец другие",
            _OTHER_CREDENTIAL_ID,
            _OTHER_OWNER_ID,
            AAD_KIND_INVEST_SANDBOX,
        ),
    ],
    ids=["чужая запись", "чужой владелец", "другой контур", "оба другие"],
)
def test_шифртекст_привязан_к_записи_владельцу_и_контуру(
    why: str, credential_id: UUID, owner_id: UUID, kind: str
) -> None:
    """Состав AAD из §8.4 работает: значение нельзя перенести между строками, владельцами, контурами.

    Именно это делает дамп таблицы бесполезным сам по себе. Разбор — `ADR-014` п. 4 и `ADR-043` п. 1;
    текст `why` в названии ветки нужен, чтобы отказ «не тот AAD» не превращался в одну безликую
    проверку.
    """
    sealed = _seal()
    with pytest.raises(DecryptionError):
        open_token(
            sealed.token_cipher,
            credential_id=credential_id,
            owner_id=owner_id,
            kind=kind,
            ring=_ring(),
        )
    assert why


def test_шифртекст_токена_не_является_шифртекстом_привязки() -> None:
    """Разные домены дают разный AAD при тех же идентификаторах: конверт привязки не сойдёт за токен.

    `identity` и `credentials` используют один и тот же модуль криптографии; без отдельного `kind`
    значение из `totp_enrollments.secret_enc` можно было бы переставить в `credentials.token_cipher`.
    """
    token_aad = credential_aad(
        credential_id=_CREDENTIAL_ID, owner_id=_OWNER_ID, kind=AAD_KIND_INVEST_SANDBOX
    )
    enrollment_aad = totp_secret_aad(enrollment_id=_CREDENTIAL_ID, user_id=_OWNER_ID)
    assert token_aad != enrollment_aad
    assert token_aad == build_aad(
        kind=AAD_KIND_INVEST_SANDBOX, record_id=_CREDENTIAL_ID, owner_id=_OWNER_ID
    )
    sealed = _seal()
    #: Тот же шифртекст под AAD привязки не расшифровывается: разделение доменов держит тег.
    with pytest.raises(DecryptionError):
        open_envelope(sealed.token_cipher, aad=enrollment_aad, ring=_ring())


def test_изменённое_значение_отказывается_а_не_расшифровывается_иначе() -> None:
    """Правка шифртекста в колонке (прямой `UPDATE`) даёт отказ аутентификации.

    База форму `bytea` не проверяет (`ADR-014` п. 6), поэтому единственная защита — тег GCM. Без
    него «подправленная» строка ушла бы в вызов брокера с чужим значением.
    """
    sealed = bytearray(_seal().token_cipher)
    sealed[-1] ^= 0x01
    with pytest.raises(DecryptionError):
        open_token(
            bytes(sealed),
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(),
        )


def test_открытый_токен_в_колонку_не_присваивается() -> None:
    """`ensure_token_ciphertext` отклоняет открытое значение — по образцу валидатора `TotpEnrollment`.

    Таблицы `credentials` этим срезом нет (ревизия `0008` — позиция `docs/HANDOFF.md §4`), поэтому
    guard живёт в слое, а не в модели: правило обязанно существовать до появления модели, а не
    писаться под неё задним числом.
    """
    sealed = _seal()
    assert ensure_token_ciphertext(sealed.token_cipher) == sealed.token_cipher
    with pytest.raises(EnvelopeError) as caught:
        ensure_token_ciphertext(_CANARY_TOKEN.encode("ascii"))
    assert CIPHERTEXT_COLUMN in str(caught.value)


# ─── 2. границы открытого значения ─────────────────────────────────────────────────────────────

BAD_TOKENS: Final[tuple[tuple[str, str], ...]] = (
    ("пустое значение", ""),
    ("пробел внутри", "t.Ab1Cd2Ef 3Gh4Ij5Kl6Mn"),
    ("перевод строки в конце", _CANARY_TOKEN + "\n"),
    ("перевод строки внутри", "t.Ab1Cd2Ef3Gh4\nIj5Kl6Mn7Op"),
    ("табуляция", "t.Ab1Cd2Ef3Gh4\tIj5Kl6Mn7Op"),
    ("управляющий символ", "t.Ab1Cd2Ef3Gh4\x00Ij5Kl6Mn7Op"),
    ("не ASCII", "t.Ab1Cd2Ef3Gh4Ij5Kл6Mn7Op"),
    ("короче границы §8.4", "t.Ab1Cd2"),
    ("длиннее предела", "t." + "A" * (TOKEN_MAX_CHARS + 1)),
    ("уже конверт", ENVELOPE_MAGIC.decode("ascii") + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op"),
)


@pytest.mark.parametrize(("why", "token"), BAD_TOKENS, ids=[why for why, _ in BAD_TOKENS])
def test_значение_не_по_форме_отказывается_до_шифрования(why: str, token: str) -> None:
    """Ни одно значение вне формы не попадает в шифртекст (`ADR-043` п. 3).

    Отсечка «уже конверт» — не мелочь: шифрование поверх шифртекста дало бы в колонке нечитаемые
    данные, а не отказ, и обнаружить это удалось бы только при чтении.
    """
    with pytest.raises(TokenShapeError):
        _seal(token)
    assert why


def test_значение_границы_длины_принимаются_по_границе() -> None:
    """Границы длины включительно: `TOKEN_MIN_CHARS` и `TOKEN_MAX_CHARS` — не «строго больше».

    Проверка без этого различает «значение ровно на границе» и «значение на знак короче» — иначе
    фильтр логов и слой хранения разошлись бы на значении длиной ровно 16 знаков.
    """
    shortest = "t" + "A" * (TOKEN_MIN_CHARS - 1)
    longest = "t" + "A" * (TOKEN_MAX_CHARS - 1)
    assert len(shortest) == TOKEN_MIN_CHARS
    assert len(longest) == TOKEN_MAX_CHARS
    assert _seal(shortest).token_cipher
    assert _seal(longest).token_cipher


def test_значение_из_колонки_созданное_вне_приложения_отказывается() -> None:
    """Если внутри расшифровались не текст UTF-8 — это отказ, а не «токен с странными байтами».

    Значение, записанное в колонку вне приложения (или зашифрованное другой схемой), не имеет права
    уйти в заголовок HTTP: проверка формы стоит и на чтении, не только на записи.
    """
    aad = credential_aad(
        credential_id=_CREDENTIAL_ID, owner_id=_OWNER_ID, kind=AAD_KIND_INVEST_SANDBOX
    )
    forged = seal_envelope(b"\xff\xfe\x00\x01", aad=aad, ring=_ring())
    with pytest.raises(TokenShapeError):
        open_token(
            forged,
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(),
        )


def test_неизвестный_kind_отказывается_и_на_записи_и_на_чтении() -> None:
    """Перечень `kind` замкнут: новое значение «по ходу дела» изменило бы привязку старых строк.

    Отказ обязан быть различим от отказа аутентификации: `kind` — ошибка слоя, а не, а не
    признак подделки данных.
    """
    impostor = "invest_prod2"
    with pytest.raises(UnknownCredentialKindError):
        credential_aad(credential_id=_CREDENTIAL_ID, owner_id=_OWNER_ID, kind=impostor)
    with pytest.raises(UnknownCredentialKindError):
        seal_token(
            _CANARY_TOKEN,
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=impostor,
            ring=_ring(),
        )
    sealed = _seal()
    with pytest.raises(UnknownCredentialKindError):
        open_token(
            sealed.token_cipher,
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=impostor,
            ring=_ring(),
        )
    assert {AAD_KIND_INVEST_PROD, AAD_KIND_INVEST_SANDBOX} == CREDENTIAL_KINDS


# ─── 3. версия ключа и готовность к перешивке ──────────────────────────────────────────────────


def test_версия_ключа_читается_из_самого_значения() -> None:
    """`key_version` в наборе и версия в заголовке конверта — одно число (`ADR-043` п. 2).

    `credentials.key_version` из §4.2 — копия для выборки строк: если она разъедется с заголовком,
    обход перешивки пропустит строку и назовёт прогон успешным.
    """
    sealed_v1 = _seal(ring=_ring(active=1))
    sealed_v2 = _seal(ring=_ring(active=2))
    assert sealed_v1.key_version == read_key_version(sealed_v1.token_cipher) == 1
    assert sealed_v2.key_version == read_key_version(sealed_v2.token_cipher) == 2


def test_строка_прежней_версии_читается_когда_активен_новый_ключ() -> None:
    """Смысл связки версий: после смены активного KEK старые строки остаются читаемыми.

    Иначе `make rotate-keys` превратился бы в операцию, во время которой половина записей недоступна
    (`ADR-014` п. 3).
    """
    sealed_v1 = _seal(ring=_ring(active=1))
    assert (
        open_token(
            sealed_v1.token_cipher,
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(active=2),
        )
        == _CANARY_TOKEN
    )


def test_неизвестная_версия_ключа_отказывается_явно() -> None:
    """Значение версии, которой нет в связке, — отказ, а не попытка «попробовать активный ключ».

    Подстановка активного ключа вместо неизвестной версии спрятала бы потерю ключа: строка
    расшифроваться не может, а ответ выглядел бы как «повреждённые данные».
    """
    only_v3 = _ring(active=3, keys=((3, _KEK_V3_B64),))
    sealed = _seal(ring=only_v3)
    with pytest.raises(KeyRingError):
        open_token(
            sealed.token_cipher,
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(active=2),
        )


def test_перешивка_значения_токена_идемпотентна() -> None:
    """Первый прогон перешивает и пересчитывает маску, второй — не меняет ни строки, ни маску.

    Идемпотентность требует §8.4. Без неё повторный запуск операции переписывал бы каждую строку
    заново (новый DEK и nonce), и сравнить состояние таблицы с началом прогона было бы нечем.
    """
    old = _seal(ring=_ring(active=1))
    first = rekey_token_cipher(
        old.token_cipher,
        credential_id=_CREDENTIAL_ID,
        owner_id=_OWNER_ID,
        kind=AAD_KIND_INVEST_SANDBOX,
        ring=_ring(active=2),
    )
    assert isinstance(first, RekeyedToken)
    assert first.verdict == "rekeyed"
    assert first.previous_key_version == 1
    assert first.key_version == 2
    assert first.mask == token_mask(_CANARY_TOKEN)
    assert first.token_cipher != old.token_cipher
    assert (
        open_token(
            first.token_cipher,
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(active=2),
        )
        == _CANARY_TOKEN
    )

    second = rekey_token_cipher(
        first.token_cipher,
        credential_id=_CREDENTIAL_ID,
        owner_id=_OWNER_ID,
        kind=AAD_KIND_INVEST_SANDBOX,
        ring=_ring(active=2),
    )
    assert second.verdict == "already_active"
    assert second.token_cipher == first.token_cipher
    #: Открытое значение не читалось — значит и маску пересчитать нельзя: `None` отличает
    #: «не трогали» от «потеряли».
    assert second.mask is None


def test_перешивка_значения_чужого_происхождения_отказывается() -> None:
    """Перешивка не превращает мусор в «успешно перешитое» значение.

    Значение без метки формата и значение с чужим AAD обязаны дать те же отказы, что и чтение:
    будущий обход не должен уметь «починить» подделку, перезаписав её.
    """
    with pytest.raises(EnvelopeError):
        rekey_token_cipher(
            _CANARY_TOKEN.encode("ascii"),
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(active=2),
        )
    old = _seal(ring=_ring(active=1))
    with pytest.raises(DecryptionError):
        rekey_token_cipher(
            old.token_cipher,
            credential_id=_OTHER_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(active=2),
        )


# ─── 4. маска и отсутствие утечек ──────────────────────────────────────────────────────────────


def test_маска_соответствует_примеру_контракта() -> None:
    """`credentials.mask` (§4.2) собирается как в примере контракта: `t.XY…9f`.

    Маска нужна странице подключения токена (`T-108`), чтобы различать две записи. Четыре знака
    начала и два знака конца — это шесть знаков из ~30: различить хватает, перебрать мало.
    """
    masked = token_mask("t.XYabcdefghijklmnopqrstuv9f")
    assert masked == "t.XY…9f"
    assert MASK_SEPARATOR == "…"
    assert token_mask(_CANARY_TOKEN) == f"{_CANARY_TOKEN[:4]}…{_CANARY_TOKEN[-2:]}"
    assert _CANARY_TOKEN not in masked
    assert _CANARY_TOKEN[8:-8] not in masked


def test_маска_короткого_значения_не_показывает_секрет() -> None:
    """Значение короче `MASK_MIN_TOKEN_CHARS` знаков маскируется целиком.

    «Маска», показывающая начало и конец короткого секрета, раскрыла бы его почти полностью —
    проверка держит границу, а не ожидание: для токенов формы §8.4 эта ветка недостижима.
    """
    assert MASK_MIN_TOKEN_CHARS == 7
    assert token_mask("t.AbCd") == MASK_SEPARATOR
    assert token_mask("abcdefg") == "abcd…fg"


def test_наборы_и_их_repr_не_содержат_открытого_токена() -> None:
    """`repr` `SealedToken` и `RekeyedToken` — версии, длина шифртекста и маска (§8.4, `ADR-019`).

    Значение `token_cipher` свёрнуто до длины намеренно: сам шифртекст секретом не является, но
    печатать его в публичном журнале прогонов — значит выкладывать содержимое таблицы.
    """
    sealed = _seal()
    rekeyed = rekey_token_cipher(
        _seal(ring=_ring(active=1)).token_cipher,
        credential_id=_CREDENTIAL_ID,
        owner_id=_OWNER_ID,
        kind=AAD_KIND_INVEST_SANDBOX,
        ring=_ring(active=2),
    )
    text = repr(sealed) + str(sealed) + repr(rekeyed) + str(rekeyed)
    assert _CANARY_TOKEN not in text
    assert _CANARY_TOKEN[MASK_HEAD_CHARS:-MASK_TAIL_CHARS] not in text
    assert f"{len(sealed.token_cipher)} байт" in repr(sealed)
    assert _KEK_V1_BYTES.hex() not in text
    assert _KEK_V2_BYTES.hex() not in text
    # Тело шифртекста в `repr` не печатается: оно началось бы с метки формата.
    assert ENVELOPE_MAGIC.decode("ascii") not in repr(sealed)


def test_тексты_всех_отказов_без_открытого_токена() -> None:
    """Ни одно сообщение об отказе не содержит открытого значения (§8.4 «красное правило»).

    Собираем тексты всех веток отказа сразу: проверка одной ветки пропускает ту, где значение
    подставляют в строку «неудачный токен: <значение>» — именно так секреты и уезжают в логи.
    """
    sealed_v1 = _seal(ring=_ring(active=1))
    attempts: list[Callable[[], object]] = [
        lambda: seal_token(
            "",
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(),
        ),
        lambda: seal_token(
            "t.AB",
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(),
        ),
        lambda: credential_aad(credential_id=_CREDENTIAL_ID, owner_id=_OWNER_ID, kind="bad kind"),
        lambda: open_token(
            _CANARY_TOKEN.encode("ascii"),
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(),
        ),
        lambda: open_token(
            sealed_v1.token_cipher,
            credential_id=_OTHER_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(active=1),
        ),
        lambda: ensure_token_ciphertext(_CANARY_TOKEN.encode("ascii")),
        lambda: read_key_version(_CANARY_TOKEN.encode("ascii")),
        lambda: rekey_token_cipher(
            sealed_v1.token_cipher,
            credential_id=_CREDENTIAL_ID,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(active=3, keys=((3, _KEK_V3_B64),)),
        ),
    ]
    for index, attempt in enumerate(attempts, start=1):
        with pytest.raises(
            (
                TokenShapeError,
                UnknownCredentialKindError,
                EnvelopeError,
                KeyRingError,
                DecryptionError,
            )
        ) as caught:
            attempt()
        text = str(caught.value)
        assert _CANARY_TOKEN not in text, f"отказ №{index}: открытый токен в тексте"
        assert _KEK_V1_BYTES.hex() not in text, f"отказ №{index}: ключевой материал в тексте"
        assert _KEK_V3_BYTES.hex() not in text, f"отказ №{index}: ключевой материал в тексте"


def test_свежий_идентификатор_записи_не_влияет_на_расшифрование_чужого() -> None:
    """Идентификатор строки обязан быть известен до шифрования (`ADR-014` п. 2).

    Порядок «сначала id строки, потом шифрование» исключает схему «вставили строку с пустым
    `token_cipher`, потом обновили»: AAD строится по `credential_id`, и значение, созданное до
    появления строки, к ней не пришьёшь. Проверка держит это свойство свежими `uuid7`-значениями.
    """
    fresh_id = uuid7()
    sealed = _seal()
    with pytest.raises(DecryptionError):
        open_token(
            sealed.token_cipher,
            credential_id=fresh_id,
            owner_id=_OWNER_ID,
            kind=AAD_KIND_INVEST_SANDBOX,
            ring=_ring(),
        )


# ─── модель отношения `credentials`: граница формы живёт на границе схемы ──────────────────────


def _row_kwargs(**overrides: object) -> dict[str, object]:
    """Набор значений строки `credentials` из общего слоя (`seal_token`) — без открытых значений.

    Значения берутся из слоя, а не выписаны вручную: проверка обязана подтверждать, что вывод
    `seal_token` проходит валидатор модели, а не что модель принимает «удобные» байты
    (`ADR-043` п. 3, `ADR-051` п. 6).
    """
    sealed = _seal()
    values: dict[str, object] = {
        "id": _CREDENTIAL_ID,
        "owner_id": _OWNER_ID,
        "kind": AAD_KIND_INVEST_SANDBOX,
        "name": "срез T-108 R1",
        "token_cipher": sealed.token_cipher,
        "key_version": sealed.key_version,
        "mask": sealed.mask,
        "state": "active",
    }
    values.update(overrides)
    return values


def test_модель_отношения_отклоняет_открытое_значение_до_обращения_к_базе() -> None:
    """`Credential(token_cipher=<открытый токен>)` отказывает на присваивании.

    Это та отсечка, которой нет в базе: живой прогон (`ADR-043` п. 5 и `ADR-051` п. 8) показал, что
    сервер принимает открытое значение в `token_cipher` молча. Значит, граница обязана стоять на
    границе схемы — по образцу `TotpEnrollment._только_шифртекст` (`ADR-014` п. 6), и у правила один
    владелец: `ensure_envelope` из общего слоя, тем же примитивом пользуется
    `ensure_token_ciphertext`.

    Отказ обязан называть колонку и не называть содержимое (§8.4 «красное правило»).
    """
    from packages.storage.models import Credential

    with pytest.raises(EnvelopeError) as caught:
        Credential(**_row_kwargs(token_cipher=_CANARY_TOKEN.encode("ascii")))
    text = str(caught.value)
    assert "token_cipher" in text, f"отказ не называет колонку: {text}"
    assert _CANARY_TOKEN not in text, "открытый токен в тексте отказа модели"
    assert _CANARY_TOKEN[4:-2] not in text, "середина токена в тексте отказа модели"


def test_модель_сверяет_копию_версии_ключа_в_обе_стороны_присваиваний() -> None:
    """`key_version` обязана совпадать с заголовком значения при любом порядке присваиваний.

    Колонка выбирает строки перед перешивкой (`ADR-043` п. 2): разъезд с заголовком означал бы, что
    обход пропустит строку и доложит об успехе. Порядок присваиваний в конструкторе и в правке
    произволен, поэтому проверка стоит и на `token_cipher`, и на `key_version` — и проба обязана
    пройти обе ветки: «значение раньше копии» и «копия раньше значения».

    База этого равенства не держит — это измерено живым прогоном (`ADR-051` п. 8), поэтому здесь
    единственная точка, где разъезд отказывает.
    """
    from packages.storage.models import Credential, CredentialKeyVersionMismatch

    correct = Credential(**_row_kwargs())
    assert correct.key_version == read_key_version(correct.token_cipher) == 2

    older = _seal(ring=_ring(active=1, keys=((1, _KEK_V1_B64), (2, _KEK_V2_B64))))
    assert read_key_version(older.token_cipher) == 1

    # Ветка 1: значение ставится первым, а копия версии указывает на другую версию ключа.
    with pytest.raises(CredentialKeyVersionMismatch) as first:
        Credential(**_row_kwargs(token_cipher=older.token_cipher, key_version=2))
    text_first = str(first.value)
    assert "key_version" in text_first, f"отказ не называет колонку: {text_first}"
    assert "2" in text_first, f"отказ не называет копию версии: {text_first}"
    assert "1" in text_first, f"отказ не называет версию из заголовка: {text_first}"
    assert _CANARY_TOKEN not in text_first, "открытый токен в тексте отказа сверки версии"

    # Ветка 2: значение уже стоит, копия правится на неверное.
    row = Credential(**_row_kwargs())
    with pytest.raises(CredentialKeyVersionMismatch):
        row.token_cipher = older.token_cipher

    # Ветка 3: правка копии на единицу в обе стороны отказывает — ровно тот разъезд, который
    # «похож на опечатку» и не виден в интерфейсе.
    for drifted in (correct.key_version + 1, correct.key_version - 1):
        candidate = Credential(**_row_kwargs())
        with pytest.raises(CredentialKeyVersionMismatch):
            candidate.key_version = drifted


def test_repr_модели_называет_состояние_и_маску_но_не_шифртекст() -> None:
    """`repr()` отношения не печатает `token_cipher` (`AC-credentials-05` (2), `ADR-019`).

    Значения ORM попадают в исключения SQLAlchemy (`InvalidRequestError` при отказе флаша), в
    вывод `echo=True` и в отладочный дамп — то есть в журналы прогонов публичного репозитория.
    Шифртекст секретом не является, но выкладывать содержимое таблицы незачем, а открытое значение
    в `repr` взять неоткуда: маска — шесть знаков значения (§4.2).

    Проба различима: в тексте обязаны быть маска, состояние и обе версии идентификаторов, но не
    шифртекст — ни байтами, ни гексом.
    """
    from packages.storage.models import Credential

    sealed = _seal()
    row = Credential(**_row_kwargs(state="expiring"))
    text = repr(row)
    assert sealed.mask in text, f"маска не названа в repr: {text}"
    assert "expiring" in text, f"состояние доступа не названо в repr: {text}"
    assert str(_OWNER_ID) in text, "владелец не назван в repr: диагностику не собрать"
    assert str(_CREDENTIAL_ID) in text, "идентификатор записи не назван в repr"
    assert (
        "token_cipher=<шифртекст не печатается>" in text
    ), f"repr не объясняет, что колонка скрыта: {text}"
    assert sealed.token_cipher.hex() not in text, "шифртекст в repr отношения (гекс)"
    assert repr(sealed.token_cipher) not in text, "шифртекст в repr отношения (байтовое значение)"
    assert _CANARY_TOKEN not in text, "открытое значение в repr отношения целиком"
    assert _CANARY_TOKEN[4:-2] not in text, "середина открытого значения в repr отношения"


def test_набор_значений_из_слоя_проходит_валидатор_модели_без_изменений() -> None:
    """`seal_token` отдаёт ровно тот набор, который принимает модель: правила не разошлись.

    Разъезд выглядел бы как «строка не записывается», а причина была бы в том, что слой и модель
    по-разному понимают форму значения (`ADR-043` п. 3). Проверка проходит весь набор из трёх колонок
    и подтверждает, что перенос байтов не меняет содержимое, а `read_key_version` совпадает с
    копией в колонке.
    """
    from packages.storage.models import Credential

    sealed = seal_token(
        _CANARY_TOKEN_OTHER,
        credential_id=_OTHER_CREDENTIAL_ID,
        owner_id=_OTHER_OWNER_ID,
        kind=AAD_KIND_INVEST_PROD,
        ring=_ring(),
    )
    row = Credential(
        id=_OTHER_CREDENTIAL_ID,
        owner_id=_OTHER_OWNER_ID,
        kind=AAD_KIND_INVEST_PROD,
        name=None,
        token_cipher=sealed.token_cipher,
        key_version=sealed.key_version,
        mask=sealed.mask,
        state="active",
    )
    assert row.token_cipher == sealed.token_cipher, "модель изменила шифртекст при присваивании"
    assert row.key_version == read_key_version(row.token_cipher)
    assert row.mask == token_mask(_CANARY_TOKEN_OTHER) == sealed.mask
    assert row.name is None, "§4.2 не требует заполненной подписи: пустое значение законно"
    assert (
        open_token(
            row.token_cipher,
            credential_id=_OTHER_CREDENTIAL_ID,
            owner_id=_OTHER_OWNER_ID,
            kind=AAD_KIND_INVEST_PROD,
            ring=_ring(),
        )
        == _CANARY_TOKEN_OTHER
    )
