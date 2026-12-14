"""Карточка инструмента: обязательные данные, возраст подтверждения, сигнал обновления каталога
(`REQ-instrument-catalog-01`, `REQ-instrument-catalog-02`, `ADR-100`, `T-203` `R1`).

Модуль отвечает на два вопроса из приёмки: «достает ли карточка данных для расчёта заявки»
(`REQ-instrument-catalog-01`: «с известными лотностью, шагом цены и валютой; инструмент без этих
данных — отказ») и «не устарели ли эти данные» (`REQ-instrument-catalog-02`: запись с
устаревшими `lot`/`min_price_increment` не должна использоваться для расчёта заявок старше 24 ч
без повторного подтверждения; каталог обновляется раз в 6 ч и по событию).

Три взгляда на карточку, и все три держатся текстом ТЗ:

1. **Что обязано быть в карточке** — `docs/tz/03 §3.5` («Из карточки инструмента обязательны:
   …»). Разобранный перечнем список живёт в `CARD_TZ35_TOKENS`, а соответствие полям слоя —
   в `CARD_TZ35_TO_FIELD` и `CARD_TZ35_TOKENS_UNMODELED`. Единственный незакрытый токен —
   `first_price`: `§3.5` пишет пару «`first_price`/`price` (актуальная цена)», а `§4.3` держит
   одну колонку `price`, поэтому второй колонки слой не изобретает; расхождение названо в
   `ADR-100`. Имя `InstrumentStatus` из `§3.5` — то же поле, что `status` в `§4.3`: соответствие
   записано одной парой, а не вторым словарём.
2. **Как карточка лежит в схеме** — `docs/tz/04 §4.3` (`instruments(...)`). `CARD_TZ43_COLUMNS`
   повторяет колонки строки `§4.3`, `CARD_TZ43_TO_FIELD` переводит `updated_at` в поле
   `confirmed_at` (момент последнего подтверждения — тот же смысл, что «без повторного
   подтверждения» в `§3.5`). `liquidation` — наоборот: токен `§3.5`, которого в `§4.3` нет,
   и это названное расхождение: носитель отношения заводит следующий срез, и там решается,
   быть ли отдельной колонкой или полем снимка.
3. **Зачем поле нужно слою** — `CARD_FIELD_ROLES` (шесть ролей). Роль решает, входит ли поле в
   закрытые группы: `CARD_COMPUTATION_FIELDS` (три поля из `§6.1` п. 9 `R09` — «нет
   `lot`/`min_price_increment`/валюты») и `CARD_ADMISSION_FIELDS` (поля четырёх измеримых
   признаков whitelist из `docs/tz/01 §1.4` плюс `uid` и три расчётных поля).

Числа возраста — тоже текст ТЗ: `CATALOG_REFRESH_HOURS` (шесть часов из `REQ-instrument-catalog-02`
«раз в 6 ч»), `CATALOG_METADATA_MAX_AGE_HOURS` (24 ч того же требования и `§6.1` п. 9), и оба
сравниваются как `timedelta`, а не как секунды с округлением: граница «ровно 24 ч» обязана
считаться свежей, а «24 ч + 1 мкс» — устаревшей.

Чего здесь сознательно нет: времени «сейчас» (момент приходит параметром — приём `ADR-056` п. 3),
носителя значения (отношений `instruments`/`instrument_snapshots` в схеме нет, это следующий срез
в слоте Alembic `0014`), ответов брокера и их разбор (`ADR-054`: клиента нет, карточка приходит
портом), снимков истории карточки (`REQ-instrument-catalog-03` относится к носителю), журнала
`§8.7`, метрологии, базы и сети.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from types import MappingProxyType
from typing import Final

from packages.instrument_catalog.guards import (
    CATALOG_ARG_FIELD_UNKNOWN,
    CATALOG_ARG_SIGNAL_UNKNOWN,
    CATALOG_ROW_KEY_MISMATCH,
    CATALOG_ROW_MOMENT_REVERSED,
    CATALOG_ROW_TEXT_BLANK,
    CATALOG_ROW_VALUE_UNKNOWN,
    CatalogDataError,
    CatalogSetupError,
    require_argument_moment,
    require_argument_text,
    require_flag,
    require_optional_amount,
    require_optional_moment,
    require_positive_count,
    require_text,
)

# --- три взгляда на карточку -----------------------------------------------------------------

#: Перечень `docs/tz/03 §3.5` («Из карточки инструмента обязательны: …»), разобранная перечнем:
#: составные токены вида «`exchange`/`real_exchange`» считаются отдельными именами.
CARD_TZ35_TOKENS: Final[tuple[str, ...]] = (
    "uid",
    "figi",
    "ticker",
    "class_code",
    "instrument_type",
    "exchange",
    "real_exchange",
    "currency",
    "lot",
    "min_price_increment",
    "first_price",
    "price",
    "InstrumentStatus",
    "sector",
    "country",
    "liquidation",
)

#: Токен `§3.5` -> поле слоя. `InstrumentStatus` — имя домена статуса из `§3.5`, а колонка
#: `§4.3` называется `status`: соответствие записано здесь один раз.
CARD_TZ35_TO_FIELD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "uid": "uid",
        "figi": "figi",
        "ticker": "ticker",
        "class_code": "class_code",
        "instrument_type": "instrument_type",
        "exchange": "exchange",
        "real_exchange": "real_exchange",
        "currency": "currency",
        "lot": "lot",
        "min_price_increment": "min_price_increment",
        "price": "price",
        "InstrumentStatus": "status",
        "sector": "sector",
        "country": "country",
        "liquidation": "liquidation",
    }
)

#: Токены `§3.5`, у которых нет поля слоя. `first_price` — названное расхождение: `§3.5` пишет
#: пару «`first_price`/`price` (актуальная цена)», а `§4.3` держит одну колонку `price`.
CARD_TZ35_TOKENS_UNMODELED: Final[tuple[str, ...]] = ("first_price",)

#: Колонки строки `instruments(...)` из `docs/tz/04 §4.3`, включая служебные.
CARD_TZ43_COLUMNS: Final[tuple[str, ...]] = (
    "uid",
    "figi",
    "ticker",
    "class_code",
    "name",
    "instrument_type",
    "exchange",
    "real_exchange",
    "currency",
    "lot",
    "min_price_increment",
    "price",
    "tradable",
    "status",
    "sector",
    "country",
    "first_one_min_trading",
    "is_in_default_portfolio",
    "deleted_at",
    "updated_at",
)

#: Колонка `§4.3` -> поле слоя. `updated_at` слоя называется `confirmed_at`: `REQ-instrument-
#: catalog-02` говорит про «повторное подтверждение», и поле обязано называть именно его.
CARD_TZ43_TO_FIELD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "uid": "uid",
        "figi": "figi",
        "ticker": "ticker",
        "class_code": "class_code",
        "name": "name",
        "instrument_type": "instrument_type",
        "exchange": "exchange",
        "real_exchange": "real_exchange",
        "currency": "currency",
        "lot": "lot",
        "min_price_increment": "min_price_increment",
        "price": "price",
        "tradable": "tradable",
        "status": "status",
        "sector": "sector",
        "country": "country",
        "first_one_min_trading": "first_one_min_trading",
        "is_in_default_portfolio": "is_in_default_portfolio",
        "deleted_at": "deleted_at",
        "updated_at": "confirmed_at",
    }
)

#: Колонки `§4.3`, у которых нет поля слоя. Пусто на замере головы — и этот ноль держит проба
#: разбора `§4.3` (`ADR-100` п. 3): молча выбросить колонку из зеркального перечня нельзя.
CARD_TZ43_COLUMNS_UNMODELED: Final[tuple[str, ...]] = ()

#: Поля слоя. Держатся двумя независимыми разборами: объединение переводов `§3.5` и `§4.3`
#: обязано сойтись с этим перечнем числом и составом. Порядок — порядок объявления ряда
#: `InstrumentCard`, поэтому проверка сравнивает кортежи целиком, а не множества.
CARD_FIELDS: Final[tuple[str, ...]] = (
    "uid",
    "ticker",
    "class_code",
    "instrument_type",
    "exchange",
    "real_exchange",
    "figi",
    "name",
    "currency",
    "status",
    "sector",
    "country",
    "liquidation",
    "lot",
    "min_price_increment",
    "price",
    "tradable",
    "is_in_default_portfolio",
    "first_one_min_trading",
    "deleted_at",
    "confirmed_at",
)

#: Шесть ролей поля. Роль — единственное, что решает, входит ли поле в закрытые группы.
CARD_ROLE_NAMES: Final[tuple[str, ...]] = (
    "идентификатор",
    "классификация",
    "расчёт_заявки",
    "доступность",
    "сведения",
    "подтверждение",
)

CARD_FIELD_ROLES: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "uid": "идентификатор",
        "figi": "идентификатор",
        "ticker": "идентификатор",
        "class_code": "идентификатор",
        "instrument_type": "классификация",
        "exchange": "классификация",
        "real_exchange": "классификация",
        "sector": "классификация",
        "country": "классификация",
        "liquidation": "классификация",
        "currency": "расчёт_заявки",
        "lot": "расчёт_заявки",
        "min_price_increment": "расчёт_заявки",
        "price": "расчёт_заявки",
        "status": "доступность",
        "tradable": "доступность",
        "deleted_at": "доступность",
        "name": "сведения",
        "first_one_min_trading": "сведения",
        "is_in_default_portfolio": "сведения",
        "confirmed_at": "подтверждение",
    }
)

#: Форма значения поля: `optional_…` — законно отсутствующее значение, «текст» — обязательная
#: строка. Закрытый перечень из шести форм, и каждая стоит хотя бы на одном поле.
CARD_KIND_NAMES: Final[tuple[str, ...]] = (
    "text",
    "optional_text",
    "optional_count",
    "optional_amount",
    "optional_flag",
    "optional_moment",
)

CARD_FIELD_KINDS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "uid": "text",
        "ticker": "text",
        "class_code": "text",
        "instrument_type": "text",
        "exchange": "text",
        "real_exchange": "text",
        "currency": "optional_text",
        "status": "optional_text",
        "sector": "optional_text",
        "country": "optional_text",
        "liquidation": "optional_text",
        "name": "optional_text",
        "figi": "optional_text",
        "lot": "optional_count",
        "min_price_increment": "optional_amount",
        "price": "optional_amount",
        "tradable": "optional_flag",
        "is_in_default_portfolio": "optional_flag",
        "first_one_min_trading": "optional_moment",
        "deleted_at": "optional_moment",
        "confirmed_at": "optional_moment",
    }
)

#: Поля, которых у карточки законно нет: порт каталога вправе не привезти значение, и слой
#: назовёт это вердиктом «данных нет», а не «ряд испорчен» (`REQ-instrument-catalog-01`:
#: «инструмент без этих данных — отказ»). `min_price_increment` здесь тоже: `§4.3` держит её
#: `not null`, но колонку заводит следующий срез с носителем значения, и это названное
#: расхождение — `ADR-100` п. 3.
CARD_NULLABLE_FIELDS: Final[tuple[str, ...]] = (
    "figi",
    "name",
    "currency",
    "status",
    "sector",
    "country",
    "liquidation",
    "lot",
    "min_price_increment",
    "price",
    "tradable",
    "is_in_default_portfolio",
    "first_one_min_trading",
    "deleted_at",
    "confirmed_at",
)

#: `figi` — устаревший идентификатор: `§3.5` требует поддерживать его «только для обратной
#: совместимости», поэтому пустое значение законно, а обязательных идентификаторов это не снимает.
CARD_LEGACY_FIELDS: Final[tuple[str, ...]] = ("figi",)

#: Три поля расчёта заявки — ровно `§6.1` п. 9 `R09` («нет `lot`/`min_price_increment`/валюты»)
#: и `docs/tz/01 §1.4` («с известными лотностью, шагом цены и валютой»).
CARD_COMPUTATION_FIELDS: Final[tuple[str, ...]] = ("lot", "min_price_increment", "currency")

#: Поля допуска (`docs/tz/01 §1.4`): четыре измеримых признака whitelist — тикер (`ticker`),
#: класс-код (`class_code`), тип инструмента (`instrument_type`), секция торгов (`exchange` и
#: `real_exchange`) и доступность торгов (`tradable`) — плюс `uid` как ключ ответа и три
#: расчётных поля `§6.1` п. 9. Признаки «торговых статусов» и «календаря торгов» в перечень не
#: входят: у них нет измеримого значения в карточке, и они названы словами в
#: `packages/instrument_catalog/admission.py`.
CARD_ADMISSION_FIELDS: Final[tuple[str, ...]] = (
    "uid",
    "ticker",
    "class_code",
    "instrument_type",
    "exchange",
    "real_exchange",
    "status",
    "tradable",
    "lot",
    "min_price_increment",
    "currency",
)

CATALOG_FIELD_GROUP_COMPUTATION: Final = "расчёт_заявки"
CATALOG_FIELD_GROUP_ADMISSION: Final = "допуск"

#: Закрытые группы полей: «для чего проверяем». Состав каждой группы сверяется гейтом отдельно.
CARD_FIELD_GROUPS: Final[MappingProxyType[str, tuple[str, ...]]] = MappingProxyType(
    {
        CATALOG_FIELD_GROUP_COMPUTATION: CARD_COMPUTATION_FIELDS,
        CATALOG_FIELD_GROUP_ADMISSION: CARD_ADMISSION_FIELDS,
    }
)

# --- возраста и сигналы обновления ---------------------------------------------------------

#: Обновление каталога по расписанию: `REQ-instrument-catalog-02` — «раз в 6 ч».
CATALOG_REFRESH_HOURS: Final = 6

#: Потолок возраста расчётных метаданных: `REQ-instrument-catalog-02` («старше 24 ч») и `§6.1`
#: п. 9 (`R09`). Сравнение ведётся `timedelta` — границы «ровно 24 ч» и «24 ч + 1 мкс» разные.
CATALOG_METADATA_MAX_AGE_HOURS: Final = 24

#: Два события обновления из прозы `REQ-instrument-catalog-02` («по событию (ошибка
#: «инструмент не найден/недоступен»)»). Составных токенов здесь ровно два, и третьего слой
#: не изобретает.
CATALOG_EVENT_INSTRUMENT_NOT_FOUND: Final = "CATALOG_EVENT_INSTRUMENT_NOT_FOUND"
CATALOG_EVENT_INSTRUMENT_UNAVAILABLE: Final = "CATALOG_EVENT_INSTRUMENT_UNAVAILABLE"

CATALOG_REFRESH_SIGNALS: Final[tuple[str, ...]] = (
    CATALOG_EVENT_INSTRUMENT_NOT_FOUND,
    CATALOG_EVENT_INSTRUMENT_UNAVAILABLE,
)

# --- вердикты -------------------------------------------------------------------------------

CATALOG_CARD_FIELDS_COMPLETE: Final = "CATALOG_CARD_FIELDS_COMPLETE"
CATALOG_CARD_FIELDS_MISSING: Final = "CATALOG_CARD_FIELDS_MISSING"
CATALOG_METADATA_FRESH: Final = "CATALOG_METADATA_FRESH"
CATALOG_METADATA_STALE_24H: Final = "CATALOG_METADATA_STALE_24H"
CATALOG_METADATA_CONFIRMATION_UNMEASURED: Final = "CATALOG_METADATA_CONFIRMATION_UNMEASURED"
CATALOG_REFRESH_BY_EVENT: Final = "CATALOG_REFRESH_BY_EVENT"
CATALOG_REFRESH_DUE: Final = "CATALOG_REFRESH_DUE"
CATALOG_REFRESH_NOT_DUE: Final = "CATALOG_REFRESH_NOT_DUE"

CATALOG_CARD_GAP_VERDICTS: Final[tuple[str, ...]] = (
    CATALOG_CARD_FIELDS_COMPLETE,
    CATALOG_CARD_FIELDS_MISSING,
)
CATALOG_FRESHNESS_VERDICTS: Final[tuple[str, ...]] = (
    CATALOG_METADATA_FRESH,
    CATALOG_METADATA_STALE_24H,
    CATALOG_METADATA_CONFIRMATION_UNMEASURED,
)
CATALOG_REFRESH_VERDICTS: Final[tuple[str, ...]] = (
    CATALOG_REFRESH_BY_EVENT,
    CATALOG_REFRESH_DUE,
    CATALOG_REFRESH_NOT_DUE,
)

# --- карточка -------------------------------------------------------------------------------


@dataclass(frozen=True)
class InstrumentCard:
    """Ряд карточки инструмента, зеркало `docs/tz/04 §4.3` (`instruments`).

    Значение поля проверяется при создании: ряд источника не может «доехать» до расчёта заявки
    с наивным моментом, не boolean-флагом или неположительной лотностью. Отсутствие законно
    там, где оно законно (`CARD_NULLABLE_FIELDS`), и отсутствие расчётного поля — это вердикт
    «данных нет», а не исключение.
    """

    uid: str
    ticker: str
    class_code: str
    instrument_type: str
    exchange: str
    real_exchange: str
    figi: str | None = None
    name: str | None = None
    currency: str | None = None
    status: str | None = None
    sector: str | None = None
    country: str | None = None
    liquidation: str | None = None
    lot: int | None = None
    min_price_increment: Decimal | None = None
    price: Decimal | None = None
    tradable: bool | None = None
    is_in_default_portfolio: bool | None = None
    first_one_min_trading: datetime | None = None
    deleted_at: datetime | None = None
    confirmed_at: datetime | None = None

    def __post_init__(self) -> None:
        for name in CARD_FIELDS:
            kind = CARD_FIELD_KINDS[name]
            value = getattr(self, name)
            if kind == "text":
                object.__setattr__(
                    self,
                    name,
                    require_text(value, where=f"карточка {name}", word=CATALOG_ROW_TEXT_BLANK),
                )
            elif kind == "optional_text":
                object.__setattr__(self, name, _optional_text(name, value))
            elif kind == "optional_count":
                if value is not None:
                    object.__setattr__(
                        self, name, require_positive_count(value, where=f"карточка {name}")
                    )
            elif kind == "optional_amount":
                object.__setattr__(
                    self, name, require_optional_amount(value, where=f"карточка {name}")
                )
            elif kind == "optional_flag":
                if value is not None:
                    object.__setattr__(self, name, require_flag(value, where=f"карточка {name}"))
            else:
                object.__setattr__(self, name, _optional_moment(name, value))

    def field_value(self, name: str) -> object:
        """Значение поля по имени из закрытого перечня: чужое имя — отказ вызова."""
        if name not in CARD_FIELD_ROLES:
            raise CatalogSetupError(f"карточка: {CATALOG_ARG_FIELD_UNKNOWN} ({name})")
        value: object = getattr(self, name)
        return value

    def require_uid(self, uid: str) -> None:
        """Карточка обязана отвечать на тот же `uid`, о котором спрашивают.

        Кэш каталога может отдать соседний ряд; «инструмент не допущен» и «это другой
        инструмент» — разные находки, и вторая называется словом ряда.
        """
        wanted = require_argument_text(uid, where="запрос карточки: uid")
        if self.uid != wanted:
            raise CatalogDataError(f"карточка: {CATALOG_ROW_KEY_MISMATCH} ({wanted})")


def _optional_text(name: str, value: object) -> str | None:
    """Необязательная строка: `None` законно, пустая строка сворачивается в `None`.

    Пустая строка у `figi` — законное «идентификатора нет» (`§3.5` называет `figi` устаревшим),
    а не испорченный ряд: различать эти два случая нужно, иначе `repr()` и снимок печатали бы
    пустую клетку как значение.
    """
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        if name in CARD_LEGACY_FIELDS:
            return None
        raise CatalogDataError(f"карточка {name}: {CATALOG_ROW_TEXT_BLANK}")
    return require_text(value, where=f"карточка {name}", word=CATALOG_ROW_TEXT_BLANK)


def _optional_moment(name: str, value: object) -> datetime | None:
    """Необязательный момент ряда: `None` законно, наивный момент — испорченный ряд."""
    return require_optional_moment(value, where=f"карточка {name}")


# --- проверки -------------------------------------------------------------------------------


def card_metadata_gap(
    card: InstrumentCard, *, group: str = CATALOG_FIELD_GROUP_COMPUTATION
) -> CardGap:
    """Каких обязательных полей группы не хватает (`REQ-instrument-catalog-01`).

    Группа закрыта перечнем `CARD_FIELD_GROUPS`: «расчёт_заявки» — три поля `§6.1` п. 9,
    «допуск» — поля четырёх измеримых признаков whitelist. Чужая группа — отказ вызова,
    а не «полей не нашли».
    """
    if group not in CARD_FIELD_GROUPS:
        raise CatalogSetupError(f"группа полей: {CATALOG_ARG_FIELD_UNKNOWN} ({group})")
    missing: list[str] = []
    for name in CARD_FIELD_GROUPS[group]:
        if card.field_value(name) is None:
            missing.append(name)
    if missing:
        return CardGap(
            verdict=CATALOG_CARD_FIELDS_MISSING, group=group, missing_fields=tuple(missing)
        )
    return CardGap(verdict=CATALOG_CARD_FIELDS_COMPLETE, group=group, missing_fields=())


def metadata_freshness(card: InstrumentCard, *, now: datetime) -> MetadataFreshness:
    """Живут ли расчётные метаданные карточки (`REQ-instrument-catalog-02`).

    «Без повторного подтверждения» — значит, что возраст считается от момента подтверждения.
    Если момента подтверждения у ряда нет, возраст не измерен, а «не измерено» не бывает
    «свежо» (приём `ADR-085` п. 4): такой расчёт заявок не используется.
    """
    moment = require_argument_moment(now, where="возраст карточки: now")
    limit = timedelta(hours=CATALOG_METADATA_MAX_AGE_HOURS)
    if card.confirmed_at is None:
        return MetadataFreshness(
            verdict=CATALOG_METADATA_CONFIRMATION_UNMEASURED, age=None, max_age=limit
        )
    if card.confirmed_at > moment:
        raise CatalogDataError(
            f"карточка confirmed_at: {CATALOG_ROW_VALUE_UNKNOWN} (момент подтверждения в будущем)"
        )
    age = moment - card.confirmed_at
    verdict = CATALOG_METADATA_STALE_24H if age > limit else CATALOG_METADATA_FRESH
    return MetadataFreshness(verdict=verdict, age=age, max_age=limit)


def refresh_decision(
    card: InstrumentCard, *, now: datetime, signals: tuple[str, ...] = ()
) -> RefreshDecision:
    """Пора ли обновлять карточку: по расписанию (`раз в 6 ч`) или по событию.

    Событийных родов ровно два — «инструмент не найден» и «недоступен» (`REQ-instrument-
    catalog-02`), и любое из них обновляет карточку независимо от возраста. Неизвестный род
    сигнала — отказ вызова: опечатка в имени события не должна выглядеть «сигнала не было».
    """
    moment = require_argument_moment(now, where="обновление каталога: now")
    named: list[str] = []
    for signal in signals:
        if signal not in CATALOG_REFRESH_SIGNALS:
            raise CatalogSetupError(f"сигнал обновления: {CATALOG_ARG_SIGNAL_UNKNOWN} ({signal})")
        if signal not in named:
            named.append(signal)
    limit = timedelta(hours=CATALOG_REFRESH_HOURS)
    if named:
        return RefreshDecision(
            verdict=CATALOG_REFRESH_BY_EVENT,
            signals=tuple(named),
            age=None,
            refresh_after=limit,
        )
    if card.confirmed_at is None:
        return RefreshDecision(
            verdict=CATALOG_REFRESH_DUE, signals=(), age=None, refresh_after=limit
        )
    if card.confirmed_at > moment:
        raise CatalogDataError(
            f"карточка confirmed_at: {CATALOG_ROW_VALUE_UNKNOWN} (момент подтверждения в будущем)"
        )
    age = moment - card.confirmed_at
    verdict = CATALOG_REFRESH_DUE if age >= limit else CATALOG_REFRESH_NOT_DUE
    return RefreshDecision(verdict=verdict, signals=(), age=age, refresh_after=limit)


# --- результаты -----------------------------------------------------------------------------


@dataclass(frozen=True)
class CardGap:
    """Вердикт о полноте полей группы и названные недостающие поля."""

    verdict: str
    group: str
    missing_fields: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.verdict not in CATALOG_CARD_GAP_VERDICTS:
            raise CatalogSetupError(f"CardGap: {CATALOG_ROW_VALUE_UNKNOWN} ({self.verdict})")
        if self.group not in CARD_FIELD_GROUPS:
            raise CatalogSetupError(f"CardGap: {CATALOG_ARG_FIELD_UNKNOWN} ({self.group})")
        for name in self.missing_fields:
            if name not in CARD_FIELD_ROLES:
                raise CatalogSetupError(f"CardGap: {CATALOG_ARG_FIELD_UNKNOWN} ({name})")
        complete = self.verdict == CATALOG_CARD_FIELDS_COMPLETE
        if complete != (not self.missing_fields):
            raise CatalogDataError(
                f"CardGap: {CATALOG_ROW_VALUE_UNKNOWN} (вердикт и число недостающих полей)"
            )
        if self.verdict == CATALOG_CARD_FIELDS_MISSING and not set(self.missing_fields) <= set(
            CARD_FIELD_GROUPS[self.group]
        ):
            raise CatalogDataError(
                f"CardGap: {CATALOG_ROW_KEY_MISMATCH} (поле вне названной группы)"
            )


@dataclass(frozen=True)
class MetadataFreshness:
    """Возраст карточки против потолка в 24 ч; возраст — `timedelta`, не секунды."""

    verdict: str
    age: timedelta | None
    max_age: timedelta

    def __post_init__(self) -> None:
        if self.verdict not in CATALOG_FRESHNESS_VERDICTS:
            raise CatalogSetupError(f"MetadataFreshness: {CATALOG_ROW_VALUE_UNKNOWN}")
        if self.max_age != timedelta(hours=CATALOG_METADATA_MAX_AGE_HOURS):
            raise CatalogDataError(f"MetadataFreshness: {CATALOG_ROW_VALUE_UNKNOWN} (потолок)")
        measured = self.verdict != CATALOG_METADATA_CONFIRMATION_UNMEASURED
        if measured != (self.age is not None):
            raise CatalogDataError(
                f"MetadataFreshness: {CATALOG_ROW_VALUE_UNKNOWN} (возраст и вердикт)"
            )
        if self.age is not None and self.age < timedelta(0):
            raise CatalogDataError(f"MetadataFreshness: {CATALOG_ROW_MOMENT_REVERSED}")
        if self.verdict == CATALOG_METADATA_STALE_24H and not (
            self.age is not None and self.age > self.max_age
        ):
            raise CatalogDataError(
                f"MetadataFreshness: {CATALOG_ROW_VALUE_UNKNOWN} (связь вердикта)"
            )
        if self.verdict == CATALOG_METADATA_FRESH and not (
            self.age is not None and self.age <= self.max_age
        ):
            raise CatalogDataError(
                f"MetadataFreshness: {CATALOG_ROW_VALUE_UNKNOWN} (связь вердикта)"
            )


@dataclass(frozen=True)
class RefreshDecision:
    """Решение об обновлении каталога: событие, срок или «ещё рано»."""

    verdict: str
    signals: tuple[str, ...]
    age: timedelta | None
    refresh_after: timedelta

    def __post_init__(self) -> None:
        if self.verdict not in CATALOG_REFRESH_VERDICTS:
            raise CatalogSetupError(f"RefreshDecision: {CATALOG_ROW_VALUE_UNKNOWN}")
        for signal in self.signals:
            if signal not in CATALOG_REFRESH_SIGNALS:
                raise CatalogSetupError(f"RefreshDecision: {CATALOG_ARG_SIGNAL_UNKNOWN} ({signal})")
        if self.refresh_after != timedelta(hours=CATALOG_REFRESH_HOURS):
            raise CatalogDataError(f"RefreshDecision: {CATALOG_ROW_VALUE_UNKNOWN} (срок)")
        by_event = self.verdict == CATALOG_REFRESH_BY_EVENT
        if by_event != bool(self.signals):
            raise CatalogDataError(
                f"RefreshDecision: {CATALOG_ROW_KEY_MISMATCH} (вердикт события и сигналы)"
            )


__all__ = [
    "CARD_ADMISSION_FIELDS",
    "CARD_COMPUTATION_FIELDS",
    "CARD_FIELDS",
    "CARD_FIELD_GROUPS",
    "CARD_FIELD_KINDS",
    "CARD_FIELD_ROLES",
    "CARD_KIND_NAMES",
    "CARD_LEGACY_FIELDS",
    "CARD_NULLABLE_FIELDS",
    "CARD_ROLE_NAMES",
    "CARD_TZ35_TOKENS",
    "CARD_TZ35_TOKENS_UNMODELED",
    "CARD_TZ35_TO_FIELD",
    "CARD_TZ43_COLUMNS",
    "CARD_TZ43_COLUMNS_UNMODELED",
    "CARD_TZ43_TO_FIELD",
    "CATALOG_CARD_FIELDS_COMPLETE",
    "CATALOG_CARD_FIELDS_MISSING",
    "CATALOG_CARD_GAP_VERDICTS",
    "CATALOG_EVENT_INSTRUMENT_NOT_FOUND",
    "CATALOG_EVENT_INSTRUMENT_UNAVAILABLE",
    "CATALOG_FIELD_GROUP_ADMISSION",
    "CATALOG_FIELD_GROUP_COMPUTATION",
    "CATALOG_FRESHNESS_VERDICTS",
    "CATALOG_METADATA_CONFIRMATION_UNMEASURED",
    "CATALOG_METADATA_FRESH",
    "CATALOG_METADATA_MAX_AGE_HOURS",
    "CATALOG_METADATA_STALE_24H",
    "CATALOG_REFRESH_BY_EVENT",
    "CATALOG_REFRESH_DUE",
    "CATALOG_REFRESH_HOURS",
    "CATALOG_REFRESH_NOT_DUE",
    "CATALOG_REFRESH_SIGNALS",
    "CATALOG_REFRESH_VERDICTS",
    "CardGap",
    "InstrumentCard",
    "MetadataFreshness",
    "RefreshDecision",
    "card_metadata_gap",
    "metadata_freshness",
    "refresh_decision",
]
