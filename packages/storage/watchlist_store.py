"""Носитель строк набора наблюдения (`watchlist`): пару держит база, повтор читается исходом,
а момент добавления не переписывается молча.

Задача `T-208`, срез `R1`. Оформление —
`docs/adr/ADR-132-watchlist-rows-carrier-pair-constraint-and-cascade-entry-gate.md`.
Отношение (`migrations/versions/0018_watchlist_rows.py`; эскиз `TZ §4.3`, страница раздела
`§9.3` п. 18) читается и правится **только** этим модулем: у вызывающего слоя нет права
собирать `INSERT`/`DELETE` самостоятельно, иначе правило «одна строка наблюдения на пару
«учётная запись + инструмент»» живало бы в двух местах (приёмы `ADR-098` п. 5, `ADR-105` п. 5,
`ADR-107` п. 5, `ADR-114` п. 5, `ADR-127` п. 5).

Что решает носитель и чего он **не** решает:

- **«наблюдение уже есть» — состояние, а не ошибка.** Повторная доставка той же пары читается
  **вердиктом** (`WATCHLIST_ENTRY_KEPT`) с причиной, а не исключением и не вторым рядом: повтор
  называет база своим ограничением `uq_watchlist_user_id_uid`, а оператор вставки построен так,
  что конфликта не происходит вовсе (`ON CONFLICT ON CONSTRAINT … DO NOTHING` — цель названа
  именем этой охраны, `WATCHLIST_PAIR_CONFLICT_TARGET_TEXT`). У носителя нет права решать, что
  такое повтор, по собственной памяти или по времени (приём `ADR-114` п. 4, `ADR-127` п. 4);
- **момент добавления не переписывается.** Та же пара с другим `added_at` даёт вердикт «набор не
  изменился» с отдельной причиной `WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN`: хранимый момент остаётся
  тем, что выставила первая доставка. Причина названа отдельно от «пришли ровно те же значения»,
  иначе вызывающий слой не отличил бы «доставка совпала» от «доставка принесла другой момент, а
  носитель его не стал править» (`ADR-132` п. 6);
- **снять наблюдение законно, и это удаление ряда, а не вторая строка-отмена.** `§9.3` п. 18
  требует «добавить/убрать инструмент»; момента снятия эскиз `§4.3` не держит, поэтому второго
  момента срез не заводит, а отношение **не** входит в `APPEND_ONLY_TABLES`
  (`packages/storage/base.py` не тронут) и получает полный `DML` п. 3.7
  `deploy/postgres/roles.sql` (`ADR-132` п. 7). Снятый ряд возвращается в исходе как
  доказательство того, что именно снято;
- **допуск, страница и журнал — не этот слой.** Ярус `TIER_*` решает охрана маршрута (`ADR-065`,
  `ADR-070`), страницу раздела `§9.3` п. 18 этот срез не заводит, а имени события наблюдения в
  закрытом реестре журнала `§8.7` нет — и завести его этот срез не вправе: реестр
  `packages/identity/audit.py` сверяется с текстом ТЗ **в обе стороны** (`ADR-094`, `ADR-113`),
  поэтому имя появляется только правкой `TZ §8.7`, то есть решением заказчика. Носитель **не
  пишет** строку журнала и ни на неё не ссылается: в отличие от подтверждений оператора
  (`ADR-114`), где ряд — доказательство согласия оператора, ряд наблюдения — рабочее состояние
  пользователя, и связка «ряд и доказательство одним вызовом» здесь нечем не обеспечивается без
  выдуманного имени. Названо `ADR-132` п. 8 и позицией заказчику (`docs/HANDOFF.md §4`);
- **`UPDATE` у роли есть, а оператора `UPDATE` у носителя нет.** п. 3.7 `roles.sql` выдаёт
  `SELECT/INSERT/UPDATE/DELETE` явным перечнем — по той же конвенции, что п. 3.5 (`instruments`
  получает `DELETE`, которого носитель каталога не исполняет). Сам носитель правку строки не
  исполняет: повтор доставки читается вердиктом, а не обновлением (`ADR-132` п. 6).

Два класса отказа, как во всём слое (`ADR-100` п. 4, `ADR-101` п. 4, `ADR-107` п. 9):
`WatchlistSetupError` — обращение к носителю ошибочно (не тот тип аргумента, наивный момент,
пустой `uid`, потолок чтения не того размера); `WatchlistDataError` — расхождение данных или
отказ базы (охрана не пустила, ряд исчез, второй счётчик не сошёлся). Второго способа сказать
«это не тот случай» в модуле нет.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Final, NoReturn
from uuid import UUID

from sqlalchemy import Select, delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.sql.dml import ReturningDelete, ReturningInsert

from packages.common.ids import uuid7
from packages.storage.models import WatchlistRecord
from packages.storage.watchlist_names import (
    WATCHLIST_GUARD_NAMES,
    WATCHLIST_PAIR_UNIQUE_NAME,
    WATCHLIST_PRIMARY_KEY_NAME,
    WATCHLIST_RELATION_NAME,
    WATCHLIST_UID_CHECK_NAME,
    WATCHLIST_UID_CHECK_TEXT,
    WATCHLIST_USER_FK_NAME,
)

# --- границы носителя ---------------------------------------------------------------

#: Потолок одного обращения чтения. Это число реализации, а не требование ТЗ (в ТЗ плотность
#: страницы раздела `§9.3` п. 18 не описана): второй копией этого числа у вызывающего слоя
#: быть не может — приём `ADR-049` (`ACCOUNTS_LIST_LIMIT`) и `ADR-048` (`JOURNAL_PAGE_ROWS`).
#: Страницы раздела не заведено, и число заводится здесь, чтобы у будущего окна чтения был один
#: держатель.
WATCHLIST_ROWS_LIMIT_MAX: Final = 200

#: Низ потолка чтения: `limit(0)` читал бы пустой набор молча, а «набора нет» отличался бы от
#: «прочитать не смогли».
WATCHLIST_ROWS_LIMIT_MIN: Final = 1

#: Колонок тела ровно три — табличная половина эскиза `§4.3` без служебного `id`: сверка
#: «счёт до / счёт после» и разбор перечитанного ряда идут по этому кортежу, а не по трём
#: разным полям (приём `ADR-114` п. 5, `ADR-127` п. 5).
WATCHLIST_BODY_COLUMNS: Final[tuple[str, ...]] = ("user_id", "uid", "added_at")

#: Колонки ключевой пары: те же два имени, из которых ревизия `0018` разворачивает охрану
#: `uq_watchlist_user_id_uid` табличной конвенцией, — второго перечня колонок пары нет.
WATCHLIST_KEY_COLUMNS: Final[tuple[str, ...]] = ("user_id", "uid")

#: Имена колонок, по которым читается порядок набора: `(added_at, id)`. Разрешающая колонка
#: `id` обязательна, иначе две выборки одного набора расходятся при равных моментах добавления
#: (приём `ADR-049` про порядок `ORDER BY created_at, id`).
WATCHLIST_ORDER_COLUMNS: Final[tuple[str, ...]] = ("added_at", "id")

# --- коды состояний базы, по которым нарушение называется охраной ---------------------

SQLSTATE_UNIQUE_VIOLATION: Final = "23505"
SQLSTATE_CHECK_VIOLATION: Final = "23514"
SQLSTATE_REFERRAL_VIOLATION: Final = "23503"
SQLSTATE_NOT_NULL_VIOLATION: Final = "23502"

#: Коды, при которых нарушение обязано называться именем ограничения из закрытого перечня
#: `WATCHLIST_GUARD_NAMES` (приём `ADR-105` п. 6, `ADR-114` п. 4, `ADR-127` п. 9).
CONSTRAINT_SQLSTATES: Final[frozenset[str]] = frozenset(
    {
        SQLSTATE_UNIQUE_VIOLATION,
        SQLSTATE_CHECK_VIOLATION,
        SQLSTATE_NOT_NULL_VIOLATION,
        SQLSTATE_REFERRAL_VIOLATION,
    }
)

# --- слова отказа носителя: значение обязано равняться имени -------------------------

#: Аргумент глагола — не `UUID`: идентификатор учётной записи не выводится из строки. Одно слово
#: на оба рода (запись и чтение): отказ в аргументе — ошибочное обращение, и второго словаря
#: тех же строк в модуле быть не может (`ADR-071` п. 4).
WATCHLIST_ARG_ACCOUNT_FORM: Final = "WATCHLIST_ARG_ACCOUNT_FORM"
#: Аргумент глагола — не `str`.
WATCHLIST_ARG_UID_FORM: Final = "WATCHLIST_ARG_UID_FORM"
#: `uid` пуст или из одних пробелов: строка наблюдения с пустым опознавателем не отвечает ни на
#: какой вопрос. База держит `ck_watchlist_uid_not_blank` (её текст — `WATCHLIST_UID_CHECK_TEXT`,
#: `uid <> ''`), и это второй счёт, а не единственный: носитель отсекает и «из пробелов», чего
#: база не держит намеренно — окно длины и «пробельный» домен у `uid` в `§4.3` нет, и заводить
#: их здесь раньше, чем у каталога `instruments`, значило бы принять другой `uid` в каталог и не
#: принять в набор (`ADR-132` п. 5).
WATCHLIST_ARG_UID_BLANK: Final = "WATCHLIST_ARG_UID_BLANK"
#: Момент добавления не передан. Заводского `now()` у колонки нет (`§2.7`; приём `confirmed_at`
#: `ADR-114` п. 2, `captured_at` `ADR-107` п. 4): значение обязан назвать вызывающий слой, иначе
#: «добавлено» стало бы утверждением о времени записи, а не о выборе пользователя.
WATCHLIST_ARG_MOMENT_MISSING: Final = "WATCHLIST_ARG_MOMENT_MISSING"
#: Момент добавления — не `datetime`, в том числе текстовое написание: форма дефекта называется
#: своим словом, а порядок ветвей («текст» → «не `datetime`» → «пояса нет») заперт реестром
#: `WATCHLIST_MOMENT_GUARD_ORDER` — приём `ADR-110`.
WATCHLIST_ARG_MOMENT_NOT_DATETIME: Final = "WATCHLIST_ARG_MOMENT_NOT_DATETIME"
#: Момент добавления без пояса: `added_at` — `timestamptz`, и наивное значение база дополнила бы
#: поясом сессии: один и тот же вызов на разных узлах дал бы разные строки (приём `ADR-099`,
#: `ADR-114`, `ADR-127`).
WATCHLIST_ARG_MOMENT_NOT_AWARE: Final = "WATCHLIST_ARG_MOMENT_NOT_AWARE"
#: Потолок чтения — не `int`.
WATCHLIST_ARG_LIMIT_FORM: Final = "WATCHLIST_ARG_LIMIT_FORM"
#: Потолок чтения вне коридора `WATCHLIST_LIMIT_MIN … WATCHLIST_LIMIT_MAX`. Отказ происходит до
#: обращения к базе: «прочитали столько, сколько просили», не должно выглядеть как «прочитали
#: всё», и отрицательный `LIMIT` база отвергает текстом, который скрыл бы причину (`ADR-049`).
WATCHLIST_ARG_LIMIT_RANGE: Final = "WATCHLIST_ARG_LIMIT_RANGE"

#: Охрана `fk_watchlist_user_id_users` (`WATCHLIST_USER_FK_NAME`): учётной записи нет в `users`.
#: Строка наблюдения без владельца невозможна: её увидел бы чужой набор, а каскад снятия не с
#: чего было бы начинать (`ADR-132` п. 4).
WATCHLIST_ACCOUNT_ROW_ABSENT: Final = "WATCHLIST_ACCOUNT_ROW_ABSENT"
#: Охрана `ck_watchlist_uid_not_blank` (`WATCHLIST_UID_CHECK_NAME`) **отказала в записи**: база
#: не пустила пустой `uid`. Ветвь защиты предикатом схемы, а не единственным контролем:
#: аргумент отсекается словом `WATCHLIST_ARG_UID_BLANK` до всякой базы, и снять защиту схемы
#: означало бы принять пустой `uid` от другого писателя (приём `ADR-105` п. 15: запас называется
#: тем, что он запас; слово с производителем — находка `ADR-105` п. 14).
WATCHLIST_ROW_UID_BLANK: Final = "WATCHLIST_ROW_UID_BLANK"
#: Охрана `pk_watchlist` (`WATCHLIST_PRIMARY_KEY_NAME`): повтор идентификатора ряда.
#: Производителя у неё в носителе нет — `id` выдаёт `uuid7` и заводского значения у колонки нет,
#: — и это названо: слово нужно разбору, чтобы нарушение ключа не подменялось словом пары
#: («набор не изменился») при другом писателе ряда. Измеряется оффлайн подставным отказом базы
#: с этим именем охраны (приём `ADR-115` про подставного сканера и `ADR-128` про подставный
#: перечень).
WATCHLIST_ROW_ID_CONFLICT: Final = "WATCHLIST_ROW_ID_CONFLICT"
#: Пустой `uid` стоит в **прочитанном** ряде: база держит отношение, а ряд пуст. Отличие от
#: `WATCHLIST_ROW_UID_BLANK` — в месте отказа: это слово о прочитанном ряде (дефект данных), то
#: — об отказе вставки (приём `ADR-107` п. 9).
WATCHLIST_READ_ROW_UID_BLANK: Final = "WATCHLIST_READ_ROW_UID_BLANK"
#: Прочитанный ряд принадлежит не той учётной записи, о которой спрашивали: предикат чтения
#: разошёлся с содержимым ряда, и «набор учётной записи» стал бы набором чужих строк.
WATCHLIST_READ_ROW_OWNER_DIVERGED: Final = "WATCHLIST_READ_ROW_OWNER_DIVERGED"
#: Прочитанный ряд не отвечает форме (`added_at` без значения или без пояса): носитель обязан
#: назвать дефект ряда, а не выдать его как «набор есть» и не подменить пустотой (приём
#: `ADR-116`: «не прочитано» ≠ «незакрыто»).
WATCHLIST_READ_ROW_FORM: Final = "WATCHLIST_READ_ROW_FORM"
#: Глагол не тронул ни одного ряда там, где обязан тронуть ровно один: ряд сняли между чтением
#: пары и оператором. Второй счёт — `RETURNING`, а не `rowcount` (находка `ADR-127` п. 13:
#: счёт перехода читают из `RETURNING`, исполнитель навешивает `.returning()`).
WATCHLIST_WRITE_COUNT_DIVERGED: Final = "WATCHLIST_WRITE_COUNT_DIVERGED"
#: После оператора перечитка не нашла ряда, который только что опубликовала вставка.
WATCHLIST_ROW_VANISHED: Final = "WATCHLIST_ROW_VANISHED"
#: У пары читается больше одного ряда, хотя база держит `uq_watchlist_user_id_uid`: охрана
#: снята (репер базы отстаёт от головы кода — прецедент `ADR-127` п. 9), и «набор» перестал бы
#: быть набором. Отказ обязан называться: молча показать первую строку означало бы выдать
#: дефект отношения за состояние пользователя.
WATCHLIST_PAIR_ROWS_MULTIPLIED: Final = "WATCHLIST_PAIR_ROWS_MULTIPLIED"
#: После `DELETE` ряд пары продолжает читаться: оператор отработал, а состояние не изменилось.
#: Счёт «сколько рядов у пары» — независимый второй счётчик (`count_watchlist_rows` по паре), а
#: не перечитка того же `SELECT` (приём `ADR-114` п. 6: «прочитан второй независимой счётчик»).
#
#: Охрана пары пустила нарушение **на операторе**: цель `ON CONFLICT ON CONSTRAINT`
#: разошлась с именем охраны пары, и повторная доставка дошла до базы. Это расхождение
#: носителя со своим оператором, а не состояние «уже есть»: обычное «уже есть» гасится
#: `DO NOTHING` и называется вердиктом. Слово имеет производителя — явной ветвью в
#: `_db_error_words`, и измерено оффлайн-пробой с подставным отказом базы под этим именем
#: (находка `ADR-105` п. 14: слово без производителя красит контракт, а не живёт в
#: перечне; `WATCHLIST_CONSTRAINT_UNRECOGNIZED` при этом остаётся словом про имена,
#: которые носителю не знакомы).
WATCHLIST_PAIR_CONFLICT_AT_OPERATOR: Final = "WATCHLIST_PAIR_CONFLICT_AT_OPERATOR"

WATCHLIST_REMOVE_ROW_STILL_THERE: Final = "WATCHLIST_REMOVE_ROW_STILL_THERE"
#: Перечитанный ряд разошёлся с рядом, который писал оператор (три колонки тела по
#: `WATCHLIST_BODY_COLUMNS`).
WATCHLIST_ROW_BODY_DIVERGED: Final = "WATCHLIST_ROW_BODY_DIVERGED"
#: Исход построен не по закрытому правилу «вердикт ↔ причина ↔ есть ли прочитанный ряд». Ветвь
#: — страховка самого носителя (ряд `__post_init__`), и она измерена оффлайн-пробой, а не
#: объявлена недостижимой: молчаливый исход хуже отказа (приём `ADR-109` про запертые
#: недостижимые страховки и `ADR-105` п. 14 про мёртвые слова).
WATCHLIST_WRITE_OUTCOME_FORM: Final = "WATCHLIST_WRITE_OUTCOME_FORM"
#: Нарушение базы названо, но его имя вне закрытого перечня охран отношения.
WATCHLIST_CONSTRAINT_UNRECOGNIZED: Final = "WATCHLIST_CONSTRAINT_UNRECOGNIZED"
#: Отказ базы вне перечня имён охран (чужое ограничение, чужой код состояния) при операторе.
WATCHLIST_WRITE_FAILED: Final = "WATCHLIST_WRITE_FAILED"
#: Отказ базы при чтении — дефект обращения, а не дефект ряда: при отставшем репере базы именно
#: чтение отказывает первым (`relation "watchlist" does not exist`), и подмена словом оператора
#: потеряла бы этот признак (приём `ADR-127` п. 9).
WATCHLIST_READ_FAILED: Final = "WATCHLIST_READ_FAILED"

# --- вердикты и причины исходов ----------------------------------------------------

#: Вставка опубликовала ряд: наблюдения этой пары раньше не было.
WATCHLIST_ENTRY_ADDED: Final = "WATCHLIST_ENTRY_ADDED"
#: Повтор той же пары: ряд остался, момент не переписан.
WATCHLIST_ENTRY_KEPT: Final = "WATCHLIST_ENTRY_KEPT"
#: Ряд пары снят оператором `DELETE`.
WATCHLIST_ROW_REMOVED: Final = "WATCHLIST_ROW_REMOVED"
#: Снимать нечего: пары в наборе нет. Отказом не называется — это состояние набора (приём
#: `ADR-114` п. 3, `ADR-127` п. 4: «это уже снято» — состояние, а не ошибка обращения).
WATCHLIST_ROW_ABSENT: Final = "WATCHLIST_ROW_ABSENT"

#: Первая доставка пары: вставка тронула ровно один ряд.
WATCHLIST_ADDED_NEW_ROW: Final = "WATCHLIST_ADDED_NEW_ROW"
#: Доставка совпала с хранимым рядом по всем трём колонкам тела.
WATCHLIST_KEPT_SAME_BODY: Final = "WATCHLIST_KEPT_SAME_BODY"
#: Доставка той же пары принесла **другой** `added_at`, и носитель его не записал. Причина
#: названа отдельно: «набор не изменился» здесь — следствие правила `ADR-132` п. 6, а не
#: совпадения значений.
WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN: Final = "WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN"
#: До оператора ряд пары читался, после — его нет, и снят он был этим вызовом.
WATCHLIST_REMOVED_EXISTING_ROW: Final = "WATCHLIST_REMOVED_EXISTING_ROW"
#: До оператора ряд пары не читался: оператор `DELETE` не исполнялся вовсе — писать удаление
#: несуществующей пары значит трогать транзакцию без необходимости.
WATCHLIST_ABSENT_PAIR_NO_ROW: Final = "WATCHLIST_ABSENT_PAIR_NO_ROW"

# --- закрытые перечни ---------------------------------------------------------------

#: Имена охран отношения, разбор которых держит носитель, — включая имя уникальной пары: оно
#: нужно разбору как опознаваемый токен (когда драйвер не заполняет `diag.constraint_name`) и
#: как цель `ON CONFLICT` (прецедент `CLOSURE_GUARD_NAMES`, `ADR-114` п. 4). Порядок перечня
#: фиксирован и сверяется с деревом контрактом (`ADR-128` п. 6: закрытые реестры имён).
#:
#: При этом имени пары **нет** в `WATCHLIST_GUARD_WORD_BY_NAME`: её срабатывание — не отказ, а
#: состояние «наблюдение уже есть», и описывает его вердикт, а не слово отказа. Слово отказа для
#: пары было бы мёртвым элементом перечня — ровно находка `ADR-105` п. 14 про
#: `RISK_EVENT_RECORD_CODE_MISMATCH`.
#: Какое слово означает каждая знакомая охрана. Закрытость пары «имя ↔ слово» держит контракт:
#: снятие строки красит CI, а не лишает разбор слова (приём `ADR-111` п. 4, `ADR-128` п. 6).
WATCHLIST_GUARD_WORD_BY_NAME: Final[dict[str, str]] = {
    WATCHLIST_UID_CHECK_NAME: WATCHLIST_ROW_UID_BLANK,
    WATCHLIST_USER_FK_NAME: WATCHLIST_ACCOUNT_ROW_ABSENT,
    WATCHLIST_PRIMARY_KEY_NAME: WATCHLIST_ROW_ID_CONFLICT,
}

#: Текст цели `ON CONFLICT` — то же значение, что имя уникальной пары: оператор обязан
#: целеуказывать именно на охрану пары, иначе `DO NOTHING` молча пропустил бы нарушение другой
#: охраны (например `pk_watchlist`), а вердикт «набор не изменился» оказался бы правдой про
#: другой отказ. Голое `ON CONFLICT DO NOTHING` без цели в этом модуле запрещено контрактом.
WATCHLIST_PAIR_CONFLICT_TARGET_TEXT: Final = WATCHLIST_PAIR_UNIQUE_NAME

#: Порядок ветвей охраны момента — часть правила (приём `ADR-110`, `MOMENT_GUARD_ORDER`):
#: «момента нет» стоит раньше всех, потому что отсутствующий аргумент не обязан быть ни строкой,
#: ни `datetime`; текстовое написание отсекается раньше проверки «не `datetime`» — `str` не
#: проходит её, и перестановка ветвей лишила бы отказа своей формы, а текстовая ветвь называет
#: то же слово, что и ветвь формы (слову «текст» здесь нечего добавить к «не `datetime`»);
#: пояс проверяется последним, потому что у `datetime` он может отсутствовать.
WATCHLIST_MOMENT_GUARD_ORDER: Final[tuple[str, ...]] = (
    WATCHLIST_ARG_MOMENT_MISSING,
    WATCHLIST_ARG_MOMENT_NOT_DATETIME,
    WATCHLIST_ARG_MOMENT_NOT_AWARE,
)

#: Слова отказа записи. Каждое обязано выставляться хотя бы одной ветвью (прецедент `ADR-099` п. 6,
#: `ADR-105` п. 14, `ADR-127` п. 9): слово без производителя красит контракт, а не живёт в
#: перечне «на всякий случай».
WATCHLIST_WRITE_REFUSALS: Final[tuple[str, ...]] = (
    WATCHLIST_ARG_ACCOUNT_FORM,
    WATCHLIST_ARG_UID_FORM,
    WATCHLIST_ARG_UID_BLANK,
    WATCHLIST_ARG_MOMENT_MISSING,
    WATCHLIST_ARG_MOMENT_NOT_DATETIME,
    WATCHLIST_ARG_MOMENT_NOT_AWARE,
    WATCHLIST_ACCOUNT_ROW_ABSENT,
    WATCHLIST_ROW_UID_BLANK,
    WATCHLIST_ROW_ID_CONFLICT,
    WATCHLIST_PAIR_CONFLICT_AT_OPERATOR,
    WATCHLIST_WRITE_COUNT_DIVERGED,
    WATCHLIST_ROW_VANISHED,
    WATCHLIST_PAIR_ROWS_MULTIPLIED,
    WATCHLIST_REMOVE_ROW_STILL_THERE,
    WATCHLIST_ROW_BODY_DIVERGED,
    WATCHLIST_WRITE_OUTCOME_FORM,
    WATCHLIST_CONSTRAINT_UNRECOGNIZED,
    WATCHLIST_WRITE_FAILED,
)

#: Слова отказа чтения. Отделены от отказа записи намеренно: у чтения нет права менять
#: состояние, и «не смог прочитать» не должно выглядеть как «отказал в добавлении»
#: (приём `ADR-107` п. 9, `ADR-114` п. 9).
WATCHLIST_READ_REFUSALS: Final[tuple[str, ...]] = (
    WATCHLIST_ARG_ACCOUNT_FORM,
    WATCHLIST_ARG_UID_FORM,
    WATCHLIST_ARG_UID_BLANK,
    WATCHLIST_ARG_LIMIT_FORM,
    WATCHLIST_ARG_LIMIT_RANGE,
    WATCHLIST_READ_ROW_UID_BLANK,
    WATCHLIST_READ_ROW_OWNER_DIVERGED,
    WATCHLIST_READ_ROW_FORM,
    WATCHLIST_READ_FAILED,
)

#: Все слова модуля одним перечнем: род («запись»/«чтение») решает отображение
#: `WATCHLIST_REFUSAL_KIND`, а не второй словарь тех же строк (запрет второго словаря —
#: `ADR-071` п. 4). Общее число слов сверяется контрактом знаком равенства с замером.
WATCHLIST_ALL_REFUSALS: Final[tuple[str, ...]] = tuple(
    dict.fromkeys(WATCHLIST_WRITE_REFUSALS + WATCHLIST_READ_REFUSALS)
)

#: Род каждого слова отказа. Состав закрыт контрактом (снятие слова красит гейт).
WATCHLIST_REFUSAL_KIND: Final[dict[str, str]] = {
    слово: "запись" for слово in WATCHLIST_WRITE_REFUSALS
} | {слово: "чтение" for слово in WATCHLIST_READ_REFUSALS}

#: Вердикты глаголов — закрытый перечень из четырёх.
WATCHLIST_WRITE_VERDICTS: Final[tuple[str, ...]] = (
    WATCHLIST_ENTRY_ADDED,
    WATCHLIST_ENTRY_KEPT,
    WATCHLIST_ROW_REMOVED,
    WATCHLIST_ROW_ABSENT,
)

#: Причины вердиктов — закрытый перечень из пяти: у вердикта «не тронуто» их две, и различие
#: между ними («совпало» / «не стали переписывать») — суть правила `ADR-132` п. 6.
WATCHLIST_WRITE_REASONS: Final[tuple[str, ...]] = (
    WATCHLIST_ADDED_NEW_ROW,
    WATCHLIST_KEPT_SAME_BODY,
    WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN,
    WATCHLIST_REMOVED_EXISTING_ROW,
    WATCHLIST_ABSENT_PAIR_NO_ROW,
)

#: Какой вердикт какой причиной описывается. Лишняя причина у вердикта и пропущенная — обе красят
#: контракт, а исход обязан называть причину из своей половины (приём `ADR-127` п. 5,
#: `ADR-128` п. 6: `KS_STORE_VERDICT_VALUES_128`).
WATCHLIST_VERDICT_REASONS: Final[dict[str, tuple[str, ...]]] = {
    WATCHLIST_ENTRY_ADDED: (WATCHLIST_ADDED_NEW_ROW,),
    WATCHLIST_ENTRY_KEPT: (WATCHLIST_KEPT_SAME_BODY, WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN),
    WATCHLIST_ROW_REMOVED: (WATCHLIST_REMOVED_EXISTING_ROW,),
    WATCHLIST_ROW_ABSENT: (WATCHLIST_ABSENT_PAIR_NO_ROW,),
}

# --- ошибки ------------------------------------------------------------------------


class WatchlistSetupError(ValueError):
    """Обращение к носителю ошибочно: аргументы не той формы или потолок чтения не того размера."""


class WatchlistDataError(ValueError):
    """Данные разошлись с обещанием носителя: охрана не пустила, ряд исчез, счётчики не сошлись."""


# --- значения, которые возвращает носитель -----------------------------------------


@dataclass(frozen=True)
class WatchlistEntry:
    """Прочитанная строка наблюдения: пара, опознаватель и момент, выставленный приложением.

    `id` входит намеренно: при снятом ограничении пары (`WATCHLIST_PAIR_ROWS_MULTIPLIED`)
    две строки различимы, и разбор видит дефект отношения, а не «тот же ряд дважды» (приём
    `ADR-114` п. 5: `body()` собирается по кортежу имён колонок).
    """

    id: UUID
    user_id: UUID
    uid: str
    added_at: datetime

    def body(self) -> tuple[object, ...]:
        """Кортеж трёх колонок тела — по `WATCHLIST_BODY_COLUMNS`, а не по отдельным полям."""
        return tuple(getattr(self, имя) for имя in WATCHLIST_BODY_COLUMNS)


@dataclass(frozen=True)
class WatchlistWrite:
    """Исход глагола: вердикт, причина, пара и прочитанный ряд (или его отсутствие).

    Правило конструктора закрыто: вердикт из `WATCHLIST_WRITE_VERDICTS`, причина из
    `WATCHLIST_VERDICT_REASONS[вердикт]`, а `entry` обязан быть у трёх вердиктов и обязан
    отсутствовать у `WATCHLIST_ROW_ABSENT` — иначе «снять нечего» выглядело бы снятием.
    Нарушение называется `WATCHLIST_WRITE_OUTCOME_FORM` (страховка самого носителя, измерена
    оффлайн-пробой).
    """

    verdict: str
    reason: str
    user_id: UUID
    uid: str
    entry: WatchlistEntry | None

    def __post_init__(self) -> None:
        if self.verdict not in WATCHLIST_WRITE_VERDICTS:
            _outcome_form(self.verdict, self.reason)
        if self.reason not in WATCHLIST_VERDICT_REASONS[self.verdict]:
            _outcome_form(self.verdict, self.reason)
        if (self.verdict == WATCHLIST_ROW_ABSENT) != (self.entry is None):
            _outcome_form(self.verdict, self.reason)

    def body(self) -> tuple[object, ...] | None:
        """Тело прочитанного ряда — кортеж `WATCHLIST_BODY_COLUMNS`, или `None`.

        Третий независимый счёт (приём `ADR-115` про `ClosureRow.body()`): гейт сверяет состав
        `WATCHLIST_BODY_COLUMNS` с колонками отношения и с текстом охран, а проверка читает
        кортеж, а не три поля по отдельности — иначе снятая колонка из кортежа прошла бы молча.
        """
        return None if self.entry is None else self.entry.body()


def _outcome_form(verdict: str, reason: str) -> NoReturn:
    raise WatchlistDataError(
        f"{WATCHLIST_WRITE_OUTCOME_FORM}: вердикт {verdict!r} с причиной {reason!r} не"
        f" описывается закрытым правилом пары «вердикт ↔ причина ↔ прочитанный ряд»"
    )


# --- тексты операторов: один текст у оффлайна и исполнителя -------------------------


def watchlist_pair_statement(user_id: UUID, uid: str) -> Select[tuple[WatchlistRecord]]:
    """`SELECT` ряда пары — предикат собирает носитель, чтобы оффлайн и исполнитель видели
    один текст (приём `ADR-098` п. 15, `ADR-114` п. 5)."""
    return select(WatchlistRecord).where(
        WatchlistRecord.user_id == user_id, WatchlistRecord.uid == uid
    )


def watchlist_pair_count_statement(user_id: UUID, uid: str) -> Select[tuple[int]]:
    """Независимый второй счётчик: сколько рядов у пары. Отличается от перечитки ряда
    агрегатом (`count`), поэтому «рядов два» читается, а не выводится из одной строки
    (приём `ADR-114` п. 6, `ADR-108` про три счёта)."""
    return (
        select(func.count())
        .select_from(WatchlistRecord)
        .where(WatchlistRecord.user_id == user_id, WatchlistRecord.uid == uid)
    )


def watchlist_rows_statement(user_id: UUID, limit: int) -> Select[tuple[WatchlistRecord]]:
    """`SELECT` набора одной учётной записи: порядок по `(added_at, id)`, потолок — число
    носителя. Разрешающая колонка `id` обязательна (приём `ADR-049`)."""
    return (
        select(WatchlistRecord)
        .where(WatchlistRecord.user_id == user_id)
        .order_by(WatchlistRecord.added_at.asc(), WatchlistRecord.id.asc())
        .limit(limit)
    )


def watchlist_insert_statement(
    *, row_id: UUID, user_id: UUID, uid: str, added_at: datetime
) -> ReturningInsert[tuple[UUID]]:
    """Оператор вставки: `ON CONFLICT ON CONSTRAINT uq_watchlist_user_id_uid DO NOTHING`.

    Повтор пары не доходит до отказа базы: `DO NOTHING` гасит его на охране, названной именем, а
    `RETURNING id` возвращает пустое множество — и это тот же ответ, что вердикт «набор не
    изменился» (приём `ADR-114` п. 5, `ADR-127` п. 13: счёт читается из `RETURNING`). Идентификатор
    ряда подаёт приложение (`uuid7`, `§2.7`): у колонки нет заводского значения, и `nextval` база
    не выдаёт (`ADR-132` п. 3).
    """
    return (
        pg_insert(WatchlistRecord)
        .values(id=row_id, user_id=user_id, uid=uid, added_at=added_at)
        .on_conflict_do_nothing(constraint=WATCHLIST_PAIR_CONFLICT_TARGET_TEXT)
        .returning(WatchlistRecord.id)
    )


def watchlist_remove_statement(user_id: UUID, uid: str) -> ReturningDelete[tuple[UUID]]:
    """Оператор снятия: `DELETE` по паре с `RETURNING id` — доказательство того, какой ряд снят
    (приём `ADR-127` п. 13: счёт перехода читается из `RETURNING`, а не из `rowcount`)."""
    return (
        delete(WatchlistRecord)
        .where(WatchlistRecord.user_id == user_id, WatchlistRecord.uid == uid)
        .returning(WatchlistRecord.id)
    )


# --- вспомогательные проверки -------------------------------------------------------


def _raise(word: str, text: str) -> NoReturn:
    """Отказ по слову: род выбирает вызывающий (страховка вызывается точкой `_raise_refusal`)."""
    raise WatchlistDataError(f"{word}: {text}")


def _raise_setup(word: str, text: str) -> NoReturn:
    raise WatchlistSetupError(f"{word}: {text}")


def _require_account(user_id: object) -> UUID:
    if not isinstance(user_id, UUID):
        _raise_setup(
            WATCHLIST_ARG_ACCOUNT_FORM,
            f"идентификатор учётной записи обязан быть `UUID`, получено {type(user_id).__name__}"
            " — строка не разбирается, иначе «набор учётной записи» читался бы по произвольному"
            " тексту",
        )
    return user_id


def _require_uid(uid: object) -> str:
    if not isinstance(uid, str):
        _raise_setup(
            WATCHLIST_ARG_UID_FORM,
            f"опознаватель инструмента обязан быть `str`, получено {type(uid).__name__}",
        )
    if not uid.strip():
        _raise_setup(
            WATCHLIST_ARG_UID_BLANK,
            f"опознаватель инструмента пуст или из пробелов ({uid!r}): строка наблюдения с ним"
            f" не отвечает на вопрос «какой инструмент»; база держит {WATCHLIST_UID_CHECK_TEXT}"
            f" ({WATCHLIST_UID_CHECK_NAME}) и это второй счёт, а не единственный",
        )
    return uid


def _require_moment(added_at: object) -> datetime:
    """Порядок ветвей заперт `WATCHLIST_MOMENT_GUARD_ORDER` (приём `ADR-110`)."""
    if added_at is None:
        _raise_setup(
            WATCHLIST_ARG_MOMENT_MISSING,
            "момент добавления обязан быть предъявлен вызывающим слоем: у колонки `added_at` нет"
            " заводского `now()` (`§2.7`), иначе «добавлено» стало бы утверждением о времени"
            " записи, а не о выборе пользователя",
        )
    if isinstance(added_at, str):
        _raise_setup(
            WATCHLIST_ARG_MOMENT_NOT_DATETIME,
            f"момент добавления передан текстом ({added_at!r}): текст не разбирается носителем, а"
            " форма дефекта называется своим словом (приём `ADR-110`)",
        )
    if not isinstance(added_at, datetime):
        _raise_setup(
            WATCHLIST_ARG_MOMENT_NOT_DATETIME,
            f"момент добавления обязан быть `datetime`, получено {type(added_at).__name__}",
        )
    if added_at.tzinfo is None or added_at.utcoffset() is None:
        _raise_setup(
            WATCHLIST_ARG_MOMENT_NOT_AWARE,
            "момент добавления без пояса: `added_at` — `timestamptz`, и наивное значение база"
            " дополнила бы поясом сессии — один и тот же вызов дал бы разные строки на разных"
            " узлах (приём `ADR-099`, `ADR-114`)",
        )
    return added_at


def _require_limit(limit: object) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int):
        _raise_setup(
            WATCHLIST_ARG_LIMIT_FORM,
            f"потолок чтения обязан быть `int`, получено {type(limit).__name__}",
        )
    if limit < WATCHLIST_ROWS_LIMIT_MIN or limit > WATCHLIST_ROWS_LIMIT_MAX:
        _raise_setup(
            WATCHLIST_ARG_LIMIT_RANGE,
            f"потолок чтения {limit} вне коридора {WATCHLIST_ROWS_LIMIT_MIN}..."
            f"{WATCHLIST_ROWS_LIMIT_MAX} (число держит только носитель — `ADR-049`)",
        )
    return limit


def _entry_of(row: WatchlistRecord, *, user_id: UUID) -> WatchlistEntry:
    """Прочитанный ряд — значение слоя, с проверкой формы и владельца.

    Пустой `uid`, отсутствующий момент и наивный момент в прочитанном ряде называются словами
    чтения, а не подменяются пустотой: «не прочитано» отличается от «набора нет» (приём
    `ADR-116`, `ADR-107` п. 9).
    """
    if row.user_id != user_id:
        _raise(
            WATCHLIST_READ_ROW_OWNER_DIVERGED,
            f"ряд {row.id} принадлежит учётной записи {row.user_id}, о которой не спрашивали"
            f" ({user_id}): предикат чтения разошёлся с содержимым ряда",
        )
    if not isinstance(row.uid, str) or not row.uid:
        _raise(
            WATCHLIST_READ_ROW_UID_BLANK,
            f"в прочитанном ряде {row.id} пустой опознаватель инструмента: база держит"
            f" {WATCHLIST_UID_CHECK_NAME} ({WATCHLIST_UID_CHECK_TEXT}), а ряд пустой — охрана"
            " снята или репер базы отстаёт от головы кода",
        )
    if row.added_at is None or row.added_at.tzinfo is None or row.added_at.utcoffset() is None:
        _raise(
            WATCHLIST_READ_ROW_FORM,
            f"в прочитанном ряде {row.id} момент добавления отсутствует или без пояса:"
            " порядок набора читается этой колонкой, и молча показать такой ряд значило бы"
            " выдать дефект за состояние пользователя",
        )
    return WatchlistEntry(id=row.id, user_id=row.user_id, uid=row.uid, added_at=row.added_at)


def _db_error_words(error: DBAPIError, *, read: bool = False) -> tuple[str, str, str]:
    """(слово, имя ограничения, текст базы) — разбор держит закрытый перечень имён охран.

    Имя ограничения ищется **только** в `WATCHLIST_GUARD_WORD_BY_NAME`: чужое имя обязано
    называться `WATCHLIST_CONSTRAINT_UNRECOGNIZED`, а не подменяться ближайшим словом
    (приём `ADR-114` п. 4, `ADR-127` п. 9). Сообщение берётся из `diag.message_default`, а не из
    `orig.args`: кортеж аргументов скрыл бы текст диагностики (находка `ADR-128` про `B0024`).
    """
    orig = getattr(error, "orig", None)
    diag = getattr(orig, "diag", None)
    constraint = str(getattr(diag, "constraint_name", None) or "")
    sqlstate = str(getattr(diag, "sqlstate", None) or getattr(orig, "sqlstate", None) or "")
    message = str(getattr(diag, "message_default", "") or "")
    if not read and constraint == WATCHLIST_PAIR_UNIQUE_NAME:
        # Охрана пары носителю знакома, но слова отказа у неё нет намеренно: повтор пары —
        # вердикт, а не отказ. Если же она всё-таки сработала на операторе, цель
        # `ON CONFLICT` разошлась с именем охраны — и называется это своим словом, а не
        # «имя вне перечня».
        return (
            WATCHLIST_PAIR_CONFLICT_AT_OPERATOR,
            constraint,
            f"код {sqlstate}: {message.strip()}",
        )

    if constraint in WATCHLIST_GUARD_NAMES and constraint in WATCHLIST_GUARD_WORD_BY_NAME:
        return (
            WATCHLIST_GUARD_WORD_BY_NAME[constraint],
            constraint,
            f"код {sqlstate}: {message.strip()}",
        )
    if sqlstate in CONSTRAINT_SQLSTATES:
        return (
            WATCHLIST_CONSTRAINT_UNRECOGNIZED,
            constraint or "без имени",
            f"код {sqlstate}: {message.strip()}",
        )
    return (
        WATCHLIST_READ_FAILED if read else WATCHLIST_WRITE_FAILED,
        constraint or "без имени",
        f"код {sqlstate or 'неизвестен'}: {message.strip()}",
    )


def _pair_row_count(session: Session, user_id: UUID, uid: str) -> int:
    """Независимый второй счётчик числа рядов пары."""
    try:
        count = session.execute(watchlist_pair_count_statement(user_id, uid)).scalar_one()
    except DBAPIError as error:
        word, name, text = _db_error_words(error, read=True)
        _raise(word, f"база отказала при счёте рядов пары {name}: {text}")
    return int(count)


# --- глаголы -----------------------------------------------------------------------


def add_watchlist_entry(
    session: Session,
    *,
    user_id: UUID,
    uid: str,
    added_at: datetime,
) -> WatchlistWrite:
    """Внести инструмент в набор наблюдения учётной записи: ряд пары или исход «уже есть».

    **Порядок ветвей — часть правила, а не деталь реализации.** Сначала проверки аргументов
    (до всякого обращения к базе), затем чтение пары, затем вставка. Чтение пары после вставки
    выдало бы повтор доставки новой вставкой, а «счёт до» держался бы объекта, который
    перечитка обновила (находка `ADR-105` п. 5.1); вставка без чтения пары лишила бы исход
    «уже есть» прочитанного тела и не отличила бы `WATCHLIST_KEPT_SAME_BODY` от
    `WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN`.

    **Момент не переписывается.** Повтор той же пары с другим `added_at` оставляет хранимый
    момент нетронутым и называется отдельной причиной: эскиз `§4.3` не даёт права передвигать
    порядок набора задним числом, а страница раздела `§9.3` п. 18 показывает набор именно по
    этой колонке (`ADR-132` п. 6). Правки как оператора в модуле нет — ни `UPDATE`.

    **Гонка двух сессий.** Если между чтением пары и вставкой ту же пару внесла другая сессия,
    `ON CONFLICT ON CONSTRAINT … DO NOTHING` гасит вторую вставку, `RETURNING` возвращает пустое
    множество, и состояние перечитывается — вторым рядом не плодясь (`ADR-025` п. 6:
    полуизменённого состояния не остаётся ни при одном исходе). Если чужой момент отличается от
    предъявленного, исход остаётся «набор не изменился» с причиной
    `WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN`: гонка — это состояние набора, а не отказ, и тело в
    исходе обязано быть тем, что лежит в базе, а не тем, о чём просили (приём `ADR-114` п. 5).
    Отказ `WATCHLIST_ROW_BODY_DIVERGED` стоит на другом случае: вставка вернула ряд (значит,
    опубликован именно наш ряд), а перечитка показала другое тело — это расхождение носителя со
    своим оператором, а не гонка.

    **Что здесь не решается.** Достаточно ли прав у `user_id`: ярус допуска решает охрана
    маршрута (`ADR-065`, `ADR-070`), а существование учётной записи держит внешний ключ
    (`WATCHLIST_ACCOUNT_ROW_ABSENT`). Строку журнала наблюдательного действия носитель не
    пишет: имени такого события в закрытом реестре `§8.7` нет, и завести его этот срез не
    вправе (`ADR-132` п. 8).
    """
    account = _require_account(user_id)
    ident = _require_uid(uid)
    moment = _require_moment(added_at)

    before = _read_pair(session, account, ident)
    if before is not None:
        return WatchlistWrite(
            verdict=WATCHLIST_ENTRY_KEPT,
            reason=(
                WATCHLIST_KEPT_SAME_BODY
                if before.added_at == moment
                else WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN
            ),
            user_id=account,
            uid=ident,
            entry=before,
        )

    try:
        inserted = (
            session.execute(
                watchlist_insert_statement(
                    row_id=uuid7(), user_id=account, uid=ident, added_at=moment
                )
            )
            .scalars()
            .all()
        )
    except IntegrityError as error:
        # Цель `ON CONFLICT` гасит конфликт пары, поэтому сюда приходят только отказы других
        # охран: разбор идёт по имени, а не по коду состояния (приём `ADR-114` п. 4).
        session.rollback()
        word, name, text = _db_error_words(error)
        _raise(word, f"база отвергла строку наблюдения ({name}): {text}")
    except DBAPIError as error:
        session.rollback()
        word, name, text = _db_error_words(error)
        _raise(word, f"база отвергла строку наблюдения ({name}): {text}")

    if len(inserted) > 1:
        session.rollback()
        _raise(
            WATCHLIST_WRITE_COUNT_DIVERGED,
            f"вставка вернула {len(inserted)} идентификаторов вместо одного или нуля при"
            " опубликованном ряде — состояние пары не читается одной строкой",
        )

    after = _read_pair(session, account, ident)
    pairs = _pair_row_count(session, account, ident)
    if pairs == 0:
        session.rollback()
        _raise(
            WATCHLIST_ROW_VANISHED,
            f"ряд пары {account}/{ident} опубликован и не перечитывается по паре",
        )
    if pairs > 1:
        session.rollback()
        _raise(
            WATCHLIST_PAIR_ROWS_MULTIPLIED,
            f"у пары {account}/{ident} читается {pairs} рядов при одной охране"
            f" {WATCHLIST_PAIR_UNIQUE_NAME}: набор перестал быть набором",
        )
    if after is None:
        session.rollback()
        _raise(
            WATCHLIST_ROW_VANISHED,
            f"счёт рядов пары {account}/{ident} равен {pairs}, а сам ряд перечитать не удалось",
        )
    if inserted and after.body() != (account, ident, moment):
        # Оператор вернул идентификатор — значит, опубликован именно наш ряд, — а перечитка
        # показывает другое тело. Это расхождение носителя со своим оператором (не гонка: при
        # гонке `RETURNING` пусто).
        session.rollback()
        _raise(
            WATCHLIST_ROW_BODY_DIVERGED,
            f"опубликованный ряд пары {account}/{ident} разошёлся с предъявленными значениями:"
            f" {after.body()!r} против {(account, ident, moment)!r}",
        )
    return WatchlistWrite(
        verdict=WATCHLIST_ENTRY_ADDED if inserted else WATCHLIST_ENTRY_KEPT,
        reason=(
            WATCHLIST_ADDED_NEW_ROW
            if inserted
            else (
                WATCHLIST_KEPT_SAME_BODY
                if after.body() == (account, ident, moment)
                else WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN
            )
        ),
        user_id=account,
        uid=ident,
        entry=after,
    )


def remove_watchlist_entry(session: Session, *, user_id: UUID, uid: str) -> WatchlistWrite:
    """Снять наблюдение: удалить ряд пары. Снимать нечего — вердикт, а не отказ.

    До оператора ряд читается: без чтения `DELETE` трогал бы транзакцию при пустом исходе, а
    доказательство «что именно снято» (три колонки тела) взять было бы неоткуда. После
    оператора состояние проверяется **независимым счётчиком** (`WATCHLIST_REMOVE_ROW_STILL_THERE`),
    а не перечиткой того же `SELECT` (приём `ADR-114` п. 6).
    """
    account = _require_account(user_id)
    ident = _require_uid(uid)

    before = _read_pair(session, account, ident)
    if before is None:
        return WatchlistWrite(
            verdict=WATCHLIST_ROW_ABSENT,
            reason=WATCHLIST_ABSENT_PAIR_NO_ROW,
            user_id=account,
            uid=ident,
            entry=None,
        )

    try:
        removed = session.execute(watchlist_remove_statement(account, ident)).scalars().all()
    except IntegrityError as error:
        # У снятия не может быть конфликта пары, но ссылка с `RESTRICT` из будущего
        # отношения обязана называться своим словом, а не «снято»: разбор идёт по имени охраны.
        session.rollback()
        word, name, text = _db_error_words(error)
        _raise(word, f"база отвергла снятие ряда наблюдения ({name}): {text}")
    except DBAPIError as error:
        session.rollback()
        word, name, text = _db_error_words(error)
        _raise(word, f"база отвергла снятие ряда наблюдения ({name}): {text}")

    if len(removed) != 1:
        session.rollback()
        _raise(
            WATCHLIST_WRITE_COUNT_DIVERGED,
            f"оператор снял {len(removed)} рядов вместо одного: ряд пары {account}/{ident}"
            " изменился не этим вызовом",
        )
    if _pair_row_count(session, account, ident) != 0:
        session.rollback()
        _raise(
            WATCHLIST_REMOVE_ROW_STILL_THERE,
            f"после снятия ряд пары {account}/{ident} продолжает читаться: состояние набора"
            " не изменилось, а оператор отработал",
        )
    return WatchlistWrite(
        verdict=WATCHLIST_ROW_REMOVED,
        reason=WATCHLIST_REMOVED_EXISTING_ROW,
        user_id=account,
        uid=ident,
        entry=before,
    )


def watchlist_rows(
    session: Session, *, user_id: UUID, limit: int = WATCHLIST_ROWS_LIMIT_MAX
) -> list[WatchlistEntry]:
    """Набор наблюдения одной учётной записи, упорядоченный по моменту добавления.

    Порядок и потолок задаёт носитель: у вызывающего слоя не может быть своей сортировки и
    своего числа, иначе две выборки одного набора расходятся (приём `ADR-049`).
    """
    account = _require_account(user_id)
    ceiling = _require_limit(limit)
    try:
        rows = session.execute(watchlist_rows_statement(account, ceiling)).scalars().all()
    except DBAPIError as error:
        word, name, text = _db_error_words(error, read=True)
        _raise(word, f"база отказала при чтении набора {name}: {text}")
    return [_entry_of(row, user_id=account) for row in rows]


def count_watchlist_rows(session: Session, *, user_id: UUID) -> int:
    """Сколько строк у набора учётной записи — независимый второй счётчик (`ADR-132` п. 7).

    Счёт собирается по **тому же** тексту окна, что и чтение набора (тот же предикат владельца,
    тот же порядок, тот же потолок носителя): у счёта не может быть своего `WHERE`, иначе он
    перестал бы отвечать на вопрос «тот ли набор показан» (приём `ADR-111`). Названная граница:
    потолок `WATCHLIST_ROWS_LIMIT_MAX` входит в окно, поэтому счёт раскрывает потерю или дубль
    строк между операторами, а не усечение длинного набора усечением того же окна.
    """
    account = _require_account(user_id)
    try:
        total = session.execute(
            select(func.count()).select_from(
                watchlist_rows_statement(account, WATCHLIST_ROWS_LIMIT_MAX).subquery()
            )
        ).scalar_one()
    except DBAPIError as error:
        word, name, text = _db_error_words(error, read=True)
        _raise(word, f"база отказала при счёте набора {name}: {text}")
    return int(total)


def _read_pair(session: Session, user_id: UUID, uid: str) -> WatchlistEntry | None:
    """Прочитать ряд пары и назвать его состоянием слоя, а не рядом SQLAlchemy."""
    try:
        rows = session.execute(watchlist_pair_statement(user_id, uid)).scalars().all()
    except DBAPIError as error:
        word, name, text = _db_error_words(error, read=True)
        _raise(word, f"база отказала при чтении пары {name}: {text}")
    if not rows:
        return None
    if len(rows) > 1:
        _raise(
            WATCHLIST_PAIR_ROWS_MULTIPLIED,
            f"у пары {user_id}/{uid} читается {len(rows)} рядов при одной охране"
            f" {WATCHLIST_PAIR_UNIQUE_NAME}: набор перестал быть набором",
        )
    return _entry_of(rows[0], user_id=user_id)


__all__ = [
    "CONSTRAINT_SQLSTATES",
    "SQLSTATE_CHECK_VIOLATION",
    "SQLSTATE_NOT_NULL_VIOLATION",
    "SQLSTATE_REFERRAL_VIOLATION",
    "SQLSTATE_UNIQUE_VIOLATION",
    "WATCHLIST_ABSENT_PAIR_NO_ROW",
    "WATCHLIST_ACCOUNT_ROW_ABSENT",
    "WATCHLIST_ADDED_NEW_ROW",
    "WATCHLIST_ALL_REFUSALS",
    "WATCHLIST_ARG_ACCOUNT_FORM",
    "WATCHLIST_ARG_LIMIT_FORM",
    "WATCHLIST_ARG_LIMIT_RANGE",
    "WATCHLIST_ARG_MOMENT_MISSING",
    "WATCHLIST_ARG_MOMENT_NOT_AWARE",
    "WATCHLIST_ARG_MOMENT_NOT_DATETIME",
    "WATCHLIST_ARG_UID_BLANK",
    "WATCHLIST_ARG_UID_FORM",
    "WATCHLIST_BODY_COLUMNS",
    "WATCHLIST_CONSTRAINT_UNRECOGNIZED",
    "WATCHLIST_ENTRY_ADDED",
    "WATCHLIST_ENTRY_KEPT",
    "WATCHLIST_GUARD_NAMES",
    "WATCHLIST_GUARD_WORD_BY_NAME",
    "WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN",
    "WATCHLIST_KEPT_SAME_BODY",
    "WATCHLIST_KEY_COLUMNS",
    "WATCHLIST_MOMENT_GUARD_ORDER",
    "WATCHLIST_ORDER_COLUMNS",
    "WATCHLIST_PAIR_CONFLICT_TARGET_TEXT",
    "WATCHLIST_PAIR_ROWS_MULTIPLIED",
    "WATCHLIST_PAIR_UNIQUE_NAME",
    "WATCHLIST_PRIMARY_KEY_NAME",
    "WATCHLIST_READ_FAILED",
    "WATCHLIST_READ_REFUSALS",
    "WATCHLIST_READ_ROW_FORM",
    "WATCHLIST_READ_ROW_OWNER_DIVERGED",
    "WATCHLIST_READ_ROW_UID_BLANK",
    "WATCHLIST_REFUSAL_KIND",
    "WATCHLIST_RELATION_NAME",
    "WATCHLIST_REMOVED_EXISTING_ROW",
    "WATCHLIST_REMOVE_ROW_STILL_THERE",
    "WATCHLIST_ROWS_LIMIT_MAX",
    "WATCHLIST_ROWS_LIMIT_MIN",
    "WATCHLIST_ROW_ABSENT",
    "WATCHLIST_ROW_BODY_DIVERGED",
    "WATCHLIST_ROW_ID_CONFLICT",
    "WATCHLIST_ROW_REMOVED",
    "WATCHLIST_ROW_UID_BLANK",
    "WATCHLIST_ROW_VANISHED",
    "WATCHLIST_UID_CHECK_NAME",
    "WATCHLIST_UID_CHECK_TEXT",
    "WATCHLIST_USER_FK_NAME",
    "WATCHLIST_VERDICT_REASONS",
    "WATCHLIST_WRITE_COUNT_DIVERGED",
    "WATCHLIST_WRITE_FAILED",
    "WATCHLIST_WRITE_OUTCOME_FORM",
    "WATCHLIST_WRITE_REASONS",
    "WATCHLIST_WRITE_REFUSALS",
    "WatchlistDataError",
    "WatchlistEntry",
    "WatchlistSetupError",
    "WatchlistWrite",
    "add_watchlist_entry",
    "count_watchlist_rows",
    "remove_watchlist_entry",
    "watchlist_insert_statement",
    "watchlist_pair_count_statement",
    "watchlist_pair_statement",
    "watchlist_remove_statement",
    "watchlist_rows",
    "watchlist_rows_statement",
]
