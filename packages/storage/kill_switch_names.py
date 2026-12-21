"""Закрытая каталожная таблица имён отношения рубильника `kill_switch_state` (`ADR-127` п. 10).

Модуль **не импортирует ни SQLAlchemy, ни psycopg, ни `packages.risk_gate`** — тот же приём, что
`packages/backtest/warning_codes.py` (`ADR-113`/`ADR-123`) и `packages/identity/audit_codes.py`:
веб-слой карточки состояния, живой файл `tests/integration/test_kill_switch_db.py` и гейт читают
имена отношения, четырёх охран и перехода из одного носителя, не прикладывая приложение и не
перечисляя их литералами.

Единственный источник имён: модели (`packages/storage/models.py`), ревизия `0017`
(`migrations/versions/0017_kill_switch_state_single_level_row.py`), носитель
(`packages/storage/kill_switch_store.py`) и живая половина сверяют эти же имена знаком равенства;
второй перечень имён в любом из этих файлов красит гейт `ADR-127`.

Почему имена заперты: отказ базы при нарушении `CHECK` называется **именем ограничения**, и
носитель разбирает его по закрытому перечню (приём `ADR-105` п. 6, `ADR-114` п. 4). Переименование
охраны в ревизии молча превращает разбор в `KILL_SWITCH_CONSTRAINT_UNRECOGNIZED`, а добавление
охраны без записи в этот перечень — в молчание.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "KILL_SWITCH_ACTION_ENGAGE",
    "KILL_SWITCH_ACTION_RELEASE",
    "KILL_SWITCH_EVIDENCE_CHECK_NAME",
    "KILL_SWITCH_GUARD_NAMES",
    "KILL_SWITCH_ID_CHECK_NAME",
    "KILL_SWITCH_JOURNAL_ACTION",
    "KILL_SWITCH_LEVEL_DOMAIN_CHECK_NAME",
    "KILL_SWITCH_LEVEL_UNIQUE_ID",
    "KILL_SWITCH_RELEASE_PAIR_CHECK_NAME",
    "KILL_SWITCH_STATE_RELATION_NAME",
]

#: Имя отношения из эскиза `TZ §4.8` — его же печатает каталог базы в живых сверках.
KILL_SWITCH_STATE_RELATION_NAME: Final = "kill_switch_state"

#: `id` единственного ряда. Эскиз `§4.8` держит `check (id = 1)`; константа — не украшение:
#: оператор `INSERT … ON CONFLICT (id)` и сверка перечитки обязаны адресовать ровно этот ряд,
#: и «другого ряда нет» проверяется базой, а не соглашением (`ADR-127` п. 2).
KILL_SWITCH_LEVEL_UNIQUE_ID: Final = 1

#: Охрана единственности строки — `check (id = 1)` из эскиза `§4.8`.
KILL_SWITCH_ID_CHECK_NAME: Final = "ck_kill_switch_state_id_one"

#: Домен уровня: три написания `§6.3` в том же порядке, что кортеж
#: `packages.risk_gate.model.KILL_SWITCH_LEVELS` (колонку вводит ответ заказчика
#: `carrier_with_level`, ask `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`).
KILL_SWITCH_LEVEL_DOMAIN_CHECK_NAME: Final = "ck_kill_switch_state_level_domain"

#: Включённому ряду непусты причина, автор и момент (`§6.3` «с указанием причины»; та же форма
#: держится слоем `model.KillSwitchRow` — два независимых счёта, приём `ADR-099` п. 5).
KILL_SWITCH_EVIDENCE_CHECK_NAME: Final = "ck_kill_switch_state_engaged_has_evidence"

#: Пара снятия `released_by`/`released_at` — либо вместе, либо никак (эскиз `§4.8`).
KILL_SWITCH_RELEASE_PAIR_CHECK_NAME: Final = "ck_kill_switch_state_release_pair"

#: Закрытый перечень имён охран отношения. Разбор отказа базы ищет имя **только** здесь
#: (снятие элемента красит гейт, а не ослабляет разбор — приём `ADR-114` п. 4).
KILL_SWITCH_GUARD_NAMES: Final = (
    KILL_SWITCH_ID_CHECK_NAME,
    KILL_SWITCH_LEVEL_DOMAIN_CHECK_NAME,
    KILL_SWITCH_EVIDENCE_CHECK_NAME,
    KILL_SWITCH_RELEASE_PAIR_CHECK_NAME,
)

#: Имя `TZ §8.7` перехода рубильника — уже заведено реестром `AUDIT_ACTIONS`
#: (`packages/identity/audit.py`), правки ТЗ срезу не требовалось. Второго имени на снятие
#: нет: `§6.3` не называет отдельного события отключения, и срез не заводит новых имён
#: (`ADR-127` п. 5, прецедент `ADR-113` — имя журнала заводится один раз писателем).
KILL_SWITCH_JOURNAL_ACTION: Final = "risk.kill_switch_changed"

#: Значения `details.action`, различающие два перехода одного имени журнала. Пара замкнута
#: отображением `kill_switch_store.KILL_SWITCH_JOURNAL_TRANSITIONS` и заперта гейтом составом.
KILL_SWITCH_ACTION_ENGAGE: Final = "engage"
KILL_SWITCH_ACTION_RELEASE: Final = "release"
