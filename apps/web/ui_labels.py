"""Общие подписи и формат для человека (§9.1) — одна копия на разделы консоли (`T-111`, `R1`).

Модуль появился тогда, когда за подписями пришла **вторая** страница. До этого метки состояний,
ролей и формат мгновения держались в модуле раздела администратора, и это было правильно:
единственный читатель — один модуль. Странице профиля (§9.3 п. 4: «имя, логин, роль, e-mail,
дата последнего входа») те же значения нужны по тем же причинам, а вторая копия таблицы меток
разошлась бы при первой же правке: домен меняет набор состояний (§4.1, `STATE_TRANSITIONS`),
набор ролей держит §1.1 и CHECK схемы, и где-то из двух мест подпись обязательно отстала бы.
Тот же приём, что держит адреса консоли одним реестром в `security/sessions.py`.

Роль модуля — представление, а не домен. `packages/identity` оперирует значениями (`active`,
`admin`), слова «доступ открыт» и «администратор» принадлежат интерфейсу (§9.1 требует
русского), и домен их не знает. Поэтому импорт идёт снизу вверх только внутри `apps/web`:
`packages/*` этот модуль не импортирует и не должен.

Значений доступа здесь нет и быть не может: метки — это слова, а не права. Решение о допуске
принимает `apps/web/security/authorization.py`, и печать роли на странице ни на что не влияет
(`REQ-identity-01`, `ADR-017` п. 5).
"""

from __future__ import annotations

from datetime import datetime
from typing import Final, Literal

from packages.backtest.warnings import (
    PRODUCTION_USE_BLOCKED,
    PRODUCTION_USE_CLEAN,
    PRODUCTION_USE_UNMEASURED,
    WARNING_CLEAR,
    WARNING_FORCED_EXITS,
    WARNING_FRAGILE,
    WARNING_GAPS_IN_DATA,
    WARNING_LOOKAHEAD_DISABLED,
    WARNING_RAISED,
    WARNING_UNMEASURED,
)
from packages.common.clock import to_msk
from packages.identity.authorization import ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER
from packages.identity.backup_codes import RecoveryState
from packages.identity.totp_enrollment import enrollment_state
from packages.storage.models import TotpEnrollment

#: Метки состояний учётной записи для человека (§9.1). Значения держит домен §4.1; метка вне
#: набора печатается как есть: собственные CHECK схемы и `ensure_account_state` таких значений
#: не пропускают, а значит это испорченные данные, и прятать их за домыслом нельзя.
STATE_LABELS: Final[dict[str, str]] = {
    "invited": "приглашение принято, первого входа ещё не было",
    "awaiting_approval": "ждёт одобрения",
    "active": "доступ открыт",
    "suspended": "заблокирована администратором",
    "archived": "архивирована",
}

#: Подписи ролей для человека (§1.1: «администратор, оператор, наблюдатель»). Набор равен
#: `ROLES`: равность проверяет `tests/contract/test_web_roles_contract.py` — метка вне набора
#: означала бы «роль есть в подписи, но база её отвергает».
ROLE_LABELS: Final[dict[str, str]] = {
    ROLE_VIEWER: "наблюдатель",
    ROLE_OPERATOR: "оператор",
    ROLE_ADMIN: "администратор",
}

#: Знак «данных нет» для колонки, у которой нет значения. Пустая ячейка читается как «значение
#: потерялось при сборке страницы», а прочерк — как «значения нет вовсе». У живой базы колонки,
#: отмеченные здесь как необязательные, заполнены (`server_default now()`); знак нужен
#: офлайн-двойникам репозитория (объект, который не проходил `INSERT`) и будущим необязательным
#: полям вывода.
NO_DATA_LABEL: Final = "—"


def state_label(state: str) -> str:
    """Метка состояния; неизвестное значение печатается как есть, а не подменяется домыслом."""
    return STATE_LABELS.get(state) or f"вне описанного набора: {state}"


#: Класс сигнатурной пары состояния из дизайн-слоя (§9.2 «статусы — цветовая пара», `ADR-044`).
#: Ключи обязаны совпадать с `STATE_LABELS`: метка без класса (или класс без метки) означает,
#: что правка состояний домена дошла только до половины. Равенство наборов проверяет контракт
#: `tests/contract/test_web_design_tokens_contract.py`, а наличие правила для каждого значения —
#: та же проба читает `apps/web/static/tbot.css`.
#:
#: Имя класса называет состояние, а не цвет (`state-suspended`, а не `warning`): цвет состоянию
#: назначает CSS-слой, и правка палитры не должна разъезжаться по разметке страниц. Класс
#: выбирается из закрытого отображения, а не складывается из значения базы: иначе содержимое
#: колонки попало бы в разметку стилей, а §8.3 доверяет вывод экранированием, а не именами
#: классов.
STATE_CSS_CLASSES: Final[dict[str, str]] = {
    "active": "state-active",
    "invited": "state-invited",
    "awaiting_approval": "state-awaiting-approval",
    "suspended": "state-suspended",
    "archived": "state-archived",
}

#: Класс для значения вне набора — того же самого, которое `state_label` печатает словами
#: «вне описанного набора». Цвет у него нейтральный: страница не должна подсвечивать выдуманным
#: цветом то, чего домен не описывал, но и прятать поломку нельзя (§9.4: состояние объясняется).
STATE_CSS_UNKNOWN: Final = "state-unknown"


def state_css_class(state: str) -> str:
    """Класс сигнатурной пары состояния; значение вне набора получает нейтральный класс."""
    return STATE_CSS_CLASSES.get(state) or STATE_CSS_UNKNOWN


def role_label(role: str) -> str:
    """Метка роли в тех же словах, что видит администратор в списке выбора (§1.1)."""
    return ROLE_LABELS.get(role) or f"вне описанного набора: {role}"


# ─── второй фактор и резервные коды (§8.2, §9.3 п. 5; `T-111`, срез `R3`) ────────────────────

#: Состояния привязки TOTP для человека. Ключи обязаны совпасть с закрытым набором домена
#: (`packages.identity.totp_enrollment.EnrollmentState`) плюс значение `none`: «строки привязки нет
#: вовсе» домен не возвращает — его даёт слой доступа, потому что `Store.active_enrollment` ищет по
#: предикату `user_id` + `revoked_at IS NULL` и при отсутствии строки отдаёт `None`. Равенство
#: наборов проверяет контракт `tests/contract/test_web_design_tokens_contract.py`: правка закрытого
#: перечня состояний домена обязана дойти до подписей, а не остаться наполовину.
#: Значение `revoked` через `active_enrollment` сегодня недоступно (отозванная строка в предикат не
#: входит), но ключ держится: тот же `enrollment_state` возвращает его для строки с `revoked_at`, и
#: отображение обязано быть полным для всего набора домена, а не только для достижимой сегодня
#: половины — иначе «подписи нет» стало бы молчаливой заменой состояния домыслом (§9.4).
MFA_STATE_LABELS: Final[dict[str, str]] = {
    "confirmed": "привязан",
    "none": "не привязан",
    "pending": "начата и не подтверждена",
    "expired": "срок незавершённой привязки истёк",
    "revoked": "привязку отозвали",
}

#: Что состояние значит для человека, названное рядом с подписью (§9.2 «пустое состояние — строка с
#: объяснением»). Ключи обязаны совпасть с `MFA_STATE_LABELS`: подпись без объяснения и объяснение
#: без подписи — это половина состояния.
MFA_STATE_HINTS: Final[dict[str, str]] = {
    "confirmed": "Для входа нужен код из генератора. Секрет привязки повторно не показывается (§8.2).",
    "none": "Привязки нет: следующий вход потребует привязать генератор кодов.",
    "pending": "Привязка подтверждается двумя последовательными кодами; пока не подтверждена, "
    "действующего второго фактора нет.",
    "expired": "Начните привязку заново: при новой выдаче секрета старая запись будет отозвана.",
    "revoked": "Действующего второго фактора нет: нужен новый вход и привязка заново.",
}

#: Классы сигнатурной пары для состояний привязки (§9.2 «статусы — цветовая пара»). Префикс
#: `state-` занимает доступное состояние учётной записи (§8.1), поэтому у второго фактора свой
#: префикс: класс называет состояние, а не цвет, и выбирает его код, а не разметка. Имя состояния
#: `expired` в класс не берётся: оно содержит подстроку цвета (`red`), а контракт `ADR-044` п. 3
#: проверяет имя класса именно на подстроку; состояние названо словом `lapsed`, ключ отображения
#: при этом остаётся доменным.
MFA_STATE_CSS_CLASSES: Final[dict[str, str]] = {
    "confirmed": "mfa-bound",
    "none": "mfa-unbound",
    "pending": "mfa-pending",
    "expired": "mfa-lapsed",
    "revoked": "mfa-revoked",
}

MFA_STATE_CSS_UNKNOWN: Final = "mfa-unknown"


def mfa_state_label(state: str) -> str:
    """Метка состояния привязки; значение вне набора печатается как есть, а не подменяется домыслом."""
    return MFA_STATE_LABELS.get(state) or f"вне описанного набора: {state}"


def mfa_state_hint(state: str) -> str:
    """Объяснение состояния привязки.

    Для значения вне набора объяснения нет намеренно: придумать его — значит описать состояние,
    которого домен не заводил (§9.4 требует объяснять фактическое, а не домысленное).
    """
    hint = MFA_STATE_HINTS.get(state)
    return hint if hint is not None else f"Состояние «{state}» вне описанного набора."


def mfa_state_css_class(state: str) -> str:
    """Класс сигнатурной пары привязки; значение вне набора получает нейтральный класс."""
    return MFA_STATE_CSS_CLASSES.get(state) or MFA_STATE_CSS_UNKNOWN


def mfa_state_of(enrollment: TotpEnrollment | None, *, now: datetime) -> str:
    """Имя состояния привязки по строке `totp_enrollments`; строки нет — `none`.

    Правило «нет строки — нет состояния» одно на консоль (срез `R4` задачи `T-111`): его же
    применяет страница `GET /profile/security` (`ADR-046`), а раздел §9.3 п. 6 читает привязки
    перечня массовым чтением. Разошлись бы два прочтения `None` — и колонка «2FA», и строка
    раздела безопасности начали бы описывать одно и то же состояние разными словами.

    `enrollment_state` остаётся доменной: здесь только выбор имени для человека и обработка
    случая «строки нет вовсе», который домен не возвращает (`Store.active_enrollment` при пустом
    результате отдаёт `None`). Шифртекст `secret_enc` при этом не читается и не расшифровывается:
    состояние выводятся из `confirmed_at`/`revoked_at`/`enrolled_at` (`ADR-014` п. 6).
    """
    if enrollment is None:
        return "none"
    return enrollment_state(enrollment, now=now)


#: Граница, названная словами, а не выдуманным состоянием: привязки Telegram в приложении нет.
#: Носителя значения нет ни в моделях, ни в ревизиях схемы — нет ни колонки
#: `users.telegram_user_id`, ни отношения `telegram_bindings` (их заведёт `T-409`), поэтому
#: показать «привязан/не привязан» нечем, а клетка печатается общим знаком «данных нет».
#: Текст один на страницу `GET /profile/security` (срез `R3` задачи `T-111`) и на раздел
#: §9.3 п. 6 (срез `R4`): две формулировки одной границы разошлись бы при первой правке, а
#: отсутствие действия «привязать» объясняется в обоих местах одними словами — обещать того,
#: чего нет, нельзя (§9.1 «одно действие — один явный путь», §9.4).
TELEGRAM_NO_DATA_NOTE: Final = (
    "Привязка Telegram ещё не заведена: приложение не хранит таких сведений, поэтому их состояние "
    "здесь не показывается. Действие «привязать» не предлагается, чтобы не обещать того, чего нет."
)


#: Состояния резервных кодов (§8.2). Ключ замкнут типом `CodeState`: его возвращает одна функция
#: `backup_code_state`, поэтому у разделов консоли не появляется своя формулировка правила.
CodeState = Literal["available", "never", "exhausted", "regenerate", "blocked"]

CODE_STATE_LABELS: Final[dict[CodeState, str]] = {
    "available": "коды выпущены",
    "never": "кодов не выпускалось",
    "exhausted": "неиспользованных не осталось",
    "regenerate": "нужно выпустить новые",
    "blocked": "срок перевыпуска истёк",
}

CODE_STATE_HINTS: Final[dict[CodeState, str]] = {
    "available": "Каждый резервный код используется один раз.",
    "never": "Резервного пути входа нет. Пачка кодов выпускается только при подтверждении привязки.",
    "exhausted": "Войти резервным кодом нельзя. Пачка кодов выпускается при подтверждении привязки.",
    "regenerate": "После первого расхода §8.2 требует выпустить новую пачку в названный срок.",
    "blocked": "Вход по паролю и коду 2FA закрыт. Открывает его неиспользованный резервный код; "
    "если их нет — сброс привязки администратором.",
}

#: Цветовая пара состояния кодов. `available` — норма (тот же цвет, что у открытого доступа),
#: `blocked` — не «убыток» (§9.2 держит убыток за торговлей), а предупреждение: правило §8.2
#: закрывает вход, и именно это видно из слов, а не из цвета.
CODE_STATE_CSS_CLASSES: Final[dict[CodeState, str]] = {
    "available": "codes-available",
    "never": "codes-never",
    "exhausted": "codes-exhausted",
    "regenerate": "codes-regenerate",
    "blocked": "codes-blocked",
}

CODE_STATE_CSS_UNKNOWN: Final = "codes-unknown"


def code_state_label(state: CodeState) -> str:
    """Метка состояния резервных кодов; значение вне `CodeState` не подписывается домыслом."""
    return CODE_STATE_LABELS[state]


def code_state_hint(state: CodeState) -> str:
    """Объяснение состояния резервных кодов (§9.2 «состояние объясняется, а не показывается»)."""
    return CODE_STATE_HINTS[state]


def code_state_css_class(state: CodeState) -> str:
    """Класс сигнатурной пары состояния кодов."""
    return CODE_STATE_CSS_CLASSES[state]


def backup_code_state(state: RecoveryState) -> CodeState:
    """Как назвать состояние резервных кодов по снимку домена (§8.2, `ADR-016` п. 6).

    Правило решает домен (`packages.identity.backup_codes.recovery_state`), здесь только выбор
    слова: своего порога «мало кодов» тут нет и быть не может — §8.2 не называет числа, при которых
    коды считаются плохими, обязательство перевыпуска привязано к **расходу**, а не к остатку.
    Поэтому
    `available` — это и десять целых кодов, и семь из десяти после перевыпуска: остаток человек
    видит числом в отдельной строке, а состояние решает правило срока.

    Порядок проверок значим: сначала просрочка (она закрывает вход и важнее остатка), затем пустой
    набор (свои слова для «никогда не выпускалось» и для «израсходовали все»), затем обязательность
    перевыпуска. Пустой набор различается по числу израсходованных строк: `used == 0` означает, что
    строк `backup_codes` у учётной записи нет вовсе, а не то, что их израсходовали.
    """
    if state.login_blocked:
        return "blocked"
    if state.unused == 0:
        return "never" if state.used == 0 else "exhausted"
    if state.needs_regeneration:
        return "regenerate"
    return "available"


# ─── коды предупреждений §11.4 и гейт `PRODUCTION_USE` (§9.3 п. 19, `T-506` срез `R2`) ──────

#: Подписи четырёх кодов предупреждений `TZ` §11.4. Набор держит носитель
#: (`packages.backtest.run_catalog.WARNING_CODE_CATALOG`), а не этот модуль: равность перечней
#: сверяет контракт `tests/contract/test_web_design_tokens_contract.py`. Вторая таблица кодов в
#: веб-слое разошлась бы с первым носителем при первой же правке — того же порядка запрещены две
#: копии меток состояний (`ADR-046`) и две копии подписей ролей.
WARNING_CODE_LABELS: Final[dict[str, str]] = {
    WARNING_FORCED_EXITS: "принудительные выходы",
    WARNING_LOOKAHEAD_DISABLED: "заглядывание вперёд отключено",
    WARNING_GAPS_IN_DATA: "разрывы в торговых сессиях",
    WARNING_FRAGILE: "неустойчивые параметры",
}

#: Что означает вердикт кода (§9.2 «состояние объясняется, а не показывается»). Три вердикта
#: держит носитель (`WARNING_VERDICTS`); слова здесь — представление, а не второе правило:
#: решение о вердикте принимает `packages.backtest.warnings.warning_run_counts`.
WARNING_VERDICT_LABELS: Final[dict[str, str]] = {
    WARNING_RAISED: "поднято",
    WARNING_CLEAR: "не поднято",
    WARNING_UNMEASURED: "не измерено",
}

WARNING_VERDICT_HINTS: Final[dict[str, str]] = {
    WARNING_RAISED: (
        "прогон дошёл до ситуации, которую §11.4 требует показывать; причины перечислены строкой "
        "ниже, и именно они блокируют выход в торговлю"
    ),
    WARNING_CLEAR: (
        "код измерен на этом прогоне и ничего не нашёл; это измеренный факт прогона, а не "
        "отсутствие правила"
    ),
    WARNING_UNMEASURED: (
        "кода невозможно измерить на этом прогоне: у слоя нет носителя признака; пустая клетка "
        "выглядела бы как «проблем нет», поэтому состояние называется словом"
    ),
}

#: Класс сигнатурной пары вердикта кода (§9.2). Имя называет вердикт, а не цвет; значение вне
#: закрытого набора получает нейтральный класс — сломанные данные должны быть видны.
WARNING_VERDICT_CSS_CLASSES: Final[dict[str, str]] = {
    WARNING_RAISED: "warn-raised",
    WARNING_CLEAR: "warn-clear",
    WARNING_UNMEASURED: "warn-unmeasured",
}
WARNING_VERDICT_CSS_UNKNOWN: Final = "warn-unknown"

#: Подписи гейта `PRODUCTION_USE` (§11.4 «запрещать вывод в production при поднятых
#: предупреждениях»). Слово `clean` намеренно не читается как «разрешено»: гейт отвечает на вопрос
#: «есть ли поднятые предупреждения», а подтверждение оператора — отдельная половина (`ADR-062`,
#: позиция заказчика от 2026-12-07).
PRODUCTION_USE_LABELS: Final[dict[str, str]] = {
    PRODUCTION_USE_BLOCKED: "запрещено",
    PRODUCTION_USE_UNMEASURED: "не подтверждено",
    PRODUCTION_USE_CLEAN: "поднятых предупреждений нет",
}

PRODUCTION_USE_HINTS: Final[dict[str, str]] = {
    PRODUCTION_USE_BLOCKED: (
        "§11.4: хотя бы один код поднят — вывод этого прогона в реальную торговлю запрещён"
    ),
    PRODUCTION_USE_UNMEASURED: (
        "хотя бы один код не измерен: запрещать нельзя, но и подтверждать нечем — состояние "
        "названо, а не сведено к «всё хорошо»"
    ),
    PRODUCTION_USE_CLEAN: (
        "все четыре кода измерены и ничего не подняли; это ответ гейта §11.4, а не разрешение "
        "торговать: подтверждения оператора в носителе ещё нет"
    ),
}

PRODUCTION_USE_CSS_CLASSES: Final[dict[str, str]] = {
    PRODUCTION_USE_BLOCKED: "gate-blocked",
    PRODUCTION_USE_UNMEASURED: "gate-unmeasured",
    PRODUCTION_USE_CLEAN: "gate-clean",
}
PRODUCTION_USE_CSS_UNKNOWN: Final = "gate-unknown"


def warning_code_label(code: str) -> str:
    """Подпись кода `§11.4`; код вне перечня носителя печатается как есть, а не подписывается домыслом."""
    return WARNING_CODE_LABELS.get(code) or f"вне описанного набора: {code}"


def warning_verdict_label(verdict: str) -> str:
    """Метка вердикта кода; значение вне закрытого набора печатается как есть."""
    return WARNING_VERDICT_LABELS.get(verdict) or f"вне описанного набора: {verdict}"


def warning_verdict_hint(verdict: str) -> str:
    """Объяснение вердикта кода; для значения вне набора объяснения нет намеренно."""
    hint = WARNING_VERDICT_HINTS.get(verdict)
    return hint if hint is not None else f"Вердикт «{verdict}» вне описанного набора."


def warning_verdict_css_class(verdict: str) -> str:
    """Класс пары вердикта кода; значение вне набора получает нейтральный класс."""
    return WARNING_VERDICT_CSS_CLASSES.get(verdict) or WARNING_VERDICT_CSS_UNKNOWN


def production_use_label(verdict: str) -> str:
    """Метка гейта `PRODUCTION_USE`; значение вне закрытого набора печатается как есть."""
    return PRODUCTION_USE_LABELS.get(verdict) or f"вне описанного набора: {verdict}"


def production_use_hint(verdict: str) -> str:
    """Объяснение гейта; для значения вне набора объяснения нет намеренно."""
    hint = PRODUCTION_USE_HINTS.get(verdict)
    return hint if hint is not None else f"Вердикт гейта «{verdict}» вне описанного набора."


def production_use_css_class(verdict: str) -> str:
    """Класс пары гейта; значение вне набора получает нейтральный класс."""
    return PRODUCTION_USE_CSS_CLASSES.get(verdict) or PRODUCTION_USE_CSS_UNKNOWN


# --- состояние закрытия предупреждения (`§11.4`, срез `T-506 R6`, `ADR-116`) -------------------
#
# Состояние читается содержимым прогона: ряд подтверждения держит пару отпечатков половин
# записи, и «закрыто» означает «подтверждено для **этого** содержимого» (`ADR-114` п. 6).
# Слова здесь — представление, правило решения держит носитель
# `packages/storage/warning_closure_store.py`: закрытым набором состояний веб-слой не подменяет
# чтение, а только подписывает то, что прочитал (тот же порядок, что у `WARNING_VERDICT_LABELS`).

#: Три состояния колонки закрытия. `open` — ряда подтверждения нет; `closed` — есть ряд с теми же
#: половинами значения, что у прочитанной записи; `unreadable` — состояние не прочитано (носитель
#: отказал), и печатать вместо него «незакрыто» нельзя: «не закрыто» и «мы не знаем» — разные
#: утверждения (§9.4).
WARNING_CLOSE_STATE_OPEN: Final = "open"
WARNING_CLOSE_STATE_CLOSED: Final = "closed"
WARNING_CLOSE_STATE_UNREADABLE: Final = "unreadable"
WARNING_CLOSE_STATES: Final[tuple[str, ...]] = (
    WARNING_CLOSE_STATE_OPEN,
    WARNING_CLOSE_STATE_CLOSED,
    WARNING_CLOSE_STATE_UNREADABLE,
)

#: Подписи состояний — те же слова, которыми дополнение к редакции описывает состояние в `§11.4`
#: (`ADR-113`): второго набора слов у раздела быть не может, а расхождение слова карточки со
#: словом ТЗ держат две проверки: `test_подпись_состояния_закрытия_совпадает_со_словами_дополнения_к_редакции`
#: (`tests/integration/test_web_warning_closure.py`) читает напечатанную карточку, а
#: `test_состояние_закрытия_названо_в_тексте_11_4_и_не_становится_кодом`
#: (`tests/contract/test_backtest_engine_contract.py`) сверяет те же слова с текстом `§11.4`.
WARNING_CLOSE_STATE_LABELS: Final[dict[str, str]] = {
    WARNING_CLOSE_STATE_OPEN: "незакрыто",
    WARNING_CLOSE_STATE_CLOSED: "предупреждение закрыто",
    WARNING_CLOSE_STATE_UNREADABLE: "состояние закрытия не прочитано",
}

WARNING_CLOSE_STATE_HINTS: Final[dict[str, str]] = {
    WARNING_CLOSE_STATE_OPEN: (
        "подтверждения оператора этим содержимым прогона нет; предупреждение остаётся видимым, "
        "а вывод в торговлю — запрещённым (§11.4)"
    ),
    WARNING_CLOSE_STATE_CLOSED: (
        "закрыто явным подтверждением оператора: рядом названы автор, время и причина; "
        "состояние держит ряд подтверждения с парой отпечатков половин этого прогона, а не "
        "время и не перезапуск страницы (`ADR-114`)"
    ),
    WARNING_CLOSE_STATE_UNREADABLE: (
        "носитель подтверждений отказался отвечать, поэтому состояния нет: «не закрыто» и «не "
        "прочитано» — разные утверждения, и свести их к одному значило бы показать «проблем "
        "нет» там, где мы ничего не знаем"
    ),
}

#: Классы сигнатурной пары состояния (§9.2 «смысл не зависит от цвета»): имя называет состояние.
#: `close-closed` берёт тот же токен, что `warn-clear` (у §9.2 токен «чисто», а не «прибыль»),
#: `close-open` — предупреждающий токен поднятого кода, отказ чтения — нейтральный: страница не
#: красит выдуманным цветом то, о чём она не знает.
WARNING_CLOSE_STATE_CSS_CLASSES: Final[dict[str, str]] = {
    WARNING_CLOSE_STATE_OPEN: "close-open",
    WARNING_CLOSE_STATE_CLOSED: "close-closed",
    WARNING_CLOSE_STATE_UNREADABLE: "close-unreadable",
}
WARNING_CLOSE_STATE_CSS_UNKNOWN: Final = "close-unknown"


def warning_close_state_label(state: str) -> str:
    """Метка состояния закрытия; значение вне набора печатается как есть, а не подписывается домыслом."""
    return WARNING_CLOSE_STATE_LABELS.get(state) or f"вне описанного набора: {state}"


def warning_close_state_hint(state: str) -> str:
    """Объяснение состояния закрытия; для значения вне набора объяснения нет намеренно."""
    hint = WARNING_CLOSE_STATE_HINTS.get(state)
    return hint if hint is not None else f"Состояние «{state}» вне описанного набора."


def warning_close_state_css_class(state: str) -> str:
    """Класс пары состояния закрытия; значение вне набора получает нейтральный класс."""
    return WARNING_CLOSE_STATE_CSS_CLASSES.get(state) or WARNING_CLOSE_STATE_CSS_UNKNOWN


# ─── состояние рубильника (§6.3, `ADR-130`) ─────────────────────────────────────────────────
# Семья своя, префикс `ks-`: `state-` держит доступ учётной записи (§8.1, `ADR-044`), как и
# `close-`/`mfa-`/`codes-` у соседних разделов. Слова здесь — представление: правило перехода
# и домен уровня держат носитель `packages/storage/kill_switch_store.py` и единственный перечень
# `packages/risk_gate/model:KILL_SWITCH_LEVELS`; веб-слой только подписывает прочитанное.
# Четыре состояния различаются закрыто: «ряда нет» — не «разрешено» (слово носителя
# `RISK_KILL_SWITCH_ROW_MISSING`, `ADR-127`), а «не прочитано» — не «снято» (приём
# `WARNING_CLOSE_STATE_UNREADABLE`, `ADR-116`).

KILL_SWITCH_STATE_ENGAGED: Final = "engaged"
KILL_SWITCH_STATE_RELEASED: Final = "released"
KILL_SWITCH_STATE_ABSENT: Final = "absent"
KILL_SWITCH_STATE_UNREAD: Final = "unread"
KILL_SWITCH_STATES: Final[tuple[str, ...]] = (
    KILL_SWITCH_STATE_ENGAGED,
    KILL_SWITCH_STATE_RELEASED,
    KILL_SWITCH_STATE_ABSENT,
    KILL_SWITCH_STATE_UNREAD,
)

#: Подписи состояний. «Включён» и «снят» — слова §6.3 о рубильнике; «не измерено» у отсутствующего
#: ряда — слово `ADR-126`: «разрешено» произносит только прочитанный снятый ряд.
KILL_SWITCH_STATE_LABELS: Final[dict[str, str]] = {
    KILL_SWITCH_STATE_ENGAGED: "включён",
    KILL_SWITCH_STATE_RELEASED: "снят",
    KILL_SWITCH_STATE_ABSENT: "не измерено: ряда состояния нет",
    KILL_SWITCH_STATE_UNREAD: "состояние не прочитано",
}

KILL_SWITCH_STATE_HINTS: Final[dict[str, str]] = {
    KILL_SWITCH_STATE_ENGAGED: (
        "торговля остановлена на этом уровне; снятие — только вручную, с TOTP оператора (§6.3)"
    ),
    KILL_SWITCH_STATE_RELEASED: (
        "разрешение произносит прочитанный снятый ряд: рядом названы автор, время перехода и "
        "причина; состояние держит один ряд отношения и его ограничения (`ADR-127`)"
    ),
    KILL_SWITCH_STATE_ABSENT: (
        "единственного ряда `kill_switch_state` нет: это «не измерено», а не «разрешено» — "
        "«разрешено» произносит только прочитанный снятый ряд (`RISK_KILL_SWITCH_ROW_MISSING`)"
    ),
    KILL_SWITCH_STATE_UNREAD: (
        "носитель состояния отказался отвечать: «снят» и «не прочитано» — разные утверждения, "
        "и свести их к одному значило бы показать «торговля идёт» там, где мы ничего не знаем"
    ),
}

#: Классы сигнатурной пары состояния (§9.2 «смысл не зависит от цвета»): имя называет состояние.
#: `ks-engaged` — предупреждающий токен (остановка), `ks-released` — токен «чисто», пустота и
#: нечитаемость — нейтральные: страница не красит выдуманным цветом то, о чём не знает.
KILL_SWITCH_STATE_CSS_CLASSES: Final[dict[str, str]] = {
    KILL_SWITCH_STATE_ENGAGED: "ks-engaged",
    KILL_SWITCH_STATE_RELEASED: "ks-released",
    KILL_SWITCH_STATE_ABSENT: "ks-absent",
    KILL_SWITCH_STATE_UNREAD: "ks-unread",
}
KILL_SWITCH_STATE_CSS_UNKNOWN: Final = "ks-unknown"


def kill_switch_state_label(state: str) -> str:
    """Метка состояния рубильника; значение вне набора печатается как есть, а не подписывается домыслом."""
    return KILL_SWITCH_STATE_LABELS.get(state) or f"вне описанного набора: {state}"


def kill_switch_state_hint(state: str) -> str:
    """Объяснение состояния рубильника; для значения вне набора объяснения нет намеренно."""
    hint = KILL_SWITCH_STATE_HINTS.get(state)
    return hint if hint is not None else f"Состояние «{state}» вне описанного набора."


def kill_switch_state_css_class(state: str) -> str:
    """Класс пары состояния рубильника; значение вне набора получает нейтральный класс."""
    return KILL_SWITCH_STATE_CSS_CLASSES.get(state) or KILL_SWITCH_STATE_CSS_UNKNOWN


# ─── состояние набора наблюдения (`TZ` §9.3 п. 18, `ADR-133`) ───────────────────────

#: Три состояния чтения набора: прочитанный непустой, прочитанный пустой, нечитаемый.
#: «Пуст» и «не прочитано» разделены намеренно (§9.2 строка «Состояния», приём `ADR-126`
#: «не измерено отличается от разрешено» и `ADR-130` про карточку рубильника): пустой набор
#: — состояние человека, а нечитаемый — состояние системы; одна подпись на оба выдала бы
#: «у вас ничего нет» там, где страница ничего не знает.
WATCH_STATE_READ: Final = "read"
WATCH_STATE_EMPTY: Final = "empty"
WATCH_STATE_UNREAD: Final = "unread"
WATCH_STATES: Final[tuple[str, ...]] = (
    WATCH_STATE_READ,
    WATCH_STATE_EMPTY,
    WATCH_STATE_UNREAD,
)

WATCH_STATE_LABELS: Final[dict[str, str]] = {
    WATCH_STATE_READ: "набор прочитан",
    WATCH_STATE_EMPTY: "набор пуст",
    WATCH_STATE_UNREAD: "набор не прочитан",
}

WATCH_STATE_HINTS: Final[dict[str, str]] = {
    WATCH_STATE_READ: (
        "строки перечислены глаголами чтения носителя (`ADR-132`): порядок и окно принадлежат "
        "носителю, у страницы своей сортировки нет"
    ),
    WATCH_STATE_EMPTY: (
        "наблюдение прочитано, и строк нет: это «добавьте инструмент», а не «инструментов не "
        "существует» и не сбой чтения"
    ),
    WATCH_STATE_UNREAD: (
        "носитель наблюдения отказал отвечать: пустой список выглядел бы «набором из нуля "
        "строк», поэтому состояние названо отдельно, а слово отказа печатается именем"
    ),
}

#: Классы сигнатурной пары (§9.2 «смысл не зависит от цвета»): имя называет состояние чтения,
#: а не цвет; пустота и нечитаемость — нейтральные, страница не красит выдуманным цветом то,
#: о чём не знает (приём `ks-*`).
WATCH_STATE_CSS_CLASSES: Final[dict[str, str]] = {
    WATCH_STATE_READ: "watch-read",
    WATCH_STATE_EMPTY: "watch-empty",
    WATCH_STATE_UNREAD: "watch-unread",
}
WATCH_STATE_CSS_UNKNOWN: Final = "watch-unknown"


def watch_state_label(state: str) -> str:
    """Метка состояния чтения набора; значение вне набора печатается как есть."""
    return WATCH_STATE_LABELS.get(state) or f"вне описанного набора: {state}"


def watch_state_hint(state: str) -> str:
    """Объяснение состояния чтения; для значения вне набора объяснения нет намеренно."""
    hint = WATCH_STATE_HINTS.get(state)
    return hint if hint is not None else f"Состояние «{state}» вне описанного набора."


def watch_state_css_class(state: str) -> str:
    """Класс пары состояния чтения набора; вне набора — нейтральный класс."""
    return WATCH_STATE_CSS_CLASSES.get(state) or WATCH_STATE_CSS_UNKNOWN


def human_moment(moment: datetime | None) -> str:
    """Мгновение для человека: `ДД.ММ.ГГГГ ЧЧ:ММ` и подпись часового пояса (§9.1).

    Подпись обязательна: `docs/HANDOFF.md` фиксирует, что часы площадки — UTC, а §9.1 требует
    времени по Москве с явной подписью. Момент, показанный без подписи, читается как местный и
    расходится с журналом, который ведёт площадка.

    Параметр принимает `None` не для красного словца: у объекта, который не проходил `INSERT`
    (офлайн-двойник репозитория в проверках), серверного значения `created_at` нет, и отсутствие
    даты нельзя печатать пустотой — строка выглядела бы как запись с нулевой датой (§9.4:
    ошибка обязана объясняться). Живая база значение даёт всегда.
    """
    if moment is None:
        return NO_DATA_LABEL
    return f"{to_msk(moment):%d.%m.%Y %H:%M} МСК"
