"""Контракт дизайн-слоя консоли: один файл токенов, запрет инлайн-стилей и hex-цветов в шаблонах, контраст светлой схемы (`REQ-web-01`, `AC-web-01`, `T-111` срез `R1`, `ADR-044`).

Пробы офлайновые — без браузера, без базы и без сети: они держат то, что иначе расходится молча
между правками страниц. Порядок проб повторяет пункты `ADR-044`.

1. **Один файл и его адрес** (`ADR-044` п. 1). В `apps` обязан лежать ровно один CSS-файл, и он
   обязан быть тем же файлом, который раздаёт точка монтирования `StaticFiles`: адрес собирается
   константами `apps/web/main.py`, а в разметке — глобальная переменная шаблонов. Расхождение
   «файл есть, но не раздаётся» и «раздаём, но не тот файл» — обе выглядят как страница без
   оформления, и ни одну из них не видно глазами.
2. **Палитра совпадает с нормативом §9.2 в обе стороны** (`ADR-044` п. 2): каждый цвет нормативной
   таблицы лежит в слое, и ни одного цвета, которого в таблице нет, в слое быть не может. Иначе
   «правка палитры» превращается в появление цвета по месту.
3. **Переменные определены и используются**; единственное исключение из «используется» — четыре
   токена тёмной палитры, и оно обязанно быть названным в комментарии файла (см. п. 9).
4. **Шаблоны без инлайн-стилей, hex-цветов и внешних адресов** — та самая grep-проверка, о которой
   говорит `REQ-web-01`. Проверка читает разметку **без** комментарием Jinja: комментарии ссылаются
   на путь файла и на имя `ADR`, и это не разметка.
5. **Каждый класс шаблона описан в слое**: неокрашенный хук неотличим от недоделки, и правка
   палитры его не найдёт.
6. **Имена классов выбирает код, а не разметка** (`ADR-044` п. 3): атрибут `class` либо статичен,
   либо равен одному значению из закрытого отображения; классы состояний названы состояниями, а не
   цветами; ключи отображения совпадают с ключами текстовых меток.
7. **Форма слоя** (§9.2 «без теней, без градиентов, без скруглений >4px», «без эмодзи и
   декоративных иконок»): запрет держится по разобранному содержимому файла, а не по поиску в
   тексте — комментарий объясняет требование теми же словами, и поиск по тексту файла дал бы
   красный ответ на собственное объяснение.
8. **Контраст светлой схемы ≥4.5:1** для всех текстовых пар, которые создаёт слой, и ≥3:1 для
   рамки фокуса (`AC-web-01`, §9.2 «Доступность»). Значения берутся из определений токенов, а не
   из списка в тесте: правка цвета пересчитывает контраст, а не оставляет зелёную пробу.
9. **Тёмная схема не включена, и это зафиксировано числами** (`ADR-044` п. 5). Отдельная
   проба-предупредитель: она обязана покраснеть, если значения тёмной палитры станут проходными,
   — тогда включение схемы требует правки `ADR-044` и решения заказчика из `docs/HANDOFF.md §4`.
10. **Политика ответа подтверждает запрет** (`TZ` §8.3): и процесс, и `Caddyfile` отдают
    `style-src 'self'` без `'unsafe-inline'`, поэтому инлайн-стиль в разметке не сработал бы даже
    без grep-запрета.

Границы. Живая раздача `/static/tbot.css`, содержимое страницы `/profile` и доступ ролей —
`tests/integration/test_web_profile_page.py` и `tests/integration/test_web_role_matrix.py`.
Автоматической проверки контраста в браузере (`axe-core`) и ручного чек-листа §9.5 этим срезом не
заведено: тестовых браузеров в репозитории нет, это остаток `T-111` (`ADR-044` п. 7).
"""

from __future__ import annotations

import ast
import pathlib
import re
from typing import Final, get_args

from apps.web.console_actions import (
    CONSOLE_ACTIONS,
    CONSOLE_ACTIONS_KEY,
)
from apps.web.main import (
    STATIC_MOUNT_PATH,
    STATIC_SUBDIR,
    STYLESHEET_FILE,
    STYLESHEET_GLOBAL,
    STYLESHEET_URL,
)
from apps.web.navigation import (
    CONSOLE_NAVIGATION,
    CONSOLE_SECTIONS,
    NAVIGATION_ARIA_LABEL,
    NAVIGATION_BOUNDARY_NOTES,
    NAVIGATION_GLOBAL,
    NAVIGATION_UNBUILT_ADDRESSES,
)
from apps.web.routes.admin_security import ADMIN_SECURITY_PATH
from apps.web.routes.admin_users import ADMIN_USERS_PATH
from apps.web.routes.backtests import BACKTESTS_PATH
from apps.web.routes.market import MARKET_PATH
from apps.web.routes.notifications import ADMIN_NOTIFICATIONS_PATH
from apps.web.security.headers import CSP_POLICY
from apps.web.security.sessions import (
    CONSOLE_PATH,
    LOCKED_PATH,
    LOGIN_PATH,
    LOGOUT_PATH,
    MFA_ENROLL_PATH,
    MFA_RECOVERY_PATH,
    PROFILE_PATH,
    SECURITY_PATH,
    SESSION_EXPIRED_PATH,
    SESSIONS_PATH,
    TOTP_CODE_PATH,
)
from apps.web.store import ACCOUNTS_LIST_LIMIT, ACCOUNTS_PAGE_ROWS
from apps.web.ui_labels import (
    CODE_STATE_CSS_CLASSES,
    CODE_STATE_CSS_UNKNOWN,
    CODE_STATE_HINTS,
    CODE_STATE_LABELS,
    MFA_STATE_CSS_CLASSES,
    MFA_STATE_CSS_UNKNOWN,
    MFA_STATE_HINTS,
    MFA_STATE_LABELS,
    ROLE_LABELS,
    STATE_CSS_CLASSES,
    STATE_CSS_UNKNOWN,
    STATE_LABELS,
    CodeState,
)
from packages.identity.authorization import ROLES
from packages.identity.totp_enrollment import EnrollmentState

_ROOT: Final = pathlib.Path(__file__).resolve().parents[2]
_APPS_DIR: Final = _ROOT / "apps"
_CSS_PATH: Final = _APPS_DIR / "web" / "static" / "tbot.css"
_TEMPLATES_DIR: Final = _APPS_DIR / "web" / "templates"
_MAIN_PY: Final = _APPS_DIR / "web" / "main.py"
_PROFILE_PY: Final = _APPS_DIR / "web" / "routes" / "profile.py"
_ADMIN_USERS_PY: Final = _APPS_DIR / "web" / "routes" / "admin_users.py"
_ADMIN_USERS_HTML: Final = "admin_users.html"
_TZ_UI: Final = _ROOT / "docs" / "tz" / "09-web-ui-and-design.md"
_ADR_044: Final = _ROOT / "docs" / "adr" / "ADR-044-web-design-layer-and-profile-page.md"
_ADR_045: Final = _ROOT / "docs" / "adr" / "ADR-045-sessions-list-on-profile-page.md"
_ADR_046: Final = (
    _ROOT / "docs" / "adr" / "ADR-046-profile-security-status-layer-and-honest-boundaries.md"
)
_ADR_047: Final = (
    _ROOT / "docs" / "adr" / "ADR-047-admin-users-list-columns-last-login-2fa-telegram.md"
)
_ADR_049: Final = _ROOT / "docs" / "adr" / "ADR-049-admin-users-list-navigation-and-state-filter.md"
_ADR_050: Final = _ROOT / "docs" / "adr" / "ADR-050-last-login-from-audit-log-aggregate.md"
_STORE_PY: Final = _APPS_DIR / "web" / "store.py"
_FRAGMENT_SUFFIX: Final = "fragments"

#: Закрытый перечень фрагментов разметки (`ADR-045` п. 2). Фрагмент — не страница: он не наследуется
#: каркасу и включается страницами, поэтому попадает в проверки стиля и классов, но не в проверку
#: «каждая страница наследуется каркасу». Новый файл в подкаталоге без строки здесь красит CI:
#: вторая копия таблицы сеансов или «свой» фрагмент одной из страниц обнаруживаются на пробе ниже.
FRAGMENT_TEMPLATES: Final = frozenset({"fragments/sessions_list.html"})

#: Признаки таблицы сеансов: подпись таблицы, ячейка действия, пометка текущего входа и имена
#: ключей контекста фрагмента. Каждый обязан встретиться ровно в одном шаблоне — в фрагменте.
#: Колонки («Устройство», «Адрес входа») маркерами не являются: страница подтверждения отзыва
#: одной сессии (`session_revoke.html`) называет те же поля, и это правильное совпадение — там
#: показывается ровно та строка, которую человек собирается отозвать. Колонка «Кому адресовано»
#: и ссылка `row.revoke_url` в разделе администратора тоже не маркеры: там отзывы выпуски
#: приглашений (`ADR-020`), другой объект и другой раздел (§9.3 п. 6).
_SESSIONS_TABLE_MARKERS: Final = (
    "<caption>Живые сеансы этой учётной записи</caption>",
    '<td class="row-actions">',
    '<span class="current-session">{{ current_label }}</span>',
    "{{ list_note }}",
    "{% if list_warning %}",
)


#: Обе страницы, которые обязаны включать фрагмент: `/profile` (срез `R2` задачи `T-111`) и
#: `/profile/sessions` (срез `R3e` задачи `T-102`).
_FRAGMENT_HOSTS: Final = ("profile.html", "sessions.html")

#: Карта разделов каркаса (срез `nav_base`, `ADR-053`). Закрытые множества держатся здесь, а не в
#: модуле карты: тест обязан различать «карта стала другой» и «карта осталась той же, но её
#: перестали печатать». Числа (`_NAV_SECTIONS_LIMIT`, `_NAV_NOTES_LIMIT`, `_NAV_NOTE_MAX_CHARS`)
#: замкнуты, как числа навигации списка: правка без документа красит CI.
_NAV_PY: Final = _APPS_DIR / "web" / "navigation.py"
_ADR_053: Final = _ROOT / "docs" / "adr" / "ADR-053-console-navigation-in-frame.md"

#: Разделы §9.3 пп. 4–7, 18–19: каждый обязан быть переходом карты. Пропажа ссылки — это
#: несуществующий явный путь к разделу, а не «меньше ссылок на одну». `/backtests` стоит здесь с
#: среза `T-506` `R2` (`ADR-097`): страница построена, и перечень непостроенных адресов обязан
#: был её лишиться в том же коммите — иначе «раздел есть, а перехода нет» выглядел бы готовым.
#: `/market` — та же история с среза `T-208` `R2` (`ADR-133`): п. 18 построен, и карта обязана
#: принять его переходом, а перечень непостроенных — лишиться.
NAV_SECTION_ADDRESSES: Final[frozenset[str]] = frozenset(
    {
        PROFILE_PATH,
        SECURITY_PATH,
        ADMIN_USERS_PATH,
        ADMIN_SECURITY_PATH,
        MARKET_PATH,
        BACKTESTS_PATH,
    }
)

#: Единственное исключение из карты §9.3: страница построена (`ADR-028`, `T-116`), но в карте ТЗ её
#: нет, потому что §9.3 писался до этого решения. Исключение называется документом.
NAV_MAP_EXCEPTIONS: Final[frozenset[str]] = frozenset({ADMIN_NOTIFICATIONS_PATH})

#: Адреса, которые разделами не являются и переходом в шапке становиться не могут: корень —
#: служебная заглушка вехи `M1`, `logout` — мутация с токеном формы (`ADR-008`), `sessions` — второй
#: путь к содержимому страницы «Профиль» (`ADR-045` п. 2), остальные — церемония входа (§9.3 пп. 1–3),
#: которую печатает поток входа.
NAV_NOT_SECTIONS: Final[frozenset[str]] = frozenset(
    {
        CONSOLE_PATH,
        LOGOUT_PATH,
        SESSIONS_PATH,
        LOGIN_PATH,
        TOTP_CODE_PATH,
        MFA_ENROLL_PATH,
        MFA_RECOVERY_PATH,
        SESSION_EXPIRED_PATH,
        LOCKED_PATH,
    }
)

#: Классы, которыми каркас оформляет карту. Каждый обязан иметь правило в слое и быть использован
#: разметкой: мёртвое правило неотличимо от незакрытой половины.
NAV_CSS_CLASSES: Final[frozenset[str]] = frozenset(
    {"console-nav", "console-nav-list", "console-nav-link", "console-nav-note"}
)

#: Числа карты: переходов, подсказок и длины подсказки (§9.2 «подсказки короткие и технические»).
_NAV_SECTIONS_LIMIT: Final = 7
_NAV_NOTES_LIMIT: Final = 3
_NAV_NOTE_MAX_CHARS: Final = 240
#: Реестр действий каркаса (срез `logout_frame`, `ADR-079`; находка п. 2 приёмки `T-106`). Как и
#: числа карты разделов, закрытое множество адресов и границы держатся здесь, а не в модуле: проба
#: обязана различать «реестр стал другим» и «реестр остался тем же, но его перестали печатать».
#: `_CONSOLE_ACTIONS_LIMIT` — число действий (новое действие требует маршрута, своей охраны и
#: решения заказчика, а не строки в реестре); `_CONSOLE_ACTION_LABEL_MAX_CHARS` — потолок длины
#: подписи: шапка печатается на каждой странице и переносится на 390 знаках (§9.1 «корректная
#: работа на 768 и 390»); `_ROUTE_METHODS_MIN` и `_TEMPLATE_RESPONSES_MIN` — нижние границы
#: разбора слоя маршрутов, чтобы половинчатый разбор не изображал проверку (замер головы среза
#: назван `ADR-079` п. 5).
_ACTIONS_PY: Final = _APPS_DIR / "web" / "console_actions.py"
_CSRF_PY: Final = _APPS_DIR / "web" / "security" / "csrf.py"
_ROUTES_DIR: Final = _APPS_DIR / "web" / "routes"
_ADR_079: Final = _ROOT / "docs" / "adr" / "ADR-079-console-frame-logout-action-gate.md"

#: Адрес действия замкнут здесь, а не читается из самого реестра: иначе проверка «реестр действий
#: не пересёкся с картой разделов» сверялась бы сама с собой.
CONSOLE_ACTION_ADDRESSES: Final[frozenset[str]] = frozenset({LOGOUT_PATH})
_CONSOLE_ACTIONS_LIMIT: Final = 1
_CONSOLE_ACTION_LABEL_MAX_CHARS: Final = 24
#: Подписи действий замкнуты списком: длина держит потолок, а слово держит перечень.
_CONSOLE_ACTION_LABELS: Final[tuple[str, ...]] = ("Выйти",)
_ROUTE_METHODS_MIN: Final = 36
_TEMPLATE_RESPONSES_MIN: Final = 17

#: Признаки элемента управления действием в разметке каркаса. Класс у формы не заводился
#: намеренно: каждый класс обязан иметь правило в слое (`ADR-044` п. 2), а оформление кнопки слой
#: уже описывает элементом `button` и классами `.button`, `.button-secondary`.
_ACTION_FORM_MARKERS: Final = (
    '<form method="post"',
    'action="{{ action.address }}"',
    '<input type="hidden" name="csrf_token" value="{{ csrf_token }}">',
    '<button type="submit">{{ action.label }}</button>',
)

#: Что слой действий читать не должен: карту разделов (её импорт замкнул бы цикл импортов —
#: `ADR-079` п. 4), репозиторий, охрану доступа и общий источник контекста (иначе у токена и у
#: признака «живой сеанс есть» стало бы по два носителя).
_ACTIONS_ALLOWED_IMPORTS: Final[frozenset[str]] = frozenset(
    {"__future__", "dataclasses", "typing", "apps.web.security.sessions"}
)

#: Нижние границы разбора: пустой или половинчатый разбор не должен изображать проверку.
_PAGE_TITLES_MIN: Final = 12
_TZ_PAGE_MAP_MIN: Final = 20
#: Нижняя граница разбора «пункт §9.3 начинается с адреса»: пунктов 22, из них 21 начинают
#: строку с адреса (один пункт — адрес с параметром-шаблоном, его строка начинается иначе).
_TZ_MAP_ITEM_MIN: Final = 20

_TZ_PAGE_MAP_RE: Final = re.compile(r"^## 9\.3\b.*?^## 9\.4\b", re.DOTALL | re.MULTILINE)
_TZ_ADDRESS_RE: Final = re.compile(r"`(/[a-z][a-z0-9/_-]*(?:\{[a-z_]+\})?)`")
_CADDYFILE: Final = _ROOT / "deploy" / "caddy" / "Caddyfile"

#: Пороги §9.2 «Доступность (WCAG 2.1 AA)»: контраст ≥4.5:1 для текста и ≥3:1 для
#: графиков/рамок. Числа взяты из ТЗ, а не выбраны тестом.
AA_TEXT: Final = 4.5
AA_NON_TEXT: Final = 3.0

#: Верхняя граница скругления из §9.2 («без скруглений >4px») — то же число, что в токене
#: `--tbot-radius`, и оно проверяется ниже отдельно от определений токенов.
MAX_RADIUS_PX: Final = 4.0

#: Текстовые пары светлой схемы, которые создаёт слой: (передний план, фон). Перечислены явно,
#: потому что слой красит не «весь текст одним цветом»: подписи полей и подписи таблиц —
#: нейтральный, ссылки — акцент, состояния — семантика, и каждый из этих случаев обязан пройти
#: AA сам по себе. Разделители (`--tbot-line`) в списке нет намеренно: §9.2 требует «тонкие
#: разделители», это не носитель смысла, а обрамление таблицы; порог 3:1 к ним не применяется, и
#: проверка рамки фокуса (`--tbot-accent`) ниже покрывает то, что действительно должно видеться.
LIGHT_TEXT_PAIRS: Final[tuple[tuple[str, str], ...]] = (
    ("--tbot-text", "--tbot-bg"),
    ("--tbot-text", "--tbot-surface"),
    ("--tbot-accent", "--tbot-bg"),
    ("--tbot-accent", "--tbot-surface"),
    ("--tbot-neutral", "--tbot-bg"),
    ("--tbot-neutral", "--tbot-surface"),
    ("--tbot-profit", "--tbot-surface"),
    ("--tbot-loss", "--tbot-surface"),
    ("--tbot-warning", "--tbot-surface"),
)

#: Нитекстовые элементы светлой схемы: рамка фокуса и рамка действия обязаны отличаться от фона,
#: на котором стоят (§9.2 «focus-visible обязателен», §9.5 п. 3 — обход с клавиатуры).
LIGHT_NON_TEXT_PAIRS: Final[tuple[tuple[str, str], ...]] = (
    ("--tbot-accent", "--tbot-bg"),
    ("--tbot-accent", "--tbot-surface"),
    ("--tbot-accent", "--tbot-line"),
)

#: Те же пары для тёмной темы — проба-предупредитель (`ADR-044` п. 5).
DARK_TEXT_PAIRS: Final[tuple[tuple[str, str], ...]] = (
    ("--tbot-text-dark", "--tbot-bg-dark"),
    ("--tbot-text-dark", "--tbot-surface-dark"),
    ("--tbot-accent", "--tbot-bg-dark"),
    ("--tbot-accent", "--tbot-surface-dark"),
    ("--tbot-neutral", "--tbot-bg-dark"),
    ("--tbot-neutral", "--tbot-surface-dark"),
    ("--tbot-profit", "--tbot-surface-dark"),
    ("--tbot-loss", "--tbot-surface-dark"),
    ("--tbot-warning", "--tbot-surface-dark"),
)

#: Токены тёмной палитры: единственные объявленные, но не применяемые сейчас. Список держится
#: здесь, а не выводится из файла: «неиспользуемых переменных нет» было бы зелёным, если кто-то
#: добавит пятый мёртвый токен, и красным — когда тёмную схему включат.
DARK_TOKENS: Final[frozenset[str]] = frozenset(
    {"--tbot-bg-dark", "--tbot-surface-dark", "--tbot-text-dark", "--tbot-line-dark"}
)

#: Слова, которые не должны попадать в имя класса состояния (`ADR-044` п. 3): имя обязано
#: называть состояние, иначе правка цвета разъезжается по разметке страниц.
COLOR_WORDS_IN_CLASS: Final[tuple[str, ...]] = (
    "green",
    "red",
    "blue",
    "amber",
    "grey",
    "gray",
    "profit",
    "loss",
    "warning",
    "neutral",
    "danger",
    "info",
    "accent",
)

#: Диапазоны эмодзи и декоративных пиктограмм (§9.2 «без эмодзи и декоративных иконок»).
#: Проверка точечная, а не «весь файл ASCII»: комментарии слоя русские по определению.
_ICONIC_RANGES: Final[tuple[tuple[int, int], ...]] = (
    (0x2190, 0x21FF),  # стрелки
    (0x2300, 0x27BF),  # технические символы, дингбаты
    (0x2B00, 0x2BFF),  # стрелки и геометрические фигуры
    (0xFE00, 0xFE0F),  # варианты написания значков
    (0x1F000, 0x1FAFF),  # эмодзи
)

_COMMENT_RE: Final = re.compile(r"/\*.*?\*/", re.DOTALL)
_TZ_COMMENT_RE: Final = re.compile(r"\{#.*?#\}", re.DOTALL)
_TOKEN_DEF_RE: Final = re.compile(r"(--[a-z][\w-]*)\s*:\s*([^;{}]+);")
_TOKEN_USE_RE: Final = re.compile(r"var\((--[a-z][\w-]*)")
_HEX_RE: Final = re.compile(r"#[0-9a-fA-F]{3,8}\b")
_RULE_RE: Final = re.compile(r"([^{}]+)\{([^{}]*)\}", re.DOTALL)
_CLASS_RE: Final = re.compile(r"\.([a-zA-Z][\w-]*)")
_RADIUS_DECL_RE: Final = re.compile(r"border-radius\s*:\s*([^;{}]+);")
_PX_RE: Final = re.compile(r"(\d+(?:\.\d+)?)px")
_CLASS_ATTR_RE: Final = re.compile(r'class="([^"]*)"')
_FULL_VARIABLE_ATTR_RE: Final = re.compile(r"^\{\{\s*[a-zA-Z_][\w.]*\s*\}\}$")
_SVG_RE: Final = re.compile(r"<svg\b.*?</svg>", re.DOTALL)
_CADDY_COMMENT_RE: Final = re.compile(r"^\s*#.*$", re.MULTILINE)
_MOTION_BLOCK_RE: Final = re.compile(
    r"@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{(?:[^{}]*\{[^{}]*\})+[^{}]*\}"
)

#: Исключение из запрета hex-цветов — закрытое и по значениям, и по числу: модули QR-кода
#: привязки 2FA (шаблон `mfa_enroll.html`, срез `T-103`). Сканер требует тёмное по светлому,
#: значения машинные, а не тематические: палитра §9.2 их не нормирует, и привязка к теме
#: сломала бы сканирование. Разрешены ровно два значения, ровно внутри блока `<svg>`, ровно в
#: атрибуте `fill` — и ровно два вхождения на все шаблоны (`ADR-044` п. 2).
_QR_ALLOWED_FILLS: Final[frozenset[str]] = frozenset({"#fff", "#000"})
_QR_FILL_LIMIT: Final = 2


def _css_source() -> str:
    return _CSS_PATH.read_text(encoding="utf-8")


def _css_code() -> str:
    """Слой без комментариев: проверки формы читают исполняемое содержимое.

    Комментарий объясняет требование теми же словами, что и запрет («здесь нет `box-shadow`»), и
    поиск по тексту всего файла отказывал бы на собственном объяснении — ровно та причина, по
    которой в `tests/contract/test_web_security_contract.py` читается дерево разбора, а не текст.
    """
    return _COMMENT_RE.sub("", _css_source())


def _css_comments() -> str:
    """Только комментарии слоя: они несут обоснования, и часть проб обязана их видеть."""
    return "\n".join(_COMMENT_RE.findall(_css_source()))


def _token_definitions() -> dict[str, str]:
    return {name: value.strip() for name, value in _TOKEN_DEF_RE.findall(_css_code())}


def _selector_classes() -> set[str]:
    """Имена классов, которые слой действительно оформляет (левая часть правил).

    Правая часть (объявления) в расчёт не берётся: `content: ".foo"` или упоминание класса в
    значении не является правилом, а проверка «класс шаблона описан» требует именно правила.
    """
    classes: set[str] = set()
    for selector, _body in _RULE_RE.findall(_css_code()):
        classes.update(_CLASS_RE.findall(selector))
    return classes


def _template_names() -> list[str]:
    """Все шаблоны консоли, включая фрагменты вложенных каталогов.

    Срез `R2` задачи `T-111` завёл `templates/fragments/`, и перечисление верхнего уровня
    спрятало бы из контракта разметку, которую печатают две страницы: проверки запретов и классов
    перестали бы её видеть, а «неокрашенный хук» и инлайн-стиль в фрагменте неотличимы от тех же
    дефектов на странице. Относительный путь используется и как имя, и как адрес файла.
    """
    return sorted(
        path.relative_to(_TEMPLATES_DIR).as_posix() for path in _TEMPLATES_DIR.rglob("*.html")
    )


def _fragment_names() -> set[str]:
    return {name for name in _template_names() if "/" in name}


#: Фильтры разметки, которые считают строки показанного набора (`length` и псевдоним `count`).
_RE_FILTER_RE: Final = re.compile(r"\|\s*(?:length|count)(?![a-z_])")


def _template_code(name: str) -> str:
    """Разметка шаблона без комментариев Jinja.

    Комментарии ссылаются на путь файла, на номера `ADR` и на разделы ТЗ — это объяснение для
    читателя, а не атрибуты и не цвета. Проверять разметку вместе с ними означало бы краснеть на
    документации, а после первой же правки — научиться писать комментарии в обход пробы.
    """
    return _TZ_COMMENT_RE.sub("", (_TEMPLATES_DIR / name).read_text(encoding="utf-8"))


def _channel(value: float) -> float:
    """Линейная яркость канала по формуле WCAG 2.1 (та, что стоит за порогом 4.5:1)."""
    return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4


def _luminance(hex_value: str) -> float:
    digits = hex_value.lstrip("#")
    red, green, blue = (int(digits[index : index + 2], 16) / 255 for index in (0, 2, 4))
    return 0.2126 * _channel(red) + 0.7152 * _channel(green) + 0.0722 * _channel(blue)


def _contrast(foreground: str, background: str) -> float:
    """Отношение яростей (§9.2 «контраст ≥4.5:1»): (L1 + 0.05) / (L2 + 0.05)."""
    first, second = _luminance(foreground), _luminance(background)
    lighter, darker = max(first, second), min(first, second)
    return (lighter + 0.05) / (darker + 0.05)


def _pair_ratios(pairs: tuple[tuple[str, str], ...]) -> list[tuple[str, str, float]]:
    """Отношения пар, вычисленные из **определений токенов** слоя.

    Числа в тесте не хранятся: иначе правка цвета оставила бы пробу зелёной, а страница поехала бы.
    """
    tokens = _token_definitions()
    result: list[tuple[str, str, float]] = []
    for foreground, background in pairs:
        result.append((foreground, background, _contrast(tokens[foreground], tokens[background])))
    return result


def _tz_palette() -> set[str]:
    """Цвета нормативной таблицы §9.2 (строки «Палитра» и «Семантика»).

    Источник — файл ТЗ, а не копия таблицы в тесте: правка ТЗ (её делает только заказчик) обязана
    попросить пересмотреть слой, а не остаться незамеченной.
    """
    lines = [
        line
        for line in _TZ_UI.read_text(encoding="utf-8").splitlines()
        if line.startswith("| Палитра |") or line.startswith("| Семантика |")
    ]
    assert len(lines) == 2, f"нормативных строк палитры в §9.2 не две: {lines}"
    return {value.upper() for line in lines for value in re.findall(r"#[0-9a-fA-F]{6}", line)}


def _mount_calls(source: str) -> list[ast.Call]:
    """Вызовы `app.mount(...)` в фабрике приложения."""
    tree = ast.parse(source)
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "mount"
    ]


def _template_globals(source: str) -> set[str]:
    """Имена, которые фабрика приложения добавляет в глобальные переменные шаблонов.

    Поиск по тексту дал бы зелёный ответ на опечатке в имени: искомая строка совпала бы сама с
    собой. Разбор дерева смотрит, куда именно идёт запись и каким именем она подписана.
    """
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if (
                isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Attribute)
                and target.value.attr == "globals"
                and isinstance(target.slice, ast.Name)
            ):
                names.add(target.slice.id)
    return names


def _caddy_code() -> str:
    """`Caddyfile` без комментариев: объяснение словами «без unsafe-inline» — не политика."""
    return _CADDY_COMMENT_RE.sub("", _CADDYFILE.read_text(encoding="utf-8"))


def _svg_blocks(code: str) -> list[str]:
    """Блоки встроенной графики в разметке (сейчас это QR-код привязки 2FA)."""
    return _SVG_RE.findall(code)


def _motion_block(code: str) -> str:
    """Блок `prefers-reduced-motion`: единственное место, где разрешён `!important`."""
    return chr(10).join(_MOTION_BLOCK_RE.findall(code))


# ─── п. 1: один файл и его адрес ─────────────────────────────────────────────────────────────


def test_файл_слоя_ровно_один_и_он_лежит_там_где_раздаётся() -> None:
    """Один CSS-файл на процесс `web`, и адрес к нему собран из констант раздачи.

    `TZ` §9.2 называет слой `web/static/tbot.css`, а процесс `web` в раскладке репозитория живёт в
    `apps/web` (`ADR-044` п. 1, расхождение названо и в ADR, и в комментарии файла). Поэтому
    проверяется суффикс пути `static/tbot.css`, а не буквальный путь из ТЗ.
    """
    css_files = sorted(path.relative_to(_ROOT).as_posix() for path in _APPS_DIR.rglob("*.css"))
    assert css_files == [
        "apps/web/static/tbot.css"
    ], f"CSS-файлов должно быть ровно один: {css_files}"

    assert _CSS_PATH.is_file()
    assert _CSS_PATH.parent == _APPS_DIR / "web" / STATIC_SUBDIR
    assert _CSS_PATH.name == STYLESHEET_FILE
    expected_url = f"{STATIC_MOUNT_PATH}/{STYLESHEET_FILE}"
    assert expected_url == STYLESHEET_URL
    assert (
        _CSS_PATH.read_text(encoding="utf-8").count(":root {") == 1
    ), "блок `:root` обязан быть один: два блока — две палитры в одном файле"

    source = _MAIN_PY.read_text(encoding="utf-8")
    assert "StaticFiles" in source, "раздачу статики обязан обеспечивать `StaticFiles`"
    mounts = _mount_calls(source)
    assert any(
        node.args
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id == "STATIC_MOUNT_PATH"
        and any(
            isinstance(arg, ast.Call) and getattr(arg.func, "id", "") == "StaticFiles"
            for arg in node.args
        )
        for node in mounts
    ), "слой обязан раздаваться вызовом `app.mount(STATIC_MOUNT_PATH, StaticFiles(...))`"
    assigned = _template_globals(source)
    # Имена проверяются написанными в источнике: проба держит именно spelling записи, а
    # какое значение эти имена несут шаблонам — проверяет проба разметки каркаса ниже и
    # живая проба страницы (`console_navigation` в ответе).
    assert assigned == {"STYLESHEET_GLOBAL", "NAVIGATION_GLOBAL"}, (
        "в шаблоны подаются ровно две глобальные переменные «природы страницы»: адрес "
        f"дизайн-слоя (`{STYLESHEET_GLOBAL}` со значением {STYLESHEET_URL!r}) и карта "
        f"разделов (`{NAVIGATION_GLOBAL}`); найдено: {sorted(assigned)}"
    )


def test_шаблон_каркаса_ссылается_на_слой_без_литерала_адреса() -> None:
    """`base.html`: ровно одна ссылка на слой, адрес — из переменной шаблонов.

    Две ссылки означают два слоя и две правки палитры; литерал адреса — молча разъезжающийся путь
    раздачи. Проверка читает разметку без комментариев: в комментарии путь файла назван
    намеренно, как объяснение раскладки (`ADR-044` п. 1).
    """
    code = _template_code("base.html")
    links = re.findall(r"<link[^>]*>", code)
    style_links = [link for link in links if 'rel="stylesheet"' in link]
    assert len(style_links) == 1, f"ссылка на слой обязана быть одна: {style_links}"
    assert f"{{{{ {STYLESHEET_GLOBAL} }}}}" in style_links[0]
    assert "tbot.css" not in code, "литерала имени файла в разметке быть не должно"

    for name in _template_names():
        code = _template_code(name)
        assert "<style" not in code, f"{name}: элемент `<style>` запрещён (`REQ-web-01`)"
        if name == "base.html" or name in FRAGMENT_TEMPLATES:
            continue
        assert code.lstrip().startswith('{% extends "base.html" %}'), (
            f"{name}: страница обязана наследоваться каркасу — иначе ссылка на слой "
            "до неё не доходит, и страница оформляется «сама как получится»"
        )


def test_каркас_получает_карту_разделов_второй_глобальной_переменной() -> None:
    """У каркаса две глобальные переменные «природы страницы», и обе — из констант.

    Дизайн-слой и карта разделов нужны каждой странице; передать их вызовом одной страницы —
    значит получить страницу, у которой нет переходов, и выглядеть она будет как готовая. Проверка
    читает дерево разбора фабрики: куда именно идёт запись и каким именем она подписана, поэтому
    опечатка в имени переменной не остаётся зелёной.

    Значение второй переменной обязано быть собран из общих реестров (`CONSOLE_NAVIGATION` держит
    `NAVIGATION_ARIA_LABEL`, `CONSOLE_SECTIONS` и `NAVIGATION_BOUNDARY_NOTES`): копия карты внутри
    фабрики выглядела бы как «навигация есть», а правили бы её в двух местах.
    """
    assert NAVIGATION_GLOBAL != STYLESHEET_GLOBAL, "имена глобальных переменных каркаса совпали"

    source = _MAIN_PY.read_text(encoding="utf-8")
    значения: dict[str, str] = {}
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if (
                isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Attribute)
                and target.value.attr == "globals"
                and isinstance(target.slice, ast.Name)
                and isinstance(node.value, ast.Name)
            ):
                значения[target.slice.id] = node.value.id
    assert значения == {
        "STYLESHEET_GLOBAL": "STYLESHEET_URL",
        "NAVIGATION_GLOBAL": "CONSOLE_NAVIGATION",
    }, (
        "каркас обязан получать ровно адрес дизайн-слоя и карту разделов — именами из констант "
        f"`{STYLESHEET_GLOBAL}` и `{NAVIGATION_GLOBAL}`; найдено: {sorted(значения.items())}"
    )

    assert CONSOLE_NAVIGATION.aria_label == NAVIGATION_ARIA_LABEL
    assert CONSOLE_NAVIGATION.sections == CONSOLE_SECTIONS
    assert CONSOLE_NAVIGATION.notes == NAVIGATION_BOUNDARY_NOTES


def test_карта_разделов_ведёт_только_на_построенные_страницы() -> None:
    """Переходы каркаса — закрытое множество построенных разделов, без «ещё одной ссылки».

    Три половины правила:

    * разделы §9.3 пп. 4–7 обязаны быть в карте: пропажа перехода — это не «чуть меньше ссылок», а
      несуществующий явный путь к разделу (`ADR-047` формулирует §9.1 как «одно действие — один
      явный путь», `ADR-052` §12 требует подписей переходов);
    * адресов, которые разделами не являются, в карте быть не может: корень (`CONSOLE_PATH` = `/`)
      отвечает служебной заглушкой про веху `M1`, `/logout` — мутация с токеном формы (`ADR-008`),
      `/profile/sessions` — второй путь к содержимому, которое уже напечатано на `/profile`
      (`ADR-045` п. 2), а `/login`, `/totp`, `/locked`, `/session-expired`, `/mfa-enroll` и
      `/mfa-recovery` — церемония входа (§9.3 пп. 1–3), её печатает поток входа, а не шапка;
    * единственное исключение из карты §9.3 — `/admin/notifications`: страница построена (`ADR-028`,
      `T-116`), но в карте §9.3 её нет. Исключение названо документом, а не молчанием: контракт
      требует, чтобы `ADR-053` перечислил адрес исключения и каждый адрес, перехода на который нет.
    """
    адреса = [секция.address for секция in CONSOLE_SECTIONS]
    assert (
        len(адреса) == len(set(адреса)) == _NAV_SECTIONS_LIMIT
    ), f"переходов в карте должно быть ровно {_NAV_SECTIONS_LIMIT}: {адреса}"
    assert set(адреса) == NAV_SECTION_ADDRESSES | NAV_MAP_EXCEPTIONS, (
        f"карта разделов разошлась с закрытым набором: {sorted(адреса)}; разделы §9.3 "
        f"{sorted(NAV_SECTION_ADDRESSES)}, исключение {sorted(NAV_MAP_EXCEPTIONS)}"
    )

    посторонние = set(адреса) & NAV_NOT_SECTIONS
    assert not посторонние, (
        f"адреса {sorted(посторонние)} разделами не являются и переходом в шапке становиться не "
        "могут: корень — служебная заглушка, `logout` — мутация, `sessions` — второй путь к тому же "
        "содержимому, а церемонию входа печатает поток (§9.3 пп. 1–3)"
    )

    разрыв = set(адреса) - _route_address_literals() - set(NAV_MAP_EXCEPTIONS)
    assert not разрыв, f"переходы ведут на адреса без маршрута: {sorted(разрыв)}"

    документ = _ADR_053.read_text(encoding="utf-8")
    for адрес in NAV_MAP_EXCEPTIONS:
        assert адрес in документ, f"`ADR-053` не называет исключение карты §9.3 — адрес {адрес}"
    for адрес in NAV_NOT_SECTIONS:
        assert адрес in документ, f"`ADR-053` не объясняет отсутствие перехода на {адрес}"


def test_непостроенные_разделы_совпадают_с_картой_ТЗ_и_не_становятся_ссылками() -> None:
    """Граница «страницы ещё нет» держится документом, а не словом теста.

    Перечень непостроенных адресов выводится из карты §9.3: это адреса §9.3, у которых нет маршрута
    процесса. Так проверка работает в обе стороны:

    * построенная страница красит пробу, пока её адрес не переведён из
      `NAVIGATION_UNBUILT_ADDRESSES` в `CONSOLE_SECTIONS` — молчание о готовом разделе не зелёное;
    * адрес, которого в §9.3 нет, красит пробу со стороны документа: раздела техзаданию он не
      принадлежит, и карта обязана расти из ТЗ, а не из разметки.

    Вторая половина держит запрет ссылки в никуда: ни один непостроенный адрес не встречается в
    шаблонах как `href` — ни в каркасе, ни на странице. Граница объясняется словами
    (`NAVIGATION_BOUNDARY_NOTES`), а не переходом, который ответил бы `404`.
    """
    адреса_тз, адреса_шаблоны = _tz_page_map_addresses()
    assert адреса_шаблоны == {"/strategies/{id}"}, (
        f"карта §9.3 ожидала один адрес с параметром-шаблоном, а их другое множество: "
        f"{sorted(адреса_шаблоны)} — вывод перечня устроен иначе"
    )

    маршруты = _route_address_literals()
    ожидаемые = адреса_тз - маршруты
    assert ожидаемые, "разбор маршрутов не оставил ни одного адреса §9.3 без маршрута"
    assert set(NAVIGATION_UNBUILT_ADDRESSES) == ожидаемые, (
        f"перечень непостроенных разделов разошёлся с картой §9.3: в перечне "
        f"{sorted(NAVIGATION_UNBUILT_ADDRESSES)}, по документу без маршрута остались "
        f"{sorted(ожидаемые)}"
    )
    assert len(NAVIGATION_UNBUILT_ADDRESSES) == len(set(NAVIGATION_UNBUILT_ADDRESSES))

    for name in _template_names():
        разметка = _template_code(name)
        for адрес in NAVIGATION_UNBUILT_ADDRESSES:
            assert f'href="{адрес}' not in разметка, (
                f"{name}: ссылка на непостроенный адрес {адрес} — переход обещает страницу, "
                "которой нет (§9.2 строка «Состояния»)"
            )


def test_адреса_карты_взяты_из_констант_маршрутов_а_не_литералом() -> None:
    """`ConsoleSection(address=...)` — имя из импорта модуля маршрута, не литерал.

    Реестр, переписанный литералом, живёт отдельно от маршрутов: адрес опечатки не заметит ни
    сверка множеств (она сравнивает значения), ни редактор. Разбор держит структуру: у каждого
    вызова ровно два именованных аргумента, адрес — имя, и это имя импортировано из `apps.web.*`.
    Подпись остаётся литералом: она печатается и не является адресом.
    """
    дерево = ast.parse(_NAV_PY.read_text(encoding="utf-8"))
    вызовы = [
        узел
        for узел in ast.walk(дерево)
        if isinstance(узел, ast.Call)
        and isinstance(узел.func, ast.Name)
        and узел.func.id == "ConsoleSection"
    ]
    assert len(вызовы) == len(CONSOLE_SECTIONS), "карта строится не вызовами ConsoleSection"

    импортированные: set[str] = set()
    for узел in ast.walk(дерево):
        if isinstance(узел, ast.ImportFrom) and (узел.module or "").startswith("apps.web"):
            импортированные.update(псевдоним.asname or псевдоним.name for псевдоним in узел.names)
    assert импортированные, "реестр не импортирует адреса из модулей маршрутов"

    for вызов in вызовы:
        assert (
            not вызов.args
        ), "позиционные аргументы ConsoleSection запрещены: адрес и подпись путаются"
        аргументы = {ключ.arg: ключ.value for ключ in вызов.keywords}
        assert set(аргументы) == {"address", "label"}
        адрес = аргументы["address"]
        assert isinstance(адрес, ast.Name), (
            "адрес перехода обязан быть константой модуля маршрутов, а не строкой: "
            f"{ast.dump(адрес)[:80]}"
        )
        assert адрес.id in импортированные, f"адрес {адрес.id} не импортирован из модулей маршрутов"
        подпись = аргументы["label"]
        assert isinstance(подпись, ast.Constant), "подпись перехода обязана быть литералом"
        assert isinstance(подпись.value, str), "подпись перехода обязана быть строкой"


def test_порядок_переходов_карты_совпадает_с_нумерацией_разделов_ТЗ() -> None:
    """Порядок переходов держится нумерацией карты §9.3, а не самой картой.

    Сверка напечатанного набора с реестром (интеграционная проба) различает только «разметка
    отстала от реестра»: перестановка внутри самого реестра самосогласованна и зелёная, а человек
    получает последовательность разделов в ином порядке. Поэтому эталоном порядка служит
    нумерация пунктов §9.3: переходы обязаны идти в тех же номерах, что пункты техзадания.

    Раздел вне карты §9.3 (`NAV_MAP_EXCEPTIONS` — `/admin/notifications`, `ADR-053` п. 3) стоит в
    хвосте: его позиция названа отдельным утверждением, иначе «исключение где угодно» стало бы
    зелёным.
    """
    раздел = _TZ_PAGE_MAP_RE.search(_TZ_UI.read_text(encoding="utf-8"))
    assert раздел is not None, "в `docs/tz/09-web-ui-and-design.md` не нашёлся раздел «9.3»"
    пункты = re.findall(r"^(\d+)\.\s+`(/[a-z][a-z0-9/_-]*)`", раздел.group(0), re.MULTILINE)
    assert len(пункты) >= _TZ_MAP_ITEM_MIN, (
        f"разбор пунктов §9.3 отдал их меньше нижней границы {_TZ_MAP_ITEM_MIN}: {пункты} — "
        "формат карты изменился, и сравнение порядка стало бы пустым"
    )
    номера = {адрес: int(номер) for номер, адрес in пункты}
    assert len(номера) == len(пункты), f"в карте §9.3 один адрес встречается дважды: {пункты}"

    адреса = [секция.address for секция in CONSOLE_SECTIONS]
    из_тз = [адрес for адрес in адреса if адрес in номера]
    assert len(адреса) - len(из_тз) == len(
        NAV_MAP_EXCEPTIONS
    ), f"из карты выпал раздел вне §9.3: {адреса}; исключение — {sorted(NAV_MAP_EXCEPTIONS)}"
    ожидаемый = sorted(из_тз, key=lambda адрес: номера[адрес])
    assert из_тз == ожидаемый, (
        "порядок переходов не совпадает с нумерацией разделов §9.3: карта печатает "
        f"{[(адрес, номера[адрес]) for адрес in из_тз]}, а техзадание нумерует "
        f"{[(адрес, номера[адрес]) for адрес in ожидаемый]}"
    )

    хвост = адреса[len(адреса) - len(NAV_MAP_EXCEPTIONS) :]
    assert хвост == sorted(NAV_MAP_EXCEPTIONS), (
        f"раздел вне карты §9.3 обязан стоять в хвосте ({sorted(NAV_MAP_EXCEPTIONS)}), "
        f"иначе его позиция не названа: {адреса}"
    )


def test_подписи_переходов_совпадают_с_заголовками_страниц() -> None:
    """У раздела одно имя: подпись перехода — начало собственного заголовка страницы.

    Вторая формулировка того же раздела расходится при первой же правке заголовка или колонки, и
    обе формулировки самосогласованны: ни одна проверка страницы расхождения не увидит (тот же
    урок, что две копии подписей состояний — `ADR-046`, и две копии таблицы сеансов — `ADR-045`
    п. 2). Заголовок в карту целиком не переносится: переход короткий, а страница называет раздел
    полно (`/admin/users` — «Пользователи и приглашения»), поэтому правило держит «подпись обязана
    быть началом заголовка».

    Заголовки читаются из модулей маршрутов: `<h1>` всех страниц печатает `{{ page_title }}`, так
    что оффлайновый разбор и есть сравнение с напечатанным заголовком. Число найденных заголовков
    обязано быть не меньше нижней границы, иначе пустой разбор стал бы зелёным.
    """
    заголовки = _page_titles()
    assert len(заголовки) >= _PAGE_TITLES_MIN, (
        f"разбор нашёл заголовков меньше нижней границы {_PAGE_TITLES_MIN}: {sorted(заголовки)} — "
        "ключ контекста или форма его записи изменились, и сравнение стало бы пустым"
    )

    for секция in CONSOLE_SECTIONS:
        assert секция.label, f"у перехода на {секция.address} пустая подпись"
        совпадения = [заголовок for заголовок in заголовки if заголовок.startswith(секция.label)]
        assert совпадения, (
            f"подпись перехода {секция.label!r} не является началом заголовка страницы "
            f"{секция.address}: ни один напечатанный `page_title` не начинается с неё"
        )


def test_разметка_каркаса_печатает_карту_из_реестра_и_без_литералов() -> None:
    """Каркас печатает карту реестром: адресов, подписей и границ словами в разметке нет.

    Разметка проверяется как единственное место, где карта могла бы быть продублирована:

    * группа переходов одна, её подпись приходит переменной (`aria-label` из реестра: человек с
      клавиатуры различает «разделы консоли» и переходы конкретного списка, §9.5 п. 3), а переходы
      обёрнуты в список — шапка является перечнем разделов, а не россыпью ссылок;
    * ни одного `href` с литералом адреса: второй литерал разошёлся бы с адресами модулей маршрутов
      при первой правке, и переход повёл бы в никуда (`ADR-044` п. 1 держит тот же приём для адреса
      дизайн-слоя);
    * ни одной подписи перехода и ни одной границы словами в шаблоне: иначе правка раздела
      потребовала бы править два файла;
    * классы каркаса описаны в слое (неокрашенный хук выглядит как недоделка и не находится
      правкой палитры) и не используются впустую; цветов разметка не заводит — за это отвечает
      общая проба палитры;
    * подсказок не больше числа и каждая не длиннее границы: §9.2 «подсказки короткие и
      технические», а шапка печатается на каждой странице.
    """
    code = _template_code("base.html")

    группы = re.findall(r"<nav\b[^>]*>", code)
    assert len(группы) == 1, f"группа переходов каркаса обязана быть одна: {группы}"
    assert (
        f'aria-label="{{{{ {NAVIGATION_GLOBAL}.aria_label }}}}"' in code
    ), f"подпись группы переходов обязана приходить реестром (`{NAVIGATION_GLOBAL}.aria_label`)"
    assert (
        NAVIGATION_ARIA_LABEL not in code
    ), "подпись группы переходов не должна быть литералом в разметке: её держит реестр"

    assert "{% for section in console_navigation.sections %}" in code
    assert "{% for note in console_navigation.notes %}" in code
    assert (
        '<ul class="console-nav-list">' in code
    ), "переходы обязаны быть списком: шапка — перечень разделов, а не россыпь ссылок"
    assert "<li>" in code, "у переходов карты нет элемента списка: разметка сверстана заново"

    литералы = re.findall(r'href="(/[^"]*)"', code)
    assert not литералы, f"в каркасе не должно быть литералов адресов: {литералы}"

    for секция in CONSOLE_SECTIONS:
        assert секция.label not in code, (
            f"подпись перехода {секция.label!r} напечатана в разметке литералом: при правке "
            "реестра у раздела появится второе имя"
        )
    for note in NAVIGATION_BOUNDARY_NOTES:
        assert note not in code, "граница словами приходит реестром, а не текстом шаблона"

    assert 0 < len(NAVIGATION_BOUNDARY_NOTES) <= _NAV_NOTES_LIMIT, (
        f"подсказок под переходами должно быть от 1 до {_NAV_NOTES_LIMIT}: шапка печатается на "
        "каждой странице, а §9.2 держит формально-деловую тональность и короткие подсказки"
    )
    for note in NAVIGATION_BOUNDARY_NOTES:
        assert len(note) <= _NAV_NOTE_MAX_CHARS, (
            f"подсказка длиннее {_NAV_NOTE_MAX_CHARS} знаков (§9.2 «подсказки короткие и "
            f"технические»): {len(note)} — {note[:60]}…"
        )

    описанные = _selector_classes()
    не_описанные = sorted(NAV_CSS_CLASSES - описанные)
    assert not не_описанные, (
        f"классы каркаса {не_описанные} не имеют правила в слое: неокрашенный хук неотличим от "
        "недоделки (`ADR-044` п. 2)"
    )
    классы_каркаса: set[str] = set()
    for attribute in _CLASS_ATTR_RE.findall(code):
        классы_каркаса.update(attribute.split())
    assert классы_каркаса >= NAV_CSS_CLASSES, (
        f"каркас не использует классы {sorted(NAV_CSS_CLASSES - классы_каркаса)} — правила слоя "
        "стали мёртвыми"
    )


# ─── действия каркаса: выход (находка п. 2 приёмки `T-106`, срез `logout_frame`, `ADR-079`) ───


def _header_code(code: str) -> str:
    """Только шапка каркаса: от `<header` до `</header>` включительно.

    Граница нужна потому, что проверки «у раздела мутаций нет» и «у страницы одна форма» читают
    содержимое страницы, а каркас печатает действие в шапке. Без границы раздела эти проверки
    краснели бы на действии каркаса, а не на мутации раздела.
    """
    assert "<header" in code, "у каркаса нет открывающей шапки: разбор области пуст"
    assert "</header>" in code, "у каркаса нет закрывающей шапки: разбор области пуст"
    начало = code.index("<header")
    конец = code.index("</header>", начало) + len("</header>")
    return code[начало:конец]


def _route_dependency_graph() -> tuple[dict[str, set[str]], dict[str, str]]:
    """Граф зависимостей слоя маршрутов и таблица «метод + имя из декоратора → функция маршрута».

    Два объекта возвращаются вместе: маршрут нужно найти по адресу, а затем пройти по цепочке его
    охраны. Граф строится из двух источников одного слоя — псевдонимов вида
    `X = Annotated[Principal, Depends(require_y)]` (у псевдонима связи — имена `Depends`) и
    сигнатур функций охраны (у функции связи — имена аннотаций параметров). Без второго источника
    цепочка обрывалась бы на псевдониме и проверка «у действия есть токен» не доходила бы до
    `require_csrf`.

    Ключ таблицы — `"<метод>:<имя>"`, где `имя` — ровно то, что написано в декораторе (`LOGOUT_PATH`
    или литерал адреса). Разбор не переводит имена в адреса: иначе проверка сверялась бы с
    собственной таблицей, а не с декоратором маршрута.
    """
    граф: dict[str, set[str]] = {}
    маршруты: dict[str, str] = {}
    for путь in sorted(_ROUTES_DIR.rglob("*.py")):
        дерево = ast.parse(путь.read_text(encoding="utf-8"))
        for узел in дерево.body:
            имена: list[str] = []
            значение: ast.expr | None = None
            if isinstance(узел, ast.Assign):
                имена = [цель.id for цель in узел.targets if isinstance(цель, ast.Name)]
                значение = узел.value
            elif isinstance(узел, ast.AnnAssign) and isinstance(узел.target, ast.Name):
                имена = [узел.target.id]
                значение = узел.value
            for имя in имена:
                if значение is None:
                    continue
                связи = граф.setdefault(имя, set())
                for вызов in ast.walk(значение):
                    if (
                        isinstance(вызов, ast.Call)
                        and isinstance(вызов.func, ast.Name)
                        and вызов.func.id == "Depends"
                        and вызов.args
                    ):
                        связи.add(ast.unparse(вызов.args[0]))
                # Аннотации псевдонима (`Annotated[Principal, ...]`): `Principal` — связка с
                # функцией охраны, чья сигнатура ведёт дальше по цепочке.
                связи.update(
                    элемент.id
                    for элемент in ast.walk(значение)
                    if isinstance(элемент, ast.Name) and элемент.id.endswith("Principal")
                )
            if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef):
                связи = граф.setdefault(узел.name, set())
                связи.update(
                    ast.unparse(параметр.annotation)
                    for параметр in узел.args.args + узел.args.kwonlyargs
                    if параметр.annotation is not None
                )
                for декоратор in узел.decorator_list:
                    if (
                        isinstance(декоратор, ast.Call)
                        and isinstance(декоратор.func, ast.Attribute)
                        and декоратор.args
                    ):
                        аргумент = декоратор.args[0]
                        ключ: str | None = None
                        if isinstance(аргумент, ast.Name):
                            ключ = аргумент.id
                        elif isinstance(аргумент, ast.Constant) and isinstance(аргумент.value, str):
                            ключ = аргумент.value
                        if ключ is not None:
                            маршруты[f"{декоратор.func.attr}:{ключ}"] = узел.name
    return граф, маршруты


def _dependency_closure(граф: dict[str, set[str]], старт: str) -> set[str]:
    """Замыкание цепочки зависимостей: псевдоним → `Depends(...)` → сигнатура функции охраны."""
    посещено: set[str] = set()
    очередь = [старт]
    while очередь:
        имя = очередь.pop()
        if имя in посещено:
            continue
        посещено.add(имя)
        очередь += sorted(граф.get(имя, ()))
    return посещено


def test_реестр_действий_каркаса_закрыт_и_не_пересекается_с_картой_разделов() -> None:
    """Действий каркаса — замкнутое множество адресов, и ни одно не является разделом.

    Раздел и действие — два разных объекта шапки: раздел это переход (`GET`, ничего не меняет),
    действие — мутация (`POST` с токеном формы). Попали бы они в один реестр — и одно из двух стало
    бы неизбежным: либо переход, отзывающий доступ (GET-мутация, `ADR-008`: границы формы в строке
    запроса, а ссылка токен не предъявляет), либо раздел, напечатанный формою (человек не смог бы
    просто посмотреть страницу). Поэтому адрес действия обязан входить в закрытый перечень
    `NAV_NOT_SECTIONS` — адресов, которые разделами не являются, — и не пересекаться ни с картой
    разделов, ни с перечнем непостроенных адресов.

    Число действий замкнуто (`_CONSOLE_ACTIONS_LIMIT`): «ещё одна кнопка на всякий случай» — это
    второй разрушающий элемент без маршрута, без окна частоты (§10.1, `ADR-007`) и без основания в
    §9.3. Подписи держатся короткими (`_CONSOLE_ACTION_LABEL_MAX_CHARS`): шапка печатается на каждой
    странице и переносится на 390 знаках (§9.1 «корректная работа на 768 и 390»), а длинная подпись
    вытеснила бы карту разделов.
    """
    assert len(CONSOLE_ACTIONS) == _CONSOLE_ACTIONS_LIMIT, (
        f"действий каркаса ожидалось {_CONSOLE_ACTIONS_LIMIT}: новое действие требует маршрута, "
        "охраны и решения заказчика, а не строки в реестре"
    )
    адреса = {действие.address for действие in CONSOLE_ACTIONS}
    assert адреса == CONSOLE_ACTION_ADDRESSES, (
        f"адреса действий каркаса разошлись с закрытым множеством "
        f"{sorted(CONSOLE_ACTION_ADDRESSES)}: {sorted(адреса)}"
    )
    assert адреса <= NAV_NOT_SECTIONS, (
        f"действие {sorted(адреса - NAV_NOT_SECTIONS)} не входит в перечень адресов, которые "
        "разделами не являются: реестр действий и карта разделов начали пересекаться"
    )
    разделы = {секция.address for секция in CONSOLE_SECTIONS}
    assert not адреса & разделы, f"действие стало разделом: {sorted(адреса & разделы)}"
    assert not адреса & set(
        NAVIGATION_UNBUILT_ADDRESSES
    ), "действие ведёт на адрес из перечня непостроенных страниц — переход в никуда"
    assert len({действие.label for действие in CONSOLE_ACTIONS}) == len(
        CONSOLE_ACTIONS
    ), "у двух действий одинаковая подпись: человек различает действия словом"
    for действие in CONSOLE_ACTIONS:
        assert действие.label, "у действия пустая подпись: элемент управления без названия"
        assert (
            len(действие.label) <= _CONSOLE_ACTION_LABEL_MAX_CHARS
        ), f"подпись действия длиннее {_CONSOLE_ACTION_LABEL_MAX_CHARS} знаков"
    assert tuple(действие.label for действие in CONSOLE_ACTIONS) == _CONSOLE_ACTION_LABELS, (
        f"подписи действий каркаса разошлись с закрытым перечнем {list(_CONSOLE_ACTION_LABELS)}: "
        f"{[действие.label for действие in CONSOLE_ACTIONS]}: потолок длины держит длину, а слово "
        "держит этот перечень (поправка 1 к `ADR-053` называет подпись элемента)"
    )
    подписи_разделов = {секция.label for секция in CONSOLE_SECTIONS}
    assert not {действие.label for действие in CONSOLE_ACTIONS} & подписи_разделов, (
        "подпись действия совпала с подписью раздела: в одной строке шапки два разных объекта "
        "названы одним словом"
    )


def test_адрес_действия_каркаса_взят_из_константы_маршрута_а_не_литералом() -> None:
    """`ConsoleAction(address=...)` — имя из импорта слоя, а подпись — литерал.

    Приём тот же, что `ADR-053` п. 10 держит для карты разделов: реестр, переписанный литералом,
    живёт отдельно от маршрутов, и опечатка в адресе уводит форму в `404`, а сверка множеств
    значений такой ошибки не видит. Разбор дерева проверяет структуру вызова: ни позиционных
    аргументов, ровно именованные `address` и `label`, адрес — имя, импортированное из `apps.web.*`
    (для адреса — из модуля, где он назван один раз, `ADR-010` п. 3).
    """
    дерево = ast.parse(_ACTIONS_PY.read_text(encoding="utf-8"))
    вызовы = [
        узел
        for узел in ast.walk(дерево)
        if isinstance(узел, ast.Call)
        and isinstance(узел.func, ast.Name)
        and узел.func.id == "ConsoleAction"
    ]
    assert len(вызовы) == len(CONSOLE_ACTIONS), "реестр строится не вызовами ConsoleAction"

    импортированные: set[str] = set()
    for узел in ast.walk(дерево):
        if isinstance(узел, ast.ImportFrom) and (узел.module or "").startswith("apps.web"):
            импортированные.update(псевдоним.asname or псевдоним.name for псевдоним in узел.names)
    assert импортированные, "реестр действий не импортирует адреса из слоя маршрутов и доступа"

    for вызов in вызовы:
        assert (
            not вызов.args
        ), "позиционные аргументы ConsoleAction запрещены: адрес и подпись путаются местами"
        аргументы = {ключ.arg: ключ.value for ключ in вызов.keywords}
        assert set(аргументы) == {"address", "label"}, "у действия не тот набор именованных полей"
        адрес = аргументы["address"]
        assert isinstance(
            адрес, ast.Name
        ), f"адрес действия обязан быть константой, а не строкой: {ast.dump(адрес)[:80]}"
        assert адрес.id in импортированные, f"адрес {адрес.id} не импортирован из слоя `apps.web`"
        подпись = аргументы["label"]
        assert isinstance(
            подпись, ast.Constant
        ), "подпись действия обязана быть литералом: её задаёт реестр, а не выражение"
        assert isinstance(подпись.value, str), "подпись действия обязана быть строкой"


def test_действие_каркаса_ведёт_на_маршрут_с_токеном_и_без_маршрута_get() -> None:
    """Адрес действия обязан быть у маршрута `POST`, у того же адреса нет `GET`, и в охране — токен.

    Реестр говорит, куда уходит форма; маршрут отвечает, что там охранено. Проверка закрывает три
    расхождения:

    * действие уехало бы в `GET` — доступ отзывался бы ссылкой, закладкой и предзагрузкой браузера
      (`ADR-008`: мутация идёт пост-методом с токеном, а `GET` меняет состояние только у своих
      адресов-переходов);
    * маршрут действия потерял бы зависимость `require_csrf` — форма с кнопкой осталась бы без
      защиты, и счётчик частоты тут не помог бы (§8.3);
    * разбор цепочки охраны стал бы пустым и перестал бы что-либо сверять.

    Цепочка проходится по графу слоя маршрутов: псевдонимы `Annotated[..., Depends(...)]` и
    сигнатуры функций охраны. Это не поиск слова `require_csrf` по тексту: опечатку в имени
    зависимости или перенос охраны в другое место разбор видит обрывом цепочки.
    """
    граф, маршруты = _route_dependency_graph()
    assert (
        len(маршруты) >= _ROUTE_METHODS_MIN
    ), f"разбор маршрутов отдал их меньше нижней границы {_ROUTE_METHODS_MIN}: {sorted(маршруты)}"

    имена_действий: list[str] = []
    дерево = ast.parse(_ACTIONS_PY.read_text(encoding="utf-8"))
    for узел in ast.walk(дерево):
        if (
            isinstance(узел, ast.Call)
            and isinstance(узел.func, ast.Name)
            and узел.func.id == "ConsoleAction"
        ):
            for ключ in узел.keywords:
                if ключ.arg == "address" and isinstance(ключ.value, ast.Name):
                    имена_действий.append(ключ.value.id)
    assert len(имена_действий) == len(CONSOLE_ACTIONS), "адрес действия разобран не из реестра"

    for имя in имена_действий:
        assert f"post:{имя}" in маршруты, (
            f"у действия нет маршрута метода POST на адрес {имя}: форма каркаса ушла бы "
            "в несуществующий адрес"
        )
        assert f"get:{имя}" not in маршруты, (
            f"на адрес {имя} есть и GET-маршрут: действие можно было бы совершить ссылкой, "
            "закладкой или предзагрузкой браузера (`ADR-008`)"
        )
        цепочка = _dependency_closure(граф, маршруты[f"post:{имя}"])
        assert "require_csrf" in цепочка, (
            f"в цепочке охраны маршрута {имя} нет `require_csrf` ({sorted(цепочка)}): форма "
            "каркаса печатает токен, а предъявлять его стало бы некому"
        )


def test_слой_действий_не_решает_ни_о_роли_ни_о_допуске() -> None:
    """Условиями показа действия не могут быть роль, шаг входа и срок сеанса.

    `REQ-identity-01` и `ADR-017` п. 2: о допуске решает слой охраны, а не разметка и не реестр.
    Разбор держит это структурно: функция признака обязана состоять из одного `return`, условием
    которого служит `principal is None` (или `is not None`). Попытка дописать «а если роль
    оператор», «а если шаг парольный» или «а если сеанс скоро истечёт» — это второй носитель
    правила, который расходится с маршрутом при первой правке охраны; проба краснеет и заставляет
    менять документ решения, а не молча добавлять условие в слой.

    Отдельно держится запрет импортов: слой действий не читает репозиторий, не трогает охрану и не
    импортирует карту разделов. Последнее — не стиль: `apps/web/navigation.py` читает адреса модулей
    маршрутов, а модули маршрутов читают общий источник контекста, поэтому импорт карты из слоя
    действий замкнул бы цикл импортов (`ADR-079` п. 4).
    """
    дерево = ast.parse(_ACTIONS_PY.read_text(encoding="utf-8"))

    модули = {узел.module or "" for узел in ast.walk(дерево) if isinstance(узел, ast.ImportFrom)}
    модули |= {
        имя.name for узел in ast.walk(дерево) if isinstance(узел, ast.Import) for имя in узел.names
    }
    лишние = sorted(модули - _ACTIONS_ALLOWED_IMPORTS)
    assert not лишние, f"слой действий тянет недоступные ему модули: {лишние}"

    примитивы = {
        узел.func.id
        for узел in ast.walk(дерево)
        if isinstance(узел, ast.Call) and isinstance(узел.func, ast.Name)
    }
    запрещённые = {"authenticate", "enforce_role", "ensure_full_auth", "get_store", "open", "rglob"}
    assert (
        not примитивы & запрещённые
    ), f"слой действий зовёт чужие примитивы: {sorted(примитивы & запрещённые)}"
    assert not any(isinstance(узел, ast.Await) for узел in ast.walk(дерево)), (
        "слой действий стал асинхронным: он обязан отвечать на вопрос о наборе действий без "
        "обращения к базе"
    )

    функции = {
        узел.name: узел
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef)
    }
    assert "console_actions" in функции, "функция признака пропала из слоя действий"
    операторы = [
        оператор
        for оператор in функции["console_actions"].body
        # Пояснение функции (выражение-литерал) не считается оператором правила: оно не решает.
        if not (isinstance(оператор, ast.Expr) and isinstance(оператор.value, ast.Constant))
    ]
    assert len(операторы) == 1, (
        "у функции признака больше одного оператора, кроме пояснения: у правила показа появился "
        "второй носитель"
    )
    assert isinstance(операторы[0], ast.Return), "функция признака не возвращает значение"
    возвращаемое = операторы[0].value
    assert isinstance(возвращаемое, ast.IfExp), (
        "набор действий возвращается не условием: решение «печатать или нет» перестало быть "
        "структурно проверяемым"
    )
    проверка = возвращаемое.test
    пояснение = (
        "условие показа действия обязано быть «`principal is None`»: роль, шаг входа и срок сеанса "
        "решает слой охраны, а не реестр (`REQ-identity-01`, `ADR-017` п. 2)"
    )
    assert isinstance(проверка, ast.Compare), пояснение
    assert isinstance(проверка.left, ast.Name), пояснение
    assert проверка.left.id == "principal", пояснение
    assert len(проверка.ops) == 1, пояснение
    assert isinstance(проверка.ops[0], ast.Is | ast.IsNot), пояснение
    assert isinstance(проверка.comparators[0], ast.Constant), пояснение
    assert проверка.comparators[0].value is None, пояснение


def test_значение_действий_приносит_единственная_точка_контекста() -> None:
    """Действия входят в контекст страницы там же, где токен: в `csrf_context`.

    Второй носитель признака «есть ли живой сеанс» — это расхождение: страница показала бы кнопку и
    не выдала бы токен (или наоборот — выдала бы токен без кнопки, как до этого среза). Поэтому
    проверка держит, что значение приносит ровно одна точка слоя и что она же приносит токен:

    * `csrf_context` возвращает отображение с ключом `CONSOLE_ACTIONS_KEY`, а значение ключа даёт
      вызов слоя действий;
    * вызовов функции признака в `apps` ровно один, и лежит он в `apps/web/security/csrf.py`;
    * имя ключа названо ровно в двух модулях: где оно объявлено и где его переносят в контекст.

    Проверка читает дерево функции и возвращаемое отображение, поэтому правка «вернуть только
    токен» красная, а не зелёная.
    """
    дерево = ast.parse(_CSRF_PY.read_text(encoding="utf-8"))
    функции = {
        узел.name: узел
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef)
    }
    assert "csrf_context" in функции, "общая точка контекста пропала из слоя защиты"
    последний = функции["csrf_context"].body[-1]
    assert isinstance(последний, ast.Return), "общая точка контекста не возвращает значение"
    assert isinstance(
        последний.value, ast.Dict
    ), "общая точка контекста возвращает не отображение: проба перестала бы видеть ключи"
    ключи: list[str] = []
    значения: dict[str, str] = {}
    for ключ, значение in zip(последний.value.keys, последний.value.values, strict=True):
        assert isinstance(ключ, ast.Constant | ast.Name), (
            "ключи контекста общей точки обязаны быть названы явно: раскрытие отображения "
            "(`**`) прятало бы третий ключ или снимало бы один из двух"
        )
        ключи.append(ast.unparse(ключ))
        значения[ast.unparse(ключ)] = ast.unparse(значение)
    assert "'csrf_token'" in ключи, f"токен перестал приходить общей точкой: {ключи}"
    assert "CONSOLE_ACTIONS_KEY" in ключи, (
        f"ключ `{CONSOLE_ACTIONS_KEY}` не входит в контекст общей точки: каркас печатал бы "
        "действие по своему усмотрению"
    )
    assert (
        "console_actions(" in значения["CONSOLE_ACTIONS_KEY"]
    ), f"значение ключа даёт не слой действий: {значения['CONSOLE_ACTIONS_KEY']}"

    вызовы: list[str] = []
    где_назван_ключ: list[str] = []
    for путь in sorted(_APPS_DIR.rglob("*.py")):
        исходник = путь.read_text(encoding="utf-8")
        разобранное = ast.parse(исходник)
        вызовы += [
            str(путь)
            for узел in ast.walk(разобранное)
            if isinstance(узел, ast.Call)
            and isinstance(узел.func, ast.Name)
            and узел.func.id == "console_actions"
        ]
        if CONSOLE_ACTIONS_KEY in исходник:
            где_назван_ключ.append(str(путь))
    assert вызовы == [str(_CSRF_PY)], (
        f"набор действий вычисляется в нескольких местах ({вызовы}): второй носитель признака "
        "«живой сеанс есть» расходится с токеном"
    )
    assert sorted(где_назван_ключ) == sorted(
        [str(_ACTIONS_PY), str(_CSRF_PY)]
    ), f"имя ключа контекста названо не там, где объявлено и перенесено: {где_назван_ключ}"


def test_разметка_каркаса_печатает_действие_из_реестра_и_без_условий() -> None:
    """Каркас печатает действие реестром: в шапке, формой пост-метода, с токеном и без условия.

    Разметка — единственное место, где действие могло бы быть продублировано или решено по месту:

    * обход один, и имя переменной цикла обязано совпасть с ключом контекста (`CONSOLE_ACTIONS_KEY`):
      расхождение имени ключа и имени цикла на `StrictUndefined` было бы ошибкой рендеринга на
      каждой странице, а не «просто пустой шапкой» (тот же приём, что `NAVIGATION_GLOBAL`);
    * форма идёт в шапке, до содержимого страницы: содержимое — работа раздела, и мутация раздела
      обязана быть видна разделу, а действие каркаса не должно прятаться в чужом содержимом;
    * элементом управления является форма пост-метода, а не ссылка (`ADR-008`);
    * скрытое поле токена стоит внутри этой формы: поле одной формы не переносится в другую (§8.3);
    * в шапке нет ни одного `{% if %}` и ни одного слова о состоянии допуска: решение принимает
      слой, а пустой набор печатает ничего (`REQ-identity-01`, `ADR-017` п. 2);
    * ни адреса, ни подписи действия литералом: вторая копия расходится с реестром при правке;
    * форма в каркасе одна: второй разрушающий элемент шапки был бы новым действием без основания.

    Класс у формы не заводился: каждый класс обязан иметь правило в слое (`ADR-044` п. 2), а
    оформление кнопки слой описывает элементом `button` и классами `.button`, `.button-secondary`.
    """
    разметка = _template_code("base.html")
    шапка = _header_code(разметка)

    цикл = "{% for action in " + CONSOLE_ACTIONS_KEY + " %}"
    assert шапка.count(цикл) == 1, f"в шапке каркаса должен быть ровно один обход действий: {цикл}"
    assert "{% endfor %}" in шапка, "обход действий каркаса не закрыт"

    for признак in _ACTION_FORM_MARKERS:
        assert признак in шапка, f"в шаблоне каркаса нет признака элемента управления: {признак}"

    начало_формы = шапка.index('<form method="post"')
    конец_формы = шапка.index("</form>", начало_формы)
    assert '<input type="hidden" name="csrf_token"' in шапка[начало_формы:конец_формы], (
        "скрытое поле токена не внутри формы действия: мутация ушла бы без токена и была бы "
        "отклонена (§8.3)"
    )

    assert 'main id="main"' in разметка, "у каркаса нет содержимого страницы: границы области нет"
    assert шапка.index(цикл) < разметка.index(
        'main id="main"'
    ), "действие каркаса напечатано не в шапке: разметка раздела получила бы чужую мутацию"

    assert "{% if" not in шапка, (
        "шапка задала условие показа: о допуске решает слой охраны, а не разметка "
        "(`REQ-identity-01`, `ADR-017` п. 2)"
    )
    for слово in ("principal", "role", "auth_step", "revoked"):
        assert слово not in шапка, f"шапка спрашивает о допуске сама ({слово})"

    for действие in CONSOLE_ACTIONS:
        assert действие.address not in разметка, (
            f"адрес {действие.address} напечатан в шаблоне литералом: при правке маршрута форма "
            "ушла бы в никуда"
        )
        assert действие.label not in разметка, (
            f"подпись {действие.label!r} напечатана в шаблоне литералом: у действия появилось бы "
            "второе имя"
        )
    assert (
        разметка.count('<form method="post"') == 1
    ), "каркас напечатал больше одной формы: у шапки появилось бы второе разрушающее действие"


def test_действие_каркаса_не_становится_ссылкой_ни_в_одном_шаблоне() -> None:
    """Ни один шаблон не ведёт на адрес действия переходом и не называет его литералом.

    Проверка нужна в обе стороны. Запрет `href` закрывает соблазн «сделать выход ссылкой»: переход
    по ссылке отозвал бы доступ без токена и без подтверждения намерения, а браузер часть ссылок
    вызывает сам (предзагрузка, пауки). Запрет литерала адреса в разметке закрывает вторую половину:
    шаблон не должен знать адрес действия вовсе, иначе правка адреса оставила бы одну копию
    устаревшей (`ADR-010` п. 3: адрес назван в коде один раз).

    Разбор читает разметку без комментариев Jinja: комментарии называют номера `ADR` и разделы ТЗ, а
    не адреса разметки (`ADR-044` п. 4).
    """
    for имя in _template_names():
        разметка = _template_code(имя)
        for адрес in CONSOLE_ACTION_ADDRESSES:
            assert (
                f'href="{адрес}' not in разметка
            ), f"{имя}: на адрес действия {адрес} ведёт переход — мутация без токена (`ADR-008`)"
            assert (
                адрес not in разметка
            ), f"{имя}: адрес действия {адрес} назван литералом — вторая копия адреса маршрута"
        assert 'href="{{ action' not in разметка, (
            f"{имя}: переход ведёт переменной обхода действий: элементом управления стала ссылка, "
            "а не форма пост-метода с токеном (`ADR-008`)"
        )
    разметка_каркаса = _template_code("base.html")
    assert разметка_каркаса.count('action="{{ action.address }}"') == 1, (
        "разметка каркаса использует `{{ action.address }}` не один раз в атрибуте `action` "
        "формы: вторая копия адреса — это переход или вторая форма"
    )


def test_каждая_точка_рендера_страницы_несёт_контекст_токена() -> None:
    """Каждый `TemplateResponse` слоя получает контекст из общей точки.

    Так держится пара «токен и действие на одной странице»: если точка рендера соберёт контекст без
    `csrf_context`, каркас на этой странице не получит ни токена, ни набора действий — и либо
    упадёт на `StrictUndefined`, либо напечатает страницу, с которой нельзя выйти. На самой странице
    это не видно, поэтому проверка читает дерево разбора всех модулей маршрутов.

    Разбор идёт по функциям, а не по аргументам вызова рендера: контекст законно собирают
    присваиванием до вызова (`context = {...} | csrf_context(...)`), и сверка только аргументов
    краснила бы честный код. Число точек рендера держится нижней границей: пустой или половинчатый
    разбор слоя маршрутов сделал бы проверку пустой. Замер головы среза назван `ADR-079` п. 5.
    """
    найдено = 0
    for путь in sorted(_ROUTES_DIR.rglob("*.py")):
        дерево = ast.parse(путь.read_text(encoding="utf-8"))
        for узел in ast.walk(дерево):
            if not isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            точки = [
                вызов
                for вызов in ast.walk(узел)
                if isinstance(вызов, ast.Call)
                and isinstance(вызов.func, ast.Attribute)
                and вызов.func.attr == "TemplateResponse"
            ]
            if not точки:
                continue
            найдено += len(точки)
            assert "csrf_context" in ast.unparse(узел), (
                f"{путь}::{узел.name}: функция печатает страницу без общей точки `csrf_context` — "
                "страница осталась бы без токена и без действия каркаса"
            )
    assert найдено >= _TEMPLATE_RESPONSES_MIN, (
        f"точек рендера найдено {найдено}, а нижней границы {_TEMPLATE_RESPONSES_MIN} не хватает: "
        "разбор слоя маршрутов стал половинчатым"
    )


def test_числа_и_имена_действия_каркаса_зафиксированы_документом() -> None:
    """`ADR-079` обязан существовать и называть те же имена и числа, что держат пробы.

    Границы действия каркаса держатся проверками, а не текстом кода, и поэтому обязаны быть названы
    документом: число действий, потолок длины подписи, имя слоя и имя ключа контекста, адрес
    маршрута, единственная точка контекста и запрет решать о показе по роли, шагу входа и сроку
    сеанса. Пропажа документа или отказ называть имя красит CI: проба и решение перестают быть об
    одном и том же.

    Отдельно сверяется поправка к `ADR-053` п. 3: та карта называла явный выход позицией заказчика,
    и закрытие находки обязано быть видно в прежнем документе, а не только в новом (`ADR-065` п. 5
    держит тот же приём для поправок: прежняя формулировка не переписывается молча).
    """
    assert _ADR_079.is_file(), f"документ решения не найден: {_ADR_079}"
    документ = _ADR_079.read_text(encoding="utf-8")
    код = (
        _ACTIONS_PY.read_text(encoding="utf-8")
        + _CSRF_PY.read_text(encoding="utf-8")
        + (_TEMPLATES_DIR / "base.html").read_text(encoding="utf-8")
    )

    имена = (
        "console_actions.py",
        CONSOLE_ACTIONS_KEY,
        "ConsoleAction",
        "csrf_context",
        "LOGOUT_PATH",
        "csrf_token",
        "ADR-053",
        "ADR-017",
        "ADR-008",
        "ADR-045",
        "REQ-identity-01",
    )
    for имя in имена:
        assert имя in документ, f"`ADR-079` не называет {имя} — проба и документ разошлись"
    for имя in ("console_actions", CONSOLE_ACTIONS_KEY, "ConsoleAction", "csrf_context"):
        assert имя in код, f"`{имя}` названо документом, но отсутствует в коде слоя и каркаса"

    assert "1f659ffe-0968-44bd-8193-b119a51c03b3" in документ, (
        "`ADR-079` не называет ask решения заказчика о форме выхода: решение заказчика не должно "
        "выглядеть выбором агента"
    )
    assert (
        "`_CONSOLE_ACTION_LABELS`" in документ
    ), "`ADR-079` не называет закрытый перечень подписей действия каркаса"
    assert (
        "apps/web/console_actions.py" in документ
    ), "`ADR-079` не называет путь слоя действий: документ обязан указывать, где живёт реестр"
    for имя, значение in (
        ("`_CONSOLE_ACTIONS_LIMIT`", _CONSOLE_ACTIONS_LIMIT),
        ("`_CONSOLE_ACTION_LABEL_MAX_CHARS`", _CONSOLE_ACTION_LABEL_MAX_CHARS),
        ("`_ROUTE_METHODS_MIN`", _ROUTE_METHODS_MIN),
        ("`_TEMPLATE_RESPONSES_MIN`", _TEMPLATE_RESPONSES_MIN),
    ):
        assert f"{имя} | {значение} |" in документ, (
            f"`ADR-079` не закрепляет границу {имя} числом {значение} строкой таблицы границ "
            "раздела 5: граница вне таблицы перестаёт быть названной, а снятие пола без правки "
            "оформления красит CI"
        )

    поправка = _ADR_053.read_text(encoding="utf-8")
    assert "Поправка 1" in поправка, "`ADR-053` не содержит поправки 1 — закрытие находки не видно"
    assert (
        "frame_form" in поправка
    ), "`ADR-053` поправка 1 не называет форму решения заказчика (`frame_form`)"
    for подпись in _CONSOLE_ACTION_LABELS:
        assert подпись in документ, (
            f"`ADR-079` не называет подпись действия {подпись!r}: слово элемента управления живёт "
            "в реестре, а документ решения обязан его называть"
        )
        assert подпись in поправка, (
            f"`ADR-053` поправка 1 не называет подпись элемента {подпись!r} — закрытие находки "
            "осталось бы словами без слова человека"
        )


def _tz_page_map_addresses() -> tuple[set[str], set[str]]:
    """Адреса карты страниц §9.3: без параметра-шаблона и с параметром-шаблоном.

    Источник — файл ТЗ, а не копия карты в тесте: правка ТЗ (её делает только заказчик) обязана
    попросить пересмотреть карту разделов, а не остаться незамеченной. Число адресов держит
    нижнюю границу: пустой или половинчатый разбор раздела не должен изображать проверку.
    """
    раздел = _TZ_PAGE_MAP_RE.search(_TZ_UI.read_text(encoding="utf-8"))
    assert раздел is not None, "в `docs/tz/09-web-ui-and-design.md` не нашёлся раздел «9.3»"
    все_адреса = set(_TZ_ADDRESS_RE.findall(раздел.group(0)))
    assert (
        len(все_адреса) >= _TZ_PAGE_MAP_MIN
    ), f"карта §9.3 отдала адресов меньше нижней границы {_TZ_PAGE_MAP_MIN}: {sorted(все_адреса)}"
    шаблоны = {адрес for адрес in все_адреса if "{" in адрес}
    return все_адреса - шаблоны, шаблоны


def _route_address_literals() -> set[str]:
    """Адреса, у которых есть маршрут: адресные литералы модулей слоя `web`.

    `apps/web/navigation.py` из разбора исключён: карта разделов перечисляет непостроенные адреса
    именно литералами, и посчитать их построенными означало бы «непостроенных страниц нет».
    """
    маршруты: set[str] = set()
    for path in _APPS_DIR.rglob("*.py"):
        if path == _NAV_PY:
            continue
        маршруты.update(re.findall(r'"(/[a-z][a-z0-9/_-]*)"', path.read_text(encoding="utf-8")))
    assert маршруты, "разбор не нашёл ни одного адресного литерала маршрутов"
    return маршруты


def _page_titles() -> set[str]:
    """Заголовки страниц, которые печатает `<h1>`: значения ключа контекста `page_title`.

    Ключ и форма записи — общее правило страниц слоя: `base.html` и все страницы печатают
    `{{ page_title }}` в `<h1>`.
    """
    заголовки: set[str] = set()
    for path in (_APPS_DIR / "web" / "routes").rglob("*.py"):
        заголовки.update(re.findall(r'"page_title":\s*"([^"]+)"', path.read_text(encoding="utf-8")))
    return заголовки


def test_фрагменты_закрыты_и_каждый_включён_страницей() -> None:
    """Подкаталог фрагментов закрыт перечнем, и фрагмент не бывает мёртвой разметкой.

    Фрагмент не наследуется каркасу: он не страница, а часть содержимого, и ссылка на слой доходит
    до него через страницу-хозяина. Исключение обязано быть перечислимым: иначе следующий срез
    заведёт «свой» фрагмент в том же подкаталоге, и проверки запретов перестанут его видеть.

    Вторая половина проверки держит обратное: файл, который никто не включает, — это не общий код,
    а копия, лежащая рядом. Именно так выглядит расхождение «на `/profile` одна таблица, на
    `/profile/sessions` другая», заведенное двумя правками в двух файлах (`ADR-045` п. 2).
    """
    found = _fragment_names()
    assert found == set(FRAGMENT_TEMPLATES), (
        f"список фрагментов разошёлся с перечнем контракта: найдено {sorted(found)}, "
        f"перечень {sorted(FRAGMENT_TEMPLATES)}"
    )
    for fragment in FRAGMENT_TEMPLATES:
        inclusion = f'{{% include "{fragment}" %}}'
        hosts = [name for name in _FRAGMENT_HOSTS if inclusion in _template_code(name)]
        assert hosts, f"фрагмент {fragment} не включается ни одной страницей"

    adr = _ADR_045.read_text(encoding="utf-8")
    for fragment in FRAGMENT_TEMPLATES:
        assert fragment in adr, f"`ADR-045` не называет фрагмент {fragment}"


def test_таблица_сеансов_лежит_в_одном_фрагменте() -> None:
    """Признаки таблицы сеансов встречаются ровно по одному разу на все шаблоны.

    Это и есть запрет второй копии: пока таблица описана один раз, правка колонок доходит до обеих
    страниц одной строкой, а два набора колонок (§9.3 п. 4 называет их одними и теми же полями)
    расходятся молча — ни одна проверка страницы этого не заметит, потому что каждая страница будет
    самосогласованна.
    """
    for marker in _SESSIONS_TABLE_MARKERS:
        owners = [name for name in _template_names() if marker in _template_code(name)]
        assert owners == ["fragments/sessions_list.html"], (
            f"признак таблицы {marker!r} найден в шаблонах {owners}: список сеансов обязан жить "
            "в одном фрагменте (`ADR-045` п. 2)"
        )
    for host in _FRAGMENT_HOSTS:
        assert '{% include "fragments/sessions_list.html" %}' in _template_code(
            host
        ), f"{host} не включает общий фрагмент: страница печатает «свой» список сеансов"


def test_профиль_собирает_список_теми_же_слоями_что_и_страница_сеансов() -> None:
    """Оба адреса собирают набор одним кодом: второй запрос к таблице — второй набор строк.

    Проверка читает дерево разбора и только тела двух функций — обработчика страницы и сборки
    строки «Последний вход». Модуль целиком проверять нельзя: там же живёт смена пароля, а ей
    набор кандидатов нужен по основанию `ADR-008` (отозвать остальные сеансы), и это другой вызов
    с другим основанием.

    Дерево, а не текст: упоминание имени в комментарии или в docstring не должно изображать
    переиспользование. Если страница профиля пойдёт своим путём (`store.user_sessions` плюс своя
    сборка строк), вернётся расхождение «строка „Последний вход“ называет сеанс, которого в
    таблице нет» — дефект, найденный при разборе среза `R1` и описанный в `ADR-045` п. 3.
    """
    profile_source = _PROFILE_PY.read_text(encoding="utf-8")
    tree = ast.parse(profile_source)
    bodies = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name in {"profile_page", "_last_login_row"}
    ]
    assert len(bodies) == 2, (
        "в модуле профиля не найдены обработчик страницы и сборка строки «Последний вход»: "
        f"найдены функции {[node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]}"
    )
    calls: set[str] = set()
    for body in bodies:
        for node in ast.walk(body):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name):
                calls.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                calls.add(node.func.attr)

    assert {
        "live_session_rows",
        "sessions_list_context",
    } <= calls, f"страница профиля не использует общий слой списка сеансов: найдено {sorted(calls)}"
    assert "user_sessions" not in calls, (
        "страница профиля читает список сеансов в обход общего слоя: второй запрос даёт другой "
        "набор, и строка «Последний вход» начинает называть сеанс, которого в таблице нет"
    )
    assert "session_row" not in calls, (
        "страница профиля не собирает строки списка сама: колонки готовит общий слой, иначе "
        "две таблицы разъедутся при первой правке набора полей (§9.3 п. 4)"
    )


# ─── п. 2–3: палитра и переменные ────────────────────────────────────────────────────────────


def test_палитра_из_ТЗ_лежит_в_слое_и_посторонних_цветов_в_нём_нет() -> None:
    """Множество цветов слоя равно множеству цветов нормативной таблицы §9.2.

    Обе половины нужны: «в ТЗ есть, а в слое нет» означает страницу без цвета по нормативу,
    «в слое есть, а в ТЗ нет» — цвет, появившийся по месту и не прошедший приёмку.
    """
    palette = _tz_palette()
    declared = {value for value in _token_definitions().values() if _HEX_RE.fullmatch(value)}
    in_code = {f"#{value.upper()}" for value in re.findall(r"#([0-9a-fA-F]{6})\b", _css_code())}
    assert in_code == declared, "цвет может стоять только в определениях токенов"
    assert (
        declared == palette
    ), f"в слое нет: {sorted(palette - declared)}; посторонние цвета: {sorted(declared - palette)}"


def test_каждый_используемый_токен_определён_а_неиспользованные_только_тёмные() -> None:
    """Неопределённая переменная — это молча неокрашенный элемент.

    Исключение из «используется» ровно одно и оно названо: четыре токена тёмной палитры, объявленные
    по `REQ-web-01` («палитра целиком в одном файле»), но не применяемые, пока не включена тёмная
    схема (`ADR-044` п. 5). Комментарий файла обязан объяснять причину — иначе следующий читатель
    «починит» переменные, не читая решения.
    """
    code = _css_code()
    defined = set(_token_definitions())
    used = set(_TOKEN_USE_RE.findall(code))
    assert used <= defined, f"используются необъявленные токены: {sorted(used - defined)}"
    unused = defined - used
    assert unused == set(DARK_TOKENS), (
        f"мёртвые токены вне тёмной палитры: {sorted(unused - DARK_TOKENS)}; "
        f"тёмные токены должны быть необъявленными: {sorted(DARK_TOKENS - unused)}"
    )
    assert not (used & DARK_TOKENS), "тёмная палитра не должна применяться, пока она не включена"
    assert "color-scheme: light" in code, "светлая схема обязана быть заявлена явно"
    assert (
        "тёмн" in _css_comments()
    ), "комментарий файла обязан объяснять, почему тёмные токены не применяются"


# ─── п. 2: запрет инлайн-стилей и hex-цветов в шаблонах (grep-проверка `REQ-web-01`) ─────────


def test_шаблоны_без_инлайн_стилей_цветов_и_внешних_адресов() -> None:
    """Та самая grep-проверка из `REQ-web-01`: ни стиля в разметке, ни цвета, ни чужого источника.

    `style=` отсекает и политика ответа (§8.3 `style-src 'self'` без `'unsafe-inline'`), но политика
    не объясняет, *почему* разметка так написана, и не ловит hex-цвет: он был бы валиден по CSP и
    при этом не находился бы правкой палитры. Внешний адрес запрещён и слоем, и `font-src 'self'`:
    консоль самохостится (`ADR-019`). Исключение одно и оно закрыто: модули QR-кода
    привязки (`fill="#fff"`/`fill="#000"`) — машинный носитель, который сканер читает
    только тёмным по светлому; числа и атрибуты перечислены в пробе ниже.
    """
    offenders: list[str] = []
    qr_fills = 0
    for name in _template_names():
        code = _template_code(name)
        # Встроенная графика (QR привязки) проверяется отдельно и по своим правилам: запрет
        # ниже относится к разметке страницы, чьи цвета обязаны быть из слоя (`ADR-044` п. 2).
        graphics = _svg_blocks(code)
        page = _SVG_RE.sub("", code)
        if re.search(r"\bstyle\s*=", page):
            offenders.append(f"{name}: атрибут `style`")
        if re.search(r"#[0-9a-fA-F]{3,8}\b", page):
            offenders.append(f"{name}: hex-цвет в разметке страницы")
        if re.search(r"\b(rgb|rgba|hsl|hsla|hwb|color)\s*\(", page):
            offenders.append(f"{name}: функция цвета в разметке")
        if re.search(r"https?://", page):
            offenders.append(f"{name}: внешний адрес (консоль самохостится)")
        for block in graphics:
            for attribute, value in re.findall(r"\b(fill|stroke)\s*=\s*\"([^\"]*)\"", block):
                if attribute != "fill" or value not in _QR_ALLOWED_FILLS:
                    offenders.append(f'{name}: {attribute}="{value}" в блоке графики')
                else:
                    qr_fills += 1
    assert not offenders, "нарушения запретов `REQ-web-01`: " + "; ".join(offenders)
    assert qr_fills == _QR_FILL_LIMIT, (
        f"исключение QR покрывает ровно {_QR_FILL_LIMIT} значения `fill` "
        f"({sorted(_QR_ALLOWED_FILLS)}); найдено {qr_fills}. Расширение исключения — правка "
        "контракта и `ADR-044` п. 2, а не ещё один цвет по месту"
    )


def test_классы_шаблонов_описаны_в_слое() -> None:
    """Неокрашенный хук неотличим от недоделки и не находится правкой палитры.

    Динамические значения (`class="{{ state_class }}"`) из этого перечня исключены: их имена
    проверяет проба про закрытое отображение классов, а не поиск по слою.
    """
    defined = _selector_classes()
    dynamic: list[str] = []
    missing: list[str] = []
    for name in _template_names():
        for attribute in _CLASS_ATTR_RE.findall(_template_code(name)):
            if "{" in attribute:
                assert _FULL_VARIABLE_ATTR_RE.fullmatch(attribute.strip()), (
                    f"{name}: атрибут `class` обязан быть либо статичным, либо одним значением "
                    f"из закрытого отображения, а не «{attribute}» — имя класса не складывается "
                    "из данных страницы (`ADR-044` п. 3)"
                )
                dynamic.append(f"{name}:{attribute.strip()}")
                continue
            for css_class in attribute.split():
                if css_class not in defined:
                    missing.append(f"{name}: .{css_class}")
    assert dynamic, "хотя бы один класс обязан выбираться кодом — иначе проба про отображение пуста"
    assert not missing, "классы шаблонов без правила в слое: " + ", ".join(missing)


def test_классы_состояний_выбирает_код_из_закрытого_отображения() -> None:
    """Отображение «состояние → класс» закрыто, синхронно с метками и описано в слое.

    Ключи обязаны совпасть с `STATE_LABELS`: правка состояний домена (§4.1) не должна дойти только
    до половины (слова есть, цвета нет — или наоборот). Значения обязаны иметь правило в слое, а
    имя значения — называть состояние, а не цвет: цвет назначает слой, и правка палитры не
    разъезжается по разметке. Класс для значения вне набора тоже обязан быть описан: страница не
    имеет права оставлять сломанные данные без оформления (§9.4).
    """
    assert set(STATE_CSS_CLASSES) == set(STATE_LABELS), (
        f"метки без класса: {sorted(set(STATE_LABELS) - set(STATE_CSS_CLASSES))}; "
        f"класс без метки: {sorted(set(STATE_CSS_CLASSES) - set(STATE_LABELS))}"
    )
    defined = _selector_classes()
    absent = sorted(
        value
        for value in set(STATE_CSS_CLASSES.values()) | {STATE_CSS_UNKNOWN}
        if value not in defined
    )
    assert not absent, f"классов состояний без правила в слое: {absent}"

    colored = sorted(
        value
        for value in set(STATE_CSS_CLASSES.values()) | {STATE_CSS_UNKNOWN}
        if any(word in value for word in COLOR_WORDS_IN_CLASS)
    )
    assert not colored, f"имена классов называют цвет, а не состояние: {colored}"

    profile_source = _PROFILE_PY.read_text(encoding="utf-8")
    assert "state_css_class(" in profile_source, "страница обязана брать класс из отображения"
    for name in _template_names():
        assert "state-" not in _template_code(
            name
        ), f"{name}: класс состояния не должен упоминаться в разметке — его выбирает код"

    assert set(ROLE_LABELS) == set(ROLES), "подпись роли вне набора ролей (§1.1, `ADR-016` п. 4)"


def test_состояния_привязки_и_резервных_кодов_полны_и_описаны_в_слое() -> None:
    """Две семьи состояний раздела `GET /profile/security` (`T-111` срез `R3`, `ADR-046` п. 3).

    Раздел обязан называть состояние второго фактора и состояние пачки кодов теми же словами, что и
    соседние разделы, поэтому у него нет права завести свою половину отображения. Правила:

    * **наборы ключей замкнуты доменом**: привязка — закрытый `EnrollmentState` плюс `none`
      («строки привязки нет» домен не возвращает, это даёт слой доступа), коды — `CodeState`,
      который возвращает одна функция `backup_code_state`; подписи, объяснения и классы обязаны
      покрывать весь набор, иначе правка домена доходит до половины (§9.4);
    * **каждый класс имеет правило в слое** и значение вне набора тоже: страница не оставляет
      сломанные данные без оформления;
    * **класс называет состояние, а не цвет**, и не занимает префикс `state-`: тот закреплен за
      доступом учётной записи (§8.1), и смешать «доступ закрыт» с «второй фактор не привязан» —
      значит соврать про безопасность (§9.2 «смысл не зависит от цвета»);
    * **семьи не пересекаются** между собой и с классами доступа: один класс не может означать два
      разных состояния.
    """
    mfa_states = set(get_args(EnrollmentState)) | {"none"}
    assert (
        set(MFA_STATE_LABELS) == mfa_states
    ), "MFA_STATE_LABELS: ключ вне закрытого набора привязки"
    assert set(MFA_STATE_HINTS) == mfa_states, "MFA_STATE_HINTS: ключ вне закрытого набора привязки"
    assert (
        set(MFA_STATE_CSS_CLASSES) == mfa_states
    ), "MFA_STATE_CSS_CLASSES: ключ вне закрытого набора привязки"

    # Состояния обязаны называться разными словами: две одинаковые подписи на разных состояниях
    # означают, что страница не различает их (§9.2 «смысл не зависит от цвета» работает только при
    # различимом слове). Различимость держит и пара семей: «привязан» и «коды выпущены» не могут
    # называться одинаково, иначе таблица теряет смысл строк.
    mfa_words = set(MFA_STATE_LABELS.values()) | set(MFA_STATE_HINTS.values())
    code_words = set(CODE_STATE_LABELS.values()) | set(CODE_STATE_HINTS.values())
    assert "" not in mfa_words | code_words, "пустая подпись или пустое объяснение состояния"
    assert len(set(MFA_STATE_LABELS.values())) == len(
        MFA_STATE_LABELS
    ), "два состояния привязки названы одним словом"
    assert len(set(CODE_STATE_LABELS.values())) == len(
        CODE_STATE_LABELS
    ), "два состояния кодов названы одним словом"
    assert not (
        set(MFA_STATE_LABELS.values()) & set(CODE_STATE_LABELS.values())
    ), "состояние привязки и состояние кодов названы одним словом"
    assert len(mfa_words) == len(MFA_STATE_LABELS) + len(
        MFA_STATE_HINTS
    ), "объяснение состояния привязки совпадает с подписью — это половина состояния"
    assert len(code_words) == len(CODE_STATE_LABELS) + len(
        CODE_STATE_HINTS
    ), "объяснение состояния кодов совпадает с подписью — это половина состояния"

    code_states = set(get_args(CodeState))
    assert set(CODE_STATE_LABELS) == code_states, "CODE_STATE_LABELS: ключ вне набора кодов"
    assert set(CODE_STATE_HINTS) == code_states, "CODE_STATE_HINTS: ключ вне набора кодов"
    assert (
        set(CODE_STATE_CSS_CLASSES) == code_states
    ), "CODE_STATE_CSS_CLASSES: ключ вне набора кодов"

    defined = _selector_classes()
    families = (MFA_STATE_CSS_CLASSES, CODE_STATE_CSS_CLASSES)
    unknowns = {MFA_STATE_CSS_UNKNOWN, CODE_STATE_CSS_UNKNOWN}
    described = {value for family in families for value in family.values()} | unknowns
    absent = sorted(value for value in described if value not in defined)
    assert not absent, f"классов состояний без правила в слое: {absent}"

    colored = sorted(
        value for value in described if any(word in value for word in COLOR_WORDS_IN_CLASS)
    )
    assert not colored, f"имена классов называют цвет, а не состояние: {colored}"
    defined = _selector_classes()
    families = (MFA_STATE_CSS_CLASSES, CODE_STATE_CSS_CLASSES)
    absent = sorted(
        [value for family in families for value in family.values() if value not in defined]
        + [MFA_STATE_CSS_UNKNOWN, CODE_STATE_CSS_UNKNOWN]
        if MFA_STATE_CSS_UNKNOWN not in defined or CODE_STATE_CSS_UNKNOWN not in defined
        else []
    )
    assert not absent, f"классов состояний без правила в слое: {absent}"

    colored = sorted(
        value
        for family in families
        for value in set(family.values()) | {MFA_STATE_CSS_UNKNOWN, CODE_STATE_CSS_UNKNOWN}
        if any(word in value for word in COLOR_WORDS_IN_CLASS)
    )
    assert not colored, f"имена классов называют цвет, а не состояние: {colored}"

    reserved = sorted(value for value in described if value.startswith("state-"))
    assert not reserved, f"занят признак доступа учётной записи (§8.1): {reserved}"

    access_classes = set(STATE_CSS_CLASSES.values()) | {STATE_CSS_UNKNOWN}
    for family in families:
        overlap = access_classes & set(family.values())
        assert not overlap, f"один класс означает два разных состояния: {sorted(overlap)}"
    assert not set(MFA_STATE_CSS_CLASSES.values()) & set(
        CODE_STATE_CSS_CLASSES.values()
    ), "состояние привязки и состояние кодов названы одним классом"


def test_раздел_не_заводит_своего_названия_состояний() -> None:
    """У раздела `GET /profile/security` нет своей таблицы состояний (`ADR-044` п. 3, `ADR-046` п. 3).

    Проба читает `apps/web/routes/profile.py` деревом разбора: в модуле маршрута не может быть
    словарного литерала, хотя бы два ключа которого — имена состояний привязки или кодов. Именно
    так выглядит вторая копия подписей: домен отдаёт `confirmed`, а рядом появляется собственный
    словарь «`confirmed` → удобное слово». Таких копий у проекта уже было две, и обе разъезжались
    при правке домена (§9.1 «подписи состояний — на одном языке»).

    Вторая половина держит выбор класса кодом: литералы имён классов из слоя в модуле маршрута
    запрещены, маршрут обязан вызвать отображение. В разметке этих литералов тоже быть не может
    (проба выше покрывает `state-`, здесь проверяются собственные префиксы).
    """
    state_names = set(get_args(EnrollmentState)) | {"none"} | set(get_args(CodeState))
    profile_source = _PROFILE_PY.read_text(encoding="utf-8")
    tree = ast.parse(profile_source)
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue
            if not isinstance(node.value, ast.Dict):
                continue
            keys = [
                element.value
                for element in node.value.keys
                if isinstance(element, ast.Constant) and isinstance(element.value, str)
            ]
            overlap = state_names & set(keys)
            assert len(overlap) < 2, (
                f"{target.id}: вторая копия подписей состояний ({sorted(overlap)}) — "
                "единственный носитель подписей закрыт в apps/web/ui_labels.py"
            )

    source_classes = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    invented = sorted(
        (source_classes & set(MFA_STATE_CSS_CLASSES.values()))
        | (source_classes & set(CODE_STATE_CSS_CLASSES.values()))
    )
    assert (
        not invented
    ), f"класс состояния назван литералом в маршруте, а не отображением: {invented}"
    for accessor in ("mfa_state_css_class(", "code_state_css_class("):
        assert (
            accessor in profile_source
        ), f"маршрут обязан выбирать класс состояния через {accessor[:-1]} общего модуля"


#: Функции раздела `GET /admin/users`, которые собирают значения колонок §9.3 п. 6 (срез `R4`
#: задачи `T-111`). Модуль целиком проверять нельзя: в нём живут мутации раздела, которым чтение
#: сеансов и привязок цели нужно по другому основанию — `ADR-027` отзывает сеансы цели и снимает
#: привязку, и это другой вызов с другим предикатом.
_ADMIN_R4_FUNCTIONS: Final = frozenset(
    {
        "admin_users_page",
        "_shown_accounts",
        "_account_extras",
        "_account_row",
        "_totpstate_label",
    }
)


def test_раздел_администратора_берёт_время_и_состояние_из_общих_слоёв() -> None:
    """Колонки §9.3 п. 6 собираются общими слоями, а не вторым чтением (`ADR-047` пп. 2, 4, `ADR-050`).

    Проба читает дерево разбора `apps/web/routes/admin_users.py` и только тела функций сборки
    колонок. Требование держит два расхождения. Первое — стоимость: раздел печатает до
    `ACCOUNTS_LIST_LIMIT` записей, и `user_sessions`/`active_enrollment`/`audit_journal_page`
    построчно вернули бы страницу к сотням `SELECT` на один `GET` (офлайновая проба со счётчиком
    вызовов и живая проба по числу запросов к таблице закрывают это с двух сторон; здесь закрывается
    сам источник — откуда значения приходят). Второе — семантика: «Последний вход» в списке и на
    странице профиля обязан называть один момент и один носитель, иначе возвращается дефект
    `ADR-045` п. 3 («строка называет сеанс, которого в таблице нет») и возвращается прежняя
    зависимость значения от живых сеансов (`ADR-050`).

    Имя времени входа — `last_login_moments`: с среза `R8` задачи `T-111` агрегат журнала заменил
    массовое чтение сеансов. `audit_journal_page` стоит в запрещённом списке намеренно: перечень
    журнала построчным чтением колонки был бы тем же N+1, только дорогим вдвойне (у журнала нет
    потолка строк).

    Дерево, а не текст: упоминание имени в комментарии или в docstring не должно изображать
    переиспользование.
    """
    tree = ast.parse(_ADMIN_USERS_PY.read_text(encoding="utf-8"))
    bodies = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name in _ADMIN_R4_FUNCTIONS
    ]
    assert len(bodies) == len(_ADMIN_R4_FUNCTIONS), (
        "в модуле раздела не найдены функции сборки колонок: "
        f"искали {sorted(_ADMIN_R4_FUNCTIONS)}, нашли "
        f"{sorted(node.name for node in tree.body if isinstance(node, ast.FunctionDef))}"
    )
    calls: set[str] = set()
    for body in bodies:
        for node in ast.walk(body):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name):
                calls.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                calls.add(node.func.attr)

    assert {
        "last_login_moments",
        "active_enrollments",
        "mfa_state_of",
        "mfa_state_label",
        "mfa_state_css_class",
    } <= calls, f"раздел не использует общие слои колонок: найдено {sorted(calls)}"
    for per_row in (
        "user_sessions",
        "session_of_user",
        "active_enrollment",
        "audit_journal_page",
        "sessions_of_users",
        "last_login_column_values",
        "newest_login_moment",
    ):
        assert per_row not in calls, (
            f"раздел читает колонки через {per_row}: набор привязок и агрегат входа готовит общий "
            "слой, иначе список и `/profile` расходятся, а страница раздела превращается в "
            "построчное чтение журнала или в значение, зависящее от живых сеансов"
        )


def test_раздел_администратора_не_заводит_своего_названия_состояний() -> None:
    """У раздела §9.3 п. 6 нет своей таблицы состояний привязки и своих подписей в разметке.

    Та же проба, что держит `GET /profile/security` (`ADR-046` п. 3), применена к разделу
    администратора. До этого среза у раздела жил собственный набор из трёх подписей
    (`TOTP_BOUND_LABEL`/`TOTP_PENDING_LABEL`/`TOTP_NONE_LABEL`), и он уже разошёлся с доменом:
    просроченную незавершённую привязку раздел называл «привязка начата», а страница кода и раздел
    безопасности звали её состоянием `expired` (`ADR-047` п. 5). Запрещены одновременно и словарь
    имён состояний в модуле маршрута, и литералы имён классов, и подписи в разметке: разметка
    обязана печатать то, что выбрал код (§9.2 «статусы — цветовая пара», `ADR-044` п. 3).
    """
    state_names = set(get_args(EnrollmentState)) | {"none"}
    source = _ADMIN_USERS_PY.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if not isinstance(target, ast.Name) or not isinstance(node.value, ast.Dict):
                continue
            keys = [
                element.value
                for element in node.value.keys
                if isinstance(element, ast.Constant) and isinstance(element.value, str)
            ]
            overlap = state_names & set(keys)
            assert len(overlap) < 2, (
                f"{target.id}: вторая копия подписей состояний ({sorted(overlap)}) — "
                "единственный носитель подписей закрыт в apps/web/ui_labels.py"
            )

    source_literals = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    invented = sorted(source_literals & set(MFA_STATE_CSS_CLASSES.values()))
    assert (
        not invented
    ), f"класс состояния назван литералом в маршруте, а не отображением: {invented}"
    for accessor in ("mfa_state_label(", "mfa_state_css_class(", "mfa_state_of("):
        assert (
            accessor in source
        ), f"раздел обязан выбирать состояние через {accessor[:-1]} общего модуля"

    разметка = _template_code(_ADMIN_USERS_HTML)
    for label in MFA_STATE_LABELS.values():
        assert (
            label not in разметка
        ), f"подпись состояния привязки «{label}» напечатана разметкой, а не общим слоем"
    assert 'class="{{ row.mfa_class }}"' in разметка, (
        "класс состояния в клетке списка обязан приходить из отображения `MFA_STATE_CSS_CLASSES`: "
        "цвет состоянию назначает слой, а не разметка"
    )


def test_границы_списка_администратора_зафиксированы_документом() -> None:
    """Документ `ADR-047` обязан существовать и называть те же границы, что держат пробы.

    Проба не «проверяет текст ADR»: она связывает решение с кодом. У колонок §9.3 п. 6 три границы
    держатся пробами, а не кодом маршрута, — и ровно поэтому они обязаны быть названы в документе:

    * массовые чтения (`sessions_of_users`, `active_enrollments`) и лимит `ACCOUNTS_LIST_LIMIT` —
      иначе следующая сессия «оптимизирует» два запроса в один `JOIN` или вернёт построчное чтение;
    * клетка Telegram обозначена `NO_DATA_LABEL` и общим `TELEGRAM_NO_DATA_NOTE`, потому что
      носителя значения нет (`T-409`), — иначе пустая клетка выглядит недоделкой;
    * колонки принадлежат списку записей, а не очереди одобрения, и слот Alembic `0008` ради вывода
      не занимался.

    Пропажа документа или переименование этих имён красят CI: решение перестаёт быть тем же самым
    решением, которое проверяют пробы.
    """
    assert _ADR_047.is_file(), f"документ решения не найден: {_ADR_047}"
    adr = _ADR_047.read_text(encoding="utf-8")
    for name in (
        "sessions_of_users",
        "active_enrollments",
        "ACCOUNTS_LIST_LIMIT",
        "NO_DATA_LABEL",
        "TELEGRAM_NO_DATA_NOTE",
        "очереди одобрения",
        "T-409",
        "0008",
    ):
        assert name in adr, f"`ADR-047` не называет {name} — проба и документ разошлись"
    # Срез `R8` задачи `T-111`: массовое чтение сеансов из этого перечня осталось в тексте
    # `ADR-047` как история решения, а живой носитель колонки называет документ `ADR-050` —
    # проба ниже связывает его имена с кодом.


def test_обработчик_профиля_берёт_время_входа_из_общего_агрегата() -> None:
    """Таблица сеансов и строка «Последний вход» — разные носители на одной странице.

    Строка обязана читаться агрегатом журнала (`Store.last_login_moments`), а не постросным
    чтением сеансов и не прежней сборкой по списку: иначе страница снова начала бы называть
    входом то, что список уже не показывает, а `ADR-050` обещает журнал. Список сеансов при этом
    собирается общим слоем (`sessions_list_context`), а не своей сборкой строк.
    """

    tree = ast.parse((_PROFILE_PY).read_text(encoding="utf-8"))
    handler = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "profile_page"
    )
    calls: set[str] = set()
    for node in ast.walk(handler):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            calls.add(node.func.id)
        elif isinstance(node.func, ast.Attribute):
            calls.add(node.func.attr)
    assert {"sessions_list_context", "last_login_moments"} <= calls
    forbidden = {
        "sessions_of_users",
        "user_sessions",
        "session_of_user",
        "newest_login_moment",
        "last_login_column_values",
    }
    assert not calls & forbidden


def test_границы_времени_входа_зафиксированы_документом() -> None:
    """Документ `ADR-050` обязан существовать и называть те же границы, что держат пробы.

    Тот же порядок, что у проб `ADR-047` и `ADR-046`: проба связывает решение с кодом, а не
    пересказывает текст. У значения «Последний вход» границы держатся пробами, а не кодом маршрута,
    и обязаны быть названы в документе:

    * носитель — агрегат журнала `read_last_login_moments` / метод репозитория
      `last_login_moments`, а имя события — `LAST_LOGIN_ACTION` со значением `session.login` из
      закрытого реестра §8.7: вывод не имеет права изобрести своё имя события;
    * стоимость — одно агрегатное чтение на страницу и опора на пару `ix_audit_log_actor_at`; без
      названного основания следующая сессия «упростит» агрегат до перечня строк журнала, у которого
      нет потолка;
    * пустое значение обозначено `NO_DATA_LABEL`, а граница сохранённой части журнала названа
      сроком §2.8: «значения нет» и «входа не было» — разные утверждения (§9.4), и подставлять
      момент сеанса или дату создания записи нельзя;
    * таблицы живых сеансов перенос не затронул (`ADR-045`), и нового слота Alembic `0008` срез не
      занимал.

    Пропажа документа или переименование этих имён красят CI: решение перестаёт быть тем же самым
    решением, которое проверяют пробы.
    """
    assert _ADR_050.is_file(), f"документ решения не найден: {_ADR_050}"
    adr = _ADR_050.read_text(encoding="utf-8")
    for name in (
        "read_last_login_moments",
        "last_login_moments",
        "LAST_LOGIN_ACTION",
        "session.login",
        "ix_audit_log_actor_at",
        "NO_DATA_LABEL",
        "2.8",
        "ADR-045",
        "0008",
    ):
        assert name in adr, f"`ADR-050` не называет {name} — проба и документ разошлись"
    assert (
        "max(" in adr or "максимум" in adr
    ), "`ADR-050` не закрепляет, что максимум выбирает база, а не Python"


def test_границы_раздела_безопасности_зафиксированы_документом() -> None:
    """Документ `ADR-046` обязан существовать и называть те же границы, что держат пробы.

    Проба не «проверяет текст ADR»: она связывает решение с кодом. В разделе `GET /profile/security`
    три границы держатся пробами, а не кодом маршрута, — и ровно поэтому они обязаны быть названы в
    документе:

    * переходов к церемониалам входа нет (`/mfa-enroll` и `/mfa-recovery` названы в документе,
      проба запрещает их на странице) — иначе отсутствие ссылки читается как недоделка, а не как
      отказ сослаться на адрес, закрытый шагом входа (`ADR-015` п. 3);
    * классы состояний раздела не занимают префикс `state-` и называют состояние словом, а не
      цветом (в документе назван `mfa-lapsed` — доменное `expired` в имя класса брать нельзя);
    * привязка Telegram и личные настройки уведомлений обозначены общим знаком пустоты
      (`NO_DATA_LABEL`) с объяснением, а не выдуманным состоянием и не обещанной кнопкой.

    Пропажа документа или переименование этих имён красят CI: решение перестаёт быть тем же самым
    решением, которое проверяют пробы.
    """
    assert _ADR_046.is_file(), f"документ решения не найден: {_ADR_046}"
    adr = _ADR_046.read_text(encoding="utf-8")
    for name in (MFA_ENROLL_PATH, MFA_RECOVERY_PATH, "mfa-lapsed", "NO_DATA_LABEL"):
        assert name in adr, f"`ADR-046` не называет {name} — проба и документ разошлись"
    assert "state-" in adr, "`ADR-046` не закрепляет, что префикс `state-` занят доступом учётки"


# ─── навигация списка записей: фильтр, страница, счёт (`ADR-049`, срез `R6`) ──────────────────

#: Функции навигации списка учётных записей. Проба читает их тела, а не модуль целиком: в модуле
#: живут обработчики мутаций, и их обращения к репозиторию проверяются другим основанием (`ADR-020`).
_ADMIN_R6_FUNCTIONS: Final = frozenset(
    {
        "_accounts_filter_of",
        "_accounts_listing",
        "_listing_note",
        "_listing_rest_note",
        "_page_links",
        "_queue_note",
        "_render_section",
        "_query_values",
        "_section_counts",
    }
)

#: Числа и подписи, которые названы и в коде, и в документе решения: расхождение любого из них
#: красит CI, потому что проверка читает числа из кода, а объяснение чисел — из документа.
_ADR_049_NAMES: Final = (
    "ACCOUNTS_PAGE_ROWS",
    "ACCOUNTS_LIST_LIMIT",
    "accounts_totals",
    "single_query_param",
    "REPEATED_PARAM_REASON",
    "ACCOUNT_STATE_CHOICES",
    "USER_STATES",
    "ADR-047",
    "ADR-048",
    "page-note",
    "field-hint",
    "0008",
)


def test_навигация_списка_не_читает_построчно_и_не_считает_числа_в_разметке() -> None:
    """Стоимость страницы держится тремя массовыми чтениями; числа списка не выводятся из разметки.

    Проба читает дерево разбора `apps/web/routes/admin_users.py` (тела функций навигации) и сам
    шаблон раздела. Закрываются два расхождения.

    1. **Построчное чтение.** Список печатает страницу записей, и `user_sessions`/
       `session_of_user`/`active_enrollment` по строке вернули бы ту же стоимость N+1, против которой
       работает `ADR-047` п. 4: оффлайновая проба со счётчиком вызовов ловит фактическое число
       обращений, здесь закрывается источник — чем значения собираются. Обязательны обращения
       `accounts` (окно набора), `accounts_totals` (единственное дополнительное массовое чтение,
       `ADR-049` п. 4) и `single_query_param` (разбор адреса общим слоем, `ADR-049` п. 5).
    2. **Числа в разметке.** «Показано N из M», «не показано записей», «страница X из Y» и подписи
       переходов приходят контекстными ключами (`listing_note`, `listing_rest_note`, `page_links`):
       это утверждения о **непросмотренной** части таблицы, а `|length` знает только про то, что уже
       выбрано. Разметка, посчитавшая строки сама, назвала бы число, о котором страница ничего не
       знает, и ровно так же молчала бы о непросмотренном, как молчал потолок до этого среза.
    """
    tree = ast.parse(_ADMIN_USERS_PY.read_text(encoding="utf-8"))
    bodies = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name in _ADMIN_R6_FUNCTIONS
    ]
    assert len(bodies) == len(_ADMIN_R6_FUNCTIONS), (
        "в модуле раздела не найдены функции навигации списка: "
        f"искали {sorted(_ADMIN_R6_FUNCTIONS)}, нашли "
        f"{sorted(node.name for node in tree.body if isinstance(node, ast.FunctionDef))}"
    )
    calls: set[str] = set()
    for body in bodies:
        for node in ast.walk(body):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name):
                calls.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                calls.add(node.func.attr)

    for name in ("accounts", "accounts_totals", "single_query_param", "pending_invitations"):
        assert name in calls, f"навигация списка не использует {name}: найдено {sorted(calls)}"
    for per_row in ("user_sessions", "session_of_user", "active_enrollment"):
        assert per_row not in calls, (
            f"навигация списка читает строки или колонки построчно через {per_row}: набор читается "
            "массово (`ADR-047` п. 4), иначе страница раздела стоит дороже самого списка"
        )

    разметка = _template_code(_ADMIN_USERS_HTML)
    счёт = _RE_FILTER_RE.search(разметка)
    assert счёт is None, (
        f"разметка раздела считает строки показанного набора фильтром {счёт}:"
        " число записей под фильтр и число непросмотренного знает только агрегатный запрос"
        " слоя (`ADR-049` п. 4)"
    )
    assert "|length" not in разметка, (
        "разметка раздела считает строки сама: число записей под фильтр знает только агрегатный "
        "запрос слоя (`ADR-049` п. 4)"
    )
    for ключ in ("listing_note", "listing_rest_note", "page_links", "queue_note"):
        assert (
            ключ in разметка
        ), f"граница списка не напечатана контекстом `{ключ}` — её считает разметка"
    assert (
        'class="page-note"' in разметка
    ), "признак усечения списка обязан стоять на описанном в слое хуке `page-note`"
    assert (
        'class="field-hint"' in разметка
    ), "границы фильтра печатаются на описанном в слое хуке `field-hint`, а не инлайн-текстом"


def test_разделы_не_заводят_своего_разбора_параметров_адреса() -> None:
    """Правило «параметр однократен» живёт в одном модуле, а не в двух обработчиках.

    `ADR-048` п. 5 держит его для фильтров журнала, срез `R6` перенёс разбор в общий
    `apps/web/query_params.py`, потому что правилу понадобился второй потребитель. Второй копии
    правило запрещено тем же, чем запрещено две копии таблицы сеансов (`ADR-045`) и две копии
    подписей состояний (`ADR-046`): вторая копия отстаёт при первой правке, и обычно забывает
    отказ. Поэтому запрещены одновременно `parse_qsl` внутри любого модуля маршрутов (он не
    различает одно значение и два), повторная формулировка причины отказа и собственные
    `_single_param`/`_refusal_text` в модулях разделов.

    Проверка идёт по всем модулям `apps/web/routes/`, а не по двум известным: новый раздел не должен
    иметь возможности завести третий разбор молча.
    """
    разбор = _APPS_DIR / "web" / "query_params.py"
    assert разбор.is_file(), f"общий разбор параметров адреса не найден: {разбор}"
    общий = разбор.read_text(encoding="utf-8")
    assert "parse_qsl" in общий, "общий слой обязан читать сырую строку запроса, а не query_params"

    причина = "Один и тот же параметр задан в адресе несколько раз"
    встречено = 0
    for путь in sorted((_APPS_DIR / "web").rglob("*.py")):
        текст = путь.read_text(encoding="utf-8")
        if причина in текст:
            встречено += 1
            assert путь == разбор, (
                f"{путь}: вторая формулировка причины отказа — у раздела появится свой отказ "
                "от повторного параметра вместо общего"
            )
        if путь.parent.name == "routes":
            assert "parse_qsl" not in текст, (
                f"{путь}: модуль маршрутов разбирает адрес сам — `request.query_params` не "
                "различает одно значение и два, повтор параметра превратится в «взяли первое»"
            )

    assert встречено == 1, f"причина отказа от повторного параметра названа {встречено} раза"

    for имя in ("admin_users.py", "admin_security.py"):
        текст = (_APPS_DIR / "web" / "routes" / имя).read_text(encoding="utf-8")
        assert "single_query_param(" in текст, f"{имя}: раздел не пользуется общим разбором адреса"
        for самодельное in ("def _single_param", "def _refusal_text", "def _page_of"):
            assert (
                самодельное not in текст
            ), f"{имя}: в модуле маршрута появился свой разбор {самодельное[4:]}"


def test_числа_и_имена_навигации_списка_зафиксированы_документом() -> None:
    """Документ `ADR-049` обязан существовать и называть те же имена, что держат пробы.

    У навигации списка записей четыре границы держатся проверками, а не текстом кода, и поэтому они
    обязаны быть названы в документе:

    * размер страницы `ACCOUNTS_PAGE_ROWS` и потолок одного обращения `ACCOUNTS_LIST_LIMIT` — иначе
      следующая сессия «оптимизирует» листание в один запрос без потолка или поднимет размер
      страницы, и оффлайновые проверки перестанут сверяться с одними числами;
    * единственное дополнительное массовое чтение `accounts_totals` — иначе «показано N из M»
      начнёт считаться из длины выбранного набора, а второй счётчик разойдётся с первым;
    * закрытый набор значений фильтра (`USER_STATES`, `ACCOUNT_STATE_CHOICES`) и общий разбор
      адреса (`single_query_param`, `REPEATED_PARAM_REASON`) — иначе у раздела появится своё
      название состояния и свой отказ;
    * слот Alembic `0008` ради навигации не занимался, и колонки §9.3 п. 6 остаются списку, а не
      очереди одобрения (`ADR-047` п. 3), а фильтр журнала остаётся разделом `ADR-048`.

    Имена сверяются в обе стороны: каждое название из перечня есть и в документе, и в коде, а
    пропажа документа красит CI — решение перестаёт быть тем же решением, которое проверяют пробы.
    """
    assert _ADR_049.is_file(), f"документ решения не найден: {_ADR_049}"
    adr = _ADR_049.read_text(encoding="utf-8")
    код = "".join(
        путь.read_text(encoding="utf-8")
        for путь in (
            _ADMIN_USERS_PY,
            _STORE_PY,
            _APPS_DIR / "web" / "query_params.py",
            _APPS_DIR / "web" / "routes" / "admin_security.py",
        )
    )
    for имя in _ADR_049_NAMES:
        assert имя in adr, f"`ADR-049` не называет {имя} — проба и документ разошлись"
        if имя not in ("ADR-047", "ADR-048", "page-note", "field-hint", "0008"):
            assert имя in код, f"`{имя}` названо документом, но отсутствует в коде слоя и раздела"
    дерево = ast.parse(_ADMIN_USERS_PY.read_text(encoding="utf-8"))
    надписи: dict[str, str] = {}
    for узел in дерево.body:
        цель: ast.expr | None = None
        значение: ast.expr | None = None
        if isinstance(узел, ast.Assign):
            цель, значение = узел.targets[0], узел.value
        elif isinstance(узел, ast.AnnAssign):
            цель, значение = узел.target, узел.value
        if (
            isinstance(цель, ast.Name)
            and цель.id.startswith("PAGE_LINK_")
            and isinstance(значение, ast.Constant)
            and isinstance(значение.value, str)
        ):
            надписи[цель.id] = значение.value
    assert (
        len(надписи) == 4
    ), f"у раздела {len(надписи)} подписей переходов, ожидаем четыре: {надписи}"
    for имя, подпись in надписи.items():
        assert подпись in adr, (
            f"`{имя}` печатает «{подпись}», а `ADR-049` этого слова не называет — документ и раздел "
            "разошлись в подписях навигации"
        )
        assert имя in adr, f"`ADR-049` не называет константу подписи `{имя}`"
    assert (
        "ORDER BY" in adr or "created_at" in adr
    ), "`ADR-049` не закрепляет порядок, который делает страницу повторяемой"


def test_колонки_списка_не_получают_второго_носителя_в_разметке() -> None:
    """Колонки §9.3 п. 6 напечатаны разметкой ровно один раз — запрет второй копии на уровне источника.

    Оффлайновая проверка считает вхождения на отрендеренной странице (`ADR-047` п. 3), и этого
    мало: страница фикстуры может не содержать нужной строки, и «колонка есть один раз» останется
    зелёным. Здесь читается сам файл шаблона, поэтому вторая таблица с теми же колонками
    обнаруживается до запуска: `ADR-045` запрещает вторую копию таблицы сеансов по признакам таблицы,
    а `ADR-047` п. 3 запрещает вторую копию колонок очереди одобрения.

    Заодно проба держит, что клетка Telegram — это общий знак пустоты, а не поле записи: у раздела
    нет права завести свою колонку значений там, где носителя значения нет (`T-409`).
    """
    разметка = _template_code(_ADMIN_USERS_HTML)
    for заголовок in ("Последний вход", "2FA", "Telegram"):
        assert разметка.count(f'<th scope="col">{заголовок}</th>') == 1, (
            f"колонка «{заголовок}» напечатана разметкой не один раз — это вторая копия значений, "
            "собранных отдельным чтением"
        )
    for носитель in ("row.last_login", "row.mfa_label", "row.mfa_class"):
        assert разметка.count(f"{{{{ {носитель} }}}}") == 1, (
            f"значение колонки «{носитель}» печатается не один раз: второго носителя колонок "
            "раздела быть не может (`ADR-047` п. 3)"
        )
    assert разметка.count("{{ no_data_label }}") == 1, (
        "клетка Telegram обязана печататься общим знаком пустоты ровно один раз: у колонки нет "
        "своего значения и своей второй копии"
    )


# ─── окно списка выпусков: то же число, те же подписи, один построитель адреса ────────────────
#     (`ADR-049` поправка 1, срез `R7` задачи `T-111`)

#: Функции навигации списка открытых выпусков. Проба читает их тела, а не модуль целиком: в модуле
#: живут обработчики мутаций и выпуск ссылки со значением, а они проверяются другим основанием
#: (`ADR-020` п. 3, `ADR-021`).
_ADMIN_R7_FUNCTIONS: Final = frozenset(
    {
        "_query_values",
        "_invitations_page_of",
        "_section_counts",
        "_invitations_listing",
        "_invitations_note",
        "_invitations_rest_note",
        "_invitations_page_links",
        "_section_url",
        "_render_section",
    }
)

#: Имена, которые поправка 1 называет, а пробы читают из кода: расхождение красит CI с той же
#: стороны, что и перечень `ADR-049` п. 4. Значение имеет направление проверки: имена навигации
#: выпусков обязаны быть и в документе, и в коде слоя.
_ADR_049_AMENDMENT_NAMES: Final = (
    "invitations_total",
    "_open_invitation_conditions",
    "QUERY_INVITATIONS_PAGE",
    "invitations_page",
    "ACCOUNTS_PAGE_ROWS",
    "ACCOUNTS_LIST_LIMIT",
    "REJECT_PAGE_FORM",
    "REJECT_PAGE_RANGE",
    "PAGE_LINK_NEXT",
    "ADR-047",
    "0008",
)

#: Ключи контекста, которыми разметка печатает границы окна выпусков. Числа непросмотренного набора
#: не имеют второго носителя: `|length` знает только про показанное окно (`ADR-049` п. 4).
_R7_CONTEXT_KEYS: Final = (
    "invitations_listing_note",
    "invitations_rest_note",
    "invitations_boundary_note",
    "invitations_page_links",
)

#: Материалы допуска, которым не место в слое сборки строк списка и в его разметке (§8.4,
#: `ADR-020` п. 3). Список показывает адресата, роль, срок и состояние ссылки, но не ссылку.
_ACCESS_MATERIAL_MARKERS: Final = ("token", "hash", "secret", "cipher")


def _function_bodies(path: pathlib.Path, names: frozenset[str]) -> list[ast.FunctionDef]:
    """Тела функций раздела по именам; отсутствующая функция — отказ пробы, а не «пустое тело».

    Проверка, которая молча обходит пропавшую функцию, зелёная после удаленияполовины навигации: имя
    исчезает из модуля, и «никаких запрещённых обращений нет» становится правдой о пустоте.
    """
    дерево = ast.parse(path.read_text(encoding="utf-8"))
    найдено = {
        узел.name: узел
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef) and узел.name in names
    }
    пропавшие = sorted(names - найдено.keys())
    assert not пропавшие, (
        f"в {path.name} не найдены функции раздела: {пропавшие} — проба читает тела, а тела "
        "должны существовать"
    )
    return [найдено[имя] for имя in sorted(найдено)]


def test_окно_выпусков_читается_слоем_а_границы_напечатаны_кодом() -> None:
    """Список выпусков читается одним окном и одним счётчиком; числа окна не удваиваются.

    Срез добавил второму списку раздела навигацию, и вместе с ней появляются два новых расхождения.

    1. **Построчное чтение выпусков.** `invitation_of_id`/`invitation_by_hash` по строке вернули бы
       N обращений на страницу и выглядели бы зелёно на любой фикстуре; оффлайновая проба со
       счётчиком вызовов ловит фактическое число обращений, здесь закрывается источник.
    2. **Число окна вторым носителем.** Размер страницы держит константа `ACCOUNTS_PAGE_ROWS`; если
       она заменена литералом `20` (или списком выпусков начали управлять через
       `ACCOUNTS_LIST_LIMIT`), листание двух списков расходится числом, а строка «размер страницы —
       N» начинает врать про одно из окон. Поэтому литералов значения обеих констант в теле
       навигации быть не может.

    Разметка печатает границы контекстными ключами и обязана иметь ровно две строки о границах
    наборов и ровно два блока переходов: по одному на список.
    """
    тела = _function_bodies(_ADMIN_USERS_PY, _ADMIN_R7_FUNCTIONS)
    вызовы: set[str] = set()
    пределы: list[tuple[str, int]] = []
    размер_окна: list[int] = []
    for тело in тела:
        for узел in ast.walk(тело):
            if isinstance(узел, ast.Call):
                if isinstance(узел.func, ast.Name):
                    вызовы.add(узел.func.id)
                elif isinstance(узел.func, ast.Attribute):
                    вызовы.add(узел.func.attr)
                for довод in узел.keywords:
                    if (
                        довод.arg in ("limit", "offset")
                        and isinstance(довод.value, ast.Constant)
                        and isinstance(довод.value.value, int)
                    ):
                        пределы.append((довод.arg, довод.value.value))
            elif isinstance(узел, ast.Constant) and узел.value == ACCOUNTS_PAGE_ROWS:
                размер_окна.append(ACCOUNTS_PAGE_ROWS)

    for имя in ("pending_invitations", "invitations_total", "single_query_param", "_section_url"):
        assert имя in вызовы, f"навигация выпусков не использует {имя}: найдено {sorted(вызовы)}"
    for построчное in (
        "invitation_of_id",
        "invitation_by_hash",
        "invitation_of_hash",
        "user_sessions",
        "session_of_user",
        "active_enrollment",
    ):
        assert построчное not in вызовы, (
            f"навигация читает строки построчно через {построчное}: набор читается массово "
            "(`ADR-047` п. 4, `ADR-049` поправка 1 п. 2)"
        )
    assert not пределы, (
        f"навигация раздела подаёт окно или смещение литералом {пределы}: размер окна держит одна "
        f"константа ({ACCOUNTS_PAGE_ROWS}), а потолок одного обращения — константа "
        f"({ACCOUNTS_LIST_LIMIT}); два числа раздела расходятся при первой правке "
        "(`ADR-049` поправка 1 п. 1)"
    )
    assert not размер_окна, (
        f"в навигации раздела появился литерал {ACCOUNTS_PAGE_ROWS}: число окна держит константа "
        "слоя, иначе строка «размер страницы — N» начнёт врать про одно из двух окон"
    )

    разметка = _template_code(_ADMIN_USERS_HTML)
    for ключ in _R7_CONTEXT_KEYS:
        assert ключ in разметка, f"граница списка выпусков не напечатана контекстом `{ключ}`"
    assert (
        разметка.count('<p class="page-note">') == 2
    ), "у раздела должно быть ровно две строки о границах наборов: по одной на каждый список"
    assert (
        разметка.count('class="links"') == 2
    ), "переходов должно быть ровно два блока на описанном в слое хуке `links`"
    assert "|length" not in разметка, "разметка считает строки сама (`ADR-049` п. 4)"


def test_числа_и_имена_окна_выпусков_зафиксированы_поправкой_документа() -> None:
    """Поправка 1 к `ADR-049` обязана существовать и называть те же имена, что держат пробы.

    Листание второго списка раздела — не новое решение, а применение уже принятого (`ADR-049` п. 1
    про молчаливый потолок), поэтому оформление — поправка к тому же документу, а не новый ADR.
    Проверка читает имена из кода слоя и раздела и сверяет их с документом в обе стороны: пропажа
    поправки или пропажа имени из кода красят CI.

    Отдельно держится предикат открытости: его два потребления (окно списка и счётчик), и написанных
    разных правил быть не может, иначе «показаны выпуски 1–20 из 137» стало бы утверждением о двух
    разных наборах строк.
    """
    assert _ADR_049.is_file(), f"документ решения не найден: {_ADR_049}"
    adr = _ADR_049.read_text(encoding="utf-8")
    assert (
        "поправка 1" in adr.lower()
    ), "`ADR-049` не содержит поправки 1 — листание выпусков оформлено где-то в другом месте"

    код = "".join(путь.read_text(encoding="utf-8") for путь in (_ADMIN_USERS_PY, _STORE_PY))
    for имя in _ADR_049_AMENDMENT_NAMES:
        assert имя in adr, f"`ADR-049` не называет {имя} — документ и проба разошлись"
        if имя not in ("ADR-047", "0008"):
            assert имя in код, f"{имя} названо документом, но отсутствует в коде слоя и раздела"

    for число in (ACCOUNTS_PAGE_ROWS, ACCOUNTS_LIST_LIMIT):
        assert str(число) in adr, (
            f"`ADR-049` не называет число {число}: строка «размер страницы — N» и проверки читают "
            "его из кода, а объяснение — из документа"
        )

    слой = _STORE_PY.read_text(encoding="utf-8")
    assert (
        "def _open_invitation_conditions" in слой
    ), "предикат открытых выпусков не вынесен в общий помощник"
    вызовы = слой.count("*_open_invitation_conditions()")
    assert вызовы == 2, (
        f"предикат открытых выпусков написан заново {2 - вызовы + 1} раз: список и счётчик обязаны "
        "ходить по одному условию (`ADR-049` поправка 1 п. 2)"
    )


def test_переходы_обоих_списков_строятся_одним_построителем_и_одними_подписями() -> None:
    """Две навигации раздела — один построитель адреса и один набор подписей.

    Второй построитель адреса — это потерянное окно другого списка: переход по выпускам, собранный
    отдельно, молча сбрасывает фильтр и страницу записей (и наоборот). Второй набор подписей —
    то же расхождение словами: «Следующая страница» под одной таблицей и «перелистнуть выпуски»
    под другой расходятся при первой же правке формулировки.

    Проверка читает тела обеих навигаций: каждая обязана звать общий `_section_url`, брать подписи
    из констант `PAGE_LINK_*` и не печатать подпись литералом. В разметке подписей быть не может
    вовсе — их печатает код, разметка печатает пары «подпись, адрес».
    """
    дерево = ast.parse(_ADMIN_USERS_PY.read_text(encoding="utf-8"))
    строители = [
        узел
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef) and узел.name == "_section_url"
    ]
    assert len(строители) == 1, (
        f"в разделе {len(строители)} построителя адреса списка: окна двух списков сойдутся с разных "
        "адресов (`ADR-049` поправка 1 п. 2)"
    )
    подписи = {
        узел.target.id: узел.value.value
        for узел in дерево.body
        if isinstance(узел, ast.AnnAssign)
        and isinstance(узел.target, ast.Name)
        and узел.target.id.startswith("PAGE_LINK_")
        and isinstance(узел.value, ast.Constant)
        and isinstance(узел.value.value, str)
    }
    assert len(подписи) == 4, f"у раздела {len(подписи)} подписей переходов: {sorted(подписи)}"

    for имя in ("_page_links", "_invitations_page_links"):
        тела = _function_bodies(_ADMIN_USERS_PY, frozenset({имя}))
        узлы = list(ast.walk(тела[0]))
        позывные = {
            узел.func.id
            for узел in узлы
            if isinstance(узел, ast.Call) and isinstance(узел.func, ast.Name)
        }
        assert (
            "_section_url" in позывные
        ), f"{имя} собирает адрес сам: второй построитель потеряет окно другого списка"
        константы = {
            узел.id
            for узел in узлы
            if isinstance(узел, ast.Name) and узел.id.startswith("PAGE_LINK_")
        }
        assert константы == set(подписи), (
            f"{имя} использует подписи {sorted(константы)} вместо закрытого набора "
            f"{sorted(подписи)}"
        )
        литералы = [
            узел.value
            for узел in узлы
            if isinstance(узел, ast.Constant)
            and isinstance(узел.value, str)
            and узел.value in подписи.values()
        ]
        assert not литералы, f"{имя} печатает подпись переходов литералом: {литералы}"

    разметка = _template_code(_ADMIN_USERS_HTML)
    for подпись in подписи.values():
        assert подпись not in разметка, (
            f"подпись перехода «{подпись}» напечатана разметкой: второй носитель подписей "
            "расходится с кодом при первой правке"
        )
    assert (
        разметка.count("{% for label, url in page_links %}") == 1
    ), "переходов списка записей не печатает ровно один цикл по `page_links`"
    assert (
        разметка.count("{% for label, url in invitations_page_links %}") == 1
    ), "переходов списка выпусков не печатает ровно один цикл по `invitations_page_links`"


def test_список_выпусков_не_несёт_материала_допуска() -> None:
    """Ни слой сборки строк, ни разметка не имеют поля со значением ссылки или его хэшем.

    Список выпусков раздела администратора показывает адресата, роль, срок и состояние; материал
    допуска — значение ссылки и хэш, посчитанный от него, — живёт в другом месте: значение
    существует один момент между выпуском и показом администратору, а хэш не показывается никогда
    (`ADR-020` п. 3, §8.4).

    Оффлайновая проба читает отрендеренную страницу и вычитает из неё токены формы; здесь держится
    источник: набор полей `InvitationRow`, обращения в `_invitation_row` и имена, которые печатает
    разметка. Второе — про переходы: адрес отзыва строится по `id` объекта, а не по материалу
    доступа, и правка «сделаю ссылку отзыва по токену» дала бы путь, который уносит допуск в URL,
    журнал браузера и `Referer`.

    Перечисление шаблонов рекурсивно (`_template_names`): фрагменты вложенных каталогов обязаны
    попадать в запреты, иначе «свой фрагмент страницы» выпадает из контракта (`ADR-045` п. 2).
    """
    дерево = ast.parse(_ADMIN_USERS_PY.read_text(encoding="utf-8"))
    классы = [
        узел
        for узел in дерево.body
        if isinstance(узел, ast.ClassDef) and узел.name == "InvitationRow"
    ]
    assert len(классы) == 1, f"носителей строки списка выпусков: {len(классы)}"
    поля = [
        узел.target.id
        for узел in классы[0].body
        if isinstance(узел, ast.AnnAssign) and isinstance(узел.target, ast.Name)
    ]
    assert поля, "у слоя сборки строк списка выпусков нет полей — проба читает пустой класс"
    for поле in поля:
        assert not any(
            отметка in поле.lower() for отметка in _ACCESS_MATERIAL_MARKERS
        ), f"поле `{поле}` называет материал допуска: список его не печатает (§8.4)"

    тела = _function_bodies(_ADMIN_USERS_PY, frozenset({"_invitation_row"}))
    обращения = {узел.attr for узел in ast.walk(тела[0]) if isinstance(узел, ast.Attribute)}
    for отметка in _ACCESS_MATERIAL_MARKERS:
        assert not any(отметка in имя.lower() for имя in обращения), (
            f"слой сборки строк обращается к материалу допуска по имени `{отметка}`: строка списка "
            "содержит адресата, роль, срок, состояние и адрес отзыва (`ADR-020` п. 3)"
        )
    вызовы_строки = [узел for узел in ast.walk(тела[0]) if isinstance(узел, ast.Call)]
    доводы = {довод.arg for узел in вызовы_строки for довод in узел.keywords if довод.arg}
    assert "revoke_url" in доводы, (
        "адрес отзыва выпуска строится не по идентификатору объекта: список обязан ссылаться на "
        "`id` строки, а не на материал доступа"
    )

    разметка = _template_code(_ADMIN_USERS_HTML)
    имена = re.findall(r"\{\{\s*([A-Za-z_][A-Za-z0-9_.]*)", разметка)
    # `csrf_token` — защита формы (`ADR-008`), а не материал допуска приглашения: он печатается в
    # каждой форме раздела и проверять его запретом было бы краснеть на собственной защите.
    подозрительные = [
        имя
        for имя in имена
        if имя != "csrf_token"
        and any(отметка in имя.lower() for отметка in _ACCESS_MATERIAL_MARKERS)
    ]
    assert not подозрительные, f"разметка печатает значение по имени `{подозрительные}` (§8.4)"
    assert "|safe" not in разметка, "`|safe` отключает экранирование (§8.8)"

    имена_шаблонов = _template_names()
    assert "fragments/sessions_list.html" in имена_шаблонов, (
        "перечисление шаблонов перестало быть рекурсивным: вложенные фрагменты выпадают из запретов "
        "(`ADR-045` п. 2)"
    )


def test_слой_без_теней_градиентов_скруглений_больше_4px_и_без_important() -> None:
    """Форма слоя из §9.2: тонкие разделители, скругление ≤4px, без теней и градиентов.

    `!important` разрешён ровно в одном месте — в блоке `prefers-reduced-motion` (§9.2
    «без анимаций»): без него селектор `*` не перебивает переход, который заведёт
    следующий срез. В остальном слое он запрещён: он отключает каскад, и следующий
    раздел не переопределит правило без удвоения специфичности.
    не удвоив специфичность. Внешние адреса запрещены (`url(`, `@import`): консоль самохостится, и
    `img-src`/`font-src` из CSP (§8.3) чужой источник не пустит — запрет в слое экономит попытку.
    Эмодзи и декоративные пиктограммы запрещены тем же аспектом §9.2; иконки, если они появятся,
    обязан принести отдельный срез (монохром, 16px, только действия).
    """
    code = _css_code()
    for forbidden in ("box-shadow", "text-shadow", "gradient", "url(", "@import", "http"):
        assert forbidden not in code, f"в слое запрещено: {forbidden}"

    motion = _motion_block(code)
    assert motion, "слой обязан держать блок `prefers-reduced-motion` (§9.2 «без анимаций»)"
    assert "!important" in motion, "в блоке `prefers-reduced-motion` ожидание `!important`"
    assert "!important" not in code.replace(
        motion, "", 1
    ), "`!important` разрешён только в блоке `prefers-reduced-motion`"

    for value in _RADIUS_DECL_RE.findall(code):
        for token in value.split():
            if token.startswith("var("):
                continue
            found = _PX_RE.fullmatch(token)
            assert found, f"скругление обязано быть токеном или px ≤ {MAX_RADIUS_PX:g}: {value!r}"
            assert float(found.group(1)) <= MAX_RADIUS_PX, f"скругление больше норматива: {value!r}"

    for name, value in _token_definitions().items():
        if "radius" in name:
            sizes = _PX_RE.findall(value)
            assert sizes, f"токен скругления {name} обязан быть значением в px"
            assert all(float(px) <= MAX_RADIUS_PX for px in sizes), f"{name} = {value}"

    iconic = sorted(
        {char for char in code if any(lo <= ord(char) <= hi for lo, hi in _ICONIC_RANGES)}
    )
    assert not iconic, f"эмодзи и декоративные пиктограммы в слое запрещены: {iconic}"


# ─── п. 5, 8: контраст ───────────────────────────────────────────────────────────────────────


def test_контраст_текстовых_пар_светлой_схемы_не_ниже_порога_ТЗ() -> None:
    """`AC-web-01` (§9.2 «контраст ≥4.5:1 для текста»): проверяется числами, а не глазами.

    Автоматической проверки в браузере (`axe-core` в e2e) в репозитории ещё нет — тестовых
    браузеров нет, это остаток `T-111`. Пока слой один, считать отношения прямо по токенам
    достаточно: браузер добавит к этому каскад и шрифты, и живая проверка понадобится вместе с
    e2e-слоем.
    """
    for foreground, background, ratio in _pair_ratios(LIGHT_TEXT_PAIRS):
        assert ratio >= AA_TEXT, f"{foreground} на {background}: {ratio:.2f} < {AA_TEXT}"
    for foreground, background, ratio in _pair_ratios(LIGHT_NON_TEXT_PAIRS):
        assert ratio >= AA_NON_TEXT, f"{foreground} на {background}: {ratio:.2f} < {AA_NON_TEXT}"


def test_тёмная_схема_не_включена_потому_что_её_пары_не_проходят_AA() -> None:
    """Проба-предупредитель (`ADR-044` п. 5): тёмная палитра `§9.2` на своих поверхностях не AA.

    Она краснеет **двумя** способами: если тёмную схему включат, не починив значения (нарушение
    §9.2 и `AC-web-01`), и если значения починят, не переоформив решение (тогда включение требует
    правки `ADR-044` и ответа заказчика из `docs/HANDOFF.md §4`). Оба исхода — правка контракта, а
    не «тихая» правка слоя.

    Числа замера сверяются с текстом ADR: документ обязан оставаться источником фактических
    отношений, а не пересказом.
    """
    code = _css_code()
    assert (
        "prefers-color-scheme" not in code
    ), "переключение темы — решение заказчика (`ADR-044` п. 5)"

    failing = [
        (foreground, background, ratio)
        for foreground, background, ratio in _pair_ratios(DARK_TEXT_PAIRS)
        if ratio < AA_TEXT
    ]
    assert failing, (
        "пары тёмной палитры прошли AA: значит либо включена тёмная схема, либо значения "
        "изменены — и то и другое требует правки ADR-044 и ответа заказчика (HANDOFF §4)"
    )
    adr_text = _ADR_044.read_text(encoding="utf-8")
    assert "HANDOFF.md §4" in adr_text, "позиция заказчику обязана быть названа в ADR"
    measured = {f"{ratio:.2f}" for _f, _b, ratio in failing}
    named = {value for value in re.findall(r"\b[01]\.\d{2}\b", adr_text) if value in measured}
    assert (
        len(named) >= 2
    ), f"ADR обязан содержать числа замера тёмных пар; найдено: {sorted(named)}"


# ─── п. 2: политика ответа подтверждает запрет ───────────────────────────────────────────────


def test_политика_процесса_и_Caddyfile_не_позволяют_инлайн_стили() -> None:
    """`style-src 'self'` без `'unsafe-inline'` — в обоих местах, где он наклеивается (§8.3).

    Процесс отдаёт заголовки сам, Caddy — дублирующим слоем; политика обязана быть одинаковой
    (иначе «одинаковые байты» из комментария `headers.py` расходятся, а различие виден только на
    площадке). Ослабление политики `'unsafe-inline'` — это не «починка вёрстки», а снятие
    единственного механизма, который мешает цвету появиться в разметке.
    """
    csp = CSP_POLICY
    assert "style-src 'self'" in csp
    assert "unsafe-inline" not in csp, "инлайн-стили обязывает запрещать `REQ-web-01`, а не CSP"
    caddy = _caddy_code()
    assert "style-src 'self'" in caddy
    assert "unsafe-inline" not in caddy, "`Caddyfile` обязан совпадать с политикой процесса"


def test_ТЗ_требует_один_файл_переменных_и_grep_тест() -> None:
    """Требование держится цитатой из ТЗ, а не пересказом (`REQ-web-01`, `ADR-044` п. 2).

    Если правка ТЗ изменит формулировку, проба покраснеет и попросит перечитать норматив, а не
    «привыкнуть» к текущему прочтению.
    """
    tz_lines = _TZ_UI.read_text(encoding="utf-8").splitlines()
    starts = [index for index, line in enumerate(tz_lines) if "REQ-web-01" in line]
    assert len(starts) == 1, f"требование `REQ-web-01` встречается не один раз: {starts}"
    paragraph: list[str] = []
    for line in tz_lines[starts[0] :]:
        if not line.strip():
            break
        paragraph.append(line.strip())
    requirement = " ".join(paragraph)

    assert "одним файлом CSS-переменных" in requirement
    assert "hex-цвета" in requirement
    assert "inline-стили" in requirement
    assert "grep-тест" in requirement

    adr_text = _ADR_044.read_text(encoding="utf-8")
    assert "static/tbot.css" in adr_text, "ADR обязан называть фактический путь слоя"
