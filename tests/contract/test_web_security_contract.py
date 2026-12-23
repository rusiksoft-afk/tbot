"""Контракт слоя входа: покрытие мутаций CSRF, атрибуты куки, шаблоны и границы среза (`T-102`).

Офлайновая проверка без базы и без HTTP-запросов: она держит то, что иначе расходится молча.

1. **Покрытие мутационных маршрутов.** ADR-008 прямо называет типовую дыру этого дизайна — эндпоинт,
   который «принимает `X-CSRF-Token`, но не проверяет его». Проверка по таблице маршрутов
   боевого приложения обязывает каждый маршрут с мутационным методом либо зависеть от
   `require_csrf`, либо быть поименованным исключением с обоснованием. Исключения перечислены в
   `_MUTATION_EXEMPT`: это адреса церемонии, где сеанса ещё нет и вывод токена не определён
   (`ADR-009` для `/login`, `ADR-021` для `/invite`); вместо токена у обоих работает проверка
   источника, и за это отвечает отдельная проверка ниже.
2. **Тестовые маршруты не должны утечь в боевое приложение.** Щуп `probe_router()` появляется только
   в сборке тестов; маршрут без CSRF-зависимости в производственном списке — ровно та дыра, которую
   п. 1 и ищет.
3. **Атрибуты куки и метки токена сверяются с текстом ТЗ и ADR** — так решение заказчика из §4 не
   «уплывает» вместе с кодом: маркеры ищутся в источнике документа.
4. **Шаблоны** обязаны рендериться с `autoescape` и `StrictUndefined`, а в самих шаблонах не должно
   быть `|safe` и печати материала сессии (§8.8 «XSS в полях не исполняется», §8.4 «материал доступа
   не попадает в логи»).
5. **Разбор формы без новой зависимости времени исполнения.** `ADR-009` фиксирует, что
   `python-multipart` не добавляется (TZ §15 — про новые зависимости нужна остановка заказчика), и
   держит это проверкой: если зависимость всё-таки появится, проверка потребует пересматривать
   решение, а не тихо переписать слой разбора.

Живое поведение (кука, `403`, объясняющие страницы) — в `tests/integration/test_web_session_cookie.py`,
`tests/integration/test_web_csrf.py` и `tests/integration/test_web_identity_db.py`.
"""

from __future__ import annotations

import ast
import importlib.util
import pathlib
import re
from collections.abc import Iterator
from typing import Final

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.routing import APIRoute
from jinja2 import StrictUndefined
from pydantic import SecretStr

from apps.web.main import create_app
from apps.web.routes.sessions import EXPLANATIONS
from apps.web.security.csrf import CSRF_FORM_FIELD, CSRF_HEADER, CSRF_LABEL, CSRF_META_NAME
from apps.web.security.headers import HSTS_POLICY, SECURITY_HEADERS
from apps.web.security.sessions import (
    COOKIE_HTTP_ONLY,
    COOKIE_PATH,
    COOKIE_SAMESITE,
    COOKIE_SECURE,
    INVITE_PATH,
    LOCKED_PATH,
    LOGIN_PATH,
    SESSION_COOKIE_NAME,
    SESSION_EXPIRED_PATH,
    display_reason_codes,
)
from apps.web.store import ACCOUNTS_LIST_LIMIT, USER_AGENT_MAX_LEN
from packages.common.config import Settings
from packages.identity.audit import AUDIT_ACTIONS
from packages.identity.sessions import ABSOLUTE_TIMEOUT, IDLE_TIMEOUT

_ROOT: Final = pathlib.Path(__file__).resolve().parents[2]
_TZ_SECURITY: Final = _ROOT / "docs" / "tz" / "08-security-auth-2fa.md"
_ADR_CSRF: Final = _ROOT / "docs" / "adr" / "ADR-008-csrf-token-derived-from-session.md"
_ADR_LIMITS: Final = _ROOT / "docs" / "adr" / "ADR-007-rate-limit-counter-table.md"
_ADR_FORMS: Final = _ROOT / "docs" / "adr" / "ADR-009-form-parsing-without-multipart.md"
_ADR_INVITE: Final = _ROOT / "docs" / "adr" / "ADR-021-invitation-ceremony-without-session.md"
_TEMPLATES: Final = _ROOT / "apps" / "web" / "templates"
_MUTATION_METHODS: Final = frozenset({"POST", "PUT", "PATCH", "DELETE"})

#: Мутационные маршруты без зависимости от `require_csrf`. Обоснование у каждого — своё, и оно
#: обязано быть в ADR: «появился новый POST без токена» не может быть решением по умолчанию.
#: `/login` — сессии ещё нет, вывод токена не определён; его держит проверка источника (`ADR-009`).
#: `/invite` — та же причина в другом месте: приглашённый человек ещё не вошёл, а токен `ADR-008`
#: выводится из пары «значение куки + `id` сеанса», поэтому вывод токена для него не определён;
#: вместо токена — проверка источника и предел частоты по адресу (`ADR-021` п. 2). Расширять этот
#: список «ещё одним POST без токена» можно только вместе с новым ADR — проверка ниже требует
#: обоснования у каждого адреса списка.
_MUTATION_EXEMPT: Final = frozenset({LOGIN_PATH, INVITE_PATH})

#: Чем обосновано каждое исключение и в каком модуле обязана жить проверка источника:
#: адрес → (маршрутный модуль, ADR). Перечень сверяется с `_MUTATION_EXEMPT`, поэтому «поставили
#: исключение и забыли защиту» через эту проверку не проходит: исключение обязано иметь и
#: обоснование, и проверку источника, и предел частоты внутри обработчика.
_MUTATION_EXEMPT_EVIDENCE: Final[dict[str, tuple[str, pathlib.Path]]] = {
    LOGIN_PATH: ("login.py", _ADR_FORMS),
    INVITE_PATH: ("invitations.py", _ADR_INVITE),
}


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    return create_app(settings)


def _router_routes() -> Iterator[APIRoute]:
    """Маршруты всех маршрутизаторов пакета `apps.web.routes`.

    Приложение собирается из этих маршрутизаторов, а список строится обходом пакета: маршрут,
    добавленный в пакет, обязан попасть в проверку, даже если его забудут поименовать здесь. Иначе
    «забытый POST без токена» (типовая дыра, о которой предупреждает ADR-008) остаётся невидимым.
    """
    package = _ROOT / "apps" / "web" / "routes"
    for path in sorted(package.glob("*.py")):
        if path.name == "__init__.py":
            continue
        module = importlib.import_module(f"apps.web.routes.{path.stem}")
        for value in vars(module).values():
            if isinstance(value, APIRouter):
                yield from (route for route in value.routes if isinstance(route, APIRoute))


def _app_paths(app: FastAPI) -> dict[str, set[str]]:
    """Что приложение реально отдаёт наружу (схема OpenAPI строится по тем же маршрутам).

    `openapi_url=None` отключает документацию для посетителей, но не схему: сборка схемы —
    единственный публичный способ спросить у приложения перечень его маршрутов, не залезая во
    внутренности `_IncludedRouter` (в Starlette 0.48 включённые маршрутизаторы не раскладываются в
    `app.routes`).
    """
    schema = app.openapi()
    return {path: set(item.keys()) for path, item in schema.get("paths", {}).items()}


def _dependency_names(route: APIRoute) -> set[str]:
    """Имена всех вызываемых зависимостей маршрута, включая вложенные."""

    def walk(dependant: object) -> Iterator[str]:
        call = getattr(dependant, "call", None)
        if call is not None and callable(call):
            yield getattr(call, "__name__", "")
        for child in getattr(dependant, "dependencies", []) or []:
            yield from walk(child)

    return {name for name in walk(route.dependant) if name}


def _template_paths() -> list[str]:
    """Все шаблоны консоли относительными путями, включая вложенные фрагменты.

    Срез `R2` задачи `T-111` завёл `apps/web/templates/fragments/` (общая разметка списка сеансов,
    `ADR-045`), и перечисление верхнего уровня исключало бы из этих проверок файл, который печатает
    две страницы: запрет `|safe`, запрет материала доступа и запрет материала привязки перестали бы
    его видеть, а фрагмент — не «вёрстка», а разметка, в которую попадают значения из базы.
    """
    return sorted(path.relative_to(_TEMPLATES).as_posix() for path in _TEMPLATES.rglob("*.html"))


def _is_fragment(name: str) -> bool:
    """Фрагмент — вложенный шаблон: он не страница и каркасу не наследуется (`ADR-045` п. 2)."""
    return "/" in name


def _read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


# ─── покрытие мутаций CSRF (ADR-008) ───────────────────────────────────────────────────────────


def test_каждый_мутационный_маршрут_защищён_или_поименован() -> None:
    mutations = [
        route for route in _router_routes() if _MUTATION_METHODS & set(route.methods or ())
    ]
    assert mutations, "в `apps/web` нет ни одной мутации — проверка стала бы пустой"
    unprotected = [
        route.path for route in mutations if "require_csrf" not in _dependency_names(route)
    ]
    assert not set(unprotected) - _MUTATION_EXEMPT, (
        f"мутационные маршруты без CSRF-зависимости: {sorted(set(unprotected) - _MUTATION_EXEMPT)}; "
        "ADR-008: каждый POST/PUT/PATCH/DELETE обязан проверять токен"
    )
    assert set(unprotected) == _MUTATION_EXEMPT, (
        "список исключений устарел: исчерпание токеном больше не нужно — решение меняется "
        "новым ADR, а не молча"
    )


def test_каждая_мутация_учтена_счётчиком_частоты_или_поименована() -> None:
    """§8.3: «все mutation-эндпоинты — 60 запросов/мин/пользователь» (срез `R3d`, `ADR-007`).

    Проверка парная к проверке токена и построена на том же перечне маршрутов: счётчик обязан
    накрывать мутации целиком, иначе он закрывает половину поверхности, а «забытый POST без
    лимита» — типовая дыра того же рода, что и «забытый POST без токена».

    Исключение одно и то же, что у токена, и обоснование у него другое: `/login` считает частоту
    **по адресу** внутри обработчика (`login_ip`), потому что пользовательской сессии до входа нет,
    а ключ `user_id` был бы подделываемым. Отдельного списка исключений для счётчика поэтому нет:
    если маршрут выпадает из обоих перечней одновременно, это замечает проверка токена.
    `/invite` — второе значение списка по той же причине: сессии у приглашённого ещё нет, а
    предел по адресу (`login_ip`) считается внутри обработчика, поэтому счётчика пользователя
    у маршрута нет не «по забывчивости», а по тем же основаниям, что у входа (§8.3, `ADR-021` п. 2).
    """
    mutations = [
        route for route in _router_routes() if _MUTATION_METHODS & set(route.methods or ())
    ]
    assert mutations, "в `apps/web` нет ни одной мутации — проверка стала бы пустой"
    counted = {
        route.path
        for route in mutations
        if "require_mutation_rate_limit" in _dependency_names(route)
    }
    uncounted = {route.path for route in mutations} - counted
    assert uncounted == _MUTATION_EXEMPT, (
        f"мутации без счётчика частоты: {sorted(uncounted)} — §8.3 требует предела на каждую "
        "мутацию пользователя"
    )
    assert counted, (
        "ни одна мутация не зависит от счётчика частоты: зависимость `RateLimitedMutation` "
        "пропала из маршрутов, и лимит пользователя не работает"
    )


def test_исключение_из_проверки_токена_держит_проверку_источника() -> None:
    """У каждого исключения из токена обязана быть проверка источника, частоты и обоснование.

    `/login` лишён токена сессии, но обязан проверять источник (§8.3 «проверка origin»): без него
    исключение означает «мутация вовсе без защиты от подделки запроса». У `/invite` причина
    исключения та же (сеанса ещё нет, вывод токена `ADR-008` не определён), и следствия те же —
    источник и предел частоты по адресу считаются внутри обработчика (`ADR-021` п. 2).

    Проверка перебирает перечень исключений вместе с его доказательствами, поэтому новое
    исключение требует ADR, проверку источника и предел частоты, а не молчаливую строчку в
    списке: ровно тот же приём, что у сверки уровней допуска с деревом зависимостей.
    """
    assert set(_MUTATION_EXEMPT) == set(_MUTATION_EXEMPT_EVIDENCE), (
        "перечень исключений из проверки токена разошёлся с перечнем обоснований: у каждого "
        "исключения обязан быть ADR и маршрутный модуль с проверкой источника"
    )
    for адрес, (модуль, обоснование) in sorted(_MUTATION_EXEMPT_EVIDENCE.items()):
        исходник = _read(_ROOT / "apps" / "web" / "routes" / модуль)
        assert "ensure_same_origin" in исходник, (
            f"{адрес}: без проверки источника исключение из CSRF-требования означает «мутация "
            "без защиты от подделки запроса вовсе»"
        )
        assert "enforce_scope" in исходник, (
            f"{адрес}: мутация без токена обязана считать частоту внутри обработчика, иначе "
            "исключение остаётся дырой, а не заменой защиты (§8.3)"
        )
        assert (
            обоснование.exists()
        ), f"обоснование исключения {адрес} обязано быть оформлено ADR: {обоснование.name}"


def test_приложение_не_добавляет_своих_мутаций_мимо_маршрутизаторов(app: FastAPI) -> None:
    """Маршрут, объявленный прямо в `create_app`, обязан пройти ту же проверку.

    Проверка сверяет перечень приложения с перечнем маршрутизаторов пакета: иначе мутация,
    объявленная внутри фабрики приложения, остаётся вне покрытия, а ADR-008 требует покрытия
    всех мутаций.
    """
    router_paths = {
        (route.path, method) for route in _router_routes() for method in set(route.methods or ())
    }
    app_mutations = {
        (path, method)
        for path, methods in _app_paths(app).items()
        for method in methods
        if method in _MUTATION_METHODS
    }
    assert (
        app_mutations <= router_paths
    ), f"мутации вне маршрутизаторов пакета: {sorted(app_mutations - router_paths)}"


def test_боевое_приложение_не_содержит_тестовых_маршрутов(app: FastAPI) -> None:
    """Щуп полной сессии живёт только в сборке тестов: в производственном перечне он — дыра."""
    assert not [path for path in _app_paths(app) if path.startswith("/probe")]


# ─── метки решений и константы кода ───────────────────────────────────────────────────────────


def test_атрибуты_куки_совпадают_с_8_3() -> None:
    tz = _read(_TZ_SECURITY)
    assert "HttpOnly" in tz, "§8.3 обязан требовать HttpOnly"
    assert "SameSite=Lax" in tz, "§8.3 обязан требовать SameSite=Lax"
    assert f"{SESSION_COOKIE_NAME}" in _read(_ROOT / "apps" / "web" / "security" / "sessions.py")
    assert COOKIE_SECURE is True, "§8.3: Secure"
    assert COOKIE_HTTP_ONLY is True, "§8.3: HttpOnly"
    assert COOKIE_SAMESITE == "lax", "§8.3: SameSite=Lax"
    assert COOKIE_PATH == "/", "§8.3: путь /"


def test_метки_токена_совпадают_с_adr_008() -> None:
    adr = _read(_ADR_CSRF)
    assert CSRF_LABEL.decode() in adr, "метка вывода токена закреплена решением"
    assert CSRF_FORM_FIELD in adr
    assert CSRF_HEADER in adr
    assert "compare_digest" in adr
    assert "не хранится" in adr or "не хранят" in adr, "ADR-008: токен выводится, а не хранится"


def test_сроки_сессии_из_tz_не_переопределены_в_вебе() -> None:
    """Веб-слой не имеет своих сроков: idle 30 минут и абсолютные 12 часов — из §8.3."""
    assert IDLE_TIMEOUT.total_seconds() == 1800
    assert ABSOLUTE_TIMEOUT.total_seconds() == 43200


def test_набор_объяснений_совпадает_с_закрытым_набором_причин() -> None:
    assert set(EXPLANATIONS) == set(display_reason_codes())


def test_граница_размера_формы_в_коде() -> None:
    """`user_agent` ограничивается приложением: колонка `TEXT` без CHECK, значение виден пользователю."""
    assert USER_AGENT_MAX_LEN == 256


# ─── шаблоны: автоэкранирование и запрет печати материала сессии ───────────────────────────────


def test_шаблоны_рендеряруются_с_autoescape_и_strict_undefined(app: FastAPI) -> None:
    templates = app.state.templates
    assert templates.env.autoescape is True, "§8.8: XSS в полях не должен исполняться"
    assert templates.env.undefined is StrictUndefined, "опечатка в имени переменной не должна молча"
    assert list(templates.env.list_templates()), "каталог шаблонов пуст"


def test_в_шаблонах_нет_отключения_экранирования_и_материала_сессии() -> None:
    names = _template_paths()
    assert names, "каталог шаблонов пуст"
    for name in names:
        text = _read(_TEMPLATES / name)
        assert "|safe" not in text, f"{name}: `|safe` отключает экранирование (§8.8)"
        assert "autoescape" not in text, f"{name}: локальное решение про экранирование (§8.8)"
        for marker in ("request.cookies", "token_hash", "csrf_secret"):
            assert marker not in text, f"{name}: {marker} — материал доступа на странице (§8.4)"


def test_секрет_привязки_выводится_один_раз_и_только_в_шаге_подтверждения() -> None:
    """Материал привязки (§8.2, `ADR-014` п. 6): точка вывода одна, и она не повторяется.

    §8.2 разрешает показать секрет при первичной привязке и запрещает показывать его повторно.
    Слово «повторно» в тексте ТЗ означает не «один раз за запрос», а «один раз за привязку», поэтому
    договорённость держится статически: переменная секрета печатается в одном шаблоне, в одном
    месте, внутри ветки состояния `confirm`, и только когда значение непустое (а непустым его
    делает единственный обработчик `POST /mfa-enroll/start`).

    Это та граница, которую поведение поймать не может полностью: офлайн-проверка видит, что
    `GET /mfa-enroll` секрета не выдаёт, но не видит, что где-то в разметке завёлся второй вывод
    «для удобства» — например блок «показать секрет ещё раз». Второй вывод означает и второе
    расшифровывание `secret_enc`, и вторую точку утечки в журнал/скриншот.

    Отдельно держится запрет на сборку `otpauth://` в шаблонах: URI собирает серверный код среза
    `R4d` из того же значения, что показывает выдача секрета, а не из повторного
    расшифровывания колонки.
    """
    привязка = _read(_TEMPLATES / "mfa_enroll.html")
    # `<code>` в шаблоне ровно два: вывод секрета и единственный элемент цикла пачки резервных
    # кодов (`<li><code>{{ value }}</code></li>` — один литерал на десять значений). Число держится
    # константой, а не «не больше двух», потому что второй блок «показать секрет ещё раз» — это
    # ровно ещё один `<code>`: при нём счётчик становится 3, и проверка краснеет (§8.2). Сам вывод
    # секрета держится ниже отдельно: `{{ secret }}` один раз и внутри ветки `confirm`.
    assert привязка.count("<code>") == 2, (
        "материал привязки обязан занимать ровно один вывод: второй блок «показать ещё раз» "
        "означает вторую точку утечки (§8.2); исключение — цикл пачки резервных кодов, у него "
        "один литерал `<code>` и десять значений, показанных один раз (`ADR-016` п. 2)"
    )
    assert привязка.count("{{ secret }}") == 1, "переменная секрета печатается не один раз"

    начало_подтверждения = '{% elif state == "confirm" %}'
    дальше = '{% elif state == "stale" %}'
    assert (
        начало_подтверждения in привязка
    ), "ветки `confirm` нет: контракт перестаёт отличать вывод от повтора"
    assert дальше in привязка, "ветки `stale` нет: контракт не видит границы вывода"
    вывод = привязка.index("{{ secret }}")
    assert (
        привязка.index(начало_подтверждения) < вывод < привязка.index(дальше)
    ), "секрет печатается вне ветки `confirm` — состояние страницы перестаёт управлять выводом"
    assert "{% if secret %}" in привязка, (
        "вывод не обёрнут в проверку непустого значения: страница привязки без выдачи печатала бы "
        "пустой блок как настоящий секрет"
    )

    for name in _template_paths():
        if name == "mfa_enroll.html":
            continue
        разметка = _read(_TEMPLATES / name)
        assert (
            "{{ secret" not in разметка
        ), f"{name}: материал привязки на чужой странице (§8.2: «в UI больше не показывается»)"
        assert (
            "otpauth://" not in разметка
        ), f"{name}: URI генератора собран в разметке — значит секрет расшифрован повторно"

    обработчик = _read(_ROOT / "apps" / "web" / "routes" / "totp.py")
    assert обработчик.count('"secret":') == 1, (
        "ключ контекста `secret` заведён больше одного раза: вывод секрета появляется в нескольких "
        "состояниях страницы"
    )
    assert (
        обработчик.count("secret=created.secret") == 1
    ), "значение секрета передают не из одного места — «показывается один раз» перестаёт держаться"


def test_каждый_шаблон_наследуется_от_базы_и_несёт_meta_токена() -> None:
    base = _read(_TEMPLATES / "base.html")
    assert f'name="{CSRF_META_NAME}"' in base, '§8.3: HTMX берёт токен из <meta name="csrf-token">'
    assert (
        "{{ csrf_token }}" in base
    ), "значение обязано подставляться из контекста, а не печататься"
    for name in _template_paths():
        if name == "base.html":
            continue
        text = _read(_TEMPLATES / name)
        if _is_fragment(name):
            # Фрагмент — не страница: он включается внутрь блока страницы, которая уже наследуется
            # каркасу, и мета токена доходит до него через страницу-хозяина. Обратное требование
            # держит ту же границу: фрагмент, который сам наследуется каркасу или заводит свои
            # блоки, печатал бы страницу дважды (`ADR-045` п. 2).
            assert "{% extends" not in text, f"{name}: фрагмент не наследуется каркасу"
            assert "{% block" not in text, f"{name}: фрагмент не заводит блоков базы"
            hosts = [
                host
                for host in _template_paths()
                if not _is_fragment(host)
                and f'{{% include "{name}" %}}' in _read(_TEMPLATES / host)
            ]
            assert hosts, f"{name}: фрагмент не включается ни одной страницей — мёртвая разметка"
            continue
        assert "{% extends" in text, f"{name}: разметка без наследования от базы"
        assert "{% block" in text, f"{name}: страница без блоков базы"


# ─── разбор формы без новой зависимости (ADR-009, TZ §15) ──────────────────────────────────────


def test_зависимость_разбора_формы_не_добавлена() -> None:
    """`multipart` нет ни в зависимостях, ни в окружении: TZ §15 требует остановки заказчика на
    новую зависимость времени исполнения, а `ADR-009` фиксирует разбор urlencoded своим кодом.

    Проверка двусторонняя: отсутствие пакета в окружении означает, что `request.form()` в этом
    слое физически не заработает (ошибка возникла бы в рантайме на первом же запросе), а отсутствие
    в `pyproject.toml` — что решение не изменено молча. Отдельно держится запрет на `request.form()`:
    именно он «самочувствует себя» без пакета до первого обращения к форме."""
    assert importlib.util.find_spec("multipart") is None, (
        "пакет появился в окружении: решение `ADR-009` пересматривается заказчиком (TZ §15), "
        "а не молча"
    )
    pyproject = _read(_ROOT / "pyproject.toml")
    assert "python-multipart" not in pyproject, "зависимость добавлена в `pyproject.toml`"
    for name in ("login.py", "sessions.py"):
        source = _read(_ROOT / "apps" / "web" / "routes" / name)
        assert ".form()" not in source, (
            f"{name}: вызов `request.form()` без пакета — рантайм-ошибка" ""
        )


def test_adr_009_держит_обоснование_исключений() -> None:
    adr = _read(_ADR_FORMS)
    for marker in (
        "python-multipart",
        "x-www-form-urlencoded",
        "/login",
        "Sec-Fetch-Site",
        "413",
        "T-109",
    ):
        assert marker in adr, f"`ADR-009` обязан содержать маркер {marker!r}"


def test_adr_007_и_adr_008_не_переписаны_под_срез() -> None:
    """Решения заказчика остаются в силе: срез `R3a`/`R3b` их не отменяет, а ссылается на них."""
    limits, csrf = _read(_ADR_LIMITS), _read(_ADR_CSRF)
    assert "rate_buckets" in limits
    assert "X-Forwarded-For" in limits
    assert "15" in limits
    assert "Retry-After" in limits
    assert "HMAC" in csrf
    assert "csrf" in csrf.lower()


def test_адрес_базы_в_форме_psycopg(settings: Settings) -> None:
    """Веб-слой подключается через `packages/common/db.py` (HANDOFF §2: DSN только `+psycopg`).

    Проверяется код без модульного докстринга: в нём прямая форма `postgresql://…` названа
    намеренно — как ошибка, которую нельзя повторять (замер 2026-11-20 на площадке).
    """
    source = _read(_ROOT / "apps" / "web" / "store.py")
    module = ast.parse(source)
    lines = source.splitlines()
    docstring = module.body[0]
    assert isinstance(docstring, ast.Expr)
    assert isinstance(docstring.value, ast.Constant)
    code = chr(10).join(lines[docstring.end_lineno :])
    assert "sqlalchemy_url" in code
    assert "sqlalchemy_url" in source
    assert "postgresql+psycopg" in source
    assert "create_engine(" in code
    assert "postgresql://" not in code
    assert settings.db_url is None or isinstance(settings.db_url, SecretStr)


# ─── заголовки безопасности: три артефакта обязаны совпадать (§8.3, срез `R3c`) ────────────────

_CADDYFILE: Final = _ROOT / "deploy" / "caddy" / "Caddyfile"


def _caddy_header_values() -> dict[str, str]:
    """Значения заголовков из блока `header { … }` файла Caddy.

    Разбор ручной и намеренно строгий: без него приложение и периметр живут каждая со своей
    политикой, а браузер при двух `Content-Security-Policy` берёт пересечение — то есть эффект,
    который никто не проектировал (§8.3).
    """
    lines = _read(_CADDYFILE).splitlines()
    values: dict[str, str] = {}
    inside = False
    for raw in lines:
        line = raw.strip()
        if line.startswith("header {"):
            inside = True
            continue
        if not inside:
            continue
        if line == "}":
            break
        match = re.match(r'^(?P<name>[-A-Za-z]+)\s+"(?P<value>[^"]*)"', line)
        if match:
            values[match.group("name")] = match.group("value")
    assert values, f"в {_CADDYFILE.name} не найден блок заголовков"
    return values


def test_значения_заголовков_совпадают_с_8_3() -> None:
    tz = _read(_TZ_SECURITY)
    for marker in (
        "default-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "Referrer-Policy: same-origin",
        "X-Content-Type-Options",
        "nosniff",
        "max-age=63072000; includeSubDomains",
        "Permissions-Policy",
    ):
        assert marker in tz, f"§8.3 обязан содержать {marker!r}"


def test_значения_приложения_и_caddy_не_расходятся() -> None:
    """Одно значение на заголовок в двух артефактах: приложение и периметр.

    Приложение обязано уметь отдавать политики само (job `compose-smoke` и отладка внутри сети
    состава ходят в `web` напрямую, минуя Caddy), и тогда два набора обязаны совпадать побайтово.
    """
    caddy = _caddy_header_values()
    for name, value in SECURITY_HEADERS.items():
        assert caddy.get(name) == value, (
            f"{name}: значение приложения не совпадает со значением в `Caddyfile` — правка "
            "обязана пройти по обоим артефактам, иначе браузер получит две политики"
        )


def test_набор_заголовков_приложения_закрыт() -> None:
    """Никаких `Cross-Origin-*` и `X-XSS-Protection`: консоль одноисточниковая (§8.3)."""
    assert set(SECURITY_HEADERS) == {
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "Referrer-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Permissions-Policy",
    }
    assert "preload" not in HSTS_POLICY.lower(), "HSTS `preload` — решение заказчика, не оформителя"
    for value in SECURITY_HEADERS.values():
        assert "unsafe-inline" not in value
        assert "unsafe-eval" not in value


def test_заголовки_ставит_middleware_а_не_маршруты(app: FastAPI) -> None:
    """Обработчики исключений создают ответы вне маршрутов: заголовки навешивает middleware.

    Проверка по исходнику фабрики приложения: без вызова `apply_security_headers` в middleware
    отказ `403`/`413`/`503` и редирект «сессия не подходит» остаются без политики, а увидеть это
    можно только на живом ответе — то есть на приёмке.
    """
    source = _read(_ROOT / "apps" / "web" / "main.py")
    assert '@app.middleware("http")' in source
    assert "apply_security_headers(await call_next(request))" in source
    assert app.state.templates.env.autoescape is True


def _audit_calls(path: pathlib.Path) -> int:
    """Число вызовов `<объект>.append_audit(...)` в файле.

    Считается по AST, а не по тексту: комментарий или докстринг со словом `append_audit` не
    должен создавать ложный вызов — иначе проверка начала бы ловить собственное обоснование.
    """
    дерево = ast.parse(path.read_text(encoding="utf-8"))
    return sum(
        1
        for узел in ast.walk(дерево)
        if isinstance(узел, ast.Call)
        and isinstance(узел.func, ast.Attribute)
        and узел.func.attr == "append_audit"
    )


def _function_source(path: pathlib.Path, *, name: str) -> str:
    """Исходник одной модульной функции: соседние функции и комментарии к ней не входят.

    Нужен с среза `R3.2` задачи `T-109`: протокол добавления записи журнала больше не живёт внутри
    метода `SqlStore`, он исполняется одной функцией общего слоя, потому что писателей журнала два
    процесса (`web` и ежедневная `integrity-check` в `jobs`), а процессам запрещено импортировать
    друг друга (`ADR-025` п. 6 и п. 9). Проверка обязана смотреть на код функции, а не на её
    обоснование: рядом стоит разбор того, почему `ON CONFLICT` запрещён.
    """
    source = path.read_text(encoding="utf-8")
    for узел in ast.walk(ast.parse(source)):
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef) and узел.name == name:
            отрезок = ast.get_source_segment(source, узел)
            assert отрезок is not None, f"{path.name}: не удалось выделить {name}"
            # Докстринг функции отсекается: объяснение («почему `ON CONFLICT` на журнале запрещён»)
            # живёт внутри функции, а проверка обязана касаться кода, иначе текст обоснования
            # ловился бы как нарушение того же запрета.
            if узел.body and isinstance(узел.body[0], ast.Expr):
                докстринг = ast.get_source_segment(source, узел.body[0])
                if докстринг is not None:
                    отрезок = отрезок.replace(докстринг, "", 1)
            return отрезок
    raise AssertionError(f"в {path.name} нет функции {name}")


def _method_source(path: pathlib.Path, *, klass: str, name: str) -> str:
    """Исходник одного метода одного класса: комментарий рядом с ним и соседние методы не входят.

    Класс указывается обязательно: в `apps/web/store.py` метод объявлен дважды — узкий протокол
    `Store` (объявление с докстрингом) и реализация `SqlStore`. Проверка протокола добавления
    обязана смотреть на реализацию, иначе она проверяла бы заглушку.

    Нужен ровно для того, чтобы проверка относилась к коду протокола, а не к его обоснованию:
    рядом с методом стоит разбор того, почему `ON CONFLICT` запрещён, и текстовая проверка по
    всему файлу ловила бы это объяснение вместо нарушения.
    """
    source = path.read_text(encoding="utf-8")
    for узел in ast.walk(ast.parse(source)):
        if not isinstance(узел, ast.ClassDef) or узел.name != klass:
            continue
        for item in узел.body:
            if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef) and item.name == name:
                отрезок = ast.get_source_segment(source, item)
                assert отрезок is not None, f"{path.name}: не удалось выделить {klass}.{name}"
                return отрезок
        break
    raise AssertionError(f"в {path.name} нет метода {klass}.{name}")


def test_события_журнала_пишет_протокол_а_их_точки_в_маршрутах_закрыты() -> None:
    """Точка добавления журнала — слой доступа; маршруты журнала не касаются (`ADR-025` п. 6).

    Опасность ровно одна, и по одному ответу её не видно: строка, записанная мимо протокола,
    лишена `hash_prev` из хвоста, и весь журнал перестаёт быть доказательством. Найти разрыв
    способен только разбор (`make audit-verify` — срез `R3`), да и то после того, как событие
    легло в неизменяемую таблицу. Поэтому проверяется форма слоя, а не один ответ:

    * события мутаций добавляют маршруты — и это не обход протокола: у них нет точки в слое
    безопасности, потому что причину перехода решает обработчик (чьё решение привело к переходу,
    какое состояние было до него, сколько сеансов закрыл `suspend`). Срез `R2b` задачи `T-109`
    перенёс эти события из «остатка задачи» в обработчики и оформил `ADR-025` п. 6; число точек
    держится закрытым перечнем ниже, поэтому новая точка в маршруте требует правки проверки;
    * ни один маршрутный модуль **не строит строку журнала сам**: `AuditLogEntry`,
    `build_audit_entry`, `make_record` и `audit_row_values` в маршрутах не вызываются. Строка,
    собранная мимо `Store.append_audit`, лишена `hash_prev` из хвоста и блокировки хвоста, и весь
    журнал перестаёт быть доказательством — найти разрыв способен только разбор (`R3`), да и то
    после того, как событие легло в неизменяемую таблицу;
    * события отказов по-прежнему пишутся в слое безопасности, где решается причина (лимиты
    частоты, бан адреса, CSRF, отказ допуска): к моменту, когда `apps/web/main.py` получает
    `403`/`429`, слой доступа запроса уже закрыт;
    * в слое безопасности вызовов ровно по одному на каждое место, где причина решается: лимиты
      (отказ частоты и бан адреса — два разных события), CSRF, отказ допуска (одна точка на обе
      причины, иначе «учётной записи нет» записывается дважды);
    * признаки протокола держат внутри **одной** функции общего слоя —
      `packages/storage/audit_store.py::append_audit_record` (срез `R3.2` задачи `T-109`):
      блокировка хвоста берётся до его чтения, хвост читается как `hash` последней строки в
      порядке `id`,
      отличие конфликта цепочки по **коду состояния**, а не по тексту сообщения, откат и проверка
      числа вставленных строк по `RETURNING`, а не по `Result.rowcount`, потому что вставка без
      ошибки и без строки — это молча потерянное событие (`ADR-025` п. 6, замеры прогонов
      `45163930282` и `45165930936`, а `-1` у `rowcount` на ORM-вставке — прогон `45182752079`);
    * форм `ON CONFLICT` в слое доступа нет: `DO NOTHING` на журнале не конфликтует, а теряет
      событие, превращая его в `broken_link` (`ADR-025` п. 4).
    """
    routes = _ROOT / "apps" / "web" / "routes"
    modules = [path for path in sorted(routes.glob("*.py")) if path.name != "__init__.py"]
    written = {path.name: _audit_calls(path) for path in modules}
    assert written == ROUTE_AUDIT_CALLS, (
        "число точек добавления журнала в маршрутах разошлось с закрытым перечнем: "
        f"ожидалось {ROUTE_AUDIT_CALLS}, получено {written}. Одна точка на событие — часть "
        "`ADR-025` п. 6: вторая копия события искажает счётчик при разборе, а удалённая точка "
        "означает событие §8.7 без носителя (перечень меняется только вместе с правкой ADR)",
    )
    builders = {path.name: _journal_row_builders(path) for path in modules}
    assert not any(builders.values()), (
        f"маршрут строит строку журнала в обход протокола ({builders}): точку имеет "
        "`Store.append_audit` — только она читает хвост цепочки и берёт блокировку (`ADR-025` "
        "п. 6)",
    )

    security = _ROOT / "apps" / "web" / "security"
    assert (
        _audit_calls(security / "rate_limit.py") == 2
    ), "у механизма лимитов должно быть по одному вызову на отказ частоты и на бан адреса"
    assert _audit_calls(security / "csrf.py") == 1, "у отказа CSRF обязан быть ровно один вызов"
    assert _audit_calls(security / "authorization.py") == 1, (
        "отказ допуска пишется в одной точке: вызов внутри проверки роли записал бы причину "
        "«учётной записи нет» дважды"
    )

    store_path = _ROOT / "apps" / "web" / "store.py"
    journal_path = _ROOT / "packages" / "storage" / "audit_store.py"
    protocol = _function_source(journal_path, name="append_audit_record")
    assert "lock_audit_chain(session)" in protocol, (
        "из протокола исчезла блокировка хвоста: два писателя прочитают один хвост, а индекс-страж "
        "`ix_audit_log_hash_prev_linked` отклонит вторую запись (`ADR-025` п. 6)"
    )
    assert "tail_hash(session)" in protocol, (
        "протокол перестал читать хвост цепочки: запись ушла бы без `hash_prev`, и цепочка "
        "распалась бы на независимые ветки"
    )
    # Порядок внутри функции зафиксирован и значит больше стиля: `FOR UPDATE` последней строки на
    # пустой таблице ничего не держит, а advisory-замок, взятый после чтения хвоста, защищает уже
    # прочитанное значение — то есть ровно ту гонку, из-за которой он и введён.
    assert protocol.index("lock_audit_chain(session)") < protocol.index(
        "tail_hash(session)"
    ), "замок цепочки обязан браться до чтения хвоста (`ADR-025` п. 6)"
    locking = _function_source(journal_path, name="lock_audit_chain")
    assert "pg_advisory_xact_lock(AUDIT_CHAIN_LOCK_KEY)" in locking, (
        "замок перестал быть advisory-транзакционным по ключу журнала: два процесса с разными"
        " замками пишут в одну цепочку (`ADR-025` п. 6)"
    )
    tail = _function_source(journal_path, name="tail_hash")
    assert "select(AuditLogEntry.hash)" in tail, (
        "хвост цепочки больше не читается из колонки `hash`: привязка строки перестала бы быть"
        " частью протокола"
    )
    assert "AuditLogEntry.id.desc()" in tail, (
        "хвост читается не по `id`: порядок задаёт колонка, которую выдаёт база (§4.1), а не `at`"
        " — моменты двух процессов могут прийти вразнобой"
    )
    assert "sqlstate" in protocol, (
        "конфликт цепочки снова определяется по тексту сообщения: psycopg в сообщении код "
        "`23505` не дублирует (прогон `45165930936`)"
    )
    assert "rollback" in protocol, (
        "при конфликте цепочки перестали откатывать транзакцию целиком: изменение осталось бы "
        "зафиксированным без события (`ADR-025` п. 6)"
    )
    assert ".returning(AuditLogEntry.id)" in protocol, (
        "вставка журнала перестала требовать `RETURNING id`: без неё число вставленных строк "
        "спрашивается у `Result.rowcount`, а ORM-выполнение через `Session` отдаёт `-1` "
        "(замер `CI 45182752079`) — корректная запись отклонялась бы как несостоявшаяся"
    )
    assert "len(inserted) != 1" in protocol, (
        "проверка «ровно одна строка» из протокола исчезла: `ON CONFLICT DO NOTHING` вернулся бы "
        "без исключения и без строки, то есть молча потерял бы событие (`ADR-025` п. 4)"
    )
    for form in ("on_conflict_do_nothing", "on_conflict_do_update"):
        assert form not in protocol, f"форма {form} на журнале запрещена (`ADR-025` п. 4)"
    assert "ON CONFLICT" not in protocol, "прямая форма ON CONFLICT на журнале запрещена (п. 4)"

    # Писатели журнала — два процесса, протокол один. Проверка держит именно форму вызова:
    # второй слой, который сам берёт замок и сам читает хвост, разошёлся бы с первым при первой
    # же правке, а следом разошёлся бы и ключ замка (`ADR-025` п. 6 и п. 9).
    web_writer = _method_source(store_path, klass="SqlStore", name="append_audit")
    assert "append_audit_record(self._session, record)" in web_writer, (
        "слой входа `web` перестал вызывать общий протокол: у него появилась собственная копия"
        " добавления записи"
    )
    jobs_writer = (_ROOT / "apps" / "jobs" / "integrity.py").read_text(encoding="utf-8")
    assert "append_audit_record(writer, record)" in jobs_writer, (
        "ежедневная `integrity-check` перестала вызывать общий протокол: вторая реализация порядка"
        " «замок → хвост → вставка» — это будущий `broken_link` в журнале (`ADR-025` п. 9)"
    )
    for own_copy in ("pg_advisory_xact_lock(", "AUDIT_CHAIN_LOCK_KEY", "hash_prev="):
        assert own_copy not in web_writer, (
            f"в слое входа `web` появилась копия протокола ({own_copy}):"
            " замок и хвост обязана читать одна функция общего слоя"
        )
        assert own_copy not in jobs_writer, (
            f"в процессе `jobs` появилась копия протокола ({own_copy}):"
            " порядок «замок → хвост → вставка» держит одна функция общего слоя"
        )
    key_files = sorted(
        str(p.relative_to(_ROOT))
        for p in (_ROOT / "apps").rglob("*.py")
        if "AUDIT_CHAIN_LOCK_KEY: Final" in p.read_text(encoding="utf-8")
    )
    assert key_files == [], (
        f"ключ замка цепочки определён в слое приложения ({key_files}): у двух процессов обязаны"
        " быть один и тот же ключ (`ADR-025` п. 6)"
    )


#: Число вызовов протокола добавления журнала в каждом маршрутном модуле. Перечень закрыт и
#: назван по модулям: «одна точка на событие» (`ADR-025` п. 6) без перечня не проверялась бы
#: ничем, а удвоенное событие искажает счётчик при разборе так же, как отсутствующее.
#:
#: `admin_users.py` — выпуск и отзыв приглашения, одобрение, закрытие доступа (`suspend`/
#: `archive`), снятие блокировки, смена роли (§9.3 п. 6, срез `R4a` задачи `T-109`) и сброс второго
#: фактора администратором (`totp.revoked`, срез `R4b` той же задачи);
#: `invitations.py` — принятая ссылка, созданная по ней учётная запись и отказ приёма;
#: `login.py` — выпуск сеанса и два отказа входа; `profile.py` — смена пароля; `sessions.py` —
#: выход, отзыв сеанса и отзыв всех сеансов; `totp.py` — привязка, подтверждение, выпуск и
#: аннулирование пачки, расход кода, неудачная попытка кода и два перехода на шаг `full`.
#: Отдельной точки для `totp.verify_failed` у сброса нет: отказ кода разбирает
#: `routes/totp.py::_rejection_answer` — тот же помощник, что у входа и подтверждения привязки.
ROUTE_AUDIT_CALLS: Final[dict[str, int]] = {
    # `admin_security.py` — ноль: раздел перечитывает журнал, и событие о собственном просмотре
    # сделало бы носитель самопорождающим (`ADR-048` п. 7, `ADR-017`); проверка этого держит
    # живая проба «просмотр не производит строк».
    # `backtests.py` — ноль: раздел читает файловый носитель записей прогонов (§9.3 п. 19,
    # `ADR-097`), а просмотр страницы не порождает события `§8.7`: имя о «просмотре карточки» в
    # закрытом реестре не заведено, и выдумывать его срез не вправе (`ADR-025`).
    # `market.py` — ноль: ряды наблюдения — рабочее состояние пользователя, а не доказательство
    # (§9.3 п. 18, `ADR-132` п. 3 — потому `watchlist` вне `APPEND_ONLY_TABLES`), а имени о
    # «наблюдении» в закрытом реестре `§8.7` не заводилось (`AUDIT_ACTIONS` остаётся 43);
    # выдумывать его страница не вправе (`ADR-025`).
    "backtests.py": 0,
    "market.py": 0,
    "admin_security.py": 0,
    "admin_users.py": 7,
    "invitations.py": 3,
    "login.py": 3,
    # Страница журнала решений порога (§8.7, `T-116`, `ADR-028` п. 8): ноль — не «забыли», а
    # состояние раздела: он только читает `web_audit_outbox` и `audit_log` не пишет. События тех
    # же поводов пишут точки `login.py` и `totp.py`, а решение порога добавляет слой доступа
    # (`Store.append_login_notice` / `append_backup_code_notice`) — эти точки закрыты перечнем
    # `NOTICE_CALLS` в `tests/contract/test_audit_notify_contract.py`.
    "notifications.py": 0,
    "profile.py": 1,
    "sessions.py": 3,
    "totp.py": 9,
}

#: Имена событий раздела identity, у которых нет производителя. Перечень был закрыт и назван с
#: причиной — иначе «имя в реестре есть, а события нет» превращается в тихую дыру §8.7: два имени
#: (`account.role_changed` и `totp.revoked`) закрыли срезы `R4a` и `R4b` задачи `T-109`, поэтому
#: набор пуст. Пустое множество — это не удалённая проверка: ниже сверяется, что **все** имена
#: групп identity порождены, то есть исчезнувший производитель ловится так же, как и раньше, а
#: новое имя реестра без маршрута по-прежнему падает здесь же.
IDENTITY_EVENTS_WITHOUT_PRODUCER: Final[frozenset[str]] = frozenset()

#: Группы имён, относящиеся к разделу identity. Остальные (`token` — `T-108`, `risk` — M3,
#: `strategy` — M4, `ip_allowlist` — `T-110`, отчёты и деплой) к этому срезу не относятся и не
#: сверяются: требовать их производителя значило бы писать события будущих срезов сейчас.
IDENTITY_EVENT_PREFIXES: Final[tuple[str, ...]] = (
    "session.",
    "account.",
    "invitation.",
    "totp.",
    "backup_code",
    "auth.",
)


def _audit_actions(path: pathlib.Path) -> list[str]:
    """Значения `action=` у вызовов `append_audit` в файле (по AST, только литералы).

    Нужен литерал, а не переменная: проверка обязана видеть, **какое** имя порождает файл, а не
    только то, что вызов был.
    """
    дерево = ast.parse(path.read_text(encoding="utf-8"))
    имена: list[str] = []
    for узел in ast.walk(дерево):
        if not (
            isinstance(узел, ast.Call)
            and isinstance(узел.func, ast.Attribute)
            and узел.func.attr == "append_audit"
        ):
            continue
        for кт in узел.keywords:
            if кт.arg == "action" and isinstance(кт.value, ast.Constant):
                имена.append(str(кт.value.value))
    return имена


def _journal_row_builders(path: pathlib.Path) -> int:
    """Число попыток собрать строку журнала мимо протокола (`AuditLogEntry` и функции сборки)."""
    строители = {"AuditLogEntry", "build_audit_entry", "make_record", "audit_row_values"}
    дерево = ast.parse(path.read_text(encoding="utf-8"))
    return sum(
        1
        for узел in ast.walk(дерево)
        if isinstance(узел, ast.Call)
        and (
            (isinstance(узел.func, ast.Name) and узел.func.id in строители)
            or (isinstance(узел.func, ast.Attribute) and узел.func.attr in строители)
        )
    )


def test_имена_событий_identity_группы_имеют_производителя() -> None:
    """Каждое имя реестра identity-группы порождается кодом, кроме названных с причиной.

    Реестр `AUDIT_ACTIONS` закрыт за §8.7 (`ADR-025` п. 2), и «имя есть» само по себе ничего не
    значит: событие §8.7 выполнено, только когда у него есть носитель. Без этой проверки
    недоделанная половина перечня выглядит сделанной — ровно та ошибка, из-за которой
    `REQ-identity-03` и переносили в `T-109`.
    """
    слой = _ROOT / "apps" / "web"
    порождаемые: set[str] = set()
    for подкаталог in ("routes", "security"):
        for путь in sorted((слой / подкаталог).glob("*.py")):
            if путь.name == "__init__.py":
                continue
            порождаемые.update(_audit_actions(путь))

    assert (
        порождаемые <= AUDIT_ACTIONS
    ), f"код порождает имена вне закрытого реестра §8.7: {sorted(порождаемые - AUDIT_ACTIONS)}"

    группа = {имя for имя in AUDIT_ACTIONS if имя.startswith(IDENTITY_EVENT_PREFIXES)}
    ожидаемое = группа - IDENTITY_EVENTS_WITHOUT_PRODUCER
    assert порождаемые == ожидаемое, (
        "набор порождаемых событий identity разошёлся с реестром: "
        f"не порождается {sorted(ожидаемое - порождаемые)}, "
        f"порождается сверх ожидаемого {sorted(порождаемые - ожидаемое)}"
    )


def test_страницы_состояний_из_9_остаются_в_приложении(app: FastAPI) -> None:
    """`docs/tz/09-web-ui-and-design.md` §9: `/session-expired`, `/locked` — обязательные адреса."""
    paths = _app_paths(app)
    for path in (SESSION_EXPIRED_PATH, LOCKED_PATH):
        assert path in paths, f"адрес {path} исчез из перечня приложения: §9 требует страницы"
        methods = {method.lower() for method in paths[path]}
        assert "get" in methods, f"{path}: страница состояния не отдаётся методом GET"
    for name in ("session_expired.html", "locked.html", "login.html", "base.html"):
        assert (_TEMPLATES / name).exists(), f"шаблон {name} удалён — страница состояния пропала"


def _импортирует(path: pathlib.Path, пакет: str) -> bool:
    """Импортирует ли файл пакет (по AST: упоминание в докстринге или комментарии — не импорт)."""
    for узел in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(узел, ast.Import):
            корни = [импорт.name.split(".")[0] for импорт in узел.names]
        elif isinstance(узел, ast.ImportFrom) and узел.module is not None:
            корни = [узел.module.split(".")[0]]
        else:
            continue
        if пакет in корни:
            return True
    return False


def test_qr_привязки_выводится_один_раз_и_рядом_с_секретом() -> None:
    """Картинка привязки: одна точка вывода, то же состояние страницы, что у ключа, и без ссылок.

    `ADR-015` п. 6 держит правило «материал привязки имеет ровно одну точку вывода». QR — это тот
    же материал, только в форме, которую генератор считывает за секунду, поэтому он обязан
    появляться ровно там же, где ключ: внутри ветки `confirm`, при непустом значении и ровно один
    раз. Второй вывод означал бы и повторный показ (§8.2: «в UI больше не показывается»), и
    повторное расшифровывание `secret_enc` — обе проверки тогда приходится держать поведенчески.

    Отдельно держится форма доставки. `img-src 'self'` из CSP (§8.3, значение совпадает с
    `Caddyfile`) не пропускает `data:`-изображения, а `<img src=…>` с адресом означал бы второй
    HTTP-вход за секретом и след в access-логе прокси. Значит картинка может быть только
    встроенной геометрией, и ослабления политики этот срез не требует.
    """
    разметка = _read(_TEMPLATES / "mfa_enroll.html")
    assert разметка.count("<svg") == 1, "картинка привязки выведена больше одного раза"
    assert разметка.count("{{ qr_path }}") == 1, "геометрия QR печатается не один раз"
    assert (
        "{{ qr_modules }}" in разметка
    ), "размер холста не приходит из кода: `viewBox` рисуется самой разметкой"
    подтверждение = '{% elif state == "confirm" %}'
    дальше = '{% elif state == "stale" %}'
    assert подтверждение in разметка, "контракт не видит ветку `confirm`"
    assert дальше in разметка, "контракт не видит границу после ветки `confirm`"
    вывод = разметка.index("{{ qr_path }}")
    assert разметка.index(подтверждение) < вывод < разметка.index(дальше), (
        "картинка печатается вне ветки `confirm`: вывод материала привязки перестал управляться "
        "состоянием страницы"
    )
    assert "{% if qr_path %}" in разметка, (
        "вывод не обёрнут в проверку непустого значения: страница без выдачи рисовала бы пустой "
        "квадрат как настоящий QR"
    )

    for name in _template_paths():
        текст = _read(_TEMPLATES / name)
        for marker in ("otpauth://", "data:", "<img", "xlink:href"):
            assert marker not in текст, f"{name}: появился {marker} — второй путь вывода секрета"

    обработчик = _read(_ROOT / "apps" / "web" / "routes" / "totp.py")
    assert обработчик.count('"qr_path":') == 1, (
        "ключ контекста `qr_path` заведён больше одного раза: картинка появляется в нескольких "
        "состояниях страницы"
    )
    assert (
        обработчик.count("qr=_qr_of_enrollment(") == 1
    ), "картинку собирают не из одного места — «показывается один раз» перестаёт держаться"
    assert обработчик.count("totp_provisioning_uri(") == 1, (
        "`otpauth://`-ссылка собирается в нескольких местах: у картинки и у ручного ключа "
        "появились бы разные источники"
    )


def test_qr_кодировщик_зафиксирован_и_импортируется_одним_модулем() -> None:
    """Зависимость-кодировщик: зафиксированный диапазон, обоснование и ровно один импорт.

    `ADR-013` п. 10 разрешает QR-зависимость решением заказчика — тем же порядком, что когда-то с
    `argon2-cffi`: пин диапазона, номер версии, лицензия и снимок OSV на дату. Иначе «обновилось до
    2.x, у сериализаторов поменялся API» обнаруживается на площадке, а не в CI.

    Импорт обязан оставаться в одном модуле слоя представления. Домен `packages/identity` держит
    закрытый перечень сторонних импортов (`tests/contract/test_identity_passwords.py`), а QR — не
    дело домена: это вывод HTML со своей границей. Плюс один импорт — один модуль, который нужно
    перечитывать, меняя картинку.
    """
    pyproject = _read(_ROOT / "pyproject.toml")
    assert '"segno>=1.6.6,<2"' in pyproject, (
        "в pyproject нет зафиксированного диапазона segno: зависимость разъедется с той, что "
        "проверена в CI и на площадке"
    )
    начало = pyproject.index("# QR-код привязки TOTP")
    обоснование = pyproject[начало : pyproject.index('"segno>=1.6.6,<2"')]
    for marker in ("ADR-013", "BSD-3-Clause", "OSV", "apps/web/qrcode.py"):
        assert marker in обоснование, f"в pyproject про segno нет обоснования {marker!r}"

    единственный = (_ROOT / "apps" / "web" / "qrcode.py").resolve()
    use = [
        path.resolve()
        for base in (_ROOT / "apps", _ROOT / "packages")
        for path in base.rglob("*.py")
        if _импортирует(path, "segno")
    ]
    assert use == [
        единственный
    ], f"segno импортируют вне apps/web/qrcode.py: {[str(path.relative_to(_ROOT)) for path in use]}"

    csp = SECURITY_HEADERS["Content-Security-Policy"]
    assert (
        "img-src 'self'" in csp
    ), "значение `img-src` изменилось: картинка привязки не имеет права на собственний источник (§8.3)"
    assert "data:" not in csp, (
        "значение CSP изменилось: если `img-src` расширили `data:`, это решение заказчика по §8.3, "
        "а не следствие картинки — проверьте, что ADR и `Caddyfile` обновлены вместе"
    )


def test_раздел_журнала_аудита_не_имеет_второй_выборки_и_не_производит_событий() -> None:
    """`routes/admin_security.py` читает журнал только слоем и не пишет в него (`ADR-048` п. 2).

    Раздел «Безопасность» — первый маршрут в приложении, который **читает** `audit_log`. У такой
    страницы два соблазна, и оба ломают носитель:

    * построить свою выборку (`select(AuditLogEntry)…`) — короче, чем метод протокола: второй
      путь чтения расходится с первым при первой правке, и «раздел показал пусто» перестаёт
      означать «строк нет» (разбор `make audit-verify` нашёл бы их по другому пути). Поэтому
      перечень обязан идти через `Store.audit_journal_page`, а модуль маршрута не содержит ни
      `sqlalchemy`, ни `AuditLogEntry`, ни `select(`, ни `execute(`;
    * записать событие о собственном просмотре («раздел открывали») — журнал становится
      самопорождающим: разбор читает строки, которые порождает сам разбор, а append-only носитель
      (`ADR-017`) наполняется тем, чего в §8.7 нет. Точки `append_audit` у модуля нет (закрытый
      перечень `ROUTE_AUDIT_CALLS` выше), и материал строки маршрут не собирает (`build_audit_entry`
      и `make_record` запрещены этой же пробой).

    Пропажа обращения к слою красит пробу: «раздел ничего не читает» неотлично от «раздела нет».
    """
    source = _read(_ROOT / "apps" / "web" / "routes" / "admin_security.py")
    assert "audit_journal_page" in source, (
        "раздел журнала не обращается к общему слою `Store.audit_journal_page`: второй путь "
        "чтения `audit_log` — ровно то, из-за чего перечень и разбор расходятся (`ADR-048` п. 2)"
    )
    for forbidden in (
        "sqlalchemy",
        "AuditLogEntry",
        "build_audit_entry",
        "make_record",
        "audit_row_values",
        "select(",
        "execute(",
        "append_audit",
    ):
        assert forbidden not in source, (
            f"в модуле журнала появился {forbidden}: журнал читает один слой, а пишет в него — "
            "только `Store.append_audit` с блокировкой хвоста (`ADR-025` п. 6)"
        )


def test_границы_журнала_аудита_зафиксированы_документом() -> None:
    """Документ `ADR-048` обязан существовать и называть те же границы, что держат пробы.

    Проба связывает решение с кодом, а не пересказывает ADR: у раздела четыре границы держатся
    проверками, а не очевидностью кода, и без имени в документе следующая сессия их сдвинет:

    * `read_audit_journal_page` и `JournalRow` — вторая выборка журнала с набором колонок без
      материала хэша; без имени в документе «оптимизатор» добавит `LIMIT` в `read_audit_journal`
      и вердикт «цепочка цела» станет утверждением о частично прочитанном журнале (`ADR-025` п. 7);
    * `JOURNAL_PAGE_ROWS`, `TRUNCATION_PROBE_ROWS`, `JOURNAL_INTEGRITY_ROWS` — один потолок на
      таблицу и на выгрузку, лишняя строка вместо второго `COUNT`, одна строка у блока проверки;
    * `CSV_COLUMNS` и `DETAILS_WITHHELD` — машинные имена колонок файла и знак вместо значения под
      запрещённым ключом: молчаливое исчезновение пары неотлично от «этого не было»;
    * `is_denied_detail_key` — отсечка значений общая с политикой записи, второго перечня нет;
    * `integrity.audit_chain` — раздел показывает уже записанный результат ежедневной задачи
      (`ADR-026`) и ничего не пересчитывает;
    * `hash_prev` и слот Alembic `0008` — материал цепочки не выносится, отдельного индекса по
      действию не заводилось.
    """
    adr = _ROOT / "docs" / "adr" / "ADR-048-audit-journal-page-and-export.md"
    assert adr.is_file(), f"документ решения не найден: {adr}"
    text = adr.read_text(encoding="utf-8")
    for name in (
        "read_audit_journal_page",
        "JournalRow",
        "JOURNAL_PAGE_ROWS",
        "TRUNCATION_PROBE_ROWS",
        "JOURNAL_INTEGRITY_ROWS",
        "CSV_COLUMNS",
        "DETAILS_WITHHELD",
        "is_denied_detail_key",
        "integrity.audit_chain",
        "hash_prev",
        "0008",
        "audit_log",
    ):
        assert name in text, f"`ADR-048` не называет {name} — проба и документ разошлись"


# ─── окно списка выпусков: окно вырезает слой, параметры разбираются один раз ──────────────────
#     (срез `R7` задачи `T-111`, `ADR-049` п. 1 и поправка 1)


def _calls_named(узел: ast.AST, имя: str) -> int:
    """Сколько вызовов функции с именем `имя` встречается в поддереве."""
    найдено = 0
    for дочерний in ast.walk(узел):
        if not isinstance(дочерний, ast.Call):
            continue
        func = дочерний.func
        if (isinstance(func, ast.Name) and func.id == имя) or (
            isinstance(func, ast.Attribute) and func.attr == имя
        ):
            найдено += 1
    return найдено


def test_окно_выпусков_вырезает_слой_а_предикат_открытости_один() -> None:
    """`LIMIT`/`OFFSET` списка выпусков держит слой, а список и счётчик ходят по одному условию.

    `ADR-049` п. 2 уже объяснял это для списка учётных записей: окно, вырезанное Python после
    выборки, читает таблицу на каждый заход, а «сколько записей всего» и «какие показаны» начинают
    относиться к разным наборам. Срез `R7` переносит то же решение на второй список раздела, и у
    него появляется ровно тот же соблазн:

    * **второй предикат.** Счётчику проще написать `Invitation.state == "pending"` заново, чем
      позвать общий помощник. Тогда «показаны выпуски 1–20 из 137» становится утверждением о двух
      наборах: строки считает один предикат, число — другой, и расхождение не видно ни на одной
      фикстуре, потому что каждая страница самосогласованна;
    * **окно без порядка и без потолка.** `offset` без полного порядка теряет строки на первой
      половине и печатает их второй раз, а `limit` без потолка превращает «размер страницы» в
      «сколько принёс клиент».

    Порядок обязана замыкать уникальная колонка: пары (`created_at`, `id`) достаточно, и она была в
    запросе до среза — проверка держит, чтобы листание не выросло поверх неустойчивого порядка.
    """
    слой = _read(_ROOT / "apps" / "web" / "store.py")
    дерево = ast.parse(слой)
    определения = [
        узел
        for узел in ast.walk(дерево)
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef)
        and узел.name in {"pending_invitations", "invitations_total"}
    ]
    assert len(определения) == 4, (
        "у слоя чтения выпусков ожидалось по определению на протокол и на реализацию для "
        f"`pending_invitations` и `invitations_total`, найдено {len(определения)}"
    )

    for имя in ("pending_invitations", "invitations_total"):
        тела = [узел for узел in определения if узел.name == имя]
        assert any(_calls_named(узел, "_open_invitation_conditions") for узел in тела), (
            f"`{имя}` не пользуется общим предикатом открытых выпусков: у списка и счётчика "
            "появляется второе написанное условие (`ADR-049` поправка 1 п. 2)"
        )
        for узел in тела:
            сам_предикат = any(
                isinstance(сравнение, ast.Compare)
                and isinstance(сравнение.left, ast.Attribute)
                and сравнение.left.attr == "state"
                and any(
                    isinstance(значение, ast.Constant) and значение.value == "pending"
                    for значение in сравнение.comparators
                )
                for сравнение in ast.walk(узел)
            )
            assert not сам_предикат, (
                f"`{имя}` описывает открытость заново: предикат один — `_open_invitation_conditions` "
                "(`ADR-049` поправка 1 п. 2)"
            )

    реализация = [
        узел
        for узел in определения
        if узел.name == "pending_invitations" and _calls_named(узел, "execute")
    ]
    assert (
        реализация
    ), "реализация окна выпусков не найдена — проба читает только заглушку протокола"
    окно = реализация[0]
    for метод in ("order_by", "limit", "offset"):
        assert _calls_named(окно, метод), f"окно выпусков не вырезает запросом `{метод}`"
    порядок = [
        узел
        for узел in ast.walk(окно)
        if isinstance(узел, ast.Call)
        and isinstance(узел.func, ast.Attribute)
        and узел.func.attr == "order_by"
    ]
    assert len(порядок) == 1, (
        "у окна выпусков не одна точка порядка: два `order_by` означают, что страница зависит от "
        "того, какой из них применён последним"
    )
    assert len(порядок[0].args) >= 2, (
        "порядок окна выпусков не замкнут уникальной колонкой: без `id` строки с равной `created_at` "
        "получают два порядка, и страницы теряют одних и печатают других (`ADR-049` п. 3)"
    )
    assert _calls_named(окно, "min"), (
        "окно выпусков не ограничено потолком одного обращения слоя: `limit` обязан упираться в "
        f"`ACCOUNTS_LIST_LIMIT` ({ACCOUNTS_LIST_LIMIT}), иначе листание снимает потолок чтения"
    )


def test_параметры_адреса_раздела_разбираются_один_раз_и_закрытым_набором() -> None:
    """Три параметра `GET /admin/users` разбираются одним слоем и в обход не читаются.

    Срез добавил разделу третий параметр — номер страницы списка выпусков. Соблазн прочитать его
    напрямую появляется ровно в этот момент: `request.query_params` не различает одно значение и
    два, и прямой доступ превращает повтор параметра в «взяли первое» или «взяли последнее» —
    зависящее от порядка пар в строке запроса (`ADR-049` п. 5, поправка 1 п. 4).

    Проверка держит три вещи: имена параметров замкнуты константой `QUERY_PARAMS`; разбор в
    обработчике — один вызов `single_query_param`, идущий по этому перечню; и ни один из параметров
    навигации не читается `request.query_params` в обход слоя. Параметр `note` под запретом не
    числится намеренно: он не навигация, а код исхода предыдущей мутации, и объяснение по нему
    выбирается закрытым словарём, а значение в разметку не уходит (`ADR-020` п. 6).
    """
    маршрут = _read(_ROOT / "apps" / "web" / "routes" / "admin_users.py")
    дерево = ast.parse(маршрут)

    объявление = [
        узел
        for узел in дерево.body
        if isinstance(узел, ast.AnnAssign)
        and isinstance(узел.target, ast.Name)
        and узел.target.id == "QUERY_PARAMS"
    ]
    assert len(объявление) == 1, (
        f"перечень параметров адреса раздела объявлен {len(объявление)} раз: имена обязаны быть "
        "одной закрытой константой, иначе разбор и форма расходятся"
    )
    значение = объявление[0].value
    assert isinstance(значение, ast.Tuple), "перечень параметров раздела — не кортеж констант"
    имена = [узла.id for узла in значение.elts if isinstance(узла, ast.Name)]
    assert имена == ["QUERY_STATE", "QUERY_PAGE", "QUERY_INVITATIONS_PAGE"], (
        f"перечень параметров раздела изменился: {имена}. Новый параметр обязан быть разобран "
        "общим слоем и назван в поправке к `ADR-049`"
    )

    разбор = [
        узел
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef) and узел.name == "_query_values"
    ]
    assert len(разбор) == 1, "разбор параметров адреса раздела объявлен не один раз"
    тело = разбор[0]
    assert _calls_named(тело, "single_query_param") == 1, (
        "разбор параметров раздела зовёт общий слой не один раз: второй вызов означает вторую "
        "копию правила однократности (`ADR-049` п. 5)"
    )
    циклы = [
        узел
        for узел in ast.walk(тело)
        if isinstance(узел, ast.For | ast.AsyncFor)
        and isinstance(узел.iter, ast.Name)
        and узел.iter.id == "QUERY_PARAMS"
    ]
    assert циклы, (
        "разбор раздела не идёт по закрытому перечню `QUERY_PARAMS`: параметр, которого нет в "
        "цикле, останется неразобранным молча"
    )

    for прямое in (
        "query_params.get(QUERY_STATE",
        "query_params.get(QUERY_PAGE",
        "query_params.get(QUERY_INVITATIONS_PAGE",
        'query_params.get("page"',
        'query_params.get("state"',
        'query_params.get("invitations_page"',
    ):
        assert прямое not in маршрут, (
            f"параметр навигации читается мимо общего разбора ({прямое}): `request.query_params` "
            "не различает повтор, и отказ по нему не печатается"
        )

    adr = _ROOT / "docs" / "adr" / "ADR-049-admin-users-list-navigation-and-state-filter.md"
    assert adr.is_file(), f"документ решения не найден: {adr}"
    документ = adr.read_text(encoding="utf-8")
    for имя in ("invitations_page", "invitations_total", "REJECT_PAGE_FORM", "ACCOUNTS_PAGE_ROWS"):
        assert имя in документ, f"`ADR-049` не называет {имя} — проба и документ разошлись"


# ─── карточка рубильника: держатели чисел оффлайн-половины (`ADR-130`, приём `ADR-118`) ────

#: Оффлайн-половина веб-плоскости рубильника: карточка состояния и операторское снятие.
WEB_KS_OFFLINE_FILE_131: Final = _ROOT / "tests" / "integration" / "test_web_kill_switch.py"

#: Замер головы после закрытия рядов `M`/`T`/`H`/`C`/`L` веб-матрицы и волн `B`/`K`/`I`
#: этого среза: 31 проверка и 187 утверждений модуля (прежние замеры — 22/124, серия 403 —
#: 23/136, литералы `M`/`T`/`H`/`C`/`L` — 28/167, `B`-половины — 30/178).
MIN_KS_WEB_PAGE_CHECKS_131: Final = 31
MIN_KS_WEB_PAGE_ASSERTS_131: Final = 187

#: Число ключей контекста карточки после снятия мёртвого ключа `kill_switch_state`
#: (ряд `C0001`): каждый зовётся разметкой, оба счётчика сведены равёнством.
MIN_KS_CARD_CONTEXT_KEYS_131: Final = 19

#: Число проверок этого гейта с отметкой `_131` (помощник-счётчик в счёт не идёт).
MIN_KS_WEB_GATE_MARKS_131: Final = 4
MIN_KS_FLOOR_COMPARISONS_131: Final = 2

#: Закрытый реестр связок карточки рубильника: перевод служебного слова во всех разрывах
#: связки (`and` → `or`) меняет только текст — поведение ряда матрицы `B0001`–`B0003`
#: держится именно эталоном начертания (приём `LINK_TEXTS_111`, `ADR-128` `KS_READ_SIGNS_128`).
#: Четвёртая связка — видимость границы глобального уровня: её перевод печатал бы границу
#: у снятого ряда, и это же держат поведенческие пробы карточки.
KS_CARD_CONJUNCTIONS_131: Final = (
    "view.readable and view.reason",
    "view.readable and view.engaged_by",
    "view.readable and view.released_by",
    "visible and view.level == KILL_SWITCH_LEVEL_GLOBAL",
)


def _offline_half_counts_131(источник: str) -> tuple[int, int]:
    """Два счётца оффлайн-половины карточки: число `def test_` и число `assert` модуля.

    Пол числа держится этим помощником и мерится синтетической пробой (приём `ADR-105`,
    `ADR-118`): снятый счётчик внутри помощника красит CI здесь, а не там, где прогон
    случайно теряет пробу. Роды `Y`/`Q` текстовых матриц (`ADR-117`, `ADR-118`) показывали
    снятую пробу зелёной именно потому, что у этих чисел держателя не было (остаток
    `ADR-117` §6.1). Асинхронные `def test_` считаются наравне обычных: веб-половина
    рубильника построена на `async def`, и счётчик только `ast.FunctionDef`
    (прецедент помощника `ADR-118`) недосчитался бы половины проверок.
    """
    проверки = 0
    утверждений = 0
    for узел in ast.walk(ast.parse(источник)):
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef) and узел.name.startswith(
            "test_"
        ):
            проверки += 1
        if isinstance(узел, ast.Assert):
            утверждений += 1
    return проверки, утверждений


def test_оффлайн_половина_карточки_рубильника_держит_числа_проверок_и_утверждений_131() -> None:
    """Числа проверок и утверждений оффлайн-половины карточки — закрытые границы гейта.

    Держатель — равенство двух счётцов файла (приём `ADR-112`: ровно те границы, где
    матрица подмен показала зелёное снятие; ослабление знака или снятая проба красят
    здесь, а не в поведении). Остаток `ADR-130` §7 закрыт матрицей веб-плоскости рубильника,
    и без этих чисел род `Y`/`Q` оставался бы нечем покрашен.
    """
    проверки, утверждения = _offline_half_counts_131(
        WEB_KS_OFFLINE_FILE_131.read_text(encoding="utf-8")
    )
    assert проверки == MIN_KS_WEB_PAGE_CHECKS_131, (
        f"в оффлайн-половине карточки {проверки} проверок при замере"
        f" {MIN_KS_WEB_PAGE_CHECKS_131}: число могло уехать молча (снятая или добавленная"
        " проба) — пол держит состав половины"
    )
    assert утверждения == MIN_KS_WEB_PAGE_ASSERTS_131, (
        f"в оффлайн-половине карточки {утверждения} утверждений при замере"
        f" {MIN_KS_WEB_PAGE_ASSERTS_131}: снятое или оглушённое высказывание меняет"
        " число — держатель рядов `N`/`Q`/`Y` матрицы"
    )


def test_число_держателей_карточки_рубильника_заперто_закрытым_реестром_131() -> None:
    """Отметок `_131` в этом гейте — ровно четыре, а сравнения полов карточки — равенства.

    Счётчик отметок — внешний свидетель для ряда `Q` матрицы гейта: снятая проверка
    `test_оффлайн_половина...131` иначе исчезла бы молча (её собственный счёт смотрит на
    файл оффлайн-половины, а не на себя). Знак `==` у обоих чисел полов сверяется
    структурой дерева того же тела: ослабление `==` на `>=`/`>` красит эту проверку,
    а не только матрицу (приём `ADR-112`, `ADR-128`).
    """
    дерево = ast.parse(pathlib.Path(__file__).resolve().read_text(encoding="utf-8"))
    отметки = [
        узел.name
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef)
        and узел.name.startswith("test_")
        and узел.name.endswith("_131")
    ]
    assert len(отметки) == MIN_KS_WEB_GATE_MARKS_131, (
        f"проверок с отметкой `_131` в гейте {len(отметки)} при замере"
        f" {MIN_KS_WEB_GATE_MARKS_131}: снятая проверка держателей исчезает молча"
        f" — состав: {sorted(отметки)}"
    )
    пола = {"MIN_KS_WEB_PAGE_CHECKS_131", "MIN_KS_WEB_PAGE_ASSERTS_131"}
    присваивания = {
        цель.id
        for узел in дерево.body
        if isinstance(узел, ast.Assign | ast.AnnAssign)
        for цель in ([узел.target] if isinstance(узел, ast.AnnAssign) else узел.targets)
        if isinstance(цель, ast.Name)
        and цель.id.startswith("MIN_KS_WEB_PAGE_")
        and цель.id.endswith("_131")
    }
    assert пола == присваивания, (
        f"реестр держателей полов ({sorted(пола)}) разошёлся с присваиваниями гейта"
        f" ({sorted(присваивания)}): снятый элемент реестра сам ослабляет эту проверку"
        " — ряд `C0108`/`C0109` матрицы держится деревом присваиваний, а не литералом"
    )
    смягчённые: list[str] = []
    сравнений = 0
    for узел in ast.walk(дерево):
        if not isinstance(узел, ast.Compare):
            continue
        участники = [узел.left, *узел.comparators]
        if not any(isinstance(уч, ast.Name) and уч.id in пола for уч in участники):
            continue
        сравнений += 1
        for знак in узел.ops:
            if not isinstance(знак, ast.Eq):
                name = type(знак).__name__
                смягчённые.append(name)
    assert сравнений == MIN_KS_FLOOR_COMPARISONS_131, (
        f"сравнений с числами полов карточки {сравнений} при замере"
        f" {MIN_KS_FLOOR_COMPARISONS_131}: оглушённый или снятый цикл сканка"
        " превращает страж равенства в `not []` — ряд `I20009` матрицы красен"
        " этим вторым счётом, а не молчанием (приём `ADR-112`)"
    )
    assert not смягчённые, (
        f"сравнение чисел оффлайн-половины карточки ослаблено с `==` на"
        f" {sorted(set(смягчённые))}: пол «ровно на замере» превращается в «не меньше»"
        " — снятая проба проходила бы, не изменив ничего (приём `ADR-112`)"
    )


def test_связки_карточки_рубильника_заперты_текстом_131() -> None:
    """Каждая связка `_kill_switch_context` названа начертанием целиком, состав сходит.

    Ряды `B0001`–`B0003` матрицы веб-плоскости рубильника: перевод `and` → `or` внутри
    охраны «только прочитанный ряд произносит значение» зелён в поведении на достижимом
    домене памяти, поэтому красноту держит текстовый эталон — перевод знака меняет
    начертание и красит реестр (приём `ADR-111` `LINK_TEXTS_111`: поведение ряда —
    пробы, держание перевода знака — нога гейта).
    """
    дерево = ast.parse(
        (_ROOT / "apps" / "web" / "routes" / "admin_security.py").read_text(encoding="utf-8")
    )
    функция = next(
        узел
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef) and узел.name == "_kill_switch_context"
    )
    начертания = sorted(
        ast.unparse(узел) for узел in ast.walk(функция) if isinstance(узел, ast.BoolOp)
    )
    assert начертания == sorted(KS_CARD_CONJUNCTIONS_131), (
        "связки карточки рубильника разошлись с закрытым реестром: "
        f"дерево {начертания}, реестр {sorted(KS_CARD_CONJUNCTIONS_131)}"
    )


def _ключи_контекста_карточки_131() -> frozenset[str]:
    """Ключи возвращаемого словаря `_kill_switch_context` — из дерева маршрута."""
    дерево = ast.parse(
        (_ROOT / "apps" / "web" / "routes" / "admin_security.py").read_text(encoding="utf-8")
    )
    функция = next(
        узел
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef) and узел.name == "_kill_switch_context"
    )
    возврат = next(узел for узел in reversed(функция.body) if isinstance(узел, ast.Return))
    assert isinstance(возврат.value, ast.Dict), "контекст карточки строится не словарным литералом"
    return frozenset(ключ.value for ключ in возврат.value.keys if isinstance(ключ, ast.Constant))


def _плейсхолдеры_карточки_131() -> frozenset[str]:
    """Имена `ks_*`, которые зовёт разметка, — из jinja-блоков шаблона раздела."""
    текст = (_TEMPLATES / "admin_security.html").read_text(encoding="utf-8")
    имена: set[str] = set()
    for блок in re.finditer(r"\{\{.*?\}\}|\{%.*?%\}", текст, flags=re.S):
        имена.update(re.findall(r"\bks_[a-z_]+\b", блок.group(0)))
    return frozenset(имена)


def test_ключи_контекста_карточки_совпадают_с_плейсхолдерами_шаблона_131() -> None:
    """Карточка: ключ контекста без плейсхолдера и плейсхолдер без ключа — расхождение.

    Ряд `C0001` матрицы веб-плоскости рубильника: из словаря контекста можно было снять
    ключ, который разметка не зовёт («мёртвый ключ» — страница читает состояние полями
    `ks_label`/`ks_class`), и проба оставалась зелёной. Мёртвый ключ снят этим срезом,
    а оба счётчика сведены равёнством: ключ обязано звать разметка, и каждый зовущийся
    `ks_*` плейсхолдер обязан приходить из контекста (приём `ADR-116`: карточка держится
    полями состояния, и `StrictUndefined` делает пропущенный ключ отказом страницы).
    """
    ключи = _ключи_контекста_карточки_131()
    плейсхолдеры = _плейсхолдеры_карточки_131()
    assert ключи == плейсхолдеры, (
        f"ключи контекста карточки разошлись с плейсхолдерами шаблона: только в контексте"
        f" {sorted(ключи - плейсхолдеры)}, только в шаблоне"
        f" {sorted(плейсхолдеры - ключи)}"
    )
    assert len(ключи) == MIN_KS_CARD_CONTEXT_KEYS_131, (
        f"ключей контекста карточки {len(ключи)} при замере {MIN_KS_CARD_CONTEXT_KEYS_131}:"
        " снятый или добавленный ключ обязан пройти через разметку и этот замер"
    )


# ─── набор наблюдения `ADR-133`: держатели веб-плоскости (`ADR-134`, приём `ADR-131`) ───

#: Оффлайн-половина веб-плоскости набора: перечень, внесение, снятие.
WEB_MARKET_OFFLINE_FILE_134: Final = _ROOT / "tests" / "integration" / "test_web_market.py"

#: Замер головы после закрытия рядов волны 1 текстовыми держателями этого среза
#: (литералы подписей, счёт вхождений `uid`, числовые посылки строгости перечней).
MIN_WEB_MARKET_PAGE_CHECKS_134: Final = 29
MIN_WEB_MARKET_PAGE_ASSERTS_134: Final = 191

#: Число проверок этого гейта с отметкой `_134` (помощники в счёт не идут).
MIN_WEB_MARKET_GATE_MARKS_134: Final = 8

#: Сравнений с числами полов набора в проверке держателей — ровно два, знаком `Eq`.
MIN_WEB_MARKET_FLOOR_COMPARISONS_134: Final = 2

#: Волна 3 (ряды `I20013`–`I20015`, `Q0030`, `Y0030`–`Y0035`): тела помеченных проверок
#: сжигались в `pass`, и ни число помеченных проверок, ни сумма сравнений этого не
#: замечали. Утверждения помеченных проверок и всего файла — замеренные числа; их
#: сверяют две взаимно сверяемые проверки ( holder-пара приёма `ADR-117`).
MIN_WEB_MARKET_HOLDER_ASSERTS_134: Final = 33
MIN_WEB_MARKET_GATE_ASSERTS_134: Final = 190

#: Число состояний карточки чтения набора: `read` / `empty` / `unread` (`TZ §9.3` п. 18).
MIN_WATCH_STATE_MEMBERS_134: Final = 3

#: Три законных имени состояний —Literалом, снятое имя красит реестр (ряд `L` волны 1):
WATCH_STATE_NAMES_134: Final = frozenset({"read", "empty", "unread"})

#: Подписи трёх состояний — закрытый текстовый эталон (ряды `M0023`/`M0024`/`M0025` волны 1:
#: пробы, читающие подписи именем состояния, оставались зелёными при порче значения).
WATCH_STATE_LABEL_TEXTS_134: Final = frozenset(
    {"набор прочитан", "набор пуст", "набор не прочитан"}
)

#: Классы css состояний набора — ровно эти четыре написания (ряды `L0004`–`L0007` волны 1:
#: перекладка имён в css остаётся зелёной до тех пор, пока имена не сведены с отображением):
WATCH_STATE_CLASS_TEXTS_134: Final = frozenset(
    {"watch-read", "watch-empty", "watch-unread", "watch-unknown"}
)

#: Число вхождений этих селекторов в css вне комментариев и число различных имён (ряды
#: `L0001`–`L0003`: снятое правило или снятый селектор красятся числом, комментарий — род).
WATCH_STATE_SELECTOR_OCCURRENCES_134: Final = 8
WATCH_STATE_SELECTOR_DISTINCT_134: Final = 4

#: Пять честных «нет» раздела (`ADR-133` п. 5): позиции — текстом, причины — токеном
#: оформляющего документа (ряд `T0003`/`T0004`: порча причины или строки позиции зелёна, пока
#: значение не названо литералом и токен документа не заперт закрытым перечнем).
MIN_NOT_IMPLEMENTED_ROWS_134: Final = 5
MARKET_HONEST_NO_LABELS_134: Final = frozenset(
    {
        "свечи наблюдаемых инструментов",
        "торговый статус инструмента",
        "расписание торгов",
        "спред инструмента",
        "лента отказов",
    }
)
MARKET_DOC_TOKENS_134: Final = frozenset({"ADR-054", "ADR-098", "ADR-100", "ADR-109", "OQ-7"})
MIN_MARKET_DOC_TOKENS_134: Final = 5

#: Два свидетеля держателей волны 3 (`I20013`–`I20015`, `Q0030`, `Y0030`–`Y0035`): тела
#: помеченных проверок сжигались в `pass`, а число помеченных проверок и сумма сравнений
#: этого не замечали. Состав держателей замкнут перечнем имён, утверждения помеченных
#: проверок и всего файла считаются двумя взаимно сверяемыми проверками; оглушение или
#: снятие любого из двух свидетелей красит второй (приём `ADR-117`/`ADR-128`).
MARKET_HOLDER_CHECK_NAMES_134: Final = (
    "test_оффлайн_половина_набора_держит_числа_проверок_и_утверждений_134",
    "test_число_держателей_набора_заперто_закрытым_реестром_134",
    "test_подписи_состояний_набора_заперты_литералами_134",
    "test_классы_состояний_набора_мерятся_двумя_счётами_134",
    "test_позиции_честных_нет_заперты_текстом_а_не_числом_134",
    "test_ключи_контекста_страницы_набора_сведены_с_разметкой_двумя_счётами_134",
    "test_таблица_границ_adr_134_читается_из_констант_гейта_134",
    "test_число_утверждений_гейта_и_помеченных_проверок_сверено_двумя_134",
)
MIN_MARKET_HOLDER_CHECKS_134: Final = 8

#: Ключи словаря `_market_context`, ключи, зовущиеся разметкой, и закрытый перечень мёртвых
#: (ряды `C0002`/`C0012` волны 1: из словаря можно было снять ключ, который разметка не
#: зовёт, и проба оставалась зелёной). Мёртвые ключи названы, а не сняты молча: значения
#: «сколько всего/сколько показано» страница печатает полями `rows` и строкой усечения, а
#: поле `state` — внутреннее имя до перекладки в `state_*`, его снятие меняло бы маршрут.
MARKET_CONTEXT_KEYS_134: Final = 22
MARKET_CONTEXT_CALLED_134: Final = 18
MARKET_DEAD_KEYS_134: Final = 4
MARKET_DEAD_CONTEXT_KEYS_134: Final = frozenset({"state", "total", "shown", "window"})

MARKET_FLOOR_NAMES_134: Final = (
    "MIN_WEB_MARKET_PAGE_CHECKS_134",
    "MIN_WEB_MARKET_PAGE_ASSERTS_134",
    "MIN_WEB_MARKET_GATE_MARKS_134",
    "MIN_WEB_MARKET_FLOOR_COMPARISONS_134",
    "MIN_WATCH_STATE_MEMBERS_134",
    "WATCH_STATE_SELECTOR_OCCURRENCES_134",
    "WATCH_STATE_SELECTOR_DISTINCT_134",
    "MIN_NOT_IMPLEMENTED_ROWS_134",
    "MIN_MARKET_DOC_TOKENS_134",
    "MIN_MARKET_HOLDER_CHECKS_134",
    "MIN_WEB_MARKET_HOLDER_ASSERTS_134",
    "MIN_WEB_MARKET_GATE_ASSERTS_134",
    "MARKET_CONTEXT_KEYS_134",
    "MARKET_CONTEXT_CALLED_134",
    "MARKET_DEAD_KEYS_134",
)


def _ключи_контекста_набора_134() -> frozenset[str]:
    """Ключи возвращаемого словаря `_market_context` — из дерева маршрута."""
    дерево = ast.parse(
        (_ROOT / "apps" / "web" / "routes" / "market.py").read_text(encoding="utf-8")
    )
    функция = next(
        узел
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef)
        and узел.name == "_market_context"
    )
    возврат = next(узел for узел in reversed(функция.body) if isinstance(узел, ast.Return))
    assert isinstance(возврат.value, ast.Dict), "контекст набора строится не словарным литералом"
    return frozenset(ключ.value for ключ in возврат.value.keys if isinstance(ключ, ast.Constant))


def _плейсхолдеры_набора_134() -> frozenset[str]:
    """Имена контекста, которые зовёт разметка, — из jinja-блоков шаблона раздела."""
    текст = (_TEMPLATES / "market.html").read_text(encoding="utf-8")
    имена: set[str] = set()
    for блок in re.finditer(r"\{\{.*?\}\}|\{%.*?%\}", текст, flags=re.S):
        имена.update(re.findall(r"\b[a-z][a-z_]+\b", блок.group(0)))
    return frozenset(имена)


def _утверждения_помеченных_проверок_134(дерево: ast.Module) -> dict[str, int]:
    """Число утверждений внутри каждой проверки с отметкой `_134` — свидетель рода `Y`.

    Волна 3: тело держателя сжигалось в `pass` зелёным, потому что никто не считал
    утверждения внутри помеченных проверок. Свидетель — второй держатель той же пары
    (`test_число_утверждений_гейта_и_помеченных_проверок_сверено_двумя_134`).
    """
    return {
        узел.name: sum(1 for узелок in ast.walk(узел) if isinstance(узелок, ast.Assert))
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef)
        and узел.name.startswith("test_")
        and узел.name.endswith("_134")
    }


def _утверждения_файла_гейта_134(дерево: ast.Module) -> int:
    """Число всех утверждений этого гейта — свидетель рода `N` (снятое утверждение)."""
    return sum(1 for узел in ast.walk(дерево) if isinstance(узел, ast.Assert))


def test_оффлайн_половина_набора_держит_числа_проверок_и_утверждений_134() -> None:
    """Числа проверок и утверждений оффлайн-половины набора — закрытые границы гейта.

    Остаток `ADR-133` п. 10 закрыт матрицей веб-плоскости набора; роды `A`/`N`/`Y`/`Q`
    (оглушённое высказывание и снятая проба) держатся равёнством двух счётцов файла
    (приём `ADR-131`, помощник тот же).
    """
    проверки, утверждения = _offline_half_counts_131(
        WEB_MARKET_OFFLINE_FILE_134.read_text(encoding="utf-8")
    )
    assert проверки == MIN_WEB_MARKET_PAGE_CHECKS_134, (
        f"в оффлайн-половине набора {проверки} проверок при замере"
        f" {MIN_WEB_MARKET_PAGE_CHECKS_134}: снятая проба исчезает молча"
    )
    assert утверждения == MIN_WEB_MARKET_PAGE_ASSERTS_134, (
        f"в оффлайн-половине набора {утверждения} утверждений при замере"
        f" {MIN_WEB_MARKET_PAGE_ASSERTS_134}: снятое или оглушённое высказывание"
        " меняет число — держатель рядов `N`/`Q`/`Y`/`A` матрицы"
    )


def test_число_держателей_набора_заперто_закрытым_реестром_134() -> None:
    """Отметок `_134` в гейте — ровно восемь, а состав держателей и утверждения — числа.

    Внешний свидетель для снятой проверки держателей (приём `ADR-131`) и для сожжённого
    тела держателя (волна 3: `I20013`–`I20015`, `Q0030`, `Y0030`–`Y0035`): эта проверка
    и `test_число_утверждений_гейта_и_помеченных_проверок_сверено_двумя_134` сверяют
    одни и те же числа друг о друге — снятие или оглушение любой из них красит вторую.
    """
    дерево = ast.parse(pathlib.Path(__file__).resolve().read_text(encoding="utf-8"))
    отметки = [
        узел.name
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef)
        and узел.name.startswith("test_")
        and узел.name.endswith("_134")
    ]
    assert len(отметки) == MIN_WEB_MARKET_GATE_MARKS_134, (
        f"проверок с отметкой `_134` в гейте {len(отметки)} при замере"
        f" {MIN_WEB_MARKET_GATE_MARKS_134}: снятая проверка держателей исчезает молча"
        f" — состав: {sorted(отметки)}"
    )
    пола = {"MIN_WEB_MARKET_PAGE_CHECKS_134", "MIN_WEB_MARKET_PAGE_ASSERTS_134"}
    присваивания = {
        цель.id
        for узел in дерево.body
        if isinstance(узел, ast.Assign | ast.AnnAssign)
        for цель in ([узел.target] if isinstance(узел, ast.AnnAssign) else узел.targets)
        if isinstance(цель, ast.Name)
        and цель.id.startswith("MIN_WEB_MARKET_PAGE_")
        and цель.id.endswith("_134")
    }
    assert пола == присваивания, (
        f"реестр держателей полов набора ({sorted(пола)}) разошёлся с присваиваниями"
        f" гейта ({sorted(присваивания)})"
    )
    сравнений = 0
    for узел in ast.walk(дерево):
        if not isinstance(узел, ast.Compare):
            continue
        участники = [узел.left, *узел.comparators]
        if not any(isinstance(уч, ast.Name) and уч.id in пола for уч in участники):
            continue
        сравнений += 1
        assert all(isinstance(знак, ast.Eq) for знак in узел.ops), (
            "сравнение чисел оффлайн-половины набора ослаблено с `==` на"
            f" {[type(знак).__name__ for знак in узел.ops]}: пол «ровно на замере»"
            " превращается в «не меньше»"
        )
    assert сравнений == MIN_WEB_MARKET_FLOOR_COMPARISONS_134, (
        f"сравнений с числами полов набора {сравнений} при замере"
        f" {MIN_WEB_MARKET_FLOOR_COMPARISONS_134}: оглушённый или снятый цикл сканка"
        " превращает страж равенства в `not []`"
    )
    свидетельства = _утверждения_помеченных_проверок_134(дерево)
    assert frozenset(свидетельства) == frozenset(MARKET_HOLDER_CHECK_NAMES_134), (
        "состав помеченных проверок-держателей разошёлся с закрытым перечнем:"
        f" {sorted(set(свидетельства) ^ set(MARKET_HOLDER_CHECK_NAMES_134))}"
    )
    assert sum(свидетельства.values()) == MIN_WEB_MARKET_HOLDER_ASSERTS_134, (
        f"утверждений в помеченных проверках {sum(свидетельства.values())} при замере"
        f" {MIN_WEB_MARKET_HOLDER_ASSERTS_134}: сожжённое в `pass` тело держателя"
        " красит эту проверку (вторая половина пары — чужой свидетель)"
    )
    assert _утверждения_файла_гейта_134(дерево) == MIN_WEB_MARKET_GATE_ASSERTS_134, (
        f"утверждений в этом гейте {_утверждения_файла_гейта_134(дерево)} при замере"
        f" {MIN_WEB_MARKET_GATE_ASSERTS_134}: снятое утверждение (род `N`) красит"
        " эту пару, а оглушённое (род `A`) названо родом в оформлении среза"
    )


def test_подписи_состояний_набора_заперты_литералами_134() -> None:
    """Состояния, подписи и классы `ADR-132`/`ADR-133` — закрытым текстовым эталоном.

    Волна 1 матрицы: пробы, читающие подписи именем состояния (`watch_state_label(
    WATCH_STATE_EMPTY) not in main`), оставались зелёными при порче значения подписи
    (ряды `M0023`–`M0025`), а перекладка имён в css — зелёной при сверке числом
    (ряды `L0004`–`L0007`). Здесь держатель — равенство значений дерева литеральному
    эталону гейта.
    """
    from apps.web import ui_labels

    assert (
        set(ui_labels.WATCH_STATES) == WATCH_STATE_NAMES_134
    ), f"имена состояний набора разошлись с эталоном: дерево {set(ui_labels.WATCH_STATES)}"
    assert len(ui_labels.WATCH_STATES) == MIN_WATCH_STATE_MEMBERS_134
    assert set(ui_labels.WATCH_STATE_LABELS.values()) == WATCH_STATE_LABEL_TEXTS_134, (
        f"подписи состояний разошлись с текстовым эталоном гейта"
        f": дерево {set(ui_labels.WATCH_STATE_LABELS.values())}"
    )
    assert (
        set(ui_labels.WATCH_STATE_CSS_CLASSES.values()) | {ui_labels.WATCH_STATE_CSS_UNKNOWN}
        == WATCH_STATE_CLASS_TEXTS_134
    ), (
        "классы css состояний разошлись с эталоном гейта: дерево"
        f" {set(ui_labels.WATCH_STATE_CSS_CLASSES.values()) | {ui_labels.WATCH_STATE_CSS_UNKNOWN}}"
    )


def test_классы_состояний_набора_мерятся_двумя_счётами_134() -> None:
    """Селекторы `watch-*` в css: число вхождений и состав — обоими счётами.

    Ряды `L0001`–`L0003` волны 1: снятое правило рамок или снятый селектор из общего
    правила оставляли пробы зелёными, пока css не мерился; комментарии не считаются
    (род `L0002` — комментарий, названная граница приёма, прецедент `ADR-131`).
    """
    текст = (_ROOT / "apps" / "web" / "static" / "tbot.css").read_text(encoding="utf-8")
    без_комментариев = re.sub(r"/\*.*?\*/", "", текст, flags=re.S)
    вхождения = re.findall(r"\.watch-[a-z]+", без_комментариев)
    assert len(вхождения) == WATCH_STATE_SELECTOR_OCCURRENCES_134, (
        f"селекторов `watch-*` вне комментариев {len(вхождения)} при замере"
        f" {WATCH_STATE_SELECTOR_OCCURRENCES_134}: снятое правило или снятый селектор"
        " красятся числом"
    )
    assert len(set(вхождения)) == WATCH_STATE_SELECTOR_DISTINCT_134, (
        f"различных селекторов `watch-*` {len(set(вхождения))} при замере"
        f" {WATCH_STATE_SELECTOR_DISTINCT_134}"
    )
    assert frozenset(вхождения) == frozenset(
        "." + c for c in WATCH_STATE_CLASS_TEXTS_134
    ), f"имена селекторов css разошлись с отображением слоёв: css {sorted(set(вхождения))}"


def test_позиции_честных_нет_заперты_текстом_а_не_числом_134() -> None:
    """Пять честных «нет» (`ADR-133` п. 5): позиции — литералом, причины — токеном документа.

    Ряд `T0003`/`T0004` волны 1: порча текста причины в носителе зелёна, пока проба
    сверяет причину токеном, а не числом; список позиций запер множеством подписей.
    """
    from apps.web.routes.market import NOT_IMPLEMENTED

    assert len(NOT_IMPLEMENTED) == MIN_NOT_IMPLEMENTED_ROWS_134, (
        f"строк честных «нет» {len(NOT_IMPLEMENTED)} при замере"
        f" {MIN_NOT_IMPLEMENTED_ROWS_134}: снятая или добавленная позиция красит здесь"
    )
    assert frozenset(строка[0] for строка in NOT_IMPLEMENTED) == MARKET_HONEST_NO_LABELS_134, (
        f"позиции честных «нет» разошлись с эталоном: дерево"
        f" {sorted(строка[0] for строка in NOT_IMPLEMENTED)}"
    )
    for строка in NOT_IMPLEMENTED:
        assert any(токен in строка[1] for токен in MARKET_DOC_TOKENS_134), (
            f"причина честного «нет» для {строка[0]!r} не называет токена оформляющего"
            " документа — основание позиции теряется (причина обязана ссылаться на ADR/OQ)"
        )
        assert not all(токен in строка[1] for токен in MARKET_DOC_TOKENS_134), (
            f"причина честного «нет» для {строка[0]!r} называет все токены закрытого"
            " реестра разом — позиция обязана называть своё основание, а не весь"
            " перечень (ряды `C0042`–`C0046`/`K0192` волны 2: снятие или замена токена"
            " в одной причине зелёна, пока состав реестра не заперт числом)"
        )
    assert len(MARKET_DOC_TOKENS_134) == MIN_MARKET_DOC_TOKENS_134, (
        f"токенов оформляющих документов в закрытом реестре {len(MARKET_DOC_TOKENS_134)}"
        f" при замере {MIN_MARKET_DOC_TOKENS_134}: снятый токен обнуляет основание"
        " всех пяти позиций разом"
    )


def test_ключи_контекста_страницы_набора_сведены_с_разметкой_двумя_счётами_134() -> None:
    """Ключ контекста без плейсхолдера — только из закрытого перечня мёртвых (ряд `C0002`).

    Ряды `C0002`/`C0012` волны 1: из словаря `_market_context` снимались ключи `state`
    и `total`, которые разметка не зовёт, и страница оставалась зелёной. Приём
    `ADR-131`: оба счётчика сведены равёнством с закрытым перечнем исключений; мёртвые
    ключи названы, состав перечня заперт (снятие элемента перечня красит расхождением,
    прецедент `ADR-117` `EMPTY_WATCH_NAMES_117`).
    """
    ключи = _ключи_контекста_набора_134()
    плейсхолдеры = _плейсхолдеры_набора_134()
    мёртвые = ключи - плейсхолдеры
    assert мёртвые == MARKET_DEAD_CONTEXT_KEYS_134, (
        f"мёртвые ключи контекста набора разошлись с закрытым перечнем: дерево"
        f" {sorted(мёртвые)}, реестр {sorted(MARKET_DEAD_CONTEXT_KEYS_134)}:"
        " новый мёртвый ключ — находка, снятие элемента реестра — ослабление держателя"
    )
    assert (
        len(мёртвые) == MARKET_DEAD_KEYS_134
    ), f"мёртвых ключей {len(мёртвые)} при замере {MARKET_DEAD_KEYS_134}"
    assert (
        len(ключи) == MARKET_CONTEXT_KEYS_134
    ), f"ключей контекста {len(ключи)} при замере {MARKET_CONTEXT_KEYS_134}"
    assert len(ключи & плейсхолдеры) == MARKET_CONTEXT_CALLED_134, (
        f"ключей, зовущихся разметкой, {len(ключи & плейсхолдеры)} при замере"
        f" {MARKET_CONTEXT_CALLED_134}: снятая клетка разметки или снятый ключ"
        " уводит это число (ряды `C0013`–`C0022` красны поведением)"
    )


def test_таблица_границ_adr_134_читается_из_констант_гейта_134() -> None:
    """Числа раздела границ `ADR-134` сходятся с константами гейта в обе стороны.

    Приём `ADR-094`/`ADR-118`: документ, опередивший код или отставший от него, красит
    CI; имена держателей перечислены закрытым кортежом, литералы чисел в теле запрещены.
    """
    adr = (
        _ROOT
        / "docs"
        / "adr"
        / "ADR-134-market-web-plane-substitution-matrix-and-honest-label-holders-gate.md"
    )
    assert adr.is_file(), f"оформление среза не найдено: {adr}"
    текст = adr.read_text(encoding="utf-8")
    числа = {
        имя: int(значение) for имя, значение in re.findall(r"`([A-Z0-9_]+_134)` \| (\d+) \|", текст)
    }
    лишние = sorted(set(числа) - set(MARKET_FLOOR_NAMES_134))
    for имя in MARKET_FLOOR_NAMES_134:
        assert имя in числа, f"имени {имя} нет в таблице границ ADR-134"
        assert числа[имя] == globals()[имя], f"{имя}: документ {числа[имя]}, гейт {globals()[имя]}"
    assert not лишние, f"в таблице границ есть имена вне закрытого перечня держателей: {лишние}"


def test_число_утверждений_гейта_и_помеченных_проверок_сверено_двумя_134() -> None:
    """Второй свидетель держателей: числа утверждений гейта и помеченных проверок.

    Волна 3 матрицы: тела проверок-держателей сжигались в `pass` (`Y0030`–`Y0035`),
    циклы сканков оставались зелёными (`I20013`–`I20015`), а снятие проверки держателя
    (`Q0030`) не замечал никто, кроме внешнего счётора. Эта проверка и вторая половина
    пары — `test_число_держателей_набора_заперто_закрытым_реестром_134` — сверяют одни
    и те же числа друг о друге: снятие или оглушение любой из них красит вторую.
    """
    дерево = ast.parse(pathlib.Path(__file__).resolve().read_text(encoding="utf-8"))
    свидетельства = _утверждения_помеченных_проверок_134(дерево)
    assert frozenset(свидетельства) == frozenset(MARKET_HOLDER_CHECK_NAMES_134), (
        "состав помеченных проверок-держателей разошёлся с закрытым перечнем:"
        f" {sorted(set(свидетельства) ^ set(MARKET_HOLDER_CHECK_NAMES_134))}"
    )
    assert sum(свидетельства.values()) == MIN_WEB_MARKET_HOLDER_ASSERTS_134, (
        f"утверждений в помеченных проверках {sum(свидетельства.values())} при замере"
        f" {MIN_WEB_MARKET_HOLDER_ASSERTS_134}: сожжённое в `pass` тело держателя"
        " снимает утверждения вместе с собой"
    )
    assert _утверждения_файла_гейта_134(дерево) == MIN_WEB_MARKET_GATE_ASSERTS_134, (
        f"утверждений в этом гейте {_утверждения_файла_гейта_134(дерево)} при замере"
        f" {MIN_WEB_MARKET_GATE_ASSERTS_134}: снятое утверждение (род `N`) красит"
        " эту пару свидетелей"
    )
    assert len(MARKET_HOLDER_CHECK_NAMES_134) == MIN_MARKET_HOLDER_CHECKS_134, (
        f"имён в закрытом перечне держателей {len(MARKET_HOLDER_CHECK_NAMES_134)}"
        f" при замере {MIN_MARKET_HOLDER_CHECKS_134}: имя выпало из перечня"
    )
