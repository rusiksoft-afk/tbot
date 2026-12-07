# syntax=docker/dockerfile:1.7
#
# Единый многоступенчатый образ для всех четырёх процессов: какой процесс запускать, задаётся
# build-аргументом APP (web | engine | tgbot | jobs). Так зависимости считаются один раз, а
# различия между процессами остаются в конфиге и команде запуска.
#
# Требования, закреплённые здесь:
#   * процесс работает от непривилегированного пользователя (uid 10001);
#   * python:3.12-slim, версия фиксируется в CI по digest (TZ §14.6);
#   * корневой сертификат НУЦ Минцифры устанавливается из deploy/ca (T-709): без него проверка
#     TLS брокера не проходит, и это должно быть видно как ошибка сборки/проверки, а не как
#     отключение проверки;
#   * образ пригоден для read_only rootfs: запись возможна только в /tmp (tmpfs в compose).

FROM python:3.12-slim AS builder
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /src
# build-essential нужен только для сборки колёс; в runtime-слой он не попадёт.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends build-essential \
    && rm -rf -- /var/lib/apt/lists/*
# `requirements.lock` — файл блокировки состава (`ADR-077`, решение заказчика 2026-12-07 ask
# `1f659ffe-0968-44bd-8193-b119a51c03b3`): он же ставится в job'ах CI, поэтому «состав прогона» и
# «состав образа» описываются одним набором чисел. Причина — замер §1.116: два прогона с
# одинаковыми диапазонами в `pyproject.toml` собрали разные наборы (зелёный `CI 47378856420` и
# красный `CI 47390719395` с `opentelemetry-api 1.46.0`), и краснота приехала без правки кода.
# `--universal`: в файле есть пины под обе платформы с маркерами, поэтому Linux-слой получает
# `uvloop`, а не получает `tzdata`/`colorama` — оффлайн-контракт держит закрытый реестр таких пинов.
COPY pyproject.toml requirements.lock ./
COPY apps ./apps
COPY packages ./packages
# `--no-deps` у обеих установок — обязательная форма, а не экономия: без неё `pip install .`
# разрешает диапазоны из `pyproject.toml` заново, и замок перестаёт быть составом (образ получил
# бы другую версию транзитивной зависимости, чем прогон CI). Порядок тот же: сначала замыкание,
# затем сам пакет.
# `pip check` в слое-строителе — проба полноты замыкания под эту платформу: если из файла
# блокировки выпал обязательный для Linux транзитивный пакет, сборка отказывает здесь, а не
# `ModuleNotFoundError` в контейнере на площадке.
# Плавающим остаётся только инструмент сборки: подъём `pip` здесь и `setuptools>=75` из
# `[build-system]` внутри изолированной сборки. Рантайм-дерево при этом заперто полностью:
# `setuptools`/`wheel` в venv не ставятся, потому что сборка пакета идёт в изолированном
# окружении и инструменты не попали бы в образ. Первый прогон шага сверки состава это и нашёл:
# `wheel` тянет `packaging`, и образ нёс 44 дистрибутива при 43 ожидаемых из замка.
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install --no-deps -r requirements.lock \
    && /opt/venv/bin/pip install --no-deps . \
    && /opt/venv/bin/python -m pip check

FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/rusiksoft-afk/tbot" \
      org.opencontainers.image.title="tbot" \
      org.opencontainers.image.licenses="Proprietary"

RUN groupadd --gid 10001 tbot \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin tbot

# Корневой сертификат НУЦ: имя и расположение задаёт scripts/ca_policy.py (CA_IMAGE_FILE).
# Debian `update-ca-certificates` читает только файлы `*.crt` в верхнем уровне
# `/usr/local/share/ca-certificates`: вариант «`ru-trusted-root-ca.pem` в подкаталоге `tbot/`»
# собирался зелёным, а в связку корень не попадал (проверено в CI job `compose-smoke`).
# Подкаталог не случаен: в верхнем уровне имя файла уникально, но расширение — обязательное `.crt`.
COPY deploy/ca/ru-trusted-root-ca.pem /usr/local/share/ca-certificates/ru-trusted-root-ca.crt
RUN update-ca-certificates

COPY --from=builder /opt/venv /opt/venv
WORKDIR /srv/tbot
COPY migrations ./migrations
COPY alembic.ini ./
COPY configs ./configs
COPY apps ./apps
COPY packages ./packages

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=UTC

ARG APP=web
ENV TBOT_APP=${APP}

# Штамп сборки (`T-720`, `ADR-042`, `TZ` §12.2): git SHA и UTC-время сборки, которых процесс
# изнутри не знает. Имена объявляет `packages/common/build_stamp.py` (`BUILD_COMMIT_ENV`,
# `BUILD_TIME_ENV`) — это одно значение для докерфайла, сборки `image.yml`, dev-дополнения
# compose и чтения кода; расхождение имени даёт зелёную сборку с `unknown` в ряду
# `tbot_build_info`, и сверяет имена контракт `tests/contract/test_build_stamp_contract.py`.
# Значения подаёт сборка: хэш коммита прогона и `date -u`.
# Значение по умолчанию — то же слово, что показывает процесс без штампа: ручная сборка и
# локальный стенд обязаны оставаться нештампованными, а не получать дату файла вместо замера.
# Значимых секретов здесь нет и быть не может: commit и время сборки — публичные факты сборки
# (репозиторий открыт, `ADR-019`), а токены в build-аргументы и `ENV` писать запрещено.
# `ENV`, а не только `ARG`: без него значение живёт только во время сборки и до процесса не
# доходит — ровно та причина, по которой ряд на площадке отвечал `unknown`.
ARG TBOT_BUILD_COMMIT=unknown
ARG TBOT_BUILD_TIME=unknown
ENV TBOT_BUILD_COMMIT=${TBOT_BUILD_COMMIT} \
    TBOT_BUILD_TIME=${TBOT_BUILD_TIME}

USER 10001:10001

# shell-форма нужна только для подстановки TBOT_APP; сам процесс запускается через exec,
# чтобы сигналы (SIGTERM) приходили напрямую ему, а не оболочке.
CMD ["sh", "-c", "exec python -m apps.${TBOT_APP}.main"]
