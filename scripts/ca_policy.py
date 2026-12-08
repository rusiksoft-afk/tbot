#!/usr/bin/env python3
"""Политика доверия к TLS: какой корень НУЦ допустим, где он лежит и как мерится срок конца цепочки.

Модуль намеренно на чистой стандартной библиотеке и без разбора X.509 (ни `cryptography`, ни
ASN.1-парсера здесь нет): его исполняют `scripts/deploy_check.py` (проверка площадки),
`scripts/tls_trust_probe.py` (приёмочная проба), `scripts/deploy_policy.py` (общие политики двух
входов гейта) и CI-job «доверие TLS брокера», где зависимостей приложения нет. Так отпечаток живёт
в одном месте: продублировать его в workflow или Dockerfile — значит однажды проверить не тот
сертификат.

Что закреплено и почему:

* отпечаток (SHA-256 DER) вместо имени. Сертификат с тем же CN, но другим ключом — это и есть
  подмена; по имени её не отличить (docs/research/03 §3.3).
* значение получено по двум независимым AIA-выдачам одного корня
  (`nuc-cdp.digital.gov.ru` и `nuc-cdp.voskhod.ru`) — файлы совпали байт в байт.
* срок действия корня проверяет `deploy_check.check_ca_bundle`: он работает там, где есть
  зависимости приложения (площадка, контейнер, dev-машина), а здесь остаётся только то, для
  чего разбор не нужен: наличие файла и его идентичность закреплённому якорю.
* порог срока конца цепочки (`MIN_LEAF_DAYS_LEFT`), ярусы срока (`Expiry`, `evaluate_expiry`) и
  разбор строки `getpeercert()` — тоже здесь, а не у каждого потребителя своя копия. Это то же
  число, что в таблице алертов `TZ` §12.4: два экземпляра порога расходились бы молча — ровно тот
  урок, из-за которого границы машины уже однажды оказались в двух файлах (`ADR-033`).

Порядок действий при смене удостоверяющего центра — docs/runbook/nucc-ca.md §5.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import re
import ssl
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Артефакт в репозитории и его место в образе/на хосте. Расширение `.crt` и верхний уровень
# каталога — требование Debian: `update-ca-certificates` читает только `*.crt` из
# `/usr/local/share/ca-certificates`, файл `*.pem` или файл в подкаталоге он не замечает
# (проверено в CI: сборка оставалась зелёной, а связки — без корня).
CA_FILE = ROOT / "deploy" / "ca" / "ru-trusted-root-ca.pem"
CA_IMAGE_DIR = "/usr/local/share/ca-certificates"
CA_IMAGE_FILE = f"{CA_IMAGE_DIR}/ru-trusted-root-ca.crt"
CA_SYSTEM_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"

# Якорь доверия: SHA-256 DER-тела корня НУЦ «Russian Trusted Root CA»
# (subject CN=Russian Trusted Root CA, O=The Ministry of Digital Development and
#  Communications, C=RU; срок 2022-03-01…2032-02-27).
EXPECTED_CA_FINGERPRINT = "d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31"

# Границы срока действия: корень меняют заранее (выдача нового — месяцы), сертификат брокера — тем более.
MIN_ROOT_DAYS_LEFT = 90
# `MIN_LEAF_DAYS_LEFT` — то же число, что в таблице алертов `TZ` §12.4 («срок до истечения
# сертификата TLS-периметра < 14 суток», строка добавлена решением заказчика 2026-11-20). Порог
# живёт здесь, а не в гейте, не в пробе и не в workflow: заведти его вторым экземпляром — значит
# однажды получить алерт по одному числу и молчание проверки по другому (тот же урок, что с
# дублями `FLOOR_*`, разобранный в `ADR-033`). Let's Encrypt перевыпускает лист за 30 суток до
# конца срока, поэтому остаток меньше 14 суток означает не «скоро истечёт», а «перевыпуск
# сломался» (`ADR-036`).
MIN_LEAF_DAYS_LEFT = 14

# Границы ограниченного повтора живой TLS-пробы к брокеру в шаге `compose-smoke` (`ADR-081`).
# Числа закреплены здесь и только здесь: шаг живой сети умеет краснеть на отказе resolver-пути
# исполнителя (замер — `docs/HANDOFF.md §1.148`: четыре отказа подряд на двух головах при том,
# что зону публикуют авторитетные серверы имён), а повтор обязан быть конечным, названным и
# вычитываемым исполняемым шагом, а не написанным в workflow второй копией (тот же приём, что
# `MIN_LEAF_DAYS_LEFT` выше и `LIVENESS_MAX_AGE_HOURS` в `ADR-052`).
TLS_PROBE_ATTEMPTS = 3
TLS_PROBE_PAUSE_SECONDS = 5

# Ярусы срока конца цепочки (`ADR-036`). Замкнуты четырьмя именами: пятого нет. «Срок не
# разобран» и «срок истёк» — разные ответы, и смешивать их нельзя: тот же смысл, что у
# `ARCHIVE_PARTIAL` в `ADR-034`, где отсутствие замера не имеет права выглядеть зелёным.
EXPIRY_OK = "EXPIRY_OK"
EXPIRY_SOON = "EXPIRY_SOON"
EXPIRY_EXPIRED = "EXPIRY_EXPIRED"
EXPIRY_UNKNOWN = "EXPIRY_UNKNOWN"
EXPIRY_VERDICTS: tuple[str, ...] = (EXPIRY_OK, EXPIRY_SOON, EXPIRY_EXPIRED, EXPIRY_UNKNOWN)

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
    re.DOTALL,
)


class CaPolicyError(Exception):
    """Связка или файл корня не разбираются: молча считать их «без корня» нельзя."""


def normalize_fingerprint(fingerprint: str) -> str:
    """Отпечаток к каноническому виду: без префикса схемы, пробелов и двоеточий, в нижнем регистре."""
    return fingerprint.lower().strip().removeprefix("sha256:").replace(":", "").replace(" ", "")


def pem_ders(bundle: Path) -> list[bytes]:
    """DER-тела всех PEM-сертификатов связки. Битый base64 — ошибка, а не пустой список.

    Пропустить битый блок молча означало бы «корня нет там, где он есть»: так повреждённая
    связка выглядит как неподготовленная площадка, и приёмка принимает неверный вывод.
    """
    blocks: list[bytes] = []
    for block in PEM_BLOCK_RE.findall(bundle.read_bytes().decode("utf-8", errors="replace")):
        try:
            blocks.append(base64.b64decode("".join(block.split()), validate=True))
        except (binascii.Error, ValueError) as exc:
            raise CaPolicyError(
                f"в {bundle} не декодируется base64-блок сертификата: {exc}"
            ) from exc
    return blocks


def fingerprints(bundle: Path) -> list[str]:
    """SHA-256 отпечатки сертификатов PEM-связки (DER — как `openssl x509 -outform DER`)."""
    return [hashlib.sha256(der).hexdigest() for der in pem_ders(bundle)]


def contains_fingerprint(bundle: Path, fingerprint: str) -> bool:
    return normalize_fingerprint(fingerprint) in set(fingerprints(bundle))


def file_fingerprint(path: Path) -> str:
    """SHA-256 DER первого сертификата PEM-файла (для PEM-файла из одного сертификата — это и есть его отпечаток)."""
    ders = pem_ders(path)
    if not ders:
        raise CaPolicyError(f"{path} не разбирается как PEM-сертификат: нет блока CERTIFICATE")
    return hashlib.sha256(ders[0]).hexdigest()


@dataclass(frozen=True)
class Expiry:
    """Срок действия конца цепочки: ярус, остаток в сутках, сам момент и исходная строка.

    `raw` печатается как есть: это ровно то, что отдал TLS-клиент. Строка, пересобранная из
    разобранного значения, отличалась бы от того, что видит вторая сторона рукопожатия, и разбор
    «почему проба и приёмка назвали разные даты» начинался бы с подозрения в коде, а не в данных.
    """

    verdict: str
    days_left: int | None
    not_after: datetime | None
    min_days: int
    raw: str = ""

    @property
    def ok(self) -> bool:
        """Прошедшим считается только `EXPIRY_OK`: «почти истёк» и «срок не разобран» — не готовность."""
        return self.verdict == EXPIRY_OK

    def verdict_line(self) -> str:
        """Строка вывода: машинный ярус, дата и остаток против порога.

        Машинный токен обязателен: вывод гейта разбирается по строкам (`ADR-035`), и «срок в норме»
        без токена неотличим от «срока не видели».
        """
        if self.not_after is None or self.days_left is None:
            # Ветка покрывает и `EXPIRY_UNKNOWN`: именно у него оба значения пустые. Проверка
            # строится по «значения есть», а не по имени яруса: иначе будущий ярус без даты
            # молча ушёл бы в печать «осталось N дн.» с `None` внутри.
            return (
                f"{EXPIRY_UNKNOWN}: срок действия не разобран (получено {self.raw!r}) — "
                f"порог {self.min_days} суток не измерялся"
            )
        return (
            f"{self.verdict}: срок до {self.not_after:%Y-%m-%d %H:%M} UTC "
            f"(осталось {self.days_left} дн., порог {self.min_days} дн.)"
        )


def parse_not_after(raw: str | None) -> datetime | None:
    """Срок действия из `getpeercert()` — моментом в UTC, или `None`, если строки нет.

    Разбор один на всех потребителей (`deploy_check.py`, `tls_trust_probe.py`, гейт площадки):
    свой `strptime` в каждом месте отличался бы часовой зоной и отношением к пустой строке, а
    расхождение выглядело бы как «проба видит остаток, а гейт — нет». Формат — SSL/ASN.1
    («Feb 18 15:36:29 2027 GMT»), и `ssl.cert_time_to_seconds` трактует его как UTC.

    Неразбираемая строка даёт `None`, а не «ноль суток» и не исключение: вызывающий обязан уметь
    сказать «срок не разобран» отдельным вердиктом (`EXPIRY_UNKNOWN`).
    """
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(text), UTC)
    except ValueError:
        return None


def days_left_until(moment: datetime, now: datetime) -> int:
    """Остаток до момента — целыми сутками вниз.

    Вниз, а не «до ближайшего»: 13.9 суток — это ещё не 14, и порог `TZ` §12.4 на таком остатке
    обязан сработать. Отрицательное значение законно: оно означает просроченный сертификат, и
    прятать его за нулём значило бы потерять единственный признак уже мёртвого периметра.
    """
    return int((moment - now).total_seconds() // 86_400)


def evaluate_expiry(
    not_after_raw: str | None,
    *,
    now: datetime | None = None,
    min_days: int = MIN_LEAF_DAYS_LEFT,
) -> Expiry:
    """Ярус срока конца цепочки: один порог, один разбор строки, четыре вердикта.

    Порог отсчитывается от остатка, а не от длины самого срока: «осталось меньше `min_days` суток».
    Разбор не знает, чей это сертификат (лист брокера, корень НУЦ, лист периметра), — поэтому и у
    `ADR-007`, и у `ADR-036` вердикт даёт одна функция, а не два похожих цикла.

    `EXPIRY_UNKNOWN` возвращается и на пустой строке, и на неразбираемой: «мы не увидели срок» не
    имеет права ни пройти как готовность, ни покрасьться как истечение — у него свой уровень отказа
    там, где решение принимает гейт.
    """
    moment = parse_not_after(not_after_raw)
    raw = (not_after_raw or "").strip()
    if moment is None:
        return Expiry(EXPIRY_UNKNOWN, None, None, min_days, raw)
    current = now or datetime.now(UTC)
    remaining = days_left_until(moment, current)
    if moment <= current:
        verdict = EXPIRY_EXPIRED
    elif remaining < min_days:
        verdict = EXPIRY_SOON
    else:
        verdict = EXPIRY_OK
    return Expiry(verdict, remaining, moment, min_days, raw)


def check_root(path: Path = CA_FILE) -> list[str]:
    """Нарушения политики для файла корня; пустой список — файл подходит под якорь.

    Проверка локальная и сетью не пользуется: она отвечает за то, что в образ
    (`deploy/Dockerfile` копирует `deploy/ca/` в `CA_IMAGE_DIR`) и на хост попадает ровно тот
    корень, чей отпечаток закреплён выше.
    """
    if not path.is_file():
        return [f"{path} отсутствует — порядок получения корня: docs/runbook/nucc-ca.md"]
    ders = pem_ders(path)
    if not ders:
        return [f"{path} не разбирается как PEM-сертификат: нет блока CERTIFICATE"]
    if len(ders) > 1:
        return [f"{path}: найдено {len(ders)} сертификатов, а нужен один корень"]
    fingerprint = hashlib.sha256(ders[0]).hexdigest()
    if fingerprint != normalize_fingerprint(EXPECTED_CA_FINGERPRINT):
        return [
            f"{path}: отпечаток {fingerprint} не совпадает с закреплённым "
            f"{EXPECTED_CA_FINGERPRINT} — в репозитории чужой корень "
            "(подмена или устаревший файл); запуск блокируется"
        ]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="сверить корень НУЦ с закреплённой политикой (отпечаток и наличие в связке)"
    )
    parser.add_argument(
        "--file", type=Path, default=CA_FILE, help="PEM корня (по умолчанию — артефакт репозитория)"
    )
    parser.add_argument(
        "--verify-bundle",
        type=Path,
        help="дополнительно проверить, что этот корень входит в PEM-связку "
        "(например, /etc/ssl/certs/ca-certificates.crt)",
    )
    parser.add_argument(
        "--print-fingerprint",
        action="store_true",
        help="напечатать только отпечаток закреплённого корня (для передачи в другие шаги CI)",
    )
    parser.add_argument(
        "--print-probe-retry-bounds",
        action="store_true",
        help="напечатать границы ограниченного повтора живой TLS-пробы: число попыток и паузу "
        "в секундах (для шага живого TLS CI; второго места, где эти числа закреплены, нет)",
    )
    arguments = parser.parse_args(argv)

    if arguments.print_probe_retry_bounds:
        print(f"{TLS_PROBE_ATTEMPTS} {TLS_PROBE_PAUSE_SECONDS}")
        return 0

    if arguments.print_fingerprint:
        problems = check_root(arguments.file)
        if problems:
            print("; ".join(problems), file=sys.stderr)
            return 1
        print(file_fingerprint(arguments.file))
        return 0

    problems = check_root(arguments.file)
    if not problems:
        fingerprint = file_fingerprint(arguments.file)
        print(
            f"{arguments.file}: отпечаток {fingerprint}, "
            f"sha256 файла {hashlib.sha256(arguments.file.read_bytes()).hexdigest()}"
        )
        if arguments.verify_bundle is not None:
            if contains_fingerprint(arguments.verify_bundle, fingerprint):
                print(f"OK: корень с этим отпечатком входит в {arguments.verify_bundle}")
            else:
                problems.append(f"корня с отпечатком {fingerprint} нет в {arguments.verify_bundle}")
    if problems:
        print("; ".join(problems))
        return 1
    print("OK: корень НУЦ соответствует закреплённой политике")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
