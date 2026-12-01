"""Срок действия конца TLS-цепочки: разбор, ярусы и граница порога (`ADR-036`, `T-716`).

Модуль `scripts/ca_policy.py` — единственное место, где число из строки алертов `TZ` §12.4
(«срок до истечения сертификата TLS-периметра < 14 суток») превращается в вердикт. Здесь нет
сети и нет живой площадки: срабатывание проверяется на подставной дате, а не ожиданием реального
истечения листа (постановка `T-716` требует ровно этого).

Что именно ломается без этих проверок:

* порог, прочитанный «до ближайших суток», на остатке 13 суток 20 часов даёт зелёный ответ;
* неразобранная строка срока, принятая за «ноль суток», выглядит как истёкший сертификат —
  и оператор идёт перевыпускать лист, которого на самом деле не видел;
* «срока нет» и «срок истёк», смешанные в один ярус, теряют разные действия оператора;
* второй экземпляр порога (в гейте, в пробе, в workflow) расходится с первым молча — ровно тот
  урок, который `ADR-033` разобрал на дублях границ машины.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from tests.paths import ROOT, load_script

ca_policy = load_script("ca_policy")

# Опорная дата разбора: формат SSL/ASN.1 («Feb 18 15:36:29 2027 GMT») трактует его как UTC.
NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)


def _ssl_time(moment: datetime) -> str:
    """Строка срока в том виде, в котором её отдаёт `getpeercert()`."""
    return moment.astimezone(UTC).strftime("%b %d %H:%M:%S %Y GMT")


def _at(days: float) -> str:
    return _ssl_time(NOW + timedelta(days=days))


def test_разбор_даёт_момент_в_UTC_и_ничего_на_пустой_строке() -> None:
    """`None` — это «строки нет», а не «срок в начале эпохи».

    Пустая строка, ушедшая в `datetime(1970…)`, превратила бы «мы не увидели срок» в «срок
    истёк 56 лет назад»: вердикт тот же отказ, но причина в выводе — ложная.
    """
    moment = ca_policy.parse_not_after("Feb 18 15:36:29 2027 GMT")
    assert moment is not None
    assert (moment.year, moment.month, moment.day) == (2027, 2, 18)
    assert moment.tzinfo is UTC
    assert ca_policy.parse_not_after("") is None
    assert ca_policy.parse_not_after(None) is None
    assert ca_policy.parse_not_after("   ") is None
    assert ca_policy.parse_not_after("не дата") is None


def test_остаток_считается_полными_сутками_вниз_и_бывает_отрицательным() -> None:
    """Вниз, а не «до ближайшего»: 13.9 суток — ещё не 14.

    Отрицательный остаток законен: это единственный числовой признак просроченного листа, и
    спрятать его за нулём — значит потерять разницу между «истёк вчера» и «истёк полгода назад».
    """
    assert ca_policy.days_left_until(NOW + timedelta(days=14), NOW) == 14
    assert ca_policy.days_left_until(NOW + timedelta(days=13, hours=23), NOW) == 13
    assert ca_policy.days_left_until(NOW - timedelta(seconds=1), NOW) == -1
    assert ca_policy.days_left_until(NOW - timedelta(days=200), NOW) == -200


def test_граница_порога_срабатывает_на_остатке_меньше_а_не_на_остатке_равном() -> None:
    """Строка ТЗ — «< 14 суток»: ровно 14 суток ещё проходят, 13.9 — уже нет.

    Проверка держит оба края: сдвиг сравнения на `<=` молча снял бы сутки алерта, а сдвиг на
    `< min_days - 1` отодвинул бы сигнал ближе к отказу периметра.
    """
    exact = ca_policy.evaluate_expiry(_at(ca_policy.MIN_LEAF_DAYS_LEFT), now=NOW)
    under = ca_policy.evaluate_expiry(_at(ca_policy.MIN_LEAF_DAYS_LEFT - 1), now=NOW)
    edge = ca_policy.evaluate_expiry(_at(ca_policy.MIN_LEAF_DAYS_LEFT - 0.1), now=NOW)
    assert exact.verdict == ca_policy.EXPIRY_OK
    assert exact.days_left == ca_policy.MIN_LEAF_DAYS_LEFT
    assert under.verdict == ca_policy.EXPIRY_SOON
    assert (
        edge.verdict == ca_policy.EXPIRY_SOON
    ), "остаток 13.9 суток принят зелёным: округление вверх съедает сутки порога"


def test_истёкший_лист_это_отдельный_ярус_а_не_замечание() -> None:
    """`EXPIRY_EXPIRED` обязан отличаться от `EXPIRY_SOON`: у них разные действия оператора.

    Первый — HTTPS периметра не работает (повторный выпуск упирается в лимит Let's Encrypt),
    второй — лист ещё обслуживает, но перевод не произошёл. Смешав их, вывод перестал бы
    различать «авария» и «график сломался».
    """
    expired = ca_policy.evaluate_expiry(_at(-1), now=NOW)
    assert expired.verdict == ca_policy.EXPIRY_EXPIRED
    assert expired.ok is False
    assert expired.days_left is not None
    assert expired.days_left < 0

    soon = ca_policy.evaluate_expiry(_at(2), now=NOW)
    assert soon.verdict == ca_policy.EXPIRY_SOON
    assert soon.ok is False

    healthy = ca_policy.evaluate_expiry(_at(79), now=NOW)
    assert healthy.verdict == ca_policy.EXPIRY_OK
    assert healthy.ok is True


def test_срок_истёк_ровно_в_момент_измерения_не_считается_живым() -> None:
    """Граница «истёк/жив» берётся как `<=`, иначе мёртвый лист сутки проходит живым.

    В `notAfter` момент окончания включён, но ровно в него лист уже нельзя использовать для
    нового рукопожатия: «осталось 0 суток» обязан попадать в ярус отказа, а не в `EXPIRY_SOON`.
    """
    dead = ca_policy.evaluate_expiry(_ssl_time(NOW), now=NOW)
    assert dead.verdict == ca_policy.EXPIRY_EXPIRED
    assert dead.days_left == 0


def test_пустая_и_неразобранная_строка_дают_EXPIRY_UNKNOWN_а_не_ноль_суток() -> None:
    """Отсутствие замера — отдельный ярус: зелёным он быть не может, но и истёкшим не является.

       Та же логика, что у `ARCHIVE_PARTIAL` в `ADR-034`: «мы не измерили» не имеет права выглядеть
       готовностью. Неразбираемая строка попадает сюда же: её причиной может быть и чужой TLS-стек,
       и обрыв рукопожатия, и лечение «ноль суток» отправило бы оператора перевыпускать лист,
    которого нет.
    """
    for raw in (None, "", "   ", "не дата", "Aug 24 11:38:26 202"):
        expiry = ca_policy.evaluate_expiry(raw, now=NOW)
        assert expiry.verdict == ca_policy.EXPIRY_UNKNOWN, raw
        assert expiry.ok is False
        assert expiry.days_left is None
        assert expiry.not_after is None
        assert ca_policy.EXPIRY_UNKNOWN in expiry.verdict_line()


def test_ярусы_замкнуты_четырьмя_именами_и_порог_один() -> None:
    """Реестр ярусов закрыт, порог объявлен в политике ровно один раз.

    Пятый ярус появился бы как «ещё один случай» — и тогда потребители (гейт, проба, workflow)
    стали бы обрабатывать его по-разному: у каждого уже есть разбор четырёх.
    """
    assert ca_policy.EXPIRY_VERDICTS == (
        ca_policy.EXPIRY_OK,
        ca_policy.EXPIRY_SOON,
        ca_policy.EXPIRY_EXPIRED,
        ca_policy.EXPIRY_UNKNOWN,
    )
    assert len(set(ca_policy.EXPIRY_VERDICTS)) == 4
    assert ca_policy.MIN_LEAF_DAYS_LEFT == 14, (
        "число порога перенесено: строка алертов `TZ` §12.4 обязана быть исправлена вместе "
        "(контрактный тест режет расхождение)"
    )
    policy = (ROOT / "scripts" / "ca_policy.py").read_text(encoding="utf-8")
    assert policy.count("MIN_LEAF_DAYS_LEFT = ") == 1, "второй экземпляр порога в политике"


def test_собственный_порог_запуска_не_меняет_чтение_срока_но_меняет_ярус() -> None:
    """Ручной прогон вправе спросить другую границу — и ярус обязан считаться против неё.

    Иначе вывод показал бы `EXPIRY_OK`, а прогон покраснел бы: два ответа на один вопрос,
    расхождение которых видно только в красном CI.
    """
    raw = _at(20)
    assert ca_policy.evaluate_expiry(raw, now=NOW).verdict == ca_policy.EXPIRY_OK
    assert ca_policy.evaluate_expiry(raw, now=NOW, min_days=30).verdict == ca_policy.EXPIRY_SOON


def test_вывод_называет_ярус_дату_и_остаток_против_порога() -> None:
    """Строка вывода разбирается по строкам (`ADR-035`): без машинного токена строка мёртвая.

    «Срок в норме» без токена и без числа неотличим от «мы не смотрели на срок» — и в JSON, и в
    тексте прогона.
    """
    line = ca_policy.evaluate_expiry(_at(2), now=NOW).verdict_line()
    assert ca_policy.EXPIRY_SOON in line
    assert "осталось 2 дн." in line
    assert f"порог {ca_policy.MIN_LEAF_DAYS_LEFT} дн." in line
    assert "2026-" in line, "дата окончания не названа: оператор сверяет лист с календарем руками"

    unknown = ca_policy.evaluate_expiry("мусор", now=NOW).verdict_line()
    assert ca_policy.EXPIRY_UNKNOWN in unknown
    assert "не разобран" in unknown
    assert "None" not in unknown, "в вывод утекло пустое значение вместо отказа"


@pytest.mark.parametrize(
    ("days", "expected"),
    [
        (400, ca_policy.EXPIRY_OK),
        (14, ca_policy.EXPIRY_OK),
        (13, ca_policy.EXPIRY_SOON),
        (0.5, ca_policy.EXPIRY_SOON),
        (-1, ca_policy.EXPIRY_EXPIRED),
    ],
)
def test_шкала_порога_на_подставной_дате(days: float, expected: str) -> None:
    """Вся граница целиком, а не одна точка: правку сравнения видно по таблице, а не по надежде.

    Дата подставная (`now=NOW`), живой площадки эти проверки не касаются — так договорились в
    срезе (`ADR-036`: измерение живой ВМ в этот срез не входит).
    """
    assert ca_policy.evaluate_expiry(_at(days), now=NOW).verdict == expected
