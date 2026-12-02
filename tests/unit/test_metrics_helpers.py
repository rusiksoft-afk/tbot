"""TZ §12.2: базовый набор метрик и `tbot_build_info`."""

from __future__ import annotations

import time as _time

from packages.common import metrics


def test_метаданные_сборки_появляются_в_выгрузке() -> None:
    metrics.set_build_info(
        version="0.0.0",
        revision="abcdef1",
        build_time="2026-11-19T12:00:00Z",
        contour="paper",
    )
    body = metrics.render().decode("utf-8")
    assert "tbot_build_info{" in body
    assert 'revision="abcdef1"' in body
    assert 'version="0.0.0"' in body
    # Метки строки `TZ` §12.2 (`T-701` срез `R2`): `commit` несёт тот же SHA, что `revision`,
    # `contour` назван процессом. Без этой пробы метки могли бы разъехаться с ТЗ незаметно.
    assert 'commit="abcdef1"' in body
    assert 'contour="paper"' in body


def test_состояние_канала_telegram_разделяется_по_путям() -> None:
    metrics.TG_ENDPOINT_UP.labels(path="direct").set(0)
    metrics.TG_ENDPOINT_UP.labels(path="tunnel").set(1)
    body = metrics.render().decode("utf-8")
    assert 'tg_endpoint_up{path="direct"} 0' in body
    assert 'tg_endpoint_up{path="tunnel"} 1' in body


def test_замер_адреса_выхода_попадает_в_выгрузку() -> None:
    metrics.record_egress_exit("104.28.225.223")
    body = metrics.render().decode("utf-8")
    assert "tg_egress_exit_info" in body
    assert 'ip="104.28.225.223"' in body


def test_тип_контента_текстовый_формат_prometheus() -> None:
    assert "text/plain" in metrics.content_type()


def test_метрика_возраста_доставки_не_подменяется_проверкой_транспорта() -> None:
    """Разделение смыслов M0: доставка сообщений появится в M3, а не «заранее».

    Метрика возраста доставки объявлена (на неё ориентируются алерты), но значения до M3 не
    имеет: Gauge в prometheus_client стартует с нуля, поэтому проверка не «сэмпла нет», а
    «значение осталось нулевым, хотя успешная проверка транспорта уже была». Успех проверки
    пишется в отдельную метрику, чтобы «проверка прошла» и «сообщение доставлено» не смешивались.
    """
    metrics.TG_PROBE_LAST_SUCCESS_TS.labels(path="tunnel").set(1_750_000_000.0)
    body = metrics.render().decode("utf-8")
    assert "# TYPE tg_last_delivery_age_s gauge" in body
    samples = [line for line in body.splitlines() if line.startswith("tg_last_delivery_age_s")]
    assert samples == ["tg_last_delivery_age_s 0.0"], "значение доставки до M3 выставить нельзя"
    assert 'tg_probe_last_success_timestamp_seconds{path="tunnel"}' in body


def _stamp_of(body: str, job: str) -> float:
    """Значение `tbot_job_last_success_timestamp` задачи (Prometheus печатает экспоненту)."""
    prefix = f'tbot_job_last_success_timestamp{{job="{job}"}} '
    values = [float(line[len(prefix) :]) for line in body.splitlines() if line.startswith(prefix)]
    assert len(values) == 1, f"для {job!r} ожидаем ровно один момент успеха: {values}"
    return values[0]


def _body() -> str:
    return metrics.render().decode("utf-8")


def test_попытка_задачи_считается_а_провал_не_сдвигает_последний_успех() -> None:
    """Пара рядов §12.2 отвечает на разные вопросы (`ADR-039` п. 3).

    Счётчик попыток различает «задача падала» и «задача не запускалась вовсе», а момент успеха —
    единственное основание правила §12.4 «просрочка > 26 ч → `SYSTEM`». Если бы провал сдвигал
    момент успеха, падающая задача выглядела бы свежей и алерт молчал бы вечно.
    """
    metrics.record_job_attempt(job="probe-both", ok=True, moment_s=1_764_000_000.0)
    metrics.record_job_attempt(job="probe-both", ok=False, moment_s=1_764_000_060.0)
    body = _body()
    assert 'tbot_job_runs_total{job="probe-both",state="ok"} 1.0' in body
    assert 'tbot_job_runs_total{job="probe-both",state="failed"} 1.0' in body
    assert (
        _stamp_of(body, "probe-both") == 1_764_000_000.0
    ), "провал сдвинул момент последнего успеха — просрочку не видно"


def test_провал_не_порождает_успешный_прогон() -> None:
    """У задачи, которая ни разу не удалась, успешной попытки в выгрузке нет."""
    metrics.record_job_attempt(job="probe-failed-only", ok=False, moment_s=1_764_000_120.0)
    body = _body()
    assert 'tbot_job_runs_total{job="probe-failed-only",state="failed"} 1.0' in body
    assert (
        'state="ok"' not in body.split('job="probe-failed-only"')[1].splitlines()[0]
    ), "провал записан как успех"
    assert 'tbot_job_last_success_timestamp{job="probe-failed-only"}' not in body


def test_ряды_задач_объявлены_с_типами_из_таблицы_12_2() -> None:
    """Типы из колонки «Тип» §12.2 должны совпасть с тем, что печатает выгрузка."""
    body = _body()
    assert "# TYPE tbot_job_runs_total counter" in body
    assert "# TYPE tbot_job_last_success_timestamp gauge" in body


def test_run_job_пишет_попытку_и_момент_успеха() -> None:
    """Исполнитель `jobs` обязан отмечать прогон в метриках, а не только в журнале.

    Разделяем три случая: успех, провал и задача без исполнителя. Последняя не имеет права
    появляться в счётчике: объявленная в реестре задача (веха M2–M6) ещё ничего не делает, и
    «попыток 1, провалов 0» для неё означало бы выдачу несделанного за сделанное.
    """
    from apps.jobs.main import JobSpec, run_job

    def _boom() -> str:
        raise RuntimeError("проверка метрик задач")

    def _ok() -> str:
        return "готово"

    run_job(JobSpec("probe-run-failed", 60.0, "M0", "T-701", _boom), {}, moment=0.0)
    run_job(JobSpec("probe-run-ok", 60.0, "M0", "T-701", _ok), {}, moment=1.0)
    run_job(JobSpec("probe-run-no-handler", 60.0, "M9", "T-701"), {}, moment=2.0)
    body = _body()
    assert 'tbot_job_runs_total{job="probe-run-failed",state="failed"} 1.0' in body
    assert 'tbot_job_runs_total{job="probe-run-ok",state="ok"} 1.0' in body
    assert (
        'job="probe-run-no-handler"' not in body
    ), "задача без исполнителя попала в счётчик попыток"

    stamp_ok = _stamp_of(body, "probe-run-ok")
    # момент берётся настенными часами, а не monotonic: рядом стоят другие процессы
    assert abs(stamp_ok - _time.time()) < 120.0, (
        "в `tbot_job_last_success_timestamp` попал monotonic-момент: Prometheus сравнит его "
        "с моментами других процессов неверно"
    )
    assert 'tbot_job_last_success_timestamp{job="probe-run-failed"}' not in body
