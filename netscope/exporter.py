"""Экспорт метрик в Prometheus и REST API (FastAPI) для дашборда/SIEM."""
from __future__ import annotations

import threading

from fastapi import FastAPI
from prometheus_client import CollectorRegistry, Counter, Histogram, make_asgi_app

from .models import Alert, HttpTransaction
from .pipeline import Pipeline

LAT_BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5)


class PrometheusExporter:
    def __init__(self, registry: CollectorRegistry | None = None):
        self.registry = registry or CollectorRegistry()
        r = self.registry
        self.http_total = Counter("netscope_http_requests_total", "HTTP-запросы между сервисами",
                                  ["src", "dst", "code"], registry=r)
        self.http_latency = Histogram("netscope_http_request_duration_seconds", "Задержка HTTP по рёбрам",
                                      ["src", "dst"], buckets=LAT_BUCKETS, registry=r)
        self.alerts_total = Counter("netscope_alerts_total", "Сгенерированные алерты",
                                    ["kind", "severity", "category"], registry=r)
        self.packets_total = Counter("netscope_packets_total", "Обработанные пакеты", registry=r)
        self.bytes_total = Counter("netscope_bytes_total", "Обработанные байты", registry=r)

    def on_http(self, tx: HttpTransaction) -> None:
        self.http_total.labels(tx.src, tx.dst, tx.code).inc()
        self.http_latency.labels(tx.src, tx.dst).observe(tx.latency)

    def on_alert(self, a: Alert) -> None:
        self.alerts_total.labels(a.kind, a.severity, a.category).inc()


def attach_exporter(pipe: Pipeline, exp: PrometheusExporter) -> None:
    """Подписать экспортер на события конвейера."""
    pipe._sinks.append(exp.on_alert)
    orig_http = pipe._on_http
    orig_process = pipe.process

    def on_http(tx, flow):
        orig_http(tx, flow)
        exp.on_http(tx)

    def process(p):
        orig_process(p)
        exp.packets_total.inc()
        exp.bytes_total.inc(p.size)

    pipe.flows.on_http = on_http
    pipe.process = process


def create_app(pipe: Pipeline, exp: PrometheusExporter, lock: threading.Lock | None = None) -> FastAPI:
    lock = lock or threading.Lock()
    app = FastAPI(title="NetScope API", version="0.1.0")
    app.mount("/metrics", make_asgi_app(registry=exp.registry))

    @app.get("/api/stats")
    def stats():
        with lock:
            return {**pipe.stats, "learning": pipe.learning, "active_flows": len(pipe.flows.active),
                    "alerts": len(pipe.alerts)}

    @app.get("/api/alerts")
    def alerts(limit: int = 100, category: str | None = None):
        with lock:
            items = [a for a in pipe.alerts if category is None or a.category == category]
            return [a.to_dict() for a in items[-limit:]][::-1]

    @app.get("/api/services")
    def services():
        with lock:
            return pipe.perf.summary()

    @app.get("/api/graph")
    def graph():
        with lock:
            return pipe.graph.to_dict()

    return app
