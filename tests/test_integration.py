"""Интеграционные тесты: конвейер целиком, анализ производительности, политика графа, API, CLI."""
import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from netscope.detect import FlowAnomalyDetector, PolicyDetector
from netscope.flows import FEATURES, FlowAggregator
from netscope.models import HttpTransaction, PacketRecord
from netscope.perf import PerformanceAnalyzer
from netscope.pipeline import Pipeline
from netscope.service_map import ServiceGraph, ServiceMap
from netscope.simulator import Scenario, TrafficSimulator

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------- полный эксперимент
@pytest.fixture(scope="module")
def experiment():
    from netscope.evaluate import run_experiment
    return run_experiment(Scenario(seed=7))


def test_all_incidents_detected(experiment):
    m, pipe, _ = experiment
    for e in m["events"]:
        assert e["detected"], e["event"]
        assert e["delay_s"] is not None and e["delay_s"] < 10, e


def test_rules_fire_on_their_own_scenario(experiment):
    m, _, _ = experiment
    by = {e["event"]: e for e in m["events"]}
    for name in ("PortScan", "BruteForce", "SYN-Flood", "LatencyIncident(payments)", "LateralMovement"):
        assert by[name]["detected_rules"], name


def test_few_false_alerts(experiment):
    m, _, _ = experiment
    assert m["false_alerts"] <= 3


def test_ml_quality_floor(experiment):
    ml = experiment[0]["ml_flow_level"]
    assert ml["f1"] > 0.95
    assert ml["roc_auc"] > 0.95
    assert ml["fpr_outside_perf_incident"] < 0.02
    assert ml["recall_by_label"]["PortScan"] > 0.95
    assert ml["recall_by_label"]["DoS-SYN"] > 0.95


def test_root_cause_points_to_payments(experiment):
    _, pipe, _ = experiment
    lat = [a for a in pipe.alerts if a.kind == "latency_degradation"]
    assert lat
    assert all(a.description.endswith("payments") for a in lat), [a.description for a in lat]


def test_service_graph_matches_topology(experiment):
    _, pipe, _ = experiment
    base = {(s, d) for s, d, _ in pipe.graph.baseline}
    expected = {("gateway", "auth"), ("gateway", "catalog"), ("gateway", "orders"), ("orders", "payments"),
                ("orders", "users"), ("catalog", "redis"), ("payments", "postgres")}
    assert expected <= base
    assert ("catalog", "payments") not in base          # ребро атаки не попало в норму


def test_throughput_is_reasonable(experiment):
    assert experiment[0]["throughput"]["packets_per_s"] > 20_000


def test_benign_only_traffic_gives_no_rule_alerts():
    sc = Scenario(duration=200, seed=3, events=[
        {"name": "none", "label": "BENIGN", "start": 1e9, "end": 1e9, "category": "performance"}])
    sim = TrafficSimulator(sc)
    pipe = Pipeline(ServiceMap(sim.service_map()), entrypoints={"gateway"}, learning_seconds=120)
    pipe.run(sim.generate())
    rule_alerts = [a for a in pipe.alerts if not a.detector.startswith("ML:")]
    assert rule_alerts == [], [a.to_dict() for a in rule_alerts]
    assert len([a for a in pipe.alerts if a.detector.startswith("ML:")]) <= 3


def test_simulator_is_deterministic():
    a = TrafficSimulator(Scenario(duration=30, seed=5)).generate()
    b = TrafficSimulator(Scenario(duration=30, seed=5)).generate()
    assert len(a) == len(b) and a[100] == b[100]


# ---------------------------------------------------------------- производительность
def _tx(t, src, dst, lat, status=200):
    return HttpTransaction(t, src, dst, "GET", "/", status, lat)


def test_perf_degradation_and_root_cause():
    alerts = []
    pa = PerformanceAnalyzer(on_alert=alerts.append)
    rng = np.random.RandomState(0)
    t = 0.0
    while t < 100:                                   # норма: a->b 30 мс, b->c 20 мс
        pa.observe(_tx(t, "a", "b", 0.03 + rng.rand() * 0.005))
        pa.observe(_tx(t, "b", "c", 0.02 + rng.rand() * 0.005))
        t += 0.05
        pa.tick(t)
        if abs(t - 60) < 0.025:
            pa.freeze_baseline()
    assert alerts == []
    while t < 130:                                   # c замедлился на 300 мс -> страдают оба ребра
        pa.observe(_tx(t, "a", "b", 0.33))
        pa.observe(_tx(t, "b", "c", 0.32))
        t += 0.05
        pa.tick(t)
    lat = [a for a in alerts if a.kind == "latency_degradation"]
    assert {(a.src, a.dst) for a in lat} == {("a", "b"), ("b", "c")}
    assert all(a.description.endswith(": c") for a in lat)


def test_perf_error_spike():
    alerts = []
    pa = PerformanceAnalyzer(on_alert=alerts.append)
    t = 0.0
    while t < 60:
        pa.observe(_tx(t, "a", "b", 0.01)); t += 0.05; pa.tick(t)
    pa.freeze_baseline()
    while t < 80:
        pa.observe(_tx(t, "a", "b", 0.01, status=503)); t += 0.05; pa.tick(t)
    assert any(a.kind == "error_rate_spike" for a in alerts)


def test_perf_summary_groups_external_clients():
    pa = PerformanceAnalyzer()
    for i in range(20):
        pa.observe(_tx(i, f"external:1.1.1.{i}", "gateway", 0.01))
    s = pa.summary()
    assert len(s) == 1 and s[0]["src"] == "external" and s[0]["requests"] == 20


# ---------------------------------------------------------------- политика графа
def test_policy_detector_kinds():
    smap = ServiceMap({"10.0.0.1": "gateway", "10.0.0.2": "orders", "10.0.0.3": "db"})
    g = ServiceGraph()
    g.observe("gateway", "orders", 8000, 100)
    g.observe("orders", "db", 5432, 100)
    g.freeze_baseline()
    alerts = []
    d = PolicyDetector(g, {"gateway"}, on_alert=alerts.append)
    d.enabled = True
    syn = lambda s, dst, port: d.on_packet(PacketRecord(1, s, dst, 40000, port, flags="S"), smap)
    syn("10.0.0.1", "10.0.0.2", 8000)       # норма
    syn("8.8.8.8", "10.0.0.1", 8080)        # внешний -> точка входа: норма
    assert alerts == []
    syn("10.0.0.1", "10.0.0.3", 5432)       # gateway -> db: нового ребра не было
    syn("8.8.8.8", "10.0.0.3", 5432)        # внешний -> БД напрямую
    syn("10.0.0.99", "10.0.0.2", 8000)      # неизвестный внутренний хост
    assert [a.kind for a in alerts] == ["lateral_movement", "exposure", "unknown_host"]


# ---------------------------------------------------------------- потоки
def test_flow_closes_on_rst_and_idle_timeout():
    done = []
    agg = FlowAggregator(on_flow_end=done.append, idle_timeout=5)
    agg.process(PacketRecord(0.0, "1.1.1.1", "10.0.0.1", 1000, 80, flags="S"))
    agg.process(PacketRecord(0.1, "10.0.0.1", "1.1.1.1", 80, 1000, flags="RA"))
    agg.process(PacketRecord(0.2, "2.2.2.2", "10.0.0.1", 2000, 80, flags="S"))
    agg.process(PacketRecord(2.0, "3.3.3.3", "10.0.0.1", 3000, 80, flags="S"))   # RST-поток закрыт
    assert len(done) == 1 and done[0].rst == 1
    agg.process(PacketRecord(9.0, "4.4.4.4", "10.0.0.1", 4000, 80, flags="S"))   # 2.2.2.2 ушёл по тайм-ауту
    assert {f.key.src_ip for f in done} >= {"1.1.1.1", "2.2.2.2"}


def test_keepalive_two_requests_one_connection():
    txs = []
    agg = FlowAggregator(on_http=lambda tx, f: txs.append(tx))
    c, s = ("10.0.0.1", 40000), ("10.0.0.2", 8000)
    P = lambda t, a, b, fl, pl=b"": PacketRecord(t, a[0], b[0], a[1], b[1], flags=fl, payload=pl)
    for p in [P(0, c, s, "S"), P(0.001, s, c, "SA"), P(0.002, c, s, "A"),
              P(0.01, c, s, "PA", b"GET /a HTTP/1.1\r\n\r\n"), P(0.03, s, c, "PA", b"HTTP/1.1 200 OK\r\n\r\n"),
              P(0.10, c, s, "PA", b"POST /b HTTP/1.1\r\n\r\n"), P(0.25, s, c, "PA", b"HTTP/1.1 404 NF\r\n\r\n")]:
        agg.process(p)
    assert [(t.path, t.status) for t in txs] == [("/a", 200), ("/b", 404)]
    assert txs[0].latency == pytest.approx(0.02) and txs[1].latency == pytest.approx(0.15)


def test_anomaly_model_save_load(tmp_path):
    X = np.random.RandomState(1).normal(size=(300, len(FEATURES)))
    det = FlowAnomalyDetector().fit(X)
    det.save(tmp_path / "m.joblib")
    det2 = FlowAnomalyDetector.load(tmp_path / "m.joblib")
    assert np.allclose(det.score(X[:10]), det2.score(X[:10]))
    assert det2.threshold == det.threshold


# ---------------------------------------------------------------- API и CLI
def test_rest_api_and_prometheus():
    from fastapi.testclient import TestClient
    from netscope.exporter import PrometheusExporter, attach_exporter, create_app

    sim = TrafficSimulator(Scenario(duration=180, seed=7))
    pipe = Pipeline(ServiceMap(sim.service_map()), entrypoints={"gateway"}, learning_seconds=120)
    exp = PrometheusExporter()
    attach_exporter(pipe, exp)
    for p in sim.generate():
        pipe.process(p)
    c = TestClient(create_app(pipe, exp))
    st = c.get("/api/stats").json()
    assert st["packets"] > 0 and st["learning"] is False
    kinds = {a["kind"] for a in c.get("/api/alerts?category=security").json()}
    assert {"port_scan", "brute_force", "syn_flood"} <= kinds
    assert any(e["src"] == "orders" and e["dst"] == "payments" for e in c.get("/api/services").json())
    assert any(e["src"] == "gateway" for e in c.get("/api/graph").json()["edges"])
    metrics = c.get("/metrics/").text
    assert 'netscope_alerts_total{category="security",kind="port_scan"' in metrics
    assert 'netscope_http_request_duration_seconds_count{dst="payments",src="orders"}' in metrics


def test_cli_demo_and_pcap(tmp_path):
    env_py = sys.executable
    r = subprocess.run([env_py, "-m", "netscope", "demo", "--out", str(tmp_path), "--pcap", "5000"],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=600)
    assert r.returncode == 0, r.stderr
    assert "Инцидентов обнаружено: 5/5" in r.stdout
    for f in ("report.md", "metrics.json", "alerts.json", "sample.pcap",
              "figures/timeline.png", "figures/latency_p95.png", "figures/ml_scores.png"):
        assert (tmp_path / f).stat().st_size > 0, f
    json.loads((tmp_path / "metrics.json").read_text(encoding="utf-8"))

    r = subprocess.run([env_py, "-m", "netscope", "pcap", str(tmp_path / "sample.pcap"),
                        "--services", str(ROOT / "configs/services.sim.json"), "--learning", "5"],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=300)
    assert r.returncode == 0, r.stderr
    assert "Пакетов 5000" in r.stdout and "gateway -> orders" in r.stdout


def test_graph_learns_keepalive_connections_before_they_close():
    """Соединение, открытое во время обучения и живущее дольше него, — часть нормального графа."""
    smap = ServiceMap({"10.0.0.1": "gateway", "10.0.0.2": "auth"})
    pipe = Pipeline(smap, entrypoints={"gateway"}, learning_seconds=10)
    c, s = ("10.0.0.1", 40000), ("10.0.0.2", 8000)
    P = lambda t, a, b, fl, pl=b"": PacketRecord(t, a[0], b[0], a[1], b[1], flags=fl, payload=pl)
    pipe.process(P(0.0, c, s, "S")); pipe.process(P(0.001, s, c, "SA")); pipe.process(P(0.002, c, s, "A"))
    t = 0.5
    while t < 12:                              # keep-alive: запросы каждые 0,5 с, соединение не закрывается
        pipe.process(P(t, c, s, "PA", b"GET /verify HTTP/1.1\r\n\r\n"))
        pipe.process(P(t + 0.01, s, c, "PA", b"HTTP/1.1 200 OK\r\n\r\n"))
        t += 0.5
    assert not pipe.learning
    pipe.process(P(12.0, ("10.0.0.1", 40001), s, "S"))   # пул открыл второе соединение
    assert [a for a in pipe.alerts if a.kind == "lateral_movement"] == []
