"""Защита базовой линии от загрязнения: атаки и сбои во время периода обучения."""
import numpy as np
import pytest

from netscope.detect import FlowAnomalyDetector, PolicyDetector
from netscope.evaluate import CONTAMINATION_LEVELS, TEST_EVENTS, run_experiment
from netscope.models import HttpTransaction, PacketRecord
from netscope.perf import PerformanceAnalyzer
from netscope.service_map import ServiceGraph, ServiceMap
from netscope.simulator import Scenario, TrafficSimulator


# ---------------------------------------------------------------- граф
def test_graph_short_episode_stays_unconfirmed():
    g = ServiceGraph()
    for src, dst, t0, t1 in [("orders", "payments", 0, 110), ("catalog", "payments", 100, 105),
                             ("scanner", "orders", 0, 100), ("external:1.2.3.4", "gateway", 50, 50)]:
        g.observe(src, dst, 8000, 0)
        g.touch(src, dst, 8000, t0, t1)
    g.freeze_baseline(min_span=12, suspicious={"scanner"})
    assert g.is_allowed("orders", "payments", 8000)
    assert g.is_provisional("catalog", "payments", 8000)            # эпизод 5 с
    assert g.is_provisional("scanner", "orders", 8000)              # источник под подозрением
    assert g.is_allowed("external:1.2.3.4", "gateway", 8000)        # внешние клиенты не подтверждаются
    assert [e["src"] for e in g.to_dict()["unconfirmed"]] == ["catalog", "scanner"]


def test_policy_alerts_on_unconfirmed_edge_with_lower_severity():
    g = ServiceGraph()
    g.observe("catalog", "payments", 8000, 0)
    g.touch("catalog", "payments", 8000, 100, 103)
    g.freeze_baseline(min_span=12)
    smap = ServiceMap({"10.0.1.3": "catalog", "10.0.1.5": "payments"})
    got = []
    pol = PolicyDetector(g, {"gateway"}, on_alert=got.append)
    pol.enabled = True
    pol.on_packet(PacketRecord(200, "10.0.1.3", "10.0.1.5", 40000, 8000, flags="S"), smap)
    assert [(a.kind, a.severity) for a in got] == [("lateral_movement", "high")]
    assert "не подтверждено" in got[0].description


# ---------------------------------------------------------------- задержки
def _perf_with_learning_incident(robust: bool) -> PerformanceAnalyzer:
    pa = PerformanceAnalyzer(robust=robust)
    rng = np.random.default_rng(1)
    for t in np.arange(0, 120, 0.05):
        slow = 85 <= t <= 115                                       # сбой — 25% периода обучения
        lat = rng.lognormal(np.log(0.045 * (10 if slow else 1)), 0.2)
        pa.observe(HttpTransaction(t, "orders", "payments", "POST", "/charge", 200, lat))
        pa.tick(t)
    pa.freeze_baseline()
    return pa


def test_robust_latency_baseline_ignores_incident_in_learning():
    robust = _perf_with_learning_incident(True).limit(("orders", "payments"))
    naive = _perf_with_learning_incident(False).limit(("orders", "payments"))
    assert robust < 0.25                 # ≈ 3 × 55 мс: норма не сдвинулась
    assert naive > 2 * robust            # среднее «впитало» сбой


# ---------------------------------------------------------------- ML
def test_trimmed_training_keeps_false_positive_rate():
    rng = np.random.default_rng(0)
    X = rng.normal(size=(3000, 19))
    clean = FlowAnomalyDetector("autoencoder", trim=0.02).fit(X)
    assert 50 <= clean.trimmed <= 70
    assert clean.predict(rng.normal(size=(3000, 19))).mean() < 0.02


# ---------------------------------------------------------------- сквозной сценарий
@pytest.fixture(scope="module")
def poisoned():
    learn = CONTAMINATION_LEVELS["L3 · + SYN-флуд и сбой payments"]
    sc = Scenario(seed=7, events=learn + TEST_EVENTS)
    sim = TrafficSimulator(sc)
    pk = sim.generate()
    out = {}
    for robust in (False, True):
        m, pipe, _ = run_experiment(sc, packets=pk, sim=sim, pipe_kwargs={"robust_baseline": robust})
        out[robust] = (m, pipe, [e for e in m["events"] if e["start"] >= sc.learning])
    return out


def test_without_protection_attacks_in_learning_poison_the_baseline(poisoned):
    """Фиксирует саму проблему: без защиты атака во время обучения становится нормой."""
    m, pipe, ev = poisoned[False]
    assert m["ml_flow_level"]["f1"] < 0.5
    assert pipe.graph.is_allowed("catalog", "payments", 8000)
    assert not next(e for e in ev if e["event"] == "LateralMovement")["detected_rules"]


def test_with_protection_detection_survives_poisoned_learning(poisoned):
    m, pipe, ev = poisoned[True]
    assert m["ml_flow_level"]["f1"] > 0.95
    assert all(e["detected_rules"] for e in ev), ev                  # все 5 повторов найдены правилами
    assert pipe.perf.limit(("orders", "payments")) < 0.2
    assert not pipe.graph.is_allowed("catalog", "payments", 8000)
    assert m["false_alerts"] <= 3
    warn = [a for a in pipe.alerts if a.kind == "baseline_contaminated"]
    assert len(warn) == 1 and "gateway" in warn[0].description
    all_lbl, used_lbl = pipe.train_labels
    contamination = lambda ls: sum(l != "BENIGN" for l in ls) / len(ls)
    # остаются ~1,5%: внутренние вызовы gateway -> auth -> redis, порождённые подбором пароля
    # (по сети неотличимы от обычного входа), и короткий эпизод lateral movement
    assert contamination(all_lbl) > 0.3 and contamination(used_lbl) < 0.03
