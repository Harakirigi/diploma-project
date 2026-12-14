import numpy as np
import pytest

from netscope.capture import read_pcap, write_pcap
from netscope.detect import BruteForceDetector, FlowAnomalyDetector, PortScanDetector, SynFloodDetector
from netscope.flows import FEATURES, FlowAggregator, flow_features
from netscope.models import HttpTransaction, PacketRecord
from netscope.service_map import ServiceMap

SMAP = ServiceMap({"10.0.0.1": "gateway", "10.0.0.2": "orders"})


def http_conversation(t=0.0, cli=("10.0.0.1", 40000), srv=("10.0.0.2", 8000), status=200, delay=0.05):
    c, cp = cli
    s, sp = srv
    return [
        PacketRecord(t, c, s, cp, sp, flags="S", size=74),
        PacketRecord(t + 0.001, s, c, sp, cp, flags="SA", size=74),
        PacketRecord(t + 0.002, c, s, cp, sp, flags="A", size=66),
        PacketRecord(t + 0.002, c, s, cp, sp, flags="PA", size=200, payload=b"GET /orders?id=1 HTTP/1.1\r\nHost: x\r\n\r\n"),
        PacketRecord(t + 0.002 + delay, s, c, sp, cp, flags="PA", size=300, payload=f"HTTP/1.1 {status} OK\r\n\r\n".encode()),
        PacketRecord(t + 0.06, c, s, cp, sp, flags="FA", size=66),
        PacketRecord(t + 0.061, s, c, sp, cp, flags="FA", size=66),
        PacketRecord(t + 0.062, c, s, cp, sp, flags="A", size=66),
    ]


def test_flow_assembly_and_http_latency():
    flows, txs = [], []
    agg = FlowAggregator(on_flow_end=flows.append, on_http=lambda tx, f: txs.append(tx), resolve=SMAP.resolve)
    for p in http_conversation(status=503, delay=0.05):
        agg.process(p)
    agg.flush()
    assert len(flows) == 1
    f = flows[0]
    assert (f.fwd_pkts, f.bwd_pkts) == (5, 3)
    assert f.handshake_rtt == pytest.approx(0.001)
    assert len(txs) == 1
    tx = txs[0]
    assert (tx.src, tx.dst, tx.method, tx.path, tx.status) == ("gateway", "orders", "GET", "/orders", 503)
    assert tx.latency == pytest.approx(0.05)
    assert len(flow_features(f)) == len(FEATURES)


def test_port_scan_detected():
    alerts = []
    d = PortScanDetector(threshold=15, on_alert=alerts.append)
    for i, port in enumerate(range(1, 40)):
        d.on_packet(PacketRecord(i * 0.05, "45.0.0.1", "10.0.0.1", 50000 + i, port, flags="S"), SMAP)
    assert len(alerts) == 1 and alerts[0].kind == "port_scan"


def test_normal_clients_do_not_trigger_scan():
    alerts = []
    d = PortScanDetector(threshold=15, on_alert=alerts.append)
    for i in range(500):
        d.on_packet(PacketRecord(i * 0.01, "45.0.0.1", "10.0.0.1", 30000 + i, 8080, flags="S"), SMAP)
    assert alerts == []


def test_syn_flood_vs_completed_handshakes():
    alerts = []
    d = SynFloodDetector(threshold=100, on_alert=alerts.append)
    for i in range(300):          # нормальные клиенты завершают рукопожатие
        d.on_packet(PacketRecord(i * 0.01, f"1.1.{i % 250}.1", "10.0.0.1", 30000 + i, 8080, flags="S"), SMAP)
        d.on_packet(PacketRecord(i * 0.01 + 0.001, f"1.1.{i % 250}.1", "10.0.0.1", 30000 + i, 8080, flags="A"), SMAP)
    assert alerts == []
    for i in range(300):          # флуд: только SYN
        d.on_packet(PacketRecord(3 + i * 0.001, f"9.9.{i % 250}.{i // 250 + 1}", "10.0.0.1", 40000 + i, 8080, flags="S"), SMAP)
    assert len(alerts) == 1 and alerts[0].kind == "syn_flood"


def test_bruteforce_only_for_external_clients():
    alerts = []
    d = BruteForceDetector(SMAP, threshold=5, on_alert=alerts.append)
    for i in range(10):
        d.on_http(HttpTransaction(i, "gateway", "auth", "POST", "/login", 401, 0.01, client_ip="10.0.0.1"))
    assert alerts == []
    for i in range(10):
        d.on_http(HttpTransaction(i, "external:5.5.5.5", "gateway", "POST", "/login", 401, 0.01, client_ip="5.5.5.5"))
    assert len(alerts) == 1


@pytest.mark.parametrize("algo", ["autoencoder", "ocsvm", "lof", "iforest"])
def test_anomaly_detector_separates_outliers(algo):
    rs = np.random.RandomState(0)
    X = rs.normal(0, 1, size=(600, len(FEATURES)))
    det = FlowAnomalyDetector(algorithm=algo).fit(X)
    outliers = rs.normal(0, 1, size=(20, len(FEATURES))) + 8
    assert det.predict(outliers).mean() > 0.9
    assert det.predict(X).mean() < 0.02


def test_pcap_roundtrip(tmp_path):
    pkts = http_conversation()
    path = tmp_path / "t.pcap"
    assert write_pcap(pkts, path) == len(pkts)
    back = list(read_pcap(path))
    assert [(p.src_ip, p.dst_port, p.flags) for p in back] == [(p.src_ip, p.dst_port, p.flags) for p in pkts]
    assert back[3].payload.startswith(b"GET /orders")
