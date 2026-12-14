"""Сквозной тест на РЕАЛЬНОМ gRPC-трафике (HTTP/2, HPACK, мультиплексирование).

Пять gRPC-сервисов (grpclib) на адресах 127.0.2.x общаются долгоживущими HTTP/2-каналами;
внешние клиенты — официальный gRPC-клиент (grpcio, C-core) с параллельными вызовами в одном
соединении. NetScope захватывает loopback и восстанавливает вызовы /pkg.Service/Method со
статусами gRPC из трейлеров.

Сценарий: 30 с нормальной нагрузки (обучение) -> замедление payments -> подбор пароля
(UNAUTHENTICATED) -> сканирование портов -> «скомпрометированный» catalog вызывает payments.

Запуск: pytest -m live -s tests/test_live_grpc.py   (≈ 1,5 мин)
"""
import asyncio
import importlib.util
import os
import random
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path

import pytest

from netscope.capture import _to_record
from netscope.pipeline import Pipeline
from netscope.service_map import ServiceMap

from test_live_loopback import _loopback_iface, _port_scan

grpc = pytest.importorskip("grpc")
pytestmark = pytest.mark.live

SRV = Path(__file__).resolve().parents[1] / "testbed" / "grpc_service" / "server.py"
IP = {"frontend": "127.0.2.10", "auth": "127.0.2.11", "catalog": "127.0.2.12",
      "orders": "127.0.2.13", "payments": "127.0.2.14"}
PORT = 50051
LEARN = 30.0
GRPC_OPTS = [("grpc.enable_http_proxy", 0)]


def _addr(name):
    return f"{IP[name]}:{PORT}"


def _start_services():
    cfg = {
        "frontend": ("3", f"auth={_addr('auth')};catalog={_addr('catalog')};orders={_addr('orders')}"),
        "auth": ("8", ""),
        "catalog": ("6", ""),
        "orders": ("12", f"payments={_addr('payments')}"),
        "payments": ("25", ""),
    }
    procs = []
    for name, (lat, down) in cfg.items():
        env = {**os.environ, "PYTHONUNBUFFERED": "1", "SERVICE_NAME": name, "LISTEN": _addr(name),
               "LATENCY_MS": lat, "DOWNSTREAMS": down}
        procs.append(subprocess.Popen([sys.executable, str(SRV)], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE))
    deadline = time.time() + 30
    for name in cfg:
        with grpc.insecure_channel(_addr(name), options=GRPC_OPTS) as ch:
            ping = ch.unary_unary("/shop.Admin/Ping")
            while True:
                try:
                    ping(b"", timeout=1)
                    break
                except grpc.RpcError:
                    if time.time() > deadline:
                        for p in procs:
                            p.kill()
                        pytest.skip(f"gRPC-сервис {name} не стартовал")
                    time.sleep(0.3)
    return procs


def _normal_load(stop: threading.Event, rps: float = 20):
    """Внешние пользователи: 4 gRPC-канала, вызовы асинхронные — несколько потоков в одном соединении."""
    chans = [grpc.insecure_channel(_addr("frontend"), options=GRPC_OPTS) for _ in range(4)]
    eps = [("/shop.Frontend/Browse", 0.45), ("/shop.Frontend/Login", 0.2), ("/shop.Frontend/Checkout", 0.35)]
    futs = []
    while not stop.is_set():
        path = random.choices([e[0] for e in eps], weights=[e[1] for e in eps])[0]
        body = (b"secret" if random.random() > 0.05 else b"typo") if path.endswith("Login") else b"x" * 40
        futs.append(random.choice(chans).unary_unary(path).future(body, timeout=5))
        time.sleep(random.expovariate(rps))
    for f in futs:
        try:
            f.result(timeout=10)
        except grpc.RpcError:
            pass
    for c in chans:
        c.close()


def _lateral_from_catalog():
    spec = importlib.util.spec_from_file_location("netscope_grpc_testbed", SRV)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    async def run():
        ch = mod.BoundChannel(IP["payments"], PORT, IP["catalog"])     # соединение С адреса catalog
        export = mod.UnaryUnaryMethod(ch, "/shop.Payments/Export", bytes, bytes)
        for _ in range(5):
            await export(b"all", timeout=5)
        ch.close()

    asyncio.run(run())


@pytest.fixture(scope="module")
def live_run():
    iface = _loopback_iface()
    if iface is None:
        pytest.skip("нет loopback-интерфейса для захвата (Npcap/libpcap)")
    from scapy.all import AsyncSniffer

    procs = _start_services()
    smap = ServiceMap({ip: n for n, ip in IP.items()}, internal_nets=("127.0.2.0/24",))
    pipe = Pipeline(smap, entrypoints={"frontend"}, learning_seconds=LEARN)
    txs = []
    orig = pipe.flows.on_http
    pipe.flows.on_http = lambda tx, f: (txs.append(tx), orig(tx, f))
    lock = threading.Lock()
    marks = {}

    def on_pkt(pkt):
        rec = _to_record(pkt)
        if rec is not None:
            with lock:
                pipe.process(rec)

    sniffer = AsyncSniffer(iface=iface, filter="tcp and net 127.0.2.0/24", prn=on_pkt, store=False)
    try:
        sniffer.start()
    except Exception as e:
        for p in procs:
            p.kill()
        pytest.skip(f"захват недоступен: {e}")
    time.sleep(1.0)

    stop = threading.Event()
    load = threading.Thread(target=_normal_load, args=(stop,), daemon=True)
    load.start()
    try:
        time.sleep(LEARN + 12)
        marks["chaos"] = time.time()
        with grpc.insecure_channel(_addr("payments"), options=GRPC_OPTS) as ch:
            ch.unary_unary("/shop.Admin/Chaos")(b"300,15", timeout=5)
        time.sleep(17)
        marks["bruteforce"] = time.time()
        with grpc.insecure_channel(_addr("frontend"), options=GRPC_OPTS) as ch:
            login = ch.unary_unary("/shop.Frontend/Login")
            for i in range(25):
                try:
                    login(f"guess{i}".encode(), timeout=5)
                except grpc.RpcError:
                    pass
                time.sleep(0.15)
        marks["scan"] = time.time()
        _port_scan(IP["frontend"])
        time.sleep(2)
        marks["lateral"] = time.time()
        _lateral_from_catalog()
        time.sleep(6)
    finally:
        stop.set()
        load.join(timeout=15)
        sniffer.stop()
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
    with lock:
        pipe.flows.flush()
    for a in pipe.alerts:
        print(f"[{a.ts - pipe._t0:6.1f}s] {a.kind:20} {a.src} -> {a.dst}: {a.description}")
    print(pipe.stats, pipe.flows.l7_stats)
    print(Counter((t.src, t.dst, t.path, t.code) for t in txs).most_common(14))
    return pipe, marks, txs


def test_grpc_calls_reconstructed(live_run):
    pipe, _, txs = live_run
    assert len(txs) > 500
    assert all(t.protocol == "grpc" for t in txs)
    calls = {(t.src, t.dst, t.path) for t in txs}
    for c in [("external", "frontend", "/shop.Frontend/Checkout"), ("frontend", "auth", "/shop.Auth/Verify"),
              ("frontend", "catalog", "/shop.Catalog/List"), ("frontend", "orders", "/shop.Orders/Create"),
              ("orders", "payments", "/shop.Payments/Charge")]:
        assert any(src.startswith(c[0]) and dst == c[1] and p == c[2] for src, dst, p in calls), c
    assert not any(t.path == "?" for t in txs)                 # HPACK ни разу не рассинхронизировался
    assert pipe.flows.l7_stats["h2_desync"] == 0
    assert pipe.flows.l7_stats["h2_late_join"] == 0           # захват начат до соединений


def test_grpc_status_from_trailers(live_run):
    _, _, txs = live_run
    codes = Counter(t.code for t in txs)
    assert codes["grpc_OK"] > 500
    assert codes["grpc_UNAUTHENTICATED"] >= 25                 # подбор пароля + опечатки пользователей
    login_fail = [t for t in txs if t.path == "/shop.Auth/Login" and t.grpc_status == 16]
    assert login_fail and all(t.src == "frontend" and t.auth_failed for t in login_fail)


def test_grpc_multiplexed_connections(live_run):
    """Внутренние вызовы идут по нескольким долгоживущим соединениям — много запросов на соединение."""
    pipe, _, txs = live_run
    internal = [t for t in txs if t.src == "orders" and t.dst == "payments"]
    assert pipe.flows.l7_stats["h2_connections"] < 40
    assert len(internal) > 100


def test_grpc_graph_learned(live_run):
    pipe, _, _ = live_run
    base = {(s, d) for s, d, _ in pipe.graph.baseline}
    assert {("frontend", "auth"), ("frontend", "orders"), ("orders", "payments")} <= base


def test_grpc_latency_degradation_root_cause(live_run):
    pipe, _, _ = live_run
    lat = [a for a in pipe.alerts if a.kind == "latency_degradation"]
    assert any(a.src == "orders" and a.dst == "payments" for a in lat), [a.to_dict() for a in lat]
    assert all(a.description.endswith("payments") for a in lat), [a.description for a in lat]


def test_grpc_bruteforce_scan_lateral(live_run):
    pipe, _, _ = live_run
    kinds = {a.kind for a in pipe.alerts}
    assert {"brute_force", "port_scan"} <= kinds
    lm = [a for a in pipe.alerts if a.kind == "lateral_movement"]
    assert [(a.src, a.dst) for a in lm] == [("catalog", "payments")], [a.to_dict() for a in lm]


def test_grpc_no_rule_alerts_before_chaos(live_run):
    pipe, marks, _ = live_run
    rule_kinds = {"port_scan", "syn_flood", "brute_force", "lateral_movement", "unknown_host", "exposure"}
    early = [a for a in pipe.alerts if a.kind in rule_kinds and a.ts < marks["chaos"]]
    assert early == [], [a.to_dict() for a in early]
