"""Сквозной тест на РЕАЛЬНОМ трафике: сервисы стенда (FastAPI + uvicorn) на адресах 127.0.1.x,
живой захват с loopback (Npcap/libpcap), NetScope анализирует пакеты онлайн.

Сценарий: 30 с нормальной нагрузки (обучение) -> замедление payments -> подбор пароля ->
сканирование портов -> «скомпрометированный» catalog обращается к payments.

Запуск: pytest -m live -s   (≈ 1,5 мин; пропускается, если захват loopback недоступен)
"""
import asyncio
import os
import random
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

from netscope.capture import _to_record
from netscope.pipeline import Pipeline
from netscope.service_map import ServiceMap

pytestmark = pytest.mark.live

SVC_DIR = Path(__file__).resolve().parents[1] / "testbed" / "service"
IP = {"gateway": "127.0.1.10", "auth": "127.0.1.11", "catalog": "127.0.1.12",
      "orders": "127.0.1.13", "payments": "127.0.1.14"}
PORT = 8000
LEARN = 30.0


def _loopback_iface():
    try:
        from scapy.all import conf
        for i in conf.ifaces.values():
            if "loopback" in (i.name or "").lower() or "loopback" in (i.description or "").lower():
                return i
    except Exception:
        return None
    return None


def _start_services():
    env_common = {**os.environ, "PYTHONUNBUFFERED": "1"}
    cfg = {
        "gateway": {"LATENCY_MS": "2", "ROUTES": (f"api/catalog={IP['catalog']}:{PORT};api/login={IP['auth']}:{PORT};"
                                                  f"api/orders={IP['auth']}:{PORT},{IP['orders']}:{PORT}")},
        "auth": {"LATENCY_MS": "8"},
        "catalog": {"LATENCY_MS": "6"},
        "orders": {"LATENCY_MS": "12", "DOWNSTREAMS": f"{IP['payments']}:{PORT}"},
        "payments": {"LATENCY_MS": "25"},
    }
    procs = []
    for name, extra in cfg.items():
        env = {**env_common, "SERVICE_NAME": name, "LOCAL_ADDRESS": IP[name], **extra}
        procs.append(subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app:app", "--host", IP[name], "--port", str(PORT),
             "--no-access-log", "--log-level", "warning"],
            cwd=SVC_DIR, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE))
    deadline = time.time() + 30
    for name in cfg:
        while True:
            try:
                if httpx.get(f"http://{IP[name]}:{PORT}/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if time.time() > deadline:
                for p in procs:
                    p.kill()
                pytest.skip(f"сервис {name} не стартовал")
            time.sleep(0.3)
    return procs


async def _normal_load(stop: threading.Event, rps: float = 15):
    gw = f"http://{IP['gateway']}:{PORT}"
    eps = [("GET", "/api/catalog", 0.45), ("POST", "/api/login", 0.15), ("GET", "/api/orders", 0.25),
           ("POST", "/api/orders", 0.15)]

    async def one(m, p):
        # каждый «внешний клиент» — новое соединение (как разные пользователи)
        async with httpx.AsyncClient(timeout=5) as c:
            data = {"password": "secret" if random.random() > 0.05 else "typo"} if m == "POST" else None
            try:
                await c.request(m, gw + p, data=data)
            except httpx.HTTPError:
                pass

    tasks = []
    while not stop.is_set():
        m, p, _ = random.choices(eps, weights=[e[2] for e in eps])[0]
        tasks.append(asyncio.create_task(one(m, p)))
        await asyncio.sleep(random.expovariate(rps))
    await asyncio.gather(*tasks)


def _port_scan(host: str, ports=range(1, 301)):
    for port in ports:
        s = socket.socket()
        s.setblocking(False)
        s.connect_ex((host, port))
        time.sleep(0.003)
        s.close()


@pytest.fixture(scope="module")
def live_run():
    iface = _loopback_iface()
    if iface is None:
        pytest.skip("нет loopback-интерфейса для захвата (Npcap/libpcap)")
    from scapy.all import AsyncSniffer

    procs = _start_services()
    smap = ServiceMap({ip: n for n, ip in IP.items()}, internal_nets=("127.0.1.0/24",))
    pipe = Pipeline(smap, entrypoints={"gateway"}, learning_seconds=LEARN)
    lock = threading.Lock()
    marks = {}

    def on_pkt(pkt):
        rec = _to_record(pkt)
        if rec is not None:
            with lock:
                pipe.process(rec)

    sniffer = AsyncSniffer(iface=iface, filter="tcp and net 127.0.1.0/24", prn=on_pkt, store=False)
    try:
        sniffer.start()
    except Exception as e:  # нет прав на захват
        for p in procs:
            p.kill()
        pytest.skip(f"захват недоступен: {e}")
    time.sleep(1.0)

    stop = threading.Event()
    load = threading.Thread(target=lambda: asyncio.run(_normal_load(stop)), daemon=True)
    load.start()
    try:
        time.sleep(LEARN + 12)                                    # обучение + время на обучение ML
        marks["chaos"] = time.time()
        httpx.post(f"http://{IP['payments']}:{PORT}/chaos", params={"latency_ms": 300, "seconds": 15})
        time.sleep(17)
        marks["bruteforce"] = time.time()
        with httpx.Client(timeout=5) as c:
            for i in range(25):
                c.post(f"http://{IP['gateway']}:{PORT}/api/login", data={"password": f"guess{i}"})
                time.sleep(0.15)
        marks["scan"] = time.time()
        _port_scan(IP["gateway"])
        time.sleep(2)
        marks["lateral"] = time.time()
        tr = httpx.HTTPTransport(local_address=IP["catalog"])  # запрос С адреса catalog
        with httpx.Client(transport=tr, timeout=5) as c:
            for _ in range(5):
                c.get(f"http://{IP['payments']}:{PORT}/internal/transactions/export")
        time.sleep(6)
    finally:
        stop.set()
        load.join(timeout=10)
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
    print({k: v for k, v in pipe.stats.items()})
    return pipe, marks


def test_live_http_calls_reconstructed(live_run):
    pipe, _ = live_run
    edges = {(e["src"], e["dst"]) for e in pipe.perf.summary()}
    for e in [("external", "gateway"), ("gateway", "auth"), ("gateway", "catalog"), ("gateway", "orders"),
              ("orders", "payments")]:
        assert e in edges, (e, edges)
    assert pipe.stats["http"] > 500


def test_live_service_graph_learned(live_run):
    pipe, _ = live_run
    base = {(s, d) for s, d, _ in pipe.graph.baseline}
    assert {("gateway", "auth"), ("gateway", "orders"), ("orders", "payments")} <= base


def test_live_latency_degradation_root_cause(live_run):
    pipe, marks = live_run
    lat = [a for a in pipe.alerts if a.kind == "latency_degradation"]
    assert any(a.src == "orders" and a.dst == "payments" for a in lat), [a.to_dict() for a in lat]
    assert all(a.description.endswith("payments") for a in lat), [a.description for a in lat]


def test_live_bruteforce_and_scan(live_run):
    pipe, _ = live_run
    kinds = {a.kind for a in pipe.alerts}
    assert "brute_force" in kinds
    assert "port_scan" in kinds


def test_live_lateral_movement(live_run):
    pipe, _ = live_run
    lm = [a for a in pipe.alerts if a.kind == "lateral_movement"]
    assert [(a.src, a.dst) for a in lm] == [("catalog", "payments")], [a.to_dict() for a in lm]


def test_live_no_security_alerts_on_normal_traffic(live_run):
    """До первого вмешательства (только нормальная нагрузка) — ни одного алерта правил."""
    pipe, marks = live_run
    rule_kinds = {"port_scan", "syn_flood", "brute_force", "lateral_movement", "unknown_host", "exposure"}
    early = [a for a in pipe.alerts if a.kind in rule_kinds and a.ts < marks["chaos"]]
    assert early == [], [a.to_dict() for a in early]


def test_live_direct_access_to_internal_service_flagged(live_run):
    """Команда /chaos шла с внешнего адреса прямо на payments, минуя шлюз, — это exposure."""
    pipe, marks = live_run
    exp = [a for a in pipe.alerts if a.kind == "exposure"]
    assert [(a.dst, a.ts >= marks["chaos"]) for a in exp] == [("payments", True)]
