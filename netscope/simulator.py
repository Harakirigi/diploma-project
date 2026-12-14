"""Генератор размеченного трафика микросервисного приложения (интернет-магазин).

Нужен для воспроизводимых экспериментов: известна «истина» (какие пакеты
относятся к атаке и когда была деградация производительности), поэтому можно
посчитать Precision/Recall/F1 и задержку обнаружения. Генерирует
пакеты на уровне TCP (рукопожатие, HTTP-запрос/ответ, FIN), с вложенными
вызовами между сервисами, как это происходит в реальном call-graph.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from .models import BENIGN, PacketRecord

SERVICES = {
    "gateway":  ("10.0.1.10", 8080),
    "auth":     ("10.0.1.11", 8000),
    "catalog":  ("10.0.1.12", 8000),
    "orders":   ("10.0.1.13", 8000),
    "payments": ("10.0.1.14", 8000),
    "users":    ("10.0.1.15", 8000),
    "postgres": ("10.0.1.20", 5432),
    "redis":    ("10.0.1.21", 6379),
}
# собственное время обработки (медиана, с)
SERVICE_TIME = {"gateway": 0.002, "auth": 0.008, "catalog": 0.006, "orders": 0.012,
                "payments": 0.025, "users": 0.005, "postgres": 0.003, "redis": 0.0005}
ERROR_RATE = {"payments": 0.01, "orders": 0.003}
RESP_SIZE = {"catalog": (2000, 9000), "orders": (300, 1500), "users": (200, 800)}


def C(svc, *children, method="GET", path="/", p=1.0):
    return {"svc": svc, "children": list(children), "method": method, "path": path, "p": p}


# дерево вызовов для каждого внешнего эндпоинта: (вес, метод, путь, дети gateway)
ENDPOINTS = [
    (0.45, "GET", "/api/catalog", [C("catalog", C("redis"), C("postgres", p=0.3), path="/items")]),
    (0.15, "POST", "/api/login", [C("auth", C("redis"), C("postgres"), method="POST", path="/login")]),
    (0.25, "GET", "/api/orders", [C("auth", C("redis"), path="/verify"),
                                  C("orders", C("postgres"), path="/orders")]),
    (0.15, "POST", "/api/orders", [C("auth", C("redis"), path="/verify"),
                                   C("orders", C("users", C("postgres"), path="/users/me"),
                                     C("payments", C("postgres"), method="POST", path="/charge"),
                                     C("postgres"), method="POST", path="/orders")]),
]

MSS = 1448
HDR = 66


@dataclass
class Scenario:
    duration: float = 300.0
    rps: float = 25.0
    learning: float = 120.0
    seed: int = 7
    events: list = field(default_factory=lambda: [
        {"name": "PortScan", "label": "PortScan", "start": 150.0, "end": 160.0, "category": "security"},
        {"name": "BruteForce", "label": "BruteForce", "start": 175.0, "end": 215.0, "category": "security"},
        {"name": "SYN-Flood", "label": "DoS-SYN", "start": 225.0, "end": 235.0, "category": "security"},
        {"name": "LatencyIncident(payments)", "label": BENIGN, "start": 245.0, "end": 275.0, "category": "performance"},
        {"name": "LateralMovement", "label": "LateralMovement", "start": 285.0, "end": 290.0, "category": "security"},
    ])


class TrafficSimulator:
    def __init__(self, scenario: Scenario | None = None):
        self.sc = scenario or Scenario()
        self.r = random.Random(self.sc.seed)
        self.pkts: list[PacketRecord] = []
        self.clients = [f"203.0.113.{i}" for i in range(1, 255)] + [f"198.18.{i // 250}.{i % 250 + 1}" for i in range(300)]
        # подделанные адреса — только из публичных диапазонов
        self._public_octets = [o for o in range(11, 224) if o not in (10, 100, 127, 169, 172, 192, 198, 203)]
        self._slow_payments = [e for e in self.sc.events if e["category"] == "performance"]

    # ---------------- примитивы ----------------
    def _port(self) -> int:
        return self.r.randint(32768, 60999)

    def _emit(self, ts, s, sp, d, dp, flags, size, payload=b"", label=BENIGN):
        self.pkts.append(PacketRecord(ts, s, d, sp, dp, "TCP", size, flags, payload, label))

    def _svc_time(self, svc: str, t: float) -> float:
        base = SERVICE_TIME[svc]
        if svc == "payments" and any(ev["start"] <= t <= ev["end"] for ev in self._slow_payments):
            base *= 10
        return self.r.lognormvariate(0, 0.4) * base

    def _send_data(self, ts, s, sp, d, dp, payload: bytes, total: int, label, push_first=True) -> float:
        """Отправить total байт данных, разбивая на сегменты MSS. Возвращает время последнего сегмента."""
        first = True
        sent = 0
        while sent < total or first:
            chunk = min(MSS, total - sent) if total > sent else 0
            last = sent + chunk >= total
            fl = "PA" if (last or first) and push_first else "A"
            self._emit(ts, s, sp, d, dp, fl, HDR + max(chunk, len(payload) if first else 0),
                       payload if first else b"", label)
            sent += chunk
            first = False
            if last:
                break
            ts += 0.00002
        return ts

    def tcp_call(self, t, cli_ip, srv_ip, srv_port, req_payload: bytes | None, handler, label=BENIGN,
                 rtt=0.0004, req_extra=0):
        """Полный TCP-диалог. handler(t_arrival) -> (t_ready, status, resp_size). Возвращает (t_end, status)."""
        cp = self._port()
        h = rtt / 2
        self._emit(t, cli_ip, cp, srv_ip, srv_port, "S", 74, label=label)
        self._emit(t + h, srv_ip, srv_port, cli_ip, cp, "SA", 74, label=label)
        t1 = t + rtt
        self._emit(t1, cli_ip, cp, srv_ip, srv_port, "A", 66, label=label)
        if req_payload is not None:
            self._send_data(t1, cli_ip, cp, srv_ip, srv_port, req_payload, len(req_payload) + req_extra, label)
        else:
            self._emit(t1, cli_ip, cp, srv_ip, srv_port, "PA", HDR + req_extra, label=label)
        t_ready, status, resp_size = handler(t1 + h)
        if req_payload is not None:
            resp = f"HTTP/1.1 {status} X\r\nContent-Length: {resp_size}\r\n\r\n".encode()
        else:
            resp = b""
        t_last = self._send_data(t_ready, srv_ip, srv_port, cli_ip, cp, resp, len(resp) + resp_size, label)
        t2 = t_last + h
        self._emit(t2, cli_ip, cp, srv_ip, srv_port, "A", 66, label=label)
        self._emit(t2 + 0.0001, cli_ip, cp, srv_ip, srv_port, "FA", 66, label=label)
        self._emit(t2 + 0.0001 + h, srv_ip, srv_port, cli_ip, cp, "FA", 66, label=label)
        self._emit(t2 + 0.0001 + rtt, cli_ip, cp, srv_ip, srv_port, "A", 66, label=label)
        return t2, status

    # ---------------- нормальная нагрузка ----------------
    def call_service(self, t, caller_ip, node, label=BENIGN, force_status=None):
        svc = node["svc"]
        ip, port = SERVICES[svc]
        is_http = svc not in ("postgres", "redis")

        def handler(t_in):
            tt = t_in + self._svc_time(svc, t_in) / 2
            status = 200
            for ch in node["children"]:
                if self.r.random() > ch["p"]:
                    continue
                tt, st = self.call_service(tt, ip, ch, label)
                if st >= 500:
                    status = 502
            tt += self._svc_time(svc, tt) / 2
            if self.r.random() < ERROR_RATE.get(svc, 0.0):
                status = 500
            if force_status and status == 200:
                status = force_status
            lo, hi = RESP_SIZE.get(svc, (100, 600))
            return tt, status, self.r.randint(lo, hi)

        if is_http:
            req = f"{node['method']} {node['path']} HTTP/1.1\r\nHost: {svc}\r\n\r\n".encode()
            return self.tcp_call(t, caller_ip, ip, port, req, handler, label, req_extra=200)
        return self.tcp_call(t, caller_ip, ip, port, None, handler, label, req_extra=self.r.randint(40, 200))

    def root_request(self, t, client_ip, label=BENIGN, endpoint=None, force_status=None):
        if endpoint is None:
            x, acc = self.r.random(), 0.0
            for ep in ENDPOINTS:
                acc += ep[0]
                if x <= acc:
                    endpoint = ep
                    break
            else:
                endpoint = ENDPOINTS[-1]
        _, method, path, children = endpoint
        ip, port = SERVICES["gateway"]
        children = [dict(c) for c in children]
        login_fail = path == "/api/login" and (force_status == 401 or self.r.random() < 0.05)
        if login_fail:
            children[0]["children"] = [C("redis")]

        def handler(t_in):
            tt = t_in + self._svc_time("gateway", t_in)
            status = 200
            for ch in children:
                tt, st = self.call_service(tt, ip, ch, label, force_status=401 if login_fail and ch["svc"] == "auth" else None)
                if st >= 400:
                    status = st if st < 500 else 502
                    break
            return tt, status, self.r.randint(200, 3000)

        req = f"{method} {path} HTTP/1.1\r\nHost: shop.example\r\n\r\n".encode()
        return self.tcp_call(t, client_ip, ip, port, req, handler, label, rtt=self.r.uniform(0.01, 0.06), req_extra=300)

    # ---------------- атаки ----------------
    def port_scan(self, ev):
        attacker = "45.33.12.7"
        gw_ip, gw_port = SERVICES["gateway"]
        ports = list(range(1, 1025)) + [gw_port]
        self.r.shuffle(ports)
        n = len(ports)
        for i, port in enumerate(ports):
            t = ev["start"] + (ev["end"] - ev["start"]) * i / n
            sp = self._port()
            self._emit(t, attacker, sp, gw_ip, port, "S", 60, label=ev["label"])
            if port == gw_port:
                self._emit(t + 0.015, gw_ip, port, attacker, sp, "SA", 60, label=ev["label"])
                self._emit(t + 0.03, attacker, sp, gw_ip, port, "R", 54, label=ev["label"])
            else:
                self._emit(t + 0.015, gw_ip, port, attacker, sp, "RA", 54, label=ev["label"])

    def brute_force(self, ev):
        attacker = "185.220.101.5"
        ep = next(e for e in ENDPOINTS if e[2] == "/api/login")
        t = ev["start"]
        while t < ev["end"]:
            self.root_request(t, attacker, label=ev["label"], endpoint=ep, force_status=401)
            t += self.r.uniform(0.15, 0.45)

    def syn_flood(self, ev, rate=1500):
        gw_ip, gw_port = SERVICES["gateway"]
        n = int((ev["end"] - ev["start"]) * rate)
        for i in range(n):
            t = ev["start"] + i / rate
            src = f"{self.r.choice(self._public_octets)}.{self.r.randint(0, 255)}.{self.r.randint(0, 255)}.{self.r.randint(1, 254)}"
            sp = self._port()
            self._emit(t, src, sp, gw_ip, gw_port, "S", 60, label=ev["label"])
            self._emit(t + 0.0002, gw_ip, gw_port, src, sp, "SA", 60, label=ev["label"])

    def lateral_movement(self, ev):
        """Скомпрометированный catalog выкачивает данные из payments и users (нет таких рёбер в норме)."""
        cat_ip = SERVICES["catalog"][0]
        t = ev["start"]
        targets = [("payments", "/internal/transactions/export"), ("users", "/internal/users/dump")]
        while t < ev["end"]:
            svc, path = targets[self.r.randint(0, 1)]
            node = {"svc": svc, "children": [C("postgres")], "method": "GET", "path": path, "p": 1.0}
            ip, port = SERVICES[svc]
            size = self.r.randint(150_000, 400_000)

            def handler(t_in, _svc=svc, _size=size, _ip=ip, _node=node):
                tt = t_in + self._svc_time(_svc, t_in)
                tt, _ = self.call_service(tt, _ip, _node["children"][0], ev["label"])
                return tt, 200, _size

            req = f"GET {path} HTTP/1.1\r\nHost: {svc}\r\n\r\n".encode()
            self.tcp_call(t, cat_ip, ip, port, req, handler, ev["label"], req_extra=150)
            t += self.r.uniform(0.2, 0.5)

    # ---------------- сборка ----------------
    def generate(self) -> list[PacketRecord]:
        t = 0.0
        while t < self.sc.duration:
            self.root_request(t, self.r.choice(self.clients))
            t += self.r.expovariate(self.sc.rps)
        for ev in self.sc.events:
            fn = {"PortScan": self.port_scan, "BruteForce": self.brute_force,
                  "DoS-SYN": self.syn_flood, "LateralMovement": self.lateral_movement}.get(ev["label"])
            if fn:
                fn(ev)
        self.pkts.sort(key=lambda p: p.ts)
        return self.pkts

    @staticmethod
    def service_map() -> dict[str, str]:
        return {ip: name for name, (ip, _) in SERVICES.items()}
