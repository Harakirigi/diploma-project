"""Сигнатурно-эвристические детекторы угроз (скользящие окна).

Работают в потоке, на каждом пакете / HTTP-транзакции, без обучения.
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Callable, Optional

from ..models import Alert, HttpTransaction, PacketRecord
from ..service_map import ServiceGraph, ServiceMap

Emit = Optional[Callable[[Alert], None]]


class _Cooldown:
    def __init__(self, seconds: float):
        self.seconds = seconds
        self._last: dict = {}

    def ready(self, key, now: float) -> bool:
        if now - self._last.get(key, -1e18) >= self.seconds:
            self._last[key] = now
            return True
        return False


class PortScanDetector:
    """Один источник обращается к большому числу разных (ip, порт) за короткое окно."""

    def __init__(self, window: float = 10.0, threshold: int = 15, cooldown: float = 60.0, on_alert: Emit = None):
        self.window, self.threshold, self.on_alert = window, threshold, on_alert
        self._hist: dict[str, deque] = defaultdict(deque)
        self._targets: dict[str, dict] = defaultdict(dict)   # src -> {(ip, port): число SYN в окне}
        self._cd = _Cooldown(cooldown)

    def on_packet(self, p: PacketRecord, smap: ServiceMap) -> None:
        if p.flags != "S":
            return
        dq = self._hist[p.src_ip]
        cnt = self._targets[p.src_ip]
        tgt = (p.dst_ip, p.dst_port)
        dq.append((p.ts, tgt))
        cnt[tgt] = cnt.get(tgt, 0) + 1
        while dq and dq[0][0] < p.ts - self.window:
            _, old = dq.popleft()
            if cnt[old] == 1:
                del cnt[old]
            else:
                cnt[old] -= 1
        if not dq:
            del self._hist[p.src_ip], self._targets[p.src_ip]
            return
        targets = cnt
        if len(targets) >= self.threshold and self._cd.ready(p.src_ip, p.ts):
            ports = sorted({port for _, port in targets})
            self.on_alert and self.on_alert(Alert(
                ts=p.ts, kind="port_scan", severity="high", category="security",
                src=smap.resolve(p.src_ip), dst=smap.resolve(p.dst_ip), detector="PortScanDetector",
                description=f"{len(targets)} уникальных целей за {self.window:.0f} с (порты {ports[0]}..{ports[-1]})",
                score=len(targets) / self.threshold,
            ))


class SynFloodDetector:
    """Много полуоткрытых TCP-соединений (SYN без завершающего ACK) к одному сервису."""

    def __init__(self, window: float = 5.0, threshold: int = 200, cooldown: float = 60.0, on_alert: Emit = None):
        self.window, self.threshold, self.on_alert = window, threshold, on_alert
        self._syns: dict[tuple, deque] = defaultdict(deque)   # dst -> (ts, conn_key)
        self._open: dict[tuple, set] = defaultdict(set)       # dst -> полуоткрытые
        self._cd = _Cooldown(cooldown)

    def on_packet(self, p: PacketRecord, smap: ServiceMap) -> None:
        if p.proto != "TCP" or not p.flags:
            return
        if p.flags == "S":
            dst = (p.dst_ip, p.dst_port)
            ck = (p.src_ip, p.src_port)
            self._syns[dst].append((p.ts, ck))
            self._open[dst].add(ck)
            dq = self._syns[dst]
            while dq and dq[0][0] < p.ts - self.window:
                _, old = dq.popleft()
                self._open[dst].discard(old)
            half_open = len(self._open[dst])
            if half_open >= self.threshold and self._cd.ready(dst, p.ts):
                srcs = len({c[0] for c in self._open[dst]})
                self.on_alert and self.on_alert(Alert(
                    ts=p.ts, kind="syn_flood", severity="critical", category="security",
                    src="external" if srcs > 10 else smap.resolve(p.src_ip),
                    dst=smap.resolve(p.dst_ip), detector="SynFloodDetector",
                    description=f"{half_open} полуоткрытых соединений за {self.window:.0f} с от {srcs} источников",
                    score=half_open / self.threshold,
                ))
        elif p.flags == "A" or "P" in p.flags:
            # клиент завершил рукопожатие
            s = self._open.get((p.dst_ip, p.dst_port))
            if s:
                s.discard((p.src_ip, p.src_port))


class BruteForceDetector:
    """Серия ответов 401/403 одному клиенту — подбор учётных данных/токенов."""

    def __init__(self, smap: ServiceMap | None = None, window: float = 30.0, threshold: int = 10,
                 cooldown: float = 120.0, on_alert: Emit = None):
        self.window, self.threshold, self.on_alert = window, threshold, on_alert
        # за API-шлюзом реальный IP клиента не виден (все запросы идут от шлюза),
        # поэтому считаем отказы только там, где клиент внешний. TODO: X-Forwarded-For
        self.smap = smap
        self._fails: dict[tuple, deque] = defaultdict(deque)
        self._cd = _Cooldown(cooldown)

    def on_http(self, tx: HttpTransaction) -> None:
        if not tx.auth_failed:              # HTTP 401/403 или gRPC UNAUTHENTICATED/PERMISSION_DENIED
            return
        if self.smap is not None and self.smap.is_internal(tx.client_ip):
            return
        key = (tx.client_ip, tx.dst)
        dq = self._fails[key]
        dq.append(tx.ts)
        while dq and dq[0] < tx.ts - self.window:
            dq.popleft()
        if len(dq) >= self.threshold and self._cd.ready(key, tx.ts):
            self.on_alert and self.on_alert(Alert(
                ts=tx.ts, kind="brute_force", severity="high", category="security",
                src=tx.src, dst=tx.dst, detector="BruteForceDetector",
                description=f"{len(dq)} отказов авторизации ({tx.method} {tx.path}) за {self.window:.0f} с",
                score=len(dq) / self.threshold,
            ))


class PolicyDetector:
    """Нарушение сетевой политики микросервисов (east-west).

    Сравнивает новое соединение с графом взаимодействий, выученным на базовой линии:
    новое ребро между сервисами, неизвестный внутренний хост или прямой доступ
    извне к внутреннему сервису -> признак lateral movement / компрометации.
    """

    def __init__(self, graph: ServiceGraph, entrypoints: set[str], cooldown: float = 300.0, on_alert: Emit = None):
        self.graph, self.entrypoints, self.on_alert = graph, entrypoints, on_alert
        self.enabled = False
        self._cd = _Cooldown(cooldown)

    def on_packet(self, p: PacketRecord, smap: ServiceMap) -> None:
        if not self.enabled or p.flags != "S":
            return
        src, dst = smap.resolve(p.src_ip), smap.resolve(p.dst_ip)
        if not smap.is_internal(p.dst_ip):
            return
        if not smap.is_internal(p.src_ip):
            if dst in self.entrypoints:
                return
            kind, sev, desc = "exposure", "high", f"внешний хост обращается напрямую к внутреннему сервису {dst}:{p.dst_port}"
            key = ("external", dst, p.dst_port)
        elif not smap.is_known(p.src_ip) or not smap.is_known(p.dst_ip):
            kind, sev, desc = "unknown_host", "medium", f"соединение с участием неизвестного внутреннего хоста {src} -> {dst}:{p.dst_port}"
            key = (src, dst, p.dst_port)
        elif not self.graph.is_allowed(src, dst, p.dst_port):
            kind = "lateral_movement"
            if self.graph.is_provisional(src, dst, p.dst_port):
                info = self.graph.provisional[(src, dst, p.dst_port)]
                sev = "high"
                desc = (f"взаимодействие {src} -> {dst}:{p.dst_port} при обучении появлялось лишь эпизодом "
                        f"({info['span_s']:.0f} с) и не подтверждено как норма")
            else:
                sev, desc = "critical", f"новое взаимодействие {src} -> {dst}:{p.dst_port}, отсутствующее в базовом графе"
            key = (src, dst, p.dst_port)
        else:
            return
        if self._cd.ready(key, p.ts):
            self.on_alert and self.on_alert(Alert(
                ts=p.ts, kind=kind, severity=sev, category="security", src=src, dst=dst,
                detector="PolicyDetector", description=desc, score=1.0,
            ))
