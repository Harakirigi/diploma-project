"""Сборка пакетов в двунаправленные потоки (flows) и извлечение признаков.

Набор признаков — подмножество признаков CICFlowMeter (CIC-IDS2017),
дополненное L7-признаками (HTTP), которые важны для микросервисов.
"""
from __future__ import annotations

import math
import re
from typing import Callable, Optional

from .l7 import H2_PREFACE, H2Connection, looks_like_h2_frames
from .models import Flow, FlowKey, HttpTransaction, PacketRecord

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ")
_STATUS_RE = re.compile(rb"^HTTP/\d\.\d (\d{3})")

FEATURES = [
    "duration", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes",
    "pkt_len_mean", "pkt_len_std", "iat_mean", "iat_std",
    "bytes_per_s", "pkts_per_s", "syn", "rst", "fin",
    "down_up_ratio", "handshake_rtt", "no_response", "http_req", "http_err_ratio",
]


def _mean_std(n: int, s: float, sq: float) -> tuple[float, float]:
    if n <= 0:
        return 0.0, 0.0
    m = s / n
    return m, math.sqrt(max(sq / n - m * m, 0.0))


def flow_features(f: Flow) -> list[float]:
    sz_mean, sz_std = _mean_std(f.fwd_pkts + f.bwd_pkts, f._sz_sum, f._sz_sq)
    iat_mean, iat_std = _mean_std(f._iat_n, f._iat_sum, f._iat_sq)
    dur = f.duration
    total_pkts = f.fwd_pkts + f.bwd_pkts
    total_bytes = f.fwd_bytes + f.bwd_bytes
    eff = max(dur, 1e-3)
    n_http = len(f.http)
    http_err = sum(1 for t in f.http if t.status >= 400 or t.is_error or t.auth_failed) / n_http if n_http else 0.0
    return [
        dur,
        f.fwd_pkts,
        f.bwd_pkts,
        math.log1p(f.fwd_bytes),
        math.log1p(f.bwd_bytes),
        sz_mean,
        sz_std,
        iat_mean,
        iat_std,
        math.log1p(total_bytes / eff),
        math.log1p(total_pkts / eff),
        f.syn,
        f.rst,
        f.fin,
        f.bwd_bytes / max(f.fwd_bytes, 1),
        f.handshake_rtt if f.handshake_rtt is not None else -1.0,
        1.0 if f.bwd_pkts == 0 else 0.0,
        n_http,
        http_err,
    ]


class FlowAggregator:
    """Потоковая (online) сборка flows.

    Поток завершается по FIN/RST, по таймауту бездействия (idle_timeout)
    или по превышению длительности (active_timeout).
    """

    def __init__(
        self,
        idle_timeout: float = 5.0,
        active_timeout: float = 60.0,
        closing_timeout: float = 1.0,
        on_flow_end: Optional[Callable[[Flow], None]] = None,
        on_http: Optional[Callable[[HttpTransaction, Flow], None]] = None,
        on_established: Optional[Callable[[Flow], None]] = None,
        resolve: Callable[[str], str] = lambda ip: ip,
    ):
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.closing_timeout = closing_timeout
        self.on_flow_end = on_flow_end
        self.on_http = on_http
        self.on_established = on_established
        self.resolve = resolve
        self.active: dict[tuple, Flow] = {}
        # состояние HTTP/2 живёт на всё TCP-соединение, а не на поток: долгий gRPC-канал режется
        # на потоки по active_timeout, но HPACK-таблицу терять нельзя
        self.l7: dict[frozenset, H2Connection] = {}
        self._isn: dict[tuple, int] = {}      # (src, sport, dst, dport) -> первый байт данных по SYN/SYN-ACK
        self._syn_client: dict[frozenset, tuple] = {}   # соединение -> кто отправил SYN (инициатор)
        self._listen: set[tuple] = set()               # (ip, port), на которые приходили SYN: серверные сокеты
        self.l7_stats = {"h2_connections": 0, "h2_late_join": 0, "h2_desync": 0}
        self._closing: set[tuple] = set()
        self._last_sweep = 0.0
        self.flows_completed = 0

    # ------------------------------------------------------------------
    def process(self, p: PacketRecord) -> None:
        k = (p.src_ip, p.src_port, p.dst_ip, p.dst_port, p.proto)
        rk = (p.dst_ip, p.dst_port, p.src_ip, p.src_port, p.proto)
        flow = self.active.get(k)
        fwd = True
        if flow is None:
            flow = self.active.get(rk)
            fwd = False
            if flow is not None:
                k = rk
        # новый SYN по ключу, который уже закрывается => это новое соединение
        if flow is not None and k in self._closing and p.flags == "S":
            self._finish(k)
            flow = None
        if flow is None:
            k = (p.src_ip, p.src_port, p.dst_ip, p.dst_port, p.proto)
            flow = Flow(key=FlowKey(*k), start=p.ts, last=p.ts)
            self.active[k] = flow
            fwd = True

        self._update(flow, p, fwd)
        if p.flags and ("R" in p.flags or flow.fin >= 2):
            self._closing.add(k)

        if p.ts - self._last_sweep >= 0.5:
            self.sweep(p.ts)

    def _update(self, f: Flow, p: PacketRecord, fwd: bool) -> None:
        if f._prev_ts is not None:
            d = p.ts - f._prev_ts
            f._iat_n += 1
            f._iat_sum += d
            f._iat_sq += d * d
        f._prev_ts = p.ts
        f.last = p.ts
        f._sz_sum += p.size
        f._sz_sq += p.size * p.size
        f.labels[p.label] = f.labels.get(p.label, 0) + 1
        if fwd:
            f.fwd_pkts += 1
            f.fwd_bytes += p.size
        else:
            f.bwd_pkts += 1
            f.bwd_bytes += p.size

        fl = p.flags
        if fl:
            if "S" in fl and p.seq >= 0:
                self._isn[(p.src_ip, p.src_port, p.dst_ip, p.dst_port)] = (p.seq + 1) & 0xFFFFFFFF
            if "S" in fl and "A" not in fl:
                self._syn_client[frozenset(((p.src_ip, p.src_port), (p.dst_ip, p.dst_port)))] = (p.src_ip, p.src_port)
                if len(self._listen) < 100_000:
                    self._listen.add((p.dst_ip, p.dst_port))
                f.syn += 1
                if f._syn_ts is None:
                    f._syn_ts = p.ts
            elif "S" in fl and "A" in fl:
                f.synack += 1
                if f._syn_ts is not None and f.handshake_rtt is None:
                    f.handshake_rtt = p.ts - f._syn_ts
                    if self.on_established:
                        self.on_established(f)
            if "F" in fl:
                f.fin += 1
            if "R" in fl:
                f.rst += 1
            if "P" in fl:
                f.psh += 1

        if p.payload:
            ck = conn = None
            if self.l7:
                ck = frozenset(((p.src_ip, p.src_port), (p.dst_ip, p.dst_port)))
                conn = self.l7.get(ck)
            if conn is None and not p.payload.startswith(HTTP_METHODS) and not p.payload.startswith(b"HTTP/"):
                ck = ck or frozenset(((p.src_ip, p.src_port), (p.dst_ip, p.dst_port)))
                src, dst = (p.src_ip, p.src_port), (p.dst_ip, p.dst_port)
                syn_client = self._syn_client.get(ck)
                if p.payload.startswith(H2_PREFACE[:16]):
                    conn = self.l7[ck] = H2Connection(src, preface_seen=True)
                elif looks_like_h2_frames(p.payload):
                    if syn_client is not None:
                        # начало соединения видели: сервер HTTP/2 может прислать SETTINGS раньше,
                        # чем клиент — преамбулу; клиент — тот, кто отправил SYN
                        conn = self.l7[ck] = H2Connection(syn_client, preface_seen=True)
                    else:
                        # подключились к идущему соединению: сервер — сторона, на которую уже
                        # открывали соединения; иначе считаем клиентом сторону с большим портом
                        if src in self._listen and dst not in self._listen:
                            client = dst
                        elif dst in self._listen and src not in self._listen:
                            client = src
                        else:
                            client = max((src, dst), key=lambda e: e[1])
                        conn = self.l7[ck] = H2Connection(client, preface_seen=False)
                        self.l7_stats["h2_late_join"] += 1
                if conn is not None:
                    self.l7_stats["h2_connections"] += 1
                    a, b = conn.client, (p.dst_ip, p.dst_port) if conn.client == (p.src_ip, p.src_port) \
                        else (p.src_ip, p.src_port)
                    conn.d[True].tcp.next = self._isn.get((*a, *b))
                    conn.d[False].tcp.next = self._isn.get((*b, *a))
            if conn is not None:
                self._feed_h2(f, conn, p)
            else:
                self._parse_http(f, p, fwd)

    def _parse_http(self, f: Flow, p: PacketRecord, fwd: bool) -> None:
        pl = p.payload
        if fwd and pl.startswith(HTTP_METHODS):
            first = pl.split(b"\r\n", 1)[0].split(b" ")
            method = first[0].decode(errors="replace")
            path = first[1].decode(errors="replace") if len(first) > 1 else "/"
            f._pending.append((p.ts, method, path.split("?", 1)[0], p.size))
        elif not fwd and pl.startswith(b"HTTP/") and f._pending:
            m = _STATUS_RE.match(pl)
            status = int(m.group(1)) if m else 0
            req_ts, method, path, req_bytes = f._pending.pop(0)
            tx = HttpTransaction(
                ts=req_ts,
                src=self.resolve(f.key.src_ip),
                dst=self.resolve(f.key.dst_ip),
                method=method, path=path, status=status,
                latency=p.ts - req_ts, req_bytes=req_bytes, resp_bytes=p.size,
                client_ip=f.key.src_ip,
            )
            f.http.append(tx)
            if self.on_http:
                self.on_http(tx, f)

    def _feed_h2(self, f: Flow, conn: H2Connection, p: PacketRecord) -> None:
        from_client = (p.src_ip, p.src_port) == conn.client
        was_desync = conn.desync or conn.d[True].tcp.broken or conn.d[False].tcp.broken
        for r in conn.feed(from_client, p.seq, p.payload, p.ts):
            cip, cport = conn.client
            sip, sport = (p.dst_ip, p.dst_port) if from_client else (p.src_ip, p.src_port)
            end = r.end_ts if r.end_ts is not None else p.ts
            tx = HttpTransaction(
                ts=r.ts, src=self.resolve(cip), dst=self.resolve(sip),
                method=r.method, path=r.path, status=0 if r.reset else (r.status or -1),   # -1: статус не виден (late join)
                latency=end - r.ts, req_bytes=r.req_bytes, resp_bytes=r.resp_bytes, client_ip=cip,
                protocol="grpc" if r.is_grpc else "h2", grpc_status=r.grpc_status,
            )
            f.http.append(tx)
            if self.on_http:
                self.on_http(tx, f)
        if not was_desync and (conn.desync or conn.d[True].tcp.broken or conn.d[False].tcp.broken):
            self.l7_stats["h2_desync"] += 1

    # ------------------------------------------------------------------
    def sweep(self, now: float) -> None:
        self._last_sweep = now
        expired = []
        for k, f in self.active.items():
            idle = now - f.last
            if k in self._closing and idle >= self.closing_timeout:
                expired.append((k, True))
            elif idle >= self.idle_timeout:
                expired.append((k, True))
            elif now - f.start >= self.active_timeout:
                expired.append((k, False))          # соединение живо — L7-состояние сохраняем
        for k, conn_over in expired:
            self._finish(k, conn_over)

    def _finish(self, k: tuple, conn_over: bool = True) -> None:
        f = self.active.pop(k, None)
        self._closing.discard(k)
        if conn_over:
            self.l7.pop(frozenset(((k[0], k[1]), (k[2], k[3]))), None)
            self._isn.pop((k[0], k[1], k[2], k[3]), None)
            self._isn.pop((k[2], k[3], k[0], k[1]), None)
            self._syn_client.pop(frozenset(((k[0], k[1]), (k[2], k[3]))), None)
        if f is None:
            return
        self.flows_completed += 1
        if self.on_flow_end:
            self.on_flow_end(f)

    def flush(self) -> None:
        for k in list(self.active):
            self._finish(k)
