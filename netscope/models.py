"""Базовые структуры данных модуля NetScope."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .l7 import GRPC_AUTH_ERRORS, GRPC_NAMES, GRPC_SERVER_ERRORS

BENIGN = "BENIGN"


@dataclass(slots=True)
class PacketRecord:
    """Нормализованное представление пакета.

    Источник может быть любым: живой захват (Scapy), PCAP-файл или симулятор.
    Дальше по конвейеру работает только с этой структурой.
    """
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str = "TCP"          # TCP / UDP
    size: int = 60              # байт на проводе
    flags: str = ""             # флаги TCP в нотации Scapy: S, SA, A, PA, FA, R ...
    payload: bytes = b""
    label: str = BENIGN         # разметка (есть только у размеченных наборов данных)
    seq: int = -1               # TCP sequence number (-1 — неизвестен, например в симуляторе)


@dataclass(slots=True)
class HttpTransaction:
    """HTTP запрос-ответ между двумя сервисами, восстановленный из TCP-потока."""
    ts: float
    src: str
    dst: str
    method: str
    path: str
    status: int
    latency: float              # секунды
    req_bytes: int = 0
    resp_bytes: int = 0
    client_ip: str = ""
    protocol: str = "http/1.1"  # http/1.1 | h2 | grpc
    grpc_status: Optional[int] = None

    @property
    def is_error(self) -> bool:
        """Сбой на стороне сервера: HTTP 5xx, сброс запроса или серверный код gRPC."""
        return self.status >= 500 or self.status == 0 or (self.grpc_status is not None
                                                          and self.grpc_status in GRPC_SERVER_ERRORS)

    @property
    def auth_failed(self) -> bool:
        return self.status in (401, 403) or self.grpc_status in GRPC_AUTH_ERRORS

    @property
    def code(self) -> str:
        if self.grpc_status is not None:
            return "grpc_" + GRPC_NAMES.get(self.grpc_status, str(self.grpc_status))
        if self.status < 0:
            return "unknown"
        return f"{self.status // 100}xx" if self.status else "reset"


@dataclass(slots=True)
class Alert:
    ts: float
    kind: str                   # port_scan, syn_flood, brute_force, ...
    severity: str               # low / medium / high / critical
    category: str               # security / performance
    src: str
    dst: str
    detector: str
    description: str
    score: float = 0.0

    def to_dict(self) -> dict:
        return {
            "ts": round(self.ts, 3), "kind": self.kind, "severity": self.severity,
            "category": self.category, "src": self.src, "dst": self.dst,
            "detector": self.detector, "description": self.description,
            "score": round(self.score, 4),
        }


@dataclass(slots=True)
class FlowKey:
    """Ключ двунаправленного потока; направление задаёт инициатор (первый пакет)."""
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    proto: str

    def as_tuple(self) -> tuple:
        return (self.src_ip, self.src_port, self.dst_ip, self.dst_port, self.proto)


@dataclass
class Flow:
    key: FlowKey
    start: float
    last: float
    fwd_pkts: int = 0
    bwd_pkts: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    syn: int = 0
    synack: int = 0
    fin: int = 0
    rst: int = 0
    psh: int = 0
    handshake_rtt: Optional[float] = None
    _syn_ts: Optional[float] = None
    # инкрементальные суммы для mean/std (O(1) памяти на поток)
    _sz_sum: float = 0.0
    _sz_sq: float = 0.0
    _iat_n: int = 0
    _iat_sum: float = 0.0
    _iat_sq: float = 0.0
    _prev_ts: Optional[float] = None
    labels: dict = field(default_factory=dict)
    http: list = field(default_factory=list)          # HttpTransaction
    _pending: list = field(default_factory=list)      # (ts, method, path, bytes)

    @property
    def label(self) -> str:
        attacks = {k: v for k, v in self.labels.items() if k != BENIGN}
        if attacks:
            return max(attacks, key=attacks.get)
        return BENIGN

    @property
    def duration(self) -> float:
        return max(self.last - self.start, 0.0)
