"""Сопоставление IP-адресов сервисам и граф зависимостей микросервисов."""
from __future__ import annotations

import ipaddress
import json
from collections import defaultdict
from pathlib import Path


class ServiceMap:
    """IP -> имя сервиса.

    Источник: статический JSON, docker-compose (через `docker inspect`)
    или Kubernetes API (Pod IP -> label app) — последнее в планах.
    """

    def __init__(self, mapping: dict[str, str] | None = None,
                 internal_nets: tuple[str, ...] = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        self.mapping = dict(mapping or {})
        self._nets = [ipaddress.ip_network(n) for n in internal_nets]
        self._internal_cache: dict[str, bool] = {}

    @classmethod
    def from_json(cls, path: str | Path) -> "ServiceMap":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def is_internal(self, ip: str) -> bool:
        r = self._internal_cache.get(ip)
        if r is None:
            try:
                a = ipaddress.ip_address(ip)
                r = any(a in n for n in self._nets)
            except ValueError:
                r = False
            if len(self._internal_cache) < 200_000:      # ограничение памяти при флуде с подменой IP
                self._internal_cache[ip] = r
        return r

    def resolve(self, ip: str) -> str:
        name = self.mapping.get(ip)
        if name:
            return name
        return f"internal:{ip}" if self.is_internal(ip) else f"external:{ip}"

    def is_known(self, ip: str) -> bool:
        return ip in self.mapping


class ServiceGraph:
    """Граф взаимодействий сервисов (кто кого вызывает).

    В режиме обучения запоминает «нормальные» рёбра; после — рёбра, которых
    не было в базовой линии, считаются нарушением политики (lateral movement).

    Защита от загрязнения: ребро становится нормой («подтверждённым»), только если его
    наблюдали на протяжении не меньше min_span секунд периода обучения и его источник не
    попал под подозрение. Ребро, мелькнувшее коротким эпизодом (например, атака во время
    обучения), остаётся «неподтверждённым»: при повторе — алерт, но с пониженной важностью.
    """

    def __init__(self):
        self.edges: dict[tuple[str, str], dict] = defaultdict(lambda: {"flows": 0, "bytes": 0, "ports": set()})
        self.baseline: set[tuple[str, str, int]] = set()
        self.provisional: dict[tuple[str, str, int], dict] = {}
        self._seen: dict[tuple[str, str, int], list] = {}      # ребро -> [первый ts, последний ts, число наблюдений]

    def observe(self, src: str, dst: str, port: int, nbytes: int) -> None:
        e = self.edges[(src, dst)]
        e["flows"] += 1
        e["bytes"] += nbytes
        e["ports"].add(port)

    def touch(self, src: str, dst: str, port: int, t0: float, t1: float | None = None) -> None:
        """Свидетельство активности ребра в период обучения (соединение, вызов, поток)."""
        e = self._seen.get((src, dst, port))
        t1 = t0 if t1 is None else t1
        if e is None:
            self._seen[(src, dst, port)] = [t0, t1, 1]
        else:
            e[0], e[1], e[2] = min(e[0], t0), max(e[1], t1), e[2] + 1

    def add_bytes(self, src: str, dst: str, nbytes: int) -> None:
        if (src, dst) in self.edges:
            self.edges[(src, dst)]["bytes"] += nbytes

    def freeze_baseline(self, min_span: float = 0.0, suspicious: set[str] = frozenset()) -> None:
        self.baseline, self.provisional = set(), {}
        for (s, d), e in self.edges.items():
            for p in e["ports"]:
                first, last, n = self._seen.get((s, d, p), (0.0, 0.0, 0))
                # внешние клиенты приходят и уходят — для них граф не используется (см. PolicyDetector)
                if not s.startswith("external") and (s in suspicious or (min_span > 0 and last - first < min_span)):
                    self.provisional[(s, d, p)] = {"span_s": round(last - first, 2), "observations": n,
                                                   "suspicious_source": s in suspicious}
                else:
                    self.baseline.add((s, d, p))

    def is_allowed(self, src: str, dst: str, port: int) -> bool:
        return (src, dst, port) in self.baseline

    def is_provisional(self, src: str, dst: str, port: int) -> bool:
        return (src, dst, port) in self.provisional

    def to_dict(self) -> dict:
        return {
            "nodes": sorted({n for e in self.edges for n in e}),
            "edges": [
                {"src": s, "dst": d, "flows": e["flows"], "bytes": e["bytes"], "ports": sorted(e["ports"])}
                for (s, d), e in sorted(self.edges.items())
            ],
            "unconfirmed": [{"src": s, "dst": d, "port": p, **info}
                            for (s, d, p), info in sorted(self.provisional.items())],
        }
