"""Конвейер анализа: пакет -> детекторы L3/L4 -> поток -> L7/HTTP -> метрики и алерты."""
from __future__ import annotations

import time
from collections import Counter, defaultdict, deque
from typing import Callable, Iterable, Optional

import numpy as np

from .detect import (BruteForceDetector, FlowAnomalyDetector, PolicyDetector,
                     PortScanDetector, SynFloodDetector)
from .flows import FlowAggregator, flow_features
from .models import BENIGN, Alert, Flow, HttpTransaction, PacketRecord
from .perf import PerformanceAnalyzer
from .service_map import ServiceGraph, ServiceMap


class Pipeline:
    """Два режима работы:

    * learning  — сбор базовой линии: граф сервисов, нормы задержек, обучение ML-модели потоков;
    * detection — потоковый анализ с генерацией алертов.

    Защита базовой линии от загрязнения (robust_baseline=True). Если во время обучения уже
    идёт атака, без защиты она станет «нормой». Поэтому:

    * правила (скан, SYN-флуд, подбор пароля) работают с первой секунды и не требуют обучения;
      их срабатывания в период обучения помечают источник как подозрительный, а атакованный
      сервис — как «на карантине» на время атаки. Эти потоки не попадают в обучение ML,
      рёбра подозрительного источника не становятся нормой графа;
    * ML-модель обучается дважды: после первого прохода отбрасывается доля ml_trim самых
      аномальных обучающих потоков (то, что правила не распознали);
    * норма задержки — медиана и MAD вместо среднего и σ (выдерживает сбой короче
      половины периода обучения);
    * ребро графа подтверждается, только если наблюдалось не меньше edge_min_span_frac
      периода обучения.
    """

    def __init__(self, smap: ServiceMap, entrypoints: set[str] | None = None,
                 learning_seconds: float = 120.0, ml_alert_cooldown: float = 30.0,
                 ml_fit_delay: float = 10.0, ml_algorithm: str = "autoencoder",
                 ml_min_flows: int = 3, ml_window: float = 10.0, ml_min_fraction: float = 0.05,
                 robust_baseline: bool = True, ml_trim: float = 0.02, edge_min_span_frac: float = 0.1,
                 quarantine_s: float = 60.0,
                 alert_sinks: Iterable[Callable[[Alert], None]] = ()):
        self.smap = smap
        self.learning_seconds = learning_seconds
        self.alerts: list[Alert] = []
        self._sinks = list(alert_sinks)

        self.graph = ServiceGraph()
        self.robust = robust_baseline
        self.edge_min_span = edge_min_span_frac * learning_seconds if robust_baseline else 0.0
        self.quarantine_s = quarantine_s
        self.suspicious: set[str] = set()                    # источники атак, замеченных при обучении
        self.quarantine: list[tuple[str, float, float]] = []  # (сервис, от, до): атакован при обучении
        self.perf = PerformanceAnalyzer(robust=robust_baseline, on_alert=self._alert)
        self.rules_pkt = [
            PortScanDetector(on_alert=self._alert),
            SynFloodDetector(on_alert=self._alert),
        ]
        self.policy = PolicyDetector(self.graph, entrypoints or set(), on_alert=self._alert)
        self.rules_pkt.append(self.policy)
        self.bruteforce = BruteForceDetector(smap, on_alert=self._alert)
        self.ml = FlowAnomalyDetector(algorithm=ml_algorithm, trim=ml_trim if robust_baseline else 0.0)
        self.flows = FlowAggregator(on_flow_end=self._on_flow, on_http=self._on_http,
                                    on_established=self._on_established, resolve=smap.resolve)

        self._train: list[tuple] = []          # (start, src, dst, разметка, признаки) периода обучения
        self.train_labels: tuple[list, list] = ([], [])   # разметка всех / использованных потоков (для оценки)
        self._t0: Optional[float] = None
        self.learn_end: Optional[float] = None
        self.ml_fit_delay = ml_fit_delay
        self.learning = True
        self.ml_alert_cooldown = ml_alert_cooldown
        self._ml_last: dict = {}
        # агрегация: алерт, если на ребре за ml_window секунд >= ml_min_flows аномальных потоков
        # И их доля среди всех потоков ребра >= ml_min_fraction (фон даёт ~1%, атака — десятки %)
        self.ml_min_flows, self.ml_window, self.ml_min_fraction = ml_min_flows, ml_window, ml_min_fraction
        self._ml_hits: dict = defaultdict(deque)
        self._ml_seen: dict = defaultdict(deque)
        self._ml_buf: list = []
        self.ml_batch = 512

        # результаты по потокам (для оценки качества)
        self.flow_results: list[dict] = []
        self.flow_X: list[list[float]] = []
        self.stats = Counter()
        self.proc_time = 0.0

    # ------------------------------------------------------------------
    def process(self, p: PacketRecord) -> None:
        t = time.perf_counter()
        if self._t0 is None:
            self._t0 = p.ts
            self.learn_end = p.ts + self.learning_seconds
        if self.learning and p.ts >= self.learn_end:
            self.end_learning()
        if not self.learning and not self.ml.fitted and p.ts >= self.learn_end + self.ml_fit_delay:
            self.fit_ml()
        self.stats["packets"] += 1
        self.stats["bytes"] += p.size
        for d in self.rules_pkt:
            d.on_packet(p, self.smap)
        self.flows.process(p)
        self.perf.tick(p.ts)
        self.proc_time += time.perf_counter() - t

    def run(self, packets: Iterable[PacketRecord]) -> "Pipeline":
        for p in packets:
            self.process(p)
        self.flows.flush()
        if not self.ml.fitted and not self.learning:
            self.fit_ml()
        self._score_batch()
        return self

    def end_learning(self) -> None:
        """Конец базовой линии. ML обучается чуть позже (ml_fit_delay), когда завершатся
        потоки, начавшиеся до границы, — иначе в обучение попадут обрезанные потоки."""
        self.learning = False
        self.graph.freeze_baseline(min_span=self.edge_min_span, suspicious=self.suspicious)
        self.perf.freeze_baseline()
        self.policy.enabled = True
        self.stats["unconfirmed_edges"] = len(self.graph.provisional)
        if self.suspicious or self.quarantine:
            parts = []
            if self.suspicious:
                parts.append("подозрительные источники: " + ", ".join(sorted(self.suspicious)))
            if self.quarantine:
                parts.append("атакованные сервисы: " + ", ".join(sorted({q[0] for q in self.quarantine})))
            self._alert(Alert(
                ts=self.learn_end, kind="baseline_contaminated", severity="medium", category="system",
                src="netscope", dst="-", detector="Pipeline",
                description="во время обучения сработали правила, базовая линия может быть загрязнена ("
                            + "; ".join(parts) + "). Этот трафик исключён из нормы; рекомендуется переобучение",
            ))

    def _is_clean(self, start: float, src: str, dst: str) -> bool:
        if src in self.suspicious:
            return False
        return not any(d == dst and lo <= start <= hi for d, lo, hi in self.quarantine)

    def fit_ml(self) -> None:
        used = [t for t in self._train if not self.robust or self._is_clean(t[0], t[1], t[2])]
        X = [t[4] for t in used]
        self.train_labels = ([t[3] for t in self._train], [t[3] for t in used])
        self.stats["train_flows"] = len(X)
        self.stats["train_excluded"] = len(self._train) - len(X)
        if len(X) >= 50:
            self.ml.fit(np.asarray(X))
            self.stats["train_trimmed"] = self.ml.trimmed
            self._score_batch()

    # ------------------------------------------------------------------
    def _on_established(self, f: Flow) -> None:
        """Ребро графа фиксируется при установлении TCP-соединения (SYN-ACK), а не при его
        закрытии: keep-alive-соединения между сервисами живут дольше периода обучения."""
        k = f.key
        src, dst = self.smap.resolve(k.src_ip), self.smap.resolve(k.dst_ip)
        self.graph.observe(src, dst, k.dst_port, 0)
        if self.learning:
            self.graph.touch(src, dst, k.dst_port, f.last)

    def _on_http(self, tx: HttpTransaction, flow: Flow) -> None:
        self.stats["http"] += 1
        if self.learning:
            # вызовы подтверждают ребро и для долгоживущих соединений (keep-alive, gRPC)
            self.graph.touch(tx.src, tx.dst, flow.key.dst_port, tx.ts)
        self.perf.observe(tx)
        self.bruteforce.on_http(tx)

    def _on_flow(self, f: Flow) -> None:
        self.stats["flows"] += 1
        k = f.key
        src, dst = self.smap.resolve(k.src_ip), self.smap.resolve(k.dst_ip)
        feats = flow_features(f)
        self.graph.add_bytes(src, dst, f.fwd_bytes + f.bwd_bytes)
        if f.start < self.learn_end:
            if self.learning:
                self.graph.touch(src, dst, k.dst_port, f.start, f.last)
            self._train.append((f.start, src, dst, f.label, feats))
            return
        # оценка батчами: вызов модели на каждый поток слишком дорог
        self._ml_buf.append((f, src, dst, feats))
        if not self.ml.fitted:
            return          # дождёмся обучения, потом оценим накопленное
        if len(self._ml_buf) >= self.ml_batch or f.last - self._ml_buf[0][0].last >= 1.0:
            self._score_batch()

    def _score_batch(self) -> None:
        if not self._ml_buf or not self.ml.fitted:
            return
        buf, self._ml_buf = self._ml_buf, []
        scores = self.ml.score(np.asarray([b[3] for b in buf]))
        for (f, src, dst, _), score in zip(buf, scores):  # _ = вектор признаков
            k = f.key
            score = float(score)
            is_anom = score > self.ml.threshold
            self.flow_results.append({"ts": f.start, "src": src, "dst": dst, "dst_port": k.dst_port,
                                      "label": f.label, "score": score, "pred": int(is_anom)})
            self.flow_X.append(_)
            bucket = (src if self.smap.is_known(k.src_ip) else "external", dst)
            seen = self._ml_seen[bucket]
            seen.append(f.last)
            while seen and seen[0] < f.last - self.ml_window:
                seen.popleft()
            if not is_anom:
                continue
            hits = self._ml_hits[bucket]
            hits.append(f.last)
            while hits and hits[0] < f.last - self.ml_window:
                hits.popleft()
            if len(hits) < self.ml_min_flows or len(hits) < self.ml_min_fraction * len(seen):
                continue
            if f.last - self._ml_last.get(bucket, -1e9) >= self.ml_alert_cooldown:
                self._ml_last[bucket] = f.last
                self._alert(Alert(
                    ts=f.last, kind="anomalous_flow", severity="medium", category="security",
                    src=src, dst=f"{dst}:{k.dst_port}", detector=f"ML:{self.ml.name}",
                    description=(f"{len(hits)} аномальных потоков за {self.ml_window:.0f} с "
                                 f"({len(hits) / len(seen):.0%} потоков ребра); пример: {f.fwd_pkts}/{f.bwd_pkts} пакетов, "
                                 f"{f.fwd_bytes}/{f.bwd_bytes} байт, {f.duration:.2f} с"),
                    score=score,
                ))

    def _alert(self, a: Alert) -> None:
        if self.learning and self.robust and a.category == "security":
            if a.kind in ("port_scan", "brute_force") or (a.kind == "syn_flood" and a.src != "external"):
                self.suspicious.add(a.src)
            if a.kind == "syn_flood":
                # подделанные адреса не перечислить — на карантин весь трафик к атакованному сервису
                self.quarantine.append((a.dst, a.ts - 5.0, a.ts + self.quarantine_s))
        self.alerts.append(a)
        for s in self._sinks:
            s(a)

    # ------------------------------------------------------------------
    @property
    def throughput_pps(self) -> float:
        return self.stats["packets"] / self.proc_time if self.proc_time else 0.0

    def labeled_flow_share(self) -> dict:
        return dict(Counter(r["label"] for r in self.flow_results))


__all__ = ["Pipeline", "BENIGN"]
