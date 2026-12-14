"""Оценка производительности: задержки, пропускная способность, ошибки по рёбрам
графа сервисов (src -> dst) + обнаружение деградации относительно базовой линии."""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Callable, Optional

import numpy as np

from .models import Alert, HttpTransaction


def _pct(values, q):
    return float(np.percentile(values, q)) if len(values) else 0.0


class PerformanceAnalyzer:
    def __init__(
        self,
        window: float = 10.0,
        eval_interval: float = 5.0,
        degradation_factor: float = 3.0,
        sigma: float = 4.0,
        min_samples: int = 10,
        cooldown: float = 30.0,
        robust: bool = True,
        on_alert: Optional[Callable[[Alert], None]] = None,
    ):
        self.window = window
        self.eval_interval = eval_interval
        self.degradation_factor = degradation_factor
        self.sigma = sigma
        self.min_samples = min_samples
        self.cooldown = cooldown
        self.robust = robust
        self.on_alert = on_alert

        self._win: dict[tuple, deque] = defaultdict(deque)        # edge -> (ts, lat, status, bytes)
        self.totals: dict[tuple, dict] = defaultdict(lambda: {"count": 0, "errors": 0, "bytes": 0, "lat": []})
        self._baseline_p95: dict[tuple, list] = defaultdict(list)
        self._baseline_err: dict[tuple, list] = defaultdict(list)
        self.baseline: dict[tuple, dict] = {}
        self.learning = True
        self._last_eval = None
        self._last_alert: dict[tuple, float] = {}
        self.timeseries: list[dict] = []
        self._degraded: dict[tuple, float] = {}

    # ------------------------------------------------------------------
    @staticmethod
    def _node(name: str) -> str:
        # внешние клиенты агрегируются в одну вершину, иначе ребро на каждый IP
        return "external" if name.startswith("external:") else name

    def observe(self, tx: HttpTransaction) -> None:
        edge = (self._node(tx.src), self._node(tx.dst))
        self._win[edge].append((tx.ts, tx.latency, tx.is_error, tx.req_bytes + tx.resp_bytes))
        t = self.totals[edge]
        t["count"] += 1
        t["errors"] += tx.is_error
        t["bytes"] += tx.req_bytes + tx.resp_bytes
        t["lat"].append(tx.latency)

    def tick(self, now: float) -> None:
        if self._last_eval is None:
            self._last_eval = now
            return
        if now - self._last_eval < self.eval_interval:
            return
        self._last_eval = now
        checks = []
        for edge, dq in self._win.items():
            while dq and dq[0][0] < now - self.window:
                dq.popleft()
            if len(dq) < self.min_samples:
                continue
            lats = [x[1] for x in dq]
            err = sum(1 for x in dq if x[2]) / len(dq)
            p95 = _pct(lats, 95)
            rps = len(dq) / self.window
            self.timeseries.append({"t": now, "src": edge[0], "dst": edge[1], "p50": _pct(lats, 50),
                                    "p95": p95, "p99": _pct(lats, 99), "rps": rps, "err": err})
            if self.learning:
                self._baseline_p95[edge].append(p95)
                self._baseline_err[edge].append(err)
            else:
                checks.append((edge, p95, err))
        # сначала обновляем множество деградировавших рёбер целиком, затем генерируем алерты —
        # иначе подсказка о первопричине зависит от порядка обхода рёбер
        for edge, p95, _ in checks:
            if self._is_degraded(edge, p95):
                self._degraded[edge] = now
            else:
                self._degraded.pop(edge, None)
        for edge, p95, err in checks:
            self._check(edge, now, p95, err)

    def freeze_baseline(self) -> None:
        for edge, vals in self._baseline_p95.items():
            errs = self._baseline_err[edge]
            if self.robust:
                # медиана и MAD не сдвигаются, пока сбой занимает меньше половины периода обучения;
                # 1.4826·MAD — оценка σ, совпадающая со стандартным отклонением для нормального распределения
                center = float(np.median(vals))
                spread = 1.4826 * float(np.median(np.abs(np.asarray(vals) - center)))
                err = float(np.median(errs))
            else:
                center, spread, err = float(np.mean(vals)), float(np.std(vals)), float(np.mean(errs))
            self.baseline[edge] = {"p95_center": center, "p95_spread": spread, "err_mean": err}
        self.learning = False

    def limit(self, edge) -> float | None:
        b = self.baseline.get(edge)
        if not b:
            return None
        return max(b["p95_center"] * self.degradation_factor, b["p95_center"] + self.sigma * b["p95_spread"])

    def _is_degraded(self, edge, p95) -> bool:
        lim = self.limit(edge)
        return lim is not None and p95 > lim

    def _check(self, edge, now, p95, err) -> None:
        b = self.baseline.get(edge)
        if not b:
            return
        limit = self.limit(edge)
        degraded = p95 > limit
        if degraded and now - self._last_alert.get((edge, "lat"), -1e9) >= self.cooldown:
            self._last_alert[(edge, "lat")] = now
            root = self._root_cause_hint(now)
            self._emit(Alert(
                ts=now, kind="latency_degradation", severity="high", category="performance",
                src=edge[0], dst=edge[1], detector="PerformanceAnalyzer",
                description=(f"p95 задержки {p95 * 1000:.0f} мс при норме {b['p95_center'] * 1000:.0f} мс "
                             f"(порог {limit * 1000:.0f} мс). Вероятный источник: {root}"),
                score=p95 / max(b["p95_center"], 1e-6),
            ))
        if err > b["err_mean"] + 0.10 and now - self._last_alert.get((edge, "err"), -1e9) >= self.cooldown:
            self._last_alert[(edge, "err")] = now
            self._emit(Alert(
                ts=now, kind="error_rate_spike", severity="medium", category="performance",
                src=edge[0], dst=edge[1], detector="PerformanceAnalyzer",
                description=f"Доля 5xx {err:.0%} при норме {b['err_mean']:.1%}", score=err,
            ))

    def _root_cause_hint(self, now: float) -> str:
        """Сервис, у которого деградировал входящий вызов, но не исходящие — кандидат в источник."""
        active = [e for e, t in self._degraded.items() if now - t <= self.eval_interval]
        srcs = {s for s, _ in active}
        cands = sorted({d for _, d in active if d not in srcs})
        return ", ".join(cands) if cands else "не определён"

    def _emit(self, a: Alert) -> None:
        if self.on_alert:
            self.on_alert(a)

    # ------------------------------------------------------------------
    def summary(self) -> list[dict]:
        out = []
        for (src, dst), t in sorted(self.totals.items()):
            lat = t["lat"]
            out.append({
                "src": src, "dst": dst, "requests": t["count"],
                "error_rate": t["errors"] / t["count"] if t["count"] else 0.0,
                "p50_ms": _pct(lat, 50) * 1000, "p95_ms": _pct(lat, 95) * 1000, "p99_ms": _pct(lat, 99) * 1000,
                "bytes": t["bytes"],
            })
        return out
