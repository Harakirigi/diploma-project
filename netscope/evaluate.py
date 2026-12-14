"""Эксперимент: симуляция размеченного трафика -> конвейер -> метрики качества и графики."""
from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

from .models import BENIGN
from .pipeline import Pipeline
from .service_map import ServiceMap
from .simulator import Scenario, TrafficSimulator

EXPECTED = {
    "PortScan": {"port_scan"},
    "BruteForce": {"brute_force"},
    "SYN-Flood": {"syn_flood"},
    "LatencyIncident(payments)": {"latency_degradation"},
    "LateralMovement": {"lateral_movement", "unknown_host"},
}
GRACE = 20.0   # алерт засчитывается, если пришёл не позже конца события + GRACE


def _match_event(a, events):
    for ev in events:
        if ev["start"] <= a.ts <= ev["end"] + GRACE:
            return ev
    return None


def run_experiment(scenario: Scenario | None = None, algorithm: str = "autoencoder",
                   packets=None, sim: TrafficSimulator | None = None,
                   pipe_kwargs: dict | None = None) -> tuple[dict, Pipeline, TrafficSimulator]:
    sc = scenario or Scenario()
    t = time.perf_counter()
    if packets is None:
        sim = TrafficSimulator(sc)
        packets = sim.generate()
    gen_time = time.perf_counter() - t
    pipe = Pipeline(ServiceMap(sim.service_map()), entrypoints={"gateway"}, learning_seconds=sc.learning,
                    ml_algorithm=algorithm, **(pipe_kwargs or {}))
    pipe.run(packets)

    # ---------- уровень событий (инцидентов) ----------
    events = []
    for ev in sc.events:
        rel = [a for a in pipe.alerts if ev["start"] <= a.ts <= ev["end"] + GRACE]
        rule_hits = [a for a in rel if a.kind in EXPECTED.get(ev["name"], set())]
        ml_hits = [a for a in rel if a.detector.startswith("ML:")]
        first_rule = min((a.ts for a in rule_hits), default=None)
        first_ml = min((a.ts for a in ml_hits), default=None)
        firsts = [x for x in (first_rule, first_ml) if x is not None]
        events.append({
            "event": ev["name"], "category": ev["category"], "start": ev["start"], "end": ev["end"],
            "detected_rules": first_rule is not None, "detected_ml": first_ml is not None,
            "detected": bool(firsts),
            "delay_s": round(min(firsts) - ev["start"], 2) if firsts else None,
            "delay_rules_s": round(first_rule - ev["start"], 2) if first_rule else None,
            "delay_ml_s": round(first_ml - ev["start"], 2) if first_ml else None,
        })
    test_alerts = [a for a in pipe.alerts if a.ts >= sc.learning and a.category != "system"]
    false_alerts = [a for a in test_alerts if _match_event(a, sc.events) is None]
    # длительность «чистого» тестового периода = тест минус объединение окон событий
    covered, cur = 0.0, None
    for lo, hi in sorted((max(e["start"], sc.learning), min(e["end"] + GRACE, sc.duration)) for e in sc.events):
        if cur is None or lo > cur[1]:
            if cur:
                covered += cur[1] - cur[0]
            cur = [lo, hi]
        else:
            cur[1] = max(cur[1], hi)
    if cur:
        covered += cur[1] - cur[0]
    benign_test_minutes = (sc.duration - sc.learning - covered) / 60

    # ---------- уровень потоков (ML) ----------
    fr = pipe.flow_results
    y = np.array([r["label"] != BENIGN for r in fr], dtype=int)
    yp = np.array([r["pred"] for r in fr])
    sc_ = np.array([r["score"] for r in fr])
    tp = int(((y == 1) & (yp == 1)).sum()); fp = int(((y == 0) & (yp == 1)).sum())
    fn = int(((y == 1) & (yp == 0)).sum()); tn = int(((y == 0) & (yp == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    # FPR без потоков периода деградации производительности (они аномальны, но не являются атакой)
    perf_ev = [e for e in sc.events if e["category"] == "performance"]
    outside = np.array([not any(e["start"] <= r["ts"] <= e["end"] + GRACE for e in perf_ev) for r in fr])
    ben_out = (y == 0) & outside
    fpr_out = float(yp[ben_out].mean()) if ben_out.any() else 0.0
    per_label = defaultdict(Counter)
    for r in fr:
        per_label[r["label"]][r["pred"]] += 1

    metrics = {
        "scenario": {"duration_s": sc.duration, "learning_s": sc.learning, "rps": sc.rps, "seed": sc.seed},
        "traffic": {
            "packets": pipe.stats["packets"], "megabytes": round(pipe.stats["bytes"] / 1e6, 1),
            "flows": pipe.stats["flows"], "http_transactions": pipe.stats["http"],
            "train_flows": pipe.stats["train_flows"],
            "packets_by_label": dict(Counter(p.label for p in packets)),
        },
        "throughput": {"packets_per_s": round(pipe.throughput_pps), "processing_s": round(pipe.proc_time, 2),
                       "generation_s": round(gen_time, 2)},
        "events": events,
        "events_detected": f"{sum(e['detected'] for e in events)}/{len(events)}",
        "alerts_total": len(pipe.alerts),
        "alerts_test": len(test_alerts),
        "false_alerts": len(false_alerts),
        "false_alerts_per_benign_minute": round(len(false_alerts) / max(benign_test_minutes, 1e-9), 2),
        "ml_algorithm": pipe.ml.name,
        "ml_flow_level": {
            "precision": round(prec, 4), "recall": round(rec, 4),
            "f1": round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0.0,
            "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0,
            "fpr_outside_perf_incident": round(fpr_out, 4),
            "roc_auc": round(float(roc_auc_score(y, sc_)), 4) if 0 < y.sum() < len(y) else None,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "recall_by_label": {k: round(v[1] / (v[0] + v[1]), 4) for k, v in per_label.items()},
        },
        "performance_edges": pipe.perf.summary(),
        "service_graph": pipe.graph.to_dict(),
    }
    return metrics, pipe, sim


# ---------------------------------------------------------------------------
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
BLUE, ORANGE, RED = "#257de0", "#f47230", "#d03b3b"


def _style(ax):
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#bbbbbb")
    ax.tick_params(colors=INK2, labelsize=9)


SHORT = {"PortScan": "скан", "BruteForce": "подбор пароля", "SYN-Flood": "SYN-флуд",
         "LatencyIncident(payments)": "задержка", "LateralMovement": "lateral"}


def _shade_events(ax, events, ymax):
    for i, ev in enumerate(events):
        ax.axvspan(ev["start"], ev["end"], color="#f2f2f2", zorder=0)
        y = ymax * (1.0 if i % 2 == 0 else 1.45)
        ax.text((ev["start"] + ev["end"]) / 2, y, SHORT.get(ev["name"], ev["name"]), ha="center",
                va="bottom", fontsize=8, color=INK2)


def make_figures(metrics: dict, pipe: Pipeline, sim: TrafficSimulator, out: Path) -> list[Path]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out.mkdir(parents=True, exist_ok=True)
    sc = sim.sc
    files = []

    # 1. Трафик во времени + алерты
    ts = np.array([p.ts for p in sim.pkts])
    bins = np.arange(0, sc.duration + 1, 1.0)
    pps, _ = np.histogram(ts, bins)
    fig, ax = plt.subplots(figsize=(10, 3.6), dpi=160)
    _style(ax)
    ax.plot(bins[:-1], pps, color=BLUE, linewidth=1.6)
    ax.set_yscale("log")
    ymax = pps.max() * 1.6
    _shade_events(ax, sc.events, ymax)
    ax.axvspan(0, sc.learning, color="#eaf2fc", zorder=0)
    ax.text(sc.learning / 2, ymax, "базовая линия (обучение)", ha="center", va="bottom", fontsize=8, color=INK2)
    for a in pipe.alerts:
        if a.ts >= sc.learning:
            ax.plot([a.ts], [pps.min() * 0.7], marker="v", color=RED if a.category == "security" else ORANGE,
                    markersize=7, markeredgecolor="white", markeredgewidth=1, clip_on=False)
    ax.set_xlim(0, sc.duration)
    ax.set_ylim(pps.min() * 0.55, ymax * 2.2)
    ax.set_xlabel("время, с", color=INK2, fontsize=9)
    ax.set_ylabel("пакетов/с (лог. шкала)", color=INK2, fontsize=9)
    ax.set_title("Трафик и алерты NetScope (▼ красный — угроза, ▼ оранжевый — производительность)",
                 loc="left", fontsize=10, color=INK)
    fig.tight_layout()
    f = out / "timeline.png"; fig.savefig(f); plt.close(fig); files.append(f)

    # 2. p95 задержки orders -> payments
    pts = [r for r in pipe.perf.timeseries if r["src"] == "orders" and r["dst"] == "payments"]
    fig, ax = plt.subplots(figsize=(10, 3.2), dpi=160)
    _style(ax)
    x = [r["t"] for r in pts]; y = [r["p95"] * 1000 for r in pts]
    ax.plot(x, y, color=BLUE, linewidth=2, marker="o", markersize=3.5)
    limit = pipe.perf.limit(("orders", "payments"))
    if limit:
        limit *= 1000
        ax.axhline(limit, color=ORANGE, linewidth=1.5, linestyle="--")
        ax.text(5, limit * 1.04, f"порог деградации {limit:.0f} мс", color=INK2, fontsize=8)
    ev = next(e for e in sc.events if e["category"] == "performance")
    ax.axvspan(ev["start"], ev["end"], color="#f2f2f2", zorder=0)
    ax.text((ev["start"] + ev["end"]) / 2, max(y) * 1.02, "инцидент: payments ×10", ha="center", fontsize=8, color=INK2)
    ax.set_xlim(0, sc.duration)
    ax.set_xlabel("время, с", color=INK2, fontsize=9)
    ax.set_ylabel("p95, мс", color=INK2, fontsize=9)
    ax.set_title("p95 задержки вызова orders → payments (окно 10 с)", loc="left", fontsize=10, color=INK)
    fig.tight_layout()
    f = out / "latency_p95.png"; fig.savefig(f); plt.close(fig); files.append(f)

    # 3. Распределение аномальности потоков
    fr = pipe.flow_results
    s_b = np.array([r["score"] for r in fr if r["label"] == BENIGN])
    s_a = np.array([r["score"] for r in fr if r["label"] != BENIGN])
    fig, ax = plt.subplots(figsize=(10, 3.2), dpi=160)
    _style(ax)
    lo = max(min(s_b.min(), s_a.min()), 1e-6)
    edges = np.logspace(np.log10(lo), np.log10(max(s_b.max(), s_a.max())), 60)
    ax.set_xscale("log")
    ax.hist(s_b, bins=edges, color=BLUE, alpha=0.85, label=f"норма ({len(s_b)} потоков)", edgecolor="white", linewidth=0.5)
    ax.hist(s_a, bins=edges, color=ORANGE, alpha=0.85, label=f"атака ({len(s_a)} потоков)", edgecolor="white", linewidth=0.5)
    ax.axvline(pipe.ml.threshold, color=INK, linewidth=1.2, linestyle="--")
    ax.text(pipe.ml.threshold, ax.get_ylim()[1] * 0.9, " порог", fontsize=8, color=INK)
    ax.set_yscale("log")
    ax.set_xlabel(f"оценка аномальности ({pipe.ml.name}, лог. шкала)", color=INK2, fontsize=9)
    ax.set_ylabel("число потоков", color=INK2, fontsize=9)
    ax.legend(frameon=False, fontsize=9)
    ax.set_title("Разделимость нормальных и атакующих потоков", loc="left", fontsize=10, color=INK)
    fig.tight_layout()
    f = out / "ml_scores.png"; fig.savefig(f); plt.close(fig); files.append(f)
    return files


def write_report(metrics: dict, pipe: Pipeline, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "alerts.json").write_text(json.dumps([a.to_dict() for a in pipe.alerts], ensure_ascii=False, indent=2),
                                     encoding="utf-8")
    m = metrics
    lines = ["# Отчёт эксперимента NetScope", "",
             f"Пакетов: **{m['traffic']['packets']}**, потоков: **{m['traffic']['flows']}**, "
             f"HTTP-транзакций: **{m['traffic']['http_transactions']}**.",
             f"Скорость обработки: **{m['throughput']['packets_per_s']} пакетов/с** (1 ядро, Python).", "",
             "## Инциденты", "", "| Событие | Обнаружено | Правила, с | ML, с |", "|---|---|---|---|"]
    for e in m["events"]:
        lines.append(f"| {e['event']} | {'да' if e['detected'] else 'нет'} | "
                     f"{e['delay_rules_s'] if e['delay_rules_s'] is not None else '—'} | "
                     f"{e['delay_ml_s'] if e['delay_ml_s'] is not None else '—'} |")
    ml = m["ml_flow_level"]
    lines += ["", f"Ложных алертов вне инцидентов: **{m['false_alerts']}** "
                  f"({m['false_alerts_per_benign_minute']} в минуту нормального трафика).", "",
              f"## ML ({m['ml_algorithm']}), уровень потоков", "",
              f"Precision {ml['precision']}, Recall {ml['recall']}, F1 {ml['f1']}, FPR {ml['fpr']} "
              f"(вне инцидента производительности {ml['fpr_outside_perf_incident']}), ROC-AUC {ml['roc_auc']}", "",
              "| Класс | Доля обнаруженных потоков |", "|---|---|"]
    for k, v in ml["recall_by_label"].items():
        lines.append(f"| {k} | {v:.1%} |")
    lines += ["", "## Производительность по рёбрам графа", "",
              "| src → dst | запросов | p50, мс | p95, мс | p99, мс | ошибки |", "|---|---|---|---|---|---|"]
    for e in m["performance_edges"]:
        lines.append(f"| {e['src']} → {e['dst']} | {e['requests']} | {e['p50_ms']:.1f} | {e['p95_ms']:.1f} | "
                     f"{e['p99_ms']:.1f} | {e['error_rate']:.1%} |")
    lines += ["", "## Алерты", ""]
    for a in pipe.alerts:
        lines.append(f"- `{a.ts:7.1f}s` **{a.kind}** [{a.severity}] {a.src} → {a.dst}: {a.description}")
    f = out / "report.md"
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return f


def compare_models(seeds=(7, 11, 23), algorithms=("iforest", "lof", "ocsvm", "autoencoder")) -> list[dict]:
    """Сравнение алгоритмов на одинаковых данных (несколько сидов симуляции)."""
    rows = []
    for seed in seeds:
        sc = Scenario(seed=seed)
        sim = TrafficSimulator(sc)
        packets = sim.generate()
        for algo in algorithms:
            m, pipe, _ = run_experiment(sc, algo, packets=packets, sim=sim)
            ml = m["ml_flow_level"]
            rows.append({"seed": seed, "algorithm": m["ml_algorithm"], **{k: ml[k] for k in
                         ("precision", "recall", "f1", "fpr", "roc_auc")},
                         "recall_by_label": ml["recall_by_label"], "events_detected": m["events_detected"],
                         "false_alerts": m["false_alerts"], "pps": m["throughput"]["packets_per_s"]})
    return rows


def summarize_comparison(rows: list[dict]) -> list[dict]:
    out = []
    for algo in dict.fromkeys(r["algorithm"] for r in rows):
        rs = [r for r in rows if r["algorithm"] == algo]
        agg = {"algorithm": algo, "runs": len(rs)}
        for k in ("precision", "recall", "f1", "fpr", "roc_auc", "pps"):
            v = np.array([r[k] for r in rs], dtype=float)
            agg[k] = round(float(v.mean()), 4)
            agg[k + "_std"] = round(float(v.std()), 4)
        labels = sorted({l for r in rs for l in r["recall_by_label"]})
        agg["recall_by_label"] = {l: round(float(np.mean([r["recall_by_label"].get(l, 0) for r in rs])), 4)
                                  for l in labels}
        out.append(agg)
    return out


# ---------------------------------------------------------------------------
# Устойчивость к загрязнению базовой линии
# ---------------------------------------------------------------------------
def _ev(name, label, start, end, category="security"):
    return {"name": name, "label": label, "start": float(start), "end": float(end), "category": category}


TEST_EVENTS = [_ev("PortScan", "PortScan", 150, 160), _ev("BruteForce", "BruteForce", 175, 215),
               _ev("SYN-Flood", "DoS-SYN", 225, 235),
               _ev("LatencyIncident(payments)", BENIGN, 245, 275, "performance"),
               _ev("LateralMovement", "LateralMovement", 285, 290)]

# что происходит в первые 120 с (период обучения); после обучения — всегда полный набор TEST_EVENTS
CONTAMINATION_LEVELS = {
    "L0 · чистое обучение": [],
    "L1 · подбор пароля + lateral": [_ev("BruteForce", "BruteForce", 60, 75),
                                     _ev("LateralMovement", "LateralMovement", 100, 105)],
    "L2 · + сканирование": [_ev("PortScan", "PortScan", 20, 30), _ev("BruteForce", "BruteForce", 60, 75),
                            _ev("LateralMovement", "LateralMovement", 100, 105)],
    "L3 · + SYN-флуд и сбой payments": [_ev("PortScan", "PortScan", 20, 30), _ev("BruteForce", "BruteForce", 35, 65),
                                         _ev("SYN-Flood", "DoS-SYN", 70, 80),
                                         _ev("LatencyIncident(payments)", BENIGN, 85, 115, "performance"),
                                         _ev("LateralMovement", "LateralMovement", 100, 105)],
}


def contamination_experiment(seeds=(7, 11, 23), levels: dict | None = None) -> list[dict]:
    """Атаки и сбой во время обучения: насколько деградирует обнаружение без защиты и с ней.

    Для каждого уровня загрязнения трафик генерируется один раз и прогоняется дважды —
    с robust_baseline=False и True. Оценивается только период после обучения, где
    повторяются все пять инцидентов.
    """
    rows = []
    for name, learn_events in (levels or CONTAMINATION_LEVELS).items():
        for seed in seeds:
            sc = Scenario(seed=seed, events=learn_events + TEST_EVENTS)
            sim = TrafficSimulator(sc)
            packets = sim.generate()
            for robust in (False, True):
                m, pipe, _ = run_experiment(sc, packets=packets, sim=sim, pipe_kwargs={"robust_baseline": robust})
                test_ev = [e for e in m["events"] if e["start"] >= sc.learning]
                all_lbl, used_lbl = pipe.train_labels
                share = lambda lbls: sum(l != BENIGN for l in lbls) / len(lbls) if lbls else 0.0
                lim = pipe.perf.limit(("orders", "payments"))
                rows.append({
                    "level": name, "seed": seed, "protection": robust,
                    "train_contamination": round(share(all_lbl), 4),
                    "train_contamination_used": round(share(used_lbl), 4),
                    "train_flows_excluded": pipe.stats["train_excluded"],
                    "ml_f1": m["ml_flow_level"]["f1"], "ml_fpr": m["ml_flow_level"]["fpr_outside_perf_incident"],
                    "latency_limit_ms": round(lim * 1000, 1) if lim else None,
                    "events_detected": sum(e["detected"] for e in test_ev),
                    "events_detected_rules": sum(e["detected_rules"] for e in test_ev),
                    "events_detected_ml": sum(e["detected_ml"] for e in test_ev),
                    "latency_incident_detected": next(e["detected_rules"] for e in test_ev
                                                      if e["category"] == "performance"),
                    "lateral_detected_by_graph": next(e["detected_rules"] for e in test_ev
                                                      if e["event"] == "LateralMovement"),
                    "false_alerts": m["false_alerts"],
                })
    return rows


def summarize_contamination(rows: list[dict]) -> list[dict]:
    out = []
    for level in dict.fromkeys(r["level"] for r in rows):
        for prot in (False, True):
            rs = [r for r in rows if r["level"] == level and r["protection"] == prot]
            agg = {"level": level, "protection": prot, "runs": len(rs)}
            for k in ("train_contamination", "train_contamination_used", "ml_f1", "ml_fpr", "latency_limit_ms",
                      "events_detected", "events_detected_rules", "events_detected_ml", "false_alerts"):
                agg[k] = round(float(np.mean([r[k] for r in rs])), 4)
            agg["ml_f1_min"] = round(min(r["ml_f1"] for r in rs), 4)
            for k in ("latency_incident_detected", "lateral_detected_by_graph"):
                agg[k] = f"{sum(r[k] for r in rs)}/{len(rs)}"
            out.append(agg)
    return out


def contamination_figure(summary: list[dict], out: Path) -> Path:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    levels = list(dict.fromkeys(r["level"] for r in summary))
    x = np.arange(len(levels))
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.6), dpi=160)
    for ax, key, title, fmt in ((axes[0], "ml_f1", "F1 ML-модели после обучения", "{:.2f}"),
                                (axes[1], "latency_limit_ms", "Порог тревоги по задержке orders → payments, мс",
                                 "{:.0f}")):
        _style(ax)
        for i, (prot, color, lab) in enumerate(((False, ORANGE, "без защиты"), (True, BLUE, "с защитой"))):
            vals = [next(r[key] for r in summary if r["level"] == lv and r["protection"] == prot) for lv in levels]
            bars = ax.bar(x + (i - 0.5) * 0.38, vals, width=0.36, color=color, label=lab)
            for b, v in zip(bars, vals):
                ax.text(b.get_x() + b.get_width() / 2, b.get_height(), fmt.format(v), ha="center", va="bottom",
                        fontsize=7.5, color=INK2)
        ax.set_xticks(x, [lv.split(" · ")[0] for lv in levels])
        ax.set_title(title, loc="left", fontsize=10, color=INK)
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper right", ncol=2, frameon=False, fontsize=9)
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    f = out / "contamination.png"
    fig.savefig(f); plt.close(fig)
    return f
