"""CLI NetScope.

    python -m netscope demo  [--out results]             эксперимент на размеченном симулированном трафике
    python -m netscope pcap  FILE --services map.json    анализ PCAP-файла
    python -m netscope live  --iface IFACE --services map.json [--port 9100]   онлайн-захват + API/Prometheus
"""
from __future__ import annotations

import argparse
import sys
import threading
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def _print_alert(a):
    print(f"[{a.ts:10.1f}] {a.severity.upper():8} {a.kind:20} {a.src} -> {a.dst}: {a.description}")


def cmd_demo(args):
    from .evaluate import make_figures, run_experiment, write_report
    from .simulator import Scenario

    sc = Scenario(duration=args.duration, rps=args.rps, seed=args.seed)
    metrics, pipe, sim = run_experiment(sc, args.algorithm)
    out = Path(args.out)
    report = write_report(metrics, pipe, out)
    figs = make_figures(metrics, pipe, sim, out / "figures")
    if args.pcap:
        from .capture import write_pcap
        n = write_pcap(sim.pkts, out / "sample.pcap", limit=args.pcap)
        print(f"PCAP: {out / 'sample.pcap'} ({n} пакетов)")
    for a in pipe.alerts:
        _print_alert(a)
    t = metrics["traffic"]; ml = metrics["ml_flow_level"]
    print(f"\nПакетов {t['packets']}, потоков {t['flows']}, HTTP {t['http_transactions']}, "
          f"скорость {metrics['throughput']['packets_per_s']} пак/с")
    print(f"Инцидентов обнаружено: {metrics['events_detected']}, ложных алертов: {metrics['false_alerts']}")
    print(f"ML: P={ml['precision']} R={ml['recall']} F1={ml['f1']} FPR={ml['fpr']} (вне perf-инцидента {ml['fpr_outside_perf_incident']}) AUC={ml['roc_auc']}")
    print(f"Отчёт: {report}\nГрафики: {', '.join(str(f) for f in figs)}")


def cmd_compare(args):
    import json

    from .evaluate import compare_models, summarize_comparison

    rows = compare_models()
    summary = summarize_comparison(rows)
    out = Path(args.out); out.mkdir(parents=True, exist_ok=True)
    (out / "model_comparison.json").write_text(json.dumps({"runs": rows, "summary": summary},
                                                          ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"{'алгоритм':16} {'Precision':>10} {'Recall':>8} {'F1':>8} {'FPR':>8} {'ROC-AUC':>8}")
    for r in summary:
        print(f"{r['algorithm']:16} {r['precision']:>10.3f} {r['recall']:>8.3f} {r['f1']:>8.3f} "
              f"{r['fpr']:>8.3f} {r['roc_auc']:>8.3f}   {r['recall_by_label']}")


def cmd_contamination(args):
    import json

    from .evaluate import contamination_experiment, contamination_figure, summarize_contamination

    rows = contamination_experiment()
    summary = summarize_contamination(rows)
    out = Path(args.out); out.mkdir(parents=True, exist_ok=True)
    (out / "contamination.json").write_text(json.dumps({"runs": rows, "summary": summary},
                                                       ensure_ascii=False, indent=2), encoding="utf-8")
    fig = contamination_figure(summary, out / "figures" if (out / "figures").exists() else out)
    print(f"{'уровень':34} {'защита':7} {'загрязн.':>8} {'после':>6} {'F1 ML':>6} {'порог,мс':>9} "
          f"{'событий':>7} {'правила':>7} {'ML':>4} {'задержка':>8} {'lateral':>7} {'ложн':>5}")
    for r in summary:
        print(f"{r['level']:34} {'да' if r['protection'] else 'нет':7} {r['train_contamination']:>8.1%} "
              f"{r['train_contamination_used']:>6.1%} {r['ml_f1']:>6.3f} {r['latency_limit_ms']:>9.0f} "
              f"{r['events_detected']:>7.1f} {r['events_detected_rules']:>7.1f} {r['events_detected_ml']:>4.1f} "
              f"{r['latency_incident_detected']:>8} {r['lateral_detected_by_graph']:>7} {r['false_alerts']:>5.1f}")
    print("График:", fig)


def _make_pipeline(args):
    from .pipeline import Pipeline
    from .service_map import ServiceMap

    smap = ServiceMap.from_json(args.services) if args.services else ServiceMap()
    return Pipeline(smap, entrypoints=set(args.entrypoints.split(",")), learning_seconds=args.learning,
                    alert_sinks=[_print_alert])


def cmd_pcap(args):
    from .capture import read_pcap

    pipe = _make_pipeline(args)
    pipe.run(read_pcap(args.file))
    print(f"\nПакетов {pipe.stats['packets']}, потоков {pipe.stats['flows']}, HTTP {pipe.stats['http']}")
    for e in pipe.perf.summary():
        print(f"  {e['src']:>12} -> {e['dst']:<12} n={e['requests']:<6} p95={e['p95_ms']:.1f} мс  ошибки={e['error_rate']:.1%}")


def cmd_live(args):
    import uvicorn

    from .capture import live_capture
    from .exporter import PrometheusExporter, attach_exporter, create_app

    pipe = _make_pipeline(args)
    exp = PrometheusExporter()
    attach_exporter(pipe, exp)
    lock = threading.Lock()

    def on_packet(p):
        with lock:
            pipe.process(p)

    th = threading.Thread(target=live_capture, kwargs={"callback": on_packet, "iface": args.iface}, daemon=True)
    th.start()
    print(f"Захват на {args.iface or 'интерфейсе по умолчанию'}; API: http://0.0.0.0:{args.port}/api/alerts, "
          f"метрики: /metrics")
    uvicorn.run(create_app(pipe, exp, lock), host="0.0.0.0", port=args.port, log_level="warning")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="netscope", description="Анализ трафика микросервисов")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="эксперимент на симулированном размеченном трафике")
    d.add_argument("--out", default="results")
    d.add_argument("--duration", type=float, default=300.0)
    d.add_argument("--rps", type=float, default=25.0)
    d.add_argument("--seed", type=int, default=7)
    d.add_argument("--pcap", type=int, default=0, help="сохранить первые N пакетов в PCAP")
    d.add_argument("--algorithm", default="autoencoder", choices=("autoencoder", "ocsvm", "lof", "iforest"))
    d.set_defaults(fn=cmd_demo)

    c = sub.add_parser("compare", help="сравнение ML-алгоритмов на нескольких сидах")
    c.add_argument("--out", default="results")
    c.set_defaults(fn=cmd_compare)

    k = sub.add_parser("contamination", help="устойчивость к атакам во время обучения (с защитой и без)")
    k.add_argument("--out", default="results")
    k.set_defaults(fn=cmd_contamination)

    for name, fn in (("pcap", cmd_pcap), ("live", cmd_live)):
        p = sub.add_parser(name)
        if name == "pcap":
            p.add_argument("file")
        else:
            p.add_argument("--iface", default=None)
            p.add_argument("--port", type=int, default=9100)
        p.add_argument("--services", help="JSON: {\"ip\": \"service\"}")
        p.add_argument("--entrypoints", default="gateway")
        p.add_argument("--learning", type=float, default=120.0)
        p.set_defaults(fn=fn)

    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
