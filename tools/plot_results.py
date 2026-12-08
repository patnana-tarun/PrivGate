#!/usr/bin/env python3
"""
plot_results.py
------------------------------------------------------------------------------
Turns the PrivGate measurement files into PNG plots for the README / video.
It only plots what the measurement scripts wrote; with no data it says so
and writes nothing (it never invents numbers).

  results/latency/*.json        tools/at5_latency.sh, one file per run:
                                {"scenario":"A","run":1,"lat_us":{"p50":..,
                                "p99":..,"max":..,"n":..}, ...}
  results/latency/*.csv         summary.csv (scenario,run,...,p50_us,p99_us,
                                max_us,...) or any CSV with scenario + p50/p99/
                                max columns (used if no JSON run files exist)
  results/fault/restarts.csv    privgw-sup --log: time_iso,restart_no,reason,
  (or --restarts FILE)          exit_status,downtime_ms

Output (results/plots/):
  latency_by_scenario.png   p50 / p99 / max per scenario A idle, B hog@10,
                            C hog@20, D hog@30: bar = mean of the runs,
                            error bar = min..max of the runs, dots = runs
  restart_downtime.png      downtime per restart, coloured by reason

    .venv/bin/python tools/plot_results.py
    .venv/bin/python tools/plot_results.py --latency-dir results/latency \\
        --restarts results/fault/restarts.csv --out results/plots

Needs matplotlib (installed in the repo's .venv). Exit 0 also when there
is nothing to plot yet.
------------------------------------------------------------------------------
"""
from __future__ import annotations

import argparse
import csv
import glob
import json
import math
import os
import sys
from collections import defaultdict
from typing import Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCENARIO_LABELS = {"A": "A idle", "B": "B hog@10", "C": "C hog@20", "D": "D hog@30"}
METRICS = ("p50", "p99", "max")
COLORS = {"p50": "#2a6fb0", "p99": "#e08a1e", "max": "#b8403a"}
REASON_COLORS = {"exit": "#2a6fb0", "signal": "#b8403a", "hang": "#e08a1e"}


def num(value) -> Optional[float]:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def scenario_of(text: str) -> Optional[str]:
    text = str(text).strip()
    if not text:
        return None
    first = text[0].upper()
    return first if first in SCENARIO_LABELS else text


# ------------------------------------------------------------ latency ----
def load_latency(folder: str) -> Dict[str, List[Dict[str, float]]]:
    """scenario -> list of runs {p50, p99, max} in microseconds."""
    runs: Dict[str, List[Dict[str, float]]] = defaultdict(list)
    for path in sorted(glob.glob(os.path.join(folder, "*.json"))):
        try:
            with open(path) as handle:
                doc = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"plot: skipping {path}: {exc}", file=sys.stderr)
            continue
        for item in doc if isinstance(doc, list) else [doc]:
            if not isinstance(item, dict):
                continue
            sc = scenario_of(item.get("scenario") or os.path.basename(path).split("_")[0])
            lat = item.get("lat_us") if isinstance(item.get("lat_us"), dict) else item
            row = {m: num(lat.get(m, lat.get(m + "_us"))) for m in METRICS}
            if sc and any(v is not None for v in row.values()):
                runs[sc].append(row)
    if runs:
        return runs
    for path in sorted(glob.glob(os.path.join(folder, "*.csv"))):
        with open(path, newline="") as handle:
            reader = csv.DictReader(handle)
            fields = reader.fieldnames or []
            if "scenario" not in fields or not any(m in fields or m + "_us" in fields
                                                   for m in METRICS):
                continue
            for rec in reader:
                sc = scenario_of(rec.get("scenario", ""))
                row = {m: num(rec.get(m, rec.get(m + "_us"))) for m in METRICS}
                if sc and any(v is not None for v in row.values()):
                    runs[sc].append(row)
    return runs


def plot_latency(runs, out_png: str, plt) -> None:
    order = [s for s in SCENARIO_LABELS if s in runs] + sorted(s for s in runs
                                                              if s not in SCENARIO_LABELS)
    fig, ax = plt.subplots(figsize=(8.5, 4.8), dpi=150)
    width = 0.26
    for j, metric in enumerate(METRICS):
        xs, means, lo, hi = [], [], [], []
        for i, sc in enumerate(order):
            vals = [r[metric] for r in runs[sc] if r[metric] is not None]
            if not vals:
                continue
            x = i + (j - 1) * width
            mean = sum(vals) / len(vals)
            xs.append(x)
            means.append(mean)
            lo.append(mean - min(vals))
            hi.append(max(vals) - mean)
            ax.scatter([x] * len(vals), vals, s=10, color="black", zorder=3, alpha=0.6)
        if xs:
            ax.bar(xs, means, width, color=COLORS[metric], label=metric, zorder=2)
            ax.errorbar(xs, means, yerr=[lo, hi], fmt="none", ecolor="#333333",
                        capsize=3, linewidth=1, zorder=4)
    ax.set_xticks(range(len(order)))
    ax.set_xticklabels([f"{SCENARIO_LABELS.get(s, s)}\n({len(runs[s])} run"
                        f"{'s' if len(runs[s]) != 1 else ''})" for s in order])
    ax.set_ylabel("latency per frame (µs)")
    all_vals = [r[m] for s in order for r in runs[s] for m in METRICS if r[m]]
    if all_vals and max(all_vals) / max(min(all_vals), 1e-9) > 50:
        ax.set_yscale("log")
        ax.set_ylabel("latency per frame (µs, log scale)")
    ax.set_title("PrivGate capture→L4 latency by CPU-load scenario (AT-5)\n"
                 "bar = mean of runs, whisker = min..max of runs, dots = runs",
                 fontsize=10)
    ax.grid(axis="y", color="#dddddd", zorder=0)
    ax.spines[["top", "right"]].set_visible(False)
    ax.margins(y=0.15)
    ax.legend(frameon=False, ncol=3, loc="upper left")
    fig.tight_layout()
    fig.savefig(out_png)
    plt.close(fig)


# ------------------------------------------------------------ restarts ---
def load_restarts(path: str) -> List[dict]:
    rows = []
    if not path or not os.path.isfile(path):
        return rows
    with open(path, newline="") as handle:
        for rec in csv.reader(handle):
            if not rec or rec[0].startswith("#") or rec[0] == "time_iso":
                continue
            if len(rec) < 5:
                continue
            down = num(rec[4])
            if down is None:
                continue
            rows.append({"time": rec[0], "n": rec[1], "reason": rec[2].strip(),
                         "status": rec[3], "downtime_ms": down})
    return rows


def plot_restarts(rows, out_png: str, plt) -> None:
    fig, ax = plt.subplots(figsize=(8.5, 4.2), dpi=150)
    xs = list(range(1, len(rows) + 1))
    colors = [REASON_COLORS.get(r["reason"], "#777777") for r in rows]
    ax.bar(xs, [r["downtime_ms"] for r in rows], color=colors, zorder=2)
    for reason, color in REASON_COLORS.items():
        n = sum(1 for r in rows if r["reason"] == reason)
        if n:
            ax.bar([], [], color=color, label=f"{reason} ({n})")
    vals = sorted(r["downtime_ms"] for r in rows)
    median = vals[len(vals) // 2]
    ax.axhline(median, color="#333333", linestyle="--", linewidth=1,
               label=f"median {median:.0f} ms")
    ax.set_xlabel("restart number")
    ax.set_ylabel("downtime (ms)")
    ax.set_title(f"privgw-sup restarts: downtime per restart (AT-6, {len(rows)} restarts,"
                 f" max {vals[-1]:.0f} ms)", fontsize=10)
    ax.grid(axis="y", color="#dddddd", zorder=0)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out_png)
    plt.close(fig)


def main() -> int:
    p = argparse.ArgumentParser(description="Plot AT-5 latency and AT-6 restart results.")
    p.add_argument("--latency-dir", default=os.path.join(ROOT, "results", "latency"))
    p.add_argument("--restarts", default=None,
                   help="supervisor CSV (default results/fault/restarts.csv, "
                        "else results/**/restarts*.csv)")
    p.add_argument("--out", default=os.path.join(ROOT, "results", "plots"))
    args = p.parse_args()

    runs = load_latency(args.latency_dir) if os.path.isdir(args.latency_dir) else {}
    restart_path = args.restarts
    if restart_path is None:
        default = os.path.join(ROOT, "results", "fault", "restarts.csv")
        found = sorted(glob.glob(os.path.join(ROOT, "results", "**", "restarts*.csv"),
                                 recursive=True))
        restart_path = default if os.path.isfile(default) else (found[0] if found else "")
    restarts = load_restarts(restart_path)

    if not runs:
        print(f"plot: no latency data yet in {args.latency_dir} (run tools/at5_latency.sh)")
    if not restarts:
        print(f"plot: no restart log yet ({restart_path or 'results/fault/restarts.csv'}; "
              "run tools/at6_fault_test.sh)")
    if not runs and not restarts:
        return 0
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("plot: matplotlib missing: .venv/bin/pip install matplotlib, then run "
              "with .venv/bin/python", file=sys.stderr)
        return 1
    os.makedirs(args.out, exist_ok=True)
    if runs:
        out = os.path.join(args.out, "latency_by_scenario.png")
        plot_latency(runs, out, plt)
        print(f"plot: wrote {out} ({sum(len(v) for v in runs.values())} runs, "
              f"scenarios {' '.join(sorted(runs))})")
    if restarts:
        out = os.path.join(args.out, "restart_downtime.png")
        plot_restarts(restarts, out, plt)
        print(f"plot: wrote {out} ({len(restarts)} restarts from {restart_path})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
