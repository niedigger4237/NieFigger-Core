"""Render the runtime comparison from the two long-run CSV tables."""
import csv
import statistics
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

lab = Path(__file__).resolve().parent


def read(name):
    with (lab / name).open() as f:
        return list(csv.DictReader(f))


fig, axes = plt.subplots(1, 2, figsize=(13, 5.4))
fig.subplots_adjust(top=.73, left=.065, right=.97, wspace=.23, bottom=.28)
title, ink = '#132842', '#405678'
fig.text(.035, .89, "NF Core    /    Ресурсы во время простоя",
         fontsize=20, weight='bold', color=title)
fig.text(.036, .806, "Linux amd64. Mieru остаётся включённым. Стенд gRPC Lite завершён. Сборка мусора автоматическая.",
         fontsize=11.5, color=ink)
colors = ['#197b70', '#be4d20']
for axis, text in zip(axes, ['Mieru   ·   базовые транспорты', 'gRPC Lite   ·   медиана памяти, МиБ']):
    axis.spines[:].set_visible(False)
    axis.set_axisbelow(True)
    axis.grid(axis='y', color='#d8e2eb')
    axis.tick_params(axis='both', length=0, labelsize=10, pad=6, colors=ink)
    axis.set_title(text, loc='left', fontsize=13, color=title, weight='bold', pad=10)

samples = read("mieru.csv")
for i, (limit, label) in enumerate([('off', 'без лимита'), ('48MiB', '48 МиБ')]):
    for version, stage, style in [('before', 'до', '--'), ('after', 'после', '-')]:
        rows = [r for r in samples if r['GOMEMLIMIT'] == limit and r['version'] == version
                and r['phase'].startswith('idle')]
        axes[0].plot([int(r['phase'][4:]) for r in rows], [int(r['underlays']) for r in rows],
                     color=colors[i], linewidth=2.1, linestyle=style, marker='os'[i],
                     markersize=3, label=f"{label}, {stage}")
axes[0].set_xticks(range(0, 421, 60))
axes[0].set_xlabel("Секунды после последней серии", fontsize=10, color=ink)

samples = read("h2-natural.csv")
times = [0.5, 5, 30, 60, 130, 190, 250, 270]
for i, key in enumerate(['HeapAlloc_B', 'VmRSS_B']):
    values = [statistics.median(int(r[key]) / 2**20 for r in samples if r['idle_s'] == f"{t:g}")
              for t in times]
    axes[1].plot(times, values, marker='os'[i], linewidth=2.5, color=colors[i],
                 label=['HeapAlloc', 'RSS'][i])
axes[1].set_xticks([0, 30, 60, 130, 190, 250])
axes[1].set_xlabel("Секунды после остановки", fontsize=10, color=ink)
for axis in axes:
    axis.legend(loc='upper center', bbox_to_anchor=(.5, -.27), frameon=False, ncol=2, fontsize=10)
fig.savefig(lab / 'runtime.png', dpi=125, facecolor='white')
