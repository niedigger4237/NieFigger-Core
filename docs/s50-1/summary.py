"""Regenerate the S50.1 median tables and chart from the Linux samples."""
import csv
from pathlib import Path
from statistics import median, linear_regression

root = Path(__file__).resolve().parent
with (root / 'samples.csv').open() as src:
    samples = list(csv.DictReader(src))
points = (0, 1, 5, 7, 10, 30, 34, 60)
sizes = (50, 100, 500, 1000)
variants = ('plain-before', 'plain-after')
cases = [('seq', n) for n in sizes] + [(m, 100 if m == 'concurrent' else 50)
    for m in ('concurrent', 'suspend', 'teardown', 'reset', 'reject', 'cancel', 'transfer')]
assert len(samples) == len(cases) * 4 * 5 * 9
data = {}
for row in samples:
    key = (row['variant'], row['mode'], int(row['sessions']), int(row['second']))
    replica = int(row['replica'])
    batch = data.setdefault(key, {})
    assert replica not in batch
    batch[replica] = {k: int(v) for k, v in row.items() if k not in ('variant', 'mode')}
    if not key[0].startswith('plain-'):
        assert int(row['opened']) == (0 if key[-1] == -1 else key[2])
assert all(set(batch) == set(range(1, 6)) for batch in data.values())


def values(v, n, t, metric='heap_alloc', mode='seq', delta=False):
    batch = data[v, mode, n, t]
    base = data[v, mode, n, -1]
    return [r[metric] - (base[i][metric] if delta else 0) for i, r in batch.items()]


def med(*args, **kwargs):
    return median(values(*args, **kwargs))


with (root / 'medians.csv').open('w') as dst:
    writer = csv.writer(dst, lineterminator='\n')
    plain_fields = 'elapsed_ms heap_alloc heap_inuse sampled_peak_alloc rss_hwm goroutines sockets handlers duration_ms'.split()
    fields = 'client_conn tls_conn readers writers readloops health_armed health_fired pool_armed pool_fired'.split()
    writer.writerow(['variant', 'mode', 'sessions', 'second', *plain_fields, 'delta_alloc', 'min_alloc', 'max_alloc',
                     *['probe_' + f for f in fields]])
    for mode, n in cases:
        for v in variants:
            for t in (-1, *points):
                heap = values(v, n, t, mode=mode)
                writer.writerow([v, mode, n, t, *[med(v, n, t, m, mode) for m in plain_fields],
                                 med(v, n, t, mode=mode, delta=True), min(heap), max(heap),
                                 *[med(v.removeprefix('plain-'), n, t, m, mode) for m in fields]])
for v in variants:
    for t in points:
        delta = [med(v, n, t, delta=True) for n in sizes]
        print(v, t, delta, 'bytes/session', round(linear_regression(sizes, delta).slope, 2))

# Draw each checkpoint separately. No interpolation across the 10–30s gap.
svg = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1060 650" width="1060" height="650">',
       '<title>MASQUE HTTP/2 · HeapAlloc до и после S50.1</title>',
       '<rect width="1060" height="650" fill="#f8fafc"/>',
       '<g font-family="DejaVu Sans, sans-serif">']
colors = ('#b94922', '#007568')


def label(x, y, s, size=14, color='#1b324a', align='start', bold=False):
    weight = 'bold' if bold else 'normal'
    svg.append(f'<text x="{x}" y="{y}" fill="{color}" font-weight="{weight}" text-anchor="{align}" font-size="{size}">{s}</text>')


def line(x, y, x1, y1, color='#ccd8e2'):
    svg.append(f'<path d="M{x},{y} L{x1},{y1}" fill="none" stroke="{color}"/>')


label(38, 39, 'MASQUE HTTP/2   /   память после закрытия', 24, bold=True)
label(38, 66, 'HeapAlloc, МиБ   ·   медиана 5 процессов   ·   Linux amd64   ·   без слабых ссылок', 15)
for i, name in enumerate(('До', 'После')):
    x = 801 + i * 93
    svg.append(f'<rect x="{x}" y="26" width="15" height="15" fill="{colors[i]}"/>')
    label(x + 21, 40, name, 16, bold=True)
for row, (title, ticks) in enumerate([('1000 сессий   /   секунды после закрытия', points),
                                      ('Сразу после закрытия   /   число сессий', sizes)]):
    bottom = 294 + 267 * row
    label(38, bottom - 189, title, 17, bold=True)
    for y in range(0, 21, 5):
        height = bottom - 8 * y
        label(68, height + 5, y, align='end')
        line(79, height, 1020, height)
    for j, tick in enumerate(ticks):
        center = 80 + (j + .5) * (940 / len(ticks))
        label(center, bottom + 23, tick, 15, align='middle')
        for i, v in enumerate(variants):
            value = med(v, tick if row else 1000, 0 if row else tick) / (1 << 20)
            x = center + (i - .5) * (53 if not row else 76)
            w = 35 if not row else 55
            y = bottom - value * 8
            svg.append(f'<rect x="{x - w / 2}" y="{y}" width="{w}" height="{bottom - y}" fill="{colors[i]}"/>')
            label(x, y - 7, f'{value:.2f}'.replace('.', ','), 13, colors[i], 'middle', True)
label(38, 627, 'Отдельные замеры после двух GC в тесте. Интервалы на оси категорий не пропорциональны времени.', 14)
svg.append('</g></svg>')
(root / 'heap.svg').write_text('\n'.join(svg) + '\n')
