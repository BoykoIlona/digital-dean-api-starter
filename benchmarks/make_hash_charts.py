import json
from pathlib import Path

BASE = Path("results/practice-04")
data = json.loads((BASE / "report.json").read_text(encoding="utf-8"))


def make_svg(title, sub, cats, series, path):
    w, h, pl, pr, pt, pb = 940, 460, 85, 35, 80, 105
    pw, ph = w - pl - pr, h - pt - pb
    mx = max((v for _, _, vs in series for v in vs), default=1.0) * 1.15
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}">', '<rect width="100%" height="100%" fill="#fff"/>',
           f'<text x="{pl}" y="32" font-family="Arial" font-size="17" font-weight="bold" fill="#1e293b">{title}</text>',
           f'<text x="{pl}" y="54" font-family="Arial" font-size="12" fill="#475569">{sub}</text>']
    for i in range(6):
        y = pt + ph - (i / 5) * ph
        out.append(f'<line x1="{pl}" y1="{y:.1f}" x2="{pl+pw}" y2="{y:.1f}" stroke="#e2e8f0"/>')
        out.append(f'<text x="{pl-8}" y="{y+4:.1f}" text-anchor="end" font-family="Arial" font-size="11" fill="#475569">{(i/5)*mx:.1f}</text>')
    gw = pw / len(cats)
    bw = min(38.0, (gw * 0.74) / len(series))
    for ci, cat in enumerate(cats):
        gx = pl + ci * gw + (gw - bw * len(series)) / 2
        for si, (_, col, vs) in enumerate(series):
            bh = (vs[ci] / mx) * ph
            bx, by = gx + si * bw, pt + ph - bh
            out.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw-3:.1f}" height="{bh:.1f}" fill="{col}"/>')
            out.append(f'<text x="{bx+(bw-3)/2:.1f}" y="{by-4:.1f}" text-anchor="middle" font-family="Arial" font-size="9">{vs[ci]:.1f}</text>')
        out.append(f'<text x="{pl+(ci+0.5)*gw:.1f}" y="{pt+ph+22}" text-anchor="middle" font-family="Arial" font-size="11">{cat}</text>')
    lx = pl
    for name, col, _ in series:
        out.append(f'<rect x="{lx}" y="{h-40}" width="14" height="14" fill="{col}"/>')
        out.append(f'<text x="{lx+20}" y="{h-28}" font-family="Arial" font-size="12">{name}</text>')
        lx += 225
    out.append("</svg>")
    path.write_text("\n".join(out), encoding="utf-8")


algos = [a["algorithm"] for a in data["algorithms"] if a["available"]]
res = data["results"]
w_1m = [next(r["throughput_mib_s"] for r in res if r["algorithm"] == a and r["mode"] == "whole" and r["payload_bytes"] == 1048576) for a in algos]
c_1m = [next(r["throughput_mib_s"] for r in res if r["algorithm"] == a and r["mode"] == "chunked" and r["payload_bytes"] == 1048576) for a in algos]
make_svg("Пропускна здатність хешування для блоку 1 МіБ (whole та chunked)", "Джерело: results/practice-04/report.json (1048576 Б, 5 серій по 100 повторів)", algos, [("Whole 1 MiB (МіБ/с)", "#2563eb", w_1m), ("Chunked 1 MiB (МіБ/с)", "#0d9488", c_1m)], BASE / "chart_hash_throughput.svg")

av_map = {x["algorithm"]: x["mean_fraction"] * 100.0 for x in data["avalanche"]}
make_svg("Середня частка змінених бітів у лавинному досліді (%)", "Джерело: results/practice-04/report.json (100 незалежних одиничних змін бітів на 1024 Б)", algos, [("Середня частка змінених бітів (%)", "#7c3aed", [av_map[a] for a in algos])], BASE / "chart_hash_avalanche.svg")
print("Hash charts ready!")
