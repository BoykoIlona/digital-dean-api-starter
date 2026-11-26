import json
from pathlib import Path

BASE = Path("results/practice-03")
data = json.loads((BASE / "report.json").read_text(encoding="utf-8"))


def make_svg(title, sub, ylab, cats, series, path):
    w, h, pl, pr, pt, pb = 900, 460, 85, 35, 80, 105
    pw, ph = w - pl - pr, h - pt - pb
    mx = max((v for _, _, vs in series for v in vs), default=1.0) * 1.15
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}">',
           '<rect width="100%" height="100%" fill="#fff"/>',
           f'<text x="{pl}" y="32" font-family="Arial" font-size="17" font-weight="bold" fill="#1e293b">{title}</text>',
           f'<text x="{pl}" y="54" font-family="Arial" font-size="12" fill="#475569">{sub}</text>']
    for i in range(6):
        y = pt + ph - (i / 5) * ph
        out.append(f'<line x1="{pl}" y1="{y:.1f}" x2="{pl+pw}" y2="{y:.1f}" stroke="#e2e8f0"/>')
        out.append(f'<text x="{pl-8}" y="{y+4:.1f}" text-anchor="end" font-family="Arial" font-size="11" fill="#475569">{(i/5)*mx:.2f}</text>')
    gw = pw / len(cats)
    bw = min(38.0, (gw * 0.72) / len(series))
    for ci, cat in enumerate(cats):
        gx = pl + ci * gw + (gw - bw * len(series)) / 2
        for si, (_, col, vs) in enumerate(series):
            bh = (vs[ci] / mx) * ph
            bx, by = gx + si * bw, pt + ph - bh
            out.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw-3:.1f}" height="{bh:.1f}" fill="{col}"/>')
            out.append(f'<text x="{bx+(bw-3)/2:.1f}" y="{by-4:.1f}" text-anchor="middle" font-family="Arial" font-size="10">{vs[ci]:.2f}</text>')
        out.append(f'<text x="{pl+(ci+0.5)*gw:.1f}" y="{pt+ph+22}" text-anchor="middle" font-family="Arial" font-size="11">{cat}</text>')
    lx = pl
    for name, col, _ in series:
        out.append(f'<rect x="{lx}" y="{h-40}" width="14" height="14" fill="{col}"/>')
        out.append(f'<text x="{lx+20}" y="{h-28}" font-family="Arial" font-size="12">{name}</text>')
        lx += 205
    out.append("</svg>")
    path.write_text("\n".join(out), encoding="utf-8")


res = data["results"]
hyb = ["rsa3072-oaep-aes256gcm", "hpke-x25519-aes256gcm", "hpke-p256-aes256gcm"]
e64, d64, e1m, d1m = [], [], [], []
for p in hyb:
    m = {(r["operation"], r["payload_bytes"]): r["median_ns"] / 1e6 for r in res if r["profile"] == p}
    e64.append(m[("encrypt", 65536)])
    d64.append(m[("decrypt", 65536)])
    e1m.append(m[("encrypt", 1048576)])
    d1m.append(m[("decrypt", 1048576)])

make_svg(
    "Медіанний час шифрування та розшифрування гібридних схем",
    "Джерело: results/practice-03/report.json (65536 Б та 1048576 Б, 5 серій по 20 операцій)",
    "Час, мс",
    ["RSA-3072+AES-GCM", "HPKE-X25519", "HPKE-P256"],
    [("Encrypt 64 KiB (мс)", "#2563eb", e64), ("Decrypt 64 KiB (мс)", "#60a5fa", d64),
     ("Encrypt 1 MiB (мс)", "#0d9488", e1m), ("Decrypt 1 MiB (мс)", "#5eead4", d1m)],
    BASE / "chart_hybrid_latency.svg",
)

kg = {x["key_profile"]: x["median_ns"] / 1e6 for x in data["key_generation"]}
make_svg(
    "Медіанний час генерації ключової пари за профілями",
    "Джерело: results/practice-03/report.json (5 незалежних генерацій для кожного типу)",
    "Час, мс",
    ["RSA-2048", "RSA-3072", "X25519", "P-256"],
    [("Генерація ключа (мс)", "#7c3aed", [kg["rsa-2048"], kg["rsa-3072"], kg["x25519"], kg["p256"]])],
    BASE / "chart_keygen_latency.svg",
)
print("Charts ready!")
