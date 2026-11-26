"""Локальний експеримент вимірювання швидкодії та лавинного ефекту хешування."""
import csv
from datetime import datetime, timezone
from io import StringIO
import json
import os
from pathlib import Path
import platform
import ssl
from statistics import median, quantiles
import subprocess
from time import perf_counter_ns
from app.schemas.hash_report import validate_report
from app.security.hashing.adapters import hamming_bits, hash_bytes, prepare_operation
from app.security.hashing.profiles import AVALANCHE_BYTES, AVALANCHE_TRIALS, CHUNK_BYTES, PAYLOAD_SIZES, PROFILES, SERIES, WARMUP, probe_profiles, repeat_count, synthetic_payload

OUT_DIR = Path(__file__).resolve().parents[1] / "results/practice-04"
KNOWN_VECTORS = {
    "sha256": ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    "sha512": ("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    "sha3-256": ("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
    "blake2b-256": ("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8", "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"),
    "blake2s-256": ("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9", "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"),
    "md5": ("d41d8cd98f00b204e9800998ecf8427e", "900150983cd24fb0d6963f7d28e17f72"),
    "sha1": ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "a9993e364706816aba3e25717850c26c9cd0d89d"),
}


def measure_batch(operation, repeats: int) -> float:
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("positive repeat count required")
    start = perf_counter_ns()
    for _ in range(repeats):
        operation()
    return (perf_counter_ns() - start) / repeats


def summarize(samples: list[float]) -> tuple[float, float]:
    if len(samples) != 5:
        raise ValueError("five series required")
    q1, _, q3 = quantiles(samples, n=4, method="inclusive")
    return median(samples), q3 - q1


def _require_clean_git_commit() -> str:
    root = Path(__file__).resolve().parents[1]
    dirty = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root, text=True).strip()
    if dirty:
        raise RuntimeError("working tree must be clean before benchmark")
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()


def run_experiment() -> None:
    source_commit = _require_clean_git_commit()
    statuses = probe_profiles()
    avail = [s["algorithm"] for s in statuses if s["available"]]
    payloads = {sz: synthetic_payload(sz) for sz in PAYLOAD_SIZES}
    ops = {(a, m, sz): prepare_operation(a, payloads[sz], m) for a in avail for sz in PAYLOAD_SIZES for m in ("whole", "chunked")}

    for op in ops.values():
        for _ in range(WARMUP):
            _ = op()

    raw_rows, samples = [], {(a, m, sz): [] for a in avail for sz in PAYLOAD_SIZES for m in ("whole", "chunked")}
    for s_idx in range(1, SERIES + 1):
        rot = (s_idx - 1) % len(avail)
        for alg in avail[rot:] + avail[:rot]:
            for sz in PAYLOAD_SIZES:
                rep = repeat_count(sz)
                for mode in ("whole", "chunked"):
                    op = ops[(alg, mode, sz)]
                    t0 = perf_counter_ns()
                    for _ in range(rep):
                        op()
                    el = perf_counter_ns() - t0
                    per_op = el / rep
                    samples[(alg, mode, sz)].append(per_op)
                    raw_rows.append({"algorithm": alg, "mode": mode, "payload_bytes": sz, "series": s_idx, "repeats": rep, "elapsed_ns": el, "ns_per_op": per_op})

    results = []
    for alg in avail:
        for sz in PAYLOAD_SIZES:
            rep = repeat_count(sz)
            for mode in ("whole", "chunked"):
                med, iqr = summarize(samples[(alg, mode, sz)])
                results.append({"algorithm": alg, "mode": mode, "payload_bytes": sz, "digest_bytes": PROFILES[alg].digest_bytes, "repeats": rep, "median_ns": med, "iqr_ns": iqr, "throughput_mib_s": (sz * 1e9) / ((2**20) * med)})

    av_rows, avalanche_agg = [], []
    base_av = synthetic_payload(AVALANCHE_BYTES)
    for alg in avail:
        orig_d = hash_bytes(alg, base_av, "whole")
        nbits = PROFILES[alg].digest_bytes * 8
        flips = []
        for bit_idx in range(AVALANCHE_TRIALS):
            mut = bytearray(base_av)
            mut[bit_idx // 8] ^= 1 << (bit_idx % 8)
            d = hamming_bits(orig_d, hash_bytes(alg, bytes(mut), "whole"))
            flips.append(d)
            av_rows.append({"algorithm": alg, "trial": bit_idx + 1, "bit_index": bit_idx, "digest_bits": nbits, "flipped_bits": d, "fraction": d / nbits})
        mean_f = sum(flips) / AVALANCHE_TRIALS
        avalanche_agg.append({"algorithm": alg, "input_bytes": AVALANCHE_BYTES, "trials": AVALANCHE_TRIALS, "digest_bits": nbits, "min_flipped_bits": min(flips), "max_flipped_bits": max(flips), "mean_flipped_bits": mean_f, "mean_fraction": mean_f / nbits})

    checks = []
    uni_bytes = "Відомість Цифрового деканату".encode("utf-8")
    for alg in avail:
        d1 = hash_bytes(alg, payloads[1024])
        _ = hash_bytes(alg, b"separate-message")
        checks.extend([
            {"algorithm": alg, "name": "known-abc", "passed": hash_bytes(alg, b"abc").hex() == KNOWN_VECTORS[alg][1]},
            {"algorithm": alg, "name": "known-empty", "passed": hash_bytes(alg, b"").hex() == KNOWN_VECTORS[alg][0]},
            {"algorithm": alg, "name": "unicode-utf8", "passed": hash_bytes(alg, uni_bytes, "whole") == hash_bytes(alg, uni_bytes, "chunked")},
            {"algorithm": alg, "name": "determinism", "passed": d1 == hash_bytes(alg, payloads[1024])},
            {"algorithm": alg, "name": "digest-length", "passed": len(d1) == PROFILES[alg].digest_bytes},
            {"algorithm": alg, "name": "stream-equivalence", "passed": all(hash_bytes(alg, payloads[sz], "whole") == hash_bytes(alg, payloads[sz], "chunked") for sz in PAYLOAD_SIZES)},
        ])

    report = validate_report({
        "schema_version": 1, "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "source_commit": source_commit,
        "parameters": {"sizes": list(PAYLOAD_SIZES), "chunk_bytes": CHUNK_BYTES, "warmup": WARMUP, "series": SERIES, "repeats_small": 1000, "repeats_large": 100, "avalanche_trials": AVALANCHE_TRIALS, "avalanche_bytes": AVALANCHE_BYTES},
        "environment": {"python": platform.python_version(), "openssl_ssl": ssl.OPENSSL_VERSION, "os": f"{platform.system()} {platform.release()}", "cpu": platform.processor() or platform.machine() or "x86_64", "architecture": platform.machine() or "x86_64"},
        "algorithms": statuses, "results": results, "avalanche": avalanche_agg, "checks": checks,
    })

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for fname, cols, rows in [("raw.csv", ["algorithm", "mode", "payload_bytes", "series", "repeats", "elapsed_ns", "ns_per_op"], raw_rows), ("avalanche.csv", ["algorithm", "trial", "bit_index", "digest_bits", "flipped_bits", "fraction"], av_rows)]:
        buf = StringIO()
        w = csv.DictWriter(buf, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
        tmp = (OUT_DIR / fname).with_suffix(".csv.tmp")
        tmp.write_text(buf.getvalue(), encoding="utf-8")
        os.replace(tmp, OUT_DIR / fname)

    jtmp = (OUT_DIR / "report.json").with_suffix(".json.tmp")
    jtmp.write_text(json.dumps(report.model_dump(), indent=2) + "\n", encoding="utf-8")
    os.replace(jtmp, OUT_DIR / "report.json")
    if not all(c.passed for c in report.checks):
        raise SystemExit(1)


if __name__ == "__main__":
    run_experiment()
