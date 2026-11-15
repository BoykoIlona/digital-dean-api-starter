import argparse
import csv
import os
import platform
import random
import time
from datetime import datetime, timezone
from pathlib import Path
from statistics import median, quantiles
from uuid import uuid4

import Crypto
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend as openssl_backend

from app.security.adapters import open_bytes, seal_bytes
from app.security.nonce import NonceSequence
from app.security.profiles import BACKENDS, KEY_BYTES

SIZES_BYTES = (1024, 65536, 1048576)
WARMUP_OPS = 10
SERIES_COUNT = 5
OPS_PER_SERIES = 100
AAD_BYTES = 64


def measure_batch(operation, arguments) -> float:
    if not arguments:
        raise ValueError("Empty batch")
    started = time.perf_counter_ns()
    for item in arguments:
        operation(*item)
    elapsed = time.perf_counter_ns() - started
    if elapsed <= 0:
        raise RuntimeError("Invalid elapsed time")
    return elapsed / len(arguments)


def summarize(series_mean_ns: list[float], size_bytes: int) -> dict:
    if len(series_mean_ns) != 5:
        raise ValueError("Five series required")
    q1, _, q3 = quantiles(series_mean_ns, n=4, method="inclusive")
    typical = float(median(series_mean_ns))
    if typical <= 0:
        raise ValueError("Time must be positive")
    return {
        "median_ns": typical,
        "iqr_ns": float(q3 - q1),
        "throughput_mib_s": float(size_bytes * 1e9 / (2**20 * typical)),
    }


def _collect_environment() -> dict:
    return {
        "cpu": platform.processor() or platform.machine(),
        "os": f"{platform.system()} {platform.release()}",
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "cryptography_version": cryptography.__version__,
        "pycryptodome_version": Crypto.__version__,
        "openssl_version": openssl_backend.openssl_version_text(),
        "perf_counter_resolution_s": time.get_clock_info("perf_counter").resolution,
        "hardware_acceleration": "Runtime CPU/OpenSSL dispatch (not inferred from benchmark winner)",
    }


def run_benchmark(output_dir: Path) -> None:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    run_id = str(uuid4())
    rng = random.Random(42)

    combinations = [
        (backend, algorithm, key_size)
        for backend in BACKENDS
        for algorithm, key_size in KEY_BYTES.items()
    ]

    key_state = {
        (backend, algorithm): (os.urandom(key_size), NonceSequence(limit=10_000_000))
        for backend, algorithm, key_size in combinations
    }

    for backend, algorithm, _ in combinations:
        key, nonce_seq = key_state[(backend, algorithm)]
        sample = b"practice-02-sanity-check"
        sample_aad = b"a" * AAD_BYTES
        nonce = nonce_seq.next()
        ct, tag = seal_bytes(backend, algorithm, key, nonce, sample, sample_aad)
        if open_bytes(backend, algorithm, key, nonce, ct, tag, sample_aad) != sample:
            raise RuntimeError(f"Round-trip verification failed for {backend}/{algorithm}")

    payloads = {size: os.urandom(size) for size in SIZES_BYTES}
    aads = {size: os.urandom(AAD_BYTES) for size in SIZES_BYTES}

    raw_rows: list[dict] = []
    series_map: dict[tuple[str, str, int, str], list[float]] = {
        (backend, algorithm, size, op): []
        for backend, algorithm, _ in combinations
        for size in SIZES_BYTES
        for op in ("seal", "open")
    }

    for size in SIZES_BYTES:
        plaintext = payloads[size]
        aad = aads[size]

        for backend, algorithm, _ in combinations:
            key, nonce_seq = key_state[(backend, algorithm)]
            warmup_seal_args = [
                (backend, algorithm, key, nonce_seq.next(), plaintext, aad)
                for _ in range(WARMUP_OPS)
            ]
            measure_batch(seal_bytes, warmup_seal_args)

            warmup_open_args = []
            for _ in range(WARMUP_OPS):
                w_nonce = nonce_seq.next()
                w_ct, w_tag = seal_bytes(backend, algorithm, key, w_nonce, plaintext, aad)
                warmup_open_args.append((backend, algorithm, key, w_nonce, w_ct, w_tag, aad))
            measure_batch(open_bytes, warmup_open_args)

        for series_idx in range(SERIES_COUNT):
            order = list(combinations)
            rng.shuffle(order)

            for backend, algorithm, _ in order:
                key, nonce_seq = key_state[(backend, algorithm)]

                seal_args = [
                    (backend, algorithm, key, nonce_seq.next(), plaintext, aad)
                    for _ in range(OPS_PER_SERIES)
                ]
                mean_seal_ns = measure_batch(seal_bytes, seal_args)
                series_map[(backend, algorithm, size, "seal")].append(mean_seal_ns)
                raw_rows.append(
                    {
                        "run_id": run_id,
                        "backend": backend,
                        "algorithm": algorithm,
                        "size_bytes": size,
                        "operation": "seal",
                        "series_index": series_idx,
                        "operations": OPS_PER_SERIES,
                        "total_ns": int(round(mean_seal_ns * OPS_PER_SERIES)),
                        "mean_ns": mean_seal_ns,
                    }
                )

                open_args = []
                for _ in range(OPS_PER_SERIES):
                    o_nonce = nonce_seq.next()
                    o_ct, o_tag = seal_bytes(backend, algorithm, key, o_nonce, plaintext, aad)
                    open_args.append((backend, algorithm, key, o_nonce, o_ct, o_tag, aad))
                mean_open_ns = measure_batch(open_bytes, open_args)
                series_map[(backend, algorithm, size, "open")].append(mean_open_ns)
                raw_rows.append(
                    {
                        "run_id": run_id,
                        "backend": backend,
                        "algorithm": algorithm,
                        "size_bytes": size,
                        "operation": "open",
                        "series_index": series_idx,
                        "operations": OPS_PER_SERIES,
                        "total_ns": int(round(mean_open_ns * OPS_PER_SERIES)),
                        "mean_ns": mean_open_ns,
                    }
                )

    raw_csv_path = output_dir / "raw.csv"
    fieldnames = [
        "run_id",
        "backend",
        "algorithm",
        "size_bytes",
        "operation",
        "series_index",
        "operations",
        "total_ns",
        "mean_ns",
    ]
    with raw_csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(raw_rows)

    summary_results = []
    for backend, algorithm, _ in combinations:
        for size in SIZES_BYTES:
            for op in ("seal", "open"):
                means = series_map[(backend, algorithm, size, op)]
                metrics = summarize(means, size)
                summary_results.append(
                    {
                        "backend": backend,
                        "algorithm": algorithm,
                        "size_bytes": size,
                        "operation": op,
                        "series_mean_ns": means,
                        **metrics,
                    }
                )

    report = {
        "schema_version": 1,
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": _collect_environment(),
        "parameters": {
            "sizes_bytes": list(SIZES_BYTES),
            "warmup": WARMUP_OPS,
            "series": SERIES_COUNT,
            "operations_per_series": OPS_PER_SERIES,
            "aad_bytes": AAD_BYTES,
            "includes_cipher_object_creation": True,
        },
        "results": summary_results,
    }

    import json

    report_path = output_dir / "report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, default=Path("results/practice-02"))
    args = parser.parse_args()
    run_benchmark(args.output_dir)


if __name__ == "__main__":
    main()