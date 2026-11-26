"""Окремий обчислювальний експеримент для асиметричних та гібридних профілів."""
import csv
from datetime import datetime, timezone
from io import StringIO
import json
import os
from pathlib import Path
import platform
import secrets
import statistics
import subprocess
from time import perf_counter_ns
import cryptography
from cryptography.hazmat.backends.openssl import backend as openssl_backend
from cryptography.hazmat.primitives import serialization
from app.schemas.asymmetric_report import validate_complete_report
from app.security.asymmetric.adapters import DecryptionError, decrypt, encrypt, generate_keypair
from app.security.asymmetric.profiles import CONTEXT, DIRECT_SIZE, HYBRID_SIZES, KEY_PROFILES, PROFILES, expected_ciphertext_bytes, oaep_max_bytes

SERIES, OPERATIONS, WARMUP, KEYGEN_RUNS = 5, 20, 10, 5
CSV_COLUMNS = ("group", "profile", "operation", "payload_bytes", "series_index", "operations", "elapsed_ns", "ns_per_operation", "ciphertext_bytes")
OUTPUT_DIR = Path(__file__).resolve().parents[1] / "results/practice-03"


def measure_batch(operation, count: int = OPERATIONS) -> tuple[int, float]:
    if count < 1:
        raise ValueError("count must be positive")
    started = perf_counter_ns()
    for _ in range(count):
        operation()
    elapsed = perf_counter_ns() - started
    return elapsed, elapsed / count


def summarize(samples: list[float]) -> tuple[float, float]:
    if len(samples) != SERIES:
        raise ValueError("five series required")
    q1, _, q3 = statistics.quantiles(samples, n=4, method="inclusive")
    return float(statistics.median(samples)), float(q3 - q1)


def _git_head_sha() -> str:
    try:
        sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parents[1], text=True).strip()
        if len(sha) == 40:
            return sha
    except Exception:
        pass
    return "0" * 40


def _run_checks() -> list[dict[str, object]]:
    checks: list[dict[str, object]] = []
    for prof, spec in PROFILES.items():
        priv, pub = generate_keypair(spec.key_profile)
        rt_ok = all(decrypt(prof, priv, encrypt(prof, pub, m := secrets.token_bytes(sz))) == m and len(encrypt(prof, pub, m)) == expected_ciphertext_bytes(prof, sz) for sz in spec.sizes)
        checks.append({"profile": prof, "name": "roundtrip", "passed": rt_ok})
        w_priv, _ = generate_keypair(spec.key_profile)
        env = encrypt(prof, pub, b"synthetic-check")
        for cname, bad_priv, bad_env, bad_ctx in [
            ("wrong_key", w_priv, env, CONTEXT),
            ("tamper", priv, env[:-1] + bytes([env[-1] ^ 1]), CONTEXT),
            ("wrong_context", priv, env, b"wrong-context"),
        ]:
            ok = False
            try:
                decrypt(prof, bad_priv, bad_env, context=bad_ctx)
            except DecryptionError:
                ok = True
            checks.append({"profile": prof, "name": cname, "passed": ok})
        if spec.group == "direct":
            limit = oaep_max_bytes(2048 if spec.key_profile == "rsa-2048" else 3072)
            max_m = secrets.token_bytes(limit)
            b_ok = decrypt(prof, priv, encrypt(prof, pub, max_m)) == max_m
            try:
                encrypt(prof, pub, max_m + b"x")
                b_ok = False
            except ValueError:
                pass
            checks.append({"profile": prof, "name": "oaep_boundary", "passed": b_ok})
    return checks


def run_experiment() -> None:
    source_commit = _git_head_sha()
    keys = {kp: generate_keypair(kp) for kp in KEY_PROFILES}
    der_sizes = {kp: len(keys[kp][1].public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)) for kp in KEY_PROFILES}
    payloads = {sz: secrets.token_bytes(sz) for sz in (DIRECT_SIZE, *HYBRID_SIZES)}
    raw_rows, keygen_summary = [], []

    for kp in KEY_PROFILES:
        _ = generate_keypair(kp)
        samples = []
        for s_idx in range(1, SERIES + 1):
            t0 = perf_counter_ns()
            _ = generate_keypair(kp)
            dt = perf_counter_ns() - t0
            samples.append(float(dt))
            raw_rows.append({"group": "key_generation", "profile": kp, "operation": "keygen", "payload_bytes": 0, "series_index": s_idx, "operations": 1, "elapsed_ns": dt, "ns_per_operation": float(dt), "ciphertext_bytes": 0})
        med, iqr = summarize(samples)
        keygen_summary.append({"key_profile": kp, "runs": KEYGEN_RUNS, "median_ns": med, "iqr_ns": iqr, "public_key_der_bytes": der_sizes[kp]})

    for prof, spec in PROFILES.items():
        priv, pub = keys[spec.key_profile]
        for sz in spec.sizes:
            for _ in range(WARMUP):
                _ = decrypt(prof, priv, encrypt(prof, pub, payloads[sz]))

    series_samples = {(p, op, sz): [] for p, s in PROFILES.items() for sz in s.sizes for op in ("encrypt", "decrypt")}
    direct_profs = ["rsa2048-oaep", "rsa3072-oaep"]
    hybrid_profs = ["rsa3072-oaep-aes256gcm", "hpke-x25519-aes256gcm", "hpke-p256-aes256gcm"]

    for s_idx in range(1, SERIES + 1):
        ord_d = direct_profs[(s_idx - 1) % 2:] + direct_profs[:(s_idx - 1) % 2]
        ord_h = hybrid_profs[(s_idx - 1) % 3:] + hybrid_profs[:(s_idx - 1) % 3]
        batches = [("direct", p, DIRECT_SIZE) for p in ord_d] + [("hybrid", p, sz) for sz in HYBRID_SIZES for p in ord_h]
        for grp, prof, sz in batches:
            priv, pub = keys[PROFILES[prof].key_profile]
            msg = payloads[sz]
            ct_len = expected_ciphertext_bytes(prof, sz)
            el_e, op_e = measure_batch(lambda p=prof, k=pub, m=msg: encrypt(p, k, m), OPERATIONS)
            series_samples[(prof, "encrypt", sz)].append(op_e)
            raw_rows.append({"group": grp, "profile": prof, "operation": "encrypt", "payload_bytes": sz, "series_index": s_idx, "operations": OPERATIONS, "elapsed_ns": el_e, "ns_per_operation": op_e, "ciphertext_bytes": ct_len})

            envs = [encrypt(prof, pub, msg) for _ in range(OPERATIONS)]
            idx = [0]
            el_d, op_d = measure_batch(lambda p=prof, k=priv, es=envs, i=idx: decrypt(p, k, es[i.__setitem__(0, i[0] + 1) or i[0] - 1]), OPERATIONS)
            assert decrypt(prof, priv, envs[0]) == msg
            series_samples[(prof, "decrypt", sz)].append(op_d)
            raw_rows.append({"group": grp, "profile": prof, "operation": "decrypt", "payload_bytes": sz, "series_index": s_idx, "operations": OPERATIONS, "elapsed_ns": el_d, "ns_per_operation": op_d, "ciphertext_bytes": ct_len})

    results_summary = []
    for prof, spec in PROFILES.items():
        for sz in spec.sizes:
            ct_len = expected_ciphertext_bytes(prof, sz)
            for op in ("encrypt", "decrypt"):
                med, iqr = summarize(series_samples[(prof, op, sz)])
                tp = None if spec.group == "direct" else float((sz * 1_000_000_000) / ((2**20) * med))
                results_summary.append({"profile": prof, "group": spec.group, "operation": op, "payload_bytes": sz, "series": SERIES, "operations_per_series": OPERATIONS, "median_ns": med, "iqr_ns": iqr, "ciphertext_bytes": ct_len, "throughput_mib_s": tp})

    report_dict = {
        "schema_version": 1,
        "experiment": {"series": SERIES, "operations_per_series": OPERATIONS, "warmup": WARMUP, "keygen_runs": KEYGEN_RUNS, "direct_payload_bytes": DIRECT_SIZE, "hybrid_sizes_bytes": list(HYBRID_SIZES), "source_commit": source_commit, "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
        "environment": {"python": platform.python_version(), "cryptography": cryptography.__version__, "openssl": openssl_backend.openssl_version_text(), "os": f"{platform.system()} {platform.release()}", "cpu": platform.machine() or "x86_64"},
        "key_generation": keygen_summary,
        "results": results_summary,
        "checks": _run_checks(),
    }
    validated = validate_complete_report(report_dict)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    buf = StringIO()
    w = csv.DictWriter(buf, fieldnames=list(CSV_COLUMNS))
    w.writeheader()
    w.writerows(raw_rows)
    for fname, text in [("raw.csv", buf.getvalue()), ("report.json", json.dumps(validated.model_dump(), indent=2) + "\n")]:
        target = OUTPUT_DIR / fname
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, target)


def main() -> int:
    run_experiment()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
