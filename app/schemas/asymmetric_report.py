"""Структура та семантичний валідатор звіту асиметричного бенчмарка (варіант 3)."""
from datetime import datetime, timedelta
import math
from typing import Annotated, Literal
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field
from app.security.asymmetric.profiles import KEY_PROFILES, PROFILES, expected_ciphertext_bytes


def _exact_integer(value: object) -> int:
    if type(value) is not int:
        raise ValueError("an exact integer is required")
    return value


One = Annotated[Literal[1], BeforeValidator(_exact_integer)]
Five = Annotated[Literal[5], BeforeValidator(_exact_integer)]
Ten = Annotated[Literal[10], BeforeValidator(_exact_integer)]
Twenty = Annotated[Literal[20], BeforeValidator(_exact_integer)]
SixtyFour = Annotated[Literal[64], BeforeValidator(_exact_integer)]
ProfileId = Literal["rsa2048-oaep", "rsa3072-oaep", "rsa3072-oaep-aes256gcm", "hpke-x25519-aes256gcm", "hpke-p256-aes256gcm"]
KeyId = Literal["rsa-2048", "rsa-3072", "x25519", "p256"]
PositiveFloat = Annotated[float, Field(gt=0, allow_inf_nan=False)]
NonNegativeFloat = Annotated[float, Field(ge=0, allow_inf_nan=False)]
EXPECTED_SPKI_DER_BYTES = {"rsa-2048": 294, "rsa-3072": 422, "x25519": 44, "p256": 91}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Experiment(StrictModel):
    series: Five
    operations_per_series: Twenty
    warmup: Ten
    keygen_runs: Five
    direct_payload_bytes: SixtyFour
    hybrid_sizes_bytes: list[int]
    source_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    created_at_utc: str = Field(min_length=20, max_length=40)


class Environment(StrictModel):
    python: str = Field(min_length=1, max_length=100)
    cryptography: Literal["48.0.1"]
    openssl: str = Field(min_length=1, max_length=150)
    os: str = Field(min_length=1, max_length=150)
    cpu: str = Field(min_length=1, max_length=200)


class KeyGeneration(StrictModel):
    key_profile: KeyId
    runs: Five
    median_ns: PositiveFloat
    iqr_ns: NonNegativeFloat
    public_key_der_bytes: int = Field(gt=0, le=4096)


class Result(StrictModel):
    profile: ProfileId
    group: Literal["direct", "hybrid"]
    operation: Literal["encrypt", "decrypt"]
    payload_bytes: int = Field(gt=0, le=1048576)
    series: Five
    operations_per_series: Twenty
    median_ns: PositiveFloat
    iqr_ns: NonNegativeFloat
    ciphertext_bytes: int = Field(gt=0, le=1048988)
    throughput_mib_s: PositiveFloat | None


class Check(StrictModel):
    profile: ProfileId
    name: Literal["roundtrip", "wrong_key", "tamper", "wrong_context", "oaep_boundary"]
    passed: bool


class ReportSummary(StrictModel):
    key_profiles_count: int = Field(ge=0)
    results_count: int = Field(ge=0)
    checks_count: int = Field(ge=0)
    all_checks_passed: bool


class BenchmarkReport(StrictModel):
    schema_version: One
    experiment: Experiment
    environment: Environment
    key_generation: list[KeyGeneration] = Field(min_length=4, max_length=4)
    results: list[Result] = Field(min_length=22, max_length=22)
    checks: list[Check] = Field(min_length=22, max_length=22)


class BenchmarkResponse(BenchmarkReport):
    results: list[Result] = Field(max_length=22)
    summary: ReportSummary

    @classmethod
    def from_report(cls, report: BenchmarkReport) -> "BenchmarkResponse":
        return cls(
            schema_version=report.schema_version,
            experiment=report.experiment,
            environment=report.environment,
            key_generation=report.key_generation,
            results=report.results,
            checks=report.checks,
            summary=ReportSummary(
                key_profiles_count=len(report.key_generation),
                results_count=len(report.results),
                checks_count=len(report.checks),
                all_checks_passed=all(c.passed for c in report.checks),
            ),
        )


def validate_complete_report(data: object) -> BenchmarkReport:
    report = BenchmarkReport.model_validate(data)
    if report.experiment.hybrid_sizes_bytes != [1024, 65536, 1048576]:
        raise ValueError("hybrid_sizes_bytes must equal [1024, 65536, 1048576]")
    parsed_dt = datetime.fromisoformat(report.experiment.created_at_utc)
    if parsed_dt.tzinfo is None or parsed_dt.utcoffset() != timedelta(0):
        raise ValueError("created_at_utc must be in UTC")

    seen_kp: set[str] = set()
    for item in report.key_generation:
        if item.key_profile in seen_kp:
            raise ValueError("duplicate key_profile")
        seen_kp.add(item.key_profile)
        if item.public_key_der_bytes != EXPECTED_SPKI_DER_BYTES[item.key_profile]:
            raise ValueError("unexpected public_key_der_bytes")
    if seen_kp != set(KEY_PROFILES):
        raise ValueError("incomplete key_generation coverage")

    expected_res = {(p, op, sz) for p, s in PROFILES.items() for sz in s.sizes for op in ("encrypt", "decrypt")}
    seen_res: set[tuple[str, str, int]] = set()
    for res in report.results:
        key = (res.profile, res.operation, res.payload_bytes)
        if key in seen_res:
            raise ValueError("duplicate result")
        seen_res.add(key)
        spec = PROFILES[res.profile]
        if res.group != spec.group or res.payload_bytes not in spec.sizes:
            raise ValueError("invalid result metadata")
        if res.ciphertext_bytes != expected_ciphertext_bytes(res.profile, res.payload_bytes):
            raise ValueError("unexpected ciphertext_bytes")
        if spec.group == "direct":
            if res.throughput_mib_s is not None:
                raise ValueError("direct throughput must be null")
        else:
            if res.throughput_mib_s is None:
                raise ValueError("hybrid throughput required")
            expected_tp = (res.payload_bytes * 1_000_000_000) / ((2**20) * res.median_ns)
            if not math.isclose(res.throughput_mib_s, expected_tp, rel_tol=1e-4, abs_tol=1e-6):
                raise ValueError("invalid throughput formula")
    if seen_res != expected_res:
        raise ValueError("incomplete results coverage")

    expected_chk = {(p, c) for p in PROFILES for c in ("roundtrip", "wrong_key", "tamper", "wrong_context")}
    expected_chk |= {(p, "oaep_boundary") for p, s in PROFILES.items() if s.group == "direct"}
    seen_chk: set[tuple[str, str]] = set()
    for chk in report.checks:
        ckey = (chk.profile, chk.name)
        if ckey in seen_chk:
            raise ValueError("duplicate check")
        seen_chk.add(ckey)
    if seen_chk != expected_chk:
        raise ValueError("incomplete checks coverage")
    return report
