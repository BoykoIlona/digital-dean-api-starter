"""Структура звіту; змістову перевірку validate_report реалізує студент."""
from typing import Annotated, Literal
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, StrictInt
from app.security.hashing.profiles import AlgorithmID, Mode


def _exact_int(value):
    if type(value) is not int:
        raise ValueError("integer required; bool/float/string is not an integer")
    return value


Version = Annotated[Literal[1], BeforeValidator(_exact_int)]
Int5 = Annotated[Literal[5], BeforeValidator(_exact_int)]
Int10 = Annotated[Literal[10], BeforeValidator(_exact_int)]
Int100 = Annotated[Literal[100], BeforeValidator(_exact_int)]
Int1000 = Annotated[Literal[1000], BeforeValidator(_exact_int)]
Int1024 = Annotated[Literal[1024], BeforeValidator(_exact_int)]
Int16384 = Annotated[Literal[16384], BeforeValidator(_exact_int)]
PositiveInt = Annotated[StrictInt, Field(gt=0)]
NonnegativeInt = Annotated[StrictInt, Field(ge=0)]
Positive = Annotated[float, Field(gt=0)]
Nonnegative = Annotated[float, Field(ge=0)]


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class Parameters(StrictModel):
    sizes: list[PositiveInt] = Field(min_length=4, max_length=4)
    chunk_bytes: Int16384
    warmup: Int10
    series: Int5
    repeats_small: Int1000
    repeats_large: Int100
    avalanche_trials: Int100
    avalanche_bytes: Int1024


class Environment(StrictModel):
    python: str = Field(min_length=1, max_length=160)
    openssl_ssl: str = Field(min_length=1, max_length=160)
    os: str = Field(min_length=1, max_length=240)
    cpu: str = Field(min_length=1, max_length=160)
    architecture: str = Field(min_length=1, max_length=80)


class AlgorithmStatus(StrictModel):
    algorithm: AlgorithmID
    available: bool
    reason: Literal["not_available_in_environment"] | None
    implementation: str | None = Field(max_length=160)


class PerformanceResult(StrictModel):
    algorithm: AlgorithmID
    mode: Mode
    payload_bytes: PositiveInt
    digest_bytes: PositiveInt
    repeats: PositiveInt
    median_ns: Positive
    iqr_ns: Nonnegative
    throughput_mib_s: Positive


class AvalancheResult(StrictModel):
    algorithm: AlgorithmID
    input_bytes: Int1024
    trials: Int100
    digest_bits: PositiveInt
    min_flipped_bits: NonnegativeInt
    max_flipped_bits: NonnegativeInt
    mean_flipped_bits: Nonnegative
    mean_fraction: float = Field(ge=0, le=1)


class CorrectnessCheck(StrictModel):
    algorithm: AlgorithmID
    name: Literal["known-abc", "known-empty", "unicode-utf8", "determinism",
                  "digest-length", "stream-equivalence"]
    passed: bool


class Summary(StrictModel):
    algorithms_count: PositiveInt
    available_count: PositiveInt
    results_count: NonnegativeInt
    checks_count: NonnegativeInt
    all_checks_passed: bool


class HashReport(StrictModel):
    schema_version: Version
    created_at: str = Field(min_length=20, max_length=40)
    source_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    parameters: Parameters
    environment: Environment
    algorithms: list[AlgorithmStatus] = Field(min_length=7, max_length=7)
    results: list[PerformanceResult] = Field(min_length=40, max_length=56)
    avalanche: list[AvalancheResult] = Field(min_length=5, max_length=7)
    checks: list[CorrectnessCheck] = Field(min_length=30, max_length=42)


class HashResponse(HashReport):
    # Filtering may return fewer results; full disk report must stay complete.
    results: list[PerformanceResult] = Field(max_length=56)
    summary: Summary | None = None


def validate_report(data: object) -> HashReport:
    # TODO HashReport.model_validate, then exact coverage and unique tuples.
    # TODO allowed unavailable states, real UTC date, sizes, digest lengths,
    # repeats, throughput, avalanche bounds/fractions, and check coverage.
    # A passed=False check is valid diagnostic data and must not disappear.
    raise NotImplementedError("Implement complete hash report validation")


from datetime import datetime, timedelta
import math
from app.security.hashing.profiles import CHECK_NAMES, PAYLOAD_SIZES, PROFILES, repeat_count


def validate_report(data: object) -> HashReport:
    report = HashReport.model_validate(data)
    if report.parameters.sizes != list(PAYLOAD_SIZES):
        raise ValueError("parameters.sizes must match [64, 1024, 65536, 1048576]")
    parsed_dt = datetime.fromisoformat(report.created_at)
    if parsed_dt.tzinfo is None or parsed_dt.utcoffset() != timedelta(0):
        raise ValueError("created_at must be valid UTC timestamp")

    seen_algos: set[str] = set()
    available_algos: set[str] = set()
    for st in report.algorithms:
        if st.algorithm in seen_algos:
            raise ValueError("duplicate algorithm status")
        seen_algos.add(st.algorithm)
        if st.available:
            if st.reason is not None or not st.implementation or not st.implementation.strip():
                raise ValueError("invalid available algorithm status")
            available_algos.add(st.algorithm)
        else:
            if not PROFILES[st.algorithm].legacy:
                raise ValueError("required profile cannot be unavailable")
            if st.reason != "not_available_in_environment" or st.implementation is not None:
                raise ValueError("invalid unavailable legacy status")
    if seen_algos != set(PROFILES.keys()):
        raise ValueError("incomplete algorithm status list")

    expected_res = {(a, m, sz) for a in available_algos for sz in PAYLOAD_SIZES for m in ("whole", "chunked")}
    seen_res: set[tuple[str, str, int]] = set()
    for res in report.results:
        rkey = (res.algorithm, res.mode, res.payload_bytes)
        if rkey in seen_res:
            raise ValueError("duplicate result row")
        seen_res.add(rkey)
        if res.algorithm not in available_algos or res.payload_bytes not in PAYLOAD_SIZES:
            raise ValueError("invalid result profile or size")
        if res.digest_bytes != PROFILES[res.algorithm].digest_bytes or res.repeats != repeat_count(res.payload_bytes):
            raise ValueError("mismatched digest_bytes or repeats")
        expected_tp = (res.payload_bytes * 1e9) / ((2**20) * res.median_ns)
        if not math.isclose(res.throughput_mib_s, expected_tp, rel_tol=1e-4, abs_tol=1e-6):
            raise ValueError("throughput_mib_s does not match formula")
    if seen_res != expected_res:
        raise ValueError("incomplete results matrix")

    seen_av: set[str] = set()
    for av in report.avalanche:
        if av.algorithm in seen_av or av.algorithm not in available_algos:
            raise ValueError("duplicate or unexpected avalanche entry")
        seen_av.add(av.algorithm)
        expected_bits = PROFILES[av.algorithm].digest_bytes * 8
        if av.digest_bits != expected_bits:
            raise ValueError("invalid digest_bits in avalanche")
        if not (0 <= av.min_flipped_bits <= av.mean_flipped_bits <= av.max_flipped_bits <= expected_bits):
            raise ValueError("invalid avalanche bit bounds")
        if not math.isclose(av.mean_fraction, av.mean_flipped_bits / expected_bits, rel_tol=1e-4, abs_tol=1e-6):
            raise ValueError("invalid mean_fraction")
    if seen_av != available_algos:
        raise ValueError("incomplete avalanche coverage")

    expected_chk = {(a, name) for a in available_algos for name in CHECK_NAMES}
    seen_chk: set[tuple[str, str]] = set()
    for chk in report.checks:
        ckey = (chk.algorithm, chk.name)
        if ckey in seen_chk:
            raise ValueError("duplicate check entry")
        seen_chk.add(ckey)
    if seen_chk != expected_chk:
        raise ValueError("incomplete checks coverage")

    return report
