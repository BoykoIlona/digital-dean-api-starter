import json
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, status

router = APIRouter(prefix="/api/v1/lab/crypto", tags=["crypto-lab"])
REPORT_PATH = Path(__file__).resolve().parents[2] / "results/practice-02/report.json"

REQUIRED_REPORT_KEYS = {"schema_version", "environment", "parameters", "results"}
REQUIRED_ROW_KEYS = {
    "backend",
    "algorithm",
    "size_bytes",
    "operation",
    "median_ns",
    "iqr_ns",
    "throughput_mib_s",
}


def get_report_path() -> Path:
    return REPORT_PATH


def load_benchmark_report(path: Path) -> dict:
    if not path.is_file():
        raise FileNotFoundError("Benchmark report not found")
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid benchmark report") from exc

    if not isinstance(data, dict):
        raise ValueError("Invalid benchmark report")
    if not REQUIRED_REPORT_KEYS.issubset(data.keys()):
        raise ValueError("Invalid benchmark report")
    if data.get("schema_version") != 1:
        raise ValueError("Invalid benchmark report")
    if not isinstance(data.get("environment"), dict):
        raise ValueError("Invalid benchmark report")
    if not isinstance(data.get("parameters"), dict):
        raise ValueError("Invalid benchmark report")

    results = data.get("results")
    if not isinstance(results, list) or not results:
        raise ValueError("Invalid benchmark report")
    for row in results:
        if not isinstance(row, dict) or not REQUIRED_ROW_KEYS.issubset(row.keys()):
            raise ValueError("Invalid benchmark report")

    return data


@router.get("/benchmark-results", status_code=status.HTTP_200_OK)
def get_benchmark_results(path: Path = Depends(get_report_path)) -> dict:
    try:
        return load_benchmark_report(path)
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Benchmark results unavailable",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Benchmark results unavailable",
        ) from exc