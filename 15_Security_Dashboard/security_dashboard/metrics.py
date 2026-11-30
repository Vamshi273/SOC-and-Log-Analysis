from __future__ import annotations

import pandas as pd


SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]


def calculate_metrics(frame: pd.DataFrame) -> dict:
    """Calculate dashboard metrics from normalized records."""
    if frame.empty:
        return {
            "total_records": 0,
            "total_modules": 0,
            "unique_ips": 0,
            "critical_alerts": 0,
            "high_alerts": 0,
            "medium_alerts": 0,
            "low_alerts": 0,
            "info_records": 0,
        }

    severity_counts = (
        frame["severity"]
        .value_counts()
        .to_dict()
    )

    return {
        "total_records": len(frame),
        "total_modules": frame["module_id"].nunique(),
        "unique_ips": (
            frame.loc[
                frame["source_ip"].ne(""),
                "source_ip"
            ].nunique()
        ),
        "critical_alerts": severity_counts.get("CRITICAL", 0),
        "high_alerts": severity_counts.get("HIGH", 0),
        "medium_alerts": severity_counts.get("MEDIUM", 0),
        "low_alerts": severity_counts.get("LOW", 0),
        "info_records": severity_counts.get("INFO", 0),
    }


def severity_distribution(frame: pd.DataFrame) -> pd.Series:
    if frame.empty:
        return pd.Series(dtype="int64")

    return (
        frame["severity"]
        .value_counts()
        .reindex(SEVERITIES, fill_value=0)
    )


def module_distribution(frame: pd.DataFrame) -> pd.Series:
    if frame.empty:
        return pd.Series(dtype="int64")

    return frame["module"].value_counts()


def filter_records(
    frame: pd.DataFrame,
    severity: str | None = None,
    module: str | None = None,
    search: str | None = None,
) -> pd.DataFrame:
    """Filter normalized records."""
    result = frame.copy()

    if severity and severity != "ALL":
        result = result[result["severity"] == severity]

    if module and module != "ALL":
        result = result[result["module"] == module]

    if search:
        mask = result.astype(str).apply(
            lambda column: column.str.contains(
                search,
                case=False,
                na=False,
            )
        ).any(axis=1)

        result = result[mask]

    return result
