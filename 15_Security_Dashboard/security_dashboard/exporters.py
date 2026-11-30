from __future__ import annotations

import json
from typing import Any

import pandas as pd


def export_csv(frame: pd.DataFrame) -> bytes:
    """Export normalized records without nested raw data."""
    export_frame = frame.drop(
        columns=["raw_data"],
        errors="ignore",
    )

    return export_frame.to_csv(index=False).encode("utf-8-sig")


def export_json(frame: pd.DataFrame) -> bytes:
    """Export normalized records as JSON."""
    records = []

    for record in frame.to_dict(orient="records"):
        clean = {}

        for key, value in record.items():
            if key == "raw_data":
                continue

            if pd.isna(value) if not isinstance(value, (dict, list)) else False:
                value = None
            elif hasattr(value, "isoformat"):
                value = value.isoformat()

            clean[key] = value

        records.append(clean)

    return json.dumps(
        records,
        indent=4,
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
