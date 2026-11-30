import plotly.express as px
import pandas as pd


def severity_chart(frame: pd.DataFrame):
    if frame.empty:
        return None

    counts = frame["severity"].value_counts().reset_index()
    counts.columns = ["Severity", "Records"]

    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
    counts["Severity"] = pd.Categorical(
        counts["Severity"],
        categories=order,
        ordered=True,
    )
    counts = counts.sort_values("Severity")

    return px.pie(
        counts,
        names="Severity",
        values="Records",
        hole=0.65,
        title="Security Record Severity",
        color="Severity",
        color_discrete_map={
            "CRITICAL": "#ff1744",
            "HIGH": "#ff6d00",
            "MEDIUM": "#ffc400",
            "LOW": "#00c853",
            "INFO": "#29b6f6",
            "UNKNOWN": "#78909c",
        },
    )


def module_chart(frame: pd.DataFrame):
    if frame.empty:
        return None

    counts = (
        frame.groupby("module", observed=True)
        .size()
        .reset_index(name="Records")
        .sort_values("Records")
    )

    return px.bar(
        counts,
        x="Records",
        y="module",
        orientation="h",
        title="Records by Security Module",
        text="Records",
        color="Records",
        color_continuous_scale="Teal",
    )


def timeline_chart(frame: pd.DataFrame):
    if frame.empty or frame["timestamp"].notna().sum() == 0:
        return None

    valid = frame.dropna(subset=["timestamp"]).copy()

    valid["date"] = valid["timestamp"].dt.floor("h")

    counts = (
        valid.groupby(["date", "severity"])
        .size()
        .reset_index(name="Records")
    )

    return px.line(
        counts,
        x="date",
        y="Records",
        color="severity",
        markers=True,
        title="Security Activity Timeline",
        color_discrete_map={
            "CRITICAL": "#ff1744",
            "HIGH": "#ff6d00",
            "MEDIUM": "#ffc400",
            "LOW": "#00c853",
            "INFO": "#29b6f6",
            "UNKNOWN": "#78909c",
        },
    )
