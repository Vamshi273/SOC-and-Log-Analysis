from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

CURRENT_DIR = Path(__file__).resolve().parent
PROJECT_DIR = CURRENT_DIR.parent
sys.path.insert(0, str(PROJECT_DIR))

from security_dashboard.data_loader import load_all_reports
from security_dashboard.normalizer import normalize_records
from security_dashboard.metrics import (
    calculate_metrics,
    filter_records,
)
from security_dashboard.exporters import export_csv, export_json
from components.charts import (
    severity_chart,
    module_chart,
    timeline_chart,
)


st.set_page_config(
    page_title="SOC Security Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
    color: #e2e8f0;
}

[data-testid="stSidebar"] {
    background-color: #111827;
}

[data-testid="stMetric"] {
    background-color: #172235;
    border: 1px solid #26354c;
    padding: 18px;
    border-radius: 12px;
}

[data-testid="stMetricValue"] {
    color: #38bdf8;
}

h1, h2, h3 {
    color: #e2e8f0;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #26354c;
    border-radius: 10px;
}

.stButton button {
    border-radius: 8px;
}

section[data-testid="stSidebar"] .stMarkdown {
    color: #cbd5e1;
}

.status-badge {
    color: #22c55e;
    font-weight: bold;
}

.dashboard-subtitle {
    color: #94a3b8;
    font-size: 14px;
}
</style>
""", unsafe_allow_html=True)


def load_dashboard_data():
    result = load_all_reports()
    frame = normalize_records(result["records"])
    return result, frame


result, frame = load_dashboard_data()
metrics = calculate_metrics(frame)


# Sidebar
with st.sidebar:
    st.markdown("# 🛡️ SOC CENTER")
    st.caption("SECURITY OPERATIONS DASHBOARD")

    st.divider()

    st.markdown("### Navigation")

    page = st.radio(
        "Dashboard pages",
        [
            "Overview",
            "Security Records",
            "Module Monitoring",
            "Data & Exports",
        ],
        label_visibility="collapsed",
    )

    st.divider()

    st.markdown("### Filters")

    severity_options = ["ALL"] + sorted(
        frame["severity"].dropna().unique().tolist()
    )

    selected_severity = st.selectbox(
        "Severity",
        severity_options,
    )

    module_options = ["ALL"] + sorted(
        frame["module"].dropna().unique().tolist()
    )

    selected_module = st.selectbox(
        "Security Module",
        module_options,
    )

    search_text = st.text_input(
        "Search records",
        placeholder="IP, username, event, description...",
    )

    st.divider()

    st.markdown(
        '<p class="status-badge">● REPORT INGESTION ACTIVE</p>',
        unsafe_allow_html=True,
    )

    st.caption(
        f"{len(result['loaded_files'])} report files loaded"
    )

    if st.button("↻ Refresh reports", use_container_width=True):
        st.rerun()


filtered = filter_records(
    frame,
    severity=selected_severity,
    module=selected_module,
    search=search_text,
)

filtered_metrics = calculate_metrics(filtered)


# Header
st.markdown("# 🛡️ Security Operations Center")
st.markdown(
    '<p class="dashboard-subtitle">'
    'CENTRALIZED SECURITY MONITORING · THREAT ANALYSIS · INCIDENT VISIBILITY'
    '</p>',
    unsafe_allow_html=True,
)

st.divider()


# Overview
if page == "Overview":

    st.markdown("### Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Security Records",
        f"{filtered_metrics['total_records']:,}",
    )

    col2.metric(
        "Integrated Modules",
        filtered_metrics["total_modules"],
    )

    col3.metric(
        "Unique IP Entries",
        filtered_metrics["unique_ips"],
    )

    col4.metric(
        "Critical Records",
        filtered_metrics["critical_alerts"],
    )

    st.markdown("### Severity Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Critical", filtered_metrics["critical_alerts"])
    c2.metric("High", filtered_metrics["high_alerts"])
    c3.metric("Medium", filtered_metrics["medium_alerts"])
    c4.metric("Low", filtered_metrics["low_alerts"])

    st.divider()

    left, right = st.columns([1, 1])

    with left:
        chart = severity_chart(filtered)

        if chart:
            st.plotly_chart(chart, use_container_width=True)
        else:
            st.info("No severity information available.")

    with right:
        chart = module_chart(filtered)

        if chart:
            st.plotly_chart(chart, use_container_width=True)
        else:
            st.info("No module records available.")

    st.divider()

    chart = timeline_chart(filtered)

    if chart:
        st.plotly_chart(chart, use_container_width=True)
    else:
        st.info("No valid timestamps available for the timeline.")


# Security Records
elif page == "Security Records":

    st.markdown("### Security Records Explorer")

    st.caption(
        f"Showing {len(filtered):,} records after applying filters."
    )

    display_columns = [
        "timestamp",
        "module",
        "record_type",
        "severity",
        "source_ip",
        "username",
        "event_type",
        "description",
    ]

    display = filtered[display_columns].copy()

    st.dataframe(
        display,
        use_container_width=True,
        hide_index=True,
        height=600,
    )

    if not filtered.empty:
        selected_index = st.selectbox(
            "Inspect a record",
            range(len(filtered)),
            format_func=lambda index: (
                f"{filtered.iloc[index]['module']} | "
                f"{filtered.iloc[index]['event_type'] or 'Record'} | "
                f"{filtered.iloc[index]['severity']}"
            ),
        )

        st.markdown("### Record Details")

        selected_record = filtered.iloc[selected_index]

        st.json(
            selected_record["raw_data"],
            expanded=False,
        )


# Module Monitoring
elif page == "Module Monitoring":

    st.markdown("### Module Monitoring")

    module_summary = (
        filtered.groupby(
            ["module_id", "module"],
            dropna=False,
        )
        .agg(
            total_records=("module", "size"),
            unique_ips=("source_ip", "nunique"),
        )
        .reset_index()
    )

    st.dataframe(
        module_summary,
        use_container_width=True,
        hide_index=True,
    )

    chart = module_chart(filtered)

    if chart:
        st.plotly_chart(chart, use_container_width=True)

    st.markdown("### Integrated Modules")

    for module_id, module_name in sorted(
        {
            (row["module_id"], row["module"])
            for row in frame.to_dict("records")
        }
    ):
        st.write(f"🟢 **Module {module_id}** — {module_name}")


# Data & Exports
elif page == "Data & Exports":

    st.markdown("### Data Sources & Exports")

    col1, col2, col3 = st.columns(3)

    col1.metric("Discovered Reports", result["discovered_files"])
    col2.metric("Successfully Loaded", len(result["loaded_files"]))
    col3.metric("Loading Errors", len(result["errors"]))

    st.markdown("### Loaded Report Files")

    st.dataframe(
        result["loaded_files"],
        use_container_width=True,
        hide_index=True,
    )

    st.markdown("### Export Filtered Records")

    csv_data = export_csv(filtered)
    json_data = export_json(filtered)

    col1, col2 = st.columns(2)

    with col1:
        st.download_button(
            "⬇ Download CSV",
            data=csv_data,
            file_name="soc_security_records.csv",
            mime="text/csv",
            use_container_width=True,
        )

    with col2:
        st.download_button(
            "⬇ Download JSON",
            data=json_data,
            file_name="soc_security_records.json",
            mime="application/json",
            use_container_width=True,
        )

    if result["errors"]:
        st.markdown("### Report Loading Errors")

        st.dataframe(
            result["errors"],
            use_container_width=True,
            hide_index=True,
        )


st.divider()

st.caption(
    "SOC Security Dashboard | Integrated Modules 01–14 | "
    "Python · Streamlit · Pandas · Plotly"
)
