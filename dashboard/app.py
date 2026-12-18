"""
Windows Login Security Detector - Dark SOC Dashboard (Streamlit).
Reads authentication events and security alerts from CSV files
and displays timestamps in Pakistan Standard Time (Asia/Karachi).
"""

import os
import sys

import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

# Ensure project root is on sys.path so imports work cleanly from any working directory
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.config import (  # noqa: E402
    ALERTS_CSV_PATH,
    CORRELATION_MIN_FAILURES,
    CORRELATION_WINDOW_MINUTES,
    DISPLAY_TIMEZONE,
    EVENTS_CSV_PATH,
    FAILED_LOGIN_THRESHOLD,
    FAILED_LOGIN_WINDOW_MINUTES,
    RDP_FAILED_THRESHOLD,
    RDP_WINDOW_MINUTES,
    SAMPLE_ALERTS_CSV_PATH,
    SAMPLE_EVENTS_CSV_PATH,
)
from src.detector import run_all_detections  # noqa: E402
from src.log_reader import normalize_event  # noqa: E402


# ============================================================
# PAGE SETUP & DARK SOC STYLING
# ============================================================

st.set_page_config(
    page_title="Windows Login Security Detector",
    page_icon="🛡️",
    layout="wide",
)

st.markdown(
    """
    <style>
        .stApp {
            background-color: #0B0F19;
            color: #E2E8F0;
        }
        div[data-testid="stMetric"] {
            background-color: #131A29;
            border: 1px solid #1E293B;
            border-radius: 10px;
            padding: 14px 18px;
        }
        div[data-testid="stMetricLabel"] {
            color: #94A3B8;
            font-size: 0.9rem;
        }
        div[data-testid="stMetricValue"] {
            color: #F8FAFC;
            font-weight: 700;
        }
        .soc-banner {
            background-color: #131A29;
            border-left: 4px solid #38BDF8;
            padding: 12px 16px;
            border-radius: 6px;
            margin-bottom: 16px;
        }
    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def resolve_path(relative_path):
    """Build an absolute path inside the project directory."""
    if os.path.isabs(relative_path):
        return relative_path
    return os.path.join(PROJECT_ROOT, relative_path)


def load_csv_safely(file_path):
    """Load a CSV file into a Pandas DataFrame without crashing on missing or empty files."""
    if not os.path.isfile(file_path) or os.path.getsize(file_path) == 0:
        return pd.DataFrame()

    try:
        return pd.read_csv(file_path)
    except (pd.errors.EmptyDataError, pd.errors.ParserError, OSError):
        return pd.DataFrame()


def convert_utc_to_pkt(series):
    """Convert a Pandas series of UTC timestamps to Pakistan Standard Time (Asia/Karachi)."""
    parsed = pd.to_datetime(series, errors="coerce", utc=True)
    return parsed.dt.tz_convert(DISPLAY_TIMEZONE)


def _safe_text_series(df, column, default):
    """Return a clean string Series even if a column is missing from the CSV."""
    if column in df.columns:
        return df[column].fillna(default).astype(str)
    return pd.Series([default] * len(df), index=df.index, dtype="object")


def prepare_events_dataframe(df):
    """Clean and standardize event columns for dashboard display."""
    if df.empty:
        return df

    clean_df = df.copy()
    raw_event_ids = clean_df["event_id"] if "event_id" in clean_df.columns else pd.Series([None] * len(clean_df), index=clean_df.index)
    raw_timestamps = clean_df["timestamp"] if "timestamp" in clean_df.columns else pd.Series([""] * len(clean_df), index=clean_df.index)

    clean_df["event_id"] = pd.to_numeric(raw_event_ids, errors="coerce")
    clean_df["timestamp_pkt"] = convert_utc_to_pkt(raw_timestamps)
    clean_df["username"] = _safe_text_series(clean_df, "username", "Unknown")
    clean_df["logon_type"] = _safe_text_series(clean_df, "logon_type", "-")
    clean_df["activity_type"] = _safe_text_series(clean_df, "activity_type", "Unknown")
    clean_df["status"] = _safe_text_series(clean_df, "status", "UNKNOWN").str.upper()
    clean_df["source_ip"] = _safe_text_series(clean_df, "source_ip", "-")
    clean_df["failure_reason"] = _safe_text_series(clean_df, "failure_reason", "-")

    return clean_df.sort_values("timestamp_pkt", ascending=False, na_position="last")


def prepare_alerts_dataframe(df):
    """Clean and standardize alert columns for dashboard display."""
    if df.empty:
        return df

    clean_df = df.copy()
    raw_timestamps = clean_df["timestamp"] if "timestamp" in clean_df.columns else pd.Series([""] * len(clean_df), index=clean_df.index)

    clean_df["timestamp_pkt"] = convert_utc_to_pkt(raw_timestamps)
    clean_df["alert_name"] = _safe_text_series(clean_df, "alert_name", "Security Alert")
    clean_df["severity"] = _safe_text_series(clean_df, "severity", "Medium")
    clean_df["username"] = _safe_text_series(clean_df, "username", "Unknown")
    clean_df["reason"] = _safe_text_series(clean_df, "reason", "")
    clean_df["evidence"] = _safe_text_series(clean_df, "evidence", "")

    return clean_df.sort_values("timestamp_pkt", ascending=False, na_position="last")


def analyze_uploaded_csv(uploaded_file):
    """
    Read an uploaded events CSV in memory, normalize events,
    and run detection rules without saving anything to disk.
    Returns (events_df, alerts_df, error_message).
    """
    if uploaded_file is None:
        return pd.DataFrame(), pd.DataFrame(), None

    try:
        raw_df = pd.read_csv(uploaded_file)
    except (pd.errors.EmptyDataError, pd.errors.ParserError, UnicodeDecodeError, OSError):
        return pd.DataFrame(), pd.DataFrame(), "Could not parse the uploaded CSV file. Please upload a valid events CSV."

    if raw_df.empty:
        return pd.DataFrame(), pd.DataFrame(), "The uploaded CSV file contains no rows."

    # Normalize each row so detection rules work on both current and legacy event CSVs
    normalized_rows = [normalize_event(row) for row in raw_df.to_dict(orient="records")]
    events_out = prepare_events_dataframe(pd.DataFrame(normalized_rows))

    generated_alerts = run_all_detections(normalized_rows)
    alerts_out = prepare_alerts_dataframe(pd.DataFrame(generated_alerts))

    return events_out, alerts_out, None


# ============================================================
# DATA SOURCE SELECTION & SIDEBAR CONTROLS
# ============================================================

local_events_file = resolve_path(EVENTS_CSV_PATH)
local_alerts_file = resolve_path(ALERTS_CSV_PATH)
sample_events_file = resolve_path(SAMPLE_EVENTS_CSV_PATH)
sample_alerts_file = resolve_path(SAMPLE_ALERTS_CSV_PATH)

has_local_events = os.path.isfile(local_events_file) and os.path.getsize(local_events_file) > 0

with st.sidebar:
    st.header("SOC Controls")
    data_mode = st.selectbox(
        "Data Source",
        [
            "Auto (Local or Demo)",
            "Simulated Demo Data",
            "Upload CSV (Analyze Online)",
            "Local Collected Logs",
        ],
    )

    uploaded_csv_file = None
    if data_mode == "Upload CSV (Analyze Online)":
        uploaded_csv_file = st.file_uploader(
            "Upload live_events.csv",
            type=["csv"],
            help="Analyzed in memory only. Nothing is saved to the server or GitHub.",
        )

    using_upload = data_mode == "Upload CSV (Analyze Online)"
    if data_mode == "Simulated Demo Data":
        using_demo = True
    elif data_mode == "Local Collected Logs":
        using_demo = False
    elif using_upload:
        using_demo = False
    else:
        using_demo = not has_local_events

    auto_refresh = st.checkbox(
        "Auto-refresh every 5 seconds",
        value=(not using_demo and not using_upload),
    )
    if auto_refresh:
        st_autorefresh(interval=5 * 1000, key="soc_dashboard_refresh")

    if st.button("Refresh Now", width="stretch"):
        st.rerun()

    st.divider()
    st.subheader("Active Detection Rules")
    st.markdown(
        f"- **Repeated Failures:** {FAILED_LOGIN_THRESHOLD}+ failed attempts for the same username or source IP within {FAILED_LOGIN_WINDOW_MINUTES} min (`High`)\n"
        f"- **Suspicious RDP:** {RDP_FAILED_THRESHOLD}+ failed RDP attempts within {RDP_WINDOW_MINUTES} min (`Medium`/`High`)\n"
        f"- **Failure -> Success:** {CORRELATION_MIN_FAILURES}+ failed attempts followed by success within {CORRELATION_WINDOW_MINUTES} min (`Medium`/`High`)"
    )

    st.divider()
    st.subheader("Analyst Notes")
    st.caption(
        "• Timestamps are stored in UTC and displayed in Pakistan Standard Time (PKT, UTC+5).\n"
        "• Event ID 4624 includes system, service, network, and unlock events—not every 4624 is a separate human login.\n"
        "• Local or incomplete Windows events may show `Unknown` username or `-` / `127.0.0.1` for source IP."
    )


# ============================================================
# LOAD DATA
# ============================================================

upload_error = None
if using_upload:
    events_df, alerts_df, upload_error = analyze_uploaded_csv(uploaded_csv_file)
else:
    events_file = sample_events_file if using_demo else local_events_file
    alerts_file = sample_alerts_file if using_demo else local_alerts_file

    events_df = prepare_events_dataframe(load_csv_safely(events_file))
    alerts_df = prepare_alerts_dataframe(load_csv_safely(alerts_file))


# ============================================================
# HEADER
# ============================================================

st.title("🛡️ Windows Login Security Detector")
if using_upload:
    source_badge = "Uploaded CSV (In-Memory Analysis)"
elif using_demo:
    source_badge = "Simulated Demo Data (Cloud / Preview Mode)"
else:
    source_badge = "Local Collected Windows Security Logs"

st.markdown(
    '<div class="soc-banner">'
    f"<strong>SOC Monitoring Dashboard</strong> &nbsp;|&nbsp; "
    f"Source: <strong>{source_badge}</strong> &nbsp;|&nbsp; "
    "Display Timezone: <strong>PKT (Asia/Karachi)</strong>"
    "</div>",
    unsafe_allow_html=True,
)
if using_upload:
    if upload_error:
        st.warning(upload_error)
    elif uploaded_csv_file is None:
        st.info(
            "Select a `live_events.csv` file in the **SOC Controls** sidebar to analyze your "
            "Windows Security events online (processed in memory only)."
        )
elif using_demo:
    st.info(
        "Viewing **simulated demo events** so anyone can explore the dashboard immediately. "
        "Switch **Data Source** to **Upload CSV (Analyze Online)** in the sidebar to analyze your own "
        "collected `live_events.csv`, or run `python -m src.live_collector` locally on Windows."
    )


# ============================================================
# A. OVERVIEW
# ============================================================

st.subheader("A. Overview")

total_events = len(events_df)
successful_auth_events = (
    int((events_df["event_id"] == 4624).sum()) if not events_df.empty else 0
)
failed_auth_events = (
    int((events_df["event_id"] == 4625).sum()) if not events_df.empty else 0
)
total_alerts = len(alerts_df)

col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Authentication Events", total_events)
col2.metric("Successful Authentication Events", successful_auth_events)
col3.metric("Failed Authentication Events", failed_auth_events)
col4.metric("Security Alerts", total_alerts)

st.caption(
    "Note: 'Successful Authentication Events' counts Windows Event ID 4624 records "
    "(which include interactive, network, service, unlock, and RDP authentications), "
    "not necessarily unique human logins."
)

st.divider()


# ============================================================
# B. AUTHENTICATION MONITORING
# ============================================================

st.subheader("B. Authentication Monitoring")

if events_df.empty:
    st.info(
        "No authentication events found yet. Start the collector in an Administrator "
        "PowerShell window (`python -m src.live_collector` or `python main.py`)."
    )
else:
    filter_col1, filter_col2, filter_col3 = st.columns(3)

    status_options = ["All"] + sorted(events_df["status"].dropna().unique().tolist())
    selected_status = filter_col1.selectbox("Filter by Status", status_options)

    activity_options = ["All"] + sorted(events_df["activity_type"].dropna().unique().tolist())
    selected_activity = filter_col2.selectbox("Filter by Activity Classification", activity_options)

    username_options = ["All"] + sorted(events_df["username"].dropna().unique().tolist())
    selected_username = filter_col3.selectbox("Filter by Username", username_options)

    filtered_events = events_df.copy()
    if selected_status != "All":
        filtered_events = filtered_events[filtered_events["status"] == selected_status]
    if selected_activity != "All":
        filtered_events = filtered_events[filtered_events["activity_type"] == selected_activity]
    if selected_username != "All":
        filtered_events = filtered_events[filtered_events["username"] == selected_username]

    st.write(f"Showing {min(len(filtered_events), 100)} of {len(filtered_events)} matching events")

    display_events = filtered_events[[
        "event_id",
        "username",
        "logon_type",
        "activity_type",
        "source_ip",
        "status",
        "timestamp_pkt",
    ]].rename(columns={
        "event_id": "Event ID",
        "username": "Username",
        "logon_type": "Logon Type",
        "activity_type": "Classification",
        "source_ip": "Source IP",
        "status": "Status",
        "timestamp_pkt": "Timestamp (PKT)",
    })

    st.dataframe(
        display_events.head(100),
        width="stretch",
        hide_index=True,
        column_config={
            "Timestamp (PKT)": st.column_config.DatetimeColumn(
                "Timestamp (PKT)",
                format="YYYY-MM-DD HH:mm:ss",
            )
        },
    )

st.divider()


# ============================================================
# C. SECURITY ANALYTICS
# ============================================================

st.subheader("C. Security Analytics")

if events_df.empty:
    st.info("Analytics charts will appear once authentication events are collected.")
else:
    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.markdown("**Successful vs. Failed Authentication Events**")
        outcome_df = pd.DataFrame(
            {"Events": [successful_auth_events, failed_auth_events]},
            index=["Successful (4624)", "Failed (4625)"],
        )
        st.bar_chart(outcome_df)

    with chart_col2:
        st.markdown("**Authentication Classification Distribution**")
        classification_counts = (
            events_df["activity_type"]
            .value_counts()
            .to_frame(name="Events")
        )
        st.bar_chart(classification_counts)

    st.markdown("**Authentication Activity Over Time (PKT)**")
    trend_df = events_df[events_df["event_id"].isin([4624, 4625])].dropna(subset=["timestamp_pkt"]).copy()

    if trend_df.empty:
        st.info("No timestamped 4624/4625 events available for timeline chart.")
    else:
        trend_df["Hour (PKT)"] = trend_df["timestamp_pkt"].dt.floor("h")
        trend_df["Outcome"] = trend_df["event_id"].map({
            4624: "Successful (4624)",
            4625: "Failed (4625)",
        })
        hourly_counts = (
            trend_df.groupby(["Hour (PKT)", "Outcome"])
            .size()
            .unstack(fill_value=0)
            .reindex(columns=["Successful (4624)", "Failed (4625)"], fill_value=0)
        )
        st.line_chart(hourly_counts)

    with st.expander("View Logon Type Breakdown"):
        logon_summary = (
            events_df.groupby(["logon_type", "activity_type"])
            .size()
            .reset_index(name="Event Count")
            .sort_values("Event Count", ascending=False)
            .rename(columns={"logon_type": "Logon Type", "activity_type": "Classification"})
        )
        st.dataframe(logon_summary, width="stretch", hide_index=True)

st.divider()


# ============================================================
# D. SECURITY ALERTS
# ============================================================

st.subheader("D. Security Alerts")

if alerts_df.empty:
    st.info(
        "No security alerts generated yet. Alerts appear here when detection thresholds "
        "are triggered (for example, 5+ failed attempts within 5 minutes or suspicious RDP activity)."
    )
else:
    high_count = int((alerts_df["severity"].str.lower() == "high").sum())
    medium_count = int((alerts_df["severity"].str.lower() == "medium").sum())

    alert_c1, alert_c2 = st.columns(2)
    alert_c1.metric("High Severity Alerts", high_count)
    alert_c2.metric("Medium Severity Alerts", medium_count)

    display_alerts = alerts_df[[
        "alert_name",
        "severity",
        "username",
        "reason",
        "timestamp_pkt",
        "evidence",
    ]].rename(columns={
        "alert_name": "Alert Name",
        "severity": "Severity",
        "username": "Username",
        "reason": "Detection Reason",
        "timestamp_pkt": "Timestamp (PKT)",
        "evidence": "Related Event Evidence",
    })

    st.dataframe(
        display_alerts,
        width="stretch",
        hide_index=True,
        column_config={
            "Timestamp (PKT)": st.column_config.DatetimeColumn(
                "Timestamp (PKT)",
                format="YYYY-MM-DD HH:mm:ss",
            )
        },
    )
    st.caption(
        "Alerts indicate suspicious authentication patterns for analyst investigation "
        "and do not independently confirm an attack."
    )

st.divider()


# ============================================================
# E. REPORTS
# ============================================================

st.subheader("E. Reports")

rep_col1, rep_col2 = st.columns(2)

with rep_col1:
    if events_df.empty:
        st.info("Authentication events CSV is empty or missing.")
    else:
        events_csv_bytes = events_df.drop(columns=["timestamp_pkt"], errors="ignore").to_csv(
            index=False
        ).encode("utf-8")
        st.download_button(
            label="Download Authentication Events (CSV)",
            data=events_csv_bytes,
            file_name="authentication_events.csv",
            mime="text/csv",
            key="download_events_csv",
        )

with rep_col2:
    if alerts_df.empty:
        st.info("Security alerts CSV is empty or missing.")
    else:
        alerts_csv_bytes = alerts_df.drop(columns=["timestamp_pkt"], errors="ignore").to_csv(
            index=False
        ).encode("utf-8")
        st.download_button(
            label="Download Security Alerts (CSV)",
            data=alerts_csv_bytes,
            file_name="security_alerts.csv",
            mime="text/csv",
            key="download_alerts_csv",
        )
