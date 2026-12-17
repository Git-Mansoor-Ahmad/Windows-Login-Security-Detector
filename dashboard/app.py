
import streamlit as st
import pandas as pd
import os
from streamlit_autorefresh import st_autorefresh

st.set_page_config(
    page_title="Windows Login Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# Automatically refresh dashboard every 30 seconds
st_autorefresh(
    interval=30 * 1000,
    key="dashboard_refresh"
)

st.title("Windows Login Security Dashboard")
st.caption("SOC Analyst Monitoring Interface")

# Report paths
security_file = "reports/security_report.csv"
correlation_file = "reports/login_correlations.csv"
rdp_file = "reports/rdp_alerts.csv"
activity_file = "reports/login_activity.csv"
human_activity_file = "reports/human_login_activity.csv"


# Load CSV reports
def load_report(file_path):
    if os.path.exists(file_path):
        try:
            return pd.read_csv(file_path)
        except pd.errors.EmptyDataError:
            return pd.DataFrame()
    return pd.DataFrame()


# Load reports
security_df = load_report(security_file)
correlation_df = load_report(correlation_file)
rdp_df = load_report(rdp_file)
activity_df = load_report(activity_file)
human_activity_df = load_report(human_activity_file)


# Calculate login statistics
total_events = len(activity_df)
successful_logins = 0
failed_logins = 0

if not activity_df.empty and "EventID" in activity_df.columns:
    event_ids = pd.to_numeric(activity_df["EventID"], errors="coerce")
    successful_logins = int((event_ids == 4624).sum())
    failed_logins = int((event_ids == 4625).sum())


# Calculate human-oriented login statistics
human_total = len(human_activity_df)
human_successful = 0
human_failed = 0

if not human_activity_df.empty and "EventID" in human_activity_df.columns:
    human_event_ids = pd.to_numeric(
        human_activity_df["EventID"], errors="coerce"
    )
    human_successful = int((human_event_ids == 4624).sum())
    human_failed = int((human_event_ids == 4625).sum())


# Calculate alert statistics
total_correlations = len(correlation_df)
total_rdp_alerts = len(rdp_df)
total_failed = len(security_df)

high_alerts = 0

for df in [security_df, rdp_df, correlation_df]:
    if not df.empty and "Severity" in df.columns:
        high_alerts += int(
            (df["Severity"].astype(str).str.lower() == "high").sum()
        )


# Security Overview
st.subheader("Security Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Login Events", total_events)
col2.metric("Successful Logins", successful_logins)
col3.metric("Failed Logins", failed_logins)
col4.metric("High Severity Findings", high_alerts)

st.divider()


# Login Activity Analysis
st.subheader("Login Activity Analysis")

login_counts = pd.DataFrame(
    {"Events": [successful_logins, failed_logins]},
    index=["Successful Logins", "Failed Logins"]
)

st.bar_chart(login_counts)

st.divider()


# Login Activity Trend
st.subheader("Login Activity Trend")

if not activity_df.empty and "TimeCreated" in activity_df.columns:

    trend_df = activity_df.copy()

    trend_df["TimeCreated"] = pd.to_datetime(
        trend_df["TimeCreated"],
        errors="coerce"
    )

    trend_df = trend_df.dropna(subset=["TimeCreated"])

    trend_df["EventID"] = pd.to_numeric(
        trend_df["EventID"],
        errors="coerce"
    )

    trend_df["Login Result"] = trend_df["EventID"].map({
        4624: "Successful Logins",
        4625: "Failed Logins"
    })

    trend_df = trend_df.dropna(subset=["Login Result"])

    if not trend_df.empty:

        trend_df["Hour"] = trend_df["TimeCreated"].dt.floor("h")

        trend_counts = (
            trend_df.groupby(["Hour", "Login Result"])
            .size()
            .unstack(fill_value=0)
        )

        trend_counts = trend_counts.reindex(
            columns=["Successful Logins", "Failed Logins"],
            fill_value=0
        )

        st.line_chart(trend_counts)

        st.caption(
            "Shows the number of successful and failed login events "
            "grouped by hour."
        )

    else:
        st.info("No valid login trend data available.")

else:
    st.info("No timestamp data available for login trends.")

st.divider()


# Human Login Overview
st.subheader("Human Login Overview")

col1, col2, col3 = st.columns(3)

col1.metric("Human Login Events", human_total)
col2.metric("Successful Human Logins", human_successful)
col3.metric("Failed Human Logins", human_failed)

st.caption(
    "Includes Logon Types 2, 7, 10 and 11. "
    "This is an operational filter, not proof that every event "
    "represents a human user."
)

st.divider()


# Detection Summary
st.subheader("Detection Summary")

col1, col2, col3 = st.columns(3)

col1.metric("Failed Login Report Records", total_failed)
col2.metric("RDP Alerts", total_rdp_alerts)
col3.metric("Login Correlations", total_correlations)

st.divider()


# Alert Severity Analysis
st.subheader("Alert Severity Distribution")

severity_data = []

for df in [security_df, rdp_df, correlation_df]:
    if not df.empty and "Severity" in df.columns:
        severity_data.extend(
            df["Severity"].dropna().astype(str).tolist()
        )

if severity_data:
    severity_counts = pd.Series(severity_data).value_counts()
    severity_chart = severity_counts.to_frame(name="Findings")
    st.bar_chart(severity_chart)
else:
    st.info("No severity findings available.")


# Login Type Analysis
st.subheader("Login Type Analysis")

if not activity_df.empty and "LogonType" in activity_df.columns:

    logon_type_counts = (
        activity_df["LogonType"]
        .fillna("Unknown")
        .astype(str)
        .value_counts()
    )

    st.bar_chart(
        logon_type_counts.to_frame(name="Login Events")
    )

    logon_type_names = {
        "2": "Interactive Login",
        "3": "Network Login",
        "4": "Batch Login",
        "5": "Service Login",
        "7": "Unlock",
        "8": "Network Cleartext",
        "9": "New Credentials",
        "10": "Remote Interactive (RDP)",
        "11": "Cached Interactive"
    }

    details = logon_type_counts.rename_axis(
        "Logon Type"
    ).reset_index(name="Events")

    details["Description"] = details["Logon Type"].map(
        logon_type_names
    ).fillna("Other / Unknown")

    st.dataframe(details, width="stretch")

else:
    st.info("No login type data available.")

st.divider()


# Human Login Activity
st.subheader("Human Login Activity")

if not human_activity_df.empty:

    human_display = human_activity_df.copy()

    if "TimeCreated" in human_display.columns:
        human_display["TimeCreated"] = pd.to_datetime(
            human_display["TimeCreated"],
            errors="coerce"
        )

        human_display = human_display.sort_values(
            "TimeCreated",
            ascending=False
        )

    st.write(f"Human login records: {len(human_display)}")

    st.dataframe(
        human_display.head(50),
        width="stretch"
    )

else:
    st.info("No human login activity records available.")

st.divider()


# Login Investigation Timeline
st.subheader("Login Investigation Timeline")

if not human_activity_df.empty:

    timeline_df = human_activity_df.copy()

    # Convert timestamps
    timeline_df["TimeCreated"] = pd.to_datetime(
        timeline_df["TimeCreated"],
        errors="coerce"
    )

    timeline_df = timeline_df.dropna(
        subset=["TimeCreated"]
    )

    # Sort newest first
    timeline_df = timeline_df.sort_values(
        "TimeCreated",
        ascending=False
    )

    # Map login results
    timeline_df["Login Result"] = (
        pd.to_numeric(timeline_df["EventID"], errors="coerce")
        .map({
            4624: "Successful Login",
            4625: "Failed Login"
        })
        .fillna("Other Event")
    )

    # Username filter
    if "TargetUserName" in timeline_df.columns:

        usernames = sorted(
            timeline_df["TargetUserName"]
            .fillna("Unknown")
            .astype(str)
            .unique()
            .tolist()
        )

        selected_username = st.selectbox(
            "Filter by Username",
            ["All"] + usernames,
            key="timeline_username"
        )

        if selected_username != "All":
            timeline_df = timeline_df[
                timeline_df["TargetUserName"]
                .fillna("Unknown")
                .astype(str) == selected_username
            ]

    # Login result filter
    result_options = ["All"] + sorted(
        timeline_df["Login Result"].dropna().unique().tolist()
    )

    selected_result = st.selectbox(
        "Filter by Login Result",
        result_options,
        key="timeline_result"
    )

    if selected_result != "All":
        timeline_df = timeline_df[
            timeline_df["Login Result"] == selected_result
        ]

    # Logon type filter
    if "LogonType" in timeline_df.columns:

        logon_options = ["All"] + sorted(
            timeline_df["LogonType"]
            .fillna("Unknown")
            .astype(str)
            .unique()
            .tolist()
        )

        selected_logon = st.selectbox(
            "Filter by Logon Type",
            logon_options,
            key="timeline_logon_type"
        )

        if selected_logon != "All":
            timeline_df = timeline_df[
                timeline_df["LogonType"]
                .fillna("Unknown")
                .astype(str) == selected_logon
            ]

    st.write(f"Matching Timeline Events: {len(timeline_df)}")

    timeline_columns = [
        "TimeCreated",
        "TargetUserName",
        "EventID",
        "LogonType",
        "IpAddress",
        "Login Result"
    ]

    timeline_columns = [
        column for column in timeline_columns
        if column in timeline_df.columns
    ]

    # Prepare filtered timeline
    timeline_export = timeline_df[timeline_columns]

    # CSV download button
    csv_data = timeline_export.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        label="Download Timeline Report (CSV)",
        data=csv_data,
        file_name="login_investigation_timeline.csv",
        mime="text/csv",
        key="download_timeline"
    )

    # Display timeline
    st.dataframe(
        timeline_export,
        width="stretch",
        hide_index=True
    )

else:
    st.info("No login events available for the timeline.")

st.divider()


# Recent Security Activity with Interactive Filters
st.subheader("Recent Security Activity")

if not activity_df.empty:

    filtered_activity = activity_df.copy()

    # Event ID filter
    if "EventID" in filtered_activity.columns:
        event_options = ["All"] + sorted(
            filtered_activity["EventID"]
            .dropna()
            .astype(str)
            .unique()
            .tolist()
        )

        selected_event = st.selectbox(
            "Filter by Event ID",
            event_options,
            key="recent_event"
        )

        if selected_event != "All":
            filtered_activity = filtered_activity[
                filtered_activity["EventID"].astype(str) == selected_event
            ]

    # Username filter
    if "TargetUserName" in filtered_activity.columns:
        username_options = ["All"] + sorted(
            filtered_activity["TargetUserName"]
            .fillna("Unknown")
            .astype(str)
            .unique()
            .tolist()
        )

        selected_username = st.selectbox(
            "Filter by Username",
            username_options,
            key="recent_username"
        )

        if selected_username != "All":
            filtered_activity = filtered_activity[
                filtered_activity["TargetUserName"]
                .fillna("Unknown")
                .astype(str) == selected_username
            ]

    # Logon Type filter
    if "LogonType" in filtered_activity.columns:
        logon_options = ["All"] + sorted(
            filtered_activity["LogonType"]
            .fillna("Unknown")
            .astype(str)
            .unique()
            .tolist()
        )

        selected_logon = st.selectbox(
            "Filter by Logon Type",
            logon_options,
            key="recent_logon_type"
        )

        if selected_logon != "All":
            filtered_activity = filtered_activity[
                filtered_activity["LogonType"]
                .fillna("Unknown")
                .astype(str) == selected_logon
            ]

    # Sort by latest activity
    if "TimeCreated" in filtered_activity.columns:
        filtered_activity["TimeCreated"] = pd.to_datetime(
            filtered_activity["TimeCreated"],
            errors="coerce"
        )

        filtered_activity = filtered_activity.sort_values(
            "TimeCreated",
            ascending=False
        )

    st.write(f"Matching Events: {len(filtered_activity)}")

    st.dataframe(
        filtered_activity.head(50),
        width="stretch"
    )

else:
    st.info("No login activity records available.")

st.divider()


# Failed Login Report
st.subheader("Failed Login Security Report")

if not security_df.empty:
    st.dataframe(security_df, width="stretch")
else:
    st.info("No failed login records available.")


# RDP Security Report
st.subheader("RDP Security Alerts")

if not rdp_df.empty:
    st.dataframe(rdp_df, width="stretch")
else:
    st.info("No RDP alerts available.")


# Login Correlation Report
st.subheader("Login Correlation Findings")

if not correlation_df.empty:
    st.dataframe(correlation_df, width="stretch")
else:
    st.info("No login correlation findings available.")


# Manual Refresh
if st.button("Refresh Dashboard"):
    st.rerun()

st.caption(
    "Data source: Windows Login Security Detector CSV reports."
)
