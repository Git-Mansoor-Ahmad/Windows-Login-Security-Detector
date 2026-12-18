"""
Configuration settings for Windows Login Security Detector.
Keep all paths, thresholds, and classification labels in one place
so they are easy to read and adjust.
"""

# File paths for storing collected events and generated alerts
EVENTS_CSV_PATH = "reports/live_events.csv"
ALERTS_CSV_PATH = "reports/security_alerts.csv"

# Safe, simulated demo data committed in Git so the dashboard works out of the box
# on GitHub clones and free Linux cloud hosting (e.g., Streamlit Community Cloud)
SAMPLE_EVENTS_CSV_PATH = "data/sample_events.csv"
SAMPLE_ALERTS_CSV_PATH = "data/sample_alerts.csv"

# Windows Security Event IDs to monitor
# 4624: Successful logon
# 4625: Failed logon
# 4800: Workstation locked (requires Audit Other Logon/Logoff Events)
# 4801: Workstation unlocked (requires Audit Other Logon/Logoff Events)
MONITORED_EVENT_IDS = (4624, 4625, 4800, 4801)

# Live collector settings
POLL_INTERVAL_SECONDS = 3
INITIAL_FETCH_LIMIT = 100

# Detection thresholds (configurable)
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_MINUTES = 5

RDP_FAILED_THRESHOLD = 3
RDP_WINDOW_MINUTES = 5

CORRELATION_MIN_FAILURES = 3
CORRELATION_WINDOW_MINUTES = 10

# Timezone used for dashboard display (storage always uses UTC)
DISPLAY_TIMEZONE = "Asia/Karachi"

# Values treated as missing or local-only in Windows Security logs
MISSING_VALUES = ("", "-", "None", "null", "Unknown")
LOCAL_ONLY_IPS = ("", "-", "127.0.0.1", "::1", "None", "null")

# Clear human-readable labels for Windows Logon Types
LOGON_TYPE_LABELS = {
    "2": "Interactive Authentication",
    "3": "Network Authentication",
    "4": "Batch Authentication",
    "5": "Service Authentication",
    "7": "Workstation Unlock-Related Authentication",
    "8": "Network Cleartext Authentication",
    "9": "New Credentials Authentication",
    "10": "Remote Desktop (RDP) Authentication",
    "11": "Cached Interactive Authentication",
    "12": "Cached Remote Desktop Authentication",
    "13": "Cached Workstation Unlock Authentication",
}
