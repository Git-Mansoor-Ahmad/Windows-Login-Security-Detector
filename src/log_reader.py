"""
Windows Security Event Log reader, parser, and event classifier.
Converts raw Windows events into a clean, consistent format with UTC timestamps.
"""

from datetime import datetime, timezone
import json
import subprocess
import xml.etree.ElementTree as ET

from src.config import (
    INITIAL_FETCH_LIMIT,
    LOGON_TYPE_LABELS,
    MONITORED_EVENT_IDS,
)

try:
    import pywintypes
    import win32evtlog
except ImportError:
    pywintypes = None
    win32evtlog = None


EVENT_XML_NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}

EVENT_CSV_FIELDS = [
    "record_id",
    "event_id",
    "timestamp",
    "username",
    "logon_type",
    "activity_type",
    "status",
    "source_ip",
    "failure_reason",
    "process_name",
]


def clean_field(value, default="-"):
    """Return a clean string or a safe fallback when an event field is missing."""
    if value is None:
        return default
    text = str(value).strip()
    if text in ("", "None", "null"):
        return default
    return text


def parse_timestamp(value):
    """
    Parse an ISO timestamp string into a UTC-aware datetime object.
    Returns None if the timestamp is missing or invalid.
    """
    if not value:
        return None

    text = str(value).strip()
    if not text:
        return None

    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None

    # If a timestamp has no timezone info, assume UTC so comparisons never crash
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)

    return dt.astimezone(timezone.utc)


def format_utc_timestamp(value):
    """Convert any valid timestamp string into a consistent UTC ISO-8601 string."""
    dt = parse_timestamp(value)
    if dt is None:
        return ""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_logon_type(logon_type):
    """Map a Windows LogonType code to an accurate authentication description."""
    code = clean_field(logon_type, default="-")
    if code == "-":
        return "Not Applicable"
    return LOGON_TYPE_LABELS.get(code, "Other Authentication Type")


def classify_event(event_id, logon_type="-"):
    """
    Classify an authentication or workstation event into (status, activity_type).
    Avoids counting every 4624 event as a human interactive login.
    """
    try:
        eid = int(event_id)
    except (TypeError, ValueError):
        return ("OTHER", "Unknown Security Event")

    code = clean_field(logon_type, default="-")

    if eid == 4624:
        return ("SUCCESS", classify_logon_type(code))

    if eid == 4625:
        if code in ("10", "12"):
            return ("FAILED", "Failed Remote Desktop (RDP) Authentication")
        return ("FAILED", "Failed Authentication")

    if eid == 4800:
        return ("INFO", "Workstation Locked")

    if eid == 4801:
        return ("INFO", "Workstation Unlocked")

    return ("OTHER", "Other Security Event")


def normalize_event(raw_event):
    """
    Convert either a snake_case event dict or a legacy PascalCase event dict
    into the standard project event dictionary.
    """
    record_id = raw_event.get("record_id", raw_event.get("RecordID", 0))
    try:
        record_id = int(record_id) if record_id not in ("", None) else 0
    except (TypeError, ValueError):
        record_id = 0

    raw_event_id = raw_event.get("event_id", raw_event.get("EventID", 0))
    try:
        event_id = int(raw_event_id)
    except (TypeError, ValueError):
        event_id = 0

    raw_time = raw_event.get("timestamp", raw_event.get("TimeCreated", ""))
    utc_timestamp = format_utc_timestamp(raw_time)

    username = clean_field(
        raw_event.get("username", raw_event.get("TargetUserName")),
        default="Unknown",
    )
    if username == "-":
        username = "Unknown"

    logon_type = clean_field(
        raw_event.get("logon_type", raw_event.get("LogonType")),
        default="-",
    )

    source_ip = clean_field(
        raw_event.get("source_ip", raw_event.get("IpAddress")),
        default="-",
    )

    failure_reason = clean_field(
        raw_event.get("failure_reason", raw_event.get("FailureReason")),
        default="-",
    )

    process_name = clean_field(
        raw_event.get("process_name", raw_event.get("ProcessName")),
        default="-",
    )

    status, activity_type = classify_event(event_id, logon_type)

    return {
        "record_id": record_id,
        "event_id": event_id,
        "timestamp": utc_timestamp,
        "username": username,
        "logon_type": logon_type,
        "activity_type": activity_type,
        "status": status,
        "source_ip": source_ip,
        "failure_reason": failure_reason,
        "process_name": process_name,
    }


def parse_event_xml(xml_text):
    """
    Parse a Windows Security Event XML string into a normalized event dictionary.
    Returns None if the XML is malformed or missing required System elements.
    """
    if not xml_text:
        return None

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    system = root.find("e:System", EVENT_XML_NAMESPACE)
    if system is None:
        return None

    event_id_elem = system.find("e:EventID", EVENT_XML_NAMESPACE)
    record_id_elem = system.find("e:EventRecordID", EVENT_XML_NAMESPACE)
    time_elem = system.find("e:TimeCreated", EVENT_XML_NAMESPACE)

    if event_id_elem is None or not event_id_elem.text:
        return None

    event_data = {}
    for item in root.findall(".//e:EventData/e:Data", EVENT_XML_NAMESPACE):
        field_name = item.attrib.get("Name", "")
        if field_name:
            event_data[field_name] = item.text or ""

    raw_event = {
        "record_id": record_id_elem.text if record_id_elem is not None else 0,
        "event_id": event_id_elem.text,
        "timestamp": time_elem.attrib.get("SystemTime", "") if time_elem is not None else "",
        "username": event_data.get("TargetUserName", ""),
        "logon_type": event_data.get("LogonType", "-"),
        "source_ip": event_data.get("IpAddress", "-"),
        "failure_reason": event_data.get("FailureReason") or event_data.get("SubStatus", "-"),
        "process_name": event_data.get("ProcessName", "-"),
    }

    return normalize_event(raw_event)


def build_event_xpath_query(event_ids=MONITORED_EVENT_IDS, min_record_id=None):
    """Build an XPath filter string for Windows Event Log queries."""
    id_conditions = " or ".join(f"EventID={eid}" for eid in event_ids)
    if min_record_id is not None and min_record_id > 0:
        return f"*[System[({id_conditions}) and EventRecordID > {int(min_record_id)}]]"
    return f"*[System[({id_conditions})]]"


def read_login_events(max_events=INITIAL_FETCH_LIMIT):
    """
    Retrieve recent Windows Security authentication events.
    Uses win32evtlog when available and falls back to PowerShell Get-WinEvent.
    """
    if win32evtlog is not None:
        return _read_events_with_win32(max_events)
    return _read_events_with_powershell(max_events)


def _read_events_with_win32(max_events):
    """Read recent events directly from the Windows Security log using pywin32."""
    query_text = build_event_xpath_query()
    try:
        query_handle = win32evtlog.EvtQuery(
            "Security",
            win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
            query_text,
        )
    except Exception as exc:
        error_code = getattr(exc, "winerror", None)
        if error_code == 5 or "Access is denied" in str(exc):
            print("Permission denied: Run PowerShell as Administrator to read Windows Security logs.")
        else:
            print(f"Error opening Windows Security log: {exc}")
        return []

    collected = []
    batch_size = 50

    try:
        while len(collected) < max_events:
            remaining = max_events - len(collected)
            handles = win32evtlog.EvtNext(query_handle, min(batch_size, remaining), 0)
            if not handles:
                break

            for handle in handles:
                xml_data = win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)
                parsed = parse_event_xml(xml_data)
                if parsed is not None:
                    collected.append(parsed)
    except Exception as exc:
        print(f"Error reading Security events: {exc}")

    return sorted(collected, key=lambda item: item["record_id"])


def _read_events_with_powershell(max_events):
    """Fallback method using PowerShell Get-WinEvent if pywin32 is unavailable."""
    ids_csv = ", ".join(str(eid) for eid in MONITORED_EVENT_IDS)
    ps_script = f"""
    $events = @(
        Get-WinEvent -FilterHashtable @{{
            LogName = 'Security'
            Id = {ids_csv}
        }} -MaxEvents {int(max_events)} -ErrorAction Stop |
        ForEach-Object {{ $_.ToXml() }}
    )
    ConvertTo-Json -InputObject $events -Compress
    """

    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps_script],
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        print("Error reading Windows Security logs (ensure Administrator privileges):")
        print(result.stderr.strip())
        return []

    output = result.stdout.strip()
    if not output:
        return []

    try:
        xml_items = json.loads(output)
    except json.JSONDecodeError:
        return []

    if isinstance(xml_items, str):
        xml_items = [xml_items]

    collected = []
    for xml_text in xml_items:
        parsed = parse_event_xml(xml_text)
        if parsed is not None:
            collected.append(parsed)

    return sorted(collected, key=lambda item: item["record_id"])
