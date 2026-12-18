# Windows Login Security Detector

A beginner-friendly Python and Streamlit project for monitoring Windows Security authentication events, classifying logon activity, detecting suspicious patterns, and visualizing results in a dark SOC-style dashboard.

**Designed & Developed by Mansoor Ahmad**  
Cybersecurity | SOC Analyst Enthusiast

---

## 1. Project Introduction

**Windows Login Security Detector** reads Windows Security Event Logs, stores parsed authentication events in CSV files, runs simple rule-based security checks, and displays findings in a live Streamlit dashboard.

It is designed so a beginner in Python and cybersecurity can read every file, understand how each detection rule works, and explain the full workflow during SOC Analyst internship interviews.

## 2. Purpose

In real Security Operations Center (SOC) environments, analysts monitor authentication logs to spot brute-force attempts, suspicious Remote Desktop (RDP) activity, and unusual login sequences. This project demonstrates those core concepts locally on Windows using simple, transparent Python code without complex databases or machine learning.

## 3. Features

- **Windows Security Event Collection:** Monitors Event IDs `4624` (successful authentication), `4625` (failed authentication), and `4800`/`4801` (workstation lock/unlock when auditing is enabled).
- **Accurate Event Classification:** Separates Interactive, Network, Service, Workstation Unlock-related, Remote Desktop (RDP), and Failed authentication events instead of treating every `4624` event as a human login.
- **Simple Detection Rules:**
  - **Possible Brute Force:** Triggers a `High` severity alert when the same username (or same external source IP) has `5` or more failed authentication attempts within `5` minutes.
  - **Suspicious RDP Activity:** Triggers an alert when `3` or more failed RDP authentication attempts (Logon Type `10` or `12`) occur within `5` minutes.
  - **Failed Attempts Followed by Success:** Triggers an investigation alert when `3` or more failed attempts for a username are followed by a successful authentication within `10` minutes.
- **Configurable Thresholds:** All thresholds and time windows live in `src/config.py`.
- **Duplicate Prevention & Reliable Storage:** Prevents duplicate events using Windows `EventRecordID` and prevents duplicate alerts using `alert_key`. Stores timestamps consistently in **UTC** in CSV files.
- **Dark SOC Dashboard (Streamlit):** Displays overview metrics, filtered event logs, analytics charts, security alerts, and CSV download buttons—converting timestamps to **Pakistan Standard Time (PKT, Asia/Karachi)** for readability.

## 4. Technologies Used

- **Python** — Core logic, event parsing, and detection rules
- **pywin32 (`win32evtlog`)** — Reading Windows Security Event Logs
- **Pandas** — Data cleaning, timezone conversion, and analytics
- **Streamlit** — Interactive dark SOC-style web dashboard
- **CSV** — Simple, human-readable storage for events and alerts
- **unittest** — Automated testing with simulated events

## 5. Project Structure

```text
Windows-Login-Detector/
├── .streamlit/
│   └── config.toml          # Dark SOC theme settings for Streamlit
├── dashboard/
│   └── app.py               # Streamlit SOC dashboard (separate process)
├── reports/
│   ├── live_events.csv      # Collected authentication events (UTC)
│   └── security_alerts.csv  # Generated security alerts (UTC)
├── src/
│   ├── __init__.py
│   ├── config.py            # Thresholds, file paths, and logon type labels
│   ├── log_reader.py        # Event XML parsing, UTC formatting, classification
│   ├── live_collector.py    # Continuous Windows Security log collector
│   ├── detector.py          # Repeated-failure and suspicious-RDP rules
│   ├── correlator.py        # Repeated-failure-then-success correlation rule
│   └── reporter.py          # Safe CSV loading/saving with deduplication
├── tests/
│   ├── __init__.py
│   ├── test_event_parsing.py # Simulated event parsing & classification tests
│   ├── test_detector.py      # Simulated detection & correlation tests
│   └── test_storage.py       # CSV deduplication & empty/missing file tests
├── main.py                  # One-shot scanner (collect + detect + save CSV)
├── requirements.txt         # Python dependencies
└── README.md
```

## 6. How It Works

1. **Collection (`src/live_collector.py` or `main.py`):** Queries Windows Security Event Logs (`4624`, `4625`, `4800`, `4801`). Administrator privileges are required on Windows to read the Security log.
2. **Parsing & Classification (`src/log_reader.py`):** Extracts `EventRecordID`, `EventID`, `TimeCreated` (normalized to UTC), `TargetUserName`, `LogonType`, `IpAddress`, `FailureReason`, and `ProcessName`. Classifies the event accurately based on Event ID and Logon Type.
3. **Storage (`src/reporter.py`):** Appends only unseen events to `reports/live_events.csv` (using `record_id` to prevent duplicates).
4. **Detection (`src/detector.py` & `src/correlator.py`):** Checks collected events against configurable thresholds and writes deduplicated alerts to `reports/security_alerts.csv`.
5. **Visualization (`dashboard/app.py`):** Runs as a separate Streamlit process, reads both CSVs safely, converts UTC timestamps to PKT (`Asia/Karachi`), and lets analysts filter events and download CSV reports.

## 7. Installation

Open **PowerShell** inside the project directory:

```powershell
cd <project-directory>
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## 8. How to Run

The collector and dashboard run as **two separate processes** in two PowerShell windows.

### Terminal 1 — Start the Collector (Run PowerShell as Administrator)

```powershell
cd <project-directory>
.\venv\Scripts\Activate.ps1
python -m src.live_collector
```

*(Optional one-shot scan instead of continuous live polling: `python main.py`)*

### Terminal 2 — Start the Dashboard (Normal PowerShell)

```powershell
cd <project-directory>
.\venv\Scripts\Activate.ps1
python -m streamlit run dashboard/app.py
```

Open the local URL printed by Streamlit (typically `http://localhost:8501`).

## 9. Example Detection

Suppose the account `alice` has 5 failed login attempts (Event ID `4625`) between `07:00` and `07:03` PKT (`02:00`–`02:03` UTC):

- **Alert Name:** `Possible Brute Force (Repeated Failed Logins)`
- **Severity:** `High`
- **Username:** `alice`
- **Reason:** `5 failed login attempts for username 'alice' within 5 minutes (threshold: 5).`
- **Evidence:** Lists the exact `Event ID: 4625`, `Record IDs`, and `Source IP` values so an analyst can verify the alert.

Note: Alerts highlight suspicious patterns for investigation; they do **not** automatically confirm a malicious attack.

## 10. Testing

All automated tests use **simulated events** and temporary directories so real `reports/` data is never modified.

```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

## 11. Limitations

- **Administrator Privileges Required:** Windows blocks non-admin accounts from reading the `Security` event log.
- **Not Every 4624 Is a Human Login:** Windows logs Event ID `4624` for background services (`LogonType 5`), network connections (`LogonType 3`), and workstation unlocks (`LogonType 7`), as well as interactive logins (`LogonType 2` / `11`).
- **Missing Usernames and Source IPs:** When authentication fails early or occurs locally, Windows often records `-` (normalized as `Unknown`) for username or `-` / `127.0.0.1` for source IP.
- **Workstation Lock/Unlock (`4800`/`4801`):** Windows only writes Events `4800` and `4801` if *Audit Other Logon/Logoff Events* is enabled in Local Security Policy.
- **Single-Host Scope:** Designed for local monitoring on a single Windows machine using CSV storage rather than enterprise multi-host log forwarding.

---

GitHub: [https://github.com/Git-Mansoor-Ahmad](https://github.com/Git-Mansoor-Ahmad)  
*This is an educational SOC portfolio project.*
