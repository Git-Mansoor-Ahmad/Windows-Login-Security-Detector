# Windows Login Security Detector

**Live Demo:** https://windows-app-security-detector.streamlit.app/

A Python-based Windows Security Event Log monitoring tool with authentication analysis, suspicious login detection, security alerts, and a Streamlit SOC dashboard.

A Python and Streamlit-based security monitoring project that collects Windows Security authentication events, classifies login activity, detects suspicious authentication patterns, and displays the results in a dark SOC-style dashboard.

**Designed & Developed by Mansoor Ahmad**  
Cybersecurity | SOC Analyst Enthusiast

---

## 1. Project Introduction

**Windows Login Security Detector** is a local Windows security monitoring tool built with Python and Streamlit.

It reads Windows Security Event Logs, parses authentication events, stores collected data in CSV files, applies rule-based detection, and presents the results through a web-based dashboard.

The project demonstrates fundamental Security Operations Center (SOC) concepts, including authentication monitoring, failed-login detection, suspicious RDP activity, event correlation, and security alert investigation.

The code is designed to remain understandable and transparent, making it suitable for learning and cybersecurity portfolio development.

## 2. Project Purpose

Authentication logs are an important source of information for security monitoring. SOC analysts examine these logs to identify suspicious activities such as:

- Repeated failed login attempts.
- Suspicious Remote Desktop Protocol (RDP) authentication attempts.
- Failed authentication attempts followed by successful authentication.
- Unusual authentication patterns.

This project demonstrates how basic security monitoring and rule-based detection can be implemented locally on a Windows machine without requiring an enterprise SIEM platform or machine-learning models.

## 3. Features

- **Windows Security Event Collection:** Monitors Event IDs `4624` (successful authentication), `4625` (failed authentication), and `4800`/`4801` (workstation lock/unlock events when auditing is enabled).

- **Authentication Event Classification:** Separates Interactive, Network, Service, Workstation Unlock-related, Remote Desktop (RDP), and Failed Authentication events based on available event information.

- **Rule-Based Security Detection:**
  - **Possible Brute Force:** Detects 5 or more failed authentication attempts within 5 minutes for the same username or the same non-loopback source IP. The username-based brute-force rule generates a High-severity alert when its threshold is reached.
  - **Suspicious RDP Activity:** Detects 3 or more failed RDP authentication attempts (Logon Type `10` or `12`) within 5 minutes. The alert severity is Medium at 3–4 attempts and High at 5 or more attempts.
  - **Failed Attempts Followed by Success:** Generates an investigation alert when 3 or more failed attempts for the same username are followed by a successful authentication event (Event ID `4624`) within 10 minutes.

- **Configurable Detection Thresholds:** Detection thresholds and time windows are maintained in `src/config.py`.

- **Duplicate Prevention:** Uses Windows `EventRecordID` to prevent duplicate event storage and `alert_key` to prevent duplicate alert records.

- **UTC-Based Event Storage:** Stores event timestamps consistently in UTC in CSV files.

- **Dark SOC Dashboard:** Provides overview metrics, event logs, filtering, analytics charts, security alerts, and CSV export functionality through Streamlit.

- **Pakistan Standard Time Display:** Converts timestamps to Pakistan Standard Time (PKT / `Asia/Karachi`) for dashboard readability.

## 4. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core application logic and detection rules |
| pywin32 | Accessing Windows Security Event Logs |
| Pandas | Data processing, filtering, and analytics |
| Streamlit | Web-based security monitoring dashboard |
| CSV | Event and alert storage |
| pytest | Automated testing |

## 5. Project Structure

```text
Windows-Login-Security-Detector/
│
├── .streamlit/
│   └── config.toml
│
├── dashboard/
│   └── app.py
│
├── data/
│   ├── sample_events.csv
│   └── sample_alerts.csv
│
├── reports/
│   ├── live_events.csv
│   └── security_alerts.csv
│
├── src/
│   ├── __init__.py
│   ├── config.py
│   ├── log_reader.py
│   ├── live_collector.py
│   ├── detector.py
│   ├── correlator.py
│   └── reporter.py
│
├── tests/
│   ├── __init__.py
│   ├── test_event_parsing.py
│   ├── test_detector.py
│   └── test_storage.py
│
├── main.py
├── requirements.txt
└── README.md
```

**Note:** The CSV files inside `reports/` are generated when the application runs. They may not exist in a fresh installation.

## 6. How It Works

The application follows a straightforward monitoring workflow:

1. **Event Collection:** `src/live_collector.py` continuously reads selected Windows Security Event Logs. Alternatively, `main.py` can perform a one-shot scan.

2. **Event Parsing and Classification:** `src/log_reader.py` extracts relevant information, including Event ID, Record ID, timestamp, username, logon type, source IP, and available authentication details.

3. **Data Storage:** `src/reporter.py` stores collected authentication events in `reports/live_events.csv` and prevents duplicate event records.

4. **Security Detection:** `src/detector.py` checks for repeated failed logins and suspicious RDP activity. `src/correlator.py` checks for failed authentication attempts followed by a successful authentication event.

5. **Dashboard Visualization:** `dashboard/app.py` reads the CSV files and displays authentication activity, analytics, and generated security alerts through Streamlit.

The collector and dashboard operate as separate processes.

## 7. Installation

### Requirements

- Windows operating system.
- Python installed and added to PATH.
- Administrator privileges for reading the Windows Security event log.
- Git installed to clone the repository.

### Clone the Repository

Open PowerShell and run:

```powershell
git clone https://github.com/Git-Mansoor-Ahmad/Windows-Login-Security-Detector.git
cd Windows-Login-Security-Detector
```

### Create a Virtual Environment

```powershell
python -m venv venv
```

### Activate the Virtual Environment

```powershell
.\venv\Scripts\Activate.ps1
```

### Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

## 8. How to Run

The collector and dashboard should run in two separate PowerShell windows.

### Terminal 1 — Start the Live Collector

Open PowerShell as Administrator and navigate to the project directory:

```powershell
cd Windows-Login-Security-Detector
.\venv\Scripts\Activate.ps1
python -m src.live_collector
```

The collector monitors new authentication events and saves collected records and generated alerts to the `reports/` directory.

**Optional:** To perform a one-shot scan instead of continuous monitoring, run:

```powershell
python main.py
```

**Demo Mode (No Administrator Privileges Required):** Anyone who clones this project can test the full detection pipeline with simulated events:

```powershell
python main.py --demo
```

### Terminal 2 — Start the Dashboard

Open a second, normal PowerShell window and navigate to the project directory:

```powershell
cd Windows-Login-Security-Detector
.\venv\Scripts\Activate.ps1
python -m streamlit run dashboard/app.py
```

Streamlit will display a local address, typically:

```text
http://localhost:8501
```

Open that address in your web browser to access the dashboard.

If `reports/live_events.csv` does not exist yet (for example, on a fresh GitHub clone or on cloud hosting), the dashboard automatically opens in **Simulated Demo Data** mode using `data/sample_events.csv` and `data/sample_alerts.csv`.

### Free Hosting on Streamlit Community Cloud

Anyone can deploy this dashboard for free from GitHub:

1. Push the repository to GitHub (`reports/*.csv` stays excluded by `.gitignore` so personal logs are never uploaded).
2. Go to [share.streamlit.io](https://share.streamlit.io/) and sign in with GitHub.
3. Click **New app**, choose your repository and branch (`main`), and set **Main file path** to `dashboard/app.py`.
4. Click **Deploy**.

> **Important Note on Cloud Hosting:** Cloud servers run Linux and cannot access your local Windows Security Event Log directly. `requirements.txt` uses `pywin32==312; sys_platform == "win32"` so Linux cloud deployments install cleanly and display the safe **Simulated Demo Data** (`data/sample_events.csv` and `data/sample_alerts.csv`). Users can also choose **Upload CSV (Analyze Online)** in the dashboard sidebar to analyze their own collected `live_events.csv` in memory without saving logs to the server. To monitor live Windows logs continuously, run the collector locally on Windows.

## 9. Example Detection

Consider a simulated scenario in which the account `alice` experiences five failed authentication attempts within five minutes.

The detector identifies the repeated failures and generates an alert.

**Example Alert:**

| Field | Example |
|---|---|
| Alert Name | Possible Brute Force (Repeated Failed Logins) |
| Severity | High |
| Username | alice |
| Failed Attempts | 5 |
| Detection Window | 5 minutes |
| Event ID | 4625 |

**Example Reason:**

```text
5 failed login attempts for username 'alice'
within 5 minutes (threshold: 5).
```

The alert includes supporting event information, such as Event IDs, Record IDs, and source IP details, to help an analyst investigate the activity.

This is an example of a detection scenario, not a claim that every repeated failure represents a confirmed attack.

## 10. Testing

The project includes automated tests covering event parsing, classification, detection logic, and storage behavior.

Tests use simulated events and temporary test data rather than relying on live authentication activity.

Install pytest if it is not already installed:

```powershell
python -m pip install pytest
```

Run the test suite from the project directory:

```powershell
python -m pytest -v
```

## 11. Limitations

- **Administrator Privileges:** Reading the Windows Security event log generally requires elevated permissions.

- **Not Every Successful Authentication Is a Human Login:** Windows generates Event ID `4624` for different authentication types, including services (`Logon Type 5`), network connections (`Logon Type 3`), workstation unlock-related activity (`Logon Type 7`), and interactive authentication (`Logon Type 2` or `11`).

- **Missing Usernames and Source IPs:** Some Windows authentication events may contain unavailable or placeholder values for usernames and source IP addresses.

- **Correlation Limitations:** The failed-attempts-followed-by-success rule correlates events by username. It does not independently verify that the successful event represents an interactive human login or that its source IP matches the failed attempts.

- **Workstation Lock/Unlock Events:** Events `4800` and `4801` require the relevant auditing policy, such as Audit Other Logon/Logoff Events, to be enabled.

- **Single-Host Monitoring:** The project is designed for monitoring one local Windows machine. It does not currently provide centralized multi-host log collection.

- **CSV-Based Storage:** Events and alerts are stored in CSV files rather than a dedicated database or enterprise SIEM platform.

- **Monitoring Availability:** The live collector must remain running to collect new events continuously. Events generated while the collector is stopped may not be collected by its live polling process.

---

## Disclaimer

This project is developed for educational purposes, cybersecurity learning, and SOC portfolio demonstration. Generated alerts indicate patterns that may require investigation; they do not independently confirm malicious activity.

**GitHub Repository:** https://github.com/Git-Mansoor-Ahmad/Windows-Login-Security-Detector
