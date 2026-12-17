

\# Windows Login Security Detector



A Python-based Windows Security Event monitoring project designed to identify suspicious login activity and present security findings through a Streamlit dashboard.



\*\*Designed \& Developed by Mansoor Ahmad\*\*



Cybersecurity | SOC Analyst Enthusiast



\---



\## Project Overview



Windows Login Security Detector collects Windows Security Events and analyzes login activity to identify suspicious patterns.



It generates CSV security reports and provides a dashboard for monitoring and investigating login events.



\## Features



\- Windows Security Event Log collection

\- Failed login detection (Event ID 4625)

\- Repeated failed login detection

\- Remote Desktop (RDP) login monitoring

\- RDP brute-force detection

\- Failed-then-successful login correlation

\- Login activity analysis

\- Human-oriented login activity reporting

\- Login investigation timeline

\- Interactive dashboard filters

\- Login activity trend visualization

\- CSV report downloads

\- Automatic dashboard refresh



\## Technologies Used



\- Python

\- Pandas

\- Streamlit

\- Windows PowerShell

\- Windows Security Event Logs

\- CSV



\## Project Structure



```text

Windows-Login-Detector/

│

├── src/

│   ├── log\_reader.py

│   ├── detector.py

│   ├── reporter.py

│   ├── correlator.py

│   ├── correlation\_reporter.py

│   ├── rdp\_reporter.py

│   └── activity\_reporter.py

│

├── tests/

│   ├── test\_detector.py

│   ├── test\_correlator.py

│   └── test\_rdp\_bruteforce.py

│

├── dashboard/

│   └── app.py

│

├── reports/

├── screenshots/

├── main.py

├── requirements.txt

├── README.md

└── .gitignore

```



\## Installation



\### 1. Clone the repository



```bash

git clone YOUR\_GITHUB\_REPOSITORY\_URL

```



\### 2. Open the project directory



```bash

cd Windows-Login-Detector

```



\### 3. Create a virtual environment



```bash

python -m venv venv

```



\### 4. Activate the environment



Windows PowerShell:



```powershell

.\\venv\\Scripts\\Activate.ps1

```



\### 5. Install dependencies



```bash

python -m pip install -r requirements.txt

```



\## Usage



\### 1. Run the security detector



Open PowerShell as Administrator and execute:



```powershell

python main.py

```



The program collects Windows Security Events and generates CSV reports in the reports directory.



\### 2. Launch the dashboard



```powershell

python -m streamlit run dashboard/app.py

```



Open the local Streamlit address displayed in your terminal.



\## Detection Information



| Event / Pattern | Description |

|---|---|

| Event ID 4625 | Failed login |

| Event ID 4624 | Successful login |

| Logon Type 10 | Remote Interactive (RDP) |

| Repeated failures | 5 or more failures from the same source IP within 10 minutes |

| RDP brute force | 5 or more failed RDP logins from the same source IP within 10 minutes |

| Login correlation | Failed login followed by successful login for the same username within 10 minutes |



These detections are investigative indicators and do not independently prove malicious activity.



\## Testing



Run the detection tests:



```bash

python -m tests.test\_detector

python -m tests.test\_correlator

python -m tests.test\_rdp\_bruteforce

```



\## Project Purpose



This project was developed as a practical cybersecurity learning and portfolio project to build hands-on experience with:



\- Windows Security Event Logs

\- Python-based security automation

\- Login activity analysis

\- Basic SOC detection techniques

\- Security reporting

\- Dashboard development



\## Author



\*\*Mansoor Ahmad\*\*



Designed \& Developed by Mansoor Ahmad



Cybersecurity | SOC Analyst Enthusiast



\*Detect. Investigate. Understand.\*



GitHub: \[https://github.com/Git-Mansoor-Ahmad](https://github.com/Git-Mansoor-Ahmad)



\---



This is an independent educational portfolio project.



