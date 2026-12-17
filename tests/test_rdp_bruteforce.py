
from src.detector import detect_rdp_brute_force


sample_events = []

for i in range(5):
    sample_events.append({
        "EventID": 4625,
        "LogonType": "10",
        "IpAddress": "192.168.1.100",
        "TargetUserName": "testuser",
        "TimeCreated": f"2026-12-17T10:0{i}:00"
    })


alerts = detect_rdp_brute_force(sample_events)

print("RDP Brute-Force Detection Test")
print("==============================")

if alerts:
    print("TEST PASSED: Possible RDP brute-force activity detected.")
    print("Source IP:", alerts[0]["source_ip"])
    print("Failed Attempts:", alerts[0]["failed_attempts"])
    print("Severity:", alerts[0]["severity"])
else:
    print("TEST FAILED: No alert generated.")
