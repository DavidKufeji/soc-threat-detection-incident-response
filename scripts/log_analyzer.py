
import csv
from collections import defaultdict
from pathlib import Path
from datetime import datetime, timedelta

BASE_DIR = Path(__file__).resolve().parents[1]
LOG_FILE = BASE_DIR / "data" / "authentication_logs.csv"

THRESHOLD = 10
WINDOW = timedelta(minutes=5)

with LOG_FILE.open() as file:
    events = list(csv.DictReader(file))

events.sort(key=lambda e: e["timestamp"])

failed_logins = defaultdict(list)
alerts = []

for event in events:
    if event["action"] != "login":
        continue

    key = (event["username"], event["src_ip"])
    timestamp = datetime.fromisoformat(event["timestamp"])

    if event["status"] == "failure":
        failed_logins[key].append(timestamp)

    elif event["status"] == "success":
        recent_failures = [
            t for t in failed_logins[key]
            if timestamp - WINDOW <= t <= timestamp
        ]

        if len(recent_failures) >= THRESHOLD:
            alerts.append({
                "severity": "HIGH",
                "username": event["username"],
                "src_ip": event["src_ip"],
                "failed_attempts": len(recent_failures),
                "successful_login": event["timestamp"],
                "hostname": event["hostname"]
            })

        failed_logins[key].clear()

print("=" * 55)
print("MERIDIAN TECHNOLOGIES - SOC SECURITY ANALYZER")
print("=" * 55)
print(f"Total events analyzed: {len(events)}")
print(f"High-severity alerts: {len(alerts)}")

for alert in alerts:
    print("\n[HIGH] SUSPECTED ACCOUNT COMPROMISE")

    for field, value in alert.items():
        print(f"{field}: {value}")

    print("\nMITRE ATT&CK:")
    print("T1110 - Brute Force")
    print("T1078 - Valid Accounts (suspected)")

    print("\nRecommended response:")
    print("Investigate and revoke suspicious sessions.")
    print("Reset compromised credentials if confirmed.")
    print("Review MFA and subsequent account activity.")

print("\nAnalysis complete.")
