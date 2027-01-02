
import csv
from pathlib import Path
from collections import Counter

BASE_DIR = Path(__file__).resolve().parents[1]
LOG_FILE = BASE_DIR / "data" / "authentication_logs.csv"
OUTPUT_FILE = BASE_DIR / "investigation" / "incident_timeline.csv"

SUSPICIOUS_IP = "203.0.113.45"
TARGET_USER = "j.smith"

with LOG_FILE.open() as file:
    events = list(csv.DictReader(file))

incident_events = [
    event for event in events
    if event["src_ip"] == SUSPICIOUS_IP
    and event["username"] == TARGET_USER
]

incident_events.sort(key=lambda e: e["timestamp"])

failed_logins = [
    event for event in incident_events
    if event["action"] == "login"
    and event["status"] == "failure"
]

successful_events = [
    event for event in incident_events
    if event["status"] == "success"
]

affected_hosts = sorted({
    event["hostname"] for event in incident_events
})

print("=" * 60)
print("MERIDIAN TECHNOLOGIES - INCIDENT INVESTIGATION")
print("Incident ID: INC-2026-001")
print("Classification: Suspected Account Compromise")
print("=" * 60)

print(f"\nTarget account: {TARGET_USER}")
print(f"Suspicious IP: {SUSPICIOUS_IP}")
print(f"Total related events: {len(incident_events)}")
print(f"Failed logins: {len(failed_logins)}")
print(f"Successful events: {len(successful_events)}")

if incident_events:
    print(f"First observed: {incident_events[0]['timestamp']}")
    print(f"Last observed: {incident_events[-1]['timestamp']}")

print("\nSYSTEMS OBSERVED:")

for host in affected_hosts:
    print(f"- {host}")

print("\nEVENT DISTRIBUTION:")

for action, count in Counter(
    e["action"] for e in incident_events
).items():
    print(f"- {action}: {count}")

print("\nSUCCESSFUL ACTIVITY TIMELINE:")

for event in successful_events:
    print(
        f"{event['timestamp']} | "
        f"{event['action']} | "
        f"{event['hostname']}"
    )

OUTPUT_FILE.parent.mkdir(exist_ok=True)

with OUTPUT_FILE.open("w", newline="") as file:
    writer = csv.DictWriter(
        file,
        fieldnames=[
            "timestamp", "username", "src_ip",
            "action", "status", "hostname"
        ]
    )
    writer.writeheader()
    writer.writerows(incident_events)

print(f"\nTimeline exported to: {OUTPUT_FILE}")
print("Investigation complete.")
