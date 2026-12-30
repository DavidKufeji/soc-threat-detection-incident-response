
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

output = Path(__file__).resolve().parents[1] / "data"
output.mkdir(exist_ok=True)

users = [
    "j.smith", "a.johnson", "m.williams",
    "s.brown", "r.davis", "k.wilson",
    "t.moore", "l.taylor", "p.anderson",
    "d.thomas"
]

start = datetime(2026, 12, 28, 8, 0)
events = []

def add_event(time, user, ip, action, status, host):
    events.append({
        "timestamp": time.isoformat(),
        "username": user,
        "src_ip": ip,
        "action": action,
        "status": status,
        "hostname": host
    })

# Generate normal authentication activity
for i in range(1500):
    add_event(
        start + timedelta(seconds=random.randint(0, 28800)),
        random.choice(users),
        f"10.0.1.{random.randint(10, 200)}",
        "login",
        random.choices(
            ["success", "failure"],
            weights=[96, 4]
        )[0],
        f"WORKSTATION-{random.randint(1, 25):02d}"
    )

# Simulate suspicious authentication activity
attack_start = start + timedelta(hours=3)
suspicious_ip = "203.0.113.45"

for i in range(40):
    add_event(
        attack_start + timedelta(seconds=i * 5),
        "j.smith",
        suspicious_ip,
        "login",
        "failure",
        "VPN-GATEWAY"
    )

add_event(
    attack_start + timedelta(minutes=4),
    "j.smith",
    suspicious_ip,
    "login",
    "success",
    "VPN-GATEWAY"
)

add_event(
    attack_start + timedelta(minutes=6),
    "j.smith",
    suspicious_ip,
    "privileged_resource_access",
    "success",
    "FILE-SERVER-01"
)

add_event(
    attack_start + timedelta(minutes=8),
    "j.smith",
    suspicious_ip,
    "password_change",
    "success",
    "IDENTITY-SERVER"
)

events.sort(key=lambda event: event["timestamp"])

file_path = output / "authentication_logs.csv"

with file_path.open("w", newline="") as file:
    writer = csv.DictWriter(
        file,
        fieldnames=[
            "timestamp", "username", "src_ip",
            "action", "status", "hostname"
        ]
    )
    writer.writeheader()
    writer.writerows(events)

print(f"Generated {len(events)} security events.")
print(f"Dataset saved to: {file_path}")