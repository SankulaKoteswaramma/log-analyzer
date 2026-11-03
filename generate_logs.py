import random
from datetime import datetime, timedelta

random.seed(42)

USERS = ["ravi", "sita", "kiran", "anil", "priya"]
NORMAL_IPS = ["10.0.0.5", "10.0.0.8", "10.0.0.12", "10.0.0.20"]
ATTACK_IPS = ["203.0.113.45", "198.51.100.23", "192.0.2.77"]
TARGETS = ["admin", "root", "test", "oracle"]

def make_line(ts, status, user, ip):
    pid = random.randint(1000, 9999)
    port = random.randint(1024, 65000)
    word = "Accepted" if status == "ok" else "Failed"
    return f"{ts:%Y-%m-%d %H:%M:%S} server sshd[{pid}]: {word} password for {user} from {ip} port {port} ssh2"

start = datetime(2026, 11, 3, 9, 0, 0)
events = []

# normal traffic: mostly successful logins, a few typos
for _ in range(150):
    ts = start + timedelta(seconds=random.randint(0, 8 * 3600))
    status = "ok" if random.random() < 0.9 else "fail"
    events.append((ts, status, random.choice(USERS), random.choice(NORMAL_IPS)))

# attackers: many fast failed logins on common usernames
for ip in ATTACK_IPS:
    burst_start = start + timedelta(seconds=random.randint(0, 7 * 3600))
    for i in range(random.randint(15, 40)):
        ts = burst_start + timedelta(seconds=i * random.randint(1, 8))
        events.append((ts, "fail", random.choice(TARGETS), ip))

events.sort()
with open("auth.log", "w") as f:
    for e in events:
        f.write(make_line(*e) + "\n")

print(f"Generated {len(events)} log lines in auth.log")
