import re
import csv
from collections import defaultdict, Counter
from datetime import datetime, timedelta

PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) .*?(Failed|Accepted) password for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)
THRESHOLD = 5                    # fails
WINDOW = timedelta(minutes=5)    # within this time

def parse_log(path):
    events = []
    with open(path) as f:
        for line in f:
            m = PATTERN.match(line)
            if m:
                ts, status, user, ip = m.groups()
                events.append({
                    "time": datetime.strptime(ts, "%Y-%m-%d %H:%M:%S"),
                    "status": status, "user": user, "ip": ip,
                })
    return events

def detect_bruteforce(events):
    fails = defaultdict(list)
    for e in events:
        if e["status"] == "Failed":
            fails[e["ip"]].append(e)

    suspicious = {}
    for ip, items in fails.items():
        times = sorted(e["time"] for e in items)
        left = 0
        flagged = False
        for right in range(len(times)):
            while times[right] - times[left] > WINDOW:
                left += 1
            if right - left + 1 >= THRESHOLD:
                flagged = True
                break
        if flagged:
            suspicious[ip] = {
                "total_fails": len(items),
                "first_seen": times[0],
                "last_seen": times[-1],
                "users_targeted": sorted({e["user"] for e in items}),
            }
    return suspicious

def write_report(suspicious, path="suspicious_ips.csv"):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "total_fails", "first_seen", "last_seen", "users_targeted"])
        for ip, d in sorted(suspicious.items(), key=lambda x: -x[1]["total_fails"]):
            w.writerow([ip, d["total_fails"], d["first_seen"], d["last_seen"], ";".join(d["users_targeted"])])

if __name__ == "__main__":
    events = parse_log("auth.log")
    failed = [e for e in events if e["status"] == "Failed"]
    print(f"Total events: {len(events)} | Failed logins: {len(failed)}")

    print("\nTop targeted usernames:")
    for user, c in Counter(e["user"] for e in failed).most_common(3):
        print(f"  {user}: {c}")

    suspicious = detect_bruteforce(events)
    print(f"\nSuspicious IPs (>= {THRESHOLD} fails in {WINDOW}): {len(suspicious)}")
    for ip, d in sorted(suspicious.items(), key=lambda x: -x[1]["total_fails"]):
        print(f"  {ip}  fails={d['total_fails']}  users={','.join(d['users_targeted'])}")

    write_report(suspicious)
    print("\nReport saved to suspicious_ips.csv")
