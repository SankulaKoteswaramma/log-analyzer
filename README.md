# SSH Brute-Force Log Analyzer

A Python tool that parses SSH authentication logs and detects
brute-force login attempts.

## How it works

- Parses log lines using regular expressions
- Groups failed logins by IP address
- Flags an IP if it has 5+ failed logins within 5 minutes (sliding window)
- Saves results to a CSV report

## How to run

python generate_logs.py # creates a sample auth.log (fake data)
python analyzer.py # analyzes it and writes suspicious_ips.csv

## Sample output

(paste your terminal output here)
Total events: 236 | Failed logins: 103

Top targeted usernames:
admin: 23
root: 23
test: 22

Suspicious IPs (>= 5 fails in 0:05:00): 3
198.51.100.23 fails=39 users=admin,oracle,root,test
203.0.113.45 fails=30 users=admin,oracle,root,test
192.0.2.77 fails=17 users=admin,oracle,root,test

Report saved to suspicious_ips.csv

## Future improvements

- Support real server log files
- Email alerts and IP blocklist export
- Charts of attacks per hour
