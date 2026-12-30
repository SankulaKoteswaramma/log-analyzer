import sys
import ollama

with open(sys.argv[1], encoding="utf-8", errors="ignore") as f:
        lines = [l for l in f if "fail" in l.lower()]

if not lines:
       sys.exit("No failed logins found.")

prompt = ("You are a log analysis assistant. Using only these log lines, give "
          "the likely root cause, the evidence lines and a suggested fix. "
          "If unsure, say so.\n\n" + "".join(lines[-50:]))

res = ollama.chat(model="llama3.2",
                  messages=[{"role": "user", "content": prompt}])
print(res["message"]["content"])
