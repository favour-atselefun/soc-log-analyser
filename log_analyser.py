#!/usr/bin/env python3
"""SOC log analyser - triage authentication logs for suspicious patterns.

Portfolio project by Favour Gbubemi Atselefun. All sample data is fictional.
Parses CSV auth logs (timestamp,user,source_ip,event,result) and applies
simple detection rules a first-line SOC analyst would use:
  R1 brute force: >=5 failed logins for one user+IP in 10 minutes
  R2 password spray: one IP failing against >=4 different users
  R3 success after failures: successful login shortly after >=3 failures
  R4 off-hours admin login: admin account success 00:00-05:00
Outputs a triage report (text or JSON) with severity and next steps.
"""
import argparse, csv, json, sys
from collections import defaultdict
from datetime import datetime, timedelta

def parse(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            r["ts"] = datetime.fromisoformat(r["timestamp"])
            rows.append(r)
    return sorted(rows, key=lambda x: x["ts"])

def analyse(rows):
    alerts = []
    fails = [r for r in rows if r["result"].lower() == "failure"]
    # R1 brute force
    by_user_ip = defaultdict(list)
    for r in fails: by_user_ip[(r["user"], r["source_ip"])].append(r)
    for (user, ip), rs in by_user_ip.items():
        for i in range(len(rs)):
            window = [x for x in rs if rs[i]["ts"] <= x["ts"] <= rs[i]["ts"] + timedelta(minutes=10)]
            if len(window) >= 5:
                alerts.append({"rule": "R1 brute force", "severity": "high", "user": user,
                    "source_ip": ip, "count": len(window),
                    "first_seen": window[0]["timestamp"], "last_seen": window[-1]["timestamp"],
                    "action": "Lock/reset account, check if any success followed, block IP at firewall if external."})
                break
    # R2 password spray
    by_ip = defaultdict(set)
    for r in fails: by_ip[r["source_ip"]].add(r["user"])
    for ip, users in by_ip.items():
        if len(users) >= 4:
            alerts.append({"rule": "R2 password spray", "severity": "high", "source_ip": ip,
                "users_targeted": sorted(users), "count": len(users),
                "action": "Block IP, force MFA check on targeted accounts, hunt for successes from this IP."})
    # R3 success after failures
    for r in rows:
        if r["result"].lower() == "success":
            prior = [x for x in fails if x["user"] == r["user"] and x["source_ip"] == r["source_ip"]
                     and r["ts"] - timedelta(minutes=30) <= x["ts"] < r["ts"]]
            if len(prior) >= 3:
                alerts.append({"rule": "R3 success after failures", "severity": "critical",
                    "user": r["user"], "source_ip": r["source_ip"], "failures_before": len(prior),
                    "success_at": r["timestamp"],
                    "action": "Treat as possible compromise: contact user, reset password, revoke sessions, review activity."})
    # R4 off-hours admin
    for r in rows:
        if r["result"].lower() == "success" and "admin" in r["user"].lower() and r["ts"].hour < 5:
            alerts.append({"rule": "R4 off-hours admin login", "severity": "medium",
                "user": r["user"], "source_ip": r["source_ip"], "success_at": r["timestamp"],
                "action": "Confirm with admin/on-call rota whether this was expected maintenance."})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(alerts, key=lambda a: order[a["severity"]])

def main(argv=None):
    p = argparse.ArgumentParser(description="Triage authentication logs (fictional sample data).")
    p.add_argument("logfile"); p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    rows = parse(a.logfile); alerts = analyse(rows)
    if a.json:
        print(json.dumps({"events": len(rows), "alerts": alerts}, indent=2)); return 0
    print(f"Events analysed: {len(rows)}  |  Alerts: {len(alerts)}\n")
    for al in alerts:
        print(f"[{al['severity'].upper()}] {al['rule']} - {al.get('user','')} {al.get('source_ip','')}")
        for k, v in al.items():
            if k not in ("rule", "severity"): print(f"    {k}: {v}")
        print()
    if not alerts: print("No suspicious patterns found.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
