import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from log_analyser import analyse, parse

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "sample_data", "auth_logs.csv")

def test_sample_alerts():
    alerts = analyse(parse(SAMPLE))
    rules = {a["rule"] for a in alerts}
    assert rules == {"R1 brute force", "R2 password spray",
                     "R3 success after failures", "R4 off-hours admin login"}

def test_critical_first():
    alerts = analyse(parse(SAMPLE))
    assert alerts[0]["severity"] == "critical"

def test_clean_log_no_alerts(tmp_path):
    p = tmp_path / "clean.csv"
    p.write_text("timestamp,user,source_ip,event,result\n"
                 "2026-12-15T09:00:00,a.okafor,10.0.1.10,login,success\n")
    assert analyse(parse(str(p))) == []
