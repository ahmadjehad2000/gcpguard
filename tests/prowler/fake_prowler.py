"""Stands in for Prowler: same options, same output form, and bad behaviour on request."""

import argparse
import json
import sys
import time
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("provider")
parser.add_argument("--project-ids", nargs="+")
parser.add_argument("-M", nargs="+")
parser.add_argument("-o")
parser.add_argument("-F")
parser.add_argument("-z", action="store_true")
parser.add_argument("-b", action="store_true")
parser.add_argument("--no-color", action="store_true")
parser.add_argument("--log-level")
parser.add_argument("--log-file")
parser.add_argument("--impersonate-service-account")
args = parser.parse_args()

if any("hang" in p for p in args.project_ids):
    time.sleep(120)
if any("crash" in p for p in args.project_ids):
    sys.exit("boom")
if any("noisy" in p for p in args.project_ids):
    Path(args.log_file).write_text("ERROR: HttpError 403 on noisy\n", encoding="utf-8")


def finding(project: str, check: str, status: str) -> dict:
    return {
        "metadata": {"event_code": check},
        "status_code": status,
        "status_detail": f"detail of {check} in {project}",
        "severity": "High",
        "finding_info": {"uid": f"{project}-{check}", "title": "Titles describe the good state"},
        "remediation": {"desc": "Do the right thing."},
        "resources": [{"uid": f"r-{project}", "name": f"r-{project}", "type": "T", "region": "eu"}],
        "cloud": {"account": {"uid": project}},
        "unmapped": {"compliance": {"CIS-4.0": ["1.4"]}},
    }


findings = [
    finding(p, check, status)
    for p in args.project_ids
    if "silent" not in p
    for check, status in (("a_check", "PASS"), ("b_check", "FAIL"), ("c_check", "MANUAL"))
]
Path(args.o, f"{args.F}.ocsf.json").write_text(json.dumps(findings), encoding="utf-8")
