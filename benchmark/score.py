"""Compare what three tools said with the right answers, and write BENCHMARK.md.

Run: uv run python benchmark/score.py results/ benchmark/BENCHMARK.md
The folder needs terraform.json (terraform output -json), and for each tool that ran:
gcpguard.json, prowler.ocsf.json, cloudfox/ (its output folder), and versions.json.
"""

import json
import re
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

TOOLS = ("gcpguard", "prowler", "cloudfox")
CASES = Path(__file__).parent / "cases.yaml"
GOOD = ("found", "right")


@dataclass(frozen=True, slots=True)
class Finding:
    status: str  # FAIL, UNKNOWN or PASS
    check: str
    text: str


@dataclass(frozen=True, slots=True)
class Case:
    id: str
    service: str
    what: str
    expect: str
    text: tuple[str, ...]
    checks: Mapping[str, tuple[str, ...]]
    when: str = ""
    mode: str = ""


def read_cases(names: Mapping[str, str], path: Path = CASES) -> list[Case]:
    def fill(text: str) -> str:
        return re.sub(r"\{(\w+)\}", lambda m: re.escape(names.get(m[1], f"missing-{m[1]}")), text)

    return [
        Case(
            raw["id"], raw["service"], raw["what"], raw["expect"],
            tuple(fill(t) for t in raw["text"]),
            {tool: tuple(raw.get(tool, ())) for tool in TOOLS},
            raw.get("when", ""), raw.get("mode", ""),
        )
        for raw in yaml.safe_load(path.read_text(encoding="utf-8"))
    ]  # fmt: skip


# --- reading what the tools wrote


def from_gcpguard(path: Path) -> list[Finding]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for r in data["results"]:
        status = "UNKNOWN" if r["status"] == "UNKNOWN" else r["status"]
        gaps = " ".join(gap["missing"] for gap in r["gaps"])
        out.append(Finding(status, r["check"], f"{r['resource']['name']} {r['detail']} {gaps}"))
    for admin in data["administrators"]:
        status = "UNKNOWN" if admin["condition"] else "FAIL"
        text = f"{admin['member']} {admin['on']} {admin['role']} {' '.join(admin['people'])}"
        out.append(Finding(status, "identity.administrators", text))
    return out


def from_prowler(path: Path) -> list[Finding]:
    out = []
    for r in json.loads(path.read_text(encoding="utf-8")):
        resource = (r.get("resources") or [{}])[0]
        project = r.get("cloud", {}).get("account", {}).get("uid", "")
        text = f"{resource.get('uid', '')} {resource.get('name', '')} {r.get('status_detail', '')}"
        status = r.get("status_code", "")
        status = status if status in ("PASS", "FAIL") else "UNKNOWN"
        out.append(Finding(status, r["metadata"]["event_code"], f"{text} project:{project}"))
    return out


def from_cloudfox(folder: Path) -> list[Finding]:
    """CloudFox lists what exists and what can be abused. A line in a file counts as found."""
    out = []
    for path in sorted(folder.rglob("*")):
        if path.suffix.lower() in (".csv", ".txt", ".json", ".jsonl") and path.is_file():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.strip():
                    out.append(Finding("FAIL", path.stem.lower(), line))
    return out


# --- scoring


def judge(case: Case, tool: str, findings: Iterable[Finding]) -> str:
    patterns = case.checks[tool]
    if not patterns:
        return "right" if case.expect == "pass" else "no check"
    seen = {
        f.status
        for f in findings
        if any(re.search(p, f.check) for p in patterns)
        and all(re.search(t, f.text) for t in case.text)
    }
    if case.expect == "pass":
        return "false alarm" if "FAIL" in seen else "right"
    if case.expect == "unknown":
        if "UNKNOWN" in seen:
            return "right"
        if "FAIL" in seen:
            return "overclaimed"
        return "false pass" if "PASS" in seen else "missed"
    if "FAIL" in seen:
        return "found"
    if "UNKNOWN" in seen:
        return "said unknown"
    return "false pass" if "PASS" in seen else "missed"


def clean_alarms(findings: Iterable[Finding], names: Mapping[str, str]) -> list[Finding]:
    """Failures in the clean project. Policies of the whole organization do not belong to it."""
    wanted = re.compile(rf"\b(?:{re.escape(names['clean'])}|{re.escape(names['nclean'])})\b")
    return [f for f in findings if f.status == "FAIL" and wanted.search(f.text)]


def names_from(terraform: Mapping[str, Any]) -> dict[str, str]:
    values = {key: item["value"] for key, item in terraform.items()}
    return {
        "tag": values["tag"],
        **values["projects"],
        **{f"n{k}": str(v) for k, v in values["project_numbers"].items()},
        "group": values.get("group", "bench-group"),
    }


def table(cases: list[Case], answers: Mapping[str, Mapping[str, str]], ran: list[str]) -> str:
    lines = [f"| Case | Service | What | {' | '.join(ran)} |", "|---" * (3 + len(ran)) + "|"]
    for case in cases:
        cells = []
        for tool in ran:
            answer = answers[tool][case.id]
            cells.append(answer if answer in GOOD else f"**{answer}**")
        lines.append(f"| {case.id} | {case.service} | {case.what} | {' | '.join(cells)} |")
    return "\n".join(lines)


def report(folder: Path, cases_path: Path = CASES) -> str:
    names = names_from(json.loads((folder / "terraform.json").read_text(encoding="utf-8")))
    options = json.loads((folder / "versions.json").read_text(encoding="utf-8"))
    cases = [
        c for c in read_cases(names, cases_path)
        if (not c.when or options.get(c.when)) and not c.mode
    ]  # fmt: skip
    readers = {
        "gcpguard": (folder / "gcpguard.json", from_gcpguard),
        "prowler": (folder / "prowler.ocsf.json", from_prowler),
        "cloudfox": (folder / "cloudfox", from_cloudfox),
    }
    findings = {tool: read(path) for tool, (path, read) in readers.items() if path.exists()}
    ran = [tool for tool in TOOLS if tool in findings]
    answers = {t: {c.id: judge(c, t, findings[t]) for c in cases} for t in ran}
    real = [c for c in cases if c.expect == "fail"]
    rows = []
    for tool in ran:
        count = Counter(answers[tool].values())
        found = sum(answers[tool][c.id] == "found" for c in real)
        alarms = count["false alarm"] + count["overclaimed"]
        rows.append(
            f"| {tool} {options.get(tool, '')} | {found} of {len(real)} | {len(real) - found} | "
            f"{alarms} | {len(clean_alarms(findings[tool], names))} | {count['false pass']} |"
        )
    lost = [
        c for c in cases
        if "gcpguard" in ran and answers["gcpguard"][c.id] not in GOOD
        and any(answers[t][c.id] in GOOD for t in ran if t != "gcpguard")
    ]  # fmt: skip
    lines = [
        "# Benchmark", "",
        f"Measured on {options['date']}. {len(cases)} cases in {len({c.service for c in cases})} "
        "services, and one clean project. Everything is in `benchmark/`, so anyone can repeat it.",
        "",
        "| Tool | Found | Missed | False alarms in cases | Failures in the clean project | False passes |",
        "|---|---|---|---|---|---|", *rows, "",
        "A tool that has no check for a case misses it. “Said unknown” is honest, but it still counts "
        "as missed. CloudFox lists what an attacker could use and does not say pass or fail, so a line "
        "that names the resource counts as found.", "",
        "## Cases that gcpguard loses", "",
        *([f"- {c.id}, {c.what}: {answers['gcpguard'][c.id]}" for c in lost] or ["None in this run."]),
        "", "## Every case", "", table(cases, answers, ran), "",
    ]  # fmt: skip
    return "\n".join(lines)


def main() -> None:
    text = report(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(text, encoding="utf-8", newline="\n")
    print(text.split("## Cases")[0])


if __name__ == "__main__":
    main()
