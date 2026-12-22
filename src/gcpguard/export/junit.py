"""JUnit XML for build systems. An unknown answer is an error there, never a passed test."""

import xml.etree.ElementTree as ET
from collections import defaultdict

from gcpguard.export.data import title
from gcpguard.model import Result, Status
from gcpguard.report import Report
from gcpguard.safetext import clean


def to_junit(report: Report) -> str:
    counts = report.score.counts
    skipped = counts[Status.EXCEPTED] + counts[Status.NOT_APPLICABLE]
    root = ET.Element(
        "testsuites",
        name="gcpguard",
        tests=str(len(report.results)),
        failures=str(counts[Status.FAIL]),
        errors=str(counts[Status.UNKNOWN]),
        skipped=str(skipped),
    )
    groups: dict[str, list[Result]] = defaultdict(list)
    for result in report.results:
        groups[result.check_id].append(result)
    for name in sorted(groups):
        results = groups[name]
        number = {s: sum(r.status is s for r in results) for s in Status}
        suite = ET.SubElement(
            root,
            "testsuite",
            name=name,
            tests=str(len(results)),
            failures=str(number[Status.FAIL]),
            errors=str(number[Status.UNKNOWN]),
            skipped=str(number[Status.EXCEPTED] + number[Status.NOT_APPLICABLE]),
        )
        for result in results:
            label = clean(result.resource.name) + (
                f" [{clean(result.part)}]" if result.part else ""
            )
            case = ET.SubElement(suite, "testcase", classname=name, name=label)
            if result.status is Status.FAIL:
                text = f"{clean(title(result))}. {clean(result.detail)}"
                ET.SubElement(case, "failure", type=result.severity.value, message=text)
            elif result.status is Status.UNKNOWN:
                missing = "; ".join(clean(gap.missing) for gap in result.gaps)
                ET.SubElement(case, "error", type="unknown", message=f"Could not see: {missing}")
            elif result.status is Status.EXCEPTED:
                ET.SubElement(case, "skipped", message=f"Accepted: {clean(result.exception)}")
            elif result.status is Status.NOT_APPLICABLE:
                ET.SubElement(case, "skipped", message=clean(result.detail) or "not applicable")
    ET.indent(root)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"
