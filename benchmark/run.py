"""Run the three tools on the benchmark folder.

Without --run it only prints the commands. With --run it reads from Google Cloud. It never
creates, changes or deletes anything there: terraform apply is always done by a person.
"""

import argparse
import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).parent


def commands(names: dict[str, str], folder: str, out: Path, cloudfox: str) -> dict[str, list[str]]:
    projects = [names["bad"], names["other"], names["clean"]]
    listing = out / "projects.txt"
    return {
        "gcpguard": [
            sys.executable, "-m", "gcpguard", "scan", "--scope", folder, "--out", str(out / "reports"),
        ],
        "prowler": [
            shutil.which("uv") or "uv", "tool", "run", "--python", "3.12", "--from", "prowler==5.55.0",
            "prowler", "gcp", "--project-ids", *projects, "-M", "json-ocsf", "-o", str(out),
            "-F", "prowler", "-z", "-b", "--no-color",
        ],
        # Verify these options with "cloudfox gcp --help" before the first real run.
        "cloudfox": [
            cloudfox, "gcp", "all-checks", "--project-list", str(listing), "--outdir",
            str(out / "cloudfox"),
        ],
    }  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("terraform_output", type=Path, help="file made by: terraform output -json")
    parser.add_argument("out", type=Path)
    parser.add_argument("--cloudfox", default="cloudfox", help="path of the CloudFox program")
    parser.add_argument("--public-data", action="store_true", help="allow_public_data was true")
    parser.add_argument(
        "--outside-user", action="store_true", help="test_user is not in your domain"
    )
    parser.add_argument("--run", action="store_true", help="really run the tools")
    args = parser.parse_args()
    raw = json.loads(args.terraform_output.read_text(encoding="utf-8"))
    values = {key: item["value"] for key, item in raw.items()}
    plan = commands(values["projects"], values["folder"], args.out, args.cloudfox)
    if not args.run:
        for name, command in plan.items():
            print(f"# {name}\n{subprocess.list2cmdline(command)}\n")
        return 0
    args.out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(args.terraform_output, args.out / "terraform.json")
    (args.out / "projects.txt").write_text("\n".join(values["projects"].values()), encoding="utf-8")
    for name, command in plan.items():
        try:
            done = subprocess.run(command, check=False)  # noqa: S603 - argument list, no shell
            print(f"{name} ended with code {done.returncode}")
        except OSError as error:
            print(f"{name} could not be started: {error}")
    newest = sorted((args.out / "reports").glob("*/results.json"))
    if newest:
        shutil.copyfile(newest[-1], args.out / "gcpguard.json")
    import gcpguard

    versions = {
        "date": f"{datetime.now(UTC):%Y-%m-%d}", "gcpguard": gcpguard.__version__, "prowler": "5.55.0",
        "cloudfox": "", "allow_public_data": args.public_data, "outside_user": args.outside_user,
    }  # fmt: skip
    (args.out / "versions.json").write_text(json.dumps(versions, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
