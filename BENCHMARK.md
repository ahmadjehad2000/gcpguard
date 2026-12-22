# Benchmark

**Not run yet.** There are no results here, and no claim about any other tool.

The benchmark is ready in [`benchmark/`](benchmark/README.md): Terraform for an isolated folder with 47 cases in 16 services and one clean project, the right answer for every case, a runner for gcpguard, Prowler 5.55.0 and CloudFox 2.0.5, and a scorer that writes this file.

The published result will show for each tool what it found, what it missed, its false alarms and its false passes. Cases that gcpguard loses get their own section.

What we expect to be hard for gcpguard: CloudFox also follows inherited access and looks for privilege escalation, and it knows ways to escalate that gcpguard does not follow, such as changing an existing function or machine.
