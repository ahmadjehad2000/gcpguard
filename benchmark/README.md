# How to run the benchmark

It creates a folder with three projects: one full of mistakes, one that takes part in a takeover path, and one that is clean. **Everything in it is insecure on purpose.** Use a test organization, never a folder that holds anything else.

## What it costs

There is no virtual machine, no Kubernetes cluster and no database server. The parts that can cost something are a KMS key, a DNS zone, a small Artifact Registry and the storage of a few files. For one day this should stay far below one US dollar, but prices change: check them in Google's pricing calculator before you start, and delete everything on the same day.

## What it needs

- Permission to create folders and projects, to set folder IAM and firewall policies, and to link a billing account.
- `roles/iam.denyAdmin` on the organization for the deny policy. Without it, set `deny_policy = false`; case IAM-06 then no longer means anything.
- A second user account and a Google group with one member, both your own.
- Terraform 1.9 or newer, `uv`, and the CloudFox program.

## Steps

1. Look at the plan. Nothing is created yet.

   ```
   terraform -chdir=benchmark/terraform init
   terraform -chdir=benchmark/terraform plan -var-file=mine.tfvars -out=bench.plan
   ```

2. Create it, and save the names.

   ```
   terraform -chdir=benchmark/terraform apply bench.plan
   terraform -chdir=benchmark/terraform output -json > tf.json
   ```

3. Wait 15 minutes, so that Asset Inventory and IAM know about everything.

4. See the commands, then run the tools. They only read.

   ```
   uv run python benchmark/run.py tf.json results
   uv run python benchmark/run.py tf.json results --cloudfox path/to/cloudfox --run
   uv run python benchmark/score.py results BENCHMARK.md
   ```

5. Delete everything.

   ```
   terraform -chdir=benchmark/terraform destroy -var-file=mine.tfvars
   ```

   KMS key rings cannot be deleted by Google's design. They disappear with the project.

## Being fair

- All tools use the same identity and the same projects.
- The right answers were written before any tool ran. Changes to them belong in a pull request with a reason.
- Case IAM-10 needs a second run with an identity that can read only the bad project. It is scored by hand.
- `terraform.tfstate` contains the private key of the uploaded certificate. It is worthless, but the file still does not belong in a repository.
- The CloudFox options in `run.py` were written from its documentation and have not been tried yet.
