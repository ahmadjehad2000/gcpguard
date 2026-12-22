# All checks

Written by `tools/list_checks.py`. Do not edit it by hand.

Tier 1 is what exposes data or allows a takeover. Tier 2 is hardening. CIS numbers refer to the
CIS Google Cloud Platform Foundation Benchmark 4.0. Its text is not copied here.

136 checks of settings, 7 checks of access.

## Access

| Check | What it finds |
|---|---|
| `identity.takeover_path` | Someone can take over more than they were given |
| `identity.public_access` | Anyone on the internet has access |
| `identity.external_member` | Someone outside the organization has access |
| `identity.basic_role_above_project` | A basic role is given on a folder or the organization |
| `identity.whole_identity_pool` | Every identity of a workload pool has access |
| `identity.cross_project_impersonation` | An account can act as accounts of another project |
| `identity.deleted_member` | A deleted identity still has access |

## Tier 1: essential

| Check | Severity | What it finds | CIS | Schema |
|---|---|---|---|---|
| `alloydb.public_ip` | high | The AlloyDB instance has a public address |  | verified |
| `bigquery.outside_sharing` | high | A dataset is shared outside of the organization | 7.1 | verified |
| `build.default_account` | medium | Builds run as a default account |  | verified |
| `build.outside_pull_requests` | high | A pull request from anyone starts a build |  | verified |
| `build.secret_in_variables` | high | A secret is stored in the variables of a build trigger |  | verified |
| `compute.secret_in_metadata` | high | A secret is stored in the metadata or startup script of a machine |  | verified |
| `compute.secret_in_project_metadata` | high | A secret is stored in the metadata of the whole project |  | verified |
| `compute.secret_in_template` | high | A secret is stored in the metadata of an instance template |  | verified |
| `compute.template_default_account` | high | An instance template uses the default account with full scope | 4.2 | verified |
| `filestore.root_access` | medium | Every machine in the network has root rights on the file share |  | verified |
| `firebase.open_rules` | critical | Firebase rules let anyone read or write data |  | verified |
| `functions.default_account` | medium | The function runs as a default account |  | verified |
| `functions.plain_http` | medium | The function accepts connections without encryption |  | verified |
| `functions.public_ingress` | medium | The function accepts traffic from the whole internet |  | verified |
| `functions.secret_in_variables` | high | A secret is stored in an environment variable of a function |  | verified |
| `gke.anonymous_roles` | critical | Kubernetes roles are given to unauthenticated or to all authenticated users |  | not verified: Kubernetes objects are not part of Google's API descriptions |
| `gke.client_certificate` | medium | The cluster issues client certificates |  | verified |
| `gke.cluster_admin` | high | The cluster-admin role is given to additional identities |  | not verified: Kubernetes objects are not part of Google's API descriptions |
| `gke.control_plane_any_ip` | high | The authorized networks of the control plane include every address |  | verified |
| `gke.control_plane_open` | high | The Kubernetes control plane accepts connections from the whole internet |  | verified |
| `gke.default_account` | high | Nodes run as the default account with full scope |  | verified |
| `gke.insecure_kubelet_port` | medium | The kubelet answers without a password on port 10255 |  | verified |
| `gke.legacy_abac` | high | Legacy authorization (ABAC) is on |  | verified |
| `gke.no_workload_identity` | high | Workload Identity Federation is off |  | verified |
| `gke.node_metadata_exposed` | high | Pods can read the metadata of their node |  | verified |
| `gke.public_nodes` | medium | Kubernetes nodes have public addresses |  | verified |
| `iam.uploaded_key` | high | Someone uploaded their own key for a service account | 1.4 | verified |
| `logging.audit_excluded` | high | A sink throws audit logs away |  | verified |
| `logging.no_org_sink` | high | No sink collects the audit logs of the whole organization | 2.2 | verified |
| `logging.sink_disabled` | medium | A log sink is switched off |  | verified |
| `logging.sink_outside` | high | A sink sends logs out of the organization |  | verified |
| `network.admin_ports_open` | high | A firewall rule opens administration ports to the internet | 3.6, 3.7 | verified |
| `network.all_ports_open` | critical | A firewall rule opens every port to the internet |  | verified |
| `network.database_ports_open` | critical | A firewall rule opens database ports to the internet |  | verified |
| `network.policy_open` | high | A firewall policy opens risky ports to the internet |  | verified |
| `orgpolicy.automatic_grants` | high | Default service accounts become editors automatically |  | verified |
| `orgpolicy.external_ips` | medium | Machines may get public addresses |  | verified |
| `orgpolicy.identity_providers` | medium | Any outside identity provider may be trusted |  | verified |
| `orgpolicy.key_creation` | high | Service account keys may be created |  | verified |
| `orgpolicy.key_upload` | medium | Service account keys may be uploaded |  | verified |
| `orgpolicy.member_domains` | high | Access may be given to any Google account |  | verified |
| `orgpolicy.public_buckets` | high | Buckets may be made public |  | verified |
| `orgpolicy.run_ingress` | medium | Cloud Run services may be opened to the internet |  | verified |
| `orgpolicy.sql_networks` | high | Cloud SQL databases may accept any network |  | verified |
| `orgpolicy.sql_public_ip` | high | Cloud SQL databases may get public addresses |  | verified |
| `orgpolicy.uniform_access` | medium | Buckets may use access lists on single files |  | verified |
| `pubsub.push_without_identity` | medium | Pub/Sub sends messages without proof of who is sending |  | verified |
| `redis.no_auth` | medium | The Redis instance asks for no password |  | verified |
| `redis_cluster.no_auth` | medium | The Redis cluster accepts everyone in the network |  | verified |
| `run.default_account` | medium | The Cloud Run service runs as a default account |  | verified |
| `run.invoker_check_off` | high | Anyone can call this Cloud Run service, because the invoker check is off |  | verified |
| `run.public_ingress` | medium | The Cloud Run service accepts traffic from the whole internet |  | verified |
| `run.secret_in_variables` | high | A secret is stored in an environment variable of a Cloud Run service |  | verified |
| `run_job.default_account` | medium | The Cloud Run job runs as a default account |  | verified |
| `run_job.secret_in_variables` | high | A secret is stored in an environment variable of a Cloud Run job |  | verified |
| `sql.root_from_anywhere` | high | The database user root may sign in from every address |  | verified |
| `storage.public_prevention_off` | medium | Nothing prevents this bucket from becoming public | 5.1 | verified |
| `valkey.no_auth` | medium | The Valkey instance accepts everyone in the network |  | verified |
| `vpcsc.access_level_open` | high | An access level accepts everyone |  | verified |
| `vpcsc.any_identity` | high | A perimeter lets any identity in from any place |  | verified |

## Tier 2: recommended

| Check | Severity | What it finds | CIS | Schema |
|---|---|---|---|---|
| `alloydb.no_backups` | high | AlloyDB makes no automatic backups |  | verified |
| `alloydb.plain_connections` | medium | AlloyDB accepts connections without encryption |  | verified |
| `appengine.default_account` | medium | App Engine runs as the default account |  | verified |
| `appengine.plain_http` | medium | App Engine accepts plain HTTP |  | verified |
| `appengine.secret_in_variables` | high | A secret is stored in a variable of an App Engine version |  | verified |
| `artifact.mutable_tags` | low | Image tags can be moved |  | verified |
| `artifact.scanning_off` | medium | Images are not scanned for known flaws |  | verified |
| `balancing.certificate_ends` | high | A certificate ends within 30 days |  | verified |
| `balancing.no_armor` | medium | No Cloud Armor policy protects a public backend |  | verified |
| `balancing.no_redirect` | medium | A load balancer answers without encryption |  | verified |
| `balancing.old_tls` | medium | A load balancer accepts old encryption | 3.9 | verified |
| `bigtable.no_backups` | medium | A Bigtable table has no automatic backups |  | verified |
| `bigtable.no_delete_protection` | medium | A Bigtable table can be deleted by accident |  | verified |
| `binauthz.allows_all` | medium | The policy for images allows everything |  | verified |
| `build.public_workers` | low | Build workers can reach the whole internet |  | verified |
| `certificates.certificate_ends` | high | A certificate in Certificate Manager ends within 30 days |  | verified |
| `composer.default_account` | medium | Composer runs as the default account |  | verified |
| `composer.open_airflow` | high | The Airflow page can be opened from every address |  | verified |
| `composer.public_ip` | medium | A Composer environment uses public addresses |  | verified |
| `composer.secret_in_variables` | high | A secret is stored in a variable of a Composer environment |  | verified |
| `compute.template_public_ip` | medium | An instance template gives machines public addresses | 4.9 | verified |
| `dataflow.default_account` | medium | A Dataflow job runs as the default account |  | verified |
| `dataflow.public_ip` | medium | Dataflow workers have public addresses |  | verified |
| `dataflow.secret_in_options` | high | A secret is stored in the options of a Dataflow job |  | verified |
| `dataproc.default_account` | medium | Dataproc runs as the default account |  | verified |
| `dataproc.public_ip` | medium | Dataproc machines have public addresses |  | verified |
| `dataproc.secret_in_settings` | high | A secret is stored in the settings of a Dataproc cluster |  | verified |
| `dns.dangling` | high | A name points to something that is gone |  | verified |
| `firestore.no_delete_protection` | medium | A Firestore database can be deleted by accident |  | verified |
| `firestore.no_recovery` | medium | Firestore keeps no older versions of data |  | verified |
| `functions.old_runtime` | medium | The function uses a runtime without support |  | verified |
| `gke.alpha_cluster` | high | This is an alpha cluster |  | verified |
| `gke.auto_repair_off` | low | Broken nodes are not repaired automatically |  | verified |
| `gke.auto_upgrade_off` | medium | Nodes are not updated automatically |  | verified |
| `gke.logs_off` | high | The cluster writes no system logs |  | verified |
| `gke.no_binary_authorization` | medium | The cluster runs images from anywhere |  | verified |
| `gke.no_network_policy` | medium | Pods can talk to each other without limits |  | verified |
| `gke.no_release_channel` | medium | The cluster is in no release channel |  | verified |
| `gke.secrets_plain` | medium | Kubernetes secrets are not encrypted with your own key |  | verified |
| `gke.secure_boot_off` | low | Nodes start without Secure Boot |  | verified |
| `gke.shielded_nodes_off` | medium | Shielded nodes are off |  | verified |
| `kms.short_destroy_delay` | medium | A key is destroyed after less than 7 days |  | verified |
| `logging.short_retention` | medium | Logs are deleted before a year has passed |  | verified |
| `looker.public_ip` | medium | Looker has a public address |  | verified |
| `network.firewall_logs_off` | low | A firewall rule keeps no log |  | verified |
| `network.google_access_off` | low | Private Google Access is off |  | verified |
| `network.nat_logs_off` | low | A NAT gateway keeps no log |  | verified |
| `network.old_vpn` | medium | A VPN tunnel uses IKE version 1 |  | verified |
| `network.packet_mirroring` | low | Traffic is copied to a collector |  | verified |
| `orgpolicy.default_network` | low | New projects get a default network |  | verified |
| `orgpolicy.locations` | low | Resources may be created in every country |  | verified |
| `orgpolicy.os_login` | medium | Machines may use their own SSH keys |  | verified |
| `orgpolicy.serial_port` | low | The serial console of machines may be opened |  | verified |
| `orgpolicy.shielded_vm` | low | Machines may start without Shielded VM |  | verified |
| `orgpolicy.tls_versions` | medium | Google APIs accept old encryption |  | verified |
| `privateca.no_limits` | medium | The private CA signs any name |  | verified |
| `pubsub.plain_http` | high | Pub/Sub sends messages over plain HTTP |  | verified |
| `redis.plain_connections` | medium | Redis traffic is not encrypted |  | verified |
| `redis_cluster.plain_connections` | medium | Redis cluster traffic is not encrypted |  | verified |
| `scheduler.no_identity` | medium | A scheduled job calls without proof of who it is |  | verified |
| `scheduler.plain_http` | high | A scheduled job calls a plain HTTP address |  | verified |
| `spanner.no_backups` | medium | New Spanner databases get no backup schedule |  | verified |
| `spanner.no_drop_protection` | medium | A Spanner database can be deleted by accident |  | verified |
| `sql.no_password_policy` | low | The database accepts weak passwords |  | verified |
| `sql.no_recovery` | medium | Point-in-time recovery is off |  | verified |
| `sql.old_version` | medium | The database version is out of regular support |  | verified |
| `storage.old_hmac_key` | medium | A storage HMAC key is older than 90 days |  | verified |
| `storage.open_cors` | low | Every website may read this bucket from a browser |  | verified |
| `valkey.plain_connections` | medium | Valkey traffic is not encrypted |  | verified |
| `vertex.notebook_default_account` | high | A notebook runs as the default account |  | verified |
| `vertex.notebook_internet` | medium | Notebooks from this template can reach the internet |  | verified |
| `vertex.shell_in_training` | high | People can open a shell inside a training job |  | verified |
| `vpcsc.dry_run_only` | medium | A perimeter is only tried out |  | verified |
| `vpcsc.nothing_protected` | medium | A perimeter protects no service |  | verified |
| `workstations.default_account` | low | Workstations do not name an account of their own |  | verified |
| `workstations.public_ip` | medium | Workstations have public addresses |  | verified |

## Left to Prowler

gcpguard does not repeat what Prowler 5.55.0 already checks well. With `--no-prowler` these
topics are not checked: rotation of KMS keys, secrets and service account keys; public addresses
and disk encryption of Compute Engine instances; database flags of Cloud SQL; audit log settings
of projects; alert rules for log metrics; DNSSEC; API keys; VPC flow logs; Workbench settings.
Public access to keys, secrets, buckets and every other resource is found by
`identity.public_access`, with or without Prowler.
