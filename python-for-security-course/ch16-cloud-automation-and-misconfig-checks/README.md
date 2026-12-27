# Chapter 16: Cloud Automation and Misconfiguration Checks

> **Chapter 16** · ~7 hours · Prerequisites: [ch09](../ch09-classes-and-dataclasses/README.md), [ch11](../ch11-web-requests-and-apis/README.md), [ch15](../ch15-databases-for-dbas/README.md)

Most cloud breaches are not clever exploits. They are a public bucket, a security group open to the world, or an access key that never expired. In this chapter you learn how cloud SDKs work, and then build the checks a CSPM (cloud security posture management) tool runs. Everything runs offline against small fakes that answer like boto3.

| | |
|---|---|
| **Exercises** | [`exercises/`](exercises/) (answers in [`solutions/`](solutions/)) |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch16-cloud-automation-and-misconfig-checks -k ex01` |
| **Fake cloud** | [`fake_cloud.py`](fake_cloud.py): `FakeS3Client`, `FakeEC2Client`, `FakeIAMClient`, `FakeCloudTrailClient`, `FakeSession`, with paginators and botocore-style errors. Data: [`data/inventory.json`](data/inventory.json) (3 FAKE accounts with AWS documentation account IDs) |
| **Demo** | `python python-for-security-course/ch16-cloud-automation-and-misconfig-checks/demo.py` |

---

## In one minute

- A cloud SDK is a set of **clients** (one per service) that turn method calls into signed HTTPS API calls. `s3.list_buckets()` returns a **dict** that matches the API docs.
- **Credentials** come from a chain: environment, profile/SSO, then the role of the machine (instance profile, managed identity, workload identity). **Never hard-code keys.**
- Many services are **regional**: loop over regions, or you miss resources.
- Results come in **pages**. Read only page one and your "complete" inventory is wrong.
- APIs **throttle**. Retry with exponential backoff and jitter, but only for throttling errors.
- Misconfiguration checks follow one pattern: **collect facts** (read-only API calls), **evaluate rules** (pure functions on dicts), **report** with priority and a fix.
- **"Access denied" is not "compliant".** A check that could not run is a finding.
- **Auto-remediation** starts as a dry run, needs approval for anything that can break production, respects documented exceptions, and tags what it changed.

---

## Why a security engineer cares

- Cloud security and SOC roles expect you to answer "which buckets are public?" across 50 accounts **today**, not after a vendor demo.
- CSPM tools (Defender for Cloud, Security Hub, Prisma, Wiz...) flag thousands of findings. You need to understand a rule well enough to tune it, explain it, and fix the root cause in Terraform.
- AI workloads add new places to look: training-data buckets, notebook ports (`8888`), model endpoints, and agent roles with `*` permissions. The checks are the same, with new resource types.

---

## 1. How cloud SDKs work

| Concept | What it means | Shell / DBA comparison |
|---|---|---|
| Client | `boto3.client("s3")`: one object per service and region | A `sqlplus` session to one database |
| Session | Holds credentials and default region; makes clients | Your login environment (`ORACLE_SID`, wallet) |
| Credentials chain | Explicit args → env vars → shared config/profile/SSO → container role → instance role (IMDS) | `sqlplus /@alias` using a wallet instead of a password |
| Region | Most APIs are regional; IAM is global; S3 lists all buckets but each bucket lives in a region | One listener per host |
| Pagination | `NextToken`, `Marker`, `ContinuationToken`: ask again until there is no token | `FETCH ... BULK COLLECT LIMIT n` in a loop |
| Throttling | The API answers `ThrottlingException` / `SlowDown` under load | `ORA-00020: maximum number of processes exceeded` |
| Retries | Wait `0.5, 1, 2, 4...` seconds (+ random jitter), then try again | A retry loop around `DBMS_LOCK.SLEEP` |
| Errors | `ClientError` with `err.response["Error"]["Code"]` | `SQLCODE` / `SQLERRM` |

Type this (offline, against the fakes):

```python
import importlib.util
spec = importlib.util.spec_from_file_location("fake_cloud", "python-for-security-course/ch16-cloud-automation-and-misconfig-checks/fake_cloud.py")
fc = importlib.util.module_from_spec(spec); spec.loader.exec_module(fc)

prod = fc.sessions_from_inventory(fc.load_inventory())["111122223333"]
ec2 = prod.client("ec2")
page = ec2.describe_security_groups()
len(page["SecurityGroups"]), page.get("NextToken")
# (2, '2')                  <- there is a second page

for p in prod.client("s3").get_paginator("list_objects_v2").paginate(Bucket="fake-prod-customer-exports"):
    print([o["Key"] for o in p["Contents"]])
# ['2026-11/customers-01.csv', '2026-11/customers-02.csv']
# ['2026-11/customers-03.csv', '2026-12/customers-01.csv']
# ['README.txt']

try:
    prod.client("s3").get_bucket_policy(Bucket="fake-prod-customer-exports")
except fc.FakeClientError as err:
    print(err.response["Error"]["Code"])
# NoSuchBucketPolicy        <- "not configured", not a failure
```

---

## 2. Run the real library: boto3, Azure SDK, Google Cloud

> **Run the real library.** Only against accounts you own or are authorised to audit, with a **read-only** role. Package and parameter names below are from current docs at the time of writing; **verify with the docs for your version**.
>
> **AWS (boto3).** `python -m pip install boto3`
>
> ```python
> import boto3
> from botocore.config import Config
> from botocore.exceptions import ClientError
>
> session = boto3.Session(profile_name="audit-readonly")          # a profile from `aws configure sso`; no keys in code
> print(session.client("sts").get_caller_identity()["Arn"])        # always check WHO you are first
> cfg = Config(retries={"max_attempts": 10, "mode": "standard"})   # botocore retries throttling for you ("adaptive" also exists)
>
> for region in session.get_available_regions("ec2"):              # or ec2.describe_regions() for enabled regions only
>     ec2 = session.client("ec2", region_name=region, config=cfg)
>     for page in ec2.get_paginator("describe_security_groups").paginate():
>         ...
>
> # Another account: assume a read-only audit role (deployed by your organisation).
> creds = session.client("sts").assume_role(RoleArn="arn:aws:iam::444455556666:role/fake-audit-readonly",
>                                           RoleSessionName="cspm-scan")["Credentials"]
> dev = boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
>                     aws_session_token=creds["SessionToken"])
> ```
>
> Many EC2 write APIs accept `DryRun=True`: AWS checks your permissions without making the change, and answers with the `DryRunOperation` error code if the call *would* succeed.
>
> **Azure.** `python -m pip install azure-identity azure-mgmt-storage`
>
> ```python
> from azure.identity import DefaultAzureCredential          # env vars, workload identity, managed identity, Azure CLI login...
> from azure.mgmt.storage import StorageManagementClient
> client = StorageManagementClient(DefaultAzureCredential(), subscription_id="00000000-0000-0000-0000-000000000000")
> for acct in client.storage_accounts.list():                 # the iterator follows the pages for you
>     print(acct.name, acct.allow_blob_public_access, acct.minimum_tls_version)
> ```
>
> **Google Cloud.** `python -m pip install google-cloud-storage`
>
> ```python
> from google.cloud import storage
> client = storage.Client()                                   # Application Default Credentials (ADC)
> for bucket in client.list_buckets():
>     policy = bucket.get_iam_policy(requested_policy_version=3)
>     public = [b["role"] for b in policy.bindings if {"allUsers", "allAuthenticatedUsers"} & set(b["members"])]
> ```
>
> **Testing without a cloud.** Besides hand-written fakes like ours, `botocore.stub.Stubber` queues exact responses for a real client, and the `moto` library emulates many AWS services in memory. Check that they support the API you test.

**Where credentials must come from:** a profile/SSO login on your laptop; an instance profile, task role or managed identity in the cloud; workload identity federation (OIDC) in CI. If you see `aws_access_key_id="AKIA..."` in code, that is a finding (and the [secrets scanning in ch07](../ch07-regex-hashing-and-secrets/README.md) will catch it).

---

## 3. The misconfigurations that matter most

| Check | Why it hurts | Exercise |
|---|---|---|
| Bucket ACL grants `AllUsers` / `AuthenticatedUsers` | Anyone (or any AWS account) can read or write | ex04 |
| Bucket policy `Principal: "*"` without a `Condition` | Same, through the policy | ex04 |
| Block Public Access off | Nothing stops the next mistake | ex04 |
| No default encryption | Weak control evidence; confidential data may need SSE-KMS | ex04 |
| Access logging off / check failed | No evidence in an incident; unknown state | ex04 |
| `0.0.0.0/0` or `::/0` to 22, 3389, DB ports, 8888 | Brute force, exploits, exposed notebooks | ex03 |
| IAM `Action: "*"` / `Resource: "*"` / `NotAction` | One stolen key = the whole account | ex02 |
| Root access keys, root without MFA | The account's master key | ex05 |
| Old active access keys, console users without MFA | Long-lived credentials leak | ex05 |
| CloudTrail missing or stopped | Attackers stop logging first | ex05 |

Two gotchas you will meet in the exercises:

- **S3 default encryption.** Since January 2023, AWS applies SSE-S3 to new objects by default, so on a real account `get_bucket_encryption` usually returns `AES256`. The check that matters then becomes "is it SSE-KMS where our standard requires it?". Our fake data still has "no configuration" so you can practise the error handling. Verify the current behaviour in the AWS docs.
- **`ipaddress.is_private`** is also `True` for documentation ranges such as `203.0.113.0/24` and other special ranges. Exercise 3 uses an explicit RFC 1918 list instead.

---

## 4. Reading IAM policy JSON

```python
policy = {"Version": "2012-10-17",
          "Statement": {"Effect": "Allow", "Action": ["s3:*", "iam:PassRole"], "Resource": "*"}}
```

- `Statement` can be one dict or a list. `Action` and `Resource` can be a string or a list. **Normalise first**, then check.
- Actions are case-insensitive. ARNs are case-sensitive. `*` and `?` are the only wildcards.
- Explicit `Deny` beats any `Allow`. Anything not allowed is implicitly denied.
- `iam:PassRole` on `*` plus a compute action (`ec2:RunInstances`, `lambda:CreateFunction`) is a classic privilege escalation path. The [cloud-security lab's IAM analyzer](../../cybersecurity-track/10-cloud-security/lab/iam_analyzer.py) has those rules. Read it after exercise 2 and add one rule of your own.

---

## 5. Testing with fakes

The fake clients copy boto3's **response shapes**, not its internals: the same keys, `datetime` objects for dates, a policy returned as a JSON **string**, errors with `response["Error"]["Code"]`. So the code you write here runs unchanged against boto3. Three habits make cloud code testable:

1. **Inject the client or session** (`def scan_s3(session)`), never `boto3.client(...)` inside a check.
2. **Separate collection from evaluation.** `gather_bucket_facts()` talks to the API. `bucket_findings(facts)` is pure logic on a dict.
3. **Inject time and sleep.** `call_with_retries(..., sleep=waits.append)` makes a 15-second backoff test run in a millisecond.

The fakes also **record every call**. One test proves the scanner is read-only: every operation starts with `get`, `list` or `describe`.

---

## 6. Auto-remediation safety

Auto-fix is attractive and dangerous. A "fix" that closes port 443 or makes a website bucket private is an outage you caused.

| Rule | In the mini-project |
|---|---|
| Dry run by default | `remediation_plan(..., dry_run=True)`: nothing has `execute=True` |
| Only reversible, low-blast-radius fixes run automatically | `AUTO_FIX`: Block Public Access, default encryption, logging, `StartLogging`, and never in prod |
| Anything that can break a working system needs a named approval | `APPROVAL_FIX`: ACLs, bucket policies, SG rules, key deactivation |
| Some fixes stay human | Root keys, admin policies: `manual` → ticket |
| Respect the exception register | Resources tagged `cspm-exception` are never touched |
| Tag what you changed | `cspm:finding`, `cspm:remediated-by`, `cspm:date` |
| A separate, narrow role does the fixing | The scanner role stays read-only |

These are the same ideas as the guardrails in [cloud and data guardrails](../../guardrails/06-cloud-and-data-guardrails.md). Fixing the console is a short-term patch. The real fix is in the infrastructure code: see the [Terraform policy lab](../../06-ai-devsecops/terraform/lab/policy_check.py), which catches the same misconfigurations in a Terraform plan before they exist.

---

## 7. Scenario: the public export bucket and the "temporary" SSH rule

**Situation.** Friday evening, a FAKE company's billing team needed to share a customer export with a vendor. Someone added an `AllUsers: READ` grant to `fake-prod-customer-exports` "for one hour". The same week, an engineer opened SSH on `fake-bastion` to `0.0.0.0/0` "temporarily, for the vendor". Nobody removed either. The CSPM tool raised both, among 900 other findings, and nobody looked.

**What your mini-CSPM shows.** Both come out at the top, with priority 130: critical severity, prod weight, internet-facing. The bucket is critical (not just high) because it is tagged `data-classification=confidential`. The fix plan does **not** auto-fix them, because changing an ACL or an SG rule in prod needs approval. It does produce a ready-to-approve action for each one.

**Response.**

1. Contain (with approval): remove the public grant, enable Block Public Access, revoke the SSH rule.
2. Investigate: S3 server access logs were **off** for that bucket (see the `S3_NO_ACCESS_LOGGING` finding), so check CloudTrail data events and the [CloudTrail detector lab](../../cybersecurity-track/10-cloud-security/lab/cloudtrail_detector.py) for `GetObject` and `PutBucketAcl`.
3. Prevent: an SCP or account-level Block Public Access, IaC checks in CI, a vendor file-sharing process, and an exception register with expiry dates.

**Only test systems you own or have written permission to test.** Even a read-only scan of someone else's cloud account without authorisation is a problem.

---

## 8. Exercises

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch16-cloud-automation-and-misconfig-checks -k ex02
Remove-Item Env:PYSEC_ANSWERS
```

| Exercise | What you practise | Hint |
|---|---|---|
| [`ex01_pagination_and_retries.py`](exercises/ex01_pagination_and_retries.py) | A generic page loop (NextToken, Marker, ContinuationToken), paginators, backoff with injectable `sleep` and `jitter` | Stop on no token **or** `IsTruncated: False`; never retry `AccessDenied` |
| [`ex02_iam_wildcards.py`](exercises/ex02_iam_wildcards.py) | Normalise policy JSON, IAM wildcard matching, find admin/wildcard/NotAction/public statements, a tiny evaluator | `re.escape`, then turn `\*` into `.*` and `\?` into `.` |
| [`ex03_security_groups.py`](exercises/ex03_security_groups.py) | Port ranges, protocol `-1`, IPv4 and IPv6 sources, internet vs broad vs private CIDRs | `3380-3390` contains 3389; `subnet_of` needs the same IP version |
| [`ex04_bucket_exposure.py`](exercises/ex04_bucket_exposure.py) | Collect bucket facts through a client, map "not configured" errors to `None`, record other errors, evaluate rules | The policy comes back as a JSON string |
| **Mini-project:** [`ex05_mini_cspm.py`](exercises/ex05_mini_cspm.py) | A mini CSPM: scan 3 FAKE accounts (S3, SGs, IAM, CloudTrail), prioritise, remediation plan in dry-run mode, Markdown report | It loads **your** ex01–ex04 from the same folder; `scan_s3` is given as a worked example |

### Demo output (real)

```text
== 1. Pagination
  first page: 2 groups
  all pages:  3 groups

== 2. Retries with backoff (sleep recorded, not slept)
  result: ok | attempts: 4 | waits: [0.5, 1.0, 2.0]

== 3. Mini CSPM over 3 FAKE accounts
  findings: 26 {'critical': 8, 'high': 7, 'medium': 9, 'low': 2}
  130  critical fake-prod    S3_PUBLIC_ACL                fake-prod-customer-exports
  130  critical fake-prod    SG_OPEN_PORT                 sg-0a1b2c3d4e5f60001
  120  critical fake-prod    IAM_POLICY_ADMIN_EQUIVALENT  FakeAdminPolicy
  120  critical fake-prod    IAM_ROOT_ACCESS_KEYS         root
  100  high     fake-prod    S3_PUBLIC_POLICY             fake-prod-static-site
   90  high     fake-prod    IAM_USER_NO_MFA              fake-bob
  plan modes: {'approval': 11, 'manual': 8, 'exception': 2, 'auto': 5} | anything executed: False
  API calls made: ['describe_security_groups', 'describe_trails', 'get_account_summary', 'get_bucket_acl', 'get_bucket_encryption', 'get_bucket_logging', 'get_bucket_policy', 'get_bucket_tagging', 'get_login_profile', 'get_policy_version', 'get_public_access_block', 'get_trail_status', 'list_access_keys', 'list_buckets', 'list_mfa_devices', 'list_policies', 'list_users']
```

The sandbox RDP rule is just as critical as the prod SSH rule, but its priority is 50 instead of 130. Severity describes the misconfiguration. Priority adds context: environment, data classification and exposure. Explain that difference in an interview and you sound like someone who has run a CSPM programme.

### Now go read and change a real lab

- [`cybersecurity-track/10-cloud-security/lab`](../../cybersecurity-track/10-cloud-security/lab/iam_analyzer.py): the full IAM analyzer and a CloudTrail detector. Add `iam:PassRole` + `lambda:CreateFunction` to your ex02 as a new rule, then compare with theirs.
- [`06-ai-devsecops/terraform/lab`](../../06-ai-devsecops/terraform/lab/policy_check.py): the same checks on a Terraform plan, before deployment. Port your SG check to read `aws_security_group` resources from the plan JSON.
- [CSPM, CNAPP and IaC scanning](../../cybersecurity-track/10-cloud-security/05-cspm-cnapp-iac-scanning.md): where your mini-CSPM fits among the commercial tools.

---

## 9. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| Reading only the first page | "All buckets are fine": you checked 1,000 of 1,400 | Paginators or a token loop, always |
| Scanning one region | Resources in other regions are invisible, and attackers like unused regions | Loop over enabled regions |
| `except ClientError: pass` | AccessDenied looks like "compliant" | Map known "not configured" codes; report everything else as `CHECK_FAILED` |
| Retrying every error | `AccessDenied` retried 10 times, slowly | Retry only throttling and transient codes |
| Keys in code or in `~/.aws/credentials` forever | Leaked through git or laptops | SSO profiles, roles, managed identity, OIDC in CI |
| Treating `s3:Get*` like `s3:*` | Noise; people stop reading findings | Flag service-wide `*`, review partial wildcards in context |
| Checking only `FromPort` | `3380-3390` hides RDP | Check that the range contains the port |
| Auto-fix in prod without approval | You cause the outage | Dry run, approval, exceptions, tags |
| Fixing in the console only | Terraform puts it back on the next apply | Fix the code; scan IaC in CI |

---

## 10. Interview questions

<details><summary><b>Q1. How does boto3 find credentials, and what should production code rely on?</b></summary>

It walks a chain: explicit parameters, environment variables, the shared config and credentials files (profiles, SSO, assume-role profiles), container credentials, then the instance metadata role. Production code should pass nothing: it should run with a role (instance profile, task role, IRSA / workload identity, managed identity in Azure) so there are no long-lived keys. On laptops, use SSO profiles. In CI, use OIDC federation. Then call `sts.get_caller_identity()` so you know which identity you are using.
</details>

<details><summary><b>Q2. Why does pagination matter for security, not just correctness?</b></summary>

A check that reads one page reports a partial inventory as complete. That gives false assurance, and the resources you miss are often the newest or the odd ones, where problems hide. Auditors will also ask how you know the inventory is complete. Use paginators, compare counts with another source (Config, the console, the CSPM), and alert on errors in the middle of a scan.
</details>

<details><summary><b>Q3. Your scanner gets AccessDenied on GetBucketPolicy for some buckets. What do you report?</b></summary>

A `CHECK_FAILED` finding: unknown is not compliant. Then fix the cause: the scanner role is missing a permission, an SCP or a bucket policy denies it, or a resource control policy (RCP) blocks it. A bucket that denies the security team's read-only role is itself worth a look.
</details>

<details><summary><b>Q4. How would you scan 300 AWS accounts every night?</b></summary>

From a security tooling account, list accounts via AWS Organizations, assume a read-only audit role in each (deployed by StackSets), loop over enabled regions, and run the checks with bounded concurrency and botocore's retry modes. Store results with a timestamp, de-duplicate by stable finding ID, track first-seen and fixed dates, and send only new, high-priority findings to people. Or use Security Hub / Config aggregators and write custom checks only where they have gaps.
</details>

<details><summary><b>Q5. Severity vs priority: what is the difference?</b></summary>

Severity rates the misconfiguration alone: SSH open to the internet is critical anywhere. Priority adds context: environment (prod vs sandbox), data classification, internet exposure, exploitability, compensating controls. Teams fix by priority. Severity alone produces a list nobody can finish.
</details>

<details><summary><b>Q6. What makes auto-remediation safe?</b></summary>

Dry-run first. Only reversible, low-blast-radius actions are automatic. Approvals for anything that can break production. An exception register with owners and expiry dates, which the fixer respects. A separate narrowly scoped remediation role. Tagging and logging of every change, with the before-state saved for rollback. Rate limits and a kill switch. And the real fix goes back into the infrastructure code.
</details>

<details><summary><b>Q7. How do you test cloud security code without touching a cloud account?</b></summary>

Inject clients and sessions. Keep evaluation as pure functions over response-shaped dicts. Use fakes that mimic the response shapes (as here), `botocore.stub.Stubber` for exact request/response pairs, or `moto` for an in-memory emulation. Inject time and sleep so retry and key-age logic is deterministic. Then run one read-only integration test in a sandbox account.
</details>

---

## 11. Checklist

- [ ] I can explain clients, sessions, the credentials chain, regions, pagination and throttling.
- [ ] I never put keys in code; I know which identity my script uses (`get_caller_identity`).
- [ ] `-k ex01` to `-k ex04` pass against my own files.
- [ ] My mini-CSPM finds 26 findings, is read-only (the call log proves it), and its plan executes nothing in dry-run mode.
- [ ] I can explain why `AccessDenied` is a finding, and why severity is not priority.
- [ ] I read the cloud-security lab's IAM analyzer and the Terraform policy lab, and changed one of them.

---

## 12. References

- [Boto3 documentation](https://boto3.amazonaws.com/v1/documentation/api/latest/index.html): credentials, paginators, error handling, retries (verify for your version)
- [AWS SDKs and Tools: standardised credential providers and retry behaviour](https://docs.aws.amazon.com/sdkref/latest/guide/overview.html)
- [Amazon S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) and [default encryption](https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-encryption-faq.html)
- [IAM JSON policy reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies.html)
- [Azure Identity client library for Python (`DefaultAzureCredential`)](https://learn.microsoft.com/python/api/overview/azure/identity-readme)
- [Google Cloud Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials)
- [CIS benchmarks for AWS, Azure and GCP](https://www.cisecurity.org/cis-benchmarks)
- [`moto`](https://docs.getmoto.org/) and [`botocore` Stubber](https://botocore.amazonaws.com/v1/documentation/api/latest/reference/stubber.html) for testing
- In this repo: [cloud security module](../../cybersecurity-track/10-cloud-security/README.md), [cloud identity](../../cybersecurity-track/10-cloud-security/02-cloud-identity.md), [Terraform module](../../06-ai-devsecops/terraform/README.md)

---

[← Chapter 15: Databases for DBAs](../ch15-databases-for-dbas/README.md) · [Course home](../README.md) · [Chapter 17: Cryptography done right →](../ch17-cryptography-done-right/README.md)
