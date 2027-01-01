# OwnerSignal

AWS threat detection that knows who owns what. The same open port should rank
differently on a critical database and a forgotten sandbox, and the alert should
say who can fix it.

    CloudTrail --> EventBridge --> Lambda: detect > score > plan --> SNS email
        |                              |
        |                          DynamoDB: owners, criticality, history
        +--> S3 log archive

    Wazuh lab (Docker): the same detections as SIEM rules, for investigation

## Results

| Test | Result |
|---|---|
| Simulated attacks caught, Python engine | 10 of 10 |
| Simulated attacks caught, live Wazuh 4.14 server | 10 of 10 |
| False alarms on 10 harmless lookalikes | 0 in both |
| Real AWS events detected (port 22 opened to the internet) | 20 of 20 |
| Time from the AWS event to detection | median 5.3s, worst 7.3s |

Measured on 1 January 2027 in us-east-1 with `tools/latency.py`. The stack was
then torn down with `terraform destroy`.

![Alert email](docs/alert.png)
![Wazuh dashboard](docs/wazuh.png)

## Detections

| ID | Detects | ATT&CK |
|---|---|---|
| OS-01 | Root console sign-in | T1078.004 |
| OS-02 | Console sign-in without MFA | T1078.004 |
| OS-03 | Access key created for another user | T1098.001 |
| OS-04 | AdministratorAccess attached | T1098.003 |
| OS-05 | CloudTrail stopped or deleted | T1685.002 |
| OS-06 | GuardDuty detector deleted | T1685 |
| OS-07 | SSH or RDP open to the internet | T1686.001 |
| OS-08 | S3 public access block removed | T1530 |
| OS-09 | EBS snapshot made public | T1537 |
| OS-10 | Repeated failed sign-ins | T1110 |

## How scoring works

A finding scores up to 100 points: the rule's severity (up to 60), how critical
the asset is (up to 30), whether nobody owns it (10), and earlier findings on
the same asset (up to 10). An asset nobody has recorded scores 20 for
criticality, not 0, because unknown isn't the same as safe. Every alert lists
the reasons behind its score.

## Run it

Needs Python 3.11 or newer. No AWS account needed.

    python -m venv .venv
    .venv\Scripts\activate             # macOS or Linux: source .venv/bin/activate
    pip install -e ".[dev]"
    pytest
    python -m ownersignal.evaluate

For Wazuh, see [wazuh/README.md](wazuh/README.md). To deploy, set `alert_email`
in `infra/terraform.tfvars`, then run `terraform init`, `plan` and `apply` in
`infra`. Delete `trail.tf` first if the account already has a CloudTrail trail.

## Limitations

- I wrote both the rules and the scenarios, so 10 of 10 shows the rules work as
  designed. It isn't a detection rate for real attacks.
- Only OS-07 has been triggered by real AWS events. The rest were tested with
  simulated CloudTrail records.
- Latency covers one rule and a mostly warm Lambda. It stops at detection and
  doesn't include email delivery.
- Wazuh has read simulated events only. It isn't connected to the S3 archive.
- Real-time detection covers us-east-1 only.
- Responses are suggested, never carried out.
- Owners and criticality are entered by hand in Terraform.
