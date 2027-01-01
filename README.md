# OwnerSignal

AWS threat detection that knows who owns what. The same open port should rank
differently on a critical database and a forgotten sandbox, and the alert should
go to the person who can fix it.

    CloudTrail --> EventBridge --> Lambda: detect > score > plan --> SNS alert
        |                              |
        |                          DynamoDB: owners, criticality, history
        +--> S3 --> Wazuh: search, dashboards, investigation

**Status:** in progress. Follow [ROADMAP.md](ROADMAP.md).

## Run it

Needs Python 3.11 or newer. No AWS account needed.

    python -m venv .venv
    source .venv/bin/activate          # Windows: .venv\Scripts\activate
    pip install -e ".[dev]"
    pytest
    python -m ownersignal.evaluate

In the tests, `x` means not written yet, `F` means wrong and `.` means right.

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
