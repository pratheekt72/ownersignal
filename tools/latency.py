"""Measure how long OwnerSignal takes to detect a real event in AWS.

    python tools/latency.py <test security group id> [runs]

Opens port 22 on a security group attached to nothing, waits, closes it, and
repeats. Latency is the Lambda's log time minus CloudTrail's event time.
CloudTrail only records whole seconds, so each figure can be up to 1s high.
It measures detection, not how long the email takes to reach an inbox.
"""
import json
import statistics
import subprocess
import sys
import time
from datetime import datetime

RULE = ["--protocol", "tcp", "--port", "22", "--cidr", "0.0.0.0/0"]


def aws(*args, check=True):
    done = subprocess.run(["aws", *args, "--region", "us-east-1", "--output", "json", "--no-cli-pager"],
                          capture_output=True, text=True)
    if check and done.returncode:
        sys.exit(done.stderr.strip())
    return json.loads(done.stdout) if done.returncode == 0 and done.stdout.strip() else {}


def close(group):
    aws("ec2", "revoke-security-group-ingress", "--group-id", group, *RULE, check=False)


def latencies(group, since_ms):
    """One figure per event. A retried event keeps its first time."""
    log = aws("logs", "filter-log-events", "--log-group-name", "/aws/lambda/ownersignal",
              "--start-time", str(since_ms), "--filter-pattern", '{ $.rule = "OS-07" }')
    found = {}
    for entry in log.get("events", []):
        finding = json.loads(entry["message"])
        if finding["resource"] == group:
            happened = datetime.fromisoformat(finding["event_time"]).timestamp()
            found.setdefault(finding["event_id"], entry["timestamp"] / 1000 - happened)
    return list(found.values())


def main(group, runs):
    close(group)
    time.sleep(5)
    start_ms = int(time.time() * 1000)
    try:
        for n in range(1, runs + 1):
            aws("ec2", "authorize-security-group-ingress", "--group-id", group, *RULE)
            print(f"run {n}/{runs}", flush=True)
            time.sleep(10)
            close(group)
            time.sleep(5)
    finally:
        close(group)
    print("Waiting a minute for the last events...")
    time.sleep(60)
    seconds = latencies(group, start_ms)
    print(f"\nDetected {len(seconds)} of {runs}")
    if seconds:
        print(f"Median {statistics.median(seconds):.1f}s   Worst {max(seconds):.1f}s")


if __name__ == "__main__":
    if len(sys.argv) < 2 or not sys.argv[1].startswith("sg-"):
        sys.exit(__doc__)
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 20)
