"""Run a local Wazuh and check OwnerSignal's rules in it.

    python wazuh/lab.py start    download, start and load the rules
    python wazuh/lab.py check    replay every scenario, report what was caught
    python wazuh/lab.py stop     stop it, keeping the data

Needs Docker running, with 4 CPU cores, 8 GB of RAM and 50 GB of disk.
"""
import json
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

from ownersignal.evaluate import load
from ownersignal.to_wazuh import to_wazuh

ROOT = Path(__file__).parents[1]
STACK = ROOT / "wazuh-docker" / "single-node"
LOG = "/var/ossec/logs/ownersignal.log"
RULES = "/var/ossec/etc/rules/ownersignal_rules.xml"
VERSION = "v4.14.12"   # The rules are for 4.x. Don't jump to 5.0.
RULE_IDS = {f"1001{n:02d}": f"OS-{n:02d}" for n in range(1, 11)} | {"100118": "OS-08"}


def compose(*args, check=True, **kwargs):
    return subprocess.run(["docker", "compose", *args], cwd=STACK, check=check, **kwargs)


def in_manager(command, data=None, check=True):
    """Run a shell command in the Wazuh manager and return its output."""
    done = compose("exec", "-T", "wazuh.manager", "sh", "-c", command,
                   input=data, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    if check and done.returncode:
        sys.exit(f"Failed in the Wazuh container:\n{done.stdout.decode(errors='replace')}")
    return done.stdout.decode(errors="replace")


def wait_until_running():
    print("Waiting for Wazuh", end="", flush=True)
    for _ in range(60):
        status = in_manager("/var/ossec/bin/wazuh-control status", check=False)
        if all(f"{p} is running" in status for p in ("wazuh-analysisd", "wazuh-logcollector")):
            print(" ready")
            return
        print(".", end="", flush=True)
        time.sleep(5)
    sys.exit("\nWazuh didn't start. Run: docker compose logs wazuh.manager")


def configure():
    conf = STACK / "config/wazuh_cluster/wazuh_manager.conf"
    text = conf.read_text(encoding="utf-8")
    if LOG not in text:
        before, after = text.rsplit("</ossec_config>", 1)
        text = (f"{before}  <localfile>\n    <log_format>json</log_format>\n"
                f"    <location>{LOG}</location>\n  </localfile>\n</ossec_config>{after}")
        conf.write_text(text, encoding="utf-8", newline="\n")
    # The stack ships with published default passwords, so only this computer
    # may connect, not everyone on the same Wi-Fi.
    yml = STACK / "docker-compose.yml"
    text = yml.read_text(encoding="utf-8")
    text = re.sub(r'(?m)^(\s+- )"?(\d+:\d+(?:/udp)?)"?\s*$', r'\1"127.0.0.1:\2"', text)
    yml.write_text(text, encoding="utf-8", newline="\n")


def start():
    if not STACK.exists():
        # autocrlf=false: Windows line endings break files used inside Linux.
        subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "advice.detachedHead=false",
                        "clone", "--depth", "1", "-b", VERSION,
                        "https://github.com/wazuh/wazuh-docker", str(STACK.parent)], check=True)
    configure()
    if sys.platform == "win32":
        # The Wazuh indexer needs this. It resets when Docker Desktop restarts.
        subprocess.run(["wsl", "-d", "docker-desktop", "sysctl", "-w", "vm.max_map_count=262144"])
    if not (STACK / "config/wazuh_indexer_ssl_certs/root-ca.pem").exists():
        compose("-f", "generate-indexer-certs.yml", "run", "--rm", "generator")
    compose("up", "-d")
    wait_until_running()
    rules = (ROOT / "wazuh/ownersignal_rules.xml").read_text(encoding="utf-8")
    in_manager(f"cat > {RULES} && chown wazuh:wazuh {RULES} && chmod 660 {RULES} && touch {LOG}",
               rules.encode())
    in_manager("/var/ossec/bin/wazuh-analysisd -t")   # Stops here if a rule is broken.
    in_manager("/var/ossec/bin/wazuh-control restart")
    wait_until_running()
    print("Rules loaded. Dashboard: https://localhost  (admin / SecretPassword)")


def check():
    scenarios, lines = load(), []
    for s in scenarios:
        for event in s["events"]:
            event["eventID"] = str(uuid.uuid4())   # Tells this run from earlier ones.
            lines.append(json.dumps(to_wazuh(event)))
    in_manager(f"cat >> {LOG}", ("\n".join(lines) + "\n").encode())
    wanted = {s["expected_rule"] for s in scenarios} - {None}
    print("Sent", len(lines), "events. Waiting for alerts...")
    for _ in range(12):
        time.sleep(5)
        fired = {}
        for line in in_manager("tail -n 2000 /var/ossec/logs/alerts/alerts.json").splitlines():
            try:
                alert = json.loads(line)
                event_id = alert["data"]["aws"]["eventID"]
            except (ValueError, KeyError, TypeError):
                continue
            if rule := RULE_IDS.get(alert["rule"]["id"]):
                fired.setdefault(event_id, set()).add(rule)
        if wanted <= set().union(*fired.values()) if fired else False:
            break
    report(scenarios, fired)


def report(scenarios, fired):
    caught = false_alarms = 0
    for s in scenarios:
        rules = set().union(*(fired.get(e["eventID"], set()) for e in s["events"]))
        if want := s["expected_rule"]:
            caught += want in rules
            print(f"{'caught' if want in rules else 'MISSED':<12}{want}  {s['name']}")
        else:
            false_alarms += bool(rules)
            print(f"{'FALSE ALARM' if rules else 'quiet':<12}-----  {s['name']}")
    print(f"\nWazuh coverage: {caught}/10   False alarms: {false_alarms}/10")


if __name__ == "__main__":
    commands = {"start": start, "check": check, "stop": lambda: compose("stop")}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit(__doc__)
    commands[sys.argv[1]]()
