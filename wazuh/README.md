# Live Wazuh

Needs Docker running, with 4 CPU cores, 8 GB of RAM and 50 GB of disk (Wazuh's
stated minimum for this setup). From the repo root, with the virtual
environment's Python:

    python wazuh/lab.py start    # first run downloads several GB
    python wazuh/lab.py check    # replays every scenario through Wazuh
    python wazuh/lab.py stop

Then open https://localhost, accept the self-signed certificate warning, and
filter on `rule.groups: ownersignal`. To delete everything, run
`docker compose down -v` in `wazuh-docker/single-node`.

The stack uses Wazuh's published default passwords, so `lab.py` makes it
reachable from this computer only.

## Where Wazuh and the Lambda differ

| Detection | Wazuh | Lambda |
|---|---|---|
| OS-03, key for another user | Also fires if users name themselves | Exact |
| OS-07, open SSH or RDP | Misses ranges such as 0-1024 | Catches them |
| Denied calls | Quiet alert, rule 100190 | Ignored |
