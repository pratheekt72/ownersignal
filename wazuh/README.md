# Milestone 4: live Wazuh

Needs Docker with 4 CPU cores, 8 GB of RAM and 50 GB of disk for the single-node
stack (Wazuh's stated minimum). On Windows, run these inside WSL 2.

Stay on the 4.14 tag below. These rules are written for 4.x, and 5.0 is a new
major version.

## 1. Get Wazuh and its certificates

    git clone --depth 1 -b v4.14.12 https://github.com/wazuh/wazuh-docker
    cd wazuh-docker/single-node
    sudo sysctl -w vm.max_map_count=262144        # Linux and WSL 2
    docker compose -f generate-indexer-certs.yml run --rm generator

The compose file has published default passwords. Keep it on your own machine,
never on a public server.

## 2. Tell it to read OwnerSignal events

In `config/wazuh_cluster/wazuh_manager.conf`, just above the last
`</ossec_config>`, add:

    <localfile>
      <log_format>json</log_format>
      <location>/var/ossec/logs/ownersignal.log</location>
    </localfile>

Then start it, create the file and load the rules:

    docker compose up -d
    docker compose exec wazuh.manager touch /var/ossec/logs/ownersignal.log
    docker compose cp ../../wazuh/ownersignal_rules.xml wazuh.manager:/var/ossec/etc/rules/
    docker compose exec wazuh.manager chown wazuh:wazuh /var/ossec/etc/rules/ownersignal_rules.xml
    docker compose restart wazuh.manager

## 3. Test one rule

    docker compose exec wazuh.manager /var/ossec/bin/wazuh-logtest

From the repo root in another terminal, run `python -m ownersignal.to_wazuh`,
copy the root sign-in line and paste it in. Expect rule `100101`, level 12.
Repeat this loop for each rule you write.

## 4. Send every scenario

From the repo root:

    python -m ownersignal.to_wazuh | docker compose -f wazuh-docker/single-node/docker-compose.yml \
      exec -T wazuh.manager sh -c 'cat >> /var/ossec/logs/ownersignal.log'

Open https://localhost and filter on `rule.groups: ownersignal`. Screenshot it
for your README.
