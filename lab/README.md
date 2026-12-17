# Live lab: detect and block an SSH brute force

One button starts a real brute force against a disposable SSH container. Wazuh raises rule 100002, Active Response drops the attacker's IP for 120 seconds, and the dashboard shows each step.

- `target/`: SSH target with a Wazuh 4.14.11 agent, on an `--internal` Docker network (`172.30.0.0/24`, target `.10`, attacker `.66`).
- `dashboard/`: stdlib Python server + one HTML page. Runs unprivileged; sudo is limited to two root-owned scripts that take no input.

Requires on the host: Wazuh manager 4.14.11 with `detections/wazuh-ssh-bruteforce.xml`, Docker, the `alvo` container, an `atacante` image (ubuntu:24.04 + `openssh-client sshpass`), and this in `ossec.conf`:

```xml
<ossec_config>
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>100002</rules_id>
    <timeout>120</timeout>
  </active-response>
</ossec_config>
```

Install: `sudo sh lab/dashboard/install.sh`, then open `http://<host>:8080`. LAN only; do not port-forward.
