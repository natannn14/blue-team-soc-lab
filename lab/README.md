# Live lab: detect and block an SSH brute force

This lab ran on my home server and is not a public service. To try the detection without it, run `make demo` from the repository root.

The visitor types a short code, which becomes the SSH user (`lab-<code>`) of a real brute force against a disposable container, so they can find it in the raw `auth.log` and in the Wazuh alert. Wazuh raises rule 100004 (`dashboard/soclab-live.xml`), Active Response drops the attacker's IP for 120 seconds, and the dashboard shows each step.

- `target/`: SSH target with a Wazuh 4.14.11 agent, on an `--internal` Docker network (`172.30.0.0/24`, target `.10`, attacker `.66`).
- `dashboard/`: stdlib Python server + one HTML page. Runs unprivileged; It is not in the `wazuh` group (that group can write `ossec.conf`); sudo is limited to four root-owned scripts. Only the attack script takes input: the code, on stdin, validated as `[a-z0-9]{3,12}` by both the server and the script.

Requires on the host: Wazuh manager 4.14.11 with `detections/wazuh-ssh-bruteforce.xml` installed as `0279-ssh-bruteforce.xml` (the name matters: [why](../docs/deploy-100002-load-order.md)), Docker, the `alvo` container, an `atacante` image (ubuntu:24.04 + `openssh-client sshpass`), and this in `ossec.conf`:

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
