# Disposable SSH target with a Wazuh agent. Run only on the internal soc-lab network.
# 24.04 on purpose: OpenSSH 9.6 logs as "sshd" (newer releases log as "sshd-session").
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y openssh-server rsyslog iptables curl gnupg ca-certificates procps iproute2 \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && WAZUH_MANAGER=172.30.0.1 WAZUH_AGENT_NAME=alvo apt-get install -y wazuh-agent=4.14.11-1
RUN sed -i 's/^module(load="imklog"/#&/' /etc/rsyslog.conf \
 && mkdir -p /run/sshd && touch /var/log/auth.log && chown syslog:adm /var/log/auth.log \
 && useradd -m vitima && echo "vitima:$(head -c 32 /dev/urandom | base64)" | chpasswd \
 && echo '<ossec_config><localfile><log_format>syslog</log_format><location>/var/log/auth.log</location></localfile></ossec_config>' >> /var/ossec/etc/ossec.conf
CMD rm -f /run/rsyslogd.pid; rsyslogd; /var/ossec/bin/wazuh-control start; exec /usr/sbin/sshd -D
