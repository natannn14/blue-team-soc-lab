#!/bin/bash
# Minimal entrypoint for the CI manager: the image's own init step, wazuh-db and analysisd.
# The stock /init also starts Filebeat, whose exit stops the container. No indexer here.
bash /etc/cont-init.d/0-wazuh-init > /tmp/init.log 2>&1 || { cat /tmp/init.log >&2; exit 70; }
# analysisd reads the MITRE table from wazuh-db and logs errors without it.
/var/ossec/bin/wazuh-db || exit 71
for _ in $(seq 1 60); do
  [ -S /var/ossec/queue/db/wdb ] && break
  sleep 0.5
done
[ -S /var/ossec/queue/db/wdb ] || { echo "wazuh-db socket did not appear" >&2; exit 72; }
exec /var/ossec/bin/wazuh-analysisd -f
