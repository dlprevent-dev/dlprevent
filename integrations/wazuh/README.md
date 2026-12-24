# DLPrevent in Wazuh

Shows DLPrevent alarms in Wazuh **4.x**, with levels, MITRE techniques and a
rule for several alarms of one person. Tested with Wazuh 4.14.12 and
DLPrevent 0.3.8. Wazuh 5.0 does not read XML rules; it is not covered yet.

| File | What it is |
|---|---|
| `dlprevent-alerts.py` | fetches new alerts over the read-only API (standard library only) |
| `dlprevent_rules.xml` | the rules, IDs 100500–100549 |
| `rsyslog-dlprevent.conf` | only for the Enterprise syslog connector |

There is no decoder: the events are JSON, and Wazuh reads that by itself.

## Setup

1. In DLPrevent: Settings → Interfaces → switch **API keys** on, then create
   a key under Settings → **API keys**.
2. On the Wazuh manager, as root, in this folder. `ca.pem` is the CA of the
   central server, from its data directory (`/var/lib/deelpe-server/ca.pem`):

   ```bash
   install -d -m 700 /var/ossec/etc/dlprevent
   install -m 700 dlprevent-alerts.py /var/ossec/etc/dlprevent/
   install -m 600 ca.pem /var/ossec/etc/dlprevent/
   install -m 600 /dev/null /var/ossec/etc/dlprevent/key
   nano /var/ossec/etc/dlprevent/key          # paste the key
   install -o wazuh -g wazuh -m 660 dlprevent_rules.xml /var/ossec/etc/rules/
   ```

3. Add to `/var/ossec/etc/ossec.conf`, with your address. The name must be
   one the dashboard's certificate carries (`DEELPE_SERVER_NAMES`):

   ```xml
   <ossec_config>
     <wodle name="command">
       <disabled>no</disabled>
       <tag>dlprevent</tag>
       <command>/var/ossec/framework/python/bin/python3 /var/ossec/etc/dlprevent/dlprevent-alerts.py --url https://central:8443 --key-file /var/ossec/etc/dlprevent/key --ca-file /var/ossec/etc/dlprevent/ca.pem --state /var/ossec/etc/dlprevent/state.json</command>
       <interval>1m</interval>
       <run_on_start>yes</run_on_start>
       <ignore_output>no</ignore_output>
       <timeout>50</timeout>
     </wodle>
   </ossec_config>
   ```

4. `systemctl restart wazuh-manager`. New alarms are in the Wazuh dashboard
   under `rule.groups: dlprevent`.

Good to know:

- The first run reports nothing, it only notes what is already there. The
  same happens if `state.json` is deleted.
- An alert comes again when its verdict changes, not when its bytes grow.
- An agent that was offline may report up to seven days late (`--hours`).
- `--notices` also sends what is no alarm. The learning phase is never sent.
- If the central server cannot be reached, rule 100520 says so.

## Rules

| ID | Level | When |
|---|---|---|
| 100500 | 3 | a notice, only with `--notices` |
| 100501 | 10 | `deviation`: unlike the learned behaviour |
| 100502 | 12 | `hard_limit`: too many files |
| 100503 | 12 | `denied`: forbidden destination or access |
| 100504 | 12 | a finding of the LLM guard |
| 100510 | 14 | three alarms of one user within 10 minutes |
| 100520 | 8 | alerts are not being fetched |
| 100530–100534 | 3–10 | audit log: sign-ins, accounts, deleted rules and agents (Enterprise) |

`denied` does not say whether the agent stopped the flow or only reported it.

## With the Enterprise connector

The connector and the audit forwarding push instead of being asked, so the
script is not needed. **Wazuh cannot take them directly**: it ignores
messages framed by length (RFC 6587), and nothing arrives although DLPrevent
reports them as sent. Put rsyslog in between, on a host with a Wazuh agent
(or on the manager):

1. Copy `rsyslog-dlprevent.conf` to `/etc/rsyslog.d/`. Create the log file
   **before** the next step, Wazuh skips what was written before it knew the
   file: `install -m 640 /dev/null /var/log/dlprevent.json`. Restart rsyslog.
2. Add to that host's `ossec.conf` and restart Wazuh:

   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/dlprevent.json</location>
   </localfile>
   ```

3. Install the rules on the manager as above.
4. In DLPrevent, enter `<that host>:5514` as the syslog target.

The connection is not encrypted, and rsyslog believes every sender: let only
the central server reach port 5514. Rotate `/var/log/dlprevent.json`.

## Tests

```bash
python3 test_alerts.py               # the script against a fake server
python3 test_rules.py <container>    # the rules in a running wazuh/wazuh-manager:4.14.12
```

The manager image downloads a large vulnerability feed; switch
`<vulnerability-detection>` off in a test container.
