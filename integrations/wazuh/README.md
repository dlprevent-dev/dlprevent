# DLPrevent in Wazuh

Shows DLPrevent alarms in Wazuh, with levels, MITRE techniques and an alarm
for several alarms of one person. Tested with Wazuh 4.14.12 and 5.0.0 and
DLPrevent 0.3.8. The two need different rules: for 5.0 go to
[Wazuh 5.0](#wazuh-50), the rest of this page is for 4.x.

| File | What it is |
|---|---|
| `dlprevent-alerts.py` | fetches new alerts over the read-only API (standard library only) |
| `dlprevent_rules.xml` | 4.x: the rules, IDs 100500–100549 |
| `install-wazuh5.py`, `wazuh5-content.json` | 5.0: decoder, rules and monitors, and the script that installs them |
| `rsyslog-dlprevent.conf` | only for the Enterprise syslog connector |

Wazuh 4.x needs no decoder: the events are JSON, and it reads that by itself.

## Setup (4.x)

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

## Rules (4.x)

| ID | Level | When |
|---|---|---|
| 100500 | 3 | a notice, only with `--notices` |
| 100501 | 10 | `deviation`: unlike the learned behaviour |
| 100502 | 12 | `hard_limit`: too many files |
| 100503 | 12 | `denied`: forbidden destination or access |
| 100504 | 12 | a finding of the LLM guard |
| 100505 | 12 | `tamper`: somebody stopped, killed or changed a protected agent, or it went silent |
| 100510 | 14 | three alarms of one user within 10 minutes |
| 100520 | 8 | alerts are not being fetched |
| 100530–100534 | 3–10 | audit log: sign-ins, accounts, deleted rules and agents (Enterprise) |

`denied` does not say whether the agent stopped the flow or only reported it.

## With the Enterprise connector

The connector and the audit forwarding push instead of being asked, so the
script is not needed. **Wazuh cannot take them directly**: it ignores
messages framed by length (RFC 6587), and nothing arrives although DLPrevent
reports them as sent. Put rsyslog in between, on a host with a Wazuh agent
(with 4.x also on the manager):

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

3. Install the rules as above, or for 5.0 with `install-wazuh5.py`.
4. In DLPrevent, enter `<that host>:5514` as the syslog target.

The connection is not encrypted, and rsyslog believes every sender: let only
the central server reach port 5514. Rotate `/var/log/dlprevent.json`.

## Wazuh 5.0

Two parts: the content goes into the indexer, the script onto a host with a
Wazuh agent. The 5.0 manager can neither run the script nor receive syslog.

1. On a machine that reaches the indexer, with the indexer's CA certificate
   and its `admin` password in a file (mode 0600):

   ```bash
   python3 install-wazuh5.py --indexer https://<indexer>:9200 --ca-file root-ca.pem --password-file admin.pw
   ```

   It installs a decoder, ten rules, a detector and two monitors in the custom
   space, after a sample alert was recognised in the test space. It stops
   without changing anything if changes of your own still wait in the draft or
   test space, and leaves a root decoder of yours in place. `--remove` takes
   everything out again; to update, remove and install.
2. **Wait three minutes.** The manager asks for new content every two minutes,
   and an alert that arrives earlier is lost.
3. In DLPrevent, create an API key (step 1 of the setup for 4.x).
4. On a Linux host with a Wazuh agent and `python3`, as root, in this folder:

   ```bash
   install -d -m 700 /var/ossec/etc/dlprevent
   install -m 700 dlprevent-alerts.py /var/ossec/etc/dlprevent/
   install -m 600 ca.pem /var/ossec/etc/dlprevent/     # the CA of the DLPrevent server
   install -m 600 /dev/null /var/ossec/etc/dlprevent/key
   nano /var/ossec/etc/dlprevent/key                   # paste the key
   install -m 640 /dev/null /var/log/dlprevent.json    # before Wazuh starts
   ```

5. Add to `/var/ossec/etc/ossec.conf` there and restart the agent. The output
   takes the way through a file because the 5.0 `command` module sends
   everything a command prints as a single event:

   ```xml
   <ossec_config>
     <wodle name="command">
       <disabled>no</disabled>
       <tag>dlprevent</tag>
       <command>/bin/sh -c "/usr/bin/python3 /var/ossec/etc/dlprevent/dlprevent-alerts.py --url https://central:8443 --key-file /var/ossec/etc/dlprevent/key --ca-file /var/ossec/etc/dlprevent/ca.pem --state /var/ossec/etc/dlprevent/state.json >> /var/log/dlprevent.json"</command>
       <interval>1m</interval>
       <run_on_start>yes</run_on_start>
       <ignore_output>yes</ignore_output>
       <timeout>50</timeout>
     </wodle>
     <localfile>
       <log_format>json</log_format>
       <location>/var/log/dlprevent.json</location>
     </localfile>
   </ossec_config>
   ```

   Rotate `/var/log/dlprevent.json`.

With the Enterprise connector, steps 3 to 5 become
[rsyslog and the `localfile` block](#with-the-enterprise-connector) on a host
with an agent.

The alarms are findings in `wazuh-findings-v5-security`, with
`wazuh.integration.name: dlprevent`:

| Level | When |
|---|---|
| high | `deviation`, `hard_limit`, `denied`, `tamper`, a finding of the LLM guard, and in the audit log a removed agent or rule or a changed connector |
| medium | alerts are not being fetched; audit log: a user, second factor, single sign-on or API key was changed |
| low | audit log: a failed sign-in |
| informational | everything else |

Rules in 5.0 look at one event at a time. What the 4.x rules 100510 and
100532 do is done by the two monitors, under **Alerting**: three alarms of one
user within 12 minutes, five failed sign-ins within 7. They need about two
minutes, and notify nobody until you add an action.

| DLPrevent | Field in Wazuh 5.0 |
|---|---|
| verdict or audit action | `event.action` |
| device or NAS | `host.name` |
| user, process, folder | `user.name`, `process.name`, `file.path` |
| destination | `destination.address`, with an IP also `destination.ip` and `.port` |
| bytes sent, reason, link | `source.bytes`, `event.reason`, `event.url` |

## Tests

```bash
python3 test_alerts.py               # the script against a fake server
python3 test_rules.py <container>    # 4.x: the rules in a running wazuh/wazuh-manager:4.14.12
python3 test_wazuh5.py --indexer … --ca-file … --password-file …   # 5.0: after install-wazuh5.py
```

The manager images download a large vulnerability feed; switch
`<vulnerability-detection>` off in a test container. Give the 5.0 indexer its
2 GB heap: with less it answers logtests wrongly. On a brand-new indexer
wait until its first download is through (about five minutes) before
installing; if nothing is recognised afterwards, remove and install again.
