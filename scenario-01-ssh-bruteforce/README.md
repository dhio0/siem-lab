# Scenario 1 — SSH Brute Force Detection

**MITRE ATT&CK:** [T1110 – Brute Force](https://attack.mitre.org/techniques/T1110/) · [T1078 – Valid Accounts](https://attack.mitre.org/techniques/T1078/)
**Data source:** Linux `auth.log` (sourcetype `linux_secure`)
**Goal:** Simulate an SSH brute-force attack against a Linux host, then detect and triage it in Splunk the way a SOC analyst would.

---

## 1. Lab setup

| Role | Host | IP |
|------|------|-----|
| Attacker | Kali Linux | `192.168.233.128` |
| Target + SIEM | Ubuntu Server (Splunk Enterprise) | `192.168.233.130` |

The target forwards its own `/var/log/auth.log` into Splunk (`index=main`, sourcetype `linux_secure`). A deliberately weak test account (`testuser`) was created as the target of the attack.

> Isolated NAT-only lab. All activity is against machines I own.

---

## 2. Attack simulation

A wordlist of 200 common passwords (from `rockyou.txt`) was built, the real password appended, then the whole list shuffled so the valid password sits at a random position — closer to a real brute-force run than placing it first.

```bash
head -n 200 /usr/share/wordlists/rockyou.txt > pw.txt
echo "testuser1" >> pw.txt
shuf pw.txt -o pw.txt

hydra -l testuser -P pw.txt ssh://192.168.233.130 -t 1 -W 1
```

Hydra found the password after ~97 attempts:

![Hydra successfully cracks the SSH password](screenshots/01-hydra-success.png)
*`[22][ssh] host: 192.168.233.130 login: testuser password: testuser1` — one valid password found.*

---

## 3. Detection in Splunk

### 3.1 Failed logins per source IP

```spl
index=main sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| rex "for (invalid user )?(?<user>\w+) from"
| stats count by src_ip, user
```

**What it does, line by line:**
- Filters `auth.log` events containing `Failed password`.
- `rex` pulls the source IP out of the raw log text into a `src_ip` field.
- A second `rex` extracts the targeted username (handling the `invalid user` variant).
- `stats count by src_ip, user` aggregates how many failures came from each IP against each account.

![Failed logins aggregated by source IP](screenshots/02-failed-by-ip.png)
*`192.168.233.128` produced 152 failures against `testuser`, versus 2 one-off failures from the normal host IP. That contrast is the core signal.*

### 3.2 Failure rate over time

```spl
index=main sourcetype=linux_secure "Failed password"
| timechart span=1m count
```

Viewed as a column chart, the attack shows a **steady 13–20 failures per minute** for ~12 minutes, then drops abruptly to 0. The constant rate is a strong indicator of automation — a human mistyping a password never produces that pattern. The sudden stop lines up with the moment the password was cracked.

![Failure rate over time showing a sustained spike](screenshots/03-timechart-spike.png)
*Sustained automated failure rate, then an abrupt stop when the password was found.*

### 3.3 Did the attacker get in?

```spl
index=main sourcetype=linux_secure "Accepted password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| rex "for (?<user>\w+) from"
| table _time, user, src_ip
```

![Successful login from the attacker IP](screenshots/04-accepted-password.png)
*A successful login from `192.168.233.128` at 13:10:29 — the same IP that just produced 152 failures. This is the moment the account was compromised.*

---

## 4. Analysis / verdict

Correlating the three queries tells the full story:

1. `192.168.233.128` launched **152 failed SSH logins** against `testuser` in ~12 minutes.
2. The failures arrived at a constant automated rate (13–20/min).
3. A **successful login from the same IP** followed immediately.

**Verdict:** confirmed brute-force compromise of `testuser` from `192.168.233.128`. In a production SOC this is a high-priority alert — the account should be disabled, the source IP blocked, and the host checked for post-exploitation activity.

The decisive signal is not the failures alone, but the **failed-then-succeeded correlation from a single source**.

---

## 5. Detection logic & tuning

A reusable detection for "many failures then a success from one IP":

```spl
index=main sourcetype=linux_secure (Failed OR Accepted) password
| rex "(Failed|Accepted) password for (invalid user )?(?<user>\w+) from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| eval outcome=if(searchmatch("Accepted"),"success","fail")
| stats count(eval(outcome="fail")) as failures count(eval(outcome="success")) as successes by src_ip
| where failures > 10 AND successes > 0
```

**Tuning notes (false-positive control):**
- A threshold of `failures > 10` avoids alerting on a user who simply mistyped a password a few times.
- Requiring `successes > 0` separates a *successful* compromise from a *failed* brute force, which changes the response priority.
- Service accounts or monitoring tools can generate bursts of auth events; in a real environment those source IPs would be allow-listed or handled with a higher threshold.
- Watching over a short time window (e.g. a 5-minute `bucket`) reduces noise from unrelated failures spread across a day.

---

## 6. Key takeaways

- A single source producing a high volume of failures followed by a success is a reliable brute-force signal.
- Raw log volume isn't the detection — the *correlation* is.
- Field extraction with `rex` turns unstructured `auth.log` text into pivotable fields (`src_ip`, `user`), which is what makes the aggregation possible.
