# Scenario 3 — HFS RCE to Persistence: Detection & Investigation

**MITRE ATT&CK:** [T1190 – Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) · [T1059 – Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/) · [T1105 – Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) · [T1547.001 – Registry Run Keys](https://attack.mitre.org/techniques/T1547/001/)
**Data source:** Sysmon (Event ID 1, 13) via Splunk Universal Forwarder
**Goal:** Exploit a known CVE in a vulnerable file server, establish persistence, then reconstruct and detect the full intrusion chain in Splunk. Focus is on detection engineering, not the exploit itself.

![Attack timeline reconstructed in Splunk](screenshots/03-01-timeline-hero.png)
*Full intrusion chain reconstructed chronologically in Splunk — initial RCE through persistence and autorun.*

---

## 1. Summary and scope

An attacker host (Kali) exploits **Rejetto HTTP File Server (HFS) 2.3m** running on a Windows 11 endpoint via **CVE-2024-23692**, an unauthenticated server-side template injection that yields remote command execution. Commands run with the privileges of the account hosting `HFS.exe` — no privilege escalation is assumed. The attacker proves execution, runs a benign payload (Notepad), and installs a user-level (HKCU) Run key for persistence. The intrusion is then fully reconstructed in Splunk and used to build layered detections.

**Scope:** three isolated lab VMs on NAT network `192.168.233.0/24` — Kali attacker (`.128`), Windows 11 endpoint `DESKTOP-EIH0DSP` (`.131`), Ubuntu/Splunk (`.130`). All activity is against machines I own. The vulnerable application was run as a non-administrative user, and a snapshot was taken before installing it. Payloads were benign; no credentials or active payloads are included in this repo.

**Accurate claim:** the vulnerability is in the **HFS 2.x application**, not Windows 11. Per the official Rapid7 module, CVE-2024-23692 is unauthenticated SSTI tested against HFS 2.3m, and resulting commands run as the account running `HFS.exe`.

---

## 2. Lab delta (vs. the original plan)

The original persistence scenario created a local account and added it to Administrators (Event ID 4720/4732). That was dropped from the core flow: HFS RCE does not grant rights for those actions without further escalation, which was out of scope. Instead, every action here is triggered **remotely through the HFS vulnerability** and runs in the context of the exploited account (`dhio`), and the Run key is created and then **validated by re-logon**, not merely written.

---

## 3. Vulnerability and validation

HFS 2.3m (Build 300) was run on the Windows endpoint as user `dhio`, listening on port 80.

![HFS 2.3m running on the Windows endpoint](screenshots/03-02-hfs-version-and-listener.png)
*HFS 2.3m Build 300 on `DESKTOP-EIH0DSP`, listening on port 80.*

The Metasploit module `exploit/windows/http/rejetto_hfs_rce_cve_2024_23692` confirmed the target:

```
[+] 192.168.233.131:80 - The target is vulnerable. Rejetto HFS version 2.3m
```

![Metasploit check confirms the target is vulnerable](screenshots/03-03-exploit-check-vulnerable.png)
*Vulnerability confirmed against the lab target before any exploitation.*

---

## 4. Attack sequence

**Initial RCE.** The default meterpreter payload (delivered via an FTP fetch stager) completed command injection but **no session was created** — the downloaded stager was blocked by Windows Defender. This is itself a finding: the injection executed, but the second-stage binary did not run. The injection is visible in Sysmon as `HFS.exe` spawning a fetch command (T1105 — the attacker fetching a tool from the Kali host over FTP):

![HFS.exe spawning a child cmd.exe that fetches a payload](screenshots/03-06-hfs-child-process.png)
*`HFS.exe → cmd.exe` running an FTP fetch of a payload from the attacker (192.168.233.128). Account context: `DESKTOP-EIH0DSP\dhio`.*

**Reliable execution.** Switching the payload to `cmd/windows/generic` allowed single benign commands to run through the same injection, without downloading a binary (so Defender was not a factor). This produced clean telemetry.

- **Proof of execution / account context (T1059):** `cmd.exe /c whoami`, parent `HFS.exe`, user `DESKTOP-EIH0DSP\dhio`. The Sysmon `User` field is the account-context proof — the exploit runs as `dhio`, a normal user, confirming no privilege escalation.

![whoami executed through the exploit](screenshots/03-04-whoami-execution-proof.png)
*`cmd.exe /c whoami` executed as a child of `HFS.exe`, proving command execution and account context.*

- **Benign payload:** `cmd.exe /c notepad` → `notepad.exe`, tracing back to `HFS.exe`.

![Notepad launched remotely through the exploit chain](screenshots/03-05-remote-notepad-chain.png)
*Benign payload: `HFS.exe → cmd.exe → notepad.exe`, triggered remotely from Kali.*

- **Persistence (T1547.001):** a Run key was written in the exploited account's hive:
  ```
  reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LabPersistence /t REG_SZ /d notepad.exe /f
  ```
  Note: passing the key path through the Metasploit `CMD` option required escaping backslashes (`\\`); the first attempt had its backslashes stripped and silently failed, so the write was verified in telemetry before proceeding.

![Run key written, captured as Sysmon Event ID 13](screenshots/03-07-run-key-registry.png)
*Sysmon Event ID 13: `reg.exe` sets `...\CurrentVersion\Run\LabPersistence = notepad.exe`, user `dhio`.*

**Persistence validation.** The `dhio` account was logged off and back on. On logon, `notepad.exe` launched with parent **`explorer.exe`** — proving the Run key actually executed, not just that the registry value existed.

![Autorun fires on re-logon](screenshots/03-08-autorun-after-logon.png)
*After re-logon, `notepad.exe` launches with parent `explorer.exe` — the Run key actually executed.*

---

## 5. Detection and investigation

### 5.1 Timeline (reconstruction)

```spl
index=* source="*Sysmon*" ((EventCode=1 ParentImage="*hfs.exe*") OR (EventCode=13 TargetObject="*LabPersistence*") OR (EventCode=1 Image="*notepad.exe*" ParentImage="*explorer.exe*"))
| eval detail=coalesce(CommandLine, Details)
| table _time, EventCode, Image, ParentImage, detail, User
| sort _time
```

| Time | Stage | Evidence |
|------|-------|----------|
| 22:46 | Initial RCE (fetch) | `HFS.exe → cmd.exe` FTP fetch of stager |
| 22:50 | Execution proof | `HFS.exe → cmd.exe /c whoami` (user `dhio`) |
| 22:51 | Benign payload | `HFS.exe → cmd.exe /c notepad → notepad.exe` |
| 22:56 | Persistence | `HFS.exe → cmd.exe /c reg add …\Run\LabPersistence` |
| 22:56 | Registry write | `reg.exe` sets `Run\LabPersistence = notepad.exe` (Sysmon 13) |
| 22:58 | Autorun | `explorer.exe → notepad.exe` on re-logon |

`coalesce(CommandLine, Details)` merges the process command line (Event ID 1) and the registry value (Event ID 13) into one readable column. See the hero image at the top of this document.

### 5.2 Detection rule — Layer 1 (primary signal)

A file server spawning a command interpreter is highly abnormal:

```spl
index=* source="*Sysmon*" EventCode=1 ParentImage="*hfs.exe*"
  (Image="*cmd.exe*" OR Image="*powershell*" OR Image="*pwsh*" OR Image="*wscript*" OR Image="*cscript*" OR Image="*mshta*")
| table _time, host, User, ParentImage, Image, CommandLine
| sort _time
```

![Layer 1 detection catches every injected command](screenshots/03-09-detection-layer1.png)
*Layer 1 caught all five injected commands. High fidelity on its own.*

### 5.3 Detection rule — Layer 2 (correlation: RCE + persistence)

Correlate an HFS-spawned shell with a Run key write on the same host/user, excluding known-benign writers:

```spl
index=* source="*Sysmon*" ((EventCode=1 ParentImage="*hfs.exe*") OR (EventCode=13 TargetObject="*CurrentVersion\\Run*" NOT Image="*msedge.exe*" NOT Image="*sihost.exe*"))
| eval signal=case(EventCode==1,"hfs_spawned_shell", EventCode==13,"runkey_write")
| stats count(eval(signal="hfs_spawned_shell")) as hfs_shells count(eval(signal="runkey_write")) as runkey_writes values(Image) as images values(TargetObject) as runkeys by host, User
| where hfs_shells > 0 AND runkey_writes > 0
```

![Tuned correlation isolates the real compromise](screenshots/03-10-detection-correlation-tuned.png)
*After excluding benign Run key writers, the correlation returns one row: `hfs_shells=5`, `runkey_writes=1` (only `LabPersistence`).*

---

## 6. False positives and tuning

- **Layer 1** is high fidelity: `HFS.exe` should never spawn `cmd.exe`/`powershell.exe`. A legitimate exception would be an HFS plugin or script feature; tune by the known HFS install path and its expected child processes, and baseline normal behavior.
- **Layer 2, before tuning,** counted *every* Run key write on the host — including Microsoft Edge's `AutoLaunch` and `sihost.exe`'s `RunNotification`. That inflated `runkey_writes` to 5 and would cause false positives. Excluding `msedge.exe` and `sihost.exe` dropped it to the single malicious write.
- **Stronger correlation** would link the Run key write to the HFS process lineage via `ProcessGuid`/`ParentProcessGuid` rather than matching only on host/user within a window — a `reg.exe` write whose parent chain traces to `HFS.exe` is far more precise than "a Run key was written somewhere on this host."
- Baseline legitimate admin and installer activity, which also writes Run keys and spawns shells.

---

## 7. Limitations

- The meterpreter session never established (Defender blocked the staged binary), so full post-exploitation was not demonstrated; execution was proven via single commands instead. This is documented honestly rather than claimed as a full shell.
- Windows Defender real-time protection was disabled on the lab VM to obtain a complete telemetry chain. With Defender enabled, parts of this chain would be blocked and the detections would see less.
- HFS HTTP access logs were not ingested into Splunk, so the initial HTTP request is not correlated in-SIEM; detection starts at the process layer (`HFS.exe` child processes).
- Sysmon Event ID 3 (network) was available but not required for the final detections, which rely on process and registry events.

---

## 8. Lessons learned

- In a detection lab, the proof of a successful attack lives on the **defender side** (Splunk telemetry), not the attacker console — "no session created" did not mean the attack failed.
- The strongest signal was behavioral and simple: an application that should never spawn a shell, doing exactly that. Correlating it with persistence raised confidence.
- Tuning is part of the detection, not an afterthought — the first correlation query was technically correct but noisy, and excluding known-benign Run key writers was what made it usable.
