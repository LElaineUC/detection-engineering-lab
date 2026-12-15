# TKT-002: WMI remote command execution (Impacket-style)

Status: Draft | Date: 2026-12-16 | Analyst: LElaineUC

Severity (my assessment): High

## Summary
Sysmon logs from host IEWIN7 (10.0.2.18) show an inbound SMB connection from 10.0.2.19, followed by three short commands launched by the WMI provider host (wmiprvse.exe), each started through cmd.exe with its output redirected to a file on the local ADMIN$ share, and then a whoami /all. The whole sequence lasts about 1.5 seconds. Ten unique rules fired on 7 events, but the SMB-side network events matched informational rules only.

## Data
- Sample: LM_wmiexec_impacket_sysmon_whoami.evtx (EVTX-ATTACK-SAMPLES, GPL-3.0; not redistributed in this repo)
- SHA256: see samples/SAMPLES.md
- Log source: Sysmon only. Host: IEWIN7. Older Sysmon schema

## ATT&CK
- Primary: T1047 (Windows Management Instrumentation)
- Tagged by one rule: T1021.003 (Distributed Component Object Model)
- Observed commands: T1033 (System Owner/User Discovery) via whoami /all; T1059.003 (Windows Command Shell) tagged by one rule
- Tagged T1048 by the admin-share rule; see Analysis

## Timeline (UTC, 2019-04-30)

| Time | EID | RecordID | Observation |
|---|---|---|---|
| 20:32:50.902 | 3 | 9825 | Inbound TCP to local port 445 from 10.0.2.19:45616, process System (PID 4), user SYSTEM |
| 20:32:51.168 | 1 | 9826 | cmd.exe /Q /c cd \ with output redirected to a file on \\127.0.0.1\ADMIN$, parent wmiprvse.exe -secured -Embedding |
| 20:32:51.246 | 1 | 9827 | Same pattern, command cd |
| 20:32:51.324 | 1 | 9828 | Same pattern, command whoami /all |
| 20:32:51.371 | 1 | 9829 | whoami /all, child of the 9828 cmd.exe, user IEWIN7\IEUser |
| 20:32:52.402 | 3 | 9830 | Loopback TCP from 127.0.0.1:49162 to 127.0.0.1:445, process System |
| 20:32:52.402 | 3 | 9831 | The receiving side of the same loopback connection |

The redirect file name embeds the number 1556656369, which converts to 2019-04-30 20:32:49 UTC, about 1.2 s before the first event.

## Detections (Hayabusa 4.5.2, verbose profile)
- 7 events matched at least one rule; 10 unique rules; 25 rule-event matches (9 high, 5 medium, 4 low, 7 informational)
- High: HackTool - Potential Impacket Lateral Movement Activity; HackTool - CrackMapExec Execution Patterns; Suspicious Redirection to Local Admin Share (each fired on 9826, 9827 and 9828)
- Medium: WmiPrvSE Spawned A Process (9826-9828); Whoami.EXE Execution With Output Option (9828); Enumerate All Information With Whoami.EXE (9829)
- Low: CMD Shell Output Redirect (9826-9828); Local Accounts Discovery (9829)
- Informational: Proc Exec (9826-9829); Net Conn (9825, 9830, 9831)
- Event 9826 alone matched six rules

## Analysis
1. The command execution is well covered, and by behavior rules as well as tool-named ones: WmiPrvSE Spawned A Process (T1047) fires on each of the three redirected commands.
2. One action produces many alerts. The three high rules overlap on the same events, so an analyst would see multiple alerts for a single behavior and should group them by event or process.
3. The inbound SMB connection (9825) and the loopback connections (9830, 9831) matched only the informational Net Conn rule. The same pattern appears in TKT-001: the SMB-side evidence is logged but not alerted.
4. The admin-share rule is tagged T1048 (exfiltration over an alternative protocol). The redirect writes command output to a local share, which looks like the tool collecting its own results, not data leaving the host. In my assessment the tag is a loose fit for what the log shows; this is not confirmed against the upstream rule.
5. Two tool-named rules (Impacket and CrackMapExec) fired on the same events. The sample name points to Impacket, but the log alone cannot identify the tool.
6. The source port of the inbound connection (45616) is below the Windows default dynamic range (49152 and up), as in TKT-001 (33801). That is consistent with a non-Windows connecting host, but it is not conclusive.

## Gaps and limitations
- Network-side events only matched informational rules
- Sysmon-only sample: no Windows Security log
- Single lab host, private lab IPs, no benign baseline; false-positive behavior unknown
- Rule tags are the rule authors' labels and are not evidence that a technique occurred
- Unverified: that the ADMIN$ output-file pattern and the odd file name are specific to Impacket's wmiexec

## Own detection
None for this ticket. The existing rules already cover the behavior, with three high rules overlapping. Candidate for the Splunk phase: a correlation of an inbound connection to port 445 followed within seconds by a process launched from wmiprvse.exe, which targets the network-side gap.

## Evidence
- [19-wmi-timeline](../evidence/screenshots/19-wmi-timeline.png)
- [20-wmi-details-01](../evidence/screenshots/20-wmi-details-01.png) and [-02](../evidence/screenshots/20-wmi-details-02.png)
- [21-wmi-rules-by-event](../evidence/screenshots/21-wmi-rules-by-event.png)
