# Detection Engineering Lab

A detection validation lab built on public Windows attack logs. I scanned six recorded attack samples with Hayabusa (Sigma-based rules), checked which MITRE ATT&CK techniques the rules actually covered, wrote my own detections in Sigma and Splunk SPL, and documented every gap and limitation. No malware was executed: all results come from reading pre-recorded Sysmon event logs.

Author: LElaineUC | Status: core work complete; optional extras remain | Last updated: 2026-12-16

## Scope
- Data: six EVTX files from the public EVTX-ATTACK-SAMPLES dataset (GPL-3.0; linked and hashed, not redistributed). They are recorded lab attacks from a single host (IEWIN7), not production traffic.
- Tools: Hayabusa 4.5.2, PowerShell for event inspection and EVTX-to-JSON conversion, Sigma and SPL for my own detections, Splunk Enterprise trial (reverts to Free, which has no alerting, after 2027-02-09).
- Environment: Windows 11 laptop, 8 GB RAM, free tools only, no VMs.

## Results at a glance
Six-sample scan: 30 events, 26 matched at least one rule. 36 unique rules fired (12 high, 14 medium, 7 low, 3 informational, none critical).

| Technique | Sample | Result |
|---|---|---|
| T1569.002 / T1543.003 Service execution | PsExec-style | Covered, but by a rule named for another tool |
| T1021.002 SMB / admin shares | PsExec-style | Weak: SMB-side events matched informational rules only |
| T1047 WMI | WMI execution | Covered (high and medium rules) |
| T1003.001 LSASS credential dumping | Credential dumping | Covered, rated medium only |
| T1547.001 Startup folder persistence | Startup folder | Covered (high); persistence setup shown, execution not shown |
| T1548.002 UAC bypass | UAC bypass | Registry hijack alerted (high), tagged T1547.010; the elevated shell start matched informational only |
| T1197 BITS jobs | BITS job | Mechanism not observable in the sample; only downstream activity flagged |

Details and rule names: coverage/attack-coverage-matrix.md

## Tickets
- [TKT-001: Service-based remote execution (PsExec-style)](tickets/TKT-001-service-based-remote-execution.md)
- [TKT-002: WMI remote command execution (Impacket-style)](tickets/TKT-002-wmi-remote-execution.md)
- [TKT-003: PowerShell outbound connection followed by LSASS access](tickets/TKT-003-credential-dumping-lsass-access.md)
- [TKT-004: Startup shell folder redirected via registry (persistence setup)](tickets/TKT-004-startup-folder-redirect-persistence.md)
- [TKT-005: UAC bypass through a hijacked file-type handler (CompMgmtLauncher)](tickets/TKT-005-uac-bypass-handler-hijack.md)

## Key findings
1. Rule names are not tool attribution. A rule named for Cobalt Strike fired on a sample labeled Metasploit, rules named for CrackMapExec fired on a sample labeled Impacket, and a rule named for Event Viewer fired on a UAC bypass built around a different launcher. The logs cannot say which tool was used; the names are hints about behavior.
2. SMB-side evidence is logged but not alerted. In both lateral-movement samples (PsExec-style and WMI), the inbound connection to port 445 and the related pipe or loopback connections matched only informational rules. In the PsExec-style sample, T1021.002 appeared only as a tag on one service-installation rule.
3. Tags and severities need review. 5 of 18 rules in the PsExec scan carried no ATT&CK tag, the UAC-bypass rule carried a tag for a different technique (T1547.010), and in the credential-dumping sample a PowerShell process that made an outbound connection and then opened LSASS with write and thread-creation rights produced nothing above medium severity.
4. Service start-type changes were not alerted. In the PsExec-style sample, the temporary service had its start type set to manual and then to disabled about two seconds later; neither registry change matched any rule.
5. The elevation step itself was not alerted. In the UAC-bypass sample, the only bypass-specific alert fired on the registry change; the shell started by the auto-elevating binary matched an informational rule only.

## My detections
- Service ImagePath rule: a Sigma rule that fires when a Windows service ImagePath launches hidden or encoded PowerShell, written to be independent of the offensive tool. In Hayabusa it matched 1 of 10 events in its source sample; the same logic as SPL in Splunk matched 1 of 30 events across all six samples. I saved it as a scheduled Splunk alert that fired on the loaded sample data (alert mechanics only; no detection delay is measured). See tickets/TKT-001-service-based-remote-execution.md.
- Correlation search: an SPL search that links an outbound PowerShell connection to a later LSASS access by the same process. It returned one pair in the six samples. See tickets/TKT-003-credential-dumping-lsass-access.md and detections/spl/.
- False-positive rates for both are unknown because no benign Sysmon baseline was available.

## Repository guide
- tickets/ : ticket-style write-ups
- detections/sigma/ : portable Sigma rule
- detections/hayabusa/ : converted copy that Hayabusa can load
- detections/spl/ : the same logic as Splunk searches, plus the correlation search
- scripts/ : PowerShell script that converts the sample EVTX files to JSON lines for Splunk
- coverage/ : ATT&CK coverage matrix
- docs/limitations.md : limitations and open questions
- docs/lessons-learned.md : what the data, the tools and the process taught me
- evidence/screenshots/ : evidence for the tickets
- samples/ : sample list with file hashes

## Roadmap
- [x] Environment, Hayabusa, six-sample scan
- [x] Coverage assessment and first ticket (TKT-001)
- [x] First own detection (Sigma)
- [x] Tickets 2 to 5 (WMI, credential dumping, startup folder, UAC bypass)
- [x] Splunk: data loaded, detection ported to SPL, saved as an alert that fired on the sample data
- [x] Correlation search: PowerShell outbound connection followed by LSASS access by the same process
- [x] Lessons learned (docs/lessons-learned.md)

## Possible extensions
- A ticket on the BITS sample
- A Sigma or SPL rule for an auto-elevating binary starting an unexpected child process (the gap in TKT-005)
- Benign Sysmon data to measure false-positive rates
