# TKT-001: Service-based remote execution (PsExec-style)

- Status: Draft
- Date: 2026-12-13 (updated 2026-12-16)
- Analyst: LElaineUC
- Severity (my assessment): High

## Summary
Sysmon logs from host IEWIN7 (10.0.2.18) show a new service ("hello") whose ImagePath launches hidden, Base64/Gzip-encoded PowerShell via %COMSPEC%. The service is created about 190 ms after the System process (PID 4) connects to the \ntsvcs pipe. An inbound TCP connection to port 445 from 10.0.2.19 is logged about 1.2 s after the service creation (it may be a separate or later connection), and the host's PowerShell then connects back to 10.0.2.19 on port 4444. The sequence from pipe connection to callback takes about 2.4 seconds.

## Data
- Sample: LM_sysmon_psexec_smb_meterpreter.evtx (EVTX-ATTACK-SAMPLES, GPL-3.0; not redistributed in this repo)
- SHA256: 18FFDDA9C24E593D6B1414B6E05C7F7A5DBFFB8588A387C165431B61AB52D76F
- Log source: Sysmon only. Older Sysmon schema (no User field on registry events)

## ATT&CK
- Primary: T1569.002 (Service Execution), T1543.003 (Windows Service)
- T1021.002 (SMB/Windows Admin Shares): tagged by one rule only. SMB activity is visible in Sysmon events 3 and 18, but no rule alerts on those events
- Payload: T1059.001 (PowerShell), T1027 (Obfuscated files or information)

## Timeline (UTC, 2019-04-30)

| Time | EID | RecordID | Observation |
|---|---|---|---|
| 20:26:51.793 | 18 | 9804 | Pipe \ntsvcs connected by System (PID 4) |
| 20:26:51 (approx.) | 13 | 9805 | Service "hello" Start value set to 3 (manual start) by services.exe. No rule matched |
| 20:26:51.981 | 13 | 9806 | Service "hello" ImagePath set by services.exe |
| 20:26:52.090 | 1 | 9807 | Process created |
| 20:26:52.106 | 1 | 9808 | Process created |
| 20:26:52.356 | 1 | 9809 | Process created |
| 20:26:52.371 | 10 | 9810 | Process access |
| 20:26:53.152 | 3 | 9811 | Inbound TCP to local port 445 from 10.0.2.19:33801, user SYSTEM, process System (PID 4) |
| 20:26:53 (approx.) | 13 | 9812 | Service "hello" Start value set to 4 (disabled) by services.exe. No rule matched |
| 20:26:54.152 | 3 | 9813 | Outbound TCP from powershell.exe (PID 2484, SYSTEM) to 10.0.2.19:4444 |

## Detections (Hayabusa 4.5.2, verbose profile)
- 8 of 10 events matched at least one rule; 18 unique rules (6 high, 5 medium, 4 low, 3 informational). The two unmatched events are the service Start-value changes (9805, 9812)
- Key high rule: Potential CobaltStrike Service Installations - Registry (fired on RecordID 9806)
- Earliest high-severity alert: RecordID 9806
- The SMB-side events (9804, 9811) and the outbound callback (9813) matched informational rules only (Pipe Conn, Net Conn)

## Analysis
1. The key rule fired on behavior: a service ImagePath launching hidden PowerShell through %COMSPEC%. The rule name references Cobalt Strike; the sample is labeled Metasploit; port 4444 is commonly associated with Metasploit listeners, but the log alone cannot identify the tool.
2. The service was created as manual-start and marked disabled about two seconds later. That is consistent with cleanup after launching the payload, but the log does not show intent.

## Gaps and limitations
- T1021.002 coverage comes from one tool-named service rule; nothing alerts on the inbound SMB connection or the service-control pipe
- No rule alerts on the service Start-value changes (9805, 9812)
- 5 of 18 rules carry no ATT&CK tag
- Sysmon-only sample: no Windows Security log (for example 5145)
- Single lab host, private lab IPs, no benign baseline
- Unverified: what the \ntsvcs pipe is, and that PID 4 means the SMB server

## Own detection
- Portable rule: detections/sigma/registry_set_service_imagepath_hidden_encoded_powershell.yml
- Hayabusa-ready copy: detections/hayabusa/registry_set_service_imagepath_hidden_encoded_powershell.yml (adds Channel and EventID, which Hayabusa needs to load a rule)
- SPL version: detections/spl/service_imagepath_hidden_encoded_powershell.md
- Logic: Sysmon EID 13 where a Services ImagePath value contains powershell plus at least one hidden-window, no-profile, non-interactive, encoded-command or FromBase64String marker
- Result in Hayabusa on this sample: 1 of 10 events matched (RecordID 9806, high). The bundled rule set matched 8 of 10 events with 18 unique rules, many informational or overlapping
- Result in Splunk Enterprise (trial) on all six samples (30 events): exactly 1 event matched (RecordId 9806)
- False-positive check: the same logic matched only this sample among the six; no benign Sysmon baseline was available, so the false-positive rate is unknown
- Limits: written from this single event and tested on one sample; evaded by abbreviated or numeric window-style options or a non-PowerShell interpreter
- Splunk alert: saved as a scheduled alert (every 5 minutes, last 7 days, severity High; config [1](../evidence/screenshots/33-splunk-alert-config-01.png), [2](../evidence/screenshots/33-splunk-alert-config-02.png)) and triggered on the loaded sample data on 2026-12-16 ([trigger history](../evidence/screenshots/34-splunk-alert-triggered.png)). This shows alert mechanics only: the events were loaded after the fact, so no detection delay is measured, and alerting stops when the Splunk trial ends on 2027-02-09
- Next: a correlation of the \ntsvcs pipe connection and the ImagePath write

## Evidence
- [02-first-scan-sheets](../evidence/screenshots/02-first-scan-sheets.png)
- [04-unique-rules-and-tags](../evidence/screenshots/04-unique-rules-and-tags.png)
- [05-service-install-details](../evidence/screenshots/05-service-install-details.png) (payload shown in the screenshot only)
- [06-event-timeline](../evidence/screenshots/06-event-timeline.png)
- [09-pipe-and-network](../evidence/screenshots/09-pipe-and-network.png)
- [17b-own-rule-hayabusa-01](../evidence/screenshots/17b-own-rule-hayabusa-01.png) and [-02](../evidence/screenshots/17b-own-rule-hayabusa-02.png)
- [18-fp-check-six-samples](../evidence/screenshots/18-fp-check-six-samples.png)
- [30-splunk-data-loaded](../evidence/screenshots/30-splunk-data-loaded.png)
- [31-splunk-field-check](../evidence/screenshots/31-splunk-field-check.png) (shows the service Start values)
- [32-splunk-rule-search](../evidence/screenshots/32-splunk-rule-search.png)
