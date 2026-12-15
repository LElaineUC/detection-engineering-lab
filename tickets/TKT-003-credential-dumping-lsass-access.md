# TKT-003: PowerShell outbound connection followed by LSASS access

- Status: Draft
- Date: 2026-12-16
- Analyst: LElaineUC
- Severity (my assessment): High, based on PowerShell opening LSASS with read, write and thread-creation rights shortly after an outbound connection

## Summary
Sysmon logs from host IEWIN7 (10.0.2.15) show a PowerShell process (PID 1508) that makes an outbound HTTPS connection to a public address and, 84 seconds later, opens the LSASS process with a broad access mask. Both events carry the same process GUID. The detections fired at medium severity or below.

## Data
- Sample: sysmon_3_10_...evtx (EVTX-ATTACK-SAMPLES, GPL-3.0; not redistributed in this repo; full name and SHA256 in samples/SAMPLES.md)
- Log source: Sysmon only. Older Sysmon schema (SrcUser and TgtUser show n/a)
- Events in the file: 2; 2 matched at least one rule

## ATT&CK
- Primary: T1003.001 (LSASS Memory), tagged by two rules; one also carries S0002 (Mimikatz)
- Execution: T1059.001 (PowerShell), tagged by one rule

## Timeline (UTC, 2019-05-02)

| Time | EID | RecordID | Observation |
|---|---|---|---|
| 14:48:53.950 | 3 | 10272 | powershell.exe (PID 1508, user IEWIN7\IEUser) connects out over TCP from 10.0.2.15:49178 to 151.101.36.133:443. No destination hostname logged |
| 14:50:17.955 | 10 | 10273 | The same process (PID 1508, same process GUID) accesses lsass.exe (PID 484) with access mask 0x143a |

The access mask combines read memory, write memory, memory operation, create thread and the two query rights.

## Detections (Hayabusa 4.5.2, verbose profile)
- 5 unique rules on 2 events: 0 high, 2 medium, 2 low, 1 informational
- 10272: Net Conn (info); Network Connection Initiated By PowerShell Process (low, T1059.001)
- 10273: Potential Credential Dumping Activity Via LSASS (medium, T1003.001 and S0002); Potential Credential Dumping Attempt Via PowerShell (medium, T1003.001); Proc Access (low)

## Analysis
1. The technique is detected with the intended tag by two independent rules, so coverage is not the problem.
2. Severity is. Nothing fired above medium, although the same process made an outbound connection and then accessed LSASS with write and thread-creation rights. In my assessment that combination warrants high severity; this depends on the environment.
3. The two events share a process GUID, which supports linking them. A correlation on that field, an outbound connection followed by LSASS access by the same process within a few minutes, would raise confidence beyond either event alone.
4. A PowerShell network-connection rule fired on this public destination but not on the PsExec sample's private-address callback in TKT-001. That is consistent with a rule that excludes private ranges, but it is unconfirmed until the rule's filter is checked.
5. The destination address appears to belong to a content-delivery network, and the sample name says it was hosted on GitHub. Both points are consistent but unverified: the log has no hostname.
6. This host (10.0.2.15) differs from the TKT-001 and TKT-002 host (10.0.2.18), so this is a separate run and not part of the same attack.

## Gaps and limitations
- Only two events in the scan output; no process-creation event, so the command line and what was downloaded are unknown
- Older Sysmon schema: user fields are n/a on the access event
- Single lab host, no benign baseline; false-positive behavior unknown
- Tags and severities are the rule authors' labels
- Unverified: ownership of the destination address; whether the access mask is commonly flagged in public references; whether the network rule excludes private ranges

## Own detection
None yet. Candidate for the Splunk phase: correlate an outbound connection by a PowerShell process with an LSASS access by the same process GUID within about two minutes, and alert at high severity.

## Evidence
- [22-cred-timeline](../evidence/screenshots/22-cred-timeline.png)
- [23-cred-rules-by-event](../evidence/screenshots/23-cred-rules-by-event.png)
- [24-cred-details](../evidence/screenshots/24-cred-details.png)
