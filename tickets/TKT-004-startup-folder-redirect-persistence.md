# TKT-004: Startup shell folder redirected via registry (persistence setup)

- Status: Draft
- Date: 2026-12-16
- Analyst: LElaineUC
- Severity (my assessment): Medium to High: persistence setup is confirmed, but execution at login is not shown

## Summary
A Sysmon registry event from a lab host shows reg.exe changing the per-user "startup" shell-folder value to a custom directory under ProgramData. Files placed in that directory would be launched at login instead of those in the standard Startup folder. The file contains only this one event, and it matched two rules, one high with the intended ATT&CK tag.

## Data
- Sample: persistence_startup_...sysmon_13.evtx (EVTX-ATTACK-SAMPLES, GPL-3.0; not redistributed in this repo; full name and SHA256 in samples/SAMPLES.md)
- Log source: Sysmon only. Older Sysmon schema (User shows n/a)
- Events in the file: 1; 1 matched at least one rule

## ATT&CK
- Primary: T1547.001 (Registry Run Keys / Startup Folder), tagged by one rule

## Timeline (UTC, 2019-05-28)

| Time | EID | RecordID | Observation |
|---|---|---|---|
| 23:09:38.589 | 13 | 6625 | reg.exe (PID 1520) sets the "startup" value under the user's User Shell Folders key to c:\programdata\StartupNewHomeAddress |

## Detections (Hayabusa 4.5.2, verbose profile)
- 2 unique rules on 1 event: 1 high, 1 medium
- Modify User Shell Folders Startup Value (high, T1547.001)
- Reg Key Value Set (Sysmon Alert) (medium, no ATT&CK tag). The event also carries the rule name "Persistence - Startup User Shell Folder Modified" from the lab's Sysmon configuration; as I understand it, this medium rule surfaces events the Sysmon configuration already labeled, so it is not an independent detection

## Analysis
1. The technique is detected with the intended tag at high severity. This is the cleanest coverage among the samples analyzed so far.
2. The two alerts are not independent evidence: one is a rule match on the registry path, the other reflects the sample's Sysmon configuration. In an environment without that configuration, only the first would be expected.
3. The writing process is reg.exe, a legitimate Windows tool, so process-name detection would not help; the registry value is the useful signal.
4. The event proves that persistence was set up, not that anything ran. The log does not show what was placed in the new directory or whether it executed at login.
5. Legitimate software or folder-redirection settings can also change user shell-folder values; this was not tested.

## Gaps and limitations
- One event only: no process-creation event, so the reg.exe command line and its parent are unknown
- Older Sysmon schema: user field is n/a on the event
- Single lab host, no benign baseline; false-positive behavior unknown
- Tags and severities are the rule authors' labels
- Unverified: whether other persistence keys (for example Run keys) are covered the same way; whether the medium rule depends on the sample's Sysmon configuration

## Own detection
None for this ticket. Candidate for the Splunk phase: alert when the Startup shell-folder value is changed to a path outside the user's profile, and compare with how often that value changes in benign data once a baseline is available.

## Evidence
- [25-startup-timeline](../evidence/screenshots/25-startup-timeline.png)
- [26-startup-rules-by-event](../evidence/screenshots/26-startup-rules-by-event.png)
- [27-startup-details](../evidence/screenshots/27-startup-details.png)
