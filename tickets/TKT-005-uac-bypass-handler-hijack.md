# TKT-005: UAC bypass through a hijacked file-type handler (CompMgmtLauncher)

- Status: Draft
- Date: 2026-12-16
- Analyst: LElaineUC
- Severity (my assessment): High: a Medium-integrity process redirected a registry handler so that an auto-elevating Windows binary launched a High-integrity cmd.exe, and the new shell then checked its privileges

## Summary
Sysmon logs from host IEWIN7 show a Python script, run by user IEWIN7\IEUser at Medium integrity, selecting a UAC-bypass method with cmd.exe as the payload. About 0.2 s later the same process sets the default value of the current user's mscfile "open command" handler to cmd.exe. About 10 s after that, CompMgmtLauncher.exe starts a cmd.exe running at High integrity, and about 31 s later that shell runs whoami /priv. The file holds 4 events and all 4 matched at least one rule, but the only bypass-specific alert came from the registry change; the elevated shell matched an informational rule only.

## Data
- Sample: sysmon_13_1_compmgmt...evtx (EVTX-ATTACK-SAMPLES, GPL-3.0; not redistributed in this repo; full name and SHA256 in samples/SAMPLES.md)
- Log source: Sysmon only. Older Sysmon schema (User shows n/a on the registry event)
- Integrity levels were read from the raw event XML with PowerShell (screenshot 40), because Hayabusa's verbose view does not show them
- Events in the file: 4; 4 matched at least one rule

## ATT&CK
- Primary: T1548.002 (Bypass User Account Control). No rule in this scan carried this tag
- Supporting (my mapping): T1112 (Modify Registry)
- Discovery after elevation: T1033, tagged by two rules; T1087.001, tagged by one rule
- Tag on the registry rule: T1547.010 (see Analysis)

## Timeline (UTC, 2019-05-10)

| Time | EID | RecordID | Observation |
|---|---|---|---|
| 13:32:48.200 | 1 | 15675 | python.exe (PID 2796, user IEWIN7\IEUser, parent cmd.exe PID 332) runs a script named winpwnage.py with options selecting a UAC technique and c:\Windows\System32\cmd.exe as the payload. Integrity: Medium; logon ID 0x14241 |
| 13:32:48.412 | 13 | 15676 | The same process (PID 2796) sets the (Default) value of the mscfile shell open command key in the user's classes hive (HKU, user SID, _CLASSES) to c:\Windows\System32\cmd.exe |
| 13:32:58.549 | 1 | 15677 | cmd.exe (PID 2076) starts with parent CompMgmtLauncher.exe (PID 2536). Integrity: High; logon ID 0x141f8, different from the Python process's 0x14241 |
| 13:33:29.424 | 1 | 15678 | whoami /priv (PID 2524) runs under that cmd.exe. Integrity: High; same logon ID 0x141f8 |

## Detections (Hayabusa 4.5.2, verbose profile)
- 6 rule hits from 4 unique rules: 2 high, 1 low, 3 informational
- 15675: Proc Exec (info)
- 15676: Bypass UAC Using Event Viewer (high, tagged T1547.010)
- 15677: Proc Exec (info)
- 15678: Proc Exec (info); Security Privileges Enumeration Via Whoami.EXE (high, T1033); Local Accounts Discovery (low, T1033 and T1087.001)

## Analysis
1. The sequence matches a handler hijack: a user-level process writes a payload path into a per-user registry handler, then starts a Windows binary that reads it. Elastic's documentation for its Event Viewer UAC-bypass rule describes the same per-user mscfile key. The event XML shows the Python process at Medium integrity and the shell started by CompMgmtLauncher.exe (15677) and the whoami.exe it ran (15678) at High integrity with a different logon ID, so the jump from Medium to High is observed in the log. The log does not show whether a UAC prompt appeared.
2. The only alert on the bypass is the registry rule. Its name refers to Event Viewer, but this sample uses CompMgmtLauncher.exe, so the rule appears to match the shared registry key and not the launcher. I did not read the Hayabusa rule's logic, so this is unconfirmed.
3. That rule is tagged T1547.010, which is ATT&CK's ID for Port Monitors, not UAC bypass (T1548.002). Whether the tag is intended is unconfirmed. No rule in this scan carried T1548.002.
4. The step that actually elevates, a High-integrity shell started by an auto-elevating binary (15677), and the script start (15675) matched informational rules only. A rule on an auto-elevating binary starting an unexpected child process would cover it; Elastic's Event Viewer rule is built on that parent-child idea.
5. The roughly 10 s and 31 s gaps between steps are consistent with manual steps. This is an inference.
6. The script name suggests a public privilege-escalation toolkit, but the log does not prove which tool was used.

## Gaps and limitations
- Only 4 events; no network or file events
- Token details other than integrity level and logon ID were not checked
- Older Sysmon schema: User is n/a on the registry event
- Single lab host, no benign baseline; false-positive behavior unknown
- Tags and severities are the rule authors' labels
- Unverified: the Hayabusa rule's matching logic and tag choice; that the script name maps to a specific public toolkit; whether a UAC prompt was shown

## Own detection
None yet. Candidates: a Sysmon process-creation rule for CompMgmtLauncher.exe or eventvwr.exe starting a child other than mmc.exe (a High-integrity child of an auto-elevating binary), and a registry rule for writes to the per-user mscfile handler by non-system processes.

## References
- Elastic, "Bypass UAC via Event Viewer" prebuilt rule documentation: https://www.elastic.co/guide/en/security/current/bypass-uac-via-event-viewer.html

## Evidence
- [37-uac-timeline](../evidence/screenshots/37-uac-timeline.png)
- [38-uac-rules-by-event](../evidence/screenshots/38-uac-rules-by-event.png)
- [39-uac-details-01](../evidence/screenshots/39-uac-details-01.png) and [-02](../evidence/screenshots/39-uac-details-02.png)
- [40-uac-integrity-levels](../evidence/screenshots/40-uac-integrity-levels.png)
