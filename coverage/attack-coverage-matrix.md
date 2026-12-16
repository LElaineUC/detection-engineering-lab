# ATT&CK Coverage Matrix

Tool: Hayabusa 4.5.2 (bundled rules) on six samples from EVTX-ATTACK-SAMPLES. Times are UTC.

State legend:
- 1 = a rule carrying the intended ATT&CK tag fired on the technique
- 2 = the activity was flagged only by generic or downstream rules, or the intended tag was missing
- 3 = nothing fired

| Technique | Tactic | Sample (shortened) | State | Rules that fired (level) | Gap or note |
|---|---|---|---|---|---|
| T1569.002 / T1543.003 | Execution / Persistence | LM_sysmon_psexec... | 1 | Potential CobaltStrike Service Installations - Registry (high) | Rule name references a different tool than the sample label |
| T1021.002 | Lateral movement | LM_sysmon_psexec... | 2 | Same rule carries the tag; SMB-side events matched Pipe Conn and Net Conn (info) | No rule alerts on the inbound SMB connection or service-control pipe |
| T1047 | Execution | LM_wmiexec_impacket... | 1 | WmiPrvSE Spawned A Process (medium); two HackTool rules (high) | Tool-named rules overlap |
| T1003.001 | Credential access | sysmon_3_10... | 1 | Potential Credential Dumping Activity Via LSASS (medium); via PowerShell (medium) | Severity is medium |
| T1547.001 | Persistence | persistence_startup... | 1 | Modify User Shell Folders Startup Value (high) | One event only; persistence setup shown, execution not shown |
| T1548.002 | Privilege escalation | sysmon_13_1_compmgmt... | 2 | Bypass UAC Using Event Viewer (high) on the registry change, tagged T1547.010; the shell started by CompMgmtLauncher.exe matched Proc Exec (info) only | Tag mismatch; elevation step not alerted; see TKT-005 |
| T1197 | Persistence / defense evasion | sysmon_1_persist_bitsjob... | 2 | Three regsvr32 rules (medium, T1218.010) | Job-creation event absent from the sample; mechanism not observable |

## Own detection
- Service ImagePath Launches Hidden Or Encoded PowerShell (Sigma, high): matched 1 of 10 events in its source sample. See tickets/TKT-001-service-based-remote-execution.md.

## Reading this matrix
Seven technique rows out of a large ATT&CK matrix, all from lab samples. Hayabusa's bundled rules are not Sigma-complete, and counts of detections do not measure detection quality.
