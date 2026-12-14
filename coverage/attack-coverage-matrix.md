\# ATT\&CK Coverage Matrix



Tool: Hayabusa 4.5.2 (bundled rules) on six samples from EVTX-ATTACK-SAMPLES. Times are UTC.



State legend:

\- 1 = a rule carrying the intended ATT\&CK tag fired on the technique

\- 2 = the activity was flagged only by generic or downstream rules, or the intended tag was missing

\- 3 = nothing fired



| Technique | Tactic | Sample (shortened) | State | Rules that fired (level) | Gap or note |

|---|---|---|---|---|---|

| T1569.002 / T1543.003 | Execution / Persistence | LM\_sysmon\_psexec... | 1 | Potential CobaltStrike Service Installations - Registry (high) | Rule name references a different tool than the sample label |

| T1021.002 | Lateral movement | LM\_sysmon\_psexec... | 2 | Same rule carries the tag; SMB-side events matched Pipe Conn and Net Conn (info) | No rule alerts on the inbound SMB connection or service-control pipe |

| T1047 | Execution | LM\_wmiexec\_impacket... | 1 | WmiPrvSE Spawned A Process (medium); two HackTool rules (high) | Tool-named rules overlap |

| T1003.001 | Credential access | sysmon\_3\_10... | 1 | Potential Credential Dumping Activity Via LSASS (medium); via PowerShell (medium) | Severity is medium |

| T1547.001 | Persistence | persistence\_startup... | 1 | Modify User Shell Folders Startup Value (high) | Only 2 detections; sample is small |

| T1548.002 | Privilege escalation | sysmon\_13\_1\_compmgmt... | 2 | Bypass UAC Using Event Viewer (high), tagged T1547.010 | Tag mismatch; confirm against the upstream rule |

| T1197 | Persistence / defense evasion | sysmon\_1\_persist\_bitsjob... | 2 | Three regsvr32 rules (medium, T1218.010) | Job-creation event absent from the sample; mechanism not observable |



\## Own detection

\- Service ImagePath Launches Hidden Or Encoded PowerShell (Sigma, high): matched 1 of 10 events in its source sample. See tickets/TKT-001-service-based-remote-execution.md.



\## Reading this matrix

Seven technique rows out of a large ATT\&CK matrix, all from lab samples. Hayabusa's bundled rules are not Sigma-complete, and counts of detections do not measure detection quality.

