# SPL: Service ImagePath Launches Hidden Or Encoded PowerShell

Same logic as the Sigma rule in detections/sigma. Tested in Splunk Enterprise (trial) on the six sample files converted with scripts/convert_evtx_to_jsonl.ps1 (30 events).

Search (time range: All time):

    index=lab_sysmon EventID=13 TargetObject="*\\Services\\*\\ImagePath" Details="*powershell*" (Details="* -w hidden*" OR Details="*-windowstyle hidden*" OR Details="* -nop*" OR Details="* -noni*" OR Details="* -enc*" OR Details="*FromBase64String*")
    | eval _time=ts
    | table _time sample RecordId TargetObject Image

Result: 1 of 30 events matched (RecordId 9806, PsExec-style sample).

Notes:
- The events were converted from EVTX to JSON lines with a PowerShell script, not forwarded by a Splunk forwarder. Field names (TargetObject, Details, Image) come from that script, not from a Sysmon add-on.
- eval _time=ts gives each event its original 2019 time. The upload used current time because Splunk may reject timestamps that old.
- False-positive rate is unknown: no benign Sysmon data was available.
