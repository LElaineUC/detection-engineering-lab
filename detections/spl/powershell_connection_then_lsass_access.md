# SPL: PowerShell outbound connection followed by LSASS access (same process)

Correlation search for TKT-003. Tested in Splunk Enterprise (trial) on the six sample files converted with scripts/convert_evtx_to_jsonl.ps1 (30 events). Time range: All time.

    index=lab_sysmon ((EventID=3 Initiated=true Image="*\\powershell.exe") OR (EventID=10 SourceImage="*\\powershell.exe" TargetImage="*\\lsass.exe"))
    | eval _time=ts
    | eval proc_guid=coalesce(ProcessGuid, SourceProcessGUID)
    | stats min(eval(if(tonumber(EventID)=3,_time,null()))) as connect_time max(eval(if(tonumber(EventID)=10,_time,null()))) as lsass_time values(DestinationIp) as dest_ip values(DestinationPort) as dest_port values(GrantedAccess) as access_mask values(RecordId) as record_ids by proc_guid
    | where isnotnull(connect_time) AND isnotnull(lsass_time) AND lsass_time>connect_time AND (lsass_time-connect_time)<=300
    | eval seconds_between=round(lsass_time-connect_time,1)
    | eval connect_time=strftime(connect_time,"%F %T"), lsass_time=strftime(lsass_time,"%F %T")

How it works: it collects outbound connections by powershell.exe (Sysmon event 3) and accesses to lsass.exe by powershell.exe (event 10), joins them on the process GUID (stored under different field names in the two events), and keeps pairs where the LSASS access follows the connection within 300 seconds.

Result: 1 row (RecordIds 10272 and 10273, destination 151.101.36.133:443, access mask 0x143a, 84.0 seconds between events). The search considered 3 candidate events; the outbound PowerShell connection in the PsExec-style sample (RecordId 9813) did not match because no LSASS access shares its process GUID. Splunk displays times in the local timezone (+08:00); the ticket uses UTC.

Limits:
- Written with knowledge of this one sample.
- Only PowerShell is considered as the source process; other ways of reading LSASS memory are not covered.
- The 300-second window is arbitrary.
- False-positive rate is unknown: no benign data was available.
- Not saved as an alert. Suggested severity if it were: high.
- Events were converted from EVTX to JSON lines with a PowerShell script; field names come from that script, not from a Sysmon add-on.
