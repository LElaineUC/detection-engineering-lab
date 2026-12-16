# Limitations

## Data
- Six recorded lab attack samples from one dataset, from a single host (IEWIN7), 2019. Not production traffic.
- Older Sysmon schema (for example, no User field on registry events).
- Sysmon only; no Windows Security events (for example 5145), so SMB activity is visible only through Sysmon events 3 and 18.
- Detection counts overlap: one event can match several rules, so total detections are not separate attacks.

## False positives
- No benign Sysmon baseline was available (my Windows 11 PC has no Sysmon), so false-positive rates are unknown. My rule was only checked against the other five attack samples.

## Tools
- Hayabusa 4.5.2 live-response build: rules are encoded, so rule logic cannot be inspected locally. Tags come from the rule authors.
- Hayabusa did not load my raw Sigma rule; it needed a converted copy with Channel and EventID lines (see detections/hayabusa/).
- Rules disabled by default (noisy, deprecated, unsupported) were also tested with all-rules flags; no additional tags appeared for T1548.002 or T1197.
- Splunk Enterprise trial is used: alerting works until 2027-02-09, after which the license reverts to Free, which has no alerting. Events were converted from EVTX to JSON lines with a PowerShell script (scripts/convert_evtx_to_jsonl.ps1), not forwarded; field names come from that script, not from a Sysmon add-on.

## Safety and handling
- No malware was executed; samples were only read.
- Windows Defender flagged tool output that quoted attack strings. I excluded only the output folder and truncate payloads in this repo.

## Unverified
- Registry keys written by RecordIDs 9805 and 9812 in the PsExec-style sample.
- Exact role of the named pipe seen in the PsExec-style sample, and that the process with PID 4 was the SMB server.
- Whether upstream rules for UAC bypass and BITS exist but were not triggered.
