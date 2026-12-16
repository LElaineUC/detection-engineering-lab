# Lessons Learned


## What the data showed

1. Rule names are labels, not attribution. A rule named for Cobalt Strike fired on a sample labeled Metasploit, and rules named for CrackMapExec fired on a sample labeled Impacket. The logs cannot say which tool was used.
2. Detection counts overstate coverage. The six-sample scan produced 83 rule hits from 36 unique rules, and one event matched up to six rules. I measured coverage per technique instead, using three states: the intended tag fired, only generic or downstream rules fired, or nothing fired.
3. Tags are the rule authors' claims. 5 of 18 rules in the PsExec-style scan carried no ATT&CK tag, and the UAC-bypass rule carried a different technique tag, so a tag-based coverage count would be wrong in both directions.
4. Network-side lateral-movement evidence was logged but never alerted above informational (PsExec-style and WMI samples). Linking events, such as a pipe connection plus service creation, or an outbound connection plus an LSASS access by the same process, is where extra signal came from.
5. Severity is a separate question from coverage. PowerShell accessing LSASS was detected with the right tag, but only at medium.


## Tooling lessons

- Hayabusa 4.x renamed its timeline command to dfir-timeline, and it did not load a raw Sigma rule until I made a converted copy with Channel and EventID lines.
- Splunk could not give me Sysmon fields from these older logs without add-ons, so I converted the events to JSON lines with a PowerShell script. Because the logs date from 2019, I loaded them with the current time and set the event time at search time.
- The Splunk trial allows alerting until 2027-02-09; the Free license does not. The alert I built demonstrates alert mechanics only, because the data was loaded after the fact.
- Antivirus flagged tool output that quoted attack strings, and blocked one command containing a tool name. I scoped an exclusion to the output folder only, and in this repo I describe payloads in words instead of quoting them.
- A duplicate-file mistake: copying samples into a second folder and then searching recursively found two paths, which broke one command and doubled some rows. I now check that a variable holds exactly one path before using it.
- Hayabusa's verbose output did not show process integrity level, which turned out to matter for confirming a UAC bypass. Reading it from the raw event XML with PowerShell turned an inference into an observation.



## Process lessons

- Verify claims against timestamps. In TKT-001 I first described an inbound SMB connection as preceding the service creation; the logs showed it arrived about 1.2 seconds later, and I corrected the ticket.
- Keep observed facts separate from inferences in each ticket, and keep an "unverified" list.
- Screenshots can leak personal details such as prompt paths, browser bars and machine names. I checked each one before committing.


## What I would do next

- Obtain benign Sysmon data to measure false-positive rates (I had none, and no VM to generate it).
- Test each rule against evasion variants and more samples.
- Tune severities, and check the unverified items in docs/limitations.md against the upstream rules.
- Replace the EVTX conversion step with a forwarder-based pipeline.
