# Converts the six sample EVTX files into JSON lines that Splunk can index.
# Reads event logs only; nothing is executed.
param(
    [string]$InDir   = "C:\Lab\samples\selected",
    [string]$OutFile = "C:\Lab\output\sysmon_samples.jsonl"
)

$ErrorActionPreference = "Stop"
if (Test-Path $OutFile) { Remove-Item $OutFile }
$epoch = [datetime]::SpecifyKind([datetime]"1970-01-01", [DateTimeKind]::Utc)
$utf8  = New-Object System.Text.UTF8Encoding($false)
$count = 0

foreach ($file in Get-ChildItem $InDir -Filter *.evtx) {
    foreach ($e in (Get-WinEvent -Path $file.FullName -Oldest)) {
        $xml = [xml]$e.ToXml()
        $row = [ordered]@{
            sample   = $file.BaseName
            RecordId = $e.RecordId
            EventID  = $e.Id
            ts       = [math]::Round(($e.TimeCreated.ToUniversalTime() - $epoch).TotalSeconds, 3)
            Computer = $e.MachineName
            Channel  = $e.LogName
        }
        foreach ($d in $xml.Event.EventData.Data) {
            $name = $d.GetAttribute("Name")
            if ($name) { $row[$name] = $d.InnerText }
        }
        $line = ($row | ConvertTo-Json -Compress) + "`n"
        [System.IO.File]::AppendAllText($OutFile, $line, $utf8)
        $count++
    }
}
"Wrote $count events to $OutFile"
