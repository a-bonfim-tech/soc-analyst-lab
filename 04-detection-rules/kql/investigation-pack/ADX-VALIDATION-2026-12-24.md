# ADX synthetic filter validation — 2026-12-24

Operator: repository owner, executing queries supplied with AI assistance. Engine: Azure Data Explorer free cluster / Kusto. Inputs: inline synthetic datatables, no live endpoint telemetry. The following query blocks reconstruct the submitted tests from the session, with formatting normalized; they are not byte-for-byte captured editor exports.

## process-lineage

```kusto
let DeviceProcessEvents = datatable(Age:timespan, DeviceName:string, AccountName:string, FileName:string, ProcessCommandLine:string, ProcessId:long, InitiatingProcessFileName:string, InitiatingProcessCommandLine:string, InitiatingProcessId:long, SHA256:string)
[
1h, "SOC-LAB-01", "labuser", "powershell.exe", "powershell.exe -EncodedCommand LAB_MARKER", 4200, "winword.exe", "winword.exe", 3100, "",
2h, "SOC-LAB-01", "admin", "powershell.exe", "powershell.exe Get-Date", 4300, "explorer.exe", "explorer.exe", 3200, "",
1h, "SOC-LAB-02", "admin", "notepad.exe", "notepad.exe", 4400, "explorer.exe", "explorer.exe", 3200, "",
8d, "SOC-LAB-01", "admin", "cmd.exe", "cmd.exe", 4500, "explorer.exe", "explorer.exe", 3200, ""
]
| extend Timestamp = now() - Age;
// Sentinel / Defender XDR: DeviceProcessEvents
// Review parent-child process relationships on one endpoint.
let targetDevice = "SOC-LAB-01";
let lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(lookback)
| where DeviceName =~ targetDevice
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
          ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessId, SHA256
| order by Timestamp desc
| take 200
```

## command-line-review

```kusto
let DeviceProcessEvents = datatable(Age:timespan, DeviceName:string, AccountName:string, FileName:string, ProcessCommandLine:string, InitiatingProcessFileName:string, InitiatingProcessCommandLine:string, ProcessIntegrityLevel:string, SHA256:string)
[
1h, "SOC-LAB-01", "labuser", "powershell.exe", "powershell.exe -EncodedCommand LAB_MARKER", "winword.exe", "winword.exe", "Medium", "",
2h, "SOC-LAB-01", "admin", "powershell.exe", "powershell.exe Get-Date", "explorer.exe", "explorer.exe", "High", "",
1h, "SOC-LAB-01", "labuser", "notepad.exe", "", "explorer.exe", "explorer.exe", "Medium", "",
1h, "SOC-LAB-02", "admin", "cmd.exe", "cmd.exe", "explorer.exe", "explorer.exe", "Medium", "",
8d, "SOC-LAB-01", "admin", "cmd.exe", "cmd.exe", "explorer.exe", "explorer.exe", "Medium", ""
]
| extend Timestamp = now() - Age;
// Sentinel / Defender XDR: DeviceProcessEvents
// Review command lines; this query is a triage pivot, not a maliciousness verdict.
let targetDevice = "SOC-LAB-01";
let lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(lookback)
| where DeviceName =~ targetDevice
| where isnotempty(ProcessCommandLine)
| project Timestamp, AccountName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine,
          ProcessIntegrityLevel, SHA256
| order by Timestamp desc
| take 200
```

## network-connections

```kusto
let DeviceNetworkEvents = datatable(Age:timespan, DeviceName:string, InitiatingProcessAccountName:string, InitiatingProcessFileName:string, InitiatingProcessCommandLine:string, RemoteIP:string, RemotePort:int, RemoteUrl:string, LocalIP:string, LocalPort:int, Protocol:string, ActionType:string)
[
1h, "SOC-LAB-01", "labuser", "powershell.exe", "powershell.exe", "203.0.113.25", 443, "", "10.0.0.5", 51000, "Tcp", "ConnectionSuccess",
2h, "SOC-LAB-01", "admin", "msedge.exe", "msedge.exe", "198.51.100.10", 443, "example.com", "10.0.0.5", 51001, "Tcp", "ConnectionSuccess",
1h, "SOC-LAB-02", "admin", "svchost.exe", "svchost.exe", "10.0.0.10", 53, "", "10.0.0.6", 51002, "Udp", "ConnectionSuccess",
8d, "SOC-LAB-01", "admin", "cmd.exe", "cmd.exe", "192.0.2.10", 443, "", "10.0.0.5", 51003, "Tcp", "ConnectionSuccess"
]
| extend Timestamp = now() - Age;
// Sentinel / Defender XDR: DeviceNetworkEvents
// Correlate endpoint connections with initiating process context.
let targetDevice = "SOC-LAB-01";
let lookback = 7d;
DeviceNetworkEvents
| where Timestamp >= ago(lookback)
| where DeviceName =~ targetDevice
| project Timestamp, DeviceName, InitiatingProcessAccountName,
          InitiatingProcessFileName, InitiatingProcessCommandLine,
          RemoteIP, RemotePort, RemoteUrl, LocalIP, LocalPort,
          Protocol, ActionType
| order by Timestamp desc
| take 200
```

## windows-logons

```kusto
let SecurityEvent = datatable(Age:timespan, Computer:string, EventID:int, Activity:string, TargetUserName:string, TargetDomainName:string, LogonType:int, IpAddress:string, WorkstationName:string, ProcessName:string)
[
1h, "SOC-LAB-01", 4625, "Failed logon", "labuser", "LAB", 10, "192.0.2.45", "LAB-PC", "lsass.exe",
30m, "SOC-LAB-01", 4624, "Successful logon", "labuser", "LAB", 10, "192.0.2.45", "LAB-PC", "lsass.exe",
2h, "SOC-LAB-01", 4624, "Successful logon", "admin", "LAB", 2, "10.0.0.20", "LAB-PC", "lsass.exe",
1h, "SOC-LAB-02", 4625, "Failed logon", "admin", "LAB", 10, "192.0.2.50", "LAB-PC", "lsass.exe",
8d, "SOC-LAB-01", 4625, "Failed logon", "admin", "LAB", 10, "192.0.2.50", "LAB-PC", "lsass.exe",
1h, "SOC-LAB-01", 4688, "Process creation", "admin", "LAB", 2, "", "LAB-PC", "cmd.exe"
]
| extend TimeGenerated = now() - Age;
// Microsoft Sentinel: SecurityEvent
// Review Windows successful/failed logons (4624/4625).
// Requires Windows Security event collection into SecurityEvent.
let targetHost = "SOC-LAB-01";
let lookback = 7d;
SecurityEvent
| where TimeGenerated >= ago(lookback)
| where Computer has targetHost
| where EventID in (4624, 4625)
| project TimeGenerated, Computer, EventID, Activity,
          TargetAccount = TargetUserName, TargetDomainName,
          LogonType, IpAddress, WorkstationName, ProcessName
| order by TimeGenerated desc
| take 200
```

## Observed results (manual screenshot review)

| Test | UTC minute | Input rows | Observed rows | Visible result |
|---|---|---:|---:|---|
| Process lineage | 15:34 | 4 | 2 | SOC-LAB-01, labuser then admin, PowerShell, descending timestamps |
| Command line | 15:35 | 5 | 2 | labuser then admin, PowerShell, descending timestamps |
| Network | 15:36 | 4 | 2 | SOC-LAB-01, labuser then admin, descending timestamps |
| Logons | 15:37 | 6 | 3 | 4624 labuser, 4625 labuser, 4624 admin, descending timestamps |

Observed row counts and visible identities match the fixture expectations. Device/time exclusion and empty command-line/EventID controls are consistent with those results. Not all projected columns were visible. No raw CSV exports or query hashes were retained for this session; screenshots were reviewed privately and are not published. No test of the 200-row limit or native Sentinel schema compatibility was performed. No production detection effectiveness is claimed.

## Preliminary exercises

15:28 UTC: basic print query succeeded (literal PASS, not an assertion). 15:30: preliminary process query failed with incomplete-fragment syntax error; exact cause unconfirmed. 15:31: revised process query returned two rows; Assessment not visible. Command-line exercise returned four rows, one Investigate and three Routine review. 15:32: network exercise returned four rows with expected private-range flags; Assessment not visible. 15:33–15:34: logon aggregation returned two groups; final projection confirmed labuser 3 failures/1 success (Investigate), admin 0 failures/1 success (Routine review). These exercises are distinct from the four template filter tests above.

## Status

ADX synthetic execution observed; partial output verification. Original templates remain KQL_WRITTEN under the repository's strict evidence-state contract until exact executed queries and full result exports are retained. This is not Sentinel runtime validation or independent proof of authorship.
