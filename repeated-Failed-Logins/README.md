# Detection Lab: Failed Logins and PowerShell Execution
## Hands-on work from my SOC analyst path: generate the telemetry, bring it into a SIEM, and read it back.

## Goal

Detect two behaviours in Splunk: repeated failed logins (Security 4625) and PowerShell process execution (Sysmon Event ID 1).

## Tools

- Windows Security log
- Sysmon
- Splunk Enterprise
- PowerShell

## How it fits together

Windows + Security log + Sysmon -> Splunk -> analysis

---
## Lab 1: repeated failed logins

Five failed network logons generated from PowerShell:

```
1..5 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:fakeuser fakepass }
```

Each attempt returns System error 1326 and writes a 4625 to the Security log.
<img width="760" height="299" alt="image" src="https://github.com/user-attachments/assets/1fb1d219-4de5-431c-8987-ee0d00e0e318" />

## Bringing the Security log into Splunk

```
index=main | rex "<EventID>(?<EventID>\d+)</EventID>" | stats count by EventID | sort - count
```
<img width="989" height="427" alt="image" src="https://github.com/user-attachments/assets/dddb53bf-75c4-4447-93e9-03a51b73539a" />

22,779 events in the index in total, across Sysmon and Security. Security alone accounts for 4,983.

## Counting each event

<img width="1014" height="242" alt="image" src="https://github.com/user-attachments/assets/413f6566-af29-4836-a7e5-6e67b2c41b5d" />

```
index=main | rex "<EventID>(?<EventID>\d+)</EventID>" | search EventID=1 powershell.exe | stats count
```
195 PowerShell process creations in 24 hours.

<img width="1017" height="185" alt="image" src="https://github.com/user-attachments/assets/a8b44199-6bca-49a3-8b74-ca082e91df50" />

```
index=main | rex "<EventID>(?<EventID>\d+)</EventID>" | search EventID=4625 | stats count
```
5 failed logons, matching exactly the 5 attempts I generated.

## What this shows

- A single 4625 means nothing. Five in about a minute from one host is the pattern a detection rule keys on.
- 195 PowerShell executions a day is the baseline on this machine. The signal is not the count, it is a command line that does not belong.
- Both events are only useful once they are in a queryable index. That is the difference between having logs and having detection
