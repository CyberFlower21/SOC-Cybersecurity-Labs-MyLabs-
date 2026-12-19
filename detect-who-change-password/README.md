# detect who change password

- **Platform:** Win10_VMware
- **Category / Track:** SOC Fundamentals / Blue Team
- **Date:** 2026-12-19
- **Difficulty:** Easy
  
---

## 1. Overview & Scenario

- The SIEM triggered an alert at 08:56 AM: five failed login attempts on the same device in less than a minute. A team member mentioned that he was changing his password this morning.   
- so we should ensure if password  was guessed or employee forget his password.
  
## 2. Key Concepts & Tools Used
- **Concepts:** compare status if it has 4624 or not , MITRE , Passwords.
- **Tools / Sources:** Splunk, PowerShell, cmd.

## 3. Step-by-Step Walkthrough

### Task 1: [alert]
---
- i entered this command in PowerShell to make 5 false password
  ```
  1..5 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:fakeuser fakepass }
  ```
  <img width="725" height="353" alt="image" src="https://github.com/user-attachments/assets/f8c22cba-56a5-4629-bcca-be3a9b66e744" />
- result in EventViewer
  <img width="748" height="277" alt="image" src="https://github.com/user-attachments/assets/aa4789af-0361-4b51-af4e-4a3e8ede7fc3" />
- **prepare Splunk:-**
  - It was deleted, and I have re-uploaded it.
  - make inputs.conf file in path "C:\Program Files\Splunk\etc\system\local" and put in it
  ```
  [WinEventLog://Microsoft-Windows-Sysmon/Operational]
  disabled = 0
  renderXml = 1
  index = main

  [WinEventLog://Security]
  disabled = 0
  index = main
  renderXml = true
  ```
  - in cmd we put
    
  ```
  cd "C:\Program Files\Splunk\bin"
  splunk restart
  ```


### Task 2: [Evidence]
---

-  after restarting Splunk we search about the Evidence
- 
```
index=main | rex "<EventID>(?<EventID>\d+)</EventID>" | search EventID=1 powershell.exe | stats count
```

- result:- 15 events (12/18/26 9:00:00.000 AM to 12/19/26 9:22:00.000 AM)
  
```
index=main | rex "<EventID>(?<EventID>\d+)</EventID>" | search EventID=4625 | stats count
```
<img width="1029" height="195" alt="image" src="https://github.com/user-attachments/assets/00d25a8f-faf2-498b-bca6-18f39ea5ec99" />

- result:-  5 events (12/18/26 9:00:00.000 AM to 12/19/26 9:23:09.000 AM)

```
index=main | stats count by sourcetype
```
<img width="1005" height="224" alt="image" src="https://github.com/user-attachments/assets/8cc3e0b1-ace2-4cbd-9902-5e267a1eae38" />

- result:- 1749 (12/18/26 9:00:00.000 AM to 12/19/26 9:23:09.000 AM)

```
index=main | rex "<EventID>(?<EventID>\d+)</EventID>" | stats count by EventID | sort - count
```
<img width="1010" height="434" alt="image" src="https://github.com/user-attachments/assets/4f101430-8975-4f56-8cc9-0b568a56097b" />

```
index=main | rex "<EventID>(?<EventID>\d+)</EventID>" | search EventID=4625 | rex "<Data Name=.TargetUserName.>(?<User>[^<]+)" | rex "<Data Name=.IpAddress.>(?<SrcIp>[^<]+)" | table _time EventID User SrcIp | sort _time
```
<img width="997" height="325" alt="image" src="https://github.com/user-attachments/assets/06a1472e-5ed7-48f6-80d2-61e770eafa5e" />
- the result shows us ip's , user , time .
- the timeline :-
  ```
  2026-12-19 08:56:24.391
  2026-12-19 08:56:26.790
  2026-12-19 08:56:29.314
  2026-12-19 08:56:31.934
  2026-12-19 08:56:34.330
  ```
  
```
index=main | rex "<EventID>(?<EventID>\d+)</EventID>" | search EventID=4624 | rex "<Data Name=.TargetUserName.>(?<User>[^<]+)" | rex "<Data Name=.IpAddress.>(?<SrcIp>[^<]+)" | search User=fakeuser | table _time EventID User SrcIp | sort _time
```
-  result:- 0 events (12/18/26 9:00:00.000 AM to 12/19/26 9:35:19.000 AM)
<img width="1021" height="235" alt="image" src="https://github.com/user-attachments/assets/d5c724b6-19c0-4894-a904-7fd5fd13d224" />

### Task 3: [MITRE]
---
Brute Force: Password Guessing is ID: T1110.001
guess passwords to attempt access to accounts, in this case five failed login attempts on the same device in less than a minute it's automated machine not a person.

---                                                  
## 4. Key Takeaways & Lessons Learned

- learn about brute force , how to update splunk , how use powerShell with splunk 
