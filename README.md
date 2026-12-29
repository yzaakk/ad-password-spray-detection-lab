# SOC Home Lab: Detecting Password Spraying in Active Directory

A hands-on SOC lab that covers both sides of an attack: building an Active Directory domain, spraying it with passwords from Kali Linux, and catching the attack in Splunk.

The lab follows the path an analyst cares about: **build → collect logs → attack → detect → alert → monitor**.

> ⚠️ This lab uses test accounts and throwaway passwords on virtual machines. Run these tools only on systems you own or have permission to test.

---

## Architecture

![Lab architecture](images/00-architecture.svg)

| Role | System | Purpose |
|---|---|---|
| Attacker | Kali Linux | Runs the password spray |
| Domain controller | Windows Server 2022 | Hosts the `lab.local` domain |
| Endpoint | Windows 10 | Domain-joined client that sends logs |
| SIEM | Ubuntu Server + Splunk Enterprise | Stores logs, runs detections and alerts |

---

## 1. Building the Domain

Started from a clean Windows Server 2022 install with no roles added.

![Server Manager before any roles are added](images/01-server-manager.png)

Added the Active Directory Domain Services role and promoted the server to a domain controller in a new forest, `lab.local`.

![Creating the lab.local forest](images/02-new-forest.png)

Kept DNS and Global Catalog enabled, and set the recovery (DSRM) password.

![Domain controller options](images/03-dc-options.png)

![AD DS installation in progress](images/04-adds-install.png)

Created an Organizational Unit and test users to act as targets, turned on auditing for successful and failed logons, and joined the Windows 10 client to the domain.

![Creating an Organizational Unit](images/05-create-ou.png)

---

## 2. Setting Up the SIEM

Installed Splunk Enterprise on Ubuntu Server, created an `endpoint` index, and opened port `9997` to receive logs.

![Creating the endpoint index in Splunk](images/06-splunk-index.png)

Installed the Splunk Universal Forwarder on both Windows machines to send their event logs to Splunk.

![Universal Forwarder download page](images/07-forwarder-download.png)

Added Sysmon for process and network detail that the standard Windows logs don't give, then confirmed events were arriving with `index=endpoint`.

![Sysmon configuration](images/08-sysmon-config.png)

---

## 3. Simulating the Attack

A **password spray** tries one password against many accounts, which helps the attacker avoid account lockouts. A **brute force** tries many passwords against one account.

NetExec on Kali tested one password against a list of domain users over SMB. Those attempts failed, but separate guesses against `john` found a weak password, shown by the `[+]` line.

![Password spray with NetExec](images/09-password-spray.png)

The two Windows events that matter here:

- **Event ID 4625:** failed logon
- **Event ID 4624:** successful logon

---

## 4. Detection Engineering

The search looks for the pattern of a spray: **one source failing against five or more accounts within five minutes**.

```spl
index=endpoint EventCode=4625
| bucket _time span=5m
| stats count as failed_attempts dc(Account_Name) as unique_users values(Account_Name) as targeted_users by Source_Network_Address, _time
| where unique_users >= 5
```

![SPL detection query and result](images/10-spl-query.png)

The same search as a dashboard panel shows two separate spray windows:

![Spray attempts by time window](images/11-spray-panel.png)

Saved the search as a **scheduled alert** so Splunk checks for the pattern automatically.

![Scheduled alert in Splunk](images/12-scheduled-alert.png)

---

## 5. SOC Monitoring Dashboard

Built a dashboard to show failed logons over time, the most targeted users, top source addresses, successful logons and top Sysmon processes in one place.

![Failed logons over time and by user](images/13-dashboard-failed-logons.png)

![Source addresses, successful logons and top processes](images/14-dashboard-sources.png)

---

## Findings

- **The spray was clearly visible.** `10.0.2.5` caused 14 failed logons in a single five-minute window.
- **Six accounts were targeted.** Splunk reports 7 unique names, but one is a blank `-` value, not a real user.
- **Counting accounts beats counting failures.** Each account saw only a few failures, so a per-account limit could miss this attack.
- **One weak password was enough.** Guessing it gave the attacker a valid domain logon.

## Remediation Recommendations

- Block common and previously leaked passwords.
- Require MFA, starting with administrator accounts.
- Use an account lockout policy, but don't rely on it alone.
- Alert when one source fails against many accounts, and treat a success from that source as urgent.

---

## What This Demonstrates

- Deploying and configuring an Active Directory domain
- Collecting Windows and Sysmon logs in a SIEM
- Simulating a real attack technique, [MITRE ATT&CK T1110.003: Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- Writing an SPL detection based on attacker behavior
- Turning a search into a scheduled alert and a monitoring dashboard

## Tools Used

`Windows Server 2022` · `Active Directory` · `Windows 10` · `Ubuntu Server` · `Splunk Enterprise` · `Splunk Universal Forwarder` · `Sysmon` · `Kali Linux` · `NetExec`

## Needs Improvement

- Alert on a successful logon that follows a spray
- Add detections for Kerberoasting and lateral movement
- Test the attack again with lockout and MFA turned on
