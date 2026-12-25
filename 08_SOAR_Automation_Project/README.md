# Microsoft Sentinel SOAR Auto-Response Lab

**An end-to-end detection-and-response pipeline that autonomously contains Active Directory credential attacks — from attacker packet to blocked firewall rule — with no analyst touch, and a human approval gate on the high-risk actions.**

> Built in a self-hosted, network-segmented home lab. Simulated brute-force, password-spray, and backdoor-account attacks from Kali Linux against a domain-joined Windows host, detected them with hand-written KQL, and wired Sentinel analytics rules into a Logic App SOAR playbook that enriches the incident, auto-blocks the attacker IP, and disables compromised accounts behind an email approval.

## 🎥 Demo Video

[![Watch the demo](https://img.youtube.com/vi/XXRoq3EauyA/maxresdefault.jpg)](https://youtu.be/XXRoq3EauyA)

▶️ **[Watch the full walkthrough on YouTube](https://youtu.be/XXRoq3EauyA)**
---

## Table of contents

1. [What this project demonstrates](#what-this-project-demonstrates)
2. [Technology stack](#technology-stack)
3. [Architecture](#architecture)
4. [Lab environment & telemetry](#lab-environment--telemetry)
5. [The SOAR pipeline at a glance](#the-soar-pipeline-at-a-glance)
6. [Attack simulation (MITRE ATT&CK)](#attack-simulation-mitre-attck)
7. [Detection engineering (KQL)](#detection-engineering-kql)
8. [Technical build (deep dive)](#technical-build-deep-dive)
9. [Results & metrics](#results--metrics)
11. [Challenges & how I solved them](#challenges--how-i-solved-them)
12. [Lessons learned](#lessons-learned)
13. [Future improvements](#future-improvements)
14. [Resume summary](#resume-summary)

---

## What this project demonstrates

This is a full **SOC detection-and-response engineering** project, not a click-through tutorial. It shows I can:

- **Build a realistic attack range** — a segmented network with a domain controller, a domain-joined client, and an isolated attacker zone behind an OPNsense firewall.
- **Run real attacks** — SMB/RDP brute force, password spraying, share enumeration, and backdoor account creation using `NetExec`, `impacket`, and `smbclient`.
- **Write detections from scratch** — hand-authored KQL (not copy-pasted) that distinguishes a single brute-forced account from a spray across many accounts, and that filters internal noise so only the external attacker surfaces.
- **Engineer the automated response** — Sentinel analytics rules → automation rule → Logic App playbook → Azure Automation PowerShell runbooks executing on a Hybrid Runbook Worker inside the victim network.
- **Design for safety** — least-privilege service account, protected-IP and protected-account guardrails, and a human-in-the-loop email approval before any account is disabled.
- **Measure and reason about it** — a measured manual-vs-automated response time, with the main latency source diagnosed and a fix scoped.

---

## Technology stack

| Layer | Tooling |
|---|---|
| SIEM / SOAR | Microsoft Sentinel, Log Analytics (`SOC-Lab` workspace) |
| Detection | KQL (Kusto Query Language), scheduled analytics rules |
| Orchestration | Azure Logic Apps (Consumption, multi-tenant) |
| Automation | Azure Automation Account, PowerShell 5.1 runbooks |
| Execution | Hybrid Runbook Worker (extension-based, on the victim host) |
| Identity | Active Directory, delegated least-privilege service account |
| Approval | Office 365 Outlook connector (human-in-the-loop) |
| Victim estate | Windows Server DC, Windows 11 domain-joined client |
| Attacker | Kali Linux (NetExec, impacket, smbclient) |
| Network | OPNsense firewall, VLAN segmentation |
| Telemetry | Azure Monitor Agent (AMA) + Data Collection Rule |

---

## Architecture

```
   ATTACKER ZONE                          VICTIM NETWORK (172.16.0.0/24)
 ┌───────────────┐                      ┌──────────────────────────────────────┐
 │  Kali Linux   │   SMB 445 / RDP 3389 │   DC01 (172.16.0.1)                   │
 │ 10.10.30.194  │─────────────────────▶│   joshdomain.com  (AD, DNS)           │
 │ NetExec,      │     (temp allow      │                                       │
 │ impacket,     │      rules on        │   CLIENT1 (172.16.0.100)              │
 │ smbclient     │      OPNsense)       │   Win 11, domain-joined               │
 └───────────────┘                      │   • Azure Monitor Agent               │
         │                              │   • Hybrid Runbook Worker (lab-workers)│
         │                              └───────────────┬──────────────────────┘
         │                                              │ SecurityEvent logs
         ▼                                              ▼
 ┌────────────────────────────────────────────────────────────────────────────┐
 │                         MICROSOFT AZURE (cloud)                              │
 │                                                                             │
 │   Log Analytics (SOC-Lab)  ──▶  Sentinel Analytics Rules (D1–D4)            │
 │                                         │ creates incident                  │
 │                                         ▼                                   │
 │   Automation Rule  ──▶  Logic App Playbook (PB-SOAR-AutoResponse)           │
 │                                         │                                   │
 │        ┌────────────────────────────────┼───────────────────────────────┐  │
 │        ▼                                ▼                               ▼  │
 │   Enrich (KQL)                   Block attacker IP              Disable account│
 │   + incident comment             (auto, runbook)               (approval-gated)│
 │                                         │                               │  │
 └─────────────────────────────────────────┼───────────────────────────────┼──┘
                                           ▼                               ▼
                                 Hybrid Worker on CLIENT1          Office 365 approval email
                                 New-NetFirewallRule               → on Approve: Disable-*Account
```

**Flow in one sentence:** an attack generates Windows security events → the Azure Monitor Agent ships them to Log Analytics → a Sentinel analytics rule matches the pattern and raises an incident → an automation rule fires the playbook → the playbook enriches the incident, auto-blocks the attacker IP on the victim host, and emails an analyst for approval before disabling any compromised account.

---

## Lab environment & telemetry

| Host | IP | Role | Notes |
|---|---|---|---|
| DC01 | 172.16.0.1 | Domain controller | `joshdomain.com`, AD DS + DNS, audit policy GPO source |
| CLIENT1 | 172.16.0.100 | Domain-joined Windows 11 | Attack target; also runs the Hybrid Runbook Worker |
| Kali | 10.10.30.194 | Attacker | Isolated attacker VLAN |
| OPNsense | — | Firewall / router | Segments attacker zone from victim network |

**Accounts used in testing**

- `JoshB` — **domain** account (on DC01)
- `josh`, `testuser` — **local** accounts on CLIENT1
- `testuser1`, `labuser`, `svc-sql`, `administrator` — password-spray targets
- `soar-svc` — least-privilege **service account** used by the response runbooks
- **Protected accounts (never disabled):** `Administrator`, `soar-svc`, `josh`, `joshb`
- **Protected IPs (never blocked):** `172.16.0.254` (gateway placeholder), `172.16.0.100` (CLIENT1 itself)

### Getting telemetry into Sentinel

Enabled Microsoft Sentinel on the `SOC-Lab` Log Analytics workspace and onboarded the hosts with the Azure Monitor Agent.

 
![Connecting DC01 to Azure](screenshots/Connecting_DC01_Azure.png)
*Onboarding DC01 to Azure Monitor so security events flow to Log Analytics.*

Advanced audit policies are pushed from the DC via GPO so CLIENT1 emits the event IDs the detections rely on (4624, 4625, 4672, 4720, 4732, 4740, 4769, 4776, 4698, 4104, 7045).

![Audit policy GPO](screenshots/Auditing%20the%20GPO_4625,4624,4672....png)
*Audit-policy GPO ensuring logon, account-management and privilege events (4625/4624/4672…) are logged.*

![Logs flowing into Sentinel](screenshots/Logs_flowing.png)
*Security events landing in the `SecurityEvent` table — telemetry pipeline confirmed.*

> ⚠️ **All attacks were run against my own isolated lab VMs.** Temporary OPNsense allow rules (TCP 3389, 445, 88 from Kali → CLIENT1) were opened only for testing and removed at cleanup.

---

## The SOAR pipeline at a glance

![Final Logic App design](screenshots/Final-logic-app-design.png)
*The complete `PB-SOAR-AutoResponse` playbook in the Logic App designer.*

1. **Detect** — KQL analytics rule matches brute force / spray / backdoor pattern.
2. **Trigger** — Sentinel creates an incident; an automation rule runs the playbook.
3. **Enrich** — the playbook runs a follow-up KQL query and posts an evidence comment to the incident (failed vs successful logons, accounts targeted, first/last seen).
4. **Contain (auto)** — a PowerShell runbook on the Hybrid Worker adds an inbound block rule for the attacker IP on CLIENT1's host firewall. *Reversible and low-risk → fully automatic.*
5. **Approve (human)** — an approval email is sent for any involved account.
6. **Eradicate (gated)** — on **Approve**, a second runbook disables the account; on **Reject**, the playbook posts a "disable rejected" comment instead. *Account disable is destructive → human-in-the-loop.*

The split is deliberate: **low-risk, reversible actions are automated; high-risk, disruptive actions require a human.** That is the core design principle of a trustworthy SOAR system.

---

## Attack simulation (MITRE ATT&CK)

Every attack was timestamped into an attack log before running, so detections could be validated against known ground truth.

| # | Attack | Tool / command | MITRE technique |
|---|---|---|---|
| 1 | SMB brute force | `nxc smb 172.16.0.100 -u users.txt -p pass.txt` | T1110.001 — Password Guessing |
| 2 | RDP brute force | `nxc rdp 172.16.0.100 -u <user> -p pass.txt` | T1110.001 — Password Guessing |
| 3 | Password spray | `nxc smb 172.16.0.100 -u users.txt -p 'Season2025!'` | T1110.003 — Password Spraying |
| 4 | Share enumeration | `smbclient -L //172.16.0.100 -U <user>` (saw `ADMIN$`, `C$`, `IPC$`) | T1021.002 — SMB/Admin Shares |
| 5 | Backdoor admin | local account created + added to Administrators | T1136.001 / T1098 — Create Account / Account Manipulation |
| — | Kerberoasting (attempted) | `impacket-GetUserSPNs` | T1558.003 — Kerberoasting *(target SPN account disabled; documented, not detected)* |

![Brute-force attack from Kali](screenshots/brute_force.png)
*SMB/RDP brute force launched from Kali against CLIENT1.*

![Password-spray attack](screenshots/password_spray_aattack.png)
*Password spray across multiple accounts from the attacker host.*

![Backdoor admin account created](screenshots/backdoor-admin-created.png)
*Persistence scenario: a backdoor local administrator account is created on CLIENT1.*

![Full event log from the attack](screenshots/Full-log%20from%20attack.png)
*Raw security events generated by the attack, as seen in Log Analytics.*

**Event IDs produced:** 4625 (failed logon), 4624 (successful logon, LogonType 3 for SMB/NLA-RDP and 10 for classic RDP), 4720 (account created), 4732 (added to security group), 4776 (NTLM validation).

---

## Detection engineering (KQL)

I wrote each detection by hand to learn the query language, not by importing a rule template. The key design decision: **filter internal/noise source IPs *before* aggregating**, so an analyst sees the external attacker and not CLIENT1's own service logons.

**Noise filter applied to every IP-based detection (placed before `summarize`):**

```kusto
| where isnotempty(IpAddress) and IpAddress !in ("-", "127.0.0.1", "::1")
| where not(ipv4_is_in_range(IpAddress, "172.16.0.0/24"))   // exclude trusted internal subnet
```

> **I excluded the whole internal subnet** A real analyst doesn't know the attacker's address in advance. Hard-coding `10.10.30.194` would be cheating. Excluding *trusted* ranges and keeping everything external is how production detections actually work.

### D1 — RDP/SMB brute force (many failures, one source)

```kusto
SecurityEvent
| where EventID == 4625
| where isnotempty(IpAddress) and IpAddress !in ("-", "127.0.0.1", "::1")
| where not(ipv4_is_in_range(IpAddress, "172.16.0.0/24"))
| summarize FailedAttempts = count(),
            AccountsTargeted = make_set(TargetUserName, 20),
            FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
          by IpAddress
| where FailedAttempts >= 10
```

*One IP, many failures → classic brute force.*

![Brute Force Detected](screenshots/Bruteforce-detection-query.png)

### D2 — Password spray (one source, many distinct accounts)

```kusto+
SecurityEvent
| where EventID == 4625
| where isnotempty(IpAddress) and IpAddress !in ("-", "127.0.0.1", "::1")
| where not(ipv4_is_in_range(IpAddress, "172.16.0.0/24"))
| summarize DistinctAccounts = dcount(TargetUserName),
            AccountsTargeted = make_set(TargetUserName, 50),
            FailedAttempts = count() by IpAddress
| where DistinctAccounts >= 5
```

*Spraying hits **many** accounts with **few** passwords each — detected by distinct-account count, not raw failure count.*

![Password spray detected](screenshots/detected-password-spray.png)
*D2 surfacing the spray: one external IP against many distinct accounts.*

### D3 — Successful spray (a spray that then logged in)

```kusto
let failures =
    SecurityEvent
    | where EventID == 4625
    | where not(ipv4_is_in_range(IpAddress, "172.16.0.0/24"))
    | summarize DistinctFailed = dcount(TargetUserName) by IpAddress
    | where DistinctFailed >= 5;
SecurityEvent
| where EventID == 4624
| where not(ipv4_is_in_range(IpAddress, "172.16.0.0/24"))
| join kind=inner failures on IpAddress
| project TimeGenerated, IpAddress, CompromisedAccount = TargetUserName, DistinctFailed
```

*The `join` correlates "sprayed many accounts" with "then succeeded" — i.e. an account was actually compromised. This is the highest-severity detection.*

![Successful spray detected](screenshots/success-spray-detected.png)
*D3: the spray source also produced a successful logon — account compromise confirmed.*

### D4 — Backdoor admin account (create + privilege add)

```kusto
let created =
    SecurityEvent
    | where EventID == 4720
    | project CreateTime = TimeGenerated, NewAccount = TargetUserName, TargetSid;
SecurityEvent
| where EventID == 4732          // member added to a security-enabled group
| join kind=inner created on $left.MemberSid == $right.TargetSid
| project CreateTime, PrivilegeTime = TimeGenerated, NewAccount, Group = TargetUserName
```

*Correlates account creation (4720) with privilege escalation (4732) on the same SID — the signature of a persistence backdoor. No IP filter because this is an on-host action.*

![Backdoor account creation detected](screenshots/backdoor-accoutn-created%20detection.png)
*D4: new-account creation correlated with a privilege-group add.*

> The full, final answer-key versions of these queries (with `getschema` notes and the `ago()` lines removed for rule use) live in [`/detections`](#repository-layout).

---

## Technical build (deep dive)

This is the part most tutorials skip. Here is exactly how each piece was built and *why* each decision was made.

### 1. Analytics rules (turning a query into a detection)

Each KQL detection became a **scheduled query rule**:

- **Query:** the detection KQL with the `ago()` time filter removed (the rule's own look-back window replaces it).
- **Run frequency / look-back:** every 5 minutes, looking back 1 hour (so repeated test attacks are caught).
- **Entity mapping** — the single most important step for automation, because it's what the playbook reads:
  - `IP` → `Address` = `IpAddress`
  - `Account` → `Name` = `TargetUserName` (and `AccountSid` where used)
  - `Host` → `HostName` = `Computer`
- **Custom details** surfaced `FailedAttempts`, `DistinctAccounts`, etc., onto the incident.
- **Alert grouping / naming:** incident titles prefixed `LAB -` so the automation rule can match them.

When a rule matched, Sentinel raised an incident automatically:

![Brute-force incident created](screenshots/Brute-Force-incident-created.png)
*A `LAB -` incident raised by the brute-force analytics rule.*

![Password-spray incident](screenshots/password-spray-incident.png)
*Spray detection raising its own incident, ready for the playbook.*

> **Scheduled vs near-real-time (NRT):** scheduled rules run on a cadence, so there's up to a 5-minute detection delay. In production I'd convert the highest-severity detections (D3/D4) to **NRT rules** to cut that latency.

### 2. Azure Automation Account + PowerShell runbooks

Created an Automation Account, **`SOAR-Automation-Lab`** (West US), standalone (unlinked) to avoid the OMSGallery dependency error that blocks linked creation.

![Runbooks created](screenshots/Runbooks-created.png)
*The two response runbooks published in the Automation Account.*

Two **PowerShell 5.1** runbooks do the actual response work:

**`Block-AttackerIP`** — adds an inbound block rule for the attacker IP on CLIENT1's host firewall.
```powershell
param(
    [Parameter(Mandatory)][string]$IpAddress,
    [string]$IncidentNumber = "manual"
)

# Validate it's a real IPv4 address
if ($IpAddress -notmatch '^(\d{1,3}\.){3}\d{1,3}$') {
    throw "Invalid IP: $IpAddress"
}

# Guardrail: never block infrastructure or the host itself
$ManagementIps = @('172.16.0.254','172.16.0.100')
if ($ManagementIps -contains $IpAddress) {
    Write-Output "SKIPPED: $IpAddress is a protected/management IP"
    return
}

$ruleName = "SOAR-Block-$IpAddress-$IncidentNumber"
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound `
    -RemoteAddress $IpAddress -Action Block -Profile Any | Out-Null

Write-Output "BLOCKED: $IpAddress inbound on CLIENT1 (rule: $ruleName, incident: $IncidentNumber)"
```

**`Disable-LabUser`** — disables a compromised account, local or domain, with a protected-account guardrail.
```powershell
param(
    [Parameter(Mandatory)][string]$SamAccountName,
    [string]$IncidentNumber = "manual"
)

# Guardrail: never disable protected accounts
$Protected = @('Administrator','soar-svc','josh','joshb')
if ($Protected -contains $SamAccountName) {
    Write-Output "SKIPPED: $SamAccountName is a protected account"
    return
}

# Try local account first, then fall back to Active Directory
$local = Get-LocalUser -Name $SamAccountName -ErrorAction SilentlyContinue
if ($local) {
    Disable-LocalUser -Name $SamAccountName
    Write-Output "DISABLED local account: $SamAccountName (incident: $IncidentNumber)"
} else {
    Import-Module ActiveDirectory
    $cred = Get-AutomationPSCredential -Name 'soar-svc'
    Disable-ADAccount -Identity $SamAccountName -Credential $cred
    Write-Output "DISABLED domain account: $SamAccountName (incident: $IncidentNumber)"
}
```

> **Why PowerShell 5.1 and not 7.2?** This was the single biggest blocker in the whole build. The runbooks were originally authored as 7.2, but the Hybrid Worker host (CLIENT1) has **only the 5.1 interpreter installed**, so every job hung and then failed with *"...is not recognized... Install the language interpreter."* Recreating both runbooks as **PowerShell 5.1** fixed it instantly. Lesson: the runbook runtime must match what's installed on the worker.

> **Why `IncidentNumber` is non-mandatory:** the incident-number dynamic value can arrive empty from the trigger, and a `[Parameter(Mandatory)]` string rejects an empty string with *"Cannot bind argument... because it is an empty string."* Defaulting it (`= "manual"`) makes the runbook robust. The cleaner fix in the playbook is to source it from `@triggerBody()?['object']?['properties']?['incidentNumber']`.

### 3. Hybrid Runbook Worker (running cloud automation *inside* the victim network)

Azure Automation runs in the cloud, but the block/disable actions have to execute **on CLIENT1**, inside the lab network. The **Hybrid Runbook Worker** bridges that gap: it's an extension-based agent on CLIENT1, joined to a worker group named **`lab-workers`**, that pulls jobs from Azure and runs them locally with local/AD context.

- Worker group: `lab-workers` (extension-based, installed on CLIENT1).
- Every runbook job is targeted to **Run on: Hybrid Worker → `lab-workers`**, not Azure sandbox, so `New-NetFirewallRule` and `Disable-LocalUser` act on the real host.

> **Gotchas:** the worker extension initially failed to provision (lock file / *"The property 'Message' cannot be found"*). Fix: uninstall the extension, reboot CLIENT1, clear `C:\Packages\Plugins`, and re-add. Also learned the **job-queue latency** lives here — the worker polls on an interval and spins up a PowerShell sandbox, which is why a <1-second runbook shows a ~3.5-minute job duration.

### 4. Least-privilege service account (`soar-svc`)

The domain-disable path needs AD rights, but the service account should be able to do **only** that — not be a Domain Admin.

![soar-svc service account created](screenshots/soar-svc-created.png)
*Dedicated `soar-svc` service account — not a Domain Admin.*

- `soar-svc` is a dedicated **user** account.
- Created an OU, `OU=_USERS`, and **delegated write on `userAccountControl`** to `soar-svc` using `dsacls`, so it can enable/disable accounts in that OU and nothing else:
  ```
  dsacls "OU=_USERS,DC=joshdomain,DC=com" /I:S ^
    /G "JOSHDOMAIN\soar-svc:WP;userAccountControl;user"
  ```
- Stored `soar-svc` as a **credential asset** in the Automation Account and retrieved it in the runbook via `Get-AutomationPSCredential`.
- Installed **RSAT / the ActiveDirectory module** on CLIENT1 so `Disable-ADAccount` is available to the worker.

![Delegating disable rights to soar-svc](screenshots/gave-svc-access-to-disable-accounts.png)
*Delegated, least-privilege rights: `soar-svc` can disable accounts in one OU and nothing more.*

> This is the principle of least privilege in practice: the automation can disable a compromised user, but a compromise of the automation can't take over the domain.

### 5. Logic App playbook (`PB-SOAR-AutoResponse`)

A **Consumption, multi-tenant Logic App** is the orchestrator. I built it iteratively — first a minimal trigger-to-runbook test, then the full enrich/block/approve/disable flow.

![First Logic App test](screenshots/First-Logic-app-test.png)
*Early build: proving the Sentinel trigger reaches a runbook.*

- **Trigger:** *Microsoft Sentinel incident* (`When an incident is created`).
- **Entities – Get IPs** and **Entities – Get Accounts** pull the mapped entities off the incident.
- **Enrichment** — a *Run query and list results* (Log Analytics) action runs a follow-up KQL to gather context for the analyst:
  ```kusto
  SecurityEvent
  | where TimeGenerated > ago(1h)
  | where IpAddress == "<IP entity>"
  | summarize FailedLogons = countif(EventID == 4625),
              SuccessfulLogons = countif(EventID == 4624),
              DistinctAccountsTargeted = dcountif(TargetUserName, EventID == 4625),
              AccountsTargeted = make_set_if(TargetUserName, EventID == 4625, 20),
              FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
            by IpAddress
  ```
- **Add comment to incident** — posts the enrichment back onto the incident so the analyst has evidence in one place. Each value is inserted through the expression editor, e.g.
  `@{first(body('Run_query_and_list_results')?['value'])?['FailedLogons']}`.
- **For each IP → Create job (`Block-AttackerIP`)** — runs the block runbook on `lab-workers`.
- **For each account → Condition (not protected) → Send approval email → Condition (SelectedOption == Approve)**:
  - **Approve →** Create job (`Disable-LabUser`).
  - **Reject →** Add comment ("account disable rejected by analyst").

![Enrichment comment posted by the playbook](screenshots/comment-from-playbook.png)
*Decision-ready evidence auto-posted to the incident by the playbook.*

![Enrichment comment detail](screenshots/comment-from-playbook%20(2).png)
*The enrichment comment with logon counts, distinct accounts, and first/last seen.*

> **Deployment gotcha:** the first playbook create failed with `InvalidTemplateDeployment` / *Operation not permitted*. Root cause: the `Microsoft.Web` and `Microsoft.Logic` resource providers weren't registered. Fix: create a blank Consumption Logic App manually, then add the Sentinel incident trigger.

> **Dynamic-content gotcha:** pasting `@{...}` expressions into the comment's *Message* field left some as literal text. The fix was to insert each value via the **Expression (fx)** editor rather than typing it inline.

### 6. Automation rule (closing the loop, hands-free)

A Sentinel **automation rule** ties detection to response with no human click:

- **Trigger:** *When an incident is created*.
- **Condition:** *Analytics rule name* contains `LAB -` (so only my lab detections fire it).
- **Action:** *Run playbook* → `PB-SOAR-AutoResponse`.

![Building the automation rule](screenshots/Building-automation-rule.png)
*The automation rule binding `LAB -` incidents to the playbook.*

> **Testing gotcha:** repeat attacks **merged** into the existing open incident (via alert correlation), so the *"created"* trigger didn't re-fire. For clean test runs, **close the incident between tests** so each new attack raises a fresh incident.

### 7. Response in action (runbooks + guardrails)

**IP block — automatic:**

![Block runbook worked](screenshots/Runbook_blockAttackerIP-worked.png)
*`BLOCKED: 10.10.30.194 inbound on CLIENT1` — the attacker IP contained, no analyst action.*

![Block runbook skips a protected IP](screenshots/blockip-runbook-skips-protectedIP.png)
*Guardrail verified: when an internal/protected IP surfaces, the runbook logs `SKIPPED` and creates no rule.*

**Account disable — approval-gated:**

![Approval email request](screenshots/Approval-request.png)
*Human-in-the-loop: the playbook emails for approval before disabling any account.*

![Disable runbook worked](screenshots/disable-user-works.png)
*On approval, `Disable-LabUser` disables the compromised account.*

![Disable runbook skips a protected account](screenshots/diableuser-skips-protected-account.png)
*Guardrail verified: protected accounts (`Administrator`, `soar-svc`, `josh`, `joshb`) are skipped.*

### 8. Guardrails summary

| Guardrail | Where | Behavior |
|---|---|---|
| Protected IPs (`172.16.0.254`, `172.16.0.100`) | `Block-AttackerIP` runbook | Logs `SKIPPED`, makes no rule |
| Protected accounts (`Administrator`, `soar-svc`, `josh`, `joshb`) | `Disable-LabUser` runbook | Logs `SKIPPED`, disables nothing |
| IPv4 validation | `Block-AttackerIP` runbook | Throws on malformed input |
| Human approval | Logic App | No account is disabled without an explicit **Approve** |
| Least privilege | `soar-svc` + delegation | Automation can only disable users in `OU=_USERS` |
| Rule-name scoping | Automation rule | Only `LAB -` incidents trigger the playbook |

---

## Results & metrics

I measured a full manual response, then compared it to the automated pipeline.

**Manual baseline** — the full hands-on sequence (triage → KQL investigation → RDP to CLIENT1 → create firewall rule):

![Manual incident detection](screenshots/manual-incident-detection.png)
*Manual step 1: noticing and opening the incident.*

![Manual investigation query](screenshots/manual-query-to-investigate-and-get-context.png)
*Manual step 2: running KQL by hand to understand the attack.*

![Manual IP block](screenshots/manual-block-ip.png)
*Manual step 3: remoting in and creating the firewall rule by hand.*

**Automated** — the same outcome with zero clicks:

![Automated vs disabled-rule comparison](screenshots/automated-rule-comparison-disabled.png)
*Comparing the automated response against a run with the automation rule disabled.*

| Metric | Manual | Automated |
|---|---|---|
| Containment time (incident → attacker IP blocked) | **7 min 30 sec** | **~1 min 29 sec** |
| Analyst effort | 7.5 min hands-on | **0 min** |
| Consistency | Varies by analyst / time of day | Identical every run, 24/7 |

**Measured on 2026-12-24.** The automated job ran `Created 03:25:23 → Completed 03:28:52`.

**Honest analysis of the automated time:** the runbook logic itself executes in **under 1 second**. Nearly all of the ~3.5 minutes is **Hybrid Worker job-queue latency** (polling interval + PowerShell sandbox startup) — a lab-architecture characteristic, not slow response logic. Replacing the Hybrid Worker with a cloud-hosted runbook or an Azure Function would bring containment down to **seconds**.

**Detection latency** is separate and additive: scheduled analytics rules run every 5 minutes, so attack-to-incident can add up to 5 minutes. This is a cadence choice, reducible with near-real-time (NRT) rules.

> The takeaway for an interview: I didn't just build it — I measured it, separated *detection latency* from *response time*, found the dominant delay, and can articulate exactly how I'd optimize it.

---

```

---

## Challenges & how I solved them

Real troubleshooting — the part that proves hands-on experience.

| Challenge | Root cause | Fix |
|---|---|---|
| Runbook jobs hung then failed | Runbook was PS 7.2; worker only has PS 5.1 | Recreated both runbooks as **PowerShell 5.1** |
| `Cannot bind argument... empty string` | Mandatory `IncidentNumber` received empty value | Made it non-mandatory with a default; source from trigger expression |
| Playbook deploy `InvalidTemplateDeployment` | `Microsoft.Web` / `Microsoft.Logic` providers unregistered | Create blank Consumption Logic App, add trigger manually |
| Events missing from `SecurityEvent` | Wrong connector; events landed in `Event` table | Attach Windows Security Events via AMA connector + DCR |
| Detection returned no external IP | Internal self-logons dominated results | Filter out trusted `172.16.0.0/24` **before** aggregating |
| Automation rule didn't re-fire | Repeat attacks merged into open incident | Close incident between test runs |
| Hybrid Worker extension failed to provision | Lock file / stale plugin state | Uninstall, reboot, clear `C:\Packages\Plugins`, re-add |
| Block targeted the wrong IP | Detection captured CLIENT1's own IP | Exclude internal subnet; add protected-IP guardrail |

---

## Lessons learned

- **The runtime has to match the worker.** A runbook is only as runnable as the interpreter installed where it executes.
- **Automate the reversible, gate the destructive.** Blocking an IP is cheap to undo; disabling an account can lock out a real user — so one is automatic and the other needs a human.
- **Least privilege is a design input, not an afterthought.** Delegating one AD permission to `soar-svc` means a compromised playbook can't escalate to Domain Admin.
- **Detections must model attacker behavior, not memorized answers.** Excluding trusted ranges (vs hard-coding the attacker IP) is the difference between a demo and a real detection.
- **Measure, then separate the numbers.** Detection latency and response time are different problems with different fixes; conflating them hides where to optimize.

---

## Future improvements

- Convert D3/D4 to **near-real-time (NRT)** analytics rules to cut detection latency.
- Replace the Hybrid Worker block action with a **cloud-hosted runbook / Azure Function** to bring containment from minutes to seconds.
- Source the account-to-disable from a **KQL query returning only the compromised account** (4624 success from the attacker IP) instead of all account entities, so only truly compromised accounts are proposed for disable.
- Add **auto-isolation** (NSG / Defender for Endpoint isolate) as an additional containment tier.
- Push incident summaries to a **Teams/Slack channel** alongside the email approval.
- Migrate to the unified **Microsoft Defender portal** ahead of the Sentinel portal retirement (March 31, 2027).

---

## Resume summary

> **Built a Microsoft Sentinel SOAR pipeline** (hand-written KQL detections → scheduled analytics rules → Logic App playbook → PowerShell runbooks on a Hybrid Runbook Worker) that **autonomously contains Active Directory brute-force and password-spray attacks**, cutting hands-on analyst containment from **~7.5 minutes to zero** by auto-blocking attacker IPs and **gating account disables behind email approval**, with least-privilege service-account design and protected-IP/account guardrails. Diagnosed Hybrid Worker job-queue latency as the primary delay and scoped a cloud-hosted-runbook fix to bring containment to seconds.


---

*Lab project by Joshua Bassey-Duke · University of Missouri, BSc Information Technology · CompTIA Security+ · Google Cybersecurity Certificate*
