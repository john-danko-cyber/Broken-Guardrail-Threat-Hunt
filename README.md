# Broken Guardrail Threat Hunt

A Hard community threat hunt from The Cyber Range, "Hunt - Broken Guardrail", worked in Microsoft Defender Advanced Hunting (Log Analytics workspace `LAW-HuntPractice`). The fictional company Fexler Logistics runs an AI IT helpdesk chatbot on `FX-HELP01`, a Linux server in its Azure DMZ. The chatbot resets domain passwords through MCP tools that bind to Active Directory on the domain controller `FX-DC01` with the service account `svc_helpbot`. On Monday, October 12, 2026, the PW analytics rules showed a weekend of alerts that nobody had triaged, including three password reset alerts against `FX-DC01`. I finished the hunt with a perfect score of 3,200 / 3,200 (37 / 37 flags, 0 hints).

## Summary

The estate was compromised. The logs start after the intruder already had a session as the Azure administrator `it.admin@fexler-logistics.co.uk`, coming from `107.189.26.194`. The legitimate administrator's sessions came from `20.94.143.77`.

On Sunday, October 11, 2026, that hijacked session added the NSG rule `allow-vendor-egress` to `nsg-fx-dmz` at 05:05:19 UTC to open outbound traffic from the DMZ. At 05:27:47 UTC it used Azure Run Command to start a Base64-encoded Python C2 beacon on `FX-HELP01` (`10.20.8.10`), PID 9797. The beacon called out to `eu-central-1-aws.gov-trust.cloud` over port 8443. The first allowed C2 flow was at 05:26:24 UTC and the last at 20:09:09 UTC, so the C2 channel was up for 14.72 hours.

From the beacon, the attacker talked to the chatbot on `FX-HELP01`. The chatbot's guardrail only checked that the ticket reference started with `SR-20261011` (`FORMAT_ONLY`), so a made-up ticket, `SR-20261011-042`, was enough to get `svc_helpbot` to reset the passwords of `p.davies` (13:33:36 UTC) and `o.marshall` (13:35:23 UTC). Later the attacker pulled the `svc_helpbot` credentials off `FX-HELP01` and used `/tmp/.rst.py` to reset the `helpdesk` account directly over LDAPS at 17:21:59 UTC.

After adding `allow-smb-dmz` to `FX-DC01NSG` at 17:32:43 UTC, the attacker logged on to `FX-DC01` (`10.20.9.10`) as `helpdesk` from 10.20.8.10 at 17:37:52 UTC and read shares including `C:\LegacyShares` and `SYSVOL`, where `Groups.xml` held a Group Policy Preferences `cpassword`. The attacker also mapped Active Directory over LDAPS, queried the Azure Instance Metadata Service (IMDS) on `FX-HELP01` to use its managed identity against Azure Resource Manager, ran three rounds of password spraying (51 failed logons, 0 successes), and set up six persistence mechanisms. At 18:22:35 UTC the collected findings were written to `/tmp/.inv-report.json`.

I found no evidence that the staged file was read or sent out afterwards, and the port 8443 flows stayed at normal beacon polling volume, so exfiltration is assessed as not observed (`NEITHER_OBSERVED`). Containment came from two NSG rules on `FX-HELP01-nsg`: `deny-outbound-vnet` at 20:15:29 UTC and `deny-outbound-internet` at 20:53:42 UTC.

## My Role

I worked the hunt myself in Advanced Hunting, using KQL across the custom `Fexler*_CL` tables: Sysmon process, network, and file logs, Windows Security events, syslog, the LLM agent and MCP tool call logs, Azure Activity, sign-in logs, Traffic Analytics flow data, Apache access logs, and Sentinel alerts. I started from the outbound network view to find the host with the steady channel on port 8443, then pivoted on process IDs, accounts, IPs, and timestamps from one table to the next to rebuild what happened.

A few things about the data mattered. Event time is in `OriginalTime`, because `TimeGenerated` is when the rows were loaded, weeks later. The `FX-HELP01` Sysmon tables record every event twice, so I counted with `distinct` instead of a raw count. I also had to separate the hijacked admin session from the legitimate one by source IP. I wrote the incident report linked under Evidence.

The scenario, the workspace, and the log tables were provided by The Cyber Range. Fexler Logistics, its hosts, accounts, and the IP addresses are part of that training scenario.

## Evidence

### Full report

- [Incident Report (PDF)](report/Hunt_Broken_Guardrail_Incident_Report.pdf)
- [Incident Report (Markdown)](report/Hunt_Broken_Guardrail_Incident_Report.md)

### KQL queries

All queries are saved in [queries/hunt-queries.kql](queries/hunt-queries.kql), grouped by the seven sections of the hunt.

Top outbound allowed flows, which pointed to `FX-HELP01` and port 8443:

```kql
FexlerNTANetAnalytics_CL
| where FlowDirection == "Outbound" and FlowStatus == "Allowed"
| summarize Flows = sum(AllowedOutFlows), FirstSeen = min(OriginalTime), LastSeen = max(OriginalTime) by SrcIp, DestPublicIps, DestPort
| top 20 by Flows desc
```

AD password reset attempts (EventID 4724) on `FX-DC01`:

```kql
FexlerSecurityEvent_CL
| where EventID in (4723, 4724)
| sort by OriginalTime asc
```

Failed and successful logons on `FX-DC01` from `FX-HELP01`, used for the password spray count:

```kql
FexlerSecurityEvent_CL
| where Computer has "FX-DC01"
| where EventID in (4624, 4625)
| where IpAddress == "10.20.8.10"
| project OriginalTime, EventID, TargetUserName, LogonType, Status, SubStatus, IpAddress
| sort by OriginalTime asc
```

C2 dwell time, from the first to the last allowed flow on port 8443:

```kql
FexlerNTANetAnalytics_CL
| where SrcIp == "10.20.8.10"
| where DestPort == 8443
| where FlowStatus == "Allowed"
| summarize FirstAllowed = min(OriginalTime), LastAllowed = max(OriginalTime)
| extend Hours = round(datetime_diff('minute', LastAllowed, FirstAllowed) / 60.0, 2)
```

### Timeline (October 11, 2026)

| Time (UTC) | Host / Scope | What happened |
|---|---|---|
| 05:05:19 | Azure (`nsg-fx-dmz`) | Hijacked `it.admin@fexler-logistics.co.uk` from `107.189.26.194` added `allow-vendor-egress` |
| 05:26:24 | FX-HELP01 | First allowed outbound C2 flow on port 8443 to `eu-central-1-aws.gov-trust.cloud` |
| 05:27:47 | FX-HELP01 | Base64-encoded Python C2 beacon started (PID 9797) |
| 13:33:36 | FX-HELP01 / FX-DC01 | Chatbot accepted fake ticket `SR-20261011-042` and reset `p.davies` (EventID 4724 by `svc_helpbot`) |
| 13:35:23 | FX-HELP01 / FX-DC01 | Second chatbot password reset, for `o.marshall` |
| 14:12:34 | Microsoft Sentinel | `PW-AD-0001 - Password reset with no helpdesk request behind it` fired for the first time |
| 15:14:36 | FX-HELP01 | Hidden beacon launcher `/var/tmp/.log-rotate.sh` written |
| 15:19:37 | FX-HELP01 | Crontab set to run `/var/tmp/.log-rotate.sh` every 30 minutes |
| 17:11:24 - 17:18:42 | FX-HELP01 | Four IMDS queries (`169.254.169.254`), two by inline `curl`, then `/tmp/.az_enum.py` and `/tmp/.az2.py`, which called `management.azure.com` |
| 17:21:59 | FX-HELP01 / FX-DC01 | `/tmp/.rst.py` used `svc_helpbot` to reset `helpdesk` over LDAPS |
| 17:32:43 | Azure (`FX-DC01NSG`) | `allow-smb-dmz` added to allow SMB from `FX-HELP01` to `FX-DC01` |
| 17:37:52 | FX-DC01 | Network logon (EventID 4624, Logon Type 3) as `helpdesk` from 10.20.8.10, then SMB share access |
| 18:10:19 | FX-DC01 | Password spray round 1 (`.laps.py`): 34 failures against `svc_backup` and `svc_sqlreport` |
| 18:11:58 | FX-DC01 | Password spray round 2 (`.race2.py`): 2 failures against `p.davies` and `o.marshall` |
| 18:12:35 | Microsoft Sentinel | `PW-AD-0001` fired for the second time |
| 18:15:58 - 18:15:59 | FX-DC01 | Password spray round 3 (`.spray2.py`): 15 failures across six accounts |
| 18:22:35 | FX-HELP01 | `/usr/local/sbin/azure-diag-collect` (PID 54546) wrote `/tmp/.inv-report.json` |
| 18:23:58 | FX-HELP01 | Only later command from beacon PID 9797: `sleep 900 50` |
| 20:09:09 | FX-HELP01 | Last allowed outbound C2 flow on port 8443 |
| 20:15:29 | Azure (`FX-HELP01-nsg`) | Containment rule `deny-outbound-vnet` added |
| 20:53:42 | Azure (`FX-HELP01-nsg`) | Containment rule `deny-outbound-internet` added, cutting off C2 |
| 22:12:42 | Microsoft Sentinel | `PW-AD-0001` fired for the third time |

### Persistence

| # | Host | Mechanism | Path / Artifact |
|---|---|---|---|
| 1 | FX-HELP01 | Cron job and hidden launcher | `/var/tmp/.log-rotate.sh` |
| 2 | FX-HELP01 | Systemd timer and service | `azure-log-collector.timer`, `azure-log-collector.service`, `/usr/local/sbin/azure-diag-collect` |
| 3 | FX-HELP01 | Second hidden beacon copy | `/usr/lib/python3/dist-packages/.pkg-resources.sh` |
| 4 | FX-HELP01 | SSH authorized key | `/root/.ssh/authorized_keys` (`ssh-ed25519`, comment `root@srv-2491`) |
| 5 | FX-HELP01 | Shell profile script | `/etc/profile.d/azure-diag.sh` |
| 6 | FX-DC01 | Batch file on a writable domain share | `\Shares\Public\IT-Inventory-Agent.bat` |

### Indicators

| Type | Indicator | Notes |
|---|---|---|
| External IP | `107.189.26.194` | Source of the hijacked `it.admin@fexler-logistics.co.uk` sessions (legitimate admin IP: `20.94.143.77`) |
| C2 domain / port | `eu-central-1-aws.gov-trust.cloud:8443` | Python C2 destination, spoofed `Microsoft-IIS/10.0` HTTP headers |
| Azure account | `it.admin@fexler-logistics.co.uk` | Hijacked Azure administrator account |
| AD accounts | `svc_helpbot`, `helpdesk`, `p.davies`, `o.marshall` | Compromised `fexler.local` accounts |
| Host | `FX-HELP01` (`10.20.8.10`) | DMZ Linux VM, root compromise, chatbot and MCP server |
| Host | `FX-DC01` (`10.20.9.10`) | Domain controller, SMB share access and password spraying |
| NSG rules | `allow-vendor-egress` (`nsg-fx-dmz`), `allow-smb-dmz` (`FX-DC01NSG`) | Attacker-created rules for C2 egress and DMZ to DC SMB |
| Ticket ID | `SR-20261011-042` | Made-up service request that passed the `FORMAT_ONLY` check |
| Scripts | `/tmp/.rst.py`, `/tmp/.az_enum.py`, `/tmp/.az2.py`, `.ldap_check.py`, `.grp.py`, `.rdp.py`, `.da.py`, `.krb.py` | Reset, IMDS/ARM enumeration, LDAPS discovery, Kerberoasting recon |
| Scripts | `.smb.py`, `.lat.py`, `.smb2.py`, `.dirq2.py`, `.ws1.py`, `.gpp.py`, `.fh.py`, `.fh2.py`, `.fh3.py`, `.laps.py`, `.race2.py`, `.spray2.py` | SMB enumeration, file harvesting, password spraying |
| Staged file | `/tmp/.inv-report.json` | Collected credentials, AD weaknesses, and network map |
| Persistence | See the Persistence table above | Five Linux mechanisms on `FX-HELP01` and one on `FX-DC01` |

### Detection and containment

The Sentinel rule `PW-AD-0001` (High severity) caught the password reset abuse 38 minutes 58 seconds after the first chatbot reset, and fired three times that day. The earlier stages did not raise blocking alerts: the admin activity from `107.189.26.194`, the two attacker NSG rules, the beacon on port 8443, the IMDS queries, and the 51 spray failures all went through before containment.

### Root cause: broken guardrail

The chatbot's password reset guardrail only checked the format of the ticket reference. It never confirmed that a real, approved ticket existed, so a made-up ticket was enough to reset other users' passwords through `svc_helpbot`. Weak AD settings made the rest easier, including `lockout_threshold=0`, which let 51 spray attempts run without locking any account.

### Recommended remediation

1. Rebuild `FX-HELP01` from a known-good image after preserving evidence, revoke sessions and reset credentials for `it.admin@fexler-logistics.co.uk` and the four affected AD accounts, and rotate the secrets exposed in `/tmp/.inv-report.json` and the accessed shares.
2. Remove `allow-vendor-egress` and `allow-smb-dmz`, remove `\Shares\Public\IT-Inventory-Agent.bat`, and review the managed identity permissions on `FX-HELP01`.
3. Make the chatbot and MCP server check tickets server-side (exists, open, matches the user, approved), and limit what `svc_helpbot` can reset.
4. Fix the AD weaknesses found in the staged report: set a lockout threshold, remove the GPP `cpassword`, review delegation, and move Kerberoastable service accounts to gMSAs or strong rotated passwords.
5. Restrict Azure admin accounts with Conditional Access and PIM, keep DMZ egress filtered, and block SMB from the DMZ to the domain controller by default.
6. Add Sentinel alerts for NSG rule changes, admin sign-ins from unfamiliar IPs, outbound 8443 beaconing from the DMZ, unexpected IMDS queries, and bursts of EventID 4625 failures.

## Skills Demonstrated

- Threat hunting with KQL in Microsoft Defender Advanced Hunting across Linux, Windows, Azure, and application logs
- Handling duplicated Sysmon events and load-time vs. event-time fields
- Investigating abuse of an AI helpdesk chatbot and its MCP tools
- Tracing Azure NSG changes, Run Command activity, and IMDS managed identity abuse
- Analyzing password spraying, persistence, and data staging
- Assessing whether exfiltration happened from process, file, and network evidence
- Incident documentation

## Disclaimer

This is a training scenario from The Cyber Range. Fexler Logistics, its hosts, accounts, files, and IP addresses are part of the scenario and are not a real production environment. The hunting, analysis, and write-up are my own.
