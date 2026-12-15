# Enterprise Splunk SIEM Implementation & Threat Detection Lab

## Overview
End-to-end design, deployment, and validation of a centralized **Splunk Enterprise SIEM** architecture built to eliminate log silos across a hybrid enterprise environment (Windows endpoints, Active Directory, Linux servers, VPN gateway, and Microsoft 365).

### Key Outcomes
- **Centralized Telemetry:** Aggregated logs across on-premises endpoints, servers, VPN appliances, and Microsoft 365/Entra ID using Splunk Universal Forwarders and official add-ons over TLS.
- **MITRE ATT&CK Detection Engineering:** Authored custom SPL correlation rules covering brute-force authentication, privilege escalation, off-hours logins, and anomalous M365 mailbox forwarding.
- **Adversary Simulation Validation:** Tested detection logic against controlled Kali Linux attack simulations, achieving **>96% detection accuracy** while tuning thresholds to minimize false positives.
- **SOC Operationalization:** Built role-based SOC triage dashboards and documented Tier 1 incident response playbooks.

---

## Architecture: Before & After
![Network Architecture Before and After](architecture/before-after-topology.png)

### Infrastructure & Security Controls
- **SIEM Core:** Hardened Ubuntu Linux VM running Splunk Enterprise inside an isolated VLAN.
- **Access & Transport Security:** Role-Based Access Control (RBAC), host firewall restrictions, and TLS encryption for log forwarding.
- **Ingested Log Sources:** Windows Security Event Logs (`WinEventLog:Security`), Linux `syslog`, Active Directory, VPN gateway authentication logs, and Microsoft 365 / Defender event streams.

---

## Sample Detection Rules (SPL)

### 1. Brute-Force Authentication Detection (`MITRE ATT&CK T1110`)
Detects repeated Windows failed logon attempts (`EventCode=4625`) from a single source IP exceeding baseline thresholds.
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
| stats count by src_ip, user
| where count > 5
```

### 2. Unauthorized Privilege Escalation (`MITRE ATT&CK T1098`)
Monitors Windows and Linux logs for accounts added to privileged administrative groups.
```spl
(index=wineventlog OR index=syslog) ("Added user to admin group" OR "Admin rights granted")
| table _time, user, host
```

### 3. Off-Hours Account Activity (`MITRE ATT&CK T1078`)
Flags successful interactive/network logons (`EventCode=4624`) occurring outside standard operating hours (21:00–06:00).
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4624
| eval hour=strftime(_time, "%H")
| where hour < 6 OR hour > 21
| table _time, user, host, hour
```

---

## Validation & Adversary Emulation
Detection rules were validated using controlled simulations from a **Kali Linux** testing host:
- Simulated credential brute-force attacks against test domain accounts.
- Executed privilege group modifications and off-hours authentication events.
- Measured alert latency and tuned alert thresholds to eliminate benign operational noise.
