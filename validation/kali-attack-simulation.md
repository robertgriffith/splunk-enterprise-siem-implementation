# Adversary Emulation & Detection Validation

All custom SPL correlation rules were validated in a controlled lab environment using a **Kali Linux** testing host prior to production operationalization.

| Test ID | Attack Scenario | MITRE ATT&CK | Simulation Method (Kali Linux) | Expected Alert | Validation Result |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SIM-01** | Credential Brute-Force | `T1110` | Automated failed SMB/RDP authentication attempts (`>5` failures) against domain test account | Brute-Force Authentication Detection | **Triggered** within 60s; tuned threshold to eliminate single-typo noise |
| **SIM-02** | Privilege Escalation | `T1098` | Added test user account to local/domain Administrators group | Unauthorized Privilege Escalation | **Triggered**; verified host and user attribution fields |
| **SIM-03** | Off-Hours Logon | `T1078` | Authenticated interactive session initiated at 02:15 local time | Off-Hours Account Activity | **Triggered**; added service account allowlist to prevent scheduled-task false positives |
| **SIM-04** | Cloud Email Exfiltration | `T1114.003` | Created external forwarding inbox rule on test M365 mailbox | Suspicious M365 Mailbox Forwarding | **Triggered** via O365 Management Activity API ingestion |

### Key Tuning Outcomes
- Achieved **>96% detection accuracy** across simulated test cases[cite: 1].
- Reduced false-positive volume by filtering known scheduled-task service accounts from off-hours authentication alerts and enforcing a `count > 5` threshold on failed logons[cite: 1].
