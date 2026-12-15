# Tier 1 SOC Alert Triage Playbook

## 1. Brute-Force Authentication (`EventCode=4625`)
### Initial Triage
1. **Verify Source IP (`src_ip`):** Check internal IPAM/DDI records to determine if `src_ip` belongs to a known vulnerability scanner, jump host, or external WAN address.
2. **Check Reputation:** Query external source IPs against threat intelligence feeds (VirusTotal, AbuseIPDB) for known malicious infrastructure.
3. **Inspect Account Activity:** Review whether the targeted `user` account experienced a subsequent successful logon (`EventCode=4624`) from the same `src_ip` within 15 minutes.

### Benign Positive vs. True Positive
- **Benign Positive:** Service account with an expired cached password or misconfigured scheduled task on an internal server. Document and notify system owner to update credentials.
- **True Positive:** External IP or unauthorized workstation followed by `EventCode=4624` (compromised credentials).

### Containment & Escalation
- Block malicious external `src_ip` at the perimeter firewall/VPN gateway.
- Force password reset and revoke active sessions/tokens for any compromised account.
- Escalate to Tier 2 Incident Response with timeline, source IP, and affected hosts.

---

## 2. Unauthorized Privilege Escalation
### Initial Triage
1. **Change Management Check:** Cross-reference `user` and `host` against approved IT change tickets in the ticketing queue.
2. **Verify Initiating Actor:** Identify the parent process and subject account that executed the group modification.

### Containment & Escalation
- If no approved change request exists, immediately remove the unauthorized group membership, disable the initiating account, and isolate the host via EDR for forensic collection.

---

## 3. Off-Hours Account Activity (`EventCode=4624`)
### Initial Triage
1. **Role & Shift Verification:** Confirm whether `user` is on-call IT/security staff or works non-standard hours.
2. **Geographic & VPN Context:** Correlate with VPN gateway authentication logs to check for impossible travel or anomalous ASN/geolocation.
3. **Post-Logon Behavior:** Review subsequent process creation (`EventCode=4688` / Sysmon `EventCode=1`) for administrative reconnaissance (`whoami`, `net group`, PowerShell encoded commands).

---

## 4. Suspicious M365 Mailbox Forwarding Rule
### Initial Triage
1. **Inspect Rule Destination:** Check whether `ForwardTo` or `RedirectTo` targets an external domain outside the organization.
2. **Correlate Sign-In Logs:** Review Entra ID / Azure AD sign-in events for `UserId` around `_time` for legacy authentication protocols, MFA fatigue, or unfamiliar `ClientIP`.

### Containment & Escalation
- Remove the malicious inbox rule via Exchange Admin Center / PowerShell, revoke active Entra ID refresh tokens, reset user credentials, and audit sent emails for BEC/phishing activity.
