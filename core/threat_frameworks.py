from __future__ import annotations

from collections import OrderedDict, defaultdict
from typing import Any, Dict, List, Tuple

from core import mitre_kb
from core.models import AttackScenario, AttackStep

KILL_CHAIN_PHASES = ("Reconnaissance", "Weaponization", "Delivery", "Exploitation", "Installation",
                     "Command and Control", "Actions on Objectives")
CSF_FUNCTIONS = ("Govern", "Identify", "Protect", "Detect", "Respond", "Recover")

FRAMEWORK_PROVENANCE: Dict[str, Dict[str, str]] = {
    "MITRE ATT&CK": {"basis": "Official terminology", "note": "Technique IDs, names and tactics follow ATT&CK Enterprise; descriptions and signatures are project-authored."},
    "Cyber Kill Chain": {"basis": "Project-defined mapping", "note": "Lockheed Martin publishes the 7 phases, not an ATT&CK crosswalk; this assignment is the project's."},
    "NIST CSF": {"basis": "Project-defined mapping", "note": "CSF 2.0 function/category names are official; linking them to attack behaviour is project guidance."},
    "NIST SP 800-53": {"basis": "Project-defined mapping", "note": "Control IDs/titles are from Rev.5; the selection per technique is curated by the project, not the official CTID mapping."},
    "ISO/IEC 27001": {"basis": "Project-defined mapping", "note": "Annex A (2022) references selected by the project; not a certification statement."},
    "OWASP Top 10": {"basis": "Project-defined mapping", "note": "Applied only to web/application-relevant techniques (2021 edition). Other techniques are intentionally not mapped."},
    "MITRE D3FEND": {"basis": "Project-defined mapping", "note": "Countermeasure names are D3FEND terms; associations are project-curated. Verify IDs at d3fend.mitre.org."},
    "Diamond Model": {"basis": "Derived", "note": "Adversary/Capability/Infrastructure/Victim are derived from the step and scenario fields; unknowns are shown as 'not observed'."},
}

_TACTIC_KILL_CHAIN = {
    "Reconnaissance": "Reconnaissance", "Resource Development": "Weaponization", "Initial Access": "Delivery",
    "Execution": "Exploitation", "Persistence": "Installation", "Privilege Escalation": "Exploitation",
    "Defense Evasion": "Installation", "Credential Access": "Actions on Objectives", "Discovery": "Actions on Objectives",
    "Lateral Movement": "Actions on Objectives", "Collection": "Actions on Objectives",
    "Command and Control": "Command and Control", "Exfiltration": "Actions on Objectives", "Impact": "Actions on Objectives",
}
_TECHNIQUE_KILL_CHAIN = {"T1190": "Exploitation", "T1189": "Exploitation", "T1195.002": "Delivery", "T1133": "Exploitation",
                         "T1078": "Exploitation", "T1078.004": "Exploitation", "T1105": "Installation", "T1219": "Installation"}

Ref = Tuple[str, str]  # (identifier, name)

_CSF: Dict[str, List[Tuple[str, str, str]]] = {
    "Reconnaissance": [("Identify", "ID.RA", "Risk Assessment"), ("Detect", "DE.CM", "Continuous Monitoring")],
    "Resource Development": [("Identify", "ID.RA", "Risk Assessment"), ("Govern", "GV.SC", "Cybersecurity Supply Chain Risk Management")],
    "Initial Access": [("Protect", "PR.AA", "Identity Management, Authentication, and Access Control"), ("Protect", "PR.AT", "Awareness and Training"), ("Detect", "DE.CM", "Continuous Monitoring")],
    "Execution": [("Protect", "PR.PS", "Platform Security"), ("Detect", "DE.AE", "Adverse Event Analysis")],
    "Persistence": [("Protect", "PR.PS", "Platform Security"), ("Detect", "DE.CM", "Continuous Monitoring")],
    "Privilege Escalation": [("Protect", "PR.AA", "Identity Management, Authentication, and Access Control"), ("Detect", "DE.AE", "Adverse Event Analysis")],
    "Defense Evasion": [("Detect", "DE.CM", "Continuous Monitoring"), ("Protect", "PR.PS", "Platform Security")],
    "Credential Access": [("Protect", "PR.AA", "Identity Management, Authentication, and Access Control"), ("Detect", "DE.AE", "Adverse Event Analysis")],
    "Discovery": [("Detect", "DE.CM", "Continuous Monitoring"), ("Respond", "RS.AN", "Incident Analysis")],
    "Lateral Movement": [("Protect", "PR.IR", "Technology Infrastructure Resilience"), ("Respond", "RS.MI", "Incident Mitigation")],
    "Collection": [("Protect", "PR.DS", "Data Security"), ("Detect", "DE.AE", "Adverse Event Analysis")],
    "Command and Control": [("Detect", "DE.CM", "Continuous Monitoring"), ("Respond", "RS.MI", "Incident Mitigation")],
    "Exfiltration": [("Protect", "PR.DS", "Data Security"), ("Respond", "RS.MA", "Incident Management"), ("Respond", "RS.CO", "Incident Response Reporting and Communication")],
    "Impact": [("Respond", "RS.MA", "Incident Management"), ("Recover", "RC.RP", "Incident Recovery Plan Execution"), ("Govern", "GV.RM", "Risk Management Strategy")],
}

_NIST_800_53_TACTIC: Dict[str, List[Ref]] = {
    "Reconnaissance": [("SI-4", "System Monitoring"), ("SC-7", "Boundary Protection")],
    "Resource Development": [("SR-3", "Supply Chain Controls and Processes"), ("SI-4", "System Monitoring")],
    "Initial Access": [("SI-2", "Flaw Remediation"), ("AT-2", "Literacy Training and Awareness"), ("SC-7", "Boundary Protection")],
    "Execution": [("CM-7", "Least Functionality"), ("SI-3", "Malicious Code Protection"), ("AU-2", "Event Logging")],
    "Persistence": [("CM-5", "Access Restrictions for Change"), ("CM-6", "Configuration Settings"), ("SI-7", "Software, Firmware, and Information Integrity")],
    "Privilege Escalation": [("AC-6", "Least Privilege"), ("SI-2", "Flaw Remediation")],
    "Defense Evasion": [("AU-9", "Protection of Audit Information"), ("SI-4", "System Monitoring"), ("CM-7", "Least Functionality")],
    "Credential Access": [("IA-5", "Authenticator Management"), ("AC-7", "Unsuccessful Logon Attempts"), ("AC-6", "Least Privilege")],
    "Discovery": [("SI-4", "System Monitoring"), ("AC-6", "Least Privilege")],
    "Lateral Movement": [("AC-4", "Information Flow Enforcement"), ("SC-7", "Boundary Protection"), ("AC-17", "Remote Access")],
    "Collection": [("AC-3", "Access Enforcement"), ("SC-28", "Protection of Information at Rest")],
    "Command and Control": [("SC-7", "Boundary Protection"), ("SI-4", "System Monitoring")],
    "Exfiltration": [("AC-4", "Information Flow Enforcement"), ("SC-7", "Boundary Protection"), ("SI-4", "System Monitoring")],
    "Impact": [("CP-9", "System Backup"), ("CP-10", "System Recovery and Reconstitution"), ("IR-4", "Incident Handling")],
}
_NIST_800_53_TECHNIQUE: Dict[str, List[Ref]] = {
    "T1110": [("AC-7", "Unsuccessful Logon Attempts"), ("IA-2", "Identification and Authentication (Organizational Users)")],
    "T1003.001": [("AC-6", "Least Privilege"), ("IA-5", "Authenticator Management"), ("SI-4", "System Monitoring")],
    "T1190": [("SI-2", "Flaw Remediation"), ("RA-5", "Vulnerability Monitoring and Scanning"), ("SI-10", "Information Input Validation")],
    "T1566.001": [("AT-2", "Literacy Training and Awareness"), ("SI-8", "Spam Protection")],
    "T1070.001": [("AU-9", "Protection of Audit Information"), ("AU-6", "Audit Record Review, Analysis, and Reporting")],
    "T1486": [("CP-9", "System Backup"), ("CP-10", "System Recovery and Reconstitution")],
    "T1490": [("CP-9", "System Backup"), ("CP-6", "Alternate Storage Site")],
}

_ISO_TACTIC: Dict[str, List[Ref]] = {
    "Reconnaissance": [("A.8.16", "Monitoring activities"), ("A.8.20", "Networks security")],
    "Resource Development": [("A.5.19", "Information security in supplier relationships"), ("A.5.7", "Threat intelligence")],
    "Initial Access": [("A.6.3", "Information security awareness, education and training"), ("A.8.8", "Management of technical vulnerabilities"), ("A.8.20", "Networks security")],
    "Execution": [("A.8.7", "Protection against malware"), ("A.8.19", "Installation of software on operational systems")],
    "Persistence": [("A.8.9", "Configuration management"), ("A.8.15", "Logging")],
    "Privilege Escalation": [("A.8.2", "Privileged access rights"), ("A.8.8", "Management of technical vulnerabilities")],
    "Defense Evasion": [("A.8.15", "Logging"), ("A.8.16", "Monitoring activities")],
    "Credential Access": [("A.5.17", "Authentication information"), ("A.8.5", "Secure authentication")],
    "Discovery": [("A.8.16", "Monitoring activities"), ("A.5.15", "Access control")],
    "Lateral Movement": [("A.8.22", "Segregation of networks"), ("A.5.15", "Access control")],
    "Collection": [("A.5.12", "Classification of information"), ("A.8.3", "Information access restriction")],
    "Command and Control": [("A.8.20", "Networks security"), ("A.8.23", "Web filtering")],
    "Exfiltration": [("A.8.12", "Data leakage prevention"), ("A.8.20", "Networks security")],
    "Impact": [("A.8.13", "Information backup"), ("A.5.26", "Response to information security incidents"), ("A.5.30", "ICT readiness for business continuity")],
}

_OWASP: Dict[str, List[Ref]] = {
    "T1190": [("A03:2021", "Injection"), ("A06:2021", "Vulnerable and Outdated Components"), ("A01:2021", "Broken Access Control")],
    "T1505.003": [("A08:2021", "Software and Data Integrity Failures"), ("A05:2021", "Security Misconfiguration")],
    "T1110": [("A07:2021", "Identification and Authentication Failures")], "T1110.003": [("A07:2021", "Identification and Authentication Failures")],
    "T1110.004": [("A07:2021", "Identification and Authentication Failures")], "T1078": [("A07:2021", "Identification and Authentication Failures")],
    "T1078.004": [("A07:2021", "Identification and Authentication Failures")], "T1539": [("A07:2021", "Identification and Authentication Failures")],
    "T1528": [("A01:2021", "Broken Access Control")], "T1195.002": [("A06:2021", "Vulnerable and Outdated Components"), ("A08:2021", "Software and Data Integrity Failures")],
}

_D3FEND_TACTIC: Dict[str, List[Ref]] = {
    "Reconnaissance": [("D3-NTA", "Network Traffic Analysis")], "Resource Development": [("D3-NTA", "Network Traffic Analysis")],
    "Initial Access": [("D3-MFA", "Multi-factor Authentication"), ("D3-ITF", "Inbound Traffic Filtering")],
    "Execution": [("D3-PSA", "Process Spawn Analysis"), ("D3-EAL", "Executable Allowlisting")],
    "Persistence": [("D3-SFA", "System File Analysis"), ("D3-ACH", "Application Configuration Hardening")],
    "Privilege Escalation": [("D3-UAP", "User Account Permissions"), ("D3-PSA", "Process Spawn Analysis")],
    "Defense Evasion": [("D3-PA", "Process Analysis"), ("D3-SFA", "System File Analysis")],
    "Credential Access": [("D3-CH", "Credential Hardening"), ("D3-MFA", "Multi-factor Authentication")],
    "Discovery": [("D3-UBA", "User Behavior Analysis"), ("D3-PA", "Process Analysis")],
    "Lateral Movement": [("D3-NI", "Network Isolation"), ("D3-UAP", "User Account Permissions")],
    "Collection": [("D3-FA", "File Analysis"), ("D3-LFP", "Local File Permissions")],
    "Command and Control": [("D3-NTA", "Network Traffic Analysis"), ("D3-OTF", "Outbound Traffic Filtering")],
    "Exfiltration": [("D3-OTF", "Outbound Traffic Filtering"), ("D3-NTA", "Network Traffic Analysis")],
    "Impact": [("D3-FA", "File Analysis"), ("D3-PA", "Process Analysis")],
}
_D3FEND_TECHNIQUE: Dict[str, List[Ref]] = {
    "T1071.004": [("D3-DNSTA", "DNS Traffic Analysis"), ("D3-OTF", "Outbound Traffic Filtering")],
    "T1003.001": [("D3-CH", "Credential Hardening"), ("D3-PA", "Process Analysis")],
    "T1021.002": [("D3-NI", "Network Isolation"), ("D3-UAP", "User Account Permissions")],
}

_RECOMMENDATIONS: Dict[str, List[str]] = {
    "Reconnaissance": ["Alert on repeated scanning and probing against internet-facing assets; block or rate-limit persistent sources."],
    "Resource Development": ["Monitor for look-alike domains and brand abuse; feed findings into email and web filtering."],
    "Initial Access": ["Patch and restrict internet-facing applications, enforce MFA on remote access, and reinforce phishing awareness and mail filtering."],
    "Execution": ["Enable PowerShell script-block and module logging, constrain script interpreters, and alert on Office applications spawning shells."],
    "Persistence": ["Audit autoruns, services, scheduled tasks and new local accounts; alert on changes outside change windows."],
    "Privilege Escalation": ["Apply least privilege, patch local privilege-escalation flaws and monitor group-membership changes."],
    "Defense Evasion": ["Protect security tooling and audit logs from tampering; forward logs off-host in near real time."],
    "Credential Access": ["Protect LSASS (credential guard / RunAsPPL), enforce strong and unique credentials with MFA, rotate service-account secrets and alert on lockout bursts."],
    "Discovery": ["Baseline administrative reconnaissance commands and alert on unusual enumeration by non-admin users."],
    "Lateral Movement": ["Segment the network, restrict admin shares and remote-execution tools, and use tiered administration."],
    "Collection": ["Restrict access to sensitive file shares, monitor bulk reads and archive creation in staging locations."],
    "Command and Control": ["Inspect egress traffic (TLS, DNS), block newly observed destinations and investigate periodic beacon patterns."],
    "Exfiltration": ["Apply egress filtering and data-loss prevention, and alert on large outbound transfers to unapproved cloud storage."],
    "Impact": ["Maintain offline, immutable backups; test restores; protect backup infrastructure and prepare an incident-response playbook."],
}
_TECHNIQUE_RECOMMENDATIONS: Dict[str, str] = {
    "T1110": "Enforce account-lockout or throttling and alert on failed-logon bursts followed by a success.",
    "T1190": "Prioritise patching and WAF/virtual patching for the exposed application named in the evidence.",
    "T1505.003": "Scan web roots for unexpected scripts and restrict web-server process child-process creation.",
    "T1490": "Alert on shadow-copy and backup-catalog deletion commands; isolate affected hosts immediately.",
    "T1486": "Isolate affected hosts, preserve volatile evidence and invoke the ransomware response playbook.",
    "T1070.001": "Treat log clearing as high priority; confirm logs were forwarded off-host before the clear.",
    "T1558.003": "Use long random passwords or gMSA for service accounts and prefer AES Kerberos encryption.",
}
RECOMMENDATION_DISCLAIMER = ("Recommendations are generated from the observed techniques and mapped defensive context. "
                             "They reduce risk but are not guaranteed to prevent or stop an attack.")


class MultiFrameworkMapper:
    """Maps steps and scenarios onto the 8 supported frameworks."""

    def map_step(self, step: AttackStep, scenario: AttackScenario) -> Dict[str, Any]:
        technique = mitre_kb.get_technique(step.technique_id)
        tactic = step.tactic
        kill_phase = _TECHNIQUE_KILL_CHAIN.get(step.technique_id) or (
            "Delivery" if step.technique_id.startswith("T1566") else _TACTIC_KILL_CHAIN.get(tactic, "Actions on Objectives"))
        base_id = step.technique_id.split(".")[0]
        lookup = lambda table, default: table.get(step.technique_id) or table.get(base_id) or default  # noqa: E731
        return {
            "step_number": step.step_number,
            "mitre_attack": {"technique_id": step.technique_id, "technique": step.matched_technique, "tactic": tactic,
                             "description": technique.description if technique else step.description,
                             "estimated_risk_score": technique.estimated_risk_score if technique else None},
            "kill_chain": {"phase": kill_phase},
            "nist_csf": [{"function": f, "category_id": cid, "category": name} for f, cid, name in _CSF.get(tactic, [])],
            "nist_800_53": [{"id": i, "name": n} for i, n in lookup(_NIST_800_53_TECHNIQUE, _NIST_800_53_TACTIC.get(tactic, []))],
            "iso_27001": [{"id": i, "name": n} for i, n in _ISO_TACTIC.get(tactic, [])],
            "owasp": [{"id": i, "name": n} for i, n in lookup(_OWASP, [])],
            "d3fend": [{"id": i, "name": n} for i, n in lookup(_D3FEND_TECHNIQUE, _D3FEND_TACTIC.get(tactic, []))],
            "diamond": self._diamond(step, scenario),
        }

    @staticmethod
    def _diamond(step: AttackStep, scenario: AttackScenario) -> Dict[str, str]:
        unknown = "not observed"
        infrastructure = ", ".join(v for v in (step.source_ip, step.destination_ip) if v) or unknown
        victim_parts = [v for v in (step.hostname, step.username) if v]
        victim = " / ".join(victim_parts) if victim_parts else f"{scenario.target_sector} organisation"
        return {"adversary": scenario.threat_actor, "capability": f"{step.technique_id} {step.matched_technique}",
                "infrastructure": infrastructure, "victim": victim}

    def map_scenario(self, scenario: AttackScenario) -> Dict[str, Any]:
        steps = [self.map_step(step, scenario) for step in scenario.chain_steps]
        return {"scenario_id": scenario.scenario_id, "provenance": FRAMEWORK_PROVENANCE, "steps": steps,
                "summary": self._summarise(steps), "recommendations": self.recommendations(scenario),
                "recommendation_disclaimer": RECOMMENDATION_DISCLAIMER}

    @staticmethod
    def _summarise(steps: List[Dict[str, Any]]) -> Dict[str, Any]:
        kill_chain = OrderedDict((phase, 0) for phase in KILL_CHAIN_PHASES)
        csf = OrderedDict((function, 0) for function in CSF_FUNCTIONS)
        tactics: Dict[str, int] = defaultdict(int)
        controls: Dict[str, Dict[str, Any]] = {}
        iso: Dict[str, Dict[str, Any]] = {}
        owasp: Dict[str, Dict[str, Any]] = {}
        d3fend: Dict[str, Dict[str, Any]] = {}
        for item in steps:
            kill_chain[item["kill_chain"]["phase"]] += 1
            tactics[item["mitre_attack"]["tactic"]] += 1
            for function in {entry["function"] for entry in item["nist_csf"]}:
                csf[function] += 1
            for key, table in (("nist_800_53", controls), ("iso_27001", iso), ("owasp", owasp), ("d3fend", d3fend)):
                for ref in item[key]:
                    entry = table.setdefault(ref["id"], {"name": ref["name"], "steps": []})
                    entry["steps"].append(item["step_number"])
        return {"mitre_tactic_counts": dict(tactics), "kill_chain_counts": dict(kill_chain), "csf_function_counts": dict(csf),
                "nist_800_53": controls, "iso_27001": iso, "owasp": owasp, "d3fend": d3fend,
                "owasp_note": "No step is web/application-relevant; OWASP mapping intentionally empty." if not owasp else ""}

    def recommendations(self, scenario: AttackScenario) -> List[Dict[str, Any]]:
        collected: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        for step in scenario.chain_steps:
            texts = [_TECHNIQUE_RECOMMENDATIONS[step.technique_id]] if step.technique_id in _TECHNIQUE_RECOMMENDATIONS else []
            texts += _RECOMMENDATIONS.get(step.tactic, [])
            for text in texts:
                entry = collected.setdefault(text, {"recommendation": text, "tactic": step.tactic, "addresses": []})
                if step.technique_id not in entry["addresses"]:
                    entry["addresses"].append(step.technique_id)
        return list(collected.values())
