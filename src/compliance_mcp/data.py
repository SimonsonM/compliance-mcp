# Control catalog. Titles and IDs follow the published frameworks. The one-line
# descriptions are my own plain-English summaries, written for search, not the
# official text. The cross-framework mappings are indicative (my reading of
# where each control lands), not the official NIST or CIS mapping documents;
# check those before you put anything in front of an auditor.
from __future__ import annotations

CSF_FUNCTIONS = {
    "GV": ("Govern", "Set and monitor the organization's cybersecurity risk strategy, expectations and policy."),
    "ID": ("Identify", "Understand current cybersecurity risk: assets, suppliers, threats, and where to improve."),
    "PR": ("Protect", "Safeguards that manage cybersecurity risk: access, training, data, platforms, resilience."),
    "DE": ("Detect", "Find and analyze possible attacks and compromises."),
    "RS": ("Respond", "Take action on a detected incident."),
    "RC": ("Recover", "Restore assets and operations affected by an incident."),
}

CSF_CATEGORIES = {
    "GV.OC": ("Organizational Context", "Mission, stakeholders, legal and regulatory requirements that shape cyber risk decisions."),
    "GV.RM": ("Risk Management Strategy", "Risk appetite, tolerance and priorities, agreed and used to make decisions."),
    "GV.RR": ("Roles, Responsibilities, and Authorities", "Who is accountable for cyber risk, with leadership ownership and resourcing."),
    "GV.PO": ("Policy", "Cybersecurity policy established, communicated, enforced and kept current."),
    "GV.OV": ("Oversight", "Results of the risk strategy are reviewed and used to adjust it."),
    "GV.SC": ("Cybersecurity Supply Chain Risk Management", "Supplier and third-party risk identified, assessed and managed across the relationship."),
    "ID.AM": ("Asset Management", "Inventory of hardware, software, services, data and systems, managed by importance."),
    "ID.RA": ("Risk Assessment", "Vulnerabilities, threats, likelihood and impact understood and prioritized."),
    "ID.IM": ("Improvement", "Lessons from assessments, exercises and incidents feed back into the program."),
    "PR.AA": ("Identity Management, Authentication, and Access Control", "Identities and credentials managed, users authenticated, least-privilege access enforced."),
    "PR.AT": ("Awareness and Training", "Staff get the security awareness and role-specific training they need."),
    "PR.DS": ("Data Security", "Data protected at rest, in transit and in use, plus backups, per its classification."),
    "PR.PS": ("Platform Security", "Hardware, software and services configured, patched, logged and maintained securely."),
    "PR.IR": ("Technology Infrastructure Resilience", "Architecture, capacity and redundancy that keep services available under stress."),
    "DE.CM": ("Continuous Monitoring", "Networks, systems, people and providers monitored for anomalies and indicators of compromise."),
    "DE.AE": ("Adverse Event Analysis", "Anomalies analyzed and correlated to spot and characterize incidents."),
    "RS.MA": ("Incident Management", "Incident response plan executed: triage, escalation, coordination."),
    "RS.AN": ("Incident Analysis", "Investigation to establish root cause, scope and evidence."),
    "RS.CO": ("Incident Response Reporting and Communication", "Stakeholders and authorities notified as required during response."),
    "RS.MI": ("Incident Mitigation", "Incidents contained and eradicated."),
    "RC.RP": ("Incident Recovery Plan Execution", "Restoration of systems and data, with integrity verified before return to service."),
    "RC.CO": ("Incident Recovery Communication", "Recovery status and public messaging coordinated."),
}

CIS_CONTROLS = {
    "CIS-1": ("Inventory and Control of Enterprise Assets", "Know every device on the network, including cloud and remote, so unmanaged ones can be found and removed.", ["ID.AM"]),
    "CIS-2": ("Inventory and Control of Software Assets", "Track installed software and allow only authorized, supported software to run.", ["ID.AM", "PR.PS"]),
    "CIS-3": ("Data Protection", "Classify, handle, retain, encrypt and dispose of data according to its sensitivity.", ["PR.DS", "ID.AM"]),
    "CIS-4": ("Secure Configuration of Enterprise Assets and Software", "Hardened baseline configurations for devices and software, kept under change control.", ["PR.PS"]),
    "CIS-5": ("Account Management", "Inventory of user, admin and service accounts; disable dormant accounts; unique credentials.", ["PR.AA"]),
    "CIS-6": ("Access Control Management", "Grant, change and revoke access by role; MFA for remote, admin and externally exposed access.", ["PR.AA"]),
    "CIS-7": ("Continuous Vulnerability Management", "Scan for and remediate vulnerabilities on a defined schedule, using threat intel to prioritize.", ["ID.RA", "PR.PS"]),
    "CIS-8": ("Audit Log Management", "Collect, retain and review logs that can detect, investigate and recover from attacks.", ["DE.CM", "PR.PS"]),
    "CIS-9": ("Email and Web Browser Protections", "Reduce phishing and drive-by risk through supported browsers, filtering and email security.", ["PR.PS", "DE.CM"]),
    "CIS-10": ("Malware Defenses", "Prevent and detect malicious software across enterprise assets.", ["DE.CM", "PR.PS"]),
    "CIS-11": ("Data Recovery", "Backups that are protected, tested and able to restore systems to a trusted state.", ["PR.DS", "RC.RP"]),
    "CIS-12": ("Network Infrastructure Management", "Keep network devices patched, securely configured and documented.", ["PR.IR", "PR.PS"]),
    "CIS-13": ("Network Monitoring and Defense", "Monitor network traffic and defend against threats across the infrastructure.", ["DE.CM", "DE.AE"]),
    "CIS-14": ("Security Awareness and Skills Training", "Train the workforce to recognize threats and handle data safely.", ["PR.AT"]),
    "CIS-15": ("Service Provider Management", "Evaluate and monitor providers that hold sensitive data or run critical systems.", ["GV.SC"]),
    "CIS-16": ("Application Software Security", "Secure development lifecycle for in-house and acquired software.", ["PR.PS"]),
    "CIS-17": ("Incident Response Management", "Plan, roles, communications and exercises for responding to incidents.", ["RS.MA", "RS.CO", "GV.RR"]),
    "CIS-18": ("Penetration Testing", "Test defenses by simulating attacker objectives and fix what's found.", ["ID.RA", "ID.IM"]),
}

NIST_80053_FAMILIES = {
    "AC": ("Access Control", "Who can access what: account management, least privilege, separation of duties, session controls.", ["PR.AA"]),
    "AT": ("Awareness and Training", "Security awareness and role-based training.", ["PR.AT"]),
    "AU": ("Audit and Accountability", "Event logging, log review, protection and retention.", ["DE.CM", "PR.PS"]),
    "CA": ("Assessment, Authorization, and Monitoring", "Control assessments, authorization to operate, continuous monitoring, POA&Ms.", ["ID.IM", "GV.OV"]),
    "CM": ("Configuration Management", "Baselines, change control, least functionality, component inventory.", ["PR.PS", "ID.AM"]),
    "CP": ("Contingency Planning", "Continuity plans, backups, alternate sites, recovery testing.", ["PR.IR", "RC.RP"]),
    "IA": ("Identification and Authentication", "Identifying and authenticating users and devices, MFA, authenticator management.", ["PR.AA"]),
    "IR": ("Incident Response", "Incident handling, monitoring, reporting and response planning.", ["RS.MA", "RS.AN", "RS.CO", "RS.MI"]),
    "MA": ("Maintenance", "Controlled, logged maintenance of systems, including remote maintenance.", ["PR.PS"]),
    "MP": ("Media Protection", "Access to, marking, transport and sanitization of media.", ["PR.DS"]),
    "PE": ("Physical and Environmental Protection", "Physical access to facilities and protection from environmental hazards.", ["PR.AA", "PR.IR"]),
    "PL": ("Planning", "Security and privacy plans, rules of behavior, architecture.", ["GV.PO"]),
    "PM": ("Program Management", "Organization-wide security program: strategy, roles, risk management, measures.", ["GV.RM", "GV.RR", "GV.OV"]),
    "PS": ("Personnel Security", "Screening, onboarding, termination and transfer of personnel.", ["GV.RR", "PR.AA"]),
    "PT": ("PII Processing and Transparency", "Authority, purpose and consent for processing personal data.", ["PR.DS", "GV.PO"]),
    "RA": ("Risk Assessment", "Risk assessments, vulnerability scanning, criticality analysis.", ["ID.RA"]),
    "SA": ("System and Services Acquisition", "Secure development and acquisition, supplier requirements.", ["GV.SC", "PR.PS"]),
    "SC": ("System and Communications Protection", "Boundary protection, encryption, network segmentation.", ["PR.DS", "PR.IR"]),
    "SI": ("System and Information Integrity", "Flaw remediation, malware protection, system monitoring.", ["DE.CM", "PR.PS"]),
    "SR": ("Supply Chain Risk Management", "Supply chain risk plans, supplier assessments, provenance.", ["GV.SC"]),
}


def build_index() -> dict[str, dict]:
    """Flatten everything into one id -> record dict."""
    idx: dict[str, dict] = {}
    for fid, (name, desc) in CSF_FUNCTIONS.items():
        idx[fid] = {"id": fid, "framework": "NIST CSF 2.0", "kind": "function", "title": name, "summary": desc, "maps_to": []}
    for cid, (name, desc) in CSF_CATEGORIES.items():
        idx[cid] = {"id": cid, "framework": "NIST CSF 2.0", "kind": "category", "title": name, "summary": desc,
                    "function": cid.split(".")[0], "maps_to": []}
    for cid, (name, desc, csf) in CIS_CONTROLS.items():
        idx[cid] = {"id": cid, "framework": "CIS Controls v8.1", "kind": "control", "title": name, "summary": desc, "maps_to": csf}
    for fam, (name, desc, csf) in NIST_80053_FAMILIES.items():
        idx[fam] = {"id": fam, "framework": "NIST SP 800-53 Rev. 5", "kind": "family", "title": name, "summary": desc, "maps_to": csf}
    # Reverse edges, so CSF categories point back at the CIS controls / 800-53 families that land on them.
    for rec in list(idx.values()):
        for target in rec["maps_to"]:
            if rec["framework"] != "NIST CSF 2.0":
                idx[target].setdefault("mapped_from", []).append(rec["id"])
    return idx
