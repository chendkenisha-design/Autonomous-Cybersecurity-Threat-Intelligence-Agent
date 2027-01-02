Source: NIST
Document-ID: NIST-SP-800-61-CSF-2.0
URL: https://csrc.nist.gov/publications/detail/sp/800-61/rev-3/final

# NIST Cybersecurity Framework (CSF) 2.0 and Incident Response Guidance

## NIST CSF 2.0 Core Functions
The NIST Cybersecurity Framework 2.0 organizes defensive cybersecurity outcomes into six core functions: Govern (GV), Identify (ID), Protect (PR), Detect (DE), Respond (RS), and Recover (RC). SOC automation primarily supports Detect (continuous monitoring and adverse event analysis), Respond (incident analysis, mitigation, and reporting), and Recover (restoring impacted services safely).

## NIST SP 800-61 Incident Response Lifecycle
1. Preparation: Establish SOC playbooks, centralized logging, asset inventories, baseline traffic profiles, and communication trees before an incident occurs.
2. Detection and Analysis: Collect normalized telemetry, triage ML/SIEM alerts, correlate related events, validate true positives versus false positives, document scope and indicators of compromise (IOCs), and prioritize severity based on business impact and confidence.
3. Containment, Eradication, and Recovery: Select a containment strategy (short-term isolation or rate limiting before long-term remediation), preserve forensic evidence before wiping systems, remove malware or close exploited vulnerabilities, patch systems, reset compromised credentials, and validate normal operation before returning hosts to production.
4. Post-Incident Activity: Conduct blameless lessons-learned reviews, tune ML detection thresholds to reduce false positives, update playbooks, and record audit trails of all decisions and analyst approvals.

## Evidence Preservation and Human Oversight
Analysts must preserve raw logs, timestamps, flow metadata, and chain-of-custody records before performing disruptive containment. Automated systems should recommend actions and await authorized human approval before isolating critical infrastructure or blocking network subnets to avoid self-inflicted denial of service.
