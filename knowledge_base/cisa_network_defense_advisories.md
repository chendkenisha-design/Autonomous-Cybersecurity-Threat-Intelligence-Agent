Source: CISA
Document-ID: CISA-DEF-ADV-01
URL: https://www.cisa.gov/cybersecurity-advisories

# CISA Defensive Network Security Advisories and Best Practices

## Defending Against DoS and DDoS Attacks
CISA recommends maintaining an incident response plan with ISP/upstream scrubbing providers, deploying rate limiting and SYN flood protections at network perimeters, monitoring bandwidth and connection-state utilization baselines, and documenting offending source IPs for authorized upstream blocking.

## Defending Against Brute Force and Credential Attacks
Enforce phishing-resistant Multi-Factor Authentication (MFA) on all remote access services (SSH, VPN, RDP, web portals). Disable password-only SSH authentication in favor of key-based authentication. Apply progressive lockout delays, monitor repeated failed logins, and review accounts against Known Exploited Vulnerabilities (KEV) guidance.

## Defending Against Web Application Exploits and Heartbleed (CVE-2014-0160)
Maintain up-to-date vulnerability scanning and prioritize patching vulnerabilities listed in the CISA KEV catalog. For Heartbleed (CVE-2014-0160), upgrade OpenSSL to patched releases, revoke and reissue TLS private keys and certificates, and invalidate existing session tokens. Protect web applications with parameterized queries, strict output encoding, Content Security Policy (CSP), and WAF monitoring.

## Defending Against Botnets and Internal Reconnaissance
Restrict unnecessary outbound traffic via egress allowlisting, monitor DNS queries for high-entropy or newly registered domains, isolate infected endpoints onto a quarantine VLAN pending forensic review, and regularly audit firewall rules to minimize lateral-movement attack surface.
