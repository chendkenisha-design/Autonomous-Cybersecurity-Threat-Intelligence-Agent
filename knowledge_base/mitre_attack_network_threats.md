Source: MITRE ATT&CK
Document-ID: MITRE-ENT-NET-01
URL: https://attack.mitre.org/techniques/enterprise/

# MITRE ATT&CK Enterprise Techniques for Network Intrusion Detection

## T1498 - Network Denial of Service
Adversaries may perform Network Denial of Service (DoS/DDoS) attacks to degrade or block the availability of targeted resources to users. Network DoS can be performed by exhausting the network bandwidth services rely on (T1498.001 Direct Network Flood, T1498.002 Reflection Amplification). Key indicators include extreme forward packet rates, short inter-arrival times (IAT), asymmetric forward-to-backward packet ratios, and SYN flag floods targeting HTTP (80), HTTPS (443), or DNS (53).
Mitigations: Filter network traffic (M1037) using upstream DDoS protection, rate limiting, SYN cookies, and ingress filtering.

## T1499 - Endpoint Denial of Service
Adversaries target application or OS resources (HTTP slowloris, GoldenEye, Hulk DoS) to exhaust memory, CPU, or connection pools rather than pure network bandwidth. Indicators include repeated incomplete HTTP requests, unusually long flow durations with low bytes per second, or sustained connection spikes against a single web port.
Mitigations: Configure reverse-proxy request timeouts, connection limits per IP, and Web Application Firewall (WAF) rate limits (M1037).

## T1046 - Network Service Discovery
Adversaries attempt to get a listing of services running on remote hosts and local network infrastructure, including ports and protocols (PortScan). Typical network-flow signatures include very short flow durations, 1 to 3 forward packets per connection, SYN followed by immediate RST flags, and sequential or wide sweeps across destination ports from one source IP.
Mitigations: Network segmentation (M1030), disable unnecessary services (M1042), and monitor east-west scanning telemetry.

## T1110 - Brute Force
Adversaries use brute force techniques (FTP-Patator, SSH-Patator, password spraying, credential stuffing) to gain access to accounts when passwords are unknown or weak. Flow indicators include repeated bidirectional TCP sessions to SSH (port 22) or FTP (port 21) with consistent packet sizes, frequent RST teardowns, and sustained connection bursts.
Mitigations: Enforce Multi-Factor Authentication (M1032), account lockout policies (M1036), strong password policies (M1027), and IP throttling via fail2ban or firewall rules.

## T1190 - Exploit Public-Facing Application
Adversaries attempt to exploit weaknesses in internet-facing hosts, software, or web services (SQL Injection, Cross-Site Scripting, remote code execution, and Heartbleed CVE-2014-0160). Flow indicators include anomalous payload lengths to HTTP/HTTPS ports (80, 443, 8080) or malformed TLS heartbeat requests.
Mitigations: Patch promptly (M1051), deploy WAF rules, sanitize user inputs, use parameterized SQL queries, and enforce least privilege (M1026).

## T1071 - Application Layer Protocol (Botnet C2)
Adversaries communicate using common application layer protocols (HTTP, HTTPS, DNS) to blend command-and-control (C2) traffic with benign activity. Botnet flows often exhibit periodic beaconing with regular Flow IAT Mean, low variance in payload sizes, and repeated outbound connections to rare destinations.
Mitigations: Network intrusion prevention (M1031), DNS sinkholing, egress filtering, and anomaly monitoring for periodic beacons.

## T1021 - Remote Services (Lateral Movement / Infiltration)
After initial compromise, adversaries may use valid accounts and remote services (RDP, SMB, SSH, WinRM) to move laterally or conduct internal reconnaissance (Infiltration). Indicators include unusual east-west connections between workstations and sensitive servers outside maintenance windows.
Mitigations: Enforce Zero Trust segmentation, Privileged Access Management (M1026), and disable unneeded remote administration services.
