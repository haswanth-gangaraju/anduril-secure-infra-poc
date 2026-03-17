# anduril-secure-infra-poc

**Secure Infrastructure POC — Linux Hardening, TLS/PKI, SIEM, Compliance**

A Python proof-of-concept demonstrating defence-grade secure infrastructure controls aligned with Anduril Industries' Site Reliability Engineer role requirements. Implements CIS Benchmark / STIG / FIPS hardening checks, TLS/PKI certificate lifecycle management, network segmentation enforcement, and SIEM event correlation — patterns used in regulated, air-gapped, and edge-deployed environments.

---

## Modules

### `src/linux_hardening.py`
Simulates CIS Benchmark, STIG, and FIPS 140-2 hardening audit against Linux system profiles (Ubuntu / RHEL).

- **18 hardening checks** covering filesystem, authentication, network, logging, services, and crypto categories
- `LinuxHardeningAuditor` — runs all checks against a `SystemProfile` config dict
- `build_hardened_system()` — factory: fully hardened RHEL 8.9 host (≥90% compliance)
- `build_default_system()` — factory: stock Ubuntu 22.04 host (multiple critical failures)
- Compliance scoring, critical failure filtering, and per-category summaries

Key checks: SSH PermitRootLogin, SSH MaxAuthTries, IP forwarding, firewall active, auditd running, FIPS policy active, /etc/shadow permissions, GRUB bootloader password, and more.

### `src/network_security.py`
TLS/PKI certificate lifecycle management, stateful firewall rule evaluation, and VLAN segmentation enforcement.

- **PKI**: Three-tier hierarchy (Root CA → Intermediate CA → End-entity). Certificate issuance, revocation (CRL), expiry tracking with 30/14/7-day alerting, and health summary reporting
- **Firewall**: Priority-ordered `FirewallRuleSet` with default-deny posture. Per-rule hit counting and unused rule detection
- **VLAN segmentation**: `NetworkSegmentationPolicy` with a management/operational/payload/untrusted/restricted matrix. Compliance violation detection for prohibited inter-VLAN routing paths
- `build_defence_pki()`, `build_defence_firewall()`, `build_network_segmentation()` — pre-configured factory helpers

### `src/siem_monitor.py`
SIEM event ingestion, correlation rule evaluation, alert lifecycle management, and false-positive rate tracking.

- **8 correlation rules** covering SSH brute force, root login, privilege escalation, file integrity violations, compliance drift (FIPS), outbound untrusted connections, anomalous process execution, and audit log tampering
- `SIEMEngine` — ingests `SecurityEvent` objects, evaluates all matching rules within configurable time windows, deduplicates alerts per rule/host, and tracks hit counts
- Alert lifecycle: OPEN → INVESTIGATING → RESOLVED / FALSE_POSITIVE
- False-positive rate calculation and severity-filtered alert queries
- `build_defence_siem()` / `build_sample_events()` — factory helpers

---

## Test Coverage

```
tests/test_linux_hardening.py   — 37 tests
tests/test_network_security.py  — 60 tests
tests/test_siem_monitor.py      — 37 tests
Total: 134 tests
```

Run all tests:
```bash
pip install pytest
pytest tests/ -v
```

---

## Alignment with Anduril SRE Requirements

| JD Requirement | POC Demonstration |
|---|---|
| Linux security hardening (CIS, STIG, FIPS) | `linux_hardening.py` — 18-check audit engine, hardened vs default system comparison |
| Network security: TLS, PKI, firewalls, VLANs | `network_security.py` — PKI hierarchy, firewall rule evaluation, VLAN segmentation matrix |
| SIEM tooling | `siem_monitor.py` — correlation rules, alert triage, false-positive rate tracking |
| Regulated / air-gapped environments | Restricted network patterns, FIPS enforcement, compliance scoring |
| Scripting and automation | Pure Python simulation — no external dependencies beyond pytest |
| Ubuntu and RHEL | `SystemProfile` models both OS families; `build_hardened_system()` uses RHEL 8.9 |
| SC clearance environment patterns | STIG/CIS Level 2 checks, FIPS 140-2 enforcement, audit daemon validation |
