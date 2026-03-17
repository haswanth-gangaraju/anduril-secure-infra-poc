"""
Network security management module.

Simulates TLS/PKI certificate management, firewall rule enforcement,
and VLAN segmentation as used in defence-grade and regulated infrastructure.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Dict, List, Optional, Tuple


class CertStatus(str, Enum):
    VALID = "valid"
    EXPIRED = "expired"
    EXPIRING_SOON = "expiring_soon"
    REVOKED = "revoked"


class FirewallAction(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    DROP = "drop"
    LOG = "log"


class VLANPurpose(str, Enum):
    MANAGEMENT = "management"
    OPERATIONAL = "operational"
    PAYLOAD = "payload"
    UNTRUSTED = "untrusted"
    RESTRICTED = "restricted"


# ---------------------------------------------------------------------------
# TLS / PKI
# ---------------------------------------------------------------------------

@dataclass
class TLSCertificate:
    """Represents a TLS certificate in a PKI hierarchy."""

    serial: str
    common_name: str
    issuer: str
    subject_alt_names: List[str]
    not_before: datetime
    not_after: datetime
    key_algorithm: str = "RSA-4096"
    signature_algorithm: str = "SHA-256"
    is_ca: bool = False
    is_revoked: bool = False
    fingerprint: Optional[str] = None

    def __post_init__(self) -> None:
        if self.fingerprint is None:
            raw = f"{self.serial}:{self.common_name}:{self.not_after.isoformat()}"
            self.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:16]

    @property
    def days_until_expiry(self) -> int:
        return (self.not_after - datetime.utcnow()).days

    @property
    def status(self) -> CertStatus:
        if self.is_revoked:
            return CertStatus.REVOKED
        now = datetime.utcnow()
        if now > self.not_after:
            return CertStatus.EXPIRED
        if self.days_until_expiry <= 30:
            return CertStatus.EXPIRING_SOON
        return CertStatus.VALID

    def to_dict(self) -> dict:
        return {
            "serial": self.serial,
            "common_name": self.common_name,
            "issuer": self.issuer,
            "status": self.status.value,
            "days_until_expiry": self.days_until_expiry,
            "key_algorithm": self.key_algorithm,
            "signature_algorithm": self.signature_algorithm,
            "is_ca": self.is_ca,
            "fingerprint": self.fingerprint,
        }


@dataclass
class PKIHierarchy:
    """Represents a three-tier PKI: Root CA → Intermediate CA → End-entity."""

    name: str
    root_ca: TLSCertificate
    intermediate_cas: List[TLSCertificate] = field(default_factory=list)
    end_entity_certs: List[TLSCertificate] = field(default_factory=list)
    revocation_list: List[str] = field(default_factory=list)  # serial numbers

    def issue_cert(self, cert: TLSCertificate) -> None:
        """Register a new end-entity cert under this hierarchy."""
        self.end_entity_certs.append(cert)

    def revoke(self, serial: str) -> bool:
        """Revoke a certificate by serial number."""
        for cert in self.end_entity_certs:
            if cert.serial == serial:
                cert.is_revoked = True
                self.revocation_list.append(serial)
                return True
        return False

    def expiring_within(self, days: int = 30) -> List[TLSCertificate]:
        """Return certs expiring within the given number of days (not expired/revoked)."""
        return [
            c for c in self.end_entity_certs
            if c.status not in (CertStatus.EXPIRED, CertStatus.REVOKED)
            and 0 <= c.days_until_expiry <= days
        ]

    def expired_certs(self) -> List[TLSCertificate]:
        return [c for c in self.end_entity_certs if c.status == CertStatus.EXPIRED]

    def health_summary(self) -> dict:
        total = len(self.end_entity_certs)
        valid = sum(1 for c in self.end_entity_certs if c.status == CertStatus.VALID)
        expiring = len(self.expiring_within(30))
        expired = len(self.expired_certs())
        revoked = sum(1 for c in self.end_entity_certs if c.status == CertStatus.REVOKED)
        return {
            "hierarchy": self.name,
            "total_certs": total,
            "valid": valid,
            "expiring_soon": expiring,
            "expired": expired,
            "revoked": revoked,
            "root_ca_status": self.root_ca.status.value,
        }


# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------

@dataclass
class FirewallRule:
    """A single stateful firewall rule."""

    rule_id: str
    priority: int  # lower = higher priority
    src_cidr: str
    dst_cidr: str
    protocol: str  # tcp, udp, icmp, any
    dst_port: Optional[int]
    action: FirewallAction
    description: str = ""
    log_traffic: bool = False
    enabled: bool = True

    def matches(self, src: str, dst: str, protocol: str, port: Optional[int]) -> bool:
        """Simple prefix match for simulation purposes."""
        if not self.enabled:
            return False

        def _cidr_match(address: str, cidr: str) -> bool:
            if cidr == "any":
                return True
            if "/" not in cidr:
                return address == cidr
            prefix = cidr.split("/")[0]
            prefix_parts = prefix.split(".")
            addr_parts = address.split(".")
            bits = int(cidr.split("/")[1])
            octets_to_check = bits // 8
            return addr_parts[:octets_to_check] == prefix_parts[:octets_to_check]

        proto_match = self.protocol == "any" or self.protocol == protocol
        port_match = self.dst_port is None or self.dst_port == port
        return (
            _cidr_match(src, self.src_cidr)
            and _cidr_match(dst, self.dst_cidr)
            and proto_match
            and port_match
        )

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "priority": self.priority,
            "src_cidr": self.src_cidr,
            "dst_cidr": self.dst_cidr,
            "protocol": self.protocol,
            "dst_port": self.dst_port,
            "action": self.action.value,
            "description": self.description,
            "enabled": self.enabled,
        }


class FirewallRuleSet:
    """Ordered set of firewall rules with default-deny posture."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._rules: List[FirewallRule] = []
        self._hit_counts: Dict[str, int] = {}

    def add_rule(self, rule: FirewallRule) -> None:
        self._rules.append(rule)
        self._rules.sort(key=lambda r: r.priority)
        self._hit_counts[rule.rule_id] = 0

    def evaluate(self, src: str, dst: str, protocol: str, port: Optional[int] = None) -> Tuple[FirewallAction, Optional[str]]:
        """Evaluate traffic against the rule set. Returns (action, matching_rule_id)."""
        for rule in self._rules:
            if rule.matches(src, dst, protocol, port):
                self._hit_counts[rule.rule_id] = self._hit_counts.get(rule.rule_id, 0) + 1
                return rule.action, rule.rule_id
        # Default deny
        return FirewallAction.DROP, None

    def unused_rules(self) -> List[FirewallRule]:
        """Return rules that have never matched traffic."""
        return [r for r in self._rules if self._hit_counts.get(r.rule_id, 0) == 0]

    def rule_summary(self) -> dict:
        by_action: Dict[str, int] = {}
        for r in self._rules:
            by_action[r.action.value] = by_action.get(r.action.value, 0) + 1
        return {
            "ruleset": self.name,
            "total_rules": len(self._rules),
            "by_action": by_action,
            "unused_rules": len(self.unused_rules()),
        }


# ---------------------------------------------------------------------------
# VLAN
# ---------------------------------------------------------------------------

@dataclass
class VLAN:
    """Represents a network segment with a dedicated purpose."""

    vlan_id: int
    name: str
    purpose: VLANPurpose
    cidr: str
    description: str = ""
    inter_vlan_routing: bool = False
    encrypted_transit: bool = True

    def to_dict(self) -> dict:
        return {
            "vlan_id": self.vlan_id,
            "name": self.name,
            "purpose": self.purpose.value,
            "cidr": self.cidr,
            "inter_vlan_routing": self.inter_vlan_routing,
            "encrypted_transit": self.encrypted_transit,
        }


class NetworkSegmentationPolicy:
    """Enforces VLAN segmentation rules for a regulated environment."""

    # Rules: (src_purpose, dst_purpose) → allowed?
    _SEGMENTATION_MATRIX: Dict[Tuple[VLANPurpose, VLANPurpose], bool] = {
        (VLANPurpose.MANAGEMENT, VLANPurpose.OPERATIONAL): True,
        (VLANPurpose.MANAGEMENT, VLANPurpose.PAYLOAD): False,
        (VLANPurpose.MANAGEMENT, VLANPurpose.UNTRUSTED): False,
        (VLANPurpose.OPERATIONAL, VLANPurpose.PAYLOAD): True,
        (VLANPurpose.OPERATIONAL, VLANPurpose.UNTRUSTED): False,
        (VLANPurpose.PAYLOAD, VLANPurpose.UNTRUSTED): False,
        (VLANPurpose.RESTRICTED, VLANPurpose.OPERATIONAL): False,
        (VLANPurpose.RESTRICTED, VLANPurpose.UNTRUSTED): False,
    }

    def __init__(self) -> None:
        self._vlans: Dict[int, VLAN] = {}

    def register_vlan(self, vlan: VLAN) -> None:
        self._vlans[vlan.vlan_id] = vlan

    def routing_allowed(self, src_vlan_id: int, dst_vlan_id: int) -> bool:
        """Check if routing is permitted between two VLANs."""
        src = self._vlans.get(src_vlan_id)
        dst = self._vlans.get(dst_vlan_id)
        if src is None or dst is None:
            return False
        # Same VLAN always allowed
        if src_vlan_id == dst_vlan_id:
            return True
        # Check matrix (both directions)
        key = (src.purpose, dst.purpose)
        reverse_key = (dst.purpose, src.purpose)
        if key in self._SEGMENTATION_MATRIX:
            return self._SEGMENTATION_MATRIX[key]
        if reverse_key in self._SEGMENTATION_MATRIX:
            return self._SEGMENTATION_MATRIX[reverse_key]
        return False

    def compliance_violations(self) -> List[dict]:
        """Find VLANs with inter_vlan_routing=True that violate the segmentation policy."""
        violations = []
        vlan_ids = list(self._vlans.keys())
        for i, src_id in enumerate(vlan_ids):
            for dst_id in vlan_ids[i + 1:]:
                src = self._vlans[src_id]
                dst = self._vlans[dst_id]
                if src.inter_vlan_routing and not self.routing_allowed(src_id, dst_id):
                    violations.append({
                        "src_vlan": src_id,
                        "src_purpose": src.purpose.value,
                        "dst_vlan": dst_id,
                        "dst_purpose": dst.purpose.value,
                        "violation": "inter_vlan_routing enabled on restricted path",
                    })
        return violations

    def summary(self) -> dict:
        return {
            "total_vlans": len(self._vlans),
            "by_purpose": {
                p.value: sum(1 for v in self._vlans.values() if v.purpose == p)
                for p in VLANPurpose
            },
            "compliance_violations": len(self.compliance_violations()),
        }


# ---------------------------------------------------------------------------
# Factory helpers
# ---------------------------------------------------------------------------

def build_defence_pki() -> PKIHierarchy:
    """Return a sample three-tier PKI hierarchy for a defence environment."""
    now = datetime.utcnow()
    root_ca = TLSCertificate(
        serial="ROOT-001",
        common_name="Secure-Infra Root CA",
        issuer="Self-signed",
        subject_alt_names=[],
        not_before=now - timedelta(days=365),
        not_after=now + timedelta(days=3650),
        key_algorithm="RSA-4096",
        is_ca=True,
    )
    pki = PKIHierarchy(name="secure-infra-pki", root_ca=root_ca)

    intermediate = TLSCertificate(
        serial="INT-001",
        common_name="Secure-Infra Intermediate CA",
        issuer="Secure-Infra Root CA",
        subject_alt_names=[],
        not_before=now - timedelta(days=180),
        not_after=now + timedelta(days=1825),
        key_algorithm="RSA-4096",
        is_ca=True,
    )
    pki.intermediate_cas.append(intermediate)

    # Issue some end-entity certs
    services = [
        ("api.secure-infra.internal", 365),
        ("metrics.secure-infra.internal", 90),
        ("payload-node-01.secure-infra.internal", 25),   # expiring soon
        ("legacy-service.secure-infra.internal", -5),    # already expired
    ]
    for i, (cn, days_valid) in enumerate(services):
        cert = TLSCertificate(
            serial=f"SVC-{i:03d}",
            common_name=cn,
            issuer="Secure-Infra Intermediate CA",
            subject_alt_names=[cn],
            not_before=now - timedelta(days=30),
            not_after=now + timedelta(days=days_valid),
        )
        pki.issue_cert(cert)

    return pki


def build_defence_firewall() -> FirewallRuleSet:
    """Return a sample firewall rule set for a defence network segment."""
    rs = FirewallRuleSet("defence-perimeter")
    rules = [
        FirewallRule("FW-001", 10, "10.0.1.0/24", "10.0.2.0/24", "tcp", 443, FirewallAction.ALLOW,
                     "Management to operational — HTTPS", log_traffic=True),
        FirewallRule("FW-002", 20, "10.0.2.0/24", "10.0.3.0/24", "tcp", 8443, FirewallAction.ALLOW,
                     "Operational to payload — mTLS service mesh"),
        FirewallRule("FW-003", 30, "any", "10.0.4.0/24", "any", None, FirewallAction.DROP,
                     "Block all traffic to untrusted VLAN", log_traffic=True),
        FirewallRule("FW-004", 40, "10.0.1.0/24", "any", "icmp", None, FirewallAction.ALLOW,
                     "Management ICMP for health checks"),
        FirewallRule("FW-005", 50, "any", "any", "tcp", 22, FirewallAction.DENY,
                     "Block SSH from untrusted sources", log_traffic=True),
        FirewallRule("FW-006", 100, "any", "any", "any", None, FirewallAction.DROP,
                     "Default deny all"),
    ]
    for r in rules:
        rs.add_rule(r)
    return rs


def build_network_segmentation() -> NetworkSegmentationPolicy:
    """Return a sample VLAN segmentation policy for a defence environment."""
    policy = NetworkSegmentationPolicy()
    vlans = [
        VLAN(10, "mgmt", VLANPurpose.MANAGEMENT, "10.0.1.0/24",
             "Management plane — SRE/ops access only"),
        VLAN(20, "ops", VLANPurpose.OPERATIONAL, "10.0.2.0/24",
             "Operational services and API tier"),
        VLAN(30, "payload", VLANPurpose.PAYLOAD, "10.0.3.0/24",
             "Payload integration lab — isolated", inter_vlan_routing=False),
        VLAN(40, "untrusted", VLANPurpose.UNTRUSTED, "10.0.4.0/24",
             "External-facing / untrusted zone"),
        VLAN(50, "restricted", VLANPurpose.RESTRICTED, "10.0.5.0/24",
             "Classified or restricted data — air-gap boundary"),
    ]
    for v in vlans:
        policy.register_vlan(v)
    return policy
