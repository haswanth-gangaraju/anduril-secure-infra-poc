"""Tests for network_security module."""
import pytest
from datetime import datetime, timedelta
from src.network_security import (
    CertStatus,
    FirewallAction,
    FirewallRule,
    FirewallRuleSet,
    NetworkSegmentationPolicy,
    PKIHierarchy,
    TLSCertificate,
    VLAN,
    VLANPurpose,
    build_defence_firewall,
    build_defence_pki,
    build_network_segmentation,
)


# ---------------------------------------------------------------------------
# TLSCertificate
# ---------------------------------------------------------------------------

class TestTLSCertificate:
    def _valid_cert(self, days=365):
        now = datetime.utcnow()
        return TLSCertificate(
            serial="CERT-001",
            common_name="test.example.com",
            issuer="Test CA",
            subject_alt_names=["test.example.com"],
            not_before=now - timedelta(days=30),
            not_after=now + timedelta(days=days),
        )

    def test_valid_cert_status(self):
        cert = self._valid_cert(365)
        assert cert.status == CertStatus.VALID

    def test_expiring_soon_status(self):
        cert = self._valid_cert(20)
        assert cert.status == CertStatus.EXPIRING_SOON

    def test_expired_cert_status(self):
        cert = self._valid_cert(-1)
        assert cert.status == CertStatus.EXPIRED

    def test_revoked_cert_status(self):
        cert = self._valid_cert(365)
        cert.is_revoked = True
        assert cert.status == CertStatus.REVOKED

    def test_revoked_overrides_valid(self):
        cert = self._valid_cert(365)
        cert.is_revoked = True
        assert cert.status == CertStatus.REVOKED

    def test_fingerprint_auto_generated(self):
        cert = self._valid_cert()
        assert cert.fingerprint is not None
        assert len(cert.fingerprint) == 16

    def test_days_until_expiry_positive_for_valid(self):
        cert = self._valid_cert(100)
        assert cert.days_until_expiry > 0

    def test_days_until_expiry_negative_for_expired(self):
        cert = self._valid_cert(-5)
        assert cert.days_until_expiry < 0

    def test_to_dict_contains_status(self):
        cert = self._valid_cert()
        d = cert.to_dict()
        assert "status" in d
        assert d["status"] == "valid"

    def test_to_dict_serial_matches(self):
        cert = self._valid_cert()
        assert cert.to_dict()["serial"] == "CERT-001"


# ---------------------------------------------------------------------------
# PKIHierarchy
# ---------------------------------------------------------------------------

class TestPKIHierarchy:
    def _make_pki(self):
        now = datetime.utcnow()
        root = TLSCertificate(
            "ROOT", "Root CA", "Self", [], now - timedelta(365), now + timedelta(3650), is_ca=True
        )
        return PKIHierarchy(name="test-pki", root_ca=root)

    def _make_cert(self, serial, days=365):
        now = datetime.utcnow()
        return TLSCertificate(
            serial, f"svc-{serial}.example.com", "Root CA",
            [], now - timedelta(30), now + timedelta(days),
        )

    def test_issue_cert_adds_to_end_entity_list(self):
        pki = self._make_pki()
        cert = self._make_cert("C001")
        pki.issue_cert(cert)
        assert cert in pki.end_entity_certs

    def test_revoke_marks_cert_as_revoked(self):
        pki = self._make_pki()
        cert = self._make_cert("C002")
        pki.issue_cert(cert)
        result = pki.revoke("C002")
        assert result is True
        assert cert.is_revoked is True

    def test_revoke_unknown_serial_returns_false(self):
        pki = self._make_pki()
        assert pki.revoke("UNKNOWN") is False

    def test_revoke_adds_to_revocation_list(self):
        pki = self._make_pki()
        cert = self._make_cert("C003")
        pki.issue_cert(cert)
        pki.revoke("C003")
        assert "C003" in pki.revocation_list

    def test_expiring_within_returns_soon_certs(self):
        pki = self._make_pki()
        pki.issue_cert(self._make_cert("C004", days=20))  # expiring soon
        pki.issue_cert(self._make_cert("C005", days=365))  # valid
        expiring = pki.expiring_within(30)
        assert len(expiring) == 1
        assert expiring[0].serial == "C004"

    def test_expiring_within_excludes_revoked(self):
        pki = self._make_pki()
        cert = self._make_cert("C006", days=10)
        pki.issue_cert(cert)
        pki.revoke("C006")
        assert len(pki.expiring_within(30)) == 0

    def test_expired_certs_returns_correct_certs(self):
        pki = self._make_pki()
        pki.issue_cert(self._make_cert("C007", days=-5))
        pki.issue_cert(self._make_cert("C008", days=100))
        expired = pki.expired_certs()
        assert len(expired) == 1
        assert expired[0].serial == "C007"

    def test_health_summary_keys(self):
        pki = self._make_pki()
        summary = pki.health_summary()
        for key in ("hierarchy", "total_certs", "valid", "expiring_soon", "expired", "revoked"):
            assert key in summary

    def test_health_summary_counts_match(self):
        pki = self._make_pki()
        pki.issue_cert(self._make_cert("C009", days=365))
        pki.issue_cert(self._make_cert("C010", days=10))
        summary = pki.health_summary()
        assert summary["total_certs"] == 2
        assert summary["valid"] == 1
        assert summary["expiring_soon"] == 1


# ---------------------------------------------------------------------------
# FirewallRule
# ---------------------------------------------------------------------------

class TestFirewallRule:
    def _rule(self, src="10.0.1.0/24", dst="10.0.2.0/24", proto="tcp", port=443,
               action=FirewallAction.ALLOW):
        return FirewallRule("FW-T01", 10, src, dst, proto, port, action, "test rule")

    def test_exact_match(self):
        rule = self._rule()
        assert rule.matches("10.0.1.5", "10.0.2.10", "tcp", 443) is True

    def test_wrong_port_no_match(self):
        rule = self._rule()
        assert rule.matches("10.0.1.5", "10.0.2.10", "tcp", 80) is False

    def test_any_src_matches_all(self):
        rule = self._rule(src="any")
        assert rule.matches("203.0.113.1", "10.0.2.10", "tcp", 443) is True

    def test_disabled_rule_never_matches(self):
        rule = self._rule()
        rule.enabled = False
        assert rule.matches("10.0.1.5", "10.0.2.10", "tcp", 443) is False

    def test_any_protocol_matches_all(self):
        rule = self._rule(proto="any", port=None)
        assert rule.matches("10.0.1.5", "10.0.2.10", "icmp", None) is True

    def test_to_dict_action_is_string(self):
        rule = self._rule()
        assert rule.to_dict()["action"] == "allow"


# ---------------------------------------------------------------------------
# FirewallRuleSet
# ---------------------------------------------------------------------------

class TestFirewallRuleSet:
    def _make_ruleset(self):
        rs = FirewallRuleSet("test-rs")
        rs.add_rule(FirewallRule("FW-001", 10, "10.0.1.0/24", "10.0.2.0/24", "tcp", 443,
                                  FirewallAction.ALLOW, "allow mgmt→ops HTTPS"))
        rs.add_rule(FirewallRule("FW-002", 20, "any", "any", "tcp", 22,
                                  FirewallAction.DENY, "deny SSH"))
        rs.add_rule(FirewallRule("FW-003", 100, "any", "any", "any", None,
                                  FirewallAction.DROP, "default deny"))
        return rs

    def test_allow_rule_matched(self):
        rs = self._make_ruleset()
        action, rule_id = rs.evaluate("10.0.1.5", "10.0.2.10", "tcp", 443)
        assert action == FirewallAction.ALLOW
        assert rule_id == "FW-001"

    def test_deny_ssh_matched(self):
        rs = self._make_ruleset()
        action, rule_id = rs.evaluate("1.2.3.4", "10.0.2.5", "tcp", 22)
        assert action == FirewallAction.DENY

    def test_default_deny_when_no_rule_matches(self):
        rs = self._make_ruleset()
        action, rule_id = rs.evaluate("1.2.3.4", "5.6.7.8", "udp", 9999)
        assert action == FirewallAction.DROP

    def test_priority_order_respected(self):
        rs = FirewallRuleSet("priority-test")
        # Lower priority number = higher precedence
        rs.add_rule(FirewallRule("FW-A", 5, "10.0.0.0/8", "any", "tcp", 443, FirewallAction.ALLOW))
        rs.add_rule(FirewallRule("FW-B", 10, "10.0.0.0/8", "any", "tcp", 443, FirewallAction.DENY))
        action, rule_id = rs.evaluate("10.0.1.1", "192.168.1.1", "tcp", 443)
        assert action == FirewallAction.ALLOW
        assert rule_id == "FW-A"

    def test_unused_rules_detected(self):
        rs = self._make_ruleset()
        # Only evaluate traffic matching FW-001
        rs.evaluate("10.0.1.5", "10.0.2.10", "tcp", 443)
        unused = rs.unused_rules()
        unused_ids = {r.rule_id for r in unused}
        assert "FW-001" not in unused_ids

    def test_rule_summary_contains_keys(self):
        rs = self._make_ruleset()
        summary = rs.rule_summary()
        assert "total_rules" in summary
        assert "by_action" in summary


# ---------------------------------------------------------------------------
# NetworkSegmentationPolicy
# ---------------------------------------------------------------------------

class TestNetworkSegmentationPolicy:
    def _make_policy(self):
        policy = NetworkSegmentationPolicy()
        policy.register_vlan(VLAN(10, "mgmt", VLANPurpose.MANAGEMENT, "10.0.1.0/24"))
        policy.register_vlan(VLAN(20, "ops", VLANPurpose.OPERATIONAL, "10.0.2.0/24"))
        policy.register_vlan(VLAN(30, "payload", VLANPurpose.PAYLOAD, "10.0.3.0/24"))
        policy.register_vlan(VLAN(40, "untrusted", VLANPurpose.UNTRUSTED, "10.0.4.0/24"))
        policy.register_vlan(VLAN(50, "restricted", VLANPurpose.RESTRICTED, "10.0.5.0/24"))
        return policy

    def test_same_vlan_routing_always_allowed(self):
        policy = self._make_policy()
        assert policy.routing_allowed(10, 10) is True

    def test_mgmt_to_ops_allowed(self):
        policy = self._make_policy()
        assert policy.routing_allowed(10, 20) is True

    def test_mgmt_to_untrusted_denied(self):
        policy = self._make_policy()
        assert policy.routing_allowed(10, 40) is False

    def test_ops_to_payload_allowed(self):
        policy = self._make_policy()
        assert policy.routing_allowed(20, 30) is True

    def test_ops_to_untrusted_denied(self):
        policy = self._make_policy()
        assert policy.routing_allowed(20, 40) is False

    def test_unknown_vlan_returns_false(self):
        policy = self._make_policy()
        assert policy.routing_allowed(10, 99) is False

    def test_compliance_violations_empty_when_no_routing_enabled(self):
        policy = self._make_policy()
        assert len(policy.compliance_violations()) == 0

    def test_compliance_violations_detected(self):
        policy = self._make_policy()
        # Mark ops VLAN as having inter_vlan_routing enabled toward untrusted
        policy._vlans[20].inter_vlan_routing = True
        violations = policy.compliance_violations()
        # ops→untrusted is a restricted path
        assert any(v["src_vlan"] == 20 and v["dst_vlan"] == 40 for v in violations)

    def test_summary_contains_total_vlans(self):
        policy = self._make_policy()
        summary = policy.summary()
        assert summary["total_vlans"] == 5


# ---------------------------------------------------------------------------
# Factory helpers
# ---------------------------------------------------------------------------

class TestFactoryHelpers:
    def test_build_defence_pki_has_end_entity_certs(self):
        pki = build_defence_pki()
        assert len(pki.end_entity_certs) > 0

    def test_build_defence_pki_has_intermediate_ca(self):
        pki = build_defence_pki()
        assert len(pki.intermediate_cas) > 0

    def test_build_defence_pki_root_is_ca(self):
        pki = build_defence_pki()
        assert pki.root_ca.is_ca is True

    def test_build_defence_pki_has_expiring_certs(self):
        pki = build_defence_pki()
        assert len(pki.expiring_within(30)) > 0

    def test_build_defence_firewall_has_rules(self):
        rs = build_defence_firewall()
        assert len(rs._rules) > 0

    def test_build_defence_firewall_default_deny(self):
        rs = build_defence_firewall()
        action, _ = rs.evaluate("203.0.113.1", "10.0.99.1", "udp", 5555)
        assert action == FirewallAction.DROP

    def test_build_network_segmentation_has_vlans(self):
        policy = build_network_segmentation()
        assert len(policy._vlans) == 5

    def test_build_network_segmentation_no_violations(self):
        policy = build_network_segmentation()
        assert len(policy.compliance_violations()) == 0
