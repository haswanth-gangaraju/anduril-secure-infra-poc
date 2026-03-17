"""Tests for linux_hardening module."""
import pytest
from src.linux_hardening import (
    CheckResult,
    ControlCategory,
    HardeningCheck,
    HardeningStandard,
    LinuxHardeningAuditor,
    SystemProfile,
    build_default_system,
    build_hardened_system,
)


# ---------------------------------------------------------------------------
# HardeningCheck
# ---------------------------------------------------------------------------

class TestHardeningCheck:
    def _make_check(self, check_id="1.1.1"):
        return HardeningCheck(
            check_id=check_id,
            title="Test check",
            category=ControlCategory.FILESYSTEM,
            standard=HardeningStandard.CIS_LEVEL_1,
            description="desc",
            remediation="fix it",
        )

    def test_default_result_is_fail(self):
        check = self._make_check()
        assert check.result == CheckResult.FAIL

    def test_pass_check_sets_result(self):
        check = self._make_check()
        check.pass_check("enabled")
        assert check.result == CheckResult.PASS
        assert check.actual_value == "enabled"

    def test_fail_check_sets_result(self):
        check = self._make_check()
        check.pass_check("x")
        check.fail_check("disabled")
        assert check.result == CheckResult.FAIL
        assert check.actual_value == "disabled"

    def test_not_applicable_sets_result(self):
        check = self._make_check()
        check.not_applicable()
        assert check.result == CheckResult.NOT_APPLICABLE

    def test_to_dict_contains_required_keys(self):
        check = self._make_check()
        check.pass_check("ok")
        d = check.to_dict()
        for key in ("check_id", "title", "category", "standard", "result", "severity"):
            assert key in d

    def test_to_dict_result_is_string(self):
        check = self._make_check()
        check.pass_check("ok")
        assert check.to_dict()["result"] == "pass"

    def test_severity_defaults_to_medium(self):
        check = self._make_check()
        assert check.severity == "medium"


# ---------------------------------------------------------------------------
# SystemProfile
# ---------------------------------------------------------------------------

class TestSystemProfile:
    def test_get_returns_config_value(self):
        profile = SystemProfile(
            hostname="h1", os_family="rhel", os_version="8.9",
            kernel_version="4.18", config={"firewall_active": "true"}
        )
        assert profile.get("firewall_active") == "true"

    def test_get_returns_default_for_missing_key(self):
        profile = SystemProfile(
            hostname="h1", os_family="rhel", os_version="8.9",
            kernel_version="4.18", config={}
        )
        assert profile.get("missing", "default") == "default"

    def test_get_empty_string_default(self):
        profile = SystemProfile(
            hostname="h1", os_family="ubuntu", os_version="22.04",
            kernel_version="5.15", config={}
        )
        assert profile.get("nonexistent") == ""


# ---------------------------------------------------------------------------
# LinuxHardeningAuditor — build_checks
# ---------------------------------------------------------------------------

class TestLinuxHardeningAuditorBuildChecks:
    def test_checks_are_built_on_init(self):
        auditor = LinuxHardeningAuditor()
        assert len(auditor._checks) > 0

    def test_all_checks_have_unique_ids(self):
        auditor = LinuxHardeningAuditor()
        ids = [c.check_id for c in auditor._checks]
        assert len(ids) == len(set(ids))

    def test_checks_include_critical_ssh_check(self):
        auditor = LinuxHardeningAuditor()
        ids = [c.check_id for c in auditor._checks]
        assert "5.2.1" in ids

    def test_checks_include_fips_check(self):
        auditor = LinuxHardeningAuditor()
        ids = [c.check_id for c in auditor._checks]
        assert "3.4.1" in ids

    def test_standard_stored_correctly(self):
        auditor = LinuxHardeningAuditor(HardeningStandard.STIG)
        assert auditor.standard == HardeningStandard.STIG


# ---------------------------------------------------------------------------
# LinuxHardeningAuditor — audit (specific checks)
# ---------------------------------------------------------------------------

class TestLinuxHardeningAuditorAudit:
    def test_firewall_check_passes_when_active(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"firewall_active": "true"})
        results = auditor.audit(system)
        fw_result = next(r for r in results if r.check_id == "3.3.1")
        assert fw_result.result == CheckResult.PASS

    def test_firewall_check_fails_when_inactive(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"firewall_active": "false"})
        results = auditor.audit(system)
        fw_result = next(r for r in results if r.check_id == "3.3.1")
        assert fw_result.result == CheckResult.FAIL

    def test_ssh_root_login_passes_when_no(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"ssh_permit_root_login": "no"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "5.2.1")
        assert r.result == CheckResult.PASS

    def test_ssh_root_login_passes_when_prohibit_password(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"ssh_permit_root_login": "prohibit-password"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "5.2.1")
        assert r.result == CheckResult.PASS

    def test_ssh_root_login_fails_when_yes(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "ubuntu", "22.04", "5.15", config={"ssh_permit_root_login": "yes"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "5.2.1")
        assert r.result == CheckResult.FAIL

    def test_ssh_protocol_passes_when_2(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"ssh_protocol": "2"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "5.2.2")
        assert r.result == CheckResult.PASS

    def test_ssh_max_auth_tries_passes_when_4(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"ssh_max_auth_tries": "4"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "5.2.3")
        assert r.result == CheckResult.PASS

    def test_ssh_max_auth_tries_fails_when_6(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "ubuntu", "22", "5.15", config={"ssh_max_auth_tries": "6"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "5.2.3")
        assert r.result == CheckResult.FAIL

    def test_ip_forward_passes_when_disabled(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"ip_forward": "0"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "3.2.1")
        assert r.result == CheckResult.PASS

    def test_auditd_passes_when_running(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"auditd_running": "true"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "4.1.1")
        assert r.result == CheckResult.PASS

    def test_fips_passes_when_enabled(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"fips_enabled": "1"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "3.4.1")
        assert r.result == CheckResult.PASS

    def test_fips_fails_when_disabled(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "ubuntu", "22", "5.15", config={"fips_enabled": "0"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "3.4.1")
        assert r.result == CheckResult.FAIL

    def test_shadow_perms_passes_when_640(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"shadow_perms": "640"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "6.1.2")
        assert r.result == CheckResult.PASS

    def test_shadow_perms_fails_when_644(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "ubuntu", "22", "5.15", config={"shadow_perms": "644"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "6.1.2")
        assert r.result == CheckResult.FAIL

    def test_generic_check_passes_when_config_says_pass(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"1_1_1": "pass"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "1.1.1")
        assert r.result == CheckResult.PASS

    def test_generic_check_not_applicable(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "rhel", "8", "4.18", config={"1_1_2": "n/a"})
        results = auditor.audit(system)
        r = next(x for x in results if x.check_id == "1.1.2")
        assert r.result == CheckResult.NOT_APPLICABLE

    def test_audit_returns_same_count_as_checks(self):
        auditor = LinuxHardeningAuditor()
        system = SystemProfile("h", "ubuntu", "22", "5.15", config={})
        results = auditor.audit(system)
        assert len(results) == len(auditor._checks)

    def test_audit_does_not_mutate_original_checks(self):
        auditor = LinuxHardeningAuditor()
        original_results = [c.result for c in auditor._checks]
        system = SystemProfile("h", "rhel", "8", "4.18", config={"firewall_active": "true"})
        auditor.audit(system)
        for orig, check in zip(original_results, auditor._checks):
            assert check.result == orig  # originals unchanged


# ---------------------------------------------------------------------------
# LinuxHardeningAuditor — compliance_score / failed_critical / summary
# ---------------------------------------------------------------------------

class TestLinuxHardeningAuditorScoring:
    def test_compliance_score_all_pass(self):
        auditor = LinuxHardeningAuditor()
        results = [HardeningCheck(
            f"{i}", "t", ControlCategory.NETWORK, HardeningStandard.CIS_LEVEL_1, "d", "r",
            result=CheckResult.PASS
        ) for i in range(5)]
        assert auditor.compliance_score(results) == 100.0

    def test_compliance_score_all_fail(self):
        auditor = LinuxHardeningAuditor()
        results = [HardeningCheck(
            f"{i}", "t", ControlCategory.NETWORK, HardeningStandard.CIS_LEVEL_1, "d", "r",
            result=CheckResult.FAIL
        ) for i in range(5)]
        assert auditor.compliance_score(results) == 0.0

    def test_compliance_score_excludes_not_applicable(self):
        auditor = LinuxHardeningAuditor()
        results = [
            HardeningCheck("1", "t", ControlCategory.NETWORK, HardeningStandard.CIS_LEVEL_1, "d", "r", result=CheckResult.PASS),
            HardeningCheck("2", "t", ControlCategory.NETWORK, HardeningStandard.CIS_LEVEL_1, "d", "r", result=CheckResult.NOT_APPLICABLE),
        ]
        assert auditor.compliance_score(results) == 100.0

    def test_compliance_score_empty(self):
        auditor = LinuxHardeningAuditor()
        assert auditor.compliance_score([]) == 0.0

    def test_failed_critical_filters_correctly(self):
        auditor = LinuxHardeningAuditor()
        results = [
            HardeningCheck("1", "t", ControlCategory.NETWORK, HardeningStandard.CIS_LEVEL_1, "d", "r",
                           result=CheckResult.FAIL, severity="critical"),
            HardeningCheck("2", "t", ControlCategory.NETWORK, HardeningStandard.CIS_LEVEL_1, "d", "r",
                           result=CheckResult.FAIL, severity="high"),
            HardeningCheck("3", "t", ControlCategory.NETWORK, HardeningStandard.CIS_LEVEL_1, "d", "r",
                           result=CheckResult.PASS, severity="critical"),
        ]
        critical_failures = auditor.failed_critical(results)
        assert len(critical_failures) == 1
        assert critical_failures[0].check_id == "1"

    def test_summary_contains_required_keys(self):
        auditor = LinuxHardeningAuditor()
        system = build_hardened_system()
        results = auditor.audit(system)
        summary = auditor.summary(results)
        for key in ("standard", "total_checks", "by_result", "compliance_score_pct", "critical_failures"):
            assert key in summary

    def test_summary_total_checks_correct(self):
        auditor = LinuxHardeningAuditor()
        system = build_hardened_system()
        results = auditor.audit(system)
        summary = auditor.summary(results)
        assert summary["total_checks"] == len(results)


# ---------------------------------------------------------------------------
# Factory helpers
# ---------------------------------------------------------------------------

class TestFactoryHelpers:
    def test_hardened_system_achieves_high_compliance(self):
        auditor = LinuxHardeningAuditor()
        system = build_hardened_system()
        results = auditor.audit(system)
        score = auditor.compliance_score(results)
        assert score >= 90.0

    def test_hardened_system_no_critical_failures(self):
        auditor = LinuxHardeningAuditor()
        system = build_hardened_system()
        results = auditor.audit(system)
        assert len(auditor.failed_critical(results)) == 0

    def test_default_system_has_critical_failures(self):
        auditor = LinuxHardeningAuditor()
        system = build_default_system()
        results = auditor.audit(system)
        # Default system should fail firewall, SSH root, FIPS — all critical
        assert len(auditor.failed_critical(results)) > 0

    def test_default_system_low_compliance(self):
        auditor = LinuxHardeningAuditor()
        system = build_default_system()
        results = auditor.audit(system)
        score = auditor.compliance_score(results)
        assert score < 50.0

    def test_hardened_system_hostname(self):
        system = build_hardened_system()
        assert system.hostname == "secure-host-01"

    def test_default_system_hostname(self):
        system = build_default_system()
        assert system.hostname == "default-host-01"
