"""
Linux system hardening module.

Simulates CIS Benchmark, STIG, and FIPS hardening checks for Ubuntu/RHEL systems
as used in defence-grade and regulated infrastructure environments.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class HardeningStandard(str, Enum):
    CIS_LEVEL_1 = "CIS Level 1"
    CIS_LEVEL_2 = "CIS Level 2"
    STIG = "STIG"
    FIPS_140_2 = "FIPS 140-2"
    NIST = "NIST SP 800-53"


class CheckResult(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    WARN = "warn"
    NOT_APPLICABLE = "not_applicable"
    MANUAL = "manual"


class ControlCategory(str, Enum):
    FILESYSTEM = "filesystem"
    NETWORK = "network"
    AUTHENTICATION = "authentication"
    LOGGING = "logging"
    SERVICES = "services"
    PATCHING = "patching"
    CRYPTO = "crypto"
    KERNEL = "kernel"


@dataclass
class HardeningCheck:
    """A single hardening check (CIS/STIG control)."""

    check_id: str
    title: str
    category: ControlCategory
    standard: HardeningStandard
    description: str
    remediation: str
    result: CheckResult = CheckResult.FAIL
    actual_value: Optional[str] = None
    expected_value: Optional[str] = None
    severity: str = "medium"

    def pass_check(self, actual: Optional[str] = None) -> None:
        self.result = CheckResult.PASS
        self.actual_value = actual

    def fail_check(self, actual: Optional[str] = None) -> None:
        self.result = CheckResult.FAIL
        self.actual_value = actual

    def not_applicable(self) -> None:
        self.result = CheckResult.NOT_APPLICABLE

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "category": self.category.value,
            "standard": self.standard.value,
            "result": self.result.value,
            "severity": self.severity,
            "actual_value": self.actual_value,
            "expected_value": self.expected_value,
        }


@dataclass
class SystemProfile:
    """Represents a Linux system's configuration state."""

    hostname: str
    os_family: str  # ubuntu, rhel
    os_version: str
    kernel_version: str
    config: Dict[str, str] = field(default_factory=dict)

    def get(self, key: str, default: str = "") -> str:
        return self.config.get(key, default)


class LinuxHardeningAuditor:
    """Runs CIS/STIG hardening checks against a Linux system profile."""

    def __init__(self, standard: HardeningStandard = HardeningStandard.CIS_LEVEL_1) -> None:
        self.standard = standard
        self._checks: List[HardeningCheck] = []
        self._build_checks()

    def _build_checks(self) -> None:
        """Build the standard hardening check catalogue."""
        self._checks = [
            HardeningCheck("1.1.1", "Disable unused filesystems (cramfs, freevxfs, jffs2)",
                           ControlCategory.FILESYSTEM, self.standard,
                           "Unused legacy filesystems should be disabled to reduce attack surface.",
                           "Add 'install cramfs /bin/true' to /etc/modprobe.d/CIS.conf",
                           severity="low"),
            HardeningCheck("1.1.2", "Ensure /tmp is a separate partition",
                           ControlCategory.FILESYSTEM, self.standard,
                           "/tmp must be on a dedicated partition with noexec mount option.",
                           "Create a dedicated /tmp partition with nodev,nosuid,noexec options",
                           severity="medium"),
            HardeningCheck("1.4.1", "Ensure bootloader password is set",
                           ControlCategory.AUTHENTICATION, self.standard,
                           "GRUB bootloader must require a password for single-user mode.",
                           "Set GRUB_PASSWORD in /etc/grub.d/40_custom and run grub-mkpasswd-pbkdf2",
                           severity="high"),
            HardeningCheck("2.1.1", "Disable xinetd service",
                           ControlCategory.SERVICES, self.standard,
                           "xinetd provides network services and should be disabled if not required.",
                           "systemctl disable xinetd && systemctl stop xinetd",
                           severity="medium"),
            HardeningCheck("2.2.1", "Disable NFS and RPC services",
                           ControlCategory.SERVICES, self.standard,
                           "NFS and RPC services increase attack surface in regulated environments.",
                           "systemctl disable nfs-server rpcbind",
                           severity="high"),
            HardeningCheck("3.1.1", "Disable IPv6 if not required",
                           ControlCategory.NETWORK, self.standard,
                           "IPv6 should be disabled unless explicitly required.",
                           "Add net.ipv6.conf.all.disable_ipv6=1 to /etc/sysctl.conf",
                           severity="low"),
            HardeningCheck("3.2.1", "Ensure IP forwarding is disabled",
                           ControlCategory.NETWORK, self.standard,
                           "IP forwarding must be disabled unless the system is a router.",
                           "Set net.ipv4.ip_forward=0 in /etc/sysctl.conf",
                           severity="high"),
            HardeningCheck("3.3.1", "Ensure firewall is active",
                           ControlCategory.NETWORK, self.standard,
                           "Host-based firewall (iptables/nftables/ufw) must be active.",
                           "systemctl enable ufw && ufw enable",
                           severity="critical"),
            HardeningCheck("4.1.1", "Ensure audit daemon is running",
                           ControlCategory.LOGGING, self.standard,
                           "auditd must be active to capture system call events.",
                           "systemctl enable auditd && systemctl start auditd",
                           severity="high"),
            HardeningCheck("4.2.1", "Ensure syslog service is active",
                           ControlCategory.LOGGING, self.standard,
                           "rsyslog or syslog-ng must be active for event log shipping.",
                           "systemctl enable rsyslog && systemctl start rsyslog",
                           severity="medium"),
            HardeningCheck("5.1.1", "Ensure cron daemon is enabled",
                           ControlCategory.SERVICES, self.standard,
                           "cron must be enabled and restricted to authorised users only.",
                           "systemctl enable cron; restrict /etc/cron.allow",
                           severity="low"),
            HardeningCheck("5.2.1", "Ensure SSH PermitRootLogin is disabled",
                           ControlCategory.AUTHENTICATION, self.standard,
                           "Direct root login via SSH must be disabled.",
                           "Set PermitRootLogin no in /etc/ssh/sshd_config",
                           severity="critical"),
            HardeningCheck("5.2.2", "Ensure SSH Protocol is set to 2",
                           ControlCategory.AUTHENTICATION, self.standard,
                           "SSH must use Protocol 2 only.",
                           "Set Protocol 2 in /etc/ssh/sshd_config",
                           severity="high"),
            HardeningCheck("5.2.3", "Ensure SSH MaxAuthTries is 4 or less",
                           ControlCategory.AUTHENTICATION, self.standard,
                           "SSH MaxAuthTries should be 4 or fewer to limit brute force attempts.",
                           "Set MaxAuthTries 4 in /etc/ssh/sshd_config",
                           severity="medium"),
            HardeningCheck("5.3.1", "Ensure password creation requirements (PAM)",
                           ControlCategory.AUTHENTICATION, self.standard,
                           "PAM must enforce minimum password complexity.",
                           "Configure pam_pwquality.so with minlen=14, dcredit=-1, ucredit=-1",
                           severity="high"),
            HardeningCheck("6.1.1", "Ensure permissions on /etc/passwd are 644",
                           ControlCategory.FILESYSTEM, self.standard,
                           "/etc/passwd must not be world-writable.",
                           "chmod 644 /etc/passwd",
                           severity="high"),
            HardeningCheck("6.1.2", "Ensure permissions on /etc/shadow are 640",
                           ControlCategory.FILESYSTEM, self.standard,
                           "/etc/shadow must be readable only by root.",
                           "chmod 640 /etc/shadow",
                           severity="critical"),
            HardeningCheck("3.4.1", "Ensure FIPS 140-2 crypto policy is active",
                           ControlCategory.CRYPTO, self.standard,
                           "FIPS 140-2 compliant cryptographic algorithms must be enforced system-wide.",
                           "update-crypto-policies --set FIPS",
                           severity="critical"),
        ]

    def audit(self, system: SystemProfile) -> List[HardeningCheck]:
        """Run all checks against a system profile. Returns list of check results."""
        results = []

        for check in self._checks:
            c = HardeningCheck(
                check_id=check.check_id,
                title=check.title,
                category=check.category,
                standard=check.standard,
                description=check.description,
                remediation=check.remediation,
                severity=check.severity,
                expected_value=check.expected_value,
            )

            # Simulate check logic based on system config
            if check.check_id == "3.3.1":
                fw = system.get("firewall_active", "false")
                if fw == "true":
                    c.pass_check("firewall active")
                else:
                    c.fail_check("firewall inactive")

            elif check.check_id == "5.2.1":
                val = system.get("ssh_permit_root_login", "yes")
                if val in ("no", "prohibit-password"):
                    c.pass_check(val)
                else:
                    c.fail_check(val)

            elif check.check_id == "5.2.2":
                val = system.get("ssh_protocol", "1")
                if val == "2":
                    c.pass_check(val)
                else:
                    c.fail_check(val)

            elif check.check_id == "5.2.3":
                val = system.get("ssh_max_auth_tries", "6")
                if int(val) <= 4:
                    c.pass_check(val)
                else:
                    c.fail_check(val)

            elif check.check_id == "3.2.1":
                val = system.get("ip_forward", "1")
                if val == "0":
                    c.pass_check(val)
                else:
                    c.fail_check(val)

            elif check.check_id == "4.1.1":
                val = system.get("auditd_running", "false")
                if val == "true":
                    c.pass_check("running")
                else:
                    c.fail_check("not running")

            elif check.check_id == "3.4.1":
                val = system.get("fips_enabled", "0")
                if val == "1":
                    c.pass_check("FIPS active")
                else:
                    c.fail_check("FIPS inactive")

            elif check.check_id == "6.1.2":
                val = system.get("shadow_perms", "644")
                if val in ("640", "000"):
                    c.pass_check(val)
                else:
                    c.fail_check(val)

            else:
                # Default: use generic config key
                key = check.check_id.replace(".", "_")
                val = system.get(key, "fail")
                if val == "pass":
                    c.pass_check(val)
                elif val == "n/a":
                    c.not_applicable()
                else:
                    c.fail_check(val)

            results.append(c)

        return results

    def compliance_score(self, results: List[HardeningCheck]) -> float:
        """Return % of applicable checks that passed."""
        applicable = [r for r in results if r.result != CheckResult.NOT_APPLICABLE]
        if not applicable:
            return 0.0
        passed = sum(1 for r in applicable if r.result == CheckResult.PASS)
        return round(passed / len(applicable) * 100, 1)

    def failed_critical(self, results: List[HardeningCheck]) -> List[HardeningCheck]:
        return [r for r in results if r.result == CheckResult.FAIL and r.severity == "critical"]

    def summary(self, results: List[HardeningCheck]) -> dict:
        by_result = {}
        for r in results:
            by_result[r.result.value] = by_result.get(r.result.value, 0) + 1
        return {
            "standard": self.standard.value,
            "total_checks": len(results),
            "by_result": by_result,
            "compliance_score_pct": self.compliance_score(results),
            "critical_failures": len(self.failed_critical(results)),
        }


def build_hardened_system() -> SystemProfile:
    """Return a system profile representing a well-hardened Linux host."""
    return SystemProfile(
        hostname="secure-host-01",
        os_family="rhel",
        os_version="8.9",
        kernel_version="4.18.0-513.el8",
        config={
            "firewall_active": "true",
            "ssh_permit_root_login": "no",
            "ssh_protocol": "2",
            "ssh_max_auth_tries": "4",
            "ip_forward": "0",
            "auditd_running": "true",
            "fips_enabled": "1",
            "shadow_perms": "640",
            "1_1_1": "pass",
            "1_1_2": "pass",
            "1_4_1": "pass",
            "2_1_1": "pass",
            "2_2_1": "pass",
            "3_1_1": "pass",
            "4_2_1": "pass",
            "5_1_1": "pass",
            "5_3_1": "pass",
            "6_1_1": "pass",
        },
    )


def build_default_system() -> SystemProfile:
    """Return a system profile representing a stock (non-hardened) Linux host."""
    return SystemProfile(
        hostname="default-host-01",
        os_family="ubuntu",
        os_version="22.04",
        kernel_version="5.15.0-101-generic",
        config={
            "firewall_active": "false",
            "ssh_permit_root_login": "yes",
            "ssh_protocol": "2",
            "ssh_max_auth_tries": "6",
            "ip_forward": "1",
            "auditd_running": "false",
            "fips_enabled": "0",
            "shadow_perms": "644",
        },
    )
