"""
SIEM event monitoring and alerting module.

Simulates security information and event management (SIEM) for
defence-grade Linux infrastructure: event ingestion, correlation rules,
alert triage, and compliance reporting.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Dict, List, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class EventCategory(str, Enum):
    AUTHENTICATION = "authentication"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    NETWORK = "network"
    FILE_INTEGRITY = "file_integrity"
    PROCESS = "process"
    AUDIT = "audit"
    COMPLIANCE = "compliance"


class AlertStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

@dataclass
class SecurityEvent:
    """A raw security event ingested from a log source."""

    event_id: str
    source_host: str
    category: EventCategory
    message: str
    raw_log: str
    timestamp: datetime = field(default_factory=datetime.utcnow)
    user: Optional[str] = None
    source_ip: Optional[str] = None
    severity: Severity = Severity.INFO
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "source_host": self.source_host,
            "category": self.category.value,
            "severity": self.severity.value,
            "message": self.message,
            "timestamp": self.timestamp.isoformat(),
            "user": self.user,
            "source_ip": self.source_ip,
            "tags": self.tags,
        }


# ---------------------------------------------------------------------------
# Correlation Rules
# ---------------------------------------------------------------------------

@dataclass
class CorrelationRule:
    """A SIEM correlation rule that generates alerts from event patterns."""

    rule_id: str
    name: str
    description: str
    severity: Severity
    category: EventCategory
    threshold: int = 1          # events matching pattern within window
    window_seconds: int = 300   # 5 minutes default
    enabled: bool = True

    def matches(self, event: SecurityEvent) -> bool:
        return self.enabled and event.category == self.category

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity.value,
            "category": self.category.value,
            "threshold": self.threshold,
            "window_seconds": self.window_seconds,
            "enabled": self.enabled,
        }


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------

@dataclass
class SIEMAlert:
    """An alert raised by a correlation rule."""

    alert_id: str
    rule_id: str
    rule_name: str
    severity: Severity
    source_host: str
    message: str
    triggered_events: List[str]     # event_ids
    timestamp: datetime = field(default_factory=datetime.utcnow)
    status: AlertStatus = AlertStatus.OPEN
    analyst_notes: str = ""
    resolution: Optional[str] = None

    def acknowledge(self, notes: str = "") -> None:
        self.status = AlertStatus.INVESTIGATING
        self.analyst_notes = notes

    def resolve(self, resolution: str) -> None:
        self.status = AlertStatus.RESOLVED
        self.resolution = resolution

    def mark_false_positive(self, reason: str) -> None:
        self.status = AlertStatus.FALSE_POSITIVE
        self.resolution = reason

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "status": self.status.value,
            "source_host": self.source_host,
            "message": self.message,
            "triggered_events": self.triggered_events,
            "timestamp": self.timestamp.isoformat(),
            "analyst_notes": self.analyst_notes,
            "resolution": self.resolution,
        }


# ---------------------------------------------------------------------------
# SIEM Engine
# ---------------------------------------------------------------------------

class SIEMEngine:
    """Ingests security events, evaluates correlation rules, and raises alerts."""

    def __init__(self) -> None:
        self._rules: Dict[str, CorrelationRule] = {}
        self._events: List[SecurityEvent] = []
        self._alerts: List[SIEMAlert] = []
        self._alert_counter: int = 0
        self._false_positive_count: int = 0

    # ---- Rule management ----

    def add_rule(self, rule: CorrelationRule) -> None:
        self._rules[rule.rule_id] = rule

    def disable_rule(self, rule_id: str) -> bool:
        if rule_id in self._rules:
            self._rules[rule_id].enabled = False
            return True
        return False

    # ---- Event ingestion ----

    def ingest(self, event: SecurityEvent) -> List[SIEMAlert]:
        """Ingest a single event and evaluate all matching rules."""
        self._events.append(event)
        new_alerts: List[SIEMAlert] = []

        for rule in self._rules.values():
            if not rule.matches(event):
                continue

            # Count matching events within the time window
            cutoff = event.timestamp - timedelta(seconds=rule.window_seconds)
            matching = [
                e for e in self._events
                if rule.matches(e) and e.timestamp >= cutoff
            ]

            if len(matching) >= rule.threshold:
                # Avoid duplicate alerts for the same rule+host within the window
                existing = [
                    a for a in self._alerts
                    if a.rule_id == rule.rule_id
                    and a.source_host == event.source_host
                    and a.status == AlertStatus.OPEN
                    and a.timestamp >= cutoff
                ]
                if existing:
                    # Append event to existing alert rather than raising a new one
                    existing[0].triggered_events.append(event.event_id)
                    continue

                self._alert_counter += 1
                alert = SIEMAlert(
                    alert_id=f"ALT-{self._alert_counter:05d}",
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    source_host=event.source_host,
                    message=f"[{rule.name}] {event.message}",
                    triggered_events=[e.event_id for e in matching],
                    timestamp=event.timestamp,
                )
                self._alerts.append(alert)
                new_alerts.append(alert)

        return new_alerts

    # ---- Alert queries ----

    def open_alerts(self, min_severity: Optional[Severity] = None) -> List[SIEMAlert]:
        severity_order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        result = [a for a in self._alerts if a.status == AlertStatus.OPEN]
        if min_severity is not None:
            threshold_idx = severity_order.index(min_severity)
            result = [a for a in result if severity_order.index(a.severity) >= threshold_idx]
        return result

    def critical_alerts(self) -> List[SIEMAlert]:
        return self.open_alerts(min_severity=Severity.CRITICAL)

    def false_positive_rate(self) -> float:
        """Return the fraction of alerts marked as false positives."""
        total = len(self._alerts)
        if total == 0:
            return 0.0
        fp = sum(1 for a in self._alerts if a.status == AlertStatus.FALSE_POSITIVE)
        return round(fp / total, 3)

    # ---- Reporting ----

    def summary(self) -> dict:
        by_severity: Dict[str, int] = {}
        by_status: Dict[str, int] = {}
        for a in self._alerts:
            by_severity[a.severity.value] = by_severity.get(a.severity.value, 0) + 1
            by_status[a.status.value] = by_status.get(a.status.value, 0) + 1
        return {
            "total_events_ingested": len(self._events),
            "total_alerts_raised": len(self._alerts),
            "open_alerts": len(self.open_alerts()),
            "critical_open": len(self.critical_alerts()),
            "false_positive_rate": self.false_positive_rate(),
            "by_severity": by_severity,
            "by_status": by_status,
            "active_rules": sum(1 for r in self._rules.values() if r.enabled),
        }


# ---------------------------------------------------------------------------
# Factory helpers
# ---------------------------------------------------------------------------

def build_defence_siem() -> SIEMEngine:
    """Return a SIEM engine pre-loaded with defence-grade correlation rules."""
    engine = SIEMEngine()
    rules = [
        CorrelationRule(
            "CR-001", "SSH Brute Force Detected",
            "Multiple failed SSH authentication attempts from a single source.",
            Severity.HIGH, EventCategory.AUTHENTICATION,
            threshold=5, window_seconds=60,
        ),
        CorrelationRule(
            "CR-002", "Root Login via SSH",
            "Direct root login via SSH — violates CIS 5.2.1.",
            Severity.CRITICAL, EventCategory.AUTHENTICATION,
            threshold=1, window_seconds=3600,
        ),
        CorrelationRule(
            "CR-003", "Privilege Escalation — sudo to root",
            "User escalated to root via sudo outside authorised window.",
            Severity.HIGH, EventCategory.PRIVILEGE_ESCALATION,
            threshold=1, window_seconds=3600,
        ),
        CorrelationRule(
            "CR-004", "File Integrity Violation — /etc/passwd modified",
            "Critical system file modification detected by auditd.",
            Severity.CRITICAL, EventCategory.FILE_INTEGRITY,
            threshold=1, window_seconds=3600,
        ),
        CorrelationRule(
            "CR-005", "Outbound Connection to Untrusted Network",
            "Outbound connection attempted from payload VLAN to untrusted zone.",
            Severity.HIGH, EventCategory.NETWORK,
            threshold=1, window_seconds=300,
        ),
        CorrelationRule(
            "CR-006", "Compliance Check Failure — FIPS Policy",
            "System-level crypto policy no longer FIPS-compliant.",
            Severity.CRITICAL, EventCategory.COMPLIANCE,
            threshold=1, window_seconds=86400,
        ),
        CorrelationRule(
            "CR-007", "Anomalous Process Execution",
            "Process executed from /tmp or world-writable directory.",
            Severity.MEDIUM, EventCategory.PROCESS,
            threshold=1, window_seconds=300,
        ),
        CorrelationRule(
            "CR-008", "Audit Log Tampering Attempt",
            "auditd log file modification or deletion detected.",
            Severity.CRITICAL, EventCategory.AUDIT,
            threshold=1, window_seconds=3600,
        ),
    ]
    for rule in rules:
        engine.add_rule(rule)
    return engine


def build_sample_events() -> List[SecurityEvent]:
    """Return a set of sample security events for testing."""
    now = datetime.utcnow()
    return [
        SecurityEvent(
            "EVT-001", "secure-host-01", EventCategory.AUTHENTICATION,
            "Failed SSH login for user admin from 192.168.99.5",
            "sshd[1234]: Failed password for admin from 192.168.99.5 port 44301 ssh2",
            timestamp=now, user="admin", source_ip="192.168.99.5",
            severity=Severity.MEDIUM,
        ),
        SecurityEvent(
            "EVT-002", "secure-host-01", EventCategory.AUTHENTICATION,
            "Root login via SSH from 10.0.4.22",
            "sshd[1235]: Accepted publickey for root from 10.0.4.22 port 55123 ssh2",
            timestamp=now, user="root", source_ip="10.0.4.22",
            severity=Severity.CRITICAL,
        ),
        SecurityEvent(
            "EVT-003", "secure-host-01", EventCategory.FILE_INTEGRITY,
            "/etc/passwd modification detected",
            "audit: type=SYSCALL ... comm=vi ... name=/etc/passwd",
            timestamp=now, user="ops-user",
            severity=Severity.CRITICAL,
        ),
        SecurityEvent(
            "EVT-004", "secure-host-01", EventCategory.COMPLIANCE,
            "FIPS crypto policy disabled",
            "update-crypto-policies: set LEGACY",
            timestamp=now,
            severity=Severity.CRITICAL,
        ),
        SecurityEvent(
            "EVT-005", "payload-node-01", EventCategory.NETWORK,
            "Outbound TCP connection to 203.0.113.1:443 from payload VLAN",
            "iptables DROP OUT payload-node-01 DST=203.0.113.1 PROTO=TCP DPT=443",
            timestamp=now, source_ip="10.0.3.10",
            severity=Severity.HIGH,
        ),
    ]
