"""Tests for siem_monitor module."""
import pytest
from datetime import datetime, timedelta
from src.siem_monitor import (
    AlertStatus,
    CorrelationRule,
    EventCategory,
    SecurityEvent,
    Severity,
    SIEMAlert,
    SIEMEngine,
    build_defence_siem,
    build_sample_events,
)


# ---------------------------------------------------------------------------
# SecurityEvent
# ---------------------------------------------------------------------------

class TestSecurityEvent:
    def _make_event(self, category=EventCategory.AUTHENTICATION):
        return SecurityEvent(
            event_id="EVT-T001",
            source_host="host-01",
            category=category,
            message="Test event",
            raw_log="raw log line",
        )

    def test_default_severity_is_info(self):
        event = self._make_event()
        assert event.severity == Severity.INFO

    def test_to_dict_contains_required_keys(self):
        event = self._make_event()
        d = event.to_dict()
        for key in ("event_id", "source_host", "category", "severity", "message", "timestamp"):
            assert key in d

    def test_to_dict_category_is_string(self):
        event = self._make_event()
        assert event.to_dict()["category"] == "authentication"

    def test_timestamp_auto_set(self):
        event = self._make_event()
        assert event.timestamp is not None


# ---------------------------------------------------------------------------
# CorrelationRule
# ---------------------------------------------------------------------------

class TestCorrelationRule:
    def _make_rule(self, category=EventCategory.AUTHENTICATION):
        return CorrelationRule(
            rule_id="CR-T01",
            name="Test Rule",
            description="Test",
            severity=Severity.HIGH,
            category=category,
            threshold=3,
            window_seconds=60,
        )

    def test_matches_correct_category(self):
        rule = self._make_rule(EventCategory.AUTHENTICATION)
        event = SecurityEvent("E1", "h", EventCategory.AUTHENTICATION, "msg", "raw")
        assert rule.matches(event) is True

    def test_does_not_match_wrong_category(self):
        rule = self._make_rule(EventCategory.AUTHENTICATION)
        event = SecurityEvent("E1", "h", EventCategory.NETWORK, "msg", "raw")
        assert rule.matches(event) is False

    def test_disabled_rule_never_matches(self):
        rule = self._make_rule()
        rule.enabled = False
        event = SecurityEvent("E1", "h", EventCategory.AUTHENTICATION, "msg", "raw")
        assert rule.matches(event) is False

    def test_to_dict_contains_rule_id(self):
        rule = self._make_rule()
        assert rule.to_dict()["rule_id"] == "CR-T01"


# ---------------------------------------------------------------------------
# SIEMAlert
# ---------------------------------------------------------------------------

class TestSIEMAlert:
    def _make_alert(self):
        return SIEMAlert(
            alert_id="ALT-00001",
            rule_id="CR-001",
            rule_name="Test",
            severity=Severity.HIGH,
            source_host="host-01",
            message="Alert message",
            triggered_events=["EVT-001"],
        )

    def test_default_status_is_open(self):
        alert = self._make_alert()
        assert alert.status == AlertStatus.OPEN

    def test_acknowledge_changes_status(self):
        alert = self._make_alert()
        alert.acknowledge("Investigating")
        assert alert.status == AlertStatus.INVESTIGATING
        assert alert.analyst_notes == "Investigating"

    def test_resolve_changes_status(self):
        alert = self._make_alert()
        alert.resolve("Confirmed SSH brute force — IP blocked")
        assert alert.status == AlertStatus.RESOLVED
        assert alert.resolution is not None

    def test_mark_false_positive(self):
        alert = self._make_alert()
        alert.mark_false_positive("Automated scanner — known IP")
        assert alert.status == AlertStatus.FALSE_POSITIVE
        assert alert.resolution is not None

    def test_to_dict_contains_alert_id(self):
        alert = self._make_alert()
        assert alert.to_dict()["alert_id"] == "ALT-00001"

    def test_to_dict_status_is_string(self):
        alert = self._make_alert()
        assert alert.to_dict()["status"] == "open"


# ---------------------------------------------------------------------------
# SIEMEngine — ingestion
# ---------------------------------------------------------------------------

class TestSIEMEngineIngestion:
    def _make_engine_with_rule(self, threshold=1):
        engine = SIEMEngine()
        rule = CorrelationRule(
            "CR-001", "Auth Fail", "Multiple failures",
            Severity.HIGH, EventCategory.AUTHENTICATION,
            threshold=threshold, window_seconds=300,
        )
        engine.add_rule(rule)
        return engine

    def _make_event(self, event_id="EVT-001", category=EventCategory.AUTHENTICATION,
                    source_host="host-01"):
        return SecurityEvent(event_id, source_host, category, "Test", "raw")

    def test_ingest_single_event_above_threshold_creates_alert(self):
        engine = self._make_engine_with_rule(threshold=1)
        alerts = engine.ingest(self._make_event())
        assert len(alerts) == 1

    def test_ingest_below_threshold_no_alert(self):
        engine = self._make_engine_with_rule(threshold=3)
        alerts = engine.ingest(self._make_event("EVT-001"))
        assert len(alerts) == 0

    def test_ingest_threshold_reached_creates_alert(self):
        engine = self._make_engine_with_rule(threshold=3)
        for i in range(3):
            alerts = engine.ingest(self._make_event(f"EVT-{i:03d}"))
        assert len(alerts) > 0

    def test_duplicate_alert_not_raised_within_window(self):
        engine = self._make_engine_with_rule(threshold=1)
        engine.ingest(self._make_event("EVT-001"))
        second_alerts = engine.ingest(self._make_event("EVT-002"))
        # Same rule+host within window → appended to existing alert, not new alert
        assert len(second_alerts) == 0

    def test_different_hosts_get_separate_alerts(self):
        engine = self._make_engine_with_rule(threshold=1)
        alerts1 = engine.ingest(self._make_event("EVT-001", source_host="host-01"))
        alerts2 = engine.ingest(self._make_event("EVT-002", source_host="host-02"))
        assert len(alerts1) == 1
        assert len(alerts2) == 1

    def test_events_stored_after_ingest(self):
        engine = self._make_engine_with_rule()
        engine.ingest(self._make_event("EVT-001"))
        assert len(engine._events) == 1

    def test_alert_has_correct_rule_id(self):
        engine = self._make_engine_with_rule()
        alerts = engine.ingest(self._make_event())
        assert alerts[0].rule_id == "CR-001"

    def test_alert_has_correct_source_host(self):
        engine = self._make_engine_with_rule()
        alerts = engine.ingest(self._make_event(source_host="secure-host-01"))
        assert alerts[0].source_host == "secure-host-01"

    def test_wrong_category_event_no_alert(self):
        engine = self._make_engine_with_rule()
        event = self._make_event(category=EventCategory.NETWORK)
        alerts = engine.ingest(event)
        assert len(alerts) == 0

    def test_disable_rule_stops_alerts(self):
        engine = self._make_engine_with_rule()
        engine.disable_rule("CR-001")
        alerts = engine.ingest(self._make_event())
        assert len(alerts) == 0


# ---------------------------------------------------------------------------
# SIEMEngine — alert queries
# ---------------------------------------------------------------------------

class TestSIEMEngineAlertQueries:
    def _populated_engine(self):
        engine = SIEMEngine()
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM]:
            engine._alert_counter += 1
            alert = SIEMAlert(
                alert_id=f"ALT-{engine._alert_counter:05d}",
                rule_id="CR-T",
                rule_name="Test",
                severity=sev,
                source_host="host",
                message="msg",
                triggered_events=[],
            )
            engine._alerts.append(alert)
        return engine

    def test_open_alerts_returns_all_open(self):
        engine = self._populated_engine()
        assert len(engine.open_alerts()) == 3

    def test_open_alerts_with_min_severity_filters(self):
        engine = self._populated_engine()
        high_plus = engine.open_alerts(min_severity=Severity.HIGH)
        severities = {a.severity for a in high_plus}
        assert Severity.MEDIUM not in severities
        assert Severity.HIGH in severities
        assert Severity.CRITICAL in severities

    def test_critical_alerts_only_returns_critical(self):
        engine = self._populated_engine()
        critical = engine.critical_alerts()
        assert all(a.severity == Severity.CRITICAL for a in critical)
        assert len(critical) == 1

    def test_resolved_alert_not_in_open(self):
        engine = self._populated_engine()
        alert = engine._alerts[0]
        alert.resolve("closed")
        open_ids = {a.alert_id for a in engine.open_alerts()}
        assert alert.alert_id not in open_ids

    def test_false_positive_rate_zero_when_none(self):
        engine = self._populated_engine()
        assert engine.false_positive_rate() == 0.0

    def test_false_positive_rate_calculated_correctly(self):
        engine = self._populated_engine()
        engine._alerts[0].mark_false_positive("benign")
        rate = engine.false_positive_rate()
        assert abs(rate - round(1/3, 3)) < 0.001

    def test_false_positive_rate_empty_engine(self):
        engine = SIEMEngine()
        assert engine.false_positive_rate() == 0.0


# ---------------------------------------------------------------------------
# SIEMEngine — summary
# ---------------------------------------------------------------------------

class TestSIEMEngineSummary:
    def test_summary_keys(self):
        engine = SIEMEngine()
        summary = engine.summary()
        for key in ("total_events_ingested", "total_alerts_raised", "open_alerts",
                     "critical_open", "false_positive_rate", "by_severity", "active_rules"):
            assert key in summary

    def test_summary_active_rules_count(self):
        engine = build_defence_siem()
        summary = engine.summary()
        assert summary["active_rules"] == 8


# ---------------------------------------------------------------------------
# Factory helpers
# ---------------------------------------------------------------------------

class TestFactoryHelpers:
    def test_build_defence_siem_has_rules(self):
        engine = build_defence_siem()
        assert len(engine._rules) == 8

    def test_build_defence_siem_all_rules_enabled(self):
        engine = build_defence_siem()
        assert all(r.enabled for r in engine._rules.values())

    def test_build_sample_events_non_empty(self):
        events = build_sample_events()
        assert len(events) > 0

    def test_build_sample_events_have_different_categories(self):
        events = build_sample_events()
        categories = {e.category for e in events}
        assert len(categories) > 1

    def test_ingesting_sample_events_raises_alerts(self):
        engine = build_defence_siem()
        events = build_sample_events()
        all_alerts = []
        for event in events:
            all_alerts.extend(engine.ingest(event))
        assert len(all_alerts) > 0

    def test_critical_rule_triggers_on_root_ssh(self):
        engine = build_defence_siem()
        root_ssh_event = SecurityEvent(
            "EVT-ROOT", "secure-host-01", EventCategory.AUTHENTICATION,
            "Root login via SSH", "sshd: Accepted for root",
            severity=Severity.CRITICAL, user="root",
        )
        alerts = engine.ingest(root_ssh_event)
        critical = [a for a in alerts if a.severity == Severity.CRITICAL]
        assert len(critical) > 0

    def test_compliance_rule_triggers_on_fips_event(self):
        engine = build_defence_siem()
        fips_event = SecurityEvent(
            "EVT-FIPS", "secure-host-01", EventCategory.COMPLIANCE,
            "FIPS crypto policy disabled", "update-crypto-policies: set LEGACY",
            severity=Severity.CRITICAL,
        )
        alerts = engine.ingest(fips_event)
        assert len(alerts) > 0
