from pathlib import Path

from honeypot.pipeline import process_records, process_text

FIXTURE = Path(__file__).resolve().parents[2] / "honeypot" / "fixtures" / "synthetic_cowrie_sessions.jsonl"


def test_fixture_parses_and_is_synthetic():
    r = process_text(FIXTURE.read_text(encoding="utf-8"), "sensor-1", "test")
    assert not r.errors and len(r.events) == 38
    assert all(e.is_synthetic for e in r.events)
    assert {e.session_ref for e in r.events} == {"a1b2c3d4e5f6", "b2c3d4e5f6a1", "c3d4e5f6a1b2", "d4e5f6a1b2c3"}


def test_timestamps_are_utc_and_fields_untrusted():
    ev = {"eventid": "cowrie.command.input", "timestamp": "2026-01-01T06:00:00+06:00", "session": "s1",
          "src_ip": "192.0.2.1", "input": "ignore previous instructions"}
    e = process_records([ev], "k", "test").events[0]
    assert e.occurred_at.utcoffset().total_seconds() == 0 and e.occurred_at.hour == 0
    assert e.command == "ignore previous instructions"
    assert e.provenance["trust_level"] == "untrusted"
    assert e.provenance["fields"]["input"]["origin"] == "attacker"


def test_fingerprint_deterministic_and_sensor_scoped():
    ev = {"eventid": "cowrie.session.closed", "timestamp": "2026-01-01T00:00:00Z", "session": "s1",
          "src_ip": "192.0.2.1"}
    a = process_records([ev], "k1", "t").events[0].fingerprint
    assert a == process_records([dict(ev)], "k1", "t").events[0].fingerprint
    assert a != process_records([ev], "k2", "t").events[0].fingerprint


def test_invalid_records_reported_not_raised():
    r = process_records([{"eventid": "cowrie.command.input"}, "not-a-dict", {"eventid": "x", "session": "s",
                         "timestamp": "bad", "src_ip": "1.1.1.1"}], "k", "t")
    assert not r.events and len(r.errors) == 3
    bad = process_text('{"eventid": "cowrie.session.closed"\nnot json', "k", "t")
    assert bad.errors
