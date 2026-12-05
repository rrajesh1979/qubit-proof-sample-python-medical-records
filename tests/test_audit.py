from dataclasses import replace

from medrecords.audit import AuditLog


def test_audit_trail_verifies(ec_pem):
    log = AuditLog(ec_pem)
    log.record("dr.smith", "read", "p-1")
    log.record("nurse.lee", "update", "p-1")
    assert log.verify()


def test_edited_audit_entry_is_detected(ec_pem):
    log = AuditLog(ec_pem)
    entry = log.record("dr.smith", "read", "p-1")
    log.entries[0] = replace(entry, body=entry.body.replace(b"read", b"none"))
    assert not log.verify()
