"""Audit logging package for P3394 (Phase M Step 12).

Exports the two singleton accessors for the process-global audit writers.
"""

from p3394.audit.log import (
    AuditLogWriter,
    get_inbound_audit_writer,
    get_outbound_audit_writer,
    utc_now_iso,
)

__all__ = [
    "AuditLogWriter",
    "get_inbound_audit_writer",
    "get_outbound_audit_writer",
    "utc_now_iso",
]
