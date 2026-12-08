"""Demo-only approver PINs for the seeded synthetic data (fix 2).

policy.yaml stores only salted PBKDF2 hashes of these. They exist so the harness, the
tests and the README quickstart can approve the seeded cases; they are not secrets and
must never be reused for anything real.
"""
from __future__ import annotations

DEMO_PINS: dict[str, str] = {
    "APR-01": "246810",  # approver (not the opener of any seeded case)
    "INV-01": "135791",  # opened CASE-B and CASE-C
    "INV-02": "975313",  # opened CASE-INNOCENT
}
