"""Every OWASP mapping in docs/owasp-api-case-study.md must be real.

The case-study page claims the demo exercises specific gateway signals.
This test runs the demo and asserts each claimed signal is emitted, so
the published coverage table can never drift away from the code.
"""
from pathlib import Path

from apishield.demo import run_demo

PAGE = Path(__file__).resolve().parent.parent / "docs" / "owasp-api-case-study.md"

CLAIMED_SIGNALS = [
    "bola.cross_principal_access",
    "jwt.alg_none",
    "auth_abuse.rate_anomaly",
    "data_exposure.email_addresses",
    "data_exposure.card_number",
    "security_headers.missing",
]


def test_case_study_signals_are_emitted_by_the_demo():
    text = "\n".join(run_demo("monitor") + run_demo("enforce"))
    for signal in CLAIMED_SIGNALS:
        assert signal in text, signal


def test_case_study_page_names_every_signal():
    page = PAGE.read_text(encoding="utf-8")
    for signal in CLAIMED_SIGNALS:
        assert signal in page, signal
    for category in ["API1:2023", "API2:2023", "API3:2023", "API8:2023"]:
        assert category in page, category
