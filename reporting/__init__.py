"""AURIX reporting: two evidence-grounded, locally generated forensic reports."""
from .generator import generate_reports, ReportError
__all__ = ["generate_reports", "ReportError"]
