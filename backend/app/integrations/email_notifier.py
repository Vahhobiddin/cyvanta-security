"""
Email Notification Integration for Contact Inquiries.
Strictly distinguishes between:
  1. Inquiry stored in PostgreSQL database.
  2. Email notification delivered via configured SMTP provider.
Never claims an email was sent unless an SMTP provider is explicitly configured
and confirms delivery without error.
"""
from email.message import EmailMessage
import smtplib
from typing import Any, Dict
from ..config import settings


def send_inquiry_notification_email(inquiry: Dict[str, Any]) -> Dict[str, Any]:
    """
    Attempts to send an email notification for a newly stored contact inquiry
    ONLY when SMTP is explicitly enabled and configured.
    Returns an explicit status dictionary describing whether an email provider
    was configured and whether delivery was confirmed.
    """
    if not settings.is_email_configured:
        return {
            "configured": False,
            "sent": False,
            "status": "NOT_CONFIGURED",
            "detail": (
                "Email notification was not sent because no email provider (SMTP) is configured. "
                "The inquiry has been stored in the PostgreSQL database."
            ),
        }

    msg = EmailMessage()
    msg["Subject"] = (
        f"[CYVANTA SECURITY] New Service Inquiry {inquiry['inquiry_id']} — {inquiry['service_of_interest']}"
    )
    msg["From"] = settings.smtp_from_email
    msg["To"] = settings.contact_notification_email
    msg["Reply-To"] = inquiry["business_email"]

    body = (
        f"A new cybersecurity service inquiry has been stored in the CYVANTA SECURITY PostgreSQL database.\n\n"
        f"Inquiry ID          : {inquiry['inquiry_id']}\n"
        f"Full Name           : {inquiry['full_name']}\n"
        f"Company / Org       : {inquiry['company_name']}\n"
        f"Business Email      : {inquiry['business_email']}\n"
        f"Service of Interest : {inquiry['service_of_interest']}\n"
        f"Submitted At (UTC)  : {inquiry['created_at']}\n\n"
        f"Message:\n{inquiry['message']}\n"
    )
    msg.set_content(body)

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=8) as server:
            server.ehlo()
            if settings.smtp_use_tls:
                server.starttls()
                server.ehlo()
            if settings.smtp_username and settings.smtp_password:
                server.login(settings.smtp_username, settings.smtp_password)
            refused = server.send_message(msg)
            if refused:
                return {
                    "configured": True,
                    "sent": False,
                    "status": "RECIPIENT_REFUSED",
                    "detail": (
                        "Inquiry was stored in the database, but the SMTP server refused recipient delivery."
                    ),
                }
        return {
            "configured": True,
            "sent": True,
            "status": "DELIVERED",
            "detail": (
                f"Email notification confirmed delivered via SMTP ({settings.smtp_host}) "
                f"to {settings.contact_notification_email}."
            ),
        }
    except Exception as exc:
        return {
            "configured": True,
            "sent": False,
            "status": "DELIVERY_FAILED",
            "detail": (
                f"Inquiry was stored in the database, but email notification delivery failed "
                f"({type(exc).__name__}: {str(exc)[:140]})."
            ),
        }
