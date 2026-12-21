import logging

import gb_db
import settings


def queue_email_task(task):
    gb_db.add_outgoing_email(task)


def _admin_emails():
    from . import core

    emails = set()
    with core.subscribers_lock:
        for data in core.subscribers.values():
            tags = [str(t).upper() for t in (data.get("tags") or [])]
            if "ADMIN" in tags and not data.get("blocked") and "@" in str(data.get("email") or ""):
                emails.add(str(data["email"]).strip().lower())
    emails.update(e.lower() for e in getattr(settings, "ADMIN_ALERT_EMAILS", []) or [])
    return emails


def queue_sos_email_notification(sos_code, subject, body, extra_recipients=None, use_fallback=False):
    """Queue SOS emails.

    use_fallback: nobody is tagged for this SOS type. If this type has no email
    set up either, send to the general SOS email list plus admins instead.
    """
    email_enabled_map = {
        "SOS": settings.SOS_EMAIL_ENABLED,
        "SOSM": settings.SOSM_EMAIL_ENABLED,
        "SOSF": settings.SOSF_EMAIL_ENABLED,
        "SOSP": settings.SOSP_EMAIL_ENABLED,
    }
    email_recipients_map = {
        "SOS": settings.SOS_EMAIL_RECIPIENTS,
        "SOSM": settings.SOSM_EMAIL_RECIPIENTS,
        "SOSF": settings.SOSF_EMAIL_RECIPIENTS,
        "SOSP": settings.SOSP_EMAIL_RECIPIENTS,
    }

    enabled = bool(email_enabled_map.get(sos_code))
    system_recipients = set(email_recipients_map.get(sos_code, []) or []) if enabled else set()
    if use_fallback and not system_recipients:
        system_recipients = set(settings.SOS_EMAIL_RECIPIENTS or []) if settings.SOS_EMAIL_ENABLED else set()
        try:
            system_recipients |= _admin_emails()
        except Exception as e:
            logging.error(f"Could not collect admin emails for SOS fallback: {e}")
        enabled = True
    if not enabled and not extra_recipients:
        return

    user_recipients = extra_recipients if extra_recipients else set()
    final_recipients = sorted(system_recipients.union(user_recipients))

    if not final_recipients:
        logging.warning(f"SOS email for {sos_code} is enabled, but no recipients are configured.")
        return

    logging.info(f"Queueing SOS email notification to: {final_recipients}")
    for recipient in final_recipients:
        task = {
            "recipient": recipient,
            "subject": subject,
            "body": body,
            "sender_node": "GuardianBridge",
            "is_sos": True,
        }
        gb_db.add_outgoing_email(task)
