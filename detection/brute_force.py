from datetime import datetime, timedelta
from state.event_store import failed_logins

def detect_brute_force(ip, event_type):

    if event_type != "failed_login":
        return None

    now = datetime.utcnow()
    failed_logins[ip].append(now)

    one_minute_ago = now - timedelta(minutes=1)

    failed_logins[ip] = [
        t for t in failed_logins[ip] if t > one_minute_ago
    ]

    if len(failed_logins[ip]) >= 5:
        return "brute_force"

    return None