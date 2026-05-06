from datetime import datetime, timedelta
from state.event_store import activity_counter

def detect_port_scan(ip):
    now = datetime.utcnow()
    activity_counter[ip].append(now)

    one_minute_ago = now - timedelta(minutes=1)

    activity_counter[ip] = [
        t for t in activity_counter[ip] if t > one_minute_ago
    ]

    if len(activity_counter[ip]) >= 5:
        return "port_scan"

    return None