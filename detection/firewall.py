from datetime import datetime, timedelta
from state.event_store import firewall_blocks

def detect_firewall_abuse(ip, event_type):

    if event_type != "firewall_block":
        return None

    now = datetime.utcnow()
    firewall_blocks[ip].append(now)

    one_minute_ago = now - timedelta(minutes=1)

    firewall_blocks[ip] = [
        t for t in firewall_blocks[ip] if t > one_minute_ago
    ]

    if len(firewall_blocks[ip]) >= 3:
        return "firewall_abuse"

    return None