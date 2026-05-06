from detection.brute_force import detect_brute_force
from detection.port_scan import detect_port_scan
from detection.firewall import detect_firewall_abuse

def run_detection(parsed_log):

    ip = parsed_log["source_ip"]
    event_type = parsed_log["event_type"]

    events = []

    r1 = detect_brute_force(ip, event_type)
    r2 = detect_port_scan(ip)
    r3 = detect_firewall_abuse(ip, event_type)

    if r1: events.append(r1)
    if r2: events.append(r2)
    if r3: events.append(r3)

    return events