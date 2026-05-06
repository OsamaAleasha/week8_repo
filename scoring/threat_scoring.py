def calculate_threat_score(events):

    score = 0

    if "blacklisted_ip" in events:
        score += 50

    if "brute_force" in events:
        score += 30

    if "port_scan" in events:
        score += 40

    if "firewall_abuse" in events:
        score += 20

    return min(score, 100)


def get_severity(score):

    if score <= 30:
        return "Low"
    elif score <= 60:
        return "Medium"
    elif score <= 80:
        return "High"
    else:
        return "Critical"