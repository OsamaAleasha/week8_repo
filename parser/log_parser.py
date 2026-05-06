import re
from datetime import datetime

# =========================
# CORE UTILITIES
# =========================

IP_REGEX = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"

# Common timestamp patterns
ISO_PATTERN = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
SYSLOG_PATTERN = r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"

# pfSense pattern
PF_SENSE_REGEX = re.compile(
    r"(?P<action>\w+)\s+"
    r"(?P<direction>in|out)\s+on\s+"
    r"(?P<interface>\w+):\s+"
    r"(?P<src_ip>\d+\.\d+\.\d+\.\d+):(?P<src_port>\d+)\s+->\s+"
    r"(?P<dst_ip>\d+\.\d+\.\d+\.\d+):(?P<dst_port>\d+)\s+"
    r"(?P<protocol>\w+)"
)

# Extract all IP addresses from a log message.
def extract_ips(message):
    if not message:
        return []
    
    return re.findall(IP_REGEX, message)


# Extract timestamp from a log message.
def extract_timestamp(message):
    if not message:
        return None
    
    # 1. ISO format (2026-05-06T12:33:10)
    iso_match = re.search(ISO_PATTERN, message)
    if iso_match:
        try:
            return datetime.fromisoformat(iso_match.group())
        except:
            pass

    # 2. Syslog format (May 6 12:33:10)
    syslog_match = re.search(SYSLOG_PATTERN, message)
    if syslog_match:
        try:
            return datetime.strptime(syslog_match.group(), "%b %d %H:%M:%S").replace(
                year=datetime.utcnow().year
            )
        except:
            pass

    return None



# =========================
# EVENT DETECTION
# =========================

# Classify log event type based on keywords.
def detect_event_type(message):
    msg = message.lower()

    if "failed login" in msg or "authentication failure" in msg:
        return "failed_login"
    
    if "login success" in msg or "accepted password" in msg:
        return "login_success"
    
    if "blocked" in msg or "denied" in msg or "firewall" in msg:
        return "firewall_block"

    if "connection" in msg or "tcp" in msg or "udp" in msg:
        return "network_connection"
    
    return "unknown"


# =========================
# SEVERITY ENGINE
# =========================

# Assign severity level based on event type.
def detect_severity(event_type):
    severity_map = {
        "failed_login": "medium",
        "login_success": "low",
        "firewall_block": "high",
        "network_connection": "low",
        "unknown": "low"
    }

    return severity_map.get(event_type, "low")


# =========================
# LOG TYPE PARSERS
# =========================

def parse_auth_log(message, ips, event_type, severity, timestamp):
    return {
        "timestamp": timestamp,
        "source_ip": ips[0] if len(ips) > 0 else None,
        "destination_ip": None,
        "event_type": event_type,
        "severity": severity,
        "raw_message": message,

        "parsed_data": {
            "log_source": "system_auth",
            "details": {}
        }
    }


def parse_network_log(message, ips, event_type, severity, timestamp):
    return {
        "timestamp": timestamp,
        "source_ip": ips[0] if len(ips) > 0 else None,
        "destination_ip": ips[1] if len(ips) > 1 else None,
        "event_type": event_type,
        "severity": severity,
        "raw_message": message,
        
        "parsed_data": {
            "log_source": "system_network",
            "details": {}
        }
    }

def parse_pfsense_firewall_log(message: str):
    match = PF_SENSE_REGEX.search(message)

    if not match:
        return None  # not a pfSense-style log

    data = match.groupdict()

    action = data["action"].lower()

    # SOC-style severity mapping
    severity_map = {
        "block": "high",
        "reject": "high",
        "pass": "low"
    }

    severity = severity_map.get(action, "medium")

    return {
    "timestamp": datetime.utcnow(),
    "source_ip": data["src_ip"],
    "destination_ip": data["dst_ip"],
    "event_type": "firewall_block",
    "severity": severity,
    "raw_message": message,

    "parsed_data": {
        "log_source": "pfsense",
        "details": {
            "action": action,
            "direction": data["direction"],
            "interface": data["interface"],
            "source_port": int(data["src_port"]),
            "destination_port": int(data["dst_port"]),
            "protocol": data["protocol"]
        }
    }
}


def parse_generic_log(message, ips, event_type, severity, timestamp):
    return {
        "timestamp": timestamp,
        "source_ip": ips[0] if len(ips) > 0 else None,
        "destination_ip": None,
        "event_type": event_type,
        "severity": severity,
        "raw_message": message,
        
        "parsed_data": {
            "log_source": "unknown",
            "details": {}
        }
    }


# =========================
# MAIN ROUTER
# =========================

def parse_log(message):
    ips = extract_ips(message)
    event_type = detect_event_type(message)
    severity = detect_severity(event_type)

    timestamp = extract_timestamp(message) or datetime.utcnow()

    if event_type in ["failed_login", "login_success"]:
        return parse_auth_log(message, ips, event_type, severity, timestamp)

    elif event_type == "network_connection":
        return parse_network_log(message, ips, event_type, severity, timestamp)

    elif event_type == "firewall_block":
        return parse_pfsense_firewall_log(message)

    else:
        return parse_generic_log(message, ips, event_type, severity, timestamp)