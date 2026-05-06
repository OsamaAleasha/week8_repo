from parser.log_parser import parse_log
from detection.engine import run_detection
from scoring.threat_scoring import calculate_threat_score, get_severity


def ingest_log(raw_message):
    """
    Main SIEM ingestion pipeline (pure logic, no Flask, no DB)
    """

    # 1. Validate input
    if not raw_message:
        return {"error": "Missing message"}

    # 2. Parse log
    parsed = parse_log(raw_message)

    if not parsed:
        return {"error": "Invalid log format"}

    # 3. Run detection engine
    events = run_detection(parsed)

    # 4. Threat scoring
    score = calculate_threat_score(events)
    severity = get_severity(score)

    # 5. Return structured SIEM result
    return {
        "parsed_log": parsed,
        "events": events,
        "threat_score": score,
        "severity": severity
    }