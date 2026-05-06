from sqlalchemy import MetaData, Table, Column, Integer, String, Text, ForeignKey, DateTime, JSON, Boolean
from datetime import datetime

metadata = MetaData()

logs = Table(
    "logs",
    metadata,
    Column("id", Integer, primary_key=True),

    Column("timestamp", DateTime, nullable=False),  # when event actually happened

    Column("source_ip", String(45)),        # supports IPv6
    Column("destination_ip", String(45)),

    Column("event_type", String(100)),      # login, firewall_block, connection
    Column("severity", String(50)),         # low, medium, high

    Column("raw_message", Text),            # original log line
    Column("parsed_data", JSON),            # structured JSON data

    Column("created_at", DateTime, default=datetime.utcnow),
)

threat_alerts = Table(
    "threat_alerts",
    metadata,
    Column("id", Integer, primary_key=True),

    Column("log_id", Integer, ForeignKey("logs.id", ondelete="CASCADE")),

    Column("threat_type", String(100)),     # brute_force, port_scan, etc.
    Column("threat_score", Integer),        # 0–100

    Column("description", Text),

    Column("is_resolved", Boolean, default=False),

    Column("created_at", DateTime, default=datetime.utcnow),
)