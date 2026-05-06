from flask import Flask, request, jsonify, render_template
from datetime import datetime
from sqlalchemy import select, func, desc

from database.db import engine
from database.models import logs, threat_alerts

from ingestion.log_ingestion import ingest_log

from flask_socketio import SocketIO, emit

import os
import database.main as db

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")

def serialize_log(log: dict):
    log = log.copy()

    if isinstance(log.get("timestamp"), datetime):
        log["timestamp"] = log["timestamp"].isoformat()

    return log

@app.route("/")
def home():
    return "API Running"

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")

@app.route("/api/ingest/log", methods=["POST"])
def ingest():

    data = request.get_json()
    raw_message = data.get("message")

    result = ingest_log(raw_message)

    if "error" in result:
        return jsonify(result), 400

    parsed = result["parsed_log"]
    score = result["threat_score"]
    events = result["events"]

    with engine.begin() as conn:

        log_id = conn.execute(
            logs.insert().values(**parsed)
        ).inserted_primary_key[0]

        if score > 0:
            conn.execute(
                threat_alerts.insert().values(
                    log_id=log_id,
                    threat_type=",".join(events),
                    threat_score=score,
                    description=result["severity"],
                    is_resolved=False,
                    created_at=datetime.utcnow()
                )
            )

    socketio.emit(
        "new_log",
        serialize_log(parsed),
        namespace="/logs"
    )

    socketio.emit(
        "threat_alert",
        {
            "log_id": log_id,
            "threat_score": score,
            "events": events
        },
        namespace="/logs"
)

    return jsonify(result), 201

@app.route("/api/alerts", methods=["GET"])
def get_alerts():

    with engine.begin() as conn:
        result = conn.execute(threat_alerts.select())
        alerts = [dict(row._mapping) for row in result]

    return jsonify(alerts)

@app.route("/api/stats", methods=["GET"])
def stats():

    with engine.begin() as conn:

        # total logs
        logs_count = conn.execute(
            select(func.count()).select_from(logs)
        ).scalar()

        # total alerts
        alerts_count = conn.execute(
            select(func.count()).select_from(threat_alerts)
        ).scalar()

        # high risk alerts
        high_risk = conn.execute(
            select(func.count())
            .select_from(threat_alerts)
            .where(threat_alerts.c.threat_score >= 70)
        ).scalar()

    return jsonify({
        "total_logs": logs_count,
        "total_alerts": alerts_count,
        "high_risk_alerts": high_risk
    })

@app.route("/api/top-attackers", methods=["GET"])
def top_attackers():

    with engine.begin() as conn:

        result = conn.execute(
            select(
                threat_alerts.c.log_id,
                func.count(threat_alerts.c.id).label("attack_count")
            )
            .group_by(threat_alerts.c.log_id)
            .order_by(desc("attack_count"))
            .limit(5)
        ).fetchall()

    return jsonify([
        {
            "log_id": row.log_id,
            "attack_count": row.attack_count
        }
        for row in result
    ])

@socketio.on("connect", namespace="/logs")
def handle_connect():
    print("Dashboard connected")





if __name__ == "__main__":
    socketio.run(app, debug=True)