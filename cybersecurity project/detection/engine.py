
from datetime import datetime, timedelta, timezone

from database.db import get_db
from detection.risk import score_risk


def parse_time(value):

    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed

    except (ValueError, AttributeError):
        return datetime.now(timezone.utc)


def analyze_event(event):

    username = event["username"]
    timestamp = event["timestamp"]
    current = parse_time(timestamp)

    db = get_db()

    try:

        rows = db.execute("""
            SELECT *
            FROM auth_events
            WHERE username = ?
            ORDER BY id DESC
            LIMIT 200
        """, (username,)).fetchall()

        recent = []

        for row in rows:

            event_time = parse_time(row["timestamp"])
            difference = current - event_time

            if timedelta(0) <= difference <= timedelta(minutes=10):
                recent.append(dict(row))

        # Count previous failed attempts in 60 seconds
        failed_60 = 0

        for row in recent:

            event_time = parse_time(row["timestamp"])

            if (
                current - event_time <= timedelta(seconds=60)
                and not row["success"]
            ):
                failed_60 += 1

        signals = []

        # Include the current event if it failed
        if not event["success"]:
            failed_60 += 1

        # Rule 1: Brute-force detection
        if failed_60 >= 5:
            signals.append((
                "Five or more failed attempts in 60 seconds",
                40
            ))

        # Rule 2: Successful login after repeated failures
        if event["success"] and failed_60 >= 5:
            signals.append((
                "Successful login following repeated failures",
                30
            ))

        # Rule 3: New device detection
        known_devices = {
            row["device_id"] for row in rows
        }

        if (
            event["device_id"] not in known_devices
            and rows
        ):
            signals.append((
                "Login from a new device identifier",
                15
            ))

        # Rule 4: Unusual login time
        if current.hour < 7 or current.hour >= 22:
            signals.append((
                "Login outside the usual 07:00-22:00 window",
                10
            ))

        # Rule 5: Multiple IP addresses
        distinct_ips = {
            row["ip_address"]
            for row in recent
            if not row["success"]
        }

        if not event["success"]:
            distinct_ips.add(event["ip_address"])

        if len(distinct_ips) >= 3:
            signals.append((
                "Failed attempts from multiple IP addresses",
                20
            ))

        # Calculate risk
        score, level = score_risk(signals)

        reasons = [
            reason for reason, weight in signals
        ]

        # Save authentication event
        cursor = db.execute("""
            INSERT INTO auth_events (
                username,
                timestamp,
                ip_address,
                device_id,
                success,
                risk_score,
                risk_level,
                reasons
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            username,
            timestamp,
            event["ip_address"],
            event["device_id"],
            int(event["success"]),
            score,
            level,
            "; ".join(reasons)
        ))

        event_id = cursor.lastrowid
        incident_id = None

        # Create incident for medium/high risk
        if level in ("medium", "high"):

            incident_type = " | ".join(reasons)

            description = (
                "; ".join(reasons)
                or "Risk threshold reached"
            )

            cutoff = (
                current - timedelta(minutes=2)
            ).isoformat()

            previous_incident = db.execute("""
                SELECT id
                FROM incidents
                WHERE username = ?
                AND incident_type = ?
                AND timestamp >= ?
                ORDER BY id DESC
                LIMIT 1
            """, (
                username,
                incident_type,
                cutoff
            )).fetchone()

            if previous_incident is None:

                cursor = db.execute("""
                    INSERT INTO incidents (
                        event_id,
                        username,
                        timestamp,
                        incident_type,
                        severity,
                        risk_score,
                        description
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    event_id,
                    username,
                    timestamp,
                    incident_type,
                    level,
                    score,
                    description
                ))

                incident_id = cursor.lastrowid

        db.commit()

        return {
            "event_id": event_id,
            "username": username,
            "timestamp": timestamp,
            "ip_address": event["ip_address"],
            "device_id": event["device_id"],
            "success": event["success"],
            "risk_score": score,
            "risk_level": level,
            "reasons": reasons,
            "incident_id": incident_id
        }

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()

