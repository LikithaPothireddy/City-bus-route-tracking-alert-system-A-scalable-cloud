"""
City Bus Route Tracking & Alert System: A Scalable Cloud Infrastructure Solution
Single-file Flask backend supporting:
  - AWS Mode: Amazon DynamoDB + Amazon SNS via Boto3 default credential chain
    (IAM Roles & EC2 Instance Profiles; zero hardcoded credentials).
  - Local Demo Mode: Thread-safe persistent JSON store in instance/demo_data.json
    with realistic city transit data and local SNS email simulation.
"""

from __future__ import annotations

import csv
import functools
import io
import json
import logging
import math
import os
import re
import secrets
import tempfile
import threading
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

try:
    import boto3
    from botocore.config import Config as BotoConfig
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

    BOTO3_AVAILABLE = True
except ImportError:
    boto3 = None
    BotoConfig = None
    BotoCoreError = Exception
    ClientError = Exception
    NoCredentialsError = Exception
    BOTO3_AVAILABLE = False

# ---------------------------------------------------------------------------
# Logging & Paths
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("city_bus_tracker")

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
LOCAL_DB_PATH = INSTANCE_DIR / "demo_data.json"
SECRET_KEY_PATH = INSTANCE_DIR / ".secret_key"

# ---------------------------------------------------------------------------
# Security & Application Configuration (Non-secret env vars only)
# ---------------------------------------------------------------------------
def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key and env_key != "replace-with-a-strong-random-value-in-production":
        return env_key
    if SECRET_KEY_PATH.exists():
        saved = SECRET_KEY_PATH.read_text(encoding="utf-8").strip()
        if len(saved) >= 32:
            return saved
    generated = secrets.token_hex(32)
    try:
        SECRET_KEY_PATH.write_text(generated, encoding="utf-8")
        os.chmod(SECRET_KEY_PATH, 0o600)
    except OSError:
        pass
    return generated


app = Flask(__name__)
app.config.update(
    SECRET_KEY=_load_or_create_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    JSON_SORT_KEYS=False,
)

# AWS non-secret configuration
APP_MODE_CONFIG = os.environ.get("APP_MODE", "auto").strip().lower()
AWS_REGION = os.environ.get("AWS_REGION", os.environ.get("AWS_DEFAULT_REGION", "ap-south-1")).strip()
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "").strip()
GPS_API_KEY = os.environ.get("GPS_API_KEY", "").strip()

TABLE_NAMES = {
    "users": os.environ.get("USERS_TABLE", "BusTransit_Users"),
    "routes": os.environ.get("ROUTES_TABLE", "BusTransit_Routes"),
    "stops": os.environ.get("STOPS_TABLE", "BusTransit_Stops"),
    "buses": os.environ.get("BUSES_TABLE", "BusTransit_Buses"),
    "tracking_history": os.environ.get("TRACKING_HISTORY_TABLE", "BusTransit_TrackingHistory"),
    "alerts": os.environ.get("ALERTS_TABLE", "BusTransit_AlertSubscriptions"),
    "notifications": os.environ.get("NOTIFICATIONS_TABLE", "BusTransit_AlertNotifications"),
}

PASSWORD_HASH_METHOD = "pbkdf2:sha256:600000"
ALERT_COOLDOWN_MINUTES = int(os.environ.get("ALERT_COOLDOWN_MINUTES", "5"))
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------
def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        cleaned = ts.replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def safe_float(value: Any, default: float | None = None) -> float | None:
    try:
        num = float(value)
        if math.isnan(num) or math.isinf(num):
            return default
        return num
    except (TypeError, ValueError):
        return default


def safe_int(value: Any, default: int | None = None) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def to_dynamo_value(obj: Any) -> Any:
    if isinstance(obj, bool) or obj is None:
        return obj
    if isinstance(obj, float):
        return Decimal(str(round(obj, 6)))
    if isinstance(obj, int):
        return obj
    if isinstance(obj, list):
        return [to_dynamo_value(i) for i in obj]
    if isinstance(obj, dict):
        return {k: to_dynamo_value(v) for k, v in obj.items()}
    return obj


def from_dynamo_value(obj: Any) -> Any:
    if isinstance(obj, Decimal):
        return int(obj) if obj % 1 == 0 else float(obj)
    if isinstance(obj, list):
        return [from_dynamo_value(i) for i in obj]
    if isinstance(obj, dict):
        return {k: from_dynamo_value(v) for k, v in obj.items()}
    return obj


def sanitize_user(user: dict[str, Any] | None) -> dict[str, Any] | None:
    if not user:
        return None
    return {k: v for k, v in user.items() if k != "password_hash"}


# ---------------------------------------------------------------------------
# Transit Geo & ETA Calculations (Haversine Formula)
# ---------------------------------------------------------------------------
def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    earth_radius_km = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = (
        math.sin(dphi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    )
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    return earth_radius_km * c


def bearing_degrees(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dlambda = math.radians(lon2 - lon1)
    y = math.sin(dlambda) * math.cos(phi2)
    x = math.cos(phi1) * math.sin(phi2) - math.sin(phi1) * math.cos(phi2) * math.cos(dlambda)
    deg = (math.degrees(math.atan2(y, x)) + 360.0) % 360.0
    return round(deg, 1)


def estimate_eta_minutes(distance_km: float, speed_kmh: float, status: str = "on_time") -> int:
    if distance_km <= 0.08:
        return 0
    # Use a realistic urban effective speed when bus is momentarily stopped at signals
    effective_speed = speed_kmh if speed_kmh >= 8.0 else 22.0
    if status == "delayed":
        effective_speed = max(10.0, effective_speed * 0.72)
    raw_minutes = (distance_km / effective_speed) * 60.0
    # Add modest signal/boarding buffer per km
    buffered = raw_minutes + min(3.0, distance_km * 0.35)
    return max(1, min(180, int(round(buffered))))


# ---------------------------------------------------------------------------
# Realistic City Transit Seed Data (MetroGrid City)
# ---------------------------------------------------------------------------
def build_seed_data() -> dict[str, list[dict[str, Any]]]:
    now = datetime.now(timezone.utc)
    iso = lambda delta_mins=0: (now + timedelta(minutes=delta_mins)).strftime("%Y-%m-%dT%H:%M:%SZ")

    stops = [
        {"stop_id": "STP-01", "stop_code": "CEN-01", "name": "Central Station", "landmark": "Main Concourse Gate A", "latitude": 12.9716, "longitude": 77.5946, "zone": "Zone A", "shelter": True, "accessible": True},
        {"stop_id": "STP-02", "stop_code": "CIV-02", "name": "Civic Center", "landmark": "City Hall Fountain", "latitude": 12.9768, "longitude": 77.5992, "zone": "Zone A", "shelter": True, "accessible": True},
        {"stop_id": "STP-03", "stop_code": "HSP-03", "name": "City Hospital", "landmark": "Outpatient Pavilion", "latitude": 12.9634, "longitude": 77.6032, "zone": "Zone A", "shelter": True, "accessible": True},
        {"stop_id": "STP-04", "stop_code": "BOT-04", "name": "Botanical Garden", "landmark": "West Glasshouse Entrance", "latitude": 12.9508, "longitude": 77.5858, "zone": "Zone B", "shelter": True, "accessible": True},
        {"stop_id": "STP-05", "stop_code": "RIV-05", "name": "Riverside Market", "landmark": "Pier 3 Arcade", "latitude": 12.9589, "longitude": 77.5754, "zone": "Zone B", "shelter": True, "accessible": False},
        {"stop_id": "STP-06", "stop_code": "NTH-06", "name": "North Transit Hub", "landmark": "Bay 4 Express Platform", "latitude": 12.9985, "longitude": 77.5920, "zone": "Zone C", "shelter": True, "accessible": True},
        {"stop_id": "STP-07", "stop_code": "UNI-07", "name": "University Square", "landmark": "Science Library Plaza", "latitude": 12.9845, "longitude": 77.6115, "zone": "Zone B", "shelter": True, "accessible": True},
        {"stop_id": "STP-08", "stop_code": "MTP-08", "name": "Metro Plaza", "landmark": "Skywalk East Exit", "latitude": 12.9756, "longitude": 77.6240, "zone": "Zone B", "shelter": True, "accessible": True},
        {"stop_id": "STP-09", "stop_code": "INV-09", "name": "Innovation Hub", "landmark": "Founders Block C", "latitude": 12.9682, "longitude": 77.6412, "zone": "Zone D", "shelter": True, "accessible": True},
        {"stop_id": "STP-10", "stop_code": "TPK-10", "name": "Tech Park Gate", "landmark": "North Tower Shuttle Stop", "latitude": 12.9595, "longitude": 77.6580, "zone": "Zone D", "shelter": True, "accessible": True},
        {"stop_id": "STP-11", "stop_code": "CNV-11", "name": "Convention Center", "landmark": "Exhibition Hall 2", "latitude": 12.9890, "longitude": 77.5762, "zone": "Zone C", "shelter": True, "accessible": True},
        {"stop_id": "STP-12", "stop_code": "HWY-12", "name": "Highway Interchange", "landmark": "Overpass Northbound", "latitude": 13.0082, "longitude": 77.5988, "zone": "Zone C", "shelter": False, "accessible": False},
        {"stop_id": "STP-13", "stop_code": "APT-13", "name": "Airport Express Terminal", "landmark": "Departures Curb 1", "latitude": 13.0255, "longitude": 77.6320, "zone": "Zone E", "shelter": True, "accessible": True},
        {"stop_id": "STP-14", "stop_code": "HBR-14", "name": "Harbor Plaza", "landmark": "Marina Boulevard", "latitude": 12.9665, "longitude": 77.5605, "zone": "Zone B", "shelter": True, "accessible": True},
        {"stop_id": "STP-15", "stop_code": "ESM-15", "name": "Eastside Mall", "landmark": "South Atrium", "latitude": 12.9862, "longitude": 77.6460, "zone": "Zone D", "shelter": True, "accessible": True},
        {"stop_id": "STP-16", "stop_code": "MED-16", "name": "Medical College", "landmark": "Academic Block B", "latitude": 12.9718, "longitude": 77.6095, "zone": "Zone A", "shelter": True, "accessible": True},
    ]

    routes = [
        {
            "route_id": "RT-101",
            "route_code": "R101",
            "route_name": "Central Loop Express",
            "origin": "Central Station",
            "destination": "Central Station (Loop)",
            "color": "#2563eb",
            "frequency_mins": 10,
            "operating_hours": "05:30 - 23:30",
            "status": "active",
            "stop_ids": ["STP-01", "STP-02", "STP-03", "STP-04", "STP-05", "STP-01"],
            "updated_at": iso(-15),
        },
        {
            "route_id": "RT-204",
            "route_code": "R204",
            "route_name": "Tech Corridor Line",
            "origin": "North Transit Hub",
            "destination": "Tech Park Gate",
            "color": "#059669",
            "frequency_mins": 12,
            "operating_hours": "06:00 - 22:45",
            "status": "active",
            "stop_ids": ["STP-06", "STP-07", "STP-08", "STP-09", "STP-10"],
            "updated_at": iso(-12),
        },
        {
            "route_id": "RT-312",
            "route_code": "R312",
            "route_name": "Airport Rapid Shuttle",
            "origin": "Central Station",
            "destination": "Airport Express Terminal",
            "color": "#d97706",
            "frequency_mins": 15,
            "operating_hours": "04:00 - 00:30",
            "status": "delayed",
            "stop_ids": ["STP-01", "STP-11", "STP-12", "STP-13"],
            "updated_at": iso(-6),
        },
        {
            "route_id": "RT-408",
            "route_code": "R408",
            "route_name": "Cross-Town Connector",
            "origin": "Harbor Plaza",
            "destination": "Eastside Mall",
            "color": "#7c3aed",
            "frequency_mins": 15,
            "operating_hours": "06:15 - 22:15",
            "status": "active",
            "stop_ids": ["STP-14", "STP-05", "STP-01", "STP-02", "STP-07", "STP-15"],
            "updated_at": iso(-20),
        },
        {
            "route_id": "RT-515",
            "route_code": "R515",
            "route_name": "Hospital & Campus Line",
            "origin": "Botanical Garden",
            "destination": "University Square",
            "color": "#e11d48",
            "frequency_mins": 14,
            "operating_hours": "06:00 - 22:00",
            "status": "active",
            "stop_ids": ["STP-04", "STP-03", "STP-16", "STP-07"],
            "updated_at": iso(-18),
        },
    ]

    stop_map = {s["stop_id"]: s for s in stops}

    def make_bus(
        bus_id: str,
        vehicle_number: str,
        route_id: str,
        driver: str,
        capacity: int,
        occupancy: str,
        status: str,
        lat: float,
        lon: float,
        speed: float,
        heading: float,
        segment_index: int,
        mins_ago: int,
    ) -> dict[str, Any]:
        route = next(r for r in routes if r["route_id"] == route_id)
        candidates = [stop_map[sid] for sid in route["stop_ids"] if sid in stop_map]
        nearest = min(candidates, key=lambda s: haversine_km(lat, lon, s["latitude"], s["longitude"]))
        dist = haversine_km(lat, lon, nearest["latitude"], nearest["longitude"])
        return {
            "bus_id": bus_id,
            "vehicle_number": vehicle_number,
            "route_id": route_id,
            "driver_name": driver,
            "capacity": capacity,
            "occupancy": occupancy,
            "status": status,
            "latitude": round(lat, 6),
            "longitude": round(lon, 6),
            "speed_kmh": round(speed, 1),
            "heading": round(heading, 1),
            "segment_index": segment_index,
            "nearest_stop_id": nearest["stop_id"],
            "nearest_stop_name": nearest["name"],
            "distance_to_stop_km": round(dist, 2),
            "eta_minutes": estimate_eta_minutes(dist, speed, status),
            "last_gps_update": iso(-mins_ago),
        }

    buses = [
        make_bus("BUS-101A", "KA-01-TB-1042", "RT-101", "A. Nair", 50, "medium", "on_time", 12.9742, 77.5969, 28.4, 42.0, 0, 1),
        make_bus("BUS-101B", "KA-01-TB-1089", "RT-101", "R. Sharma", 50, "low", "on_time", 12.9548, 77.5806, 31.2, 315.0, 3, 2),
        make_bus("BUS-204A", "KA-01-TB-2011", "RT-204", "M. Patel", 60, "high", "on_time", 12.9801, 77.6177, 34.0, 128.0, 1, 1),
        make_bus("BUS-204B", "KA-01-TB-2055", "RT-204", "S. Iyer", 60, "medium", "on_time", 12.9639, 77.6496, 26.8, 121.0, 3, 3),
        make_bus("BUS-312A", "KA-01-TB-3120", "RT-312", "D. Rao", 45, "medium", "delayed", 12.9990, 77.5880, 18.5, 48.0, 1, 1),
        make_bus("BUS-312B", "KA-01-TB-3188", "RT-312", "K. Menon", 45, "low", "on_time", 13.0168, 77.6152, 46.2, 62.0, 2, 2),
        make_bus("BUS-408A", "KA-01-TB-4014", "RT-408", "P. Verma", 55, "high", "on_time", 12.9698, 77.5860, 24.7, 74.0, 1, 1),
        make_bus("BUS-515A", "KA-01-TB-5109", "RT-515", "L. Das", 50, "medium", "on_time", 12.9675, 77.6064, 22.9, 36.0, 1, 2),
    ]

    users = [
        {
            "user_id": "USR-ADMIN-01",
            "email": "admin@transitpulse.local",
            "full_name": "Transit Operations Admin",
            "password_hash": generate_password_hash("Admin@12345", method=PASSWORD_HASH_METHOD),
            "role": "admin",
            "phone": "+91-80-4000-1001",
            "is_active": True,
            "created_at": iso(-1440 * 14),
            "last_login": iso(-25),
        },
        {
            "user_id": "USR-COMM-01",
            "email": "commuter@transitpulse.local",
            "full_name": "Priya Kulkarni",
            "password_hash": generate_password_hash("Commuter@12345", method=PASSWORD_HASH_METHOD),
            "role": "commuter",
            "phone": "+91-98450-11223",
            "is_active": True,
            "created_at": iso(-1440 * 7),
            "last_login": iso(-10),
        },
    ]

    # Seed tracking history records so charts/table look populated immediately
    tracking_history: list[dict[str, Any]] = []
    for bus in buses:
        for step in range(3, 0, -1):
            jitter_lat = bus["latitude"] - (0.0022 * step)
            jitter_lon = bus["longitude"] - (0.0018 * step)
            route = next(r for r in routes if r["route_id"] == bus["route_id"])
            cands = [stop_map[sid] for sid in route["stop_ids"] if sid in stop_map]
            near = min(cands, key=lambda s: haversine_km(jitter_lat, jitter_lon, s["latitude"], s["longitude"]))
            dist = haversine_km(jitter_lat, jitter_lon, near["latitude"], near["longitude"])
            spd = max(12.0, bus["speed_kmh"] + (step - 2) * 2.4)
            tracking_history.append(
                {
                    "record_id": f"TRK-{uuid.uuid4().hex[:10].upper()}",
                    "bus_id": bus["bus_id"],
                    "timestamp": iso(-(step * 4 + 1)),
                    "route_id": bus["route_id"],
                    "latitude": round(jitter_lat, 6),
                    "longitude": round(jitter_lon, 6),
                    "speed_kmh": round(spd, 1),
                    "heading": bus["heading"],
                    "nearest_stop_id": near["stop_id"],
                    "nearest_stop_name": near["name"],
                    "distance_to_stop_km": round(dist, 2),
                    "eta_minutes": estimate_eta_minutes(dist, spd, bus["status"]),
                    "status": bus["status"],
                    "source": "gps_api" if step % 2 == 1 else "simulator",
                }
            )

    alerts = [
        {
            "subscription_id": "SUB-1001",
            "user_id": "USR-COMM-01",
            "user_email": "commuter@transitpulse.local",
            "route_id": "RT-101",
            "route_code": "R101",
            "stop_id": "STP-02",
            "stop_name": "Civic Center",
            "threshold_minutes": 5,
            "alert_type": "both",
            "is_active": True,
            "sns_subscription_arn": "simulated:local:SUB-1001",
            "last_triggered_at": iso(-18),
            "trigger_count": 3,
            "created_at": iso(-1440 * 3),
        },
        {
            "subscription_id": "SUB-1002",
            "user_id": "USR-COMM-01",
            "user_email": "commuter@transitpulse.local",
            "route_id": "RT-204",
            "route_code": "R204",
            "stop_id": "STP-08",
            "stop_name": "Metro Plaza",
            "threshold_minutes": 8,
            "alert_type": "arrival",
            "is_active": True,
            "sns_subscription_arn": "simulated:local:SUB-1002",
            "last_triggered_at": iso(-42),
            "trigger_count": 1,
            "created_at": iso(-1440 * 2),
        },
        {
            "subscription_id": "SUB-1003",
            "user_id": "USR-ADMIN-01",
            "user_email": "admin@transitpulse.local",
            "route_id": "RT-312",
            "route_code": "R312",
            "stop_id": "STP-12",
            "stop_name": "Highway Interchange",
            "threshold_minutes": 10,
            "alert_type": "delay",
            "is_active": True,
            "sns_subscription_arn": "simulated:local:SUB-1003",
            "last_triggered_at": iso(-9),
            "trigger_count": 2,
            "created_at": iso(-1440),
        },
    ]

    notifications = [
        {
            "notification_id": "NTF-9001",
            "sent_at": iso(-18),
            "subscription_id": "SUB-1001",
            "user_id": "USR-COMM-01",
            "recipient_email": "commuter@transitpulse.local",
            "subject": "[TransitPulse] R101 arriving at Civic Center in 2 min",
            "message": "Bus BUS-101A (KA-01-TB-1042) on route R101 Central Loop Express is 0.42 km from Civic Center. Estimated arrival: 2 min (28.4 km/h, On Time).",
            "event_type": "arrival",
            "bus_id": "BUS-101A",
            "route_id": "RT-101",
            "stop_id": "STP-02",
            "delivery_mode": "local_simulation",
            "sns_message_id": "sim-sns-8f2a4c1d9e01",
            "status": "simulated_delivered",
        },
        {
            "notification_id": "NTF-9002",
            "sent_at": iso(-9),
            "subscription_id": "SUB-1003",
            "user_id": "USR-ADMIN-01",
            "recipient_email": "admin@transitpulse.local",
            "subject": "[TransitPulse Delay] R312 Airport Rapid Shuttle delayed near Highway Interchange",
            "message": "Bus BUS-312A (KA-01-TB-3120) reported heavy congestion near Highway Interchange. Current speed: 18.5 km/h. Estimated arrival: 5 min.",
            "event_type": "delay",
            "bus_id": "BUS-312A",
            "route_id": "RT-312",
            "stop_id": "STP-12",
            "delivery_mode": "local_simulation",
            "sns_message_id": "sim-sns-3b9e1f0a7d44",
            "status": "simulated_delivered",
        },
    ]

    return {
        "users": users,
        "routes": routes,
        "stops": stops,
        "buses": buses,
        "tracking_history": tracking_history,
        "alerts": alerts,
        "notifications": notifications,
    }


# ---------------------------------------------------------------------------
# Dual-Mode Cloud Data Store (Amazon DynamoDB + SNS  |  Local JSON Demo Mode)
# ---------------------------------------------------------------------------
class TransitDataStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.mode = "local"  # "aws" or "local"
        self.init_reason = ""
        self.dynamodb = None
        self.sns = None
        self.tables: dict[str, Any] = {}
        self._local_data: dict[str, list[dict[str, Any]]] = {}
        self._initialize()

    def _can_attempt_aws(self) -> tuple[bool, str]:
        if APP_MODE_CONFIG == "local":
            return False, "APP_MODE explicitly set to 'local'."
        if not BOTO3_AVAILABLE:
            return False, "boto3 library is not installed."
        if APP_MODE_CONFIG == "aws":
            return True, "APP_MODE explicitly set to 'aws'."
        # In "auto" mode, only probe AWS if runtime hints exist to avoid slow IMDS timeouts locally.
        hints = [
            os.environ.get("AWS_EXECUTION_ENV"),
            os.environ.get("SNS_TOPIC_ARN"),
            os.environ.get("USE_AWS", "").lower() == "true",
            (Path.home() / ".aws" / "credentials").exists(),
            (Path.home() / ".aws" / "config").exists(),
        ]
        if any(hints):
            return True, "AWS configuration hints detected in auto mode."
        return False, "No AWS environment detected in 'auto' mode; running in Local Demo Mode."

    def _initialize(self) -> None:
        should_try_aws, reason = self._can_attempt_aws()
        if should_try_aws:
            try:
                cfg = BotoConfig(
                    region_name=AWS_REGION,
                    connect_timeout=3,
                    read_timeout=4,
                    retries={"max_attempts": 2, "mode": "standard"},
                )
                # Uses Boto3 default credential provider chain (IAM Role / Instance Profile on EC2)
                ddb_client = boto3.client("dynamodb", config=cfg)
                ddb_client.describe_table(TableName=TABLE_NAMES["buses"])
                self.dynamodb = boto3.resource("dynamodb", config=cfg)
                self.tables = {k: self.dynamodb.Table(v) for k, v in TABLE_NAMES.items()}
                self.sns = boto3.client("sns", config=cfg)
                self.mode = "aws"
                self.init_reason = f"Connected to Amazon DynamoDB & SNS in {AWS_REGION} via default IAM credential chain."
                logger.info(self.init_reason)
                return
            except NoCredentialsError:
                msg = "AWS credentials/IAM instance profile not found."
            except ClientError as exc:
                err_code = exc.response.get("Error", {}).get("Code", "ClientError")
                msg = f"AWS ClientError ({err_code}): {exc.response.get('Error', {}).get('Message', str(exc))}"
            except (BotoCoreError, Exception) as exc:
                msg = f"AWS initialization failed: {exc}"

            if APP_MODE_CONFIG == "aws":
                # Keep app bootable for diagnostics while clearly flagging AWS error
                logger.error("APP_MODE=aws requested but connection failed: %s. Falling back to local demo store.", msg)
                self.init_reason = f"AWS mode failed ({msg}); using Local Demo fallback until IAM/tables are ready."
            else:
                logger.info("%s Using Local Demo Mode.", msg)
                self.init_reason = f"{msg} Using Local Demo Mode."
        else:
            self.init_reason = reason
            logger.info(reason)

        self.mode = "local"
        self._load_local_store()

    def _load_local_store(self) -> None:
        with self._lock:
            if LOCAL_DB_PATH.exists():
                try:
                    raw = json.loads(LOCAL_DB_PATH.read_text(encoding="utf-8"))
                    required = set(TABLE_NAMES.keys())
                    if isinstance(raw, dict) and required.issubset(raw.keys()):
                        self._local_data = raw
                        logger.info("Loaded persistent local demo data from %s", LOCAL_DB_PATH)
                        return
                except (json.JSONDecodeError, OSError) as exc:
                    logger.warning("Could not read %s (%s); regenerating seed data.", LOCAL_DB_PATH, exc)
            self._local_data = build_seed_data()
            self._save_local_store()
            logger.info("Seeded new local demo database at %s", LOCAL_DB_PATH)

    def _save_local_store(self) -> None:
        with self._lock:
            fd, tmp_path = tempfile.mkstemp(prefix="demo_", suffix=".tmp", dir=str(INSTANCE_DIR))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(self._local_data, f, indent=2)
                os.replace(tmp_path, LOCAL_DB_PATH)
            except Exception:
                if os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                raise

    # ----- Generic Table Operations -----
    def scan_all(self, collection: str) -> list[dict[str, Any]]:
        if self.mode == "aws":
            items: list[dict[str, Any]] = []
            resp = self.tables[collection].scan()
            items.extend(resp.get("Items", []))
            while "LastEvaluatedKey" in resp:
                resp = self.tables[collection].scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
                items.extend(resp.get("Items", []))
            return [from_dynamo_value(i) for i in items]
        with self._lock:
            return [dict(item) for item in self._local_data.get(collection, [])]

    def get_item(self, collection: str, key_name: str, key_value: str) -> dict[str, Any] | None:
        if self.mode == "aws":
            resp = self.tables[collection].get_item(Key={key_name: key_value})
            item = resp.get("Item")
            return from_dynamo_value(item) if item else None
        with self._lock:
            for item in self._local_data.get(collection, []):
                if item.get(key_name) == key_value:
                    return dict(item)
            return None

    def put_item(self, collection: str, item: dict[str, Any], key_name: str, sort_key: str | None = None) -> dict[str, Any]:
        if self.mode == "aws":
            self.tables[collection].put_item(Item=to_dynamo_value(item))
            return item
        with self._lock:
            rows = self._local_data.setdefault(collection, [])
            replaced = False
            for idx, existing in enumerate(rows):
                match_pk = existing.get(key_name) == item.get(key_name)
                match_sk = (sort_key is None) or (existing.get(sort_key) == item.get(sort_key))
                if match_pk and match_sk:
                    rows[idx] = dict(item)
                    replaced = True
                    break
            if not replaced:
                rows.append(dict(item))
            # Keep local tracking history capped to keep file compact while preserving history
            if collection == "tracking_history" and len(rows) > 1200:
                rows.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
                self._local_data[collection] = rows[:1200]
            if collection == "notifications" and len(rows) > 500:
                rows.sort(key=lambda x: x.get("sent_at", ""), reverse=True)
                self._local_data[collection] = rows[:500]
            self._save_local_store()
            return dict(item)

    def delete_item(self, collection: str, key_name: str, key_value: str, sort_key: str | None = None, sort_value: str | None = None) -> bool:
        if self.mode == "aws":
            key = {key_name: key_value}
            if sort_key and sort_value is not None:
                key[sort_key] = sort_value
            self.tables[collection].delete_item(Key=key)
            return True
        with self._lock:
            rows = self._local_data.get(collection, [])
            before = len(rows)
            self._local_data[collection] = [
                r
                for r in rows
                if not (
                    r.get(key_name) == key_value
                    and (sort_key is None or r.get(sort_key) == sort_value)
                )
            ]
            deleted = len(self._local_data[collection]) < before
            if deleted:
                self._save_local_store()
            return deleted

    def find_user_by_email(self, email: str) -> dict[str, Any] | None:
        normalized = email.strip().lower()
        for user in self.scan_all("users"):
            if user.get("email", "").strip().lower() == normalized:
                return user
        return None

    # ----- Amazon SNS Integration -----
    def sns_subscribe_email(self, email: str, subscription_id: str) -> dict[str, Any]:
        if self.mode == "aws" and self.sns and SNS_TOPIC_ARN:
            try:
                resp = self.sns.subscribe(
                    TopicArn=SNS_TOPIC_ARN,
                    Protocol="email",
                    Endpoint=email,
                    ReturnSubscriptionArn=True,
                )
                return {
                    "delivery_mode": "aws_sns",
                    "sns_subscription_arn": resp.get("SubscriptionArn", "pending confirmation"),
                    "status": "confirmation_sent",
                }
            except (ClientError, BotoCoreError) as exc:
                logger.error("SNS subscribe failed for %s: %s", email, exc)
                return {
                    "delivery_mode": "aws_sns",
                    "sns_subscription_arn": "error",
                    "status": f"sns_error: {exc}",
                }
        return {
            "delivery_mode": "local_simulation",
            "sns_subscription_arn": f"simulated:local:{subscription_id}",
            "status": "simulated_confirmed",
        }

    def sns_publish_alert(
        self,
        *,
        recipient_email: str,
        subject: str,
        message: str,
        event_type: str,
        subscription_id: str = "",
        user_id: str = "",
        bus_id: str = "",
        route_id: str = "",
        stop_id: str = "",
    ) -> dict[str, Any]:
        now_ts = utc_now_iso()
        delivery_mode = "local_simulation"
        sns_message_id = f"sim-sns-{uuid.uuid4().hex[:12]}"
        status = "simulated_delivered"

        if self.mode == "aws" and self.sns and SNS_TOPIC_ARN:
            try:
                resp = self.sns.publish(
                    TopicArn=SNS_TOPIC_ARN,
                    Subject=subject[:100],
                    Message=message,
                    MessageAttributes={
                        "event_type": {"DataType": "String", "StringValue": event_type},
                        "route_id": {"DataType": "String", "StringValue": route_id or "ALL"},
                        "recipient_email": {"DataType": "String", "StringValue": recipient_email},
                    },
                )
                delivery_mode = "aws_sns"
                sns_message_id = resp.get("MessageId", "")
                status = "published_to_sns"
                logger.info("Published SNS alert %s (%s) to %s", sns_message_id, event_type, SNS_TOPIC_ARN)
            except (ClientError, BotoCoreError) as exc:
                delivery_mode = "aws_sns"
                sns_message_id = ""
                status = f"sns_error: {str(exc)[:120]}"
                logger.error("SNS publish error: %s", exc)
        else:
            logger.info("[LOCAL SNS SIMULATION] To=%s | Subject=%s | Msg=%s", recipient_email, subject, message)

        notification = {
            "notification_id": f"NTF-{uuid.uuid4().hex[:10].upper()}",
            "sent_at": now_ts,
            "subscription_id": subscription_id,
            "user_id": user_id,
            "recipient_email": recipient_email,
            "subject": subject,
            "message": message,
            "event_type": event_type,
            "bus_id": bus_id,
            "route_id": route_id,
            "stop_id": stop_id,
            "delivery_mode": delivery_mode,
            "sns_message_id": sns_message_id,
            "status": status,
        }
        self.put_item("notifications", notification, "notification_id", "sent_at")
        return notification


store = TransitDataStore()

# ---------------------------------------------------------------------------
# Security Middleware, CSRF & Auth Decorators
# ---------------------------------------------------------------------------
def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def verify_csrf_request() -> bool:
    expected = session.get("csrf_token")
    if not expected:
        return False
    provided = (
        request.headers.get("X-CSRF-Token")
        or request.form.get("csrf_token")
        or (request.get_json(silent=True) or {}).get("csrf_token")
        or ""
    )
    return secrets.compare_digest(expected, str(provided))


def get_current_user() -> dict[str, Any] | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    if not hasattr(g, "_current_user"):
        g._current_user = sanitize_user(store.get_item("users", "user_id", user_id))
    return g._current_user


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = get_current_user()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            flash("Please sign in to access that page.", "warning")
            return redirect(url_for("login_page", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = get_current_user()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            flash("Please sign in as a Fleet Operator / Admin.", "warning")
            return redirect(url_for("login_page", next=request.path))
        if user.get("role") != "admin":
            if request.path.startswith("/api/"):
                return jsonify({"error": "Administrator privileges required."}), 403
            flash("Administrator privileges are required for the Admin Console.", "error")
            return redirect(url_for("index"))
        return view(*args, **kwargs)

    return wrapped


@app.context_processor
def inject_globals() -> dict[str, Any]:
    return {
        "current_user": get_current_user(),
        "csrf_token": get_csrf_token(),
        "app_mode": store.mode,
        "aws_region": AWS_REGION,
        "sns_configured": bool(SNS_TOPIC_ARN),
    }


@app.after_request
def add_security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.before_request
def enforce_csrf_for_api() -> Any:
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.path.startswith("/api/"):
        # Public auth endpoints or headless GPS hardware API with valid API key skip CSRF
        if request.path in ("/api/auth/login", "/api/auth/register"):
            return None
        if request.path == "/api/gps/update" and GPS_API_KEY:
            api_key = request.headers.get("X-GPS-API-Key", "")
            if api_key and secrets.compare_digest(GPS_API_KEY, api_key):
                return None
        if not verify_csrf_request():
            return jsonify({"error": "Invalid or missing CSRF token. Refresh the page and try again."}), 403
    return None


# ---------------------------------------------------------------------------
# Domain Business Logic Helpers
# ---------------------------------------------------------------------------
def enrich_buses(
    buses: list[dict[str, Any]] | None = None,
    routes: list[dict[str, Any]] | None = None,
    stops: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    buses = buses if buses is not None else store.scan_all("buses")
    routes = routes if routes is not None else store.scan_all("routes")
    stops = stops if stops is not None else store.scan_all("stops")
    route_map = {r["route_id"]: r for r in routes}
    stop_map = {s["stop_id"]: s for s in stops}
    enriched = []
    for b in buses:
        r = route_map.get(b.get("route_id", ""), {})
        s = stop_map.get(b.get("nearest_stop_id", ""), {})
        enriched.append(
            {
                **b,
                "route_code": r.get("route_code", b.get("route_id", "")),
                "route_name": r.get("route_name", "Unknown Route"),
                "route_color": r.get("color", "#2563eb"),
                "nearest_stop_code": s.get("stop_code", ""),
                "nearest_stop_landmark": s.get("landmark", ""),
            }
        )
    enriched.sort(key=lambda x: x.get("bus_id", ""))
    return enriched


def find_nearest_stop_for_coords(
    lat: float,
    lon: float,
    stops: list[dict[str, Any]],
    stop_ids_filter: list[str] | None = None,
) -> tuple[dict[str, Any] | None, float]:
    candidates = (
        [s for s in stops if s["stop_id"] in stop_ids_filter]
        if stop_ids_filter
        else stops
    )
    if not candidates:
        candidates = stops
    if not candidates:
        return None, 0.0
    nearest = min(candidates, key=lambda s: haversine_km(lat, lon, float(s["latitude"]), float(s["longitude"])))
    dist = haversine_km(lat, lon, float(nearest["latitude"]), float(nearest["longitude"]))
    return nearest, round(dist, 3)


def evaluate_and_dispatch_alerts(
    bus: dict[str, Any],
    route: dict[str, Any] | None,
    stops: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    triggered: list[dict[str, Any]] = []
    stop_map = {s["stop_id"]: s for s in stops}
    now_dt = datetime.now(timezone.utc)
    alerts = store.scan_all("alerts")

    for sub in alerts:
        if not sub.get("is_active", True):
            continue
        if sub.get("route_id") != bus.get("route_id"):
            continue
        target_stop = stop_map.get(sub.get("stop_id", ""))
        if not target_stop:
            continue

        last_trig = parse_iso(sub.get("last_triggered_at"))
        if last_trig and (now_dt - last_trig).total_seconds() < ALERT_COOLDOWN_MINUTES * 60:
            continue

        dist_to_target = haversine_km(
            float(bus["latitude"]),
            float(bus["longitude"]),
            float(target_stop["latitude"]),
            float(target_stop["longitude"]),
        )
        eta_to_target = estimate_eta_minutes(dist_to_target, float(bus.get("speed_kmh", 22.0)), bus.get("status", "on_time"))
        threshold = int(sub.get("threshold_minutes", 5))
        alert_type = sub.get("alert_type", "both")

        should_fire_arrival = alert_type in ("arrival", "both") and eta_to_target <= threshold
        should_fire_delay = alert_type in ("delay", "both") and bus.get("status") == "delayed" and dist_to_target <= 4.0

        if not (should_fire_arrival or should_fire_delay):
            continue

        event_type = "delay" if (should_fire_delay and not should_fire_arrival) else "arrival"
        route_code = route.get("route_code", bus["route_id"]) if route else bus["route_id"]
        route_name = route.get("route_name", route_code) if route else route_code

        if event_type == "delay":
            subject = f"[TransitPulse Delay] {route_code} delayed near {target_stop['name']}"
            message = (
                f"Delay Alert: Bus {bus['bus_id']} ({bus['vehicle_number']}) on {route_code} {route_name} "
                f"is currently delayed ({dist_to_target:.2f} km from {target_stop['name']}). "
                f"Speed: {bus['speed_kmh']} km/h. Estimated arrival: {eta_to_target} min."
            )
        else:
            arrival_phrase = "arriving now" if eta_to_target == 0 else f"arriving in {eta_to_target} min"
            subject = f"[TransitPulse] {route_code} {arrival_phrase} at {target_stop['name']}"
            message = (
                f"Arrival Alert: Bus {bus['bus_id']} ({bus['vehicle_number']}) on {route_code} {route_name} "
                f"is {dist_to_target:.2f} km from {target_stop['name']} ({target_stop.get('landmark', '')}). "
                f"Estimated arrival: {eta_to_target} min | Speed: {bus['speed_kmh']} km/h | Status: {bus['status'].replace('_', ' ').title()}."
            )

        notification = store.sns_publish_alert(
            recipient_email=sub["user_email"],
            subject=subject,
            message=message,
            event_type=event_type,
            subscription_id=sub["subscription_id"],
            user_id=sub.get("user_id", ""),
            bus_id=bus["bus_id"],
            route_id=bus["route_id"],
            stop_id=target_stop["stop_id"],
        )
        sub["last_triggered_at"] = utc_now_iso()
        sub["trigger_count"] = int(sub.get("trigger_count", 0)) + 1
        store.put_item("alerts", sub, "subscription_id")
        triggered.append(notification)

    return triggered


def process_gps_update(
    bus_id: str,
    latitude: float,
    longitude: float,
    speed_kmh: float,
    status: str | None = None,
    occupancy: str | None = None,
    heading: float | None = None,
    source: str = "gps_api",
    segment_index: int | None = None,
) -> dict[str, Any]:
    bus = store.get_item("buses", "bus_id", bus_id)
    if not bus:
        raise KeyError(f"Bus '{bus_id}' not found.")

    stops = store.scan_all("stops")
    route = store.get_item("routes", "route_id", bus["route_id"])
    route_stop_ids = route.get("stop_ids", []) if route else None

    nearest_stop, dist_km = find_nearest_stop_for_coords(latitude, longitude, stops, route_stop_ids)
    prev_lat, prev_lon = float(bus.get("latitude", latitude)), float(bus.get("longitude", longitude))
    calc_heading = heading if heading is not None else (
        bearing_degrees(prev_lat, prev_lon, latitude, longitude)
        if haversine_km(prev_lat, prev_lon, latitude, longitude) > 0.01
        else float(bus.get("heading", 0.0))
    )

    new_status = status if status in ("on_time", "delayed", "stopped", "maintenance") else bus.get("status", "on_time")
    new_occupancy = occupancy if occupancy in ("low", "medium", "high") else bus.get("occupancy", "medium")
    eta_min = estimate_eta_minutes(dist_km, speed_kmh, new_status)
    ts = utc_now_iso()

    bus.update(
        {
            "latitude": round(latitude, 6),
            "longitude": round(longitude, 6),
            "speed_kmh": round(speed_kmh, 1),
            "heading": round(calc_heading, 1),
            "status": new_status,
            "occupancy": new_occupancy,
            "nearest_stop_id": nearest_stop["stop_id"] if nearest_stop else "",
            "nearest_stop_name": nearest_stop["name"] if nearest_stop else "Unknown",
            "distance_to_stop_km": round(dist_km, 2),
            "eta_minutes": eta_min,
            "last_gps_update": ts,
        }
    )
    if segment_index is not None:
        bus["segment_index"] = segment_index

    store.put_item("buses", bus, "bus_id")

    history_record = {
        "record_id": f"TRK-{uuid.uuid4().hex[:10].upper()}",
        "bus_id": bus["bus_id"],
        "timestamp": ts,
        "route_id": bus["route_id"],
        "latitude": bus["latitude"],
        "longitude": bus["longitude"],
        "speed_kmh": bus["speed_kmh"],
        "heading": bus["heading"],
        "nearest_stop_id": bus["nearest_stop_id"],
        "nearest_stop_name": bus["nearest_stop_name"],
        "distance_to_stop_km": bus["distance_to_stop_km"],
        "eta_minutes": bus["eta_minutes"],
        "status": bus["status"],
        "source": source,
    }
    store.put_item("tracking_history", history_record, "bus_id", "timestamp")

    triggered_alerts = evaluate_and_dispatch_alerts(bus, route, stops)

    return {
        "bus": bus,
        "tracking_record": history_record,
        "nearest_stop": nearest_stop,
        "triggered_alerts": triggered_alerts,
    }


def advance_fleet_simulation() -> dict[str, Any]:
    buses = store.scan_all("buses")
    routes = {r["route_id"]: r for r in store.scan_all("routes")}
    stops = {s["stop_id"]: s for s in store.scan_all("stops")}

    updated_buses = []
    all_alerts: list[dict[str, Any]] = []
    for bus in buses:
        if bus.get("status") == "maintenance":
            continue
        route = routes.get(bus.get("route_id", ""))
        if not route or len(route.get("stop_ids", [])) < 2:
            continue
        seq = route["stop_ids"]
        seg_idx = int(bus.get("segment_index", 0)) % (len(seq) - 1)
        target_stop = stops.get(seq[seg_idx + 1])
        if not target_stop:
            continue

        cur_lat, cur_lon = float(bus["latitude"]), float(bus["longitude"])
        tgt_lat, tgt_lon = float(target_stop["latitude"]), float(target_stop["longitude"])
        dist = haversine_km(cur_lat, cur_lon, tgt_lat, tgt_lon)

        step_km = 0.48 if bus.get("status") != "delayed" else 0.28
        if dist <= step_km:
            new_lat, new_lon = tgt_lat, tgt_lon
            new_seg = (seg_idx + 1) % (len(seq) - 1)
            # If reaching end of non-loop route, bounce to start cleanly
            if new_seg == 0 and seq[0] != seq[-1]:
                new_lat = float(stops[seq[0]]["latitude"])
                new_lon = float(stops[seq[0]]["longitude"])
        else:
            frac = step_km / max(dist, 0.001)
            new_lat = cur_lat + (tgt_lat - cur_lat) * frac
            new_lon = cur_lon + (tgt_lon - cur_lon) * frac
            new_seg = seg_idx

        base_speed = 24.0 + (hash(bus["bus_id"]) % 18)
        if bus.get("status") == "delayed":
            base_speed = max(14.0, base_speed * 0.62)
        speed = round(max(12.0, min(58.0, base_speed + (secrets.randbelow(7) - 3))), 1)
        hdg = bearing_degrees(cur_lat, cur_lon, new_lat, new_lon) if dist > 0.02 else float(bus.get("heading", 0))

        result = process_gps_update(
            bus_id=bus["bus_id"],
            latitude=new_lat,
            longitude=new_lon,
            speed_kmh=speed,
            heading=hdg,
            source="simulator",
            segment_index=new_seg,
        )
        updated_buses.append(result["bus"])
        all_alerts.extend(result["triggered_alerts"])

    return {
        "updated_count": len(updated_buses),
        "buses": enrich_buses(updated_buses),
        "triggered_alerts": all_alerts,
        "timestamp": utc_now_iso(),
    }


# ---------------------------------------------------------------------------
# HTML Page Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html", active_page="map")


@app.route("/routes")
def routes_page():
    return render_template("routes.html", active_page="routes")


@app.route("/alerts")
@login_required
def alerts_page():
    return render_template("alerts.html", active_page="alerts")


@app.route("/history")
def history_page():
    return render_template("history.html", active_page="history")


@app.route("/admin")
@admin_required
def admin_page():
    return render_template("admin.html", active_page="admin")


@app.route("/login")
def login_page():
    if get_current_user():
        return redirect(url_for("index"))
    return render_template("login.html", active_page="login", next_url=request.args.get("next", "/"))


@app.route("/register")
def register_page():
    if get_current_user():
        return redirect(url_for("index"))
    return render_template("register.html", active_page="register")


# ---------------------------------------------------------------------------
# REST API: Health & Dashboard Summary
# ---------------------------------------------------------------------------
@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify(
        {
            "status": "ok",
            "service": "City Bus Route Tracking & Alert System",
            "mode": store.mode,
            "mode_detail": store.init_reason,
            "aws_region": AWS_REGION,
            "timestamp": utc_now_iso(),
        }
    )


@app.route("/api/dashboard", methods=["GET"])
def api_dashboard():
    routes = store.scan_all("routes")
    stops = store.scan_all("stops")
    buses = enrich_buses(store.scan_all("buses"), routes, stops)
    alerts = store.scan_all("alerts")
    notifications = store.scan_all("notifications")
    notifications.sort(key=lambda x: x.get("sent_at", ""), reverse=True)

    active_buses = [b for b in buses if b.get("status") != "maintenance"]
    on_time_count = sum(1 for b in active_buses if b.get("status") == "on_time")
    on_time_rate = round((on_time_count / len(active_buses)) * 100) if active_buses else 100
    avg_speed = round(sum(float(b.get("speed_kmh", 0)) for b in active_buses) / len(active_buses), 1) if active_buses else 0.0

    user = get_current_user()
    if user and user.get("role") == "admin":
        visible_alerts_count = sum(1 for a in alerts if a.get("is_active", True))
    elif user:
        visible_alerts_count = sum(1 for a in alerts if a.get("user_id") == user["user_id"] and a.get("is_active", True))
    else:
        visible_alerts_count = sum(1 for a in alerts if a.get("is_active", True))

    return jsonify(
        {
            "mode": store.mode,
            "mode_detail": store.init_reason,
            "kpis": {
                "total_routes": len(routes),
                "total_stops": len(stops),
                "active_buses": len(active_buses),
                "delayed_buses": sum(1 for b in active_buses if b.get("status") == "delayed"),
                "on_time_rate": on_time_rate,
                "avg_speed_kmh": avg_speed,
                "active_alerts": visible_alerts_count,
                "notifications_sent": len(notifications),
            },
            "routes": sorted(routes, key=lambda r: r.get("route_code", "")),
            "stops": sorted(stops, key=lambda s: s.get("stop_code", "")),
            "buses": buses,
            "recent_notifications": notifications[:6],
            "timestamp": utc_now_iso(),
        }
    )


# ---------------------------------------------------------------------------
# REST API: Authentication (Encrypted Passwords + Secure Sessions)
# ---------------------------------------------------------------------------
@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    full_name = str(data.get("full_name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    phone = str(data.get("phone", "")).strip()

    if len(full_name) < 2:
        return jsonify({"error": "Please enter your full name (at least 2 characters)."}), 400
    if not EMAIL_REGEX.match(email):
        return jsonify({"error": "Please provide a valid email address."}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters long."}), 400
    if store.find_user_by_email(email):
        return jsonify({"error": "An account with this email already exists."}), 409

    user_id = f"USR-{uuid.uuid4().hex[:10].upper()}"
    now_ts = utc_now_iso()
    user = {
        "user_id": user_id,
        "email": email,
        "full_name": full_name,
        "password_hash": generate_password_hash(password, method=PASSWORD_HASH_METHOD),
        "role": "commuter",
        "phone": phone,
        "is_active": True,
        "created_at": now_ts,
        "last_login": now_ts,
    }
    store.put_item("users", user, "user_id")

    # Welcome notification via SNS / local simulation
    store.sns_publish_alert(
        recipient_email=email,
        subject="Welcome to TransitPulse City Bus Alerts",
        message=(
            f"Hi {full_name}, your TransitPulse commuter account is ready. "
            "Subscribe to any bus route and stop to receive real-time arrival and delay alerts."
        ),
        event_type="welcome",
        user_id=user_id,
    )

    session.clear()
    session.permanent = True
    session["user_id"] = user_id
    session["role"] = "commuter"
    session["csrf_token"] = secrets.token_urlsafe(32)

    return jsonify({"user": sanitize_user(user), "csrf_token": session["csrf_token"]}), 201


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    user = store.find_user_by_email(email)
    if not user or not check_password_hash(user.get("password_hash", ""), password):
        return jsonify({"error": "Invalid email or password."}), 401
    if not user.get("is_active", True):
        return jsonify({"error": "This account has been deactivated."}), 403

    user["last_login"] = utc_now_iso()
    store.put_item("users", user, "user_id")

    session.clear()
    session.permanent = True
    session["user_id"] = user["user_id"]
    session["role"] = user.get("role", "commuter")
    session["csrf_token"] = secrets.token_urlsafe(32)

    return jsonify({"user": sanitize_user(user), "csrf_token": session["csrf_token"]})


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"message": "Signed out successfully."})


@app.route("/api/auth/me", methods=["GET"])
def api_me():
    user = get_current_user()
    if not user:
        return jsonify({"authenticated": False, "user": None}), 200
    return jsonify({"authenticated": True, "user": user, "csrf_token": get_csrf_token()})


# ---------------------------------------------------------------------------
# REST API: Routes, Stops, Nearest-Stop Finder & Buses
# ---------------------------------------------------------------------------
@app.route("/api/routes", methods=["GET"])
def api_get_routes():
    routes = store.scan_all("routes")
    stops = {s["stop_id"]: s for s in store.scan_all("stops")}
    buses = enrich_buses(store.scan_all("buses"), routes, list(stops.values()))
    enriched = []
    for r in sorted(routes, key=lambda x: x.get("route_code", "")):
        route_stops = [stops[sid] for sid in r.get("stop_ids", []) if sid in stops]
        route_buses = [b for b in buses if b.get("route_id") == r["route_id"]]
        enriched.append({**r, "stops": route_stops, "active_buses": route_buses})
    return jsonify({"routes": enriched})


@app.route("/api/routes/<route_id>", methods=["GET"])
def api_get_route(route_id: str):
    route = store.get_item("routes", "route_id", route_id)
    if not route:
        return jsonify({"error": "Route not found."}), 404
    stops = {s["stop_id"]: s for s in store.scan_all("stops")}
    buses = [b for b in enrich_buses() if b.get("route_id") == route_id]
    return jsonify(
        {
            **route,
            "stops": [stops[sid] for sid in route.get("stop_ids", []) if sid in stops],
            "active_buses": buses,
        }
    )


@app.route("/api/stops", methods=["GET"])
def api_get_stops():
    stops = sorted(store.scan_all("stops"), key=lambda s: s.get("stop_code", ""))
    return jsonify({"stops": stops})


@app.route("/api/stops/nearest", methods=["GET"])
def api_nearest_stop():
    lat = safe_float(request.args.get("lat"))
    lon = safe_float(request.args.get("lon"))
    if lat is None or lon is None or not (-90 <= lat <= 90) or not (-180 <= lon <= 180):
        return jsonify({"error": "Valid 'lat' (-90..90) and 'lon' (-180..180) query parameters are required."}), 400

    stops = store.scan_all("stops")
    if not stops:
        return jsonify({"error": "No stops configured."}), 404

    nearest_list = []
    for s in stops:
        d = haversine_km(lat, lon, float(s["latitude"]), float(s["longitude"]))
        nearest_list.append({**s, "distance_km": round(d, 3), "walk_minutes": max(1, int(round((d / 4.8) * 60)))})
    nearest_list.sort(key=lambda x: x["distance_km"])
    nearest = nearest_list[0]

    # Find buses serving this stop & calculate ETA directly to the stop
    routes = store.scan_all("routes")
    serving_route_ids = {r["route_id"] for r in routes if nearest["stop_id"] in r.get("stop_ids", [])}
    buses = enrich_buses(store.scan_all("buses"), routes, stops)

    approaching = []
    for b in buses:
        if b.get("route_id") in serving_route_ids and b.get("status") != "maintenance":
            dist_to_stop = haversine_km(float(b["latitude"]), float(b["longitude"]), float(nearest["latitude"]), float(nearest["longitude"]))
            eta = estimate_eta_minutes(dist_to_stop, float(b.get("speed_kmh", 22.0)), b.get("status", "on_time"))
            approaching.append(
                {
                    "bus_id": b["bus_id"],
                    "vehicle_number": b["vehicle_number"],
                    "route_id": b["route_id"],
                    "route_code": b["route_code"],
                    "route_name": b["route_name"],
                    "route_color": b["route_color"],
                    "status": b["status"],
                    "occupancy": b["occupancy"],
                    "speed_kmh": b["speed_kmh"],
                    "distance_to_stop_km": round(dist_to_stop, 2),
                    "eta_minutes": eta,
                }
            )
    approaching.sort(key=lambda x: x["eta_minutes"])

    return jsonify(
        {
            "query": {"lat": lat, "lon": lon},
            "nearest_stop": nearest,
            "nearby_stops": nearest_list[:4],
            "approaching_buses": approaching,
        }
    )


@app.route("/api/buses", methods=["GET"])
def api_get_buses():
    route_id = request.args.get("route_id", "").strip()
    buses = enrich_buses()
    if route_id:
        buses = [b for b in buses if b.get("route_id") == route_id]
    return jsonify({"buses": buses, "timestamp": utc_now_iso()})


@app.route("/api/buses/<bus_id>", methods=["GET"])
def api_get_bus(bus_id: str):
    bus = store.get_item("buses", "bus_id", bus_id)
    if not bus:
        return jsonify({"error": "Bus not found."}), 404
    return jsonify({"bus": enrich_buses([bus])[0]})


# ---------------------------------------------------------------------------
# REST API: GPS Ingestion & Fleet Simulator
# ---------------------------------------------------------------------------
@app.route("/api/gps/update", methods=["POST"])
def api_gps_update():
    # Allow either authenticated admin OR valid headless X-GPS-API-Key header
    authorized_by_key = False
    if GPS_API_KEY:
        provided = request.headers.get("X-GPS-API-Key", "")
        if provided and secrets.compare_digest(GPS_API_KEY, provided):
            authorized_by_key = True

    user = get_current_user()
    if not authorized_by_key and (not user or user.get("role") != "admin"):
        return jsonify({"error": "Admin session or valid X-GPS-API-Key required to push GPS telemetry."}), 403

    data = request.get_json(silent=True) or {}
    bus_id = str(data.get("bus_id", "")).strip()
    lat = safe_float(data.get("latitude"))
    lon = safe_float(data.get("longitude"))
    speed = safe_float(data.get("speed_kmh"), 28.0)
    heading = safe_float(data.get("heading"))
    status = str(data.get("status", "")).strip() or None
    occupancy = str(data.get("occupancy", "")).strip() or None

    if not bus_id:
        return jsonify({"error": "'bus_id' is required."}), 400
    if lat is None or not (-90 <= lat <= 90):
        return jsonify({"error": "'latitude' must be a number between -90 and 90."}), 400
    if lon is None or not (-180 <= lon <= 180):
        return jsonify({"error": "'longitude' must be a number between -180 and 180."}), 400
    if speed is None or not (0 <= speed <= 160):
        return jsonify({"error": "'speed_kmh' must be between 0 and 160."}), 400

    try:
        result = process_gps_update(
            bus_id=bus_id,
            latitude=lat,
            longitude=lon,
            speed_kmh=speed,
            status=status,
            occupancy=occupancy,
            heading=heading,
            source="gps_api",
        )
        return jsonify(result), 200
    except KeyError as exc:
        return jsonify({"error": str(exc)}), 404
    except (ClientError, BotoCoreError) as exc:
        logger.error("AWS error during GPS update: %s", exc)
        return jsonify({"error": "Database error while saving GPS telemetry. Check IAM permissions."}), 502


@app.route("/api/simulator/tick", methods=["POST"])
def api_simulator_tick():
    user = get_current_user()
    if store.mode == "aws" and (not user or user.get("role") != "admin"):
        return jsonify({"error": "In AWS mode, only administrators can run fleet simulations."}), 403
    if store.mode == "local" and not user:
        # Allow demo visitors on localhost to experience live simulation easily with CSRF protection
        pass
    try:
        result = advance_fleet_simulation()
        return jsonify(result), 200
    except (ClientError, BotoCoreError) as exc:
        logger.error("AWS error during simulator tick: %s", exc)
        return jsonify({"error": f"AWS service error: {exc}"}), 502


# ---------------------------------------------------------------------------
# REST API: Tracking History & CSV Export
# ---------------------------------------------------------------------------
@app.route("/api/history", methods=["GET"])
def api_get_history():
    bus_id = request.args.get("bus_id", "").strip()
    route_id = request.args.get("route_id", "").strip()
    source = request.args.get("source", "").strip()
    limit = max(1, min(500, safe_int(request.args.get("limit"), 100) or 100))

    records = store.scan_all("tracking_history")
    if bus_id:
        records = [r for r in records if r.get("bus_id") == bus_id]
    if route_id:
        records = [r for r in records if r.get("route_id") == route_id]
    if source:
        records = [r for r in records if r.get("source") == source]

    records.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    avg_speed = round(sum(float(r.get("speed_kmh", 0)) for r in records) / len(records), 1) if records else 0.0

    route_counts: dict[str, int] = {}
    for r in records:
        rid = r.get("route_id", "UNKNOWN")
        route_counts[rid] = route_counts.get(rid, 0) + 1

    return jsonify(
        {
            "total": len(records),
            "avg_speed_kmh": avg_speed,
            "route_counts": route_counts,
            "records": records[:limit],
        }
    )


@app.route("/api/history/export", methods=["GET"])
def api_export_history():
    bus_id = request.args.get("bus_id", "").strip()
    route_id = request.args.get("route_id", "").strip()
    records = store.scan_all("tracking_history")
    if bus_id:
        records = [r for r in records if r.get("bus_id") == bus_id]
    if route_id:
        records = [r for r in records if r.get("route_id") == route_id]
    records.sort(key=lambda x: x.get("timestamp", ""), reverse=True)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "record_id",
            "timestamp",
            "bus_id",
            "route_id",
            "latitude",
            "longitude",
            "speed_kmh",
            "heading",
            "nearest_stop_id",
            "nearest_stop_name",
            "distance_to_stop_km",
            "eta_minutes",
            "status",
            "source",
        ]
    )
    for r in records:
        writer.writerow(
            [
                r.get("record_id", ""),
                r.get("timestamp", ""),
                r.get("bus_id", ""),
                r.get("route_id", ""),
                r.get("latitude", ""),
                r.get("longitude", ""),
                r.get("speed_kmh", ""),
                r.get("heading", ""),
                r.get("nearest_stop_id", ""),
                r.get("nearest_stop_name", ""),
                r.get("distance_to_stop_km", ""),
                r.get("eta_minutes", ""),
                r.get("status", ""),
                r.get("source", ""),
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=bus_tracking_history.csv"},
    )


# ---------------------------------------------------------------------------
# REST API: Alert Subscriptions & Notifications (Amazon SNS)
# ---------------------------------------------------------------------------
@app.route("/api/alerts", methods=["GET"])
@login_required
def api_get_alerts():
    user = get_current_user()
    alerts = store.scan_all("alerts")
    if user.get("role") != "admin":
        alerts = [a for a in alerts if a.get("user_id") == user["user_id"]]
    alerts.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return jsonify({"alerts": alerts})


@app.route("/api/alerts", methods=["POST"])
@login_required
def api_create_alert():
    user = get_current_user()
    data = request.get_json(silent=True) or {}
    route_id = str(data.get("route_id", "")).strip()
    stop_id = str(data.get("stop_id", "")).strip()
    email = str(data.get("user_email") or user.get("email", "")).strip().lower()
    threshold = safe_int(data.get("threshold_minutes"), 5)
    alert_type = str(data.get("alert_type", "both")).strip().lower()

    if not route_id or not stop_id:
        return jsonify({"error": "Both route and stop are required."}), 400
    if not EMAIL_REGEX.match(email):
        return jsonify({"error": "A valid email address is required for SNS alerts."}), 400
    if threshold is None or not (1 <= threshold <= 60):
        return jsonify({"error": "Alert threshold must be between 1 and 60 minutes."}), 400
    if alert_type not in ("arrival", "delay", "both"):
        return jsonify({"error": "Alert type must be 'arrival', 'delay', or 'both'."}), 400

    route = store.get_item("routes", "route_id", route_id)
    stop = store.get_item("stops", "stop_id", stop_id)
    if not route or not stop:
        return jsonify({"error": "Selected route or stop does not exist."}), 404

    sub_id = f"SUB-{uuid.uuid4().hex[:8].upper()}"
    sns_res = store.sns_subscribe_email(email, sub_id)

    sub = {
        "subscription_id": sub_id,
        "user_id": user["user_id"],
        "user_email": email,
        "route_id": route["route_id"],
        "route_code": route.get("route_code", route["route_id"]),
        "stop_id": stop["stop_id"],
        "stop_name": stop["name"],
        "threshold_minutes": threshold,
        "alert_type": alert_type,
        "is_active": True,
        "sns_subscription_arn": sns_res["sns_subscription_arn"],
        "last_triggered_at": "",
        "trigger_count": 0,
        "created_at": utc_now_iso(),
    }
    store.put_item("alerts", sub, "subscription_id")

    store.sns_publish_alert(
        recipient_email=email,
        subject=f"[TransitPulse] Alert active for {sub['route_code']} at {sub['stop_name']}",
        message=(
            f"Subscription confirmed ({sub_id}). You will receive {alert_type} alerts for route "
            f"{sub['route_code']} ({route['route_name']}) at stop {sub['stop_name']} "
            f"when a bus is within {threshold} minutes."
        ),
        event_type="subscription",
        subscription_id=sub_id,
        user_id=user["user_id"],
        route_id=route["route_id"],
        stop_id=stop["stop_id"],
    )

    return jsonify({"subscription": sub, "sns": sns_res}), 201


@app.route("/api/alerts/<subscription_id>", methods=["PATCH"])
@login_required
def api_update_alert(subscription_id: str):
    user = get_current_user()
    sub = store.get_item("alerts", "subscription_id", subscription_id)
    if not sub:
        return jsonify({"error": "Subscription not found."}), 404
    if user.get("role") != "admin" and sub.get("user_id") != user["user_id"]:
        return jsonify({"error": "You can only update your own alert subscriptions."}), 403

    data = request.get_json(silent=True) or {}
    if "is_active" in data:
        sub["is_active"] = bool(data["is_active"])
    if "threshold_minutes" in data:
        th = safe_int(data["threshold_minutes"])
        if th is None or not (1 <= th <= 60):
            return jsonify({"error": "Threshold must be between 1 and 60 minutes."}), 400
        sub["threshold_minutes"] = th
    if "alert_type" in data:
        at = str(data["alert_type"]).strip().lower()
        if at not in ("arrival", "delay", "both"):
            return jsonify({"error": "Alert type must be 'arrival', 'delay', or 'both'."}), 400
        sub["alert_type"] = at

    store.put_item("alerts", sub, "subscription_id")
    return jsonify({"subscription": sub})


@app.route("/api/alerts/<subscription_id>", methods=["DELETE"])
@login_required
def api_delete_alert(subscription_id: str):
    user = get_current_user()
    sub = store.get_item("alerts", "subscription_id", subscription_id)
    if not sub:
        return jsonify({"error": "Subscription not found."}), 404
    if user.get("role") != "admin" and sub.get("user_id") != user["user_id"]:
        return jsonify({"error": "You can only delete your own alert subscriptions."}), 403

    store.delete_item("alerts", "subscription_id", subscription_id)
    return jsonify({"message": "Alert subscription removed."})


@app.route("/api/alerts/<subscription_id>/test", methods=["POST"])
@login_required
def api_test_alert(subscription_id: str):
    user = get_current_user()
    sub = store.get_item("alerts", "subscription_id", subscription_id)
    if not sub:
        return jsonify({"error": "Subscription not found."}), 404
    if user.get("role") != "admin" and sub.get("user_id") != user["user_id"]:
        return jsonify({"error": "You can only test your own alert subscriptions."}), 403

    notif = store.sns_publish_alert(
        recipient_email=sub["user_email"],
        subject=f"[TransitPulse Test] {sub['route_code']} approaching {sub['stop_name']}",
        message=(
            f"This is a test notification for subscription {subscription_id}. "
            f"Real-time alerts are active for route {sub['route_code']} at {sub['stop_name']} "
            f"(threshold: {sub['threshold_minutes']} min, mode: {store.mode.upper()})."
        ),
        event_type="test",
        subscription_id=subscription_id,
        user_id=sub.get("user_id", ""),
        route_id=sub.get("route_id", ""),
        stop_id=sub.get("stop_id", ""),
    )
    sub["last_triggered_at"] = utc_now_iso()
    sub["trigger_count"] = int(sub.get("trigger_count", 0)) + 1
    store.put_item("alerts", sub, "subscription_id")
    return jsonify({"notification": notif, "subscription": sub})


@app.route("/api/notifications", methods=["GET"])
@login_required
def api_get_notifications():
    user = get_current_user()
    items = store.scan_all("notifications")
    if user.get("role") != "admin":
        items = [n for n in items if n.get("user_id") == user["user_id"] or n.get("recipient_email") == user["email"]]
    items.sort(key=lambda x: x.get("sent_at", ""), reverse=True)
    return jsonify({"notifications": items[:100]})


# ---------------------------------------------------------------------------
# REST API: Admin CRUD (Routes, Stops, Buses, Advisory Broadcast, AWS Status)
# ---------------------------------------------------------------------------
@app.route("/api/admin/routes", methods=["POST"])
@admin_required
def api_admin_create_route():
    data = request.get_json(silent=True) or {}
    code = str(data.get("route_code", "")).strip().upper()
    name = str(data.get("route_name", "")).strip()
    origin = str(data.get("origin", "")).strip()
    destination = str(data.get("destination", "")).strip()
    color = str(data.get("color", "#2563eb")).strip()
    freq = safe_int(data.get("frequency_mins"), 15)
    hours = str(data.get("operating_hours", "06:00 - 22:00")).strip()
    status = str(data.get("status", "active")).strip().lower()
    stop_ids = data.get("stop_ids") or []

    if not code or not name:
        return jsonify({"error": "Route code and route name are required."}), 400
    if not isinstance(stop_ids, list) or len(stop_ids) < 2:
        return jsonify({"error": "Select at least 2 ordered stops for the route."}), 400

    route_id = f"RT-{code.replace('R', '')}-{uuid.uuid4().hex[:4].upper()}"
    route = {
        "route_id": route_id,
        "route_code": code,
        "route_name": name,
        "origin": origin or "Origin",
        "destination": destination or "Destination",
        "color": color if re.match(r"^#[0-9a-fA-F]{6}$", color) else "#2563eb",
        "frequency_mins": max(1, min(180, freq or 15)),
        "operating_hours": hours,
        "status": status if status in ("active", "delayed", "suspended") else "active",
        "stop_ids": [str(s) for s in stop_ids],
        "updated_at": utc_now_iso(),
    }
    store.put_item("routes", route, "route_id")
    return jsonify({"route": route}), 201


@app.route("/api/admin/routes/<route_id>", methods=["PUT"])
@admin_required
def api_admin_update_route(route_id: str):
    route = store.get_item("routes", "route_id", route_id)
    if not route:
        return jsonify({"error": "Route not found."}), 404
    data = request.get_json(silent=True) or {}
    for field in ("route_code", "route_name", "origin", "destination", "operating_hours"):
        if field in data and str(data[field]).strip():
            route[field] = str(data[field]).strip()
    if "color" in data and re.match(r"^#[0-9a-fA-F]{6}$", str(data["color"]).strip()):
        route["color"] = str(data["color"]).strip()
    if "frequency_mins" in data:
        freq = safe_int(data["frequency_mins"])
        if freq and 1 <= freq <= 180:
            route["frequency_mins"] = freq
    if "status" in data and data["status"] in ("active", "delayed", "suspended"):
        route["status"] = data["status"]
    if "stop_ids" in data and isinstance(data["stop_ids"], list) and len(data["stop_ids"]) >= 2:
        route["stop_ids"] = [str(s) for s in data["stop_ids"]]
    route["updated_at"] = utc_now_iso()
    store.put_item("routes", route, "route_id")
    return jsonify({"route": route})


@app.route("/api/admin/routes/<route_id>", methods=["DELETE"])
@admin_required
def api_admin_delete_route(route_id: str):
    if not store.get_item("routes", "route_id", route_id):
        return jsonify({"error": "Route not found."}), 404
    store.delete_item("routes", "route_id", route_id)
    return jsonify({"message": "Route deleted."})


@app.route("/api/admin/stops", methods=["POST"])
@admin_required
def api_admin_create_stop():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    code = str(data.get("stop_code", "")).strip().upper()
    landmark = str(data.get("landmark", "")).strip()
    lat = safe_float(data.get("latitude"))
    lon = safe_float(data.get("longitude"))
    zone = str(data.get("zone", "Zone A")).strip()

    if not name or not code:
        return jsonify({"error": "Stop name and stop code are required."}), 400
    if lat is None or not (-90 <= lat <= 90) or lon is None or not (-180 <= lon <= 180):
        return jsonify({"error": "Valid latitude (-90..90) and longitude (-180..180) are required."}), 400

    stop = {
        "stop_id": f"STP-{uuid.uuid4().hex[:6].upper()}",
        "stop_code": code,
        "name": name,
        "landmark": landmark,
        "latitude": round(lat, 6),
        "longitude": round(lon, 6),
        "zone": zone,
        "shelter": bool(data.get("shelter", True)),
        "accessible": bool(data.get("accessible", True)),
    }
    store.put_item("stops", stop, "stop_id")
    return jsonify({"stop": stop}), 201


@app.route("/api/admin/stops/<stop_id>", methods=["PUT"])
@admin_required
def api_admin_update_stop(stop_id: str):
    stop = store.get_item("stops", "stop_id", stop_id)
    if not stop:
        return jsonify({"error": "Stop not found."}), 404
    data = request.get_json(silent=True) or {}
    for field in ("stop_code", "name", "landmark", "zone"):
        if field in data and str(data[field]).strip():
            stop[field] = str(data[field]).strip()
    if "latitude" in data:
        lat = safe_float(data["latitude"])
        if lat is None or not (-90 <= lat <= 90):
            return jsonify({"error": "Invalid latitude."}), 400
        stop["latitude"] = round(lat, 6)
    if "longitude" in data:
        lon = safe_float(data["longitude"])
        if lon is None or not (-180 <= lon <= 180):
            return jsonify({"error": "Invalid longitude."}), 400
        stop["longitude"] = round(lon, 6)
    if "shelter" in data:
        stop["shelter"] = bool(data["shelter"])
    if "accessible" in data:
        stop["accessible"] = bool(data["accessible"])
    store.put_item("stops", stop, "stop_id")
    return jsonify({"stop": stop})


@app.route("/api/admin/stops/<stop_id>", methods=["DELETE"])
@admin_required
def api_admin_delete_stop(stop_id: str):
    if not store.get_item("stops", "stop_id", stop_id):
        return jsonify({"error": "Stop not found."}), 404
    store.delete_item("stops", "stop_id", stop_id)
    return jsonify({"message": "Stop deleted."})


@app.route("/api/admin/buses", methods=["POST"])
@admin_required
def api_admin_create_bus():
    data = request.get_json(silent=True) or {}
    bus_id = str(data.get("bus_id", "")).strip().upper() or f"BUS-{uuid.uuid4().hex[:4].upper()}"
    vehicle_number = str(data.get("vehicle_number", "")).strip().upper()
    route_id = str(data.get("route_id", "")).strip()
    driver_name = str(data.get("driver_name", "Unassigned")).strip()
    capacity = safe_int(data.get("capacity"), 50)
    status = str(data.get("status", "on_time")).strip().lower()
    occupancy = str(data.get("occupancy", "low")).strip().lower()

    if not vehicle_number or not route_id:
        return jsonify({"error": "Vehicle number and assigned route are required."}), 400
    route = store.get_item("routes", "route_id", route_id)
    if not route:
        return jsonify({"error": "Assigned route does not exist."}), 404

    stops = store.scan_all("stops")
    first_stop = next((s for s in stops if s["stop_id"] == (route.get("stop_ids") or [""])[0]), stops[0] if stops else None)
    lat = safe_float(data.get("latitude"), float(first_stop["latitude"]) if first_stop else 12.9716)
    lon = safe_float(data.get("longitude"), float(first_stop["longitude"]) if first_stop else 77.5946)

    nearest, dist_km = find_nearest_stop_for_coords(lat, lon, stops, route.get("stop_ids"))
    bus = {
        "bus_id": bus_id,
        "vehicle_number": vehicle_number,
        "route_id": route_id,
        "driver_name": driver_name,
        "capacity": max(10, min(150, capacity or 50)),
        "occupancy": occupancy if occupancy in ("low", "medium", "high") else "low",
        "status": status if status in ("on_time", "delayed", "stopped", "maintenance") else "on_time",
        "latitude": round(lat, 6),
        "longitude": round(lon, 6),
        "speed_kmh": 0.0,
        "heading": 0.0,
        "segment_index": 0,
        "nearest_stop_id": nearest["stop_id"] if nearest else "",
        "nearest_stop_name": nearest["name"] if nearest else "Depot",
        "distance_to_stop_km": round(dist_km, 2),
        "eta_minutes": estimate_eta_minutes(dist_km, 22.0, status),
        "last_gps_update": utc_now_iso(),
    }
    store.put_item("buses", bus, "bus_id")
    return jsonify({"bus": bus}), 201


@app.route("/api/admin/buses/<bus_id>", methods=["PUT"])
@admin_required
def api_admin_update_bus(bus_id: str):
    bus = store.get_item("buses", "bus_id", bus_id)
    if not bus:
        return jsonify({"error": "Bus not found."}), 404
    data = request.get_json(silent=True) or {}
    if "vehicle_number" in data and str(data["vehicle_number"]).strip():
        bus["vehicle_number"] = str(data["vehicle_number"]).strip().upper()
    if "driver_name" in data and str(data["driver_name"]).strip():
        bus["driver_name"] = str(data["driver_name"]).strip()
    if "route_id" in data:
        if store.get_item("routes", "route_id", str(data["route_id"])):
            bus["route_id"] = str(data["route_id"])
    if "capacity" in data:
        cap = safe_int(data["capacity"])
        if cap and 10 <= cap <= 150:
            bus["capacity"] = cap
    if "status" in data and data["status"] in ("on_time", "delayed", "stopped", "maintenance"):
        bus["status"] = data["status"]
    if "occupancy" in data and data["occupancy"] in ("low", "medium", "high"):
        bus["occupancy"] = data["occupancy"]
    bus["last_gps_update"] = utc_now_iso()
    store.put_item("buses", bus, "bus_id")
    return jsonify({"bus": bus})


@app.route("/api/admin/buses/<bus_id>", methods=["DELETE"])
@admin_required
def api_admin_delete_bus(bus_id: str):
    if not store.get_item("buses", "bus_id", bus_id):
        return jsonify({"error": "Bus not found."}), 404
    store.delete_item("buses", "bus_id", bus_id)
    return jsonify({"message": "Bus removed from fleet."})


@app.route("/api/admin/broadcast", methods=["POST"])
@admin_required
def api_admin_broadcast():
    data = request.get_json(silent=True) or {}
    route_id = str(data.get("route_id", "ALL")).strip()
    subject = str(data.get("subject", "")).strip()
    message = str(data.get("message", "")).strip()
    event_type = str(data.get("event_type", "advisory")).strip().lower()

    if len(subject) < 4 or len(message) < 10:
        return jsonify({"error": "Subject (4+ chars) and message (10+ chars) are required."}), 400

    alerts = [a for a in store.scan_all("alerts") if a.get("is_active", True)]
    if route_id != "ALL":
        alerts = [a for a in alerts if a.get("route_id") == route_id]

    unique_recipients: dict[str, str] = {}
    for a in alerts:
        unique_recipients[a["user_email"]] = a.get("user_id", "")

    # Always log at least one topic broadcast if no individual subscriber exists yet
    sent_records = []
    if unique_recipients:
        for email, uid in unique_recipients.items():
            sent_records.append(
                store.sns_publish_alert(
                    recipient_email=email,
                    subject=f"[TransitPulse Advisory] {subject}",
                    message=message,
                    event_type=event_type,
                    user_id=uid,
                    route_id="" if route_id == "ALL" else route_id,
                )
            )
    else:
        sent_records.append(
            store.sns_publish_alert(
                recipient_email="topic-subscribers@city-bus-alerts",
                subject=f"[TransitPulse Advisory] {subject}",
                message=message,
                event_type=event_type,
                route_id="" if route_id == "ALL" else route_id,
            )
        )

    return jsonify({"sent_count": len(sent_records), "notifications": sent_records}), 201


@app.route("/api/admin/aws-status", methods=["GET"])
@admin_required
def api_admin_aws_status():
    return jsonify(
        {
            "app_mode_configured": APP_MODE_CONFIG,
            "active_mode": store.mode,
            "status_detail": store.init_reason,
            "boto3_installed": BOTO3_AVAILABLE,
            "aws_region": AWS_REGION,
            "sns_topic_arn": SNS_TOPIC_ARN or "Not configured (using local simulation)",
            "tables": TABLE_NAMES,
            "security": {
                "hardcoded_aws_keys": False,
                "credential_provider": "Boto3 Default Chain (IAM Role / EC2 Instance Profile)",
                "password_hashing": PASSWORD_HASH_METHOD,
                "session_cookie_httponly": app.config["SESSION_COOKIE_HTTPONLY"],
                "session_cookie_samesite": app.config["SESSION_COOKIE_SAMESITE"],
                "session_cookie_secure": app.config["SESSION_COOKIE_SECURE"],
                "csrf_protection": True,
                "gps_api_key_configured": bool(GPS_API_KEY),
            },
            "local_store_path": str(LOCAL_DB_PATH) if store.mode == "local" else None,
        }
    )


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(404)
def handle_404(exc):
    if request.path.startswith("/api/"):
        return jsonify({"error": "API endpoint not found."}), 404
    return render_template("base.html", active_page="", error_code=404, error_message="The requested page could not be found."), 404


@app.errorhandler(500)
def handle_500(exc):
    logger.exception("Unhandled server error: %s", exc)
    if request.path.startswith("/api/"):
        return jsonify({"error": "An internal server error occurred."}), 500
    return render_template("base.html", active_page="", error_code=500, error_message="An unexpected error occurred on the server."), 500


if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    logger.info("Starting TransitPulse on http://%s:%s (mode=%s)", host, port, store.mode)
    app.run(host=host, port=port, debug=debug, threaded=True)
