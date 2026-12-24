# TransitPulse — City Bus Route Tracking & Alert System

A scalable, cloud-ready web platform built with **Python (Flask)**, **Boto3**, **Amazon DynamoDB**, **Amazon SNS**, **AWS IAM Roles / Instance Profiles**, and **Amazon EC2**.

---

## 1. Project Overview

**TransitPulse** gives city commuters real-time visibility into bus locations, nearest-stop calculations, and arrival ETAs while providing fleet operators with a RESTful GPS ingestion pipeline, route/fleet management tools, and automated email alert delivery.

It runs seamlessly in two modes:
- **AWS Mode (`APP_MODE=aws`)** — Uses Amazon DynamoDB for persistent storage and Amazon SNS for email alerts via Boto3's default credential provider chain (IAM Role / EC2 Instance Profile). Zero hardcoded credentials.
- **Local Demo Mode (`APP_MODE=local`, default fallback in `auto`)** — Uses a persistent, thread-safe JSON datastore (`instance/demo_data.json`) with realistic pre-seeded city transit data and local SNS email simulation logged directly in the app.

---

## 2. Problem Statement

Commuters in busy cities often lack reliable, real-time visibility into bus locations and arrival times, resulting in long waits, missed buses, and poor trip planning. Static schedules fail to capture delays and congestion, and user accounts must remain secure. TransitPulse addresses this with a REST API for real-time GPS telemetry, Haversine nearest-stop calculation, DynamoDB tracking history, SNS email alerts, encrypted password storage, secure sessions, and EC2 deployment.

---

## 3. Key Features

- **Interactive Live City Bus Map** — Dual-engine map: built-in **Schematic Vector SVG Map** (dark/light toggle, route filtering, pulsing live bus markers, hover tooltips, clickable stops — works 100% offline) + optional **Street Map (Leaflet / OpenStreetMap)**.
- **Nearest Stop & Live ETA Finder** — Computes closest bus stop using the **Haversine great-circle formula**, walking time estimate, and approaching bus ETAs (supports map clicks, quick stop picker, manual coordinates, or browser GPS).
- **Real-Time GPS Telemetry REST API** (`POST /api/gps/update`) — Accepts live GPS payloads, updates vehicle state, calculates nearest stop & ETA, appends tracking history, and automatically evaluates subscribed arrival/delay alerts.
- **Fleet Simulator & Live Auto-Stream** — Advances active buses along their ordered route waypoints so the live map, ETAs, tracking history, and SNS alerts can be tested interactively.
- **Automated Email Alerts via Amazon SNS** — Commuters subscribe per route and stop with custom ETA thresholds (`arrival`, `delay`, or `both`), pause/resume, test alerts, and inspect the complete delivery log.
- **Tracking History & CSV Export** — Filterable GPS audit log by route, bus ID, and telemetry source with an interactive route activity chart and CSV download.
- **Fleet Operator & Admin Console** — Full CRUD for buses, routes, and stops, interactive GPS API tester, SNS advisory broadcast tool, and AWS infrastructure/security diagnostics.
- **Security Hardening** — `pbkdf2:sha256:600000` salted password hashing, `HttpOnly` + `SameSite=Lax` sessions (optional `Secure` on HTTPS), CSRF protection on mutating endpoints, security headers, strict input validation, and zero hardcoded AWS keys.

---

## 4. Technology Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.10+, Flask 3.1, Gunicorn |
| AWS SDK | Boto3 / Botocore (default credential chain) |
| Frontend | HTML5, CSS3, Vanilla JavaScript, SVG Vector Map + Leaflet |
| Database | Amazon DynamoDB (AWS Mode) / `instance/demo_data.json` (Local Demo Mode) |
| Notifications | Amazon SNS (Email protocol) / Local SNS simulator |
| Hosting | Amazon EC2 (Linux + systemd + Nginx reverse proxy) |
| Access Control | AWS IAM Roles & EC2 Instance Profiles (least privilege) |

---

## 5. Project Folder Structure

```text
city bus route/
├── app.py                     # Complete single-file Flask backend + Boto3 integrations
├── requirements.txt           # Python dependencies
├── README.md                  # Architecture, setup, and AWS deployment guide
├── .gitignore                 # Ignores .venv, .env, secrets, cache files
├── .env.example               # Non-secret environment variable template
├── aws/
│   ├── iam-policy.json        # Least-privilege IAM policy for DynamoDB & SNS
│   └── ec2-deploy.sh          # Automated EC2 setup script (venv + systemd + Gunicorn)
├── templates/
│   ├── base.html              # Shared navigation, alerts, modal & footer layout
│   ├── index.html             # Live Map Dashboard & Nearest Stop Finder
│   ├── routes.html            # Bus Routes & Stops Explorer
│   ├── alerts.html            # Alert Subscriptions & SNS Notification Log
│   ├── history.html           # Tracking History & Telemetry Analytics
│   ├── admin.html             # Fleet Operator CRUD, GPS Tester & AWS Diagnostics
│   ├── login.html             # Sign In page (with local demo account hints)
│   └── register.html          # Commuter Registration page
├── static/
│   ├── css/style.css          # Responsive modern civic transit stylesheet
│   ├── js/script.js           # Interactive maps, API integration & UI controllers
│   └── images/
│       ├── transit-logo.svg   # Brand logo icon
│       └── bus-hero.svg       # Auth banner graphic
└── instance/
    └── demo_data.json         # Persistent local demo storage (auto-seeded on first run)
```

---

## 6. Application Architecture

```mermaid
flowchart LR
    Commuter["Commuter / Admin Browser"] --> Nginx["Nginx (HTTPS 443)"]
    BusGPS["Bus GPS Tracker (IoT)"] --> Nginx
    Nginx --> EC2["Amazon EC2 (Gunicorn + Flask app.py)"]
    EC2 -.-> IAM["IAM Instance Profile (No Hardcoded Keys)"]
    EC2 --> DDB["Amazon DynamoDB (7 Tables)"]
    EC2 --> SNS["Amazon SNS Topic (CityBusRouteAlerts)"]
    SNS --> Email["Subscribed Commuter Emails"]
```

---

## 7. DynamoDB Table Design

All table names are configurable through environment variables (non-secret).

| Env Variable | Default Table Name | Partition Key | Sort Key | Key Attributes |
|---|---|---|---|---|
| `USERS_TABLE` | `BusTransit_Users` | `user_id` (S) | — | `email`, `full_name`, `password_hash`, `role`, `phone`, `created_at`, `last_login` |
| `ROUTES_TABLE` | `BusTransit_Routes` | `route_id` (S) | — | `route_code`, `route_name`, `origin`, `destination`, `color`, `frequency_mins`, `operating_hours`, `status`, `stop_ids` |
| `STOPS_TABLE` | `BusTransit_Stops` | `stop_id` (S) | — | `stop_code`, `name`, `landmark`, `latitude`, `longitude`, `zone`, `shelter`, `accessible` |
| `BUSES_TABLE` | `BusTransit_Buses` | `bus_id` (S) | — | `vehicle_number`, `route_id`, `driver_name`, `capacity`, `occupancy`, `status`, `latitude`, `longitude`, `speed_kmh`, `nearest_stop_id`, `eta_minutes` |
| `TRACKING_HISTORY_TABLE` | `BusTransit_TrackingHistory` | `bus_id` (S) | `timestamp` (S) | `record_id`, `route_id`, `latitude`, `longitude`, `speed_kmh`, `heading`, `nearest_stop_name`, `distance_to_stop_km`, `eta_minutes`, `source` |
| `ALERTS_TABLE` | `BusTransit_AlertSubscriptions` | `subscription_id` (S) | — | `user_id`, `user_email`, `route_id`, `stop_id`, `threshold_minutes`, `alert_type`, `is_active`, `sns_subscription_arn`, `trigger_count` |
| `NOTIFICATIONS_TABLE` | `BusTransit_AlertNotifications` | `notification_id` (S) | `sent_at` (S) | `subscription_id`, `recipient_email`, `subject`, `message`, `event_type`, `delivery_mode`, `sns_message_id`, `status` |

### AWS CLI Table Creation Commands

```bash
REGION="ap-south-1"

for TABLE in \
  "BusTransit_Users:user_id" \
  "BusTransit_Routes:route_id" \
  "BusTransit_Stops:stop_id" \
  "BusTransit_Buses:bus_id" \
  "BusTransit_AlertSubscriptions:subscription_id"
do
  NAME="${TABLE%%:*}"
  PK="${TABLE##*:}"
  aws dynamodb create-table \
    --region "$REGION" \
    --table-name "$NAME" \
    --attribute-definitions "AttributeName=$PK,AttributeType=S" \
    --key-schema "AttributeName=$PK,KeyType=HASH" \
    --billing-mode PAY_PER_REQUEST
done

aws dynamodb create-table \
  --region "$REGION" \
  --table-name BusTransit_TrackingHistory \
  --attribute-definitions AttributeName=bus_id,AttributeType=S AttributeName=timestamp,AttributeType=S \
  --key-schema AttributeName=bus_id,KeyType=HASH AttributeName=timestamp,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table \
  --region "$REGION" \
  --table-name BusTransit_AlertNotifications \
  --attribute-definitions AttributeName=notification_id,AttributeType=S AttributeName=sent_at,AttributeType=S \
  --key-schema AttributeName=notification_id,KeyType=HASH AttributeName=sent_at,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST
```

---

## 8. IAM Role & Permission Requirements

1. Open **AWS IAM → Policies → Create policy**.
2. Paste the contents of [`aws/iam-policy.json`](aws/iam-policy.json), replacing `YOUR_REGION` and `YOUR_ACCOUNT_ID`.
3. Create an **IAM Role** for **AWS service → EC2** and attach that policy.
4. Attach the role as an **Instance Profile** on your EC2 instance.
5. Never place `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` in code, `.env`, or frontend assets.

---

## 9. Amazon SNS Topic Configuration

```bash
aws sns create-topic --region ap-south-1 --name CityBusRouteAlerts
```

Copy the returned `TopicArn` into `SNS_TOPIC_ARN` inside your EC2 `.env` file. When users subscribe via the Alerts page in AWS mode, SNS sends a confirmation email to their address.

---

## 10. Local Installation & Execution

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run in Local Demo Mode (default)
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

### Pre-Seeded Local Demo Accounts
- **Admin (Fleet Operator):** `admin@transitpulse.local` / `Admin@12345`
- **Commuter:** `commuter@transitpulse.local` / `Commuter@12345`

*(Passwords are stored hashed with PBKDF2-SHA256 in `instance/demo_data.json`.)*

---

## 11. Environment Variable Configuration

See [`.env.example`](.env.example). Only **non-secret** identifiers belong in environment variables:

- `APP_MODE` — `local`, `aws`, or `auto`
- `SECRET_KEY` — strong random string for Flask session signing
- `SESSION_COOKIE_SECURE` — `true` behind HTTPS on EC2, `false` for local HTTP
- `AWS_REGION` — e.g. `ap-south-1`
- `USERS_TABLE`, `ROUTES_TABLE`, `STOPS_TABLE`, `BUSES_TABLE`, `TRACKING_HISTORY_TABLE`, `ALERTS_TABLE`, `NOTIFICATIONS_TABLE`
- `SNS_TOPIC_ARN` — ARN of the `CityBusRouteAlerts` topic
- `GPS_API_KEY` — optional header key (`X-GPS-API-Key`) for headless IoT GPS devices calling `POST /api/gps/update`

---

## 12. AWS EC2 Deployment Steps

1. Launch an Amazon Linux 2023 or Ubuntu 22.04+ EC2 instance (`t3.small` or `t3.micro` for low traffic; add Auto Scaling Group + ALB for higher loads).
2. Attach the least-privilege **IAM Instance Profile** created in Section 8.
3. Configure Security Group inbound rules: `443` (HTTPS), `80` (HTTP redirect), and `22` (SSH restricted to your IP).
4. Copy the project to `/opt/city-bus-tracker` on the instance.
5. Run the deployment script:
   ```bash
   export AWS_REGION="ap-south-1"
   export SNS_TOPIC_ARN="arn:aws:sns:ap-south-1:YOUR_ACCOUNT_ID:CityBusRouteAlerts"
   bash aws/ec2-deploy.sh
   ```
6. Put **Nginx** with a TLS certificate (e.g., Let's Encrypt or AWS ACM via ALB) in front of `http://127.0.0.1:5000`.

---

## 13. Testing Instructions

- **Health Check:** `GET /api/health`
- **Nearest Stop (Haversine):** `GET /api/stops/nearest?lat=12.9735&lon=77.5975`
- **Live Map Simulation:** Click **Simulate GPS Tick** or enable **Auto-Stream (6s)** on `/`.
- **End-to-End Alert Flow:** Sign in → `/alerts` → create subscription → click **Test** (or push GPS update near the stop from **Admin Console → GPS REST API Tester**) → confirm notification appears in **SNS Email Notification Delivery History**.
- **Persistence:** Restart `python app.py` and confirm newly created accounts, routes, alerts, tracking records, and notifications remain intact in `instance/demo_data.json`.
- **Note on Real AWS Testing:** Local verification runs against Local Demo Mode (`instance/demo_data.json`) and simulated SNS. Real DynamoDB and SNS integration should be verified after deploying to EC2 with your IAM role, tables, and SNS topic.
