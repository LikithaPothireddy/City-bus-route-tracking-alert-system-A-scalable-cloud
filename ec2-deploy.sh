#!/usr/bin/env bash
# Amazon EC2 Deployment Script (Amazon Linux 2023 / Ubuntu 22.04+)
# Prerequisites:
#   1. EC2 instance has an IAM Instance Profile attached using aws/iam-policy.json
#   2. DynamoDB tables exist (see README.md)
#   3. SNS topic exists (see README.md)
#   4. Security Group allows TCP 80/443 (and SSH 22 restricted to your IP)
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/city-bus-tracker}"
AWS_REGION="${AWS_REGION:-ap-south-1}"
SNS_TOPIC_ARN="${SNS_TOPIC_ARN:-}"

echo "[1/5] Installing Python dependencies..."
python3 -m venv "$APP_DIR/.venv"
source "$APP_DIR/.venv/bin/activate"
pip install --upgrade pip
pip install -r "$APP_DIR/requirements.txt"

echo "[2/5] Preparing environment file (no AWS keys!)..."
if [ ! -f "$APP_DIR/.env" ]; then
  GENERATED_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  cat > "$APP_DIR/.env" <<EOF
APP_MODE=aws
SECRET_KEY=$GENERATED_SECRET
SESSION_COOKIE_SECURE=true
FLASK_HOST=0.0.0.0
FLASK_PORT=5000
FLASK_DEBUG=false
AWS_REGION=$AWS_REGION
USERS_TABLE=BusTransit_Users
ROUTES_TABLE=BusTransit_Routes
STOPS_TABLE=BusTransit_Stops
BUSES_TABLE=BusTransit_Buses
TRACKING_HISTORY_TABLE=BusTransit_TrackingHistory
ALERTS_TABLE=BusTransit_AlertSubscriptions
NOTIFICATIONS_TABLE=BusTransit_AlertNotifications
SNS_TOPIC_ARN=$SNS_TOPIC_ARN
EOF
  chmod 600 "$APP_DIR/.env"
fi

echo "[3/5] Installing systemd service..."
sudo tee /etc/systemd/system/city-bus-tracker.service > /dev/null <<EOF
[Unit]
Description=City Bus Route Tracking & Alert System (Flask + Gunicorn)
After=network.target

[Service]
Type=simple
User=${USER}
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/.env
ExecStart=$APP_DIR/.venv/bin/gunicorn --workers 3 --threads 2 --bind 127.0.0.1:5000 --access-logfile - --error-logfile - app:app
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

echo "[4/5] Starting service..."
sudo systemctl daemon-reload
sudo systemctl enable city-bus-tracker
sudo systemctl restart city-bus-tracker

echo "[5/5] Service status:"
sudo systemctl status city-bus-tracker --no-pager
echo "Configure Nginx reverse proxy to forward port 80/443 -> http://127.0.0.1:5000."
