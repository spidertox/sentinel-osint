#!/usr/bin/env sh
# Usage:  sh run.sh <command>   e.g.  sh run.sh check | login | bot | scan | deepscan
cd "$(dirname "$0")" || exit 1
command -v python3 >/dev/null 2>&1 || { echo "python3 not found (Termux: pkg install python)"; exit 1; }
python3 -c "import telethon" 2>/dev/null || python3 -m pip install -r requirements.txt || exit 1
if [ ! -f .env ]; then
  cp .env.example .env
  echo "Created .env - fill TG_API_ID, TG_API_HASH, BOT_TOKEN, and OWNER_ID, then run again."
  exit 0
fi
exec python3 main.py "$@"
