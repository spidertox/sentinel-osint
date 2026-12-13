<div align="center">

![BreachSentinel Logo](assets/logo.svg)

```text
======================================================================================
    /\_/\      ____                      _     ____             _   _            _
   | [*] |    | __ ) _ __ ___  __ _  ___| |__ / ___|  ___ _ __ | |_(_)_ __   ___| |
   | /|\ |    |  _ \| '__/ _ \/ _` |/ __| '_ \\___ \ / _ \ '_ \| __| | '_ \ / _ \ |
    \ | /     | |_) | | |  __/ (_| | (__| | | |___) |  __/ | | | |_| | | | |  __/ |
     \_/      |____/|_|  \___|\__,_|\___|_| |_|____/ \___|_| |_|\__|_|_| |_|\___|_|
  [BreachSentinel v2.0.0]  Metadata-Only Telegram Threat Intel & Takedown Suite
======================================================================================
```

</div>

# BreachSentinel

**BreachSentinel** Telegram par **public** breach/lookup bots, data-leak channels aur unke **private-group invite links** ko dhoondhta, network graph map karta, 0–100 risk score nikaalta aur takedown evidence packets banata hai — **strictly metadata-only**.

**Nahi karta:** kisi group/channel ko join nahi karta · koi file download nahi karta · post ka raw text ya leaked data store nahi karta · normal users ko track nahi karta.

---

## Superpower Features

| Feature | Detail |
|---|---|
| **Live Bot Processing Bar** | `/scan`, `/deepscan`, `/recheck`, `/watchscan` chalne par bot me **live auto-updating progress bar** (`[████████░░░░] 62%`), phase, target, ETA, counters + inline `[⏹ Stop Scan]` / `[🔄 Refresh]` buttons |
| **Tappable Bot Keyboard** | `/start`, `/help`, ya `/menu` par 4-row bottom keyboard buttons (`🔍 Scan`, `⚡ DeepScan`, `📊 Status`, `🛑 Stop`, `🏆 Top`, etc.) |
| **Exact Stop Reason (Kaaran)** | FloodWait, Session expired/revoked, Account ban, Network drop, DB error, ya `/stop` — kisi bhi kaaran se rukne par **exact reason + code + next step** aur `/history` me permanent log |
| **Rate-Limit Cooldown Shield** | Per-bucket `rate_limits` cooldown DB + prioritized `links` + cached `GetChannelsRequest`/`GetUsersRequest` batching (taaki `ResolveUsernameRequest` FloodWait se poora scan na ruke) |
| **Checkpoint Resume** | Keywords aur channel scan positions DB me save hoti hain — rukne par agla run aage se resume hota hai |
| **Multi-Source Discovery** | Keyword Search (`keywords.txt`) + Similar/Recommended Channels + Global Post Search (`/deepscan`) + Forwarded-From upstream edges + Linked Discussion Groups |
| **Explainable 0-100 Risk Score** | `CRITICAL / HIGH / MEDIUM / LOW / INFO` tiers + `/detail NAME` score breakdown + escalation & resurrection alerts |
| **Watchlist & False-Positive Filter** | `/watch` se priority monitoring; `/ignore` se legitimate tech/news channels filter |
| **Takedown & Exports** | `standard`, `telegram` (`abuse@telegram.org`), `certin` (CERT-In / I4C) templates, `/bulkreport`, formula-safe CSV, JSON, offline dark-mode HTML report, aur SQLite `/backup` |
| **Terminal Logo** | CLI chalane par `BreachSentinel` ASCII banner (`--no-banner` se hide kar sakte hain) |

---

## 1. Termux Setup (Android)

### Step 1: Packages install aur Repo clone
```sh
pkg update && pkg upgrade -y
pkg install -y python git
git clone https://github.com/spidertox/sentinel-osint.git
cd sentinel-osint
```

### Step 2: Dependencies aur `.env` setup
```sh
sh run.sh check
```
Pehli baar chalane par ye `telethon` install karega aur `.env` file bana dega. Ab `.env` edit karein:
```sh
nano .env
```
In values ko zaroor bharein:
- `TG_API_ID` aur `TG_API_HASH`: **https://my.telegram.org** -> *API development tools* se free lein. (**Hamesha ek alag dedicated Telegram account use karein, personal account nahi.**)
- `BOT_TOKEN`: Telegram me `@BotFather` par `/newbot` chala kar token lein.
- Save karke exit karein (`Ctrl+O`, `Enter`, `Ctrl+X`).

### Step 3: Search account login (ek baar)
```sh
sh run.sh login
```
Apna dedicated Telegram phone number, OTP code (aur 2FA password agar laga ho) daalein. Session `data/user.session` me save ho jaayega.

### Step 4: Bot owner ID set karein aur Bot start karein
```sh
sh run.sh bot
```
1. Telegram me apne bot ko open karke `/myid` bhejein — bot aapko aapka numeric ID dega.
2. Bot ko `Ctrl+C` se rokein aur `.env` me `OWNER_ID=<aapka_number>` daalein.
3. Dobara chalayein:
```sh
sh run.sh bot
```
4. Telegram me bot ko `/start` ya `/menu` bhejein — ab bottom tappable keyboard aur live progress bar ready hain!

### Step 5: Termux me 24x7 Background Run (tmux)
```sh
pkg install -y tmux
termux-wake-lock
tmux new -s sentinel
sh run.sh bot
```
- Detach (background me chhodne ke liye): `Ctrl+b` dabakar chhodein, phir `d` dabayein.
- Wapas dekhne ke liye: `tmux attach -t sentinel`

### Termux me Update Kaise Karein (`.env` aur `data/` safe rehte hain)
```sh
cd ~/sentinel-osint
git pull
```

---

## 2. Linux Setup (Ubuntu / Debian / Kali / VPS)

### Step 1: System packages aur Repo clone
Ubuntu / Debian / Kali par:
```sh
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git tmux
git clone https://github.com/spidertox/sentinel-osint.git
cd sentinel-osint
```

### Step 2: Virtual Environment & Dependencies (Recommended on Linux)
Modern Ubuntu/Debian/Kali me `venv` use karna sabse clean hota hai (taaki `externally-managed-environment` pip error na aaye):
```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
nano .env
```
`.env` me `TG_API_ID`, `TG_API_HASH`, aur `BOT_TOKEN` bhar kar save karein.

### Step 3: Check, Login & Owner ID Setup
```sh
python3 main.py check
python3 main.py login
python3 main.py bot
```
Bot ko DM me `/myid` bhejein, mila number `.env` me `OWNER_ID=` me daalein, aur `python3 main.py bot` restart karein.

### Step 4: Linux me Background Run (`tmux` ya `systemd`)

**Option A — tmux:**
```sh
tmux new -s sentinel
cd /path/to/sentinel-osint && . .venv/bin/activate && python3 main.py bot
# Detach: Ctrl+b phir d | Attach: tmux attach -t sentinel
```

**Option B — systemd service (`/etc/systemd/system/sentinel-osint.service`):**
```ini
[Unit]
Description=BreachSentinel Telegram Bot
After=network-online.target

[Service]
Type=simple
WorkingDirectory=/path/to/sentinel-osint
ExecStart=/path/to/sentinel-osint/.venv/bin/python3 /path/to/sentinel-osint/main.py bot
Restart=on-failure
RestartSec=15

[Install]
WantedBy=multi-user.target
```
```sh
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-osint
sudo journalctl -u sentinel-osint -f
```

---

## 3. All CLI Commands (Termux & Linux)

Termux par `sh run.sh <command>` aur Linux `.venv` me `python3 main.py <command>` chalayein (ASCII logo chhupane ke liye `--no-banner` aage lagayein, e.g. `python3 main.py --no-banner top 10`):

| Command | Kaam |
|---|---|
| `check` | Settings, API keys, session auth aur DB status check |
| `login` | Dedicated search account ka one-time Telegram login |
| `bot` | Owner-only Telegram control bot + live bar + auto-scan loop |
| `scan` | Full discovery & takedown scan (rotated keywords + enrich + posts + links + invites + recheck) |
| `deepscan` | Extended super scan (ALL keywords + global public post search + recommendations) |
| `recheck` | Batched check: kaunse channels/bots/invites `gone`, `restricted`, ya `dead` hue |
| `watchscan` | Sirf priority `watchlist` targets ka fast scan & recheck |
| `stats` | Total entries, risk tiers (`CRIT/HIGH/MED/LOW`), invites, aur last run summary |
| `top [n] [--min-score N]` | Risk score ke hisaab se top entries (default `n=15`) |
| `invites [n]` | Discovered private invite links (title/members) |
| `search QUERY` | Local DB search (usernames, titles, descriptions, notes, filenames) |
| `detail NAME` | Full entity dossier + 0–100 score breakdown + recent evidence + timeline |
| `graph NAME` | Network graph (mentions, forwards, recommendations, linked groups, invites) |
| `changes` | Takedown & resurrection log (`live -> restricted -> gone -> live`) |
| `history` | Last 10 runs with duration, `%` aur exact stop/failure reasons |
| `cooldowns` | Active Telegram rate-limit cooldown timers dekhna |
| `clearcooldowns` | Saved rate-limit cooldowns reset karna |
| `errors` | Jin entities par scan errors aaye hain unki list |
| `backup` | Consistent SQLite `.db` backup `data/exports/` me banana |
| `report NAME [--template standard\|telegram\|certin]` | Takedown evidence block (`NAME` = `@username` ya `+INVITEHASH`) |
| `bulkreport [n] [--template standard\|telegram\|certin]` | Top N active targets ki consolidated dossier `.txt` file |
| `note NAME text` | Entity ya invite par analyst/takedown note add karna |
| `watch NAME` / `unwatch NAME` / `watchlist` | Priority watchlist manage karna |
| `ignore NAME` / `unignore NAME` / `ignored` | False-positive channels ko rankings/alerts se hide karna |
| `export [--format csv\|json\|html\|all]` | `data/exports/` me CSV, JSON, aur offline dark-mode HTML report export |
| `keywords` | `keywords.txt` ke active search keywords list karna |

---

## 4. Telegram Bot Commands & Keyboard (Owner-Only)

- **Menu Keyboard:** `/start`, `/help`, ya `/menu` bhejne par bottom keyboard dikhta hai (`/hide` se chhupa sakte hain):
  - `🔍 Scan` · `⚡ DeepScan` · `👁 WatchScan`
  - `📊 Status` · `🛑 Stop` · `🔄 Recheck`
  - `🏆 Top` · `🔗 Invites` · `🩺 Health`
  - `⚠️ Errors` · `📈 Stats` · `❓ Help`
- **Live Scan & Diagnostics:** `/scan`, `/deepscan`, `/recheck`, `/watchscan`, `/status`, `/stop`, `/health`, `/errors`, `/cooldowns`, `/clearcooldowns`, `/history`
- **Intelligence & Search:** `/top [n] [min_score]`, `/invites [n]`, `/search QUERY`, `/detail NAME`, `/graph NAME`, `/changes`
- **Takedown & Exports:** `/report NAME [standard|telegram|certin]`, `/bulkreport [n] [template]`, `/note NAME text`, `/watch NAME`, `/unwatch NAME`, `/watchlist`, `/ignore NAME`, `/unignore NAME`, `/ignored`, `/export [csv|json|html|all]`, `/backup`
- **Keywords & ID:** `/keywords`, `/addkw WORD`, `/delkw WORD`, `/myid`

### Default Scan Keywords (`keywords.txt`)
```text
breach, leak, leaked, dump, dumps, sql dump, db leak, database, combolist, combo,
logs, stealer, redline, lumma, raccoon, fullz, exfiltrated, lookup, lookup bot,
osint, dox, number info, sim info, vehicle info, aadhaar, pan card, voter id,
passport, kyc, cdr, imei
```
Bot se `/addkw WORD` ya `/delkw WORD` chalakar aap keywords live add/remove kar sakte hain.

---

## 5. Key `.env` Settings & Troubleshooting

| Variable | Default | Kaam |
|---|---|---|
| `AUTO_SCAN_HOURS` | `24` | Har X ghante me auto scan (`0` = band) |
| `MAX_SEARCH_KEYWORDS` | `20` | Har `scan` me max keywords (`deepscan` sab chalata hai) |
| `MAX_LINKS` / `RESOLVE_DELAY_MIN`–`MAX` | `15` / `6.0`–`10.0` | `ResolveUsernameRequest` FloodWait se bachne ke liye safe pacing |
| `MAX_AUTO_WAIT_SECONDS` | `45` | Chhote FloodWait par live countdown wait; bade par cooldown save |
| `CONTINUE_ON_PHASE_FLOOD` | `1` | `1` = ek phase rate-limit ho toh baki phases (`invites`/`enrich`/`recheck`) chalte rahein |
| `ALERT_MIN_SCORE` | `35` | Is score ya usse upar naye targets par bot alert bheje |

| Problem | Solution |
|---|---|
| `FLOOD_WAIT` on `follow_links` | Built-in cooldown save hota hai aur baki phases complete hote hain; `.env` me `MAX_LINKS=15` aur `RESOLVE_DELAY_MIN=6` rakhein |
| `Another BreachSentinel process ...` | Ek waqt par ek hi online process chalayein; agar koi process nahi chal raha toh `data/run.lock` delete karein |
| Linux par `externally-managed-environment` | `python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt` use karein |

---

## 6. Offline Tests

```sh
python3 -m unittest discover -s tests -v
```
