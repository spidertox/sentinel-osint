# BreachSentinel

**BreachSentinel** Telegram par **public** breach/lookup bots, data-leak channels aur unke **private-group invite links** ko dhoondhta, network graph map karta, risk score nikaalta aur takedown evidence packets banata hai — **strictly metadata-only**.

**Nahi karta:** kisi group/channel ko join nahi karta · koi file download nahi karta · post ka raw text ya leaked data store nahi karta · normal users ko track nahi karta.

## Superpower Features

| Feature | Detail |
|---|---|
| **Live Bot Processing Bar** | `/scan`, `/deepscan`, `/recheck`, `/watchscan` chalne par bot me **live auto-updating progress bar** (`[████████░░░░] 62%`), phase, current target, ETA, live counters + inline `[Stop]` / `[Refresh]` buttons |
| **Exact Stop Reason (Kaaran)** | FloodWait, Session expired/revoked, Account ban, Network drop, DB error, ya `/stop` — kisi bhi kaaran se rukne par **exact reason + code + next step** aur `/history` me permanent log |
| **Checkpoint Resume** | Keywords aur channel scan positions DB me save hoti hain — rukne par agla run aage se resume hota hai |
| **Multi-Source Discovery** | Keyword Search + Similar/Recommended Channels (`GetChannelRecommendations`) + Global Post Search (`/deepscan`) + Forwarded-From upstream tracking + Linked Discussion Groups |
| **Explainable 0-100 Risk Score** | `CRITICAL / HIGH / MEDIUM / LOW / INFO` tiers + component breakdown (PII keywords, file sizes, recency, reach, attribution) |
| **Watchlist & False-Positive Filter** | `/watch` se priority monitoring; `/ignore` se legitimate tech/news channels filter |
| **Takedown & Exports** | `standard`, `telegram` (`abuse@telegram.org`), `certin` (CERT-In / I4C) templates, `/bulkreport`, formula-safe CSV, JSON, aur offline dark-mode HTML report |
| **Terminal Logo** | CLI chalane par `BreachSentinel` ASCII banner |

## Setup (Termux / Linux, Python 3.8+)

```sh
pkg install python git      # sirf Termux par
git clone https://github.com/spidertox/sentinel-osint.git
cd sentinel-osint
sh run.sh check             # pehli baar .env bana deta hai
```

1. `.env` me `TG_API_ID` aur `TG_API_HASH` bharo (**my.telegram.org -> API development tools**). Dedicated Telegram account hi use karo.
2. `sh run.sh login` — ek baar phone number, OTP (aur 2FA password).
3. `@BotFather` se bot token lo aur `.env` me `BOT_TOKEN=` bharo.
4. `sh run.sh bot` chalao, bot ko `/myid` bhejo, mila number `.env` me `OWNER_ID=` me daalo, phir restart karo.

Termux background me chalane ke liye:
```sh
pkg install tmux
termux-wake-lock
tmux new -s sentinel
sh run.sh bot
```

## Bot Commands (Owner-Only)

- **Live Operations:** `/scan`, `/deepscan`, `/recheck`, `/watchscan`, `/status`, `/stop`, `/health`, `/errors`, `/cooldowns`, `/clearcooldowns`, `/history`
- **Intelligence:** `/top [n] [min_score]`, `/invites [n]`, `/search QUERY`, `/detail NAME`, `/graph NAME`, `/changes`
- **Takedown & Workflow:** `/report NAME [standard|telegram|certin]`, `/bulkreport [n] [template]`, `/note NAME text`, `/watch NAME`, `/unwatch NAME`, `/watchlist`, `/ignore NAME`, `/unignore NAME`, `/ignored`, `/export [csv|json|html|all]`, `/backup`
- **Config & Menu:** `/menu`, `/hide`, `/stats`, `/keywords`, `/addkw WORD`, `/delkw WORD`, `/myid`, `/help`
- **Tappable Bot Keyboard:** `/start`, `/help`, ya `/menu` par bottom menu keyboard aata hai (`🔍 Scan`, `⚡ DeepScan`, `👁 WatchScan`, `📊 Status`, `🛑 Stop`, `🔄 Recheck`, `🏆 Top`, `🔗 Invites`, `🩺 Health`, `⚠️ Errors`, `📈 Stats`, `❓ Help`).

## Offline Tests

```sh
python3 -m unittest discover -s tests -v
```
