"""Configuration loader from environment variables and .env file (zero extra dependencies)."""
import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEYWORDS_FILE = ROOT / "keywords.txt"
DEFAULT_KEYWORDS = [
    "breach",
    "leak",
    "leaked",
    "dump",
    "combo",
    "logs",
    "lookup",
    "database",
    "osint",
]


def load_env(path=None):
    """Read KEY=VALUE lines into os.environ; real environment variables win."""
    path = Path(path) if path else ROOT / ".env"
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def _num(name, default, cast=int):
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return cast(raw)
    except ValueError:
        raise SystemExit(f"{name} must be a number, got {raw!r}")


def _bool(name, default=False):
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise SystemExit(f"{name} must be a boolean (0/1/true/false), got {raw!r}")


@dataclass
class Settings:
    api_id: int
    api_hash: str
    bot_token: str
    owner_id: int
    data_dir: Path
    auto_scan_hours: float = 0.0
    rescan_hours: float = 24.0
    max_channels: int = 25
    msgs_per_channel: int = 150
    max_search_keywords: int = 20
    max_links: int = 15
    max_invites: int = 30
    max_enrich: int = 25
    max_recheck: int = 25
    alert_min_score: int = 35
    enable_global_search: bool = False
    enable_recommendations: bool = True
    max_global_queries: int = 8
    max_recommendations: int = 15
    max_auto_wait_seconds: int = 45
    resolve_delay_min: float = 6.0
    resolve_delay_max: float = 10.0
    continue_on_phase_flood: bool = True
    bot_progress_interval: float = 3.0
    cli_banner: bool = True

    @property
    def db_path(self):
        return self.data_dir / "sentinel.db"

    @property
    def user_session(self):
        return str(self.data_dir / "user")

    @property
    def bot_session(self):
        return str(self.data_dir / "bot")

    @property
    def lock_path(self):
        return self.data_dir / "run.lock"

    @property
    def export_dir(self):
        return self.data_dir / "exports"


def load(require_api=True, env_path=None):
    load_env(env_path)
    api_id = os.environ.get("TG_API_ID", "").strip()
    api_hash = os.environ.get("TG_API_HASH", "").strip()
    if require_api and not (api_id.isdigit() and api_hash):
        raise SystemExit(
            "TG_API_ID / TG_API_HASH missing. Copy .env.example to .env and fill them in "
            "(free from my.telegram.org -> API development tools)."
        )
    data_dir = Path(os.environ.get("DATA_DIR") or ROOT / "data")
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        data_dir.chmod(0o700)  # stores Telegram login session & database
    except OSError:
        pass
    return Settings(
        api_id=int(api_id) if api_id.isdigit() else 0,
        api_hash=api_hash,
        bot_token=os.environ.get("BOT_TOKEN", "").strip(),
        owner_id=_num("OWNER_ID", 0),
        data_dir=data_dir,
        auto_scan_hours=_num("AUTO_SCAN_HOURS", 0.0, float),
        rescan_hours=_num("RESCAN_HOURS", 24.0, float),
        max_channels=_num("MAX_CHANNELS", 25),
        msgs_per_channel=_num("MSGS_PER_CHANNEL", 150),
        max_search_keywords=_num("MAX_SEARCH_KEYWORDS", 20),
        max_links=_num("MAX_LINKS", 15),
        max_invites=_num("MAX_INVITES", 30),
        max_enrich=_num("MAX_ENRICH", 25),
        max_recheck=_num("MAX_RECHECK", 25),
        alert_min_score=_num("ALERT_MIN_SCORE", 35),
        enable_global_search=_bool("ENABLE_GLOBAL_SEARCH", False),
        enable_recommendations=_bool("ENABLE_RECOMMENDATIONS", True),
        max_global_queries=_num("MAX_GLOBAL_QUERIES", 8),
        max_recommendations=_num("MAX_RECOMMENDATIONS", 15),
        max_auto_wait_seconds=_num("MAX_AUTO_WAIT_SECONDS", 45),
        resolve_delay_min=_num("RESOLVE_DELAY_MIN", 6.0, float),
        resolve_delay_max=_num("RESOLVE_DELAY_MAX", 10.0, float),
        continue_on_phase_flood=_bool("CONTINUE_ON_PHASE_FLOOD", True),
        bot_progress_interval=_num("BOT_PROGRESS_INTERVAL", 3.0, float),
        cli_banner=_bool("CLI_BANNER", True),
    )


def load_keywords():
    words = []
    if KEYWORDS_FILE.is_file():
        for line in KEYWORDS_FILE.read_text(encoding="utf-8").splitlines():
            w = line.strip().lower()
            if w and not w.startswith("#") and w not in words:
                words.append(w)
    return words or list(DEFAULT_KEYWORDS)


def save_keywords(words):
    KEYWORDS_FILE.write_text(
        "# one keyword per line (lines starting with # are ignored)\n" + "\n".join(words) + "\n",
        encoding="utf-8",
    )
