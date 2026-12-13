"""Failure & stop-reason diagnostics: translates Telegram/network/DB/user interruptions into exact causes + fixes."""
import asyncio
import sqlite3
from dataclasses import dataclass

from telethon import errors

from .util import fmt_duration


class JobCancelledError(Exception):
    """Raised when the owner cancels an active job via /stop or signal."""


def _err_types(*names):
    return tuple(getattr(errors, n) for n in names if hasattr(errors, n))


FLOOD_ERRORS = _err_types("FloodWaitError", "SlowModeWaitError", "FloodTestPhoneWaitError")
AUTH_ERRORS = _err_types(
    "AuthKeyUnregisteredError",
    "SessionRevokedError",
    "SessionExpiredError",
    "AuthKeyDuplicatedError",
    "AuthKeyInvalidError",
    "UnauthorizedError",
    "SessionPasswordNeededError",
)
BANNED_ERRORS = _err_types(
    "UserDeactivatedBanError",
    "UserDeactivatedError",
    "PhoneNumberBannedError",
    "AuthKeyPermEmptyError",
)
NETWORK_ERRORS = (ConnectionError, TimeoutError, OSError, asyncio.TimeoutError) + _err_types(
    "TimedOutError", "ServerError", "RpcMcgetFailError", "RpcCallFailError"
)
PRIVATE_TARGET_ERRORS = _err_types(
    "ChannelPrivateError",
    "ChannelInvalidError",
    "ChatAdminRequiredError",
    "ChatRestrictedError",
    "MsgIdInvalidError",
)


@dataclass
class StopInfo:
    status: str
    code: str
    title: str
    reason: str
    remedy: str
    technical: str = ""
    retryable: bool = True

    def format_block(self):
        lines = [
            f"Stop Code: {self.code}",
            f"Cause: {self.title}",
            f"Details: {self.reason}",
            f"Next Step: {self.remedy}",
        ]
        if self.technical:
            lines.append(f"Technical: {self.technical}")
        return "\n".join(lines)


def partial_flood_stop(pauses, skipped):
    """Build StopInfo when one or more phases hit FloodWait while remaining phases finished."""
    details = []
    max_wait = 0
    for phase, item, secs in pauses:
        max_wait = max(max_wait, secs)
        details.append(f"{phase} on {item} ({fmt_duration(secs)})")
    for phase, bucket, rem in skipped:
        max_wait = max(max_wait, rem)
        details.append(f"{phase} skipped ({bucket} cooldown {fmt_duration(rem)} left)")
    return StopInfo(
        status="partial_flood",
        code="PARTIAL_FLOOD_WAIT",
        title=f"Completed with Rate-Limit Pause ({fmt_duration(max_wait)})",
        reason="Telegram rate-limited " + "; ".join(details) + ". Other scan phases finished safely.",
        remedy=f"Cooldown saved in DB. Re-run /scan after {fmt_duration(max_wait)} to resume paused items.",
        retryable=True,
    )


def completed_stop(warnings_count=0):
    if warnings_count:
        return StopInfo(
            status="completed",
            code="COMPLETED_WITH_WARNINGS",
            title=f"Completed with {warnings_count} notice(s)",
            reason="All scheduled phases finished; minor item-level skips or brief rate-limit waits occurred.",
            remedy="Check warnings below or /history for details.",
            retryable=True,
        )
    return StopInfo(
        status="completed",
        code="OK",
        title="Completed cleanly",
        reason="All scheduled phases finished without interruption.",
        remedy="Run /top or /report NAME to review findings.",
        retryable=True,
    )


def classify_error(exc, phase="", target=""):
    """Turn any exception into an actionable, human-readable StopInfo."""
    where = f"during [{phase}]" if phase else "during job"
    if target:
        where += f" on [{target}]"
    tech = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__

    if isinstance(exc, (JobCancelledError, asyncio.CancelledError)):
        return StopInfo(
            status="stopped_user",
            code="USER_CANCELLED",
            title="Stopped by owner (/stop)",
            reason=str(exc) or f"Owner requested stop {where}.",
            remedy="Checkpoint was saved. Run /scan or /recheck anytime to resume.",
            technical=tech,
            retryable=True,
        )

    if isinstance(exc, KeyboardInterrupt):
        return StopInfo(
            status="interrupted",
            code="SIGINT",
            title="Interrupted from terminal (Ctrl+C)",
            reason=f"Process received keyboard interrupt {where}.",
            remedy="Database progress up to the last item was committed; run again to continue.",
            technical="KeyboardInterrupt",
            retryable=True,
        )

    if FLOOD_ERRORS and isinstance(exc, FLOOD_ERRORS):
        secs = getattr(exc, "seconds", 0)
        wait_txt = fmt_duration(secs)
        return StopInfo(
            status="paused_flood",
            code="FLOOD_WAIT",
            title=f"Telegram Rate Limit (Wait {wait_txt})",
            reason=f"Telegram asked the search account to slow down for {wait_txt} {where}.",
            remedy=f"Wait {wait_txt}, then run /scan again (resumes from saved checkpoint). Lower MAX_* in .env if this repeats.",
            technical=tech,
            retryable=True,
        )

    if AUTH_ERRORS and isinstance(exc, AUTH_ERRORS):
        return StopInfo(
            status="failed_auth",
            code="SESSION_INVALID",
            title="Telegram Session Expired or Revoked",
            reason=f"The search account session is no longer authorized {where}.",
            remedy="Re-authenticate the search account by running: python3 main.py login",
            technical=tech,
            retryable=False,
        )

    if BANNED_ERRORS and isinstance(exc, BANNED_ERRORS):
        return StopInfo(
            status="failed_banned",
            code="ACCOUNT_RESTRICTED",
            title="Search Account Deactivated / Banned",
            reason=f"Telegram restricted or deactivated the search account {where}.",
            remedy="Do not reuse this account. Create/use a new dedicated search account, delete data/user.session, and run login.",
            technical=tech,
            retryable=False,
        )

    if isinstance(exc, sqlite3.Error):
        return StopInfo(
            status="failed_db",
            code="DATABASE_ERROR",
            title="SQLite Database Error",
            reason=f"Database read/write failed {where}: {exc}",
            remedy="Ensure no other process locks the DB, verify free disk space, and check DATA_DIR permissions.",
            technical=tech,
            retryable=False,
        )

    if isinstance(exc, NETWORK_ERRORS):
        return StopInfo(
            status="failed_network",
            code="NETWORK_ERROR",
            title="Network Connection Lost / Timed Out",
            reason=f"Internet or Telegram DC connection dropped {where}.",
            remedy="Check internet connectivity / Termux wake-lock and re-run /scan (checkpoint saved).",
            technical=tech,
            retryable=True,
        )

    if isinstance(exc, errors.RPCError):
        return StopInfo(
            status="failed_error",
            code=f"TG_RPC_{type(exc).__name__.upper()}",
            title=f"Telegram API Error ({type(exc).__name__})",
            reason=f"Telegram returned an unexpected RPC error {where}: {exc}",
            remedy="Check data/sentinel.log or /history. If persistent, verify TG_API_ID / account status.",
            technical=tech,
            retryable=True,
        )

    return StopInfo(
        status="failed_error",
        code="UNEXPECTED_ERROR",
        title=f"Unexpected Error ({type(exc).__name__})",
        reason=f"Job halted {where} due to an unhandled exception: {exc}",
        remedy="Inspect data/sentinel.log for the full traceback and report if reproducible.",
        technical=tech,
        retryable=False,
    )
