"""Завдання 2 (варіант 4). Виявлення підбору паролів SSH в auth.log."""

import json
import logging
import re
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

logger = logging.getLogger(__name__)
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# Подія sshd: Failed/Accepted password for [invalid user] NAME from IP
EVENT_PATTERN = re.compile(
    r"sshd\[\d+\]: (?P<status>Failed|Accepted) password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
# Час: ISO 8601 (Ubuntu 24.04) або класичний syslog "Sep 27 00:00:01"
ISO_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2}T\S+)")
SYSLOG_TIME = re.compile(r"^([A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2})")


@dataclass
class AuthEvent:
    """Одна подія входу через SSH."""

    timestamp: datetime
    status: str
    user: str
    ip: str


@dataclass
class BruteforceAlert:
    """IP, з якого зафіксовано підбір пароля."""

    ip: str
    total_failures: int
    max_in_window: int
    target_users: list[str]
    first_seen: str
    last_seen: str
    # Успішні входи з цієї IP після першої невдалої спроби
    compromised_users: list[str]


def parse_time(line: str, year: int) -> datetime | None:
    """Час події в UTC; None, якщо формат не розпізнано."""
    match = ISO_TIME.match(line)
    if match:
        try:
            moment = datetime.fromisoformat(match.group(1))
        except ValueError:
            return None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc)
    match = SYSLOG_TIME.match(line)
    if match:
        # У syslog немає ні року, ні поясу: рік передаємо, пояс — UTC
        text = " ".join(match.group(1).split())
        return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S").replace(
            tzinfo=timezone.utc
        )
    return None


def read_events(path: Path, year: int):
    """Генератор подій SSH; рядки без подій пропускаються."""
    with path.open(encoding="utf-8", errors="replace") as file:
        for number, line in enumerate(file, start=1):
            match = EVENT_PATTERN.search(line)
            if not match:
                continue
            timestamp = parse_time(line, year)
            if timestamp is None:
                logger.warning("Рядок %d: не вдалося розібрати час", number)
                continue
            yield AuthEvent(timestamp, match["status"], match["user"], match["ip"])


def max_failures_in_window(times: list[datetime], window: timedelta) -> int:
    """Найбільша кількість спроб у будь-якому вікні тривалістю window."""
    queue: deque[datetime] = deque()
    best = 0
    for moment in sorted(times):
        queue.append(moment)
        # Ковзне вікно: прибираємо спроби, старші за window
        while moment - queue[0] > window:
            queue.popleft()
        best = max(best, len(queue))
    return best


def analyze(
    events: list[AuthEvent], threshold: int, window_min: int
) -> list[BruteforceAlert]:
    failures: defaultdict[str, list[AuthEvent]] = defaultdict(list)
    accepted: defaultdict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        group = failures if event.status == "Failed" else accepted
        group[event.ip].append(event)

    window = timedelta(minutes=window_min)
    alerts = []
    for ip, ip_events in failures.items():
        times = [event.timestamp for event in ip_events]
        peak = max_failures_in_window(times, window)
        if peak > threshold:
            # Вхід після серії невдач: пароль, імовірно, підібрали
            compromised = {e.user for e in accepted[ip] if e.timestamp > min(times)}
            alerts.append(
                BruteforceAlert(
                    ip=ip,
                    total_failures=len(ip_events),
                    max_in_window=peak,
                    target_users=sorted({e.user for e in ip_events}),
                    first_seen=min(times).strftime(TIME_FORMAT),
                    last_seen=max(times).strftime(TIME_FORMAT),
                    compromised_users=sorted(compromised),
                )
            )
    alerts.sort(key=lambda alert: alert.total_failures, reverse=True)
    return alerts


def save_json(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")


def run_analysis(
    auth_log: Path,
    threshold: int,
    window_min: int,
    output_json: Path | None,
) -> int:
    """Аналіз журналу; повертає код завершення (0 — успіх)."""
    if not auth_log.is_file():
        logger.error("Файл не знайдено: %s", auth_log)
        return 1

    logger.info("Analyzing authentication events in %s...", auth_log)
    try:
        # Для syslog без року беремо рік зміни файлу
        mtime = auth_log.stat().st_mtime
        year = datetime.fromtimestamp(mtime, tz=timezone.utc).year
        events = list(read_events(auth_log, year))
    except OSError as error:
        logger.error("Не вдалося прочитати %s: %s", auth_log, error)
        return 1
    if not events:
        logger.error("У файлі немає подій Failed/Accepted password")
        return 1

    start = min(e.timestamp for e in events).strftime(TIME_FORMAT)
    end = max(e.timestamp for e in events).strftime(TIME_FORMAT)
    failed = sum(e.status == "Failed" for e in events)
    logger.info(
        "Processed %d SSH events: %d failed, %d accepted (%s - %s)",
        len(events),
        failed,
        len(events) - failed,
        start,
        end,
    )

    alerts = analyze(events, threshold, window_min)
    print("\n=== SSH Bruteforce Detection Results ===")
    print(f"Failed Attempts Threshold: >{threshold} attempts in {window_min} minutes")
    for alert in alerts:
        logger.error(
            "Bruteforce Detected! IP: %-15s | Total Failures: %d "
            "| Peak: %d in %d min | Target Users: %s",
            alert.ip,
            alert.total_failures,
            alert.max_in_window,
            window_min,
            ", ".join(alert.target_users),
        )
        if alert.compromised_users:
            logger.critical(
                "Successful login after bruteforce! IP: %s | User: %s",
                alert.ip,
                ", ".join(alert.compromised_users),
            )
    if not alerts:
        print("Атак підбору пароля не виявлено.")

    print("\n=== Recommended Blocklist (IPs) ===")
    for alert in alerts:
        print(alert.ip)

    if output_json is not None:
        report = {
            "source": str(auth_log),
            "time_range_utc": [start, end],
            "threshold": threshold,
            "window_min": window_min,
            "total_events": len(events),
            "failed_attempts": failed,
            "blocklist": [alert.ip for alert in alerts],
            "alerts": [asdict(alert) for alert in alerts],
        }
        try:
            save_json(output_json, report)
        except OSError as error:
            logger.error("Не вдалося зберегти звіт: %s", error)
            return 1
        logger.info("Exported blocklist to %s", output_json)
    return 0
