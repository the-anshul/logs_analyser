# log_collector.py
import time
import os
import sys

# Windows-only imports
try:
    if sys.platform == "win32":
        import win32evtlog
        import Evtx.Evtx as evtx
        EVTX_AVAILABLE = True
    else:
        win32evtlog = None
        evtx = None
        EVTX_AVAILABLE = False
except ImportError:
    win32evtlog = None
    evtx = None
    EVTX_AVAILABLE = False


def get_encoding(file_path):
    """Detect encoding by checking BOM."""
    try:
        with open(file_path, 'rb') as f:
            raw = f.read(4)
            if raw.startswith(b'\xff\xfe') or raw.startswith(b'\xfe\xff'):
                return 'utf-16'
            if raw.startswith(b'\xef\xbb\xbf'):
                return 'utf-8-sig'
    except Exception:
        pass
    return 'utf-8'


def follow_log(file_path, from_start=False):
    """
    Reads a text-based log file.
    If from_start=True, reads existing content first then tails.
    If from_start=False (default), only yields new lines (tail -f style).
    """
    enc = get_encoding(file_path)
    with open(file_path, 'r', encoding=enc, errors="ignore") as f:
        if not from_start:
            f.seek(0, 2)  # Jump to end for real-time mode
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.05)
                continue
            yield line.strip()


def read_log_file(file_path, max_lines=None):
    """
    Reads an entire text log file from the beginning.
    Yields stripped lines up to an optional max_lines cap.
    """
    enc = get_encoding(file_path)
    count = 0
    try:
        with open(file_path, 'r', encoding=enc, errors="ignore") as f:
            for line in f:
                stripped = line.strip()
                if stripped:
                    yield stripped
                    count += 1
                    if max_lines and count >= max_lines:
                        break
    except Exception as e:
        print(f"[ERROR] Failed to read {file_path}: {e}")


def read_evtx(file_path):
    """
    Reads a Windows .evtx file and yields XML event entries.
    Requires python-evtx to be installed.
    """
    if not EVTX_AVAILABLE or evtx is None:
        raise ImportError("python-evtx is not available on this platform or not installed.")
    with evtx.Evtx(file_path) as log:
        for record in log.records():
            try:
                yield record.xml()
            except Exception:
                continue


def monitor_event_log(channel="Security"):
    """
    Monitors a live Windows Event Log channel in real-time.
    """
    if sys.platform != "win32" or win32evtlog is None:
        print("[ERROR] Live Event Log monitoring is only available on Windows.")
        return

    server = 'localhost'
    hand = win32evtlog.OpenEventLog(server, channel)
    flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    print(f"[INFO] Monitoring Windows Event Log channel: {channel} (real-time)")

    while True:
        try:
            events = win32evtlog.ReadEventLog(hand, flags, 0)
            if events:
                for event in events:
                    try:
                        parts = event.StringInserts or []
                        line = " ".join(str(p) for p in parts if p)
                        if line:
                            yield line
                    except Exception:
                        continue
        except Exception as e:
            print(f"[WARN] Event log read error: {e}")
        time.sleep(1)


def list_event_channels():
    """Returns a list of available Windows Event Log channels."""
    if sys.platform != "win32" or win32evtlog is None:
        return []
    try:
        channels = win32evtlog.EvtOpenChannelEnum(None, 0)
        result = []
        while True:
            name = win32evtlog.EvtNextChannelPath(channels, 1)
            if not name:
                break
            result.append(name[0])
        return result if result else ["Security", "Application", "System"]
    except Exception:
        return ["Security", "Application", "System"]