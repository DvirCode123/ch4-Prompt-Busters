"""Time sources. The engine never reads a clock by itself, it only uses ctx.now.

SystemClock         the computer's own clock (anyone who controls the computer can change it)
NtpClock            asks an internet time server
ClockWithFallback   external first, internal if the external one does not answer
FixedClock          for tests and demos
"""
import socket
import struct
import time
from datetime import datetime, timedelta, timezone

NTP_SERVERS = ["time.google.com", "time.cloudflare.com", "pool.ntp.org"]
SECONDS_FROM_1900_TO_1970 = 2208988800   # NTP counts from 1900, Python from 1970


class ClockError(Exception):
    pass


class SystemClock:
    def now(self):
        return datetime.now(timezone.utc)


class FixedClock:
    def __init__(self, fixed):
        self.set(fixed)

    def set(self, fixed):
        if fixed.tzinfo is None:
            raise ValueError("FixedClock needs a datetime with a timezone")
        self.fixed = fixed

    def now(self):
        return self.fixed


def ntp_reply_to_datetime(reply):
    """Reads the time out of the 48 bytes an NTP server sends back."""
    if len(reply) < 48 or reply[1] == 0:    # too short, or stratum 0 (server refuses to answer)
        raise ClockError("bad NTP reply")
    seconds_since_1900 = struct.unpack("!I", reply[40:44])[0]   # "transmit time" field
    return datetime.fromtimestamp(seconds_since_1900 - SECONDS_FROM_1900_TO_1970, timezone.utc)


class NtpClock:
    """Asks a time server, but not on every call: the answer is remembered for max_age seconds and
    the time in between is counted with the monotonic clock (changing the computer's clock does not
    move it). After a failure we do not try again for retry_after seconds, so a missing network does
    not slow every request down.
    Note: plain NTP is not authenticated, so someone who controls the network path could fake it."""

    def __init__(self, servers=NTP_SERVERS, port=123, timeout=2, max_age=30, retry_after=60,
                 monotonic=time.monotonic):
        self.servers = servers
        self.port = port
        self.timeout = timeout
        self.max_age = max_age
        self.retry_after = retry_after
        self.monotonic = monotonic
        self.base_time = None       # the server's time at the last sync
        self.base_tick = None       # the monotonic clock at the last sync
        self.failed_tick = None     # the monotonic clock at the last failure

    def now(self):
        tick = self.monotonic()
        if self.base_time is not None and tick - self.base_tick < self.max_age:
            return self.base_time + timedelta(seconds=tick - self.base_tick)
        if self.failed_tick is not None and tick - self.failed_tick < self.retry_after:
            raise ClockError("the time servers failed a moment ago")
        try:
            fresh = self._ask_all()
        except ClockError:
            self.failed_tick = self.monotonic()
            raise
        self.base_time, self.base_tick, self.failed_tick = fresh, self.monotonic(), None
        return fresh

    def _ask_all(self):
        for server in self.servers:
            try:
                return self._ask(server)
            except (OSError, ClockError):
                continue
        raise ClockError("no time server answered")

    def _ask(self, server):
        request = b"\x1b" + 47 * b"\x00"    # NTP version 3, client mode
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(request, (server, self.port))
            reply, _ = sock.recvfrom(48)
        return ntp_reply_to_datetime(reply)


class ClockWithFallback:
    """External clock first. If it fails we use the internal one (or raise, if allow_fallback
    is False). `source` says where the last time came from, so the audit log can record it.
    Careful: whoever can block the external clock can push us onto the internal one."""

    def __init__(self, external, internal, allow_fallback=True):
        self.external = external
        self.internal = internal
        self.allow_fallback = allow_fallback
        self.source = None

    def now(self):
        try:
            result = self.external.now()
            self.source = "external"
            return result
        except ClockError:
            if not self.allow_fallback:
                raise
            self.source = "internal"
            return self.internal.now()
