import socket
import struct
import threading
import unittest
from datetime import datetime, timezone

from policy_engine import ClockError, ClockWithFallback, FixedClock, NtpClock, SystemClock
from policy_engine.clock import ntp_reply_to_datetime

# 2026-12-18 12:00:00 UTC
WANTED = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
SECONDS_1900 = int(WANTED.timestamp()) + 2208988800


def fake_ntp_reply(stratum=2):
    reply = bytearray(48)
    reply[1] = stratum
    reply[40:44] = struct.pack("!I", SECONDS_1900)
    return bytes(reply)


class BrokenClock:
    def now(self):
        raise ClockError("down")


class NtpParsingTests(unittest.TestCase):
    def test_reads_the_time(self):
        self.assertEqual(ntp_reply_to_datetime(fake_ntp_reply()), WANTED)

    def test_short_reply_rejected(self):
        with self.assertRaises(ClockError):
            ntp_reply_to_datetime(b"\x00" * 10)

    def test_stratum_zero_rejected(self):
        with self.assertRaises(ClockError):
            ntp_reply_to_datetime(fake_ntp_reply(stratum=0))


class NtpClockTests(unittest.TestCase):
    def test_gets_time_from_a_local_fake_server(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]

        def answer_once():
            _, address = server.recvfrom(48)
            server.sendto(fake_ntp_reply(), address)

        threading.Thread(target=answer_once, daemon=True).start()
        clock = NtpClock(servers=["127.0.0.1"], port=port, timeout=2)
        self.assertEqual(clock.now(), WANTED)
        server.close()

    def test_server_that_never_answers(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))
        clock = NtpClock(servers=["127.0.0.1"], port=silent.getsockname()[1], timeout=0.3)
        with self.assertRaises(ClockError):
            clock.now()
        silent.close()


class FallbackTests(unittest.TestCase):
    def test_uses_external_when_it_works(self):
        clock = ClockWithFallback(FixedClock(WANTED), SystemClock())
        self.assertEqual(clock.now(), WANTED)
        self.assertEqual(clock.source, "external")

    def test_uses_internal_when_external_fails(self):
        internal = FixedClock(datetime(2000, 1, 1, tzinfo=timezone.utc))
        clock = ClockWithFallback(BrokenClock(), internal)
        self.assertEqual(clock.now().year, 2000)
        self.assertEqual(clock.source, "internal")

    def test_no_fallback_raises(self):
        clock = ClockWithFallback(BrokenClock(), SystemClock(), allow_fallback=False)
        with self.assertRaises(ClockError):
            clock.now()

    def test_fixed_clock_needs_a_timezone(self):
        with self.assertRaises(ValueError):
            FixedClock(datetime(2026, 12, 18, 12, 0))


class CountingServer:
    """A fake time server on localhost that counts how often it was asked."""
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.questions = 0
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                _, address = self.sock.recvfrom(48)
            except OSError:
                return
            self.questions += 1
            self.sock.sendto(fake_ntp_reply(), address)

    def close(self):
        self.sock.close()


class NtpCacheTests(unittest.TestCase):
    def setUp(self):
        self.server = CountingServer()
        self.addCleanup(self.server.close)
        self.ticks = [1000.0]     # a fake monotonic clock we control
        self.clock = NtpClock(servers=["127.0.0.1"], port=self.server.port, timeout=0.5,
                              max_age=30, retry_after=60, monotonic=lambda: self.ticks[0])

    def test_the_server_is_asked_once_and_the_time_in_between_is_counted(self):
        first = self.clock.now()
        self.ticks[0] += 10
        second = self.clock.now()
        self.assertEqual(self.server.questions, 1)
        self.assertEqual((second - first).total_seconds(), 10)

    def test_after_max_age_it_asks_again(self):
        self.clock.now()
        self.ticks[0] += 31
        self.clock.now()
        self.assertEqual(self.server.questions, 2)

    def test_changing_the_computer_clock_does_not_move_it(self):
        # we never read the computer's clock after the sync, only the monotonic counter
        self.clock.now()
        self.ticks[0] += 5
        self.assertEqual(self.clock.now(), WANTED + __import__("datetime").timedelta(seconds=5))

    def test_a_failure_is_remembered_so_the_next_calls_are_instant(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))
        self.addCleanup(silent.close)
        clock = NtpClock(servers=["127.0.0.1"], port=silent.getsockname()[1], timeout=0.3,
                         retry_after=60, monotonic=lambda: self.ticks[0])
        with self.assertRaises(ClockError):
            clock.now()
        started = __import__("time").monotonic()
        with self.assertRaises(ClockError):
            clock.now()                                  # no waiting this time
        self.assertLess(__import__("time").monotonic() - started, 0.1)
        self.ticks[0] += 61                              # after retry_after it tries again
        with self.assertRaises(ClockError):
            clock.now()


if __name__ == "__main__":
    unittest.main()
