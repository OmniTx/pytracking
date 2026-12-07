# SPDX-License-Identifier: Apache-2.0
"""Tests for configured display and MySQL session timezone handling."""

from datetime import datetime, timezone
import os
import unittest
from unittest.mock import patch

from tracker import tz
from tracker.store import MySQLStore


class TimezoneHelperTests(unittest.TestCase):
    def test_defaults_to_utc_plus_06(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PYTRACKING_TIMEZONE", None)
            self.assertEqual(tz.timezone_label(), "UTC+06:00")
            self.assertEqual(tz.mysql_offset(), "+06:00")
            self.assertEqual(tz.mysql_init_command(), "SET time_zone = '+06:00'")

    def test_parses_common_offset_formats(self):
        cases = {
            "6+": ("+06:00", "UTC+06:00"),
            "+6": ("+06:00", "UTC+06:00"),
            "UTC+6": ("+06:00", "UTC+06:00"),
            "+05:30": ("+05:30", "UTC+05:30"),
            "-05:00": ("-05:00", "UTC-05:00"),
            "UTC": ("+00:00", "UTC+00:00"),
            "not-a-tz": ("+06:00", "UTC+06:00"),
        }
        for spec, (expected_offset, expected_label) in cases.items():
            with self.subTest(spec=spec):
                self.assertEqual(tz.mysql_offset(spec), expected_offset)
                self.assertEqual(tz.timezone_label(spec), expected_label)

    def test_parses_iana_zoneinfo_when_available(self):
        from datetime import timedelta, tzinfo

        class _FakeZoneInfo(tzinfo):
            def __init__(self, key):
                self.key = key

            def utcoffset(self, _dt):
                return timedelta(hours=6)

            def dst(self, _dt):
                return timedelta(0)

            def tzname(self, _dt):
                return self.key

        with patch("zoneinfo.ZoneInfo", _FakeZoneInfo):
            self.assertEqual(tz.mysql_offset("Asia/Dhaka"), "+06:00")
            self.assertEqual(tz.timezone_label("Asia/Dhaka"), "Asia/Dhaka (UTC+06:00)")

    def test_to_unix_uses_configured_timezone_for_naive_mysql_datetime(self):
        # 2026-12-07 16:00:00 at +06:00 == 2026-12-07 10:00:00 UTC.
        naive = datetime(2026, 12, 7, 16, 0, 0)
        expected = int(datetime(2026, 12, 7, 10, 0, 0, tzinfo=timezone.utc).timestamp())
        self.assertEqual(tz.to_unix(naive, spec="+06:00"), expected)
        self.assertEqual(tz.to_unix(None), 0)

    def test_format_dt_handles_aware_naive_epoch_and_strings(self):
        aware_utc = datetime(2026, 12, 7, 10, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(tz.format_dt(aware_utc, spec="+06:00"), "2026-12-07 16:00:00")
        self.assertEqual(
            tz.format_dt(datetime(2026, 12, 7, 16, 0, 0), spec="+06:00"),
            "2026-12-07 16:00:00",
        )
        self.assertEqual(
            tz.format_dt(int(aware_utc.timestamp()), spec="+06:00"),
            "2026-12-07 16:00:00",
        )
        self.assertEqual(tz.format_dt("2026-01-01"), "2026-01-01")
        self.assertEqual(tz.format_dt(None), "")

    def test_mysql_store_load_event_converts_naive_received_at_with_tz(self):
        naive = datetime(2026, 12, 7, 16, 0, 0)
        expected = int(datetime(2026, 12, 7, 10, 0, 0, tzinfo=timezone.utc).timestamp())

        class _Cursor:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, *args, **kwargs):
                pass

            def fetchone(self):
                return (
                    1, 1, "evt-1", "page_view", naive, "{}",
                    "ua", "https://example.invalid", "granted", None, None,
                )

        class _Conn:
            def cursor(self):
                return _Cursor()

        with patch.dict(os.environ, {"PYTRACKING_TIMEZONE": "+06:00"}):
            loaded = MySQLStore(_Conn()).load_event(1)
        self.assertEqual(loaded["received_at_unix"], expected)

    def test_db_connect_passes_timezone_init_command(self):
        import passenger_wsgi
        from tracker import admin

        env = {
            "DB_HOST": "localhost",
            "DB_NAME": "db",
            "DB_USER": "u",
            "DB_PASSWORD": "p",
            "PYTRACKING_TIMEZONE": "+06:00",
        }
        with patch.dict(os.environ, env):
            with patch("tracker.admin.pymysql.connect") as mock_connect:
                admin.connect()
                self.assertEqual(
                    mock_connect.call_args.kwargs["init_command"],
                    "SET time_zone = '+06:00'",
                )
            with patch.object(passenger_wsgi.pymysql, "connect") as mock_wsgi_connect:
                passenger_wsgi._open_db()
                self.assertEqual(
                    mock_wsgi_connect.call_args.kwargs["init_command"],
                    "SET time_zone = '+06:00'",
                )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
