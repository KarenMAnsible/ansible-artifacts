import sys
import unittest

from pathlib import Path
from datetime import datetime
from zoneinfo import ZoneInfo

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "common")
)

from power_guard import validate_operation, PowerBlocked


class TestAzureStartWindow(unittest.TestCase):

    def setUp(self):

        self.tz = ZoneInfo("America/Mexico_City")

        self.policy = {
            "production_enabled": True,
            "startup_grace_minutes": 5
        }

        self.target = {
            "subscription_id": "test-subscription",
            "enabled": True,
            "authorization_ref": "UNIT-TEST",
            "automatic_start": True,
            "force_stop": False,
            "timezone": "America/Mexico_City",
            "startup_time": "08:25",
            "schedule_days": [1, 2, 3, 4, 5]
        }

    def check(self, hour, minute, second=0, day=28):

        now = datetime(
            2026, 12, day,
            hour, minute, second,
            tzinfo=self.tz
        )

        validate_operation(
            self.policy,
            self.target,
            "azure",
            "start",
            "test-subscription",
            now=now
        )

    def test_exact_start(self):
        self.check(8, 25)

    def test_inside_window(self):
        self.check(8, 27)

    def test_last_allowed_second(self):
        self.check(8, 29, 59)

    def test_before_window(self):
        with self.assertRaises(PowerBlocked):
            self.check(8, 24, 59)

    def test_after_window(self):
        with self.assertRaises(PowerBlocked):
            self.check(8, 30)

    def test_saturday(self):
        with self.assertRaises(PowerBlocked):
            self.check(8, 25, day=26)

    def test_sunday(self):
        with self.assertRaises(PowerBlocked):
            self.check(8, 25, day=27)

    def test_weekday_holiday(self):
        self.check(8, 25, day=25)

    def test_production_disabled(self):
        self.policy["production_enabled"] = False
        with self.assertRaises(PowerBlocked):
            self.check(8, 25)

    def test_missing_authorization(self):
        self.target["authorization_ref"] = ""
        with self.assertRaises(PowerBlocked):
            self.check(8, 25)

    def test_excessive_grace(self):
        self.policy["startup_grace_minutes"] = 10
        with self.assertRaises(PowerBlocked):
            self.check(8, 25)

    def test_wrong_startup_time(self):
        self.target["startup_time"] = "08:30"
        with self.assertRaises(PowerBlocked):
            self.check(8, 30)

    def test_wrong_timezone(self):
        self.target["timezone"] = "UTC"
        with self.assertRaises(PowerBlocked):
            self.check(8, 25)


if __name__ == "__main__":
    unittest.main()
