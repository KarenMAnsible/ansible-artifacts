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


class TestAzureGuard(unittest.TestCase):

    def setUp(self):

        self.policy = {
            "production_enabled": True,
            "timezone": "America/Mexico_City",
            "startup_grace_minutes": 5
        }

        self.target = {
            "enabled": True,
            "subscription_id": "subscription-test",
            "authorization_ref": "TEST-AZURE-001",
            "automatic_start": True,
            "automatic_stop": False,
            "startup_time": "08:25",
            "schedule_days": [1, 2, 3, 4, 5]
        }

        self.now = datetime(
            2026, 12, 24, 8, 25,
            tzinfo=ZoneInfo("America/Mexico_City")
        )

    def check(
        self,
        action="start",
        account="subscription-test"
    ):

        validate_operation(
            self.policy,
            self.target,
            "azure",
            action,
            account,
            self.now
        )

    def test_authorized_start(self):
        self.check()

    def test_stop_prohibited(self):
        with self.assertRaises(PowerBlocked):
            self.check(action="stop")

    def test_wrong_subscription(self):
        with self.assertRaises(PowerBlocked):
            self.check(account="incorrecta")

    def test_start_disabled(self):
        self.target["automatic_start"] = False
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_production_disabled(self):
        self.policy["production_enabled"] = False
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_wrong_time(self):
        self.target["startup_time"] = "09:00"
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_read_only(self):
        self.policy["production_enabled"] = False
        self.target["enabled"] = False
        self.check(action="validate")


if __name__ == "__main__":
    unittest.main(verbosity=2)
