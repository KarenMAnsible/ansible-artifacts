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


class TestPowerGuard(unittest.TestCase):

    def setUp(self):

        self.policy = {
            "production_enabled": True,
            "timezone": "America/Mexico_City"
        }

        self.target = {
            "enabled": True,
            "account_id": "123456789012",
            "authorization_ref": "TEST-001",
            "automatic_stop": True,
            "shutdown_time": "23:00",
            "schedule_days": [1, 2, 3, 4, 5],
            "force_stop": False
        }

        self.now = datetime(
            2026, 12, 24, 23, 0,
            tzinfo=ZoneInfo("America/Mexico_City")
        )

    def check(self, action="stop", account="123456789012"):

        validate_operation(
            self.policy,
            self.target,
            "aws",
            action,
            account,
            self.now
        )

    def test_authorized(self):
        self.check()

    def test_production_disabled(self):
        self.policy["production_enabled"] = False
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_target_disabled(self):
        self.target["enabled"] = False
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_wrong_account(self):
        with self.assertRaises(PowerBlocked):
            self.check(account="999999999999")

    def test_no_authorization(self):
        self.target.pop("authorization_ref")
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_wrong_time(self):
        self.target["shutdown_time"] = "22:00"
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_wrong_day(self):
        self.target["schedule_days"] = [1]
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_force_stop(self):
        self.target["force_stop"] = True
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_aws_start_prohibited(self):
        with self.assertRaises(PowerBlocked):
            self.check(action="start")

    def test_terminate_prohibited(self):
        with self.assertRaises(PowerBlocked):
            self.check(action="terminate")

    def test_read_only(self):
        self.policy["production_enabled"] = False
        self.target["enabled"] = False
        self.check(action="validate")


if __name__ == "__main__":
    unittest.main(verbosity=2)

