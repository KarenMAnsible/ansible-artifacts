import sys
import unittest

from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "azure-power")
)

from azure_launch_guard import resolve_action
from power_guard import PowerBlocked


class TestAzureLaunchGuard(unittest.TestCase):

    def setUp(self):

        self.policy = {
            "default_action": "validate",
            "production_enabled": True,
            "allowed_job_template_id": 51,
            "allowed_schedule_id": 999,
            "require_scheduled_launch": True,
            "require_global_production_enabled": True,
            "allowed_operations": ["validate", "start"]
        }

        self.global_policy = {
            "production_enabled": True
        }

        self.metadata = {
            "job_id": "3000",
            "job_template_id": "51",
            "launch_type": "scheduled",
            "schedule_id": "999"
        }

    def check(self):

        return resolve_action(
            self.policy,
            self.global_policy,
            self.metadata
        )

    def test_authorized_schedule(self):
        self.assertEqual(self.check(), "start")

    def test_manual_read_only(self):
        self.metadata["launch_type"] = "manual"
        self.metadata["schedule_id"] = "UNDEFINED"
        self.assertEqual(self.check(), "validate")

    def test_manual_production_disabled(self):
        self.metadata["launch_type"] = "manual"
        self.metadata["schedule_id"] = "UNDEFINED"
        self.policy["production_enabled"] = False
        self.global_policy["production_enabled"] = False
        self.assertEqual(self.check(), "validate")

    def test_manual_with_schedule_id(self):
        self.metadata["launch_type"] = "manual"
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_wrong_template(self):
        self.metadata["job_template_id"] = "53"
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_wrong_schedule(self):
        self.metadata["schedule_id"] = "998"
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_missing_schedule(self):
        self.metadata["schedule_id"] = "UNDEFINED"
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_schedule_not_configured(self):
        self.policy["allowed_schedule_id"] = None
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_azure_production_disabled(self):
        self.policy["production_enabled"] = False
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_global_production_disabled(self):
        self.global_policy["production_enabled"] = False
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_relaunch_blocked(self):
        self.metadata["launch_type"] = "relaunch"
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_workflow_blocked(self):
        self.metadata["launch_type"] = "workflow"
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_missing_job_id(self):
        self.metadata["job_id"] = "UNDEFINED"
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_start_not_allowed(self):
        self.policy["allowed_operations"] = ["validate"]
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_unsafe_default_action(self):
        self.policy["default_action"] = "start"
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_schedule_control_disabled(self):
        self.policy["require_scheduled_launch"] = False
        with self.assertRaises(PowerBlocked):
            self.check()

    def test_global_control_disabled(self):
        self.policy["require_global_production_enabled"] = False
        with self.assertRaises(PowerBlocked):
            self.check()


if __name__ == "__main__":
    unittest.main()
