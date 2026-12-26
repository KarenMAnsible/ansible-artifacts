import sys
import unittest

from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "azure-power")
)

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "common")
)

from power_guard import PowerBlocked
import azure_launch_guard

with patch.dict(sys.modules, {"azure_engine": MagicMock()}):
    import azure_batch

sys.modules["azure_batch"] = azure_batch


class TestAzureAAPIntegration(unittest.TestCase):

    def setUp(self):

        self.policy = {
            "default_action": "validate",
            "production_enabled": False,
            "allowed_job_template_id": 51,
            "allowed_schedule_id": None,
            "require_scheduled_launch": True,
            "require_global_production_enabled": True,
            "allowed_operations": ["validate", "start"]
        }

        self.global_policy = {
            "production_enabled": False
        }

        self.metadata = {
            "job_id": "3000",
            "job_template_id": "51",
            "launch_type": "manual",
            "schedule_id": "UNDEFINED"
        }

        self.targets = []

    def check(self):

        return azure_batch.execute_from_aap(
            self.policy,
            self.global_policy,
            self.targets,
            self.metadata
        )

    @patch.object(azure_batch, "execute_batch")
    def test_manual_validation(self, batch):

        batch.return_value = []

        self.assertEqual(self.check(), [])

        batch.assert_called_once_with(
            self.policy,
            self.targets,
            "validate"
        )

    @patch.object(azure_batch, "execute_batch")
    def test_wrong_template_blocked(self, batch):

        self.metadata["job_template_id"] = "53"

        with self.assertRaises(PowerBlocked):
            self.check()

        batch.assert_not_called()

    @patch.object(azure_batch, "execute_batch")
    def test_schedule_production_disabled(self, batch):

        self.metadata["launch_type"] = "scheduled"
        self.metadata["schedule_id"] = "999"

        with self.assertRaises(PowerBlocked):
            self.check()

        batch.assert_not_called()

    @patch.object(azure_batch, "execute_batch")
    def test_start_not_integrated(self, batch):

        self.policy["production_enabled"] = True
        self.global_policy["production_enabled"] = True
        self.policy["allowed_schedule_id"] = 999

        self.metadata["launch_type"] = "scheduled"
        self.metadata["schedule_id"] = "999"

        with self.assertRaises(PowerBlocked):
            self.check()

        batch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
