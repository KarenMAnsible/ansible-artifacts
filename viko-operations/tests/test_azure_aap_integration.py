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
    def test_authorized_schedule_start(self, batch):

        self.policy["production_enabled"] = True
        self.global_policy["production_enabled"] = True
        self.policy["allowed_schedule_id"] = 999

        self.metadata["launch_type"] = "scheduled"
        self.metadata["schedule_id"] = "999"

        batch.return_value = [
            {
                "target": "AGROINDUS-DEV",
                "status": "successful",
                "final_state": "running"
            }
        ]

        self.assertEqual(
            self.check(),
            batch.return_value
        )

        batch.assert_called_once_with(
            self.policy,
            self.targets,
            "start",
            self.global_policy,
            self.metadata
        )


    def payload(self):

        return {
            "policy": self.policy,
            "global_policy": self.global_policy,
            "targets": self.targets,
            "launch_metadata": self.metadata
        }

    @patch.object(azure_batch, "execute_batch")
    def test_payload_manual(self, batch):

        batch.return_value = []

        response, rc = azure_batch.run_payload(
            self.payload()
        )

        self.assertEqual(rc, 0)
        self.assertEqual(response["action"], "validate")
        self.assertEqual(response["status"], "completed")

    @patch.object(azure_batch, "execute_batch")
    def test_payload_direct_action_blocked(self, batch):

        data = self.payload()
        data["action"] = "start"

        response, rc = azure_batch.run_payload(data)

        self.assertEqual(rc, 1)
        self.assertEqual(response["status"], "blocked")

        batch.assert_not_called()

    @patch.object(azure_batch, "execute_batch")
    def test_payload_disabled_schedule(self, batch):

        self.metadata["launch_type"] = "scheduled"
        self.metadata["schedule_id"] = "999"

        response, rc = azure_batch.run_payload(
            self.payload()
        )

        self.assertEqual(rc, 1)
        self.assertEqual(response["status"], "blocked")

        batch.assert_not_called()

    @patch.object(azure_batch, "execute_batch")
    def test_payload_partial_start(self, batch):

        self.policy["production_enabled"] = True
        self.global_policy["production_enabled"] = True
        self.policy["allowed_schedule_id"] = 999

        self.metadata["launch_type"] = "scheduled"
        self.metadata["schedule_id"] = "999"

        batch.return_value = [
            {
                "target": "AGROINDUS-DEV",
                "status": "successful",
                "final_state": "running"
            },
            {
                "target": "AGROINDUS-QAS",
                "status": "timeout",
                "final_state": "unknown",
                "request_status": "accepted"
            }
        ]

        response, rc = azure_batch.run_payload(
            self.payload()
        )

        self.assertEqual(rc, 1)
        self.assertEqual(response["action"], "start")
        self.assertEqual(response["status"], "completed")
        self.assertEqual(len(response["results"]), 2)

    @patch.object(azure_batch, "execute_batch")
    def test_payload_unexpected_error(self, batch):

        batch.side_effect = RuntimeError(
            "Simulated failure"
        )

        response, rc = azure_batch.run_payload(
            self.payload()
        )

        self.assertEqual(rc, 1)
        self.assertEqual(response["status"], "error")
        self.assertEqual(response["results"], [])


if __name__ == "__main__":
    unittest.main()
