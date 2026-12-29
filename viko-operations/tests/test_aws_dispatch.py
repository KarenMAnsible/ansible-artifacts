import sys
import unittest
from pathlib import Path
from copy import deepcopy
from unittest.mock import MagicMock, patch

import yaml

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "aws-power"))
sys.path.insert(0, str(ROOT / "common"))

from power_guard import PowerBlocked

with patch.dict(sys.modules, {
    "boto3": MagicMock(),
    "botocore": MagicMock(),
    "botocore.config": MagicMock()
}):
    import aws_dispatch

dispatch = aws_dispatch.dispatch



class TestAWSDispatch(unittest.TestCase):

    def setUp(self):

        def load(name, key):
            return yaml.safe_load(
                (ROOT / "config" / name).read_text()
            )[key]

        self.data = {
            "policy": load(
                "aws_policy.yml", "aws_power_policy"
            ),
            "global_policy": load(
                "power_policy.yml", "cloud_power_policy"
            ),
            "target": load(
                "aws_servers.yml", "aws_servers"
            )[0],
            "launch_metadata": {
                "job_id": 9999,
                "job_template_id": 50,
                "launch_type": "manual",
                "schedule_id": None
            }
        }

    @patch.object(aws_dispatch, "execute")
    def test_manual_validation(self, engine):

        engine.return_value = {
            "status": "validated",
            "action": "validate",
            "initial_state": "stopped",
            "final_state": "stopped",
            "changed": False
        }

        result = dispatch(self.data)

        self.assertEqual(result["status"], "validated")
        self.assertEqual(result["request_status"], "not_sent")
        self.assertFalse(result["changed"])

        engine.assert_called_once_with(
            self.data["global_policy"],
            self.data["target"],
            "validate"
        )

    @patch.object(aws_dispatch, "execute")
    def test_invalid_targets(self, engine):

        cases = {
            "account_id": "000000000000",
            "region": "us-east-2",
            "instance_id": "i-00000000000000000",
            "timezone": "UTC",
            "shutdown_time": "22:00",
            "automatic_start": True,
            "force_stop": True
        }

        for key, value in cases.items():
            with self.subTest(field=key):

                data = deepcopy(self.data)
                data["target"][key] = value

                with self.assertRaises(PowerBlocked):
                    dispatch(data)

        engine.assert_not_called()

    @patch.object(aws_dispatch, "execute")
    def test_invalid_launches(self, engine):

        cases = [
            {"launch_type": "relaunch"},
            {"launch_type": "workflow"},
            {"job_template_id": 51},
            {"job_id": None},
            {"schedule_id": 12},
            {
                "launch_type": "scheduled",
                "schedule_id": 999
            }
        ]

        for changes in cases:
            with self.subTest(metadata=changes):

                data = deepcopy(self.data)
                data["launch_metadata"].update(changes)

                with self.assertRaises(PowerBlocked):
                    dispatch(data)

        engine.assert_not_called()

    def authorized_data(self):

        data = deepcopy(self.data)

        data["policy"]["production_enabled"] = True
        data["policy"]["allowed_schedule_id"] = 13
        data["global_policy"]["production_enabled"] = True
        data["target"]["enabled"] = True

        data["launch_metadata"].update({
            "launch_type": "scheduled",
            "schedule_id": 13
        })

        return data

    @patch.object(aws_dispatch, "execute")
    def test_authorized_scheduled_stop(self, engine):

        data = self.authorized_data()

        engine.return_value = {
            "status": "successful",
            "action": "stop",
            "request_status": "accepted",
            "final_state": "stopped"
        }

        result = dispatch(data)

        self.assertEqual(
            result["request_status"], "accepted"
        )

        engine.assert_called_once_with(
            data["global_policy"],
            data["target"],
            "stop"
        )

    @patch.object(aws_dispatch, "execute")
    def test_manual_even_in_production(self, engine):

        data = self.authorized_data()

        data["launch_metadata"].update({
            "launch_type": "manual",
            "schedule_id": None
        })

        engine.return_value = {
            "status": "validated",
            "request_status": "not_sent"
        }

        dispatch(data)

        engine.assert_called_once_with(
            data["global_policy"],
            data["target"],
            "validate"
        )

    @patch.object(aws_dispatch, "execute")
    def test_wrong_schedule_in_production(self, engine):

        data = self.authorized_data()
        data["launch_metadata"]["schedule_id"] = 999

        with self.assertRaises(PowerBlocked):
            dispatch(data)

        engine.assert_not_called()

    @patch.object(aws_dispatch, "execute")
    def test_disabled_production_controls(self, engine):

        for section in ("policy", "global_policy", "target"):

            with self.subTest(section=section):

                data = self.authorized_data()

                key = (
                    "enabled" if section == "target"
                    else "production_enabled"
                )

                data[section][key] = False

                with self.assertRaises(PowerBlocked):
                    dispatch(data)

        engine.assert_not_called()

    @patch.object(aws_dispatch, "execute")
    def test_missing_stop_authorization(self, engine):

        cases = {
            "authorization_ref": "",
            "automatic_stop": False,
            "schedule_days": [1, 2, 3, 4, 5]
        }

        for key, value in cases.items():

            with self.subTest(field=key):

                data = self.authorized_data()
                data["target"][key] = value

                with self.assertRaises(PowerBlocked):
                    dispatch(data)

        engine.assert_not_called()


if __name__ == "__main__":
    unittest.main()
