import os
import sys
import types
import unittest
import importlib.util

from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]


def load_engine(name, path, modules):

    spec = importlib.util.spec_from_file_location(
        name, ROOT / path
    )

    module = importlib.util.module_from_spec(spec)

    with patch.dict(sys.modules, modules):
        spec.loader.exec_module(module)

    return module


boto3 = MagicMock()
botocore = MagicMock()
botocore_config = MagicMock()

aws = load_engine(
    "aws_engine",
    "aws-power/aws_engine.py",
    {
        "boto3": boto3,
        "botocore": botocore,
        "botocore.config": botocore_config
    }
)

azure_identity = MagicMock()
azure_compute = MagicMock()

azure = load_engine(
    "azure_engine",
    "azure-power/azure_engine.py",
    {
        "azure": MagicMock(),
        "azure.identity": azure_identity,
        "azure.mgmt": MagicMock(),
        "azure.mgmt.compute": azure_compute
    }
)

from power_guard import PowerBlocked


class TestAWS(unittest.TestCase):

    def setUp(self):

        boto3.reset_mock()

        self.policy = {
            "production_enabled": True,
            "timezone": "America/Mexico_City",
            "operation_timeout_seconds": 10,
            "polling_interval_seconds": 0
        }

        self.target = {
            "name": "AWS-TEST",
            "account_id": "123456789012",
            "region": "us-east-1",
            "instance_id": "i-00000000000000001"
        }

        self.ec2 = MagicMock()
        self.sts = MagicMock()

        self.sts.get_caller_identity.return_value = {
            "Account": "123456789012"
        }

        boto3.Session.return_value.client.side_effect = (
            lambda service, **kwargs:
            self.sts if service == "sts" else self.ec2
        )

    def response(self, state):

        return {
            "Reservations": [{
                "Instances": [{
                    "InstanceId": self.target["instance_id"],
                    "State": {"Name": state}
                }]
            }]
        }

    def test_validate_no_changes(self):

        self.ec2.describe_instances.return_value = (
            self.response("running")
        )

        result = aws.execute(
            self.policy, self.target, "validate"
        )

        self.assertEqual(result["status"], "validated")
        self.assertFalse(result["changed"])
        self.ec2.stop_instances.assert_not_called()

    def test_already_stopped(self):

        self.ec2.describe_instances.return_value = (
            self.response("stopped")
        )

        with patch.object(aws, "validate_operation"):
            result = aws.execute(
                self.policy, self.target, "stop"
            )

        self.assertEqual(
            result["status"], "already_in_state"
        )

        self.ec2.stop_instances.assert_not_called()

    def test_stop_and_verify(self):

        self.ec2.describe_instances.side_effect = [
            self.response("running"),
            self.response("stopping"),
            self.response("stopped")
        ]

        with patch.object(aws, "validate_operation"):
            result = aws.execute(
                self.policy, self.target, "stop"
            )

        self.assertEqual(result["status"], "successful")
        self.assertEqual(result["final_state"], "stopped")
        self.assertTrue(result["changed"])

        self.ec2.stop_instances.assert_called_once_with(
            InstanceIds=[self.target["instance_id"]],
            Force=False,
            Hibernate=False
        )

    def test_wrong_account(self):

        self.sts.get_caller_identity.return_value = {
            "Account": "999999999999"
        }

        with self.assertRaises(PowerBlocked):
            aws.execute(
                self.policy, self.target, "validate"
            )

        self.ec2.stop_instances.assert_not_called()

    def test_production_disabled(self):

        self.policy["production_enabled"] = False

        with self.assertRaises(PowerBlocked):
            aws.execute(
                self.policy, self.target, "stop"
            )

        self.ec2.stop_instances.assert_not_called()

    def test_invalid_action(self):

        with self.assertRaises(PowerBlocked):
            aws.execute(
                self.policy, self.target, "terminate"
            )

        self.ec2.stop_instances.assert_not_called()


    def test_stop_request_exception(self):

        self.ec2.describe_instances.side_effect = [
            self.response("running"),
            self.response("running")
        ]

        self.ec2.stop_instances.side_effect = (
            RuntimeError("Simulated connection failure")
        )

        with patch.object(aws, "validate_operation"):
            result = aws.execute(
                self.policy, self.target, "stop"
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["request_status"], "attempted")
        self.assertIsNone(result["changed"])
        self.assertEqual(self.ec2.stop_instances.call_count, 1)


    def test_post_stop_query_failure(self):

        self.ec2.describe_instances.side_effect = [
            self.response("running"),
            RuntimeError("Simulated query failure")
        ]

        with patch.object(aws, "validate_operation"):
            result = aws.execute(
                self.policy, self.target, "stop"
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["request_status"], "accepted")
        self.assertEqual(result["final_state"], "unknown")
        self.assertEqual(result["last_known_state"], "running")
        self.assertEqual(self.ec2.stop_instances.call_count, 1)


    def test_already_stopping_no_duplicate_request(self):

        self.ec2.describe_instances.side_effect = [
            self.response("stopping"),
            self.response("stopped")
        ]

        with patch.object(aws, "validate_operation"):
            result = aws.execute(
                self.policy, self.target, "stop"
            )

        self.assertEqual(result["status"], "successful")
        self.assertEqual(result["request_status"], "not_sent")
        self.assertEqual(result["final_state"], "stopped")
        self.assertFalse(result["changed"])
        self.ec2.stop_instances.assert_not_called()


    def test_stop_verification_timeout(self):

        self.ec2.describe_instances.return_value = (
            self.response("running")
        )

        with patch.object(aws, "validate_operation"):
            with patch.object(
                aws.time, "monotonic",
                side_effect=[0, 11]
            ):
                result = aws.execute(
                    self.policy, self.target, "stop"
                )

        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["request_status"], "accepted")
        self.assertEqual(self.ec2.stop_instances.call_count, 1)


    def test_unexpected_post_stop_state(self):

        self.ec2.describe_instances.side_effect = [
            self.response("running"),
            self.response("terminated")
        ]

        with patch.object(aws, "validate_operation"):
            result = aws.execute(
                self.policy, self.target, "stop"
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["request_status"], "accepted")
        self.assertEqual(result["final_state"], "terminated")
        self.assertEqual(self.ec2.stop_instances.call_count, 1)


    def test_stop_guard_rechecked(self):

        self.ec2.describe_instances.return_value = (
            self.response("running")
        )

        with patch.object(
            aws, "validate_operation",
            side_effect=[
                None,
                None,
                aws.require.__globals__["PowerBlocked"](
                    "Horario cerrado"
                )
            ]
        ):
            with self.assertRaises(
                aws.require.__globals__["PowerBlocked"]
            ):
                aws.execute(
                    self.policy, self.target, "stop"
                )

        self.ec2.stop_instances.assert_not_called()


    def test_stop_mutation_no_retries(self):

        self.ec2.describe_instances.side_effect = [
            self.response("running"),
            self.response("stopped")
        ]

        with patch.object(aws, "validate_operation"):
            with patch.object(aws, "Config") as config:
                result = aws.execute(
                    self.policy, self.target, "stop"
                )

        self.assertEqual(result["status"], "successful")

        self.assertEqual(
            config.call_args.kwargs["retries"],
            {"total_max_attempts": 1}
        )

        self.ec2.stop_instances.assert_called_once()



class TestAzure(unittest.TestCase):

    def setUp(self):

        self.policy = {
            "production_enabled": True,
            "timezone": "America/Mexico_City",
            "operation_timeout_seconds": 10,
            "polling_interval_seconds": 0
        }

        self.target = {
            "name": "AZURE-TEST",
            "tenant_id": "tenant-test",
            "subscription_id": "subscription-test",
            "resource_group": "rg-test",
            "vm_name": "vm-test"
        }

        self.env = {
            "AZURE_SUBSCRIPTION_ID": "subscription-test",
            "AZURE_TENANT": "tenant-test",
            "AZURE_CLIENT_ID": "client-test",
            "AZURE_SECRET": "fake-test-secret"
        }

        self.env_patch = patch.dict(
            os.environ, self.env
        )

        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

        self.client = MagicMock()
        self.vms = self.client.virtual_machines

        self.client_patch = patch.object(
            azure,
            "ComputeManagementClient",
            return_value=self.client
        )

        self.client_patch.start()
        self.addCleanup(self.client_patch.stop)

        self.vms.get.return_value.id = (
            "/subscriptions/subscription-test"
            "/resourceGroups/rg-test"
            "/providers/Microsoft.Compute"
            "/virtualMachines/vm-test"
        )

    def response(self, state):

        return types.SimpleNamespace(
            statuses=[
                types.SimpleNamespace(
                    code=f"PowerState/{state}"
                )
            ]
        )

    def test_validate_no_changes(self):

        self.vms.instance_view.return_value = (
            self.response("deallocated")
        )

        result = azure.execute(
            self.policy, self.target, "validate"
        )

        self.assertEqual(result["status"], "validated")
        self.assertFalse(result["changed"])
        self.vms.begin_start.assert_not_called()

    def test_already_running(self):

        self.vms.instance_view.return_value = (
            self.response("running")
        )

        with patch.object(azure, "validate_operation"):
            result = azure.execute(
                self.policy, self.target, "start"
            )

        self.assertEqual(
            result["status"], "already_in_state"
        )

        self.vms.begin_start.assert_not_called()

    def test_start_and_verify(self):

        self.vms.instance_view.side_effect = [
            self.response("deallocated"),
            self.response("running")
        ]

        self.vms.begin_start.return_value.done.return_value = True

        with patch.object(azure, "validate_operation"):
            result = azure.execute(
                self.policy, self.target, "start"
            )

        self.assertEqual(result["status"], "successful")
        self.assertEqual(result["final_state"], "running")
        self.assertTrue(result["changed"])

        self.vms.begin_start.assert_called_once_with(
            "rg-test", "vm-test", retry_total=0
        )

    def test_wrong_tenant(self):

        self.target["tenant_id"] = "incorrecto"

        with self.assertRaises(PowerBlocked):
            azure.execute(
                self.policy, self.target, "validate"
            )

        self.vms.begin_start.assert_not_called()

    def test_wrong_resource(self):

        self.vms.get.return_value.id = "/incorrecto"

        with self.assertRaises(PowerBlocked):
            azure.execute(
                self.policy, self.target, "validate"
            )

        self.vms.begin_start.assert_not_called()

    def test_production_disabled(self):

        self.policy["production_enabled"] = False

        with self.assertRaises(PowerBlocked):
            azure.execute(
                self.policy, self.target, "start"
            )

        self.vms.begin_start.assert_not_called()

    def test_stop_prohibited(self):

        with self.assertRaises(PowerBlocked):
            azure.execute(
                self.policy, self.target, "stop"
            )

        self.vms.begin_start.assert_not_called()


    def test_start_request_exception(self):

        self.vms.instance_view.return_value = (
            self.response("deallocated")
        )

        self.vms.begin_start.side_effect = (
            RuntimeError("Simulated connection failure")
        )

        with patch.object(azure, "validate_operation"):
            result = azure.execute(
                self.policy, self.target, "start"
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["request_status"], "attempted")
        self.assertEqual(result["initial_state"], "deallocated")
        self.assertEqual(result["final_state"], "unknown")
        self.assertIsNone(result["changed"])
        self.assertEqual(self.vms.begin_start.call_count, 1)

    def test_start_poller_timeout(self):

        self.vms.instance_view.return_value = (
            self.response("deallocated")
        )

        poller = self.vms.begin_start.return_value
        poller.done.return_value = False

        with patch.object(azure, "validate_operation"):
            result = azure.execute(
                self.policy, self.target, "start"
            )

        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["request_status"], "accepted")
        self.assertEqual(result["final_state"], "unknown")
        self.assertIsNone(result["changed"])
        self.assertEqual(self.vms.begin_start.call_count, 1)

        poller.result.assert_not_called()

    def test_start_poller_result_failure(self):

        self.vms.instance_view.return_value = (
            self.response("deallocated")
        )

        poller = self.vms.begin_start.return_value
        poller.done.return_value = True

        poller.result.side_effect = (
            RuntimeError("Simulated operation failure")
        )

        with patch.object(azure, "validate_operation"):
            result = azure.execute(
                self.policy, self.target, "start"
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["request_status"], "accepted")
        self.assertEqual(result["initial_state"], "deallocated")
        self.assertEqual(result["final_state"], "unknown")
        self.assertIsNone(result["changed"])
        self.assertEqual(self.vms.begin_start.call_count, 1)

    def test_post_start_query_failure(self):

        self.vms.instance_view.side_effect = [
            self.response("deallocated"),
            RuntimeError("Simulated query failure")
        ]

        self.vms.begin_start.return_value.done.return_value = True

        with patch.object(azure, "validate_operation"):
            result = azure.execute(
                self.policy, self.target, "start"
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["request_status"], "accepted")
        self.assertEqual(result["initial_state"], "deallocated")
        self.assertEqual(result["final_state"], "unknown")
        self.assertIsNone(result["changed"])
        self.assertEqual(self.vms.begin_start.call_count, 1)

    def test_unexpected_post_start_state(self):

        self.vms.instance_view.side_effect = [
            self.response("deallocated"),
            self.response("stopping")
        ]

        self.vms.begin_start.return_value.done.return_value = True

        with patch.object(azure, "validate_operation"):
            result = azure.execute(
                self.policy, self.target, "start"
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["request_status"], "accepted")
        self.assertEqual(result["final_state"], "stopping")
        self.assertEqual(self.vms.begin_start.call_count, 1)

    def test_already_starting_no_duplicate_request(self):

        self.vms.instance_view.side_effect = [
            self.response("starting"),
            self.response("running")
        ]

        with patch.object(azure, "validate_operation"):
            result = azure.execute(
                self.policy, self.target, "start"
            )

        self.assertEqual(result["status"], "successful")
        self.assertEqual(result["request_status"], "not_sent")
        self.assertEqual(result["final_state"], "running")
        self.assertFalse(result["changed"])

        self.vms.begin_start.assert_not_called()

    def test_verification_deadline(self):

        self.vms.instance_view.return_value = (
            self.response("deallocated")
        )

        self.vms.begin_start.return_value.done.return_value = True

        with patch.object(azure, "validate_operation"):
            with patch.object(
                azure.time,
                "monotonic",
                side_effect=[0, 0, 11]
            ):
                result = azure.execute(
                    self.policy, self.target, "start"
                )

        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["request_status"], "accepted")
        self.assertIsNone(result["changed"])
        self.assertEqual(self.vms.begin_start.call_count, 1)

    def test_guard_rechecked_before_start(self):

        self.vms.instance_view.return_value = (
            self.response("deallocated")
        )

        with patch.object(
            azure,
            "validate_operation",
            side_effect=[
                None,
                PowerBlocked("Ventana de encendido cerrada")
            ]
        ):
            with self.assertRaises(PowerBlocked):
                azure.execute(
                    self.policy, self.target, "start"
                )

        self.vms.begin_start.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
