import sys
import types
import unittest
import threading

from pathlib import Path
from copy import deepcopy
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "azure-power"))
sys.path.insert(0, str(ROOT / "common"))

from power_guard import PowerBlocked

fake_engine = types.ModuleType("azure_engine")
fake_engine.execute = lambda *args: None

with patch.dict(sys.modules, {"azure_engine": fake_engine}):
    import azure_batch


class AzureBatchTests(unittest.TestCase):

    def setUp(self):

        self.policy = {
            "production_enabled": False,
            "max_targets_per_job": 2,
            "max_parallel_operations": 2,
            "allowed_subscription_id": "test-subscription",
            "allowed_tenant_id": "test-tenant",
            "allowed_resource_group": "RG-AGRO",
            "allowed_virtual_machines": [
                "devagro",
                "qasagro"
            ]
        }

        self.targets = [
            {
                "name": name,
                "vm_name": vm,
                "enabled": True,
                "subscription_id": "test-subscription",
                "tenant_id": "test-tenant",
                "resource_group": "RG-AGRO"
            }
            for name, vm in [
                ("AGROINDUS-DEV", "devagro"),
                ("AGROINDUS-QAS", "qasagro")
            ]
        ]

    def test_empty_batch(self):

        self.assertEqual(
            azure_batch.execute_batch(self.policy, []),
            []
        )

    def test_real_concurrency(self):

        barrier = threading.Barrier(2, timeout=5)

        def simulated_execute(policy, target, action):

            barrier.wait()

            return {
                "target": target["name"],
                "status": "validated"
            }

        with patch.object(
            azure_batch,
            "execute",
            side_effect=simulated_execute
        ) as engine:

            results = azure_batch.execute_batch(
                self.policy,
                self.targets
            )

        self.assertEqual(engine.call_count, 2)

        self.assertEqual(
            [r["status"] for r in results],
            ["validated", "validated"]
        )

        self.assertEqual(
            [r["target"] for r in results],
            ["AGROINDUS-DEV", "AGROINDUS-QAS"]
        )

    def test_independent_failure(self):

        def simulated_execute(policy, target, action):

            if target["vm_name"] == "devagro":
                raise RuntimeError("Simulated failure")

            return {
                "target": target["name"],
                "status": "validated"
            }

        with patch.object(
            azure_batch,
            "execute",
            side_effect=simulated_execute
        ):

            results = azure_batch.execute_batch(
                self.policy,
                self.targets
            )

        self.assertEqual(results[0]["status"], "error")
        self.assertEqual(results[0]["vm_name"], "devagro")
        self.assertEqual(results[1]["status"], "validated")

    def test_start_blocked(self):

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(
                self.policy,
                self.targets,
                "start"
            )

    def test_stop_blocked(self):

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(
                self.policy,
                self.targets,
                "stop"
            )

    def test_restart_blocked(self):

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(
                self.policy,
                self.targets,
                "restart"
            )

    def test_unauthorized_vm(self):

        targets = deepcopy(self.targets)
        targets[0]["vm_name"] = "prdagro"

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(self.policy, targets)

    def test_wrong_subscription(self):

        targets = deepcopy(self.targets)
        targets[0]["subscription_id"] = "wrong"

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(self.policy, targets)

    def test_wrong_tenant(self):

        targets = deepcopy(self.targets)
        targets[0]["tenant_id"] = "wrong"

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(self.policy, targets)

    def test_wrong_resource_group(self):

        targets = deepcopy(self.targets)
        targets[0]["resource_group"] = "RG-OTHER"

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(self.policy, targets)

    def test_disabled_vm(self):

        targets = deepcopy(self.targets)
        targets[0]["enabled"] = False

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(self.policy, targets)

    def test_duplicate_vm(self):

        targets = [
            deepcopy(self.targets[0]),
            deepcopy(self.targets[0])
        ]

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(self.policy, targets)

    def test_target_limit(self):

        targets = self.targets + [
            deepcopy(self.targets[0])
        ]

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(self.policy, targets)

    def test_parallel_limit(self):

        policy = deepcopy(self.policy)
        policy["max_parallel_operations"] = 3

        with self.assertRaises(PowerBlocked):
            azure_batch.execute_batch(policy, self.targets)


    def authorized_context(self):

        policy = deepcopy(self.policy)

        policy.update({
            "default_action": "validate",
            "production_enabled": True,
            "allowed_job_template_id": 51,
            "allowed_schedule_id": 999,
            "require_scheduled_launch": True,
            "require_global_production_enabled": True,
            "require_authorization": True,
            "require_exact_resource_id": True,
            "allowed_operations": ["validate", "start"]
        })

        global_policy = {
            "production_enabled": True
        }

        metadata = {
            "job_id": "3000",
            "job_template_id": "51",
            "launch_type": "scheduled",
            "schedule_id": "999"
        }

        targets = deepcopy(self.targets)

        for target in targets:

            target.update({
                "authorization_ref": "TEST-ONLY",
                "automatic_start": True,
                "automatic_stop": False,
                "force_stop": False
            })

        return policy, global_policy, metadata, targets

    def test_authorized_concurrent_start(self):

        policy, gp, metadata, targets = (
            self.authorized_context()
        )

        barrier = threading.Barrier(2, timeout=5)

        def simulated_execute(policy, target, action):

            self.assertEqual(action, "start")

            barrier.wait()

            return {
                "target": target["name"],
                "status": "successful",
                "final_state": "running"
            }

        with patch.object(
            azure_batch,
            "execute",
            side_effect=simulated_execute
        ) as engine:

            results = azure_batch.execute_batch(
                policy, targets, "start", gp, metadata
            )

        self.assertEqual(engine.call_count, 2)

        self.assertEqual(
            [r["status"] for r in results],
            ["successful", "successful"]
        )

    def test_start_independent_failure(self):

        policy, gp, metadata, targets = (
            self.authorized_context()
        )

        def simulated_execute(policy, target, action):

            if target["vm_name"] == "devagro":

                raise RuntimeError("Simulated failure")

            return {
                "target": target["name"],
                "status": "successful",
                "final_state": "running"
            }

        with patch.object(
            azure_batch,
            "execute",
            side_effect=simulated_execute
        ) as engine:

            results = azure_batch.execute_batch(
                policy, targets, "start", gp, metadata
            )

        self.assertEqual(engine.call_count, 2)
        self.assertEqual(results[0]["status"], "error")
        self.assertIsNone(results[0]["changed"])
        self.assertEqual(results[1]["status"], "successful")

    def test_start_security_controls(self):

        scenarios = [
            "manual",
            "wrong_schedule",
            "global_disabled",
            "azure_disabled",
            "missing_authorization",
            "authorization_control_disabled",
            "resource_control_disabled",
            "automatic_start_disabled",
            "automatic_stop_enabled",
            "force_stop_enabled",
            "empty_targets"
        ]

        for scenario in scenarios:

            with self.subTest(scenario=scenario):

                policy, gp, metadata, targets = (
                    self.authorized_context()
                )

                if scenario == "manual":
                    metadata["launch_type"] = "manual"
                    metadata["schedule_id"] = "UNDEFINED"

                elif scenario == "wrong_schedule":
                    metadata["schedule_id"] = "998"

                elif scenario == "global_disabled":
                    gp["production_enabled"] = False

                elif scenario == "azure_disabled":
                    policy["production_enabled"] = False

                elif scenario == "missing_authorization":
                    targets[0]["authorization_ref"] = ""

                elif scenario == "authorization_control_disabled":
                    policy["require_authorization"] = False

                elif scenario == "resource_control_disabled":
                    policy["require_exact_resource_id"] = False

                elif scenario == "automatic_start_disabled":
                    targets[0]["automatic_start"] = False

                elif scenario == "automatic_stop_enabled":
                    targets[0]["automatic_stop"] = True

                elif scenario == "force_stop_enabled":
                    targets[0]["force_stop"] = True

                elif scenario == "empty_targets":
                    targets = []

                with patch.object(
                    azure_batch, "execute"
                ) as engine:

                    with self.assertRaises(PowerBlocked):

                        azure_batch.execute_batch(
                            policy, targets, "start",
                            gp, metadata
                        )

                    engine.assert_not_called()


    def test_result_classification(self):

        scenarios = [
            ("validate", "validated", "deallocated", True),
            ("validate", "validated", "running", True),
            ("validate", "successful", "running", False),
            ("start", "successful", "running", True),
            ("start", "already_in_state", "running", True),
            ("start", "successful", "starting", False),
            ("start", "successful", "unknown", False),
            ("start", "successful", "deallocated", False),
            ("start", "already_in_state", "stopped", False),
            ("start", "validated", "running", False),
            ("start", "timeout", "unknown", False),
            ("start", "error", "running", False),
            ("start", "blocked", "deallocated", False),
            ("stop", "successful", "stopped", False),
            ("restart", "successful", "running", False)
        ]

        for action, status, state, expected in scenarios:

            with self.subTest(
                action=action,
                status=status,
                state=state
            ):

                result = {
                    "status": status,
                    "final_state": state
                }

                self.assertEqual(
                    azure_batch.result_is_success(
                        action, result
                    ),
                    expected
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
