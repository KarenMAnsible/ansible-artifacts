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


if __name__ == "__main__":
    unittest.main(verbosity=2)
