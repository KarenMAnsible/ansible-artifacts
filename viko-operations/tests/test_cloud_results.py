import sys
import unittest

from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "common")
)

from cloud_results import summarize


class TestCloudResults(unittest.TestCase):

    def result(self, name, status, state="running"):

        return {
            "target": name,
            "status": status,
            "final_state": state
        }

    def test_validation(self):

        result = summarize(
            "validate",
            ["devagro"],
            [self.result("devagro", "validated")]
        )

        self.assertEqual(result["status"], "validated")

    def test_successful_start(self):

        result = summarize(
            "start",
            ["devagro", "qasagro"],
            [
                self.result("devagro", "successful"),
                self.result("qasagro", "successful")
            ]
        )

        self.assertEqual(result["status"], "successful")
        self.assertEqual(result["successful_targets"], 2)

    def test_already_running(self):

        result = summarize(
            "start",
            ["devagro"],
            [self.result("devagro", "already_in_state")]
        )

        self.assertEqual(
            result["status"],
            "already_in_state"
        )

    def test_partial(self):

        result = summarize(
            "start",
            ["devagro", "qasagro"],
            [
                self.result("devagro", "successful"),
                self.result("qasagro", "error", "unknown")
            ]
        )

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["successful_targets"], 1)
        self.assertEqual(result["failed_targets"], 1)

    def test_timeout_preserved(self):

        result = summarize(
            "start",
            ["devagro"],
            [self.result("devagro", "timeout", "unknown")]
        )

        self.assertEqual(result["status"], "timeout")

    def test_blocked_preserved(self):

        result = summarize(
            "start",
            ["devagro"],
            [self.result("devagro", "blocked", "unknown")]
        )

        self.assertEqual(result["status"], "blocked")

    def test_missing_result(self):

        result = summarize(
            "start",
            ["devagro", "qasagro"],
            [self.result("devagro", "successful")]
        )

        self.assertEqual(result["status"], "error")

    def test_duplicate_result(self):

        result = summarize(
            "start",
            ["devagro", "qasagro"],
            [
                self.result("devagro", "successful"),
                self.result("devagro", "successful")
            ]
        )

        self.assertEqual(result["status"], "error")

    def test_unexpected_target(self):

        result = summarize(
            "start",
            ["devagro"],
            [self.result("prdagro", "successful")]
        )

        self.assertEqual(result["status"], "error")

    def test_empty_validation(self):

        result = summarize("validate", [], [])

        self.assertEqual(result["status"], "no_targets")

    def test_empty_start_blocked(self):

        result = summarize("start", [], [])

        self.assertEqual(result["status"], "blocked")

    def test_incompatible_status(self):

        result = summarize(
            "start",
            ["devagro"],
            [self.result("devagro", "validated")]
        )

        self.assertEqual(result["status"], "error")

    def test_false_start_success(self):

        result = summarize(
            "start",
            ["devagro"],
            [self.result("devagro", "successful", "stopped")]
        )

        self.assertEqual(result["status"], "error")

    def test_aws_stop_success(self):

        result = summarize(
            "stop",
            ["Viko Prod_1"],
            [self.result(
                "Viko Prod_1",
                "successful",
                "stopped"
            )]
        )

        self.assertEqual(result["status"], "successful")

    def test_mixed_failures(self):

        result = summarize(
            "start",
            ["devagro", "qasagro"],
            [
                self.result("devagro", "timeout", "unknown"),
                self.result("qasagro", "blocked", "unknown")
            ]
        )

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["counts"]["timeout"], 1)
        self.assertEqual(result["counts"]["blocked"], 1)


    def test_missing_result_preserves_evidence(self):

        result = summarize(
            "start",
            ["devagro", "qasagro"],
            [self.result("devagro", "successful")]
        )

        self.assertEqual(result["status"], "error")
        self.assertTrue(result["integrity_error"])
        self.assertEqual(result["successful_targets"], 1)
        self.assertEqual(result["failed_targets"], 1)
        self.assertEqual(result["missing_targets"], ["qasagro"])
        self.assertEqual(len(result["results"]), 2)

    def test_duplicate_not_counted_as_success(self):

        result = summarize(
            "start",
            ["devagro"],
            [
                self.result("devagro", "successful"),
                self.result("devagro", "successful")
            ]
        )

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["successful_targets"], 0)
        self.assertEqual(result["failed_targets"], 1)
        self.assertEqual(result["duplicate_targets"], ["devagro"])

    def test_unexpected_target_preserved(self):

        result = summarize(
            "start",
            ["devagro"],
            [
                self.result("devagro", "successful"),
                self.result("prdagro", "successful")
            ]
        )

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["successful_targets"], 1)
        self.assertEqual(result["unexpected_targets"], ["prdagro"])
        self.assertEqual(len(result["unverified_results"]), 2)


if __name__ == "__main__":
    unittest.main()
