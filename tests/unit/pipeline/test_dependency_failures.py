import unittest
from unittest.mock import Mock

from src.pipeline.runner import run_pipeline


class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.pipeline = {}
        self.context = {}
        self.result = {"status": "COMPLIANT", "critical_issues": [], "errors": []}
        for name, deps in (("access_ports", ["interfaces"]), ("interfaces", ["vlans"]),
                           ("vlans", []), ("ntp", [])):
            self.pipeline[name] = {
                "depends_on": deps,
                "function": lambda *args, key=name: self.calls.append(key),
            }
        self.context = {"vlans": [10], "interfaces": [{"description": "test"}],
                        "access_ports": [1], "ntp": {"servers": ["192.0.2.1"]}}

    def execute(self):
        return run_pipeline(self.pipeline, self.context, None, {}, self.result,
                            Mock(), "192.0.2.2", "NETMIKO", "access_switch")["feature_outcomes"]

    def test_exception_blocks_chain_only(self):
        self.pipeline["vlans"]["function"] = Mock(side_effect=RuntimeError("rejected"))
        self.assertEqual(self.execute(), {"vlans": "FAILED", "interfaces": "BLOCKED",
                                         "access_ports": "BLOCKED", "ntp": "COMPLETED"})
        self.assertEqual(self.calls, ["ntp"])

    def test_returned_failure(self):
        for field in ("errors", "critical_issues"):
            with self.subTest(field=field):
                self.pipeline["vlans"]["function"] = lambda *args: args[4][field].append("failed")
                self.assertEqual(self.execute()["access_ports"], "BLOCKED")

    def test_validation_failure_does_not_taint_independent_work(self):
        self.pipeline["vlans"]["function"] = lambda *args: args[4].update(status="FAILED_VALIDATION")
        outcomes = self.execute()
        self.assertEqual(outcomes["interfaces"], "BLOCKED")
        self.assertEqual(outcomes["ntp"], "COMPLETED")

    def test_role_skip_allows_dependent(self):
        self.pipeline["vlans"]["device_roles"] = ["edge_router"]
        self.assertEqual(self.execute()["vlans"], "SKIPPED")
        self.assertIn("access_ports", self.calls)

    def test_missing_intent(self):
        self.context.clear()
        self.assertEqual(set(self.execute().values()), {"SKIPPED"})
        self.assertFalse(self.calls)

    def test_failed_branch_does_not_block_sibling(self):
        self.pipeline["interfaces"]["function"] = Mock(side_effect=ValueError())
        self.pipeline["ntp"]["depends_on"] = ["vlans"]
        outcomes = self.execute()
        self.assertEqual(outcomes["access_ports"], "BLOCKED")
        self.assertEqual(outcomes["ntp"], "COMPLETED")

    def test_healthy_order(self):
        self.assertEqual(set(self.execute().values()), {"COMPLETED"})
        self.assertEqual(self.calls, ["vlans", "interfaces", "access_ports", "ntp"])
