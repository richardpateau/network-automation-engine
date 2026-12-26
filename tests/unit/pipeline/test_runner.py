import pytest
from unittest.mock import MagicMock, patch, call
from src.pipeline.runner import run_pipeline

@pytest.fixture
def mock_log():
    return MagicMock()

@pytest.fixture
def mock_device_result():
    return {
        "actions_taken": [],
        "initial_issues": [],
        "critical_issues": [],
        "status": "SUCCESS"
    }

@pytest.fixture
def mock_session():
    session = MagicMock()
    session.transport = "NETCONF"
    session.device_ip = "192.168.1.1"
    return session

@pytest.fixture
def mock_pipeline():
    return {
        "vlans": {
            "function": MagicMock(side_effect=lambda *args: (args[4], "SUCCESS")),
            "depends_on": []
        },
        "interfaces": {
            "function": MagicMock(side_effect=lambda *args: (args[4], "SUCCESS")),
            "depends_on": ["vlans"]
        },
        "ospf": {
            "function": MagicMock(side_effect=lambda *args: (args[4], "SUCCESS")),
            "depends_on": ["interfaces"]
        }
    }

def test_run_pipeline_all_features(
		mock_pipeline, mock_session, mock_log, mock_device_result
	):
	
	context = {"vlans": [{"vlan_id": 10}], "interfaces": [{"description": "test"}], "ospf": {"process": 1}}

	run_pipeline(mock_pipeline, context, mock_session, {}, mock_device_result, mock_log, mock_session.device_ip, mock_session.transport, "access_switch")

	assert mock_pipeline["vlans"]["function"].call_count == 1 
	assert mock_pipeline["interfaces"]["function"].call_count == 1 
	assert mock_pipeline["ospf"]["function"].call_count == 1 

def test_run_pipeline_missing_context(
		mock_pipeline, mock_session, mock_device_result, mock_log
	):
	
	context = {"vlans": [{"vlan_id": 10}]}

	run_pipeline(mock_pipeline, context, mock_session, {}, mock_device_result, mock_log, mock_session.device_ip, mock_session.transport, "access_switch")

	assert mock_pipeline["vlans"]["function"].call_count == 1
	assert mock_pipeline["interfaces"]["function"].call_count == 0 
	assert mock_pipeline["ospf"]["function"].call_count == 0 

def test_run_pipeline_empty(
		mock_pipeline, mock_session, mock_device_result, mock_log
	):
	
	result = run_pipeline(
			mock_pipeline, {}, mock_session, {}, mock_device_result, mock_log, mock_session.device_ip, mock_session.transport, "access_switch"
		)

	assert mock_pipeline["vlans"]["function"].call_count == 0 
	assert result["initial_issues"] == []
	assert result["actions_taken"] == []

@patch("src.pipeline.runner.resolve_pipeline")
def test_run_pipeline_exception_handled(
		mock_resolve, mock_session, mock_log, mock_device_result
	):
	
	failing_function = MagicMock(side_effect=Exception("Config Failed"))
	passing_function = MagicMock(side_effect=lambda *args: (args[4], "SUCCESS"))

	pipeline = {
		"vlans": {"function": failing_function, "depends_on": []},
		"ospf": {"function": passing_function, "depends_on": []}
	}	

	context = {"vlans": [{"vlan_id": 10}], "ospf": {"process": 1}}

	mock_resolve.return_value = ["vlans", "ospf"]
	result = run_pipeline(
			pipeline, context, mock_session, {}, mock_device_result, mock_log, mock_session.device_ip, mock_session.transport, "access_switch"
		)

	passing_function.assert_called_once()
	failing_function.assert_called_once()
	assert any("vlans" in r for r in result["critical_issues"])
	assert any("vlans pipeline failure" in r for r in result["critical_issues"])
	mock_log.exception.assert_called()

@patch("src.pipeline.runner.resolve_pipeline")
def test_run_pipeline_order(
		mock_resolve, mock_session, mock_log, mock_device_result
	):
	
	seq_order = []
	
	def vlan_function(*args):
		seq_order.append("vlans")
		return args[4], "SUCCESS"
	def interface_function(*args):
		seq_order.append("interfaces")
		return args[4], "SUCCESS"
	def ospf_function(*args):
		seq_order.append("ospf")
		return args[4], "SUCCESS"

	pipeline = {
		"vlans":      {"function": vlan_function, "depends_on": []},
        "interfaces": {"function": interface_function, "depends_on": ["vlans"]},
        "ospf":       {"function": ospf_function, "depends_on": ["interfaces"]}
	}

	context = {"vlans": [{"vlan_id": 10}], "interfaces": [{"description": "test"}], "ospf": {"process": 1}}

	mock_resolve.return_value = ["vlans", "interfaces", "ospf"]

	run_pipeline(pipeline, context, mock_session, {}, mock_device_result, mock_log, mock_session.device_ip, mock_session.transport, "access_switch")

	assert seq_order == ["vlans", "interfaces", "ospf"]

@patch("src.pipeline.runner.resolve_pipeline")
def test_run_pipeline_return_device_result(
		mock_resolve, mock_pipeline, mock_session, mock_device_result, mock_log
	): 

	context = {"vlans": [{"vlan_id": 10}], "interfaces": [{"description": "test"}], "ospf": {"process": 1}}
	mock_resolve.return_value = ["vlans", "interfaces", "ospf"]

	result = run_pipeline(mock_pipeline, context, mock_session, {}, mock_device_result, mock_log, mock_session.device_ip, mock_session.transport, "access_switch")

	assert result is mock_device_result

@patch("src.pipeline.runner.resolve_pipeline")
def test_run_pipeline_return_correct_function(
		mock_resolve, mock_pipeline, mock_session, mock_device_result, mock_log
	): 
	mock_function = MagicMock(return_value=(mock_device_result, "SUCCESS"))
	pipeline = {"vlans": {"function": mock_function, "depends_on": []}}
	context = {"vlans": {"vlan_id": 10}}
	device_state = {}
	mock_resolve.return_value = ["vlans"]

	run_pipeline(pipeline, context, mock_session, {}, mock_device_result, mock_log, mock_session.device_ip, mock_session.transport, "access_switch")

	mock_function.assert_called_once_with(
			mock_session, mock_session.device_ip, context, device_state, mock_device_result, mock_log, mock_session.transport
		)


@patch("src.pipeline.runner.resolve_pipeline")
def test_run_pipeline_blocks_dependents_after_exception(
		mock_resolve, mock_pipeline, mock_session, mock_device_result, mock_log
	): 
	
	pipeline = {
		"vlans": {"function": MagicMock(side_effect=Exception("vlan error")), "depends_on": []},
		"interfaces": {
			"function": MagicMock(side_effect=Exception("interface error")), "depends_on": ["vlans"]
		}, 
		"ospf": {
			"function": MagicMock(side_effect=Exception("ospf error")), "depends_on": ["interfaces"]
		}
	}
	context = {"vlans": [{"vlan_id": 10}], "interfaces": [{"description": "test"}], "ospf": {"process": 1}}
	mock_resolve.return_value = ["vlans", "interfaces", "ospf"]

	result = run_pipeline(
		pipeline, context, mock_session, {}, mock_device_result, mock_log, mock_session.device_ip, mock_session.transport, "access_switch"
		)
	assert len(result["critical_issues"]) == 1
	assert mock_log.exception.call_count == 1
	assert result["compliance_outcome"] == {"vlans": "FAILED", "interfaces": "BLOCKED", "ospf": "BLOCKED"}



@pytest.mark.parametrize(
    "status, expected, downstream",
    [
        ("FAILED_CONFIG", "FAILED", "BLOCKED"),
        ("FAILED_VALIDATION", "FAILED", "BLOCKED"),
        ("ERROR", "FAILED", "BLOCKED"),
        ("unexpected", "UNKNOWN", "BLOCKED"),
        ("DRY_RUN", "DRY_RUN", "SUCCESS"),
        ("SUCCESS", "SUCCESS", "SUCCESS"),
    ],
)
def test_feature_outcome_propagation(status, expected, downstream, mock_device_result, mock_log):
    def handler(value):
        return MagicMock(return_value=(mock_device_result, value))

    pipeline = {
        "parent": {"depends_on": [], "function": handler(status)},
        "child": {"depends_on": ["parent"], "function": handler("SUCCESS")},
        "other": {"depends_on": [], "function": handler("SUCCESS")},
        "leaf": {"depends_on": ["other", "child"], "function": handler("SUCCESS")},
    }
    report = run_pipeline(
        pipeline, dict.fromkeys(pipeline, True), None, {}, mock_device_result,
        mock_log, "192.0.2.1", "NETMIKO", "access_switch",
    )
    assert report["compliance_outcome"] == {
        "parent": expected, "child": downstream, "leaf": downstream, "other": "SUCCESS",
    }
    for name in ("child", "leaf"):
        assert pipeline[name]["function"].call_count == int(downstream == "SUCCESS")
    pipeline["other"]["function"].assert_called_once()


def test_router_skips_switch_prerequisite(mock_device_result, mock_log):
    interfaces = MagicMock()
    ntp = MagicMock(return_value=(mock_device_result, "SUCCESS"))
    pipeline = {
        "interfaces": {"depends_on": [], "device_roles": ["access_switch"], "function": interfaces},
        "ntp": {"depends_on": ["interfaces"], "function": ntp},
    }
    result = run_pipeline(
        pipeline, {"ntp": {"servers": ["192.0.2.5"]}}, None, {}, mock_device_result,
        mock_log, "192.0.2.1", "NETCONF", "edge_router",
    )
    assert result["compliance_outcome"] == {"interfaces": "SKIPPED", "ntp": "SUCCESS"}
    interfaces.assert_not_called()
    ntp.assert_called_once()
