from src.core.enums import CollectoionStatus
from src.utils.helpers import collect_commands 

def collect_device_state(conn, log):
    device_state = {
        "data": {},
        "transport": "NETMIKO",
        "collection_status": CollectionStatus.FAILED.value,
        "errors": []
    }
    feature_collect_status = {}
    device_state["feature_collect_status"] = feature_collect_status
    #VLANs
    vlan_output, vlan_status, vlan_error = collect_commands(
            conn, "show vlan", True, dict 
        )
    device_state["data"]["vlans"] = vlan_output
    feature_collect_status["vlans"] = vlan_status
    if vlan_error:
        device_state["errors"].append(vlan_error)
    #SWITCHPORTS
    switchport_output, switchport_status, switchport_error = collect_commands(
            conn, "show interfaces switchport", True, dict
        )
    device_state["data"]["switchports"] = switchport_output
    feature_collect_status["switchports"] = switchport_status
    if switchport_error:
        device_state["errors"].append(switchport_error)
    #INTERFACES
    interface_output, interface_status, interface_error = collect_commands(
            conn, "show ip interface brief", True, dict
        )
    device_state["data"]["interfaces"] = interface_output
    feature_collect_status["interfaces"] = interface_status
    if interface_error:
        device_state["errors"].append(interface_error)
    #STP
    stp_output, stp_status, stp_error = collect_commands(
            conn, "show spanning-tree", True, dict
        )
    device_state["data"]["stp"] = stp_output
    feature_collect_status["stp"] = stp_status
    if stp_error:
        device_state["errors"].append(stp_error)
    #RUNNING-CONFIG
    run_config_output, run_config_status, run_config_error = collect_commands(
            conn, "show run", False, str
        )
    device_state["data"]["running_config"] = run_config_output
    feature_collect_status["running_config"] = run_config_status
    if run_config_error:
        device_state["errors"].append(run_config_error)
    #SYSLOG 
    syslog_output, syslog_status, syslog_error = collect_commands(
            conn, "show logging", True, dict
        )
    device_state["data"]["syslog"] = syslog_output
    feature_collect_status["syslog"] = syslog_status
    if syslog_error: 
        device_state["errors"].append(syslog_error)
    #CDP
    cdp_output, cdp_status, cdp_error = collect_commands(
            conn, "show cdp", False, str
        )
    device_state["data"]["cdp"] = cdp_output
    feature_collect_status["cdp"] = cdp_status
    if cdp_error:
        device_state["errors"].append(cdp_error)
    #CDP Interface
    cdp_int_output, cdp_int_status, cdp_int_error = collect_commands(
            conn, "show cdp interface", False, str
        )
    device_state["data"]["cdp_interface"] = cdp_int_output
    feature_collect_status["cdp_interface"] = cdp_int_status
    if cdp_int_error:
        device_state["errors"].append(cdp_int_error)
    #DAI
    dai_output, dai_status, dai_error = collect_commands(
            conn, "show ip arp inspection interfaces", False, str
        )
    device_state["data"]["dai_interfaces"] = dai_output
    feature_collect_status["dai_interfaces"] = dai_status
    if dai_error:
        device_state["errors"].append(dai_error)
    
    failed_features = []
    for feature, boolean in feature_collect_status.items():
        if not boolean: 
            failed_features.append(feature)
    
    successful_count = len(feature_collect_status) - len(failed_features)
    
    if successful_count == 0:
        log.error(
                f"[FAILED] to Collect via NETMIKO | {failed_features}"
            )
        device_state["collection_status"] = CollectionStatus.FAILED.value
    elif len(failed_features) >= 1:
        log.warning(
                f"[PARTIAL FAILURE] to Collect via NETMIKO | {failed_features}"
            )
        device_state["collection_status"] = CollectionStatus.PARTIAL.value
    else: 
        device_state["collection_status"] = CollectionStatus.SUCCESS.value 

    return device_state

