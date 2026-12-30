from src.core.enums import StepStatus, OperationalStatus
from src.collectors.cli.collector import collect_device_state
from src.remediation.switching.trunk import configure_trunk
from src.collectors.cli.builders import build_trunk
from src.compliance.switching.trunk.check import check_trunk
from src.core.settings import DRY_RUN
def compliance_trunk(sesh, device_ip, context, device_state, device_result, log, transport, validate_state):
    feature_status = OperationalStatus.SUCCESS.value
    exp_trunk = context.get("trunk_ports", [])
    act_trunk = build_trunk(device_state)
    trunk_updated = False

    for trunk_data in exp_trunk:
        trunk_interface = trunk_data.get("trunk_interface", "")
        allowed_vlans = trunk_data.get("allowed_vlans", "")

        ok, failures = check_trunk(trunk_data, act_trunk)
        log_extra = {
            "device_ip": device_ip,
            "event_type": "trunk_compliance",
            "component": "main_process",
            "protocol": "trunk",
            "transport": transport,
            "trunk_interface": trunk_interface,
            "allowed_vlans": allowed_vlans,
            "compliant": ok,
            "failure_count": len(failures) if failures else 0,
            "failures": failures
        }
        if ok:
            log.info(
                "trunk_interface_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": f"Trunk Interface Already Compliant"
                }
            )
            device_result["actions_taken"].append(
                f"Trunk Interface Already Compliant | "
                f"Interface: {trunk_interface} | "
                f"Allowed VLAN(s): {allowed_vlans}"
            )
            continue

        device_result["initial_issues"].extend(failures)

        log.warning(
            "trunk_interface_drift",
            extra={
                **log_extra,
                "status": StepStatus.FAILED.value,
                "detail": (
                    f"Trunk Interface Non-Compliant"
                )
            }
        )
        if DRY_RUN:
            if feature_status == OperationalStatus.SUCCESS.value:
                feature_status = OperationalStatus.DRY_RUN.value
            device_result["actions_taken"].append(
                    "[DRY_RUN] Would Configure_Trunk Port | "
                    f"Interface: {trunk_interface} | "
                    f"Allowed VLAN(s): {allowed_vlans}"
                )
        else: 
            result = configure_trunk(sesh, trunk_data, device_ip, transport, log)
            summary = result.get("summary")
            if summary:
                device_result["actions_taken"].append(summary)
            if result.get("status") == OperationalStatus.SUCCESS.value:
                trunk_updated = True
            else:
                feature_status = OperationalStatus.FAILED_CONFIG.value
                device_result["status"] = feature_status
                device_result["critical_issues"].append(
                        "Failed To Remediate Trunk Port Configuration | "
                        f"Interface: {trunk_interface} | "
                        f"Allowed VLAN(s): {allowed_vlans}"
                    )

    if trunk_updated and not DRY_RUN:
        new_state = collect_device_state(sesh, log)
        valid, failures = validate_state(new_state)
        if not valid:
            log.warning(
                f"[POST-VALIDATION] Unable to verify trunk remediation due to collection failure"
                f" | Reason: {failures}"
            )
            device_result["critical_issues"].append(
                f"[POST-VALIDATION] Unable to verify trunk remediation due to collection failure"
                f" | Reason: {failures}"
            )
            feature_status = OperationalStatus.ERROR.value
            return device_result, feature_status
        new_trunk = build_trunk(new_state["data"])

        for trunk_data in exp_trunk:
            trunk_interface = trunk_data.get("trunk_interface", "")
            allowed_vlans = trunk_data.get("allowed_vlans", "")

            ok, failures = check_trunk(trunk_data, new_trunk)

            log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "event_type": "trunk_compliance",
            "protocol": "trunk",
            "transport": transport,
            "trunk_interface": trunk_interface,
            "allowed_vlans": allowed_vlans,
            "compliant": ok,
            "failure_count": len(failures) if failures else 0,
            "failures": failures
                }

            if not ok:
                device_result["critical_issues"].extend(failures)
                feature_status = OperationalStatus.FAILED_VALIDATION.value
                device_result["status"] = feature_status
                log.error(
                    "trunk_interface_post_validation_failed",
                    extra={
                        **log_extra,
                        "status": StepStatus.FAILED.value,
                        "detail": (
                            f"Trunk Interface Configuration Post Validation Failed"
                        )
                    }
                )
            else:
                device_result["actions_taken"].append(
                    f"Trunk Interface Post Validation Successful | "
                    f"Interface: {trunk_interface} | "
                    f"Allowed VLAN(s): {allowed_vlans}"
                )
                log.info(
                    "trunk_interface_post_validation_success",
                    extra={
                        **log_extra,
                        "status": StepStatus.SUCCESS.value,
                        "detail": "Trunk Interface Configuration Post Validation Successful"
                    }
                )
    return device_result, feature_status