from src.collectors.validation import recollect_device_state
from src.core.enums import StepStatus, OperationalStatus
from src.collectors.restconf.collector import collect_restconf_state
from src.remediation.routing.roas import configure_roas
from src.collectors.restconf.builders import build_roas
from src.compliance.routing.roas.check import check_roas
from src.core.settings import DRY_RUN

def compliance_roas(sesh, device_ip, context, device_state, device_result, log, transport, validate_state):
    feature_status = OperationalStatus.SUCCESS.value
    actual_roas = build_roas(device_state)
    expected_roas = context.get("roas", [])
    roas_updated = False
    for roas_data in expected_roas:
        ok, failures = check_roas(roas_data, actual_roas)
        interface = roas_data.get("interface", "")
        vlan = roas_data.get("router_vlan", None)
        ip = roas_data.get("ip", "")
        mask = roas_data.get("mask", "")

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "event_type": "roas_compliance",
            "protocol": "roas",
            "transport": transport,
            "interface": interface,
            "vlan_id": vlan,
            "ip/mask": f"{ip}/{mask}",
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }
        if ok:
            log.info(
                "roas_check",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "ROAS Configuration Already Compliant",
                },
            )
            device_result["actions_taken"].append(
                f"ROAS Configuration Already Compliant | {interface} | "
                f"VLAN: {vlan} | IP/Mask: {ip}/{mask}"
            )
            continue

        device_result["initial_issues"].extend(failures)

        log.warning(
            "roas_drift",
            extra={
                **log_extra,
                "status": StepStatus.FAILED.value,
                "detail": "ROAS Configuration Non-Compliant",
            },
        )
        if DRY_RUN:
            if feature_status == OperationalStatus.SUCCESS.value:
                feature_status = OperationalStatus.DRY_RUN.value
            device_result["actions_taken"].append(
                f"[DRY_RUN] Would Configure ROAS | Interface: {interface} | "
                f"VLAN: {vlan} | IP/Mask: {ip}/{mask}"
            )
            continue

        result = configure_roas(sesh, roas_data, device_ip, transport,log)

        summary = result.get("summary")
        if summary:
            device_result["actions_taken"].append(summary)

        if result.get("status") == OperationalStatus.SUCCESS.value:
            roas_updated = True
        else:
            feature_status = OperationalStatus.FAILED_CONFIG.value
            device_result["status"] = feature_status
            device_result["critical_issues"].append(
                f"Failed to Remediate ROAS | Interface: {interface} | "
                f"VLAN: {vlan} | IP/Mask: {ip}/{mask}"
            )

    if roas_updated and not DRY_RUN:
        valid, new_state_data = recollect_device_state(
            sesh, log, collect_restconf_state, validate_state, device_result, "roas"
        )
        if not valid:
            return device_result, OperationalStatus.ERROR.value

        new_state = build_roas(new_state_data)

        for roas_data in expected_roas:
            ok, failures = check_roas(roas_data, new_state)
            interface = roas_data.get("interface", "")
            vlan = roas_data.get("router_vlan", None)
            ip = roas_data.get("ip", "")
            mask = roas_data.get("mask", "")

            log_extra = {
                "device_ip": device_ip,
                "component": "main_process",
                "event_type": "roas_compliance",
                "protocol": "roas",
                "transport": transport,
                "interface": interface,
                "vlan_id": vlan,
                "ip/mask": f"{ip}/{mask}",
                "compliant": ok,
                "failures_count": len(failures) if failures else 0,
                "failures": failures,
            }
            if not ok:
                device_result["critical_issues"].extend(failures)
                feature_status = OperationalStatus.FAILED_VALIDATION.value
                device_result["status"] = feature_status
                log.error(
                    "roas_post_validation_failed",
                    extra={
                        **log_extra,
                        "status": StepStatus.FAILED.value,
                        "detail": "ROAS Configuration Post Validation Failed",
                    },
                )
            else:
                device_result["actions_taken"].append(
                    f"ROAS Configuration Validation Successful | Interface: {interface} | "
                    f"VLAN: {vlan} | IP/Mask: {ip}/{mask}"
                )
                log.info(
                    "roas_post_validation_success",
                    extra={
                        **log_extra,
                        "status": StepStatus.SUCCESS.value,
                        "detail": "ROAS Configuration Post Validation Successful",
                    },
                )
    return device_result, feature_status
