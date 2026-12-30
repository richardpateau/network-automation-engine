from src.core.enums import StepStatus, OperationalStatus
from src.collectors.netconf.collector import collect_netconf_state
from src.remediation.routing.hsrp import configure_hsrp
from src.collectors.netconf.builders import build_hsrp
from src.compliance.routing.hsrp.check import check_hsrp, check_extra_hsrp
from src.core.settings import DRY_RUN

def compliance_hsrp(sesh, device_ip, context, device_state, device_result, log, transport, validate_state):
    feature_status = OperationalStatus.SUCCESS.value
    exp_hsrp = context.get("hsrp", [])
    act_hsrp = build_hsrp(device_state)
    hsrp_updated = False

    extra_ok, extra_failures = check_extra_hsrp(exp_hsrp, act_hsrp)
    if not extra_ok:
        log.error(
            "hsrp_post_validation_failed",
            extra={
                "device_ip": device_ip,
                "component": "main_process",
                "event_type": "hsrp_compliance",
                "protocol": "hsrp",
                "transport": transport,
                "status": StepStatus.FAILED.value,
                "detail": "(HSRP) Rogue - Unexpected Configuration Found",
                "rouge_configuration": extra_failures
            },
        )
        device_result["critical_issues"].extend(extra_failures)
        feature_status = OperationalStatus.FAILED_VALIDATION.value
        device_result["status"] = feature_status
    for hsrp_data in exp_hsrp:
        group_num = hsrp_data.get("group", None)
        interface = hsrp_data.get("interface", "")
        priority = hsrp_data.get("priority", None)
        vlan_id = hsrp_data.get("router_vlan", None)
        version = hsrp_data.get("version", None)
        vip = hsrp_data.get("vip", "")

        ok, failures = check_hsrp(hsrp_data, act_hsrp)


        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "protocol": "hsrp",
            "event_type": "hsrp_compliance",
            "transport": transport,
            "group": group_num,
            "interface": interface,
            "priority": priority,
            "vlan_id": vlan_id,
            "version": version,
            "vip": vip,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
            "rogue_configurations": extra_failures
        }

        if ok:
            log.info(
                "hsrp_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "HSRP Configuration Already Compliant",
                },
            )
            device_result["actions_taken"].append(
                "HSRP Configuration Already Compliant | "
                f"Group: {group_num} | Interface: {interface} | "
                f"Priority: {priority} | VLAN: {vlan_id} | "
                f"Version: {version} | VIP: {vip}"
            )
            continue

        device_result["initial_issues"].extend(failures)

        log.warning(
            "hsrp_non_compliant",
            extra={
                **log_extra,
                "status": StepStatus.FAILED.value,
                "detail": "HSRP Configuration Non-Compliant",
            },
        )

        if DRY_RUN:
            if feature_status == OperationalStatus.SUCCESS.value:
                feature_status = OperationalStatus.DRY_RUN.value
            device_result["actions_taken"].append(
                f"[DRY_RUN] Would configure HSRP: | "
                f"Group: {group_num} | Interface: {interface} | "
                f"Priority: {priority} | VLAN: {vlan_id} | "
                f"Version: {version} | VIP: {vip}"
            )
            continue

        result = configure_hsrp(sesh, hsrp_data, device_ip, transport, log)
        summary = result.get("summary")

        if summary:
            device_result["actions_taken"].append(summary)
        if result.get("status") == OperationalStatus.SUCCESS.value:
            hsrp_updated = True
        else:
            feature_status = OperationalStatus.FAILED_CONFIG.value
            device_result["status"] = feature_status
            device_result["critical_issues"].append(
                f"Failed to Remediate HSRP | "
                f"Group: {group_num} | Interface: {interface} | "
                f"Priority: {priority} | VLAN: {vlan_id} | "
                f"Version: {version} | VIP: {vip}"
            )

    if hsrp_updated and not DRY_RUN:
        new_state = collect_netconf_state(sesh, log)
        valid, failures = validate_state(new_state)
        if not valid:
            log.warning(
                f"[POST-VALIDATION] Unable to verify hsrp remediation due to collection failure"
                f" | Reason: {failures}"
            )
            device_result["critical_issues"].append(
                f"[POST-VALIDATION] Unable to verify hsrp remediation due to collection failure"
                f" | Reason: {failures}"
            )
            feature_status = OperationalStatus.ERROR.value
            return device_result, feature_status
        new_hsrp = build_hsrp(new_state["data"])

        extra_ok, extra_failures = check_extra_hsrp(exp_hsrp, act_hsrp)
        if not extra_ok:
            log.error(
                "hsrp_post_validation_failed",
                extra={
                    "device_ip": device_ip,
                    "component": "main_process",
                    "event_type": "hsrp_compliance",
                    "protocol": "hsrp",
                    "transport": transport,
                    "status": StepStatus.FAILED.value,
                    "detail": "HSRP Configuration Post Validation Failed",
                    "rouge_configuration": extra_failures
                },
            )
            device_result["critical_issues"].extend(extra_failures)
            feature_status = OperationalStatus.FAILED_VALIDATION.value
            device_result["status"] = feature_status
        for hsrp_data in exp_hsrp:
            group_num = hsrp_data.get("group", None)
            interface = hsrp_data.get("interface", "")
            priority = hsrp_data.get("priority", None)
            vlan_id = hsrp_data.get("router_vlan", None)
            version = hsrp_data.get("version", None)
            vip = hsrp_data.get("vip", "")

            ok, failures = check_hsrp(hsrp_data, new_hsrp)


            log_extra = {
                "device_ip": device_ip,
                "component": "main_process",
                "protocol": "hsrp",
                "event_type": "hsrp_compliance",
                "transport": transport,
                "group": group_num,
                "interface": interface,
                "priority": priority,
                "vlan_id": vlan_id,
                "version": version,
                "vip": vip,
                "failures_count": len(failures) if failures else 0,
                "failures": failures,
            }

            if not ok:
                log.error(
                    "hsrp_post_validation_failed",
                    extra={
                        **log_extra,
                        "status": StepStatus.FAILED.value,
                        "detail": "HSRP Configuration Post Validation Failed",
                    },
                )
                device_result["critical_issues"].extend(failures)
                feature_status = OperationalStatus.FAILED_VALIDATION.value
                device_result["status"] = feature_status

            else:
                device_result["actions_taken"].append(
                    "HSRP Configuration Post Validation Successful | "
                    f"Group: {group_num} | Interface: {interface} | "
                    f"Priority: {priority} | VLAN: {vlan_id} | "
                    f"Version: {version} | VIP: {vip}"
                )
                log.info(
                    "hsrp_post_validation_success",
                    extra={
                        **log_extra,
                        "status": StepStatus.SUCCESS.value,
                        "detail": "HSRP Configuration Post Validation Successful",
                    },
                )
    return device_result, feature_status
