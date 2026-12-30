from src.core.enums import StepStatus, OperationalStatus
from src.collectors.netconf.collector import collect_netconf_state
from src.remediation.routing.static_routing import configure_static, delete_extra_static
from src.collectors.netconf.builders import build_static
from src.compliance.routing.static_routes.check import check_static, check_extra_static
from src.core.settings import DRY_RUN
import json
def compliance_static(sesh, device_ip, context, device_state, device_result, log, transport, validate_state):
    feature_status = OperationalStatus.SUCCESS.value
    exp_static = context.get("static_routes", [])
    act_static = build_static(device_state)
    static_updated = False
    static_log = []
    extra_ok, extra_failures = check_extra_static(exp_static, act_static)

    if not extra_ok:
        log.error(
            "static_routing_post_validation_failed",
            extra={
                "device_ip": device_ip,
                "component": "main_process",
                "protocol": "static_routing",
                "event_type": "static_drift_check",
                "transport": transport,
                "status": StepStatus.FAILED.value,
                "detail": f"Static Routing Configuration Pre-Validation Failed | {extra_failures}",
            },
        )
        device_result["critical_issues"].extend(extra_failures)
        feature_status = OperationalStatus.FAILED_VALIDATION.value
        device_result["status"] = feature_status
        if DRY_RUN:
            if feature_status == OperationalStatus.SUCCESS.value:
                feature_status = OperationalStatus.DRY_RUN.value
            device_result["actions_taken"].append(
                f"[DRY_RUN] Would Delete {extra_failures}"
            )
        else:
            delete = delete_extra_static(sesh, device_ip, transport, act_static, log)

    for static_data in exp_static:
        static_str = (
            f"Route Type: {static_data.get('route_type')} | Network Address: {static_data.get('network')} |  "
            f"Mask: {static_data.get('mask')} | "
            f"AD: {static_data.get('AD', 'N/A')} | "
            f"Exit Interface: {static_data.get('exit_interface', 'N/A')} | "
            f"Next Hop IP: {static_data.get('next_hop', 'N/A')} "
        )

        ok, failures = check_static(static_data, act_static)
        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "protocol": "static_routing",
            "event_type": "static_compliance",
            "transport": transport,
            "static_route_count": len(exp_static),
            "ad": static_data.get("administrative_distance", 0),
            "exit_interface": static_data.get("exit_interface", None),
            "ip_mask": f"{static_data.get('network', None)}/{static_data.get('mask', None)}",
            "route_name": static_data.get("name"),
            "next_hop": static_data.get("next_hop"),
            "summary": static_str,
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }

        if ok and extra_ok:
            log.info(
                "static_routing_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "Static Routing Configuration Already Compliant",
                },
            )
            device_result["actions_taken"].append(
                "Static Routing Configuration Already Compliant | " f"{static_str}"
            )
        else:
            log.warning(
                "static_routing_non_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": "Static Routing Configuration Non-Compliant",
                },
            )
            device_result["initial_issues"].extend(failures)

            if DRY_RUN:
                if feature_status == OperationalStatus.SUCCESS.value:
                    feature_status = OperationalStatus.DRY_RUN.value
                device_result["actions_taken"].append(
                    f"[DRY_RUN] Would Configure Static Route | {static_str}"
                )
                continue

            result = configure_static(sesh, device_ip, static_data, transport, act_static, log)
            summary = result.get("summary")

            if summary:
                device_result["actions_taken"].append(summary)
            if result.get("status") == OperationalStatus.SUCCESS.value:
                static_updated = True
            else:
                feature_status = OperationalStatus.FAILED_CONFIG.value
                device_result["status"] = feature_status
                device_result["critical_issues"].append(
                    "Static Routing Remediation Failed | " f"{static_str}"
                )

    if static_updated and not DRY_RUN:
        new_state = collect_netconf_state(sesh, log)
        valid, failures = validate_state(new_state)
        if not valid:
            log.warning(
                f"[POST-VALIDATION] Unable to verify static remediation due to collection failure"
                f" | Reason: {failures}"
            )
            device_result["critical_issues"].append(
                f"[POST-VALIDATION] Unable to verify static remediation due to collection failure"
                f" | Reason: {failures}"
            )
            feature_status = OperationalStatus.ERROR.value
            return device_result, feature_status
        new_static = build_static(new_state["data"])
        extra_ok, extra_failures = check_extra_static(exp_static, act_static)
        if not extra_ok:
            log.error(
                "static_routing_post_validation_failed",
                extra={
                    "device_ip": device_ip,
                    "component": "main_process",
                    "protocol": "static_routing",
                    "event_type": "static_drift_check",
                    "transport": transport,
                    "status": StepStatus.FAILED.value,
                    "detail": f"Static Routing Configuration Post-Validation Failed | {extra_failures}",
                },
            )
            device_result["critical_issues"].extend(extra_failures)
            feature_status = OperationalStatus.FAILED_VALIDATION.value
            device_result["status"] = feature_status
        for static_data in exp_static:
            ok, failures = check_static(static_data, new_static)

            static_str = (
                 f"Route Type: {static_data.get('route_type')} | Network Address: {static_data.get('network')} |  "
                f"Mask: {static_data.get('mask')} | "
                f"AD: {static_data.get('AD', 'N/A')} | "
                f"Exit Interface: {static_data.get('exit_interface', 'N/A')} | "
                f"Next Hop IP: {static_data.get('next_hop', 'N/A')}"
            )

            log_extra = {
                "device_ip": device_ip,
                "component": "main_process",
                "protocol": "static_routing",
                "event_type": "static_compliance",
                "transport": transport,
                "static_route_count": len(exp_static),
                "ad": static_data.get("administrative_distance", 0),
                "exit_interface": static_data.get("exit_interface", None),
                "ip_mask": f"{static_data.get('network', None)}/{static_data.get('mask', None)}",
                "route_name": static_data.get("name"),
                "next_hop": static_data.get("next_hop"),
                "summary": static_str,
                "compliant": ok,
                "failures_count": len(failures) if failures else 0,
                "failures": failures,
            }

            if not ok:
                log.error(
                    "static_routing_post_validation_failed",
                    extra={
                        **log_extra,
                        "status": StepStatus.FAILED.value,
                        "detail": "Static Routing Configuration Post Validation Failed",
                    },
                )
                device_result["critical_issues"].extend(failures)
                feature_status = OperationalStatus.FAILED_VALIDATION.value
                device_result["status"] = feature_status
            else:
                log.info(
                    "static_routing_post_validation_success",
                    extra={
                        **log_extra,
                        "status": StepStatus.SUCCESS.value,
                        "detail": "Static Routing Configuration Post Validation Successful",
                    },
                )
                device_result["actions_taken"].append(
                    "Static Routing Configuration Post Validation Successful | "
                    f"{static_str}"
                )
    return device_result, feature_status
