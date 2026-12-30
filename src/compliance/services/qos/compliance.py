from src.core.enums import StepStatus, OperationalStatus
from src.collectors.netconf.builders import build_qos
from src.collectors.netconf.collector import collect_netconf_state
from src.compliance.services.qos.check import check_qos
from src.remediation.services.qos import configure_qos
from src.core.settings import DRY_RUN


def compliance_qos(sesh, device_ip, context, device_state, device_result, log, transport, validate_state):
    feature_status = OperationalStatus.SUCCESS.value
    exp_qos = context.get("qos", {})
    act_qos = build_qos(device_state)
    qos_updated = False
    policies = exp_qos.get("policies", [])
    policy_names = " , ".join(f"{p.get('policy_name', '')}" for p in policies)
    classes = [c for p in policies for c in p.get("class_maps", [])]
    class_name = [c.get("name") for c in classes]
    class_names = ", ".join(class_name)
    if exp_qos:
        ok, failures = check_qos(exp_qos, act_qos)

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "protocol": "qos",
            "transport": transport,
            "policy_names": policy_names,
            "class_names": class_names,
            "compliant": ok,
            "failure_count": len(failures) if failures else 0,
            "failures": failures,
        }

        if ok:
            log.info(
                "qos_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "QOS Already Compliant",
                },
            )
            device_result["actions_taken"].append(
                f"QOS Already Compliant | "
                f"Policy Name: {policy_names} | "
                f"Class Name: {class_names}"
            )
        else:
            device_result["initial_issues"].extend(failures)

            log.warning(
                "qos_non_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": f"QOS Non-Compliant",
                },
            )

            if DRY_RUN:
                if feature_status == OperationalStatus.SUCCESS.value:
                    feature_status = OperationalStatus.DRY_RUN.value
                device_result["actions_taken"].append(
                    "[DRY_RUN] Would Configure QOS | "
                    f"Policy Name: {policy_names} | "
                    f"Class Name: {class_names}"
                )
            else:
                result = configure_qos(sesh, device_ip, exp_qos, log)
                summary = result.get("summary")
                if summary:
                    device_result["actions_taken"].append(summary)
                if result.get("status") == OperationalStatus.SUCCESS.value:
                    qos_updated = True
                else:
                    feature_status = OperationalStatus.FAILED_CONFIG.value
                    device_result["status"] = feature_status
                    device_result["critical_issues"].append(
                        "Failed To Remediate QOS | "
                        f"Policy Name: {policy_names} | "
                        f"Class Name: {class_names}"
                    )

    if qos_updated and not DRY_RUN:
        new_state = collect_netconf_state(sesh, log)
        valid, failures = validate_state(new_state)
        if not valid:
            log.warning(
                f"[POST-VALIDATION] Unable to verify qos remediation due to collection failure"
                f" | Reason: {failures}"
            )
            device_result["critical_issues"].append(
                f"[POST-VALIDATION] Unable to verify qos remediation due to collection failure"
                f" | Reason: {failures}"
            )
            feature_status = OperationalStatus.ERROR.value
            return device_result, feature_status
        new_qos = build_qos(new_state["data"])

        if exp_qos:
            ok, failures = check_qos(exp_qos, new_qos)

            log_extra = {
                "device_ip": device_ip,
                "component": "main_process",
                "protocol": "qos",
                "transport": transport,
                "policy_names": policy_names,
                "class_names": class_names,
                "compliant": ok,
                "failure_count": len(failures) if failures else 0,
                "failures": failures,
            }

            if not ok:
                log.error(
                    "qos_post_validation_failed",
                    extra={
                        **log_extra,
                        "status": StepStatus.FAILED.value,
                        "detail": "QOS Post Validation Failed",
                    },
                )
                device_result["critical_issues"].extend(failures)
                feature_status = OperationalStatus.FAILED_VALIDATION.value
                device_result["status"] = feature_status
            else:
                device_result["actions_taken"].append(
                    f"QOS Post Validation Successful | "
                    f"Policy Name: {policy_names} | "
                    f"Class Name: {class_names}"
                )
                log.info(
                    "qos_post_validation_success",
                    extra={
                        **log_extra,
                        "status": StepStatus.SUCCESS.value,
                        "detail": "QOS Post Validation Successful",
                    },
                )
    return device_result, feature_status
