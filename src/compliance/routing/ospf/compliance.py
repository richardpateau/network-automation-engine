from src.core.enums import StepStatus, OperationalStatus
from src.collectors.restconf.collector import collect_restconf_state
from src.remediation.routing.ospf import configure_ospf
from src.collectors.restconf.builders import build_ospf
from src.compliance.routing.ospf.check import check_ospf
from src.core.settings import DRY_RUN
import json

def compliance_ospf(sesh, device_ip, context, device_state, device_result, log, transport, validate_state):
    feature_status = OperationalStatus.SUCCESS.value
    exp_ospf = context.get("ospf", [])
    act_ospf = build_ospf(device_state)
    ospf_updated = False
    for ospf_data in exp_ospf:
        process_id = ospf_data.get("process_id", "")
        router_id = ospf_data.get("router_id", "")
        interfaces = ospf_data.get("interfaces", {})
        interface = [i for i in interfaces]
        ok, failures = check_ospf(ospf_data, act_ospf)
        print("\n".join(failures))

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "event_type": "ospf_compliance",
            "protocol": "ospf",
            "transport": transport,
            "interfaces": interface,
            "process_id": process_id,
            "router_id": router_id,
            "compliant": ok,
            "failure_count": len(failures) if failures else 0,
            "failures": failures,
        }
        if ok:
            log.info(
                "ospf_check",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "OSPF Configuration Already Compliant",
                },
            )
            device_result["actions_taken"].append(
                f"OSPF Already Compliant | Process ID: {process_id} | "
                f"RID: {router_id} | Interfaces: {interface}"
            )
            continue

        device_result["initial_issues"].extend(failures)

        log.warning(
            "ospf_non_compliant",
            extra={
                **log_extra,
                "status": StepStatus.FAILED.value,
                "detail": "OSPF Configuration Non-Compliant",
            },
        )

        if DRY_RUN:
            if feature_status == OperationalStatus.SUCCESS.value:
                feature_status = OperationalStatus.DRY_RUN.value
            device_result["actions_taken"].append(
                f"[DRY_RUN] Would Configure OSPF | Process ID: {process_id} | "
                f"RID: {router_id} | Interfaces: {interface}"
            )
            continue
        result = configure_ospf(sesh, ospf_data, device_ip, transport, act_ospf, log)
        summary = result.get("summary")
        if summary:
            device_result["actions_taken"].append(summary)
        if result.get("status") == OperationalStatus.SUCCESS.value:
            ospf_updated = True
        else:
            feature_status = OperationalStatus.FAILED_CONFIG.value
            device_result["status"] = feature_status
            device_result["critical_issues"].append(
                f"Failed to Remediate OSPF | Process ID: {process_id} | "
                f"RID: {router_id} | Interfaces: {interface}"
            )

    if ospf_updated and not DRY_RUN:
        new_ospf = collect_restconf_state(sesh, log)
        valid, failures = validate_state(new_ospf)
        if not valid:
            log.warning(
                f"[POST-VALIDATION] Unable to verify ospf remediation due to collection failure"
                f" | Reason: {failures}"
            )
            device_result["critical_issues"].append(
                f"[POST-VALIDATION] Unable to verify ospf remediation due to collection failure"
                f" | Reason: {failures}"
            )
            feature_status = OperationalStatus.ERROR.value
            return device_result, feature_status
        new_ospf_state = build_ospf(new_ospf["data"])

        for ospf_data in exp_ospf:
            process_id = ospf_data.get("process_id", "")
            router_id = ospf_data.get("router_id", "")
            interfaces = ospf_data.get("interfaces", [])
            interface = [i for i in interfaces.keys()]
            ok, failures = check_ospf(ospf_data, new_ospf_state)

            log_extra = {
                "device_ip": device_ip,
                "component": "main_process",
                "event_type": "ospf_compliance",
                "protocol": "ospf",
                "transport": transport,
                "interfaces": interface,
                "process_id": process_id,
                "router_id": router_id,
                "compliant": ok,
                "failure_count": len(failures) if failures else 0,
                "failures": failures,
            }

            if not ok:
                device_result["critical_issues"].extend(failures)
                feature_status = OperationalStatus.FAILED_VALIDATION.value
                device_result["status"] = feature_status

                log.error(
                    "ospf_post_validation_failed",
                    extra={
                        **log_extra,
                        "status": StepStatus.FAILED.value,
                        "detail": (
                            f"OSPF Configuration Post Validation Failed | "
                            f"({len(failures)}) failures"
                        ),
                    },
                )

            else:
                device_result["actions_taken"].append(
                    f"OSPF Configuration Post Validation Successful | Process ID: {process_id} | "
                    f"RID: {router_id} | Interfaces: {interface}"
                )
                log.info(
                    "ospf_post_validation_success",
                    extra={
                        **log_extra,
                        "status": StepStatus.SUCCESS.value,
                        "detail": "OSPF Configuration Post Validation Successful",
                    },
                )
    return device_result, feature_status
