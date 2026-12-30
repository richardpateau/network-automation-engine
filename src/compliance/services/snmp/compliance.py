from src.core.enums import StepStatus, OperationalStatus
from src.collectors.cli.builders import build_snmp_netmiko
from src.collectors.netconf.builders import build_snmp_netconf
from src.collectors.cli.collector import collect_device_state
from src.collectors.netconf.collector import collect_netconf_state
from src.compliance.services.snmp.check import check_snmp
from src.remediation.services.snmp import (
    configure_snmp_nc,
    configure_snmp_netmiko,
)
from src.core.settings import DRY_RUN


def compliance_snmp(sesh, device_ip, context, device_state, device_result, log, transport, validate_state):
    feature_status = OperationalStatus.SUCCESS.value
    exp_snmp = context.get("snmp", {})

    if transport == "NETCONF":
        act_snmp = build_snmp_netconf(device_state)
    elif transport == "NETMIKO":
        act_snmp = build_snmp_netmiko(device_state)
    else:
        raise ValueError(f"Unsupported SNMP Transport {transport}")
    snmp_updated = False

    snmp_log = []
    if exp_snmp.get("communities"):
        for c in exp_snmp.get("communities"):
            snmp_log.append(
                f"Community Name: {c.get('snmp_name')} Permission: {c.get('permission')}"
            )
    if exp_snmp.get("hosts"):
        for h in exp_snmp.get("hosts"):
            snmp_log.append(f"SNMP IP: {h.get('snmp_ip')} ({h.get('snmp_name')}) ")
    if exp_snmp.get("traps"):
        traps = exp_snmp.get("traps", {})
        snmp_log.append(
            f"Traps: {', '.join(traps)}"
        )
    community_str = " | ".join(snmp_log)

    if exp_snmp:
        ok, failures = check_snmp(exp_snmp, act_snmp)

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "event_type": "snmp_compliance",
            "protocol": "snmp",
            "transport": transport,
            "community_count": len(exp_snmp.get("communities", [])),
            "host_count": len(exp_snmp.get("hosts", [])),
            "contact": exp_snmp.get("contact", ""),
            "location": exp_snmp.get("location", ""),
            "community_names": [
                c.get("snmp_name") for c in exp_snmp.get("communities", [])
            ],
            "snmp_hosts": [h.get("snmp_ip") for h in exp_snmp.get("hosts", [])],
            "enabled_traps": [t for t, v in exp_snmp.get("traps", {}).items() if v],
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }
        if ok:
            log.info(
                "snmp_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "SNMP Configuration Already Compliant",
                },
            )
            device_result["actions_taken"].append(
                "SNMP Configuration Already Compliant | " f"{community_str}"
            )
        else:
            log.warning(
                "snmp_non_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": "SNMP Configuration Non-Compliant",
                },
            )
            device_result["initial_issues"].extend(failures)

            if DRY_RUN:
                if feature_status == OperationalStatus.SUCCESS.value:
                    feature_status = OperationalStatus.DRY_RUN.value
                device_result["actions_taken"].append(
                    f"[DRY_RUN] Would Configure SNMP | {community_str}"
                )
            else:
                if transport == "NETCONF":
                    result = configure_snmp_nc(sesh, exp_snmp, act_snmp, device_ip, transport, log)
                elif transport == "NETMIKO":
                    result = configure_snmp_netmiko(sesh, exp_snmp, act_snmp, device_ip, transport, log)

                summary = result.get("summary")
                if summary:
                    device_result["actions_taken"].append(summary)

                if result.get("status") == OperationalStatus.SUCCESS.value:
                    snmp_updated = True
                else:
                    feature_status = OperationalStatus.FAILED_CONFIG.value
                    device_result["status"] = feature_status
                    device_result["critical_issues"].append(
                        f"Failed To Remediate SNMP | {community_str}"
                    )

    if snmp_updated and not DRY_RUN:
        if transport == "NETCONF":
            new_state = collect_netconf_state(sesh, log)
            valid, failures = validate_state(new_state)
            if not valid:
                log.warning(
                    f"[POST-VALIDATION] Unable to verify snmp remediation due to collection failure"
                    f" | Reason: {failures}"
                )
                device_result["critical_issues"].append(
                    f"[POST-VALIDATION] Unable to verify snmp remediation due to collection failure"
                    f" | Reason: {failures}"
                )
                feature_status = OperationalStatus.ERROR.value
                return device_result, feature_status
            new_snmp = build_snmp_netconf(new_state["data"])
        if transport == "NETMIKO":
            new_state = collect_device_state(sesh, log)
            valid, failures = validate_state(new_state)
            if not valid:
                log.warning(
                    f"[POST-VALIDATION] Unable to verify snmp remediation due to collection failure"
                    f" | Reason: {failures}"
                )
                device_result["critical_issues"].append(
                    f"[POST-VALIDATION] Unable to verify snmp remediation due to collection failure"
                    f" | Reason: {failures}"
                )
                feature_status = OperationalStatus.ERROR.value
                return device_result, feature_status
            new_snmp = build_snmp_netmiko(new_state["data"])

        ok, failures = check_snmp(exp_snmp, new_snmp)

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "event_type": "snmp_compliance",
            "protocol": "snmp",
            "transport": transport,
            "community_count": len(exp_snmp.get("communities", [])),
            "host_count": len(exp_snmp.get("hosts", [])),
            "contact": exp_snmp.get("contact", ""),
            "location": exp_snmp.get("location", ""),
            "community_names": [
                c.get("snmp_name") for c in exp_snmp.get("communities", [])
            ],
            "snmp_hosts": [h.get("snmp_ip") for h in exp_snmp.get("hosts", [])],
            "enabled_traps": [t for t, v in exp_snmp.get("traps", {}).items() if v],
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }

        if not ok:
            log.error(
                "snmp_post_validation_failed",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": "SNMP Configuration Post Validation Failed",
                },
            )
            device_result["critical_issues"].extend(failures)
            feature_status = OperationalStatus.FAILED_VALIDATION.value
            device_result["status"] = feature_status
        else:
            log.info(
                "snmp_post_validation_success",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "SNMP Configuration Post Validation Successful",
                },
            )
            device_result["actions_taken"].append(
                "SNMP Configuration Post Validation Successful | " f"{community_str}"
            )
    return device_result, feature_status
