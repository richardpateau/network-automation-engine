from src.core.enums import StepStatus, OperationalStatus
from src.collectors.netconf.collector import collect_netconf_state
from src.collectors.netconf.builders import build_nat
from src.remediation.routing.nat import configure_nat
from src.compliance.routing.nat.check import check_nat
from src.core.settings import DRY_RUN

def compliance_nat(sesh, device_ip, context, device_state, device_result, log, transport, validate_state):
    feature_status = OperationalStatus.SUCCESS.value
    exp_nat = context.get("nat", {})
    act_nat = build_nat(device_state)
    nat_updated = False

    nat_summary = []
    if exp_nat.get("interfaces"):
        inside = exp_nat.get("interfaces", {}).get("inside", [])
        outside = exp_nat.get("interfaces", {}).get("outside", [])
        nat_summary.append(
            f"NAT Inside Interfaces: {inside} | NAT Outside Interfaces: {outside}"
        )
    if exp_nat.get("static"):
        for s in exp_nat.get("static"):
            nat_summary.append(
                f"Static Inside Local: {s.get('inside_local')} | Inside Global: {s.get('inside_global')}"
            )
    if exp_nat.get("dynamic"):
        for d in exp_nat.get("dynamic"):
            nat_summary.append(
                f"Dynamic Pool: {d.get('pool_name')} | "
                f"IP Range: {d.get('start_ip')} - {d.get('end_ip')} | "
                f"Mask: {d.get('mask')}"
            )
    if exp_nat.get("pat"):
        nat_summary.append(
            f"PAT Interface: {exp_nat.get('pat', {}).get('interface', '')} | "
            f"ACL: {exp_nat.get('pat', {}).get('acl', '')}"
        )

    summary_str = " | ".join(nat_summary)

    if exp_nat:
        ok, failures = check_nat(exp_nat, act_nat)
        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "event_type": "nat_compliance",
            "protocol": "nat",
            "transport": transport,
            "has_static": bool(exp_nat.get("static")),
            "has_dynamic": bool(exp_nat.get("dynamic")),
            "has_pat": bool(exp_nat.get("pat")),
            "static_count": len(exp_nat.get("static", [])),
            "dynamic_count": len(exp_nat.get("dynamic", [])),
            "inside_interfaces": exp_nat.get("interfaces", {}).get("inside", []),
            "outside_interfaces": exp_nat.get("interfaces", {}).get("outside", []),
            "summary": summary_str,
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }
        if any("Extra" in f for f in failures):
            log.info(
                "nat_purge",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": f"Purging Extra Configurations | {failures}"
                }
            )
            
        if ok:
            log.info(
                "nat_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "NAT Configuration Already Compliant",
                }
            )
            device_result["actions_taken"].append(
                f"NAT Configuration Already Compliant | {summary_str}"
            )
        else:
            device_result["initial_issues"].extend(failures)

            log.warning(
                "nat_non_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": ("NAT Configuration Non-Compliant"),
                },
            )

            if DRY_RUN:
                if feature_status == OperationalStatus.SUCCESS.value:
                    feature_status = OperationalStatus.DRY_RUN.value
                device_result["actions_taken"].append(
                    f"[DRY_RUN] Would Configure NAT | {summary_str}"
                )
            else:
                result = configure_nat(sesh, exp_nat, device_ip, transport, act_nat, log)
                summary = result.get("summary")
                if summary:
                    device_result["actions_taken"].append(summary)
                if result.get("status") == OperationalStatus.SUCCESS.value:
                    nat_updated = True
                else:
                    feature_status = OperationalStatus.FAILED_CONFIG.value
                    device_result["status"] = feature_status
                    device_result["critical_issues"].append(
                        f"Failed To Remediate NAT | {summary_str}"
                    )

    if nat_updated and not DRY_RUN:
        new_state = collect_netconf_state(sesh, log)
        valid, failures = validate_state(new_state)
        if not valid:
            log.warning(
                f"[POST-VALIDATION] Unable to verify nat remediation due to collection failure"
                f" | Reason: {failures}"
            )
            device_result["critical_issues"].append(
                f"[POST-VALIDATION] Unable to verify nat remediation due to collection failure"
                f" | Reason: {failures}"
            )
            feature_status = OperationalStatus.ERROR.value
            return device_result, feature_status
        new_nat = build_nat(new_state["data"])

        ok, failures = check_nat(exp_nat, new_nat)

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "protocol": "nat",
            "event_type": "nat_compliance",
            "transport": transport,
            "has_static": bool(exp_nat.get("static", [])),
            "has_dynamic": bool(exp_nat.get("dynamic", [])),
            "has_pat": bool(exp_nat.get("pat")),
            "static_count": len(exp_nat.get("static")),
            "dynamic_count": len(exp_nat.get("dynamic")),
            "inside_interfaces": exp_nat.get("interfaces", {}).get("inside", []),
            "outside_interfaces": exp_nat.get("interfaces", {}).get("outside", []),
            "summary": summary_str,
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }

        if not ok:
            log.error(
                "nat_post_validation_failed",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": "NAT Post Validation Failed",
                },
            )

            device_result["critical_issues"].extend(failures)
            feature_status = OperationalStatus.FAILED_VALIDATION.value
            device_result["status"] = feature_status
        else:
            log.info(
                "nat_post_validation_success",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "NAT Post Validation Successful",
                },
            )
            device_result["actions_taken"].append(
                "NAT Post Validation Successful | " f"{summary_str}"
            )
    return device_result, feature_status
