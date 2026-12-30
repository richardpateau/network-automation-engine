from src.core.enums import StepStatus, OperationalStatus
from src.collectors.netconf.builders import build_ntp
from src.collectors.netconf.collector import collect_netconf_state
from src.collectors.cli.collector import collect_device_state
from src.compliance.services.ntp.check import check_ntp
from src.remediation.services.ntp import configure_ntp
from src.core.settings import DRY_RUN

def compliance_ntp(sesh, device_ip, context, device_state, device_result, log, transport, validate_state):
    feature_status = OperationalStatus.SUCCESS.value
    exp_ntp = context.get("ntp", {})
    act_ntp = build_ntp(device_state)
    ntp_updated = False
    servers = exp_ntp.get("servers", [])
    server_ip = " | ".join(f"{s.get('server_ip')}" for s in servers)
    key_id = " | ".join(f"{s.get('server_id')}" for s in servers)
    authenticated = True
    if exp_ntp:
        ok, failures = check_ntp(exp_ntp, act_ntp)

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "protocol": "ntp",
            "transport": transport,
            "server_ip": server_ip,
            "key_id": key_id,
            "authenticated": authenticated,
            "compliant": ok,
            "failure_count": len(failures),
            "failures": failures,
        }

        if ok:
            log.info(
                "ntp_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "NTP Already Compliant",
                },
            )
            device_result["actions_taken"].append(
                f"NTP Already Compliant | "
                f"Server IP: {server_ip} | Key ID: {key_id} | "
                f"Authenticated: {authenticated}"
            )
        else:
            device_result["initial_issues"].extend(failures)

            log.warning(
                "ntp_drift",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": f"NTP Non-Compliant",
                },
            )

            if DRY_RUN:
                if feature_status == OperationalStatus.SUCCESS.value:
                    feature_status = OperationalStatus.DRY_RUN.value
                device_result["actions_taken"].append(
                    f"[DRY_RUN] Would Configure NTP | "
                    f"Server IP: {server_ip} | Key ID: {key_id} | "
                    f"Authenticated: {authenticated}"
                )
            else:
                result = configure_ntp(sesh, exp_ntp, log)
                summary = result.get("summary")

                if summary:
                    device_result["actions_taken"].append(summary)
                if result.get("status") == OperationalStatus.SUCCESS.value:
                    ntp_updated = True
                else:
                    feature_status = OperationalStatus.FAILED_CONFIG.value
                    device_result["status"] = feature_status
                    device_result["critical_issues"].append(
                        f"Failed To Remediate NTP | "
                        f"Server IP: {server_ip} | Key ID: {key_id} | "
                        f"Authenticated: {authenticated}"
                    )

    if ntp_updated and not DRY_RUN:
        new_state = collect_netconf_state(sesh, log)
        valid, failures = validate_state(new_state)
        if not valid:
            log.warning(
                f"[POST-VALIDATION] Unable to verify ntp remediation due to collection failure"
                f" | Reason: {failures}"
            )
            device_result["critical_issues"].append(
                f"[POST-VALIDATION] Unable to verify ntp remediation due to collection failure"
                f" | Reason: {failures}"
            )
            feature_status = OperationalStatus.ERROR.value
            return device_result, feature_status
        new_ntp = build_ntp(new_state["data"])

        ok, failures = check_ntp(exp_ntp, new_ntp)

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "protocol": "ntp",
            "transport": transport,
            "server_ip": server_ip,
            "key_id": key_id,
            "authenticated": authenticated,
            "compliant": ok,
            "failure_count": len(failures),
            "failures": failures,
        }

        if not ok:
            log.error(
                "ntp_post_validation_failed",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": "NTP Post Validation Failed",
                },
            )
            device_result["critical_issues"].extend(failures)
            feature_status = OperationalStatus.FAILED_VALIDATION.value
            device_result["status"] = feature_status
        else:
            device_result["actions_taken"].append(
                f"NTP Post Validation Successful | "
                f"Server IP: {server_ip} | Key ID: {key_id} | "
                f"Authenticated: {authenticated}"
            )
            log.info(
                "ntp_post_validation_success",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "NTP Post Validation Successful",
                },
            )
    return device_result, feature_status
