from src.collectors.validation import recollect_device_state
from src.core.enums import StepStatus, OperationalStatus
from src.collectors.cli.builders import build_syslog_netmiko
from src.collectors.netconf.builders import build_syslog_netconf
from src.collectors.cli.collector import collect_device_state
from src.collectors.netconf.collector import collect_netconf_state
from src.compliance.services.syslog.check import check_syslog
from src.remediation.services.syslog import (
    configure_syslog_netconf,
    configure_syslog_netmiko,
)
from src.core.settings import DRY_RUN


def compliance_syslog(sesh, device_ip, context, device_state, device_result, log, transport, validate_state):
    feature_status = OperationalStatus.SUCCESS.value
    exp_syslog = context.get("syslog", {})

    if transport == "NETCONF":
        act_syslog = build_syslog_netconf(device_state)
    elif transport == "NETMIKO":
        act_syslog = build_syslog_netmiko(device_state)
    else:
        raise ValueError(f"Unsupported Transport Method: {transport}")
    syslog_updated = False

    syslog_log = []

    if exp_syslog.get("facility"):
        syslog_log.append(f"Facility: {exp_syslog.get('facility', '')}")
    if exp_syslog.get("hosts"):
        for h in exp_syslog.get("hosts", []):
            syslog_log.append(f"Hosts: {h}")
    if exp_syslog.get("source_interface"):
        syslog_log.append(f"Source Interface: {exp_syslog.get('source_interface', '')}")
    if "timestamps" in exp_syslog:
        syslog_log.append(
            f"Service Timestamps (msec): {exp_syslog.get('timestamps', False)}"
        )
    if exp_syslog.get("trap_level"):
        syslog_log.append(f"Severity: {exp_syslog.get('trap_level', '')}")
    syslog_str = " | ".join(syslog_log) or "Syslog Configuration Empty"

    if exp_syslog:
        ok, failures = check_syslog(exp_syslog, act_syslog, transport)

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "event_type": "compliance_syslog",
            "protocol": "syslog",
            "transport": transport,
            "host_count": len(exp_syslog.get("hosts", [])),
            "hosts": [h for h in exp_syslog.get("hosts", [])],
            "facility": exp_syslog.get("facility", ""),
            "source_interface": exp_syslog.get("source_interface", ""),
            "service_timestamps": exp_syslog.get("timestamps", False),
            "severity": exp_syslog.get("trap_level", ""),
            "summary": syslog_str,
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }

        if ok:
            log.info(
                "syslog_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "Syslog Configuration Already Compliant",
                },
            )
            device_result["actions_taken"].append(
                "Syslog Configuration Already Compliant | " f"{syslog_str}"
            )
        else:
            log.warning(
                "syslog_non_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": "Syslog Configuration Non-Compliant",
                },
            )
            device_result["initial_issues"].extend(failures)

            if DRY_RUN:
                if feature_status == OperationalStatus.SUCCESS.value:
                    feature_status = OperationalStatus.DRY_RUN.value
                device_result["actions_taken"].append(
                    f"[DRY_RUN] Would Configure Syslog | {syslog_str}"
                )
            else:
                if transport == "NETCONF":
                    result = configure_syslog_netconf(sesh, exp_syslog, device_ip, transport, act_syslog, log)
                elif transport == "NETMIKO":
                    result = configure_syslog_netmiko(sesh, exp_syslog, device_ip, transport, act_syslog, log)

                summary = result.get("summary")
                if summary:
                    device_result["actions_taken"].append(summary)
                if result.get("status") == OperationalStatus.SUCCESS.value:
                    syslog_updated = True
                else:
                    feature_status = OperationalStatus.FAILED_CONFIG.value
                    device_result["status"] = feature_status
                    device_result["critical_issues"].append(
                        f"Failed To Remediate Syslog | {syslog_str}"
                    )

    if syslog_updated and not DRY_RUN:
        if transport == "NETCONF":
            valid, new_state_data = recollect_device_state(
                sesh, log, collect_netconf_state, validate_state, device_result, "syslog"
            )
            if not valid:
                return device_result, OperationalStatus.ERROR.value

            new_syslog = build_syslog_netconf(new_state_data)
        elif transport == "NETMIKO":
            valid, new_state_data = recollect_device_state(
                sesh, log, collect_device_state, validate_state, device_result, "syslog"
            )
            if not valid:
                return device_result, OperationalStatus.ERROR.value

            new_syslog = build_syslog_netmiko(new_state_data)

        ok, failures = check_syslog(exp_syslog, new_syslog, transport)

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "protocol": "syslog",
            "transport": transport,
            "event_type": "compliance_syslog",
            "host_count": len(exp_syslog.get("hosts", [])),
            "hosts": [h for h in exp_syslog.get("hosts", [])],
            "facility": exp_syslog.get("facility", ""),
            "source_interface": exp_syslog.get("source_interface", ""),
            "service_timestamps": exp_syslog.get("timestamps", False),
            "severity": exp_syslog.get("trap_level", ""),
            "summary": syslog_str,
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }

        if not ok:
            log.error(
                "syslog_post_validation_failed",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": "Syslog Configuration Post Validation Failed",
                },
            )
            device_result["critical_issues"].extend(failures)
            feature_status = OperationalStatus.FAILED_VALIDATION.value
            device_result["status"] = feature_status
        else:
            log.info(
                "syslog_post_validation_success",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "Syslog Configuration Post Validation Successful",
                },
            )
            device_result["actions_taken"].append(
                "Syslog Configuration Post Validation Successful | " f"{syslog_str}"
            )
    return device_result, feature_status
