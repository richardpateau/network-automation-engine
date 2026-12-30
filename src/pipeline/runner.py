from functools import partial

from src.pipeline.resolver import resolve_pipeline
from src.core.enums import OperationalStatus
from src.collectors.validation import validate_collection


def has_expected_config(feature, context):

    value = context.get(feature)
    if value is None:
        return False 

    if feature in {
        "vlans",
        "access_ports",
        "trunk_ports",
        "roas",
        "hsrp",
        "ospf",
        "static_routes",
    }:
        return bool(value)

    if feature == "interfaces":
        return any(
            bool(item.get("description"))
            or item.get("should_be_up") not in ("", None)
            or any(item.get("stp", {}).values())
            for item in (value or [])
        )

    if feature == "etherchannel":
        return bool(value.get("enabled")) or bool(value.get("groups"))

    if feature == "stp":
        return bool(value.get("mode")) or bool(value.get("vlan_priorities"))

    if feature == "nat":
        return any([
            bool(value.get("dynamic")),
            bool(value.get("static")),
            bool(value.get("pat")),
            bool(value.get("interfaces", {}).get("inside")),
            bool(value.get("interfaces", {}).get("outside")),
        ])

    if feature == "dhcp_snooping":
        return any([
            bool(value.get("enabled_vlans")),
            bool(value.get("interfaces")),
            bool(value.get("option82")),
        ])

    if feature == "dai":
        return any([
            bool(value.get("enabled_vlans")),
            bool(value.get("interfaces")),
            bool(value.get("log_buffer")),
        ])

    if feature == "port_security":
        return bool(value.get("interfaces"))

    if feature == "dhcp":
        return any([
            bool(value.get("excluded_addresses")),
            bool(value.get("pools")),
            bool(value.get("helper", {}).get("interfaces")),
        ])

    if feature == "ntp":
        return bool(value.get("keys")) or bool(value.get("servers"))

    if feature == "snmp":
        return any([
            bool(value.get("communities")),
            bool(value.get("hosts")),
            bool(value.get("traps")),
            bool(value.get("location")),
            bool(value.get("contact")),
        ])

    if feature == "syslog":
        return any([
            bool(value.get("hosts")),
            bool(value.get("facility")),
            bool(value.get("trap_level")),
            bool(value.get("source_interface")),
            bool(value.get("timestamps")),
        ])

    if feature == "cdp":
        return any([
            bool(value.get("enabled")),
            bool(value.get("timer")),
            bool(value.get("holdtime")),
            bool(value.get("interfaces")),
        ])

    return bool(value)


def run_pipeline(
    pipeline,
    context,
    session,
    device_state,
    device_result,
    log,
    device_ip,
    transport,
    device_role
):
    order = resolve_pipeline(pipeline)

    compliance_outcome = {}
    device_result["compliance_outcome"] = compliance_outcome

    if context is None:
        context = {}

    device_role = str(device_role).lower().strip()

    for feature in order:
        compliance_outcome[feature] = "SKIPPED"
        feature_config = pipeline[feature]
        context_key = feature_config.get("context_key", feature)

        allowed_roles = feature_config.get("device_roles")

        if not has_expected_config(context_key, context):
            log.debug(
                "Skipping feature | %s | No expected configuration",
                feature
            )
            continue

        if allowed_roles:
            if device_role not in allowed_roles:
                log.debug(
                    "Skipping feature | %s | Device role '%s' not in allowed roles %s",
                    feature,
                    device_role,
                    allowed_roles
                )
                continue
        dependencies = feature_config["depends_on"]
        for dependency in dependencies: 
            if compliance_outcome[dependency] in {
                "FAILED",
                "BLOCKED", 
                "UNKNOWN"
            }:
                compliance_outcome[feature] = "BLOCKED"
                log.warning(
                        "Blocking Feature | %s | Dependency %s has status %s",
                        feature,
                        dependency,
                        compliance_outcome[dependency]
                    )
                break 
        if compliance_outcome[feature] == "BLOCKED":
            continue 

        validate_state = partial(
            validate_collection, feature_config=feature_config, transport=transport
        )
        valid, failures = validate_state(device_state)
        if not valid:
            log.warning(
                    f"[COLLECTION] Skipping feature due to collection error | {feature}"
                    f" | Reason: {failures}"
                )
            device_result["critical_issues"].append(
                    f"[COLLECTION] Skipping feature due to collection error | {feature}"
                    f" | Reason: {failures}"
                )
            compliance_outcome[feature] = "BLOCKED"
            continue

        compliance_function = feature_config["function"]

        try:
            _, status = compliance_function(
                session,
                device_ip,
                context,
                device_state["data"],
                device_result,
                log,
                transport,
                validate_state,
            )
            if status in {
                OperationalStatus.FAILED_CONFIG.value,
                OperationalStatus.FAILED_VALIDATION.value,
                OperationalStatus.ERROR.value
            }:
                compliance_outcome[feature] = "FAILED"
            elif status == OperationalStatus.SUCCESS.value: 
                compliance_outcome[feature] = "SUCCESS"
            elif status == OperationalStatus.DRY_RUN.value:
                compliance_outcome[feature] = "DRY_RUN"
            else: 
                compliance_outcome[feature] = "UNKNOWN"

        except Exception as e:
            log.exception(
                "Pipeline failed | %s | %s",
                feature,
                e
            )

            device_result["critical_issues"].append(
                f"{feature} pipeline failure"
            )
            compliance_outcome[feature] = "FAILED"

    return device_result
