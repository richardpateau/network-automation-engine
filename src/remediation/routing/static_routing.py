import logging
import re
from src.core.settings import DRY_RUN
from src.core.enums import StepStatus, OperationalStatus
from src.remediation.template_env import template_env
from src.utils.helpers import normalize_to_list
from ncclient import manager, xml_


def configure_static(session, device_ip, static_data, transport, act_static, log):
    static_log = " | ".join(
        f"Network Address: {s.get('network')} | Mask: {s.get('mask')} | "
        f"AD: {s.get('AD', 'N/A')} | Exit Interface : {s.get('exit_interface', 'N/A')} | "
        f"Next Hop IP: {s.get('next_hop', 'N/A')}"
        for s in normalize_to_list(static_data)
    )
    try:
        temp_recursive = template_env.get_template("recursive_route.j2")
        temp_exit_int = template_env.get_template("directly_connected_route.j2")
        temp_full = template_env.get_template("fully_specified_route.j2")
        save_rpc = '<save-config xmlns="http://cisco.com/yang/cisco-ia"/>'
        templates = {
            "recursive": temp_recursive,
            "directly_connected": temp_exit_int,
            "fully_specified": temp_full
        }

        if DRY_RUN:
            return {
                "status": OperationalStatus.DRY_RUN.value,
                "summary": (
                    f"[DRY_RUN] Would Configure Static Routes | "
                    f"{static_log} | Transport: {transport}"
                )
            }


        for s in normalize_to_list(static_data):
            template = templates.get(s.get("route_type"))
            if not template:
                raise ValueError(
                    f"Unsupported static route type: {s.get('route_type')}"
                )
            commands = template.render(**s)

            session.session.edit_config(
                target="running",
                config=commands
            )

        session.session.dispatch(xml_.to_ele(save_rpc))

        log.info(
            "static_config",
            extra={
                "device_ip": device_ip,
                "component": "static_automation",
                "event_type": "static_config",
                "transport": transport,
                "status": StepStatus.SUCCESS.value,
                "detail": (
                    f"Static Routes Configuration Successful | "
                    f"{static_log} | Transport: NETCONF"
                )
            }

        )
        return {
            "status": OperationalStatus.SUCCESS.value,
            "summary": (
                f"Static Route Configuration Successful | "
                f"{static_log} | Transport: NETCONF"
            )
        }

    except Exception as e:
        log.exception(
            "static_config",
            extra={
                "device_ip": device_ip,
                "component": "static_automation",
                "event_type": "static_config",
                "transport": transport,
                "status": StepStatus.ERROR.value,
                "error": str(e),
                "detail": (f"Try/Exception Error | Static Route Configuration | "
                           f"{static_log} | Transport: NETCONF | "
                           f"Error: {str(e)}"
                           )
            }

        )
        return {
            "status": OperationalStatus.ERROR.value,
            "summary": (
                f"Try/Exception Error | Static Route Configuration | "
                f"{static_log} | Transport: NETCONF | "
                f"Error: {str(e)}"
            ),
            "error": str(e)
        }

def delete_extra_static(session, device_ip, transport, act_static, log):
    template = template_env.get_template("delete_static_route.j2")
    static_log = " | ".join(
        f"Network Address: {s.get('network')} | Mask: {s.get('mask')} | "
        f"AD: {s.get('AD', 'N/A')} | Exit Interface : {s.get('exit_interface', 'N/A')} | "
        f"Next Hop IP: {s.get('next_hop', 'N/A')}"
        for s in act_static
    )
    try:
        if act_static:
            for a in act_static:
                network = a.get("network", "")
                mask = a.get("mask")
                if network.strip() == "0.0.0.0":
                    continue
                commands = template.render(
                    network=network,
                    mask=mask
                )

                session.session.edit_config(
                    target="running",
                    config=commands
                )
    except Exception as e:
        log.exception(
            "static_config",
            extra={
                "device_ip": device_ip,
                "component": "static_automation",
                "event_type": "static_config",
                "transport": transport,
                "status": StepStatus.ERROR.value,
                "error": str(e),
                "detail": (f"Try/Exception Error | Static Route Configuration | "
                           f"{static_log} | Transport: NETCONF | "
                           f"Error: {str(e)}"
                           )
            }

        )