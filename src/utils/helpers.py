import re
from src.core.enums import CollectionStatus


def safe_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def normalize_to_list(value):
    if not value:
        return []
    return [value] if isinstance(value, dict) else value


def is_ip_address(value):
    return bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", value))


def collect_commands(conn, command, genie, expected_output):
    output = expected_output()
    error = None
    status = False
    try:
        command_push = conn.send_command(command, use_genie=genie)
        if not command_push:
            error = f"Collection failed | {command} | Genie: {genie}"
        elif not isinstance(command_push, expected_output):
            error = (f"Collection failed | wrong format | Expected: "
					 f"{expected_output.__name__} | Received: {type(
						 command_push).__name__}")
        else:
            output = command_push
            status = True
    except Exception as e:
        error = f"Try/Exception Handling | {command} | Genie {genie} | {e}"

    return output, status, error


def restconf_get(session, base_url, url_path):
    error = None
    output = {}
    status = CollectionStatus.FAILED.value
    try:
        response = session.get(f"{base_url}/{url_path}", timeout=120)

        response.raise_for_status()

        if response.status_code == 204:
            status = CollectionStatus.EMPTY.value
        elif response.status_code == 200:
            data = response.json()
            if data == {}:
                status = CollectionStatus.EMPTY.value
            elif isinstance(data, dict):
                status = CollectionStatus.SUCCESS.value
                output = data
            else:
                status = CollectionStatus.FAILED.value
                error = f"RESTCONF Error: Invalid Format"
        else:
            error = (f"ERROR | {base_url}/{url_path} | Status Code: "
					 f"{response.status_code}")
            status = CollectionStatus.FAILED.value
    except requests.exceptions.HTTPError as e:
        error = (f"RESTCONF HTTP error: {e} | URL: {base_url}/{url_path}")
        status = CollectionStatus.FAILED.value
    except requests.exceptions.RequestException as e:
        error = (f"RESTCONF request failed: {e} | URL: {base_url}/{url_path}")
        status = CollectionStatus.FAILED.value
    return output, status, error
