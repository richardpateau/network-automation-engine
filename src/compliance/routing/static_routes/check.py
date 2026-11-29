from src.utils.helpers import normalize_to_list

def check_static(expected_static, actual_config):
    failures = []
    expected_list = normalize_to_list(expected_static)
    exp_network = {(e.get("network"), e.get("mask")): e for e in expected_list}
    act_network = {(a.get("network"), a.get("mask")): a for a in actual_config}

    for (add, mask), exp_value in exp_network.items():
        actual = act_network.get((add, mask))
        if not actual:
            failures.append(
                f"(Static Routing) Missing Static Route | "
                f"IP: {add} | Mask: {mask}"
            )
            continue
        if exp_value.get("AD"):
            if actual.get("AD") != exp_value.get("AD"):
                failures.append(
                    f"(Static Routing) AD Mismatch | Expected: {exp_value.get('AD')} | "
                    f"Actual: {actual.get('AD')}"
                )
        if exp_value.get("exit_interface"):
            if actual.get("exit_interface").lower() != exp_value.get("exit_interface").lower():
                failures.append(
                    f"(Static Routing) Exit Interface Mismatch | Expected: "
                    f"{exp_value.get('exit_interface').lower()} | Actual: {actual.get('exit_interface').lower()}"
                )
        if exp_value.get("next_hop"):
            if actual.get("next_hop").lower() != exp_value.get("next_hop").lower():
                failures.append(
                    f"(Static Routing) Next Hop Mismatch | Expected: "
                    f"{exp_value.get('next_hop').lower()} | Actual: {actual.get('next_hop').lower()}"
                )
    return len(failures) == 0, failures


def check_extra_static(expected, actual):
    failures = []
    exp_network = {(e.get("network"), e.get("mask")): e for e in expected}
    act_network = {(a.get("network"), a.get("mask")): a for a in actual}

    extra_net = act_network.keys() - exp_network.keys()

    if extra_net:
        for (add, mask) in extra_net:
            if add == "0.0.0.0":
                continue
        failures.append(
            f"(Static Routing) Drift: Unexpected Static IP | "
            f"IP: {add} | Mask: {mask}"
        )
    return len(failures) == 0, failures
