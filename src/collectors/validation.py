from src.core.enums import CollectionStatus


def validate_collection(device_state, feature_config, transport):
	failures = []
	collection_state = device_state.get("collection_status")
	if collection_state == CollectionStatus.FAILED.value:
		failures.append(
				f"[COLLECTION ERROR] Failed to collect via {transport}"
			)
		return False, failures
	elif collection_state == CollectionStatus.EMPTY.value: 
		failures.append(
				f"[COLLECTION EMPTY] Empty collection via {transport}"
			)
		return False, failures
	elif collection_state == CollectionStatus.STALE.value: 
		failures.append(
				f"[COLLECTION STALE] Stale collection via {transport}"
			)
		return False, failures
	elif collection_state not in {
		CollectionStatus.SUCCESS.value,
		CollectionStatus.PARTIAL.value
	}:
		failures.append(
				f"[COLLECTION STATE UNKNOWN] Unknown collection via {transport}"
			)
		return False, failures

	data = device_state.get("data") or {}
	protocol_name = feature_config.get("context_key")
	required_data = feature_config.get("requires_data", {}).get(transport) or []
	if not required_data:
		failures.append(
				f"[MISSING REQUIRED DATA] | {protocol_name}"
			)
		return False, failures
	for collected_data in required_data:
		grab_data = data.get(collected_data)

		if not grab_data:
			failures.append(
					f"[COLLECTION ERROR] | Missing {collected_data}"
				)

	return len(failures) == 0, failures


def recollect_device_state(sesh, log, collection_method, validate_state, device_result, protocol):
    new_state = collection_method(sesh, log)
    valid, failures = validate_state(new_state)

    if not valid:
        message = (
            f"[POST-VALIDATION] Unable to verify {protocol} remediation due to collection failure"
            f" | Reason: {failures}"
        )
        log.warning(message)
        device_result["critical_issues"].append(message)
        return False, None

    return valid, new_state["data"]
