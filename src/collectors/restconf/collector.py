from src.utils.helpers import restconf_get 
from src.core.enums import CollectionStatus

def collect_restconf_state(restconf, log):
    session = restconf.session
    base_url = restconf.base_url

    restconf_dict = {
            "collection_status": CollectionStatus.FAILED.value,
            "transport": "RESTCONF",
            "errors": [],
            "data": {},
        }
    feature_collect_status = {}
    restconf_dict["feature_collect_status"] = feature_collect_status

    # Interface
    interface_output, interface_status, interface_error = restconf_get(
            session, base_url, "Cisco-IOS-XE-native:native/interface"
        )
    restconf_dict["data"]["interface_restconf"] = interface_output
    feature_collect_status["interface_restconf"] = interface_status
    if interface_error:
        restconf_dict["errors"].append(interface_error)
    #OSPF 
    ospf_output, ospf_status, ospf_error = restconf_get(
            session, base_url, "Cisco-IOS-XE-native:native/router"
        )
    restconf_dict["data"]["ospf_restconf"] = ospf_output
    feature_collect_status["ospf_restconf"] = ospf_status
    if ospf_error:
        restconf_dict["errors"].append(ospf_error)
    empty_features = []
    failed_features = []
    unknown_features = []
    successful_features = []
    for feature, value in restconf_dict["feature_collect_status"].items():
        if value == CollectionStatus.FAILED.value:
            failed_features.append(feature)
        elif value == CollectionStatus.EMPTY.value:
            empty_features.append(feature)
        elif value != CollectionStatus.SUCCESS.value: 
            unknown_features.append(feature)
        else:
            successful_features.append(feature)
    
    total_features = len(feature_collect_status)
    total_empty = len(empty_features)
    total_unsuccessful = len(failed_features) + len(unknown_features)

    if total_features - total_unsuccessful == 0:
        log.error(
                f"[FAILED or UNKNOWN] to collect via RESTCONF | {failed_features}"
            )   
        restconf_dict["collection_status"] = CollectionStatus.FAILED.value
    elif total_unsuccessful >= 1: 
        log.warning(
                f"[PARTIAL FAILURE or UNKNOWN] to collect RESTCONF | {failed_features}"
            )
        restconf_dict["collection_status"] = CollectionStatus.PARTIAL.value
    elif total_empty >= 1:
        if total_features - total_empty == 0:
            log.warning(
                    f"[EMPTY] RESTCONF Collection | {empty_features}"
                )
            restconf_dict["collection_status"] = CollectionStatus.EMPTY.value
        else:
            log.warning(
                    f"[PARTIAL EMPTY] Collection | {empty_features}"
                )
            restconf_dict["collection_status"] = CollectionStatus.SUCCESS.value
    else:
        log.info(
                f"RESTCONF Collection Successful"
            )
        restconf_dict["collection_status"] = CollectionStatus.SUCCESS.value
        
    return restconf_dict 

