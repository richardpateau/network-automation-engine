import xmltodict
from ncclient import xml_
from src.core.enums import CollectionStatus

def collect_netconf_state(netconf, log):
    SYNC_RPC = '<sync-from xmlns="http://cisco.com/yang/cisco-ia"/>'
    netconf_state = {
        "collection_status": CollectionStatus.FAILED.value,
        "transport": "NETCONF",
        "errors": [],
        "data": {
            "native_netconf": {}
        }, 
    }

    filter_xml = """
    <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"/>
    """
    sync_successful = False 
    try:
        try:
            sync_response = netconf.session.dispatch(xml_.to_ele(SYNC_RPC))
            sync_successful = sync_response.ok 

            if not sync_successful: 
                netconf_state["errors"].append("Sync-from RPC unsuccessful")
                log.warning(netconf_state["errors"])
        except Exception as e:
            log.warning(f"cisco-ia sync-from failed, continuing with possibly stale data | {e}")
             
            netconf_state["errors"].append(f"Cisco sync-from RPC failed | {e}") 

        response = netconf.session.get_config(
            source="running",
            filter=("subtree", filter_xml)
        )
        if response.ok:
            parsed = xmltodict.parse(response.data_xml)
            data = parsed.get("data") or parsed.get("rpc-reply", {}).get("data") or {}
            netconf_state["data"]["native_netconf"] = data.get("native") or {}
            if not netconf_state["data"]["native_netconf"]: 
                netconf_state["collection_status"] = CollectionStatus.EMPTY.value
                netconf_state["errors"].append("No XML native tree found")
            elif not sync_successful:
                netconf_state["collection_status"] = CollectionStatus.STALE.value
            else:
                netconf_state["collection_status"] = CollectionStatus.SUCCESS.value 
        else:
            netconf_state["collection_status"] = CollectionStatus.FAILED.value
            netconf_state["errors"].append("NETCONF get_config unsuccessful")

            log.error(netconf_state["errors"][-1])
            
    except Exception as e:

        log.error(
            f"NETCONF collection failed | {e}"
        )
        netconf_state["errors"].append(f"Try/Exception Error | {str(e)}")

    return netconf_state