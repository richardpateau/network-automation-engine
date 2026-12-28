# Switching
from src.compliance.switching.vlan.compliance import compliance_vlans
from src.compliance.switching.interface.compliance import compliance_interface
from src.compliance.switching.access.compliance import compliance_access
from src.compliance.switching.trunk.compliance import compliance_trunk
from src.compliance.switching.etherchannel.compliance import compliance_etherchannel
from src.compliance.switching.stp.compliance import (
    compliance_stp_global,
    compliance_stp_interfaces,
)

# Routing
from src.compliance.routing.roas.compliance import compliance_roas
from src.compliance.routing.hsrp.compliance import compliance_hsrp
from src.compliance.routing.ospf.compliance import compliance_ospf
from src.compliance.routing.static_routes.compliance import compliance_static
from src.compliance.routing.nat.compliance import compliance_nat

# Security
from src.compliance.security.dhcp_snooping.compliance import compliance_snooping
from src.compliance.security.dai.complaince import compliance_dai
from src.compliance.security.port_security.compliance import compliance_port_security

# Services
from src.compliance.services.cdp.compliance import compliance_cdp
from src.compliance.services.dhcp.compliance import compliance_dhcp
from src.compliance.services.ntp.compliance import compliance_ntp
from src.compliance.services.snmp.compliance import compliance_snmp
from src.compliance.services.syslog.compliance import compliance_syslog
PIPELINE = {

    "vlans": {
        "function": compliance_vlans,
        "depends_on": [],
        "context_key": "vlans",
    	"transport": "NETMIKO",
        "device_roles": ["access_switch", "core_switch"],
        "requires_data": {
            "NETMIKO": ["vlans"]
        }
    },

    "interfaces": {
        "function": compliance_interface,
        "depends_on": ["vlans"],
        "context_key": "interfaces",
    	"transport": "NETMIKO",
        "device_roles": ["access_switch", "core_switch"],
        "requires_data": {
            "NETMIKO": ["interfaces"]
        }
    },

    "access_ports": {
        "function": compliance_access,
        "depends_on": ["vlans", "interfaces"],
        "context_key": "access_ports",
    	"transport": "NETMIKO",
        "device_roles": ["access_switch", "core_switch"],
        "requires_data": {
            "NETMIKO": ["switchports"]
        }
    },

    "trunk_ports": {
        "function": compliance_trunk,
        "depends_on": ["vlans", "interfaces"],
        "context_key": "trunk_ports",
    	"transport": "NETMIKO",
        "requires_data": {
            "NETMIKO": ["switchports"]
        }
    },

    "etherchannel": {
        "function": compliance_etherchannel,
        "depends_on": [
            "vlans",
            "interfaces",
            "trunk_ports"
        ],
        "context_key": "etherchannel",
    	"transport": "NETMIKO",
        "device_roles": ["access_switch", "core_switch"],
        "requires_data": {
            "NETMIKO": ["running_config"]
        }
    },

    "stp": {
        "function": compliance_stp_global,
        "depends_on": [
            "vlans",
            "etherchannel"
        ],
        "context_key": "stp",
    	"transport": "NETMIKO",
        "device_roles": ["access_switch", "core_switch"],
         "requires_data": {
            "NETMIKO": ["stp"]
        }
    },

    "stp_interfaces": {
        "function": compliance_stp_interfaces,
        "depends_on": [
            "vlans",
            "etherchannel"
        ],
        "context_key": "interfaces",
    	"transport": "NETMIKO",
        "device_roles": ["access_switch", "core_switch"],
        "requires_data": {
            "NETMIKO": ["running_config"]
        }
    },


    "roas": {
        "function": compliance_roas,
        "depends_on": [
            "vlans",
            "interfaces"
        ],
        "context_key": "roas",
    	"transport": "RESTCONF",
        "device_roles": ["edge_router"],
        "requires_data": {
            "RESTCONF": ["interface_restconf"]
        }
    },

    "hsrp": {
        "function": compliance_hsrp,
        "depends_on": [
            "roas"
        ],
        "context_key": "hsrp",
    	"transport": "NETCONF",
        "device_roles": ["edge_router"],
        "requires_data": {
            "NETCONF": ["native_netconf"]
        }
    },

    "ospf": {
        "function": compliance_ospf,
        "depends_on": [
            "roas"
        ],
        "context_key": "ospf",
    	"transport": "RESTCONF",
        "device_roles": ["edge_router"],
        "requires_data": {
            "RESTCONF": ["ospf_restconf"]
        }
    },

    "static_routes": {
        "function": compliance_static,
        "depends_on": [
            "interfaces"
        ],
        "context_key": "static_routes",
    	"transport": "NETCONF",
        "device_roles": ["edge_router"],
        "requires_data": {
            "NETCONF": ["native_netconf"]
        }
    },

    "nat": {
        "function": compliance_nat,
        "depends_on": [
            "interfaces",
            "roas"
        ],
        "context_key": "nat",
    	"transport": "NETCONF",
        "device_roles": ["edge_router"],
        "requires_data": {
            "NETCONF": ["native_netconf"]
        }
    },


    "dhcp_snooping": {
        "function": compliance_snooping,
        "depends_on": [
            "vlans",
            "access_ports",
            "trunk_ports"
        ],
        "context_key": "dhcp_snooping",
    	"transport": "NETMIKO",
        "requires_data": {
            "NETMIKO": ["running_config"]
        }
    },

    "dai": {
        "function": compliance_dai,
        "depends_on": [
            "dhcp_snooping"
        ],
        "context_key": "dai",
    	"transport": "NETMIKO",
        "requires_data": {
            "NETMIKO": ["running_config", "dai_interfaces"]
        }
    },

    "port_security": {
        "function": compliance_port_security,
        "depends_on": [
            "access_ports"
        ], 
        "context_key": "port_security",
    	"transport": "NETMIKO",
        "requires_data": {
            "NETMIKO": ["running_config"]
        }
    },


    "dhcp": {
        "function": compliance_dhcp,
        "depends_on": [
            "interfaces",
            "roas"
        ],
        "context_key": "dhcp",
    	"transport": "NETCONF",
        "requires_data": {
            "NETCONF": ["native_netconf"]
        }
    },

    "ntp": {
        "function": compliance_ntp,
        "depends_on": [
            "interfaces"
        ],
        "context_key": "ntp",
    	"transport": "NETCONF",
        "device_roles": ["edge_router"],
        "requires_data": {
            "NETCONF": ["native_netconf"]
        }
    },

    "snmp": {
        "function": compliance_snmp,
        "depends_on": [
            "interfaces"
        ],
        "context_key": "snmp",
        "requires_data": {
            "NETCONF": ["native_netconf"],
            "NETMIKO": ["running_config"]
        }
    },

    "syslog": {
        "function": compliance_syslog,
        "depends_on": [
            "interfaces"
        ],
        "context_key": "syslog",
        "requires_data": {
            "NETMIKO": ["syslog", "running_config"],
            "NETCONF": ["native_netconf"]
        }
    },
	"cdp": {
		    "function": compliance_cdp,
		    "depends_on": [
		        "interfaces"
		    ],
		   	"context_key": "cdp",
            "requires_data": {
            "NETMIKO": ["cdp", "cdp_interface"],
            "NETCONF": ["native_netconf"]
            }
		},
			

}