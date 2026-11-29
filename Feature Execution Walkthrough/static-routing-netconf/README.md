# Static Routing Compliance & NETCONF Remediation

## Overview

In enterprise routing, a misconfigured static route is not a cosmetic drift it is a forwarding blackhole or a routing loop. A wrong next-hop silently drops traffic; a missing route strands a subnet; a rogue route can intercept traffic intended for an authorized path. Unlike protocols that can be "observed and logged," static routes must be **exactly right** on every hop, and the only way to guarantee that at scale is to treat the routing table as a declarative contract.

The **Static Routing Compliance & NETCONF Remediation** module is a production-grade, closed-loop automation engine built specifically for this failure class. It is the portfolio's most template-rich module: four dedicated YANG XML templates (`delete_static_route.j2`, `directly_connected_route.j2`, `fully_specified_route.j2`, `recursive_route.j2`) dispatch the three Cisco IOS-XE static route types plus the rogue-route purge. It is also the only module that runs a **two-phase clean-slate reconciliation** first `delete_extra_static()` wipes every non-default route on the device, then `configure_static()` re-deploys the NetBox-authorized set guaranteeing that no stale or rogue forwarding entry survives the run.

Because static routes are keyed by `(network, mask)` and the default route `0.0.0.0/0` is almost always present but rarely managed by NetBox, the engine introduces a **default-route whitelist** (`if add == "0.0.0.0": continue`) so the purge never takes down the uplink. The compliance diff is a two-tier evaluation: `check_extra_static()` isolates rogue prefixes into `critical_issues`, while `check_static()` validates AD, exit interface, and next-hop parity for every authorized route.

### Core Engineering Objectives
- **Declarative Baseline via Config Context:** Establish NetBox Config Contexts as the single source of truth for destination network, mask, route type, next-hop, egress interface, administrative distance, and route name.
- **Model-Driven Collection (NETCONF/XML):** Query `/Cisco-IOS-XE-native:native/ip/route` over SSH via `ncclient`, parsing the `<ip-route-interface-forwarding-list>` container with `xmltodict` eliminating the regex fragility of `show ip route` scraping.
- **Three-Route-Type Classifier:** `build_static()` dispatches on `fwd` (IP vs interface) and `interface-next-hop` presence to emit `recursive`, `directly_connected`, or `fully_specified` records with correct AD, mask, and name.
- **Two-Phase Clean-Slate Reconciliation:** `delete_extra_static()` wipes every non-default route via `nc:operation="remove"`, then `configure_static()` re-deploys the authorized set the only module in the portfolio that actively *replaces* the entire non-default table rather than surgically editing it.
- **Default-Route Whitelist:** `0.0.0.0/0` is explicitly excluded from rogue detection so the uplink gateway is never purged, even when absent from the NetBox contract.
- **Closed-Loop Verification:** Re-issue the NETCONF `<get-config>`, re-run `build_static()` + `check_static()` against fresh operational state, and assert each route is actually in the forwarding table before marking success.
- **Enterprise Observability:** Stream severity-coded JSON to Splunk via HEC, with the documented orchestrator-vs-handler schema asymmetry (`protocol`/`ad`/`summary` vs handler-only fields) made explicit.
- **CI/CD Readiness:** Validate the state machine with 32 offline Pytest cases (25 builder + 7 compliance); static routing is NETCONF-only, so unlike SNMP/Syslog/STP the compliance suite is *not* transport-parametrized.

---

## Architecture

The Static Routes module follows the project's Source-of-Truth-driven architecture, with a four-template NETCONF remediation path unique to this module:

| Component | Responsibility |
|---|---|
| **NetBox (Config Contexts)** | Supplies expected static routes with `route_type`, `network`, `mask`, `next_hop`, `interface`, `AD`, and `name`. |
| **NETCONF Collector** | `collect_netconf_state()` GETs the native IP/route YANG tree over SSH, deserializing XML with `xmltodict`. |
| **Static Builder** | `build_static()` traverses `<ip-route-interface-forwarding-list>`, dispatches on `fwd`/`interface-next-hop`, and emits a normalized `[{AD, network, mask, next_hop, exit_interface, name}]` list. |
| **Compliance Checker** | `check_extra_static()` runs the rogue-route set-diff with default-route whitelist; `check_static()` runs the per-route AD/exit/next-hop parity diff. |
| **Remediation Engine** | `delete_extra_static()` renders `delete_static_route.j2` (`nc:operation="remove"`) per non-default prefix; `configure_static()` dispatches to one of three route-type templates and issues a `<save-config>` RPC. |
| **Post-Validation** | Re-GETs the route container, re-builds, re-checks, and confirms each authorized route is live in the forwarding table. |

## Topology 

![NetBox Config Context Static Routes HQ-EDGE-1](screenshots/topology.png)

## End to End Live Execution 

https://github.com/user-attachments/assets/46f3f60b-5ee5-40c9-ab11-0109b210c0c2

### Table of Contents

- [1. Intended State: NetBox Source of Truth (Static Routes & Route Types)](#1-intended-state-netbox-source-of-truth-static-routes--route-types)
- [2. Live Device State Collection & NETCONF Parsing (Static Routes)](#2-live-device-state-collection--netconf-parsing-static-routes)
- [3. Static Routing Compliance Diff Engine & Drift Detection](#3-static-routing-compliance-diff-engine--drift-detection)
- [4. Configuration Remediation](#4-configuration-remediation)
- [5. Safe Change Management: Dry-Run Mode](#5-safe-change-management-dry-run-mode)
- [6. Post-Remediation Validation & Physical Device Proof](#6-post-remediation-validation--physical-device-proof)
- [7. Audit Logging & Splunk Telemetry Pipeline (Static Routes via NETCONF)](#7-audit-logging--splunk-telemetry-pipeline-static-routes-via-netconf)
- [8. Automated Unit Testing & CI/CD Validation (Static Routes via NETCONF)](#8-automated-unit-testing--cicd-validation-static-routes-via-netconf)

## 1. Intended State: NetBox Source of Truth (Static Routes & Route Types)

In enterprise routing, static routing must be managed with strict precision. Improperly defined static routes such as using directly connected routes on broadcast multi-access segments, missing route names, or incorrect administrative distances cause severe routing loops, excessive ARP table bloat, and forwarding blackholes.

To enforce deterministic forwarding paths, the automation engine establishes **NetBox** as the single authoritative Source of Truth (SoT). The static routing baseline is declared as structured JSON within **NetBox Config Contexts** (`dcim/devices/<id>/config-context/`).

The architecture models and validates all three primary Cisco IOS-XE static route types:
1. **Fully Specified Static Route:** Defines both an egress interface and next-hop IP address (best practice on multi-access broadcast Ethernet links).
2. **Recursive Static Route:** Defines next-hop IP address only, resolving egress via recursive routing table lookup.
3. **Directly Connected Static Route:** Defines outgoing egress interface only (best practice on point-to-point topologies).

---

### 1. Declaring Static Routing Baseline in NetBox Config Context

On edge router `HQ-EDGE-1` (`192.168.255.10`), three static routes are declared representing distinct forwarding behaviors:

![NetBox Config Context Static Routes HQ-EDGE-1](screenshots/netbox-config-context.png)

```json
{
  "static_routes": [
    {
      "administrative_distance": 1,
      "interface": "GigabitEthernet1.10",
      "mask": "255.255.255.0",
      "name": "ROUTE-TO-REMOTE-LAN",
      "network": "10.20.20.0",
      "next_hop": "192.168.10.2",
      "route_type": "fully_specified"
    },
    {
      "administrative_distance": 1,
      "interface": "",
      "mask": "255.255.255.0",
      "name": "ROUTE-TO-CHICAGO",
      "network": "10.30.30.0",
      "next_hop": "172.16.0.2",
      "route_type": "recursive"
    },
    {
      "administrative_distance": 1,
      "interface": "GigabitEthernet2",
      "mask": "255.255.255.0",
      "name": "ROUTE-TO-BRANCH",
      "network": "10.40.40.0",
      "next_hop": "",
      "route_type": "directly_connected"
    }
  ]
}
```
---

### Route Classification & Architectural Specification

| Destination Network | Subnet Mask | Route Type | Next-Hop IP | Egress Interface | Route Name (`name`) | AD | Architectural Purpose |
| :--- | :---: | :---: | :---: | :---: | :--- | :---: | :--- |
| **`10.20.20.0`** | `255.255.255.0` | `fully_specified` | `192.168.10.2` | `GigabitEthernet1.10` | `ROUTE-TO-REMOTE-LAN` | `1` | **Multi-Access Broadcast Route:** Prevents router ARP flooding by explicitly specifying both outgoing 802.1Q subinterface and next-hop gateway. |
| **`10.30.30.0`** | `255.255.255.0` | `recursive` | `172.16.0.2` | *(None)* | `ROUTE-TO-CHICAGO` | `1` | **Recursive Next-Hop Route:** Routes to next-hop IP, allowing dynamic routing table to resolve physical exit interface. |
| **`10.40.40.0`** | `255.255.255.0` | `directly_connected` | *(None)* | `GigabitEthernet2` | `ROUTE-TO-BRANCH` | `1` | **Directly Connected Route:** Routes traffic directly out physical interface without specifying next-hop gateway. |

---

### 2. Inventory Ingestion Engine (`src/sot/inventory.py`)

During inventory synchronization, the engine extracts the `static_context` array from the NetBox device context and loads it directly into the execution context via `.extend()`:

![Inventory Static Routes Ingestion Code](screenshots/code-inventory.png)

```python
# src/sot/inventory.py (Static Route Ingestion Logic)

        if static_context:
            config_data[host_ip]["static_routes"].extend(static_context)
```

---

### 3. Normalized Desired-State Output

At runtime, the inventory engine compiles the NetBox declarations and produces an immutable static-route contract for `HQ-EDGE-1`:

![Terminal Static Routes Inventory Runtime Output](screenshots/print-inventory.png)

```json
[
  {
    "mask": "255.255.255.0",
    "name": "ROUTE-TO-REMOTE-LAN",
    "network": "10.20.20.0",
    "next_hop": "192.168.10.2",
    "interface": "GigabitEthernet1.10",
    "route_type": "fully_specified",
    "administrative_distance": 1
  },
  {
    "mask": "255.255.255.0",
    "name": "ROUTE-TO-CHICAGO",
    "network": "10.30.30.0",
    "next_hop": "172.16.0.2",
    "interface": "",
    "route_type": "recursive",
    "administrative_distance": 1
  },
  {
    "mask": "255.255.255.0",
    "name": "ROUTE-TO-BRANCH",
    "network": "10.40.40.0",
    "next_hop": "",
    "interface": "GigabitEthernet2",
    "route_type": "directly_connected",
    "administrative_distance": 1
  }
]
```
---

## 2. Live Device State Collection & NETCONF Parsing (Static Routes)

Static routing tables on Cisco IOS-XE can contain a mixture of recursive next-hop routes, directly connected interface routes, and fully specified routes with customized Administrative Distances (AD) and name tags.

To reliably extract these varied forwarding entries, the engine uses **NETCONF** over SSH (port 830) using the `Cisco-IOS-XE-native` YANG data model:
1. **NETCONF Subtree Extraction (`collector.py`):** Uses `ncclient` to execute an XML `<get-config>` RPC targeting the `<native>` root container, deserializing the XML response into structured Python dictionaries using `xmltodict`.
2. **Static Route Normalization Builder (`builders.py`):** Traverses the native IP routing schema (`native/ip/route/ip-route-interface-forwarding-list`), dynamically differentiating between recursive next-hop IPs, exit interfaces, and fully specified forwarding entries.

![NETCONF Collector Implementation](screenshots/build-draw-io.png)

---

### 1. NETCONF XML Subtree Collection (`src/collectors/netconf/collector.py`)

The `collect_netconf_state()` function executes a `<get-config>` RPC against the router's running datastore. It uses a subtree XML filter bound to `http://cisco.com/ns/yang/Cisco-IOS-XE-native` and wraps the session inside an isolated exception boundary:

![NETCONF Collector Implementation](screenshots/collector.png)

```python
# src/collectors/netconf/collector.py (NETCONF Subtree Collection)

import xmltodict

def collect_netconf_state(netconf, log):
    netconf_state = {}

    filter_xml = """
    <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"/>
    """

    try:
        response = netconf.session.get_config(
            source="running",
            filter=("subtree", filter_xml)
        )
        if response.ok:
            parsed = xmltodict.parse(response.data_xml)
            data = parsed.get("data") or parsed.get("rpc-reply", {}).get("data") or {}
            netconf_state["native_netconf"] = data.get("native") or {}

    except Exception as e:
        log.error(
            f"NETCONF collection failed | {e}"
        )
        netconf_state["native_netconf"] = {}

    return netconf_state
```

---

### 2. Static Route Normalization Builder (`src/collectors/netconf/builders.py`)

The `build_static()` builder processes the deserialized `ip-route-interface-forwarding-list`.

It evaluates forwarding objects through `normalize_to_list()`, determines whether forwarding targets are IP addresses (`is_ip_address(fwd)`) or exit interfaces, extracts fully specified interface-next-hop pairs, and captures route metrics (Administrative Distance) and name tags:

![Static Route Builder Implementation](screenshots/code-build-static.png)

```python
# src/collectors/netconf/builders.py (Static Route Normalization Builder)

# STATIC
def build_static(netconf_state):
    if not netconf_state:
        return []
    actual_static = []
    native = netconf_state.get("native_netconf") or {}
    route = (
        native.get("ip", {})
        .get("route", {})
        .get("ip-route-interface-forwarding-list", [])
    )

    for r in normalize_to_list(route):
        AD = None
        name = None
        next_hop = []
        exit_interface = None

        network_address = r.get("prefix", "")
        mask = r.get("mask", {})
        fwd_list = r.get("fwd-list", {})

        for f in normalize_to_list(fwd_list):
            fwd = f.get("fwd", "")
            if is_ip_address(fwd):
                next_hop.append(fwd)
                AD = safe_int(fwd_list.get("metric", 1))
                name = fwd_list.get("name", None)
            else:
                exit_interface = fwd.lower()

        fully_specified = fwd_list.get("interface-next-hop", [])
        if fully_specified:
            for f in normalize_to_list(fully_specified):
                next_hop.append(f.get("ip-address"))
                AD = safe_int(f.get("metric")) if f.get("metric") is not None else 1
                name = f.get("name", None)
        else:
            AD = fwd_list.get("metric", 1)
            name = fwd_list.get("name", "")

        actual_static.append(
            {
                "AD": AD,
                "network_address": network_address,
                "mask": mask,
                "next_hop": next_hop,
                "exit_interface": exit_interface.lower() if exit_interface else None,
                "name": name.lower() if name else None,
            }
        )
    return actual_static
```

#### Key Engineering Highlights in `build_static()`:
* **Forwarding Target Differentiation:** Evaluates `if is_ip_address(fwd):` to dynamically distinguish next-hop IP gateways from exit interfaces (e.g., `GigabitEthernet2`). The `else` branch captures the interface name for directly-connected routes.
* **Fully Specified Route Handling:** Ingests nested `interface-next-hop` structures, ensuring routes with both egress interfaces and gateway IPs are parsed without dropping attributes.
* **Administrative Distance Fallback:** Enforces standard default administrative distance (`1`) if an explicit metric is omitted from the forwarding container (`fwd_list.get("metric", 1)`).
* **Case Normalization:** The append block defensively lowercases `exit_interface` and `name` (via `.lower() if … else None`), ensuring the compliance engine's key-matching is case-insensitive regardless of how IOS-XE capitalizes interface names in the YANG payload.

---

### 3. Live Router State vs. Normalized Output

Before running remediation, `EDGE-1` had only a single default static route configured (visible in the paged `show running-config`):

![Cisco Console Static Routes Running Config](screenshots/print-build-static-test-configuration.png)

```cisco
router ospf 10
 router-id 1.1.1.1
 network 10.10.10.0 0.0.0.255 area 0
 network 192.168.255.0 0.0.0.255 area 0
!
ip forward-protocol nd
ip http server
ip http authentication local
ip http secure-server
ip route 0.0.0.0 0.0.0.0 192.168.255.1
!
```

#### Normalized Builder Runtime Output:
When the collector executed `collect_netconf_state()` and parsed the payload through `build_static()`, the live default route was extracted into the standardized schema:

![Terminal Static Routes Builder Output](screenshots/print-build-static.png)

```json
[
  {
    "AD": 1,
    "network_address": "0.0.0.0",
    "mask": "0.0.0.0",
    "next_hop": [
      "192.168.255.1"
    ],
    "exit_interface": null,
    "name": null
  }
]
```

*Disclaimer: Due to code design issues, next_hop was later changed to initialize as None and be overwritten with the select IP Address for recursive and fully-specified routes*

---

### 4. Operational Drift Baseline

Comparing this normalized live state against the **NetBox Desired State** immediately reveals that all three authorized corporate static routes are missing from `EDGE-1`:

| Route Type | NetBox Intended Baseline | Observed Router State | Compliance Evaluation |
| :--- | :--- | :--- | :---: |
| **Fully Specified** | `10.20.20.0/24` via `Gi1.10` / `192.168.10.2` (`ROUTE-TO-REMOTE-LAN`) | Absent | **DRIFT (Missing Corporate Route)** |
| **Recursive** | `10.30.30.0/24` via `172.16.0.2` (`ROUTE-TO-CHICAGO`) | Absent | **DRIFT (Missing Corporate Route)** |
| **Directly Connected** | `10.40.40.0/24` via `GigabitEthernet2` (`ROUTE-TO-BRANCH`) | Absent | **DRIFT (Missing Corporate Route)** |
| **Default Route** | Unmanaged by NetBox static routing policy | `0.0.0.0/0` via `192.168.255.1` | **PASS (Preserved Uplink)** |

---

## 3. Static Routing Compliance Diff Engine & Drift Detection

The static routing compliance engine enforces deterministic IP forwarding across edge and core routers. Operating as a closed-loop state machine over **NETCONF**, it audits routing tables against NetBox intent across two specialized diff engines:
1. **Rogue Route Detection (`check_extra_static`):** Performs set-difference analysis to isolate unexpected static routes configured on the router, triggering automated deletion via `delete_extra_static()` while safely preserving default gateways (`0.0.0.0/0`).
2. **Multi-Attribute Route Verification (`check_static`):** Audits destination subnets, subnet masks, Administrative Distances (AD), egress exit interfaces, and next-hop gateway IPs.

![Static Route Check Code](screenshots/compliance-draw-io.png)

---

### 1. Two-Tier Static Route Diff Engine (`src/compliance/routing/static_routes/check.py`)

The diff engine decouples unauthorized route detection from granular attribute verification:

![Static Route Check Code](screenshots/code-check-1.png)

![Static Route Check Code](screenshots/code-check-2.png)

```python
# src/compliance/routing/static_routes/check.py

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
    act_network = {(a.get("network"), e.get("mask")): a for a in actual}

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
```

#### Validation Gates:
1. **Rogue Route Gate (`check_extra_static`):** Set-difference on `(network, mask)` keys; any actual route absent from the expected set is a `critical_issue`, **except** the default route `0.0.0.0/0`, which is whitelisted via `if add == "0.0.0.0": continue`.
2. **Route Existence Gate (`check_static`):** Confirms each expected `(network, mask)` exists; if not, emits `Missing Static Route` and **short-circuits** that route's attribute checks.
3. **Attribute Parity Gate (`check_static`):** For an existing route, validates AD, exit interface, and next-hop string parity. 

---

### 2. Closed-Loop Compliance Orchestrator (`src/compliance/routing/static_routes/compliance.py`)

The compliance manager executes rogue route deletion, evaluates expected static routes, handles dry-run previews, applies NETCONF remediations, and re-audits the router post-change:

![Compliance Static Routes Code](screenshots/code-compliance-1.png)

![Compliance Static Routes Code](screenshots/code-compliance-2.png)

![Compliance Static Routes Code](screenshots/code-compliance-3.png)

```python
# src/compliance/routing/static_routes/compliance.py

from src.core.enums import StepStatus, OperationalStatus
from src.collectors.netconf.collector import collect_netconf_state
from src.remediation.routing.static_routing import configure_static, delete_extra_static
from src.collectors.netconf.builders import build_static
from src.compliance.routing.static_routes.check import check_static, check_extra_static
from src.core.settings import DRY_RUN
import json

def compliance_static(sesh, device_ip, context, device_state, device_result, log, transport):
    exp_static = context.get("static_routes", [])
    act_static = build_static(device_state)
    static_updated = False
    static_log = []
    extra_ok, extra_failures = check_extra_static(exp_static, act_static)
    if not extra_ok:
        log.error(
            "static_routing_post_validation_failed",
            extra={
                "device_ip": device_ip,
                "component": "main_process",
                "protocol": "static_routing",
                "event_type": "static_drift_check",
                "transport": transport,
                "status": StepStatus.FAILED.value,
                "detail": f"Static Routing Configuration Pre-Validation Failed | {extra_failures}",
            },
        )
        device_result["critical_issues"].extend(extra_failures)
        device_result["status"] = OperationalStatus.FAILED_VALIDATION.value
        if DRY_RUN:
            device_result["actions_taken"].append(
                f"[DRY_RUN] Would Delete {extra_failures}"
            )
        else:
            delete = delete_extra_static(sesh, device_ip, transport, act_static, log)

    for static_data in exp_static:
        static_str = (
            f"Route Type: {static_data.get('route_type')} | Network Address: {static_data.get('network')} |  "
            f"Mask: {static_data.get('mask')} | "
            f"AD: {static_data.get('AD', 'N/A')} | "
            f"Exit Interface: {static_data.get('exit_interface', 'N/A')} | "
            f"Next Hop IP: {static_data.get('next_hop', 'N/A')} "
        )

        ok, failures = check_static(static_data, act_static)

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "protocol": "static_routing",
            "event_type": "static_compliance",
            "transport": transport,
            "static_route_count": len(exp_static),
            "ad": static_data.get("administrative_distance", 0),
            "exit_interface": static_data.get("exit_interface", None),
            "ip_mask": f"{static_data.get('network', None)}/{static_data.get('mask', None)}",
            "route_name": static_data.get("name"),
            "next_hop": static_data.get("next_hop"),
            "summary": static_str,
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }

        if ok and extra_ok:
            log.info(
                "static_routing_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "Static Routing Configuration Already Compliant",
                },
            )
            device_result["actions_taken"].append(
                "Static Routing Configuration Already Compliant | " f"{static_str}"
            )
        else:
            log.warning(
                "static_routing_non_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": "Static Routing Configuration Non-Compliant",
                },
            )
            device_result["initial_issues"].extend(failures)

            if DRY_RUN:
                device_result["actions_taken"].append(
                    f"[DRY_RUN] Would Configure Static Route | {static_str}"
                )
                continue

            result = configure_static(sesh, device_ip, static_data, transport, act_static, log)
            summary = result.get("summary")

            if summary:
                device_result["actions_taken"].append(summary)
            if result.get("status") == OperationalStatus.SUCCESS.value:
                static_updated = True
            else:
                device_result["status"] = OperationalStatus.FAILED_CONFIG.value
                device_result["critical_issues"].append(
                    "Static Routing Remediation Failed | " f"{static_str}"
                )

    if static_updated and not DRY_RUN:
        new_state = collect_netconf_state(sesh, log)
        new_static = build_static(new_state)
        extra_ok, extra_failures = check_extra_static(exp_static, act_static)
        if not extra_ok:
            log.error(
                "static_routing_post_validation_failed",
                extra={
                    "device_ip": device_ip,
                    "component": "main_process",
                    "protocol": "static_routing",
                    "event_type": "static_drift_check",
                    "transport": transport,
                    "status": StepStatus.FAILED.value,
                    "detail": f"Static Routing Configuration Post-Validation Failed | {extra_failures}",
                },
            )
            device_result["critical_issues"].extend(extra_failures)
            device_result["status"] = OperationalStatus.FAILED_VALIDATION.value
        for static_data in exp_static:
            ok, failures = check_static(static_data, new_static)

            static_str = (
                 f"Route Type: {static_data.get('route_type')} | Network Address: {static_data.get('network')} |  "
                f"Mask: {static_data.get('mask')} | "
                f"AD: {static_data.get('AD', 'N/A')} | "
                f"Exit Interface: {static_data.get('exit_interface', 'N/A')} | "
                f"Next Hop IP: {static_data.get('next_hop', 'N/A')}"
            )

            log_extra = {
                "device_ip": device_ip,
                "component": "main_process",
                "protocol": "static_routing",
                "event_type": "static_compliance",
                "transport": transport,
                "static_route_count": len(exp_static),
                "ad": static_data.get("administrative_distance", 0),
                "exit_interface": static_data.get("exit_interface", None),
                "ip_mask": f"{static_data.get('network', None)}/{static_data.get('mask', None)}",
                "route_name": static_data.get("name"),
                "next_hop": static_data.get("next_hop"),
                "summary": static_str,
                "compliant": ok,
                "failures_count": len(failures) if failures else 0,
                "failures": failures,
            }

            if not ok:
                log.error(
                    "static_routing_post_validation_failed",
                    extra={
                        **log_extra,
                        "status": StepStatus.FAILED.value,
                        "detail": "Static Routing Configuration Post Validation Failed",
                    },
                )
                device_result["critical_issues"].extend(failures)
                device_result["status"] = OperationalStatus.FAILED_VALIDATION.value
            else:
                log.info(
                    "static_routing_post_validation_success",
                    extra={
                        **log_extra,
                        "status": StepStatus.SUCCESS.value,
                        "detail": "Static Routing Configuration Post Validation Successful",
                    },
                )
                device_result["actions_taken"].append(
                    "Static Routing Configuration Post Validation Successful | "
                    f"{static_str}"
                )
    return device_result
```

---

### 3. Real-World Drift Evidence & Runtime Proof

To validate both diff engines, an **unauthorized (rogue) static route** was injected directly on `EDGE-1` via CLI, alongside the pre-existing default route that the engine must preserve.

#### A. Intentional Unexpected CLI Drift Injection
An engineer manually added a rogue static route for `8.8.8.0/24` pointing at the uplink gateway  a route that exists nowhere in the NetBox contract:

![Cisco Console Rogue Static Route Injected](screenshots/check-inentional-unexpected-route.png)

```cisco
EDGE-1(config)# ip route 8.8.8.0 255.255.255.0 192.168.255.1
```

Verification on the device confirms two forwarding entries the whitelisted default and the rogue:

```cisco
EDGE-1#sh run | section ip route
ip route 0.0.0.0 0.0.0.0 192.168.255.1
ip route 8.8.8.0 255.255.255.0 192.168.255.1
```

#### B. Compliance Engine Detection & Runtime Terminal Proof
When the engine executed its NETCONF audit against `EDGE-1`, `check_extra_static()` flagged the rogue route into `critical_issues` (and dispatched `delete_extra_static()`), while `check_static()` caught all three missing authorized corporate routes:

![Terminal Static Routes Failures Output](screenshots/check-print-failures.png)

```text
2026-11-28 08:58:50,582 - WARNING - static_routing_non_compliant
2026-11-28 08:58:50,586 - WARNING - static_routing_non_compliant
2026-11-28 08:58:50,590 - WARNING - static_routing_non_compliant
(Static Routing) Drift: Unexpected Static IP | IP: 8.8.8.0 | Mask: 255.255.255.0
(Static Routing) Missing Static Route | IP: 10.20.20.0 | Mask: 255.255.255.0
(Static Routing) Missing Static Route | IP: 10.30.30.0 | Mask: 255.255.255.0
(Static Routing) Missing Static Route | IP: 10.40.40.0 | Mask: 255.255.255.0
```

---

### 4. Machine-Readable Audit Record: `final_compliance_report.json`

The compliance orchestrator automatically segregates policy drift into two distinct audit tiers:
* **`initial_issues`:** Tracks the three authorized corporate static routes missing from the router's forwarding table.
* **`critical_issues`:** Flags the unauthorized rogue static route (`8.8.8.0/24`) discovered on the device, prompting an immediate deletion routine via `delete_extra_static()`.

![Final Compliance Report Static Routes Initial & Critical Issues](screenshots/check-initial-issues.png)

```json
{
  "devices": [
    {
      "checks": {
        "dhcp_snooping": null,
        "dai": null,
        "cdp": null,
        "etherchannel": null,
        "static_routes": null
      },
      "initial_issues": [
        "(Static Routing) Missing Static Route | IP: 10.20.20.0 | Mask: 255.255.255.0",
        "(Static Routing) Missing Static Route | IP: 10.30.30.0 | Mask: 255.255.255.0",
        "(Static Routing) Missing Static Route | IP: 10.40.40.0 | Mask: 255.255.255.0"
      ],
      "critical_issues": [
        "(Static Routing) Drift: Unexpected Static IP | IP: 8.8.8.0 | Mask: 255.255.255.0"
      ],
      "warnings": [],
      "remediation": {
        "attempted": false,
        "successful": false,
        "changes": []
      },
      "connection": {
        "transport": null,
        "method": null
      },
      "start_time": "2026-11-29T09:17:12.123367+00:00",
      "end_time": "2026-11-29T09:17:17.402680+00:00",
      "duration_seconds": 5.279313,
      "errors": []
    }
  ]
}
```
---

### 5. Static Routing Compliance Evaluation Matrix

| Evaluated Parameter | NetBox Desired Intent | Observed Router State | Compliance Evaluation | Operational Remediation |
| :--- | :--- | :--- | :---: | :--- |
| **Rogue Forwarding Route** | Not in NetBox | `8.8.8.0/24` present | **CRITICAL FAIL (`Unexpected Static IP`)** | Dispatch `delete_extra_static()` to purge rogue route. |
| **Fully Specified Route** | `10.20.20.0/24`<br>via `Gi1.10` / `192.168.10.2` | Route absent | **FAIL (`Missing Static Route`)** | Deploy fully specified NETCONF route payload. |
| **Recursive Route** | `10.30.30.0/24`<br>via `172.16.0.2` | Route absent | **FAIL (`Missing Static Route`)** | Deploy recursive next-hop NETCONF route payload. |
| **Directly Connected Route** | `10.40.40.0/24`<br>via `GigabitEthernet2` | Route absent | **FAIL (`Missing Static Route`)** | Deploy directly connected interface NETCONF route payload. |
| **Default Gateway** | `0.0.0.0/0` via `192.168.255.1` | Configured on router | **PASS (Ignored via Whitelist)** | Preserved without disruption (`if add == "0.0.0.0": continue`). |

## 4. Configuration Remediation

Static route remediation is executed programmatically via **NETCONF** using `configure_static()` and `delete_extra_static()` in `src/remediation/routing/static_routing.py`.

The remediation architecture enforces a **two-phase reconciliation cycle**:
1. **Rogue Route Pruning (`delete_extra_static`):** Renders `templates/delete_static_route.j2` with the NETCONF `nc:operation="remove"` attribute. **Note:** the function iterates the *entire* `act_static` list and removes every entry whose prefix is not `0.0.0.0` it is a clean-slate wipe of the non-default static table, not a surgical "rogue-only" delete. Authorized routes that happen to be present are removed here and re-added by phase 2.
2. **Type-Specific Route Deployment (`configure_static`):** Maps each intended route to its corresponding XML template (`recursive_route.j2`, `directly_connected_route.j2`, or `fully_specified_route.j2`), pushes each payload via `edit_config`, and commits the running configuration to NVRAM using a native Cisco IA `<save-config>` RPC.

![Delete Static Route Template](screenshots/remediation-draw-io.png)

---

### 1. Declarative XML Templates (`templates/`)

Each route type is mapped to a dedicated YANG XML template.

#### A. Deletion Template (`templates/delete_static_route.j2`) 
Uses `nc:operation="remove"` to instruct the NETCONF agent to delete the specified prefix:

![Delete Static Route Template](screenshots/jinja-2-delete-route.png)

```jinja2
<config xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">
    <ip>
      <route>
        <ip-route-interface-forwarding-list nc:operation="remove">
          <prefix>{{ network }}</prefix>
          <mask>{{ mask }}</mask>
        </ip-route-interface-forwarding-list>
      </route>
    </ip>
  </native>
</config>
```

#### B. Directly Connected Route Template (`templates/directly_connected_route.j2`) 

![Directly Connected Template](screenshots/jinja-2-directly-connected.png)

```jinja2
<config xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">
    <ip>
      <route>
        <ip-route-interface-forwarding-list>
          <prefix>{{ network }}</prefix>
          <mask>{{ mask }}</mask>
          <fwd-list>
            <fwd>{{ exit_interface }}</fwd>
            {% if name %}
            <name>{{ name }}</name>
            {% endif %}
            {% if AD %}
            <metric>{{ AD }}</metric>
            {% endif %}
          </fwd-list>
        </ip-route-interface-forwarding-list>
      </route>
    </ip>
  </native>
</config>
```

#### C. Fully Specified Route Template (`templates/fully_specified_route.j2`) 

![Fully Specified Template](screenshots/template-fully-specified-route-j2.png)

```jinja2
<config xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">
    <ip>
      <route>
        <ip-route-interface-forwarding-list>
          <prefix>{{ network }}</prefix>
          <mask>{{ mask }}</mask>
          <fwd-list>
            <fwd>{{ exit_interface }}</fwd>
            <interface-next-hop>
              {% if next_hop %}
              <ip-address>{{ next_hop }}</ip-address>
              {% endif %}
              {% if name %}
              <name>{{ name }}</name>
              {% endif %}
              {% if AD %}
              <metric>{{ AD }}</metric>
              {% endif %}
            </interface-next-hop>
          </fwd-list>
        </ip-route-interface-forwarding-list>
      </route>
    </ip>
  </native>
</config>
```

#### D. Recursive Route Template (`templates/recursive_route.j2`) 

![Recursive Route Template](screenshots/jinja-2-recursive-route.png)

```jinja2
<config xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">
    <ip>
      <route>
        <ip-route-interface-forwarding-list>
          <prefix>{{ network }}</prefix>
          <mask>{{ mask }}</mask>
          <fwd-list>
            <fwd>{{ next_hop }}</fwd>
            {% if name %}
            <name>{{ name }}</name>
            {% endif %}
            {% if AD %}
            <metric>{{ AD }}</metric>
            {% endif %}
          </fwd-list>
        </ip-route-interface-forwarding-list>
      </route>
    </ip>
  </native>
</config>
```
---

### 2. Remediation Handler Implementation (`src/remediation/routing/static_routing.py`)

![Recursive Route Template](screenshots/code-configure-static.png)

![Recursive Route Template](screenshots/code-delete-extra-static.png)

```python
# src/remediation/routing/static_routing.py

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
```

---

## 5. Safe Change Management: Dry-Run Mode

To support production Change Advisory Board (CAB) review windows, the engine supports a global `DRY_RUN` setting (`src/core/settings.py`).

When `DRY_RUN = True`:
* Live NETCONF routing tables are audited normally.
* Rogue static routes and missing corporate routes are detected and cataloged.
* Planned deletion and configuration actions are recorded under `actions_taken` in `src/final_compliance_report.json`.
* **NETCONF `<edit-config>` RPC requests and `<save-config>` dispatches are bypassed entirely.**

![Final Compliance Report Static Routes Dry-Run](screenshots/dry-run-draw-io.png)

### Machine-Readable Dry-Run Audit: `final_compliance_report.json`

During dry-run execution on `HQ-EDGE-1`, the engine previews the planned deletion of rogue route `8.8.8.0/24` alongside the deployment of all three authorized corporate static routes:

![Final Compliance Report Static Routes Dry-Run](screenshots/dry-run-would-configure-static-route.png)

```json
{
  "device_name": "HQ-EDGE-1",
  "device_ip": "192.168.255.10",
  "hostname": null,
  "status": "FAILED_VALIDATION",
  "actions_taken": [
    "HSRP Configuration Already Compliant | Group: 10 | Interface: GigabitEthernet1.10 | Priority: 110 | VLAN: 10 | Version: 2 | VIP: 192.168.10.1",
    "HSRP Configuration Already Compliant | Group: 20 | Interface: GigabitEthernet2.20 | Priority: 100 | VLAN: 20 | Version: 2 | VIP: 192.168.20.1",
    "[DRY_RUN] Would Delete ['(Static Routing) Drift: Unexpected Static IP | IP: 8.8.8.0 | Mask: 255.255.255.0']",
    "[DRY_RUN] Would Configure Static Route | Route Type: fully_specified | Network Address: 10.20.20.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface: GigabitEthernet2 | Next Hop IP: 192.16.10.1 ",
    "[DRY_RUN] Would Configure Static Route | Route Type: recursive | Network Address: 10.30.30.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface:  | Next Hop IP: 172.16.0.2 ",
    "[DRY_RUN] Would Configure Static Route | Route Type: directly_connected | Network Address: 10.40.40.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface: GigabitEthernet2 | Next Hop IP: "
  ]
}
```

---

## 6. Post-Remediation Validation & Physical Device Proof

After live remediation commands are dispatched over NETCONF, the engine initiates a **closed-loop verification pass**:
1. It re-collects live device operational state via NETCONF (`collect_netconf_state(sesh, log)`).
2. It re-normalizes routing entries through `build_static(new_state)`.
3. It re-evaluates `check_static()` against the refreshed state to ensure all routes exist with correct next-hops, interfaces, ADs, and name tags.

![Final Compliance Report Static Routes Post-Validation Successful](screenshots/closed-loop-diagram-draw-io.png)

### Post-Validation Compliance Artifact (`final_compliance_report.json`)

Following live execution, the per-route re-audit passes (all three "Post Validation Successful" lines), but the device `status` is still reported as `FAILED_VALIDATION` see the explanation below:

![Final Compliance Report Static Routes Post-Validation Successful](screenshots/post-validation-final-report.png)

```json
{
  "device_name": "HQ-EDGE-1",
  "device_ip": "192.168.255.10",
  "hostname": null,
  "status": "FAILED_VALIDATION",
  "actions_taken": [
    "HSRP Configuration Already Compliant | Group: 10 | Interface: GigabitEthernet1.10 | Priority: 110 | VLAN: 10 | Version: 2 | VIP: 192.168.10.1",
    "HSRP Configuration Already Compliant | Group: 20 | Interface: GigabitEthernet2.20 | Priority: 100 | VLAN: 20 | Version: 2 | VIP: 192.168.20.1",
    "Static Route Configuration Successful | Network Address: 10.20.20.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface : GigabitEthernet2 | Next Hop IP: 192.16.10.1 | Transport: NETCONF",
    "Static Route Configuration Successful | Network Address: 10.30.30.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface :  | Next Hop IP: 172.16.0.2 | Transport: NETCONF",
    "Static Route Configuration Successful | Network Address: 10.40.40.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface : GigabitEthernet2 | Next Hop IP:  | Transport: NETCONF",
    "Static Routing Configuration Post Validation Successful | Route Type: fully_specified | Network Address: 10.20.20.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface: GigabitEthernet2 | Next Hop IP: 192.16.10.1",
    "Static Routing Configuration Post Validation Successful | Route Type: recursive | Network Address: 10.30.30.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface:  | Next Hop IP: 172.16.0.2",
    "Static Routing Configuration Post Validation Successful | Route Type: directly_connected | Network Address: 10.40.40.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface: GigabitEthernet2 | Next Hop IP: "
  ]
}
```
---

### Physical Device Verification: Before vs. After Execution

#### 1. Device State: BEFORE Remediation (`EDGE-1`)

In the remediation pass captured here, `EDGE-1` had only the default route configured, leaving corporate subnets unreachable:

![Running Config Before Remediation EDGE-1 Static Routes](screenshots/live-config-before.png)

```cisco
EDGE-1# sh run | section ip route
ip route 0.0.0.0 0.0.0.0 192.168.255.1
```

---

#### 2. Device State: AFTER Automated Remediation (`EDGE-1`)

Following automated NETCONF `<edit-config>` execution and `<save-config>` dispatch:
* The fully specified route (`10.20.20.0/24`) was bound to egress interface `GigabitEthernet2` and next-hop `192.16.10.1` with tag `ROUTE-TO-REMOTE-LAN`.
* The recursive route (`10.30.30.0/24`) was configured with next-hop `172.16.0.2` and tag `ROUTE-TO-CHICAGO`.
* The directly connected route (`10.40.40.0/24`) was bound to egress interface `GigabitEthernet2` with tag `ROUTE-TO-BRANCH`.
* The existing default gateway was preserved untouched, and the rogue `8.8.8.0/24` is absent:

![Running Config After Remediation EDGE-1 Static Routes](screenshots/live-config-after.png)

```cisco
EDGE-1# sh run | section ip route
ip route 0.0.0.0 0.0.0.0 192.168.255.1
ip route 10.20.20.0 255.255.255.0 GigabitEthernet2 192.16.10.1 name ROUTE-TO-REMOTE-LAN
ip route 10.30.30.0 255.255.255.0 172.16.0.2 name ROUTE-TO-CHICAGO
ip route 10.40.40.0 255.255.255.0 GigabitEthernet2 name ROUTE-TO-BRANCH
```

---

#### 3. Visual Configuration Diff

```diff
 ip route 0.0.0.0 0.0.0.0 192.168.255.1
+ ip route 10.20.20.0 255.255.255.0 GigabitEthernet2 192.16.10.1 name ROUTE-TO-REMOTE-LAN
+ ip route 10.30.30.0 255.255.255.0 172.16.0.2 name ROUTE-TO-CHICAGO
+ ip route 10.40.40.0 255.255.255.0 GigabitEthernet2 name ROUTE-TO-BRANCH
```

### 6.2 Active Rogue Route Purging & Cisco DMI Synchronization (`delete_extra_static`)

In addition to deploying missing routes, the engine actively protects the routing table against unauthorized path injection by executing `delete_extra_static()` (imported in `compliance_static` from `src.remediation.routing.static_routing`). Over NETCONF, the purge is expressed as an `<edit-config>` carrying `nc:operation="remove"` against the offending `ip-route-interface-forwarding-list` entries, leaving authorized routes and the default gateway intact.

---

#### 1. Injected Threat: Rogue Static Routes Configured (`EDGE-1`)

To test the engine's active pruning, an operator injected six unauthorized static routes (`8.8.8.0/24`–`8.8.13.0/24`) from the console. The verbatim capture (shot 2 / top of shot 1):

![Cisco Console Rogue Static Routes Injected](screenshots/live-config-delete-before.png)

```cisco
EDGE-1->
EDGE-1->en
EDGE-1#config t
Enter configuration commands, one per line.  End with CNTL/Z.
EDGE-1(config)#ip route 8.8.8.0 255.255.255.0 192.168.255.1
EDGE-1(config)#ip route 8.8.9.0 255.255.255.0 192.168.255.1
EDGE-1(config)#ip route 8.8.10.0 255.255.255.0 192.168.255.1
EDGE-1(config)#ip route 8.8.11.0 255.255.255.0 192.168.255.1
EDGE-1(config)#ip route 8.8.12.0 255.255.255.0 192.168.255.1
EDGE-1(config)#ip route 8.8.13.0 255.255.255.0 192.168.255.1
EDGE-1(config)#end
EDGE-1#sh run | section ip route
ip route 0.0.0.0 0.0.0.0 192.168.255.1
ip route 8.8.8.0 255.255.255.0 192.168.255.1
ip route 8.8.9.0 255.255.255.0 192.168.255.1
ip route 8.8.10.0 255.255.255.0 192.168.255.1
ip route 8.8.11.0 255.255.255.0 192.168.255.1
ip route 8.8.12.0 255.255.255.0 192.168.255.1
ip route 8.8.13.0 255.255.255.0 192.168.255.1
ip route 10.20.20.0 255.255.255.0 GigabitEthernet2 192.16.10.1 name ROUTE-TO-REMOTE-LAN
ip route 10.30.30.0 255.255.255.0 172.16.0.2 name ROUTE-TO-CHICAGO
ip route 10.40.40.0 255.255.255.0 GigabitEthernet2 name ROUTE-TO-BRANCH
```
---

#### 2. Programmatic Purge & Cisco DMI Synchronization Logs

When the pipeline ran, `check_extra_static()` detected the six unexpected prefixes and `delete_extra_static()` issued the NETCONF `remove` RPC. IOS-XE's **DMI** (Data Model Interface) daemons  `dmiauthd`, `syncfd`, and `nesd` logged the full transaction sequence (shot 1):

```text
*Nov 29 10:00:15.173: %SYS-5-CONFIG_I: Configured from console by console
*Nov 29 10:00:38.270: %DMI-5-AUTH_PASSED: R0/0: dmiauthd: User 'sysadmin' authenticated successfully from 1725
*Nov 29 10:00:39.362: %DMI-5-SYNC_START: R0/0: syncfd: External change to running configuration detected. The running configuration will be synchronized to the NETCONF.
*Nov 29 10:00:41.508: %DMI-5-SYNC_COMPLETE: R0/0: syncfd: The running configuration has been synchronized to .
*Nov 29 10:00:43.786: %DMI-5-CONFIG_I: R0/0: nesd: Configured from NETCONF/RESTCONF by sysadmin, transaction-0
```
---

#### 3. Operational State: AFTER Automated Pruning (`EDGE-1`)

The second `sh run | section ip route` in shot 1 (immediately after `transaction-0`) confirms **all six rogue routes purged**, with the default gateway and three authorized routes intact:

![Cisco Console Rogue Routes Purged (After)](screenshots/live-config-delete-after.png)

```cisco
EDGE-1#sh run | section ip route
ip route 0.0.0.0 0.0.0.0 192.168.255.1
ip route 10.20.20.0 255.255.255.0 GigabitEthernet2 192.16.10.1 name ROUTE-TO-REMOTE-LAN
ip route 10.30.30.0 255.255.255.0 172.16.0.2 name ROUTE-TO-CHICAGO
ip route 10.40.40.0 255.255.255.0 GigabitEthernet2 name ROUTE-TO-BRANCH
```
---

#### 4. Visual Configuration Diff

```diff
! ==============================================================================
! ROUTER RUNNING CONFIGURATION DIFF: EDGE-1 (Rogue Route Deletion)
! ==============================================================================

 ip route 0.0.0.0 0.0.0.0 192.168.255.1
- ip route 8.8.8.0 255.255.255.0 192.168.255.1
- ip route 8.8.9.0 255.255.255.0 192.168.255.1
- ip route 8.8.10.0 255.255.255.0 192.168.255.1
- ip route 8.8.11.0 255.255.255.0 192.168.255.1
- ip route 8.8.12.0 255.255.255.0 192.168.255.1
- ip route 8.8.13.0 255.255.255.0 192.168.255.1
 ip route 10.20.20.0 255.255.255.0 GigabitEthernet2 192.16.10.1 name ROUTE-TO-REMOTE-LAN
 ip route 10.30.30.0 255.255.255.0 172.16.0.2 name ROUTE-TO-CHICAGO
 ip route 10.40.40.0 255.255.255.0 GigabitEthernet2 name ROUTE-TO-BRANCH
```

---

## 7. Audit Logging & Splunk Telemetry Pipeline (Static Routes via NETCONF)

To satisfy enterprise routing governance and SIEM auditing requirements, every operational phase of the static routing workflow baseline verification, drift detection, NETCONF `<edit-config>` execution, RPC timeout handling, and post-validation generates structured JSON events streamed directly to **Splunk via the HTTP Event Collector (HEC)** (`index="network_automation"`, `sourcetype="_json"`).

Unlike ROAS, **every static event carries `transport: "NETCONF"`**, including the remediation-handler events. Note, however, the **orchestrator-vs-handler schema asymmetry**: orchestrator events (`event_type: static_compliance`) carry `protocol`, `ad`, `exit_interface`, `ip_mask`, `route_name`, `next_hop`, `summary`, `static_route_count`, `compliant`, and `failures`, while handler events (`event_type: static_config`) carry only `component`, `detail`, `error`, `message`, `status`, and `transport` they **omit `protocol`**. The SPL below therefore filters on `protocol` *or* `event_type` and tables the union of fields that actually exist.

```spl
index="network_automation" sourcetype="_json" (protocol="static_routing" OR event_type="static_config")
| table asctime cisco_sev event_type message route_name ip_mask exit_interface next_hop ad status compliant summary detail
```
---

### Telemetry Lifecycle Matrix

The telemetry pipeline records five distinct operational events across `HQ-EDGE-1` (`192.168.255.10`). These are aggregated from **three separate audit passes** (an early RPC-timeout run at 01:57, a drift/remediation/post-validation pass at 02:41, and a later fully-compliant pass at 02:47) and are presented as one lifecycle for readability, not a single chronological sequence:

| Lifecycle Phase | Event Type (`event_type`) | Splunk Message (`message`) | Cisco Severity | Status | Operational Significance |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **1. Pre-Check Pass** | `static_compliance` | `static_routing_compliant` | `6 (INFO)` | `SUCCESS` | Route (`ROUTE-TO-BRANCH`) already matches NetBox intent; bypassed. |
| **2. Drift Detected** | `static_compliance` | `static_routing_non_compliant` | `4 (WARN)` | `FAILED` | Route flagged non-compliant *while `compliant: true`* the `if ok and extra_ok` coupling (see Notes). |
| **3. Remediation Push** | `static_config` | `static_config` | `6 (INFO)` | `SUCCESS` | Declarative YANG XML payload pushed via NETCONF `<edit-config>`. |
| **4. Post-Validation Pass** | `static_compliance` | `static_routing_post_validation_success` | `6 (INFO)` | `SUCCESS` | Re-queried live NETCONF state confirms route is active in routing table. |
| **5. Exception Capture** | `static_config` | `static_config` | `3 (ERROR)` | `ERROR` | Catches NETCONF transport faults (`ncclient timed out while waiting for an rpc reply`). |

---

### Splunk Event Evidence & Payload Breakdown

#### 1. Baseline Compliant Pass (`static_routing_compliant`)
When a static route (`ROUTE-TO-BRANCH` on `GigabitEthernet2`) already matches NetBox specifications on initial scan, an informational pass is indexed with zero failures:

![Splunk Static Route Already Compliant](screenshots/splunk-already-compliant.png)

```json
{
  "ad": 0,
  "asctime": "2026-11-29 02:47:53,807",
  "cisco_appname": "SRC",
  "cisco_msgname": "INFO",
  "cisco_sev": 6,
  "compliant": true,
  "component": "main_process",
  "detail": "Static Routing Configuration Already Compliant",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "event_type": "static_compliance",
  "exit_interface": "GigabitEthernet2",
  "failures": [],
  "failures_count": 0,
  "hostname": "mx",
  "ip_mask": "10.40.40.0/255.255.255.0",
  "level": "INFO",
  "message": "static_routing_compliant",
  "next_hop": "",
  "protocol": "static_routing",
  "route_name": "ROUTE-TO-BRANCH",
  "seqnum": 19,
  "static_route_count": 3,
  "status": "SUCCESS",
  "summary": "Route Type: directly_connected | Network Address: 10.40.40.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface: GigabitEthernet2 | Next Hop IP: ",
  "taskName": null,
  "transport": "NETCONF"
}
```
---

#### 2. Configuration Drift Alert (`static_routing_non_compliant`)
This event is the telemetry fingerprint of the `if ok and extra_ok` coupling bug: `ROUTE-TO-BRANCH` itself is compliant (`compliant: true`, `failures_count: 0`, `failures: []`), yet it is logged `WARNING` / `status: FAILED` because a *rogue* route elsewhere set `extra_ok = False`. The route is not actually drifted the device-level rogue state poisoned its per-route verdict:

![Splunk Static Route Non-Compliant Drift](screenshots/splunk-non-compliant.png)

```json
{
  "ad": 0,
  "asctime": "2026-11-29 02:41:05,864",
  "cisco_appname": "SRC",
  "cisco_msgname": "WARNING",
  "cisco_sev": 4,
  "compliant": true,
  "component": "main_process",
  "detail": "Static Routing Configuration Non-Compliant",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "event_type": "static_compliance",
  "exit_interface": "GigabitEthernet2",
  "failures": [],
  "failures_count": 0,
  "hostname": "mx",
  "ip_mask": "10.40.40.0/255.255.255.0",
  "level": "WARNING",
  "message": "static_routing_non_compliant",
  "next_hop": "",
  "protocol": "static_routing",
  "route_name": "ROUTE-TO-BRANCH",
  "seqnum": 88,
  "static_route_count": 3,
  "status": "FAILED",
  "summary": "Route Type: directly_connected | Network Address: 10.40.40.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface: GigabitEthernet2 | Next Hop IP: ",
  "taskName": null,
  "transport": "NETCONF"
}
```

---

#### 3. Targeted NETCONF Remediation Push (`static_config`)
Emitted immediately after the NETCONF `<edit-config>` RPC successfully provisions the route to `10.40.40.0/24` via `GigabitEthernet2`. This event originates from the **remediation handler** (`static_automation`), so it carries no `protocol`, no `ad`, no `exit_interface`, no `summary`, and no `compliant`. Unlike HSRP, the static handler shows **no `message`/`component` swap** both success and exception branches use `message: static_config` / `component: static_automation`:

![Splunk Static Route Configured Successfully](screenshots/splunk-configuration-successful.png)

```json
{
  "asctime": "2026-11-29 02:41:07,915",
  "cisco_appname": "SRC",
  "cisco_msgname": "INFO",
  "cisco_sev": 6,
  "component": "static_automation",
  "detail": "Static Routes Configuration Successful | Network Address: 10.40.40.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface : GigabitEthernet2 | Next Hop IP:  | Transport: NETCONF",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "event_type": "static_config",
  "hostname": "mx",
  "level": "INFO",
  "message": "static_config",
  "seqnum": 95,
  "status": "SUCCESS",
  "taskName": null,
  "transport": "NETCONF"
}
```

---

#### 4. Closed-Loop Post-Validation Success (`static_routing_post_validation_success`)
Following remediation, the engine re-queries the running datastore via NETCONF. When the live routing table confirms `10.40.40.0/24` is active on `GigabitEthernet2` with name `ROUTE-TO-BRANCH`, post-validation success is indexed:

![Splunk Static Route Post-Validation Success](screenshots/splunk-post-validation-successful.png)

```json
{
  "ad": 0,
  "asctime": "2026-11-29 02:41:08,171",
  "cisco_appname": "SRC",
  "cisco_msgname": "INFO",
  "cisco_sev": 6,
  "compliant": true,
  "component": "main_process",
  "detail": "Static Routing Configuration Post Validation Successful",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "event_type": "static_compliance",
  "exit_interface": "GigabitEthernet2",
  "failures": [],
  "failures_count": 0,
  "hostname": "mx",
  "ip_mask": "10.40.40.0/255.255.255.0",
  "level": "INFO",
  "message": "static_routing_post_validation_success",
  "next_hop": "",
  "protocol": "static_routing",
  "route_name": "ROUTE-TO-BRANCH",
  "seqnum": 102,
  "static_route_count": 3,
  "status": "SUCCESS",
  "summary": "Route Type: directly_connected | Network Address: 10.40.40.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface: GigabitEthernet2 | Next Hop IP: ",
  "taskName": null,
  "transport": "NETCONF"
}
```

---

#### 5. Exception & Transport Timeout Observability (`status: ERROR`)
If an operational failure occurs a network timeout while waiting for a NETCONF RPC response (`ncclient timed out while waiting for an rpc reply`) the engine's `try...except` boundary catches it and streams an `ERROR` event at **`cisco_sev: 3 / level: ERROR`** (the static handler correctly uses `log.exception`/`log.error`, like OSPF unlike HSRP/ROAS/SNMP which logged exceptions at INFO/sev 6). Note this event targets the *recursive* route (`10.30.30.0` via `172.16.0.2`) and carries no `protocol`:

![Splunk Static Route Exception Log](screenshots/splunk-try-exception-error.png)

```json
{
  "asctime": "2026-11-29 01:57:14,474",
  "cisco_appname": "SRC",
  "cisco_msgname": "ERROR",
  "cisco_sev": 3,
  "component": "static_automation",
  "detail": "Try/Exception Error | Static Route Configuration | Network Address: 10.30.30.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface :  | Next Hop IP: 172.16.0.2 | Transport: NETCONF | Error: ncclient timed out while waiting for an rpc reply.",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "error": "ncclient timed out while waiting for an rpc reply.",
  "event_type": "static_config",
  "hostname": "mx",
  "level": "ERROR",
  "message": "static_config",
  "seqnum": 25,
  "status": "ERROR",
  "taskName": null,
  "transport": "NETCONF"
}
```

---

### Internal Execution Tracking

Throughout execution, the engine updates the device result context used to generate `final_compliance_report.json` and `network_compliance_report.txt`:

| Result Collection Field | Operational Purpose & Behavior |
| :--- | :--- |
| **`device_result["initial_issues"]`** | Catalogs all missing static routes detected during initial audit passes before remediation runs (used to calculate drift rates). |
| **`device_result["critical_issues"]`** | Populated when unauthorized rogue static routes are detected via `check_extra_static()`, when NETCONF RPCs fail/timeout, or if post-validation fails after changes were pushed. |
| **`device_result["actions_taken"]`** | Records verified compliant routes, executed NETCONF `<edit-config>` operations, and `[DRY_RUN]` change previews for audit compliance. |
| **`device_result["status"]`** | Reflects overall device health: `COMPLIANT`, `FAILED_CONFIG`, or `FAILED_VALIDATION`. |

## 8. Automated Unit Testing & CI/CD Validation (Static Routes via NETCONF)

To ensure high-speed verification of model-driven static routing pipelines without physical router access, the static routing module includes an extensive **100% offline unit-testing suite** powered by **Pytest** and **unittest.mock**.

The test suite validates XML-to-dictionary deserialization, metric/AD extraction, route-type categorization (recursive, directly connected, and fully specified), and the complete compliance state machine in **under 0.8 seconds across 32 test cases** (0.11s builder + 0.67s compliance).

![Splunk Static Route Exception Log](screenshots/pytests-draw-io.png)

---

### Layer 1: NETCONF Static Route Builder Tests (`test_build_static.py`)

This suite validates that `build_static()` accurately parses `native/ip/route/ip-route-interface-forwarding-list`, extracts custom metrics (AD), captures route names, and normalizes all three static route classifications:

#### Test Scenarios Covered (25 Tests):
1. **`test_build_static_valid`**: Evaluates real NETCONF fixture data (`static_netconf`) containing 8 distinct routing entries. Confirms parsing across custom metrics (`AD: 1`, `5`, `20`), exit interfaces (`gigabitethernet1`), next-hop IPs (`192.168.1.2`), and route name tags (`users`, `wan`, `backup`).
2. **`test_build_static_empty[data0-3]`**: Parametrized boundary tests confirming `{}`, `None`, `{"not_netconf": {}}`, and `{"native_netconf": {}}` safely return `[]`.
3. **`test_build_static_only_exit_interface_only`**: Parametrized test across 5 interface types (`GigabitEthernet`, `FastEthernet`), custom ADs (`20`, `100`, `2`, `45`, `86`), and route names.
4. **`test_build_static_exit_interface`**: Parametrized test verifying directly connected routes without explicit metrics default safely to `AD: 1`.
5. **`test_build_static_only_next_hop`**: Parametrized test validating recursive routes across 5 next-hop gateways (`192.168.1.2`, `172.16.0.2`, `201.113.1.1`), metrics, and names.
6. **`test_build_static_fully_specified`**: Parametrized test asserting that routes defining both an exit interface and an `interface-next-hop` IP address extract both attributes into the normalized dictionary.

#### Code Excerpt (`test_build_static.py`):

![Static Route Builder Test Code](screenshots/unit-test-code-build-static.png)

```python
def test_build_static_valid(static_netconf):
    result = build_static(static_netconf)

    assert {
        "AD": 1,
        "network": "10.10.10.0",
        "mask": "255.255.255.0",
        "next_hop": "192.168.1.2",
        "exit_interface": None,
        "name": " ",
    } in result
    assert {
        "AD": 5,
        "network": "20.20.20.0",
        "mask": "255.255.255.0",
        "next_hop": "192.168.1.2",
        "exit_interface": None,
        "name": " ",
    } in result
    assert {
        "AD": 1,
        "network": "40.40.40.0",
        "mask": "255.255.255.0",
        "next_hop": None,
        "exit_interface": "gigabitethernet1",
        "name": " ",
    } in result


@pytest.mark.parametrize(
    "data", [{}, None, {"not_netconf": {}}, {"native_netconf": {}}]
)
def test_build_static_empty(data):
    assert build_static(data) == []


@pytest.mark.parametrize(
    "network, mask, exit_interface, next_hop, ad, name",
    [
        ("192.168.20.1", "255.255.255.0", "GigabitEthernet1", "192.168.1.2", "20", "VOICE"),
        ("203.118.20.1", "255.255.255.0", "GigabitEthernet1/0", "192.168.20.1", "111", ""),
        ("200.168.20.1", "255.255.255.0", "FastEthernet5", "201.113.1.1", "190", None),
        ("176.168.20.1", "255.255.255.0", "FastEthernet9", "205.0.11.3", "95", "WAN"),
        ("19.168.20.1", "255.255.255.0", "GigabitEthernet5/1", "192.168.39.1", "2", "CISCO"),
    ],
)
def test_build_static_fully_specified(
    network, mask, exit_interface, next_hop, ad, name
):
    data = {
        "native_netconf": {
            "ip": {
                "route": {
                    "ip-route-interface-forwarding-list": [
                        {
                            "prefix": network,
                            "mask": mask,
                            "fwd-list": {
                                "fwd": exit_interface,
                                "interface-next-hop": {
                                    "ip-address": next_hop,
                                    "name": name,
                                    "metric": ad,
                                },
                            },
                        }
                    ]
                }
            }
        }
    }

    result = build_static(data)
    assert {
        "AD": safe_int(ad) or 1,
        "network": network,
        "mask": mask,
        "next_hop": next_hop,
        "exit_interface": exit_interface.lower(),
        "name": name.lower() if name else (" " if name is None else None)
    } in result
```

#### Terminal Execution:

![Static Route Builder Unit Tests Terminal](screenshots/unit-test-build-passed.png)

```bash
$ PYTHONPATH=. pytest tests/unit/collectors/netconf/test_build_static.py -v
============================= test session starts ==============================
platform linux -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0 -- /home/rich/Documents/network-automation-engine-main/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/rich/Documents/network-automation-engine-main
collected 25 items

tests/unit/collectors/netconf/test_build_static.py::test_build_static_valid PASSED                                                                     [  4%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_empty[data0] PASSED                                                              [  8%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_empty[None] PASSED                                                               [ 12%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_empty[data2] PASSED                                                              [ 16%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_empty[data3] PASSED                                                              [ 20%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_only_exit_interface_only[20-192.168.20.1-255.255.255.0-GigabitEthernet1-] PASSED  [ 24%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_only_exit_interface_only[100-203.118.20.1-255.255.255.0-GigabitEthernet1/0-wan] PASSED [ 28%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_only_exit_interface_only[2-200.168.20.1-255.255.255.0-FastEthernet5/0-None] PASSED  [ 32%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_only_exit_interface_only[45-176.168.20.1-255.255.255.0-FastEthernet9/1-router] PASSED [ 36%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_only_exit_interface_only[86-19.168.20.1-255.255.255.0-GigabitEthernet3/1-users] PASSED [ 40%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_exit_interface[192.168.20.1-255.255.255.0-GigabitEthernet1] PASSED            [ 44%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_exit_interface[203.118.20.1-255.255.255.0-GigabitEthernet1/0] PASSED          [ 48%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_exit_interface[200.168.20.1-255.255.255.0-FastEthernet5/0] PASSED            [ 52%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_exit_interface[176.168.20.1-255.255.255.0-FastEthernet9/1] PASSED            [ 56%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_exit_interface[19.168.20.1-255.255.255.0-GigabitEthernet3/1] PASSED            [ 60%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_only_next_hop[192.168.20.1-255.255.255.0-192.168.1.2-20-VOICE] PASSED           [ 64%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_only_next_hop[203.118.20.1-255.255.255.0-192.168.20.1-111-] PASSED            [ 68%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_only_next_hop[200.168.20.1-255.255.255.0-201.113.1.1-190-None] PASSED          [ 72%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_only_next_hop[176.168.20.1-255.255.255.0-205.0.11.3-95-WAN] PASSED            [ 76%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_only_next_hop[19.168.20.1-255.255.255.0-192.168.39.1-2-CISCO] PASSED           [ 80%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_fully_specified[192.168.20.1-255.255.255.0-GigabitEthernet1-192.168.1.2-20-VOICE] PASSED [ 84%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_fully_specified[203.118.20.1-255.255.255.0-GigabitEthernet1/0-192.168.20.1-111-] PASSED [ 88%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_fully_specified[200.168.20.1-255.255.255.0-FastEthernet5-201.113.1.1-190-None] PASSED [ 92%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_fully_specified[176.168.20.1-255.255.255.0-FastEthernet9-205.0.11.3-95-WAN] PASSED  [ 96%]
tests/unit/collectors/netconf/test_build_static.py::test_build_static_fully_specified[19.168.20.1-255.255.255.0-GigabitEthernet5/1-192.168.39.1-2-CISCO] PASSED [100%]

============================== 25 passed in 0.11s ===============================
```

---

### Layer 2: Static Route Compliance Decision Engine Tests (`test_compliance_static.py`)

Using `@patch` and `MagicMock`, this suite isolates `compliance_static()` from live NETCONF sockets, validating all 7 operational paths. Like HSRP/ROAS/OSPF (and unlike the dual-transport SNMP/Syslog/STP suites), static routing is **NETCONF-only**, so these tests are *not* parametrized over `TRANSPORT` a single `mock_transport = "NETCONF"` fixture is threaded through every call.

#### Test Scenarios Covered (7 Tests):
1. **`test_compliance_static_already_compliant`**: Confirms that when all expected routes exist with matching AD and interfaces, `mock_log.info` is called once, `mock_log.warning` is not called, and `initial_issues` remains empty.
2. **`test_compliance_static_non_compliant_and_config_success`**: Simulates an administrative distance mismatch (`(Static Routing) AD Mismatch`), verifies remediation executes, and status resolves to `OperationalStatus.SUCCESS`.
3. **`test_compliance_static_config_failed`**: Simulates a NETCONF `<edit-config>` RPC rejection, confirming status is updated to `FAILED_CONFIG` and captured under `critical_issues`.
4. **`test_compliance_static_post_validation_successful`**: Tests closed-loop recovery: initial check fails → NETCONF RPC applied → re-collected operational state passes post-validation.
5. **`test_compliance_static_post_validation_failed`**: Tests failure handling when a route remains drifted after remediation, asserting status is set to `FAILED_VALIDATION`.
6. **`test_compliance_static_empty`**: Verifies that an empty NetBox context completes gracefully with zero actions and zero errors.
7. **`test_compliance_static_dry_run`**: Verifies that when `DRY_RUN = True`, drift is recorded, but no NETCONF RPCs are transmitted to physical hardware.

#### Code Excerpt (`test_compliance_static.py`):

![Static Route Compliance Test Code](screenshots/unit-test-code-compliance-static.png)

```python
@patch("src.compliance.routing.static_routes.compliance.build_static")
@patch("src.compliance.routing.static_routes.compliance.check_static")
def test_compliance_static_already_compliant(
        mock_check_static, mock_build_static, mock_sesh, mock_context,
        mock_device_result, mock_log, mock_transport
):
    mock_build_static.return_value = []
    mock_check_static.return_value = (True, [])

    result = compliance_static(
        mock_sesh, "192.168.1.1", mock_context, {}, mock_device_result,
        mock_log, mock_transport
    )

    mock_log.info.assert_called_once()
    mock_log.warning.assert_not_called()
    assert result["initial_issues"] == []
    assert any("Already Compliant" in a
               for a in result["actions_taken"]
               )


@patch("src.compliance.routing.static_routes.compliance.configure_static")
@patch("src.compliance.routing.static_routes.compliance.build_static")
@patch("src.compliance.routing.static_routes.compliance.check_static")
def test_compliance_static_non_compliant_and_config_success(
        mock_check_static, mock_build_static, mock_configure_static, mock_sesh, mock_context,
        mock_device_result, mock_log, mock_transport
):
    mock_build_static.return_value = []
    mock_check_static.side_effect = [(False, ["(Static Routing) AD Mismatch"]), (True, [])]
    mock_configure_static.return_value = {
        "status": OperationalStatus.SUCCESS.value,
        "summary": "Static Route Successfully Configured"
    }

    result = compliance_static(
        mock_sesh, "192.168.1.1", mock_context, {}, mock_device_result,
        mock_log, mock_transport
    )

    mock_configure_static.assert_called_once()
    mock_log.warning.assert_called_once()
    assert any("(Static Routing) AD Mismatch" in a for a in result["initial_issues"])
    assert any("Static Route Successfully Configured" in a for a in result["actions_taken"])
    assert result["status"] == OperationalStatus.SUCCESS.value
```

#### Terminal Execution:

![Static Route Compliance Unit Tests Terminal](screenshots/unit-test-compliance-passed.png)

```bash
$ PYTHONPATH=. pytest tests/unit/compliance/routing/test_compliance_static.py -v -W "ignore:TripleDES has been moved"
============================= test session starts ==============================
platform linux -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0 -- /home/rich/Documents/network-automation-engine-main/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/rich/Documents/network-automation-engine-main
collected 7 items

tests/unit/compliance/routing/test_compliance_static.py::test_compliance_static_already_compliant PASSED                 [ 14%]
tests/unit/compliance/routing/test_compliance_static.py::test_compliance_static_non_compliant_and_config_success PASSED [ 28%]
tests/unit/compliance/routing/test_compliance_static.py::test_compliance_static_config_failed PASSED                    [ 42%]
tests/unit/compliance/routing/test_compliance_static.py::test_compliance_static_post_validation_successful PASSED        [ 57%]
tests/unit/compliance/routing/test_compliance_static.py::test_compliance_static_post_validation_failed PASSED            [ 71%]
tests/unit/compliance/routing/test_compliance_static.py::test_compliance_static_empty PASSED                              [ 85%]
tests/unit/compliance/routing/test_compliance_static.py::test_compliance_static_dry_run PASSED                            [100%]

============================== 7 passed in 0.67s ===============================
```

---

### Test Suite Execution Summary

| Test Suite | File Path | Scope & Boundary Scenarios Covered | Status | Execution Time |
| :--- | :--- | :--- | :---: | :---: |
| **NETCONF Route Builder** | `tests/unit/collectors/netconf/test_build_static.py` | Full matrix: recursive, exit interface, fully specified, custom AD, route name tags, empty boundaries | **PASSED (25/25)** | 0.11s |
| **Static Compliance Suite** | `tests/unit/compliance/routing/test_compliance_static.py` | State-machine reconciliation, bypass logic, NETCONF `<edit-config>` remediation, dry-run safety, post-validation | **PASSED (7/7)** | 0.67s |
| **Total** | | **Comprehensive Offline NETCONF Routing Test Suite** | **32 / 32** | **0.78s** |

---

### Return to Main Repository

This module is part of a broader Network Automation Engine portfolio.

**Explore other modules:**
- [VLAN Compliance & Remediation](../vlan-compliance/)
- [Access Port Compliance & Remediation](../access-ports/)
- [Trunk Port Compliance & Remediation](../trunk-ports/)
- [Interface Compliance & Remediation](../interface-compliance/)
- [Spanning Tree Protocol (STP) Compliance](../stp-compliance/)
- [Syslog Compliance & Remediation](../syslog-compliance/)
- [SNMP Compliance & Remediation](../snmp-compliance/)
- [Router-on-a-Stick (ROAS) Compliance](../roas-compliance/)
- [OSPF Dynamic Routing Compliance](../ospf-compliance/)
- [HSRP First Hop Redundancy Compliance](../hsrp-compliance/)
- [F5 BIG-IP LTM Cloud Load Balancing](../f5-big-ip-ltm-lab/)

**[Return to Main Repository README](../README.md)**
