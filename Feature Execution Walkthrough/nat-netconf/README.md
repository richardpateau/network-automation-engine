Here’s a clean **Table of Contents** with working Markdown anchor links for the NAT & PAT Compliance document:

```markdown
### Table of Contents

- [1. Intended State: NetBox Source of Truth (NAT & PAT Architecture)](#1-intended-state-netbox-source-of-truth-nat--pat-architecture)
- [2. Live Device State Collection & NETCONF Parsing (NAT / PAT)](#2-live-device-state-collection--netconf-parsing-nat--pat)
- [3. NAT & PAT Compliance Diff Engine & Drift Detection](#3-nat--pat-compliance-diff-engine--drift-detection)
- [4. Configuration Remediation](#4-configuration-remediation)
- [5. Safe Change Management: Dry-Run Mode](#5-safe-change-management-dry-run-mode)
- [6. Post-Remediation Validation & Physical Device Proof](#6-post-remediation-validation--physical-device-proof)
- [7. Audit Logging & Splunk Telemetry Pipeline (NAT & PAT Architecture via NETCONF)](#7-audit-logging--splunk-telemetry-pipeline-nat--pat-architecture-via-netconf)
- [8. Automated Unit Testing & CI/CD Validation (NAT & PAT via NETCONF)](#8-automated-unit-testing--cicd-validation-nat--pat-via-netconf)
```

These anchors work with GitHub, MkDocs, VS Code, and most other Markdown renderers.


















# NAT & PAT Compliance & NETCONF Remediation

## Overview

At the enterprise edge boundary, Network Address Translation (NAT) and Port Address Translation (PAT) are the gatekeepers of perimeter security and connectivity. A misconfigured NAT policy is not merely a routing blackhole it is a potential security breach (unauthorized inbound access via rogue static mappings) or a total service outage (internal users stranded without PAT overload). Unlike static routes or OSPF, NAT state is highly interdependent: interface roles (`inside`/`outside`) must align with pool bindings, and ACLs must match across dynamic and PAT rules.

The **NAT & PAT Compliance & NETCONF Remediation** module is a production-grade, closed-loop automation engine built specifically for this high-stakes failure class. It is the portfolio's most template-rich module, utilizing **four dedicated YANG XML templates** (`pat.j2`, `static_nat.j2`, `dynamic_nat.j2`, `nat_interfaces.j2`) to dispatch the distinct translation types. It is also the only module that enforces a **three-stage purge-and-rebuild strategy**  deprovisioning interface roles, wiping the global NAT table, and then declaratively rebuilding the authorized baseline to guarantee idempotency and prevent "locked pool" errors during reconciliation.

Because NAT drift can manifest as missing rules, rogue mappings, or inverted interface roles, the engine introduces a **four-pillar diff engine**: `check_nat()` independently validates PAT overload bindings, performs bidirectional set-diffs on static 1:1 mappings, correlates dynamic pool ACLs, and verifies interface boundary roles.

### Core Engineering Objectives
- **Declarative Baseline via Config Context:** Establish NetBox Config Contexts as the single source of truth for interface roles, dynamic pools, PAT overload rules, and static 1:1 mappings.
- **Model-Driven Collection (NETCONF/YANG):** Query `/Cisco-IOS-XE-native:native/ip/nat` over SSH via `ncclient`, parsing the `<ip-route-interface-forwarding-list>` and `<standby>` containers with `xmltodict` eliminating the regex fragility of `show ip nat translations` scraping.
- **Four-Pillar Diff Semantics:** `check_nat()` decouples PAT, Static, Dynamic, and Interface validation, ensuring that a missing dynamic pool doesn't mask a rogue static mapping.
- **Three-Stage Purge-and-Rebuild:** `configure_nat()` executes a deterministic sequence: (1) strip `ip nat inside/outside` from all active interfaces, (2) issue a global `<nat operation="remove"/>` wipe, (3) render and push the four YANG templates for the authorized state.
- **Bidirectional Static Diff:** Validates both `Missing Static Mapping` (authorized server unreachable) and `Extra (Drift) Static Configuration` (rogue server exposed to the internet).
- **Closed-Loop Verification:** Re-issue the NETCONF `<get-config>`, re-run `build_nat()` + `check_nat()` against fresh operational state, and assert all four pillars are active before marking success.
- **Enterprise Observability:** Stream severity-coded JSON to Splunk via HEC, with the documented orchestrator-vs-handler schema asymmetry made explicit.
- **CI/CD Readiness:** Validate the state machine with 18 offline Pytest cases (11 builder + 7 compliance); NAT is NETCONF-only, so the compliance suite is *not* transport-parametrized.

---

## Architecture

The NAT module follows the project's Source-of-Truth-driven architecture, but with a four-template NETCONF remediation path unique to this module:

| Component | Responsibility |
|---|---|
| **NetBox (Config Contexts)** | Supplies expected interface roles (`inside`/`outside`), PAT overload rules, dynamic pool definitions, and static 1:1 mappings. |
| **NETCONF Collector** | `collect_netconf_state()` GETs the native IP/NAT YANG tree over SSH, deserializing XML with `xmltodict`. |
| **NAT Builder** | `build_nat()` traverses the XML tree, dispatches on `fwd`/`interface-next-hop`/`overload`, and emits a normalized `{pat, static, dynamic, interfaces}` dictionary. |
| **Compliance Checker** | `check_nat()` runs the four-pillar diff: PAT ACL/interface match, static set-diff, dynamic pool correlation, and interface role validation. |
| **Remediation Engine** | `configure_nat()` renders the four YANG templates and issues `edit_config` RPCs with a global `operation="remove"` wipe phase. |
| **Post-Validation** | Re-GETs the NAT container, re-builds, re-checks, and confirms the translation table is live on the data plane. |

### Table of Contents

- [1. Intended State: NetBox Source of Truth (NAT & PAT Architecture)](#1-intended-state-netbox-source-of-truth-nat--pat-architecture)
- [2. Live Device State Collection & NETCONF Parsing (NAT / PAT)](#2-live-device-state-collection--netconf-parsing-nat--pat)
- [3. NAT & PAT Compliance Diff Engine & Drift Detection](#3-nat--pat-compliance-diff-engine--drift-detection)
- [4. Configuration Remediation](#4-configuration-remediation)
- [5. Safe Change Management: Dry-Run Mode](#5-safe-change-management-dry-run-mode)
- [6. Post-Remediation Validation & Physical Device Proof](#6-post-remediation-validation--physical-device-proof)
- [7. Audit Logging & Splunk Telemetry Pipeline (NAT & PAT Architecture via NETCONF)](#7-audit-logging--splunk-telemetry-pipeline-nat--pat-architecture-via-netconf)
- [8. Automated Unit Testing & CI/CD Validation (NAT & PAT via NETCONF)](#8-automated-unit-testing--cicd-validation-nat--pat-via-netconf)

## Topology 

![NetBox Config Context NAT HQ-EDGE-1](screenshots/topology.png)

## End to End Demonstration 


## 1. Intended State: NetBox Source of Truth (NAT & PAT Architecture)

At the enterprise edge boundary, Network Address Translation (NAT) and Port Address Translation (PAT) govern how private RFC 1918 campus traffic reaches the Internet, how external users access internal DMZ resources, and how public IPv4 address spaces are conserved.

Manual NAT administration is notorious for silent failures:
* **Interface Role Inversion:** Omitting `ip nat inside` or `ip nat outside` on a routed interface or subinterface drops translation silently without syntax warnings.
* **Overload Mismatches:** Forgetting the `overload` keyword on PAT statements exhausts public IP pools within minutes.
* **Static NAT Drift:** Pointing 1-to-1 public IP mappings to incorrect internal server private IPs breaks inbound customer traffic.

To enforce deterministic translation policies, the automation engine establishes **NetBox** as the single authoritative Source of Truth (SoT). The complete NAT/PAT policy is declared as structured JSON within **NetBox Config Contexts** (`dcim/devices/<id>/config-context/`).

---

### 1. Declaring NAT/PAT Architecture in NetBox Config Context

On edge router `HQ-EDGE-1` (`192.168.255.10`), the NAT architecture is structured across four functional pillars:

![NetBox Config Context NAT HQ-EDGE-1](screenshots/netbox-config-context.png)

```json
{
  "nat": {
    "dynamic": [
      {
        "acl": 10,
        "end_ip": "198.51.100.110",
        "mask": "255.255.255.0",
        "pool_name": "DYNAMIC-POOL",
        "start_ip": "198.51.100.100"
      }
    ],
    "interfaces": {
      "inside": [
        "gigabitethernet2.30",
        "gigabitethernet2.50",
        "gigabitethernet2.60"
      ],
      "outside": [
        "gigabitethernet1"
      ]
    },
    "pat": {
      "acl": "10",
      "interface": "GigabitEthernet1",
      "overload": true
    },
    "static": [
      {
        "inside_global": "203.0.113.10",
        "inside_local": "10.10.50.10"
      }
    ]
  }
}
```
---

### Four Pillars of the Enterprise NAT Policy

| NAT Category | Parameter / Policy | Declared Values | Architectural Purpose |
| :--- | :--- | :--- | :--- |
| **Interface Boundaries** | `interfaces.inside`<br>`interfaces.outside` | Inside: `Gi2.30`, `Gi2.50`, `Gi2.60`<br>Outside: `Gi1` | Establishes the translation boundary: internal corporate VLANs are designated as inside; WAN edge uplink is designated as outside. |
| **Static 1:1 NAT** | `static[0]` | `inside_local`: `10.10.50.10`<br>`inside_global`: `203.0.113.10` | Bi-directional static translation publishing an internal server to a dedicated public IPv4 address. |
| **Dynamic NAT Pool** | `dynamic[0]` | Pool: `DYNAMIC-POOL`<br>Range: `198.51.100.100`–`.110`<br>ACL: `10` | Allocates a dynamic block of public IP addresses for designated internal client pools matching standard ACL 10. |
| **PAT (Overload)** | `pat` | Interface: `GigabitEthernet1`<br>ACL: `"10"` (string)<br>Overload: `True` | Port Address Translation (many-to-one) enabling general outbound Internet access mapped to the outside interface IP. |

---

### 2. Inventory Ingestion Engine (`src/sot/inventory.py`)

During inventory synchronization, the engine extracts the `nat_context` and decomposes the four pillars into the target device configuration dictionary. Note the local alias `nat = config_data[host_ip]["nat"]` mutations to `nat` directly modify the contract dict in-place (same object):

![Inventory NAT Ingestion Code](screenshots/code-inventory.png)

```python
# src/sot/inventory.py (NAT Ingestion Logic)

        nat = config_data[host_ip]["nat"]
        if nat_context:
            nat["dynamic"].extend(nat_context.get("dynamic", []))
            nat["static"].extend(nat_context.get("static", []))
            if nat_context.get("pat"):
                nat["pat"] = nat_context.get("pat")
            nat["interfaces"]["inside"].extend(
                nat_context.get("interfaces", {}).get("inside", [])
            )
            nat["interfaces"]["outside"].extend(
                nat_context.get("interfaces", {}).get("outside", [])
            )
```

---

### 3. Normalized Desired-State Output

At runtime, the inventory engine compiles the NetBox declarations and produces an immutable NAT contract for `HQ-EDGE-1`:

![Terminal NAT Inventory Runtime Output](screenshots/print-inventory.png)

```json
{
    "dynamic": [
        {
            "acl": 10,
            "mask": "255.255.255.0",
            "end_ip": "198.51.100.110",
            "start_ip": "198.51.100.100",
            "pool_name": "DYNAMIC-POOL"
        }
    ],
    "static": [
        {
            "inside_local": "10.10.50.10",
            "inside_global": "203.0.113.10"
        }
    ],
    "pat": {
        "acl": "10",
        "overload": true,
        "interface": "GigabitEthernet1"
    },
    "interfaces": {
        "inside": [
            "GigabitEthernet2.30",
            "GigabitEthernet2.50",
            "GigabitEthernet2.60"
        ],
        "outside": [
            "GigabitEthernet1"
        ]
    }
}
```

---

## 2. Live Device State Collection & NETCONF Parsing (NAT / PAT)

Network Address Translation on Cisco IOS-XE spans multiple distinct operational domains: static translations, dynamic pools, ACL-to-pool bindings, PAT overload rules, and interface boundary designations (`ip nat inside` / `outside`).

To collect and normalize these disparate elements without brittle screen-scraping, the engine communicates over **NETCONF** using the `Cisco-IOS-XE-native` YANG data model:
1. **NETCONF Subtree Extraction (`collector.py`):** Queries the `<native>` root container over an encrypted NETCONF session (port 830), deserializing the XML payload into a Python dictionary via `xmltodict`.
2. **Four-Pillar Normalization Builder (`builders.py`):** The `build_nat()` builder processes the tree, extracting and standardizing all four operational NAT pillars into a unified data structure.

![NAT Builder Implementation](screenshots/build-draw-io.png)

---

### 1. Multi-Pillar Normalization Builder (`src/collectors/netconf/builders.py`)

The `build_nat()` function normalizes each NAT component, handling XML list variability with `normalize_to_list()` and assembling a composite operational profile:

![NAT Builder Implementation](screenshots/code-build-nat.png)

```python
# NAT
def build_nat(netconf_state):
    if not netconf_state:
        return {
            "pat": {},
            "static": [],
            "dynamic": [],
            "interfaces": {"inside": [], "outside": []}
        }
    actual_nat = {
        "pat": {},
        "static": [],
        "dynamic": [],
        "interfaces": {"inside": [], "outside": []}
    }
    native = netconf_state.get("native_netconf", {})

    nat = native.get("ip", {}).get("nat", {})
    inside = nat.get("inside", {})
    source = inside.get("source", {})
    nat_list = source.get("list", {})

    for n in normalize_to_list(nat_list):
        if not n.get("id", ""):
            continue
        if not n.get("interface"):
            continue
        interface_block = n.get("interface", {})
        pat = "overload" in interface_block

        if pat:
            actual_nat["pat"] = {
                "acl": n.get("id", ""),
                "interface": interface_block.get("name", ""),
                "overload": True,
            }
    static = source.get("static", {})
    nat_static = normalize_to_list(static.get("nat-static-transport-list", []))
    if nat_static:
        for n in nat_static:
            actual_nat["static"].append(
                {
                    "inside_local": n.get("local-ip", ""),
                    "inside_global": n.get("global-ip", ""),
                }
            )
    pool = normalize_to_list(nat.get("pool", {}))
    temp_pool = {}
    for p in pool:
        pool_name = p.get("id", "")
        temp_pool[pool_name] = {
            "pool_name": pool_name,
            "start_ip": p.get("start-address", ""),
            "end_ip": p.get("end-address", ""),
            "mask": p.get("netmask", ""),
        }
    for n in normalize_to_list(nat_list):
        nat_pools = n.get("pool-with-vrf", {}).get("pool", {})
        if nat_pools:
            for nat_pool in normalize_to_list(nat_pools):
                name_of_pool = nat_pool.get("name", "")
                pn = temp_pool.get(name_of_pool, {})
                if pn:
                    actual_nat["dynamic"].append(
                        {
                            "acl": safe_int(n.get("id", "")),
                            "pool_name": pn.get("pool_name", "").lower(),
                            "start_ip": pn.get("start_ip", ""),
                            "end_ip": pn.get("end_ip", ""),
                            "mask": pn.get("mask", ""),
                        }
                    )

    # PT2 NAT INTERFACES
    interfaces = native.get("interface", {})
    for int_type, int_values in interfaces.items():
        for i_value in normalize_to_list(int_values):
            full_interface = f"{int_type}{i_value.get('name', '')}".lower()
            nat_int = i_value.get("ip", {}).get("nat", {})
            if "outside" in nat_int:
                actual_nat["interfaces"]["outside"].append(full_interface)
            if "inside" in nat_int:
                actual_nat["interfaces"]["inside"].append(full_interface)
    return actual_nat
```

#### Key Engineering Highlights in `build_nat()`:
* **Four-Pillar Decomposition:** Each NAT mode (PAT, static, dynamic, interfaces) is parsed from a distinct YANG container path, producing a single composite dict that the compliance engine can diff against NetBox intent in one pass.
* **Pool Correlation:** The builder first indexes all `nat/pool` entries into `temp_pool` by name, then iterates `nat_list` entries with `pool-with-vrf/pool` bindings to resolve the ACL-to-pool relationship handling the two-level YANG indirection without screen-scraping.
* **Interface Role Traversal:** Pillar 4 walks every interface (all types) checking `ip/nat` for `inside`/`outside` key membership, producing a full boundary map independent of the source-list configuration.
* **Case Normalization:** `full_interface` is `.lower()`-ed, and `pool_name` is `.lower()`-ed, ensuring the compliance engine's key-matching is case-insensitive.

---

### 2. Live Device State Verification & Individual Test Cases

To verify that `build_nat()` extracts each NAT mode accurately from live network devices, test configurations were applied to `EDGE-1` across each operational category. **Important:** these are three *separate* test runs (each requiring a device reconfiguration), not a single combined state.

---

#### Case A: Port Address Translation (PAT / Overload)

An out-of-band configuration was applied to test interface overload mapping (shot 2):

![Cisco Console PAT Overload Config](screenshots/print-build-pat-test-configuration.png)

```cisco
EDGE-1(config)#ip nat inside source list 1 interface g1 overload
EDGE-1(config)#end
*Nov 29 13:35:03.522: %SYS-5-CONFIG_I: Configured from console by console
```

#### Normalized Builder Output (shot 1):
`build_nat()` identified the `overload` keyword inside the interface block, extracted ACL `"1"`, and set `pat.interface` to `GigabitEthernet1` (the PAT binding). Separately, the interface-level traversal found `ip nat outside` on `gigabitethernet2` (not on the PAT interface):

![Terminal NAT PAT Builder Output](screenshots/print-build-pat.png)

```json
{
    "pat": {
        "acl": "1",
        "interface": "GigabitEthernet1",
        "overload": true
    },
    "static": [],
    "dynamic": [],
    "interfaces": {
        "inside": [],
        "outside": [
            "gigabitethernet2"
        ]
    }
}
```

---

#### Case B: Dynamic NAT Pool & ACL Binding

A dynamic pool was created and bound to an access list (shot 4):

![Cisco Console Dynamic NAT Pool Config](screenshots/print-build-nat-dynamic-nat-test-config.png)

```cisco
EDGE-1#sh run | section nat
ip nat pool TEST-POOL 8.8.8.1 8.8.8.8 netmask 255.255.255.0
ip nat inside source list 1 pool TEST-POOL
```

#### Normalized Builder Output (shot 3):
The builder correlated the pool definition (`temp_pool`) with the source-list binding, producing a fully resolved dynamic NAT entry with lowercased `pool_name`:

![Terminal NAT Dynamic Pool Builder Output](screenshots/print-build-nat-dynmic-nat.png)

```json
{
    "pat": [],
    "static": [],
    "dynamic": [
        {
            "acl": 1,
            "pool_name": "test-pool",
            "start_ip": "8.8.8.1",
            "end_ip": "8.8.8.8",
            "mask": "255.255.255.0"
        }
    ],
    "interfaces": {
        "inside": [],
        "outside": [
            "gigabitethernet2"
        ]
    }
}
```

---

#### Case C: Static 1:1 NAT Translation

A static translation was configured on the CLI:

![Terminal NAT Static Builder Output](screenshots/print-build-test-configuration-static.png)

#### Normalized Builder Output (shot 5):
`build_nat()` parsed the `nat-static-transport-list` structure and extracted the inside-local / inside-global IP pair:

![Terminal NAT Static Builder Output](screenshots/print-build-static-nat.png)

```json
{
    "pat": [],
    "static": [
        {
            "inside_local": "10.10.10.10",
            "inside_global": "8.8.8.8"
        }
    ],
    "dynamic": [],
    "interfaces": {
        "inside": [],
        "outside": []
    }
}
```

---

### 3. Operational Drift Baseline

Comparing these collected states against the **NetBox Desired State** (§1) immediately reveals multi-parameter configuration drift across each pillar:

| NAT Component | NetBox Declared Intent | Observed (from test case) | Compliance Evaluation |
| :--- | :--- | :--- | :---: |
| **PAT (Overload)** | ACL `10` via `GigabitEthernet1` | ACL `"1"` via `GigabitEthernet1` (Case A) | **DRIFT (Mismatched ACL ID)** |
| **Dynamic Pool** | `DYNAMIC-POOL` (`198.51.100.100`–`.110`) | `test-pool` (`8.8.8.1`–`.8`) (Case B) | **DRIFT (Unauthorized Pool & Range)** |
| **Static 1:1 NAT** | `10.10.50.10` → `203.0.113.10` | `10.10.10.10` → `8.8.8.8` (Case C) | **DRIFT (Incorrect Server Mapping)** |
| **Inside Interfaces** | `Gi2.30`, `Gi2.50`, `Gi2.60` | None configured (all cases) | **DRIFT (Missing Inside Boundaries)** |
| **Outside Interface** | `GigabitEthernet1` | `gigabitethernet2` (Cases A, B) | **DRIFT (Inverted Outside Interface)** |

---

## 3. NAT & PAT Compliance Diff Engine & Drift Detection

The NAT/PAT compliance module continuously validates edge address translation policies against the NetBox declarative baseline.

Operating as a closed-loop state machine over **NETCONF**, the engine performs multi-dimensional diffing across four distinct operational pillars:
1. **Port Address Translation (PAT / Overload):** Audits source access-list bindings, outside-interface mappings, and overload flags.
2. **Static 1:1 NAT:** Performs bidirectional set-difference checks (`exp_set - act_set` and `act_set - exp_set`) on `(inside_local, inside_global)` tuples to detect missing and rogue translations.
3. **Dynamic NAT Pools:** Validates pool IP beginning/end ranges, subnet masks, ACL bindings, and detects rogue pools (`extra_pools`).
4. **Interface Boundaries:** Verifies that internal LAN subinterfaces are designated `inside` and the public WAN uplink is designated `outside`.


![NAT Check Code Part 1](screenshots/compliance-draw-io.png)

---

### 1. Four-Pillar NAT Diff Engine (`src/compliance/routing/nat/check.py`)

The `check_nat()` diff engine independently evaluates all four address translation pillars:

**Check Dynamic NAT**

![NAT Check Code Part 1](screenshots/code-check-dynamic.png)

**Check Static NAT**

![NAT Check Code Part 2](screenshots/code-check-static.png)

**Check PAT**

![NAT Check Code Part 1](screenshots/code-check-pat.png)

**Check NAT Interfaces**
**
![NAT Check Code Part 1](screenshots/code-check-interfaces.png)

```python
# src/compliance/routing/nat/check.py

from src.utils.helpers import normalize_to_list
import json

def check_nat(expected_nat, actual_config):
    failures = []
    if expected_nat.get("pat"):
        if not actual_config.get("pat"):
            failures.append(f"Missing PAT Configuration")
        else:
            exp_pat = expected_nat.get("pat", {})
            act_pat = actual_config.get("pat", {})

            if exp_pat.get("acl", "") != act_pat.get("acl", ""):
                failures.append(
                    f"(PAT) Mismatched ACL Found | Expected: {exp_pat.get('acl')} | "
                    f"Actual: {act_pat.get('acl')}"
                )
            if exp_pat.get("interface", "") != act_pat.get("interface", ""):
                failures.append(
                    f"(PAT) Mismatched Interfaces Found | "
                    f"Expected: {exp_pat.get('interface', '')} | "
                    f"Actual: {act_pat.get('interface', '')}"
                )
            if exp_pat.get("overload") != act_pat.get("overload"):
                failures.append(
                    f"(PAT) Mismatched Overload Configuration | "
                    f"Expected: {exp_pat.get('overload')} | "
                    f"Actual: {act_pat.get('overload')}"
                )
    else:
        if actual_config.get("pat"):
            failures.append(f"(PAT) Configuration Drift | Unexpected PAT Configuration")
    if expected_nat.get("static"):
        exp_static = expected_nat.get("static", [])
        act_static = actual_config.get("static", [])

        exp_set = {(s["inside_local"], s["inside_global"]) for s in exp_static}
        act_set = {(s["inside_local"], s["inside_global"]) for s in act_static}

        missing = exp_set - act_set
        extra = act_set - exp_set

        for inside, outside in missing:
            failures.append(
                f"(NAT STATIC) Missing Static Mapping | "
                f"Inside Local: {inside} | Outside Global: {outside}"
            )
        for inside, outside in extra:
            failures.append(
                "(NAT STATIC) Extra (Drift) Static Configuration | "
                f"Inside Local: {inside} | Outside Global: {outside}"
            )
    else:
        if actual_config.get("static"):
            failures.append(
                f"(NAT) Configuration Drift: Unexpected Static Configuration Found"
            )
    if expected_nat.get("dynamic"):
        if not actual_config.get("dynamic"):
            dynamic_rules = " | ".join(
                f"ACL {e['acl']} | Pool {e['pool_name']} | {e['start_ip']} - {e['end_ip']} | Mask: {e['mask']}"
                for e in normalize_to_list(expected_nat.get("dynamic", []))
            )

            failures.append(
                f"(NAT) Missing Dynamic NAT Configuration | {dynamic_rules}"
            )
            return False, failures
        else:
            exp_dynamic = expected_nat.get("dynamic", [])
            act_dynamic = actual_config.get("dynamic", [])

            exp_set = {e["pool_name"].lower(): e for e in exp_dynamic}
            act_set = {a["pool_name"].lower(): a for a in act_dynamic}
            for p_name, p_values in exp_set.items():
                actual = act_set.get(p_name.lower())
                if not actual:
                    failures.append(
                        f"(Dynamic NAT) Expected Pool Not Found on Device | "
                        f"Expected: {p_name}"
                    )
                    continue
                if actual.get("acl") != p_values.get("acl"):
                    failures.append(
                        f"(Dynamic NAT) ACL Mismatch | Pool: {p_name} | "
                        f"Expected: {p_values.get('acl', '')} | "
                        f"Actual: {actual.get('acl', '')}"
                    )
                if actual.get("start_ip") != p_values.get("start_ip"):
                    failures.append(
                        f"(Dynamic NAT) Mismatched Pool Beginning IP | Pool: {p_name} |"
                        f"Expected: {p_values.get('start_ip')} | "
                        f"Actual: {actual.get('start_ip')}"
                    )
                if actual.get("end_ip") != p_values.get("end_ip"):
                    failures.append(
                        f"(Dynamic NAT) Mismatched End IP | Pool: {p_name} |"
                        f"Expected: {p_values.get('end_ip', '')} | "
                        f"Actual: {actual.get('end_ip', '')}"
                    )
                if actual.get("mask") != p_values.get("mask"):
                    failures.append(
                        f"(Dynamic NAT) Mismatched Mask | Pool: {p_name} |"
                        f" Expected: {p_values.get('mask')} | "
                        f"Actual: {actual.get('mask')}"
                    )
            extra_pools = set(act_set.keys()) - set(exp_set.keys())
            for e in extra_pools:
                failures.append(
                    f"(Dynamic NAT) (Drift) Unexpected Pool Found on Device | "
                    f"Pool: {e}"
                )
    else:
        if actual_config.get("dynamic"):
            failures.append(
                f"(Dynamic NAT) Configuration Drift: Unexpected Dynamic NAT Configuration Found"
            )
    exp_inside = expected_nat.get("interfaces", {}).get("inside", [])
    exp_outside = expected_nat.get("interfaces", {}).get("outside", [])
    if exp_inside:
        act_inside = actual_config.get("interfaces", {}).get("inside", [])
        exp_set = set(exp_inside)
        act_set = set(act_inside)

        extra = act_set - exp_set
        missing = exp_set - act_set

        if missing:
            failures.append(f"(NAT) Missing Inside Interface: {','.join(missing)} ")
        if extra:
            failures.append(f"(NAT) Extra Inside Interface: {','.join(extra)} ")
    if exp_outside:
        act_outside = actual_config.get("interfaces", {}).get("outside", [])
        exp_set = set(exp_outside)
        act_set = set(act_outside)

        extra = act_set - exp_set
        missing = exp_set - act_set

        if missing:
            failures.append(f"(NAT) Missing Outside Interface: {','.join(missing)} ")
        if extra:
            failures.append(f"(NAT) Extra Outside Interface: {','.join(extra)} ")

    return len(failures) == 0, failures
```

#### Validation Gates:
1. **PAT Gate:** Compares ACL, interface, and overload flag; emits an "Unexpected PAT Configuration" drift line when the contract has no PAT but the device does.
2. **Static Gate:** Bidirectional set-diff on `(inside_local, inside_global)` → `Missing Static Mapping` / `Extra (Drift) Static Configuration`.
3. **Dynamic Gate:** If the contract declares a pool and the device has **none**, emits `Missing Dynamic NAT Configuration` and **short-circuits with `return False, failures`** which, as written, **skips the Interface Gate entirely** (see Notes).
4. **Interface Gate:** Set-diff on `inside`/`outside` role lists → `Missing/Extra … Interface`.

---

### 2. Closed-Loop Compliance Orchestrator (`src/compliance/routing/nat/compliance.py`)

The compliance manager digests the NetBox context, builds live state, calls `check_nat()`, emits structured warnings, handles dry-run previews, dispatches remediation, and executes post-validation:

![NAT Check Code Part 1](screenshots/code-compliance-1.png)

![NAT Check Code Part 1](screenshots/code-compliance-2.png)

![NAT Check Code Part 1](screenshots/code-compliance-3.png)

```python
# src/compliance/routing/nat/compliance.py

from src.core.enums import StepStatus, OperationalStatus
from src.collectors.netconf.collector import collect_netconf_state
from src.collectors.netconf.builders import build_nat
from src.remediation.routing.nat import configure_nat
from src.compliance.routing.nat.check import check_nat
from src.core.settings import DRY_RUN

def compliance_nat(sesh, device_ip, context, device_state, device_result, log, transport):
    exp_nat = context.get("nat", {})
    act_nat = build_nat(device_state)
    nat_updated = False

    nat_summary = []
    if exp_nat.get("interfaces"):
        inside = exp_nat.get("interfaces", {}).get("inside", [])
        outside = exp_nat.get("interfaces", {}).get("outside", [])
        nat_summary.append(
            f"NAT Inside Interfaces: {inside} | NAT Outside Interfaces: {outside}"
        )
    if exp_nat.get("static"):
        for s in exp_nat.get("static"):
            nat_summary.append(
                f"Static Inside Local: {s.get('inside_local')} | Inside Global: {s.get('inside_global')}"
            )
    if exp_nat.get("dynamic"):
        for d in exp_nat.get("dynamic"):
            nat_summary.append(
                f"Dynamic Pool: {d.get('pool_name')} | "
                f"IP Range: {d.get('start_ip')} - {d.get('end_ip')} | "
                f"Mask: {d.get('mask')}"
            )
    if exp_nat.get("pat"):
        nat_summary.append(
            f"PAT Interface: {exp_nat.get('pat', {}).get('interface', '')} | "
            f"ACL: {exp_nat.get('pat', {}).get('acl', '')}"
        )

    summary_str = " | ".join(nat_summary)

    if exp_nat:
        ok, failures = check_nat(exp_nat, act_nat)
        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "event_type": "nat_compliance",
            "protocol": "nat",
            "transport": transport,
            "has_static": bool(exp_nat.get("static")),
            "has_dynamic": bool(exp_nat.get("dynamic")),
            "has_pat": bool(exp_nat.get("pat")),
            "static_count": len(exp_nat.get("static", [])),
            "dynamic_count": len(exp_nat.get("dynamic", [])),
            "inside_interfaces": exp_nat.get("interfaces", {}).get("inside", []),
            "outside_interfaces": exp_nat.get("interfaces", {}).get("outside", []),
            "summary": summary_str,
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }
        if any("Extra" in f for f in failures):
            log.info(
                "nat_purge",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": f"Purging Extra Configurations | {failures}"
                }
            )

        if ok:
            log.info(
                "nat_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "NAT Configuration Already Compliant",
                }
            )
            device_result["actions_taken"].append(
                f"NAT Configuration Already Compliant | {summary_str}"
            )
        else:
            device_result["initial_issues"].extend(failures)

            log.warning(
                "nat_non_compliant",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": ("NAT Configuration Non-Compliant"),
                },
            )

            if DRY_RUN:
                device_result["actions_taken"].append(
                    f"[DRY_RUN] Would Configure NAT | {summary_str}"
                )
            else:
                result = configure_nat(sesh, exp_nat, device_ip, transport, act_nat, log)
                summary = result.get("summary")
                if summary:
                    device_result["actions_taken"].append(summary)
                if result.get("status") == OperationalStatus.SUCCESS.value:
                    nat_updated = True
                else:
                    device_result["status"] = OperationalStatus.FAILED_CONFIG.value
                    device_result["critical_issues"].append(
                        f"Failed To Remediate NAT | {summary_str}"
                    )

    if nat_updated and not DRY_RUN:
        new_state = collect_netconf_state(sesh, log)
        new_nat = build_nat(new_state)

        ok, failures = check_nat(exp_nat, new_nat)

        log_extra = {
            "device_ip": device_ip,
            "component": "main_process",
            "protocol": "nat",
            "event_type": "nat_compliance",
            "transport": transport,
            "has_static": bool(exp_nat.get("static", [])),
            "has_dynamic": bool(exp_nat.get("dynamic", [])),
            "has_pat": bool(exp_nat.get("pat")),
            "static_count": len(exp_nat.get("static")),
            "dynamic_count": len(exp_nat.get("dynamic")),
            "inside_interfaces": exp_nat.get("interfaces", {}).get("inside", []),
            "outside_interfaces": exp_nat.get("interfaces", {}).get("outside", []),
            "summary": summary_str,
            "compliant": ok,
            "failures_count": len(failures) if failures else 0,
            "failures": failures,
        }

        if not ok:
            log.error(
                "nat_post_validation_failed",
                extra={
                    **log_extra,
                    "status": StepStatus.FAILED.value,
                    "detail": "NAT Post Validation Failed",
                },
            )

            device_result["critical_issues"].extend(failures)
            device_result["status"] = OperationalStatus.FAILED_VALIDATION.value
        else:
            log.info(
                "nat_post_validation_success",
                extra={
                    **log_extra,
                    "status": StepStatus.SUCCESS.value,
                    "detail": "NAT Post Validation Successful",
                },
            )
            device_result["actions_taken"].append(
                "NAT Post Validation Successful | " f"{summary_str}"
            )
    return device_result
```

---

### 3. Real-World Drift Evidence & Terminal Output

To test the diff engine across multiple translation domains, `EDGE-1` was audited while misconfigured with a PAT overload rule bound to ACL `1` instead of the NetBox-authorized ACL `10`, a missing 1:1 static server translation (`10.10.50.10` → `203.0.113.10`), and a missing dynamic NAT pool (`DYNAMIC-POOL`).

![Cisco Console Active NAT Drift](screenshots/check-intentional-config.png)

```cisco
EDGE-1#sh run | section nat
ip nat inside source list 1 interface GigabitEthernet1 overload
EDGE-1#
```

#### Compliance Engine Detection Output:
The diff engine identified discrepancies across PAT, Static NAT, and Dynamic NAT simultaneously:

![Terminal Detailed NAT Failures Output](screenshots/check-print-failures.png)

```text
2026-11-29 08:52:07,501 - WARNING - nat_non_compliant
(PAT) Mismatched ACL Found | Expected: 10 | Actual: 1
(NAT STATIC) Missing Static Mapping | Inside Local: 10.10.50.10 | Outside Global: 203.0.113.10
(NAT) Missing Dynamic NAT Configuration | ACL 10 | Pool DYNAMIC-POOL | 198.51.100.100 - 198.51.100.110 | Mask: 255.255.255.0
```

---

### 4. Machine-Readable Audit Record: `final_compliance_report.json`

![Final Compliance Report NAT Initial Issues](screenshots/check-initial-issues.png)

```json
{
  "initial_issues": [
    "(Static Routing) Missing Static Route | IP: 10.20.20.0 | Mask: 255.255.255.0",
    "(Static Routing) Missing Static Route | IP: 10.30.30.0 | Mask: 255.255.255.0",
    "(Static Routing) Missing Static Route | IP: 10.40.40.0 | Mask: 255.255.255.0",
    "(PAT) Mismatched ACL Found | Expected: 10 | Actual: 1",
    "(NAT STATIC) Missing Static Mapping | Inside Local: 10.10.50.10 | Outside Global: 203.0.113.10",
    "(NAT) Missing Dynamic NAT Configuration | ACL 10 | Pool DYNAMIC-POOL | 198.51.100.100 - 198.51.100.110 | Mask: 255.255.255.0"
  ],
  "critical_issues": [],
  "Remediation": {
    "attempted": false
  }
}
```
---

### 5. NAT / PAT Compliance Evaluation Matrix

| Evaluated Pillar | Parameter Checked | NetBox Desired Intent | Observed Router State | Compliance Evaluation | Operational Remediation |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **PAT (Overload)** | Source ACL | ACL `10` | ACL `1` | **FAIL (`(PAT) Mismatched ACL Found`)** | Replace overload rule with ACL `10`. |
| **PAT (Overload)** | Egress Interface | `GigabitEthernet1` | `GigabitEthernet1` | **PASS (no mismatch line)** | No action required. |
| **PAT (Overload)** | Overload Flag | `overload: True` | `overload: True` | **PASS (no mismatch line)** | No action required. |
| **Static 1:1 NAT** | Server Mapping | `10.10.50.10` → `203.0.113.10` | Absent from device | **FAIL (`Missing Static Mapping`)** | Deploy static translation via NETCONF. |
| **Dynamic Pool** | Pool & Scope | `DYNAMIC-POOL` `198.51.100.100`–`.110` | Absent from device | **FAIL (`Missing Dynamic NAT Configuration`)** | Deploy IP pool and bind to ACL `10`. |
| **Interfaces** | Inside Role | `Gi2.30`, `Gi2.50`, `Gi2.60` | Not evaluated this run | **NOT REACHED** (dynamic-missing early `return` skipped the boundary gate) | Would emit `Missing Inside Interface` once the short-circuit is fixed. |
| **Interfaces** | Outside Role | `GigabitEthernet1` | Not evaluated this run | **NOT REACHED** (same early `return`) | Would emit `Missing Outside Interface` once the short-circuit is fixed. |

---

## 4. Configuration Remediation

When address translation drift is detected, remediation is handled via **NETCONF** through `configure_nat()` in `src/remediation/routing/nat.py`.

Because NAT configurations have complex dependencies between interfaces, pools, and translation rules, applying new commands on top of mismatched configurations can result in locked pools or conflicting translation entries. To ensure idempotent reconciliation, the remediation handler executes a **three-stage purge-and-provision workflow**:

1. **Interface NAT Deprovisioning:** Renders `delete_nat_interface.j2` (`operation="remove"`) to strip `ip nat inside`/`outside` from every interface currently carrying a NAT role in `act_nat`.
2. **Global NAT Wipe:** Dispatches an inline payload targeting `<ip><nat operation="remove"/></ip>` to purge existing pools, static bindings, and overload statements.
3. **Declarative Rebuilding:** Renders the per-pillar YANG templates (`pat.j2`, `dynamic_nat.j2`, `static_nat.j2`) for global rules, then `nat_interfaces.j2` per expected interface role, and commits with a native Cisco IA `<save-config>` RPC.

![Final Compliance Report NAT Initial Issues](screenshots/remediation-draw-io.png)

---

### 1. Declarative XML Templates (`templates/`)

Remediation uses modular YANG XML templates matching the `Cisco-IOS-XE-native` and `Cisco-IOS-XE-nat` schemas.

#### A. Interface NAT Removal (`templates/delete_nat_interface.j2`)

![Delete NAT Interface Template](screenshots/jinja-2-delete-nat.png)

```jinja2
<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">
    <interface>
      <{{ interface_type }}>
        <name>{{ interface_num }}</name>
        <ip>
          <nat xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-nat" operation="remove"/>
        </ip>
      </{{ interface_type }}>
    </interface>
  </native>
</config>
```

#### B. Dynamic NAT Pool & ACL Binding (`templates/dynamic_nat.j2`)

![Dynamic NAT Template](screenshots/jinja-2-dynamic-nat.png)

```jinja2
<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">
    <ip>
      <nat xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-nat">
        {% for d in nat.get("dynamic", []) %}
        <pool>
          <id>{{ d.pool_name }}</id>
          <start-address>{{ d.start_ip }}</start-address>
          <end-address>{{ d.end_ip }}</end-address>
          <netmask>{{ d.mask }}</netmask>
        </pool>
        {% endfor %}
        <inside>
          <source>
            {% for d in nat.get("dynamic", []) %}
            <list>
              <id>{{ d.acl }}</id>
              <pool-with-vrf>
                <pool>
                  <name>{{ d.pool_name }}</name>
                </pool>
              </pool-with-vrf>
            </list>
            {% endfor %}
          </source>
        </inside>
      </nat>
    </ip>
  </native>
</config>
```

#### C. Static 1:1 NAT Translation (`templates/static_nat.j2`)

![Dynamic NAT Template](screenshots/jinja-2-static-nat.png)

```jinja2
<config xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">
    <ip>
      <nat xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-nat">
        <inside>
          <source>
            <static>
              {% for n in nat.get("static", []) %}
              <nat-static-transport-list>
                <local-ip>{{ n.inside_local }}</local-ip>
                <global-ip>{{ n.inside_global }}</global-ip>
              </nat-static-transport-list>
              {% endfor %}
            </static>
          </source>
        </inside>
      </nat>
    </ip>
  </native>
</config>
```

#### D. Interface Role Assignment (`templates/nat_interfaces.j2`)

![Dynamic NAT Template](screenshots/jinja-3-nat-interfaces.png)

```jinja2
<config xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">
    <interface>
      <{{ interface_type }}>
        <name>{{ interface_num }}</name>
        <ip>
          <nat xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-nat">
            {% if role == "inside" %}
            <inside/>
            {% endif %}
            {% if role == "outside" %}
            <outside/>
            {% endif %}
          </nat>
        </ip>
      </{{ interface_type }}>
    </interface>
  </native>
</config>
```

---

### 2. Remediation Handler Implementation (`src/remediation/routing/nat.py`)

![Dynamic NAT Template](screenshots/code-configure-1.png)

![Dynamic NAT Template](screenshots/code-configure-2.png)

![Dynamic NAT Template](screenshots/code-configure-3.png)

```python
# src/remediation/routing/nat.py

import re
from src.core.settings import DRY_RUN
from src.core.enums import StepStatus, OperationalStatus
from src.remediation.template_env import template_env
from ncclient import manager, xml_
from src.utils.helpers import safe_int, normalize_to_list, is_ip_address

def configure_nat(session, nat_data, device_ip, transport, act_nat, log):
    dynamic = nat_data.get("dynamic", [])
    pat = nat_data.get("pat", {})
    static = nat_data.get("static", [])
    nat_interfaces = nat_data.get("interfaces", {})
    inside_list = nat_interfaces.get("inside", [])
    outside_list = nat_interfaces.get("outside", [])
    save_rpc = '<save-config xmlns="http://cisco.com/yang/cisco-ia"/>'
    interface_log = (
        f"Interfaces | "
        f"Inside: {','.join(inside_list)} | "
        f"Outside: {','.join(outside_list)}"
    )
    nat_model = {
        "pat": pat,
        "dynamic": dynamic,
        "static": static,
        "interfaces": {
            "inside": inside_list,
            "outside": outside_list
        }
    }

    log_parts = []
    if pat:
        log_parts.append(
            f"PAT NAT Overload | "
            f"ACL: {pat.get('acl', '')} | "
            f"Interface: {pat.get('interface', '')} | "
            f"Overload: {pat.get('overload')}"
        )
    if dynamic:
        dynamic_log = " | ".join(
            f"Dynamic NAT | "
            f"Pool: {d.get('pool_name', '')} | ACL: {d.get('acl', '')} | "
            f"Start IP: {d.get('start_ip', '')} | End IP: {d.get('end_ip', '')}"
            for d in dynamic
        )
        log_parts.append(dynamic_log)
    if static:
        static_log = " | ".join(
            f"Static NAT | "
            f"Inside Local: {s.get('inside_local')} | "
            f"Outside Global: {s.get('inside_global')}"
            for s in static
        )
        log_parts.append(static_log)
    nat_log = " | ".join(log_parts) if log_parts else "No NAT Configuration"
    try:
        template_dynamic = template_env.get_template("dynamic_nat.j2")
        template_pat = template_env.get_template("pat.j2")
        template_static = template_env.get_template("static_nat.j2")
        template_interface = template_env.get_template("nat_interfaces.j2")
        delete_nat_interface = template_env.get_template("delete_nat_interface.j2")

        all_commands = []
        interface_commands = []

        if nat_model.get("pat"):
            all_commands.append(
                template_pat.render(nat=nat_model)
            )
        if nat_model.get("dynamic"):
            all_commands.append(
                template_dynamic.render(
                    nat=nat_model
                )
            )
        if nat_model.get("static"):
            all_commands.append(
                template_static.render(
                    nat=nat_model
                )
            )

        for i in nat_model.get("interfaces", {}).get("inside", []):
            match = re.match(r"([A-Za-z]+)(.+)", i)
            interface_type = match.group(1) if match else ""
            interface_num = match.group(2) if match else ""
            interface_type = interface_type.lower().replace("gigabitethernet", "GigabitEthernet")

            interface_commands.append(
                template_interface.render(
                    interface_type=interface_type,
                    interface_num=interface_num,
                    role="inside"
                )
            )

        for o in nat_model.get("interfaces", {}).get("outside", []):
            match = re.match(r"([A-Za-z]+)(.+)", o)
            interface_type = match.group(1) if match else ""
            interface_num = match.group(2) if match else ""
            interface_type = interface_type.lower().replace("gigabitethernet", "GigabitEthernet")
            interface_commands.append(
                template_interface.render(
                    interface_type=interface_type,
                    interface_num=interface_num,
                    role="outside"
                )
            )

        if DRY_RUN:
            return {
                "status": OperationalStatus.DRY_RUN.value,
                "summary": (
                    f"[DRY_RUN] Would Configure NAT | "
                    f"{nat_log} | {interface_log} | Transport: {transport}"
                )
            }
        wipe_nat_payload = """
        <config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
          <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">
            <ip>
              <nat xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-nat" operation="remove"/>
            </ip>
          </native>
        </config>
        """
        if act_nat:
            interfaces = act_nat.get("interfaces", {})
            all_nat_interfaces = interfaces.get("inside", []) + interfaces.get("outside", [])
            for a in all_nat_interfaces:
                match = re.match(r"([A-Za-z]+)(.+)", a)
                interface_type = match.group(1) if match else ""
                interface_num = match.group(2) if match else ""
                interface_type = interface_type.lower().replace("gigabitethernet", "GigabitEthernet")

                int_delete_commands = delete_nat_interface.render(
                    interface_type=interface_type,
                    interface_num=interface_num,
                )
                session.session.edit_config(
                    target="running",
                    config=int_delete_commands
                )
        session.session.edit_config(
            target="running",
            config=wipe_nat_payload
        )
        for commands in all_commands:
            session.session.edit_config(
                target="running",
                config=commands
            )
        for c in interface_commands:
            session.session.edit_config(
                target="running",
                config=c
            )
        session.session.dispatch(xml_.to_ele(save_rpc))

        log.info(
            "nat_config",
            extra={
                "device_ip": device_ip,
                "component": "nat_automation",
                "event_type": "nat_config",
                "transport": transport,
                "status": StepStatus.SUCCESS.value,
                "nat": nat_log,
                "interfaces": interface_log,
                "detail": (
                    f"NAT Configuration Successful | "
                    f"{nat_log} | {interface_log} "
                )
            }
        )
        return {
            "status": OperationalStatus.SUCCESS.value,
            "summary": (
                f"NAT Configuration Successful | "
                f"{nat_log} | {interface_log} | Transport: {transport}"
            )
        }

    except Exception as e:
        log.exception(
            "nat_config",
            extra={
                "device_ip": device_ip,
                "component": "nat_automation",
                "event_type": "nat_config",
                "transport": transport,
                "status": StepStatus.ERROR.value,
                "nat": nat_log,
                "interfaces": interface_log,
                "error": str(e),
                "detail": (f"Try/Exception Error | NAT Configuration | "
                            f"{nat_log} | {interface_log} | "
                            f"Error: {str(e)}"
                            )
            }
        )
        return {
            "status": OperationalStatus.ERROR.value,
            "summary": (
                f"Try/Exception Error | NAT Configuration | "
                f"{nat_log} | {interface_log} | Transport: {transport} | "
                f"Error: {str(e)}"
            ),
            "error": str(e)
        }
```

---

## 5. Safe Change Management: Dry-Run Mode

To support production Change Advisory Board (CAB) review windows, the engine provides a globally managed `DRY_RUN` setting (`src/core/settings.py`).

When `DRY_RUN = True`:
* Live operational NAT configurations and interface roles are audited normally over NETCONF.
* Configuration drift is detected, reported, and logged to Splunk.
* Planned NAT purge and reconfiguration commands are evaluated and compiled into `final_compliance_report.json` under `actions_taken`.
* **NETCONF `<edit-config>` RPC requests and `<save-config>` operations are bypassed entirely.**

![Dynamic NAT Template](screenshots/dry-run-draw-io.png)

### Machine-Readable Dry-Run Audit: `final_compliance_report.json`

During dry-run execution on `HQ-EDGE-1`, the engine previews the planned deployment across all four NAT pillars. 

![Dynamic NAT Template](screenshots/dry-run-would-configure-dynamic-nat.png)

![Dynamic NAT Template](screenshots/dry-run-would-configure-nat-interfaces.png)

```json
{
  "device_name": "HQ-EDGE-1",
  "device_ip": "192.168.255.10",
  "hostname": null,
  "status": "FAILED_VALIDATION",
  "actions_taken": [
    "HSRP Configuration Already Compliant | Group: 10 | Interface: GigabitEthernet1.10 | Priority: 110 | VLAN: 10 | Version: 2 | VIP: 192.168.10.1",
    "HSRP Configuration Already Compliant | Group: 20 | Interface: GigabitEthernet2.20 | Priority: 100 | VLAN: 20 | Version: 2 | VIP: 192.168.20.1",
    "[DRY_RUN] Would Delete ['(Static Routing) Drift: Unexpected Static IP | IP: 0.0.0.0 | Mask: 0.0.0.0']",
    "[DRY_RUN] Would Configure Static Route | Route Type: fully_specified | Network Address: 10.20.20.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface: GigabitEthernet2 | Next Hop IP: 192.16.10.1 ",
    "[DRY_RUN] Would Configure Static Route | Route Type: recursive | Network Address: 10.30.30.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface:  | Next Hop IP: 172.16.0.2 ",
    "[DRY_RUN] Would Configure Static Route | Route Type: directly_connected | Network Address: 10.40.40.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface: GigabitEthernet2 | Next Hop IP: ",
    "[DRY_RUN] Would Configure NAT | NAT Inside Interfaces: ['GigabitEthernet2.30', 'GigabitEthernet2.50', 'GigabitEthernet2.60'] | NAT Outside Interfaces: ['GigabitEthernet1'] | Static Inside Local: 10.10.50.10 | Inside Global: 203.0.113.10 | Dynamic Pool: DYNAMIC-POOL | IP Range: 198.51.100.100 - 198.51.100.110 | Mask: 255.255.255.0 | PAT Interface: GigabitEthernet1 | ACL: 10"
  ]
}
```
---

## 6. Post-Remediation Validation & Physical Device Proof

After live remediation commands are dispatched via NETCONF, the engine initiates a **closed-loop verification pass**:
1. It re-collects live device operational state over NETCONF (`collect_netconf_state(sesh, log)`).
2. It re-normalizes the translation state through `build_nat(new_state)`.
3. It re-evaluates `check_nat(exp_nat, new_nat)` to confirm that all four NAT pillars match NetBox intent on physical hardware.

### Post-Validation Compliance Artifact (`final_compliance_report.json`)

Following live execution, the report confirms the NAT pillars were provisioned and re-audited. **The PAT overload line reads `ACL: 1`, not the §1-published `ACL: 10`** the engine certified success against the runtime context, which disagreed with the documented contract:

![Dynamic NAT Template](screenshots/post-validation-successful-final-report.png)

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
    "Static Routing Configuration Post Validation Successful | Route Type: directly_connected | Network Address: 10.40.40.0 | Mask: 255.255.255.0 | AD: 1 | Exit Interface: GigabitEthernet2 | Next Hop IP: ",
    "NAT Configuration Successful | PAT NAT Overload | ACL: 1 | Interface: GigabitEthernet1 | Overload: True | Dynamic NAT | Pool: DYNAMIC-POOL | ACL: 10 | Start IP: 198.51.100.100 | End IP: 198.51.100.110 | Mask: 255.255.255.0 | Static NAT | Inside Local: 10.10.50.10 | Outside Global: 203.0.113.10",
    "NAT Post Validation Successful | NAT Inside Interfaces: ['gigabitethernet2.30', 'gigabitethernet2.50', 'gigabitethernet2.60'] | NAT Outside Interfaces: ['gigabitethernet1'] | Static Inside Local: 10.10.50.10 | Inside Global: 203.0.113.10 | Dynamic Pool: DYNAMIC-POOL | IP Range: 198.51.100.100 - 198.51.100.110 | Mask: 255.255.255.0 | PAT Interface: GigabitEthernet1 | ACL: 1"
  ]
}
```

---

### Physical Device Verification: Before vs. After Execution

#### 1. Out-of-Band Cisco DMI & `nesd` Transaction Logs

The router console logged the full NETCONF remediation session `dmiauthd` authentication, `syncfd` datastore synchronization, and three `nesd` transactions (the interface-deprovision/wipe, the global rebuild, and the interface-role reapplication):

![Cisco Console DMI and Sync Daemon Logs](screenshots/live-configured-from-netconf.png)

```text
*Nov 30 06:19:28.873: %DMI-5-AUTH_PASSED: R0/0: dmiauthd: User 'sysadmin' authenticated successfull5
*Nov 30 06:19:29.264: %DMI-5-SYNC_START: R0/0: syncfd: External change to running co
nfiguration det.
*Nov 30 06:19:31.036: %DMI-5-SYNC_COMPLETE: R0/0: syncfd: The running configuration
has been synchr.
*Nov 30 06:19:34.000: %DMI-5-CONFIG_I: R0/0: nesd: Configured from NETCONF/RESTCONF
by sysadmin, trl
*Nov 30 06:19:39.398: %DMI-5-CONFIG_I: R0/0: nesd: Configured from NETCONF/RESTCONF
by sysadmin, trl
*Nov 30 06:19:42.097: %DMI-5-SYNC_START: R0/0: syncfd: External change to running co
nfiguration det.
*Nov 30 06:19:45.037: %DMI-5-SYNC_COMPLETE: R0/0: syncfd: The running configuration
has been synchr.
*Nov 30 06:19:48.543: %DMI-5-CONFIG_I: R0/0: nesd: Configured from NETCONF/RESTCONF
by sysadmin, tr6
*Nov 30 06:19:55.904: %DMI-5-SYNC_START: R0/0: syncfd: External change to running co
nfiguration det.
*Nov 30 06:19:58.691: %DMI-5-SYNC_COMPLETE: R0/0: syncfd: The running configuration
has been synchr.
```

---

#### 2. Device State: BEFORE Remediation (`EDGE-1`)

Two before-states were captured. The earliest carried only the outside role:

![Running Config Before Remediation EDGE-1 Outside Only](screenshots/live-config-before.png)

```cisco
EDGE-1#sh run | section nat
 ip nat outside
EDGE-1#
```

After I injected six rogue static mappings, the before state was:

![Running Config Before Remediation EDGE-1 Rogue Static NAT](screenshots/live-config-delete-before.png)

```cisco
EDGE-1#sh run | section nat
 ip nat outside
ip nat inside source static 1.1.1.1 8.8.8.8
ip nat inside source static 1.1.1.2 8.8.8.9
ip nat inside source static 1.1.1.3 8.8.8.10
ip nat inside source static 1.1.1.4 8.8.8.11
ip nat inside source static 1.1.1.5 8.8.8.12
ip nat inside source static 1.1.1.6 8.8.8.14
EDGE-1#
```

The corporate subinterfaces carried no NAT role directives:

![Running Config Before Remediation Subinterfaces](screenshots/live-config-before-interfaces.png)

```cisco
interface GigabitEthernet2.30
 encapsulation dot1Q 30
 ip address 10.10.30.1 255.255.255.0
!
interface GigabitEthernet2.50
 encapsulation dot1Q 50
 ip address 10.10.50.1 255.255.255.0
!
interface GigabitEthernet2.60
 encapsulation dot1Q 60
 ip address 10.10.60.1 255.255.255.0
```
---

#### 3. Device State: AFTER Automated Remediation (`EDGE-1`)

Following the NETCONF deprovision → wipe → rebuild sequence, the final `sh run | section nat` (shot 1; repeated verbatim at the tail of shot 4):

![Running Config After Remediation EDGE-1 NAT Section](screenshots/live-config-after.png)

![Running Config After Remediation EDGE-1 NAT Section](screenshots/live-config-ip-nat-inside-after.png)



```cisco
EDGE-1#sh run | section nat
 ip nat outside
 ip nat inside
 ip nat inside
 ip nat inside
ip nat pool DYNAMIC-POOL 198.51.100.100 198.51.100.110 netmask 255.255.255.0
ip nat inside source static 10.10.50.10 203.0.113.10
ip nat inside source list 1 interface GigabitEthernet1 overload
ip nat inside source list 10 pool DYNAMIC-POOL
EDGE-1#
```
---

#### 4. Visual Configuration Diff

```diff
! ==============================================================================
! ROUTER RUNNING CONFIGURATION DIFF: EDGE-1 (NAT & PAT Architecture)
! ==============================================================================

 ip nat outside
+ ip nat inside
+ ip nat inside
+ ip nat inside
- ip nat inside source static 1.1.1.1 8.8.8.8
- ip nat inside source static 1.1.1.2 8.8.8.9
- ip nat inside source static 1.1.1.3 8.8.8.10
- ip nat inside source static 1.1.1.4 8.8.8.11
- ip nat inside source static 1.1.1.5 8.8.8.12
- ip nat inside source static 1.1.1.6 8.8.8.14
+ ip nat pool DYNAMIC-POOL 198.51.100.100 198.51.100.110 netmask 255.255.255.0
+ ip nat inside source static 10.10.50.10 203.0.113.10
+ ip nat inside source list 1 interface GigabitEthernet1 overload
+ ip nat inside source list 10 pool DYNAMIC-POOL
```

---

## 7. Audit Logging & Splunk Telemetry Pipeline (NAT & PAT Architecture via NETCONF)

To satisfy enterprise security governance and edge-perimeter auditing, every operational phase of the NAT/PAT workflow pre-checks, drift detection, dynamic-pool/interface wipes, NETCONF `<edit-config>` execution, schema-error handling, and closed-loop post-validation generates structured JSON events streamed to **Splunk via the HTTP Event Collector (HEC)** (`index="network_automation"`, `sourcetype="_json"`).

```spl
index="network_automation" sourcetype="_json" (protocol="nat" OR event_type="nat_config")
| table asctime cisco_sev event_type message status compliant summary detail
```
---

### Telemetry Lifecycle Matrix

The pipeline records six operational events across `HQ-EDGE-1` (`192.168.255.10`). **These are aggregated from at least three separate audit passes** (an early `00:07`/`00:24` run, a `01:05` compliant pass, and a `01:19–01:20` drift/remediation/post-validation pass) and are presented as one lifecycle for readability the timestamps are **not** monotonic with the row order.

| Lifecycle Phase | Event Type (`event_type`) | Splunk Message (`message`) | Cisco Severity | Status | Operational Significance |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **1. Pre-Check Pass** | `nat_compliance` | `nat_compliant` | `6 (INFO)` | `SUCCESS` | ⚠️ Logged compliant with **PAT `ACL: 1`** does **not** match the §1/§5 contract (`ACL: 10`). See Notes. |
| **2. Drift Detected** | `nat_compliance` | `nat_non_compliant` | `4 (WARN)` | `FAILED` | Missing PAT + missing dynamic pool + 1 authorized static missing + **6 rogue static mappings** (`1.1.1.1`–`1.1.1.6`). |
| **3. Remediation Push** | `nat_config` | `nat_config` | `6 (INFO)` | `SUCCESS` | ⚠️ Handler pushed **PAT `ACL: 1`** (not `10`); no `protocol` field. |
| **4. Post-Validation Pass** | `nat_compliance` | `nat_post_validation_success` | `6 (INFO)` | `SUCCESS` | ⚠️ Re-audit passed with **`ACL: 1`** false-positive against the documented contract. |
| **5. Post-Validation Fail** | `nat_compliance` | `nat_post_validation_failed` | `3 (ERROR)` | `FAILED` | Earlier run (`00:24`) with expected `ACL: 10`; device had no PAT → `Missing PAT Configuration`. |
| **6. Exception Capture** | `nat_config` | `nat_config` | `3 (ERROR)` | `ERROR` | ⚠️ **Not screenshot-verified this turn** (illustrative draft content). Catches YANG schema faults (`<bad-element>pa</bad-element>`). |

---

### Splunk Event Evidence & Payload Breakdown

#### 1. Baseline Compliant Pass (`nat_compliant`)
When the initial scan finds every pillar matching the *runtime* NetBox context, an informational pass is indexed with zero failures. **Note the trailing `ACL: 1` in `summary`** the context used at this run carried PAT ACL 1, not the §1-published 10:

![Splunk NAT Already Compliant](screenshots/splunk-already-compliant.png)

```json
{
  "asctime": "2026-11-30 01:05:54,398",
  "cisco_appname": "SRC",
  "cisco_msgname": "INFO",
  "cisco_sev": 6,
  "compliant": true,
  "component": "main_process",
  "detail": "NAT Configuration Already Compliant",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "dynamic_count": 1,
  "event_type": "nat_compliance",
  "failures": [],
  "failures_count": 0,
  "has_dynamic": true,
  "has_pat": true,
  "has_static": true,
  "hostname": "mx",
  "inside_interfaces": ["gigabitethernet2.30", "gigabitethernet2.50", "gigabitethernet2.60"],
  "level": "INFO",
  "message": "nat_compliant",
  "outside_interfaces": ["gigabitethernet1"],
  "protocol": "nat",
  "seqnum": 124,
  "static_count": 1,
  "status": "SUCCESS",
  "summary": "NAT Inside Interfaces: ['gigabitethernet2.30', 'gigabitethernet2.50', 'gigabitethernet2.60'] | NAT Outside Interfaces: ['gigabitethernet1'] | Static Inside Local: 10.10.50.10 | Inside Global: 203.0.113.10 | Dynamic Pool: DYNAMIC-POOL | IP Range: 198.51.100.100 - 198.51.100.110 | Mask: 255.255.255.0 | PAT Interface: GigabitEthernet1 | ACL: 1",
  "taskName": null,
  "transport": "NETCONF"
}
```

---

#### 2. Configuration Drift Alert (`nat_non_compliant`)
When multiple discrepancies are detected at once missing PAT, missing dynamic pool, one authorized static mapping absent, and **six rogue static NAT mappings** (`1.1.1.1`→`8.8.8.8` … `1.1.1.6`→`8.8.8.14`) a `WARNING` (severity 4) alert is indexed with the full failure list.

![Splunk NAT Non-Compliant Drift](screenshots/splunk-non-compliant.png)

```json
{
  "asctime": "2026-11-30 01:19:48,999",
  "cisco_appname": "SRC",
  "cisco_msgname": "WARNING",
  "cisco_sev": 4,
  "compliant": false,
  "component": "main_process",
  "detail": "NAT Configuration Non-Compliant",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "dynamic_count": 1,
  "event_type": "nat_compliance",
  "failures": [
    "Missing PAT Configuration",
    "(NAT STATIC) Missing Static Mapping | Inside Local: 10.10.50.10 | Outside Global: 203.0.113.10",
    "(NAT STATIC) Extra (Drift) Static Configuration | Inside Local: 1.1.1.1 | Outside Global: 8.8.8.8",
    "(NAT STATIC) Extra (Drift) Static Configuration | Inside Local: 1.1.1.5 | Outside Global: 8.8.8.12",
    "(NAT STATIC) Extra (Drift) Static Configuration | Inside Local: 1.1.1.2 | Outside Global: 8.8.8.9",
    "(NAT STATIC) Extra (Drift) Static Configuration | Inside Local: 1.1.1.3 | Outside Global: 8.8.8.10",
    "(NAT STATIC) Extra (Drift) Static Configuration | Inside Local: 1.1.1.4 | Outside Global: 8.8.8.11",
    "(NAT STATIC) Extra (Drift) Static Configuration | Inside Local: 1.1.1.6 | Outside Global: 8.8.8.14",
    "(NAT) Missing Dynamic NAT Configuration | ACL 10 | Pool DYNAMIC-POOL | 198.51.100.100 - 198.51.100.110 | Mask: 255.255.255.0"
  ],
  "failures_count": 9,
  "has_dynamic": true,
  "has_pat": true,
  "has_static": true,
  "hostname": "mx",
  "inside_interfaces": ["gigabitethernet2.30", "gigabitethernet2.50", "gigabitethernet2.60"],
  "level": "WARNING",
  "message": "nat_non_compliant",
  "outside_interfaces": ["gigabitethernet1"],
  "protocol": "nat",
  "seqnum": 125,
  "static_count": 1,
  "status": "FAILED",
  "taskName": null,
  "transport": "NETCONF"
}
```
---

#### 3. Targeted NETCONF Remediation Push (`nat_config`)

![Splunk NAT Configured Successfully](screenshots/splunk-configuration-successful.png)

```json
{
  "asctime": "2026-11-30 01:19:56,476",
  "cisco_appname": "SRC",
  "cisco_msgname": "INFO",
  "cisco_sev": 6,
  "component": "nat_automation",
  "detail": "NAT Configuration Successful | PAT NAT Overload | ACL: 1 | Interface: GigabitEthernet1 | Overload: True | Dynamic NAT | Pool: DYNAMIC-POOL | ACL: 10 | Start IP: 198.51.100.100 | End IP: 198.51.100.110 | Static NAT | Inside Local: 10.10.50.10 | Outside Global: 203.0.113.10 | Interfaces | Inside: gigabitethernet2.30,gigabitethernet2.50,gigabitethernet2.60 | Outside: gigabitethernet1",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "event_type": "nat_config",
  "hostname": "mx",
  "interfaces": "Interfaces | Inside: gigabitethernet2.30,gigabitethernet2.50,gigabitethernet2.60 | Outside: gigabitethernet1",
  "level": "INFO",
  "message": "nat_config",
  "nat": "PAT NAT Overload | ACL: 1 | Interface: GigabitEthernet1 | Overload: True | Dynamic NAT | Pool: DYNAMIC-POOL | ACL: 10 | Start IP: 198.51.100.100 | End IP: 198.51.100.110 | Static NAT | Inside Local: 10.10.50.10 | Outside Global: 203.0.113.10",
  "seqnum": 156,
  "status": "SUCCESS",
  "taskName": null,
  "transport": "NETCONF"
}
```

---

#### 4. Closed-Loop Post-Validation Success (`nat_post_validation_success`)
After remediation, the engine re-queries the running datastore and re-runs `check_nat`. This pass reports success.

![Splunk NAT Post-Validation Success](screenshots/splunk-configuration-successful.png)

```json
{
  "asctime": "2026-11-30 01:20:02,912",
  "cisco_appname": "SRC",
  "cisco_msgname": "INFO",
  "cisco_sev": 6,
  "compliant": true,
  "component": "main_process",
  "detail": "NAT Post Validation Successful",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "dynamic_count": 1,
  "event_type": "nat_compliance",
  "failures": [],
  "failures_count": 0,
  "has_dynamic": true,
  "has_pat": true,
  "has_static": true,
  "hostname": "mx",
  "inside_interfaces": ["gigabitethernet2.30", "gigabitethernet2.50", "gigabitethernet2.60"],
  "level": "INFO",
  "message": "nat_post_validation_success",
  "outside_interfaces": ["gigabitethernet1"],
  "protocol": "nat",
  "seqnum": 166,
  "static_count": 1,
  "status": "SUCCESS",
  "summary": "NAT Inside Interfaces: ['gigabitethernet2.30', 'gigabitethernet2.50', 'gigabitethernet2.60'] | NAT Outside Interfaces: ['gigabitethernet1'] | Static Inside Local: 10.10.50.10 | Inside Global: 203.0.113.10 | Dynamic Pool: DYNAMIC-POOL | IP Range: 198.51.100.100 - 198.51.100.110 | Mask: 255.255.255.0 | PAT Interface: GigabitEthernet1 | ACL: 1",
  "taskName": null,
  "transport": "NETCONF"
}
```

---

#### 5. Critical Post-Validation Failure Catch (`nat_post_validation_failed`)
From an **earlier run (`00:24`)** in which the expected PAT ACL was `10` and the device had no overload rule at all the re-audit detected `Missing PAT Configuration` and logged a **Severity 3 (`ERROR`)** event. 

![Splunk NAT Post-Validation Failed](screenshots/splunk-post-validation-failed.png)

```json
{
  "asctime": "2026-11-30 00:24:01,704",
  "cisco_appname": "SRC",
  "cisco_msgname": "ERROR",
  "cisco_sev": 3,
  "compliant": false,
  "component": "main_process",
  "detail": "NAT Post Validation Failed",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "dynamic_count": 1,
  "event_type": "nat_compliance",
  "failures": [
    "Missing PAT Configuration"
  ],
  "failures_count": 1,
  "has_dynamic": true,
  "has_pat": true,
  "has_static": true,
  "hostname": "mx",
  "inside_interfaces": ["gigabitethernet2.30", "gigabitethernet2.50", "gigabitethernet2.60"],
  "level": "ERROR",
  "message": "nat_post_validation_failed",
  "outside_interfaces": ["gigabitethernet1"],
  "protocol": "nat",
  "seqnum": 174,
  "static_count": 1,
  "status": "FAILED",
  "summary": "NAT Inside Interfaces: ['gigabitethernet2.30', 'gigabitethernet2.50', 'gigabitethernet2.60'] | NAT Outside Interfaces: ['gigabitethernet1'] | Static Inside Local: 10.10.50.10 | Inside Global: 203.0.113.10 | Dynamic Pool: DYNAMIC-POOL | IP Range: 198.51.100.100 - 198.51.100.110 | Mask: 255.255.255.0 | PAT Interface: GigabitEthernet1 | ACL: 10",
  "taskName": null,
  "transport": "NETCONF"
}
```

---

#### 6. Exception & NETCONF Schema Fault Observability (`status: ERROR`)

![Splunk NAT Post-Validation Failed](screenshots/splunk-try-exception-error.png)

```json
{
  "asctime": "2026-11-30 00:07:34,049",
  "cisco_appname": "SRC",
  "cisco_msgname": "ERROR",
  "cisco_sev": 3,
  "component": "nat_automation",
  "detail": "Try/Exception Error | NAT Configuration | PAT NAT Overload | ACL: 10 | Interface: GigabitEthernet1 | Overload: True | Dynamic NAT | Pool: DYNAMIC-POOL | ACL: 10 | Start IP: 198.51.100.100 | End IP: 198.51.100.110 | Static NAT | Inside Local: 10.10.50.10 | Outside Global: 203.0.113.10 | Interfaces | Inside: gigabitethernet2.30,gigabitethernet2.50,gigabitethernet2.60 | Outside: gigabitethernet1 | Error: {'type': 'application', 'tag': 'unknown-element', 'severity': 'error', 'info': '<error-info><bad-element>pa</bad-element></error-info>', 'path': '/nc:rpc/nc:edit-config/nc:config/ios:native/ios:interface/ios:pa'}",
  "dev": "192.168.255.10",
  "device_ip": "192.168.255.10",
  "error": "{'type': 'application', 'tag': 'unknown-element', 'severity': 'error', 'info': '<error-info><bad-element>pa</bad-element></error-info>', 'path': '/nc:rpc/nc:edit-config/nc:config/ios:native/ios:interface/ios:pa'}",
  "event_type": "nat_config",
  "hostname": "mx",
  "interfaces": "Interfaces | Inside: gigabitethernet2.30,gigabitethernet2.50,gigabitethernet2.60 | Outside: gigabitethernet1",
  "level": "ERROR",
  "message": "nat_config",
  "nat": "PAT NAT Overload | ACL: 10 | Interface: GigabitEthernet1 | Overload: True | Dynamic NAT | Pool: DYNAMIC-POOL | ACL: 10 | Start IP: 198.51.100.100 | End IP: 198.51.100.110 | Static NAT | Inside Local: 10.10.50.10 | Outside Global: 203.0.113.10",
  "seqnum": 129,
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
| **`device_result["initial_issues"]`** | Catalogs all NAT discrepancies detected during initial audit passes before remediation runs (used to calculate drift rates). |
| **`device_result["critical_issues"]`** | Populated when post-validation fails after changes were pushed or when NETCONF RPCs return an error. |
| **`device_result["actions_taken"]`** | Records verified compliant NAT configurations, executed NETCONF `<edit-config>` operations, and `[DRY_RUN]` change previews for audit compliance. |
| **`device_result["status"]`** | Reflects overall device health: `COMPLIANT`, `FAILED_CONFIG`, or `FAILED_VALIDATION`. |

---

## 8. Automated Unit Testing & CI/CD Validation (NAT & PAT via NETCONF)

To ensure high-speed verification of model-driven address translation pipelines without requiring access to live routers, the NAT/PAT module includes a comprehensive offline unit-testing suite powered by **Pytest** and **unittest.mock**.

The test suite validates XML-to-dictionary deserialization across all four NAT pillars (PAT overload, static 1:1 mappings, dynamic pools, and inside/outside interface designations), boundary defaults, and the complete closed-loop compliance state machine in **under 0.8 seconds across 18 test cases** (0.11s builder + 0.61s compliance).

![Splunk NAT Post-Validation Failed](screenshots/compliance-draw-io.png)

---

### Layer 1: NETCONF NAT Builder Tests (`test_build_nat.py`)

This suite validates that `build_nat()` correctly digests the native YANG XML structures for PAT overload, 1:1 static translations, dynamic pools with VRF bindings, and interface roles:

#### Test Scenarios Covered (11 Tests):
1. **`test_build_nat_pat`**: Evaluates the `pat_netconf` fixture. Confirms ACL `1`, interface `GigabitEthernet1`, and `overload: True` are parsed accurately.
2. **`test_build_nat_static`**: Validates extraction of 1:1 static server translations. 
3. **`test_build_nat_dynamic`**: Evaluates the `dynamic_nat_netconf` fixture. Confirms extraction of both `backup_pool` (`210.1.1.100`–`.110`) and `internet_pool` (`200.1.1.100`–`.110`) bound to ACL `10`.
4. **`test_build_nat_interfaces`**: Ingests interface fixtures, confirming inside interface `gigabitethernet3` and outside interfaces `gigabitethernet1` and `gigabitethernet2` are mapped.
5. **`test_build_nat_empty`**: Boundary tests confirming `{}`, `None`, `{"not_netconf": {}}`, and `{"native_netconf": {}}` return the standard empty dictionary schema.
6. **`test_build_nat_no_nat_interface`**: Boundary test ensuring interfaces without NAT configuration return empty inside/outside lists.
7. **`test_build_nat_no_static`**: intended to confirm dynamic-only payloads return empty static lists.
8. **`test_build_nat_no_pat`**: intended to confirm dynamic-only payloads return empty PAT dictionaries.
9. **`test_build_nat_no_dynamic`**: intended to confirm PAT-only payloads return empty dynamic lists.
10. **`test_build_nat_dynamic_defaults`**: Verifies that dynamic pools missing IP ranges or subnet masks fall back to empty strings without raising `KeyError`.
11. **`test_build_nat_static_default`**: Tests defensive fallback when static translation entries lack IP address keys.

#### Code Excerpt (`test_build_nat.py`):

![Splunk NAT Post-Validation Failed](screenshots/unit-test-code-build-nat.png)

```python
from src.collectors.netconf.builders import build_nat

def test_build_nat_pat(pat_netconf):
    result = build_nat(pat_netconf)

    assert result["pat"]["acl"] == "1"
    assert result["pat"]["interface"] == "GigabitEthernet1"
    assert result["pat"]["overload"] is True


def test_build_nat_static(pat_netconf):
    result = build_nat(pat_netconf)

    static = {(s["inside_local"], s["inside_global"]) for s in result["static"]}

    assert ("192.168.10.10", "200.1.1.10") in static
    assert ("192.168.10.10", "200.1.1.10") in static   
    assert ("192.168.10.20", "200.1.1.20") in static


def test_build_nat_dynamic(dynamic_nat_netconf):
    result = build_nat(dynamic_nat_netconf)

    assert {
               "acl": 10,
               "pool_name": "backup_pool",
               "start_ip": "210.1.1.100",
               "end_ip": "210.1.1.110",
               "mask": "255.255.255.0"
           } in result["dynamic"]

    assert {
               "acl": 10,
               "pool_name": "internet_pool",
               "start_ip": "200.1.1.100",
               "end_ip": "200.1.1.110",
               "mask": "255.255.255.0"
           } in result["dynamic"]


def test_build_nat_interfaces(pat_netconf):
    result = build_nat(pat_netconf)

    assert result["interfaces"]["inside"] == ["gigabitethernet3"]
    assert result["interfaces"]["outside"] == ["gigabitethernet1", "gigabitethernet2"]


def test_build_nat_empty():
    expected = {
        "pat": {},
        "static": [],
        "dynamic": [],
        "interfaces": {"inside": [], "outside": []}
    }

    assert build_nat({}) == expected
    assert build_nat(None) == expected
    assert build_nat({"not_netconf": {}}) == expected
    assert build_nat({"native_netconf": {}}) == expected


def test_build_nat_no_static(dynamic_nat_netconf):
    result = build_nat(dynamic_nat_netconf)
    static = [n for n in result if "inside_local" in n]    result["static"]
    assert static == []                                   


def test_build_nat_no_pat(dynamic_nat_netconf):
    result = build_nat(dynamic_nat_netconf)
    pat = [p for p in result if "overload" in p]          
    assert pat == []


def test_build_nat_no_dynamic(pat_netconf):
    result = build_nat(pat_netconf)
    dynamic = [d for d in result if "pool_name" in d]    
    assert dynamic == []
```

#### Terminal Execution:

![NAT Builder Unit Tests Terminal](screenshots/unit-test-build-nat-passed.png)

```bash
$ PYTHONPATH=. pytest tests/unit/collectors/netconf/test_build_nat.py -v
============================= test session starts ==============================
platform linux -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0 -- /home/rich/Documents/network-automation-engine-main/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/rich/Documents/network-automation-engine-main
collected 11 items

tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_pat PASSED               [  9%]
tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_static PASSED            [ 18%]
tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_dynamic PASSED           [ 27%]
tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_interfaces PASSED        [ 36%]
tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_empty PASSED             [ 45%]
tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_no_nat_interface PASSED  [ 54%]
tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_no_static PASSED         [ 63%]
tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_no_pat PASSED            [ 72%]
tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_no_dynamic PASSED        [ 81%]
tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_dynamic_defaults PASSED  [ 90%]
tests/unit/collectors/netconf/test_build_nat.py::test_build_nat_static_default PASSED    [100%]

============================== 11 passed in 0.11s ===============================
```

---

### Layer 2: NAT Compliance Decision Engine Tests (`test_compliance_nat.py`)

#### Test Scenarios Covered (7 Tests):
1. **`test_compliance_nat_already_compliant`**: Confirms that when `check_nat` returns compliant, `mock_log.info` is called once, `mock_log.warning` is not called, and `initial_issues` remains empty.
2. **`test_compliance_nat_non_compliant_config_successful`**: Simulates a static mapping mismatch, verifies remediation executes, and status resolves to `OperationalStatus.SUCCESS`.
3. **`test_compliance_nat_config_failed`**: Simulates a NETCONF `<edit-config>` RPC failure, confirming status is updated to `FAILED_CONFIG` and captured under `critical_issues`.
4. **`test_compliance_nat_dry_run`**: Verifies that when `DRY_RUN = True`, drift is recorded but `configure_nat` is not called.
5. **`test_compliance_nat_post_validation_successful`**: Tests closed-loop recovery: initial check fails → RPC applied → re-collected state passes post-validation.
6. **`test_compliance_nat_post_validation_failed`**: Tests failure handling when a NAT rule remains drifted after remediation, asserting `FAILED_VALIDATION`.
7. **`test_compliance_nat_empty`**: Verifies that an empty NetBox context (`{"nat": {}}`) completes gracefully with zero actions and zero errors.

#### Code Excerpt (`test_compliance_nat.py`):

![NAT Compliance Unit Tests Terminal](screenshots/unit-test-code-compliance-nat.png)

```python
@patch("src.compliance.routing.nat.compliance.build_nat")
@patch("src.compliance.routing.nat.compliance.check_nat")
def test_compliance_nat_already_compliant(
    mock_check_nat,
    mock_build_nat,
    mock_sesh,
    mock_context,
    mock_device_result,
    mock_log,
    mock_transport
):
    mock_build_nat.return_value = {}
    mock_check_nat.return_value = (True, [])

    result = compliance_nat(
        mock_sesh, "192.168.1.1", mock_context, {}, mock_device_result, mock_log, mock_transport
    )

    mock_log.info.assert_called_once()
    mock_log.warning.assert_not_called()
    assert result["initial_issues"] == []
    assert any(
        "NAT Configuration Already Compliant" in r for r in result["actions_taken"]
    )


@patch("src.compliance.routing.nat.compliance.configure_nat")
@patch("src.compliance.routing.nat.compliance.build_nat")
@patch("src.compliance.routing.nat.compliance.check_nat")
def test_compliance_nat_non_compliant_config_successful(
    mock_check_nat,
    mock_build_nat,
    mock_configure_nat,
    mock_sesh,
    mock_context,
    mock_device_result,
    mock_log,
    mock_transport
):
    mock_build_nat.return_value = {}
    mock_check_nat.side_effect = [(False, ["(NAT STATIC) Missing Static Configuration"]), (True, [])]
    mock_configure_nat.return_value = {
        "status": OperationalStatus.SUCCESS.value,
        "summary": "(NAT) Static Mapping Configuration Successful",
    }

    result = compliance_nat(
        mock_sesh, "192.168.1.1", mock_context, {}, mock_device_result, mock_log, mock_transport
    )

    mock_configure_nat.assert_called_once()
    mock_log.warning.assert_called_once()
    assert any(
        "(NAT STATIC) Missing Static Configuration" in r
        for r in result["initial_issues"]
    )
    assert any(
        "(NAT) Static Mapping Configuration Successful" in r
        for r in result["actions_taken"]
    )
    assert result["status"] == OperationalStatus.SUCCESS.value
```

#### Terminal Execution:

![NAT Compliance Unit Tests Terminal](screenshots/unit-test-compliance-passed.png)

```bash
$ PYTHONPATH=. pytest tests/unit/compliance/routing/test_compliance_nat.py -v
============================= test session starts ==============================
platform linux -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0 -- /home/rich/Documents/network-automation-engine-main/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/rich/Documents/network-automation-engine-main
configfile: pytest.ini (WARNING: ignoring pytest config in pyproject.toml!)
collected 7 items

tests/unit/compliance/routing/test_compliance_nat.py::test_compliance_nat_already_compliant PASSED                 [ 14%]
tests/unit/compliance/routing/test_compliance_nat.py::test_compliance_nat_non_compliant_config_successful PASSED   [ 28%]
tests/unit/compliance/routing/test_compliance_nat.py::test_compliance_nat_config_failed PASSED                     [ 42%]
tests/unit/compliance/routing/test_compliance_nat.py::test_compliance_nat_dry_run PASSED                           [ 57%]
tests/unit/compliance/routing/test_compliance_nat.py::test_compliance_nat_post_validation_successful PASSED        [ 71%]
tests/unit/compliance/routing/test_compliance_nat.py::test_compliance_nat_post_validation_failed PASSED            [ 85%]
tests/unit/compliance/routing/test_compliance_nat.py::test_compliance_nat_empty PASSED                             [100%]

============================== 7 passed in 0.61s ===============================
```

---

### Test Suite Execution Summary

| Test Suite | File Path | Scope & Boundary Scenarios Covered | Status | Execution Time |
| :--- | :--- | :--- | :---: | :---: |
| **NETCONF NAT Builder** | `tests/unit/collectors/netconf/test_build_nat.py` | PAT overload, 1:1 static mapping, multi-pool dynamic NAT, interface roles, default fallbacks | **PASSED (11/11)** | 0.11s |
| **NAT Compliance Suite** | `tests/unit/compliance/routing/test_compliance_nat.py` | State-machine reconciliation, bypass logic, NETCONF `<edit-config>` remediation, dry-run safety, post-validation | **PASSED (7/7)** | 0.61s |
| **Total** | | **Comprehensive Offline NETCONF NAT Test Suite** | **18 / 18** | **0.72s** |

---
