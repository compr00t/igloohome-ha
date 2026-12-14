"""Async GraphQL cloud client for igloohome Lockbox and smart access devices."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
import json
import logging
import re
from typing import Any

from aiohttp import ClientError, ClientSession, ClientTimeout

from .cognito import (
    CognitoAuthClient,
    CognitoTokens,
    IgloohomeAuthError,
    IgloohomeConnectionError,
)
from .const import (
    BATTERY_LOW_36,
    BATTERY_LOW_41,
    BATTERY_LOW_DEFAULT,
    BATTERY_REPLACE,
    DEVICE_MODEL_PREFIXES,
    IGLOOCONNECT_GRAPHQL_URL,
    IGLOOHOME_GRAPHQL_URL,
    LIMIT_36_PREFIXES,
    LIMIT_41_PREFIXES,
    LOCKBOX_PREFIXES,
    NO_BATTERY_PREFIXES,
    REPLACE_WARN_PREFIXES,
)

_LOGGER = logging.getLogger(__name__)
_GRAPHQL_TIMEOUT = ClientTimeout(total=25)

_CANNOT_QUERY_FIELD_RE = re.compile(
    r'Cannot query field ["\']([A-Za-z0-9_]+)["\'] on type ["\']([A-Za-z0-9_]+)["\']'
)
_DID_YOU_MEAN_RE = re.compile(r'Did you mean ["\']([A-Za-z0-9_]+)["\']')

_INTROSPECTION_QUERY = """
query IntrospectIgloohomeSchema {
  __schema {
    queryType {
      name
      fields {
        name
        args {
          name
          type {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
              }
            }
          }
        }
        type {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
            }
          }
        }
      }
    }
    types {
      kind
      name
      fields {
        name
        type {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
            }
          }
        }
      }
    }
  }
}
"""

_DEFAULT_DEVICE_CONNECTION_QUERY = """
query GetDevices($first: Int, $after: String) {
  deviceConnection(first: $first, after: $after) {
    pageInfo {
      hasNextPage
      endCursor
    }
    edges {
      node {
        _id
        name
        kind
        bluetoothDeviceName
        batteryStatus
        batteryInstalled
        isExternalBatteryLevel
        lastSyncActivity
        lastBluetoothSync
        lockStatus
        doorStatus
        isOnline
        pairingData {
          firmwareVersion
        }
        properties {
          _id
          name
        }
        proxyRefs {
          _id
          name
          bluetoothDeviceName
          isOnline
        }
      }
    }
  }
}
"""

_DEFAULT_LOCK_CONNECTION_QUERY = """
query GetLocks($first: Int, $after: String) {
  lockConnection(first: $first, after: $after) {
    pageInfo {
      hasNextPage
      endCursor
    }
    edges {
      node {
        _id
        name
        bluetoothDeviceName
        batteryStatus
        batteryInstalled
        batteryStatusUpdateTime
        lastSyncActivity
        pairingData {
          firmwareVersion
        }
        properties {
          _id
          name
        }
      }
    }
  }
}
"""

_DEFAULT_DEVICE_DETAIL_QUERY = """
query GetDeviceDetail($_id: String!) {
  deviceFindById(_id: $_id) {
    _id
    name
    kind
    bluetoothDeviceName
    batteryStatus
    batteryInstalled
    isExternalBatteryLevel
    lastSyncActivity
    lastBluetoothSync
    lockStatus
    doorStatus
    isOnline
    pairingData {
      firmwareVersion
    }
    properties {
      _id
      name
    }
    proxyRefs {
      _id
      name
      bluetoothDeviceName
      isOnline
    }
  }
}
"""

_CONNECT_ACTIVE_DEVICES_QUERY = """
query ActiveDevices($userRef: String!, $first: Int) {
  activeDevicesFindByVendorV2(userRef: $userRef, first: $first) {
    edges {
      node {
        deviceId
        createdAt
        lockRef {
          name
          bluetoothDeviceName
        }
      }
    }
  }
}
"""

# Desired scalar and object fields when building dynamic GraphQL queries from introspection
_DESIRED_SCALAR_DEVICE_FIELDS = (
    "_id",
    "id",
    "deviceId",
    "bluetoothDeviceName",
    "name",
    "deviceName",
    "kind",
    "type",
    "batteryStatus",
    "batteryLevel",
    "batteryPercent",
    "batteryInstalled",
    "batteryStatusUpdateTime",
    "isExternalBatteryLevel",
    "firmwareVersion",
    "latestFirmwareVersion",
    "targetFirmwareVersion",
    "firmwareUid",
    "latestFirmwareUid",
    "hasFirmwareUpdate",
    "firmwareUpdateAvailable",
    "lastSyncActivity",
    "lastBluetoothSync",
    "lastNBSyncActivity",
    "lastSeen",
    "lockStatus",
    "doorStatus",
    "isOnline",
    "updatedAt",
    "createdAt",
)

_DESIRED_NESTED_OBJECT_FIELDS: dict[str, tuple[str, ...]] = {
    "pairingData": (
        "firmwareVersion",
        "latestFirmwareVersion",
        "firmwareUid",
        "latestFirmwareUid",
        "hasUpdate",
    ),
    "dfu": (
        "hasUpdate",
        "currentVersion",
        "latestVersion",
        "firmwareVersion",
        "firmwareUid",
        "latestFirmwareUid",
        "firmwareSizeBytes",
    ),
    "firmware": (
        "hasUpdate",
        "version",
        "currentVersion",
        "latestVersion",
        "firmwareVersion",
        "firmwareUid",
        "latestFirmwareUid",
        "size",
        "firmwareSizeBytes",
    ),
    "properties": ("_id", "name"),
    "proxyRefs": ("_id", "name", "bluetoothDeviceName", "isOnline"),
    "connectedDeviceRefs": ("_id", "name", "bluetoothDeviceName"),
}


def resolve_model_name(bluetooth_id: str, kind: str | None = None) -> str:
    """Resolve human-readable igloohome model name from a 12-char Bluetooth ID."""
    bt_upper = (bluetooth_id or "").upper()
    for prefix, model_name in DEVICE_MODEL_PREFIXES:
        if bt_upper.startswith(prefix):
            return model_name
    if kind:
        return f"igloohome {kind.capitalize()}"
    return "igloohome Smart Lock"


def is_lockbox_device(
    bluetooth_id: str,
    name: str | None = None,
    kind: str | None = None,
) -> bool:
    """Return True if the device is an igloohome Keybox / Lockbox."""
    bt_upper = (bluetooth_id or "").upper()
    if any(bt_upper.startswith(p) for p in LOCKBOX_PREFIXES):
        return True
    combined = f"{name or ''} {kind or ''}".lower()
    return "lockbox" in combined or "keybox" in combined


def evaluate_battery(
    bluetooth_id: str,
    raw_battery: Any,
    battery_installed: bool | None = None,
    is_external_battery: bool = False,
) -> tuple[bool, int | None, bool | None, str]:
    """Evaluate battery telemetry using igloohome's official frontend thresholds.

    Returns:
        (has_battery, battery_level_pct, battery_low, battery_mode)
    """
    bt_upper = (bluetooth_id or "").upper()
    if any(bt_upper.startswith(p) for p in NO_BATTERY_PREFIXES):
        return (False, None, None, "wired")

    if bt_upper.startswith("IWS") and battery_installed is False:
        return (False, None, None, "wired")

    if raw_battery is None or raw_battery == "":
        return (True, None, None, "unknown")

    try:
        numeric = float(raw_battery)
    except (TypeError, ValueError):
        return (True, None, None, "unknown")

    # Handle 0.0-1.0 fractional representations only when strictly between 0 and 1
    if 0.0 < numeric < 1.0:
        level = round(numeric * 100)
    else:
        level = round(numeric)

    if level < 0 or level > 100:
        return (True, None, None, "unknown")

    if (
        any(bt_upper.startswith(p) for p in REPLACE_WARN_PREFIXES)
        and not is_external_battery
        and level < BATTERY_REPLACE
    ):
        return (True, level, True, "replace")

    low_threshold = BATTERY_LOW_DEFAULT
    if any(bt_upper.startswith(p) for p in LIMIT_41_PREFIXES):
        low_threshold = BATTERY_LOW_41
    elif any(bt_upper.startswith(p) for p in LIMIT_36_PREFIXES):
        low_threshold = BATTERY_LOW_36

    if level < low_threshold:
        return (True, level, True, "low")
    if level < 80:
        return (True, level, False, "medium")
    return (True, level, False, "full")


def parse_iso_datetime(value: Any) -> datetime | None:
    """Parse an ISO-8601 string or epoch timestamp into a timezone-aware UTC datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        if ts <= 0:
            return None
        return datetime.fromtimestamp(ts, tz=UTC)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.isdigit():
            return parse_iso_datetime(int(text))
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                return dt.replace(tzinfo=UTC)
            return dt.astimezone(UTC)
        except ValueError:
            return None
    return None


def is_newer_firmware_version(current: str | None, candidate: str | None) -> bool:
    """Compare two firmware strings safely (supports semver 'v1.4.2' and hex/numeric '00020006')."""
    if not current or not candidate:
        return False
    c_clean = current.strip().lstrip("vV")
    n_clean = candidate.strip().lstrip("vV")
    if not c_clean or not n_clean or c_clean == n_clean:
        return False

    if "." in c_clean and "." in n_clean:
        try:
            c_parts = tuple(int(x) for x in re.findall(r"\d+", c_clean))
            n_parts = tuple(int(x) for x in re.findall(r"\d+", n_clean))
            if c_parts and n_parts:
                return n_parts > c_parts
        except ValueError:
            pass

    # Compare equal-length numeric/hex firmware codes (e.g. "00020006" vs "00020008")
    if len(c_clean) == len(n_clean) and re.fullmatch(r"[0-9a-fA-F]+", c_clean) and re.fullmatch(
        r"[0-9a-fA-F]+", n_clean
    ):
        return int(n_clean, 16) > int(c_clean, 16)

    return False


def _strip_empty_graphql_blocks(query: str) -> str:
    """Iteratively remove any empty selection blocks (e.g. 'pairingData { }') left after pruning."""
    empty_re = re.compile(r"\b[A-Za-z0-9_]+\b(?:\s*\([^)]*\))?\s*\{\s*\}")
    prev = query
    while True:
        cleaned = empty_re.sub("", prev)
        if cleaned == prev:
            return cleaned
        prev = cleaned


def prune_graphql_field(query: str, field_name: str) -> str:
    """Remove an unsupported field (and any nested selection block) from a GraphQL query."""
    # Remove object field with nested braces: fieldName { ... } or fieldName(...) { ... }
    pattern_block = re.compile(
        rf"\b{re.escape(field_name)}\b(?:\s*\([^)]*\))?\s*\{{[^{{}}]*\}}",
        re.MULTILINE,
    )
    new_query, count = pattern_block.subn("", query)
    if count > 0:
        return _strip_empty_graphql_blocks(new_query)

    # Remove scalar field token on its own line or inline
    pattern_scalar = re.compile(rf"(?m)^\s*{re.escape(field_name)}\b\s*$\n?")
    new_query, count = pattern_scalar.subn("", query)
    if count > 0:
        return _strip_empty_graphql_blocks(new_query)

    return _strip_empty_graphql_blocks(re.sub(rf"\b{re.escape(field_name)}\b", "", query))


@dataclass(slots=True)
class IgloohomeDevice:
    """Normalized representation of an igloohome Lockbox or smart lock."""

    device_id: str
    bluetooth_device_name: str
    name: str
    kind: str
    model_name: str
    is_lockbox: bool
    has_battery: bool
    battery_level: int | None
    battery_low: bool | None
    battery_mode: str
    is_external_battery: bool = False
    firmware_version: str | None = None
    latest_firmware_version: str | None = None
    firmware_update_available: bool = False
    firmware_uid: str | None = None
    firmware_size_bytes: int | None = None
    last_sync: datetime | None = None
    last_bluetooth_sync: datetime | None = None
    lock_status: str | None = None
    door_status: str | None = None
    is_online: bool | None = None
    linked_bridges: list[str] = field(default_factory=list)
    property_name: str | None = None
    raw_summary: dict[str, Any] = field(default_factory=dict)

    @property
    def unique_id(self) -> str:
        """Stable unique ID for Home Assistant device & entity registries."""
        return self.bluetooth_device_name or self.device_id

    @property
    def display_name(self) -> str:
        """Human-friendly device display name."""
        if self.name and self.name.strip():
            return self.name.strip()
        if self.bluetooth_device_name:
            return f"{self.model_name} ({self.bluetooth_device_name})"
        return self.model_name


def _unwrap_gql_type_name(type_obj: dict[str, Any] | None) -> str | None:
    """Unwrap NON_NULL / LIST GraphQL introspection type wrappers to get named type."""
    cur = type_obj
    while isinstance(cur, dict):
        if cur.get("name"):
            return str(cur["name"])
        cur = cur.get("ofType")
    return None


class IgloohomeCloudClient:
    """Async GraphQL client for fetching igloohome device, battery & firmware telemetry."""

    def __init__(
        self,
        session: ClientSession,
        auth_client: CognitoAuthClient,
        *,
        username: str,
        password: str,
        tokens: CognitoTokens | None = None,
        graphql_url: str = IGLOOHOME_GRAPHQL_URL,
        connect_graphql_url: str = IGLOOCONNECT_GRAPHQL_URL,
        on_token_update: Callable[[CognitoTokens], None] | None = None,
    ) -> None:
        """Initialize the igloohome cloud GraphQL client."""
        self._session = session
        self._auth = auth_client
        self._username = username
        self._password = password
        self._tokens = tokens
        self._graphql_url = graphql_url
        self._connect_graphql_url = connect_graphql_url
        self._on_token_update = on_token_update

        self._preferred_bearer: str = "access"
        self._schema_checked: bool = False
        self._introspection_supported: bool = False
        self._discovered_queries: list[str] = []
        self._discovered_dfu_queries: list[dict[str, Any]] = []
        self._dynamic_list_query: str | None = None
        self._dynamic_list_root: str | None = None
        self._dynamic_list_is_connection: bool = True
        self._dynamic_detail_query: str | None = None
        self._dynamic_detail_root: str | None = None
        self._pruned_queries: dict[str, str] = {}

    @property
    def tokens(self) -> CognitoTokens | None:
        """Return current Cognito token bundle."""
        return self._tokens

    @property
    def diagnostics_info(self) -> dict[str, Any]:
        """Return non-sensitive schema discovery metadata for HA diagnostics."""
        return {
            "graphql_url": self._graphql_url,
            "preferred_bearer": self._preferred_bearer,
            "schema_checked": self._schema_checked,
            "introspection_supported": self._introspection_supported,
            "discovered_queries": self._discovered_queries,
            "discovered_dfu_queries": [q.get("name") for q in self._discovered_dfu_queries],
            "active_list_root": self._dynamic_list_root,
            "active_detail_root": self._dynamic_detail_root,
        }

    def _set_tokens(self, tokens: CognitoTokens) -> None:
        """Store updated tokens and notify persistence callback."""
        self._tokens = tokens
        if self._on_token_update is not None:
            self._on_token_update(tokens)

    async def async_ensure_valid_tokens(self, *, force_refresh: bool = False) -> CognitoTokens:
        """Ensure valid Cognito tokens, refreshing or re-authenticating as needed."""
        if self._tokens and not force_refresh and not self._tokens.is_expired():
            return self._tokens

        if self._tokens and self._tokens.refresh_token:
            try:
                refreshed = await self._auth.async_refresh_tokens(
                    self._tokens.refresh_token,
                    self._tokens.client_id,
                    fallback_email=self._username,
                )
                self._set_tokens(refreshed)
                return refreshed
            except IgloohomeAuthError as err:
                _LOGGER.debug("Refresh token expired or rejected (%s); re-authenticating", err)

        if not self._username or not self._password:
            raise IgloohomeAuthError("Stored session expired and credentials are unavailable")

        preferred_client = self._tokens.client_id if self._tokens else None
        fresh = await self._auth.async_login(
            self._username,
            self._password,
            preferred_client_id=preferred_client,
        )
        self._set_tokens(fresh)
        return fresh

    def _select_bearer(self, tokens: CognitoTokens) -> str:
        """Return the active bearer JWT string."""
        if self._preferred_bearer == "id" and tokens.id_token:
            return tokens.id_token
        return tokens.access_token

    async def _raw_graphql_post(
        self,
        url: str,
        query: str,
        variables: dict[str, Any] | None,
        bearer_token: str,
    ) -> tuple[int, dict[str, Any]]:
        """Execute a single HTTP POST against a GraphQL endpoint."""
        headers = {
            "Authorization": f"Bearer {bearer_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        payload: dict[str, Any] = {"query": query}
        if variables is not None:
            payload["variables"] = variables

        try:
            async with self._session.post(
                url,
                headers=headers,
                data=json.dumps(payload),
                timeout=_GRAPHQL_TIMEOUT,
            ) as resp:
                raw_text = await resp.text()
                if resp.status == 401:
                    return 401, {}
                try:
                    body = json.loads(raw_text) if raw_text else {}
                except ValueError as err:
                    raise IgloohomeConnectionError(
                        f"Non-JSON response from igloohome cloud (HTTP {resp.status})"
                    ) from err
                return resp.status, body if isinstance(body, dict) else {}
        except (ClientError, TimeoutError) as err:
            raise IgloohomeConnectionError(
                f"Failed communicating with igloohome cloud ({url}): {err}"
            ) from err

    async def async_graphql(
        self,
        query: str,
        variables: dict[str, Any] | None = None,
        *,
        url: str | None = None,
    ) -> dict[str, Any]:
        """Execute an authenticated GraphQL request with automatic 401 recovery."""
        target_url = url or self._graphql_url
        tokens = await self.async_ensure_valid_tokens()
        status, body = await self._raw_graphql_post(
            target_url, query, variables, self._select_bearer(tokens)
        )

        if status == 401:
            # Try alternate token type (id_token vs access_token) before refreshing
            alt_pref = "id" if self._preferred_bearer == "access" else "access"
            alt_token = tokens.id_token if alt_pref == "id" else tokens.access_token
            if alt_token and alt_token != self._select_bearer(tokens):
                alt_status, alt_body = await self._raw_graphql_post(
                    target_url, query, variables, alt_token
                )
                if alt_status != 401:
                    self._preferred_bearer = alt_pref
                    status, body = alt_status, alt_body

        if status == 401:
            tokens = await self.async_ensure_valid_tokens(force_refresh=True)
            status, body = await self._raw_graphql_post(
                target_url, query, variables, self._select_bearer(tokens)
            )
            if status == 401:
                raise IgloohomeAuthError("igloohome GraphQL backend rejected authentication token")

        if status >= 500:
            raise IgloohomeConnectionError(
                f"igloohome cloud returned server error HTTP {status}"
            )

        return body

    async def _discover_schema_once(self) -> None:
        """Attempt one-time GraphQL schema introspection to build exact queries."""
        if self._schema_checked:
            return
        self._schema_checked = True

        try:
            resp = await self.async_graphql(_INTROSPECTION_QUERY)
        except IgloohomeConnectionError:
            return

        schema = (resp.get("data") or {}).get("__schema")
        if not isinstance(schema, dict):
            _LOGGER.debug("GraphQL introspection disabled on server; using prunable queries")
            return

        self._introspection_supported = True
        types_map: dict[str, dict[str, Any]] = {}
        for t_obj in schema.get("types") or []:
            if isinstance(t_obj, dict) and t_obj.get("name"):
                types_map[str(t_obj["name"])] = t_obj

        query_fields = (schema.get("queryType") or {}).get("fields") or []
        q_by_name: dict[str, dict[str, Any]] = {}
        for qf in query_fields:
            if isinstance(qf, dict) and qf.get("name"):
                q_name = str(qf["name"])
                q_by_name[q_name] = qf
                self._discovered_queries.append(q_name)

        # Identify DFU / firmware root queries if exposed on Query
        for q_name, qf in q_by_name.items():
            lower_q = q_name.lower()
            if any(k in lower_q for k in ("dfu", "firmware")):
                self._discovered_dfu_queries.append(qf)

        # Build optimal list query
        list_candidates = (
            "deviceConnection",
            "lockConnection",
            "userDeviceConnection",
            "userLockConnection",
            "deviceFindMany",
            "lockFindMany",
            "devices",
            "locks",
        )
        for cand in list_candidates:
            if cand not in q_by_name:
                continue
            qf = q_by_name[cand]
            ret_type_name = _unwrap_gql_type_name(qf.get("type"))
            if not ret_type_name or ret_type_name not in types_map:
                continue
            ret_type = types_map[ret_type_name]
            ret_fields = {
                str(f["name"]): f
                for f in (ret_type.get("fields") or [])
                if isinstance(f, dict) and f.get("name")
            }

            args_set = {
                str(a["name"])
                for a in (qf.get("args") or [])
                if isinstance(a, dict) and a.get("name")
            }

            if "edges" in ret_fields:
                edge_type_name = _unwrap_gql_type_name(ret_fields["edges"].get("type"))
                edge_type = types_map.get(edge_type_name or "", {})
                edge_fields = {
                    str(f["name"]): f
                    for f in (edge_type.get("fields") or [])
                    if isinstance(f, dict) and f.get("name")
                }
                node_type_name = _unwrap_gql_type_name(
                    (edge_fields.get("node") or {}).get("type")
                )
                if node_type_name and node_type_name in types_map:
                    node_sel = self._build_device_selection(node_type_name, types_map)
                    if node_sel:
                        var_defs: list[str] = []
                        call_args: list[str] = []
                        if "first" in args_set:
                            var_defs.append("$first: Int")
                            call_args.append("first: $first")
                        if "after" in args_set:
                            var_defs.append("$after: String")
                            call_args.append("after: $after")
                        vars_sig = f"({', '.join(var_defs)})" if var_defs else ""
                        args_sig = f"({', '.join(call_args)})" if call_args else ""
                        page_info_block = ""
                        if "pageInfo" in ret_fields:
                            page_info_block = "pageInfo { hasNextPage endCursor }"
                        self._dynamic_list_root = cand
                        self._dynamic_list_is_connection = True
                        self._dynamic_list_query = (
                            f"query DynamicDevices{vars_sig} {{ "
                            f"{cand}{args_sig} {{ {page_info_block} edges {{ node {{ {node_sel} }} }} }} "
                            f"}}"
                        )
                        break
            else:
                node_sel = self._build_device_selection(ret_type_name, types_map)
                if node_sel:
                    var_defs = []
                    call_args = []
                    if "limit" in args_set:
                        var_defs.append("$first: Int")
                        call_args.append("limit: $first")
                    vars_sig = f"({', '.join(var_defs)})" if var_defs else ""
                    args_sig = f"({', '.join(call_args)})" if call_args else ""
                    self._dynamic_list_root = cand
                    self._dynamic_list_is_connection = False
                    self._dynamic_list_query = (
                        f"query DynamicDevicesList{vars_sig} {{ "
                        f"{cand}{args_sig} {{ {node_sel} }} "
                        f"}}"
                    )
                    break

        # Build optimal detail query (deviceFindById / lockFindById)
        for detail_cand in ("deviceFindById", "lockFindById"):
            if detail_cand not in q_by_name:
                continue
            qf = q_by_name[detail_cand]
            ret_type_name = _unwrap_gql_type_name(qf.get("type"))
            if not ret_type_name or ret_type_name not in types_map:
                continue
            args_list = [
                a for a in (qf.get("args") or []) if isinstance(a, dict) and a.get("name")
            ]
            id_arg = next(
                (a for a in args_list if a["name"] in ("_id", "id", "deviceId")),
                None,
            )
            if not id_arg:
                continue
            arg_name = str(id_arg["name"])
            arg_type_name = _unwrap_gql_type_name(id_arg.get("type")) or "String"
            node_sel = self._build_device_selection(ret_type_name, types_map)
            if node_sel:
                self._dynamic_detail_root = detail_cand
                self._dynamic_detail_query = (
                    f"query DynamicDeviceDetail($_id: {arg_type_name}!) {{ "
                    f"{detail_cand}({arg_name}: $_id) {{ {node_sel} }} "
                    f"}}"
                )
                break

    def _build_device_selection(
        self,
        type_name: str,
        types_map: dict[str, dict[str, Any]],
    ) -> str:
        """Build a GraphQL field selection string from introspected type metadata."""
        t_obj = types_map.get(type_name)
        if not t_obj:
            return ""
        available = {
            str(f["name"]): f
            for f in (t_obj.get("fields") or [])
            if isinstance(f, dict) and f.get("name")
        }

        selected: list[str] = []
        for scalar_name in _DESIRED_SCALAR_DEVICE_FIELDS:
            if scalar_name in available:
                f_type = available[scalar_name].get("type") or {}
                base_name = _unwrap_gql_type_name(f_type)
                base_kind = (types_map.get(base_name or "") or {}).get("kind")
                if base_kind not in ("OBJECT", "INTERFACE", "UNION"):
                    selected.append(scalar_name)

        # Also automatically include any scalar field on the device mentioning firmware or dfu or battery
        for f_name, f_meta in available.items():
            if f_name in selected:
                continue
            if any(k in f_name.lower() for k in ("firmware", "dfu", "battery")):
                base_name = _unwrap_gql_type_name(f_meta.get("type"))
                base_kind = (types_map.get(base_name or "") or {}).get("kind")
                if base_kind in ("SCALAR", "ENUM", None):
                    selected.append(f_name)

        for obj_field, desired_subfields in _DESIRED_NESTED_OBJECT_FIELDS.items():
            if obj_field not in available:
                continue
            sub_type_name = _unwrap_gql_type_name(available[obj_field].get("type"))
            sub_type = types_map.get(sub_type_name or "")
            if not sub_type or sub_type.get("kind") != "OBJECT":
                continue
            sub_avail = {
                str(sf["name"]): sf
                for sf in (sub_type.get("fields") or [])
                if isinstance(sf, dict) and sf.get("name")
            }
            chosen_sub: list[str] = []
            for sf_name in desired_subfields:
                if sf_name in sub_avail:
                    sf_base = _unwrap_gql_type_name(sub_avail[sf_name].get("type"))
                    sf_kind = (types_map.get(sf_base or "") or {}).get("kind")
                    if sf_kind not in ("OBJECT", "INTERFACE", "UNION"):
                        chosen_sub.append(sf_name)
            if chosen_sub:
                selected.append(f"{obj_field} {{ {' '.join(chosen_sub)} }}")

        return " ".join(selected)

    async def _execute_prunable_graphql(
        self,
        cache_key: str,
        initial_query: str,
        variables: dict[str, Any] | None = None,
        *,
        url: str | None = None,
    ) -> dict[str, Any]:
        """Execute a GraphQL query, automatically pruning any unsupported fields."""
        query = self._pruned_queries.get(cache_key, initial_query)

        for _attempt in range(8):
            resp = await self.async_graphql(query, variables, url=url)
            errors = resp.get("errors")
            if not errors or resp.get("data"):
                self._pruned_queries[cache_key] = query
                return resp

            pruned_any = False
            for err in errors:
                msg = str((err or {}).get("message") or "")
                match = _CANNOT_QUERY_FIELD_RE.search(msg)
                if not match:
                    continue
                bad_field, on_type = match.group(1), match.group(2)
                if on_type == "Query":
                    did_match = _DID_YOU_MEAN_RE.search(msg)
                    if did_match:
                        suggested = did_match.group(1)
                        updated = re.sub(rf"\b{re.escape(bad_field)}\b", suggested, query, count=1)
                        if updated != query:
                            query = updated
                            pruned_any = True
                            continue
                    # Root query field does not exist at all
                    return resp

                updated = prune_graphql_field(query, bad_field)
                if updated != query:
                    query = updated
                    pruned_any = True

            if not pruned_any:
                return resp

        return resp

    async def async_fetch_devices(self, *, lockbox_only: bool = False) -> dict[str, IgloohomeDevice]:
        """Fetch all paired igloohome devices (with battery & firmware telemetry)."""
        await self._discover_schema_once()

        raw_nodes = await self._fetch_raw_device_nodes()

        # Enrich nodes missing firmwareVersion via detail query if available
        enriched_nodes: list[dict[str, Any]] = []
        for node in raw_nodes:
            if not self._extract_firmware_version(node) and node.get("_id"):
                detail = await self._fetch_device_detail(str(node["_id"]))
                if detail:
                    merged = {**node, **detail}
                    if isinstance(node.get("pairingData"), dict) and isinstance(
                        detail.get("pairingData"), dict
                    ):
                        merged["pairingData"] = {**node["pairingData"], **detail["pairingData"]}
                    node = merged
            enriched_nodes.append(node)

        devices: dict[str, IgloohomeDevice] = {}
        for node in enriched_nodes:
            dev = self._parse_device_node(node)
            if dev is None:
                continue
            if lockbox_only and not dev.is_lockbox:
                continue
            # Query optional cloud DFU/firmware check if discovered in schema
            if self._discovered_dfu_queries and dev.bluetooth_device_name:
                await self._enrich_dfu_info(dev)
            devices[dev.unique_id] = dev

        return devices

    async def _fetch_raw_device_nodes(self) -> list[dict[str, Any]]:
        """Fetch raw device dictionaries from primary (and fallback) GraphQL queries."""
        if self._dynamic_list_query and self._dynamic_list_root:
            nodes = await self._paginate_query(
                cache_key=f"dyn_{self._dynamic_list_root}",
                query=self._dynamic_list_query,
                root_field=self._dynamic_list_root,
                is_connection=self._dynamic_list_is_connection,
            )
            if nodes:
                return nodes

        for cache_key, query, root_field in (
            ("default_device_conn", _DEFAULT_DEVICE_CONNECTION_QUERY, "deviceConnection"),
            ("default_lock_conn", _DEFAULT_LOCK_CONNECTION_QUERY, "lockConnection"),
        ):
            nodes = await self._paginate_query(
                cache_key=cache_key,
                query=query,
                root_field=root_field,
                is_connection=True,
            )
            if nodes:
                return nodes

        # Secondary fallback: iglooconnect activeDevicesFindByVendorV2 if user_sub is present
        if self._tokens and self._tokens.user_sub:
            try:
                resp = await self._execute_prunable_graphql(
                    "connect_active_devices",
                    _CONNECT_ACTIVE_DEVICES_QUERY,
                    {"userRef": self._tokens.user_sub, "first": 100},
                    url=self._connect_graphql_url,
                )
                conn = (resp.get("data") or {}).get("activeDevicesFindByVendorV2") or {}
                fallback_nodes: list[dict[str, Any]] = []
                for edge in conn.get("edges") or []:
                    edge_node = (edge or {}).get("node") or {}
                    lock_ref = edge_node.get("lockRef") or {}
                    bt_name = lock_ref.get("bluetoothDeviceName") or edge_node.get("deviceId")
                    if bt_name:
                        fallback_nodes.append(
                            {
                                "_id": edge_node.get("deviceId") or bt_name,
                                "bluetoothDeviceName": bt_name,
                                "name": lock_ref.get("name") or "",
                                "kind": "Lock",
                            }
                        )
                if fallback_nodes:
                    return fallback_nodes
            except IgloohomeConnectionError:
                pass

        return []

    async def _paginate_query(
        self,
        *,
        cache_key: str,
        query: str,
        root_field: str,
        is_connection: bool,
    ) -> list[dict[str, Any]]:
        """Execute and paginate a connection or list GraphQL query."""
        nodes: list[dict[str, Any]] = []
        cursor: str | None = None

        for _page in range(10):
            variables: dict[str, Any] = {"first": 100}
            if cursor:
                variables["after"] = cursor

            resp = await self._execute_prunable_graphql(cache_key, query, variables)
            data = resp.get("data")
            if not isinstance(data, dict):
                break

            # Support renamed root field if "Did you mean" updated it
            container = data.get(root_field)
            if container is None and len(data) == 1:
                container = next(iter(data.values()))

            if container is None:
                break

            if not is_connection and isinstance(container, list):
                for item in container:
                    if isinstance(item, dict):
                        nodes.append(item)
                break

            if isinstance(container, dict):
                edges = container.get("edges") or []
                for edge in edges:
                    node = (edge or {}).get("node") if isinstance(edge, dict) else None
                    if isinstance(node, dict):
                        nodes.append(node)

                page_info = container.get("pageInfo") or {}
                has_next = bool(page_info.get("hasNextPage"))
                next_cursor = page_info.get("endCursor")
                if has_next and isinstance(next_cursor, str) and next_cursor and next_cursor != cursor:
                    cursor = next_cursor
                    continue
            break

        return nodes

    async def _fetch_device_detail(self, mongo_id: str) -> dict[str, Any] | None:
        """Fetch detailed single-device fields (such as pairingData.firmwareVersion)."""
        query = self._dynamic_detail_query or _DEFAULT_DEVICE_DETAIL_QUERY
        root_field = self._dynamic_detail_root or "deviceFindById"
        cache_key = f"detail_{root_field}"

        resp = await self._execute_prunable_graphql(cache_key, query, {"_id": mongo_id})
        data = resp.get("data")
        if not isinstance(data, dict):
            return None
        detail = data.get(root_field)
        if detail is None and len(data) == 1:
            detail = next(iter(data.values()))
        return detail if isinstance(detail, dict) else None

    async def _enrich_dfu_info(self, device: IgloohomeDevice) -> None:
        """Query discovered DFU/firmware GraphQL endpoints if available on the schema."""
        for qf in self._discovered_dfu_queries:
            q_name = str(qf.get("name") or "")
            args = [a for a in (qf.get("args") or []) if isinstance(a, dict) and a.get("name")]
            arg_map: dict[str, Any] = {}
            var_defs: list[str] = []
            call_args: list[str] = []
            unsupported_required = False

            for arg in args:
                a_name = str(arg["name"])
                a_type = arg.get("type") or {}
                is_required = a_type.get("kind") == "NON_NULL"
                base_type = _unwrap_gql_type_name(a_type) or "String"
                a_lower = a_name.lower()

                if a_lower in ("deviceid", "bluetoothdevicename", "btid", "lockid"):
                    arg_map[a_name] = device.bluetooth_device_name
                elif a_lower in ("_id", "id"):
                    arg_map[a_name] = device.device_id
                elif a_lower in ("currentversion", "firmwareversion", "version") and device.firmware_version:
                    arg_map[a_name] = device.firmware_version
                elif is_required:
                    unsupported_required = True
                    break
                else:
                    continue

                type_sig = f"{base_type}!" if is_required else base_type
                var_defs.append(f"${a_name}: {type_sig}")
                call_args.append(f"{a_name}: ${a_name}")

            if unsupported_required or not arg_map:
                continue

            vars_sig = f"({', '.join(var_defs)})"
            args_sig = f"({', '.join(call_args)})"
            dfu_query = (
                f"query CheckDfu_{q_name}{vars_sig} {{ "
                f"{q_name}{args_sig} {{ "
                f"hasUpdate currentVersion latestVersion firmwareVersion firmwareUid latestFirmwareUid firmwareSizeBytes "
                f"}} }}"
            )
            resp = await self._execute_prunable_graphql(f"dfu_{q_name}", dfu_query, arg_map)
            result = (resp.get("data") or {}).get(q_name)
            if isinstance(result, dict):
                self._apply_dfu_dict(device, result)
                break

    @staticmethod
    def _extract_firmware_version(node: dict[str, Any]) -> str | None:
        """Extract installed firmware version string from a GraphQL device node."""
        pairing = node.get("pairingData")
        if isinstance(pairing, dict) and pairing.get("firmwareVersion"):
            return str(pairing["firmwareVersion"]).strip()
        if node.get("firmwareVersion"):
            return str(node["firmwareVersion"]).strip()
        fw_obj = node.get("firmware")
        if isinstance(fw_obj, dict):
            ver = fw_obj.get("currentVersion") or fw_obj.get("version") or fw_obj.get("firmwareVersion")
            if ver:
                return str(ver).strip()
        dfu_obj = node.get("dfu")
        if isinstance(dfu_obj, dict) and dfu_obj.get("currentVersion"):
            return str(dfu_obj["currentVersion"]).strip()
        return None

    @staticmethod
    def _apply_dfu_dict(device: IgloohomeDevice, dfu_data: dict[str, Any]) -> None:
        """Apply DFU / firmware update fields onto an IgloohomeDevice."""
        if not device.firmware_version and dfu_data.get("currentVersion"):
            device.firmware_version = str(dfu_data["currentVersion"]).strip()

        latest = (
            dfu_data.get("latestVersion")
            or dfu_data.get("latestFirmwareVersion")
            or dfu_data.get("targetFirmwareVersion")
            or dfu_data.get("latestFirmwareUid")
            or dfu_data.get("firmwareUid")
        )
        if latest:
            device.latest_firmware_version = str(latest).strip()

        uid = dfu_data.get("firmwareUid") or dfu_data.get("latestFirmwareUid")
        if uid:
            device.firmware_uid = str(uid).strip()

        size_val = dfu_data.get("firmwareSizeBytes") or dfu_data.get("size")
        if isinstance(size_val, (int, float)) and size_val > 0:
            device.firmware_size_bytes = int(size_val)

        if isinstance(dfu_data.get("hasUpdate"), bool):
            device.firmware_update_available = dfu_data["hasUpdate"]
        elif is_newer_firmware_version(device.firmware_version, device.latest_firmware_version):
            device.firmware_update_available = True

        if not device.firmware_update_available and device.firmware_version and not device.latest_firmware_version:
            device.latest_firmware_version = device.firmware_version

    def _parse_device_node(self, node: dict[str, Any]) -> IgloohomeDevice | None:
        """Convert a raw GraphQL device dictionary into an IgloohomeDevice."""
        bt_name = str(
            node.get("bluetoothDeviceName")
            or node.get("deviceId")
            or ""
        ).strip()
        mongo_id = str(node.get("_id") or node.get("id") or bt_name).strip()
        if not bt_name and not mongo_id:
            return None

        kind = str(node.get("kind") or node.get("type") or "Lock").strip()
        raw_name = str(node.get("name") or node.get("deviceName") or "").strip()
        model_name = resolve_model_name(bt_name, kind)
        lockbox = is_lockbox_device(bt_name, raw_name, kind)

        raw_battery = (
            node.get("batteryStatus")
            if node.get("batteryStatus") is not None
            else node.get("batteryLevel")
            if node.get("batteryLevel") is not None
            else node.get("batteryPercent")
        )
        battery_installed = (
            bool(node["batteryInstalled"])
            if isinstance(node.get("batteryInstalled"), bool)
            else None
        )
        is_ext_battery = bool(node.get("isExternalBatteryLevel") or False)
        has_battery, battery_level, battery_low, battery_mode = evaluate_battery(
            bt_name,
            raw_battery,
            battery_installed=battery_installed,
            is_external_battery=is_ext_battery,
        )

        fw_version = self._extract_firmware_version(node)

        last_sync = (
            parse_iso_datetime(node.get("lastSyncActivity"))
            or parse_iso_datetime(node.get("batteryStatusUpdateTime"))
            or parse_iso_datetime(node.get("lastNBSyncActivity"))
            or parse_iso_datetime(node.get("updatedAt"))
        )
        last_bt_sync = parse_iso_datetime(node.get("lastBluetoothSync"))

        lock_status_raw = node.get("lockStatus")
        lock_status = str(lock_status_raw).lower() if lock_status_raw is not None and lock_status_raw != "" else None

        door_status_raw = node.get("doorStatus")
        door_status = str(door_status_raw).lower() if door_status_raw is not None and door_status_raw != "" else None

        is_online: bool | None = (
            bool(node["isOnline"]) if isinstance(node.get("isOnline"), bool) else None
        )

        linked_bridges: list[str] = []
        for ref_key in ("proxyRefs", "connectedDeviceRefs"):
            refs = node.get(ref_key)
            if isinstance(refs, list):
                for r in refs:
                    if isinstance(r, dict):
                        label = str(r.get("name") or r.get("bluetoothDeviceName") or r.get("_id") or "").strip()
                        if label and label not in linked_bridges:
                            linked_bridges.append(label)
                        if is_online is None and isinstance(r.get("isOnline"), bool) and r["isOnline"]:
                            is_online = True

        prop_name: str | None = None
        props = node.get("properties")
        if isinstance(props, list) and props and isinstance(props[0], dict):
            prop_name = str(props[0].get("name") or "").strip() or None

        device = IgloohomeDevice(
            device_id=mongo_id,
            bluetooth_device_name=bt_name or mongo_id,
            name=raw_name,
            kind=kind,
            model_name=model_name,
            is_lockbox=lockbox,
            has_battery=has_battery,
            battery_level=battery_level,
            battery_low=battery_low,
            battery_mode=battery_mode,
            is_external_battery=is_ext_battery,
            firmware_version=fw_version,
            latest_firmware_version=fw_version,
            firmware_update_available=False,
            last_sync=last_sync,
            last_bluetooth_sync=last_bt_sync,
            lock_status=lock_status,
            door_status=door_status,
            is_online=is_online,
            linked_bridges=linked_bridges,
            property_name=prop_name,
            raw_summary={
                "bluetoothDeviceName": bt_name,
                "kind": kind,
                "model": model_name,
                "batteryStatus": raw_battery,
                "batteryInstalled": battery_installed,
                "firmwareVersion": fw_version,
                "lastSyncActivity": node.get("lastSyncActivity"),
                "lastBluetoothSync": node.get("lastBluetoothSync"),
                "isOnline": is_online,
                "linkedBridgesCount": len(linked_bridges),
            },
        )

        # Apply inline firmware/DFU update metadata if present on the node itself
        inline_dfu: dict[str, Any] = {}
        for sub_key in ("pairingData", "dfu", "firmware"):
            sub = node.get(sub_key)
            if isinstance(sub, dict):
                inline_dfu.update(sub)
        for top_key in (
            "latestFirmwareVersion",
            "targetFirmwareVersion",
            "firmwareUid",
            "latestFirmwareUid",
        ):
            if node.get(top_key):
                inline_dfu[top_key] = node[top_key]
        if isinstance(node.get("hasFirmwareUpdate"), bool):
            inline_dfu["hasUpdate"] = node["hasFirmwareUpdate"]
        elif isinstance(node.get("firmwareUpdateAvailable"), bool):
            inline_dfu["hasUpdate"] = node["firmwareUpdateAvailable"]

        if inline_dfu:
            self._apply_dfu_dict(device, inline_dfu)

        return device
