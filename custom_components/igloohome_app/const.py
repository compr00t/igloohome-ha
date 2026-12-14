"""Constants for the igloohome (Mobile App) integration."""

from __future__ import annotations

from datetime import timedelta
from typing import Final

DOMAIN: Final = "igloohome_app"
MANUFACTURER: Final = "igloohome"

# AWS Cognito consumer mobile/web pool for igloohome accounts
COGNITO_REGION: Final = "us-east-1"
COGNITO_ENDPOINT: Final = f"https://cognito-idp.{COGNITO_REGION}.amazonaws.com/"
COGNITO_USER_POOL_ID: Final = "us-east-1_750tzw7eU"
COGNITO_MOBILE_CLIENT_ID: Final = "eaj0amp7ddd7peis11075spd0"
COGNITO_CLIENT_IDS: Final[tuple[str, ...]] = (
    COGNITO_MOBILE_CLIENT_ID,  # Official com.igloo.home mobile app client
    "6nctc2jp72cgt71l3ubm6qqflo",  # igloohome account SRP client (fallback)
    "4n9nf9rng64t6k2au4ujttf9f0",  # iglooconnect portal client (fallback)
)

# igloohome mobile app GraphQL cloud backend, DFU service & secondary portals
IGLOOHOME_GRAPHQL_URL: Final = "https://api5.igloohome.co/graphql"
IGLOOHOME_DFU_GRAPHQL_URL: Final = "https://dfu-api.igloodeveloper.co/graphql"
IGLOOACCESS_GRAPHQL_URL: Final = "https://access-app.igloocompany.co/graphql"
IGLOOCONNECT_GRAPHQL_URL: Final = (
    "https://4fhlntaky6.execute-api.us-east-1.amazonaws.com/production/graphql"
)
IGLOOHOME_USER_AGENT: Final = "igloohomeapp/android/3.1.0"
IGLOOHOME_SIG_VERSION: Final = "IG-V2"

# Config entry keys
CONF_ACCESS_TOKEN: Final = "access_token"
CONF_ID_TOKEN: Final = "id_token"
CONF_REFRESH_TOKEN: Final = "refresh_token"
CONF_TOKEN_EXPIRES_AT: Final = "token_expires_at"
CONF_CLIENT_ID: Final = "client_id"
CONF_USER_SUB: Final = "user_sub"
CONF_DEVICE_UUID: Final = "device_uuid"
CONF_SIGNING_KEY_N: Final = "signing_key_n"
CONF_SIGNING_KEY_D: Final = "signing_key_d"
CONF_LOCKBOX_ONLY: Final = "lockbox_only"
CONF_SCAN_INTERVAL_MINUTES: Final = "scan_interval_minutes"

# Defaults & bounds
DEFAULT_SCAN_INTERVAL_MINUTES: Final = 15
MIN_SCAN_INTERVAL_MINUTES: Final = 5
MAX_SCAN_INTERVAL_MINUTES: Final = 1440
DEFAULT_SCAN_INTERVAL: Final = timedelta(minutes=DEFAULT_SCAN_INTERVAL_MINUTES)

# Token refresh safety margin in seconds
TOKEN_EXPIRY_MARGIN_SECONDS: Final = 300

# Bluetooth ID prefixes -> Human-readable model names
# Ordered longest-prefix-first when matching
DEVICE_MODEL_PREFIXES: Final[tuple[tuple[str, str], ...]] = (
    # Keyboxes / Lockboxes
    ("SK4X", "Keybox 4 (Lockbox)"),
    ("SK4", "Keybox 4 (Lockbox)"),
    ("SK3E", "Keybox 3E (Lockbox)"),
    ("IGK3", "Smart Keybox 3 (Lockbox)"),
    ("IGK2", "Smart Keybox 2 (Lockbox)"),
    ("IGK1", "Smart Keybox (Lockbox)"),
    ("IGK", "Smart Keybox (Lockbox)"),
    # Deadbolts
    ("IGB4A", "Deadbolt 2E"),
    ("IGB4", "Deadbolt 2S"),
    ("DBX1", "Deadbolt Go (Satin Nickel)"),
    ("DBX2", "Deadbolt Go (Matte Black)"),
    ("DBX", "Deadbolt Go"),
    ("DAX", "Deadbolt"),
    # Mortise & Lever Locks
    ("IGM4", "Smart Mortise 2+"),
    ("IGM3", "Smart Mortise 2"),
    ("IGM", "Smart Mortise"),
    ("ML6K", "Smart Lever Mortise 2"),
    ("ML5X", "Smart Lever Mortise"),
    ("MP1F", "Push-Pull Mortise"),
    ("MT1X", "Mortise Touch"),
    ("MT1", "Mortise Touch"),
    ("LLX5", "Lever Lock"),
    ("SOLX", "SOLX Lock"),
    # Padlocks
    ("SP3X", "Padlock 3"),
    ("SP3", "Padlock 3"),
    ("SP2E", "Padlock 2E"),
    ("SP2X", "Padlock 2"),
    ("SP2", "Padlock 2"),
    ("SP1E", "Padlock E"),
    ("IGP1", "Smart Padlock"),
    ("IGP", "Smart Padlock"),
    ("INB1", "NB-IoT Padlock"),
    # Retrofit, Rim & Gate Locks
    ("OE1X", "Retrofit Lock"),
    ("OE1", "Retrofit Lock"),
    ("IGR1", "Rim Lock (Metal Gates)"),
    ("RW1X", "Rim Lock (Wooden Doors)"),
    ("RG1X", "Glass Door Lock"),
    ("RM2F", "Gate Lock (Fingerprint)"),
    ("RM2X", "Gate Lock"),
    ("RM2", "Gate Lock"),
    # Bridges, Keypads & Accessories
    ("EB2X", "Wi-Fi Bridge 2"),
    ("EB2", "Wi-Fi Bridge 2"),
    ("EB1X", "Wi-Fi Bridge"),
    ("EB1", "Wi-Fi Bridge"),
    ("EK2X", "Smart Keypad 2"),
    ("EK2", "Smart Keypad 2"),
    ("EK1X", "Smart Keypad"),
    ("EK1", "Smart Keypad"),
    ("ER1X", "Wink Reader"),
    ("ER1", "Wink Reader"),
    ("SW1X", "Smart Switch"),
    ("SW1", "Smart Switch"),
    ("IEF1", "Key Fob"),
    ("IEF0", "Key Fob"),
)

LOCKBOX_PREFIXES: Final[tuple[str, ...]] = (
    "SK4X",
    "SK4",
    "SK3E",
    "IGK3",
    "IGK2",
    "IGK1",
    "IGK",
)

# Battery evaluation constants matching igloohome's official frontend logic
NO_BATTERY_PREFIXES: Final[tuple[str, ...]] = ("SW1X", "IGK399", "EB1", "EB2")
LIMIT_36_PREFIXES: Final[tuple[str, ...]] = ("INB1",)
LIMIT_41_PREFIXES: Final[tuple[str, ...]] = ("EK2",)
REPLACE_WARN_PREFIXES: Final[tuple[str, ...]] = ("EK2",)

BATTERY_LOW_DEFAULT: Final = 20
BATTERY_LOW_36: Final = 36
BATTERY_LOW_41: Final = 41
BATTERY_REPLACE: Final = 21
