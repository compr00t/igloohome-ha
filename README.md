# igloohome (Mobile App) — Home Assistant HACS Integration

A custom Home Assistant integration for **igloohome Lockboxes** (`Keybox 4 / SK4X`, `Keybox 3E / SK3E`, `Smart Keybox 3 / IGK3`, `Smart Keybox 2 / IGK2`) and other igloohome smart locks that authenticates directly with your **standard igloohome mobile app login credentials** (email/username and password).

> **No Developer API Subscription Required:** Unlike the built-in `igloohome` developer API integration, this extension does **not** use the paid `igloodeveloper` / `iglooaccess` REST API and does **not** require a `Client ID` or `Client Secret`. It signs in using the same consumer account session as the igloohome mobile app to display synced battery levels, firmware versions, and firmware update availability in Home Assistant.

---

## Features

- **Direct Credentials Login in Home Assistant UI:** Sign in with your igloohome email/username and password via **Settings → Devices & Services** (uses AWS Cognito `USER_SRP_AUTH` zero-knowledge handshake with automatic `REFRESH_TOKEN_AUTH` renewal and `USER_PASSWORD_AUTH` fallback).
- **2FA / OTP Support:** Prompted seamlessly during setup if two-factor verification (`SMS_MFA`, `SOFTWARE_TOKEN_MFA`, or `EMAIL_OTP`) is enabled on your account.
- **Reauthenticate & Reconfigure Flows:** Update your credentials or toggle **Lockbox / Keybox only** filtering anytime from the Home Assistant UI.
- **Zero External Python Dependencies:** Uses Home Assistant's built-in `aiohttp` session and Python standard library cryptography—no version conflicts with Home Assistant upgrades.
- **Bundled Local Brand Icons:** Includes local `brand/` assets (`icon.png`, `icon@2x.png`, `logo.png`, `logo@2x.png`) for Home Assistant 2026.3+.

---

## Entities Provided

For each paired igloohome Lockbox (or smart lock), the integration creates a Home Assistant device with the following entities:

| Platform | Entity | Device Class | Description |
| :--- | :--- | :--- | :--- |
| `sensor` | **Battery** | `battery` (`%`) | Last synced battery percentage (`0–100%`) plus `battery_mode` (`full`, `medium`, `low`, `replace`). |
| `binary_sensor` | **Low battery** | `battery` | Turns `on` when battery drops below igloohome's model-specific low threshold (`< 20%` for Lockbox/Keybox). |
| `update` | **Firmware** | `firmware` | Native Home Assistant Firmware Update entity showing `installed_version`, `latest_version`, and update availability. |
| `binary_sensor` | **Firmware update available** | `update` | Diagnostic binary sensor indicating whether a newer firmware update is flagged in the cloud. |
| `sensor` | **Firmware version** | — | Diagnostic text sensor exposing the installed firmware version string and DFU metadata attributes. |
| `sensor` | **Last cloud sync** | `timestamp` | Timestamp when the Lockbox last reported telemetry to the igloohome cloud. |
| `sensor` | **Last Bluetooth sync** | `timestamp` | Timestamp of the last Bluetooth sync from the mobile app (created when reported by the device). |
| `binary_sensor` | **Cloud connectivity** | `connectivity` | Created when the Lockbox is linked to an igloohome Wi-Fi Bridge (`EB1` / `EB2`) or reports online status. |
| `button` | **Refresh cloud data** | — | Immediately polls the igloohome cloud (useful right after syncing your Lockbox over Bluetooth in the mobile app). |

---

## How Lockbox Telemetry Syncing Works

igloohome Lockboxes operate primarily over **Bluetooth Low Energy (BLE)** to maximize battery life:

1. **Without a Wi-Fi Bridge:** Whenever you unlock or sync your Lockbox near it using the official **igloohome mobile app**, the app uploads the latest **battery percentage** and **firmware version** to your igloohome cloud account. Home Assistant polls this cloud data automatically (every 15 minutes by default), or you can press the **Refresh cloud data** button on the device page in Home Assistant for an immediate update.
2. **With an igloohome Wi-Fi Bridge (`EB1` / `EB2`):** Linked Lockboxes sync status updates to the cloud automatically via the Bridge, and Home Assistant picks them up on each polling cycle.
3. **Installing Firmware Updates:** When Home Assistant alerts you that a firmware update is available (`update.<lockbox>_firmware`), open the igloohome mobile app near your Lockbox over Bluetooth to install the update, then press **Refresh cloud data** in Home Assistant.

---

## Installation

### Option 1: Install via HACS (Recommended)

1. Push this repository to a GitHub repository (see Git commands below).
2. In Home Assistant, open **HACS**.
3. Click the three-dots menu (**⋮**) in the top-right corner and select **Custom repositories**.
4. Paste your GitHub repository URL, choose **Integration** as the type, and click **Add**.
5. Find **igloohome (Mobile App)** in HACS and click **Download**.
6. **Restart Home Assistant**.

### Option 2: Manual Installation

1. Copy the `custom_components/igloohome_app` folder into your Home Assistant `<config>/custom_components/` directory so that `<config>/custom_components/igloohome_app/manifest.json` exists.
2. **Restart Home Assistant**.

---

## Configuration in Home Assistant

1. Go to **Settings → Devices & Services**.
2. Click **+ Add Integration** and search for **igloohome (Mobile App)**.
3. Enter your **igloohome mobile app Email (or Username)** and **Password**.
4. *(Optional)* Enable **Only import Lockbox / Keybox devices** if you have other accessories on your account and only want Lockboxes imported.
5. Click **Submit** (and enter your verification code if 2FA/OTP is enabled on your account).

To adjust the **Cloud polling interval** (5–1440 minutes, default `15 min`) later, click the gear icon (**Configure**) on the integration entry.

---

## Development & Running Tests

Run the full HACS/Hassfest static checks and unit test suite locally:

```bash
PYTHONPATH=. python3 -B -m unittest discover -s tests -p "test_*.py" -v
```

---

## Publishing to GitHub for HACS

Run the following Git commands in `/Users/patrick/tools/igloohome-ha` (replace `<YOUR_GITHUB_USERNAME>` with your GitHub handle; also update `codeowners`, `documentation`, and `issue_tracker` in `custom_components/igloohome_app/manifest.json` if desired):

```bash
cd /Users/patrick/tools/igloohome-ha
git init -b main
git add .
git commit -m "Initial release of igloohome (Mobile App) HACS integration"
git remote add origin https://github.com/<YOUR_GITHUB_USERNAME>/igloohome-ha.git
git push -u origin main
git tag v1.0.0
git push origin v1.0.0
```

## License

MIT — see [LICENSE](./LICENSE).
