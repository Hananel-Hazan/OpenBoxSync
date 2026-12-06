# Box Authentication Setup

[← Back to README](../README.md) · [Installation](INSTALLATION.md) · [Online-Only & Badges](ONLINE-ONLY-AND-BADGES.md) · [CLI & Config](CLI-AND-CONFIG.md)

> **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Provided "AS IS" without warranty** under `AGPL-3.0-or-later` (see [`../LICENSE`](../LICENSE)).

OpenBoxSync runs **zero maintainer-operated auth servers** and ships **zero shared OAuth secrets**. Your credentials and single-use rotating Box tokens stay strictly on your own machine inside `<state_root>/auth/` (`0600`) or `<state_root>/.box/`.

The Setup Wizard (`./OpenBoxSync-x86_64.AppImage --ui --setup`) guides you through either method below, with 1-click redirect URI copy, port checks, and `@box/cli` version verification built in.

---

## Option A: Native OAuth 2.0 Browser Login (Recommended)

Zero external dependencies (no Node.js or `@box/cli` required). Works with **Personal**, **Business / Enterprise**, **University SSO** (Shibboleth / Okta / Azure AD), and **Box GovCloud** (`*.box-gov.com`) accounts that allow user OAuth 2.0 apps.

1. Open the [Box Developer Console](https://app.box.com/developers/console) (or the [GovCloud Developer Console](https://app.box-gov.com/developers/console)) and sign in.
   - **Personal Box account note:** Box requires **2-Factor Authentication (2FA)** to be enabled in your Box Account Settings before it lets you open the Developer Console.
2. Click **Create Platform App** → **Custom App**, select **User Authentication (OAuth 2.0)**, give it a name (e.g., `My Linux Box Sync`), and create it.
3. Open the app's **Configuration** tab:
   - **OAuth 2.0 Redirect URI:**
     ```text
     http://127.0.0.1:53682/callback
     ```
     *(Tip: Step 2 of the Setup Wizard has **Copy Redirect URI** and **Check Port** buttons.)*
   - **Application Scopes:** check both:
     - **Read all files and folders stored in Box**
     - **Write all files and folders stored in Box**
   - Leave *Make API calls using the as-user header* **unchecked** (that option triggers an enterprise admin approval requirement you don't need).
   - Click **Save Changes**.
4. Copy the **Client ID** and **Client Secret** from the Configuration tab, paste them into Step 2 of the OpenBoxSync Setup Wizard, and click **Sign In with Box**.

### CLI & Headless SSH Login Equivalents

```bash
# Desktop terminal (opens local browser):
./OpenBoxSync-x86_64.AppImage auth-test \
  --login \
  --client-id "<YOUR_CLIENT_ID>" \
  --client-secret "<YOUR_CLIENT_SECRET>"

# Headless / SSH copy-paste flow (prints authorize URL; paste back redirected URL or code):
openboxsync auth-test \
  --login \
  --manual-code \
  --client-id "<YOUR_CLIENT_ID>" \
  --client-secret "<YOUR_CLIENT_SECRET>"
```

For **Box GovCloud**, add `--cloud-preset govcloud` (or choose the GovCloud preset in the Setup Wizard).

---

## Option B: Native Unattended Box Server Auth (CCG & JWT — Servers / Automation)

For headless servers, HPC transfer nodes, and multi-user `--system` backup services, OpenBoxSync natively supports Box's two unattended Server Authentication flows in pure Rust (zero Node.js or `@box/cli` required):

1. **Client Credentials Grant (`--provider ccg`):**
   ```bash
   openboxsync auth-test \
     --provider ccg \
     --client-id "<CLIENT_ID>" \
     --client-secret "<CLIENT_SECRET>" \
     --subject-type enterprise \
     --subject-id "<BOX_ENTERPRISE_ID>"
   ```
   *(Supports `--subject-type user --subject-id <USER_ID>` and optional `--as-user <USER_ID>` impersonation.)*
2. **JWT Server Auth (`--provider jwt`):**
   Import a Box Developer Console JSON configuration export (`*_config.json` with PBES2-encrypted PKCS#8 RSA `RS256`/`RS384`/`RS512` or ECDSA `ES256` private key) directly into `<state_root>/auth/jwt_config.json` (`0600`):
   ```bash
   openboxsync auth-test \
     --provider jwt \
     --jwt-config /secure/path/to/123456_abcdef_config.json
   ```

See [Headless Linux, SSH, HPC & Multi-User Backup](HEADLESS-LINUX.md) for full server setup examples.

---

## Option C: Official `@box/cli` Bridge Fallback

If your organization's Box administrator blocks unpublished custom OAuth 2.0 apps, install Box's official first-party CLI (`@box/cli`) on your system and select **Box CLI Bridge (Enterprise)**.

### Supported `@box/cli` Versions & Why It Stays External

- **Supported versions:** `@box/cli >= 4.6.0` (tested through `v4.10.1`, tracked weekly against `@box/cli@latest` in CI). Versions older than `4.6.0` do not include `box login -d` (`--default-box-app`).
- **Installing or upgrading `@box/cli`:**
  ```bash
  # Via npm (Node.js 18+ / 20 LTS):
  npm install --global @box/cli@latest

  # Or if using Box's standalone installer:
  box update
  ```
- **Why `@box/cli` is not bundled inside the AppImage:** Keeping Node.js and `@box/cli` external preserves OpenBoxSync's lightweight binary footprint and strict minimal `glibc`-only daemon link gate for the majority of users who sign in directly via Native OAuth 2.0.

### How OpenBoxSync Isolates & Hardens `@box/cli`

- **Strict `.AppImage.home` & Keyring Isolation (`v4.9.0+` safe):** Starting in `@box/cli v4.9.0`, upstream `@github/keytar` attempts to store OAuth tokens inside your desktop's OS keyring (`libsecret` / KDE KWallet / GNOME Keyring) over D-Bus (including `GDBus`'s automatic `$XDG_RUNTIME_DIR/bus` fallback). OpenBoxSync pins `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, and `XDG_STATE_HOME` inside `<state_root>`, sets `DBUS_SESSION_BUS_ADDRESS` to an explicit disabled path (`unix:path=/dev/null/openboxsync-no-dbus`), and strips `XDG_RUNTIME_DIR` and `GNOME_KEYRING_CONTROL` on `@box/cli` subprocesses, keeping 100% of environments (`--name openboxsync`) and `<state_root>/.box/openboxsync_token_cache.json` self-contained and portable.
- **Browser Isolation:** Browser opens triggered by `box login -d` are intercepted via a `0700` local shim and launched through your real OS `$HOME`, so Firefox/Chrome never create empty profiles inside `.AppImage.home`.
- **Automatic Free Callback Port Selection & Post-Login Verification:** OpenBoxSync automatically probes `@box/cli`'s five supported callback ports (`3000, 3001, 4000, 5000, 8080`) so a local dev server on port `3000` never blocks sign-in, serializes concurrent CLI calls via `<state_root>/tmp/box-cli.lock`, and verifies `box users:get me --json --fields id,name,login` after `box login -d` exits so silent callback timeouts are caught immediately.

### Using `@box/cli` in the GUI, Terminal, or Headless Sessions

- **In the GUI:** Open Step 2 of the Setup Wizard -> **Box CLI Bridge (Enterprise)** -> click **Check CLI** (optional) -> **Sign In with Box CLI**.
- **In a Desktop Terminal:**
  ```bash
  ./OpenBoxSync-x86_64.AppImage auth-test --provider cli --login
  ```
- **Headless / SSH Copy-Paste Code Flow (`--code`):**
  ```bash
  ./OpenBoxSync-x86_64.AppImage auth-test --provider cli --login --code
  ```
- **Enterprise Server Auth (JWT or Client Credentials Grant via `@box/cli`):**
  Configure an environment inside OpenBoxSync's isolated `<state_root>` (blocking D-Bus keyring fallback so credentials stay on disk inside `<state_root>/.box/`), then verify with `auth-test --provider cli`:
  ```bash
  env -u XDG_RUNTIME_DIR -u GNOME_KEYRING_CONTROL \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/dev/null/openboxsync-no-dbus" \
    HOME="<state_root>" XDG_CONFIG_HOME="<state_root>/.config" \
    box configure:environments:add /path/to/box_jwt_config.json --name openboxsync
  ./OpenBoxSync-x86_64.AppImage --home "<state_root>" auth-test --provider cli
  ```

Even when authenticating via `@box/cli`, all Box REST v2.0 calls, `/2.0/events` long-polling, `/dev/fuse` streaming, and 8 GB chunked delta transfers run 100% natively in Rust.

---

## Testing & Troubleshooting Auth

Run a quick non-destructive verification at any time (works even if the daemon is stopped):

```bash
# Probe saved Native OAuth2 credentials and API reachability
./OpenBoxSync-x86_64.AppImage auth-test

# Force an immediate rotating token refresh test
./OpenBoxSync-x86_64.AppImage auth-test --refresh

# Probe @box/cli version compatibility and saved CLI session
./OpenBoxSync-x86_64.AppImage auth-test --provider cli
```

Common hiccups:

- **`redirect_uri_mismatch`:** Make sure the Redirect URI in the Box Developer Console matches `http://127.0.0.1:53682/callback` character for character, and that you clicked **Save Changes** in the Console.
- **Port `53682` busy (Native OAuth) or ports `3000/3001/4000/5000/8080` busy (`@box/cli`):** Close any stale login attempt or free one of the local ports (`Check Port` in Setup Step 2 tests Native OAuth availability immediately).
- **Secrets safety:** Never paste `oauth_client.json`, `oauth2_tokens.json`, `*_token_cache.json`, or raw `Bearer` tokens into GitHub issues. Error logs include Box `request_id` values (`[request_id=...]`) while automatically redacting tokens.
