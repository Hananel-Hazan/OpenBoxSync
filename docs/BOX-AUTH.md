# Box Authentication Setup

[← Back to README](../README.md) · [Installation](INSTALLATION.md) · [Online-Only & Badges](ONLINE-ONLY-AND-BADGES.md) · [CLI & Config](CLI-AND-CONFIG.md)

OpenBoxSync runs **zero maintainer-operated auth servers** and ships **zero shared OAuth secrets**. Your credentials and single-use rotating Box tokens stay strictly on your own machine inside `<state_root>/auth/` (`0600`).

The Setup Wizard (`./OpenBoxSync-x86_64.AppImage --ui --setup`) guides you through either method below, with 1-click redirect URI copy and port checks built in.

---

## Option A: Native OAuth 2.0 Browser Login (Recommended)

Zero external dependencies. Works with **Personal**, **Business / Enterprise**, **University SSO** (Shibboleth / Okta / Azure AD), and **Box GovCloud** (`*.box-gov.com`) accounts that allow user OAuth 2.0 apps.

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
4. Copy the **Client ID** and **Client Secret** from the Configuration tab, paste them into Step 2 of the OpenBoxSync Setup Wizard, and click **Sign In with Box (Browser)**.

### Headless / CLI Login Equivalent

```bash
./OpenBoxSync-x86_64.AppImage auth-test \
  --login \
  --client-id "<YOUR_CLIENT_ID>" \
  --client-secret "<YOUR_CLIENT_SECRET>"
```

For **Box GovCloud**, add `--cloud-preset govcloud` (or choose the GovCloud preset in the Setup Wizard).

---

## Option B: Official `@box/cli` Bridge Fallback

If your organization's Box admin locks down custom OAuth 2.0 apps completely, install Box's official first-party CLI (`@box/cli`) and use it as the login bridge:

- **In the GUI:** Pick **Official `@box/cli` Bridge** in Step 2 of the Setup Wizard. OpenBoxSync streams live `@box/cli` output, routes the browser login cleanly through your real `$HOME`, and lets you cancel at any point.
- **In the CLI:**
  ```bash
  ./OpenBoxSync-x86_64.AppImage auth-test --provider cli --login
  ```

Even when authenticating via `@box/cli`, all Box REST v2.0 calls, `/2.0/events` long-polling, `/dev/fuse` streaming, and 8 GB chunked delta transfers still run natively in Rust.

---

## Testing & Troubleshooting Auth

Run a quick non-destructive verification at any time (works even if the daemon is stopped):

```bash
# Probe saved credentials and API reachability
./OpenBoxSync-x86_64.AppImage auth-test

# Force an immediate rotating token refresh test
./OpenBoxSync-x86_64.AppImage auth-test --refresh
```

Common hiccups:

- **`redirect_uri_mismatch`:** Make sure the Redirect URI in the Box Developer Console matches `http://127.0.0.1:53682/callback` character for character, and that you clicked **Save Changes** in the Console.
- **Port `53682` busy:** Close any stale browser login attempt or pass `--redirect-uri http://127.0.0.1:<free-port>/callback` (matching the Console).
- **Secrets safety:** Never paste `oauth_client.json`, `oauth2_tokens.json`, or raw `Bearer` tokens into GitHub issues.
