# Headless Linux, SSH, HPC & Multi-User Backup Guide

[← Back to README](../README.md) · [Installation](INSTALLATION.md) · [Box Auth Setup](BOX-AUTH.md) · [CLI & Config](CLI-AND-CONFIG.md) · [Architecture](../ARCHITECTURE.md)

> **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Provided "AS IS" without warranty** under `AGPL-3.0-or-later` (see [`../LICENSE`](../LICENSE)).

The `openboxsync` daemon and CLI links **only minimal `glibc` runtime libraries** (`libc`, `libm`, `libgcc_s`, `ld-linux`) — zero Wayland, X11, OpenGL, Qt, GTK, `libdbus`, OpenSSL, or `libfuse`. You can run full Box synchronization, selective sync, conflict resolution, bandwidth rate limiting, `systemd` services, and read-only multi-user server backups over SSH, inside Docker/Apptainer containers, or on HPC data-transfer nodes without installing any desktop packages or `libfuse2`.

---

## 1. Standalone Headless Installation (`openboxsync-headless-<arch>.tar.gz`)

Every release publishes standalone single-binary server archives alongside the desktop AppImages:

- `openboxsync-headless-x86_64.tar.gz` (`x86_64` / `amd64`, `glibc >= 2.35`)
- `openboxsync-headless-aarch64.tar.gz` (`aarch64` / `arm64`, `glibc >= 2.35`)

```bash
# Verify SHA-256 checksum before extracting
sha256sum -c SHA256SUMS.txt --ignore-missing

# Extract and install into ~/.local/bin (or /usr/local/bin for system-wide use)
tar -xzf openboxsync-headless-x86_64.tar.gz
mkdir -p ~/.local/bin
install -m 0755 openboxsync-headless-x86_64/openboxsync ~/.local/bin/openboxsync

openboxsync --version
```

### State Directory Modes on Servers & Shared Clusters

- **Standard user mode (default):** Stores `auth/`, `state.sqlite`, `run.sock`, and `logs/` inside `~/.local/share/openboxsync` (`0700`).
- **Custom / HPC scratch or home-quota-safe mode (`--home` / `OPENBOXSYNC_HOME`):** Point state to any private directory (note: SQLite `WAL` mode requires a local or POSIX-locking filesystem, so keep `--home` on a node-local or POSIX home path even when syncing folders on `/scratch` or GPFS/Lustre):
  ```bash
  export OPENBOXSYNC_HOME="/srv/box-state/alice"
  openboxsync health-check
  ```
- **Dedicated multi-user system backup mode (`--system` / `OPENBOXSYNC_SYSTEM=1`):** Uses `/var/lib/openboxsync` (`0755` root directory with `0700` `auth/`/`logs/`/`tmp/`/`backup-markers/` and `0600` `state.sqlite` & `run.sock`; see [Section 8](#8-multi-user-read-only-system-backup-service---system--backupuploadonly)).

### Automatic `--headless` & Non-FUSE Operation

- Passing `--headless` (or setting `OPENBOXSYNC_HEADLESS=1`) disables `StatusNotifierItem` D-Bus tray registration, FreeDesktop desktop notifications, and automatic `--ui` helper spawns with zero D-Bus connection attempts.
- **Auto-detection:** When both `DISPLAY` and `WAYLAND_DISPLAY` are unset (standard SSH sessions, `systemd` services, cron jobs, SLURM/PBS batch & transfer nodes, containers), OpenBoxSync enables headless mode automatically.
- **No `/dev/fuse` required:** `ActiveTwoWay`, `LowFreqClone`, and `BackupUploadOnly` sync roots operate strictly on plain directories and never require `/dev/fuse` or `fusermount3`. If an `OnlineOnly` root is present on a host without `/dev/fuse`, the daemon logs a clear warning, skips mounting that virtual root, and keeps syncing all disk-backed roots normally.

---

## 2. Headless & Unattended Box Authentication

All credentials and rotating tokens are stored `0600` inside `<state_root>/auth/` with zero maintainer-operated auth relays.

### Option A: Headless OAuth 2.0 Copy-Paste Flow (Personal, University SSO, Enterprise)

Use your Box Custom App (**User Authentication — OAuth 2.0**, Redirect URI `http://127.0.0.1:53682/callback`; see [Box Auth Setup](BOX-AUTH.md)):

1. **Interactive copy-paste over SSH (`--manual-code`):**
   ```bash
   openboxsync auth-test \
     --login \
     --manual-code \
     --client-id "<YOUR_CLIENT_ID>" \
     --client-secret "<YOUR_CLIENT_SECRET>"
   ```
   OpenBoxSync prints the Box authorization URL. Open it in a browser on your laptop, sign in (including 2FA / University SSO), and when the browser redirects to `http://127.0.0.1:53682/callback?code=...&state=...` (which may show *"Unable to connect"* on your laptop because nothing is listening locally there), copy the **entire URL** from your laptop browser's address bar and paste it into the SSH prompt. OpenBoxSync verifies the cryptographic CSRF `state` token and exchanges the code directly with Box.
   - **Non-interactive scripting (`--auth-code`):** You can also pass `--auth-code "<FULL_REDIRECT_URL_OR_CODE>"` directly on the command line.
2. **Alternative — SSH Local Port Forwarding:**
   ```bash
   # From your laptop:
   ssh -L 53682:127.0.0.1:53682 user@remote-server
   # Inside the SSH session:
   openboxsync auth-test --login --client-id "<ID>" --client-secret "<SECRET>"
   ```

### Option B: Unattended Client Credentials Grant (`--provider ccg`)

Ideal for automated servers, lab instruments, and enterprise service accounts (**Server Authentication — Client Credentials Grant** in the Box Developer Console, authorized by your Box Admin):

```bash
openboxsync auth-test \
  --provider ccg \
  --client-id "<YOUR_CLIENT_ID>" \
  --client-secret "<YOUR_CLIENT_SECRET>" \
  --subject-type enterprise \
  --subject-id "<BOX_ENTERPRISE_ID>"
```

- For user-scoped CCG tokens, pass `--subject-type user --subject-id "<BOX_USER_ID>"`.
- To act on behalf of a specific managed Box user (when *Make API calls using the as-user header* is enabled on the Box app), add `--as-user "<BOX_USER_ID>"`.

### Option C: Unattended JWT Server Auth (`--provider jwt`)

Supports Box Developer Console JSON exports (`*_config.json` containing `boxAppSettings.appAuth` with PBES2-encrypted PKCS#8 RSA or ECDSA keys; `RS256`, `RS384`, `RS512`, and `ES256` supported natively in pure Rust):

```bash
openboxsync auth-test \
  --provider jwt \
  --jwt-config /secure/path/to/123456_abcdef_config.json \
  --subject-type enterprise
```

OpenBoxSync decrypts the private key in memory, saves the normalized server-auth config to `<state_root>/auth/jwt_config.json` (`0600`), verifies a live JWT assertion exchange against Box, and allows you to shred/delete the downloaded Developer Console JSON file afterward. Optional `--as-user "<BOX_USER_ID>"` is also supported.

---

## 3. Complete Headless CLI Lifecycle (`--json` Ready)

Every setup, folder management, conflict, and recovery workflow available in the desktop GUI has a 1-to-1 CLI command (append `--json` to any command for scripting):

```bash
# 0. Configure and verify a Box-independent error alert email (mandatory before first-run headless setup)
#    Recommended on servers & university networks: HTTPS Email API over port 443 (Resend / Brevo)
openboxsync --headless alerts setup \
  --to ops@example.com \
  --from onboarding@resend.dev \
  --transport http --http-provider resend \
  --send-code
openboxsync --headless alerts verify <6-DIGIT-CODE>
openboxsync --headless alerts test

# 1. One-shot headless first-run setup (saves auth + initializes sync root)
openboxsync --headless setup \
  --default-root /data/box \
  --sync-box-folder-id 0 \
  --mode active-two-way

# 2. Browse remote Box folders without mounting or syncing ("0" = All Files)
openboxsync ls 0
openboxsync ls <BOX_FOLDER_ID> --all --json

# 3. Manage synced folders (`active-two-way`, `low-freq-clone`, `online-only`, `backup-upload-only`)
openboxsync roots list
openboxsync roots add --box-folder-id <BOX_FOLDER_ID> --path /data/project-a --mode low-freq-clone
openboxsync roots set-mode 1 active-two-way
openboxsync roots move 1 /mnt/nvme/project-a
openboxsync roots remove 1 --dirty-policy abort

# 4. Selectively skip a heavy cloud subfolder locally while keeping it safe on Box
openboxsync deselect-subtree /data/box/RawArchives --dirty-policy abort
openboxsync include-subtree --root-id 1 RawArchives

# 5. Trigger on-demand sync or low-frequency local disk scan
openboxsync sync
openboxsync scan

# 6. Inspect and resolve >= 500 MB large file conflicts
openboxsync conflicts list
openboxsync conflicts resolve <BOX_FILE_ID_OR_PATH> --choice keep-both

# 7. Inspect and apply safety / mount / machine-ID / circuit-breaker recovery actions
openboxsync recovery status
openboxsync recovery apply accept-new-machine-id
openboxsync recovery apply relink-root --root-id 1 --new-path /mnt/storage/Box
openboxsync circuit-breaker restore --root-id 1
```

### Choosing an Alert Email Transport (`alerts setup`)

Unattended headless and `--system` installs require a **verified** Box-independent alert email (proven with a 6-digit inbox code) so expired credentials, missing drives, quota limits, or crashed daemons never go unnoticed. OpenBoxSync supports three built-in delivery transports — pick whichever fits your network:

| Transport | Best For | Ports & Setup Notes |
| :--- | :--- | :--- |
| **HTTPS Email API (`--transport http`)** *(Recommended)* | Lab servers, universities, cloud VMs, HPC clusters | Uses standard outbound **HTTPS (`443`)** — works even when outbound SMTP (`25`/`465`/`587`) is blocked or university mail filters drop local relays. Supports **Resend**, **Brevo**, **Mailgun**, **Postmark**, **SendGrid**, and custom JSON **webhooks**. |
| **SMTP with App Password (`--transport smtp`)** | Personal Gmail, iCloud, Fastmail, or authenticated campus SMTP | Uses pure-Rust TLS (`465` SMTPS / `587` STARTTLS). Requires a dedicated **App Password** on Gmail/iCloud/Fastmail (regular passwords fail with `535`). Most university Microsoft 365/Outlook tenants disable basic SMTP AUTH due to MFA/SSO. |
| **Local SMTP Relay (`--preset local-relay`)** | Servers with a working campus smarthost on `127.0.0.1:25` | Talks directly over TCP `127.0.0.1:25` (works inside `openboxsync-system.service`'s read-only sandbox). Plain unauthenticated workstation Postfix relays without SPF/DKIM are often silently dropped by Gmail/Microsoft 365. |
| **Local Mailer (`--transport sendmail`)** | Unsandboxed user-mode hosts with `msmtp` / `sendmail` | **Not recommended for `--system` mode:** `openboxsync-system.service` enforces `ProtectSystem=strict` and `NoNewPrivileges=yes`, which blocks Postfix's `postdrop` from writing to `/var/spool/postfix/maildrop`. |

#### Option 1 (Recommended): HTTPS Email API over Port 443 (Resend or Brevo)

- **Resend** (`https://resend.com` — free tier up to `3,000` emails/month): no custom domain or DNS setup is required when sending from `onboarding@resend.dev` to your own Resend signup email address (verify a domain later if you need to email multiple admin addresses):
  ```bash
  # Prompts securely for your Resend API key (or pipe via --http-api-key-stdin / --http-api-key-env)
  openboxsync alerts setup \
    --to you@example.com \
    --from onboarding@resend.dev \
    --transport http --http-provider resend \
    --send-code

  # Confirm delivery with the 6-digit code from your inbox, then send a test email
  openboxsync alerts verify <6-DIGIT-CODE>
  openboxsync alerts test
  ```
- **Brevo** (`https://www.brevo.com` — free tier up to `300` emails/day): verify any single sender address in Brevo without owning a custom domain, then pass `--transport http --http-provider brevo --from you@example.com --send-code`.
- **Mailgun / Postmark / SendGrid / Webhook:** Pass `--http-provider mailgun --http-url https://api.mailgun.net/v3/<domain>/messages`, `--http-provider postmark`, `--http-provider sendgrid`, or `--http-provider webhook --http-url <URL>`.

#### Option 2: Gmail with a 16-Character Google App Password (SMTP `465`)

Google retired *regular account passwords* for SMTP, **not** App Passwords. If you use a personal Gmail account:

1. Turn on **2-Step Verification** in your Google Account.
2. Create a 16-character App Password at `https://myaccount.google.com/apppasswords` (e.g. labeled `OpenBoxSync`).
3. Configure OpenBoxSync (you can send alerts *from* your Gmail address *to* any work or university inbox):
   ```bash
   openboxsync alerts setup \
     --to admin@university.edu \
     --from you@gmail.com \
     --transport smtp --preset gmail \
     --smtp-user you@gmail.com \
     --send-code
   openboxsync alerts verify <6-DIGIT-CODE>
   ```

> **Microsoft 365 / University Outlook note:** Most university and corporate Microsoft 365 accounts block legacy SMTP AUTH because of MFA/SSO (Duo/Okta/Entra). If `--preset microsoft365` fails to authenticate, use **Option 1 (Resend/Brevo over HTTPS `443`)** or **Option 2 (Gmail App Password)** to deliver alerts into your university inbox.

#### Option 3: Local / Campus SMTP Relay (`127.0.0.1:25`)

If your server already relays outbound mail through an IT-approved campus smarthost listening on loopback port `25`, use `--transport smtp --preset local-relay` instead of `--transport sendmail`:

```bash
openboxsync alerts setup \
  --to ops@university.edu \
  --from openboxsync@server.university.edu \
  --transport smtp --preset local-relay \
  --send-code
```

If the 6-digit verification code never arrives in your inbox (or lands in spam), your campus mail receiver is likely filtering unauthenticated mail from the server's IP — switch to **Option 1 (HTTPS Email API)** or **Option 2 (Gmail App Password)**.

> **Silencing accepted static skips:** If a root has known permanent skips (such as a Linux case-only filename collision you intentionally leave alone), silence daily repeat reminders until the affected set changes with `openboxsync alerts ack <INCIDENT_KEY> --until-changed`.

### Weekly & On-Demand Backup Status Reports

Once alert email is verified, OpenBoxSync automatically emails a **Backup Status Report** table for that machine every **Monday at 07:00 local machine time** (showing backed-up size + weekly growth, file counts + weekly growth, completion progress, last completed scan, last activity, and any open sync issues).

```bash
# Preview the current backup status report table in the terminal (or --system on multi-user servers)
openboxsync report show

# Email an on-demand backup status report right now (does not reset the weekly Monday baseline)
openboxsync report send

# View or customize the weekly schedule (defaults to Monday 07:00 local time)
openboxsync report schedule
openboxsync report schedule --day sun --time 08:30
openboxsync report schedule --disable
```

---

## 4. Running as a Persistent `systemd --user` Service

Install, inspect, or cleanly remove a hardened user service (`~/.config/systemd/user/openboxsync.service`) with a single command:

```bash
# Generate, enable, and start ~/.config/systemd/user/openboxsync.service
# Pass --with-watchdog to also install companion crash/health email watchdog units (`OnFailure=` + timer)
openboxsync service install --start --with-watchdog

# Keep user services running after SSH logout (run once on headless servers)
loginctl enable-linger "$USER"

# Inspect service & linger status
openboxsync service status

# Preview unit file without writing to disk
openboxsync service install --print-only

# Stop, disable, and remove the unit file with zero leftovers
openboxsync service uninstall
```

The generated unit runs `ExecStart=... --headless`, sets `Restart=on-failure` and `LimitNOFILE=65536`, preserves your configured `--home` and `--log-format`, and automatically heals `ExecStart=` on daemon startup if you relocate the `openboxsync` binary.

---

## 5. Health Monitoring Exit Codes, Alert Hooks & JSON Logs

### Deterministic Health Probe (`status --check`)

For `cron`, `systemd` health timers, Prometheus blackbox scripts, Nagios/Zabbix, or Uptime Kuma:

```bash
openboxsync status --check [--email-on-failure] [--json] [--alert-cmd "/usr/local/bin/notify-ops.sh"]
```

| Exit Code | Code String | Meaning |
| :---: | :--- | :--- |
| `0` | `healthy` | Daemon is reachable and healthy (`Idle`, `Syncing`, or `Paused`) |
| `2` | `daemon_unreachable` | Daemon is not running or `<state_root>/run.sock` is unreachable |
| `3` | `setup_or_auth_required` | First-run setup incomplete or Box authentication needs attention |
| `4` | `recovery_required` | Safety lock active (`PausedNeedsRecovery` or mass-delete circuit breaker tripped) |
| `5` | `conflicts_pending` | One or more `>= 500 MB` file conflicts are waiting for resolution |

When `--alert-cmd <CMD>` is supplied and the exit code is non-zero, OpenBoxSync runs `<CMD>` (with sanitized host `$HOME`) passing `OPENBOXSYNC_ALERT_EXIT`, `OPENBOXSYNC_ALERT_CODE`, and `OPENBOXSYNC_ALERT_REASON` in the environment.

### Structured JSON Logging (`--log-format json`)

Emit single-line structured JSON events (`ts`, `level`, `target`, `message`, plus structured fields) to `<state_root>/logs/openboxsync.log` (capped at `2 × 5 MB`) and `stderr`/`journald`:

```bash
openboxsync --headless --log-format json
# Or via environment variable:
OPENBOXSYNC_LOG_FORMAT=json openboxsync --headless
```

---

## 6. Bandwidth Rate Limiting & Low-Impact HPC Tuning

Prevent large transfers or periodic scans from saturating shared lab uplinks or parallel cluster filesystems:

```bash
# View current upload/download limits and LowFreqClone/BackupUploadOnly scan interval
openboxsync bandwidth status

# Cap uploads to 5 MiB/s (5120 KiB/s), downloads to 10 MiB/s (10240 KiB/s), and scan every 6 hours
openboxsync bandwidth set \
  --max-upload-kbps 5120 \
  --max-download-kbps 10240 \
  --low-freq-interval-secs 21600

# Remove bandwidth caps (0 = unlimited)
openboxsync bandwidth set --unlimited

# Throttle during weekday business hours (08:00-18:00 local) and run full speed overnight (22:00-06:00)
openboxsync bandwidth schedule add --preset work-hours
openboxsync bandwidth schedule add --preset overnight-unlimited
openboxsync bandwidth schedule list

# Or add a custom schedule window (supports overnight wrap-around and --pause)
openboxsync bandwidth schedule add --days weekdays --start 09:00 --end 17:00 --upload-kbps 1024 --download-kbps 2048 --label "Lab daytime"

# Automatically throttle on battery, pause at <= 25% low battery, and pause on metered networks
openboxsync bandwidth set --metered pause \
  --on-battery throttle --on-battery-upload-kbps 1024 --on-battery-download-kbps 2048 \
  --low-battery pause --low-battery-pct 25
```

Settings persist in SQLite `meta` across restarts (and export/import cleanly via `openboxsync config export|import`) and take effect immediately on a running daemon without dropping in-flight transfers. When no schedules, metered rules, or battery rules are enabled, the pacing monitor parks with zero background timer wakeups. You can also pass `--max-upload-kbps`, `--max-download-kbps`, and `--low-freq-interval-secs` directly on the daemon command line.

---

## 7. HPC & Shared Filesystem Best Practices

- **Prefer `low-freq-clone` or `backup-upload-only` on parallel filesystems (`Lustre`, `GPFS`/`Spectrum Scale`, `BeeGFS`, `NFS`):** Networked cluster filesystems generally do not propagate kernel `inotify` events across nodes and dislike thousands of directory watches. `low-freq-clone` and `backup-upload-only` use **zero `inotify` watches** and reconcile on your chosen `--low-freq-interval-secs` schedule or whenever a job finishes (`openboxsync scan`).
- **Keep `--home` (`state.sqlite`) on POSIX local/home storage:** Place `--home` on a filesystem that supports standard POSIX file locking rather than lockless scratch mounts.
- **Run transfers on dedicated Data Transfer Nodes (DTNs):** Avoid running long-lived daemons on shared login nodes if cluster policy forbids background daemons; run one-shot `openboxsync scan` inside a SLURM/PBS transfer job or run the user service on an approved DTN with `--max-upload-kbps`.

---

## 8. Multi-User Read-Only System Backup Service (`--system` + `BackupUploadOnly`)

Need to back up `/home/*` or `/srv/lab-instruments/*` across multiple Linux users on a shared workstation or lab server into a central Box archive **without** running the sync engine as full `root` and **without ever modifying local files**?

### Strict Read-Only Guarantees of `BackupUploadOnly` (`backup-upload-only`)

1. **100% Zero Writes to Backed-Up Directories:** OpenBoxSync **never** downloads, overwrites, renames, `chmod`s, `chown`s, truncates, or unlinks any file or directory inside a `BackupUploadOnly` source root, and **never** writes `.openboxsync-root` or `.boxpart` files inside backed-up folders (even on `0555` read-only mounts).
2. **Detached Root Markers:** Mount/directory safety markers are stored strictly inside `<state_root>/backup-markers/<uuid>.json` (`0600`).
3. **One-Way Upload Archive:** New and modified local files upload to Box (`< 20 MB` single-shot or `>= 20 MB` chunked delta). Remote Box deletions or edits never propagate back to local disk, and local file deletions leave already-archived Box copies intact unless manually removed in Box.

### Step-by-Step `--system` Setup (`CAP_DAC_READ_SEARCH`, Non-Root)

```bash
# 1. Install the standalone headless binary system-wide
sudo install -m 0755 openboxsync /usr/local/bin/openboxsync

# 2. Create a dedicated unprivileged system user and /var/lib/openboxsync state root
sudo useradd --system --home-dir /var/lib/openboxsync --create-home --shell /usr/sbin/nologin openboxsync
sudo chmod 0755 /var/lib/openboxsync

# 3. Configure unattended Box Server Auth (CCG or JWT) inside /var/lib/openboxsync
sudo -u openboxsync /usr/local/bin/openboxsync --system auth-test \
  --provider ccg \
  --client-id "<CLIENT_ID>" \
  --client-secret "<CLIENT_SECRET>" \
  --subject-type enterprise \
  --subject-id "<ENTERPRISE_ID>"

# 4. Configure and verify a Box-independent alert email (use --transport http or --transport smtp;
#    avoid --transport sendmail because openboxsync-system.service runs with ProtectSystem=strict)
sudo /usr/local/bin/openboxsync --system alerts setup \
  --to you@example.com \
  --from onboarding@resend.dev \
  --transport http --http-provider resend \
  --send-code
sudo /usr/local/bin/openboxsync --system alerts verify <6-DIGIT-CODE>

# 5. Complete system setup and register one or more read-only backup roots
sudo -u openboxsync /usr/local/bin/openboxsync --system setup \
  --default-root /home \
  --sync-box-folder-id "<BOX_BACKUP_FOLDER_ID>" \
  --sync-local-path /home \
  --sync-name "Workstation Homes" \
  --mode backup-upload-only

# 6. Install and start /etc/systemd/system/openboxsync-system.service (+ crash/health watchdog timer)
sudo /usr/local/bin/openboxsync --system service install --with-watchdog
sudo chown -R openboxsync:openboxsync /var/lib/openboxsync
sudo systemctl daemon-reload
sudo systemctl enable --now openboxsync-system.service openboxsync-system-watchdog.timer
```

### Security Isolation of `openboxsync-system.service`

- Runs as `User=openboxsync` (`Group=openboxsync`) with **`AmbientCapabilities=CAP_DAC_READ_SEARCH`**, **`CapabilityBoundingSet=CAP_DAC_READ_SEARCH`**, **`NoNewPrivileges=yes`**, **`ProtectSystem=strict`**, **`ProtectHome=read-only`**, and `ReadWritePaths=/var/lib/openboxsync`.
- Even if compromised, the kernel enforces read-only access to `/home` while `auth/` (`0700`), `state.sqlite` (`0600`), and `run.sock` (`0600`) remain unreadable to ordinary local users.
- Exports only sanitized health summary metrics (daemon state, last sync timestamp, active transfer count, active root/stage progress counts, Box API/rate-limit counters, and root names/modes — zero tokens, file paths, or account emails) to `/var/lib/openboxsync/public-status.json` (`0644`), which desktop users can view automatically in the read-only **System Backup Service** monitor card inside `openboxsync --ui` (**Settings**).

### Optional Prometheus / OpenMetrics Export (`openboxsync --system metrics`)

For Prometheus / Grafana / Alertmanager / `prometheus-node-exporter` monitoring on backup servers, OpenBoxSync provides a strictly **opt-in**, **zero-listening-port**, and **strictly privacy-safe** metrics exporter:

- **Zero private leaks by design:** Every metric label comes from a fixed closed-set enum (plus sanitized version on `openboxsync_info`). Exported output contains **zero** file paths, folder or backup root names, usernames, emails, or disk serials/models.
- **Zero idle overhead when off:** Disabled by default (writes no `.prom` file). When enabled, updates atomically (`0644`) immediately on status changes plus a slow 5-minute (`300s`) heartbeat refresh so freshness alerts distinguish a quiet idle daemon from a stalled process, and writes a final `openboxsync_up 0` snapshot on graceful shutdown.
- **Works with `prometheus-node-exporter` textfile collector or on-demand CLI stdout:**

```bash
# 1. Enable default textfile export to /var/lib/openboxsync/public-metrics.prom (0644)
sudo openboxsync --system metrics enable

# Or write directly to prometheus-node-exporter's textfile collector directory
sudo openboxsync --system metrics enable \
  --output /var/lib/node_exporter/textfile_collector/openboxsync.prom

# When using a custom directory outside /var/lib/openboxsync, regenerate the systemd unit
# so ReadWritePaths= allows the service user to write that collector directory:
sudo openboxsync --system service install \
  --prometheus-metrics \
  --metrics-output /var/lib/node_exporter/textfile_collector/openboxsync.prom \
  --with-watchdog
sudo systemctl daemon-reload && sudo systemctl restart openboxsync-system.service

# 2. Inspect settings or print metrics to stdout on demand (non-root read-only supported)
openboxsync --system metrics status
openboxsync --system metrics show
openboxsync --system status --metrics

# 3. Disable export and cleanly remove the `.prom` file
sudo openboxsync --system metrics disable
```

Exported metric families include `openboxsync_info`, `openboxsync_up`, `openboxsync_healthy`, `openboxsync_health_exit_code`, `openboxsync_paused`, `openboxsync_phase{phase=...}`, `openboxsync_start_time_seconds`, `openboxsync_last_sync_timestamp_seconds`, `openboxsync_metrics_updated_timestamp_seconds`, `openboxsync_roots{mode=...,enabled=...}`, `openboxsync_waiting_folders`, `openboxsync_circuit_breaker_tripped_roots`, `openboxsync_backed_up_items`, `openboxsync_backed_up_files`, `openboxsync_backed_up_bytes`, `openboxsync_uploaded_bytes_total`, `openboxsync_upload_rate_bytes_per_second`, `openboxsync_in_flight_transfers{lane=...}`, `openboxsync_queued_operations`, `openboxsync_pending_items{state=...}`, `openboxsync_pending_conflicts`, `openboxsync_skipped_uploads`, `openboxsync_skipped_uploads_by_reason{reason=...}`, `openboxsync_warnings`, `openboxsync_warnings_by_category{category=...}`, `openboxsync_alert_email_verified`, `openboxsync_open_alerts`, `openboxsync_open_alerts_unsnoozed`, `openboxsync_open_alerts_by_kind{kind=...}`, `openboxsync_disks_monitored`, `openboxsync_disks{state=...}`, `openboxsync_disks_unacknowledged_trouble`, `openboxsync_api_requests_total`, `openboxsync_api_rate_limited_total`, and `openboxsync_api_retries_total`.

### Fast-Root-First Scheduling, Rolling-Window Checkpointing, Scan Priority & Delete Policy

When multiple uncompleted `BackupUploadOnly` or `LowFreqClone` roots are due at once, OpenBoxSync automatically probes each root with a bounded millisecond-scale check (`<= 10,000` entries / `150 ms`) and runs small critical roots (such as `/etc`) first before multi-terabyte drives so system configuration is backed up within minutes. For large `BackupUploadOnly` volumes (on both initial and scheduled scans, including giant folders and flat directories), OpenBoxSync streams folders in rolling `4,096`-item windows with durable per-folder and mid-folder checkpoints in SQLite `meta` so server restarts skip already-completed folders immediately while keeping RAM flat. If one root trips its mass-deletion safety guard, OpenBoxSync pauses **only that root** so healthy sibling backup drives keep syncing normally. You can also set per-root scan priority and per-root (or `all`) local deletion handling (`mirror` default 50-file guard, `smart` size-aware guard up to 5% capped at 2,000 files or `smart:<MAX>:<PCT>%`, `keep-on-box` append-only archive, `limit:<N>` custom guard, or `unlimited` to mirror deletes to Box Trash without a file-count limit while keeping mount/root-marker safety checks strictly enforced):

```bash
sudo -u openboxsync /usr/local/bin/openboxsync --system roots set-priority 4 high
sudo -u openboxsync /usr/local/bin/openboxsync --system roots set-priority 3 low

# Recommended for multi-user /home & large drives: size-aware smart delete guard
# (mirrors up to 5% of tracked items, capped at 2,000 files per scan; moves deleted files to Box Trash)
sudo -u openboxsync /usr/local/bin/openboxsync --system roots set-delete-policy 1 smart
# Apply to every backup root at once (or switch all back later):
sudo -u openboxsync /usr/local/bin/openboxsync --system roots set-delete-policy all smart
# Or customize the cap & percentage (e.g. up to 5%, max 5,000 files):
sudo -u openboxsync /usr/local/bin/openboxsync --system roots set-delete-policy 1 smart:5000:5%

# Development/lab workstations: mirror all deletes to Box Trash without a file-count limit
# (drive-mount and detached root-marker safety checks still remain strictly enforced)
sudo -u openboxsync /usr/local/bin/openboxsync --system roots set-delete-policy all unlimited

# Append-only archival backup (never delete backed-up copies on Box when deleted locally)
sudo -u openboxsync /usr/local/bin/openboxsync --system roots set-delete-policy 1 keep-on-box

# Or mirror local deletions with a fixed custom safety threshold (e.g. 500 files per scan)
sudo -u openboxsync /usr/local/bin/openboxsync --system roots set-delete-policy 1 limit:500
```

### Disaster-Recovery Verified Restore (`openboxsync restore`)

Because `BackupUploadOnly` strictly never writes to local disk, use the dedicated one-way `restore` command to rebuild a server cleanly from Box after a crash (resumable, SHA-1-verified, timestamp-preserving, and strictly read-only against Box):

```bash
# 1. Preview folders, files, and total bytes without writing to disk
openboxsync restore --box-folder-id "<BOX_BACKUP_FOLDER_ID>" --to /mnt/recovery/etc --dry-run

# 2. Restore with SHA-1 verification and automatic resume if interrupted
openboxsync restore --box-folder-id "<BOX_BACKUP_FOLDER_ID>" --to /mnt/recovery/etc --concurrency 4

# 3. Restore ONLY one subfolder or single file without crawling unrelated siblings
openboxsync restore --root /home --prefix "student_a/results" --to /mnt/recovery/home

# 4. Read-only SHA-1 integrity audit comparing Box backup against local disk (0 writes, non-zero exit on drift)
openboxsync restore --root /home --prefix "student_a/results" --to /home --verify-only

# Optional: overwrite differing existing files (default safely preserves differing local files)
openboxsync restore --box-folder-id "<BOX_BACKUP_FOLDER_ID>" --to /mnt/recovery/etc --overwrite
```
