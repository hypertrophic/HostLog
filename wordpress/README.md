# HostLog 4.0.0-dev — WordPress development build

This is **development software**, not a production release. The existing 3.x logger, analyzer and dashboard remain in the repository and on `main`. This plugin does not import or disable them. Do not activate this build on a production site without staging tests and a backup.

## What works in this branch

- Native WordPress admin menu with overview, traffic samples, threat signals, settings and diagnostics. Only users with `manage_options` can view or administer it. WordPress handles authentication, and management actions require nonces.
- Logging and protection are **off by default**. In Settings & setup, an administrator explicitly enables sampled logging and selects retention, sampling, storage and optional protection settings.
- Sampled records are stored in a site-specific WordPress database table. Query strings are removed, but **IP addresses and paths are stored**; URL paths can contain personal or sensitive information. Authenticated users and WP-Cron are excluded. CSV export and manual deletion are provided.
- A configurable, random-slot row limit bounds the number of rows. Samples can be overwritten before the chosen retention period. A scheduled cleanup removes expired entries when WP-Cron runs; low-traffic sites may need a system cron. The row limit is **not a byte-level database size limit**.
- Sampling reduces writes but is probabilistic, not a hard write-rate limit. If a shared persistent object cache with atomic add/increment is configured, a fixed-minute global write quota limits logging writes. Without that cache, **there is no hard log-write rate cap**. Neither mechanism limits other WordPress or web-server logging.
- Optional **monitor** or **enforce** mode counts per-IP requests in fixed one-minute buckets using a shared external object cache. Enforce returns HTTP 429 with `Retry-After`. Logged-in users, WP-Cron, CLI and configured IPs are exempt. Enabling either mode requires an external cache drop-in; atomic operation and sharing across servers must be verified separately. If rate-counter operations return errors or throw, HostLog fails open; cache drop-in failures during WordPress bootstrap may still affect the site.
- The Threats page shows sampled failed logins, selected sensitive-path probes, and rate events. These are heuristics, not proof of an attack, and are **not complete event counts**.
- Forwarded IPs are ignored by default. To use `CF-Connecting-IP` or `X-Real-IP`, choose the header and specify the IP/CIDR ranges of the immediate proxies that **overwrite** that header. Keep provider ranges current; trusting the wrong proxy can let visitors spoof their IP.

## Important limits

This is **not network-level DDoS protection**. Rate limiting runs only after WordPress loads, and full-page caches may serve requests without executing the plugin. A CDN/WAF or host-level protection is needed to stop traffic before it reaches WordPress. Direct-origin bypass and shared-IP false positives must be considered. Start with monitor mode and test carefully before enforcement.

The plugin does not yet include automated CDN/WAF configuration, notifications, the 3.x import wizard, advanced legacy analyzer parity, privacy export/erasure integration, or multisite network activation. Per-site multisite operation has not been fully tested; network activation is rejected. No claim of complete DDoS protection or security audit is made.

## Install on a staging site

1. Create a ZIP containing the `hostlog/` folder inside this `wordpress/` directory, or download the development build ZIP if provided.
2. In WordPress, use **Plugins → Add Plugin → Upload Plugin** and activate HostLog.
3. Open **HostLog → Settings & setup**. Review privacy and proxy settings, then opt in to logging if wanted.
4. For rate monitoring, configure a shared persistent object cache and confirm it supports atomic operations. Start with **Monitor only**, then inspect **Threats** and tune the per-IP rate before trying enforcement.
5. Check **Tools** for diagnostics. Back up and retain the 3.x installation until a migration path is available and verified. Never automatically remove an `auto_prepend_file` setting that may serve other sites.

Deactivate to stop new processing. Existing data stays in the database by default. If the administrator opts into deletion in settings, uninstalling removes this site's table and settings; multisite uninstall is not yet supported.

## Development tests

Run PHP lint and the existing 3.x suite:

```sh
find wordpress/hostlog -name '*.php' -exec php -l {} \;
python3 -m unittest discover -s tests -v
```

WordPress tests **delete test logs and change settings**, so use a disposable WordPress instance only. Activate HostLog and configure a Redis object cache (or another shared atomic cache), then run:

```sh
wp eval-file wordpress/tests/wp-unit.php --path=/path/to/disposable-wordpress
# Install Playwright separately and make Chromium available first.
HOSTLOG_WP_DESTRUCTIVE_TEST=1 \
HOSTLOG_WP_TEST_URL=http://127.0.0.1:8088 \
HOSTLOG_WP_ADMIN=testadmin HOSTLOG_WP_PASSWORD='test-only-password' \
HOSTLOG_WP_PATH=/path/to/disposable-wordpress \
HOSTLOG_WP_CLI=/path/to/wp-cli.phar \
node wordpress/tests/wp-integration.cjs
```
