# HostLog 3.1.0 — release notes

## Fixes

- Daily request alerts now count requests within each calendar day rather than across the entire analysis period, in both analyzers.
- The analyzers accept empty user agents and referers containing spaces. Suspicious login referers are classified correctly. Python domain overrides apply to persistent, XML-RPC and distributed-scan thresholds.
- The dashboard accurately labels log deletion as removing files **older than** the selected age. The confirmation uses the same wording.
- The blocked-IP table works when initially empty and updates existing rows correctly.
- Whitelist refreshes include configured and runtime entries, reject invalid removal types, report write failures and safely render user-supplied values. Config-defined entries must be removed from the config file.
- CSRF validation rejects missing tokens and requires POST. Toast messages are rendered as text.
- The logger serializes rotation and writes using a stable lock, avoids same-second archive collisions, and removes log delimiters from fields.
- Added Python, PHP, logger and dashboard HTTP regression tests.

## Upgrade warning: trusted proxies

Forwarded visitor-IP headers are no longer trusted by default. Cloudflare and other reverse-proxy users must add their provider's current IP addresses or CIDR ranges to `$trusted_proxies` in their existing logger configuration. Only trust proxies that overwrite client-supplied forwarding headers, and keep ranges current. Until configured, the logger records the direct peer's IP. This is a deliberate security change; review blocking rules and analytics after upgrading.

## Deployment notes

Back up the live application, configuration, `.htaccess` and logs first. Preserve site-specific values when merging the sample configuration; do not overwrite production configuration files with repository defaults. Test in the actual Hostinger/Apache/proxy environment before deploying. This is not a complete security audit, and automated tests do not prove production readiness. In particular, confirm the hosting stack honors `.htaccess` blocking rules and that proxy/CDN traffic is handled as expected.
