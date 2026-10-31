=== HostLog ===
Contributors: hostlog
Requires at least: 6.3
Requires PHP: 8.0
Stable tag: 4.0.0-dev
License: MIT

Development build: sampled traffic logging and optional application-level rate limiting in WordPress admin.

== Important ==
This is an experimental development build for staging, not a production release. Logging and rate limiting are off by default. A WordPress plugin cannot stop network-level DDoS attacks; use a CDN or WAF for upstream protection. Full-page caches can bypass this plugin.

== Setup ==
Activate the plugin and open HostLog > Settings & setup. Review logging, privacy, trusted proxy and retention options. Protection modes require a shared persistent object cache that supports atomic operations. Start in monitor mode and check for false positives before enforcement.

Logs contain visitor IP addresses and URL paths. Query strings are omitted, but paths may contain personal or sensitive data. Logs are sampled and randomly overwritten within a bounded number of rows. Without a persistent atomic cache there is no hard log write-rate cap.

The development repository contains complete instructions, limitations and testing notes: https://github.com/hypertrophic/HostLog/tree/dev/wordpress-4.0/wordpress
