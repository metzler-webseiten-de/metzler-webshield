=== Metzler Webshield ===
Contributors: metzlerwp
Tags: security, firewall, waf, malware scanner, antivirus
Requires at least: 6.0
Tested up to: 7.2
Stable tag: 2.5.2
Requires PHP: 7.4
License: GPLv2 or later
License URI: http://www.gnu.org/licenses/gpl-2.0.html

A lightweight WordPress AntiVirus & Firewall (WAF) solution made in Germany. GDPR-compliant and focused on security.

== Description ==

Metzler Webshield is an enterprise-grade security solution for WordPress. It utilizes an early-loading architecture to intercept attacks before WordPress fully loads, aiming to provide strong security with minimal overhead.

### Core Features

*   **Real-time Web Application Firewall (WAF):** Blocks SQL Injections, Cross-Site Scripting (XSS), path traversal and malicious bots before they reach WordPress.
*   **Rate Limiting:** Throttles aggressive scrapers and floods; verified search engines, logged-in users and trusted clients are exempt.
*   **File Integrity Monitoring (FIM):** Watches every PHP file in the WordPress directory that is not compared with official checksums (main directory, themes, premium plugins, mu-plugins, drop-ins, uploads; also .phtml, .phar and similar) and alerts you to unauthorized changes or hacker uploads. Updates through WordPress refresh the baseline automatically. Every must-use plugin is reported until you mark it as safe.
*   **Database Check:** Finds obfuscated JavaScript, PHP payloads and hidden spam links injected into options, posts and pages.
*   **Community Signatures:** Several hundred web shell and backdoor rules from open YARA rule sets, converted for PHP and tested against clean WordPress plugins.
*   **Exposed Files:** Reports wp-config backups, .env files, database dumps, the debug log, a .git directory and directory listings that anyone can download.
*   **Email Alerts:** After a scan you get an email only about findings that are new since the last one, at most 5 per hour.
*   **Core & Plugin Signature Check:** Compares WordPress core and plugin files with the official checksums from WordPress.org.
*   **Heuristic Malware Scanner:** Performs deep-scans on your file system to detect obfuscated backdoors, web shells, and malicious code injections.
*   **Bot Protection:** Defends your login screen against automated brute-force attacks and user enumeration.
*   **Smart Quarantine:** Safely isolates suspicious files, allowing for easy 1-click restoration. "Mark as safe" holds only for the checked content: if the file changes later, it is reported again.
*   **Audit Log:** Records sign-ins (also failed and held ones), user and role changes, plugin, theme and core changes, files deleted or edited through WordPress and important settings, each with user and IP address. Stored only on your site for 90 days.
*   **Clear scan report:** The Smart Scan shows a progress bar and every check with the number of files, database entries and components it went through; below it only what it found.
*   **GDPR-Compliant:** Made in Germany. Designed with privacy in mind. Normal website visitors are never tracked.

All features of this plugin work locally and without an account. Optionally, you can connect your site to the Metzler Webshield Threat Intelligence Cloud with a free key: the firewall then receives the community cloud rules every hour (published 7 days after the Pro channel), your WordPress core, plugins and themes are checked for known vulnerabilities, and you can choose to share attack telemetry.

*   **Vulnerability Alerts (connected sites, free):** Plugins with publicly known vulnerabilities (CVE) are marked in the plugin list together with the version that fixes them, filterable as "Vulnerable". Core, plugins and themes are reported in Site Health and the Smart Scan; high and critical findings in active plugins and themes also show a notice on the dashboard.

With a Pro subscription (metzler-webshield.de) the cloud rules arrive without delay. Pro is provided entirely by the service; this plugin contains no locked features. This plugin does not contain or download any Pro code.

== External services ==

This plugin connects to the following services:

**WordPress.org checksums** (`api.wordpress.org`, `downloads.wordpress.org`)
When a Smart Scan runs (manually or by the daily scheduled scan) with the core or plugin signature check enabled, the plugin requests the official checksums for your WordPress version and locale and for the slug and version of each installed plugin. No personal data is sent. [WordPress.org Privacy Policy](https://wordpress.org/about/privacy/)

**Metzler Webshield Threat Intelligence API** (`api.metzler-webshield.de`)
Nothing is sent to this service unless you use the "Threat Cloud" tab:

*   When you request a free key, your email address and your site's domain are sent (`/license/request`).
*   When you connect with a key, and once per hour while connected, the key and your site's domain are sent to verify the connection (`/license/verify`).
*   While connected, the "Global Intelligence" chart on the plugin's dashboard page loads anonymous global attack statistics (`/stats/attacks-24h`, cached for 5 minutes). The request carries no key, domain, user or visitor data and a neutral user agent instead of WordPress' default one, which contains your site's address.
<!-- @selfhosted-start (removed from the WordPress.org build by bin/build.sh) -->
*   Only in the download from metzler-webshield.de: if you downloaded the plugin through a partner's link, the ZIP contains that partner's code (`partner.txt`). It is sent along with the key request and the connection (`/license/request`, `/license/verify`) until the site is connected once, so the partner can be credited for a new customer. The partner only sees totals, never your email address or domain. The code is deleted from the license after 24 months. No cookies are used.
<!-- @selfhosted-end -->
*   While connected, the slug and version of your WordPress core and of each installed plugin and theme (with its name and whether it is active) are sent to check them for known vulnerabilities (`/vulnerabilities/check`): once a day, shortly after plugins or themes are installed, updated, activated or deleted, and during the Smart Scan. Plugins and themes that receive updates from a source other than WordPress.org (Update URI header) are not included. The API compares them with the vulnerability database at [cve.metzler-webshield.de](https://cve.metzler-webshield.de) and stores the list so that newly published vulnerabilities can be matched; it is deleted when you disconnect and delete the site in the customer dashboard. No personal data is sent.
*   Only if you turn on "Sign-in location check" (off by default, needs the connection): when a covered user (administrators by default) signs in with the correct password, the IP address of the sign-in is sent to look up its country (`/geo/country`). The API only looks the country up in a MaxMind GeoLite2 database and does not store or log the IP address. Private network addresses are never sent. The answer is cached on your site for 12 hours per IP address, the countries a user signed in from are stored in that user's profile on your site. With "Ask for the confirmation: for every sign-in" no country is looked up and no IP address is sent.
*   While connected, the firewall rule set is downloaded once per hour (`/waf/rules`, authenticated with your key). The rules are delivered encrypted with your key and stored in `wp-content/uploads/metzler-webshield/`; they contain only detection patterns, never executable code.
*   Only if you additionally opt in to telemetry sharing (off by default), metadata of requests blocked by the firewall is sent every 5 minutes (`/telemetry/waf/batch`): time, domain, IP address of the blocked client, request URI, request method, user agent, attack type, matched payload and request headers (cookies and authorization headers are removed). On first opt-in, previously logged blocks are sent once as well. You can turn telemetry off at any time in the settings or by disconnecting.
*   With telemetry sharing enabled, files reported by the malware scanner are sent as well (not File Integrity Monitoring alerts, which stay on your site) (`/telemetry/findings/batch`): SHA-256 hash, size, modification time, path relative to the WordPress directory, the rule that matched, the plugin or theme slug and version the file belongs to, your WordPress, PHP and plugin version, and whether you marked the file as safe, moved it to quarantine, restored or deleted it. Never the file content, the absolute server path or user names. Files reported while telemetry was off are not sent later.
*   When you click "Send for analysis" on a reported or quarantined file, that single file is uploaded with its metadata (`/samples/submit`): content, hash, size, path relative to the WordPress directory, the rule that matched, the plugin or theme it belongs to and an optional note from you. Configuration files, database dumps and backups can never be sent. You receive the result by email to the address the key was requested with; the plugin fetches it hourly (`/samples/status`) and marks clean files as safe. Files sent in are deleted at the latest 90 days after the analysis.
*   Unknown files (setting "Unknown files", "Ask me" by default): with telemetry sharing enabled and unless the setting is "Never send", hash, path relative to the WordPress directory, size and plugin version of PHP files of plugins and themes that are not WordPress.org originals are compared with the API (`/samples/lookup`), again every 6 hours, never their content. The answer says which files Metzler Webshield checked and found clean, the malware scanner skips those like WordPress.org originals as long as their content is unchanged; files rated as malware or suspicious are reported in the log. Contents are only uploaded for files the scanner reported or that differ from the original of their plugin version, and only if you choose "Send this time" or "Always send automatically", at most 50 per day, never files from the uploads folder. Unjudged files are deleted 90 days after they were received unless sites still report them.

This service is provided by Metzler IT: [Terms of Service](https://metzler-webshield.de/terms), [Privacy Policy](https://metzler-webshield.de/privacy).

== Third-party libraries ==

*   Chart.js 4.5.1 (MIT License) – https://github.com/chartjs/Chart.js – bundled as `assets/js/chart.min.js`, unmodified build from the official release.
*   Malware signatures converted from open YARA rule sets, bundled as `includes/scanner/signatures/community-signatures.php`: signature-base by Florian Roth and contributors (Detection Rule License 1.1) – https://github.com/Neo23x0/signature-base – and php-malware-finder by Julien Voisin and contributors (GNU LGPL v3) – https://github.com/jvoisin/php-malware-finder. Authors, versions and changes: `includes/scanner/signatures/LICENSES.md`. Every finding names the rule and its author.

== Installation ==

1. Upload the plugin files to the `/wp-content/plugins/metzler-webshield` directory, or install the plugin through the WordPress plugins screen directly.
2. Activate the plugin through the 'Plugins' screen in WordPress. The firewall is enabled automatically.
3. Navigate to the new 'Metzler Webshield' menu in your WordPress admin dashboard and run your first Smart Scan.
4. Optional: connect the site in the 'Threat Cloud' tab to share attack telemetry.

== Frequently Asked Questions ==

= Does this slow down my website? =
Metzler Webshield is designed for performance. The WAF runs early during the WordPress boot process to minimize execution time.

= Do I need an account? =
No. All protection features work without an account. A free key is only needed for the community cloud firewall rules and for sharing attack telemetry.

= Does the plugin send data to external servers? =
Without a connection, only checksum requests to WordPress.org during scans. Everything else requires your explicit action (connecting the site in the "Threat Cloud" tab, opt-ins), see "External services".

= Does it conflict with caching plugins? =
No. Since Metzler Webshield runs early, it typically blocks bad requests before they hit your cache.

== Changelog ==

= 2.5.2 =
* Fixed: False alarms of the malware scan for the import of Divi and Bloom (Portability.php) and for configuration files of old PHP-CS-Fixer versions (.php_cs) that libraries ship, e.g. in WPvivid.
* Changed: Known vulnerabilities in plugins and themes that are not active are shown as a warning with a note that the risk is lower, and no longer in the dashboard notice. Without a known fixed version, the text recommends the update WordPress offers, and only if there is none it asks you to check the CVE details before you deactivate the plugin.
* Changed: The "Global Intelligence" chart on the dashboard page is only loaded while the site is connected to the Threat Intelligence Cloud. Without a connection the plugin sends nothing to the Metzler Webshield API. The request no longer carries WordPress' default user agent, which contains the site's address.
* Fixed: With WP_DEBUG enabled, the pages for rate-limited and blocked visitors printed a notice about translations being loaded too early and were sent with status 200 instead of 429 or 403.
* Changed: The page for rate-limited visitors uses WordPress' own error page layout.
* Changed: The plugin's data folder (firewall rules, rate limit counters, telemetry buffer) is located through WordPress' uploads directory, so moved uploads folders are respected. On such sites without the extended firewall protection, the rate limit counters and unsent telemetry start over once after the update.
* Changed: Blocked requests are recorded with the request method, host and headers reduced to plain text of limited length; user agent and address are limited in length.
* Changed: Scripts and styles of the dashboard page and the admin notices are loaded through WordPress' script and style functions.
* Changed: Tested up to WordPress 7.2.

= 2.5.1 =
* Fixed: The firewall's bot protection blocked other websites that show your latest posts through the REST API, because such requests often come from a server without a User-Agent. Public read requests to the REST API (posts, pages, media, categories, tags, users, comments, search) now skip the bot checks. Attack signatures still apply to them, and the rate limit keeps scrapers in check.
* Added: Trusted clients in the settings. Your own servers that fetch content from the site, by IP address or range: they skip the bot checks and the rate limit. Optionally by User-Agent, which only skips the bot checks. SQL injection, XSS and other attacks are blocked as before.
* Added: "Trust IP" for blocks of the bot protection and the rate limiter in the "Blocked Bots" dashboard widget.
* Fixed: Files of your own themes and plugins were offered for analysis after every deployment, because a changed file counted as a scanner finding. Only files a scanner reports, or the lab asks for, are offered now; files waiting for your choice are checked again with the corrected rule.
* Fixed: Layout of the "files should be checked" card in the dashboard.

= 2.5.0 =
* Added: Community malware signatures. 538 web shell and backdoor rules from the open YARA rule sets signature-base (Florian Roth and contributors, Detection Rule License 1.1) and php-malware-finder (Julien Voisin and contributors, LGPL v3), converted for PHP and evaluated by the plugin itself, so no YARA library is needed on the server. Rules that raised false alarms on popular plugins are left out. Every finding names the rule, its author and the rule set. The signatures are stored encoded so that virus scanners on the server do not take the plugin itself for malware.
* Added: Plugin files identical to their release on WordPress.org are searched for malware as well. WordPress.org publishes plugin updates without a review, and hijacked author accounts have shipped backdoors in official updates. A finding there is marked as a possible supply chain attack; generic heuristics that match legitimate code are not applied to these files.
* Added: "Show differences" and "Restore original" for modified core and plugin files. The file is compared side by side with its original from WordPress.org; restoring moves the modified file to the quarantine first and only uses an original whose checksum matches the official one.
* Added: Database check for code injected into options, posts and pages: obfuscated JavaScript, stored PHP payloads and hidden spam link blocks.
* Added: Exposed files check for wp-config backups, .env files, database dumps, the debug log, a .git directory and directory listings that anyone can download. Only files that exist are requested, and only when the web server really hands them out.
* Added: Audit log of sign-ins (also failed and held ones), user and role changes, plugin, theme and core changes, files deleted or edited through WordPress and important settings, each with user and IP address. It stays on the site for 90 days and cannot be cleared from the dashboard.
* Added: Email alerts after a scan, only about findings that are new since the last email, at most 5 per hour, as an HTML email with a plain text part.
* Changed: File Integrity Monitoring watches every PHP file in the WordPress directory that is not compared with official checksums: the main directory and folders next to WordPress, themes, premium plugins, mu-plugins, drop-ins and uploads, including .phtml, .phar, .inc and similar extensions. On the first scan after the update the newly watched files are taken as they are; from then on new and changed files are reported. Updates installed through WordPress update the baseline automatically.
* Added: Every must-use plugin is reported until it is marked as safe; a new one is reported as critical. Must-use plugins run on every request and do not show up among the normal plugins, so backdoors like to hide there.
* Changed: The Smart Scan lists every check with the number of files, database entries or components it went through and how long the scan took, with the findings below.
* Changed: "Mark as safe" holds only for the content that was checked: if the file changes later, it is reported again.
* Fixed: "Send for analysis" is only offered for files that can actually be sent.

= 2.4.2 =
* Added: Detection of generated backdoors that change every variable name, key and file name per copy: they decode a POST field character by character into PHP code, write it to a hidden temporary file, include it and delete it right away. Three independent signatures (the decoder loop, run-and-delete of a temporary file, request data run through eval) catch each copy.
* Added: Hidden files without PHP extension that contain PHP code (e.g. `.lock`, `.created`, `.db_convert` in `wp-content` or `mu-plugins`) are reported. Backdoors drop their one-shot tools there: probes for writable theme files, lists of the attacker's other backdoors and cleanup scripts. WordPress' own `.maintenance` file is not affected.
* Added: The result markers these tools print for the attacker (`die('!ended!')` and similar) are detected in PHP files as well.

= 2.4.1 =
* Fixed: Core and plugin files that differ from the WordPress.org original only in their line breaks (CRLF instead of LF or the other way round, e.g. after an FTP upload in ASCII mode or a site migration) are no longer reported as modified. The code is unchanged, so they count as verified originals; the log notes how many files of each plugin were affected. Any other change to such a file is still reported.

= 2.4.0 =
* Added: The sign-in location check can ask for the email confirmation on every sign-in instead of only for new countries ("Ask for the confirmation" in the settings). Every sign-in of a covered user then waits for the link in the email, also from the home countries, from a private network or while the country lookup is unreachable; no country is looked up and no IP address is sent. Confirmed sign-ins are not remembered as countries. The default stays "Only for sign-ins from a new country", so updating changes nothing.

= 2.3.0 =
* Added: Sign-in location check for connected sites (optional, off by default). A correct password from a country the user has not signed in from in the last 90 days is no longer enough: the user gets an email showing country, IP address and browser and confirms the sign-in with one click, e.g. when travelling; the waiting browser then continues on its own. "No, that was not me" blocks the sign-in and asks the user to change the password. The site's home countries need no confirmation and fill themselves: the country the check is turned on from, then every country at least two users sign in from. Applies to administrators by default, optionally to editors or all users. If the country cannot be determined, the sign-in goes through. See "External services".
* Added: Approval of new administrators (optional, off by default, works without the connection). An account that gains administrator rights, through WordPress, a plugin or directly in the database, cannot sign in until an existing administrator approves it through the link in an email that shows who set it up and from which IP address and country. Until then a banner on every admin page names the account; rejecting, from the banner or the email, removes its rights.
* Changed: The security banner in the admin area now reads "security warnings need your attention", as it also counts refused sign-ins.
* Added: METZLER_WEBSHIELD_DISABLE_LOGIN_GUARD in wp-config.php turns both off if you are locked out.

<!-- @selfhosted-start (removed from the WordPress.org build by bin/build.sh) -->
= 2.2.0 =
* Added: Downloads through a partner's link on metzler-webshield.de carry the partner's code. It is sent once with the key request and the connection, so the partner can be credited for a new customer, and never again afterwards. No cookies; the partner only sees totals. See "External services".

<!-- @selfhosted-end -->
= 2.1.0 =
* Added: Vulnerability alerts for connected sites (free key). Plugins with publicly known vulnerabilities are marked in the plugin list with the severity and the version that fixes them, and can be filtered as "Vulnerable". Core, plugins and themes are reported in Site Health and in the Smart Scan; high and critical findings show a dismissible notice on the dashboard. The check runs daily and shortly after every plugin or theme change. The customer dashboard lists everything installed on the site with its status, new vulnerabilities are matched there every night. Previously this was announced as part of the Pro add-on.
* Removed: The separate Pro add-on is no longer needed. Pro status (real-time rule channel) is shown directly from the connection; the notice asking Pro subscribers to install the add-on is gone.
* Changed: File Integrity Monitoring alerts are no longer sent with the finding telemetry. They stay on your site; only files reported by the malware scanner are shared.

= 2.0.8 =
* Added: Files of premium plugins and themes that Metzler Webshield checked and found clean are no longer scanned with malware heuristics, so they no longer cause false alarms. With telemetry sharing and "Unknown files" enabled, the files are compared again every 6 hours, open warnings for approved files are resolved automatically. A changed file has a different hash and is scanned again.
* Added: Files the Metzler Webshield lab rated as malware or suspicious are reported in the log with a quarantine button, also on sites that never sent the file in themselves.
* Changed: "Unknown files" no longer sends the content of every unknown file. Hash, path and plugin version are compared, contents are only sent for files the scanner reported or that differ from the vendor's original of the same plugin version. Files another site already sent in are never sent again.
* Fixed: A completed scan now replaces the warnings of the previous one. Problems that were fixed meanwhile (e.g. an updated plugin) no longer stay in the list for up to 7 days, and the same warning is no longer counted once per scan. Notices about new installations and lab results stay until you resolve them.
* Changed: The settings and the question about unknown files now say clearly that "Always send automatically" also sends files found later without asking again.

= 2.0.7 =
* Fixed: Log, cache and configuration files that plugins keep behind a .php extension (e.g. NinjaFirewall's nfwlog folder, Wordfence's wflogs, WP-Optimize's cache configuration and the empty index.php files of its page cache) are no longer reported by File Integrity Monitoring and the malware scanner. Only files that can never run code qualify: their first statement ends the script, or they are an index.php with nothing but a comment. Any other new PHP file is still reported, even when it is empty. Attack payloads recorded in firewall logs no longer match malware signatures.
* Fixed: Protection files in the uploads folder that only deny access (silent index.php, web.config without handlers or rewrites, e.g. from WP Staging) are no longer reported as executable files.
* Fixed: Premium plugins are not on WordPress.org, so their files could not be compared with the originals and were scanned with malware heuristics (e.g. WP-Optimize Premium was reported as a file dropper because of its remote management upload code). Most files of a premium plugin are identical to its free edition: files that match the free edition of the same version on WordPress.org exactly now count as originals. Files only the premium plugin has are still scanned.
* Removed: The "Under Attack" mode. It checked visitors only after WordPress had loaded, so it could not take load off the server during a DDoS, and its check was easy for bots to pass. Rate limiting stays. Real DDoS attacks have to be stopped before the server, e.g. by Cloudflare or the hosting provider. Sites that had the mode on are back to normal operation after the update.

= 2.0.6 =
* Added: Every new plugin or theme installation is reported with the user who installed it. Backdoor plugins installed through leaked remote management keys look exactly like a normal installation. Replacing an installed plugin or theme with an uploaded package (a manual update) is only noted in the log.
* Added: The config scan reports users and roles other than administrator that can install, update or edit plugins, themes or core files, like backdoor accounts that hide administrator rights behind the editor role.
* Added: "Send for analysis" on files reported by the scanner and in the quarantine (requires a connection to the Threat Intelligence Cloud, a free key is enough): the file is checked by Metzler Webshield, the result arrives by email and in the log, and a clean file is marked as safe automatically. Configuration files, database dumps and backups can never be sent.
* Added: Setting "Unknown files": PHP files of plugins and themes that are neither WordPress.org originals nor known to Metzler Webshield (e.g. premium plugins) can be sent for analysis, once or automatically, at most 50 per day. Nothing is sent until you choose, files from the uploads folder never.
* Added: With telemetry sharing enabled, files reported by the scanner are shared as hash, size, path relative to the WordPress directory and the rule that matched, together with whether you marked them as safe or moved them to quarantine, so false alarms can be fixed faster. File contents are never sent automatically.
* Fixed: After an update, File Integrity Monitoring only refreshes its snapshot for the updated plugins, themes and language files instead of all of wp-content, which silently accepted every file planted since the last scan.
* Fixed: New and modified files found by File Integrity Monitoring were only listed in the log and did not count as threats in the dashboard, the dashboard widget and the admin notice.

= 2.0.5 =
* Added: The core scan reports unknown PHP and .htaccess files in wp-admin, wp-includes and the wp-*.php files in the root directory, where backdoors like to hide between the WordPress files.
* Added: Malware signatures for the lock360 backdoor campaign: split .htaccess/robots.txt file names, a single character cURL user agent and .htaccess files that block all PHP files except a list of backdoor entry points.
* Fixed: The malware scanner no longer reports plugin and core files that match the official WordPress.org checksums (e.g. UpdraftPlus) as malware.
* Fixed: Protection files that plugins create for their own folders (e.g. .htaccess, web.config and index.php in All-in-One WP Migration's storage folder) are no longer reported as unknown plugin files.
* Fixed: Database error when the plugin was activated for the first time. The quarantine cleanup now runs once a day instead of on every page load.
* Changed: Additional non-executable files in plugins (stylesheets, scripts, images generated by the plugin itself) are listed as information instead of critical threats.
* Changed: On sites in other languages than English, core files from an update via the English package and outdated language files (e.g. liesmich.html) are listed as harmless information instead of modified core files.
* Changed: The Smart Scan is much faster, especially on large sites and slow hosting: each request now processes several seconds of work instead of a single small batch, file lists are no longer rewritten to the database after every step, and File Integrity Monitoring loads its snapshot with one query instead of one query per file.

= 2.0.4 =
* Fixed: Real visitors were sometimes blocked as bots when logging in, mostly in Safari on iPhone, iPad and Mac. The login check token is now fetched fresh when the form is used instead of being embedded in the page, so cached pages and restored browser tabs no longer send an expired token.
* Fixed: Login forms that submit via AJAX (e.g. learning platforms, page builders) now send the bot check token.
* Changed: Logging in no longer requires a mouse movement or key press first; autofill and password managers work without extra interaction.
* Changed: E-mail addresses in blocked login attempts are masked (e.g. ok***@example.com) in the local log and in telemetry.

= 2.0.3 =
* Fixed: robots.txt, ads.txt, sitemaps, favicon.ico and /.well-known/ (security.txt, Let's Encrypt) are no longer blocked for crawlers without an Accept header or with tool User-Agents. A blocked robots.txt made Google ignore its rules or pause crawling. Attack payloads in these requests are still blocked.
* Fixed: The integrity check no longer logs the database error "Can't DROP 'file_path'" on new installations.

= 2.0.2 =
* Fixed: An outage or server error of the Threat Intelligence Cloud no longer disconnects the site and turns telemetry off. Only a key the API explicitly rejects disconnects it.
* Changed: "Recheck connection" also fetches the current cloud firewall rules right away.

= 2.0.1 =
* Security: Clients can no longer pose as Googlebot or as the server itself with forged proxy headers (X-Forwarded-For, CF-Connecting-IP) to skip rate limiting. Forwarded IPs only earn exemptions when they come from Cloudflare or a reverse proxy in a private network.
* Security: Search engine crawlers are verified against the hostnames each engine publishes, also over IPv6. All Google crawlers are recognized (AdsBot, Storebot, GoogleOther, Google-InspectionTool, ...), not only "Googlebot".
* Fixed: Verified search engines are no longer blocked by the user enumeration protection when they follow ?author= links.
* Security: The firewall inspects JSON request bodies (REST API) and multiply URL-encoded payloads.
* Fixed: Fewer false positives: SQL injection and XSS rules look for query structure instead of words like "select ... from", and bot signatures only apply to the User-Agent (a search for "curl" is no longer blocked).
* Performance: The server's own IP is resolved once per hour instead of on every request.
* New: Extended protection (Settings). The firewall runs before WordPress via auto_prepend_file, so it also stops exploits that call vulnerable plugin files directly. Set up with one click through .user.ini or .htaccess, removed again on deactivation.
* Security: The malware scanner detects auto_prepend_file/auto_append_file directives in .user.ini and php.ini that load foreign code on every request.
* Fixed: Turning off "Real-time Firewall (WAF)" in the settings had no effect; the firewall kept running.

= 2.0.0 =
* Changed: All features now work without a license key. Core and plugin signatures are loaded directly from WordPress.org.
* Changed: The connection to the Threat Intelligence Cloud is optional. Connected sites receive the community cloud rules; telemetry is opt-in.
* Changed: Vulnerability intelligence moved to the separate Pro add-on.
* Changed: Prepared for distribution through WordPress.org.
* Privacy: Telemetry is off by default; cookies and authorization headers are never included.
* Fixed: Blocked brute-force and user-enumeration attempts no longer appear as active threats on the dashboard.
* Fixed: The "Blocked Bots (24h)" widget shows IP address and attack type for brute-force and user-enumeration blocks, also on translated sites.
* Fixed: The "File Dropper" heuristic no longer matches file writes and unrelated base64_decode() calls across separate statements (false positives).

= 1.0.2 =
* Security: Telemetry buffer, WAF key and rate-limit data are no longer downloadable on Nginx and other servers that ignore .htaccess. Files are stored as guarded PHP files and migrated automatically.

= 1.0.1 =
* Added self-hosted automatic update mechanism with WordPress 5.8+ Update URI protection.
* Added Pro tier status indicator, expiration alerts, and direct dashboard integration.
* Added WordPress Dashboard Widget showing blocked bot statistics over the last 24 hours.
* Improved File Integrity Monitoring (FIM) database indexing using MD5 path hashes to resolve collisions on long file paths (e.g. Google Site Kit).
* Enhanced heuristic file scanner with AST tokenizer to safely allow directory listing dummies (WPForms, WordPress Core) while strictly blocking web shells and payloads.
* Fixed deep-linking for log tabs (#tab-logs) and ensured logs load properly on initial dashboard view.
* Added whitelist verification across file and integrity scans for resolved false positives.
* Improved resilience against network timeouts and Cloudflare rate limiting with negative caching and jitter.
* Fully localized all admin interface strings into English.

= 1.0.0 =
* Initial release with Real-Time WAF, Malware Scanner, FIM, and Quarantine.

== Upgrade Notice ==

= 2.1.0 =
Vulnerability alerts are now free for every connected site. Pro subscribers no longer need the separate Pro add-on and can delete it.

= 2.0.0 =
Pro subscribers: vulnerability intelligence is now provided by the separate Pro add-on. Download it from your customer dashboard.
