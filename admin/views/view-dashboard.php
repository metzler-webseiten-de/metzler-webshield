<div class="wrap metzler-webshield-wrap">
    
    <?php
if ( ! defined( 'ABSPATH' ) ) exit;
    global $wpdb;
    
    $last_scan = get_option('metzler_webshield_last_scan'); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    $last_scan_text = $last_scan ? date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), strtotime($last_scan) ) : esc_html__('Never', 'metzler-webshield'); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    
    // Auto-flush telemetry buffer so SSR renders the newest logs immediately
    if ( Metzler_Webshield_Storage::has_pending_telemetry() ) {
        $metzler_webshield = new Metzler_Webshield();
        $metzler_webshield->cron_sync_telemetry();
    }

    // SSR: Fetch Active Server Threats (excludes blocked bots/WAF traffic)
    require_once METZLER_WEBSHIELD_PLUGIN_DIR . 'includes/log/class-metzler-webshield-logger.php';
    $active_threats = Metzler_Webshield_Logger::get_active_threats( 200 ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    $issues_found = count($active_threats); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    $hero_status = $issues_found > 0 ? 'warning' : 'safe'; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals

    // SSR: Fetch Recent Logs for the Log tab
    $logs = Metzler_Webshield_Logger::get_logs( 100 ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    
    $is_connected = Metzler_Webshield::is_cloud_connected(); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    $is_pro = Metzler_Webshield_Admin::is_pro(); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    $ui_texts = Metzler_Webshield_Admin::ui_texts(); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    $builtin_tabs = array( // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
        'tab-dashboard'  => __( 'Overview', 'metzler-webshield' ),
        'tab-logs'       => __( 'Audit log', 'metzler-webshield' ),
        'tab-quarantine' => __( 'Quarantine', 'metzler-webshield' ),
        'tab-settings'   => __( 'Settings', 'metzler-webshield' ),
        'tab-license'    => __( 'Threat Cloud', 'metzler-webshield' ),
    );
    // Add-ons may add tabs (id => label) and render them via the metzler_webshield_render_tab_{id} action
    $tabs = (array) apply_filters( 'metzler_webshield_admin_tabs', $builtin_tabs ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    $current_domain = wp_parse_url(home_url(), PHP_URL_HOST); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    $metzler_webshield_raw_tab = isset($_GET['tab']) ? sanitize_key(wp_unslash($_GET['tab'])) : 'dashboard'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
    $metzler_webshield_tab_alias_map = array(
        'overview'   => 'tab-dashboard',
        'dashboard'  => 'tab-dashboard',
        'log'        => 'tab-logs',
        'logs'       => 'tab-logs',
        'quarantine' => 'tab-quarantine',
        'settings'   => 'tab-settings',
        'setting'    => 'tab-settings',
        'license'    => 'tab-license',
        'licence'    => 'tab-license',
    );
    if (isset($metzler_webshield_tab_alias_map[$metzler_webshield_raw_tab])) {
        $metzler_webshield_current_tab = $metzler_webshield_tab_alias_map[$metzler_webshield_raw_tab];
    } else {
        $metzler_webshield_current_tab = strpos($metzler_webshield_raw_tab, 'tab-') === 0 ? $metzler_webshield_raw_tab : 'tab-' . $metzler_webshield_raw_tab;
    }
    $valid_tabs = array_keys($tabs); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
    if (!in_array($metzler_webshield_current_tab, $valid_tabs, true)) {
        $metzler_webshield_current_tab = 'tab-dashboard';
    }
    ?>
    <div class="metzler-webshield-brand-header" style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; padding-top: 12px;">
        <div style="display: flex; align-items: center; gap: 14px;">
            <img src="<?php echo esc_url( METZLER_WEBSHIELD_PLUGIN_URL . 'assets/images/logo-icon-128.png' ); ?>" alt="Metzler Webshield" style="width: 44px; height: 44px; border-radius: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.08);">
            <div>
                <h1 style="margin: 0; font-size: 22px; font-weight: 700; line-height: 1.2; color: #1d2327;">Metzler Webshield</h1>
                <p style="margin: 3px 0 0; font-size: 13px; color: #646970;">
                    <?php esc_html_e( 'Enterprise Security & Real-Time Firewall', 'metzler-webshield' ); ?>
                    <span style="display: inline-block; margin-left: 8px; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 600; background: #e0e0e0; color: #3c434a;">v<?php echo esc_html( METZLER_WEBSHIELD_VERSION ); ?></span>
                </p>
            </div>
        </div>
    </div>

    <nav class="nav-tab-wrapper metzler-webshield-nav-tabs" style="margin-bottom: 20px;">
        <?php foreach ($tabs as $metzler_webshield_tab_id => $metzler_webshield_tab_label): ?>
            <a href="#<?php echo esc_attr($metzler_webshield_tab_id); ?>" class="nav-tab <?php echo $metzler_webshield_current_tab === $metzler_webshield_tab_id ? 'nav-tab-active' : ''; ?> metzler-webshield-tab-link" data-tab="<?php echo esc_attr($metzler_webshield_tab_id); ?>">
                <?php echo esc_html($metzler_webshield_tab_label); ?>
                <?php if ($metzler_webshield_tab_id === 'tab-license' && $is_pro): ?>
                    <span class="mws-tier-pill mws-tier-pill-pro"><?php echo esc_html__("PRO", "metzler-webshield"); ?></span>
                <?php endif; ?>
            </a>
        <?php endforeach; ?>
    </nav>

    <script>
    (function() {
        var hash = window.location.hash;
        if (hash) {
            var clean = hash.replace(/^#/, '').toLowerCase().trim();
            var map = {
                'overview': 'tab-dashboard', 'dashboard': 'tab-dashboard',
                'tab-overview': 'tab-dashboard', 'tab-dashboard': 'tab-dashboard',
                'log': 'tab-logs', 'logs': 'tab-logs',
                'tab-log': 'tab-logs', 'tab-logs': 'tab-logs',
                'quarantine': 'tab-quarantine', 'tab-quarantine': 'tab-quarantine',
                'settings': 'tab-settings', 'setting': 'tab-settings',
                'tab-settings': 'tab-settings', 'tab-setting': 'tab-settings',
                'license': 'tab-license', 'licence': 'tab-license',
                'tab-license': 'tab-license', 'tab-licence': 'tab-license'
            };
            var target = map[clean] || (clean.indexOf('tab-') === 0 ? clean : 'tab-' + clean);
            var valid = <?php echo wp_json_encode($valid_tabs); ?>;
            if (valid.indexOf(target) !== -1) {
                var applyInitialTab = function() {
                    var contents = document.querySelectorAll('.metzler-webshield-tab-content');
                    for (var i = 0; i < contents.length; i++) {
                        contents[i].style.display = 'none';
                    }
                    var targetEl = document.getElementById(target);
                    if (targetEl) targetEl.style.display = 'block';

                    var links = document.querySelectorAll('.metzler-webshield-tab-link');
                    for (var j = 0; j < links.length; j++) {
                        links[j].classList.remove('nav-tab-active');
                        if (links[j].getAttribute('data-tab') === target) {
                            links[j].classList.add('nav-tab-active');
                        }
                    }
                };
                if (document.readyState === 'loading') {
                    document.addEventListener('DOMContentLoaded', applyInitialTab);
                } else {
                    applyInitialTab();
                }
            }
        }
    })();
    </script>
    
    <div id="tab-dashboard" class="metzler-webshield-tab-content" style="display:<?php echo $metzler_webshield_current_tab === 'tab-dashboard' ? 'block' : 'none'; ?>;">

    <!-- Hero Status Section (The Big Shield) -->
    <div id="metzler-webshield-hero" class="metzler-webshield-hero status-<?php echo esc_attr($hero_status); ?>">
        <div class="metzler-webshield-hero-inner">
            <div class="hero-icon">
                <span class="dashicons <?php echo esc_attr($hero_status) === 'safe' ? 'dashicons-shield' : 'dashicons-warning'; ?>"></span>
            </div>
            <div class="hero-content">
                <h1 id="hero-title"><?php echo $hero_status === 'safe' ? esc_html($ui_texts['hero_secure']) : esc_html__('Security risks detected!', 'metzler-webshield'); ?></h1>
                <p id="hero-subtitle"><?php echo $hero_status === 'safe' ? esc_html($ui_texts['hero_guards_active']) : esc_html__('Please check the findings below.', 'metzler-webshield'); ?></p>
                
                <div id="metzler-webshield-scan-controls">
                    <button id="btn-start-scan" class="button button-primary button-hero metzler-webshield-smart-scan-btn">
                        <?php echo esc_html__("Run Smart Scan", "metzler-webshield"); ?>
                    </button>
                </div>

                <!-- Progress UI (Hidden by default) -->
                <div id="scan-progress-wrapper" style="display:none;">
                    <div class="progress-bar-bg">
                        <div id="scan-progress-fill" class="progress-bar-fill"></div>
                    </div>
                    
                    <?php $metzler_webshield_stage_labels = Metzler_Webshield_Admin::stage_labels(); ?>
                    <div id="scan-step" data-order="<?php echo esc_attr( wp_json_encode( Metzler_Webshield_Queue::planned_tasks() ) ); ?>" data-labels="<?php echo esc_attr( wp_json_encode( $metzler_webshield_stage_labels ) ); ?>">
                        <strong id="scan-stage-label"></strong>
                        <span id="scan-step-counter"></span>
                    </div>

                    <div class="scan-feedback">
                        <span id="scan-status-text"><?php echo esc_html__("Starting...", "metzler-webshield"); ?></span>
                        <button id="btn-cancel-scan" class="button button-small"><?php echo esc_html__("Cancel Scan", "metzler-webshield"); ?></button>
                    </div>
                </div>

                <!-- What the scan checked, with real numbers from the scanners -->
                <div id="metzler-webshield-scan-report"><?php echo Metzler_Webshield_Admin::render_scan_report( Metzler_Webshield_Queue::stats(), count( $active_threats ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in render_scan_report ?></div>
            </div>
        </div>
    </div>


    <!-- Findings: only what the scan found, never a list of everything it checked -->
    <div id="metzler-webshield-findings" class="postbox metzler-webshield-postbox metzler-webshield-findings">
        <h2 class="hndle">
            <span><?php echo esc_html__( 'Findings', 'metzler-webshield' ); ?></span>
            <span id="metzler-webshield-findings-count" class="metzler-webshield-findings-count" <?php echo $issues_found > 0 ? '' : 'style="display:none;"'; ?>><?php echo esc_html( number_format_i18n( $issues_found ) ); ?></span>
        </h2>
        <div class="inside" id="metzler-webshield-findings-body">
            <?php echo Metzler_Webshield_Admin::render_findings( $active_threats ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in render_findings ?>
        </div>
    </div>

    <?php if ( Metzler_Webshield_Auto_Submit::should_ask() ) : $metzler_webshield_pending = Metzler_Webshield_Auto_Submit::pending(); ?>
    <div id="metzler-webshield-auto-submit-card" class="postbox metzler-webshield-postbox">
        <h2 class="hndle">
            <span class="dashicons dashicons-search"></span>
            <span><?php echo esc_html( sprintf( /* translators: %d: number of files */ _n( '%d file should be checked', '%d files should be checked', $metzler_webshield_pending['count'], 'metzler-webshield' ), $metzler_webshield_pending['count'] ) ); ?></span>
        </h2>
        <div class="inside">
            <p style="margin-top:0;"><?php echo esc_html__("The scanner reported these files of plugins or themes that are not from WordPress.org, or they differ from the original of their plugin version. Do you want to send them to Metzler Webshield for analysis? This helps to fix false alarms and to detect modified plugins. File content, hash, size and the path relative to the WordPress directory are sent, never files from the uploads folder. With \"Always send automatically\", such files found later are sent without asking again. You can change this anytime under Settings > Unknown files.", "metzler-webshield"); ?></p>
            <details class="metzler-webshield-file-details">
                <summary><?php echo esc_html__("Show files", "metzler-webshield"); ?></summary>
                <ul class="metzler-webshield-file-list">
                    <?php foreach ( $metzler_webshield_pending['files'] as $metzler_webshield_file ) : ?>
                        <li><?php echo esc_html( $metzler_webshield_file ); ?></li>
                    <?php endforeach; ?>
                    <?php if ( $metzler_webshield_pending['count'] > count( $metzler_webshield_pending['files'] ) ) : ?>
                        <li class="metzler-webshield-file-list-more"><?php echo esc_html( sprintf( /* translators: %d: number of further files */ __( 'and %d more', 'metzler-webshield' ), $metzler_webshield_pending['count'] - count( $metzler_webshield_pending['files'] ) ) ); ?></li>
                    <?php endif; ?>
                </ul>
            </details>
            <div class="metzler-webshield-card-actions">
                <button type="button" class="button button-primary metzler-webshield-auto-submit" data-choice="once"><?php echo esc_html__("Send this time", "metzler-webshield"); ?></button>
                <button type="button" class="button metzler-webshield-auto-submit" data-choice="always"><?php echo esc_html__("Always send automatically", "metzler-webshield"); ?></button>
                <button type="button" class="button button-link metzler-webshield-auto-submit" data-choice="never"><?php echo esc_html__("Do not send", "metzler-webshield"); ?></button>
            </div>
        </div>
    </div>
    <?php endif; ?>

    <!-- Reassurance Stats -->
    <div class="metzler-webshield-stats-bar">
        <div class="stat-item">
            <span class="dashicons dashicons-clock"></span>
            <div class="stat-text">
                <strong id="stat-last-scan"><?php echo esc_html($last_scan_text); ?></strong>
                <span><?php echo esc_html__("Last Smart Scan", "metzler-webshield"); ?></span>
            </div>
        </div>
    </div>

    <?php if (! $is_pro): ?>
        <div class="metzler-webshield-upgrade-banner">
            <div class="upgrade-banner-content">
                <div class="upgrade-banner-badge"><?php echo esc_html__("RECOMMENDED UPGRADE", "metzler-webshield"); ?></div>
                <h3 class="upgrade-banner-title"><?php echo esc_html__("Upgrade to Metzler Webshield Pro", "metzler-webshield"); ?></h3>
                <p class="upgrade-banner-desc"><?php echo esc_html__("Pro delivers new cloud firewall rules immediately instead of 7 days later and centralized multi-site monitoring.", "metzler-webshield"); ?></p>
                <div class="upgrade-banner-features">
                    <span class="upgrade-feature-item"><span class="dashicons dashicons-yes-alt"></span> <?php echo esc_html__("Real-time WAF rules (Community rules are 7 days behind)", "metzler-webshield"); ?></span>
                    <span class="upgrade-feature-item"><span class="dashicons dashicons-yes-alt"></span> <?php echo esc_html__("Centralized Cloud Dashboard (dash.metzler-webshield.de)", "metzler-webshield"); ?></span>
                </div>
            </div>
            <div class="upgrade-banner-cta">
                <a href="https://dash.metzler-webshield.de/billing/pricing?domain=<?php echo esc_attr(urlencode($current_domain)); ?>" target="_blank" rel="noopener" class="button button-primary upgrade-cta-btn">
                    <span><?php echo esc_html__("Upgrade to Pro", "metzler-webshield"); ?></span>
                    <span class="dashicons dashicons-external"></span>
                </a>
                <a href="https://dash.metzler-webshield.de/dashboard" target="_blank" rel="noopener" class="upgrade-dashboard-link">
                    <?php echo esc_html__("Already have slots? Assign in Dashboard", "metzler-webshield"); ?> &rarr;
                </a>
            </div>
        </div>
    <?php endif; ?>

    <!-- Main Content Grid -->
    <div id="poststuff">
        <div id="post-body" class="metabox-holder columns-1">
            <div id="post-body-content">
                <!-- Global Attack Statistics Widget -->
                <div class="postbox metzler-webshield-postbox">
                    <h2 class="hndle">
                        <span class="dashicons dashicons-chart-area"></span>
                        <span><?php echo esc_html__("Metzler Webshield Global Intelligence", "metzler-webshield"); ?></span>
                    </h2>
                    <div class="inside" style="position: relative;">
                        <p style="margin-top: 0; color: #646970;">
                            <?php echo esc_html__("Blocked attacks across the global network in the last 24 hours.", "metzler-webshield"); ?>
                        </p>
                        
                        <div style="height: 250px; width: 100%;">
                            <canvas id="metzlerGlobalAttacksChart"></canvas>
                        </div>
                        <div id="metzler-chart-loader" style="position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%);">
                            <span class="spinner is-active" style="float: none; margin: 0;"></span>
                        </div>
                        
                        <?php
                        // Server-side Fetch to protect admin privacy (no direct browser calls to external APIs)
                        $metzler_webshield_global_stats_json = get_transient('metzler_webshield_global_stats');
                        if ( false === $metzler_webshield_global_stats_json ) {
                            $metzler_webshield_api_response = wp_remote_get(METZLER_WEBSHIELD_API_URL . '/stats/attacks-24h', array('timeout' => 3));
                            if ( ! is_wp_error( $metzler_webshield_api_response ) && wp_remote_retrieve_response_code( $metzler_webshield_api_response ) === 200 ) {
                                // Safely decode and re-encode to ensure it's valid JSON and harmless
                                $metzler_webshield_decoded = json_decode( wp_remote_retrieve_body( $metzler_webshield_api_response ), true );
                                $metzler_webshield_global_stats_json = wp_json_encode( $metzler_webshield_decoded ?: array('labels' => array(), 'data' => array()) );
                                set_transient('metzler_webshield_global_stats', $metzler_webshield_global_stats_json, 5 * MINUTE_IN_SECONDS);
                            } else {
                                // Fallback empty data if API is down
                                $metzler_webshield_global_stats_json = wp_json_encode(array('labels' => array(), 'data' => array()));
                            }
                        }
                        ?>
                        
                        <!-- Render chart -->
                        <script>
                            document.addEventListener('DOMContentLoaded', function() {
                                document.getElementById('metzler-chart-loader').style.display = 'none';
                                
                                const data = <?php echo $metzler_webshield_global_stats_json; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>;
                                
                                if (!data.labels || data.labels.length === 0) {
                                    document.getElementById('metzler-chart-loader').style.display = 'block';
                                    document.getElementById('metzler-chart-loader').innerHTML = '<?php echo esc_js(__("Could not load statistics.", "metzler-webshield")); ?>';
                                    return;
                                }
                                
                                // Convert API UTC timestamps to the admin's local browser timezone
                                let displayLabels = data.labels;
                                if (data.timestamps && data.timestamps.length > 0) {
                                    displayLabels = data.timestamps.map(ts => {
                                        const date = new Date(ts);
                                        // Format as HH:00 in local timezone
                                        return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                                    });
                                }

                                const ctx = document.getElementById('metzlerGlobalAttacksChart').getContext('2d');
                                new Chart(ctx, {
                                    type: 'line',
                                    data: {
                                        labels: displayLabels,
                                        datasets: [{
                                            label: '<?php echo esc_js(__("Blocked Attacks", "metzler-webshield")); ?>',
                                            data: data.data,
                                            backgroundColor: 'rgba(0, 163, 42, 0.1)',
                                            borderColor: 'rgba(0, 163, 42, 1)',
                                            borderWidth: 2,
                                            pointRadius: 2,
                                            pointBackgroundColor: 'rgba(0, 163, 42, 1)',
                                            fill: true,
                                            tension: 0.3
                                        }]
                                    },
                                    options: {
                                        responsive: true,
                                        maintainAspectRatio: false,
                                        plugins: {
                                            legend: {
                                                display: false
                                            },
                                            tooltip: {
                                                mode: 'index',
                                                intersect: false,
                                            }
                                        },
                                        scales: {
                                            y: {
                                                beginAtZero: true,
                                                ticks: {
                                                    precision: 0
                                                }
                                            },
                                            x: {
                                                grid: {
                                                    display: false
                                                }
                                            }
                                        }
                                    }
                                });
                            });
                        </script>
                    </div>
                </div>

                <!-- System-Info Box moved here -->
                <div class="postbox metzler-webshield-postbox">
                    <h2 class="hndle">
                        <span class="dashicons dashicons-desktop"></span>
                        <span><?php echo esc_html__("System Information", "metzler-webshield"); ?></span>
                    </h2>
                    <div class="inside" style="display:flex; gap:30px;">
                        <p><strong>Server IP:</strong> <?php // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
 echo esc_html(sanitize_text_field(wp_unslash($_SERVER['SERVER_ADDR'] ?? '')) ?: __('Unknown', 'metzler-webshield')); ?></p>
                        <p><strong>PHP Version:</strong> <?php echo esc_html(phpversion()); ?></p>
                        <p><strong>WordPress:</strong> <?php echo esc_html(get_bloginfo("version")); ?></p>
                    </div>
                </div>
            </div>
        </div>
    </div>
    </div> <!-- End Tab Dashboard -->
    
    <!-- Tab Audit log: who did what; the technical scanner log is folded away below -->
    <div id="tab-logs" class="metzler-webshield-tab-content" style="display:<?php echo $metzler_webshield_current_tab === 'tab-logs' ? 'block' : 'none'; ?>;">
        <div class="postbox metzler-webshield-postbox">
            <h2 class="hndle">
                <span class="dashicons dashicons-list-view"></span>
                <span><?php echo esc_html__( 'Audit log', 'metzler-webshield' ); ?></span>
            </h2>
            <div class="inside">
                <p class="description"><?php
                    /* translators: %d: number of days */
                    echo esc_html( sprintf( __( 'Sign-ins, user changes, plugin and theme changes, files deleted or edited through WordPress and important settings, with user and IP address. Kept for %d days, it cannot be cleared here. Files changed over FTP or by malware itself bypass WordPress; the scan finds those.', 'metzler-webshield' ), Metzler_Webshield_Audit::RETENTION_DAYS ) );
                ?></p>
                <div class="metzler-webshield-audit-filter">
                    <?php foreach ( Metzler_Webshield_Audit::categories() as $metzler_webshield_cat => $metzler_webshield_cat_label ) : ?>
                        <button type="button" class="button button-small<?php echo '' === $metzler_webshield_cat ? ' is-active' : ''; ?>" data-category="<?php echo esc_attr( $metzler_webshield_cat ); ?>"><?php echo esc_html( $metzler_webshield_cat_label ); ?></button>
                    <?php endforeach; ?>
                </div>
                <?php $metzler_webshield_audit = Metzler_Webshield_Audit::get_entries(); ?>
                <table class="wp-list-table widefat fixed striped metzler-webshield-audit-table">
                    <thead>
                        <tr>
                            <th style="width: 14%;"><?php echo esc_html__( 'Time', 'metzler-webshield' ); ?></th>
                            <th style="width: 14%;"><?php echo esc_html__( 'User', 'metzler-webshield' ); ?></th>
                            <th style="width: 12%;"><?php echo esc_html__( 'IP address', 'metzler-webshield' ); ?></th>
                            <th style="width: 20%;"><?php echo esc_html__( 'Event', 'metzler-webshield' ); ?></th>
                            <th><?php echo esc_html__( 'Details', 'metzler-webshield' ); ?></th>
                        </tr>
                    </thead>
                    <tbody id="metzler-webshield-audit-body" data-empty="<?php echo esc_attr__( 'No entries yet.', 'metzler-webshield' ); ?>">
                        <?php if ( empty( $metzler_webshield_audit ) ) : ?>
                            <tr class="metzler-webshield-audit-empty"><td colspan="5" style="text-align:center;"><?php echo esc_html__( 'No entries yet.', 'metzler-webshield' ); ?></td></tr>
                        <?php else : ?>
                            <?php echo Metzler_Webshield_Audit::render_rows( $metzler_webshield_audit ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in render_rows ?>
                        <?php endif; ?>
                    </tbody>
                </table>
                <p>
                    <button type="button" id="btn-audit-more" class="button" <?php echo count( $metzler_webshield_audit ) === Metzler_Webshield_Audit::PAGE_SIZE ? '' : 'style="display:none;"'; ?> data-before="<?php echo esc_attr( $metzler_webshield_audit ? (int) end( $metzler_webshield_audit )->id : 0 ); ?>"><?php echo esc_html__( 'Load older entries', 'metzler-webshield' ); ?></button>
                </p>
            </div>
        </div>

        <details class="metzler-webshield-tech-log">
            <summary><?php echo esc_html__( 'Technical log (scanner and firewall)', 'metzler-webshield' ); ?></summary>
            <div class="postbox metzler-webshield-postbox">
                <div class="inside">
                        <div class="tablenav top">
                            <div class="alignleft actions">
                                <button id="btn-refresh-logs" class="button"><?php echo esc_html__("Refresh", "metzler-webshield"); ?></button>
                                <button id="btn-clear-logs" class="button" style="margin-left:5px;"><?php echo esc_html__("Clear Log", "metzler-webshield"); ?></button>
                            </div>
                        </div>
                        <table class="wp-list-table widefat fixed striped">
                            <thead>
                                <tr>
                                    <th style="width: 15%;"><?php echo esc_html__("Timestamp", "metzler-webshield"); ?></th>
                                    <th style="width: 15%;"><?php echo esc_html__("Module", "metzler-webshield"); ?></th>
                                    <th><?php echo esc_html__("Event", "metzler-webshield"); ?></th>
                                </tr>
                            </thead>
                            <tbody id="metzler-webshield-log-body">
                                <?php if (empty($logs)): ?>
                                    <tr><td colspan="3" style="text-align:center;"><?php echo esc_html__("The log is empty.", "metzler-webshield"); ?></td></tr>
                                <?php else: ?>
                                    <?php foreach ($logs as $metzler_webshield_log): ?>
                                        <tr class="metzler-webshield-row-<?php echo esc_attr($metzler_webshield_log->severity); ?>">
                                            <td><?php echo esc_html(date_i18n(get_option('date_format') . ' ' . get_option('time_format'), strtotime($metzler_webshield_log->time))); ?></td>
                                            <td><span class="metzler-webshield-log-module"><?php echo esc_html($metzler_webshield_log->type); ?></span></td>
                                            <td class="metzler-webshield-log-severity-<?php echo esc_attr($metzler_webshield_log->severity); ?>"><?php echo Metzler_Webshield_Findings::filter_lab_buttons( wp_kses_post($metzler_webshield_log->message) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- kses above ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                </div>
            </div>
        </details>
    </div>
    <!-- End Tab Protokoll -->
    
    <!-- Tab <?php echo esc_html__("Quarantine", "metzler-webshield"); ?> -->
    <div id="tab-quarantine" class="metzler-webshield-tab-content" style="display:<?php echo $metzler_webshield_current_tab === 'tab-quarantine' ? 'block' : 'none'; ?>;">
        <div class="postbox metzler-webshield-postbox">
            <h2 class="hndle">
                <span class="dashicons dashicons-lock"></span>
                <span><?php echo esc_html__("Isolated Files", "metzler-webshield"); ?></span>
            </h2>
            <div class="inside">
                <p><?php echo esc_html__("Files in quarantine have been neutralized and can no longer be executed by the web server. They will be permanently deleted automatically after 30 days.", "metzler-webshield"); ?></p>
                <table class="wp-list-table widefat fixed striped">
                    <thead>
                        <tr>
                            <th style="width: 20%;"><?php echo esc_html__("Isolated on", "metzler-webshield"); ?></th>
                            <th><?php echo esc_html__("Original Path", "metzler-webshield"); ?></th>
                            <th style="width: 25%;"><?php echo esc_html__("Actions", "metzler-webshield"); ?></th>
                        </tr>
                    </thead>
                    <tbody id="metzler-webshield-quarantine-body">
                        <?php 
                        $q_files = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}metzler_webshield_quarantine ORDER BY time DESC"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.NamingConventions.PrefixAllGlobals
                        if (empty($q_files)): 
                        ?>
                            <tr><td colspan="3" style="text-align:center;"><?php echo esc_html__("No files in quarantine.", "metzler-webshield"); ?></td></tr>
                        <?php else: ?>
                            <?php foreach ($q_files as $metzler_webshield_q_file): ?>
                                <tr>
                                    <td><?php echo esc_html(date_i18n(get_option('date_format') . ' ' . get_option('time_format'), strtotime($metzler_webshield_q_file->time))); ?></td>
                                    <td><code style="word-break:break-all;"><?php echo esc_html($metzler_webshield_q_file->original_path); ?></code></td>
                                    <td>
                                        <button type="button" class="button button-small metzler-webshield-q-restore" data-id="<?php echo esc_attr($metzler_webshield_q_file->id); ?>"><?php echo esc_html__("Restore", "metzler-webshield"); ?></button>
                                        <button type="button" class="button button-small button-link-delete metzler-webshield-q-delete" data-id="<?php echo esc_attr($metzler_webshield_q_file->id); ?>" style="color:#d63638; margin-left:10px;"><?php echo esc_html__("Delete", "metzler-webshield"); ?></button>
                                        <?php if ( ! is_wp_error( Metzler_Webshield_Findings::check_sample( (string) $metzler_webshield_q_file->original_path ) ) ) : ?>
                                            <button type="button" class="button button-small metzler-webshield-q-lab" data-path="<?php echo esc_attr($metzler_webshield_q_file->original_path); ?>"><?php echo esc_html__("Send for analysis", "metzler-webshield"); ?></button>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    
    <!-- Tab Settings -->
    <div id="tab-settings" class="metzler-webshield-tab-content" style="display:<?php echo $metzler_webshield_current_tab === 'tab-settings' ? 'block' : 'none'; ?>;">
        <div class="postbox metzler-webshield-postbox">
            <h2 class="hndle">
                <span class="dashicons dashicons-admin-settings"></span>
                <span><?php echo esc_html__("Module Settings", "metzler-webshield"); ?></span>
            </h2>
            <div class="inside">
                <table class="form-table metzler-webshield-settings-table">
                    <tr>
                        <th scope="row"><?php echo esc_html__("Outdated Plugins & Themes", "metzler-webshield"); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-updates" <?php echo get_option('metzler_webshield_enable_updates', '1') ? 'checked' : ''; ?>>
                                <strong><?php echo esc_html__("Check for available updates", "metzler-webshield"); ?></strong>
                            </label>
                            <p class="description"><?php echo esc_html__("Checks if plugins or themes are outdated and should be updated (security risk).", "metzler-webshield"); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("Plugin Signature Check", "metzler-webshield"); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-plugins" <?php echo get_option('metzler_webshield_enable_plugins', '1') ? 'checked' : ''; ?>>
                                <strong><?php echo esc_html__("Check plugin files", "metzler-webshield"); ?></strong>
                            </label>
                            <p class="description"><?php echo esc_html__("Compares all your plugin files with the original signatures from WordPress.org. Detects injected code in official plugins.", "metzler-webshield"); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("WordPress Core Signature Check", "metzler-webshield"); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-core" <?php echo get_option('metzler_webshield_enable_core', '1') ? 'checked' : ''; ?>>
                                <strong><?php echo esc_html__("Check core files", "metzler-webshield"); ?></strong>
                            </label>
                            <p class="description"><?php echo esc_html__("Compares all WordPress core files (wp-includes, wp-admin) with original signatures from WordPress.org. Can be disabled if incompatible with server firewalls.", "metzler-webshield"); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("Deep Scan (Malware Heuristics)", "metzler-webshield"); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-files" <?php echo get_option('metzler_webshield_enable_files', '1') ? 'checked' : ''; ?>>
                                <strong><?php echo esc_html__("Scan file system for malware", "metzler-webshield"); ?></strong>
                            </label>
                            <p class="description"><?php echo esc_html__("Scans the root directory, theme, and uploads for known malware signatures and obfuscated scripts (backdoors/web shells).", "metzler-webshield"); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__( 'Database check', 'metzler-webshield' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-database" <?php checked( get_option( 'metzler_webshield_enable_database', '1' ), '1' ); ?>>
                                <strong><?php echo esc_html__( 'Search options, posts and pages for injected code', 'metzler-webshield' ); ?></strong>
                            </label>
                            <p class="description"><?php echo esc_html__( 'Hacked sites often hide redirects to spam or scam pages in the database instead of in files. Reports obfuscated JavaScript, PHP payloads and hidden link blocks; ordinary scripts such as analytics or chat widgets are not reported.', 'metzler-webshield' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("File Integrity Monitoring (FIM)", "metzler-webshield"); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-fim" <?php echo get_option('metzler_webshield_enable_fim', '1') ? 'checked' : ''; ?>>
                                <strong><?php echo esc_html__("Enable strict system baseline", "metzler-webshield"); ?></strong>
                            </label>
                            <?php
                            global $wpdb;
                            $metzler_webshield_fim_count = $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}metzler_webshield_fim"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.NamingConventions.PrefixAllGlobals
                            ?>
                            <p class="metzler-webshield-stat-highlight"><?php echo 
/* translators: %d: number of files */
sprintf(esc_html__("Currently in database baseline: %d files", "metzler-webshield"), intval($metzler_webshield_fim_count)); ?></p>
                            <p class="description">
                                <?php echo esc_html__("Watches every PHP file in the WordPress directory that is not checked against official checksums: the main directory, themes, premium plugins, mu-plugins, drop-ins and uploads, including .phtml, .phar and similar extensions. A new or changed file without an official update triggers an alarm. Every must-use plugin is reported until you mark it as safe.", "metzler-webshield"); ?>
                                <?php echo esc_html__("WordPress core and plugins from WordPress.org are compared with their originals instead. Updates installed through WordPress update the baseline automatically; files that change without an update, for example through FTP, are reported.", "metzler-webshield"); ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__( 'Email alerts', 'metzler-webshield' ); ?></th>
                        <td>
                            <?php
                            $metzler_webshield_alert_levels = array(
                                'error'   => __( 'Only critical findings (recommended)', 'metzler-webshield' ),
                                'warning' => __( 'All findings', 'metzler-webshield' ),
                                'off'     => __( 'No emails', 'metzler-webshield' ),
                            );
                            ?>
                            <p style="margin-top:0;">
                                <label for="metzler-webshield-setting-alert-level"><?php echo esc_html__( 'Send an email after a scan about', 'metzler-webshield' ); ?></label><br>
                                <select id="metzler-webshield-setting-alert-level">
                                    <?php foreach ( $metzler_webshield_alert_levels as $metzler_webshield_level => $metzler_webshield_label ) : ?>
                                        <option value="<?php echo esc_attr( $metzler_webshield_level ); ?>" <?php selected( Metzler_Webshield_Alerts::level(), $metzler_webshield_level ); ?>><?php echo esc_html( $metzler_webshield_label ); ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </p>
                            <p>
                                <label for="metzler-webshield-setting-alert-email"><?php echo esc_html__( 'Recipient', 'metzler-webshield' ); ?></label><br>
                                <input type="email" id="metzler-webshield-setting-alert-email" class="regular-text" value="<?php echo esc_attr( (string) get_option( Metzler_Webshield_Alerts::EMAIL_OPTION, '' ) ); ?>" placeholder="<?php echo esc_attr( (string) get_option( 'admin_email' ) ); ?>">
                            </p>
                            <p class="description"><?php
                                /* translators: %d: emails per hour */
                                echo esc_html( sprintf( __( 'Only findings that are new since the last email are sent, never the list of everything that was checked. A finding is mailed again only if it was resolved and comes back. At most %d emails per hour. Empty recipient: the site\'s administration email address.', 'metzler-webshield' ), Metzler_Webshield_Alerts::MAX_PER_HOUR ) );
                            ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("Real-time Firewall (WAF)", "metzler-webshield"); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-waf" <?php echo get_option('metzler_webshield_enable_waf', '0') ? 'checked' : ''; ?>>
                                <strong><?php echo esc_html__("Block attacks before execution", "metzler-webshield"); ?></strong>
                            </label>
                            <?php 
                                $waf_active = get_option('metzler_webshield_enable_waf', '0') === '1'; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals
                            ?>
                            <p class="metzler-webshield-stat-highlight <?php echo $waf_active ? 'waf-active' : 'waf-inactive'; ?>">
                                <?php echo esc_html__("Status:", "metzler-webshield") . " " . ($waf_active ? esc_html__('Active', 'metzler-webshield') : esc_html__('Inactive', 'metzler-webshield')); ?>
                            </p>
                            <p class="description"><?php echo esc_html__("The Web Application Firewall intercepts SQL injections, malicious Cross-Site Scripting (XSS), and hacker bots in milliseconds before WordPress is even fully loaded. Uses extremely fast ModSecurity-based patterns.", "metzler-webshield"); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("Extended Protection", "metzler-webshield"); ?></th>
                        <td>
                            <?php
                                $metzler_webshield_fw = Metzler_Webshield_Firewall_Setup::status();
                                if ( $metzler_webshield_fw['active'] ) {
                                    $metzler_webshield_fw_class = 'waf-active';
                                    $metzler_webshield_fw_text  = __( 'Active: the firewall runs before WordPress and every other PHP file.', 'metzler-webshield' );
                                } elseif ( $metzler_webshield_fw['pending'] ) {
                                    $metzler_webshield_fw_class = 'waf-inactive';
                                    $metzler_webshield_fw_text  = sprintf(
                                        /* translators: %d: minutes */
                                        __( 'Set up. Your server applies the change within %d minutes, then reload this page.', 'metzler-webshield' ),
                                        max( 1, (int) ceil( $metzler_webshield_fw['cache_ttl'] / 60 ) )
                                    );
                                } else {
                                    $metzler_webshield_fw_class = 'waf-inactive';
                                    $metzler_webshield_fw_text  = __( 'Inactive: the firewall only inspects requests that load WordPress.', 'metzler-webshield' );
                                }
                            ?>
                            <p class="metzler-webshield-stat-highlight <?php echo esc_attr( $metzler_webshield_fw_class ); ?>">
                                <?php echo esc_html__( 'Status:', 'metzler-webshield' ) . ' ' . esc_html( $metzler_webshield_fw_text ); ?>
                            </p>
                            <?php if ( '' !== $metzler_webshield_fw['conflict'] ) : ?>
                                <p class="description" style="color:#996800;">
                                    <?php
                                    /* translators: %s: file path */
                                    echo esc_html( sprintf( __( 'Another file is already loaded before WordPress (%s), usually by another security plugin. Only one firewall can use this mode.', 'metzler-webshield' ), $metzler_webshield_fw['conflict'] ) );
                                    ?>
                                </p>
                            <?php elseif ( null === $metzler_webshield_fw['method'] && ! $metzler_webshield_fw['active'] ) : ?>
                                <p class="description" style="color:#996800;"><?php echo esc_html__( 'This server does not allow PHP settings per directory (.user.ini or .htaccess). Ask your host to set auto_prepend_file, or keep the standard protection.', 'metzler-webshield' ); ?></p>
                            <?php else : ?>
                                <button type="button" id="btn-extended-protection" class="button" data-enable="<?php echo $metzler_webshield_fw['enabled'] ? '0' : '1'; ?>">
                                    <?php echo $metzler_webshield_fw['enabled'] ? esc_html__( 'Turn off', 'metzler-webshield' ) : esc_html__( 'Turn on extended protection', 'metzler-webshield' ); ?>
                                </button>
                                <span id="extended-protection-feedback" class="metzler-webshield-action-feedback"></span>
                            <?php endif; ?>
                            <p class="description"><?php echo esc_html__( 'Loads the firewall before WordPress via auto_prepend_file, so it also inspects exploits that call vulnerable plugin files directly and never load WordPress. Adds a small file to the WordPress directory and one line to .user.ini or .htaccess.', 'metzler-webshield' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("XML-RPC Interface (Hardening)", "metzler-webshield"); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-xmlrpc" <?php echo get_option('metzler_webshield_disable_xmlrpc', '0') ? 'checked' : ''; ?>>
                                <strong><?php echo esc_html__("Disable XML-RPC (Recommended)", "metzler-webshield"); ?></strong>
                            </label>
                            <p class="description"><?php echo esc_html__("Blocks access to the outdated `xmlrpc.php` interface, which is frequently abused by botnets for brute-force and DDoS attacks.", "metzler-webshield"); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("Rate Limiting & DoS Shield", "metzler-webshield"); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-ratelimit" <?php echo get_option('metzler_webshield_enable_rate_limiting', '1') === '1' ? 'checked' : ''; ?>>
                                <strong><?php echo esc_html__("Enable general rate limiting (Recommended)", "metzler-webshield"); ?></strong>
                            </label>
                            <p class="description"><?php echo esc_html__("Protects your server against aggressive scrapers, automated floods, and bots by limiting excessive request bursts per IP. Verified search engines (Google, Bing), static assets, and logged-in administrators are automatically exempt.", "metzler-webshield"); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__( 'Trusted clients', 'metzler-webshield' ); ?></th>
                        <td>
                            <p class="description" style="margin-top:0;"><?php echo esc_html__( 'Public read requests to the REST API (posts, pages, categories, tags, media) are never blocked as bots, so other websites can show your latest posts. The rate limit still applies to them.', 'metzler-webshield' ); ?></p>
                            <p>
                                <label for="metzler-webshield-setting-trusted-ips"><strong><?php echo esc_html__( 'IP addresses and ranges', 'metzler-webshield' ); ?></strong></label><br>
                                <textarea id="metzler-webshield-setting-trusted-ips" class="large-text code" rows="3" placeholder="203.0.113.10&#10;198.51.100.0/24"><?php echo esc_textarea( implode( "\n", Metzler_Webshield_Trusted_Clients::ips() ) ); ?></textarea>
                            </p>
                            <p class="description"><?php echo esc_html__( 'Your own servers that fetch content from this site, for example another website or an app. One IP address or range (CIDR) per line. Requests from these addresses skip the bot checks and the rate limit. SQL injection, XSS and other attacks are blocked as before.', 'metzler-webshield' ); ?></p>
                            <p>
                                <label for="metzler-webshield-setting-trusted-agents"><strong><?php echo esc_html__( 'User-Agent (optional)', 'metzler-webshield' ); ?></strong></label><br>
                                <textarea id="metzler-webshield-setting-trusted-agents" class="large-text code" rows="2"><?php echo esc_textarea( implode( "\n", Metzler_Webshield_Trusted_Clients::agents() ) ); ?></textarea>
                            </p>
                            <p class="description"><?php
                                /* translators: %d: minimum number of characters */
                                echo esc_html( sprintf( __( 'Only if the fetcher has no fixed IP address: one User-Agent or a distinctive part of it per line, at least %d characters, case-sensitive. Anyone can send any User-Agent, so it only skips the bot checks, not the rate limit.', 'metzler-webshield' ), Metzler_Webshield_Trusted_Clients::MIN_AGENT_LENGTH ) );
                            ?></p>
                            <p id="trusted-clients-feedback" class="description" style="color:#d63638; display:none;"></p>
                        </td>
                    </tr>
                    <?php
                    $metzler_webshield_geo_mode = Metzler_Webshield_Login_Guard::mode();
                    // The mode "always" sends no IP address for a country lookup, not even for this hint
                    $metzler_webshield_here = $is_connected && 'location' === $metzler_webshield_geo_mode ? Metzler_Webshield_Login_Guard::country_of( Metzler_Webshield_Login_Guard::request_ip() ) : null;
                    $metzler_webshield_geo_modes = array(
                        'location' => __( 'Only for sign-ins from a new country (recommended)', 'metzler-webshield' ),
                        'always'   => __( 'For every sign-in, whatever the country', 'metzler-webshield' ),
                    );
                    $metzler_webshield_scopes = array(
                        'admins'  => __( 'Administrators (recommended)', 'metzler-webshield' ),
                        'editors' => __( 'Editors and administrators', 'metzler-webshield' ),
                        'all'     => __( 'All users, including customers', 'metzler-webshield' ),
                    );
                    ?>
                    <tr>
                        <th scope="row"><?php echo esc_html__( 'Sign-in location check', 'metzler-webshield' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-geo-login" <?php checked( get_option( Metzler_Webshield_Login_Guard::OPTION, '0' ), '1' ); ?> <?php disabled( ! $is_connected ); ?>>
                                <strong><?php echo esc_html__( 'Sign-ins from new countries must be confirmed by email (Recommended)', 'metzler-webshield' ); ?></strong>
                            </label>
                            <p class="description"><?php echo esc_html__( 'A correct password from a country the user has not signed in from in the last 90 days is not enough: the user gets an email showing country, IP address and browser of the sign-in and confirms it with one click, e.g. when travelling. The waiting browser then continues on its own. Whoever only stole the password stays out, and with "No, that was not me" the user learns that the password is known.', 'metzler-webshield' ); ?></p>
                            <p style="margin-top:10px;">
                                <label for="metzler-webshield-setting-geo-mode"><?php echo esc_html__( 'Ask for the confirmation', 'metzler-webshield' ); ?></label><br>
                                <select id="metzler-webshield-setting-geo-mode">
                                    <?php foreach ( $metzler_webshield_geo_modes as $metzler_webshield_mode => $metzler_webshield_label ) : ?>
                                        <option value="<?php echo esc_attr( $metzler_webshield_mode ); ?>" <?php selected( $metzler_webshield_geo_mode, $metzler_webshield_mode ); ?>><?php echo esc_html( $metzler_webshield_label ); ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </p>
                            <p class="description metzler-webshield-geo-mode-always" <?php echo 'always' === $metzler_webshield_geo_mode ? '' : 'style="display:none;"'; ?>><?php echo esc_html__( 'Every sign-in of a covered user waits for the link in the email, also from the home countries and from private networks. No country is looked up, so no IP address is sent to the Threat Intelligence API. Covered users can only sign in while they can read their email. Locked out? Add define( \'METZLER_WEBSHIELD_DISABLE_LOGIN_GUARD\', true ); to wp-config.php.', 'metzler-webshield' ); ?></p>
                            <p style="margin-top:10px;">
                                <label for="metzler-webshield-setting-geo-scope"><?php echo esc_html__( 'Applies to', 'metzler-webshield' ); ?></label><br>
                                <select id="metzler-webshield-setting-geo-scope">
                                    <?php foreach ( $metzler_webshield_scopes as $metzler_webshield_scope => $metzler_webshield_label ) : ?>
                                        <option value="<?php echo esc_attr( $metzler_webshield_scope ); ?>" <?php selected( Metzler_Webshield_Login_Guard::scope(), $metzler_webshield_scope ); ?>><?php echo esc_html( $metzler_webshield_label ); ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </p>
                            <div class="metzler-webshield-geo-mode-location" <?php echo 'location' === $metzler_webshield_geo_mode ? '' : 'style="display:none;"'; ?>>
                            <p style="margin-top:10px;">
                                <label for="metzler-webshield-setting-geo-countries"><?php echo esc_html__( 'Home countries of the site', 'metzler-webshield' ); ?></label><br>
                                <input type="text" id="metzler-webshield-setting-geo-countries" class="regular-text" value="<?php echo esc_attr( implode( ', ', Metzler_Webshield_Login_Guard::allowed_countries() ) ); ?>" placeholder="<?php echo esc_attr( $metzler_webshield_here ? $metzler_webshield_here['code'] : 'DE, AT, CH' ); ?>">
                            </p>
                            <p class="description">
                                <?php echo esc_html__( 'Fills itself: the country you turn the check on from, then every country at least two users sign in from. Sign-ins from these countries never need a confirmation; a single user\'s holiday country is only remembered for that user. You can add or remove two-letter country codes, separated by commas.', 'metzler-webshield' ); ?>
                                <?php if ( $metzler_webshield_here ) : ?>
                                    <?php
                                    /* translators: 1: country name, 2: country code */
                                    echo esc_html( sprintf( __( 'You are currently signed in from %1$s (%2$s).', 'metzler-webshield' ), $metzler_webshield_here['name'], $metzler_webshield_here['code'] ) );
                                    ?>
                                <?php endif; ?>
                            </p>
                            <p class="description"><?php echo esc_html__( 'The IP address of a covered user who signs in with the correct password is sent to the Threat Intelligence API to look up the country; it is not stored there. If the country cannot be determined (API unreachable, private network), the sign-in goes through. Locked out? Add define( \'METZLER_WEBSHIELD_DISABLE_LOGIN_GUARD\', true ); to wp-config.php.', 'metzler-webshield' ); ?></p>
                            </div>
                            <?php if ( ! $is_connected ) : ?>
                                <p class="description" style="color:#996800;"><?php echo esc_html__( 'Requires a connection to the Threat Intelligence Cloud (see the "Threat Cloud" tab), which provides the country lookup.', 'metzler-webshield' ); ?></p>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__( 'New administrators', 'metzler-webshield' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-admin-approval" <?php checked( get_option( Metzler_Webshield_Admin_Approval::OPTION, '0' ), '1' ); ?>>
                                <strong><?php echo esc_html__( 'New administrators must be approved by an existing administrator (Recommended)', 'metzler-webshield' ); ?></strong>
                            </label>
                            <p class="description"><?php echo esc_html__( 'Hacked sites usually get a new administrator account as a backdoor. With this setting an account that gains administrator rights cannot sign in until an administrator approves it through the link in an email, which shows who set the account up and from which IP address and country. The administrators existing when you turn this on are approved. Also works without the cloud connection, the country is then missing.', 'metzler-webshield' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("Telemetry & Threat Intelligence", "metzler-webshield"); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" id="metzler-webshield-setting-telemetry" <?php echo get_option('metzler_webshield_enable_telemetry', '0') ? 'checked' : ''; ?>>
                                <strong><?php echo esc_html__("Send attack data for network analysis (GDPR-compliant)", "metzler-webshield"); ?></strong>
                            </label>
                            <p class="description"><?php echo esc_html__("Optional, off by default. When enabled, metadata of blocked requests (IP address, request URI, user agent, attack type and the matched payload) is sent to the Metzler Webshield Threat Intelligence API every 5 minutes, including blocks logged before you opted in. Cookies and authorization headers are never sent. Normal website visitors are not tracked. Files reported by the scanner are shared as SHA-256 hash, size, modification time, path relative to the WordPress directory, the rule that matched and whether you marked them as safe or moved them to quarantine, so false alarms can be fixed. Unless \"Unknown files\" below is set to \"Never send\", PHP files of plugins and themes that are not WordPress.org originals (e.g. premium plugins) are compared by SHA-256 hash, size, path and plugin version every 6 hours. File contents are only sent if you choose so under \"Unknown files\" below or send a file to the lab yourself.", "metzler-webshield"); ?></p>
                            <?php if (! $is_connected): ?>
                                <p class="description" style="color:#996800;"><?php echo esc_html__("Requires a connection to the Threat Intelligence Cloud (see the \"Threat Cloud\" tab). Nothing is sent until the site is connected.", "metzler-webshield"); ?></p>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("Unknown files", "metzler-webshield"); ?></th>
                        <td>
                            <select id="metzler-webshield-setting-auto-submit">
                                <?php foreach ( array( 'ask' => __( 'Ask me', 'metzler-webshield' ), 'always' => __( 'Always send automatically', 'metzler-webshield' ), 'never' => __( 'Never send', 'metzler-webshield' ) ) as $metzler_webshield_mode => $metzler_webshield_label ) : ?>
                                    <option value="<?php echo esc_attr( $metzler_webshield_mode ); ?>" <?php selected( Metzler_Webshield_Auto_Submit::mode(), $metzler_webshield_mode ); ?>><?php echo esc_html( $metzler_webshield_label ); ?></option>
                                <?php endforeach; ?>
                            </select>
                            <p class="description"><?php echo esc_html__("PHP files of plugins and themes that are neither WordPress.org originals nor known to Metzler Webshield (e.g. premium plugins) are compared by hash, path and plugin version as part of telemetry sharing. Files Metzler Webshield checked and found clean are no longer scanned with malware heuristics, so premium plugins do not cause false alarms. Contents are only sent for files the scanner reported or that differ from the original of their plugin version, at most 50 per day. Files from the uploads folder, configuration files and backups are never sent. Files sent in are deleted at the latest 90 days after they were received, unless sites still report them.", "metzler-webshield"); ?></p>
                            <?php if ( ! Metzler_Webshield::telemetry_allowed() ) : ?>
                                <p class="description" style="color:#996800;"><?php echo esc_html__("Requires telemetry sharing (see above) and a connection to the Threat Intelligence Cloud.", "metzler-webshield"); ?></p>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php echo esc_html__("Manual Baseline Creation", "metzler-webshield"); ?></th>
                        <td>
                            <button type="button" id="btn-rebuild-fim" class="button"><?php echo esc_html__("Rebuild system baseline now", "metzler-webshield"); ?></button>
                            <span id="fim-rebuild-feedback" class="metzler-webshield-action-feedback"></span>
                            <p class="description"><?php echo esc_html__("Instantly rebuilds the fingerprint of all files. Useful if you have just intentionally modified files via FTP.", "metzler-webshield"); ?></p>
                        </td>
                    </tr>
                    <?php do_action( 'metzler_webshield_settings_rows' ); ?>
                </table>
                <p class="submit metzler-webshield-submit-area">
                    <button type="button" id="btn-save-settings" class="button button-primary button-large"><?php echo esc_html__("Save Settings", "metzler-webshield"); ?></button>
                    <span id="settings-save-feedback" class="metzler-webshield-action-feedback" style="color:#00a32a; display:none;"><?php echo esc_html__("Saved!", "metzler-webshield"); ?></span>
                </p>
            </div>
        </div>
    </div>
    
    <!-- Tab Threat Cloud (optional connection: cloud rules, vulnerability alerts, telemetry sharing) -->
    <div id="tab-license" class="metzler-webshield-tab-content" style="display:<?php echo $metzler_webshield_current_tab === 'tab-license' ? 'block' : 'none'; ?>;">
        <?php do_action( 'metzler_webshield_license_card' ); ?>
        <div class="postbox metzler-webshield-postbox">
            <h2 class="hndle">
                <span class="dashicons dashicons-cloud"></span>
                <span><?php echo esc_html__("Threat Intelligence Cloud", "metzler-webshield"); ?></span>
            </h2>
            <div class="inside">
                <?php if ($is_connected): ?>
                    <div class="mws-license-card mws-license-card-free">
                        <div class="mws-license-header">
                            <div class="mws-license-title-wrap">
                                <span class="dashicons <?php echo $is_pro ? 'dashicons-shield-alt' : 'dashicons-cloud-saved'; ?> mws-license-icon" style="color: <?php echo $is_pro ? '#00a32a' : '#2271b1'; ?>;"></span>
                                <div>
                                    <h3 class="mws-license-title"><?php echo $is_pro ? esc_html__("Metzler Webshield Pro is active", "metzler-webshield") : esc_html__("This site is connected", "metzler-webshield"); ?></h3>
                                    <p class="mws-license-subtitle"><?php echo esc_html__("Your firewall receives the community cloud rules every hour, and your core, plugins and themes are checked for known vulnerabilities daily and after every update. All local protection also works without a connection.", "metzler-webshield"); ?></p>
                                </div>
                            </div>
                            <?php if ($is_pro): ?>
                                <span class="mws-status-badge mws-status-badge-pro"><?php echo esc_html__("PRO ACTIVE", "metzler-webshield"); ?></span>
                            <?php else: ?>
                                <span class="mws-status-badge mws-status-badge-free"><?php echo esc_html__("CONNECTED", "metzler-webshield"); ?></span>
                            <?php endif; ?>
                        </div>

                        <div class="mws-license-details">
                            <div class="mws-detail-row">
                                <span class="mws-detail-label"><?php echo esc_html__("Domain:", "metzler-webshield"); ?></span>
                                <span class="mws-detail-value"><code><?php echo esc_html($current_domain); ?></code></span>
                            </div>
                            <div class="mws-detail-row">
                                <span class="mws-detail-label"><?php echo esc_html__("Account Email:", "metzler-webshield"); ?></span>
                                <span class="mws-detail-value"><?php echo esc_html(get_option('metzler_webshield_verified_email', '-')); ?></span>
                            </div>
                            <div class="mws-detail-row">
                                <span class="mws-detail-label"><?php echo esc_html__("WAF Rule Channel:", "metzler-webshield"); ?></span>
                                <?php if ($is_pro): ?>
                                    <span class="mws-detail-value" style="color: #008a20; font-weight: 600;"><span class="dashicons dashicons-yes-alt" style="vertical-align: text-top; font-size: 16px;"></span> <?php echo esc_html__("Real-time Pro rules", "metzler-webshield"); ?></span>
                                <?php else: ?>
                                    <span class="mws-detail-value" style="color: #646970;"><?php echo esc_html__("Community Rules (7 days behind Pro updates)", "metzler-webshield"); ?></span>
                                <?php endif; ?>
                            </div>
                            <div class="mws-detail-row">
                                <span class="mws-detail-label"><?php echo esc_html__("Last Rule Sync:", "metzler-webshield"); ?></span>
                                <span class="mws-detail-value"><?php echo Metzler_Webshield_Cloud_Rules::last_synced() ? esc_html(wp_date(get_option('date_format') . ' ' . get_option('time_format'), Metzler_Webshield_Cloud_Rules::last_synced())) : esc_html__('Not yet synchronized', 'metzler-webshield'); ?></span>
                            </div>
                            <div class="mws-detail-row">
                                <span class="mws-detail-label"><?php echo esc_html__("Telemetry sharing:", "metzler-webshield"); ?></span>
                                <span class="mws-detail-value"><?php echo Metzler_Webshield::telemetry_allowed() ? esc_html__('Enabled', 'metzler-webshield') : esc_html__('Disabled (change in Settings)', 'metzler-webshield'); ?></span>
                            </div>
                        </div>

                        <div class="mws-license-actions">
                            <?php if ($is_pro): ?>
                                <a href="<?php echo esc_url('https://dash.metzler-webshield.de/dashboard/' . rawurlencode($current_domain)); ?>" target="_blank" rel="noopener" class="button button-primary mws-btn-inline-icon" style="margin-right: 10px;"><span><?php echo esc_html__("Open Cloud Dashboard", "metzler-webshield"); ?></span> <span class="dashicons dashicons-external"></span></a>
                            <?php endif; ?>
                            <button type="button" id="btn-recheck-license" class="button button-secondary"><?php echo esc_html__("Recheck Connection", "metzler-webshield"); ?></button>
                            <button type="button" id="btn-remove-license" class="button button-link-delete" style="color: #d63638; margin-left: 10px;"><?php echo esc_html__("Disconnect", "metzler-webshield"); ?></button>
                            <span id="license-recheck-feedback" class="metzler-webshield-action-feedback"></span>
                        </div>
                    </div>
                <?php else: ?>
                    <p><?php echo esc_html__("Optional: connect this site to the Metzler Webshield Threat Intelligence Cloud with a free key to receive the community cloud firewall rules (published 7 days after Pro), warnings about known vulnerabilities in your core, plugins and themes and, if you like, share attack telemetry. For the vulnerability check, the slug and version of WordPress and of each installed plugin and theme are sent. All protection features of this plugin also work without a connection.", "metzler-webshield"); ?></p>
                    
                    <div style="margin-bottom: 30px;">
                        <h4><?php echo esc_html__("1. Request a free key", "metzler-webshield"); ?></h4>
                        <table class="form-table">
                            <tr>
                                <th scope="row"><?php echo esc_html__("Your Email Address", "metzler-webshield"); ?></th>
                                <td>
                                    <?php $current_user = wp_get_current_user(); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals ?>
                                    <input type="email" id="metzler-webshield-license-email" class="regular-text" value="<?php echo esc_attr($current_user->user_email); ?>">
                                    <button type="button" id="btn-request-license" class="button button-secondary"><?php echo esc_html__("Request Key", "metzler-webshield"); ?></button>
                                    <span id="license-request-feedback" class="metzler-webshield-action-feedback"></span>
                                    <p class="description"><?php echo esc_html__("Your email address and this site's domain are sent to the Metzler Webshield API; the key is sent to this address.", "metzler-webshield"); ?></p>
                                </td>
                            </tr>
                        </table>
                    </div>
                    
                    <div style="margin-bottom: 20px;">
                        <h4><?php echo esc_html__("2. Connect with your key", "metzler-webshield"); ?></h4>
                        <table class="form-table">
                            <tr>
                                <th scope="row"><?php echo esc_html__("Key", "metzler-webshield"); ?></th>
                                <td>
                                    <input type="text" id="metzler-webshield-license-token" class="regular-text" placeholder="<?php echo esc_attr__("E.g. A1B2C3D4E5F6G7H8", "metzler-webshield"); ?>">
                                    <button type="button" id="btn-verify-license" class="button button-primary"><?php echo esc_html__("Connect", "metzler-webshield"); ?></button>
                                    <span id="license-verify-feedback" class="metzler-webshield-action-feedback"></span>
                                    <br><br>
                                    <label>
                                        <input type="checkbox" id="metzler-webshield-license-telemetry" value="1">
                                        <?php echo esc_html__("Share attack telemetry (optional): metadata of blocked requests, including previously logged blocks, and the hash, size and WordPress-relative path of files reported by the scanner are sent to the Threat Intelligence API. You can turn this off at any time in the settings.", "metzler-webshield"); ?>
                                    </label>
                                </td>
                            </tr>
                        </table>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    </div>

    <?php foreach (array_diff_key($tabs, $builtin_tabs) as $metzler_webshield_tab_id => $metzler_webshield_tab_label): ?>
        <div id="<?php echo esc_attr($metzler_webshield_tab_id); ?>" class="metzler-webshield-tab-content" style="display:<?php echo $metzler_webshield_current_tab === $metzler_webshield_tab_id ? 'block' : 'none'; ?>;">
            <?php do_action( 'metzler_webshield_render_tab_' . $metzler_webshield_tab_id ); ?>
        </div>
    <?php endforeach; ?>
    
    <!-- Spacer for WP Footer -->
    <div style="clear:both; height:80px; width:100%;"></div>
    
</div>

