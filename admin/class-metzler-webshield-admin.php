<?php
if ( ! defined( 'ABSPATH' ) ) exit;
class Metzler_Webshield_Admin {
    public function init() {
        add_action( 'admin_menu', array( $this, 'add_plugin_admin_menu' ) );
        add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_styles_scripts' ) );

        add_action( 'wp_ajax_metzler_webshield_request_license', array( $this, 'ajax_request_license' ) );
        add_action( 'wp_ajax_metzler_webshield_verify_license', array( $this, 'ajax_verify_license' ) );
        add_action( 'wp_ajax_metzler_webshield_recheck_license', array( $this, 'ajax_recheck_license' ) );
        add_action( 'wp_ajax_metzler_webshield_remove_license', array( $this, 'ajax_remove_license' ) );
        add_action( 'wp_ajax_metzler_webshield_extended_protection', array( $this, 'ajax_extended_protection' ) );
        add_action( 'wp_ajax_metzler_webshield_get_findings', array( $this, 'ajax_get_findings' ) );
        add_action( 'wp_ajax_metzler_webshield_get_audit', array( $this, 'ajax_get_audit' ) );

        // 1. Frontpage Dashboard Widget on wp-admin/index.php
        add_action( 'wp_dashboard_setup', array( $this, 'register_dashboard_widget' ) );

        // 2. Global Persistent Admin Notice when threats are detected
        add_action( 'admin_notices', array( $this, 'render_threat_admin_notice' ) );
        add_action( 'wp_ajax_metzler_webshield_dismiss_threat_notice', array( $this, 'ajax_dismiss_threat_notice' ) );

        // 3. Admin sidebar menu icon sizing
        add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_admin_menu_styles' ) );

        // 4. "Trust this IP" on a blocked request in the dashboard widget
        add_action( 'admin_post_metzler_webshield_trust_ip', array( $this, 'handle_trust_ip' ) );
        add_action( 'admin_notices', array( $this, 'render_trust_ip_notice' ) );

    }

    /**
     * Status texts shown in the hero section and widgets. Add-ons may adjust them.
     */
    public static function ui_texts(): array {
        $texts = self::is_pro()
            ? array(
                'hero_secure'        => __( 'Your website is fully secured with Pro.', 'metzler-webshield' ),
                'hero_guards_active' => __( 'All background guards and Pro cloud firewall rules are active.', 'metzler-webshield' ),
                'tier_label'         => __( 'Pro Active', 'metzler-webshield' ),
            )
            : array(
                'hero_secure'        => __( 'Your website is protected.', 'metzler-webshield' ),
                'hero_guards_active' => __( 'Firewall, rate limiter and background scanners are active.', 'metzler-webshield' ),
                'tier_label'         => __( 'Free', 'metzler-webshield' ),
            );
        return (array) apply_filters( 'metzler_webshield_ui_texts', $texts );
    }

    /**
     * Whether the Threat Intelligence API reports a Pro subscription for this site's key.
     * Pro is delivered by the API (real-time rule channel); locally it only changes texts and hides the upgrade banner.
     */
    public static function is_pro(): bool {
        $is_pro = Metzler_Webshield::is_cloud_connected() && 'pro' === get_option( 'metzler_webshield_license_tier', 'free' );
        return (bool) apply_filters( 'metzler_webshield_is_pro', $is_pro );
    }

    /**
     * Global attack statistics of the last 24 hours for the dashboard chart, cached for 5 minutes.
     *
     * Only loaded for connected sites, and without WordPress' default user agent, which names the site's URL.
     *
     * @return array{labels: array<int, string>, data: array<int, int>, timestamps?: array<int, string>}
     */
    public static function global_attack_stats(): array {
        $empty = array( 'labels' => array(), 'data' => array() );
        if ( ! Metzler_Webshield::is_cloud_connected() ) {
            return $empty;
        }

        $cached = get_transient( 'metzler_webshield_global_stats' );
        if ( is_array( $cached ) ) {
            return $cached;
        }

        $response = wp_remote_get( METZLER_WEBSHIELD_API_URL . '/stats/attacks-24h', array(
            'timeout'    => 3,
            'user-agent' => 'Metzler Webshield/' . METZLER_WEBSHIELD_VERSION,
        ) );
        if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
            return $empty;
        }

        $decoded = json_decode( wp_remote_retrieve_body( $response ), true );
        $stats = is_array( $decoded ) ? array_merge( $empty, $decoded ) : $empty;
        set_transient( 'metzler_webshield_global_stats', $stats, 5 * MINUTE_IN_SECONDS );

        return $stats;
    }

    public function enqueue_admin_menu_styles(): void {
        wp_register_style( 'metzler-webshield-menu', false, array(), METZLER_WEBSHIELD_VERSION );
        wp_enqueue_style( 'metzler-webshield-menu' );
        wp_add_inline_style( 'metzler-webshield-menu', '#adminmenu .toplevel_page_metzler-webshield .wp-menu-image img {
    width: 20px !important;
    height: 20px !important;
    max-width: 20px !important;
    max-height: 20px !important;
    padding: 7px 0 0 0 !important;
    border-radius: 3px;
}' );
    }

    public function add_plugin_admin_menu() {
        add_menu_page(
            'Metzler Webshield Dashboard', 
            'Metzler Webshield', 
            'manage_options', 
            'metzler-webshield', 
            array( $this, 'display_plugin_setup_page' ),
            plugins_url( 'assets/images/logo-icon-20.png', METZLER_WEBSHIELD_PLUGIN_FILE ), 
            80
        );
    }

    /**
     * Plugin version plus the file's modification time: a changed file gets a new URL, so browsers never
     * keep an old stylesheet or script after an update that kept the version number (test builds, hotfixes).
     */
    private static function asset_version( string $file ): string {
        $mtime = @filemtime( METZLER_WEBSHIELD_PLUGIN_DIR . $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        return METZLER_WEBSHIELD_VERSION . ( $mtime ? '.' . $mtime : '' );
    }

    public function enqueue_styles_scripts( $hook ) {
        if ( 'toplevel_page_metzler-webshield' !== $hook ) return;
        wp_enqueue_style( 'metzler-webshield-admin', METZLER_WEBSHIELD_PLUGIN_URL . 'assets/css/admin.css', array(), self::asset_version( 'assets/css/admin.css' ) );
        wp_enqueue_script( 'metzler-webshield-chartjs', METZLER_WEBSHIELD_PLUGIN_URL . 'assets/js/chart.min.js', array(), METZLER_WEBSHIELD_VERSION, true );
        wp_enqueue_script( 'metzler-webshield-admin', METZLER_WEBSHIELD_PLUGIN_URL . 'assets/js/admin.js', array( 'jquery', 'metzler-webshield-chartjs' ), self::asset_version( 'assets/js/admin.js' ), true );
        // Hero texts must match the server-rendered ones in view-dashboard.php
        $ui_texts = self::ui_texts();
        wp_localize_script( 'metzler-webshield-admin', 'metzler_webshield_ajax', array(
            'ajax_url'    => admin_url( 'admin-ajax.php' ),
            'nonce'       => wp_create_nonce( 'metzler_webshield_nonce' ),
            'lab_enabled' => Metzler_Webshield::is_cloud_connected(),
            'i18n'        => array(
                'lab_send'           => __('Send for analysis', 'metzler-webshield'),
                'lab_title'          => __('Send file for analysis', 'metzler-webshield'),
                /* translators: %s: file path */
                'lab_confirm'        => __('The file %s is sent to Metzler Webshield for analysis. It may contain code or credentials. You receive the result by email to the address the key was requested with, and here in the log. Files sent in are deleted at the latest 90 days after the analysis.', 'metzler-webshield'),
                'lab_note'           => __('Why are you unsure? (optional)', 'metzler-webshield'),
                'lab_sending'        => __('Sending...', 'metzler-webshield'),
                'lab_sent'           => __('Being analyzed', 'metzler-webshield'),
                'lab_error'          => __('The file could not be sent.', 'metzler-webshield'),
                'auto_submit_started' => __('The files are being sent, at most 50 per day.', 'metzler-webshield'),
                'requesting'         => __('Requesting...', 'metzler-webshield'),
                'request_key'        => __('Request Key', 'metzler-webshield'),
                'enter_email'        => __('Please enter an email.', 'metzler-webshield'),
                'enter_key'          => __('Please enter a key.', 'metzler-webshield'),
                'verifying'          => __('Verifying...', 'metzler-webshield'),
                'verify_license'     => __('Connect', 'metzler-webshield'),
                'rechecking'         => __('Checking...', 'metzler-webshield'),
                'license_valid'      => __('Connection is valid!', 'metzler-webshield'),
                'recheck_now'        => __('Recheck connection now', 'metzler-webshield'),
                'delete_confirm'     => __('Are you sure you want to permanently delete this user?', 'metzler-webshield'),
                'deleting'           => __('Deleting...', 'metzler-webshield'),
                'deleted_ghost'      => __('User deleted!', 'metzler-webshield'),
                'delete_error'       => __('Error deleting user.', 'metzler-webshield'),
                'delete_user'        => __('Delete user', 'metzler-webshield'),
                'license_invalid'    => __('The key is invalid or expired. The cloud connection was disabled.', 'metzler-webshield'),
                'trusted_rejected'   => __( 'Not saved, please check:', 'metzler-webshield' ),
                'confirm_remove'     => __('Do you really want to disconnect this site from the Threat Intelligence Cloud? Cloud firewall rules will be removed and telemetry sharing turned off.', 'metzler-webshield'),
                'marked_safe'        => __('Marked as safe.', 'metzler-webshield'),
                'diff_title'         => __('Differences to the original', 'metzler-webshield'),
                'diff_loading'       => __('Downloading the original from WordPress.org...', 'metzler-webshield'),
                'close'              => __('Close', 'metzler-webshield'),
                'stats_error'        => __('Could not load statistics.', 'metzler-webshield'),
                'blocked_attacks'    => __('Blocked Attacks', 'metzler-webshield'),
                'restore_title'      => __('Restore original?', 'metzler-webshield'),
                'restore_confirm'    => __('The file is replaced with the original from WordPress.org. The modified version goes to the quarantine, where you can restore it if something stops working.', 'metzler-webshield'),
                'restoring'          => __('Restoring...', 'metzler-webshield'),
                'restored'           => __('Original restored.', 'metzler-webshield'),
                'moving'             => __('Moving...', 'metzler-webshield'),
                'moved_quarantine'   => __('Moved to quarantine.', 'metzler-webshield'),
                'move_error'         => __('Error moving file.', 'metzler-webshield'),
                'move_to_quarantine' => __('Move to quarantine', 'metzler-webshield'),
                'quarantine_empty'   => __('The quarantine is empty.', 'metzler-webshield'),
                'restoring'          => __('Restoring...', 'metzler-webshield'),
                'file_restored'      => __('File was restored.', 'metzler-webshield'),
                'confirm_delete'     => __('Should this file really be permanently deleted from the server? This cannot be undone.', 'metzler-webshield'),
                'restore'            => __('Restore', 'metzler-webshield'),
                'delete_permanent'   => __('Delete permanently', 'metzler-webshield'),
                'reading_files'      => __('Reading files, please wait...', 'metzler-webshield'),
                'success'            => __('Success! ', 'metzler-webshield'),
                'read_error'         => __('Error reading files.', 'metzler-webshield'),
                'request_error'      => __('Error during request.', 'metzler-webshield'),
                'invalid_key'        => __('Invalid key.', 'metzler-webshield'),
                'hero_secure'        => $ui_texts['hero_secure'],
                'hero_guards_active' => $ui_texts['hero_guards_active'],
                'hero_risks'         => __('Security risks detected!', 'metzler-webshield'),
                'hero_risks_scan'    => __('Smart Scan is still running, but issues have already been detected.', 'metzler-webshield'),
                'hero_check_log'     => __('Please check the findings below.', 'metzler-webshield'),
                'hero_issues_fixed'  => __('All issues have been resolved.', 'metzler-webshield'),
                'hero_scan_running'  => __('Smart Scan running...', 'metzler-webshield'),
                'hero_scan_desc'     => __('Analyzing files and databases...', 'metzler-webshield'),
                'hero_scan_aborted'  => __('Scan aborted', 'metzler-webshield'),
                'hero_aborted_desc'  => __('The Smart Scan was manually aborted.', 'metzler-webshield'),
                'hero_issues_found'  => __('Issues have been detected. Please check the findings below.', 'metzler-webshield'),
                'hero_no_threats'    => __('The Smart Scan found no threats.', 'metzler-webshield'),
                'hero_log_cleared'   => __('The log has been cleared.', 'metzler-webshield'),
                'init_scan'          => __('Initializing Smart Scan...', 'metzler-webshield'),
                'confirm_cancel_scan'=> __('Do you really want to cancel the current scan?', 'metzler-webshield'),
                'confirm_clear_log'  => __('Do you really want to clear the entire security log?', 'metzler-webshield'),
                /* translators: %d: number of remaining logs */
                'more_logs'          => __('... and %d more (see log).', 'metzler-webshield'),
                'log_empty'          => __('The log is empty.', 'metzler-webshield'),
                'updating'           => __('Updating...', 'metzler-webshield'),
                'update_success'     => __('✔ Successfully updated', 'metzler-webshield'),
                'update_error'       => __('Error during update', 'metzler-webshield'),
                'generic_error'      => __('An error occurred.', 'metzler-webshield'),
                'scan_aborted_msg'   => __('Scan aborted: ', 'metzler-webshield'),
                'confirm_disable_extended' => __('Turn off extended protection? The firewall then only inspects requests that load WordPress.', 'metzler-webshield'),
                'connection_error'   => __('Connection problem. Retrying...', 'metzler-webshield'),
                'creating_baseline'  => __('Creating baseline...', 'metzler-webshield'),
                'set_fim_baseline'   => __('Set FIM Baseline', 'metzler-webshield'),
                'saving'             => __('Saving...', 'metzler-webshield'),
                /* translators: 1: current step, 2: number of steps */
                'scan_step'          => __('Step %1$d of %2$d', 'metzler-webshield'),
            )
        ));
    }

    public function display_plugin_setup_page() {
        require_once METZLER_WEBSHIELD_PLUGIN_DIR . 'admin/views/view-dashboard.php';
    }

    public function ajax_request_license() {
        check_ajax_referer( 'metzler_webshield_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        
        $email = sanitize_email( sanitize_email(wp_unslash($_POST['email'] ?? '')) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        if ( ! is_email( $email ) ) {
            wp_send_json_error( array( 'message' => __( 'Invalid email address.', 'metzler-webshield' ) ) );
        }

        $domain = wp_parse_url( home_url(), PHP_URL_HOST );
        $api_url = defined( 'METZLER_WEBSHIELD_API_URL' ) ? METZLER_WEBSHIELD_API_URL : 'https://api.metzler-webshield.de/api';

        $body = array(
            'email'  => $email,
            'domain' => $domain
        );
        // @selfhosted-start (removed from the WordPress.org build by bin/build.sh)
        require_once METZLER_WEBSHIELD_PLUGIN_DIR . 'includes/class-metzler-webshield-partner.php';
        $body = Metzler_Webshield_Partner::add_to_request( $body );
        // @selfhosted-end

        $response = wp_remote_post( $api_url . '/license/request', array(
            'body' => $body
        ) );

        if ( is_wp_error( $response ) ) {
            wp_send_json_error( array( 'message' => __( 'API connection error:', 'metzler-webshield' ) . ' ' . $response->get_error_message() ) );
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        if ( isset( $data['success'] ) && $data['success'] ) {
            wp_send_json_success( array( 'message' => __( 'Key requested! Please check your inbox.', 'metzler-webshield' ) ) );
        } else {
            wp_send_json_error( array( 'message' => __( 'Error:', 'metzler-webshield' ) . ' ' . ( $data['message'] ?? __( 'Unknown', 'metzler-webshield' ) ) ) );
        }
    }

    public function ajax_verify_license() {
        check_ajax_referer( 'metzler_webshield_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        
        $token = sanitize_text_field( sanitize_text_field(wp_unslash($_POST['token'] ?? '')) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $email = sanitize_email( sanitize_email(wp_unslash($_POST['email'] ?? '')) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $domain = wp_parse_url( home_url(), PHP_URL_HOST );
        
        $api_url = defined( 'METZLER_WEBSHIELD_API_URL' ) ? METZLER_WEBSHIELD_API_URL : 'https://api.metzler-webshield.de/api';

        $body = array(
            'token'  => $token,
            'domain' => $domain
        );
        // @selfhosted-start (removed from the WordPress.org build by bin/build.sh)
        require_once METZLER_WEBSHIELD_PLUGIN_DIR . 'includes/class-metzler-webshield-partner.php';
        $body = Metzler_Webshield_Partner::add_to_request( $body );
        // @selfhosted-end

        $response = wp_remote_post( $api_url . '/license/verify', array(
            'body' => $body
        ) );

        if ( is_wp_error( $response ) ) {
            wp_send_json_error( array( 'message' => __( 'API connection error:', 'metzler-webshield' ) . ' ' . $response->get_error_message() ) );
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        if ( isset( $data['success'] ) && $data['success'] ) {
            $tier = sanitize_text_field( $data['tier'] ?? 'free' );
            $verified_email = ! empty( $data['email'] ) ? sanitize_email( $data['email'] ) : $email;

            update_option( 'metzler_webshield_license_token', $token );
            update_option( 'metzler_webshield_verified_email', $verified_email );
            update_option( 'metzler_webshield_license_tier', $tier );
            update_option( 'metzler_webshield_is_licensed', true );
            delete_option( 'metzler_webshield_pro_expired' );
            // @selfhosted-start (removed from the WordPress.org build by bin/build.sh)
            Metzler_Webshield_Partner::mark_sent();
            // @selfhosted-end

            $telemetry_opt_in = sanitize_text_field(wp_unslash($_POST['telemetry'] ?? '0')) === '1' ? '1' : '0'; // phpcs:ignore WordPress.Security.NonceVerification
            update_option( 'metzler_webshield_enable_telemetry', $telemetry_opt_in );
            do_action( 'metzler_webshield_license_verified', $token, $tier );

            wp_send_json_success( array(
                'tier'    => $tier,
                'message' => __( 'Key verified. This site is now connected.', 'metzler-webshield' ),
            ) );
        } else {
            wp_send_json_error( array( 'message' => __( 'Invalid key.', 'metzler-webshield' ) ) );
        }
    }

    public function ajax_recheck_license() {
        check_ajax_referer( 'metzler_webshield_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        
        $token = get_option( 'metzler_webshield_license_token' );
        $domain = wp_parse_url( home_url(), PHP_URL_HOST );
        $api_url = defined( 'METZLER_WEBSHIELD_API_URL' ) ? METZLER_WEBSHIELD_API_URL : 'https://api.metzler-webshield.de/api';

        $response = wp_remote_post( $api_url . '/license/verify', array(
            'body' => array(
                'token'  => $token,
                'domain' => $domain
            )
        ) );

        if ( Metzler_Webshield::license_rejected( $response ) ) {
            update_option( 'metzler_webshield_is_licensed', false );
            update_option( 'metzler_webshield_enable_telemetry', '0' );
            wp_send_json_error( array( 'message' => __( 'Key verification failed.', 'metzler-webshield' ) ) );
        }

        $data = is_wp_error( $response ) ? null : json_decode( wp_remote_retrieve_body( $response ), true );
        if ( empty( $data['success'] ) ) {
            // Outage or network error: keep the connection, nothing is known about the key
            wp_send_json_error( array(
                'kept'    => true,
                'message' => __( 'The Threat Intelligence Cloud is not reachable right now. The connection is kept; please try again later.', 'metzler-webshield' ),
            ) );
        }

        $tier = sanitize_text_field( $data['tier'] ?? 'free' );
        update_option( 'metzler_webshield_license_tier', $tier );
        if ( ! empty( $data['email'] ) ) {
            update_option( 'metzler_webshield_verified_email', sanitize_email( $data['email'] ) );
        }
        update_option( 'metzler_webshield_is_licensed', true );

        // Fetch the current cloud rules right away instead of waiting for the hourly sync
        Metzler_Webshield_Cloud_Rules::sync();

        wp_send_json_success( array(
            'tier'    => $tier,
            'message' => __( 'Connection status updated.', 'metzler-webshield' ),
        ) );
    }

    public function ajax_remove_license() {
        check_ajax_referer( 'metzler_webshield_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        
        update_option( 'metzler_webshield_is_licensed', false );
        update_option( 'metzler_webshield_enable_telemetry', '0' );
        delete_option( 'metzler_webshield_license_token' );
        delete_option( 'metzler_webshield_verified_email' );
        delete_option( 'metzler_webshield_license_tier' );
        delete_option( 'metzler_webshield_pro_expired' );
        
        Metzler_Webshield_Storage::delete_waf_key(); // legacy (<= 1.x)
        do_action( 'metzler_webshield_license_removed' );

        wp_send_json_success( array( 'message' => __( 'Site disconnected.', 'metzler-webshield' ) ) );
    }

    /**
     * Turns the firewall before WordPress (auto_prepend_file) on or off.
     */
    /**
     * The findings box of the overview: what the scanners found and nothing else. During a scan only
     * what this scan found so far, so warnings of the previous scan do not flash up and disappear again.
     */
    public function ajax_get_findings(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();

        $threats = Metzler_Webshield_Logger::get_active_threats( 200 );
        if ( ! empty( $_POST['scan_only'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
            $since   = (string) get_option( 'metzler_webshield_last_scan_start', '' );
            $threats = array_values( array_filter( $threats, function ( $t ) use ( $since ) {
                return '' === $since || (string) $t->time >= $since;
            } ) );
        }

        $html = empty( $threats ) && ! empty( $_POST['scan_only'] ) // phpcs:ignore WordPress.Security.NonceVerification.Missing
            ? '<p class="description">' . esc_html__( 'Nothing found so far.', 'metzler-webshield' ) . '</p>'
            : self::render_findings( $threats );

        wp_send_json_success( array(
            'count' => count( $threats ),
            'html'  => $html,
        ) );
    }

    /**
     * One page of the audit log, as table rows.
     */
    public function ajax_get_audit(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();

        // phpcs:disable WordPress.Security.NonceVerification.Missing
        $category  = isset( $_POST['category'] ) ? sanitize_key( wp_unslash( $_POST['category'] ) ) : '';
        $before_id = isset( $_POST['before'] ) ? absint( $_POST['before'] ) : 0;
        // phpcs:enable

        $entries = Metzler_Webshield_Audit::get_entries( $category, $before_id );
        wp_send_json_success( array(
            'html'    => Metzler_Webshield_Audit::render_rows( $entries ),
            'last_id' => $entries ? (int) end( $entries )->id : 0,
            'more'    => count( $entries ) === Metzler_Webshield_Audit::PAGE_SIZE,
        ) );
    }

    /**
     * Names of the scan steps, in the words of the dashboard.
     */
    public static function stage_labels(): array {
        return array(
            'init'                 => __( 'Preparing the scan', 'metzler-webshield' ),
            'scan_updates'         => __( 'Checking for available updates', 'metzler-webshield' ),
            'scan_plugins'         => __( 'Comparing plugins and themes with the originals', 'metzler-webshield' ),
            'scan_core'            => __( 'Comparing WordPress core with the originals', 'metzler-webshield' ),
            'scan_files'           => __( 'Searching files for malware', 'metzler-webshield' ),
            'scan_fim'             => __( 'Looking for new and changed files', 'metzler-webshield' ),
            'scan_database'        => __( 'Searching the database for injected code', 'metzler-webshield' ),
            'scan_config'          => __( 'Checking users and configuration', 'metzler-webshield' ),
            'scan_vulnerabilities' => __( 'Checking for known vulnerabilities', 'metzler-webshield' ),
        );
    }

    /**
     * What a step counted, with its unit ("1,874 files").
     */
    private static function checked_text( string $task, int $count ): string {
        $number = number_format_i18n( $count );
        switch ( $task ) {
            case 'scan_database':
                /* translators: %s: number of database entries */
                return sprintf( _n( '%s database entry', '%s database entries', $count, 'metzler-webshield' ), $number );
            case 'scan_updates':
            case 'scan_vulnerabilities':
                /* translators: %s: number of installed components (WordPress core, plugins and themes) */
                return sprintf( _n( '%s installed component', '%s installed components', $count, 'metzler-webshield' ), $number );
            case 'scan_config':
                /* translators: %s: number of checks */
                return sprintf( _n( '%s check', '%s checks', $count, 'metzler-webshield' ), $number );
            default:
                /* translators: %s: number of files */
                return sprintf( _n( '%s file', '%s files', $count, 'metzler-webshield' ), $number );
        }
    }

    /**
     * What the running or last scan checked: one line per step with a tick and real numbers, and when the scan
     * is done a summary line. Shows the work behind the result, the findings stay in their own list.
     *
     * @param array    $stats    Metzler_Webshield_Queue::stats()
     * @param int|null $findings Number of findings, given once the scan is done.
     */
    public static function render_scan_report( array $stats, ?int $findings = null ): string {
        if ( empty( $stats['tasks'] ) ) return '';

        $labels  = self::stage_labels();
        $total   = 0;
        $seconds = 0.0;
        $running = true;
        $rows    = '';
        foreach ( $stats['tasks'] as $task => $data ) {
            $count    = (int) ( $data['checked'] ?? 0 );
            $total   += $count;
            $seconds += (float) ( $data['seconds'] ?? 0 );
            if ( ! empty( $data['done'] ) ) {
                $state = 'done';
                $icon  = 'dashicons-yes-alt';
            } elseif ( empty( $stats['finished'] ) && empty( $stats['cancelled'] ) && $running ) {
                $state   = 'running';
                $icon    = 'dashicons-update';
                $running = false; // only the first unfinished step is the one that runs
            } else {
                $state = 'pending';
                $icon  = 'dashicons-marker';
            }
            $rows .= sprintf(
                '<li class="is-%1$s"><span class="dashicons %2$s"></span><span class="metzler-webshield-check-label">%3$s</span>%5$s<span class="metzler-webshield-check-count">%4$s</span></li>',
                esc_attr( $state ),
                esc_attr( $icon ),
                esc_html( $labels[ $task ] ?? $task ),
                'pending' === $state && 0 === $count ? '' : esc_html( self::checked_text( (string) $task, $count ) ),
                // Copied text and screen readers get "Label: 1,127 files", on screen the gap separates them
                'pending' === $state && 0 === $count ? '' : '<span class="metzler-webshield-check-sep">:&nbsp;</span>'
            );
        }
        $list = '<ul class="metzler-webshield-checks">' . $rows . '</ul>';

        if ( ! empty( $stats['cancelled'] ) ) {
            $summary = esc_html__( 'The last scan was cancelled.', 'metzler-webshield' );
        } elseif ( ! empty( $stats['finished'] ) ) {
            $summary = sprintf(
                /* translators: 1: number of checked files, entries and settings, 2: seconds */
                esc_html__( '%1$s items checked in %2$s seconds.', 'metzler-webshield' ),
                '<strong>' . esc_html( number_format_i18n( $total ) ) . '</strong>',
                esc_html( number_format_i18n( max( 0.1, $seconds ), 1 ) )
            );
            if ( null !== $findings ) {
                $summary .= ' ' . ( $findings > 0
                    /* translators: %s: number of findings */
                    ? esc_html( sprintf( _n( '%s finding, see below.', '%s findings, see below.', $findings, 'metzler-webshield' ), number_format_i18n( $findings ) ) )
                    : esc_html__( 'Nothing found.', 'metzler-webshield' ) );
            }
        } else {
            /* translators: %s: number of items checked so far */
            $summary = esc_html( sprintf( __( '%s items checked so far', 'metzler-webshield' ), number_format_i18n( $total ) ) );
            return '<p class="metzler-webshield-scan-summary">' . $summary . '</p>' . $list;
        }

        // Done: the summary stays visible, the steps fold away
        return '<details class="metzler-webshield-scan-details"><summary class="metzler-webshield-scan-summary">' . $summary
            . ' <span class="metzler-webshield-scan-details-toggle">' . esc_html__( 'What was checked?', 'metzler-webshield' ) . '</span></summary>' . $list . '</details>';
    }

    /**
     * The findings list: errors first, one line each with the module and the actions of the finding.
     * Without findings a single line, no list of everything that was checked.
     */
    public static function render_findings( array $threats ): string {
        if ( empty( $threats ) ) {
            return '<p class="metzler-webshield-no-findings"><span class="dashicons dashicons-yes-alt"></span> ' . esc_html__( 'No findings.', 'metzler-webshield' ) . '</p>';
        }

        usort( $threats, function ( $a, $b ) {
            $rank = array( 'error' => 0, 'warning' => 1 );
            $diff = ( $rank[ $a->severity ] ?? 2 ) - ( $rank[ $b->severity ] ?? 2 );
            return 0 !== $diff ? $diff : (int) $b->id - (int) $a->id;
        } );

        $html = '<ul class="metzler-webshield-findings-list">';
        foreach ( $threats as $threat ) {
            $html .= sprintf(
                '<li class="metzler-webshield-finding severity-%1$s"><span class="metzler-webshield-finding-module">%2$s</span><div class="metzler-webshield-finding-text">%3$s</div></li>',
                esc_attr( (string) $threat->severity ),
                esc_html( Metzler_Webshield_Findings::module_label( (string) $threat->type ) ),
                Metzler_Webshield_Findings::filter_lab_buttons( wp_kses_post( (string) $threat->message ) )
            );
        }
        return $html . '</ul>';
    }

    public function ajax_extended_protection() {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();

        if ( sanitize_text_field( wp_unslash( $_POST['enable'] ?? '0' ) ) === '1' ) {
            $result = Metzler_Webshield_Firewall_Setup::enable();
            if ( is_wp_error( $result ) ) {
                wp_send_json_error( array( 'message' => $result->get_error_message() ) );
            }
            Metzler_Webshield_Logger::log( __( 'Extended protection enabled: the firewall now runs before WordPress.', 'metzler-webshield' ), 'system', 'success' );
            Metzler_Webshield_Audit::record( 'webshield_settings', '', array( 'changed' => array( 'extended_protection: 0 → 1' ) ) );
        } else {
            Metzler_Webshield_Firewall_Setup::disable();
            Metzler_Webshield_Logger::log( __( 'Extended protection disabled.', 'metzler-webshield' ), 'system', 'warning' );
            Metzler_Webshield_Audit::record( 'webshield_settings', '', array( 'changed' => array( 'extended_protection: 1 → 0' ) ) );
        }

        wp_send_json_success();
    }

    /**
     * Register WordPress Frontpage Dashboard Widgets (wp-admin/index.php).
     */
    public function register_dashboard_widget(): void {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        wp_add_dashboard_widget(
            'metzler_webshield_dashboard_widget',
            __( 'Metzler Webshield — Security Status', 'metzler-webshield' ),
            array( $this, 'render_dashboard_widget' )
        );

        wp_add_dashboard_widget(
            'metzler_webshield_bots_widget',
            __( 'Metzler Webshield — Blocked Bots (24h)', 'metzler-webshield' ),
            array( $this, 'render_bots_widget' )
        );
    }

    /**
     * Render the WordPress Frontpage Dashboard Widget.
     */
    public function render_dashboard_widget(): void {
        require_once METZLER_WEBSHIELD_PLUGIN_DIR . 'includes/log/class-metzler-webshield-logger.php';

        $threats = Metzler_Webshield_Logger::get_active_threats( 5 );
        $threat_count = Metzler_Webshield_Logger::count_active_threats();
        $ui_texts = self::ui_texts();
        $last_scan = get_option( 'metzler_webshield_last_scan' );
        $last_scan_text = $last_scan ? date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), strtotime( $last_scan ) ) : esc_html__( 'Never', 'metzler-webshield' );
        $settings_url = admin_url( 'admin.php?page=metzler-webshield' );

        if ( $threat_count > 0 ) :
            ?>
            <div class="mws-dash-widget-alert" style="padding: 4px 0;">
                <div style="display: flex; align-items: flex-start; gap: 12px; margin-bottom: 12px;">
                    <span class="dashicons dashicons-warning" style="color: #d63638; font-size: 28px; width: 28px; height: 28px; margin-top: 2px;"></span>
                    <div>
                        <h4 style="margin: 0 0 4px; font-size: 14px; font-weight: 600; color: #b32d2e;">
                            <?php
                            /* translators: %d: number of detected security risks */
                            printf( esc_html( _n( '%d Security Risk Detected!', '%d Security Risks Detected!', $threat_count, 'metzler-webshield' ) ), (int) $threat_count );
                            ?>
                        </h4>
                        <p style="margin: 0; color: #646970; font-size: 13px;">
                            <?php esc_html_e( 'Suspicious files, modified files or refused sign-ins that need your attention.', 'metzler-webshield' ); ?>
                        </p>
                    </div>
                </div>

                <div style="background: #fcf0f1; border-left: 4px solid #d63638; padding: 8px 12px; margin-bottom: 14px; border-radius: 2px;">
                    <ul style="margin: 0; padding-left: 16px; font-size: 12px; color: #50575e; list-style: disc;">
                        <?php foreach ( $threats as $threat ) : ?>
                            <li style="margin-bottom: 4px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
                                <?php // The action buttons after the <br> only work on the Metzler Webshield page ?>
                                <strong>[<?php echo esc_html( Metzler_Webshield_Findings::module_label( (string) $threat->type ) ); ?>]</strong> <?php echo esc_html( trim( wp_strip_all_tags( (string) preg_replace( '#<br\s*/?>.*$#is', '', (string) $threat->message ) ) ) ); ?>
                            </li>
                        <?php endforeach; ?>
                        <?php if ( $threat_count > count( $threats ) ) : ?>
                            <li style="color: #646970; margin-top: 4px;">
                                <em><?php
                                /* translators: %d: number of further detected issues */
                                printf( esc_html__( '+%d additional detected issues...', 'metzler-webshield' ), (int) ( $threat_count - count( $threats ) ) );
                                ?></em>
                            </li>
                        <?php endif; ?>
                    </ul>
                </div>

                <div style="display: flex; justify-content: space-between; align-items: center; pt-2;">
                    <span style="font-size: 12px; color: #646970;">
                        <?php
                        /* translators: %s: date and time of the last scan */
                        printf( esc_html__( 'Last Scan: %s', 'metzler-webshield' ), esc_html( $last_scan_text ) );
                        ?>
                    </span>
                    <a href="<?php echo esc_url( $settings_url ); ?>" class="button button-primary button-small">
                        <?php esc_html_e( 'Review & Resolve in Webshield', 'metzler-webshield' ); ?> &rarr;
                    </a>
                </div>
            </div>
            <?php
        else :
            ?>
            <div class="mws-dash-widget-clean" style="padding: 4px 0;">
                <div style="display: flex; align-items: flex-start; gap: 12px; margin-bottom: 12px;">
                    <img src="<?php echo esc_url( METZLER_WEBSHIELD_PLUGIN_URL . 'assets/images/logo-icon-128.png' ); ?>" alt="Metzler Webshield" style="width: 32px; height: 32px; border-radius: 7px; box-shadow: 0 1px 4px rgba(0,0,0,0.1); margin-top: 2px; flex-shrink: 0;">
                    <div>
                        <h4 style="margin: 0 0 4px; font-size: 14px; font-weight: 600; color: #1d2327;">
                            <?php esc_html_e( 'Website Protected — No Threats Detected', 'metzler-webshield' ); ?>
                        </h4>
                        <p style="margin: 0; color: #646970; font-size: 13px;">
                            <?php esc_html_e( 'All file integrity monitors and background guards are active. Bot attacks are neutralized automatically.', 'metzler-webshield' ); ?>
                        </p>
                    </div>
                </div>

                <div style="display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 14px; padding: 8px 12px; background: #f6f7f7; border-radius: 4px; font-size: 12px; color: #50575e;">
                    <span><strong><?php esc_html_e( 'Tier:', 'metzler-webshield' ); ?></strong> <span style="<?php echo self::is_pro() ? 'color:#008a20; font-weight:600;' : ''; ?>"><?php echo esc_html( $ui_texts['tier_label'] ); ?></span></span>
                    <span><strong><?php esc_html_e( 'Last Scan:', 'metzler-webshield' ); ?></strong> <?php echo esc_html( $last_scan_text ); ?></span>
                </div>

                <div style="display: flex; justify-content: space-between; align-items: center;">
                    <a href="<?php echo esc_url( $settings_url ); ?>" class="button button-secondary button-small">
                        <?php esc_html_e( 'Open Metzler Webshield', 'metzler-webshield' ); ?> &rarr;
                    </a>
                </div>
            </div>
            <?php
        endif;
    }

    /**
     * Render the Blocked Bots (24h) Dashboard Widget.
     */
    public function render_bots_widget(): void {
        // Auto-flush pending telemetry buffer so counts are up-to-date
        if ( Metzler_Webshield_Storage::has_pending_telemetry() ) {
            if ( class_exists( 'Metzler_Webshield' ) ) {
                $shield = new Metzler_Webshield();
                $shield->cron_sync_telemetry();
            }
        }

        require_once METZLER_WEBSHIELD_PLUGIN_DIR . 'includes/log/class-metzler-webshield-logger.php';
        $stats = Metzler_Webshield_Logger::get_24h_waf_stats();
        $total = $stats['total'];
        $categories = $stats['categories'];
        $recent_events = $stats['recent_events'];
        $logs_url = admin_url( 'admin.php?page=metzler-webshield#tab-logs' );
        ?>
        <div class="mws-dash-bots-widget" style="padding: 4px 0;">
            <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 12px; padding-bottom: 12px; border-bottom: 1px solid #f0f0f1;">
                <div>
                    <div style="font-size: 26px; font-weight: 700; color: #1d2327; line-height: 1.1;">
                        <?php echo esc_html( number_format_i18n( $total ) ); ?>
                    </div>
                    <div style="font-size: 12px; color: #646970; margin-top: 2px;">
                        <?php esc_html_e( 'Attacks & bots blocked in the last 24 hours', 'metzler-webshield' ); ?>
                    </div>
                </div>
                <img src="<?php echo esc_url( METZLER_WEBSHIELD_PLUGIN_URL . 'assets/images/logo-icon-128.png' ); ?>" alt="Metzler Webshield" style="width: 36px; height: 36px; border-radius: 8px; box-shadow: 0 2px 6px rgba(0,0,0,0.1); flex-shrink: 0;">
            </div>

            <?php if ( ! empty( $categories ) ) : ?>
                <div style="margin-bottom: 12px;">
                    <div style="font-size: 11px; font-weight: 600; text-transform: uppercase; color: #8c8f94; margin-bottom: 6px; letter-spacing: 0.5px;">
                        <?php esc_html_e( 'Top Threat Types', 'metzler-webshield' ); ?>
                    </div>
                    <div style="display: flex; flex-wrap: wrap; gap: 6px;">
                        <?php foreach ( array_slice( $categories, 0, 5, true ) as $cat_name => $cat_count ) : ?>
                            <span style="background: #f0f0f1; border: 1px solid #dcdcde; border-radius: 3px; padding: 2px 7px; font-size: 11px; color: #3c434a;">
                                <strong><?php echo esc_html( str_replace( '_', ' ', $cat_name ) ); ?>:</strong> <?php echo esc_html( number_format_i18n( $cat_count ) ); ?>
                            </span>
                        <?php endforeach; ?>
                    </div>
                </div>
            <?php endif; ?>

            <?php if ( ! empty( $recent_events ) ) : ?>
                <div style="margin-bottom: 14px;">
                    <div style="font-size: 11px; font-weight: 600; text-transform: uppercase; color: #8c8f94; margin-bottom: 6px; letter-spacing: 0.5px;">
                        <?php esc_html_e( 'Recent Interceptions', 'metzler-webshield' ); ?>
                    </div>
                    <ul style="margin: 0; padding: 0; list-style: none; font-size: 12px;">
                        <?php foreach ( $recent_events as $event ) : ?>
                            <li style="display: flex; justify-content: space-between; align-items: center; padding: 4px 0; border-bottom: 1px dotted #f0f0f1;">
                                <span style="font-family: monospace; color: #1d2327;">
                                    <?php echo esc_html( $event['ip'] ); ?>
                                    <span style="color: #646970; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen-Sans, Ubuntu, Cantarell, 'Helvetica Neue', sans-serif;">
                                        (<?php echo esc_html( str_replace( '_', ' ', $event['types'] ) ); ?>)
                                    </span>
                                </span>
                                <span style="color: #8c8f94; font-size: 11px; white-space: nowrap;">
                                    <?php echo esc_html( $event['time_human'] ); ?>
                                    <?php if ( self::can_trust_event( $event ) ) : ?>
                                        <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: inline; margin-left: 6px;" onsubmit="return confirm(<?php echo esc_attr( (string) wp_json_encode( sprintf( /* translators: %s: IP address */ __( 'Trust %s? Requests from this address then skip the bot checks and the rate limit. Attacks are still blocked.', 'metzler-webshield' ), $event['ip'] ) ) ); ?>);">
                                            <input type="hidden" name="action" value="metzler_webshield_trust_ip">
                                            <input type="hidden" name="ip" value="<?php echo esc_attr( $event['ip'] ); ?>">
                                            <?php wp_nonce_field( 'metzler_webshield_trust_ip' ); ?>
                                            <button type="submit" class="button-link" style="font-size: 11px;"><?php esc_html_e( 'Trust IP', 'metzler-webshield' ); ?></button>
                                        </form>
                                    <?php endif; ?>
                                </span>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            <?php elseif ( 0 === $total ) : ?>
                <p style="margin: 0 0 14px; font-size: 13px; color: #646970;">
                    <?php esc_html_e( 'No automated threats or malicious bots intercepted in the last 24 hours. The firewall is active and inspecting all incoming requests.', 'metzler-webshield' ); ?>
                </p>
            <?php endif; ?>

            <div style="display: flex; justify-content: space-between; align-items: center;">
                <a href="<?php echo esc_url( $logs_url ); ?>" class="button button-secondary button-small">
                    <?php esc_html_e( 'View Security Log', 'metzler-webshield' ); ?> &rarr;
                </a>
            </div>
        </div>
        <?php
    }

    /**
     * Only blocks a trusted client would have avoided: the bot checks and the rate limit. An IP that sent
     * an attack gets no button, trusting it would change nothing.
     */
    private static function can_trust_event( array $event ): bool {
        if ( ! current_user_can( 'manage_options' ) || ! filter_var( $event['ip'] ?? '', FILTER_VALIDATE_IP ) ) {
            return false;
        }
        $types = array_map( 'trim', explode( ',', (string) ( $event['types'] ?? '' ) ) );
        if ( ! array_intersect( $types, array( 'Browser_Integrity', 'Bad_Bots', 'Rate_Limit_Exceeded' ) ) ) {
            return false;
        }
        foreach ( Metzler_Webshield_Trusted_Clients::ips() as $range ) {
            if ( Metzler_Webshield_Request::ip_in_range( $event['ip'], $range ) ) {
                return false;
            }
        }
        return true;
    }

    public function handle_trust_ip(): void {
        check_admin_referer( 'metzler_webshield_trust_ip' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( esc_html__( 'You are not allowed to do this.', 'metzler-webshield' ), '', array( 'response' => 403 ) );
        }

        $ip    = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
        $added = Metzler_Webshield_Trusted_Clients::add_ip( $ip );
        if ( $added ) {
            Metzler_Webshield_Firewall_Setup::write_snapshot();
            Metzler_Webshield_Audit::record( 'webshield_settings', '', array( 'changed' => array( 'trusted_ips: + ' . $ip ) ) );
        }

        $back = wp_get_referer() ? wp_get_referer() : admin_url();
        wp_safe_redirect( add_query_arg( 'metzler_webshield_trusted', $added ? '1' : '0', remove_query_arg( 'metzler_webshield_trusted', $back ) ) );
        exit;
    }

    public function render_trust_ip_notice(): void {
        if ( ! isset( $_GET['metzler_webshield_trusted'] ) || ! current_user_can( 'manage_options' ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only
            return;
        }
        $settings_url = admin_url( 'admin.php?page=metzler-webshield&tab=settings' );
        if ( '1' === $_GET['metzler_webshield_trusted'] ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $class   = 'notice-success';
            $message = __( 'The IP address is now trusted. You can remove it again under Settings, Trusted clients.', 'metzler-webshield' );
        } else {
            $class   = 'notice-warning';
            $message = __( 'The IP address was not added: it is already trusted, or the list is full.', 'metzler-webshield' );
        }
        printf(
            '<div class="notice %1$s is-dismissible"><p>%2$s <a href="%3$s">%4$s</a></p></div>',
            esc_attr( $class ),
            esc_html( $message ),
            esc_url( $settings_url ),
            esc_html__( 'Open settings', 'metzler-webshield' )
        );
    }

    /**
     * Render Global Persistent Admin Notice when server threats are detected.
     */
    public function render_threat_admin_notice(): void {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        // Do not show duplicate banner on Metzler Webshield's own dashboard page
        $screen = get_current_screen();
        if ( $screen && 'toplevel_page_metzler-webshield' === $screen->id ) {
            return;
        }

        // Check if user dismissed this notice (resets on next scan run)
        $dismissed = get_transient( 'mws_threat_notice_dismissed_' . get_current_user_id() );
        if ( $dismissed ) {
            return;
        }

        require_once METZLER_WEBSHIELD_PLUGIN_DIR . 'includes/log/class-metzler-webshield-logger.php';
        $threat_count = Metzler_Webshield_Logger::count_active_threats();
        if ( $threat_count <= 0 ) {
            return;
        }

        $settings_url = admin_url( 'admin.php?page=metzler-webshield' );
        $dismiss_nonce = wp_create_nonce( 'metzler_webshield_dismiss_notice' );
        ?>
        <div class="notice notice-error is-dismissible mws-threat-global-notice" data-mws-nonce="<?php echo esc_attr( $dismiss_nonce ); ?>">
            <p style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin: 8px 0;">
                <span class="dashicons dashicons-warning" style="color: #d63638; font-size: 20px;"></span>
                <strong style="color: #b32d2e;"><?php esc_html_e( 'Metzler Webshield Security Alert:', 'metzler-webshield' ); ?></strong>
                <span>
                    <?php
                    /* translators: %d: number of security warnings (suspicious files, refused sign-ins) */
                    printf( esc_html( _n( '%d security warning on your website needs your attention.', '%d security warnings on your website need your attention.', $threat_count, 'metzler-webshield' ) ), (int) $threat_count );
                    ?>
                </span>
                <a href="<?php echo esc_url( $settings_url ); ?>" class="button button-small button-primary" style="margin-left: 6px;">
                    <?php esc_html_e( 'Review & Resolve', 'metzler-webshield' ); ?> &rarr;
                </a>
            </p>
        </div>
        <?php
        // Printed in the footer: admin notices are rendered after the header scripts
        wp_register_script( 'metzler-webshield-threat-notice', false, array( 'jquery' ), METZLER_WEBSHIELD_VERSION, true );
        wp_enqueue_script( 'metzler-webshield-threat-notice' );
        wp_add_inline_script( 'metzler-webshield-threat-notice', "jQuery(document).on('click', '.mws-threat-global-notice .notice-dismiss', function() {
    jQuery.post(ajaxurl, {
        action: 'metzler_webshield_dismiss_threat_notice',
        nonce: jQuery('.mws-threat-global-notice').data('mws-nonce')
    });
});" );
    }

    /**
     * Handle AJAX dismissal of the threat admin notice.
     */
    public function ajax_dismiss_threat_notice(): void {
        check_ajax_referer( 'metzler_webshield_dismiss_notice', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die();
        }

        // Dismiss for 12 hours (cleared automatically when the next nightly scan runs)
        set_transient( 'mws_threat_notice_dismissed_' . get_current_user_id(), true, 12 * HOUR_IN_SECONDS );
        wp_send_json_success();
    }
}
