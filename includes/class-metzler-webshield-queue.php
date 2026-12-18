<?php
if ( ! defined( 'ABSPATH' ) ) exit;
class Metzler_Webshield_Queue {

    const SCAN_MARK_OPTION = 'metzler_webshield_scan_log_mark';
    // What the last scan checked: per task the number of files, entries or checks and the time spent on it
    const STATS_OPTION = 'metzler_webshield_scan_stats';

    /** The log type each scan task writes its warnings with. */
    const TASK_LOG_TYPES = array(
        'scan_updates' => 'updates',
        'scan_plugins' => 'plugins',
        'scan_core'    => 'core',
        'scan_files'   => 'files',
        'scan_fim'     => 'fim',
        'scan_database' => 'database',
        'scan_config'  => 'config',
        'scan_vulnerabilities' => 'vulnerabilities',
    );

    public static function create_table(): void {
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_queue'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $charset_collate = $wpdb->get_charset_collate(); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter

        $sql = "CREATE TABLE $table_name (
            id bigint(20) NOT NULL AUTO_INCREMENT,
            task_type varchar(50) NOT NULL,
            payload longtext NOT NULL,
            status varchar(20) DEFAULT 'pending' NOT NULL,
            PRIMARY KEY  (id)
        ) $charset_collate;";

        require_once( ABSPATH . 'wp-admin/includes/upgrade.php' );
        dbDelta( $sql );
    }

    public function init(): void {
        add_action( 'wp_ajax_metzler_webshield_start_scan', array( $this, 'ajax_start_scan' ) );
        add_action( 'wp_ajax_metzler_webshield_process_queue', array( $this, 'ajax_process_queue' ) );
        add_action( 'wp_ajax_metzler_webshield_get_logs', array( $this, 'ajax_get_logs' ) );
        add_action( 'wp_ajax_metzler_webshield_do_update', array( $this, 'ajax_do_update' ) );
        add_action( 'wp_ajax_metzler_webshield_clear_logs', array( $this, 'ajax_clear_logs' ) );
        add_action( 'wp_ajax_metzler_webshield_create_baseline', array( $this, 'ajax_create_baseline' ) );
        add_action( 'wp_ajax_metzler_webshield_accept_fim', array( $this, 'ajax_accept_fim' ) );
        add_action( 'wp_ajax_metzler_webshield_quarantine_file', array( $this, 'ajax_quarantine_file' ) );
        add_action( 'wp_ajax_metzler_webshield_original_diff', array( $this, 'ajax_original_diff' ) );
        add_action( 'wp_ajax_metzler_webshield_restore_original', array( $this, 'ajax_restore_original' ) );
        add_action( 'wp_ajax_metzler_webshield_quarantine_restore', array( $this, 'ajax_quarantine_restore' ) );
        add_action( 'wp_ajax_metzler_webshield_quarantine_delete', array( $this, 'ajax_quarantine_delete' ) );
        add_action( 'wp_ajax_metzler_webshield_get_quarantine', array( $this, 'ajax_get_quarantine' ) );
        add_action( 'wp_ajax_metzler_webshield_cancel_scan', array( $this, 'ajax_cancel_scan' ) );
        add_action( 'wp_ajax_metzler_webshield_save_settings', array( $this, 'ajax_save_settings' ) );
        add_action( 'wp_ajax_metzler_webshield_delete_user', array( $this, 'ajax_delete_user' ) );
        add_action( 'wp_ajax_metzler_webshield_submit_sample', array( $this, 'ajax_submit_sample' ) );
        add_action( 'wp_ajax_metzler_webshield_auto_submit_choice', array( $this, 'ajax_auto_submit_choice' ) );
    }

    public function ajax_start_scan(): void
    {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_queue'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query("TRUNCATE TABLE $table_name"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        
        Metzler_Webshield_Logger::cleanup_old_logs();
        
        update_option('metzler_webshield_last_scan_start', current_time('mysql'));

        Metzler_Webshield_Logger::log( __("System scan initialized. Checking files and updates...", "metzler-webshield"), "system" );

        self::enqueue_tasks();

        wp_send_json_success(array('message' => __('Scan queued', 'metzler-webshield')));
    }

    public function ajax_process_queue(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_queue'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        
        // As many steps as fit into the time budget, each request boots WordPress once instead of once per step
        $started = microtime(true);
        $budget = self::request_budget();
        do {
            $task = $wpdb->get_row("SELECT * FROM $table_name WHERE status = 'pending' ORDER BY id ASC LIMIT 1"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
            
            if ( ! $task ) {
                Metzler_Webshield_Storage::delete_scan_lists();
                self::resolve_superseded();
                self::stats_finish();
                Metzler_Webshield_Alerts::after_scan();
                Metzler_Webshield_Logger::log( __("Scan completed.", "metzler-webshield"), "system", "success");
                update_option('metzler_webshield_last_scan', current_time('mysql'));
                wp_send_json_success(array(
                    'status' => 'complete',
                    'message' => __('Scan completed', 'metzler-webshield'),
                    'report' => Metzler_Webshield_Admin::render_scan_report( self::stats(), count( Metzler_Webshield_Logger::get_active_threats( 200 ) ) ),
                ));
            }
            
            $task_started = microtime(true);
            $result = self::run_task( $task );
            self::save_result( $task, $result, microtime(true) - $task_started );
        } while ( microtime(true) - $started < $budget );
        
        wp_send_json_success(array(
            'status' => 'processing',
            'task' => $task->task_type,
            'message' => $result['message'] ?? 'Processing...',
            'report' => Metzler_Webshield_Admin::render_scan_report( self::stats() ),
        ));
    }
    
    /**
     * Seconds of scan work per AJAX request, well below max_execution_time and proxy timeouts.
     */
    private static function request_budget(): float {
        $limit = (int) ini_get('max_execution_time');
        return $limit > 0 ? min(4.0, $limit / 4) : 4.0;
    }
    
    private static function save_result( $task, array $result, float $seconds = 0.0 ): void {
        self::stats_add( (string) $task->task_type, $result, $seconds );
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_queue'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        
        if ( isset($result['complete']) && $result['complete'] ) {
            $wpdb->update($table_name, array('status' => 'completed'), array('id' => $task->id)); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery
        } elseif ( isset($result['next_payload']) ) {
            $wpdb->update($table_name, array('payload' => json_encode($result['next_payload'])), array('id' => $task->id)); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery
        }
    }
    
    public function ajax_get_logs(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        
        // Force sync telemetry so WAF logs appear instantly in the UI
        require_once METZLER_WEBSHIELD_PLUGIN_DIR . 'includes/class-metzler-webshield.php';
        $metzler_webshield = new Metzler_Webshield();
        $metzler_webshield->cron_sync_telemetry();
        
        $logs = Metzler_Webshield_Logger::get_logs( 100 );
        foreach ( $logs as $log ) {
            $log->message = Metzler_Webshield_Findings::filter_lab_buttons( (string) $log->message );
        }
        $last_scan_start = get_option('metzler_webshield_last_scan_start', '0000-00-00 00:00:00');
        wp_send_json_success(array(
            'logs' => $logs,
            'last_scan_start' => $last_scan_start
        ));
    }
    public function ajax_do_update(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'update_plugins' ) && ! current_user_can( 'update_core' ) ) wp_die();
        
        $type = isset($_POST['update_type']) ? sanitize_text_field($_POST['update_type']) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $item = isset($_POST['update_item']) ? sanitize_text_field($_POST['update_item']) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        
        include_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        include_once ABSPATH . 'wp-admin/includes/file.php';
        
        if ( $type === 'plugin' && !empty($item) ) {
            $upgrader = new Plugin_Upgrader( new Automatic_Upgrader_Skin() );
            $result = $upgrader->upgrade( $item );
            if ( is_wp_error( $result ) || ! $result ) {
                wp_send_json_error(array('message' => __('Update failed.', 'metzler-webshield')));
            }
            wp_send_json_success(array('message' => __('Successfully updated.', 'metzler-webshield')));
        } elseif ( $type === 'core' ) {
            $upgrader = new Core_Upgrader( new Automatic_Upgrader_Skin() );
            $core_updates = get_site_transient('update_core');
            if ( isset($core_updates->updates[0]) ) {
                $result = $upgrader->upgrade( $core_updates->updates[0] );
                if ( is_wp_error( $result ) || ! $result ) {
                    wp_send_json_error(array('message' => __('Update failed.', 'metzler-webshield')));
                }
                wp_send_json_success(array('message' => __('Successfully updated.', 'metzler-webshield')));
            }
        }
        
        wp_send_json_error(array('message' => __('Invalid request.', 'metzler-webshield')));
    }

    public function ajax_clear_logs(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_logs'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query("TRUNCATE TABLE $table_name"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        Metzler_Webshield_Audit::record( 'log_cleared' );
        wp_send_json_success(array('message' => __('Log cleared.', 'metzler-webshield')));
    }

    public function ajax_create_baseline(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $fim = new Metzler_Webshield_FIM();
        $count = $fim->build_baseline();
        /* translators: %d: number of files */
        wp_send_json_success(array('message' => sprintf(__('Baseline successfully created with %d files.', 'metzler-webshield'), $count)));
    }

    public function ajax_cancel_scan(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_queue'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query("TRUNCATE TABLE $table_name"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        Metzler_Webshield_Storage::delete_scan_lists();
        $stats = self::stats();
        if ( $stats ) {
            $stats['cancelled'] = true;
            update_option( self::STATS_OPTION, $stats, false );
        }
        Metzler_Webshield_Logger::log(__("The Smart Scan was aborted by the user.", "metzler-webshield"), "system", "warning");
        wp_send_json_success();
    }

    public function ajax_accept_fim(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $path = isset($_POST['path']) ? sanitize_text_field($_POST['path']) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        if ( ! $path ) wp_send_json_error();

        // Acknowledged plugin or theme install, the baseline already covers its files
        if ( str_starts_with( $path, 'install:' ) ) {
            Metzler_Webshield_Logger::resolve_path_logs($path);
            wp_send_json_success();
        }

        self::mark_safe( $path );
        Metzler_Webshield_Findings::set_verdict( $path, 'safe' );
        Metzler_Webshield_Audit::record( 'file_marked_safe', $path );
        /* translators: %s: file path */
        Metzler_Webshield_Logger::log(sprintf( __("File marked as safe: %s", "metzler-webshield"), esc_html($path) ), "system", "success");
        
        wp_send_json_success();
    }

    /**
     * Accepts a file or database value: its current content is ignored until it changes, its warnings resolved.
     */
    public static function mark_safe( string $path ): void {
        if ( 0 !== strpos( $path, 'db:' ) ) {
            $fim = new Metzler_Webshield_FIM();
            $fim->accept_file($path);
        }

        // Only this content is accepted: if the file changes later, every scanner reports it again
        Metzler_Webshield_Findings::ignore( $path );

        Metzler_Webshield_Logger::resolve_path_logs($path); // Delete old warnings
    }

    public function ajax_auto_submit_choice(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $choice = isset($_POST['choice']) ? sanitize_key( wp_unslash( $_POST['choice'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
        if ( ! in_array( $choice, array( 'once', 'always', 'never' ), true ) ) wp_send_json_error();
        
        $sent = Metzler_Webshield_Auto_Submit::choose( $choice );
        wp_send_json_success( array( 'sent' => $sent ) );
    }

    public function ajax_submit_sample(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $path = isset($_POST['path']) ? sanitize_text_field( wp_unslash( $_POST['path'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
        $note = isset($_POST['note']) ? sanitize_textarea_field( wp_unslash( $_POST['note'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
        
        $result = Metzler_Webshield_Findings::submit_sample( $path, $note );
        if ( is_wp_error( $result ) ) {
            wp_send_json_error( array( 'message' => $result->get_error_message() ) );
        }
        wp_send_json_success( array( 'ticket' => $result ) );
    }

    public function ajax_delete_user(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $user_id = isset($_POST['user_id']) ? intval($_POST['user_id']) : 0;
        
        if ( ! $user_id ) wp_send_json_error();
        
        if ( get_current_user_id() === $user_id ) {
            wp_send_json_error(array('message' => __('You cannot delete yourself!', 'metzler-webshield')));
        }
        
        require_once(ABSPATH.'wp-admin/includes/user.php');
        if ( wp_delete_user($user_id) ) {
            /* translators: %d: user id */
            Metzler_Webshield_Logger::log(sprintf(__("User (ID %d) was successfully deleted.", "metzler-webshield"), $user_id), "config", "success");
            wp_send_json_success();
        } else {
            wp_send_json_error(array('message' => __('Could not delete user.', 'metzler-webshield')));
        }
    }

    public function ajax_quarantine_file(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $path = isset($_POST['path']) ? sanitize_text_field($_POST['path']) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        if ( ! $path ) wp_send_json_error();
        
        $quarantine = new Metzler_Webshield_Quarantine();
        $result = $quarantine->quarantine_file($path);
        
        if ( $result ) {
            Metzler_Webshield_Findings::set_verdict( $path, 'quarantined' );
            Metzler_Webshield_Audit::record( 'file_quarantined', $path );
            Metzler_Webshield_Logger::resolve_path_logs($path); // Delete old warnings
            wp_send_json_success();
        } else {
            wp_send_json_error(array('message' => __('Could not move file to quarantine. (Permissions?)', 'metzler-webshield')));
        }
    } 

    public function ajax_quarantine_restore(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $id = isset($_POST['id']) ? intval($_POST['id']) : 0; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        if ( $id > 0 ) {
            $q = new Metzler_Webshield_Quarantine();
            $record = $q->get_file( $id );
            if ( $q->restore_file($id) ) {
                // Restoring is the clearest sign that the finding was a false positive
                if ( $record ) Metzler_Webshield_Findings::set_verdict( $record->original_path, 'restored' );
                Metzler_Webshield_Audit::record( 'file_restored', $record ? (string) $record->original_path : '#' . $id );
                wp_send_json_success();
            }
        }
        wp_send_json_error(array('message' => __('Error during restoration.', 'metzler-webshield')));
    }

    public function ajax_quarantine_delete(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $id = isset($_POST['id']) ? intval($_POST['id']) : 0; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        if ( $id > 0 ) {
            $q = new Metzler_Webshield_Quarantine();
            $record = $q->get_file( $id );
            if ( $q->delete_file($id) ) {
                if ( $record ) Metzler_Webshield_Findings::set_verdict( $record->original_path, 'deleted' );
                Metzler_Webshield_Audit::record( 'quarantine_deleted', $record ? (string) $record->original_path : '#' . $id );
                wp_send_json_success();
            }
        }
        wp_send_json_error(array('message' => __('Error during deletion.', 'metzler-webshield')));
    }

    public function ajax_original_diff(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $path = isset( $_POST['path'] ) ? sanitize_text_field( wp_unslash( $_POST['path'] ) ) : '';
        $html = Metzler_Webshield_Originals::diff( $path );
        if ( is_wp_error( $html ) ) {
            wp_send_json_error( array( 'message' => $html->get_error_message() ) );
        }
        wp_send_json_success( array( 'html' => $html ) );
    }

    public function ajax_restore_original(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $path = isset( $_POST['path'] ) ? sanitize_text_field( wp_unslash( $_POST['path'] ) ) : '';
        $result = Metzler_Webshield_Originals::restore( $path );
        if ( is_wp_error( $result ) ) {
            wp_send_json_error( array( 'message' => $result->get_error_message() ) );
        }
        wp_send_json_success();
    }

    public function ajax_get_quarantine(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $q = new Metzler_Webshield_Quarantine();
        $files = $q->get_files();
        foreach ( $files as $file ) {
            // Same check as a click on the button, so it is only offered when the lab accepts the file
            $file->lab_ok = ! is_wp_error( Metzler_Webshield_Findings::check_sample( (string) $file->original_path ) );
        }
        wp_send_json_success(array('files' => $files));
    }

    public function ajax_save_settings(): void {
        check_ajax_referer( 'metzler_webshield_nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_die();
        $enable_fim = isset($_POST['enable_fim']) ? sanitize_text_field($_POST['enable_fim']) : '0'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $enable_core = isset($_POST['enable_core']) ? sanitize_text_field($_POST['enable_core']) : '0'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $enable_files = isset($_POST['enable_files']) ? sanitize_text_field($_POST['enable_files']) : '0'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        // An older settings page without the field keeps the current value
        $enable_database = isset($_POST['enable_database']) ? ( sanitize_text_field( wp_unslash( $_POST['enable_database'] ) ) === '1' ? '1' : '0' ) : get_option( 'metzler_webshield_enable_database', '1' ); // phpcs:ignore WordPress.Security.NonceVerification
        $enable_updates = isset($_POST['enable_updates']) ? sanitize_text_field($_POST['enable_updates']) : '0'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $enable_plugins = isset($_POST['enable_plugins']) ? sanitize_text_field($_POST['enable_plugins']) : '0'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $enable_waf = isset($_POST['enable_waf']) ? sanitize_text_field($_POST['enable_waf']) : '0'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $disable_xmlrpc = isset($_POST['disable_xmlrpc']) ? sanitize_text_field($_POST['disable_xmlrpc']) : '0'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $enable_ratelimit = isset($_POST['enable_ratelimit']) ? sanitize_text_field($_POST['enable_ratelimit']) : '1'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $enable_telemetry = isset($_POST['enable_telemetry']) && sanitize_text_field($_POST['enable_telemetry']) === '1' ? '1' : '0'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
        $auto_submit = isset($_POST['auto_submit']) ? sanitize_key( wp_unslash( $_POST['auto_submit'] ) ) : Metzler_Webshield_Auto_Submit::mode(); // phpcs:ignore WordPress.Security.NonceVerification
        $before = self::settings_snapshot();
        
        update_option('metzler_webshield_enable_fim', $enable_fim);
        update_option('metzler_webshield_enable_core', $enable_core);
        update_option('metzler_webshield_enable_files', $enable_files);
        update_option('metzler_webshield_enable_database', $enable_database);
        // phpcs:disable WordPress.Security.NonceVerification.Missing
        if ( isset( $_POST['alert_level'] ) ) {
            $alert_level = sanitize_key( wp_unslash( $_POST['alert_level'] ) );
            if ( in_array( $alert_level, Metzler_Webshield_Alerts::LEVELS, true ) ) {
                update_option( Metzler_Webshield_Alerts::LEVEL_OPTION, $alert_level );
            }
        }
        if ( isset( $_POST['alert_email'] ) ) {
            $alert_email = sanitize_email( wp_unslash( $_POST['alert_email'] ) );
            update_option( Metzler_Webshield_Alerts::EMAIL_OPTION, is_email( $alert_email ) ? $alert_email : '' );
        }
        // phpcs:enable
        update_option('metzler_webshield_enable_updates', $enable_updates);
        update_option('metzler_webshield_enable_plugins', $enable_plugins);
        update_option('metzler_webshield_enable_waf', $enable_waf);
        update_option('metzler_webshield_disable_xmlrpc', $disable_xmlrpc);
        update_option('metzler_webshield_enable_rate_limiting', $enable_ratelimit);
        update_option('metzler_webshield_enable_telemetry', $enable_telemetry);
        if ( in_array( $auto_submit, Metzler_Webshield_Auto_Submit::MODES, true ) ) {
            update_option( Metzler_Webshield_Auto_Submit::OPTION, $auto_submit );
        }
        self::save_sign_in_settings();
        $trusted_rejected = self::save_trusted_clients();

        Metzler_Webshield_Firewall_Setup::write_snapshot();

        // Turning protection off is what an intruder does first, so every change is in the audit log
        $after   = self::settings_snapshot();
        $changed = array();
        foreach ( $after as $option => $value ) {
            if ( ( $before[ $option ] ?? null ) !== $value ) {
                $changed[] = str_replace( 'metzler_webshield_', '', $option ) . ': ' . (string) ( $before[ $option ] ?? '' ) . ' → ' . (string) $value;
            }
        }
        if ( $changed ) {
            Metzler_Webshield_Audit::record( 'webshield_settings', '', array( 'changed' => $changed ) );
        }

        wp_send_json_success( array( 'trusted_rejected' => $trusted_rejected ) );
    }

    /**
     * Trusted IPs and User-Agents, part of ajax_save_settings (nonce and capability checked there).
     * Returns the entries that were not taken (no IP, range too wide, User-Agent too short).
     */
    private static function save_trusted_clients(): array {
        // phpcs:disable WordPress.Security.NonceVerification.Missing
        if ( ! isset( $_POST['trusted_ips'], $_POST['trusted_agents'] ) ) {
            return array(); // Settings page of an older version still open
        }
        $ips    = Metzler_Webshield_Trusted_Clients::parse_ips( sanitize_textarea_field( wp_unslash( $_POST['trusted_ips'] ) ) );
        $agents = Metzler_Webshield_Trusted_Clients::parse_agents( sanitize_textarea_field( wp_unslash( $_POST['trusted_agents'] ) ) );
        // phpcs:enable

        update_option( Metzler_Webshield_Trusted_Clients::IPS_OPTION, $ips['valid'] );
        update_option( Metzler_Webshield_Trusted_Clients::AGENTS_OPTION, $agents['valid'] );
        return array_merge( $ips['invalid'], $agents['invalid'] );
    }

    /**
     * Values of the settings ajax_save_settings writes, to log what an administrator changed.
     */
    private static function settings_snapshot(): array {
        $options = array(
            'metzler_webshield_enable_fim', 'metzler_webshield_enable_core', 'metzler_webshield_enable_files', 'metzler_webshield_enable_database',
            'metzler_webshield_enable_updates', 'metzler_webshield_enable_plugins', 'metzler_webshield_enable_waf',
            'metzler_webshield_disable_xmlrpc', 'metzler_webshield_enable_rate_limiting', 'metzler_webshield_enable_telemetry',
            Metzler_Webshield_Auto_Submit::OPTION, Metzler_Webshield_Login_Guard::OPTION, Metzler_Webshield_Login_Guard::SCOPE_OPTION,
            Metzler_Webshield_Login_Guard::MODE_OPTION, Metzler_Webshield_Login_Guard::COUNTRIES_OPTION, Metzler_Webshield_Admin_Approval::OPTION,
            Metzler_Webshield_Alerts::LEVEL_OPTION, Metzler_Webshield_Alerts::EMAIL_OPTION,
            Metzler_Webshield_Trusted_Clients::IPS_OPTION, Metzler_Webshield_Trusted_Clients::AGENTS_OPTION,
        );
        $values = array();
        foreach ( $options as $option ) {
            $value = get_option( $option, '' );
            $values[ $option ] = is_scalar( $value ) ? (string) $value : (string) wp_json_encode( $value );
        }
        return $values;
    }

    /**
     * Sign-in location check and admin approval, part of ajax_save_settings (nonce and capability checked there).
     */
    private static function save_sign_in_settings(): void {
        // phpcs:disable WordPress.Security.NonceVerification.Missing
        if ( ! isset( $_POST['geo_login'], $_POST['admin_approval'] ) ) {
            return; // Settings page of an older version still open
        }
        $geo_login = sanitize_text_field( wp_unslash( $_POST['geo_login'] ) ) === '1' ? '1' : '0';
        $scope = isset( $_POST['geo_scope'] ) ? sanitize_key( wp_unslash( $_POST['geo_scope'] ) ) : 'admins';
        // A page without the field (older version still open) keeps the mode: it must not turn "always" back into "location"
        $mode = isset( $_POST['geo_mode'] ) ? sanitize_key( wp_unslash( $_POST['geo_mode'] ) ) : Metzler_Webshield_Login_Guard::mode();
        $mode = in_array( $mode, Metzler_Webshield_Login_Guard::MODES, true ) ? $mode : Metzler_Webshield_Login_Guard::mode();
        $countries = Metzler_Webshield_Login_Guard::parse_countries( isset( $_POST['geo_countries'] ) ? sanitize_text_field( wp_unslash( $_POST['geo_countries'] ) ) : '' );
        $admin_approval = sanitize_text_field( wp_unslash( $_POST['admin_approval'] ) ) === '1' ? '1' : '0';
        // phpcs:enable

        // Turning the location check on: the administrator's own country counts as known, for the site if no list is
        // given. The mode "always" needs no country, so nothing is looked up until the mode becomes "location".
        $was_location_check = get_option( Metzler_Webshield_Login_Guard::OPTION, '0' ) === '1' && 'location' === Metzler_Webshield_Login_Guard::mode();
        if ( '1' === $geo_login && 'location' === $mode && ! $was_location_check ) {
            $here = Metzler_Webshield_Login_Guard::country_of( Metzler_Webshield_Login_Guard::request_ip() );
            if ( $here ) {
                Metzler_Webshield_Login_Guard::remember_country( get_current_user_id(), $here );
                if ( empty( $countries ) ) {
                    $countries = array( $here['code'] );
                }
            }
        }

        update_option( Metzler_Webshield_Login_Guard::OPTION, $geo_login );
        update_option( Metzler_Webshield_Login_Guard::SCOPE_OPTION, in_array( $scope, Metzler_Webshield_Login_Guard::SCOPES, true ) ? $scope : 'admins' );
        update_option( Metzler_Webshield_Login_Guard::MODE_OPTION, $mode );
        update_option( Metzler_Webshield_Login_Guard::COUNTRIES_OPTION, implode( ', ', $countries ) );

        if ( '1' === $admin_approval && get_option( Metzler_Webshield_Admin_Approval::OPTION, '0' ) !== '1' ) {
            Metzler_Webshield_Admin_Approval::enable();
        }
        update_option( Metzler_Webshield_Admin_Approval::OPTION, $admin_approval );
    }
    
    /**
     * The task types of a scan with the current settings, in the order they run. Add-ons can append their
     * own task types via the metzler_webshield_scan_tasks filter and execute them via metzler_webshield_run_scan_task.
     */
    public static function planned_tasks(): array {
        $types = array();
        $toggles = array(
            'scan_updates' => 'metzler_webshield_enable_updates',
            'scan_plugins' => 'metzler_webshield_enable_plugins',
            'scan_core'    => 'metzler_webshield_enable_core',
            'scan_files'   => 'metzler_webshield_enable_files',
            'scan_fim'     => 'metzler_webshield_enable_fim',
            'scan_database' => 'metzler_webshield_enable_database',
        );
        foreach ( $toggles as $type => $option ) {
            if ( get_option( $option, '1' ) === '1' ) {
                $types[] = $type;
            }
        }
        $types[] = 'scan_config';
        if ( Metzler_Webshield_Vulnerabilities::is_available() ) {
            $types[] = 'scan_vulnerabilities';
        }

        return array_values( array_map( 'sanitize_key', (array) apply_filters( 'metzler_webshield_scan_tasks', $types ) ) );
    }

    /**
     * Queues all enabled scan tasks.
     */
    private static function enqueue_tasks(): void {
        Metzler_Webshield_Storage::delete_scan_lists();
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_queue'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter

        $types = self::planned_tasks();
        foreach ( $types as $type ) {
            $wpdb->insert($table_name, array( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery
                'task_type' => sanitize_key( $type ),
                'payload' => wp_json_encode(array('step' => 'init')),
                'status' => 'pending'
            ));
        }

        $stat_tasks = array();
        foreach ( $types as $type ) {
            $stat_tasks[ $type ] = array( 'checked' => 0, 'seconds' => 0.0, 'done' => false );
        }
        update_option( self::STATS_OPTION, array( 'tasks' => $stat_tasks, 'finished' => false, 'cancelled' => false ), false );

        // Where this scan starts in the log, so the warnings it supersedes can be resolved once it completes
        $logs_table = $wpdb->prefix . 'metzler_webshield_logs'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        update_option( self::SCAN_MARK_OPTION, array(
            'log_id' => (int) $wpdb->get_var( "SELECT MAX(id) FROM $logs_table" ), // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
            'types'  => $types,
        ), false );
    }

    /**
     * Counts of the running or last scan, see STATS_OPTION. Empty before the first scan.
     */
    public static function stats(): array {
        $stats = get_option( self::STATS_OPTION );
        return is_array( $stats ) && isset( $stats['tasks'] ) ? $stats : array();
    }

    /**
     * Adds what one step checked. The numbers come from the scanners (files read, rows searched, checks run),
     * the time is the time the step really worked, so cron runs spread over several calls still add up right.
     */
    private static function stats_add( string $type, array $result, float $seconds ): void {
        $stats = self::stats();
        if ( ! $stats ) return;
        if ( ! isset( $stats['tasks'][ $type ] ) ) {
            $stats['tasks'][ $type ] = array( 'checked' => 0, 'seconds' => 0.0, 'done' => false );
        }
        $stats['tasks'][ $type ]['checked'] += max( 0, (int) ( $result['checked'] ?? 0 ) );
        $stats['tasks'][ $type ]['seconds'] += max( 0.0, $seconds );
        if ( ! empty( $result['complete'] ) ) {
            $stats['tasks'][ $type ]['done'] = true;
        }
        update_option( self::STATS_OPTION, $stats, false );
    }

    private static function stats_finish(): void {
        $stats = self::stats();
        if ( ! $stats ) return;
        $stats['finished'] = true;
        update_option( self::STATS_OPTION, $stats, false );
    }

    /**
     * A completed scan replaces the warnings of the checks it ran: whatever is still a problem was just logged
     * again, so fixed problems (an updated plugin, a deleted file) and duplicates from earlier scans disappear.
     * One-time events (installs, lab results) have log types of their own and stay until the owner resolves them.
     * A cancelled or unfinished scan resolves nothing.
     */
    private static function resolve_superseded(): void {
        $mark = get_option( self::SCAN_MARK_OPTION );
        delete_option( self::SCAN_MARK_OPTION );
        if ( ! is_array( $mark ) || empty( $mark['log_id'] ) ) return;

        $log_types = array();
        foreach ( (array) ( $mark['types'] ?? array() ) as $task_type ) {
            if ( isset( self::TASK_LOG_TYPES[ $task_type ] ) ) {
                $log_types[] = self::TASK_LOG_TYPES[ $task_type ];
            }
        }
        Metzler_Webshield_Logger::resolve_superseded( (int) $mark['log_id'], $log_types );
    }

    private static function run_task( $task ): array {
        $scanners = array(
            'scan_updates' => 'Metzler_Webshield_Scanner_Updates',
            'scan_core'    => 'Metzler_Webshield_Scanner_Core',
            'scan_plugins' => 'Metzler_Webshield_Scanner_Plugins',
            'scan_files'   => 'Metzler_Webshield_Scanner_Files',
            'scan_fim'     => 'Metzler_Webshield_Scanner_FIM',
            'scan_database' => 'Metzler_Webshield_Scanner_Database',
            'scan_config'  => 'Metzler_Webshield_Scanner_Config',
        );
        $payload = json_decode( $task->payload, true );

        if ( 'scan_vulnerabilities' === $task->task_type ) {
            return Metzler_Webshield_Vulnerabilities::run_step( $payload );
        }

        if ( isset( $scanners[ $task->task_type ] ) ) {
            $scanner = new $scanners[ $task->task_type ]();
            return $scanner->run_step( $payload );
        }

        // Unknown task types are handled by add-ons; without a handler the task is finished.
        $result = apply_filters( 'metzler_webshield_run_scan_task', null, $task->task_type, $payload );
        return is_array( $result ) ? $result : array( 'complete' => true );
    }

    public static function cron_start_scan(): void {
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_queue'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query("TRUNCATE TABLE $table_name"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        Metzler_Webshield_Logger::cleanup_old_logs();
        
        update_option('metzler_webshield_last_scan_start', current_time('mysql'));
        
        // Reset threat notice dismissals so admins are re-notified if threats exist after scan
        $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_mws_threat_notice_dismissed_%' OR option_name LIKE '_transient_timeout_mws_threat_notice_dismissed_%'" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery

        Metzler_Webshield_Logger::log(__("Automatic background scan (cron) started...", "metzler-webshield"), "system" );

        self::enqueue_tasks();
        
        self::cron_process_queue();
    }
    
    public static function cron_process_queue(): void {
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_queue'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        
        // Give the cron process enough time to complete
        if ( function_exists('set_time_limit') ) {
            @set_time_limit(300); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
        }
        
        $start_time = time();
        $max_execution_time = 240; // 4 minutes
        
        while ( true ) {
            // Check if we are running out of time
            if ( (time() - $start_time) > $max_execution_time ) {
                Metzler_Webshield_Logger::log(__("Cron scan paused (time limit reached). It will resume on the next run.", "metzler-webshield"), "system", "warning");
                break;
            }
            
            $task = $wpdb->get_row("SELECT * FROM $table_name WHERE status = 'pending' ORDER BY id ASC LIMIT 1"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
            if ( ! $task ) {
                Metzler_Webshield_Storage::delete_scan_lists();
                self::resolve_superseded();
                self::stats_finish();
                Metzler_Webshield_Alerts::after_scan();
                update_option('metzler_webshield_last_scan', current_time('mysql'));
                Metzler_Webshield_Logger::log(__("Automatic background scan completed successfully.", "metzler-webshield"), "system", "success" );
                break;
            }
            
            $task_started = microtime(true);
            $result = self::run_task( $task );
            self::save_result( $task, $result, microtime(true) - $task_started );
        }
    }
}
