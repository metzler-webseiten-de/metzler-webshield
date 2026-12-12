<?php
if ( ! defined( 'ABSPATH' ) ) exit;
class Metzler_Webshield_Scanner_FIM {
    /** Per scanner run: a baseline cached across runs would miss rows written by updates in between. */
    private $baseline = null;

    public function run_step($payload): array {
        $step = $payload['step'] ?? 'init';
        
        if ( $step === 'init' ) {
            $last_baseline = get_option('metzler_webshield_fim_last_baseline');
            if ( ! $last_baseline ) {
                Metzler_Webshield_Logger::log(__("Initial system baseline is being generated in the background...", "metzler-webshield"), "system" );
                $fim = new Metzler_Webshield_FIM();
                $fim->build_baseline();
                Metzler_Webshield_Logger::log(__("System baseline set successfully. All future file changes will now be monitored.", "metzler-webshield"), "system", "success");
                return array('complete' => true); // No need to scan right after building it
            }

            Metzler_Webshield_Logger::log(__("Starting File Integrity Monitoring across the WordPress directory...", "metzler-webshield"), "system" );
            
            new Metzler_Webshield_FIM();
            $added = Metzler_Webshield_FIM::upgrade_scope();
            if ( $added > 0 ) {
                /* translators: %d: number of files */
                Metzler_Webshield_Logger::log(sprintf( _n( 'File Integrity Monitoring now also watches the main directory, themes, plugins and all PHP file types. %d file was added to the baseline as it is now; from now on new and changed files there are reported.', 'File Integrity Monitoring now also watches the main directory, themes, plugins and all PHP file types. %d files were added to the baseline as they are now; from now on new and changed files there are reported.', $added, 'metzler-webshield' ), $added ), "system", "info");
            }
            $this->report_mu_plugins();

            $files = Metzler_Webshield_FIM::all_monitored_files();
            $next_payload = array('step' => 'process', 'index' => 0);
            // Without a writable storage directory the list travels in the payload
            if ( ! Metzler_Webshield_Storage::save_scan_list( 'fim', $files ) ) {
                $next_payload['files'] = $files;
            }

            return array(
                'complete' => false,
                'next_payload' => $next_payload,
                'message' => __('FIM scanner running...', 'metzler-webshield')
            );
        }
        
        if ( $step === 'process' ) {
            $files = $payload['files'] ?? Metzler_Webshield_Storage::load_scan_list( 'fim' );
            $baseline = $this->load_baseline();
            $index = isset($payload['index']) ? intval($payload['index']) : 0;
            $batch_size = 200; 
            
            $total = count($files);
            $end = min($index + $batch_size, $total);
            $checked = 0;

            // The plugin check already compared these with wordpress.org and reported unknown files in them
            $verified = get_transient( 'metzler_webshield_plugin_verified' );
            $verified = is_array($verified) ? $verified : array();
            $wporg_dirs = array();
            foreach ( array_keys($verified) as $path ) {
                $parts = explode( '/', (string) $path );
                if ( count($parts) > 3 ) $wporg_dirs[ implode( '/', array_slice( $parts, 0, 3 ) ) . '/' ] = true;
            }
            $plugins_rel = trailingslashit( Metzler_Webshield_FIM::relative_path( WP_PLUGIN_DIR ) );
            $mu_dir = untrailingslashit( wp_normalize_path( self::mu_dir() ) );

            for ( $i = $index; $i < $end; $i++ ) {
                $file = $files[$i];
                $relative_path = Metzler_Webshield_FIM::relative_path( $file );

                if ( Metzler_Webshield_Findings::is_ignored( $relative_path ) ) {
                    continue;
                }
                if ( str_starts_with( $relative_path, $plugins_rel ) ) {
                    $plugin_dir = implode( '/', array_slice( explode( '/', $relative_path ), 0, substr_count( $plugins_rel, '/' ) + 1 ) ) . '/';
                    if ( isset( $wporg_dirs[ $plugin_dir ] ) ) continue;
                }
                
                $checked++;
                $actual_hash = md5_file($file);
                $path_hash   = md5($relative_path);
                
                $baseline_hash = $baseline['hash'][$path_hash] ?? $baseline['path'][$relative_path] ?? null;

                // Logs, caches and empty index.php files that plugins rewrite all the time, none of them can run code
                if ( $baseline_hash !== $actual_hash && Metzler_Webshield_Scanner_Files::is_inert_php($file) ) {
                    continue;
                }

                // New must-use plugins are reported by report_mu_plugins()
                if ( $baseline_hash === null && dirname( wp_normalize_path($file) ) === $mu_dir ) {
                    continue;
                }

                if ( $baseline_hash === null ) {
                    // File is new!
                    $actions = '<br><button type="button" class="button button-small metzler-webshield-q-safe" data-path="'.esc_attr($relative_path).'">' . esc_html__('Mark as safe', 'metzler-webshield') . '</button> ';
                    $actions .= '<button type="button" class="button button-small button-primary metzler-webshield-q-move" data-path="'.esc_attr($relative_path).'" style="background:#d63638;border-color:#d63638;">' . esc_html__('Move to quarantine', 'metzler-webshield') . '</button>';
                    $actions .= Metzler_Webshield_Findings::lab_button( $relative_path );
                    /* translators: 1: file path, 2: action buttons */
                    Metzler_Webshield_Logger::log(sprintf( __('FIM Alert: New, unknown file found -> %1$s%2$s', 'metzler-webshield'), esc_html($relative_path), $actions ), "fim", "error");
                    Metzler_Webshield_Findings::report( $relative_path, $file, 'fim', 'fim-new' );
                } else if ( $baseline_hash !== $actual_hash ) {
                    // File is modified!
                    $actions = '<br><button type="button" class="button button-small metzler-webshield-q-safe" data-path="'.esc_attr($relative_path).'">' . esc_html__('Mark as safe', 'metzler-webshield') . '</button> ';
                    $actions .= '<button type="button" class="button button-small button-primary metzler-webshield-q-move" data-path="'.esc_attr($relative_path).'" style="background:#d63638;border-color:#d63638;">' . esc_html__('Move to quarantine', 'metzler-webshield') . '</button>';
                    $actions .= Metzler_Webshield_Findings::lab_button( $relative_path );
                    /* translators: 1: file path, 2: action buttons */
                    Metzler_Webshield_Logger::log(sprintf( __('FIM Alert: File modified after snapshot -> %1$s%2$s', 'metzler-webshield'), esc_html($relative_path), $actions ), "fim", "error");
                    Metzler_Webshield_Findings::report( $relative_path, $file, 'fim', 'fim-modified' );
                }
            }
            
            if ( $end >= $total ) {
                /* translators: %d: number of files checked */
                Metzler_Webshield_Logger::log(sprintf( __("File Integrity Monitoring completed. (Checked: %d files)", "metzler-webshield"), $total ), "system", "success");
                return array('complete' => true, 'checked' => $checked, 'message' => __('FIM scan completed', 'metzler-webshield'));
            }
            
            return array(
                'complete' => false,
                'checked' => $checked,
                'next_payload' => isset($payload['files']) ? array('step' => 'process', 'files' => $files, 'index' => $end) : array('step' => 'process', 'index' => $end),
                /* translators: 1: current index, 2: total files */
                'message' => sprintf(__('FIM scan (%1$d/%2$d)...', 'metzler-webshield'), $end, $total)
            );
        }
        
        return array('complete' => true);
    }
    
    private static function mu_dir(): string {
        return defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
    }

    /**
     * Must-use plugins run on every request, cannot be deactivated and are easy to miss in the plugin list, so
     * attackers like them for backdoors. Most sites have none, so every one is reported until it is marked as
     * safe (only its current content: a later change is reported again). Some hosts install their own.
     */
    private function report_mu_plugins(): void {
        $dir = self::mu_dir();
        if ( ! is_dir($dir) ) return;
        $baseline = $this->load_baseline();
        foreach ( (array) glob( $dir . '/*.php' ) as $file ) {
            if ( ! is_file($file) || Metzler_Webshield_Storage::is_own_file($file) ) continue;
            // Firewall bootstrapper of beta versions, removed on uninstall
            if ( basename($file) === 'metzler-webshield-waf-boot.php' ) continue;
            $relative = Metzler_Webshield_FIM::relative_path( $file );
            if ( Metzler_Webshield_Findings::is_ignored( $relative ) ) continue;

            $is_new = null === ( $baseline['hash'][ md5($relative) ] ?? $baseline['path'][ $relative ] ?? null );
            $actions = '<br><button type="button" class="button button-small metzler-webshield-q-safe" data-path="'.esc_attr($relative).'">' . esc_html__('Mark as safe', 'metzler-webshield') . '</button> ';
            $actions .= '<button type="button" class="button button-small button-primary metzler-webshield-q-move" data-path="'.esc_attr($relative).'" style="background:#d63638;border-color:#d63638;">' . esc_html__('Move to quarantine', 'metzler-webshield') . '</button>';
            $actions .= Metzler_Webshield_Findings::lab_button( $relative );
            if ( $is_new ) {
                /* translators: 1: file path, 2: action buttons */
                $message = sprintf( __('Critical: New must-use plugin appeared since the last scan: %1$s. Must-use plugins run on every request and cannot be deactivated, attackers use them to hide backdoors. If you or your host did not add it, move it to quarantine.%2$s', 'metzler-webshield'), esc_html($relative), $actions );
            } else {
                /* translators: 1: file path, 2: action buttons */
                $message = sprintf( __('Must-use plugin found: %1$s. Most sites have none; they run on every request and do not show up among the normal plugins. Some hosts install their own. If you know it, mark it as safe.%2$s', 'metzler-webshield'), esc_html($relative), $actions );
            }
            Metzler_Webshield_Logger::log( $message, "fim", $is_new ? "error" : "warning" );
            Metzler_Webshield_Findings::report( $relative, $file, 'fim', 'mu-plugin' );
        }
    }

    /**
     * The whole baseline in one query instead of one query per file. Rows from before
     * path_hash existed are matched by their path.
     */
    private function load_baseline(): array {
        if ( $this->baseline !== null ) return $this->baseline;
        $baseline = &$this->baseline;
        
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_fim'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $rows = $wpdb->get_results("SELECT path_hash, file_path, file_hash FROM $table_name", ARRAY_A) ?: array(); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        
        $baseline = array('hash' => array(), 'path' => array());
        foreach ( $rows as $row ) {
            if ( $row['path_hash'] !== '' ) {
                $baseline['hash'][$row['path_hash']] = $row['file_hash'];
            } else {
                $baseline['path'][$row['file_path']] = $row['file_hash'];
            }
        }
        return $baseline;
    }
}
