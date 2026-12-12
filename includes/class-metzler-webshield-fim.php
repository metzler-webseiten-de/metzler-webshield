<?php
if ( ! defined( 'ABSPATH' ) ) exit;
class Metzler_Webshield_FIM {

    /** Version of what FIM watches, see upgrade_scope(). 3: whole WordPress directory, all PHP extensions. */
    const SCOPE = '3';

    /** Extensions a web server may run as PHP. */
    const EXTENSIONS = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'pht', 'phps', 'inc' );
    
    public static function create_table(): void {
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_fim'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $charset_collate = $wpdb->get_charset_collate(); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter

        $sql = "CREATE TABLE $table_name (
            id bigint(20) NOT NULL AUTO_INCREMENT,
            path_hash varchar(32) NOT NULL,
            file_path text NOT NULL,
            file_hash varchar(32) NOT NULL,
            updated_at datetime DEFAULT CURRENT_TIMESTAMP NOT NULL,
            PRIMARY KEY  (id),
            UNIQUE KEY path_hash (path_hash)
        ) $charset_collate;";

        require_once( ABSPATH . 'wp-admin/includes/upgrade.php' );
        dbDelta( $sql );

        // Ensure old 191-character prefix index is removed to avoid duplicate key collisions on long paths.
        // Only if it exists: dropping a missing index is a database error, which WP-CLI and WP_DEBUG print.
        if ( $wpdb->get_var( "SHOW INDEX FROM $table_name WHERE Key_name = 'file_path'" ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $wpdb->query( "ALTER TABLE $table_name DROP INDEX file_path" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        }
    }
    
    public function init(): void {
        add_action('upgrader_process_complete', array($this, 'on_update_complete'), 10, 2);
    }

    /**
     * Refreshes the baseline only for what the upgrader wrote. Rebuilding all of wp-content here would
     * accept every file planted since the last scan, and an install pushed with a leaked remote
     * management key would accept its own backdoor.
     */
    public function on_update_complete( $upgrader = null, $hook_extra = array() ): void {
        if ( ! get_option('metzler_webshield_fim_last_baseline') ) return; // The first scan builds the baseline

        $hook_extra = is_array($hook_extra) ? $hook_extra : array();
        $type = $hook_extra['type'] ?? '';
        $paths = array();

        if ( $type === 'plugin' || $type === 'theme' ) {
            if ( ( $hook_extra['action'] ?? '' ) === 'install' ) {
                $result = is_object($upgrader) && isset($upgrader->result) && is_array($upgrader->result) ? $upgrader->result : array();
                if ( ! empty($result['destination']) ) {
                    $paths[] = $result['destination'];
                    // Before the refresh, the baseline still knows whether the directory existed
                    $this->log_install( $type, $result['destination'], $this->in_baseline($result['destination']) );
                    self::remember_component( $result['destination'] );
                }
            } else {
                // Single updates pass 'plugin'/'theme', bulk updates 'plugins'/'themes'
                foreach ( (array) ( $hook_extra[$type . 's'] ?? $hook_extra[$type] ?? array() ) as $item ) {
                    if ( $type === 'plugin' ) {
                        $paths[] = dirname($item) === '.' ? WP_PLUGIN_DIR . '/' . $item : WP_PLUGIN_DIR . '/' . dirname($item);
                    } else {
                        $paths[] = get_theme_root($item) . '/' . $item;
                    }
                }
            }
        } elseif ( $type === 'translation' ) {
            $paths[] = WP_LANG_DIR;
        } elseif ( $type === 'core' ) {
            $paths[] = WP_LANG_DIR;
            // Bundled themes and plugins a core update copies into wp-content, set by update-core.php
            foreach ( array_keys( (array) ( $GLOBALS['_new_bundled_files'] ?? array() ) ) as $bundled ) {
                $paths[] = WP_CONTENT_DIR . '/' . $bundled;
            }
        }

        if ( $this->refresh_paths($paths) > 0 ) {
            Metzler_Webshield_Logger::log( __("FIM Baseline was automatically updated for the updated components.", "metzler-webshield"), "system" );
        }
    }

    /**
     * Replaces the baseline rows below each path with the files that are there now.
     * Whole plugin or theme roots are skipped, they would accept unrelated files.
     */
    private function refresh_paths( array $paths ): int {
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_fim'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter

        $content = untrailingslashit(wp_normalize_path(WP_CONTENT_DIR));
        $roots = array_map( function ( $dir ) {
            return untrailingslashit(wp_normalize_path($dir));
        }, array( WP_CONTENT_DIR, WP_PLUGIN_DIR, get_theme_root() ) );

        $refreshed = 0;
        foreach ( array_unique($paths) as $path ) {
            $path = untrailingslashit(wp_normalize_path($path));
            if ( in_array($path, $roots, true) || ! str_starts_with($path, $content . '/') ) continue;

            $relative = self::relative_path($path);
            // Rows of files the update removed or replaced
            $wpdb->query( $wpdb->prepare( "DELETE FROM $table_name WHERE file_path = %s OR file_path LIKE %s", $relative, $wpdb->esc_like($relative) . '/%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter

            $files = is_dir($path) ? $this->get_all_php_files($path) : array();
            if ( is_file($path) && self::is_monitored_name($path) ) {
                $files[] = $path;
            }
            foreach ( $files as $file ) {
                $file_relative = self::relative_path($file);
                $wpdb->replace($table_name, array( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery
                    'path_hash'  => md5($file_relative),
                    'file_path'  => $file_relative,
                    'file_hash'  => md5_file($file),
                    'updated_at' => current_time('mysql')
                ));
            }
            $refreshed++;
        }
        return $refreshed;
    }

    /**
     * A legitimate install looks the same as one pushed by an attacker, so every new install is reported.
     * Replacing an installed plugin or theme with an uploaded package (a manual update) is only noted.
     */
    private function log_install( string $type, string $destination, bool $replaced ): void {
        $relative = self::relative_path( untrailingslashit( wp_normalize_path($destination) ) );
        $user = wp_get_current_user();
        $by = $user->exists() ? $user->user_login : __('no logged-in user (cron, WP-CLI or remote request)', 'metzler-webshield');

        if ( $replaced ) {
            /* translators: 1: plugin or theme directory, 2: user login */
            Metzler_Webshield_Logger::log( sprintf( __('Installed plugin or theme replaced with an uploaded package: %1$s (by %2$s).', 'metzler-webshield'), esc_html($relative), esc_html($by) ), "plugins", "info" );
            return;
        }

        $message = $type === 'theme'
            /* translators: 1: theme directory, 2: user login */
            ? sprintf( __('New theme installed: %1$s (by %2$s). If you did not install it yourself, check it immediately: remote management tools with leaked keys are used to install backdoors.', 'metzler-webshield'), esc_html($relative), esc_html($by) )
            /* translators: 1: plugin directory, 2: user login */
            : sprintf( __('New plugin installed: %1$s (by %2$s). If you did not install it yourself, check it immediately: remote management tools with leaked keys are used to install backdoors.', 'metzler-webshield'), esc_html($relative), esc_html($by) );
        // The trailing slash keeps the token from matching other directories that start with the same name
        $message .= '<br><button type="button" class="button button-small metzler-webshield-q-safe" data-path="install:' . esc_attr($relative) . '/">' . esc_html__('Mark as safe', 'metzler-webshield') . '</button>';

        // A log type of its own: scans do not re-check installs, so their warnings must not resolve this one
        Metzler_Webshield_Logger::log( $message, "install", "warning" );
    }

    private function in_baseline( string $path ): bool {
        // Plugin and theme directories are remembered, their files may be missing from the baseline (wordpress.org plugins)
        $relative = self::relative_path( untrailingslashit( wp_normalize_path($path) ) );
        $known = self::known_components();
        if ( isset( $known[ $relative ] ) ) return true;

        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_fim'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $relative = self::relative_path( untrailingslashit( wp_normalize_path($path) ) );
        return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM $table_name WHERE file_path LIKE %s LIMIT 1", $wpdb->esc_like($relative) . '/%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
    }

    /**
     * Plugin and theme directories that existed at the baseline or were installed since, to tell a manual
     * update (an uploaded package replacing an installed plugin) from a new install.
     */
    private static function known_components(): array {
        $known = get_option( 'metzler_webshield_fim_components', null );
        if ( is_array( $known ) ) return $known;

        $known = array();
        foreach ( self::component_roots() as $dir ) {
            foreach ( (array) glob( $dir . '/*', GLOB_ONLYDIR ) as $sub ) {
                $known[ self::relative_path( (string) $sub ) ] = 1;
            }
        }
        update_option( 'metzler_webshield_fim_components', $known, false );
        return $known;
    }

    private static function remember_component( string $path ): void {
        $known = self::known_components();
        $known[ self::relative_path( untrailingslashit( wp_normalize_path( $path ) ) ) ] = 1;
        update_option( 'metzler_webshield_fim_components', $known, false );
    }

    /**
     * Path relative to the WordPress directory, the same key the other scanners and "Mark as safe" use.
     * A wp-content directory outside of it keeps the old "wp-content/..." keys.
     */
    public static function relative_path( string $file ): string {
        $normalized_file = wp_normalize_path($file);
        $root = trailingslashit( wp_normalize_path(ABSPATH) );
        if ( str_starts_with( $normalized_file, $root ) ) {
            return substr( $normalized_file, strlen($root) );
        }
        $normalized_content = wp_normalize_path(WP_CONTENT_DIR);
        return 'wp-content/' . ltrim(str_ireplace($normalized_content, '', $normalized_file), '/');
    }

    /**
     * Directories FIM walks: the whole WordPress directory, and wp-content when it lives elsewhere.
     */
    public static function roots(): array {
        $roots = array( untrailingslashit( wp_normalize_path(ABSPATH) ) );
        $content = untrailingslashit( wp_normalize_path(WP_CONTENT_DIR) );
        if ( ! str_starts_with( $content . '/', $roots[0] . '/' ) ) {
            $roots[] = $content;
        }
        return $roots;
    }

    /**
     * All files FIM watches.
     */
    public static function all_monitored_files(): array {
        $files = array();
        foreach ( self::roots() as $root ) {
            $files = array_merge( $files, self::monitored_php_files( $root ) );
        }
        return array_values( array_unique( $files ) );
    }

    public function build_baseline(): int {
        self::create_table();

        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_fim'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter

        $files = self::all_monitored_files();

        $wpdb->query("TRUNCATE TABLE $table_name"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter

        $wpdb->query("START TRANSACTION"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter

        foreach ($files as $file) {
            $relative_path = self::relative_path($file);

            $wpdb->insert($table_name, array( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery
                'path_hash'  => md5($relative_path),
                'file_path'  => $relative_path,
                'file_hash'  => md5_file($file),
                'updated_at' => current_time('mysql')
            ));
        }
        
        $wpdb->query("COMMIT"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
        
        update_option('metzler_webshield_fim_last_baseline', current_time('mysql'));
        update_option('metzler_webshield_fim_scope', self::SCOPE, false);
        delete_option('metzler_webshield_fim_components');
        self::known_components();
        return count($files);
    }
    
    public function accept_file($relative_path): bool {
        if ( str_contains( $relative_path, '..' ) ) return false;
        
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_fim'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        
        $relative_path = ltrim(wp_normalize_path($relative_path), '/');
        $abs_path = wp_normalize_path(ABSPATH) . $relative_path;
        
        if ( file_exists($abs_path) ) {
            $hash = md5_file($abs_path);
            $wpdb->replace($table_name, array( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                'path_hash'  => md5($relative_path),
                'file_path'  => $relative_path,
                'file_hash'  => $hash,
                'updated_at' => current_time('mysql')
            ));
            return true;
        }
        return false;
    }
    
    private function get_all_php_files($base): array {
        return self::monitored_php_files( (string) $base );
    }

    /**
     * Plugin and theme directories, to tell a new install from an update.
     */
    public static function component_roots(): array {
        $dirs = array( WP_PLUGIN_DIR, get_theme_root() );
        foreach ( (array) ( $GLOBALS['wp_theme_directories'] ?? array() ) as $dir ) {
            $dirs[] = $dir;
        }
        $never = array( untrailingslashit( wp_normalize_path( WP_CONTENT_DIR ) ), untrailingslashit( wp_normalize_path( ABSPATH ) ) );
        $dirs  = array_map( function ( $dir ) {
            return untrailingslashit( wp_normalize_path( (string) $dir ) );
        }, $dirs );
        return array_values( array_diff( array_unique( $dirs ), $never ) );
    }

    /**
     * Directories FIM leaves to the core check, which compares them with the official WordPress checksums
     * and reports every file that does not belong there.
     */
    public static function excluded_dirs(): array {
        $root = untrailingslashit( wp_normalize_path(ABSPATH) );
        return array( $root . '/wp-admin', $root . '/wp-includes' );
    }

    /**
     * Files FIM watches: everything a web server may execute as PHP. Configuration files like .htaccess are
     * left to the file scanner, which knows the dangerous directives; plugins rewrite them all the time.
     */
    public static function is_monitored_name( string $path ): bool {
        $ext = strtolower( pathinfo( $path, PATHINFO_EXTENSION ) );
        return in_array( $ext, self::EXTENSIONS, true );
    }

    /**
     * Core files in the WordPress directory itself: the core check compares them with the official
     * checksums and reports unknown wp-*.php files, the config check watches wp-config.php.
     */
    private static function is_core_root_file( string $path ): bool {
        $path = wp_normalize_path($path);
        if ( dirname($path) !== untrailingslashit( wp_normalize_path(ABSPATH) ) ) return false;
        $name = strtolower( basename($path) );
        return in_array( $name, array( 'index.php', 'xmlrpc.php' ), true ) || str_starts_with( $name, 'wp-' );
    }

    /**
     * Executable files below $base that FIM watches, without descending into the excluded directories.
     */
    public static function monitored_php_files( string $base ): array {
        $files = array();
        if ( ! is_dir($base) ) return $files;

        $excluded = self::excluded_dirs();
        foreach ( $excluded as $dir ) {
            $normalized_base = untrailingslashit( wp_normalize_path( $base ) );
            if ( $normalized_base === $dir || str_starts_with( $normalized_base . '/', $dir . '/' ) ) return $files;
        }

        try {
            $directory = new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS );
            $filter = new RecursiveCallbackFilterIterator( $directory, function ( $current ) use ( $excluded ) {
                if ( $current->isDir() ) {
                    return ! in_array( untrailingslashit( wp_normalize_path( $current->getPathname() ) ), $excluded, true );
                }
                return true;
            } );
            $iterator = new RecursiveIteratorIterator( $filter );

            foreach ( $iterator as $path ) {
                if ( $path->isFile() && self::is_monitored_name( $path->getFilename() ) && ! self::is_core_root_file( $path->getPathname() ) && ! Metzler_Webshield_Storage::is_own_file($path->getPathname()) ) {
                    $files[] = $path->getPathname();
                }
            }
        } catch (Exception $e) {}

        return $files;
    }

    /**
     * Earlier versions watched only .php files in wp-content outside the plugin and theme folders. When the
     * scope grows, the files in the new area are added to the baseline once as they are now, like at the
     * first scan; otherwise every one of them would be reported as new. They are still searched for malware.
     *
     * @return int Number of files added.
     */
    public static function upgrade_scope(): int {
        if ( get_option( 'metzler_webshield_fim_scope' ) === self::SCOPE ) return 0;
        global $wpdb;
        $table_name = $wpdb->prefix . 'metzler_webshield_fim'; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $known = array_flip( (array) $wpdb->get_col( "SELECT file_path FROM $table_name" ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $added = 0;
        foreach ( self::all_monitored_files() as $file ) {
            $relative = self::relative_path( $file );
            if ( isset( $known[ $relative ] ) ) continue;
            // Never overwrite a row: a changed file must still be reported
            $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO $table_name (path_hash, file_path, file_hash, updated_at) VALUES (%s, %s, %s, %s)", md5( $relative ), $relative, (string) md5_file( $file ), current_time( 'mysql' ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $added++;
        }
        update_option( 'metzler_webshield_fim_scope', self::SCOPE, false );
        return $added;
    }
}
