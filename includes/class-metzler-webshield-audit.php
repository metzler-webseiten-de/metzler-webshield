<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Audit log: who did what on the site, from which IP address.
 *
 * Records sign-ins (also failed ones), user and role changes, plugin, theme and core changes, files deleted
 * or edited through WordPress, important settings and the actions taken in Metzler Webshield itself.
 * It stays on the site; nothing is sent anywhere. Entries are kept for RETENTION_DAYS days and cannot be
 * cleared from the dashboard, so an intruder with an administrator account cannot wipe them with one click.
 *
 * Files changed or deleted without WordPress (FTP, SSH, a webshell) fire no hook and cannot be recorded
 * here; the scanner finds those.
 */
class Metzler_Webshield_Audit {

    const DB_VERSION        = '1';
    const DB_VERSION_OPTION = 'metzler_webshield_audit_db_version';
    const RETENTION_DAYS    = 90;
    const PAGE_SIZE         = 50;

    /** Failed sign-ins of one IP address within this window are one entry with a counter. */
    const FAILED_LOGIN_WINDOW = 15 * MINUTE_IN_SECONDS;

    /** Settings an intruder changes to take over or hide in a site. */
    const WATCHED_OPTIONS = array( 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role', 'blog_public' );

    /** Event => category, the categories are the filters of the audit log tab. */
    const EVENTS = array(
        'login'              => 'logins',
        'login_failed'       => 'logins',
        'login_held'         => 'logins',
        'logout'             => 'logins',
        'password_reset'     => 'logins',
        'password_changed'   => 'users',
        'email_changed'      => 'users',
        'user_created'       => 'users',
        'user_deleted'       => 'users',
        'role_changed'       => 'users',
        'plugin_installed'   => 'software',
        'plugin_updated'     => 'software',
        'plugin_activated'   => 'software',
        'plugin_deactivated' => 'software',
        'plugin_deleted'     => 'software',
        'theme_installed'    => 'software',
        'theme_updated'      => 'software',
        'theme_switched'     => 'software',
        'theme_deleted'      => 'software',
        'core_updated'       => 'software',
        'file_edited'        => 'files',
        'file_deleted'       => 'files',
        'media_deleted'      => 'files',
        'content_deleted'    => 'files',
        'file_quarantined'   => 'files',
        'file_restored'      => 'files',
        'file_restored_original' => 'files',
        'quarantine_deleted' => 'files',
        'file_marked_safe'   => 'files',
        'option_changed'     => 'settings',
        'webshield_settings' => 'settings',
        'log_cleared'        => 'settings',
    );

    private static function table(): string {
        global $wpdb;
        return $wpdb->prefix . 'metzler_webshield_audit';
    }

    public static function create_table(): void {
        global $wpdb;
        $table_name = self::table(); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $charset_collate = $wpdb->get_charset_collate(); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter

        $sql = "CREATE TABLE $table_name (
            id bigint(20) NOT NULL AUTO_INCREMENT,
            time datetime NOT NULL,
            event varchar(32) NOT NULL,
            category varchar(16) NOT NULL,
            user_id bigint(20) unsigned NOT NULL DEFAULT 0,
            user_login varchar(60) NOT NULL DEFAULT '',
            ip varchar(45) NOT NULL DEFAULT '',
            object varchar(255) NOT NULL DEFAULT '',
            details text NOT NULL,
            count int(10) unsigned NOT NULL DEFAULT 1,
            PRIMARY KEY  (id),
            KEY time (time),
            KEY category (category,id)
        ) $charset_collate;";

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta( $sql );
        update_option( self::DB_VERSION_OPTION, self::DB_VERSION );
    }

    /**
     * Plugin updates do not run the activation hook, so the table is created on first use.
     */
    private static function ensure_table(): bool {
        if ( get_option( self::DB_VERSION_OPTION ) === self::DB_VERSION ) {
            return true;
        }
        self::create_table();
        return get_option( self::DB_VERSION_OPTION ) === self::DB_VERSION;
    }

    public static function init(): void {
        // Sign-ins
        add_action( 'wp_login', array( __CLASS__, 'on_login' ), 10, 2 );
        add_action( 'wp_login_failed', array( __CLASS__, 'on_login_failed' ), 10, 2 );
        add_action( 'wp_logout', array( __CLASS__, 'on_logout' ), 10, 1 );
        add_action( 'after_password_reset', array( __CLASS__, 'on_password_reset' ), 10, 1 );

        // Users
        add_action( 'user_register', array( __CLASS__, 'on_user_register' ), 10, 1 );
        add_action( 'delete_user', array( __CLASS__, 'on_delete_user' ), 10, 1 );
        add_action( 'set_user_role', array( __CLASS__, 'on_set_user_role' ), 10, 3 );
        add_action( 'profile_update', array( __CLASS__, 'on_profile_update' ), 10, 2 );

        // Plugins, themes, core
        add_action( 'activated_plugin', array( __CLASS__, 'on_plugin_activated' ), 10, 1 );
        add_action( 'deactivated_plugin', array( __CLASS__, 'on_plugin_deactivated' ), 10, 1 );
        add_action( 'deleted_plugin', array( __CLASS__, 'on_plugin_deleted' ), 10, 2 );
        add_action( 'upgrader_process_complete', array( __CLASS__, 'on_upgrade' ), 10, 2 );
        add_action( 'switch_theme', array( __CLASS__, 'on_switch_theme' ), 10, 3 );
        add_action( 'deleted_theme', array( __CLASS__, 'on_theme_deleted' ), 10, 2 );

        // Files and content
        add_action( 'wp_ajax_edit-theme-plugin-file', array( __CLASS__, 'on_file_editor' ), 0 );
        add_filter( 'wp_delete_file', array( __CLASS__, 'on_delete_file' ), 10, 1 );
        add_action( 'delete_attachment', array( __CLASS__, 'on_delete_attachment' ), 10, 1 );
        add_action( 'before_delete_post', array( __CLASS__, 'on_delete_post' ), 10, 2 );

        // Settings
        foreach ( self::WATCHED_OPTIONS as $option ) {
            add_action( 'update_option_' . $option, array( __CLASS__, 'on_option_updated' ), 10, 3 );
        }

        add_action( 'metzler_webshield_daily_scan', array( __CLASS__, 'cleanup' ) );
    }

    /**
     * Writes one entry. The acting user is the signed-in user unless $actor is given; without one it is
     * the system (cron, WP-CLI, automatic updates).
     */
    public static function record( string $event, string $object = '', array $details = array(), $actor = null ): int {
        if ( ! isset( self::EVENTS[ $event ] ) || ! self::ensure_table() ) {
            return 0;
        }

        if ( ! ( $actor instanceof WP_User ) ) {
            $user_id = get_current_user_id();
            $actor   = $user_id ? get_userdata( $user_id ) : null;
        }

        global $wpdb;
        $wpdb->insert( self::table(), array( // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
            'time'       => current_time( 'mysql', true ),
            'event'      => $event,
            'category'   => self::EVENTS[ $event ],
            'user_id'    => $actor ? (int) $actor->ID : 0,
            'user_login' => $actor ? substr( (string) $actor->user_login, 0, 60 ) : self::system_actor(),
            'ip'         => self::ip(),
            'object'     => mb_substr( $object, 0, 255 ),
            'details'    => $details ? (string) wp_json_encode( $details ) : '',
        ) );

        return (int) $wpdb->insert_id;
    }

    /**
     * Name shown for actions without a signed-in user. Prefixed with "@" so it never looks like a real login.
     */
    private static function system_actor(): string {
        if ( defined( 'WP_CLI' ) && WP_CLI ) return '@wp-cli';
        if ( wp_doing_cron() ) return '@cron';
        return '';
    }

    private static function ip(): string {
        if ( defined( 'WP_CLI' ) && WP_CLI ) return '';
        if ( class_exists( 'Metzler_Webshield_Request' ) ) {
            return Metzler_Webshield_Request::client_ip();
        }
        $ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
        return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
    }

    // ---------------------------------------------------------------------------------------------
    // Hook callbacks
    // ---------------------------------------------------------------------------------------------

    public static function on_login( $user_login, $user ): void {
        if ( $user instanceof WP_User ) {
            self::record( 'login', (string) $user_login, array( 'roles' => array_values( (array) $user->roles ) ), $user );
        }
    }

    /**
     * Brute-force bots try thousands of passwords, so the failures of one IP address within
     * FAILED_LOGIN_WINDOW are counted in a single entry, with the user names tried.
     */
    public static function on_login_failed( $username, $error = null ): void {
        $username = substr( sanitize_user( (string) $username ), 0, 60 );

        // Correct password, but the sign-in waits for the email confirmation or the approval of a new administrator
        $code = $error instanceof WP_Error ? (string) $error->get_error_code() : '';
        if ( in_array( $code, array( 'metzler_webshield_new_country', 'metzler_webshield_confirm_sign_in', 'metzler_webshield_admin_pending' ), true ) ) {
            $user = get_user_by( 'login', $username ) ?: get_user_by( 'email', $username );
            self::record( 'login_held', $username, array( 'reason' => $code ), $user ?: new WP_User( 0 ) );
            return;
        }

        $key      = 'metzler_webshield_audit_fail_' . md5( self::ip() );
        $row_id   = (int) get_transient( $key );

        global $wpdb;
        $table_name = self::table(); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        if ( $row_id > 0 && self::ensure_table() ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $row = $wpdb->get_row( $wpdb->prepare( "SELECT details FROM $table_name WHERE id = %d AND event = 'login_failed'", $row_id ) );
            if ( $row ) {
                $details = json_decode( (string) $row->details, true );
                $users   = isset( $details['users'] ) ? (array) $details['users'] : array();
                if ( count( $users ) < 10 && ! in_array( $username, $users, true ) ) {
                    $users[] = $username;
                }
                // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name is $wpdb->prefix plus a constant; %i needs WordPress 6.2
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
                $wpdb->query( $wpdb->prepare(
                    "UPDATE $table_name SET count = count + 1, time = %s, details = %s WHERE id = %d",
                    current_time( 'mysql', true ),
                    (string) wp_json_encode( array( 'users' => $users ) ),
                    $row_id
                ) );
                // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
                set_transient( $key, $row_id, self::FAILED_LOGIN_WINDOW );
                return;
            }
        }

        // The user is not signed in, an empty actor keeps the attempted name out of the "user" column
        $id = self::record( 'login_failed', $username, array( 'users' => array( $username ) ), new WP_User( 0 ) );
        if ( $id ) {
            set_transient( $key, $id, self::FAILED_LOGIN_WINDOW );
        }
    }

    public static function on_logout( $user_id = 0 ): void {
        $user = $user_id ? get_userdata( (int) $user_id ) : null;
        if ( $user ) {
            self::record( 'logout', $user->user_login, array(), $user );
        }
    }

    public static function on_password_reset( $user ): void {
        if ( $user instanceof WP_User ) {
            // Reset through the emailed link: the user is not signed in, but it is their own action
            self::record( 'password_reset', $user->user_login, array(), $user );
        }
    }

    public static function on_user_register( $user_id ): void {
        $user = get_userdata( (int) $user_id );
        if ( $user ) {
            self::record( 'user_created', $user->user_login, array( 'roles' => array_values( (array) $user->roles ), 'email' => $user->user_email ) );
        }
    }

    public static function on_delete_user( $user_id ): void {
        $user = get_userdata( (int) $user_id );
        if ( $user ) {
            self::record( 'user_deleted', $user->user_login, array( 'roles' => array_values( (array) $user->roles ), 'email' => $user->user_email ) );
        }
    }

    public static function on_set_user_role( $user_id, $role, $old_roles ): void {
        // wp_insert_user() sets the first role of a new user, user_created already shows it
        if ( empty( $old_roles ) ) return;
        $user = get_userdata( (int) $user_id );
        if ( $user ) {
            self::record( 'role_changed', $user->user_login, array( 'from' => array_values( (array) $old_roles ), 'to' => array( (string) $role ) ) );
        }
    }

    public static function on_profile_update( $user_id, $old_user_data ): void {
        $user = get_userdata( (int) $user_id );
        if ( ! $user || ! is_object( $old_user_data ) ) return;

        if ( isset( $old_user_data->user_pass ) && $old_user_data->user_pass !== $user->user_pass ) {
            self::record( 'password_changed', $user->user_login );
        }
        if ( isset( $old_user_data->user_email ) && $old_user_data->user_email !== $user->user_email ) {
            self::record( 'email_changed', $user->user_login, array( 'from' => $old_user_data->user_email, 'to' => $user->user_email ) );
        }
    }

    public static function on_plugin_activated( $plugin ): void {
        self::record( 'plugin_activated', self::plugin_label( (string) $plugin ) );
    }

    public static function on_plugin_deactivated( $plugin ): void {
        self::record( 'plugin_deactivated', self::plugin_label( (string) $plugin ) );
    }

    public static function on_plugin_deleted( $plugin, $deleted ): void {
        if ( $deleted ) {
            self::record( 'plugin_deleted', (string) $plugin );
        }
    }

    /**
     * Installs and updates of plugins, themes and core. Translations are left out.
     */
    public static function on_upgrade( $upgrader, $hook_extra ): void {
        $type   = isset( $hook_extra['type'] ) ? (string) $hook_extra['type'] : '';
        $action = isset( $hook_extra['action'] ) ? (string) $hook_extra['action'] : '';

        if ( 'core' === $type ) {
            // $wp_version still holds the old version in this request, version.php already the new one
            $version = get_bloginfo( 'version' );
            $source  = @file_get_contents( ABSPATH . WPINC . '/version.php' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.NoSilencedErrors.Discouraged
            if ( is_string( $source ) && preg_match( '/\$wp_version\s*=\s*\'([^\']+)\'/', $source, $m ) ) {
                $version = $m[1];
            }
            self::record( 'core_updated', 'WordPress ' . $version );
            return;
        }

        if ( 'plugin' === $type ) {
            if ( 'install' === $action && is_object( $upgrader ) && method_exists( $upgrader, 'plugin_info' ) ) {
                $plugin = (string) $upgrader->plugin_info();
                if ( '' !== $plugin ) self::record( 'plugin_installed', self::plugin_label( $plugin ) );
            } elseif ( 'update' === $action ) {
                $plugins = isset( $hook_extra['plugins'] ) ? (array) $hook_extra['plugins'] : ( isset( $hook_extra['plugin'] ) ? array( $hook_extra['plugin'] ) : array() );
                foreach ( $plugins as $plugin ) {
                    self::record( 'plugin_updated', self::plugin_label( (string) $plugin ) );
                }
            }
            return;
        }

        if ( 'theme' === $type ) {
            if ( 'install' === $action && is_object( $upgrader ) && method_exists( $upgrader, 'theme_info' ) ) {
                $theme = $upgrader->theme_info();
                if ( $theme instanceof WP_Theme ) self::record( 'theme_installed', $theme->get( 'Name' ) . ' ' . $theme->get( 'Version' ) );
            } elseif ( 'update' === $action ) {
                $themes = isset( $hook_extra['themes'] ) ? (array) $hook_extra['themes'] : ( isset( $hook_extra['theme'] ) ? array( $hook_extra['theme'] ) : array() );
                foreach ( $themes as $stylesheet ) {
                    $theme = wp_get_theme( (string) $stylesheet );
                    self::record( 'theme_updated', $theme->exists() ? $theme->get( 'Name' ) . ' ' . $theme->get( 'Version' ) : (string) $stylesheet );
                }
            }
        }
    }

    public static function on_switch_theme( $new_name, $new_theme = null, $old_theme = null ): void {
        $details = $old_theme instanceof WP_Theme ? array( 'from' => $old_theme->get( 'Name' ) ) : array();
        self::record( 'theme_switched', (string) $new_name, $details );
    }

    public static function on_theme_deleted( $stylesheet, $deleted ): void {
        if ( $deleted ) {
            self::record( 'theme_deleted', (string) $stylesheet );
        }
    }

    /**
     * Theme and plugin file editor. Runs before WordPress saves the file, so the entry is written even if
     * the edit is then refused (e.g. because of a PHP error); the editor then shows the error to the user.
     */
    public static function on_file_editor(): void {
        // phpcs:disable WordPress.Security.NonceVerification.Missing -- read only, WordPress checks the nonce itself right after
        $file = isset( $_POST['file'] ) ? sanitize_text_field( wp_unslash( $_POST['file'] ) ) : '';
        if ( '' === $file ) return;
        if ( ! empty( $_POST['plugin'] ) ) {
            $object = 'wp-content/plugins/' . $file;
        } elseif ( ! empty( $_POST['theme'] ) ) {
            $object = 'wp-content/themes/' . sanitize_text_field( wp_unslash( $_POST['theme'] ) ) . '/' . $file;
        } else {
            $object = $file;
        }
        // phpcs:enable WordPress.Security.NonceVerification.Missing
        self::record( 'file_edited', $object, array( 'via' => 'editor' ) );
    }

    /**
     * Files deleted through WordPress outside the uploads folder. Media files have an entry of their own
     * (one per attachment instead of one per image size).
     */
    public static function on_delete_file( $file ) {
        if ( is_string( $file ) && '' !== $file ) {
            $uploads = wp_upload_dir( null, false );
            $path    = wp_normalize_path( $file );
            if ( empty( $uploads['basedir'] ) || 0 !== strpos( $path, wp_normalize_path( $uploads['basedir'] ) ) ) {
                self::record( 'file_deleted', self::relative_path( $path ) );
            }
        }
        return $file;
    }

    public static function on_delete_attachment( $post_id ): void {
        $file = get_attached_file( (int) $post_id );
        self::record( 'media_deleted', $file ? self::relative_path( wp_normalize_path( $file ) ) : '#' . (int) $post_id, array( 'title' => get_the_title( (int) $post_id ) ) );
    }

    public static function on_delete_post( $post_id, $post = null ): void {
        $post = $post instanceof WP_Post ? $post : get_post( (int) $post_id );
        if ( ! $post || in_array( $post->post_type, array( 'attachment', 'revision', 'nav_menu_item', 'customize_changeset', 'oembed_cache', 'wp_global_styles' ), true ) ) return;
        if ( 'auto-draft' === $post->post_status ) return;
        $type = get_post_type_object( $post->post_type );
        if ( ! $type || ! $type->public ) return;

        self::record( 'content_deleted', $post->post_title !== '' ? $post->post_title : '#' . $post->ID, array( 'type' => $post->post_type, 'id' => (int) $post->ID ) );
    }

    public static function on_option_updated( $old_value, $value, $option ): void {
        self::record( 'option_changed', (string) $option, array( 'from' => self::short_value( $old_value ), 'to' => self::short_value( $value ) ) );
    }

    // ---------------------------------------------------------------------------------------------
    // Reading
    // ---------------------------------------------------------------------------------------------

    /**
     * Newest entries first. $before_id pages backwards, $category filters by one of self::EVENTS' categories.
     */
    public static function get_entries( string $category = '', int $before_id = 0, int $limit = self::PAGE_SIZE ): array {
        if ( get_option( self::DB_VERSION_OPTION ) !== self::DB_VERSION ) return array();

        global $wpdb;
        $table_name = self::table(); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        $where  = array( '1=1' );
        $params = array();
        if ( '' !== $category && in_array( $category, array_unique( array_values( self::EVENTS ) ), true ) ) {
            $where[]  = 'category = %s';
            $params[] = $category;
        }
        if ( $before_id > 0 ) {
            $where[]  = 'id < %d';
            $params[] = $before_id;
        }
        $params[] = max( 1, min( 200, $limit ) );

        // $where only holds the fixed conditions above with placeholders, their values are in $params
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table_name WHERE " . implode( ' AND ', $where ) . ' ORDER BY id DESC LIMIT %d', $params ) ) ?: array();
    }

    public static function cleanup(): void {
        if ( get_option( self::DB_VERSION_OPTION ) !== self::DB_VERSION ) return;
        global $wpdb;
        $table_name = self::table(); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query( $wpdb->prepare( "DELETE FROM $table_name WHERE time < %s", gmdate( 'Y-m-d H:i:s', time() - self::RETENTION_DAYS * DAY_IN_SECONDS ) ) );
    }

    public static function categories(): array {
        return array(
            ''         => __( 'All', 'metzler-webshield' ),
            'logins'   => __( 'Sign-ins', 'metzler-webshield' ),
            'users'    => __( 'Users', 'metzler-webshield' ),
            'software' => __( 'Plugins & themes', 'metzler-webshield' ),
            'files'    => __( 'Files & content', 'metzler-webshield' ),
            'settings' => __( 'Settings', 'metzler-webshield' ),
        );
    }

    public static function event_label( string $event ): string {
        $labels = array(
            'login'              => __( 'Signed in', 'metzler-webshield' ),
            'login_failed'       => __( 'Failed sign-in', 'metzler-webshield' ),
            'login_held'         => __( 'Sign-in held for confirmation', 'metzler-webshield' ),
            'logout'             => __( 'Signed out', 'metzler-webshield' ),
            'password_reset'     => __( 'Password reset by email', 'metzler-webshield' ),
            'password_changed'   => __( 'Password changed', 'metzler-webshield' ),
            'email_changed'      => __( 'Email address changed', 'metzler-webshield' ),
            'user_created'       => __( 'User created', 'metzler-webshield' ),
            'user_deleted'       => __( 'User deleted', 'metzler-webshield' ),
            'role_changed'       => __( 'Role changed', 'metzler-webshield' ),
            'plugin_installed'   => __( 'Plugin installed', 'metzler-webshield' ),
            'plugin_updated'     => __( 'Plugin updated', 'metzler-webshield' ),
            'plugin_activated'   => __( 'Plugin activated', 'metzler-webshield' ),
            'plugin_deactivated' => __( 'Plugin deactivated', 'metzler-webshield' ),
            'plugin_deleted'     => __( 'Plugin deleted', 'metzler-webshield' ),
            'theme_installed'    => __( 'Theme installed', 'metzler-webshield' ),
            'theme_updated'      => __( 'Theme updated', 'metzler-webshield' ),
            'theme_switched'     => __( 'Theme switched', 'metzler-webshield' ),
            'theme_deleted'      => __( 'Theme deleted', 'metzler-webshield' ),
            'core_updated'       => __( 'WordPress updated', 'metzler-webshield' ),
            'file_edited'        => __( 'File edited in the editor', 'metzler-webshield' ),
            'file_deleted'       => __( 'File deleted', 'metzler-webshield' ),
            'media_deleted'      => __( 'Media file deleted', 'metzler-webshield' ),
            'content_deleted'    => __( 'Content permanently deleted', 'metzler-webshield' ),
            'file_quarantined'   => __( 'File moved to quarantine', 'metzler-webshield' ),
            'file_restored'      => __( 'File restored from quarantine', 'metzler-webshield' ),
            'file_restored_original' => __( 'Original restored from WordPress.org', 'metzler-webshield' ),
            'quarantine_deleted' => __( 'Quarantined file deleted', 'metzler-webshield' ),
            'file_marked_safe'   => __( 'File marked as safe', 'metzler-webshield' ),
            'option_changed'     => __( 'Setting changed', 'metzler-webshield' ),
            'webshield_settings' => __( 'Metzler Webshield settings changed', 'metzler-webshield' ),
            'log_cleared'        => __( 'Technical log cleared', 'metzler-webshield' ),
        );
        return $labels[ $event ] ?? $event;
    }

    /**
     * Table rows for the audit log tab, shared by the first render and the AJAX pages.
     */
    public static function render_rows( array $entries ): string {
        $html = '';
        foreach ( $entries as $entry ) {
            $details = json_decode( (string) $entry->details, true );
            $time    = get_date_from_gmt( (string) $entry->time, get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) );

            if ( '' !== $entry->user_login && '@' !== $entry->user_login[0] ) {
                $who = esc_html( $entry->user_login );
            } elseif ( '@cron' === $entry->user_login ) {
                $who = '<em>' . esc_html__( 'System (scheduled task)', 'metzler-webshield' ) . '</em>';
            } elseif ( '@wp-cli' === $entry->user_login ) {
                $who = '<em>WP-CLI</em>';
            } else {
                $who = '<em>' . esc_html__( 'Not signed in', 'metzler-webshield' ) . '</em>';
            }

            $label = esc_html( self::event_label( (string) $entry->event ) );
            if ( (int) $entry->count > 1 ) {
                /* translators: %d: number of attempts */
                $label .= ' <strong>' . esc_html( sprintf( __( '(%d×)', 'metzler-webshield' ), (int) $entry->count ) ) . '</strong>';
            }

            $html .= sprintf(
                '<tr class="metzler-webshield-audit-%1$s" data-id="%2$d"><td>%3$s</td><td>%4$s</td><td><code>%5$s</code></td><td>%6$s</td><td>%7$s%8$s</td></tr>',
                esc_attr( (string) $entry->category ),
                (int) $entry->id,
                esc_html( $time ),
                $who,
                esc_html( '' !== $entry->ip ? $entry->ip : '–' ),
                $label,
                '' !== $entry->object ? '<code style="word-break:break-all;">' . esc_html( $entry->object ) . '</code>' : '',
                is_array( $details ) ? self::render_details( (string) $entry->event, $details, '' !== $entry->object ) : ''
            );
        }
        return $html;
    }

    private static function render_details( string $event, array $details, bool $below_object ): string {
        $parts = array();
        if ( isset( $details['from'], $details['to'] ) ) {
            $parts[] = esc_html( self::short_value( $details['from'] ) ) . ' → ' . esc_html( self::short_value( $details['to'] ) );
        } elseif ( isset( $details['from'] ) ) {
            /* translators: %s: previous value */
            $parts[] = esc_html( sprintf( __( 'before: %s', 'metzler-webshield' ), self::short_value( $details['from'] ) ) );
        }
        if ( ! empty( $details['roles'] ) ) {
            $parts[] = esc_html( implode( ', ', (array) $details['roles'] ) );
        }
        if ( 'login_failed' === $event && ! empty( $details['users'] ) && count( (array) $details['users'] ) > 1 ) {
            /* translators: %s: user names */
            $parts[] = esc_html( sprintf( __( 'user names tried: %s', 'metzler-webshield' ), implode( ', ', (array) $details['users'] ) ) );
        }
        if ( ! empty( $details['reason'] ) ) {
            $reasons = array(
                'metzler_webshield_new_country'     => __( 'sign-in from a new country, waiting for the email confirmation', 'metzler-webshield' ),
                'metzler_webshield_confirm_sign_in' => __( 'waiting for the email confirmation', 'metzler-webshield' ),
                'metzler_webshield_admin_pending'   => __( 'new administrator, not approved yet', 'metzler-webshield' ),
            );
            $parts[] = esc_html( $reasons[ $details['reason'] ] ?? (string) $details['reason'] );
        }
        if ( ! empty( $details['changed'] ) ) {
            $parts[] = esc_html( implode( ', ', (array) $details['changed'] ) );
        }
        return $parts ? ( $below_object ? '<br>' : '' ) . '<span class="description">' . implode( ' · ', $parts ) . '</span>' : '';
    }

    // ---------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------

    private static function plugin_label( string $plugin_file ): string {
        $path = WP_PLUGIN_DIR . '/' . $plugin_file;
        if ( '' !== $plugin_file && is_file( $path ) ) {
            if ( ! function_exists( 'get_plugin_data' ) ) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }
            $data = get_plugin_data( $path, false, false );
            if ( ! empty( $data['Name'] ) ) {
                return trim( $data['Name'] . ' ' . $data['Version'] ) . ' (' . $plugin_file . ')';
            }
        }
        return $plugin_file;
    }

    private static function relative_path( string $path ): string {
        $root = wp_normalize_path( ABSPATH );
        return 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : $path;
    }

    private static function short_value( $value ): string {
        if ( is_bool( $value ) ) return $value ? 'true' : 'false';
        if ( is_array( $value ) && $value === array_filter( $value, 'is_scalar' ) ) $value = implode( ', ', $value );
        if ( is_array( $value ) || is_object( $value ) ) $value = wp_json_encode( $value );
        $value = (string) $value;
        return mb_strlen( $value ) > 120 ? mb_substr( $value, 0, 117 ) . '...' : $value;
    }
}
