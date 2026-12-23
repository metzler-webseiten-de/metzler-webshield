<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Known vulnerabilities of the installed WordPress core, plugins and themes, for sites connected to the
 * Threat Intelligence Cloud (free key). Slug and version of each component are sent to the API, which
 * compares them with the CVE database (cve.metzler-webshield.de). Results are shown where WordPress shows
 * updates: below the plugin in the plugin list, in Site Health, in the Smart Scan log and as a notice on
 * the dashboard.
 */
class Metzler_Webshield_Vulnerabilities {

    const OPTION     = 'metzler_webshield_vulnerabilities';
    const CHECK_HOOK = 'metzler_webshield_vulnerability_check';
    const FILTER_ARG = 'mws_vulnerable';
    const NOTICE_META = 'metzler_webshield_vuln_notice_dismissed';

    /** Results older than this are fetched again on the next admin page load. */
    const MAX_AGE = DAY_IN_SECONDS;

    const SEVERITY_ORDER = array( 'CRITICAL' => 4, 'HIGH' => 3, 'MEDIUM' => 2, 'LOW' => 1 );

    public static function init(): void {
        add_action( self::CHECK_HOOK, array( __CLASS__, 'refresh' ) );
        add_action( 'metzler_webshield_daily_scan', array( __CLASS__, 'refresh' ) );

        // A changed inventory is checked again shortly after, outside the request that changed it
        add_action( 'upgrader_process_complete', array( __CLASS__, 'schedule_check' ), 20, 0 );
        add_action( 'activated_plugin', array( __CLASS__, 'schedule_check' ), 10, 0 );
        add_action( 'deleted_plugin', array( __CLASS__, 'schedule_check' ), 10, 0 );
        add_action( 'switch_theme', array( __CLASS__, 'schedule_check' ), 10, 0 );
        add_action( 'metzler_webshield_license_verified', array( __CLASS__, 'schedule_check' ), 10, 0 );
        add_action( 'metzler_webshield_license_removed', array( __CLASS__, 'clear' ) );

        add_filter( 'site_status_tests', array( __CLASS__, 'register_site_health_test' ) );

        if ( is_admin() ) {
            add_action( 'admin_init', array( __CLASS__, 'maybe_schedule_stale_check' ) );
            add_action( 'after_plugin_row', array( __CLASS__, 'render_plugin_row' ), 10, 2 );
            add_filter( 'views_plugins', array( __CLASS__, 'add_plugins_view' ) );
            add_filter( 'all_plugins', array( __CLASS__, 'filter_plugins_view' ) );
            add_action( 'admin_notices', array( __CLASS__, 'render_dashboard_notice' ) );
            add_action( 'wp_ajax_metzler_webshield_dismiss_vuln_notice', array( __CLASS__, 'ajax_dismiss_notice' ) );
        }
    }

    // ---------------------------------------------------------------------
    // Data
    // ---------------------------------------------------------------------

    public static function is_available(): bool {
        return Metzler_Webshield::is_cloud_connected();
    }

    public static function schedule_check(): void {
        if ( ! self::is_available() || wp_next_scheduled( self::CHECK_HOOK ) ) {
            return;
        }
        wp_schedule_single_event( time() + MINUTE_IN_SECONDS, self::CHECK_HOOK );
    }

    public static function maybe_schedule_stale_check(): void {
        if ( ! self::is_available() ) {
            return;
        }
        $data = self::data();
        if ( empty( $data['checked_at'] ) || ( time() - (int) $data['checked_at'] ) > self::MAX_AGE ) {
            self::schedule_check();
        }
    }

    public static function clear(): void {
        delete_option( self::OPTION );
        wp_clear_scheduled_hook( self::CHECK_HOOK );
    }

    /**
     * Sends the inventory to the API and stores the answer.
     *
     * @return true|WP_Error
     */
    public static function refresh() {
        if ( ! self::is_available() ) {
            return new WP_Error( 'metzler_webshield_not_connected', __( 'This site is not connected to the Threat Intelligence Cloud.', 'metzler-webshield' ) );
        }

        $components = self::inventory();
        if ( empty( $components ) ) {
            return true;
        }

        $response = Metzler_Webshield::post_signed( '/vulnerabilities/check', array( 'components' => $components ), 20 );
        if ( is_wp_error( $response ) ) {
            return $response;
        }

        $code = (int) wp_remote_retrieve_response_code( $response );
        $body = json_decode( wp_remote_retrieve_body( $response ), true );
        if ( 200 !== $code || ! is_array( $body ) || empty( $body['success'] ) ) {
            /* translators: %d: HTTP status code */
            return new WP_Error( 'metzler_webshield_vuln_api', sprintf( __( 'The vulnerability database could not be reached (HTTP %d).', 'metzler-webshield' ), $code ) );
        }

        $reports = array();
        foreach ( (array) ( $body['components'] ?? array() ) as $report ) {
            if ( ! is_array( $report ) || empty( $report['type'] ) || empty( $report['slug'] ) ) {
                continue;
            }
            $reports[ $report['type'] . ':' . $report['slug'] ] = self::sanitize_report( $report );
        }

        update_option( self::OPTION, array(
            'checked_at'  => time(),
            'components'  => $reports,
            'attribution' => array(
                'source' => esc_url_raw( (string) ( $body['attribution']['source'] ?? 'https://cve.metzler-webshield.de' ) ),
            ),
        ), false );

        return true;
    }

    /**
     * Core, plugins and themes as slug and version. Plugins and themes that declare an update source
     * other than WordPress.org (UpdateURI header) are left out: their slug may belong to a different product.
     */
    public static function inventory(): array {
        global $wp_version;

        if ( ! function_exists( 'get_plugins' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $components = array(
            array( 'type' => 'core', 'slug' => 'wordpress', 'version' => (string) $wp_version, 'name' => 'WordPress', 'active' => true ),
        );

        foreach ( get_plugins() as $file => $plugin ) {
            $slug = self::plugin_slug( $file );
            if ( '' === $slug || ! self::is_wporg_source( (string) ( $plugin['UpdateURI'] ?? '' ) ) || '' === (string) $plugin['Version'] ) {
                continue;
            }
            $components[] = array(
                'type'    => 'plugin',
                'slug'    => $slug,
                'version' => (string) $plugin['Version'],
                'name'    => wp_strip_all_tags( (string) $plugin['Name'] ),
                'active'  => is_plugin_active( $file ),
            );
        }

        $active_theme = get_stylesheet();
        $parent_theme = get_template();
        foreach ( wp_get_themes() as $stylesheet => $theme ) {
            $version = (string) $theme->get( 'Version' );
            if ( '' === $version || ! self::is_wporg_source( (string) $theme->get( 'UpdateURI' ) ) || ! self::is_valid_slug( (string) $stylesheet ) ) {
                continue;
            }
            $components[] = array(
                'type'    => 'theme',
                'slug'    => strtolower( (string) $stylesheet ),
                'version' => $version,
                'name'    => wp_strip_all_tags( (string) $theme->get( 'Name' ) ),
                'active'  => in_array( $stylesheet, array( $active_theme, $parent_theme ), true ),
            );
        }

        return $components;
    }

    public static function plugin_slug( string $file ): string {
        $dir = dirname( $file );
        $slug = '.' === $dir ? basename( $file, '.php' ) : $dir;
        return self::is_valid_slug( $slug ) ? strtolower( $slug ) : '';
    }

    private static function is_valid_slug( string $slug ): bool {
        return (bool) preg_match( '/^[a-zA-Z0-9]+([-_.][a-zA-Z0-9]+)*$/', $slug ) && strlen( $slug ) <= 120;
    }

    private static function is_wporg_source( string $update_uri ): bool {
        if ( '' === $update_uri ) {
            return true;
        }
        $host = wp_parse_url( $update_uri, PHP_URL_HOST );
        return in_array( $host, array( 'wordpress.org', 'w.org' ), true );
    }

    private static function sanitize_report( array $report ): array {
        $vulns = array();
        foreach ( (array) ( $report['vulnerabilities'] ?? array() ) as $vuln ) {
            if ( ! is_array( $vuln ) ) {
                continue;
            }
            $vulns[] = array(
                'cve_id'     => sanitize_text_field( (string) ( $vuln['cve_id'] ?? '' ) ),
                'title'      => sanitize_text_field( (string) ( $vuln['title'] ?? '' ) ),
                'severity'   => self::severity( $vuln['severity'] ?? null ),
                'cvss_score' => isset( $vuln['cvss_score'] ) ? (float) $vuln['cvss_score'] : null,
                'fixed_in'   => isset( $vuln['fixed_in'] ) ? sanitize_text_field( (string) $vuln['fixed_in'] ) : null,
                'url'        => esc_url_raw( (string) ( $vuln['url'] ?? '' ) ),
            );
        }

        return array(
            'type'               => sanitize_key( (string) $report['type'] ),
            'slug'               => sanitize_text_field( (string) $report['slug'] ),
            'name'               => sanitize_text_field( (string) ( $report['name'] ?? '' ) ),
            'version'            => sanitize_text_field( (string) ( $report['version'] ?? '' ) ),
            'is_vulnerable'      => ! empty( $report['is_vulnerable'] ),
            'highest_severity'   => self::severity( $report['highest_severity'] ?? null ),
            'highest_cvss_score' => isset( $report['highest_cvss_score'] ) ? (float) $report['highest_cvss_score'] : null,
            'fixed_in'           => isset( $report['fixed_in'] ) ? sanitize_text_field( (string) $report['fixed_in'] ) : null,
            'fix_available'      => ! isset( $report['fix_available'] ) || ! empty( $report['fix_available'] ),
            'vulnerabilities'    => $vulns,
        );
    }

    private static function severity( $value ): ?string {
        $value = strtoupper( trim( (string) $value ) );
        return isset( self::SEVERITY_ORDER[ $value ] ) ? $value : null;
    }

    public static function data(): array {
        $data = get_option( self::OPTION, array() );
        return is_array( $data ) ? $data : array();
    }

    /**
     * Vulnerable components whose installed version is still the one that was checked
     * (right after an update the warning disappears until the new version is checked).
     */
    public static function vulnerable(): array {
        if ( ! self::is_available() ) {
            return array();
        }

        $installed = array();
        foreach ( self::inventory() as $component ) {
            $installed[ $component['type'] . ':' . $component['slug'] ] = $component;
        }

        $vulnerable = array();
        foreach ( (array) ( self::data()['components'] ?? array() ) as $key => $report ) {
            if ( empty( $report['is_vulnerable'] ) || ! isset( $installed[ $key ] ) ) {
                continue;
            }
            if ( (string) $installed[ $key ]['version'] !== (string) $report['version'] ) {
                continue;
            }
            $report['name']   = $report['name'] !== '' ? $report['name'] : $installed[ $key ]['name'];
            $report['active'] = $installed[ $key ]['active'];
            $vulnerable[ $key ] = $report;
        }

        uasort( $vulnerable, function ( $a, $b ) {
            return ( self::SEVERITY_ORDER[ $b['highest_severity'] ] ?? 0 ) <=> ( self::SEVERITY_ORDER[ $a['highest_severity'] ] ?? 0 );
        } );

        return $vulnerable;
    }

    private static function report_for_plugin( string $file ): ?array {
        $slug = self::plugin_slug( $file );
        $vulnerable = self::vulnerable_cached();
        return '' !== $slug && isset( $vulnerable[ 'plugin:' . $slug ] ) ? $vulnerable[ 'plugin:' . $slug ] : null;
    }

    /** The plugin list asks once per row, the inventory is built once per request. */
    private static function vulnerable_cached(): array {
        static $cache = null;
        if ( null === $cache ) {
            $cache = self::vulnerable();
        }
        return $cache;
    }

    // ---------------------------------------------------------------------
    // Texts
    // ---------------------------------------------------------------------

    public static function severity_label( ?string $severity ): string {
        switch ( $severity ) {
            case 'CRITICAL':
                return __( 'Critical', 'metzler-webshield' );
            case 'HIGH':
                return __( 'High', 'metzler-webshield' );
            case 'MEDIUM':
                return __( 'Medium', 'metzler-webshield' );
            case 'LOW':
                return __( 'Low', 'metzler-webshield' );
        }
        return __( 'Unknown', 'metzler-webshield' );
    }

    /**
     * Newer version WordPress offers for a plugin or theme, also from the updater of a paid one; empty if none.
     */
    private static function available_update( array $report ): string {
        if ( ! in_array( $report['type'], array( 'plugin', 'theme' ), true ) ) {
            return '';
        }
        $updates = get_site_transient( 'plugin' === $report['type'] ? 'update_plugins' : 'update_themes' );
        $offers = is_object( $updates ) && isset( $updates->response ) ? (array) $updates->response : array();
        foreach ( $offers as $item => $offer ) {
            $slug = 'plugin' === $report['type'] ? self::plugin_slug( (string) $item ) : strtolower( (string) $item );
            $version = (string) ( ( (array) $offer )['new_version'] ?? '' );
            if ( $slug === $report['slug'] && '' !== $version && version_compare( $version, $report['version'], '>' ) ) {
                return $version;
            }
        }
        return '';
    }

    private static function is_active( array $report ): bool {
        return ! isset( $report['active'] ) || ! empty( $report['active'] );
    }

    /**
     * High or critical, and in use. Everything else is shown as a warning, not as an error.
     */
    private static function is_serious( array $report ): bool {
        return self::is_active( $report ) && ( self::SEVERITY_ORDER[ $report['highest_severity'] ] ?? 0 ) >= self::SEVERITY_ORDER['HIGH'];
    }

    /**
     * One sentence: how many vulnerabilities, how severe, and what to do.
     */
    public static function summary( array $report ): string {
        $count = count( $report['vulnerabilities'] );
        $severity = self::severity_label( $report['highest_severity'] );
        if ( null !== $report['highest_cvss_score'] ) {
            /* translators: 1: severity, 2: CVSS score */
            $severity = sprintf( __( '%1$s, CVSS %2$s', 'metzler-webshield' ), $severity, number_format_i18n( $report['highest_cvss_score'], 1 ) );
        }

        /* translators: 1: number of vulnerabilities, 2: installed version, 3: highest severity */
        $text = sprintf( _n( '%1$d known vulnerability in version %2$s (highest severity: %3$s).', '%1$d known vulnerabilities in version %2$s (highest severity: %3$s).', $count, 'metzler-webshield' ), $count, $report['version'], $severity );

        if ( $report['fix_available'] && ! empty( $report['fixed_in'] ) ) {
            /* translators: %s: version that fixes the vulnerabilities */
            $text .= ' ' . sprintf( __( 'Fixed in version %s. Please update.', 'metzler-webshield' ), $report['fixed_in'] );
        } elseif ( '' !== self::available_update( $report ) ) {
            /* translators: %s: version WordPress offers as an update */
            $text .= ' ' . sprintf( __( 'Version %s is available, please update. The database does not confirm yet that it fixes the vulnerability.', 'metzler-webshield' ), self::available_update( $report ) );
        } elseif ( 'plugin' === $report['type'] && self::is_serious( $report ) ) {
            $text .= ' ' . __( 'The database does not list a fixed version yet. Check the CVE details; if they apply to your version, deactivate the plugin until an update is released.', 'metzler-webshield' );
        } else {
            $text .= ' ' . __( 'The database does not list a fixed version yet.', 'metzler-webshield' );
        }

        if ( ! self::is_active( $report ) ) {
            $text .= ' ' . ( 'theme' === $report['type']
                ? __( 'The theme is not active, so the risk is lower.', 'metzler-webshield' )
                : __( 'The plugin is not active, so the risk is lower.', 'metzler-webshield' ) );
        }

        return $text;
    }

    private static function cve_links( array $report, int $limit = 5 ): string {
        $links = array();
        foreach ( array_slice( $report['vulnerabilities'], 0, $limit ) as $vuln ) {
            $label = '' !== $vuln['cve_id'] ? $vuln['cve_id'] : __( 'Details', 'metzler-webshield' );
            $title = '' !== $vuln['title'] ? $vuln['title'] : $label;
            $links[] = '' !== $vuln['url']
                ? sprintf( '<a href="%s" target="_blank" rel="noopener" title="%s">%s</a>', esc_url( $vuln['url'] ), esc_attr( $title ), esc_html( $label ) )
                : esc_html( $label );
        }
        $more = count( $report['vulnerabilities'] ) - count( $links );
        if ( $more > 0 ) {
            /* translators: %d: number of further vulnerabilities */
            $links[] = esc_html( sprintf( _n( 'and %d more', 'and %d more', $more, 'metzler-webshield' ), $more ) );
        }
        return implode( ', ', $links );
    }

    // ---------------------------------------------------------------------
    // Plugin list
    // ---------------------------------------------------------------------

    public static function render_plugin_row( $file, $plugin_data ): void {
        if ( ! current_user_can( 'update_plugins' ) ) {
            return;
        }
        $report = self::report_for_plugin( (string) $file );
        if ( null === $report ) {
            return;
        }

        $wp_list_table = _get_list_table( 'WP_Plugins_List_Table', array( 'screen' => get_current_screen() ) );
        $columns = $wp_list_table ? $wp_list_table->get_column_count() : 4;
        $active = is_plugin_active( (string) $file ) ? ' active' : '';
        ?>
        <tr class="plugin-update-tr<?php echo esc_attr( $active ); ?> mws-vuln-tr">
            <td colspan="<?php echo esc_attr( (string) $columns ); ?>" class="plugin-update colspanchange">
                <div class="notice inline <?php echo self::is_serious( $report ) ? 'notice-error' : 'notice-warning'; ?> notice-alt">
                    <p>
                        <strong><?php esc_html_e( 'Security:', 'metzler-webshield' ); ?></strong>
                        <?php echo esc_html( self::summary( $report ) ); ?>
                        <br><small><?php echo wp_kses_post( self::cve_links( $report ) ); ?>
                        &middot; <?php echo wp_kses_post( self::source_note() ); ?></small>
                    </p>
                </div>
            </td>
        </tr>
        <?php
    }

    public static function add_plugins_view( $views ) {
        if ( ! current_user_can( 'update_plugins' ) ) {
            return $views;
        }
        $count = 0;
        foreach ( self::vulnerable_cached() as $report ) {
            if ( 'plugin' === $report['type'] ) {
                $count++;
            }
        }
        if ( 0 === $count ) {
            return $views;
        }

        $current = ! empty( $_GET[ self::FILTER_ARG ] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if ( $current ) {
            foreach ( $views as $key => $view ) {
                $views[ $key ] = str_replace( ' class="current" aria-current="page"', '', $view );
            }
        }

        $views['mws_vulnerable'] = sprintf(
            '<a href="%s"%s>%s <span class="count">(%s)</span></a>',
            esc_url( add_query_arg( self::FILTER_ARG, '1', self_admin_url( 'plugins.php' ) ) ),
            $current ? ' class="current" aria-current="page"' : '',
            esc_html__( 'Vulnerable', 'metzler-webshield' ),
            esc_html( number_format_i18n( $count ) )
        );
        return $views;
    }

    public static function filter_plugins_view( $plugins ) {
        global $pagenow;
        if ( 'plugins.php' !== $pagenow || empty( $_GET[ self::FILTER_ARG ] ) || ! current_user_can( 'update_plugins' ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            return $plugins;
        }
        // The view link counts against the full list, so it is computed before this filter narrows it
        self::vulnerable_cached();
        return array_filter( $plugins, function ( $file ) {
            return null !== self::report_for_plugin( (string) $file );
        }, ARRAY_FILTER_USE_KEY );
    }

    // ---------------------------------------------------------------------
    // Site Health
    // ---------------------------------------------------------------------

    public static function register_site_health_test( $tests ) {
        if ( self::is_available() ) {
            $tests['direct']['metzler_webshield_vulnerabilities'] = array(
                'label' => __( 'Known vulnerabilities in core, plugins and themes', 'metzler-webshield' ),
                'test'  => array( __CLASS__, 'site_health_test' ),
            );
        }
        return $tests;
    }

    public static function site_health_test(): array {
        $badge = array( 'label' => __( 'Security', 'metzler-webshield' ), 'color' => 'blue' );
        $vulnerable = self::vulnerable();
        $data = self::data();

        if ( empty( $vulnerable ) ) {
            return array(
                'label'       => __( 'No known vulnerabilities in core, plugins and themes', 'metzler-webshield' ),
                'status'      => 'good',
                'badge'       => $badge,
                'description' => '<p>' . esc_html(
                    empty( $data['checked_at'] )
                        ? __( 'Metzler Webshield compares your installed versions with the vulnerability database once a day and after every update. The first check is pending.', 'metzler-webshield' )
                        /* translators: %s: date and time of the last check */
                        : sprintf( __( 'Metzler Webshield compares your installed versions with the vulnerability database once a day and after every update. Last check: %s.', 'metzler-webshield' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $data['checked_at'] ) )
                ) . '</p>',
                'test'        => 'metzler_webshield_vulnerabilities',
            );
        }

        $items = '';
        foreach ( $vulnerable as $report ) {
            $items .= '<li><strong>' . esc_html( $report['name'] !== '' ? $report['name'] : $report['slug'] ) . '</strong>: ' . esc_html( self::summary( $report ) ) . '<br><small>' . self::cve_links( $report ) . '</small></li>';
        }

        $count = count( $vulnerable );
        return array(
            /* translators: %d: number of affected components */
            'label'       => sprintf( _n( '%d installed component has known vulnerabilities', '%d installed components have known vulnerabilities', $count, 'metzler-webshield' ), $count ),
            'status'      => 'critical',
            'badge'       => array( 'label' => __( 'Security', 'metzler-webshield' ), 'color' => 'red' ),
            'description' => '<p>' . esc_html__( 'Attackers scan websites automatically for versions with publicly known vulnerabilities. Update the affected components as soon as possible.', 'metzler-webshield' ) . '</p><ul>' . $items . '</ul><p><small>' . self::source_note() . '</small></p>',
            'actions'     => sprintf( '<p><a href="%s">%s</a></p>', esc_url( add_query_arg( self::FILTER_ARG, '1', self_admin_url( 'plugins.php' ) ) ), esc_html__( 'Show vulnerable plugins', 'metzler-webshield' ) ),
            'test'        => 'metzler_webshield_vulnerabilities',
        );
    }

    // ---------------------------------------------------------------------
    // Dashboard notice (high and critical in active components only, until something new turns up)
    // ---------------------------------------------------------------------

    private static function serious(): array {
        return array_filter( self::vulnerable(), function ( $report ) {
            return self::is_serious( $report );
        } );
    }

    private static function notice_fingerprint( array $serious ): string {
        $parts = array();
        foreach ( $serious as $key => $report ) {
            $parts[] = $key . '@' . $report['version'] . '#' . count( $report['vulnerabilities'] );
        }
        sort( $parts );
        return md5( implode( '|', $parts ) );
    }

    public static function render_dashboard_notice(): void {
        $screen = get_current_screen();
        if ( ! $screen || 'dashboard' !== $screen->id || ! current_user_can( 'update_plugins' ) ) {
            return;
        }
        $serious = self::serious();
        if ( empty( $serious ) ) {
            return;
        }
        $fingerprint = self::notice_fingerprint( $serious );
        if ( get_user_meta( get_current_user_id(), self::NOTICE_META, true ) === $fingerprint ) {
            return;
        }

        $names = array();
        foreach ( $serious as $report ) {
            $names[] = $report['name'] !== '' ? $report['name'] : $report['slug'];
        }
        $nonce = wp_create_nonce( 'metzler_webshield_dismiss_vuln_notice' );
        ?>
        <div class="notice notice-error is-dismissible mws-vuln-notice" data-mws-nonce="<?php echo esc_attr( $nonce ); ?>">
            <p>
                <strong><?php esc_html_e( 'Metzler Webshield:', 'metzler-webshield' ); ?></strong>
                <?php
                /* translators: %s: comma-separated list of plugin, theme or core names */
                echo esc_html( sprintf( __( 'Known high-severity vulnerabilities in: %s.', 'metzler-webshield' ), implode( ', ', $names ) ) );
                ?>
                <a href="<?php echo esc_url( admin_url( 'site-health.php' ) ); ?>"><?php esc_html_e( 'Show details', 'metzler-webshield' ); ?></a>
            </p>
        </div>
        <?php
        // Printed in the footer: admin notices are rendered after the header scripts
        wp_register_script( 'metzler-webshield-vuln-notice', false, array( 'jquery' ), METZLER_WEBSHIELD_VERSION, true );
        wp_enqueue_script( 'metzler-webshield-vuln-notice' );
        wp_add_inline_script( 'metzler-webshield-vuln-notice', "jQuery(document).on('click', '.mws-vuln-notice .notice-dismiss', function() {
    jQuery.post(ajaxurl, {
        action: 'metzler_webshield_dismiss_vuln_notice',
        nonce: jQuery('.mws-vuln-notice').data('mws-nonce')
    });
});" );
    }

    public static function ajax_dismiss_notice(): void {
        check_ajax_referer( 'metzler_webshield_dismiss_vuln_notice', 'nonce' );
        if ( ! current_user_can( 'update_plugins' ) ) {
            wp_die();
        }
        update_user_meta( get_current_user_id(), self::NOTICE_META, self::notice_fingerprint( self::serious() ) );
        wp_send_json_success();
    }

    // ---------------------------------------------------------------------
    // Smart Scan task
    // ---------------------------------------------------------------------

    public static function run_step( $payload ): array {
        Metzler_Webshield_Logger::log( __( 'Checking core, plugins and themes against the vulnerability database...', 'metzler-webshield' ), 'vulnerabilities' );

        $result = self::refresh();
        if ( is_wp_error( $result ) ) {
            Metzler_Webshield_Logger::log( $result->get_error_message(), 'vulnerabilities', 'info' );
            return array( 'complete' => true, 'message' => __( 'Vulnerability check skipped', 'metzler-webshield' ) );
        }

        $vulnerable = self::vulnerable();
        foreach ( $vulnerable as $report ) {
            $name = $report['name'] !== '' ? $report['name'] : $report['slug'];
            $button = '';
            if ( 'plugin' === $report['type'] && ( $report['fix_available'] || '' !== self::available_update( $report ) ) ) {
                $file = self::plugin_file( $report['slug'] );
                if ( '' !== $file ) {
                    $button = ' <button class="button button-small metzler-webshield-update-btn" data-update-type="plugin" data-update-item="' . esc_attr( $file ) . '">' . esc_html__( 'Update Plugin', 'metzler-webshield' ) . '</button>';
                }
            }
            $severity = self::is_serious( $report ) ? 'error' : 'warning';
            /* translators: 1: plugin, theme or core name, 2: summary sentence */
            Metzler_Webshield_Logger::log( sprintf( __( 'Vulnerable: %1$s. %2$s', 'metzler-webshield' ), esc_html( $name ), esc_html( self::summary( $report ) ) ) . $button, 'vulnerabilities', $severity );
        }

        if ( empty( $vulnerable ) ) {
            Metzler_Webshield_Logger::log( __( 'No known vulnerabilities in core, plugins and themes.', 'metzler-webshield' ), 'vulnerabilities', 'success' );
        }

        return array( 'complete' => true, 'checked' => count( self::inventory() ), 'message' => __( 'Vulnerability check completed', 'metzler-webshield' ) );
    }

    private static function plugin_file( string $slug ): string {
        if ( ! function_exists( 'get_plugins' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        foreach ( array_keys( get_plugins() ) as $file ) {
            if ( self::plugin_slug( $file ) === $slug ) {
                return $file;
            }
        }
        return '';
    }

    /**
     * Source of the data with the CVE notice the CVE Terms of Use require wherever the data is shown.
     */
    public static function source_note(): string {
        $source = (string) ( self::data()['attribution']['source'] ?? 'https://cve.metzler-webshield.de' );
        return sprintf(
            /* translators: %s: link to the vulnerability database */
            esc_html__( 'Data: %s, CVE® records © The MITRE Corporation.', 'metzler-webshield' ),
            '<a href="' . esc_url( $source ) . '" target="_blank" rel="noopener">' . esc_html( (string) wp_parse_url( $source, PHP_URL_HOST ) ) . '</a>'
        );
    }
}
