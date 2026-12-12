<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Files anyone can download that leak secrets: copies of wp-config.php, .env files, database dumps,
 * the debug log, a .git directory, and directory listings in uploads.
 *
 * Only files that exist on disk are requested over HTTP, so a normal site makes no request at all.
 * A finding needs the web server to actually hand the file out: a file that is blocked (403/404) or
 * answered with the site's own HTML page is not reported. If the site cannot reach itself (loopback
 * blocked), nothing is reported either.
 */
class Metzler_Webshield_Scanner_Exposure {

    const TIMEOUT = 5;

    public static function check(): int {
        $root = trailingslashit( wp_normalize_path( ABSPATH ) );

        $candidates = array();
        $config_copies = array( '.bak', '.old', '.orig', '.save', '.swp', '.txt', '~', '.backup', '.dist', '.copy', '.tmp' );
        foreach ( $config_copies as $suffix ) {
            $candidates[] = 'wp-config.php' . $suffix;
        }
        $candidates[] = '.wp-config.php.swp';
        $candidates[] = '.env';
        $candidates[] = '.git/HEAD';
        $candidates[] = 'error_log';
        $candidates[] = 'php_errorlog';

        // Debug log in its default location (WP_DEBUG_LOG = true)
        $debug_log = wp_normalize_path( WP_CONTENT_DIR . '/debug.log' );
        if ( 0 === strpos( $debug_log, $root ) ) {
            $candidates[] = substr( $debug_log, strlen( $root ) );
        }

        // Database dumps left in the web root
        // (GLOB_BRACE is missing on musl-based systems)
        foreach ( array( '*.sql', '*.sql.gz', '*.sql.zip' ) as $pattern ) {
            foreach ( (array) glob( $root . $pattern ) as $dump ) {
                $candidates[] = basename( (string) $dump );
            }
        }

        $found = 0;
        foreach ( array_unique( $candidates ) as $relative ) {
            if ( ! is_file( $root . $relative ) ) continue;
            if ( Metzler_Webshield_Findings::is_ignored( $relative ) ) continue;
            if ( ! self::is_downloadable( $relative ) ) continue;

            $actions = '<br><button type="button" class="button button-small metzler-webshield-q-safe" data-path="' . esc_attr( $relative ) . '">' . esc_html__( 'Mark as safe', 'metzler-webshield' ) . '</button> '
                . '<button type="button" class="button button-small button-primary metzler-webshield-q-move" data-path="' . esc_attr( $relative ) . '" style="background:#d63638;border-color:#d63638;">' . esc_html__( 'Move to quarantine', 'metzler-webshield' ) . '</button>';
            Metzler_Webshield_Logger::log( sprintf(
                /* translators: 1: file path, 2: action buttons */
                __( 'Critical: %1$s can be downloaded by anyone. It may contain passwords or personal data. Delete it or block access in the web server.%2$s', 'metzler-webshield' ),
                '<code>' . esc_html( $relative ) . '</code>',
                $actions
            ), 'config', 'error' );
            $found++;
        }

        self::check_directory_listing();

        if ( 0 === $found ) {
            Metzler_Webshield_Logger::log( __( 'No publicly downloadable backups, logs or configuration files found.', 'metzler-webshield' ), 'config', 'success' );
        }

        // Every candidate location was looked at, plus the directory listing of the uploads
        return count( array_unique( $candidates ) ) + 1;
    }

    /**
     * True if the web server returns the file itself (not an error page or the site's 404 page).
     */
    private static function is_downloadable( string $relative ): bool {
        $url = site_url( '/' . str_replace( '%2F', '/', rawurlencode( $relative ) ) );
        $response = wp_remote_get( $url, array(
            'timeout'     => self::TIMEOUT,
            'redirection' => 0,
            'sslverify'   => false,
            'headers'     => array( 'Range' => 'bytes=0-1023' ),
            'user-agent'  => 'Metzler Webshield exposure check',
        ) );
        if ( is_wp_error( $response ) ) return false;

        $code = (int) wp_remote_retrieve_response_code( $response );
        if ( 200 !== $code && 206 !== $code ) return false;

        $body = (string) wp_remote_retrieve_body( $response );
        if ( '' === $body ) return false;

        // A rewrite to WordPress answers with an HTML page; the real file's start must match
        $handle = @fopen( wp_normalize_path( ABSPATH ) . $relative, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        if ( ! $handle ) return false;
        $start = (string) fread( $handle, 64 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
        fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        return '' !== $start && 0 === strpos( $body, $start );
    }

    /**
     * A directory listing in uploads shows every file, including private downloads and backups.
     */
    private static function check_directory_listing(): void {
        $uploads = wp_upload_dir( null, false );
        if ( empty( $uploads['basedir'] ) || empty( $uploads['baseurl'] ) || ! is_dir( $uploads['basedir'] ) ) return;
        if ( file_exists( $uploads['basedir'] . '/index.php' ) || file_exists( $uploads['basedir'] . '/index.html' ) ) return;

        $response = wp_remote_get( trailingslashit( $uploads['baseurl'] ), array(
            'timeout'     => self::TIMEOUT,
            'redirection' => 0,
            'sslverify'   => false,
            'user-agent'  => 'Metzler Webshield exposure check',
        ) );
        if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) return;

        $body = (string) wp_remote_retrieve_body( $response );
        if ( preg_match( '#<title>\s*Index of /#i', $body ) || preg_match( '#<h1>\s*Index of /#i', $body ) ) {
            Metzler_Webshield_Logger::log(
                __( 'Security risk: the uploads folder shows a directory listing, so anyone can browse all uploaded files. Add "Options -Indexes" to the .htaccess file or ask your host to turn listings off.', 'metzler-webshield' ),
                'config',
                'warning'
            );
        }
    }
}
