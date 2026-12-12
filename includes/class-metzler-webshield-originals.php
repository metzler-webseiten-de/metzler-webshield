<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Original versions of WordPress core and wordpress.org plugin files, for "Show differences" and
 * "Restore original" on modified files.
 *
 * Originals come from the WordPress.org SVN and are only used when their MD5 matches the official checksums of
 * the installed version (api.wordpress.org for core, downloads.wordpress.org for plugins). Only files listed in
 * those checksums qualify, so neither action can read or write any other file.
 */
class Metzler_Webshield_Originals {

    const MAX_FILE_BYTES = 5 * 1024 * 1024;
    /** Larger files are not compared line by line, the diff would take too long and nobody reads it. */
    const MAX_DIFF_BYTES = 512 * 1024;

    /**
     * "Show differences" and "Restore original" for a modified core or plugin file.
     */
    public static function buttons( string $rel_path ): string {
        return ' <button type="button" class="button button-small metzler-webshield-q-diff" data-path="' . esc_attr( $rel_path ) . '">' . esc_html__( 'Show differences', 'metzler-webshield' ) . '</button>'
            . ' <button type="button" class="button button-small metzler-webshield-q-original" data-path="' . esc_attr( $rel_path ) . '">' . esc_html__( 'Restore original', 'metzler-webshield' ) . '</button>';
    }

    /**
     * Where the original of a file comes from and which checksums it must match.
     *
     * @return array|WP_Error {abs_path, urls, md5, label}
     */
    public static function locate( string $rel_path ) {
        $rel_path = ltrim( str_replace( '\\', '/', $rel_path ), '/' );
        if ( '' === $rel_path || str_contains( $rel_path, '..' ) || str_contains( $rel_path, "\0" ) ) {
            return new WP_Error( 'invalid', __( 'Invalid file.', 'metzler-webshield' ) );
        }

        $plugins_rel = trim( str_replace( wp_normalize_path( ABSPATH ), '', wp_normalize_path( WP_PLUGIN_DIR ) ), '/' );
        if ( '' !== $plugins_rel && 0 === strpos( $rel_path, $plugins_rel . '/' ) ) {
            return self::locate_plugin_file( substr( $rel_path, strlen( $plugins_rel ) + 1 ) );
        }
        if ( 0 === strpos( $rel_path, 'wp-content/' ) ) {
            return new WP_Error( 'no_original', __( 'There is no original on WordPress.org for this file.', 'metzler-webshield' ) );
        }
        return self::locate_core_file( $rel_path );
    }

    private static function locate_core_file( string $rel_path ) {
        global $wp_version;
        $expected = array();
        foreach ( self::core_checksums() as $checksums ) {
            if ( isset( $checksums[ $rel_path ] ) ) {
                $expected = array_merge( $expected, (array) $checksums[ $rel_path ] );
            }
        }
        if ( empty( $expected ) ) {
            return new WP_Error( 'no_original', __( 'This file is not part of WordPress core.', 'metzler-webshield' ) );
        }
        return array(
            'abs_path' => wp_normalize_path( ABSPATH . $rel_path ),
            'base'     => wp_normalize_path( ABSPATH ),
            'urls'     => array( 'https://core.svn.wordpress.org/tags/' . rawurlencode( $wp_version ) . '/' . self::encode_path( $rel_path ) ),
            'md5'      => $expected,
            /* translators: %s: WordPress version */
            'label'    => sprintf( __( 'WordPress %s', 'metzler-webshield' ), $wp_version ),
        );
    }

    /**
     * Checksums of the installed core version, in the site language and in en_US (updates through the
     * English package leave English versions of language specific files, both are originals).
     */
    private static function core_checksums(): array {
        global $wp_version;
        $lists = array();
        foreach ( array( 'metzler_webshield_core_checksums', 'metzler_webshield_core_checksums_en' ) as $transient ) {
            $cached = get_transient( $transient );
            if ( is_array( $cached ) && $cached ) {
                $lists[] = $cached;
            }
        }
        if ( $lists ) {
            return $lists;
        }
        foreach ( array_unique( array( get_locale(), 'en_US' ) ) as $locale ) {
            $response = wp_remote_get( add_query_arg( array( 'version' => $wp_version, 'locale' => $locale ), 'https://api.wordpress.org/core/checksums/1.0/' ), array( 'timeout' => 15 ) );
            $data = is_wp_error( $response ) ? array() : json_decode( wp_remote_retrieve_body( $response ), true );
            if ( ! empty( $data['checksums'] ) && is_array( $data['checksums'] ) ) {
                $lists[] = $data['checksums'];
            }
        }
        return $lists;
    }

    private static function locate_plugin_file( string $in_plugins ) {
        $slash = strpos( $in_plugins, '/' );
        if ( false === $slash ) {
            return new WP_Error( 'no_original', __( 'There is no original on WordPress.org for this file.', 'metzler-webshield' ) );
        }
        $slug = substr( $in_plugins, 0, $slash );
        $file = substr( $in_plugins, $slash + 1 );

        if ( ! function_exists( 'get_plugins' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $version = '';
        $name = $slug;
        foreach ( get_plugins() as $plugin_file => $data ) {
            if ( dirname( $plugin_file ) === $slug ) {
                $version = (string) $data['Version'];
                $name = (string) $data['Name'];
                break;
            }
        }
        if ( '' === $version ) {
            return new WP_Error( 'no_original', __( 'There is no original on WordPress.org for this file.', 'metzler-webshield' ) );
        }

        $cache_key = 'metzler_webshield_pchk_' . md5( $slug . '|' . $version );
        $checksums = get_transient( $cache_key );
        if ( ! is_array( $checksums ) ) {
            $response = wp_remote_get( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json', array( 'timeout' => 15 ) );
            if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
                return new WP_Error( 'no_original', __( 'WordPress.org has no checksums for this plugin version, so there is no verified original.', 'metzler-webshield' ) );
            }
            $data = json_decode( wp_remote_retrieve_body( $response ), true );
            $checksums = ( isset( $data['files'] ) && is_array( $data['files'] ) ) ? $data['files'] : array();
            set_transient( $cache_key, $checksums, HOUR_IN_SECONDS );
        }
        if ( empty( $checksums[ $file ]['md5'] ) ) {
            return new WP_Error( 'no_original', __( 'This file is not part of the plugin release on WordPress.org.', 'metzler-webshield' ) );
        }

        $path = self::encode_path( $file );
        return array(
            'abs_path' => wp_normalize_path( WP_PLUGIN_DIR . '/' . $slug . '/' . $file ),
            'base'     => wp_normalize_path( WP_PLUGIN_DIR . '/' . $slug ),
            // Most plugins tag their releases, some only publish from trunk; the checksum decides which one is right
            'urls'     => array(
                'https://plugins.svn.wordpress.org/' . rawurlencode( $slug ) . '/tags/' . rawurlencode( $version ) . '/' . $path,
                'https://plugins.svn.wordpress.org/' . rawurlencode( $slug ) . '/trunk/' . $path,
            ),
            'md5'      => (array) $checksums[ $file ]['md5'],
            /* translators: 1: plugin name, 2: plugin version */
            'label'    => sprintf( __( '%1$s %2$s', 'metzler-webshield' ), $name, $version ),
        );
    }

    private static function encode_path( string $path ): string {
        return implode( '/', array_map( 'rawurlencode', explode( '/', $path ) ) );
    }

    /**
     * Downloads the original and returns it only if it matches the official checksum.
     *
     * @return array|WP_Error {content, info}
     */
    public static function fetch( string $rel_path ) {
        $info = self::locate( $rel_path );
        if ( is_wp_error( $info ) ) {
            return $info;
        }
        foreach ( $info['urls'] as $url ) {
            $response = wp_remote_get( $url, array( 'timeout' => 20, 'limit_response_size' => self::MAX_FILE_BYTES ) );
            if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
                continue;
            }
            $body = (string) wp_remote_retrieve_body( $response );
            if ( Metzler_Webshield_Scanner_Core::hash_matches( $info['md5'], md5( $body ) ) ) {
                return array( 'content' => $body, 'info' => $info );
            }
        }
        return new WP_Error( 'unavailable', __( 'The original could not be downloaded from WordPress.org or did not match the official checksum. Nothing was changed.', 'metzler-webshield' ) );
    }

    /**
     * Side by side comparison of the original and the file on the server.
     *
     * @return string|WP_Error HTML
     */
    public static function diff( string $rel_path ) {
        $original = self::fetch( $rel_path );
        if ( is_wp_error( $original ) ) {
            return $original;
        }
        $abs_path = $original['info']['abs_path'];
        if ( ! is_file( $abs_path ) ) {
            return new WP_Error( 'missing', __( 'The file no longer exists on the server.', 'metzler-webshield' ) );
        }
        if ( filesize( $abs_path ) > self::MAX_DIFF_BYTES || strlen( $original['content'] ) > self::MAX_DIFF_BYTES ) {
            return new WP_Error( 'too_large', __( 'The file is too large for a line by line comparison. You can still restore the original.', 'metzler-webshield' ) );
        }
        $current = (string) file_get_contents( $abs_path );

        $normalize = function ( $text ) { return str_replace( array( "\r\n", "\r" ), "\n", $text ); };
        if ( $normalize( $current ) === $normalize( $original['content'] ) ) {
            return '<p>' . esc_html__( 'The file differs from the original only in its line breaks. That is harmless.', 'metzler-webshield' ) . '</p>';
        }

        if ( ! function_exists( 'wp_text_diff' ) ) {
            require_once ABSPATH . WPINC . '/pluggable.php';
        }
        $table = wp_text_diff( $normalize( $original['content'] ), $normalize( $current ), array(
            /* translators: %s: plugin or WordPress version */
            'title_left'      => sprintf( __( 'Original (%s)', 'metzler-webshield' ), $original['info']['label'] ),
            'title_right'     => __( 'On your server', 'metzler-webshield' ),
            'show_split_view' => true,
        ) );
        return '' !== $table ? $table : '<p>' . esc_html__( 'No differences found.', 'metzler-webshield' ) . '</p>';
    }

    /**
     * Replaces the file with the verified original. The modified file goes to the quarantine first, so the
     * change can be undone there.
     *
     * @return true|WP_Error
     */
    public static function restore( string $rel_path ) {
        $rel_path = ltrim( str_replace( '\\', '/', $rel_path ), '/' );
        $original = self::fetch( $rel_path );
        if ( is_wp_error( $original ) ) {
            return $original;
        }
        $abs_path = $original['info']['abs_path'];

        // The target has to stay inside WordPress core or the plugin folder, also through symlinked folders
        $dir = realpath( dirname( $abs_path ) );
        $base = realpath( $original['info']['base'] );
        if ( ! $dir || ! $base || 0 !== strpos( wp_normalize_path( $dir ) . '/', rtrim( wp_normalize_path( $base ), '/' ) . '/' ) ) {
            return new WP_Error( 'invalid', __( 'Invalid file.', 'metzler-webshield' ) );
        }

        $backed_up = false;
        if ( is_file( $abs_path ) ) {
            $quarantine = new Metzler_Webshield_Quarantine();
            if ( ! $quarantine->quarantine_file( $rel_path ) ) {
                return new WP_Error( 'backup_failed', __( 'The modified file could not be moved to the quarantine, so it was left untouched.', 'metzler-webshield' ) );
            }
            $backed_up = true;
        }

        if ( false === file_put_contents( $abs_path, $original['content'] ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            if ( $backed_up ) {
                $quarantine = new Metzler_Webshield_Quarantine();
                $record = $quarantine->find_by_path( $rel_path );
                if ( $record ) {
                    $quarantine->restore_file( (int) $record->id );
                }
            }
            return new WP_Error( 'write_failed', __( 'The original could not be written. The file is unchanged, check the file permissions.', 'metzler-webshield' ) );
        }

        Metzler_Webshield_Logger::resolve_path_logs( $rel_path );
        /* translators: 1: file path, 2: plugin or WordPress version */
        Metzler_Webshield_Logger::log( sprintf( __( 'Original restored from WordPress.org (%2$s): %1$s', 'metzler-webshield' ), esc_html( $rel_path ), esc_html( $original['info']['label'] ) ), 'system', 'success' );
        Metzler_Webshield_Audit::record( 'file_restored_original', $rel_path, array( 'source' => $original['info']['label'], 'backup' => $backed_up ? 'quarantine' : 'none' ) );
        return true;
    }
}
