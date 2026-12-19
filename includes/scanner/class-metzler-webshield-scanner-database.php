<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Searches the database for code injected into options and posts: obfuscated JavaScript that redirects
 * visitors, PHP payloads stored for a loader, and hidden spam link blocks (SEO spam).
 *
 * Only obfuscation and hiding are reported, never a script as such: analytics, chat widgets and header
 * code plugins legitimately store <script> tags. A cheap SQL prefilter picks the rows the regular
 * expressions then look at, in batches by primary key so large tables never load at once.
 */
class Metzler_Webshield_Scanner_Database {

    const BATCH_ROWS  = 2000;
    const MAX_REPORTS = 50;

    /** Substrings one of the patterns below needs; rows without any are never read into PHP. */
    const PREFILTER = array( 'fromCharCode', 'eval(', 'atob(', 'unescape(', '_0x', '\\x', 'base64_decode', 'gzinflate', 'display:none', 'display: none', 'left:-', 'left: -' );

    public function run_step( $payload ): array {
        $step = $payload['step'] ?? 'init';

        if ( 'init' === $step ) {
            Metzler_Webshield_Logger::log( __( 'Searching the database for injected code...', 'metzler-webshield' ), 'database' );
            return array(
                'complete'     => false,
                'next_payload' => array( 'step' => 'options', 'after' => 0, 'reports' => 0 ),
                'message'      => __( 'Checking options...', 'metzler-webshield' ),
            );
        }

        global $wpdb;
        $after   = isset( $payload['after'] ) ? (int) $payload['after'] : 0;
        $reports = isset( $payload['reports'] ) ? (int) $payload['reports'] : 0;

        if ( 'options' === $step ) {
            $max = (int) $wpdb->get_var( "SELECT MAX(option_id) FROM {$wpdb->options}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
            // prefilter_sql() only adds "option_value LIKE %s" placeholders, prefilter_args() their values
            // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $rows = $wpdb->get_results( $wpdb->prepare(
                "SELECT option_id, option_name, option_value FROM {$wpdb->options}
                 WHERE option_id > %d AND option_id <= %d AND option_name NOT LIKE %s AND (" . self::prefilter_sql( 'option_value' ) . ')',
                array_merge( array( $after, $after + self::BATCH_ROWS, $wpdb->esc_like( 'metzler_webshield_' ) . '%' ), self::prefilter_args() )
            ) ) ?: array();
            // phpcs:enable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter

            foreach ( $rows as $row ) {
                if ( $reports >= self::MAX_REPORTS ) break;
                $key = 'db:option:' . $row->option_name;
                $hit = self::match( (string) $row->option_value );
                if ( $hit && ! Metzler_Webshield_Findings::is_ignored( $key, (string) $row->option_value ) ) {
                    $this->report( $key, sprintf(
                        /* translators: 1: reason, 2: option name */
                        __( 'Suspicious code in the database: %1$s in the option %2$s.', 'metzler-webshield' ),
                        $hit,
                        '<code>' . esc_html( $row->option_name ) . '</code>'
                    ) );
                    $reports++;
                }
            }

            $checked = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_id > %d AND option_id <= %d", $after, $after + self::BATCH_ROWS ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
            $after += self::BATCH_ROWS;
            if ( $after < $max ) {
                return array(
                    'complete'     => false,
                    'checked'      => $checked,
                    'next_payload' => array( 'step' => 'options', 'after' => $after, 'reports' => $reports ),
                    /* translators: 1: rows checked, 2: rows in total */
                    'message'      => sprintf( __( 'Checking options (%1$d/%2$d)...', 'metzler-webshield' ), min( $after, $max ), $max ),
                );
            }
            return array(
                'complete'     => false,
                'checked'      => $checked,
                'next_payload' => array( 'step' => 'posts', 'after' => 0, 'reports' => $reports ),
                'message'      => __( 'Checking posts and pages...', 'metzler-webshield' ),
            );
        }

        if ( 'posts' === $step ) {
            $max = (int) $wpdb->get_var( "SELECT MAX(ID) FROM {$wpdb->posts}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
            // Revisions are never shown, the post they belong to is checked itself
            // prefilter_sql() only adds "post_content LIKE %s" placeholders, prefilter_args() their values
            // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $rows = $wpdb->get_results( $wpdb->prepare(
                "SELECT ID, post_title, post_type, post_content FROM {$wpdb->posts}
                 WHERE ID > %d AND ID <= %d AND post_type NOT IN ('revision', 'customize_changeset') AND (" . self::prefilter_sql( 'post_content' ) . ')',
                array_merge( array( $after, $after + self::BATCH_ROWS ), self::prefilter_args() )
            ) ) ?: array();
            // phpcs:enable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter

            foreach ( $rows as $row ) {
                if ( $reports >= self::MAX_REPORTS ) break;
                $key = 'db:post:' . (int) $row->ID;
                $hit = self::match( (string) $row->post_content );
                if ( $hit && ! Metzler_Webshield_Findings::is_ignored( $key, (string) $row->post_content ) ) {
                    $title = '' !== $row->post_title ? $row->post_title : '#' . $row->ID;
                    $edit  = get_edit_post_link( (int) $row->ID, 'raw' );
                    $this->report( $key, sprintf(
                        /* translators: 1: reason, 2: post type, 3: post title */
                        __( 'Suspicious code in the database: %1$s in %2$s "%3$s".', 'metzler-webshield' ),
                        $hit,
                        esc_html( $row->post_type ),
                        $edit ? '<a href="' . esc_url( $edit ) . '">' . esc_html( $title ) . '</a>' : esc_html( $title )
                    ) );
                    $reports++;
                }
            }

            $checked = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE ID > %d AND ID <= %d AND post_type NOT IN ('revision', 'customize_changeset')", $after, $after + self::BATCH_ROWS ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
            $after += self::BATCH_ROWS;
            if ( $after < $max ) {
                return array(
                    'complete'     => false,
                    'checked'      => $checked,
                    'next_payload' => array( 'step' => 'posts', 'after' => $after, 'reports' => $reports ),
                    /* translators: 1: rows checked, 2: rows in total */
                    'message'      => sprintf( __( 'Checking posts and pages (%1$d/%2$d)...', 'metzler-webshield' ), min( $after, $max ), $max ),
                );
            }

            if ( $reports >= self::MAX_REPORTS ) {
                /* translators: %d: number of findings */
                Metzler_Webshield_Logger::log( sprintf( __( 'The database check stopped after %d findings. Clean these up and scan again.', 'metzler-webshield' ), self::MAX_REPORTS ), 'database', 'warning' );
            }
            Metzler_Webshield_Logger::log( __( 'Database check completed.', 'metzler-webshield' ), 'database', 'success' );
            return array( 'complete' => true, 'checked' => $checked, 'message' => __( 'Database check completed', 'metzler-webshield' ) );
        }

        return array( 'complete' => true );
    }

    /**
     * The reason a value looks injected, or an empty string.
     */
    public static function match( string $value ): string {
        $patterns = array(
            // var _0x3f2a=['...'] from javascript-obfuscator, the standard tool of redirect injections
            '/<script\b[^>]*>[^<]{0,200}\b(?:var|let|const)\s+_0x[0-9a-f]{4,}\s*=/i' => __( 'obfuscated JavaScript', 'metzler-webshield' ),
            '/String\.fromCharCode\s*\(\s*\d{2,3}(?:\s*,\s*\d{2,3}){20,}/i'          => __( 'JavaScript hidden as character codes', 'metzler-webshield' ),
            '/\beval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/i' => __( 'JavaScript that decodes and runs hidden code', 'metzler-webshield' ),
            '/document\.write\s*\(\s*unescape\s*\(/i'                                => __( 'JavaScript that writes hidden code into the page', 'metzler-webshield' ),
            '/(?:\\\\x[0-9a-f]{2}){40,}/i'                                           => __( 'long hex-encoded string', 'metzler-webshield' ),
            '/\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i' => __( 'PHP code that decodes and runs a hidden payload', 'metzler-webshield' ),
            // Link blocks moved off screen or hidden: visitors do not see them, search engines do
            '/<(?:div|span|p)\b[^>]*style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|left\s*:\s*-\d{3,}px)[^"\']*["\'][^>]*>(?:\s*[^<]{0,80}<a\s[^>]*href=[^>]+>[^<]*<\/a>){5,}/i' => __( 'hidden block of links (SEO spam)', 'metzler-webshield' ),
        );
        foreach ( $patterns as $pattern => $reason ) {
            if ( preg_match( $pattern, $value ) ) {
                return $reason;
            }
        }
        return '';
    }

    /**
     * The value behind a database key of a finding ("db:option:<name>", "db:post:<id>"), null if gone.
     */
    public static function current_value( string $key ): ?string {
        if ( 0 === strpos( $key, 'db:option:' ) ) {
            global $wpdb;
            // Raw value: get_option() would unserialize it and run filters
            $value = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", substr( $key, 10 ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
            return null === $value ? null : (string) $value;
        }
        if ( 0 === strpos( $key, 'db:post:' ) ) {
            $post = get_post( (int) substr( $key, 8 ) );
            return $post ? (string) $post->post_content : null;
        }
        return null;
    }

    private function report( string $key, string $message ): void {
        $actions = '<br><button type="button" class="button button-small metzler-webshield-q-safe" data-path="' . esc_attr( $key ) . '">' . esc_html__( 'Mark as safe', 'metzler-webshield' ) . '</button>';
        Metzler_Webshield_Logger::log( $message . $actions, 'database', 'error' );
    }

    private static function prefilter_sql( string $column ): string {
        return implode( ' OR ', array_fill( 0, count( self::PREFILTER ), $column . ' LIKE %s' ) );
    }

    private static function prefilter_args(): array {
        global $wpdb;
        return array_map( function ( $needle ) use ( $wpdb ) {
            return '%' . $wpdb->esc_like( $needle ) . '%';
        }, self::PREFILTER );
    }
}
