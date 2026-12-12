<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Email after a scan, only about findings that were not reported before.
 *
 * A finding is mailed once. It is mailed again only if it was resolved and comes back. At most
 * MAX_PER_HOUR mails go out per hour; findings held back by the limit stay new for the next scan.
 */
class Metzler_Webshield_Alerts {

    const LEVEL_OPTION   = 'metzler_webshield_alert_level';
    const EMAIL_OPTION   = 'metzler_webshield_alert_email';
    const SENT_OPTION    = 'metzler_webshield_alerted';
    const RATE_TRANSIENT = 'metzler_webshield_alert_rate';
    const MAX_PER_HOUR   = 5;
    const MAX_LISTED     = 25;

    /** off, error (critical findings only, the default) or warning (every finding). */
    const LEVELS = array( 'error', 'warning', 'off' );

    public static function level(): string {
        $level = (string) get_option( self::LEVEL_OPTION, 'error' );
        return in_array( $level, self::LEVELS, true ) ? $level : 'error';
    }

    public static function recipient(): string {
        $email = sanitize_email( (string) get_option( self::EMAIL_OPTION, '' ) );
        return is_email( $email ) ? $email : (string) get_option( 'admin_email' );
    }

    /**
     * Called once a scan has finished and the findings it superseded are resolved.
     */
    public static function after_scan(): void {
        $level = self::level();
        $threats = Metzler_Webshield_Logger::get_active_threats( 500 );

        $sent    = get_option( self::SENT_OPTION, null );
        // First scan with alerts: what is already on the dashboard is known, only what follows is mailed
        $seeding = ! is_array( $sent );
        $sent    = is_array( $sent ) ? $sent : array();
        $active  = array();
        $new     = array();
        foreach ( $threats as $threat ) {
            $key = self::key( $threat );
            $active[ $key ] = true;
            if ( $seeding ) {
                $sent[ $key ] = time();
                continue;
            }
            if ( isset( $sent[ $key ] ) ) continue;
            if ( 'off' === $level || ( 'error' === $level && 'error' !== $threat->severity ) ) continue;
            $new[ $key ] = $threat;
        }

        // Resolved findings are forgotten, so they are mailed again if they come back
        $sent = array_intersect_key( $sent, $active );

        if ( $new && self::allowed_now() && self::send( $new ) ) {
            foreach ( array_keys( $new ) as $key ) {
                $sent[ $key ] = time();
            }
        }

        update_option( self::SENT_OPTION, $sent, false );
    }

    /**
     * Same finding, same key: the module and the text without its action buttons.
     */
    private static function key( $threat ): string {
        return md5( (string) $threat->type . '|' . self::plain( (string) $threat->message ) );
    }

    private static function plain( string $message ): string {
        // Action buttons follow a <br>, they are not part of the finding
        $message = preg_replace( '#<br\s*/?>.*$#is', '', $message );
        return trim( preg_replace( '/\s+/', ' ', wp_strip_all_tags( (string) $message ) ) );
    }

    private static function allowed_now(): bool {
        $count = (int) get_transient( self::RATE_TRANSIENT );
        if ( $count >= self::MAX_PER_HOUR ) return false;
        set_transient( self::RATE_TRANSIENT, $count + 1, HOUR_IN_SECONDS );
        return true;
    }

    private static function send( array $new ): bool {
        $site  = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
        $count = count( $new );

        $subject = sprintf(
            /* translators: 1: site name, 2: number of findings */
            _n( '[%1$s] Metzler Webshield: %2$d new finding', '[%1$s] Metzler Webshield: %2$d new findings', $count, 'metzler-webshield' ),
            $site,
            $count
        );

        $items = array();
        foreach ( $new as $threat ) {
            $items[] = array(
                'module'   => Metzler_Webshield_Findings::module_label( (string) $threat->type ),
                'text'     => self::plain( (string) $threat->message ),
                'critical' => 'error' === $threat->severity,
            );
        }
        $more = max( 0, $count - self::MAX_LISTED );
        $items = array_slice( $items, 0, self::MAX_LISTED );

        $text = self::render_text( $items, $more );
        $html = self::render_html( $items, $more, $site );

        // Mail programs without HTML (and spam filters) get the plain text as alternative part
        $alt_body = function ( $phpmailer ) use ( $text ) {
            $phpmailer->AltBody = $text;
        };
        add_action( 'phpmailer_init', $alt_body );
        $sent = (bool) wp_mail( self::recipient(), $subject, $html, array( 'Content-Type: text/html; charset=UTF-8' ) );
        remove_action( 'phpmailer_init', $alt_body );

        return $sent;
    }

    private static function intro(): string {
        /* translators: %s: site address */
        return sprintf( __( 'The scan of %s found something new:', 'metzler-webshield' ), home_url() );
    }

    private static function footer_note(): string {
        return __( 'You only get an email for findings that are new since the last one. Change this under Metzler Webshield > Settings > Email alerts.', 'metzler-webshield' );
    }

    private static function render_text( array $items, int $more ): string {
        $lines = array( self::intro(), '' );
        foreach ( $items as $item ) {
            $lines[] = '- [' . $item['module'] . '] ' . $item['text'];
        }
        if ( $more > 0 ) {
            /* translators: %d: number of further findings */
            $lines[] = sprintf( __( '... and %d more.', 'metzler-webshield' ), $more );
        }
        $lines[] = '';
        $lines[] = __( 'Check and resolve the findings here:', 'metzler-webshield' );
        $lines[] = admin_url( 'admin.php?page=metzler-webshield' );
        $lines[] = '';
        $lines[] = self::footer_note();
        return implode( "\n", $lines );
    }

    /**
     * Same look as the other Metzler Webshield emails (lab results, key mails): dark header with a blue
     * line, white card, findings as boxes with a coloured edge, centred button, grey footer.
     * Inline styles only and no images, so nothing is loaded from a server when the mail is opened.
     */
    private static function render_html( array $items, int $more, string $site ): string {
        $url  = admin_url( 'admin.php?page=metzler-webshield' );
        $font = "font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;";
        $mono = 'font-family: ui-monospace, SFMono-Regular, Consolas, monospace;';
        $host = (string) wp_parse_url( home_url(), PHP_URL_HOST );

        $boxes = '';
        foreach ( $items as $item ) {
            $color = $item['critical'] ? '#d63638' : '#dba617';
            $boxes .= '<div style="border-left: 4px solid ' . $color . '; background: #f6f7f7; padding: 14px 18px; margin: 0 0 12px 0;">'
                . '<p style="margin: 0 0 6px 0; font-size: 15px; font-weight: 600; color: ' . $color . ';">' . esc_html( $item['module'] ) . '</p>'
                . '<p style="margin: 0; font-size: 14px; line-height: 1.6; word-break: break-word;">' . self::highlight_paths( esc_html( $item['text'] ), $mono ) . '</p>'
                . '</div>';
        }
        if ( $more > 0 ) {
            /* translators: %d: number of further findings */
            $boxes .= '<p style="margin: 0 0 12px 0; font-size: 14px; color: #646970;">' . esc_html( sprintf( __( '... and %d more.', 'metzler-webshield' ), $more ) ) . '</p>';
        }

        $count = count( $items ) + $more;
        $intro = sprintf(
            /* translators: 1: site host, 2: number of findings */
            _n( 'the scan of %1$s found %2$d new finding:', 'the scan of %1$s found %2$d new findings:', $count, 'metzler-webshield' ),
            '<strong>' . esc_html( '' !== $host ? $host : $site ) . '</strong>',
            $count
        );

        return '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Metzler Webshield</title></head>'
            . '<body style="' . $font . ' background-color: #f0f0f1; color: #3c434a; margin: 0; padding: 40px 0;">'
            . '<div style="max-width: 550px; margin: 0 auto; background: #ffffff; border-radius: 4px; border: 1px solid #c3c4c7; overflow: hidden;">'
            . '<div style="background-color: #1d2327; padding: 25px 30px; border-bottom: 3px solid #2271b1;">'
            . '<h1 style="margin: 0; font-size: 20px; font-weight: 600; color: #ffffff; letter-spacing: 0.5px;">Metzler Webshield</h1>'
            . '</div>'
            . '<div style="padding: 30px;">'
            . '<p style="margin-top: 0; font-size: 16px; line-height: 1.6;">' . esc_html__( 'Hello,', 'metzler-webshield' ) . '</p>'
            . '<p style="font-size: 16px; line-height: 1.6;">' . $intro . '</p>'
            . '<div style="margin: 25px 0;">' . $boxes . '</div>'
            . '<div style="text-align: center; margin: 30px 0;">'
            . '<a href="' . esc_url( $url ) . '" style="display: inline-block; background-color: #2271b1; color: #ffffff; text-decoration: none; padding: 12px 24px; border-radius: 4px; font-weight: bold; font-size: 16px;">' . esc_html__( 'Check findings in WordPress', 'metzler-webshield' ) . '</a>'
            . '</div>'
            . '<p style="font-size: 14px; line-height: 1.6; color: #646970;">' . esc_html( self::footer_note() ) . '</p>'
            . '<p style="font-size: 15px; line-height: 1.6; margin: 0; color: #646970;">' . esc_html__( 'Secure regards,', 'metzler-webshield' ) . '<br>' . esc_html__( 'The Metzler Webshield system', 'metzler-webshield' ) . '</p>'
            . '</div>'
            . '<div style="background-color: #f6f7f7; padding: 20px 30px; text-align: center; font-size: 12px; color: #8c8f94; border-top: 1px solid #dcdde1;">'
            . '&copy; ' . esc_html( gmdate( 'Y' ) ) . ' Metzler Webshield &bull; ' . esc_html__( 'GDPR compliant', 'metzler-webshield' ) . ' &bull; <a href="https://metzler-webshield.de" style="color: #2271b1; text-decoration: none;">metzler-webshield.de</a>'
            . '</div>'
            . '</div></body></html>';
    }

    /**
     * File paths in a finding (wp-content/..., wp-includes/..., wp-config.php.bak) in monospace, as in the lab mails.
     */
    private static function highlight_paths( string $escaped, string $mono ): string {
        return (string) preg_replace(
            '#(?<![\w/])((?:wp-(?:content|includes|admin)/[^\s()<>]+|[\w.-]*wp-config[\w.~-]*|\.env[\w.-]*))#',
            '<span style="' . $mono . ' word-break: break-all;">$1</span>',
            $escaped
        );
    }
}

