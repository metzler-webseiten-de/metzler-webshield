<?php
if ( ! defined( 'ABSPATH' ) && ! defined( 'METZLER_WEBSHIELD_WAF_PREPENDED' ) ) exit;

require_once dirname( __DIR__ ) . '/class-metzler-webshield-request.php';

/**
 * Clients the bot heuristics leave alone.
 *
 * The bot checks (no User-Agent, no Accept header, headless browsers, tool User-Agents like curl) only look at
 * what a client says about itself. Plenty of legitimate software looks exactly like that: another website of
 * the owner that shows the latest posts, a monitoring service, an app. Two ways out:
 *
 * - Public read requests of the REST API (posts, pages, categories, ...) are exempt for everyone. They return
 *   what any visitor can read on the site anyway; what keeps a scraper in check there is the rate limiter.
 * - The site owner trusts their own fetchers by IP address or range, and by User-Agent if the IP changes.
 *
 * Neither skips the attack signatures (SQL injection, XSS, path traversal, ...): a trusted client sending an
 * attack is blocked like anyone else, so a forged User-Agent gains nothing but a missing bot check.
 *
 * Deliberately free of late WordPress functions: the firewall before WordPress (auto_prepend_file) uses it too.
 */
class Metzler_Webshield_Trusted_Clients {

    const IPS_OPTION    = 'metzler_webshield_trusted_ips';
    const AGENTS_OPTION = 'metzler_webshield_trusted_agents';

    /** A shorter User-Agent fragment ("Mozilla", "bot") would trust half the internet */
    const MIN_AGENT_LENGTH = 8;

    const MAX_ENTRIES = 200;

    /**
     * REST routes that only read public content. Single items (/posts/123, /categories/news) included;
     * everything below them (revisions, autosaves) and every other namespace is not.
     */
    const PUBLIC_REST_ROUTES = '#^/(?:|wp/v2/?|wp/v2/(?:posts|pages|media|categories|tags|users|comments|search|types|taxonomies)(?:/[\w-]+)?/?|oembed/1\.0/embed/?)$#i';

    private static ?array $preset_ips = null;
    private static ?array $preset_agents = null;

    /**
     * Used by the firewall bootstrap before WordPress runs, from the snapshot the plugin wrote.
     */
    public static function configure( array $ips, array $agents ): void {
        self::$preset_ips    = array_values( array_filter( $ips, 'is_string' ) );
        self::$preset_agents = array_values( array_filter( $agents, 'is_string' ) );
    }

    public static function snapshot(): array {
        return array(
            'trusted_ips'    => self::ips(),
            'trusted_agents' => self::agents(),
        );
    }

    public static function ips(): array {
        if ( null !== self::$preset_ips ) {
            return self::$preset_ips;
        }
        return function_exists( 'get_option' ) ? array_values( array_filter( (array) get_option( self::IPS_OPTION, array() ), 'is_string' ) ) : array();
    }

    public static function agents(): array {
        if ( null !== self::$preset_agents ) {
            return self::$preset_agents;
        }
        return function_exists( 'get_option' ) ? array_values( array_filter( (array) get_option( self::AGENTS_OPTION, array() ), 'is_string' ) ) : array();
    }

    /**
     * True when the request comes from a trusted IP. A proxy header of an unknown sender doesn't count,
     * otherwise anyone could claim to be the trusted fetcher (see Metzler_Webshield_Request).
     */
    public static function is_trusted_ip(): bool {
        $ranges = self::ips();
        if ( empty( $ranges ) || ! Metzler_Webshield_Request::is_verified() ) {
            return false;
        }
        $ip = Metzler_Webshield_Request::client_ip();
        foreach ( $ranges as $range ) {
            if ( Metzler_Webshield_Request::ip_in_range( $ip, $range ) ) {
                return true;
            }
        }
        return false;
    }

    public static function is_trusted_agent(): bool {
        $user_agent = (string) ( $_SERVER['HTTP_USER_AGENT'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only compared
        if ( '' === trim( $user_agent ) ) {
            return false;
        }
        foreach ( self::agents() as $fragment ) {
            if ( strlen( $fragment ) >= self::MIN_AGENT_LENGTH && false !== strpos( $user_agent, $fragment ) ) {
                return true;
            }
        }
        return false;
    }

    /**
     * True for an anonymous GET/HEAD of a public REST route, as pretty permalink (/wp-json/wp/v2/posts)
     * or plain (?rest_route=/wp/v2/posts), also for WordPress in a subdirectory.
     */
    public static function is_public_rest_read(): bool {
        $method = strtoupper( (string) ( $_SERVER['REQUEST_METHOD'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
        if ( 'GET' !== $method && 'HEAD' !== $method ) {
            return false;
        }
        // Application passwords and other credentials: not a public read
        if ( ! empty( $_SERVER['HTTP_AUTHORIZATION'] ) || ! empty( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) || ! empty( $_SERVER['PHP_AUTH_USER'] ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
            return false;
        }
        // Only WordPress' own front controller answers the REST API. With extended protection the firewall also
        // runs for plugin files called directly, and /x/upload.php/wp-json/wp/v2/posts is no REST request.
        $script = (string) ( $_SERVER['SCRIPT_NAME'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
        if ( '' !== $script && 'index.php' !== basename( $script ) ) {
            return false;
        }

        $uri  = (string) ( $_SERVER['REQUEST_URI'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
        $path = rawurldecode( (string) parse_url( $uri, PHP_URL_PATH ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- also runs before WordPress

        $route = null;
        if ( preg_match( '#^(?:/[^/]+)*?/wp-json(/.*)?$#', $path, $m ) ) {
            $route = $m[1] ?? '/';
        } elseif ( isset( $_GET['rest_route'] ) && is_string( $_GET['rest_route'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification
            $route = (string) $_GET['rest_route']; // phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- only matched
        }
        if ( null === $route ) {
            return false;
        }
        if ( '' === $route || '/' !== $route[0] ) {
            $route = '/' . $route;
        }

        return (bool) preg_match( self::PUBLIC_REST_ROUTES, $route );
    }

    /**
     * Parses the settings field: one IP address or CIDR range per line (commas and spaces work too).
     *
     * @return array{valid: string[], invalid: string[]}
     */
    public static function parse_ips( string $text ): array {
        $valid   = array();
        $invalid = array();
        foreach ( preg_split( '/[\s,;]+/', $text, -1, PREG_SPLIT_NO_EMPTY ) as $entry ) {
            $normalized = self::normalize_range( $entry );
            if ( null === $normalized ) {
                $invalid[] = $entry;
            } elseif ( ! in_array( $normalized, $valid, true ) ) {
                $valid[] = $normalized;
            }
        }
        return array( 'valid' => array_slice( $valid, 0, self::MAX_ENTRIES ), 'invalid' => $invalid );
    }

    /**
     * Parses the User-Agent field: one fragment per line, compared case-sensitively.
     *
     * @return array{valid: string[], invalid: string[]}
     */
    public static function parse_agents( string $text ): array {
        $valid   = array();
        $invalid = array();
        foreach ( preg_split( '/\R/', $text ) as $line ) {
            $line = trim( preg_replace( '/[\x00-\x1F\x7F]/', '', $line ) );
            if ( '' === $line ) {
                continue;
            }
            if ( strlen( $line ) < self::MIN_AGENT_LENGTH ) {
                $invalid[] = $line;
            } elseif ( ! in_array( $line, $valid, true ) ) {
                $valid[] = substr( $line, 0, 200 );
            }
        }
        return array( 'valid' => array_slice( $valid, 0, self::MAX_ENTRIES ), 'invalid' => $invalid );
    }

    /**
     * An IP address or a CIDR range, or null. Ranges wider than /8 (IPv4) or /32 (IPv6) are refused:
     * nobody's own servers span that much, and 0.0.0.0/0 would switch the bot checks off for everyone.
     */
    public static function normalize_range( string $entry ): ?string {
        $entry = trim( $entry );
        if ( filter_var( $entry, FILTER_VALIDATE_IP ) ) {
            return $entry;
        }
        if ( ! preg_match( '#^([0-9a-fA-F:.]+)/(\d{1,3})$#', $entry, $m ) || ! filter_var( $m[1], FILTER_VALIDATE_IP ) ) {
            return null;
        }
        $bits    = (int) $m[2];
        $is_ipv4 = (bool) filter_var( $m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 );
        $max     = $is_ipv4 ? 32 : 128;
        $min     = $is_ipv4 ? 8 : 32;
        if ( $bits > $max || $bits < $min ) {
            return null;
        }
        return $bits === $max ? $m[1] : $m[1] . '/' . $bits;
    }

    /**
     * Adds an IP address to the trusted list (action in the blocked-requests widget). True if it was added.
     */
    public static function add_ip( string $ip ): bool {
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return false;
        }
        $ips = self::ips();
        foreach ( $ips as $range ) {
            if ( Metzler_Webshield_Request::ip_in_range( $ip, $range ) ) {
                return false;
            }
        }
        if ( count( $ips ) >= self::MAX_ENTRIES ) {
            return false;
        }
        $ips[] = $ip;
        update_option( self::IPS_OPTION, $ips );
        return true;
    }
}
