<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Sign-in location check (connected sites, opt-in).
 *
 * A correct password from a country the user has not signed in from recently is not enough: the sign-in waits and
 * the user gets an email with a link. The link opens a page showing country, IP address and browser of the sign-in
 * with "Yes, that was me" and "No, that was not me"; once confirmed, the waiting browser continues on its own.
 * The link only shows the page, the decision is a button press: mail scanners that open links on their own must not
 * let anybody in. Only the browser that started the sign-in is let in (cookie), whoever opens the link.
 *
 * The site's home countries need no confirmation. They fill themselves: the country of the first sign-in, then every
 * country at least two users regularly sign in from. Administrators can edit the list.
 *
 * Countries come from the Threat Intelligence API (MaxMind). Whenever the country cannot be told (API unreachable,
 * private network address, unknown IP) the sign-in goes through: an outage must never lock administrators out.
 *
 * In the mode "always" every sign-in of a covered user waits for the link in the email, whatever the country: no
 * country is looked up, so neither home countries, remembered countries nor an API outage let a sign-in skip it.
 * METZLER_WEBSHIELD_DISABLE_LOGIN_GUARD in wp-config.php turns the check and the admin approval off in an emergency.
 */
class Metzler_Webshield_Login_Guard {

    const OPTION           = 'metzler_webshield_geo_login';
    const SCOPE_OPTION     = 'metzler_webshield_geo_login_scope';
    const COUNTRIES_OPTION = 'metzler_webshield_geo_login_countries';
    const MODE_OPTION      = 'metzler_webshield_geo_login_mode';
    const SCOPES           = array( 'admins', 'editors', 'all' );
    const MODES            = array( 'location', 'always' ); // First one is the default
    const USER_META        = 'metzler_webshield_login_countries';
    const COOKIE           = 'metzler_webshield_login_challenge';
    const ACTION           = 'metzler_webshield_verify';   // Waiting page in the browser that signs in
    const CONFIRM_ACTION   = 'metzler_webshield_confirm';  // Page the link in the email opens
    const STATUS_ACTION    = 'metzler_webshield_challenge_status';

    const CONFIRM_TTL        = 900;      // 15 minutes
    const MAX_MAILS_PER_HOUR = 5;
    const COUNTRY_MEMORY     = 7776000;  // 90 days without a sign-in from a country, then it has to be confirmed again
    const USERS_FOR_SITE     = 2;        // A country this many users sign in from becomes a home country of the site

    /** Rights that make an account an administrator, whatever its role is called (see the hardening check). */
    const ADMIN_CAPS = array(
        'manage_options', 'install_plugins', 'upload_plugins', 'activate_plugins', 'update_plugins', 'delete_plugins',
        'edit_plugins', 'install_themes', 'upload_themes', 'update_themes', 'delete_themes', 'edit_themes', 'edit_files',
        'update_core', 'unfiltered_upload',
    );

    /** @var array{0: int, 1: array{code: string, name: string}}|null Country of a sign-in that passed, stored on wp_login */
    private static $passed = null;

    public static function init(): void {
        add_filter( 'authenticate', array( __CLASS__, 'check_sign_in' ), 99990, 3 );
        add_action( 'wp_login', array( __CLASS__, 'remember_passed_country' ), 10, 2 );
        add_action( 'login_form_' . self::ACTION, array( __CLASS__, 'render_waiting' ) );
        add_action( 'login_form_' . self::CONFIRM_ACTION, array( __CLASS__, 'render_confirmation' ) );
        add_action( 'wp_ajax_nopriv_' . self::STATUS_ACTION, array( __CLASS__, 'ajax_status' ) );
        add_action( 'wp_ajax_' . self::STATUS_ACTION, array( __CLASS__, 'ajax_status' ) );
        add_action( 'show_user_profile', array( __CLASS__, 'render_profile_section' ) );
        add_action( 'edit_user_profile', array( __CLASS__, 'render_profile_section' ) );
        add_action( 'personal_options_update', array( __CLASS__, 'save_profile_section' ) );
        add_action( 'edit_user_profile_update', array( __CLASS__, 'save_profile_section' ) );
    }

    public static function disabled_by_constant(): bool {
        return defined( 'METZLER_WEBSHIELD_DISABLE_LOGIN_GUARD' ) && METZLER_WEBSHIELD_DISABLE_LOGIN_GUARD;
    }

    public static function is_active(): bool {
        return get_option( self::OPTION, '0' ) === '1' && Metzler_Webshield::is_cloud_connected() && ! self::disabled_by_constant();
    }

    public static function scope(): string {
        $scope = (string) get_option( self::SCOPE_OPTION, 'admins' );
        return in_array( $scope, self::SCOPES, true ) ? $scope : 'admins';
    }

    /**
     * "location": only sign-ins from a new country need the confirmation. "always": every sign-in needs it.
     */
    public static function mode(): string {
        $mode = (string) get_option( self::MODE_OPTION, 'location' );
        return in_array( $mode, self::MODES, true ) ? $mode : 'location';
    }

    public static function confirms_every_sign_in(): bool {
        return 'always' === self::mode();
    }

    /**
     * Home countries of the site: sign-ins from these never need a confirmation.
     *
     * @return string[]
     */
    public static function allowed_countries(): array {
        return self::parse_countries( (string) get_option( self::COUNTRIES_OPTION, '' ) );
    }

    /**
     * "de, AT ch" → array( 'DE', 'AT', 'CH' )
     *
     * @return string[]
     */
    public static function parse_countries( string $input ): array {
        preg_match_all( '/\b[A-Za-z]{2}\b/', $input, $matches );
        return array_values( array_unique( array_map( 'strtoupper', $matches[0] ) ) );
    }

    public static function has_admin_rights( WP_User $user ): bool {
        if ( ! $user->exists() ) {
            return false;
        }
        if ( is_multisite() && is_super_admin( $user->ID ) ) {
            return true;
        }
        foreach ( self::ADMIN_CAPS as $cap ) {
            if ( $user->has_cap( $cap ) ) {
                return true;
            }
        }
        return false;
    }

    private static function is_covered( WP_User $user ): bool {
        switch ( self::scope() ) {
            case 'all':
                return true;
            case 'editors':
                return self::has_admin_rights( $user ) || $user->has_cap( 'edit_others_posts' );
            default:
                return self::has_admin_rights( $user );
        }
    }

    /**
     * The address of the person signing in. A forwarded IP from an unknown sender could be forged to a
     * local one, so only a verified forwarded IP counts, otherwise the connecting address.
     */
    public static function request_ip(): string {
        $ip = Metzler_Webshield_Request::client_ip();
        if ( ! Metzler_Webshield_Request::is_verified() ) {
            $ip = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
        }
        return $ip;
    }

    /**
     * Country of an IP, or null when it cannot be told: not connected, private address, API unreachable or
     * unknown IP. Private addresses are never sent. Cached 12 hours per IP, failures 5 minutes.
     *
     * @return array{code: string, name: string}|null
     */
    public static function country_of( string $ip ): ?array {
        if ( ! Metzler_Webshield::is_cloud_connected() || ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
            return null;
        }

        $locale = self::api_locale();
        $key = 'mws_geo_' . md5( $ip . '|' . $locale );
        $cached = get_transient( $key );
        if ( is_array( $cached ) ) {
            return '' === ( $cached['code'] ?? '' ) ? null : $cached;
        }

        $response = Metzler_Webshield::post_signed( '/geo/country', array( 'ip' => $ip, 'locale' => $locale ), 5 );
        $body = is_wp_error( $response ) ? null : json_decode( wp_remote_retrieve_body( $response ), true );
        if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) || ! is_array( $body ) || empty( $body['success'] ) ) {
            set_transient( $key, array( 'code' => '', 'name' => '' ), 5 * MINUTE_IN_SECONDS );
            return null;
        }

        $code = strtoupper( (string) ( $body['country_code'] ?? '' ) );
        $country = preg_match( '/^[A-Z]{2}$/', $code )
            ? array( 'code' => $code, 'name' => sanitize_text_field( (string) ( $body['country_name'] ?? '' ) ) ?: $code )
            : array( 'code' => '', 'name' => '' );
        set_transient( $key, $country, 12 * HOUR_IN_SECONDS );

        return '' === $country['code'] ? null : $country;
    }

    /** MaxMind ships country names in de, en, es, fr, ja, pt-BR, ru and zh-CN. */
    private static function api_locale(): string {
        $locale = function_exists( 'determine_locale' ) ? determine_locale() : get_locale();
        $map = array( 'pt_BR' => 'pt-BR', 'zh_CN' => 'zh-CN' );
        if ( isset( $map[ $locale ] ) ) {
            return $map[ $locale ];
        }
        $language = substr( $locale, 0, 2 );
        return in_array( $language, array( 'de', 'en', 'es', 'fr', 'ja', 'ru' ), true ) ? $language : 'en';
    }

    /**
     * Countries the user signed in from, code => array( name, last sign-in ). A country expires 90 days after
     * the last sign-in from it, except the one of the most recent sign-in.
     *
     * @return array<string, array{name: string, last: int}>
     */
    public static function known_countries( int $user_id ): array {
        $known = get_user_meta( $user_id, self::USER_META, true );
        if ( ! is_array( $known ) || empty( $known ) ) {
            return array();
        }
        $latest = max( array_map( function ( $entry ) { return (int) ( $entry['last'] ?? 0 ); }, $known ) );
        $cutoff = time() - self::COUNTRY_MEMORY;

        return array_filter( $known, function ( $entry ) use ( $latest, $cutoff ) {
            $last = (int) ( $entry['last'] ?? 0 );
            return $last >= $cutoff || $last === $latest;
        } );
    }

    /**
     * Remembers the country for the user and lets the site learn its home countries from it.
     */
    public static function remember_country( int $user_id, array $country ): void {
        $known = self::known_countries( $user_id );
        $known[ $country['code'] ] = array( 'name' => $country['name'], 'last' => time() );
        update_user_meta( $user_id, self::USER_META, $known );
        self::learn_home_country( $country );
    }

    /**
     * The first country anybody signs in from becomes the site's home country, later ones when at least two
     * users sign in from there (e.g. a colleague in Austria). One user's holiday country stays that user's.
     */
    private static function learn_home_country( array $country ): void {
        $home = self::allowed_countries();
        if ( in_array( $country['code'], $home, true ) ) {
            return;
        }
        if ( ! empty( $home ) && self::users_signing_in_from( $country['code'] ) < self::USERS_FOR_SITE ) {
            return;
        }

        $home[] = $country['code'];
        update_option( self::COUNTRIES_OPTION, implode( ', ', $home ) );
        Metzler_Webshield_Logger::log(
            /* translators: 1: country, 2: country code */
            sprintf( __( '%1$s (%2$s) is now a home country of the site: sign-ins from there need no confirmation.', 'metzler-webshield' ), esc_html( $country['name'] ), esc_html( $country['code'] ) ),
            'login',
            'info'
        );
    }

    private static function users_signing_in_from( string $code ): int {
        $user_ids = get_users( array(
            'meta_key'     => self::USER_META, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
            'meta_value'   => 's:2:"' . $code . '";', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value
            'meta_compare' => 'LIKE',
            'fields'       => 'ID',
            'number'       => 20,
        ) );
        $count = 0;
        foreach ( $user_ids as $user_id ) {
            if ( isset( self::known_countries( (int) $user_id )[ $code ] ) ) {
                $count++;
            }
        }
        return $count;
    }

    /**
     * Known without a confirmation: a home country of the site, a country the user signed in from recently, or
     * the very first sign-in while the site has no home country yet.
     */
    private static function is_known_country( WP_User $user, string $code ): bool {
        $home = self::allowed_countries();
        if ( in_array( $code, $home, true ) ) {
            return true;
        }
        $known = self::known_countries( $user->ID );
        if ( empty( $known ) && empty( $home ) ) {
            return true;
        }
        return isset( $known[ $code ] );
    }

    /**
     * Runs after WordPress checked the password (authenticate, priority 20) and after the admin approval.
     *
     * @param WP_User|WP_Error|null $user
     * @return WP_User|WP_Error|null
     */
    public static function check_sign_in( $user, $username = '', $password = '' ) {
        if ( ! $user instanceof WP_User || ! self::is_active() ) {
            return $user;
        }
        // Application passwords are created by the signed-in user for apps and scripts, which cannot wait for an email
        if ( did_action( 'application_password_did_authenticate' ) || ! self::is_covered( $user ) ) {
            return $user;
        }

        $ip = self::request_ip();
        // "always" decides without the country: nothing to look up, and an outage or a private address cannot let anybody skip
        $country = null;
        if ( ! self::confirms_every_sign_in() ) {
            $country = self::country_of( $ip );
            if ( null === $country ) {
                return $user;
            }
            if ( self::is_known_country( $user, $country['code'] ) ) {
                self::$passed = array( $user->ID, $country );
                return $user;
            }
        }

        if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
            self::log_event( $user, $country, $ip, __( 'refused over XML-RPC, which cannot wait for the confirmation', 'metzler-webshield' ) );
            return new WP_Error(
                'metzler_webshield_new_country',
                $country ? __( 'Sign-ins from a new country must be confirmed in the browser.', 'metzler-webshield' ) : __( 'Sign-ins to this site must be confirmed in the browser.', 'metzler-webshield' )
            );
        }

        $started = self::start_challenge( $user, $country, $ip );
        if ( is_wp_error( $started ) ) {
            return $started;
        }

        // wp-login.php goes straight to the waiting page, other sign-in forms (e.g. WooCommerce) show a link to it
        if ( isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'] && ! wp_doing_ajax() ) {
            wp_safe_redirect( self::waiting_url() );
            exit;
        }
        return new WP_Error(
            'metzler_webshield_confirm_sign_in',
            sprintf(
                $country
                    /* translators: %s: URL of the waiting page */
                    ? __( 'You are signing in from a new country. Please confirm the sign-in through the link we sent you by email, then <a href="%s">continue here</a>.', 'metzler-webshield' )
                    /* translators: %s: URL of the waiting page */
                    : __( 'Please confirm the sign-in through the link we sent you by email, then <a href="%s">continue here</a>.', 'metzler-webshield' ),
                esc_url( self::waiting_url() )
            )
        );
    }

    public static function remember_passed_country( $user_login, $user ): void {
        if ( null !== self::$passed && $user instanceof WP_User && self::$passed[0] === $user->ID ) {
            self::remember_country( $user->ID, self::$passed[1] );
        }
        self::$passed = null;
    }

    public static function waiting_url(): string {
        return site_url( 'wp-login.php?action=' . self::ACTION, 'login_post' );
    }

    /**
     * @param array{code: string, name: string}|null $country Null in the mode "always", which looks up no country
     * @return true|WP_Error
     */
    private static function start_challenge( WP_User $user, ?array $country, string $ip ) {
        $sent_key = 'mws_lc_sent_' . $user->ID;
        $sent = (int) get_transient( $sent_key );
        if ( $sent >= self::MAX_MAILS_PER_HOUR ) {
            self::log_event( $user, $country, $ip, __( 'refused, too many confirmations requested within an hour', 'metzler-webshield' ) );
            return new WP_Error( 'metzler_webshield_too_many', __( 'Too many sign-in confirmations were requested. Please try again in an hour.', 'metzler-webshield' ) );
        }

        // The browser keeps $id in a cookie, the email carries $token: neither alone signs anybody in
        $id = wp_generate_password( 32, false );
        $token = wp_generate_password( 32, false );
        $key = self::challenge_key( $id );
        $browser = substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) ), 0, 200 ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
        // phpcs:disable WordPress.Security.NonceVerification -- part of the sign-in form WordPress just processed
        $challenge = array(
            'user_id'     => $user->ID,
            'token'       => self::hash_token( $token ),
            'status'      => 'pending',
            'created'     => time(),
            'expires'     => time() + self::CONFIRM_TTL,
            'country'     => $country,
            'ip'          => $ip,
            'browser'     => $browser,
            'remember'    => ! empty( $_POST['rememberme'] ),
            'redirect_to' => isset( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : '',
        );
        // phpcs:enable

        $link = add_query_arg( array( 'action' => self::CONFIRM_ACTION, 'challenge' => $key, 'token' => $token ), site_url( 'wp-login.php', 'login' ) );
        if ( ! self::send_confirmation( $user, $challenge, $link ) ) {
            self::log_event( $user, $country, $ip, __( 'refused, the confirmation email could not be sent', 'metzler-webshield' ) );
            return new WP_Error(
                'metzler_webshield_mail_failed',
                $country
                    ? __( 'You are signing in from a new country, but the confirmation email could not be sent. Please contact the site administrator.', 'metzler-webshield' )
                    : __( 'The sign-in must be confirmed by email, but the confirmation email could not be sent. Please contact the site administrator.', 'metzler-webshield' )
            );
        }

        set_transient( $sent_key, $sent + 1, HOUR_IN_SECONDS );
        set_transient( $key, $challenge, self::CONFIRM_TTL );
        self::set_cookie( $id, $challenge['expires'] );
        self::log_event( $user, $country, $ip, __( 'waits for the confirmation by email', 'metzler-webshield' ) );

        return true;
    }

    private static function challenge_key( string $id ): string {
        return 'mws_lc_' . hash( 'sha256', $id );
    }

    private static function hash_token( string $token ): string {
        return hash_hmac( 'sha256', $token, wp_salt( 'auth' ) );
    }

    /**
     * The challenge of this browser (cookie), or null.
     *
     * @return array{0: string, 1: array}|null Transient key and challenge
     */
    private static function browser_challenge(): ?array {
        $id = isset( $_COOKIE[ self::COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE ] ) ) : '';
        if ( '' === $id ) {
            return null;
        }
        $key = self::challenge_key( $id );
        $challenge = get_transient( $key );
        if ( ! is_array( $challenge ) || (int) $challenge['expires'] < time() ) {
            return null;
        }
        return array( $key, $challenge );
    }

    private static function set_cookie( string $value, int $expires ): void {
        if ( headers_sent() ) {
            return;
        }
        setcookie( self::COOKIE, $value, array(
            'expires'  => $expires,
            'path'     => COOKIEPATH ?: '/',
            'domain'   => COOKIE_DOMAIN ?: '',
            'secure'   => is_ssl(),
            'httponly' => true,
            'samesite' => 'Lax',
        ) );
    }

    /** The country line only where one was looked up (not in the mode "always"). */
    private static function sign_in_details( array $challenge ): array {
        $country = empty( $challenge['country'] ) ? array() : array(
            /* translators: %s: country */
            sprintf( __( 'Country: %s', 'metzler-webshield' ), $challenge['country']['name'] ),
        );
        return array_merge( $country, array(
            /* translators: %s: IP address */
            sprintf( __( 'IP address: %s', 'metzler-webshield' ), $challenge['ip'] ),
            /* translators: %s: browser and operating system, e.g. "Chrome on Windows" */
            sprintf( __( 'Browser: %s', 'metzler-webshield' ), self::browser_label( (string) $challenge['browser'] ) ),
            /* translators: %s: date and time */
            sprintf( __( 'Time: %s', 'metzler-webshield' ), self::format_time( (int) $challenge['created'] ) ),
        ) );
    }

    /**
     * Date and time in the site's time zone, with the zone named: the reader may be travelling.
     */
    public static function format_time( int $timestamp ): string {
        $zone = wp_timezone_string();
        if ( preg_match( '/^[+-]\d{2}:\d{2}$/', $zone ) ) {
            $zone = '+00:00' === $zone ? 'UTC' : 'UTC' . $zone;
        }
        return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $timestamp ) . ' (' . $zone . ')';
    }

    /**
     * "Chrome on Windows" from a user agent, which the account owner can recognise. A client that names no known
     * browser or system (a script, a tool) is shown with the start of its user agent.
     */
    public static function browser_label( string $agent ): string {
        if ( '' === $agent ) {
            return __( 'unknown', 'metzler-webshield' );
        }
        // Order matters: Edge and Opera also say Chrome, Chrome also says Safari, iPhones also say Mac OS X
        $browsers = array( 'Edg' => 'Edge', 'OPR/' => 'Opera', 'SamsungBrowser/' => 'Samsung Internet', 'Firefox/' => 'Firefox', 'FxiOS/' => 'Firefox', 'CriOS/' => 'Chrome', 'Chrome/' => 'Chrome', 'Safari/' => 'Safari' );
        $systems = array( 'iPhone' => 'iPhone', 'iPad' => 'iPad', 'Android' => 'Android', 'Windows' => 'Windows', 'CrOS' => 'ChromeOS', 'Mac OS X' => 'macOS', 'Macintosh' => 'macOS', 'Linux' => 'Linux' );
        $browser = '';
        foreach ( $browsers as $needle => $name ) {
            if ( false !== strpos( $agent, $needle ) ) {
                $browser = $name;
                break;
            }
        }
        $system = '';
        foreach ( $systems as $needle => $name ) {
            if ( false !== strpos( $agent, $needle ) ) {
                $system = $name;
                break;
            }
        }
        if ( $browser && $system ) {
            /* translators: 1: browser, 2: operating system */
            return sprintf( __( '%1$s on %2$s', 'metzler-webshield' ), $browser, $system );
        }
        if ( $browser || $system ) {
            return $browser ?: $system;
        }
        return mb_substr( $agent, 0, 60 );
    }

    private static function send_confirmation( WP_User $user, array $challenge, string $link ): bool {
        $switched = function_exists( 'switch_to_user_locale' ) && switch_to_user_locale( $user->ID );

        $site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
        $country = empty( $challenge['country'] ) ? null : $challenge['country']['name'];
        $subject = $country
            /* translators: 1: site name, 2: country */
            ? sprintf( __( '[%1$s] Is this you? Sign-in from %2$s', 'metzler-webshield' ), $site, $country )
            /* translators: %s: site name */
            : sprintf( __( '[%s] Is this you? Please confirm your sign-in', 'metzler-webshield' ), $site );
        $lines = array_merge(
            array(
                /* translators: %s: user's display name */
                sprintf( __( 'Hello %s,', 'metzler-webshield' ), $user->display_name ),
                '',
                $country
                    /* translators: %s: site name */
                    ? sprintf( __( 'someone just signed in to your account on %s with your correct password, from a country you have not signed in from before:', 'metzler-webshield' ), $site )
                    /* translators: %s: site name */
                    : sprintf( __( 'someone just signed in to your account on %s with your correct password:', 'metzler-webshield' ), $site ),
                '',
            ),
            self::sign_in_details( $challenge ),
            array(
                '',
                $country
                    ? __( 'Was this you, for example while travelling? Open this link and confirm, the sign-in then continues on its own:', 'metzler-webshield' )
                    : __( 'Was this you? Open this link and confirm, the sign-in then continues on its own:', 'metzler-webshield' ),
                $link,
                '',
                __( 'Was it not you? Open the same link and choose "No, that was not me". Someone knows your password, change it right away:', 'metzler-webshield' ),
                wp_lostpassword_url(),
                '',
                $country
                    /* translators: %s: country */
                    ? sprintf( __( 'The link is valid for 15 minutes. Once confirmed, sign-ins from %s need no confirmation as long as you sign in from there at least every 90 days.', 'metzler-webshield' ), $country )
                    : __( 'The link is valid for 15 minutes. This site asks for this confirmation on every sign-in.', 'metzler-webshield' ),
            )
        );
        $sent = wp_mail( $user->user_email, $subject, implode( "\n", $lines ) );

        if ( $switched ) {
            restore_previous_locale();
        }
        return (bool) $sent;
    }

    private static function log_event( WP_User $user, ?array $country, string $ip, string $outcome, string $severity = 'info' ): void {
        $message = empty( $country )
            ? sprintf(
                /* translators: 1: username, 2: IP address, 3: what happened */
                __( 'Sign-in of %1$s (IP %2$s) %3$s.', 'metzler-webshield' ),
                esc_html( $user->user_login ),
                esc_html( $ip ),
                esc_html( $outcome )
            )
            : sprintf(
                /* translators: 1: username, 2: country, 3: IP address, 4: what happened */
                __( 'Sign-in of %1$s from a new country (%2$s, IP %3$s) %4$s.', 'metzler-webshield' ),
                esc_html( $user->user_login ),
                esc_html( $country['name'] ),
                esc_html( $ip ),
                esc_html( $outcome )
            );
        Metzler_Webshield_Logger::log( $message, 'login', $severity );
    }

    /**
     * Polled by the waiting page.
     */
    public static function ajax_status(): void {
        nocache_headers();
        $found = self::browser_challenge();
        wp_send_json_success( array( 'status' => $found ? $found[1]['status'] : 'expired' ) );
    }

    /**
     * wp-login.php?action=metzler_webshield_verify: the browser that signed in waits here until the link in the
     * email was confirmed, then it is signed in. The challenge is found by the cookie only.
     */
    public static function render_waiting(): void {
        $found = self::browser_challenge();
        $user = $found ? get_userdata( (int) $found[1]['user_id'] ) : false;
        if ( ! $found || ! $user ) {
            self::render_dead_end( __( 'The confirmation has expired. Please sign in again.', 'metzler-webshield' ) );
        }
        list( $key, $challenge ) = $found;

        if ( 'confirmed' === $challenge['status'] ) {
            self::complete( $key, $challenge, $user );
        }
        if ( 'denied' === $challenge['status'] ) {
            delete_transient( $key );
            self::set_cookie( '', time() - YEAR_IN_SECONDS );
            // Whoever waits here may be the attacker: tell them nothing about the refusal
            self::render_dead_end( __( 'This sign-in could not be completed.', 'metzler-webshield' ) );
        }

        $email = '<strong>' . esc_html( Metzler_Webshield_Login::mask_login( $user->user_email ) ) . '</strong>';
        $message = '<p class="message">' . ( empty( $challenge['country'] )
            ? sprintf(
                /* translators: %s: masked email address */
                esc_html__( 'To make sure it is you, we sent an email to %s. Open the link in it and confirm the sign-in, this page then continues on its own.', 'metzler-webshield' ),
                $email
            )
            : sprintf(
                /* translators: 1: country, 2: masked email address */
                esc_html__( 'You are signing in from %1$s for the first time. To make sure it is you, we sent an email to %2$s. Open the link in it and confirm the sign-in, this page then continues on its own.', 'metzler-webshield' ),
                '<strong>' . esc_html( $challenge['country']['name'] ) . '</strong>',
                $email
            ) ) . '</p>';

        login_header( __( 'Confirm sign-in', 'metzler-webshield' ), $message );
        ?>
        <form id="loginform" method="get" action="<?php echo esc_url( site_url( 'wp-login.php', 'login_post' ) ); ?>">
            <input type="hidden" name="action" value="<?php echo esc_attr( self::ACTION ); ?>">
            <p id="metzler-webshield-waiting" role="status" aria-live="polite"><?php echo esc_html__( 'Waiting for your confirmation…', 'metzler-webshield' ); ?></p>
            <p class="submit"><input type="submit" class="button button-primary button-large" value="<?php echo esc_attr__( 'I have confirmed, continue', 'metzler-webshield' ); ?>"></p>
        </form>
        <p id="nav"><a href="<?php echo esc_url( wp_login_url() ); ?>"><?php echo esc_html__( 'Cancel', 'metzler-webshield' ); ?></a></p>
        <?php
        $poll = sprintf(
            '(function(){var until=Date.now()+%1$d*1000;function check(){if(Date.now()>until){location.reload();return;}fetch(%2$s,{method:"POST",credentials:"same-origin",cache:"no-store",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:"action=%3$s"}).then(function(r){return r.ok?r.json():null;}).then(function(d){if(d&&d.data&&d.data.status!=="pending"){location.reload();}else{setTimeout(check,3000);}}).catch(function(){setTimeout(check,5000);});}setTimeout(check,3000);})();',
            max( 0, (int) $challenge['expires'] - time() ),
            wp_json_encode( admin_url( 'admin-ajax.php' ) ),
            self::STATUS_ACTION
        );
        wp_print_inline_script_tag( $poll );
        login_footer();
        exit;
    }

    /**
     * wp-login.php?action=metzler_webshield_confirm: opened from the email, on any device. Shows the sign-in and asks;
     * only the button press decides, so mail scanners that open links on their own let nobody in.
     */
    public static function render_confirmation(): void {
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- the token from the email authorizes the view
        $key = isset( $_GET['challenge'] ) ? sanitize_key( wp_unslash( $_GET['challenge'] ) ) : '';
        $token = isset( $_GET['token'] ) ? sanitize_text_field( wp_unslash( $_GET['token'] ) ) : '';
        // phpcs:enable
        $challenge = 0 === strpos( $key, 'mws_lc_' ) ? get_transient( $key ) : false;
        $user = is_array( $challenge ) ? get_userdata( (int) $challenge['user_id'] ) : false;

        if ( ! is_array( $challenge ) || ! $user || (int) $challenge['expires'] < time() || '' === $token || ! hash_equals( $challenge['token'], self::hash_token( $token ) ) ) {
            self::render_dead_end( __( 'This link is invalid or has expired. Links are valid for 15 minutes. If you were signing in, please sign in again.', 'metzler-webshield' ) );
        }

        if ( 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) && 'pending' === $challenge['status'] ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
            check_admin_referer( self::CONFIRM_ACTION . '_' . $key );
            $decision = isset( $_POST['decision'] ) ? sanitize_key( wp_unslash( $_POST['decision'] ) ) : '';
            if ( in_array( $decision, array( 'confirm', 'deny' ), true ) ) {
                $challenge['status'] = 'confirm' === $decision ? 'confirmed' : 'denied';
                set_transient( $key, $challenge, max( 1, (int) $challenge['expires'] - time() ) );
                if ( 'denied' === $challenge['status'] ) {
                    self::log_event( $user, $challenge['country'], $challenge['ip'], __( 'refused by the account owner through the email, someone else knows the password', 'metzler-webshield' ), 'warning' );
                }
            }
        }

        if ( 'confirmed' === $challenge['status'] ) {
            self::render_dead_end( __( 'Thank you, the sign-in is confirmed. The browser that is signing in continues on its own, you can close this page.', 'metzler-webshield' ), 'message' );
        }
        if ( 'denied' === $challenge['status'] ) {
            self::render_dead_end(
                __( 'The sign-in was blocked. Whoever tried it knows your password: change it now.', 'metzler-webshield' )
                . ' <a href="' . esc_url( wp_lostpassword_url() ) . '">' . esc_html__( 'Change password', 'metzler-webshield' ) . '</a>'
            );
        }

        $intro = empty( $challenge['country'] )
            ? __( 'Someone signed in to your account with the correct password:', 'metzler-webshield' )
            : __( 'Someone signed in to your account with the correct password from a new country:', 'metzler-webshield' );
        $details = '<p class="message">' . esc_html( $intro ) . '<br><br>'
            . implode( '<br>', array_map( 'esc_html', self::sign_in_details( $challenge ) ) ) . '</p>';
        login_header( __( 'Is this you?', 'metzler-webshield' ), $details );
        ?>
        <form id="loginform" method="post" action="<?php echo esc_url( add_query_arg( array( 'action' => self::CONFIRM_ACTION, 'challenge' => $key, 'token' => $token ), site_url( 'wp-login.php', 'login_post' ) ) ); ?>">
            <?php wp_nonce_field( self::CONFIRM_ACTION . '_' . $key ); ?>
            <p class="submit" style="display:flex; flex-direction:column; gap:10px; float:none;">
                <button type="submit" name="decision" value="confirm" class="button button-primary button-large"><?php echo esc_html__( 'Yes, that was me', 'metzler-webshield' ); ?></button>
                <button type="submit" name="decision" value="deny" class="button button-large" style="color:#b32d2e; border-color:#b32d2e;"><?php echo esc_html__( 'No, that was not me', 'metzler-webshield' ); ?></button>
            </p>
        </form>
        <?php
        login_footer();
        exit;
    }

    private static function render_dead_end( string $message, string $type = 'error' ): void {
        if ( 'message' === $type ) {
            login_header( __( 'Confirm sign-in', 'metzler-webshield' ), '<p class="message">' . esc_html( $message ) . '</p>' );
        } else {
            login_header( __( 'Confirm sign-in', 'metzler-webshield' ), '', new WP_Error( 'metzler_webshield_challenge', wp_kses_post( $message ) ) );
            echo '<p id="nav"><a href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Back to sign-in', 'metzler-webshield' ) . '</a></p>';
        }
        login_footer();
        exit;
    }

    /**
     * Signs the user in as wp_signon() would, so other plugins (e.g. two-factor plugins hooked to wp_login) still run.
     */
    private static function complete( string $key, array $challenge, WP_User $user ): void {
        delete_transient( $key );
        self::set_cookie( '', time() - YEAR_IN_SECONDS );

        if ( Metzler_Webshield_Admin_Approval::is_pending( $user ) ) {
            self::render_dead_end( Metzler_Webshield_Admin_Approval::pending_message() );
        }

        // A sign-in confirmed in the mode "always" has no country: it teaches neither the user's nor the site's countries
        if ( ! empty( $challenge['country'] ) ) {
            self::remember_country( $user->ID, $challenge['country'] );
        }
        self::log_event( $user, $challenge['country'], $challenge['ip'], __( 'confirmed through the email', 'metzler-webshield' ), 'success' );

        wp_set_auth_cookie( $user->ID, (bool) $challenge['remember'] );
        wp_set_current_user( $user->ID );
        do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- core hook

        $requested = (string) $challenge['redirect_to'];
        $redirect = apply_filters( 'login_redirect', $requested ?: admin_url(), $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- core hook
        wp_safe_redirect( $redirect ?: admin_url() );
        exit;
    }

    public static function render_profile_section( $user ): void {
        // The mode "always" ignores the countries: listing them would suggest they spare a confirmation
        if ( ! $user instanceof WP_User || ! self::is_active() || ! self::is_covered( $user ) || self::confirms_every_sign_in() ) {
            return;
        }
        $known = self::known_countries( $user->ID );
        ?>
        <h2><?php echo esc_html__( 'Sign-in countries (Metzler Webshield)', 'metzler-webshield' ); ?></h2>
        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php echo esc_html__( 'Known countries', 'metzler-webshield' ); ?></th>
                <td>
                    <?php if ( empty( $known ) ) : ?>
                        <p><?php echo esc_html__( 'None yet.', 'metzler-webshield' ); ?></p>
                    <?php else : ?>
                        <ul style="margin-top:0;">
                            <?php foreach ( $known as $metzler_webshield_code => $metzler_webshield_entry ) : ?>
                                <li>
                                    <?php
                                    echo esc_html( sprintf(
                                        /* translators: 1: country, 2: date of the last sign-in */
                                        __( '%1$s (last sign-in %2$s)', 'metzler-webshield' ),
                                        $metzler_webshield_entry['name'] ?: $metzler_webshield_code,
                                        wp_date( get_option( 'date_format' ), (int) $metzler_webshield_entry['last'] )
                                    ) );
                                    ?>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                        <label><input type="checkbox" name="metzler_webshield_forget_countries" value="1"> <?php echo esc_html__( 'Forget these countries', 'metzler-webshield' ); ?></label>
                    <?php endif; ?>
                    <p class="description"><?php echo esc_html__( 'Sign-ins from any other country have to be confirmed through a link sent by email. The home countries of the site need no confirmation.', 'metzler-webshield' ); ?></p>
                </td>
            </tr>
        </table>
        <?php
    }

    /** WordPress checked the profile form's nonce before these hooks run. */
    public static function save_profile_section( $user_id ): void {
        if ( current_user_can( 'edit_user', $user_id ) && ! empty( $_POST['metzler_webshield_forget_countries'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
            delete_user_meta( (int) $user_id, self::USER_META );
        }
    }
}
