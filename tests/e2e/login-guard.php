<?php
/**
 * Sign-in location check and admin approval end to end: real sign-ins over HTTP against the PHP server that
 * inside.sh starts on home_url(), with login-guard-stub.php as must-use plugin (fake visitor IPs, stubbed API,
 * emails written to a file). Run with `wp eval-file login-guard.php`.
 */

$fail = function ( string $message ) {
    echo "::error::$message\n";
    exit( 1 );
};
$lines = function ( string $file ): array {
    return file_exists( $file ) ? array_map( function ( $line ) { return json_decode( $line, true ); }, array_values( array_filter( explode( "\n", file_get_contents( $file ) ) ) ) ) : array();
};
$reset = function () {
    @unlink( METZLER_WEBSHIELD_E2E_GEO );
    @unlink( METZLER_WEBSHIELD_E2E_MAIL );
};
$mails_to = function ( string $email ) use ( $lines ): array {
    return array_values( array_filter( $lines( METZLER_WEBSHIELD_E2E_MAIL ), function ( $mail ) use ( $email ) { return in_array( $email, $mail['to'], true ); } ) );
};
$nonce_in = function ( string $html ) use ( $fail ): string {
    if ( ! preg_match( '/name="_wpnonce" value="([^"]+)"/', $html, $match ) ) $fail( 'No nonce in the form.' );
    return $match[1];
};

/** A browser with its own cookies and visitor IP. */
class Metzler_Webshield_E2E_Browser {
    public $cookies = array();
    private $ip;

    public function __construct( string $ip = '' ) {
        $this->ip = $ip;
    }

    public function request( string $method, string $url, array $body = array() ): array {
        $url = 0 === strpos( $url, 'http' ) ? $url : home_url( $url );
        $response = wp_remote_request( $url, array(
            'method'      => $method,
            'body'        => $body ?: null,
            'cookies'     => $this->cookies,
            'redirection' => 0,
            'timeout'     => 30,
            'headers'     => $this->ip ? array( 'X-E2E-IP' => $this->ip ) : array(),
            'user-agent'  => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        ) );
        if ( is_wp_error( $response ) ) {
            echo "::error::$method $url failed: " . $response->get_error_message() . "\n";
            exit( 1 );
        }
        foreach ( wp_remote_retrieve_cookies( $response ) as $cookie ) {
            if ( ( $cookie->expires && $cookie->expires < time() ) || '' === trim( $cookie->value ) || 'deleted' === $cookie->value ) {
                unset( $this->cookies[ $cookie->name ] );
            } else {
                $this->cookies[ $cookie->name ] = $cookie->value;
            }
        }
        return array(
            'code'     => (int) wp_remote_retrieve_response_code( $response ),
            'location' => (string) wp_remote_retrieve_header( $response, 'location' ),
            'body'     => wp_remote_retrieve_body( $response ),
        );
    }

    /** Signs in through wp-login.php the way the browser script does, bot token included. */
    public function sign_in( string $login, string $password ): array {
        $token = json_decode( $this->request( 'POST', '/wp-admin/admin-ajax.php', array( 'action' => 'metzler_webshield_login_token' ) )['body'], true )['data']['token'] ?? '';
        return $this->request( 'POST', '/wp-login.php', array(
            'log' => $login, 'pwd' => $password, 'metzler_webshield_bot_token' => $token, 'wp-submit' => 'Log In', 'redirect_to' => admin_url(),
        ) );
    }

    public function signed_in(): bool {
        foreach ( array_keys( $this->cookies ) as $name ) {
            if ( 0 === strpos( $name, 'wordpress_logged_in_' ) ) return true;
        }
        return false;
    }
}

const E2E_DE = '5.1.66.255';
const E2E_AE = '94.200.0.1';
const E2E_US = '23.1.2.3';
const E2E_VERIFY = '/wp-login.php?action=metzler_webshield_verify';

$password = wp_generate_password( 24, false );
$admin_id = wp_insert_user( array( 'user_login' => 'geo-admin', 'user_email' => 'geo-admin@example.com', 'user_pass' => $password, 'role' => 'administrator' ) );
$colleague_id = wp_insert_user( array( 'user_login' => 'geo-colleague', 'user_email' => 'geo-colleague@example.com', 'user_pass' => $password, 'role' => 'administrator' ) );
if ( is_wp_error( $admin_id ) || is_wp_error( $colleague_id ) ) $fail( 'Could not create the test administrators.' );
update_option( 'metzler_webshield_is_licensed', '1' );
update_option( 'metzler_webshield_license_token', 'e2e-test-key' );
update_option( 'metzler_webshield_geo_login', '1' );
update_option( 'metzler_webshield_geo_login_scope', 'admins' );
update_option( 'metzler_webshield_geo_login_countries', '' );
$reset();

$status_of = function ( Metzler_Webshield_E2E_Browser $browser ): string {
    return json_decode( $browser->request( 'POST', '/wp-admin/admin-ajax.php', array( 'action' => 'metzler_webshield_challenge_status' ) )['body'], true )['data']['status'] ?? '';
};
$link_in = function ( array $mail ) use ( $fail ): string {
    if ( ! preg_match( '#(http\S+action=metzler_webshield_confirm\S+)#', $mail['message'], $match ) ) $fail( 'No confirmation link in the email: ' . $mail['message'] );
    return $match[1];
};
$home_countries = function (): array {
    wp_cache_flush();
    return Metzler_Webshield_Login_Guard::allowed_countries();
};

// --- Sign-in location check ---

$home = new Metzler_Webshield_E2E_Browser( E2E_DE );
$r = $home->sign_in( 'geo-admin', $password );
if ( 302 !== $r['code'] || ! $home->signed_in() ) $fail( "The first sign-in was held back ({$r['code']} {$r['location']})." );
$geo = $lines( METZLER_WEBSHIELD_E2E_GEO );
if ( count( $geo ) !== 1 || ( json_decode( $geo[0]['body'], true )['ip'] ?? '' ) !== E2E_DE ) $fail( 'Expected one country lookup for the sign-in IP: ' . wp_json_encode( $geo ) );
if ( $geo[0]['signature'] !== hash_hmac( 'sha256', $geo[0]['body'], 'e2e-test-key' ) ) $fail( 'The country lookup is not signed with the key.' );
if ( array( 'DE' ) !== $home_countries() ) $fail( 'The first sign-in did not make its country the home country: ' . implode( ',', $home_countries() ) );
$colleague = new Metzler_Webshield_E2E_Browser( E2E_DE );
$colleague->sign_in( 'geo-colleague', $password );
if ( ! $colleague->signed_in() ) $fail( 'A sign-in from the home country was held back.' );
echo "ok: first sign-in fills the home country, lookup signed\n";

$travel = new Metzler_Webshield_E2E_Browser( E2E_AE );
$r = $travel->sign_in( 'geo-admin', $password );
if ( 302 !== $r['code'] || false === strpos( $r['location'], 'action=metzler_webshield_verify' ) || $travel->signed_in() ) $fail( "Sign-in from a new country was not held back ({$r['code']} {$r['location']})." );
$mails = $mails_to( 'geo-admin@example.com' );
if ( count( $mails ) !== 1 || false === strpos( $mails[0]['subject'], 'United Arab Emirates' ) || false === strpos( $mails[0]['message'], E2E_AE ) ) $fail( 'Expected one email naming country and IP: ' . wp_json_encode( $mails ) );
if ( false === strpos( $mails[0]['message'], 'Browser: Chrome on Windows' ) || ! preg_match( '/Time: .+ \((UTC|[A-Za-z]+\/[A-Za-z_]+)/', $mails[0]['message'] ) ) $fail( 'The email does not name browser and time zone readably: ' . $mails[0]['message'] );
$link = $link_in( $mails[0] );
$waiting = $travel->request( 'GET', $r['location'] );
if ( 200 !== $waiting['code'] || false === strpos( $waiting['body'], 'United Arab Emirates' ) || false === strpos( $waiting['body'], 'ge***@example.com' ) || 'pending' !== $status_of( $travel ) ) $fail( 'Waiting page does not name country and masked email.' );
echo "ok: new country waits, confirmation link sent by email\n";

$phone = new Metzler_Webshield_E2E_Browser( E2E_DE );
if ( false === strpos( $phone->request( 'GET', add_query_arg( 'token', 'forged', $link ) )['body'], 'invalid or has expired' ) ) $fail( 'A forged link was accepted.' );
$page = $phone->request( 'GET', $link );
if ( 200 !== $page['code'] || false === strpos( $page['body'], 'Yes, that was me' ) || false === strpos( $page['body'], E2E_AE ) ) $fail( 'The link page does not show the sign-in.' );
if ( 'pending' !== $status_of( $travel ) ) $fail( 'Opening the link alone confirmed the sign-in (mail scanners would let attackers in).' );
echo "ok: opening the link shows the sign-in but decides nothing\n";

$r = $phone->request( 'POST', $link, array( '_wpnonce' => $nonce_in( $page['body'] ), 'decision' => 'confirm' ) );
if ( false === strpos( $r['body'], 'sign-in is confirmed' ) || $phone->signed_in() ) $fail( 'Confirming on the link page failed, or signed in the confirming device.' );
$thief = new Metzler_Webshield_E2E_Browser( E2E_AE );
if ( false === strpos( $thief->request( 'GET', E2E_VERIFY )['body'], 'expired' ) || $thief->signed_in() ) $fail( 'A browser that did not sign in was let in.' );
if ( 'confirmed' !== $status_of( $travel ) ) $fail( 'The waiting browser does not see the confirmation.' );
$r = $travel->request( 'GET', E2E_VERIFY );
if ( 302 !== $r['code'] || ! $travel->signed_in() || false === strpos( $r['location'], '/wp-admin' ) ) $fail( "The waiting browser was not signed in after the confirmation ({$r['code']} {$r['location']})." );
wp_cache_flush();
if ( ! isset( Metzler_Webshield_Login_Guard::known_countries( $admin_id )['AE'] ) ) $fail( 'The confirmed country was not remembered.' );
if ( in_array( 'AE', $home_countries(), true ) ) $fail( 'One user\'s travel country became a home country of the site.' );
echo "ok: one click lets only the waiting browser in, country remembered for that user only\n";

$again = new Metzler_Webshield_E2E_Browser( E2E_AE );
$again->sign_in( 'geo-admin', $password );
if ( ! $again->signed_in() ) $fail( 'A confirmed country still needs a confirmation.' );
echo "ok: confirmed country needs no confirmation next time\n";

$second = new Metzler_Webshield_E2E_Browser( E2E_AE );
$second->sign_in( 'geo-colleague', $password );
$mails = $mails_to( 'geo-colleague@example.com' );
$link = $link_in( end( $mails ) );
$page = $phone->request( 'GET', $link );
$phone->request( 'POST', $link, array( '_wpnonce' => $nonce_in( $page['body'] ), 'decision' => 'confirm' ) );
$second->request( 'GET', E2E_VERIFY );
if ( ! $second->signed_in() || ! in_array( 'AE', $home_countries(), true ) ) $fail( 'A country two users sign in from did not become a home country: ' . implode( ',', $home_countries() ) );
echo "ok: a country two users sign in from becomes a home country\n";

$attacker = new Metzler_Webshield_E2E_Browser( E2E_US );
$attacker->sign_in( 'geo-admin', $password );
$mails = $mails_to( 'geo-admin@example.com' );
$link = $link_in( end( $mails ) );
$page = $phone->request( 'GET', $link );
$r = $phone->request( 'POST', $link, array( '_wpnonce' => $nonce_in( $page['body'] ), 'decision' => 'deny' ) );
if ( false === strpos( $r['body'], 'blocked' ) ) $fail( 'Denying on the link page failed.' );
$r = $attacker->request( 'GET', E2E_VERIFY );
if ( $attacker->signed_in() || false === strpos( $r['body'], 'could not be completed' ) || false !== strpos( $r['body'], 'refused' ) || false === strpos( $attacker->request( 'GET', E2E_VERIFY )['body'], 'expired' ) ) $fail( 'A denied sign-in got in, stayed open or told the attacker about the refusal.' );
echo "ok: \"No, that was not me\" blocks the sign-in\n";

$outage = new Metzler_Webshield_E2E_Browser( '8.8.8.8' );
$outage->sign_in( 'geo-admin', $password );
$local = new Metzler_Webshield_E2E_Browser();
$local->sign_in( 'geo-admin', $password );
if ( ! $outage->signed_in() || ! $local->signed_in() ) $fail( 'A sign-in whose country cannot be told was held back.' );
foreach ( $lines( METZLER_WEBSHIELD_E2E_GEO ) as $lookup ) {
    if ( ! filter_var( json_decode( $lookup['body'], true )['ip'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) $fail( 'A private address was sent: ' . $lookup['body'] );
}
echo "ok: API outage and private addresses let the sign-in through, private addresses are not sent\n";

// --- Approval of new administrators ---

update_option( 'metzler_webshield_admin_approval', '1' );
Metzler_Webshield_Admin_Approval::enable();
Metzler_Webshield_Admin_Approval::init(); // This process read the option before it was set
if ( ! in_array( $admin_id, Metzler_Webshield_Admin_Approval::approved(), true ) ) $fail( 'Existing administrators were not approved when turning the setting on.' );
$reset();

$new_password = wp_generate_password( 24, false );
$new_id = wp_insert_user( array( 'user_login' => 'new-admin', 'user_email' => 'new-admin@example.com', 'user_pass' => $new_password, 'role' => 'administrator' ) );
$requests = $mails_to( 'geo-admin@example.com' );
if ( ! is_array( get_user_meta( $new_id, Metzler_Webshield_Admin_Approval::META, true ) ) || count( $requests ) !== 1 || count( $mails_to( 'e2e@example.com' ) ) !== 1 || $mails_to( 'new-admin@example.com' ) ) {
    $fail( 'A new administrator was not held back with one request to each approved administrator: ' . wp_json_encode( $lines( METZLER_WEBSHIELD_E2E_MAIL ) ) );
}
if ( false === strpos( $requests[0]['message'], 'WP-CLI' ) || ! preg_match( '#(http\S+page=metzler-webshield-approve-admin\S+)#', $requests[0]['message'], $match ) ) $fail( 'The approval email lacks origin or link: ' . $requests[0]['message'] );
$approve_url = $match[1];
echo "ok: new administrator held back, approvers emailed\n";

$newbie = new Metzler_Webshield_E2E_Browser( E2E_DE );
$r = $newbie->sign_in( 'new-admin', $new_password );
if ( $newbie->signed_in() || false === strpos( $r['body'], 'must be approved' ) ) $fail( 'A pending administrator could sign in.' );
echo "ok: pending administrator cannot sign in\n";

$page = $home->request( 'GET', add_query_arg( 'token', 'forged', $approve_url ) );
if ( false === strpos( $page['body'], 'invalid or has expired' ) ) $fail( 'A forged approval token was accepted.' );
$page = $home->request( 'GET', $approve_url );
if ( 200 !== $page['code'] || false === strpos( $page['body'], 'new-admin@example.com' ) || false === strpos( $page['body'], 'Approve administrator' ) ) $fail( "Approval page does not show the account ({$page['code']})." );
parse_str( (string) wp_parse_url( $approve_url, PHP_URL_QUERY ), $query );
$r = $home->request( 'POST', '/wp-admin/admin-post.php', array( 'action' => 'metzler_webshield_admin_decision', 'user' => $new_id, 'token' => $query['token'], '_wpnonce' => $nonce_in( $page['body'] ), 'decision' => 'approve' ) );
wp_cache_flush();
if ( 302 !== $r['code'] || ! in_array( $new_id, Metzler_Webshield_Admin_Approval::approved(), true ) || count( $mails_to( 'new-admin@example.com' ) ) !== 1 ) $fail( "Approval failed ({$r['code']} {$r['location']})." );
$newbie = new Metzler_Webshield_E2E_Browser( E2E_DE );
$newbie->sign_in( 'new-admin', $new_password );
if ( ! $newbie->signed_in() ) $fail( 'The approved administrator cannot sign in.' );
echo "ok: approved administrator signs in\n";

// An attacker writes an administrator straight into the database
global $wpdb;
$reset();
$sql_password = wp_generate_password( 24, false );
$wpdb->insert( $wpdb->users, array( 'user_login' => 'sql-admin', 'user_pass' => wp_hash_password( $sql_password ), 'user_nicename' => 'sql-admin', 'display_name' => 'sql-admin', 'user_email' => 'sql-admin@example.com', 'user_registered' => current_time( 'mysql', true ) ) );
$sql_id = (int) $wpdb->insert_id;
$wpdb->insert( $wpdb->usermeta, array( 'user_id' => $sql_id, 'meta_key' => $wpdb->prefix . 'capabilities', 'meta_value' => serialize( array( 'administrator' => true ) ) ) );
$attacker = new Metzler_Webshield_E2E_Browser( E2E_AE );
$r = $attacker->sign_in( 'sql-admin', $sql_password );
wp_cache_flush();
$record = get_user_meta( $sql_id, Metzler_Webshield_Admin_Approval::META, true );
$requests = $mails_to( 'geo-admin@example.com' );
if ( $attacker->signed_in() || ! is_array( $record ) || ( $record['country']['code'] ?? '' ) !== 'AE' || count( $requests ) !== 1 || false === strpos( $requests[0]['message'], 'past WordPress' ) || false === strpos( $requests[0]['message'], 'Sign-in attempt from: IP ' . E2E_AE . ', United Arab Emirates' ) ) {
    $fail( 'An administrator written into the database was not held back with its origin: ' . wp_json_encode( $record ) );
}
echo "ok: database-written administrator held back with the attacker's country\n";

// Every admin page names the waiting account; it can be rejected there, but approved only with the emailed token
$banner = $home->request( 'GET', '/wp-admin/index.php' )['body'];
if ( false === strpos( $banner, '<strong>sql-admin</strong> is waiting for approval' ) || ! preg_match( '#name="user" value="' . $sql_id . '">\s*<input type="hidden" id="_wpnonce" name="_wpnonce" value="([^"]+)"#', $banner, $nonce ) ) $fail( 'The dashboard does not show the waiting administrator.' );
$r = $home->request( 'POST', '/wp-admin/admin-post.php', array( 'action' => 'metzler_webshield_admin_decision', 'user' => $sql_id, '_wpnonce' => $nonce[1], 'decision' => 'approve' ) );
wp_cache_flush();
if ( 403 !== $r['code'] || in_array( $sql_id, Metzler_Webshield_Admin_Approval::approved(), true ) ) $fail( "Approving without the emailed token worked ({$r['code']})." );
$home->request( 'POST', '/wp-admin/admin-post.php', array( 'action' => 'metzler_webshield_admin_decision', 'user' => $sql_id, '_wpnonce' => $nonce[1], 'decision' => 'reject' ) );
wp_cache_flush();
if ( Metzler_Webshield_Login_Guard::has_admin_rights( new WP_User( $sql_id ) ) ) $fail( 'Rejecting from the banner did not remove the administrator rights.' );
if ( false !== strpos( $home->request( 'GET', '/wp-admin/index.php' )['body'], 'is waiting for approval' ) ) $fail( 'The banner stayed after the rejection.' );
echo "ok: dashboard banner names the waiting administrator, rejects without the email, approves only with it\n";

// Promoting a signed-in editor ends the editor's session
$editor_id = wp_insert_user( array( 'user_login' => 'promoted', 'user_email' => 'promoted@example.com', 'user_pass' => wp_generate_password( 24, false ), 'role' => 'editor' ) );
$expires = time() + HOUR_IN_SECONDS;
$session = WP_Session_Tokens::get_instance( $editor_id )->create( $expires );
$editor = new Metzler_Webshield_E2E_Browser( E2E_DE );
$editor->cookies[ AUTH_COOKIE ] = wp_generate_auth_cookie( $editor_id, $expires, 'auth', $session );
if ( 200 !== $editor->request( 'GET', '/wp-admin/profile.php' )['code'] ) $fail( 'The editor session does not work to begin with.' );
( new WP_User( $editor_id ) )->set_role( 'administrator' );
$r = $editor->request( 'GET', '/wp-admin/profile.php' );
if ( 302 !== $r['code'] || false === strpos( $r['location'], 'wp-login.php' ) ) $fail( "The promoted account kept its session ({$r['code']})." );
echo "ok: promotion holds the account back and ends its sessions\n";

WP_CLI::success( 'Sign-in location check and admin approval work end to end.' );
