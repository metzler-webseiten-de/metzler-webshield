<?php
/**
 * Trusted clients and public REST reads in a real WordPress, run by waf-inside.sh with `wp eval-file`:
 * the settings save, the firewall snapshot, the "Trust IP" button of the dashboard widget, the rate limiter
 * and real HTTP requests against the PHP server, once with the firewall in the plugin and once before
 * WordPress (auto_prepend_file). waf-router.php fakes the visitor IP from X-E2E-IP.
 */
global $wpdb;

$fail = function ( string $message ) {
    echo "::error::$message\n";
    exit( 1 );
};

/** Raw HTTP, so no User-Agent or Accept header is sent unless the test sets one. */
$http = function ( string $path, string $ip, array $headers = array(), bool $prepend = false, string $method = 'GET' ) use ( $fail ): array {
    $socket = stream_socket_client( 'tcp://127.0.0.1:8080', $errno, $errstr, 10 );
    if ( ! $socket ) $fail( "Could not connect to the PHP server: $errstr" );
    $lines = array( "$method $path HTTP/1.0", 'Host: localhost:8080', "X-E2E-IP: $ip" );
    if ( $prepend ) $lines[] = 'X-E2E-Prepend: 1';
    foreach ( $headers as $name => $value ) $lines[] = "$name: $value";
    fwrite( $socket, implode( "\r\n", $lines ) . "\r\n\r\n" );
    stream_set_timeout( $socket, 60 );
    $raw = stream_get_contents( $socket );
    fclose( $socket );
    list( $head, $body ) = array_pad( explode( "\r\n\r\n", (string) $raw, 2 ), 2, '' );
    preg_match( '#^HTTP/\S+ (\d{3})#', $head, $m );
    return array( 'code' => (int) ( $m[1] ?? 0 ), 'body' => $body );
};

$snapshot = function (): array {
    $raw = (string) file_get_contents( Metzler_Webshield_Storage::path( Metzler_Webshield_Firewall_Setup::SNAPSHOT_FILE ) );
    return (array) json_decode( substr( $raw, strlen( Metzler_Webshield_Storage::GUARD ) ), true );
};

/** Calls an admin-ajax handler in-process; wp_send_json() ends with wp_die(), which is caught here. */
$ajax = function ( string $action, array $post ) use ( $fail ): array {
    $_POST = $_REQUEST = $post;
    add_filter( 'wp_doing_ajax', '__return_true' );
    $die = function () { return function () { throw new RuntimeException( 'wp_die' ); }; };
    add_filter( 'wp_die_ajax_handler', $die );
    ob_start();
    try {
        do_action( 'wp_ajax_' . $action );
    } catch ( RuntimeException $e ) {
        // Expected: the handler ends with wp_send_json
    }
    $output = (string) ob_get_clean();
    remove_filter( 'wp_doing_ajax', '__return_true' );
    remove_filter( 'wp_die_ajax_handler', $die );
    $json = json_decode( $output, true );
    if ( ! is_array( $json ) || empty( $json['success'] ) ) $fail( "$action failed: $output" );
    return (array) ( $json['data'] ?? array() );
};

wp_set_current_user( 1 );
require_once METZLER_WEBSHIELD_PLUGIN_DIR . 'admin/class-metzler-webshield-admin.php';
$admin = new Metzler_Webshield_Admin();

// 1. Settings: valid entries are kept, the rest is reported back; snapshot and audit log follow
$data = $ajax( 'metzler_webshield_save_settings', array(
    '_wpnonce'         => wp_create_nonce( 'metzler_webshield_nonce' ),
    'enable_fim'       => '1', 'enable_core' => '1', 'enable_files' => '1', 'enable_database' => '1',
    'enable_updates'   => '1', 'enable_plugins' => '1', 'enable_waf' => '1', 'disable_xmlrpc' => '0',
    'enable_ratelimit' => '1', 'enable_telemetry' => '0', 'auto_submit' => 'ask',
    'geo_login'        => '0', 'admin_approval' => '0',
    'trusted_ips'      => "198.51.100.0/24\nnot-an-ip\n0.0.0.0/0",
    'trusted_agents'   => "BlogFeedFetcher/\ncurl",
) );
if ( ( $data['trusted_rejected'] ?? null ) !== array( 'not-an-ip', '0.0.0.0/0', 'curl' ) ) $fail( 'Rejected entries not reported: ' . wp_json_encode( $data ) );
if ( get_option( Metzler_Webshield_Trusted_Clients::IPS_OPTION ) !== array( '198.51.100.0/24' ) ) $fail( 'Trusted IPs not saved: ' . wp_json_encode( get_option( Metzler_Webshield_Trusted_Clients::IPS_OPTION ) ) );
if ( get_option( Metzler_Webshield_Trusted_Clients::AGENTS_OPTION ) !== array( 'BlogFeedFetcher/' ) ) $fail( 'Trusted User-Agents not saved.' );
$config = $snapshot();
if ( empty( $config['waf'] ) || ( $config['trusted_ips'] ?? null ) !== array( '198.51.100.0/24' ) || ( $config['trusted_agents'] ?? null ) !== array( 'BlogFeedFetcher/' ) ) $fail( 'Snapshot without the trusted clients: ' . wp_json_encode( $config ) );
$audit = (string) $wpdb->get_var( "SELECT details FROM {$wpdb->prefix}metzler_webshield_audit WHERE event = 'webshield_settings' ORDER BY id DESC LIMIT 1" );
if ( strpos( $audit, 'trusted_ips' ) === false ) $fail( 'Audit log does not show the trusted IPs: ' . $audit );
echo "settings: saved, rejected entries reported, snapshot and audit log updated\n";

// The settings page shows the saved lists
ob_start();
$admin->display_plugin_setup_page();
$page = (string) ob_get_clean();
if ( ! preg_match( '#<textarea id="metzler-webshield-setting-trusted-ips"[^>]*>198\.51\.100\.0/24</textarea>#', $page ) ) $fail( 'Settings page does not show the trusted IPs.' );
if ( ! preg_match( '#<textarea id="metzler-webshield-setting-trusted-agents"[^>]*>BlogFeedFetcher/</textarea>#', $page ) ) $fail( 'Settings page does not show the trusted User-Agents.' );
echo "settings page: lists shown\n";

// 2. Firewall decisions over HTTP, in the plugin and before WordPress
$feed    = '/wp-json/wp/v2/posts?per_page=3&orderby=date&order=desc';
$browser = array( 'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/133.0', 'Accept' => 'text/html' );
$cases = array(
    array( 'REST feed without User-Agent', $feed, '212.51.146.225', array(), 200 ),
    array( 'REST feed with plain permalinks', '/?rest_route=/wp/v2/posts', '212.51.146.225', array(), 200 ),
    array( 'REST feed with curl', $feed, '212.51.146.225', array( 'User-Agent' => 'curl/8.5.0' ), 200 ),
    array( 'REST feed with XSS', '/wp-json/wp/v2/posts?search=%3Cscript%3Ealert(1)%3C/script%3E', '212.51.146.225', array(), 403 ),
    array( 'REST POST without User-Agent', '/wp-json/wp/v2/posts', '212.51.146.225', array(), 403, 'POST' ),
    array( 'Page without User-Agent', '/', '212.51.146.225', array(), 403 ),
    array( 'Page from trusted range without User-Agent', '/', '198.51.100.7', array(), 200 ),
    array( 'Page from trusted range with curl', '/', '198.51.100.7', array( 'User-Agent' => 'curl/8.5.0' ), 200 ),
    array( 'SQL injection from trusted range', '/?id=1%20UNION%20SELECT%20user_pass%20FROM%20wp_users', '198.51.100.7', array(), 403 ),
    array( 'Trusted User-Agent', '/', '212.51.146.225', array( 'User-Agent' => 'BlogFeedFetcher/2.1 (+https://example.ch)' ), 200 ),
    array( 'Trusted User-Agent with XSS', '/?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E', '212.51.146.225', array( 'User-Agent' => 'BlogFeedFetcher/2.1' ), 403 ),
    array( 'Normal browser', '/', '212.51.146.225', $browser, 200 ),
);
foreach ( array( false => 'plugin', true => 'before WordPress' ) as $prepend => $mode ) {
    foreach ( $cases as $case ) {
        list( $name, $path, $ip, $headers, $expected ) = $case;
        $response = $http( $path, $ip, $headers, (bool) $prepend, $case[5] ?? 'GET' );
        if ( $response['code'] !== $expected ) $fail( "$name ($mode): HTTP {$response['code']}, expected $expected. " . substr( strip_tags( $response['body'] ), 0, 200 ) );
        if ( 403 === $expected && strpos( $response['body'], 'Access Blocked' ) === false ) $fail( "$name ($mode): 403 from something else than the firewall." );
        // The firewall before WordPress answers with its own page, the plugin with wp_die()
        if ( 403 === $expected && (bool) $prepend === ( strpos( $response['body'], 'id="error-page"' ) !== false ) ) $fail( "$name ($mode): blocked by the wrong firewall." );
    }
    echo 'firewall (' . $mode . '): ' . count( $cases ) . " requests decided as expected\n";
}
$posts = json_decode( $http( $feed, '212.51.146.225' )['body'], true );
if ( ! is_array( $posts ) || empty( $posts[0]['title'] ) ) $fail( 'The REST feed did not return posts.' );

// 3. Rate limiter: a trusted IP is exempt, anyone else at the limit gets 429
$bucket = array( 'burst' => array( 'count' => Metzler_Webshield_Rate_Limiter::BURST_LIMIT, 'start' => time() ), 'sustained' => array( 'count' => 0, 'start' => time() ), 'blocked_until' => 0 );
foreach ( array( '212.51.146.99', '198.51.100.8' ) as $ip ) {
    Metzler_Webshield_Storage::write_guarded( Metzler_Webshield_Storage::ensure_dir( 'rl' ) . '/' . md5( $ip ) . '.php', wp_json_encode( $bucket ) );
}
$limited = $http( $feed, '212.51.146.99' );
if ( 429 !== $limited['code'] ) $fail( "REST feed at the rate limit: HTTP {$limited['code']}, expected 429." );
$trusted = $http( $feed, '198.51.100.8' );
if ( 200 !== $trusted['code'] ) $fail( "Trusted IP at the rate limit: HTTP {$trusted['code']}, expected 200." );
echo "rate limiter: REST feed throttled at the limit, trusted IP exempt\n";

// 4. Dashboard widget: "Trust IP" only on bot blocks, and it works
( new Metzler_Webshield() )->cron_sync_telemetry(); // Blocks from above into the log first
Metzler_Webshield_Logger::log( 'WAF Block: 1 attack from IP 203.0.113.10 (SQLi) prevented.', 'waf', 'success' );
Metzler_Webshield_Logger::log( 'WAF Block: 3 attacks from IP 203.0.113.9 (Browser_Integrity) prevented.', 'waf', 'success' );
$widget = function () use ( $admin ): string {
    ob_start();
    $admin->render_bots_widget();
    return (string) ob_get_clean();
};
$html = $widget();
if ( strpos( $html, 'name="ip" value="203.0.113.9"' ) === false ) $fail( 'No "Trust IP" button for a bot block.' );
if ( strpos( $html, 'name="ip" value="203.0.113.10"' ) !== false ) $fail( 'A "Trust IP" button for an attack.' );

$blocked = $http( '/', '203.0.113.9' );
if ( 403 !== $blocked['code'] ) $fail( "Before trusting: HTTP {$blocked['code']}, expected 403." );

$_POST = $_REQUEST = array( 'ip' => '203.0.113.9', '_wpnonce' => wp_create_nonce( 'metzler_webshield_trust_ip' ) );
$_SERVER['HTTP_REFERER'] = admin_url( 'index.php' );
// Before WP-CLI's own wp_redirect filter, which empties the location
add_filter( 'wp_redirect', function ( $location ) { throw new RuntimeException( 'redirect:' . $location ); }, PHP_INT_MIN );
try {
    $admin->handle_trust_ip();
    $fail( 'Trust IP did not redirect.' );
} catch ( RuntimeException $e ) {
    if ( strpos( $e->getMessage(), 'metzler_webshield_trusted=1' ) === false ) $fail( 'Trust IP did not report success: ' . $e->getMessage() );
}
if ( get_option( Metzler_Webshield_Trusted_Clients::IPS_OPTION ) !== array( '198.51.100.0/24', '203.0.113.9' ) ) $fail( 'IP not added: ' . wp_json_encode( get_option( Metzler_Webshield_Trusted_Clients::IPS_OPTION ) ) );
if ( ! in_array( '203.0.113.9', $snapshot()['trusted_ips'] ?? array(), true ) ) $fail( 'Snapshot not updated after "Trust IP".' );
if ( strpos( $widget(), 'name="ip" value="203.0.113.9"' ) !== false ) $fail( 'Button still shown for a trusted IP.' );
foreach ( array( false, true ) as $prepend ) {
    $now = $http( '/', '203.0.113.9', array(), $prepend );
    if ( 200 !== $now['code'] ) $fail( 'After trusting (' . ( $prepend ? 'before WordPress' : 'plugin' ) . "): HTTP {$now['code']}, expected 200." );
}
echo "widget: \"Trust IP\" offered for bot blocks only, adds the IP, takes effect in both modes\n";

WP_CLI::success( 'Trusted clients and public REST reads work in WordPress.' );
