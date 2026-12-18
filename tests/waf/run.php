<?php
/**
 * Firewall test without WordPress: which requests the WAF blocks, and which it lets through.
 * Each request runs in its own PHP process (case.php), because a block ends the process.
 *
 * Usage: php tests/waf/run.php
 */

define( 'METZLER_WEBSHIELD_WAF_PREPENDED', true );
require dirname( __DIR__, 2 ) . '/includes/waf/class-metzler-webshield-trusted-clients.php';

$failures = 0;
$check    = static function ( string $name, bool $ok, string $detail = '' ) use ( &$failures ) {
    echo ( $ok ? 'ok   ' : 'FAIL ' ) . $name . ( $ok || '' === $detail ? '' : "  ($detail)" ) . "\n";
    if ( ! $ok ) {
        $failures++;
    }
};

$run = static function ( array $request ): array {
    $cmd    = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __DIR__ . '/case.php' ) . ' ' . escapeshellarg( base64_encode( json_encode( $request ) ) );
    $output = shell_exec( $cmd );
    $result = json_decode( (string) $output, true );
    return is_array( $result ) ? $result : array( 'blocked' => null, 'category' => 'no result: ' . trim( (string) $output ) );
};

// Request of the customer's other websites: fixed server, no User-Agent, no Accept header
$feed = '/wp-json/wp/v2/posts?per_page=3&categories=87&orderby=date&order=desc';

// name => [request, expected category or null for "let through"]
$cases = array(
    'REST: latest posts without User-Agent'           => array( array( 'uri' => $feed ), null ),
    'REST: latest posts with curl User-Agent'         => array( array( 'uri' => $feed, 'server' => array( 'HTTP_USER_AGENT' => 'curl/8.5.0' ) ), null ),
    'REST: python-requests, headless Chrome'          => array( array( 'uri' => '/wp-json/wp/v2/categories', 'server' => array( 'HTTP_USER_AGENT' => 'python-requests/2.31 HeadlessChrome' ) ), null ),
    'REST: index'                                     => array( array( 'uri' => '/wp-json/' ), null ),
    'REST: single post and user'                      => array( array( 'uri' => '/wp-json/wp/v2/users/1' ), null ),
    'REST: plain permalinks (?rest_route=)'           => array( array( 'uri' => '/?rest_route=/wp/v2/posts&per_page=3' ), null ),
    'REST: WordPress in a subdirectory'               => array( array( 'uri' => '/blog/wp-json/wp/v2/pages?slug=impressum' ), null ),
    'REST: HEAD request'                              => array( array( 'uri' => $feed, 'server' => array( 'REQUEST_METHOD' => 'HEAD' ) ), null ),

    'REST: XSS in a parameter is still blocked'       => array( array( 'uri' => '/wp-json/wp/v2/posts?search=%3Cscript%3Ealert(1)%3C/script%3E' ), 'XSS' ),
    'REST: SQL injection is still blocked'            => array( array( 'uri' => "/wp-json/wp/v2/posts?categories=1'%20OR%20'1'='1" ), 'SQLi' ),
    'REST: path traversal is still blocked'           => array( array( 'uri' => '/wp-json/wp/v2/posts?slug=../../wp-config' ), 'LFI' ),
    'REST: injection in the User-Agent is blocked'    => array( array( 'uri' => $feed, 'server' => array( 'HTTP_USER_AGENT' => '<script>alert(1)</script>' ) ), 'XSS' ),

    'REST: POST is no public read'                    => array( array( 'uri' => '/wp-json/wp/v2/posts', 'server' => array( 'REQUEST_METHOD' => 'POST' ) ), 'Browser_Integrity' ),
    'REST: with credentials is no public read'        => array( array( 'uri' => $feed, 'server' => array( 'HTTP_AUTHORIZATION' => 'Basic YTpi' ) ), 'Browser_Integrity' ),
    'REST: settings route is not public'              => array( array( 'uri' => '/wp-json/wp/v2/settings' ), 'Browser_Integrity' ),
    'REST: revisions are not public'                  => array( array( 'uri' => '/wp-json/wp/v2/posts/1/revisions' ), 'Browser_Integrity' ),
    'REST: other namespaces are not exempt'           => array( array( 'uri' => '/wp-json/wc/v3/orders' ), 'Browser_Integrity' ),
    'REST: curl on other namespaces is a bot'         => array( array( 'uri' => '/wp-json/wc/v3/orders', 'server' => array( 'HTTP_USER_AGENT' => 'curl/8.5.0', 'HTTP_ACCEPT' => '*/*' ) ), 'Bad_Bots' ),
    'REST path behind a plugin file is no REST call'  => array( array( 'uri' => '/wp-content/plugins/x/upload.php/wp-json/wp/v2/posts', 'server' => array( 'SCRIPT_NAME' => '/wp-content/plugins/x/upload.php' ) ), 'Browser_Integrity' ),

    'Page without User-Agent is still blocked'        => array( array( 'uri' => '/' ), 'Browser_Integrity' ),
    'Page with curl is still blocked'                 => array( array( 'uri' => '/', 'server' => array( 'HTTP_USER_AGENT' => 'curl/8.5.0', 'HTTP_ACCEPT' => '*/*' ) ), 'Bad_Bots' ),
    'Normal browser passes'                           => array( array( 'uri' => '/?s=select+a+size', 'server' => array( 'HTTP_USER_AGENT' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/133.0', 'HTTP_ACCEPT' => 'text/html' ) ), null ),

    'Trusted IP: page without User-Agent'             => array( array( 'uri' => '/feed/', 'trusted_ips' => array( '212.51.146.0/24' ) ), null ),
    'Trusted IP: curl'                                => array( array( 'uri' => '/', 'trusted_ips' => array( '212.51.146.225' ), 'server' => array( 'HTTP_USER_AGENT' => 'curl/8.5.0' ) ), null ),
    'Trusted IP: attacks are still blocked'           => array( array( 'uri' => '/?id=1%20UNION%20SELECT%20user_pass', 'trusted_ips' => array( '212.51.146.225' ) ), 'SQLi' ),
    'Trusted IP: forged X-Forwarded-For'              => array( array( 'uri' => '/', 'trusted_ips' => array( '212.51.146.225' ), 'server' => array( 'REMOTE_ADDR' => '198.51.100.7', 'HTTP_X_FORWARDED_FOR' => '212.51.146.225' ) ), 'Browser_Integrity' ),
    'Trusted IP: other address'                       => array( array( 'uri' => '/', 'trusted_ips' => array( '212.51.146.225' ), 'server' => array( 'REMOTE_ADDR' => '212.51.147.1' ) ), 'Browser_Integrity' ),
    'Trusted IP behind Cloudflare'                    => array( array( 'uri' => '/', 'trusted_ips' => array( '212.51.146.225' ), 'server' => array( 'REMOTE_ADDR' => '172.64.1.1', 'HTTP_CF_CONNECTING_IP' => '212.51.146.225' ) ), null ),

    'Trusted User-Agent'                              => array( array( 'uri' => '/', 'trusted_agents' => array( 'BlogFeedFetcher/' ), 'server' => array( 'HTTP_USER_AGENT' => 'BlogFeedFetcher/2.1 (+https://example.ch)' ) ), null ),
    'Trusted User-Agent: attacks are still blocked'   => array( array( 'uri' => '/?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E', 'trusted_agents' => array( 'BlogFeedFetcher/' ), 'server' => array( 'HTTP_USER_AGENT' => 'BlogFeedFetcher/2.1' ) ), 'XSS' ),
    'Trusted User-Agent: too short entry is ignored'  => array( array( 'uri' => '/', 'trusted_agents' => array( 'curl' ), 'server' => array( 'HTTP_USER_AGENT' => 'curl/8.5.0', 'HTTP_ACCEPT' => '*/*' ) ), 'Bad_Bots' ),
);

foreach ( $cases as $name => list( $request, $expected ) ) {
    $result = $run( $request );
    if ( null === $expected ) {
        $check( $name, false === $result['blocked'], 'blocked as ' . ( $result['category'] ?? '?' ) );
    } else {
        $check( $name, true === $result['blocked'] && $expected === $result['category'], 'expected ' . $expected . ', got ' . ( $result['blocked'] ? $result['category'] : 'let through' ) );
    }
}

// Settings field parsing
$ips = Metzler_Webshield_Trusted_Clients::parse_ips( "212.51.146.225\n10.0.0.0/8, 0.0.0.0/0 not-an-ip\r\n2001:db8::/48 212.51.146.225/32 1.2.3.0/7 2001:db8::/16" );
$check( 'Settings: valid IPs and ranges are kept', array( '212.51.146.225', '10.0.0.0/8', '2001:db8::/48' ) === $ips['valid'], json_encode( $ips['valid'] ) );
$check( 'Settings: too wide ranges and junk are refused', array( '0.0.0.0/0', 'not-an-ip', '1.2.3.0/7', '2001:db8::/16' ) === $ips['invalid'], json_encode( $ips['invalid'] ) );
$agents = Metzler_Webshield_Trusted_Clients::parse_agents( "curl\n  BlogFeedFetcher/2.1  \n\nBlogFeedFetcher/2.1" );
$check( 'Settings: User-Agents of 8+ characters, no duplicates', array( 'BlogFeedFetcher/2.1' ) === $agents['valid'] && array( 'curl' ) === $agents['invalid'], json_encode( $agents ) );

echo $failures ? "\n$failures failed\n" : "\nall passed\n";
exit( $failures ? 1 : 0 );
