<?php
/**
 * Runs the firewall once for a single request, the way it runs before WordPress (auto_prepend_file),
 * and prints the result as JSON: {"blocked": false} or {"blocked": true, "category": "..."}.
 * Started by run.php with the request as base64-encoded JSON; block_request() ends the process with exit,
 * so the result is printed by a shutdown function.
 */

$request = json_decode( base64_decode( $argv[1] ?? '' ), true );
if ( ! is_array( $request ) ) {
    fwrite( STDERR, "usage: php case.php <base64 json>\n" );
    exit( 2 );
}

$storage = sys_get_temp_dir() . '/mws-waf-test-' . getmypid();
@mkdir( $storage, 0777, true );
define( 'METZLER_WEBSHIELD_WAF_PREPENDED', true );
define( 'METZLER_WEBSHIELD_STORAGE_DIR', $storage );

$uri = $request['uri'] ?? '/';
$_SERVER = array_merge(
    array(
        'REQUEST_METHOD' => 'GET',
        'REQUEST_URI'    => $uri,
        'QUERY_STRING'   => (string) parse_url( $uri, PHP_URL_QUERY ),
        'SCRIPT_NAME'    => '/index.php',
        'REMOTE_ADDR'    => '212.51.146.225',
        'HTTP_HOST'      => 'blog.example.org',
    ),
    $request['server'] ?? array()
);
$_GET = array();
parse_str( (string) parse_url( $uri, PHP_URL_QUERY ), $_GET );
$_POST   = $request['post'] ?? array();
$_COOKIE = array();

register_shutdown_function( static function () use ( $storage ) {
    $result = array( 'blocked' => false );
    $file   = glob( $storage . '/*telemetry*' );
    if ( $file ) {
        $lines = array_filter( array_map( 'trim', file( $file[0] ) ), static function ( $line ) {
            return '' !== $line && '{' === $line[0];
        } );
        $last  = json_decode( (string) end( $lines ), true );
        $result = array( 'blocked' => true, 'category' => $last['attack_type'] ?? '?' );
    }
    foreach ( array_diff( scandir( $storage ) ?: array(), array( '.', '..' ) ) as $leftover ) {
        @unlink( $storage . '/' . $leftover );
    }
    @rmdir( $storage );
    if ( ob_get_level() ) {
        ob_end_clean();
    }
    echo json_encode( $result );
} );

ob_start();
require dirname( __DIR__, 2 ) . '/includes/waf/class-metzler-webshield-trusted-clients.php';
require dirname( __DIR__, 2 ) . '/includes/waf/class-metzler-webshield-waf.php';
Metzler_Webshield_Request::configure( array(), array() );
Metzler_Webshield_Trusted_Clients::configure( $request['trusted_ips'] ?? array(), $request['trusted_agents'] ?? array() );
( new Metzler_Webshield_WAF( array( 'waf' => true ) ) )->run();
