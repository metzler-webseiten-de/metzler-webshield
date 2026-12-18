<?php
/**
 * Router for PHP's built-in server in the firewall test (trusted-clients.php), started by waf-inside.sh:
 * - X-E2E-IP stands in for the visitor's address, the PHP server only sees 127.0.0.1
 * - X-E2E-Prepend: 1 loads the firewall before WordPress, as the auto_prepend_file bootstrap of the
 *   extended protection does; without it the firewall runs inside the plugin
 */
if ( isset( $_SERVER['HTTP_X_E2E_IP'] ) ) {
    $_SERVER['REMOTE_ADDR'] = $_SERVER['HTTP_X_E2E_IP'];
}

$root = '/var/www/html';
$path = (string) parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH );
if ( '/' !== $path && is_file( $root . $path ) && substr( $path, -4 ) !== '.php' ) {
    return false; // Static file
}
$script = ( substr( $path, -4 ) === '.php' && is_file( $root . $path ) ) ? $path : '/index.php';
$_SERVER['SCRIPT_NAME']     = $script;
$_SERVER['PHP_SELF']        = $script;
$_SERVER['SCRIPT_FILENAME'] = $root . $script;

if ( ! empty( $_SERVER['HTTP_X_E2E_PREPEND'] ) ) {
    define( 'METZLER_WEBSHIELD_STORAGE_DIR', $root . '/wp-content/uploads/metzler-webshield' );
    include $root . '/wp-content/plugins/metzler-webshield/includes/waf/prepend.php';
    if ( ! defined( 'METZLER_WEBSHIELD_WAF_DONE' ) ) {
        http_response_code( 500 );
        exit( 'prepend firewall did not run' );
    }
}

chdir( dirname( $root . $script ) );
require $root . $script;
