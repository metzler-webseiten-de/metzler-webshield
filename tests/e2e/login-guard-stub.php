<?php
/**
 * Must-use plugin for the sign-in tests (login-guard.php), installed by inside.sh:
 * - X-E2E-IP stands in for the visitor's address, the PHP server only sees 127.0.0.1
 * - the Threat Intelligence API is stubbed, /geo/country answers from a fixed table, 8.8.8.8 simulates an outage
 * - emails are written to a file instead of being sent
 */
if ( isset( $_SERVER['HTTP_X_E2E_IP'] ) ) {
    $_SERVER['REMOTE_ADDR'] = $_SERVER['HTTP_X_E2E_IP'];
}

const METZLER_WEBSHIELD_E2E_GEO = '/tmp/mws-e2e-geo.jsonl';
const METZLER_WEBSHIELD_E2E_MAIL = '/tmp/mws-e2e-mail.jsonl';

add_filter( 'pre_http_request', function ( $preempt, $args, $url ) {
    if ( strpos( $url, 'api.metzler-webshield.de' ) === false ) {
        return $preempt;
    }
    $reply = function ( int $code, $body ) {
        return array( 'headers' => array(), 'body' => is_string( $body ) ? $body : wp_json_encode( $body ), 'response' => array( 'code' => $code, 'message' => '' ), 'cookies' => array() );
    };
    if ( ! str_ends_with( $url, '/geo/country' ) ) {
        return $reply( 200, array( 'success' => true ) );
    }

    file_put_contents( METZLER_WEBSHIELD_E2E_GEO, wp_json_encode( array( 'body' => $args['body'], 'signature' => $args['headers']['X-Signature'] ?? '' ) ) . "\n", FILE_APPEND );
    $ip = json_decode( $args['body'], true )['ip'] ?? '';
    if ( '8.8.8.8' === $ip ) {
        return $reply( 500, 'Server Error' );
    }
    $countries = array(
        '5.1.66.255' => array( 'DE', 'Germany' ),
        '94.200.0.1' => array( 'AE', 'United Arab Emirates' ),
        '23.1.2.3'   => array( 'US', 'United States' ),
        '177.10.20.30' => array( 'BR', 'Brazil' ),
    );
    $country = $countries[ $ip ] ?? array( null, null );
    return $reply( 200, array( 'success' => true, 'country_code' => $country[0], 'country_name' => $country[1] ) );
}, 10, 3 );

add_filter( 'pre_wp_mail', function ( $short_circuit, $atts ) {
    file_put_contents( METZLER_WEBSHIELD_E2E_MAIL, wp_json_encode( array( 'to' => (array) $atts['to'], 'subject' => $atts['subject'], 'message' => $atts['message'] ) ) . "\n", FILE_APPEND );
    return true;
}, 10, 2 );
