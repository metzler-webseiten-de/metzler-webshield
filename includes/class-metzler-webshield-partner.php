<?php
/**
 * Partner code of a download through a partner link on metzler-webshield.de.
 *
 * The website adds partner.txt with the partner's code to the ZIP. The code is kept in an option on activation,
 * so a plugin update does not lose it, and sent with the key request and the connection until the site is
 * connected once. No cookies, nothing else is read or sent.
 *
 * Only part of the "selfhosted" build (bin/build.sh); the WordPress.org build ships without this file.
 *
 * @package Metzler_Webshield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Metzler_Webshield_Partner {

	const OPTION = 'metzler_webshield_partner_code';

	const SENT_OPTION = 'metzler_webshield_partner_code_sent';

	/**
	 * Keep the code from partner.txt, once. Called on activation and before each request that sends it.
	 */
	public static function remember(): void {
		if ( get_option( self::SENT_OPTION ) || get_option( self::OPTION ) ) {
			return;
		}

		$file = METZLER_WEBSHIELD_PLUGIN_DIR . 'partner.txt';
		if ( ! is_readable( $file ) ) {
			return;
		}

		$code = strtoupper( trim( (string) file_get_contents( $file ) ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( preg_match( '/^[A-Z0-9]{4,16}$/', $code ) ) {
			add_option( self::OPTION, $code, '', false );
		}
	}

	/**
	 * Add the partner code to the body of /license/request or /license/verify, if there is one.
	 *
	 * @param array<string, mixed> $body Request body.
	 * @return array<string, mixed>
	 */
	public static function add_to_request( array $body ): array {
		self::remember();

		$code = get_option( self::OPTION, '' );
		if ( is_string( $code ) && '' !== $code ) {
			$body['partner'] = $code;
		}

		return $body;
	}

	/**
	 * The site is connected: the code was delivered and is never sent again.
	 */
	public static function mark_sent(): void {
		if ( get_option( self::OPTION ) ) {
			delete_option( self::OPTION );
			update_option( self::SENT_OPTION, '1', false );
		}
	}
}
