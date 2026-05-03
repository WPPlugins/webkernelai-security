<?php
/**
 * Token-based authentication for WebKernelAI REST endpoints.
 *
 * All endpoints require the X-WebKernelAI-Security-Token header to match the stored
 * site token. This is a pre-shared secret — no OAuth complexity needed.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_Auth {

	/**
	 * REST / PHP header name for the site token.
	 */
	public const TOKEN_HEADER = 'X-WebKernelAI-Security-Token';

	/**
	 * Detect whether current request targets WebKernelAI REST namespace.
	 *
	 * Supports both:
	 * - /wp-json/webkernelai/v1/...
	 * - /?rest_route=/webkernelai/v1/...
	 *
	 * @return bool
	 */
	private static function is_plugin_rest_request() {
		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		if ( '' === $request_uri ) {
			return false;
		}

		$needle_path = '/wp-json/webkernelai/v1/';
		$needle_qs   = 'rest_route=/webkernelai/v1/';

		return ( false !== strpos( $request_uri, $needle_path ) ) || ( false !== strpos( $request_uri, $needle_qs ) );
	}

	/**
	 * Check whether a REST route belongs to WebKernelAI namespace.
	 *
	 * @param string $route REST route path (e.g. /webkernelai/v1/ping).
	 * @return bool
	 */
	private static function is_plugin_route( $route ) {
		$route = (string) $route;
		return ( '' !== $route ) && ( 0 === strpos( $route, '/webkernelai/v1' ) );
	}

	/**
	 * Read site token from request headers (Apache may expose custom headers differently).
	 *
	 * @return string
	 */
	private static function get_provided_token_from_server() {
		$header_key = 'HTTP_' . strtoupper( str_replace( '-', '_', self::TOKEN_HEADER ) );
		if ( isset( $_SERVER[ $header_key ] ) ) {
			return (string) wp_unslash( $_SERVER[ $header_key ] );
		}
		return '';
	}

	/**
	 * Validate token from raw headers for pre-dispatch checks.
	 *
	 * @return bool
	 */
	private static function has_valid_header_token() {
		$stored_token = (string) get_option( WebKernelAI_Security_Options::SITE_TOKEN, '' );
		if ( '' === $stored_token ) {
			return false;
		}

		$provided = self::get_provided_token_from_server();

		return ( '' !== $provided ) && hash_equals( $stored_token, $provided );
	}

	/**
	 * Block anonymous route discovery and access for WebKernelAI namespace.
	 *
	 * Why:
	 * - WordPress exposes namespace index (/wp-json/webkernelai/v1) publicly.
	 * - We want zero public enumeration for private collector APIs.
	 *
	 * Behavior:
	 * - For /webkernelai/v1* routes, require valid X-WebKernelAI-Security-Token early.
	 * - Return 404-style response on failure to avoid leaking route existence.
	 * - Keep /webkernelai/v1/csp-report public for browser CSP reports.
	 *
	 * @param mixed           $result  Existing pre-dispatch result.
	 * @param WP_REST_Server  $server  REST server.
	 * @param WP_REST_Request $request Request.
	 * @return mixed
	 */
	public static function guard_namespace_before_dispatch( $result, $server, $request ) {
		if ( ! ( $request instanceof WP_REST_Request ) ) {
			return $result;
		}

		$route = (string) $request->get_route();
		if ( ! self::is_plugin_route( $route ) ) {
			return $result;
		}

		if ( '/webkernelai/v1/csp-report' === $route ) {
			return $result;
		}

		if ( self::has_valid_header_token() ) {
			return $result;
		}

		return new WP_Error(
			'rest_no_route',
			__( 'No route was found matching the URL and request method.', 'webkernelai-security' ),
			[ 'status' => 404 ]
		);
	}

	/**
	 * Bypass site-wide REST lockouts for WebKernelAI namespace only.
	 *
	 * Some security plugins/themes return rest_forbidden globally for all
	 * unauthenticated REST requests. Our endpoints already enforce their own
	 * token auth via permission_callback, so we safely clear that global block
	 * only for /webkernelai/v1 routes.
	 *
	 * @param mixed $result Existing auth result.
	 * @return mixed
	 */
	public static function maybe_bypass_rest_restrictions( $result ) {
		if ( ! self::is_plugin_rest_request() ) {
			return $result;
		}

		if ( is_wp_error( $result ) && 'rest_forbidden' === $result->get_error_code() ) {
			return null;
		}

		return $result;
	}

	/**
	 * Verify the request token against the stored site token.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return true|WP_Error
	 */
	public static function verify_request( WP_REST_Request $request ) {
		$stored_token   = get_option( WebKernelAI_Security_Options::SITE_TOKEN, '' );
		$provided_token = $request->get_header( self::TOKEN_HEADER );

		if ( empty( $stored_token ) ) {
			return new WP_Error(
				'webkernelai_security_no_token',
				__( 'No site token configured. Generate a token in Settings > WebKernelAI Security.', 'webkernelai-security' ),
				[ 'status' => 503 ]
			);
		}

		if ( empty( $provided_token ) ) {
			return new WP_Error(
				'webkernelai_security_missing_token',
				/* translators: %s: HTTP header name. */
				sprintf( __( '%s header is required.', 'webkernelai-security' ), self::TOKEN_HEADER ),
				[ 'status' => 401 ]
			);
		}

		if ( ! hash_equals( $stored_token, $provided_token ) ) {
			return new WP_Error(
				'webkernelai_security_invalid_token',
				__( 'Invalid token.', 'webkernelai-security' ),
				[ 'status' => 403 ]
			);
		}

		return true;
	}

	/**
	 * Optional domain allowlist guard for push endpoints.
	 * Uses Origin/Referer host when allowed origin option is configured.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return true|WP_Error
	 */
	public static function verify_origin( WP_REST_Request $request ) {
		$allowed = trim( (string) get_option( WebKernelAI_Security_Options::ALLOWED_ORIGIN, '' ) );
		if ( '' === $allowed ) {
			return true;
		}

		$allowed_host = wp_parse_url( $allowed, PHP_URL_HOST );
		if ( ! $allowed_host ) {
			$allowed_host = wp_parse_url( 'https://' . ltrim( $allowed, '/' ), PHP_URL_HOST );
		}
		if ( ! $allowed_host ) {
			return new WP_Error( 'webkernelai_security_invalid_allowed_origin', __( 'Allowed origin is misconfigured.', 'webkernelai-security' ), [ 'status' => 500 ] );
		}

		$origin  = (string) $request->get_header( 'origin' );
		$referer = (string) $request->get_header( 'referer' );
		$source  = $origin ? $origin : $referer;

		if ( '' === $source ) {
			return new WP_Error( 'webkernelai_security_missing_origin', __( 'Origin or Referer header is required.', 'webkernelai-security' ), [ 'status' => 403 ] );
		}

		$source_host = wp_parse_url( $source, PHP_URL_HOST );
		if ( ! $source_host || strtolower( $source_host ) !== strtolower( $allowed_host ) ) {
			return new WP_Error( 'webkernelai_security_origin_rejected', __( 'Request origin is not allowed.', 'webkernelai-security' ), [ 'status' => 403 ] );
		}

		return true;
	}

	/**
	 * Default random-page control config.
	 *
	 * @return array
	 */
	public static function default_control_config() {
		return [
			'disable_author'     => true,
			'disable_tag'        => true,
			'disable_date'       => true,
			'disable_search'     => true,
			'disable_attachment' => true,
			'disable_feed'       => false,
			'mode'               => 'noindex',
		];
	}

	/**
	 * Default taxonomy scan controls.
	 *
	 * @return array
	 */
	public static function default_taxonomy_controls_config() {
		return [
			'enabled'    => false,
			'mode'       => 'noindex',
			'taxonomies' => [],
		];
	}

	/**
	 * Sanitize random-page control config payload.
	 *
	 * @param array $config Config payload.
	 * @return array
	 */
	public static function sanitize_control_config( array $config ) {
		$defaults = self::default_control_config();
		$merged   = wp_parse_args( $config, $defaults );

		$sanitized = [
			'disable_author'     => (bool) $merged['disable_author'],
			'disable_tag'        => (bool) $merged['disable_tag'],
			'disable_date'       => (bool) $merged['disable_date'],
			'disable_search'     => (bool) $merged['disable_search'],
			'disable_attachment' => (bool) $merged['disable_attachment'],
			'disable_feed'       => (bool) $merged['disable_feed'],
			'mode'               => in_array( $merged['mode'], [ 'noindex', 'redirect' ], true ) ? $merged['mode'] : 'noindex',
		];

		return $sanitized;
	}

	/**
	 * Sanitize taxonomy controls payload.
	 *
	 * @param array $config Config payload.
	 * @return array
	 */
	public static function sanitize_taxonomy_controls_config( array $config ) {
		$defaults = self::default_taxonomy_controls_config();
		$merged   = wp_parse_args( $config, $defaults );
		$taxes    = [];
		if ( isset( $merged['taxonomies'] ) && is_array( $merged['taxonomies'] ) ) {
			foreach ( $merged['taxonomies'] as $taxonomy ) {
				$slug = sanitize_key( (string) $taxonomy );
				if ( '' !== $slug ) {
					$taxes[] = $slug;
				}
			}
		}
		$taxes = array_values( array_unique( $taxes ) );

		return [
			'enabled'    => (bool) $merged['enabled'],
			'mode'       => in_array( $merged['mode'], [ 'noindex', 'redirect' ], true ) ? $merged['mode'] : 'noindex',
			'taxonomies' => $taxes,
		];
	}

	/**
	 * Default security hardening config.
	 *
	 * @return array
	 */
	public static function default_security_hardening_config() {
		return [
			'enabled'            => false,
			'header_hsts'        => true,
			'header_nosniff'     => true,
			'header_frame'       => true,
			'header_referrer'    => true,
			'header_permissions' => true,
			'csp_enabled'        => false,
			'csp_mode'           => 'report-only',
			'csp_policy'         => '',
		];
	}

	/**
	 * Sanitize security hardening config payload.
	 *
	 * @param array $config Config payload.
	 * @return array
	 */
	public static function sanitize_security_hardening_config( array $config ) {
		$defaults = self::default_security_hardening_config();
		$merged   = wp_parse_args( $config, $defaults );

		return [
			'enabled'            => (bool) $merged['enabled'],
			'header_hsts'        => (bool) $merged['header_hsts'],
			'header_nosniff'     => (bool) $merged['header_nosniff'],
			'header_frame'       => (bool) $merged['header_frame'],
			'header_referrer'    => (bool) $merged['header_referrer'],
			'header_permissions' => (bool) $merged['header_permissions'],
			'csp_enabled'        => (bool) $merged['csp_enabled'],
			'csp_mode'           => in_array( $merged['csp_mode'], [ 'report-only', 'enforce' ], true ) ? $merged['csp_mode'] : 'report-only',
			'csp_policy'         => sanitize_textarea_field( (string) $merged['csp_policy'] ),
		];
	}

	/**
	 * Default text controls config for robots.txt and llms.txt.
	 *
	 * @return array
	 */
	public static function default_text_controls_config() {
		return [
			'robots_enabled' => false,
			'robots_content' => "User-agent: *\nAllow: /",
			'llms_enabled'   => false,
			'llms_content'   => '',
		];
	}

	/**
	 * Sanitize text controls config payload.
	 *
	 * @param array $config Config payload.
	 * @return array
	 */
	public static function sanitize_text_controls_config( array $config ) {
		$defaults = self::default_text_controls_config();
		$merged   = wp_parse_args( $config, $defaults );

		return [
			'robots_enabled' => (bool) $merged['robots_enabled'],
			'robots_content' => trim( (string) $merged['robots_content'] ),
			'llms_enabled'   => (bool) $merged['llms_enabled'],
			'llms_content'   => trim( (string) $merged['llms_content'] ),
		];
	}
}
