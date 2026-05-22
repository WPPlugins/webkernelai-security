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
	public const TIMESTAMP_HEADER = 'X-WebKernelAI-Timestamp';
	public const NONCE_HEADER     = 'X-WebKernelAI-Nonce';
	public const SIGNATURE_HEADER = 'X-WebKernelAI-Signature';

	private const RATE_LIMIT_WINDOW = 300;
	private const NONCE_TTL         = 300;
	private const TRUSTED_API_HOSTS = [
		'webkernelai.com',
		'backend.webkernelai.com',
	];

	/**
	 * Hostnames allowed in Origin/Referer for API calls (dashboard + backend).
	 * Production defaults; local dev hosts added when environment or wp-config opt-in says so.
	 *
	 * @return string[]
	 */
	private static function get_trusted_api_hosts() {
		$hosts = self::TRUSTED_API_HOSTS;

		$trust_local = false;
		if ( defined( 'WEBKERNELAI_SECURITY_TRUST_LOCAL_DASHBOARD' ) && WEBKERNELAI_SECURITY_TRUST_LOCAL_DASHBOARD ) {
			$trust_local = true;
		} elseif ( function_exists( 'wp_get_environment_type' ) ) {
			$env = wp_get_environment_type();
			if ( in_array( $env, [ 'local', 'development' ], true ) ) {
				$trust_local = true;
			}
		}

		if ( $trust_local ) {
			$hosts = array_merge(
				$hosts,
				[
					'localhost',
					'127.0.0.1',
					'::1',
					'[::1]',
				]
			);
		}

		/**
		 * Extra trusted dashboard/API hostnames for Origin/Referer checks (lowercase).
		 *
		 * @param string[] $hosts Hostnames.
		 */
		$hosts = apply_filters( 'webkernelai_security_trusted_api_hosts', $hosts );

		$hosts = array_map(
			static function ( $h ) {
				return strtolower( trim( (string) $h ) );
			},
			is_array( $hosts ) ? $hosts : []
		);

		return array_values( array_unique( array_filter( $hosts ) ) );
	}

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
		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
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
			return sanitize_text_field( wp_unslash( $_SERVER[ $header_key ] ) );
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
	 * Resolve requester IP in a proxy-tolerant way.
	 *
	 * @return string
	 */
	private static function get_request_ip() {
		$keys = [
			'HTTP_CF_CONNECTING_IP',
			'HTTP_X_REAL_IP',
			'HTTP_X_FORWARDED_FOR',
			'REMOTE_ADDR',
		];

		foreach ( $keys as $key ) {
			if ( empty( $_SERVER[ $key ] ) ) {
				continue;
			}
			$value = sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
			if ( 'HTTP_X_FORWARDED_FOR' === $key ) {
				$parts = explode( ',', $value );
				$value = trim( (string) ( $parts[0] ?? '' ) );
			}
			$ip = sanitize_text_field( $value );
			if ( '' !== $ip ) {
				return $ip;
			}
		}

		return 'unknown';
	}

	/**
	 * Stable route key without namespace prefix.
	 *
	 * @param string $route Route path.
	 * @return string
	 */
	private static function endpoint_slug( $route ) {
		$route = trim( (string) $route );
		$route = str_replace( '/webkernelai/v1/', '', $route );
		$route = str_replace( '/webkernelai/v1', '', $route );
		$route = trim( $route, '/' );
		return '' === $route ? 'index' : sanitize_key( str_replace( '/', '-', $route ) );
	}

	/**
	 * Validate request source host against trusted WebKernelAI domains.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return true|WP_Error
	 */
	private static function verify_trusted_webkernelai_source( WP_REST_Request $request ) {
		$origin  = trim( (string) $request->get_header( 'origin' ) );
		$referer = trim( (string) $request->get_header( 'referer' ) );
		$source  = '' !== $origin ? $origin : $referer;

		if ( '' === $source ) {
			return new WP_Error(
				'webkernelai_security_missing_source',
				__( 'Origin or Referer header is required for WebKernelAI API access.', 'webkernelai-security' ),
				[ 'status' => 403 ]
			);
		}

		$host = wp_parse_url( $source, PHP_URL_HOST );
		$host = is_string( $host ) ? strtolower( trim( $host ) ) : '';

		if ( '' === $host || ! in_array( $host, self::get_trusted_api_hosts(), true ) ) {
			return new WP_Error(
				'webkernelai_security_untrusted_source',
				__( 'API source is not trusted.', 'webkernelai-security' ),
				[ 'status' => 403 ]
			);
		}

		return true;
	}

	/**
	 * Default advanced security config.
	 *
	 * @return array
	 */
	public static function default_advanced_security_config() {
		return [
			'enabled'                        => false,
			'require_signed_requests'        => false,
			'allow_legacy_token_auth'        => true,
			'replay_window_seconds'          => 300,
			'auth_fail_rate_limit'           => 30,
			'csp_report_rate_limit'          => 120,
			'disable_remote_write_endpoints' => false,
			'disabled_endpoints'             => [],
		];
	}

	/**
	 * Preset for strict production lock profile.
	 *
	 * @return array
	 */
	public static function production_lock_security_config() {
		return self::sanitize_advanced_security_config(
			[
				'enabled'                        => true,
				'require_signed_requests'        => true,
				'allow_legacy_token_auth'        => false,
				'replay_window_seconds'          => 180,
				'auth_fail_rate_limit'           => 12,
				'csp_report_rate_limit'          => 90,
				'disable_remote_write_endpoints' => false,
				'disabled_endpoints'             => [],
			]
		);
	}

	/**
	 * Sanitize advanced security config payload.
	 *
	 * @param array $config Config payload.
	 * @return array
	 */
	public static function sanitize_advanced_security_config( array $config ) {
		$defaults = self::default_advanced_security_config();
		$merged   = wp_parse_args( $config, $defaults );
		$disabled = [];

		if ( isset( $merged['disabled_endpoints'] ) && is_array( $merged['disabled_endpoints'] ) ) {
			foreach ( $merged['disabled_endpoints'] as $endpoint ) {
				$slug = sanitize_key( str_replace( '/', '-', (string) $endpoint ) );
				if ( '' !== $slug ) {
					$disabled[] = $slug;
				}
			}
		}

		return [
			'enabled'                        => (bool) $merged['enabled'],
			'require_signed_requests'        => (bool) $merged['require_signed_requests'],
			'allow_legacy_token_auth'        => (bool) $merged['allow_legacy_token_auth'],
			'replay_window_seconds'          => max( 30, min( absint( $merged['replay_window_seconds'] ), 900 ) ),
			'auth_fail_rate_limit'           => max( 5, min( absint( $merged['auth_fail_rate_limit'] ), 1000 ) ),
			'csp_report_rate_limit'          => max( 10, min( absint( $merged['csp_report_rate_limit'] ), 2000 ) ),
			'disable_remote_write_endpoints' => (bool) $merged['disable_remote_write_endpoints'],
			'disabled_endpoints'             => array_values( array_unique( $disabled ) ),
		];
	}

	/**
	 * Return advanced security policy history.
	 *
	 * @return array
	 */
	public static function get_advanced_security_history() {
		$history = get_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_HISTORY, [] );
		if ( ! is_array( $history ) ) {
			return [];
		}
		return array_values( $history );
	}

	/**
	 * Save one policy snapshot into history (newest first).
	 *
	 * @param array  $config Policy config.
	 * @param string $reason Snapshot reason.
	 * @return void
	 */
	public static function push_advanced_security_history( array $config, $reason = 'manual-save' ) {
		$history    = self::get_advanced_security_history();
		$normalized = self::sanitize_advanced_security_config( $config );
		$entry      = [
			'id'         => function_exists( 'wp_generate_uuid4' ) ? wp_generate_uuid4() : uniqid( 'wk_hist_', true ),
			'reason'     => sanitize_key( (string) $reason ),
			'created_at' => current_time( 'c' ),
			'config'     => $normalized,
		];

		array_unshift( $history, $entry );
		$history = array_slice( $history, 0, 20 );
		update_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_HISTORY, $history );
	}

	/**
	 * Rollback advanced security policy by history id.
	 *
	 * @param string $history_id History item id.
	 * @return array|WP_Error
	 */
	public static function rollback_advanced_security_config( $history_id ) {
		$history_id = (string) $history_id;
		if ( '' === trim( $history_id ) ) {
			return new WP_Error( 'webkernelai_security_invalid_history_id', __( 'history_id is required.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		$history = self::get_advanced_security_history();
		foreach ( $history as $entry ) {
			if ( ! is_array( $entry ) || (string) ( $entry['id'] ?? '' ) !== $history_id ) {
				continue;
			}

			$config = isset( $entry['config'] ) && is_array( $entry['config'] )
				? self::sanitize_advanced_security_config( $entry['config'] )
				: self::default_advanced_security_config();

			self::push_advanced_security_history(
				get_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_CONFIG, self::default_advanced_security_config() ),
				'rollback-backup'
			);
			update_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_CONFIG, $config );
			self::push_advanced_security_history( $config, 'rollback-applied' );

			return $config;
		}

		return new WP_Error( 'webkernelai_security_history_not_found', __( 'Requested policy version was not found.', 'webkernelai-security' ), [ 'status' => 404 ] );
	}

	/**
	 * Load advanced security config option.
	 *
	 * @return array
	 */
	private static function get_advanced_security_config() {
		$config = get_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_CONFIG, self::default_advanced_security_config() );
		if ( ! is_array( $config ) ) {
			return self::default_advanced_security_config();
		}
		return self::sanitize_advanced_security_config( $config );
	}

	/**
	 * Determine if endpoint is blocked by advanced security toggles.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return true|WP_Error
	 */
	public static function verify_endpoint_access( WP_REST_Request $request ) {
		$config = self::get_advanced_security_config();
		if ( empty( $config['enabled'] ) ) {
			return true;
		}

		$route = (string) $request->get_route();
		$slug  = self::endpoint_slug( $route );

		if ( in_array( $slug, (array) $config['disabled_endpoints'], true ) ) {
			return new WP_Error( 'webkernelai_security_endpoint_disabled', __( 'This endpoint is disabled by security policy.', 'webkernelai-security' ), [ 'status' => 403 ] );
		}

		if ( ! empty( $config['disable_remote_write_endpoints'] ) && in_array( $request->get_method(), [ 'POST', 'PUT', 'PATCH', 'DELETE' ], true ) ) {
			return new WP_Error( 'webkernelai_security_write_blocked', __( 'Remote write operations are disabled by security policy.', 'webkernelai-security' ), [ 'status' => 403 ] );
		}

		return true;
	}

	/**
	 * Track auth failures with transient rate limiting.
	 *
	 * @param string $bucket Bucket name.
	 * @param int    $limit  Allowed requests within the window.
	 * @return true|WP_Error
	 */
	private static function enforce_rate_limit( $bucket, $limit ) {
		$ip   = self::get_request_ip();
		$key  = 'wk_sec_rl_' . md5( sanitize_key( $bucket ) . ':' . $ip );
		$hits = (int) get_transient( $key );

		if ( $hits >= $limit ) {
			return new WP_Error( 'webkernelai_security_rate_limited', __( 'Too many requests. Please retry later.', 'webkernelai-security' ), [ 'status' => 429 ] );
		}

		set_transient( $key, $hits + 1, self::RATE_LIMIT_WINDOW );
		return true;
	}

	/**
	 * Verify HMAC request signature + anti-replay controls.
	 *
	 * @param WP_REST_Request $request Request.
	 * @param string          $token   Shared secret.
	 * @param array           $config  Advanced security config.
	 * @return true|WP_Error
	 */
	private static function verify_signed_request( WP_REST_Request $request, $token, array $config ) {
		$timestamp = (string) $request->get_header( self::TIMESTAMP_HEADER );
		$nonce     = sanitize_text_field( (string) $request->get_header( self::NONCE_HEADER ) );
		$signature = (string) $request->get_header( self::SIGNATURE_HEADER );

		if ( '' === $timestamp || '' === $nonce || '' === $signature ) {
			return new WP_Error( 'webkernelai_security_missing_signature_headers', __( 'Signed request headers are required.', 'webkernelai-security' ), [ 'status' => 401 ] );
		}

		$timestamp_int = absint( $timestamp );
		if ( $timestamp_int <= 0 ) {
			return new WP_Error( 'webkernelai_security_invalid_timestamp', __( 'Invalid request timestamp.', 'webkernelai-security' ), [ 'status' => 401 ] );
		}

		$window = max( 30, (int) ( $config['replay_window_seconds'] ?? self::NONCE_TTL ) );
		if ( abs( time() - $timestamp_int ) > $window ) {
			return new WP_Error( 'webkernelai_security_request_expired', __( 'Request timestamp is outside the allowed window.', 'webkernelai-security' ), [ 'status' => 401 ] );
		}

		$nonce_key = 'wk_sec_nonce_' . md5( $nonce . ':' . $timestamp_int );
		if ( get_transient( $nonce_key ) ) {
			return new WP_Error( 'webkernelai_security_replay_detected', __( 'Replay request detected.', 'webkernelai-security' ), [ 'status' => 409 ] );
		}

		$route  = (string) $request->get_route();
		$method = strtoupper( (string) $request->get_method() );
		$body   = (string) $request->get_body();
		$body_h = hash( 'sha256', $body );

		$canonical = $method . "\n" . $route . "\n" . $timestamp_int . "\n" . $nonce . "\n" . $body_h;
		$expected  = hash_hmac( 'sha256', $canonical, (string) $token );

		if ( ! hash_equals( $expected, trim( $signature ) ) ) {
			return new WP_Error( 'webkernelai_security_invalid_signature', __( 'Request signature is invalid.', 'webkernelai-security' ), [ 'status' => 403 ] );
		}

		set_transient( $nonce_key, 1, $window );
		return true;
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
		$stored_token   = (string) get_option( WebKernelAI_Security_Options::SITE_TOKEN, '' );
		$provided_token = $request->get_header( self::TOKEN_HEADER );
		$config         = self::get_advanced_security_config();
		$requires_signed = ! empty( $config['enabled'] ) && ! empty( $config['require_signed_requests'] );
		$allow_legacy    = ! empty( $config['allow_legacy_token_auth'] );

		$endpoint_check = self::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$source_check = self::verify_trusted_webkernelai_source( $request );
		if ( is_wp_error( $source_check ) ) {
			return $source_check;
		}

		if ( ! empty( $config['enabled'] ) ) {
			$limit_check = self::enforce_rate_limit( 'auth', (int) $config['auth_fail_rate_limit'] );
			if ( is_wp_error( $limit_check ) ) {
				return $limit_check;
			}
		}

		if ( empty( $stored_token ) ) {
			return new WP_Error(
				'webkernelai_security_no_token',
				__( 'No site token configured. Generate a token in Settings > WebKernelAI Security.', 'webkernelai-security' ),
				[ 'status' => 503 ]
			);
		}

		if ( ! $requires_signed || $allow_legacy ) {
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
		}

		if ( $requires_signed ) {
			$signed = self::verify_signed_request( $request, $stored_token, $config );
			if ( is_wp_error( $signed ) ) {
				return $signed;
			}
		}

		return true;
	}

	/**
	 * Rate-limit public CSP report endpoint.
	 *
	 * @return true|WP_Error
	 */
	public static function verify_public_csp_report_access( WP_REST_Request $request ) {
		$source_check = self::verify_trusted_webkernelai_source( $request );
		if ( is_wp_error( $source_check ) ) {
			return $source_check;
		}

		$config = self::get_advanced_security_config();
		if ( empty( $config['enabled'] ) ) {
			return true;
		}

		return self::enforce_rate_limit( 'csp_report', (int) $config['csp_report_rate_limit'] );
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
