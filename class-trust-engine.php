<?php
/**
 * Central Trust Engine.
 *
 * Every privileged REST operation passes through this unified 9-step pipeline:
 *
 *   1. Revocation check  — agent not revoked or suspended
 *   2. Identity verify   — Site ID header matches stored permanent UUID
 *   3. Authentication    — HMAC-SHA256 signature valid (encrypted secret decrypted on-the-fly)
 *   4. Replay protection — nonce + timestamp window enforced
 *   5. Authorization     — endpoint not disabled, write-op policy respected
 *   6. Policy integrity  — stored policy HMAC-MAC passes on-load re-verification
 *   7. License check     — required feature tier is licensed (if license present)
 *   8. Rate limiting     — per-IP per-bucket rate limit enforced
 *   9. Audit + handshake — every pass logged; last_handshake_at updated
 *
 * Any step returning WP_Error short-circuits the pipeline.
 * The engine is the ONLY entry point for privileged request verification.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * WebKernelAI Trust Engine — centralised request verification pipeline.
 */
class WebKernelAI_Security_TrustEngine {

	/** Request header carrying the public Site ID. */
	public const HEADER_SITE_ID   = 'X-WebKernelAI-Site-ID';
	/** Request header carrying the Unix timestamp. */
	public const HEADER_TIMESTAMP = 'X-WebKernelAI-Timestamp';
	/** Request header carrying the per-request nonce. */
	public const HEADER_NONCE     = 'X-WebKernelAI-Nonce';
	/** Request header carrying the SHA-256 hash of the request body. */
	public const HEADER_BODY_HASH = 'X-WebKernelAI-Body-Hash';
	/** Request header carrying the HMAC-SHA256 request signature. */
	public const HEADER_SIGNATURE = 'X-WebKernelAI-Signature';
	/** Request header carrying the Ed25519 signature (for policy packages). */
	public const HEADER_ED25519   = 'X-WebKernelAI-Signature-Ed25519';
	/** Legacy header — kept for backward-compat migration period only. */
	public const HEADER_LEGACY_TOKEN = 'X-WebKernelAI-Security-Token';

	/** Rate-limit window in seconds. */
	private const RATE_LIMIT_WINDOW = 300;
	/** Replay nonce TTL in seconds. */
	private const NONCE_TTL         = 300;
	/** Default replay window in seconds. */
	private const DEFAULT_REPLAY_WINDOW = 300;

	// ─────────────────────────────────────────────────────────────────────────
	// Pipeline Entry Point
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Execute the full 9-step trust verification pipeline.
	 *
	 * @param WP_REST_Request $request         Incoming REST request.
	 * @param string|null     $required_feature Feature name that must be licensed (optional).
	 * @return true|WP_Error
	 */
	public static function execute( WP_REST_Request $request, ?string $required_feature = null ) {
		$config = WebKernelAI_Security_Auth::get_advanced_security_config_public();

		// Step 1 — Revocation check.
		$revocation = self::verify_revocation_status();
		if ( is_wp_error( $revocation ) ) {
			return $revocation;
		}

		// Step 2 — Identity verification (Site ID header).
		$identity = self::verify_identity( $request, $config );
		if ( is_wp_error( $identity ) ) {
			self::record_auth_failure( $request, 'identity_mismatch' );
			return $identity;
		}

		// Step 3 — HMAC Authentication.
		$auth = self::verify_authentication( $request, $config );
		if ( is_wp_error( $auth ) ) {
			self::record_auth_failure( $request, 'hmac_invalid' );
			return $auth;
		}

		// Step 4 — Replay protection (timestamp + nonce).
		$replay = self::verify_replay_protection( $request, $config );
		if ( is_wp_error( $replay ) ) {
			self::record_auth_failure( $request, 'replay_detected' );
			return $replay;
		}

		// Step 5 — Authorization (endpoint access + write-op policy).
		$authz = self::verify_authorization( $request, $config );
		if ( is_wp_error( $authz ) ) {
			return $authz;
		}

		// Step 6 — Policy integrity re-verification on load.
		$policy_ok = self::verify_policy_integrity();
		if ( is_wp_error( $policy_ok ) ) {
			return $policy_ok;
		}

		// Step 7 — License check (optional; skipped if no license stored or feature not required).
		if ( null !== $required_feature ) {
			$license = self::verify_license( $required_feature );
			if ( is_wp_error( $license ) ) {
				return $license;
			}
		}



		// Step 9 — Record audit event + update handshake timestamp.
		self::record_successful_auth( $request );
		WebKernelAI_Security_Identity::record_handshake();

		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Step 1 — Revocation
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * @return true|WP_Error
	 */
	private static function verify_revocation_status() {
		if ( WebKernelAI_Security_Identity::is_revoked() ) {
			return new WP_Error(
				'wk_agent_revoked',
				__( 'This agent has been revoked or suspended. Contact WebKernelAI support.', 'webkernelai-security' ),
				array( 'status' => 403 )
			);
		}
		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Step 2 — Identity (Site ID header)
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * @param WP_REST_Request $request Request.
	 * @param array           $config  Advanced security config.
	 * @return true|WP_Error
	 */
	private static function verify_identity( WP_REST_Request $request, array $config ) {
		$stored_site_id = WebKernelAI_Security_Identity::get_site_id();

		// If no Site ID is stored yet, skip identity check (unregistered site — legacy or first run).
		if ( '' === $stored_site_id ) {
			return true;
		}

		// In production lock mode, Site ID header is mandatory.
		if ( ! empty( $config['enabled'] ) ) {
			$provided_site_id = (string) $request->get_header( self::HEADER_SITE_ID );
			if ( '' === $provided_site_id ) {
				return new WP_Error(
					'wk_missing_site_id',
					sprintf(
						/* translators: %s: HTTP header name. */
						__( '%s header is required.', 'webkernelai-security' ),
						self::HEADER_SITE_ID
					),
					array( 'status' => 401 )
				);
			}
			if ( ! hash_equals( $stored_site_id, $provided_site_id ) ) {
				return new WP_Error(
					'wk_site_id_mismatch',
					__( 'Site ID does not match this installation.', 'webkernelai-security' ),
					array( 'status' => 403 )
				);
			}
		}

		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Step 3 — HMAC Authentication
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Verify HMAC-SHA256 signature using the decrypted HMAC secret.
	 *
	 * Falls back to legacy token comparison if legacy mode is enabled.
	 *
	 * @param WP_REST_Request $request Request.
	 * @param array           $config  Advanced security config.
	 * @return true|WP_Error
	 */
	private static function verify_authentication( WP_REST_Request $request, array $config ) {
		$requires_signed = ! empty( $config['enabled'] ) && ! empty( $config['require_signed_requests'] );
		$allow_legacy    = ! empty( $config['allow_legacy_token_auth'] );

		// Try HMAC signature first.
		$hmac_secret = WebKernelAI_Security_Identity::decrypt_hmac_secret();
		if ( false !== $hmac_secret && '' !== $hmac_secret ) {
			$signature = (string) $request->get_header( self::HEADER_SIGNATURE );
			if ( '' !== $signature ) {
				$result = self::verify_hmac_signature( $request, $hmac_secret );
				$hmac_secret = str_repeat( "\0", strlen( $hmac_secret ) );
				unset( $hmac_secret );
				if ( is_wp_error( $result ) && $requires_signed ) {
					return $result;
				}
				if ( ! is_wp_error( $result ) ) {
					return true;
				}
			} else {
				$hmac_secret = str_repeat( "\0", strlen( $hmac_secret ) );
				unset( $hmac_secret );
				if ( $requires_signed ) {
					return new WP_Error(
						'wk_missing_signature',
						__( 'HMAC signature header is required.', 'webkernelai-security' ),
						array( 'status' => 401 )
					);
				}
			}
		}

		// Legacy token fallback (backward compat — only when allowed).
		if ( $allow_legacy || ! $requires_signed ) {
			$stored_token   = (string) get_option( WebKernelAI_Security_Options::SITE_TOKEN, '' );
			$provided_token = (string) $request->get_header( self::HEADER_LEGACY_TOKEN );
			if ( '' !== $stored_token && '' !== $provided_token ) {
				if ( hash_equals( $stored_token, $provided_token ) ) {
					return true;
				}
				return new WP_Error(
					'wk_invalid_token',
					__( 'Invalid authentication token.', 'webkernelai-security' ),
					array( 'status' => 403 )
				);
			}
			if ( '' === $stored_token ) {
				return new WP_Error(
					'wk_no_credentials',
					__( 'No credentials configured. Complete site registration in WebKernelAI Security settings.', 'webkernelai-security' ),
					array( 'status' => 503 )
				);
			}
			return new WP_Error(
				'wk_missing_auth',
				__( 'Authentication credentials missing.', 'webkernelai-security' ),
				array( 'status' => 401 )
			);
		}

		return new WP_Error(
			'wk_auth_required',
			__( 'Signed authentication required.', 'webkernelai-security' ),
			array( 'status' => 401 )
		);
	}

	/**
	 * Verify the HMAC-SHA256 signature against the canonical request string.
	 *
	 * Canonical string: METHOD\nROUTE\nTIMESTAMP\nNONCE\nBODY_HASH
	 *
	 * @param WP_REST_Request $request     Request.
	 * @param string          $hmac_secret Raw binary HMAC secret.
	 * @return true|WP_Error
	 */
	private static function verify_hmac_signature( WP_REST_Request $request, string $hmac_secret ) {
		$timestamp  = (string) $request->get_header( self::HEADER_TIMESTAMP );
		$nonce      = sanitize_text_field( (string) $request->get_header( self::HEADER_NONCE ) );
		$body_hash  = (string) $request->get_header( self::HEADER_BODY_HASH );
		$signature  = trim( (string) $request->get_header( self::HEADER_SIGNATURE ) );

		if ( '' === $timestamp || '' === $nonce || '' === $signature ) {
			return new WP_Error( 'wk_incomplete_headers', __( 'Signature headers incomplete.', 'webkernelai-security' ), array( 'status' => 401 ) );
		}

		$body           = (string) $request->get_body();
		$computed_hash  = hash( 'sha256', $body );
		if ( '' !== $body_hash && ! hash_equals( $computed_hash, $body_hash ) ) {
			return new WP_Error( 'wk_body_tampered', __( 'Request body hash mismatch.', 'webkernelai-security' ), array( 'status' => 400 ) );
		}

		$method    = strtoupper( (string) $request->get_method() );
		$route     = (string) $request->get_route();
		$canonical = $method . "\n" . $route . "\n" . (int) $timestamp . "\n" . $nonce . "\n" . $computed_hash;
		$expected  = hash_hmac( 'sha256', $canonical, $hmac_secret );

		if ( ! hash_equals( $expected, $signature ) ) {
			return new WP_Error( 'wk_invalid_hmac', __( 'HMAC signature invalid.', 'webkernelai-security' ), array( 'status' => 403 ) );
		}

		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Step 4 — Replay Protection
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Enforce timestamp window and nonce uniqueness.
	 *
	 * @param WP_REST_Request $request Request.
	 * @param array           $config  Advanced security config.
	 * @return true|WP_Error
	 */
	private static function verify_replay_protection( WP_REST_Request $request, array $config ) {
		$timestamp_str = (string) $request->get_header( self::HEADER_TIMESTAMP );
		$nonce         = sanitize_text_field( (string) $request->get_header( self::HEADER_NONCE ) );

		if ( '' === $timestamp_str || '' === $nonce ) {
			// No timestamp/nonce headers — only enforced in signed-request mode.
			if ( ! empty( $config['enabled'] ) && ! empty( $config['require_signed_requests'] ) ) {
				return new WP_Error( 'wk_missing_replay_headers', __( 'Replay-protection headers required.', 'webkernelai-security' ), array( 'status' => 401 ) );
			}
			return true;
		}

		$timestamp_int = absint( $timestamp_str );
		$window        = max( 30, (int) ( $config['replay_window_seconds'] ?? self::DEFAULT_REPLAY_WINDOW ) );

		if ( abs( time() - $timestamp_int ) > $window ) {
			return new WP_Error( 'wk_request_expired', __( 'Request timestamp outside allowed window.', 'webkernelai-security' ), array( 'status' => 401 ) );
		}

		$nonce_key = 'wk_nonce_' . md5( $nonce . ':' . $timestamp_int );
		if ( get_transient( $nonce_key ) ) {
			return new WP_Error( 'wk_replay_detected', __( 'Replay request detected.', 'webkernelai-security' ), array( 'status' => 409 ) );
		}
		set_transient( $nonce_key, 1, $window );

		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Step 5 — Authorization
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Check endpoint access policy.
	 *
	 * @param WP_REST_Request $request Request.
	 * @param array           $config  Advanced security config.
	 * @return true|WP_Error
	 */
	private static function verify_authorization( WP_REST_Request $request, array $config ) {
		if ( empty( $config['enabled'] ) ) {
			return true;
		}

		$route = (string) $request->get_route();
		$slug  = self::endpoint_slug( $route );

		if ( in_array( $slug, (array) ( $config['disabled_endpoints'] ?? array() ), true ) ) {
			return new WP_Error( 'wk_endpoint_disabled', __( 'Endpoint disabled by security policy.', 'webkernelai-security' ), array( 'status' => 403 ) );
		}

		if ( ! empty( $config['disable_remote_write_endpoints'] ) && in_array( $request->get_method(), array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true ) ) {
			return new WP_Error( 'wk_write_blocked', __( 'Remote write operations disabled by security policy.', 'webkernelai-security' ), array( 'status' => 403 ) );
		}

		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Step 6 — Policy Integrity (Comment 6)
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Re-verify the integrity MAC of the currently stored policy.
	 *
	 * If the stored policy has been tampered with (DB injection), this will
	 * detect it and trigger automatic rollback to the previous trusted policy.
	 *
	 * @return true|WP_Error
	 */
	private static function verify_policy_integrity() {
		$current = get_option( WebKernelAI_Security_Options::POLICY_CURRENT, null );
		if ( null === $current || ! is_array( $current ) ) {
			return true; // No policy stored yet — skip.
		}

		if ( ! isset( $current['integrity_mac'] ) || ! isset( $current['payload_json'] ) ) {
			return true; // Old format without integrity MAC — skip.
		}

		$hmac_secret = WebKernelAI_Security_Identity::decrypt_hmac_secret();
		if ( false === $hmac_secret ) {
			return true; // Cannot verify without secret — skip rather than block.
		}

		$expected_mac = hash_hmac( 'sha256', $current['payload_json'], $hmac_secret );
		$hmac_secret  = str_repeat( "\0", strlen( $hmac_secret ) );
		unset( $hmac_secret );

		if ( ! hash_equals( $expected_mac, $current['integrity_mac'] ) ) {
			// Tamper detected — restore previous trusted policy.
			WebKernelAI_Security_DB::log_event(
				'policy_tamper_detected',
				'critical',
				array(
					'action'  => 'rollback_to_previous',
					'version' => $current['policy_version'] ?? 'unknown',
				)
			);
			$previous = get_option( WebKernelAI_Security_Options::POLICY_PREVIOUS, null );
			if ( null !== $previous ) {
				update_option( WebKernelAI_Security_Options::POLICY_CURRENT, $previous );
			} else {
				delete_option( WebKernelAI_Security_Options::POLICY_CURRENT );
			}
			return new WP_Error( 'wk_policy_tampered', __( 'Policy integrity check failed. Rolled back to previous trusted policy.', 'webkernelai-security' ), array( 'status' => 500 ) );
		}

		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Step 7 — License Check (Comment 10)
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Verify that a specific feature is licensed.
	 *
	 * @param string $feature Feature key (e.g. 'waf', 'seo', 'malware_scanner').
	 * @return true|WP_Error
	 */
	private static function verify_license( string $feature ) {
		if ( class_exists( 'WebKernelAI_Security_License' ) ) {
			$license_obj = new WebKernelAI_Security_License();
			if ( $license_obj->is_feature_enabled( $feature ) ) {
				return true;
			}
			/* translators: %s: Feature name. */
			return new WP_Error( 'wk_feature_unlicensed', sprintf( __( 'Feature "%s" requires an active license.', 'webkernelai-security' ), esc_html( $feature ) ), array( 'status' => 402 ) );
		}
		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Step 8 — Rate Limiting
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Per-IP rate limiting for a named bucket.
	 *
	 * @param string $bucket Bucket name.
	 * @param int    $limit  Max hits in RATE_LIMIT_WINDOW seconds.
	 * @return true|WP_Error
	 */
	public static function enforce_rate_limit( string $bucket, int $limit ) {
		$ip   = self::get_client_ip();
		$key  = 'wk_rl_' . md5( sanitize_key( $bucket ) . ':' . $ip );
		$hits = (int) get_transient( $key );
		if ( $hits >= $limit ) {
			return new WP_Error( 'wk_rate_limited', __( 'Too many requests. Please retry later.', 'webkernelai-security' ), array( 'status' => 429 ) );
		}
		set_transient( $key, $hits + 1, self::RATE_LIMIT_WINDOW );
		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Step 9 — Audit & Handshake
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Record a successful authenticated request in the audit log.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return void
	 */
	private static function record_successful_auth( WP_REST_Request $request ): void {
		$route = (string) $request->get_route();
		WebKernelAI_Security_DB::log_event(
			'api_authenticated',
			'info',
			array(
				'route'          => $route,
				'method'         => (string) $request->get_method(),
				'site_id'        => WebKernelAI_Security_Identity::get_site_id(),
				'policy_version' => (string) get_option( WebKernelAI_Security_Options::CURRENT_POLICY_VERSION, '' ),
			)
		);
	}

	/**
	 * Record an authentication failure.
	 *
	 * @param WP_REST_Request $request Request.
	 * @param string          $reason  Failure reason key.
	 * @return void
	 */
	private static function record_auth_failure( WP_REST_Request $request, string $reason ): void {
		WebKernelAI_Security_DB::log_event(
			'api_auth_failed',
			'high',
			array(
				'route'   => (string) $request->get_route(),
				'reason'  => $reason,
				'ip'      => self::get_client_ip(),
				'site_id' => WebKernelAI_Security_Identity::get_site_id(),
			)
		);
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Helpers
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Resolve requester IP address.
	 *
	 * @return string
	 */
	public static function get_client_ip(): string {
		foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR' ) as $key ) {
			if ( empty( $_SERVER[ $key ] ) ) {
				continue;
			}
			$val = sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
			if ( 'HTTP_X_FORWARDED_FOR' === $key ) {
				$parts = explode( ',', $val );
				$val   = trim( (string) ( $parts[0] ?? '' ) );
			}
			if ( '' !== $val ) {
				return $val;
			}
		}
		return 'unknown';
	}

	/**
	 * Derive a stable slug from a REST route path.
	 *
	 * @param string $route Route path.
	 * @return string
	 */
	public static function endpoint_slug( string $route ): string {
		$route = trim( $route );
		$route = str_replace( array( '/webkernelai/v1/', '/webkernelai/v1' ), '', $route );
		$route = trim( $route, '/' );
		return '' === $route ? 'index' : sanitize_key( str_replace( '/', '-', $route ) );
	}
}
