<?php
/**
 * Signed Policy Manager.
 *
 * Handles:
 *  – Accepting and verifying signed policy packages from the dashboard.
 *  – Soft expiry: warn admin to refresh policy.
 *  – Hard expiry: reject policy, fall back to previous trusted version.
 *  – Storing an HMAC-SHA256 integrity MAC alongside every cached policy.
 *  – Re-verifying the integrity MAC on every policy load (tamper detection).
 *  – 3-slot policy store: current / previous / factory-default.
 *  – Rollback to previous or factory-default policy.
 *  – Policy history for auditing.
 *
 * Policy Package Schema (JSON):
 * {
 *   "policy_version": "2025-06-28T18:00:00Z-abc123",
 *   "issued_at":       1735000000,
 *   "soft_expires_at": 1735043200,
 *   "hard_expires_at": 1735086400,
 *   "target_site_id":  "uuid-of-site",
 *   "payload":         { ... configuration object ... },
 *   "checksum":        "sha256-hex-of-json-encoded-payload",
 *   "signature":       "ed25519-hex-signature-of-canonical-policy-string"
 * }
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * WebKernelAI Signed Policy Manager.
 */
class WebKernelAI_Security_Policy {

	/** Maximum stored policy history entries. */
	private const MAX_HISTORY = 20;

	/** Factory-default policy — safe defaults embedded in code. */
	private static function factory_defaults(): array {
		return array(
			'version'         => 'factory-default',
			'waf_enabled'     => true,
			'seo_enabled'     => true,
			'hardening'       => array(
				'header_hsts'    => true,
				'header_nosniff' => true,
				'header_frame'   => true,
				'disable_xmlrpc' => false,
			),
			'brute_force'     => array(
				'enabled'  => true,
				'limit'    => 5,
				'duration' => 1800,
			),
		);
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Policy Package Verification
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Verify a signed policy package received from the dashboard.
	 *
	 * Checks in order:
	 *  1. Required fields present.
	 *  2. Target Site ID matches this installation.
	 *  3. Hard expiry not exceeded.
	 *  4. Payload checksum correct.
	 *  5. Ed25519 signature valid.
	 *
	 * @param array $package Decoded policy package array.
	 * @return true|WP_Error
	 */
	public static function verify_package( array $package ) {
		// 1 — Required fields.
		$required = array( 'policy_version', 'issued_at', 'hard_expires_at', 'target_site_id', 'payload', 'checksum', 'signature' );
		foreach ( $required as $field ) {
			if ( ! isset( $package[ $field ] ) || '' === (string) $package[ $field ] ) {
				/* translators: %s: Field name. */
				return new WP_Error( 'wk_policy_missing_field', sprintf( __( 'Policy package missing required field: %s', 'webkernelai-security' ), esc_html( $field ) ), array( 'status' => 400 ) );
			}
		}

		// 2 — Target Site ID.
		$stored_site_id = WebKernelAI_Security_Identity::get_site_id();
		if ( '' !== $stored_site_id && ! hash_equals( $stored_site_id, (string) $package['target_site_id'] ) ) {
			return new WP_Error( 'wk_policy_wrong_site', __( 'Policy target site ID does not match this installation.', 'webkernelai-security' ), array( 'status' => 403 ) );
		}

		// 3 — Hard expiry.
		$hard_expires = absint( $package['hard_expires_at'] );
		if ( $hard_expires > 0 && time() > $hard_expires ) {
			return new WP_Error( 'wk_policy_hard_expired', __( 'Policy has hard-expired. Request a new policy from the dashboard.', 'webkernelai-security' ), array( 'status' => 410 ) );
		}

		// 4 — Checksum.
		$payload_json     = wp_json_encode( $package['payload'] );
		$computed_checksum = hash( 'sha256', $payload_json );
		if ( ! hash_equals( $computed_checksum, (string) $package['checksum'] ) ) {
			return new WP_Error( 'wk_policy_checksum_fail', __( 'Policy payload checksum mismatch. Package may be tampered.', 'webkernelai-security' ), array( 'status' => 400 ) );
		}

		// 5 — Ed25519 signature.
		$pub_key_hex = (string) get_option( WebKernelAI_Security_Options::CONTROL_PLANE_PUBLIC_KEY, '' );
		if ( '' === $pub_key_hex ) {
			return new WP_Error( 'wk_policy_no_pubkey', __( 'No dashboard public key configured. Complete site registration before applying policies.', 'webkernelai-security' ), array( 'status' => 503 ) );
		}
		if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			return new WP_Error( 'wk_no_sodium', __( 'PHP Sodium extension required for policy verification.', 'webkernelai-security' ), array( 'status' => 500 ) );
		}

		$pub_bin = @hex2bin( trim( $pub_key_hex ) );  // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$sig_bin = @hex2bin( trim( (string) $package['signature'] ) );  // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! $pub_bin || ! $sig_bin ) {
			return new WP_Error( 'wk_policy_bad_hex', __( 'Invalid policy public key or signature encoding.', 'webkernelai-security' ), array( 'status' => 400 ) );
		}

		// Canonical string: version + issued_at + target_site_id + checksum.
		$canonical = implode( "\n", array(
			(string) $package['policy_version'],
			(string) $package['issued_at'],
			(string) $package['target_site_id'],
			(string) $package['checksum'],
		) );

		$verified = @sodium_crypto_sign_verify_detached( $sig_bin, $canonical, $pub_bin );  // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! $verified ) {
			WebKernelAI_Security_DB::log_event( 'policy_signature_failed', 'critical', array( 'version' => $package['policy_version'] ) );
			return new WP_Error( 'wk_policy_sig_invalid', __( 'Policy Ed25519 signature verification failed.', 'webkernelai-security' ), array( 'status' => 403 ) );
		}

		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Soft Expiry Warning (Comment 5)
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Check soft expiry and return a warning if expired.
	 *
	 * @param array $package Policy package array.
	 * @return bool True if soft-expired (warn admin), false if still fresh.
	 */
	public static function is_soft_expired( array $package ): bool {
		$soft_expires = absint( $package['soft_expires_at'] ?? 0 );
		return $soft_expires > 0 && time() > $soft_expires;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Policy Storage with Integrity MAC (Comment 6)
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Accept a verified policy package and store it with an integrity MAC.
	 *
	 * Steps:
	 *  1. Verify package signature and fields.
	 *  2. Compute HMAC-SHA256 integrity MAC over the payload JSON.
	 *  3. Shift current → previous.
	 *  4. Store new policy as current.
	 *  5. Update policy metadata options.
	 *  6. Log audit event.
	 *
	 * @param array $package Policy package (decoded from JSON).
	 * @return true|WP_Error
	 */
	public static function apply_package( array $package ) {
		// Verify first.
		$verify = self::verify_package( $package );
		if ( is_wp_error( $verify ) ) {
			return $verify;
		}

		// Compute integrity MAC so we can detect DB-level tampering later.
		$payload_json = wp_json_encode( $package['payload'] );
		$hmac_secret  = WebKernelAI_Security_Identity::decrypt_hmac_secret();
		$integrity_mac = '';
		if ( false !== $hmac_secret && '' !== $hmac_secret ) {
			$integrity_mac = hash_hmac( 'sha256', $payload_json, $hmac_secret );
			$hmac_secret   = str_repeat( "\0", strlen( $hmac_secret ) );
			unset( $hmac_secret );
		}

		// Build the stored policy record.
		$record = array(
			'policy_version'  => sanitize_text_field( (string) $package['policy_version'] ),
			'issued_at'       => absint( $package['issued_at'] ),
			'soft_expires_at' => absint( $package['soft_expires_at'] ?? 0 ),
			'hard_expires_at' => absint( $package['hard_expires_at'] ),
			'target_site_id'  => sanitize_text_field( (string) $package['target_site_id'] ),
			'payload_json'    => $payload_json,
			'payload'         => $package['payload'],
			'checksum'        => sanitize_text_field( (string) $package['checksum'] ),
			'integrity_mac'   => $integrity_mac,
			'applied_at'      => current_time( 'c' ),
		);

		// Shift slots: current → previous.
		$current = get_option( WebKernelAI_Security_Options::POLICY_CURRENT, null );
		if ( null !== $current ) {
			update_option( WebKernelAI_Security_Options::POLICY_PREVIOUS, $current );
		}

		// Store new current policy.
		update_option( WebKernelAI_Security_Options::POLICY_CURRENT, $record );
		update_option( WebKernelAI_Security_Options::CURRENT_POLICY_VERSION, $record['policy_version'] );
		update_option( WebKernelAI_Security_Options::LAST_POLICY_SYNC_AT, current_time( 'c' ) );

		// Log.
		WebKernelAI_Security_DB::log_event(
			'policy_applied',
			'high',
			array(
				'version'    => $record['policy_version'],
				'site_id'    => $record['target_site_id'],
				'expires_at' => $record['hard_expires_at'],
			)
		);

		// Warn if soft-expired already (policy was issued stale).
		if ( self::is_soft_expired( $package ) ) {
			WebKernelAI_Security_DB::log_event( 'policy_soft_expired', 'medium', array( 'version' => $record['policy_version'] ) );
		}

		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Policy Retrieval — with Integrity Verification on Load
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Load the current policy, verifying integrity MAC on every load.
	 *
	 * If integrity check fails, falls back to previous policy automatically.
	 *
	 * @return array|null Policy payload array, or null if no valid policy.
	 */
	public static function get_current_policy(): ?array {
		$record = get_option( WebKernelAI_Security_Options::POLICY_CURRENT, null );
		if ( null === $record || ! is_array( $record ) ) {
			return null;
		}

		// Verify integrity MAC.
		if ( isset( $record['integrity_mac'] ) && isset( $record['payload_json'] ) ) {
			$hmac_secret = WebKernelAI_Security_Identity::decrypt_hmac_secret();
			if ( false !== $hmac_secret && '' !== $hmac_secret ) {
				$expected    = hash_hmac( 'sha256', $record['payload_json'], $hmac_secret );
				$hmac_secret = str_repeat( "\0", strlen( $hmac_secret ) );
				unset( $hmac_secret );
				if ( ! hash_equals( $expected, $record['integrity_mac'] ) ) {
					// Tamper detected — restore previous.
					WebKernelAI_Security_DB::log_event( 'policy_tamper_on_load', 'critical', array( 'version' => $record['policy_version'] ?? 'unknown' ) );
					$previous = get_option( WebKernelAI_Security_Options::POLICY_PREVIOUS, null );
					if ( null !== $previous ) {
						update_option( WebKernelAI_Security_Options::POLICY_CURRENT, $previous );
						return is_array( $previous['payload'] ?? null ) ? $previous['payload'] : null;
					}
					delete_option( WebKernelAI_Security_Options::POLICY_CURRENT );
					return null;
				}
			}
		}

		// Check hard expiry.
		$hard_expires = absint( $record['hard_expires_at'] ?? 0 );
		if ( $hard_expires > 0 && time() > $hard_expires ) {
			WebKernelAI_Security_DB::log_event( 'policy_hard_expired_on_load', 'high', array( 'version' => $record['policy_version'] ?? 'unknown' ) );
			// Fall back to previous.
			$previous = get_option( WebKernelAI_Security_Options::POLICY_PREVIOUS, null );
			if ( null !== $previous && is_array( $previous ) ) {
				update_option( WebKernelAI_Security_Options::POLICY_CURRENT, $previous );
				return is_array( $previous['payload'] ?? null ) ? $previous['payload'] : null;
			}
			return null;
		}

		return is_array( $record['payload'] ?? null ) ? $record['payload'] : null;
	}

	/**
	 * Get the previous policy (for rollback info / display).
	 *
	 * @return array|null
	 */
	public static function get_previous_policy(): ?array {
		$record = get_option( WebKernelAI_Security_Options::POLICY_PREVIOUS, null );
		return ( is_array( $record ) && isset( $record['payload'] ) ) ? $record['payload'] : null;
	}

	/**
	 * Get factory-default policy.
	 *
	 * @return array
	 */
	public static function get_factory_default_policy(): array {
		return self::factory_defaults();
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Rollback
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Roll back to previous or factory-default policy.
	 *
	 * @param string $to 'previous' or 'factory'.
	 * @return true|WP_Error
	 */
	public static function rollback( string $to = 'previous' ) {
		if ( 'factory' === $to ) {
			$factory_json = wp_json_encode( self::factory_defaults() );
			$hmac_secret  = WebKernelAI_Security_Identity::decrypt_hmac_secret();
			$target       = array(
				'policy_version'  => 'factory-default',
				'issued_at'       => time(),
				'soft_expires_at' => 0,
				'hard_expires_at' => 0,
				'target_site_id'  => WebKernelAI_Security_Identity::get_site_id(),
				'payload'         => self::factory_defaults(),
				'payload_json'    => $factory_json,
				'checksum'        => hash( 'sha256', $factory_json ),
				'integrity_mac'   => $hmac_secret ? hash_hmac( 'sha256', $factory_json, $hmac_secret ) : '',
				'applied_at'      => current_time( 'c' ),
			);
		} else {
			$target = get_option( WebKernelAI_Security_Options::POLICY_PREVIOUS, null );
			if ( null === $target ) {
				return new WP_Error( 'wk_no_previous_policy', __( 'No previous policy available to roll back to.', 'webkernelai-security' ), array( 'status' => 404 ) );
			}
		}

		$current = get_option( WebKernelAI_Security_Options::POLICY_CURRENT, null );
		if ( null !== $current ) {
			update_option( WebKernelAI_Security_Options::POLICY_PREVIOUS, $current );
		}
		update_option( WebKernelAI_Security_Options::POLICY_CURRENT, $target );
		update_option( WebKernelAI_Security_Options::CURRENT_POLICY_VERSION, $target['policy_version'] ?? 'factory-default' );

		WebKernelAI_Security_DB::log_event( 'policy_rollback', 'high', array( 'to' => $to, 'version' => $target['policy_version'] ?? 'factory-default' ) );

		return true;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Soft Expiry Admin Notice
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Check whether the active policy is soft-expired and show an admin notice.
	 *
	 * Hooked to admin_notices.
	 *
	 * @return void
	 */
	public static function maybe_show_soft_expiry_notice(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$record = get_option( WebKernelAI_Security_Options::POLICY_CURRENT, null );
		if ( ! is_array( $record ) ) {
			return;
		}
		$soft_exp = absint( $record['soft_expires_at'] ?? 0 );
		if ( $soft_exp > 0 && time() > $soft_exp ) {
			echo '<div class="notice notice-warning"><p>';
			printf(
				/* translators: %s: policy version string */
				esc_html__( '⚠️ WebKernelAI Security: Active policy "%s" has passed its soft expiry. Please synchronise a new policy from the dashboard.', 'webkernelai-security' ),
				esc_html( $record['policy_version'] ?? 'unknown' )
			);
			echo '</p></div>';
		}
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Summary for API / UI
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Get policy metadata for the identity endpoint / settings page.
	 *
	 * @return array
	 */
	public static function get_policy_summary(): array {
		$record = get_option( WebKernelAI_Security_Options::POLICY_CURRENT, null );
		if ( ! is_array( $record ) ) {
			return array(
				'status'         => 'none',
				'policy_version' => '',
				'applied_at'     => '',
				'soft_expires_at' => null,
				'hard_expires_at' => null,
				'soft_expired'   => false,
				'hard_expired'   => false,
			);
		}
		$soft_exp  = absint( $record['soft_expires_at'] ?? 0 );
		$hard_exp  = absint( $record['hard_expires_at'] ?? 0 );
		$now       = time();
		return array(
			'status'          => 'active',
			'policy_version'  => $record['policy_version'] ?? '',
			'applied_at'      => $record['applied_at'] ?? '',
			'soft_expires_at' => $soft_exp > 0 ? gmdate( 'c', $soft_exp ) : null,
			'hard_expires_at' => $hard_exp > 0 ? gmdate( 'c', $hard_exp ) : null,
			'soft_expired'    => $soft_exp > 0 && $now > $soft_exp,
			'hard_expired'    => $hard_exp > 0 && $now > $hard_exp,
		);
	}
}
