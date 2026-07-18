<?php
/**
 * License verification and management for WebKernelAI Security.
 *
 * Handles verifying Ed25519-signed license packages delivered by the
 * WebKernelAI control plane, storing the active license, and answering
 * feature-flag queries used by the rest of the plugin.
 *
 * @package WebKernelAI_Security
 * @since   1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WebKernelAI_Security_License
 *
 * Responsible for:
 *  - Verifying Ed25519-signed license packages.
 *  - Persisting the active license to the WordPress options table.
 *  - Answering feature-flag and tier queries for other plugin components.
 *
 * @since 1.0.0
 */
class WebKernelAI_Security_License {

	// -------------------------------------------------------------------------
	// Private helpers
	// -------------------------------------------------------------------------

	/**
	 * Retrieve and decode the currently stored license package.
	 *
	 * Returns `null` when no license is present or the stored value cannot be
	 * decoded as a valid associative array.
	 *
	 * @since  1.0.0
	 * @return array|null Decoded license array, or null.
	 */
	private function get_stored_license(): ?array {
		$raw = get_option( WebKernelAI_Security_Options::ACTIVE_LICENSE, '' );

		if ( ! is_string( $raw ) || '' === $raw ) {
			return null;
		}

		$decoded = json_decode( $raw, true );

		if ( ! is_array( $decoded ) ) {
			return null;
		}

		return $decoded;
	}

	/**
	 * Build the canonical string used for Ed25519 signature verification.
	 *
	 * The canonical string deliberately concatenates only the fields that are
	 * covered by the signature so that an attacker cannot swap unsigned fields.
	 *
	 * Format: {site_id}{issued_at}{expires_at}{json_encode(features)}{tier}
	 *
	 * @since  1.0.0
	 * @param  array $package License package associative array.
	 * @return string Canonical string ready for signature verification.
	 */
	private function build_canonical_string( array $package ): string {
		return
			(string) $package['site_id'] .
			(string) $package['issued_at'] .
			(string) $package['expires_at'] .
			wp_json_encode( $package['features'] ) .
			(string) $package['tier'];
	}

	/**
	 * Validate that all required keys exist in a license package array.
	 *
	 * @since  1.0.0
	 * @param  array $package License package to inspect.
	 * @return bool True when all required keys are present.
	 */
	private function has_required_fields( array $package ): bool {
		$required = array( 'site_id', 'features', 'tier', 'issued_at', 'expires_at', 'signature' );

		foreach ( $required as $field ) {
			if ( ! array_key_exists( $field, $package ) ) {
				return false;
			}
		}

		return true;
	}

	// -------------------------------------------------------------------------
	// Public API
	// -------------------------------------------------------------------------

	/**
	 * Verify an Ed25519-signed license package.
	 *
	 * Performs three checks in order:
	 *  1. Signature validity — verified using `sodium_crypto_sign_verify_detached`
	 *     against the control-plane public key.
	 *  2. Site ID — compared using `hash_equals` to prevent timing attacks.
	 *  3. Expiry — the `expires_at` timestamp must be in the future.
	 *
	 * @since  1.0.0
	 *
	 * @param  array $package {
	 *     License package as decoded JSON.
	 *
	 *     @type string   $site_id    UUID identifying the licensed site.
	 *     @type string[] $features   Array of enabled feature slugs.
	 *     @type string   $tier       License tier (e.g. "professional").
	 *     @type int      $issued_at  Unix timestamp of issuance.
	 *     @type int      $expires_at Unix timestamp of expiry.
	 *     @type string   $signature  Hex-encoded Ed25519 signature.
	 * }
	 * @return true|WP_Error True on success; WP_Error describing the failure otherwise.
	 */
	public function verify_license( array $package ) {
		// --- Structural validation -------------------------------------------
		if ( ! $this->has_required_fields( $package ) ) {
			return new WP_Error(
				'webkernelai_license_invalid_structure',
				__( 'License package is missing required fields.', 'webkernelai-security' )
			);
		}

		if ( ! is_array( $package['features'] ) ) {
			return new WP_Error(
				'webkernelai_license_invalid_features',
				__( 'License features must be an array.', 'webkernelai-security' )
			);
		}

		// --- Ed25519 signature verification ----------------------------------
		$public_key_hex = get_option( WebKernelAI_Security_Options::CONTROL_PLANE_PUBLIC_KEY, '' );

		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- hex2bin returns false on invalid input; we handle the error below.
		$public_key = @hex2bin( $public_key_hex );

		if ( false === $public_key || SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES !== strlen( $public_key ) ) {
			return new WP_Error(
				'webkernelai_license_bad_public_key',
				__( 'Control-plane public key is invalid or misconfigured.', 'webkernelai-security' )
			);
		}

		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- hex2bin returns false on malformed input; handled below.
		$signature = @hex2bin( $package['signature'] );

		if ( false === $signature || SODIUM_CRYPTO_SIGN_BYTES !== strlen( $signature ) ) {
			return new WP_Error(
				'webkernelai_license_bad_signature_format',
				__( 'License signature is not a valid hex-encoded Ed25519 signature.', 'webkernelai-security' )
			);
		}

		$canonical = $this->build_canonical_string( $package );

		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- sodium_crypto_sign_verify_detached can throw on bad input; false return is handled.
		$valid = @sodium_crypto_sign_verify_detached( $signature, $canonical, $public_key );

		if ( ! $valid ) {
			return new WP_Error(
				'webkernelai_license_signature_mismatch',
				__( 'License signature verification failed.', 'webkernelai-security' )
			);
		}

		// --- Site ID check ---------------------------------------------------
		$expected_site_id = get_option( WebKernelAI_Security_Options::SITE_ID, '' );

		if ( ! hash_equals( (string) $expected_site_id, (string) $package['site_id'] ) ) {
			return new WP_Error(
				'webkernelai_license_site_id_mismatch',
				__( 'License site_id does not match this installation.', 'webkernelai-security' )
			);
		}

		// --- Expiry check ----------------------------------------------------
		if ( time() >= (int) $package['expires_at'] ) {
			return new WP_Error(
				'webkernelai_license_expired',
				__( 'License has expired.', 'webkernelai-security' )
			);
		}

		return true;
	}

	/**
	 * Apply a license package after verification.
	 *
	 * Calls {@see verify_license()} and, if successful, persists the package to
	 * the `webkernelai_security_active_license` option and records an audit
	 * event.
	 *
	 * @since  1.0.0
	 *
	 * @param  array $package License package as decoded JSON (same shape as in
	 *                        {@see verify_license()}).
	 * @return true|WP_Error True on success; WP_Error on failure.
	 */
	public function apply_license( array $package ) {
		$verification = $this->verify_license( $package );

		if ( is_wp_error( $verification ) ) {
			WebKernelAI_Security_DB::log_event(
				'license_apply_failed',
				'warning',
				array(
					'error_code'    => $verification->get_error_code(),
					'error_message' => $verification->get_error_message(),
					'tier'          => $package['tier'] ?? 'unknown',
				)
			);

			return $verification;
		}

		$stored = wp_json_encode( $package );

		if ( false === $stored ) {
			return new WP_Error(
				'webkernelai_license_encode_error',
				__( 'Failed to encode license package for storage.', 'webkernelai-security' )
			);
		}

		update_option( WebKernelAI_Security_Options::ACTIVE_LICENSE, $stored, false );

		WebKernelAI_Security_DB::log_event(
			'license_applied',
			'info',
			array(
				'tier'       => $package['tier'],
				'features'   => $package['features'],
				'expires_at' => $package['expires_at'],
				'site_id'    => $package['site_id'],
			)
		);

		return true;
	}

	/**
	 * Determine whether a specific feature is enabled on the active license.
	 *
	 * No local override is possible — the result is derived exclusively from
	 * the verified, stored license package.
	 *
	 * Features gracefully degrade: this method never throws or returns a
	 * WP_Error; it simply returns `false` when no valid license is present.
	 *
	 * @since  1.0.0
	 *
	 * @param  string $feature Feature slug to check (e.g. "waf", "seo").
	 * @return bool True if the feature is included in an unexpired license.
	 */
	public function is_feature_enabled( string $feature ): bool {
		$license = $this->get_stored_license();

		if ( null === $license ) {
			return false;
		}

		// Guard against corrupt stored data.
		if (
			! isset( $license['expires_at'], $license['features'] ) ||
			! is_array( $license['features'] )
		) {
			return false;
		}

		// Reject expired licenses silently.
		if ( time() >= (int) $license['expires_at'] ) {
			return false;
		}

		return in_array( $feature, $license['features'], true );
	}

	/**
	 * Return the tier string from the active license.
	 *
	 * Falls back to `'free'` when no valid, unexpired license is stored.
	 *
	 * @since  1.0.0
	 * @return string License tier (e.g. "professional", "starter") or "free".
	 */
	public function get_active_tier(): string {
		$license = $this->get_stored_license();

		if ( null === $license ) {
			return 'free';
		}

		if (
			! isset( $license['expires_at'], $license['tier'] ) ||
			time() >= (int) $license['expires_at']
		) {
			return 'free';
		}

		return (string) $license['tier'];
	}

	/**
	 * Return the Unix timestamp at which the active license expires.
	 *
	 * @since  1.0.0
	 * @return int|null Expiry Unix timestamp, or null when no license is stored.
	 */
	public function get_expiry(): ?int {
		$license = $this->get_stored_license();

		if ( null === $license || ! isset( $license['expires_at'] ) ) {
			return null;
		}

		return (int) $license['expires_at'];
	}

	/**
	 * Return a summary of the active license suitable for display in the
	 * settings UI.
	 *
	 * @since  1.0.0
	 *
	 * @return array {
	 *     License summary.
	 *
	 *     @type string   $tier       Current tier (or "free").
	 *     @type string[] $features   Enabled feature slugs.
	 *     @type int|null $expires_at Expiry Unix timestamp, or null.
	 *     @type bool     $is_expired Whether the license has expired.
	 *     @type string   $site_id    Site UUID from the license, or empty string.
	 * }
	 */
	public function get_license_summary(): array {
		$license = $this->get_stored_license();

		if ( null === $license ) {
			return array(
				'tier'       => 'free',
				'features'   => array(),
				'expires_at' => null,
				'is_expired' => true,
				'site_id'    => '',
			);
		}

		$expires_at = isset( $license['expires_at'] ) ? (int) $license['expires_at'] : null;
		$is_expired = ( null === $expires_at ) || ( time() >= $expires_at );

		return array(
			'tier'       => $is_expired ? 'free' : (string) ( $license['tier'] ?? 'free' ),
			'features'   => $is_expired ? array() : (array) ( $license['features'] ?? array() ),
			'expires_at' => $expires_at,
			'is_expired' => $is_expired,
			'site_id'    => (string) ( $license['site_id'] ?? '' ),
		);
	}
}
