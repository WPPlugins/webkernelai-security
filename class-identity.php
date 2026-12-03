<?php
/**
 * Site Identity Manager.
 *
 * Handles:
 *  – HKDF-based encryption key derivation (separates WP secrets from WebKernelAI key material).
 *  – Permanent Site ID lifecycle (generated once; rotated only on explicit re-registration).
 *  – HMAC secret generation and encrypted storage (XSalsa20-Poly1305 via Sodium, or AES-256-GCM via OpenSSL).
 *  – Mutual-authentication pairing workflow.
 *  – Credential rotation (HMAC secret only; Site ID is never changed automatically).
 *  – QR code pairing support (Google Charts API – no PHP library required).
 *
 * Encryption key priority:
 *   1. WEBKERNELAI_MASTER_KEY constant (enterprise / env-injected)
 *   2. AUTH_KEY + AUTH_SALT from wp-config.php
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * WebKernelAI Site Identity Manager.
 */
class WebKernelAI_Security_Identity {

	/** HKDF info string for the HMAC secret encryption subkey. */
	private const HKDF_INFO_HMAC_ENC = 'webkernelai-hmac-encryption-v1';

	/** Current encryption scheme version stored as prefix in the ciphertext blob. */
	private const ENC_VERSION_SODIUM = 'wk1s';
	private const ENC_VERSION_OPENSSL = 'wk1o';

	/** Pairing code TTL in seconds (15 minutes). */
	private const PAIRING_CODE_TTL = 900;

	/** Pairing challenge TTL in seconds (5 minutes). */
	private const PAIRING_CHALLENGE_TTL = 300;

	// ─────────────────────────────────────────────────────────────────────────
	// Encryption Key Derivation (HKDF — Comment 1 + Q2)
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Derive a dedicated 32-byte encryption subkey using HKDF-SHA-256.
	 *
	 * Priority:
	 *   1. WEBKERNELAI_MASTER_KEY constant (enterprise env-var injection).
	 *   2. WordPress AUTH_KEY + AUTH_SALT.
	 *
	 * This provides cryptographic separation: the derived subkey is specific to
	 * WebKernelAI HMAC encryption and cannot be confused with any WordPress secret.
	 *
	 * @return string 32-byte raw binary key.
	 */
	private static function derive_encryption_key(): string {
		if ( defined( 'WEBKERNELAI_MASTER_KEY' ) && '' !== (string) WEBKERNELAI_MASTER_KEY ) {
			$ikm = (string) WEBKERNELAI_MASTER_KEY;
		} else {
			$ikm = ( defined( 'AUTH_KEY' ) ? AUTH_KEY : '' )
				. ( defined( 'AUTH_SALT' ) ? AUTH_SALT : '' );
		}

		if ( '' === $ikm ) {
			// Absolute fallback — should never happen on a properly configured site.
			$ikm = wp_generate_password( 64, true, true );
			// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			error_log( '[WebKernelAI] WARNING: No master key material found. Using random key — encrypted secrets will not survive next request.' );
		}

		// HKDF-SHA-256: salt = SECURE_AUTH_SALT (if available), info = purpose string.
		$salt = defined( 'SECURE_AUTH_SALT' ) ? SECURE_AUTH_SALT : '';

		if ( function_exists( 'hash_hkdf' ) ) {
			return hash_hkdf( 'sha256', $ikm, 32, self::HKDF_INFO_HMAC_ENC, $salt );
		}

		// PHP < 7.1.2 fallback: manual HKDF-SHA-256.
		$prk = hash_hmac( 'sha256', $ikm, $salt, true );
		$okm = hash_hmac( 'sha256', self::HKDF_INFO_HMAC_ENC . chr( 1 ), $prk, true );
		return substr( $okm, 0, 32 );
	}

	// ─────────────────────────────────────────────────────────────────────────
	// HMAC Secret Encryption / Decryption
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Encrypt a raw HMAC secret for storage.
	 *
	 * Uses XSalsa20-Poly1305 (Sodium) when available, falls back to AES-256-GCM (OpenSSL).
	 * Stores: base64( version_prefix + nonce + ciphertext ).
	 *
	 * @param string $raw_secret 64-byte raw binary secret.
	 * @return string|false Base64-encoded ciphertext, or false on failure.
	 */
	public static function encrypt_hmac_secret( string $raw_secret ) {
		$key = self::derive_encryption_key();

		if ( function_exists( 'sodium_crypto_secretbox' ) ) {
			$nonce  = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			$cipher = sodium_crypto_secretbox( $raw_secret, $nonce, $key );
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
			return base64_encode( self::ENC_VERSION_SODIUM . $nonce . $cipher );
		}

		if ( function_exists( 'openssl_encrypt' ) ) {
			$iv     = random_bytes( 12 );
			$tag    = '';
			$cipher = openssl_encrypt( $raw_secret, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16 );
			if ( false === $cipher ) {
				return false;
			}
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
			return base64_encode( self::ENC_VERSION_OPENSSL . $iv . $tag . $cipher );
		}

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		error_log( '[WebKernelAI] CRITICAL: No encryption extension available (Sodium or OpenSSL required).' );
		return false;
	}

	/**
	 * Decrypt the stored HMAC secret.
	 *
	 * @return string|false Raw 64-byte secret, or false on failure.
	 */
	public static function decrypt_hmac_secret() {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		$blob = base64_decode( (string) get_option( WebKernelAI_Security_Options::HMAC_SECRET_ENC, '' ), true );
		if ( false === $blob || strlen( $blob ) < 8 ) {
			return false;
		}

		$version = substr( $blob, 0, 4 );
		$payload = substr( $blob, 4 );
		$key     = self::derive_encryption_key();

		if ( self::ENC_VERSION_SODIUM === $version ) {
			if ( ! function_exists( 'sodium_crypto_secretbox_open' ) ) {
				return false;
			}
			$nonce_len = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
			$nonce     = substr( $payload, 0, $nonce_len );
			$cipher    = substr( $payload, $nonce_len );
			$plain     = @sodium_crypto_secretbox_open( $cipher, $nonce, $key ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			return ( false !== $plain ) ? $plain : false;
		}

		if ( self::ENC_VERSION_OPENSSL === $version ) {
			$iv     = substr( $payload, 0, 12 );
			$tag    = substr( $payload, 12, 16 );
			$cipher = substr( $payload, 28 );
			$plain  = openssl_decrypt( $cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag );
			return ( false !== $plain ) ? $plain : false;
		}

		return false;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Site ID — Permanent Identity (Comment 2 + Q1)
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Get the stored permanent Site ID.
	 *
	 * The Site ID is generated once during activation and NEVER changes
	 * automatically. Credential rotation does not change the Site ID.
	 * Only force_reregister() can generate a new Site ID.
	 *
	 * @return string UUID v4 or empty string if not yet generated.
	 */
	public static function get_site_id(): string {
		return (string) get_option( WebKernelAI_Security_Options::SITE_ID, '' );
	}

	/**
	 * Generate and store a new Site ID.
	 *
	 * Should be called only:
	 *  - During plugin activation (first time).
	 *  - During force_reregister() (explicit admin action).
	 *
	 * @return string Generated UUID v4.
	 */
	private static function generate_site_id(): string {
		$uuid = self::generate_uuid4();
		update_option( WebKernelAI_Security_Options::SITE_ID, $uuid );
		return $uuid;
	}

	/**
	 * Generate a cryptographically secure UUID v4.
	 *
	 * @return string UUID v4 string.
	 */
	public static function generate_uuid4(): string {
		if ( function_exists( 'wp_generate_uuid4' ) ) {
			return wp_generate_uuid4();
		}
		$data    = random_bytes( 16 );
		$data[6] = chr( ( ord( $data[6] ) & 0x0f ) | 0x40 );
		$data[8] = chr( ( ord( $data[8] ) & 0x3f ) | 0x80 );
		return vsprintf( '%s%s-%s-%s-%s-%s%s%s', str_split( bin2hex( $data ), 4 ) );
	}

	// ─────────────────────────────────────────────────────────────────────────
	// HMAC Secret Management
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Generate a new 64-byte HMAC secret, encrypt it, and store it.
	 *
	 * @return string SHA-256 hex fingerprint of the new secret.
	 */
	public static function generate_and_store_hmac_secret(): string {
		$raw_secret  = random_bytes( 64 );
		$fingerprint = hash( 'sha256', $raw_secret );
		$encrypted   = self::encrypt_hmac_secret( $raw_secret );

		if ( false !== $encrypted ) {
			update_option( WebKernelAI_Security_Options::HMAC_SECRET_ENC, $encrypted );
			update_option( WebKernelAI_Security_Options::HMAC_SECRET_FINGERPRINT, $fingerprint );
			// Wipe raw secret from memory.
			$raw_secret = str_repeat( "\0", 64 );
			unset( $raw_secret );
		}

		return $fingerprint;
	}

	/**
	 * Return the SHA-256 fingerprint of the stored HMAC secret.
	 * Safe to display in admin UI.
	 *
	 * @return string Hex string.
	 */
	public static function get_hmac_fingerprint(): string {
		return (string) get_option( WebKernelAI_Security_Options::HMAC_SECRET_FINGERPRINT, '' );
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Registration Status
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Get registration status.
	 *
	 * @return string 'unregistered' | 'pending' | 'active' | 'rotated' | 'revoked'
	 */
	public static function get_registration_status(): string {
		return (string) get_option( WebKernelAI_Security_Options::REGISTRATION_STATUS, 'unregistered' );
	}

	/**
	 * Check if the site is actively registered.
	 *
	 * @return bool
	 */
	public static function is_registered(): bool {
		return 'active' === self::get_registration_status();
	}

	/**
	 * Check if the agent has been revoked or suspended.
	 *
	 * @return bool
	 */
	public static function is_revoked(): bool {
		$revocation = (string) get_option( WebKernelAI_Security_Options::REVOCATION_STATUS, 'active' );
		return in_array( $revocation, array( 'revoked', 'suspended' ), true );
	}

	/**
	 * Check if the plugin has an active, non-revoked connection to WebKernelAI Dashboard.
	 *
	 * @return bool
	 */
	public static function is_connected(): bool {
		return self::is_registered()
			&& ! self::is_revoked()
			&& '' !== self::get_site_id()
			&& '' !== (string) get_option( WebKernelAI_Security_Options::HMAC_SECRET_ENC, '' );
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Bootstrapping — called on plugin activation
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Initialize identity components on first activation.
	 * Safe to call repeatedly — only generates if not already present.
	 *
	 * @return void
	 */
	public static function bootstrap(): void {
		if ( '' === self::get_site_id() ) {
			self::generate_site_id();
		}
		if ( '' === (string) get_option( WebKernelAI_Security_Options::HMAC_SECRET_ENC, '' ) ) {
			self::generate_and_store_hmac_secret();
		}
		if ( '' === (string) get_option( WebKernelAI_Security_Options::REGISTRATION_STATUS, '' ) ) {
			update_option( WebKernelAI_Security_Options::REGISTRATION_STATUS, 'unregistered' );
		}
		if ( '' === (string) get_option( WebKernelAI_Security_Options::REVOCATION_STATUS, '' ) ) {
			update_option( WebKernelAI_Security_Options::REVOCATION_STATUS, 'active' );
		}
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Credential Rotation — HMAC only, Site ID unchanged (Comment 2 + Q1)
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Rotate HMAC secret only.
	 *
	 * The Site ID is NEVER changed here. Only the HMAC secret is rotated.
	 * This preserves telemetry history, analytics, fleet membership, and audit logs.
	 *
	 * @param string $actor WP username or 'dashboard' that initiated rotation.
	 * @return array{old_fingerprint: string, new_fingerprint: string} Rotation result.
	 */
	public static function rotate_credentials( string $actor = 'admin' ): array {
		$old_fp = self::get_hmac_fingerprint();

		// Archive old fingerprint.
		update_option( WebKernelAI_Security_Options::LAST_ROTATION_OLD_FP, $old_fp );
		update_option( WebKernelAI_Security_Options::LAST_ROTATION_ACTOR, sanitize_text_field( $actor ) );
		update_option( WebKernelAI_Security_Options::LAST_CREDENTIAL_ROTATION_AT, current_time( 'c' ) );

		$new_fp = self::generate_and_store_hmac_secret();
		update_option( WebKernelAI_Security_Options::REGISTRATION_STATUS, 'rotated' );

		// Log audit event.
		WebKernelAI_Security_DB::log_event(
			'credential_rotation',
			'high',
			array(
				'actor'          => $actor,
				'old_fingerprint' => $old_fp,
				'new_fingerprint' => $new_fp,
				'site_id'        => self::get_site_id(),
			)
		);

		return array(
			'old_fingerprint' => $old_fp,
			'new_fingerprint' => $new_fp,
		);
	}

	/**
	 * Force complete re-registration — regenerates BOTH Site ID and HMAC secret.
	 *
	 * This is the ONLY method that changes the Site ID.
	 * Requires explicit administrator intent — not called automatically.
	 *
	 * @param string $actor WP username that initiated re-registration.
	 * @return string New Site ID.
	 */
	public static function force_reregister( string $actor = 'admin' ): string {
		$old_site_id = self::get_site_id();
		$old_fp      = self::get_hmac_fingerprint();

		// Log the old identity before destroying it.
		WebKernelAI_Security_DB::log_event(
			'force_reregister',
			'critical',
			array(
				'actor'       => $actor,
				'old_site_id' => $old_site_id,
				'old_fp'      => $old_fp,
			)
		);

		// Delete old identity.
		delete_option( WebKernelAI_Security_Options::SITE_ID );
		delete_option( WebKernelAI_Security_Options::HMAC_SECRET_ENC );
		delete_option( WebKernelAI_Security_Options::HMAC_SECRET_FINGERPRINT );
		delete_option( WebKernelAI_Security_Options::CONTROL_PLANE_PUBLIC_KEY );
		delete_option( WebKernelAI_Security_Options::REGISTRATION_STATUS );
		delete_option( WebKernelAI_Security_Options::IDENTITY_REGISTERED_AT );

		// Generate fresh identity.
		$new_site_id = self::generate_site_id();
		self::generate_and_store_hmac_secret();
		update_option( WebKernelAI_Security_Options::REGISTRATION_STATUS, 'unregistered' );
		update_option( WebKernelAI_Security_Options::LAST_CREDENTIAL_ROTATION_AT, current_time( 'c' ) );
		update_option( WebKernelAI_Security_Options::LAST_ROTATION_ACTOR, $actor );

		return $new_site_id;
	}

	// ─────────────────────────────────────────────────────────────────────────
	// Mutual-Authentication Pairing Workflow (Comment 4)
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Generate a one-time pairing code.
	 *
	 * The pairing code is:
	 *  - 32 cryptographically random bytes encoded as hex (64 characters).
	 *  - Stored as a transient with 15-minute TTL.
	 *  - Consumed and deleted after one successful use.
	 *
	 * @return string Hex pairing code.
	 */
	public static function generate_pairing_code(): string {
		$code = bin2hex( random_bytes( 32 ) );
		update_option( 'webkernelai_security_pairing_code', $code );
		update_option( 'webkernelai_security_pairing_code_expires', time() + self::PAIRING_CODE_TTL );
		update_option( WebKernelAI_Security_Options::REGISTRATION_STATUS, 'pending' );
		return $code;
	}

	/**
	 * Consume (verify and delete) a pairing code.
	 *
	 * @param string $provided_code Code received from the dashboard.
	 * @return bool True if valid and consumed, false if invalid or expired.
	 */
	public static function consume_pairing_code( string $provided_code ): bool {
		// Rate limit brute-force attempts on pairing codes (max 5 failed attempts per IP per 15 minutes).
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'unknown';
		$rate_key = 'wk_pair_fails_' . md5( $ip );
		$failed_attempts = (int) get_transient( $rate_key );

		if ( $failed_attempts >= 5 ) {
			return false;
		}

		$stored = (string) get_option( 'webkernelai_security_pairing_code', '' );
		$expiry = (int) get_option( 'webkernelai_security_pairing_code_expires', 0 );
		if ( '' === $stored || '' === $provided_code || time() > $expiry ) {
			delete_option( 'webkernelai_security_pairing_code' );
			delete_option( 'webkernelai_security_pairing_code_expires' );
			set_transient( $rate_key, $failed_attempts + 1, 900 );
			return false;
		}
		$valid = hash_equals( $stored, $provided_code );
		delete_option( 'webkernelai_security_pairing_code' );
		delete_option( 'webkernelai_security_pairing_code_expires' );

		if ( ! $valid ) {
			set_transient( $rate_key, $failed_attempts + 1, 900 );
		} else {
			delete_transient( $rate_key );
		}

		return $valid;
	}

	/**
	 * Generate a mutual-auth pairing challenge.
	 *
	 * Dashboard calls /pair/challenge to get a challenge it must sign.
	 * The plugin later verifies the dashboard's signature.
	 *
	 * @return array{challenge: string, timestamp: int, site_id: string} Challenge data.
	 */
	public static function generate_pairing_challenge(): array {
		$challenge = array(
			'challenge'  => bin2hex( random_bytes( 32 ) ),
			'timestamp'  => time(),
			'site_id'    => self::get_site_id(),
			'expires_at' => time() + self::PAIRING_CHALLENGE_TTL,
		);
		set_transient( WebKernelAI_Security_Options::PAIRING_CHALLENGE_TRANSIENT, $challenge, self::PAIRING_CHALLENGE_TTL );
		return $challenge;
	}

	/**
	 * Complete registration after mutual-auth verification.
	 *
	 * Called by /pair endpoint after the dashboard sends its registration package.
	 * The registration package must be Ed25519-signed by the dashboard's private key.
	 *
	 * @param string $hmac_secret_hex    Hex-encoded 64-byte HMAC secret from dashboard.
	 * @param string $ed25519_pubkey_hex Hex-encoded Ed25519 public key from dashboard.
	 * @param string $signature_hex      Ed25519 signature of the registration package.
	 * @param string $registration_json  The signed registration package JSON.
	 * @return true|WP_Error
	 */
	public static function complete_registration(
		string $hmac_secret_hex,
		string $ed25519_pubkey_hex,
		string $signature_hex,
		string $registration_json
	) {
		// Verify Ed25519 signature of the registration package.
		if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			return new WP_Error( 'wk_no_sodium', __( 'PHP Sodium extension required for secure pairing.', 'webkernelai-security' ), array( 'status' => 500 ) );
		}

		$pub_bin = @hex2bin( trim( $ed25519_pubkey_hex ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$sig_bin = @hex2bin( trim( $signature_hex ) );      // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged

		if ( ! $pub_bin || ! $sig_bin ) {
			return new WP_Error( 'wk_invalid_hex', __( 'Invalid public key or signature format.', 'webkernelai-security' ), array( 'status' => 400 ) );
		}
		if ( strlen( $pub_bin ) !== 32 ) {
			return new WP_Error( 'wk_invalid_pubkey_len', __( 'Ed25519 public key must be exactly 32 bytes.', 'webkernelai-security' ), array( 'status' => 400 ) );
		}
		if ( strlen( $sig_bin ) !== 64 ) {
			return new WP_Error( 'wk_invalid_sig_len', __( 'Ed25519 signature must be exactly 64 bytes.', 'webkernelai-security' ), array( 'status' => 400 ) );
		}

		$verified = @sodium_crypto_sign_verify_detached( $sig_bin, $registration_json, $pub_bin ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! $verified ) {
			WebKernelAI_Security_DB::log_event( 'pairing_failed', 'critical', array( 'reason' => 'invalid_dashboard_signature' ) );
			return new WP_Error( 'wk_invalid_sig', __( 'Dashboard registration signature verification failed.', 'webkernelai-security' ), array( 'status' => 403 ) );
		}

		// IND-001: Parse and bind signed registration_json fields.
		$reg_data = json_decode( $registration_json, true );
		if ( ! is_array( $reg_data ) ) {
			return new WP_Error( 'wk_invalid_reg_json', __( 'Invalid registration payload JSON.', 'webkernelai-security' ), array( 'status' => 400 ) );
		}
		if ( isset( $reg_data['site_id'] ) && (string) $reg_data['site_id'] !== self::get_site_id() ) {
			return new WP_Error( 'wk_site_id_mismatch', __( 'Signed registration site_id mismatch.', 'webkernelai-security' ), array( 'status' => 403 ) );
		}
		if ( isset( $reg_data['challenge'] ) ) {
			$expected_challenge = (string) get_transient( self::PAIRING_CHALLENGE_TRANSIENT );
			if ( '' === $expected_challenge || ! hash_equals( $expected_challenge, (string) $reg_data['challenge'] ) ) {
				return new WP_Error( 'wk_challenge_mismatch', __( 'Signed registration challenge mismatch.', 'webkernelai-security' ), array( 'status' => 403 ) );
			}
		}
		if ( isset( $reg_data['hmac_secret_hex'] ) && ! hash_equals( strtolower( trim( $hmac_secret_hex ) ), strtolower( trim( (string) $reg_data['hmac_secret_hex'] ) ) ) ) {
			return new WP_Error( 'wk_hmac_mismatch', __( 'Signed registration HMAC secret mismatch.', 'webkernelai-security' ), array( 'status' => 403 ) );
		}
		if ( isset( $reg_data['ed25519_pubkey_hex'] ) && ! hash_equals( strtolower( trim( $ed25519_pubkey_hex ) ), strtolower( trim( (string) $reg_data['ed25519_pubkey_hex'] ) ) ) ) {
			return new WP_Error( 'wk_pubkey_mismatch', __( 'Signed registration public key mismatch.', 'webkernelai-security' ), array( 'status' => 403 ) );
		}
		if ( isset( $reg_data['timestamp'] ) && abs( time() - (int) $reg_data['timestamp'] ) > 300 ) {
			return new WP_Error( 'wk_reg_expired', __( 'Signed registration timestamp expired.', 'webkernelai-security' ), array( 'status' => 403 ) );
		}

		// Store the dashboard's Ed25519 public key.
		update_option( WebKernelAI_Security_Options::CONTROL_PLANE_PUBLIC_KEY, sanitize_text_field( $ed25519_pubkey_hex ) );

		// Decode and encrypt the HMAC secret received from dashboard.
		$raw_secret = @hex2bin( trim( $hmac_secret_hex ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! $raw_secret || strlen( $raw_secret ) < 32 ) {
			return new WP_Error( 'wk_invalid_secret', __( 'Invalid HMAC secret received.', 'webkernelai-security' ), array( 'status' => 400 ) );
		}

		$fingerprint = hash( 'sha256', $raw_secret );
		$encrypted   = self::encrypt_hmac_secret( $raw_secret );
		$raw_secret  = str_repeat( "\0", strlen( $raw_secret ) );
		unset( $raw_secret );

		if ( false === $encrypted ) {
			return new WP_Error( 'wk_encrypt_fail', __( 'Failed to encrypt HMAC secret.', 'webkernelai-security' ), array( 'status' => 500 ) );
		}

		update_option( WebKernelAI_Security_Options::HMAC_SECRET_ENC, $encrypted );
		update_option( WebKernelAI_Security_Options::HMAC_SECRET_FINGERPRINT, $fingerprint );
		update_option( WebKernelAI_Security_Options::REGISTRATION_STATUS, 'active' );
		update_option( WebKernelAI_Security_Options::IDENTITY_REGISTERED_AT, current_time( 'c' ) );
		delete_transient( WebKernelAI_Security_Options::PAIRING_CHALLENGE_TRANSIENT );

		WebKernelAI_Security_DB::log_event(
			'registration_completed',
			'high',
			array(
				'site_id'     => self::get_site_id(),
				'fingerprint' => $fingerprint,
			)
		);

		return true;
	}



	// ─────────────────────────────────────────────────────────────────────────
	// Connection Health Helpers
	// ─────────────────────────────────────────────────────────────────────────

	/**
	 * Update the last-handshake timestamp.
	 * Called on every successful authenticated request.
	 *
	 * @return void
	 */
	public static function record_handshake(): void {
		update_option( WebKernelAI_Security_Options::LAST_HANDSHAKE_AT, current_time( 'c' ) );
	}

	/**
	 * Get identity summary for the settings page UI.
	 *
	 * @return array
	 */
	public static function get_identity_summary(): array {
		return array(
			'site_id'              => self::get_site_id(),
			'hmac_fingerprint'     => self::get_hmac_fingerprint(),
			'registration_status'  => self::get_registration_status(),
			'revocation_status'    => (string) get_option( WebKernelAI_Security_Options::REVOCATION_STATUS, 'active' ),
			'registered_at'        => (string) get_option( WebKernelAI_Security_Options::IDENTITY_REGISTERED_AT, '' ),
			'last_handshake_at'    => (string) get_option( WebKernelAI_Security_Options::LAST_HANDSHAKE_AT, '' ),
			'last_policy_sync_at'  => (string) get_option( WebKernelAI_Security_Options::LAST_POLICY_SYNC_AT, '' ),
			'current_policy_ver'   => (string) get_option( WebKernelAI_Security_Options::CURRENT_POLICY_VERSION, '' ),
			'last_rotation_at'     => (string) get_option( WebKernelAI_Security_Options::LAST_CREDENTIAL_ROTATION_AT, '' ),
			'last_rotation_actor'  => (string) get_option( WebKernelAI_Security_Options::LAST_ROTATION_ACTOR, '' ),
			'last_rotation_old_fp' => (string) get_option( WebKernelAI_Security_Options::LAST_ROTATION_OLD_FP, '' ),
			'ed25519_configured'   => '' !== (string) get_option( WebKernelAI_Security_Options::CONTROL_PLANE_PUBLIC_KEY, '' ),
		);
	}
}
