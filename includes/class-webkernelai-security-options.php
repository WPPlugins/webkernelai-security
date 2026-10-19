<?php
/**
 * Option names and one-time migration from legacy short-prefixed keys.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Option name constants for WebKernelAI Security (WordPress.org prefixing).
 */

final class WebKernelAI_Security_Options {

	// ── Legacy credential (kept for backward-compat migration path only) ──────
	public const SITE_TOKEN                = 'webkernelai_security_site_token';

	// ── Enterprise Identity ───────────────────────────────────────────────────
	/** Public UUID — permanent, safe to display, never authenticates requests. */
	public const SITE_ID                   = 'webkernelai_security_site_id';
	/** Encrypted HMAC secret (XSalsa20-Poly1305 or AES-256-GCM). */
	public const HMAC_SECRET_ENC           = 'webkernelai_security_hmac_secret_enc';
	/** SHA-256 hex fingerprint of the HMAC secret — safe to display. */
	public const HMAC_SECRET_FINGERPRINT   = 'webkernelai_security_hmac_fingerprint';
	/** Ed25519 public key hex — used to verify signed policy packages. */
	public const CONTROL_PLANE_PUBLIC_KEY  = 'webkernelai_security_control_plane_public_key';
	/** Control plane API base URL for telemetry beacon and sync. */
	public const CONTROL_PLANE_URL         = 'webkernelai_security_control_plane_url';

	// ── Registration & Pairing ────────────────────────────────────────────────
	/** 'unregistered' | 'pending' | 'active' | 'rotated' | 'revoked' */
	public const REGISTRATION_STATUS       = 'webkernelai_security_registration_status';
	/** ISO 8601 timestamp of first successful pairing. */
	public const IDENTITY_REGISTERED_AT    = 'webkernelai_security_identity_registered_at';
	/** Transient key for one-time pairing code (15-min TTL). */
	public const PAIRING_CODE_TRANSIENT    = 'webkernelai_security_pairing_code';
	/** Transient key for mutual-auth challenge (5-min TTL). */
	public const PAIRING_CHALLENGE_TRANSIENT = 'webkernelai_security_pairing_challenge';

	// ── Connection Health ─────────────────────────────────────────────────────
	/** ISO 8601 timestamp of most recent successful authenticated request. */
	public const LAST_HANDSHAKE_AT         = 'webkernelai_security_last_handshake_at';
	/** ISO 8601 timestamp of most recent policy sync. */
	public const LAST_POLICY_SYNC_AT       = 'webkernelai_security_last_policy_sync_at';
	/** Active policy version string. */
	public const CURRENT_POLICY_VERSION    = 'webkernelai_security_current_policy_version';

	// ── Credential Rotation ───────────────────────────────────────────────────
	/** ISO 8601 timestamp of most recent credential rotation. */
	public const LAST_CREDENTIAL_ROTATION_AT = 'webkernelai_security_last_rotation_at';
	/** WP username or 'dashboard' that triggered the last rotation. */
	public const LAST_ROTATION_ACTOR       = 'webkernelai_security_last_rotation_actor';
	/** SHA-256 fingerprint of the credential before the last rotation. */
	public const LAST_ROTATION_OLD_FP      = 'webkernelai_security_last_rotation_old_fp';

	// ── Policy Store (3 slots) ────────────────────────────────────────────────
	/** Currently active verified policy package. */
	public const POLICY_CURRENT            = 'webkernelai_security_policy_current';
	/** Previously active policy (fallback on hard expiry or tamper detection). */
	public const POLICY_PREVIOUS           = 'webkernelai_security_policy_previous';

	// ── Feature License ───────────────────────────────────────────────────────
	/** Active signed license package (JSON). */
	public const ACTIVE_LICENSE            = 'webkernelai_security_active_license';

	// ── Revocation ────────────────────────────────────────────────────────────
	/** 'active' | 'revoked' | 'suspended' */
	public const REVOCATION_STATUS         = 'webkernelai_security_revocation_status';

	// ── Heartbeat ─────────────────────────────────────────────────────────────
	/** ISO 8601 timestamp of most recent heartbeat sent. */
	public const HEARTBEAT_LAST_SENT       = 'webkernelai_security_heartbeat_last_sent';

	// ── Existing config / SEO / DB ────────────────────────────────────────────
	public const OVERRIDE_ENABLED          = 'webkernelai_security_override_enabled';
	public const CONTROL_CONFIG            = 'webkernelai_security_control_config';
	public const DB_SCHEMA_VERSION         = 'webkernelai_security_db_schema_version';
	public const ALLOWED_ORIGIN            = 'webkernelai_security_allowed_origin';
	public const HARDENING_CONFIG          = 'webkernelai_security_hardening_config';
	public const TAXONOMY_CONTROLS_CONFIG  = 'webkernelai_security_taxonomy_controls_config';
	public const TEXT_CONTROLS_CONFIG      = 'webkernelai_security_text_controls_config';
	public const ADVANCED_SECURITY_CONFIG  = 'webkernelai_security_advanced_security_config';
	public const ADVANCED_SECURITY_HISTORY = 'webkernelai_security_advanced_security_history';
	public const MIGRATION_FLAG            = 'webkernelai_security_options_migrated';


	/**
	 * Copy legacy option values into prefixed keys once, then remove legacy keys.
	 *
	 * @return void
	 */
	public static function maybe_migrate_legacy() {
		if ( '1' === (string) get_option( self::MIGRATION_FLAG, '' ) ) {
			return;
		}

		$map = [
			'webkernelai_site_token'       => self::SITE_TOKEN,
			'wk_override_enabled'          => self::OVERRIDE_ENABLED,
			'wk_control_config'            => self::CONTROL_CONFIG,
			'wka_db_schema_version'        => self::DB_SCHEMA_VERSION,
			'wk_allowed_origin'            => self::ALLOWED_ORIGIN,
			'wk_security_hardening_config' => self::HARDENING_CONFIG,
			'wk_taxonomy_controls_config'  => self::TAXONOMY_CONTROLS_CONFIG,
			'wk_text_controls_config'      => self::TEXT_CONTROLS_CONFIG,
			'wk_advanced_security_config'  => self::ADVANCED_SECURITY_CONFIG,
			'wk_advanced_security_history' => self::ADVANCED_SECURITY_HISTORY,
		];

		$sentinel = '__webkernelai_security_option_absent__';

		foreach ( $map as $legacy_key => $new_key ) {
			$legacy_val = get_option( $legacy_key, $sentinel );
			if ( $sentinel === $legacy_val ) {
				continue;
			}
			$new_val = get_option( $new_key, $sentinel );
			if ( $sentinel === $new_val ) {
				update_option( $new_key, $legacy_val );
			}
			delete_option( $legacy_key );
		}

		update_option( self::MIGRATION_FLAG, '1' );
	}
}
