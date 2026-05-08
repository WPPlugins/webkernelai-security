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

	public const SITE_TOKEN                = 'webkernelai_security_site_token';
	public const OVERRIDE_ENABLED          = 'webkernelai_security_override_enabled';
	public const CONTROL_CONFIG            = 'webkernelai_security_control_config';
	public const DB_SCHEMA_VERSION         = 'webkernelai_security_db_schema_version';
	public const ALLOWED_ORIGIN          = 'webkernelai_security_allowed_origin';
	public const HARDENING_CONFIG        = 'webkernelai_security_hardening_config';
	public const TAXONOMY_CONTROLS_CONFIG = 'webkernelai_security_taxonomy_controls_config';
	public const TEXT_CONTROLS_CONFIG    = 'webkernelai_security_text_controls_config';
	public const ADVANCED_SECURITY_CONFIG = 'webkernelai_security_advanced_security_config';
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
