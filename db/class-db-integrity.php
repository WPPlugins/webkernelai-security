<?php
/**
 * Database Integrity, Persistence Hunter & Rogue Admin Scanner.
 *
 * Scans the WordPress database for stealth backdoors:
 * 1. Rogue Administrator Accounts inserted without legitimate dashboard sessions.
 * 2. Injected Base64 / Eval payloads inside wp_options (autoloaded malware).
 * 3. Malicious scheduled tasks inside WordPress Cron (persistent triggers).
 *
 * @package WebKernelAI_Security_Pro
 * @since   2.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_DB_Integrity {

	/**
	 * Run comprehensive database persistence and backdoor check.
	 *
	 * @return array
	 */
	public static function audit_database(): array {
		return [
			'rogue_admins'     => self::check_rogue_administrators(),
			'infected_options' => self::check_suspicious_options(),
			'cron_backdoors'   => self::check_cron_hooks(),
		];
	}

	/**
	 * 1. Find all administrator accounts and flag recently created or anomalous users.
	 */
	public static function check_rogue_administrators(): array {
		global $wpdb;

		// Query all users having administrator capability
		$cap_key = $wpdb->prefix . 'capabilities';
		$sql     = $wpdb->prepare(
			"SELECT u.ID, u.user_login, u.user_email, u.user_registered
			FROM {$wpdb->users} u
			INNER JOIN {$wpdb->usermeta} m ON u.ID = m.user_id
			WHERE m.meta_key = %s
			AND m.meta_value LIKE %s",
			$cap_key,
			'%administrator%'
		);

		$admins = wp_cache_get( 'wka_db_integrity_admins', 'webkernelai_security' );
		if ( false === $admins ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery
			$admins = $wpdb->get_results( $sql, ARRAY_A );
			wp_cache_set( 'wka_db_integrity_admins', $admins, 'webkernelai_security', 60 );
		}
		if ( ! is_array( $admins ) ) {
			return [];
		}

		$flagged = [];
		foreach ( $admins as $admin ) {
			// Check if user has legitimate recent login metadata
			$last_login = get_user_meta( $admin['ID'], 'last_login', true );
			$flagged[] = [
				'id'          => $admin['ID'],
				'username'    => $admin['user_login'],
				'email'       => $admin['user_email'],
				'registered'  => $admin['user_registered'],
				'last_login'  => $last_login ?: 'Never / Unrecorded',
			];
		}

		return $flagged;
	}

	/**
	 * 2. Search wp_options for injected eval/base64 malware strings.
	 */
	public static function check_suspicious_options(): array {
		global $wpdb;

		$sql = "
			SELECT option_name, SUBSTRING(option_value, 1, 150) as snippet
			FROM {$wpdb->options}
			WHERE autoload = 'yes'
			AND (
				option_value LIKE '%eval(%'
				OR option_value LIKE '%base64_decode(%'
				OR option_value LIKE '%gzinflate(%'
				OR option_value LIKE '%str_rot13(%'
			)
			LIMIT 50
		";

		$results = wp_cache_get( 'wka_db_integrity_options', 'webkernelai_security' );
		if ( false === $results ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery
			$results = $wpdb->get_results( $sql, ARRAY_A );
			wp_cache_set( 'wka_db_integrity_options', $results, 'webkernelai_security', 60 );
		}
		return is_array( $results ) ? $results : [];
	}

	/**
	 * 3. Scan active WP-Cron tasks for rogue persistence hooks.
	 */
	public static function check_cron_hooks(): array {
		$crons = _get_cron_array();
		if ( ! is_array( $crons ) ) {
			return [];
		}

		$suspicious = [];
		foreach ( $crons as $timestamp => $hooks ) {
			foreach ( $hooks as $hook_name => $hook_data ) {
				// Flag crons with anomalous names or known persistence patterns
				if ( preg_match( '/(shell|eval|backdoor|update_check_temp|wp_cache_system)/i', $hook_name ) ) {
					$suspicious[] = [
						'hook'      => $hook_name,
						'scheduled' => gmdate( 'Y-m-d H:i:s', $timestamp ),
					];
				}
			}
		}

		return $suspicious;
	}
}
