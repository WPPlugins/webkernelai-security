<?php
/**
 * Scan Cache and Session Manager.
 *
 * Manages incremental scan states, scan session tracking, and cache of unmodified files.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_Scan_Cache {

	private const CACHE_OPTION_PREFIX = 'webkernelai_scan_cache_';
	private const SESSION_OPTION_PREFIX = 'webkernelai_scan_sess_';

	/**
	 * Start a new scan session.
	 *
	 * @return string Scan session ID.
	 */
	public static function start_session() {
		$scan_id = wp_generate_uuid4();
		$session_data = [
			'scan_id'    => $scan_id,
			'started_at' => time(),
			'status'     => 'running',
		];
		update_option( self::SESSION_OPTION_PREFIX . $scan_id, $session_data, false );
		return $scan_id;
	}

	/**
	 * Get session data.
	 */
	public static function get_session( $scan_id ) {
		return get_option( self::SESSION_OPTION_PREFIX . $scan_id, null );
	}

	/**
	 * End a scan session and clear its metadata.
	 */
	public static function end_session( $scan_id ) {
		delete_option( self::SESSION_OPTION_PREFIX . $scan_id );
	}

	/**
	 * Get cached file metadata (mtime and size).
	 */
	public static function get_file_cache( $filepath ) {
		$key = self::CACHE_OPTION_PREFIX . md5( $filepath );
		return get_option( $key, null );
	}

	/**
	 * Update cached file metadata.
	 */
	public static function update_file_cache( $filepath, $hash, $size, $mtime ) {
		$key = self::CACHE_OPTION_PREFIX . md5( $filepath );
		$data = [
			'hash'  => $hash,
			'size'  => $size,
			'mtime' => $mtime,
		];
		update_option( $key, $data, false );
	}

	/**
	 * Clear all file scan caches.
	 */
	public static function clear_all_caches() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Safe direct database query delete operation for option names matching prefix webkernelai_scan_cache_.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.NoCaching -- Directly clearing all custom scan cache options from option table.
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
				self::CACHE_OPTION_PREFIX . '%'
			)
		);
	}
}
