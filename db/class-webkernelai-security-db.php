<?php
/**
 * SEO storage database layer.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_DB {
	const TABLE_SUFFIX        = 'webkernelai_meta';
	const LEGACY_TABLE_SUFFIX = 'wk_meta';
	const EVENTS_TABLE_SUFFIX = 'webkernelai_events';
	const CACHE_GROUP         = 'webkernelai_security';

	/**
	 * In-request cache to avoid repeated DB hits.
	 *
	 * @var array<string,array|null>
	 */
	private static $request_cache = [];

	/**
	 * Get full table name.
	 *
	 * @return string
	 */
	public static function table_name() {
		global $wpdb;
		return $wpdb->prefix . self::TABLE_SUFFIX;
	}

	/**
	 * Get full events table name.
	 *
	 * @return string
	 */
	public static function events_table_name() {
		global $wpdb;
		return $wpdb->prefix . self::EVENTS_TABLE_SUFFIX;
	}

	/**
	 * Create/upgrade table schema.
	 *
	 * @return void
	 */
	public static function create_tables() {
		global $wpdb;

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$table_name      = self::table_name();
		$events_table    = self::events_table_name();
		$charset_collate = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table_name} (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			object_id BIGINT(20) UNSIGNED NOT NULL,
			object_type VARCHAR(32) NOT NULL,
			meta_title TEXT NOT NULL,
			meta_description TEXT NOT NULL,
			canonical TEXT NULL,
			og_title TEXT NULL,
			og_description TEXT NULL,
			in_sitemap TINYINT(1) DEFAULT 1 NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY object_unique (object_id, object_type),
			KEY object_lookup (object_id, object_type)
		) {$charset_collate};";

		$sql_events = "CREATE TABLE {$events_table} (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			event_type VARCHAR(64) NOT NULL,
			severity VARCHAR(16) NOT NULL,
			user_id BIGINT(20) UNSIGNED DEFAULT 0,
			ip_address VARCHAR(45) NOT NULL,
			user_agent VARCHAR(255) NOT NULL,
			details TEXT NOT NULL,
			synced TINYINT(1) DEFAULT 0 NOT NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY  (id),
			KEY event_sync (synced),
			KEY event_time (created_at)
		) {$charset_collate};";

		dbDelta( $sql );
		dbDelta( $sql_events );
		self::migrate_legacy_table();
	}

	/**
	 * Migrate data from legacy meta table if present.
	 *
	 * @return void
	 */
	private static function migrate_legacy_table() {
		global $wpdb;

		$legacy_table = $wpdb->prefix . self::LEGACY_TABLE_SUFFIX;
		$new_table    = self::table_name();

		if ( $legacy_table === $new_table ) {
			return;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time schema migration check.
		$legacy_exists = $wpdb->get_var(
			$wpdb->prepare( 'SHOW TABLES LIKE %s', $legacy_table )
		);

		if ( $legacy_exists !== $legacy_table ) {
			return;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time schema migration write.
		$wpdb->query(
			$wpdb->prepare(
				'INSERT IGNORE INTO %i
				(object_id, object_type, meta_title, meta_description, canonical, og_title, og_description, updated_at)
				SELECT object_id, object_type, meta_title, meta_description, canonical, og_title, og_description, updated_at
				FROM %i',
				$new_table,
				$legacy_table
			)
		);
	}

	/**
	 * Validate supported object type.
	 *
	 * @param string $object_type Object type.
	 * @return bool
	 */
	public static function is_valid_object_type( $object_type ) {
		return in_array( $object_type, [ 'post', 'term', 'homepage' ], true );
	}

	/**
	 * Upsert one meta record.
	 *
	 * @param array $item Sanitized input item.
	 * @return bool
	 */
	public static function upsert_meta( array $item ) {
		global $wpdb;

		$object_id   = isset( $item['id'] ) ? absint( $item['id'] ) : 0;
		$object_type = isset( $item['type'] ) ? sanitize_text_field( $item['type'] ) : '';

		if ( ! self::is_valid_object_type( $object_type ) ) {
			return false;
		}

		if ( 'homepage' === $object_type ) {
			$object_id = 0;
		}

		if ( $object_id < 0 ) {
			return false;
		}

		$existing = self::get_meta( $object_type, $object_id );

		$title       = isset( $item['title'] ) ? wp_kses_post( wp_unslash( $item['title'] ) ) : ( $existing ? $existing['meta_title'] : '' );
		$description = isset( $item['description'] ) ? wp_kses_post( wp_unslash( $item['description'] ) ) : ( $existing ? $existing['meta_description'] : '' );
		$canonical   = isset( $item['canonical'] ) ? esc_url_raw( wp_unslash( $item['canonical'] ) ) : ( $existing ? $existing['canonical'] : '' );
		$og_title    = isset( $item['og_title'] ) ? wp_kses_post( wp_unslash( $item['og_title'] ) ) : ( $existing ? $existing['og_title'] : '' );
		$og_desc     = isset( $item['og_description'] ) ? wp_kses_post( wp_unslash( $item['og_description'] ) ) : ( $existing ? $existing['og_description'] : '' );
		$in_sitemap  = isset( $item['in_sitemap'] ) ? (int) $item['in_sitemap'] : ( $existing ? (int) $existing['in_sitemap'] : 1 );

		$updated_at = current_time( 'mysql' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- intentional write query for plugin metadata persistence.
		$inserted = $wpdb->replace(
			self::table_name(),
			[
				'object_id'        => $object_id,
				'object_type'      => $object_type,
				'meta_title'       => $title,
				'meta_description' => $description,
				'canonical'        => $canonical ? $canonical : null,
				'og_title'         => $og_title ? $og_title : null,
				'og_description'   => $og_desc ? $og_desc : null,
				'in_sitemap'       => $in_sitemap,
				'updated_at'       => $updated_at,
			],
			[
				'%d',
				'%s',
				'%s',
				'%s',
				'%s',
				'%s',
				'%s',
				'%d',
				'%s',
			]
		);

		if ( false === $inserted ) {
			return false;
		}

		$key = self::cache_key( $object_type, $object_id );
		unset( self::$request_cache[ $key ] );
		wp_cache_delete( $key, self::CACHE_GROUP );

		return true;
	}

	/**
	 * Fetch one object meta row.
	 *
	 * @param string $object_type Object type.
	 * @param int    $object_id   Object ID.
	 * @return array|null
	 */
	public static function get_meta( $object_type, $object_id ) {
		global $wpdb;

		$object_type = sanitize_text_field( $object_type );
		$object_id   = absint( $object_id );

		if ( 'homepage' === $object_type ) {
			$object_id = 0;
		}

		if ( ! self::is_valid_object_type( $object_type ) ) {
			return null;
		}

		$key = self::cache_key( $object_type, $object_id );
		if ( array_key_exists( $key, self::$request_cache ) ) {
			return self::$request_cache[ $key ];
		}

		$cached = wp_cache_get( $key, self::CACHE_GROUP );
		if ( false !== $cached ) {
			self::$request_cache[ $key ] = $cached;
			return $cached;
		}

		$table_name = self::table_name();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- intentional read query for plugin metadata retrieval.
		$row = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT object_id, object_type, meta_title, meta_description, canonical, og_title, og_description, in_sitemap, updated_at
				FROM %i
				WHERE object_type = %s AND object_id = %d
				LIMIT 1',
				$table_name,
				$object_type,
				$object_id
			),
			ARRAY_A
		);

		$result = is_array( $row ) ? $row : null;

		self::$request_cache[ $key ] = $result;
		wp_cache_set( $key, $result, self::CACHE_GROUP, MINUTE_IN_SECONDS * 10 );

		return $result;
	}

	/**
	 * Cache key helper.
	 *
	 * @param string $object_type Object type.
	 * @param int    $object_id   Object ID.
	 * @return string
	 */
	private static function cache_key( $object_type, $object_id ) {
		return $object_type . ':' . (string) $object_id;
	}

	/**
	 * Log a security event locally.
	 *
	 * @param string $event_type E.g. admin_login, brute_force, file_change.
	 * @param string $severity   E.g. low, medium, high, critical.
	 * @param array|string $details Details array or string.
	 * @param int $user_id Optional user ID.
	 * @return bool
	 */
	public static function log_event( $event_type, $severity, $details, $user_id = 0 ) {
		global $wpdb;

		$ip = '0.0.0.0';
		if ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
			$ip = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
		}

		$ua = '';
		if ( ! empty( $_SERVER['HTTP_USER_AGENT'] ) ) {
			$ua = sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) );
		}

		$details_str = is_array( $details ) ? wp_json_encode( $details ) : (string) $details;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- intentional write query for telemetry logs.
		$inserted = $wpdb->insert(
			self::events_table_name(),
			[
				'event_type' => sanitize_text_field( $event_type ),
				'severity'   => sanitize_text_field( $severity ),
				'user_id'    => absint( $user_id ),
				'ip_address' => $ip,
				'user_agent' => substr( $ua, 0, 255 ),
				'details'    => $details_str,
				'synced'     => 0,
				'created_at' => current_time( 'mysql' ),
			],
			[ '%s', '%s', '%d', '%s', '%s', '%s', '%d', '%s' ]
		);

		return false !== $inserted;
	}

	/**
	 * Retrieve all events with pagination limits for audit log endpoint.
	 *
	 * @param int $limit Max rows.
	 * @param int $offset Offset.
	 * @return array
	 */
	public static function get_events( $limit = 100, $offset = 0 ) {
		global $wpdb;
		$limit  = absint( $limit );
		$offset = absint( $offset );

		if ( $limit <= 0 ) {
			$limit = 100;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- telemetry read.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, event_type, severity, user_id, ip_address, user_agent, details, created_at
				FROM %i
				ORDER BY id DESC
				LIMIT %d OFFSET %d',
				self::events_table_name(),
				$limit,
				$offset
			),
			ARRAY_A
		);

		return is_array( $rows ) ? $rows : [];
	}

	/**
	 * Retrieve unsynced events for SaaS pickup.
	 *
	 * @param int $limit Max rows.
	 * @return array
	 */
	public static function get_unsynced_events( $limit = 100 ) {
		global $wpdb;
		$limit = absint( $limit );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- telemetry read.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, event_type, severity, user_id, ip_address, user_agent, details, created_at
				FROM %i
				WHERE synced = 0
				ORDER BY id ASC
				LIMIT %d',
				self::events_table_name(),
				$limit
			),
			ARRAY_A
		);

		return is_array( $rows ) ? $rows : [];
	}

	/**
	 * Mark events as synced.
	 *
	 * @param array $ids Event database IDs.
	 * @return void
	 */
	public static function mark_events_synced( array $ids ) {
		global $wpdb;
		$ids = array_map( 'absint', $ids );
		if ( empty( $ids ) ) {
			return;
		}

		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
		$table = self::events_table_name();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$wpdb->query(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
				"UPDATE {$table} SET synced = 1 WHERE id IN ({$placeholders})",
				$ids
			)
		);
	}

	/**
	 * Prune older synced events.
	 *
	 * @param int $days Days retention.
	 * @return void
	 */
	public static function prune_old_events( $days = 30 ) {
		global $wpdb;
		$days = absint( $days );
		$table = self::events_table_name();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$wpdb->query(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"DELETE FROM {$table} WHERE synced = 1 AND created_at < DATE_SUB(NOW(), INTERVAL %d DAY)",
				$days
			)
		);
	}

	/**
	 * Retrieve all objects flagged for inclusion in the sitemap.
	 *
	 * @return array
	 */
	public static function get_sitemap_items() {
		global $wpdb;
		$table = self::table_name();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			"SELECT object_id, object_type, updated_at FROM {$table} WHERE in_sitemap = 1",
			ARRAY_A
		);

		return is_array( $rows ) ? $rows : [];
	}
}
