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
	 * Create/upgrade table schema.
	 *
	 * @return void
	 */
	public static function create_tables() {
		global $wpdb;

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$table_name      = self::table_name();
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
			updated_at DATETIME NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY object_unique (object_id, object_type),
			KEY object_lookup (object_id, object_type)
		) {$charset_collate};";

		dbDelta( $sql );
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

		$title       = isset( $item['title'] ) ? wp_kses_post( wp_unslash( $item['title'] ) ) : '';
		$description = isset( $item['description'] ) ? wp_kses_post( wp_unslash( $item['description'] ) ) : '';
		$canonical   = isset( $item['canonical'] ) ? esc_url_raw( wp_unslash( $item['canonical'] ) ) : '';
		$og_title    = isset( $item['og_title'] ) ? wp_kses_post( wp_unslash( $item['og_title'] ) ) : '';
		$og_desc     = isset( $item['og_description'] ) ? wp_kses_post( wp_unslash( $item['og_description'] ) ) : '';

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
				'SELECT object_id, object_type, meta_title, meta_description, canonical, og_title, og_description, updated_at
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
}
