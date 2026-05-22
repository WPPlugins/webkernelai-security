<?php
/**
 * REST API endpoints.
 *
 * @package WebKernelAI_Security
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_API {
	const NAMESPACE = 'webkernelai/v1';
	const MAX_META_SYNC_ITEMS = 500;

	public function register_routes() {
		register_rest_route(
			self::NAMESPACE,
			'/ping',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'ping' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/info',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'get_info' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/security-overview',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'security_overview' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/capabilities',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'capabilities' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/files',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'scan_files' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
				'args'                => [
					'dir'    => [ 'default' => 'root', 'sanitize_callback' => 'sanitize_text_field' ],
					'limit'  => [ 'default' => 500, 'sanitize_callback' => 'absint' ],
					'offset' => [ 'default' => 0, 'sanitize_callback' => 'absint' ],
				],
			]
		);


		register_rest_route(
			self::NAMESPACE,
			'/meta-sync',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'meta_sync' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/control-config',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'control_config' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/taxonomy-scan',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'taxonomy_scan' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/taxonomy-controls',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'taxonomy_controls' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/seo-objects',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'seo_objects' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
				'args'                => [
					'limit'  => [ 'default' => 200, 'sanitize_callback' => 'absint' ],
					'offset' => [ 'default' => 0, 'sanitize_callback' => 'absint' ],
				],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/security-hardening',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'security_hardening' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/security-hardening/reset-defaults',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'security_hardening_reset_defaults' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/security-headers/apply',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'security_headers_apply' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/csp-report',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'csp_report' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_public_csp_report_access' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/advanced-security',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'advanced_security' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/advanced-security/production-lock',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'advanced_security_production_lock' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/advanced-security/history',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'advanced_security_history' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/advanced-security/rollback',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'advanced_security_rollback' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/text-controls',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'text_controls' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/cache-clear',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'cache_clear' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);
	}

	public function ping() {
		return rest_ensure_response(
			[
				'status' => 'ok',
				'time'   => current_time( 'c' ),
			]
		);
	}

	public function get_info() {
		return rest_ensure_response( WebKernelAI_Security_File_Scanner::get_site_info() );
	}

	/**
	 * GET core/plugin/theme update signals and quick hardening checks (no remote calls).
	 *
	 * @return WP_REST_Response
	 */
	public function security_overview() {
		return rest_ensure_response( WebKernelAI_Security_File_Scanner::get_security_overview() );
	}

	/**
	 * GET plugin capabilities for backend compatibility checks.
	 *
	 * @return WP_REST_Response
	 */
	public function capabilities() {
		return rest_ensure_response(
			[
				'status'        => 'ok',
				'plugin'        => 'webkernelai-security',
				'version'       => defined( 'WEBKERNELAI_SECURITY_VERSION' ) ? WEBKERNELAI_SECURITY_VERSION : 'unknown',
				'capabilities'  => [
					'ping',
					'info',
					'security-overview',
					'files',
					'meta-sync',
					'control-config',
					'taxonomy-scan',
					'taxonomy-controls',
					'seo-objects',
					'security-hardening',
					'security-hardening-reset-defaults',
					'security-headers-apply',
					'advanced-security',
					'advanced-security-production-lock',
					'advanced-security-history',
					'advanced-security-rollback',
					'text-controls',
					'cache-clear',
				],
				'collectorMode' => true,
			]
		);
	}

	public function scan_files( WP_REST_Request $request ) {
		$dir_param = $request->get_param( 'dir' );
		$limit     = min( max( absint( $request->get_param( 'limit' ) ), 1 ), 1000 );
		$offset    = max( absint( $request->get_param( 'offset' ) ), 0 );

		$dir_map = [
			'root'    => ABSPATH,
			'plugins' => WP_PLUGIN_DIR,
			'themes'  => get_theme_root(),
		];

		$directory = isset( $dir_map[ $dir_param ] ) ? $dir_map[ $dir_param ] : ABSPATH;

		return rest_ensure_response( WebKernelAI_Security_File_Scanner::scan_directory( $directory, $limit, $offset ) );
	}


	/**
	 * POST /meta-sync
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function meta_sync( WP_REST_Request $request ) {
		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		$items = $request->get_param( 'items' );
		if ( ! is_array( $items ) ) {
			return new WP_Error( 'webkernelai_security_invalid_payload', __( 'items must be an array.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}
		if ( count( $items ) > self::MAX_META_SYNC_ITEMS ) {
			return new WP_Error(
				'webkernelai_security_payload_too_large',
				sprintf(
					/* translators: %d: Maximum number of items allowed in a single meta-sync payload. */
					__( 'Maximum %d items allowed.', 'webkernelai-security' ),
					self::MAX_META_SYNC_ITEMS
				),
				[ 'status' => 413 ]
			);
		}

		$success_count = 0;
		$failed_items  = [];

		foreach ( $items as $index => $item ) {
			if ( ! is_array( $item ) ) {
				$failed_items[] = [ 'index' => $index, 'reason' => 'Invalid item format' ];
				continue;
			}

			$type = isset( $item['type'] ) ? sanitize_text_field( (string) $item['type'] ) : '';
			$id   = isset( $item['id'] ) ? absint( $item['id'] ) : 0;

			if ( ! WebKernelAI_Security_DB::is_valid_object_type( $type ) ) {
				$failed_items[] = [ 'index' => $index, 'reason' => 'Invalid object type' ];
				continue;
			}
			if ( 'homepage' !== $type && $id <= 0 ) {
				$failed_items[] = [ 'index' => $index, 'reason' => 'Invalid object id' ];
				continue;
			}

			if ( WebKernelAI_Security_DB::upsert_meta( $item ) ) {
				++$success_count;
				continue;
			}

			$failed_items[] = [ 'index' => $index, 'reason' => 'Database upsert failed' ];
		}

		return rest_ensure_response(
			[
				'status' => 'synced',
				'count'  => $success_count,
				'failed' => $failed_items,
			]
		);
	}

	/**
	 * GET/POST random page control config.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function control_config( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		if ( 'GET' === $request->get_method() ) {
			return rest_ensure_response(
				[
					'status'   => 'ok',
					'override' => (bool) get_option( WebKernelAI_Security_Options::OVERRIDE_ENABLED, true ),
					'config'   => get_option( WebKernelAI_Security_Options::CONTROL_CONFIG, WebKernelAI_Security_Auth::default_control_config() ),
				]
			);
		}

		$override = $request->get_param( 'override_enabled' );
		if ( null !== $override ) {
			update_option( WebKernelAI_Security_Options::OVERRIDE_ENABLED, (bool) $override );
		}

		$config = $request->get_param( 'config' );
		if ( null !== $config ) {
			if ( ! is_array( $config ) ) {
				return new WP_Error( 'webkernelai_security_invalid_config', __( 'config must be an object.', 'webkernelai-security' ), [ 'status' => 400 ] );
			}
			update_option( WebKernelAI_Security_Options::CONTROL_CONFIG, WebKernelAI_Security_Auth::sanitize_control_config( $config ) );
		}

		return rest_ensure_response(
			[
				'status'   => 'saved',
				'override' => (bool) get_option( WebKernelAI_Security_Options::OVERRIDE_ENABLED, true ),
				'config'   => get_option( WebKernelAI_Security_Options::CONTROL_CONFIG, WebKernelAI_Security_Auth::default_control_config() ),
			]
		);
	}

	/**
	 * GET SEO-capable WordPress objects.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function seo_objects( WP_REST_Request $request ) {
		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		$limit  = min( max( absint( $request->get_param( 'limit' ) ), 1 ), 500 );
		$offset = max( absint( $request->get_param( 'offset' ) ), 0 );

		// Include all public post types (not just 'post' and 'page').
		$post_types = get_post_types( [ 'public' => true ], 'names' );
		$post_types = array_values( array_filter( $post_types, 'post_type_exists' ) );

		$query = new WP_Query(
			[
				'post_type'      => $post_types,
				'post_status'    => [ 'publish', 'private', 'draft' ],
				'posts_per_page' => $limit,
				'offset'         => $offset,
				'orderby'        => 'date',
				'order'          => 'DESC',
				'fields'         => 'ids',
				'no_found_rows'  => false,
			]
		);

		$items = [];
		foreach ( $query->posts as $post_id ) {
			$post_type = get_post_type( $post_id );
			$meta      = WebKernelAI_Security_DB::get_meta( 'post', $post_id );
			$items[]   = [
				'id'              => (int) $post_id,
				'type'            => 'post',
				'post_type'       => $post_type,
				'title'           => get_the_title( $post_id ),
				'url'             => get_permalink( $post_id ),
				'meta_title'      => $meta['meta_title'] ?? '',
				'meta_description'=> $meta['meta_description'] ?? '',
				'canonical'       => $meta['canonical'] ?? '',
				'og_title'        => $meta['og_title'] ?? '',
				'og_description'  => $meta['og_description'] ?? '',
			];
		}

		return rest_ensure_response(
			[
				'success' => true,
				'items'   => $items,
				'total'   => (int) $query->found_posts,
				'limit'   => $limit,
				'offset'  => $offset,
			]
		);
	}

	/**
	 * GET/POST security hardening config (headers + CSP).
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function security_hardening( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		if ( 'GET' === $request->get_method() ) {
			return rest_ensure_response(
				[
					'status' => 'ok',
					'config' => get_option( WebKernelAI_Security_Options::HARDENING_CONFIG, WebKernelAI_Security_Auth::default_security_hardening_config() ),
				]
			);
		}

		$config = $request->get_param( 'config' );
		if ( ! is_array( $config ) ) {
			return new WP_Error( 'webkernelai_security_invalid_hardening_config', __( 'config must be an object.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		$sanitized = WebKernelAI_Security_Auth::sanitize_security_hardening_config( $config );
		update_option( WebKernelAI_Security_Options::HARDENING_CONFIG, $sanitized );

		return rest_ensure_response(
			[
				'status' => 'saved',
				'config' => $sanitized,
			]
		);
	}

	/**
	 * POST reset security hardening to plugin defaults.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function security_hardening_reset_defaults( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		$defaults = WebKernelAI_Security_Auth::default_security_hardening_config();
		update_option( WebKernelAI_Security_Options::HARDENING_CONFIG, $defaults );

		return rest_ensure_response(
			[
				'status' => 'reset',
				'config' => $defaults,
			]
		);
	}

	/**
	 * POST apply security headers only without changing CSP settings.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function security_headers_apply( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		$current = get_option( WebKernelAI_Security_Options::HARDENING_CONFIG, WebKernelAI_Security_Auth::default_security_hardening_config() );
		if ( ! is_array( $current ) ) {
			$current = WebKernelAI_Security_Auth::default_security_hardening_config();
		}

		$updated = [
			'enabled'            => true,
			'header_hsts'        => true,
			'header_nosniff'     => true,
			'header_frame'       => true,
			'header_referrer'    => true,
			'header_permissions' => true,
			'csp_enabled'        => ! empty( $current['csp_enabled'] ),
			'csp_mode'           => ! empty( $current['csp_mode'] ) ? (string) $current['csp_mode'] : 'report-only',
			'csp_policy'         => ! empty( $current['csp_policy'] ) ? (string) $current['csp_policy'] : '',
		];

		$sanitized = WebKernelAI_Security_Auth::sanitize_security_hardening_config( $updated );
		update_option( WebKernelAI_Security_Options::HARDENING_CONFIG, $sanitized );

		return rest_ensure_response(
			[
				'status' => 'saved',
				'config' => $sanitized,
			]
		);
	}

	/**
	 * Receive CSP violation reports.
	 *
	 * Public by design: browsers post CSP reports without custom auth headers.
	 * Data is intentionally not persisted in this lightweight collector plugin.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	public function csp_report( WP_REST_Request $request ) {
		$ct = (string) $request->get_header( 'content-type' );
		if ( '' !== $ct && false === stripos( $ct, 'application/csp-report' ) && false === stripos( $ct, 'application/json' ) ) {
			return new WP_REST_Response( [ 'status' => 'ignored' ], 202 );
		}

		$params = $request->get_json_params();
		if ( ! is_array( $params ) || ( ! isset( $params['csp-report'] ) && ! isset( $params['body'] ) ) ) {
			return new WP_REST_Response( [ 'status' => 'ignored' ], 202 );
		}

		return new WP_REST_Response( [ 'status' => 'received' ], 204 );
	}

	/**
	 * GET discovered public taxonomies.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function taxonomy_scan( WP_REST_Request $request ) {
		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		$objects = get_taxonomies( [ 'public' => true ], 'objects' );
		$items   = [];
		foreach ( $objects as $taxonomy ) {
			if ( ! is_object( $taxonomy ) ) {
				continue;
			}
			$slug = sanitize_key( (string) ( $taxonomy->name ?? '' ) );
			if ( '' === $slug ) {
				continue;
			}
			$items[] = [
				'slug'         => $slug,
				'label'        => (string) ( $taxonomy->label ?? $slug ),
				'public'       => ! empty( $taxonomy->public ),
				'hierarchical' => ! empty( $taxonomy->hierarchical ),
			];
		}

		return rest_ensure_response(
			[
				'status'     => 'ok',
				'taxonomies' => $items,
			]
		);
	}

	/**
	 * GET/POST taxonomy controls config.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function taxonomy_controls( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		if ( 'GET' === $request->get_method() ) {
			return rest_ensure_response(
				[
					'status' => 'ok',
					'config' => get_option( WebKernelAI_Security_Options::TAXONOMY_CONTROLS_CONFIG, WebKernelAI_Security_Auth::default_taxonomy_controls_config() ),
				]
			);
		}

		$config = $request->get_param( 'config' );
		if ( ! is_array( $config ) ) {
			return new WP_Error( 'webkernelai_security_invalid_taxonomy_controls', __( 'config must be an object.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		$sanitized = WebKernelAI_Security_Auth::sanitize_taxonomy_controls_config( $config );
		update_option( WebKernelAI_Security_Options::TAXONOMY_CONTROLS_CONFIG, $sanitized );

		return rest_ensure_response(
			[
				'status' => 'saved',
				'config' => $sanitized,
			]
		);
	}

	/**
	 * GET/POST robots.txt and llms.txt controls.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function text_controls( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		if ( 'GET' === $request->get_method() ) {
			return rest_ensure_response(
				[
					'status' => 'ok',
					'config' => get_option( WebKernelAI_Security_Options::TEXT_CONTROLS_CONFIG, WebKernelAI_Security_Auth::default_text_controls_config() ),
				]
			);
		}

		$config = $request->get_param( 'config' );
		if ( ! is_array( $config ) ) {
			return new WP_Error( 'webkernelai_security_invalid_text_controls', __( 'config must be an object.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		$sanitized = WebKernelAI_Security_Auth::sanitize_text_controls_config( $config );
		update_option( WebKernelAI_Security_Options::TEXT_CONTROLS_CONFIG, $sanitized );

		return rest_ensure_response(
			[
				'status' => 'saved',
				'config' => $sanitized,
			]
		);
	}

	/**
	 * POST /cache-clear
	 * Best-effort purge for known WordPress cache layers/plugins.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function cache_clear( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		$cleared = [];
		$errors  = [];

		// Core object cache.
		if ( function_exists( 'wp_cache_flush' ) ) {
			$result = wp_cache_flush();
			if ( false !== $result ) {
				$cleared[] = 'wordpress-object-cache';
			} else {
				$errors[] = 'wordpress-object-cache';
			}
		}

		// WP Rocket.
		if ( function_exists( 'rocket_clean_domain' ) ) {
			rocket_clean_domain();
			$cleared[] = 'wp-rocket';
		}

		// LiteSpeed Cache.
		if ( function_exists( 'do_action' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- third-party LiteSpeed Cache hook.
			do_action( 'litespeed_purge_all' );
			$cleared[] = 'litespeed-cache';
		}

		// W3 Total Cache.
		if ( function_exists( 'w3tc_flush_all' ) ) {
			w3tc_flush_all();
			$cleared[] = 'w3-total-cache';
		}

		// WP Super Cache.
		if ( function_exists( 'wp_cache_clear_cache' ) ) {
			global $file_prefix;
			wp_cache_clear_cache( $file_prefix );
			$cleared[] = 'wp-super-cache';
		}

		// WP Fastest Cache.
		if ( function_exists( 'do_action' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- third-party WP Fastest Cache hook.
			do_action( 'wpfc_clear_all_cache' );
			$cleared[] = 'wp-fastest-cache';
		}

		// Breeze.
		if ( function_exists( 'do_action' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- third-party Breeze cache hook.
			do_action( 'breeze_clear_all_cache' );
			$cleared[] = 'breeze-cache';
		}

		// SiteGround Optimizer.
		if ( function_exists( 'sg_cachepress_purge_cache' ) ) {
			sg_cachepress_purge_cache();
			$cleared[] = 'siteground-optimizer';
		}

		$cleared = array_values( array_unique( $cleared ) );
		$errors  = array_values( array_unique( $errors ) );

		$message = ! empty( $cleared )
			? 'WordPress cache clear attempted for supported cache layers.'
			: 'No supported cache plugin purge hook was detected. Clear CDN/server cache manually if enabled.';

		return rest_ensure_response(
			[
				'status'        => 'ok',
				'cleared'       => $cleared,
				'errors'        => $errors,
				'manual_action' => 'If CDN/server cache is enabled, clear it from your hosting/CDN panel.',
				'message'       => $message,
			]
		);
	}

	/**
	 * GET/POST advanced security controls.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function advanced_security( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		if ( 'GET' === $request->get_method() ) {
			return rest_ensure_response(
				[
					'status' => 'ok',
					'config' => get_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_CONFIG, WebKernelAI_Security_Auth::default_advanced_security_config() ),
				]
			);
		}

		$config = $request->get_param( 'config' );
		if ( ! is_array( $config ) ) {
			return new WP_Error( 'webkernelai_security_invalid_advanced_security_config', __( 'config must be an object.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		$sanitized = WebKernelAI_Security_Auth::sanitize_advanced_security_config( $config );
		$current   = get_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_CONFIG, WebKernelAI_Security_Auth::default_advanced_security_config() );
		if ( is_array( $current ) ) {
			WebKernelAI_Security_Auth::push_advanced_security_history( $current, 'manual-save-backup' );
		}
		update_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_CONFIG, $sanitized );
		WebKernelAI_Security_Auth::push_advanced_security_history( $sanitized, 'manual-save' );

		return rest_ensure_response(
			[
				'status' => 'saved',
				'config' => $sanitized,
			]
		);
	}

	/**
	 * POST one-click strict production lock profile.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function advanced_security_production_lock( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		$profile = WebKernelAI_Security_Auth::production_lock_security_config();
		$current = get_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_CONFIG, WebKernelAI_Security_Auth::default_advanced_security_config() );
		if ( is_array( $current ) ) {
			WebKernelAI_Security_Auth::push_advanced_security_history( $current, 'production-lock-backup' );
		}
		update_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_CONFIG, $profile );
		WebKernelAI_Security_Auth::push_advanced_security_history( $profile, 'production-lock' );

		return rest_ensure_response(
			[
				'status'  => 'locked',
				'message' => 'Production lock profile applied.',
				'config'  => $profile,
			]
		);
	}

	/**
	 * GET advanced security policy history.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function advanced_security_history( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		return rest_ensure_response(
			[
				'status'  => 'ok',
				'history' => WebKernelAI_Security_Auth::get_advanced_security_history(),
			]
		);
	}

	/**
	 * POST rollback advanced security policy using history_id.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function advanced_security_rollback( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		$history_id = (string) $request->get_param( 'history_id' );
		$config     = WebKernelAI_Security_Auth::rollback_advanced_security_config( $history_id );
		if ( is_wp_error( $config ) ) {
			return $config;
		}

		return rest_ensure_response(
			[
				'status'  => 'rolled-back',
				'config'  => $config,
				'history' => WebKernelAI_Security_Auth::get_advanced_security_history(),
			]
		);
	}

}