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
			'/redirects',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'redirects' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/schemas',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'schemas' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/infections',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'infections' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/security-scan-v2',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'security_scan_v2' ],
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

		register_rest_route(
			self::NAMESPACE,
			'/security-events',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'security_events' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/file-exposure-audit',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'file_exposure_audit' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/permissions-audit',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'permissions_audit' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/waf-rules',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'waf_rules' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		// ── v2.0 Enterprise Identity & Security Endpoints ─────────────────────

		// Pairing: mutual-auth challenge (no token required — pairing code only).
		register_rest_route(
			self::NAMESPACE,
			'/pair/challenge',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'pairing_challenge' ],
				'permission_callback' => '__return_true', // Protected by pairing code check inside callback.
			]
		);

		// Pairing: complete mutual-auth registration exchange.
		register_rest_route(
			self::NAMESPACE,
			'/pair',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'complete_pairing' ],
				'permission_callback' => '__return_true', // Protected by pairing code + Ed25519 inside callback.
			]
		);

		// Site identity metadata.
		register_rest_route(
			self::NAMESPACE,
			'/identity',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'get_identity' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		// Policy: apply signed policy package (POST) or get current policy metadata (GET).
		register_rest_route(
			self::NAMESPACE,
			'/policy',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'policy' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		// Policy rollback.
		register_rest_route(
			self::NAMESPACE,
			'/policy/rollback',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'policy_rollback' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		// Credential rotation (HMAC secret only — Site ID never changed here).
		register_rest_route(
			self::NAMESPACE,
			'/credentials/rotate',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'credentials_rotate' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		// Force re-registration (regenerates Site ID — explicit admin intent required).
		register_rest_route(
			self::NAMESPACE,
			'/credentials/reregister',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'credentials_reregister' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		// License: apply signed license package (POST) or get current license info (GET).
		register_rest_route(
			self::NAMESPACE,
			'/license',
			[
				'methods'             => [ 'GET', 'POST' ],
				'callback'            => [ $this, 'license' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		// Signed plugin heartbeat push.
		register_rest_route(
			self::NAMESPACE,
			'/heartbeat',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'heartbeat' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		// Audit log with export support.
		register_rest_route(
			self::NAMESPACE,
			'/audit-log',
			[
				'methods'             => 'GET',
				'callback'            => [ $this, 'audit_log' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
				'args'                => [
					'limit'  => [ 'default' => 100, 'sanitize_callback' => 'absint' ],
					'offset' => [ 'default' => 0,   'sanitize_callback' => 'absint' ],
					'format' => [ 'default' => 'json', 'sanitize_callback' => 'sanitize_key' ],
				],
			]
		);

		// Emergency revocation endpoint — accepts a one-time revocation token from dashboard.
		register_rest_route(
			self::NAMESPACE,
			'/revoke',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'revoke_agent' ],
				'permission_callback' => [ $this, 'verify_revoke_permission' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/plugin/update',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'update_plugin' ],
				'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/users',
			[
				[
					'methods'             => 'GET',
					'callback'            => [ $this, 'get_users' ],
					'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
				],
				[
					'methods'             => 'DELETE',
					'callback'            => [ $this, 'delete_user' ],
					'permission_callback' => [ 'WebKernelAI_Security_Auth', 'verify_request' ],
				]
			]
		);

		register_rest_route(
			self::NAMESPACE,
			'/delete-file',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'delete_file' ],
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
		$license_obj = class_exists( 'WebKernelAI_Security_License' ) ? new WebKernelAI_Security_License() : null;
		$license_summary = $license_obj ? $license_obj->get_license_summary() : [ 'tier' => 'free', 'is_expired' => false ];
		$tier = $license_summary['tier'] ?? 'free';
		$is_pro = in_array( strtolower( $tier ), [ 'pro', 'professional', 'enterprise', 'scale' ], true );

		return rest_ensure_response(
			[
				'status'        => 'ok',
				'plugin'        => 'webkernelai-security',
				'version'       => defined( 'WEBKERNELAI_SECURITY_VERSION' ) ? WEBKERNELAI_SECURITY_VERSION : 'unknown',
				'tier'          => $tier,
				'is_pro'        => $is_pro,
				'license'       => $license_summary,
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
					'redirects',
					'schemas',
					'infections',
					'cache-clear',
					'security-scan-v2',
					'update_plugin',
					'license',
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

		$trust_badge_enabled = $request->get_param( 'trust_badge_enabled' );
		if ( null !== $trust_badge_enabled ) {
			update_option( 'webkernelai_trust_badge_enabled', (bool) $trust_badge_enabled );
		}
		$trust_badge_theme = $request->get_param( 'trust_badge_theme' );
		if ( null !== $trust_badge_theme ) {
			update_option( 'webkernelai_trust_badge_theme', sanitize_text_field( $trust_badge_theme ) );
		}
		$trust_badge_variant = $request->get_param( 'trust_badge_variant' );
		if ( null !== $trust_badge_variant ) {
			update_option( 'webkernelai_trust_badge_variant', sanitize_text_field( $trust_badge_variant ) );
		}
		$trust_badge_position = $request->get_param( 'trust_badge_position' );
		if ( null !== $trust_badge_position ) {
			update_option( 'webkernelai_trust_badge_position', sanitize_text_field( $trust_badge_position ) );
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
	 * GET/POST dynamic redirects configs.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function redirects( WP_REST_Request $request ) {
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
					'status'    => 'ok',
					'redirects' => get_option( 'wka_seo_redirects', [] ),
				]
			);
		}

		$rules = $request->get_param( 'redirects' );
		if ( ! is_array( $rules ) ) {
			return new WP_Error( 'webkernelai_security_invalid_redirects', __( 'redirects must be an array.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		// Sanitize rules list
		$sanitized = [];
		foreach ( $rules as $rule ) {
			if ( ! is_array( $rule ) || empty( $rule['source_path'] ) || empty( $rule['target_url'] ) ) {
				continue;
			}
			$sanitized[] = [
				'source_path' => sanitize_text_field( $rule['source_path'] ),
				'target_url'  => sanitize_text_field( $rule['target_url'] ),
				'status_code' => isset( $rule['status_code'] ) ? (int) $rule['status_code'] : 301,
				'is_regex'    => ! empty( $rule['is_regex'] ),
			];
		}

		update_option( 'wka_seo_redirects', $sanitized );

		return rest_ensure_response(
			[
				'status'    => 'saved',
				'redirects' => $sanitized,
			]
		);
	}

	/**
	 * GET/POST JSON-LD schemas configs.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function schemas( WP_REST_Request $request ) {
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
					'status'  => 'ok',
					'schemas' => get_option( 'wka_seo_schemas', [] ),
				]
			);
		}

		$schemas = $request->get_param( 'schemas' );
		if ( ! is_array( $schemas ) ) {
			return new WP_Error( 'webkernelai_security_invalid_schemas', __( 'schemas must be an array.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		// Sanitize schemas payload
		$sanitized = [];
		foreach ( $schemas as $schema ) {
			if ( ! is_array( $schema ) || empty( $schema['condition'] ) || empty( $schema['payload'] ) ) {
				continue;
			}
			$sanitized[] = [
				'condition' => sanitize_text_field( $schema['condition'] ),
				'payload'   => (array) $schema['payload'], // Payload must contain clean arrays
			];
		}

		update_option( 'wka_seo_schemas', $sanitized );

		return rest_ensure_response(
			[
				'status'  => 'saved',
				'schemas' => $sanitized,
			]
		);
	}

	/**
	 * GET /infections
	 * Run recursive malware signature scan.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function infections( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		$results = WebKernelAI_Security_File_Scanner::scan_for_infections( ABSPATH );

		return rest_ensure_response(
			[
				'status'     => 'ok',
				'scanned'    => $results['scanned'],
				'infections' => $results['infections'],
				'error'      => isset( $results['error'] ) ? $results['error'] : null,
			]
		);
	}

	/**
	 * POST /security-scan-v2
	 * Run recursive multi-stage malware and metadata collection scan.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function security_scan_v2( WP_REST_Request $request ) {
		$endpoint_check = WebKernelAI_Security_Auth::verify_endpoint_access( $request );
		if ( is_wp_error( $endpoint_check ) ) {
			return $endpoint_check;
		}

		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		// WP REST API with Content-Type: application/json sends params in the body.
		// get_param() reads them but only after WP has decoded the body, which requires
		// the route to be registered with 'args'. As a safe fallback, decode explicitly.
		$body_raw = $request->get_body();
		$body     = json_decode( $body_raw, true );
		if ( ! is_array( $body ) ) {
			$body = [];
		}

		$limit           = min( max( absint( $body['limit'] ?? $request->get_param( 'limit' ) ?? 200 ), 1 ), 1000 );
		$offset          = max( absint( $body['offset'] ?? $request->get_param( 'offset' ) ?? 0 ), 0 );
		$scan_id         = sanitize_text_field( (string) ( $body['scan_id'] ?? $request->get_param( 'scan_id' ) ?? '' ) );
		$mode            = sanitize_text_field( (string) ( $body['mode'] ?? $request->get_param( 'mode' ) ?? 'full' ) );
		$known_checksums = $body['known_checksums'] ?? $request->get_param( 'known_checksums' );

		if ( ! is_array( $known_checksums ) ) {
			$known_checksums = [];
		}

		$results = WebKernelAI_Security_File_Scanner::scan_directory(
			ABSPATH,
			$limit,
			$offset,
			$scan_id,
			$mode,
			$known_checksums
		);

		return rest_ensure_response( $results );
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

	/**
	 * GET/POST local security event telemetry logs.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function security_events( WP_REST_Request $request ) {
		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		if ( 'GET' === $request->get_method() ) {
			$limit  = min( max( absint( $request->get_param( 'limit' ) ), 1 ), 500 );
			$events = WebKernelAI_Security_DB::get_unsynced_events( $limit );
			return rest_ensure_response(
				[
					'status' => 'ok',
					'events' => $events,
				]
			);
		}

		$ids = $request->get_param( 'ids' );
		if ( ! is_array( $ids ) ) {
			return new WP_Error( 'invalid_ids', __( 'ids must be an array of event IDs.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		WebKernelAI_Security_DB::mark_events_synced( $ids );
		WebKernelAI_Security_DB::prune_old_events( 30 ); // Auto-prune synced events older than 30 days.

		return rest_ensure_response(
			[
				'status' => 'synced',
				'count'  => count( $ids ),
			]
		);
	}

	/**
	 * GET/POST sensitive files HTTP exposure verification and protection rules.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function file_exposure_audit( WP_REST_Request $request ) {
		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		if ( 'GET' === $request->get_method() ) {
			$exposed = WebKernelAI_Security_Features::check_sensitive_files();
			$enabled = false;
			$htaccess_file = ABSPATH . '.htaccess';
			if ( file_exists( $htaccess_file ) ) {
				$content = file_get_contents( $htaccess_file );
				if ( false !== strpos( $content, '# BEGIN WebKernelAI Sensitive Files Security' ) ) {
					$enabled = true;
				}
			}

			return rest_ensure_response(
				[
					'status'  => 'ok',
					'exposed' => $exposed,
					'enabled' => $enabled,
				]
			);
		}

		$enable = (bool) $request->get_param( 'enable' );
		$success = WebKernelAI_Security_Features::write_htaccess_protection( $enable );

		return rest_ensure_response(
			[
				'status'  => $success ? 'saved' : 'error',
				'enabled' => $enable,
			]
		);
	}

	/**
	 * GET critical file permission audit results.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function permissions_audit( WP_REST_Request $request ) {
		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		$findings = WebKernelAI_Security_Features::run_permissions_audit();

		return rest_ensure_response(
			[
				'status'   => 'ok',
				'findings' => $findings,
			]
		);
	}

	/**
	 * GET/POST WAF rules configuration.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function waf_rules( WP_REST_Request $request ) {
		$origin_check = WebKernelAI_Security_Auth::verify_origin( $request );
		if ( is_wp_error( $origin_check ) ) {
			return $origin_check;
		}

		if ( 'GET' === $request->get_method() ) {
			return rest_ensure_response(
				[
					'status' => 'ok',
					'rules'  => get_option( 'webkernelai_security_waf_rules', WebKernelAI_Security_WAF::default_rules() ),
				]
			);
		}

		$rules = $request->get_param( 'rules' );
		if ( null !== $rules ) {
			if ( ! is_array( $rules ) ) {
				return new WP_Error( 'webkernelai_security_invalid_rules', __( 'rules must be an array.', 'webkernelai-security' ), [ 'status' => 400 ] );
			}
			update_option( 'webkernelai_security_waf_rules', $rules );
		}

		return rest_ensure_response(
			[
				'status' => 'saved',
				'rules'  => get_option( 'webkernelai_security_waf_rules', WebKernelAI_Security_WAF::default_rules() ),
			]
		);
	}

	// ═══════════════════════════════════════════════════════════════════════
	// v2.0 Enterprise Endpoint Callbacks
	// ═══════════════════════════════════════════════════════════════════════

	/**
	 * GET /pair/challenge — Generate a mutual-auth pairing challenge.
	 * Protected by pairing code in query parameter.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function pairing_challenge( WP_REST_Request $request ) {
		$code = sanitize_text_field( (string) ( $request->get_header( 'X-WebKernelAI-Pairing-Code' ) ?: $request->get_param( 'pairing_code' ) ) );
		if ( '' === $code || ! WebKernelAI_Security_Identity::consume_pairing_code( $code ) ) {
			return new WP_Error( 'wk_invalid_pairing_code', __( 'Invalid or expired pairing code.', 'webkernelai-security' ), [ 'status' => 403 ] );
		}
		// Re-generate a fresh code since we just consumed it (challenge needs a new code to protect the /pair completion).
		$new_code  = WebKernelAI_Security_Identity::generate_pairing_code();
		$challenge = WebKernelAI_Security_Identity::generate_pairing_challenge();
		return rest_ensure_response( [
			'status'        => 'challenge_issued',
			'challenge'     => $challenge,
			'pairing_code'  => $new_code,
		] );
	}

	/**
	 * POST /pair — Complete mutual-auth registration.
	 * Accepts: pairing_code, hmac_secret_hex, ed25519_pubkey_hex, signature_hex, registration_json.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function complete_pairing( WP_REST_Request $request ) {
		$body             = json_decode( $request->get_body(), true );
		$code             = sanitize_text_field( (string) ( $body['pairing_code'] ?? $request->get_param( 'pairing_code' ) ) );
		$hmac_secret_hex  = sanitize_text_field( (string) ( $body['hmac_secret_hex'] ?? $request->get_param( 'hmac_secret_hex' ) ) );
		$ed25519_hex      = sanitize_text_field( (string) ( $body['ed25519_pubkey_hex'] ?? $request->get_param( 'ed25519_pubkey_hex' ) ) );
		$signature_hex    = sanitize_text_field( (string) ( $body['signature_hex'] ?? $request->get_param( 'signature_hex' ) ) );
		$registration_json = (string) ( $body['registration_json'] ?? '' );

		if ( '' === $code || ! WebKernelAI_Security_Identity::consume_pairing_code( $code ) ) {
			return new WP_Error( 'wk_invalid_pairing_code', __( 'Invalid or expired pairing code.', 'webkernelai-security' ), [ 'status' => 403 ] );
		}

		$result = WebKernelAI_Security_Identity::complete_registration( $hmac_secret_hex, $ed25519_hex, $signature_hex, $registration_json );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return rest_ensure_response( [
			'status'  => 'registered',
			'site_id' => WebKernelAI_Security_Identity::get_site_id(),
		] );
	}

	/**
	 * Permission callback for emergency revocation endpoint.
	 *
	 * Requires valid Ed25519 signature from WebKernelAI dashboard control plane.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return true|WP_Error
	 */
	public function verify_revoke_permission( WP_REST_Request $request ) {
		$pub_key_hex = (string) get_option( WebKernelAI_Security_Options::CONTROL_PLANE_PUBLIC_KEY, '' );
		$revoke_sig  = (string) $request->get_header( 'X-WebKernelAI-Revoke-Signature' );

		if ( '' === $pub_key_hex || ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			return new WP_Error(
				'wk_revoke_unavailable',
				__( 'Revocation requires Ed25519 public key to be configured.', 'webkernelai-security' ),
				[ 'status' => 503 ]
			);
		}

		if ( '' === $revoke_sig ) {
			return new WP_Error(
				'wk_missing_revoke_sig',
				__( 'Missing revocation signature header.', 'webkernelai-security' ),
				[ 'status' => 401 ]
			);
		}

		$site_id = WebKernelAI_Security_Identity::get_site_id();
		$body    = $request->get_body();
		$pub_bin = @hex2bin( trim( $pub_key_hex ) );
		$sig_bin = @hex2bin( trim( $revoke_sig ) );

		if ( ! $pub_bin || ! $sig_bin ) {
			return new WP_Error(
				'wk_revoke_bad_sig',
				__( 'Invalid revocation signature format.', 'webkernelai-security' ),
				[ 'status' => 400 ]
			);
		}

		$canonical = 'REVOKE:' . $site_id . ':' . $body;
		$verified  = @sodium_crypto_sign_verify_detached( $sig_bin, $canonical, $pub_bin );

		if ( ! $verified ) {
			WebKernelAI_Security_DB::log_event( 'revocation_attempt_failed', 'critical', [ 'reason' => 'invalid_signature' ] );
			return new WP_Error(
				'wk_revoke_invalid_sig',
				__( 'Revocation signature invalid.', 'webkernelai-security' ),
				[ 'status' => 403 ]
			);
		}

		return true;
	}

	/**
	 * GET /identity — Return site identity metadata.
	 *
	 * @return WP_REST_Response
	 */
	public function get_identity() {
		$summary = WebKernelAI_Security_Identity::get_identity_summary();
		$policy  = class_exists( 'WebKernelAI_Security_Policy' ) ? WebKernelAI_Security_Policy::get_policy_summary() : [];
		$license_obj = class_exists( 'WebKernelAI_Security_License' ) ? new WebKernelAI_Security_License() : null;
		$license = $license_obj ? $license_obj->get_license_summary() : [];

		return rest_ensure_response( [
			'identity' => $summary,
			'policy'   => $policy,
			'license'  => $license,
		] );
	}

	/**
	 * GET /policy — Return policy summary.
	 * POST /policy — Accept and apply a signed policy package.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function policy( WP_REST_Request $request ) {
		if ( 'GET' === $request->get_method() ) {
			return rest_ensure_response( [
				'status'  => 'ok',
				'policy'  => class_exists( 'WebKernelAI_Security_Policy' ) ? WebKernelAI_Security_Policy::get_policy_summary() : [],
			] );
		}

		if ( ! class_exists( 'WebKernelAI_Security_Policy' ) ) {
			return new WP_Error( 'wk_policy_unavailable', __( 'Policy manager not available.', 'webkernelai-security' ), [ 'status' => 503 ] );
		}

		$body = json_decode( $request->get_body(), true );
		if ( ! is_array( $body ) ) {
			return new WP_Error( 'wk_policy_invalid_json', __( 'Invalid policy package JSON.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		$result = WebKernelAI_Security_Policy::apply_package( $body );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return rest_ensure_response( [
			'status'         => 'applied',
			'policy_version' => get_option( WebKernelAI_Security_Options::CURRENT_POLICY_VERSION, '' ),
		] );
	}

	/**
	 * POST /policy/rollback — Rollback to previous or factory-default policy.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function policy_rollback( WP_REST_Request $request ) {
		if ( ! class_exists( 'WebKernelAI_Security_Policy' ) ) {
			return new WP_Error( 'wk_policy_unavailable', __( 'Policy manager not available.', 'webkernelai-security' ), [ 'status' => 503 ] );
		}
		$to     = sanitize_key( (string) $request->get_param( 'to' ) );
		$to     = in_array( $to, [ 'previous', 'factory' ], true ) ? $to : 'previous';
		$result = WebKernelAI_Security_Policy::rollback( $to );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return rest_ensure_response( [ 'status' => 'rolled_back', 'to' => $to ] );
	}

	/**
	 * POST /credentials/rotate — Rotate HMAC secret only. Site ID is never changed.
	 *
	 * @return WP_REST_Response
	 */
	public function credentials_rotate() {
		$rotation = WebKernelAI_Security_Identity::rotate_credentials( 'dashboard' );
		return rest_ensure_response( [
			'status'          => 'rotated',
			'new_fingerprint' => $rotation['new_fingerprint'],
		] );
	}

	/**
	 * POST /credentials/reregister — Force complete re-registration (regenerates Site ID).
	 * Requires explicit confirmation flag.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function credentials_reregister( WP_REST_Request $request ) {
		$confirm = (bool) $request->get_param( 'confirm_reregister' );
		if ( ! $confirm ) {
			return new WP_Error( 'wk_reregister_not_confirmed', __( 'Force re-registration requires confirm_reregister=true.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}
		$new_site_id = WebKernelAI_Security_Identity::force_reregister( 'dashboard' );
		return rest_ensure_response( [
			'status'      => 'reregistered',
			'new_site_id' => $new_site_id,
		] );
	}

	/**
	 * GET /license — Return license summary.
	 * POST /license — Accept and apply a signed license package.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function license( WP_REST_Request $request ) {
		if ( ! class_exists( 'WebKernelAI_Security_License' ) ) {
			return rest_ensure_response( [ 'status' => 'no_license', 'tier' => 'free' ] );
		}
		$license_obj = new WebKernelAI_Security_License();
		if ( 'GET' === $request->get_method() ) {
			return rest_ensure_response( $license_obj->get_license_summary() );
		}
		$body = json_decode( $request->get_body(), true );
		if ( ! is_array( $body ) ) {
			return new WP_Error( 'wk_license_invalid_json', __( 'Invalid license package JSON.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}
		$result = $license_obj->apply_license( $body );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return rest_ensure_response( [ 'status' => 'license_applied', 'tier' => $license_obj->get_active_tier() ] );
	}

	/**
	 * POST /heartbeat — Receive and store heartbeat from dashboard acknowledgment, or return signed heartbeat.
	 *
	 * @return WP_REST_Response
	 */
	public function heartbeat() {
		if ( ! class_exists( 'WebKernelAI_Security_Heartbeat' ) ) {
			return rest_ensure_response( [ 'status' => 'ok', 'time' => current_time( 'c' ) ] );
		}
		$heartbeat = new WebKernelAI_Security_Heartbeat();
		$payload = $heartbeat->get_signed_heartbeat();
		$heartbeat->record_sent();
		return rest_ensure_response( $payload );
	}

	/**
	 * GET /audit-log — Return security audit events.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	public function audit_log( WP_REST_Request $request ) {
		$limit  = (int) $request->get_param( 'limit' );
		$offset = (int) $request->get_param( 'offset' );
		$events = WebKernelAI_Security_DB::get_events( $limit, $offset );
		return rest_ensure_response( [
			'status' => 'ok',
			'total'  => count( $events ),
			'events' => $events,
		] );
	}

	/**
	 * POST /revoke — Emergency agent revocation.
	 * Verified by Ed25519 signature + revocation token from dashboard.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function revoke_agent( WP_REST_Request $request ) {
		$pub_key_hex   = (string) get_option( WebKernelAI_Security_Options::CONTROL_PLANE_PUBLIC_KEY, '' );
		$revoke_sig    = (string) $request->get_header( 'X-WebKernelAI-Revoke-Signature' );
		$body          = json_decode( $request->get_body(), true );
		$revoke_reason = sanitize_text_field( (string) ( $body['reason'] ?? $request->get_param( 'reason' ) ) );

		if ( '' === $pub_key_hex || ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			return new WP_Error( 'wk_revoke_unavailable', __( 'Revocation requires Ed25519 public key to be configured.', 'webkernelai-security' ), [ 'status' => 503 ] );
		}

		$site_id = WebKernelAI_Security_Identity::get_site_id();
		$body    = $request->get_body();
		$pub_bin = @hex2bin( trim( $pub_key_hex ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$sig_bin = @hex2bin( trim( $revoke_sig ) );  // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged

		if ( ! $pub_bin || ! $sig_bin ) {
			return new WP_Error( 'wk_revoke_bad_sig', __( 'Invalid revocation signature format.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		$canonical = 'REVOKE:' . $site_id . ':' . $body;
		$verified  = @sodium_crypto_sign_verify_detached( $sig_bin, $canonical, $pub_bin ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! $verified ) {
			WebKernelAI_Security_DB::log_event( 'revocation_attempt_failed', 'critical', [ 'reason' => 'invalid_signature' ] );
			return new WP_Error( 'wk_revoke_invalid_sig', __( 'Revocation signature invalid.', 'webkernelai-security' ), [ 'status' => 403 ] );
		}

		$action = sanitize_key( (string) ( json_decode( $body, true )['action'] ?? 'revoke' ) );
		$status = in_array( $action, [ 'revoke', 'suspend' ], true ) ? $action . 'd' : 'revoked';
		update_option( WebKernelAI_Security_Options::REVOCATION_STATUS, 'revoked' === $status ? 'revoked' : 'suspended' );

		WebKernelAI_Security_DB::log_event(
			'agent_revoked',
			'critical',
			[ 'action' => $action, 'reason' => $revoke_reason, 'site_id' => $site_id ]
		);

		return rest_ensure_response( [ 'status' => $status, 'site_id' => $site_id ] );
	}

	/**
	 * Remote self-update trigger.
	 *
	 * Downloads the latest plugin zip from the provided URL, upgrades itself, and reactivates.
	 */
	public function update_plugin( WP_REST_Request $request ) {
		$download_url = esc_url_raw( $request->get_param( 'download_url' ) );
		if ( empty( $download_url ) ) {
			return new WP_Error( 'wka_missing_download_url', __( 'Missing or invalid download URL', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		$parsed = wp_parse_url( $download_url );
		if ( empty( $parsed['scheme'] ) || 'https' !== strtolower( $parsed['scheme'] ) ) {
			return new WP_Error( 'wka_insecure_url', __( 'Plugin upgrade package must be served over secure HTTPS.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		$allowed_hosts = [ 'webkernelai.com', 'backend.webkernelai.com', 'downloads.webkernelai.com', 'downloads.wordpress.org' ];
		$host          = strtolower( trim( (string) ( $parsed['host'] ?? '' ) ) );
		if ( ! in_array( $host, $allowed_hosts, true ) ) {
			return new WP_Error( 'wka_unauthorized_host', __( 'Plugin upgrade packages may only be downloaded from official WebKernelAI or WordPress.org infrastructure.', 'webkernelai-security' ), [ 'status' => 403 ] );
		}

		// Ensure WordPress filesystem and upgrader classes are available
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		require_once ABSPATH . 'wp-admin/includes/class-automatic-upgrader-skin.php';
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		require_once ABSPATH . 'wp-admin/includes/file.php';

		$skin = new Automatic_Upgrader_Skin();
		$upgrader = new Plugin_Upgrader( $skin );

		// The plugin slug inside WP plugins directory
		$plugin_slug = 'webkernelai-security/webkernelai-security.php';

		// Deactivate temporarily to avoid file locks
		deactivate_plugins( $plugin_slug );

		// Inject the download URL into the update transient so that Plugin_Upgrader knows where to download it from
		$current = get_site_transient( 'update_plugins' );
		if ( ! is_object( $current ) ) {
			$current = new stdClass();
		}
		if ( ! isset( $current->response ) || ! is_array( $current->response ) ) {
			$current->response = [];
		}
		$current->response[ $plugin_slug ] = (object) [
			'slug'        => 'webkernelai-security',
			'plugin'      => $plugin_slug,
			'new_version' => '9.9.9', // Force higher version to trigger upgrade
			'package'     => $download_url,
		];
		set_site_transient( 'update_plugins', $current );

		// Execute update
		$result = $upgrader->upgrade( $plugin_slug );

		// Clean up the temporary transient injection
		$current = get_site_transient( 'update_plugins' );
		if ( is_object( $current ) && isset( $current->response[ $plugin_slug ] ) ) {
			unset( $current->response[ $plugin_slug ] );
			set_site_transient( 'update_plugins', $current );
		}

		if ( is_wp_error( $result ) ) {
			activate_plugin( $plugin_slug );
			return $result;
		}

		if ( ! $result ) {
			activate_plugin( $plugin_slug );
			return new WP_Error( 'wka_upgrade_failed', __( 'Plugin upgrade failed.', 'webkernelai-security' ), [ 'status' => 500 ] );
		}

		// Reactivate upgraded plugin
		activate_plugin( $plugin_slug );

		return rest_ensure_response( [
			'success' => true,
			'message' => __( 'Plugin updated and reactivated successfully.', 'webkernelai-security' ),
		] );
	}

	/**
	 * List WordPress users.
	 */
	public function get_users( WP_REST_Request $request ) {
		$users = get_users();
		$list = [];
		foreach ( $users as $u ) {
			$list[] = [
				'id'         => $u->ID,
				'login'      => $u->user_login,
				'email'      => $u->user_email,
				'roles'      => $u->roles,
				'registered' => $u->user_registered,
			];
		}
		return rest_ensure_response( [ 'success' => true, 'users' => $list ] );
	}

	/**
	 * Remote delete user request callback.
	 */
	public function delete_user( WP_REST_Request $request ) {
		$id = $request->get_param( 'id' );
		if ( empty( $id ) ) {
			return new WP_Error( 'wka_missing_id', __( 'Missing user ID', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		require_once ABSPATH . 'wp-admin/includes/user.php';

		$current_user_id = get_current_user_id();
		if ( (int) $id === $current_user_id ) {
			return new WP_Error( 'wka_self_delete', __( 'Cannot delete the currently logged-in user context.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		// Safety check: block if there is only 1 user left on the site
		$user_count  = count_users();
		$total_users = $user_count['total_users'] ?? 0;
		if ( $total_users <= 1 ) {
			return new WP_Error( 'wka_delete_last_user', __( 'Cannot delete the only remaining user on the site.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		// Safety check: block deletion of the first registered user (primary admin/creator)
		$first_user_query = get_users( [
			'orderby' => 'user_registered',
			'order'   => 'ASC',
			'number'  => 1,
		] );
		if ( ! empty( $first_user_query ) ) {
			$first_user = $first_user_query[0];
			if ( (int) $id === (int) $first_user->ID ) {
				return new WP_Error( 'wka_delete_first_user', __( 'Cannot delete the first registered user (primary administrator) of the site.', 'webkernelai-security' ), [ 'status' => 400 ] );
			}
		}

		$deleted = wp_delete_user( (int) $id );
		if ( ! $deleted ) {
			return new WP_Error( 'wka_delete_failed', __( 'Failed to delete user.', 'webkernelai-security' ), [ 'status' => 500 ] );
		}

		return rest_ensure_response( [ 'success' => true, 'message' => __( 'User deleted successfully.', 'webkernelai-security' ) ] );
	}

	/**
	 * POST /delete-file — Securely delete a sensitive file (e.g., readme.html, license.txt, wp-config-sample.php).
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function delete_file( WP_REST_Request $request ) {
		$file_key = sanitize_text_field( wp_unslash( $request->get_param( 'fileKey' ) ? $request->get_param( 'fileKey' ) : $request->get_param( 'file_key' ) ) );
		$allowed = [
			'readme.html'          => ABSPATH . 'readme.html',
			'readme.txt'           => ABSPATH . 'readme.txt',
			'license.txt'          => ABSPATH . 'license.txt',
			'wp-config-sample.php' => ABSPATH . 'wp-config-sample.php',
		];

		if ( ! isset( $allowed[ $file_key ] ) ) {
			return new WP_Error( 'wk_invalid_file', __( 'Invalid or unauthorized file deletion target.', 'webkernelai-security' ), [ 'status' => 400 ] );
		}

		$filepath = $allowed[ $file_key ];
		if ( ! file_exists( $filepath ) ) {
			return new WP_Error( 'wk_file_not_found', __( 'File does not exist.', 'webkernelai-security' ), [ 'status' => 404 ] );
		}

		if ( ! wp_delete_file( $filepath ) ) {
			return new WP_Error( 'wk_delete_file_failed', __( 'Failed to delete the file. Check permissions.', 'webkernelai-security' ), [ 'status' => 500 ] );
		}

		return rest_ensure_response( [ 'success' => true, 'message' => sprintf( '%s has been deleted successfully for security hardening.', $file_key ) ] );
	}

}