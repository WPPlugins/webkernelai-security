<?php
/**
 * Origin Shield & Uploads Execution Hardening Engine.
 *
 * Prevents direct origin IP attacks and blocks malicious script execution:
 * 1. Generates and manages Cloudflare / Reverse Proxy origin secret verification.
 * 2. Blocks execution of PHP and executable scripts inside /wp-content/uploads/ and /assets/.
 * 3. Enforces Nginx / Apache hardening snippets for direct-IP dropping (HTTP 444 / 403).
 *
 * @package WebKernelAI_Security_Pro
 * @since   2.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_Origin_Shield {

	public const OPTION_SECRET_HEADER = 'webkernelai_origin_secret_header';
	public const OPTION_SECRET_VALUE  = 'webkernelai_origin_secret_val';
	public const OPTION_BLOCK_UPLOADS = 'webkernelai_block_php_uploads';

	/**
	 * Initialize Origin Shield hooks.
	 */
	public static function init() {
		// Early execution check for PHP files in upload/asset directories
		add_action( 'init', [ __CLASS__, 'guard_script_execution' ], 0 );

		// Check origin secret header if configured
		add_action( 'plugins_loaded', [ __CLASS__, 'evaluate_origin_header' ], 0 );
	}

	/**
	 * Guard against executing PHP files inside uploads and static asset folders.
	 * Even if an attacker drops accesson.php, this halts execution immediately.
	 */
	public static function guard_script_execution() {
		$block_enabled = get_option( self::OPTION_BLOCK_UPLOADS, '1' );
		if ( '1' !== $block_enabled ) {
			return;
		}

		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		if ( empty( $request_uri ) ) {
			return;
		}

		// Normalize path
		$clean_uri = strtolower( strtok( $request_uri, '?' ) );

		// Block direct invocation of .php or executable scripts inside uploads, images, or assets
		$is_suspicious_location = preg_match( '#/(uploads|assets|images|cache|cgi-bin)/.*?\.(php|phtml|php3|php4|php5|php7|phps|sh|pl|cgi|py)#i', $clean_uri );

		if ( $is_suspicious_location ) {
			// Log security event
			if ( class_exists( 'WebKernelAI_Security_DB' ) ) {
				WebKernelAI_Security_DB::log_event(
					'blocked_script_execution',
					'critical',
					[
						'uri'        => $clean_uri,
						'ip'         => sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0' ) ),
						'user_agent' => sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) ),
					]
				);
			}

			// Drop connection immediately
			status_header( 403 );
			nocache_headers();
			exit( 'Forbidden: Direct script execution in static directories is blocked by WebKernelAI Origin Shield.' );
		}
	}

	/**
	 * Verify the Cloudflare Origin Verification Header if configured.
	 */
	public static function evaluate_origin_header() {
		$expected_val = get_option( self::OPTION_SECRET_VALUE, '' );
		if ( empty( $expected_val ) ) {
			return;
		}

		$header_name = get_option( self::OPTION_SECRET_HEADER, 'X-Origin-Verify' );
		// Convert header name to PHP $_SERVER format (e.g. HTTP_X_ORIGIN_VERIFY)
		$server_key = 'HTTP_' . strtoupper( str_replace( '-', '_', $header_name ) );

		$incoming_val = isset( $_SERVER[ $server_key ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $server_key ] ) ) : '';

		// If header does not match, request bypassed Cloudflare / CDN proxy
		if ( ! hash_equals( (string) $expected_val, (string) $incoming_val ) ) {
			status_header( 403 );
			exit( 'Forbidden: Direct origin access prohibited. Access through authorized CDN proxy.' );
		}
	}

	/**
	 * Generate an .htaccess execution block rule for Apache/LiteSpeed inside /wp-content/uploads/
	 *
	 * @return bool True if created/updated successfully.
	 */
	public static function install_uploads_htaccess(): bool {
		$upload_dir = wp_upload_dir();
		$base_dir   = $upload_dir['basedir'] ?? '';

		if ( empty( $base_dir ) || ! is_dir( $base_dir ) ) {
			return false;
		}
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		WP_Filesystem();
		global $wp_filesystem;
		if ( ! $wp_filesystem || ! $wp_filesystem->is_writable( $base_dir ) ) {
			return false;
		}

		$htaccess_file = trailingslashit( $base_dir ) . '.htaccess';
		$rule_content  = "# BEGIN WebKernelAI Pro Origin Shield\n"
			. "<FilesMatch \"(?i)\\.(php|phtml|php3|php4|php5|php7|phps|sh|pl|cgi|py)$\">\n"
			. "    Order Deny,Allow\n"
			. "    Deny from all\n"
			. "</FilesMatch>\n"
			. '# END WebKernelAI Pro Origin Shield';

		// Read existing or append
		if ( file_exists( $htaccess_file ) ) {
			$existing = file_get_contents( $htaccess_file );
			if ( false !== strpos( $existing, 'WebKernelAI Pro Origin Shield' ) ) {
				return true; // Already installed
			}
			$rule_content = $existing . "\n\n" . $rule_content;
		}

		return (bool) file_put_contents( $htaccess_file, $rule_content );
	}

	/**
	 * Generate Nginx server configuration instructions for the dashboard.
	 *
	 * @return string
	 */
	public static function get_nginx_hardening_snippet(): string {
		return "# Disallow PHP execution in static asset & upload folders\n"
			. "location ~* /(?:uploads|files|assets|images)/.*\\.php$ {\n"
			. "    deny all;\n"
			. "    return 404;\n"
			. "}\n\n"
			. "# Drop direct IP connections (catch-all default server)\n"
			. "server {\n"
			. "    listen 80 default_server;\n"
			. "    listen 443 ssl http2 default_server;\n"
			. "    server_name _;\n"
			. "    return 444;\n"
			. '}';
	}
}
