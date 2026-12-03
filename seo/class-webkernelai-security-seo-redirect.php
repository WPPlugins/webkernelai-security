<?php
/**
 * Redirect Manager Handler.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // Exit if accessed directly.
}

/**
 * Class WebKernelAI_Security_SEO_Redirect
 *
 * Handles regex-based, wildcard-based, and static page redirection headers.
 */
class WebKernelAI_Security_SEO_Redirect {

	/**
	 * Setup hooks.
	 */
	public static function init() {
		add_action( 'init', [ __CLASS__, 'process_redirects' ], 0 );
	}

	/**
	 * Read compiled redirects and match against the request path.
	 */
	public static function process_redirects() {
		if ( is_admin() ) {
			return;
		}

		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['REQUEST_URI'] ) ) : '';
		$path        = '/' . trim( wp_parse_url( $request_uri, PHP_URL_PATH ), '/' );

		// Load redirect lists from options database
		$redirects = get_option( 'wka_seo_redirects', [] );
		if ( ! is_array( $redirects ) || empty( $redirects ) ) {
			return;
		}

		foreach ( $redirects as $rule ) {
			if ( ! is_array( $rule ) || empty( $rule['source_path'] ) ) {
				continue;
			}

			$status     = isset( $rule['status_code'] ) ? (int) $rule['status_code'] : 301;
			$target_url = isset( $rule['target_url'] ) ? trim( $rule['target_url'] ) : '';

			if ( 410 !== $status && empty( $target_url ) ) {
				continue;
			}

			$match      = false;
			$source_pat = trim( $rule['source_path'] );

			// Regex comparison vs simple literal matching
			if ( ! empty( $rule['is_regex'] ) ) {
				// Ensure correct regex delimiters are present
				$delimiter = '#';
				$escaped   = str_replace( $delimiter, '\\' . $delimiter, $source_pat );
				$pattern   = $delimiter . $escaped . $delimiter . 'i';
				
				if ( @preg_match( $pattern, $path ) ) {
					$match      = true;
					if ( ! empty( $target_url ) ) {
						$target_url = @preg_replace( $pattern, $target_url, $path );
					}
				}
			} else {
				if ( strtolower( $source_pat ) === strtolower( $path ) ) {
					$match = true;
				}
			}

			if ( $match ) {
				// Circular loop protection
				if ( ! empty( $target_url ) && strtolower( $target_url ) === strtolower( $path ) ) {
					continue;
				}

				if ( 410 === $status ) {
					status_header( 410 );
					nocache_headers();
					?>
					<!DOCTYPE html>
					<html lang="en">
					<head>
						<meta charset="utf-8">
						<title>Resource Gone</title>
						<style>
							body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f0f2f5; color: #3c434a; text-align: center; padding: 100px 20px; }
							h1 { font-size: 32px; font-weight: 700; margin-bottom: 10px; }
							p { font-size: 16px; color: #646970; }
							a { color: #2271b1; text-decoration: none; }
							a:hover { color: #135e96; }
						</style>
					</head>
					<body>
						<h1>410 Resource Gone</h1>
						<p>The page you are looking for has been permanently removed.</p>
						<p><a href="<?php echo esc_url( home_url( '/' ) ); ?>">Go to Home</a></p>
					</body>
					</html>
					<?php
					exit;
				}

				// Perform dynamic redirects
				wp_safe_redirect( $target_url, $status );
				exit;
			}
		}
	}
}
