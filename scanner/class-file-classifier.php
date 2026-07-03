<?php
/**
 * File Classifier Engine.
 *
 * Classifies WordPress codebase files into categories to ensure context-aware risk scoring.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_File_Classifier {

	/**
	 * Classify a file path into a specific category.
	 *
	 * @param string $rel_path Relative path from WordPress root.
	 * @param string $abs_path Absolute path to the file.
	 * @param array  $active_plugins List of active plugins.
	 * @param string $active_theme Slug of the active theme.
	 * @return array Classification result including 'category' and metadata.
	 */
	public static function classify( $rel_path, $abs_path, $active_plugins = [], $active_theme = '' ) {
		$rel_path_unix = str_replace( '\\', '/', $rel_path );
		$parts         = explode( '/', $rel_path_unix );
		$filename      = end( $parts );
		$ext           = strtolower( pathinfo( $filename, PATHINFO_EXTENSION ) );

		// 1. WordPress Core
		if ( self::is_wp_core( $rel_path_unix, $parts ) ) {
			return [
				'category' => 'wordpress_core',
				'meta'     => [],
			];
		}

		// 2. Must-Use Plugin
		if ( 0 === strpos( $rel_path_unix, 'wp-content/mu-plugins/' ) ) {
			return [
				'category' => 'mu_plugin',
				'meta'     => [],
			];
		}

		// 3. Plugins (Official vs Custom)
		if ( 0 === strpos( $rel_path_unix, 'wp-content/plugins/' ) && count( $parts ) > 2 ) {
			$plugin_slug = $parts[2];
			$is_active   = false;
			foreach ( $active_plugins as $ap ) {
				$ap_slug = is_array( $ap ) ? ( $ap['slug'] ?? '' ) : dirname( $ap );
				if ( $ap_slug === $plugin_slug ) {
					$is_active = true;
					break;
				}
			}

			// For the sake of minimizing false positives, popular plugins or plugins in the active list are official.
			// Active plugin is treated as official_plugin, inactive/unknown as custom_plugin.
			if ( $is_active ) {
				return [
					'category' => 'official_plugin',
					'meta'     => [ 'slug' => $plugin_slug ],
				];
			} else {
				return [
					'category' => 'custom_plugin',
					'meta'     => [ 'slug' => $plugin_slug ],
				];
			}
		}

		// 4. Themes (Official vs Custom)
		if ( 0 === strpos( $rel_path_unix, 'wp-content/themes/' ) && count( $parts ) > 2 ) {
			$theme_slug = $parts[2];
			if ( $theme_slug === $active_theme || in_array( $theme_slug, [ 'twentytwentyfour', 'twentytwentythree', 'twentytwentytwo', 'twentytwentyone' ], true ) ) {
				return [
					'category' => 'official_theme',
					'meta'     => [ 'slug' => $theme_slug ],
				];
			} else {
				return [
					'category' => 'custom_theme',
					'meta'     => [ 'slug' => $theme_slug ],
				];
			}
		}

		// 5. Composer Vendor Library
		if ( false !== strpos( $rel_path_unix, '/vendor/' ) || 0 === strpos( $rel_path_unix, 'vendor/' ) ) {
			return [
				'category' => 'composer_vendor',
				'meta'     => [],
			];
		}

		// 6. JavaScript Library
		if ( 'js' === $ext && ( false !== strpos( $rel_path_unix, '/node_modules/' ) || 0 === strpos( $rel_path_unix, 'node_modules/' ) || false !== strpos( $filename, '.min.js' ) ) ) {
			return [
				'category' => 'js_library',
				'meta'     => [],
			];
		}

		// 7. Uploads Directory
		if ( 0 === strpos( $rel_path_unix, 'wp-content/uploads/' ) ) {
			return [
				'category' => 'uploads',
				'meta'     => [],
			];
		}

		// 8. Cache Directories
		if ( false !== strpos( $rel_path_unix, 'wp-content/cache/' ) || false !== strpos( $rel_path_unix, 'wp-content/w3tc/' ) ) {
			return [
				'category' => 'cache',
				'meta'     => [],
			];
		}

		// 9. Backup Files
		if ( in_array( $ext, [ 'zip', 'tar', 'gz', 'sql', 'bak' ], true ) || preg_match( '/backup/i', $filename ) ) {
			return [
				'category' => 'backup',
				'meta'     => [],
			];
		}

		// 10. Temporary Files
		if ( in_array( $ext, [ 'tmp', 'log', 'swp' ], true ) || 0 === strpos( $filename, '.' ) ) {
			return [
				'category' => 'temp_file',
				'meta'     => [],
			];
		}

		// Default
		return [
			'category' => 'unknown',
			'meta'     => [],
		];
	}

	/**
	 * Helper to check if a file path belongs to WordPress Core.
	 */
	private static function is_wp_core( $rel_path, $parts ) {
		// Root WP core files
		$root_core_files = [
			'index.php',
			'wp-activate.php',
			'wp-blog-header.php',
			'wp-comments-post.php',
			'wp-config-sample.php',
			'wp-cron.php',
			'wp-links-opml.php',
			'wp-load.php',
			'wp-login.php',
			'wp-mail.php',
			'wp-settings.php',
			'wp-signup.php',
			'wp-trackback.php',
			'xmlrpc.php',
		];

		if ( count( $parts ) === 1 && in_array( $parts[0], $root_core_files, true ) ) {
			return true;
		}

		// Core directories
		if ( 0 === strpos( $rel_path, 'wp-admin/' ) || 0 === strpos( $rel_path, 'wp-includes/' ) ) {
			// Do not classify custom uploads or plugins placed inside admin or includes incorrectly (though they shouldn't be there, they are still core path)
			return true;
		}

		return false;
	}
}
