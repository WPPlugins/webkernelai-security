<?php
/**
 * File scanner — hashes PHP files and streams results.
 *
 * IMPORTANT: This class only computes hashes of files.
 * File CONTENTS are never transmitted. Only the path and hash are sent.
 * The WebKernelAI backend compares these hashes against WordPress.org
 * clean file checksums to detect modifications.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_File_Scanner {

	/**
	 * Scan a directory and return file hashes.
	 *
	 * @param string $directory  Absolute path to scan.
	 * @param int    $limit      Max files to scan per request (pagination).
	 * @param int    $offset     File offset for pagination.
	 * @return array
	 */
	public static function scan_directory( $directory, $limit = 500, $offset = 0 ) {

		$real_dir  = realpath( $directory );
		$real_base = realpath( ABSPATH );

		if ( false === $real_dir || 0 !== strpos( $real_dir, $real_base ) ) {
			return [
				'error'    => 'Directory is outside WordPress root.',
				'files'    => [],
				'total'    => 0,
				'has_more' => false,
			];
		}

		$all_files = self::collect_files( $real_dir );
		$total     = count( $all_files );
		$page      = array_slice( $all_files, $offset, $limit );

		$results = [];
		foreach ( $page as $filepath ) {
			$rel_path  = str_replace( $real_base . DIRECTORY_SEPARATOR, '', $filepath );
			$results[] = [
				'path'  => $rel_path,
				'hash'  => hash_file( 'sha256', $filepath ),
				'size'  => filesize( $filepath ),
				'mtime' => filemtime( $filepath ),
				'ext'   => pathinfo( $filepath, PATHINFO_EXTENSION ),
			];
		}

		return [
			'directory'  => str_replace( $real_base, '', $real_dir ),
			'files'      => $results,
			'total'      => $total,
			'offset'     => $offset,
			'limit'      => $limit,
			'has_more'   => ( $offset + $limit ) < $total,
			'wp_version' => get_bloginfo( 'version' ),
		];
	}

	/**
	 * Security overview: core / plugin / theme update signals + quick hardening checks.
	 * Uses WordPress update transients (same signals as Dashboard → Updates). Does not phone home.
	 *
	 * @return array
	 */
	public static function get_security_overview() {
		if ( ! function_exists( 'get_plugin_data' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$core_version = get_bloginfo( 'version' );
		$core_latest  = null;
		$core_update   = false;
		$core_data     = get_site_transient( 'update_core' );
		if ( is_object( $core_data ) && ! empty( $core_data->updates ) && is_array( $core_data->updates ) ) {
			$first = $core_data->updates[0];
			if ( is_object( $first ) && ! empty( $first->version ) && version_compare( (string) $first->version, (string) $core_version, '>' ) ) {
				$core_update = true;
				$core_latest = (string) $first->version;
			}
		}

		$plugin_updates = get_site_transient( 'update_plugins' );
		$plugins        = [];
		$active         = (array) get_option( 'active_plugins', [] );

		foreach ( $active as $plugin_file ) {
			$data = get_plugin_data( WP_PLUGIN_DIR . '/' . $plugin_file, false, false );
			$row  = [
				'slug'             => dirname( $plugin_file ),
				'file'             => $plugin_file,
				'name'             => $data['Name'] ?? $plugin_file,
				'version'          => $data['Version'] ?? 'unknown',
				'update_available' => false,
				'latest_version'   => null,
			];
			if ( is_object( $plugin_updates ) && ! empty( $plugin_updates->response[ $plugin_file ] ) ) {
				$resp = $plugin_updates->response[ $plugin_file ];
				if ( is_object( $resp ) && ! empty( $resp->new_version ) ) {
					$row['update_available'] = true;
					$row['latest_version']   = (string) $resp->new_version;
				}
			}
			$plugins[] = $row;
		}

		$theme         = wp_get_theme();
		$stylesheet    = $theme->get_stylesheet();
		$theme_updates = get_site_transient( 'update_themes' );
		$theme_update  = false;
		$theme_latest  = null;
		$theme_response = null;
		if ( is_object( $theme_updates ) && isset( $theme_updates->response ) && is_array( $theme_updates->response ) ) {
			$theme_response = $theme_updates->response;
		} elseif ( is_array( $theme_updates ) && isset( $theme_updates['response'] ) && is_array( $theme_updates['response'] ) ) {
			$theme_response = $theme_updates['response'];
		}
		if ( is_array( $theme_response ) && ! empty( $theme_response[ $stylesheet ] ) ) {
			$resp = $theme_response[ $stylesheet ];
			if ( is_array( $resp ) && ! empty( $resp['new_version'] ) ) {
				$theme_update = true;
				$theme_latest = (string) $resp['new_version'];
			}
		}

		$findings = [];

		if ( $core_update ) {
			$findings[] = [
				'id'       => 'core-update',
				'severity' => 'high',
				'category' => 'core',
				'title'    => 'WordPress core update available',
				'detail'   => sprintf( 'Running %s — %s is available. Apply from Dashboard → Updates or your host pipeline.', $core_version, $core_latest ? $core_latest : 'newer release' ),
			];
		}

		foreach ( $plugins as $p ) {
			if ( empty( $p['update_available'] ) ) {
				continue;
			}
			$findings[] = [
				'id'       => 'plugin-update-' . preg_replace( '/[^a-z0-9_-]+/i', '-', $p['file'] ),
				'severity' => 'medium',
				'category' => 'plugin',
				'title'    => sprintf( 'Update available: %s', $p['name'] ),
				'detail'   => sprintf( 'Installed %s → latest %s.', $p['version'], $p['latest_version'] ? $p['latest_version'] : 'newer' ),
			];
		}

		if ( $theme_update ) {
			$findings[] = [
				'id'       => 'theme-update',
				'severity' => 'medium',
				'category' => 'theme',
				'title'    => sprintf( 'Theme update available: %s', $theme->get( 'Name' ) ),
				'detail'   => sprintf( 'Installed %s → latest %s.', $theme->get( 'Version' ), $theme_latest ? $theme_latest : 'newer' ),
			];
		}

		$readme = ABSPATH . 'readme.html';
		if ( file_exists( $readme ) && is_readable( $readme ) ) {
			$findings[] = [
				'id'       => 'readme-exposed',
				'severity' => 'low',
				'category' => 'hardening',
				'title'    => 'readme.html is present in the site root',
				'detail'   => 'Bots often request /readme.html to fingerprint WordPress. Remove it after install or block public access.',
			];
		}

		return [
			'schemaVersion' => 1,
			'core'          => [
				'version'          => $core_version,
				'update_available' => $core_update,
				'latest_version'   => $core_latest,
			],
			'plugins'       => $plugins,
			'theme'         => [
				'name'             => $theme->get( 'Name' ),
				'slug'             => $stylesheet,
				'version'          => $theme->get( 'Version' ),
				'update_available' => $theme_update,
				'latest_version'   => $theme_latest,
			],
			'findings'      => $findings,
			'updates_note'  => __( 'Based on WordPress update transients. Visit WP Admin → Dashboard → Updates to refresh.', 'webkernelai-security' ),
			'scanned_at'    => current_time( 'c' ),
		];
	}

	/**
	 * Get site summary: WP version, active plugins, active theme.
	 */
	public static function get_site_info() {
		if ( ! function_exists( 'get_plugin_data' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins     = get_option( 'active_plugins', [] );
		$plugin_data = [];

		foreach ( $plugins as $plugin_file ) {
			$data          = get_plugin_data( WP_PLUGIN_DIR . '/' . $plugin_file, false, false );
			$plugin_data[] = [
				'slug'    => dirname( $plugin_file ),
				'file'    => $plugin_file,
				'name'    => $data['Name'] ?? $plugin_file,
				'version' => $data['Version'] ?? 'unknown',
				'author'  => $data['Author'] ?? '',
			];
		}

		$theme = wp_get_theme();

		return [
			'wp_version'     => get_bloginfo( 'version' ),
			'php_version'    => PHP_VERSION,
			'site_url'       => get_site_url(),
			'home_url'       => get_home_url(),
			'active_plugins' => $plugin_data,
			'active_theme'   => [
				'name'    => $theme->get( 'Name' ),
				'version' => $theme->get( 'Version' ),
				'slug'    => $theme->get_stylesheet(),
			],
			'is_multisite'   => is_multisite(),
			'admin_email'    => get_bloginfo( 'admin_email' ),
			'scanned_at'     => current_time( 'c' ),
		];
	}

	/**
	 * Recursively collect PHP files, skipping common false-positive dirs.
	 *
	 * @param string $dir Directory path.
	 * @return array
	 */
	private static function collect_files( $dir ) {
		$skip_dirs = [
			'.git',
			'.svn',
			'node_modules',
			'.sass-cache',
			'wp-content/cache',
			'wp-content/uploads',
		];

		$files    = [];
		$iterator = new RecursiveIteratorIterator(
			new RecursiveCallbackFilterIterator(
				new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ),
				function ( $item ) use ( $skip_dirs ) {
					if ( $item->isDir() ) {
						foreach ( $skip_dirs as $skip ) {
							if ( false !== strpos( $item->getPathname(), $skip ) ) {
								return false;
							}
						}
					}
					return true;
				}
			),
			RecursiveIteratorIterator::SELF_FIRST
		);

		foreach ( $iterator as $file ) {
			if ( $file->isFile() ) {
				$ext = strtolower( $file->getExtension() );
				if ( in_array( $ext, [ 'php', 'js', 'html', 'htm', 'htaccess' ], true ) ) {
					$files[] = $file->getPathname();
				}
			}
		}

		sort( $files );
		return $files;
	}
}
