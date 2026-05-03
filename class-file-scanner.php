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
