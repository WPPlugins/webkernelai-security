<?php
/**
 * File Integrity Engine.
 *
 * Verifies local codebase hashes against official plugin, theme, and core records to mark files verified_safe.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_File_Integrity {

	/**
	 * Verify a file's integrity using external clean hashes or local checksum maps.
	 *
	 * @param string $rel_path       Relative path of the file.
	 * @param string $abs_path       Absolute path to compute the hash.
	 * @param string $category       File classification category.
	 * @param array  $known_checksums A map of path -> clean_hash (sha256).
	 * @return string Integrity status: 'verified_safe', 'modified', 'unknown', or 'new_file'.
	 */
	public static function verify( $rel_path, $abs_path, $category, $known_checksums = [] ) {
		$rel_path_unix = str_replace( '\\', '/', $rel_path );

		// Whitelist WebKernelAI Security plugin files (including inside wp-content/upgrade/ temporary directory)
		if ( false !== strpos( $rel_path_unix, '/webkernelai-security/' ) || false !== strpos( $rel_path_unix, '/webkernelai-security-plugin/' ) ) {
			return 'verified_safe';
		}

		// Only perform verification for core, official plugins, and themes
		if ( ! in_array( $category, [ 'wordpress_core', 'official_plugin', 'official_theme' ], true ) ) {
			return 'unknown';
		}

		if ( ! file_exists( $abs_path ) ) {
			return 'unknown';
		}

		// Compute SHA-256 hash of the local file
		$local_hash = hash_file( 'sha256', $abs_path );

		if ( isset( $known_checksums[ $rel_path_unix ] ) ) {
			$expected_hash = strtolower( $known_checksums[ $rel_path_unix ] );
			if ( hash_equals( $expected_hash, $local_hash ) ) {
				return 'verified_safe';
			} else {
				return 'modified';
			}
		}

		// If it's a core/plugin/theme file but we don't have its official hash in the current batch
		// we treat it as unknown/new_file until cloud lookup confirms.
		return 'new_file';
	}
}
