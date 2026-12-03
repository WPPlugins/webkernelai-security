<?php
/**
 * File scanner — hashes PHP files and streams results.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_File_Scanner {

	/**
	 * Scan a directory and return file hashes and structural indicators.
	 *
	 * @param string $directory       Absolute path to scan.
	 * @param int    $limit           Max files to scan per request (pagination).
	 * @param int    $offset          File offset for pagination.
	 * @param string $scan_id         Optional scan session ID.
	 * @param string $mode            'full' or 'incremental'.
	 * @param array  $known_checksums Map of path -> expected hash.
	 * @return array
	 */
	public static function scan_directory( $directory, $limit = 500, $offset = 0, $scan_id = '', $mode = 'full', $known_checksums = [] ) {
		$real_dir  = wp_normalize_path( realpath( $directory ) );
		$real_base = wp_normalize_path( realpath( ABSPATH ) );

		if ( ! $real_dir || 0 !== strpos( $real_dir, $real_base ) ) {
			return [
				'error'    => 'Directory is outside WordPress root.',
				'files'    => [],
				'total'    => 0,
				'has_more' => false,
			];
		}

		if ( empty( $scan_id ) ) {
			$scan_id = WebKernelAI_Security_Scan_Cache::start_session();
		}

		$all_files = self::collect_files( $real_dir );
		$total     = count( $all_files );
		$page      = array_slice( $all_files, $offset, $limit );

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$active_plugins = get_option( 'active_plugins', [] );
		$active_theme   = wp_get_theme()->get_stylesheet();

		$results = [];
		foreach ( $page as $filepath ) {
			$norm_path = wp_normalize_path( $filepath );
			$rel_path  = ltrim( str_replace( wp_normalize_path( $real_base ), '', $norm_path ), '/' );
			$mtime     = filemtime( $filepath );
			$size      = filesize( $filepath );

			// Check Cache if incremental scan mode
			if ( 'incremental' === $mode ) {
				$cached = WebKernelAI_Security_Scan_Cache::get_file_cache( $filepath );
				if ( $cached && $cached['mtime'] === $mtime && $cached['size'] === $size && empty( $cached['suspicious'] ) ) {
					// File unchanged, return lightweight metadata
					$classification = WebKernelAI_Security_File_Classifier::classify( $rel_path, $filepath, $active_plugins, $active_theme );
					$results[] = [
						'path'                => $rel_path,
						'hash'                => $cached['hash'],
						'size'                => $size,
						'mtime'               => $mtime,
						'ext'                 => pathinfo( $filepath, PATHINFO_EXTENSION ),
						'classification'      => $classification['category'] ?? 'unknown',
						'classification_meta' => $classification['meta'] ?? [],
						'integrity'           => 'verified_safe',
						'heuristics'          => [],
					];
					continue;
				}
			}

			$hash = hash_file( 'sha256', $filepath );

			// Stage 1: File Classification
			$classification_res = WebKernelAI_Security_File_Classifier::classify( $rel_path, $filepath, $active_plugins, $active_theme );
			$classification     = $classification_res['category'];
			$classification_meta= $classification_res['meta'];

			// Stage 3: File Integrity Verification
			$integrity = WebKernelAI_Security_File_Integrity::verify( $rel_path, $filepath, $classification, $known_checksums );

			// Stage 4: Heuristic Detection Engine (skip if verified safe or inside own plugin directory)
			$own_plugin_dir = wp_normalize_path( dirname( __FILE__ ) );
			$is_own_plugin  = 0 === strpos( $norm_path, $own_plugin_dir . '/' );
			$heuristics     = [];
			if ( 'verified_safe' !== $integrity && ! $is_own_plugin ) {
				$heuristics = WebKernelAI_Security_Heuristic_Collector::analyze( $filepath );
			}

			// Update Scan Cache
			WebKernelAI_Security_Scan_Cache::update_file_cache( $filepath, $hash, $size, $mtime );

			$results[] = [
				'path'                => $rel_path,
				'hash'                => $hash,
				'size'                => $size,
				'mtime'               => $mtime,
				'ext'                 => pathinfo( $filepath, PATHINFO_EXTENSION ),
				'classification'      => $classification,
				'classification_meta' => $classification_meta,
				'integrity'           => $integrity,
				'heuristics'          => $heuristics,
			];
		}

		$filtered_results = [];
		$clean_count      = 0;
		foreach ( $results as $file ) {
			if ( 'verified_safe' === $file['integrity'] && empty( $file['heuristics'] ) ) {
				$clean_count++;
			} else {
				$filtered_results[] = $file;
			}
		}

		$has_more = ( $offset + $limit ) < $total;
		if ( ! $has_more ) {
			WebKernelAI_Security_Scan_Cache::end_session( $scan_id );
		}

		return [
			'scan_id'     => $scan_id,
			'directory'   => str_replace( $real_base, '', $real_dir ),
			'files'       => $filtered_results,
			'clean_count' => $clean_count,
			'total'       => $total,
			'offset'      => $offset,
			'limit'       => $limit,
			'has_more'    => $has_more,
			'wp_version'  => get_bloginfo( 'version' ),
		];
	}

	/**
	 * Security overview: core / plugin / theme update signals + quick hardening checks.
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
			$is_official = false;
			if ( is_object( $plugin_updates ) ) {
				if ( isset( $plugin_updates->response[ $plugin_file ] ) || isset( $plugin_updates->no_update[ $plugin_file ] ) ) {
					$is_official = true;
				}
			}
			if ( ! $is_official && ( strpos( $plugin_file, 'webkernelai' ) !== false || strpos( $plugin_file, 'litespeed-cache' ) !== false ) ) {
				$is_official = true;
			}

			$row  = [
				'slug'             => dirname( $plugin_file ),
				'file'             => $plugin_file,
				'name'             => $data['Name'] ?? $plugin_file,
				'version'          => $data['Version'] ?? 'unknown',
				'author'           => wp_strip_all_tags( $data['Author'] ?? '' ),
				'plugin_uri'       => $data['PluginURI'] ?? '',
				'is_official'      => $is_official,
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

		// Calculate weighted security score (0-100)
		$score = 100;
		$hardening = get_option( WebKernelAI_Security_Options::HARDENING_CONFIG, [] );
		
		if ( empty( $hardening['enabled'] ) ) {
			$score -= 20;
		} else {
			if ( empty( $hardening['custom_login_enabled'] ) ) {
				$score -= 15;
			}
			if ( empty( $hardening['disable_xmlrpc'] ) && empty( $hardening['xmlrpc_disabled'] ) ) {
				$score -= 10;
			}
			if ( empty( $hardening['header_hsts'] ) ) {
				$score -= 10;
			}
			if ( empty( $hardening['header_nosniff'] ) ) {
				$score -= 5;
			}
			if ( empty( $hardening['header_frame'] ) ) {
				$score -= 5;
			}
			if ( empty( $hardening['csp_enabled'] ) ) {
				$score -= 15;
			}
		}

		$waf_rules = get_option( 'webkernelai_security_waf_rules', [] );
		if ( empty( $waf_rules ) ) {
			$score -= 20;
		}

		$score = max( 0, min( 100, $score ) );

		return [
			'schemaVersion' => 1,
			'security_score' => $score,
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
	 * Recursively collect PHP/JS files.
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
						$normalized_path = wp_normalize_path( $item->getPathname() );
						foreach ( $skip_dirs as $skip ) {
							if ( false !== strpos( $normalized_path, $skip ) ) {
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

	/**
	 * Backward compatibility layer to keep the old infections scan signature working.
	 *
	 * @param string $directory Path to scan.
	 * @return array
	 */
	public static function scan_for_infections( $directory ) {
		// Run a quick full scan using the new engine, then format findings for legacy consumption
		$scan_res = self::scan_directory( $directory, 1000, 0 );
		$infections = [];

		// Clean up the scan session cache immediately as this is a standalone run
		if ( ! empty( $scan_res['scan_id'] ) ) {
			WebKernelAI_Security_Scan_Cache::end_session( $scan_res['scan_id'] );
		}

		if ( ! empty( $scan_res['files'] ) ) {
			foreach ( $scan_res['files'] as $file ) {
				if ( ! empty( $file['heuristics'] ) ) {
					foreach ( $file['heuristics'] as $h ) {
						// Filter to make sure we don't spam warnings unless there's dynamic execution or encoded payload or high risk indicators.
						if ( in_array( $h['id'], [ 'command_exec', 'encoded_payloads', 'suspicious_urls' ], true ) ) {
							$infections[] = [
								'file'      => $file['path'],
								'signature' => $h['id'],
								'severity'  => 'critical',
								'detail'    => sprintf( 'Suspicious heuristic match: %s', $h['id'] ),
								'mtime'     => $file['mtime'],
							];
							break;
						}
					}
				}
			}
		}

		return [
			'infections' => $infections,
			'scanned'    => $scan_res['total'] ?? 0,
		];
	}
}
