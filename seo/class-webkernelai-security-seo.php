<?php
/**
 * SEO render and control engine.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_SEO {
	/**
	 * Resolved meta cache for current request.
	 *
	 * @var array|null
	 */
	private static $resolved_meta = null;

	/**
	 * Whether meta was resolved in current request.
	 *
	 * @var bool
	 */
	private static $meta_checked = false;

	/**
	 * Register runtime hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'wp_head', [ __CLASS__, 'render_meta' ], 0 );
		add_action( 'template_redirect', [ __CLASS__, 'handle_random_page_controls' ], 0 );
		add_action( 'init', [ __CLASS__, 'maybe_render_llms_txt' ], 1 );
		add_action( 'init', [ __CLASS__, 'maybe_render_sitemap_xml' ], 1 );
		add_action( 'init', [ __CLASS__, 'send_security_headers' ], 1 );
		add_filter( 'wp_headers', [ __CLASS__, 'filter_wp_headers' ], 20, 2 );
		add_action( 'send_headers', [ __CLASS__, 'send_security_headers' ] );
		add_action( 'template_redirect', [ __CLASS__, 'send_security_headers' ], 1 );
		add_action( 'admin_init', [ __CLASS__, 'send_security_headers' ] );
		add_action( 'login_init', [ __CLASS__, 'send_security_headers' ] );
		add_filter( 'robots_txt', [ __CLASS__, 'filter_robots_txt' ], 9999, 2 );

		// Disable core and common plugin sitemaps if custom sitemap is active
		$config = get_option( WebKernelAI_Security_Options::TEXT_CONTROLS_CONFIG, [] );
		if ( is_array( $config ) && ! empty( $config['sitemap_enabled'] ) ) {
			add_filter( 'wp_sitemaps_enabled', '__return_false' );
			add_filter( 'wpseo_enable_xml_sitemap', '__return_false' );
			add_filter( 'rank_math/sitemap/enable', '__return_false' );
			add_filter( 'aioseo_disable_sitemap', '__return_true' );
		}

		add_filter( 'pre_get_document_title', [ __CLASS__, 'filter_document_title' ], 9999 );

		add_filter( 'wpseo_title', [ __CLASS__, 'filter_title' ], 9999 );
		add_filter( 'wpseo_metadesc', [ __CLASS__, 'filter_description' ], 9999 );
		add_filter( 'wpseo_canonical', [ __CLASS__, 'filter_canonical' ], 9999 );
		add_filter( 'wpseo_opengraph_title', [ __CLASS__, 'filter_og_title' ], 9999 );
		add_filter( 'wpseo_opengraph_desc', [ __CLASS__, 'filter_og_description' ], 9999 );

		add_filter( 'rank_math/frontend/title', [ __CLASS__, 'filter_title' ], 9999 );
		add_filter( 'rank_math/frontend/description', [ __CLASS__, 'filter_description' ], 9999 );
		add_filter( 'rank_math/frontend/canonical', [ __CLASS__, 'filter_canonical' ], 9999 );
		add_filter( 'rank_math/opengraph/facebook/title', [ __CLASS__, 'filter_og_title' ], 9999 );
		add_filter( 'rank_math/opengraph/facebook/description', [ __CLASS__, 'filter_og_description' ], 9999 );

		add_filter( 'aioseo_title', [ __CLASS__, 'filter_title' ], 9999 );
		add_filter( 'aioseo_description', [ __CLASS__, 'filter_description' ], 9999 );
		add_filter( 'aioseo_canonical_url', [ __CLASS__, 'filter_canonical' ], 9999 );
		add_filter( 'aioseo_og_title', [ __CLASS__, 'filter_og_title' ], 9999 );
		add_filter( 'aioseo_og_description', [ __CLASS__, 'filter_og_description' ], 9999 );
	}

	/**
	 * Render override meta tags.
	 *
	 * @return void
	 */
	public static function render_meta() {
		if ( ! self::is_override_enabled() ) {
			return;
		}

		$row = self::get_active_meta();
		if ( ! $row ) {
			return;
		}

		remove_action( 'wp_head', '_wp_render_title_tag', 1 );

		$title = isset( $row['meta_title'] ) ? trim( (string) $row['meta_title'] ) : '';
		$desc  = isset( $row['meta_description'] ) ? trim( (string) $row['meta_description'] ) : '';
		$canon = isset( $row['canonical'] ) ? trim( (string) $row['canonical'] ) : '';
		$og_t  = isset( $row['og_title'] ) ? trim( (string) $row['og_title'] ) : '';
		$og_d  = isset( $row['og_description'] ) ? trim( (string) $row['og_description'] ) : '';

		if ( '' !== $title ) {
			echo '<title>' . esc_html( wp_strip_all_tags( $title ) ) . "</title>\n";
		}

		if ( '' !== $desc ) {
			echo '<meta name="description" content="' . esc_attr( wp_strip_all_tags( $desc ) ) . "\" />\n";
		}

		if ( '' !== $canon ) {
			echo '<link rel="canonical" href="' . esc_url( $canon ) . "\" />\n";
		}

		if ( '' !== $og_t ) {
			echo '<meta property="og:title" content="' . esc_attr( wp_strip_all_tags( $og_t ) ) . "\" />\n";
		}

		if ( '' !== $og_d ) {
			echo '<meta property="og:description" content="' . esc_attr( wp_strip_all_tags( $og_d ) ) . "\" />\n";
		}
	}

	/**
	 * Core title override.
	 *
	 * @param string $title Default title.
	 * @return string
	 */
	public static function filter_document_title( $title ) {
		$meta = self::get_active_meta();
		if ( ! $meta ) {
			return $title;
		}
		$value = isset( $meta['meta_title'] ) ? trim( (string) $meta['meta_title'] ) : '';
		return '' !== $value ? wp_strip_all_tags( $value ) : $title;
	}

	/**
	 * @param string $value Title value.
	 * @return string
	 */
	public static function filter_title( $value ) {
		$meta = self::get_active_meta();
		if ( ! $meta ) {
			return $value;
		}
		$next = isset( $meta['meta_title'] ) ? trim( (string) $meta['meta_title'] ) : '';
		return '' !== $next ? wp_strip_all_tags( $next ) : $value;
	}

	/**
	 * @param string $value Description value.
	 * @return string
	 */
	public static function filter_description( $value ) {
		$meta = self::get_active_meta();
		if ( ! $meta ) {
			return $value;
		}
		$next = isset( $meta['meta_description'] ) ? trim( (string) $meta['meta_description'] ) : '';
		return '' !== $next ? wp_strip_all_tags( $next ) : $value;
	}

	/**
	 * @param string $value Canonical value.
	 * @return string
	 */
	public static function filter_canonical( $value ) {
		$meta = self::get_active_meta();
		if ( ! $meta ) {
			return $value;
		}
		$next = isset( $meta['canonical'] ) ? trim( (string) $meta['canonical'] ) : '';
		return '' !== $next ? esc_url_raw( $next ) : $value;
	}

	/**
	 * @param string $value OG title value.
	 * @return string
	 */
	public static function filter_og_title( $value ) {
		$meta = self::get_active_meta();
		if ( ! $meta ) {
			return $value;
		}
		$next = isset( $meta['og_title'] ) ? trim( (string) $meta['og_title'] ) : '';
		return '' !== $next ? wp_strip_all_tags( $next ) : $value;
	}

	/**
	 * @param string $value OG description value.
	 * @return string
	 */
	public static function filter_og_description( $value ) {
		$meta = self::get_active_meta();
		if ( ! $meta ) {
			return $value;
		}
		$next = isset( $meta['og_description'] ) ? trim( (string) $meta['og_description'] ) : '';
		return '' !== $next ? wp_strip_all_tags( $next ) : $value;
	}

	/**
	 * Handle disabled random pages via noindex or redirect mode.
	 *
	 * @return void
	 */
	public static function handle_random_page_controls() {
		$config = get_option( WebKernelAI_Security_Options::CONTROL_CONFIG, [] );
		if ( ! is_array( $config ) ) {
			$config = [];
		}

		$matches = (
			( ! empty( $config['disable_author'] ) && is_author() ) ||
			( ! empty( $config['disable_tag'] ) && is_tag() ) ||
			( ! empty( $config['disable_date'] ) && is_date() ) ||
			( ! empty( $config['disable_search'] ) && is_search() ) ||
			( ! empty( $config['disable_attachment'] ) && is_attachment() ) ||
			( ! empty( $config['disable_feed'] ) && is_feed() )
		);

		$taxonomy_controls = get_option( WebKernelAI_Security_Options::TAXONOMY_CONTROLS_CONFIG, WebKernelAI_Security_Auth::default_taxonomy_controls_config() );
		if ( ! is_array( $taxonomy_controls ) ) {
			$taxonomy_controls = WebKernelAI_Security_Auth::default_taxonomy_controls_config();
		}

		if ( ! $matches && ! empty( $taxonomy_controls['enabled'] ) && is_tax() ) {
			$queried = get_queried_object();
			if ( $queried && ! empty( $queried->taxonomy ) ) {
				$current_taxonomy = sanitize_key( (string) $queried->taxonomy );
				$selected         = isset( $taxonomy_controls['taxonomies'] ) && is_array( $taxonomy_controls['taxonomies'] )
					? array_map( 'sanitize_key', $taxonomy_controls['taxonomies'] )
					: [];
				if ( in_array( $current_taxonomy, $selected, true ) ) {
					$matches = true;
				}
			}
		}

		if ( ! $matches ) {
			return;
		}

		$mode = isset( $config['mode'] ) && in_array( $config['mode'], [ 'noindex', 'redirect' ], true )
			? $config['mode']
			: 'noindex';
		if ( ! empty( $taxonomy_controls['enabled'] ) && isset( $taxonomy_controls['mode'] ) && in_array( $taxonomy_controls['mode'], [ 'noindex', 'redirect' ], true ) ) {
			$mode = $taxonomy_controls['mode'];
		}

		if ( 'redirect' === $mode ) {
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}

		add_action(
			'wp_head',
			static function () {
				echo "<meta name=\"robots\" content=\"noindex,nofollow\" />\n";
			},
			1
		);
	}

	/**
	 * Determine current object context.
	 *
	 * @return array
	 */
	private static function resolve_object_contexts() {
		$contexts = [];

		if ( is_front_page() || is_home() ) {
			$contexts[] = [ 'type' => 'homepage', 'id' => 0 ];

			$front_id = get_queried_object_id();
			if ( $front_id ) {
				$contexts[] = [ 'type' => 'post', 'id' => absint( $front_id ) ];
			}
		}

		if ( is_singular() ) {
			$id = get_queried_object_id();
			if ( $id ) {
				$contexts[] = [ 'type' => 'post', 'id' => absint( $id ) ];
			}
		}

		if ( is_category() || is_tag() || is_tax() ) {
			$term_id = get_queried_object_id();
			if ( $term_id ) {
				$contexts[] = [ 'type' => 'term', 'id' => absint( $term_id ) ];
			}
		}

		if ( empty( $contexts ) ) {
			return [];
		}

		$seen   = [];
		$unique = [];
		foreach ( $contexts as $context ) {
			$key = $context['type'] . ':' . $context['id'];
			if ( isset( $seen[ $key ] ) ) {
				continue;
			}
			$seen[ $key ] = true;
			$unique[]     = $context;
		}

		return $unique;
	}

	/**
	 * Resolve current object meta once per request.
	 *
	 * @return array|null
	 */
	private static function get_active_meta() {
		if ( self::$meta_checked ) {
			return self::$resolved_meta;
		}

		self::$meta_checked  = true;
		self::$resolved_meta = null;

		if ( ! self::is_override_enabled() ) {
			return null;
		}

		$contexts = self::resolve_object_contexts();
		if ( empty( $contexts ) ) {
			return null;
		}

		foreach ( $contexts as $context ) {
			$row = WebKernelAI_Security_DB::get_meta( $context['type'], $context['id'] );
			if ( $row ) {
				self::$resolved_meta = $row;
				break;
			}
		}

		return self::$resolved_meta;
	}

	/**
	 * Check override option.
	 *
	 * @return bool
	 */
	private static function is_override_enabled() {
		return (bool) get_option( WebKernelAI_Security_Options::OVERRIDE_ENABLED, true );
	}

	/**
	 * Inject security headers via wp_headers filter for compatibility with hosts/caches.
	 *
	 * @param array  $headers Headers array.
	 * @param object $wp      WP instance.
	 * @return array
	 */
	public static function filter_wp_headers( $headers, $wp ) {
		$config = get_option( WebKernelAI_Security_Options::HARDENING_CONFIG, WebKernelAI_Security_Auth::default_security_hardening_config() );
		if ( ! is_array( $config ) || empty( $config['enabled'] ) ) {
			return $headers;
		}

		if ( ! is_array( $headers ) ) {
			$headers = [];
		}

		$is_ssl = is_ssl() || ( isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) && 'https' === $_SERVER['HTTP_X_FORWARDED_PROTO'] );
		if ( ! empty( $config['header_hsts'] ) && $is_ssl ) {
			$headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload';
		}
		if ( ! empty( $config['header_nosniff'] ) ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}
		if ( ! empty( $config['header_frame'] ) ) {
			$headers['X-Frame-Options'] = 'SAMEORIGIN';
		}
		if ( ! empty( $config['header_referrer'] ) ) {
			$headers['Referrer-Policy'] = 'strict-origin-when-cross-origin';
		}
		if ( ! empty( $config['header_permissions'] ) ) {
			$headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()';
		}

		unset( $headers['Content-Security-Policy'] );
		unset( $headers['Content-Security-Policy-Report-Only'] );

		if ( ! empty( $config['csp_enabled'] ) && ! empty( $config['csp_policy'] ) ) {
			$policy = trim( (string) $config['csp_policy'] );
			$mode   = $config['csp_mode'] ?? 'report-only';
			if ( '' !== $policy ) {
				if ( 'enforce' === $mode ) {
					$headers['Content-Security-Policy'] = $policy;
				} else {
					$headers['Content-Security-Policy-Report-Only'] = $policy;
				}
				if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
					error_log( 'WebKernelAI CSP Mode: ' . $mode ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
					error_log( 'WebKernelAI CSP Applied: ' . $policy ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
				}
			}
		}

		return $headers;
	}

	/**
	 * Send security headers directly for admin and login pages.
	 *
	 * @return void
	 */
	public static function send_security_headers() {
		if ( headers_sent() ) {
			return;
		}

		$config = get_option( WebKernelAI_Security_Options::HARDENING_CONFIG, WebKernelAI_Security_Auth::default_security_hardening_config() );
		if ( ! is_array( $config ) || empty( $config['enabled'] ) ) {
			return;
		}

		$is_ssl = is_ssl() || ( isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) && 'https' === $_SERVER['HTTP_X_FORWARDED_PROTO'] );
		if ( ! empty( $config['header_hsts'] ) && $is_ssl ) {
			header( 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' );
		}
		if ( ! empty( $config['header_nosniff'] ) ) {
			header( 'X-Content-Type-Options: nosniff' );
		}
		if ( ! empty( $config['header_frame'] ) ) {
			header( 'X-Frame-Options: SAMEORIGIN' );
		}
		if ( ! empty( $config['header_referrer'] ) ) {
			header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		}
		if ( ! empty( $config['header_permissions'] ) ) {
			header( 'Permissions-Policy: camera=(), microphone=(), geolocation=()' );
		}

		if ( ! empty( $config['csp_enabled'] ) && ! empty( $config['csp_policy'] ) ) {
			$policy = trim( (string) $config['csp_policy'] );
			$mode   = $config['csp_mode'] ?? 'report-only';
			if ( '' !== $policy ) {
				header_remove( 'Content-Security-Policy' );
				header_remove( 'Content-Security-Policy-Report-Only' );

				if ( 'enforce' === $mode ) {
					header( 'Content-Security-Policy: ' . $policy );
				} else {
					header( 'Content-Security-Policy-Report-Only: ' . $policy );
				}
			}
		}
	}

	/**
	 * Override robots.txt output when configured from dashboard.
	 *
	 * @param string $output Current robots output.
	 * @param bool   $public Site visibility flag.
	 * @return string
	 */
	public static function filter_robots_txt( $output, $public ) {
		$config = get_option( WebKernelAI_Security_Options::TEXT_CONTROLS_CONFIG, WebKernelAI_Security_Auth::default_text_controls_config() );
		if ( ! is_array( $config ) || ( empty( $config['robots_enabled'] ) && empty( $config['sitemap_enabled'] ) ) ) {
			return $output;
		}

		$content = '';
		if ( ! empty( $config['robots_enabled'] ) ) {
			$content = trim( (string) ( $config['robots_content'] ?? '' ) );
		} else {
			$content = $output;
		}

		if ( ! empty( $config['sitemap_enabled'] ) ) {
			$content = rtrim( $content ) . "\n\nSitemap: " . home_url( '/sitemap.xml' );
			$content .= "\nSitemap: " . home_url( '/sitemap-images.xml' );
			$content .= "\nSitemap: " . home_url( '/sitemap-video.xml' );
			$content .= "\nSitemap: " . home_url( '/sitemap-news.xml' );
		}

		return trim( $content ) . "\n";
	}

	/**
	 * Render llms.txt from dashboard-controlled content.
	 *
	 * @return void
	 */
	public static function maybe_render_llms_txt() {
		$request_uri = isset( $_SERVER['REQUEST_URI'] )
			? sanitize_text_field( wp_unslash( (string) $_SERVER['REQUEST_URI'] ) )
			: '';
		$path        = trim( wp_parse_url( $request_uri, PHP_URL_PATH ), '/' );
		if ( 'llms.txt' !== strtolower( $path ) ) {
			return;
		}

		$config = get_option( WebKernelAI_Security_Options::TEXT_CONTROLS_CONFIG, WebKernelAI_Security_Auth::default_text_controls_config() );
		if ( ! is_array( $config ) || empty( $config['llms_enabled'] ) ) {
			status_header( 404 );
			exit;
		}
		$content = trim( (string) ( $config['llms_content'] ?? '' ) );
		if ( '' === $content ) {
			status_header( 404 );
			exit;
		}

		nocache_headers();
		header( 'Content-Type: text/plain; charset=' . get_bloginfo( 'charset' ) );
		echo $content; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		exit;
	}

	/**
	 * Force and render the WebKernelAI dynamic XML sitemap.
	 *
	 * @return void
	 */
	public static function maybe_render_sitemap_xml() {
		$request_uri = isset( $_SERVER['REQUEST_URI'] )
			? sanitize_text_field( wp_unslash( (string) $_SERVER['REQUEST_URI'] ) )
			: '';
		$path     = trim( wp_parse_url( $request_uri, PHP_URL_PATH ), '/' );
		$filename = strtolower( basename( $path ) );
		$allowed  = [
			'sitemap.xml',
			'wp-sitemap.xml',
			'sitemap-images.xml',
			'sitemap-video.xml',
			'sitemap-news.xml',
		];

		if ( ! in_array( $filename, $allowed, true ) ) {
			return;
		}

		$config = get_option( WebKernelAI_Security_Options::TEXT_CONTROLS_CONFIG, [] );
		if ( ! is_array( $config ) || empty( $config['sitemap_enabled'] ) ) {
			return;
		}

		$items = WebKernelAI_Security_DB::get_sitemap_items();

		// Handle sitemap-images.xml
		if ( 'sitemap-images.xml' === $filename ) {
			nocache_headers();
			header( 'Content-Type: application/xml; charset=UTF-8' );
			echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
			echo '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">' . "\n";
			foreach ( $items as $item ) {
				if ( 'post' !== $item['object_type'] ) {
					continue;
				}
				$url = get_permalink( $item['object_id'] );
				if ( ! $url || is_wp_error( $url ) ) {
					continue;
				}
				$thumb_id = get_post_thumbnail_id( $item['object_id'] );
				if ( $thumb_id ) {
					$img_url = wp_get_attachment_url( $thumb_id );
					if ( $img_url ) {
						echo "  <url>\n";
						echo '    <loc>' . esc_url( $url ) . "</loc>\n";
						echo "    <image:image>\n";
						echo '      <image:loc>' . esc_url( $img_url ) . "</image:loc>\n";
						echo "    </image:image>\n";
						echo "  </url>\n";
					}
				}
			}
			echo '</urlset>' . "\n";
			exit;
		}

		// Handle sitemap-video.xml
		if ( 'sitemap-video.xml' === $filename ) {
			nocache_headers();
			header( 'Content-Type: application/xml; charset=UTF-8' );
			echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
			echo '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:video="http://www.google.com/schemas/sitemap-video/1.1">' . "\n";
			foreach ( $items as $item ) {
				if ( 'post' !== $item['object_type'] ) {
					continue;
				}
				$url = get_permalink( $item['object_id'] );
				if ( ! $url || is_wp_error( $url ) ) {
					continue;
				}
				$videos = get_attached_media( 'video', $item['object_id'] );
				if ( ! empty( $videos ) ) {
					foreach ( $videos as $video ) {
						$video_url = wp_get_attachment_url( $video->ID );
						if ( $video_url ) {
							echo "  <url>\n";
							echo '    <loc>' . esc_url( $url ) . "</loc>\n";
							echo "    <video:video>\n";
							echo '      <video:thumbnail_loc>' . esc_url( home_url( '/wp-includes/images/media/video.png' ) ) . "</video:thumbnail_loc>\n";
							echo '      <video:title>' . esc_html( $video->post_title ) . "</video:title>\n";
							echo '      <video:description>' . esc_html( $video->post_content ? $video->post_content : $video->post_title ) . "</video:description>\n";
							echo '      <video:content_loc>' . esc_url( $video_url ) . "</video:content_loc>\n";
							echo "    </video:video>\n";
							echo "  </url>\n";
						}
					}
				}
			}
			echo '</urlset>' . "\n";
			exit;
		}

		// Handle sitemap-news.xml
		if ( 'sitemap-news.xml' === $filename ) {
			nocache_headers();
			header( 'Content-Type: application/xml; charset=UTF-8' );
			echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
			echo '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:news="http://www.google.com/schemas/sitemap-news/0.9">' . "\n";
			$threshold = time() - ( 2 * DAY_IN_SECONDS ); // last 48 hours
			foreach ( $items as $item ) {
				if ( 'post' !== $item['object_type'] ) {
					continue;
				}
				$post = get_post( $item['object_id'] );
				if ( ! $post || strtotime( $post->post_date_gmt ) < $threshold ) {
					continue;
				}
				$url = get_permalink( $post->ID );
				if ( ! $url || is_wp_error( $url ) ) {
					continue;
				}
				echo "  <url>\n";
				echo '    <loc>' . esc_url( $url ) . "</loc>\n";
				echo "    <news:news>\n";
				echo "      <news:publication>\n";
				echo '        <news:name>' . esc_html( get_bloginfo( 'name' ) ) . "</news:name>\n";
				echo '        <news:language>' . esc_html( substr( get_locale(), 0, 2 ) ) . "</news:language>\n";
				echo "      </news:publication>\n";
				echo '      <news:publication_date>' . esc_html( gmdate( 'c', strtotime( $post->post_date_gmt ) ) ) . "</news:publication_date>\n";
				echo '      <news:title>' . esc_html( $post->post_title ) . "</news:title>\n";
				echo "    </news:news>\n";
				echo "  </url>\n";
			}
			echo '</urlset>' . "\n";
			exit;
		}

		// Default fallback for sitemap.xml & wp-sitemap.xml
		nocache_headers();
		header( 'Content-Type: application/xml; charset=UTF-8' );
		echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
		echo '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' . "\n";

		foreach ( $items as $item ) {
			$url = '';
			if ( 'homepage' === $item['object_type'] ) {
				$url = home_url( '/' );
			} elseif ( 'post' === $item['object_type'] ) {
				$url = get_permalink( $item['object_id'] );
			} elseif ( 'term' === $item['object_type'] ) {
				$url = get_term_link( (int) $item['object_id'] );
			}

			if ( ! $url || is_wp_error( $url ) ) {
				continue;
			}

			$date = ! empty( $item['updated_at'] ) ? gmdate( 'c', strtotime( $item['updated_at'] ) ) : gmdate( 'c' );

			echo "  <url>\n";
			echo '    <loc>' . esc_url( $url ) . "</loc>\n";
			echo '    <lastmod>' . esc_html( $date ) . "</lastmod>\n";
			echo "  </url>\n";
		}

		echo '</urlset>' . "\n";
		exit;
	}
}
