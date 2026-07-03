<?php
/**
 * Schema JSON-LD Injector.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // Exit if accessed directly.
}

/**
 * Class WebKernelAI_Security_SEO_Schema
 *
 * Compiles and injects custom JSON-LD schema blocks into the document head.
 */
class WebKernelAI_Security_SEO_Schema {

	/**
	 * Setup hooks.
	 */
	public static function init() {
		add_action( 'wp_head', [ __CLASS__, 'render_schemas' ], 20 );
	}

	/**
	 * Inject compiled JSON-LD schemas into the page head.
	 */
	public static function render_schemas() {
		if ( is_admin() ) {
			return;
		}

		$schemas = get_option( 'wka_seo_schemas', [] );
		if ( ! is_array( $schemas ) || empty( $schemas ) ) {
			return;
		}

		foreach ( $schemas as $schema ) {
			if ( empty( $schema['condition'] ) || empty( $schema['payload'] ) ) {
				continue;
			}

			if ( ! self::should_render( $schema['condition'] ) ) {
				continue;
			}

			$payload = $schema['payload'];
			if ( ! is_array( $payload ) ) {
				continue;
			}

			// Force context inside JSON-LD payload
			if ( empty( $payload['@context'] ) ) {
				$payload = array_merge( [ '@context' => 'https://schema.org' ], $payload );
			}

			echo "\n<!-- WebKernelAI JSON-LD Schema Start -->\n";
			echo '<script type="application/ld+json">' . "\n";
			echo wp_json_encode( $payload, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT ) . "\n";
			echo "</script>\n";
			echo "<!-- WebKernelAI JSON-LD Schema End -->\n\n";
		}
	}

	/**
	 * Evaluate condition mappings to see if schemas should be injected.
	 *
	 * @param string $condition Rendering rule identifier.
	 * @return bool
	 */
	private static function should_render( $condition ) {
		if ( 'all' === $condition ) {
			return true;
		}
		if ( 'homepage' === $condition && is_front_page() ) {
			return true;
		}
		if ( 'post' === $condition && is_singular( 'post' ) ) {
			return true;
		}
		if ( 'page' === $condition && is_singular( 'page' ) ) {
			return true;
		}
		return false;
	}
}
