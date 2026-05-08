<?php
/**
 * Plugin Name:       WebKernelAI Security
 * Plugin URI:        https://webkernelai.com/wordpress-security
 * Description:       Connects your WordPress site to WebKernelAI as a secure data collector and policy executor. Intelligence and analysis run in WebKernelAI cloud.
 * Version:           1.0.2
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            WebKernelAI
 * Author URI:        https://webkernelai.com
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       webkernelai-security
 * Domain Path:       /languages
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // Exit if accessed directly.
}

define( 'WEBKERNELAI_SECURITY_VERSION', '1.0.2' );
define( 'WEBKERNELAI_SECURITY_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'WEBKERNELAI_SECURITY_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'includes/class-webkernelai-security-options.php';
WebKernelAI_Security_Options::maybe_migrate_legacy();

require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-auth.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-file-scanner.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-api.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'db/class-webkernelai-security-db.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'seo/class-webkernelai-security-seo.php';

/**
 * Main plugin class.
 */
class WebKernelAI_Security {

	private static $instance = null;

	public static function get_instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		add_action( 'rest_api_init', [ $this, 'register_routes' ] );
		add_filter( 'rest_authentication_errors', [ 'WebKernelAI_Security_Auth', 'maybe_bypass_rest_restrictions' ], 1000 );
		add_filter( 'rest_pre_dispatch', [ 'WebKernelAI_Security_Auth', 'guard_namespace_before_dispatch' ], 1, 3 );
		add_action( 'admin_menu', [ $this, 'add_admin_menu' ] );
		add_action( 'admin_init', [ $this, 'handle_admin_actions' ] );
		add_action( 'admin_init', [ $this, 'maybe_upgrade_schema' ] );
		add_action( 'init', [ $this, 'bootstrap_seo_engine' ] );
	}

	public function register_routes() {
		$api = new WebKernelAI_Security_API();
		$api->register_routes();
	}

	public function add_admin_menu() {
		add_options_page(
			__( 'WebKernelAI Security', 'webkernelai-security' ),
			__( 'WebKernelAI Security', 'webkernelai-security' ),
			'manage_options',
			'webkernelai-security',
			[ $this, 'render_settings_page' ]
		);
	}

	public function handle_admin_actions() {
		if (
			isset( $_POST['webkernelai_security_action'] ) &&
			'generate_token' === $_POST['webkernelai_security_action'] &&
			check_admin_referer( 'webkernelai_security_generate_token' ) &&
			current_user_can( 'manage_options' )
		) {
			$token = wp_generate_password( 48, false );
			update_option( WebKernelAI_Security_Options::SITE_TOKEN, $token );
			add_settings_error(
				'webkernelai_security_token',
				'webkernelai_security_token_generated',
				__( 'New token generated.', 'webkernelai-security' ),
				'success'
			);
		}
	}

	public function bootstrap_seo_engine() {
		WebKernelAI_Security_SEO::init();
	}

	public function maybe_upgrade_schema() {
		$schema_version = (string) get_option( WebKernelAI_Security_Options::DB_SCHEMA_VERSION, '' );
		if ( '2' !== $schema_version ) {
			WebKernelAI_Security_DB::create_tables();
			update_option( WebKernelAI_Security_Options::DB_SCHEMA_VERSION, '2' );
		}
	}

	public function render_settings_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$token    = get_option( WebKernelAI_Security_Options::SITE_TOKEN, '' );
		$site_url = get_site_url();
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'WebKernelAI Security', 'webkernelai-security' ); ?></h1>

			<?php settings_errors( 'webkernelai_security_token' ); ?>

			<div style="background:#fff;border:1px solid #c3c4c7;border-radius:4px;padding:24px;max-width:680px;margin-top:20px;">
				<h2 style="margin-top:0"><?php esc_html_e( 'Connect to WebKernelAI', 'webkernelai-security' ); ?></h2>
				<p><?php esc_html_e( 'Copy these details into your WebKernelAI Pro dashboard to connect your site.', 'webkernelai-security' ); ?></p>

				<table class="form-table" style="margin:0">
					<tr>
						<th scope="row"><?php esc_html_e( 'Site URL', 'webkernelai-security' ); ?></th>
						<td><code style="background:#f0f0f1;padding:4px 8px;border-radius:3px;"><?php echo esc_html( $site_url ); ?></code></td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'API Endpoint', 'webkernelai-security' ); ?></th>
						<td><code style="background:#f0f0f1;padding:4px 8px;border-radius:3px;"><?php echo esc_html( $site_url . '/wp-json/webkernelai/v1/' ); ?></code></td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Site Token', 'webkernelai-security' ); ?></th>
						<td>
							<?php if ( $token ) : ?>
								<code style="background:#f0f0f1;padding:4px 8px;border-radius:3px;word-break:break-all;"><?php echo esc_html( $token ); ?></code>
							<?php else : ?>
								<em><?php esc_html_e( 'No token generated yet.', 'webkernelai-security' ); ?></em>
							<?php endif; ?>
						</td>
					</tr>
				</table>

				<form method="post" style="margin-top:20px;">
					<?php wp_nonce_field( 'webkernelai_security_generate_token' ); ?>
					<input type="hidden" name="webkernelai_security_action" value="generate_token">
					<button type="submit" class="button button-primary">
						<?php echo $token ? esc_html__( 'Regenerate Token', 'webkernelai-security' ) : esc_html__( 'Generate Token', 'webkernelai-security' ); ?>
					</button>
				</form>

				<hr style="margin:24px 0">
				<h3 style="margin-top:0"><?php esc_html_e( 'Plugin Scope', 'webkernelai-security' ); ?></h3>
				<ul style="list-style:disc;margin-left:20px;color:#50575e;">
					<li><?php esc_html_e( 'This plugin works as a secure data collector and config executor for WebKernelAI SaaS.', 'webkernelai-security' ); ?></li>
					<li><?php esc_html_e( 'Security analysis, malware intelligence, and recommendations run in WebKernelAI backend.', 'webkernelai-security' ); ?></li>
					<li><?php esc_html_e( 'Use WebKernelAI dashboard for scans, fixes, and policy management.', 'webkernelai-security' ); ?></li>
				</ul>
			</div>
		</div>
		<?php
	}
}

register_activation_hook(
	__FILE__,
	function () {
		if ( ! get_option( WebKernelAI_Security_Options::SITE_TOKEN ) ) {
			update_option( WebKernelAI_Security_Options::SITE_TOKEN, wp_generate_password( 48, false ) );
		}
		if ( null === get_option( WebKernelAI_Security_Options::OVERRIDE_ENABLED, null ) ) {
			update_option( WebKernelAI_Security_Options::OVERRIDE_ENABLED, true );
		}
		if ( ! get_option( WebKernelAI_Security_Options::CONTROL_CONFIG ) ) {
			update_option( WebKernelAI_Security_Options::CONTROL_CONFIG, WebKernelAI_Security_Auth::default_control_config() );
		}
		if ( ! get_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_CONFIG ) ) {
			update_option( WebKernelAI_Security_Options::ADVANCED_SECURITY_CONFIG, WebKernelAI_Security_Auth::default_advanced_security_config() );
		}
		WebKernelAI_Security_DB::create_tables();
		update_option( WebKernelAI_Security_Options::DB_SCHEMA_VERSION, '2' );
	}
);

register_deactivation_hook( __FILE__, '__return_null' );

WebKernelAI_Security::get_instance();
