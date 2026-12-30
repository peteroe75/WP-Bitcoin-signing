<?php
/**
 * Plugin Name: WP Signing
 * Description: Independently timestamp rendered public WordPress posts via ElephStamp and OpenTimestamps.
 * Version: 0.2.0
 * Requires at least: 7.0
 * Requires PHP: 8.5
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: wp-signing
 */

namespace WPSigning;

defined('ABSPATH') || exit;

const VERSION = '0.2.0';
const FORMAT = 'wp-rendered-content-v1';
const MODE = 'wpsigning_mode';
const STATE = '_wpsigning_v2_current';
const PREFIX = '_wpsigning_v2_record_';
const CAPTURE = 'wpsigning_v2_capture';
const PROCESS = 'wpsigning_v2_process';
const MAX_BODY = 5242880;
const MAX_PROOF = 1048576;

function binary(): string {
    return defined('WP_SIGNING_ELEPHSTAMP') ? (string) WP_SIGNING_ELEPHSTAMP : '/usr/local/bin/elephstamp';
}

function ready(): bool {
    $path = binary();
    return function_exists('proc_open') && $path !== '' && $path[0] === '/'
        && is_file($path) && is_executable($path);
}

function eligible($post): bool {
    return $post instanceof \WP_Post && $post->post_type === 'post'
        && $post->post_status === 'publish' && $post->post_password === ''
        && is_post_publicly_viewable($post);
}

function state(int $id): array {
    $value = get_post_meta($id, STATE, true);
    return is_array($value) ? $value : [];
}

function valid_hash(string $hash): bool {
    return preg_match('/\A[a-f0-9]{64}\z/', $hash) === 1;
}

function record(int $id, string $hash): array {
    if (!valid_hash($hash)) {
        return [];
    }
    $value = get_post_meta($id, PREFIX . $hash, true);
    return is_array($value) ? $value : [];
}

function enqueue(string $hook, array $args, int $delay, bool $urgent = false): bool {
    $when = time() + $delay;
    $scheduled = wp_next_scheduled($hook, $args);
    if ($scheduled && (!$urgent || $scheduled <= $when)) {
        return true;
    }
    if ($scheduled && !wp_unschedule_event($scheduled, $hook, $args)) {
        return false;
    }
    return wp_schedule_single_event($when, $hook, $args) === true;
}

// Capture the actual native REST representation, not Gutenberg source or an entire page.
// This runs only in a background job, never during public REST reads.
function rendered_body(int $id): string {
    if (!eligible(get_post($id))) {
        throw new \RuntimeException('Post is not public.');
    }

    $request = new \WP_REST_Request('GET', '/wp/v2/posts/' . $id);
    $request->set_query_params(['context' => 'view', '_fields' => 'content.rendered']);

    // WP-CLI may have been invoked with --user. Render as an anonymous reader.
    $old_user = get_current_user_id();
    try {
        if ($old_user !== 0) {
            wp_set_current_user(0);
        }
        $response = rest_do_request($request);
    } finally {
        if ($old_user !== 0) {
            wp_set_current_user($old_user);
        }
    }
    if (is_wp_error($response) || $response->get_status() !== 200) {
        throw new \RuntimeException('Could not retrieve native REST post content.');
    }
    $data = $response->get_data();
    $body = $data['content']['rendered'] ?? null;
    if (!is_string($body) || strlen($body) > MAX_BODY || !preg_match('//u', $body)) {
        throw new \RuntimeException('Rendered content must be UTF-8 and at most 5 MiB.');
    }
    return $body;
}

// A new token invalidates a capture in flight when another save occurs.
// This marker also remembers that a post was opted in manually.
function queue_capture(int $id): bool {
    if (!eligible(get_post($id))) {
        return false;
    }
    $old = state($id);
    $queued = [
        'phase' => 'queued',
        'token' => wp_generate_uuid4(),
        'hash' => '',
        'message' => '',
    ];
    if ($old) {
        if (!update_post_meta($id, STATE, $queued, $old)) {
            return false;
        }
    } elseif (!add_post_meta($id, STATE, $queued, true)) {
        return false;
    }
    if (!enqueue(CAPTURE, [$id], 5, true)) {
        $failed = $queued;
        $failed['message'] = 'Could not schedule capture. Use Check / retry.';
        update_post_meta($id, STATE, $failed, $queued);
        return false;
    }
    return true;
}

add_action('wp_after_insert_post', function ($id, $post, $update, $before) {
    if (!eligible($post) || wp_is_post_revision($id) || wp_is_post_autosave($id)) {
        return;
    }
    // In manual mode, only posts already opted in by a user are tracked.
    if (get_option(MODE, 'manual') === 'automatic' || state((int) $id)) {
        queue_capture((int) $id);
    }
}, 20, 4);

add_action(CAPTURE, __NAMESPACE__ . '\\capture');
function capture(int $id): void {
    $old = state($id);
    if (($old['phase'] ?? '') !== 'queued' || !eligible(get_post($id))) {
        return;
    }
    // Schedule a fallback before starting so a failed request can recover.
    if (!enqueue(CAPTURE, [$id], HOUR_IN_SECONDS)) {
        return;
    }

    try {
        $body = rendered_body($id);
        $hash = hash('sha256', $body);
        $r = record($id, $hash);
        if (!$r) {
            $r = [
                'status' => 'queued',
                'created' => time(),
                'verified_at' => '',
                'snapshot' => base64_encode($body),
                'proof' => '',
                'message' => '',
            ];
            if (!add_post_meta($id, PREFIX . $hash, $r, true)) {
                $r = record($id, $hash);
                if (!$r) {
                    throw new \RuntimeException('Could not retain the rendered snapshot.');
                }
            }
        }

        // Snapshot data is keyed by SHA-256. The current pointer is updated only if
        // no newer save superseded this capture.
        if (!eligible(get_post($id))) {
            return;
        }
        $next = [
            'phase' => 'captured',
            'token' => $old['token'],
            'hash' => $hash,
            'message' => '',
        ];
        if (($r['status'] ?? '') !== 'verified' && !enqueue(PROCESS, [$id, $hash], 5, true)) {
            throw new \RuntimeException('Could not schedule timestamp request.');
        }
        update_post_meta($id, STATE, $next, $old);
    } catch (\Throwable $e) {
        $failed = $old;
        $failed['message'] = 'Capture failed. Scheduled retry or Check / retry.';
        update_post_meta($id, STATE, $failed, $old);
    }
}

// Fixed executable + argv array, no shell; no output from untrusted external processes.
function run_cli(array $args): int {
    if (!ready()) {
        throw new \RuntimeException('ElephStamp CLI unavailable.');
    }
    $descriptors = [
        0 => ['file', '/dev/null', 'r'],
        1 => ['file', '/dev/null', 'w'],
        2 => ['file', '/dev/null', 'w'],
    ];
    $process = proc_open(array_merge([binary()], $args), $descriptors, $pipes, null, null, ['bypass_shell' => true]);
    if (!is_resource($process)) {
        throw new \RuntimeException('Could not start ElephStamp.');
    }
    $deadline = microtime(true) + 45;
    $exit = -1;
    try {
        do {
            $info = proc_get_status($process);
            if (!$info['running']) {
                $exit = (int) $info['exitcode'];
                break;
            }
            if (microtime(true) >= $deadline) {
                proc_terminate($process, 9);
                throw new \RuntimeException('ElephStamp timed out.');
            }
            usleep(100000);
        } while (true);
    } finally {
        $closed = proc_close($process);
    }
    return $exit >= 0 ? $exit : $closed;
}

function read_proof(string $path): string {
    clearstatcache(true, $path);
    $size = is_file($path) ? filesize($path) : false;
    if ($size === false || $size < 1 || $size > MAX_PROOF) {
        throw new \RuntimeException('Proof missing or larger than 1 MiB.');
    }
    $data = file_get_contents($path);
    if (!is_string($data) || strlen($data) !== $size) {
        throw new \RuntimeException('Could not read proof.');
    }
    return $data;
}

function write_file(string $path, string $bytes): void {
    if (file_put_contents($path, $bytes, LOCK_EX) !== strlen($bytes)) {
        throw new \RuntimeException('Could not write temporary file.');
    }
}

add_action(PROCESS, __NAMESPACE__ . '\\process', 10, 2);
function process(int $id, string $hash): void {
    $old = record($id, $hash);
    if (!$old || $old['status'] === 'verified' || !eligible(get_post($id))) {
        return;
    }
    if (!enqueue(PROCESS, [$id, $hash], HOUR_IN_SECONDS)) {
        return;
    }
    $next = $old;
    $next['message'] = '';
    $dir = '';

    try {
        $bytes = base64_decode($old['snapshot'], true);
        if (!is_string($bytes) || !hash_equals($hash, hash('sha256', $bytes))) {
            throw new \RuntimeException('Stored snapshot checksum mismatch.');
        }

        $dir = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'wpsigning-' . bin2hex(random_bytes(20));
        if (!mkdir($dir, 0700)) {
            $dir = '';
            throw new \RuntimeException('Could not create private temporary directory.');
        }
        $file = $dir . '/body.html';
        $proof = $file . '.ots';
        write_file($file, $bytes);

        if (empty($old['proof'])) {
            if (run_cli(['stamp', $file, '--timeout=10', '--no-interaction']) !== 0) {
                throw new \RuntimeException('Stamp request failed.');
            }
            if (run_cli(['info', $proof, '--file=' . $file, '--no-interaction']) !== 0) {
                throw new \RuntimeException('New proof did not pass its offline file check.');
            }
            $next['proof'] = base64_encode(read_proof($proof));
            $next['status'] = 'pending';
        } else {
            $raw = base64_decode($old['proof'], true);
            if (!is_string($raw) || $raw === '' || strlen($raw) > MAX_PROOF) {
                throw new \RuntimeException('Stored proof could not be decoded.');
            }
            write_file($proof, $raw);
            $code = run_cli(['upgrade', $proof, '--timeout=10', '--no-interaction']);
            if (!in_array($code, [0, 2], true)) {
                throw new \RuntimeException('Calendar upgrade failed.');
            }

            // ElephStamp exit 2 means pending. An upgrade exit 0 is NOT itself
            // enough to label a receipt verified: require explicit file verification.
            if ($code === 2) {
                $next['status'] = 'pending';
            } else {
                $result = run_cli(['verify', $proof, '--file=' . $file, '--timeout=10', '--no-interaction']);
                if ($result === 0) {
                    $next['proof'] = base64_encode(read_proof($proof));
                    $next['status'] = 'verified';
                    $next['verified_at'] = gmdate('Y-m-d\\TH:i:s\\Z');
                } elseif ($result === 2) {
                    $next['status'] = 'pending';
                } else {
                    throw new \RuntimeException('Blockchain verification failed.');
                }
            }
        }
    } catch (\Throwable $e) {
        $next['status'] = 'error';
        $next['message'] = $e instanceof \RuntimeException ? $e->getMessage() : 'Timestamp processing failed.';
    } finally {
        if ($dir !== '' && is_dir($dir)) {
            foreach (['body.html.ots', 'body.html'] as $name) {
                if (is_file($dir . '/' . $name)) {
                    unlink($dir . '/' . $name);
                }
            }
            rmdir($dir);
        }
    }

    // A stale overlapping worker cannot replace a newer proof.
    if (update_post_meta($id, PREFIX . $hash, $next, $old) && $next['status'] === 'verified') {
        wp_clear_scheduled_hook(PROCESS, [$id, $hash]);
    }
}

// Native REST meta schema. The stored authoritative records are private post meta;
// project the five registered public fields from a single record at response time,
// rather than writing independently mutable copies of the checksum/status/proof.
function empty_public_meta(): array {
    return [
        'ots_sha256' => '',
        'ots_proof' => '',
        'ots_status' => 'not_timestamped',
        'ots_verified_at' => '',
        'ots_format' => FORMAT,
    ];
}

add_action('init', function () {
    foreach (empty_public_meta() as $key => $default) {
        register_post_meta('post', $key, [
            'type' => 'string',
            'single' => true,
            'default' => $default,
            'show_in_rest' => true,
            'auth_callback' => '__return_false',
        ]);
    }
});

function public_meta(int $id, ?string $live_body = null): array {
    $fields = empty_public_meta();
    $s = state($id);
    if (!$s) {
        return $fields;
    }
    if (($s['phase'] ?? '') === 'queued') {
        $fields['ots_status'] = empty($s['message']) ? 'queued' : 'error';
        return $fields;
    }
    $hash = (string) ($s['hash'] ?? '');
    $r = record($id, $hash);
    if (!$r) {
        $fields['ots_status'] = 'error';
        return $fields;
    }

    $fields['ots_sha256'] = $hash;
    $fields['ots_status'] = $r['status'];
    // Pending proof data is retained privately; only completed verified proofs are public.
    if ($r['status'] === 'verified') {
        $fields['ots_proof'] = $r['proof'];
        $fields['ots_verified_at'] = $r['verified_at'];
    }
    if ($live_body !== null && !hash_equals($hash, hash('sha256', $live_body))) {
        $fields['ots_status'] = 'modified';
    }
    return $fields;
}

add_filter('rest_prepare_post', function ($response, $post, $request) {
    $data = $response->get_data();
    if (!isset($data['meta']) || !is_array($data['meta'])) {
        return $response;
    }

    // Suppress all proof fields on private, draft and password-protected posts,
    // even for authenticated edit-context REST requests.
    if (!eligible($post)) {
        foreach (empty_public_meta() as $key => $unused) {
            unset($data['meta'][$key]);
        }
    } else {
        $body = $data['content']['rendered'] ?? null;
        // In edit context or meta-only requests, status refers to the saved snapshot.
        // Clients must compare the current body to the digest themselves.
        if ($request->get_param('context') === 'edit' || !is_string($body)) {
            $body = null;
        }
        $data['meta'] = array_replace($data['meta'], public_meta((int) $post->ID, $body));
    }
    $response->set_data($data);
    return $response;
}, 100, 3);

// One site-wide settings choice; no frontend, remote account, or API keys.
add_action('admin_init', function () {
    register_setting('wpsigning_settings', MODE, [
        'type' => 'string',
        'default' => 'manual',
        'sanitize_callback' => fn($v) => $v === 'automatic' ? 'automatic' : 'manual',
    ]);
});

add_action('admin_menu', function () {
    add_options_page('WP Signing', 'WP Signing', 'manage_options', 'wp-signing', __NAMESPACE__ . '\\settings_page');
});

function settings_page(): void {
    if (!current_user_can('manage_options')) {
        return;
    }
    $mode = get_option(MODE, 'manual');
    ?>
    <div class="wrap">
        <h1>WP Signing</h1>
        <form method="post" action="options.php">
            <?php settings_fields('wpsigning_settings'); ?>
            <table class="form-table" role="presentation">
                <tr><th scope="row">Timestamping mode</th><td>
                    <fieldset>
                        <label><input type="radio" name="<?php echo esc_attr(MODE); ?>" value="manual" <?php checked($mode, 'manual'); ?>> Manual (default)</label><br>
                        <label><input type="radio" name="<?php echo esc_attr(MODE); ?>" value="automatic" <?php checked($mode, 'automatic'); ?>> Automatically timestamp public posts when saved</label>
                        <p class="description">Both modes automatically timestamp subsequent saved versions of previously opted-in posts. Enabling automatic mode does not backfill untouched posts.</p>
                    </fieldset>
                </td></tr>
                <tr><th scope="row">ElephStamp CLI</th><td>
                    <code><?php echo esc_html(binary()); ?></code><br>
                    <?php echo ready() ? 'Executable detected (not a runtime test).' : 'Unavailable. Install ElephStamp and allow proc_open.'; ?>
                </td></tr>
                <tr><th scope="row">Confirmation checks</th><td>Hourly through WP-Cron</td></tr>
            </table>
            <?php submit_button(); ?>
        </form>
    </div>
    <?php
}

add_action('add_meta_boxes_post', function () {
    add_meta_box('wpsigning', 'WP Signing', __NAMESPACE__ . '\\panel', 'post', 'side', 'default');
});

add_action('admin_enqueue_scripts', function ($hook) {
    if (in_array($hook, ['post.php', 'post-new.php'], true) && get_current_screen()?->post_type === 'post') {
        wp_enqueue_script('wpsigning-panel', plugins_url('panel.js', __FILE__), [], VERSION, true);
    }
});

function panel(\WP_Post $post): void {
    if (!current_user_can('edit_post', $post->ID)) {
        return;
    }
    if (!eligible($post)) {
        echo '<p>Publish a public, non-password-protected post first.</p>';
        return;
    }
    $s = state($post->ID);
    $meta = public_meta($post->ID);
    $labels = [
        'not_timestamped' => 'Not timestamped',
        'queued' => 'Queued',
        'pending' => 'Pending Bitcoin confirmation',
        'verified' => 'Saved snapshot verified against Bitcoin',
        'error' => 'Needs retry',
        'modified' => 'Content modified',
    ];
    $status = $meta['ots_status'];
    $color = $status === 'verified' ? '#00844b' : ($status === 'error' ? '#b32d2e' : '#646970');
    echo '<p><strong style="color:' . esc_attr($color) . '">' . esc_html($labels[$status] ?? 'Unknown') . '</strong></p>';
    echo '<p>Timestamp the saved REST-rendered body. Save edits first.</p>';
    if ($meta['ots_sha256'] !== '') {
        echo '<p><code style="overflow-wrap:anywhere;white-space:normal">' . esc_html($meta['ots_sha256']) . '</code></p>';
    }
    $r = record($post->ID, (string) ($s['hash'] ?? ''));
    $message = $s['message'] ?? '';
    if ($message === '') {
        $message = $r['message'] ?? '';
    }
    if ($message !== '') {
        echo '<p>' . esc_html($message) . '</p>';
    }

    if (!ready()) {
        echo '<p>ElephStamp unavailable. See Settings &rarr; WP Signing.</p>';
    } else {
        echo '<button type="button" class="button button-primary wpsigning-start" data-url="' . esc_url(admin_url('admin-ajax.php')) .
            '" data-id="' . esc_attr((string) $post->ID) . '" data-nonce="' .
            esc_attr(wp_create_nonce('wpsigning_start_' . $post->ID)) . '">' .
            esc_html($status === 'not_timestamped' ? 'Timestamp saved post' : 'Check / retry') . '</button>';
        echo '<p class="wpsigning-result" role="status" aria-live="polite"></p>';
    }

    $history = [];
    foreach (get_post_meta($post->ID) as $key => $values) {
        if (str_starts_with($key, PREFIX)) {
            $hash = substr($key, strlen(PREFIX));
            $old = record($post->ID, $hash);
            if ($old) {
                $history[$hash] = $old;
            }
        }
    }
    if (!$history) {
        return;
    }
    uasort($history, fn($a, $b) => ($b['created'] ?? 0) <=> ($a['created'] ?? 0));
    echo '<details><summary>Saved versions (' . esc_html((string) count($history)) . ')</summary><ul>';
    foreach ($history as $hash => $old) {
        $base = ['action' => 'wpsigning_download', 'post' => $post->ID, 'hash' => $hash];
        $link = function (string $kind) use ($base, $post, $hash): string {
            return wp_nonce_url(add_query_arg($base + ['kind' => $kind], admin_url('admin-post.php')),
                'wpsigning_download_' . $post->ID . '_' . $hash . '_' . $kind);
        };
        echo '<li>' . esc_html(wp_date('Y-m-d H:i', (int) $old['created'])) . ' &mdash; ' .
            esc_html($labels[$old['status']] ?? 'Unknown') .
            '<br><a href="' . esc_url($link('snapshot')) . '">Snapshot</a>';
        if (!empty($old['proof'])) {
            echo ' &middot; <a href="' . esc_url($link('proof')) . '">.ots proof</a>';
        }
        echo '</li>';
    }
    echo '</ul></details>';
}

add_action('wp_ajax_wpsigning_start', function () {
    $id = absint($_POST['post'] ?? 0);
    check_ajax_referer('wpsigning_start_' . $id, 'nonce');
    if (!current_user_can('edit_post', $id) || !eligible(get_post($id))) {
        wp_send_json_error('Not permitted for this post.', 403);
    }
    if (!ready()) {
        wp_send_json_error('ElephStamp CLI unavailable.', 503);
    }
    if (!queue_capture($id)) {
        wp_send_json_error('Could not queue timestamp. Try again.', 500);
    }
    wp_send_json_success('Queued. Reload the editor after WP-Cron runs.');
});

add_action('admin_post_wpsigning_download', function () {
    $id = absint($_GET['post'] ?? 0);
    $hash = isset($_GET['hash']) && is_string($_GET['hash']) ? $_GET['hash'] : '';
    $kind = isset($_GET['kind']) && is_string($_GET['kind']) ? $_GET['kind'] : '';
    if (!current_user_can('edit_post', $id) || !valid_hash($hash) || !in_array($kind, ['snapshot', 'proof'], true)) {
        wp_die('Not permitted.', '', ['response' => 403]);
    }
    check_admin_referer('wpsigning_download_' . $id . '_' . $hash . '_' . $kind);
    $r = record($id, $hash);
    $bytes = isset($r[$kind]) ? base64_decode($r[$kind], true) : false;
    if (!is_string($bytes) || ($kind === 'proof' && $bytes === '')) {
        wp_die('File not available.', '', ['response' => 404]);
    }
    $filename = 'post-' . $id . '-' . $hash . '.html' . ($kind === 'proof' ? '.ots' : '');
    nocache_headers();
    header('Content-Type: application/octet-stream');
    header('X-Content-Type-Options: nosniff');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('Content-Length: ' . strlen($bytes));
    echo $bytes;
    exit;
});

register_deactivation_hook(__FILE__, function () {
    wp_unschedule_hook(CAPTURE);
    wp_unschedule_hook(PROCESS);
});
