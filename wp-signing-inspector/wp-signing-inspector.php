<?php
/**
 * Plugin Name: WP Signing Inspector
 * Description: Read-only administration tool for existing WP Signing v0.2.0 receipts. Inspect or verify them with ElephStamp.
 * Version: 0.1.0
 * Requires at least: 7.0
 * Requires PHP: 8.5
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */

namespace WPSigningInspector;

defined('ABSPATH') || exit;

const STATE = '_wpsigning_v2_current';
const PREFIX = '_wpsigning_v2_record_';
const PAGE = 'wp-signing-inspector';
const LIMIT_BODY = 5242880;
const LIMIT_PROOF = 1048576;
const LIMIT_OUTPUT = 2097152;

function valid_hash($value): bool {
    return is_string($value) && preg_match('/\A[a-f0-9]{64}\z/', $value) === 1;
}

function binary(): string {
    return defined('WP_SIGNING_ELEPHSTAMP') ? (string) WP_SIGNING_ELEPHSTAMP : '/usr/local/bin/elephstamp';
}

function ready(): bool {
    $path = binary();
    return function_exists('proc_open') && $path !== '' && $path[0] === '/'
        && is_file($path) && is_executable($path);
}

function page_url(int $id = 0): string {
    return add_query_arg(['page' => PAGE, 'post_id' => $id], admin_url('tools.php'));
}

function request_id(array $input): int {
    return isset($input['post_id']) && is_scalar($input['post_id']) ? absint($input['post_id']) : 0;
}

function can_inspect(int $id): bool {
    if (!$id || !current_user_can('manage_options') || !current_user_can('edit_post', $id)) {
        return false;
    }
    $post = get_post($id);
    return $post instanceof \WP_Post && $post->post_type === 'post';
}

function get_receipt(int $id, string $hash): array {
    if (!can_inspect($id) || !valid_hash($hash)) {
        throw new \RuntimeException('Invalid post or snapshot selection.');
    }
    $record = get_post_meta($id, PREFIX . $hash, true);
    if (!is_array($record) || !isset($record['snapshot'], $record['proof'])) {
        throw new \RuntimeException('No saved WP Signing record for this digest.');
    }
    if (!is_string($record['snapshot']) || !is_string($record['proof'])
        || strlen($record['snapshot']) > (int) ceil(LIMIT_BODY / 3) * 4
        || strlen($record['proof']) > (int) ceil(LIMIT_PROOF / 3) * 4) {
        throw new \RuntimeException('Stored record is outside the inspector size limits.');
    }
    $body = base64_decode($record['snapshot'], true);
    $proof = base64_decode($record['proof'], true);
    if (!is_string($body) || !hash_equals($hash, hash('sha256', $body))) {
        throw new \RuntimeException('The private snapshot does not match its stored SHA-256.');
    }
    if (!is_string($proof) || $proof === '') {
        throw new \RuntimeException('This version does not have an .ots receipt yet. Let WP Signing submit it first.');
    }
    return [$body, $proof];
}

// Fixed argument array; no shell, user-supplied commands, or public execution endpoint.
function run_cli(array $args): array {
    if (!ready()) {
        throw new \RuntimeException('ElephStamp CLI unavailable to this PHP process. Check proc_open and the executable path.');
    }
    $descriptors = [
        0 => ['file', '/dev/null', 'r'],
        1 => ['pipe', 'w'],
        2 => ['file', '/dev/null', 'w'],
    ];
    $process = proc_open(array_merge([binary()], $args), $descriptors, $pipes, null, null, ['bypass_shell' => true]);
    if (!is_resource($process)) {
        throw new \RuntimeException('Could not start ElephStamp.');
    }

    $out = '';
    $exit = -1;
    $deadline = microtime(true) + 40;
    try {
        stream_set_blocking($pipes[1], false);
        while (true) {
            $chunk = stream_get_contents($pipes[1], LIMIT_OUTPUT - strlen($out) + 1);
            if (is_string($chunk)) {
                $out .= $chunk;
            }
            if (strlen($out) > LIMIT_OUTPUT) {
                throw new \RuntimeException('ElephStamp returned too much output.');
            }
            $status = proc_get_status($process);
            if (!$status['running']) {
                $exit = (int) $status['exitcode'];
                $chunk = stream_get_contents($pipes[1], LIMIT_OUTPUT - strlen($out) + 1);
                if (is_string($chunk)) {
                    $out .= $chunk;
                }
                if (strlen($out) > LIMIT_OUTPUT) {
                    throw new \RuntimeException('ElephStamp returned too much output.');
                }
                break;
            }
            if (microtime(true) >= $deadline) {
                throw new \RuntimeException('ElephStamp timed out.');
            }
            usleep(100000);
        }
    } catch (\Throwable $e) {
        proc_terminate($process, 9);
        throw $e;
    } finally {
        fclose($pipes[1]);
        $closed = proc_close($process);
    }
    if ($exit < 0) {
        $exit = $closed;
    }

    try {
        $data = json_decode($out, true, 64, JSON_THROW_ON_ERROR);
    } catch (\JsonException $e) {
        throw new \RuntimeException('ElephStamp did not return a valid JSON report (exit code ' . $exit . ').');
    }
    if (!is_array($data) || array_is_list($data)) {
        throw new \RuntimeException('Unexpected ElephStamp report format.');
    }
    return ['exit' => $exit, 'data' => $data];
}

function inspect(int $id, string $hash, string $action): array {
    if (!in_array($action, ['info', 'verify'], true)) {
        throw new \RuntimeException('Unknown inspection action.');
    }
    [$body, $proof] = get_receipt($id, $hash);
    $dir = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'wpsigning-inspector-' . bin2hex(random_bytes(20));
    if (!mkdir($dir, 0700)) {
        throw new \RuntimeException('Could not create private temporary directory.');
    }

    $file = $dir . '/body.html';
    $receipt = $file . '.ots';
    try {
        if (file_put_contents($file, $body, LOCK_EX) !== strlen($body)
            || file_put_contents($receipt, $proof, LOCK_EX) !== strlen($proof)) {
            throw new \RuntimeException('Could not write private temporary files.');
        }
        $args = [$action, $receipt, '--file=' . $file, '--json', '--no-interaction'];
        if ($action === 'verify') {
            $args[] = '--timeout=10';
        }
        return run_cli($args);
    } finally {
        foreach ([$file, $receipt] as $path) {
            if (is_file($path)) {
                unlink($path);
            }
        }
        rmdir($dir);
    }
}

add_action('admin_menu', function () {
    add_management_page('WP Signing Inspector', 'WP Signing Inspector', 'manage_options', PAGE, __NAMESPACE__ . '\\render_page');
});

add_action('add_meta_boxes_post', function () {
    if (current_user_can('manage_options')) {
        add_meta_box('wpsigning_inspector', 'Proof inspector', __NAMESPACE__ . '\\render_link', 'post', 'side', 'low');
    }
});

function render_link(\WP_Post $post): void {
    if (!can_inspect($post->ID)) {
        return;
    }
    if (!get_post_meta($post->ID, STATE, true)) {
        echo '<p>No WP Signing record for this post yet.</p>';
        return;
    }
    echo '<p><a class="button" href="' . esc_url(page_url($post->ID)) . '">Inspect saved proof</a></p>';
}

function versions(int $id): array {
    $versions = [];
    foreach (get_post_meta($id) as $key => $values) {
        if (!str_starts_with($key, PREFIX)) {
            continue;
        }
        $hash = substr($key, strlen(PREFIX));
        if (!valid_hash($hash)) {
            continue;
        }
        $record = get_post_meta($id, $key, true);
        if (is_array($record) && !empty($record['proof'])) {
            $versions[$hash] = $record;
        }
    }
    uasort($versions, fn($a, $b) => (int) ($b['created'] ?? 0) <=> (int) ($a['created'] ?? 0));
    return $versions;
}

function field($value): string {
    return is_string($value) || is_int($value) ? (string) $value : '';
}

function explorer_url(array $row): string {
    $txid = $row['transaction_id'] ?? null;
    $block_hash = $row['block_hash'] ?? null;
    $height = $row['block_height'] ?? null;
    if (valid_hash($txid)) {
        return 'https://mempool.space/tx/' . $txid;
    }
    if (valid_hash($block_hash)) {
        return 'https://mempool.space/block/' . $block_hash;
    }
    if (is_int($height) && $height > 0) {
        return 'https://mempool.space/block/' . $height;
    }
    return '';
}

function render_report(array $result, string $action, string $hash): void {
    $data = $result['data'];
    $exit = $result['exit'];
    $file = is_array($data['file'] ?? null) ? $data['file'] : [];
    $match = ($file['digest_matches'] ?? null) === true
        && valid_hash($file['digest'] ?? null)
        && hash_equals($hash, $file['digest']);

    if ($action === 'info') {
        $headline = 'Offline receipt inspection';
        $explanation = 'The data below is derived from the saved receipt, not independently checked against Bitcoin.';
    } elseif ($exit === 0 && ($data['verdict'] ?? '') === 'verified' && $match) {
        $headline = 'Verified against Bitcoin';
        $explanation = 'ElephStamp verified the receipt against the exact saved snapshot and its configured blockchain data source.';
    } elseif ($exit === 2) {
        $headline = 'Not yet verifiable';
        $explanation = 'The proof may be pending, confirmations may be insufficient, or the blockchain data source may be unreachable.';
    } else {
        $headline = 'Verification did not succeed';
        $explanation = 'Do not treat the receipt as independently verified by this run.';
    }

    echo '<hr><h2>' . esc_html($headline) . '</h2><p>' . esc_html($explanation) . '</p>';
    echo '<p><strong>Exit code:</strong> ' . esc_html((string) $exit) .
        ' &middot; <strong>Receipt status:</strong> ' . esc_html(field($data['verdict'] ?? $data['status'] ?? 'unknown')) .
        ' &middot; <strong>Snapshot digest check:</strong> ' . esc_html($match ? 'Matches' : 'Not established') . '</p>';
    if (!empty($data['source'])) {
        echo '<p><strong>Blockchain data source:</strong> ' . esc_html(field($data['source'])) . '</p>';
    }

    $rows = $data['bitcoin_attestations'] ?? [];
    if (is_array($rows) && $rows) {
        echo '<h3>Bitcoin attestations</h3><table class="widefat striped"><thead><tr><th>Block</th><th>Transaction ID</th><th>Block time (UTC as reported)</th><th>Result</th><th>Explorer</th></tr></thead><tbody>';
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            $url = explorer_url($row);
            echo '<tr><td>' . esc_html(field($row['block_height'] ?? null)) . '</td><td style="overflow-wrap:anywhere"><code>' .
                esc_html(valid_hash($row['transaction_id'] ?? null) ? $row['transaction_id'] : 'Unavailable') .
                '</code></td><td>' . esc_html(field($row['block_time'] ?? null) ?: 'Unavailable') . '</td><td>' .
                esc_html($action === 'info' ? 'Claim in receipt' : field($row['outcome'] ?? 'Unknown')) .
                '</td><td>';
            if ($url !== '') {
                echo '<a target="_blank" rel="noopener noreferrer" href="' . esc_url($url) . '">mempool.space</a>';
            }
            echo '</td></tr>';
        }
        echo '</tbody></table>';
    } else {
        echo '<p>No Bitcoin attestation was returned yet. The pending receipt may still list calendars below.</p>';
    }

    $calendars = $data['calendars'] ?? [];
    if (is_array($calendars) && $calendars) {
        echo '<h3>Calendar submissions in receipt</h3><ul>';
        foreach ($calendars as $calendar) {
            if (is_array($calendar)) {
                echo '<li>' . esc_html(field($calendar['url'] ?? '')) .
                    ' &mdash; ' . esc_html(($calendar['confirmed'] ?? false) === true ? 'Has attestation' : 'Pending / not confirmed in receipt') . '</li>';
            }
        }
        echo '</ul>';
    }
    echo '<details open><summary><strong>Full ElephStamp JSON</strong></summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere;background:#fff;border:1px solid #c3c4c7;padding:12px">' .
        esc_html((string) wp_json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) . '</pre></details>';
}

function render_page(): void {
    if (!current_user_can('manage_options')) {
        wp_die('Not permitted.', '', ['response' => 403]);
    }

    $posted = ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST';
    $id = request_id($posted ? $_POST : $_GET);
    $recent = get_posts([
        'post_type' => 'post',
        'post_status' => 'any',
        'meta_key' => STATE,
        'posts_per_page' => 15,
        'orderby' => 'modified',
        'order' => 'DESC',
        'fields' => 'ids',
    ]);
    if (!$id) {
        foreach ($recent as $candidate) {
            if (can_inspect((int) $candidate)) {
                $id = (int) $candidate;
                break;
            }
        }
    }

    echo '<div class="wrap"><h1>WP Signing Inspector</h1><p>Read-only inspection of existing saved proofs. No stamping, upgrades or changes to posts or metadata.</p>';
    echo '<p><strong>ElephStamp:</strong> <code>' . esc_html(binary()) . '</code> &mdash; ' .
        esc_html(ready() ? 'Executable detected' : 'Unavailable to PHP') . '</p>';
    echo '<form method="get" action="' . esc_url(admin_url('tools.php')) . '"><input type="hidden" name="page" value="' .
        esc_attr(PAGE) . '"><label for="wpsigning-post-id">Post ID </label><input type="number" min="1" required id="wpsigning-post-id" name="post_id" value="' .
        esc_attr($id > 0 ? (string) $id : '') . '"> <button class="button">Load post</button></form>';
    if ($recent) {
        echo '<p>Recent timestamped posts:</p><ul>';
        foreach ($recent as $candidate) {
            $candidate = (int) $candidate;
            if (can_inspect($candidate)) {
                echo '<li><a href="' . esc_url(page_url($candidate)) . '">' . esc_html('#' . $candidate . ' ' . get_the_title($candidate)) . '</a></li>';
            }
        }
        echo '</ul>';
    }

    if (!can_inspect($id)) {
        echo '<p>Select an accessible WordPress post with an existing WP Signing receipt.</p></div>';
        return;
    }

    $rows = versions($id);
    $state = get_post_meta($id, STATE, true);
    $current = is_array($state) ? (string) ($state['hash'] ?? '') : '';
    if (!$rows) {
        echo '<p>No saved .ots receipts for this post. If its status is queued, run the original WP Signing cron jobs first.</p></div>';
        return;
    }

    $selected = isset($_POST['proof_hash']) && is_string($_POST['proof_hash']) ? $_POST['proof_hash'] : '';
    if (!isset($rows[$selected])) {
        $selected = isset($rows[$current]) ? $current : (string) array_key_first($rows);
    }
    echo '<hr><h2>' . esc_html('#' . $id . ' ' . get_the_title($id)) . '</h2><form method="post" action="' . esc_url(page_url($id)) . '">';
    wp_nonce_field('wpsigning_inspector_' . $id);
    echo '<input type="hidden" name="post_id" value="' . esc_attr((string) $id) . '">';
    echo '<label for="wpsigning-proof-hash">Saved version </label><select id="wpsigning-proof-hash" name="proof_hash" style="max-width:100%">';
    foreach ($rows as $hash => $row) {
        $date = !empty($row['created']) ? wp_date('Y-m-d H:i', (int) $row['created']) : '';
        $label = trim($date . ' · ' . field($row['status'] ?? 'Unknown') . ' · ' . substr($hash, 0, 12) . '…' . ($hash === $current ? ' (current)' : ''));
        echo '<option value="' . esc_attr($hash) . '" ' . selected($selected, $hash, false) . '>' . esc_html($label) . '</option>';
    }
    echo '</select><p><button type="submit" name="inspect_action" value="info" class="button button-primary">Inspect proof (offline)</button> ';
    echo '<button type="submit" name="inspect_action" value="verify" class="button">Verify against Bitcoin</button></p>';
    echo '<p class="description">Verification may take several seconds and uses ElephStamp’s configured blockchain data source. Pending proofs must be upgraded by WP Signing.</p></form>';

    if ($posted) {
        check_admin_referer('wpsigning_inspector_' . $id);
        $action = isset($_POST['inspect_action']) && is_string($_POST['inspect_action']) ? $_POST['inspect_action'] : '';
        $requested = isset($_POST['proof_hash']) && is_string($_POST['proof_hash']) ? $_POST['proof_hash'] : '';
        try {
            // Never silently fall back to a different receipt on a malformed POST.
            if (!valid_hash($requested) || !isset($rows[$requested])) {
                throw new \RuntimeException('Select an existing saved proof.');
            }
            render_report(inspect($id, $requested, $action), $action, $requested);
        } catch (\Throwable $e) {
            echo '<div class="notice notice-error inline"><p>' .
                esc_html($e instanceof \RuntimeException ? $e->getMessage() : 'Inspection failed.') . '</p></div>';
        }
    }
    echo '</div>';
}
