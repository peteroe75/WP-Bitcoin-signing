<?php
/**
 * Plugin Name: WP Signing Shortcode
 * Description: Public snapshot and OpenTimestamps proof display.
 * Version: 0.1.0
 * Requires PHP: 8.5
 * License: GPL-2.0-or-later
 */

namespace WPSigningShortcode;

defined('ABSPATH') || exit;

const CACHE = '_wpsigning_shortcode_details';
const REFRESH = 'wpsigning_shortcode_refresh';

/**
 * Get the current public document record.
 */
function current(int $id): array {
    if (
        !function_exists('\WPSigning\eligible') ||
        !\WPSigning\eligible(get_post($id))
    ) {
        return [];
    }

    $state = \WPSigning\state($id);
    $hash = $state['hash'] ?? '';

    if (!is_string($hash) || !\WPSigning\valid_hash($hash)) {
        return [];
    }

    $record = \WPSigning\record($id, $hash);

    if (!$record) {
        return [];
    }

    return [
        'hash' => $hash,
        'record' => $record,
        'fingerprint' => hash(
            'sha256',
            $hash . '|' . $record['status'] . '|' . $record['proof']
        ),
    ];
}

/**
 * Cache receipt information in the background.
 */
add_action(REFRESH, __NAMESPACE__ . '\refresh');

function refresh(int $id): bool {
    $p = current($id);

    if (
        !$p ||
        empty($p['record']['proof']) ||
        !function_exists('\WPSigningInspector\run_cli')
    ) {
        return false;
    }

    $body = base64_decode($p['record']['snapshot'], true);
    $proof = base64_decode($p['record']['proof'], true);

    if (
        !is_string($body) ||
        !is_string($proof) ||
        $proof === '' ||
        strlen($body) > 5242880 ||
        strlen($proof) > 1048576 ||
        !hash_equals($p['hash'], hash('sha256', $body))
    ) {
        return false;
    }

    $cache = [
        'fingerprint' => $p['fingerprint'],
        'checked' => time(),
        'calendars' => [],
        'blocks' => [],
        'ok' => false,
    ];

    $dir = sys_get_temp_dir() . '/wpsigning-public-' .
        bin2hex(random_bytes(20));

    if (!mkdir($dir, 0700)) {
        return false;
    }

    $file = $dir . '/body.html';
    $ots = $file . '.ots';

    try {
        if (
            file_put_contents($file, $body) !== strlen($body) ||
            file_put_contents($ots, $proof) !== strlen($proof)
        ) {
            throw new \RuntimeException('Temporary write failed.');
        }

        $info = \WPSigningInspector\run_cli([
            'info',
            $ots,
            '--file=' . $file,
            '--json',
            '--no-interaction',
        ]);

        if (
            $info['exit'] !== 0 ||
            ($info['data']['file']['digest_matches'] ?? false) !== true ||
            ($info['data']['file']['digest'] ?? '') !== $p['hash']
        ) {
            throw new \RuntimeException('Receipt inspection failed.');
        }

        $cache['calendars'] = $info['data']['calendars'] ?? [];

        if ($p['record']['status'] === 'verified') {
            $verify = \WPSigningInspector\run_cli([
                'verify',
                $ots,
                '--file=' . $file,
                '--timeout=10',
                '--json',
                '--no-interaction',
            ]);

            $data = $verify['data'];

            if (
                $verify['exit'] === 0 &&
                ($data['verdict'] ?? '') === 'verified' &&
                ($data['file']['digest_matches'] ?? false) === true &&
                ($data['file']['digest'] ?? '') === $p['hash']
            ) {
                foreach ($data['bitcoin_attestations'] ?? [] as $row) {
                    $outcome = (string) ($row['outcome'] ?? '');

                    if (!preg_match('/^verified\b/i', $outcome)) {
                        continue;
                    }

                    $height = (int) ($row['block_height'] ?? 0);
                    $time = $row['block_time'] ?? '';

                    if ($height > 0) {
                        $cache['blocks'][$height] = $time;
                    }
                }

                ksort($cache['blocks']);
                $cache['ok'] = !empty($cache['blocks']);
            }
        }

    } catch (\Throwable $e) {
        // Leave unavailable details unverified.
    } finally {
        foreach ([$file, $ots] as $path) {
            if (is_file($path)) {
                unlink($path);
            }
        }

        rmdir($dir);
    }

    $latest = current($id);

    if (
        $latest &&
        $latest['fingerprint'] === $p['fingerprint']
    ) {
        update_post_meta($id, CACHE, $cache);
    }

    return $cache['ok'];
}

/**
 * Construct public snapshot and receipt URLs.
 */
function file_url(int $id, string $hash, string $kind): string {
    return add_query_arg([
        'action' => 'wpsigning_public_file',
        'post' => $id,
        'hash' => $hash,
        'kind' => $kind,
    ], admin_url('admin-post.php'));
}

/**
 * Public read-only file delivery.
 */
add_action(
    'admin_post_wpsigning_public_file',
    __NAMESPACE__ . '\serve_file'
);

add_action(
    'admin_post_nopriv_wpsigning_public_file',
    __NAMESPACE__ . '\serve_file'
);

function serve_file(): void {
    $id = absint($_GET['post'] ?? 0);
    $hash = $_GET['hash'] ?? '';
    $kind = $_GET['kind'] ?? '';

    $p = current($id);

    if (
        !$p ||
        !is_string($hash) ||
        !hash_equals($p['hash'], $hash) ||
        !in_array($kind, ['snapshot', 'proof', 'view'], true)
    ) {
        wp_die('Document unavailable.', '', ['response' => 404]);
    }

    $field = $kind === 'proof' ? 'proof' : 'snapshot';
    $bytes = base64_decode($p['record'][$field], true);

    if (
        !is_string($bytes) ||
        ($kind === 'proof' && $bytes === '') ||
        ($field === 'snapshot' &&
            !hash_equals($hash, hash('sha256', $bytes)))
    ) {
        wp_die('File unavailable.', '', ['response' => 404]);
    }

    $name = 'post-' . $id . '-' . $hash . '.html';

    if ($kind === 'proof') {
        $name .= '.ots';
    }

    nocache_headers();
    header('X-Content-Type-Options: nosniff');
    header('X-Robots-Tag: noindex, nofollow');
    header('Referrer-Policy: no-referrer');

    if ($kind === 'view') {
        // View the exact HTML bytes without executing scripts
        // or loading external resources.
        header('Content-Type: text/html; charset=UTF-8');
        header("Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    } else {
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' .
            $name . '"');
    }

    header('Content-Length: ' . strlen($bytes));
    echo $bytes;
    exit;
}

/**
 * Convert reported block time to UTC.
 */
function block_time($value): string {
    if (is_int($value) || ctype_digit((string) $value)) {
        $time = (int) $value;
    } elseif (
        is_string($value) &&
        preg_match('/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}/', $value)
    ) {
        $time = strtotime($value);
    } else {
        return '';
    }

    return $time > 0
        ? gmdate('F j, Y · H:i:s', $time) . ' UTC'
        : '';
}

/**
 * Render the public shortcode.
 */
add_shortcode('wpsigning', function (): string {
    // Exclude the proof panel from REST-rendered signed content.
    if (wp_is_rest_endpoint() || !is_singular('post')) {
        return '';
    }

    $id = get_queried_object_id();
    $p = current($id);

    if (!function_exists('\WPSigning\eligible') ||
        !\WPSigning\eligible(get_post($id))) {
        return '';
    }

    if (!$p) {
        return \WPSigning\state($id)
            ? '<p>Bitcoin timestamp pending.</p>'
            : '<p>Not timestamped.</p>';
    }

    $hash = $p['hash'];
    $record = $p['record'];

    $cache = get_post_meta($id, CACHE, true);

    if (
        !is_array($cache) ||
        ($cache['fingerprint'] ?? '') !== $p['fingerprint']
    ) {
        $cache = [];
    }

    if (
        !empty($record['proof']) &&
        function_exists('\WPSigningInspector\run_cli') &&
        (!$cache || (
            empty($cache['ok']) &&
            time() - ($cache['checked'] ?? 0) > HOUR_IN_SECONDS
        )) &&
        !wp_next_scheduled(REFRESH, [$id])
    ) {
        wp_schedule_single_event(time() + 5, REFRESH, [$id]);
    }

    $blocks = $cache['blocks'] ?? [];
    $calendars = $cache['calendars'] ?? [];

    $rest = add_query_arg([
        'context' => 'view',
        '_fields' => 'content.rendered',
    ], rest_url('wp/v2/posts/' . $id));

    add_action('wp_footer', __NAMESPACE__ . '\comparison_script');

    ob_start();
    ?>

    <section class="wpsigning-proof"
             style="border:1px solid #8885;padding:1.25em;border-radius:6px;overflow-wrap:anywhere">

        <strong>
            <?php echo $record['status'] === 'verified'
                ? 'Bitcoin timestamped'
                : 'Bitcoin timestamp pending'; ?>
        </strong>

        <?php if ($blocks): ?>
            <p>
                Verified existence by<br>
                <strong><?php
                    echo esc_html(block_time(reset($blocks))
                        ?: 'Block time unavailable');
                ?></strong>
            </p>
        <?php endif; ?>

        <hr>

        <p>
            <strong>Original SHA-256</strong><br>
            <code><?php echo esc_html($hash); ?></code>
        </p>

        <p>
            <button type="button"
                class="wpsigning-compare"
                data-sha="<?php echo esc_attr($hash); ?>"
                data-rest="<?php echo esc_url($rest); ?>"
                data-snapshot="<?php echo esc_url(
                    file_url($id, $hash, 'snapshot')
                ); ?>">
                Compare live post to snapshot
            </button>
        </p>

        <p class="wpsigning-result" role="status"></p>

        <p>
            <a href="<?php echo esc_url(
                file_url($id, $hash, 'view')
            ); ?>" target="_blank" rel="noopener noreferrer">
                View original snapshot
            </a>
        </p>

        <hr>

        <?php if ($calendars): ?>

            <table style="width:100%">
                <thead>
                    <tr>
                        <th>Calendar proof</th>
                        <th>Bitcoin block</th>
                    </tr>
                </thead>
                <tbody>
                <?php foreach ($calendars as $calendar):
                    $url = (string) ($calendar['url'] ?? '');
                    $host = wp_parse_url($url, PHP_URL_HOST);
                    $commitment = $calendar['commitment'] ?? '';

                    $name = match ($host) {
                        'alice.btc.calendar.opentimestamps.org' => 'Alice',
                        'finney.calendar.eternitywall.com' => 'Finney',
                        'btc.calendar.catallaxy.com' => 'Catallaxy',
                        default => $host ?: 'Calendar',
                    };

                    $valid_link =
                        wp_parse_url($url, PHP_URL_SCHEME) === 'https' &&
                        is_string($commitment) &&
                        preg_match('/\A(?:[a-f0-9]{2}){1,256}\z/i', $commitment);
                    ?>
                    <tr>
                        <td>
                            <?php if ($valid_link): ?>
                                <a href="<?php echo esc_url(
                                    rtrim($url, '/') . '/timestamp/' .
                                    $commitment
                                ); ?>">
                                    <?php echo esc_html($name); ?>
                                </a>
                            <?php else: ?>
                                <?php echo esc_html($name); ?>
                            <?php endif; ?>
                        </td>
                        <td>
                            <?php
                            $heights = $calendar['block_heights'] ?? [];

                            if (!$heights) {
                                echo 'Pending';
                            }

                            foreach ($heights as $height) {
                                $height = (int) $height;

                                if ($height < 1) {
                                    continue;
                                }

                                echo '<a href="' . esc_url(
                                    'https://mempool.space/block/' . $height
                                ) . '">' . esc_html((string) $height) . '</a>';

                                echo isset($blocks[$height])
                                    ? ' ✓<br>'
                                    : ' (reported)<br>';
                            }
                            ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>

        <?php else: ?>
            <p>Awaiting receipt details.</p>
        <?php endif; ?>

        <hr>

        <p>
            <a href="<?php echo esc_url(
                file_url($id, $hash, 'snapshot')
            ); ?>">Download snapshot (.html)</a>
        </p>

        <?php if (!empty($record['proof'])): ?>
            <p>
                <a href="<?php echo esc_url(
                    file_url($id, $hash, 'proof')
                ); ?>">Download OTS proof (.ots)</a>
            </p>
        <?php endif; ?>

        <small>Powered by OpenTimestamps</small>

    </section>

    <?php
    return ob_get_clean();
});

/**
 * Local browser checksum comparison.
 */
function comparison_script(): void {
    ?>
    <script>
    document.addEventListener('click', async function(event) {
        const button = event.target.closest('.wpsigning-compare');
        if (!button) return;

        const result = button.closest('.wpsigning-proof')
            .querySelector('.wpsigning-result');

        const sha256 = async bytes => {
            const digest = await crypto.subtle.digest("SHA-256", bytes);
            return Array.from(new Uint8Array(digest))
                .map(b => b.toString(16).padStart(2, "0"))
                .join("");
        };

        button.disabled = true;
        result.textContent = "Comparing checksums...";

        try {
            const [live, snapshot] = await Promise.all([
                fetch(button.dataset.rest, {
                    cache: "no-store",
                    credentials: "omit"
                }),
                fetch(button.dataset.snapshot, {
                    cache: "no-store",
                    credentials: "omit"
                })
            ]);

            if (!live.ok || !snapshot.ok) {
                throw new Error("Document unavailable");
            }

            const data = await live.json();

            if (typeof data.content?.rendered !== "string") {
                throw new Error("Content unavailable");
            }

            const liveHash = await sha256(
                new TextEncoder().encode(data.content.rendered)
            );

            const snapshotHash = await sha256(
                await snapshot.arrayBuffer()
            );

            const expected = button.dataset.sha;

            if (snapshotHash !== expected) {
                result.textContent = "Warning: snapshot checksum mismatch.";
            } else if (liveHash === snapshotHash) {
                result.textContent = "✓ Live post matches original snapshot.";
            } else {
                result.textContent = "Live post differs from original snapshot. Live SHA-256: " + liveHash;
            }

        } catch (error) {
            result.textContent = "Unable to compare checksums.";
        } finally {
            button.disabled = false;
        }
    });
    </script>
    <?php
}
