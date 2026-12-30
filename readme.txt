Human written explanation: https://proe.whimm.ing/about/how-to-send-yourself-a-certified-letter-with-bitcoin/

=== WP Signing ===
Stable tag: 0.2.0
Requires at least: 7.0
Requires PHP: 8.5
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Standalone WordPress timestamping utility. Native post metadata and REST API.
No ActivityPub integration, frontend widget, account, wallet, custom REST
endpoint, custom database table or bundled dependencies.

== Install ==

Install ElephStamp 1.6+ as a system executable using its verified upstream PHAR
or Composer-managed distribution. Official project:
https://github.com/CondorcetVote/Elephstamp
https://github.com/CondorcetVote/Elephstamp/blob/HEAD/CLI-INSTALL.md

PHP CLI 8.5+ with mbstring is required by ElephStamp. curl is recommended.
Keep the executable, PHP interpreter and dependencies owned by a trusted
administrator, not writable by the web server. Ensure the executable works
under the intended web/PHP cron account, for example:
    sudo -u www-data /usr/local/bin/elephstamp --version

The plugin expects the executable at /usr/local/bin/elephstamp by default.
For a different absolute path, set in wp-config.php:
    define('WP_SIGNING_ELEPHSTAMP', '/opt/elephstamp/vendor/bin/elephstamp');

Enable proc_open in the actual web/cron PHP configuration. Linux is assumed.
Allow the CLI to use its default public calendars and Bitcoin block explorer
over outbound HTTPS. The default explorer is mempool.space; this is an
external blockchain data source, not a plugin account or subscription.

Upload the ZIP through Plugins > Add New > Upload Plugin and activate.
Settings > WP Signing lets administrators choose Manual or Automatic.
Manual is the default. Open a published, public, non-password-protected post,
find the WP Signing metabox, and click Timestamp saved post.
Save changes before clicking. The editor displays status on reload.

== How it works ==

1. Capture eligible posts through a local call to the native WordPress REST
   controller, using context=view and _fields=content.rendered as an anonymous
   reader. Hash the exact UTF-8 bytes of that decoded string, without JSON
   encoding, trimming, HTML normalization or reserialization.
2. Retain the body snapshot privately in native post metadata keyed by SHA-256.
   A current-version pointer identifies the selected record.
3. Queue ElephStamp stamp using a private temporary directory and no shell.
   The initial proof is checked against the saved file using elephstamp info.
4. Hourly while pending, run upgrade. Exit code 2 means still pending.
   Exit code 0 triggers explicit verify against the retained original bytes.
   Only verify exit code 0 sets status verified.
5. Expose the current record through five registered, read-only REST meta
   properties. The values are projected from the authoritative private record
   in rest_prepare_post instead of storing duplicated public values.

After a manual opt-in, every subsequent save of that public post is eligible
for automatic timestamping. Automatic mode opts in public posts when saved.
Enabling automatic mode does not timestamp pre-existing untouched posts.
If a save results in identical rendered bytes, reuse the prior proof instead
of making another request. Changed bodies get independent records.
Updates don't overwrite prior snapshots or proofs. A new capture becomes
current only if no newer save superseded it. Historical versions can be
downloaded by an editor from the metabox.

Unpublished or password-protected posts are not stamped and no public REST
proof fields are emitted. Formerly published data may already have been copied
by others; making a post private cannot revoke proofs already exported.

The plugin does not attempt to prove authorship, truth, publication time, an
entire page, author, title, attached file bytes or external assets. The proof
shows only that the retained body bytes existed no later than the attested
Bitcoin block. No private signing key is used.

== Read or check a public proof ==

Use the native REST API, with no custom route:
    curl -s 'https://example.com/wp-json/wp/v2/posts/123?_fields=content.rendered,meta' | jq .

Native meta keys:
    ots_sha256       lowercase hexadecimal SHA-256 of exact body bytes
    ots_proof        base64-encoded .ots receipt (only populated once verified)
    ots_status       not_timestamped, queued, pending, verified, modified, error
    ots_verified_at  ISO 8601 UTC time of last successful verification
    ots_format       wp-rendered-content-v1

Always independently calculate SHA-256 over the decoded content.rendered
string in UTF-8. Compare with ots_sha256. Do not hash the JSON wire encoding.
A full REST response reports modified if the current rendered body differs
from the stored digest. The proof and time then refer to the earlier snapshot;
they are not proof of the changed body. For a meta-only or edit-context
response, status refers to the retained version only, not a live comparison.
An empty proof is not verification. The API's status is a server's report,
not itself cryptographic evidence.

For offline file comparison and blockchain verification, download the exact
body snapshot and matching proof through the editor, then run:
    elephstamp verify post-ID-HASH.html.ots --file=post-ID-HASH.html
Alternatively reconstruct the body from the matching live API content without
adding a newline, base64-decode ots_proof into body.html.ots, and verify with
the interoperable OpenTimestamps client. If the live digest differs, retrieve
the saved snapshot from the publisher.

== Scheduling and operations ==

WP-Cron is traffic-triggered by default. Run cron reliably on your server;
for example, with WP-CLI under the site's web account:
    */5 * * * * cd /var/www/example && /usr/local/bin/wp cron event run --due-now
Set DISABLE_WP_CRON only if another scheduler is running.
Two sequential bounded CLI processes may take up to 90 seconds. Set the cron
PHP execution limit appropriately. The initial capture and stamp are separate
near-term cron jobs; upgrades retry hourly until verified while eligible.
If a post is unpublished, processing stops. On republish, the current version
is recaptured. Deactivation cancels queued events but retains records; after
reactivation, use Check / retry or save the post to restart its current proof.
Historical pending jobs canceled by deactivation are not restored automatically.
Deleting a post deletes its stored records. Export any evidence you want to keep.

Context-sensitive dynamic blocks and third-party filters can produce different
REST content depending on current user, time, request, or environment. We use
the native controller internally (no loopback HTTP), but some plugins behave
differently in a cron dispatch. Such posts can report modified in the live
REST response without a save; they are not silently marked newly verified.
The plugin does not scan all posts continually. Use Check / retry to capture a
new rendering. No snapshot is created on ordinary visitor requests.
The plugin is designed for stable public posts; test dynamic blocks on staging.

== Staging checklist ==

* PHP 8.5: php -l wp-signing.php; confirm the CLI as the cron account.
* Activate; check Settings > WP Signing and the post metabox.
* Use a published public post and click Timestamp saved post. Run due cron
  twice (initial capture and submission are separate). Observe queued/pending.
* Fetch the native REST endpoint. Confirm the decoded body SHA-256 matches
  meta.ots_sha256; the proof stays empty until successful blockchain verification.
* Wait for confirmation; run due cron. Verify that the snapshot/proof download
  pair verifies with the real CLI. Check the REST receipt and verification time.
* Edit the post body and save. The new digest must get a separate record;
  the previous evidence must remain downloadable. Saving unchanged content
  must reuse the matching record.
* Verify that password-protected, private and draft posts cannot be queued;
  their REST representation must not expose WP Signing metadata.
* With a user without edit permission, confirm the AJAX and download actions
  are denied. Attempt REST writes to ots_* as an editor; they must be denied.
* Check manual mode and automatic mode independently. Disable or move the CLI
  to confirm graceful handling of errors, then restore it and use Check / retry.
* On dynamic content, compare the actual external REST rendering with the
  captured snapshot before relying on the verified status.

This is a pre-production prototype. A real WordPress/PHP 8.5/ElephStamp
integration test is required before production use. Version 0.1.0 used a
different snapshot format; its private proof metadata is left intact but is
not imported into this version. Export those original proofs before replacing
an installation of the old plugin.
