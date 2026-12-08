<?php
declare(strict_types=1);

if (empty($resources['ok']) || !is_array($resources['records'] ?? null)): ?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Mail DNS records are unavailable.') ?></p>
<?php return; endif; ?>
<section><p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=mail-domain&amp;domain=<?= rawurlencode($domain) ?>">Back to MAIL domain</a></p>
<h2>DNS records / <?= $escape($domain) ?></h2>
<p>Publish these records at your DNS provider when DNS for this domain is hosted outside Hestia. Some providers expect a relative name instead of the full name shown here.</p>
<table><thead><tr><th>Name</th><th>Type</th><th>Priority</th><th>TTL</th><th>Value</th></tr></thead><tbody>
<?php foreach ($resources['records'] as $record): if (!is_array($record)) continue; ?>
<tr><td><code><?= $escape($record['name'] ?? '') ?></code></td><td><?= $escape($record['type'] ?? '') ?></td><td><?= $escape($record['priority'] ?? '') ?></td><td><?= $escape($record['ttl'] ?? '') ?></td><td style="overflow-wrap:anywhere"><code><?= $escape($record['value'] ?? '') ?></code></td></tr>
<?php endforeach; ?>
</tbody></table></section>
