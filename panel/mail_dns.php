<?php
declare(strict_types=1);

if (empty($resources['ok']) || !is_array($resources['records'] ?? null)): ?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Mail DNS records are unavailable.') ?></p>
<?php return; endif; ?>
<section><p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=mail-domain&amp;domain=<?= rawurlencode($domain) ?>">Back to MAIL domain</a></p>
<h2>DNS records / <?= $escape($domain) ?></h2>
<p>Publish these records at your DNS provider when DNS for this domain is hosted outside Hestia. Some providers expect a relative name instead of the full name shown here.</p>
<div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Name</div><div class="units-table-cell" role="columnheader">Type</div><div class="units-table-cell" role="columnheader">Priority</div><div class="units-table-cell" role="columnheader">TTL</div><div class="units-table-cell" role="columnheader">Value</div></div>
<?php foreach ($resources['records'] as $record): if (!is_array($record)) continue; ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><code><?= $escape($record['name'] ?? '') ?></code></div><div class="units-table-cell" role="cell"><?= $escape($record['type'] ?? '') ?></div><div class="units-table-cell" role="cell"><?= $escape($record['priority'] ?? '') ?></div><div class="units-table-cell" role="cell"><?= $escape($record['ttl'] ?? '') ?></div><div class="units-table-cell" role="cell" style="overflow-wrap:anywhere"><code><?= $escape($record['value'] ?? '') ?></code></div></div>
<?php endforeach; ?>
</div></section>
