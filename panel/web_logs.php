<?php
declare(strict_types=1);

if (empty($resources['ok']) || !is_array($resources['lines'] ?? null)):
?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Web logs are unavailable.') ?></p>
<?php return; endif; ?>
<section>
<p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=web-domain&amp;domain=<?= rawurlencode($domain) ?>">Back to domain</a></p>
<h2><?= $escape($domain) ?> / <?= $escape($resources['log_type'] ?? '') ?> log</h2>
<p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;web_log_download=<?= rawurlencode($domain) ?>&amp;log_type=<?= rawurlencode($resources['log_type'] ?? '') ?>">Download complete log</a></p>
<pre style="overflow:auto;max-height:70vh"><?= $escape(implode("\n", $resources['lines'])) ?></pre>
</section>
