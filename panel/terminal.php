<?php
declare(strict_types=1);

if (empty($terminal['ok'])): ?>
<section><h2><?= $escape($selectedCustomer) ?> / Terminal</h2><p class="notice error"><?= $escape($terminal['error'] ?? 'Customer terminal is unavailable.') ?></p></section>
<?php elseif ($readOnly): ?>
<section><h2><?= $escape($selectedCustomer) ?> / Terminal</h2><p class="muted">Terminal access is unavailable in read-only mode.</p></section>
<?php else: ?>
<section id="reseller-terminal" data-customer="<?= $escape($selectedCustomer) ?>" data-token="<?= $escape($token) ?>" data-terminal-id="<?= $escape($terminal['terminal_id'] ?? '') ?>">
<h2><?= $escape($selectedCustomer) ?> / Terminal</h2>
<p class="muted">Commands run with this customer's Hestia shell permissions. The session closes after inactivity or when you leave this page.</p>
<div class="actions"><button type="button" class="button terminal-start">Open terminal</button><button type="button" class="button terminal-close" disabled>Close terminal</button></div>
<p class="terminal-status" role="status">Ready.</p>
<div class="terminal-screen" aria-label="Customer terminal"></div>
</section>
<script type="module" src="/plugins/reseller/terminal.js"></script>
<?php endif; ?>
