<?php
declare(strict_types=1);

$forwardList = array_values(array_filter(explode(',', (string) ($item['FWD'] ?? ''))));
$discardConfigured = $forwardList === [':blackhole:'];
$discardActive = $discardConfigured && ($item['FWD_ONLY'] ?? '') === 'yes';
$mixedDiscard = in_array(':blackhole:', $forwardList, true) && !$discardConfigured;
?>
<details><summary>Delivery and forwarding<?= $discardActive ? ' (discarding all mail)' : ($discardConfigured ? ' (discard-all incomplete)' : '') ?></summary>
<?php if ($mixedDiscard): ?>
<p class="notice error">This mailbox has conflicting forwarding settings. Ask the administrator to correct them.</p>
<?php elseif ($discardConfigured): ?>
<?php if (!$discardActive): ?><p class="notice error">Hestia is still storing mail in this mailbox. Complete discard-all to stop local delivery.</p><?php endif; ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><input type="hidden" name="operation" value="<?= $discardActive ? 'discard-disable' : 'discard-enable' ?>"><label class="form-label">Type <?= $escape($name) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= $discardActive ? 'Stop discarding mail' : 'Complete discard-all' ?></button></form>
<?php else: ?>
<?php foreach ($forwardList as $forward): ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><input type="hidden" name="operation" value="forward-delete"><input type="hidden" name="forward" value="<?= $escape($forward) ?>"><label class="form-label">Type <?= $escape($forward) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly || (($item['FWD_ONLY'] ?? '') === 'yes' && count($forwardList) === 1) ? 'disabled' : '' ?>>Remove forward</button></form>
<?php endforeach; ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><input type="hidden" name="operation" value="forward-add"><label class="form-label">Forward to<input class="form-control" name="forward" type="email" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Add forward</button></form>
<?php if ($forwardList): ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><input type="hidden" name="operation" value="<?= ($item['FWD_ONLY'] ?? '') === 'yes' ? 'forward-only-disable' : 'forward-only-enable' ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= ($item['FWD_ONLY'] ?? '') === 'yes' ? 'Store forwarded mail' : 'Do not store forwarded mail' ?></button></form>
<?php elseif (($item['FWD_ONLY'] ?? '') === 'yes'): ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><input type="hidden" name="operation" value="forward-only-disable"><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Store mail in mailbox</button></form>
<?php else: ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><input type="hidden" name="operation" value="discard-enable"><label class="form-label">Type <?= $escape($name) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Discard all incoming mail</button></form>
<?php endif; ?>
<?php endif; ?>
</details>
