<?php
declare(strict_types=1);

$certificateMetadata = $resources['certificate_metadata'] ?? null;
if (($item['SSL'] ?? '') === 'yes'):
    if (is_array($certificateMetadata)):
?>
<div class="units-table" role="table">
<?php foreach (['SUBJECT' => 'Subject', 'ALIASES' => 'Aliases',
               'NOT_BEFORE' => 'Valid from', 'NOT_AFTER' => 'Valid until',
               'SIGNATURE' => 'Signature', 'PUB_KEY' => 'Public key',
               'ISSUER' => 'Issuer'] as $field => $label): ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="columnheader"><?= $escape($label) ?></div><div class="units-table-cell" role="cell"><?= $escape($certificateMetadata[$field] ?? '') ?></div></div>
<?php endforeach; ?>
</div>
<?php elseif (!empty($resources['certificate_error'])): ?>
<p class="notice error"><?= $escape($resources['certificate_error']) ?></p>
<?php endif; ?>
<?php if (is_array($certificateSecret) && is_array($certificateSecret['pem'] ?? null)): ?>
<div class="notice"><p>Certificate and private key for <?= $escape($domain) ?>. Close this page when finished.</p>
<?php foreach (['CRT' => 'Certificate', 'KEY' => 'Private key', 'CA' => 'Intermediate CA'] as $field => $label): ?>
<label class="form-label"><?= $escape($label) ?><textarea class="form-control" rows="8" cols="70" readonly spellcheck="false" autocomplete="off"><?= $escape($certificateSecret['pem'][$field] ?? '') ?></textarea></label>
<?php endforeach; ?></div>
<?php endif; ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="certificate-show"><input type="hidden" name="kind" value="<?= $escape($certificateKind) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Show certificate and private key</button></form>
<?php endif; ?>
