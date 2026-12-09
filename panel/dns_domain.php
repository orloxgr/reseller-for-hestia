<?php
declare(strict_types=1);

if (empty($resources['ok']) || !is_array($resources['item'] ?? null)):
?>
<p class="notice error"><?= $escape($resources['error'] ?? 'DNS zone is unavailable.') ?></p>
<?php return; endif;
$item = $resources['item'];
$url = '?customer=' . rawurlencode($selectedCustomer) . '&amp;view=dns-domain&amp;domain=' . rawurlencode($domain);
?>
<section><p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=dns">Back to DNS domains</a> · <a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=dns-records&amp;domain=<?= rawurlencode($domain) ?>">Manage records</a></p>
<h2><?= $escape($domain) ?></h2>
<div class="units-table" role="table">
<?php foreach (['IP' => 'IP', 'TPL' => 'Template', 'TTL' => 'TTL', 'SOA' => 'SOA',
               'SERIAL' => 'Serial', 'DNSSEC' => 'DNSSEC', 'RECORDS' => 'Records',
               'SUSPENDED' => 'Suspended'] as $field => $label): ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="columnheader"><?= $escape($label) ?></div><div class="units-table-cell" role="cell"><?= $escape($item[$field] ?? '') ?></div></div>
<?php endforeach; ?></div></section>
<section><h2>Zone settings</h2>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="dns"><input type="hidden" name="operation" value="ip"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><label class="form-label">Zone IP<input class="form-control" name="ip" value="<?= $escape($item['IP'] ?? '') ?>" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change zone IP</button></form>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="dns"><input type="hidden" name="operation" value="ttl"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><label class="form-label">TTL in seconds<input class="form-control" name="ttl" type="number" min="1" max="99999999" value="<?= $escape($item['TTL'] ?? '') ?>" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change TTL</button></form>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="dns"><input type="hidden" name="operation" value="soa"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><label class="form-label">SOA nameserver<input class="form-control" name="soa" value="<?= $escape($item['SOA'] ?? '') ?>" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change SOA</button></form>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="dns"><input type="hidden" name="operation" value="exp"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><label class="form-label">Registration expiry<input class="form-control" name="exp" type="date" value="<?= $escape($item['EXP'] ?? '') ?>" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change expiry</button></form>
</section>
<section><h2>DNSSEC</h2><p class="muted">Update DS records at your registrar when changing DNSSEC. Removing Hestia's key while a DS record remains can make the domain unavailable.</p>
<?php if (($item['DNSSEC'] ?? '') === 'yes' && is_array($resources['dnssec_key'] ?? null)):
$key = $resources['dnssec_key']; ?>
<p>Publish the DS record at your domain registrar. Some registrars ask for the DNSKEY record instead.</p>
<p><strong>DS record</strong><br><code><?= $escape($key['DS'] ?? '') ?></code></p>
<p><strong>DNSKEY record</strong><br><code><?= $escape($key['RECORD'] ?? '') ?></code></p>
<p><strong>Public key</strong><br><code><?= $escape($key['KEY'] ?? '') ?></code></p>
<div class="units-table" role="table"><div class="units-table-row" role="row"><div class="units-table-cell" role="columnheader">Key tag</div><div class="units-table-cell" role="cell"><?= $escape($key['KEYTAG'] ?? '') ?></div></div><div class="units-table-row" role="row"><div class="units-table-cell" role="columnheader">Flag</div><div class="units-table-cell" role="cell"><?= $escape($key['FLAG'] ?? '') ?></div></div><div class="units-table-row" role="row"><div class="units-table-cell" role="columnheader">Algorithm</div><div class="units-table-cell" role="cell"><?= $escape($key['ALGORITHM'] ?? '') ?></div></div></div>
<?php elseif (($item['DNSSEC'] ?? '') === 'yes'): ?><p class="notice error"><?= $escape($resources['dnssec_key_error'] ?? 'DNSSEC public key is unavailable.') ?></p><?php endif; ?>
<?php if (!empty($resources['dnssec_available'])): ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="dns"><input type="hidden" name="operation" value="dnssec"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="status" value="<?= ($item['DNSSEC'] ?? '') === 'yes' ? 'no' : 'yes' ?>"><?php if (($item['DNSSEC'] ?? '') === 'yes'): ?><label class="form-label">Type <?= $escape($domain) ?> to disable DNSSEC<input class="form-control" name="confirm" required></label><?php endif; ?><button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= ($item['DNSSEC'] ?? '') === 'yes' ? 'Disable DNSSEC' : 'Enable DNSSEC' ?></button></form>
<?php else: ?><p class="muted">This Hestia server does not have hestia-zone DNS cluster mode, which Hestia requires for DNSSEC.</p><?php endif; ?>
</section>
<section><h2>DNS template</h2>
<?php if (!empty($resources['templates_editable'])): ?><p class="muted">Changing the template replaces zone records with the selected template's records.</p>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="dns"><input type="hidden" name="operation" value="template"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><label class="form-label">Template<select class="form-select" name="template"><?php foreach (($resources['templates'] ?? []) as $template): ?><option value="<?= $escape($template) ?>" <?= ($item['TPL'] ?? '') === $template ? 'selected' : '' ?>><?= $escape($template) ?></option><?php endforeach; ?></select></label><label class="form-label">Type <?= $escape($domain) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Replace zone records</button></form>
<?php else: ?><p class="muted">The Hestia server policy does not allow users to change DNS templates.</p><?php endif; ?>
</section>
