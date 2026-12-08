<?php
declare(strict_types=1);

if (empty($profile['ok'])): ?>
<p class="notice error"><?= $escape($profile['error'] ?? 'Customer account is unavailable.') ?></p>
<?php return; endif;
$data = $profile['profile'] ?? [];
$url = '?customer=' . rawurlencode($selectedCustomer) . '&amp;view=account';
?>
<section><h2>Account details</h2><table><tbody>
<?php foreach (['NAME' => 'Name', 'CONTACT' => 'Email', 'PACKAGE' => 'Package', 'SUSPENDED' => 'Suspended',
               'WEB_DOMAINS' => 'Web domains', 'DNS_DOMAINS' => 'DNS domains', 'MAIL_DOMAINS' => 'Mail domains',
               'DATABASES' => 'Databases', 'CRON_JOBS' => 'Cron jobs', 'BACKUPS' => 'Backups',
               'U_DISK' => 'Disk used', 'U_BANDWIDTH' => 'Bandwidth used',
               'LANGUAGE' => 'Language', 'THEME' => 'Theme', 'PREF_UI_SORT' => 'Default list sort'] as $field => $label): ?>
<tr><th><?= $escape($label) ?></th><td><?= $escape(in_array($field, ['LANGUAGE', 'THEME'], true) && empty($data[$field]) ? 'Hestia default' : ($data[$field] ?? '')) ?></td></tr>
<?php endforeach; ?></tbody></table></section>
<section><h2>Update contact</h2>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="account-change"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="operation" value="email"><label>Email<input type="email" name="email" value="<?= $escape($data['CONTACT'] ?? '') ?>" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save email</button></form>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="account-change"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="operation" value="name"><label>Name<input name="name" value="<?= $escape($data['NAME'] ?? '') ?>" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save name</button></form>
</section>
<section><h2>SSH public keys</h2>
<?php if (empty($sshKeys['ok'])): ?><p class="notice error"><?= $escape($sshKeys['error'] ?? 'SSH keys are unavailable.') ?></p>
<?php else: ?>
<table><thead><tr><th>Comment</th><th>Fingerprint</th><th>Action</th></tr></thead><tbody>
<?php foreach (($sshKeys['keys'] ?? []) as $key): $keyId = $key['id'] ?? ''; ?><tr><td><?= $escape($keyId) ?></td><td><?= $escape($key['fingerprint'] ?? '') ?></td><td>
<?php if (is_string($keyId) && preg_match('/^[A-Za-z0-9._@+-]{1,64}$/D', $keyId)): ?><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="ssh-delete"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="key_id" value="<?= $escape($keyId) ?>"><label>Type <?= $escape($keyId) ?><input name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Remove key</button></form><?php endif; ?>
</td></tr><?php endforeach; ?></tbody></table>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="ssh-add"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><label>Public key with unique comment<textarea name="ssh_key" rows="3" cols="70" required></textarea></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Add key</button></form>
<?php endif; ?>
</section>
<section><h2>Set customer password</h2><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="account-change"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="operation" value="password"><label>New password<input type="password" name="password" minlength="12" autocomplete="new-password" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Set password</button></form></section>
<section><h2>Customer panel login IPs</h2>
<p class="muted">Hestia matches individual IP addresses exactly. Enabling this list can block the customer from signing in from other addresses.</p>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="account-change"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="operation" value="login-ips">
<label>IP allow list<select name="enabled"><option value="no" <?= ($data['LOGIN_USE_IPLIST'] ?? '') === 'yes' ? '' : 'selected' ?>>Off</option><option value="yes" <?= ($data['LOGIN_USE_IPLIST'] ?? '') === 'yes' ? 'selected' : '' ?>>On</option></select></label>
<label>Allowed IPv4 addresses, separated by commas<input name="login_ips" value="<?= $escape($data['LOGIN_ALLOW_IPS'] ?? '') ?>" maxlength="399" placeholder="203.0.113.10, 203.0.113.11"></label>
<button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save login IPs</button></form></section>
<section><h2>Customer two-factor authentication</h2>
<p>Status: <?= !empty($data['TWOFA_ENABLED']) ? 'Enabled' : 'Disabled' ?></p>
<?php if (is_array($twofaSetup) && is_string($twofaSetup['secret'] ?? null) && is_string($twofaSetup['qrcode'] ?? null)): ?>
<div class="notice"><p>Give the customer this setup securely. The recovery code is: <strong><?= $escape($twofaSetup['secret']) ?></strong></p><img src="<?= $escape($twofaSetup['qrcode']) ?>" alt="Customer 2FA setup QR code"></div>
<?php endif; ?>
<?php if (empty($data['TWOFA_ENABLED'])): ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="account-change"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="operation" value="twofa-enable"><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Enable 2FA and show setup</button></form>
<?php else: ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="account-change"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="operation" value="twofa-show"><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Show setup again</button></form>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="account-change"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="operation" value="twofa-disable"><label>Type <?= $escape($selectedCustomer) ?> to disable 2FA<input name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Disable 2FA</button></form>
<?php endif; ?>
</section>
<section><h2>Customer API access keys</h2>
<?php if (empty($apiKeys['ok'])): ?><p class="notice error"><?= $escape($apiKeys['error'] ?? 'Customer API keys are unavailable.') ?></p>
<?php elseif (empty($apiKeys['available'])): ?><p class="muted">The Hestia administrator has not enabled API access for users.</p>
<?php else: ?>
<?php if (is_array($apiSecret) && is_string($apiSecret['id'] ?? null) && is_string($apiSecret['secret'] ?? null)): ?>
<div class="notice"><p>Access key: <strong><?= $escape($apiSecret['id']) ?></strong></p><p>Secret: <strong><?= $escape($apiSecret['secret']) ?></strong></p><p>Store the secret securely.</p></div>
<?php endif; ?>
<table><thead><tr><th>Key</th><th>Permissions</th><th>Comment</th><th>Created</th><th>Actions</th></tr></thead><tbody>
<?php foreach (($apiKeys['keys'] ?? []) as $accessKey => $key): if (!is_array($key)) continue; ?>
<tr><td><?= $escape($accessKey) ?></td><td><?= $escape(implode(', ', $key['permissions'] ?? [])) ?></td><td><?= $escape($key['comment'] ?? '') ?></td><td><?= $escape($key['date'] ?? '') ?></td><td>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="api-show"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="access_key" value="<?= $escape($accessKey) ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Show secret</button></form>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="api-delete"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="access_key" value="<?= $escape($accessKey) ?>"><label>Type key ID to revoke<input name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Revoke</button></form>
</td></tr>
<?php endforeach; ?></tbody></table>
<details><summary>Create customer access key</summary>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="api-create"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>">
<?php foreach (($apiKeys['permissions'] ?? []) as $permission): ?><label><input type="checkbox" name="api_permissions[]" value="<?= $escape($permission) ?>"> <?= $escape($permission) ?></label><?php endforeach; ?>
<label>Comment (optional)<input name="api_comment" maxlength="66"></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Create key</button></form></details>
<?php endif; ?>
</section>
<section><h2>Panel preferences</h2>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="account-change"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="operation" value="language"><label>Language<select name="language" required><option value="" disabled <?= empty($data['LANGUAGE']) ? 'selected' : '' ?>>Choose a language</option><?php foreach (($profile['languages'] ?? []) as $language): ?><option value="<?= $escape($language) ?>" <?= ($data['LANGUAGE'] ?? '') === $language ? 'selected' : '' ?>><?= $escape($language) ?></option><?php endforeach; ?></select></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save language</button></form>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="account-change"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="operation" value="theme"><label>Theme<select name="theme" required><option value="" disabled <?= empty($data['THEME']) ? 'selected' : '' ?>>Choose a theme</option><?php foreach (($profile['themes'] ?? []) as $theme): ?><option value="<?= $escape($theme) ?>" <?= ($data['THEME'] ?? '') === $theme ? 'selected' : '' ?>><?= $escape($theme) ?></option><?php endforeach; ?></select></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save theme</button></form>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="account-change"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="operation" value="sort-order"><label>Default list sort<select name="sort_order"><option value="date" <?= ($data['PREF_UI_SORT'] ?? '') === 'date' ? 'selected' : '' ?>>Date</option><option value="name" <?= ($data['PREF_UI_SORT'] ?? '') === 'name' ? 'selected' : '' ?>>Name</option></select></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save sort order</button></form>
</section>
