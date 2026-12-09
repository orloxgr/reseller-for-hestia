<?php
declare(strict_types=1);
require_once __DIR__ . '/external_links.php';

if (empty($resources['ok'])): ?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Customer resources are unavailable.') ?></p>
<?php return; endif;

$labels = ['web' => 'WEB', 'dns' => 'DNS', 'dns-records' => 'DNS records', 'mail' => 'MAIL',
           'mail-accounts' => 'Mail accounts', 'db' => 'Databases', 'backup' => 'Backups'];
$dnsRecordTypes = ['A', 'AAAA', 'CAA', 'CNAME', 'DNSKEY', 'DS', 'IPSECKEY',
                   'KEY', 'MX', 'NS', 'PTR', 'SPF', 'SRV', 'TLSA', 'TXT'];
$mysqlCharsets = ['big5', 'dec8', 'cp850', 'hp8', 'koi8r', 'latin1', 'latin2',
                  'swe7', 'ascii', 'ujis', 'sjis', 'hebrew', 'tis620', 'euckr',
                  'koi8u', 'gb2312', 'greek', 'cp1250', 'gbk', 'latin5',
                  'armscii8', 'utf8', 'utf8mb4', 'ucs2', 'cp866', 'keybcs2',
                  'macce', 'macroman', 'cp852', 'latin7', 'cp1251', 'cp1256',
                  'cp1257', 'binary', 'geostd8', 'cp932', 'eucjpms'];
$items = $resources['items'] ?? $resources['records'] ?? $resources['accounts'] ?? [];
if (!is_array($items)) $items = [];
$url = '?customer=' . rawurlencode($selectedCustomer) . '&amp;view=' . rawurlencode($view);
if ($domain !== '') $url .= '&amp;domain=' . rawurlencode($domain);
$managedAccount = $view === 'mail-accounts' ? (string) ($resources['selected_account'] ?? '') : '';
if ($managedAccount !== '') $url .= '&amp;account=' . rawurlencode($managedAccount);
$addMode = ($_GET['add'] ?? '') === '1';
?>
<div class="toolbar"><div class="toolbar-inner"><div class="toolbar-buttons">
<?php if ($addMode): ?><a class="button button-secondary button-back" href="<?= $url ?>"><i class="fas fa-arrow-left icon-blue" aria-hidden="true"></i> Back</a>
<?php elseif ($managedAccount !== ''): ?><a class="button button-secondary button-back" href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=mail-accounts&amp;domain=<?= rawurlencode($domain) ?>"><i class="fas fa-arrow-left icon-blue" aria-hidden="true"></i> Back to mail accounts</a>
<?php elseif (!$readOnly): ?><a class="button button-secondary" href="<?= $url ?>&amp;add=1"><i class="fas fa-circle-plus icon-green" aria-hidden="true"></i> <?= $view === 'backup' ? 'Schedule backup' : 'Add ' . $escape(strtolower($labels[$view] ?? $view)) ?></a><?php endif; ?>
</div></div></div>
<?php if (!$addMode): ?>
<section><h2><?= $escape($labels[$view] ?? $view) ?><?= $domain !== '' ? ' / ' . $escape($domain) : '' ?></h2>
<?php if ($view === 'db'):
    $panelHost = $_SERVER['HTTP_HOST'] ?? '';
    $panelHost = is_string($panelHost) ? preg_replace('/:[0-9]{1,5}$/D', '', $panelHost) : '';
    $panelHost = is_string($panelHost) && filter_var($panelHost, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) &&
                 str_contains($panelHost, '.') && !filter_var($panelHost, FILTER_VALIDATE_IP)
                 ? $panelHost : '';
    $dbSystems = explode(',', (string) ($_SESSION['DB_SYSTEM'] ?? ''));
    $pmaAlias = (string) ($_SESSION['DB_PMA_ALIAS'] ?? 'phpmyadmin');
    $pgaAlias = (string) ($_SESSION['DB_PGA_ALIAS'] ?? 'phppgadmin');
    if (!preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $pmaAlias)) $pmaAlias = 'phpmyadmin';
    if (!preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $pgaAlias)) $pgaAlias = 'phppgadmin';
?>
<?php if (!$readOnly && $panelHost !== ''): ?><p>Database tools:
<?php if (in_array('mysql', $dbSystems, true)): ?><a href="https://<?= $escape($panelHost) ?>/<?= $escape($pmaAlias) ?>/" target="_blank" rel="noopener noreferrer">phpMyAdmin</a><?php endif; ?>
<?php if (in_array('pgsql', $dbSystems, true)): ?><a href="https://<?= $escape($panelHost) ?>/<?= $escape($pgaAlias) ?>/" target="_blank" rel="noopener noreferrer">phpPgAdmin</a><?php endif; ?>
<span class="muted">Sign in with the database credentials.</span></p><?php endif; ?>
<?php if ($panelHost === ''): ?><p class="muted">Open this panel using its hostname to access database tools.</p><?php endif; ?>
<?php if (is_array($databaseExports) && empty($databaseExports['ok'])): ?><p class="notice error"><?= $escape($databaseExports['error'] ?? 'Database exports are unavailable.') ?></p><?php endif; ?>
<?php if (!empty($databaseExports['jobs'])): ?><h3>SQL exports</h3><div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Database</div><div class="units-table-cell" role="columnheader">Status</div><div class="units-table-cell" role="columnheader">Action</div></div>
<?php foreach ($databaseExports['jobs'] as $export): if (!is_array($export)) continue; ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><?= $escape($export['database_name'] ?? '') ?></div><div class="units-table-cell" role="cell"><?= $escape($export['status'] ?? '') ?> <?= $escape($export['message'] ?? '') ?></div><div class="units-table-cell" role="cell">
<?php if (!$readOnly && ($export['status'] ?? '') === 'done'): ?><a href="<?= $url ?>&amp;database_download=<?= rawurlencode((string) ($export['id'] ?? '')) ?>&amp;token=<?= rawurlencode($token) ?>">Download SQL</a><?php endif; ?>
</div></div><?php endforeach; ?></div><?php endif; ?>
<?php if (!empty(array_filter($databaseExports['jobs'] ?? [], static fn($job) => is_array($job) && in_array($job['status'] ?? '', ['queued', 'running'], true)))): ?>
<p id="reseller-database-export-poll" role="status" data-url="<?= $escape('?format=database-exports&customer=' . rawurlencode($selectedCustomer)) ?>" data-page="<?= $escape('?customer=' . rawurlencode($selectedCustomer) . '&view=db') ?>">Preparing SQL export…</p>
<script src="/plugins/reseller/database-exports.js" defer></script>
<?php endif; ?>
<?php endif; ?>
<?php if ($view === 'backup'): ?><p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup-exclusions">Backup exclusions</a><?php if (!empty($resources['incremental_available'])): ?> · <a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup-incremental">Incremental snapshots</a><?php endif; ?></p><?php endif; ?>
<?php if (in_array($view, ['dns-records', 'mail-accounts'], true)): ?>
<p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=<?= $view === 'dns-records' ? 'dns' : 'mail' ?>">Back to domains</a></p>
<?php endif; ?>
<div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Name</div><div class="units-table-cell" role="columnheader">Details</div><div class="units-table-cell" role="columnheader">Actions</div></div>
<?php foreach ($items as $key => $item):
    if (!is_array($item)) continue;
    if ($view === 'dns-records') {
        $name = (string) $key; // json_decode converts numeric record IDs to integer keys.
        if (!preg_match('/^[1-9][0-9]{0,8}$/D', $name)) continue;
    } elseif (is_string($key)) {
        $name = $key;
    } else {
        continue;
    }
    $siteUrl = $view === 'web' ? reseller_for_hestia_site_url($name) : null;
    $statsUrl = $view === 'web' ? reseller_for_hestia_stats_url(
        $name, $item['STATS'] ?? '', $item['SSL'] ?? '') : null;
    $webmailUrl = $view === 'mail' && ($item['SUSPENDED'] ?? '') !== 'yes'
        ? reseller_for_hestia_webmail_url(
            $name, $item['WEBMAIL'] ?? '', $_SESSION['WEBMAIL_ALIAS'] ?? '') : null;
    $mailboxUrl = $view === 'mail-accounts' && ($item['SUSPENDED'] ?? '') !== 'yes'
        ? reseller_for_hestia_webmail_account_url(
            $domain, $name, ($item['WEBMAIL'] ?? '') !== ''
                ? $item['WEBMAIL'] : ($resources['webmail_client'] ?? ''),
            $_SESSION['WEBMAIL_ALIAS'] ?? '') : null;
    $legacyGoogleBackup = $view === 'backup' &&
        in_array('google', explode(',', (string) ($item['TYPE'] ?? '')), true);
?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><?= $escape($name) ?></div><div class="units-table-cell" role="cell">
<?php if ($view === 'web'): ?>IP: <?= $escape($item['IP'] ?? '') ?> · PHP: <?= $escape($item['BACKEND'] ?? '') ?> · SSL: <?= $escape($item['SSL'] ?? '') ?><?php if (($item['U_DISK'] ?? '') !== ''): ?> · Disk: <?= $escape($item['U_DISK']) ?> MB<?php endif; ?><?php if (($item['U_BANDWIDTH'] ?? '') !== ''): ?> · Bandwidth: <?= $escape($item['U_BANDWIDTH']) ?> MB<?php endif; ?><br><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=web-domain&amp;domain=<?= rawurlencode($name) ?>">Manage domain</a><?php if (!$readOnly && !$selectedCustomerSuspended): ?> · <a href="<?= $url ?>&amp;site_download=<?= rawurlencode($name) ?>&amp;token=<?= rawurlencode($token) ?>">Download site ZIP</a><?php endif; ?>
<?php elseif ($view === 'dns'): ?>IP: <?= $escape($item['IP'] ?? '') ?> · Records: <?= $escape($item['RECORDS'] ?? '') ?><br><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=dns-domain&amp;domain=<?= rawurlencode($name) ?>">Manage zone</a> · <a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=dns-records&amp;domain=<?= rawurlencode($name) ?>">Manage records</a>
<?php elseif ($view === 'dns-records'): ?><?= $escape($item['TYPE'] ?? '') ?> <?= $escape($item['RECORD'] ?? '') ?> <?= $escape($item['VALUE'] ?? '') ?> · TTL: <?= $escape($item['TTL'] ?? '') ?><?= ($item['SUSPENDED'] ?? '') === 'yes' ? ' · Suspended' : '' ?>
<?php elseif ($view === 'mail'): ?>Accounts: <?= $escape($item['ACCOUNTS'] ?? '') ?><?php if (($item['U_DISK'] ?? '') !== ''): ?> · Disk: <?= $escape($item['U_DISK']) ?> MB<?php endif; ?><br><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=mail-domain&amp;domain=<?= rawurlencode($name) ?>">Manage domain</a> · <a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=mail-accounts&amp;domain=<?= rawurlencode($name) ?>">Manage accounts</a>
<?php elseif ($view === 'mail-accounts'): ?><?= $escape($name) ?>@<?= $escape($domain) ?> · Quota: <?= $escape($item['QUOTA'] ?? '') ?><?php if (($item['U_DISK'] ?? '') !== ''): ?> · Used: <?= $escape($item['U_DISK']) ?> MB<?php endif; ?><?php if ($managedAccount === ''): ?><br><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=mail-accounts&amp;domain=<?= rawurlencode($domain) ?>&amp;account=<?= rawurlencode($name) ?>">Manage mailbox</a><?php endif; ?>
<?php elseif ($view === 'db'): ?><?= $escape($item['TYPE'] ?? '') ?> · Host: <?= $escape($item['HOST'] ?? '') ?> · Charset: <?= $escape($item['CHARSET'] ?? '') ?> · User: <?= $escape($item['DBUSER'] ?? '') ?><?php if (($item['U_DISK'] ?? '') !== ''): ?> · Disk: <?= $escape($item['U_DISK']) ?> MB<?php endif; ?>
<?php elseif ($view === 'backup'): ?><?= $escape($item['TYPE'] ?? '') ?> · Size: <?= $escape($item['SIZE'] ?? '') ?> MB
<?php endif; ?>
<?php if ($siteUrl !== null): ?><br><a href="<?= $escape($siteUrl) ?>" target="_blank" rel="noopener noreferrer">Visit site</a><?php endif; ?>
<?php if ($statsUrl !== null): ?> · <a href="<?= $escape($statsUrl) ?>" target="_blank" rel="noopener noreferrer">Statistics</a><?php endif; ?>
<?php if ($webmailUrl !== null): ?> · <a href="<?= $escape($webmailUrl) ?>" target="_blank" rel="noopener noreferrer">Open Webmail</a><?php endif; ?>
<?php if ($mailboxUrl !== null): ?> · <a href="<?= $escape($mailboxUrl) ?>" target="_blank" rel="noopener noreferrer">Open mailbox in Webmail</a><?php endif; ?>
</div><div class="units-table-cell" role="cell">
<?php if (in_array($view, ['web', 'dns', 'mail'], true)): ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="<?= $escape($view) ?>"><input type="hidden" name="domain" value="<?= $escape($name) ?>"><input type="hidden" name="operation" value="<?= ($item['SUSPENDED'] ?? '') === 'yes' ? 'unsuspend' : 'suspend' ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= ($item['SUSPENDED'] ?? '') === 'yes' ? 'Restore' : 'Suspend' ?></button></form>
<?php endif; ?>
<?php if ($view === 'dns-records'): ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="dns-records"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="record_id" value="<?= $escape($name) ?>"><input type="hidden" name="operation" value="<?= ($item['SUSPENDED'] ?? '') === 'yes' ? 'unsuspend' : 'suspend' ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= ($item['SUSPENDED'] ?? '') === 'yes' ? 'Restore' : 'Suspend' ?></button></form>
<details><summary>Edit record</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="dns-records"><input type="hidden" name="operation" value="change"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="record_id" value="<?= $escape($name) ?>"><label class="form-label">Name<input class="form-control" name="record" value="<?= $escape($item['RECORD'] ?? '') ?>" required></label><label class="form-label">Type<select class="form-select" name="record_type"><?php foreach ($dnsRecordTypes as $type): ?><option value="<?= $type ?>" <?= ($item['TYPE'] ?? '') === $type ? 'selected' : '' ?>><?= $type ?></option><?php endforeach; ?></select></label><label class="form-label">Value<input class="form-control" name="value" value="<?= $escape($item['VALUE'] ?? '') ?>" required></label><label class="form-label">Priority<input class="form-control" name="priority" type="number" min="0" max="65535" value="<?= $escape((string) ($item['PRIORITY'] ?? '') !== '' ? $item['PRIORITY'] : '0') ?>" required></label><label class="form-label">TTL in seconds (blank uses zone default)<input class="form-control" name="ttl" type="number" min="1" max="99999999" value="<?= $escape($item['TTL'] ?? '') ?>"></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save</button></form></details>
<details><summary>Change record ID</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="dns-records"><input type="hidden" name="operation" value="id-change"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="record_id" value="<?= $escape($name) ?>"><label class="form-label">New record ID<input class="form-control" name="new_record_id" type="number" min="1" max="999999999" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change ID</button></form></details>
<?php endif; ?>
<?php if ($view === 'mail-accounts'): ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><input type="hidden" name="operation" value="<?= ($item['SUSPENDED'] ?? '') === 'yes' ? 'unsuspend' : 'suspend' ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= ($item['SUSPENDED'] ?? '') === 'yes' ? 'Restore' : 'Suspend' ?></button></form>
<details><summary>Change password</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="operation" value="password"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><label class="form-label">New password<input class="form-control" name="password" type="password" minlength="12" autocomplete="new-password" required></label><label class="form-label">Email new credentials to (optional)<input class="form-control" name="credential_email" type="email" maxlength="254" autocomplete="off"></label><p class="muted">The email contains the password in plain text.</p><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change</button></form></details>
<details><summary>Change quota</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="operation" value="quota"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><label class="form-label">Quota in MB or unlimited<input class="form-control" name="quota" value="<?= $escape($item['QUOTA'] ?? '') ?>" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change</button></form></details>
<details><summary>Aliases</summary>
<?php foreach (array_filter(explode(',', (string) ($item['ALIAS'] ?? ''))) as $alias): ?><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="operation" value="alias-delete"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><input type="hidden" name="alias" value="<?= $escape($alias) ?>"><label class="form-label">Type <?= $escape($alias) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Remove <?= $escape($alias) ?></button></form><?php endforeach; ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="operation" value="alias-add"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><label class="form-label">Alias name<input class="form-control" name="alias" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Add alias</button></form></details>
<?php require __DIR__ . '/mail_account_controls.php'; ?>
<details><summary>Auto-reply <?= ($item['AUTOREPLY'] ?? '') === 'yes' ? '(enabled)' : '(disabled)' ?></summary>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="operation" value="autoreply-set"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><label class="form-label">Reply message<textarea class="form-control" name="message" rows="4" cols="40" maxlength="4096" required><?= $managedAccount === $name ? $escape($resources['autoreply_message'] ?? '') : '' ?></textarea></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= ($item['AUTOREPLY'] ?? '') === 'yes' ? 'Replace' : 'Enable' ?> auto-reply</button></form>
<?php if (($item['AUTOREPLY'] ?? '') === 'yes'): ?><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="mail-accounts"><input type="hidden" name="operation" value="autoreply-disable"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>"><label class="form-label">Type <?= $escape($name) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Disable auto-reply</button></form><?php endif; ?>
</details>
<?php endif; ?>
<?php if ($view === 'db'): ?>
<?php if (!$readOnly && !$selectedCustomerSuspended && $panelHost !== '' && ($item['TYPE'] ?? '') === 'mysql' &&
          ($item['SUSPENDED'] ?? '') !== 'yes' && !empty($_SESSION['PHPMYADMIN_KEY'])): ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="database-sso"><input type="hidden" name="database" value="<?= $escape($name) ?>"><button class="button">Open in phpMyAdmin</button></form>
<?php endif; ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="database-export-start"><input type="hidden" name="database" value="<?= $escape($name) ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Prepare SQL export</button></form>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="db"><input type="hidden" name="database" value="<?= $escape($name) ?>"><input type="hidden" name="operation" value="<?= ($item['SUSPENDED'] ?? '') === 'yes' ? 'unsuspend' : 'suspend' ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= ($item['SUSPENDED'] ?? '') === 'yes' ? 'Restore' : 'Suspend' ?></button></form>
<details><summary>Change password</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="db"><input type="hidden" name="operation" value="password"><input type="hidden" name="database" value="<?= $escape($name) ?>"><label class="form-label">New password<input class="form-control" name="password" type="password" minlength="12" autocomplete="new-password" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change</button></form></details>
<details><summary>Change database user</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="db"><input type="hidden" name="operation" value="change-user"><input type="hidden" name="database" value="<?= $escape($name) ?>"><label class="form-label">New user suffix<input class="form-control" name="dbuser" required></label><label class="form-label">New password (optional)<input class="form-control" name="password" type="password" minlength="12" autocomplete="new-password"></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change</button></form></details>
<?php endif; ?>
<?php if ($view === 'backup'): ?>
<?php if (!empty($item['CACHED'])): ?><a href="<?= $url ?>&amp;backup_download=<?= rawurlencode($name) ?>">Download</a> · <?php endif; ?><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup-detail&amp;backup=<?= rawurlencode($name) ?>">View contents</a>
<?php if (!$legacyGoogleBackup && array_intersect(explode(',', (string) ($item['TYPE'] ?? '')), ['sftp', 'ftp', 'b2', 'rclone'])): ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup"><input type="hidden" name="operation" value="fetch"><input type="hidden" name="backup" value="<?= $escape($name) ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Fetch remote archive</button></form>
<?php endif; ?>
<?php if (!$legacyGoogleBackup || !empty($item['CACHED'])): ?>
<details><summary>Restore backup</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup"><input type="hidden" name="operation" value="restore"><input type="hidden" name="backup" value="<?= $escape($name) ?>"><label class="form-label">Type <?= $escape($name) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Schedule full restore</button></form></details>
<?php endif; ?>
<?php endif; ?>
<?php if ($view === 'backup' && !$legacyGoogleBackup): ?>
<details><summary>Delete backup</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup"><input type="hidden" name="operation" value="delete"><input type="hidden" name="backup" value="<?= $escape($name) ?>"><label class="form-label">Type <?= $escape($name) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Delete permanently</button></form></details>
<?php elseif ($view === 'backup'): ?>
<span class="muted">Legacy Google archive: ask the administrator to manage the remote copy.</span>
<?php else: ?>
<details><summary>Delete</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="<?= $escape($view) ?>"><input type="hidden" name="operation" value="delete">
<?php if (in_array($view, ['web', 'dns', 'mail'], true)): ?><input type="hidden" name="domain" value="<?= $escape($name) ?>">
<?php elseif ($view === 'dns-records'): ?><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="record_id" value="<?= $escape($name) ?>">
<?php elseif ($view === 'mail-accounts'): ?><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="account" value="<?= $escape($name) ?>">
<?php elseif ($view === 'db'): ?><input type="hidden" name="database" value="<?= $escape($name) ?>"><?php endif; ?>
<label class="form-label">Type <?= $escape($name) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Delete permanently</button></form></details>
<?php endif; ?>
</div></div>
<?php endforeach; ?>
</div></section>
<?php else: ?>
<section class="reseller-resource-create"><div class="form-container"><h2><?= $view === 'backup' ? 'Schedule backup' : 'Add ' . $escape(strtolower($labels[$view] ?? $view)) ?></h2>
<?php if ($view === 'db'): ?>
<?php foreach (($resources['targets'] ?? []) as $target):
    if (!is_array($target) || !in_array($target['type'] ?? '', ['mysql', 'pgsql'], true)) continue;
    $charsets = $target['type'] === 'mysql' ? $mysqlCharsets : ['utf8']; ?>
<details><summary><?= $escape($target['type']) ?> / <?= $escape($target['host'] ?? '') ?></summary>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="db"><input type="hidden" name="operation" value="add"><input type="hidden" name="db_target" value="<?= $escape($target['value'] ?? '') ?>">
<label class="form-label">Database suffix<input class="form-control" name="database" required></label><label class="form-label">Database user suffix<input class="form-control" name="dbuser" required></label><label class="form-label">Password<input class="form-control" name="password" type="password" minlength="12" required autocomplete="new-password"></label><label class="form-label">Email credentials to (optional)<input class="form-control" name="credential_email" type="email" maxlength="254" autocomplete="off"></label><p class="muted">The email contains the password in plain text.</p>
<label class="form-label">Charset<select class="form-select" name="charset"><?php foreach ($charsets as $charset): ?><option value="<?= $escape($charset) ?>" <?= $charset === ($target['type'] === 'mysql' ? 'utf8mb4' : 'utf8') ? 'selected' : '' ?>><?= $escape($charset) ?></option><?php endforeach; ?></select></label>
<button class="button" <?= $readOnly ? 'disabled' : '' ?>>Add database</button></form></details>
<?php endforeach; ?>
<?php if (empty($resources['targets'])): ?><p class="muted">No database server is available.</p><?php endif; ?>
<?php else: ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="<?= $escape($view) ?>"><input type="hidden" name="operation" value="<?= $view === 'backup' ? 'create' : 'add' ?>">
<?php if (in_array($view, ['web', 'dns', 'mail'], true)): ?><label class="form-label">Domain<input class="form-control" name="domain" required placeholder="example.com"></label><?php endif; ?>
<?php if ($view === 'web'): ?>
<label class="form-label">Server IP<select class="form-select" name="ip"><option value="">Automatic</option><?php foreach (($resources['available_ips'] ?? []) as $address): if (!is_array($address)) continue; ?><option value="<?= $escape($address['ip'] ?? '') ?>"><?= $escape($address['ip'] ?? '') ?><?= ($address['public'] ?? '') !== ($address['ip'] ?? '') ? ' (public ' . $escape($address['public']) . ')' : '' ?></option><?php endforeach; ?></select></label><p class="muted">With DNS selected, Automatic prefers a customer-owned IP as Hestia does. Otherwise Hestia chooses its default.</p>
<?php if (!empty($resources['dns_available'])): ?><label class="form-label"><input type="checkbox" name="create_dns" value="yes"> Create DNS zone</label><?php endif; ?>
<?php if (!empty($resources['mail_available'])): ?><label class="form-label"><input type="checkbox" name="create_mail" value="yes"> Enable mail for this domain</label><?php endif; ?>
<p class="muted">If an optional DNS or MAIL step fails, the WEB domain remains available. Check the resource lists before retrying.</p>
<?php endif; ?>
<?php if ($view === 'dns'): ?>
<label class="form-label">Server IP<input class="form-control" name="ip" required></label>
<?php if (!empty($resources['templates_editable'])): ?><label class="form-label">DNS template<select class="form-select" name="template"><option value="">Customer default<?= !empty($resources['default_template']) ? ' (' . $escape($resources['default_template']) . ')' : '' ?></option><?php foreach (($resources['templates'] ?? []) as $template): ?><option value="<?= $escape($template) ?>"><?= $escape($template) ?></option><?php endforeach; ?></select></label><?php endif; ?>
<label class="form-label">Expiration date (optional)<input class="form-control" type="date" name="exp"></label>
<label class="form-label">TTL in seconds (optional; default 14400)<input class="form-control" type="number" name="ttl" min="1" max="99999999"></label>
<?php if (!empty($resources['dnssec_available'])): ?><label class="form-label"><input type="checkbox" name="dnssec" value="yes"> Enable DNSSEC</label><p class="muted">For name servers inside this new zone, create the zone and their A records first, then enable DNSSEC from the zone page.</p><?php endif; ?>
<details><summary>Custom name servers (optional)</summary><p class="muted">Enter at least two distinct hostnames, in order. Leave all fields empty to use the customer package defaults.</p><?php for ($number = 1; $number <= 8; $number++): ?><label class="form-label">Name server <?= $number ?><input class="form-control" name="ns<?= $number ?>" placeholder="ns<?= $number ?>.example.com"></label><?php endfor; ?></details>
<?php endif; ?>
<?php if ($view === 'mail'): $mailProtection = $resources['protection_available'] ?? []; ?>
<?php if (!empty($resources['webmail_options'])): ?><label class="form-label">Webmail client<select class="form-select" name="webmail"><option value="">Disabled</option><?php foreach ($resources['webmail_options'] as $client): ?><option value="<?= $escape($client) ?>"><?= $escape($client) ?></option><?php endforeach; ?></select></label><?php endif; ?>
<?php foreach (['antispam' => 'Spam filter', 'reject' => 'Reject spam', 'antivirus' => 'Anti-virus'] as $feature => $label): if (empty($mailProtection[$feature])) continue; ?><input type="hidden" name="<?= $feature ?>" value="no"><label class="form-label"><input type="checkbox" name="<?= $feature ?>" value="yes" checked> <?= $label ?></label><?php endforeach; ?>
<input type="hidden" name="dkim" value="no"><label class="form-label"><input type="checkbox" name="dkim" value="yes" checked> DKIM support</label>
<label class="form-label">DKIM selector<input class="form-control" name="selector" value="mail" maxlength="63" pattern="[a-z0-9]+(-[a-z0-9]+)*"></label>
<details><summary>SMTP relay (optional)</summary><input type="hidden" name="relay_enabled" value="no"><label class="form-label"><input type="checkbox" name="relay_enabled" value="yes"> Enable SMTP relay</label><label class="form-label">Host<input class="form-control" name="relay_host"></label><label class="form-label">Port<input class="form-control" name="relay_port" type="number" min="1" max="65535" value="587"></label><label class="form-label">Username (optional)<input class="form-control" name="relay_user"></label><label class="form-label">Password (optional)<input class="form-control" name="relay_password" type="password" autocomplete="new-password"></label></details>
<?php endif; ?>
<?php if ($view === 'dns-records'): ?><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><label class="form-label">Name<input class="form-control" name="record" required></label><label class="form-label">Type<select class="form-select" name="record_type"><?php foreach ($dnsRecordTypes as $type): ?><option><?= $type ?></option><?php endforeach; ?></select></label><label class="form-label">Value<input class="form-control" name="value" required></label><label class="form-label">Priority<input class="form-control" name="priority" type="number" min="0" max="65535" value="0" required></label><label class="form-label">TTL in seconds (blank uses zone default)<input class="form-control" name="ttl" type="number" min="1" max="99999999"></label><p class="muted">For SRV, enter weight port target in Value (for example: 5 5060 sip.example.com) and set priority separately.</p><?php endif; ?>
<?php if ($view === 'mail-accounts'): ?>
<input type="hidden" name="domain" value="<?= $escape($domain) ?>">
<label class="form-label">Mailbox<input class="form-control" name="account" required></label>
<label class="form-label">Password<input class="form-control" name="password" type="password" minlength="12" required autocomplete="new-password"></label>
<details><summary>Mailbox options</summary>
<label class="form-label">Quota in MB (blank means unlimited)<input class="form-control" name="quota" type="number" min="0" max="99999999"></label>
<label class="form-label">Aliases<textarea class="form-control" name="aliases" rows="3" maxlength="4096" placeholder="sales, contact"></textarea></label>
<label class="form-label">Forward to<textarea class="form-control" name="forwards" rows="3" maxlength="4096" placeholder="person@example.com"></textarea></label>
<label class="form-label"><input type="checkbox" name="discard_all" value="yes"> Discard all mail</label>
<label class="form-label"><input type="checkbox" name="forward_only" value="yes"> Do not store forwarded mail</label>
<p class="muted">Separate aliases and forwarding addresses with commas, spaces or new lines. Discard-all cannot be combined with forwarding; forward-only requires an address.</p>
</details>
<label class="form-label">Email credentials to (optional)<input class="form-control" name="credential_email" type="email" maxlength="254" autocomplete="off"></label><p class="muted">The email contains the password in plain text.</p><?php endif; ?>
<button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= $view === 'backup' ? 'Schedule backup' : 'Add' ?></button></form>
<?php endif; ?></div></section>
<?php endif; ?>
