<?php
declare(strict_types=1);

if (empty($files['ok'])): ?>
<p class="notice error"><?= $escape($files['error'] ?? 'Files are unavailable.') ?></p>
<?php return; endif;
$base = '?customer=' . rawurlencode($selectedCustomer) . '&amp;view=files';
$current = $base . '&amp;path=' . rawurlencode($filePath);
$page = (int) ($files['page'] ?? 0);
$pageSize = (int) ($files['page_size'] ?? 200);
$total = (int) ($files['total'] ?? count($files['entries'] ?? []));
$pageLink = $current;
if ($page > 0) $current .= '&amp;page=' . $page;
$parentPath = str_contains($filePath, '/') ? substr($filePath, 0, (int) strrpos($filePath, '/')) : '';
?>
<section><h2>Files / <?= $escape($filePath === '' ? 'home' : $filePath) ?></h2>
<?php if ($filePath !== ''): ?><p><a href="<?= $base ?>&amp;path=<?= rawurlencode($parentPath) ?>">Up one folder</a></p><?php endif; ?>
<form method="get" action="?"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="view" value="files"><input type="hidden" name="path" value="<?= $escape($filePath) ?>"><label class="form-label">Search this folder and subfolders<input class="form-control" type="search" name="q" value="<?= $escape($searchQuery) ?>" maxlength="128" required></label><button class="button">Search</button><?php if ($searchQuery !== ''): ?><a href="<?= $pageLink ?>">Clear search</a><?php endif; ?></form>
<?php if ($searchResults !== null): ?>
<?php if (empty($searchResults['ok'])): ?><p class="notice error"><?= $escape($searchResults['error'] ?? 'Search is unavailable.') ?></p>
<?php else:
    $resultPage = (int) ($searchResults['page'] ?? 0);
    $resultTotal = (int) ($searchResults['total'] ?? 0);
    $resultPageSize = (int) ($searchResults['page_size'] ?? 100);
    $resultLink = $pageLink . '&amp;q=' . rawurlencode($searchQuery);
?><h3>Search results</h3><p><?= $escape($resultTotal) ?> matches · page <?= $escape($resultPage + 1) ?> of <?= $escape(max(1, (int) ceil($resultTotal / $resultPageSize))) ?></p>
<?php if ($resultTotal === 0): ?><p>No matching files.</p><?php else: ?>
<div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Path within home</div><div class="units-table-cell" role="columnheader">Type</div><div class="units-table-cell" role="columnheader">Actions</div></div>
<?php foreach (($searchResults['entries'] ?? []) as $result): if (!is_array($result) || !is_string($result['path'] ?? null)) continue;
    $resultPath = $result['path'];
    $resultKind = $result['kind'] ?? 'other';
    $resultFolder = str_contains($resultPath, '/') ? substr($resultPath, 0, (int) strrpos($resultPath, '/')) : '';
    $resultCurrent = $base . '&amp;path=' . rawurlencode($resultFolder); ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><?= $escape($resultPath) ?></div><div class="units-table-cell" role="cell"><?= $escape($resultKind) ?></div><div class="units-table-cell" role="cell">
<?php if ($resultKind === 'directory'): ?><a href="<?= $base ?>&amp;path=<?= rawurlencode($resultPath) ?>">Open</a><?php endif; ?>
<?php if ($resultKind === 'file'): ?><a href="<?= $resultCurrent ?>&amp;file=<?= rawurlencode($resultPath) ?>">Edit</a> · <a href="<?= $resultCurrent ?>&amp;download=<?= rawurlencode($resultPath) ?>">Download</a><?php if (preg_match('/\.(png|jpe?g|gif|webp)$/i', $resultPath)): ?> · <a href="<?= $resultCurrent ?>&amp;preview=<?= rawurlencode($resultPath) ?>" target="_blank" rel="noopener noreferrer">Preview</a><?php endif; ?><?php endif; ?>
</div></div><?php endforeach; ?>
</div>
<?php if ($resultPage > 0 || ($resultPage + 1) * $resultPageSize < $resultTotal): ?><nav aria-label="Search pages">
<?php if ($resultPage > 0): ?><a href="<?= $resultLink ?>&amp;search_page=<?= $resultPage - 1 ?>">Previous results</a><?php endif; ?>
<?php if (($resultPage + 1) * $resultPageSize < $resultTotal): ?><a href="<?= $resultLink ?>&amp;search_page=<?= $resultPage + 1 ?>">Next results</a><?php endif; ?>
</nav><?php endif; ?>
<?php endif; endif; endif; ?>
<p><?= $escape($total) ?> entries · page <?= $escape($page + 1) ?> of <?= $escape(max(1, (int) ceil($total / $pageSize))) ?></p>
<?php if ($page > 0 || ($page + 1) * $pageSize < $total): ?><nav aria-label="File pages">
<?php if ($page > 0): ?><a href="<?= $pageLink ?>&amp;page=<?= $page - 1 ?>">Previous</a><?php endif; ?>
<?php if (($page + 1) * $pageSize < $total): ?><a href="<?= $pageLink ?>&amp;page=<?= $page + 1 ?>">Next</a><?php endif; ?>
</nav><?php endif; ?>
<form id="reseller-file-selection" method="post" action="<?= $current ?>">
<input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>">
<p>Choose up to 200 files or folders from this page.</p>
<label class="form-label">ZIP destination within home<input class="form-control" name="destination" value="<?= $escape($filePath === '' ? 'selected.zip' : $filePath . '/selected.zip') ?>"></label><button class="button" name="action" value="fs-archive-create" <?= $readOnly ? 'disabled' : '' ?>>Create ZIP</button>
<button class="button" name="action" value="fs-download-selected" <?= $readOnly ? 'disabled' : '' ?>>Download selected ZIP</button>
<p class="muted">For files being updated, use Create ZIP and download the completed file. A streamed ZIP can fail if a source changes during transfer.</p>
<label class="form-label">Copy or move to folder within home (blank means home)<input class="form-control" name="target_folder" placeholder="web/example.com/public_html/other"></label><button class="button" name="action" value="fs-batch-copy" <?= $readOnly ? 'disabled' : '' ?>>Copy selected</button><button class="button" name="action" value="fs-batch-move" <?= $readOnly ? 'disabled' : '' ?>>Move selected</button>
<label class="form-label">To permanently delete the selected files and folders with all contents, type DELETE SELECTED<input class="form-control" name="confirm"></label><button class="button" name="action" value="fs-batch-delete" <?= $readOnly ? 'disabled' : '' ?>>Delete selected</button>
</form>
<div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Select</div><div class="units-table-cell" role="columnheader">Name</div><div class="units-table-cell" role="columnheader">Type</div><div class="units-table-cell" role="columnheader">Size</div><div class="units-table-cell" role="columnheader">Mode</div><div class="units-table-cell" role="columnheader">Actions</div></div>
<?php foreach (($files['entries'] ?? []) as $entry): if (!is_array($entry) || !is_string($entry['name'] ?? null)) continue;
    $name = $entry['name'];
    $path = $filePath === '' ? $name : $filePath . '/' . $name;
    $kind = $entry['kind'] ?? 'other'; ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><?php if (in_array($kind, ['directory', 'file'], true)): ?><input type="checkbox" form="reseller-file-selection" name="paths[]" value="<?= $escape($path) ?>" aria-label="Select <?= $escape($name) ?>" <?= $readOnly ? 'disabled' : '' ?>><?php endif; ?></div><div class="units-table-cell" role="cell"><?= $escape($name) ?></div><div class="units-table-cell" role="cell"><?= $escape($kind) ?></div><div class="units-table-cell" role="cell"><?= $escape($entry['size'] ?? '') ?></div><div class="units-table-cell" role="cell"><?= $escape($entry['mode'] ?? '') ?></div><div class="units-table-cell" role="cell">
<?php if ($kind === 'directory'): ?><a href="<?= $base ?>&amp;path=<?= rawurlencode($path) ?>">Open</a><?php endif; ?>
<?php if ($kind === 'file'): ?><a href="<?= $current ?>&amp;file=<?= rawurlencode($path) ?>">Edit</a> · <a href="<?= $current ?>&amp;download=<?= rawurlencode($path) ?>">Download</a><?php if (preg_match('/\.(png|jpe?g|gif|webp)$/i', $name)): ?> · <a href="<?= $current ?>&amp;preview=<?= rawurlencode($path) ?>" target="_blank" rel="noopener noreferrer">Preview</a><?php endif; ?><?php endif; ?>
<?php if (in_array($kind, ['directory', 'file'], true)): ?>
<details><summary>Permissions</summary><form method="post" action="<?= $current ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-chmod"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="path" value="<?= $escape($path) ?>"><label class="form-label">Octal mode<input class="form-control" name="mode" value="<?= $escape($entry['mode'] ?? '') ?>" pattern="[0-7]{3}" maxlength="3" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change permissions</button></form></details>
<details><summary>Create ZIP</summary><form method="post" action="<?= $current ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-archive-create"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="path" value="<?= $escape($path) ?>"><label class="form-label">ZIP destination within home<input class="form-control" name="destination" value="<?= $escape($path . '.zip') ?>" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Create ZIP</button></form></details>
<details><summary>Move</summary><form method="post" action="<?= $current ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-move"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="path" value="<?= $escape($path) ?>"><label class="form-label">Destination within home<input class="form-control" name="destination" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Move</button></form></details>
<details><summary>Copy</summary><form method="post" action="<?= $current ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-copy"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="path" value="<?= $escape($path) ?>"><label class="form-label">Destination within home<input class="form-control" name="destination" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Copy</button></form></details>
<?php endif; ?>
<?php if ($kind === 'file'): ?>
<?php if (str_ends_with(strtolower($name), '.zip')): ?><details><summary>Extract ZIP</summary><form method="post" action="<?= $current ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-archive-extract"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="path" value="<?= $escape($path) ?>"><label class="form-label">New folder within home<input class="form-control" name="destination" value="<?= $escape(substr($path, 0, -4) . '_extracted') ?>" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Extract</button></form></details><?php endif; ?>
<?php endif; ?>
<?php if (in_array($kind, ['directory', 'file', 'link'], true)): ?>
<details><summary>Delete<?= $kind === 'directory' ? ' empty folder' : ($kind === 'link' ? ' link' : '') ?></summary><form method="post" action="<?= $current ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-delete"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="path" value="<?= $escape($path) ?>"><label class="form-label">Type <?= $escape($path) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Delete</button></form></details>
<?php if ($kind === 'directory'): ?><details><summary>Delete folder and all contents</summary><form method="post" action="<?= $current ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-delete-tree"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="path" value="<?= $escape($path) ?>"><label class="form-label">Type <?= $escape($path) ?> to permanently delete every file and subfolder<input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Delete folder and contents</button></form></details><?php endif; ?>
<?php endif; ?>
</div></div>
<?php endforeach; ?>
</div></section>
<section id="reseller-archive-jobs" data-url="<?= $escape('?format=archive-jobs&customer=' . rawurlencode($selectedCustomer)) ?>"><h2>File jobs</h2>
<?php if (empty($archiveJobs['ok'])): ?><p class="notice error"><?= $escape($archiveJobs['error'] ?? 'File job status is unavailable.') ?></p>
<?php else: ?><ol><?php foreach (($archiveJobs['jobs'] ?? []) as $job):
    $jobLabel = ['fs-archive-create' => 'Create ZIP', 'fs-archive-extract' => 'Extract ZIP',
                 'fs-batch-copy' => 'Copy selected', 'fs-batch-move' => 'Move selected',
                 'fs-batch-delete' => 'Delete selected'][$job['action'] ?? ''] ?? 'File job';
    $jobTarget = ($job['action'] ?? '') === 'fs-batch-delete' ? ($job['path'] ?? '') : (($job['destination'] ?? '') ?: 'home');
?><li><?= $escape($jobLabel) ?>: <?= $escape($jobTarget) ?> — <?= $escape($job['status'] ?? '') ?><?= !empty($job['message']) ? ': ' . $escape($job['message']) : '' ?></li><?php endforeach; ?></ol><?php endif; ?>
<p><a href="<?= $current ?>">Refresh files</a></p></section>
<script src="/plugins/reseller/archive-jobs.js" defer></script>
<section><h2>Create folder</h2><form method="post" action="<?= $current ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-mkdir"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><label class="form-label">Path within home<input class="form-control" name="path" placeholder="web/example.com/public_html/assets" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Create</button></form></section>
<section><h2>Create text file</h2><form method="post" action="<?= $current ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-create"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><label class="form-label">Path within home<input class="form-control" name="path" value="<?= $escape($filePath === '' ? '' : $filePath . '/') ?>" required></label><label style="width:100%">UTF-8 text, up to 32 KiB<textarea class="form-control" name="content" rows="8" style="width:100%;font:14px/1.5 monospace"></textarea></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Create file</button></form></section>
<section><h2>Upload file</h2><form id="reseller-file-upload" method="post" enctype="multipart/form-data" action="<?= $current ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-upload"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><label class="form-label">Destination path within home<input class="form-control" name="path" placeholder="web/example.com/public_html/image.jpg" required></label><label class="form-label">File<input type="file" name="upload" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Upload</button><progress hidden max="100" value="0"></progress><span role="status"></span></form></section>
<script src="/plugins/reseller/upload.js" defer></script>
<?php if ($editor !== null): ?>
<?php if (empty($editor['ok'])): ?><p class="notice error"><?= $escape($editor['error'] ?? 'File cannot be opened.') ?></p>
<?php else: ?><section><h2>Edit <?= $escape($editFile) ?></h2><form method="post" action="<?= $current ?>&amp;file=<?= rawurlencode($editFile) ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="fs-write"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="path" value="<?= $escape($editFile) ?>"><label style="width:100%">UTF-8 text, up to 32 KiB<textarea class="form-control" name="content" rows="24" style="width:100%;font:14px/1.5 monospace"><?= $escape($editor['content'] ?? '') ?></textarea></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save</button></form></section><?php endif; ?>
<?php endif; ?>
