document.addEventListener('DOMContentLoaded', () => {
  for (const table of document.querySelectorAll('.reseller-main .units-table')) {
    const labels = Array.from(
      table.querySelectorAll(':scope > .units-table-header > .units-table-cell'),
      cell => cell.textContent.trim(),
    );
    if (labels.length === 0) continue;

    for (const row of table.querySelectorAll(':scope > .units-table-row')) {
      const cells = row.querySelectorAll(':scope > .units-table-cell');
      cells.forEach((cell, index) => {
        if (!labels[index]) return;
        const label = document.createElement('span');
        label.className = 'u-hide-desktop reseller-cell-label';
        label.textContent = `${labels[index]}: `;
        cell.prepend(label);
      });
    }
  }
  for (const [selectAllId, choiceName] of [
    ['reseller-select-all-customers', 'selected_customers[]'],
    ['reseller-select-all-resources', 'selected_resources[]'],
  ]) {
    const selectAll = document.getElementById(selectAllId);
    if (!selectAll) continue;
    const choices = Array.from(document.querySelectorAll(`input[name="${choiceName}"]`));
    selectAll.addEventListener('change', () => {
      for (const choice of choices) choice.checked = selectAll.checked;
    });
    for (const choice of choices) {
      choice.addEventListener('change', () => {
        selectAll.checked = choices.length > 0 && choices.every(item => item.checked);
        selectAll.indeterminate = !selectAll.checked && choices.some(item => item.checked);
      });
    }
  }
});
