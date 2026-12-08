const panel = document.querySelector('#reseller-terminal');

if (panel) {
  const screen = panel.querySelector('.terminal-screen');
  const status = panel.querySelector('.terminal-status');
  const start = panel.querySelector('.terminal-start');
  const close = panel.querySelector('.terminal-close');
  const customer = panel.dataset.customer;
  const token = panel.dataset.token;
  let terminalId = panel.dataset.terminalId || '';
  let terminal = null;
  let cursor = 0;
  let polling = false;
  let writes = Promise.resolve();
  let pendingInput = '';
  let inputTimer = null;
  const decoder = new TextDecoder('utf-8');

  async function request(action, extra = {}) {
    const form = new URLSearchParams({ format: 'terminal', token, action, customer,
                                      terminal_id: terminalId, ...extra });
    const response = await fetch(window.location.pathname, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: form,
    });
    let result;
    try { result = await response.json(); }
    catch { throw new Error(response.status === 403 ? 'Session expired or request denied.' :
                            'Terminal returned an invalid response.'); }
    if (!result.ok) throw new Error(result.error || 'Terminal request failed.');
    return result;
  }

  function setStatus(message) { status.textContent = message; }
  function showError(error) { setStatus(error instanceof Error ? error.message : 'Terminal unavailable.'); }

  function flushInput() {
    inputTimer = null;
    const sessionId = terminalId;
    const data = pendingInput;
    pendingInput = '';
    if (!sessionId || !data) return;
    const characters = Array.from(data);
    for (let offset = 0; offset < characters.length; offset += 1024) {
      const chunk = characters.slice(offset, offset + 1024).join('');
      writes = writes.then(() => terminalId === sessionId
        ? request('terminal-write', { data: chunk, terminal_id: sessionId }) : undefined)
        .catch((error) => { if (terminalId === sessionId) showError(error); });
    }
  }

  async function prepareTerminal() {
    if (terminal) return;
    const xterm = await import('/js/dist/xterm.min.js');
    terminal = new xterm.default.Terminal({ cursorBlink: true, fontSize: 14,
                                           theme: { background: '#10151d' } });
    terminal.open(screen);
    terminal.focus();
    terminal.onData((data) => {
      if (!terminalId) return;
      if (pendingInput.length + data.length > 16384) {
        setStatus('Terminal input is limited to 16 KiB per paste.');
        return;
      }
      pendingInput += data;
      if (!inputTimer) inputTimer = setTimeout(flushInput, 40);
    });
  }

  async function resize() {
    if (!terminal || !terminalId) return;
    const cols = Math.max(20, Math.min(300, Math.floor(screen.clientWidth / 9)));
    const rows = Math.max(10, Math.min(200, Math.floor(screen.clientHeight / 18)));
    terminal.resize(cols, rows);
    try { await request('terminal-resize', { cols: String(cols), rows: String(rows) }); }
    catch (error) { showError(error); }
  }

  async function readLoop() {
    if (polling) return;
    polling = true;
    const activeId = terminalId;
    try {
      while (terminalId === activeId) {
        const result = await request('terminal-read', { cursor: String(cursor) });
        if (terminalId !== activeId) break;
        cursor = result.cursor;
        if (result.lost) terminal.writeln('\r\n[Earlier terminal output was truncated.]');
        if (result.output) {
          const binary = atob(result.output);
          const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
          terminal.write(decoder.decode(bytes, { stream: true }));
        }
        if (result.done) {
          await stopTerminal();
          setStatus('Shell exited.');
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, result.output ? 80 : 350));
      }
    } catch (error) {
      if (terminalId === activeId) {
        showError(error);
        terminalId = '';
        start.disabled = false;
        close.disabled = true;
      }
    } finally { polling = false; }
  }

  async function startTerminal() {
    start.disabled = true;
    try {
      await prepareTerminal();
      const result = await request('terminal-open');
      terminalId = result.terminal_id;
      cursor = 0;
      terminal.reset();
      close.disabled = false;
      setStatus('Connected.');
      await resize();
      terminal.focus();
      readLoop();
    } catch (error) {
      showError(error);
      start.disabled = false;
    }
  }

  async function stopTerminal() {
    const closing = terminalId;
    terminalId = '';
    pendingInput = '';
    if (inputTimer) clearTimeout(inputTimer);
    inputTimer = null;
    start.disabled = false;
    close.disabled = true;
    if (closing) {
      try {
        await request('terminal-close', { terminal_id: closing });
        setStatus('Terminal closed.');
      } catch (error) { showError(error); }
    }
  }

  start.addEventListener('click', startTerminal);
  close.addEventListener('click', stopTerminal);
  window.addEventListener('resize', () => { resize(); });
  window.addEventListener('pagehide', () => {
    if (!terminalId) return;
    navigator.sendBeacon(window.location.pathname,
      new URLSearchParams({ format: 'terminal', token, action: 'terminal-close',
                            customer, terminal_id: terminalId }));
  });
  if (terminalId) startTerminal();
}
