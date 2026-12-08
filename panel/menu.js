// Managed by reseller-for-hestia
(() => {
  'use strict';
  if (/^\/login(?:\/|$)/.test(window.location.pathname)) return;
  const register = async () => {
    const header = document.querySelector('.app-header .top-bar-right');
    if (!header || document.querySelector('[data-hestia-addon="reseller-for-hestia"]')) return;
    let status;
    try {
      const response = await fetch('/plugins/reseller/?format=status', {credentials:'same-origin', cache:'no-store'});
      if (!response.ok) return;
      status = await response.json();
    } catch { return; }
    if (!status || !status.ok || !['admin', 'reseller'].includes(status.role)) return;
    let menu = document.getElementById('hestia-addons-menu');
    if (!menu) {
      menu = document.createElement('nav');
      menu.id = 'hestia-addons-menu';
      menu.style.position = 'relative';
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'top-bar-menu-link';
      button.textContent = 'Plugins';
      button.setAttribute('aria-expanded', 'false');
      const list = document.createElement('ul');
      list.id = 'hestia-addons-list';
      list.hidden = true;
      Object.assign(list.style, {position:'absolute',top:'100%',right:'0',zIndex:'50',listStyle:'none',padding:'.5rem',margin:'0',background:'var(--color-background,#fff)',boxShadow:'0 4px 16px #0004'});
      button.addEventListener('click', () => {
        list.hidden = !list.hidden;
        button.setAttribute('aria-expanded', String(!list.hidden));
      });
      document.addEventListener('click', event => {
        if (!menu.contains(event.target)) {
          list.hidden = true;
          button.setAttribute('aria-expanded', 'false');
        }
      });
      menu.append(button, list);
      header.prepend(menu);
    }
    const list = menu.querySelector('#hestia-addons-list');
    if (!list) return;
    const item = document.createElement('li');
    const link = document.createElement('a');
    link.dataset.hestiaAddon = 'reseller-for-hestia';
    link.href = '/plugins/reseller/';
    link.textContent = 'Reseller';
    Object.assign(link.style, {display:'block',padding:'.5rem .75rem'});
    item.append(link);
    list.append(item);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', register, {once:true});
  else register();
})();
