// GitHub token handling: kept for this tab, or remembered on this device if the user opts in.
import { $, esc } from '../ui/dom.js';

// token: kept for this tab, or remembered on this device if the user opts in
export function getToken() {
  const v = $('token').value.trim();
  if (v) {
    sessionStorage.setItem('cc:token', v);
    if ($('remember').checked) localStorage.setItem('cc:token', v); else localStorage.removeItem('cc:token');
    return v;
  }
  return sessionStorage.getItem('cc:token') || localStorage.getItem('cc:token') || '';
}
export function setTokenUser(login) { $('tokenUser').hidden = !login; $('tokenUser').innerHTML = login ? `Token belongs to <b>${esc(login)}</b>` : ''; }
export function updateTokenState() { const on = !!$('token').value.trim(); $('settingsBtn').classList.toggle('has-token', on); $('tokenLabel').textContent = on ? 'Token added' : 'Add token'; }
