import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SERVER_PROFILES_KEY, normaliseServer, addServer, removeServer, readServerProfiles, serverLink, bindServerSwitcher } from '../static/app/server-switcher.mjs';

import { loadPage } from './minidom.mjs';

const storage = () => {
  const data = new Map();
  return { getItem: key => data.get(key) ?? null, setItem: (key, value) => data.set(key, value), data };
};

test('canonical HTTPS origins and no credential/path/parameter transfer', () => {
  assert.equal(normaliseServer(' EXAMPLE.org:443/ '), 'https://example.org');
  assert.equal(normaliseServer('https://example.org:8443'), 'https://example.org:8443');
  assert.deepEqual(serverLink('example.org'), {href:'https://example.org/',referrerPolicy:'no-referrer',rel:'noreferrer noopener'});
  for (const bad of ['http://example.org','https://user:pass@example.org','https://@example.org','https://example.org/path','https://example.org/a/..','https://example.org/.','https://example.org/?','https://example.org/#x','javascript:alert(1)','https://example.org\\evil','https://exa mple.org','https://example.org\n/path']) {
    assert.throws(() => normaliseServer(bad), bad);
  }
});

test('save and remove only canonical origins, not session credentials', () => {
  const s=storage();s.setItem('session','private-refresh-token');
  addServer(s,'one.example.org');addServer(s,'HTTPS://ONE.EXAMPLE.ORG:443/');addServer(s,'two.example.org');
  assert.deepEqual(readServerProfiles(s),['https://one.example.org','https://two.example.org']);
  removeServer(s,'one.example.org');
  assert.deepEqual(readServerProfiles(s),['https://two.example.org']);
  assert.equal(s.getItem('session'),'private-refresh-token');
  assert.deepEqual(JSON.parse(s.getItem(SERVER_PROFILES_KEY)),{version:1,servers:['https://two.example.org']});
});

test('malformed catalogue is preserved, never overwritten with a new one', () => {
  const s=storage();const raw='{"version":1,"servers":["https://a.example/secret"]}';s.setItem(SERVER_PROFILES_KEY,raw);
  assert.throws(() => addServer(s,'valid.example.org'));assert.equal(s.getItem(SERVER_PROFILES_KEY),raw);
});

test('bounded list and no cross-origin storage sharing', () => {
  const a=storage(), b=storage();
  for(let i=0;i<32;i++) addServer(a,`server${i}.example.org`);
  assert.throws(()=>addServer(a,'other.example.org'));assert.deepEqual(readServerProfiles(b),[]);
});


test('UI navigation requires explicit confirmation, refuses active call and never changes local session', () => {
  const doc = loadPage(); const $ = id => doc.getElementById(id); const s = storage();
  s.setItem('login','private-token');
  $('server-switch-dialog').showModal = () => { $('server-switch-dialog').open = true; };
  $('server-switch-dialog').close = () => { $('server-switch-dialog').open = false; };
  let can = false, confirm = false;
  bindServerSwitcher({document:doc,storage:s,currentOrigin:'https://here.example.org',canSwitch:()=>can,confirmNavigation:()=>confirm});
  $('switch-server-auth').click();assert.ok($('server-switch-dialog').open);
  $('server-switch-input').value='other.example.org';
  $('server-switch-form').dispatchEvent(new Event('submit',{cancelable:true}));
  const link=$('server-switch-list').children[0].children[0];
  assert.equal(link.href,'https://other.example.org/');assert.equal(link.referrerPolicy,'no-referrer');
  let event=new Event('click',{cancelable:true});link.dispatchEvent(event);assert.ok(event.defaultPrevented);
  can=true;event=new Event('click',{cancelable:true});link.dispatchEvent(event);assert.ok(event.defaultPrevented);
  confirm=true;event=new Event('click',{cancelable:true});link.dispatchEvent(event);assert.ok(!event.defaultPrevented);
  assert.equal(s.getItem('login'),'private-token');
  $('server-switch-close').click();assert.ok(!$('server-switch-dialog').open);
});

test('current server is explicit before credentials and in the chooser, even with no saved addresses', () => {
  const doc = loadPage(), $ = id => doc.getElementById(id), s = storage();
  $('server-switch-dialog').showModal = () => { $('server-switch-dialog').open = true; };
  const current = 'https://here.example.org:8443';
  bindServerSwitcher({document:doc,storage:s,currentOrigin:current,canSwitch:()=>true,confirmNavigation:()=>false});
  for (const id of ['auth-current-server', 'account-current-server', 'server-switch-current']) {
    assert.equal($(id)?.textContent, current);
    assert.equal($(id)?.children.length, 0);
  }
  $('switch-server-auth').click();
  assert.equal($('server-switch-empty')?.hidden, false);
  assert.equal($('server-switch-list').children.length, 0);
  assert.deepEqual(readServerProfiles(s), [], 'viewing current origin must not silently save it');
});

test('saving a canonical address keeps the current server and focuses the explicit navigation link', () => {
  const doc = loadPage(), $ = id => doc.getElementById(id), s = storage();
  $('server-switch-dialog').showModal = () => { $('server-switch-dialog').open = true; };
  let confirmed = 0;
  bindServerSwitcher({document:doc,storage:s,currentOrigin:'https://here.example.org',canSwitch:()=>true,confirmNavigation:()=>{confirmed++;return false;}});
  $('switch-server-auth').click();
  $('server-switch-input').value=' OTHER.example.org:443/ ';
  $('server-switch-form').dispatchEvent(new Event('submit',{cancelable:true}));
  const row = $('server-switch-list').children[0];
  const link = row.children[0];
  assert.equal($('server-switch-empty')?.hidden, true);
  assert.equal(link.textContent, 'https://other.example.org');
  assert.equal(link.href, 'https://other.example.org/');
  assert.equal(link.referrerPolicy, 'no-referrer');
  assert.equal(doc.activeElement, link);
  assert.match($('server-switch-notice')?.textContent ?? '', /Адрес сохранён/);
  assert.equal($('auth-current-server')?.textContent, 'https://here.example.org');
  assert.equal(confirmed, 0, 'saving alone does not navigate or open confirmation');
  assert.equal(row.children[1].getAttribute('aria-label'), 'Удалить адрес https://other.example.org');
  row.children[1].click();
  assert.equal($('server-switch-empty')?.hidden, false);
  assert.equal(doc.activeElement, $('server-switch-input'));
});

test('a damaged stored catalogue is not presented as empty and manual navigation still requires consent', () => {
  const doc = loadPage(), $ = id => doc.getElementById(id), s = storage();
  const damaged = '{"version":1,"servers":["https://example.org/secret"]}';
  s.setItem(SERVER_PROFILES_KEY,damaged);
  $('server-switch-dialog').showModal = () => { $('server-switch-dialog').open = true; };
  let confirmed=0;
  bindServerSwitcher({document:doc,storage:s,currentOrigin:'https://here.example.org',canSwitch:()=>true,confirmNavigation:()=>{confirmed++;return false;}});
  $('switch-server-auth').click();
  assert.equal($('server-switch-empty')?.hidden,true);
  assert.match($('server-switch-error').textContent,/Не удалось прочитать/);
  $('server-switch-input').value='other.example.org';
  $('server-switch-form').dispatchEvent(new Event('submit',{cancelable:true}));
  const manual=$('server-switch-manual').children[0];
  assert.equal(manual.href,'https://other.example.org/');
  assert.equal(doc.activeElement,manual);
  assert.equal(confirmed,0);
  const event=new Event('click',{cancelable:true});manual.dispatchEvent(event);
  assert.ok(event.defaultPrevented);
  assert.equal(confirmed,1);
  assert.equal(s.getItem(SERVER_PROFILES_KEY),damaged);
});
