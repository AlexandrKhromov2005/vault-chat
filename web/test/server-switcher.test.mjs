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
