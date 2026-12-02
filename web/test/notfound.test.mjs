import { test } from 'node:test';
import assert from 'node:assert/strict';
import { notFoundAdvice, referralHosts } from '../static/js/notfound.js';

const ad = { isAD: true, url: 'ldaps://dc01.corp.example:636' };
const gc = { isAD: true, url: 'ldaps://dc01.corp.example:3269' };

test('referral hosts are listed once each', () => {
  assert.deepEqual(referralHosts(['ldap://eu.corp.example/DC=eu,DC=corp,DC=example', 'ldap://eu.corp.example/CN=Configuration', 'ldaps://[::1]:636/x']),
    ['eu.corp.example', '[::1]']);
});

test('referrals name the other domains and, off the Global Catalog, point to it', () => {
  const lines = notFoundAdvice(ad, { searched: 'DC=tw,DC=corp,DC=example', elsewhere: ['ldap://eu.corp.example/DC=eu,DC=corp,DC=example'] });
  assert.equal(lines[0], 'Looked in TW.CORP.EXAMPLE.');
  assert.match(lines[1], /other domains \(eu\.corp\.example\)/);
  assert.match(lines[2], /Global Catalog \(port 3269/);
});

test('on the Global Catalog there is nowhere else to send people', () => {
  const lines = notFoundAdvice(gc, { searched: 'DC=corp,DC=example' });
  assert.match(lines.at(-1), /covers every domain/);
  assert.doesNotMatch(lines.join(' '), /Connect to the Global Catalog/);
});

test('plain AD suggests the Global Catalog; other servers suggest checking the base', () => {
  assert.match(notFoundAdvice(ad, { searched: 'DC=corp,DC=example' }).at(-1), /another AD domain/);
  assert.match(notFoundAdvice({ isAD: false, url: 'ldap://ldap.example:389' }, { searched: 'dc=example,dc=org' }).at(-1), /outside this search base/);
});
