// What to say about a name that matched no account. Pure: no DOM access,
// so it runs under node --test.
import { isGlobalCatalog, parseLdapUrl, domainName } from './catalog.js';
import { ouPath } from './format.js';

// referralHosts lists the servers a directory's referrals point to, once
// each: "ldap://eu.corp.local/DC=eu,..." -> "eu.corp.local".
export function referralHosts(refs) {
  const out = [];
  for (const r of refs || []) {
    const host = parseLdapUrl(r)?.host || r;
    if (!out.includes(host)) out.push(host);
  }
  return out;
}

// notFoundAdvice says where the console looked and where else the person
// may be: another domain the directory pointed to, or one only the Global
// Catalog can see. nf is the server's notFound block ({ searched, elsewhere }).
// A base narrowed to an OU comes first: the rest of its own domain was never
// searched, so other domains are not yet the likely answer.
export function notFoundAdvice(info, nf) {
  const lines = [];
  const domain = nf?.searched ? domainName(nf.searched) : '';
  const ou = nf?.searched ? ouPath(nf.searched) : '';
  const hosts = referralHosts(nf?.elsewhere);
  const gc = isGlobalCatalog(info);
  if (ou) {
    lines.push(`Looked only in ${ou}${domain ? ` (${domain})` : ''}.`);
    lines.push(`Accounts elsewhere${domain ? ` in ${domain}` : ''} are not searched; to include them, set Where to search (Base DN) to ${domain ? 'the domain root' : 'a wider base'}.`);
    if (hosts.length) lines.push(`Part of the directory also lives in other domains (${hosts.join(', ')}).`);
    return lines;
  }
  if (domain || nf?.searched) lines.push(`Looked in ${domain || nf.searched}.`);
  if (hosts.length) {
    lines.push(`Part of the directory lives in other domains (${hosts.join(', ')}); they may be there.`);
    if (!gc) lines.push('Connect to the Global Catalog (port 3269 on a domain controller) to search every domain at once.');
  } else if (gc) {
    lines.push('The Global Catalog covers every domain in the forest, so they may have no account, or one under another name.');
  } else if (info?.isAD) {
    lines.push('If they belong to another AD domain, connect to the Global Catalog (port 3269 on a domain controller) to search every domain.');
  } else {
    lines.push('Check the spelling, or whether their entry is outside this search base.');
  }
  return lines;
}
