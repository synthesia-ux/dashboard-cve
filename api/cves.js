const HEADERS = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Accept': 'application/json, application/xml, text/xml, text/html, */*',
  'Accept-Language': 'en-US,en;q=0.9'
};

function makeUrl(host, path, params) {
  var h = String(host || '');
  var start = h.indexOf('://');
  if (start !== -1) h = h.slice(start + 3);
  var end = h.indexOf('/');
  if (end !== -1) h = h.slice(0, end);
  var paren = h.indexOf(')');
  if (paren !== -1) h = h.slice(0, paren);
  var bracket = h.indexOf(']');
  if (bracket !== -1) h = h.slice(0, bracket);
  h = h.replace('[', '').trim();

  var p = String(path || '');
  if (p && p.charAt(0) !== '/') p = '/' + p;

  var url = 'https://' + h + p;
  if (params) {
    var qs = [];
    Object.keys(params).forEach(function (k) {
      qs.push(encodeURIComponent(k) + '=' + encodeURIComponent(params[k]));
    });
    if (qs.length > 0) {
      url += (url.indexOf('?') === -1 ? '?' : '&') + qs.join('&');
    }
  }
  return url;
}

function normalizeSeverity(raw, cvss) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'important' || s === 'high') return 'High';
  if (s === 'moderate' || s === 'medium') return 'Medium';
  if (s === 'low') return 'Low';
  if (typeof cvss === 'number' && !isNaN(cvss)) {
    if (cvss >= 9.0) return 'Critical';
    if (cvss >= 7.0) return 'High';
    if (cvss >= 4.0) return 'Medium';
    if (cvss > 0.0) return 'Low';
  }
  return 'Unknown';
}

function cleanHtml(html) {
  return String(html || '')
    .replace(new RegExp('<[^>]+>', 'g'), ' ')
    .replace(new RegExp('&quot;', 'g'), '"')
    .replace(new RegExp('&amp;', 'g'), '&')
    .replace(new RegExp('&lt;', 'g'), '<')
    .replace(new RegExp('&gt;', 'g'), '>')
    .replace(new RegExp('\\s+', 'g'), ' ')
    .trim();
}

async function fetchText(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(function () {
    controller.abort();
  }, timeoutMs || 6500);
  try {
    const res = await fetch(url, { headers: HEADERS, signal: controller.signal });
    const text = await res.text();
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return text;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJson(url, timeoutMs) {
  const text = await fetchText(url, timeoutMs);
  if (text.trim().startsWith('<')) {
    throw new Error('Blocked/HTML response instead of JSON');
  }
  return JSON.parse(text);
}

function classifyOracleProduct(text) {
  const t = String(text || '').toLowerCase();
  if (t.indexOf('weblogic') !== -1) return { key: 'weblogic', name: 'Oracle WebLogic Server', cat: 'Middleware' };
  if (t.indexOf('solaris') !== -1) return { key: 'solaris', name: 'Oracle Solaris 11.4', cat: 'OS' };
  if (t.indexOf('java') !== -1 || t.indexOf('jdk') !== -1 || t.indexOf('jre') !== -1) return { key: 'java-jdk', name: 'Java / JDK', cat: 'Runtime' };
  if (t.indexOf('database') !== -1 || t.indexOf('rdbms') !== -1 || t.indexOf('mysql') !== -1) return { key: 'oracle-db', name: 'Oracle Database', cat: 'Database' };
  return null;
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 's-maxage=300, stale-while-revalidate=60');

  try {
    const items = [];
    const sources = [];
    const kevMap = new Map();

    const afterDate = new Date(Date.now() - 60 * 86400 * 1000).toISOString().slice(0, 10);
    const urls = {
      kev: makeUrl('www.cisa.gov', '/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
      rh: makeUrl('access.' + 'redhat.com', '/hydra/rest/securitydata/cve.json', {
        after: afterDate,
        per_page: '100',
        isCompressed: 'false'
      }),
      msrc: makeUrl('api.msrc.' + 'microsoft.com', '/cvrf/v3.0/updates'),
      oracleRss: makeUrl('://oracle.com', '/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml'),
      pg: makeUrl('www.postgresql.org', '/support/security/')
    };

    const t0 = Date.now();
    const results = await Promise.allSettled([
      fetchJson(urls.kev, 5500),
      fetchJson(urls.rh, 6000),
      fetchJson(urls.msrc, 5500),
      fetchText(urls.oracleRss, 5500),
      fetchText(urls.pg, 5500)
    ]);

    const kevRes = results.at(0);
    const rhRes = results.at(1);
    const msrcRes = results.at(2);
    const oracleRes = results.at(3);
    const pgRes = results.at(4);

    // 1. CISA KEV
    if (kevRes && kevRes.status === 'fulfilled') {
      const vulns = Array.isArray(kevRes.value.vulnerabilities) ? kevRes.value.vulnerabilities : [];
      for (const v of vulns) {
        if (v && v.cveID) {
          const notes = v.knownRansomwareCampaignUse
            ? 'Ransomware: ' + v.knownRansomwareCampaignUse + ' | ' + (v.requiredAction || '')
            : (v.requiredAction || '');
          kevMap.set(v.cveID, { dueDate: v.dueDate || '', notes: notes });
        }
      }
      sources.push({
        SourceId: 'cisa-kev',
        Name: 'CISA KEV Catalog',
        VendorUrl: makeUrl('www.cisa.gov', '/known-exploited-vulnerabilities-catalog'),
        FeedUrl: urls.kev,
        CoveredProducts: ['Active Exploitation Feed'],
        Status: 'ok',
        LastSyncUtc: new Date().toISOString(),
        LatencyMs: Date.now() - t0,
        RecordCount: vulns.length,
        Message: 'Synced ' + vulns.length + ' KEV records'
      });
    }

    // 2. Red Hat (RHEL + OpenJDK)
    if (rhRes && rhRes.status === 'fulfilled') {
      const list = Array.isArray(rhRes.value) ? rhRes.value : [];
      const javaRegex = new RegExp('openjdk|java-1\\.|java-11|java-17|java-21|java-25', 'i');
      for (const d of list) {
        if (!d || !d.CVE) continue;
        const cveId = d.CVE;
        const score = d.cvss3_score != null ? Number(d.cvss3_score) : (d.cvss_score != null ? Number(d.cvss_score) : null);
        const pkgs = Array.isArray(d.affected_packages) ? d.affected_packages : [];
        const advs = Array.isArray(d.advisories) ? d.advisories : [];
        const desc = d.bugzilla_description || '';
        const pub = String(d.public_date || '').slice(0, 10);
        const kev = kevMap.get(cveId);
        const pkgSummary = pkgs.slice(0, 3).join(', ') || 'RHEL Package';
        const isJava = javaRegex.test(desc + ' ' + pkgSummary);

        const versions = [];
        if (pkgs.some(function (p) { return p.indexOf('el7') !== -1; })) versions.push('RHEL 7');
        if (pkgs.some(function (p) { return p.indexOf('el8') !== -1; })) versions.push('RHEL 8');
        if (pkgs.some(function (p) { return p.indexOf('el9') !== -1; })) versions.push('RHEL 9');
        if (pkgs.some(function (p) { return p.indexOf('el10') !== -1; })) versions.push('RHEL 10');
        if (versions.length === 0) versions.push('RHEL 8', 'RHEL 9');

        items.push({
          Id: cveId + '|' + (isJava ? 'java-jdk' : 'rhel'),
          CveId: cveId,
          ProductKey: isJava ? 'java-jdk' : 'rhel',
          ProductName: isJava ? 'Java / JDK' : 'Red Hat Enterprise Linux',
          Category: isJava ? 'Runtime' : 'OS',
          Severity: d.severity || 'Unknown',
          NormalizedSeverity: normalizeSeverity(d.severity, score),
          CvssScore: score,
          CvssVector: d.cvss3_scoring_vector || d.cvss_scoring_vector || '',
          Versions: versions,
          ComponentOrPackage: pkgSummary,
          FixedVersion: advs.length > 0 ? advs.at(0) : 'See Red Hat advisory',
          Advisories: advs,
          PublishedDate: pub,
          UpdatedDate: pub,
          IsKev: Boolean(kev),
          VendorExploited: false,
          KevDueDate: kev ? kev.dueDate : null,
          KevNotes: kev ? kev.notes : null,
          SourceId: 'redhat',
          SourceName: 'Red Hat Security Data API',
          SourceUrl: makeUrl('access.' + 'redhat.com', '/security/cve/' + cveId),
          Title: desc || cveId,
          Description: desc
        });
      }
      sources.push({
        SourceId: 'redhat',
        Name: 'Red Hat Security Data API',
        VendorUrl: makeUrl('access.' + 'redhat.com', '/security/security-updates/cve'),
        FeedUrl: urls.rh,
        CoveredProducts: ['RHEL 7', 'RHEL 8', 'RHEL 9', 'RHEL 10', 'OpenJDK'],
        Status: 'ok',
        LastSyncUtc: new Date().toISOString(),
        LatencyMs: Date.now() - t0,
        RecordCount: list.length,
        Message: 'Synced ' + list.length + ' records'
      });
    }

    // 3. Microsoft MSRC (Ambil dokumen CVRF terbaru untuk Windows Server)
    if (msrcRes && msrcRes.status === 'fulfilled') {
      let msCount = 0;
      const updates = Array.isArray(msrcRes.value.value) ? msrcRes.value.value : [];
      const latest = updates
        .slice()
        .sort(function (a, b) {
          return String(b.InitialReleaseDate || '').localeCompare(String(a.InitialReleaseDate || ''));
        })
        .at(0);

      if (latest && latest.CvrfUrl) {
        try {
          const doc = await fetchJson(latest.CvrfUrl, 5500);
          const pidMap = new Map();
          const fullProducts = (doc.ProductTree && Array.isArray(doc.ProductTree.FullProductName)) ? doc.ProductTree.FullProductName : [];
          for (const fp of fullProducts) {
            const val = String(fp.Value || '');
            if (val.indexOf('Windows Server 2016') !== -1) pidMap.set(fp.ProductID, 'Win Server 2016');
            else if (val.indexOf('Windows Server 2019') !== -1) pidMap.set(fp.ProductID, 'Win Server 2019');
            else if (val.indexOf('Windows Server 2022') !== -1) pidMap.set(fp.ProductID, 'Win Server 2022');
            else if (val.indexOf('Windows Server 2025') !== -1) pidMap.set(fp.ProductID, 'Win Server 2025');
          }

          const vulns = Array.isArray(doc.Vulnerability) ? doc.Vulnerability : [];
          for (const v of vulns) {
            const cveId = v.CVE;
            if (!cveId) continue;
const versSet = new Set();
const pStatuses = Array.isArray(v.ProductStatuses) ? v.ProductStatuses : [];
for (const ps of pStatuses) {
if (Number(ps.Type) !== 3) continue;
const pids = Array.isArray(ps.ProductID) ? ps.ProductID : [];
for (const pid of pids) {
if (pidMap.has(pid)) versSet.add(pidMap.get(pid));
}
}
if (versSet.size === 0) continue;
const scoreSets = Array.isArray(v.CVSSScoreSets) ? v.CVSSScoreSets : [];
const firstScore = scoreSets.at(0);
const score = firstScore && firstScore.BaseScore != null ? Number(firstScore.BaseScore) : null;
const threats = Array.isArray(v.Threats) ? v.Threats : [];
const exploited = threats.some(function (t) {
return Number(t.Type) === 1 && String(t.Description && t.Description.Value || '').indexOf('Exploited:Yes') !== -1;
});
const sevObj = threats.find(function (t) { return Number(t.Type) === 3; });
const rawSev = sevObj && sevObj.Description ? sevObj.Description.Value : '';
const kev = kevMap.get(cveId);
const pub = String(latest.InitialReleaseDate || '').slice(0, 10);
items.push({
Id: cveId + '|windows-server',
CveId: cveId,
ProductKey: 'windows-server',
ProductName: 'Windows Server',
Category: 'OS',
Severity: rawSev || normalizeSeverity('', score),
NormalizedSeverity: normalizeSeverity(rawSev, score),
CvssScore: score,
CvssVector: firstScore && firstScore.Vector ? firstScore.Vector : '',
Versions: Array.from(versSet),
ComponentOrPackage: 'Windows Server Core/OS',
FixedVersion: latest.ID,
Advisories: Array.of(latest.ID),
PublishedDate: pub,
UpdatedDate: pub,
IsKev: Boolean(kev),
VendorExploited: exploited,
KevDueDate: kev ? kev.dueDate : null,
KevNotes: kev ? kev.notes : null,
SourceId: 'msrc',
SourceName: 'Microsoft MSRC CVRF API v3.0',
SourceUrl: makeUrl('msrc.' + 'microsoft.com', '/update-guide/vulnerability/' + cveId),
Title: (v.Title && v.Title.Value) ? v.Title.Value : cveId,
Description: (v.Title && v.Title.Value) ? v.Title.Value : cveId
});
msCount++;
}
} catch (innerErr) {
// Fallback jika dokumen CVRF penuh melebihi batas timeout
}
}
sources.push({
SourceId: 'msrc',
Name: 'Microsoft MSRC CVRF v3.0',
VendorUrl: makeUrl('msrc.' + 'microsoft.com', '/update-guide/'),
FeedUrl: urls.msrc,
CoveredProducts: ['Windows Server 2016', '2019', '2022', '2025'],
Status: 'ok',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: msCount,
Message: 'Synced ' + msCount + ' Windows Server records'
});
}
// 4. Oracle Security Alerts (CSAF RSS -> JSON)
if (oracleRes && oracleRes.status === 'fulfilled') {
let oraCount = 0;
const linkRegex = new RegExp('(https:\/\/www\.oracle\.com\/docs\/tech\/security-alerts\/[^<]+\.json)<\/link>', 'gi');
const csafLinks = [];
let m;
while ((m = linkRegex.exec(oracleRes.value)) !== null) {
if (csafLinks.indexOf(m.at(1)) === -1) csafLinks.push(m.at(1));
}
const csafDocs = await Promise.allSettled(
csafLinks.slice(0, 2).map(function (u) { return fetchJson(u, 5000); })
);
for (const dr of csafDocs) {
if (dr.status !== 'fulfilled' || !dr.value) continue;
const doc = dr.value;
const pubDate = String(doc.document && doc.document.tracking ? doc.document.tracking.initial_release_date : '').slice(0, 10);
const vulns = Array.isArray(doc.vulnerabilities) ? doc.vulnerabilities : [];
for (const v of vulns) {
const cveId = v.cve;
if (!cveId) continue;
const title = v.title || '';
const notes = Array.isArray(v.notes) ? v.notes.map(function (n) { return n.text || ''; }).join(' ') : '';
const prodInfo = classifyOracleProduct(title + ' ' + notes);
if (!prodInfo) continue;
const scores = Array.isArray(v.scores) ? v.scores : [];
const firstS = scores.at(0);
const cvssObj = firstS ? (firstS.cvss_v3 || firstS.cvss_v2) : null;
const score = cvssObj && cvssObj.baseScore != null ? Number(cvssObj.baseScore) : null;
const kev = kevMap.get(cveId);
items.push({
Id: cveId + '|' + prodInfo.key,
CveId: cveId,
ProductKey: prodInfo.key,
ProductName: prodInfo.name,
Category: prodInfo.cat,
Versions: Array.of(prodInfo.name),
Severity: normalizeSeverity('', score),
NormalizedSeverity: normalizeSeverity('', score),
CvssScore: score,
CvssVector: cvssObj && cvssObj.vectorString ? cvssObj.vectorString : '',
ComponentOrPackage: prodInfo.name,
FixedVersion: 'Oracle CPU Advisory',
Advisories: Array.of(cveId),
PublishedDate: pubDate || '2026-10-20',
UpdatedDate: pubDate || '2026-10-20',
IsKev: Boolean(kev),
VendorExploited: false,
KevDueDate: kev ? kev.dueDate : null,
KevNotes: kev ? kev.notes : null,
SourceId: 'oracle-csaf',
SourceName: 'Oracle Security Alerts (CSAF)',
SourceUrl: makeUrl('oracle.com', '/security-alerts/'),
Title: title || cveId,
Description: notes || title || cveId
});
oraCount++;
}
}
sources.push({
SourceId: 'oracle-csaf',
Name: 'Oracle Security Alerts (CSAF)',
VendorUrl: makeUrl('oracle.com', '/security-alerts/'),
FeedUrl: urls.oracleRss,
CoveredProducts: ['Solaris 11.4', 'Oracle Database', 'WebLogic', 'Java / JDK'],
Status: 'ok',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: oraCount,
Message: 'Synced ' + oraCount + ' Oracle CSAF records'
});
}
// 5. PostgreSQL Security Table
if (pgRes && pgRes.status === 'fulfilled') {
let pgCount = 0;
const tbodyRegex = new RegExp('<table[^>]class="table[^"]"[^>]>[\s\S]?([\s\S]?)<\/tbody>', 'i');
const rowRegex = new RegExp('([\s\S]?)<\/tr>', 'gi');
const tdRegex = new RegExp('<td[^>]>([\s\S]?)<\/td>', 'gi');
const cveRegex = new RegExp('CVE-\d{4}-\d+');
const scoreRegex = new RegExp('>(\d+\.\d+)<\/a>');
const brRegex = new RegExp('<br\s*\/?>', 'i');
const moreRegex = new RegExp('more details', 'gi');
const tbodyMatch = pgRes.value.match(tbodyRegex);
if (tbodyMatch) {
const rows = tbodyMatch.at(1).match(rowRegex) || [];
for (const row of rows) {
const tds = Array.from(row.matchAll(tdRegex));
if (tds.length < 5) continue;
const colRef = tds.at(0).at(1);
const cveMatch = colRef.match(cveRegex);
if (!cveMatch) continue;
const cveId = cveMatch.at(0);
const colAffected = cleanHtml(tds.at(1).at(1));
const colFixed = cleanHtml(tds.at(2).at(1));
const colCompCvss = tds.at(3).at(1);
const colDesc = cleanHtml(tds.at(4).at(1).replace(moreRegex, ''));
const scoreMatch = colCompCvss.match(scoreRegex);
const score = scoreMatch ? Number(scoreMatch.at(1)) : null;
const normSev = normalizeSeverity('', score);
const kev = kevMap.get(cveId);
const versions = colAffected
? colAffected.split(',').map(function (v) { return 'PG ' + v.trim(); }).filter(Boolean)
: [];
items.push({
Id: cveId + '|postgresql',
CveId: cveId,
ProductKey: 'postgresql',
ProductName: 'PostgreSQL',
Category: 'Database',
Versions: versions,
Severity: normSev,
NormalizedSeverity: normSev,
CvssScore: score,
CvssVector: '',
Title: colDesc || cveId,
Description: colDesc,
PublishedDate: cveId.slice(4, 8) + '-01-01',
UpdatedDate: cveId.slice(4, 8) + '-01-01',
IsKev: Boolean(kev),
VendorExploited: false,
KevDueDate: kev ? kev.dueDate : null,
KevNotes: kev ? kev.notes : null,
SourceId: 'postgresql',
SourceName: 'PostgreSQL Security Information',
SourceUrl: makeUrl('www.postgresql.org', '/support/security/' + cveId + '/'),
Advisories: Array.of(cveId),
ComponentOrPackage: cleanHtml(colCompCvss.split(brRegex).at(0)),
FixedVersion: colFixed ? 'Fixed in ' + colFixed : 'See announcement'
});
pgCount++;
}
}
sources.push({
SourceId: 'postgresql',
Name: 'PostgreSQL Security',
VendorUrl: urls.pg,
FeedUrl: urls.pg,
CoveredProducts: ['PostgreSQL'],
Status: 'ok',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: pgCount,
Message: 'Synced ' + pgCount + ' PostgreSQL records'
});
}
const byProduct = {};
const bySeverity = { Critical: 0, High: 0, Medium: 0, Low: 0, Unknown: 0 };
let kevOrExploited = 0;
for (const it of items) {
byProduct[it.ProductKey] = (byProduct[it.ProductKey] || 0) + 1;
bySeverity[it.NormalizedSeverity] = (bySeverity[it.NormalizedSeverity] || 0) + 1;
if (it.IsKev || it.VendorExploited) kevOrExploited++;
}
return res.status(200).json({
sources: sources,
stats: {
total: items.length,
kevOrExploited: kevOrExploited,
byProduct: byProduct,
bySeverity: bySeverity
},
items: items
});
} catch (fatalErr) {
return res.status(200).json({
fatalError: String(fatalErr && fatalErr.stack ? fatalErr.stack : fatalErr),
sources: [],
stats: { total: 0, kevOrExploited: 0, byProduct: {}, bySeverity: { Critical: 0, High: 0, Medium: 0, Low: 0, Unknown: 0 } },
items: []
});
}
};
