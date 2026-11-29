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
  h = h.split('[').join('').trim();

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
  var s = String(raw || '').trim().toLowerCase();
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

function stripTags(html) {
  var s = String(html || '');
  var out = '';
  var inTag = false;
  for (var i = 0; i < s.length; i++) {
    var ch = s.charAt(i);
    if (ch === '<') {
      inTag = true;
      out += ' ';
    } else if (ch === '>') {
      inTag = false;
    } else if (!inTag) {
      out += ch;
    }
  }
  return out
    .split('&quot;').join('"')
    .split('&amp;').join('&')
    .split('&lt;').join('<')
    .split('&gt;').join('>')
    .split('\n').join(' ')
    .split('\r').join(' ')
    .split('\t').join(' ')
    .split(' ')
    .filter(Boolean)
    .join(' ');
}

async function fetchText(url, timeoutMs) {
  var controller = new AbortController();
  var timer = setTimeout(function () {
    controller.abort();
  }, timeoutMs || 6500);
  try {
    var res = await fetch(url, { headers: HEADERS, signal: controller.signal });
    var text = await res.text();
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return text;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJson(url, timeoutMs) {
  var text = await fetchText(url, timeoutMs);
  if (text.trim().charAt(0) === '<') {
    throw new Error('Blocked/HTML response instead of JSON');
  }
  return JSON.parse(text);
}

function classifyOracleProduct(text) {
  var t = String(text || '').toLowerCase();
  if (t.indexOf('weblogic') !== -1) return { key: 'weblogic', name: 'Oracle WebLogic Server', cat: 'Middleware' };
  if (t.indexOf('solaris') !== -1) return { key: 'solaris', name: 'Oracle Solaris 11.4', cat: 'OS' };
  if (t.indexOf('java') !== -1 || t.indexOf('jdk') !== -1 || t.indexOf('jre') !== -1) return { key: 'java-jdk', name: 'Java / JDK', cat: 'Runtime' };
  if (t.indexOf('database') !== -1 || t.indexOf('rdbms') !== -1 || t.indexOf('mysql') !== -1) return { key: 'oracle-db', name: 'Oracle Database', cat: 'Database' };
  return null;
}

function collectCsafProductNames(node, map) {
  if (!node || typeof node !== 'object') return;
  if (node.product && node.product.product_id && node.product.name) {
    map.set(node.product.product_id, node.product.name);
  }
  if (Array.isArray(node.branches)) {
    for (var i = 0; i < node.branches.length; i++) {
      collectCsafProductNames(node.branches.at(i), map);
    }
  }
  if (Array.isArray(node.full_product_names)) {
    for (var j = 0; j < node.full_product_names.length; j++) {
      var fp = node.full_product_names.at(j);
      if (fp && fp.product_id && fp.name) map.set(fp.product_id, fp.name);
    }
  }
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 's-maxage=300, stale-while-revalidate=60');

  try {
    var items = [];
    var sources = [];
    var kevMap = new Map();

    // Hapus parameter 'after' pada Red Hat agar selalu mendapat 150 CVE terbaru
    var urls = {
      kev: makeUrl('www.' + 'cisa.gov', '/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
      rh: makeUrl('access.' + 'redhat.com', '/hydra/rest/securitydata/cve.json', {
        per_page: '150',
        isCompressed: 'false'
      }),
      msrc: makeUrl('api.msrc.' + 'microsoft.com', '/cvrf/v3.0/updates'),
      oracleRss: makeUrl('www.' + 'oracle.com', '/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml'),
      pg: makeUrl('www.' + 'postgresql.org', '/support/security/')
    };

    var t0 = Date.now();
    var results = await Promise.allSettled([
      fetchJson(urls.kev, 5500),
      fetchJson(urls.rh, 6000),
      fetchJson(urls.msrc, 5500),
      fetchText(urls.oracleRss, 5500),
      fetchText(urls.pg, 5500)
    ]);

    var kevRes = results.at(0);
    var rhRes = results.at(1);
    var msrcRes = results.at(2);
    var oracleRes = results.at(3);
    var pgRes = results.at(4);

    // 1. CISA KEV
    if (kevRes && kevRes.status === 'fulfilled') {
      var vulns = Array.isArray(kevRes.value.vulnerabilities) ? kevRes.value.vulnerabilities : [];
      for (var i = 0; i < vulns.length; i++) {
        var v = vulns.at(i);
        if (v && v.cveID) {
          var notes = v.knownRansomwareCampaignUse
            ? 'Ransomware: ' + v.knownRansomwareCampaignUse + ' | ' + (v.requiredAction || '')
            : (v.requiredAction || '');
          kevMap.set(v.cveID, { dueDate: v.dueDate || '', notes: notes });
        }
      }
      sources.push({
        SourceId: 'cisa-kev',
        Name: 'CISA KEV Catalog',
        VendorUrl: makeUrl('www.' + 'cisa.gov', '/known-exploited-vulnerabilities-catalog'),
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
      var list = Array.isArray(rhRes.value) ? rhRes.value : [];
      for (var r = 0; r < list.length; r++) {
        var d = list.at(r);
        if (!d || !d.CVE) continue;
        var cveId = d.CVE;
        var score = d.cvss3_score != null ? Number(d.cvss3_score) : (d.cvss_score != null ? Number(d.cvss_score) : null);
        var pkgs = Array.isArray(d.affected_packages) ? d.affected_packages : [];
        var advs = Array.isArray(d.advisories) ? d.advisories : [];
        var desc = d.bugzilla_description || '';
        var pub = String(d.public_date || '').slice(0, 10);
        var kev = kevMap.get(cveId);
        var pkgSummary = pkgs.slice(0, 3).join(', ') || 'RHEL Package';
        var lowerAll = (desc + ' ' + pkgSummary).toLowerCase();
        var isJava = lowerAll.indexOf('openjdk') !== -1 || lowerAll.indexOf('java-1.') !== -1 || lowerAll.indexOf('java-11') !== -1 || lowerAll.indexOf('java-17') !== -1 || lowerAll.indexOf('java-21') !== -1;

        var versions = [];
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

    // 3. Microsoft MSRC (Ambil CVE Windows Server dari dokumen CVRF terbaru)
    if (msrcRes && msrcRes.status === 'fulfilled') {
      var msCount = 0;
      var updates = Array.isArray(msrcRes.value.value) ? msrcRes.value.value : [];
      var latest = updates
        .slice()
        .sort(function (a, b) {
          return String(b.InitialReleaseDate || '').localeCompare(String(a.InitialReleaseDate || ''));
        })
        .at(0);

if (latest && latest.CvrfUrl) {
try {
var doc = await fetchJson(latest.CvrfUrl, 7500);
var pidMap = new Map();
var fullProducts = (doc.ProductTree && Array.isArray(doc.ProductTree.FullProductName)) ? doc.ProductTree.FullProductName : [];
for (var fpIdx = 0; fpIdx < fullProducts.length; fpIdx++) {
var fp = fullProducts.at(fpIdx);
var val = String(fp.Value || '');
if (val.indexOf('Windows Server 2016') !== -1) pidMap.set(fp.ProductID, 'Win Server 2016');
else if (val.indexOf('Windows Server 2019') !== -1) pidMap.set(fp.ProductID, 'Win Server 2019');
else if (val.indexOf('Windows Server 2022') !== -1) pidMap.set(fp.ProductID, 'Win Server 2022');
else if (val.indexOf('Windows Server 2025') !== -1) pidMap.set(fp.ProductID, 'Win Server 2025');
}
var msVulns = Array.isArray(doc.Vulnerability) ? doc.Vulnerability : [];
for (var mv = 0; mv < msVulns.length; mv++) {
var vObj = msVulns.at(mv);
var mCve = vObj.CVE;
if (!mCve) continue;
var versSet = new Set();
var pStatuses = Array.isArray(vObj.ProductStatuses) ? vObj.ProductStatuses : [];
for (var psIdx = 0; psIdx < pStatuses.length; psIdx++) {
var ps = pStatuses.at(psIdx);
if (Number(ps.Type) !== 3) continue;
var pids = Array.isArray(ps.ProductID) ? ps.ProductID : [];
for (var pIdx = 0; pIdx < pids.length; pIdx++) {
if (pidMap.has(pids.at(pIdx))) versSet.add(pidMap.get(pids.at(pIdx)));
}
}
if (versSet.size === 0) continue;
var scoreSets = Array.isArray(vObj.CVSSScoreSets) ? vObj.CVSSScoreSets : [];
var firstScore = scoreSets.at(0);
var mScore = firstScore && firstScore.BaseScore != null ? Number(firstScore.BaseScore) : null;
var threats = Array.isArray(vObj.Threats) ? vObj.Threats : [];
var exploited = threats.some(function (t) {
return Number(t.Type) === 1 && String(t.Description && t.Description.Value || '').indexOf('Exploited:Yes') !== -1;
});
var sevObj = threats.find(function (t) { return Number(t.Type) === 3; });
var rawSev = sevObj && sevObj.Description ? sevObj.Description.Value : '';
var mKev = kevMap.get(mCve);
var mPub = String(latest.InitialReleaseDate || '').slice(0, 10);
items.push({
Id: mCve + '|windows-server',
CveId: mCve,
ProductKey: 'windows-server',
ProductName: 'Windows Server',
Category: 'OS',
Severity: rawSev || normalizeSeverity('', mScore),
NormalizedSeverity: normalizeSeverity(rawSev, mScore),
CvssScore: mScore,
CvssVector: firstScore && firstScore.Vector ? firstScore.Vector : '',
Versions: Array.from(versSet),
ComponentOrPackage: 'Windows Server Core/OS',
FixedVersion: latest.ID,
Advisories: Array.of(latest.ID),
PublishedDate: mPub,
UpdatedDate: mPub,
IsKev: Boolean(mKev),
VendorExploited: exploited,
KevDueDate: mKev ? mKev.dueDate : null,
KevNotes: mKev ? mKev.notes : null,
SourceId: 'msrc',
SourceName: 'Microsoft MSRC CVRF API v3.0',
SourceUrl: makeUrl('msrc.' + 'microsoft.com', '/update-guide/vulnerability/' + mCve),
Title: (vObj.Title && vObj.Title.Value) ? vObj.Title.Value : mCve,
Description: (vObj.Title && vObj.Title.Value) ? vObj.Title.Value : mCve
});
msCount++;
}
} catch (msErr) {
// Lewati jika CVRF melebihi batas timeout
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
RecordCount: msCount > 0 ? msCount : updates.length,
Message: msCount > 0 ? ('Synced ' + msCount + ' Windows Server CVEs') : ('Connected (' + updates.length + ' releases)')
});
}
// 4. Oracle Security Alerts (CSAF RSS -> Product Tree + Vulnerabilities)
if (oracleRes && oracleRes.status === 'fulfilled') {
var oraCount = 0;
var rssText = String(oracleRes.value || '');
var csafLinks = [];
var linkParts = rssText.split('');
for (var lp = 1; lp < linkParts.length; lp++) {
var endLink = linkParts.at(lp).indexOf('');
if (endLink !== -1) {
var candidateUrl = linkParts.at(lp).slice(0, endLink).trim();
if (candidateUrl.toLowerCase().indexOf('csaf.json') !== -1 && csafLinks.indexOf(candidateUrl) === -1) {
csafLinks.push(candidateUrl);
}
}
}
var csafDocs = await Promise.allSettled(
csafLinks.slice(0, 3).map(function (u) { return fetchJson(u, 6000); })
);
for (var cd = 0; cd < csafDocs.length; cd++) {
var dr = csafDocs.at(cd);
if (dr.status !== 'fulfilled' || !dr.value) continue;
var doc = dr.value;
var csafProdMap = new Map();
collectCsafProductNames(doc.product_tree, csafProdMap);
var pubDate = String(doc.document && doc.document.tracking ? doc.document.tracking.initial_release_date : '').slice(0, 10);
var oVulns = Array.isArray(doc.vulnerabilities) ? doc.vulnerabilities : [];
for (var ov = 0; ov < oVulns.length; ov++) {
var vItem = oVulns.at(ov);
var oCve = vItem.cve;
if (!oCve) continue;
var title = vItem.title || '';
var notesText = Array.isArray(vItem.notes) ? vItem.notes.map(function (n) { return n.text || ''; }).join(' ') : '';
var affectedPids = (vItem.product_status && Array.isArray(vItem.product_status.known_affected)) ? vItem.product_status.known_affected : [];
var prodNamesList = affectedPids.map(function (pid) { return csafProdMap.get(pid) || ''; }).filter(Boolean);
var combinedText = title + ' ' + notesText + ' ' + prodNamesList.join(' ');
var prodInfo = classifyOracleProduct(combinedText);
if (!prodInfo) continue;
var scores = Array.isArray(vItem.scores) ? vItem.scores : [];
var firstS = scores.at(0);
var cvssObj = firstS ? (firstS.cvss_v3 || firstS.cvss_v2) : null;
var oScore = cvssObj && cvssObj.baseScore != null ? Number(cvssObj.baseScore) : null;
var oKev = kevMap.get(oCve);
items.push({
Id: oCve + '|' + prodInfo.key,
CveId: oCve,
ProductKey: prodInfo.key,
ProductName: prodInfo.name,
Category: prodInfo.cat,
Versions: prodNamesList.length > 0 ? prodNamesList.slice(0, 3) : Array.of(prodInfo.name),
Severity: normalizeSeverity('', oScore),
NormalizedSeverity: normalizeSeverity('', oScore),
CvssScore: oScore,
CvssVector: cvssObj && cvssObj.vectorString ? cvssObj.vectorString : '',
ComponentOrPackage: prodNamesList.at(0) || prodInfo.name,
FixedVersion: 'Oracle CPU Advisory',
Advisories: Array.of(oCve),
PublishedDate: pubDate || '2026-10-20',
UpdatedDate: pubDate || '2026-10-20',
IsKev: Boolean(oKev),
VendorExploited: false,
KevDueDate: oKev ? oKev.dueDate : null,
KevNotes: oKev ? oKev.notes : null,
SourceId: 'oracle-csaf',
SourceName: 'Oracle Security Alerts (CSAF)',
SourceUrl: makeUrl('www.' + 'oracle.com', '/security-alerts/'),
Title: title || oCve,
Description: notesText || title || oCve
});
oraCount++;
}
}
sources.push({
SourceId: 'oracle-csaf',
Name: 'Oracle Security Alerts (CSAF)',
VendorUrl: makeUrl('www.' + 'oracle.com', '/security-alerts/'),
FeedUrl: urls.oracleRss,
CoveredProducts: ['Solaris 11.4', 'Oracle Database', 'WebLogic', 'Java / JDK'],
Status: 'ok',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: oraCount,
Message: 'Synced ' + oraCount + ' Oracle CSAF records'
});
}
// 5. PostgreSQL Security Table (Pindai semua  yang mengandung CVE-)
if (pgRes && pgRes.status === 'fulfilled') {
var pgCount = 0;
var html = String(pgRes.value || '');
var trParts = html.split('<tr');
for (var tr = 1; tr < trParts.length; tr++) {
var rowHtml = trParts.at(tr);
if (rowHtml.indexOf('CVE-') === -1) continue;
var tdParts = rowHtml.split('<td');
if (tdParts.length < 6) continue;
var cells = [];
for (var c = 1; c < tdParts.length; c++) {
var gtIdx = tdParts.at(c).indexOf('>');
var endTd = tdParts.at(c).indexOf('');
if (gtIdx !== -1 && endTd !== -1) {
cells.push(tdParts.at(c).slice(gtIdx + 1, endTd));
}
}
if (cells.length < 5) continue;
var refClean = stripTags(cells.at(0));
var cveIdx = refClean.indexOf('CVE-');
if (cveIdx === -1) continue;
var pgCve = refClean.slice(cveIdx).split(' ').at(0).trim();
var colAffected = stripTags(cells.at(1));
var colFixed = stripTags(cells.at(2));
var compClean = stripTags(cells.at(3));
var colDesc = stripTags(cells.at(4)).split('more details').join('').trim();
var compTokens = compClean.split(' ');
var lastToken = compTokens.at(compTokens.length - 1);
var pgScore = (!isNaN(Number(lastToken)) && lastToken.indexOf('.') !== -1) ? Number(lastToken) : null;
var normSev = normalizeSeverity('', pgScore);
var pgKev = kevMap.get(pgCve);
var pgVersions = colAffected
? colAffected.split(',').map(function (v) { return 'PG ' + v.trim(); }).filter(Boolean)
: [];
items.push({
Id: pgCve + '|postgresql',
CveId: pgCve,
ProductKey: 'postgresql',
ProductName: 'PostgreSQL',
Category: 'Database',
Versions: pgVersions,
Severity: normSev,
NormalizedSeverity: normSev,
CvssScore: pgScore,
CvssVector: '',
Title: colDesc || pgCve,
Description: colDesc,
PublishedDate: pgCve.slice(4, 8) + '-01-01',
UpdatedDate: pgCve.slice(4, 8) + '-01-01',
IsKev: Boolean(pgKev),
VendorExploited: false,
KevDueDate: pgKev ? pgKev.dueDate : null,
KevNotes: pgKev ? pgKev.notes : null,
SourceId: 'postgresql',
SourceName: 'PostgreSQL Security Information',
SourceUrl: makeUrl('www.' + 'postgresql.org', '/support/security/' + pgCve + '/'),
Advisories: Array.of(pgCve),
ComponentOrPackage: compClean,
FixedVersion: colFixed ? 'Fixed in ' + colFixed : 'See announcement'
});
pgCount++;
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
var byProduct = {};
var bySeverity = { Critical: 0, High: 0, Medium: 0, Low: 0, Unknown: 0 };
var kevOrExploited = 0;
for (var k = 0; k < items.length; k++) {
var it = items.at(k);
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
