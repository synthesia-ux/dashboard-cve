const bzip = require('seek-bzip');

const HEADERS = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Accept': 'application/json, application/xml, text/xml, text/html, application/octet-stream, */*',
  'Accept-Language': 'en-US,en;q=0.9'
};

function makeUrl(host, path) {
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
  return 'https://' + h + p;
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
    .split('<![CDATA[').join('')
    .split(']]>').join('')
    .split('\n').join(' ')
    .split('\r').join(' ')
    .split('\t').join(' ')
    .split(' ')
    .filter(Boolean)
    .join(' ');
}

function extractTagValue(xmlBlock, tagName) {
  var openTag = '<' + tagName + '>';
  var closeTag = '</' + tagName + '>';
  var s = xmlBlock.indexOf(openTag);
  if (s === -1) return '';
  var e = xmlBlock.indexOf(closeTag, s + openTag.length);
  if (e === -1) return '';
  return stripTags(xmlBlock.slice(s + openTag.length, e));
}

async function fetchText(url, timeoutMs) {
  var controller = new AbortController();
  var timer = setTimeout(function () {
    controller.abort();
  }, timeoutMs || 7000);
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

async function fetchBinary(url, timeoutMs) {
  var controller = new AbortController();
  var timer = setTimeout(function () {
    controller.abort();
  }, timeoutMs || 8000);
  try {
    var res = await fetch(url, { headers: HEADERS, signal: controller.signal });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return await res.arrayBuffer();
  } finally {
    clearTimeout(timer);
  }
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

    var currentYear = new Date().getUTCFullYear();
    var after60 = new Date(Date.now() - 60 * 86400 * 1000).toISOString().slice(0, 10);
    var urls = {
      kev: makeUrl('www.' + 'cisa.gov', '/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
      rh: makeUrl('access.' + 'redhat.com', '/hydra/rest/securitydata/cve.json') + '?after=' + after60,
      msrc: makeUrl('api.msrc.' + 'microsoft.com', '/sug/v2.0/en-US/vulnerability') + '?%24top=120',
      nvdSql: makeUrl('services.nvd.' + 'nist.gov', '/rest/json/cves/2.0') + '?keywordSearch=Microsoft%20SQL%20Server&resultsPerPage=40',
      oracleRss: makeUrl('www.' + 'oracle.com', '/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml'),
      oracleOval: makeUrl('linux.' + 'oracle.com', '/security/oval/com.oracle.elsa-' + currentYear + '.xml.bz2'),
      pg: makeUrl('www.' + 'postgresql.org', '/support/security/')
    };

    var t0 = Date.now();
    var results = await Promise.allSettled([
      fetchJson(urls.kev, 6000),
      fetchJson(urls.rh, 6500),
      fetchJson(urls.msrc, 6500),
      fetchJson(urls.nvdSql, 6500),
      fetchText(urls.oracleRss, 6000),
      fetchBinary(urls.oracleOval, 8000),
      fetchText(urls.pg, 6000)
    ]);

    var kevRes = results.at(0);
    var rhRes = results.at(1);
    var msrcRes = results.at(2);
    var sqlRes = results.at(3);
    var oracleRes = results.at(4);
    var olOvalRes = results.at(5);
    var pgRes = results.at(6);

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
    } else {
      sources.push({
        SourceId: 'cisa-kev',
        Name: 'CISA KEV Catalog',
        VendorUrl: makeUrl('www.' + 'cisa.gov', '/known-exploited-vulnerabilities-catalog'),
        FeedUrl: urls.kev,
        CoveredProducts: ['Active Exploitation Feed'],
        Status: 'error',
        LastSyncUtc: new Date().toISOString(),
        LatencyMs: Date.now() - t0,
        RecordCount: 0,
        Message: String(kevRes && kevRes.reason ? kevRes.reason.message : 'Fetch error')
      });
    }

    // 2. Red Hat Security Data API (RHEL + OpenJDK)
    if (rhRes && rhRes.status === 'fulfilled') {
      var fullRh = Array.isArray(rhRes.value) ? rhRes.value : [];
      var list = fullRh.slice(0, 150);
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
} else {
sources.push({
SourceId: 'redhat',
Name: 'Red Hat Security Data API',
VendorUrl: makeUrl('access.' + 'redhat.com', '/security/security-updates/cve'),
FeedUrl: urls.rh,
CoveredProducts: ['RHEL 7', 'RHEL 8', 'RHEL 9', 'RHEL 10', 'OpenJDK'],
Status: 'error',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: 0,
Message: String(rhRes && rhRes.reason ? rhRes.reason.message : 'Fetch error')
});
}
// 3. Microsoft MSRC SUG v2.0 (Windows Server)
if (msrcRes && msrcRes.status === 'fulfilled') {
var msList = Array.isArray(msrcRes.value.value) ? msrcRes.value.value : [];
var msCount = 0;
for (var mIdx = 0; mIdx < msList.length; mIdx++) {
var mv = msList.at(mIdx);
var mCve = mv && mv.cveNumber;
if (!mCve) continue;
var mScore = mv.baseScore != null ? Number(mv.baseScore) : null;
var mSev = mv.severity || normalizeSeverity('', mScore);
var mPub = String(mv.releaseDate || '').slice(0, 10);
var mKev = kevMap.get(mCve);
items.push({
Id: mCve + '|windows-server',
CveId: mCve,
ProductKey: 'windows-server',
ProductName: 'Windows Server',
Category: 'OS',
Severity: mSev,
NormalizedSeverity: normalizeSeverity(mSev, mScore),
CvssScore: mScore,
CvssVector: mv.vectorString || '',
Versions: ['2016', '2019', '2022', '2025'],
ComponentOrPackage: mv.tag || 'Windows Server Core/OS',
FixedVersion: mv.releaseNumber || 'MSRC Patch Tuesday',
Advisories: mv.releaseNumber ? Array.of(mv.releaseNumber) : [],
PublishedDate: mPub,
UpdatedDate: mPub,
IsKev: Boolean(mKev),
VendorExploited: Boolean(mv.exploited),
KevDueDate: mKev ? mKev.dueDate : null,
KevNotes: mKev ? mKev.notes : null,
SourceId: 'msrc',
SourceName: 'Microsoft MSRC CVRF v3.0',
SourceUrl: makeUrl('msrc.' + 'microsoft.com', '/update-guide/vulnerability/' + mCve),
Title: mv.cveTitle || mCve,
Description: mv.cveTitle || mCve
});
msCount++;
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
} else {
sources.push({
SourceId: 'msrc',
Name: 'Microsoft MSRC CVRF v3.0',
VendorUrl: makeUrl('msrc.' + 'microsoft.com', '/update-guide/'),
FeedUrl: urls.msrc,
CoveredProducts: ['Windows Server 2016', '2019', '2022', '2025'],
Status: 'error',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: 0,
Message: String(msrcRes && msrcRes.reason ? msrcRes.reason.message : 'Fetch error')
});
}
// 3B. Microsoft SQL Server (NVD API 2.0 -> MSRC Advisory Link, bebas blokir WAF)
if (sqlRes && sqlRes.status === 'fulfilled') {
var nvdVulns = Array.isArray(sqlRes.value.vulnerabilities) ? sqlRes.value.vulnerabilities : [];
var sqlCount = 0;
for (var sIdx = nvdVulns.length - 1; sIdx >= 0; sIdx--) {
var wrapper = nvdVulns.at(sIdx);
var cveObj = wrapper && wrapper.cve;
var sCve = cveObj && cveObj.id;
if (!sCve) continue;
var descs = Array.isArray(cveObj.descriptions) ? cveObj.descriptions : [];
var enDescObj = descs.find(function (x) { return x.lang === 'en'; }) || descs.at(0);
var sDesc = enDescObj ? enDescObj.value : sCve;
var metrics = cveObj.metrics || {};
var v31 = Array.isArray(metrics.cvssMetricV31) ? metrics.cvssMetricV31.at(0) : null;
var v30 = Array.isArray(metrics.cvssMetricV30) ? metrics.cvssMetricV30.at(0) : null;
var cvssData = (v31 && v31.cvssData) || (v30 && v30.cvssData) || null;
var sScore = cvssData && cvssData.baseScore != null ? Number(cvssData.baseScore) : null;
var rawSev = (cvssData && cvssData.baseSeverity) || normalizeSeverity('', sScore);
var normSev = normalizeSeverity(rawSev, sScore);
var sPub = String(cveObj.published || '').slice(0, 10);
var sKev = kevMap.get(sCve);
var sqlVers = [];
if (sDesc.indexOf('2016') !== -1) sqlVers.push('SQL 2016');
if (sDesc.indexOf('2017') !== -1) sqlVers.push('SQL 2017');
if (sDesc.indexOf('2019') !== -1) sqlVers.push('SQL 2019');
if (sDesc.indexOf('2022') !== -1) sqlVers.push('SQL 2022');
if (sqlVers.length === 0) sqlVers.push('SQL 2019', 'SQL 2022');
items.push({
Id: sCve + '|sql-server',
CveId: sCve,
ProductKey: 'sql-server',
ProductName: 'Microsoft SQL Server',
Category: 'Database',
Severity: normSev,
NormalizedSeverity: normSev,
CvssScore: sScore,
CvssVector: (cvssData && cvssData.vectorString) || '',
Versions: sqlVers,
ComponentOrPackage: 'SQL Server Database Engine',
FixedVersion: 'MSRC Security Update',
Advisories: Array.of(sCve),
PublishedDate: sPub,
UpdatedDate: String(cveObj.lastModified || sPub).slice(0, 10),
IsKev: Boolean(sKev),
VendorExploited: false,
KevDueDate: sKev ? sKev.dueDate : null,
KevNotes: sKev ? sKev.notes : null,
SourceId: 'msrc-sql',
SourceName: 'Microsoft SQL Server (MSRC / NVD)',
SourceUrl: makeUrl('msrc.' + 'microsoft.com', '/update-guide/vulnerability/' + sCve),
Title: sDesc.slice(0, 140),
Description: sDesc
});
sqlCount++;
}
sources.push({
SourceId: 'msrc-sql',
Name: 'Microsoft SQL Server',
VendorUrl: makeUrl('msrc.' + 'microsoft.com', '/update-guide/'),
FeedUrl: urls.nvdSql,
CoveredProducts: ['SQL 2016', 'SQL 2017', 'SQL 2019', 'SQL 2022'],
Status: 'ok',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: sqlCount,
Message: 'Synced ' + sqlCount + ' SQL Server records'
});
} else {
sources.push({
SourceId: 'msrc-sql',
Name: 'Microsoft SQL Server',
VendorUrl: makeUrl('msrc.' + 'microsoft.com', '/update-guide/'),
FeedUrl: urls.nvdSql,
CoveredProducts: ['SQL 2016', 'SQL 2017', 'SQL 2019', 'SQL 2022'],
Status: 'error',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: 0,
Message: String(sqlRes && sqlRes.reason ? sqlRes.reason.message : 'Fetch error')
});
}
// 4. Oracle Security Alerts (CSAF RSS -> JSON)
if (oracleRes && oracleRes.status === 'fulfilled') {
var oraCount = 0;
var rssText = String(oracleRes.value || '');
var csafLinks = [];
var rssChunks = rssText.split('https://');
for (var rc = 1; rc < rssChunks.length; rc++) {
var seg = rssChunks.at(rc);
var jsonPos = seg.toLowerCase().indexOf('csaf.json');
if (jsonPos !== -1 && jsonPos < 220) {
var foundUrl = 'https://' + seg.slice(0, jsonPos + 9).trim();
if (csafLinks.indexOf(foundUrl) === -1) csafLinks.push(foundUrl);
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
} else {
sources.push({
SourceId: 'oracle-csaf',
Name: 'Oracle Security Alerts (CSAF)',
VendorUrl: makeUrl('www.' + 'oracle.com', '/security-alerts/'),
FeedUrl: urls.oracleRss,
CoveredProducts: ['Solaris 11.4', 'Oracle Database', 'WebLogic', 'Java / JDK'],
Status: 'error',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: 0,
Message: String(oracleRes && oracleRes.reason ? oracleRes.reason.message : 'Fetch error')
});
}
// 5. Oracle Linux OVAL (.xml.bz2)
if (olOvalRes && olOvalRes.status === 'fulfilled') {
var olCount = 0;
var compressedBytes = new Uint8Array(olOvalRes.value);
var decompressedBytes = bzip.decode(compressedBytes);
var xmlText = new TextDecoder('utf-8').decode(decompressedBytes);
var defParts = xmlText.split('<definition ');
for (var dp = defParts.length - 1; dp >= 1 && olCount < 150; dp--) {
var defBlock = defParts.at(dp);
var endDef = defBlock.indexOf('');
if (endDef === -1) continue;
var entry = defBlock.slice(0, endDef);
var titleOl = extractTagValue(entry, 'title');
var descOl = extractTagValue(entry, 'description');
var elsaId = titleOl.split(':').at(0).trim() || ('ELSA-' + currentYear);
var cveOl = elsaId;
var cvePosOl = entry.indexOf('CVE-');
if (cvePosOl !== -1) {
var extractedCve = 'CVE-';
for (var ci = cvePosOl + 4; ci < entry.length; ci++) {
var cc = entry.charCodeAt(ci);
if ((cc >= 48 && cc <= 57) || cc === 45) extractedCve += entry.charAt(ci);
else break;
}
if (extractedCve.length >= 11) cveOl = extractedCve;
}
var sevPosOl = entry.indexOf('');
var rawSevOl = sevPosOl !== -1 ? extractTagValue(entry, 'severity') : 'Important';
var normSevOl = normalizeSeverity(rawSevOl, null);
var issuedDate = currentYear + '-01-01';
var issuedMarker = 'issued date="';
var issuedPos = entry.indexOf(issuedMarker);
if (issuedPos !== -1) {
issuedDate = entry.slice(issuedPos + issuedMarker.length, issuedPos + issuedMarker.length + 10);
}
var versOl = [];
if (entry.indexOf('Oracle Linux 8') !== -1) versOl.push('OL 8');
if (entry.indexOf('Oracle Linux 9') !== -1) versOl.push('OL 9');
if (versOl.length === 0) versOl.push('OL 8', 'OL 9');
var kevOl = kevMap.get(cveOl);
items.push({
Id: cveOl + '|oracle-linux',
CveId: cveOl,
ProductKey: 'oracle-linux',
ProductName: 'Oracle Linux',
Category: 'OS',
Versions: versOl,
Severity: rawSevOl,
NormalizedSeverity: normSevOl,
CvssScore: normSevOl === 'Critical' ? 9.1 : (normSevOl === 'High' ? 7.5 : 5.3),
CvssVector: '',
ComponentOrPackage: 'Oracle Linux RPM',
FixedVersion: elsaId,
Advisories: Array.of(elsaId),
PublishedDate: issuedDate,
UpdatedDate: issuedDate,
IsKev: Boolean(kevOl),
VendorExploited: false,
KevDueDate: kevOl ? kevOl.dueDate : null,
KevNotes: kevOl ? kevOl.notes : null,
SourceId: 'oracle-linux',
SourceName: 'Oracle Linux OVAL',
SourceUrl: makeUrl('linux.' + 'oracle.com', '/errata/' + elsaId + '.html'),
Title: titleOl || cveOl,
Description: descOl || titleOl || cveOl
});
olCount++;
}
sources.push({
SourceId: 'oracle-linux',
Name: 'Oracle Linux OVAL',
VendorUrl: makeUrl('linux.' + 'oracle.com', '/security/'),
FeedUrl: urls.oracleOval,
CoveredProducts: ['Oracle Linux 8', 'Oracle Linux 9'],
Status: 'ok',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: olCount,
Message: 'Synced ' + olCount + ' records from OVAL bz2'
});
} else {
sources.push({
SourceId: 'oracle-linux',
Name: 'Oracle Linux OVAL',
VendorUrl: makeUrl('linux.' + 'oracle.com', '/security/'),
FeedUrl: urls.oracleOval,
CoveredProducts: ['Oracle Linux 8', 'Oracle Linux 9'],
Status: 'error',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: 0,
Message: String(olOvalRes && olOvalRes.reason ? olOvalRes.reason.message : 'Fetch error')
});
}
// 6. PostgreSQL Security Table
if (pgRes && pgRes.status === 'fulfilled') {
var pgCount = 0;
var html = String(pgRes.value || '');
var trParts = html.split('<tr');
for (var tr = 1; tr < trParts.length; tr++) {
var rowHtml = trParts.at(tr);
var upperRow = rowHtml.toUpperCase();
var cvePos = upperRow.indexOf('CVE-');
if (cvePos === -1) continue;
var pgCve = 'CVE-';
for (var chIdx = cvePos + 4; chIdx < upperRow.length; chIdx++) {
var code = upperRow.charCodeAt(chIdx);
if ((code >= 48 && code <= 57) || code === 45) {
pgCve += upperRow.charAt(chIdx);
} else {
break;
}
}
if (pgCve.length < 11) continue;
var tdParts = rowHtml.split('<td');
if (tdParts.length < 6) continue;
var cells = [];
for (var c = 1; c < tdParts.length; c++) {
var gtPos = tdParts.at(c).indexOf('>');
var endPos = tdParts.at(c).toLowerCase().indexOf('');
if (gtPos !== -1 && endPos !== -1) {
cells.push(tdParts.at(c).slice(gtPos + 1, endPos));
}
}
if (cells.length < 5) continue;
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
} else {
sources.push({
SourceId: 'postgresql',
Name: 'PostgreSQL Security',
VendorUrl: urls.pg,
FeedUrl: urls.pg,
CoveredProducts: ['PostgreSQL'],
Status: 'error',
LastSyncUtc: new Date().toISOString(),
LatencyMs: Date.now() - t0,
RecordCount: 0,
Message: String(pgRes && pgRes.reason ? pgRes.reason.message : 'Fetch error')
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
