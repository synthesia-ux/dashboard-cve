const HEADERS = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Accept': 'application/json, text/html, */*'
};

function buildUrl(host, path, params = {}) {
  const u = new URL(path, 'https://' + host);
  for (const [k, v] of Object.entries(params)) {
    u.searchParams.set(k, v);
  }
  return u.toString();
}

const URLS = {
  kevVendor: buildUrl('www.cisa.gov', '/known-exploited-vulnerabilities-catalog'),
  kevFeed: buildUrl('www.cisa.gov', '/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
  rhVendor: buildUrl('://redhat.com', '/security/security-updates/cve'),
  rhFeed: buildUrl('://redhat.com', '/hydra/rest/securitydata/cve.json'),
  msrcVendor: buildUrl('://microsoft.com', '/update-guide/'),
  msrcFeed: buildUrl('api.://microsoft.com', '/cvrf/v3.0/updates'),
  pgUrl: buildUrl('www.postgresql.org', '/support/security/')
};

function normalizeSeverity(raw, cvss) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'important' || s === 'high') return 'High';
  if (s === 'moderate' || s === 'medium') return 'Medium';
  if (s === 'low') return 'Low';
  if (cvss >= 9.0) return 'Critical';
  if (cvss >= 7.0) return 'High';
  if (cvss >= 4.0) return 'Medium';
  if (cvss > 0) return 'Low';
  return 'Unknown';
}

async function fetchJson(url) {
  const res = await fetch(url, { headers: HEADERS });
  const text = await res.text();
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  if (text.trim().startsWith('<')) throw new Error('Response is HTML, not JSON');
  return JSON.parse(text);
}

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 's-maxage=300, stale-while-revalidate=60');

  const items = [];
  const sources = [];
  let kevMap = new Map();

  // 1. CISA KEV (Collectors.cs: FetchCisaKev)
  const tKev = Date.now();
  try {
    const j = await fetchJson(URLS.kevFeed);
    const vulns = j.vulnerabilities || [];
    for (const v of vulns) {
      if (v.cveID) {
        kevMap.set(v.cveID, {
          dueDate: v.dueDate || '',
          notes: v.knownRansomwareCampaignUse
            ? `Ransomware: ${v.knownRansomwareCampaignUse} | ${v.requiredAction || ''}`
            : (v.requiredAction || '')
        });
      }
    }
    sources.push({
      SourceId: 'cisa-kev',
      Name: 'CISA KEV Catalog',
      VendorUrl: URLS.kevVendor,
      FeedUrl: URLS.kevFeed,
      CoveredProducts: ['Active Exploitation Feed'],
      Status: 'ok',
      LastSyncUtc: new Date().toISOString(),
      LatencyMs: Date.now() - tKev,
      RecordCount: vulns.length,
      Message: `Synced ${vulns.length} KEV records`
    });
  } catch (e) {
    sources.push({
      SourceId: 'cisa-kev',
      Name: 'CISA KEV Catalog',
      VendorUrl: URLS.kevVendor,
      FeedUrl: URLS.kevFeed,
      CoveredProducts: ['Active Exploitation Feed'],
      Status: 'error',
      LastSyncUtc: new Date().toISOString(),
      RecordCount: 0,
      Message: e.message
    });
  }

  // 2. Red Hat Security Data API (Collectors.cs: FetchRedHat)
  const tRh = Date.now();
  try {
    const afterDate = new Date(Date.now() - 60 * 86400 * 1000).toISOString().slice(0, 10);
    const rhUrl = buildUrl('://redhat.com', '/hydra/rest/securitydata/cve.json', {
      after: afterDate,
      per_page: '150',
      isCompressed: 'false'
    });
    const list = await fetchJson(rhUrl);

    for (const d of list) {
      const cveId = d.CVE;
      if (!cveId) continue;
      const score = d.cvss3_score ? Number(d.cvss3_score) : (d.cvss_score ? Number(d.cvss_score) : null);
      const pkgs = Array.isArray(d.affected_packages) ? d.affected_packages : [];
      const advs = Array.isArray(d.advisories) ? d.advisories : [];
      const desc = d.bugzilla_description || '';
      const pub = (d.public_date || '').slice(0, 10);
      const kev = kevMap.get(cveId);

      const isJava = /openjdk|java-1\.|java-11|java-17|java-21|java-25/i.test(desc + ' ' + pkgs.join(' '));
      const versions = [];
      if (pkgs.some(p => /el7/i.test(p))) versions.push('RHEL 7');
      if (pkgs.some(p => /el8/i.test(p))) versions.push('RHEL 8');
      if (pkgs.some(p => /el9/i.test(p))) versions.push('RHEL 9');
      if (pkgs.some(p => /el10/i.test(p))) versions.push('RHEL 10');
      if (versions.length === 0) versions.push('RHEL 8', 'RHEL 9');

      items.push({
        Id: `${cveId}|${isJava ? 'java-jdk' : 'rhel'}`,
        CveId: cveId,
        ProductKey: isJava ? 'java-jdk' : 'rhel',
        ProductName: isJava ? 'Java / JDK' : 'Red Hat Enterprise Linux',
        Category: isJava ? 'Runtime' : 'OS',
        Severity: d.severity || 'Unknown',
        NormalizedSeverity: normalizeSeverity(d.severity, score),
        CvssScore: score,
        CvssVector: d.cvss3_scoring_vector || d.cvss_scoring_vector || '',
        Versions: versions,
        ComponentOrPackage: pkgs.slice(0, 3).join(', ') || 'RHEL Package',
        FixedVersion: advs[0] || 'See Red Hat advisory',
        Advisories: advs,
        PublishedDate: pub,
        UpdatedDate: pub,
        IsKev: Boolean(kev),
        VendorExploited: false,
        KevDueDate: kev ? kev.dueDate : null,
        KevNotes: kev ? kev.notes : null,
        SourceId: 'redhat',
        SourceName: 'Red Hat Security Data API',
        SourceUrl: buildUrl('://redhat.com', `/security/cve/${cveId}`),
        Title: desc || cveId,
        Description: desc
      });
    }

    sources.push({
      SourceId: 'redhat',
      Name: 'Red Hat Security Data API',
      VendorUrl: URLS.rhVendor,
      FeedUrl: rhUrl,
      CoveredProducts: ['RHEL 7', 'RHEL 8', 'RHEL 9', 'RHEL 10', 'OpenJDK'],
      Status: 'ok',
      LastSyncUtc: new Date().toISOString(),
      LatencyMs: Date.now() - tRh,
      RecordCount: list.length,
      Message: `Synced ${list.length} records`
    });
  } catch (e) {
    sources.push({
      SourceId: 'redhat',
      Name: 'Red Hat Security Data API',
      VendorUrl: URLS.rhVendor,
      FeedUrl: URLS.rhFeed,
      CoveredProducts: ['RHEL 7', 'RHEL 8', 'RHEL 9', 'RHEL 10', 'OpenJDK'],
      Status: 'error',
      LastSyncUtc: new Date().toISOString(),
      RecordCount: 0,
      Message: e.message
    });
  }

  // 3. Microsoft MSRC CVRF v3.0 (Collectors.cs: FetchMsrc)
  const tMs = Date.now();
  try {
    const updRoot = await fetchJson(URLS.msrcFeed);
    const updates = (updRoot.value || [])
      .sort((a, b) => String(b.InitialReleaseDate).localeCompare(String(a.InitialReleaseDate)))
      .slice(0, 1);

    let msCount = 0;
    for (const upd of updates) {
      if (!upd.CvrfUrl) continue;
      const doc = await fetchJson(upd.CvrfUrl);
      const pidMap = new Map();
      for (const fp of doc.ProductTree?.FullProductName || []) {
        const val = fp.Value || '';
        if (/Windows Server 2016/i.test(val)) pidMap.set(fp.ProductID, 'Win Server 2016');
        else if (/Windows Server 2019/i.test(val)) pidMap.set(fp.ProductID, 'Win Server 2019');
        else if (/Windows Server 2022/i.test(val)) pidMap.set(fp.ProductID, 'Win Server 2022');
        else if (/Windows Server 2025/i.test(val)) pidMap.set(fp.ProductID, 'Win Server 2025');
      }

      for (const v of doc.Vulnerability || []) {
        const cveId = v.CVE;
        if (!cveId) continue;
        const vers = new Set();
        for (const ps of v.ProductStatuses || []) {
          if (Number(ps.Type) !== 3) continue;
          for (const pid of ps.ProductID || []) {
            if (pidMap.has(pid)) vers.add(pidMap.get(pid));
          }
        }
        if (vers.size === 0) continue;

        const scoreObj = (v.CVSSScoreSets || [])[0];
        const score = scoreObj?.BaseScore ? Number(scoreObj.BaseScore) : null;
        const exploited = (v.Threats || []).some(t => Number(t.Type) === 1 && /Exploited:Yes/i.test(t.Description?.Value || ''));
        const sevObj = (v.Threats || []).find(t => Number(t.Type) === 3);
        const rawSev = sevObj?.Description?.Value || '';
        const kev = kevMap.get(cveId);
        const pub = (upd.InitialReleaseDate || '').slice(0, 10);

        items.push({
          Id: `${cveId}|windows-server`,
          CveId: cveId,
          ProductKey: 'windows-server',
          ProductName: 'Windows Server',
          Category: 'OS',
          Severity: rawSev || normalizeSeverity('', score),
          NormalizedSeverity: normalizeSeverity(rawSev, score),
          CvssScore: score,
          CvssVector: scoreObj?.Vector || '',
          Versions: [...vers],
          ComponentOrPackage: 'Windows Server Core/OS',
          FixedVersion: upd.ID,
          Advisories: [upd.ID],
          PublishedDate: pub,
          UpdatedDate: pub,
          IsKev: Boolean(kev),
          VendorExploited: exploited,
          KevDueDate: kev ? kev.dueDate : null,
          KevNotes: kev ? kev.notes : null,
          SourceId: 'msrc',
          SourceName: 'Microsoft MSRC CVRF API v3.0',
          SourceUrl: buildUrl('://microsoft.com', `/update-guide/vulnerability/${cveId}`),
          Title: v.Title?.Value || cveId,
          Description: v.Title?.Value || cveId
        });
        msCount++;
      }
    }

    sources.push({
      SourceId: 'msrc',
      Name: 'Microsoft MSRC CVRF v3.0',
      VendorUrl: URLS.msrcVendor,
      FeedUrl: URLS.msrcFeed,
      CoveredProducts: ['Windows Server 2016', '2019', '2022', '2025'],
      Status: 'ok',
      LastSyncUtc: new Date().toISOString(),
      LatencyMs: Date.now() - tMs,
      RecordCount: msCount,
      Message: `Synced ${msCount} Windows Server records`
    });
  } catch (e) {
    sources.push({
      SourceId: 'msrc',
      Name: 'Microsoft MSRC CVRF v3.0',
      VendorUrl: URLS.msrcVendor,
      FeedUrl: URLS.msrcFeed,
      CoveredProducts: ['Windows Server 2016', '2019', '2022', '2025'],
      Status: 'error',
      LastSyncUtc: new Date().toISOString(),
      RecordCount: 0,
      Message: e.message
    });
  }
  const byProduct = {};
  const bySeverity = { Critical: 0, High: 0, Medium: 0, Low: 0, Unknown: 0 };
  let kevOrExploited = 0;
  for (const it of items){
    byProduct[it.ProductKey] = (byProduct[it.ProductKey] || 0) + 1;
    bySeverity[it.NormalizedSeverity] = (bySeverity[it.NormalizedSeverity] || 0) + 1;
    if (it.IsKev || it.VendorExploited) kevOrExploited++;
  }
return res.status(200).json({
  sources,
  stats: {
    total: items.length,
    kevOrExploited,
    byProduct,
    bySeverity
  },
  items
});
}
