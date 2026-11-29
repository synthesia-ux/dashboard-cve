const FETCH_HEADERS = {
  'User-Agent': 'Mozilla/5.0 (compatible; CveMonitor/1.0; +https://dashboard-cve.vercel.app)',
  'Accept': 'application/json'
};

const SOURCES_META = {
  kev: {
    SourceId: 'cisa-kev',
    Name: 'CISA KEV Catalog',
    VendorUrl: 'https://cisa.gov' + '/known-exploited-vulnerabilities-catalog',
    FeedUrl: 'https://cisa.gov' + '/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    CoveredProducts: ['Active Exploitation Feed']
  },
  redhat: {
    SourceId: 'redhat',
    Name: 'Red Hat Security Data API',
    VendorUrl: 'https://redhat.com' + '/security/security-updates/cve',
    FeedUrl: 'https://redhat.com' + '/hydra/rest/securitydata/cve.json',
    CoveredProducts: ['RHEL 7', 'RHEL 8', 'RHEL 9', 'RHEL 10', 'OpenJDK']
  },
  msrc: {
    SourceId: 'msrc',
    Name: 'Microsoft MSRC CVRF v3.0',
    VendorUrl: 'https://microsoft.com' + '/update-guide/',
    FeedUrl: 'https://microsoft.com' + '/cvrf/v3.0/updates',
    CoveredProducts: ['Windows Server 2016', '2019', '2022', '2025']
  }
};

function normalizeSeverity(raw, cvss) {
  const s = String(raw || '').toLowerCase();
  if (s.includes('crit')) return 'Critical';
  if (s.includes('high') || s.includes('imp')) return 'High';
  if (s.includes('med') || s.includes('mod')) return 'Medium';
  if (s.includes('low')) return 'Low';
  if (cvss >= 9.0) return 'Critical';
  if (cvss >= 7.0) return 'High';
  if (cvss >= 4.0) return 'Medium';
  if (cvss > 0) return 'Low';
  return 'Unknown';
}

async function fetchJsonSafe(url) {
  const res = await fetch(url, { headers: FETCH_HEADERS });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} dari ${url}`);
  }
  if (text.trim().startsWith('<')) {
    throw new Error(`Server mengembalikan HTML (kemungkinan diblokir WAF) dari ${url}`);
  }
  return JSON.parse(text);
}

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 's-maxage=300, stale-while-revalidate=60');

  const items = [];
  const sources = [];
  let kevMap = new Map();

  // 1. CISA KEV
  const tKev = Date.now();
  try {
    const j = await fetchJsonSafe(SOURCES_META.kev.FeedUrl);
    const vulns = j.vulnerabilities || [];
    kevMap = new Map(vulns.map(v => [v.cveID, v]));
    sources.push({
      ...SOURCES_META.kev,
      Status: 'ok',
      LastSyncUtc: new Date().toISOString(),
      LatencyMs: Date.now() - tKev,
      RecordCount: vulns.length,
      Message: `Synced ${vulns.length} KEV records`
    });
  } catch (e) {
    sources.push({ ...SOURCES_META.kev, Status: 'error', LastSyncUtc: new Date().toISOString(), RecordCount: 0, Message: e.message });
  }

  // 2. Red Hat Security Data API
  const tRh = Date.now();
  try {
    const list = await fetchJsonSafe(SOURCES_META.redhat.FeedUrl);
    for (const c of list) {
      const cvss = c.cvss3_score ? Number(c.cvss3_score) : null;
      const kev = kevMap.get(c.CVE);
      const pkgs = c.affected_packages || [];
      const isJdk = pkgs.some(p => /java|openjdk/i.test(p));
      const versions = [];
      if (pkgs.some(p => /el7/i.test(p))) versions.push('RHEL 7');
      if (pkgs.some(p => /el8/i.test(p))) versions.push('RHEL 8');
      if (pkgs.some(p => /el9/i.test(p))) versions.push('RHEL 9');
      if (pkgs.some(p => /el10/i.test(p))) versions.push('RHEL 10');
      if (isJdk) versions.push('OpenJDK');

      items.push({
        CveId: c.CVE,
        ProductKey: isJdk ? 'java-jdk' : 'rhel',
        ProductName: isJdk ? 'Java / JDK' : 'Red Hat Enterprise Linux',
        Category: isJdk ? 'Runtime (Java/JDK)' : 'Operating Systems',
        Severity: c.severity || 'Unknown',
        NormalizedSeverity: normalizeSeverity(c.severity, cvss),
        CvssScore: cvss,
        CvssVector: c.cvss3_scoring_vector || '',
        Versions: versions.length ? versions : ['RHEL 8', 'RHEL 9'],
        ComponentOrPackage: pkgs.slice(0, 2).join(', ') || 'RHEL Kernel / Userspace',
        FixedVersion: (c.advisories || []).join(', ') || 'See RHSA',
        Advisories: c.advisories || [],
        PublishedDate: (c.public_date || '').slice(0, 10),
        IsKev: Boolean(kev),
        VendorExploited: false,
        KevDueDate: kev ? kev.dueDate : null,
        KevNotes: kev ? kev.shortDescription : null,
        SourceName: 'Red Hat Security Data API',
        SourceUrl: `https://redhat.com{c.CVE}`,
        Title: c.bugzilla_description || c.CVE,
        Description: c.bugzilla_description || ''
      });
    }
    sources.push({
      ...SOURCES_META.redhat,
      Status: 'ok',
      LastSyncUtc: new Date().toISOString(),
      LatencyMs: Date.now() - tRh,
      RecordCount: list.length,
      Message: `Synced ${list.length} records`
    });
  } catch (e) {
    sources.push({ ...SOURCES_META.redhat, Status: 'error', LastSyncUtc: new Date().toISOString(), RecordCount: 0, Message: e.message });
  }

  // 3. Microsoft MSRC Updates Index
  const tMs = Date.now();
  try {
    const j = await fetchJsonSafe(SOURCES_META.msrc.FeedUrl);
    const updates = (j.value || []).slice(-3);
    sources.push({
      ...SOURCES_META.msrc,
      Status: 'ok',
      LastSyncUtc: new Date().toISOString(),
      LatencyMs: Date.now() - tMs,
      RecordCount: updates.length,
      Message: `Connected (${updates.map(u => u.ID).join(', ')})`
    });
  } catch (e) {
    sources.push({ ...SOURCES_META.msrc, Status: 'error', LastSyncUtc: new Date().toISOString(), RecordCount: 0, Message: e.message });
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
