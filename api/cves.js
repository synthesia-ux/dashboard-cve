const SOURCES_META = [
  {
    SourceId: 'redhat',
    Name: 'Red Hat Security Data API',
    VendorUrl: 'https://redhat.com',
    CoveredProducts: ['RHEL 7', 'RHEL 8', 'RHEL 9', 'RHEL 10', 'OpenJDK']
  },
  {
    SourceId: 'msrc',
    Name: 'Microsoft MSRC CVRF v3.0',
    VendorUrl: 'https://microsoft.com',
    CoveredProducts: ['Windows Server 2016', '2019', '2022', '2025']
  },
  {
    SourceId: 'oracle-csaf',
    Name: 'Oracle Security Alerts (CSAF)',
    VendorUrl: 'https://oracle.com',
    CoveredProducts: ['Solaris 11.4', 'Oracle Database', 'WebLogic', 'Java / JDK']
  },
  {
    SourceId: 'postgresql',
    Name: 'PostgreSQL Security',
    VendorUrl: 'https://postgresql.org',
    CoveredProducts: ['PostgreSQL']
  },
  {
    SourceId: 'cisa-kev',
    Name: 'CISA KEV Catalog',
    VendorUrl: 'https://cisa.gov',
    CoveredProducts: ['Active Exploitation Feed']
  }
];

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

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 's-maxage=300, stale-while-revalidate=60');

  const items = [];
  const sources = [];
  let kevMap = new Map();

  // 1. CISA KEV
  const tKev = Date.now();
  try {
    const r = await fetch('https://cisa.gov');
    const j = await r.json();
    const vulns = j.vulnerabilities || [];
    kevMap = new Map(vulns.map(v => [v.cveID, v]));
    sources.push({
      ...SOURCES_META[4],
      Status: 'ok',
      LastSyncUtc: new Date().toISOString(),
      LatencyMs: Date.now() - tKev,
      RecordCount: vulns.length,
      Message: `Synced ${vulns.length} KEV records`
    });
  } catch (e) {
    sources.push({ ...SOURCES_META[4], Status: 'error', LastSyncUtc: new Date().toISOString(), RecordCount: 0, Message: e.message });
  }

  // 2. Red Hat Security Data API (RHEL & OpenJDK)
  const tRh = Date.now();
  try {
    const r = await fetch('https://redhat.com');
    const list = await r.json();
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
      ...SOURCES_META[0],
      Status: 'ok',
      LastSyncUtc: new Date().toISOString(),
      LatencyMs: Date.now() - tRh,
      RecordCount: list.length,
      Message: `Synced ${list.length} records`
    });
  } catch (e) {
    sources.push({ ...SOURCES_META[0], Status: 'error', LastSyncUtc: new Date().toISOString(), RecordCount: 0, Message: e.message });
  }

  // 3. Microsoft MSRC Updates Index
  const tMs = Date.now();
  try {
    const r = await fetch('https://microsoft.com', {
      headers: { Accept: 'application/json' }
    });
    const j = await r.json();
    const updates = (j.value || []).slice(-3);
    sources.push({
      ...SOURCES_META[1],
      Status: 'ok',
      LastSyncUtc: new Date().toISOString(),
      LatencyMs: Date.now() - tMs,
      RecordCount: updates.length,
      Message: `Connected (${updates.map(u => u.ID).join(', ')})`
    });
  } catch (e) {
    sources.push({ ...SOURCES_META[1], Status: 'error', LastSyncUtc: new Date().toISOString(), RecordCount: 0, Message: e.message });
  }

  // Hitung statistik byProduct & bySeverity untuk renderProductCards() & KPI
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
