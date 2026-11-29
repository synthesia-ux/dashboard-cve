export default async function handler(req, res) {
  // Header CORS agar bisa diakses dari mana saja
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Cache-Control', 's-maxage=300, stale-while-revalidate');

  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }

  try {
    // 1. Ambil data langsung dari CISA KEV & Red Hat API
    const [kevRes, rhRes] = await Promise.all([
      fetch('https://cisa.gov'),
      fetch('https://redhat.com')
    ]);

    const kevJson = await kevRes.json();
    const rhList = await rhRes.json();

    const kevMap = new Map(
      (kevJson.vulnerabilities || []).map(v => [v.cveID, v])
    );

    // 2. Normalisasi format agar persis sama dengan output Program.cs Anda
    let items = rhList.map(item => {
      const kev = kevMap.get(item.CVE);
      const sev = (item.severity || '').toLowerCase();
      return {
        CveId: item.CVE,
        SourceId: 'redhat',
        ProductKey: 'rhel',
        NormalizedSeverity: sev === 'critical' ? 'Critical' :
                            sev === 'important' ? 'High' :
                            sev === 'moderate' ? 'Medium' : 'Low',
        CvssScore: item.cvss3_score ? Number(item.cvss3_score) : null,
        PublishedDate: (item.public_date || '').split('T')[0],
        IsKev: Boolean(kev),
        KevDueDate: kev ? kev.dueDate : null,
        ComponentOrPackage: (item.affected_packages || []).slice(0, 2).join(', ') || 'RHEL / OpenJDK',
        Title: item.bugzilla_description || item.CVE,
        AdvisoryUrl: item.resource_url || `https://redhat.com{item.CVE}`
      };
    });

    // 3. Filter sesuai query parameter frontend (?search=, ?severity=, ?kev=)
    const { search = '', severity = 'all', kev = '0' } = req.query;
    if (severity && severity !== 'all') {
      items = items.filter(i => i.NormalizedSeverity.toLowerCase() === severity.toLowerCase());
    }
    if (kev === '1' || kev === 'true') {
      items = items.filter(i => i.IsKev);
    }
    if (search) {
      const q = search.toLowerCase();
      items = items.filter(i =>
        i.CveId.toLowerCase().includes(q) ||
        i.Title.toLowerCase().includes(q) ||
        i.ComponentOrPackage.toLowerCase().includes(q)
      );
    }

    // 4. Hitung statistik untuk card dashboard
    const stats = {
      total: items.length,
      kevOrExploited: items.filter(i => i.IsKev).length,
      bySeverity: {
        Critical: items.filter(i => i.NormalizedSeverity === 'Critical').length,
        High: items.filter(i => i.NormalizedSeverity === 'High').length,
        Medium: items.filter(i => i.NormalizedSeverity === 'Medium').length,
        Low: items.filter(i => i.NormalizedSeverity === 'Low').length
      }
    };

    return res.status(200).json({
      count: items.length,
      stats,
      items
    });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}
