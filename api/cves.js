// Ganti fungsi loadData() / fetchCves() di file JS web Anda dengan kode ini:
async function loadCveDataDirectly() {
  const statusEl = document.querySelector('[class*="status"]') || console;

  try {
    // 1. Ambil CISA KEV & Red Hat Security Data API (keduanya native JSON + support CORS)
    const [kevRes, rhRes] = await Promise.all([
      fetch('https://cisa.gov'),
      fetch('https://redhat.com')
    ]);

    // Validasi bahwa respons benar-benar JSON (mencegah error line 1 column 1)
    if (!kevRes.ok || !rhRes.ok) {
      throw new Error(`HTTP Error: KEV=${kevRes.status}, RedHat=${rhRes.status}`);
    }

    const kevData = await kevRes.json();
    const rhData = await rhRes.json();

    const kevSet = new Set((kevData.vulnerabilities || []).map(v => v.cveID));

    // 2. Normalisasi ke format yang dibaca oleh tabel dashboard Anda
    const items = rhData.map(item => ({
      CveId: item.CVE,
      ProductKey: 'rhel',
      NormalizedSeverity: item.severity === 'important' ? 'High' :
                          item.severity === 'critical' ? 'Critical' :
                          item.severity === 'moderate' ? 'Medium' : 'Low',
      CvssScore: item.cvss3_score ? parseFloat(item.cvss3_score) : null,
      PublishedDate: (item.public_date || '').split('T')[0],
      IsKev: kevSet.has(item.CVE),
      ComponentOrPackage: (item.affected_packages || [])[0] || 'RHEL / OpenJDK',
      Title: item.bugzilla_description || item.CVE,
      AdvisoryUrl: item.resource_url
    }));

    return items;
  } catch (err) {
    console.error('Gagal memuat feed JSON:', err);
    throw err;
  }
}
