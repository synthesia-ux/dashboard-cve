/**
 * Standalone CVE Auto-Fetcher (Direct Public Vendor URLs)
 * Mengambil langsung dari API publik tanpa server lokal
 */
const CVE_SOURCES = {
  redhat: 'https://redhat.com',
  cisaKev: 'https://cisa.gov',
  msrc: 'https://microsoft.com',
  oracleCsaf: 'https://oracle.com'
};

export async function fetchAllCves() {
  // 1. Ambil CISA KEV terlebih dahulu untuk mapping status eksploitasi
  const kevRes = await fetch(CVE_SOURCES.cisaKev);
  const kevJson = await kevRes.json();
  const kevMap = new Map(
    (kevJson.vulnerabilities || []).map(v => [v.cveID, v])
  );

  // 2. Ambil daftar CVE terbaru dari Red Hat Security Data API
  const rhRes = await fetch(CVE_SOURCES.redhat);
  const rhList = await rhRes.json();

  // 3. Gabungkan dan normalisasi ke format JSON standar
  const records = rhList.map(item => {
    const kevInfo = kevMap.get(item.CVE);
    return {
      cveId: item.CVE,
      source: 'redhat',
      severity: item.severity || 'Unknown',
      cvssScore: item.cvss3_score ? Number(item.cvss3_score) : null,
      publishedDate: item.public_date,
      isKev: Boolean(kevInfo),
      kevDueDate: kevInfo ? kevInfo.dueDate : null,
      summary: item.bugzilla_description || '',
      url: item.resource_url || `https://redhat.com{item.CVE}`
    };
  });

  return {
    fetchedAtUtc: new Date().toISOString(),
    total: records.length,
    kevCount: records.filter(r => r.isKev).length,
    records
  };
}

// --- Contoh Pemanggilan ---
fetchAllCves()
  .then(result => console.log(JSON.stringify(result, null, 2)))
  .catch(err => console.error('Gagal mengambil CVE:', err));
