export default async function handler(req, res) {
  const { id } = req.query;
  try {
    const r = await fetch(`https://nist.gov{encodeURIComponent(id)}`);
    const j = await r.json();
    const vuln = j.vulnerabilities?.[0]?.cve;
    if (!vuln) return res.status(404).json({ nvdError: 'CVE not found in NVD 2.0' });

    const cwes = (vuln.weaknesses || [])
      .flatMap(w => w.description || [])
      .map(d => d.value)
      .filter(v => v && v !== 'NVD-CWE-noinfo');

    const references = (vuln.references || []).slice(0, 8).map(ref => ref.url);

    return res.status(200).json({
      nvdStatus: vuln.vulnStatus,
      nvdLastModified: vuln.lastModified,
      cwes: [...new Set(cwes)],
      references
    });
  } catch (err) {
    return res.status(500).json({ nvdError: err.message });
  }
}
