export default async function handler(req, res) {
  const response = await fetch(
    "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20"
  );

  const data = await response.json();

  const items = (data.vulnerabilities || []).map(v => ({
    cveId: v.cve.id,
    title: v.cve.descriptions?.[0]?.value || "",
    normalizedSeverity: "Unknown",
    publishedDate: v.cve.published
  }));

  res.status(200).json({
    count: items.length,
    stats: {
      total: items.length
    },
    items
  });
}
