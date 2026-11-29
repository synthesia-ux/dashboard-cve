export default async function handler(req, res) {
  try {
    const response = await fetch(
      "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20"
    );

    const data = await response.json();

    const items = (data.vulnerabilities || []).map(v => {

      const metrics = v.cve.metrics?.cvssMetricV31?.[0];

      return {
  Id: v.cve.id,
  CveId: v.cve.id,

  Title: v.cve.descriptions?.[0]?.value || "",

  Description: v.cve.descriptions?.[0]?.value || "",

  NormalizedSeverity:
    metrics?.cvssData?.baseSeverity || "Unknown",

  CvssScore:
    metrics?.cvssData?.baseScore || 0,

  PublishedDate:
    v.cve.published || "",

  ProductKey:
    "Windows Server",

  Category:
    "Operating System",

  Versions:
    ["2022"],

  ComponentOrPackage:
    "Microsoft Windows",

  Advisories: [],

  IsKev: false,

  VendorExploited: false
};
    });

    res.status(200).json({
      count: items.length,
      stats: {
        total: items.length
      },
      items
    });

  } catch (err) {

    res.status(500).json({
      error: err.message
    });

  }
}
