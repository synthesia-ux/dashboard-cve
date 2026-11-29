export default async function handler(req, res) {
  try {
    const response = await fetch(
      "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20"
    );

    const data = await response.json();

    const items = (data.vulnerabilities || []).map(v => {

      const metrics = v.cve.metrics?.cvssMetricV31?.[0];

      return {
        CveId: v.cve.id,
        Id: v.cve.id,

        Title: v.cve.descriptions?.[0]?.value || "",

        PublishedDate: v.cve.published,

        NormalizedSeverity:
          metrics?.cvssData?.baseSeverity || "Unknown",

        CvssScore:
          metrics?.cvssData?.baseScore || 0,

        Description:
          v.cve.descriptions?.[0]?.value || "",

        ProductKey: "Windows Server",

        Versions: ["2022"],

        ComponentOrPackage: "Unknown",

        Advisories: [],

        IsKev: false,

        VendorExploited: false,

        Category: "OS"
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
