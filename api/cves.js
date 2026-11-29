export default function handler(req, res) {
  res.status(200).json({
    count: 2,
    stats: {
      total: 2
    },
    items: [
      {
        cveId: "CVE-2026-0001",
        title: "Test Vulnerability",
        normalizedSeverity: "High",
        publishedDate: "2026-01-01"
      },
      {
        cveId: "CVE-2026-0002",
        title: "Test Vulnerability 2",
        normalizedSeverity: "Critical",
        publishedDate: "2026-01-02"
      }
    ]
  });
}
