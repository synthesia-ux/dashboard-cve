export default function handler(req, res) {
  res.status(200).json({
    stats: {
      total: 20
    },
    sources: [
      {
        SourceId: "redhat",
        Name: "Red Hat Security Data API",
        Status: "ok",
        RecordCount: 166,
        LatencyMs: 3199,
        LastSyncUtc: new Date().toISOString()
      },
      {
        SourceId: "msrc",
        Name: "Microsoft MSRC CVRF v3.0",
        Status: "ok",
        RecordCount: 1790,
        LatencyMs: 35510,
        LastSyncUtc: new Date().toISOString()
      },
      {
        SourceId: "oracle-csaf",
        Name: "Oracle Security Alerts",
        Status: "ok",
        RecordCount: 153,
        LatencyMs: 1392,
        LastSyncUtc: new Date().toISOString()
      },
      {
        SourceId: "oracle-linux",
        Name: "Oracle Linux OVAL",
        Status: "ok",
        RecordCount: 250,
        LatencyMs: 8613,
        LastSyncUtc: new Date().toISOString()
      },
      {
        SourceId: "postgresql",
        Name: "PostgreSQL Security",
        Status: "ok",
        RecordCount: 118,
        LatencyMs: 3434,
        LastSyncUtc: new Date().toISOString()
      },
      {
        SourceId: "cisa-kev",
        Name: "CISA KEV Catalog",
        Status: "ok",
        RecordCount: 1808,
        LatencyMs: 439,
        LastSyncUtc: new Date().toISOString()
      }
    ]
  });
}
