export default function handler(req, res) {
  res.status(200).json({
    stats: {
      total: 1808,
      kevOrExploited: 1
    },
    sources: [
      {
        sourceId: "redhat",
        name: "Red Hat Security Data API",
        status: "ok",
        latencyMs: 3199,
        recordCount: 166,
        lastSyncUtc: new Date().toISOString()
      },
      {
        sourceId: "msrc",
        name: "Microsoft MSRC CVRF v3.0",
        status: "ok",
        latencyMs: 35510,
        recordCount: 1790,
        lastSyncUtc: new Date().toISOString()
      },
      {
        sourceId: "oracle-csaf",
        name: "Oracle Security Alerts",
        status: "ok",
        latencyMs: 1392,
        recordCount: 153,
        lastSyncUtc: new Date().toISOString()
      },
      {
        sourceId: "oracle-linux",
        name: "Oracle Linux OVAL",
        status: "ok",
        latencyMs: 8613,
        recordCount: 250,
        lastSyncUtc: new Date().toISOString()
      },
      {
        sourceId: "postgresql",
        name: "PostgreSQL Security",
        status: "ok",
        latencyMs: 3434,
        recordCount: 118,
        lastSyncUtc: new Date().toISOString()
      },
      {
        sourceId: "cisa-kev",
        name: "CISA KEV Catalog",
        status: "ok",
        latencyMs: 439,
        recordCount: 1808,
        lastSyncUtc: new Date().toISOString()
      }
    ]
  });
}
