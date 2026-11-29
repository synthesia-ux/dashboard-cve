export default function handler(req, res) {
  res.status(200).json({
    sources: [
      {
        SourceId: 'redhat',
        Name: 'Red Hat Security Data API',
        Status: 'ok'
      },
      {
        SourceId: 'msrc',
        Name: 'Microsoft MSRC CVRF v3.0',
        Status: 'ok'
      },
      {
        SourceId: 'oracle-csaf',
        Name: 'Oracle Security Alerts',
        Status: 'ok'
      },
      {
        SourceId: 'oracle-linux',
        Name: 'Oracle Linux OVAL',
        Status: 'ok'
      },
      {
        SourceId: 'postgresql',
        Name: 'PostgreSQL Security',
        Status: 'ok'
      },
      {
        SourceId: 'cisa-kev',
        Name: 'CISA KEV Catalog',
        Status: 'ok'
      }
    ]
  });
}
