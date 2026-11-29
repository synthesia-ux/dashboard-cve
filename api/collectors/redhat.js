export async function getRedHat() {
  const response = await fetch(
    'https://access.redhat.com/hydra/rest/securitydata/cve.json'
  );

  const data = await response.json();

  return data.map(item => ({
    Source: 'redhat',
    CveId: item.CVE || '',
    ProductKey: 'rhel',
    ProductName: 'Red Hat Enterprise Linux'
  }));
}
