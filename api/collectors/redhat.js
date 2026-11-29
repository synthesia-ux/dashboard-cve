export async function getRedHat() {
  try {

    const response = await fetch(
      'https://access.redhat.com/hydra/rest/securitydata/cve.json'
    );

    if (!response.ok) {
      return [];
    }

    const data = await response.json();

    if (!Array.isArray(data)) {
      return [];
    }

    return data.map(item => ({
      Id: item.CVE || '',
      CveId: item.CVE || '',

      ProductKey: 'rhel',
      ProductName: 'Red Hat Enterprise Linux',

      Category: 'OS',

      Versions: ['RHEL 7', 'RHEL 8', 'RHEL 9', 'RHEL 10'],

      Severity: item.severity || 'Unknown',

      NormalizedSeverity:
        item.severity || 'Unknown',

      CvssScore:
        Number(item.cvss3_score || item.cvss_score || 0),

      PublishedDate:
        item.public_date || '',

      Title:
        item.bugzilla_description || item.CVE || '',

      Description:
        item.bugzilla_description || '',

      ComponentOrPackage:
        item.package_state?.[0]?.package_name || '',

      Advisories: [],

      IsKev: false,
      VendorExploited: false
    }));

  } catch (err) {

    console.error('RedHat error:', err);

    return [];
  }
}
