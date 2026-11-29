export async function getKev() {
  const response = await fetch(
    'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
  );

  const data = await response.json();

  return data.vulnerabilities || [];
}
