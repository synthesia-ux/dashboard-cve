export async function getMsrc() {
  const response = await fetch(
    'https://api.msrc.microsoft.com/cvrf/v3.0/updates'
  );

  const data = await response.json();

  return data.value || [];
}
