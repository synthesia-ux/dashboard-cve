export default async function handler(req, res) {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");

  res.write(
    `event: snapshot\n` +
    `data: {"status":"connected"}\n\n`
  );

  res.end();
}
