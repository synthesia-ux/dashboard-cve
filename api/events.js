export default function handler(req, res) {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');

  res.write(
    'event: snapshot\n' +
    'data: {"message":"connected"}\n\n'
  );

  setTimeout(() => {
    res.write(
      'event: sync_complete\n' +
      'data: {"status":"ok"}\n\n'
    );
    res.end();
  }, 5000);
}
