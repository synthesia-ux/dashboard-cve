module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  try {
    var proto = req.headers['x-forwarded-proto'] || 'https';
    var host = req.headers.host;
    var r = await fetch(proto + '://' + host + '/api/cves');
    var data = await r.json();
    return res.status(200).json({ sources: data.sources || [] });
  } catch (err) {
    return res.status(200).json({ sources: [] });
  }
};
