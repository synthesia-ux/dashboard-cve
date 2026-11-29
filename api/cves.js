import cves from '../api/collectors/collectors.cs';

export default function handler(req, res) {
  res.status(200).json(cves);
}
