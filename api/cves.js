import cves from '../data/collectors.json';

export default function handler(req, res) {
  res.status(200).json(cves);
}
