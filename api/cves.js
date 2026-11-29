import cves from '../data/cves.json';

export default function handler(req, res) {
  res.status(200).json(cves);
}
