import sources from '../data/cves.json';

export default function handler(req, res) {
  res.status(200).json(sources);
}
