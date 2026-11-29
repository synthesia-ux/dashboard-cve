import sources from '../data/sources.json';

export default function handler(req, res) {
  res.status(200).json(sources);
}
