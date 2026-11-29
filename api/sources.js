import sources from '../data/program.json';

export default function handler(req, res) {
  res.status(200).json(sources);
}
