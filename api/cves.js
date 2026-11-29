import { getRedHat } from './collectors/redhat';
import { getMsrc } from './collectors/msrc';
import { getKev } from './collectors/kev';

export default async function handler(req, res) {

  const [redhat, msrc, kev] = await Promise.all([
    getRedHat(),
    getMsrc(),
    getKev()
  ]);

  const allItems = [
    ...redhat,
    ...msrc
  ];

  res.status(200).json({
    count: allItems.length,
    stats: {
      total: allItems.length,
      kevOrExploited: kev.length
    },
    items: allItems
  });
}
