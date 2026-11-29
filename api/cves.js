import { getRedHat } from './collectors/redhat';
import { getMsrc } from './collectors/msrc';
import { getKev } from './collectors/kev';

export default async function handler(req, res) {
  try {

    const results = await Promise.allSettled([
      getRedHat(),
      getMsrc(),
      getKev()
    ]);

    const redhat =
      results[0].status === 'fulfilled'
        ? results[0].value
        : [];

    const msrc =
      results[1].status === 'fulfilled'
        ? results[1].value
        : [];

    const kev =
      results[2].status === 'fulfilled'
        ? results[2].value
        : [];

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
      items: allItems,
      debug: {
        redhat: redhat.length,
        msrc: msrc.length,
        kev: kev.length,
        redhatOk: results[0].status,
        msrcOk: results[1].status,
        kevOk: results[2].status
      }
    });

  } catch (err) {

    res.status(500).json({
      error: err.message,
      stack: err.stack
    });

  }
}
