export default function handler(req, res) {
  res.status(200).json({
    sources: [
      {
        sourceId: "msrc",
        name: "Microsoft MSRC",
        status: "ok"
      },
      {
        sourceId: "redhat",
        name: "Red Hat",
        status: "ok"
      }
    ]
  });
}
