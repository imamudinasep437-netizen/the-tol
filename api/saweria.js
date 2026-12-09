
const crypto = require("crypto");

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const secret = process.env.SAWERIA_STREAM_KEY;

  if (!secret) {
    return res.status(500).json({ error: "Server not configured" });
  }

  const body = req.body || {};
  const signature = req.headers["saweria-callback-signature"];

  if (
    !body.version ||
    !body.id ||
    body.amount_raw == null ||
    body.donator_name == null ||
    body.donator_email == null ||
    typeof signature !== "string" ||
    !/^[a-f0-9]{64}$/i.test(signature)
  ) {
    return res.status(400).json({ error: "Invalid payload" });
  }

  const message = [
    body.version,
    body.id,
    String(body.amount_raw),
    body.donator_name,
    body.donator_email
  ].join("");

  const expected = crypto
    .createHmac("sha256", secret)
    .update(message)
    .digest("hex");

  const received = Buffer.from(signature, "hex");
  const calculated = Buffer.from(expected, "hex");

  if (!crypto.timingSafeEqual(received, calculated)) {
    return res.status(401).json({ error: "Invalid signature" });
  }

  return res.status(200).json({
    success: true,
    message: "Donation verified"
  });
};
