const crypto = require("crypto");

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const secret = process.env.SAWERIA_STREAM_KEY;
  const universeId = process.env.ROBLOX_UNIVERSE_ID;
  const robloxApiKey = process.env.ROBLOX_API_KEY;

  if (!secret || !universeId || !robloxApiKey) {
    return res.status(500).json({ error: "Server environment variables not configured" });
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

  try {
    const robloxRes = await fetch(
      `https://apis.roblox.com/messaging-service/v1/universes/${universeId}/topics/SaweriaDonation`,
      {
        method: "POST",
        headers: {
          "x-api-key": robloxApiKey,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          message: JSON.stringify({
            id: body.id,
            donator: body.donator_name,
            amount: body.amount_raw,
            message: body.message || "",
          }),
        }),
      }
    );

    if (!robloxRes.ok) {
      const errText = await robloxRes.text();
      return res.status(502).json({
        error: "Donation verified, but failed to publish to Roblox",
        detail: errText,
      });
    }

    return res.status(200).json({
      success: true,
      message: "Donation verified and sent to Roblox",
    });
  } catch (err) {
    return res.status(500).json({ error: "Internal server error", detail: err.message });
  }
};
