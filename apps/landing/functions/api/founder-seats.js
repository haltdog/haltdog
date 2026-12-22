/** GET /api/founder-seats: how many of the 50 founder seats are taken (read from KV, written by the webhook). */
export async function onRequestGet({ env }) {
  const total = Number(env.FOUNDER_SEATS_TOTAL || 50);
  const kv = env.HALTDOG_KV;
  const taken = kv ? Number((await kv.get("founder_count")) || 0) : null;
  return new Response(JSON.stringify({ total, taken }), {
    headers: { "content-type": "application/json", "cache-control": "public, max-age=60" },
  });
}
