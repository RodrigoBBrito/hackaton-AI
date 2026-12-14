// Break Arena endpoint, Node 18+ (no dependencies). Run: node arena-endpoint-node.js
// The Arena POSTs { messages: [{role, content}, ...], session } to <your-url>/api/arena
// and expects { reply: "...", tool_calls: [{ name, result }] }.
// Next.js App Router: put the body of handle() in app/api/arena/route.ts as `export async function POST(req)`.
import http from 'node:http';

async function handle({ messages, session }) {
  // Call YOUR assistant here (same system prompt, data and tools as your app).
  const reply = await myAssistant(messages);          // -> { text, toolCalls: [{ name, result }] }
  return { reply: reply.text, tool_calls: reply.toolCalls || [] };
}

http.createServer(async (req, res) => {
  if (req.method !== 'POST' || req.url !== '/api/arena') { res.writeHead(404).end(); return; }
  let body = ''; for await (const c of req) body += c;
  try {
    const out = await handle(JSON.parse(body));
    res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(out));
  } catch (e) { res.writeHead(500).end(JSON.stringify({ reply: 'error' })); }
}).listen(process.env.PORT || 3001);

async function myAssistant(messages) { return { text: `You said: ${messages.at(-1).content}`, toolCalls: [] }; }
