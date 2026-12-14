# Voice chat (ElevenLabs Speech Engine)

Clients talk to the same public assistant as `/api/chat`, in Portuguese or English.
ElevenLabs does speech-to-text and text-to-speech; our server keeps the model, tools and guards.

## Endpoints
| Path | What |
|---|---|
| `GET /api/voice/token` | Short-lived conversation token for the browser (rate limited per IP). |
| `WS /ws/voice` | ElevenLabs connects here. Only ElevenLabs-signed connections (JWT) are accepted. |
| `GET /voice` | Built-in voice test page. |

## Setup (once)
1. Environment, locally in `.env` and on Render: `ELEVENLABS_API_KEY`, `ELEVENLABS_SPEECH_ENGINE_ID`.
2. Create the engine, pointing at the public backend:
   `python scripts/setup_voice_engine.py --ws-url wss://<render-host>/ws/voice`
   (writes `ELEVENLABS_SPEECH_ENGINE_ID` to `.env`; rerun to update the URL).
3. Optional limits: `VOICE_TOKENS_PER_10_MIN` (6), `VOICE_MAX_CONCURRENT_SESSIONS` (5), `VOICE_MAX_TURNS_PER_SESSION` (30).

## Lovable frontend
`npm install @elevenlabs/client`, then:
```ts
import { Conversation } from "@elevenlabs/client";

await navigator.mediaDevices.getUserMedia({ audio: true });
const { token } = await fetch(`${API}/api/voice/token`).then(r => r.json());
const conversation = await Conversation.startSession({
  conversationToken: token,
  onMessage: ({ source, message }) => addBubble(source === "user" ? "user" : "assistant", message), // textContent, never innerHTML
});
// later: await conversation.endSession();
```
Never put the ElevenLabs API key or engine id in frontend code.

## Security
Voice adds no privileges over typed chat: same client context (server config, never speech),
same tool guards, prompt-attack filter and output firewall; only the sanitized reply is spoken.
Tests: `python tests/test_voice_security.py`.
