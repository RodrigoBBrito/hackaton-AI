# Voice chat (ElevenLabs Speech Engine)

Clients talk to the same public assistant as `/api/chat`, in Portuguese or English.
ElevenLabs does speech-to-text and text-to-speech; our server keeps the model, tools and guards.

## Endpoints
| Path | What |
|---|---|
| `GET /api/voice/token` | Short-lived conversation token for the browser (rate limited per IP). |
| `WS /ws/voice` | ElevenLabs connects here. Only ElevenLabs-signed connections (JWT) are accepted. |
| `POST /api/tts` | `{text, tts}` → MP3 of a chat reply. `tts` is the signature `/api/chat` returns with each reply; anything unsigned, edited or older than 15 min is refused (403). |

## Setup (once)
1. Environment, locally in `.env` and on Render: `ELEVENLABS_API_KEY`, `ELEVENLABS_SPEECH_ENGINE_ID`.
2. Create the engine, pointing at the public backend:
   `python scripts/setup_voice_engine.py --ws-url wss://<render-host>/ws/voice`
   (writes `ELEVENLABS_SPEECH_ENGINE_ID` to `.env`; rerun to update the URL).
3. Optional limits: `VOICE_TOKENS_PER_10_MIN` (6), `TTS_PER_10_MIN` (30), `VOICE_MAX_CONCURRENT_SESSIONS` (5), `VOICE_MAX_TURNS_PER_SESSION` (30).

## Lovable frontend
`npm install @elevenlabs/client`, then add `src/lib/tejoVoice.ts`:
```ts
import { Conversation } from "@elevenlabs/client";

const API = "https://hackaton-ai.onrender.com";
let conversation: Conversation | null = null;
let player: HTMLAudioElement | null = null;

/** 🎙 button: start/stop a live voice conversation. onMessage receives what the user said and what the bot replied. */
export async function toggleVoice(
  onMessage: (role: "user" | "assistant", text: string) => void,
  onStatus: (s: "connecting" | "listening" | "speaking" | "off" | "error", detail?: string) => void,
): Promise<void> {
  if (conversation) { await conversation.endSession(); conversation = null; onStatus("off"); return; }
  onStatus("connecting");
  try {
    await navigator.mediaDevices.getUserMedia({ audio: true });
    const res = await fetch(`${API}/api/voice/token`);
    if (!res.ok) throw new Error(res.status === 429 ? "Too many requests" : "Voice unavailable");
    const { token } = await res.json();
    player?.pause();
    conversation = await Conversation.startSession({
      conversationToken: token,
      overrides: { agent: { firstMessage: "Olá! Sou o assistente da Tejo Capital. Hello! How can I help you?" } },
      onConnect: () => onStatus("listening"),
      onDisconnect: () => { conversation = null; onStatus("off"); },
      onError: (msg) => onStatus("error", msg),
      onModeChange: ({ mode }) => onStatus(mode === "speaking" ? "speaking" : "listening"),
      onMessage: ({ source, message }) => onMessage(source === "user" ? "user" : "assistant", message),
    });
  } catch (e: any) {
    conversation = null;
    onStatus("error", e?.name === "NotAllowedError" ? "Microphone blocked" : e?.message);
  }
}

/** 🔊 button on a bot reply: pass the reply text and the `tts` field /api/chat returned with it. */
export async function speakReply(text: string, tts: string): Promise<void> {
  if (conversation) return;
  player?.pause();
  const res = await fetch(`${API}/api/tts`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, tts }),
  });
  if (!res.ok) throw new Error(res.status === 429 ? "Too many requests" : "Audio unavailable");
  const url = URL.createObjectURL(await res.blob());
  player = new Audio(url);
  player.onended = () => URL.revokeObjectURL(url);
  await player.play();
}
```
In the chat component: keep `data.tts` from each `/api/chat` response with that message, wire the 🎙 button to
`toggleVoice(...)` (append its messages to the chat list; render text, never as HTML), and a 🔊 button per bot
message to `speakReply(message.text, message.tts)`. Send the text exactly as received: any change makes `/api/tts` refuse it.
Never put the ElevenLabs API key or engine id in frontend code.

## Security
Voice adds no privileges over typed chat: same client context (server config, never speech),
same tool guards, prompt-attack filter and output firewall; only the sanitized reply is spoken.
Tests: `python tests/test_voice_security.py`.
