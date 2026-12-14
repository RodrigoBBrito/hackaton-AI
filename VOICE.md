# Voice (ElevenLabs)

Backend notes for the voice button on the Lovable site. Voice uses the same public assistant as `/api/chat`,
with the same guards; ElevenLabs only does speech-to-text and text-to-speech.

| Endpoint | Used by | What |
|---|---|---|
| `GET /api/voice/token` | Lovable 🎙 button | Short-lived token to start a voice conversation (`Conversation.startSession({ conversationToken })`). |
| `POST /api/tts` | Lovable 🔊 button (optional) | `{text, tts}` → MP3 of a bot reply. `tts` comes with each `/api/chat` reply; other or edited text is refused. |
| `WS /ws/voice` | ElevenLabs only | ElevenLabs sends what the user said; we reply. Only ElevenLabs-signed connections are accepted. |

Render env vars: `ELEVENLABS_API_KEY`, `ELEVENLABS_SPEECH_ENGINE_ID`.
Engine setup (already done): `python scripts/setup_voice_engine.py --ws-url wss://hackaton-ai.onrender.com/ws/voice`.
Tests: `python tests/test_voice_security.py`.
