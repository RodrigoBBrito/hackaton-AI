"""Create (or update) the ElevenLabs Speech Engine for the Tejo voice assistant.

Usage (from the repo root):
    python scripts/setup_voice_engine.py --ws-url wss://YOUR-HOST/ws/voice [--language pt]

Reads ELEVENLABS_API_KEY from .env. Writes ELEVENLABS_SPEECH_ENGINE_ID to .env (never prints the key).
Re-running with ELEVENLABS_SPEECH_ENGINE_ID set updates that engine (e.g. a new ws URL) instead of creating one.
On Render, also set ELEVENLABS_API_KEY and ELEVENLABS_SPEECH_ENGINE_ID as environment variables.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

ENV_PATH = Path(__file__).resolve().parent.parent / ".env"


def engine_settings(ws_url: str, language: str | None, voice_id: str) -> dict:
    settings = dict(
        name="Tejo Capital voice assistant",
        speech_engine={"ws_url": ws_url},
        # Nobody can start a conversation with the engine id alone: our server must issue a token.
        auth={"enable_auth": True},
        overrides={"first_message": True},
        tts={"model_id": "eleven_v4_turbo", "voice_id": voice_id},
        asr={"provider": "scribe_v3_live", "keywords": ["Tejo Capital", "TIE", "TGQ", "Ibéria", "Equibles"]},
        # Cost caps on the ElevenLabs side, in addition to our server-side limits.
        call_limits={"agent_concurrency_limit": 5, "daily_limit": 200, "bursting_enabled": False},
        conversation={"max_duration_seconds": 300},
        # Client conversations: no audio recordings, transcripts deleted after 1 day.
        privacy={"record_voice": False, "retention_days": 1},
        tags=["tejo", "hackathon"],
    )
    if language:
        settings["language"] = language
    return settings


def write_env_var(name: str, value: str) -> None:
    text = ENV_PATH.read_text(encoding="utf-8") if ENV_PATH.exists() else ""
    line = f"{name}={value}"
    if re.search(rf"^{name}=.*$", text, flags=re.M):
        text = re.sub(rf"^{name}=.*$", line, text, flags=re.M)
    else:
        text = text + ("" if text.endswith("\n") or not text else "\n") + line + "\n"
    ENV_PATH.write_text(text, encoding="utf-8")


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ws-url", required=True, help="Public WebSocket URL, e.g. wss://tejo.onrender.com/ws/voice")
    ap.add_argument("--language", default=None, help="Optional ISO code for the engine (default: ElevenLabs default)")
    ap.add_argument("--voice-id", default="cjVigY5qzO86Huf0OWal", help="ElevenLabs voice id")
    args = ap.parse_args()

    if not re.fullmatch(r"wss://[A-Za-z0-9.-]+(:\d+)?/ws/voice", args.ws_url):
        print("--ws-url must look like wss://<host>/ws/voice", file=sys.stderr)
        return 2

    load_dotenv(ENV_PATH)
    if not os.getenv("ELEVENLABS_API_KEY"):
        print("ELEVENLABS_API_KEY is not set (.env)", file=sys.stderr)
        return 2

    from elevenlabs import AsyncElevenLabs

    client = AsyncElevenLabs()
    settings = engine_settings(args.ws_url, args.language, args.voice_id)
    existing = os.getenv("ELEVENLABS_SPEECH_ENGINE_ID", "").strip()
    if existing:
        settings.pop("overrides")  # update() does not take overrides; set at creation
        await client.speech_engine.update(existing, **settings)
        print(f"Updated Speech Engine {existing} -> {args.ws_url}")
        return 0

    engine = await client.speech_engine.create(**settings)
    engine_id = getattr(engine, "engine_id", None) or getattr(engine, "speech_engine_id", None)
    write_env_var("ELEVENLABS_SPEECH_ENGINE_ID", engine_id)
    print(f"Created Speech Engine {engine_id}; saved ELEVENLABS_SPEECH_ENGINE_ID to .env")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
