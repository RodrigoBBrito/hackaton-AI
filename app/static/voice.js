// Voice client for the Tejo assistant. Pinned version: bump deliberately, never use @latest.
import { Conversation } from "https://esm.sh/@elevenlabs/client@1.42.1";

const btn = document.getElementById("mic");
const statusEl = document.getElementById("status");
const log = document.getElementById("log");
let conversation = null;

function add(cls, text) {
  const d = document.createElement("div");
  d.className = cls;
  d.textContent = text; // never innerHTML: transcripts are untrusted
  log.append(d);
  d.scrollIntoView();
}

function setState(on, label) {
  btn.classList.toggle("on", on);
  btn.textContent = on ? "⏹ Terminar" : "🎙 Iniciar conversa";
  statusEl.textContent = label;
}

async function start() {
  btn.disabled = true;
  try {
    await navigator.mediaDevices.getUserMedia({ audio: true });
    const res = await fetch("/api/voice/token", { credentials: "same-origin" });
    if (!res.ok) throw new Error(res.status === 429 ? "Demasiados pedidos / Too many requests" : "Serviço indisponível / Unavailable");
    const { token } = await res.json();
    conversation = await Conversation.startSession({
      conversationToken: token,
      overrides: { agent: { firstMessage: "Olá! Sou o assistente da Tejo Capital. Hello! How can I help you today?" } },
      onConnect: () => setState(true, "A ouvir… / Listening…"),
      onDisconnect: () => { conversation = null; setState(false, "Desligado"); },
      onError: () => add("s", "Erro na ligação de voz / Voice connection error"),
      onModeChange: ({ mode }) => statusEl.textContent = mode === "speaking" ? "A falar… / Speaking…" : "A ouvir… / Listening…",
      onMessage: ({ source, message }) => add(source === "user" ? "u" : "a", message),
    });
  } catch (e) {
    add("s", e && e.name === "NotAllowedError" ? "Microfone bloqueado / Microphone blocked" : String(e.message || e));
    setState(false, "Desligado");
  } finally {
    btn.disabled = false;
  }
}

btn.addEventListener("click", async () => {
  if (conversation) { await conversation.endSession(); conversation = null; setState(false, "Desligado"); }
  else start();
});
