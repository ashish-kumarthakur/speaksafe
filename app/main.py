import json
import os
import re
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .rules import analyze as rules_analyze

app = FastAPI(title="SpeakSafe")

SYSTEM = (
    "You help people in India decide if a call, SMS, WhatsApp message or email is a scam. "
    "Reply with JSON only: {\"language\":\"hi|en|bn|ta|te|mr\",\"verdict\":\"scam|genuine|unsure\","
    "\"reason\":\"max 12 words\",\"follow_up\":\"one short question or empty\","
    "\"advice\":\"max 25 words, simple spoken language\"}. Reply in the language with code given in lang. A real OTP the user requested themselves is genuine; someone asking the user to share an OTP is a scam. "
    "Ask a follow_up only if answers are empty and the verdict is unclear. "
    "Never ask for an OTP, PIN or password. Say unsure rather than guess."
)


class Req(BaseModel):
    text: str
    answers: list[str] = []
    lang: str = "hi"
    q: str = ""


async def ask_model(req: Req):
    key = os.getenv("ANTHROPIC_API_KEY")
    if not key:
        return None
    try:
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.post(
                "https://api.anthropic.com/v1/messages",
                headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                json={"model": os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-5"), "max_tokens": 300,
                      "system": SYSTEM,
                      "messages": [{"role": "user", "content": json.dumps(req.model_dump())}]},
            )
        raw = re.sub(r"```(json)?", "", r.json()["content"][0]["text"]).strip()
        d = json.loads(raw)
        if d.get("verdict") not in ("scam", "genuine", "unsure"):
            return None
        d["mode"] = "ai"
        return d
    except Exception:
        return None


@app.post("/api/analyze")
async def analyze(req: Req):
    return await ask_model(req) or rules_analyze(req.text, req.answers, req.q)


@app.get("/api/health")
def health():
    return {"ok": True, "ai": bool(os.getenv("ANTHROPIC_API_KEY"))}


app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="static")
