# SpeakSafe
Voice-first assistant that tells people in India if a call, SMS or message is a scam or genuine.

## Run
    docker compose up --build
Open http://localhost:8000 in Chrome (voice needs Chrome or Edge). No keys needed: without `ANTHROPIC_API_KEY` it runs in offline rules mode (Hindi and English). Copy `.env.example` to `.env` and add a key for AI mode (more languages).

Flow: tap mic, say what happened, answer one follow-up by voice, hear a verdict (scam, genuine, not sure).
