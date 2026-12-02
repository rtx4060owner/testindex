# Server-Side AI Setup Guide (Hugging Face Spaces + Cloudflare Pages/D1)

This guide explains how to check and set up **100% server-side AI inference** using **Hugging Face Spaces (Free CPU Basic: 2 vCPUs, 16 GB RAM)** while keeping your UI, auth, Knowledge Base, and logs on **Cloudflare Pages + Worker + D1**.

---

## 1. Architecture Overview

- **Cloudflare Pages (`public/` + `functions/[[path]].js`)**: Serves the web UI, handles user login/sessions, and proxies API requests.
- **Cloudflare Worker (`src/worker.js`) + D1**: Stores all persistent data (`kb`, `users`, `case_logs`, `query_logs`, `app_settings`). **Never store persistent data inside the HF Space**, because Space local disk is ephemeral.
- **Hugging Face Space (`CPU Basic` — 2 vCPUs / 16 GB RAM)**: Runs `src/server.js` (or a stateless ONNX inference service) for `/search` and `/decide`.

---

## 2. Pre-Flight Checklist (What to Check First)

1. **Confirm HF Spaces Free Tier Limits:**
   - **Hardware:** `CPU Basic` (`2 vCPUs`, `16 GB RAM`, `$0/hr`).
   - **Sleep Policy:** Sleeps after **48 hours** of zero incoming requests (~20–30s cold start on the next request). At ~50 requests/hour, it stays awake 24/7.
   - **Storage:** ~50 GB ephemeral container disk (wiped on restart).
2. **Confirm Cloudflare D1 & Worker Are Live:**
   - Verify your Worker URL (`https://aizer-health-kb.aizer-im-kb.workers.dev`) and `WORKER_API_KEY` work.
   - All KB edits, user accounts, and logs must continue reading/writing to D1 via the Worker.
3. **Check Port Requirement on HF Spaces:**
   - Hugging Face Docker Spaces route external HTTP traffic to port **`7860`** by default (unlike local `8000`). Ensure `PORT=7860` is set in the Space environment or `Dockerfile`.

---

## 3. Step-by-Step Setup on Hugging Face Spaces

### Step 1: Create the Space
1. Go to [huggingface.co/new-space](https://huggingface.co/new-space).
2. Choose a Space name (e.g., `aizer-ai-backend`).
3. **SDK:** Select **Docker** (Blank).
4. **Hardware:** Select **CPU basic · 2 vCPU · 16 GB · FREE**.
5. **Visibility:** Select **Private** (recommended for internal clinic/call-center APIs).

### Step 2: Add a `Dockerfile` to the Space
In your Space repository, create a `Dockerfile` that installs Node.js, copies `package.json`, `src/`, `data/`, and starts `src/server.js` on port `7860`:

```dockerfile
FROM node:20-slim

WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

COPY src ./src
COPY data ./data
COPY public ./public

ENV PORT=7860
EXPOSE 7860

CMD ["node", "src/server.js"]
```

> **Tip:** Make sure `src/server.js` binds to `0.0.0.0` and reads `process.env.PORT || 8000`.

### Step 3: Set Space Secrets (Settings → Variables and secrets)
Add these secrets in your Hugging Face Space settings:
- `CF_WORKER_URL` = your Cloudflare Worker URL
- `WORKER_API_KEY` = your Worker API key
- `ADMIN_SECRET` = your Admin passkey
- `SESSION_SECRET` = your session signing secret

Wait for the Space build status to turn **Running**.

### Step 4: Create an Access Token (If Space Is Private)
1. Go to **Hugging Face → Settings → Access Tokens**.
2. Create a **Read** token (`hf_...`).
3. Save it as `HF_TOKEN` in your **Cloudflare Pages** environment variables (`Workers & Pages → aizerkb → Settings → Environment variables`), along with `HF_SPACE_URL` (e.g. `https://<your-user>-aizer-ai-backend.hf.space`).

---

## 4. Wire Cloudflare Pages (`functions/[[path]].js`) & Frontend

### Backend Proxy (`functions/[[path]].js`)
Forward `/search` and `/decide` requests from Cloudflare Pages Functions to `env.HF_SPACE_URL`, attaching the `HF_TOKEN` header if the Space is private:

```javascript
// Example proxy for /search and /decide in functions/[[path]].js
if ((reqPath === "/search" || reqPath === "/decide") && method === "POST") {
  const body = await request.text();
  const headers = { "Content-Type": "application/json" };
  if (env.HF_TOKEN) headers["Authorization"] = `Bearer ${env.HF_TOKEN}`;
  return fetch(`${env.HF_SPACE_URL}${reqPath}`, { method: "POST", headers, body });
}
```

### Frontend (`public/index.html`)
When switching to 100% server-side inference:
1. Update `executeSearch()` and `executeDecision()` to call `fetch('/search', ...)` and `fetch('/decide', ...)` directly instead of `window.aizerClientAI`.
2. Remove the **Setup Jewel** bar (`#jewelSetupCard`) and the Admin **Browser AI Models** card so agents never download models to their PCs.

---

## 5. Verification & Health Checks

Run these checks after deployment:

1. **Verify Space is Running & Reachable:**
   ```bash
   curl -I https://<your-space-url>.hf.space/
   ```
   *(Include `-H "Authorization: Bearer $HF_TOKEN"` if Private.)*

2. **Test `/search` and `/decide` End-to-End:**
   ```bash
   curl -X POST https://<your-pages-domain>/decide \
     -H "Content-Type: application/json" \
     -d '{"query":"is Same-Day Sick Visit Pre-Bookable?","department":"Pediatrics"}'
   ```

3. **Monitor First-Load vs Warm Latency:**
   - **Warm response:** Expect ~1–3 seconds per query on 2 vCPUs.
   - **After 48h+ idle:** Expect ~20–30 seconds on the very first request while the Space wakes up, then normal speed afterward.
