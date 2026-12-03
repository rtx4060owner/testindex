# Ask Jewel — Full Cost Report (Per "Jewel it" Click)

This report traces every network hop, compute unit, database write, and AI token consumed from the moment a user clicks the **Jewel it** button in `public/index.html`, along with real observed token counts and monthly cost projections.

---

## 1. End-to-End Flow & Cost Breakdown (Single Click)

| Step | Component | What Happens | Measured Usage / Limits | Unit Cost |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Browser** (`public/index.html`) | Splits loaded KB cards into atomic sub-rules, filters stopwords, and shortlists the **top 15** candidates. | Client CPU only (`< 5 ms`), 0 model downloads | **$0.00** |
| **2** | **Cloudflare Pages Function** (`functions/[[path]].js`) | Receives `POST /api/jewel/decide` and proxies to the Worker. | 1 Pages request (Free tier: **100,000/day** account-wide) | **$0.00** *(Free tier)* |
| **3** | **Cloudflare Worker** (`src/worker.js`) | Appends up to **5** matching `BACKEND_QA_BANK` items and calls TypeSafe AI (`jev-1.14.0`). | 1 Worker request (Free tier: **100,000/day** account-wide) | **$0.00** *(Free tier)* |
| **4a** | **TypeSafe AI — Stage 1** (`jev-1.14.0`) | Always runs: evaluates `is_relevant` (`noul`), `is_yes_no` (`noul`), and `best_rule` (`choice` over ≤ 15 KB sub-rules + ≤ 5 Q&As + `none_of_the_above`). | **~1,317–1,650 input tokens**<br>~340–380 output tokens *(Free)* | **~$0.000063** *(at $0.042/1M)* |
| **4b** | **TypeSafe AI — Stage 2** *(Yes/No only)* | Runs **only** when `is_yes_no >= 0.6` and `isRelevant`: evaluates `yes` / `no` / `unsure` against the matched rule. | **~420–495 input tokens**<br>~75–85 output tokens *(Free)* | **+~$0.000020** *(only on Yes/No)* |
| **5** | **Query Log** (`/api/query-logs` → Cloudflare D1) | Logs the query, department, answer summary, and confidence to D1 (`query_logs`). | 1 Pages + 1 Worker request, **1 D1 row write** (Free tier: **100k writes/day**, **5M reads/day**) | **$0.00** *(Free tier)* |

> **Cloudflare Free Tier Capacity per Day:**  
> One **Jewel it** click uses **3–4 Cloudflare requests** (Pages + Worker for `/api/jewel/decide`, plus Pages + Worker for `/api/query-logs` if logged in) and **1 D1 row write**. At 100,000 free requests/day, the Cloudflare free tier supports **~25,000–33,000 Ask Jewel clicks/day** before needing the $5/month Workers Paid plan.

---

## 2. TypeSafe AI Jev Token Pricing

TypeSafe AI bills **only for input tokens** on Jev (`jev-1.14.0`) — **output tokens are $0.00 (free)**:
- **Standard API rate:** **$0.042 per 1M input tokens** ($42 per 1B tokens)
- **Conservative / prepaid pack upper bound:** up to **$0.25–$0.42 per 1M input tokens** (depending on credit pack tier)

### Cost Per Click (Measured in Live Tests)

| Query Type | Input Tokens (Avg) | Output Tokens (Free) | Cost @ **$0.042 / 1M** | Cost @ **$0.42 / 1M** *(10× buffer)* |
| :--- | :---: | :---: | :---: | :---: |
| **Standard lookup / routing** *(Stage 1 only)* | ~1,500 | ~360 | **$0.000063** (~15,870 clicks / \$1) | **$0.00063** (~1,587 clicks / \$1) |
| **Yes / No question** *(Stage 1 + Stage 2)* | ~2,000 | ~440 | **$0.000084** (~11,900 clicks / \$1) | **$0.00084** (~1,190 clicks / \$1) |
| **Blended average** *(75% standard, 25% Yes/No)* | **~1,625** | ~380 | **$0.000068 / click** | **$0.00068 / click** |

---

## 3. Monthly Volume Projections

Assuming a blended average of **~1,625 input tokens per click** and staying within Cloudflare's free tier:

| Usage Scenario | Clicks / Day | Clicks / Month (30d) | Input Tokens / Month | Cost @ **$0.042 / 1M** | Cost @ **$0.42 / 1M** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Light clinic** (~10 req/hr, 8h/day) | 80 | 2,400 | ~3.9M | **~$0.16 / mo** | **~$1.64 / mo** |
| **Moderate clinic** (~50 req/hr, 8h/day) | 400 | 12,000 | ~19.5M | **~$0.82 / mo** | **~$8.19 / mo** |
| **24/7 busy operation** (~50 req/hr, 24h/day) | 1,200 | 36,000 | ~58.5M | **~$2.46 / mo** | **~$24.57 / mo** |
| **High scale** (~5,000 clicks/day) | 5,000 | 150,000 | ~243.8M | **~$10.24 / mo** | **~$102.38 / mo** |

---

## 4. What About the Other Parts of the App?
- **Normal Top Search Bar, KB Cards, Providers, Decision Tree:** **$0.00** (runs locally on loaded JSON/D1 data — does not call Jev).
- **Local Browser AI Fallback (`public/js/client-ai.js`):** **$0.00** (only runs in the user's browser if `/api/jewel/decide` is unreachable or unconfigured).
- **Secrets & Billing Safety:** `TYPESAFE_API_KEY` is stored exclusively in Cloudflare Worker secrets (`env.TYPESAFE_API_KEY`) and is never exposed to the browser.

---

## 5. Ways to Reduce Cost Even Further (If Needed Later)
1. **Shorten candidate label cap** from `180` chars to `110` chars in `decideWithJev()` → cuts Stage 1 input tokens by **~25–30%** (~1,100 tokens/click).
2. **Reduce shortlist from `15` to `10`** candidates for departments with clean keyword matches → cuts Stage 1 input tokens by another **~25%**.
3. **Cache identical queries** in Cloudflare KV or Worker memory for 5–10 minutes → repeat questions like `"whats our phone number ?"` cost **$0.00** and respond in `< 20 ms`.
