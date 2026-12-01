import fs from "fs";
import path from "path";

const WORKER_URL = (process.env.WORKER_URL || process.env.CF_WORKER_URL || "https://aizer-health-kb.aizer-im-kb.workers.dev").replace(/\/+$/, "");
const API_KEY = process.env.WORKER_API_KEY || process.env.INGEST_SECRET || "";

const DEPT_FILES = {
  "Internal Medicine": "internal_medicine_kb.json",
  "Acute Care": "acute_care_kb.json",
  "Behavioral Health": "behavioral_health_kb.json",
  "Pediatrics": "pediatrics_kb.json",
  "Podiatry": "podiatry_kb.json",
  "Vision": "vision_kb.json",
  "Women's Health": "womens_health_kb.json",
};

const headers = {};
if (API_KEY) headers["Authorization"] = `Bearer ${API_KEY}`;

const res = await fetch(`${WORKER_URL}/kb`, { headers });
if (!res.ok) {
  console.error(`Failed to fetch /kb from ${WORKER_URL}: ${res.status} ${await res.text()}`);
  process.exit(1);
}

const data = await res.json();
const items = Array.isArray(data.items) ? data.items : [];
if (!items.length) {
  console.error("Received 0 KB items from Cloudflare; aborting to avoid wiping local files.");
  process.exit(1);
}

const grouped = {};
for (const file of Object.values(DEPT_FILES)) {
  grouped[file] = [];
}

for (const item of items) {
  const dept = item.department || "Internal Medicine";
  const fileName = DEPT_FILES[dept] || `${dept.toLowerCase().replace(/[^a-z0-9]+/g, "_")}_kb.json`;
  if (!grouped[fileName]) grouped[fileName] = [];
  grouped[fileName].push({
    id: item.id,
    department: dept,
    category: item.category,
    entity: item.entity,
    keywords: Array.isArray(item.keywords) ? item.keywords : [],
    content: item.content,
    rules: item.rules && typeof item.rules === "object" ? item.rules : {},
  });
}

const dataDir = "./data";
for (const [fileName, list] of Object.entries(grouped)) {
  if (!list.length) continue;
  const outPath = path.join(dataDir, fileName);
  fs.writeFileSync(outPath, JSON.stringify(list, null, 2) + "\n", "utf8");
  console.log(`Synced ${list.length} items -> ${outPath}`);
}

console.log(`Done! Total synced from Cloudflare D1: ${items.length} items.`);
