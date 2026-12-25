import { MongoClient } from "mongodb";
import { config } from "../src/config";

function classifyValue(raw: unknown): {
  storageType: string;
  parseLayers: number;
  parsedType: string;
  alg?: unknown;
  keyRefPrefix?: string;
  missingFields: string[];
} {
  const storageType = raw === null ? "null" : Array.isArray(raw) ? "array" : typeof raw;
  let cur: any = raw;
  let parseLayers = 0;
  while (typeof cur === "string" && parseLayers < 3) {
    try {
      cur = JSON.parse(cur);
      parseLayers += 1;
    } catch {
      break;
    }
  }
  const parsedType = cur === null ? "null" : Array.isArray(cur) ? "array" : typeof cur;
  const required = ["alg", "keyRef", "wrappedKey", "nonce", "tag", "ciphertext", "schemaVersion", "keyVersion"];
  const missingFields =
    parsedType === "object" && cur
      ? required.filter((k) => cur[k] === undefined || cur[k] === null || (k !== "ciphertext" && cur[k] === ""))
      : required;
  const keyRef = parsedType === "object" && typeof cur?.keyRef === "string" ? cur.keyRef : "";
  const keyRefPrefix = keyRef ? `${keyRef.split(":").slice(0, 2).join(":")}:` : undefined;
  return {
    storageType,
    parseLayers,
    parsedType,
    alg: parsedType === "object" ? cur?.alg : undefined,
    keyRefPrefix,
    missingFields,
  };
}

async function main() {
  const client = new MongoClient(config.mongo.uri, { serverSelectionTimeoutMS: 5000, connectTimeoutMS: 5000 });
  const tConnect = Date.now();
  await client.connect();
  const connectMs = Date.now() - tConnect;
  const db = client.db();

  const warmSamples: number[] = [];
  for (let i = 0; i < 5; i++) {
    const tPing = Date.now();
    await db.command({ ping: 1 });
    warmSamples.push(Date.now() - tPing);
  }
  warmSamples.sort((a, b) => a - b);
  const warmP50 = warmSamples[Math.floor(warmSamples.length / 2)];
  const warmMax = warmSamples[warmSamples.length - 1];

  const docs = await db
    .collection("identity_profiles")
    .find(
      { $or: [{ nameEnvelope: { $exists: true, $ne: null } }, { emailEnvelope: { $exists: true, $ne: null } }, { keyRef: { $exists: true, $ne: null } }] },
      { projection: { userId: 1, keyRef: 1, nameEnvelope: 1, emailEnvelope: 1 } },
    )
    .limit(50)
    .toArray();

  console.log(`\nRedacted Protected Profile Diagnostic (cold_connect=${connectMs}ms, warm_ping_p50=${warmP50}ms, warm_ping_max=${warmMax}ms, sampled=${docs.length})\n`);
  for (let i = 0; i < docs.length; i++) {
    const d = docs[i];
    const nameInfo = classifyValue(d.nameEnvelope);
    const emailInfo = classifyValue(d.emailEnvelope);
    const valid = nameInfo.missingFields.length === 0 && nameInfo.alg === "AES-256-GCM" && emailInfo.missingFields.length === 0 && emailInfo.alg === "AES-256-GCM";
    console.log(
      `[#${i + 1}] valid=${valid} name={type:${nameInfo.storageType},layers:${nameInfo.parseLayers},alg:${nameInfo.alg},prefix:${nameInfo.keyRefPrefix || "none"},missing:[${nameInfo.missingFields.join(",")}]} email={type:${emailInfo.storageType},layers:${emailInfo.parseLayers},alg:${emailInfo.alg},prefix:${emailInfo.keyRefPrefix || "none"},missing:[${emailInfo.missingFields.join(",")}]}`,
    );
  }
  await client.close();
}

void main().catch((err) => {
  console.error("[diagnose] error:", err?.code || err?.message || "unknown");
  process.exit(1);
});
