import crypto from "node:crypto";

function hmac(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest();
}

function sha256Hex(data: string): string {
  return crypto.createHash("sha256").update(data, "utf8").digest("hex");
}

/**
 * Publishes an optional SQS wake-up notification ({ jobId }) using Node crypto SigV4
 * so the API bundle stays free of @aws-sdk/client-sqs and zero AWS calls happen in self-hosted mode.
 * If SQS publish fails, the durable MongoDB mail_outbox job remains queued for reconciliation.
 */
export async function notifyMailQueueIfConfigured(jobId: string): Promise<boolean> {
  const queueUrl = (process.env.MAIL_QUEUE_URL || "").trim();
  if (!queueUrl) return false;

  const accessKeyId = process.env.AWS_ACCESS_KEY_ID || "";
  const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY || "";
  const sessionToken = process.env.AWS_SESSION_TOKEN || "";
  if (!accessKeyId || !secretAccessKey) return false;

  let parsed: URL;
  try {
    parsed = new URL(queueUrl);
  } catch {
    return false;
  }

  const region = process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || parsed.hostname.split(".")[1] || "ap-south-1";
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const service = "sqs";

  const body = new URLSearchParams({
    Action: "SendMessage",
    MessageBody: JSON.stringify({ jobId }),
    Version: "2012-11-05",
  }).toString();

  const payloadHash = sha256Hex(body);
  const canonicalHeaders =
    `content-type:application/x-www-form-urlencoded\n` +
    `host:${parsed.host}\n` +
    `x-amz-date:${amzDate}\n` +
    (sessionToken ? `x-amz-security-token:${sessionToken}\n` : "");
  const signedHeaders = sessionToken
    ? "content-type;host;x-amz-date;x-amz-security-token"
    : "content-type;host;x-amz-date";

  const canonicalRequest = `POST\n${parsed.pathname || "/"}\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${credentialScope}\n${sha256Hex(canonicalRequest)}`;

  const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  const kSigning = hmac(kService, "aws4_request");
  const signature = crypto.createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");
  const authHeader = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  try {
    const res = await fetch(queueUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Amz-Date": amzDate,
        ...(sessionToken ? { "X-Amz-Security-Token": sessionToken } : {}),
        Authorization: authHeader,
      },
      body,
      signal: AbortSignal.timeout(1500),
    });
    return res.ok;
  } catch {
    return false;
  }
}
