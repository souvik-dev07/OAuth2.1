import crypto from "node:crypto";
import { isLoopbackHost } from "../../../security/validation/security";

export interface SqsAuditMessage {
  messageId: string;
  receiptHandle: string;
  approximateReceiveCount: number;
  body: {
    eventId: string;
    targetCollection: "auth_events" | "admin_audit";
    doc: Record<string, unknown>;
  };
}

function buildSqsHeaders(queueUrl: string, body: string): Record<string, string> {
  const parsed = new URL(queueUrl);
  const accessKeyId = process.env.AWS_ACCESS_KEY_ID || "";
  const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY || "";
  const sessionToken = process.env.AWS_SESSION_TOKEN || "";

  // Allow unsigned local HTTP requests strictly to loopback test endpoints
  if ((!accessKeyId || !secretAccessKey) && isLoopbackHost(parsed.hostname)) {
    return { "Content-Type": "application/x-www-form-urlencoded" };
  }
  if (!accessKeyId || !secretAccessKey) {
    throw new Error("AWS credentials required for non-loopback AUDIT_QUEUE_URL");
  }

  const region = process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || parsed.hostname.split(".")[1] || "ap-south-1";
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const hmac = (k: Buffer | string, d: string) => crypto.createHmac("sha256", k).update(d, "utf8").digest();
  const sha256Hex = (d: string) => crypto.createHash("sha256").update(d, "utf8").digest("hex");

  const canonicalHeaders =
    `content-type:application/x-www-form-urlencoded\nhost:${parsed.host}\nx-amz-date:${amzDate}\n` +
    (sessionToken ? `x-amz-security-token:${sessionToken}\n` : "");
  const signedHeaders = sessionToken ? "content-type;host;x-amz-date;x-amz-security-token" : "content-type;host;x-amz-date";
  const canonicalReq = `POST\n${parsed.pathname || "/"}\n\n${canonicalHeaders}\n${signedHeaders}\n${sha256Hex(body)}`;
  const scope = `${dateStamp}/${region}/sqs/aws4_request`;
  const sts = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${sha256Hex(canonicalReq)}`;
  const sigKey = hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, dateStamp), region), "sqs"), "aws4_request");
  const sig = crypto.createHmac("sha256", sigKey).update(sts, "utf8").digest("hex");

  return {
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Amz-Date": amzDate,
    ...(sessionToken ? { "X-Amz-Security-Token": sessionToken } : {}),
    Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${sig}`,
  };
}

export async function publishAuditToSqs(
  queueUrl: string,
  payload: { eventId: string; targetCollection: "auth_events" | "admin_audit"; doc: Record<string, unknown> }
): Promise<boolean> {
  if (!queueUrl) return false;
  try {
    const body = new URLSearchParams({
      Action: "SendMessage",
      MessageBody: JSON.stringify(payload),
      Version: "2012-11-05",
    }).toString();
    const headers = buildSqsHeaders(queueUrl, body);
    const res = await fetch(queueUrl, {
      method: "POST",
      headers,
      body,
      signal: AbortSignal.timeout(1500),
    });
    return res.ok;
  } catch {
    return false;
  }
}

function extractXmlTag(xml: string, tag: string): string {
  const m = new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`).exec(xml);
  return m ? m[1] : "";
}

function decodeXml(str: string): string {
  return str
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

export async function receiveAuditSqsMessages(
  queueUrl: string,
  maxMessages = 10,
  visibilityTimeoutSec = 30
): Promise<SqsAuditMessage[]> {
  const body = new URLSearchParams({
    Action: "ReceiveMessage",
    MaxNumberOfMessages: String(Math.max(1, Math.min(maxMessages, 10))),
    VisibilityTimeout: String(visibilityTimeoutSec),
    AttributeName: "ApproximateReceiveCount",
    Version: "2012-11-05",
  }).toString();
  const headers = buildSqsHeaders(queueUrl, body);
  const res = await fetch(queueUrl, { method: "POST", headers, body, signal: AbortSignal.timeout(3000) });
  if (!res.ok) throw new Error(`SQS ReceiveMessage failed: ${res.status}`);
  const xml = await res.text();

  const messages: SqsAuditMessage[] = [];
  const msgRegex = /<Message>([\s\S]*?)<\/Message>/g;
  let match: RegExpExecArray | null;
  while ((match = msgRegex.exec(xml)) !== null) {
    const block = match[1];
    const messageId = extractXmlTag(block, "MessageId");
    const receiptHandle = decodeXml(extractXmlTag(block, "ReceiptHandle"));
    const rawBody = decodeXml(extractXmlTag(block, "Body"));
    const countMatch = /<Name>ApproximateReceiveCount<\/Name>\s*<Value>(\d+)<\/Value>/.exec(block);
    const approximateReceiveCount = countMatch ? Number(countMatch[1]) : 1;
    try {
      const parsedBody = JSON.parse(rawBody);
      if (parsedBody && typeof parsedBody.eventId === "string" && parsedBody.doc) {
        messages.push({ messageId, receiptHandle, approximateReceiveCount, body: parsedBody });
      }
    } catch {
      // Ignore malformed SQS body
    }
  }
  return messages;
}

export async function deleteAuditSqsMessage(queueUrl: string, receiptHandle: string): Promise<void> {
  const body = new URLSearchParams({
    Action: "DeleteMessage",
    ReceiptHandle: receiptHandle,
    Version: "2012-11-05",
  }).toString();
  const headers = buildSqsHeaders(queueUrl, body);
  const res = await fetch(queueUrl, { method: "POST", headers, body, signal: AbortSignal.timeout(1500) });
  if (!res.ok) throw new Error(`SQS DeleteMessage failed: ${res.status}`);
}
