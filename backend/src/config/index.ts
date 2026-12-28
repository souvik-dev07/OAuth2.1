import { getEnv } from './env'

const parsedEnv = getEnv()

export const config = {
    get env() {
        return process.env.NODE_ENV || parsedEnv.NODE_ENV
    },

    get port() {
        return Number(process.env.PORT) || parsedEnv.PORT
    },

    mongo: {
        get uri() {
            return process.env.MONGO_URI || parsedEnv.MONGO_URI
        },
        get maxPoolSize(): number {
            const raw = process.env.MONGO_MAX_POOL_SIZE;
            if (raw !== undefined) {
                const n = Number(raw);
                if (!Number.isInteger(n) || n < 1 || n > 100) {
                    throw new Error(`Invalid MONGO_MAX_POOL_SIZE: "${raw}" (must be integer 1..100)`);
                }
                return n;
            }
            if (parsedEnv.MONGO_MAX_POOL_SIZE !== undefined) return parsedEnv.MONGO_MAX_POOL_SIZE;
            return process.env.AWS_LAMBDA_FUNCTION_NAME ? 2 : 10;
        },
        get minPoolSize(): number {
            const raw = process.env.MONGO_MIN_POOL_SIZE;
            const val = raw !== undefined ? Number(raw) : (parsedEnv.MONGO_MIN_POOL_SIZE ?? (process.env.AWS_LAMBDA_FUNCTION_NAME ? 0 : 1));
            if (!Number.isInteger(val) || val < 0 || val > this.maxPoolSize) {
                throw new Error(`Invalid MONGO_MIN_POOL_SIZE: "${val}" (must be 0..${this.maxPoolSize})`);
            }
            return val;
        },
        get serverSelectionTimeoutMS(): number {
            return Number(process.env.MONGO_SERVER_SELECTION_TIMEOUT_MS) || parsedEnv.MONGO_SERVER_SELECTION_TIMEOUT_MS;
        },
        get socketTimeoutMS(): number {
            return Number(process.env.MONGO_SOCKET_TIMEOUT_MS) || parsedEnv.MONGO_SOCKET_TIMEOUT_MS;
        },
        get maxIdleTimeMS(): number {
            const raw = process.env.MONGO_MAX_IDLE_TIME_MS;
            if (raw !== undefined) return Number(raw);
            if (parsedEnv.MONGO_MAX_IDLE_TIME_MS !== undefined) return parsedEnv.MONGO_MAX_IDLE_TIME_MS;
            return process.env.AWS_LAMBDA_FUNCTION_NAME ? 10000 : 60000;
        },
        get lambdaReservedConcurrency(): number | undefined {
            const raw = process.env.LAMBDA_RESERVED_CONCURRENCY;
            return raw !== undefined ? Number(raw) : parsedEnv.LAMBDA_RESERVED_CONCURRENCY;
        },
        get connectionBudgetLimit(): number | undefined {
            const raw = process.env.MONGO_CONNECTION_BUDGET_LIMIT;
            return raw !== undefined ? Number(raw) : parsedEnv.MONGO_CONNECTION_BUDGET_LIMIT;
        },
    },

    redis: {
        get provider(): 'auto' | 'upstash' | 'tcp' | 'disabled' {
            const raw = process.env.REDIS_PROVIDER || (parsedEnv as any).REDIS_PROVIDER || 'auto';
            if (raw === 'upstash' || raw === 'tcp' || raw === 'disabled' || raw === 'auto') return raw;
            throw new Error(`Invalid REDIS_PROVIDER: "${raw}"`);
        },
        get tcpUrl(): string | undefined {
            if (process.env.NODE_ENV === "test" && !process.env.ALLOW_TEST_REDIS) {
                return process.env.TEST_REDIS_TCP_URL || undefined;
            }
            const candidate =
                process.env.REDIS_TCP_URL ||
                (process.env.REDIS_URL && /^rediss?:\/\//i.test(process.env.REDIS_URL) ? process.env.REDIS_URL : undefined) ||
                (process.env.NODE_ENV !== "test"
                    ? (parsedEnv as any).REDIS_TCP_URL ||
                      (parsedEnv.REDIS_URL && /^rediss?:\/\//i.test(parsedEnv.REDIS_URL) ? parsedEnv.REDIS_URL : undefined)
                    : undefined);
            return candidate || undefined;
        },
        get url() {
            if (process.env.NODE_ENV === "test" && !process.env.ALLOW_TEST_REDIS) {
                return process.env.TEST_REDIS_URL || undefined;
            }
            return (
                process.env.UPSTASH_REDIS_REST_URL ||
                (process.env.REDIS_URL && /^https?:\/\//i.test(process.env.REDIS_URL) ? process.env.REDIS_URL : undefined) ||
                (process.env.NODE_ENV !== "test"
                    ? parsedEnv.UPSTASH_REDIS_REST_URL ||
                      (parsedEnv.REDIS_URL && /^https?:\/\//i.test(parsedEnv.REDIS_URL) ? parsedEnv.REDIS_URL : undefined)
                    : undefined)
            );
        },
        get token() {
            if (process.env.NODE_ENV === "test" && !process.env.ALLOW_TEST_REDIS) {
                return process.env.TEST_REDIS_TOKEN || undefined;
            }
            return (
                process.env.UPSTASH_REDIS_REST_TOKEN ||
                process.env.UPSTASH_REDIS_API_KEY ||
                process.env.REDIS_TOKEN ||
                (process.env.NODE_ENV !== "test"
                    ? parsedEnv.UPSTASH_REDIS_REST_TOKEN || (parsedEnv as any).UPSTASH_REDIS_API_KEY || parsedEnv.REDIS_TOKEN
                    : undefined)
            );
        },
        get activeProvider(): 'upstash' | 'tcp' | 'disabled' {
            const p = this.provider;
            if (p === 'disabled') return 'disabled';
            if (p === 'upstash') return this.url && this.token ? 'upstash' : 'disabled';
            if (p === 'tcp') return this.tcpUrl ? 'tcp' : 'disabled';
            if (this.url && this.token) return 'upstash';
            if (this.tcpUrl) return 'tcp';
            return 'disabled';
        },
        get enabled(): boolean {
            return this.activeProvider !== 'disabled';
        },
        get keyPrefix(): string {
            return process.env.REDIS_KEY_PREFIX || parsedEnv.REDIS_KEY_PREFIX || 'swyra'
        },
    },

    auth: {
        get secret() {
            return process.env.BETTER_AUTH_SECRET || parsedEnv.BETTER_AUTH_SECRET
        },
        get baseURL() {
            return process.env.BETTER_AUTH_URL || parsedEnv.BETTER_AUTH_URL
        },
        get publicSignupEnabled() {
            return (process.env.AUTH_PUBLIC_SIGNUP_ENABLED || parsedEnv.AUTH_PUBLIC_SIGNUP_ENABLED) === 'true'
        },
        get emailVerificationEnabled() {
            return (process.env.AUTH_EMAIL_VERIFICATION_ENABLED || parsedEnv.AUTH_EMAIL_VERIFICATION_ENABLED) === 'true'
        },
        get emailVerificationRolloutMode() {
            return (process.env.AUTH_EMAIL_VERIFICATION_ROLLOUT_MODE || (parsedEnv as any).AUTH_EMAIL_VERIFICATION_ROLLOUT_MODE || 'enforce_all') as 'enforce_new' | 'enforce_all'
        },
        get emailVerificationEnforcedAfter() {
            return process.env.AUTH_EMAIL_VERIFICATION_ENFORCED_AFTER || (parsedEnv as any).AUTH_EMAIL_VERIFICATION_ENFORCED_AFTER
        },
    },

    get emailDeliveryWebhookUrl() {
        return process.env.EMAIL_DELIVERY_WEBHOOK_URL || (parsedEnv as any).EMAIL_DELIVERY_WEBHOOK_URL
    },

    google: {
        get enabled(): boolean {
            return Boolean(this.clientId && this.clientSecret);
        },
        get clientId(): string | undefined {
            return (process.env.GOOGLE_CLIENT_ID || parsedEnv.GOOGLE_CLIENT_ID || '').trim() || undefined;
        },
        get clientSecret(): string | undefined {
            return (process.env.GOOGLE_CLIENT_SECRET || parsedEnv.GOOGLE_CLIENT_SECRET || '').trim() || undefined;
        },
    },

    get frontendUrl() {
        return process.env.FRONTEND_URL || parsedEnv.FRONTEND_URL
    },

    get trustedProxyCidrs() {
        const raw = process.env.TRUSTED_PROXY_CIDRS ?? parsedEnv.TRUSTED_PROXY_CIDRS ?? ''
        return raw
            .split(',')
            .map((value) => value.trim())
            .filter(Boolean)
    },

    get trustedIngressMode(): 'auto' | 'direct' | 'aws_http_api' | 'cloudflare' | 'reverse_proxy' {
        const raw = (process.env.TRUSTED_INGRESS_MODE ?? (parsedEnv as any).TRUSTED_INGRESS_MODE ?? 'auto').trim();
        if (raw === 'auto' || raw === 'direct' || raw === 'aws_http_api' || raw === 'cloudflare' || raw === 'reverse_proxy') {
            return raw;
        }
        throw new Error(`Invalid TRUSTED_INGRESS_MODE: "${raw}"`);
    },

    get internalGatewaySecret(): string | undefined {
        const secret = process.env.INTERNAL_GATEWAY_SECRET !== undefined
            ? process.env.INTERNAL_GATEWAY_SECRET
            : parsedEnv.INTERNAL_GATEWAY_SECRET
        if (this.env === 'production' && (!secret || secret.trim().length < 32)) {
            const reason = !secret
                ? 'Missing or empty INTERNAL_GATEWAY_SECRET'
                : `INTERNAL_GATEWAY_SECRET length (${secret.trim().length}) is under required minimum of 32 characters`
            console.error(`[CONFIG_ERROR] ${reason}. Production deployments require a 32+ character internal gateway secret.`)
            throw new Error('INTERNAL_GATEWAY_SECRET must be explicitly configured in production (minimum 32 characters)')
        }
        return secret
    },

    get allowDevClientsInProduction(): boolean {
        const val = process.env.ALLOW_DEV_CLIENTS_IN_PRODUCTION ?? parsedEnv.ALLOW_DEV_CLIENTS_IN_PRODUCTION ?? 'false'
        return val === 'true'
    },

    get deploymentEnvironment(): string {
        return process.env.DEPLOYMENT_ENVIRONMENT || (parsedEnv as any).DEPLOYMENT_ENVIRONMENT || 'production';
    },

    webauthn: {
        get rpId(): string {
            const explicit = (process.env.WEBAUTHN_RP_ID ?? (parsedEnv as any).WEBAUTHN_RP_ID ?? '').trim();
            if (explicit) return explicit;
            return new URL(config.frontendUrl).hostname;
        },
        get allowedOrigins(): string[] {
            const out = new Set<string>();
            if (config.frontendUrl) {
                try {
                    out.add(new URL(config.frontendUrl).origin);
                } catch {
                    // ignore
                }
            }
            const raw = process.env.WEBAUTHN_ALLOWED_ORIGINS ?? (parsedEnv as any).WEBAUTHN_ALLOWED_ORIGINS ?? '';
            for (const item of raw.split(',').map((v: string) => v.trim()).filter(Boolean)) {
                try {
                    out.add(new URL(item).origin);
                } catch {
                    // ignore invalid
                }
            }
            return Array.from(out);
        },
    },

    get openAppMembershipBypassEnabled(): boolean {
        const val = process.env.OPEN_APP_MEMBERSHIP_BYPASS_ENABLED ?? (parsedEnv as any).OPEN_APP_MEMBERSHIP_BYPASS_ENABLED ?? 'false';
        if (val === 'true') return true;
        if (val === 'false') return false;
        throw new Error(`Invalid OPEN_APP_MEMBERSHIP_BYPASS_ENABLED value: "${val}". Expected "true" or "false".`);
    },

    identity: {
        get registrationMode(): 'disabled' | 'verified' {
            const val = process.env.IDENTITY_REGISTRATION_MODE ?? (parsedEnv as any).IDENTITY_REGISTRATION_MODE ?? 'disabled';
            if (val === 'disabled' || val === 'verified') return val;
            throw new Error(`Invalid IDENTITY_REGISTRATION_MODE value: "${val}". Expected "disabled" or "verified".`);
        },
        get otpTtlSeconds(): number {
            return Number(process.env.IDENTITY_OTP_TTL_SECONDS) || (parsedEnv as any).IDENTITY_OTP_TTL_SECONDS || 300;
        },
        get otpMaxAttempts(): number {
            return Number(process.env.IDENTITY_OTP_MAX_ATTEMPTS) || (parsedEnv as any).IDENTITY_OTP_MAX_ATTEMPTS || 5;
        },
        get intentTtlSeconds(): number {
            return Number(process.env.IDENTITY_INTENT_TTL_SECONDS) || (parsedEnv as any).IDENTITY_INTENT_TTL_SECONDS || 1800;
        },
        get proofTtlSeconds(): number {
            return Number(process.env.IDENTITY_PROOF_TTL_SECONDS) || (parsedEnv as any).IDENTITY_PROOF_TTL_SECONDS || 600;
        },
        get mailResendSeconds(): number {
            return Number(process.env.IDENTITY_MAIL_RESEND_SECONDS) || (parsedEnv as any).IDENTITY_MAIL_RESEND_SECONDS || 60;
        },
        get globalMailDailyBudget(): number {
            return Number(process.env.IDENTITY_GLOBAL_MAIL_DAILY_BUDGET) || (parsedEnv as any).IDENTITY_GLOBAL_MAIL_DAILY_BUDGET || 1000;
        },
        get otpVerifierKeyRef(): string {
            return process.env.IDENTITY_OTP_VERIFIER_KEY_REF || (parsedEnv as any).IDENTITY_OTP_VERIFIER_KEY_REF || `${config.auth.secret}-otp-verifier`;
        },
        get lookupKeyRef(): string {
            return process.env.IDENTITY_LOOKUP_KEY_REF || (parsedEnv as any).IDENTITY_LOOKUP_KEY_REF || `${config.auth.secret}-lookup`;
        },
        get mailPayloadKeyRef(): string {
            return process.env.IDENTITY_MAIL_PAYLOAD_KEY_REF || (parsedEnv as any).IDENTITY_MAIL_PAYLOAD_KEY_REF || `${config.auth.secret}-mail-payload`;
        },
        get mailWebhookKeyRef(): string {
            return process.env.IDENTITY_MAIL_WEBHOOK_KEY_REF || (parsedEnv as any).IDENTITY_MAIL_WEBHOOK_KEY_REF || `${config.auth.secret}-mail-webhook`;
        },
        get mailTransport(): string {
            return (process.env.IDENTITY_MAIL_TRANSPORT || (parsedEnv as any).IDENTITY_MAIL_TRANSPORT || 'test_sink').trim().toLowerCase();
        },
        get resendApiKey(): string | undefined {
            return process.env.RESEND_API_KEY || (parsedEnv as any).RESEND_API_KEY || undefined;
        },
        get resendApiUrl(): string {
            return process.env.RESEND_API_URL || (parsedEnv as any).RESEND_API_URL || 'https://api.resend.com/emails';
        },
        get mailFrom(): string {
            return process.env.IDENTITY_MAIL_FROM || (parsedEnv as any).IDENTITY_MAIL_FROM || 'no-reply@swyra.local';
        },
        get mailTestSinkUrl(): string | undefined {
            return process.env.IDENTITY_MAIL_TEST_SINK_URL || (parsedEnv as any).IDENTITY_MAIL_TEST_SINK_URL || undefined;
        },
        get mailProviderUrl(): string | undefined {
            return process.env.IDENTITY_MAIL_PROVIDER_URL || (parsedEnv as any).IDENTITY_MAIL_PROVIDER_URL || undefined;
        },
        get passwordScreeningOutagePolicy(): 'fail_open_audited' | 'fail_closed' {
            const val = process.env.PASSWORD_SCREENING_OUTAGE_POLICY || (parsedEnv as any).PASSWORD_SCREENING_OUTAGE_POLICY || 'fail_open_audited';
            return val === 'fail_closed' ? 'fail_closed' : 'fail_open_audited';
        },
        get smtp() {
            const host = (process.env.SMTP_HOST || (parsedEnv as any).SMTP_HOST || '').trim();
            const portRaw = Number(process.env.SMTP_PORT ?? (parsedEnv as any).SMTP_PORT);
            const port = Number.isFinite(portRaw) && portRaw > 0 ? portRaw : 587;
            const secureEnv = process.env.SMTP_SECURE ?? (parsedEnv as any).SMTP_SECURE;
            const secure = port === 465 ? true : port === 587 ? false : secureEnv === 'true';
            const user = (process.env.SMTP_USER || (parsedEnv as any).SMTP_USER || '').trim();
            const pass = process.env.SMTP_PASS || (parsedEnv as any).SMTP_PASS || '';
            return { host, port, secure, user, pass };
        },
        get deletionReconcileEnabled(): boolean {
            const val = process.env.IDENTITY_DELETION_RECONCILE_ENABLED ?? (parsedEnv as any).IDENTITY_DELETION_RECONCILE_ENABLED ?? 'true';
            return val !== 'false';
        },
        get deletionReconcileIntervalMs(): number {
            return Math.max(1000, Number(process.env.IDENTITY_DELETION_RECONCILE_INTERVAL_MS) || (parsedEnv as any).IDENTITY_DELETION_RECONCILE_INTERVAL_MS || 30_000);
        },
        get accountKeyProvider(): 'auto' | 'builtin' | 'openbao' | 'aws_kms' | 'in_memory' | 'disabled' {
            const val = (process.env.ACCOUNT_KEY_PROVIDER || (parsedEnv as any).ACCOUNT_KEY_PROVIDER || 'auto').trim();
            if (val === 'builtin' || val === 'openbao' || val === 'aws_kms' || val === 'in_memory' || val === 'disabled' || val === 'auto') return val;
            throw new Error(`Invalid ACCOUNT_KEY_PROVIDER: "${val}"`);
        },
        get accountKeyMasterSecret(): string | undefined {
            return (process.env.ACCOUNT_KEY_MASTER_SECRET || (parsedEnv as any).ACCOUNT_KEY_MASTER_SECRET || '').trim() || undefined;
        },
        get openbao() {
            return {
                addr: (process.env.OPENBAO_ADDR || (parsedEnv as any).OPENBAO_ADDR || '').trim() || undefined,
                token: (process.env.OPENBAO_TOKEN || (parsedEnv as any).OPENBAO_TOKEN || '').trim() || undefined,
                transitMount: (process.env.OPENBAO_TRANSIT_MOUNT || (parsedEnv as any).OPENBAO_TRANSIT_MOUNT || 'transit').trim(),
                kvMount: (process.env.OPENBAO_KV_MOUNT || (parsedEnv as any).OPENBAO_KV_MOUNT || 'secret').trim(),
                namespace: (process.env.OPENBAO_NAMESPACE || (parsedEnv as any).OPENBAO_NAMESPACE || '').trim() || undefined,
            };
        },
        get awsKmsKeyId(): string | undefined {
            return (process.env.AWS_KMS_KEY_ID || (parsedEnv as any).AWS_KMS_KEY_ID || '').trim() || undefined;
        },
        get passwordScreeningProvider(): string {
            return (process.env.PASSWORD_SCREENING_PROVIDER || (parsedEnv as any).PASSWORD_SCREENING_PROVIDER || 'hibp').trim();
        },
        get passwordScreeningEndpoint(): string | undefined {
            return (process.env.PASSWORD_SCREENING_ENDPOINT || (parsedEnv as any).PASSWORD_SCREENING_ENDPOINT || '').trim() || undefined;
        },
        get passwordScreeningApiKey(): string | undefined {
            return (process.env.PASSWORD_SCREENING_API_KEY || (parsedEnv as any).PASSWORD_SCREENING_API_KEY || '').trim() || undefined;
        },
        get passwordScreeningDatasetPath(): string | undefined {
            return (process.env.PASSWORD_SCREENING_DATASET_PATH || (parsedEnv as any).PASSWORD_SCREENING_DATASET_PATH || '').trim() || undefined;
        },
        get passwordScreeningTimeoutMs(): number {
            return Math.max(100, Number(process.env.PASSWORD_SCREENING_TIMEOUT_MS) || (parsedEnv as any).PASSWORD_SCREENING_TIMEOUT_MS || 2000);
        },
    },
}
