import { z } from 'zod'
import { isValidCidr } from '../security/validation/ip-provenance'

export const envSchema = z.object({
    NODE_ENV: z.enum([
        'development',
        'production',
        'test',
    ]),
    SWYRA_PROCESS_ROLE: z.enum(['all', 'api', 'worker']).default('all'),

    PORT: z.coerce.number().default(3000),

    MONGO_URI: z.url(),
    MONGO_MAX_POOL_SIZE: z.coerce.number().int().min(1).max(100).optional(),
    MONGO_MIN_POOL_SIZE: z.coerce.number().int().min(0).max(50).optional(),
    MONGO_SERVER_SELECTION_TIMEOUT_MS: z.coerce.number().int().positive().default(10000),
    MONGO_SOCKET_TIMEOUT_MS: z.coerce.number().int().positive().default(30000),
    MONGO_MAX_IDLE_TIME_MS: z.coerce.number().int().positive().optional(),
    LAMBDA_RESERVED_CONCURRENCY: z.coerce.number().int().positive().optional(),
    MONGO_CONNECTION_BUDGET_LIMIT: z.coerce.number().int().positive().optional(),
    AUDIT_ASYNC_MODE: z.enum(['true', 'false']).default('false'),
    AUDIT_ARCHIVE_ENABLED: z.enum(['true', 'false']).default('false'),
    AUDIT_TELEMETRY_MODE: z.enum(['sync', 'async_mongo', 'direct_archive', 'stdout_fast']).default('sync'),
    AUDIT_HOT_RETENTION_DAYS: z.coerce.number().int().min(1).max(365).optional(),
    AUDIT_COLD_RETENTION_DAYS: z.coerce.number().int().min(1).max(3650).optional(),
    AUDIT_ARCHIVE_DIR: z.string().optional(),
    AUDIT_QUEUE_URL: z.string().optional(),
    AUDIT_S3_ENDPOINT: z.string().optional(),
    AUDIT_S3_BUCKET: z.string().optional(),
    AUDIT_S3_REGION: z.string().optional(),
    AUDIT_FALLBACK_WAL_PATH: z.string().optional(),

    BETTER_AUTH_SECRET: z.string().min(32),
    BETTER_AUTH_URL: z.string(),

    GOOGLE_CLIENT_ID: z.string().optional(),
    GOOGLE_CLIENT_SECRET: z.string().optional(),
    FRONTEND_URL: z.string(),
    TRUSTED_PROXY_CIDRS: z.string().default(''),
    TRUSTED_INGRESS_MODE: z.enum(['auto', 'direct', 'aws_http_api', 'cloudflare', 'reverse_proxy']).default('auto'),
    AUTH_PUBLIC_SIGNUP_ENABLED: z.string().default('true'),
    AUTH_EMAIL_VERIFICATION_ENABLED: z.string().default('false'),
    AUTH_EMAIL_VERIFICATION_ROLLOUT_MODE: z.enum(['enforce_new', 'enforce_all']).optional(),
    AUTH_EMAIL_VERIFICATION_ENFORCED_AFTER: z.string().optional(),
    EMAIL_DELIVERY_WEBHOOK_URL: z.string().optional(),

    UPSTASH_REDIS_REST_URL: z.string().optional(),
    UPSTASH_REDIS_REST_TOKEN: z.string().optional(),
    UPSTASH_REDIS_API_KEY: z.string().optional(),
    REDIS_PROVIDER: z.enum(['auto', 'upstash', 'tcp', 'disabled']).default('auto'),
    REDIS_TCP_URL: z.string().optional(),
    REDIS_URL: z.string().optional(),
    REDIS_TOKEN: z.string().optional(),
    REDIS_KEY_PREFIX: z.string().regex(/^[a-zA-Z0-9_-]+$/).default('swyra'),

    // Optional internal gateway secret for protecting private management endpoints from direct external invoke
    INTERNAL_GATEWAY_SECRET: z.string().min(32).optional(),

    // In production, whether development OAuth clients with loopback URIs are permitted (defaults to false)
    ALLOW_DEV_CLIENTS_IN_PRODUCTION: z.string().default('false'),
    DEPLOYMENT_ENVIRONMENT: z.enum(['production', 'development-cloud', 'development', 'test']).default('production'),
    WEBAUTHN_RP_ID: z.string().optional(),
    WEBAUTHN_ALLOWED_ORIGINS: z.string().optional(),

    // When true, eligible authenticated users authorize open apps without ambient user_app_registrations writes
    OPEN_APP_MEMBERSHIP_BYPASS_ENABLED: z.enum(['true', 'false']).default('false'),

    // V2 P2a pre-account verified registration & mail delivery settings
    IDENTITY_REGISTRATION_MODE: z.enum(['disabled', 'verified']).default('disabled'),
    IDENTITY_OTP_TTL_SECONDS: z.coerce.number().int().positive().default(300),
    IDENTITY_OTP_MAX_ATTEMPTS: z.coerce.number().int().positive().default(5),
    IDENTITY_INTENT_TTL_SECONDS: z.coerce.number().int().positive().default(1800),
    IDENTITY_PROOF_TTL_SECONDS: z.coerce.number().int().positive().default(600),
    IDENTITY_MAIL_RESEND_SECONDS: z.coerce.number().int().positive().default(60),
    IDENTITY_OTP_VERIFIER_KEY_REF: z.string().optional(),
    IDENTITY_LOOKUP_KEY_REF: z.string().optional(),
    IDENTITY_MAIL_PAYLOAD_KEY_REF: z.string().optional(),
    IDENTITY_MAIL_TRANSPORT: z.string().trim().min(1).regex(/^[a-z0-9_]+$/).default('test_sink'),
    IDENTITY_MAIL_FROM: z.string().optional(),
    IDENTITY_MAIL_WEBHOOK_KEY_REF: z.string().optional(),
    IDENTITY_MAIL_TEST_SINK_URL: z.string().optional(),
    IDENTITY_MAIL_PROVIDER_URL: z.string().optional(),
    RESEND_API_KEY: z.string().optional(),
    RESEND_API_URL: z.string().optional(),
    IDENTITY_GLOBAL_MAIL_DAILY_BUDGET: z.coerce.number().int().positive().default(1000),
    PASSWORD_SCREENING_OUTAGE_POLICY: z.enum(['fail_open_audited', 'fail_closed']).default('fail_open_audited'),
    PASSWORD_SCREENING_PROVIDER: z.string().trim().min(1).regex(/^[a-z0-9_]+$/).default('hibp'),
    PASSWORD_SCREENING_ENDPOINT: z.string().optional(),
    PASSWORD_SCREENING_API_KEY: z.string().optional(),
    PASSWORD_SCREENING_DATASET_PATH: z.string().optional(),
    PASSWORD_SCREENING_TIMEOUT_MS: z.coerce.number().int().positive().default(2000),
    SMTP_HOST: z.string().optional(),
    SMTP_PORT: z.coerce.number().int().positive().optional(),
    SMTP_SECURE: z.enum(['true', 'false']).optional(),
    SMTP_USER: z.string().optional(),
    SMTP_PASS: z.string().optional(),
    ACCOUNT_KEY_PROVIDER: z.enum(['auto', 'builtin', 'openbao', 'aws_kms', 'in_memory', 'disabled']).default('auto'),
    ACCOUNT_KEY_MASTER_SECRET: z.string().min(32).optional(),
    OPENBAO_ADDR: z.string().optional(),
    OPENBAO_TOKEN: z.string().optional(),
    OPENBAO_TRANSIT_MOUNT: z.string().default('transit'),
    OPENBAO_KV_MOUNT: z.string().default('secret'),
    OPENBAO_NAMESPACE: z.string().optional(),
    AWS_KMS_KEY_ID: z.string().optional(),
}).superRefine((data, ctx) => {
    if (data.NODE_ENV === 'production') {
        const allowDevCloudFrontend = data.DEPLOYMENT_ENVIRONMENT === 'development-cloud';
        const validateProductionUrl = (
            val: string,
            fieldName: 'BETTER_AUTH_URL' | 'FRONTEND_URL' | 'RESEND_API_URL' | 'OPENBAO_ADDR',
            allowLoopback = false,
        ) => {
            try {
                const u = new URL(val);
                if (u.protocol !== 'https:') {
                    ctx.addIssue({
                        code: z.ZodIssueCode.custom,
                        message: `${fieldName} must use HTTPS in production`,
                        path: [fieldName],
                    });
                }
                const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
                if (!allowLoopback && (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.endsWith('.localhost'))) {
                    ctx.addIssue({
                        code: z.ZodIssueCode.custom,
                        message: `${fieldName} cannot be a loopback address in production`,
                        path: [fieldName],
                    });
                }
            } catch {
                ctx.addIssue({
                    code: z.ZodIssueCode.custom,
                    message: `${fieldName} must be a valid URL`,
                    path: [fieldName],
                });
            }
        };

        if (data.BETTER_AUTH_URL) validateProductionUrl(data.BETTER_AUTH_URL, 'BETTER_AUTH_URL');
        // Allow HTTPS loopback FRONTEND_URL strictly in isolated development-cloud stacks (mirrors WEBAUTHN_ALLOWED_ORIGINS).
        if (data.FRONTEND_URL) validateProductionUrl(data.FRONTEND_URL, 'FRONTEND_URL', allowDevCloudFrontend);

        if (!data.INTERNAL_GATEWAY_SECRET || data.INTERNAL_GATEWAY_SECRET.trim().length < 32) {
            ctx.addIssue({
                code: z.ZodIssueCode.custom,
                message: 'INTERNAL_GATEWAY_SECRET is required in production and must be at least 32 characters',
                path: ['INTERNAL_GATEWAY_SECRET'],
            });
        }
        if (data.IDENTITY_REGISTRATION_MODE === 'verified') {
            for (const reqKey of [
                'IDENTITY_OTP_VERIFIER_KEY_REF',
                'IDENTITY_LOOKUP_KEY_REF',
                'IDENTITY_MAIL_PAYLOAD_KEY_REF',
                'IDENTITY_MAIL_FROM',
            ] as const) {
                if (!data[reqKey] || data[reqKey]!.trim().length === 0) {
                    ctx.addIssue({
                        code: z.ZodIssueCode.custom,
                        message: `${reqKey} is required in production when IDENTITY_REGISTRATION_MODE=verified`,
                        path: [reqKey],
                    });
                }
            }
            if (data.IDENTITY_MAIL_TRANSPORT === 'test_sink') {
                ctx.addIssue({
                    code: z.ZodIssueCode.custom,
                    message: 'IDENTITY_MAIL_TRANSPORT cannot be test_sink in production',
                    path: ['IDENTITY_MAIL_TRANSPORT'],
                });
            }
            if (data.SWYRA_PROCESS_ROLE !== 'api' && data.IDENTITY_MAIL_TRANSPORT === 'approved_smtp') {
                for (const smtpKey of ['SMTP_HOST', 'SMTP_USER', 'SMTP_PASS'] as const) {
                    if (!data[smtpKey] || data[smtpKey]!.trim().length === 0) {
                        ctx.addIssue({
                            code: z.ZodIssueCode.custom,
                            message: `${smtpKey} is required when IDENTITY_MAIL_TRANSPORT=approved_smtp`,
                            path: [smtpKey],
                        });
                    }
                }
                if (!data.SMTP_PORT || data.SMTP_PORT === 25) {
                    ctx.addIssue({
                        code: z.ZodIssueCode.custom,
                        message: 'SMTP_PORT must be configured (587 STARTTLS or 465 implicit TLS; port 25 is disallowed)',
                        path: ['SMTP_PORT'],
                    });
                }
            }
            if (data.SWYRA_PROCESS_ROLE !== 'api' && data.IDENTITY_MAIL_TRANSPORT === 'resend') {
                if (!data.RESEND_API_KEY || data.RESEND_API_KEY.trim().length === 0) {
                    ctx.addIssue({
                        code: z.ZodIssueCode.custom,
                        message: 'RESEND_API_KEY is required when IDENTITY_MAIL_TRANSPORT=resend',
                        path: ['RESEND_API_KEY'],
                    });
                }
                if (data.RESEND_API_URL) {
                    validateProductionUrl(data.RESEND_API_URL, 'RESEND_API_URL');
                }
            }
            if (data.IDENTITY_MAIL_TRANSPORT === 'ses') {
                ctx.addIssue({
                    code: z.ZodIssueCode.custom,
                    message: 'IDENTITY_MAIL_TRANSPORT=ses has no built-in adapter; use approved_smtp, resend, or signed_webhook',
                    path: ['IDENTITY_MAIL_TRANSPORT'],
                });
            }
        }
    }

    const tcpCandidate = data.REDIS_TCP_URL || (data.REDIS_URL && /^rediss?:\/\//i.test(data.REDIS_URL) ? data.REDIS_URL : undefined);
    if (data.REDIS_TCP_URL) {
        try {
            const u = new URL(data.REDIS_TCP_URL);
            if (u.protocol !== 'redis:' && u.protocol !== 'rediss:') {
                ctx.addIssue({
                    code: z.ZodIssueCode.custom,
                    message: 'REDIS_TCP_URL must use redis:// or rediss://',
                    path: ['REDIS_TCP_URL'],
                });
            }
        } catch {
            ctx.addIssue({
                code: z.ZodIssueCode.custom,
                message: 'REDIS_TCP_URL must be a valid Redis URL',
                path: ['REDIS_TCP_URL'],
            });
        }
    }
    if (data.REDIS_PROVIDER === 'tcp' && !tcpCandidate) {
        ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: 'REDIS_TCP_URL (or redis:// REDIS_URL) is required when REDIS_PROVIDER=tcp',
            path: ['REDIS_TCP_URL'],
        });
    }
    if (data.REDIS_PROVIDER === 'upstash') {
        const upstashToken = data.UPSTASH_REDIS_REST_TOKEN || data.UPSTASH_REDIS_API_KEY;
        if (!data.UPSTASH_REDIS_REST_URL || !upstashToken) {
            ctx.addIssue({
                code: z.ZodIssueCode.custom,
                message: 'UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN are required when REDIS_PROVIDER=upstash',
                path: ['UPSTASH_REDIS_REST_URL'],
            });
        }
    }
    if (data.NODE_ENV === 'production' && data.ACCOUNT_KEY_PROVIDER === 'in_memory') {
        ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: 'ACCOUNT_KEY_PROVIDER=in_memory is disallowed in production',
            path: ['ACCOUNT_KEY_PROVIDER'],
        });
    }
    if (data.ACCOUNT_KEY_PROVIDER === 'builtin' && (!data.ACCOUNT_KEY_MASTER_SECRET || data.ACCOUNT_KEY_MASTER_SECRET.trim().length < 32)) {
        ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: 'ACCOUNT_KEY_MASTER_SECRET (min 32 chars) is required when ACCOUNT_KEY_PROVIDER=builtin',
            path: ['ACCOUNT_KEY_MASTER_SECRET'],
        });
    }
    if (data.ACCOUNT_KEY_PROVIDER === 'openbao') {
        if (!data.OPENBAO_ADDR || !data.OPENBAO_TOKEN) {
            ctx.addIssue({
                code: z.ZodIssueCode.custom,
                message: 'OPENBAO_ADDR and OPENBAO_TOKEN are required when ACCOUNT_KEY_PROVIDER=openbao',
                path: ['OPENBAO_ADDR'],
            });
        }
    }
    // AWS KMS uses durable per-account key bindings (account_key_bindings); shared AWS_KMS_KEY_ID is not required or permitted as a per-account resolver.
    if (data.OPENBAO_ADDR) {
        try {
            const u = new URL(data.OPENBAO_ADDR);
            if (data.NODE_ENV === 'production' && data.DEPLOYMENT_ENVIRONMENT === 'production') {
                if (u.protocol !== 'https:') {
                    ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'OPENBAO_ADDR must use HTTPS in production', path: ['OPENBAO_ADDR'] });
                }
                const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
                if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.endsWith('.localhost')) {
                    ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'OPENBAO_ADDR cannot be a loopback address in production', path: ['OPENBAO_ADDR'] });
                }
            }
        } catch {
            ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'OPENBAO_ADDR must be a valid URL', path: ['OPENBAO_ADDR'] });
        }
    }

    const googleId = data.GOOGLE_CLIENT_ID?.trim() || '';
    const googleSecret = data.GOOGLE_CLIENT_SECRET?.trim() || '';
    if ((googleId && !googleSecret) || (!googleId && googleSecret)) {
        ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: 'GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must both be configured or both be omitted',
            path: [googleId ? 'GOOGLE_CLIENT_SECRET' : 'GOOGLE_CLIENT_ID'],
        });
    }

    if (data.PASSWORD_SCREENING_PROVIDER === 'self_hosted_prefix') {
        const endpoint = data.PASSWORD_SCREENING_ENDPOINT?.trim() || '';
        if (!endpoint) {
            ctx.addIssue({
                code: z.ZodIssueCode.custom,
                message: 'PASSWORD_SCREENING_ENDPOINT is required when PASSWORD_SCREENING_PROVIDER=self_hosted_prefix',
                path: ['PASSWORD_SCREENING_ENDPOINT'],
            });
        } else {
            try {
                const u = new URL(endpoint);
                if (data.NODE_ENV === 'production' && data.DEPLOYMENT_ENVIRONMENT === 'production' && u.protocol !== 'https:') {
                    ctx.addIssue({
                        code: z.ZodIssueCode.custom,
                        message: 'PASSWORD_SCREENING_ENDPOINT must use HTTPS in production',
                        path: ['PASSWORD_SCREENING_ENDPOINT'],
                    });
                }
            } catch {
                ctx.addIssue({
                    code: z.ZodIssueCode.custom,
                    message: 'PASSWORD_SCREENING_ENDPOINT must be a valid URL',
                    path: ['PASSWORD_SCREENING_ENDPOINT'],
                });
            }
        }
    }

    if (data.PASSWORD_SCREENING_PROVIDER === 'offline_dataset' && !data.PASSWORD_SCREENING_DATASET_PATH?.trim()) {
        ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: 'PASSWORD_SCREENING_DATASET_PATH is required when PASSWORD_SCREENING_PROVIDER=offline_dataset',
            path: ['PASSWORD_SCREENING_DATASET_PATH'],
        });
    }

    if (data.AUTH_EMAIL_VERIFICATION_ENABLED === 'true') {
        if (!data.EMAIL_DELIVERY_WEBHOOK_URL || data.EMAIL_DELIVERY_WEBHOOK_URL.trim().length === 0) {
            ctx.addIssue({
                code: z.ZodIssueCode.custom,
                message: 'EMAIL_DELIVERY_WEBHOOK_URL is required when AUTH_EMAIL_VERIFICATION_ENABLED is true',
                path: ['EMAIL_DELIVERY_WEBHOOK_URL'],
            });
        } else {
            try {
                const u = new URL(data.EMAIL_DELIVERY_WEBHOOK_URL);
                if (data.NODE_ENV === 'production') {
                    if (u.protocol !== 'https:') {
                        ctx.addIssue({
                            code: z.ZodIssueCode.custom,
                            message: 'EMAIL_DELIVERY_WEBHOOK_URL must use HTTPS in production',
                            path: ['EMAIL_DELIVERY_WEBHOOK_URL'],
                        });
                    }
                    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
                    if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.endsWith('.localhost')) {
                        ctx.addIssue({
                            code: z.ZodIssueCode.custom,
                            message: 'EMAIL_DELIVERY_WEBHOOK_URL cannot be a loopback address in production',
                            path: ['EMAIL_DELIVERY_WEBHOOK_URL'],
                        });
                    }
                }
            } catch {
                ctx.addIssue({
                    code: z.ZodIssueCode.custom,
                    message: 'EMAIL_DELIVERY_WEBHOOK_URL must be a valid URL',
                    path: ['EMAIL_DELIVERY_WEBHOOK_URL'],
                });
            }
        }
    }

    if (data.AUTH_EMAIL_VERIFICATION_ROLLOUT_MODE === 'enforce_new') {
        const isoTimestampWithTimezoneRegex = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/;
        if (
            !data.AUTH_EMAIL_VERIFICATION_ENFORCED_AFTER ||
            !isoTimestampWithTimezoneRegex.test(data.AUTH_EMAIL_VERIFICATION_ENFORCED_AFTER) ||
            isNaN(Date.parse(data.AUTH_EMAIL_VERIFICATION_ENFORCED_AFTER))
        ) {
            ctx.addIssue({
                code: z.ZodIssueCode.custom,
                message: 'AUTH_EMAIL_VERIFICATION_ENFORCED_AFTER must be a valid ISO 8601 timestamp string with explicit timezone (e.g. 2026-06-01T00:00:00.000Z or 2026-06-01T00:00:00+00:00) when rollout mode is enforce_new',
                path: ['AUTH_EMAIL_VERIFICATION_ENFORCED_AFTER'],
            });
        }
    }

    if (data.TRUSTED_PROXY_CIDRS) {
        for (const entry of data.TRUSTED_PROXY_CIDRS.split(',').map((s) => s.trim()).filter(Boolean)) {
            if (!isValidCidr(entry)) {
                ctx.addIssue({
                    code: z.ZodIssueCode.custom,
                    message: `Invalid CIDR entry in TRUSTED_PROXY_CIDRS: "${entry}"`,
                    path: ['TRUSTED_PROXY_CIDRS'],
                });
            }
        }
    }

    const isStrictProduction = data.NODE_ENV === 'production' && data.DEPLOYMENT_ENVIRONMENT !== 'development-cloud';
    const isLoopbackHostStr = (h: string) => {
        const clean = h.toLowerCase().replace(/^\[|\]$/g, '');
        return clean === 'localhost' || clean === '127.0.0.1' || clean === '::1' || clean.endsWith('.localhost');
    };
    if (data.WEBAUTHN_RP_ID && isStrictProduction && isLoopbackHostStr(data.WEBAUTHN_RP_ID.trim())) {
        ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: 'WEBAUTHN_RP_ID cannot be a loopback/development RP ID in production',
            path: ['WEBAUTHN_RP_ID'],
        });
    }
    if (data.WEBAUTHN_ALLOWED_ORIGINS) {
        for (const raw of data.WEBAUTHN_ALLOWED_ORIGINS.split(',').map((s) => s.trim()).filter(Boolean)) {
            if (raw.includes('*')) {
                ctx.addIssue({
                    code: z.ZodIssueCode.custom,
                    message: 'WEBAUTHN_ALLOWED_ORIGINS cannot contain wildcards',
                    path: ['WEBAUTHN_ALLOWED_ORIGINS'],
                });
                continue;
            }
            try {
                const u = new URL(raw);
                if (isStrictProduction && (u.protocol !== 'https:' || isLoopbackHostStr(u.hostname))) {
                    ctx.addIssue({
                        code: z.ZodIssueCode.custom,
                        message: 'WEBAUTHN_ALLOWED_ORIGINS cannot contain non-HTTPS or loopback origins in production',
                        path: ['WEBAUTHN_ALLOWED_ORIGINS'],
                    });
                }
            } catch {
                ctx.addIssue({
                    code: z.ZodIssueCode.custom,
                    message: `WEBAUTHN_ALLOWED_ORIGINS contains invalid URL: ${raw}`,
                    path: ['WEBAUTHN_ALLOWED_ORIGINS'],
                });
            }
        }
    }
});

export type Env = z.infer<typeof envSchema>