function escapeHtmlValue(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Renders the branded M Auth by SWYRA OTP verification email using table-based
 * email-safe layout with both light (ivory/evergreen) and dark (charcoal/sage) themes.
 */
export function renderOtpVerificationEmailHtml(params: {
  code: string;
  expiresMinutes: number;
  requestContext?: string;
}): string {
  const expiresMin = Math.max(1, params.expiresMinutes);
  const codeSafe = escapeHtmlValue(params.code);
  const spacedCode = escapeHtmlValue(params.code.split("").join(" "));
  const ctxSafe = escapeHtmlValue(params.requestContext || "Account registration");

  return `<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="color-scheme" content="light dark" />
  <meta name="supported-color-schemes" content="light dark" />
  <title>Your verification code</title>
  <style>
    :root {
      color-scheme: light dark;
      supported-color-schemes: light dark;
    }
    @media (prefers-color-scheme: dark) {
      .email-body { background-color: #0d1010 !important; }
      .email-card { background-color: #181c1b !important; border-color: #333a36 !important; }
      .email-divider { border-color: #333a36 !important; }
      .email-brand { color: #f2f3ef !important; }
      .email-sub { color: #aab3ac !important; }
      .email-pill { background-color: #222725 !important; border-color: #333a36 !important; color: #aab3ac !important; }
      .email-text { color: #f2f3ef !important; }
      .email-muted { color: #aab3ac !important; }
      .email-code-box { background-color: #222725 !important; border-color: #333a36 !important; }
      .email-code { color: #b2c9a8 !important; }
    }
  </style>
</head>
<body class="email-body" style="margin:0;padding:0;background-color:#f7f5ef;font-family:'Geist',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased;">
  <span style="display:none!important;visibility:hidden;mso-hide:all;font-size:1px;line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;">
    Your M Auth verification code is ${codeSafe}. It expires in ${expiresMin} minutes.
  </span>
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="email-body" style="background-color:#f7f5ef;padding:32px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="email-card" style="max-width:560px;background-color:#ffffff;border:1px solid #e2e5de;border-radius:12px;overflow:hidden;">
          <tr>
            <td style="padding:0;line-height:0;font-size:0;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td width="33.33%" height="4" style="background-color:#0066B1;font-size:0;line-height:0;">&nbsp;</td>
                  <td width="33.33%" height="4" style="background-color:#1C69D4;font-size:0;line-height:0;">&nbsp;</td>
                  <td width="33.34%" height="4" style="background-color:#E22718;font-size:0;line-height:0;">&nbsp;</td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="padding:24px 32px 20px 32px;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td align="left" valign="middle">
                    <span class="email-brand" style="display:block;font-size:20px;line-height:24px;font-weight:700;letter-spacing:-0.02em;color:#102d25;">M Auth</span>
                    <span class="email-sub" style="display:block;font-size:12px;line-height:16px;color:#59665f;margin-top:1px;">by SWYRA</span>
                  </td>
                  <td align="right" valign="middle">
                    <span class="email-pill" style="display:inline-block;padding:4px 10px;border-radius:9999px;border:1px solid #e2e5de;background-color:#eef1ea;font-family:'Geist Mono',ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:11px;line-height:14px;color:#263c31;">Verification</span>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td class="email-divider" style="border-top:1px solid #e2e5de;font-size:0;line-height:0;">&nbsp;</td>
          </tr>
          <tr>
            <td style="padding:28px 32px 24px 32px;">
              <p class="email-text" style="margin:0 0 14px 0;font-size:15px;line-height:22px;color:#111a17;">Hi,</p>
              <p class="email-text" style="margin:0 0 18px 0;font-size:14px;line-height:20px;color:#111a17;">Your verification code is:</p>
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td align="center" class="email-code-box" style="background-color:#f1f0eb;border:1px solid #d7ded4;border-radius:10px;padding:26px 16px;">
                    <span class="email-code" style="font-family:'Geist Mono',ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:34px;line-height:40px;font-weight:700;letter-spacing:0.32em;padding-left:0.32em;color:#102d25;">${spacedCode}</span>
                  </td>
                </tr>
              </table>
              <p class="email-text" style="margin:22px 0 14px 0;font-size:14px;line-height:22px;color:#111a17;">
                This code expires in <strong style="font-weight:600;">${expiresMin} ${expiresMin === 1 ? "minute" : "minutes"}</strong>.
              </p>
              <p class="email-text" style="margin:0 0 22px 0;font-size:14px;line-height:22px;color:#111a17;">
                Don&apos;t reply to this email or share this code with anyone. M Auth by SWYRA will never ask you for it.
              </p>
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td class="email-divider" style="border-top:1px solid #e2e5de;padding-top:16px;font-size:0;line-height:0;">&nbsp;</td>
                </tr>
              </table>
              <p class="email-muted" style="margin:0;font-size:12px;line-height:19px;color:#59665f;">
                Requested for: <span class="email-text" style="color:#111a17;font-weight:500;">${ctxSafe}</span><br />
                Didn&apos;t request this? You can safely ignore this email.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;
}
