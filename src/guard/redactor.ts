/**
 * Error with a structured code whose redacted message is safe to expose to MCP clients.
 */
export class GuardError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "GuardError";
    this.code = code;
  }
}

const SECRET_PATTERNS: ReadonlyArray<{ regex: RegExp; replacement: string }> = [
  { regex: /postgres(?:ql)?:\/\/[^@\s'"]+@/gi, replacement: "postgresql://[REDACTED]@" },
  { regex: /\b(password|passwd|pwd|secret|api_key|apikey)\s*=\s*([^\s;'"]+)/gi, replacement: "$1=[REDACTED]" },
  { regex: /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, replacement: "Bearer [REDACTED]" },
  { regex: /\bsbp_[A-Za-z0-9_-]{8,}\b/g, replacement: "[REDACTED]" },
  { regex: /\bsk-[A-Za-z0-9_-]{8,}\b/g, replacement: "[REDACTED]" },
  { regex: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, replacement: "[REDACTED]" },
];

/**
 * Strip known secret literals and common credential patterns from arbitrary text.
 */
export function redactSecrets(
  text: string,
  knownSecrets: readonly string[] = [],
): string {
  let sanitized = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) {
      sanitized = sanitized.split(secret).join("[REDACTED]");
    }
  }
  for (const { regex, replacement } of SECRET_PATTERNS) {
    sanitized = sanitized.replace(regex, replacement);
  }
  return sanitized;
}

const PG_SAFE_ERROR_MAP: Record<string, string> = {
  "57014": "Query cancelled due to statement timeout.",
  "25006": "Write operation rejected by read-only database transaction.",
  "42P01": "Referenced table or view does not exist.",
  "42703": "Referenced column does not exist.",
  "42601": "SQL syntax error.",
  "42501": "Permission denied by database policy.",
  "22P02": "Invalid input syntax for query parameter.",
};

function getPgErrorCode(err: unknown): string | undefined {
  if (typeof err !== "object" || err === null || !("code" in err)) {
    return undefined;
  }
  const code = (err as { code: unknown }).code;
  return typeof code === "string" ? code : undefined;
}

/**
 * Produce a safe, credential-free error message for MCP tool responses.
 */
export function formatSafeError(
  err: unknown,
  knownSecrets: readonly string[] = [],
): string {
  if (err instanceof GuardError) {
    return redactSecrets(err.message, knownSecrets);
  }

  const pgCode = getPgErrorCode(err);
  if (pgCode !== undefined) {
    const mapped = PG_SAFE_ERROR_MAP[pgCode];
    if (mapped !== undefined) {
      return mapped;
    }
    return `Database error (code ${pgCode}).`;
  }

  return "Request failed due to an unexpected internal error. No credentials were logged.";
}
