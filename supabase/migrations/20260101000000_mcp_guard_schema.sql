-- safe-postgres-mcp baseline schema for PostgreSQL 16+, Supabase, and PGlite.
-- Provides atomic quota reservation, audit logging, and a sample multi-tenant RLS table.

CREATE TABLE IF NOT EXISTS public.mcp_quota_usage (
  actor_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  window_start TIMESTAMPTZ NOT NULL,
  call_count INTEGER NOT NULL CHECK (call_count >= 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (actor_id, tool_name, window_start)
);

ALTER TABLE public.mcp_quota_usage ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS mcp_quota_usage_actor_select ON public.mcp_quota_usage;
CREATE POLICY mcp_quota_usage_actor_select
  ON public.mcp_quota_usage
  FOR SELECT
  USING (actor_id = current_setting('app.actor_id', true));

CREATE TABLE IF NOT EXISTS public.mcp_audit_logs (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  actor_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok', 'blocked', 'error')),
  row_count INTEGER,
  duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_mcp_audit_logs_actor_time
  ON public.mcp_audit_logs (actor_id, created_at DESC);

ALTER TABLE public.mcp_audit_logs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS mcp_audit_logs_actor_select ON public.mcp_audit_logs;
CREATE POLICY mcp_audit_logs_actor_select
  ON public.mcp_audit_logs
  FOR SELECT
  USING (actor_id = current_setting('app.actor_id', true));

-- Atomic quota reservation RPC using INSERT ... ON CONFLICT DO UPDATE WHERE call_count < max.
-- Eliminates read-then-write race conditions across concurrent MCP server instances.
CREATE OR REPLACE FUNCTION public.atomic_quota_reserve(
  p_actor_id TEXT,
  p_tool_name TEXT,
  p_window_start TIMESTAMPTZ,
  p_max_calls INTEGER
)
RETURNS TABLE(allowed BOOLEAN, used INTEGER, remaining INTEGER)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_used INTEGER;
BEGIN
  IF p_max_calls < 0 THEN
    RAISE EXCEPTION 'p_max_calls must be non-negative';
  END IF;

  IF p_max_calls = 0 THEN
    SELECT q.call_count
      INTO v_used
      FROM public.mcp_quota_usage AS q
     WHERE q.actor_id = p_actor_id
       AND q.tool_name = p_tool_name
       AND q.window_start = p_window_start;
    RETURN QUERY SELECT false, COALESCE(v_used, 0), 0;
    RETURN;
  END IF;

  INSERT INTO public.mcp_quota_usage (actor_id, tool_name, window_start, call_count, updated_at)
  VALUES (p_actor_id, p_tool_name, p_window_start, 1, now())
  ON CONFLICT (actor_id, tool_name, window_start) DO UPDATE
    SET call_count = public.mcp_quota_usage.call_count + 1,
        updated_at = now()
    WHERE public.mcp_quota_usage.call_count < p_max_calls
  RETURNING public.mcp_quota_usage.call_count INTO v_used;

  IF FOUND THEN
    RETURN QUERY SELECT true, v_used, GREATEST(0, p_max_calls - v_used);
    RETURN;
  END IF;

  SELECT q.call_count
    INTO v_used
    FROM public.mcp_quota_usage AS q
   WHERE q.actor_id = p_actor_id
     AND q.tool_name = p_tool_name
     AND q.window_start = p_window_start;

  RETURN QUERY SELECT false, COALESCE(v_used, p_max_calls), 0;
END;
$$;

-- Sample multi-tenant table demonstrating strict Row Level Security isolation.
CREATE TABLE IF NOT EXISTS public.documents (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_documents_tenant_id
  ON public.documents (tenant_id);

ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS documents_tenant_isolation ON public.documents;
CREATE POLICY documents_tenant_isolation
  ON public.documents
  FOR ALL
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Non-privileged read-only role used to verify RLS enforcement (superusers bypass RLS).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_reader') THEN
    CREATE ROLE mcp_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END;
$$;

GRANT USAGE ON SCHEMA public TO mcp_reader;
GRANT SELECT ON TABLE public.documents TO mcp_reader;
REVOKE ALL ON FUNCTION public.atomic_quota_reserve(TEXT, TEXT, TIMESTAMPTZ, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.atomic_quota_reserve(TEXT, TEXT, TIMESTAMPTZ, INTEGER) TO mcp_reader;
