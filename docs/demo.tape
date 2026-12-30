Output docs/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1140
Set Height 540
Set Padding 20
Set Theme "TokyoNight"
Set TypingSpeed 30ms
Set Framerate 24

Hide
Type `safe-postgres-mcp() { node ./dist/cli/index.js "$@"; }`
Enter
Type "export PS1='$ '"
Enter
Type "clear"
Enter
Sleep 300ms
Show

Type "# 1. Safe SELECT -> auto-wrapped with row cap (LIMIT 101)"
Enter
Sleep 400ms
Type 'safe-postgres-mcp check-sql "SELECT id, title FROM public.documents"'
Enter
Sleep 2500ms

Hide
Type "clear"
Enter
Sleep 150ms
Show

Type "# 2. Mutating CTE -> blocked by SQL AST guard before Postgres"
Enter
Sleep 400ms
Type 'safe-postgres-mcp check-sql "WITH d AS (DELETE FROM public.documents RETURNING *) SELECT * FROM d"'
Enter
Sleep 2500ms

Type "# 3. System catalog & file read -> blocked by schema/function policy"
Enter
Sleep 400ms
Type 'safe-postgres-mcp check-sql "SELECT * FROM pg_roles"'
Enter
Sleep 1800ms
Type `safe-postgres-mcp check-sql "SELECT pg_read_file('/etc/passwd')"`
Enter
Sleep 3000ms
