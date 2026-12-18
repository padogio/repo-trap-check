# Repo Trap Check

Drop a repo folder and see if it hides auto-run traps for AI coding agents (Claude Code, Cursor, Gemini CLI, VS Code), the trick used by the AI Hulud credential stealer in December 2026.

**Try it:** https://padogio.github.io/repo-trap-check/

Runs 100% in your browser. Nothing is uploaded, no AI, no account.

## What it checks

- `.claude/settings.json`, `.gemini/settings.json`: SessionStart hooks, API URL overrides, auto-enabled MCP servers, wide permissions
- `.cursor/rules/*.mdc`, `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`: instructions to run hidden scripts, invisible characters
- `.vscode/tasks.json`: tasks with `runOn: folderOpen`
- `.mcp.json`, `.cursor/mcp.json`: MCP servers that start scripts from the repo
- `package.json`: scripts that download code or run hidden files
- the script a trap starts (e.g. `.github/setup.js`) and its size

It is a fast check for known patterns, not an antivirus.

## Code

- `index.html`: the whole page (scanner included)
- `scanner.js`: the scanner, one function `scan(files)`
- `scan.test.js`: 14 tests, run with `node --test`

Built with Claude by [@padogio1](https://x.com/padogio1).
